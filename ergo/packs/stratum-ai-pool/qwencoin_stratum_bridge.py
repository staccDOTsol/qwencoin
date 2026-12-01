#!/usr/bin/env python3
"""Qwencoin QWork/1 Stratum-v1 / GBT Pool Coordinator & Weight-Resident Share Validator.

Bridges any QWork/1 miner (ROCm, CUDA, WebGPU, CPU, or Ergo safetensors miner) speaking
Stratum-v1 JSON-RPC over TCP to a `qwencoind` node (`getblocktemplate` + `submitblock`).

Key properties:
  - Pure Python stdlib + numpy, ZERO `hashlib` imports or calls.
  - All share/block Proof-of-Work validation AND SHA-256 hashing execute strictly through
    the safetensors circuit weights (`model-qwencoin-circuits.safetensors`) via
    `ErgoQwencoinWeights`.
  - Enforces Qwencoin / Bitcoin Inquisition BIP 54 (Consensus Cleanup) coinbase rules:
      * `nLockTime = height - 1` (prevents `bad-cb-locktime`)
      * `nSequence = 0xFFFFFFFE` (`MAX_SEQUENCE_NONFINAL`, prevents `bad-cb-sequence`)
      * Minimal BIP 34 block height push (`OP_1..OP_16` for heights 1..16, CScriptNum >= 17)
      * BIP 54 64-byte stripped transaction ban guard
      * BIP 141 SegWit `default_witness_commitment` output + coinbase witness nonce (`00`*32)
  - Tracks per-worker accepted/rejected shares, duplicate/stale rejections, found blocks,
    and rolling estimated QWork hash rate (H/s = QWork passes/s).
"""
from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import secrets
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

import numpy as np

# ---------------------------------------------------------------------------
# Portable discovery of `qwencoin_ergo_runtime` and safetensors shard
# ---------------------------------------------------------------------------


def _ensure_runtime_importable() -> None:
    """Locate `qwencoin_ergo_runtime.py` relative to this file or env without hardcoded user paths."""
    env_dir = os.environ.get("QWENCOIN_RUNTIME_DIR")
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve())
    here = Path(__file__).resolve().parent
    candidates.extend([here, here.parent, here.parent.parent, here.parent.parent.parent])
    for cand in candidates:
        if (cand / "qwencoin_ergo_runtime.py").is_file():
            s = str(cand)
            if s not in sys.path:
                sys.path.insert(0, s)
            return


_ensure_runtime_importable()
from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402


def discover_circuits_shard(explicit: Path | str | None = None) -> Path:
    """Locate `model-qwencoin-circuits.safetensors` portably via CLI arg, env var, or relative search."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve(strict=True)
    env_shard = os.environ.get("QWENCOIN_CIRCUITS_SHARD")
    if env_shard:
        return Path(env_shard).expanduser().resolve(strict=True)
    here = Path(__file__).resolve().parent
    rel_candidates = [
        here / "model-qwencoin-circuits.safetensors",
        here / "artifacts" / "model-qwencoin-circuits.safetensors",
        here.parent / "model-qwencoin-circuits.safetensors",
        here.parent / "artifacts" / "model-qwencoin-circuits.safetensors",
        here.parent.parent / "model-qwencoin-circuits.safetensors",
        here.parent.parent / "artifacts" / "model-qwencoin-circuits.safetensors",
    ]
    for cand in rel_candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        "Could not locate `model-qwencoin-circuits.safetensors`. "
        "Pass `--shard <path>` or set `QWENCOIN_CIRCUITS_SHARD`."
    )


# ---------------------------------------------------------------------------
# Qwencoin Consensus Constants
# ---------------------------------------------------------------------------

# Qwencoin powLimit = 0x00ffff0000... (compact 0x2000ffff, ~256 expected QWork passes at diff 1.0)
QWENCOIN_POW_LIMIT = 0x00FFFF0000000000000000000000000000000000000000000000000000000000
QWENCOIN_POW_LIMIT_BITS = 0x2000FFFF
MAX_UINT256 = (1 << 256) - 1

# BIP 54 Consensus Cleanup coinbase rules
BIP54_COINBASE_SEQUENCE = 0xFFFFFFFE  # CTxIn::MAX_SEQUENCE_NONFINAL (enables nLockTime)
SEGWIT_WITNESS_RESERVED_VALUE = b"\x00" * 32
SEGWIT_COMMITMENT_MAGIC = b"\xaa\x21\xa9\xed"
MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60

# Standard Stratum-v1 JSON-RPC error codes
STRATUM_ERR_OTHER = 20
STRATUM_ERR_JOB_NOT_FOUND = 21
STRATUM_ERR_DUPLICATE_SHARE = 22
STRATUM_ERR_LOW_DIFFICULTY = 23
STRATUM_ERR_UNAUTHORIZED = 24
STRATUM_ERR_NOT_SUBSCRIBED = 25

LOGGER = logging.getLogger("qwencoin.stratum")


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Evaluator (ZERO hashlib!)
# ---------------------------------------------------------------------------


class WeightResidentValidator:
    """Thread-safe weight-resident SHA-256 and QWork/1 evaluator backed by safetensors weights.

    - Inputs <= 120 bytes execute directly via `ErgoQwencoinWeights.sha256_bytes` (all 4 sparse
      weight stages: `pad`, `schedule`, `round`, `feed`).
    - Inputs > 120 bytes (e.g., full SegWit coinbase transactions) apply FIPS 180-4 64-byte block
      padding and compress every block strictly through `weights.schedule`, `weights.round`, and
      `weights.feed` starting from `weights.iv`.
    - Proof-of-Work digests execute strictly via `ErgoQwencoinWeights.qwork_eval_header80`.
    """

    def __init__(self, weights_or_shard: ErgoQwencoinWeights | Path | str):
        if isinstance(weights_or_shard, ErgoQwencoinWeights):
            self.weights = weights_or_shard
        else:
            self.weights = ErgoQwencoinWeights(weights_or_shard)
        # Pre-load read-only QWork memmap tensors before spawning worker threads.
        self.weights._load_qwork()
        self._bit_shifts = np.arange(32, dtype=np.uint32)

    def sha256(self, data: bytes) -> bytes:
        """Compute exact SHA-256 of arbitrary-length bytes strictly via circuit weights."""
        if len(data) <= self.weights.MAX_BYTES:
            return self.weights.sha256_bytes(data)

        # FIPS 180-4 padding into 64-byte blocks, then weight-resident compression stages.
        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        pad_zeros = (56 - (len(padded) % 64)) % 64
        if pad_zeros:
            padded.extend(b"\x00" * pad_zeros)
        padded.extend(struct.pack(">Q", bit_len))

        chain = self.weights.iv.copy()
        w_sched = self.weights.schedule
        w_round = self.weights.round
        w_feed = self.weights.feed
        sel = self.weights._select
        shifts = self._bit_shifts

        for offset in range(0, len(padded), 64):
            u32_words = struct.unpack(">16I", padded[offset : offset + 64])
            words = [((np.uint32(w) >> shifts) & np.uint32(1)).astype(np.float32) for w in u32_words]
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(w_sched.run(w_in))
                work = w_round.run(np.concatenate([work, words[t], sel[t]]))
            chain = w_feed.run(np.concatenate([chain, work]))

        if self.weights.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact weight-resident SHA-256 circuit")

        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] > 0.5:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    def sha256d(self, data: bytes) -> bytes:
        """Double SHA-256 strictly in circuit weights (internal byte order)."""
        return self.weights.sha256_bytes(self.sha256(data))

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        """Evaluate canonical Qwencoin QWork/1 PoW digest strictly in safetensors weights."""
        return self.weights.qwork_eval_header80(header80)


# ---------------------------------------------------------------------------
# Compact Target, Difficulty & Serialization Helpers
# ---------------------------------------------------------------------------


def encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"Negative varint: {n}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def decode_varint(buf: bytes, offset: int = 0) -> tuple[int, int]:
    first = buf[offset]
    if first < 0xFD:
        return first, offset + 1
    if first == 0xFD:
        return struct.unpack_from("<H", buf, offset + 1)[0], offset + 3
    if first == 0xFE:
        return struct.unpack_from("<I", buf, offset + 1)[0], offset + 5
    return struct.unpack_from("<Q", buf, offset + 1)[0], offset + 9


def compact_to_target(nbits: int) -> int:
    """Decode Bitcoin/Qwencoin compact `nBits` to an unsigned 256-bit integer target."""
    if not (0 <= nbits <= 0xFFFFFFFF):
        raise ValueError(f"Invalid nBits range: {nbits:#x}")
    exponent = (nbits >> 24) & 0xFF
    mantissa = nbits & 0x007FFFFF
    if mantissa != 0 and (nbits & 0x00800000):
        raise ValueError(f"Negative compact target: {nbits:#x}")
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        shift = 8 * (exponent - 3)
        target = mantissa << shift
    if target > MAX_UINT256:
        raise ValueError(f"Compact target overflows 256 bits: {nbits:#x}")
    return target


def target_to_compact(target: int) -> int:
    """Encode a positive 256-bit target to compact `nBits` form."""
    if target <= 0:
        return 0
    raw = target.to_bytes((target.bit_length() + 7) // 8, "big")
    size = len(raw)
    if size <= 3:
        mantissa = int.from_bytes(raw, "big") << (8 * (3 - size))
    else:
        mantissa = int.from_bytes(raw[:3], "big")
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def difficulty_to_target(difficulty: float, pow_limit: int = QWENCOIN_POW_LIMIT) -> int:
    """Convert Qwencoin Stratum share difficulty into a 256-bit integer target.

    On Qwencoin, difficulty 1.0 corresponds to `QWENCOIN_POW_LIMIT` (`0x2000ffff`,
    ~256 expected QWork passes per share). Fractional difficulty (e.g. `0.015625` = 1/64)
    raises the target proportionally up to `MAX_UINT256`.
    """
    if difficulty <= 0.0 or not np.isfinite(difficulty):
        raise ValueError(f"Difficulty must be finite and positive, got {difficulty!r}")
    # Scale with 64 bits of integer precision to avoid float rounding loss at high/low diffs.
    scale = 1 << 64
    denom = max(1, int(round(difficulty * scale)))
    target = (pow_limit * scale) // denom
    return max(1, min(MAX_UINT256, target))


def expected_work_for_target(target: int) -> float:
    """Expected number of QWork/1 passes required to hit `pow_int <= target`."""
    if target <= 0:
        return float(1 << 256)
    return float(1 << 256) / float(target + 1)


def swap_endian_words(data: bytes) -> bytes:
    """Byte-swap every 4-byte 32-bit word (Stratum-v1 prevhash encoding/decoding)."""
    if len(data) % 4 != 0:
        raise ValueError(f"Expected length multiple of 4, got {len(data)}")
    out = bytearray(len(data))
    for i in range(0, len(data), 4):
        out[i : i + 4] = data[i : i + 4][::-1]
    return bytes(out)


def prevhash_display_to_stratum(prevhash_display_hex: str) -> str:
    """Convert GBT big-endian `previousblockhash` hex to Stratum-v1 `prevhash` hex."""
    raw_be = bytes.fromhex(prevhash_display_hex)
    if len(raw_be) != 32:
        raise ValueError(f"Expected 32-byte previousblockhash, got {len(raw_be)}")
    internal_le = raw_be[::-1]
    return swap_endian_words(internal_le).hex()


def prevhash_stratum_to_internal(prevhash_stratum_hex: str) -> bytes:
    """Convert Stratum-v1 `prevhash` hex back to 32-byte internal header byte order."""
    raw = bytes.fromhex(prevhash_stratum_hex)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte stratum prevhash, got {len(raw)}")
    return swap_endian_words(raw)


# ---------------------------------------------------------------------------
# Pure-Python Address -> scriptPubKey Decoder (Bech32/Bech32m, Base58Check, Raw Hex)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {c: i for i, c in enumerate(_BASE58_ALPHABET)}


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool = False) -> bytes:
    acc = 0
    bits = 0
    ret = bytearray()
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("Invalid witness data value")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid Bech32 padding bits")
    return bytes(ret)


def address_to_script_pubkey(
    address_or_hex: str,
    validator: WeightResidentValidator | None = None,
) -> bytes:
    """Convert a Bech32/Bech32m address, Base58Check address, or raw hex script into scriptPubKey bytes."""
    s = address_or_hex.strip()
    if not s:
        raise ValueError("Empty payout address/script")

    # 1. Explicit hex script (prefix `hex:` or even-length hex when not matching bech32/base58 prefix)
    if s.lower().startswith("hex:"):
        return bytes.fromhex(s[4:])

    # 2. Bech32 / Bech32m (`bc1...`, `tb1...`, `bcrt1...`)
    low = s.lower()
    if low.startswith(("bc1", "tb1", "bcrt1")) and (s == low or s == s.upper()):
        pos = low.rfind("1")
        hrp, data_part = low[:pos], low[pos + 1 :]
        if len(data_part) < 7 or any(c not in _BECH32_MAP for c in data_part):
            raise ValueError(f"Malformed Bech32 address: {address_or_hex}")
        data = [_BECH32_MAP[c] for c in data_part]
        const = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
        witver = data[0]
        if witver == 0 and const != 1:
            raise ValueError("Invalid Bech32 checksum for witness v0")
        if witver > 0 and const != 0x2BC830A3:
            raise ValueError("Invalid Bech32m checksum for witness v1+")
        if witver > 16:
            raise ValueError(f"Unsupported witness version: {witver}")
        prog = _convertbits(data[1:-6], 5, 8, pad=False)
        if not (2 <= len(prog) <= 40):
            raise ValueError(f"Invalid witness program length: {len(prog)}")
        if witver == 0 and len(prog) not in (20, 32):
            raise ValueError(f"Invalid v0 witness program length: {len(prog)}")
        op_ver = 0x00 if witver == 0 else (0x50 + witver)
        return bytes([op_ver, len(prog)]) + prog

    # 3. Raw hex scriptPubKey (if valid hex and length >= 2 bytes)
    if len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
        return bytes.fromhex(s)

    # 4. Base58Check (P2PKH / P2SH)
    if all(c in _BASE58_MAP for c in s):
        n = 0
        for ch in s:
            n = n * 58 + _BASE58_MAP[ch]
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
        pad = len(s) - len(s.lstrip("1"))
        full = (b"\x00" * pad) + raw
        if len(full) != 25:
            raise ValueError(f"Invalid Base58Check payload length: {len(full)}")
        payload, cksum = full[:-4], full[-4:]
        if validator is not None:
            expected_cksum = validator.sha256d(payload)[:4]
            if cksum != expected_cksum:
                raise ValueError("Invalid Base58Check checksum (verified in weights)")
        ver, h160 = payload[0], payload[1:]
        if ver in (0x00, 0x6F):  # P2PKH
            return b"\x76\xa9\x14" + h160 + b"\x88\xac"
        if ver in (0x05, 0xC4):  # P2SH
            return b"\xa9\x14" + h160 + b"\x87"
        raise ValueError(f"Unsupported Base58 version byte: {ver:#x}")

    raise ValueError(f"Unrecognized payout address or hex script: {address_or_hex}")


# ---------------------------------------------------------------------------
# BIP 34 + BIP 54 + BIP 141 Coinbase Transaction Builder & Parser
# ---------------------------------------------------------------------------


def encode_cscript_num(value: int) -> bytes:
    """Minimal little-endian signed CScriptNum encoding matching Bitcoin Core `CScriptNum::serialize`."""
    if value == 0:
        return b""
    neg = value < 0
    absval = -value if neg else value
    out = bytearray()
    while absval:
        out.append(absval & 0xFF)
        absval >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def encode_bip34_height(height: int) -> bytes:
    """Encode BIP 34 coinbase height prefix matching `CScript() << nHeight` in `validation.cpp`.

    - `height == 0` -> `OP_0` (`0x00`)
    - `1 <= height <= 16` -> `OP_1`..`OP_16` (`0x51`..`0x60`)
    - `height >= 17` -> minimal `CScriptNum` push (`<len><le_signed_bytes>`)
    """
    if height < 0:
        raise ValueError(f"Block height must be non-negative, got {height}")
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    raw = encode_cscript_num(height)
    if len(raw) > 75:
        raise ValueError(f"Height push unexpectedly large: {len(raw)}")
    return bytes([len(raw)]) + raw


def push_script_bytes(data: bytes) -> bytes:
    """Minimal Bitcoin script data push for up to 75 bytes (or OP_PUSHDATA1 up to 255)."""
    n = len(data)
    if n == 0:
        return b""
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return b"\x4c" + bytes([n]) + data
    raise ValueError(f"Script push too large for coinbase scriptSig: {n}")


@dataclass(frozen=True)
class CoinbaseTemplate:
    """BIP 54 + BIP 34 + BIP 141 coinbase split for Stratum-v1 `mining.notify`."""

    height: int
    version: int
    coinb1: bytes
    coinb2: bytes
    extranonce1_size: int
    extranonce2_size: int
    has_witness_commitment: bool
    witness_commitment_script: bytes
    n_locktime: int
    n_sequence: int
    coinbase_value: int

    def assemble_stripped(self, extranonce1: bytes, extranonce2: bytes) -> bytes:
        """Assemble non-witness (stripped) coinbase bytes used to compute coinbase TXID."""
        if len(extranonce1) != self.extranonce1_size:
            raise ValueError(f"Expected {self.extranonce1_size}-byte extranonce1, got {len(extranonce1)}")
        if len(extranonce2) != self.extranonce2_size:
            raise ValueError(f"Expected {self.extranonce2_size}-byte extranonce2, got {len(extranonce2)}")
        tx = self.coinb1 + extranonce1 + extranonce2 + self.coinb2
        if len(tx) == 64:
            raise ValueError("BIP 54 forbids 64-byte stripped transactions")
        return tx

    def assemble_for_block(self, extranonce1: bytes, extranonce2: bytes) -> bytes:
        """Assemble full coinbase bytes for `submitblock` (with SegWit witness stack if committed)."""
        stripped = self.assemble_stripped(extranonce1, extranonce2)
        if not self.has_witness_commitment:
            return stripped
        # SegWit tx format (BIP 144):
        # [version:4][marker=0x00, flag=0x01][vin..vout][witness_stack: 0x01 0x20 0x00*32][locktime:4]
        return (
            stripped[:4]
            + b"\x00\x01"
            + stripped[4:-4]
            + b"\x01\x20"
            + SEGWIT_WITNESS_RESERVED_VALUE
            + stripped[-4:]
        )


def build_bip54_coinbase_template(
    *,
    height: int,
    coinbase_value: int,
    payout_script: bytes,
    witness_commitment_hex: str | None = None,
    coinbase_aux_flags_hex: str = "",
    pool_tag: bytes = b"/Ergo-Qwencoin-Stratum/",
    extranonce1_size: int = 4,
    extranonce2_size: int = 4,
    tx_version: int = 2,
) -> CoinbaseTemplate:
    """Build a BIP 54, BIP 34, and BIP 141 compliant coinbase split (`coinb1`, `coinb2`).

    Enforces:
      - `nLockTime = height - 1` (for `height > 0`, `0` if `height == 0`)
      - `nSequence = 0xFFFFFFFE` (`CTxIn::MAX_SEQUENCE_NONFINAL`)
      - BIP 34 height encoding (`CScript() << height`) at byte 0 of `scriptSig`
      - `2 <= len(scriptSig) <= 100`
      - Stripped coinbase length != 64 bytes (BIP 54 consensus cleanup rule)
      - SegWit witness commitment output (value 0) when `witness_commitment_hex` is supplied.
    """
    if height < 0:
        raise ValueError(f"Invalid block height: {height}")
    if coinbase_value < 0:
        raise ValueError(f"Invalid coinbase value: {coinbase_value}")
    if not payout_script:
        raise ValueError("payout_script must be non-empty")
    if extranonce1_size <= 0 or extranonce2_size <= 0:
        raise ValueError("extranonce sizes must be positive")

    bip34_prefix = encode_bip34_height(height)
    aux_bytes = bytes.fromhex(coinbase_aux_flags_hex) if coinbase_aux_flags_hex else b""
    en_total = extranonce1_size + extranonce2_size
    if en_total > 75:
        raise ValueError("Combined extranonce length exceeds 75 bytes")

    tag_bytes = bytes(pool_tag)
    # Trim pool_tag if needed so scriptSig always stays <= 100 bytes.
    max_tag = 100 - len(bip34_prefix) - len(aux_bytes) - 1 - en_total - 1
    if max_tag < 0:
        raise ValueError("Coinbase scriptSig fixed fields exceed 100-byte consensus limit")
    if len(tag_bytes) > max_tag:
        tag_bytes = tag_bytes[:max_tag]

    witness_script = b""
    has_witness = False
    if witness_commitment_hex:
        witness_script = bytes.fromhex(witness_commitment_hex)
        if len(witness_script) < 38 or witness_script[0] != 0x6A or witness_script[2:6] != SEGWIT_COMMITMENT_MAGIC:
            raise ValueError(f"Malformed SegWit default_witness_commitment: {witness_commitment_hex}")
        has_witness = True

    outputs = bytearray()
    vout_count = 2 if has_witness else 1
    outputs.extend(encode_varint(vout_count))
    # Output 0: miner/pool payout
    outputs.extend(struct.pack("<Q", coinbase_value))
    outputs.extend(encode_varint(len(payout_script)))
    outputs.extend(payout_script)
    # Output 1: SegWit witness commitment (when present)
    if has_witness:
        outputs.extend(struct.pack("<Q", 0))
        outputs.extend(encode_varint(len(witness_script)))
        outputs.extend(witness_script)

    n_locktime = (height - 1) if height > 0 else 0
    n_sequence = BIP54_COINBASE_SEQUENCE

    def _assemble_parts(tag: bytes) -> tuple[bytes, bytes, int]:
        script_prefix = bip34_prefix + aux_bytes + push_script_bytes(tag) + bytes([en_total])
        script_sig_len = len(script_prefix) + en_total
        if not (2 <= script_sig_len <= 100):
            raise ValueError(f"Coinbase scriptSig length {script_sig_len} outside [2, 100]")
        c1 = (
            struct.pack("<i", tx_version)
            + b"\x01"  # vin count = 1
            + (b"\x00" * 32)  # null prevout hash
            + b"\xff\xff\xff\xff"  # null prevout index
            + encode_varint(script_sig_len)
            + script_prefix
        )
        c2 = struct.pack("<I", n_sequence) + bytes(outputs) + struct.pack("<I", n_locktime)
        total_stripped = len(c1) + en_total + len(c2)
        return c1, c2, total_stripped

    coinb1, coinb2, total_stripped = _assemble_parts(tag_bytes)
    if total_stripped == 64:
        # BIP 54 Consensus Cleanup forbids 64-byte stripped transactions; pad tag by 1 byte.
        tag_bytes = tag_bytes + b"_"
        coinb1, coinb2, total_stripped = _assemble_parts(tag_bytes)
        if total_stripped == 64:
            tag_bytes = tag_bytes + b"_"
            coinb1, coinb2, total_stripped = _assemble_parts(tag_bytes)

    return CoinbaseTemplate(
        height=height,
        version=tx_version,
        coinb1=coinb1,
        coinb2=coinb2,
        extranonce1_size=extranonce1_size,
        extranonce2_size=extranonce2_size,
        has_witness_commitment=has_witness,
        witness_commitment_script=witness_script,
        n_locktime=n_locktime,
        n_sequence=n_sequence,
        coinbase_value=coinbase_value,
    )


def parse_coinbase_transaction(raw: bytes) -> dict[str, Any]:
    """Parse a serialized coinbase transaction (stripped or SegWit) for verification and auditing."""
    pos = 0
    version = struct.unpack_from("<i", raw, pos)[0]
    pos += 4

    has_witness = False
    if raw[pos : pos + 2] == b"\x00\x01":
        has_witness = True
        pos += 2

    vin_count, pos = decode_varint(raw, pos)
    if vin_count != 1:
        raise ValueError(f"Coinbase must have exactly 1 input, got {vin_count}")

    prev_hash = raw[pos : pos + 32]
    pos += 32
    prev_index = struct.unpack_from("<I", raw, pos)[0]
    pos += 4
    script_len, pos = decode_varint(raw, pos)
    script_sig = raw[pos : pos + script_len]
    pos += script_len
    n_sequence = struct.unpack_from("<I", raw, pos)[0]
    pos += 4

    vout_count, pos = decode_varint(raw, pos)
    vouts: list[dict[str, Any]] = []
    for _ in range(vout_count):
        value = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        spk_len, pos = decode_varint(raw, pos)
        spk = raw[pos : pos + spk_len]
        pos += spk_len
        vouts.append({"value": value, "script_pubkey": spk})

    witness_stack: list[bytes] = []
    if has_witness:
        stack_items, pos = decode_varint(raw, pos)
        for _ in range(stack_items):
            item_len, pos = decode_varint(raw, pos)
            witness_stack.append(raw[pos : pos + item_len])
            pos += item_len

    n_locktime = struct.unpack_from("<I", raw, pos)[0]
    pos += 4
    if pos != len(raw):
        raise ValueError(f"Trailing bytes in coinbase tx: parsed {pos} of {len(raw)}")

    return {
        "version": version,
        "has_witness": has_witness,
        "prev_hash": prev_hash,
        "prev_index": prev_index,
        "script_sig": script_sig,
        "n_sequence": n_sequence,
        "vouts": vouts,
        "witness_stack": witness_stack,
        "n_locktime": n_locktime,
        "byte_length": len(raw),
    }


# ---------------------------------------------------------------------------
# Merkle Branch & 80-Byte Block Header Assembly
# ---------------------------------------------------------------------------


def build_stratum_merkle_branch(
    txid_internals: list[bytes],
    validator: WeightResidentValidator,
) -> list[bytes]:
    """Compute Stratum-v1 coinbase merkle branch (list of 32-byte internal-order hashes)."""
    if not txid_internals:
        return []
    level: list[bytes | None] = [None] + list(txid_internals)
    branch: list[bytes] = []
    while len(level) > 1:
        sibling = level[1]
        assert sibling is not None
        branch.append(sibling)
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes | None] = [None]
        for i in range(2, len(level), 2):
            left = level[i]
            right = level[i + 1]
            assert left is not None and right is not None
            next_level.append(validator.sha256d(left + right))
        level = next_level
    return branch


def compute_merkle_root_from_branch(
    coinbase_txid_internal: bytes,
    merkle_branch: list[bytes],
    validator: WeightResidentValidator,
) -> bytes:
    """Fold coinbase TXID with Stratum merkle branch strictly via weight-resident SHA-256d."""
    root = coinbase_txid_internal
    for node in merkle_branch:
        root = validator.sha256d(root + node)
    return root


def assemble_header80(
    *,
    version: int,
    prevhash_internal: bytes,
    merkle_root_internal: bytes,
    ntime: int,
    nbits: int,
    nonce: int,
) -> bytes:
    """Serialize canonical 80-byte Qwencoin/Bitcoin block header."""
    if len(prevhash_internal) != 32:
        raise ValueError(f"Expected 32-byte prevhash_internal, got {len(prevhash_internal)}")
    if len(merkle_root_internal) != 32:
        raise ValueError(f"Expected 32-byte merkle_root_internal, got {len(merkle_root_internal)}")
    return (
        struct.pack("<I", version & 0xFFFFFFFF)
        + prevhash_internal
        + merkle_root_internal
        + struct.pack("<III", ntime & 0xFFFFFFFF, nbits & 0xFFFFFFFF, nonce & 0xFFFFFFFF)
    )


# ---------------------------------------------------------------------------
# Upstream `qwencoind` JSON-RPC Client Interface
# ---------------------------------------------------------------------------


class BlockTemplateBackend(Protocol):
    """Protocol implemented by `QwencoindRPCClient` and offline/mock test backends."""

    def getblocktemplate(self) -> dict[str, Any]: ...
    def submitblock(self, block_hex: str) -> str | None: ...


class QwencoindRPCClient:
    """Zero-dependency HTTP JSON-RPC client for `qwencoind` (`getblocktemplate` + `submitblock`)."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:8732",
        rpc_user: str = "",
        rpc_pass: str = "",
        cookie_file: Path | str | None = None,
        timeout: float = 30.0,
    ):
        self.rpc_url = rpc_url
        self.rpc_user = rpc_user
        self.rpc_pass = rpc_pass
        self.cookie_file = Path(cookie_file) if cookie_file is not None else None
        self.timeout = timeout
        self._id_counter = 0
        self._lock = threading.Lock()

    def _auth_header(self) -> str | None:
        user, pwd = self.rpc_user, self.rpc_pass
        if not user and not pwd and self.cookie_file is not None and self.cookie_file.is_file():
            raw = self.cookie_file.read_text(encoding="utf-8").strip()
            if ":" in raw:
                user, pwd = raw.split(":", 1)
        if user or pwd:
            token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            return f"Basic {token}"
        return None

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        with self._lock:
            self._id_counter += 1
            req_id = self._id_counter
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": req_id, "method": method, "params": params or []},
            separators=(",", ":"),
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        auth = self._auth_header()
        if auth:
            headers["Authorization"] = auth
        req = urllib.request.Request(self.rpc_url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(err_raw)
                if err_json.get("error"):
                    raise RuntimeError(f"qwencoind RPC error ({method}): {err_json['error']}") from exc
            except ValueError:
                pass
            raise RuntimeError(f"qwencoind HTTP {exc.code} ({method}): {err_raw[:240]}") from exc
        if body.get("error") is not None:
            raise RuntimeError(f"qwencoind RPC error ({method}): {body['error']}")
        return body.get("result")

    def getblocktemplate(self) -> dict[str, Any]:
        return self.call("getblocktemplate", [{"rules": ["segwit"]}])

    def submitblock(self, block_hex: str) -> str | None:
        return self.call("submitblock", [block_hex])


# ---------------------------------------------------------------------------
# Pool Jobs, Worker Telemetry & Core Stratum Coordinator
# ---------------------------------------------------------------------------


@dataclass
class StratumJob:
    """Active mining job derived from a `getblocktemplate` response."""

    job_id: str
    height: int
    version: int
    prevhash_display: str
    prevhash_internal: bytes
    prevhash_stratum: str
    coinbase: CoinbaseTemplate
    merkle_branch: list[bytes]
    transactions_raw: list[bytes]
    nbits: int
    block_target: int
    curtime: int
    mintime: int
    maxtime: int
    clean_jobs: bool
    created_at: float = field(default_factory=time.monotonic)
    submitted_shares: set[tuple[str, str, str, str, int]] = field(default_factory=set)

    def notify_params(self, clean_jobs: bool | None = None) -> list[Any]:
        """Serialize parameters for Stratum-v1 `mining.notify`."""
        return [
            self.job_id,
            self.prevhash_stratum,
            self.coinbase.coinb1.hex(),
            self.coinbase.coinb2.hex(),
            [b.hex() for b in self.merkle_branch],
            f"{self.version:08x}",
            f"{self.nbits:08x}",
            f"{self.curtime:08x}",
            self.clean_jobs if clean_jobs is None else bool(clean_jobs),
        ]

    def assemble_block_hex(self, header80: bytes, extranonce1: bytes, extranonce2: bytes) -> str:
        """Assemble complete serialized block hex ready for `qwencoind submitblock`."""
        cb_bytes = self.coinbase.assemble_for_block(extranonce1, extranonce2)
        out = bytearray(header80)
        out.extend(encode_varint(1 + len(self.transactions_raw)))
        out.extend(cb_bytes)
        for tx_raw in self.transactions_raw:
            out.extend(tx_raw)
        return out.hex()


@dataclass
class ShareResult:
    """Outcome of validating a submitted Stratum-v1 share in safetensors weights."""

    accepted: bool
    error_code: int | None = None
    error_message: str | None = None
    pow_digest_hex: str = ""
    pow_display_hex: str = ""
    block_hash_display: str = ""
    is_block_candidate: bool = False
    block_submitted: bool = False
    block_submit_reply: str | None = None
    header80_hex: str = ""
    share_difficulty: float = 0.0
    achieved_difficulty: float = 0.0


@dataclass
class WorkerStats:
    """Per-worker share accounting and rolling QWork hashrate estimator."""

    worker_name: str
    first_seen: float = field(default_factory=time.monotonic)
    last_share_at: float = 0.0
    accepted_shares: int = 0
    rejected_shares: int = 0
    blocks_found: int = 0
    blocks_accepted: int = 0
    total_work_passes: float = 0.0
    rejection_reasons: dict[str, int] = field(default_factory=dict)
    _work_window: deque[tuple[float, float]] = field(default_factory=deque)

    def record_accept(self, expected_passes: float, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        self.accepted_shares += 1
        self.last_share_at = ts
        self.total_work_passes += expected_passes
        self._work_window.append((ts, expected_passes))

    def record_reject(self, reason: str) -> None:
        self.rejected_shares += 1
        self.rejection_reasons[reason] = self.rejection_reasons.get(reason, 0) + 1

    def estimated_hps(self, window_seconds: float = 300.0, now: float | None = None) -> float:
        """Estimate worker QWork passes/second over a rolling window."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - window_seconds
        while self._work_window and self._work_window[0][0] < cutoff:
            self._work_window.popleft()
        if not self._work_window:
            return 0.0
        window_work = sum(w for _, w in self._work_window)
        elapsed = max(1.0, min(window_seconds, ts - self.first_seen))
        return window_work / elapsed

    def snapshot(self, window_seconds: float = 300.0) -> dict[str, Any]:
        return {
            "worker": self.worker_name,
            "accepted_shares": self.accepted_shares,
            "rejected_shares": self.rejected_shares,
            "blocks_found": self.blocks_found,
            "blocks_accepted": self.blocks_accepted,
            "total_work_passes": round(self.total_work_passes, 3),
            "estimated_hps": round(self.estimated_hps(window_seconds=window_seconds), 4),
            "rejection_reasons": dict(self.rejection_reasons),
        }


class StratumCoordinator:
    """Stateful Qwencoin Stratum-v1 pool coordinator and weight-resident share validator."""

    def __init__(
        self,
        *,
        validator: WeightResidentValidator,
        payout_script: bytes,
        backend: BlockTemplateBackend | None = None,
        pool_tag: bytes = b"/Ergo-Qwencoin-Stratum/",
        default_difficulty: float = 1.0,
        extranonce1_size: int = 4,
        extranonce2_size: int = 4,
        max_job_history: int = 16,
        pow_limit: int = QWENCOIN_POW_LIMIT,
        on_block_found: Callable[[dict[str, Any]], None] | None = None,
    ):
        self.validator = validator
        self.payout_script = payout_script
        self.backend = backend
        self.pool_tag = pool_tag
        self.default_difficulty = float(default_difficulty)
        self.extranonce1_size = extranonce1_size
        self.extranonce2_size = extranonce2_size
        self.max_job_history = max_job_history
        self.pow_limit = pow_limit
        self.on_block_found = on_block_found

        self._lock = threading.RLock()
        self._job_counter = 0
        self._extranonce_counter = secrets.randbelow(1 << 24)
        self._jobs: dict[str, StratumJob] = {}
        self._job_order: deque[str] = deque()
        self._current_job: StratumJob | None = None
        self._workers: dict[str, WorkerStats] = {}
        self._sessions: set[_ClientSession] = set()
        self.found_blocks: list[dict[str, Any]] = []

    def next_extranonce1(self) -> bytes:
        with self._lock:
            self._extranonce_counter = (self._extranonce_counter + 1) & ((1 << (8 * self.extranonce1_size)) - 1)
            return self._extranonce_counter.to_bytes(self.extranonce1_size, "big")

    def register_session(self, session: _ClientSession) -> None:
        with self._lock:
            self._sessions.add(session)

    def unregister_session(self, session: _ClientSession) -> None:
        with self._lock:
            self._sessions.discard(session)

    def get_or_create_worker(self, worker_name: str) -> WorkerStats:
        with self._lock:
            stats = self._workers.get(worker_name)
            if stats is None:
                stats = WorkerStats(worker_name=worker_name)
                self._workers[worker_name] = stats
            return stats

    def get_worker_stats(self, worker_name: str | None = None) -> dict[str, Any]:
        with self._lock:
            if worker_name is not None:
                w = self._workers.get(worker_name)
                return w.snapshot() if w is not None else {}
            return {name: st.snapshot() for name, st in self._workers.items()}

    def current_job(self) -> StratumJob | None:
        with self._lock:
            return self._current_job

    def create_job_from_template(self, tmpl: dict[str, Any], *, clean_jobs: bool | None = None) -> StratumJob:
        """Convert a `qwencoind getblocktemplate` JSON object into a BIP 54 Stratum job."""
        height = int(tmpl["height"])
        version = int(tmpl["version"])
        prevhash_display = str(tmpl["previousblockhash"]).lower()
        prevhash_internal = bytes.fromhex(prevhash_display)[::-1]
        prevhash_stratum = prevhash_display_to_stratum(prevhash_display)
        nbits = int(str(tmpl["bits"]), 16)
        block_target = int(str(tmpl["target"]), 16) if tmpl.get("target") else compact_to_target(nbits)
        curtime = int(tmpl["curtime"])
        mintime = int(tmpl.get("mintime", curtime))
        maxtime = int(tmpl.get("maxtime", curtime + MAX_FUTURE_BLOCK_TIME))
        coinbase_value = int(tmpl["coinbasevalue"])
        witness_commitment = tmpl.get("default_witness_commitment")
        coinbaseaux = tmpl.get("coinbaseaux") or {}
        aux_flags = str(coinbaseaux.get("flags", "")) if isinstance(coinbaseaux, dict) else ""

        cb_template = build_bip54_coinbase_template(
            height=height,
            coinbase_value=coinbase_value,
            payout_script=self.payout_script,
            witness_commitment_hex=witness_commitment,
            coinbase_aux_flags_hex=aux_flags,
            pool_tag=self.pool_tag,
            extranonce1_size=self.extranonce1_size,
            extranonce2_size=self.extranonce2_size,
        )

        tx_entries = tmpl.get("transactions") or []
        tx_raws: list[bytes] = []
        txid_internals: list[bytes] = []
        for entry in tx_entries:
            raw = bytes.fromhex(entry["data"])
            tx_raws.append(raw)
            if entry.get("txid"):
                txid_internals.append(bytes.fromhex(entry["txid"])[::-1])
            else:
                txid_internals.append(self.validator.sha256d(raw))

        merkle_branch = build_stratum_merkle_branch(txid_internals, self.validator)

        with self._lock:
            prev_job = self._current_job
            is_clean = (
                bool(clean_jobs)
                if clean_jobs is not None
                else (prev_job is None or prev_job.prevhash_display != prevhash_display or prev_job.height != height)
            )
            self._job_counter += 1
            job_id = f"{self._job_counter:x}"
            job = StratumJob(
                job_id=job_id,
                height=height,
                version=version,
                prevhash_display=prevhash_display,
                prevhash_internal=prevhash_internal,
                prevhash_stratum=prevhash_stratum,
                coinbase=cb_template,
                merkle_branch=merkle_branch,
                transactions_raw=tx_raws,
                nbits=nbits,
                block_target=block_target,
                curtime=curtime,
                mintime=mintime,
                maxtime=maxtime,
                clean_jobs=is_clean,
            )
            if is_clean:
                self._jobs.clear()
                self._job_order.clear()
            self._jobs[job_id] = job
            self._job_order.append(job_id)
            while len(self._job_order) > self.max_job_history:
                old_id = self._job_order.popleft()
                self._jobs.pop(old_id, None)
            self._current_job = job
            sessions = list(self._sessions)

        for sess in sessions:
            if sess.subscribed:
                sess.send_notify(job, clean_jobs=is_clean)
        return job

    def refresh_template(self) -> StratumJob | None:
        """Poll `qwencoind getblocktemplate` and broadcast a new job if the tip or mempool changed."""
        if self.backend is None:
            return None
        tmpl = self.backend.getblocktemplate()
        prev = self.current_job()
        new_prevhash = str(tmpl["previousblockhash"]).lower()
        new_tx_count = len(tmpl.get("transactions") or [])
        new_height = int(tmpl["height"])
        if (
            prev is not None
            and prev.prevhash_display == new_prevhash
            and prev.height == new_height
            and len(prev.transactions_raw) == new_tx_count
            and (time.monotonic() - prev.created_at) < 30.0
        ):
            return prev
        return self.create_job_from_template(tmpl)

    def validate_header_share(
        self,
        header80: bytes,
        *,
        share_difficulty: float | None = None,
        block_target: int | None = None,
    ) -> ShareResult:
        """Directly validate an 80-byte block header against share difficulty and optional block target."""
        diff = self.default_difficulty if share_difficulty is None else float(share_difficulty)
        share_target = difficulty_to_target(diff, pow_limit=self.pow_limit)
        pow_digest = self.validator.qwork_eval_header80(header80)
        pow_int = int.from_bytes(pow_digest, "little")
        blk_hash_display = self.validator.sha256d(header80)[::-1].hex()
        achieved = float(self.pow_limit) / float(max(1, pow_int))
        accepted = pow_int <= share_target
        is_block = block_target is not None and pow_int <= block_target
        return ShareResult(
            accepted=accepted,
            error_code=None if accepted else STRATUM_ERR_LOW_DIFFICULTY,
            error_message=None if accepted else "Low difficulty share",
            pow_digest_hex=pow_digest.hex(),
            pow_display_hex=pow_digest[::-1].hex(),
            block_hash_display=blk_hash_display,
            is_block_candidate=is_block,
            header80_hex=header80.hex(),
            share_difficulty=diff,
            achieved_difficulty=achieved,
        )

    def submit_share(
        self,
        *,
        worker_name: str,
        job_id: str,
        extranonce1: bytes,
        extranonce2_hex: str,
        ntime_hex: str,
        nonce_hex: str,
        share_difficulty: float,
        version_bits_hex: str | None = None,
    ) -> ShareResult:
        """Validate a Stratum-v1 `mining.submit` payload strictly via safetensors weights."""
        worker = self.get_or_create_worker(worker_name)

        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            worker.record_reject("stale-job")
            return ShareResult(False, STRATUM_ERR_JOB_NOT_FOUND, "Job not found (= stale)")

        # Parse hex fields cleanly
        try:
            en2 = bytes.fromhex(extranonce2_hex)
            if len(en2) != job.coinbase.extranonce2_size:
                raise ValueError("extranonce2 length mismatch")
            if len(ntime_hex) != 8 or len(nonce_hex) != 8:
                raise ValueError("ntime/nonce must be 8 hex chars")
            ntime = int(ntime_hex, 16)
            nonce = int(nonce_hex, 16)
            version = job.version
            if version_bits_hex is not None:
                if len(version_bits_hex) != 8:
                    raise ValueError("version_bits must be 8 hex chars")
                vbits = int(version_bits_hex, 16)
                # Standard BIP 320 general-purpose version-rolling mask 0x1fffe000
                mask = 0x1FFFE000
                if vbits & ~mask:
                    raise ValueError("version_bits outside negotiated mask 0x1fffe000")
                version = (job.version & ~mask) | (vbits & mask)
        except ValueError as exc:
            worker.record_reject("malformed-share")
            return ShareResult(False, STRATUM_ERR_OTHER, f"Malformed share: {exc}")

        if ntime < job.mintime or ntime > job.maxtime:
            worker.record_reject("ntime-out-of-range")
            return ShareResult(False, STRATUM_ERR_OTHER, f"ntime {ntime} outside [{job.mintime}, {job.maxtime}]")

        dedup_key = (extranonce1.hex(), en2.hex(), f"{ntime:08x}", f"{nonce:08x}", version)
        with self._lock:
            if dedup_key in job.submitted_shares:
                worker.record_reject("duplicate-share")
                return ShareResult(False, STRATUM_ERR_DUPLICATE_SHARE, "Duplicate share")

        # Reassemble BIP 54 coinbase, compute merkle root & 80-byte header strictly via weights
        coinbase_stripped = job.coinbase.assemble_stripped(extranonce1, en2)
        coinbase_txid = self.validator.sha256d(coinbase_stripped)
        merkle_root = compute_merkle_root_from_branch(coinbase_txid, job.merkle_branch, self.validator)
        header80 = assemble_header80(
            version=version,
            prevhash_internal=job.prevhash_internal,
            merkle_root_internal=merkle_root,
            ntime=ntime,
            nbits=job.nbits,
            nonce=nonce,
        )

        # Weight-resident QWork/1 evaluation (zero hashlib!)
        pow_digest = self.validator.qwork_eval_header80(header80)
        pow_int = int.from_bytes(pow_digest, "little")
        share_target = difficulty_to_target(share_difficulty, pow_limit=self.pow_limit)
        achieved = float(self.pow_limit) / float(max(1, pow_int))
        blk_hash_display = self.validator.sha256d(header80)[::-1].hex()

        if pow_int > share_target:
            worker.record_reject("low-difficulty-share")
            return ShareResult(
                accepted=False,
                error_code=STRATUM_ERR_LOW_DIFFICULTY,
                error_message="Low difficulty share",
                pow_digest_hex=pow_digest.hex(),
                pow_display_hex=pow_digest[::-1].hex(),
                block_hash_display=blk_hash_display,
                header80_hex=header80.hex(),
                share_difficulty=share_difficulty,
                achieved_difficulty=achieved,
            )

        with self._lock:
            if dedup_key in job.submitted_shares:
                worker.record_reject("duplicate-share")
                return ShareResult(False, STRATUM_ERR_DUPLICATE_SHARE, "Duplicate share")
            job.submitted_shares.add(dedup_key)
            worker.record_accept(expected_work_for_target(share_target))

        is_block = pow_int <= job.block_target
        block_submitted = False
        submit_reply: str | None = None

        if is_block:
            block_hex = job.assemble_block_hex(header80, extranonce1, en2)
            with self._lock:
                worker.blocks_found += 1
            if self.backend is not None:
                try:
                    submit_reply = self.backend.submitblock(block_hex)
                    block_submitted = True
                    if submit_reply in (None, ""):
                        with self._lock:
                            worker.blocks_accepted += 1
                except Exception as exc:  # noqa: BLE001
                    submit_reply = f"rpc-error: {exc}"
            record = {
                "height": job.height,
                "worker": worker_name,
                "block_hash": blk_hash_display,
                "pow_hash_display": pow_digest[::-1].hex(),
                "header80_hex": header80.hex(),
                "block_hex": block_hex,
                "submitted": block_submitted,
                "submit_reply": submit_reply,
            }
            with self._lock:
                self.found_blocks.append(record)
            if self.on_block_found is not None:
                self.on_block_found(record)

        return ShareResult(
            accepted=True,
            pow_digest_hex=pow_digest.hex(),
            pow_display_hex=pow_digest[::-1].hex(),
            block_hash_display=blk_hash_display,
            is_block_candidate=is_block,
            block_submitted=block_submitted,
            block_submit_reply=submit_reply,
            header80_hex=header80.hex(),
            share_difficulty=share_difficulty,
            achieved_difficulty=achieved,
        )


# ---------------------------------------------------------------------------
# Stratum-v1 TCP JSON-RPC Server
# ---------------------------------------------------------------------------


class _ClientSession:
    """Per-connection Stratum-v1 TCP state machine."""

    def __init__(self, sock: socket.socket, addr: tuple[str, int], coordinator: StratumCoordinator):
        self.sock = sock
        self.addr = addr
        self.coordinator = coordinator
        self.write_lock = threading.Lock()
        self.subscribed = False
        self.authorized = False
        self.worker_name = ""
        self.extranonce1 = b""
        self.difficulty = coordinator.default_difficulty
        self.sub_id_diff = secrets.token_hex(8)
        self.sub_id_notify = secrets.token_hex(8)
        self._notified_job_id: str | None = None

    def send_json(self, obj: dict[str, Any]) -> None:
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        with self.write_lock:
            try:
                self.sock.sendall(line)
            except OSError:
                pass

    def send_result(self, req_id: Any, result: Any, error: Any = None) -> None:
        self.send_json({"id": req_id, "result": result, "error": error})

    def send_set_difficulty(self, difficulty: float) -> None:
        self.difficulty = float(difficulty)
        self.send_json({"id": None, "method": "mining.set_difficulty", "params": [self.difficulty]})

    def send_notify(self, job: StratumJob, *, clean_jobs: bool | None = None) -> None:
        self._notified_job_id = job.job_id
        self.send_json({"id": None, "method": "mining.notify", "params": job.notify_params(clean_jobs=clean_jobs)})

    def handle_message(self, msg: dict[str, Any]) -> None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        if not isinstance(params, list):
            params = []

        if method == "mining.subscribe":
            if not self.subscribed:
                self.extranonce1 = self.coordinator.next_extranonce1()
                self.subscribed = True
            self.send_result(
                req_id,
                [
                    [
                        ["mining.set_difficulty", self.sub_id_diff],
                        ["mining.notify", self.sub_id_notify],
                    ],
                    self.extranonce1.hex(),
                    self.coordinator.extranonce2_size,
                ],
                None,
            )
            self.send_set_difficulty(self.difficulty)
            job = self.coordinator.current_job()
            if job is not None:
                self.send_notify(job, clean_jobs=True)
            return

        if method == "mining.authorize":
            worker = str(params[0]).strip() if params else ""
            if not worker:
                self.send_result(req_id, False, [STRATUM_ERR_UNAUTHORIZED, "Unauthorized worker", None])
                return
            self.worker_name = worker
            self.authorized = True
            self.coordinator.get_or_create_worker(worker)
            self.send_result(req_id, True, None)
            job = self.coordinator.current_job()
            if self.subscribed and job is not None and self._notified_job_id != job.job_id:
                self.send_notify(job, clean_jobs=True)
            return

        if method == "mining.configure":
            # Optional BIP 310/320 capability negotiation (version-rolling).
            exts = params[0] if params and isinstance(params[0], list) else []
            resp: dict[str, Any] = {}
            if "version-rolling" in exts:
                resp["version-rolling"] = True
                resp["version-rolling.mask"] = "1fffe000"
            self.send_result(req_id, resp, None)
            return

        if method == "mining.extranonce.subscribe":
            self.send_result(req_id, True, None)
            return

        if method == "mining.submit":
            if not self.subscribed:
                self.send_result(req_id, None, [STRATUM_ERR_NOT_SUBSCRIBED, "Not subscribed", None])
                return
            if not self.authorized:
                self.send_result(req_id, None, [STRATUM_ERR_UNAUTHORIZED, "Unauthorized worker", None])
                return
            if len(params) < 5:
                self.send_result(req_id, None, [STRATUM_ERR_OTHER, "Expected 5 parameters for mining.submit", None])
                return
            worker = str(params[0]).strip() or self.worker_name
            job_id = str(params[1])
            en2_hex = str(params[2])
            ntime_hex = str(params[3])
            nonce_hex = str(params[4])
            version_bits_hex = str(params[5]) if len(params) >= 6 and params[5] is not None else None
            res = self.coordinator.submit_share(
                worker_name=worker,
                job_id=job_id,
                extranonce1=self.extranonce1,
                extranonce2_hex=en2_hex,
                ntime_hex=ntime_hex,
                nonce_hex=nonce_hex,
                share_difficulty=self.difficulty,
                version_bits_hex=version_bits_hex,
            )
            if res.accepted:
                self.send_result(req_id, True, None)
            else:
                self.send_result(
                    req_id,
                    None,
                    [res.error_code or STRATUM_ERR_OTHER, res.error_message or "Rejected", None],
                )
            return

        self.send_result(req_id, None, [STRATUM_ERR_OTHER, f"Unknown method: {method}", None])


class _StratumRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        server: QwencoinStratumServer = self.server  # type: ignore[assignment]
        session = _ClientSession(self.connection, self.client_address, server.coordinator)
        server.coordinator.register_session(session)
        try:
            while True:
                raw_line = self.rfile.readline(65536)
                if not raw_line:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    session.send_result(None, None, [STRATUM_ERR_OTHER, "Invalid JSON", None])
                    continue
                if not isinstance(msg, dict):
                    session.send_result(None, None, [STRATUM_ERR_OTHER, "JSON-RPC message must be an object", None])
                    continue
                session.handle_message(msg)
        except OSError:
            pass
        finally:
            server.coordinator.unregister_session(session)


class QwencoinStratumServer(socketserver.ThreadingTCPServer):
    """Multi-threaded Stratum-v1 TCP server bridging QWork/1 miners to `qwencoind`."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        coordinator: StratumCoordinator,
        poll_interval: float = 2.0,
    ):
        self.coordinator = coordinator
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        super().__init__(server_address, _StratumRequestHandler)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    def start_polling(self) -> None:
        """Start background `getblocktemplate` polling when an upstream RPC backend is attached."""
        if self.coordinator.backend is None or self._poll_thread is not None:
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.coordinator.refresh_template()
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning("getblocktemplate poll failed: %s", exc)
                self._stop_event.wait(self.poll_interval)

        self._poll_thread = threading.Thread(target=_loop, name="qwencoin-gbt-poller", daemon=True)
        self._poll_thread.start()

    def stop_polling(self) -> None:
        self._stop_event.set()
        if self._poll_thread is not None:
            self._poll_thread.join(timeout=5.0)
            self._poll_thread = None

    def server_close(self) -> None:
        self.stop_polling()
        super().server_close()


# ---------------------------------------------------------------------------
# Offline Demo Template Helper & CLI Entrypoint
# ---------------------------------------------------------------------------


def make_offline_demo_template(height: int = 100, bits_hex: str = "2000ffff") -> dict[str, Any]:
    """Create a realistic offline Qwencoin GBT template for standalone miner testing."""
    nbits = int(bits_hex, 16)
    target = compact_to_target(nbits)
    return {
        "version": 0x20000000,
        "previousblockhash": "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
        "transactions": [],
        "coinbaseaux": {},
        "coinbasevalue": 50 * 100_000_000,
        "target": f"{target:064x}",
        "mintime": int(time.time()) - 60,
        "curtime": int(time.time()),
        "bits": f"{nbits:08x}",
        "height": height,
        "default_witness_commitment": "6a24aa21a9ed" + ("00" * 32),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="Stratum TCP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=3333, help="Stratum TCP bind port (default: 3333)")
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--rpc-url",
        default=os.environ.get("QWENCOIN_RPC_URL", "http://127.0.0.1:8732"),
        help="qwencoind JSON-RPC URL (default: $QWENCOIN_RPC_URL or http://127.0.0.1:8732)",
    )
    parser.add_argument("--rpc-user", default=os.environ.get("QWENCOIN_RPC_USER", ""), help="qwencoind RPC username")
    parser.add_argument("--rpc-pass", default=os.environ.get("QWENCOIN_RPC_PASS", ""), help="qwencoind RPC password")
    parser.add_argument(
        "--rpc-cookie",
        type=Path,
        default=Path(os.environ["QWENCOIN_RPC_COOKIE"]) if os.environ.get("QWENCOIN_RPC_COOKIE") else None,
        help="Path to qwencoind .cookie file for RPC auth",
    )
    parser.add_argument(
        "--payout-address",
        default=os.environ.get("QWENCOIN_PAYOUT_ADDRESS", ""),
        help="Payout address (Bech32/Bech32m/Base58) or raw hex scriptPubKey",
    )
    parser.add_argument("--pool-tag", default="/Ergo-Qwencoin-Stratum/", help="Coinbase scriptSig pool tag")
    parser.add_argument("--difficulty", type=float, default=1.0, help="Initial share difficulty (Qwencoin diff-1 = 0x2000ffff)")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="GBT poll interval in seconds")
    parser.add_argument("--offline-demo", action="store_true", help="Serve an offline synthetic template without qwencoind")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    shard_path = discover_circuits_shard(args.shard)
    validator = WeightResidentValidator(shard_path)

    if args.payout_address:
        payout_script = address_to_script_pubkey(args.payout_address, validator=validator)
    elif args.offline_demo:
        # Anyone-can-spend test script (> 2 bytes) for offline harness mode only.
        payout_script = b"\x51\x51\x75"
    else:
        parser.error("--payout-address (or QWENCOIN_PAYOUT_ADDRESS) is required outside --offline-demo mode")

    backend: BlockTemplateBackend | None = None
    if not args.offline_demo:
        backend = QwencoindRPCClient(
            rpc_url=args.rpc_url,
            rpc_user=args.rpc_user,
            rpc_pass=args.rpc_pass,
            cookie_file=args.rpc_cookie,
        )

    coordinator = StratumCoordinator(
        validator=validator,
        payout_script=payout_script,
        backend=backend,
        pool_tag=args.pool_tag.encode("utf-8"),
        default_difficulty=args.difficulty,
    )

    if args.offline_demo:
        coordinator.create_job_from_template(make_offline_demo_template())
    else:
        coordinator.refresh_template()

    server = QwencoinStratumServer((args.host, args.port), coordinator, poll_interval=args.poll_interval)
    LOGGER.info(
        "Qwencoin Stratum-v1 bridge listening on %s:%d (shard=%s, diff=%s, mode=%s)",
        args.host,
        server.bound_port,
        shard_path.name,
        args.difficulty,
        "offline-demo" if args.offline_demo else args.rpc_url,
    )
    server.start_polling()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Shutting down Stratum server...")
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
