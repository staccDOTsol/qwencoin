#!/usr/bin/env python3
"""Pure-Stdlib + NumPy Bitcoin/Qwencoin Legacy, BIP-141 SegWit & BIP-341 Taproot
Transaction Codec with Weight-Resident TxID/WtxID and Strict BIP-54 Coinbase Validator.

ZERO `hashlib` (passes `sys.modules['hashlib'] = None`): every SHA-256 and double-SHA-256
digest (`txid`, `wtxid`, BIP-141 witness Merkle root, and witness commitment hash) executes
strictly through the 164 sparse predicate-step neural weight tensors (`sha256.*`) in
`model-qwencoin-circuits.safetensors`:
  - Inputs `<= 120` bytes use the direct 4-stage neural fast path (`pad`, `schedule`,
    `round`, `feed`).
  - Inputs `> 120` bytes (arbitrary-size transactions) apply FIPS 180-4 64-byte framing
    and compress every block strictly via `sha256.iv`, `schedule`, `round`, and `feed`.

Also includes Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` mid-thought tool adapters
exposing `decode_raw_tx_weights` and `audit_bip54_coinbase`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Relative Path Discovery (Zero Hardcoded Local Paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

if (REPO_ROOT / "qwencoin_ergo_runtime.py").is_file() and str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Protocol Constants (Bitcoin / Qwencoin / BIP-34 / BIP-54 / BIP-141 / BIP-341)
# ---------------------------------------------------------------------------

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"

COIN_SATS = 100_000_000
MAX_MONEY_SATS = 21_000_000 * COIN_SATS
MAX_COMPACT_SIZE = 0x02000000  # 32 MiB (Bitcoin Core MAX_SIZE)
MAX_BLOCK_WEIGHT = 4_000_000

COINBASE_PREV_TXID = b"\x00" * 32
COINBASE_PREV_VOUT = 0xFFFFFFFF
COINBASE_SCRIPTSIG_MIN = 2
COINBASE_SCRIPTSIG_MAX = 100

BIP54_COINBASE_SEQUENCE = 0xFFFFFFFE  # CTxIn::MAX_SEQUENCE_NONFINAL
BIP54_FORBIDDEN_STRIPPED_SIZE = 64
LOCKTIME_THRESHOLD = 500_000_000  # Values < 500,000,000 are block heights (BIP-54 / Bitcoin Core)

SEGWIT_MARKER = 0x00
SEGWIT_FLAG = 0x01
SEGWIT_COMMITMENT_HEADER = b"\x6a\x24\xaa\x21\xa9\xed"  # OP_RETURN OP_PUSHBYTES_36 magic
SEGWIT_COMMITMENT_MAGIC = b"\xaa\x21\xa9\xed"
SEGWIT_WITNESS_RESERVED_VALUE = b"\x00" * 32

TAPROOT_ANNEX_PREFIX = 0x50
TAPSCRIPT_LEAF_VERSION = 0xC0
TAPROOT_CONTROL_BASE_SIZE = 33
TAPROOT_CONTROL_NODE_SIZE = 32
TAPROOT_CONTROL_MAX_NODES = 128

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_16 = 0x60
OP_RETURN = 0x6A
OP_DUP = 0x76
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC

VALID_ABLATIONS = ("", "all", "pad", "schedule", "round", "feed")

_BIT_SHIFTS_U32 = np.arange(32, dtype=np.uint32)


class TxCodecError(ValueError):
    """Raised when raw transaction bytes violate wire or CompactSize encoding rules."""


def discover_shard_path(shard_path: Path | str | None = None) -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` via arg, env var, or relative repo paths."""
    candidates: list[Path] = []
    if shard_path is not None:
        candidates.append(Path(shard_path))
    env_shard = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_shard:
        candidates.append(Path(env_shard))
    candidates.extend(
        [
            REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
            REPO_ROOT / CANONICAL_SHARD_FILENAME,
            HERE / CANONICAL_SHARD_FILENAME,
            Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
            Path.cwd() / CANONICAL_SHARD_FILENAME,
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(
        f"Unable to locate {CANONICAL_SHARD_FILENAME}; pass --shard or set QWENCOIN_CIRCUITS_SHARD"
    )


# ---------------------------------------------------------------------------
# Weight-Resident Arbitrary-Length SHA-256 Engine (ZERO hashlib)
# ---------------------------------------------------------------------------


class WeightResidentTxHasher:
    """Arbitrary-length FIPS 180-4 SHA-256 & double-SHA-256 strictly in safetensors weights.

    - `len(data) <= 120`: invokes `ErgoQwencoinWeights.sha256_bytes` directly (all 4 sparse
      stages: `pad`, `schedule`, `round`, `feed`).
    - `len(data) > 120`: pads per FIPS 180-4 and compresses every 64-byte block strictly
      through `sha256.iv`, `sha256.schedule`, `sha256.round`, and `sha256.feed`.
    """

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self.calls: int = 0
        self.fast_path_calls: int = 0
        self.multiblock_calls: int = 0
        self.blocks_compressed: int = 0

    @classmethod
    def from_shard(
        cls,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> WeightResidentTxHasher:
        ablate_norm = "" if ablate in ("", "none") else ablate
        if ablate_norm not in VALID_ABLATIONS:
            raise ValueError(f"Unsupported ablation selector: {ablate!r}")
        resolved = discover_shard_path(shard_path)
        return cls(ErgoQwencoinWeights(resolved, ablate=ablate_norm))

    @property
    def ablate(self) -> str:
        return self.weights.ablate

    def stats(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "fast_path_calls": self.fast_path_calls,
            "multiblock_calls": self.multiblock_calls,
            "blocks_compressed": self.blocks_compressed,
            "ablate": self.ablate,
            "in_weights": True,
        }

    def _compress_multiblock_in_weights(self, data: bytes) -> bytes:
        """Compress arbitrary-length input strictly via `iv` + `schedule`/`round`/`feed` tensors."""
        w = self.weights
        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        rem = len(padded) % 64
        pad_zeros = (56 - rem) if rem <= 56 else (64 + 56 - rem)
        padded.extend(b"\x00" * pad_zeros)
        padded.extend(struct.pack(">Q", bit_len))

        chain = w.iv.copy()
        num_blocks = len(padded) // 64
        u32_all = np.frombuffer(padded, dtype=">u4").reshape(num_blocks, 16)
        for blk_idx in range(num_blocks):
            w_bits = ((u32_all[blk_idx, :, None] >> _BIT_SHIFTS_U32[None, :]) & 1).astype(np.float32)
            words = [w_bits[t] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(w.schedule.run(w_in))
                work = w.round.run(np.concatenate([work, words[t], w._select[t]]))
            chain = w.feed.run(np.concatenate([chain, work]))

        self.blocks_compressed += num_blocks

        if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")

        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] > 0.5:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 strictly in safetensors weights (0..arbitrary bytes)."""
        self.calls += 1
        if len(data) <= self.weights.MAX_BYTES:
            self.fast_path_calls += 1
            self.blocks_compressed += (len(data) + 9 + 63) // 64
            return self.weights.sha256_bytes(data)
        self.multiblock_calls += 1
        return self._compress_multiblock_in_weights(data)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256d strictly in safetensors weights."""
        return self.sha256_bytes(self.sha256_bytes(data))

    def double_sha256_display_hex(self, data: bytes) -> str:
        """Reversed display-order SHA-256d hex (Bitcoin/Qwencoin TxID / WtxID convention)."""
        return self.double_sha256_bytes(data)[::-1].hex()

    def merkle_root_internal(self, leaves_internal: list[bytes]) -> bytes:
        """Compute Bitcoin/BIP-141 Merkle root (internal byte order) strictly in weights."""
        if not leaves_internal:
            return b"\x00" * 32
        for idx, leaf in enumerate(leaves_internal):
            if len(leaf) != 32:
                raise ValueError(f"Merkle leaf {idx} must be 32 bytes, got {len(leaf)}")
        level = list(leaves_internal)
        while len(level) > 1:
            if len(level) & 1:
                level.append(level[-1])
            nxt: list[bytes] = []
            for i in range(0, len(level), 2):
                nxt.append(self.double_sha256_bytes(level[i] + level[i + 1]))
            level = nxt
        return level[0]


# ---------------------------------------------------------------------------
# CompactSize VarInt & Minimal CScriptNum / BIP-34 Helpers
# ---------------------------------------------------------------------------


def encode_compact_size(n: int) -> bytes:
    """Encode non-negative integer as canonical Bitcoin CompactSize VarInt."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise TxCodecError(f"CompactSize requires non-negative int, got {n!r}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    if n <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + struct.pack("<Q", n)
    raise TxCodecError(f"CompactSize integer overflow: {n}")


def decode_compact_size(
    buf: bytes | bytearray | memoryview,
    offset: int = 0,
    *,
    strict_minimal: bool = True,
    max_value: int = MAX_COMPACT_SIZE,
) -> tuple[int, int]:
    """Decode Bitcoin CompactSize VarInt from `buf[offset:]` -> `(value, new_offset)`."""
    n = len(buf)
    if offset < 0 or offset >= n:
        raise TxCodecError(f"Truncated CompactSize at offset {offset} (len={n})")
    prefix = buf[offset]
    if prefix < 0xFD:
        val, next_off = prefix, offset + 1
    elif prefix == 0xFD:
        if offset + 3 > n:
            raise TxCodecError("Truncated 2-byte CompactSize")
        val = struct.unpack_from("<H", buf, offset + 1)[0]
        if strict_minimal and val < 0xFD:
            raise TxCodecError(f"Non-canonical CompactSize 0xfd encoding for {val}")
        next_off = offset + 3
    elif prefix == 0xFE:
        if offset + 5 > n:
            raise TxCodecError("Truncated 4-byte CompactSize")
        val = struct.unpack_from("<I", buf, offset + 1)[0]
        if strict_minimal and val < 0x10000:
            raise TxCodecError(f"Non-canonical CompactSize 0xfe encoding for {val}")
        next_off = offset + 5
    else:
        if offset + 9 > n:
            raise TxCodecError("Truncated 8-byte CompactSize")
        val = struct.unpack_from("<Q", buf, offset + 1)[0]
        if strict_minimal and val < 0x100000000:
            raise TxCodecError(f"Non-canonical CompactSize 0xff encoding for {val}")
        next_off = offset + 9
    if max_value >= 0 and val > max_value:
        raise TxCodecError(f"CompactSize value {val} exceeds limit {max_value}")
    return val, next_off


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


def decode_cscript_num(raw: bytes, *, require_minimal: bool = True, max_len: int = 8) -> int:
    """Decode little-endian signed CScriptNum with optional strict minimal-encoding check."""
    if len(raw) > max_len:
        raise ValueError(f"CScriptNum length {len(raw)} exceeds max {max_len}")
    if not raw:
        return 0
    if require_minimal:
        if (raw[-1] & 0x7F) == 0:
            if len(raw) <= 1 or (raw[-2] & 0x80) == 0:
                raise ValueError("Non-minimally encoded CScriptNum")
    neg = bool(raw[-1] & 0x80)
    mag = bytearray(raw)
    mag[-1] &= 0x7F
    val = int.from_bytes(mag, "little")
    return -val if neg else val


def encode_bip34_height(height: int) -> bytes:
    """Encode BIP-34 coinbase height prefix matching `CScript() << nHeight` in `validation.cpp`.

    - `height == 0` -> `OP_0` (`0x00`)
    - `1 <= height <= 16` -> `OP_1`..`OP_16` (`0x51`..`0x60`)
    - `height >= 17` -> minimal direct push (`<len><le_signed_cscriptnum>`)
    """
    if height < 0:
        raise ValueError(f"Block height must be non-negative, got {height}")
    if height == 0:
        return bytes([OP_0])
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    raw = encode_cscript_num(height)
    if len(raw) > 75:
        raise ValueError(f"BIP-34 height encoding too large: {len(raw)} bytes")
    return bytes([len(raw)]) + raw


def decode_bip34_height_prefix(script_sig: bytes) -> dict[str, Any]:
    """Parse the leading BIP-34 height push from a coinbase `scriptSig`."""
    if not script_sig:
        return {"valid": False, "minimal": False, "height": None, "prefix_len": 0, "error": "empty_scriptsig"}
    op = script_sig[0]
    if op == OP_0:
        return {"valid": True, "minimal": True, "height": 0, "prefix_len": 1, "error": None}
    if OP_1 <= op <= OP_16:
        return {"valid": True, "minimal": True, "height": op - 0x50, "prefix_len": 1, "error": None}
    if op == OP_1NEGATE:
        return {"valid": False, "minimal": True, "height": -1, "prefix_len": 1, "error": "negative_bip34_height"}
    if 1 <= op <= 75:
        if 1 + op > len(script_sig):
            return {
                "valid": False,
                "minimal": False,
                "height": None,
                "prefix_len": 0,
                "error": "truncated_bip34_push",
            }
        payload = script_sig[1 : 1 + op]
        if len(payload) > 8:
            return {
                "valid": False,
                "minimal": False,
                "height": None,
                "prefix_len": 1 + op,
                "error": "bip34_push_too_large",
            }
        try:
            height = decode_cscript_num(payload, require_minimal=True, max_len=8)
            is_minimal = True
        except ValueError:
            height = decode_cscript_num(payload, require_minimal=False, max_len=8)
            is_minimal = False
        if height < 0:
            return {
                "valid": False,
                "minimal": is_minimal,
                "height": height,
                "prefix_len": 1 + op,
                "error": "negative_bip34_height",
            }
        canonical = encode_bip34_height(height)
        matches_canonical = script_sig[: 1 + op] == canonical
        return {
            "valid": matches_canonical,
            "minimal": is_minimal and matches_canonical,
            "height": height,
            "prefix_len": 1 + op,
            "error": None if matches_canonical else "non_minimal_bip34_height_push",
        }
    return {
        "valid": False,
        "minimal": False,
        "height": None,
        "prefix_len": 0,
        "error": f"invalid_bip34_opcode:0x{op:02x}",
    }


def _push_data(data: bytes) -> bytes:
    """Minimal Bitcoin Script data push."""
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


# ---------------------------------------------------------------------------
# ScriptPubKey & Witness Classification (Legacy / BIP-141 / BIP-341 Taproot)
# ---------------------------------------------------------------------------


def classify_script_pubkey(script: bytes) -> dict[str, Any]:
    """Classify a Bitcoin/Qwencoin output `scriptPubKey` (Legacy, SegWit v0, Taproot v1, OP_RETURN)."""
    n = len(script)
    # BIP-141 SegWit v0 P2WPKH: OP_0 <20-byte hash>
    if n == 22 and script[0] == OP_0 and script[1] == 20:
        return {
            "type": "witness_v0_keyhash",
            "witness_version": 0,
            "program_hex": script[2:].hex(),
        }
    # BIP-141 SegWit v0 P2WSH: OP_0 <32-byte hash>
    if n == 34 and script[0] == OP_0 and script[1] == 32:
        return {
            "type": "witness_v0_scripthash",
            "witness_version": 0,
            "program_hex": script[2:].hex(),
        }
    # BIP-341 Taproot v1 P2TR: OP_1 <32-byte x-only pubkey>
    if n == 34 and script[0] == OP_1 and script[1] == 32:
        return {
            "type": "witness_v1_taproot",
            "witness_version": 1,
            "program_hex": script[2:].hex(),
            "xonly_pubkey_hex": script[2:].hex(),
        }
    # BIP-431 Pay-to-Anchor (P2A): OP_1 <0x4e73>
    if script == b"\x51\x02\x4e\x73":
        return {
            "type": "witness_v1_anchor",
            "witness_version": 1,
            "program_hex": "4e73",
        }
    # Future SegWit v1..v16 witness programs (2..40 bytes)
    if 4 <= n <= 42 and (script[0] == OP_0 or OP_1 <= script[0] <= OP_16) and script[1] == n - 2:
        witver = 0 if script[0] == OP_0 else (script[0] - 0x50)
        return {
            "type": "witness_unknown",
            "witness_version": witver,
            "program_hex": script[2:].hex(),
        }
    # Legacy P2PKH: OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG
    if n == 25 and script[:3] == bytes([OP_DUP, OP_HASH160, 20]) and script[23:] == bytes([OP_EQUALVERIFY, OP_CHECKSIG]):
        return {"type": "pubkeyhash", "hash160_hex": script[3:23].hex()}
    # Legacy P2SH: OP_HASH160 <20B> OP_EQUAL
    if n == 23 and script[:2] == bytes([OP_HASH160, 20]) and script[22] == OP_EQUAL:
        return {"type": "scripthash", "hash160_hex": script[2:22].hex()}
    # Legacy P2PK (compressed 33B or uncompressed 65B)
    if (
        (n == 35 and script[0] == 33 and script[1] in (0x02, 0x03) and script[34] == OP_CHECKSIG)
        or (n == 67 and script[0] == 65 and script[1] == 0x04 and script[66] == OP_CHECKSIG)
    ):
        return {"type": "pubkey", "pubkey_hex": script[1:-1].hex()}
    # OP_RETURN (including BIP-141 SegWit witness commitment)
    if n >= 1 and script[0] == OP_RETURN:
        info: dict[str, Any] = {"type": "nulldata", "is_witness_commitment": False}
        if n >= 38 and script[:6] == SEGWIT_COMMITMENT_HEADER:
            info["is_witness_commitment"] = True
            info["witness_commitment_hex"] = script[6:38].hex()
            if n > 38:
                info["extra_bytes_hex"] = script[38:].hex()
        return info
    return {"type": "nonstandard"}


def classify_witness_stack(witness: tuple[bytes, ...], *, is_coinbase: bool = False) -> dict[str, Any]:
    """Inspect a BIP-141 / BIP-341 witness stack (coinbase nonce, P2WPKH, Taproot key/script path)."""
    if not witness:
        return {"kind": "empty", "item_count": 0}
    if is_coinbase:
        if len(witness) == 1 and len(witness[0]) == 32:
            return {
                "kind": "coinbase_witness_reserved_value",
                "item_count": 1,
                "reserved_value_hex": witness[0].hex(),
            }
        return {"kind": "coinbase_witness_nonstandard", "item_count": len(witness)}

    items = list(witness)
    has_annex = False
    annex_bytes = 0
    # BIP-341 Taproot annex rule: if >= 2 elements and last element starts with 0x50
    if len(items) >= 2 and len(items[-1]) > 0 and items[-1][0] == TAPROOT_ANNEX_PREFIX:
        has_annex = True
        annex_bytes = len(items[-1])
        items = items[:-1]

    # Taproot key-path spend: 1 Schnorr signature (64B SIGHASH_DEFAULT or 65B explicit non-zero sighash)
    if len(items) == 1 and (
        len(items[0]) == 64 or (len(items[0]) == 65 and items[0][-1] != 0x00)
    ):
        return {
            "kind": "taproot_keypath",
            "item_count": len(witness),
            "sig_bytes": len(items[0]),
            "sighash_type": "SIGHASH_DEFAULT" if len(items[0]) == 64 else f"0x{items[0][-1]:02x}",
            "has_annex": has_annex,
            "annex_bytes": annex_bytes,
        }

    # SegWit v0 P2WPKH: [DER sig (+sighash), 33-byte compressed pubkey]
    if (
        not has_annex
        and len(items) == 2
        and len(items[1]) == 33
        and items[1][0] in (0x02, 0x03)
        and 8 <= len(items[0]) <= 73
        and items[0][0] == 0x30
    ):
        return {
            "kind": "segwit_v0_p2wpkh",
            "item_count": 2,
            "sig_bytes": len(items[0]),
            "pubkey_hex": items[1].hex(),
        }

    # Taproot script-path spend: [..., tapscript, control_block]
    if len(items) >= 2:
        cb = items[-1]
        if (
            len(cb) >= TAPROOT_CONTROL_BASE_SIZE
            and (len(cb) - TAPROOT_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE == 0
        ):
            merkle_depth = (len(cb) - TAPROOT_CONTROL_BASE_SIZE) // TAPROOT_CONTROL_NODE_SIZE
            if merkle_depth <= TAPROOT_CONTROL_MAX_NODES:
                leaf_version = cb[0] & 0xFE
                parity = cb[0] & 0x01
                return {
                    "kind": "taproot_scriptpath",
                    "item_count": len(witness),
                    "leaf_version": f"0x{leaf_version:02x}",
                    "output_key_parity": parity,
                    "internal_pubkey_hex": cb[1:33].hex(),
                    "merkle_depth": merkle_depth,
                    "tapscript_bytes": len(items[-2]),
                    "script_args_count": len(items) - 2,
                    "has_annex": has_annex,
                    "annex_bytes": annex_bytes,
                }

    return {
        "kind": "segwit_script_witness",
        "item_count": len(witness),
        "has_annex": has_annex,
    }


# ---------------------------------------------------------------------------
# Transaction Dataclasses, Parser, Serializer & Weight / VSize Engine
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TxInput:
    """Bitcoin/Qwencoin transaction input with optional BIP-141/BIP-341 witness stack."""

    prev_txid: bytes  # 32 bytes internal byte order
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if len(self.prev_txid) != 32:
            raise TxCodecError(f"prev_txid must be 32 bytes, got {len(self.prev_txid)}")
        if not (0 <= self.prev_vout <= 0xFFFFFFFF):
            raise TxCodecError(f"prev_vout out of uint32 range: {self.prev_vout}")
        if not (0 <= self.sequence <= 0xFFFFFFFF):
            raise TxCodecError(f"sequence out of uint32 range: {self.sequence}")

    @property
    def prev_txid_display(self) -> str:
        return self.prev_txid[::-1].hex()

    @property
    def is_coinbase_outpoint(self) -> bool:
        return self.prev_txid == COINBASE_PREV_TXID and self.prev_vout == COINBASE_PREV_VOUT


@dataclass(frozen=True)
class TxOutput:
    """Bitcoin/Qwencoin transaction output."""

    value: int  # satoshis (non-negative int64)
    script_pubkey: bytes

    def __post_init__(self) -> None:
        if not (0 <= self.value <= 0x7FFFFFFFFFFFFFFF):
            raise TxCodecError(f"Output value out of valid non-negative int64 range: {self.value}")


@dataclass(frozen=True)
class Transaction:
    """Full Bitcoin/Qwencoin Legacy, BIP-141 SegWit, and BIP-341 Taproot transaction."""

    version: int
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    locktime: int

    def __post_init__(self) -> None:
        if not (-(1 << 31) <= self.version <= (1 << 31) - 1):
            raise TxCodecError(f"Transaction version out of int32 range: {self.version}")
        if not self.inputs:
            raise TxCodecError("Transaction must have at least one input")
        if not self.outputs:
            raise TxCodecError("Transaction must have at least one output")
        if not (0 <= self.locktime <= 0xFFFFFFFF):
            raise TxCodecError(f"nLockTime out of uint32 range: {self.locktime}")

    @property
    def has_witness(self) -> bool:
        return any(len(inp.witness) > 0 for inp in self.inputs)

    @property
    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].is_coinbase_outpoint

    @property
    def total_output_sats(self) -> int:
        return sum(o.value for o in self.outputs)

    def serialize_stripped(self) -> bytes:
        """Serialize legacy/base transaction bytes (no marker, flag, or witness) for `txid`."""
        out = bytearray()
        out.extend(struct.pack("<i", self.version))
        out.extend(encode_compact_size(len(self.inputs)))
        for inp in self.inputs:
            out.extend(inp.prev_txid)
            out.extend(struct.pack("<I", inp.prev_vout))
            out.extend(encode_compact_size(len(inp.script_sig)))
            out.extend(inp.script_sig)
            out.extend(struct.pack("<I", inp.sequence))
        out.extend(encode_compact_size(len(self.outputs)))
        for o in self.outputs:
            out.extend(struct.pack("<q", o.value))
            out.extend(encode_compact_size(len(o.script_pubkey)))
            out.extend(o.script_pubkey)
        out.extend(struct.pack("<I", self.locktime))
        return bytes(out)

    def serialize(self, *, include_witness: bool | None = None) -> bytes:
        """Serialize full BIP-144 wire bytes (SegWit marker+flag+witness when present)."""
        use_witness = self.has_witness if include_witness is None else bool(include_witness)
        if not use_witness:
            return self.serialize_stripped()
        out = bytearray()
        out.extend(struct.pack("<i", self.version))
        out.append(SEGWIT_MARKER)
        out.append(SEGWIT_FLAG)
        out.extend(encode_compact_size(len(self.inputs)))
        for inp in self.inputs:
            out.extend(inp.prev_txid)
            out.extend(struct.pack("<I", inp.prev_vout))
            out.extend(encode_compact_size(len(inp.script_sig)))
            out.extend(inp.script_sig)
            out.extend(struct.pack("<I", inp.sequence))
        out.extend(encode_compact_size(len(self.outputs)))
        for o in self.outputs:
            out.extend(struct.pack("<q", o.value))
            out.extend(encode_compact_size(len(o.script_pubkey)))
            out.extend(o.script_pubkey)
        for inp in self.inputs:
            out.extend(encode_compact_size(len(inp.witness)))
            for item in inp.witness:
                out.extend(encode_compact_size(len(item)))
                out.extend(item)
        out.extend(struct.pack("<I", self.locktime))
        return bytes(out)

    def size_metrics(self) -> dict[str, int | bool]:
        """Exact BIP-141 size, weight (`base*3 + total`), and `vsize` (`ceil(weight/4)`)."""
        base_size = len(self.serialize_stripped())
        total_size = len(self.serialize())
        witness_size = total_size - base_size
        weight_units = base_size * 3 + total_size
        vsize = (weight_units + 3) // 4
        return {
            "base_size": base_size,
            "total_size": total_size,
            "witness_size": witness_size,
            "weight_units": weight_units,
            "vsize": vsize,
            "witness_discount_bytes": total_size - vsize,
            "is_bip54_64b_banned": base_size == BIP54_FORBIDDEN_STRIPPED_SIZE,
        }

    def txid_bytes(self, hasher: WeightResidentTxHasher) -> bytes:
        """Internal-order 32-byte TxID strictly via weight-resident SHA-256d."""
        return hasher.double_sha256_bytes(self.serialize_stripped())

    def txid(self, hasher: WeightResidentTxHasher) -> str:
        """Reversed display-order 64-hex-char TxID strictly via weight-resident SHA-256d."""
        return self.txid_bytes(hasher)[::-1].hex()

    def wtxid_bytes(self, hasher: WeightResidentTxHasher) -> bytes:
        """Internal-order 32-byte WtxID strictly via weight-resident SHA-256d."""
        if not self.has_witness:
            return self.txid_bytes(hasher)
        return hasher.double_sha256_bytes(self.serialize())

    def wtxid(self, hasher: WeightResidentTxHasher) -> str:
        """Reversed display-order 64-hex-char WtxID strictly via weight-resident SHA-256d."""
        return self.wtxid_bytes(hasher)[::-1].hex()

    def ids(self, hasher: WeightResidentTxHasher) -> tuple[str, str]:
        """Compute `(txid, wtxid)` in display hex strictly in weights without duplicate hashing."""
        txid_hex = self.txid(hasher)
        if not self.has_witness:
            return txid_hex, txid_hex
        return txid_hex, self.wtxid(hasher)

    def find_witness_commitment(self) -> tuple[int, bytes, TxOutput] | None:
        """BIP-141 witness commitment scan (last matching output index wins)."""
        for idx in range(len(self.outputs) - 1, -1, -1):
            spk = self.outputs[idx].script_pubkey
            if len(spk) >= 38 and spk[:6] == SEGWIT_COMMITMENT_HEADER:
                return idx, spk[6:38], self.outputs[idx]
        return None


def parse_transaction(
    raw_or_hex: bytes | bytearray | memoryview | str,
    *,
    strict_bip144: bool = True,
    strict_compact_size: bool = True,
) -> Transaction:
    """Parse raw Bitcoin/Qwencoin Legacy, BIP-141 SegWit, or BIP-341 Taproot transaction."""
    if isinstance(raw_or_hex, str):
        cleaned = "".join(raw_or_hex.split())
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise TxCodecError(f"Invalid transaction hex: {exc}") from exc
    else:
        raw = bytes(raw_or_hex)

    n = len(raw)
    if n < 10:
        raise TxCodecError(f"Transaction too short: {n} bytes")

    pos = 0
    version = struct.unpack_from("<i", raw, pos)[0]
    pos += 4

    first_count, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
    has_witness = False
    if first_count == 0:
        if pos >= n:
            raise TxCodecError("Truncated SegWit flag byte")
        flag = raw[pos]
        pos += 1
        if flag != SEGWIT_FLAG:
            raise TxCodecError(f"Unsupported or invalid SegWit flag: 0x{flag:02x}")
        has_witness = True
        vin_count, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
        if vin_count == 0:
            raise TxCodecError("SegWit transaction has zero inputs")
    else:
        vin_count = first_count

    inputs_raw: list[tuple[bytes, int, bytes, int]] = []
    for _ in range(vin_count):
        if pos + 36 > n:
            raise TxCodecError("Truncated transaction input outpoint")
        prev_txid = raw[pos : pos + 32]
        pos += 32
        prev_vout = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        script_len, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
        if pos + script_len + 4 > n:
            raise TxCodecError("Truncated transaction input scriptSig or nSequence")
        script_sig = raw[pos : pos + script_len]
        pos += script_len
        sequence = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        inputs_raw.append((prev_txid, prev_vout, script_sig, sequence))

    vout_count, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
    if vout_count == 0:
        raise TxCodecError("Transaction must have at least one output")

    outputs: list[TxOutput] = []
    for _ in range(vout_count):
        if pos + 8 > n:
            raise TxCodecError("Truncated transaction output value")
        value = struct.unpack_from("<q", raw, pos)[0]
        pos += 8
        if value < 0:
            raise TxCodecError(f"Negative transaction output value: {value}")
        spk_len, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
        if pos + spk_len > n:
            raise TxCodecError("Truncated transaction output scriptPubKey")
        spk = raw[pos : pos + spk_len]
        pos += spk_len
        outputs.append(TxOutput(value=value, script_pubkey=spk))

    witnesses: list[tuple[bytes, ...]] = [() for _ in range(vin_count)]
    if has_witness:
        any_non_empty = False
        for idx in range(vin_count):
            stack_count, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
            items: list[bytes] = []
            for _ in range(stack_count):
                item_len, pos = decode_compact_size(raw, pos, strict_minimal=strict_compact_size)
                if pos + item_len > n:
                    raise TxCodecError("Truncated witness stack element")
                items.append(raw[pos : pos + item_len])
                pos += item_len
            if items:
                any_non_empty = True
            witnesses[idx] = tuple(items)
        if strict_bip144 and not any_non_empty:
            raise TxCodecError("Superfluous BIP-144 SegWit marker/flag with empty witness stacks")

    if pos + 4 != n:
        if pos + 4 > n:
            raise TxCodecError("Truncated transaction nLockTime")
        raise TxCodecError(f"Trailing bytes in transaction: parsed {pos + 4} of {n} bytes")

    locktime = struct.unpack_from("<I", raw, pos)[0]

    inputs = tuple(
        TxInput(prev_txid=ptx, prev_vout=pv, script_sig=ss, sequence=seq, witness=wit)
        for (ptx, pv, ss, seq), wit in zip(inputs_raw, witnesses)
    )
    return Transaction(version=version, inputs=inputs, outputs=tuple(outputs), locktime=locktime)


# ---------------------------------------------------------------------------
# Strict BIP-54 + BIP-34 + BIP-141 Coinbase Validator & Builder
# ---------------------------------------------------------------------------


def build_bip54_coinbase(
    *,
    height: int,
    payout_sats: int,
    payout_script: bytes,
    hasher: WeightResidentTxHasher | None = None,
    block_wtxids_display: list[str] | None = None,
    witness_merkle_root_internal: bytes | None = None,
    witness_reserved_value: bytes = SEGWIT_WITNESS_RESERVED_VALUE,
    include_witness_commitment: bool = True,
    extra_tag: bytes = b"/Ergo-Qwencoin-BIP54/",
    version: int = 2,
) -> Transaction:
    """Construct a strictly valid BIP-54 + BIP-34 + BIP-141 coinbase transaction.

    Enforces:
      - `nLockTime = height - 1` (for `height >= 1`)
      - `nSequence = 0xFFFFFFFE`
      - BIP-34 minimal height push at byte 0 of `scriptSig` (`2 <= len <= 100`)
      - Stripped transaction size != 64 bytes
      - BIP-141 witness commitment output (`OP_RETURN 0x24 aa21a9ed <32B>`) + 32-byte
        witness nonce stack computed strictly in weights when `include_witness_commitment=True`.
    """
    if height < 1:
        raise ValueError(f"BIP-54 coinbase height must be >= 1, got {height}")
    if len(witness_reserved_value) != 32:
        raise ValueError(f"witness_reserved_value must be 32 bytes, got {len(witness_reserved_value)}")
    if not payout_script:
        raise ValueError("payout_script must be non-empty")

    bip34 = encode_bip34_height(height)
    tag_push = _push_data(extra_tag) if extra_tag else b""
    script_sig = bip34 + tag_push
    if len(script_sig) < COINBASE_SCRIPTSIG_MIN:
        script_sig += b"\x00" * (COINBASE_SCRIPTSIG_MIN - len(script_sig))
    if len(script_sig) > COINBASE_SCRIPTSIG_MAX:
        raise ValueError(f"Coinbase scriptSig length {len(script_sig)} exceeds 100 bytes")

    outputs: list[TxOutput] = [TxOutput(value=payout_sats, script_pubkey=payout_script)]
    witness: tuple[bytes, ...] = ()

    if include_witness_commitment:
        if hasher is None:
            raise ValueError("WeightResidentTxHasher required to compute BIP-141 witness commitment")
        if witness_merkle_root_internal is None:
            leaves = [b"\x00" * 32]
            for wtxid_hex in (block_wtxids_display or []):
                leaves.append(bytes.fromhex(wtxid_hex)[::-1])
            wroot = hasher.merkle_root_internal(leaves)
        else:
            if len(witness_merkle_root_internal) != 32:
                raise ValueError("witness_merkle_root_internal must be 32 bytes")
            wroot = witness_merkle_root_internal
        commitment = hasher.double_sha256_bytes(wroot + witness_reserved_value)
        outputs.append(TxOutput(value=0, script_pubkey=SEGWIT_COMMITMENT_HEADER + commitment))
        witness = (witness_reserved_value,)

    tx = Transaction(
        version=version,
        inputs=(
            TxInput(
                prev_txid=COINBASE_PREV_TXID,
                prev_vout=COINBASE_PREV_VOUT,
                script_sig=script_sig,
                sequence=BIP54_COINBASE_SEQUENCE,
                witness=witness,
            ),
        ),
        outputs=tuple(outputs),
        locktime=height - 1,
    )
    if len(tx.serialize_stripped()) == BIP54_FORBIDDEN_STRIPPED_SIZE:
        # Pad scriptSig by 1 byte if stripped length lands on the BIP-54 forbidden 64-byte size.
        padded_sig = script_sig + b"\x00"
        tx = Transaction(
            version=version,
            inputs=(
                TxInput(
                    prev_txid=COINBASE_PREV_TXID,
                    prev_vout=COINBASE_PREV_VOUT,
                    script_sig=padded_sig,
                    sequence=BIP54_COINBASE_SEQUENCE,
                    witness=witness,
                ),
            ),
            outputs=tuple(outputs),
            locktime=height - 1,
        )
    return tx


def audit_bip54_coinbase(
    tx_or_raw: Transaction | bytes | str,
    *,
    height: int,
    hasher: WeightResidentTxHasher,
    require_witness_commitment: bool = True,
    expected_witness_merkle_root_hex: str | None = None,
    block_wtxids_display: list[str] | None = None,
    expected_witness_commitment_hex: str | None = None,
) -> dict[str, Any]:
    """Strictly validate a coinbase transaction under BIP-54, BIP-34, and BIP-141.

    Checks enforced:
      1. Exact coinbase input structure (`vin == 1`, null prevout `00*32:0xffffffff`).
      2. Consensus `scriptSig` bounds (`2 <= len <= 100`) and non-overflowing outputs (`<= MAX_MONEY`).
      3. BIP-54 `nLockTime == height - 1` (`height >= 1`).
      4. BIP-54 `nSequence == 0xFFFFFFFE`.
      5. BIP-54 64-byte stripped transaction ban (`base_size != 64`).
      6. BIP-34 canonical minimal `CScript() << height` push at byte 0 of `scriptSig`.
      7. BIP-141 SegWit witness commitment output (`OP_RETURN 0x24 aa21a9ed <32B>`),
         exact 1-element 32-byte witness reserved value stack, and (when witness Merkle root
         or `block_wtxids_display` is provided) weight-resident commitment hash verification.
    """
    tx = tx_or_raw if isinstance(tx_or_raw, Transaction) else parse_transaction(tx_or_raw)
    metrics = tx.size_metrics()
    txid_hex, wtxid_hex = tx.ids(hasher)

    errors: list[str] = []
    warnings: list[str] = []

    # 1. Structure
    is_cb_struct = len(tx.inputs) == 1 and tx.inputs[0].is_coinbase_outpoint
    if not is_cb_struct:
        errors.append("not_coinbase_structure: must have exactly 1 input with null outpoint 00*32:ffffffff")

    inp0 = tx.inputs[0]
    sig_len = len(inp0.script_sig)
    scriptsig_size_ok = COINBASE_SCRIPTSIG_MIN <= sig_len <= COINBASE_SCRIPTSIG_MAX
    if not scriptsig_size_ok:
        errors.append(f"invalid_coinbase_scriptsig_size:{sig_len} (must be in 2..100)")

    total_out = tx.total_output_sats
    money_ok = 0 <= total_out <= MAX_MONEY_SATS
    if not money_ok:
        errors.append(f"output_value_exceeds_max_money:{total_out}")

    # 2. BIP-54 nLockTime == height - 1
    expected_locktime = height - 1 if 1 <= height <= LOCKTIME_THRESHOLD else None
    if height < 1:
        locktime_ok = False
        errors.append(f"bip54_invalid_height:{height} (must be >= 1 for nLockTime == height - 1)")
    elif height > LOCKTIME_THRESHOLD:
        locktime_ok = False
        errors.append(f"bip54_height_exceeds_locktime_threshold:{height} > {LOCKTIME_THRESHOLD}")
    else:
        locktime_ok = tx.locktime == expected_locktime
        if not locktime_ok:
            errors.append(f"bip54_locktime_mismatch: got {tx.locktime}, expected {expected_locktime}")

    # 3. BIP-54 nSequence == 0xFFFFFFFE
    sequence_ok = inp0.sequence == BIP54_COINBASE_SEQUENCE
    if not sequence_ok:
        errors.append(
            f"bip54_sequence_mismatch: got 0x{inp0.sequence:08x}, expected 0x{BIP54_COINBASE_SEQUENCE:08x}"
        )

    # 4. BIP-54 64-byte stripped tx ban
    not_64b = not bool(metrics["is_bip54_64b_banned"])
    if not not_64b:
        errors.append("bip54_forbidden_64_byte_stripped_tx")

    # 5. BIP-34 minimal height push at byte 0 of scriptSig
    bip34_info = decode_bip34_height_prefix(inp0.script_sig)
    bip34_ok = bool(bip34_info["valid"] and bip34_info["minimal"] and bip34_info["height"] == height)
    if not bip34_ok:
        if bip34_info["error"]:
            errors.append(f"bip34_height_error:{bip34_info['error']}")
        elif bip34_info["height"] != height:
            errors.append(f"bip34_height_mismatch: got {bip34_info['height']}, expected {height}")
        else:
            errors.append("bip34_height_non_minimal")

    # 6. BIP-141 SegWit witness commitment & witness nonce verification
    found_comm = tx.find_witness_commitment()
    commitment_idx: int | None = None
    commitment_hash: bytes | None = None
    commitment_out_sats: int | None = None
    witness_nonce: bytes | None = None
    computed_commitment_hex: str | None = None
    commitment_struct_ok = True
    witness_nonce_ok = True
    commitment_hash_verified: bool | None = None

    if found_comm is None:
        if require_witness_commitment:
            commitment_struct_ok = False
            witness_nonce_ok = False
            errors.append("bip141_missing_witness_commitment_output")
        else:
            if tx.has_witness:
                warnings.append("coinbase_has_witness_without_commitment_output")
    else:
        commitment_idx, commitment_hash, commitment_out = found_comm
        commitment_out_sats = commitment_out.value
        if commitment_out_sats != 0:
            warnings.append(f"witness_commitment_output_nonzero_value:{commitment_out_sats}")

        if len(inp0.witness) != 1 or len(inp0.witness[0]) != 32:
            witness_nonce_ok = False
            errors.append(
                f"bip141_invalid_coinbase_witness_nonce: stack_len={len(inp0.witness)}, "
                f"item0_len={len(inp0.witness[0]) if inp0.witness else 0} (expected 1 item of 32 bytes)"
            )
        else:
            witness_nonce = inp0.witness[0]

        if expected_witness_commitment_hex is not None:
            want_comm = expected_witness_commitment_hex.strip().lower()
            commitment_hash_verified = commitment_hash.hex() == want_comm
            if not commitment_hash_verified:
                errors.append(
                    f"bip141_witness_commitment_mismatch: got {commitment_hash.hex()}, expected {want_comm}"
                )

        if expected_witness_merkle_root_hex is not None or block_wtxids_display is not None:
            if witness_nonce is None:
                commitment_hash_verified = False
                errors.append("bip141_cannot_verify_commitment_without_32b_witness_nonce")
            else:
                if expected_witness_merkle_root_hex is not None:
                    wroot_internal = bytes.fromhex(expected_witness_merkle_root_hex.strip())[::-1]
                    if len(wroot_internal) != 32:
                        raise ValueError("expected_witness_merkle_root_hex must be 32 bytes (64 hex chars)")
                else:
                    leaves = [b"\x00" * 32]
                    for wtx in (block_wtxids_display or []):
                        leaves.append(bytes.fromhex(wtx.strip())[::-1])
                    wroot_internal = hasher.merkle_root_internal(leaves)
                computed_comm = hasher.double_sha256_bytes(wroot_internal + witness_nonce)
                computed_commitment_hex = computed_comm.hex()
                matches = computed_comm == commitment_hash
                commitment_hash_verified = (
                    matches if commitment_hash_verified is None else (commitment_hash_verified and matches)
                )
                if not matches:
                    errors.append(
                        f"bip141_witness_commitment_hash_mismatch: on_tx={commitment_hash.hex()}, "
                        f"computed={computed_commitment_hex}"
                    )

    valid = len(errors) == 0
    return {
        "valid": valid,
        "height": height,
        "txid": txid_hex,
        "wtxid": wtxid_hex,
        "coinbase_witness_tree_leaf": "00" * 32,
        "version": tx.version,
        "n_locktime": tx.locktime,
        "expected_locktime": expected_locktime,
        "n_sequence": f"0x{inp0.sequence:08x}",
        "expected_sequence": f"0x{BIP54_COINBASE_SEQUENCE:08x}",
        "decoded_bip34_height": bip34_info["height"],
        "scriptsig_len": sig_len,
        "total_output_sats": total_out,
        "witness_commitment_vout": commitment_idx,
        "witness_commitment_hex": commitment_hash.hex() if commitment_hash is not None else None,
        "witness_reserved_value_hex": witness_nonce.hex() if witness_nonce is not None else None,
        "computed_witness_commitment_hex": computed_commitment_hex,
        "metrics": metrics,
        "checks": {
            "is_coinbase_structure": is_cb_struct,
            "scriptsig_size_valid": scriptsig_size_ok,
            "money_range_valid": money_ok,
            "bip54_locktime_valid": locktime_ok,
            "bip54_sequence_valid": sequence_ok,
            "bip54_not_64_bytes": not_64b,
            "bip34_height_valid": bip34_ok,
            "segwit_commitment_present": found_comm is not None,
            "segwit_commitment_valid": commitment_struct_ok and witness_nonce_ok and (commitment_hash_verified is not False),
            "witness_nonce_valid": witness_nonce_ok,
            "witness_commitment_hash_verified": commitment_hash_verified,
        },
        "errors": errors,
        "warnings": warnings,
        "in_weights": True,
        "ablate": hasher.ablate,
    }


def decode_raw_tx_weights(
    raw_tx_hex: str | bytes,
    *,
    hasher: WeightResidentTxHasher,
    include_scripts: bool = True,
) -> dict[str, Any]:
    """Decode any Legacy/SegWit/Taproot raw transaction with weight-resident `txid`/`wtxid`."""
    tx = raw_tx_hex if isinstance(raw_tx_hex, Transaction) else parse_transaction(raw_tx_hex)
    txid_hex, wtxid_hex = tx.ids(hasher)
    metrics = tx.size_metrics()

    inputs_out: list[dict[str, Any]] = []
    for idx, inp in enumerate(tx.inputs):
        entry: dict[str, Any] = {
            "n": idx,
            "is_coinbase": inp.is_coinbase_outpoint,
            "prev_txid": inp.prev_txid_display,
            "prev_vout": inp.prev_vout,
            "sequence": inp.sequence,
            "sequence_hex": f"0x{inp.sequence:08x}",
            "script_sig_len": len(inp.script_sig),
            "witness_count": len(inp.witness),
            "witness_info": classify_witness_stack(inp.witness, is_coinbase=tx.is_coinbase),
        }
        if include_scripts:
            entry["script_sig_hex"] = inp.script_sig.hex()
            if inp.witness:
                entry["witness_hex"] = [w.hex() for w in inp.witness]
        inputs_out.append(entry)

    outputs_out: list[dict[str, Any]] = []
    for idx, o in enumerate(tx.outputs):
        sinfo = classify_script_pubkey(o.script_pubkey)
        entry = {
            "n": idx,
            "value_sats": o.value,
            "script_pubkey_len": len(o.script_pubkey),
            "script_type": sinfo["type"],
            "script_info": sinfo,
        }
        if include_scripts:
            entry["script_pubkey_hex"] = o.script_pubkey.hex()
        outputs_out.append(entry)

    return {
        "txid": txid_hex,
        "wtxid": wtxid_hex,
        "version": tx.version,
        "locktime": tx.locktime,
        "is_segwit": tx.has_witness,
        "is_coinbase": tx.is_coinbase,
        "vin_count": len(tx.inputs),
        "vout_count": len(tx.outputs),
        "total_output_sats": tx.total_output_sats,
        **metrics,
        "inputs": inputs_out,
        "outputs": outputs_out,
        "hasher_stats": hasher.stats(),
        "in_weights": True,
        "ablate": hasher.ablate,
    }


# ---------------------------------------------------------------------------
# Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>` Mid-Thought Tool Adapter
# ---------------------------------------------------------------------------

_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)

COMPACT_TX_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "decode_raw_tx_weights",
            "description": (
                "Decode raw Bitcoin/Qwencoin Legacy, BIP-141 SegWit, or BIP-341 Taproot transaction hex "
                "and compute exact weight_units, vsize, txid, and wtxid strictly inside neural safetensors weights."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "raw_tx_hex": {"type": "string", "description": "Hex-encoded raw transaction bytes"},
                    "include_scripts": {"type": "boolean", "description": "Include raw script/witness hex (default true)"},
                },
                "required": ["raw_tx_hex"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_bip54_coinbase",
            "description": (
                "Strictly audit a raw coinbase transaction for BIP-54 (nLockTime==height-1, nSequence==0xFFFFFFFE, "
                "no 64B stripped tx), BIP-34 height push, and BIP-141 SegWit witness commitment strictly in weights."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "raw_tx_hex": {"type": "string", "description": "Hex-encoded raw coinbase transaction"},
                    "height": {"type": "integer", "description": "Target block height (>= 1 for BIP-54)"},
                    "require_witness_commitment": {"type": "boolean", "description": "Require BIP-141 commitment (default true)"},
                    "expected_witness_merkle_root_hex": {"type": "string", "description": "Optional 64-hex display witness Merkle root"},
                    "block_wtxids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional non-coinbase block wtxids (display hex) to verify commitment in weights",
                    },
                    "expected_witness_commitment_hex": {"type": "string", "description": "Optional expected 32-byte commitment hex"},
                },
                "required": ["raw_tx_hex", "height"],
            },
        },
    },
]


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[idx : pos + 1])
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_tool_calls(text: str) -> list[dict[str, Any]]:
    """Parse Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    out: list[dict[str, Any]] = []
    pos = 0
    while True:
        s = text.find("<ctrl3>", pos)
        if s < 0:
            break
        body_start = s + len("<ctrl3>")
        obj, after = _extract_balanced_json(text, body_start)
        e = text.find("<ctrl4>", after if obj is not None else body_start)
        if e < 0:
            break
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            out.append({"name": str(obj["name"]), "arguments": args if isinstance(args, dict) else {}, "dialect": "ergo"})
        pos = e + len("<ctrl4>")
    return out


def parse_qwen_tool_calls(text: str) -> list[dict[str, Any]]:
    """Parse Qwen `<tool_call>` blocks (both JSON and XML `<function=...>` formats)."""
    out: list[dict[str, Any]] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                k = pm.group(1).strip()
                raw_v = pm.group(2).strip("\n")
                try:
                    args[k] = json.loads(raw_v)
                except json.JSONDecodeError:
                    args[k] = raw_v
            out.append({"name": name, "arguments": args, "dialect": "qwen_xml"})
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            out.append(
                {
                    "name": str(obj["name"]),
                    "arguments": args if isinstance(args, dict) else {},
                    "dialect": "qwen_json",
                }
            )
    return out


class CompactTxToolAdapter:
    """Mid-thought tool adapter for Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` dialects."""

    def __init__(self, hasher: WeightResidentTxHasher):
        self.hasher = hasher

    @classmethod
    def from_shard(cls, shard_path: Path | str | None = None, *, ablate: str = "") -> CompactTxToolAdapter:
        return cls(WeightResidentTxHasher.from_shard(shard_path, ablate=ablate))

    def execute_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "decode_raw_tx_weights":
                raw_hex = str(args.get("raw_tx_hex") or args.get("tx_hex") or "").strip()
                if not raw_hex:
                    return {"ok": False, "tool": name, "error": "missing_raw_tx_hex"}
                include_scripts = bool(args.get("include_scripts", True))
                decoded = decode_raw_tx_weights(raw_hex, hasher=self.hasher, include_scripts=include_scripts)
                return {"ok": True, "tool": name, "access": "read_only", **decoded}

            if name == "audit_bip54_coinbase":
                raw_hex = str(args.get("raw_tx_hex") or args.get("tx_hex") or "").strip()
                if not raw_hex:
                    return {"ok": False, "tool": name, "error": "missing_raw_tx_hex"}
                if "height" not in args or args["height"] is None:
                    return {"ok": False, "tool": name, "error": "missing_height"}
                height = int(args["height"])
                req_wc = bool(args.get("require_witness_commitment", True))
                exp_wroot = args.get("expected_witness_merkle_root_hex")
                block_wtxids = args.get("block_wtxids")
                exp_comm = args.get("expected_witness_commitment_hex")
                audit = audit_bip54_coinbase(
                    raw_hex,
                    height=height,
                    hasher=self.hasher,
                    require_witness_commitment=req_wc,
                    expected_witness_merkle_root_hex=str(exp_wroot) if exp_wroot else None,
                    block_wtxids_display=[str(x) for x in block_wtxids] if block_wtxids is not None else None,
                    expected_witness_commitment_hex=str(exp_comm) if exp_comm else None,
                )
                return {"ok": True, "tool": name, "access": "read_only", **audit}

            return {"ok": False, "tool": name, "error": f"unknown_tool:{name}"}
        except (TxCodecError, ValueError) as exc:
            return {"ok": False, "tool": name, "error": str(exc), "in_weights": True}

    def handle_ergo_text(self, assistant_text: str, *, inline: bool = False) -> tuple[list[dict[str, Any]], str]:
        """Parse and execute Ergo `<ctrl3>..<ctrl4>` calls and return formatted Ergo response."""
        calls = parse_ergo_tool_calls(assistant_text)
        results = [{"name": c["name"], "dialect": c["dialect"], "response": self.execute_tool(c["name"], c["arguments"])} for c in calls]
        if inline:
            formatted = "".join(
                f"<ctrl5>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl6>"
                for r in results
            )
        else:
            formatted = "".join(
                f"CodeExecutor<ctrl0>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl100>"
                for r in results
            )
        return results, formatted

    def handle_qwen_text(self, assistant_text: str) -> tuple[list[dict[str, Any]], str]:
        """Parse and execute Qwen `<tool_call>` calls and return `<tool_response>` output."""
        calls = parse_qwen_tool_calls(assistant_text)
        results = [{"name": c["name"], "dialect": c["dialect"], "response": self.execute_tool(c["name"], c["arguments"])} for c in calls]
        formatted = "".join(
            f"<tool_response>\n{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}\n</tool_response>"
            for r in results
        )
        return results, formatted

    def handle_mid_thought(self, assistant_text: str, *, ergo_inline: bool = True) -> dict[str, Any]:
        """Auto-dispatch Ergo `<ctrl3>..<ctrl4>` and/or Qwen `<tool_call>` calls in mid-thought text."""
        ergo_results, ergo_formatted = self.handle_ergo_text(assistant_text, inline=ergo_inline)
        qwen_results, qwen_formatted = self.handle_qwen_text(assistant_text)
        return {
            "ergo_count": len(ergo_results),
            "qwen_count": len(qwen_results),
            "ergo_results": ergo_results,
            "qwen_results": qwen_results,
            "ergo_formatted": ergo_formatted,
            "qwen_formatted": qwen_formatted,
        }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _build_cli() -> argparse.ArgumentParser:
    top_common = argparse.ArgumentParser(add_help=False)
    top_common.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    top_common.add_argument(
        "--ablate",
        type=str,
        default="",
        choices=["", "none", "all", "pad", "schedule", "round", "feed"],
        help="Optional weight-circuit ablation selector (e.g. --ablate=feed)",
    )

    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("--shard", type=str, default=argparse.SUPPRESS, help="Path to model-qwencoin-circuits.safetensors")
    sub_common.add_argument(
        "--ablate",
        type=str,
        default=argparse.SUPPRESS,
        choices=["", "none", "all", "pad", "schedule", "round", "feed"],
        help="Optional weight-circuit ablation selector (e.g. --ablate=feed)",
    )

    p = argparse.ArgumentParser(
        prog="compact_tx_codec.py",
        description="Pure-stdlib Legacy/SegWit/Taproot tx codec + BIP-54 coinbase validator (zero hashlib)",
        parents=[top_common],
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_dec = sub.add_parser("decode", parents=[sub_common], help="Decode raw tx hex with weight-resident txid/wtxid")
    p_dec.add_argument("--hex", required=True, help="Raw transaction hex")
    p_dec.add_argument("--no-scripts", action="store_true", help="Omit raw script/witness hex in JSON output")

    p_aud = sub.add_parser("audit-coinbase", parents=[sub_common], help="Audit raw coinbase tx against BIP-54/34/141")
    p_aud.add_argument("--hex", required=True, help="Raw coinbase transaction hex")
    p_aud.add_argument("--height", type=int, required=True, help="Block height (>= 1 for BIP-54)")
    p_aud.add_argument("--no-require-witness-commitment", action="store_true")
    p_aud.add_argument("--witness-merkle-root", default=None, help="Optional 64-hex display witness Merkle root")
    p_aud.add_argument("--witness-commitment", default=None, help="Optional expected 32-byte commitment hex")
    p_aud.add_argument("--block-wtxid", action="append", default=None, help="Non-coinbase block wtxid (repeatable)")

    p_mt = sub.add_parser("mid-thought", parents=[sub_common], help="Execute Ergo <ctrl3> or Qwen <tool_call> snippet")
    p_mt.add_argument("--text", required=True, help="Assistant text containing tool call(s)")
    p_mt.add_argument("--ergo-turn", action="store_true", help="Format Ergo output as CodeExecutor<ctrl0>...<ctrl100>")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    ns = parser.parse_args(argv)
    ablate = "" if ns.ablate in ("", "none") else ns.ablate
    hasher = WeightResidentTxHasher.from_shard(ns.shard, ablate=ablate)

    if ns.cmd == "decode":
        res = decode_raw_tx_weights(ns.hex, hasher=hasher, include_scripts=not ns.no_scripts)
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "audit-coinbase":
        res = audit_bip54_coinbase(
            ns.hex,
            height=ns.height,
            hasher=hasher,
            require_witness_commitment=not ns.no_require_witness_commitment,
            expected_witness_merkle_root_hex=ns.witness_merkle_root,
            block_wtxids_display=ns.block_wtxid,
            expected_witness_commitment_hex=ns.witness_commitment,
        )
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if ns.cmd == "mid-thought":
        adapter = CompactTxToolAdapter(hasher)
        res = adapter.handle_mid_thought(ns.text, ergo_inline=not ns.ergo_turn)
        print(json.dumps(res, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
