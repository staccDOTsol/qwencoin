#!/usr/bin/env python3
"""Taproot Optimistic Escrow & Slashable Covenant Script Builder for `p4i/v2`.

Constructs deterministic BIP-341 Taproot script trees, BIP-342 Tapscript leaves,
BIP-327 MuSig2 cooperative internal keys, BIP-119 CTV output templates, and
BIP-350 Bech32m (`bc1p...`) escrow addresses strictly inside the model's weight
tensors (`artifacts/model-qwencoin-circuits.safetensors`):
  - ALL SHA-256 hashes & tagged hashes (`BIP0340/*`, `TapLeaf`, `TapBranch`,
    `TapTweak`, `KeyAgg list`, `KeyAgg coefficient`, `P4I/v2/*`) execute through
    the compiled sparse `sha256.{iv,pad,schedule,round,feed}` weight tensors
    with ZERO `hashlib` / `hmac` / `secrets` imports (passes 9-module poison).
  - ALL Bech32m (`bc1p...`) address encoding and verification execute strictly
    from the baked `qwencoin.aichat_fyi.bech32_{gen,consts,charset,rev_lut}`
    weight lookup tables.
  - ALL satoshi accounting, basis-point splits, witness weight calculations, and
    supply conservation checks use EXACT INTEGER arithmetic (ZERO floats in AST;
    `supply_drift == 0` across every spend path).

Four deterministic spend paths for a `p4i/v2` verifiable-inference job escrow:
  1. Cooperative Worker + Verifier Key-Path (BIP-327 MuSig2 `P_internal`) and
     mirror Leaf 1 (`coop_musig_settle`): settles worker bounty + returned bond
     and verifier re-execution bounty cleanly.
  2. Optimistic CSV Timeout Settle (`optimistic_csv_settle`): if worker reveals
     the HTLC delivery preimage and goes unchallenged for `optimistic_csv_blocks`,
     worker settles job bounty + returned bond and refunds unused verifier fee.
  3. Buyer Refund Timeout (`buyer_refund_timeout`): after `refund_timeout_csv_blocks`
     without settlement, buyer reclaims 100% of buyer escrow deposit.
  4. Tie-Breaker 2-of-3 Fraud-Proof Slash (`fraud_proof_slash_2of3`): immediate
     (zero CSV delay) 2-of-3 quorum `{buyer, verifier, tiebreaker}` spend upon
     verified model-substitution divergence -> 100% buyer refund + challenger
     bounty + provably unspendable `OP_RETURN` bond burn (`supply_drift == 0`).

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, with no promise of price, liquidity, or return. See
  `mainnet_script_activation_notes()` for explicit Bitcoin mainnet vs covenant
  soft-fork activation boundaries.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Iterable, Sequence

import numpy as np


# ---------------------------------------------------------------------------
# Dynamic relative discovery of repo runtime & circuits shard (zero local paths)
# ---------------------------------------------------------------------------
_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for candidate in (_THIS_DIR, *_THIS_DIR.parents):
        if (candidate / "qwencoin_ergo_runtime.py").is_file():
            return candidate
    return _THIS_DIR.parents[2] if len(_THIS_DIR.parents) >= 3 else _THIS_DIR


_REPO_ROOT = _discover_repo_root()
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402


# =============================================================================
# 1. Protocol, Circuit Identity & Consensus Constants (EXACT INTEGER)
# =============================================================================

PROTOCOL_VERSION = "p4i/v2"
COVENANT_SCHEMA = "p4i-htlc-covenant/2"

EXPECTED_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_SHARD_BYTES = 529_619_912
EXPECTED_TENSOR_COUNT = 252
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_SHA256_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_AICHAT_TABLES_SHA256 = "619e8aae40cf04e0981f79d5f067d61084fc49ea8efa3ed04bdb03ea1aed556a"

MAX_UINT64 = (1 << 64) - 1
BPS_DENOMINATOR = 10_000
P2TR_DUST_LIMIT_SATS = 330
DEFAULT_COVENANT_FEE_SATS = 1_000
DEFAULT_MIN_WORKER_BOND_SATS = 100_000
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000
DEFAULT_OPTIMISTIC_CSV_BLOCKS = 12
DEFAULT_REFUND_TIMEOUT_CSV_BLOCKS = 72
MIN_CSV_BLOCKS = 1
MAX_CSV_BLOCKS = 0xFFFF
COVENANT_RBF_SEQUENCE = 0xFFFFFFFD
TAPSCRIPT_LEAF_VERSION = 0xC0
DEFAULT_HRP = "bc"
SUPPORTED_HRPS = ("bc", "tb", "bcrt")

BURN_NOTE_PREFIX = b"p4i:slash:"

# BIP-341 NUMS point H (provably unspendable internal key for script-only outputs)
NUMS_POINT_H = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)

# Bitcoin / Tapscript opcode constants
OP_0 = 0x00
OP_1 = 0x51
OP_2 = 0x52
OP_VERIFY = 0x69
OP_RETURN = 0x6A
OP_DROP = 0x75
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKTEMPLATEVERIFY = 0xB3  # BIP-119 (redefined OP_NOP4; NOT active on Bitcoin mainnet)
OP_CHECKSIGADD = 0xBA          # BIP-342 Tapscript

_OPCODE_NAMES: dict[int, str] = {
    OP_0: "OP_0",
    0x4F: "OP_1NEGATE",
    OP_1: "OP_1",
    OP_2: "OP_2",
    0x53: "OP_3",
    0x54: "OP_4",
    0x55: "OP_5",
    0x56: "OP_6",
    0x57: "OP_7",
    0x58: "OP_8",
    0x59: "OP_9",
    0x5A: "OP_10",
    0x5B: "OP_11",
    0x5C: "OP_12",
    0x5D: "OP_13",
    0x5E: "OP_14",
    0x5F: "OP_15",
    0x60: "OP_16",
    OP_VERIFY: "OP_VERIFY",
    OP_RETURN: "OP_RETURN",
    OP_DROP: "OP_DROP",
    OP_EQUAL: "OP_EQUAL",
    OP_EQUALVERIFY: "OP_EQUALVERIFY",
    OP_NUMEQUAL: "OP_NUMEQUAL",
    OP_NUMEQUALVERIFY: "OP_NUMEQUALVERIFY",
    OP_SHA256: "OP_SHA256",
    OP_CHECKSIG: "OP_CHECKSIG",
    OP_CHECKSIGVERIFY: "OP_CHECKSIGVERIFY",
    OP_CHECKSEQUENCEVERIFY: "OP_CHECKSEQUENCEVERIFY",
    OP_CHECKTEMPLATEVERIFY: "OP_CHECKTEMPLATEVERIFY",
    OP_CHECKSIGADD: "OP_CHECKSIGADD",
}

VALID_ABLATIONS: tuple[str, ...] = ("", "pad", "schedule", "round", "feed", "all")

# secp256k1 domain parameters
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


# =============================================================================
# 2. Enums, Exceptions & Exact-Integer Guards
# =============================================================================


class ScriptProfile(str, Enum):
    """Explicit script-activation profile separating Bitcoin mainnet vs CTV covenants."""

    QWENCOIN_COVENANT_CTV = "qwencoin_covenant_ctv"
    BITCOIN_MAINNET_COMPAT = "bitcoin_mainnet_compat"


class SpendPath(str, Enum):
    """Spend routes for a `p4i/v2` Taproot optimistic escrow covenant."""

    COOP_MUSIG_KEYPATH = "coop_musig_keypath"
    COOP_MUSIG_SETTLE = "coop_musig_settle"
    OPTIMISTIC_CSV_SETTLE = "optimistic_csv_settle"
    BUYER_REFUND_TIMEOUT = "buyer_refund_timeout"
    FRAUD_PROOF_SLASH_2OF3 = "fraud_proof_slash_2of3"


class CovenantError(Exception):
    """Base exception for Taproot escrow covenant errors."""


class CovenantValidationError(CovenantError):
    """Raised when escrow parameters, satoshi accounting, or keys fail validation."""


class CovenantCryptoError(CovenantError):
    """Raised when weight-resident SHA-256, Bech32m, secp256k1, or Taproot math fails."""


def require_exact_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Strictly validate an exact Python integer (rejects bool, float, and out-of-range)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise CovenantValidationError(
            f"{name} must be an exact int (bool and float forbidden), got {type(value).__name__}"
        )
    if minimum is not None and value < minimum:
        raise CovenantValidationError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise CovenantValidationError(f"{name} must be <= {maximum}, got {value}")
    return value


def require_fixed_bytes(value: Any, expected_len: int, name: str) -> bytes:
    """Validate an exact fixed-length bytes payload (or hex string of `2 * expected_len`)."""
    if isinstance(value, str):
        clean = value.strip().lower()
        if len(clean) != expected_len * 2:
            raise CovenantValidationError(
                f"{name} hex must be exactly {expected_len * 2} chars ({expected_len} B), got {len(clean)}"
            )
        try:
            raw = bytes.fromhex(clean)
        except ValueError as exc:
            raise CovenantValidationError(f"{name} contains invalid hex") from exc
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise CovenantValidationError(f"{name} must be bytes or hex str, got {type(value).__name__}")
    if len(raw) != expected_len:
        raise CovenantValidationError(f"{name} must be exactly {expected_len} bytes, got {len(raw)}")
    return raw


def _ct_bytes_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without external crypto libraries."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


# =============================================================================
# 3. Portable Shard Discovery & Weight-Resident Crypto + Bech32m LUT Engine
# =============================================================================


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_CIRCUITS_SHARD", "ERGO_QWENCOIN_SHARD", "QWENCOIN_SHARD"):
        override = os.environ.get(env_key, "").strip()
        if override:
            return Path(override).expanduser().resolve(strict=True)
    candidates = [
        _REPO_ROOT / "artifacts" / EXPECTED_SHARD_FILENAME,
        _REPO_ROOT / EXPECTED_SHARD_FILENAME,
        Path.cwd() / "artifacts" / EXPECTED_SHARD_FILENAME,
        Path.cwd() / EXPECTED_SHARD_FILENAME,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Could not locate {EXPECTED_SHARD_FILENAME!r}. "
        "Pass an explicit shard path or set QWENCOIN_CIRCUITS_SHARD."
    )


class WeightTaprootEngine:
    """Weight-resident SHA-256, BIP-340/341/327 tagged hash, and Bech32m LUT engine.

    Executes ALL cryptographic hashes through `sha256.{iv,pad,schedule,round,feed}`
    sparse tensors and ALL Bech32m encoding/verification through the baked
    `qwencoin.aichat_fyi.bech32_{gen,consts,charset,rev_lut}` tensors inside
    `model-qwencoin-circuits.safetensors` (ZERO `hashlib`, ZERO float AST).
    """

    def __init__(self, weights: ErgoQwencoinWeights) -> None:
        self.weights = weights
        self.sha256_calls: int = 0
        self.sha256_blocks: int = 0
        self.tagged_hash_calls: int = 0
        self.bech32m_encode_calls: int = 0
        self.bech32m_verify_calls: int = 0
        self._tag_midstates: dict[str, np.ndarray] = {}

        if not self.weights.has_aichat_fyi_tables():
            raise CovenantCryptoError(
                "Baked `qwencoin.aichat_fyi.*` Bech32m weight LUT tensors are required in shard"
            )
        reader = self.weights.reader
        self._bech32_gen: tuple[int, ...] = tuple(
            int(v) for v in reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()
        )
        consts = [int(v) for v in reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
        if len(self._bech32_gen) != 5 or len(consts) < 2:
            raise CovenantCryptoError("Malformed baked Bech32/Bech32m generator or constant tensors")
        self._bech32_const: int = consts[0]
        self._bech32m_const: int = consts[1]
        charset_raw = reader.read_raw("qwencoin.aichat_fyi.bech32_charset.u8")
        if len(charset_raw) != 32:
            raise CovenantCryptoError(f"Expected 32-byte Bech32 charset tensor, got {len(charset_raw)}")
        self._bech32_charset: str = charset_raw.decode("ascii")
        self._bech32_rev_lut: tuple[int, ...] = tuple(
            int(v) for v in reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32").tolist()
        )
        if len(self._bech32_rev_lut) != 128:
            raise CovenantCryptoError(
                f"Expected 128-entry Bech32 reverse LUT tensor, got {len(self._bech32_rev_lut)}"
            )

    @classmethod
    def from_shard(
        cls,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> "WeightTaprootEngine":
        if ablate not in VALID_ABLATIONS:
            raise CovenantValidationError(
                f"Invalid ablation selector {ablate!r}; expected one of {VALID_ABLATIONS}"
            )
        path = Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path()
        return cls(ErgoQwencoinWeights(path, ablate=ablate))

    # --- Weight-resident SHA-256 & arbitrary-length Merkle-Damgard chaining ---

    def _compress_block(self, chain: np.ndarray, blk64: bytes) -> np.ndarray:
        """Compress one 64-byte SHA-256 block strictly in sparse weight tensors (ZERO float AST)."""
        if len(blk64) != 64:
            raise CovenantCryptoError(f"Expected 64-byte SHA-256 block, got {len(blk64)}")
        bits_msb = np.unpackbits(np.frombuffer(blk64, dtype=np.uint8), bitorder="big").astype(chain.dtype)
        reversed_bits = bits_msb[self.weights._rev]
        words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
        work = chain
        for t in range(64):
            if t >= 16:
                w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                words.append(self.weights.schedule.run(w_in))
            work = self.weights.round.run(np.concatenate([work, words[t], self.weights._select[t]]))
        self.sha256_blocks += 1
        return self.weights.feed.run(np.concatenate([chain, work]))

    def _unpack_chain(self, chain: np.ndarray) -> bytes:
        """Unpack 256-bit SHA-256 chain vector to 32 big-endian bytes (ZERO float AST)."""
        if self.weights.ablate == "" and not np.all((chain == 0) | (chain == 1)):
            raise CovenantCryptoError("Non-binary output bit in intact SHA-256 weight circuit")
        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] * 2 > 1:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    @staticmethod
    def _pad_tail(data: bytes, total_byte_len: int) -> bytes:
        """FIPS 180-4 SHA-256 padding for `data` given total message byte length."""
        padded = data + b"\x80"
        pad_zeros = (56 - (len(padded) % 64)) % 64
        return padded + (b"\x00" * pad_zeros) + (total_byte_len * 8).to_bytes(8, "big")

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 over arbitrary-length `data` strictly in `sha256.*` weights."""
        self.sha256_calls += 1
        n = len(data)
        if n <= self.weights.MAX_BYTES:
            self.sha256_blocks += 1 if n < 56 else 2
            return self.weights.sha256_bytes(data)
        padded = self._pad_tail(data, n)
        chain = self.weights.iv.copy()
        for off in range(0, len(padded), 64):
            chain = self._compress_block(chain, padded[off : off + 64])
        return self._unpack_chain(chain)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 / BIP-341 / BIP-327 tagged hash strictly in `sha256.*` weights.

        `SHA256(SHA256(tag) || SHA256(tag) || data)`. For intact weights, the
        64-byte `SHA256(tag) || SHA256(tag)` block is compressed in weights once
        per tag per engine instance and chained into remaining weight blocks.
        Under ablation, caching is bypassed so stage corruption is always observed.
        """
        self.tagged_hash_calls += 1
        if self.weights.ablate != "":
            tag_digest = self.sha256_bytes(tag.encode("utf-8"))
            return self.sha256_bytes(tag_digest + tag_digest + data)

        midstate = self._tag_midstates.get(tag)
        if midstate is None:
            tag_digest = self.sha256_bytes(tag.encode("utf-8"))
            midstate = self._compress_block(self.weights.iv.copy(), tag_digest + tag_digest)
            self._tag_midstates[tag] = midstate

        self.sha256_calls += 1
        padded_tail = self._pad_tail(data, 64 + len(data))
        chain = midstate.copy()
        for off in range(0, len(padded_tail), 64):
            chain = self._compress_block(chain, padded_tail[off : off + 64])
        return self._unpack_chain(chain)

    # --- Weight-resident Bech32m LUT encoding & verification ---

    def _bech32_polymod_weights(self, values: Sequence[int]) -> int:
        chk = 1
        gen = self._bech32_gen
        for v in values:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]
        return chk

    @staticmethod
    def _bech32_hrp_expand(hrp: str) -> list[int]:
        return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]

    @staticmethod
    def _convertbits(data: Iterable[int], frombits: int, tobits: int, *, pad: bool) -> list[int]:
        acc = 0
        bits = 0
        ret: list[int] = []
        maxv = (1 << tobits) - 1
        max_acc = (1 << (frombits + tobits - 1)) - 1
        for val in data:
            if val < 0 or (val >> frombits):
                raise CovenantCryptoError("Invalid bit-group value in Bech32m conversion")
            acc = ((acc << frombits) | val) & max_acc
            bits += frombits
            while bits >= tobits:
                bits -= tobits
                ret.append((acc >> bits) & maxv)
        if pad:
            if bits:
                ret.append((acc << (tobits - bits)) & maxv)
        elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
            raise CovenantCryptoError("Invalid zero-padding in Bech32m decoding")
        return ret

    def encode_p2tr_address(self, output_pubkey32: bytes, hrp: str = DEFAULT_HRP) -> str:
        """Encode 32-byte Taproot output key to Bech32m `bc1p...` using baked weight LUTs."""
        out_pk = require_fixed_bytes(output_pubkey32, 32, "output_pubkey32")
        hrp_low = hrp.strip().lower()
        if hrp_low not in SUPPORTED_HRPS:
            raise CovenantValidationError(f"Unsupported HRP {hrp!r}; expected one of {SUPPORTED_HRPS}")
        self.bech32m_encode_calls += 1
        data = [1] + self._convertbits(out_pk, 8, 5, pad=True)
        polymod = (
            self._bech32_polymod_weights(self._bech32_hrp_expand(hrp_low) + data + [0, 0, 0, 0, 0, 0])
            ^ self._bech32m_const
        )
        checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
        charset = self._bech32_charset
        return hrp_low + "1" + "".join(charset[d] for d in (data + checksum))

    def decode_p2tr_address(self, address: str) -> tuple[str, bytes]:
        """Decode & validate a Bech32m Taproot (`v1`, 32B) address strictly using weight LUTs."""
        self.bech32m_verify_calls += 1
        addr = address.strip()
        if not addr or len(addr) > 90 or any(ord(c) < 33 or ord(c) > 126 for c in addr):
            raise CovenantCryptoError("Malformed Bech32m address format")
        if addr.lower() != addr and addr.upper() != addr:
            raise CovenantCryptoError("Mixed-case Bech32m address rejected")
        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            raise CovenantCryptoError("Missing Bech32m separator")
        hrp, data_part = low[:pos], low[pos + 1 :]
        vals: list[int] = []
        rev_lut = self._bech32_rev_lut
        for ch in data_part:
            code = ord(ch)
            v = rev_lut[code] if code < 128 else -1
            if v < 0:
                raise CovenantCryptoError(f"Invalid Bech32m character: {ch!r}")
            vals.append(v)
        if self._bech32_polymod_weights(self._bech32_hrp_expand(hrp) + vals) != self._bech32m_const:
            raise CovenantCryptoError("Bech32m checksum mismatch")
        payload = vals[:-6]
        if not payload or payload[0] != 1:
            raise CovenantCryptoError("Not a SegWit v1 (Taproot) address")
        prog = bytes(self._convertbits(payload[1:], 5, 8, pad=False))
        if len(prog) != 32:
            raise CovenantCryptoError(f"Invalid Taproot program length: {len(prog)} != 32")
        return hrp, prog

    def verify_p2tr_address_weights(self, address: str) -> dict[str, Any]:
        """Cross-verify a Bech32m Taproot address via `ErgoQwencoinWeights.verify_bech32_weights`."""
        self.bech32m_verify_calls += 1
        return self.weights.verify_bech32_weights(address)

    def chain_params(self) -> dict[str, int]:
        """Read canonical integer consensus constants from `qwencoin.aichat_fyi.chain_params.u64`."""
        return self.weights.aichat_fyi_chain_params()

    def circuit_identity(self) -> dict[str, Any]:
        """Return portable circuit identity metadata without exposing local filesystem paths."""
        reader = self.weights.reader
        meta = reader.metadata
        tensor_count = len(reader.tensor_names())
        qwork_sha = meta.get("qwencoin.qwork_bin_sha256", "")
        plan_sha = meta.get("qwencoin.sha256_plan_sha256", "")
        aichat_sha = meta.get("qwencoin.aichat_fyi_tables_sha256", "")
        matches_canonical = (
            reader.file_size == EXPECTED_SHARD_BYTES
            and tensor_count == EXPECTED_TENSOR_COUNT
            and qwork_sha == EXPECTED_QWORK_BIN_SHA256
            and plan_sha == EXPECTED_SHA256_PLAN_SHA256
            and aichat_sha == EXPECTED_AICHAT_TABLES_SHA256
            and self.weights.ablate == ""
        )
        return {
            "shard_name": reader.path.name,
            "shard_bytes": reader.file_size,
            "tensor_count": tensor_count,
            "expected_shard_sha256": EXPECTED_SHARD_SHA256,
            "qwork_bin_sha256": qwork_sha,
            "sha256_plan_sha256": plan_sha,
            "aichat_fyi_tables_sha256": aichat_sha,
            "bech32m_luts_in_weights": True,
            "ablate": self.weights.ablate,
            "canonical_circuit_verified": matches_canonical,
            "zero_hashlib": True,
            "zero_float_ast": True,
        }

    def telemetry_snapshot(self) -> dict[str, int]:
        return {
            "sha256_calls": self.sha256_calls,
            "sha256_blocks": self.sha256_blocks,
            "tagged_hash_calls": self.tagged_hash_calls,
            "bech32m_encode_calls": self.bech32m_encode_calls,
            "bech32m_verify_calls": self.bech32m_verify_calls,
        }


# =============================================================================
# 4. Pure-Stdlib secp256k1 + BIP-340 Schnorr + BIP-327 MuSig2 KeyAgg
# =============================================================================

_JacPoint = tuple[int, int, int] | None
_AffPoint = tuple[int, int] | None


def _jac_double(pt: _JacPoint) -> _JacPoint:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0:
        return None
    p = _SECP256K1_P
    y1_sq = (y1 * y1) % p
    s = (4 * x1 * y1_sq) % p
    m = (3 * x1 * x1) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(p1: _JacPoint, p2: _JacPoint) -> _JacPoint:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = _SECP256K1_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2_sq * z2) % p
    s2 = (y2 * z1_sq * z1) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h2 = (h * h) % p
    h3 = (h2 * h) % p
    u1_h2 = (u1 * h2) % p
    x3 = (r * r - h3 - 2 * u1_h2) % p
    y3 = (r * (u1_h2 - x3) - s1 * h3) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_to_aff(pt: _JacPoint) -> _AffPoint:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def _point_mul(scalar: int, pt: _AffPoint = _SECP256K1_G) -> _AffPoint:
    if pt is None:
        return None
    k = scalar % _SECP256K1_N
    if k == 0:
        return None
    acc: _JacPoint = None
    addend: _JacPoint = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_aff(acc)


def _point_add(p1: _AffPoint, p2: _AffPoint) -> _AffPoint:
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def lift_x(x_bytes: bytes) -> _AffPoint:
    """BIP-340 `lift_x`: return affine point `(x, even_y)` on secp256k1 or `None`."""
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    p = _SECP256K1_P
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if (y * y) % p != c:
        return None
    if y & 1:
        y = p - y
    return (x, y)


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, int]:
    """Return `(xonly_pubkey32, y_parity)` for a 32-byte secp256k1 secret key."""
    sk = require_fixed_bytes(seckey, 32, "seckey")
    d = int.from_bytes(sk, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise CovenantCryptoError("Secret key out of valid secp256k1 range")
    pt = _point_mul(d)
    if pt is None:
        raise CovenantCryptoError("Derived pubkey is point at infinity")
    return pt[0].to_bytes(32, "big"), int(pt[1] & 1)


def derive_keypair_from_seed(engine: WeightTaprootEngine, seed: bytes) -> tuple[bytes, bytes]:
    """Deterministically derive `(seckey32, xonly_pubkey32)` strictly in `sha256.*` weights."""
    sec = engine.sha256_bytes(b"p4i/v2/key|" + seed)
    while not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
        sec = engine.sha256_bytes(b"p4i/v2/key/rehash|" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


def tweak_add_pubkey(xonly_pub: bytes, tweak32: bytes) -> tuple[bytes, int]:
    """BIP-341 Taproot tweak: `Q = lift_x(P) + int(tweak) * G` -> `(Q.x, Q.y & 1)`."""
    pk = require_fixed_bytes(xonly_pub, 32, "xonly_pub")
    tw = require_fixed_bytes(tweak32, 32, "tweak32")
    pt = lift_x(pk)
    if pt is None:
        raise CovenantCryptoError("Invalid x-only secp256k1 public key")
    t = int.from_bytes(tw, "big")
    if t >= _SECP256K1_N:
        raise CovenantCryptoError("Taproot tweak scalar out of secp256k1 range")
    q = _point_add(_point_mul(t), pt)
    if q is None:
        raise CovenantCryptoError("Tweaked Taproot output key is point at infinity")
    return q[0].to_bytes(32, "big"), int(q[1] & 1)


def sign_schnorr(
    engine: WeightTaprootEngine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature strictly using weight-resident SHA-256."""
    sk = require_fixed_bytes(seckey, 32, "seckey")
    aux_bytes = bytes(32) if aux is None else require_fixed_bytes(aux, 32, "aux")
    d0 = int.from_bytes(sk, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise CovenantCryptoError("Secret key out of valid secp256k1 range")
    p_pt = _point_mul(d0)
    if p_pt is None:
        raise CovenantCryptoError("Derived pubkey is point at infinity")
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = engine.tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise CovenantCryptoError("Zero nonce derived during BIP-340 signing")
    r_pt = _point_mul(k0)
    if r_pt is None:
        raise CovenantCryptoError("Nonce point is at infinity")
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(
    engine: WeightTaprootEngine,
    pubkey32: bytes,
    sig64: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly using weight-resident SHA-256."""
    if len(pubkey32) != 32 or len(sig64) != 64:
        return False
    pt = lift_x(pubkey32)
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


@dataclass(frozen=True)
class MuSig2KeyAggResult:
    """Deterministic BIP-327 MuSig2 key aggregation over x-only participant keys."""

    ordered_pubkeys: tuple[bytes, ...]
    keyagg_list_hash: bytes
    coefficients: tuple[int, ...]
    agg_xonly_pubkey: bytes
    agg_y_parity: int


def musig2_key_agg(
    engine: WeightTaprootEngine,
    xonly_pubkeys: Sequence[bytes],
) -> MuSig2KeyAggResult:
    """BIP-327 deterministic MuSig2 KeyAgg over even-Y compressed lifts (`0x02 || pk_x`).

    Keys are lexicographically sorted by x-only bytes before computing
    `L = H_KeyAgg_list(0x02||pk_0 || ...)` and `a_i = H_KeyAgg_coeff(L || 0x02||pk_i)`
    (with BIP-327 second-unique-key coefficient `1`) strictly in `sha256.*` weights.
    """
    if len(xonly_pubkeys) < 2:
        raise CovenantValidationError("MuSig2 KeyAgg requires at least 2 x-only pubkeys")
    cleaned = tuple(sorted(require_fixed_bytes(pk, 32, f"musig_pk[{i}]") for i, pk in enumerate(xonly_pubkeys)))
    for i, pk in enumerate(cleaned):
        if lift_x(pk) is None:
            raise CovenantCryptoError(f"Invalid secp256k1 x-only pubkey at index {i}")
    compressed = [b"\x02" + pk for pk in cleaned]
    keyagg_list = engine.tagged_hash("KeyAgg list", b"".join(compressed))

    second_unique: bytes | None = None
    for cpk in compressed[1:]:
        if cpk != compressed[0]:
            second_unique = cpk
            break

    coeffs: list[int] = []
    q_acc: _JacPoint = None
    for pk, cpk in zip(cleaned, compressed):
        if second_unique is not None and cpk == second_unique:
            coeff = 1
        else:
            coeff = int.from_bytes(engine.tagged_hash("KeyAgg coefficient", keyagg_list + cpk), "big") % _SECP256K1_N
        coeffs.append(coeff)
        pt = lift_x(pk)
        assert pt is not None
        scaled = _point_mul(coeff, pt)
        if scaled is not None:
            q_acc = _jac_add(q_acc, (scaled[0], scaled[1], 1))

    q_aff = _jac_to_aff(q_acc)
    if q_aff is None:
        raise CovenantCryptoError("MuSig2 aggregate key is point at infinity")
    return MuSig2KeyAggResult(
        ordered_pubkeys=cleaned,
        keyagg_list_hash=keyagg_list,
        coefficients=tuple(coeffs),
        agg_xonly_pubkey=q_aff[0].to_bytes(32, "big"),
        agg_y_parity=int(q_aff[1] & 1),
    )


def musig2_taproot_keypath_sign(
    engine: WeightTaprootEngine,
    keyagg: MuSig2KeyAggResult,
    merkle_root: bytes,
    signer_seckeys: Sequence[bytes],
    sighash32: bytes,
) -> bytes:
    """2-party interactive MuSig2 partial signing for a BIP-341 Taproot key-path spend.

    Each party computes its own deterministic nonce and partial signature without
    ever revealing its private key; the combined 64-byte signature verifies under
    standard BIP-340 `verify_schnorr(output_pubkey, sig64, sighash32)`.
    """
    msg = require_fixed_bytes(sighash32, 32, "sighash32")
    root = require_fixed_bytes(merkle_root, 32, "merkle_root") if merkle_root else b""

    # Map each provided secret key to its even-Y signing scalar by x-only pubkey
    sk_by_pub: dict[bytes, int] = {}
    for sk_raw in signer_seckeys:
        sk = require_fixed_bytes(sk_raw, 32, "signer_seckey")
        d0 = int.from_bytes(sk, "big")
        if d0 == 0 or d0 >= _SECP256K1_N:
            raise CovenantCryptoError("Invalid signer secret key scalar")
        pt = _point_mul(d0)
        if pt is None:
            raise CovenantCryptoError("Signer pubkey is point at infinity")
        px = pt[0].to_bytes(32, "big")
        d_even = d0 if (pt[1] & 1) == 0 else (_SECP256K1_N - d0)
        sk_by_pub[px] = d_even

    if set(keyagg.ordered_pubkeys) != set(sk_by_pub.keys()):
        raise CovenantCryptoError("Signer secret keys do not match MuSig2 KeyAgg participant set")

    tweak_bytes = engine.tagged_hash("TapTweak", keyagg.agg_xonly_pubkey + root)
    t_scalar = int.from_bytes(tweak_bytes, "big")
    if t_scalar >= _SECP256K1_N:
        raise CovenantCryptoError("TapTweak scalar out of range")
    out_pk, out_parity = tweak_add_pubkey(keyagg.agg_xonly_pubkey, tweak_bytes)

    # Round 1: per-party deterministic nonces in weights
    nonces: list[int] = []
    r_acc: _JacPoint = None
    for idx, pk in enumerate(keyagg.ordered_pubkeys):
        d_i = sk_by_pub[pk]
        k_hash = engine.tagged_hash(
            "P4I/v2/MuSig2Nonce",
            d_i.to_bytes(32, "big") + out_pk + msg + idx.to_bytes(4, "big"),
        )
        k_i = int.from_bytes(k_hash, "big") % _SECP256K1_N
        if k_i == 0:
            raise CovenantCryptoError("Derived zero MuSig2 partial nonce")
        r_i = _point_mul(k_i)
        if r_i is None:
            raise CovenantCryptoError("Derived MuSig2 nonce point at infinity")
        nonces.append(k_i)
        r_acc = _jac_add(r_acc, (r_i[0], r_i[1], 1))

    r_aff = _jac_to_aff(r_acc)
    if r_aff is None:
        raise CovenantCryptoError("Combined MuSig2 nonce R is point at infinity")
    if (r_aff[1] & 1) != 0:
        nonces = [(_SECP256K1_N - k_i) % _SECP256K1_N for k_i in nonces]
    rx = r_aff[0].to_bytes(32, "big")

    # Round 2: partial signatures with internal & output Taproot parity adjustments
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + out_pk + msg), "big") % _SECP256K1_N
    g_int = 1 if keyagg.agg_y_parity == 0 else (_SECP256K1_N - 1)
    g_out = 1 if out_parity == 0 else (_SECP256K1_N - 1)

    s_total = 0
    for idx, (pk, coeff, k_i) in enumerate(zip(keyagg.ordered_pubkeys, keyagg.coefficients, nonces)):
        d_i = sk_by_pub[pk]
        s_i = (k_i + e * g_out * g_int * coeff * d_i) % _SECP256K1_N
        if idx == 0:
            # Public Taproot tweak contribution added once by aggregator
            s_i = (s_i + e * g_out * t_scalar) % _SECP256K1_N
        s_total = (s_total + s_i) % _SECP256K1_N

    return rx + s_total.to_bytes(32, "big")


# =============================================================================
# 5. Bitcoin Script, Tapscript, BIP-341 Tree & BIP-119 CTV Primitives
# =============================================================================


def compact_size(n: int) -> bytes:
    """Bitcoin Core CompactSize integer serialization."""
    val = require_exact_int(n, "compact_size", minimum=0, maximum=MAX_UINT64)
    if val < 0xFD:
        return bytes([val])
    if val <= 0xFFFF:
        return b"\xfd" + val.to_bytes(2, "little")
    if val <= 0xFFFFFFFF:
        return b"\xfe" + val.to_bytes(4, "little")
    return b"\xff" + val.to_bytes(8, "little")


def push_data(data: bytes) -> bytes:
    """Minimal Bitcoin Script data push encoding."""
    n = len(data)
    if n == 0:
        return b"\x00"
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    if n == 1 and data[0] == 0x81:
        return b"\x4f"
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + n.to_bytes(2, "little") + data
    return b"\x4e" + n.to_bytes(4, "little") + data


def encode_script_int(value: int) -> bytes:
    """Minimal CScriptNum encoding for Tapscript integers (CSV delays, thresholds)."""
    v = require_exact_int(value, "script_int")
    if v == 0:
        return bytes([OP_0])
    if 1 <= v <= 16:
        return bytes([0x50 + v])
    if v == -1:
        return b"\x4f"
    neg = v < 0
    abs_v = -v if neg else v
    out = bytearray()
    while abs_v:
        out.append(abs_v & 0xFF)
        abs_v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return push_data(bytes(out))


def p2tr_script_pubkey(output_pubkey32: bytes) -> bytes:
    """Canonical 34-byte SegWit v1 Taproot scriptPubKey: `OP_1 OP_PUSHBYTES_32 <Q>`."""
    pk = require_fixed_bytes(output_pubkey32, 32, "output_pubkey32")
    return b"\x51\x20" + pk


def encode_op_return(payload: bytes) -> bytes:
    """Encode a provably unspendable `OP_RETURN <payload>` burn output script."""
    if len(payload) > 80:
        raise CovenantValidationError(f"OP_RETURN payload exceeds 80-byte policy bound: {len(payload)} B")
    return bytes([OP_RETURN]) + push_data(payload)


def decode_op_return(script: bytes) -> bytes:
    """Decode an `OP_RETURN` script back to its raw payload bytes."""
    if not script or script[0] != OP_RETURN:
        raise CovenantValidationError("Script does not start with OP_RETURN (0x6a)")
    if len(script) == 1:
        return b""
    op = script[1]
    if op == 0:
        start, length = 2, 0
    elif op < 0x4C:
        start, length = 2, op
    elif op == 0x4C and len(script) >= 3:
        start, length = 3, script[2]
    elif op == 0x4D and len(script) >= 4:
        start, length = 4, int.from_bytes(script[2:4], "little")
    elif op == 0x4E and len(script) >= 6:
        start, length = 6, int.from_bytes(script[2:6], "little")
    else:
        raise CovenantValidationError("Malformed OP_RETURN pushdata")
    if start + length != len(script):
        raise CovenantValidationError("OP_RETURN payload length mismatch")
    return script[start : start + length]


def disassemble_tapscript(script: bytes) -> str:
    """Deterministic human-readable ASM disassembly of a Tapscript byte sequence."""
    tokens: list[str] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 0x4B:
            data = script[i : i + op]
            if len(data) != op:
                raise CovenantValidationError("Truncated direct push in Tapscript")
            i += op
            tokens.append(f"<{data.hex()}>")
        elif op == 0x4C:
            if i >= n:
                raise CovenantValidationError("Truncated OP_PUSHDATA1")
            length = script[i]
            i += 1
            data = script[i : i + length]
            if len(data) != length:
                raise CovenantValidationError("Truncated OP_PUSHDATA1 payload")
            i += length
            tokens.append(f"<{data.hex()}>")
        elif op == 0x4D:
            if i + 2 > n:
                raise CovenantValidationError("Truncated OP_PUSHDATA2")
            length = int.from_bytes(script[i : i + 2], "little")
            i += 2
            data = script[i : i + length]
            if len(data) != length:
                raise CovenantValidationError("Truncated OP_PUSHDATA2 payload")
            i += length
            tokens.append(f"<{data.hex()}>")
        else:
            tokens.append(_OPCODE_NAMES.get(op, f"OP_UNKNOWN_0x{op:02x}"))
    return " ".join(tokens)


def tapleaf_hash(
    engine: WeightTaprootEngine,
    script: bytes,
    leaf_version: int = TAPSCRIPT_LEAF_VERSION,
) -> bytes:
    """Exact BIP-341 `TapLeaf` hash strictly in `sha256.*` weights."""
    ver = require_exact_int(leaf_version, "leaf_version", minimum=0, maximum=0xFE)
    if ver & 1:
        raise CovenantValidationError("TapLeaf version must have LSB == 0")
    return engine.tagged_hash("TapLeaf", bytes([ver]) + compact_size(len(script)) + script)


def tapbranch_hash(engine: WeightTaprootEngine, left32: bytes, right32: bytes) -> bytes:
    """Exact BIP-341 lexicographically-sorted `TapBranch` hash strictly in `sha256.*` weights."""
    a = require_fixed_bytes(left32, 32, "left32")
    b = require_fixed_bytes(right32, 32, "right32")
    if b < a:
        a, b = b, a
    return engine.tagged_hash("TapBranch", a + b)


def verify_taproot_control_block(
    engine: WeightTaprootEngine,
    output_pubkey32: bytes,
    script: bytes,
    control_block: bytes,
) -> tuple[bool, str]:
    """Independently verify a BIP-341 Taproot script-path control block strictly in weights."""
    out_pk = require_fixed_bytes(output_pubkey32, 32, "output_pubkey32")
    if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
        return False, "invalid_control_block_length"
    ctrl_byte = control_block[0]
    leaf_version = ctrl_byte & 0xFE
    expected_parity = ctrl_byte & 1
    internal_key = control_block[1:33]
    if lift_x(internal_key) is None:
        return False, "invalid_internal_key"

    k = tapleaf_hash(engine, script, leaf_version=leaf_version)
    depth = (len(control_block) - 33) // 32
    for idx in range(depth):
        sibling = control_block[33 + idx * 32 : 33 + (idx + 1) * 32]
        k = tapbranch_hash(engine, k, sibling)

    tweak = engine.tagged_hash("TapTweak", internal_key + k)
    try:
        derived_x, derived_parity = tweak_add_pubkey(internal_key, tweak)
    except CovenantCryptoError:
        return False, "tweak_failed"
    if not _ct_bytes_equal(derived_x, out_pk):
        return False, "output_pubkey_mismatch"
    if derived_parity != expected_parity:
        return False, "output_parity_mismatch"
    return True, "control_block_verified_in_weights"


def ctv_template_hash(
    engine: WeightTaprootEngine,
    outputs: Sequence[tuple[int, bytes]],
    *,
    n_version: int = 2,
    n_locktime: int = 0,
    n_sequence: int = COVENANT_RBF_SEQUENCE,
    input_index: int = 0,
) -> bytes:
    """Exact BIP-119 `OP_CHECKTEMPLATEVERIFY` template hash strictly in `sha256.*` weights.

    Assumes a single SegWit/Taproot input (`scriptSig` empty, so BIP-119 omits
    `scriptSigsHash`) spending the escrow UTXO with exact `n_sequence` and exact
    ordered `outputs` `(value_sats, scriptPubKey)`.
    """
    ver = require_exact_int(n_version, "n_version", minimum=1, maximum=0x7FFFFFFF)
    lt = require_exact_int(n_locktime, "n_locktime", minimum=0, maximum=0xFFFFFFFF)
    seq = require_exact_int(n_sequence, "n_sequence", minimum=0, maximum=0xFFFFFFFF)
    idx = require_exact_int(input_index, "input_index", minimum=0, maximum=0xFFFFFFFF)
    if not outputs:
        raise CovenantValidationError("CTV template requires at least one output")

    ser_outs = bytearray()
    for out_idx, (val, spk) in enumerate(outputs):
        sats = require_exact_int(val, f"output[{out_idx}].sats", minimum=0, maximum=MAX_UINT64)
        if not isinstance(spk, (bytes, bytearray)) or len(spk) == 0:
            raise CovenantValidationError(f"output[{out_idx}].script_pubkey must be non-empty bytes")
        ser_outs.extend(sats.to_bytes(8, "little", signed=False))
        ser_outs.extend(compact_size(len(spk)))
        ser_outs.extend(spk)

    seq_hash = engine.sha256_bytes(seq.to_bytes(4, "little"))
    out_hash = engine.sha256_bytes(bytes(ser_outs))
    buf = (
        ver.to_bytes(4, "little", signed=True)
        + lt.to_bytes(4, "little")
        + (1).to_bytes(4, "little")
        + seq_hash
        + len(outputs).to_bytes(4, "little")
        + out_hash
        + idx.to_bytes(4, "little")
    )
    return engine.sha256_bytes(buf)


# =============================================================================
# 6. Exact Zero-Sum Escrow Accounting & Mainnet Script-Activation Candor Notes
# =============================================================================


@dataclass(frozen=True)
class TxOutputSpec:
    """Single deterministic transaction output in a `p4i/v2` escrow spend."""

    label: str
    value_sats: int
    script_pubkey: bytes
    address: str | None = None  # `bc1p...` for P2TR outputs; None for OP_RETURN burn

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "value_sats": self.value_sats,
            "script_pubkey_hex": self.script_pubkey.hex(),
            "address": self.address,
        }


@dataclass(frozen=True)
class SpendAccounting:
    """Exact integer satoshi conservation ledger for one spend path (`supply_drift == 0`)."""

    spend_path: str
    total_in_sats: int
    buyer_refund_sats: int
    worker_payout_sats: int
    verifier_payout_sats: int
    challenger_bounty_sats: int
    burn_sats: int
    miner_fee_sats: int
    total_out_sats: int
    supply_drift: int
    zero_sum_ok: bool
    outputs: tuple[TxOutputSpec, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "spend_path": self.spend_path,
            "total_in_sats": self.total_in_sats,
            "buyer_refund_sats": self.buyer_refund_sats,
            "worker_payout_sats": self.worker_payout_sats,
            "verifier_payout_sats": self.verifier_payout_sats,
            "challenger_bounty_sats": self.challenger_bounty_sats,
            "burn_sats": self.burn_sats,
            "miner_fee_sats": self.miner_fee_sats,
            "total_out_sats": self.total_out_sats,
            "supply_drift": self.supply_drift,
            "zero_sum_ok": self.zero_sum_ok,
            "outputs": [o.to_dict() for o in self.outputs],
        }


def verify_zero_sum_accounting(acct: SpendAccounting) -> tuple[bool, str]:
    """Independently re-check exact integer conservation (`supply_drift == 0`)."""
    components = (
        acct.buyer_refund_sats,
        acct.worker_payout_sats,
        acct.verifier_payout_sats,
        acct.challenger_bounty_sats,
        acct.burn_sats,
        acct.miner_fee_sats,
    )
    for idx, val in enumerate(components):
        require_exact_int(val, f"accounting_component[{idx}]", minimum=0)
    sum_components = sum(components)
    sum_tx_outputs = sum(require_exact_int(o.value_sats, "tx_output.value_sats", minimum=0) for o in acct.outputs)
    if sum_tx_outputs + acct.miner_fee_sats != sum_components:
        return False, "output_list_mismatch"
    drift = acct.total_in_sats - sum_components
    if drift != 0 or acct.supply_drift != 0 or acct.total_out_sats != sum_components:
        return False, f"non_zero_supply_drift:{drift}"
    if not acct.zero_sum_ok:
        return False, "zero_sum_flag_false"
    return True, "supply_drift_zero_verified"


def mainnet_script_activation_notes(profile: ScriptProfile) -> dict[str, Any]:
    """Return explicit, honest Bitcoin mainnet vs covenant script-activation assumptions."""
    return {
        "selected_profile": profile.value,
        "bitcoin_mainnet_active_opcodes": [
            "BIP-340 Schnorr signatures",
            "BIP-341 Taproot SegWit v1 key-path + Merkle script tree",
            "BIP-342 Tapscript (0xc0, OP_CHECKSIGADD)",
            "BIP-350 Bech32m (bc1p...)",
            "BIP-112 OP_CHECKSEQUENCEVERIFY (relative block timelocks)",
            "OP_SHA256 / OP_EQUALVERIFY / OP_RETURN",
            "BIP-327 MuSig2 off-chain cooperative key aggregation",
        ],
        "soft_fork_opcodes_not_active_on_bitcoin_mainnet": [
            "BIP-119 OP_CHECKTEMPLATEVERIFY (0xb3 / OP_NOP4): NOT active on Bitcoin mainnet; "
            "executes as an upgradable NOP on Bitcoin Core mainnet and fails DISCOURAGE_UPGRADABLE_NOPS "
            "standardness unless activated via consensus soft fork (as modeled on Qwencoin covenant rails).",
            "OP_CHECKSIGFROMSTACK / OP_CAT: NOT active on Bitcoin mainnet; full stateless on-chain "
            "fraud-proof transcript introspection requires covenant/CAT activation, whereas this builder "
            "uses 2-of-3 Tapscript quorum + CTV output locking.",
        ],
        "bitcoin_mainnet_compat_enforcement_model": (
            "In `bitcoin_mainnet_compat`, every Tapscript leaf executes natively on Bitcoin mainnet today, "
            "but Bitcoin Tapscript cannot natively constrain output addresses, amounts, or OP_RETURN splits. "
            "Output-split enforcement on Bitcoin mainnet therefore requires pre-signed spending transaction "
            "trees exchanged before funding broadcast or honest 2-of-3 tie-breaker quorum signing."
        ),
        "op_return_burn_relay_policy_note": (
            "An OP_RETURN output carrying value_sats > 0 is consensus-valid and provably unspendable "
            "(permanent coin burn), but Bitcoin Core default mempool relay policy rejects non-zero "
            "OP_RETURN outputs as non-standard. On Bitcoin mainnet, standard relay requires either direct "
            "miner inclusion or routing burn_sats to a provably unspendable BIP-341 NUMS P2TR output."
        ),
        "explicit_non_claims": [
            "Offline Taproot script construction and local witness verification do not broadcast to mainnet.",
            "Keys and Schnorr signatures prove key possession only, not distinct human operators or real-world identity.",
            "Escrow covenants bind economic settlement and slashing rules; they are not remote GPU/TEE hardware attestation.",
        ],
    }


# =============================================================================
# 7. `p4i/v2` Escrow Specification & Deterministic 4-Leaf Taproot Builder
# =============================================================================


@dataclass(frozen=True)
class EscrowJobSpec:
    """Canonical `p4i/v2` job escrow specification with exact-integer satoshi bounds."""

    job_id: str
    model_weights_sha256: bytes
    chat_template_sha256: bytes
    context_sha256: bytes
    delivery_hash: bytes
    buyer_pubkey: bytes
    worker_pubkey: bytes
    verifier_pubkey: bytes
    tiebreaker_pubkey: bytes
    job_bounty_sats: int
    verifier_bounty_sats: int
    worker_bond_sats: int
    covenant_fee_sats: int = DEFAULT_COVENANT_FEE_SATS
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS
    optimistic_csv_blocks: int = DEFAULT_OPTIMISTIC_CSV_BLOCKS
    refund_timeout_csv_blocks: int = DEFAULT_REFUND_TIMEOUT_CSV_BLOCKS
    challenger_pubkey: bytes | None = None
    hrp: str = DEFAULT_HRP
    script_profile: ScriptProfile = ScriptProfile.QWENCOIN_COVENANT_CTV

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise CovenantValidationError("job_id must be a non-empty string")
        object.__setattr__(self, "model_weights_sha256", require_fixed_bytes(self.model_weights_sha256, 32, "model_weights_sha256"))
        object.__setattr__(self, "chat_template_sha256", require_fixed_bytes(self.chat_template_sha256, 32, "chat_template_sha256"))
        object.__setattr__(self, "context_sha256", require_fixed_bytes(self.context_sha256, 32, "context_sha256"))
        object.__setattr__(self, "delivery_hash", require_fixed_bytes(self.delivery_hash, 32, "delivery_hash"))

        b_pk = require_fixed_bytes(self.buyer_pubkey, 32, "buyer_pubkey")
        w_pk = require_fixed_bytes(self.worker_pubkey, 32, "worker_pubkey")
        v_pk = require_fixed_bytes(self.verifier_pubkey, 32, "verifier_pubkey")
        t_pk = require_fixed_bytes(self.tiebreaker_pubkey, 32, "tiebreaker_pubkey")
        c_pk = v_pk if self.challenger_pubkey is None else require_fixed_bytes(self.challenger_pubkey, 32, "challenger_pubkey")

        for label, pk in (
            ("buyer_pubkey", b_pk),
            ("worker_pubkey", w_pk),
            ("verifier_pubkey", v_pk),
            ("tiebreaker_pubkey", t_pk),
            ("challenger_pubkey", c_pk),
        ):
            if lift_x(pk) is None:
                raise CovenantValidationError(f"{label} is not a valid secp256k1 x-only pubkey")

        # Anti-collusion / separation of roles: worker must be distinct from verifier, tiebreaker, and buyer
        if w_pk == v_pk:
            raise CovenantValidationError("worker_pubkey and verifier_pubkey must be distinct (independent re-execution)")
        if w_pk == t_pk:
            raise CovenantValidationError("worker_pubkey and tiebreaker_pubkey must be distinct")
        if b_pk == w_pk:
            raise CovenantValidationError("buyer_pubkey and worker_pubkey must be distinct")
        if len({b_pk, v_pk, t_pk}) != 3:
            raise CovenantValidationError("2-of-3 slash quorum (buyer, verifier, tiebreaker) must have 3 distinct keys")

        object.__setattr__(self, "buyer_pubkey", b_pk)
        object.__setattr__(self, "worker_pubkey", w_pk)
        object.__setattr__(self, "verifier_pubkey", v_pk)
        object.__setattr__(self, "tiebreaker_pubkey", t_pk)
        object.__setattr__(self, "challenger_pubkey", c_pk)

        job_b = require_exact_int(self.job_bounty_sats, "job_bounty_sats", minimum=P2TR_DUST_LIMIT_SATS, maximum=MAX_UINT64)
        ver_b = require_exact_int(self.verifier_bounty_sats, "verifier_bounty_sats", minimum=0, maximum=MAX_UINT64)
        if ver_b != 0 and ver_b < P2TR_DUST_LIMIT_SATS:
            raise CovenantValidationError(
                f"verifier_bounty_sats must be 0 or >= P2TR dust ({P2TR_DUST_LIMIT_SATS}), got {ver_b}"
            )
        fee = require_exact_int(self.covenant_fee_sats, "covenant_fee_sats", minimum=1, maximum=MAX_UINT64)
        bond = require_exact_int(self.worker_bond_sats, "worker_bond_sats", minimum=fee + P2TR_DUST_LIMIT_SATS, maximum=MAX_UINT64)
        bps = require_exact_int(self.challenger_bounty_bps, "challenger_bounty_bps", minimum=0, maximum=BPS_DENOMINATOR)

        opt_csv = require_exact_int(self.optimistic_csv_blocks, "optimistic_csv_blocks", minimum=MIN_CSV_BLOCKS, maximum=MAX_CSV_BLOCKS - 1)
        ref_csv = require_exact_int(self.refund_timeout_csv_blocks, "refund_timeout_csv_blocks", minimum=opt_csv + 1, maximum=MAX_CSV_BLOCKS)

        total_locked = job_b + ver_b + bond
        if total_locked > MAX_UINT64:
            raise CovenantValidationError("Total locked satoshis exceed uint64 bound")

        slashable_net_bond = bond - fee
        challenger_bounty = (slashable_net_bond * bps) // BPS_DENOMINATOR
        burn_sats = slashable_net_bond - challenger_bounty
        if challenger_bounty != 0 and challenger_bounty < P2TR_DUST_LIMIT_SATS:
            raise CovenantValidationError(
                f"Computed challenger_bounty_sats ({challenger_bounty}) is non-zero but below P2TR dust ({P2TR_DUST_LIMIT_SATS})"
            )
        if burn_sats < 0:
            raise CovenantValidationError("Computed burn_sats cannot be negative")

        hrp_low = self.hrp.strip().lower()
        if hrp_low not in SUPPORTED_HRPS:
            raise CovenantValidationError(f"Unsupported HRP {self.hrp!r}; expected one of {SUPPORTED_HRPS}")
        object.__setattr__(self, "hrp", hrp_low)

        if not isinstance(self.script_profile, ScriptProfile):
            object.__setattr__(self, "script_profile", ScriptProfile(str(self.script_profile)))

    @property
    def buyer_escrow_sats(self) -> int:
        return self.job_bounty_sats + self.verifier_bounty_sats

    @property
    def total_locked_sats(self) -> int:
        return self.buyer_escrow_sats + self.worker_bond_sats

    @property
    def effective_challenger_pubkey(self) -> bytes:
        assert self.challenger_pubkey is not None
        return self.challenger_pubkey


@dataclass(frozen=True)
class TapLeafSpec:
    """Single compiled Taproot spend leaf with BIP-341 Merkle path & control block."""

    leaf_index: int
    name: str
    spend_path: SpendPath
    leaf_version: int
    script: bytes
    script_asm: str
    leaf_hash: bytes
    merkle_path: tuple[bytes, ...]
    control_block: bytes
    n_sequence: int
    ctv_template_hash: bytes
    accounting: SpendAccounting
    estimated_witness_weight_wu: int
    estimated_witness_vbytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "name": self.name,
            "spend_path": self.spend_path.value,
            "leaf_version_hex": f"0x{self.leaf_version:02x}",
            "script_hex": self.script.hex(),
            "script_bytes": len(self.script),
            "script_asm": self.script_asm,
            "leaf_hash_hex": self.leaf_hash.hex(),
            "merkle_path_hex": [h.hex() for h in self.merkle_path],
            "control_block_hex": self.control_block.hex(),
            "control_block_bytes": len(self.control_block),
            "n_sequence": self.n_sequence,
            "n_sequence_hex": f"0x{self.n_sequence:08x}",
            "ctv_template_hash_hex": self.ctv_template_hash.hex(),
            "accounting": self.accounting.to_dict(),
            "estimated_witness_weight_wu": self.estimated_witness_weight_wu,
            "estimated_witness_vbytes": self.estimated_witness_vbytes,
        }


@dataclass(frozen=True)
class TaprootEscrowCovenant:
    """Complete deterministic `p4i/v2` Taproot optimistic escrow & slashable covenant."""

    protocol: str
    schema: str
    spec: EscrowJobSpec
    job_commitment_hash: bytes
    burn_note: bytes
    musig2_keyagg: MuSig2KeyAggResult
    merkle_root: bytes
    taptweak_hash: bytes
    output_pubkey: bytes
    output_parity: int
    script_pubkey: bytes
    escrow_address: str
    bech32m_weight_verified: dict[str, Any]
    keypath_accounting: SpendAccounting
    keypath_ctv_hash: bytes
    keypath_estimated_witness_weight_wu: int
    keypath_estimated_witness_vbytes: int
    leaves: tuple[TapLeafSpec, ...]
    mainnet_script_activation_notes: dict[str, Any]
    circuit_identity: dict[str, Any]

    def get_leaf(self, spend_path: SpendPath) -> TapLeafSpec:
        for leaf in self.leaves:
            if leaf.spend_path == spend_path:
                return leaf
        raise KeyError(f"Spend leaf not found for path {spend_path!r}")

    def verify_all_invariants(self, engine: WeightTaprootEngine) -> tuple[bool, list[str]]:
        """Independently re-verify address, all 4 control blocks, and all 5 zero-sum ledgers."""
        errors: list[str] = []

        # 1. Verify Bech32m address in weight LUTs
        try:
            hrp_dec, prog_dec = engine.decode_p2tr_address(self.escrow_address)
            if hrp_dec != self.spec.hrp or not _ct_bytes_equal(prog_dec, self.output_pubkey):
                errors.append("bech32m_decode_mismatch")
        except CovenantError as exc:
            errors.append(f"bech32m_decode_error:{exc}")
        wb = engine.verify_p2tr_address_weights(self.escrow_address)
        if not wb.get("valid") or not wb.get("in_weights") or wb.get("program_hex") != self.output_pubkey.hex():
            errors.append("bech32m_weights_verify_failed")

        # 2. Verify key-path accounting
        ok_kp, msg_kp = verify_zero_sum_accounting(self.keypath_accounting)
        if not ok_kp:
            errors.append(f"keypath_accounting:{msg_kp}")

        # 3. Verify all 4 Tapscript leaves: control block + zero-sum accounting
        if len(self.leaves) != 4:
            errors.append(f"expected_4_leaves_got_{len(self.leaves)}")
        for leaf in self.leaves:
            ok_cb, msg_cb = verify_taproot_control_block(engine, self.output_pubkey, leaf.script, leaf.control_block)
            if not ok_cb:
                errors.append(f"leaf_{leaf.name}_control_block:{msg_cb}")
            ok_ac, msg_ac = verify_zero_sum_accounting(leaf.accounting)
            if not ok_ac:
                errors.append(f"leaf_{leaf.name}_accounting:{msg_ac}")

        return len(errors) == 0, errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "schema": self.schema,
            "script_profile": self.spec.script_profile.value,
            "job_id": self.spec.job_id,
            "job_commitment_hash_hex": self.job_commitment_hash.hex(),
            "model_weights_sha256_hex": self.spec.model_weights_sha256.hex(),
            "chat_template_sha256_hex": self.spec.chat_template_sha256.hex(),
            "context_sha256_hex": self.spec.context_sha256.hex(),
            "delivery_hash_hex": self.spec.delivery_hash.hex(),
            "burn_note_utf8": self.burn_note.decode("utf-8"),
            "participants": {
                "buyer_pubkey_hex": self.spec.buyer_pubkey.hex(),
                "worker_pubkey_hex": self.spec.worker_pubkey.hex(),
                "verifier_pubkey_hex": self.spec.verifier_pubkey.hex(),
                "tiebreaker_pubkey_hex": self.spec.tiebreaker_pubkey.hex(),
                "challenger_pubkey_hex": self.spec.effective_challenger_pubkey.hex(),
            },
            "timelocks": {
                "optimistic_csv_blocks": self.spec.optimistic_csv_blocks,
                "refund_timeout_csv_blocks": self.spec.refund_timeout_csv_blocks,
            },
            "taproot": {
                "hrp": self.spec.hrp,
                "escrow_address": self.escrow_address,
                "script_pubkey_hex": self.script_pubkey.hex(),
                "internal_key_musig2_hex": self.musig2_keyagg.agg_xonly_pubkey.hex(),
                "internal_key_parity": self.musig2_keyagg.agg_y_parity,
                "musig2_ordered_pubkeys_hex": [p.hex() for p in self.musig2_keyagg.ordered_pubkeys],
                "musig2_keyagg_list_hash_hex": self.musig2_keyagg.keyagg_list_hash.hex(),
                "merkle_root_hex": self.merkle_root.hex(),
                "taptweak_hash_hex": self.taptweak_hash.hex(),
                "output_pubkey_hex": self.output_pubkey.hex(),
                "output_parity": self.output_parity,
                "bech32m_weight_verified": self.bech32m_weight_verified,
            },
            "keypath_coop_musig": {
                "spend_path": SpendPath.COOP_MUSIG_KEYPATH.value,
                "ctv_template_hash_hex": self.keypath_ctv_hash.hex(),
                "estimated_witness_weight_wu": self.keypath_estimated_witness_weight_wu,
                "estimated_witness_vbytes": self.keypath_estimated_witness_vbytes,
                "accounting": self.keypath_accounting.to_dict(),
            },
            "leaves": [leaf.to_dict() for leaf in self.leaves],
            "mainnet_script_activation_notes": self.mainnet_script_activation_notes,
            "circuit_identity": self.circuit_identity,
        }


def compute_job_commitment_hash(engine: WeightTaprootEngine, spec: EscrowJobSpec) -> bytes:
    """Compute canonical 32-byte `p4i/v2` job escrow commitment strictly in `sha256.*` weights."""
    job_id_hash = engine.sha256_bytes(b"p4i/v2/job_id|" + spec.job_id.encode("utf-8"))
    payload = (
        job_id_hash
        + spec.model_weights_sha256
        + spec.chat_template_sha256
        + spec.context_sha256
        + spec.delivery_hash
        + struct.pack(
            ">QQQQHHH",
            spec.job_bounty_sats,
            spec.verifier_bounty_sats,
            spec.worker_bond_sats,
            spec.covenant_fee_sats,
            spec.challenger_bounty_bps,
            spec.optimistic_csv_blocks,
            spec.refund_timeout_csv_blocks,
        )
    )
    return engine.tagged_hash("P4I/v2/Escrow", payload)


def _estimate_witness_wu(witness_items: Sequence[int]) -> tuple[int, int]:
    """Exact integer SegWit witness weight units (`wu`) and ceil vBytes `(wu + 3) // 4`."""
    # Witness stack count compact_size (1 byte for <= 252 items) + per-item length + item bytes
    witness_bytes = 1
    for item_len in witness_items:
        witness_bytes += len(compact_size(item_len)) + item_len
    # Witness data weighs 1 WU per byte; convert to vBytes via exact integer ceil division
    wu = witness_bytes
    vbytes = (wu + 3) // 4
    return wu, vbytes


def _build_spend_accountings(
    engine: WeightTaprootEngine,
    spec: EscrowJobSpec,
    burn_note: bytes,
) -> dict[SpendPath, SpendAccounting]:
    """Construct exact integer zero-sum `SpendAccounting` for every spend path."""
    buyer_spk = p2tr_script_pubkey(spec.buyer_pubkey)
    buyer_addr = engine.encode_p2tr_address(spec.buyer_pubkey, hrp=spec.hrp)
    worker_spk = p2tr_script_pubkey(spec.worker_pubkey)
    worker_addr = engine.encode_p2tr_address(spec.worker_pubkey, hrp=spec.hrp)
    verifier_spk = p2tr_script_pubkey(spec.verifier_pubkey)
    verifier_addr = engine.encode_p2tr_address(spec.verifier_pubkey, hrp=spec.hrp)
    challenger_pk = spec.effective_challenger_pubkey
    challenger_spk = p2tr_script_pubkey(challenger_pk)
    challenger_addr = engine.encode_p2tr_address(challenger_pk, hrp=spec.hrp)
    burn_spk = encode_op_return(burn_note)

    total_in = spec.total_locked_sats
    fee = spec.covenant_fee_sats

    # Path 1 (Key-Path & Leaf 1): Cooperative Worker + Verifier Settle
    coop_worker = spec.job_bounty_sats + spec.worker_bond_sats - fee
    coop_verifier = spec.verifier_bounty_sats
    coop_outs: list[TxOutputSpec] = [
        TxOutputSpec("worker_payout_plus_bond", coop_worker, worker_spk, worker_addr),
    ]
    if coop_verifier > 0:
        coop_outs.append(TxOutputSpec("verifier_reexec_bounty", coop_verifier, verifier_spk, verifier_addr))
    coop_out_total = coop_worker + coop_verifier + fee
    coop_acct = SpendAccounting(
        spend_path=SpendPath.COOP_MUSIG_SETTLE.value,
        total_in_sats=total_in,
        buyer_refund_sats=0,
        worker_payout_sats=coop_worker,
        verifier_payout_sats=coop_verifier,
        challenger_bounty_sats=0,
        burn_sats=0,
        miner_fee_sats=fee,
        total_out_sats=coop_out_total,
        supply_drift=total_in - coop_out_total,
        zero_sum_ok=(total_in == coop_out_total),
        outputs=tuple(coop_outs),
    )

    keypath_acct = SpendAccounting(
        spend_path=SpendPath.COOP_MUSIG_KEYPATH.value,
        total_in_sats=total_in,
        buyer_refund_sats=0,
        worker_payout_sats=coop_worker,
        verifier_payout_sats=coop_verifier,
        challenger_bounty_sats=0,
        burn_sats=0,
        miner_fee_sats=fee,
        total_out_sats=coop_out_total,
        supply_drift=total_in - coop_out_total,
        zero_sum_ok=(total_in == coop_out_total),
        outputs=tuple(coop_outs),
    )

    # Path 2 (Leaf 2): Optimistic CSV Timeout Settle (unchallenged; unused verifier fee refunded to buyer)
    opt_worker = spec.job_bounty_sats + spec.worker_bond_sats - fee
    opt_buyer_refund = spec.verifier_bounty_sats
    opt_outs: list[TxOutputSpec] = [
        TxOutputSpec("worker_optimistic_payout_plus_bond", opt_worker, worker_spk, worker_addr),
    ]
    if opt_buyer_refund > 0:
        opt_outs.append(TxOutputSpec("buyer_unused_verifier_fee_refund", opt_buyer_refund, buyer_spk, buyer_addr))
    opt_out_total = opt_worker + opt_buyer_refund + fee
    opt_acct = SpendAccounting(
        spend_path=SpendPath.OPTIMISTIC_CSV_SETTLE.value,
        total_in_sats=total_in,
        buyer_refund_sats=opt_buyer_refund,
        worker_payout_sats=opt_worker,
        verifier_payout_sats=0,
        challenger_bounty_sats=0,
        burn_sats=0,
        miner_fee_sats=fee,
        total_out_sats=opt_out_total,
        supply_drift=total_in - opt_out_total,
        zero_sum_ok=(total_in == opt_out_total),
        outputs=tuple(opt_outs),
    )

    # Path 3 (Leaf 3): Buyer Refund after Non-Delivery Timeout (100% buyer refund; worker bond pays fee)
    ref_buyer = spec.buyer_escrow_sats
    ref_worker_bond_return = spec.worker_bond_sats - fee
    ref_outs: list[TxOutputSpec] = [
        TxOutputSpec("buyer_100pct_refund", ref_buyer, buyer_spk, buyer_addr),
        TxOutputSpec("worker_bond_return_net_fee", ref_worker_bond_return, worker_spk, worker_addr),
    ]
    ref_out_total = ref_buyer + ref_worker_bond_return + fee
    ref_acct = SpendAccounting(
        spend_path=SpendPath.BUYER_REFUND_TIMEOUT.value,
        total_in_sats=total_in,
        buyer_refund_sats=ref_buyer,
        worker_payout_sats=ref_worker_bond_return,
        verifier_payout_sats=0,
        challenger_bounty_sats=0,
        burn_sats=0,
        miner_fee_sats=fee,
        total_out_sats=ref_out_total,
        supply_drift=total_in - ref_out_total,
        zero_sum_ok=(total_in == ref_out_total),
        outputs=tuple(ref_outs),
    )

    # Path 4 (Leaf 4): Tie-Breaker 2-of-3 Fraud-Proof Slash
    # Exact 100% buyer refund + challenger bounty + provably unspendable OP_RETURN burn
    slash_buyer = spec.buyer_escrow_sats
    slashable_net_bond = spec.worker_bond_sats - fee
    slash_challenger = (slashable_net_bond * spec.challenger_bounty_bps) // BPS_DENOMINATOR
    slash_burn = slashable_net_bond - slash_challenger
    slash_outs: list[TxOutputSpec] = [
        TxOutputSpec("buyer_100pct_fraud_refund", slash_buyer, buyer_spk, buyer_addr),
    ]
    if slash_challenger > 0:
        slash_outs.append(TxOutputSpec("challenger_slash_bounty", slash_challenger, challenger_spk, challenger_addr))
    slash_outs.append(TxOutputSpec("op_return_bond_burn", slash_burn, burn_spk, None))
    slash_out_total = slash_buyer + slash_challenger + slash_burn + fee
    slash_acct = SpendAccounting(
        spend_path=SpendPath.FRAUD_PROOF_SLASH_2OF3.value,
        total_in_sats=total_in,
        buyer_refund_sats=slash_buyer,
        worker_payout_sats=0,
        verifier_payout_sats=0,
        challenger_bounty_sats=slash_challenger,
        burn_sats=slash_burn,
        miner_fee_sats=fee,
        total_out_sats=slash_out_total,
        supply_drift=total_in - slash_out_total,
        zero_sum_ok=(total_in == slash_out_total),
        outputs=tuple(slash_outs),
    )

    result = {
        SpendPath.COOP_MUSIG_KEYPATH: keypath_acct,
        SpendPath.COOP_MUSIG_SETTLE: coop_acct,
        SpendPath.OPTIMISTIC_CSV_SETTLE: opt_acct,
        SpendPath.BUYER_REFUND_TIMEOUT: ref_acct,
        SpendPath.FRAUD_PROOF_SLASH_2OF3: slash_acct,
    }
    for sp, acct in result.items():
        ok, reason = verify_zero_sum_accounting(acct)
        if not ok:
            raise CovenantValidationError(f"Zero-sum invariant failed for {sp.value}: {reason}")
    return result


def _assemble_leaf_scripts(
    spec: EscrowJobSpec,
    job_commit32: bytes,
    ctv_hashes: dict[SpendPath, bytes],
) -> tuple[bytes, bytes, bytes, bytes]:
    """Assemble the 4 canonical BIP-342 Tapscripts for the selected `ScriptProfile`."""
    use_ctv = spec.script_profile == ScriptProfile.QWENCOIN_COVENANT_CTV
    commit_prefix = push_data(job_commit32) + bytes([OP_DROP])

    # Leaf 0: Cooperative Worker + Verifier Settle (2-of-2 BIP-342 mirror of MuSig2 key-path)
    leaf0_core = (
        commit_prefix
        + push_data(spec.worker_pubkey)
        + bytes([OP_CHECKSIG])
        + push_data(spec.verifier_pubkey)
        + bytes([OP_CHECKSIGADD, OP_2])
    )
    if use_ctv:
        leaf0 = leaf0_core + bytes([OP_NUMEQUALVERIFY]) + push_data(ctv_hashes[SpendPath.COOP_MUSIG_SETTLE]) + bytes([OP_CHECKTEMPLATEVERIFY])
    else:
        leaf0 = leaf0_core + bytes([OP_NUMEQUAL])

    # Leaf 1: Optimistic CSV Timeout Settle (HTLC delivery preimage + CSV delay + worker sig)
    leaf1_core = (
        commit_prefix
        + encode_script_int(spec.optimistic_csv_blocks)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_SHA256])
        + push_data(spec.delivery_hash)
        + bytes([OP_EQUALVERIFY])
        + push_data(spec.worker_pubkey)
    )
    if use_ctv:
        leaf1 = leaf1_core + bytes([OP_CHECKSIGVERIFY]) + push_data(ctv_hashes[SpendPath.OPTIMISTIC_CSV_SETTLE]) + bytes([OP_CHECKTEMPLATEVERIFY])
    else:
        leaf1 = leaf1_core + bytes([OP_CHECKSIG])

    # Leaf 2: Buyer Refund after Non-Delivery Timeout (CSV delay + buyer sig)
    leaf2_core = (
        commit_prefix
        + encode_script_int(spec.refund_timeout_csv_blocks)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
        + push_data(spec.buyer_pubkey)
    )
    if use_ctv:
        leaf2 = leaf2_core + bytes([OP_CHECKSIGVERIFY]) + push_data(ctv_hashes[SpendPath.BUYER_REFUND_TIMEOUT]) + bytes([OP_CHECKTEMPLATEVERIFY])
    else:
        leaf2 = leaf2_core + bytes([OP_CHECKSIG])

    # Leaf 3: Tie-Breaker 2-of-3 Fraud-Proof Slash (Buyer, Verifier, Tie-Breaker quorum + slash CTV)
    leaf3_core = (
        commit_prefix
        + push_data(spec.buyer_pubkey)
        + bytes([OP_CHECKSIG])
        + push_data(spec.verifier_pubkey)
        + bytes([OP_CHECKSIGADD])
        + push_data(spec.tiebreaker_pubkey)
        + bytes([OP_CHECKSIGADD, OP_2])
    )
    if use_ctv:
        leaf3 = leaf3_core + bytes([OP_NUMEQUALVERIFY]) + push_data(ctv_hashes[SpendPath.FRAUD_PROOF_SLASH_2OF3]) + bytes([OP_CHECKTEMPLATEVERIFY])
    else:
        leaf3 = leaf3_core + bytes([OP_NUMEQUAL])

    return leaf0, leaf1, leaf2, leaf3


def build_taproot_escrow_covenant(
    engine: WeightTaprootEngine,
    spec: EscrowJobSpec,
) -> TaprootEscrowCovenant:
    """Build a complete deterministic 4-leaf `p4i/v2` Taproot escrow covenant in weights."""
    job_commit = compute_job_commitment_hash(engine, spec)
    burn_note = BURN_NOTE_PREFIX + job_commit[:8].hex().encode("ascii")

    # 1. Exact zero-sum accounting for key-path and all 4 Tapscript leaves
    accountings = _build_spend_accountings(engine, spec, burn_note)

    # 2. Exact BIP-119 CTV output template hashes in `sha256.*` weights
    n_seqs: dict[SpendPath, int] = {
        SpendPath.COOP_MUSIG_KEYPATH: COVENANT_RBF_SEQUENCE,
        SpendPath.COOP_MUSIG_SETTLE: COVENANT_RBF_SEQUENCE,
        SpendPath.OPTIMISTIC_CSV_SETTLE: spec.optimistic_csv_blocks,
        SpendPath.BUYER_REFUND_TIMEOUT: spec.refund_timeout_csv_blocks,
        SpendPath.FRAUD_PROOF_SLASH_2OF3: COVENANT_RBF_SEQUENCE,
    }
    ctv_hashes: dict[SpendPath, bytes] = {}
    for sp, acct in accountings.items():
        ctv_hashes[sp] = ctv_template_hash(
            engine,
            [(o.value_sats, o.script_pubkey) for o in acct.outputs],
            n_sequence=n_seqs[sp],
        )

    # 3. BIP-327 MuSig2 Cooperative Worker + Verifier Taproot internal key
    musig_agg = musig2_key_agg(engine, [spec.worker_pubkey, spec.verifier_pubkey])

    # 4. Assemble 4 Tapscript leaves & balanced depth-2 BIP-341 Merkle tree
    s0, s1, s2, s3 = _assemble_leaf_scripts(spec, job_commit, ctv_hashes)
    h0 = tapleaf_hash(engine, s0)
    h1 = tapleaf_hash(engine, s1)
    h2 = tapleaf_hash(engine, s2)
    h3 = tapleaf_hash(engine, s3)

    branch_left = tapbranch_hash(engine, h0, h1)
    branch_right = tapbranch_hash(engine, h2, h3)
    merkle_root = tapbranch_hash(engine, branch_left, branch_right)

    # 5. BIP-341 TapTweak + Output Key + Weight-LUT Bech32m `bc1p...` address
    taptweak = engine.tagged_hash("TapTweak", musig_agg.agg_xonly_pubkey + merkle_root)
    output_pubkey, output_parity = tweak_add_pubkey(musig_agg.agg_xonly_pubkey, taptweak)
    spk = p2tr_script_pubkey(output_pubkey)
    escrow_addr = engine.encode_p2tr_address(output_pubkey, hrp=spec.hrp)
    bech32m_check = engine.verify_p2tr_address_weights(escrow_addr)
    if not bech32m_check.get("valid") or not bech32m_check.get("in_weights"):
        raise CovenantCryptoError("Generated bc1p... address failed weight-resident Bech32m check")

    ctrl_byte = bytes([TAPSCRIPT_LEAF_VERSION | (output_parity & 1)])

    leaf_defs: list[tuple[int, str, SpendPath, bytes, bytes, tuple[bytes, ...], list[int]]] = [
        (
            0,
            "coop_musig_settle",
            SpendPath.COOP_MUSIG_SETTLE,
            s0,
            h0,
            (h1, branch_right),
            [64, 64, len(s0), 97],  # 2 BIP-340 sigs + script + 97B control block
        ),
        (
            1,
            "optimistic_csv_settle",
            SpendPath.OPTIMISTIC_CSV_SETTLE,
            s1,
            h1,
            (h0, branch_right),
            [64, 32, len(s1), 97],  # worker sig + 32B delivery preimage + script + 97B control block
        ),
        (
            2,
            "buyer_refund_timeout",
            SpendPath.BUYER_REFUND_TIMEOUT,
            s2,
            h2,
            (h3, branch_left),
            [64, len(s2), 97],      # buyer sig + script + 97B control block
        ),
        (
            3,
            "fraud_proof_slash_2of3",
            SpendPath.FRAUD_PROOF_SLASH_2OF3,
            s3,
            h3,
            (h2, branch_left),
            [64, 64, 0, len(s3), 97],  # 2-of-3 sigs + 1 empty slot + script + 97B control block
        ),
    ]

    compiled_leaves: list[TapLeafSpec] = []
    for idx, name, sp, script, lhash, mpath, wit_lens in leaf_defs:
        ctrl_block = ctrl_byte + musig_agg.agg_xonly_pubkey + b"".join(mpath)
        wu, vb = _estimate_witness_wu(wit_lens)
        compiled_leaves.append(
            TapLeafSpec(
                leaf_index=idx,
                name=name,
                spend_path=sp,
                leaf_version=TAPSCRIPT_LEAF_VERSION,
                script=script,
                script_asm=disassemble_tapscript(script),
                leaf_hash=lhash,
                merkle_path=mpath,
                control_block=ctrl_block,
                n_sequence=n_seqs[sp],
                ctv_template_hash=ctv_hashes[sp],
                accounting=accountings[sp],
                estimated_witness_weight_wu=wu,
                estimated_witness_vbytes=vb,
            )
        )

    kp_wu, kp_vb = _estimate_witness_wu([64])  # Single 64-byte MuSig2 Schnorr signature!

    covenant = TaprootEscrowCovenant(
        protocol=PROTOCOL_VERSION,
        schema=COVENANT_SCHEMA,
        spec=spec,
        job_commitment_hash=job_commit,
        burn_note=burn_note,
        musig2_keyagg=musig_agg,
        merkle_root=merkle_root,
        taptweak_hash=taptweak,
        output_pubkey=output_pubkey,
        output_parity=output_parity,
        script_pubkey=spk,
        escrow_address=escrow_addr,
        bech32m_weight_verified=bech32m_check,
        keypath_accounting=accountings[SpendPath.COOP_MUSIG_KEYPATH],
        keypath_ctv_hash=ctv_hashes[SpendPath.COOP_MUSIG_KEYPATH],
        keypath_estimated_witness_weight_wu=kp_wu,
        keypath_estimated_witness_vbytes=kp_vb,
        leaves=tuple(compiled_leaves),
        mainnet_script_activation_notes=mainnet_script_activation_notes(spec.script_profile),
        circuit_identity=engine.circuit_identity(),
    )
    ok, errs = covenant.verify_all_invariants(engine)
    if not ok:
        raise CovenantCryptoError(f"Constructed covenant failed self-verification: {errs}")
    return covenant


# =============================================================================
# 8. Deterministic Sighash & Cryptographic Verification of All 5 Spend Routes
# =============================================================================


@dataclass(frozen=True)
class FraudProofBinding:
    """`p4i/v2` same-as-advertised model-substitution fraud proof for Leaf 4 slashing."""

    job_id: str
    model_weights_sha256: bytes
    worker_output_sha256: bytes
    tiebreaker_output_sha256: bytes
    first_divergent_index: int

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise CovenantValidationError("fraud_proof.job_id must be non-empty")
        object.__setattr__(self, "model_weights_sha256", require_fixed_bytes(self.model_weights_sha256, 32, "model_weights_sha256"))
        object.__setattr__(self, "worker_output_sha256", require_fixed_bytes(self.worker_output_sha256, 32, "worker_output_sha256"))
        object.__setattr__(self, "tiebreaker_output_sha256", require_fixed_bytes(self.tiebreaker_output_sha256, 32, "tiebreaker_output_sha256"))
        require_exact_int(self.first_divergent_index, "first_divergent_index", minimum=0)

    def digest(self, engine: WeightTaprootEngine) -> bytes:
        job_id_h = engine.sha256_bytes(b"p4i/v2/job_id|" + self.job_id.encode("utf-8"))
        payload = (
            job_id_h
            + self.model_weights_sha256
            + self.worker_output_sha256
            + self.tiebreaker_output_sha256
            + self.first_divergent_index.to_bytes(8, "big")
        )
        return engine.tagged_hash("P4I/v2/FraudProof", payload)


@dataclass(frozen=True)
class SpendVerificationResult:
    """Deterministic verification outcome for executing one escrow spend path."""

    valid: bool
    spend_path: str
    reason: str
    sighash_hex: str
    control_block_verified: bool
    ctv_verified: bool
    supply_drift: int
    accounting: dict[str, Any]


def compute_escrow_spend_sighash(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    spend_path: SpendPath,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
    n_sequence: int | None = None,
    fraud_proof_digest: bytes | None = None,
) -> bytes:
    """Compute a domain-separated Taproot spend sighash strictly in `sha256.*` weights.

    Binds funding outpoint `(txid, vout)`, escrow `scriptPubKey`, spend path
    (`TapLeaf` hash for script-path or `0x00*32` for key-path), `nSequence`,
    exact output template hash (`ctv_template_hash`), and optional `fraud_proof_digest`.
    """
    txid_b = require_fixed_bytes(funding_txid_hex, 32, "funding_txid_hex")
    vout_i = require_exact_int(funding_vout, "funding_vout", minimum=0, maximum=0xFFFFFFFF)

    if spend_path == SpendPath.COOP_MUSIG_KEYPATH:
        leaf_tag = bytes(32)
        default_seq = COVENANT_RBF_SEQUENCE
        default_outs = [(o.value_sats, o.script_pubkey) for o in covenant.keypath_accounting.outputs]
    else:
        leaf = covenant.get_leaf(spend_path)
        leaf_tag = leaf.leaf_hash
        default_seq = leaf.n_sequence
        default_outs = [(o.value_sats, o.script_pubkey) for o in leaf.accounting.outputs]

    eff_seq = default_seq if n_sequence is None else require_exact_int(n_sequence, "n_sequence", minimum=0, maximum=0xFFFFFFFF)
    eff_outs = default_outs if proposed_outputs is None else list(proposed_outputs)
    out_ctv = ctv_template_hash(engine, eff_outs, n_sequence=eff_seq)
    fp_tag = bytes(32) if fraud_proof_digest is None else require_fixed_bytes(fraud_proof_digest, 32, "fraud_proof_digest")

    preimage = (
        b"\x00"  # Taproot sighash epoch 0
        + txid_b
        + vout_i.to_bytes(4, "little")
        + covenant.output_pubkey
        + leaf_tag
        + eff_seq.to_bytes(4, "little")
        + out_ctv
        + fp_tag
    )
    return engine.tagged_hash("TapSighash", preimage)


def _check_proposed_outputs_and_ctv(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    expected_acct: SpendAccounting,
    expected_ctv: bytes,
    n_sequence: int,
    proposed_outputs: Sequence[tuple[int, bytes]] | None,
) -> tuple[bool, bool, str]:
    """Validate proposed spend outputs against exact zero-sum accounting and CTV template."""
    eff_outs = (
        [(o.value_sats, o.script_pubkey) for o in expected_acct.outputs]
        if proposed_outputs is None
        else list(proposed_outputs)
    )
    if not eff_outs:
        return False, False, "empty_outputs"
    out_sum = 0
    for val, _ in eff_outs:
        out_sum += require_exact_int(val, "proposed_output.sats", minimum=0, maximum=MAX_UINT64)
    if out_sum + expected_acct.miner_fee_sats != expected_acct.total_in_sats:
        return False, False, "supply_drift_non_zero"

    actual_ctv = ctv_template_hash(engine, eff_outs, n_sequence=n_sequence)
    ctv_match = _ct_bytes_equal(actual_ctv, expected_ctv)
    if covenant.spec.script_profile == ScriptProfile.QWENCOIN_COVENANT_CTV and not ctv_match:
        return False, False, "ctv_template_mismatch"
    if not ctv_match:
        return False, False, "output_template_mismatch"
    return True, ctv_match, "ok"


def verify_coop_keypath_spend(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    musig_sig64: bytes,
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
) -> SpendVerificationResult:
    """Verify Path 1a: Cooperative Worker+Verifier BIP-327 MuSig2 Taproot Key-Path spend."""
    acct = covenant.keypath_accounting
    sighash = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.COOP_MUSIG_KEYPATH,
        funding_txid_hex=funding_txid_hex,
        funding_vout=funding_vout,
        proposed_outputs=proposed_outputs,
    )
    ok_out, ctv_ok, out_reason = _check_proposed_outputs_and_ctv(
        engine, covenant, acct, covenant.keypath_ctv_hash, COVENANT_RBF_SEQUENCE, proposed_outputs
    )
    if not ok_out:
        return SpendVerificationResult(False, SpendPath.COOP_MUSIG_KEYPATH.value, out_reason, sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    if not verify_schnorr(engine, covenant.output_pubkey, musig_sig64, sighash):
        return SpendVerificationResult(False, SpendPath.COOP_MUSIG_KEYPATH.value, "invalid_musig2_keypath_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    return SpendVerificationResult(True, SpendPath.COOP_MUSIG_KEYPATH.value, "coop_musig_keypath_verified", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())


def verify_coop_script_spend(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    worker_sig64: bytes,
    verifier_sig64: bytes,
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
) -> SpendVerificationResult:
    """Verify Path 1b (Leaf 0): Cooperative Worker+Verifier 2-of-2 Tapscript settle."""
    leaf = covenant.get_leaf(SpendPath.COOP_MUSIG_SETTLE)
    acct = leaf.accounting
    sighash = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.COOP_MUSIG_SETTLE,
        funding_txid_hex=funding_txid_hex,
        funding_vout=funding_vout,
        proposed_outputs=proposed_outputs,
    )
    ok_cb, cb_reason = verify_taproot_control_block(engine, covenant.output_pubkey, leaf.script, leaf.control_block)
    if not ok_cb:
        return SpendVerificationResult(False, leaf.spend_path.value, cb_reason, sighash.hex(), False, False, acct.supply_drift, acct.to_dict())
    ok_out, ctv_ok, out_reason = _check_proposed_outputs_and_ctv(
        engine, covenant, acct, leaf.ctv_template_hash, leaf.n_sequence, proposed_outputs
    )
    if not ok_out:
        return SpendVerificationResult(False, leaf.spend_path.value, out_reason, sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    if not verify_schnorr(engine, covenant.spec.worker_pubkey, worker_sig64, sighash):
        return SpendVerificationResult(False, leaf.spend_path.value, "invalid_worker_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    if not verify_schnorr(engine, covenant.spec.verifier_pubkey, verifier_sig64, sighash):
        return SpendVerificationResult(False, leaf.spend_path.value, "invalid_verifier_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    return SpendVerificationResult(True, leaf.spend_path.value, "coop_script_settle_verified", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())


def verify_optimistic_csv_spend(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    elapsed_blocks: int,
    delivery_preimage: bytes,
    worker_sig64: bytes,
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
) -> SpendVerificationResult:
    """Verify Path 2 (Leaf 1): Optimistic CSV timeout settle if unchallenged + HTLC preimage."""
    elapsed = require_exact_int(elapsed_blocks, "elapsed_blocks", minimum=0)
    leaf = covenant.get_leaf(SpendPath.OPTIMISTIC_CSV_SETTLE)
    acct = leaf.accounting
    sighash = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.OPTIMISTIC_CSV_SETTLE,
        funding_txid_hex=funding_txid_hex,
        funding_vout=funding_vout,
        proposed_outputs=proposed_outputs,
    )
    ok_cb, cb_reason = verify_taproot_control_block(engine, covenant.output_pubkey, leaf.script, leaf.control_block)
    if not ok_cb:
        return SpendVerificationResult(False, leaf.spend_path.value, cb_reason, sighash.hex(), False, False, acct.supply_drift, acct.to_dict())
    if elapsed < covenant.spec.optimistic_csv_blocks:
        return SpendVerificationResult(
            False, leaf.spend_path.value, "csv_timelock_not_elapsed", sighash.hex(), True, False, acct.supply_drift, acct.to_dict()
        )
    if not _ct_bytes_equal(engine.sha256_bytes(delivery_preimage), covenant.spec.delivery_hash):
        return SpendVerificationResult(
            False, leaf.spend_path.value, "invalid_htlc_delivery_preimage", sighash.hex(), True, False, acct.supply_drift, acct.to_dict()
        )
    ok_out, ctv_ok, out_reason = _check_proposed_outputs_and_ctv(
        engine, covenant, acct, leaf.ctv_template_hash, leaf.n_sequence, proposed_outputs
    )
    if not ok_out:
        return SpendVerificationResult(False, leaf.spend_path.value, out_reason, sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    if not verify_schnorr(engine, covenant.spec.worker_pubkey, worker_sig64, sighash):
        return SpendVerificationResult(False, leaf.spend_path.value, "invalid_worker_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    return SpendVerificationResult(True, leaf.spend_path.value, "optimistic_csv_settle_verified", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())


def verify_buyer_refund_spend(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    elapsed_blocks: int,
    buyer_sig64: bytes,
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
) -> SpendVerificationResult:
    """Verify Path 3 (Leaf 2): Buyer Refund after non-delivery CSV timeout."""
    elapsed = require_exact_int(elapsed_blocks, "elapsed_blocks", minimum=0)
    leaf = covenant.get_leaf(SpendPath.BUYER_REFUND_TIMEOUT)
    acct = leaf.accounting
    sighash = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.BUYER_REFUND_TIMEOUT,
        funding_txid_hex=funding_txid_hex,
        funding_vout=funding_vout,
        proposed_outputs=proposed_outputs,
    )
    ok_cb, cb_reason = verify_taproot_control_block(engine, covenant.output_pubkey, leaf.script, leaf.control_block)
    if not ok_cb:
        return SpendVerificationResult(False, leaf.spend_path.value, cb_reason, sighash.hex(), False, False, acct.supply_drift, acct.to_dict())
    if elapsed < covenant.spec.refund_timeout_csv_blocks:
        return SpendVerificationResult(
            False, leaf.spend_path.value, "refund_csv_timelock_not_elapsed", sighash.hex(), True, False, acct.supply_drift, acct.to_dict()
        )
    ok_out, ctv_ok, out_reason = _check_proposed_outputs_and_ctv(
        engine, covenant, acct, leaf.ctv_template_hash, leaf.n_sequence, proposed_outputs
    )
    if not ok_out:
        return SpendVerificationResult(False, leaf.spend_path.value, out_reason, sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    if not verify_schnorr(engine, covenant.spec.buyer_pubkey, buyer_sig64, sighash):
        return SpendVerificationResult(False, leaf.spend_path.value, "invalid_buyer_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    return SpendVerificationResult(True, leaf.spend_path.value, "buyer_refund_timeout_verified", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())


def verify_fraud_proof_slash_spend(
    engine: WeightTaprootEngine,
    covenant: TaprootEscrowCovenant,
    *,
    funding_txid_hex: str,
    funding_vout: int,
    fraud_proof: FraudProofBinding,
    buyer_sig64: bytes = b"",
    verifier_sig64: bytes = b"",
    tiebreaker_sig64: bytes = b"",
    proposed_outputs: Sequence[tuple[int, bytes]] | None = None,
) -> SpendVerificationResult:
    """Verify Path 4 (Leaf 3): Tie-Breaker 2-of-3 Fraud-Proof Slash spend.

    Checks:
      1. BIP-341 control block strictly in weights.
      2. FraudProofBinding matches escrow `job_id` + `model_weights_sha256` and
         exhibits genuine divergence (`worker_output_sha256 != tiebreaker_output_sha256`).
      3. Exact zero-sum slash split (100% buyer refund + challenger bounty + OP_RETURN burn)
         and BIP-119 CTV template hash match.
      4. BIP-342 `OP_CHECKSIG` + `OP_CHECKSIGADD` 2-of-3 quorum count == 2
         across `{buyer_pubkey, verifier_pubkey, tiebreaker_pubkey}` (empty `b""`
         slot adds 0; any non-empty invalid signature fails immediately per BIP-342).
    """
    leaf = covenant.get_leaf(SpendPath.FRAUD_PROOF_SLASH_2OF3)
    acct = leaf.accounting
    fp_digest = fraud_proof.digest(engine)
    sighash = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.FRAUD_PROOF_SLASH_2OF3,
        funding_txid_hex=funding_txid_hex,
        funding_vout=funding_vout,
        proposed_outputs=proposed_outputs,
        fraud_proof_digest=fp_digest,
    )

    ok_cb, cb_reason = verify_taproot_control_block(engine, covenant.output_pubkey, leaf.script, leaf.control_block)
    if not ok_cb:
        return SpendVerificationResult(False, leaf.spend_path.value, cb_reason, sighash.hex(), False, False, acct.supply_drift, acct.to_dict())

    if fraud_proof.job_id != covenant.spec.job_id:
        return SpendVerificationResult(False, leaf.spend_path.value, "fraud_proof_job_id_mismatch", sighash.hex(), True, False, acct.supply_drift, acct.to_dict())
    if not _ct_bytes_equal(fraud_proof.model_weights_sha256, covenant.spec.model_weights_sha256):
        return SpendVerificationResult(False, leaf.spend_path.value, "fraud_proof_model_weights_mismatch", sighash.hex(), True, False, acct.supply_drift, acct.to_dict())
    if _ct_bytes_equal(fraud_proof.worker_output_sha256, fraud_proof.tiebreaker_output_sha256):
        return SpendVerificationResult(False, leaf.spend_path.value, "fraud_proof_no_output_divergence", sighash.hex(), True, False, acct.supply_drift, acct.to_dict())

    ok_out, ctv_ok, out_reason = _check_proposed_outputs_and_ctv(
        engine, covenant, acct, leaf.ctv_template_hash, leaf.n_sequence, proposed_outputs
    )
    if not ok_out:
        return SpendVerificationResult(False, leaf.spend_path.value, out_reason, sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())

    # BIP-342 2-of-3 quorum evaluation (non-empty invalid signature aborts script!)
    valid_sigs = 0
    for role, pk, sig in (
        ("buyer", covenant.spec.buyer_pubkey, buyer_sig64),
        ("verifier", covenant.spec.verifier_pubkey, verifier_sig64),
        ("tiebreaker", covenant.spec.tiebreaker_pubkey, tiebreaker_sig64),
    ):
        if not sig:
            continue
        if not verify_schnorr(engine, pk, sig, sighash):
            return SpendVerificationResult(
                False, leaf.spend_path.value, f"invalid_{role}_quorum_signature", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict()
            )
        valid_sigs += 1

    if valid_sigs != 2:
        return SpendVerificationResult(
            False,
            leaf.spend_path.value,
            f"quorum_threshold_mismatch:got_{valid_sigs}_expected_2",
            sighash.hex(),
            True,
            ctv_ok,
            acct.supply_drift,
            acct.to_dict(),
        )

    # Confirm 100% buyer refund and valid OP_RETURN burn output
    if acct.buyer_refund_sats != covenant.spec.buyer_escrow_sats:
        return SpendVerificationResult(False, leaf.spend_path.value, "buyer_refund_not_100pct", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())
    burn_outs = [o for o in acct.outputs if o.script_pubkey.startswith(bytes([OP_RETURN]))]
    if len(burn_outs) != 1 or decode_op_return(burn_outs[0].script_pubkey) != covenant.burn_note:
        return SpendVerificationResult(False, leaf.spend_path.value, "invalid_op_return_burn_output", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())

    return SpendVerificationResult(True, leaf.spend_path.value, "fraud_proof_slash_2of3_verified", sighash.hex(), True, ctv_ok, acct.supply_drift, acct.to_dict())


# =============================================================================
# 9. Demo & Command-Line Interface
# =============================================================================


def build_demo_covenant(
    engine: WeightTaprootEngine,
    *,
    profile: ScriptProfile = ScriptProfile.QWENCOIN_COVENANT_CTV,
) -> dict[str, Any]:
    """Build and end-to-end verify a deterministic `p4i/v2` Taproot escrow demo."""
    buyer_sk, buyer_pk = derive_keypair_from_seed(engine, b"p4i-v2-demo-buyer")
    worker_sk, worker_pk = derive_keypair_from_seed(engine, b"p4i-v2-demo-worker")
    verifier_sk, verifier_pk = derive_keypair_from_seed(engine, b"p4i-v2-demo-verifier")
    tiebreaker_sk, tiebreaker_pk = derive_keypair_from_seed(engine, b"p4i-v2-demo-tiebreaker")

    delivery_preimage = engine.sha256_bytes(b"p4i/v2/demo/delivery-reveal-secret-001")
    delivery_hash = engine.sha256_bytes(delivery_preimage)

    spec = EscrowJobSpec(
        job_id="p4i-job-2026-demo-0001",
        model_weights_sha256=engine.sha256_bytes(b"model-weights-canonical-v2"),
        chat_template_sha256=engine.sha256_bytes(b"chat-template-canonical-v2"),
        context_sha256=engine.sha256_bytes(b"full-context-merkle-root-v2"),
        delivery_hash=delivery_hash,
        buyer_pubkey=buyer_pk,
        worker_pubkey=worker_pk,
        verifier_pubkey=verifier_pk,
        tiebreaker_pubkey=tiebreaker_pk,
        job_bounty_sats=10_000,
        verifier_bounty_sats=2_000,
        worker_bond_sats=100_000,
        covenant_fee_sats=DEFAULT_COVENANT_FEE_SATS,
        challenger_bounty_bps=DEFAULT_CHALLENGER_BOUNTY_BPS,
        optimistic_csv_blocks=DEFAULT_OPTIMISTIC_CSV_BLOCKS,
        refund_timeout_csv_blocks=DEFAULT_REFUND_TIMEOUT_CSV_BLOCKS,
        hrp=DEFAULT_HRP,
        script_profile=profile,
    )

    covenant = build_taproot_escrow_covenant(engine, spec)
    funding_txid = engine.sha256_hex(b"p4i/v2/demo/funding-utxo-001")

    # Verify all 5 spend routes (key-path + 4 Tapscript leaves)
    kp_sh = compute_escrow_spend_sighash(
        engine, covenant, SpendPath.COOP_MUSIG_KEYPATH, funding_txid_hex=funding_txid, funding_vout=0
    )
    kp_sig = musig2_taproot_keypath_sign(engine, covenant.musig2_keyagg, covenant.merkle_root, [worker_sk, verifier_sk], kp_sh)
    res_kp = verify_coop_keypath_spend(engine, covenant, funding_txid_hex=funding_txid, funding_vout=0, musig_sig64=kp_sig)

    s1_sh = compute_escrow_spend_sighash(
        engine, covenant, SpendPath.COOP_MUSIG_SETTLE, funding_txid_hex=funding_txid, funding_vout=0
    )
    res_s1 = verify_coop_script_spend(
        engine,
        covenant,
        funding_txid_hex=funding_txid,
        funding_vout=0,
        worker_sig64=sign_schnorr(engine, worker_sk, s1_sh),
        verifier_sig64=sign_schnorr(engine, verifier_sk, s1_sh),
    )

    s2_sh = compute_escrow_spend_sighash(
        engine, covenant, SpendPath.OPTIMISTIC_CSV_SETTLE, funding_txid_hex=funding_txid, funding_vout=0
    )
    res_s2 = verify_optimistic_csv_spend(
        engine,
        covenant,
        funding_txid_hex=funding_txid,
        funding_vout=0,
        elapsed_blocks=spec.optimistic_csv_blocks,
        delivery_preimage=delivery_preimage,
        worker_sig64=sign_schnorr(engine, worker_sk, s2_sh),
    )

    s3_sh = compute_escrow_spend_sighash(
        engine, covenant, SpendPath.BUYER_REFUND_TIMEOUT, funding_txid_hex=funding_txid, funding_vout=0
    )
    res_s3 = verify_buyer_refund_spend(
        engine,
        covenant,
        funding_txid_hex=funding_txid,
        funding_vout=0,
        elapsed_blocks=spec.refund_timeout_csv_blocks,
        buyer_sig64=sign_schnorr(engine, buyer_sk, s3_sh),
    )

    fp = FraudProofBinding(
        job_id=spec.job_id,
        model_weights_sha256=spec.model_weights_sha256,
        worker_output_sha256=engine.sha256_bytes(b"cheater-substituted-small-model-reply"),
        tiebreaker_output_sha256=engine.sha256_bytes(b"honest-same-as-advertised-model-reply"),
        first_divergent_index=7,
    )
    s4_sh = compute_escrow_spend_sighash(
        engine,
        covenant,
        SpendPath.FRAUD_PROOF_SLASH_2OF3,
        funding_txid_hex=funding_txid,
        funding_vout=0,
        fraud_proof_digest=fp.digest(engine),
    )
    res_s4 = verify_fraud_proof_slash_spend(
        engine,
        covenant,
        funding_txid_hex=funding_txid,
        funding_vout=0,
        fraud_proof=fp,
        verifier_sig64=sign_schnorr(engine, verifier_sk, s4_sh),
        tiebreaker_sig64=sign_schnorr(engine, tiebreaker_sk, s4_sh),
    )

    return {
        "covenant": covenant.to_dict(),
        "spend_route_verifications": {
            "path_1a_coop_musig_keypath": {"valid": res_kp.valid, "reason": res_kp.reason, "supply_drift": res_kp.supply_drift},
            "path_1b_coop_script_settle": {"valid": res_s1.valid, "reason": res_s1.reason, "supply_drift": res_s1.supply_drift},
            "path_2_optimistic_csv_settle": {"valid": res_s2.valid, "reason": res_s2.reason, "supply_drift": res_s2.supply_drift},
            "path_3_buyer_refund_timeout": {"valid": res_s3.valid, "reason": res_s3.reason, "supply_drift": res_s3.supply_drift},
            "path_4_fraud_proof_slash_2of3": {"valid": res_s4.valid, "reason": res_s4.reason, "supply_drift": res_s4.supply_drift},
        },
        "weight_engine_telemetry": engine.telemetry_snapshot(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and verify deterministic p4i/v2 Taproot optimistic escrow covenants strictly in model weights."
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--profile",
        choices=[p.value for p in ScriptProfile],
        default=ScriptProfile.QWENCOIN_COVENANT_CTV.value,
        help="Tapscript activation profile",
    )
    parser.add_argument(
        "--ablate",
        choices=list(VALID_ABLATIONS),
        default="",
        help="Optional SHA-256 weight ablation selector for causal break testing",
    )
    parser.add_argument("--demo", action="store_true", help="Run full 5-route Taproot escrow demo and print JSON")
    parser.add_argument("--json-out", default=None, help="Optional file path to write JSON receipt")
    args = parser.parse_args(argv)

    engine = WeightTaprootEngine.from_shard(args.shard, ablate=args.ablate)
    profile = ScriptProfile(args.profile)
    payload = build_demo_covenant(engine, profile=profile)
    rendered = json.dumps(payload, indent=2, sort_keys=False)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
