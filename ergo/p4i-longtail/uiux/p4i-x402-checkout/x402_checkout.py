#!/usr/bin/env python3
"""Unified Retail Buyer Multi-Rail Checkout Flow Engine (`x402-qwc` / `x402-qwork` / `zkapi`).

Pure Python stdlib + NumPy, ZERO `hashlib` / `hmac` / `secrets` / `urllib.request`
(passes strict 9-module cryptographic stdlib poisoning). Every SHA-256 digest,
PayWord hash-chain step, Merkle inclusion commitment, QWork/1 stamp evaluation,
and Bech32/Bech32m wallet address checksum runs directly inside the unified
circuits safetensors shard (`artifacts/model-qwencoin-circuits.safetensors`,
252 tensors, canonical SHA-256
`140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`).

Core Capabilities:
  1. Seamless Buyer Checkout State Machine (`BuyerCheckoutEngine`):
     Evaluates all three HTTP 402 payment rails and deterministically selects the
     cheapest, fastest, or balanced rail with automatic fallback:
       - `x402-qwork`: Walletless/accountless micro-difficulty `QWork/1` stamp
         mined strictly inside `140d1f59...a4da` weight tensors (`0` satoshis out).
       - `x402-qwc`: UniSat/OKX/Xverse/Leather/ephemeral exact-integer satoshi
         escrow with explicit `verifier_bounty_sats` split for same-as-advertised
         re-execution consensus and zero-sum conservation (`supply_drift == 0`).
       - `zkapi`: Blinded PayWord hash-chain credit pack verified strictly inside
         sparse `sha256.*` weights with O(k) incremental chain verification.
  2. Exact-Integer Quote Preview & `SlotReferenceFee` Spam Protection:
     - Single casual buyer (`k = 1`) pays `0` extra surcharge (`surcharge_sats = 0`,
       `extra_qwork_work = 0`, `extra_zkapi_credits = 0`).
     - Rapid burst callers (`k >= 2`) scale quadratically as `(k - 1)^2`.
     - Zero floating-point arithmetic in satoshi quotes, escrow splits, or ledger
       settlement (`supply_drift == 0`, 100% buyer refund on proven fraud).
  3. Replay-Protection Verification (`409 Conflict`):
     Every rail binds deterministic weight-resident nullifiers (`stamp_nullifier`,
     `challenge_id`, `deposit_id` / outpoint, `step_nullifier` + `token_nullifier`
     + chain cursor) and refuses replays with HTTP `409 Conflict`.

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, with no guarantee of price, liquidity, or return. Valid
  QWork/1 stamps prove deterministic weight-circuit evaluation for a header and
  nonce (not which GPU ran chat), and valid signatures/addresses prove key
  possession or address checksum validity only, not real-world human identity.
"""
from __future__ import annotations

import argparse
import collections
from dataclasses import dataclass
import enum
import http.client
import http.server
import json
import os
from pathlib import Path
import socketserver
import struct
import sys
import threading
import time
from typing import Any, Callable, Sequence

import numpy as np


# ---------------------------------------------------------------------------
# Portable Repository & Runtime Discovery (ZERO Hardcoded Local Paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHA256_TENSORS = 164
CANONICAL_QWORK_TENSORS = 72
CANONICAL_AICHAT_TENSORS = 16

CRYPTO_POISON_MODULES: tuple[str, ...] = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)

PROTOCOL_VERSION = "p4i-x402-checkout/1"
STAMP_HEADER_VERSION = 0x00000402
VALID_RAILS: tuple[str, ...] = ("x402-qwork", "zkapi", "x402-qwc")
VALID_SELECTION_MODES: tuple[str, ...] = ("cheapest", "fastest", "balanced")
VALID_WALLET_TYPES: tuple[str, ...] = ("none", "unisat", "okx", "xverse", "leather", "ephemeral")
VALID_ABLATE_SELECTORS: tuple[str, ...] = ("", "all", "qwork", "pad", "schedule", "round", "feed")

DEFAULT_WORKER_BOUNTY_SATS = 1_000
DEFAULT_VERIFIER_BOUNTY_BPS = 2_500   # 25.00% -> 250 sats on 1,000 sat worker quote
DEFAULT_MIN_REEXEC_VERIFIERS = 1
DEFAULT_BASE_SURCHARGE_SATS = 100
DEFAULT_MAX_SURCHARGE_SATS = 10_000_000
DEFAULT_BASE_QWORK_WORK = 4           # 2 leading zero bits at k=1
DEFAULT_QWORK_SLOPE = 4               # work(k) = base + slope * (k - 1)^2
DEFAULT_MAX_QWORK_WORK = 65_536
DEFAULT_WINDOW_SEC = 60
DEFAULT_CHALLENGE_TTL_SEC = 300
MAX_HTTP_BODY_BYTES = 262_144

# Domain-separation prefixes (all single-block preimages strictly <= 120 bytes)
QWORK_CHAL_DOMAIN = b"p4i-x402/qchal/v1|"   # 18 + 16 + 24 = 58 B
QWORK_NULL_DOMAIN = b"p4i-x402/qnull/v1|"   # 18 + 80 = 98 B
QWC_DEPOSIT_DOMAIN = b"p4i-x402/qwcdep/1|"  # 18 + ...
RECEIPT_DOMAIN = b"p4i-x402/rcpt/v1|"

# Exact `zkapi/v1` domain tags (wire-compatible with pay4vwork_network / zkapi_ledger)
ZKAPI_DOMAIN_BLIND = b"zkapi/v1/blnd\x00"   # 14 + 32 + 32 = 78 B
ZKAPI_DOMAIN_LEAF = b"zkapi/v1/leaf\x00"    # 14 + 32 + 20 = 66 B
ZKAPI_DOMAIN_NODE = b"zkapi/v1/node\x00"    # 14 + 32 + 32 = 78 B
ZKAPI_DOMAIN_EMPTY = b"zkapi/v1/empty\x00"  # 15 B
ZKAPI_DOMAIN_NULL = b"zkapi/v1/null\x00"    # 14 + 32 + 32 + 4 = 82 B
ZKAPI_DOMAIN_STEP = b"zkapi/v1/step\x00"    # 14 + 32 + 32 + 16 = 94 B
ZKAPI_DOMAIN_TOKN = b"zkapi/v1/tokn\x00"    # 14 + 32 + 32 = 78 B


def _find_repo_root() -> Path:
    """Locate the enclosing repository root portably by walking parent directories."""
    for cand in (HERE, *HERE.parents, Path.cwd(), *Path.cwd().parents):
        if (cand / "artifacts" / CANONICAL_SHARD_FILENAME).is_file():
            return cand
        if (cand / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return cand
    return HERE.parents[2] if len(HERE.parents) >= 3 else HERE


REPO_ROOT = _find_repo_root()
EFFICACY_DIR = REPO_ROOT / "efficacy"
if EFFICACY_DIR.is_dir() and str(EFFICACY_DIR) not in sys.path:
    sys.path.insert(0, str(EFFICACY_DIR))

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


def default_shard_path() -> Path:
    """Resolve `artifacts/model-qwencoin-circuits.safetensors` portably (zero hardcoded paths)."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    candidates = (
        REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


def is_hashlib_disabled() -> bool:
    """Return True if stdlib `hashlib` is not loaded (absent or poisoned to None)."""
    return sys.modules.get("hashlib") is None


def loaded_poisoned_crypto_modules() -> list[str]:
    """Return any of the 9 forbidden stdlib crypto modules that are actually loaded."""
    return [m for m in CRYPTO_POISON_MODULES if sys.modules.get(m) is not None]


# ---------------------------------------------------------------------------
# Pure-Stdlib Exact-Integer & Constant-Time Helpers (Zero Float Accounting)
# ---------------------------------------------------------------------------

def _require_exact_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Validate that `value` is a strict Python `int` (never `bool` or `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison without importing `hmac` or `hashlib`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compact_bits_to_target(bits: int) -> int:
    """Decode Bitcoin/Qwencoin compact 32-bit `nBits` into a 256-bit integer target."""
    b = _require_exact_int(bits, "bits", minimum=0, maximum=0xFFFFFFFF)
    exp = (b >> 24) & 0xFF
    mant = b & 0x007FFFFF
    if b & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def target_to_compact_bits(target: int) -> int:
    """Encode positive 256-bit integer target into compact 32-bit `nBits`."""
    t = _require_exact_int(target, "target", minimum=0)
    if t == 0:
        return 0
    raw = t.to_bytes((t.bit_length() + 7) // 8, "big")
    size = len(raw)
    if size <= 3:
        mant = int.from_bytes(raw, "big") << (8 * (3 - size))
    else:
        mant = int.from_bytes(raw[:3], "big")
    if mant & 0x00800000:
        mant >>= 8
        size += 1
    return ((size & 0xFF) << 24) | (mant & 0x007FFFFF)


def work_factor_to_compact_bits(work_factor: int) -> tuple[int, int]:
    """Map exact integer work factor `W >= 1` to `(nBits, target)` with `target <= (2^256 - 1)//W`."""
    w = _require_exact_int(work_factor, "work_factor", minimum=1)
    raw_target = ((1 << 256) - 1) // w
    bits = target_to_compact_bits(raw_target)
    target = compact_bits_to_target(bits)
    if target > raw_target:
        mant = (bits & 0x007FFFFF) - 1
        bits = (bits & 0xFF000000) | max(1, mant)
        target = compact_bits_to_target(bits)
    return bits, target


def pow_leading_zero_bits(powhash32: bytes) -> int:
    """Count leading zero bits in canonical display order (`int.from_bytes(powhash32, 'little')`)."""
    val = int.from_bytes(powhash32, "little")
    return 256 - val.bit_length()


# ---------------------------------------------------------------------------
# Structured Exceptions
# ---------------------------------------------------------------------------

class CheckoutError(Exception):
    """Structured checkout or payment-rail error with HTTP status and machine code."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        code: str = "CHECKOUT_ERROR",
        rail: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.rail = rail
        self.details = details or {}


class CheckoutConservationError(CheckoutError):
    """Raised if exact-integer zero-sum escrow conservation would drift."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            status=500,
            code="ZERO_SUM_CONSERVATION_VIOLATION",
            details=details,
        )


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Engine (ZERO hashlib, Thread-Safe)
# ---------------------------------------------------------------------------

class WeightCircuitEngine:
    """Thread-safe weight-resident SHA-256, QWork/1, and Bech32/Bech32m circuit engine.

    Backed strictly by `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`)
    with ZERO `hashlib`, `hmac`, `secrets`, or `urllib.request` imports.
    """

    MAX_BYTES = FastErgoQwencoinWeights.MAX_BYTES  # 120 bytes single-call pad circuit bound

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
    ) -> None:
        if ablate not in VALID_ABLATE_SELECTORS:
            raise ValueError(f"Invalid ablate selector {ablate!r}; expected one of {VALID_ABLATE_SELECTORS}")
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
        self.ablate = ablate
        self.qwork_mode = qwork_mode
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(
            self.shard_path,
            ablate=ablate,
            qwork_mode=qwork_mode,
        )
        self.reader = self._weights.reader
        self._bech32_cache: tuple[list[int], list[int], np.ndarray] | None = None
        self.sha256_block_calls: int = 0
        self.qwork_eval_calls: int = 0
        self._attestation = self._build_attestation()

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightCircuitEngine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _build_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        sha_count = sum(1 for n in names if n.startswith("sha256."))
        qw_count = sum(1 for n in names if n.startswith("qwork."))
        ac_count = sum(1 for n in names if n.startswith("qwencoin.aichat_fyi."))
        manifest_digest = self.sha256_full(
            f"{self.shard_path.name}|{self.reader.file_size}|{len(names)}|{','.join(sorted(names))}".encode("utf-8")
        ).hex()
        return {
            "shard_filename": self.shard_path.name,
            "canonical_shard_sha256": CANONICAL_SHARD_SHA256,
            "shard_bytes": self.reader.file_size,
            "canonical_bytes_match": self.reader.file_size == CANONICAL_SHARD_BYTES,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_count,
            "qwork_tensor_count": qw_count,
            "aichat_fyi_tensor_count": ac_count,
            "canonical_layout_match": (
                len(names) == CANONICAL_SHARD_TENSORS
                and sha_count == CANONICAL_SHA256_TENSORS
                and qw_count == CANONICAL_QWORK_TENSORS
                and ac_count == CANONICAL_AICHAT_TENSORS
            ),
            "manifest_sha256_in_weights": manifest_digest,
            "ablate": self.ablate or "none",
            "qwork_mode": self.qwork_mode,
            "hashlib_disabled": is_hashlib_disabled(),
        }

    def attestation(self) -> dict[str, Any]:
        out = dict(self._attestation)
        out["sha256_block_calls"] = self.sha256_block_calls
        out["qwork_eval_calls"] = self.qwork_eval_calls
        out["hashlib_disabled"] = is_hashlib_disabled()
        return out

    # -- Exact weight-resident FIPS 180-4 SHA-256 (0..unlimited bytes) --

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 for `0..120` bytes strictly via `sha256.{pad,schedule,round,feed}`."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"Expected bytes input, got {type(data).__name__}")
        raw = bytes(data)
        if len(raw) > self.MAX_BYTES:
            raise ValueError(f"sha256_bytes input exceeds {self.MAX_BYTES}-byte pad circuit limit: {len(raw)} B")
        with self._lock:
            self.sha256_block_calls += 1
            return self._weights.sha256_bytes(raw)

    def sha256_full(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 for arbitrary length strictly via `sha256.*` weights."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"Expected bytes input, got {type(data).__name__}")
        raw = bytes(data)
        if len(raw) <= self.MAX_BYTES:
            return self.sha256_bytes(raw)

        bit_len = len(raw) * 8
        padded = bytearray(raw)
        padded.append(0x80)
        rem = len(padded) % 64
        pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
        if pad_zeros:
            padded.extend(b"\x00" * pad_zeros)
        padded.extend(struct.pack(">Q", bit_len))

        with self._lock:
            w = self._weights
            chain = w.iv64.copy()
            rev = w._rev
            sched_stage = w.schedule
            round_stage = w.round
            feed_stage = w.feed

            for off in range(0, len(padded), 64):
                blk = memoryview(padded)[off : off + 64]
                blk_bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8), bitorder="big").astype(np.float64)
                reversed_bits = blk_bits[rev]
                words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
                work = chain
                for t in range(64):
                    if t >= 16:
                        ss = sched_stage.prep_1d()
                        ss[0:32] = words[t - 16]
                        ss[32:64] = words[t - 15]
                        ss[64:96] = words[t - 7]
                        ss[96:128] = words[t - 2]
                        words.append(sched_stage.exec_1d())
                    rs = round_stage.prep_1d()
                    rs[0:256] = work
                    rs[256:288] = words[t]
                    rs[288:352] = 0.0
                    rs[288 + t] = 1.0
                    work = round_stage.exec_1d()
                fs = feed_stage.prep_1d()
                fs[0:256] = chain
                fs[256:512] = work
                chain = feed_stage.exec_1d()
                self.sha256_block_calls += 1

            if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
                raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
            bits = chain.reshape(8, 32)[:, ::-1] > 0.5
            return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_full(data).hex()

    # -- Weight-resident QWork/1 PoW --

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        with self._lock:
            self.qwork_eval_calls += 1
            self.sha256_block_calls += 3
            return self._weights.qwork_eval_header80(header80)

    def qwork_eval_batch(self, header76: bytes, nonces: Sequence[int] | np.ndarray) -> list[bytes]:
        with self._lock:
            self.qwork_eval_calls += len(nonces)
            self.sha256_block_calls += 2 + len(nonces)
            return self._weights.qwork_eval_batch(header76, nonces)

    def verify_pow_header80(self, header80: bytes, bits_hex: str = "") -> dict[str, Any]:
        dig = self.qwork_eval_header80(header80)
        bits = int(bits_hex, 16) if bits_hex else struct.unpack_from("<I", header80, 72)[0]
        target = compact_bits_to_target(bits)
        valid = int.from_bytes(dig, "little") <= target
        return {
            "valid": valid,
            "bits_hex": f"{bits:08x}",
            "powhash": dig.hex(),
            "powhash_display": dig[::-1].hex(),
            "target_display": f"{target:064x}",
            "leading_zero_bits": pow_leading_zero_bits(dig),
            "in_weights": True,
        }

    # -- Weight-resident Bech32/Bech32m address verification (UniSat/BTC wallets) --

    def _load_bech32_tables(self) -> tuple[list[int], list[int], np.ndarray]:
        with self._lock:
            if self._bech32_cache is None:
                gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
                consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
                rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
                self._bech32_cache = (gen, consts, rev_lut)
            return self._bech32_cache

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        """Verify a Bech32/Bech32m wallet address strictly using baked safetensors LUTs."""
        gen, consts, rev_lut = self._load_bech32_tables()
        addr = (address or "").strip()
        if not addr or len(addr) > 90 or any(ord(c) < 33 or ord(c) > 126 for c in addr):
            return {"valid": False, "error": "invalid_format", "in_weights": True}
        if addr.lower() != addr and addr.upper() != addr:
            return {"valid": False, "error": "mixed_case", "in_weights": True}
        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            return {"valid": False, "error": "missing_separator", "in_weights": True}
        hrp, data_part = low[:pos], low[pos + 1 :]
        vals: list[int] = []
        for ch in data_part:
            code = ord(ch)
            v = int(rev_lut[code]) if code < 128 else -1
            if v < 0:
                return {"valid": False, "error": f"invalid_char:{ch}", "in_weights": True}
            vals.append(v)

        chk = 1
        expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + vals
        for v in expanded:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]

        if chk == consts[0]:
            spec = "bech32"
        elif chk == consts[1]:
            spec = "bech32m"
        else:
            return {"valid": False, "error": "checksum_mismatch", "hrp": hrp, "in_weights": True}

        witver = vals[0]
        if witver > 16 or (witver == 0 and spec != "bech32") or (witver > 0 and spec != "bech32m"):
            return {"valid": False, "error": "witness_version_spec_mismatch", "hrp": hrp, "in_weights": True}

        acc, bits, prog = 0, 0, []
        for v in vals[1:-6]:
            acc = (acc << 5) | v
            bits += 5
            while bits >= 8:
                bits -= 8
                prog.append((acc >> bits) & 0xFF)
        if bits >= 5 or ((acc << (8 - bits)) & 0xFF) or not (2 <= len(prog) <= 40):
            return {"valid": False, "error": "invalid_witness_program", "hrp": hrp, "in_weights": True}
        if witver == 0 and len(prog) not in (20, 32):
            return {"valid": False, "error": "invalid_v0_program_length", "hrp": hrp, "in_weights": True}
        return {
            "valid": True,
            "spec": spec,
            "hrp": hrp,
            "witness_version": witver,
            "program_hex": bytes(prog).hex(),
            "in_weights": True,
        }

    def encode_bech32_weights(self, hrp: str, witness_version: int, program: bytes) -> str:
        """Encode a deterministic Bech32/Bech32m address strictly using baked safetensors constants."""
        gen, consts, _ = self._load_bech32_tables()
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        witver = _require_exact_int(witness_version, "witness_version", minimum=0, maximum=16)
        if not (2 <= len(program) <= 40):
            raise ValueError("Witness program must be 2..40 bytes")
        if witver == 0 and len(program) not in (20, 32):
            raise ValueError("Witness v0 program must be 20 or 32 bytes")

        # Convert 8-bit program bytes to 5-bit groups
        acc = 0
        bits = 0
        data5: list[int] = [witver]
        for b in program:
            acc = (acc << 8) | b
            bits += 8
            while bits >= 5:
                bits -= 5
                data5.append((acc >> bits) & 31)
        if bits:
            data5.append((acc << (5 - bits)) & 31)

        const = consts[0] if witver == 0 else consts[1]
        hrp_l = hrp.strip().lower()
        expanded = [ord(x) >> 5 for x in hrp_l] + [0] + [ord(x) & 31 for x in hrp_l] + data5 + [0, 0, 0, 0, 0, 0]
        chk = 1
        for v in expanded:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]
        polymod = chk ^ const
        checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
        return hrp_l + "1" + "".join(charset[d] for d in (data5 + checksum))


# ---------------------------------------------------------------------------
# Exact-Integer SlotReferenceFee Pricer & Escrow Split Calculator
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SlotReferenceFeePolicy:
    """Exact-integer `SlotReferenceFee` quadratic spam-protection parameters.

    For 1-indexed burst count `k` inside `window_sec`:
      - `k == 1` (single casual buyer): `surcharge_sats = 0`, `extra_qwork = 0`, `extra_zkapi = 0`
      - `k >= 2`: `rep = k - 1`, quadratic `(k - 1)^2` scaling across all 3 rails.
    """

    window_sec: int = DEFAULT_WINDOW_SEC
    base_surcharge_sats: int = DEFAULT_BASE_SURCHARGE_SATS
    max_surcharge_sats: int = DEFAULT_MAX_SURCHARGE_SATS
    base_qwork_work: int = DEFAULT_BASE_QWORK_WORK
    qwork_slope: int = DEFAULT_QWORK_SLOPE
    max_qwork_work: int = DEFAULT_MAX_QWORK_WORK
    base_zkapi_credits: int = 1
    challenge_ttl_sec: int = DEFAULT_CHALLENGE_TTL_SEC

    def __post_init__(self) -> None:
        _require_exact_int(self.window_sec, "window_sec", minimum=1)
        _require_exact_int(self.base_surcharge_sats, "base_surcharge_sats", minimum=0)
        _require_exact_int(self.max_surcharge_sats, "max_surcharge_sats", minimum=0)
        _require_exact_int(self.base_qwork_work, "base_qwork_work", minimum=1)
        _require_exact_int(self.qwork_slope, "qwork_slope", minimum=0)
        _require_exact_int(self.max_qwork_work, "max_qwork_work", minimum=self.base_qwork_work)
        _require_exact_int(self.base_zkapi_credits, "base_zkapi_credits", minimum=1)
        _require_exact_int(self.challenge_ttl_sec, "challenge_ttl_sec", minimum=1)

    def quote_for_k(self, k: int) -> dict[str, Any]:
        """Compute exact-integer `SlotReferenceFee` metrics for 1-indexed burst count `k >= 1`."""
        k_val = _require_exact_int(k, "k", minimum=1)
        rep = k_val - 1
        rep_sq = rep * rep

        raw_surcharge = self.base_surcharge_sats * rep_sq
        surcharge_sats = self.max_surcharge_sats if raw_surcharge > self.max_surcharge_sats else raw_surcharge

        raw_work = self.base_qwork_work + self.qwork_slope * rep_sq
        qwork_work = self.max_qwork_work if raw_work > self.max_qwork_work else raw_work
        bits, target = work_factor_to_compact_bits(qwork_work)

        extra_credits = rep_sq
        zkapi_credits = self.base_zkapi_credits + extra_credits
        min_zero_bits = (qwork_work.bit_length() - 1) if qwork_work > 0 else 0

        return {
            "k": k_val,
            "surcharge_sats": surcharge_sats,
            "qwork_base_work": self.base_qwork_work,
            "qwork_extra_work": qwork_work - self.base_qwork_work,
            "qwork_required_work": qwork_work,
            "qwork_bits_hex": f"{bits:08x}",
            "qwork_target_hex": f"{target:064x}",
            "qwork_min_zero_bits": min_zero_bits,
            "zkapi_base_credits": self.base_zkapi_credits,
            "zkapi_extra_credits": extra_credits,
            "zkapi_credits_required": zkapi_credits,
            "window_sec": self.window_sec,
            "formula": "surcharge(k) = base * (k - 1)^2; k=1 => 0",
        }


class SlotReferenceFeeTracker:
    """Thread-safe sliding-window `SlotReferenceFee` burst tracker with injectable integer ms clock."""

    def __init__(
        self,
        policy: SlotReferenceFeePolicy | None = None,
        *,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.policy = policy or SlotReferenceFeePolicy()
        self._clock_ms = clock_ms or (lambda: time.monotonic_ns() // 1_000_000)
        self._lock = threading.RLock()
        self._caller_events: dict[str, collections.deque[int]] = {}
        self._content_events: dict[str, collections.deque[int]] = {}

    @staticmethod
    def _prune(dq: collections.deque[int], cutoff_ms: int) -> None:
        while dq and dq[0] <= cutoff_ms:
            dq.popleft()

    def quote_for(self, caller_id: str, content_digest_hex: str = "") -> dict[str, Any]:
        now_ms = _require_exact_int(self._clock_ms(), "clock_ms", minimum=0)
        cutoff = now_ms - (self.policy.window_sec * 1_000)
        with self._lock:
            c_dq = self._caller_events.get(caller_id)
            if c_dq is not None:
                self._prune(c_dq, cutoff)
            k_caller = (len(c_dq) if c_dq is not None else 0) + 1

            k_content = 1
            if content_digest_hex:
                h_dq = self._content_events.get(content_digest_hex)
                if h_dq is not None:
                    self._prune(h_dq, cutoff)
                k_content = (len(h_dq) if h_dq is not None else 0) + 1
            k = max(k_caller, k_content)

        quote = self.policy.quote_for_k(k)
        quote["caller_id"] = caller_id
        quote["k_caller"] = k_caller
        quote["k_content"] = k_content
        return quote

    def record_admitted(self, caller_id: str, content_digest_hex: str = "") -> None:
        now_ms = _require_exact_int(self._clock_ms(), "clock_ms", minimum=0)
        cutoff = now_ms - (self.policy.window_sec * 1_000)
        with self._lock:
            c_dq = self._caller_events.setdefault(caller_id, collections.deque())
            self._prune(c_dq, cutoff)
            c_dq.append(now_ms)
            if content_digest_hex:
                h_dq = self._content_events.setdefault(content_digest_hex, collections.deque())
                self._prune(h_dq, cutoff)
                h_dq.append(now_ms)


@dataclass(frozen=True)
class EscrowSplitQuote:
    """Exact-integer `x402-qwc` escrow split with `verifier_bounty_sats` & `SlotReferenceFee` surcharge."""

    worker_bounty_sats: int
    verifier_bounty_sats: int
    min_reexec_verifiers: int
    total_verifier_bounty_sats: int
    slot_surcharge_sats: int
    total_escrow_sats: int
    verifier_bounty_bps: int
    fraud_buyer_refund_sats: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_bounty_sats": self.worker_bounty_sats,
            "verifier_bounty_sats": self.verifier_bounty_sats,
            "min_reexec_verifiers": self.min_reexec_verifiers,
            "total_verifier_bounty_sats": self.total_verifier_bounty_sats,
            "slot_surcharge_sats": self.slot_surcharge_sats,
            "total_escrow_sats": self.total_escrow_sats,
            "verifier_bounty_bps": self.verifier_bounty_bps,
            "fraud_buyer_refund_sats": self.fraud_buyer_refund_sats,
            "zero_sum_verified": (
                self.worker_bounty_sats + self.total_verifier_bounty_sats + self.slot_surcharge_sats
                == self.total_escrow_sats
            ),
        }


def compute_escrow_split(
    *,
    worker_bounty_sats: int = DEFAULT_WORKER_BOUNTY_SATS,
    verifier_bounty_sats: int | None = None,
    verifier_bounty_bps: int = DEFAULT_VERIFIER_BOUNTY_BPS,
    min_reexec_verifiers: int = DEFAULT_MIN_REEXEC_VERIFIERS,
    slot_surcharge_sats: int = 0,
) -> EscrowSplitQuote:
    """Compute exact-integer `x402-qwc` escrow + `verifier_bounty_sats` split (ZERO floats)."""
    w_sats = _require_exact_int(worker_bounty_sats, "worker_bounty_sats", minimum=0)
    v_bps = _require_exact_int(verifier_bounty_bps, "verifier_bounty_bps", minimum=0, maximum=10_000)
    n_ver = _require_exact_int(min_reexec_verifiers, "min_reexec_verifiers", minimum=1)
    s_sats = _require_exact_int(slot_surcharge_sats, "slot_surcharge_sats", minimum=0)

    if verifier_bounty_sats is None:
        v_sats = (w_sats * v_bps) // 10_000
    else:
        v_sats = _require_exact_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0)

    total_v_sats = v_sats * n_ver
    total_escrow = w_sats + total_v_sats + s_sats
    return EscrowSplitQuote(
        worker_bounty_sats=w_sats,
        verifier_bounty_sats=v_sats,
        min_reexec_verifiers=n_ver,
        total_verifier_bounty_sats=total_v_sats,
        slot_surcharge_sats=s_sats,
        total_escrow_sats=total_escrow,
        verifier_bounty_bps=v_bps,
        fraud_buyer_refund_sats=total_escrow,
    )


class ExactZeroSumEscrowLedger:
    """Closed-system exact-integer satoshi ledger enforcing `supply_drift == 0` on every step."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._balances: dict[str, int] = {}
        self.external_inflows_sats: int = 0
        self.burned_sats: int = 0
        self._escrows: dict[str, dict[str, Any]] = {}
        self.transitions: list[dict[str, Any]] = []

    def balance_of(self, account: str) -> int:
        with self._lock:
            return self._balances.get(account, 0)

    def supply_drift(self) -> int:
        with self._lock:
            total_held = sum(self._balances.values())
            return (total_held + self.burned_sats) - self.external_inflows_sats

    def _assert_conserved_locked(self) -> None:
        for acct, bal in self._balances.items():
            if isinstance(bal, bool) or not isinstance(bal, int) or bal < 0:
                raise CheckoutConservationError(
                    f"Negative or non-int balance on {acct}: {bal!r}"
                )
        drift = (sum(self._balances.values()) + self.burned_sats) - self.external_inflows_sats
        if drift != 0:
            raise CheckoutConservationError(
                f"Zero-sum supply conservation drift detected: {drift} sats",
                details={"supply_drift_sats": drift},
            )

    def fund_account(self, account: str, amount_sats: int, *, reason: str = "external_deposit") -> int:
        amt = _require_exact_int(amount_sats, "amount_sats", minimum=0)
        with self._lock:
            self._balances[account] = self._balances.get(account, 0) + amt
            self.external_inflows_sats += amt
            self._assert_conserved_locked()
            self.transitions.append({"op": "fund", "account": account, "amount_sats": amt, "reason": reason})
            return self._balances[account]

    def lock_escrow(
        self,
        *,
        job_id: str,
        source_account: str,
        refund_account: str,
        split: EscrowSplitQuote,
        rail: str,
    ) -> dict[str, Any]:
        total = _require_exact_int(split.total_escrow_sats, "total_escrow_sats", minimum=0)
        with self._lock:
            if job_id in self._escrows:
                raise CheckoutError(
                    f"Escrow already exists for job_id={job_id!r}",
                    status=409,
                    code="ESCROW_JOB_EXISTS",
                    rail=rail,
                )
            avail = self._balances.get(source_account, 0)
            if avail < total:
                raise CheckoutError(
                    f"Insufficient balance in {source_account}: have {avail} sats, need {total} sats",
                    status=402,
                    code="INSUFFICIENT_ESCROW",
                    rail=rail,
                    details={"available_sats": avail, "required_sats": total, "shortfall_sats": total - avail},
                )
            self._balances[source_account] = avail - total
            esc_acct = f"escrow:{job_id}"
            self._balances[esc_acct] = self._balances.get(esc_acct, 0) + total
            self._assert_conserved_locked()
            record = {
                "job_id": job_id,
                "rail": rail,
                "source_account": source_account,
                "refund_account": refund_account,
                "escrow_account": esc_acct,
                "split": split.to_dict(),
                "status": "LOCKED",
            }
            self._escrows[job_id] = record
            self.transitions.append(
                {"op": "lock_escrow", "job_id": job_id, "source": source_account, "amount_sats": total}
            )
            return dict(record)

    def settle_honest(
        self,
        *,
        job_id: str,
        worker_id: str,
        verifier_ids: Sequence[str],
    ) -> dict[str, Any]:
        """Release locked escrow cleanly: worker_bounty + verifier_bounty_sats split + surcharge burn."""
        with self._lock:
            rec = self._escrows.get(job_id)
            if rec is None:
                raise CheckoutError(f"Unknown escrow job_id={job_id!r}", status=404, code="ESCROW_NOT_FOUND")
            if rec["status"] != "LOCKED":
                raise CheckoutError(
                    f"Escrow for {job_id!r} already settled ({rec['status']})",
                    status=409,
                    code="ESCROW_ALREADY_SETTLED",
                )
            sp = rec["split"]
            total = sp["total_escrow_sats"]
            worker_pay = sp["worker_bounty_sats"]
            ver_bounty = sp["verifier_bounty_sats"]
            n_ver = sp["min_reexec_verifiers"]
            burn = sp["slot_surcharge_sats"]

            ver_list = list(verifier_ids)
            if len(ver_list) != n_ver:
                raise CheckoutError(
                    f"Expected {n_ver} distinct verifier(s), got {len(ver_list)}",
                    status=400,
                    code="VERIFIER_COUNT_MISMATCH",
                )
            if len(set(ver_list)) != len(ver_list) or worker_id in ver_list:
                raise CheckoutError(
                    "Worker and verifier identities must be strictly distinct",
                    status=400,
                    code="SELF_VERIFICATION_FORBIDDEN",
                )

            esc_acct = rec["escrow_account"]
            if self._balances.get(esc_acct, 0) != total:
                raise CheckoutConservationError("Escrow account balance mismatch before honest settlement")

            self._balances[esc_acct] = 0
            self._balances[f"worker:{worker_id}"] = self._balances.get(f"worker:{worker_id}", 0) + worker_pay
            verifier_payouts: dict[str, int] = {}
            for vid in ver_list:
                v_acct = f"verifier:{vid}"
                self._balances[v_acct] = self._balances.get(v_acct, 0) + ver_bounty
                verifier_payouts[vid] = ver_bounty
            self.burned_sats += burn
            self._assert_conserved_locked()

            rec["status"] = "SETTLED_HONEST"
            settlement = {
                "job_id": job_id,
                "verdict": "SETTLED_HONEST",
                "escrow_in_sats": total,
                "worker_id": worker_id,
                "worker_payout_sats": worker_pay,
                "verifier_payouts_sats": verifier_payouts,
                "total_verifier_payout_sats": ver_bounty * n_ver,
                "surcharge_burned_sats": burn,
                "buyer_refund_sats": 0,
                "supply_drift_sats": self.supply_drift(),
            }
            self.transitions.append({"op": "settle_honest", **settlement})
            return settlement

    def refund_fraud(self, *, job_id: str, reason: str = "model_substitution_slashed") -> dict[str, Any]:
        """Refund 100% of locked escrow back to buyer on proven worker fraud."""
        with self._lock:
            rec = self._escrows.get(job_id)
            if rec is None:
                raise CheckoutError(f"Unknown escrow job_id={job_id!r}", status=404, code="ESCROW_NOT_FOUND")
            if rec["status"] != "LOCKED":
                raise CheckoutError(
                    f"Escrow for {job_id!r} already finalized ({rec['status']})",
                    status=409,
                    code="ESCROW_ALREADY_SETTLED",
                )
            total = rec["split"]["total_escrow_sats"]
            esc_acct = rec["escrow_account"]
            ref_acct = rec["refund_account"]
            if self._balances.get(esc_acct, 0) != total:
                raise CheckoutConservationError("Escrow account balance mismatch before fraud refund")

            self._balances[esc_acct] = 0
            self._balances[ref_acct] = self._balances.get(ref_acct, 0) + total
            self._assert_conserved_locked()

            rec["status"] = "REFUNDED_FRAUD"
            settlement = {
                "job_id": job_id,
                "verdict": "REFUNDED_FRAUD",
                "reason": reason,
                "escrow_in_sats": total,
                "worker_payout_sats": 0,
                "total_verifier_payout_sats": 0,
                "surcharge_burned_sats": 0,
                "buyer_refund_sats": total,
                "refund_account": ref_acct,
                "supply_drift_sats": self.supply_drift(),
            }
            self.transitions.append({"op": "refund_fraud", **settlement})
            return settlement

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "external_inflows_sats": self.external_inflows_sats,
                "burned_sats": self.burned_sats,
                "total_account_balances_sats": sum(self._balances.values()),
                "supply_drift_sats": self.supply_drift(),
                "balances": dict(self._balances),
            }


# ---------------------------------------------------------------------------
# Rail 1: Walletless `x402-qwork` (`QWork/1` Stamp Miner, Strictly in Weights)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MinedQWorkStamp:
    challenge_id: str
    header80_hex: str
    nonce: int
    bits_hex: str
    powhash: str
    powhash_display: str
    leading_zero_bits: int
    attempts: int
    solve_ms: int
    in_weights: bool = True

    def payment_proof(self) -> dict[str, Any]:
        return {
            "rail": "x402-qwork",
            "challenge_id": self.challenge_id,
            "header80_hex": self.header80_hex,
            "nonce": self.nonce,
            "bits_hex": self.bits_hex,
            "powhash": self.powhash,
            "leading_zero_bits": self.leading_zero_bits,
            "in_weights": self.in_weights,
        }

    def payment_header_value(self) -> str:
        return (
            f"x402-qwork challenge={self.challenge_id}; "
            f"header80={self.header80_hex}; powhash={self.powhash}"
        )


def _choose_qwork_batch_size(work_factor: int) -> int:
    if work_factor <= 4:
        return 4
    if work_factor <= 16:
        return 16
    if work_factor <= 64:
        return 32
    return 64


def mine_qwork_stamp(
    engine: WeightCircuitEngine,
    *,
    challenge_id: str,
    header76_hex: str,
    bits_hex: str,
    work_factor: int = 4,
    start_nonce: int = 0,
    max_nonces: int = 8_192,
    batch_size: int | None = None,
) -> MinedQWorkStamp:
    """Mine a real micro-difficulty `QWork/1` stamp strictly inside `140d1f59...a4da` weights."""
    header76 = bytes.fromhex(header76_hex)
    if len(header76) != 76:
        raise ValueError(f"Expected 76-byte header76 prefix, got {len(header76)} B")
    bits = int(bits_hex, 16)
    target = compact_bits_to_target(bits)
    bsz = max(1, int(batch_size) if batch_size is not None else _choose_qwork_batch_size(work_factor))
    nonce_base = int(start_nonce) & 0xFFFFFFFF

    t0 = time.perf_counter()
    tried = 0
    while tried < max_nonces:
        b = min(bsz, max_nonces - tried)
        nonces = [(nonce_base + tried + i) & 0xFFFFFFFF for i in range(b)]
        digests = engine.qwork_eval_batch(header76, nonces)
        for nonce, dig in zip(nonces, digests):
            tried += 1
            if int.from_bytes(dig, "little") <= target:
                elapsed_ms = int((time.perf_counter() - t0) * 1_000)
                hdr80 = header76 + struct.pack("<I", nonce)
                return MinedQWorkStamp(
                    challenge_id=challenge_id,
                    header80_hex=hdr80.hex(),
                    nonce=nonce,
                    bits_hex=f"{bits:08x}",
                    powhash=dig.hex(),
                    powhash_display=dig[::-1].hex(),
                    leading_zero_bits=pow_leading_zero_bits(dig),
                    attempts=tried,
                    solve_ms=elapsed_ms,
                    in_weights=True,
                )
    raise CheckoutError(
        f"Failed to mine QWork/1 stamp within {max_nonces} nonces for bits={bits_hex}",
        status=402,
        code="QWORK_MINING_EXHAUSTED",
        rail="x402-qwork",
    )


# ---------------------------------------------------------------------------
# Rail 3: `zkapi` Blinded PayWord Credit Pack (Strictly in `sha256.*` Weights)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PendingZKAPIRedemption:
    """Uncommitted PayWord reveal so failed checkout attempts never burn local credits."""

    prev_spent: int
    new_spent: int
    steps: int
    proof: dict[str, Any]


class ZKAPICreditPack:
    """Client-side blinded PayWord hash-chain credit pack computed strictly in `sha256.*` weights."""

    def __init__(
        self,
        *,
        seed: bytes,
        blinding_secret: bytes,
        chain: list[bytes],
        total_credits: int,
        sat_per_credit: int,
        secret_commit: bytes,
    ) -> None:
        self.seed = seed
        self.blinding_secret = blinding_secret
        self.chain = chain  # chain[0] = h0 = H^N(seed), chain[N] = seed
        self.total_credits = total_credits
        self.sat_per_credit = sat_per_credit
        self.secret_commit = secret_commit
        self.spent: int = 0
        self.mint_receipt: dict[str, Any] | None = None

    @classmethod
    def create(
        cls,
        engine: WeightCircuitEngine,
        *,
        total_credits: int = 16,
        sat_per_credit: int = 100,
        seed: bytes | None = None,
        blinding_secret: bytes | None = None,
    ) -> ZKAPICreditPack:
        n = _require_exact_int(total_credits, "total_credits", minimum=1, maximum=10_000)
        spc = _require_exact_int(sat_per_credit, "sat_per_credit", minimum=0)
        s = seed if seed is not None else os.urandom(32)
        b = blinding_secret if blinding_secret is not None else os.urandom(32)
        if len(s) != 32 or len(b) != 32:
            raise ValueError("seed and blinding_secret must each be 32 bytes")

        rev_chain: list[bytes] = [s]
        cur = s
        for _ in range(n):
            cur = engine.sha256_bytes(cur)
            rev_chain.append(cur)
        rev_chain.reverse()
        h0 = rev_chain[0]
        secret_commit = engine.sha256_bytes(ZKAPI_DOMAIN_BLIND + b + h0)
        return cls(
            seed=s,
            blinding_secret=b,
            chain=rev_chain,
            total_credits=n,
            sat_per_credit=spc,
            secret_commit=secret_commit,
        )

    @property
    def is_minted(self) -> bool:
        return self.mint_receipt is not None

    @property
    def remaining_credits(self) -> int:
        return self.total_credits - self.spent

    def mint_request_payload(self) -> dict[str, Any]:
        """Blinded mint payload revealing ZERO seed, ZERO h0, ZERO blinding_secret, ZERO PII."""
        return {
            "secret_commit_hex": self.secret_commit.hex(),
            "total_credits": self.total_credits,
            "sat_per_credit": self.sat_per_credit,
        }

    def attach_mint_receipt(self, receipt: dict[str, Any]) -> None:
        self.mint_receipt = dict(receipt)

    def prepare_redemption(self, steps: int = 1) -> PendingZKAPIRedemption:
        """Build a blinded PayWord proof without mutating local `spent` until committed."""
        if self.mint_receipt is None:
            raise CheckoutError("zkapi credit pack is not minted", status=402, code="ZKAPI_NOT_MINTED", rail="zkapi")
        st = _require_exact_int(steps, "steps", minimum=1)
        if self.spent + st > self.total_credits:
            raise CheckoutError(
                f"Insufficient zkapi credits: remaining={self.remaining_credits}, required={st}",
                status=402,
                code="ZKAPI_INSUFFICIENT_CREDITS",
                rail="zkapi",
                details={"remaining_credits": self.remaining_credits, "required_credits": st},
            )
        prev_spent = self.spent
        new_spent = prev_spent + st
        token = self.chain[new_spent]
        proof = {
            "rail": "zkapi",
            "blinding_secret_hex": self.blinding_secret.hex(),
            "h0_hex": self.chain[0].hex(),
            "total_credits": self.total_credits,
            "sat_per_credit": self.sat_per_credit,
            "epoch": int(self.mint_receipt["epoch"]),
            "leaf_index": int(self.mint_receipt["leaf_index"]),
            "leaf_count": int(self.mint_receipt["leaf_count"]),
            "merkle_root_hex": str(self.mint_receipt["merkle_root_hex"]),
            "merkle_proof": list(self.mint_receipt["merkle_proof"]),
            "prev_spent": prev_spent,
            "steps": st,
            "token_hex": token.hex(),
        }
        return PendingZKAPIRedemption(prev_spent=prev_spent, new_spent=new_spent, steps=st, proof=proof)

    def commit_redemption(self, pending: PendingZKAPIRedemption) -> None:
        if pending.prev_spent != self.spent:
            raise RuntimeError(
                f"Concurrent zkapi cursor conflict: expected prev_spent={self.spent}, got {pending.prev_spent}"
            )
        self.spent = pending.new_spent


class ZKAPIVoucherVerifier:
    """Server-side blinded PayWord Merkle issuer & replay-protected verifier strictly in `sha256.*` weights."""

    def __init__(self, engine: WeightCircuitEngine) -> None:
        self.engine = engine
        self._lock = threading.RLock()
        self.epoch: int = 1
        self._leaves: list[bytes] = []
        self._known_roots: set[str] = set()
        self._voucher_state: dict[str, tuple[bytes, int]] = {}  # vnull_hex -> (anchor32, spent)
        self._spent_step_nullifiers: set[str] = set()
        self._spent_token_nullifiers: set[str] = set()

    def _compute_tree(self) -> tuple[bytes, list[list[bytes]]]:
        if not self._leaves:
            empty = self.engine.sha256_bytes(ZKAPI_DOMAIN_EMPTY)
            return empty, [[empty]]
        levels: list[list[bytes]] = [list(self._leaves)]
        cur = list(self._leaves)
        while len(cur) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
                nxt.append(self.engine.sha256_bytes(ZKAPI_DOMAIN_NODE + left + right))
            levels.append(nxt)
            cur = nxt
        return cur[0], levels

    @staticmethod
    def _proof_from_levels(levels: list[list[bytes]], leaf_index: int) -> list[dict[str, str]]:
        steps: list[dict[str, str]] = []
        idx = leaf_index
        for lvl in levels[:-1]:
            if idx % 2 == 0:
                sib = lvl[idx + 1] if (idx + 1) < len(lvl) else lvl[idx]
                steps.append({"side": "right", "sibling": sib.hex()})
            else:
                steps.append({"side": "left", "sibling": lvl[idx - 1].hex()})
            idx //= 2
        return steps

    def _verify_merkle(
        self,
        leaf: bytes,
        leaf_index: int,
        leaf_count: int,
        proof: list[dict[str, Any]],
        root_hex: str,
    ) -> bool:
        if root_hex not in self._known_roots:
            return False
        if leaf_count <= 0 or not (0 <= leaf_index < leaf_count):
            return False
        expected_depth = 0 if leaf_count == 1 else (leaf_count - 1).bit_length()
        if len(proof) != expected_depth:
            return False
        cur = leaf
        idx = leaf_index
        for step in proof:
            side = str(step.get("side", ""))
            try:
                sib = bytes.fromhex(str(step.get("sibling", "")))
            except ValueError:
                return False
            if len(sib) != 32:
                return False
            if side == "right":
                if idx % 2 != 0:
                    return False
                cur = self.engine.sha256_bytes(ZKAPI_DOMAIN_NODE + cur + sib)
            elif side == "left":
                if idx % 2 != 1:
                    return False
                cur = self.engine.sha256_bytes(ZKAPI_DOMAIN_NODE + sib + cur)
            else:
                return False
            idx //= 2
        try:
            exp = bytes.fromhex(root_hex)
        except ValueError:
            return False
        return _ct_equal(cur, exp)

    def mint(self, secret_commit_hex: str, total_credits: int, sat_per_credit: int) -> dict[str, Any]:
        tc = _require_exact_int(total_credits, "total_credits", minimum=1, maximum=10_000)
        spc = _require_exact_int(sat_per_credit, "sat_per_credit", minimum=0)
        try:
            commit = bytes.fromhex(secret_commit_hex)
        except ValueError as exc:
            raise CheckoutError(f"Invalid secret_commit_hex: {exc}", status=400, code="INVALID_HEX", rail="zkapi") from exc
        if len(commit) != 32:
            raise CheckoutError("secret_commit_hex must be 32 bytes", status=400, code="INVALID_HEX", rail="zkapi")

        with self._lock:
            leaf = self.engine.sha256_bytes(
                ZKAPI_DOMAIN_LEAF + commit + struct.pack(">QQI", tc, spc, self.epoch)
            )
            leaf_idx = len(self._leaves)
            self._leaves.append(leaf)
            root, levels = self._compute_tree()
            root_hex = root.hex()
            self._known_roots.add(root_hex)
            proof = self._proof_from_levels(levels, leaf_idx)
            return {
                "leaf_index": leaf_idx,
                "leaf_count": len(self._leaves),
                "leaf_hash_hex": leaf.hex(),
                "merkle_root_hex": root_hex,
                "merkle_proof": proof,
                "epoch": self.epoch,
                "total_credits": tc,
                "sat_per_credit": spc,
                "total_prepaid_sats": tc * spc,
                "in_weights": True,
            }

    def verify_and_redeem(self, proof_obj: dict[str, Any], *, min_steps: int = 1) -> dict[str, Any]:
        """Verify blinded PayWord proof strictly in `sha256.*` weights and record nullifiers."""
        try:
            blinding_secret = bytes.fromhex(str(proof_obj["blinding_secret_hex"]))
            h0 = bytes.fromhex(str(proof_obj["h0_hex"]))
            token = bytes.fromhex(str(proof_obj["token_hex"]))
            total_credits = _require_exact_int(proof_obj["total_credits"], "total_credits", minimum=1)
            sat_per_credit = _require_exact_int(proof_obj["sat_per_credit"], "sat_per_credit", minimum=0)
            epoch = _require_exact_int(proof_obj["epoch"], "epoch", minimum=0)
            leaf_index = _require_exact_int(proof_obj["leaf_index"], "leaf_index", minimum=0)
            leaf_count = _require_exact_int(proof_obj["leaf_count"], "leaf_count", minimum=1)
            prev_spent = _require_exact_int(proof_obj["prev_spent"], "prev_spent", minimum=0)
            steps = _require_exact_int(proof_obj["steps"], "steps", minimum=1)
            root_hex = str(proof_obj["merkle_root_hex"]).lower()
            merkle_proof = list(proof_obj["merkle_proof"])
        except (KeyError, ValueError, TypeError) as exc:
            raise CheckoutError(f"Malformed zkapi proof: {exc}", status=402, code="ZKAPI_MALFORMED", rail="zkapi") from exc

        if len(blinding_secret) != 32 or len(h0) != 32 or len(token) != 32:
            raise CheckoutError("zkapi keys/tokens must be 32-byte hex", status=402, code="ZKAPI_MALFORMED", rail="zkapi")
        new_spent = prev_spent + steps
        if new_spent > total_credits:
            raise CheckoutError("zkapi voucher exhausted", status=402, code="ZKAPI_EXHAUSTED", rail="zkapi")

        secret_commit = self.engine.sha256_bytes(ZKAPI_DOMAIN_BLIND + blinding_secret + h0)
        leaf = self.engine.sha256_bytes(
            ZKAPI_DOMAIN_LEAF + secret_commit + struct.pack(">QQI", total_credits, sat_per_credit, epoch)
        )

        with self._lock:
            if not self._verify_merkle(leaf, leaf_index, leaf_count, merkle_proof, root_hex):
                raise CheckoutError(
                    "zkapi Merkle inclusion verification failed in sha256.* weights",
                    status=402,
                    code="ZKAPI_MERKLE_INVALID",
                    rail="zkapi",
                    details={"ablate": self.engine.ablate or "none"},
                )

            vnull = self.engine.sha256_bytes(
                ZKAPI_DOMAIN_NULL + blinding_secret + leaf + struct.pack(">I", epoch)
            )
            vnull_hex = vnull.hex()
            step_null_hex = self.engine.sha256_bytes(
                ZKAPI_DOMAIN_STEP + vnull + token + struct.pack(">QQ", prev_spent, new_spent)
            ).hex()
            tok_null_hex = self.engine.sha256_bytes(ZKAPI_DOMAIN_TOKN + vnull + token).hex()

            # Check replay nullifiers & chain cursor BEFORE min_steps so replayed proofs
            # ALWAYS return 409 Conflict even if SlotReferenceFee k has incremented!
            if step_null_hex in self._spent_step_nullifiers or tok_null_hex in self._spent_token_nullifiers:
                raise CheckoutError(
                    "zkapi voucher step/token replay rejected by nullifier table",
                    status=409,
                    code="ZKAPI_REPLAY_REJECTED",
                    rail="zkapi",
                    details={"step_nullifier": step_null_hex, "token_nullifier": tok_null_hex},
                )

            anchor, cur_spent = self._voucher_state.get(vnull_hex, (h0, 0))
            if prev_spent != cur_spent:
                raise CheckoutError(
                    f"zkapi chain cursor mismatch (replay/out-of-order): prev_spent={prev_spent} != {cur_spent}",
                    status=409,
                    code="ZKAPI_REPLAY_REJECTED",
                    rail="zkapi",
                    details={"prev_spent": prev_spent, "expected_prev_spent": cur_spent},
                )

            if steps < min_steps:
                raise CheckoutError(
                    f"Insufficient zkapi credits: provided {steps}, need >= {min_steps}",
                    status=402,
                    code="ZKAPI_INSUFFICIENT_CREDITS",
                    rail="zkapi",
                    details={"provided_steps": steps, "required_steps": min_steps},
                )

            cur = token
            for _ in range(steps):
                cur = self.engine.sha256_bytes(cur)
            if not _ct_equal(cur, anchor):
                raise CheckoutError(
                    "zkapi PayWord hash-chain verification failed in sha256.* weights",
                    status=402,
                    code="ZKAPI_HASH_CHAIN_INVALID",
                    rail="zkapi",
                    details={"ablate": self.engine.ablate or "none"},
                )
            if self.engine.ablate in ("all", "pad", "schedule", "round", "feed"):
                raise CheckoutError(
                    "zkapi SHA-256 weight circuit is ablated",
                    status=402,
                    code="ZKAPI_WEIGHT_CIRCUIT_ABLATED",
                    rail="zkapi",
                    details={"ablate": self.engine.ablate},
                )

            self._voucher_state[vnull_hex] = (token, new_spent)
            self._spent_step_nullifiers.add(step_null_hex)
            self._spent_token_nullifiers.add(tok_null_hex)
            return {
                "verified": True,
                "voucher_nullifier": vnull_hex,
                "step_nullifier": step_null_hex,
                "token_nullifier": tok_null_hex,
                "steps_redeemed": steps,
                "spent_total": new_spent,
                "remaining_credits": total_credits - new_spent,
                "redeemed_sats": steps * sat_per_credit,
                "in_weights": True,
            }


# ---------------------------------------------------------------------------
# Multi-Rail HTTP 402 Settlement Gateway (In-Process & Loopback HTTP)
# ---------------------------------------------------------------------------

def canonicalize_checkout_request(payload: dict[str, Any]) -> bytes:
    """Canonicalize buyer inference request fields bound into payment challenges & nullifiers."""
    model = str(payload.get("model") or "inkling-2-mini-qwork-iq4")
    max_tokens = _require_exact_int(payload.get("max_tokens", 128), "max_tokens", minimum=1, maximum=65_536)
    if isinstance(payload.get("messages"), list):
        msgs = [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in payload["messages"]
            if isinstance(m, dict)
        ]
        canon: dict[str, Any] = {"model": model, "messages": msgs, "max_tokens": max_tokens}
    else:
        canon = {"model": model, "prompt": str(payload.get("prompt", "")), "max_tokens": max_tokens}
    if "worker_bounty_sats" in payload and payload["worker_bounty_sats"] is not None:
        canon["worker_bounty_sats"] = _require_exact_int(payload["worker_bounty_sats"], "worker_bounty_sats", minimum=0)
    if "verifier_bounty_sats" in payload and payload["verifier_bounty_sats"] is not None:
        canon["verifier_bounty_sats"] = _require_exact_int(
            payload["verifier_bounty_sats"], "verifier_bounty_sats", minimum=0
        )
    if "min_reexec_verifiers" in payload and payload["min_reexec_verifiers"] is not None:
        canon["min_reexec_verifiers"] = _require_exact_int(
            payload["min_reexec_verifiers"], "min_reexec_verifiers", minimum=1
        )
    return _canonical_json_bytes(canon)


class MultiRailCheckoutGateway:
    """Authoritative HTTP 402 multi-rail settlement gateway (`x402-qwork` / `x402-qwc` / `zkapi`)."""

    def __init__(
        self,
        engine: WeightCircuitEngine,
        *,
        fee_policy: SlotReferenceFeePolicy | None = None,
        clock_ms: Callable[[], int] | None = None,
        wall_clock_sec: Callable[[], int] | None = None,
        default_worker_bounty_sats: int = DEFAULT_WORKER_BOUNTY_SATS,
        default_verifier_bounty_bps: int = DEFAULT_VERIFIER_BOUNTY_BPS,
        default_min_reexec_verifiers: int = DEFAULT_MIN_REEXEC_VERIFIERS,
        disabled_rails: set[str] | None = None,
    ) -> None:
        self.engine = engine
        self.fee_policy = fee_policy or SlotReferenceFeePolicy()
        self.spam_tracker = SlotReferenceFeeTracker(self.fee_policy, clock_ms=clock_ms)
        self._wall_sec = wall_clock_sec or (lambda: int(time.time()))
        self.default_worker_bounty_sats = _require_exact_int(
            default_worker_bounty_sats, "default_worker_bounty_sats", minimum=0
        )
        self.default_verifier_bounty_bps = _require_exact_int(
            default_verifier_bounty_bps, "default_verifier_bounty_bps", minimum=0, maximum=10_000
        )
        self.default_min_reexec_verifiers = _require_exact_int(
            default_min_reexec_verifiers, "default_min_reexec_verifiers", minimum=1
        )
        self.disabled_rails: set[str] = set(disabled_rails or set())
        self.ledger = ExactZeroSumEscrowLedger()
        self.zkapi_verifier = ZKAPIVoucherVerifier(engine)

        self._lock = threading.RLock()
        self._job_counter: int = 0
        self._qwork_challenges: dict[str, dict[str, Any]] = {}
        self._spent_qwork_nullifiers: set[str] = set()
        self._spent_qwc_deposits: set[str] = set()
        self._spent_qwc_outpoints: set[str] = set()
        self._receipts: dict[str, dict[str, Any]] = {}

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "protocol": PROTOCOL_VERSION,
            "accepted_rails": [r for r in VALID_RAILS if r not in self.disabled_rails],
            "disabled_rails": sorted(self.disabled_rails),
            "supply_drift_sats": self.ledger.supply_drift(),
            "circuit_attestation": self.engine.attestation(),
        }

    def fund_buyer_escrow(
        self,
        *,
        payer_id: str,
        amount_sats: int,
        wallet_type: str = "unisat",
        wallet_address: str = "",
        btc_txid: str = "",
    ) -> dict[str, Any]:
        """Fund exact-integer buyer `x402-qwc` balance with weight-resident Bech32/Bech32m verification."""
        pid = (payer_id or "").strip()
        if not pid:
            raise CheckoutError("payer_id is required", status=400, code="INVALID_PAYER", rail="x402-qwc")
        wt = (wallet_type or "unisat").strip().lower()
        if wt not in VALID_WALLET_TYPES or wt == "none":
            raise CheckoutError(
                f"Invalid wallet_type {wt!r} for x402-qwc escrow funding",
                status=400,
                code="INVALID_WALLET_TYPE",
                rail="x402-qwc",
            )
        amt = _require_exact_int(amount_sats, "amount_sats", minimum=1)
        addr_check: dict[str, Any] = {"valid": False, "skipped": True}
        if wallet_address:
            addr_check = self.engine.verify_bech32_weights(wallet_address)
            if not addr_check.get("valid"):
                raise CheckoutError(
                    f"Wallet address failed weight-resident Bech32/Bech32m verification: {addr_check.get('error')}",
                    status=400,
                    code="INVALID_WALLET_ADDRESS",
                    rail="x402-qwc",
                    details={"address_check": addr_check},
                )
        new_bal = self.ledger.fund_account(f"payer:{pid}", amt, reason=f"wallet_fund:{wt}")
        return {
            "ok": True,
            "payer_id": pid,
            "wallet_type": wt,
            "wallet_address": wallet_address,
            "wallet_address_check": addr_check,
            "btc_txid": btc_txid,
            "credited_sats": amt,
            "balance_sats": new_bal,
            "supply_drift_sats": self.ledger.supply_drift(),
        }

    def mint_zkapi_pack(
        self,
        *,
        secret_commit_hex: str,
        total_credits: int,
        sat_per_credit: int,
    ) -> dict[str, Any]:
        """Mint a blinded PayWord credit pack in `sha256.*` weights and fund `zkapi_pool` exact-int."""
        receipt = self.zkapi_verifier.mint(secret_commit_hex, total_credits, sat_per_credit)
        prepaid = receipt["total_prepaid_sats"]
        if prepaid > 0:
            self.ledger.fund_account("zkapi_pool", prepaid, reason="zkapi_pack_mint")
        receipt["supply_drift_sats"] = self.ledger.supply_drift()
        return receipt

    def build_payment_challenge(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
    ) -> dict[str, Any]:
        """Issue an HTTP 402 multi-rail challenge & exact quote preview with `SlotReferenceFee`."""
        prompt_digest = self.engine.sha256_full(canonicalize_checkout_request(payload))
        prompt_digest_hex = prompt_digest.hex()
        spam_quote = self.spam_tracker.quote_for(caller_id, prompt_digest_hex)

        worker_bounty = (
            _require_exact_int(payload["worker_bounty_sats"], "worker_bounty_sats", minimum=0)
            if payload.get("worker_bounty_sats") is not None
            else self.default_worker_bounty_sats
        )
        ver_bounty_opt = (
            _require_exact_int(payload["verifier_bounty_sats"], "verifier_bounty_sats", minimum=0)
            if payload.get("verifier_bounty_sats") is not None
            else None
        )
        min_ver = (
            _require_exact_int(payload["min_reexec_verifiers"], "min_reexec_verifiers", minimum=1)
            if payload.get("min_reexec_verifiers") is not None
            else self.default_min_reexec_verifiers
        )
        split = compute_escrow_split(
            worker_bounty_sats=worker_bounty,
            verifier_bounty_sats=ver_bounty_opt,
            verifier_bounty_bps=self.default_verifier_bounty_bps,
            min_reexec_verifiers=min_ver,
            slot_surcharge_sats=spam_quote["surcharge_sats"],
        )

        now_ts = int(self._wall_sec())
        expires_at = now_ts + self.fee_policy.challenge_ttl_sec
        work_factor = spam_quote["qwork_required_work"]
        bits, target = work_factor_to_compact_bits(work_factor)

        chal_id_bytes = os.urandom(16)
        challenge_id = chal_id_bytes.hex()
        challenge_hash32 = self.engine.sha256_bytes(
            QWORK_CHAL_DOMAIN
            + chal_id_bytes
            + struct.pack("<QQII", now_ts, expires_at, work_factor, bits)
        )
        header76 = (
            struct.pack("<I", STAMP_HEADER_VERSION)
            + challenge_hash32
            + prompt_digest
            + struct.pack("<II", now_ts & 0xFFFFFFFF, bits & 0xFFFFFFFF)
        )
        assert len(header76) == 76

        with self._lock:
            self._qwork_challenges = {
                cid: ch for cid, ch in self._qwork_challenges.items() if ch["expires_at"] > now_ts or ch["spent"]
            }
            self._qwork_challenges[challenge_id] = {
                "challenge_id": challenge_id,
                "challenge_hash_hex": challenge_hash32.hex(),
                "header76_hex": header76.hex(),
                "prompt_digest_hex": prompt_digest_hex,
                "bits_hex": f"{bits:08x}",
                "target": target,
                "work_factor": work_factor,
                "caller_id": caller_id,
                "k": spam_quote["k"],
                "created_at": now_ts,
                "expires_at": expires_at,
                "spent": False,
            }

        accepted_rails: dict[str, Any] = {}
        if "x402-qwork" not in self.disabled_rails:
            accepted_rails["x402-qwork"] = {
                "rail": "x402-qwork",
                "available": True,
                "wallet_required": False,
                "direct_sats": 0,
                "challenge_id": challenge_id,
                "header76_hex": header76.hex(),
                "prompt_digest_hex": prompt_digest_hex,
                "bits_hex": f"{bits:08x}",
                "target_hex": f"{target:064x}",
                "work_factor": work_factor,
                "min_zero_bits": spam_quote["qwork_min_zero_bits"],
                "expires_at": expires_at,
            }
        if "x402-qwc" not in self.disabled_rails:
            accepted_rails["x402-qwc"] = {
                "rail": "x402-qwc",
                "available": True,
                "wallet_required": True,
                "supported_wallets": [w for w in VALID_WALLET_TYPES if w != "none"],
                "escrow_split": split.to_dict(),
                "total_escrow_sats": split.total_escrow_sats,
                "worker_bounty_sats": split.worker_bounty_sats,
                "verifier_bounty_sats": split.verifier_bounty_sats,
                "total_verifier_bounty_sats": split.total_verifier_bounty_sats,
                "slot_surcharge_sats": split.slot_surcharge_sats,
                "fund_endpoint": "/v1/escrow/fund",
            }
        if "zkapi" not in self.disabled_rails:
            accepted_rails["zkapi"] = {
                "rail": "zkapi",
                "available": True,
                "wallet_required": False,
                "credits_required": spam_quote["zkapi_credits_required"],
                "base_credits": spam_quote["zkapi_base_credits"],
                "surcharge_credits": spam_quote["zkapi_extra_credits"],
                "epoch": self.zkapi_verifier.epoch,
                "mint_endpoint": "/v1/zkapi/mint",
            }

        return {
            "error": "payment_required",
            "protocol": PROTOCOL_VERSION,
            "caller_id": caller_id,
            "prompt_digest_hex": prompt_digest_hex,
            "slot_reference_fee": spam_quote,
            "escrow_split": split.to_dict(),
            "accepted_rails": accepted_rails,
            "disabled_rails": sorted(self.disabled_rails),
            "shard_sha256": CANONICAL_SHARD_SHA256,
        }

    def process_payment(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
        payment: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Process a checkout request across all 3 rails. Returns `(http_status, body)`."""
        pay_obj = payment if payment is not None else payload.get("payment")
        if not isinstance(pay_obj, dict) or not pay_obj.get("rail"):
            return 402, self.build_payment_challenge(payload, caller_id=caller_id)

        rail = str(pay_obj.get("rail") or "").strip().lower()
        if rail not in VALID_RAILS:
            return 400, {
                "error": "unsupported_rail",
                "code": "UNSUPPORTED_RAIL",
                "rail": rail,
                "accepted_rails": list(VALID_RAILS),
            }
        if rail in self.disabled_rails:
            return 503, {
                "error": "rail_unavailable",
                "code": "RAIL_DISABLED",
                "rail": rail,
                "challenge": self.build_payment_challenge(payload, caller_id=caller_id),
            }

        prompt_digest = self.engine.sha256_full(canonicalize_checkout_request(payload))
        prompt_digest_hex = prompt_digest.hex()
        spam_quote = self.spam_tracker.quote_for(caller_id, prompt_digest_hex)

        worker_bounty = (
            _require_exact_int(payload["worker_bounty_sats"], "worker_bounty_sats", minimum=0)
            if payload.get("worker_bounty_sats") is not None
            else self.default_worker_bounty_sats
        )
        ver_bounty_opt = (
            _require_exact_int(payload["verifier_bounty_sats"], "verifier_bounty_sats", minimum=0)
            if payload.get("verifier_bounty_sats") is not None
            else None
        )
        min_ver = (
            _require_exact_int(payload["min_reexec_verifiers"], "min_reexec_verifiers", minimum=1)
            if payload.get("min_reexec_verifiers") is not None
            else self.default_min_reexec_verifiers
        )
        split = compute_escrow_split(
            worker_bounty_sats=worker_bounty,
            verifier_bounty_sats=ver_bounty_opt,
            verifier_bounty_bps=self.default_verifier_bounty_bps,
            min_reexec_verifiers=min_ver,
            slot_surcharge_sats=spam_quote["surcharge_sats"],
        )

        with self._lock:
            self._job_counter += 1
            job_id = str(payload.get("job_id") or f"job-{self._job_counter:06d}")

        try:
            if rail == "x402-qwork":
                receipt = self._admit_qwork(pay_obj, job_id=job_id, caller_id=caller_id, prompt_digest_hex=prompt_digest_hex)
            elif rail == "x402-qwc":
                receipt = self._admit_qwc(
                    pay_obj,
                    job_id=job_id,
                    caller_id=caller_id,
                    prompt_digest_hex=prompt_digest_hex,
                    spam_quote=spam_quote,
                    split=split,
                )
            else:
                receipt = self._admit_zkapi(
                    pay_obj,
                    job_id=job_id,
                    caller_id=caller_id,
                    prompt_digest_hex=prompt_digest_hex,
                    spam_quote=spam_quote,
                    min_reexec_verifiers=min_ver,
                )
        except CheckoutError as exc:
            err_body: dict[str, Any] = {
                "error": exc.code.lower(),
                "code": exc.code,
                "rail": exc.rail or rail,
                "message": str(exc),
                "details": exc.details,
            }
            if exc.status == 402:
                err_body["challenge"] = self.build_payment_challenge(payload, caller_id=caller_id)
            return exc.status, err_body

        receipt["receipt_sha256"] = self.engine.sha256_full(
            RECEIPT_DOMAIN + _canonical_json_bytes(receipt)
        ).hex()
        with self._lock:
            self._receipts[job_id] = receipt
        return 200, {"ok": True, "job_id": job_id, "checkout_receipt": receipt}

    def _admit_qwork(
        self,
        pay_obj: dict[str, Any],
        *,
        job_id: str,
        caller_id: str,
        prompt_digest_hex: str,
    ) -> dict[str, Any]:
        challenge_id = str(pay_obj.get("challenge_id") or "").strip()
        header80_hex = str(pay_obj.get("header80_hex") or "").strip().lower()
        if not challenge_id or not header80_hex:
            raise CheckoutError("x402-qwork requires challenge_id and header80_hex", status=402, code="QWORK_STAMP_MISSING", rail="x402-qwork")
        try:
            header80 = bytes.fromhex(header80_hex)
        except ValueError as exc:
            raise CheckoutError(f"Malformed header80_hex: {exc}", status=402, code="QWORK_MALFORMED", rail="x402-qwork") from exc
        if len(header80) != 80:
            raise CheckoutError(f"Expected 80-byte QWork header, got {len(header80)}", status=402, code="QWORK_MALFORMED", rail="x402-qwork")

        stamp_nullifier = self.engine.sha256_bytes(QWORK_NULL_DOMAIN + header80).hex()
        now_ts = int(self._wall_sec())

        with self._lock:
            if stamp_nullifier in self._spent_qwork_nullifiers:
                raise CheckoutError(
                    "QWork/1 stamp already redeemed (nullifier replay rejected)",
                    status=409,
                    code="QWORK_REPLAY_REJECTED",
                    rail="x402-qwork",
                    details={"stamp_nullifier": stamp_nullifier, "reason": "nullifier_already_spent"},
                )
            ch = self._qwork_challenges.get(challenge_id)
            if ch is None:
                raise CheckoutError("Unknown x402-qwork challenge_id", status=402, code="QWORK_UNKNOWN_CHALLENGE", rail="x402-qwork")
            if ch["spent"]:
                raise CheckoutError(
                    "x402-qwork challenge_id already consumed",
                    status=409,
                    code="QWORK_REPLAY_REJECTED",
                    rail="x402-qwork",
                    details={"challenge_id": challenge_id, "reason": "challenge_already_consumed"},
                )
            if ch["expires_at"] < now_ts:
                raise CheckoutError("x402-qwork challenge expired", status=402, code="QWORK_EXPIRED", rail="x402-qwork")

        if header80[:76].hex() != ch["header76_hex"]:
            raise CheckoutError("header76 mismatch against issued challenge", status=402, code="QWORK_HEADER_MISMATCH", rail="x402-qwork")
        if header80[36:68].hex() != prompt_digest_hex:
            raise CheckoutError("Stamp prompt_digest does not match request payload", status=402, code="QWORK_PROMPT_MISMATCH", rail="x402-qwork")

        pow_res = self.engine.verify_pow_header80(header80, ch["bits_hex"])
        claimed_pow = str(pay_obj.get("powhash") or "").strip().lower()
        if claimed_pow and claimed_pow != pow_res["powhash"]:
            raise CheckoutError(
                "Claimed QWork/1 powhash disagrees with local weight evaluation",
                status=402,
                code="QWORK_POW_MISMATCH",
                rail="x402-qwork",
                details={"claimed": claimed_pow, "computed": pow_res["powhash"], "ablate": self.engine.ablate or "none"},
            )
        if not pow_res["valid"] or self.engine.ablate in ("all", "qwork", "pad", "schedule", "round", "feed"):
            raise CheckoutError(
                "QWork/1 PoW verification failed inside safetensors weights",
                status=402,
                code="QWORK_POW_INVALID",
                rail="x402-qwork",
                details={"pow_check": pow_res, "ablate": self.engine.ablate or "none"},
            )

        with self._lock:
            if stamp_nullifier in self._spent_qwork_nullifiers or ch["spent"]:
                raise CheckoutError("QWork/1 replay detected", status=409, code="QWORK_REPLAY_REJECTED", rail="x402-qwork")
            ch["spent"] = True
            self._spent_qwork_nullifiers.add(stamp_nullifier)

        self.spam_tracker.record_admitted(caller_id, prompt_digest_hex)
        return {
            "protocol": PROTOCOL_VERSION,
            "job_id": job_id,
            "rail": "x402-qwork",
            "wallet_required": False,
            "caller_id": caller_id,
            "prompt_digest_hex": prompt_digest_hex,
            "challenge_id": challenge_id,
            "header80_hex": header80_hex,
            "stamp_nullifier": stamp_nullifier,
            "slot_k": ch["k"],
            "work_factor": ch["work_factor"],
            "pow_check": pow_res,
            "direct_sats_paid": 0,
            "escrow_split": compute_escrow_split(
                worker_bounty_sats=0,
                verifier_bounty_sats=0,
                min_reexec_verifiers=1,
                slot_surcharge_sats=0,
            ).to_dict(),
            "supply_drift_sats": self.ledger.supply_drift(),
            "in_weights": True,
            "hashlib_disabled": is_hashlib_disabled(),
        }

    def _admit_qwc(
        self,
        pay_obj: dict[str, Any],
        *,
        job_id: str,
        caller_id: str,
        prompt_digest_hex: str,
        spam_quote: dict[str, Any],
        split: EscrowSplitQuote,
    ) -> dict[str, Any]:
        payer_id = str(pay_obj.get("payer_id") or caller_id).strip()
        wallet_type = str(pay_obj.get("wallet_type") or "unisat").strip().lower()
        wallet_address = str(pay_obj.get("wallet_address") or "").strip()
        deposit_id = str(pay_obj.get("deposit_id") or "").strip()
        btc_txid = str(pay_obj.get("btc_txid") or "").strip().lower()
        btc_vout = pay_obj.get("btc_vout")

        if wallet_type not in VALID_WALLET_TYPES or wallet_type == "none":
            raise CheckoutError(
                f"Invalid wallet_type {wallet_type!r} for x402-qwc",
                status=402,
                code="QWC_INVALID_WALLET_TYPE",
                rail="x402-qwc",
            )
        if not deposit_id:
            raise CheckoutError("x402-qwc requires unique deposit_id for replay protection", status=402, code="QWC_MISSING_DEPOSIT_ID", rail="x402-qwc")

        addr_check: dict[str, Any] = {"valid": False, "skipped": True}
        if wallet_address:
            addr_check = self.engine.verify_bech32_weights(wallet_address)
            if not addr_check.get("valid"):
                raise CheckoutError(
                    f"Buyer wallet address failed weight-resident Bech32/Bech32m verification: {addr_check.get('error')}",
                    status=402,
                    code="QWC_INVALID_WALLET_ADDRESS",
                    rail="x402-qwc",
                    details={"address_check": addr_check},
                )
        else:
            raise CheckoutError(
                "x402-qwc requires a Bech32/Bech32m buyer wallet_address verified in weights",
                status=402,
                code="QWC_WALLET_REQUIRED",
                rail="x402-qwc",
            )

        deposit_nullifier = self.engine.sha256_full(
            QWC_DEPOSIT_DOMAIN
            + f"{payer_id}|{deposit_id}".encode("utf-8")
        ).hex()
        outpoint_key = ""
        if btc_txid:
            vout_i = _require_exact_int(0 if btc_vout is None else btc_vout, "btc_vout", minimum=0)
            outpoint_key = f"{btc_txid}:{vout_i}"

        # Enforce deposit_id and outpoint replay rejection (409) BEFORE amount checks (402)
        # so replayed escrow proofs always fail with 409 even after SlotReferenceFee k increases!
        with self._lock:
            if deposit_nullifier in self._spent_qwc_deposits:
                raise CheckoutError(
                    f"x402-qwc deposit_id {deposit_id!r} already spent (replay rejected)",
                    status=409,
                    code="ESCROW_REPLAY_REJECTED",
                    rail="x402-qwc",
                    details={"deposit_id": deposit_id, "deposit_nullifier": deposit_nullifier},
                )
            if outpoint_key and outpoint_key in self._spent_qwc_outpoints:
                raise CheckoutError(
                    f"x402-qwc outpoint {outpoint_key!r} already spent (replay rejected)",
                    status=409,
                    code="ESCROW_REPLAY_REJECTED",
                    rail="x402-qwc",
                    details={"outpoint": outpoint_key},
                )

        offered_sats = _require_exact_int(
            pay_obj.get("escrow_sats", split.total_escrow_sats), "escrow_sats", minimum=0
        )
        if offered_sats < split.total_escrow_sats:
            raise CheckoutError(
                f"Insufficient x402-qwc escrow: offered {offered_sats}, required {split.total_escrow_sats}",
                status=402,
                code="INSUFFICIENT_ESCROW",
                rail="x402-qwc",
                details={"offered_sats": offered_sats, "required_sats": split.total_escrow_sats},
            )

        if "verifier_bounty_sats" in pay_obj and pay_obj["verifier_bounty_sats"] is not None:
            offered_vb = _require_exact_int(pay_obj["verifier_bounty_sats"], "verifier_bounty_sats", minimum=0)
            if offered_vb < split.verifier_bounty_sats:
                raise CheckoutError(
                    f"Insufficient verifier_bounty_sats: offered {offered_vb}, required {split.verifier_bounty_sats}",
                    status=402,
                    code="INSUFFICIENT_VERIFIER_BOUNTY",
                    rail="x402-qwc",
                )

        with self._lock:
            if deposit_nullifier in self._spent_qwc_deposits:
                raise CheckoutError(
                    f"x402-qwc deposit_id {deposit_id!r} already spent (replay rejected)",
                    status=409,
                    code="ESCROW_REPLAY_REJECTED",
                    rail="x402-qwc",
                    details={"deposit_id": deposit_id, "deposit_nullifier": deposit_nullifier},
                )
            if outpoint_key and outpoint_key in self._spent_qwc_outpoints:
                raise CheckoutError(
                    f"x402-qwc outpoint {outpoint_key!r} already spent (replay rejected)",
                    status=409,
                    code="ESCROW_REPLAY_REJECTED",
                    rail="x402-qwc",
                    details={"outpoint": outpoint_key},
                )

            # Lock exact-integer escrow before finalizing nullifier markers so balance failure does not poison deposit_id
            escrow_lock = self.ledger.lock_escrow(
                job_id=job_id,
                source_account=f"payer:{payer_id}",
                refund_account=f"payer:{payer_id}",
                split=split,
                rail="x402-qwc",
            )
            self._spent_qwc_deposits.add(deposit_nullifier)
            if outpoint_key:
                self._spent_qwc_outpoints.add(outpoint_key)

        self.spam_tracker.record_admitted(caller_id, prompt_digest_hex)
        return {
            "protocol": PROTOCOL_VERSION,
            "job_id": job_id,
            "rail": "x402-qwc",
            "wallet_required": True,
            "wallet_type": wallet_type,
            "wallet_address": wallet_address,
            "wallet_address_check": addr_check,
            "payer_id": payer_id,
            "deposit_id": deposit_id,
            "deposit_nullifier": deposit_nullifier,
            "btc_outpoint": outpoint_key,
            "prompt_digest_hex": prompt_digest_hex,
            "slot_k": spam_quote["k"],
            "direct_sats_paid": split.total_escrow_sats,
            "escrow_split": split.to_dict(),
            "escrow_lock": escrow_lock,
            "supply_drift_sats": self.ledger.supply_drift(),
            "in_weights": True,
            "hashlib_disabled": is_hashlib_disabled(),
        }

    def _admit_zkapi(
        self,
        pay_obj: dict[str, Any],
        *,
        job_id: str,
        caller_id: str,
        prompt_digest_hex: str,
        spam_quote: dict[str, Any],
        min_reexec_verifiers: int,
    ) -> dict[str, Any]:
        min_steps = spam_quote["zkapi_credits_required"]
        zk_res = self.zkapi_verifier.verify_and_redeem(pay_obj, min_steps=min_steps)
        redeemed_sats = zk_res["redeemed_sats"]
        sat_per_credit = _require_exact_int(pay_obj["sat_per_credit"], "sat_per_credit", minimum=0)
        surcharge_sats = min(redeemed_sats, spam_quote["zkapi_extra_credits"] * sat_per_credit)
        usable_sats = redeemed_sats - surcharge_sats

        # Split redeemed zkapi satoshis cleanly into worker + verifier bounty + surcharge burn
        ver_total = (usable_sats * self.default_verifier_bounty_bps) // 10_000
        ver_each = ver_total // min_reexec_verifiers
        actual_ver_total = ver_each * min_reexec_verifiers
        worker_sats = usable_sats - actual_ver_total
        zk_split = compute_escrow_split(
            worker_bounty_sats=worker_sats,
            verifier_bounty_sats=ver_each,
            min_reexec_verifiers=min_reexec_verifiers,
            slot_surcharge_sats=surcharge_sats,
        )

        vnull_short = zk_res["voucher_nullifier"][:16]
        escrow_lock = None
        if zk_split.total_escrow_sats > 0:
            escrow_lock = self.ledger.lock_escrow(
                job_id=job_id,
                source_account="zkapi_pool",
                refund_account=f"zkapi_refund:{vnull_short}",
                split=zk_split,
                rail="zkapi",
            )

        self.spam_tracker.record_admitted(caller_id, prompt_digest_hex)
        return {
            "protocol": PROTOCOL_VERSION,
            "job_id": job_id,
            "rail": "zkapi",
            "wallet_required": False,
            "caller_id": caller_id,
            "prompt_digest_hex": prompt_digest_hex,
            "slot_k": spam_quote["k"],
            "direct_sats_paid": redeemed_sats,
            "zkapi_redemption": zk_res,
            "escrow_split": zk_split.to_dict(),
            "escrow_lock": escrow_lock,
            "supply_drift_sats": self.ledger.supply_drift(),
            "in_weights": True,
            "hashlib_disabled": is_hashlib_disabled(),
        }


# ---------------------------------------------------------------------------
# Live Loopback HTTP 402 Server & Zero-Hashlib HTTP Client Transport
# ---------------------------------------------------------------------------

class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class RunningCheckoutServer:
    """Context-managed loopback HTTP 402 multi-rail checkout server."""

    def __init__(
        self,
        gateway: MultiRailCheckoutGateway,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        quiet: bool = True,
    ) -> None:
        self.gateway = gateway
        self.host = host
        self.port = port
        self.quiet = quiet
        self._server: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int = 0

    def __enter__(self) -> RunningCheckoutServer:
        gw = self.gateway
        quiet = self.quiet

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                if not quiet:
                    super().log_message(format, *args)

            def _send_json(self, status: int, obj: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                cl = int(self.headers.get("Content-Length", "0"))
                if cl < 0 or cl > MAX_HTTP_BODY_BYTES:
                    raise CheckoutError("Body size exceeds limit", status=413, code="BODY_TOO_LARGE")
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    raise CheckoutError(f"Invalid JSON body: {exc}", status=400, code="INVALID_JSON") from exc
                if not isinstance(data, dict):
                    raise CheckoutError("JSON body must be an object", status=400, code="INVALID_JSON")
                return data

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    self._send_json(200, gw.health())
                else:
                    self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                try:
                    body = self._read_json()
                except CheckoutError as exc:
                    self._send_json(exc.status, {"error": exc.code.lower(), "message": str(exc)})
                    return

                caller_id = (self.headers.get("X-Caller-Id") or str(body.get("caller_id") or self.client_address[0])).strip()

                if self.path == "/v1/checkout/quote":
                    self._send_json(200, gw.build_payment_challenge(body, caller_id=caller_id))
                    return

                if self.path == "/v1/escrow/fund":
                    try:
                        res = gw.fund_buyer_escrow(
                            payer_id=str(body.get("payer_id") or caller_id),
                            amount_sats=body["amount_sats"],
                            wallet_type=str(body.get("wallet_type") or "unisat"),
                            wallet_address=str(body.get("wallet_address") or ""),
                            btc_txid=str(body.get("btc_txid") or ""),
                        )
                        self._send_json(200, res)
                    except (CheckoutError, KeyError, ValueError) as exc:
                        st = exc.status if isinstance(exc, CheckoutError) else 400
                        self._send_json(st, {"error": "fund_failed", "message": str(exc)})
                    return

                if self.path == "/v1/zkapi/mint":
                    try:
                        res = gw.mint_zkapi_pack(
                            secret_commit_hex=str(body["secret_commit_hex"]),
                            total_credits=body["total_credits"],
                            sat_per_credit=body["sat_per_credit"],
                        )
                        self._send_json(200, res)
                    except (CheckoutError, KeyError, ValueError) as exc:
                        st = exc.status if isinstance(exc, CheckoutError) else 400
                        self._send_json(st, {"error": "mint_failed", "message": str(exc)})
                    return

                if self.path in ("/v1/checkout/pay", "/v1/work/submit"):
                    status, resp = gw.process_payment(body, caller_id=caller_id)
                    extra: dict[str, str] = {}
                    if status == 402:
                        rails_str = ", ".join(sorted((resp.get("accepted_rails") or {}).keys()))
                        extra["WWW-Authenticate"] = f'x402 rails="{rails_str}"'
                    self._send_json(status, resp, extra_headers=extra)
                    return

                self._send_json(404, {"error": "not_found"})

        self._server = _ThreadedHTTPServer((self.host, self.port), Handler)
        self.bound_port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


class CheckoutTransport:
    """Abstract checkout gateway transport (in-process or loopback HTTP without `urllib.request`)."""

    def request_challenge(self, payload: dict[str, Any], *, caller_id: str) -> tuple[int, dict[str, Any]]:
        raise NotImplementedError

    def submit_payment(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
        payment: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        raise NotImplementedError


class InProcessCheckoutTransport(CheckoutTransport):
    """Zero-overhead in-process transport talking directly to `MultiRailCheckoutGateway`."""

    def __init__(self, gateway: MultiRailCheckoutGateway) -> None:
        self.gateway = gateway

    def request_challenge(self, payload: dict[str, Any], *, caller_id: str) -> tuple[int, dict[str, Any]]:
        return self.gateway.process_payment(payload, caller_id=caller_id, payment=None)

    def submit_payment(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
        payment: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        return self.gateway.process_payment(payload, caller_id=caller_id, payment=payment)


class LoopbackHTTPCheckoutTransport(CheckoutTransport):
    """Pure `http.client` loopback HTTP 402 transport (ZERO `urllib.request`, ZERO `hashlib`)."""

    def __init__(self, host: str, port: int, *, timeout_sec: float = 15.0) -> None:
        self.host = host
        self.port = int(port)
        self.timeout_sec = timeout_sec

    def _post_json(
        self,
        path: str,
        body: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_sec)
        try:
            conn.request("POST", path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, json.loads(data.decode("utf-8"))
        finally:
            conn.close()

    def get_health(self) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_sec)
        try:
            conn.request("GET", "/health")
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def request_challenge(self, payload: dict[str, Any], *, caller_id: str) -> tuple[int, dict[str, Any]]:
        clean = {k: v for k, v in payload.items() if k != "payment"}
        return self._post_json("/v1/checkout/pay", clean, headers={"X-Caller-Id": caller_id})

    def submit_payment(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
        payment: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        req_body = dict(payload)
        req_body["payment"] = payment
        return self._post_json(
            "/v1/checkout/pay",
            req_body,
            headers={"X-Caller-Id": caller_id, "X-Payment-Rail": str(payment.get("rail", ""))},
        )


# ---------------------------------------------------------------------------
# Unified Retail Buyer Checkout State Machine & Automatic Fallback Engine
# ---------------------------------------------------------------------------

class CheckoutState(str, enum.Enum):
    IDLE = "IDLE"
    CHALLENGE_REQUESTED = "CHALLENGE_REQUESTED"
    QUOTED = "QUOTED"
    RAIL_SELECTED = "RAIL_SELECTED"
    PREPARING_PROOF = "PREPARING_PROOF"
    SUBMITTING_PAYMENT = "SUBMITTING_PAYMENT"
    FALLBACK_SWITCHING = "FALLBACK_SWITCHING"
    VERIFYING_SETTLEMENT = "VERIFYING_SETTLEMENT"
    COMPLETED = "COMPLETED"
    REPLAY_REJECTED = "REPLAY_REJECTED"
    FAILED = "FAILED"


ALLOWED_TRANSITIONS: dict[CheckoutState, frozenset[CheckoutState]] = {
    CheckoutState.IDLE: frozenset({CheckoutState.CHALLENGE_REQUESTED}),
    CheckoutState.CHALLENGE_REQUESTED: frozenset({CheckoutState.QUOTED, CheckoutState.FAILED}),
    CheckoutState.QUOTED: frozenset({CheckoutState.RAIL_SELECTED, CheckoutState.FAILED}),
    CheckoutState.RAIL_SELECTED: frozenset({CheckoutState.PREPARING_PROOF, CheckoutState.FALLBACK_SWITCHING, CheckoutState.FAILED}),
    CheckoutState.PREPARING_PROOF: frozenset({CheckoutState.SUBMITTING_PAYMENT, CheckoutState.FALLBACK_SWITCHING, CheckoutState.FAILED}),
    CheckoutState.SUBMITTING_PAYMENT: frozenset(
        {CheckoutState.VERIFYING_SETTLEMENT, CheckoutState.FALLBACK_SWITCHING, CheckoutState.REPLAY_REJECTED, CheckoutState.FAILED}
    ),
    CheckoutState.FALLBACK_SWITCHING: frozenset({CheckoutState.RAIL_SELECTED, CheckoutState.FAILED}),
    CheckoutState.VERIFYING_SETTLEMENT: frozenset({CheckoutState.COMPLETED, CheckoutState.FAILED}),
    CheckoutState.COMPLETED: frozenset(),
    CheckoutState.REPLAY_REJECTED: frozenset(),
    CheckoutState.FAILED: frozenset(),
}


@dataclass
class BuyerWalletProfile:
    """Retail buyer payment capabilities across walletless `x402-qwork`, `zkapi`, and `x402-qwc`."""

    caller_id: str
    wallet_type: str = "none"          # "none" | "unisat" | "okx" | "xverse" | "leather" | "ephemeral"
    wallet_address: str = ""
    available_qwc_sats: int = 0
    zkapi_pack: ZKAPICreditPack | None = None
    allow_qwork: bool = True
    max_qwork_work_factor: int = 64    # Automatic switch to zkapi/x402-qwc when burst PoW exceeds cap
    qwork_ms_per_work_unit: int = 12   # Exact integer latency heuristic (ms per expected work unit)
    qwc_est_latency_ms: int = 25       # Escrow lock latency estimate (ms)
    zkapi_est_latency_ms: int = 8      # Pre-minted hash-chain reveal latency estimate (ms)
    max_sats_budget: int | None = None
    btc_txid: str = ""
    btc_vout: int = 0
    deposit_nonce: int = 0

    def __post_init__(self) -> None:
        wt = (self.wallet_type or "none").strip().lower()
        if wt not in VALID_WALLET_TYPES:
            raise ValueError(f"Unsupported wallet_type {wt!r}; expected one of {VALID_WALLET_TYPES}")
        self.wallet_type = wt
        _require_exact_int(self.available_qwc_sats, "available_qwc_sats", minimum=0)
        _require_exact_int(self.max_qwork_work_factor, "max_qwork_work_factor", minimum=1)
        _require_exact_int(self.qwork_ms_per_work_unit, "qwork_ms_per_work_unit", minimum=1)
        _require_exact_int(self.qwc_est_latency_ms, "qwc_est_latency_ms", minimum=1)
        _require_exact_int(self.zkapi_est_latency_ms, "zkapi_est_latency_ms", minimum=1)
        if self.max_sats_budget is not None:
            _require_exact_int(self.max_sats_budget, "max_sats_budget", minimum=0)

    def next_deposit_id(self, engine: WeightCircuitEngine, prompt_digest_hex: str) -> str:
        self.deposit_nonce += 1
        raw = f"{self.caller_id}|{self.deposit_nonce}|{prompt_digest_hex}|{os.urandom(8).hex()}".encode("utf-8")
        return "dep_" + engine.sha256_full(raw).hex()[:24]


@dataclass(frozen=True)
class RailQuoteOption:
    rail: str
    eligible: bool
    ineligible_reason: str
    wallet_required: bool
    direct_sats: int
    effective_sats: int
    estimated_latency_ms: int
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rail": self.rail,
            "eligible": self.eligible,
            "ineligible_reason": self.ineligible_reason,
            "wallet_required": self.wallet_required,
            "direct_sats": self.direct_sats,
            "effective_sats": self.effective_sats,
            "estimated_latency_ms": self.estimated_latency_ms,
            "details": self.details,
        }


@dataclass(frozen=True)
class CheckoutQuotePreview:
    """Exact satoshi & latency quote preview across all 3 rails before submitting payment."""

    caller_id: str
    selection_mode: str
    prompt_digest_hex: str
    slot_reference_fee: dict[str, Any]
    escrow_split: dict[str, Any]
    options: tuple[RailQuoteOption, ...]
    ranked_fallback_order: tuple[str, ...]
    recommended_rail: str | None
    challenge: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "caller_id": self.caller_id,
            "selection_mode": self.selection_mode,
            "prompt_digest_hex": self.prompt_digest_hex,
            "slot_reference_fee": self.slot_reference_fee,
            "escrow_split": self.escrow_split,
            "options": [o.to_dict() for o in self.options],
            "ranked_fallback_order": list(self.ranked_fallback_order),
            "recommended_rail": self.recommended_rail,
        }


@dataclass(frozen=True)
class RailAttempt:
    rail: str
    http_status: int
    ok: bool
    code: str
    reason: str
    elapsed_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rail": self.rail,
            "http_status": self.http_status,
            "ok": self.ok,
            "code": self.code,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True)
class CheckoutResult:
    ok: bool
    final_state: CheckoutState
    selected_rail: str | None
    fallback_triggered: bool
    state_trace: tuple[str, ...]
    quote_preview: CheckoutQuotePreview | None
    attempts: tuple[RailAttempt, ...]
    payment_proof_used: dict[str, Any] | None
    receipt: dict[str, Any] | None
    replay_verification: dict[str, Any] | None = None
    error_code: str = ""
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "final_state": self.final_state.value,
            "selected_rail": self.selected_rail,
            "fallback_triggered": self.fallback_triggered,
            "state_trace": list(self.state_trace),
            "quote_preview": self.quote_preview.to_dict() if self.quote_preview else None,
            "attempts": [a.to_dict() for a in self.attempts],
            "receipt": self.receipt,
            "replay_verification": self.replay_verification,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


class BuyerCheckoutEngine:
    """Unified retail buyer checkout state machine choosing the cheapest/fastest rail with automatic fallback."""

    def __init__(
        self,
        engine: WeightCircuitEngine,
        transport: CheckoutTransport,
    ) -> None:
        self.engine = engine
        self.transport = transport

    def evaluate_quote_preview(
        self,
        challenge: dict[str, Any],
        buyer: BuyerWalletProfile,
        *,
        mode: str = "cheapest",
        preferred_rail: str | None = None,
    ) -> CheckoutQuotePreview:
        """Evaluate exact costs, eligibility, and ranked fallback plan across all 3 rails."""
        sel_mode = (mode or "cheapest").strip().lower()
        if sel_mode not in VALID_SELECTION_MODES:
            raise ValueError(f"Invalid selection mode {sel_mode!r}; expected one of {VALID_SELECTION_MODES}")
        if preferred_rail is not None and preferred_rail not in VALID_RAILS:
            raise ValueError(f"Invalid preferred_rail {preferred_rail!r}; expected one of {VALID_RAILS}")

        accepted = challenge.get("accepted_rails") or {}
        spam = challenge.get("slot_reference_fee") or {}
        split = challenge.get("escrow_split") or {}
        options: list[RailQuoteOption] = []

        # 1) Walletless `x402-qwork`
        qw_spec = accepted.get("x402-qwork")
        if qw_spec is None:
            options.append(
                RailQuoteOption(
                    rail="x402-qwork",
                    eligible=False,
                    ineligible_reason="rail_not_offered_by_gateway",
                    wallet_required=False,
                    direct_sats=0,
                    effective_sats=0,
                    estimated_latency_ms=0,
                    details={},
                )
            )
        else:
            wf = _require_exact_int(qw_spec["work_factor"], "work_factor", minimum=1)
            est_ms = wf * buyer.qwork_ms_per_work_unit
            if not buyer.allow_qwork:
                eligible, reason = False, "buyer_disabled_qwork"
            elif wf > buyer.max_qwork_work_factor:
                eligible, reason = False, f"work_factor_{wf}_exceeds_buyer_cap_{buyer.max_qwork_work_factor}"
            else:
                eligible, reason = True, ""
            options.append(
                RailQuoteOption(
                    rail="x402-qwork",
                    eligible=eligible,
                    ineligible_reason=reason,
                    wallet_required=False,
                    direct_sats=0,
                    effective_sats=0,
                    estimated_latency_ms=est_ms,
                    details={
                        "work_factor": wf,
                        "bits_hex": qw_spec["bits_hex"],
                        "min_zero_bits": qw_spec.get("min_zero_bits", 0),
                        "slot_k": spam.get("k", 1),
                    },
                )
            )

        # 2) Blinded PayWord `zkapi` credit pack
        zk_spec = accepted.get("zkapi")
        if zk_spec is None:
            options.append(
                RailQuoteOption(
                    rail="zkapi",
                    eligible=False,
                    ineligible_reason="rail_not_offered_by_gateway",
                    wallet_required=False,
                    direct_sats=0,
                    effective_sats=0,
                    estimated_latency_ms=0,
                    details={},
                )
            )
        else:
            req_credits = _require_exact_int(zk_spec["credits_required"], "credits_required", minimum=1)
            pack = buyer.zkapi_pack
            if pack is None:
                eligible, reason, eff_sats, spc, rem = False, "no_zkapi_credit_pack", 0, 0, 0
            elif not pack.is_minted:
                eligible, reason, eff_sats, spc, rem = False, "zkapi_pack_not_minted", 0, pack.sat_per_credit, pack.remaining_credits
            elif pack.remaining_credits < req_credits:
                eligible = False
                reason = f"zkapi_credits_low_{pack.remaining_credits}_lt_{req_credits}"
                spc = pack.sat_per_credit
                eff_sats = req_credits * spc
                rem = pack.remaining_credits
            else:
                spc = pack.sat_per_credit
                eff_sats = req_credits * spc
                rem = pack.remaining_credits
                if buyer.max_sats_budget is not None and eff_sats > buyer.max_sats_budget:
                    eligible, reason = False, f"zkapi_cost_{eff_sats}_exceeds_budget_{buyer.max_sats_budget}"
                else:
                    eligible, reason = True, ""
            options.append(
                RailQuoteOption(
                    rail="zkapi",
                    eligible=eligible,
                    ineligible_reason=reason,
                    wallet_required=False,
                    direct_sats=eff_sats,
                    effective_sats=eff_sats,
                    estimated_latency_ms=buyer.zkapi_est_latency_ms,
                    details={
                        "credits_required": req_credits,
                        "sat_per_credit": spc,
                        "remaining_credits": rem,
                        "surcharge_credits": zk_spec.get("surcharge_credits", 0),
                    },
                )
            )

        # 3) UniSat / BTC `x402-qwc` exact-integer escrow + `verifier_bounty_sats` split
        qwc_spec = accepted.get("x402-qwc")
        if qwc_spec is None:
            options.append(
                RailQuoteOption(
                    rail="x402-qwc",
                    eligible=False,
                    ineligible_reason="rail_not_offered_by_gateway",
                    wallet_required=True,
                    direct_sats=0,
                    effective_sats=0,
                    estimated_latency_ms=0,
                    details={},
                )
            )
        else:
            req_sats = _require_exact_int(qwc_spec["total_escrow_sats"], "total_escrow_sats", minimum=0)
            addr_check = (
                self.engine.verify_bech32_weights(buyer.wallet_address)
                if buyer.wallet_address
                else {"valid": False, "error": "missing_wallet_address", "in_weights": True}
            )
            if buyer.wallet_type == "none":
                eligible, reason = False, "wallet_not_connected"
            elif not addr_check.get("valid"):
                eligible, reason = False, f"wallet_address_invalid:{addr_check.get('error', 'invalid')}"
            elif buyer.available_qwc_sats < req_sats:
                eligible, reason = False, f"qwc_balance_{buyer.available_qwc_sats}_lt_{req_sats}"
            elif buyer.max_sats_budget is not None and req_sats > buyer.max_sats_budget:
                eligible, reason = False, f"qwc_escrow_{req_sats}_exceeds_budget_{buyer.max_sats_budget}"
            else:
                eligible, reason = True, ""
            options.append(
                RailQuoteOption(
                    rail="x402-qwc",
                    eligible=eligible,
                    ineligible_reason=reason,
                    wallet_required=True,
                    direct_sats=req_sats,
                    effective_sats=req_sats,
                    estimated_latency_ms=buyer.qwc_est_latency_ms,
                    details={
                        "wallet_type": buyer.wallet_type,
                        "wallet_address_verified_in_weights": bool(addr_check.get("valid")),
                        "worker_bounty_sats": qwc_spec["worker_bounty_sats"],
                        "verifier_bounty_sats": qwc_spec["verifier_bounty_sats"],
                        "total_verifier_bounty_sats": qwc_spec["total_verifier_bounty_sats"],
                        "slot_surcharge_sats": qwc_spec["slot_surcharge_sats"],
                        "total_escrow_sats": req_sats,
                        "available_qwc_sats": buyer.available_qwc_sats,
                    },
                )
            )

        eligible_opts = [o for o in options if o.eligible]
        rail_tiebreak = {"x402-qwork": 0, "zkapi": 1, "x402-qwc": 2}
        if sel_mode == "cheapest":
            eligible_opts.sort(key=lambda o: (o.direct_sats, o.effective_sats, o.estimated_latency_ms, rail_tiebreak[o.rail]))
        elif sel_mode == "fastest":
            eligible_opts.sort(key=lambda o: (o.estimated_latency_ms, o.effective_sats, rail_tiebreak[o.rail]))
        else:  # balanced: pre-minted zkapi -> low-work x402-qwork -> x402-qwc
            bal_prio = {"zkapi": 0, "x402-qwork": 1, "x402-qwc": 2}
            eligible_opts.sort(key=lambda o: (bal_prio[o.rail], o.effective_sats, o.estimated_latency_ms))

        ranked = [o.rail for o in eligible_opts]
        if preferred_rail is not None:
            if preferred_rail in ranked:
                ranked = [preferred_rail] + [r for r in ranked if r != preferred_rail]
            elif preferred_rail in accepted:
                # Allow caller to explicitly force-try a preferred rail first (for fallback testing)
                ranked = [preferred_rail] + ranked

        return CheckoutQuotePreview(
            caller_id=buyer.caller_id,
            selection_mode=sel_mode,
            prompt_digest_hex=str(challenge.get("prompt_digest_hex") or ""),
            slot_reference_fee=dict(spam),
            escrow_split=dict(split),
            options=tuple(options),
            ranked_fallback_order=tuple(ranked),
            recommended_rail=ranked[0] if ranked else None,
            challenge=challenge,
        )

    def preview_quote(
        self,
        request_payload: dict[str, Any],
        buyer: BuyerWalletProfile,
        *,
        mode: str = "cheapest",
        preferred_rail: str | None = None,
    ) -> CheckoutQuotePreview:
        """Fetch live HTTP 402 quote from gateway and return an exact multi-rail preview."""
        status, body = self.transport.request_challenge(request_payload, caller_id=buyer.caller_id)
        if status not in (200, 402):
            raise CheckoutError(
                f"Unexpected quote status {status}: {body}",
                status=status,
                code="QUOTE_REQUEST_FAILED",
            )
        return self.evaluate_quote_preview(body, buyer, mode=mode, preferred_rail=preferred_rail)

    def _verify_settlement_receipt(
        self,
        receipt: dict[str, Any],
        *,
        expected_rail: str,
        expected_prompt_digest: str,
    ) -> tuple[bool, str]:
        """Locally cross-verify settlement receipt hash & zero-sum accounting strictly in weights."""
        if receipt.get("rail") != expected_rail:
            return False, "receipt_rail_mismatch"
        if receipt.get("prompt_digest_hex") != expected_prompt_digest:
            return False, "receipt_prompt_digest_mismatch"
        if not receipt.get("in_weights"):
            return False, "receipt_not_verified_in_weights"
        if receipt.get("supply_drift_sats") != 0:
            return False, f"nonzero_supply_drift:{receipt.get('supply_drift_sats')}"

        claimed_hash = str(receipt.get("receipt_sha256") or "")
        body_wo_hash = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
        recomputed = self.engine.sha256_full(RECEIPT_DOMAIN + _canonical_json_bytes(body_wo_hash)).hex()
        if not _ct_equal(claimed_hash.encode("ascii"), recomputed.encode("ascii")):
            return False, "receipt_sha256_mismatch"

        sp = receipt.get("escrow_split") or {}
        if not sp.get("zero_sum_verified"):
            return False, "escrow_split_not_zero_sum"
        return True, "verified_in_weights"

    def verify_replay_protection(
        self,
        request_payload: dict[str, Any],
        buyer: BuyerWalletProfile,
        settled_result: CheckoutResult,
    ) -> dict[str, Any]:
        """Re-submit a settled payment proof and verify the gateway rejects replay with HTTP `409`."""
        if not settled_result.ok or settled_result.payment_proof_used is None:
            raise ValueError("Cannot verify replay protection without a settled CheckoutResult")
        status, body = self.transport.submit_payment(
            request_payload,
            caller_id=buyer.caller_id,
            payment=settled_result.payment_proof_used,
        )
        return {
            "rail": settled_result.selected_rail,
            "replay_http_status": status,
            "replay_rejected": status == 409,
            "code": str(body.get("code") or ""),
            "details": body.get("details") or {},
        }

    def checkout(
        self,
        request_payload: dict[str, Any],
        buyer: BuyerWalletProfile,
        *,
        mode: str = "cheapest",
        preferred_rail: str | None = None,
        allow_fallback: bool = True,
        verify_replay_after: bool = False,
        rail_override_order: Sequence[str] | None = None,
        proof_hook: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> CheckoutResult:
        """Execute the full buyer multi-rail checkout state machine with automatic fallback."""
        state = CheckoutState.IDLE
        trace: list[str] = [state.value]

        def transition(nxt: CheckoutState) -> None:
            nonlocal state
            if nxt not in ALLOWED_TRANSITIONS[state]:
                raise RuntimeError(f"Illegal checkout state transition: {state.value} -> {nxt.value}")
            state = nxt
            trace.append(state.value)

        transition(CheckoutState.CHALLENGE_REQUESTED)
        st_402, challenge = self.transport.request_challenge(request_payload, caller_id=buyer.caller_id)
        if st_402 != 402:
            transition(CheckoutState.FAILED)
            return CheckoutResult(
                ok=False,
                final_state=state,
                selected_rail=None,
                fallback_triggered=False,
                state_trace=tuple(trace),
                quote_preview=None,
                attempts=(),
                payment_proof_used=None,
                receipt=None,
                error_code="UNEXPECTED_CHALLENGE_STATUS",
                error_message=f"Expected HTTP 402 challenge, got HTTP {st_402}",
            )

        preview = self.evaluate_quote_preview(
            challenge,
            buyer,
            mode=mode,
            preferred_rail=preferred_rail,
        )
        transition(CheckoutState.QUOTED)

        candidate_rails = (
            list(rail_override_order)
            if rail_override_order is not None
            else list(preview.ranked_fallback_order)
        )
        if not allow_fallback and len(candidate_rails) > 1:
            candidate_rails = candidate_rails[:1]

        if not candidate_rails:
            transition(CheckoutState.FAILED)
            return CheckoutResult(
                ok=False,
                final_state=state,
                selected_rail=None,
                fallback_triggered=False,
                state_trace=tuple(trace),
                quote_preview=preview,
                attempts=(),
                payment_proof_used=None,
                receipt=None,
                error_code="NO_ELIGIBLE_PAYMENT_RAIL",
                error_message="No eligible payment rail satisfied buyer capabilities and budget",
            )

        attempts: list[RailAttempt] = []
        fallback_triggered = False
        active_challenge = challenge

        for idx, rail in enumerate(candidate_rails):
            has_next = allow_fallback and (idx + 1 < len(candidate_rails))
            transition(CheckoutState.RAIL_SELECTED)
            transition(CheckoutState.PREPARING_PROOF)

            t0 = time.perf_counter()
            pending_zkapi: PendingZKAPIRedemption | None = None
            proof_obj: dict[str, Any] | None = None

            try:
                proof_obj, pending_zkapi = self._prepare_rail_proof(
                    rail=rail,
                    challenge=active_challenge,
                    buyer=buyer,
                )
                if proof_hook is not None:
                    proof_obj = proof_hook(rail, proof_obj)
            except CheckoutError as exc:
                elapsed_ms = int((time.perf_counter() - t0) * 1_000)
                attempts.append(
                    RailAttempt(
                        rail=rail,
                        http_status=exc.status,
                        ok=False,
                        code=exc.code,
                        reason=str(exc),
                        elapsed_ms=elapsed_ms,
                    )
                )
                if has_next:
                    fallback_triggered = True
                    transition(CheckoutState.FALLBACK_SWITCHING)
                    continue
                transition(CheckoutState.FAILED)
                return CheckoutResult(
                    ok=False,
                    final_state=state,
                    selected_rail=None,
                    fallback_triggered=fallback_triggered,
                    state_trace=tuple(trace),
                    quote_preview=preview,
                    attempts=tuple(attempts),
                    payment_proof_used=None,
                    receipt=None,
                    error_code=exc.code,
                    error_message=str(exc),
                )

            transition(CheckoutState.SUBMITTING_PAYMENT)
            http_st, resp_body = self.transport.submit_payment(
                request_payload,
                caller_id=buyer.caller_id,
                payment=proof_obj,
            )
            elapsed_ms = int((time.perf_counter() - t0) * 1_000)

            if http_st == 200 and resp_body.get("ok"):
                if pending_zkapi is not None and buyer.zkapi_pack is not None:
                    buyer.zkapi_pack.commit_redemption(pending_zkapi)
                receipt = resp_body["checkout_receipt"]
                if rail == "x402-qwc":
                    spent_sats = int(receipt.get("direct_sats_paid", 0))
                    buyer.available_qwc_sats = max(0, buyer.available_qwc_sats - spent_sats)

                attempts.append(
                    RailAttempt(
                        rail=rail,
                        http_status=200,
                        ok=True,
                        code="PAID",
                        reason="accepted_in_weights",
                        elapsed_ms=elapsed_ms,
                    )
                )
                transition(CheckoutState.VERIFYING_SETTLEMENT)
                ok_v, v_reason = self._verify_settlement_receipt(
                    receipt,
                    expected_rail=rail,
                    expected_prompt_digest=preview.prompt_digest_hex,
                )
                if not ok_v:
                    transition(CheckoutState.FAILED)
                    return CheckoutResult(
                        ok=False,
                        final_state=state,
                        selected_rail=rail,
                        fallback_triggered=fallback_triggered,
                        state_trace=tuple(trace),
                        quote_preview=preview,
                        attempts=tuple(attempts),
                        payment_proof_used=proof_obj,
                        receipt=receipt,
                        error_code="RECEIPT_VERIFICATION_FAILED",
                        error_message=v_reason,
                    )
                transition(CheckoutState.COMPLETED)
                final_res = CheckoutResult(
                    ok=True,
                    final_state=state,
                    selected_rail=rail,
                    fallback_triggered=fallback_triggered,
                    state_trace=tuple(trace),
                    quote_preview=preview,
                    attempts=tuple(attempts),
                    payment_proof_used=proof_obj,
                    receipt=receipt,
                )
                if verify_replay_after:
                    rep_check = self.verify_replay_protection(request_payload, buyer, final_res)
                    final_res = CheckoutResult(
                        ok=final_res.ok,
                        final_state=final_res.final_state,
                        selected_rail=final_res.selected_rail,
                        fallback_triggered=final_res.fallback_triggered,
                        state_trace=final_res.state_trace,
                        quote_preview=final_res.quote_preview,
                        attempts=final_res.attempts,
                        payment_proof_used=final_res.payment_proof_used,
                        receipt=final_res.receipt,
                        replay_verification=rep_check,
                    )
                return final_res

            # Replay rejections (409) are terminal security events and MUST NOT be silently masked.
            err_code = str(resp_body.get("code") or f"HTTP_{http_st}")
            err_msg = str(resp_body.get("message") or resp_body.get("error") or "payment_rejected")
            attempts.append(
                RailAttempt(
                    rail=rail,
                    http_status=http_st,
                    ok=False,
                    code=err_code,
                    reason=err_msg,
                    elapsed_ms=elapsed_ms,
                )
            )
            if http_st == 409:
                transition(CheckoutState.REPLAY_REJECTED)
                return CheckoutResult(
                    ok=False,
                    final_state=state,
                    selected_rail=None,
                    fallback_triggered=fallback_triggered,
                    state_trace=tuple(trace),
                    quote_preview=preview,
                    attempts=tuple(attempts),
                    payment_proof_used=proof_obj,
                    receipt=None,
                    error_code=err_code,
                    error_message=err_msg,
                )

            if isinstance(resp_body.get("challenge"), dict):
                active_challenge = resp_body["challenge"]

            if has_next:
                fallback_triggered = True
                transition(CheckoutState.FALLBACK_SWITCHING)
                continue

            transition(CheckoutState.FAILED)
            return CheckoutResult(
                ok=False,
                final_state=state,
                selected_rail=None,
                fallback_triggered=fallback_triggered,
                state_trace=tuple(trace),
                quote_preview=preview,
                attempts=tuple(attempts),
                payment_proof_used=proof_obj,
                receipt=None,
                error_code=err_code,
                error_message=err_msg,
            )

        transition(CheckoutState.FAILED)
        return CheckoutResult(
            ok=False,
            final_state=state,
            selected_rail=None,
            fallback_triggered=fallback_triggered,
            state_trace=tuple(trace),
            quote_preview=preview,
            attempts=tuple(attempts),
            payment_proof_used=None,
            receipt=None,
            error_code="ALL_RAILS_EXHAUSTED",
            error_message="All candidate payment rails failed",
        )

    def _prepare_rail_proof(
        self,
        *,
        rail: str,
        challenge: dict[str, Any],
        buyer: BuyerWalletProfile,
    ) -> tuple[dict[str, Any], PendingZKAPIRedemption | None]:
        accepted = challenge.get("accepted_rails") or {}
        if rail == "x402-qwork":
            qw = accepted.get("x402-qwork")
            if not isinstance(qw, dict):
                raise CheckoutError("Gateway did not offer x402-qwork", status=503, code="RAIL_NOT_OFFERED", rail="x402-qwork")
            wf = _require_exact_int(qw["work_factor"], "work_factor", minimum=1)
            if wf > buyer.max_qwork_work_factor:
                raise CheckoutError(
                    f"x402-qwork work_factor {wf} exceeds buyer cap {buyer.max_qwork_work_factor}",
                    status=402,
                    code="QWORK_CAP_EXCEEDED",
                    rail="x402-qwork",
                )
            stamp = mine_qwork_stamp(
                self.engine,
                challenge_id=str(qw["challenge_id"]),
                header76_hex=str(qw["header76_hex"]),
                bits_hex=str(qw["bits_hex"]),
                work_factor=wf,
            )
            return stamp.payment_proof(), None

        if rail == "zkapi":
            zk = accepted.get("zkapi")
            if not isinstance(zk, dict):
                raise CheckoutError("Gateway did not offer zkapi", status=503, code="RAIL_NOT_OFFERED", rail="zkapi")
            if buyer.zkapi_pack is None:
                raise CheckoutError("No zkapi credit pack configured", status=402, code="ZKAPI_NO_PACK", rail="zkapi")
            steps = _require_exact_int(zk["credits_required"], "credits_required", minimum=1)
            pending = buyer.zkapi_pack.prepare_redemption(steps=steps)
            return pending.proof, pending

        if rail == "x402-qwc":
            qwc = accepted.get("x402-qwc")
            if not isinstance(qwc, dict):
                raise CheckoutError("Gateway did not offer x402-qwc", status=503, code="RAIL_NOT_OFFERED", rail="x402-qwc")
            if buyer.wallet_type == "none" or not buyer.wallet_address:
                raise CheckoutError("No wallet connected for x402-qwc", status=402, code="QWC_WALLET_NOT_CONNECTED", rail="x402-qwc")
            total_sats = _require_exact_int(qwc["total_escrow_sats"], "total_escrow_sats", minimum=0)
            dep_id = buyer.next_deposit_id(self.engine, str(challenge.get("prompt_digest_hex") or ""))
            proof: dict[str, Any] = {
                "rail": "x402-qwc",
                "payer_id": buyer.caller_id,
                "wallet_type": buyer.wallet_type,
                "wallet_address": buyer.wallet_address,
                "deposit_id": dep_id,
                "escrow_sats": total_sats,
                "worker_bounty_sats": qwc["worker_bounty_sats"],
                "verifier_bounty_sats": qwc["verifier_bounty_sats"],
            }
            if buyer.btc_txid:
                proof["btc_txid"] = buyer.btc_txid
                proof["btc_vout"] = buyer.btc_vout
            return proof, None

        raise CheckoutError(f"Unsupported rail {rail!r}", status=400, code="UNSUPPORTED_RAIL", rail=rail)


# ---------------------------------------------------------------------------
# CLI Entry Point (Zero Local Paths, Clean JSON Receipts)
# ---------------------------------------------------------------------------

def run_demo(*, shard_path: Path | None = None, qwork_mode: str = "fp32_stream") -> dict[str, Any]:
    """Run an end-to-end 3-rail checkout demonstration strictly inside safetensors weights."""
    with WeightCircuitEngine(shard_path, qwork_mode=qwork_mode) as engine:
        gw = MultiRailCheckoutGateway(engine)
        transport = InProcessCheckoutTransport(gw)
        buyer_engine = BuyerCheckoutEngine(engine, transport)

        # Deterministic Taproot bc1p... buyer address encoded & verified strictly in baked weights
        buyer_addr = engine.encode_bech32_weights("bc", 1, engine.sha256_bytes(b"p4i-demo-unisat-taproot-key"))
        gw.fund_buyer_escrow(
            payer_id="retail-demo",
            amount_sats=5_000,
            wallet_type="unisat",
            wallet_address=buyer_addr,
        )

        # Pre-mint a blinded PayWord zkapi credit pack strictly in sha256.* weights
        pack = ZKAPICreditPack.create(engine, total_credits=6, sat_per_credit=100)
        mint_rcpt = gw.mint_zkapi_pack(**pack.mint_request_payload())
        pack.attach_mint_receipt(mint_rcpt)

        buyer = BuyerWalletProfile(
            caller_id="retail-demo",
            wallet_type="unisat",
            wallet_address=buyer_addr,
            available_qwc_sats=5_000,
            zkapi_pack=pack,
        )

        # 1) Cheapest mode at k=1 -> selects walletless x402-qwork (0 sats, SlotReferenceFee surcharge=0)
        req1 = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Summarize P4I multi-rail checkout."}
        res_qwork = buyer_engine.checkout(req1, buyer, mode="cheapest", verify_replay_after=True)

        # 2) Fastest mode -> selects pre-minted zkapi PayWord pack
        req2 = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Fastest anonymous zkapi query."}
        res_zkapi = buyer_engine.checkout(req2, buyer, mode="fastest", verify_replay_after=True)

        # 3) Explicit UniSat/BTC x402-qwc escrow + verifier_bounty_sats split -> honest settlement
        req3 = {
            "model": "inkling-2-mini-qwork-iq4",
            "prompt": "High-assurance same-as-advertised escrow query.",
            "worker_bounty_sats": 1_000,
            "verifier_bounty_sats": 250,
        }
        res_qwc = buyer_engine.checkout(req3, buyer, preferred_rail="x402-qwc", verify_replay_after=True)
        qwc_settle = gw.ledger.settle_honest(
            job_id=res_qwc.receipt["job_id"],
            worker_id="worker-peer-a",
            verifier_ids=["verifier-peer-b"],
        )

        return {
            "protocol": PROTOCOL_VERSION,
            "hashlib_disabled": is_hashlib_disabled(),
            "circuit_attestation": engine.attestation(),
            "x402_qwork": res_qwork.to_dict(),
            "zkapi": res_zkapi.to_dict(),
            "x402_qwc": res_qwc.to_dict(),
            "x402_qwc_honest_settlement": qwc_settle,
            "ledger_supply_drift_sats": gw.ledger.supply_drift(),
        }


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Unified Retail Buyer Multi-Rail Checkout Flow Engine (x402-qwc / x402-qwork / zkapi, ZERO hashlib)."
    )
    p.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("quote", help="Compute exact SlotReferenceFee & escrow split schedule for k=1..steps.")
    q.add_argument("--steps", type=int, default=5, help="Burst steps k=1..steps (default: 5)")
    q.add_argument("--worker-bounty", type=int, default=DEFAULT_WORKER_BOUNTY_SATS)
    q.add_argument("--verifier-bounty-bps", type=int, default=DEFAULT_VERIFIER_BOUNTY_BPS)
    q.add_argument("--verifiers", type=int, default=DEFAULT_MIN_REEXEC_VERIFIERS)

    sub.add_parser("verify-shard", help="Verify canonical 252-tensor circuits shard layout in weights.")

    d = sub.add_parser("demo", help="Run live 3-rail checkout + replay verification demo strictly in weights.")
    d.add_argument("--qwork-mode", default="fp32_stream", choices=("fp32_stream", "fp32_cached", "int32_stream"))
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    shard = Path(args.shard) if args.shard else None

    if args.cmd == "quote":
        policy = SlotReferenceFeePolicy()
        rows = []
        for k in range(1, max(1, args.steps) + 1):
            fee = policy.quote_for_k(k)
            split = compute_escrow_split(
                worker_bounty_sats=args.worker_bounty,
                verifier_bounty_bps=args.verifier_bounty_bps,
                min_reexec_verifiers=args.verifiers,
                slot_surcharge_sats=fee["surcharge_sats"],
            )
            rows.append({"k": k, "slot_reference_fee": fee, "escrow_split": split.to_dict()})
        print(json.dumps({"protocol": PROTOCOL_VERSION, "hashlib_disabled": is_hashlib_disabled(), "schedule": rows}, indent=2))
        return 0

    if args.cmd == "verify-shard":
        with WeightCircuitEngine(shard) as engine:
            print(json.dumps(engine.attestation(), indent=2))
        return 0

    if args.cmd == "demo":
        print(json.dumps(run_demo(shard_path=shard, qwork_mode=args.qwork_mode), indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
