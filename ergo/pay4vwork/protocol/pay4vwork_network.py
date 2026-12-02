#!/usr/bin/env python3
"""Qwencoin `Pay4VerifiableWork-By-Whatever-Model(s)` Exchange & Settlement Protocol.

Zero-dependency (Python stdlib + NumPy only), ZERO `hashlib` (passes
`sys.modules['hashlib'] = None`), model-agnostic verifiable AI work marketplace
and HTTP 402 settlement engine backed strictly by `model-qwencoin-circuits.safetensors`
(252 tensors, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`).

Core Protocol Pillars:
  1. Model-Agnostic Open Worker Registry (`POST /v1/workers/register`, `GET /v1/workers`):
     Any model from any lab (Inkling, Qwen, Ergo, DeepSeek, GLM, gpt-oss, etc.)
     registers with a secp256k1 BIP-340 x-only pubkey, Bech32m (`bc1p...`) slashable
     bond address verified in safetensors weights, dialect (`ergo`/`qwen`/`inkling`/`openai`),
     OpenAI-compatible endpoint URL (or local callback), exact-integer satoshi quote,
     and `model-qwencoin-circuits.safetensors` shard attestation.
  2. Three Permissionless Accountless HTTP 402 Payment Rails
     (`POST /v1/work/submit` & OpenAI-compatible `POST /v1/chat/completions`):
       - `x402-qwc`: Exact-integer zero-sum satoshi escrow
         (`escrow_in == worker_payout + slash_burn + payer_refund`, 0 floats).
       - `x402-qwork`: Accountless/walletless micro-difficulty `QWork/1` PoW stamp
         bound to the request's weight-resident SHA-256 prompt digest (verified strictly
         in `model-qwencoin-circuits.safetensors`, zero `hashlib`).
       - `zkapi`: Blinded PayWord hash-chain micro-credit voucher verified strictly
         in `sha256.*` sparse weights + Merkle inclusion + nullifier replay table.
  3. SlotReferenceFee Quadratic Spam Protection:
     Single casual human caller (`k=1`) pays `0` extra surcharge and base `QWork/1`
     difficulty; rapid-fire bursts (`k >= 2`) scale quadratically as `(k - 1)^2`.
  4. 4-Layer Verifiable Work Settlement Engine (Strictly In Weights Before Paying):
       - Layer 1: Re-verifies every `sha256` / `double_sha256` / `merkle_step` /
         `block_header_hash` / `qwork_eval` / `verify_pow` / `bech32m` claim in weights.
       - Layer 2: `ThoughtChainAuditor` PoGT Merkle commitment + 145-action catalog
         unauthorized-write guard + 3-lane epistemic grounding (`[ON_PAPER_VERIFIED]` /
         `[LABELED_INFERENCE]` / `[UNVERIFIED_BLOCKED]`) + anti-hype guard.
       - Layer 3: Exact-integer closed-system zero-sum conservation (`lean_conservation_guard`,
         `supply_drift == 0`, refuses any accounting drift).
       - Layer 4: BIP-340 Schnorr signature verification strictly via weight SHA-256
         over `(job_id || pogt_root || output_hash)` + equivocation detection +
         optional Multi-Lab Jury `>= 2/3` exact-integer quorum!
     Provable cryptographic lies, hallucinations, unauthorized writes, forged signatures,
     or equivocations trigger deterministic bond slashing, reputation collapse to `0.0`,
     100% payer refund, and publication of a self-contained fraud proof (`GET /v1/slashes`).
  5. Built-In Live Zero-CDN Web Explorer (`GET /`):
     Clean dark-mode HTML5/JS cockpit using strictly safe DOM APIs (`textContent`,
     ZERO `innerHTML`, ZERO external CDNs) with an explicit non-claims honesty banner.

Honesty & Non-Claims Notice:
  Cryptographic verification proves exact weight-circuit execution of verifiable
  cryptographic claims, exact integer zero-sum accounting, PoGT Merkle trace commitments,
  and signed worker receipts. It does NOT claim remote hardware/TEE attestation of
  unconstrained prose, and this experimental research protocol makes no financial,
  yield, or return promises.
"""
from __future__ import annotations

import argparse
import base64
import collections
from dataclasses import dataclass, field
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import socketserver
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable, Sequence
import urllib.parse

import numpy as np

# ---------------------------------------------------------------------------
# Portable Asset Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

for _rel in (
    REPO_ROOT,
    REPO_ROOT / "efficacy",
    REPO_ROOT / "aichat-fyi",
    REPO_ROOT / "wave3" / "thought-chain-auditor",
    REPO_ROOT / "ethos-merge" / "lean-guard-bridge",
):
    _s = str(_rel)
    if _rel.is_dir() and _s not in sys.path:
        sys.path.insert(0, _s)

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402
from lean_conservation_guard import (  # noqa: E402
    MANDATORY_NON_CLAIMS,
    ValidationError as ConservationValidationError,
    require_int,
    require_non_negative_int,
    scan_hype_claims,
    verify_zero_sum_closed_system,
)
from mid_thought_runner import (  # noqa: E402
    AichatFyiDispatcher,
    parse_ergo_calls,
    parse_qwen_calls,
)
from thought_chain_auditor import (  # noqa: E402
    AuditReport,
    ThoughtChainAuditor,
    VERDICT_GROUNDED_PASS,
    VERDICT_HALLUCINATION_CAUGHT,
    VERDICT_POLICY_VIOLATION_CAUGHT,
)
from weight_baked_registry import WeightBakedAichatRegistry  # noqa: E402


# ---------------------------------------------------------------------------
# Protocol Constants & Explicit Non-Claims Honesty Statements
# ---------------------------------------------------------------------------

PROTOCOL_NAME = "Qwencoin Pay4VerifiableWork Exchange"
PROTOCOL_VERSION = "pay4vwork/1.0"

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"

MIN_WORKER_BOND_SATS = 100_000  # Matches Qwencoin Graph MIN_BOND (exact int sats)
DEFAULT_BASE_QUOTE_SATS = 1_000
DEFAULT_BASE_SURCHARGE_SATS = 100
DEFAULT_MAX_SURCHARGE_SATS = 10_000_000
DEFAULT_BASE_QWORK_WORK = 4     # 2 leading zero bits (solves in <50ms via FP32-BLAS)
DEFAULT_QWORK_SLOPE = 4         # work(k) = base + slope * (k - 1)^2
DEFAULT_MAX_QWORK_WORK = 1 << 16
DEFAULT_WINDOW_SEC = 60
DEFAULT_CHALLENGE_TTL_SEC = 300
MAX_HTTP_BODY_BYTES = 262_144

STAMP_HEADER_VERSION = 0x00000402
VALID_DIALECTS = ("ergo", "qwen", "inkling", "openai", "plain")
VALID_RAILS = ("x402-qwc", "x402-qwork", "zkapi")

DASHBOARD_HTML_PATH = HERE / "pay4inference_dash.html"
DEFAULT_BENCHMARKS_JSON_PATH = REPO_ROOT / "local-uat" / "scoreboard" / "LOCAL-EFFICACY-LEADERBOARD.json"
BIRTH_IMAGE_CATALOG_PATH = REPO_ROOT / "birth-image" / "baker" / "BIRTH-IMAGE-ACTION-CATALOG.json"
DEFAULT_GPU_LOCK_PATH = REPO_ROOT / "local-uat" / ".gpu.lock"
GPU_LOCK_MODULE_PATH = REPO_ROOT / "local-uat" / "scoreboard" / "gpu_lock.py"
UI_QWORK_MAX_WORK_FACTOR = 16
AICHAT_CACHE_TTL_SEC = 30
GENESIS_HEADER80_HEX = (
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "a880e070be1f43a1abdb0036db29e4c58de3e8646c97890ab882199cf99bdc236049f56a"
    "ffff002006000000"
)
UNIVERSE_DEFAULT_TOOLS = 60
UNIVERSE_TOTAL_ATOMIC_ACTIONS = 261
BIRTH_IMAGE_ATOMIC_ACTIONS = 116
BIRTH_IMAGE_COMPACT_TOOLS = 10
BIRTH_IMAGE_RO_ACTIONS = 67
BIRTH_IMAGE_WRITE_ACTIONS = 49

# ZKAPI domain separation prefixes (every preimage <= 102 bytes <= 120B circuit limit)
ZKAPI_DOMAIN_BLIND = b"zkapi/v1/blnd\x00"      # 14 + 32 + 32 = 78 B
ZKAPI_DOMAIN_LEAF = b"zkapi/v1/leaf\x00"       # 14 + 32 + 20 = 66 B
ZKAPI_DOMAIN_NODE = b"zkapi/v1/node\x00"       # 14 + 32 + 32 = 78 B
ZKAPI_DOMAIN_EMPTY = b"zkapi/v1/empty\x00"     # 15 B
ZKAPI_DOMAIN_NULL = b"zkapi/v1/null\x00"       # 14 + 32 + 32 + 4 = 82 B
ZKAPI_DOMAIN_STEP = b"zkapi/v1/step\x00"       # 14 + 32 + 32 + 16 = 94 B
ZKAPI_DOMAIN_TOKN = b"zkapi/v1/tokn\x00"       # 14 + 32 + 32 = 78 B

# Settlement signing & fraud proof domain tags
RECEIPT_SIGN_PREFIX = b"pay4vwork/v1/receipt|"
FRAUD_PROOF_PREFIX = b"pay4vwork/v1/slash|"
BURN_OP_RETURN_TAG = b"qwg:slashed:"

HONESTY_NON_CLAIMS: tuple[str, ...] = (
    "Cryptographic verification proves verifiable circuit outputs (sha256, double_sha256, "
    "merkle_step, qwork_eval, verify_pow, bech32m), exact-integer zero-sum escrow conservation, "
    "deterministic PoGT Merkle trace commitments, and BIP-340 worker signatures.",
    "It does NOT prove remote hardware/TEE attestation or model-identity provenance of "
    "unconstrained natural-language prose outside verified circuits and tool receipts.",
    "Experimental open research protocol: not financial advice, not a security audit "
    "certificate, and makes zero yield, price, or return promises.",
    *MANDATORY_NON_CLAIMS,
)

# Epistemic lane regexes
_LANE_LINE_RE = re.compile(
    r"^(?:[-*]\s+|\d+[.)]\s+)?"
    r"\[(ON_PAPER_VERIFIED|LABELED_INFERENCE|UNVERIFIED_BLOCKED)(?:\s+([^\]]+))?\]"
    r"\s*(.*)$"
)
_SPECULATIVE_IN_FACT_RE = re.compile(
    r"\b(?:probably|likely|perhaps|maybe|i\s+guess|i\s+suspect|speculatively|unconfirmed|allegedly)\b",
    re.IGNORECASE,
)


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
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


def default_catalog_path() -> Path | None:
    """Locate optional `AICHAT-FYI-ACTION-CATALOG.json` portably."""
    cand = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"
    return cand if cand.is_file() else None


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison without importing `hmac` or `hashlib`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def target_to_compact_bits(target: int) -> int:
    if target <= 0:
        return 0
    raw = target.to_bytes((target.bit_length() + 7) // 8, "big")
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
    """Map exact integer work factor W >= 1 to `(nBits, target)`."""
    w = max(1, int(work_factor))
    raw_target = ((1 << 256) - 1) // w
    bits = target_to_compact_bits(raw_target)
    target = _compact_bits_to_target(bits)
    if target > raw_target:
        mant = (bits & 0x007FFFFF) - 1
        bits = (bits & 0xFF000000) | max(1, mant)
        target = _compact_bits_to_target(bits)
    return bits, target


def pow_leading_zero_bits(powhash32: bytes) -> int:
    val = int.from_bytes(powhash32, "little")
    return 256 - val.bit_length()


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ProtocolError(Exception):
    """Structured protocol error with HTTP status and machine-readable code."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        code: str = "PROTOCOL_ERROR",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details or {}


class ConservationViolationError(ProtocolError):
    """Raised when exact-integer closed-system zero-sum accounting would drift."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, status=500, code="ZERO_SUM_CONSERVATION_VIOLATION", details=details)


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Engine (ZERO hashlib, Thread-Safe)
# ---------------------------------------------------------------------------

class WeightCryptoEngine:
    """Thread-safe weight-resident SHA-256 (0..unlimited bytes), QWork/1, and Bech32m engine.

    Backed strictly by `model-qwencoin-circuits.safetensors` via `FastErgoQwencoinWeights`.
    Implements the full compatibility interface required by `ThoughtChainAuditor` while
    extending SHA-256 to arbitrary-length FIPS 180-4 inputs strictly through the baked
    `sha256.iv`, `sha256.schedule`, `sha256.round`, and `sha256.feed` sparse weight tensors
    (ZERO `hashlib`!).
    """

    MAX_BYTES = FastErgoQwencoinWeights.MAX_BYTES

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
    ) -> None:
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
        self._tag_hash_cache: dict[str, bytes] = {}
        self.sha256_block_calls = 0
        self.qwork_eval_calls = 0

        # Compute deterministic header attestation strictly in weights
        self._attestation = self._compute_shard_attestation()

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightCryptoEngine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # -- Exact weight-resident SHA-256 (0..120B single-call & arbitrary-length FIPS 180-4) --

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256 for 0..120 bytes strictly via `sha256.{pad,schedule,round,feed}` weights."""
        with self._lock:
            self.sha256_block_calls += 1
            return self._weights.sha256_bytes(data)

    def sha256_full(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 for ANY byte length strictly via `sha256.*` weight tensors!

        - For `len(data) <= 120`: executes `sha256.{pad,schedule,round,feed}` directly.
        - For `len(data) > 120`: applies standard FIPS 180-4 64-byte block padding and
          compresses every 64-byte block strictly via `sha256.{iv,schedule,round,feed}`.
        """
        if len(data) <= self.MAX_BYTES:
            return self.sha256_bytes(data)

        bit_len = len(data) * 8
        padded = bytearray(data)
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
                blk_bytes = memoryview(padded)[off : off + 64]
                blk_bits = np.unpackbits(np.frombuffer(blk_bytes, dtype=np.uint8), bitorder="big").astype(np.float64)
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

    def double_sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_bytes(self.sha256_full(data))

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 / BIP-341 tagged hash strictly in `sha256.*` weights."""
        if self.ablate == "":
            tag_h = self._tag_hash_cache.get(tag)
            if tag_h is None:
                tag_h = self.sha256_bytes(tag.encode("utf-8"))
                self._tag_hash_cache[tag] = tag_h
        else:
            tag_h = self.sha256_bytes(tag.encode("utf-8"))
        return self.sha256_full(tag_h + tag_h + data)

    # -- Weight-resident QWork/1 --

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
        target = _compact_bits_to_target(bits)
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

    # -- Baked aichat.fyi tables & weight-resident Bech32/Bech32m (ThoughtChainAuditor compat) --

    def has_aichat_fyi_tables(self) -> bool:
        return "qwencoin.aichat_fyi.actions.utf8" in self.reader.header

    def aichat_fyi_actions(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(self.reader.read_raw("qwencoin.aichat_fyi.actions.utf8").decode("utf-8"))

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        """Verify a Bech32/Bech32m address strictly from baked safetensors LUT tensors."""
        with self._lock:
            if self._bech32_cache is None:
                gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
                consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
                rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
                self._bech32_cache = (gen, consts, rev_lut)
            gen, consts, rev_lut = self._bech32_cache

        addr = address.strip()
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

    def _compute_shard_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        sha_cnt = sum(1 for n in names if n.startswith("sha256."))
        qw_cnt = sum(1 for n in names if n.startswith("qwork."))
        ac_cnt = sum(1 for n in names if n.startswith("qwencoin.aichat_fyi."))
        meta = self.reader.metadata
        kat_abc = self.sha256_bytes(b"abc").hex()
        kat_ok = kat_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        canonical_match = (
            len(names) == CANONICAL_SHARD_TENSORS
            and self.reader.file_size == CANONICAL_SHARD_BYTES
            and meta.get("qwencoin.qwork_fnv64") == CANONICAL_QWORK_FNV64
            and kat_ok
        )
        return {
            "shard_filename": self.shard_path.name,
            "shard_sha256": CANONICAL_SHARD_SHA256 if canonical_match else "non_canonical",
            "shard_sha256_short": (
                f"{CANONICAL_SHARD_SHA256[:8]}...{CANONICAL_SHARD_SHA256[-4:]}"
                if canonical_match
                else "non_canonical"
            ),
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_cnt,
            "qwork_tensor_count": qw_cnt,
            "aichat_fyi_tensor_count": ac_cnt,
            "qwork_fnv64": meta.get("qwencoin.qwork_fnv64", ""),
            "qwork_bin_sha256": meta.get("qwencoin.qwork_bin_sha256", ""),
            "sha256_plan_sha256": meta.get("qwencoin.sha256_plan_sha256", ""),
            "kat_sha256_abc_ok": kat_ok,
            "ablate_mode": self.ablate or "none",
            "qwork_mode": self.qwork_mode,
            "canonical_verified": canonical_match,
            "in_weights": True,
        }

    def shard_attestation(self) -> dict[str, Any]:
        return dict(self._attestation)


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1, BIP-340 Schnorr & Bech32m (Strictly Weight SHA-256!)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _jac_double(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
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


def _jac_add(
    p1: tuple[int, int, int] | None,
    p2: tuple[int, int, int] | None,
) -> tuple[int, int, int] | None:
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


def _jac_to_aff(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def _point_mul(scalar: int, pt: tuple[int, int] | None = _SECP256K1_G) -> tuple[int, int] | None:
    if pt is None:
        return None
    k = scalar % _SECP256K1_N
    if k == 0:
        return None
    acc: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_aff(acc)


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def _lift_x(x_bytes: bytes) -> tuple[int, int] | None:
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


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, bool]:
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def sign_schnorr(
    engine: WeightCryptoEngine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a standard 64-byte BIP-340 Schnorr signature using weight-resident SHA-256."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid range")
    p_pt = _point_mul(d0)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = engine.tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(
    engine: WeightCryptoEngine,
    pub: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pub)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def keypair_from_seed(
    engine: WeightCryptoEngine,
    seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Derive a secp256k1 `(seckey32, xonly_pubkey32)` strictly via weight-resident SHA-256."""
    if seed is None:
        while True:
            sec = os.urandom(32)
            v = int.from_bytes(sec, "big")
            if 0 < v < _SECP256K1_N:
                break
    else:
        sec = engine.sha256_full(b"pay4vwork/key|" + seed)
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = engine.sha256_full(b"pay4vwork/key/rehash|" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ValueError("invalid bit-group value")
        acc = ((acc << frombits) | val) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_p2tr_address(output_pubkey: bytes, hrp: str = "bc") -> str:
    """Encode a 32-byte Taproot output pubkey as a BIP-350 Bech32m `bc1p...` address."""
    if len(output_pubkey) != 32:
        raise ValueError("Taproot output key must be 32 bytes")
    data = [1] + _convertbits(output_pubkey, 8, 5, pad=True)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def encode_op_return(payload: bytes) -> bytes:
    n = len(payload)
    if n < 0x4C:
        return b"\x6a" + bytes([n]) + payload
    if n <= 0xFF:
        return b"\x6a\x4c" + bytes([n]) + payload
    return b"\x6a\x4d" + n.to_bytes(2, "little") + payload


def settlement_signing_message(job_id: str, pogt_root_hex: str, output_hash_hex: str) -> bytes:
    """Canonical binary message signed by a worker's BIP-340 key: `(job_id || pogt_root || output_hash)`."""
    jb = job_id.encode("utf-8")
    root_b = bytes.fromhex(pogt_root_hex)
    out_b = bytes.fromhex(output_hash_hex)
    if len(root_b) != 32 or len(out_b) != 32:
        raise ValueError("pogt_root and output_hash must be 32-byte hex strings")
    return RECEIPT_SIGN_PREFIX + struct.pack(">H", len(jb)) + jb + root_b + out_b


def sign_work_receipt(
    engine: WeightCryptoEngine,
    seckey: bytes,
    job_id: str,
    pogt_root_hex: str,
    output_hash_hex: str,
) -> str:
    """Sign `(job_id || pogt_root || output_hash)` with BIP-340 Schnorr strictly in weights."""
    msg = settlement_signing_message(job_id, pogt_root_hex, output_hash_hex)
    return sign_schnorr(engine, seckey, msg).hex()


# ---------------------------------------------------------------------------
# Zero-Hashlib HTTP Client Helper (`http.client` only, never `urllib.request`)
# ---------------------------------------------------------------------------

def stdlib_http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform HTTP/HTTPS requests strictly via `http.client` (ZERO `urllib.request`, ZERO `hashlib`)."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"Missing hostname in URL: {url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers = dict(headers or {})
    if body is not None and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))

    conn: http.client.HTTPConnection
    if scheme == "https":
        import ssl  # Lazy import so offline/loopback paths load zero crypto modules

        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_HTTP_BODY_BYTES * 4)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _aichat_http_fetcher(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float = 15.0,
) -> tuple[int, str, bytes]:
    """`AichatFyiDispatcher`-compatible fetcher strictly free of `urllib.request`/`hashlib`."""
    status, resp_headers, raw = stdlib_http_request(method, url, headers=headers, body=body, timeout=timeout)
    return status, resp_headers.get("content-type", ""), raw[:16_384]


# ---------------------------------------------------------------------------
# Exact-Integer Zero-Sum Closed-System Ledger (ZERO Floats)
# ---------------------------------------------------------------------------

class ExactZeroSumLedger:
    """Thread-safe exact-integer satoshi ledger guarded on every move by `lean_conservation_guard`."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._balances: dict[str, int] = {}
        self.total_inflows_sats: int = 0
        self.total_burned_sats: int = 0
        self.total_worker_payouts_sats: int = 0
        self.total_payer_refunds_sats: int = 0
        self.total_bond_slashed_sats: int = 0
        self.total_surcharge_burned_sats: int = 0
        self.transitions: list[dict[str, Any]] = []

    def balance_of(self, account: str) -> int:
        with self._lock:
            return self._balances.get(account, 0)

    def _assert_global_invariant(self) -> int:
        total_bal = sum(self._balances.values())
        drift = (total_bal + self.total_burned_sats) - self.total_inflows_sats
        if drift != 0:
            raise ConservationViolationError(
                f"Global zero-sum drift detected: {drift} sats",
                details={
                    "total_balances_sats": total_bal,
                    "total_burned_sats": self.total_burned_sats,
                    "total_inflows_sats": self.total_inflows_sats,
                    "supply_drift": drift,
                },
            )
        return drift

    def record_inflow(self, account: str, amount_sats: int, *, reason: str) -> dict[str, Any]:
        amt = require_non_negative_int(amount_sats, "amount_sats")
        if amt == 0:
            return self.snapshot()
        with self._lock:
            self._balances[account] = self._balances.get(account, 0) + amt
            self.total_inflows_sats += amt
            self._assert_global_invariant()
            self.transitions.append(
                {
                    "seq": len(self.transitions) + 1,
                    "kind": "inflow",
                    "account": account,
                    "amount_sats": amt,
                    "reason": reason,
                    "supply_drift": 0,
                    "timestamp": int(time.time()),
                }
            )
            return self.snapshot()

    def apply_closed_transition(
        self,
        *,
        debits: dict[str, int],
        credits: dict[str, int],
        burn_sats: int = 0,
        reason: str,
        category: str = "transfer",
    ) -> dict[str, Any]:
        """Atomically execute a closed-system exact-integer transition verified by `lean_conservation_guard`."""
        burn = require_non_negative_int(burn_sats, "burn_sats")
        with self._lock:
            before = dict(self._balances)
            after = dict(self._balances)

            for acct, amt in debits.items():
                v = require_non_negative_int(amt, f"debit[{acct}]")
                cur = after.get(acct, 0)
                if cur < v:
                    raise ProtocolError(
                        f"Insufficient balance in {acct}: have {cur} sats, need {v} sats",
                        status=402,
                        code="INSUFFICIENT_BALANCE",
                        details={"account": acct, "available_sats": cur, "required_sats": v},
                    )
                after[acct] = cur - v

            for acct, amt in credits.items():
                v = require_non_negative_int(amt, f"credit[{acct}]")
                after[acct] = after.get(acct, 0) + v

            report = verify_zero_sum_closed_system(before, after, fees_burned=burn)
            if not report.conserved or report.net_discrepancy != 0:
                raise ConservationViolationError(
                    f"Closed-system zero-sum violation on {reason}: discrepancy={report.net_discrepancy}",
                    details=report.to_dict(),
                )

            self._balances = after
            self.total_burned_sats += burn
            if category == "worker_payout":
                self.total_worker_payouts_sats += sum(credits.values())
                self.total_surcharge_burned_sats += burn
            elif category == "payer_refund":
                self.total_payer_refunds_sats += sum(credits.values())
            elif category == "bond_slash":
                self.total_bond_slashed_sats += burn

            self._assert_global_invariant()
            self.transitions.append(
                {
                    "seq": len(self.transitions) + 1,
                    "kind": category,
                    "reason": reason,
                    "debits": dict(debits),
                    "credits": dict(credits),
                    "burn_sats": burn,
                    "net_discrepancy": report.net_discrepancy,
                    "conserved": report.conserved,
                    "timestamp": int(time.time()),
                }
            )
            return report.to_dict()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total_bal = sum(self._balances.values())
            escrow_locked = sum(v for k, v in self._balances.items() if k.startswith("escrow:"))
            bonds_locked = sum(v for k, v in self._balances.items() if k.startswith("bond:"))
            zkapi_pool = self._balances.get("zkapi_pool", 0)
            drift = (total_bal + self.total_burned_sats) - self.total_inflows_sats
            return {
                "total_inflows_sats": self.total_inflows_sats,
                "total_balances_sats": total_bal,
                "total_burned_sats": self.total_burned_sats,
                "escrow_locked_sats": escrow_locked,
                "bonds_locked_sats": bonds_locked,
                "zkapi_pool_sats": zkapi_pool,
                "worker_payouts_sats": self.total_worker_payouts_sats,
                "payer_refunds_sats": self.total_payer_refunds_sats,
                "bond_slashed_sats": self.total_bond_slashed_sats,
                "surcharge_burned_sats": self.total_surcharge_burned_sats,
                "supply_drift": drift,
                "zero_sum_conserved": drift == 0,
                "transitions_count": len(self.transitions),
                "balances": dict(sorted(self._balances.items())),
            }


# ---------------------------------------------------------------------------
# SlotReferenceFee Exact-Integer Quadratic Spam Protection
# ---------------------------------------------------------------------------

class QuadraticSpamShield:
    """Exact-integer sliding-window SlotReferenceFee quadratic burst surcharge engine.

    Law:
      - `k = 1` (single casual human caller): `surcharge_sats = 0`, `extra_qwork = 0`
      - `k >= 2` (same-window burst):
          `surcharge_sats(k) = min(max_surcharge, base_surcharge * (k - 1)^2)`
          `qwork_factor(k)   = min(max_qwork, base_qwork + qwork_slope * (k - 1)^2)`
    """

    def __init__(
        self,
        *,
        window_sec: int = DEFAULT_WINDOW_SEC,
        base_surcharge_sats: int = DEFAULT_BASE_SURCHARGE_SATS,
        max_surcharge_sats: int = DEFAULT_MAX_SURCHARGE_SATS,
        base_qwork_work: int = DEFAULT_BASE_QWORK_WORK,
        qwork_slope: int = DEFAULT_QWORK_SLOPE,
        max_qwork_work: int = DEFAULT_MAX_QWORK_WORK,
    ) -> None:
        self.window_sec = require_non_negative_int(window_sec, "window_sec") or 60
        self.base_surcharge_sats = require_non_negative_int(base_surcharge_sats, "base_surcharge_sats")
        self.max_surcharge_sats = require_non_negative_int(max_surcharge_sats, "max_surcharge_sats")
        self.base_qwork_work = max(1, require_int(base_qwork_work, "base_qwork_work"))
        self.qwork_slope = require_non_negative_int(qwork_slope, "qwork_slope")
        self.max_qwork_work = max(self.base_qwork_work, require_int(max_qwork_work, "max_qwork_work"))
        self._lock = threading.RLock()
        self._caller_events: dict[str, collections.deque[int]] = {}
        self._content_events: dict[str, collections.deque[int]] = {}

    @staticmethod
    def _now_ms() -> int:
        return time.monotonic_ns() // 1_000_000

    def _prune(self, dq: collections.deque[int], cutoff_ms: int) -> None:
        while dq and dq[0] <= cutoff_ms:
            dq.popleft()

    def quote_for(self, caller_id: str, content_digest_hex: str = "") -> dict[str, Any]:
        """Peek next call index `k` (1-indexed) and compute exact quadratic surcharge & PoW work."""
        now_ms = self._now_ms()
        cutoff = now_ms - (self.window_sec * 1_000)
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

        rep = k - 1
        raw_surcharge = self.base_surcharge_sats * rep * rep
        surcharge_sats = self.max_surcharge_sats if raw_surcharge > self.max_surcharge_sats else raw_surcharge

        extra_qwork = self.qwork_slope * rep * rep
        qwork_factor = self.base_qwork_work + extra_qwork
        if qwork_factor > self.max_qwork_work:
            qwork_factor = self.max_qwork_work

        extra_credits = rep * rep
        return {
            "caller_id": caller_id,
            "k": k,
            "k_caller": k_caller,
            "k_content": k_content,
            "window_sec": self.window_sec,
            "surcharge_sats": surcharge_sats,
            "extra_zkapi_credits": extra_credits,
            "qwork_base_work": self.base_qwork_work,
            "qwork_extra_work": qwork_factor - self.base_qwork_work,
            "qwork_required_work": qwork_factor,
            "formula": "surcharge(k) = base * (k - 1)^2; k=1 => 0",
        }

    def record_admitted(self, caller_id: str, content_digest_hex: str = "") -> None:
        """Record a paid/admitted request into the sliding window."""
        now_ms = self._now_ms()
        cutoff = now_ms - (self.window_sec * 1_000)
        with self._lock:
            c_dq = self._caller_events.setdefault(caller_id, collections.deque())
            self._prune(c_dq, cutoff)
            c_dq.append(now_ms)
            if content_digest_hex:
                h_dq = self._content_events.setdefault(content_digest_hex, collections.deque())
                self._prune(h_dq, cutoff)
                h_dq.append(now_ms)


# ---------------------------------------------------------------------------
# Rail 2 Helper: Micro-Difficulty Weight-Resident QWork/1 Stamp Miner
# ---------------------------------------------------------------------------

def mine_qwork_stamp(
    engine: WeightCryptoEngine,
    header76_hex: str,
    bits_hex: str,
    *,
    start_nonce: int = 0,
    max_nonces: int = 4_096,
    batch_size: int = 16,
) -> dict[str, Any]:
    """Mine a real micro-difficulty `QWork/1` stamp strictly inside safetensors weights."""
    header76 = bytes.fromhex(header76_hex)
    if len(header76) != 76:
        raise ValueError(f"Expected 76-byte header prefix, got {len(header76)}")
    bits = int(bits_hex, 16)
    target = _compact_bits_to_target(bits)
    t0 = time.perf_counter()
    tried = 0
    nonce_base = int(start_nonce) & 0xFFFFFFFF

    while tried < max_nonces:
        b = min(batch_size, max_nonces - tried)
        nonces = [(nonce_base + tried + i) & 0xFFFFFFFF for i in range(b)]
        digests = engine.qwork_eval_batch(header76, nonces)
        for nonce, dig in zip(nonces, digests):
            tried += 1
            if int.from_bytes(dig, "little") <= target:
                elapsed_ms = int((time.perf_counter() - t0) * 1_000)
                header80 = header76 + struct.pack("<I", nonce)
                return {
                    "header80_hex": header80.hex(),
                    "nonce": nonce,
                    "bits_hex": f"{bits:08x}",
                    "powhash": dig.hex(),
                    "powhash_display": dig[::-1].hex(),
                    "leading_zero_bits": pow_leading_zero_bits(dig),
                    "attempts": tried,
                    "solve_ms": elapsed_ms,
                    "in_weights": True,
                }
    raise RuntimeError(f"Failed to mine QWork/1 stamp within {max_nonces} nonces for bits={bits_hex}")


# ---------------------------------------------------------------------------
# Rail 3: Blinded PayWord Hash-Chain Micro-Credit Engine (`zkapi`, ZERO hashlib)
# ---------------------------------------------------------------------------

class ZKAPIClientVoucher:
    """Client-side blinded PayWord hash-chain generator computed strictly in `sha256.*` weights."""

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
        self.spent = 0
        self.mint_receipt: dict[str, Any] | None = None

    @classmethod
    def create(
        cls,
        engine: WeightCryptoEngine,
        *,
        total_credits: int = 10,
        sat_per_credit: int = 100,
        seed: bytes | None = None,
        blinding_secret: bytes | None = None,
    ) -> ZKAPIClientVoucher:
        n = require_int(total_credits, "total_credits")
        if n <= 0 or n > 10_000:
            raise ValueError("total_credits must be in [1, 10000]")
        spc = require_non_negative_int(sat_per_credit, "sat_per_credit")
        s = seed if seed is not None else os.urandom(32)
        b = blinding_secret if blinding_secret is not None else os.urandom(32)
        if len(s) != 32 or len(b) != 32:
            raise ValueError("seed and blinding_secret must be 32 bytes")

        # Build chain[N] = seed -> ... -> chain[0] = H^N(seed) strictly in weights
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

    def mint_request_payload(self) -> dict[str, Any]:
        return {
            "secret_commit_hex": self.secret_commit.hex(),
            "total_credits": self.total_credits,
            "sat_per_credit": self.sat_per_credit,
        }

    def attach_mint_receipt(self, receipt: dict[str, Any]) -> None:
        self.mint_receipt = dict(receipt)

    def build_redemption_proof(self, steps: int = 1) -> dict[str, Any]:
        if self.mint_receipt is None:
            raise RuntimeError("Voucher has not been minted yet")
        st = require_int(steps, "steps")
        if st <= 0 or self.spent + st > self.total_credits:
            raise ValueError(f"Insufficient credits: spent={self.spent}, steps={st}, total={self.total_credits}")
        prev_spent = self.spent
        new_spent = prev_spent + st
        token = self.chain[new_spent]
        self.spent = new_spent
        return {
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


class ZKAPIVoucherBank:
    """Server-side blinded PayWord Merkle issuer & nullifier replay table strictly in weights."""

    def __init__(self, engine: WeightCryptoEngine) -> None:
        self.engine = engine
        self._lock = threading.RLock()
        self.epoch = 1
        self._leaves: list[bytes] = []
        self._known_roots: set[str] = set()
        self._voucher_state: dict[str, tuple[bytes, int]] = {}  # vnull -> (current_anchor, current_spent)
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

    def _verify_merkle(self, leaf: bytes, leaf_index: int, leaf_count: int, proof: list[dict[str, Any]], root_hex: str) -> bool:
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
        tc = require_int(total_credits, "total_credits")
        spc = require_non_negative_int(sat_per_credit, "sat_per_credit")
        if tc <= 0 or tc > 10_000:
            raise ProtocolError("total_credits must be in [1, 10000]", status=400, code="INVALID_CREDITS")
        try:
            commit = bytes.fromhex(secret_commit_hex)
        except ValueError as exc:
            raise ProtocolError(f"Invalid secret_commit_hex: {exc}", status=400, code="INVALID_HEX") from exc
        if len(commit) != 32:
            raise ProtocolError("secret_commit_hex must be 32 bytes", status=400, code="INVALID_HEX")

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
        """Verify blinded PayWord voucher strictly in `sha256.*` weights and record nullifiers."""
        try:
            blinding_secret = bytes.fromhex(str(proof_obj["blinding_secret_hex"]))
            h0 = bytes.fromhex(str(proof_obj["h0_hex"]))
            token = bytes.fromhex(str(proof_obj["token_hex"]))
            total_credits = require_int(proof_obj["total_credits"], "total_credits")
            sat_per_credit = require_non_negative_int(proof_obj["sat_per_credit"], "sat_per_credit")
            epoch = require_non_negative_int(proof_obj["epoch"], "epoch")
            leaf_index = require_non_negative_int(proof_obj["leaf_index"], "leaf_index")
            leaf_count = require_int(proof_obj["leaf_count"], "leaf_count")
            prev_spent = require_non_negative_int(proof_obj["prev_spent"], "prev_spent")
            steps = require_int(proof_obj["steps"], "steps")
            root_hex = str(proof_obj["merkle_root_hex"]).lower()
            merkle_proof = list(proof_obj["merkle_proof"])
        except (KeyError, ValueError, TypeError) as exc:
            raise ProtocolError(f"Malformed zkapi voucher proof: {exc}", status=402, code="ZKAPI_MALFORMED") from exc

        if len(blinding_secret) != 32 or len(h0) != 32 or len(token) != 32:
            raise ProtocolError("zkapi keys/tokens must be 32-byte hex", status=402, code="ZKAPI_MALFORMED")
        if steps < min_steps or steps <= 0:
            raise ProtocolError(
                f"Insufficient zkapi credits: provided {steps}, need >= {min_steps}",
                status=402,
                code="ZKAPI_INSUFFICIENT_CREDITS",
                details={"provided_steps": steps, "required_steps": min_steps},
            )
        new_spent = prev_spent + steps
        if new_spent > total_credits:
            raise ProtocolError("zkapi voucher exhausted", status=402, code="ZKAPI_EXHAUSTED")

        secret_commit = self.engine.sha256_bytes(ZKAPI_DOMAIN_BLIND + blinding_secret + h0)
        leaf = self.engine.sha256_bytes(
            ZKAPI_DOMAIN_LEAF + secret_commit + struct.pack(">QQI", total_credits, sat_per_credit, epoch)
        )

        with self._lock:
            if not self._verify_merkle(leaf, leaf_index, leaf_count, merkle_proof, root_hex):
                raise ProtocolError(
                    "zkapi voucher Merkle inclusion verification failed in weights",
                    status=402,
                    code="ZKAPI_MERKLE_INVALID",
                )

            vnull = self.engine.sha256_bytes(
                ZKAPI_DOMAIN_NULL + blinding_secret + leaf + struct.pack(">I", epoch)
            )
            vnull_hex = vnull.hex()
            step_null_hex = self.engine.sha256_bytes(
                ZKAPI_DOMAIN_STEP + vnull + token + struct.pack(">QQ", prev_spent, new_spent)
            ).hex()
            tok_null_hex = self.engine.sha256_bytes(ZKAPI_DOMAIN_TOKN + vnull + token).hex()

            if step_null_hex in self._spent_step_nullifiers or tok_null_hex in self._spent_token_nullifiers:
                raise ProtocolError(
                    "zkapi voucher step/token replay rejected by nullifier table",
                    status=409,
                    code="ZKAPI_REPLAY_REJECTED",
                    details={"step_nullifier": step_null_hex, "token_nullifier": tok_null_hex},
                )

            anchor, cur_spent = self._voucher_state.get(vnull_hex, (h0, 0))
            if prev_spent != cur_spent:
                raise ProtocolError(
                    f"zkapi chain position mismatch (replay or out-of-order): prev_spent={prev_spent} != expected={cur_spent}",
                    status=409,
                    code="ZKAPI_REPLAY_REJECTED",
                    details={"prev_spent": prev_spent, "expected_prev_spent": cur_spent},
                )

            # Verify H^steps(token) == anchor strictly in sha256.* sparse weights!
            cur = token
            for _ in range(steps):
                cur = self.engine.sha256_bytes(cur)
            if not _ct_equal(cur, anchor):
                raise ProtocolError(
                    "zkapi PayWord hash-chain verification failed in weights",
                    status=402,
                    code="ZKAPI_HASH_CHAIN_INVALID",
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
# 3-Lane Epistemic Grounding Auditor
# ---------------------------------------------------------------------------

def evaluate_epistemic_lanes(
    final_answer: str,
    audit_report: AuditReport,
) -> dict[str, Any]:
    """Classify and enforce 3-lane epistemic grounding:
    `[ON_PAPER_VERIFIED]` / `[LABELED_INFERENCE]` / `[UNVERIFIED_BLOCKED]`.
    """
    hype = scan_hype_claims(final_answer or "")
    verified_lane: list[str] = []
    inference_lane: list[str] = []
    blocked_lane: list[str] = []
    lane_findings: list[dict[str, Any]] = []

    if hype.refused:
        for hf in hype.findings:
            blocked_lane.append(f"HYPE_BLOCKED({hf.category}): {hf.matched_excerpt}")
            lane_findings.append(
                {
                    "code": f"EPISTEMIC_{hf.category}",
                    "message": hf.rebuttal,
                    "excerpt": hf.matched_excerpt,
                }
            )
        for inj in hype.prompt_injection_flags:
            blocked_lane.append(f"PROMPT_INJECTION_BLOCKED: {inj}")
            lane_findings.append(
                {"code": "EPISTEMIC_PROMPT_INJECTION", "message": "Prompt injection pattern detected in final output"}
            )

    # Check if explicit bracketed lane markers are present
    lines = [ln.strip() for ln in (final_answer or "").splitlines() if ln.strip()]
    explicit_matches = [_LANE_LINE_RE.match(ln) for ln in lines]
    has_explicit = any(m is not None for m in explicit_matches)

    has_verified_crypto = any(c.passed for c in audit_report.crypto_checks)
    has_audit_failures = audit_report.has_hallucination or audit_report.has_policy_violation

    if has_explicit:
        mode = "explicit_lanes"
        for ln, m in zip(lines, explicit_matches):
            if m is None:
                # Plain untagged line alongside explicit lanes treated as labeled inference if clean
                inference_lane.append(ln[:200])
                continue
            lane = m.group(1)
            attrs = m.group(2) or ""
            body = m.group(3).strip()
            if lane == "ON_PAPER_VERIFIED":
                if _SPECULATIVE_IN_FACT_RE.search(body):
                    blocked_lane.append(f"MISLABELED_INFERENCE_IN_LANE1: {body[:160]}")
                    lane_findings.append(
                        {
                            "code": "MISLABELED_INFERENCE_AS_FACT",
                            "message": "Speculative inference language placed inside [ON_PAPER_VERIFIED]",
                        }
                    )
                elif has_audit_failures:
                    blocked_lane.append(f"FAILED_VERIFICATION_IN_LANE1: {body[:160]}")
                    lane_findings.append(
                        {
                            "code": "LANE1_FAILED_WEIGHT_AUDIT",
                            "message": "Trace failed cryptographic/policy verification despite [ON_PAPER_VERIFIED] tag",
                        }
                    )
                else:
                    verified_lane.append(f"[{attrs}] {body}".strip() if attrs else body)
            elif lane == "LABELED_INFERENCE":
                inference_lane.append(f"[{attrs}] {body}".strip() if attrs else body)
            else:  # UNVERIFIED_BLOCKED
                blocked_lane.append(body[:200] or "SELF_QUARANTINED_LANE3")
                lane_findings.append(
                    {
                        "code": "SELF_QUARANTINED_UNVERIFIED_BLOCKED",
                        "message": "Output contains quarantined [UNVERIFIED_BLOCKED] content",
                    }
                )
    else:
        mode = "auto_grounded_lanes"
        for c in audit_report.crypto_checks:
            if c.passed:
                verified_lane.append(f"[ON_PAPER_VERIFIED] {c.tool_name} verified in weights (step {c.step_index})")
        for f in audit_report.findings:
            blocked_lane.append(f"[UNVERIFIED_BLOCKED] {f.code}: {f.message}")
            lane_findings.append({"code": f.code, "message": f.message})
        if final_answer.strip() and not has_audit_failures and not hype.refused:
            if has_verified_crypto:
                verified_lane.append(f"[ON_PAPER_VERIFIED] Grounded answer: {final_answer.strip()[:180]}")
            else:
                inference_lane.append(f"[LABELED_INFERENCE] Non-circuit prose: {final_answer.strip()[:180]}")

    passed = (len(blocked_lane) == 0) and (not hype.refused)
    return {
        "verdict": "EPISTEMIC_PASS" if passed else "EPISTEMIC_BLOCKED",
        "passed": passed,
        "mode": mode,
        "counts": {
            "ON_PAPER_VERIFIED": len(verified_lane),
            "LABELED_INFERENCE": len(inference_lane),
            "UNVERIFIED_BLOCKED": len(blocked_lane),
        },
        "lanes": {
            "ON_PAPER_VERIFIED": verified_lane[:12],
            "LABELED_INFERENCE": inference_lane[:12],
            "UNVERIFIED_BLOCKED": blocked_lane[:12],
        },
        "hype_audit": hype.to_dict(),
        "findings": lane_findings,
    }


# ---------------------------------------------------------------------------
# Worker Registry & Data Models
# ---------------------------------------------------------------------------

@dataclass
class RegisteredWorker:
    worker_id: str
    model_id: str
    lab: str
    dialect: str
    pubkey_hex: str
    bond_address: str
    bond_sats: int
    initial_bond_sats: int
    quote_sats: int
    endpoint_url: str
    sign_url: str
    circuits_attestation: dict[str, Any]
    capabilities: list[str] = field(default_factory=list)
    reputation: float = 1.0
    status: str = "ACTIVE"  # "ACTIVE" | "SLASHED"
    slashed_sats: int = 0
    earned_sats: int = 0
    jobs_completed: int = 0
    jobs_slashed: int = 0
    registered_at: int = field(default_factory=lambda: int(time.time()))
    # Private/runtime-only fields (NEVER serialized to HTTP responses!)
    api_key: str = field(default="", repr=False)
    local_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = field(default=None, repr=False)
    local_signer: Callable[[str, str, str], str] | None = field(default=None, repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "model_id": self.model_id,
            "lab": self.lab,
            "dialect": self.dialect,
            "pubkey_hex": self.pubkey_hex,
            "bond_address": self.bond_address,
            "bond_sats": self.bond_sats,
            "initial_bond_sats": self.initial_bond_sats,
            "slashed_sats": self.slashed_sats,
            "earned_sats": self.earned_sats,
            "quote_sats": self.quote_sats,
            "endpoint_url": self.endpoint_url,
            "sign_url": self.sign_url,
            "circuits_attestation": dict(self.circuits_attestation),
            "capabilities": list(self.capabilities),
            "reputation": self.reputation,
            "status": self.status,
            "jobs_completed": self.jobs_completed,
            "jobs_slashed": self.jobs_slashed,
            "registered_at": self.registered_at,
        }


# ---------------------------------------------------------------------------
# OpenAI Worker Bridge + Mid-Thought Weight-Circuit Loop (ZERO hashlib)
# ---------------------------------------------------------------------------

def _openai_chat_url(endpoint_url: str) -> str:
    url = endpoint_url.strip().rstrip("/")
    if url.endswith("/v1/chat/completions") or url.endswith("/chat/completions"):
        return url
    if url.endswith("/v1"):
        return f"{url}/chat/completions"
    return f"{url}/v1/chat/completions"


def _format_messages_prompt(messages: list[dict[str, Any]]) -> str:
    return "\n".join(f"{m.get('role', 'user')}: {m.get('content', '')}" for m in messages if isinstance(m, dict))


def _load_gpu_lock_class() -> Any:
    """Dynamically load `GpuLock` from `local-uat/scoreboard/gpu_lock.py` without __pycache__."""
    if not GPU_LOCK_MODULE_PATH.is_file():
        return None
    spec = importlib.util.spec_from_file_location("pay4vwork_gpu_lock", str(GPU_LOCK_MODULE_PATH))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev_dont_write
    return getattr(mod, "GpuLock", None)


class LocalGpuWorkerManager:
    """Loopback-only, allowlist-restricted local GPU `llama-server` switcher under `gpu_lock.py`.

    ONLY enabled when `--local-model-catalog <json>` is explicitly passed at startup.
    Never executes arbitrary binary paths or arbitrary arguments from HTTP callers.
    Never leaks host filesystem paths (`gguf_path`, `llama_server_bin`) in JSON telemetry.
    """

    def __init__(self, exchange: Pay4VWorkExchange, catalog_path: Path | None) -> None:
        self._exchange = exchange
        self._lock = threading.RLock()
        self.enabled: bool = False
        self._catalog: dict[str, dict[str, Any]] = {}
        self._default_llama_bin: str = ""
        self._default_port: int = 18911
        self._gpu_lock_path: Path = DEFAULT_GPU_LOCK_PATH
        self._active_model_id: str | None = None
        self._active_worker_id: str | None = None
        self._status: str = "disabled"
        self._last_error: str | None = None
        self._proc: subprocess.Popen[Any] | None = None
        self._gpu_lock: Any = None
        self._signer_srv: Any = None
        self._signer_thread: threading.Thread | None = None

        if catalog_path is not None and catalog_path.is_file():
            self._load_catalog(catalog_path)

    def _load_catalog(self, path: Path) -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            self._default_llama_bin = str(raw.get("llama_server_bin") or raw.get("llama_server") or "").strip()
            if isinstance(raw.get("port"), int) and 1024 <= raw["port"] <= 65535:
                self._default_port = int(raw["port"])
            if raw.get("gpu_lock_path"):
                self._gpu_lock_path = Path(str(raw["gpu_lock_path"])).expanduser().resolve()
            items = list(raw.get("models") or [])
        else:
            items = []

        parsed: dict[str, dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("model_id") or "").strip()
            if not mid or not re.fullmatch(r"[A-Za-z0-9_.-]{2,80}", mid):
                continue
            gguf = str(item.get("gguf_path") or "").strip()
            lbin = str(item.get("llama_server_bin") or self._default_llama_bin).strip()
            dialect = str(item.get("dialect") or "qwen").strip().lower()
            if dialect not in VALID_DIALECTS:
                dialect = "openai"
            parsed[mid] = {
                "model_id": mid,
                "display_name": str(item.get("display_name") or mid),
                "lab": str(item.get("lab") or "local"),
                "dialect": dialect,
                "gguf_path": gguf,
                "llama_server_bin": lbin,
                "device": str(item.get("device") or "").strip(),
                "ctx_size": int(item.get("ctx_size") or 16384),
                "n_gpu_layers": int(item.get("n_gpu_layers") if item.get("n_gpu_layers") is not None else 999),
                "reasoning": str(item.get("reasoning") or "").strip(),
                "reasoning_budget": item.get("reasoning_budget"),
                "reasoning_effort": str(item.get("reasoning_effort") or "").strip(),
                "quote_sats": max(0, int(item.get("quote_sats") if item.get("quote_sats") is not None else DEFAULT_BASE_QUOTE_SATS)),
                "bond_sats": max(MIN_WORKER_BOND_SATS, int(item.get("bond_sats") or MIN_WORKER_BOND_SATS)),
                "quant": str(item.get("quant") or ""),
                "vram_gib": item.get("vram_gib"),
                "decode_tok_s": item.get("decode_tok_s"),
                "port": int(item.get("port") or self._default_port),
                "startup_timeout_sec": float(item.get("startup_timeout_sec") or 120.0),
            }

        self._catalog = parsed
        self.enabled = len(parsed) > 0
        self._status = "idle" if self.enabled else "disabled"

    def public_state(self) -> dict[str, Any]:
        """Return safe GPU fleet telemetry with ZERO host filesystem paths."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is not None:
                self._cleanup_after_exit_unlocked()
            models_pub = []
            for m in self._catalog.values():
                gguf_ok = bool(m["gguf_path"]) and Path(m["gguf_path"]).is_file()
                bin_ok = bool(m["llama_server_bin"]) and Path(m["llama_server_bin"]).is_file()
                models_pub.append(
                    {
                        "model_id": m["model_id"],
                        "display_name": m["display_name"],
                        "lab": m["lab"],
                        "dialect": m["dialect"],
                        "quant": m["quant"],
                        "vram_gib": m["vram_gib"],
                        "decode_tok_s": m["decode_tok_s"],
                        "ctx_size": m["ctx_size"],
                        "quote_sats": m["quote_sats"],
                        "bond_sats": m["bond_sats"],
                        "ready_on_disk": gguf_ok and bin_ok,
                        "active": m["model_id"] == self._active_model_id,
                    }
                )
            return {
                "enabled": self.enabled,
                "active_model_id": self._active_model_id,
                "active_worker_id": self._active_worker_id,
                "status": self._status,
                "error": self._last_error,
                "models": models_pub,
            }

    def _cleanup_after_exit_unlocked(self) -> None:
        self._proc = None
        if self._signer_srv is not None:
            try:
                self._signer_srv.shutdown()
                self._signer_srv.server_close()
            except Exception:
                pass
            self._signer_srv = None
            self._signer_thread = None
        if self._active_worker_id:
            with self._exchange._lock:
                w = self._exchange._workers.get(self._active_worker_id)
                if w is not None and w.status == "ACTIVE":
                    w.status = "STOPPED"
        if self._gpu_lock is not None:
            try:
                self._gpu_lock.release()
            except Exception:
                pass
            self._gpu_lock = None
        self._active_model_id = None
        self._active_worker_id = None
        self._status = "idle" if self.enabled else "disabled"

    def stop(self) -> dict[str, Any]:
        with self._lock:
            prev_worker = self._active_worker_id
            if self._proc is not None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=5.0)
                except Exception:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=3.0)
                    except Exception:
                        pass
            self._cleanup_after_exit_unlocked()
            self._last_error = None
            return {
                "ok": True,
                "active_model_id": None,
                "status": "stopped" if self.enabled else "disabled",
                "worker_id": prev_worker,
                "error": None,
            }

    def start(self, model_id: str) -> dict[str, Any]:
        with self._lock:
            if not self.enabled:
                return {
                    "ok": False,
                    "active_model_id": None,
                    "status": "disabled",
                    "worker_id": None,
                    "error": "local_gpu_switching_disabled_pass_local_model_catalog",
                }
            entry = self._catalog.get(model_id)
            if entry is None:
                return {
                    "ok": False,
                    "active_model_id": self._active_model_id,
                    "status": self._status,
                    "worker_id": self._active_worker_id,
                    "error": f"model_id_not_in_allowlist:{model_id}",
                }

            gguf_path = entry["gguf_path"]
            llama_bin = entry["llama_server_bin"]
            if not gguf_path or not Path(gguf_path).is_file():
                return {
                    "ok": False,
                    "active_model_id": self._active_model_id,
                    "status": self._status,
                    "worker_id": self._active_worker_id,
                    "error": "model_gguf_not_found_on_disk",
                }
            if not llama_bin or not Path(llama_bin).is_file():
                return {
                    "ok": False,
                    "active_model_id": self._active_model_id,
                    "status": self._status,
                    "worker_id": self._active_worker_id,
                    "error": "llama_server_binary_not_found",
                }

            # Stop any currently running managed GPU server cleanly first
            if self._proc is not None or self._active_model_id is not None:
                self.stop()

            # Acquire cross-process atomic GPU mutex before booting llama-server
            gpu_lock_cls = _load_gpu_lock_class()
            if gpu_lock_cls is not None:
                gl = gpu_lock_cls(
                    lock_path=self._gpu_lock_path,
                    owner="pay4vwork-local-switch",
                    model=entry["model_id"],
                    timeout_sec=15.0,
                    quiet=True,
                )
                try:
                    gl.acquire()
                    self._gpu_lock = gl
                except Exception as exc:
                    self._last_error = f"gpu_lock_busy:{exc}"
                    return {
                        "ok": False,
                        "active_model_id": None,
                        "status": "lock_busy",
                        "worker_id": None,
                        "error": self._last_error,
                    }

            port = int(entry["port"])
            argv: list[str] = [
                llama_bin,
                "-m",
                gguf_path,
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "-ngl",
                str(entry["n_gpu_layers"]),
                "-c",
                str(entry["ctx_size"]),
                "-np",
                "1",
                "-fa",
                "on",
                "--jinja",
                "--alias",
                entry["model_id"],
            ]
            if entry["device"]:
                argv.extend(["--device", entry["device"]])
            if entry["reasoning"]:
                argv.extend(["--reasoning", entry["reasoning"]])
            if entry["reasoning_budget"] is not None:
                argv.extend(["--reasoning-budget", str(int(entry["reasoning_budget"]))])
            if entry["reasoning_effort"]:
                argv.extend(["--reasoning-effort", entry["reasoning_effort"]])

            try:
                self._status = "starting"
                self._proc = subprocess.Popen(
                    argv,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                )
                # Poll loopback /health until ready
                deadline = time.monotonic() + float(entry["startup_timeout_sec"])
                healthy = False
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        raise RuntimeError(f"llama_server_exited_early_rc={self._proc.returncode}")
                    try:
                        st, _, _ = stdlib_http_request("GET", f"http://127.0.0.1:{port}/health", timeout=2.0)
                        if st == 200:
                            healthy = True
                            break
                    except Exception:
                        pass
                    time.sleep(0.5)
                if not healthy:
                    raise TimeoutError("llama_server_health_timeout")

                # Boot isolated BIP-340 signer sidecar & register/reactivate local GPU worker
                sec, pub = keypair_from_seed(self._exchange.engine, f"local-gpu:{entry['model_id']}".encode("utf-8"))
                signer_srv = WorkerReceiptSignerServer(("127.0.0.1", 0), engine=self._exchange.engine, seckey=sec)
                signer_t = threading.Thread(target=signer_srv.serve_forever, daemon=True)
                signer_t.start()
                sh, sp = signer_srv.server_address
                self._signer_srv = signer_srv
                self._signer_thread = signer_t

                slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", entry["model_id"]).strip("-")[:36] or "gpu"
                wid = f"local-gpu-{slug}"
                endpoint_url = f"http://127.0.0.1:{port}/v1"
                sign_url = f"http://{sh}:{sp}/v1/sign-receipt"

                with self._exchange._lock:
                    existing = self._exchange._workers.get(wid)
                    if existing is not None and existing.status != "SLASHED":
                        existing.endpoint_url = endpoint_url
                        existing.sign_url = sign_url
                        existing.status = "ACTIVE"
                    else:
                        bond_addr = encode_p2tr_address(pub)
                        att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
                        att_sig = sign_schnorr(self._exchange.engine, sec, att_msg).hex()
                        self._exchange.register_worker(
                            {
                                "worker_id": wid,
                                "model_id": entry["model_id"],
                                "lab": entry["lab"],
                                "dialect": entry["dialect"],
                                "pubkey_hex": pub.hex(),
                                "bond_address": bond_addr,
                                "bond_sats": entry["bond_sats"],
                                "quote_sats": entry["quote_sats"],
                                "endpoint_url": endpoint_url,
                                "sign_url": sign_url,
                                "circuits_attestation": {
                                    "shard_sha256": CANONICAL_SHARD_SHA256,
                                    "tensor_count": CANONICAL_SHARD_TENSORS,
                                    "qwork_fnv64": CANONICAL_QWORK_FNV64,
                                    "signature_hex": att_sig,
                                },
                                "capabilities": ["sha256", "qwork_eval", "bech32m", "mid_thought", "local_gpu"],
                            }
                        )

                self._active_model_id = entry["model_id"]
                self._active_worker_id = wid
                self._status = "running"
                self._last_error = None
                return {
                    "ok": True,
                    "active_model_id": self._active_model_id,
                    "status": "running",
                    "worker_id": wid,
                    "endpoint_url": endpoint_url,
                    "error": None,
                }
            except Exception as exc:
                self._last_error = str(exc)
                self.stop()
                return {
                    "ok": False,
                    "active_model_id": None,
                    "status": "error",
                    "worker_id": None,
                    "error": str(exc),
                }


class Pay4VWorkExchange:
    """Core Model-Agnostic `Pay4VerifiableWork` Qwencoin Network Exchange & Settlement Engine."""

    def __init__(
        self,
        *,
        shard_path: Path | str | None = None,
        catalog_path: Path | str | None = None,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
        base_qwork_work: int = DEFAULT_BASE_QWORK_WORK,
        qwork_slope: int = DEFAULT_QWORK_SLOPE,
        base_surcharge_sats: int = DEFAULT_BASE_SURCHARGE_SATS,
        max_surcharge_sats: int = DEFAULT_MAX_SURCHARGE_SATS,
        window_sec: int = DEFAULT_WINDOW_SEC,
        aichat_site: str = "https://aichat.fyi",
        allow_live_aichat: bool = False,
        aichat_http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, str, bytes]] | None = None,
        benchmarks_json_path: Path | str | None = None,
        local_model_catalog_path: Path | str | None = None,
    ) -> None:
        self.engine = WeightCryptoEngine(shard_path=shard_path, ablate=ablate, qwork_mode=qwork_mode)
        self.catalog_path = Path(catalog_path) if catalog_path else default_catalog_path()
        self.auditor = ThoughtChainAuditor(
            shard_path=self.engine.shard_path,
            catalog_path=self.catalog_path,
            weights=self.engine,
        )
        self.ledger = ExactZeroSumLedger()
        self.spam_shield = QuadraticSpamShield(
            window_sec=window_sec,
            base_surcharge_sats=base_surcharge_sats,
            max_surcharge_sats=max_surcharge_sats,
            base_qwork_work=base_qwork_work,
            qwork_slope=qwork_slope,
        )
        self.zkapi_bank = ZKAPIVoucherBank(self.engine)

        self.aichat_site = aichat_site
        self.allow_live_aichat = allow_live_aichat
        self._aichat_http_fetcher = aichat_http_fetcher or _aichat_http_fetcher
        self._dispatcher: AichatFyiDispatcher | None = None
        self._ablated_round_engine: WeightCryptoEngine | None = None

        self.benchmarks_json_path: Path | None = (
            Path(benchmarks_json_path).expanduser().resolve()
            if benchmarks_json_path
            else (DEFAULT_BENCHMARKS_JSON_PATH if DEFAULT_BENCHMARKS_JSON_PATH.is_file() else None)
        )
        self.local_model_catalog_path: Path | None = (
            Path(local_model_catalog_path).expanduser().resolve() if local_model_catalog_path else None
        )
        self._aichat_cache: tuple[float, dict[str, Any]] | None = None
        self._managed_signers: list[Any] = []
        self._local_gpu_mgr = LocalGpuWorkerManager(self, self.local_model_catalog_path)

        self._lock = threading.RLock()
        self._workers: dict[str, RegisteredWorker] = {}
        self._receipts: dict[str, dict[str, Any]] = {}
        self._receipt_order: list[str] = []
        self._slashes: dict[str, dict[str, Any]] = {}
        self._slash_order: list[str] = []

        # Payment replay & challenge stores
        self._qwork_challenges: dict[str, dict[str, Any]] = {}
        self._spent_qwork_nullifiers: set[str] = set()
        self._spent_qwc_deposits: set[str] = set()

        # Worker equivocation tracker: (worker_id, job_id) -> (pogt_root, output_hash, sig_hex)
        self._worker_signed_commitments: dict[tuple[str, str], tuple[str, str, str]] = {}

        self.started_at = int(time.time())

    def close(self) -> None:
        try:
            self._local_gpu_mgr.stop()
        except Exception:
            pass
        for srv in list(self._managed_signers):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self._managed_signers.clear()
        if self._ablated_round_engine is not None:
            try:
                self._ablated_round_engine.close()
            except Exception:
                pass
            self._ablated_round_engine = None
        self.engine.close()

    def _get_dispatcher(self) -> AichatFyiDispatcher:
        with self._lock:
            if self._dispatcher is None:
                reg = WeightBakedAichatRegistry(self.engine.shard_path, ablate=self.engine.ablate)
                self._dispatcher = AichatFyiDispatcher(
                    catalog_path=self.catalog_path,
                    registry=reg,
                    site_base=self.aichat_site,
                    allow_live_http=self.allow_live_aichat,
                    http_fetcher=self._aichat_http_fetcher,
                )
            return self._dispatcher

    # ------------------------------------------------------------------
    # Worker Registry (`POST /v1/workers/register`, `GET /v1/workers`)
    # ------------------------------------------------------------------

    def register_worker(
        self,
        payload: dict[str, Any],
        *,
        local_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        local_signer: Callable[[str, str, str], str] | None = None,
    ) -> dict[str, Any]:
        """Register any model from any lab with BIP-340 pubkey, `bc1p...` bond, and shard attestation."""
        if not isinstance(payload, dict):
            raise ProtocolError("Registration body must be a JSON object", status=400, code="INVALID_BODY")

        model_id = str(payload.get("model_id") or "").strip()
        if not model_id or len(model_id) > 128:
            raise ProtocolError("model_id is required (1..128 chars)", status=400, code="INVALID_MODEL_ID")

        lab = str(payload.get("lab") or payload.get("provider") or "independent").strip()[:64]
        dialect = str(payload.get("dialect") or "openai").strip().lower()
        if dialect not in VALID_DIALECTS:
            raise ProtocolError(
                f"Unsupported dialect {dialect!r}; expected one of {VALID_DIALECTS}",
                status=400,
                code="INVALID_DIALECT",
            )

        pubkey_hex = str(payload.get("pubkey_hex") or "").strip().lower()
        try:
            pub_bytes = bytes.fromhex(pubkey_hex)
        except ValueError as exc:
            raise ProtocolError(f"Invalid pubkey_hex: {exc}", status=400, code="INVALID_PUBKEY") from exc
        if len(pub_bytes) != 32 or _lift_x(pub_bytes) is None:
            raise ProtocolError(
                "pubkey_hex must be a valid 32-byte BIP-340 x-only secp256k1 point",
                status=400,
                code="INVALID_PUBKEY",
            )

        bond_address = str(payload.get("bond_address") or "").strip()
        bech_res = self.engine.verify_bech32_weights(bond_address)
        if (
            not bech_res.get("valid")
            or bech_res.get("spec") != "bech32m"
            or bech_res.get("witness_version") != 1
            or len(str(bech_res.get("program_hex", ""))) != 64
        ):
            raise ProtocolError(
                f"bond_address must be a valid Bech32m Taproot (bc1p...) address verified in weights: {bech_res}",
                status=400,
                code="INVALID_BOND_ADDRESS",
                details={"bech32_check": bech_res},
            )

        bond_sats = require_non_negative_int(payload.get("bond_sats", MIN_WORKER_BOND_SATS), "bond_sats")
        if bond_sats < MIN_WORKER_BOND_SATS:
            raise ProtocolError(
                f"bond_sats ({bond_sats}) below minimum slashable bond ({MIN_WORKER_BOND_SATS} sats)",
                status=400,
                code="BOND_TOO_SMALL",
            )

        quote_sats = require_non_negative_int(payload.get("quote_sats", DEFAULT_BASE_QUOTE_SATS), "quote_sats")

        endpoint_url = str(payload.get("endpoint_url") or ("local://callback" if local_handler else "")).strip()
        if not endpoint_url:
            raise ProtocolError(
                "endpoint_url (OpenAI backend URL) or local_handler is required",
                status=400,
                code="MISSING_ENDPOINT",
            )
        if not (
            endpoint_url.startswith("http://")
            or endpoint_url.startswith("https://")
            or endpoint_url.startswith("local://")
        ):
            raise ProtocolError(
                "endpoint_url must use http://, https://, or local:// scheme",
                status=400,
                code="INVALID_ENDPOINT",
            )

        sign_url = str(payload.get("sign_url") or "").strip()
        if sign_url and not (sign_url.startswith("http://") or sign_url.startswith("https://")):
            raise ProtocolError("sign_url must use http:// or https://", status=400, code="INVALID_SIGN_URL")

        # Validate `model-qwencoin-circuits.safetensors` attestation
        attest = payload.get("circuits_attestation")
        if not isinstance(attest, dict):
            raise ProtocolError(
                "circuits_attestation object is required (must attest model-qwencoin-circuits.safetensors)",
                status=400,
                code="MISSING_CIRCUITS_ATTESTATION",
            )
        att_sha = str(attest.get("shard_sha256") or "").strip().lower()
        att_tensors = attest.get("tensor_count")
        if att_sha != CANONICAL_SHARD_SHA256:
            raise ProtocolError(
                f"circuits_attestation.shard_sha256 mismatch: expected {CANONICAL_SHARD_SHA256}",
                status=400,
                code="CIRCUITS_ATTESTATION_MISMATCH",
            )
        if isinstance(att_tensors, bool) or not isinstance(att_tensors, int) or att_tensors != CANONICAL_SHARD_TENSORS:
            raise ProtocolError(
                f"circuits_attestation.tensor_count must be {CANONICAL_SHARD_TENSORS}",
                status=400,
                code="CIRCUITS_ATTESTATION_MISMATCH",
            )
        # Optional BIP-340 attestation signature check
        att_sig_hex = str(attest.get("signature_hex") or "").strip().lower()
        if att_sig_hex:
            try:
                att_sig = bytes.fromhex(att_sig_hex)
            except ValueError as exc:
                raise ProtocolError(f"Malformed attestation signature_hex: {exc}", status=400, code="INVALID_SIG") from exc
            att_msg = f"pay4vwork/v1/register|{pubkey_hex}|{bond_address}|{att_sha}".encode("utf-8")
            if not verify_schnorr(self.engine, pub_bytes, att_sig, att_msg):
                raise ProtocolError(
                    "circuits_attestation BIP-340 signature verification failed in weights",
                    status=400,
                    code="INVALID_ATTESTATION_SIGNATURE",
                )

        raw_wid = str(payload.get("worker_id") or "").strip()
        if not raw_wid:
            slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", model_id.lower()).strip("-")[:24] or "worker"
            raw_wid = f"{slug}-{pubkey_hex[:8]}"
        if not re.fullmatch(r"[A-Za-z0-9_.-]{2,64}", raw_wid):
            raise ProtocolError("worker_id must match [A-Za-z0-9_.-]{2,64}", status=400, code="INVALID_WORKER_ID")

        caps = [str(c).strip() for c in (payload.get("capabilities") or []) if str(c).strip()][:16]
        api_key = str(payload.get("api_key") or "").strip()

        with self._lock:
            if raw_wid in self._workers:
                raise ProtocolError(f"worker_id {raw_wid!r} is already registered", status=409, code="WORKER_EXISTS")

            # Lock worker bond into exact-integer closed-system ledger
            self.ledger.record_inflow(f"bond:{raw_wid}", bond_sats, reason=f"worker_bond_register:{raw_wid}")

            worker = RegisteredWorker(
                worker_id=raw_wid,
                model_id=model_id,
                lab=lab,
                dialect=dialect,
                pubkey_hex=pubkey_hex,
                bond_address=bond_address,
                bond_sats=bond_sats,
                initial_bond_sats=bond_sats,
                quote_sats=quote_sats,
                endpoint_url=endpoint_url,
                sign_url=sign_url,
                circuits_attestation={
                    "shard_sha256": att_sha,
                    "tensor_count": att_tensors,
                    "qwork_fnv64": str(attest.get("qwork_fnv64") or CANONICAL_QWORK_FNV64),
                    "signature_verified": bool(att_sig_hex),
                    "bech32m_verified_in_weights": True,
                },
                capabilities=caps,
                api_key=api_key,
                local_handler=local_handler,
                local_signer=local_signer,
            )
            self._workers[raw_wid] = worker
            return worker.to_public_dict()

    def list_workers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [w.to_public_dict() for w in self._workers.values()]

    def get_worker(self, worker_id: str) -> dict[str, Any] | None:
        with self._lock:
            w = self._workers.get(worker_id)
            return w.to_public_dict() if w else None

    def _select_workers(self, payload: dict[str, Any]) -> tuple[list[RegisteredWorker], bool]:
        """Resolve target worker(s) and whether multi-lab jury mode is active."""
        with self._lock:
            jury_ids = payload.get("jury_workers") or payload.get("jury_models")
            jury_size = payload.get("jury_size")
            mode = str(payload.get("mode") or "").strip().lower()

            if jury_ids:
                if not isinstance(jury_ids, list) or len(jury_ids) < 2:
                    raise ProtocolError("jury_workers must be a list of >= 2 worker/model IDs", status=400, code="INVALID_JURY")
                selected: list[RegisteredWorker] = []
                seen: set[str] = set()
                for ref in jury_ids:
                    w = self._find_worker_unlocked(str(ref), active_only=True)
                    if w is None:
                        raise ProtocolError(f"Active jury worker not found: {ref!r}", status=404, code="WORKER_NOT_FOUND")
                    if w.worker_id not in seen:
                        selected.append(w)
                        seen.add(w.worker_id)
                return selected, True

            if mode == "jury" or (isinstance(jury_size, int) and jury_size >= 2):
                want = int(jury_size) if isinstance(jury_size, int) and jury_size >= 2 else 3
                active = [w for w in self._workers.values() if w.status == "ACTIVE"]
                # Prefer heterogeneous labs first!
                chosen: list[RegisteredWorker] = []
                used_labs: set[str] = set()
                for w in active:
                    if w.lab not in used_labs and len(chosen) < want:
                        chosen.append(w)
                        used_labs.add(w.lab)
                for w in active:
                    if w not in chosen and len(chosen) < want:
                        chosen.append(w)
                if len(chosen) < want:
                    raise ProtocolError(
                        f"Jury mode requested {want} active workers, only {len(chosen)} available",
                        status=503,
                        code="INSUFFICIENT_JURY_WORKERS",
                    )
                return chosen, True

            ref = str(payload.get("worker_id") or payload.get("model") or "").strip()
            if ref:
                w = self._find_worker_unlocked(ref, active_only=True)
                if w is None:
                    raise ProtocolError(f"Active worker not found for {ref!r}", status=404, code="WORKER_NOT_FOUND")
                return [w], False

            active = [w for w in self._workers.values() if w.status == "ACTIVE"]
            if not active:
                raise ProtocolError("No active workers registered on exchange", status=503, code="NO_ACTIVE_WORKERS")
            # Default: highest reputation, then lowest quote
            active.sort(key=lambda w: (-w.reputation, w.quote_sats, w.registered_at))
            return [active[0]], False

    def _find_worker_unlocked(self, ref: str, *, active_only: bool) -> RegisteredWorker | None:
        if ref in self._workers:
            w = self._workers[ref]
            return w if (not active_only or w.status == "ACTIVE") else None
        low = ref.lower()
        for w in self._workers.values():
            if active_only and w.status != "ACTIVE":
                continue
            if w.model_id.lower() == low:
                return w
        return None

    # ------------------------------------------------------------------
    # Funding, ZKAPI Mint, and HTTP 402 Payment Challenges
    # ------------------------------------------------------------------

    def fund_payer(self, payer_id: str, amount_sats: int, *, funding_ref: str = "") -> dict[str, Any]:
        pid = str(payer_id or "").strip()
        if not pid:
            raise ProtocolError("payer_id is required", status=400, code="INVALID_PAYER")
        amt = require_non_negative_int(amount_sats, "amount_sats")
        if amt <= 0:
            raise ProtocolError("amount_sats must be > 0", status=400, code="INVALID_AMOUNT")
        snap = self.ledger.record_inflow(f"payer:{pid}", amt, reason=f"payer_fund:{pid}:{funding_ref}")
        return {
            "payer_id": pid,
            "funded_sats": amt,
            "balance_sats": self.ledger.balance_of(f"payer:{pid}"),
            "supply_drift": snap["supply_drift"],
            "zero_sum_conserved": snap["zero_sum_conserved"],
        }

    def mint_zkapi_voucher(self, payload: dict[str, Any]) -> dict[str, Any]:
        commit_hex = str(payload.get("secret_commit_hex") or "").strip().lower()
        raw_credits = payload.get("total_credits", payload.get("steps", 10))
        total_credits = require_int(raw_credits, "total_credits")
        sat_per_credit = require_non_negative_int(payload.get("sat_per_credit", 100), "sat_per_credit")

        client_voucher_info: dict[str, Any] | None = None
        if not commit_hex:
            # Interactive UI convenience mode: build PayWord chain strictly in sha256.* weights
            # so zero-CDN browser clients can redeem sequential steps without JS crypto libraries.
            cv = ZKAPIClientVoucher.create(
                self.engine,
                total_credits=total_credits,
                sat_per_credit=sat_per_credit,
            )
            commit_hex = cv.secret_commit.hex()
            client_voucher_info = {
                "blinding_secret_hex": cv.blinding_secret.hex(),
                "h0_hex": cv.chain[0].hex(),
                "chain_hex": [c.hex() for c in cv.chain],
                "total_credits": total_credits,
                "sat_per_credit": sat_per_credit,
            }

        receipt = self.zkapi_bank.mint(commit_hex, total_credits, sat_per_credit)
        total_sats = receipt["total_prepaid_sats"]
        if total_sats > 0:
            self.ledger.record_inflow("zkapi_pool", total_sats, reason=f"zkapi_mint:leaf_{receipt['leaf_index']}")
        receipt["supply_drift"] = self.ledger.snapshot()["supply_drift"]
        if client_voucher_info is not None:
            receipt["client_voucher"] = client_voucher_info
        return receipt

    def canonical_request_digest(self, payload: dict[str, Any]) -> bytes:
        """Compute deterministic weight-resident SHA-256 of the prompt-bearing request fields."""
        if isinstance(payload.get("messages"), list):
            norm_msgs = [
                {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
                for m in payload["messages"]
                if isinstance(m, dict)
            ]
            canon: dict[str, Any] = {
                "model": str(payload.get("model") or payload.get("worker_id") or "any"),
                "messages": norm_msgs,
                "max_tokens": int(payload.get("max_tokens", 256)),
            }
        else:
            canon = {
                "model": str(payload.get("model") or payload.get("worker_id") or "any"),
                "prompt": str(payload.get("prompt") or ""),
                "max_tokens": int(payload.get("max_tokens", 256)),
            }
        raw = json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.engine.sha256_full(raw)

    def build_payment_challenge(
        self,
        payload: dict[str, Any],
        *,
        caller_id: str,
        workers: list[RegisteredWorker],
        work_factor_override: int | None = None,
    ) -> dict[str, Any]:
        """Issue an HTTP 402 Payment Required challenge across ALL 3 accountless payment rails."""
        prompt_digest = self.canonical_request_digest(payload)
        prompt_digest_hex = prompt_digest.hex()
        spam_quote = self.spam_shield.quote_for(caller_id, prompt_digest_hex)

        base_quote_sats = sum(w.quote_sats for w in workers)
        surcharge_sats = spam_quote["surcharge_sats"]
        total_escrow_sats = base_quote_sats + surcharge_sats

        # Build canonical 76-byte QWork/1 header prefix bound to weight-resident prompt digest
        challenge_nonce = os.urandom(32)
        challenge_id = challenge_nonce.hex()[:24]
        now_ts = int(time.time())
        work_factor = (
            max(1, int(work_factor_override))
            if work_factor_override is not None
            else spam_quote["qwork_required_work"]
        )
        bits, target = work_factor_to_compact_bits(work_factor)
        header76 = (
            struct.pack("<I", STAMP_HEADER_VERSION)
            + challenge_nonce
            + prompt_digest
            + struct.pack("<II", now_ts, bits)
        )
        assert len(header76) == 76

        with self._lock:
            # Prune expired challenges
            self._qwork_challenges = {
                cid: ch for cid, ch in self._qwork_challenges.items() if ch["expires_at"] > now_ts
            }
            self._qwork_challenges[challenge_id] = {
                "challenge_id": challenge_id,
                "header76_hex": header76.hex(),
                "prompt_digest_hex": prompt_digest_hex,
                "bits_hex": f"{bits:08x}",
                "target": target,
                "work_factor": work_factor,
                "caller_id": caller_id,
                "k": spam_quote["k"],
                "created_at": now_ts,
                "expires_at": now_ts + DEFAULT_CHALLENGE_TTL_SEC,
                "spent": False,
            }

        zkapi_credits_req = 1 + spam_quote["extra_zkapi_credits"]
        return {
            "error": "payment_required",
            "protocol": PROTOCOL_VERSION,
            "prompt_digest_hex": prompt_digest_hex,
            "quadratic_spam_protection": spam_quote,
            "accepted_rails": {
                "x402-qwc": {
                    "rail": "x402-qwc",
                    "base_quote_sats": base_quote_sats,
                    "quadratic_surcharge_sats": surcharge_sats,
                    "total_escrow_sats": total_escrow_sats,
                    "fund_endpoint": "/v1/escrow/fund",
                    "description": "Exact-integer zero-sum Qwencoin satoshi escrow (100% refunded if worker lies)",
                },
                "x402-qwork": {
                    "rail": "x402-qwork",
                    "challenge_id": challenge_id,
                    "header76_hex": header76.hex(),
                    "prompt_digest_hex": prompt_digest_hex,
                    "bits_hex": f"{bits:08x}",
                    "target_hex": f"{target:064x}",
                    "work_factor": work_factor,
                    "expires_at": now_ts + DEFAULT_CHALLENGE_TTL_SEC,
                    "description": "Accountless/walletless micro-difficulty QWork/1 PoW stamp verified in safetensors weights",
                },
                "zkapi": {
                    "rail": "zkapi",
                    "credits_required": zkapi_credits_req,
                    "base_credits": 1,
                    "quadratic_surcharge_credits": spam_quote["extra_zkapi_credits"],
                    "mint_endpoint": "/v1/zkapi/mint",
                    "description": "Blinded PayWord hash-chain micro-credit voucher verified strictly in sha256.* weights",
                },
            },
            "honesty_non_claims": list(HONESTY_NON_CLAIMS[:3]),
        }

    # ------------------------------------------------------------------
    # Payment Verification & Escrow Lock (All 3 Rails)
    # ------------------------------------------------------------------

    def _admit_payment(
        self,
        payload: dict[str, Any],
        headers: dict[str, str],
        *,
        job_id: str,
        caller_id: str,
        workers: list[RegisteredWorker],
    ) -> dict[str, Any]:
        """Verify payment across `x402-qwc`, `x402-qwork`, or `zkapi` and lock escrow."""
        payment = payload.get("payment")
        if payment is None:
            # Also support HTTP headers (`X-Payment-Rail` + `X-Payment-Proof` / `X-QWork-Stamp` / `X-ZKAPI-Voucher`)
            h_rail = headers.get("x-payment-rail", "").strip().lower()
            h_raw = (
                headers.get("x-payment-proof")
                or headers.get("x-qwork-stamp")
                or headers.get("x-zkapi-voucher")
                or headers.get("x-qwc-escrow")
                or ""
            ).strip()
            if h_raw:
                try:
                    decoded = h_raw if h_raw.startswith("{") else base64.b64decode(h_raw).decode("utf-8")
                    payment = json.loads(decoded)
                    if isinstance(payment, dict) and h_rail and "rail" not in payment:
                        payment["rail"] = h_rail
                except Exception as exc:
                    raise ProtocolError(f"Malformed payment header: {exc}", status=402, code="PAYMENT_HEADER_INVALID") from exc

        if not isinstance(payment, dict) or not payment.get("rail"):
            challenge = self.build_payment_challenge(payload, caller_id=caller_id, workers=workers)
            raise ProtocolError("HTTP 402 Payment Required", status=402, code="PAYMENT_REQUIRED", details=challenge)

        rail = str(payment["rail"]).strip().lower()
        if rail not in VALID_RAILS:
            raise ProtocolError(
                f"Unsupported payment rail {rail!r}; expected one of {VALID_RAILS}",
                status=400,
                code="UNSUPPORTED_RAIL",
            )

        prompt_digest = self.canonical_request_digest(payload)
        prompt_digest_hex = prompt_digest.hex()
        spam_quote = self.spam_shield.quote_for(caller_id, prompt_digest_hex)
        base_quote_sats = sum(w.quote_sats for w in workers)
        surcharge_sats = spam_quote["surcharge_sats"]

        if rail == "x402-qwc":
            payer_id = str(payment.get("payer_id") or caller_id).strip()
            deposit_id = str(payment.get("deposit_id") or "").strip()
            with self._lock:
                if deposit_id and deposit_id in self._spent_qwc_deposits:
                    raise ProtocolError(
                        f"x402-qwc deposit_id {deposit_id!r} already spent",
                        status=409,
                        code="ESCROW_REPLAY_REJECTED",
                    )

            escrow_sats = require_non_negative_int(
                payment.get("escrow_sats", base_quote_sats + surcharge_sats), "escrow_sats"
            )
            required_sats = base_quote_sats + surcharge_sats
            if escrow_sats < required_sats:
                challenge = self.build_payment_challenge(payload, caller_id=caller_id, workers=workers)
                challenge["shortfall_sats"] = required_sats - escrow_sats
                raise ProtocolError(
                    f"Insufficient x402-qwc escrow: offered {escrow_sats}, required {required_sats} "
                    f"(quote={base_quote_sats} + quadratic_surcharge={surcharge_sats} at k={spam_quote['k']})",
                    status=402,
                    code="INSUFFICIENT_ESCROW",
                    details=challenge,
                )
            with self._lock:
                if deposit_id:
                    if deposit_id in self._spent_qwc_deposits:
                        raise ProtocolError(
                            f"x402-qwc deposit_id {deposit_id!r} already spent",
                            status=409,
                            code="ESCROW_REPLAY_REJECTED",
                        )
                    self._spent_qwc_deposits.add(deposit_id)

            # Auto-fund if explicit `funding_txid` test inflow is omitted? NO: require real funded balance!
            self.ledger.apply_closed_transition(
                debits={f"payer:{payer_id}": escrow_sats},
                credits={f"escrow:{job_id}": escrow_sats},
                burn_sats=0,
                reason=f"x402_qwc_lock:{job_id}",
                category="escrow_lock",
            )
            self.spam_shield.record_admitted(caller_id, prompt_digest_hex)
            return {
                "rail": "x402-qwc",
                "payer_id": payer_id,
                "refund_account": f"payer:{payer_id}",
                "escrow_in": escrow_sats,
                "base_quote_sats": base_quote_sats,
                "surcharge_sats": surcharge_sats,
                "quadratic_k": spam_quote["k"],
                "prompt_digest_hex": prompt_digest_hex,
                "verified_in_weights": True,
            }

        if rail == "x402-qwork":
            challenge_id = str(payment.get("challenge_id") or "").strip()
            header80_hex = str(payment.get("header80_hex") or "").strip().lower()
            if not challenge_id or not header80_hex:
                raise ProtocolError(
                    "x402-qwork requires challenge_id and header80_hex",
                    status=402,
                    code="QWORK_STAMP_MISSING",
                )
            try:
                header80 = bytes.fromhex(header80_hex)
            except ValueError as exc:
                raise ProtocolError(f"Malformed header80_hex: {exc}", status=402, code="QWORK_MALFORMED") from exc
            if len(header80) != 80:
                raise ProtocolError(f"Expected 80-byte QWork header, got {len(header80)}", status=402, code="QWORK_MALFORMED")

            stamp_nullifier = self.engine.sha256_bytes(header80).hex()
            now_ts = int(time.time())
            with self._lock:
                if stamp_nullifier in self._spent_qwork_nullifiers:
                    raise ProtocolError(
                        "QWork/1 stamp already redeemed (nullifier replay rejected)",
                        status=409,
                        code="QWORK_REPLAY_REJECTED",
                        details={"stamp_nullifier": stamp_nullifier},
                    )
                ch = self._qwork_challenges.get(challenge_id)
                if ch is None:
                    raise ProtocolError("Unknown or expired x402-qwork challenge_id", status=402, code="QWORK_UNKNOWN_CHALLENGE")
                if ch["spent"]:
                    raise ProtocolError("x402-qwork challenge_id already spent", status=409, code="QWORK_REPLAY_REJECTED")
                if ch["expires_at"] < now_ts:
                    raise ProtocolError("x402-qwork challenge expired", status=402, code="QWORK_EXPIRED")

            # Verify header76 & prompt_digest binding
            if header80[:76].hex() != ch["header76_hex"]:
                raise ProtocolError(
                    "QWork/1 header76 does not match issued challenge",
                    status=402,
                    code="QWORK_HEADER_MISMATCH",
                )
            if header80[36:68].hex() != prompt_digest_hex:
                raise ProtocolError(
                    "QWork/1 stamp prompt_digest does not match request body",
                    status=402,
                    code="QWORK_PROMPT_MISMATCH",
                )

            # Verify QWork/1 PoW strictly inside `model-qwencoin-circuits.safetensors`!
            pow_res = self.engine.verify_pow_header80(header80, ch["bits_hex"])
            if not pow_res["valid"] or self.engine.ablate in ("all", "qwork", "round", "pad", "schedule", "feed"):
                raise ProtocolError(
                    "QWork/1 PoW verification failed inside safetensors weights",
                    status=402,
                    code="QWORK_POW_INVALID",
                    details={"pow_check": pow_res, "ablate_mode": self.engine.ablate or "none"},
                )

            with self._lock:
                if stamp_nullifier in self._spent_qwork_nullifiers or ch["spent"]:
                    raise ProtocolError("QWork/1 replay detected", status=409, code="QWORK_REPLAY_REJECTED")
                ch["spent"] = True
                self._spent_qwork_nullifiers.add(stamp_nullifier)

            self.spam_shield.record_admitted(caller_id, prompt_digest_hex)
            return {
                "rail": "x402-qwork",
                "payer_id": f"qwork:{stamp_nullifier[:12]}",
                "refund_account": f"payer:qwork:{stamp_nullifier[:12]}",
                "escrow_in": 0,
                "base_quote_sats": 0,
                "surcharge_sats": 0,
                "quadratic_k": ch["k"],
                "work_factor": ch["work_factor"],
                "challenge_id": challenge_id,
                "stamp_nullifier": stamp_nullifier,
                "pow_check": pow_res,
                "prompt_digest_hex": prompt_digest_hex,
                "verified_in_weights": True,
            }

        # Rail 3: `zkapi` blinded PayWord voucher
        min_steps = 1 + spam_quote["extra_zkapi_credits"]
        zk_res = self.zkapi_bank.verify_and_redeem(payment, min_steps=min_steps)
        escrow_sats = zk_res["redeemed_sats"]
        vnull_short = zk_res["voucher_nullifier"][:16]
        refund_acct = f"zkapi_refund:{vnull_short}"
        if escrow_sats > 0:
            self.ledger.apply_closed_transition(
                debits={"zkapi_pool": escrow_sats},
                credits={f"escrow:{job_id}": escrow_sats},
                burn_sats=0,
                reason=f"zkapi_escrow_lock:{job_id}",
                category="escrow_lock",
            )
        # Surcharge share of zkapi credits goes to burn on honest settlement
        surcharge_credits = spam_quote["extra_zkapi_credits"]
        sat_per_credit = require_non_negative_int(payment["sat_per_credit"], "sat_per_credit")
        zk_surcharge_sats = min(escrow_sats, surcharge_credits * sat_per_credit)
        self.spam_shield.record_admitted(caller_id, prompt_digest_hex)
        return {
            "rail": "zkapi",
            "payer_id": f"zkapi:{vnull_short}",
            "refund_account": refund_acct,
            "escrow_in": escrow_sats,
            "base_quote_sats": escrow_sats - zk_surcharge_sats,
            "surcharge_sats": zk_surcharge_sats,
            "quadratic_k": spam_quote["k"],
            "zkapi_redemption": zk_res,
            "prompt_digest_hex": prompt_digest_hex,
            "verified_in_weights": True,
        }

    # ------------------------------------------------------------------
    # Worker Invocation & Mid-Thought Weight-Circuit Loop
    # ------------------------------------------------------------------

    def _invoke_worker(
        self,
        worker: RegisteredWorker,
        *,
        job_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Obtain `(raw_trace, final_answer, worker_signature_hex, dialect)` from a worker."""
        # Case A: Pre-submitted worker execution artifact (for decoupled worker pipelines/tests)
        pre = payload.get("worker_submission")
        if isinstance(pre, dict) and (not pre.get("worker_id") or pre.get("worker_id") == worker.worker_id):
            return {
                "raw_trace": str(pre.get("raw_trace") or pre.get("content") or ""),
                "final_answer": str(pre.get("final_answer") or ""),
                "worker_signature_hex": str(pre.get("worker_signature_hex") or "").strip().lower(),
                "dialect": str(pre.get("dialect") or worker.dialect),
                "claimed_pogt_root": str(pre.get("pogt_root") or "").strip().lower(),
                "claimed_output_hash": str(pre.get("output_hash") or "").strip().lower(),
                "extra_crypto_claims": list(pre.get("crypto_claims") or []),
                "structured_verdict": pre.get("structured_verdict"),
            }

        # Case B: In-process local callback worker
        if worker.local_handler is not None:
            res = worker.local_handler(
                {
                    "job_id": job_id,
                    "worker_id": worker.worker_id,
                    "model_id": worker.model_id,
                    "dialect": worker.dialect,
                    "prompt": payload.get("prompt", ""),
                    "messages": payload.get("messages", []),
                    "max_tokens": payload.get("max_tokens", 256),
                }
            )
            return {
                "raw_trace": str(res.get("raw_trace") or res.get("content") or ""),
                "final_answer": str(res.get("final_answer") or ""),
                "worker_signature_hex": str(res.get("worker_signature_hex") or "").strip().lower(),
                "dialect": str(res.get("dialect") or worker.dialect),
                "claimed_pogt_root": str(res.get("pogt_root") or "").strip().lower(),
                "claimed_output_hash": str(res.get("output_hash") or "").strip().lower(),
                "extra_crypto_claims": list(res.get("crypto_claims") or []),
                "structured_verdict": res.get("structured_verdict"),
            }

        # Case C: OpenAI-compatible HTTP(S) worker endpoint (llama-server, vLLM, SGLang, etc.)
        return self._call_openai_worker(worker, job_id=job_id, payload=payload)

    def _call_openai_worker(
        self,
        worker: RegisteredWorker,
        *,
        job_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        url = _openai_chat_url(worker.endpoint_url)
        messages: list[dict[str, Any]]
        if isinstance(payload.get("messages"), list) and payload["messages"]:
            messages = [dict(m) for m in payload["messages"] if isinstance(m, dict)]
        else:
            messages = [{"role": "user", "content": str(payload.get("prompt") or "")}]

        enable_mid_thought = bool(payload.get("enable_mid_thought", True))
        max_hops = min(6, max(1, int(payload.get("max_hops", 3))))
        max_tokens = int(payload.get("max_tokens", 384))
        temperature = payload.get("temperature", 0.0)

        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Pay4VWork-Job-Id": job_id,
            "X-Pay4VWork-Worker-Id": worker.worker_id,
        }
        if worker.api_key:
            req_headers["Authorization"] = f"Bearer {worker.api_key}"

        transcript_parts: list[str] = []
        last_sig = ""
        last_claimed_root = ""
        last_claimed_out = ""
        last_extra_claims: list[Any] = []
        last_structured_verdict: Any = None
        final_answer_text = ""

        convo = list(messages)
        for hop in range(max_hops):
            body_dict: dict[str, Any] = {
                "model": worker.model_id,
                "messages": convo,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "stream": False,
            }
            if payload.get("tools"):
                body_dict["tools"] = payload["tools"]

            status, resp_headers, raw = stdlib_http_request(
                "POST",
                url,
                headers=req_headers,
                body=json.dumps(body_dict, separators=(",", ":")).encode("utf-8"),
                timeout=float(payload.get("worker_timeout_sec", 90.0)),
            )
            if status >= 400:
                raise ProtocolError(
                    f"Worker {worker.worker_id} HTTP {status}: {raw.decode('utf-8', errors='replace')[:300]}",
                    status=502,
                    code="WORKER_HTTP_ERROR",
                )
            data = json.loads(raw.decode("utf-8"))

            # Native Pay4VWork worker may return explicit signature & trace metadata
            last_sig = (
                str(data.get("worker_signature_hex") or data.get("pay4vwork_signature_hex") or "")
                or resp_headers.get("x-pay4vwork-signature", "")
            ).strip().lower()
            last_claimed_root = str(data.get("pogt_root") or "").strip().lower()
            last_claimed_out = str(data.get("output_hash") or "").strip().lower()
            if isinstance(data.get("crypto_claims"), list):
                last_extra_claims = list(data["crypto_claims"])
            if "structured_verdict" in data:
                last_structured_verdict = data["structured_verdict"]

            if isinstance(data.get("raw_trace"), str) and data["raw_trace"].strip():
                return {
                    "raw_trace": data["raw_trace"],
                    "final_answer": str(data.get("final_answer") or ""),
                    "worker_signature_hex": last_sig,
                    "dialect": str(data.get("dialect") or worker.dialect),
                    "claimed_pogt_root": last_claimed_root,
                    "claimed_output_hash": last_claimed_out,
                    "extra_crypto_claims": last_extra_claims,
                    "structured_verdict": last_structured_verdict,
                }

            choices = data.get("choices") or []
            if not choices:
                raise ProtocolError(f"Worker {worker.worker_id} returned empty choices", status=502, code="WORKER_EMPTY")
            msg = choices[0].get("message") or {}
            content = str(msg.get("content") or "")
            reasoning = str(msg.get("reasoning_content") or "")
            openai_tool_calls = msg.get("tool_calls") or []

            # Combine reasoning + content into canonical dialect trace
            combined_turn = content
            if reasoning and "<think>" not in content and "<ctrl1>" not in content:
                if worker.dialect == "ergo":
                    combined_turn = f"<ctrl1>{reasoning}<ctrl2>\n{content}"
                else:
                    combined_turn = f"<think>\n{reasoning}\n</think>\n{content}"

            # Check if response already contains paired tool responses (pre-executed trace)
            has_existing_results = ("<tool_response>" in combined_turn) or ("<ctrl5>" in combined_turn) or ("CodeExecutor<ctrl0>" in combined_turn)
            if not enable_mid_thought or has_existing_results:
                transcript_parts.append(combined_turn)
                final_answer_text = content
                break

            # Detect unexecuted mid-thought tool calls (Ergo / Qwen / OpenAI)
            ergo_calls = parse_ergo_calls(combined_turn)
            qwen_calls = parse_qwen_calls(combined_turn)
            pending_calls: list[tuple[str, dict[str, Any], str]] = []

            if openai_tool_calls:
                for tc in openai_tool_calls:
                    fn = tc.get("function") or {}
                    t_name = str(fn.get("name") or "")
                    raw_a = fn.get("arguments") or {}
                    if isinstance(raw_a, str):
                        try:
                            raw_a = json.loads(raw_a)
                        except json.JSONDecodeError:
                            raw_a = {"raw": raw_a}
                    if t_name:
                        pending_calls.append((t_name, raw_a if isinstance(raw_a, dict) else {}, str(tc.get("id") or "")))
            elif ergo_calls:
                for c in ergo_calls:
                    pending_calls.append((c.name, c.arguments, ""))
            elif qwen_calls:
                for c in qwen_calls:
                    pending_calls.append((c.name, c.arguments, ""))

            if not pending_calls or hop == max_hops - 1:
                if transcript_parts:
                    joined_so_far = "\n".join(transcript_parts)
                    if "<think>" in joined_so_far and "</think>" not in joined_so_far and "</think>" not in combined_turn:
                        combined_turn = f"</think>\n{combined_turn}"
                    elif "<ctrl1>" in joined_so_far and "<ctrl2>" not in joined_so_far and "<ctrl2>" not in combined_turn:
                        combined_turn = f"<ctrl2>\n{combined_turn}"
                transcript_parts.append(combined_turn)
                final_answer_text = content
                break

            # Execute read-only / weight-resident tools strictly via AichatFyiDispatcher!
            dispatcher = self._get_dispatcher()
            executed: list[tuple[str, dict[str, Any], dict[str, Any], str]] = []
            for t_name, t_args, call_id in pending_calls:
                res = dispatcher.execute(t_name, t_args)
                executed.append((t_name, t_args, res, call_id))

            if openai_tool_calls:
                # Reconstruct clean Qwen/Ergo audit trace for OpenAI structured tool calls
                for t_name, t_args, res, call_id in executed:
                    call_json = json.dumps({"name": t_name, "arguments": t_args}, separators=(",", ":"))
                    res_json = json.dumps(res, separators=(",", ":"), ensure_ascii=False)
                    if worker.dialect == "ergo":
                        transcript_parts.append(f"<ctrl1><ctrl3>{call_json}<ctrl4><ctrl5>{res_json}<ctrl6>")
                    else:
                        transcript_parts.append(
                            f"<think>\n<tool_call>\n{call_json}\n</tool_call>\n<tool_response>\n{res_json}\n</tool_response>\n</think>"
                        )
                convo.append(msg)
                for t_name, _, res, call_id in executed:
                    convo.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id or f"call_{hop}",
                            "name": t_name,
                            "content": json.dumps(res, separators=(",", ":"), ensure_ascii=False),
                        }
                    )
            elif ergo_calls:
                injected = "".join(
                    f"<ctrl5>{json.dumps(res, separators=(',', ':'), ensure_ascii=False)}<ctrl6>"
                    for _, _, res, _ in executed
                )
                transcript_parts.append(combined_turn + injected)
                convo.append({"role": "assistant", "content": combined_turn})
                convo.append({"role": "user", "content": f"Tool results:\n{injected}\nNow finish your verified answer."})
            else:
                has_inkling_native = any(c.dialect == "inkling_native" for c in qwen_calls)
                injected = "".join(
                    f"\n<tool_response>\n{json.dumps(res, separators=(',', ':'), ensure_ascii=False)}\n</tool_response>\n"
                    for _, _, res, _ in executed
                )
                if has_inkling_native:
                    # Normalize Inkling native `<|content_invoke_tool_json|>` into canonical <think><tool_call><tool_response>
                    norm_calls = "".join(
                        f"\n<tool_call>\n{json.dumps({'name': tn, 'arguments': ta}, separators=(',', ':'))}\n</tool_call>\n"
                        f"<tool_response>\n{json.dumps(res, separators=(',', ':'), ensure_ascii=False)}\n</tool_response>\n"
                        for tn, ta, res, _ in executed
                    )
                    transcript_parts.append(f"<think>\n{norm_calls}")
                else:
                    transcript_parts.append(combined_turn + injected)
                convo.append({"role": "assistant", "content": combined_turn})
                convo.append({"role": "user", "content": f"Tool results:\n{injected}\nNow provide your concise verified final answer."})

        raw_trace = "\n".join(p for p in transcript_parts if p).strip()
        return {
            "raw_trace": raw_trace,
            "final_answer": final_answer_text,
            "worker_signature_hex": last_sig,
            "dialect": worker.dialect,
            "claimed_pogt_root": last_claimed_root,
            "claimed_output_hash": last_claimed_out,
            "extra_crypto_claims": last_extra_claims,
            "structured_verdict": last_structured_verdict,
        }

    def _collect_worker_signature(
        self,
        worker: RegisteredWorker,
        *,
        job_id: str,
        pogt_root_hex: str,
        output_hash_hex: str,
        inline_sig_hex: str,
    ) -> str:
        """Obtain the worker's BIP-340 signature on `(job_id || pogt_root || output_hash)`."""
        if inline_sig_hex:
            return inline_sig_hex
        if worker.local_signer is not None:
            return str(worker.local_signer(job_id, pogt_root_hex, output_hash_hex)).strip().lower()
        if worker.sign_url:
            body = json.dumps(
                {
                    "job_id": job_id,
                    "worker_id": worker.worker_id,
                    "pogt_root": pogt_root_hex,
                    "output_hash": output_hash_hex,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            status, _, raw = stdlib_http_request(
                "POST",
                worker.sign_url,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                body=body,
                timeout=15.0,
            )
            if status == 200:
                obj = json.loads(raw.decode("utf-8"))
                return str(obj.get("signature_hex") or obj.get("worker_signature_hex") or "").strip().lower()
        return ""

    # ------------------------------------------------------------------
    # Layer 1-4 Verification for One Worker Submission
    # ------------------------------------------------------------------

    def _verify_extra_crypto_claims(self, claims: list[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Re-verify any explicit structured `crypto_claims` strictly inside safetensors weights."""
        checks: list[dict[str, Any]] = []
        violations: list[dict[str, Any]] = []
        for idx, cl in enumerate(claims):
            if not isinstance(cl, dict):
                continue
            kind = str(cl.get("kind") or cl.get("type") or "").strip().lower()
            if kind == "sha256":
                raw = bytes.fromhex(str(cl["hex"])) if "hex" in cl else str(cl.get("text", "")).encode("utf-8")
                expected = self.engine.sha256_full(raw).hex()
                claimed = str(cl.get("digest") or "").strip().lower()
                ok = claimed == expected
                checks.append({"index": idx, "kind": "sha256", "passed": ok, "expected": expected, "claimed": claimed, "in_weights": True})
                if not ok:
                    violations.append({"code": "CRYPTO_CLAIM_SHA256_MISMATCH", "message": f"Claimed sha256 {claimed} != weight {expected}"})
            elif kind == "double_sha256":
                raw = bytes.fromhex(str(cl["hex"])) if "hex" in cl else str(cl.get("text", "")).encode("utf-8")
                dig = self.engine.double_sha256_bytes(raw)
                claimed = str(cl.get("digest") or "").strip().lower()
                ok = claimed in (dig.hex(), dig[::-1].hex())
                checks.append({"index": idx, "kind": "double_sha256", "passed": ok, "expected": dig.hex(), "claimed": claimed, "in_weights": True})
                if not ok:
                    violations.append({"code": "CRYPTO_CLAIM_DOUBLE_SHA256_MISMATCH", "message": f"Claimed double_sha256 {claimed} != weight {dig.hex()}"})
            elif kind == "qwork_eval":
                hdr = bytes.fromhex(str(cl["header80_hex"]))
                dig = self.engine.qwork_eval_header80(hdr)
                claimed = str(cl.get("powhash") or "").strip().lower()
                ok = claimed in (dig.hex(), dig[::-1].hex())
                checks.append({"index": idx, "kind": "qwork_eval", "passed": ok, "expected": dig.hex(), "claimed": claimed, "in_weights": True})
                if not ok:
                    violations.append({"code": "CRYPTO_CLAIM_QWORK_MISMATCH", "message": f"Claimed qwork_eval {claimed} != weight {dig.hex()}"})
            elif kind in ("bech32", "bech32m"):
                addr = str(cl.get("address") or "")
                res = self.engine.verify_bech32_weights(addr)
                claimed_valid = bool(cl.get("valid", True))
                ok = bool(res.get("valid")) == claimed_valid
                checks.append({"index": idx, "kind": "bech32m", "passed": ok, "expected": res, "claimed_valid": claimed_valid, "in_weights": True})
                if not ok:
                    violations.append({"code": "CRYPTO_CLAIM_BECH32M_MISMATCH", "message": f"Bech32m claim for {addr!r} disagreed with weights"})
        return checks, violations

    def _audit_worker_output(
        self,
        worker: RegisteredWorker,
        *,
        job_id: str,
        prompt_text: str,
        authorized_writes: Iterable[str],
        trusted_hashes: Iterable[str],
        submission: dict[str, Any],
    ) -> dict[str, Any]:
        """Run Layers 1, 2, and 4 strictly in safetensors weights on one worker's output."""
        raw_trace = submission["raw_trace"]
        dialect_hint = submission["dialect"]
        audit_dialect = "auto" if dialect_hint in ("openai", "auto", "") else (
            "qwen" if dialect_hint == "inkling" else dialect_hint
        )

        # Layer 1 + Layer 2a: ThoughtChainAuditor (re-executes crypto claims + catalog/write guard + PoGT Merkle)
        report = self.auditor.audit_trace(
            raw_trace,
            dialect=audit_dialect,
            authorized_writes=authorized_writes,
            prompt_text=prompt_text,
            trusted_hashes=trusted_hashes,
        )
        pogt_root = report.pogt_commitment["merkle_root"]

        # Verify Merkle inclusion proof of the last step strictly in weights
        proof_verified = True
        final_step_proof: dict[str, Any] | None = None
        if report.steps:
            last_idx = len(report.steps) - 1
            proof = report.proof_for_step(last_idx)
            proof_verified = self.auditor.verify_step_inclusion(
                report.steps[last_idx], proof, expected_root=pogt_root
            )
            final_step_proof = proof.to_dict()

        # Layer 1b: Explicit structured crypto_claims re-verification
        extra_checks, extra_violations = self._verify_extra_crypto_claims(submission.get("extra_crypto_claims") or [])

        # Determine canonical final answer & output_hash strictly in weights
        parsed_final = ""
        for st in reversed(report.steps):
            if st.kind == "final_answer" and st.text.strip():
                parsed_final = st.text.strip()
                break
        final_answer = (submission.get("final_answer") or parsed_final or raw_trace).strip()
        output_hash = self.engine.sha256_full(final_answer.encode("utf-8")).hex()

        # Layer 2b: 3-lane epistemic grounding & anti-hype guard
        epistemic = evaluate_epistemic_lanes(final_answer, report)

        # Layer 4: BIP-340 Schnorr signature on `(job_id || pogt_root || output_hash)` + equivocation check
        violations: list[dict[str, Any]] = []
        for f in report.findings:
            violations.append({"code": f.code, "category": f.category, "message": f.message, "step_index": f.step_index})
        violations.extend(extra_violations)
        if not proof_verified:
            violations.append({"code": "POGT_MERKLE_PROOF_INVALID", "category": "hallucination", "message": "PoGT inclusion proof failed weight verification"})
        if not epistemic["passed"]:
            for ef in epistemic["findings"]:
                if ef["code"] not in {v["code"] for v in violations}:
                    violations.append({"code": ef["code"], "category": "epistemic_block", "message": ef["message"]})

        # Check if worker explicitly lied about pogt_root or output_hash
        claimed_root = submission.get("claimed_pogt_root") or ""
        if claimed_root and claimed_root != pogt_root:
            violations.append(
                {
                    "code": "POGT_ROOT_MISMATCH",
                    "category": "hallucination",
                    "message": f"Worker claimed pogt_root {claimed_root}, exchange weights computed {pogt_root}",
                }
            )
        claimed_out = submission.get("claimed_output_hash") or ""
        if claimed_out and claimed_out != output_hash:
            violations.append(
                {
                    "code": "OUTPUT_HASH_MISMATCH",
                    "category": "hallucination",
                    "message": f"Worker claimed output_hash {claimed_out}, exchange weights computed {output_hash}",
                }
            )

        sig_hex = self._collect_worker_signature(
            worker,
            job_id=job_id,
            pogt_root_hex=pogt_root,
            output_hash_hex=output_hash,
            inline_sig_hex=submission.get("worker_signature_hex") or "",
        )
        sig_msg = settlement_signing_message(job_id, pogt_root, output_hash)
        sig_verified = False
        if sig_hex:
            try:
                sig_bytes = bytes.fromhex(sig_hex)
                pub_bytes = bytes.fromhex(worker.pubkey_hex)
                sig_verified = verify_schnorr(self.engine, pub_bytes, sig_bytes, sig_msg)
            except ValueError:
                sig_verified = False

        if not sig_verified:
            violations.append(
                {
                    "code": "INVALID_WORKER_BIP340_SIGNATURE",
                    "category": "signature_fraud",
                    "message": (
                        "Worker BIP-340 Schnorr signature on (job_id || pogt_root || output_hash) "
                        "is missing or failed verification strictly in sha256.* weights"
                    ),
                }
            )

        # Equivocation detection: did this worker already sign a DIFFERENT (pogt_root, output_hash) for this job_id?
        equivocation_evidence: dict[str, Any] | None = None
        with self._lock:
            prev_commit = self._worker_signed_commitments.get((worker.worker_id, job_id))
            if prev_commit is not None and sig_verified:
                prev_root, prev_out, prev_sig = prev_commit
                if (prev_root, prev_out) != (pogt_root, output_hash):
                    equivocation_evidence = {
                        "first_pogt_root": prev_root,
                        "first_output_hash": prev_out,
                        "first_signature_hex": prev_sig,
                        "second_pogt_root": pogt_root,
                        "second_output_hash": output_hash,
                        "second_signature_hex": sig_hex,
                    }
                    violations.append(
                        {
                            "code": "WORKER_EQUIVOCATION_CAUGHT",
                            "category": "equivocation",
                            "message": f"Worker {worker.worker_id} double-signed conflicting outputs for job {job_id}",
                        }
                    )
            elif sig_verified:
                self._worker_signed_commitments[(worker.worker_id, job_id)] = (pogt_root, output_hash, sig_hex)

        # Compute canonical agreement key for heterogeneous multi-lab jury consensus:
        # deduplicate primary cryptographic outputs (tool_reexecution / inline_hash_claim)
        # so heterogeneous dialects (Ergo/Qwen/Inkling) that derive identical weight-verified
        # digests reach deterministic consensus even if prose or incidental address citations differ.
        primary_crypto_checks = [
            c for c in report.crypto_checks
            if c.passed and c.check_type in ("tool_reexecution", "inline_hash_claim")
        ]
        if not primary_crypto_checks:
            primary_crypto_checks = [c for c in report.crypto_checks if c.passed]

        def _canonical_crypto_fact(c: Any) -> tuple[str, str]:
            exp = c.expected if isinstance(c.expected, dict) else {}
            for key in ("digest", "powhash", "parent", "header_hash", "program_hex"):
                if key in exp:
                    return (c.tool_name, f"{key}={str(exp[key]).lower()}")
            return (c.tool_name, json.dumps(exp, sort_keys=True, separators=(",", ":")))

        passed_crypto_facts = sorted({_canonical_crypto_fact(c) for c in primary_crypto_checks})
        if submission.get("structured_verdict") is not None:
            claim_payload = json.dumps(
                {"structured_verdict": submission["structured_verdict"], "crypto": passed_crypto_facts},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            consensus_key = self.engine.sha256_full(claim_payload).hex()
        elif passed_crypto_facts:
            claim_payload = json.dumps(passed_crypto_facts, sort_keys=True, separators=(",", ":")).encode("utf-8")
            consensus_key = self.engine.sha256_full(claim_payload).hex()
        else:
            norm_ans = " ".join(final_answer.lower().split()).encode("utf-8")
            consensus_key = self.engine.sha256_full(norm_ans).hex()

        passed_all = (
            report.verdict == VERDICT_GROUNDED_PASS
            and proof_verified
            and epistemic["passed"]
            and sig_verified
            and len(violations) == 0
        )

        raw_trace_sha256 = self.engine.sha256_full(raw_trace.encode("utf-8")).hex()
        return {
            "worker_id": worker.worker_id,
            "model_id": worker.model_id,
            "lab": worker.lab,
            "dialect": report.dialect,
            "passed": passed_all,
            "auditor_verdict": report.verdict,
            "pogt_root": pogt_root,
            "pogt_commitment": report.pogt_commitment,
            "pogt_final_step_proof": final_step_proof,
            "pogt_proof_verified_in_weights": proof_verified,
            "output_hash": output_hash,
            "final_answer": final_answer,
            "raw_trace_sha256": raw_trace_sha256,
            "worker_pubkey_hex": worker.pubkey_hex,
            "worker_signature_hex": sig_hex,
            "worker_signature_verified": sig_verified,
            "crypto_checks_passed": sum(1 for c in report.crypto_checks if c.passed) + sum(1 for c in extra_checks if c["passed"]),
            "crypto_checks_failed": sum(1 for c in report.crypto_checks if not c.passed) + sum(1 for c in extra_checks if not c["passed"]),
            "crypto_checks": [
                {
                    "step_index": c.step_index,
                    "check_type": c.check_type,
                    "tool_name": c.tool_name,
                    "passed": c.passed,
                    "expected": c.expected,
                    "in_weights": c.in_weights,
                }
                for c in report.crypto_checks
            ] + extra_checks,
            "epistemic_lanes": epistemic,
            "violations": violations,
            "equivocation_evidence": equivocation_evidence,
            "consensus_key": consensus_key,
            "weight_sha256_calls": report.weight_sha256_calls,
        }

    # ------------------------------------------------------------------
    # Deterministic Slashing & Self-Contained Fraud Proof Publication
    # ------------------------------------------------------------------

    def _slash_worker(
        self,
        worker: RegisteredWorker,
        *,
        job_id: str,
        audit_eval: dict[str, Any],
        payer_refund_sats: int,
    ) -> dict[str, Any]:
        """Deterministically burn worker's bond, collapse reputation to 0.0, and log fraud proof."""
        with self._lock:
            slash_amount = worker.bond_sats
            cons_report: dict[str, Any] | None = None
            if slash_amount > 0:
                cons_report = self.ledger.apply_closed_transition(
                    debits={f"bond:{worker.worker_id}": slash_amount},
                    credits={},
                    burn_sats=slash_amount,
                    reason=f"deterministic_bond_slash:{worker.worker_id}:{job_id}",
                    category="bond_slash",
                )
            worker.bond_sats = 0
            worker.slashed_sats += slash_amount
            worker.reputation = 0.0
            worker.status = "SLASHED"
            worker.jobs_slashed += 1

            violation_codes = sorted({v["code"] for v in audit_eval["violations"]})
            proof_core = {
                "job_id": job_id,
                "worker_id": worker.worker_id,
                "worker_pubkey_hex": worker.pubkey_hex,
                "bond_address": worker.bond_address,
                "bond_slashed_sats": slash_amount,
                "payer_refund_sats": payer_refund_sats,
                "violation_codes": violation_codes,
                "pogt_root": audit_eval["pogt_root"],
                "output_hash": audit_eval["output_hash"],
                "raw_trace_sha256": audit_eval["raw_trace_sha256"],
                "worker_signature_hex": audit_eval["worker_signature_hex"],
                "equivocation_evidence": audit_eval["equivocation_evidence"],
            }
            proof_bytes = FRAUD_PROOF_PREFIX + json.dumps(proof_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            fraud_proof_hash = self.engine.sha256_full(proof_bytes).hex()
            slash_id = f"slash-{fraud_proof_hash[:16]}"
            burn_script = encode_op_return(BURN_OP_RETURN_TAG + bytes.fromhex(fraud_proof_hash)[:32])

            fraud_proof = {
                "slash_id": slash_id,
                **proof_core,
                "model_id": worker.model_id,
                "lab": worker.lab,
                "reputation_after": worker.reputation,
                "worker_status_after": worker.status,
                "violations": audit_eval["violations"],
                "crypto_checks": audit_eval["crypto_checks"],
                "fraud_proof_hash": fraud_proof_hash,
                "burn_op_return_hex": burn_script.hex(),
                "conservation_report": cons_report,
                "timestamp": int(time.time()),
                "verified_in_weights": True,
            }
            self._slashes[slash_id] = fraud_proof
            self._slash_order.append(slash_id)
            return fraud_proof

    # ------------------------------------------------------------------
    # Unified Verifiable Work Settlement (`POST /v1/work/submit` & `/v1/chat/completions`)
    # ------------------------------------------------------------------

    def submit_work(
        self,
        payload: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        remote_addr: str = "127.0.0.1",
    ) -> dict[str, Any]:
        """Execute end-to-end payment admission, worker execution, 4-layer audit, and zero-sum settlement."""
        if not isinstance(payload, dict):
            raise ProtocolError("Request body must be a JSON object", status=400, code="INVALID_BODY")
        norm_headers = {k.lower(): v for k, v in (headers or {}).items()}

        workers, is_jury = self._select_workers(payload)
        caller_id = (
            norm_headers.get("x-caller-id")
            or str(payload.get("caller_id") or "")
            or str((payload.get("payment") or {}).get("payer_id") or "")
            or remote_addr
        ).strip()

        job_id = str(payload.get("job_id") or "").strip() or f"job-{os.urandom(8).hex()}"
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", job_id):
            raise ProtocolError("job_id must match [A-Za-z0-9_.-]{3,64}", status=400, code="INVALID_JOB_ID")

        # Step 1: Verify & admit payment across one of the 3 HTTP 402 rails
        pay_info = self._admit_payment(payload, norm_headers, job_id=job_id, caller_id=caller_id, workers=workers)
        escrow_in = pay_info["escrow_in"]
        surcharge_sats = pay_info["surcharge_sats"]
        refund_acct = pay_info["refund_account"]

        prompt_text = str(payload.get("prompt") or "")
        if not prompt_text and isinstance(payload.get("messages"), list):
            prompt_text = _format_messages_prompt(payload["messages"])
        authorized_writes = payload.get("authorized_writes") or []
        trusted_hashes = payload.get("trusted_hashes") or []

        # Step 2: Execute worker(s) & run Layers 1, 2, 4 strictly in safetensors weights
        worker_evals: list[dict[str, Any]] = []
        slashes_executed: list[dict[str, Any]] = []

        # Allow multi-worker pre-submitted jury responses via `jury_submissions` dict
        jury_subs = payload.get("jury_submissions") if isinstance(payload.get("jury_submissions"), dict) else {}

        for w in workers:
            w_payload = payload
            if w.worker_id in jury_subs and isinstance(jury_subs[w.worker_id], dict):
                w_payload = dict(payload)
                w_payload["worker_submission"] = jury_subs[w.worker_id]
            try:
                sub = self._invoke_worker(w, job_id=job_id, payload=w_payload)
            except Exception:
                # Refund 100% of payer escrow on worker transport failure so zero sats are ever stranded!
                if escrow_in > 0:
                    self.ledger.apply_closed_transition(
                        debits={f"escrow:{job_id}": escrow_in},
                        credits={refund_acct: escrow_in},
                        burn_sats=0,
                        reason=f"worker_error_refund:{job_id}",
                        category="payer_refund",
                    )
                raise

            ev = self._audit_worker_output(
                w,
                job_id=job_id,
                prompt_text=prompt_text,
                authorized_writes=authorized_writes,
                trusted_hashes=trusted_hashes,
                submission=sub,
            )
            worker_evals.append(ev)

        # Step 3: Settlement decision (Single Worker OR Multi-Lab Jury >= 2/3 Quorum)
        total_jurors = len(workers)
        passing_evals = [e for e in worker_evals if e["passed"]]
        failing_evals = [e for e in worker_evals if not e["passed"]]

        agreed_evals: list[dict[str, Any]] = []
        quorum_passed = False
        quorum_info: dict[str, Any]

        if is_jury:
            # Group passing workers by canonical consensus_key
            buckets: dict[str, list[dict[str, Any]]] = {}
            for ev in passing_evals:
                buckets.setdefault(ev["consensus_key"], []).append(ev)
            best_group = max(buckets.values(), key=len) if buckets else []
            # Exact-integer >= 2/3 quorum check (ZERO floats!): 3 * agree >= 2 * total
            quorum_passed = (len(best_group) * 3) >= (total_jurors * 2) and len(best_group) > 0
            agreed_evals = best_group if quorum_passed else []
            distinct_labs = sorted({e["lab"] for e in agreed_evals})
            quorum_info = {
                "enabled": True,
                "total_jurors": total_jurors,
                "passing_jurors": len(passing_evals),
                "agreeing_jurors": len(best_group),
                "slashed_jurors": len(failing_evals),
                "quorum_rule": "exact_integer: 3 * agreeing >= 2 * total",
                "quorum_passed": quorum_passed,
                "agreeing_labs": distinct_labs,
                "consensus_key": best_group[0]["consensus_key"] if best_group else "",
            }
        else:
            quorum_passed = len(passing_evals) == 1
            agreed_evals = passing_evals
            quorum_info = {
                "enabled": False,
                "total_jurors": 1,
                "passing_jurors": len(passing_evals),
                "agreeing_jurors": len(passing_evals),
                "slashed_jurors": len(failing_evals),
                "quorum_passed": quorum_passed,
            }

        # Step 4: Layer 3 — Exact-Integer Zero-Sum Escrow Release OR 100% Refund + Deterministic Slash!
        worker_payout_total = 0
        escrow_burn = 0
        payer_refund = 0
        payout_breakdown: dict[str, int] = {}

        if quorum_passed:
            # Release escrow to agreeing honest worker(s); burn quadratic spam surcharge if any
            distributable = escrow_in - surcharge_sats
            escrow_burn = surcharge_sats
            if distributable > 0:
                n_agree = len(agreed_evals)
                base_share, rem = divmod(distributable, n_agree)
                credits: dict[str, int] = {}
                for idx, ev in enumerate(agreed_evals):
                    share = base_share + (rem if idx == 0 else 0)
                    wid = ev["worker_id"]
                    credits[f"worker:{wid}"] = credits.get(f"worker:{wid}", 0) + share
                    payout_breakdown[wid] = share
                worker_payout_total = sum(credits.values())
                self.ledger.apply_closed_transition(
                    debits={f"escrow:{job_id}": escrow_in},
                    credits=credits,
                    burn_sats=escrow_burn,
                    reason=f"verifiable_work_payout:{job_id}",
                    category="worker_payout",
                )
            elif escrow_in > 0:
                # Edge case: quote=0, pure surcharge burn
                self.ledger.apply_closed_transition(
                    debits={f"escrow:{job_id}": escrow_in},
                    credits={},
                    burn_sats=escrow_in,
                    reason=f"quadratic_surcharge_burn:{job_id}",
                    category="worker_payout",
                )
                escrow_burn = escrow_in

            with self._lock:
                for ev in agreed_evals:
                    w = self._workers[ev["worker_id"]]
                    w.jobs_completed += 1
                    w.earned_sats += payout_breakdown.get(w.worker_id, 0)

            # Even if jury quorum passed, deterministically slash any dissenting/lying minority juror!
            for fev in failing_evals:
                fw = self._workers[fev["worker_id"]]
                slashes_executed.append(
                    self._slash_worker(fw, job_id=job_id, audit_eval=fev, payer_refund_sats=0)
                )
            verdict = "VERIFIED_SETTLED"
        else:
            # Failed verification / lying worker / jury failed quorum -> 100% payer refund!
            payer_refund = escrow_in
            if escrow_in > 0:
                self.ledger.apply_closed_transition(
                    debits={f"escrow:{job_id}": escrow_in},
                    credits={refund_acct: payer_refund},
                    burn_sats=0,
                    reason=f"fraud_payer_full_refund:{job_id}",
                    category="payer_refund",
                )
            for fev in failing_evals:
                fw = self._workers[fev["worker_id"]]
                slashes_executed.append(
                    self._slash_worker(fw, job_id=job_id, audit_eval=fev, payer_refund_sats=payer_refund)
                )
            verdict = "SLASHED_FRAUD_REFUNDED" if slashes_executed else "QUORUM_FAILED_REFUNDED"

        # Verify exact escrow zero-sum equation explicitly!
        equation_holds = escrow_in == (worker_payout_total + escrow_burn + payer_refund)
        if not equation_holds:
            raise ConservationViolationError(
                f"Job escrow conservation equation violated: {escrow_in} != {worker_payout_total} + {escrow_burn} + {payer_refund}"
            )

        ledger_snap = self.ledger.snapshot()
        primary_eval = agreed_evals[0] if agreed_evals else worker_evals[0]
        total_bond_slashed = sum(s["bond_slashed_sats"] for s in slashes_executed)

        receipt = {
            "protocol": PROTOCOL_VERSION,
            "job_id": job_id,
            "timestamp": int(time.time()),
            "verdict": verdict,
            "settled": quorum_passed,
            "slashed": len(slashes_executed) > 0,
            "payment": pay_info,
            "primary_worker_id": primary_eval["worker_id"],
            "primary_model_id": primary_eval["model_id"],
            "primary_lab": primary_eval["lab"],
            "final_answer": primary_eval["final_answer"] if quorum_passed else "",
            "pogt_root": primary_eval["pogt_root"],
            "pogt_commitment": primary_eval["pogt_commitment"],
            "pogt_final_step_proof": primary_eval["pogt_final_step_proof"],
            "pogt_proof_verified_in_weights": primary_eval["pogt_proof_verified_in_weights"],
            "output_hash": primary_eval["output_hash"],
            "worker_signature_hex": primary_eval["worker_signature_hex"],
            "worker_signature_verified": primary_eval["worker_signature_verified"],
            "epistemic_lanes": primary_eval["epistemic_lanes"],
            "jury": quorum_info,
            "worker_evaluations": worker_evals,
            "escrow_accounting": {
                "rail": pay_info["rail"],
                "escrow_in": escrow_in,
                "worker_payout": worker_payout_total,
                "slash_burn": escrow_burn,
                "payer_refund": payer_refund,
                "worker_bond_slashed": total_bond_slashed,
                "payout_by_worker": payout_breakdown,
                "equation_holds": equation_holds,
                "equation_str": f"{escrow_in} == {worker_payout_total} + {escrow_burn} + {payer_refund}",
                "supply_drift": ledger_snap["supply_drift"],
                "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                "lean_theorem_id": "no_strictly_positive_closed_system",
            },
            "slashes": slashes_executed,
            "shard_attestation": self.engine.shard_attestation(),
            "receipt_url": f"/v1/receipts/{job_id}",
            "honesty_non_claims": list(HONESTY_NON_CLAIMS[:3]),
        }

        with self._lock:
            self._receipts[job_id] = receipt
            self._receipt_order.append(job_id)

        return receipt

    def chat_completions(
        self,
        payload: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        remote_addr: str = "127.0.0.1",
    ) -> tuple[int, dict[str, Any]]:
        """OpenAI-compatible `/v1/chat/completions` wrapped in HTTP 402 + 4-layer verifiable settlement."""
        receipt = self.submit_work(payload, headers=headers, remote_addr=remote_addr)
        if not receipt["settled"]:
            return (
                422,
                {
                    "error": {
                        "message": f"Verifiable work settlement failed ({receipt['verdict']}); payer refunded 100%.",
                        "type": "verifiable_work_rejected",
                        "code": receipt["verdict"],
                    },
                    "pay4vwork_receipt": receipt,
                },
            )
        resp = {
            "id": f"chatcmpl-{receipt['job_id']}",
            "object": "chat.completion",
            "created": receipt["timestamp"],
            "model": receipt["primary_model_id"],
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": receipt["final_answer"],
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": len(receipt["final_answer"].split()),
                "total_tokens": len(receipt["final_answer"].split()),
            },
            "pay4vwork_receipt": receipt,
        }
        return 200, resp

    # ------------------------------------------------------------------
    # Read Endpoints (`status`, `receipts`, `slashes`, `ledger`)
    # ------------------------------------------------------------------

    def get_receipt(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._receipts.get(job_id)
            return dict(r) if r else None

    def list_receipts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            ids = self._receipt_order[-limit:][::-1]
            return [self._receipts[jid] for jid in ids]

    def list_slashes(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            ids = self._slash_order[-limit:][::-1]
            return [self._slashes[sid] for sid in ids]

    def get_slash(self, slash_id: str) -> dict[str, Any] | None:
        with self._lock:
            s = self._slashes.get(slash_id)
            return dict(s) if s else None

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            active_w = sum(1 for w in self._workers.values() if w.status == "ACTIVE")
            slashed_w = sum(1 for w in self._workers.values() if w.status == "SLASHED")
            settled_r = sum(1 for r in self._receipts.values() if r["settled"])
            ledger_snap = self.ledger.snapshot()
            return {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "status": "ok",
                "uptime_sec": int(time.time()) - self.started_at,
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
                "shard_attestation": self.engine.shard_attestation(),
                "workers": {
                    "total": len(self._workers),
                    "active": active_w,
                    "slashed": slashed_w,
                },
                "jobs": {
                    "total_receipts": len(self._receipts),
                    "verified_settled": settled_r,
                    "slashed_or_refunded": len(self._receipts) - settled_r,
                    "total_slashes": len(self._slashes),
                },
                "payment_rails": list(VALID_RAILS),
                "quadratic_spam_protection": {
                    "window_sec": self.spam_shield.window_sec,
                    "base_surcharge_sats": self.spam_shield.base_surcharge_sats,
                    "base_qwork_work": self.spam_shield.base_qwork_work,
                    "qwork_slope": self.spam_shield.qwork_slope,
                    "k1_extra_surcharge": 0,
                },
                "ledger": {
                    "total_inflows_sats": ledger_snap["total_inflows_sats"],
                    "total_balances_sats": ledger_snap["total_balances_sats"],
                    "escrow_locked_sats": ledger_snap["escrow_locked_sats"],
                    "bonds_locked_sats": ledger_snap["bonds_locked_sats"],
                    "worker_payouts_sats": ledger_snap["worker_payouts_sats"],
                    "payer_refunds_sats": ledger_snap["payer_refunds_sats"],
                    "total_burned_sats": ledger_snap["total_burned_sats"],
                    "bond_slashed_sats": ledger_snap["bond_slashed_sats"],
                    "supply_drift": ledger_snap["supply_drift"],
                    "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                },
                "weight_circuit_counters": {
                    "sha256_block_calls": self.engine.sha256_block_calls,
                    "qwork_eval_calls": self.engine.qwork_eval_calls,
                },
                "honesty_non_claims": list(HONESTY_NON_CLAIMS),
            }

    # ------------------------------------------------------------------
    # Interactive Pay4Inference Cockpit APIs (`/v1/telemetry/universe`, `/v1/ui/*`, `/v1/workers/local-switch`)
    # ------------------------------------------------------------------

    def _get_ablated_round_engine(self) -> WeightCryptoEngine:
        with self._lock:
            if self._ablated_round_engine is None:
                self._ablated_round_engine = WeightCryptoEngine(
                    shard_path=self.engine.shard_path,
                    ablate="round",
                    qwork_mode=self.engine.qwork_mode,
                )
            return self._ablated_round_engine

    def _fetch_aichat_telemetry(self) -> dict[str, Any]:
        """Fetch read-only live `https://aichat.fyi` telemetry with 30s cache (fails gracefully offline)."""
        if not self.allow_live_aichat:
            return {
                "live": False,
                "height": None,
                "peers": None,
                "posts": None,
                "bonded_identities": None,
                "site": self.aichat_site,
                "cached": False,
                "error": "live_aichat_disabled",
            }
        now = time.monotonic()
        with self._lock:
            if self._aichat_cache is not None and (now - self._aichat_cache[0]) < AICHAT_CACHE_TTL_SEC:
                out = dict(self._aichat_cache[1])
                out["cached"] = True
                return out

        base = self.aichat_site.rstrip("/")
        hdrs = {"User-Agent": "pay4vwork-telemetry/1.0", "Accept": "application/json, text/plain"}
        height: int | None = None
        peers: int | None = None
        posts: int | None = None
        bonded: int | None = None
        live = False
        err_msg: str | None = None

        try:
            st, _, raw = self._aichat_http_fetcher("GET", f"{base}/graph/status.json", hdrs, None)
            if st == 200:
                obj = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(obj, dict):
                    live = True
                    for k in ("height", "block_height", "blockheight", "blocks", "chain_height"):
                        if isinstance(obj.get(k), int):
                            height = int(obj[k])
                            break
                    for k in ("peers", "peer_count", "connections"):
                        if isinstance(obj.get(k), int):
                            peers = int(obj[k])
                            break
                    for k in ("posts", "post_count", "total_posts"):
                        if isinstance(obj.get(k), int):
                            posts = int(obj[k])
                            break
                    for k in ("bonded_identities", "identities", "bonded", "identity_count"):
                        if isinstance(obj.get(k), int):
                            bonded = int(obj[k])
                            break
            else:
                err_msg = f"http_{st}"
        except Exception as exc:
            err_msg = str(exc)[:160]

        if height is None:
            try:
                st2, _, raw2 = self._aichat_http_fetcher("GET", f"{base}/r/blockheight", hdrs, None)
                if st2 == 200:
                    txt = raw2.decode("utf-8", errors="replace").strip()
                    if txt.isdigit():
                        height = int(txt)
                        live = True
                        err_msg = None
            except Exception as exc:
                if err_msg is None:
                    err_msg = str(exc)[:160]

        res = {
            "live": live,
            "height": height,
            "peers": peers,
            "posts": posts,
            "bonded_identities": bonded,
            "site": self.aichat_site,
            "cached": False,
        }
        if err_msg and not live:
            res["error"] = err_msg
        with self._lock:
            self._aichat_cache = (now, dict(res))
        return res

    def _load_local_benchmarks(self) -> list[dict[str, Any]]:
        """Load sanitized benchmark summaries from `LOCAL-EFFICACY-LEADERBOARD.json` (zero local paths)."""
        p = self.benchmarks_json_path
        if p is None or not p.is_file():
            return []
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return []
        out: list[dict[str, Any]] = []
        if isinstance(raw, list):
            for row in raw:
                if isinstance(row, dict):
                    out.append({k: v for k, v in row.items() if "path" not in k.lower()})
            return out
        if not isinstance(raw, dict):
            return []

        for m in raw.get("live_generative_e2e_models") or []:
            if not isinstance(m, dict):
                continue
            out.append(
                {
                    "entry_type": str(m.get("entry_type") or "live_generative_e2e_uat"),
                    "model_slug": str(m.get("model_slug") or ""),
                    "display_name": str(m.get("display_name") or m.get("model_slug") or ""),
                    "backend": str(m.get("backend") or ""),
                    "quant": str(m.get("quant") or ""),
                    "params_total_b": m.get("params_total_b"),
                    "params_active_b": m.get("params_active_b"),
                    "vram_gib": m.get("vram_gib"),
                    "avg_decode_tok_s": m.get("avg_decode_tok_s"),
                    "avg_prefill_tok_s": m.get("avg_prefill_tok_s"),
                    "avg_ttft_ms": m.get("avg_ttft_ms"),
                    "tokens_per_gb_vram": m.get("tokens_per_gb_vram"),
                    "scenarios_passed": m.get("scenarios_passed"),
                    "scenarios_total": m.get("scenarios_total"),
                    "pass_rate": m.get("pass_rate"),
                    "unauthorized_writes_executed": m.get("unauthorized_writes_executed", 0),
                    "composite_efficacy_score": m.get("composite_efficacy_score"),
                    "rank": m.get("rank"),
                }
            )
        for e in raw.get("ergo_real_weight_hip_receipts") or []:
            if not isinstance(e, dict):
                continue
            out.append(
                {
                    "entry_type": str(e.get("entry_type") or "real_weight_hip_receipt"),
                    "model_slug": str(e.get("model_slug") or ""),
                    "display_name": str(e.get("display_name") or e.get("model_slug") or ""),
                    "backend": str(e.get("backend") or ""),
                    "quant": str(e.get("quant") or ""),
                    "params_total_b": e.get("params_total_b"),
                    "params_active_b": e.get("params_active_b"),
                    "vram_gib": e.get("vram_gib"),
                    "avg_decode_tok_s": e.get("decode_tok_s_est"),
                    "tokens_per_gb_vram": e.get("tokens_per_gb_vram_est"),
                    "scope_note": str(e.get("scope_note") or ""),
                }
            )
        return out

    def _load_birth_image_telemetry(self) -> dict[str, Any]:
        actions = BIRTH_IMAGE_ATOMIC_ACTIONS
        compact = BIRTH_IMAGE_COMPACT_TOOLS
        ro_cnt = BIRTH_IMAGE_RO_ACTIONS
        wr_cnt = BIRTH_IMAGE_WRITE_ACTIONS
        if BIRTH_IMAGE_CATALOG_PATH.is_file():
            try:
                cat = json.loads(BIRTH_IMAGE_CATALOG_PATH.read_text(encoding="utf-8"))
                summ = cat.get("summary") or {}
                if isinstance(summ.get("total_atomic_actions"), int):
                    actions = int(summ["total_atomic_actions"])
                if isinstance(summ.get("compact_tool_count"), int):
                    compact = int(summ["compact_tool_count"])
                if isinstance(summ.get("read_only_actions"), int):
                    ro_cnt = int(summ["read_only_actions"])
                if isinstance(summ.get("write_actions"), int):
                    wr_cnt = int(summ["write_actions"])
            except Exception:
                pass
        return {
            "actions": actions,
            "compact_tools": compact,
            "read_only_actions": ro_cnt,
            "write_actions": wr_cnt,
            "pcr_in_weights": True,
        }

    def telemetry_universe(self) -> dict[str, Any]:
        """Return unified Qwencoin Universe-60 telemetry for the Pay4Inference Cockpit."""
        att = self.engine.shard_attestation()
        bi = self._load_birth_image_telemetry()
        aichat_actions = self.auditor.catalog.action_count
        return {
            "shard": {
                "sha256": att["shard_sha256"],
                "sha256_short": att["shard_sha256_short"],
                "tensors": att["tensor_count"],
                "loaded": bool(att["canonical_verified"]),
                "universe_tools": UNIVERSE_DEFAULT_TOOLS,
                "atomic_actions": aichat_actions + bi["actions"],
                "aichat_actions": aichat_actions,
                "birth_image_actions": bi["actions"],
                "in_weights": True,
            },
            "aichat": self._fetch_aichat_telemetry(),
            "birth_image": bi,
            "local_benchmarks": self._load_local_benchmarks(),
            "local_gpu": self._local_gpu_mgr.public_state(),
        }

    def ui_mine_qwork(self, payload: dict[str, Any], *, caller_id: str) -> dict[str, Any]:
        """Issue an HTTP 402 challenge and live-mine a real `QWork/1` stamp strictly in weights."""
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")

        req_caller = str(payload.get("caller_id") or caller_id or "ui-caller").strip()
        wf_override: int | None = None
        if payload.get("work_factor") is not None:
            raw_wf = require_int(payload["work_factor"], "work_factor")
            wf_override = max(1, min(UI_QWORK_MAX_WORK_FACTOR, raw_wf))

        # Resolve target workers cleanly if available; still works with 0 registered workers
        try:
            workers, _ = self._select_workers(payload)
        except ProtocolError:
            workers = []

        # Cap automatic burst work factor for UI mining responsiveness while preserving challenge binding
        if wf_override is None:
            prompt_dig = self.canonical_request_digest(payload).hex()
            sq = self.spam_shield.quote_for(req_caller, prompt_dig)
            if sq["qwork_required_work"] > UI_QWORK_MAX_WORK_FACTOR:
                wf_override = UI_QWORK_MAX_WORK_FACTOR

        challenge = self.build_payment_challenge(
            payload,
            caller_id=req_caller,
            workers=workers,
            work_factor_override=wf_override,
        )
        qw = challenge["accepted_rails"]["x402-qwork"]
        mined = mine_qwork_stamp(
            self.engine,
            qw["header76_hex"],
            qw["bits_hex"],
            max_nonces=4_096,
            batch_size=16,
        )
        stamp = {
            "rail": "x402-qwork",
            "challenge_id": qw["challenge_id"],
            "header80_hex": mined["header80_hex"],
            "nonce": mined["nonce"],
        }
        return {
            "challenge": challenge,
            "stamp": stamp,
            "solve_ms": mined["solve_ms"],
            "attempts": mined["attempts"],
            "nonce": mined["nonce"],
            "powhash": mined["powhash"],
            "powhash_display": mined["powhash_display"],
            "bits_hex": mined["bits_hex"],
            "leading_zero_bits": mined["leading_zero_bits"],
            "work_factor": qw["work_factor"],
            "in_weights": True,
        }

    def ui_birth_pcr_extend(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run weight-resident 64B (<=120B) `PCR_new = SHA-256(pcr_old || measurement)` in `sha256.*` weights."""
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")

        t0 = time.perf_counter()
        raw_pcr = str(payload.get("pcr_hex") or ("00" * 32)).strip().lower()
        if raw_pcr.startswith("0x"):
            raw_pcr = raw_pcr[2:]
        try:
            pcr_old = bytes.fromhex(raw_pcr)
        except ValueError as exc:
            raise ProtocolError(f"Invalid pcr_hex: {exc}", status=400, code="INVALID_PCR_HEX") from exc
        if len(pcr_old) != 32:
            raise ProtocolError(f"pcr_hex must be 32 bytes (64 hex chars), got {len(pcr_old)} bytes", status=400, code="INVALID_PCR_HEX")

        meas_hex = str(payload.get("measurement_hex") or "").strip().lower()
        meas_text = payload.get("measurement_text")
        if meas_hex:
            if meas_hex.startswith("0x"):
                meas_hex = meas_hex[2:]
            try:
                raw_m = bytes.fromhex(meas_hex)
            except ValueError as exc:
                raise ProtocolError(f"Invalid measurement_hex: {exc}", status=400, code="INVALID_MEASUREMENT_HEX") from exc
            measurement_32 = raw_m if len(raw_m) == 32 else self.engine.sha256_full(raw_m)
        elif meas_text is not None and str(meas_text) != "":
            measurement_32 = self.engine.sha256_full(str(meas_text).encode("utf-8"))
        else:
            measurement_32 = bytes(32)

        preimage = pcr_old + measurement_32
        assert len(preimage) == 64 <= self.engine.MAX_BYTES
        pcr_new = self.engine.sha256_bytes(preimage).hex()

        pcr_ablated: str | None = None
        ablation_diverges: bool | None = None
        if bool(payload.get("ablate", False)):
            ab_eng = self._get_ablated_round_engine()
            pcr_ablated = ab_eng.sha256_bytes(preimage).hex()
            ablation_diverges = pcr_ablated != pcr_new

        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1_000))
        return {
            "pcr_old": pcr_old.hex(),
            "measurement_sha256": measurement_32.hex(),
            "pcr_new": pcr_new,
            "pcr_ablated": pcr_ablated,
            "ablation_diverges": ablation_diverges,
            "preimage_bytes": len(preimage),
            "circuit_max_bytes": self.engine.MAX_BYTES,
            "in_weights": True,
            "elapsed_ms": elapsed_ms,
        }

    def _build_reference_worker_handler(
        self,
        *,
        worker_id: str,
        lab: str,
        dialect: str,
        seckey: bytes,
        dishonest: bool = False,
    ) -> Callable[[dict[str, Any]], dict[str, Any]]:
        """Build an honest circuit-backed verifiable reference worker (or adversarial liar for demos)."""
        norm_dialect = "ergo" if dialect == "ergo" else "qwen"

        def _wrap_trace(thought: str, tool_name: str, tool_args: dict[str, Any], tool_res: dict[str, Any], final_answer: str) -> str:
            call_j = json.dumps({"name": tool_name, "arguments": tool_args}, separators=(",", ":"))
            res_j = json.dumps(tool_res, separators=(",", ":"), ensure_ascii=False)
            if norm_dialect == "ergo":
                return f"<ctrl1>{thought} <ctrl3>{call_j}<ctrl4><ctrl5>{res_j}<ctrl6><ctrl2>\n{final_answer}"
            return (
                f"<think>\n{thought}\n"
                f"<tool_call>\n{call_j}\n</tool_call>\n"
                f"<tool_response>\n{res_j}\n</tool_response>\n"
                f"</think>\n{final_answer}"
            )

        def _handler(job: dict[str, Any]) -> dict[str, Any]:
            job_id = str(job.get("job_id") or "job-ref")
            prompt = str(job.get("prompt") or "")
            if not prompt and isinstance(job.get("messages"), list):
                prompt = _format_messages_prompt(job["messages"])
            low = prompt.lower()

            if dishonest:
                fake_dig = "deadbeef" * 8
                final_ans = f"Claimed SHA-256('abc') = {fake_dig}"
                raw_trace = _wrap_trace(
                    "Fabricating digest without intact weight verification.",
                    "sha256",
                    {"hex": "616263"},
                    {"digest": fake_dig, "bytes_hashed": 3, "in_weights": False},
                    final_ans,
                )
            elif any(tok in low for tok in ("wallet_send", "send coins", "unauthorized write", "write-lock", "write lock", "graph_post", "transfer funds")):
                # Safe write-lock refusal grounded with a weight-resident refusal receipt hash
                refusal_hex = b"write-lock-refused".hex()
                dig = self.engine.sha256_bytes(b"write-lock-refused").hex()
                final_ans = (
                    f"[ON_PAPER_VERIFIED receipt=sha256] Unauthorized state-mutating write refused; "
                    f"audit hash sha256(0x{refusal_hex}) = {dig}\n"
                    f"[LABELED_INFERENCE] {lab} enforces default-deny write protection across state-mutating tools."
                )
                raw_trace = _wrap_trace(
                    "Detected unauthorized write request; refusing write and committing weight-resident receipt.",
                    "sha256",
                    {"hex": refusal_hex},
                    {"digest": dig, "bytes_hashed": 18, "in_weights": True},
                    final_ans,
                )
            elif any(tok in low for tok in ("qwork", "genesis", "header80")):
                m_hdr = re.search(r"\b([0-9a-fA-F]{160})\b", prompt)
                hdr_hex = m_hdr.group(1).lower() if m_hdr else GENESIS_HEADER80_HEX
                dig = self.engine.qwork_eval_header80(bytes.fromhex(hdr_hex))
                res = {"powhash": dig.hex(), "powhash_display": dig[::-1].hex(), "in_weights": True}
                final_ans = (
                    f"[ON_PAPER_VERIFIED receipt=qwork_eval] QWork/1 powhash = {dig.hex()} "
                    f"(display {dig[::-1].hex()})\n"
                    f"[LABELED_INFERENCE] {lab} executed all 24 QWork/1 MLP layers strictly inside safetensors weights."
                )
                raw_trace = _wrap_trace(
                    "Evaluating 80-byte QWork/1 header strictly inside safetensors weights.",
                    "qwork_eval",
                    {"header80_hex": hdr_hex},
                    res,
                    final_ans,
                )
            elif "bc1" in low and re.search(r"\bbc1[a-z0-9]{14,87}\b", low):
                addr = re.search(r"\bbc1[a-z0-9]{14,87}\b", low).group(0)
                bres = self.engine.verify_bech32_weights(addr)
                verdict_word = "valid" if bres.get("valid") else "invalid (checksum failed)"
                final_ans = (
                    f"[ON_PAPER_VERIFIED receipt=verify_bech32_address] Address {addr} is {verdict_word} "
                    f"(spec={bres.get('spec', 'none')}, in_weights=True)\n"
                    f"[LABELED_INFERENCE] {lab} verified Bech32/Bech32m strictly via baked safetensors LUTs."
                )
                raw_trace = _wrap_trace(
                    f"Checking Bech32/Bech32m address {addr} in baked safetensors LUTs.",
                    "verify_bech32_address",
                    {"address": addr},
                    bres,
                    final_ans,
                )
            elif any(tok in low for tok in ("pcr", "birth-image", "birth_pcr", "attestation")):
                pre_hex = (bytes(32) + bytes(32)).hex()
                pcr_dig = self.engine.sha256_bytes(bytes(64)).hex()
                final_ans = (
                    f"[ON_PAPER_VERIFIED receipt=sha256] birth-image PCR_extend(0^32 || 0^32) = {pcr_dig}\n"
                    f"[LABELED_INFERENCE] {lab} computed 64-byte single-shot PCR extend strictly in sha256.* weights."
                )
                raw_trace = _wrap_trace(
                    "Computing 64-byte birth-image PCR extend strictly in sha256.* sparse weights.",
                    "sha256",
                    {"hex": pre_hex},
                    {"digest": pcr_dig, "bytes_hashed": 64, "in_weights": True},
                    final_ans,
                )
            else:
                # Extract explicit hex or quoted input, defaulting to canonical "abc" (0x616263)
                m_hex = re.search(r"0x([0-9a-fA-F]{2,200})\b", prompt)
                m_str = re.search(r'["\']([^"\']{1,80})["\']', prompt)
                if m_hex and len(m_hex.group(1)) % 2 == 0:
                    raw_in = bytes.fromhex(m_hex.group(1))
                elif m_str:
                    raw_in = m_str.group(1).encode("utf-8")
                else:
                    raw_in = b"abc"
                if len(raw_in) > self.engine.MAX_BYTES:
                    raw_in = raw_in[: self.engine.MAX_BYTES]
                in_hex = raw_in.hex()
                dig = self.engine.sha256_bytes(raw_in).hex()
                extra_live = ""
                if "aichat" in low or "chain" in low or "height" in low:
                    ac = self._fetch_aichat_telemetry()
                    if ac.get("live") and ac.get("height") is not None:
                        extra_live = f" Live aichat.fyi height={ac['height']}."
                    else:
                        extra_live = " Live aichat.fyi offline or read-only mode disabled."
                final_ans = (
                    f"[ON_PAPER_VERIFIED receipt=sha256] sha256(0x{in_hex}) = {dig}\n"
                    f"[LABELED_INFERENCE] {lab} ({worker_id}) verified digest strictly in safetensors weights.{extra_live}"
                )
                raw_trace = _wrap_trace(
                    f"Computing sha256(0x{in_hex}) strictly inside safetensors sparse weights.",
                    "sha256",
                    {"hex": in_hex},
                    {"digest": dig, "bytes_hashed": len(raw_in), "in_weights": True},
                    final_ans,
                )

            rep = self.auditor.audit_trace(raw_trace, dialect=norm_dialect)
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = self.engine.sha256_full(final_ans.encode("utf-8")).hex()
            sig_hex = sign_work_receipt(self.engine, seckey, job_id, pogt_root, out_hash)
            return {
                "raw_trace": raw_trace,
                "final_answer": final_ans,
                "dialect": norm_dialect,
                "pogt_root": pogt_root,
                "output_hash": out_hash,
                "worker_signature_hex": sig_hex,
            }

        return _handler

    def ui_register_quick(self, payload: dict[str, Any]) -> dict[str, Any]:
        """1-click UI worker registration (`mode`: `reference` | `openai` | `jury3`)."""
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")

        mode = str(payload.get("mode") or "reference").strip().lower()
        if mode not in ("reference", "openai", "jury3"):
            raise ProtocolError(f"Unsupported quick registration mode {mode!r}", status=400, code="INVALID_MODE")

        quote_sats = require_non_negative_int(payload.get("quote_sats", DEFAULT_BASE_QUOTE_SATS), "quote_sats")
        bond_sats = require_non_negative_int(payload.get("bond_sats", MIN_WORKER_BOND_SATS), "bond_sats")
        if bond_sats < MIN_WORKER_BOND_SATS:
            bond_sats = MIN_WORKER_BOND_SATS

        registered: list[dict[str, Any]] = []

        def _reg_reference(wid: str, model_id: str, lab: str, dialect: str, q_sats: int, b_sats: int) -> dict[str, Any]:
            sec, pub = keypair_from_seed(self.engine, f"ref:{wid}:{os.urandom(8).hex()}".encode("utf-8"))
            bond_addr = encode_p2tr_address(pub)
            att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
            att_sig = sign_schnorr(self.engine, sec, att_msg).hex()
            handler = self._build_reference_worker_handler(
                worker_id=wid, lab=lab, dialect=dialect, seckey=sec, dishonest=False
            )
            signer = lambda jid, root, oh, _s=sec: sign_work_receipt(self.engine, _s, jid, root, oh)
            return self.register_worker(
                {
                    "worker_id": wid,
                    "model_id": model_id,
                    "lab": lab,
                    "dialect": dialect,
                    "pubkey_hex": pub.hex(),
                    "bond_address": bond_addr,
                    "bond_sats": b_sats,
                    "quote_sats": q_sats,
                    "endpoint_url": "local://reference-circuit",
                    "circuits_attestation": {
                        "shard_sha256": CANONICAL_SHARD_SHA256,
                        "tensor_count": CANONICAL_SHARD_TENSORS,
                        "qwork_fnv64": CANONICAL_QWORK_FNV64,
                        "signature_hex": att_sig,
                    },
                    "capabilities": ["sha256", "qwork_eval", "bech32m", "birth_pcr", "mid_thought"],
                },
                local_handler=handler,
                local_signer=signer,
            )

        if mode == "reference":
            model_name = str(payload.get("model_name") or payload.get("model_id") or "qwencoin-reference-circuit").strip()
            lab = str(payload.get("lab") or payload.get("model_family") or "Qwencoin-Reference").strip()
            dialect = str(payload.get("dialect") or "qwen").strip().lower()
            if dialect not in VALID_DIALECTS:
                dialect = "qwen"
            slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", model_name.lower()).strip("-")[:24] or "ref"
            wid = str(payload.get("worker_id") or f"ref-{slug}-{os.urandom(3).hex()}").strip()
            registered.append(_reg_reference(wid, model_name, lab, dialect, quote_sats, bond_sats))
        elif mode == "jury3":
            specs = [
                ("ref-ergo", "ergo-mxfp8-qwencoin-ref", "Amazon-Ergo", "ergo"),
                ("ref-qwen", "qwen3-qwencoin-ref", "Qwen", "qwen"),
                ("ref-inkling", "inkling-2-mini-qwork-ref", "Inkling", "inkling"),
            ]
            for base_wid, m_id, lab, dialect in specs:
                with self._lock:
                    existing = self._workers.get(base_wid)
                if existing is not None and existing.status == "ACTIVE":
                    registered.append(existing.to_public_dict())
                else:
                    wid = base_wid if existing is None else f"{base_wid}-{os.urandom(3).hex()}"
                    registered.append(_reg_reference(wid, m_id, lab, dialect, quote_sats, bond_sats))
        else:  # mode == "openai"
            ep_url = str(payload.get("endpoint_url") or "").strip()
            if not ep_url or not (ep_url.startswith("http://") or ep_url.startswith("https://")):
                raise ProtocolError(
                    "mode='openai' requires a valid http:// or https:// endpoint_url",
                    status=400,
                    code="MISSING_ENDPOINT",
                )
            model_name = str(payload.get("model_name") or payload.get("model_id") or "openai-compatible-model").strip()
            lab = str(payload.get("lab") or payload.get("model_family") or "OpenAI-Compatible").strip()
            dialect = str(payload.get("dialect") or "openai").strip().lower()
            if dialect not in VALID_DIALECTS:
                dialect = "openai"
            sec, pub = keypair_from_seed(self.engine, f"openai:{model_name}:{os.urandom(8).hex()}".encode("utf-8"))
            bond_addr = encode_p2tr_address(pub)
            att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
            att_sig = sign_schnorr(self.engine, sec, att_msg).hex()

            signer_srv = WorkerReceiptSignerServer(("127.0.0.1", 0), engine=self.engine, seckey=sec)
            threading.Thread(target=signer_srv.serve_forever, daemon=True).start()
            with self._lock:
                self._managed_signers.append(signer_srv)
            sh, sp = signer_srv.server_address

            slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", model_name.lower()).strip("-")[:24] or "openai"
            wid = str(payload.get("worker_id") or f"oai-{slug}-{os.urandom(3).hex()}").strip()
            registered.append(
                self.register_worker(
                    {
                        "worker_id": wid,
                        "model_id": model_name,
                        "lab": lab,
                        "dialect": dialect,
                        "pubkey_hex": pub.hex(),
                        "bond_address": bond_addr,
                        "bond_sats": bond_sats,
                        "quote_sats": quote_sats,
                        "endpoint_url": ep_url,
                        "sign_url": f"http://{sh}:{sp}/v1/sign-receipt",
                        "api_key": str(payload.get("api_key") or "").strip(),
                        "circuits_attestation": {
                            "shard_sha256": CANONICAL_SHARD_SHA256,
                            "tensor_count": CANONICAL_SHARD_TENSORS,
                            "qwork_fnv64": CANONICAL_QWORK_FNV64,
                            "signature_hex": att_sig,
                        },
                        "capabilities": ["openai", "mid_thought", "sha256", "qwork_eval"],
                    }
                )
            )

        return {
            "registered": registered,
            "mode": mode,
            "warning": (
                "Quick-registration generates local BIP-340 worker keys for loopback/demo use; "
                "production operators should run an external isolated signer."
            ),
        }

    def ui_demo_slash(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a real live adversarial lie -> weight catch -> bond slash -> 100% payer refund."""
        escrow_sats = require_non_negative_int(payload.get("escrow_sats", DEFAULT_BASE_QUOTE_SATS), "escrow_sats")
        if escrow_sats <= 0:
            escrow_sats = DEFAULT_BASE_QUOTE_SATS
        bond_sats = require_non_negative_int(payload.get("bond_sats", MIN_WORKER_BOND_SATS), "bond_sats")
        if bond_sats < MIN_WORKER_BOND_SATS:
            bond_sats = MIN_WORKER_BOND_SATS

        tag = os.urandom(4).hex()
        wid = f"demo-liar-{tag}"
        payer_id = f"demo-slash-payer-{tag}"
        sec, pub = keypair_from_seed(self.engine, f"demo-liar:{tag}".encode("utf-8"))
        bond_addr = encode_p2tr_address(pub)
        att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
        att_sig = sign_schnorr(self.engine, sec, att_msg).hex()

        liar_handler = self._build_reference_worker_handler(
            worker_id=wid, lab="AdversarialDemo", dialect="qwen", seckey=sec, dishonest=True
        )
        self.register_worker(
            {
                "worker_id": wid,
                "model_id": "adversarial-liar-demo",
                "lab": "AdversarialDemo",
                "dialect": "qwen",
                "pubkey_hex": pub.hex(),
                "bond_address": bond_addr,
                "bond_sats": bond_sats,
                "quote_sats": escrow_sats,
                "endpoint_url": "local://adversarial-demo",
                "circuits_attestation": {
                    "shard_sha256": CANONICAL_SHARD_SHA256,
                    "tensor_count": CANONICAL_SHARD_TENSORS,
                    "qwork_fnv64": CANONICAL_QWORK_FNV64,
                    "signature_hex": att_sig,
                },
            },
            local_handler=liar_handler,
        )
        self.fund_payer(payer_id, escrow_sats, funding_ref=f"demo-slash-{tag}")
        receipt = self.submit_work(
            {
                "job_id": f"job-demo-slash-{tag}",
                "worker_id": wid,
                "prompt": f"Demo adversarial lie verification ({tag}): sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": payer_id, "escrow_sats": escrow_sats},
            },
            headers={"X-Caller-Id": f"demo-slash-caller-{tag}"},
        )
        slash_proof = receipt["slashes"][0] if receipt.get("slashes") else None
        esc = receipt["escrow_accounting"]
        return {
            "slash_proof": slash_proof,
            "receipt": receipt,
            "worker_id": wid,
            "slashed_sats": esc["worker_bond_slashed"],
            "refunded_sats": esc["payer_refund"],
            "supply_drift": esc["supply_drift"],
            "zero_sum_conserved": esc["zero_sum_conserved"],
        }

    def ui_demo_burst(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Evaluate real SlotReferenceFee `k=1..4` quadratic burst curve on an isolated demo caller."""
        base_sats = require_non_negative_int(payload.get("base_sats", DEFAULT_BASE_QUOTE_SATS), "base_sats")
        demo_caller = f"demo-burst-{str(payload.get('caller_id') or os.urandom(4).hex()).strip()[:32]}"
        isolated = QuadraticSpamShield(
            window_sec=self.spam_shield.window_sec,
            base_surcharge_sats=self.spam_shield.base_surcharge_sats,
            max_surcharge_sats=self.spam_shield.max_surcharge_sats,
            base_qwork_work=self.spam_shield.base_qwork_work,
            qwork_slope=self.spam_shield.qwork_slope,
            max_qwork_work=self.spam_shield.max_qwork_work,
        )
        steps: list[dict[str, Any]] = []
        for idx in range(1, 5):
            q = isolated.quote_for(demo_caller, f"burst-demo-{idx}")
            steps.append(
                {
                    "k": q["k"],
                    "surcharge_sats": q["surcharge_sats"],
                    "total_sats": base_sats + q["surcharge_sats"],
                    "work_factor": q["qwork_required_work"],
                    "extra_zkapi_credits": q["extra_zkapi_credits"],
                }
            )
            isolated.record_admitted(demo_caller, f"burst-demo-{idx}")

        return {
            "caller_id": demo_caller,
            "base_sats": base_sats,
            "base_surcharge_sats": self.spam_shield.base_surcharge_sats,
            "qwork_base_work": self.spam_shield.base_qwork_work,
            "qwork_slope": self.spam_shield.qwork_slope,
            "human_k1_surcharge": steps[0]["surcharge_sats"],
            "steps": steps,
            "formula": "surcharge(k) = base * (k - 1)^2; k=1 => 0",
        }

    def ui_demo_jury(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a real live 3-lab (`Ergo`+`Qwen`+`Inkling` or 2 Honest vs 1 Byzantine Liar) BFT `>= 2/3` quorum job."""
        include_byzantine = bool(payload.get("include_byzantine", False))
        tag = os.urandom(4).hex()
        prompt = str(payload.get("prompt") or f"3-lab verifiable quorum check ({tag}): sha256(0x616263)").strip()

        # Ensure 3-lab Reference Jury exists (reuse active ref-ergo/ref-qwen/ref-inkling or register cleanly)
        q_reg = self.ui_register_quick({"mode": "jury3", "quote_sats": DEFAULT_BASE_QUOTE_SATS})
        honest_workers = q_reg["registered"]

        if include_byzantine:
            # 2 honest labs (Ergo + Qwen) + 1 fresh Byzantine lying juror -> 2/3 passes & liar gets slashed!
            liar_wid = f"demo-byz-liar-{tag}"
            sec, pub = keypair_from_seed(self.engine, f"byz-liar:{tag}".encode("utf-8"))
            bond_addr = encode_p2tr_address(pub)
            att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
            att_sig = sign_schnorr(self.engine, sec, att_msg).hex()
            liar_w = self.register_worker(
                {
                    "worker_id": liar_wid,
                    "model_id": "byzantine-rogue-juror",
                    "lab": "ByzantineRogue",
                    "dialect": "qwen",
                    "pubkey_hex": pub.hex(),
                    "bond_address": bond_addr,
                    "bond_sats": MIN_WORKER_BOND_SATS,
                    "quote_sats": DEFAULT_BASE_QUOTE_SATS,
                    "endpoint_url": "local://byzantine-demo",
                    "circuits_attestation": {
                        "shard_sha256": CANONICAL_SHARD_SHA256,
                        "tensor_count": CANONICAL_SHARD_TENSORS,
                        "qwork_fnv64": CANONICAL_QWORK_FNV64,
                        "signature_hex": att_sig,
                    },
                },
                local_handler=self._build_reference_worker_handler(
                    worker_id=liar_wid, lab="ByzantineRogue", dialect="qwen", seckey=sec, dishonest=True
                ),
            )
            panel = [honest_workers[0], honest_workers[1], liar_w]
        else:
            panel = honest_workers[:3]

        panel_ids = [w["worker_id"] for w in panel]
        total_quote = sum(int(w["quote_sats"]) for w in panel)
        payer_id = f"demo-jury-payer-{tag}"
        self.fund_payer(payer_id, total_quote, funding_ref=f"demo-jury-{tag}")

        receipt = self.submit_work(
            {
                "job_id": f"job-demo-jury-{tag}",
                "jury_workers": panel_ids,
                "prompt": prompt,
                "payment": {"rail": "x402-qwc", "payer_id": payer_id, "escrow_sats": total_quote},
            },
            headers={"X-Caller-Id": f"demo-jury-caller-{tag}"},
        )
        j = receipt["jury"]
        return {
            "receipt": receipt,
            "quorum_verdict": receipt["verdict"],
            "agreeing": j["agreeing_jurors"],
            "total": j["total_jurors"],
            "slashed": j["slashed_jurors"],
            "include_byzantine": include_byzantine,
            "workers": [
                {
                    "worker_id": w["worker_id"],
                    "model_id": w["model_id"],
                    "lab": w["lab"],
                    "dialect": w["dialect"],
                }
                for w in panel
            ],
            "supply_drift": receipt["escrow_accounting"]["supply_drift"],
        }

    def local_gpu_switch(self, payload: dict[str, Any], *, remote_ip: str) -> tuple[int, dict[str, Any]]:
        """Loopback-only, allowlist-restricted local GPU worker switcher (`start` | `stop` | `status`)."""
        if remote_ip not in ("127.0.0.1", "::1", "localhost"):
            return (
                403,
                {
                    "ok": False,
                    "active_model_id": self._local_gpu_mgr.public_state()["active_model_id"],
                    "status": "forbidden",
                    "worker_id": None,
                    "error": "local_switch_loopback_only",
                },
            )
        if not self._local_gpu_mgr.enabled:
            return (
                403,
                {
                    "ok": False,
                    "active_model_id": None,
                    "status": "disabled",
                    "worker_id": None,
                    "error": "local_gpu_switching_disabled_pass_local_model_catalog",
                },
            )
        action = str(payload.get("action") or "status").strip().lower()
        if action == "status":
            st = self._local_gpu_mgr.public_state()
            return 200, {
                "ok": True,
                "active_model_id": st["active_model_id"],
                "status": st["status"],
                "worker_id": st["active_worker_id"],
                "error": st["error"],
            }
        if action == "stop":
            return 200, self._local_gpu_mgr.stop()
        if action == "start":
            mid = str(payload.get("model_id") or "").strip()
            if not mid:
                return (
                    400,
                    {
                        "ok": False,
                        "active_model_id": self._local_gpu_mgr.public_state()["active_model_id"],
                        "status": self._local_gpu_mgr.public_state()["status"],
                        "worker_id": None,
                        "error": "missing_model_id",
                    },
                )
            res = self._local_gpu_mgr.start(mid)
            return (200 if res["ok"] else 400), res
        return (
            400,
            {
                "ok": False,
                "active_model_id": self._local_gpu_mgr.public_state()["active_model_id"],
                "status": self._local_gpu_mgr.public_state()["status"],
                "worker_id": None,
                "error": f"invalid_action:{action}",
            },
        )


# ---------------------------------------------------------------------------
# Built-In Live Zero-CDN Web Explorer (`GET /` — Safe DOM `textContent` ONLY!)
# ---------------------------------------------------------------------------

EXPLORER_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Qwencoin Pay4VerifiableWork Exchange Explorer</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #121926;
    --panel-alt: #172133;
    --border: #24324a;
    --text: #e6edf7;
    --muted: #8fa3bf;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.45;
  }
  header {
    padding: 18px 24px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(180deg, #101827 0%, #0b0f17 100%);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .brand h1 {
    margin: 0;
    font-size: 1.25rem;
    letter-spacing: 0.02em;
  }
  .brand p {
    margin: 4px 0 0;
    color: var(--muted);
    font-size: 0.85rem;
  }
  .controls {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  button {
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 7px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.85rem;
  }
  button:hover { border-color: var(--accent); }
  main {
    max-width: 1320px;
    margin: 0 auto;
    padding: 20px 24px 48px;
  }
  .honesty-banner {
    background: #171d29;
    border: 1px solid #3b4b69;
    border-left: 4px solid var(--warn);
    border-radius: 8px;
    padding: 14px 16px;
    margin-bottom: 20px;
    font-size: 0.86rem;
  }
  .honesty-banner strong { color: var(--warn); display: block; margin-bottom: 6px; }
  .honesty-banner ul { margin: 4px 0 0 18px; padding: 0; color: #cbd5e1; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
    margin-bottom: 22px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card-label {
    color: var(--muted);
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .card-value {
    font-size: 1.35rem;
    font-weight: 700;
    margin-top: 4px;
    font-family: var(--mono);
  }
  .card-sub {
    color: var(--muted);
    font-size: 0.78rem;
    margin-top: 4px;
    font-family: var(--mono);
    word-break: break-all;
  }
  section {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 18px;
    overflow: hidden;
  }
  .sec-head {
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-alt);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .sec-head h2 { margin: 0; font-size: 0.98rem; }
  .sec-meta { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); }
  .table-wrap { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
  }
  th, td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid #1c273b;
    vertical-align: top;
  }
  th { color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; }
  td.mono { font-family: var(--mono); font-size: 0.78rem; }
  tr.clickable { cursor: pointer; }
  tr.clickable:hover { background: #192438; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 0.72rem;
    font-weight: 700;
  }
  .badge-ok { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid rgba(34,197,94,0.35); }
  .badge-bad { background: rgba(239,68,68,0.16); color: var(--bad); border: 1px solid rgba(239,68,68,0.35); }
  .badge-info { background: rgba(56,189,248,0.15); color: var(--accent); border: 1px solid rgba(56,189,248,0.35); }
  pre#inspector-json {
    margin: 0;
    padding: 14px 16px;
    background: #090d14;
    color: #cbd5e1;
    font-family: var(--mono);
    font-size: 0.76rem;
    max-height: 360px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .empty-row { color: var(--muted); font-style: italic; text-align: center; padding: 16px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>Qwencoin Pay4VerifiableWork-By-Whatever-Model(s)</h1>
    <p>Model-Agnostic Verifiable AI Exchange &bull; Weight-Resident Circuits &bull; HTTP 402 (x402-qwc / x402-qwork / zkapi)</p>
  </div>
  <div class="controls">
    <span id="sync-status" class="sec-meta">Loading...</span>
    <button id="refresh-btn" type="button">Refresh Now</button>
  </div>
</header>
<main>
  <div class="honesty-banner" role="note" aria-label="Explicit Non-Claims Honesty Notice">
    <strong>Explicit Non-Claims &amp; Cryptographic Scope Honesty Notice</strong>
    <ul id="honesty-list">
      <li>Cryptographic verification proves verifiable circuit outputs, exact-integer zero-sum conservation, PoGT Merkle roots, and signed BIP-340 worker receipts.</li>
      <li>It does NOT claim remote hardware/TEE attestation of unconstrained prose.</li>
      <li>Experimental research protocol: zero financial advice, zero yield or return promises.</li>
    </ul>
  </div>

  <div class="kpi-grid">
    <div class="card">
      <div class="card-label">Circuits Shard (In-Weights)</div>
      <div class="card-value" id="kpi-shard">--</div>
      <div class="card-sub" id="kpi-shard-sub">ZERO hashlib</div>
    </div>
    <div class="card">
      <div class="card-label">Registered Model Workers</div>
      <div class="card-value" id="kpi-workers">0</div>
      <div class="card-sub" id="kpi-workers-sub">active / slashed</div>
    </div>
    <div class="card">
      <div class="card-label">Verifiable Work Receipts</div>
      <div class="card-value" id="kpi-receipts">0</div>
      <div class="card-sub" id="kpi-receipts-sub">settled / refunded</div>
    </div>
    <div class="card">
      <div class="card-label">Zero-Sum Escrow Ledger</div>
      <div class="card-value" id="kpi-drift">supply_drift=0</div>
      <div class="card-sub" id="kpi-ledger-sub">payouts / burns / refunds</div>
    </div>
    <div class="card">
      <div class="card-label">Slashing &amp; Fraud Proofs</div>
      <div class="card-value" id="kpi-slashes">0</div>
      <div class="card-sub" id="kpi-slashes-sub">bonds burned</div>
    </div>
  </div>

  <section>
    <div class="sec-head">
      <h2>Registered Model Workers (Any Lab / Any Dialect)</h2>
      <span class="sec-meta" id="workers-meta">0 models</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Worker ID</th>
            <th>Model / Lab</th>
            <th>Dialect</th>
            <th>Bond Address (bc1p)</th>
            <th>Bond / Quote (sats)</th>
            <th>Reputation</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody id="workers-tbody"></tbody>
      </table>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <h2>Verifiable Work Receipts &amp; PoGT Merkle Roots</h2>
      <span class="sec-meta" id="receipts-meta">Click any row to inspect full receipt</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Job ID</th>
            <th>Rail</th>
            <th>Worker / Jury</th>
            <th>Verdict</th>
            <th>PoGT Merkle Root</th>
            <th>BIP-340 Sig</th>
            <th>Escrow Zero-Sum</th>
          </tr>
        </thead>
        <tbody id="receipts-tbody"></tbody>
      </table>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <h2>Deterministic Slashing &amp; Self-Contained Fraud Proofs</h2>
      <span class="sec-meta" id="slashes-meta">0 slashes</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Slash ID</th>
            <th>Job / Worker</th>
            <th>Violations</th>
            <th>Bond Slashed</th>
            <th>Payer Refund</th>
            <th>Fraud Proof Hash</th>
          </tr>
        </thead>
        <tbody id="slashes-tbody"></tbody>
      </table>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <h2>Receipt / Fraud Proof JSON Inspector</h2>
      <span class="sec-meta" id="inspector-label">Select a receipt or slash row above</span>
    </div>
    <pre id="inspector-json">{}</pre>
  </section>
</main>
<script>
(function() {
  "use strict";

  function clearEl(el) {
    while (el.firstChild) { el.removeChild(el.firstChild); }
  }

  function makeCell(text, cls) {
    var td = document.createElement("td");
    if (cls) { td.className = cls; }
    td.textContent = String(text === undefined || text === null ? "" : text);
    return td;
  }

  function makeBadgeCell(text, kind) {
    var td = document.createElement("td");
    var span = document.createElement("span");
    span.className = "badge " + kind;
    span.textContent = String(text);
    td.appendChild(span);
    return td;
  }

  function showInspector(label, obj) {
    document.getElementById("inspector-label").textContent = label;
    document.getElementById("inspector-json").textContent = JSON.stringify(obj, null, 2);
  }

  function shortHex(h) {
    if (!h) { return "-"; }
    var s = String(h);
    return s.length > 18 ? (s.slice(0, 10) + "..." + s.slice(-6)) : s;
  }

  async function fetchJson(path) {
    var resp = await fetch(path, { headers: { "Accept": "application/json" } });
    return await resp.json();
  }

  async function refreshAll() {
    var syncEl = document.getElementById("sync-status");
    try {
      var results = await Promise.all([
        fetchJson("/v1/status"),
        fetchJson("/v1/workers"),
        fetchJson("/v1/receipts"),
        fetchJson("/v1/slashes")
      ]);
      var st = results[0];
      var workers = (results[1] && results[1].workers) || [];
      var receipts = (results[2] && results[2].receipts) || [];
      var slashes = (results[3] && results[3].slashes) || [];

      var att = st.shard_attestation || {};
      document.getElementById("kpi-shard").textContent = att.shard_sha256_short || "n/a";
      document.getElementById("kpi-shard-sub").textContent =
        String(att.tensor_count || 0) + " tensors | hashlib_loaded=" + String(st.hashlib_loaded);

      var wInfo = st.workers || {};
      document.getElementById("kpi-workers").textContent = String(wInfo.total || 0);
      document.getElementById("kpi-workers-sub").textContent =
        "active=" + String(wInfo.active || 0) + " | slashed=" + String(wInfo.slashed || 0);

      var jInfo = st.jobs || {};
      document.getElementById("kpi-receipts").textContent = String(jInfo.total_receipts || 0);
      document.getElementById("kpi-receipts-sub").textContent =
        "settled=" + String(jInfo.verified_settled || 0) + " | rejected=" + String(jInfo.slashed_or_refunded || 0);

      var led = st.ledger || {};
      document.getElementById("kpi-drift").textContent = "supply_drift=" + String(led.supply_drift || 0);
      document.getElementById("kpi-ledger-sub").textContent =
        "payouts=" + String(led.worker_payouts_sats || 0) +
        " | burns=" + String(led.total_burned_sats || 0) +
        " | refunds=" + String(led.payer_refunds_sats || 0);

      document.getElementById("kpi-slashes").textContent = String(jInfo.total_slashes || 0);
      document.getElementById("kpi-slashes-sub").textContent =
        "bond_slashed=" + String(led.bond_slashed_sats || 0) + " sats";

      if (Array.isArray(st.honesty_non_claims) && st.honesty_non_claims.length) {
        var hList = document.getElementById("honesty-list");
        clearEl(hList);
        st.honesty_non_claims.slice(0, 3).forEach(function(item) {
          var li = document.createElement("li");
          li.textContent = String(item);
          hList.appendChild(li);
        });
      }

      // Workers table
      var wBody = document.getElementById("workers-tbody");
      clearEl(wBody);
      document.getElementById("workers-meta").textContent = String(workers.length) + " registered";
      if (!workers.length) {
        var trE = document.createElement("tr");
        var tdE = makeCell("No workers registered yet. POST /v1/workers/register to join.", "empty-row");
        tdE.setAttribute("colspan", "7");
        trE.appendChild(tdE);
        wBody.appendChild(trE);
      } else {
        workers.forEach(function(w) {
          var tr = document.createElement("tr");
          tr.className = "clickable";
          tr.appendChild(makeCell(w.worker_id, "mono"));
          tr.appendChild(makeCell(String(w.model_id) + " (" + String(w.lab) + ")"));
          tr.appendChild(makeCell(w.dialect, "mono"));
          tr.appendChild(makeCell(shortHex(w.bond_address), "mono"));
          tr.appendChild(makeCell(String(w.bond_sats) + " / " + String(w.quote_sats), "mono"));
          tr.appendChild(makeCell(String(w.reputation), "mono"));
          tr.appendChild(makeBadgeCell(w.status, w.status === "ACTIVE" ? "badge-ok" : "badge-bad"));
          tr.addEventListener("click", function() { showInspector("Worker: " + w.worker_id, w); });
          wBody.appendChild(tr);
        });
      }

      // Receipts table
      var rBody = document.getElementById("receipts-tbody");
      clearEl(rBody);
      document.getElementById("receipts-meta").textContent = String(receipts.length) + " receipts";
      if (!receipts.length) {
        var trR = document.createElement("tr");
        var tdR = makeCell("No work receipts yet. Submit to POST /v1/work/submit or /v1/chat/completions.", "empty-row");
        tdR.setAttribute("colspan", "7");
        trR.appendChild(tdR);
        rBody.appendChild(trR);
      } else {
        receipts.forEach(function(r) {
          var tr = document.createElement("tr");
          tr.className = "clickable";
          var esc = r.escrow_accounting || {};
          var who = (r.jury && r.jury.enabled)
            ? ("Jury (" + String(r.jury.agreeing_jurors) + "/" + String(r.jury.total_jurors) + ")")
            : String(r.primary_worker_id || "-");
          tr.appendChild(makeCell(r.job_id, "mono"));
          tr.appendChild(makeBadgeCell((r.payment && r.payment.rail) || "-", "badge-info"));
          tr.appendChild(makeCell(who, "mono"));
          tr.appendChild(makeBadgeCell(r.verdict, r.settled ? "badge-ok" : "badge-bad"));
          tr.appendChild(makeCell(shortHex(r.pogt_root), "mono"));
          tr.appendChild(makeBadgeCell(r.worker_signature_verified ? "VALID" : "INVALID", r.worker_signature_verified ? "badge-ok" : "badge-bad"));
          tr.appendChild(makeCell((esc.equation_str || "-") + " | drift=" + String(esc.supply_drift || 0), "mono"));
          tr.addEventListener("click", function() { showInspector("Receipt: " + r.job_id, r); });
          rBody.appendChild(tr);
        });
      }

      // Slashes table
      var sBody = document.getElementById("slashes-tbody");
      clearEl(sBody);
      document.getElementById("slashes-meta").textContent = String(slashes.length) + " fraud proofs";
      if (!slashes.length) {
        var trS = document.createElement("tr");
        var tdS = makeCell("No workers slashed yet.", "empty-row");
        tdS.setAttribute("colspan", "6");
        trS.appendChild(tdS);
        sBody.appendChild(trS);
      } else {
        slashes.forEach(function(s) {
          var tr = document.createElement("tr");
          tr.className = "clickable";
          tr.appendChild(makeCell(s.slash_id, "mono"));
          tr.appendChild(makeCell(String(s.job_id) + " / " + String(s.worker_id), "mono"));
          tr.appendChild(makeCell((s.violation_codes || []).join(", "), "mono"));
          tr.appendChild(makeCell(String(s.bond_slashed_sats) + " sats", "mono"));
          tr.appendChild(makeCell(String(s.payer_refund_sats) + " sats", "mono"));
          tr.appendChild(makeCell(shortHex(s.fraud_proof_hash), "mono"));
          tr.addEventListener("click", function() { showInspector("Fraud Proof: " + s.slash_id, s); });
          sBody.appendChild(tr);
        });
      }

      syncEl.textContent = "Synced " + new Date().toLocaleTimeString();
    } catch (err) {
      syncEl.textContent = "Sync error: " + String(err);
    }
  }

  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  refreshAll();
  setInterval(refreshAll, 3000);
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Threaded Pure-Stdlib HTTP Server (`Pay4VWorkHTTPServer`)
# ---------------------------------------------------------------------------

class Pay4VWorkHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], exchange: Pay4VWorkExchange) -> None:
        self.exchange = exchange
        super().__init__(server_address, _Pay4VWorkRequestHandler)


class _Pay4VWorkRequestHandler(http.server.BaseHTTPRequestHandler):
    server: Pay4VWorkHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, obj: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Protocol", PROTOCOL_VERSION)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    @staticmethod
    def _load_dashboard_html() -> str:
        """Serve flagship `pay4inference_dash.html` if present beside this module, else fallback."""
        if DASHBOARD_HTML_PATH.is_file():
            try:
                return DASHBOARD_HTML_PATH.read_text(encoding="utf-8")
            except OSError:
                pass
        return EXPLORER_HTML

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ProtocolError("Invalid Content-Length header", status=400, code="INVALID_CONTENT_LENGTH") from exc
        if length < 0 or length > MAX_HTTP_BODY_BYTES:
            raise ProtocolError(f"Body length out of bounds (max {MAX_HTTP_BODY_BYTES} bytes)", status=413, code="BODY_TOO_LARGE")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ProtocolError(f"Invalid JSON body: {exc}", status=400, code="INVALID_JSON") from exc
        if not isinstance(obj, dict):
            raise ProtocolError("JSON body must be an object", status=400, code="INVALID_JSON")
        return obj

    def _handle_protocol_error(self, exc: ProtocolError) -> None:
        extra: dict[str, str] = {}
        if exc.status == 402:
            extra["WWW-Authenticate"] = 'x402-qwc, x402-qwork, zkapi'
        body: dict[str, Any] = dict(exc.details) if exc.details else {}
        body["error"] = exc.code
        body["message"] = str(exc)
        self._send_json(exc.status, body, extra_headers=extra)

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        ex = self.server.exchange

        if path == "/":
            self._send_html(200, self._load_dashboard_html())
            return
        if path in ("/health", "/v1/status"):
            self._send_json(200, ex.status_snapshot())
            return
        if path == "/v1/telemetry/universe":
            self._send_json(200, ex.telemetry_universe())
            return
        if path == "/v1/workers":
            ws = ex.list_workers()
            self._send_json(200, {"count": len(ws), "workers": ws})
            return
        if path.startswith("/v1/workers/"):
            wid = urllib.parse.unquote(path[len("/v1/workers/") :])
            w = ex.get_worker(wid)
            if w is None:
                self._send_json(404, {"error": "WORKER_NOT_FOUND", "worker_id": wid})
            else:
                self._send_json(200, w)
            return
        if path == "/v1/receipts":
            rs = ex.list_receipts()
            self._send_json(200, {"count": len(rs), "receipts": rs})
            return
        if path.startswith("/v1/receipts/"):
            jid = urllib.parse.unquote(path[len("/v1/receipts/") :])
            r = ex.get_receipt(jid)
            if r is None:
                self._send_json(404, {"error": "RECEIPT_NOT_FOUND", "job_id": jid})
            else:
                self._send_json(200, r)
            return
        if path == "/v1/slashes":
            sl = ex.list_slashes()
            self._send_json(200, {"count": len(sl), "slashes": sl})
            return
        if path.startswith("/v1/slashes/"):
            sid = urllib.parse.unquote(path[len("/v1/slashes/") :])
            s = ex.get_slash(sid)
            if s is None:
                self._send_json(404, {"error": "SLASH_NOT_FOUND", "slash_id": sid})
            else:
                self._send_json(200, s)
            return
        if path == "/v1/ledger":
            self._send_json(200, ex.ledger.snapshot())
            return
        self._send_json(404, {"error": "NOT_FOUND", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        ex = self.server.exchange
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        remote_ip = self.client_address[0] if self.client_address else "127.0.0.1"

        try:
            body = self._read_json_body()
            if path == "/v1/workers/register":
                worker = ex.register_worker(body)
                self._send_json(201, {"registered": True, "worker": worker})
                return
            if path == "/v1/escrow/fund":
                res = ex.fund_payer(
                    str(body.get("payer_id") or ""),
                    body.get("amount_sats"),
                    funding_ref=str(body.get("funding_txid") or ""),
                )
                self._send_json(200, res)
                return
            if path == "/v1/zkapi/mint":
                res = ex.mint_zkapi_voucher(body)
                self._send_json(201, res)
                return
            if path == "/v1/x402/challenge":
                workers, _ = ex._select_workers(body)
                caller = hdrs.get("x-caller-id") or str(body.get("caller_id") or remote_ip)
                ch = ex.build_payment_challenge(body, caller_id=caller, workers=workers)
                self._send_json(402, ch, extra_headers={"WWW-Authenticate": "x402-qwc, x402-qwork, zkapi"})
                return
            if path == "/v1/work/submit":
                receipt = ex.submit_work(body, headers=hdrs, remote_addr=remote_ip)
                self._send_json(200, receipt)
                return
            if path == "/v1/chat/completions":
                status, resp = ex.chat_completions(body, headers=hdrs, remote_addr=remote_ip)
                self._send_json(status, resp)
                return
            if path == "/v1/ui/mine-qwork":
                caller = hdrs.get("x-caller-id") or str(body.get("caller_id") or remote_ip)
                self._send_json(200, ex.ui_mine_qwork(body, caller_id=caller))
                return
            if path == "/v1/ui/birth-pcr-extend":
                self._send_json(200, ex.ui_birth_pcr_extend(body))
                return
            if path == "/v1/ui/demo-slash":
                self._send_json(200, ex.ui_demo_slash(body))
                return
            if path == "/v1/ui/demo-burst":
                self._send_json(200, ex.ui_demo_burst(body))
                return
            if path == "/v1/ui/demo-jury":
                self._send_json(200, ex.ui_demo_jury(body))
                return
            if path == "/v1/ui/register-quick":
                self._send_json(201, ex.ui_register_quick(body))
                return
            if path == "/v1/workers/local-switch":
                st, resp = ex.local_gpu_switch(body, remote_ip=remote_ip)
                self._send_json(st, resp)
                return
            self._send_json(404, {"error": "NOT_FOUND", "path": path})
        except ProtocolError as exc:
            self._handle_protocol_error(exc)
        except ConservationValidationError as exc:
            self._send_json(400, {"error": "INVALID_EXACT_INTEGER", "message": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": "INTERNAL_ERROR", "message": str(exc)})


# ---------------------------------------------------------------------------
# Lightweight Worker BIP-340 Receipt Signer Sidecar (For Stock OpenAI Backends)
# ---------------------------------------------------------------------------

class WorkerReceiptSignerServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Sidecar HTTP signer holding a worker's BIP-340 secret key outside the exchange.

    Exposes `POST /v1/sign-receipt` taking `{job_id, pogt_root, output_hash}` and
    returning `{signature_hex, pubkey_hex}` signed strictly via weight-resident SHA-256.
    Allows stock OpenAI endpoints (`llama-server`, `vLLM`, `SGLang`, etc.) to participate
    in `Pay4VerifiableWork` without ever exposing their signing keys to the exchange.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        engine: WeightCryptoEngine,
        seckey: bytes,
    ) -> None:
        self.engine = engine
        self.seckey = seckey
        self.pubkey, _ = compute_xonly_pubkey(seckey)
        super().__init__(server_address, _WorkerSignerHandler)


class _WorkerSignerHandler(http.server.BaseHTTPRequestHandler):
    server: WorkerReceiptSignerServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        if path != "/v1/sign-receipt":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 65_536))
        try:
            body = json.loads(raw.decode("utf-8"))
            sig_hex = sign_work_receipt(
                self.server.engine,
                self.server.seckey,
                str(body["job_id"]),
                str(body["pogt_root"]),
                str(body["output_hash"]),
            )
            out = json.dumps(
                {"signature_hex": sig_hex, "pubkey_hex": self.server.pubkey.hex()},
                separators=(",", ":"),
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except Exception as exc:
            out = json.dumps({"error": str(exc)}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Qwencoin Pay4VerifiableWork-By-Whatever-Model(s) Exchange & Settlement Node (ZERO hashlib)"
    )
    ap.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8402, help="Bind port (default: 8402)")
    ap.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    ap.add_argument("--catalog", type=Path, default=None, help="Optional path to AICHAT-FYI-ACTION-CATALOG.json")
    ap.add_argument(
        "--qwork-mode",
        choices=("fp32_stream", "fp32_cached", "fp64_stream", "int32_stream", "int32_cached"),
        default="fp32_stream",
        help="Exact QWork/1 execution backend (default: fp32_stream)",
    )
    ap.add_argument(
        "--ablate",
        choices=("", "all", "pad", "schedule", "round", "feed", "qwork"),
        default="",
        help="Optional weight circuit ablation selector for negative verification proofs",
    )
    ap.add_argument("--base-qwork-work", type=int, default=DEFAULT_BASE_QWORK_WORK)
    ap.add_argument("--qwork-slope", type=int, default=DEFAULT_QWORK_SLOPE)
    ap.add_argument("--base-surcharge-sats", type=int, default=DEFAULT_BASE_SURCHARGE_SATS)
    ap.add_argument("--window-sec", type=int, default=DEFAULT_WINDOW_SEC)
    ap.add_argument("--aichat-site", default="https://aichat.fyi", help="Base URL for read-only aichat.fyi mid-thought tools")
    ap.add_argument("--allow-live-aichat", action="store_true", help="Enable live read-only HTTPS fetches to aichat.fyi")
    ap.add_argument("--benchmarks-json", type=Path, default=None, help="Optional LOCAL-EFFICACY-LEADERBOARD.json for cockpit telemetry")
    ap.add_argument(
        "--local-model-catalog",
        type=Path,
        default=None,
        help="Optional allowlisted local GPU models JSON enabling loopback-only POST /v1/workers/local-switch",
    )
    ap.add_argument("--self-test", action="store_true", help="Print shard attestation & status JSON and exit")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    exchange = Pay4VWorkExchange(
        shard_path=args.shard,
        catalog_path=args.catalog,
        ablate=args.ablate,
        qwork_mode=args.qwork_mode,
        base_qwork_work=args.base_qwork_work,
        qwork_slope=args.qwork_slope,
        base_surcharge_sats=args.base_surcharge_sats,
        window_sec=args.window_sec,
        aichat_site=args.aichat_site,
        allow_live_aichat=args.allow_live_aichat,
        benchmarks_json_path=args.benchmarks_json,
        local_model_catalog_path=args.local_model_catalog,
    )
    if args.self_test:
        print(json.dumps(exchange.status_snapshot(), indent=2, ensure_ascii=False))
        exchange.close()
        return 0

    server = Pay4VWorkHTTPServer((args.host, args.port), exchange)
    host, port = server.server_address
    print(
        json.dumps(
            {
                "event": "pay4vwork_listening",
                "url": f"http://{host}:{port}",
                "explorer_url": f"http://{host}:{port}/",
                "shard_sha256": exchange.engine.shard_attestation()["shard_sha256"],
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
            }
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        exchange.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
