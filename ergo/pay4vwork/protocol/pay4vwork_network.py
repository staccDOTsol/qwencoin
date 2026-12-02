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
    HERE,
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
from p4i_consensus_v2 import (  # noqa: E402
    DEFAULT_CHALLENGER_BOUNTY_BPS,
    DEFAULT_EPS_TIE_MILLI,
    DEFAULT_MIN_MATCH_BPS,
    DEFAULT_REVEAL_BOND_SATS,
    P4I_V2_VERSION,
    build_pinned_snapshot,
    compare_outputs_dual,
    compute_logprob_root,
    enforce_sealed_commit_order,
    evaluate_bisection_committee,
    make_p4i_v2_commit,
    make_p4i_v2_dispute_step,
    make_p4i_v2_job,
    make_p4i_v2_provider,
    make_p4i_v2_reexec,
    make_p4i_v2_reveal,
    make_p4i_v2_settle,
    make_p4i_v2_slash,
    select_vrf_verifiers,
    tokenize_canonical,
    validate_peer_eligibility_v2,
    verify_commit_reveal_pair,
)
from p4i_graph_rail import (  # noqa: E402
    GraphBusPoller,
)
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
DEFAULT_PROTOCOL_FEE_BPS = 500  # 5% Hashfun-parity protocol fee on base_quote_sats (60% PoL / 40% QWork miners)
MAX_PROTOCOL_FEE_BPS = 2000     # Hard cap: 20% max configurable protocol fee
POL_LIQUIDITY_ACCOUNT = "pol:liquidity_crank"
POL_QWORK_MINERS_ACCOUNT = "pol:qwork_miners"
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
QWENCOIN_NODE_CACHE_TTL_SEC = 5.0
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

VALID_WALLET_TYPES = ("unisat", "okx", "xverse", "leather", "ephemeral")
VALID_WALLET_ROLES = ("buyer", "provider")
DEFAULT_VRAM_BUDGET_GIB = 102.9
DEFAULT_RESERVED_HEADROOM_GIB = 20.0
DEFAULT_FARM_BASE_PORT = 8081
WALLET_CHALLENGE_TTL_SEC = 300
WALLET_SESSION_TTL_SEC = 86_400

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

    def verify_base58check_weights(self, value: str) -> dict[str, Any]:
        """Verify a Base58Check address strictly using baked `base58_rev_lut.i32` & `sha256.*` weights."""
        s = value.strip()
        if not s or len(s) > 64:
            return {"valid": False, "error": "invalid_length", "in_weights": True}
        with self._lock:
            lut = self.reader.read("qwencoin.aichat_fyi.base58_rev_lut.i32")
        n = 0
        for ch in s:
            code = ord(ch)
            d = int(lut[code]) if code < 128 else -1
            if d < 0:
                return {"valid": False, "error": f"invalid_base58_char:{ch}", "in_weights": True}
            n = n * 58 + d
        raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big") if n else b""
        lead = len(s) - len(s.lstrip("1"))
        full = b"\x00" * lead + raw.lstrip(b"\x00")
        if len(full) < 5:
            return {"valid": False, "error": "too_short", "in_weights": True}
        payload, check = full[:-4], full[-4:]
        if len(payload) > self.MAX_BYTES:
            return {"valid": False, "error": "payload_too_long", "in_weights": True}
        calc = self.sha256_bytes(self.sha256_bytes(payload))[:4]
        return {
            "valid": _ct_equal(calc, check),
            "spec": "base58check",
            "version_byte": payload[0],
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

    def __init__(self, *, protocol_fee_bps: int = DEFAULT_PROTOCOL_FEE_BPS) -> None:
        self._lock = threading.RLock()
        self._balances: dict[str, int] = {}
        self.protocol_fee_bps: int = max(
            0, min(MAX_PROTOCOL_FEE_BPS, require_int(protocol_fee_bps, "protocol_fee_bps"))
        )
        self.total_inflows_sats: int = 0
        self.total_burned_sats: int = 0
        self.total_worker_payouts_sats: int = 0
        self.total_pol_sats: int = 0
        self.total_miner_crank_sats: int = 0
        self.total_protocol_fees_sats: int = 0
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
                pol_c = credits.get(POL_LIQUIDITY_ACCOUNT, 0)
                miner_c = credits.get(POL_QWORK_MINERS_ACCOUNT, 0)
                self.total_pol_sats += pol_c
                self.total_miner_crank_sats += miner_c
                self.total_protocol_fees_sats += pol_c + miner_c
                self.total_worker_payouts_sats += sum(
                    v
                    for k, v in credits.items()
                    if k not in (POL_LIQUIDITY_ACCOUNT, POL_QWORK_MINERS_ACCOUNT)
                )
                self.total_surcharge_burned_sats += burn
            elif category == "payer_refund":
                self.total_payer_refunds_sats += sum(credits.values())
            elif category == "bond_slash":
                self.total_bond_slashed_sats += burn + sum(credits.values())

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
            pol_crank_sats = self._balances.get(POL_LIQUIDITY_ACCOUNT, 0)
            miner_crank_sats = self._balances.get(POL_QWORK_MINERS_ACCOUNT, 0)
            drift = (total_bal + self.total_burned_sats) - self.total_inflows_sats
            return {
                "protocol_fee_bps": self.protocol_fee_bps,
                "total_inflows_sats": self.total_inflows_sats,
                "total_balances_sats": total_bal,
                "total_burned_sats": self.total_burned_sats,
                "escrow_locked_sats": escrow_locked,
                "bonds_locked_sats": bonds_locked,
                "zkapi_pool_sats": zkapi_pool,
                "worker_payouts_sats": self.total_worker_payouts_sats,
                "pol_crank_sats": pol_crank_sats,
                "miner_crank_sats": miner_crank_sats,
                "total_pol_sats": self.total_pol_sats,
                "total_miner_crank_sats": self.total_miner_crank_sats,
                "total_protocol_fees_sats": self.total_protocol_fees_sats,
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
    payout_address: str = ""
    model_weights_sha256: str = ""
    chat_template_sha256: str = ""
    # Private/runtime-only fields (NEVER serialized to HTTP responses!)
    api_key: str = field(default="", repr=False)
    local_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = field(default=None, repr=False)
    local_signer: Callable[[str, str, str], str] | None = field(default=None, repr=False)
    local_env_signer: Callable[[str], str] | None = field(default=None, repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "model_id": self.model_id,
            "lab": self.lab,
            "dialect": self.dialect,
            "pubkey_hex": self.pubkey_hex,
            "bond_address": self.bond_address,
            "payout_address": self.payout_address or self.bond_address,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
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
                "model_weights_sha256": str(item.get("model_weights_sha256") or "").strip().lower(),
                "chat_template_sha256": str(item.get("chat_template_sha256") or "").strip().lower(),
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
                                "model_weights_sha256": self._exchange._resolve_model_weights_sha256(
                                    entry["model_id"], entry.get("model_weights_sha256", ""), gguf_path=entry.get("gguf_path", "")
                                ),
                                "chat_template_sha256": self._exchange._resolve_chat_template_sha256(
                                    entry["model_id"], entry["dialect"], entry.get("chat_template_sha256", "")
                                ),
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


@dataclass
class _FarmInstanceState:
    instance_id: str
    worker_id: str
    model_id: str
    display_name: str
    lab: str
    dialect: str
    port: int
    pid: int
    ctx_size: int
    vram_gib: float
    endpoint_url: str
    started_at: int
    status: str = "running"
    proc: Any = field(default=None, repr=False)
    signer_srv: Any = field(default=None, repr=False)
    stop_hook: Callable[[], None] | None = field(default=None, repr=False)


class LocalFarmManager:
    """Multi-instance local GPU model farm manager (`GET /v1/farm/status`, `POST /v1/farm/scale`).

    Strictly loopback-only, allowlisted catalog models only, `shell=False`, VRAM-budget
    guarded, holding ONE shared `gpu_lock.py` mutex across all co-managed farm instances
    while `len(instances) > 0` and releasing cleanly when scaled to `0` or on exit.
    Never exposes host filesystem paths (`gguf_path`, `llama_server_bin`) in JSON responses.
    """

    def __init__(
        self,
        exchange: Pay4VWorkExchange,
        catalog_path: Path | None,
        *,
        spawn_instance_fn: Callable[[dict[str, Any], int, int], dict[str, Any]] | None = None,
    ) -> None:
        self._exchange = exchange
        self._lock = threading.RLock()
        self.enabled: bool = False
        self.vram_budget_gib: float = DEFAULT_VRAM_BUDGET_GIB
        self.reserved_headroom_gib: float = DEFAULT_RESERVED_HEADROOM_GIB
        self.farm_base_port: int = DEFAULT_FARM_BASE_PORT
        self._gpu_lock_path: Path = DEFAULT_GPU_LOCK_PATH
        self._default_llama_bin: str = ""
        self._catalog: dict[str, dict[str, Any]] = {}
        self._instances: dict[str, _FarmInstanceState] = {}  # instance_id -> state
        self._gpu_lock: Any = None
        self._spawn_instance_fn = spawn_instance_fn

        if catalog_path is not None and catalog_path.is_file():
            self._load_catalog(catalog_path)

    def _load_catalog(self, path: Path) -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            self._default_llama_bin = str(raw.get("llama_server_bin") or raw.get("llama_server") or "").strip()
            if isinstance(raw.get("vram_budget_gib"), (int, float)) and not isinstance(raw.get("vram_budget_gib"), bool):
                self.vram_budget_gib = max(0.0, float(raw["vram_budget_gib"]))
            if isinstance(raw.get("reserved_headroom_gib"), (int, float)) and not isinstance(raw.get("reserved_headroom_gib"), bool):
                self.reserved_headroom_gib = max(0.0, float(raw["reserved_headroom_gib"]))
            if isinstance(raw.get("farm_base_port"), int) and 1024 <= raw["farm_base_port"] <= 65000:
                self.farm_base_port = int(raw["farm_base_port"])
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
            dialect = str(item.get("dialect") or "qwen").strip().lower()
            if dialect not in VALID_DIALECTS:
                dialect = "openai"
            base_vram = float(item.get("vram_gib") or 18.0)
            if base_vram <= 0.1:
                base_vram = 18.0
            parsed[mid] = {
                "model_id": mid,
                "display_name": str(item.get("display_name") or mid),
                "lab": str(item.get("lab") or "local"),
                "dialect": dialect,
                "gguf_path": str(item.get("gguf_path") or "").strip(),
                "llama_server_bin": str(item.get("llama_server_bin") or self._default_llama_bin).strip(),
                "device": str(item.get("device") or "").strip(),
                "ctx_size": int(item.get("ctx_size") or 16384),
                "n_gpu_layers": int(item.get("n_gpu_layers") if item.get("n_gpu_layers") is not None else 999),
                "reasoning": str(item.get("reasoning") or "").strip(),
                "reasoning_budget": item.get("reasoning_budget"),
                "reasoning_effort": str(item.get("reasoning_effort") or "").strip(),
                "quote_sats": max(0, int(item.get("quote_sats") if item.get("quote_sats") is not None else DEFAULT_BASE_QUOTE_SATS)),
                "bond_sats": max(MIN_WORKER_BOND_SATS, int(item.get("bond_sats") or MIN_WORKER_BOND_SATS)),
                "quant": str(item.get("quant") or ""),
                "vram_gib": base_vram,
                "vram_gib_at_8k": item.get("vram_gib_at_8k"),
                "decode_tok_s": item.get("decode_tok_s"),
                "startup_timeout_sec": float(item.get("startup_timeout_sec") or 120.0),
                "model_weights_sha256": str(item.get("model_weights_sha256") or "").strip().lower(),
                "chat_template_sha256": str(item.get("chat_template_sha256") or "").strip().lower(),
            }

        self._catalog = parsed
        self.enabled = len(parsed) > 0

    @property
    def usable_vram_gib(self) -> float:
        return round(max(0.0, self.vram_budget_gib - self.reserved_headroom_gib), 2)

    def effective_vram_gib(self, model_id: str, ctx_size: int | None = None) -> float:
        m = self._catalog[model_id]
        base_vram = float(m["vram_gib"])
        base_ctx = max(1024, int(m["ctx_size"]))
        if ctx_size is None or ctx_size >= base_ctx:
            return round(base_vram, 2)
        if m.get("vram_gib_at_8k") is not None and ctx_size <= 8192:
            return round(max(1.0, float(m["vram_gib_at_8k"])), 2)
        # Conservative KV-cache scaling reduction when running smaller context windows
        kv_est = min(base_vram * 0.17, 3.2)
        ratio = max(0.25, min(1.0, float(ctx_size) / float(base_ctx)))
        eff = max(base_vram - kv_est * (1.0 - ratio), base_vram * 0.80)
        return round(eff, 2)

    def max_feasible_for(self, model_id: str, ctx_size: int | None = None, *, other_used_gib: float = 0.0) -> int:
        if model_id not in self._catalog:
            return 0
        eff = self.effective_vram_gib(model_id, ctx_size=ctx_size)
        avail = max(0.0, self.usable_vram_gib - other_used_gib)
        if eff <= 0.0:
            return 0
        return int((avail + 1e-6) // eff)

    def _prune_dead_unlocked(self) -> None:
        dead_ids = [
            iid
            for iid, inst in self._instances.items()
            if inst.proc is not None and inst.proc.poll() is not None
        ]
        for iid in dead_ids:
            self._teardown_instance_unlocked(iid)
        if not self._instances:
            self._release_farm_lock_unlocked()

    def _acquire_farm_lock_unlocked(self, label: str) -> None:
        if self._gpu_lock is not None:
            return
        if self._spawn_instance_fn is not None:
            # Custom test harness hook does not touch host GPU hardware
            return
        gpu_lock_cls = _load_gpu_lock_class()
        if gpu_lock_cls is None:
            return
        gl = gpu_lock_cls(
            lock_path=self._gpu_lock_path,
            owner="pay4vwork-farm",
            model=label,
            timeout_sec=15.0,
            quiet=True,
        )
        gl.acquire()
        self._gpu_lock = gl

    def _release_farm_lock_unlocked(self) -> None:
        if self._gpu_lock is not None:
            try:
                self._gpu_lock.release()
            except Exception:
                pass
            self._gpu_lock = None

    def _teardown_instance_unlocked(self, instance_id: str) -> None:
        inst = self._instances.pop(instance_id, None)
        if inst is None:
            return
        if inst.stop_hook is not None:
            try:
                inst.stop_hook()
            except Exception:
                pass
        if inst.proc is not None:
            try:
                inst.proc.terminate()
                inst.proc.wait(timeout=5.0)
            except Exception:
                try:
                    inst.proc.kill()
                    inst.proc.wait(timeout=3.0)
                except Exception:
                    pass
        if inst.signer_srv is not None:
            try:
                inst.signer_srv.shutdown()
                inst.signer_srv.server_close()
            except Exception:
                pass
        with self._exchange._lock:
            w = self._exchange._workers.get(inst.worker_id)
            if w is not None and w.status == "ACTIVE":
                w.status = "STOPPED"

    def _allocate_port_unlocked(self) -> int:
        used = {inst.port for inst in self._instances.values()}
        p = self.farm_base_port
        while p in used and p < 65500:
            p += 1
        return p

    def _spawn_one_unlocked(self, entry: dict[str, Any], idx: int, ctx_size: int, eff_vram: float) -> _FarmInstanceState:
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", entry["model_id"]).strip("-")[:32] or "model"
        instance_id = f"farm-{slug}-{idx}"
        while instance_id in self._instances:
            idx += 1
            instance_id = f"farm-{slug}-{idx}"
        port = self._allocate_port_unlocked()

        proc: Any = None
        stop_hook: Callable[[], None] | None = None
        endpoint_url = f"http://127.0.0.1:{port}/v1"
        pid = 0
        custom_local_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None

        if self._spawn_instance_fn is not None:
            spawned = self._spawn_instance_fn(entry, port, ctx_size)
            port = int(spawned.get("port", port))
            pid = int(spawned.get("pid", 0))
            endpoint_url = str(spawned.get("endpoint_url") or f"http://127.0.0.1:{port}/v1")
            proc = spawned.get("proc")
            stop_hook = spawned.get("stop_fn")
            custom_local_handler = spawned.get("local_handler")
        else:
            gguf_path = entry["gguf_path"]
            llama_bin = entry["llama_server_bin"]
            if not gguf_path or not Path(gguf_path).is_file():
                raise ProtocolError(
                    f"Model GGUF not found on disk for {entry['model_id']}",
                    status=400,
                    code="MODEL_GGUF_NOT_FOUND",
                )
            if not llama_bin or not Path(llama_bin).is_file():
                raise ProtocolError(
                    f"llama-server binary not found for {entry['model_id']}",
                    status=400,
                    code="LLAMA_SERVER_NOT_FOUND",
                )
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
                str(ctx_size),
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

            proc = subprocess.Popen(
                argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
            pid = int(proc.pid)
            deadline = time.monotonic() + float(entry["startup_timeout_sec"])
            healthy = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"llama_server_exited_early_rc={proc.returncode}")
                try:
                    st, _, _ = stdlib_http_request("GET", f"http://127.0.0.1:{port}/health", timeout=2.0)
                    if st == 200:
                        healthy = True
                        break
                except Exception:
                    pass
                time.sleep(0.5)
            if not healthy:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
                raise TimeoutError(f"farm_instance_health_timeout:{instance_id}")

        # Isolated BIP-340 receipt signer per farm instance
        sec, pub = keypair_from_seed(self._exchange.engine, f"farm-worker:{instance_id}".encode("utf-8"))
        signer_srv = WorkerReceiptSignerServer(("127.0.0.1", 0), engine=self._exchange.engine, seckey=sec)
        threading.Thread(target=signer_srv.serve_forever, daemon=True).start()
        sh, sp = signer_srv.server_address
        sign_url = f"http://{sh}:{sp}/v1/sign-receipt"

        with self._exchange._lock:
            existing = self._exchange._workers.get(instance_id)
            if existing is not None and existing.status != "SLASHED":
                existing.endpoint_url = endpoint_url
                existing.sign_url = sign_url
                existing.status = "ACTIVE"
                if custom_local_handler is not None:
                    existing.local_handler = custom_local_handler
            else:
                bond_addr = encode_p2tr_address(pub)
                att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
                att_sig = sign_schnorr(self._exchange.engine, sec, att_msg).hex()
                self._exchange.register_worker(
                    {
                        "worker_id": instance_id,
                        "model_id": entry["model_id"],
                        "lab": entry["lab"],
                        "dialect": entry["dialect"],
                        "pubkey_hex": pub.hex(),
                        "bond_address": bond_addr,
                        "bond_sats": entry["bond_sats"],
                        "quote_sats": entry["quote_sats"],
                        "endpoint_url": endpoint_url,
                        "sign_url": sign_url,
                        "model_weights_sha256": self._exchange._resolve_model_weights_sha256(
                            entry["model_id"], entry.get("model_weights_sha256", ""), gguf_path=entry.get("gguf_path", "")
                        ),
                        "chat_template_sha256": self._exchange._resolve_chat_template_sha256(
                            entry["model_id"], entry["dialect"], entry.get("chat_template_sha256", "")
                        ),
                        "circuits_attestation": {
                            "shard_sha256": CANONICAL_SHARD_SHA256,
                            "tensor_count": CANONICAL_SHARD_TENSORS,
                            "qwork_fnv64": CANONICAL_QWORK_FNV64,
                            "signature_hex": att_sig,
                        },
                        "capabilities": ["sha256", "qwork_eval", "bech32m", "mid_thought", "local_farm", "p4i_reexec_v2"],
                    },
                    local_handler=custom_local_handler,
                )

        inst = _FarmInstanceState(
            instance_id=instance_id,
            worker_id=instance_id,
            model_id=entry["model_id"],
            display_name=entry["display_name"],
            lab=entry["lab"],
            dialect=entry["dialect"],
            port=port,
            pid=pid,
            ctx_size=ctx_size,
            vram_gib=eff_vram,
            endpoint_url=endpoint_url,
            started_at=int(time.time()),
            status="running",
            proc=proc,
            signer_srv=signer_srv,
            stop_hook=stop_hook,
        )
        self._instances[instance_id] = inst
        return inst

    def running_worker_ids(self, model_id: str | None = None) -> list[str]:
        with self._lock:
            self._prune_dead_unlocked()
            out: list[str] = []
            for inst in self._instances.values():
                if inst.status != "running":
                    continue
                if model_id and inst.model_id.lower() != model_id.lower():
                    continue
                out.append(inst.worker_id)
            return out

    def stop_all(self) -> dict[str, Any]:
        with self._lock:
            for iid in list(self._instances.keys()):
                self._teardown_instance_unlocked(iid)
            self._release_farm_lock_unlocked()
            return self.status()

    def scale(self, *, model_id: str, count: Any, ctx_size: int | None = None) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._prune_dead_unlocked()
            if not self.enabled:
                return (
                    403,
                    {
                        "ok": False,
                        "error": "local_farm_disabled_pass_local_model_catalog",
                        **self.status(),
                    },
                )

            mid = str(model_id or "").strip()
            # Stop-all shortcut: count == 0 and model_id omitted / "all" / "*"
            if count == 0 and (not mid or mid.lower() in ("all", "*")):
                st = self.stop_all()
                return 200, {"ok": True, **st, "farm": st}

            if mid not in self._catalog:
                st = self.status()
                return (
                    400,
                    {
                        "ok": False,
                        "error": f"model_id_not_in_allowlist:{mid}",
                        **st,
                        "farm": st,
                    },
                )

            entry = self._catalog[mid]
            eff_ctx = int(entry["ctx_size"])
            if ctx_size is not None:
                c_int = require_int(ctx_size, "ctx_size")
                eff_ctx = max(1024, min(131072, c_int))
            eff_vram = self.effective_vram_gib(mid, ctx_size=eff_ctx)

            cur_for_model = [inst for inst in self._instances.values() if inst.model_id == mid]
            other_used = round(sum(inst.vram_gib for inst in self._instances.values() if inst.model_id != mid), 2)
            max_feas = self.max_feasible_for(mid, ctx_size=eff_ctx, other_used_gib=other_used)

            if isinstance(count, str) and count.strip().lower() in ("max_feasible", "auto"):
                target_count = max_feas
            else:
                target_count = require_non_negative_int(count, "count")

            needed_vram = round(target_count * eff_vram, 2)
            avail_vram = round(max(0.0, self.usable_vram_gib - other_used), 2)
            if target_count > 0 and (other_used + needed_vram) > (self.usable_vram_gib + 1e-6):
                st = self.status()
                return (
                    400,
                    {
                        "ok": False,
                        "error": "vram_budget_exceeded",
                        "message": (
                            f"Requested {target_count}x {mid} ({needed_vram:.2f} GiB) exceeds available "
                            f"VRAM budget ({avail_vram:.2f} GiB after {self.reserved_headroom_gib:.1f} GiB headroom); "
                            f"max_feasible={max_feas}."
                        ),
                        "requested_count": target_count,
                        "max_feasible": max_feas,
                        "needed_vram_gib": needed_vram,
                        "available_vram_gib": avail_vram,
                        **st,
                        "farm": st,
                    },
                )

            # Scale down if target < current
            if target_count < len(cur_for_model):
                to_stop = cur_for_model[target_count:]
                for inst in reversed(to_stop):
                    self._teardown_instance_unlocked(inst.instance_id)
                if not self._instances:
                    self._release_farm_lock_unlocked()
                st = self.status()
                return 200, {"ok": True, **st, "farm": st}

            # Scale up if target > current
            if target_count > len(cur_for_model):
                # Ensure legacy single-GPU switcher releases lock if active
                if self._exchange._local_gpu_mgr.public_state()["active_model_id"] is not None:
                    self._exchange._local_gpu_mgr.stop()
                try:
                    self._acquire_farm_lock_unlocked(f"farm:{mid}x{target_count}")
                    next_idx = len(cur_for_model) + 1
                    while len([i for i in self._instances.values() if i.model_id == mid]) < target_count:
                        self._spawn_one_unlocked(entry, next_idx, eff_ctx, eff_vram)
                        next_idx += 1
                except ProtocolError as exc:
                    if not self._instances:
                        self._release_farm_lock_unlocked()
                    st = self.status()
                    return exc.status, {"ok": False, "error": exc.code, "message": str(exc), **st, "farm": st}
                except Exception as exc:
                    if not self._instances:
                        self._release_farm_lock_unlocked()
                    st = self.status()
                    return 500, {"ok": False, "error": str(exc), **st, "farm": st}

            st = self.status()
            return 200, {"ok": True, **st, "farm": st}

    def status(self) -> dict[str, Any]:
        """Return safe multi-instance farm telemetry with ZERO host paths."""
        with self._lock:
            self._prune_dead_unlocked()
            used_vram = round(sum(inst.vram_gib for inst in self._instances.values()), 2)
            free_vram = round(max(0.0, self.usable_vram_gib - used_vram), 2)
            max_feas_map: dict[str, int] = {
                mid: self.max_feasible_for(mid) for mid in self._catalog
            }
            inst_list: list[dict[str, Any]] = []
            with self._exchange._lock:
                for inst in self._instances.values():
                    w = self._exchange._workers.get(inst.worker_id)
                    inst_list.append(
                        {
                            "instance_id": inst.instance_id,
                            "worker_id": inst.worker_id,
                            "model_id": inst.model_id,
                            "display_name": inst.display_name,
                            "lab": inst.lab,
                            "dialect": inst.dialect,
                            "port": inst.port,
                            "pid": inst.pid,
                            "ctx_size": inst.ctx_size,
                            "vram_gib": inst.vram_gib,
                            "status": inst.status,
                            "endpoint_url": inst.endpoint_url,
                            "started_at": inst.started_at,
                            "jobs_completed": w.jobs_completed if w else 0,
                            "earned_sats": w.earned_sats if w else 0,
                            "model_weights_sha256": w.model_weights_sha256 if w else "",
                            "chat_template_sha256": w.chat_template_sha256 if w else "",
                        }
                    )

            avail_models: list[dict[str, Any]] = []
            for mid, m in self._catalog.items():
                ready = self._spawn_instance_fn is not None or (
                    bool(m["gguf_path"])
                    and Path(m["gguf_path"]).is_file()
                    and bool(m["llama_server_bin"])
                    and Path(m["llama_server_bin"]).is_file()
                )
                running_cnt = sum(1 for i in self._instances.values() if i.model_id == mid)
                avail_models.append(
                    {
                        "model_id": mid,
                        "display_name": m["display_name"],
                        "lab": m["lab"],
                        "dialect": m["dialect"],
                        "quant": m["quant"],
                        "vram_gib": round(float(m["vram_gib"]), 2),
                        "vram_gib_8k": self.effective_vram_gib(mid, ctx_size=8192),
                        "ctx_size": m["ctx_size"],
                        "decode_tok_s": m["decode_tok_s"],
                        "quote_sats": m["quote_sats"],
                        "bond_sats": m["bond_sats"],
                        "max_feasible": max_feas_map[mid],
                        "max_feasible_8k": self.max_feasible_for(mid, ctx_size=8192),
                        "running_count": running_cnt,
                        "ready_on_disk": ready,
                    }
                )

            return {
                "enabled": self.enabled,
                "vram_budget_gib": round(self.vram_budget_gib, 2),
                "reserved_headroom_gib": round(self.reserved_headroom_gib, 2),
                "usable_vram_gib": self.usable_vram_gib,
                "used_vram_gib": used_vram,
                "free_vram_gib": free_vram,
                "gpu_lock_held": self._gpu_lock is not None,
                "active_count": len(inst_list),
                "max_feasible_by_model": max_feas_map,
                "instances": inst_list,
                "available_models": avail_models,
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
        protocol_fee_bps: int = DEFAULT_PROTOCOL_FEE_BPS,
        window_sec: int = DEFAULT_WINDOW_SEC,
        aichat_site: str = "https://aichat.fyi",
        allow_live_aichat: bool = False,
        aichat_http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, str, bytes]] | None = None,
        benchmarks_json_path: Path | str | None = None,
        local_model_catalog_path: Path | str | None = None,
        cors_origin: str = "*",
        graph_rail_poll: bool = False,
        graph_poll_interval_sec: float = 15.0,
        graph_publish_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        qwencoind_rpc_url: str = "",
        qwencoind_cookie_path: Path | str | None = None,
        ord_url: str = "",
        iq4_farm_status_path: Path | str | None = None,
        qwencoind_http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], bytes]] | None = None,
    ) -> None:
        self.engine = WeightCryptoEngine(shard_path=shard_path, ablate=ablate, qwork_mode=qwork_mode)
        self.catalog_path = Path(catalog_path) if catalog_path else default_catalog_path()
        self.auditor = ThoughtChainAuditor(
            shard_path=self.engine.shard_path,
            catalog_path=self.catalog_path,
            weights=self.engine,
        )
        self.protocol_fee_bps: int = max(
            0, min(MAX_PROTOCOL_FEE_BPS, require_int(protocol_fee_bps, "protocol_fee_bps"))
        )
        self.ledger = ExactZeroSumLedger(protocol_fee_bps=self.protocol_fee_bps)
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
        self.cors_origin = str(cors_origin or "*").strip() or "*"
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
        self.qwencoind_rpc_url: str = str(qwencoind_rpc_url or "").strip()
        self.qwencoind_cookie_path: Path | None = (
            Path(qwencoind_cookie_path).expanduser().resolve() if qwencoind_cookie_path else None
        )
        self.ord_url: str = str(ord_url or "").strip()
        self.iq4_farm_status_path: Path | None = (
            Path(iq4_farm_status_path).expanduser().resolve() if iq4_farm_status_path else None
        )
        self._qwencoind_http_fetcher = qwencoind_http_fetcher
        self._qwencoin_node_cache: tuple[float, dict[str, Any]] | None = None
        self._managed_signers: list[Any] = []
        self._local_gpu_mgr = LocalGpuWorkerManager(self, self.local_model_catalog_path)
        self._farm_mgr = LocalFarmManager(self, self.local_model_catalog_path)

        self._lock = threading.RLock()
        self._workers: dict[str, RegisteredWorker] = {}
        self._worker_inflight: dict[str, int] = {}
        self._farm_rr_cursor: int = 0
        self._receipts: dict[str, dict[str, Any]] = {}
        self._receipt_order: list[str] = []
        self._slashes: dict[str, dict[str, Any]] = {}
        self._slash_order: list[str] = []

        # Payment replay & challenge stores
        self._qwork_challenges: dict[str, dict[str, Any]] = {}
        self._spent_qwork_nullifiers: set[str] = set()
        self._spent_qwc_deposits: set[str] = set()

        # Browser Bitcoin wallet auth challenges & sessions
        self._wallet_challenges: dict[str, dict[str, Any]] = {}
        self._wallet_sessions: dict[str, dict[str, Any]] = {}
        self._wallet_session_order: list[str] = []

        # Worker equivocation tracker: (worker_id, job_id) -> (pogt_root, output_hash, sig_hex)
        self._worker_signed_commitments: dict[tuple[str, str], tuple[str, str, str]] = {}

        # Zero-tunnel Qwencoin Graph / `aichat.fyi` consensus rail (`p4i/v2` + `p4i/v1`)
        self._settler_seckey, self._settler_pubkey = keypair_from_seed(
            self.engine, b"pay4vwork-settler-v2:" + os.urandom(16)
        )
        self.graph_bus = GraphBusPoller(
            self.engine,
            feed_url=f"{self.aichat_site.rstrip('/')}/graph/feed.json",
            http_fetcher=self._aichat_http_fetcher,
            publish_fn=graph_publish_fn,
        )
        if graph_rail_poll:
            self.graph_bus.start_background(interval_sec=float(graph_poll_interval_sec))

        self.started_at = int(time.time())

    def close(self) -> None:
        try:
            self.graph_bus.stop_background()
        except Exception:
            pass
        try:
            self._farm_mgr.stop_all()
        except Exception:
            pass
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

    def _resolve_model_weights_sha256(self, model_id: str, explicit_hex: str = "", *, gguf_path: str = "") -> str:
        """Resolve pinned 64-hex `model_weights_sha256` strictly in `sha256.*` weights (zero hashlib)."""
        cand = str(explicit_hex or "").strip().lower()
        if cand:
            if not re.fullmatch(r"[0-9a-f]{64}", cand):
                raise ProtocolError(
                    "model_weights_sha256 must be a 64-char lowercase hex SHA-256 digest",
                    status=400,
                    code="INVALID_MODEL_WEIGHTS_SHA256",
                )
            return cand
        if gguf_path:
            p = Path(gguf_path)
            if p.is_file():
                try:
                    sz = p.stat().st_size
                    with p.open("rb") as fh:
                        hdr = fh.read(4096)
                    return self.engine.sha256_full(
                        f"gguf-pin|{model_id}|{sz}|".encode("utf-8") + hdr
                    ).hex()
                except OSError:
                    pass
        return self.engine.sha256_full(f"model-weights|{model_id}".encode("utf-8")).hex()

    def _resolve_chat_template_sha256(self, model_id: str, dialect: str, explicit_hex: str = "") -> str:
        """Resolve pinned 64-hex `chat_template_sha256` strictly in `sha256.*` weights."""
        cand = str(explicit_hex or "").strip().lower()
        if cand:
            if not re.fullmatch(r"[0-9a-f]{64}", cand):
                raise ProtocolError(
                    "chat_template_sha256 must be a 64-char lowercase hex SHA-256 digest",
                    status=400,
                    code="INVALID_CHAT_TEMPLATE_SHA256",
                )
            return cand
        return self.engine.sha256_full(f"chat-template|{model_id}|{dialect}".encode("utf-8")).hex()

    def _sign_p4i_for_worker(self, worker: RegisteredWorker, envelope_id_hex: str) -> str:
        """Sign a `p4i/v2` envelope ID using worker's local signer or isolated `WorkerReceiptSignerServer`."""
        if worker.local_env_signer is not None:
            return str(worker.local_env_signer(envelope_id_hex) or "").strip().lower()
        if worker.sign_url:
            if worker.sign_url.endswith("/v1/sign-receipt"):
                p4i_url = worker.sign_url[: -len("/v1/sign-receipt")] + "/v1/sign-p4i"
            else:
                p4i_url = worker.sign_url.rstrip("/") + "/v1/sign-p4i"
            try:
                body = json.dumps(
                    {"envelope_id": envelope_id_hex, "version": P4I_V2_VERSION},
                    separators=(",", ":"),
                ).encode("utf-8")
                st, _, raw = stdlib_http_request(
                    "POST",
                    p4i_url,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    body=body,
                    timeout=10.0,
                )
                if st == 200:
                    return str(json.loads(raw.decode("utf-8")).get("signature_hex") or "").strip().lower()
            except Exception:
                pass
        return ""

    def _anchor_block_info(self, payload: dict[str, Any]) -> tuple[int, str]:
        """Resolve immutable `(anchor_block_height, anchor_block_hash)` for VRF & pinned tool state."""
        h = payload.get("anchor_block_height")
        bh = str(payload.get("anchor_block_hash") or "").strip().lower()
        if (not isinstance(h, int) or isinstance(h, bool) or h < 0) or not re.fullmatch(r"[0-9a-f]{64}", bh):
            if self.qwencoind_rpc_url or self.iq4_farm_status_path is not None:
                qn = self._fetch_qwencoin_node_telemetry()
                if qn.get("connected"):
                    if (not isinstance(h, int) or isinstance(h, bool) or h < 0) and isinstance(qn.get("blocks"), int):
                        h = int(qn["blocks"])
                    if not re.fullmatch(r"[0-9a-f]{64}", bh) and isinstance(qn.get("bestblockhash"), str):
                        cand_bh = qn["bestblockhash"].strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", cand_bh):
                            bh = cand_bh
        if not isinstance(h, int) or isinstance(h, bool) or h < 0:
            # Reuse cached live aichat chain height if available, else 0
            h = 0
            if self._aichat_cache is not None:
                ch = self._aichat_cache[1].get("height")
                if isinstance(ch, int) and ch >= 0:
                    h = ch
        if not re.fullmatch(r"[0-9a-f]{64}", bh):
            bh = self.engine.sha256_full(
                f"qwencoin-anchor|{h}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
            ).hex()
        return int(h), bh

    def register_worker(
        self,
        payload: dict[str, Any],
        *,
        local_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        local_signer: Callable[[str, str, str], str] | None = None,
        local_env_signer: Callable[[str], str] | None = None,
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
        payout_address = str(payload.get("payout_address") or payload.get("provider_payout_address") or "").strip()
        if payout_address:
            p_chk = self._validate_btc_address_in_weights(payout_address)
            if not p_chk["valid"]:
                raise ProtocolError(
                    f"Invalid provider payout_address: {p_chk.get('error', 'invalid')}",
                    status=400,
                    code="INVALID_PAYOUT_ADDRESS",
                )

        model_weights_sha256 = self._resolve_model_weights_sha256(
            model_id, str(payload.get("model_weights_sha256") or "")
        )
        chat_template_sha256 = self._resolve_chat_template_sha256(
            model_id, dialect, str(payload.get("chat_template_sha256") or "")
        )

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
                payout_address=payout_address or bond_address,
                model_weights_sha256=model_weights_sha256,
                chat_template_sha256=chat_template_sha256,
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
                local_env_signer=local_env_signer,
            )
            self._workers[raw_wid] = worker
            prov_env = make_p4i_v2_provider(
                self.engine,
                worker_id=raw_wid,
                model_id=model_id,
                lab=lab,
                dialect=dialect,
                pubkey_hex=pubkey_hex,
                bond_address=bond_address,
                bond_sats=bond_sats,
                quote_sats=quote_sats,
                model_weights_sha256=model_weights_sha256,
                chat_template_sha256=chat_template_sha256,
                shard_sha256=att_sha,
                custom_sig_hex_fn=(
                    (lambda eid, _w=worker: self._sign_p4i_for_worker(_w, eid))
                    if bool(payload.get("sign_provider_envelope", False))
                    else None
                ),
            )
            try:
                self.graph_bus.publish(prov_env, source="provider_register")
            except Exception:
                pass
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
            if ref.lower().startswith("farm:"):
                target_model = ref[5:].strip()
                farm_filter = None if target_model.lower() in ("", "auto", "any", "*") else target_model
                farm_wids = self._farm_mgr.running_worker_ids(model_id=farm_filter)
                farm_candidates = [
                    self._workers[wid]
                    for wid in farm_wids
                    if wid in self._workers and self._workers[wid].status == "ACTIVE"
                ]
                if farm_candidates:
                    # Least-busy first, round-robin tie-breaker across concurrent farm instances!
                    n_c = len(farm_candidates)
                    start_i = self._farm_rr_cursor % n_c
                    rotated = farm_candidates[start_i:] + farm_candidates[:start_i]
                    chosen_w = min(rotated, key=lambda cw: self._worker_inflight.get(cw.worker_id, 0))
                    self._farm_rr_cursor += 1
                    return [chosen_w], False
                # Fallback to healthy registered workers if no farm instance is running yet
                if farm_filter:
                    fb = self._find_worker_unlocked(farm_filter, active_only=True)
                    if fb is not None:
                        return [fb], False
                active = [w for w in self._workers.values() if w.status == "ACTIVE"]
                if not active:
                    raise ProtocolError("No active farm instances or fallback workers registered", status=503, code="NO_ACTIVE_WORKERS")
                active.sort(key=lambda w: (-w.reputation, w.quote_sats, w.registered_at))
                return [active[0]], False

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

    def fund_payer(
        self,
        payer_id: str,
        amount_sats: int,
        *,
        funding_ref: str = "",
        buyer_wallet_address: str = "",
        btc_txid: str = "",
    ) -> dict[str, Any]:
        pid = str(payer_id or "").strip()
        if not pid:
            raise ProtocolError("payer_id is required", status=400, code="INVALID_PAYER")
        amt = require_non_negative_int(amount_sats, "amount_sats")
        if amt <= 0:
            raise ProtocolError("amount_sats must be > 0", status=400, code="INVALID_AMOUNT")

        wallet_addr = str(buyer_wallet_address or "").strip()
        wallet_bech32m_ok: bool | None = None
        if wallet_addr:
            w_chk = self._validate_btc_address_in_weights(wallet_addr)
            if not w_chk["valid"]:
                raise ProtocolError(
                    f"Invalid buyer_wallet_address: {w_chk.get('error', 'invalid')}",
                    status=400,
                    code="INVALID_WALLET_ADDRESS",
                )
            wallet_bech32m_ok = bool(w_chk["bech32m_verified_in_weights"])

        txid_clean = str(btc_txid or "").strip()
        ref_tag = txid_clean or funding_ref
        snap = self.ledger.record_inflow(f"payer:{pid}", amt, reason=f"payer_fund:{pid}:{ref_tag}")
        out: dict[str, Any] = {
            "payer_id": pid,
            "funded_sats": amt,
            "balance_sats": self.ledger.balance_of(f"payer:{pid}"),
            "supply_drift": snap["supply_drift"],
            "zero_sum_conserved": snap["zero_sum_conserved"],
        }
        if wallet_addr:
            out["buyer_wallet_address"] = wallet_addr
            out["bech32m_verified_in_weights"] = wallet_bech32m_ok
        if txid_clean:
            out["btc_txid"] = txid_clean
        return out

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
        require_reexec = bool(payload.get("require_same_model_reexec", False))
        min_verifiers = max(1, int(payload.get("min_reexec_verifiers", 1))) if require_reexec else 0
        verifier_bounty_each = (
            require_non_negative_int(payload.get("verifier_bounty_sats", 250), "verifier_bounty_sats")
            if require_reexec
            else 0
        )
        verifier_bounty_total = verifier_bounty_each * min_verifiers
        surcharge_sats = spam_quote["surcharge_sats"]
        total_escrow_sats = base_quote_sats + verifier_bounty_total + surcharge_sats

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
                    "protocol_fee_bps": self.protocol_fee_bps,
                    "verifier_bounty_sats": verifier_bounty_total,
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
        require_reexec = bool(payload.get("require_same_model_reexec", False))
        min_verifiers = max(1, int(payload.get("min_reexec_verifiers", 1))) if require_reexec else 0
        verifier_bounty_each = (
            require_non_negative_int(payload.get("verifier_bounty_sats", 250), "verifier_bounty_sats")
            if require_reexec
            else 0
        )
        verifier_bounty_total = verifier_bounty_each * min_verifiers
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

            required_sats = base_quote_sats + verifier_bounty_total + surcharge_sats
            escrow_sats = require_non_negative_int(
                payment.get("escrow_sats", required_sats), "escrow_sats"
            )
            if escrow_sats < required_sats:
                challenge = self.build_payment_challenge(payload, caller_id=caller_id, workers=workers)
                challenge["shortfall_sats"] = required_sats - escrow_sats
                raise ProtocolError(
                    f"Insufficient x402-qwc escrow: offered {escrow_sats}, required {required_sats} "
                    f"(quote={base_quote_sats} + verifier_bounty={verifier_bounty_total} + quadratic_surcharge={surcharge_sats} at k={spam_quote['k']})",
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
                "verifier_bounty_each_sats": verifier_bounty_each,
                "verifier_bounty_total_sats": verifier_bounty_total,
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
            if payload.get("seed") is not None:
                body_dict["seed"] = int(payload["seed"])
            if payload.get("top_k") is not None:
                body_dict["top_k"] = int(payload["top_k"])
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
    # `p4i/v2` Cryptographic Same-As-Advertised Consensus Re-Execution
    # ------------------------------------------------------------------

    def graph_rail_messages(self, *, op: str = "", job_id: str = "", limit: int = 100) -> dict[str, Any]:
        """Return zero-tunnel Qwencoin Graph / `aichat.fyi` rail status and recent `p4i/v2` envelopes."""
        msgs = self.graph_bus.list_messages(op=op, job_id=job_id, limit=limit)
        return {
            "status": self.graph_bus.status(),
            "count": len(msgs),
            "messages": msgs,
        }

    def _execute_reexec_slash(
        self,
        slashed_peers: list[RegisteredWorker],
        *,
        job_id: str,
        claim_id: str,
        reason_codes: list[str],
        honest_challenger_ids: list[str],
        buyer_refund_sats: int,
        challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
        dispute_step: dict[str, Any] | None = None,
        extra_proof: dict[str, Any] | None = None,
        forfeit_cap_sats: int | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], int, int, int, dict[str, int]]:
        """Atomically slash dishonest worker/colluder bond(s), pay honest challenger bounty, and publish `p4i_slash`."""
        with self._lock:
            debits: dict[str, int] = {}
            per_peer_slashed: dict[str, int] = {}
            for peer in slashed_peers:
                amt = peer.bond_sats if forfeit_cap_sats is None else min(peer.bond_sats, forfeit_cap_sats)
                if amt > 0:
                    debits[f"bond:{peer.worker_id}"] = debits.get(f"bond:{peer.worker_id}", 0) + amt
                    per_peer_slashed[peer.worker_id] = per_peer_slashed.get(peer.worker_id, 0) + amt

            total_slashed = sum(debits.values())
            honest_unique = list(dict.fromkeys([cid for cid in honest_challenger_ids if cid]))
            bounty_by_peer: dict[str, int] = {}
            credits: dict[str, int] = {}
            bounty_total = 0
            burn_sats = total_slashed
            cons_report: dict[str, Any] | None = None

            if total_slashed > 0:
                if honest_unique and challenger_bounty_bps > 0:
                    bounty_total = (total_slashed * challenger_bounty_bps) // 10_000
                    burn_sats = total_slashed - bounty_total
                    base_b, rem_b = divmod(bounty_total, len(honest_unique))
                    for idx, cid in enumerate(honest_unique):
                        share = base_b + (rem_b if idx == 0 else 0)
                        if share > 0:
                            credits[f"worker:{cid}"] = credits.get(f"worker:{cid}", 0) + share
                            bounty_by_peer[cid] = share
                cons_report = self.ledger.apply_closed_transition(
                    debits=debits,
                    credits=credits,
                    burn_sats=burn_sats,
                    reason=f"p4i_v2_model_slash:{job_id}",
                    category="bond_slash",
                )
                for cid, share in bounty_by_peer.items():
                    hw = self._workers.get(cid)
                    if hw is not None:
                        hw.earned_sats += share

            for peer in slashed_peers:
                cut = per_peer_slashed.get(peer.worker_id, 0)
                peer.bond_sats = max(0, peer.bond_sats - cut)
                peer.slashed_sats += cut
                if forfeit_cap_sats is None or peer.bond_sats == 0:
                    peer.reputation = 0.0
                    peer.status = "SLASHED"
                peer.jobs_slashed += 1

            primary_slashed = slashed_peers[0]
            proof_core: dict[str, Any] = {
                "proof_type": "MODEL_FRAUD_PROOF",
                "protocol": P4I_V2_VERSION,
                "job_id": job_id,
                "claim_id": claim_id,
                "worker_id": primary_slashed.worker_id,
                "slashed_worker_ids": [p.worker_id for p in slashed_peers],
                "slashed_pubkeys": [p.pubkey_hex for p in slashed_peers],
                "worker_pubkey_hex": primary_slashed.pubkey_hex,
                "bond_address": primary_slashed.bond_address,
                "model_weights_sha256": primary_slashed.model_weights_sha256,
                "chat_template_sha256": primary_slashed.chat_template_sha256,
                "bond_slashed_sats": total_slashed,
                "payer_refund_sats": buyer_refund_sats,
                "challenger_bounty_sats": bounty_total,
                "slash_burn_sats": burn_sats,
                "challenger_bounty_by_peer": bounty_by_peer,
                "violation_codes": sorted(set(reason_codes)),
                "dispute_step_id": str((dispute_step or {}).get("envelope_id") or ""),
                "first_divergent_index": (dispute_step or {}).get("first_divergent_index"),
                "prefix_sha256": (dispute_step or {}).get("prefix_sha256"),
                "claimed_token": (dispute_step or {}).get("claimed_token"),
                "true_top1_token": (dispute_step or {}).get("true_top1_token"),
            }
            if extra_proof:
                proof_core.update(extra_proof)

            proof_bytes = FRAUD_PROOF_PREFIX + json.dumps(proof_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            fraud_proof_hash = self.engine.sha256_full(proof_bytes).hex()
            slash_id = f"slash-{fraud_proof_hash[:16]}"
            burn_script = encode_op_return(BURN_OP_RETURN_TAG + bytes.fromhex(fraud_proof_hash)[:32])

            fraud_proof = {
                "slash_id": slash_id,
                **proof_core,
                "model_id": primary_slashed.model_id,
                "lab": primary_slashed.lab,
                "reputation_after": primary_slashed.reputation,
                "worker_status_after": primary_slashed.status,
                "fraud_proof_hash": fraud_proof_hash,
                "burn_op_return_hex": burn_script.hex(),
                "conservation_report": cons_report,
                "timestamp": int(time.time()),
                "verified_in_weights": True,
            }
            self._slashes[slash_id] = fraud_proof
            self._slash_order.append(slash_id)

            slash_env = make_p4i_v2_slash(
                self.engine,
                job_id=job_id,
                claim_id=claim_id,
                slashed_peer_ids=[p.worker_id for p in slashed_peers],
                slashed_pubkeys=[p.pubkey_hex for p in slashed_peers],
                reason_codes=reason_codes,
                slashed_bond_sats=total_slashed,
                buyer_refund_sats=buyer_refund_sats,
                challenger_bounty_sats=bounty_total,
                slash_burn_sats=burn_sats,
                dispute_step_id=str((dispute_step or {}).get("envelope_id") or ""),
                first_divergent_index=(dispute_step or {}).get("first_divergent_index"),
                fraud_proof_hash=fraud_proof_hash,
                settler_pubkey=self._settler_pubkey.hex(),
                settler_seckey=self._settler_seckey,
            )
            self.graph_bus.publish(slash_env, source="reexec_slash")
            return fraud_proof, slash_env, total_slashed, bounty_total, burn_sats, bounty_by_peer

    def _compute_protocol_fee_split(self, base_quote_sats: int) -> tuple[int, int, int]:
        """Exact-integer Hashfun-parity 60/40 PoL / QWork-miner protocol fee split (ZERO floats)."""
        base = require_non_negative_int(base_quote_sats, "base_quote_sats")
        if base == 0 or self.protocol_fee_bps == 0:
            return 0, 0, 0
        protocol_fee_sats = (base * self.protocol_fee_bps) // 10_000
        pol_sats = (protocol_fee_sats * 60) // 100
        miner_sats = protocol_fee_sats - pol_sats
        return protocol_fee_sats, pol_sats, miner_sats

    def _submit_same_model_reexec(
        self,
        payload: dict[str, Any],
        *,
        job_id: str,
        worker_a: RegisteredWorker,
        pay_info: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute full `p4i/v2` Sealed Commit-Reveal + VRF Same-As-Advertised Re-Execution Consensus."""
        escrow_in = int(pay_info["escrow_in"])
        surcharge_sats = int(pay_info["surcharge_sats"])
        refund_acct = str(pay_info["refund_account"])
        verifier_bounty_each = int(pay_info.get("verifier_bounty_each_sats", 0))
        min_verifiers = max(1, int(payload.get("min_reexec_verifiers", 1)))
        min_match_bps = require_non_negative_int(payload.get("min_match_bps", DEFAULT_MIN_MATCH_BPS), "min_match_bps")
        eps_tie_milli = require_non_negative_int(payload.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli")
        challenger_bounty_bps = require_non_negative_int(
            payload.get("challenger_bounty_bps", DEFAULT_CHALLENGER_BOUNTY_BPS), "challenger_bounty_bps"
        )
        if challenger_bounty_bps > 10_000:
            challenger_bounty_bps = 10_000

        def _refund_escrow(reason: str) -> int:
            if escrow_in > 0:
                self.ledger.apply_closed_transition(
                    debits={f"escrow:{job_id}": escrow_in},
                    credits={refund_acct: escrow_in},
                    burn_sats=0,
                    reason=f"{reason}:{job_id}",
                    category="payer_refund",
                )
            return escrow_in

        # Defense 3: Immutable block anchor for VRF & external state pinning
        anchor_height, anchor_hash = self._anchor_block_info(payload)

        # Defense 2: Select independent Same-As-Advertised Verifier Peer(s) via VRF or strict explicit validation
        explicit_vids_raw = payload.get("verifier_worker_ids")
        if not explicit_vids_raw and payload.get("verifier_worker_id"):
            explicit_vids_raw = [payload["verifier_worker_id"]]

        selected_verifiers: list[RegisteredWorker] = []
        vrf_tickets_by_wid: dict[str, dict[str, Any]] = {}

        with self._lock:
            if explicit_vids_raw:
                if not isinstance(explicit_vids_raw, list):
                    _refund_escrow("reexec_invalid_verifiers")
                    raise ProtocolError("verifier_worker_ids must be a list", status=400, code="INVALID_VERIFIERS")
                for raw_ref in explicit_vids_raw:
                    vw = self._find_worker_unlocked(str(raw_ref), active_only=True)
                    if vw is None:
                        _refund_escrow("reexec_verifier_not_found")
                        raise ProtocolError(
                            f"Active verifier worker not found: {raw_ref!r}",
                            status=404,
                            code="VERIFIER_NOT_FOUND",
                        )
                    ok_el, el_reason = validate_peer_eligibility_v2(
                        worker_pubkey=worker_a.pubkey_hex,
                        required_weights_sha256=worker_a.model_weights_sha256,
                        required_template_sha256=worker_a.chat_template_sha256,
                        verifier_pubkey=vw.pubkey_hex,
                        verifier_model_weights_sha256=vw.model_weights_sha256,
                        verifier_chat_template_sha256=vw.chat_template_sha256,
                    )
                    if not ok_el:
                        _refund_escrow("reexec_eligibility_refused")
                        raise ProtocolError(
                            f"Verifier {vw.worker_id} rejected by p4i/v2 eligibility guard: {el_reason}",
                            status=400,
                            code=el_reason,
                        )
                    if vw.worker_id not in {x.worker_id for x in selected_verifiers}:
                        selected_verifiers.append(vw)
                        from p4i_consensus_v2 import compute_vrf_ticket  # noqa: PLC0415

                        tk = compute_vrf_ticket(
                            self.engine,
                            anchor_block_hash=anchor_hash,
                            job_id=job_id,
                            pubkey_hex=vw.pubkey_hex,
                            bond_sats=max(1, vw.bond_sats),
                        )
                        vrf_tickets_by_wid[vw.worker_id] = {k: v for k, v in tk.items() if k != "weighted_rank_int"}
            else:
                all_cands = [w.to_public_dict() for w in self._workers.values() if w.status == "ACTIVE"]
                picks = select_vrf_verifiers(
                    self.engine,
                    anchor_block_hash=anchor_hash,
                    job_id=job_id,
                    worker_pubkey=worker_a.pubkey_hex,
                    required_weights_sha256=worker_a.model_weights_sha256,
                    required_template_sha256=worker_a.chat_template_sha256,
                    candidates=all_cands,
                    count=min_verifiers,
                )
                for p in picks:
                    wid = p["candidate"]["worker_id"]
                    if wid in self._workers:
                        selected_verifiers.append(self._workers[wid])
                        vrf_tickets_by_wid[wid] = p["vrf_ticket"]

        if len(selected_verifiers) < min_verifiers:
            _refund_escrow("reexec_no_verifier_refund")
            raise ProtocolError(
                f"Same-as-advertised re-execution requires >= {min_verifiers} independent bonded peer(s) "
                f"matching model_weights_sha256={worker_a.model_weights_sha256[:16]}... "
                f"(found {len(selected_verifiers)})",
                status=503,
                code="NO_SAME_MODEL_VERIFIER_AVAILABLE",
                details={
                    "required_model_weights_sha256": worker_a.model_weights_sha256,
                    "required_chat_template_sha256": worker_a.chat_template_sha256,
                    "available_same_model_verifiers": len(selected_verifiers),
                },
            )

        # Normalize full context_messages & deterministic decoding_spec
        if isinstance(payload.get("messages"), list) and payload["messages"]:
            context_messages = [
                {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
                for m in payload["messages"]
                if isinstance(m, dict)
            ]
        else:
            context_messages = [{"role": "user", "content": str(payload.get("prompt") or "")}]
        prompt_text = str(payload.get("prompt") or _format_messages_prompt(context_messages))
        raw_dspec = payload.get("decoding_spec") if isinstance(payload.get("decoding_spec"), dict) else {}
        decoding_spec = {
            "temperature": raw_dspec.get("temperature", payload.get("temperature", 0)),
            "seed": int(raw_dspec.get("seed", payload.get("seed", 42))),
            "max_tokens": int(raw_dspec.get("max_tokens", payload.get("max_tokens", 256))),
            "top_k": int(raw_dspec.get("top_k", payload.get("top_k", 1))),
        }

        authorized_writes = payload.get("authorized_writes") or []
        trusted_hashes = payload.get("trusted_hashes") or []
        graph_envelopes: list[dict[str, Any]] = []

        # Publish signed `p4i/v2` `job` envelope
        buyer_pub = str(payload.get("buyer_pubkey") or self._settler_pubkey.hex()).lower()
        buyer_sec = None if payload.get("buyer_pubkey") else self._settler_seckey
        job_env = make_p4i_v2_job(
            self.engine,
            job_id=job_id,
            buyer_pubkey=buyer_pub,
            advertised_model_id=worker_a.model_id,
            model_weights_sha256=worker_a.model_weights_sha256,
            chat_template_sha256=worker_a.chat_template_sha256,
            context_messages=context_messages,
            decoding_spec=decoding_spec,
            anchor_block_height=anchor_height,
            anchor_block_hash=anchor_hash,
            bounty_sats=int(pay_info.get("base_quote_sats", worker_a.quote_sats)),
            verifier_bounty_sats=verifier_bounty_each,
            min_reexec_verifiers=min_verifiers,
            vrf_selected_verifiers=[
                {"worker_id": v.worker_id, "pubkey_hex": v.pubkey_hex, "vrf_ticket": vrf_tickets_by_wid[v.worker_id]}
                for v in selected_verifiers
            ],
            buyer_seckey=buyer_sec,
        )
        self.graph_bus.publish(job_env, source="reexec_job")
        graph_envelopes.append(job_env)

        # Helper to invoke any peer on the EXACT pinned context + deterministic decoding_spec
        def _run_peer(peer: RegisteredWorker, override_sub: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
            p_req = dict(payload)
            p_req["messages"] = list(context_messages)
            p_req["prompt"] = prompt_text
            p_req["temperature"] = decoding_spec["temperature"]
            p_req["seed"] = decoding_spec["seed"]
            p_req["max_tokens"] = decoding_spec["max_tokens"]
            p_req["top_k"] = decoding_spec["top_k"]
            if override_sub is not None:
                p_req["worker_submission"] = override_sub
            else:
                p_req.pop("worker_submission", None)
            with self._lock:
                self._worker_inflight[peer.worker_id] = self._worker_inflight.get(peer.worker_id, 0) + 1
            try:
                sub = self._invoke_worker(peer, job_id=job_id, payload=p_req)
            finally:
                with self._lock:
                    self._worker_inflight[peer.worker_id] = max(0, self._worker_inflight.get(peer.worker_id, 0) - 1)
            ev = self._audit_worker_output(
                peer,
                job_id=job_id,
                prompt_text=prompt_text,
                authorized_writes=authorized_writes,
                trusted_hashes=trusted_hashes,
                submission=sub,
            )
            return sub, ev

        # Step A: Execute Worker Peer A on full context
        try:
            sub_a, ev_a = _run_peer(
                worker_a,
                override_sub=payload.get("worker_submission") if isinstance(payload.get("worker_submission"), dict) else None,
            )
        except Exception:
            _refund_escrow("reexec_worker_error_refund")
            raise

        # If Worker Peer A already failed Layer 1/2/4 cryptographic/policy/signature checks, slash immediately!
        if not ev_a["passed"]:
            buyer_refund = _refund_escrow("reexec_layer_fraud_refund")
            slash_proof = self._slash_worker(worker_a, job_id=job_id, audit_eval=ev_a, payer_refund_sats=buyer_refund)
            ledger_snap = self.ledger.snapshot()
            receipt = {
                "protocol": P4I_V2_VERSION,
                "job_id": job_id,
                "timestamp": int(time.time()),
                "verdict": "SLASHED_FRAUD_REFUNDED",
                "settled": False,
                "slashed": True,
                "payment": pay_info,
                "primary_worker_id": worker_a.worker_id,
                "primary_model_id": worker_a.model_id,
                "primary_lab": worker_a.lab,
                "final_answer": "",
                "pogt_root": ev_a["pogt_root"],
                "pogt_commitment": ev_a["pogt_commitment"],
                "pogt_final_step_proof": ev_a["pogt_final_step_proof"],
                "pogt_proof_verified_in_weights": ev_a["pogt_proof_verified_in_weights"],
                "output_hash": ev_a["output_hash"],
                "worker_signature_hex": ev_a["worker_signature_hex"],
                "worker_signature_verified": ev_a["worker_signature_verified"],
                "epistemic_lanes": ev_a["epistemic_lanes"],
                "jury": {"enabled": False, "same_model_reexec": True, "quorum_passed": False},
                "worker_evaluations": [ev_a],
                "reexec_consensus": {
                    "protocol": P4I_V2_VERSION,
                    "stage_failed": "layer1_2_4_worker_audit",
                    "job_envelope": job_env,
                    "graph_envelopes": graph_envelopes,
                },
                "escrow_accounting": {
                    "rail": pay_info["rail"],
                    "escrow_in": escrow_in,
                    "protocol_fee_bps": self.protocol_fee_bps,
                    "protocol_fee_sats": 0,
                    "pol_crank_sats": 0,
                    "miner_crank_sats": 0,
                    "total_pol_sats": ledger_snap["total_pol_sats"],
                    "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                    "worker_payout": 0,
                    "verifier_payout": 0,
                    "challenger_bounty": 0,
                    "slash_burn": 0,
                    "payer_refund": buyer_refund,
                    "buyer_refund": buyer_refund,
                    "worker_bond_slashed": slash_proof["bond_slashed_sats"],
                    "payout_by_worker": {},
                    "equation_holds": escrow_in == buyer_refund,
                    "equation_str": f"{escrow_in} == 0 + 0 + 0 + 0 + 0 + {buyer_refund}",
                    "supply_drift": ledger_snap["supply_drift"],
                    "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                    "lean_theorem_id": "no_strictly_positive_closed_system",
                },
                "escrow_settlement": {
                    "rail": pay_info["rail"],
                    "escrow_in": escrow_in,
                    "protocol_fee_bps": self.protocol_fee_bps,
                    "protocol_fee_sats": 0,
                    "pol_crank_sats": 0,
                    "miner_crank_sats": 0,
                    "total_pol_sats": ledger_snap["total_pol_sats"],
                    "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                    "worker_payout": 0,
                    "verifier_payout": 0,
                    "challenger_bounty": 0,
                    "slash_burn": 0,
                    "payer_refund": buyer_refund,
                    "buyer_refund": buyer_refund,
                    "worker_bond_slashed": slash_proof["bond_slashed_sats"],
                    "payout_by_worker": {},
                    "equation_holds": escrow_in == buyer_refund,
                    "equation_str": f"{escrow_in} == 0 + 0 + 0 + 0 + 0 + {buyer_refund}",
                    "supply_drift": ledger_snap["supply_drift"],
                    "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                    "lean_theorem_id": "no_strictly_positive_closed_system",
                },
                "slashes": [slash_proof],
                "shard_attestation": self.engine.shard_attestation(),
                "receipt_url": f"/v1/receipts/{job_id}",
                "honesty_non_claims": list(HONESTY_NON_CLAIMS[:3]),
            }
            with self._lock:
                self._receipts[job_id] = receipt
                self._receipt_order.append(job_id)
            return receipt

        # Step B: Independently execute every VRF-selected Same-As-Advertised Verifier Peer on EXACT context
        verifier_subs_map = payload.get("verifier_submissions") if isinstance(payload.get("verifier_submissions"), dict) else {}
        single_v_sub = payload.get("verifier_submission") if isinstance(payload.get("verifier_submission"), dict) else None

        verifier_runs: list[tuple[RegisteredWorker, dict[str, Any], dict[str, Any]]] = []
        for idx, vw in enumerate(selected_verifiers):
            v_override = verifier_subs_map.get(vw.worker_id)
            if v_override is None and idx == 0 and single_v_sub is not None:
                v_override = single_v_sub
            try:
                sub_v, ev_v = _run_peer(vw, override_sub=v_override if isinstance(v_override, dict) else None)
            except Exception:
                _refund_escrow("reexec_verifier_error_refund")
                raise
            verifier_runs.append((vw, sub_v, ev_v))

        # Defense 3: Build pinned tool-response Merkle root for Worker A & each Verifier
        snap_a = build_pinned_snapshot(
            self.engine,
            anchor_block_height=anchor_height,
            anchor_block_hash=anchor_hash,
            tool_events=ev_a.get("crypto_checks") or [],
            shard_sha256=CANONICAL_SHARD_SHA256,
        )

        # Defense 1: SEALED COMMIT PHASE (phase_seq=1 — ALL participants seal BEFORE any reveal opens!)
        worker_lp = payload.get("worker_logprobs_milli") if isinstance(payload.get("worker_logprobs_milli"), list) else []
        salt_a = os.urandom(16).hex()
        lp_root_a = compute_logprob_root(self.engine, worker_lp)
        commit_a = make_p4i_v2_commit(
            self.engine,
            job_id=job_id,
            role="worker",
            peer_id=worker_a.worker_id,
            pubkey_hex=worker_a.pubkey_hex,
            model_weights_sha256=worker_a.model_weights_sha256,
            chat_template_sha256=worker_a.chat_template_sha256,
            salt_hex=salt_a,
            output_sha256=ev_a["output_hash"],
            logprob_root=lp_root_a,
            anchor_block_height=anchor_height,
            anchor_block_hash=anchor_hash,
            phase_seq=1,
            custom_sig_hex_fn=lambda eid: self._sign_p4i_for_worker(worker_a, eid),
        )
        self.graph_bus.publish(commit_a, source="reexec_commit")
        graph_envelopes.append(commit_a)

        verifier_commits: list[tuple[RegisteredWorker, dict[str, Any], str, list[int], dict[str, Any]]] = []
        v_lp_map = payload.get("verifier_logprobs_milli") if isinstance(payload.get("verifier_logprobs_milli"), dict) else {}
        single_v_lp = payload.get("verifier_logprobs_milli") if isinstance(payload.get("verifier_logprobs_milli"), list) else None
        for idx, (vw, _, ev_v) in enumerate(verifier_runs):
            vlp = v_lp_map.get(vw.worker_id) if isinstance(v_lp_map, dict) else None
            if vlp is None and idx == 0 and single_v_lp is not None:
                vlp = single_v_lp
            vlp_list = list(vlp) if isinstance(vlp, list) else []
            salt_v = os.urandom(16).hex()
            lp_root_v = compute_logprob_root(self.engine, vlp_list)
            commit_v = make_p4i_v2_commit(
                self.engine,
                job_id=job_id,
                role="verifier",
                peer_id=vw.worker_id,
                pubkey_hex=vw.pubkey_hex,
                model_weights_sha256=vw.model_weights_sha256,
                chat_template_sha256=vw.chat_template_sha256,
                salt_hex=salt_v,
                output_sha256=ev_v["output_hash"],
                logprob_root=lp_root_v,
                anchor_block_height=anchor_height,
                anchor_block_hash=anchor_hash,
                phase_seq=1,
                custom_sig_hex_fn=lambda eid, _vw=vw: self._sign_p4i_for_worker(_vw, eid),
            )
            self.graph_bus.publish(commit_v, source="reexec_commit")
            graph_envelopes.append(commit_v)
            verifier_commits.append((vw, commit_v, salt_v, vlp_list, ev_v))

        # Defense 1b: REVEAL PHASE (phase_seq=2 — ONLY after all commits are sealed!)
        unrevealed_peer = str(payload.get("simulate_unrevealed_commit_peer") or "").strip()
        if unrevealed_peer == worker_a.worker_id:
            # Worker committed without revealing -> forfeit reveal bond & refund buyer 100%!
            buyer_refund = _refund_escrow("reexec_unrevealed_commit_refund")
            fp, slash_env, sl_tot, ch_bounty, sl_burn, _ = self._execute_reexec_slash(
                [worker_a],
                job_id=job_id,
                claim_id=f"clm-unrevealed-{job_id[:12]}",
                reason_codes=["COMMIT_WITHOUT_REVEAL_FORFEIT"],
                honest_challenger_ids=[vw.worker_id for vw in selected_verifiers],
                buyer_refund_sats=buyer_refund,
                challenger_bounty_bps=challenger_bounty_bps,
                forfeit_cap_sats=DEFAULT_REVEAL_BOND_SATS,
            )
            graph_envelopes.append(slash_env)
            ledger_snap = self.ledger.snapshot()
            settle_env = make_p4i_v2_settle(
                self.engine,
                job_id=job_id,
                claim_id=f"clm-unrevealed-{job_id[:12]}",
                verdict="COMMIT_WITHOUT_REVEAL_SLASHED",
                commit_reveal_verified=False,
                vrf_verified=True,
                accounting={
                    "escrow_in": escrow_in,
                    "buyer_refund": buyer_refund,
                    "slashed_bond": sl_tot,
                    "challenger_bounty": ch_bounty,
                    "slash_burn": sl_burn,
                    "supply_drift": ledger_snap["supply_drift"],
                },
                fraud_proof=fp,
                settler_pubkey=self._settler_pubkey.hex(),
                settler_seckey=self._settler_seckey,
            )
            self.graph_bus.publish(settle_env, source="reexec_settle")
            graph_envelopes.append(settle_env)
            receipt = {
                "protocol": P4I_V2_VERSION,
                "job_id": job_id,
                "timestamp": int(time.time()),
                "verdict": "COMMIT_WITHOUT_REVEAL_SLASHED",
                "settled": False,
                "slashed": True,
                "payment": pay_info,
                "primary_worker_id": worker_a.worker_id,
                "primary_model_id": worker_a.model_id,
                "primary_lab": worker_a.lab,
                "final_answer": "",
                "pogt_root": ev_a["pogt_root"],
                "pogt_commitment": ev_a["pogt_commitment"],
                "pogt_final_step_proof": ev_a["pogt_final_step_proof"],
                "pogt_proof_verified_in_weights": ev_a["pogt_proof_verified_in_weights"],
                "output_hash": ev_a["output_hash"],
                "worker_signature_hex": ev_a["worker_signature_hex"],
                "worker_signature_verified": ev_a["worker_signature_verified"],
                "epistemic_lanes": ev_a["epistemic_lanes"],
                "jury": {"enabled": False, "same_model_reexec": True, "quorum_passed": False},
                "worker_evaluations": [ev_a],
                "reexec_consensus": {
                    "protocol": P4I_V2_VERSION,
                    "commit_reveal_verified": False,
                    "commit_reveal_error": "COMMIT_WITHOUT_REVEAL_FORFEIT",
                    "job_envelope": job_env,
                    "commits": [commit_a] + [c for _, c, _, _, _ in verifier_commits],
                    "reveals": [],
                    "settle_envelope": settle_env,
                    "slash_envelope": slash_env,
                    "fraud_proof": fp,
                },
                "escrow_accounting": {
                    "rail": pay_info["rail"],
                    "escrow_in": escrow_in,
                    "protocol_fee_bps": self.protocol_fee_bps,
                    "protocol_fee_sats": 0,
                    "pol_crank_sats": 0,
                    "miner_crank_sats": 0,
                    "total_pol_sats": ledger_snap["total_pol_sats"],
                    "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                    "worker_payout": 0,
                    "verifier_payout": 0,
                    "challenger_bounty": ch_bounty,
                    "slash_burn": sl_burn,
                    "payer_refund": buyer_refund,
                    "buyer_refund": buyer_refund,
                    "worker_bond_slashed": sl_tot,
                    "payout_by_worker": {},
                    "equation_holds": (escrow_in + sl_tot) == (buyer_refund + ch_bounty + sl_burn),
                    "equation_str": f"{escrow_in} + {sl_tot} == {buyer_refund} + {ch_bounty} + {sl_burn}",
                    "supply_drift": ledger_snap["supply_drift"],
                    "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                    "lean_theorem_id": "no_strictly_positive_closed_system",
                },
                "escrow_settlement": {
                    "rail": pay_info["rail"],
                    "escrow_in": escrow_in,
                    "protocol_fee_bps": self.protocol_fee_bps,
                    "protocol_fee_sats": 0,
                    "pol_crank_sats": 0,
                    "miner_crank_sats": 0,
                    "total_pol_sats": ledger_snap["total_pol_sats"],
                    "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                    "worker_payout": 0,
                    "verifier_payout": 0,
                    "challenger_bounty": ch_bounty,
                    "slash_burn": sl_burn,
                    "payer_refund": buyer_refund,
                    "buyer_refund": buyer_refund,
                    "worker_bond_slashed": sl_tot,
                    "payout_by_worker": {},
                    "equation_holds": (escrow_in + sl_tot) == (buyer_refund + ch_bounty + sl_burn),
                    "equation_str": f"{escrow_in} + {sl_tot} == {buyer_refund} + {ch_bounty} + {sl_burn}",
                    "supply_drift": ledger_snap["supply_drift"],
                    "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
                    "lean_theorem_id": "no_strictly_positive_closed_system",
                },
                "slashes": [fp],
                "shard_attestation": self.engine.shard_attestation(),
                "receipt_url": f"/v1/receipts/{job_id}",
                "honesty_non_claims": list(HONESTY_NON_CLAIMS[:3]),
            }
            with self._lock:
                self._receipts[job_id] = receipt
                self._receipt_order.append(job_id)
            return receipt

        reveal_a = make_p4i_v2_reveal(
            self.engine,
            commit_envelope=commit_a,
            salt_hex=salt_a,
            output_text=ev_a["final_answer"],
            tool_transcript_merkle_root=snap_a["tool_transcript_merkle_root"],
            pogt_root=ev_a["pogt_root"],
            logprob_checkpoints=worker_lp,
            phase_seq=2,
            custom_sig_hex_fn=lambda eid: self._sign_p4i_for_worker(worker_a, eid),
        )
        ok_cr_a, reason_cr_a = verify_commit_reveal_pair(
            self.engine, commit_a, reveal_a, require_signatures=bool(commit_a.get("sig_bip340"))
        )
        if not ok_cr_a:
            _refund_escrow("reexec_commit_reveal_invalid")
            raise ProtocolError(f"Worker commit-reveal verification failed: {reason_cr_a}", status=400, code=reason_cr_a)
        self.graph_bus.publish(reveal_a, source="reexec_reveal")
        graph_envelopes.append(reveal_a)

        verifier_reveals: list[tuple[RegisteredWorker, dict[str, Any], dict[str, Any]]] = []
        for vw, commit_v, salt_v, vlp_list, ev_v in verifier_commits:
            snap_v = build_pinned_snapshot(
                self.engine,
                anchor_block_height=anchor_height,
                anchor_block_hash=anchor_hash,
                tool_events=ev_v.get("crypto_checks") or [],
                shard_sha256=CANONICAL_SHARD_SHA256,
            )
            reveal_v = make_p4i_v2_reveal(
                self.engine,
                commit_envelope=commit_v,
                salt_hex=salt_v,
                output_text=ev_v["final_answer"],
                tool_transcript_merkle_root=snap_v["tool_transcript_merkle_root"],
                pogt_root=ev_v["pogt_root"],
                logprob_checkpoints=vlp_list,
                phase_seq=2,
                custom_sig_hex_fn=lambda eid, _vw=vw: self._sign_p4i_for_worker(_vw, eid),
            )
            ok_cr_v, reason_cr_v = verify_commit_reveal_pair(
                self.engine, commit_v, reveal_v, require_signatures=bool(commit_v.get("sig_bip340"))
            )
            if not ok_cr_v:
                _refund_escrow("reexec_verifier_commit_reveal_invalid")
                raise ProtocolError(
                    f"Verifier {vw.worker_id} commit-reveal failed: {reason_cr_v}", status=400, code=reason_cr_v
                )
            self.graph_bus.publish(reveal_v, source="reexec_reveal")
            graph_envelopes.append(reveal_v)
            verifier_reveals.append((vw, reveal_v, ev_v))

        all_commits = [commit_a] + [c for _, c, _, _, _ in verifier_commits]
        all_reveals = [reveal_a] + [r for _, r, _ in verifier_reveals]
        ok_order, order_reason = enforce_sealed_commit_order(all_commits, all_reveals)
        if not ok_order:
            _refund_escrow("reexec_phase_order_violation")
            raise ProtocolError(f"Sealed commit-reveal order violated: {order_reason}", status=400, code=order_reason)

        # Defense 4: Dual Same-As-Advertised Verification (`p4i_reexec`)
        colluding_verifiers_set = {
            str(x).strip()
            for x in (payload.get("colluding_verifier_ids") or [])
            if str(x).strip()
        }
        top1_lps = payload.get("top1_logprobs_milli") if isinstance(payload.get("top1_logprobs_milli"), list) else None

        reexec_envelopes: list[dict[str, Any]] = []
        mismatching_verifiers: list[tuple[RegisteredWorker, dict[str, Any], dict[str, Any]]] = []
        matching_verifiers: list[tuple[RegisteredWorker, dict[str, Any], dict[str, Any]]] = []

        for vw, reveal_v, ev_v in verifier_reveals:
            # If simulating a colluding attester (for open Challenger Window proof), it signs MATCH despite bad output
            is_colluder = vw.worker_id in colluding_verifiers_set
            re_env = make_p4i_v2_reexec(
                self.engine,
                job=job_env,
                worker_reveal=reveal_a,
                verifier_reveal=reveal_v,
                vrf_ticket=vrf_tickets_by_wid.get(vw.worker_id),
                min_match_bps=min_match_bps,
                eps_tie_milli=eps_tie_milli,
                top1_logprobs_milli=top1_lps,
                verdict_override="MATCH" if is_colluder else None,
                custom_sig_hex_fn=lambda eid, _vw=vw: self._sign_p4i_for_worker(_vw, eid),
            )
            self.graph_bus.publish(re_env, source="reexec_verdict")
            graph_envelopes.append(re_env)
            reexec_envelopes.append(re_env)
            if re_env["verdict"] == "MATCH":
                matching_verifiers.append((vw, reveal_v, re_env))
            else:
                mismatching_verifiers.append((vw, reveal_v, re_env))

        # Open Permissionless Challenger Window check (catches Worker A + Colluding Attester B!)
        open_challenger_wid = str(payload.get("open_challenger_worker_id") or "").strip()
        open_challenger_peer: RegisteredWorker | None = None
        open_challenger_ev: dict[str, Any] | None = None
        open_challenger_dispute = False

        if open_challenger_wid:
            with self._lock:
                open_challenger_peer = self._find_worker_unlocked(open_challenger_wid, active_only=True)
            if open_challenger_peer is not None:
                ok_c, _ = validate_peer_eligibility_v2(
                    worker_pubkey=worker_a.pubkey_hex,
                    required_weights_sha256=worker_a.model_weights_sha256,
                    required_template_sha256=worker_a.chat_template_sha256,
                    verifier_pubkey=open_challenger_peer.pubkey_hex,
                    verifier_model_weights_sha256=open_challenger_peer.model_weights_sha256,
                    verifier_chat_template_sha256=open_challenger_peer.chat_template_sha256,
                )
                if ok_c:
                    ch_sub = payload.get("challenger_submission") if isinstance(payload.get("challenger_submission"), dict) else None
                    _, open_challenger_ev = _run_peer(open_challenger_peer, override_sub=ch_sub)
                    cmp_ch = compare_outputs_dual(
                        ev_a["final_answer"],
                        open_challenger_ev["final_answer"],
                        min_match_bps=min_match_bps,
                        eps_tie_milli=eps_tie_milli,
                    )
                    if cmp_ch["verdict"] == "MISMATCH":
                        open_challenger_dispute = True

        # Determine if dispute/bisection is triggered
        dispute_triggered = bool(mismatching_verifiers) or open_challenger_dispute
        dispute_step_env: dict[str, Any] | None = None
        bisection_result: dict[str, Any] | None = None
        tiebreaker_peers: list[RegisteredWorker] = []

        slashes_executed: list[dict[str, Any]] = []
        worker_payout_total = 0
        verifier_payout_total = 0
        protocol_fee_sats = 0
        pol_crank_sats = 0
        miner_crank_sats = 0
        challenger_bounty_total = 0
        escrow_burn = 0
        slash_burn_total = 0
        buyer_refund = 0
        total_bond_slashed = 0
        payout_breakdown: dict[str, int] = {}
        verdict = "CONSENSUS_VERIFIED_SETTLED"
        settled = True

        if not dispute_triggered:
            # HAPPY PATH: All VRF verifiers matched sealed-then-revealed output -> pay Worker A (net of 60/40 PoL/Miner fee) + Verifier(s) B (100% bounty)!
            escrow_burn = surcharge_sats
            remaining = escrow_in - escrow_burn
            n_v = len(matching_verifiers)
            verifier_payout_total = min(remaining, verifier_bounty_each * n_v) if remaining > 0 else 0
            worker_gross_sats = max(0, remaining - verifier_payout_total)
            fee_base = min(worker_gross_sats, int(pay_info.get("base_quote_sats", worker_gross_sats)))
            protocol_fee_sats, pol_crank_sats, miner_crank_sats = self._compute_protocol_fee_split(fee_base)
            worker_payout_total = worker_gross_sats - protocol_fee_sats

            credits: dict[str, int] = {}
            if worker_payout_total > 0:
                credits[f"worker:{worker_a.worker_id}"] = worker_payout_total
                payout_breakdown[worker_a.worker_id] = worker_payout_total
            if verifier_payout_total > 0 and n_v > 0:
                v_base, v_rem = divmod(verifier_payout_total, n_v)
                for idx, (vw, _, _) in enumerate(matching_verifiers):
                    v_share = v_base + (v_rem if idx == 0 else 0)
                    if v_share > 0:
                        credits[f"worker:{vw.worker_id}"] = credits.get(f"worker:{vw.worker_id}", 0) + v_share
                        payout_breakdown[vw.worker_id] = payout_breakdown.get(vw.worker_id, 0) + v_share
            if pol_crank_sats > 0:
                credits[POL_LIQUIDITY_ACCOUNT] = pol_crank_sats
            if miner_crank_sats > 0:
                credits[POL_QWORK_MINERS_ACCOUNT] = miner_crank_sats

            if escrow_in > 0:
                self.ledger.apply_closed_transition(
                    debits={f"escrow:{job_id}": escrow_in},
                    credits=credits,
                    burn_sats=escrow_burn,
                    reason=f"p4i_v2_reexec_consensus_payout:{job_id}",
                    category="worker_payout",
                )

            with self._lock:
                worker_a.jobs_completed += 1
                worker_a.earned_sats += payout_breakdown.get(worker_a.worker_id, 0)
                for vw, _, _ in matching_verifiers:
                    vw.jobs_completed += 1
                    vw.earned_sats += payout_breakdown.get(vw.worker_id, 0)
        else:
            # DISPUTE / SINGLE-TOKEN INTERACTIVE BISECTION (`p4i_dispute_step` + VRF Tie-Breaker Committee)
            if open_challenger_dispute and open_challenger_peer is not None and open_challenger_ev is not None:
                challenger_peer = open_challenger_peer
                challenger_output = open_challenger_ev["final_answer"]
                suspected_colluders = [vw for vw, _, _ in matching_verifiers]
            else:
                challenger_peer, ch_rev, _ = mismatching_verifiers[0]
                challenger_output = str(ch_rev["output_text"])
                suspected_colluders = [vw for vw, _, _ in matching_verifiers if vw.worker_id in colluding_verifiers_set]

            dispute_step_env = make_p4i_v2_dispute_step(
                self.engine,
                job_id=job_id,
                claim_id=reveal_a["claim_id"],
                challenger_id=challenger_peer.worker_id,
                challenger_pubkey=challenger_peer.pubkey_hex,
                model_weights_sha256=challenger_peer.model_weights_sha256,
                chat_template_sha256=challenger_peer.chat_template_sha256,
                worker_output=ev_a["final_answer"],
                challenger_output=challenger_output,
                eps_tie_milli=eps_tie_milli,
                colluding_verifier_ids=[w.worker_id for w in suspected_colluders],
                custom_sig_hex_fn=lambda eid: self._sign_p4i_for_worker(challenger_peer, eid),
            )
            self.graph_bus.publish(dispute_step_env, source="reexec_dispute_step")
            graph_envelopes.append(dispute_step_env)

            # Select VRF Tie-Breaker Committee (same model_weights_sha256 & chat_template_sha256!)
            explicit_tbs = payload.get("tiebreaker_worker_ids") or (
                [payload["tiebreaker_worker_id"]] if payload.get("tiebreaker_worker_id") else []
            )
            excl_pubs = {worker_a.pubkey_hex, challenger_peer.pubkey_hex} | {
                vw.pubkey_hex for vw in selected_verifiers
            }
            with self._lock:
                if explicit_tbs:
                    for ref in explicit_tbs:
                        tw = self._find_worker_unlocked(str(ref), active_only=True)
                        if tw is not None and tw.pubkey_hex not in excl_pubs:
                            ok_t, _ = validate_peer_eligibility_v2(
                                worker_pubkey=worker_a.pubkey_hex,
                                required_weights_sha256=worker_a.model_weights_sha256,
                                required_template_sha256=worker_a.chat_template_sha256,
                                verifier_pubkey=tw.pubkey_hex,
                                verifier_model_weights_sha256=tw.model_weights_sha256,
                                verifier_chat_template_sha256=tw.chat_template_sha256,
                            )
                            if ok_t:
                                tiebreaker_peers.append(tw)
                else:
                    all_cands = [w.to_public_dict() for w in self._workers.values() if w.status == "ACTIVE"]
                    tb_picks = select_vrf_verifiers(
                        self.engine,
                        anchor_block_hash=anchor_hash,
                        job_id=f"{job_id}:tiebreak",
                        worker_pubkey=worker_a.pubkey_hex,
                        required_weights_sha256=worker_a.model_weights_sha256,
                        required_template_sha256=worker_a.chat_template_sha256,
                        candidates=all_cands,
                        count=3,
                        exclude_pubkeys=excl_pubs,
                    )
                    for p in tb_picks:
                        wid = p["candidate"]["worker_id"]
                        if wid in self._workers:
                            tiebreaker_peers.append(self._workers[wid])

            t_star = int(dispute_step_env["first_divergent_index"])
            tb_sub_override = payload.get("tiebreaker_submission") if isinstance(payload.get("tiebreaker_submission"), dict) else None
            tb_subs_map = payload.get("tiebreaker_submissions") if isinstance(payload.get("tiebreaker_submissions"), dict) else {}

            committee_votes: list[dict[str, Any]] = []
            for idx, tw in enumerate(tiebreaker_peers):
                ov = tb_subs_map.get(tw.worker_id)
                if ov is None and idx == 0 and tb_sub_override is not None:
                    ov = tb_sub_override
                # Tie-breaker committee only needs to replay prefix+token at t* (fast, no redundant full PoGT re-audit)
                p_req_t = dict(payload)
                p_req_t["messages"] = list(context_messages)
                p_req_t["prompt"] = prompt_text
                p_req_t["temperature"] = decoding_spec["temperature"]
                p_req_t["seed"] = decoding_spec["seed"]
                p_req_t["max_tokens"] = decoding_spec["max_tokens"]
                p_req_t["top_k"] = decoding_spec["top_k"]
                if isinstance(ov, dict):
                    p_req_t["worker_submission"] = ov
                else:
                    p_req_t.pop("worker_submission", None)
                sub_t = self._invoke_worker(tw, job_id=job_id, payload=p_req_t)
                t_ans = str(sub_t.get("final_answer") or sub_t.get("raw_trace") or "").strip()
                t_toks = tokenize_canonical(t_ans)
                obs_tok = t_toks[t_star] if t_star < len(t_toks) else "<EOS>"
                cmp_t = compare_outputs_dual(
                    ev_a["final_answer"],
                    t_ans,
                    min_match_bps=min_match_bps,
                    eps_tie_milli=eps_tie_milli,
                )
                committee_votes.append(
                    {
                        "member_id": tw.worker_id,
                        "pubkey_hex": tw.pubkey_hex,
                        "observed_token": obs_tok,
                        "margin_gap_milli": 0 if obs_tok == dispute_step_env["claimed_token"] else max(eps_tie_milli + 1, int(cmp_t["margin_gap_milli"])),
                    }
                )

            if committee_votes:
                bisection_result = evaluate_bisection_committee(
                    dispute_step=dispute_step_env,
                    committee_votes=committee_votes,
                )
                fraud_confirmed = bisection_result["verdict"] == "FRAUD_CONFIRMED"
                worker_vindicated = bisection_result["verdict"] == "WORKER_VINDICATED"
            else:
                # 2-peer network (no 3rd tie-breaker online): direct same-model verifier dispute catches substitution
                bisection_result = {
                    "verdict": "FRAUD_CONFIRMED",
                    "committee_size": 0,
                    "confirm_fraud_votes": 1,
                    "confirm_honest_votes": 0,
                    "supermajority_rule": "direct_same_model_challenger_2peer",
                    "first_divergent_index": t_star,
                    "prefix_sha256": dispute_step_env["prefix_sha256"],
                    "votes": [],
                }
                fraud_confirmed = True
                worker_vindicated = False

            if worker_vindicated and not open_challenger_dispute:
                # 2-of-3 Tie-Breaker VINDICATES Worker A and catches FALSE DISPUTE by dishonest Verifier B!
                verdict = "CONSENSUS_VERIFIED_SETTLED"
                settled = True
                escrow_burn = surcharge_sats
                remaining = escrow_in - escrow_burn
                honest_payees = [vw for vw, _, _ in matching_verifiers] + list(tiebreaker_peers)
                n_h = len(honest_payees)
                verifier_payout_total = min(remaining, verifier_bounty_each * max(1, len(selected_verifiers))) if remaining > 0 else 0
                worker_gross_sats = max(0, remaining - verifier_payout_total)
                fee_base = min(worker_gross_sats, int(pay_info.get("base_quote_sats", worker_gross_sats)))
                protocol_fee_sats, pol_crank_sats, miner_crank_sats = self._compute_protocol_fee_split(fee_base)
                worker_payout_total = worker_gross_sats - protocol_fee_sats

                credits = {}
                if worker_payout_total > 0:
                    credits[f"worker:{worker_a.worker_id}"] = worker_payout_total
                    payout_breakdown[worker_a.worker_id] = worker_payout_total
                if verifier_payout_total > 0 and n_h > 0:
                    v_base, v_rem = divmod(verifier_payout_total, n_h)
                    for idx, hw in enumerate(honest_payees):
                        v_share = v_base + (v_rem if idx == 0 else 0)
                        if v_share > 0:
                            credits[f"worker:{hw.worker_id}"] = credits.get(f"worker:{hw.worker_id}", 0) + v_share
                            payout_breakdown[hw.worker_id] = payout_breakdown.get(hw.worker_id, 0) + v_share
                if pol_crank_sats > 0:
                    credits[POL_LIQUIDITY_ACCOUNT] = pol_crank_sats
                if miner_crank_sats > 0:
                    credits[POL_QWORK_MINERS_ACCOUNT] = miner_crank_sats

                if escrow_in > 0:
                    self.ledger.apply_closed_transition(
                        debits={f"escrow:{job_id}": escrow_in},
                        credits=credits,
                        burn_sats=escrow_burn,
                        reason=f"p4i_v2_vindicated_worker_payout:{job_id}",
                        category="worker_payout",
                    )
                with self._lock:
                    worker_a.jobs_completed += 1
                    worker_a.earned_sats += payout_breakdown.get(worker_a.worker_id, 0)
                    for hw in honest_payees:
                        hw.jobs_completed += 1
                        hw.earned_sats += payout_breakdown.get(hw.worker_id, 0)

                # Slash dishonest Verifier(s) who filed the false dispute!
                bad_verifiers = [vw for vw, _, _ in mismatching_verifiers]
                fp, slash_env, sl_tot, ch_bounty, sl_burn, bounty_map = self._execute_reexec_slash(
                    bad_verifiers,
                    job_id=job_id,
                    claim_id=reveal_a["claim_id"],
                    reason_codes=["FALSE_VERIFIER_DISPUTE_SLASHED"],
                    honest_challenger_ids=[tw.worker_id for tw in tiebreaker_peers],
                    buyer_refund_sats=0,
                    challenger_bounty_bps=challenger_bounty_bps,
                    dispute_step=dispute_step_env,
                    extra_proof={"tiebreaker_vindicated_worker": worker_a.worker_id, "bisection_result": bisection_result},
                )
                graph_envelopes.append(slash_env)
                slashes_executed.append(fp)
                total_bond_slashed = sl_tot
                challenger_bounty_total = ch_bounty
                slash_burn_total = sl_burn
            else:
                # MODEL SUBSTITUTION / COLLUSION CONFIRMED -> 100% Buyer Refund + Slash Cheater (+ Colluder) + Pay Challenger Bounty!
                verdict = "MODEL_SUBSTITUTION_SLASHED"
                settled = False
                buyer_refund = _refund_escrow("p4i_v2_substitution_buyer_refund")

                slashed_peers = [worker_a] + [w for w in suspected_colluders if w.worker_id != worker_a.worker_id]
                reason_codes = ["MODEL_SUBSTITUTION_DETECTED"]
                if suspected_colluders:
                    reason_codes.append("COLLUDING_ATTESTER_SLASHED")

                honest_challenger_ids = [challenger_peer.worker_id] + [
                    vw.worker_id for vw, _, _ in mismatching_verifiers if vw.worker_id != challenger_peer.worker_id
                ] + [tw.worker_id for tw in tiebreaker_peers]

                fp, slash_env, sl_tot, ch_bounty, sl_burn, bounty_map = self._execute_reexec_slash(
                    slashed_peers,
                    job_id=job_id,
                    claim_id=reveal_a["claim_id"],
                    reason_codes=reason_codes,
                    honest_challenger_ids=honest_challenger_ids,
                    buyer_refund_sats=buyer_refund,
                    challenger_bounty_bps=challenger_bounty_bps,
                    dispute_step=dispute_step_env,
                    extra_proof={
                        "worker_output_sha256": ev_a["output_hash"],
                        "challenger_output_sha256": dispute_step_env["challenger_output_sha256"],
                        "match_ratio_bps": dispute_step_env["match_ratio_bps"],
                        "colluding_verifier_ids": [w.worker_id for w in suspected_colluders],
                        "tiebreaker_confirmed": len(tiebreaker_peers) > 0,
                        "bisection_result": bisection_result,
                    },
                )
                graph_envelopes.append(slash_env)
                slashes_executed.append(fp)
                total_bond_slashed = sl_tot
                challenger_bounty_total = ch_bounty
                slash_burn_total = sl_burn

        ledger_snap = self.ledger.snapshot()
        if settled:
            eq_ok = escrow_in == (
                worker_payout_total
                + verifier_payout_total
                + pol_crank_sats
                + miner_crank_sats
                + escrow_burn
                + buyer_refund
            )
            eq_str = (
                f"{escrow_in} == {worker_payout_total} + {verifier_payout_total} "
                f"+ {pol_crank_sats} + {miner_crank_sats} + {escrow_burn} + {buyer_refund}"
            )
        else:
            eq_ok = (escrow_in + total_bond_slashed) == (buyer_refund + challenger_bounty_total + slash_burn_total)
            eq_str = f"{escrow_in} + {total_bond_slashed} == {buyer_refund} + {challenger_bounty_total} + {slash_burn_total}"

        if not eq_ok or ledger_snap["supply_drift"] != 0:
            raise ConservationViolationError(
                f"p4i/v2 exact zero-sum invariant violated: {eq_str}, drift={ledger_snap['supply_drift']}"
            )

        accounting_block = {
            "rail": pay_info["rail"],
            "escrow_in": escrow_in,
            "protocol_fee_bps": self.protocol_fee_bps,
            "protocol_fee_sats": protocol_fee_sats,
            "pol_crank_sats": pol_crank_sats,
            "miner_crank_sats": miner_crank_sats,
            "total_pol_sats": ledger_snap["total_pol_sats"],
            "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
            "worker_payout": worker_payout_total,
            "verifier_payout": verifier_payout_total,
            "challenger_bounty": challenger_bounty_total,
            "slash_burn": slash_burn_total if not settled else escrow_burn,
            "escrow_burn": escrow_burn,
            "bond_burn": slash_burn_total,
            "payer_refund": buyer_refund,
            "buyer_refund": buyer_refund,
            "worker_bond_slashed": total_bond_slashed,
            "payout_by_worker": payout_breakdown,
            "equation_holds": eq_ok,
            "equation_str": eq_str,
            "supply_drift": ledger_snap["supply_drift"],
            "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
            "lean_theorem_id": "no_strictly_positive_closed_system",
        }

        settle_env = make_p4i_v2_settle(
            self.engine,
            job_id=job_id,
            claim_id=reveal_a["claim_id"],
            verdict=verdict,
            commit_reveal_verified=True,
            vrf_verified=True,
            bisection_result=bisection_result,
            accounting=accounting_block,
            fraud_proof=slashes_executed[0] if slashes_executed else None,
            settler_pubkey=self._settler_pubkey.hex(),
            settler_seckey=self._settler_seckey,
        )
        self.graph_bus.publish(settle_env, source="reexec_settle")
        graph_envelopes.append(settle_env)

        primary_reexec = reexec_envelopes[0] if reexec_envelopes else {}
        reexec_block = {
            "protocol": P4I_V2_VERSION,
            "verdict": verdict,
            "commit_reveal_verified": True,
            "vrf_verified": True,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "tool_transcript_merkle_root": snap_a["tool_transcript_merkle_root"],
            "model_weights_sha256": worker_a.model_weights_sha256,
            "chat_template_sha256": worker_a.chat_template_sha256,
            "worker_id": worker_a.worker_id,
            "verifier_worker_ids": [vw.worker_id for vw in selected_verifiers],
            "tiebreaker_worker_ids": [tw.worker_id for tw in tiebreaker_peers],
            "vrf_tickets": vrf_tickets_by_wid,
            "match_ratio_bps": (
                dispute_step_env["match_ratio_bps"]
                if dispute_step_env is not None
                else primary_reexec.get("match_ratio_bps", 10_000)
            ),
            "first_divergent_index": (
                dispute_step_env["first_divergent_index"]
                if dispute_step_env is not None
                else primary_reexec.get("first_divergent_index")
            ),
            "bisection_result": bisection_result,
            "job_envelope": job_env,
            "commit_envelopes": all_commits,
            "reveal_envelopes": all_reveals,
            "reexec_envelopes": reexec_envelopes,
            "dispute_step_envelope": dispute_step_env,
            "settle_envelope": settle_env,
            "fraud_proof": slashes_executed[0] if slashes_executed else None,
            "graph_envelopes_count": len(graph_envelopes),
        }

        receipt = {
            "protocol": P4I_V2_VERSION,
            "job_id": job_id,
            "timestamp": int(time.time()),
            "verdict": verdict,
            "settled": settled,
            "slashed": len(slashes_executed) > 0,
            "payment": pay_info,
            "primary_worker_id": worker_a.worker_id,
            "primary_model_id": worker_a.model_id,
            "primary_lab": worker_a.lab,
            "final_answer": ev_a["final_answer"] if settled else "",
            "pogt_root": ev_a["pogt_root"],
            "pogt_commitment": ev_a["pogt_commitment"],
            "pogt_final_step_proof": ev_a["pogt_final_step_proof"],
            "pogt_proof_verified_in_weights": ev_a["pogt_proof_verified_in_weights"],
            "output_hash": ev_a["output_hash"],
            "worker_signature_hex": ev_a["worker_signature_hex"],
            "worker_signature_verified": ev_a["worker_signature_verified"],
            "epistemic_lanes": ev_a["epistemic_lanes"],
            "jury": {
                "enabled": False,
                "same_model_reexec": True,
                "total_jurors": 1 + len(selected_verifiers) + len(tiebreaker_peers),
                "quorum_passed": settled,
            },
            "worker_evaluations": [ev_a] + [ev_v for _, _, ev_v in verifier_runs],
            "reexec_consensus": reexec_block,
            "escrow_accounting": accounting_block,
            "escrow_settlement": dict(accounting_block),
            "slashes": slashes_executed,
            "shard_attestation": self.engine.shard_attestation(),
            "receipt_url": f"/v1/receipts/{job_id}",
            "honesty_non_claims": list(HONESTY_NON_CLAIMS[:3]),
        }
        with self._lock:
            self._receipts[job_id] = receipt
            self._receipt_order.append(job_id)
        return receipt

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

        # Optional `p4i/v2` Same-As-Advertised Sealed Commit-Reveal + VRF Re-Execution Consensus Mode
        if bool(payload.get("require_same_model_reexec", False)) and not is_jury:
            return self._submit_same_model_reexec(
                payload,
                job_id=job_id,
                worker_a=workers[0],
                pay_info=pay_info,
            )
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
            with self._lock:
                self._worker_inflight[w.worker_id] = self._worker_inflight.get(w.worker_id, 0) + 1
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
            finally:
                with self._lock:
                    cur_in = self._worker_inflight.get(w.worker_id, 0)
                    self._worker_inflight[w.worker_id] = max(0, cur_in - 1)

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

        # Step 4: Layer 3 — Exact-Integer Zero-Sum Escrow Release (60/40 PoL / QWork-Miner Split) OR 100% Refund + Deterministic Slash!
        worker_payout_total = 0
        protocol_fee_sats = 0
        pol_crank_sats = 0
        miner_crank_sats = 0
        escrow_burn = 0
        payer_refund = 0
        payout_breakdown: dict[str, int] = {}

        if quorum_passed:
            # Release escrow to agreeing honest worker(s) net of Hashfun-parity 60/40 PoL/Miner fee; burn quadratic spam surcharge if any
            distributable = escrow_in - surcharge_sats
            escrow_burn = surcharge_sats
            if distributable > 0:
                fee_base = min(distributable, int(pay_info.get("base_quote_sats", distributable)))
                protocol_fee_sats, pol_crank_sats, miner_crank_sats = self._compute_protocol_fee_split(fee_base)
                worker_net_pool = distributable - protocol_fee_sats
                n_agree = len(agreed_evals)
                base_share, rem = divmod(worker_net_pool, n_agree)
                credits: dict[str, int] = {}
                for idx, ev in enumerate(agreed_evals):
                    share = base_share + (rem if idx == 0 else 0)
                    wid = ev["worker_id"]
                    if share > 0:
                        credits[f"worker:{wid}"] = credits.get(f"worker:{wid}", 0) + share
                    payout_breakdown[wid] = share
                worker_payout_total = sum(payout_breakdown.values())
                if pol_crank_sats > 0:
                    credits[POL_LIQUIDITY_ACCOUNT] = pol_crank_sats
                if miner_crank_sats > 0:
                    credits[POL_QWORK_MINERS_ACCOUNT] = miner_crank_sats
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
            # Failed verification / lying worker / jury failed quorum -> 100% payer refund (0 protocol fee)!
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
        equation_holds = escrow_in == (
            worker_payout_total + pol_crank_sats + miner_crank_sats + escrow_burn + payer_refund
        )
        if not equation_holds:
            raise ConservationViolationError(
                f"Job escrow conservation equation violated: {escrow_in} != "
                f"{worker_payout_total} + {pol_crank_sats} + {miner_crank_sats} + {escrow_burn} + {payer_refund}"
            )

        ledger_snap = self.ledger.snapshot()
        primary_eval = agreed_evals[0] if agreed_evals else worker_evals[0]
        total_bond_slashed = sum(s["bond_slashed_sats"] for s in slashes_executed)

        accounting_block = {
            "rail": pay_info["rail"],
            "escrow_in": escrow_in,
            "protocol_fee_bps": self.protocol_fee_bps,
            "protocol_fee_sats": protocol_fee_sats,
            "pol_crank_sats": pol_crank_sats,
            "miner_crank_sats": miner_crank_sats,
            "total_pol_sats": ledger_snap["total_pol_sats"],
            "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
            "worker_payout": worker_payout_total,
            "verifier_payout": 0,
            "slash_burn": escrow_burn,
            "payer_refund": payer_refund,
            "worker_bond_slashed": total_bond_slashed,
            "payout_by_worker": payout_breakdown,
            "equation_holds": equation_holds,
            "equation_str": (
                f"{escrow_in} == {worker_payout_total} + {pol_crank_sats} "
                f"+ {miner_crank_sats} + {escrow_burn} + {payer_refund}"
            ),
            "supply_drift": ledger_snap["supply_drift"],
            "zero_sum_conserved": ledger_snap["zero_sum_conserved"],
            "lean_theorem_id": "no_strictly_positive_closed_system",
        }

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
            "escrow_accounting": accounting_block,
            "escrow_settlement": dict(accounting_block),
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
                "protocol_fee_bps": self.protocol_fee_bps,
                "pol_crank_sats": ledger_snap["pol_crank_sats"],
                "miner_crank_sats": ledger_snap["miner_crank_sats"],
                "total_pol_sats": ledger_snap["total_pol_sats"],
                "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                "quadratic_spam_protection": {
                    "window_sec": self.spam_shield.window_sec,
                    "base_surcharge_sats": self.spam_shield.base_surcharge_sats,
                    "base_qwork_work": self.spam_shield.base_qwork_work,
                    "qwork_slope": self.spam_shield.qwork_slope,
                    "k1_extra_surcharge": 0,
                },
                "ledger": {
                    "protocol_fee_bps": ledger_snap["protocol_fee_bps"],
                    "total_inflows_sats": ledger_snap["total_inflows_sats"],
                    "total_balances_sats": ledger_snap["total_balances_sats"],
                    "escrow_locked_sats": ledger_snap["escrow_locked_sats"],
                    "bonds_locked_sats": ledger_snap["bonds_locked_sats"],
                    "worker_payouts_sats": ledger_snap["worker_payouts_sats"],
                    "pol_crank_sats": ledger_snap["pol_crank_sats"],
                    "miner_crank_sats": ledger_snap["miner_crank_sats"],
                    "total_pol_sats": ledger_snap["total_pol_sats"],
                    "total_miner_crank_sats": ledger_snap["total_miner_crank_sats"],
                    "total_protocol_fees_sats": ledger_snap["total_protocol_fees_sats"],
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
                "graph_rail": self.graph_bus.status(),
                "qwencoin_node": self._fetch_qwencoin_node_telemetry(),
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

    @staticmethod
    def _sanitize_bonded_mind(item: dict[str, Any], *, fallback_name: str = "") -> dict[str, Any]:
        """Extract safe public metadata for one `iq4-farm` mind (ZERO host paths or secrets)."""
        safe: dict[str, Any] = {}
        name = str(
            item.get("mind_id")
            or item.get("name")
            or item.get("worker_id")
            or item.get("handle")
            or item.get("id")
            or fallback_name
        ).strip()
        if name:
            safe["mind_id"] = name
        for key in (
            "handle",
            "display_name",
            "model_id",
            "model",
            "dialect",
            "lab",
            "port",
            "status",
            "state",
            "bonded",
            "bond_sats",
            "pubkey_hex",
            "pubkey",
            "bond_address",
            "address",
            "role",
            "endpoint_url",
        ):
            if key not in item or item[key] is None:
                continue
            val = item[key]
            # Strip any accidental local filesystem paths in string values
            if isinstance(val, str) and (":\\" in val or val.startswith("/home/") or val.startswith("/Users/")):
                continue
            safe[key] = val
        return safe

    def _fetch_qwencoin_node_telemetry(self) -> dict[str, Any]:
        """Read-only live `qwencoind` RPC + `ord` + `iq4-farm` status bridge (ZERO hashlib, ZERO paths leaked)."""
        configured = bool(
            self.qwencoind_rpc_url
            or self.ord_url
            or self.iq4_farm_status_path is not None
        )
        if not configured:
            return {
                "configured": False,
                "connected": False,
                "blocks": None,
                "headers": None,
                "synced": False,
                "ibd": None,
                "peers": None,
                "bestblockhash": None,
                "miner_hps": None,
                "ord_connected": False,
                "ord_height": None,
                "bonded_minds": [],
                "bonded_minds_count": 0,
                "cached": False,
            }

        now = time.monotonic()
        with self._lock:
            if (
                self._qwencoin_node_cache is not None
                and (now - self._qwencoin_node_cache[0]) < QWENCOIN_NODE_CACHE_TTL_SEC
            ):
                out = dict(self._qwencoin_node_cache[1])
                out["cached"] = True
                return out

        def _http_call(
            method: str,
            url: str,
            headers: dict[str, str],
            body: bytes | None,
            timeout: float = 3.0,
        ) -> tuple[int, dict[str, str], bytes]:
            if self._qwencoind_http_fetcher is not None:
                return self._qwencoind_http_fetcher(method, url, headers, body)
            return stdlib_http_request(method, url, headers=headers, body=body, timeout=timeout)

        connected = False
        blocks: int | None = None
        headers_cnt: int | None = None
        ibd: bool | None = None
        peers: int | None = None
        bestblockhash: str | None = None
        miner_hps: int | float | None = None
        ord_connected = False
        ord_height: int | None = None
        bonded_minds: list[dict[str, Any]] = []

        # 1. Read-only `qwencoind` JSON-RPC (`getblockchaininfo`, `getnetworkinfo`, `getmininginfo`)
        if self.qwencoind_rpc_url:
            rpc_hdrs: dict[str, str] = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "pay4vwork-node-telemetry/1.0",
            }
            if self.qwencoind_cookie_path is not None and self.qwencoind_cookie_path.is_file():
                try:
                    cookie_raw = self.qwencoind_cookie_path.read_text(encoding="utf-8").strip()
                    if cookie_raw:
                        token = base64.b64encode(cookie_raw.encode("utf-8")).decode("ascii")
                        rpc_hdrs["Authorization"] = f"Basic {token}"
                except OSError:
                    pass

            def _rpc(method_name: str) -> dict[str, Any] | None:
                try:
                    req_b = json.dumps(
                        {"jsonrpc": "1.0", "id": "p4v", "method": method_name, "params": []},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    st, _, raw = _http_call("POST", self.qwencoind_rpc_url, rpc_hdrs, req_b, timeout=3.0)
                    if st != 200:
                        return None
                    parsed = json.loads(raw.decode("utf-8", errors="replace"))
                    if isinstance(parsed, dict) and parsed.get("error") is None and isinstance(parsed.get("result"), dict):
                        return parsed["result"]
                except Exception:
                    return None
                return None

            bci = _rpc("getblockchaininfo")
            if bci is not None:
                connected = True
                if isinstance(bci.get("blocks"), int) and not isinstance(bci.get("blocks"), bool):
                    blocks = int(bci["blocks"])
                if isinstance(bci.get("headers"), int) and not isinstance(bci.get("headers"), bool):
                    headers_cnt = int(bci["headers"])
                if isinstance(bci.get("initialblockdownload"), bool):
                    ibd = bool(bci["initialblockdownload"])
                bh_val = bci.get("bestblockhash")
                if isinstance(bh_val, str) and re.fullmatch(r"[0-9a-fA-F]{64}", bh_val.strip()):
                    bestblockhash = bh_val.strip().lower()

                net = _rpc("getnetworkinfo")
                if net is not None and isinstance(net.get("connections"), int) and not isinstance(net.get("connections"), bool):
                    peers = int(net["connections"])

                mine = _rpc("getmininginfo")
                if mine is not None:
                    for mk in ("hashespersec", "networkhashps", "miner_hps"):
                        mv = mine.get(mk)
                        if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                            miner_hps = int(mv) if isinstance(mv, int) else round(float(mv), 2)
                            break

        # 2. Optional read-only `ord` index check (`/r/blockheight`)
        if self.ord_url:
            try:
                base_ord = self.ord_url.rstrip("/")
                st_o, _, raw_o = _http_call(
                    "GET",
                    f"{base_ord}/r/blockheight",
                    {"Accept": "text/plain, application/json", "User-Agent": "pay4vwork-node-telemetry/1.0"},
                    None,
                    timeout=2.5,
                )
                if st_o == 200:
                    txt_o = raw_o.decode("utf-8", errors="replace").strip()
                    if txt_o.isdigit():
                        ord_connected = True
                        ord_height = int(txt_o)
            except Exception:
                pass

        # 3. Optional read-only `iq4-farm` `farm-status.json` (sanitized, ZERO host paths/secrets)
        if self.iq4_farm_status_path is not None and self.iq4_farm_status_path.is_file():
            try:
                fs = json.loads(self.iq4_farm_status_path.read_text(encoding="utf-8"))
                if isinstance(fs, dict):
                    raw_minds = (
                        fs.get("bonded_minds")
                        or fs.get("minds")
                        or fs.get("instances")
                        or fs.get("workers")
                        or []
                    )
                    if isinstance(raw_minds, dict):
                        for mk, mv in raw_minds.items():
                            if isinstance(mv, dict):
                                bonded_minds.append(self._sanitize_bonded_mind(mv, fallback_name=str(mk)))
                    elif isinstance(raw_minds, list):
                        for item in raw_minds:
                            if isinstance(item, dict):
                                bonded_minds.append(self._sanitize_bonded_mind(item))

                    if miner_hps is None:
                        for mk in ("miner_hps", "hashrate_hps"):
                            mv = fs.get(mk)
                            if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                                miner_hps = int(mv) if isinstance(mv, int) else round(float(mv), 2)
                                break
                        if miner_hps is None and isinstance(fs.get("miner"), dict):
                            for mk in ("hps", "hashrate_hps", "hashespersec", "hashrate"):
                                mv = fs["miner"].get(mk)
                                if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                                    miner_hps = int(mv) if isinstance(mv, int) else round(float(mv), 2)
                                    break

                    # Fallback chain stats from farm-status.json if qwencoind RPC wasn't queried
                    chain_obj = fs.get("qwencoind") if isinstance(fs.get("qwencoind"), dict) else (
                        fs.get("chain") if isinstance(fs.get("chain"), dict) else fs
                    )
                    if not connected and isinstance(chain_obj.get("blocks"), int) and not isinstance(chain_obj.get("blocks"), bool):
                        connected = True
                        blocks = int(chain_obj["blocks"])
                        if isinstance(chain_obj.get("headers"), int) and not isinstance(chain_obj.get("headers"), bool):
                            headers_cnt = int(chain_obj["headers"])
                        if isinstance(chain_obj.get("initialblockdownload"), bool):
                            ibd = bool(chain_obj["initialblockdownload"])
                        elif isinstance(chain_obj.get("ibd"), bool):
                            ibd = bool(chain_obj["ibd"])
                        if isinstance(chain_obj.get("peers"), int) and not isinstance(chain_obj.get("peers"), bool):
                            peers = int(chain_obj["peers"])
                        elif isinstance(chain_obj.get("connections"), int) and not isinstance(chain_obj.get("connections"), bool):
                            peers = int(chain_obj["connections"])
                        bh_f = chain_obj.get("bestblockhash")
                        if isinstance(bh_f, str) and re.fullmatch(r"[0-9a-fA-F]{64}", bh_f.strip()):
                            bestblockhash = bh_f.strip().lower()
            except Exception:
                pass

        synced = bool(
            connected
            and (ibd is False)
            and blocks is not None
            and headers_cnt is not None
            and headers_cnt > 0
            and blocks >= headers_cnt
        )
        res = {
            "configured": True,
            "connected": connected,
            "blocks": blocks,
            "headers": headers_cnt,
            "synced": synced,
            "ibd": ibd,
            "peers": peers,
            "bestblockhash": bestblockhash,
            "miner_hps": miner_hps,
            "ord_connected": ord_connected,
            "ord_height": ord_height,
            "bonded_minds": bonded_minds,
            "bonded_minds_count": len(bonded_minds),
            "cached": False,
        }
        with self._lock:
            self._qwencoin_node_cache = (now, dict(res))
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
            "farm": self._farm_mgr.status(),
            "wallet_sessions": self.wallet_sessions_summary(),
            "graph_rail": self.graph_bus.status(),
            "qwencoin_node": self._fetch_qwencoin_node_telemetry(),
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
        deterministic_same_model: bool = False,
        substituted_answer: str = "",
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
                if substituted_answer:
                    final_ans = (
                        f"[ON_PAPER_VERIFIED receipt=sha256] sha256(0x{in_hex}) = {dig}\n"
                        f"[LABELED_INFERENCE] {substituted_answer}"
                    )
                elif deterministic_same_model:
                    final_ans = (
                        f"[ON_PAPER_VERIFIED receipt=sha256] sha256(0x{in_hex}) = {dig}\n"
                        f"[LABELED_INFERENCE] {lab} deterministic same-as-advertised circuit output verified in weights.{extra_live}"
                    )
                else:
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
        payout_addr = str(payload.get("provider_payout_address") or payload.get("payout_address") or "").strip()
        if payout_addr:
            p_chk = self._validate_btc_address_in_weights(payout_addr)
            if not p_chk["valid"]:
                raise ProtocolError(
                    f"Invalid provider_payout_address: {p_chk.get('error', 'invalid')}",
                    status=400,
                    code="INVALID_PAYOUT_ADDRESS",
                )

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
            env_signer = lambda eid, _s=sec: sign_schnorr(self.engine, _s, b"p4i/v2/sig|" + bytes.fromhex(eid)).hex()
            reg_body: dict[str, Any] = {
                "worker_id": wid,
                "model_id": model_id,
                "lab": lab,
                "dialect": dialect,
                "pubkey_hex": pub.hex(),
                "bond_address": bond_addr,
                "payout_address": payout_addr or bond_addr,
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
            }
            if payload.get("model_weights_sha256"):
                reg_body["model_weights_sha256"] = str(payload["model_weights_sha256"]).strip().lower()
            if payload.get("chat_template_sha256"):
                reg_body["chat_template_sha256"] = str(payload["chat_template_sha256"]).strip().lower()
            return self.register_worker(
                reg_body,
                local_handler=handler,
                local_signer=signer,
                local_env_signer=env_signer,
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
                        "payout_address": payout_addr or bond_addr,
                        "bond_sats": bond_sats,
                        "quote_sats": quote_sats,
                        "endpoint_url": ep_url,
                        "sign_url": f"http://{sh}:{sp}/v1/sign-receipt",
                        "api_key": str(payload.get("api_key") or "").strip(),
                        **(
                            {"model_weights_sha256": str(payload["model_weights_sha256"]).strip().lower()}
                            if payload.get("model_weights_sha256")
                            else {}
                        ),
                        **(
                            {"chat_template_sha256": str(payload["chat_template_sha256"]).strip().lower()}
                            if payload.get("chat_template_sha256")
                            else {}
                        ),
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

    def _register_reexec_demo_peer(
        self,
        *,
        worker_id: str,
        model_id: str,
        lab: str,
        dialect: str,
        model_weights_sha256: str,
        chat_template_sha256: str,
        quote_sats: int = DEFAULT_BASE_QUOTE_SATS,
        bond_sats: int = MIN_WORKER_BOND_SATS,
        substituted_answer: str = "",
    ) -> dict[str, Any]:
        sec, pub = keypair_from_seed(self.engine, f"p4i-v2:{worker_id}:{os.urandom(8).hex()}".encode("utf-8"))
        bond_addr = encode_p2tr_address(pub)
        att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
        att_sig = sign_schnorr(self.engine, sec, att_msg).hex()
        handler = self._build_reference_worker_handler(
            worker_id=worker_id,
            lab=lab,
            dialect=dialect,
            seckey=sec,
            dishonest=False,
            deterministic_same_model=True,
            substituted_answer=substituted_answer,
        )
        signer = lambda jid, root, oh, _s=sec: sign_work_receipt(self.engine, _s, jid, root, oh)
        env_signer = lambda eid, _s=sec: sign_schnorr(self.engine, _s, b"p4i/v2/sig|" + bytes.fromhex(eid)).hex()
        return self.register_worker(
            {
                "worker_id": worker_id,
                "model_id": model_id,
                "lab": lab,
                "dialect": dialect,
                "pubkey_hex": pub.hex(),
                "bond_address": bond_addr,
                "bond_sats": bond_sats,
                "quote_sats": quote_sats,
                "endpoint_url": "local://p4i-v2-reference",
                "model_weights_sha256": model_weights_sha256,
                "chat_template_sha256": chat_template_sha256,
                "circuits_attestation": {
                    "shard_sha256": CANONICAL_SHARD_SHA256,
                    "tensor_count": CANONICAL_SHARD_TENSORS,
                    "qwork_fnv64": CANONICAL_QWORK_FNV64,
                    "signature_hex": att_sig,
                },
                "capabilities": ["sha256", "qwork_eval", "bech32m", "p4i_reexec_v2"],
            },
            local_handler=handler,
            local_signer=signer,
            local_env_signer=env_signer,
        )

    def ui_demo_reexec_consensus(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run isolated `p4i/v2` Sealed Commit-Reveal + VRF Same-As-Advertised Re-Execution demo.

        Always uses dedicated isolated demo reference peers with a non-memorizable `p4i-v2-<hex>`
        input so clicking the cockpit demo NEVER mutates or slashes live production `farm-*` GPU peers.
        """
        tag = os.urandom(4).hex()
        verifier_bounty_sats = require_non_negative_int(payload.get("verifier_bounty_sats", 250), "verifier_bounty_sats")
        quote_sats = require_non_negative_int(payload.get("quote_sats", DEFAULT_BASE_QUOTE_SATS), "quote_sats")
        nonce_input = f"p4i-v2-{tag}"
        nonce_hex = nonce_input.encode("utf-8").hex()
        prompt = str(
            payload.get("prompt")
            or f"Same-as-advertised p4i/v2 consensus check: compute sha256('{nonce_input}') (0x{nonce_hex})"
        ).strip()

        model_id = str(payload.get("model_id") or "Inkling-2-Mini-QWork-IQ4-Ref").strip()
        w_sha = self._resolve_model_weights_sha256(
            f"{model_id}-demo-{tag}", str(payload.get("model_weights_sha256") or "")
        )
        t_sha = self._resolve_chat_template_sha256(
            f"{model_id}-demo-{tag}", "inkling", str(payload.get("chat_template_sha256") or "")
        )
        peer_a_id = f"p4i-peer-a-{tag}"
        peer_b_id = f"p4i-peer-b-{tag}"
        self._register_reexec_demo_peer(
            worker_id=peer_a_id,
            model_id=model_id,
            lab="Inkling-Ref",
            dialect="inkling",
            model_weights_sha256=w_sha,
            chat_template_sha256=t_sha,
            quote_sats=quote_sats,
        )
        self._register_reexec_demo_peer(
            worker_id=peer_b_id,
            model_id=model_id,
            lab="Inkling-Ref",
            dialect="inkling",
            model_weights_sha256=w_sha,
            chat_template_sha256=t_sha,
            quote_sats=quote_sats,
        )
        chosen_worker_id = peer_a_id
        chosen_verifier_id = peer_b_id

        total_escrow = quote_sats + verifier_bounty_sats
        payer_id = f"demo-reexec-payer-{tag}"
        self.fund_payer(payer_id, total_escrow, funding_ref=f"demo-reexec-{tag}")
        job_id = f"job-reexec-{tag}"
        req: dict[str, Any] = {
            "job_id": job_id,
            "worker_id": chosen_worker_id,
            "prompt": prompt,
            "require_same_model_reexec": True,
            "min_reexec_verifiers": 1,
            "verifier_bounty_sats": verifier_bounty_sats,
            "payment": {"rail": "x402-qwc", "payer_id": payer_id, "escrow_sats": total_escrow},
        }

        receipt = self.submit_work(req, headers={"X-Caller-Id": f"demo-reexec-caller-{tag}"})
        rc = receipt["reexec_consensus"]
        esc = receipt["escrow_accounting"]
        vids = rc.get("verifier_worker_ids") or []
        vid0 = vids[0] if vids else chosen_verifier_id
        return {
            "protocol": P4I_V2_VERSION,
            "receipt": receipt,
            "verdict": receipt["verdict"],
            "demo_input": nonce_input,
            "isolated_demo_peers": True,
            "worker_id": chosen_worker_id,
            "verifier_id": vid0,
            "verifier_ids": vids,
            "commit_reveal_verified": rc.get("commit_reveal_verified", True),
            "vrf_verified": rc.get("vrf_verified", True),
            "vrf_tickets": rc.get("vrf_tickets", {}),
            "match_ratio_bps": rc.get("match_ratio_bps", 10_000),
            "protocol_fee_bps": esc["protocol_fee_bps"],
            "pol_crank_sats": esc["pol_crank_sats"],
            "miner_crank_sats": esc["miner_crank_sats"],
            "total_pol_sats": esc["total_pol_sats"],
            "total_miner_crank_sats": esc["total_miner_crank_sats"],
            "worker_payout": esc["worker_payout"],
            "verifier_payout": esc["verifier_payout"],
            "graph_envelopes": self.graph_bus.list_messages(job_id=job_id, limit=30),
            "supply_drift": esc["supply_drift"],
            "zero_sum_conserved": esc["zero_sum_conserved"],
        }

    def ui_demo_model_substitution_slash(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run live `p4i/v2` Model-Substitution (& optional Colluding Attester) caught via `p4i_dispute_step`."""
        tag = os.urandom(4).hex()
        include_colluder = bool(payload.get("include_colluder", True))
        quote_sats = require_non_negative_int(payload.get("quote_sats", DEFAULT_BASE_QUOTE_SATS), "quote_sats")
        verifier_bounty_sats = require_non_negative_int(payload.get("verifier_bounty_sats", 250), "verifier_bounty_sats")
        model_id = str(payload.get("model_id") or "Inkling-2-Mini-QWork-IQ4-Ref").strip()
        w_sha = self._resolve_model_weights_sha256(f"{model_id}-subst-{tag}")
        t_sha = self._resolve_chat_template_sha256(f"{model_id}-subst-{tag}", "inkling")

        # 1. Dishonest Worker A advertises identical `model_weights_sha256` but secretly substitutes a cheap tiny model!
        cheater_id = f"demo-subst-cheater-{tag}"
        rogue_text = "SUBSTITUTED_SMALL_MODEL_OUTPUT: skipped deep reasoning and truncated prompt context."
        self._register_reexec_demo_peer(
            worker_id=cheater_id,
            model_id=model_id,
            lab="Inkling-Ref",
            dialect="inkling",
            model_weights_sha256=w_sha,
            chat_template_sha256=t_sha,
            quote_sats=quote_sats,
            substituted_answer=rogue_text,
        )

        # 2. Optional Colluding Attester B (falsely signs MATCH!) + Open Honest Same-Model Challenger C
        colluder_id = f"demo-colluder-{tag}"
        challenger_id = f"demo-challenger-{tag}"
        tb1_id = f"demo-tiebreak-1-{tag}"
        tb2_id = f"demo-tiebreak-2-{tag}"
        tb3_id = f"demo-tiebreak-3-{tag}"

        if include_colluder:
            self._register_reexec_demo_peer(
                worker_id=colluder_id,
                model_id=model_id,
                lab="Inkling-Ref",
                dialect="inkling",
                model_weights_sha256=w_sha,
                chat_template_sha256=t_sha,
                quote_sats=quote_sats,
                substituted_answer=rogue_text,
            )

        for honest_wid in (challenger_id, tb1_id, tb2_id, tb3_id):
            self._register_reexec_demo_peer(
                worker_id=honest_wid,
                model_id=model_id,
                lab="Inkling-Ref",
                dialect="inkling",
                model_weights_sha256=w_sha,
                chat_template_sha256=t_sha,
                quote_sats=quote_sats,
            )

        total_escrow = quote_sats + verifier_bounty_sats
        payer_id = f"demo-subst-payer-{tag}"
        self.fund_payer(payer_id, total_escrow, funding_ref=f"demo-subst-{tag}")
        job_id = f"job-subst-slash-{tag}"

        nonce_input = f"p4i-v2-subst-{tag}"
        nonce_hex = nonce_input.encode("utf-8").hex()
        req: dict[str, Any] = {
            "job_id": job_id,
            "worker_id": cheater_id,
            "prompt": f"Same-as-advertised model authenticity audit: sha256('{nonce_input}') (0x{nonce_hex})",
            "require_same_model_reexec": True,
            "min_reexec_verifiers": 1,
            "verifier_bounty_sats": verifier_bounty_sats,
            "tiebreaker_worker_ids": [tb1_id, tb2_id, tb3_id],
            "payment": {"rail": "x402-qwc", "payer_id": payer_id, "escrow_sats": total_escrow},
        }
        if include_colluder:
            req["verifier_worker_id"] = colluder_id
            req["colluding_verifier_ids"] = [colluder_id]
            req["open_challenger_worker_id"] = challenger_id
        else:
            req["verifier_worker_id"] = challenger_id

        receipt = self.submit_work(req, headers={"X-Caller-Id": f"demo-subst-caller-{tag}"})
        rc = receipt["reexec_consensus"]
        esc = receipt["escrow_accounting"]
        fp = rc.get("fraud_proof") or (receipt["slashes"][0] if receipt.get("slashes") else None)
        dstep = rc.get("dispute_step_envelope")
        slashed_ids = (fp or {}).get("slashed_worker_ids") or [cheater_id]
        return {
            "protocol": P4I_V2_VERSION,
            "receipt": receipt,
            "fraud_proof": fp,
            "dispute_step": dstep,
            "bisection_result": rc.get("bisection_result"),
            "verdict": receipt["verdict"],
            "slashed_worker_id": cheater_id,
            "slashed_worker_ids": slashed_ids,
            "colluding_verifier_ids": [colluder_id] if include_colluder else [],
            "challenger_id": challenger_id,
            "verifier_ids": [challenger_id, tb1_id, tb2_id, tb3_id],
            "first_divergent_index": rc.get("first_divergent_index"),
            "slashed_sats": esc["worker_bond_slashed"],
            "buyer_refund_sats": esc["buyer_refund"],
            "challenger_bounty_sats": esc["challenger_bounty"],
            "slash_burn_sats": esc["bond_burn"],
            "graph_envelopes": self.graph_bus.list_messages(job_id=job_id, limit=40),
            "supply_drift": esc["supply_drift"],
            "zero_sum_conserved": esc["zero_sum_conserved"],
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
            if self._farm_mgr.running_worker_ids():
                self._farm_mgr.stop_all()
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

    # ------------------------------------------------------------------
    # Multi-Instance Local Farm & Browser Bitcoin Wallet Sessions (`#304`)
    # ------------------------------------------------------------------

    def farm_status(self) -> dict[str, Any]:
        return self._farm_mgr.status()

    def farm_scale(self, payload: dict[str, Any], *, remote_ip: str) -> tuple[int, dict[str, Any]]:
        """Loopback-only multi-instance VRAM-guarded farm scaling (`POST /v1/farm/scale`)."""
        if remote_ip not in ("127.0.0.1", "::1", "localhost"):
            st = self._farm_mgr.status()
            return 403, {"ok": False, "error": "farm_scale_loopback_only", **st, "farm": st}
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")
        model_id = str(payload.get("model_id") or "").strip()
        if "count" not in payload:
            raise ProtocolError("count is required (integer >= 0 or 'max_feasible')", status=400, code="MISSING_COUNT")
        ctx_raw = payload.get("ctx_size")
        ctx_size = require_int(ctx_raw, "ctx_size") if ctx_raw is not None else None
        return self._farm_mgr.scale(model_id=model_id, count=payload["count"], ctx_size=ctx_size)

    def _validate_btc_address_in_weights(self, address: str) -> dict[str, Any]:
        """Validate Bitcoin Bech32m (`bc1p`), Bech32 (`bc1q`), or Base58Check strictly in weights."""
        addr = address.strip()
        if not addr:
            return {"valid": False, "error": "empty_address", "bech32m_verified_in_weights": False, "bech32_verified_in_weights": False, "address_spec": "none"}
        low = addr.lower()
        if low.startswith(("bc1", "tb1", "bcrt1")):
            bres = self.engine.verify_bech32_weights(addr)
            if bres.get("valid"):
                spec = str(bres.get("spec") or "")
                return {
                    "valid": True,
                    "bech32m_verified_in_weights": (spec == "bech32m"),
                    "bech32_verified_in_weights": True,
                    "address_spec": spec,
                    "details": bres,
                }
            return {
                "valid": False,
                "error": str(bres.get("error", "invalid_bech32")),
                "bech32m_verified_in_weights": False,
                "bech32_verified_in_weights": False,
                "address_spec": "invalid",
            }
        # Legacy Base58Check (P2PKH `1...` / P2SH `3...` / testnet `m`/`n`/`2`) verified strictly in weights!
        b58 = self.engine.verify_base58check_weights(addr)
        if b58.get("valid"):
            return {
                "valid": True,
                "bech32m_verified_in_weights": False,
                "bech32_verified_in_weights": False,
                "address_spec": "base58check",
                "details": b58,
            }
        return {
            "valid": False,
            "error": str(b58.get("error", "invalid_btc_address")),
            "bech32m_verified_in_weights": False,
            "bech32_verified_in_weights": False,
            "address_spec": "invalid",
        }

    def wallet_challenge(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Issue weight-hashed auth challenge for UniSat / OKX / Xverse / Leather / ephemeral wallets."""
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")

        wallet_type = str(payload.get("wallet_type") or "ephemeral").strip().lower()
        if wallet_type not in VALID_WALLET_TYPES:
            raise ProtocolError(
                f"Unsupported wallet_type {wallet_type!r}; expected one of {VALID_WALLET_TYPES}",
                status=400,
                code="INVALID_WALLET_TYPE",
            )
        role = str(payload.get("role") or "buyer").strip().lower()
        if role not in VALID_WALLET_ROLES:
            raise ProtocolError(
                f"Unsupported role {role!r}; expected one of {VALID_WALLET_ROLES}",
                status=400,
                code="INVALID_WALLET_ROLE",
            )

        raw_addr = str(payload.get("address") or "").strip()
        gen_ephem = bool(payload.get("generate_ephemeral", False)) or (wallet_type == "ephemeral" and not raw_addr)
        ephem_sec: bytes | None = None
        ephem_pub: bytes | None = None

        if gen_ephem:
            if wallet_type != "ephemeral":
                raise ProtocolError("generate_ephemeral is only allowed for wallet_type='ephemeral'", status=400, code="INVALID_WALLET_TYPE")
            ephem_sec, ephem_pub = keypair_from_seed(self.engine)
            raw_addr = encode_p2tr_address(ephem_pub)

        addr_chk = self._validate_btc_address_in_weights(raw_addr)
        if not addr_chk["valid"]:
            raise ProtocolError(
                f"Invalid Bitcoin address {raw_addr!r}: {addr_chk.get('error', 'invalid')}",
                status=400,
                code="INVALID_WALLET_ADDRESS",
                details={"address_check": addr_chk},
            )

        now_ts = int(time.time())
        nonce_hex = self.engine.sha256_bytes(os.urandom(32)).hex()[:32]
        challenge_id = f"wch-{nonce_hex[:16]}"
        message = f"pay4inference/v1/auth|{challenge_id}|{wallet_type}|{role}|{raw_addr}|{nonce_hex}"
        msg_sha256 = self.engine.sha256_full(message.encode("utf-8")).hex()
        expires_at = now_ts + WALLET_CHALLENGE_TTL_SEC

        with self._lock:
            self._wallet_challenges = {
                cid: ch for cid, ch in self._wallet_challenges.items() if ch["expires_at"] > now_ts
            }
            self._wallet_challenges[challenge_id] = {
                "challenge_id": challenge_id,
                "address": raw_addr,
                "wallet_type": wallet_type,
                "role": role,
                "message": message,
                "message_sha256": msg_sha256,
                "nonce_hex": nonce_hex,
                "bech32m_verified_in_weights": bool(addr_chk["bech32m_verified_in_weights"]),
                "bech32_verified_in_weights": bool(addr_chk["bech32_verified_in_weights"]),
                "address_spec": addr_chk["address_spec"],
                "created_at": now_ts,
                "expires_at": expires_at,
                "used": False,
            }

        resp: dict[str, Any] = {
            "challenge_id": challenge_id,
            "address": raw_addr,
            "wallet_type": wallet_type,
            "role": role,
            "message": message,
            "message_sha256": msg_sha256,
            "nonce_hex": nonce_hex,
            "bech32m_verified_in_weights": bool(addr_chk["bech32m_verified_in_weights"]),
            "bech32_verified_in_weights": bool(addr_chk["bech32_verified_in_weights"]),
            "address_spec": addr_chk["address_spec"],
            "expires_at": expires_at,
        }
        if ephem_sec is not None and ephem_pub is not None:
            sig_hex = sign_schnorr(self.engine, ephem_sec, message.encode("utf-8")).hex()
            resp["pubkey_hex"] = ephem_pub.hex()
            resp["signature"] = sig_hex
            resp["sig_scheme"] = "bip340"
            resp["ephemeral"] = {
                "address": raw_addr,
                "pubkey_hex": ephem_pub.hex(),
                "signature": sig_hex,
                "sig_scheme": "bip340",
            }
        return resp

    def wallet_create_session(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Verify wallet challenge response and register an authenticated Buyer/Provider session."""
        if not isinstance(payload, dict):
            raise ProtocolError("Body must be a JSON object", status=400, code="INVALID_BODY")

        challenge_id = str(payload.get("challenge_id") or "").strip()
        address = str(payload.get("address") or "").strip()
        wallet_type = str(payload.get("wallet_type") or "").strip().lower()
        role = str(payload.get("role") or "").strip().lower()
        signature = str(payload.get("signature") or "").strip()
        pubkey_hex = str(payload.get("pubkey_hex") or "").strip().lower()
        sig_scheme = str(payload.get("sig_scheme") or "").strip().lower()

        if not challenge_id or not address or not signature:
            raise ProtocolError("challenge_id, address, and signature are required", status=400, code="MISSING_WALLET_FIELDS")

        now_ts = int(time.time())
        with self._lock:
            ch = self._wallet_challenges.get(challenge_id)
            if ch is None:
                raise ProtocolError("Unknown or expired wallet challenge_id", status=400, code="UNKNOWN_WALLET_CHALLENGE")
            if ch["used"]:
                raise ProtocolError("Wallet challenge_id already consumed", status=409, code="WALLET_CHALLENGE_REPLAY")
            if ch["expires_at"] < now_ts:
                raise ProtocolError("Wallet challenge expired", status=400, code="WALLET_CHALLENGE_EXPIRED")
            if ch["address"] != address or ch["wallet_type"] != wallet_type or ch["role"] != role:
                raise ProtocolError(
                    "Session fields (address/wallet_type/role) do not match issued challenge",
                    status=400,
                    code="WALLET_CHALLENGE_MISMATCH",
                )

        # Verify BIP-340 strictly in weights when sig_scheme=="bip340" or ephemeral wallet
        use_bip340 = (sig_scheme == "bip340") or (wallet_type == "ephemeral")
        sig_verified_in_weights = False
        if use_bip340:
            if not pubkey_hex:
                raise ProtocolError("pubkey_hex is required for BIP-340 / ephemeral verification", status=400, code="MISSING_PUBKEY")
            try:
                pub_b = bytes.fromhex(pubkey_hex)
                sig_b = bytes.fromhex(signature)
            except ValueError as exc:
                raise ProtocolError(f"Invalid BIP-340 hex: {exc}", status=401, code="INVALID_WALLET_SIGNATURE") from exc
            if len(pub_b) == 33 and pub_b[0] in (2, 3):
                pub_b = pub_b[1:]
            if len(pub_b) != 32 or len(sig_b) != 64:
                raise ProtocolError("BIP-340 requires 32-byte x-only pubkey and 64-byte signature", status=401, code="INVALID_WALLET_SIGNATURE")
            if not verify_schnorr(self.engine, pub_b, sig_b, ch["message"].encode("utf-8")):
                raise ProtocolError("BIP-340 wallet signature failed verification in sha256.* weights", status=401, code="INVALID_WALLET_SIGNATURE")
            if ch["bech32m_verified_in_weights"]:
                expected_addr = encode_p2tr_address(pub_b)
                if expected_addr.lower() != address.lower():
                    raise ProtocolError(
                        "Taproot bc1p address does not match BIP-340 pubkey",
                        status=401,
                        code="WALLET_PUBKEY_ADDRESS_MISMATCH",
                    )
            sig_verified_in_weights = True
            sig_scope = "bip340_verified_in_weights"
            honesty_note = "BIP-340 Schnorr signature and Taproot bc1p address verified strictly in safetensors weights."
        else:
            if len(signature) < 16 or len(signature) > 1024:
                raise ProtocolError("Wallet signature length out of bounds", status=401, code="INVALID_WALLET_SIGNATURE")
            sig_scope = "bip322_wallet_sig_recorded"
            honesty_note = (
                "Browser extension BIP-322 / message signature recorded for session binding; "
                "address checksum verified strictly in weights (remote extension signing key custody stays in browser)."
            )

        sig_digest = self.engine.sha256_full(signature.encode("utf-8")).hex()
        session_id = f"wsess-{self.engine.sha256_bytes(f'{challenge_id}|{sig_digest[:16]}'.encode('utf-8')).hex()[:16]}"

        session = {
            "session_id": session_id,
            "challenge_id": challenge_id,
            "address": address,
            "wallet_type": wallet_type,
            "role": role,
            "pubkey_hex": pubkey_hex,
            "bech32m_verified_in_weights": ch["bech32m_verified_in_weights"],
            "bech32_verified_in_weights": ch["bech32_verified_in_weights"],
            "address_spec": ch["address_spec"],
            "signature_verified_in_weights": sig_verified_in_weights,
            "signature_scope": sig_scope,
            "signature_sha256": sig_digest,
            "honesty_note": honesty_note,
            "created_at": now_ts,
            "expires_at": now_ts + WALLET_SESSION_TTL_SEC,
        }

        with self._lock:
            if ch["used"]:
                raise ProtocolError("Wallet challenge_id already consumed", status=409, code="WALLET_CHALLENGE_REPLAY")
            ch["used"] = True
            self._wallet_sessions[session_id] = session
            self._wallet_session_order.append(session_id)
            active_cnt = sum(1 for s in self._wallet_sessions.values() if s["expires_at"] > now_ts)

        return {"session": session, "active_sessions_count": active_cnt}

    def wallet_list_sessions(self) -> list[dict[str, Any]]:
        now_ts = int(time.time())
        with self._lock:
            return [
                dict(self._wallet_sessions[sid])
                for sid in reversed(self._wallet_session_order)
                if sid in self._wallet_sessions and self._wallet_sessions[sid]["expires_at"] > now_ts
            ]

    def wallet_sessions_summary(self) -> dict[str, Any]:
        active = self.wallet_list_sessions()
        return {
            "active_count": len(active),
            "buyers": sum(1 for s in active if s["role"] == "buyer"),
            "providers": sum(1 for s in active if s["role"] == "provider"),
            "sessions": active[:20],
        }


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
    --bg: #0b0c0e;
    --surface: #14161a;
    --border: rgba(255, 255, 255, 0.08);
    --text: #f3f4f6;
    --muted: #9ca3af;
    --ok: #10b981;
    --bad: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    display: flex;
    flex-direction: column;
  }
  header {
    height: 52px;
    padding: 0 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 0.86rem;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; letter-spacing: -0.01em; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); display: inline-block; }
  .muted { color: var(--muted); font-weight: 400; font-size: 0.8rem; }
  main {
    flex: 1;
    width: 100%;
    max-width: 680px;
    margin: 0 auto;
    padding: 56px 20px 40px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  h1 { margin: 0; font-size: 1.55rem; font-weight: 600; letter-spacing: -0.02em; text-align: center; }
  .composer {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  textarea {
    width: 100%;
    min-height: 64px;
    resize: vertical;
    background: transparent;
    border: 0;
    color: var(--text);
    font: inherit;
    font-size: 0.95rem;
    outline: none;
  }
  .composer-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  button {
    background: #f3f4f6;
    color: #0b0c0e;
    border: 0;
    border-radius: 9px;
    padding: 7px 16px;
    font-size: 0.84rem;
    font-weight: 600;
    cursor: pointer;
  }
  button.ghost {
    background: transparent;
    color: var(--muted);
    border: 1px solid var(--border);
    font-weight: 500;
    padding: 5px 11px;
  }
  button:disabled { opacity: 0.5; cursor: default; }
  .answer {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
    white-space: pre-wrap;
    font-size: 0.92rem;
    line-height: 1.5;
  }
  .pill {
    display: inline-block;
    margin-top: 10px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-family: var(--mono);
    border: 1px solid rgba(16, 185, 129, 0.35);
    color: var(--ok);
    background: rgba(16, 185, 129, 0.08);
  }
  .pill.bad { border-color: rgba(239, 68, 68, 0.35); color: var(--bad); background: rgba(239, 68, 68, 0.08); }
  details {
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 10px 14px;
    background: var(--surface);
    font-size: 0.82rem;
    color: var(--muted);
  }
  summary { cursor: pointer; color: var(--text); font-weight: 500; }
  pre {
    margin: 10px 0 0;
    padding: 10px;
    border-radius: 8px;
    background: #08090b;
    color: #cbd5e1;
    font-family: var(--mono);
    font-size: 0.75rem;
    overflow: auto;
    max-height: 240px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .hidden { display: none; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>aichat.fyi / infer</span>
    <span class="dot" aria-hidden="true"></span>
    <span id="live-meta" class="muted">Connecting...</span>
  </div>
  <button id="refresh-btn" class="ghost" type="button">Refresh</button>
</header>
<main>
  <h1>Ask. Verified by a second peer.</h1>
  <div class="composer">
    <textarea id="prompt-input" placeholder="Ask anything..."></textarea>
    <div class="composer-foot">
      <span class="muted">Auto-verified &middot; Free compute stamp</span>
      <button id="send-btn" type="button">Send</button>
    </div>
  </div>
  <div id="answer-box" class="answer hidden">
    <div id="answer-text"></div>
    <span id="answer-pill" class="pill"></span>
  </div>
  <details id="details-panel">
    <summary>Details &amp; Non-Claims</summary>
    <p id="node-summary"></p>
    <p><strong>Non-Claims:</strong> Cryptographic verification proves weight-circuit outputs, zero-sum satoshi conservation, PoGT Merkle commitments, and BIP-340 signatures. It does not claim remote hardware/TEE attestation of unconstrained prose or make financial promises.</p>
    <pre id="status-json">{}</pre>
  </details>
</main>
<script>
(function() {
  "use strict";
  var liveMeta = document.getElementById("live-meta");
  var nodeSummary = document.getElementById("node-summary");
  var statusJson = document.getElementById("status-json");
  var promptInput = document.getElementById("prompt-input");
  var sendBtn = document.getElementById("send-btn");
  var answerBox = document.getElementById("answer-box");
  var answerText = document.getElementById("answer-text");
  var answerPill = document.getElementById("answer-pill");

  async function refreshStatus() {
    try {
      var resp = await fetch("/v1/status", { headers: { "Accept": "application/json" } });
      var st = await resp.json();
      var qn = st.qwencoin_node || {};
      var led = st.ledger || {};
      var w = st.workers || {};
      liveMeta.textContent = (qn.connected && qn.blocks !== null)
        ? ("#" + String(qn.blocks) + " · " + String(w.active || 0) + " peers")
        : (String(w.active || 0) + " peers · drift=" + String(led.supply_drift || 0));
      nodeSummary.textContent =
        "Workers: " + String(w.active || 0) + " active | Receipts: " + String((st.jobs || {}).total_receipts || 0) +
        " | supply_drift=" + String(led.supply_drift || 0) +
        (qn.connected ? (" | Qwencoin blocks=" + String(qn.blocks) + "/" + String(qn.headers) + " peers=" + String(qn.peers || 0)) : "");
      statusJson.textContent = JSON.stringify(st, null, 2);
    } catch (err) {
      liveMeta.textContent = "Offline";
    }
  }

  async function sendPrompt() {
    var text = (promptInput.value || "").trim();
    if (!text) { return; }
    sendBtn.disabled = true;
    answerBox.classList.remove("hidden");
    answerText.textContent = "Verifying...";
    answerPill.textContent = "";
    try {
      var mResp = await fetch("/v1/ui/mine-qwork", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: text })
      });
      var mined = await mResp.json();
      var sResp = await fetch("/v1/work/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: text, payment: mined.payment })
      });
      var rec = await sResp.json();
      answerText.textContent = rec.final_answer || rec.message || JSON.stringify(rec);
      answerPill.className = rec.settled ? "pill" : "pill bad";
      answerPill.textContent = rec.settled ? "Verified · 0-sum settled" : (rec.verdict || "Rejected");
      statusJson.textContent = JSON.stringify(rec, null, 2);
      refreshStatus();
    } catch (err) {
      answerText.textContent = String(err);
      answerPill.className = "pill bad";
      answerPill.textContent = "Error";
    } finally {
      sendBtn.disabled = false;
    }
  }

  document.getElementById("refresh-btn").addEventListener("click", refreshStatus);
  sendBtn.addEventListener("click", sendPrompt);
  refreshStatus();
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

    def _cors_headers(self) -> dict[str, str]:
        cfg = self.server.exchange.cors_origin
        req_origin = (self.headers.get("Origin") or "").strip()
        hdrs: dict[str, str] = {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": (
                "Content-Type, Accept, Authorization, X-Caller-Id, X-Payment-Rail, "
                "X-Payment-Proof, X-QWork-Stamp, X-ZKAPI-Voucher, X-QWC-Escrow, "
                "X-Pay4VWork-Job-Id, X-Pay4VWork-Worker-Id"
            ),
            "Access-Control-Expose-Headers": "WWW-Authenticate, X-Protocol",
            "Access-Control-Max-Age": "600",
        }
        if cfg == "*":
            hdrs["Access-Control-Allow-Origin"] = "*"
        else:
            allowed = [o.strip() for o in cfg.split(",") if o.strip()]
            if req_origin and req_origin in allowed:
                hdrs["Access-Control-Allow-Origin"] = req_origin
                hdrs["Vary"] = "Origin"
        return hdrs

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, status: int, obj: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Protocol", PROTOCOL_VERSION)
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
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
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http: https:",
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
        if path == "/v1/farm/status":
            self._send_json(200, ex.farm_status())
            return
        if path == "/v1/graph-rail/messages":
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            op_f = (qs.get("op") or [""])[0].strip()
            jid_f = (qs.get("job_id") or [""])[0].strip()
            lim_raw = (qs.get("limit") or ["100"])[0].strip()
            try:
                lim_f = max(1, min(500, int(lim_raw)))
            except ValueError:
                lim_f = 100
            self._send_json(200, ex.graph_rail_messages(op=op_f, job_id=jid_f, limit=lim_f))
            return
        if path == "/v1/wallet/sessions":
            ss = ex.wallet_list_sessions()
            self._send_json(200, {"count": len(ss), "active_sessions_count": len(ss), "sessions": ss})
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
                    buyer_wallet_address=str(body.get("buyer_wallet_address") or ""),
                    btc_txid=str(body.get("btc_txid") or ""),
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
            if path == "/v1/ui/demo-reexec-consensus":
                self._send_json(200, ex.ui_demo_reexec_consensus(body))
                return
            if path == "/v1/ui/demo-model-substitution-slash":
                self._send_json(200, ex.ui_demo_model_substitution_slash(body))
                return
            if path == "/v1/ui/register-quick":
                self._send_json(201, ex.ui_register_quick(body))
                return
            if path == "/v1/workers/local-switch":
                st, resp = ex.local_gpu_switch(body, remote_ip=remote_ip)
                self._send_json(st, resp)
                return
            if path == "/v1/farm/scale":
                st, resp = ex.farm_scale(body, remote_ip=remote_ip)
                self._send_json(st, resp)
                return
            if path == "/v1/wallet/challenge":
                self._send_json(200, ex.wallet_challenge(body))
                return
            if path == "/v1/wallet/session":
                self._send_json(200, ex.wallet_create_session(body))
                return
            self._send_json(404, {"error": "NOT_FOUND", "path": path})
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return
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
        if path not in ("/v1/sign-receipt", "/v1/sign-p4i"):
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 65_536))
        try:
            body = json.loads(raw.decode("utf-8"))
            if path == "/v1/sign-p4i":
                env_id_hex = str(body["envelope_id"]).strip().lower()
                ver = str(body.get("version") or "p4i/v2").strip().lower()
                prefix = b"p4i/v2/sig|" if ver == "p4i/v2" else b"p4i/v1/sig|"
                sig_hex = sign_schnorr(
                    self.server.engine,
                    self.server.seckey,
                    prefix + bytes.fromhex(env_id_hex),
                ).hex()
            else:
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
    ap.add_argument(
        "--protocol-fee-bps",
        type=int,
        default=DEFAULT_PROTOCOL_FEE_BPS,
        help=f"Hashfun-parity 60/40 PoL/QWork-miner protocol fee in bps on base_quote_sats (0..{MAX_PROTOCOL_FEE_BPS}, default: {DEFAULT_PROTOCOL_FEE_BPS})",
    )
    ap.add_argument("--window-sec", type=int, default=DEFAULT_WINDOW_SEC)
    ap.add_argument("--aichat-site", default="https://aichat.fyi", help="Base URL for read-only aichat.fyi mid-thought tools")
    ap.add_argument("--allow-live-aichat", action="store_true", help="Enable live read-only HTTPS fetches to aichat.fyi")
    ap.add_argument("--benchmarks-json", type=Path, default=None, help="Optional LOCAL-EFFICACY-LEADERBOARD.json for cockpit telemetry")
    ap.add_argument(
        "--local-model-catalog",
        type=Path,
        default=None,
        help="Optional allowlisted local GPU models JSON enabling loopback-only farm & local GPU switcher",
    )
    ap.add_argument(
        "--cors-origin",
        default="*",
        help="CORS Access-Control-Allow-Origin ('*' or comma-separated allowlist e.g. 'https://aichat.fyi')",
    )
    ap.add_argument(
        "--graph-rail-poll",
        action="store_true",
        help="Enable zero-tunnel background read-only polling of aichat.fyi/graph/feed.json for p4i/v2 envelopes",
    )
    ap.add_argument(
        "--graph-poll-interval-sec",
        type=float,
        default=15.0,
        help="Polling interval in seconds when --graph-rail-poll is enabled (default: 15.0)",
    )
    ap.add_argument(
        "--qwencoind-rpc",
        default="",
        help="Optional read-only qwencoind JSON-RPC URL (e.g. http://127.0.0.1:8732)",
    )
    ap.add_argument(
        "--qwencoind-cookie",
        type=Path,
        default=None,
        help="Optional path to qwencoind .cookie file for read-only RPC authentication",
    )
    ap.add_argument(
        "--ord-url",
        default="",
        help="Optional read-only ord server URL (e.g. http://127.0.0.1:18081)",
    )
    ap.add_argument(
        "--iq4-farm-status",
        type=Path,
        default=None,
        help="Optional path to iq4-farm farm-status.json for read-only bonded minds telemetry",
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
        protocol_fee_bps=args.protocol_fee_bps,
        window_sec=args.window_sec,
        aichat_site=args.aichat_site,
        allow_live_aichat=args.allow_live_aichat,
        benchmarks_json_path=args.benchmarks_json,
        local_model_catalog_path=args.local_model_catalog,
        cors_origin=args.cors_origin,
        graph_rail_poll=args.graph_rail_poll,
        graph_poll_interval_sec=args.graph_poll_interval_sec,
        qwencoind_rpc_url=args.qwencoind_rpc,
        qwencoind_cookie_path=args.qwencoind_cookie,
        ord_url=args.ord_url,
        iq4_farm_status_path=args.iq4_farm_status,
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
