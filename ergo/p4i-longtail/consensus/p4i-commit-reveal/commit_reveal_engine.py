#!/usr/bin/env python3
"""Pay4VerifiableInference (`p4i/v2`) Sealed Commit-Reveal State Machine & Anti-Copycat Engine.

Implements sealed cryptographic commit-reveal consensus for verifiable AI inference
strictly inside the compiled sparse `sha256.*` weight tensors of
`model-qwencoin-circuits.safetensors` (via `efficacy/fast_qwencoin_runtime.py`) with:

  - ZERO `hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`,
    `_sha1`, or `hmac` imports or calls (passes 9-module strict crypto poisoning).
  - ZERO floating-point arithmetic (`int` and `fractions.Fraction` only) across all
    satoshi bond accounting, forfeiture splits, supply conservation, and game-theory
    equilibrium proofs (`supply_drift == 0`).

Canonical `p4i/v2` Sealed Commitment:
    C_i = SHA256_weights(
        "p4i/v2/commit|" || job_id || pubkey || salt_i || output_sha256 || logprob_root
    )
where `pubkey`, `salt_i`, `output_sha256`, and `logprob_root` are exact 32-byte values
(64 lowercase hex characters each) and `job_id` is a non-empty UTF-8 identifier.

Security & Game-Theory Properties:
  1. Temporal anti-copycat barrier: zero reveals are accepted while `height <= commit_deadline`.
  2. Unsealed-entry barrier: reveals require a matching pre-deadline sealed commitment.
  3. Salt uniqueness: all-zero salts, per-round duplicates, and cross-round salt replays are rejected.
  4. Commit-without-reveal griefing deterrence: committed peers who fail to reveal by
     `reveal_deadline` forfeit 100% of their locked reveal bond (`burn + buyer_comp + honest_pool`),
     preserving exact integer zero-sum conservation (`supply_drift == 0`).
  5. Anti-copycat equilibrium: unlike naive unsealed `p4i/v1` (where copying Peer A's
     plaintext output at zero compute cost strictly dominates honest execution), sealed
     `p4i/v2` commit-reveal with reveal bond `B >= B_min` renders blind-guess copycatting
     and abort-griefing strictly negative-EV and strictly dominated by honest inference.
  6. Causal weight-dependence proof (`--ablate=round`): zeroing the `sha256.round` sparse
     weight tensors breaks commitment verification deterministically, proving hashes run
     inside the model weights rather than a hidden software fallback.

Honesty & Verification Scope Notice:
  Experimental, unaudited open-source research software — not financial or investment
  advice, and no promise of price, liquidity, or return. Valid signatures prove private-key
  possession only and do not prove distinct human operators; public addresses do not prove
  real-world identity. Sealed commit-reveal prevents on-wire output copycatting before
  reveal, but does not prevent out-of-band off-chain collusion between distinct keys
  controlled by a single operator (handled by independent stake-weighted slashing and
  open permissionless challenge windows).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from enum import Enum
from fractions import Fraction
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
import time
from typing import Any, Sequence

import numpy as np


# =============================================================================
# 1. Portable Repository & Circuits Shard Discovery (Zero Hardcoded Local Paths)
# =============================================================================

_HERE = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    """Locate the repository root containing `efficacy/fast_qwencoin_runtime.py`."""
    for candidate in (_HERE, *_HERE.parents):
        if (candidate / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return candidate
    if len(_HERE.parents) >= 3:
        return _HERE.parents[2]
    return _HERE


_REPO_ROOT = _discover_repo_root()
_EFFICACY_DIR = _REPO_ROOT / "efficacy"
if _EFFICACY_DIR.is_dir() and str(_EFFICACY_DIR) not in sys.path:
    sys.path.insert(0, str(_EFFICACY_DIR))

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


# =============================================================================
# 2. Protocol Constants & Canonical Circuit Pinning
# =============================================================================

PROTOCOL_VERSION = "p4i/v2"
COMMIT_DOMAIN_PREFIX = b"p4i/v2/commit|"
COMMIT_ENV_TAG = b"p4i/v2/commit-env|"
REVEAL_ENV_TAG = b"p4i/v2/reveal-env|"
RECEIPT_DOMAIN_TAG = b"p4i/v2/settle-receipt|"
LP_LEAF_DOMAIN = b"p4i/v2/lp-leaf|"
LP_NODE_DOMAIN = b"p4i/v2/lp-node|"
LP_EMPTY_DOMAIN = b"p4i/v2/lp-empty|"
BURN_OP_RETURN_TAG = "p4i:grief-forfeit"

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_SHARD_TENSORS = 252

# Embedded NIST FIPS 180-4 vectors for live self-test (zero external crypto libs)
NIST_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NIST_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

VALID_ABLATIONS: tuple[str, ...] = ("", "round", "pad", "schedule", "feed", "all")

BPS_DENOMINATOR = 10_000
DEFAULT_MIN_REVEAL_BOND_SATS = 100_000
DEFAULT_FORFEITURE_BURN_BPS = 5_000
DEFAULT_FORFEITURE_BUYER_COMP_BPS = 2_000
DEFAULT_FORFEITURE_HONEST_POOL_BPS = 3_000
MAX_JOB_ID_BYTES = 128
MAX_UINT64 = (1 << 64) - 1

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_ZERO_HEX64 = "0" * 64

# secp256k1 curve parameters (exact arbitrary-precision integers)
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_CIRCUITS_SHARD", "QWENCOIN_SHARD", "ERGO_QWENCOIN_SHARD"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            return Path(raw).expanduser().resolve(strict=True)
    candidates = (
        _REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
        _REPO_ROOT / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Could not locate {CANONICAL_SHARD_FILENAME!r}. "
        "Pass --shard <path> or set QWENCOIN_CIRCUITS_SHARD."
    )


# =============================================================================
# 3. Enums, Exceptions & Exact-Integer Validation (Zero Float)
# =============================================================================

class RoundPhase(str, Enum):
    """Lifecycle phase of a `p4i/v2` sealed commit-reveal round."""

    COMMIT_OPEN = "COMMIT_OPEN"
    REVEAL_OPEN = "REVEAL_OPEN"
    FINALIZED = "FINALIZED"


class CommitmentStatus(str, Enum):
    """Per-participant commitment state within a `p4i/v2` round."""

    COMMITTED = "COMMITTED"
    REVEALED_VALID = "REVEALED_VALID"
    FORFEITED_NO_REVEAL = "FORFEITED_NO_REVEAL"


class SettlementVerdict(str, Enum):
    """Deterministic finalization verdict for a `p4i/v2` commit-reveal round."""

    CONSENSUS_REVEALED_SETTLED = "CONSENSUS_REVEALED_SETTLED"
    CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE = "CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE"
    INSUFFICIENT_REVEALS_GRIEF_FORFEITED = "INSUFFICIENT_REVEALS_GRIEF_FORFEITED"
    REVEAL_DISAGREEMENT_ESCALATE_BISECTION = "REVEAL_DISAGREEMENT_ESCALATE_BISECTION"


class CommitRevealError(Exception):
    """Structured protocol violation with deterministic machine-readable `code`."""

    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details = details or {}


class ConservationViolationError(CommitRevealError):
    """Raised if closed-system integer satoshi supply would ever drift from zero."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__("SUPPLY_CONSERVATION_VIOLATION", message, details=details)


def require_exact_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Enforce exact `int` (strictly rejects `bool`, `float`, `str`, and out-of-range values)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise CommitRevealError(
            "INVALID_INTEGER_AMOUNT",
            f"{name} must be an exact int (no float/bool), got {type(value).__name__}",
        )
    if minimum is not None and value < minimum:
        raise CommitRevealError(
            "INTEGER_BELOW_MINIMUM",
            f"{name} must be >= {minimum}, got {value}",
        )
    if maximum is not None and value > maximum:
        raise CommitRevealError(
            "INTEGER_ABOVE_MAXIMUM",
            f"{name} must be <= {maximum}, got {value}",
        )
    return value


def normalize_hex64(value: Any, name: str) -> str:
    """Validate and normalize a 32-byte (64-hex-character) lowercase string."""
    if not isinstance(value, str):
        raise CommitRevealError("INVALID_HEX64", f"{name} must be a 64-char hex string")
    norm = value.strip().lower()
    if not _HEX64_RE.match(norm):
        raise CommitRevealError(
            "INVALID_HEX64",
            f"{name} must be exactly 64 lowercase hex characters, got len={len(norm)}",
        )
    return norm


def normalize_hex128(value: Any, name: str) -> str:
    """Validate and normalize a 64-byte (128-hex-character) BIP-340 signature hex string."""
    if not isinstance(value, str):
        raise CommitRevealError("INVALID_HEX128", f"{name} must be a 128-char hex string")
    norm = value.strip().lower()
    if not _HEX128_RE.match(norm):
        raise CommitRevealError(
            "INVALID_HEX128",
            f"{name} must be exactly 128 lowercase hex characters, got len={len(norm)}",
        )
    return norm


def validate_job_id(job_id: Any) -> str:
    """Validate `job_id` as a non-empty UTF-8 identifier without NUL bytes."""
    if not isinstance(job_id, str):
        raise CommitRevealError("INVALID_JOB_ID", "job_id must be a non-empty string")
    cleaned = job_id.strip()
    if not cleaned:
        raise CommitRevealError("INVALID_JOB_ID", "job_id must not be empty")
    raw = cleaned.encode("utf-8")
    if len(raw) > MAX_JOB_ID_BYTES:
        raise CommitRevealError(
            "INVALID_JOB_ID",
            f"job_id exceeds {MAX_JOB_ID_BYTES} UTF-8 bytes (got {len(raw)})",
        )
    if b"\x00" in raw:
        raise CommitRevealError("INVALID_JOB_ID", "job_id must not contain NUL bytes")
    return cleaned


def _ct_bytes_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without importing `hmac` or `hashlib`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def _canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization with sorted keys and compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# =============================================================================
# 4. Strictly Weight-Resident SHA-256 & Pure-Stdlib BIP-340 Schnorr (Zero Hashlib)
# =============================================================================

class WeightSha256Engine:
    """Thread-safe weight-resident arbitrary-length SHA-256 engine backed by `sha256.*` weights.

    Uses `FastErgoQwencoinWeights` from `efficacy/fast_qwencoin_runtime.py`:
      - Inputs `<= 120` bytes execute the 4 compiled sparse stages
        `sha256.{pad,schedule,round,feed}` directly.
      - Inputs `> 120` bytes execute exact FIPS 180-4 64-byte Merkle-Damgard chaining
        strictly through `sha256.{iv,schedule,round,feed}`.
      - ZERO `hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`,
        `_sha1`, or `hmac` imports or calls.
      - ZERO float literals or `float()` calls.
    """

    MAX_SINGLE_SHOT_BYTES = FastErgoQwencoinWeights.MAX_BYTES

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> None:
        if ablate not in VALID_ABLATIONS:
            raise ValueError(f"Unsupported ablation selector {ablate!r}; expected one of {VALID_ABLATIONS}")
        self.shard_path = (
            Path(shard_path).resolve(strict=True)
            if shard_path is not None
            else default_shard_path()
        )
        self.ablate = ablate
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(
            self.shard_path,
            ablate=ablate,
            qwork_mode="fp32_stream",
        )
        self._tag_hash_cache: dict[str, bytes] = {}
        self.sha256_calls: int = 0
        self.sha256_blocks: int = 0
        self.tagged_hash_calls: int = 0

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightSha256Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 over arbitrary-length `data` strictly in `sha256.*` weights."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Expected bytes-like input, got {type(data).__name__}")
        raw = bytes(data)
        n = len(raw)

        with self._lock:
            self.sha256_calls += 1
            if n <= self.MAX_SINGLE_SHOT_BYTES:
                self.sha256_blocks += 1 if n < 56 else (2 if n < 120 else 3)
                return self._weights.sha256_bytes(raw)

            bit_len = n * 8
            padded = bytearray(raw)
            padded.append(0x80)
            rem = len(padded) % 64
            pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
            if pad_zeros:
                padded.extend(b"\x00" * pad_zeros)
            padded.extend(struct.pack(">Q", bit_len))

            w = self._weights
            chain = w.iv64.copy()
            rev = w._rev
            sched_stage = w.schedule
            round_stage = w.round
            feed_stage = w.feed

            for off in range(0, len(padded), 64):
                blk = memoryview(padded)[off : off + 64]
                blk_bits = np.unpackbits(
                    np.frombuffer(blk, dtype=np.uint8), bitorder="big"
                ).astype(np.float64)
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
                    rs[288:352] = 0
                    rs[288 + t] = 1
                    work = round_stage.exec_1d()
                fs = feed_stage.prep_1d()
                fs[0:256] = chain
                fs[256:512] = work
                chain = feed_stage.exec_1d()
                self.sha256_blocks += 1

            if w.ablate == "" and not np.all((chain == 0) | (chain == 1)):
                raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
            bits = (chain.reshape(8, 32)[:, ::-1] * 2) > 1
            return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || data)` in weights."""
        with self._lock:
            self.tagged_hash_calls += 1
            if self.ablate != "":
                th = self.sha256_bytes(tag.encode("utf-8"))
            else:
                th = self._tag_hash_cache.get(tag)
                if th is None:
                    th = self.sha256_bytes(tag.encode("utf-8"))
                    self._tag_hash_cache[tag] = th
            return self.sha256_bytes(th + th + data)

    def shard_identity(self) -> dict[str, Any]:
        """Return verified shard metadata & live FIPS 180-4 weight self-test telemetry."""
        with self._lock:
            reader = self._weights.reader
            names = reader.tensor_names()
            sha_tensors = [n for n in names if n.startswith("sha256.")]
            got_empty = self.sha256_hex(b"")
            got_abc = self.sha256_hex(b"abc")
            return {
                "shard_filename": self.shard_path.name,
                "expected_shard_sha256": CANONICAL_SHARD_SHA256,
                "file_bytes": reader.file_size,
                "expected_file_bytes": CANONICAL_SHARD_BYTES,
                "file_bytes_match": reader.file_size == CANONICAL_SHARD_BYTES,
                "tensor_count": len(names),
                "expected_tensor_count": CANONICAL_SHARD_TENSORS,
                "tensor_count_match": len(names) == CANONICAL_SHARD_TENSORS,
                "sha256_tensor_count": len(sha_tensors),
                "ablate_mode": self.ablate,
                "in_weights": True,
                "zero_hashlib": True,
                "nist_empty_match": got_empty == NIST_EMPTY_SHA256,
                "nist_abc_match": got_abc == NIST_ABC_SHA256,
                "got_empty_sha256": got_empty,
                "got_abc_sha256": got_abc,
            }


# --- Pure-Stdlib Exact-Integer secp256k1 & BIP-340 Schnorr (Backed by Weight SHA-256) ---

def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _point_mul(k: int, point: tuple[int, int] | None = _SECP_G) -> tuple[int, int] | None:
    acc: tuple[int, int] | None = None
    addend = point
    scalar = k % _SECP_N
    while scalar > 0:
        if scalar & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return acc


def _lift_x(x: int) -> tuple[int, int] | None:
    if x < 0 or x >= _SECP_P:
        return None
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if pow(y, 2, _SECP_P) != y_sq:
        return None
    return (x, y if (y & 1) == 0 else _SECP_P - y)


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, int]:
    """Derive 32-byte BIP-340 x-only public key and even-y normalized scalar."""
    if len(seckey) != 32:
        raise ValueError("seckey must be exactly 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < _SECP_N):
        raise ValueError("seckey scalar out of secp256k1 range")
    pt = _point_mul(d0, _SECP_G)
    if pt is None:
        raise ValueError("Invalid secp256k1 point")
    px, py = pt
    d = d0 if (py & 1) == 0 else (_SECP_N - d0)
    return px.to_bytes(32, "big"), d


def sign_schnorr(
    crypto: WeightSha256Engine,
    seckey: bytes,
    msg: bytes,
    *,
    aux: bytes | None = None,
) -> bytes:
    """Compute a 64-byte BIP-340 Schnorr signature strictly using `sha256.*` weights."""
    aux32 = bytes(32) if aux is None else aux
    if len(aux32) != 32:
        raise ValueError("aux must be exactly 32 bytes")
    pub32, d = compute_xonly_pubkey(seckey)
    t_xor = d ^ int.from_bytes(crypto.tagged_hash("BIP0340/aux", aux32), "big")
    rand_h = crypto.tagged_hash("BIP0340/nonce", t_xor.to_bytes(32, "big") + pub32 + msg)
    k0 = int.from_bytes(rand_h, "big") % _SECP_N
    if k0 == 0:
        raise RuntimeError("Degenerate BIP-340 nonce k0 == 0")
    r_pt = _point_mul(k0, _SECP_G)
    if r_pt is None:
        raise RuntimeError("Degenerate BIP-340 point R")
    rx, ry = r_pt
    k = k0 if (ry & 1) == 0 else (_SECP_N - k0)
    rx32 = rx.to_bytes(32, "big")
    e = int.from_bytes(crypto.tagged_hash("BIP0340/challenge", rx32 + pub32 + msg), "big") % _SECP_N
    s = (k + e * d) % _SECP_N
    return rx32 + s.to_bytes(32, "big")


def verify_schnorr(
    crypto: WeightSha256Engine,
    pubkey: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly using `sha256.*` weights."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(int.from_bytes(pubkey, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e = int.from_bytes(crypto.tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _SECP_N
    r_pt = _point_add(_point_mul(s, _SECP_G), _point_mul((_SECP_N - e) % _SECP_N, pt))
    if r_pt is None or (r_pt[1] & 1) != 0 or r_pt[0] != r:
        return False
    return True


@dataclass(frozen=True)
class ParticipantKeypair:
    """Deterministic secp256k1 / BIP-340 participant keypair derived strictly in weights."""

    label: str
    seckey: bytes
    pubkey_hex: str

    @classmethod
    def from_seed(
        cls,
        crypto: WeightSha256Engine,
        label: str,
        domain: bytes = b"p4i/v2/test-identity",
    ) -> ParticipantKeypair:
        seed = crypto.sha256_bytes(domain + b"|" + label.encode("utf-8"))
        scalar = (int.from_bytes(seed, "big") % (_SECP_N - 1)) + 1
        sk = scalar.to_bytes(32, "big")
        pk, _ = compute_xonly_pubkey(sk)
        return cls(label=label, seckey=sk, pubkey_hex=pk.hex())


# =============================================================================
# 5. Canonical `p4i/v2` Commitment & Logprob Merkle Helpers (Strictly In Weights)
# =============================================================================

def compute_output_sha256(crypto: WeightSha256Engine, output: str | bytes) -> str:
    """Compute canonical `output_sha256` strictly inside `sha256.*` weights."""
    raw = output.encode("utf-8") if isinstance(output, str) else bytes(output)
    return crypto.sha256_hex(raw)


def compute_logprob_root(crypto: WeightSha256Engine, logprobs_milli_nats: Sequence[int]) -> str:
    """Compute a domain-separated binary Merkle root over exact-integer milli-nat logprobs.

    Every leaf (`27` bytes) and internal node (`79` bytes) fits inside the single-shot
    `<= 120` byte `sha256.{pad,schedule,round,feed}` sparse weight envelope.
    """
    if len(logprobs_milli_nats) == 0:
        return crypto.sha256_hex(LP_EMPTY_DOMAIN)

    level: list[bytes] = []
    for idx, val in enumerate(logprobs_milli_nats):
        mn = require_exact_int(val, f"logprobs_milli_nats[{idx}]")
        leaf_preimage = LP_LEAF_DOMAIN + struct.pack(">Iq", idx, mn)
        level.append(crypto.sha256_bytes(leaf_preimage))

    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            next_level.append(crypto.sha256_bytes(LP_NODE_DOMAIN + left + right))
        level = next_level
    return level[0].hex()


def derive_unique_salt(
    crypto: WeightSha256Engine,
    *,
    job_id: str,
    pubkey_hex: str,
    entropy_seed: bytes,
) -> str:
    """Derive a 32-byte non-zero participant salt strictly via `sha256.*` weights."""
    jid = validate_job_id(job_id)
    pk = normalize_hex64(pubkey_hex, "pubkey_hex")
    pre = b"p4i/v2/salt|" + jid.encode("utf-8") + bytes.fromhex(pk) + bytes(entropy_seed)
    salt = crypto.sha256_hex(pre)
    if salt == _ZERO_HEX64:
        salt = crypto.sha256_hex(pre + b"|retry")
    return salt


def build_commitment_preimage(
    *,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256_hex: str,
    logprob_root_hex: str,
) -> bytes:
    """Build canonical `p4i/v2` commitment byte preimage:

        "p4i/v2/commit|" || job_id || pubkey || salt_i || output_sha256 || logprob_root

    Because `pubkey`, `salt_i`, `output_sha256`, and `logprob_root` are fixed 32-byte
    fields, this concatenation is injective for every valid UTF-8 `job_id`.
    """
    jid = validate_job_id(job_id)
    pk = bytes.fromhex(normalize_hex64(pubkey_hex, "pubkey_hex"))
    salt = bytes.fromhex(normalize_hex64(salt_hex, "salt_hex"))
    out_dig = bytes.fromhex(normalize_hex64(output_sha256_hex, "output_sha256_hex"))
    lp_root = bytes.fromhex(normalize_hex64(logprob_root_hex, "logprob_root_hex"))
    return COMMIT_DOMAIN_PREFIX + jid.encode("utf-8") + pk + salt + out_dig + lp_root


def compute_commitment(
    crypto: WeightSha256Engine,
    *,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256_hex: str,
    logprob_root_hex: str,
) -> str:
    """Compute sealed `C_i = SHA256_weights("p4i/v2/commit|" || job_id || pubkey || salt_i || output_sha256 || logprob_root)`."""
    preimage = build_commitment_preimage(
        job_id=job_id,
        pubkey_hex=pubkey_hex,
        salt_hex=salt_hex,
        output_sha256_hex=output_sha256_hex,
        logprob_root_hex=logprob_root_hex,
    )
    return crypto.sha256_hex(preimage)


def sign_commit_envelope(
    crypto: WeightSha256Engine,
    *,
    seckey: bytes,
    job_id: str,
    pubkey_hex: str,
    commitment_hex: str,
    bond_sats: int,
    block_height: int,
) -> str:
    """Create a BIP-340 signature over a `p4i/v2` commit envelope strictly in weights."""
    jid = validate_job_id(job_id)
    pk = normalize_hex64(pubkey_hex, "pubkey_hex")
    c_hex = normalize_hex64(commitment_hex, "commitment_hex")
    bond = require_exact_int(bond_sats, "bond_sats", minimum=1, maximum=MAX_UINT64)
    bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)
    msg = COMMIT_ENV_TAG + crypto.sha256_bytes(
        _canonical_json_bytes(
            {
                "v": PROTOCOL_VERSION,
                "op": "commit",
                "job_id": jid,
                "pubkey": pk,
                "commitment": c_hex,
                "bond_sats": bond,
                "block_height": bh,
            }
        )
    )
    return sign_schnorr(crypto, seckey, msg).hex()


def verify_commit_envelope_sig(
    crypto: WeightSha256Engine,
    *,
    pubkey_hex: str,
    signature_hex: str,
    job_id: str,
    commitment_hex: str,
    bond_sats: int,
    block_height: int,
) -> bool:
    """Verify a BIP-340 commit envelope signature strictly in weights."""
    jid = validate_job_id(job_id)
    pk = normalize_hex64(pubkey_hex, "pubkey_hex")
    c_hex = normalize_hex64(commitment_hex, "commitment_hex")
    sig = normalize_hex128(signature_hex, "signature_hex")
    bond = require_exact_int(bond_sats, "bond_sats", minimum=1, maximum=MAX_UINT64)
    bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)
    msg = COMMIT_ENV_TAG + crypto.sha256_bytes(
        _canonical_json_bytes(
            {
                "v": PROTOCOL_VERSION,
                "op": "commit",
                "job_id": jid,
                "pubkey": pk,
                "commitment": c_hex,
                "bond_sats": bond,
                "block_height": bh,
            }
        )
    )
    return verify_schnorr(crypto, bytes.fromhex(pk), bytes.fromhex(sig), msg)


def sign_reveal_envelope(
    crypto: WeightSha256Engine,
    *,
    seckey: bytes,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256_hex: str,
    logprob_root_hex: str,
    block_height: int,
) -> str:
    """Create a BIP-340 signature over a `p4i/v2` reveal envelope strictly in weights."""
    jid = validate_job_id(job_id)
    pk = normalize_hex64(pubkey_hex, "pubkey_hex")
    salt = normalize_hex64(salt_hex, "salt_hex")
    out_dig = normalize_hex64(output_sha256_hex, "output_sha256_hex")
    lp_root = normalize_hex64(logprob_root_hex, "logprob_root_hex")
    bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)
    msg = REVEAL_ENV_TAG + crypto.sha256_bytes(
        _canonical_json_bytes(
            {
                "v": PROTOCOL_VERSION,
                "op": "reveal",
                "job_id": jid,
                "pubkey": pk,
                "salt": salt,
                "output_sha256": out_dig,
                "logprob_root": lp_root,
                "block_height": bh,
            }
        )
    )
    return sign_schnorr(crypto, seckey, msg).hex()


def verify_reveal_envelope_sig(
    crypto: WeightSha256Engine,
    *,
    pubkey_hex: str,
    signature_hex: str,
    job_id: str,
    salt_hex: str,
    output_sha256_hex: str,
    logprob_root_hex: str,
    block_height: int,
) -> bool:
    """Verify a BIP-340 reveal envelope signature strictly in weights."""
    jid = validate_job_id(job_id)
    pk = normalize_hex64(pubkey_hex, "pubkey_hex")
    salt = normalize_hex64(salt_hex, "salt_hex")
    out_dig = normalize_hex64(output_sha256_hex, "output_sha256_hex")
    lp_root = normalize_hex64(logprob_root_hex, "logprob_root_hex")
    sig = normalize_hex128(signature_hex, "signature_hex")
    bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)
    msg = REVEAL_ENV_TAG + crypto.sha256_bytes(
        _canonical_json_bytes(
            {
                "v": PROTOCOL_VERSION,
                "op": "reveal",
                "job_id": jid,
                "pubkey": pk,
                "salt": salt,
                "output_sha256": out_dig,
                "logprob_root": lp_root,
                "block_height": bh,
            }
        )
    )
    return verify_schnorr(crypto, bytes.fromhex(pk), bytes.fromhex(sig), msg)


# =============================================================================
# 6. Exact-Integer Closed-System Satoshi Ledger (`supply_drift == 0`, Zero Float)
# =============================================================================

@dataclass(frozen=True)
class LedgerEvent:
    """Immutable exact-integer accounting transition in the closed-system escrow ledger."""

    seq: int
    kind: str
    job_id: str
    actor: str
    amount_sats: int
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "job_id": self.job_id,
            "actor": self.actor,
            "amount_sats": self.amount_sats,
            "note": self.note,
        }


class ExactSatoshiLedger:
    """Exact-integer closed-system escrow and forfeiture ledger with zero supply drift."""

    def __init__(self) -> None:
        self._initial_supply_sats: int = 0
        self._available: dict[str, int] = {}
        self._locked_by_round: dict[str, int] = {}
        self._burned_sats: int = 0
        self._events: list[LedgerEvent] = []

    def _record(self, kind: str, job_id: str, actor: str, amount_sats: int, note: str) -> None:
        self._events.append(
            LedgerEvent(
                seq=len(self._events) + 1,
                kind=kind,
                job_id=job_id,
                actor=actor,
                amount_sats=amount_sats,
                note=note,
            )
        )

    def register_account(self, account_id: str, initial_balance_sats: int) -> int:
        if not isinstance(account_id, str) or not account_id.strip():
            raise CommitRevealError("INVALID_ACCOUNT_ID", "account_id must be a non-empty string")
        acct = account_id.strip()
        if acct in self._available:
            raise CommitRevealError("ACCOUNT_ALREADY_EXISTS", f"Account {acct!r} already registered")
        bal = require_exact_int(initial_balance_sats, "initial_balance_sats", minimum=0, maximum=MAX_UINT64)
        self._available[acct] = bal
        self._initial_supply_sats += bal
        self._record("MINT", "", acct, bal, "initial_balance")
        self.assert_conserved()
        return bal

    def balance_of(self, account_id: str) -> int:
        if account_id not in self._available:
            raise CommitRevealError("UNKNOWN_ACCOUNT", f"Account {account_id!r} is not registered")
        return self._available[account_id]

    def locked_in_round(self, job_id: str) -> int:
        return self._locked_by_round.get(job_id, 0)

    @property
    def burned_sats(self) -> int:
        return self._burned_sats

    @property
    def initial_supply_sats(self) -> int:
        return self._initial_supply_sats

    def lock_to_round(self, account_id: str, job_id: str, amount_sats: int, *, note: str) -> None:
        amt = require_exact_int(amount_sats, "amount_sats", minimum=0, maximum=MAX_UINT64)
        avail = self.balance_of(account_id)
        if avail < amt:
            raise CommitRevealError(
                "INSUFFICIENT_BALANCE",
                f"Account {account_id!r} has {avail} sats < required {amt} sats",
            )
        self._available[account_id] = avail - amt
        self._locked_by_round[job_id] = self._locked_by_round.get(job_id, 0) + amt
        self._record("LOCK", job_id, account_id, amt, note)
        self.assert_conserved()

    def release_from_round(self, job_id: str, account_id: str, amount_sats: int, *, note: str) -> None:
        amt = require_exact_int(amount_sats, "amount_sats", minimum=0, maximum=MAX_UINT64)
        if account_id not in self._available:
            raise CommitRevealError("UNKNOWN_ACCOUNT", f"Account {account_id!r} is not registered")
        locked = self._locked_by_round.get(job_id, 0)
        if locked < amt:
            raise ConservationViolationError(
                f"Round {job_id!r} locked escrow ({locked}) < release ({amt})"
            )
        self._locked_by_round[job_id] = locked - amt
        self._available[account_id] += amt
        self._record("RELEASE", job_id, account_id, amt, note)
        self.assert_conserved()

    def burn_from_round(self, job_id: str, amount_sats: int, *, note: str = BURN_OP_RETURN_TAG) -> None:
        amt = require_exact_int(amount_sats, "amount_sats", minimum=0, maximum=MAX_UINT64)
        locked = self._locked_by_round.get(job_id, 0)
        if locked < amt:
            raise ConservationViolationError(
                f"Round {job_id!r} locked escrow ({locked}) < burn ({amt})"
            )
        self._locked_by_round[job_id] = locked - amt
        self._burned_sats += amt
        self._record("BURN", job_id, "OP_RETURN", amt, note)
        self.assert_conserved()

    def conservation_snapshot(self) -> dict[str, Any]:
        """Compute exact integer supply conservation proof (`supply_drift == 0`)."""
        total_avail = sum(self._available.values())
        total_locked = sum(self._locked_by_round.values())
        current_total = total_avail + total_locked + self._burned_sats
        drift = current_total - self._initial_supply_sats
        non_neg = (
            self._burned_sats >= 0
            and all(v >= 0 for v in self._available.values())
            and all(v >= 0 for v in self._locked_by_round.values())
        )
        return {
            "initial_supply_sats": self._initial_supply_sats,
            "total_available_sats": total_avail,
            "total_locked_sats": total_locked,
            "total_burned_sats": self._burned_sats,
            "current_total_sats": current_total,
            "supply_drift": drift,
            "non_negative": non_neg,
            "conserved": (drift == 0) and non_neg,
            "event_count": len(self._events),
        }

    def assert_conserved(self) -> dict[str, Any]:
        snap = self.conservation_snapshot()
        if not snap["conserved"]:
            raise ConservationViolationError(
                f"Closed-system supply drift detected: drift={snap['supply_drift']}",
                details=snap,
            )
        return snap


# =============================================================================
# 7. Data Models for `p4i/v2` Commit-Reveal State Machine
# =============================================================================

@dataclass(frozen=True)
class RoundConfig:
    """Immutable configuration for a `p4i/v2` sealed commit-reveal inference round."""

    job_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    context_sha256: str
    commit_open_height: int
    commit_deadline: int
    reveal_deadline: int
    min_reveal_bond_sats: int = DEFAULT_MIN_REVEAL_BOND_SATS
    job_bounty_sats: int = 0
    min_participants: int = 2
    forfeiture_burn_bps: int = DEFAULT_FORFEITURE_BURN_BPS
    forfeiture_buyer_comp_bps: int = DEFAULT_FORFEITURE_BUYER_COMP_BPS
    forfeiture_honest_pool_bps: int = DEFAULT_FORFEITURE_HONEST_POOL_BPS
    require_signatures: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", validate_job_id(self.job_id))
        object.__setattr__(
            self, "model_weights_sha256", normalize_hex64(self.model_weights_sha256, "model_weights_sha256")
        )
        object.__setattr__(
            self, "chat_template_sha256", normalize_hex64(self.chat_template_sha256, "chat_template_sha256")
        )
        object.__setattr__(self, "context_sha256", normalize_hex64(self.context_sha256, "context_sha256"))

        c_open = require_exact_int(self.commit_open_height, "commit_open_height", minimum=0, maximum=MAX_UINT64)
        c_dead = require_exact_int(self.commit_deadline, "commit_deadline", minimum=0, maximum=MAX_UINT64)
        r_dead = require_exact_int(self.reveal_deadline, "reveal_deadline", minimum=0, maximum=MAX_UINT64)
        if c_dead <= c_open:
            raise CommitRevealError(
                "INVALID_DEADLINES",
                f"commit_deadline ({c_dead}) must be > commit_open_height ({c_open})",
            )
        if r_dead <= c_dead:
            raise CommitRevealError(
                "INVALID_DEADLINES",
                f"reveal_deadline ({r_dead}) must be > commit_deadline ({c_dead})",
            )

        require_exact_int(self.min_reveal_bond_sats, "min_reveal_bond_sats", minimum=1, maximum=MAX_UINT64)
        require_exact_int(self.job_bounty_sats, "job_bounty_sats", minimum=0, maximum=MAX_UINT64)
        require_exact_int(self.min_participants, "min_participants", minimum=1, maximum=1024)

        b_bps = require_exact_int(self.forfeiture_burn_bps, "forfeiture_burn_bps", minimum=0, maximum=BPS_DENOMINATOR)
        c_bps = require_exact_int(
            self.forfeiture_buyer_comp_bps, "forfeiture_buyer_comp_bps", minimum=0, maximum=BPS_DENOMINATOR
        )
        h_bps = require_exact_int(
            self.forfeiture_honest_pool_bps, "forfeiture_honest_pool_bps", minimum=0, maximum=BPS_DENOMINATOR
        )
        if b_bps + c_bps + h_bps != BPS_DENOMINATOR:
            raise CommitRevealError(
                "INVALID_FORFEITURE_SPLIT",
                f"Forfeiture split bps must sum to {BPS_DENOMINATOR}, got {b_bps + c_bps + h_bps}",
            )
        if not isinstance(self.require_signatures, bool):
            raise CommitRevealError("INVALID_CONFIG", "require_signatures must be a bool")

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": PROTOCOL_VERSION,
            "job_id": self.job_id,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "context_sha256": self.context_sha256,
            "commit_open_height": self.commit_open_height,
            "commit_deadline": self.commit_deadline,
            "reveal_deadline": self.reveal_deadline,
            "min_reveal_bond_sats": self.min_reveal_bond_sats,
            "job_bounty_sats": self.job_bounty_sats,
            "min_participants": self.min_participants,
            "forfeiture_burn_bps": self.forfeiture_burn_bps,
            "forfeiture_buyer_comp_bps": self.forfeiture_buyer_comp_bps,
            "forfeiture_honest_pool_bps": self.forfeiture_honest_pool_bps,
            "require_signatures": self.require_signatures,
        }


@dataclass
class CommitRecord:
    """Recorded sealed commitment for one participant in a `p4i/v2` round."""

    job_id: str
    pubkey_hex: str
    account_id: str
    commitment_hex: str
    bond_sats: int
    commit_height: int
    commit_sig_hex: str = ""
    commit_sig_verified: bool = False
    status: CommitmentStatus = CommitmentStatus.COMMITTED
    reveal_height: int | None = None
    salt_hex: str | None = None
    output_sha256_hex: str | None = None
    logprob_root_hex: str | None = None
    reveal_sig_hex: str = ""
    reveal_sig_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "pubkey_hex": self.pubkey_hex,
            "account_id": self.account_id,
            "commitment_hex": self.commitment_hex,
            "bond_sats": self.bond_sats,
            "commit_height": self.commit_height,
            "commit_sig_verified": self.commit_sig_verified,
            "status": self.status.value,
            "reveal_height": self.reveal_height,
            "salt_hex": self.salt_hex,
            "output_sha256_hex": self.output_sha256_hex,
            "logprob_root_hex": self.logprob_root_hex,
            "reveal_sig_verified": self.reveal_sig_verified,
        }


@dataclass(frozen=True)
class RejectedAttempt:
    """Forensic audit record of a rejected commit or reveal attempt."""

    op: str
    pubkey_hex: str
    block_height: int
    reason_code: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "pubkey_hex": self.pubkey_hex,
            "block_height": self.block_height,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class RoundSettlementReceipt:
    """Self-contained weight-hashed settlement receipt for a finalized `p4i/v2` round."""

    protocol: str
    job_id: str
    finalized_height: int
    verdict: SettlementVerdict
    consensus_reached: bool
    consensus_output_sha256: str | None
    consensus_logprob_roots: tuple[str, ...]
    committed_pubkeys: tuple[str, ...]
    revealed_pubkeys: tuple[str, ...]
    consensus_pubkeys: tuple[str, ...]
    forfeited_griefer_pubkeys: tuple[str, ...]
    round_inflow_sats: int
    job_bounty_sats: int
    total_committed_bonds_sats: int
    total_forfeited_sats: int
    burned_sats: int
    buyer_bounty_refund_sats: int
    buyer_grief_comp_sats: int
    bond_refunds_by_pubkey: dict[str, int]
    bounty_payouts_by_pubkey: dict[str, int]
    grief_bonus_by_pubkey: dict[str, int]
    round_outflow_sats: int
    round_drift_sats: int
    ledger_conservation: dict[str, Any]
    receipt_sha256: str
    in_weights: bool = True

    def body_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "job_id": self.job_id,
            "finalized_height": self.finalized_height,
            "verdict": self.verdict.value,
            "consensus_reached": self.consensus_reached,
            "consensus_output_sha256": self.consensus_output_sha256,
            "consensus_logprob_roots": list(self.consensus_logprob_roots),
            "committed_pubkeys": list(self.committed_pubkeys),
            "revealed_pubkeys": list(self.revealed_pubkeys),
            "consensus_pubkeys": list(self.consensus_pubkeys),
            "forfeited_griefer_pubkeys": list(self.forfeited_griefer_pubkeys),
            "round_inflow_sats": self.round_inflow_sats,
            "job_bounty_sats": self.job_bounty_sats,
            "total_committed_bonds_sats": self.total_committed_bonds_sats,
            "total_forfeited_sats": self.total_forfeited_sats,
            "burned_sats": self.burned_sats,
            "buyer_bounty_refund_sats": self.buyer_bounty_refund_sats,
            "buyer_grief_comp_sats": self.buyer_grief_comp_sats,
            "bond_refunds_by_pubkey": dict(sorted(self.bond_refunds_by_pubkey.items())),
            "bounty_payouts_by_pubkey": dict(sorted(self.bounty_payouts_by_pubkey.items())),
            "grief_bonus_by_pubkey": dict(sorted(self.grief_bonus_by_pubkey.items())),
            "round_outflow_sats": self.round_outflow_sats,
            "round_drift_sats": self.round_drift_sats,
            "ledger_conservation": dict(self.ledger_conservation),
            "in_weights": self.in_weights,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.body_dict()
        d["receipt_sha256"] = self.receipt_sha256
        return d

    def verify_receipt_hash(self, crypto: WeightSha256Engine) -> bool:
        expected = crypto.sha256_hex(RECEIPT_DOMAIN_TAG + _canonical_json_bytes(self.body_dict()))
        return _ct_bytes_equal(bytes.fromhex(expected), bytes.fromhex(self.receipt_sha256))


@dataclass
class CommitRevealRound:
    """Mutable state container for one `p4i/v2` commit-reveal round."""

    config: RoundConfig
    buyer_account: str
    commits_by_pubkey: dict[str, CommitRecord] = field(default_factory=dict)
    commitments_seen: set[str] = field(default_factory=set)
    used_salts: set[str] = field(default_factory=set)
    rejected_attempts: list[RejectedAttempt] = field(default_factory=list)
    finalized: bool = False
    settlement: RoundSettlementReceipt | None = None

    def phase_at(self, block_height: int) -> RoundPhase:
        bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)
        if self.finalized:
            return RoundPhase.FINALIZED
        if bh <= self.config.commit_deadline:
            return RoundPhase.COMMIT_OPEN
        return RoundPhase.REVEAL_OPEN


# =============================================================================
# 8. Sealed Commit-Reveal State Machine Engine (`CommitRevealEngine`)
# =============================================================================

class CommitRevealEngine:
    """Deterministic `p4i/v2` sealed commit-reveal state machine & zero-sum escrow engine."""

    def __init__(self, crypto: WeightSha256Engine) -> None:
        self.crypto = crypto
        self.ledger = ExactSatoshiLedger()
        self._rounds: dict[str, CommitRevealRound] = {}
        self._global_used_salts: dict[str, tuple[str, str]] = {}  # salt_hex -> (job_id, pubkey_hex)

    def register_account(self, account_id: str, initial_balance_sats: int) -> int:
        return self.ledger.register_account(account_id, initial_balance_sats)

    def balance_of(self, account_id: str) -> int:
        return self.ledger.balance_of(account_id)

    def conservation_snapshot(self) -> dict[str, Any]:
        return self.ledger.conservation_snapshot()

    def get_round(self, job_id: str) -> CommitRevealRound:
        jid = validate_job_id(job_id)
        if jid not in self._rounds:
            raise CommitRevealError("UNKNOWN_ROUND", f"No round exists for job_id={jid!r}")
        return self._rounds[jid]

    def open_round(self, config: RoundConfig, *, buyer_account: str) -> CommitRevealRound:
        """Open a new `p4i/v2` commit-reveal round and lock the buyer's job bounty escrow."""
        if config.job_id in self._rounds:
            raise CommitRevealError("DUPLICATE_JOB_ID", f"Round already exists for job_id={config.job_id!r}")
        if config.job_bounty_sats > 0:
            self.ledger.lock_to_round(
                buyer_account,
                config.job_id,
                config.job_bounty_sats,
                note="job_bounty_escrow",
            )
        else:
            # Verify buyer account exists even for zero-bounty rounds
            self.ledger.balance_of(buyer_account)
        rnd = CommitRevealRound(config=config, buyer_account=buyer_account)
        self._rounds[config.job_id] = rnd
        self.ledger.assert_conserved()
        return rnd

    def submit_commit(
        self,
        *,
        job_id: str,
        pubkey_hex: str,
        commitment_hex: str,
        bond_sats: int,
        block_height: int,
        account_id: str | None = None,
        signature_hex: str = "",
    ) -> CommitRecord:
        """Accept a sealed `p4i/v2` commitment before `commit_deadline` and lock its reveal bond."""
        rnd = self.get_round(job_id)
        cfg = rnd.config
        pk = normalize_hex64(pubkey_hex, "pubkey_hex")
        bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)

        def _reject(code: str, detail: str) -> None:
            rnd.rejected_attempts.append(RejectedAttempt("commit", pk, bh, code, detail))
            raise CommitRevealError(code, detail)

        if rnd.finalized:
            _reject("ROUND_ALREADY_FINALIZED", f"Round {cfg.job_id!r} is already finalized")
        if bh < cfg.commit_open_height:
            _reject(
                "COMMIT_WINDOW_NOT_OPEN",
                f"block_height {bh} < commit_open_height {cfg.commit_open_height}",
            )
        if bh > cfg.commit_deadline:
            _reject(
                "COMMIT_DEADLINE_PASSED",
                f"block_height {bh} > commit_deadline {cfg.commit_deadline}",
            )

        c_hex = normalize_hex64(commitment_hex, "commitment_hex")
        bond = require_exact_int(bond_sats, "bond_sats", minimum=0, maximum=MAX_UINT64)
        if bond < cfg.min_reveal_bond_sats:
            _reject(
                "INSUFFICIENT_REVEAL_BOND",
                f"bond_sats {bond} < min_reveal_bond_sats {cfg.min_reveal_bond_sats}",
            )
        if pk in rnd.commits_by_pubkey:
            _reject("DUPLICATE_COMMIT_FOR_PUBKEY", f"Pubkey {pk[:16]}... already committed")
        if c_hex in rnd.commitments_seen:
            _reject(
                "DUPLICATE_COMMITMENT_DIGEST",
                "Replay of an existing sealed commitment digest C_i is forbidden",
            )

        sig_verified = False
        if signature_hex or cfg.require_signatures:
            if not signature_hex:
                _reject("MISSING_COMMIT_SIGNATURE", "Round requires a valid BIP-340 commit signature")
            if not verify_commit_envelope_sig(
                self.crypto,
                pubkey_hex=pk,
                signature_hex=signature_hex,
                job_id=cfg.job_id,
                commitment_hex=c_hex,
                bond_sats=bond,
                block_height=bh,
            ):
                _reject("INVALID_COMMIT_SIGNATURE", "BIP-340 commit signature failed verification in weights")
            sig_verified = True

        acct = pk if account_id is None else account_id
        self.ledger.lock_to_round(acct, cfg.job_id, bond, note=f"reveal_bond:{pk[:16]}")

        rec = CommitRecord(
            job_id=cfg.job_id,
            pubkey_hex=pk,
            account_id=acct,
            commitment_hex=c_hex,
            bond_sats=bond,
            commit_height=bh,
            commit_sig_hex=signature_hex.strip().lower() if signature_hex else "",
            commit_sig_verified=sig_verified,
            status=CommitmentStatus.COMMITTED,
        )
        rnd.commits_by_pubkey[pk] = rec
        rnd.commitments_seen.add(c_hex)
        self.ledger.assert_conserved()
        return rec

    def submit_reveal(
        self,
        *,
        job_id: str,
        pubkey_hex: str,
        salt_hex: str,
        output_sha256_hex: str,
        logprob_root_hex: str,
        block_height: int,
        output_bytes: bytes | str | None = None,
        logprobs_milli_nats: Sequence[int] | None = None,
        signature_hex: str = "",
    ) -> CommitRecord:
        """Open a previously sealed commitment strictly inside `(commit_deadline, reveal_deadline]`."""
        rnd = self.get_round(job_id)
        cfg = rnd.config
        pk = normalize_hex64(pubkey_hex, "pubkey_hex")
        bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)

        def _reject(code: str, detail: str) -> None:
            rnd.rejected_attempts.append(RejectedAttempt("reveal", pk, bh, code, detail))
            raise CommitRevealError(code, detail)

        if rnd.finalized:
            _reject("ROUND_ALREADY_FINALIZED", f"Round {cfg.job_id!r} is already finalized")
        if bh <= cfg.commit_deadline:
            _reject(
                "PREMATURE_REVEAL_FORBIDDEN",
                f"Cannot reveal at height {bh} while commit window is open (deadline={cfg.commit_deadline})",
            )
        if bh > cfg.reveal_deadline:
            _reject(
                "REVEAL_DEADLINE_PASSED",
                f"block_height {bh} > reveal_deadline {cfg.reveal_deadline}",
            )

        rec = rnd.commits_by_pubkey.get(pk)
        if rec is None:
            _reject("NO_PRIOR_COMMITMENT", f"Pubkey {pk[:16]}... has no sealed commitment for {cfg.job_id!r}")
        if rec.status == CommitmentStatus.REVEALED_VALID:
            _reject("ALREADY_REVEALED", f"Pubkey {pk[:16]}... already revealed for {cfg.job_id!r}")

        salt = normalize_hex64(salt_hex, "salt_hex")
        out_dig = normalize_hex64(output_sha256_hex, "output_sha256_hex")
        lp_root = normalize_hex64(logprob_root_hex, "logprob_root_hex")

        if salt == _ZERO_HEX64:
            _reject("ZERO_SALT_FORBIDDEN", "All-zero 32-byte salt is forbidden")
        if salt in rnd.used_salts:
            _reject("DUPLICATE_SALT_IN_ROUND", "Salt already used in this commit-reveal round")
        if salt in self._global_used_salts:
            prev_job, prev_pk = self._global_used_salts[salt]
            _reject(
                "SALT_REUSE_DETECTED",
                f"Salt already consumed by job_id={prev_job!r} pubkey={prev_pk[:16]}...",
            )

        sig_verified = False
        if signature_hex or cfg.require_signatures:
            if not signature_hex:
                _reject("MISSING_REVEAL_SIGNATURE", "Round requires a valid BIP-340 reveal signature")
            if not verify_reveal_envelope_sig(
                self.crypto,
                pubkey_hex=pk,
                signature_hex=signature_hex,
                job_id=cfg.job_id,
                salt_hex=salt,
                output_sha256_hex=out_dig,
                logprob_root_hex=lp_root,
                block_height=bh,
            ):
                _reject("INVALID_REVEAL_SIGNATURE", "BIP-340 reveal signature failed verification in weights")
            sig_verified = True

        if output_bytes is not None:
            actual_out_dig = compute_output_sha256(self.crypto, output_bytes)
            if not _ct_bytes_equal(bytes.fromhex(actual_out_dig), bytes.fromhex(out_dig)):
                _reject(
                    "OUTPUT_DIGEST_MISMATCH",
                    "Revealed output payload does not hash to claimed output_sha256 in weights",
                )

        if logprobs_milli_nats is not None:
            actual_lp_root = compute_logprob_root(self.crypto, logprobs_milli_nats)
            if not _ct_bytes_equal(bytes.fromhex(actual_lp_root), bytes.fromhex(lp_root)):
                _reject(
                    "LOGPROB_ROOT_MISMATCH",
                    "Revealed milli-nat logprobs do not hash to claimed logprob_root in weights",
                )

        expected_commit = compute_commitment(
            self.crypto,
            job_id=cfg.job_id,
            pubkey_hex=pk,
            salt_hex=salt,
            output_sha256_hex=out_dig,
            logprob_root_hex=lp_root,
        )
        if not _ct_bytes_equal(bytes.fromhex(expected_commit), bytes.fromhex(rec.commitment_hex)):
            _reject(
                "COMMITMENT_MISMATCH",
                "Weight-resident SHA-256 opening does not match pre-deadline commitment C_i",
            )

        rec.status = CommitmentStatus.REVEALED_VALID
        rec.reveal_height = bh
        rec.salt_hex = salt
        rec.output_sha256_hex = out_dig
        rec.logprob_root_hex = lp_root
        rec.reveal_sig_hex = signature_hex.strip().lower() if signature_hex else ""
        rec.reveal_sig_verified = sig_verified

        rnd.used_salts.add(salt)
        self._global_used_salts[salt] = (cfg.job_id, pk)
        self.ledger.assert_conserved()
        return rec

    def finalize_round(self, job_id: str, *, block_height: int) -> RoundSettlementReceipt:
        """Finalize the round after `reveal_deadline`, forfeiting non-revealing griefers."""
        rnd = self.get_round(job_id)
        cfg = rnd.config
        bh = require_exact_int(block_height, "block_height", minimum=0, maximum=MAX_UINT64)

        if rnd.finalized:
            raise CommitRevealError("ROUND_ALREADY_FINALIZED", f"Round {cfg.job_id!r} is already finalized")
        if bh <= cfg.reveal_deadline:
            raise CommitRevealError(
                "REVEAL_WINDOW_STILL_OPEN",
                f"Cannot finalize at height {bh} <= reveal_deadline {cfg.reveal_deadline}",
            )

        ordered_pks = sorted(rnd.commits_by_pubkey.keys())
        revealed: list[CommitRecord] = []
        griefers: list[CommitRecord] = []

        for pk in ordered_pks:
            rec = rnd.commits_by_pubkey[pk]
            if rec.status == CommitmentStatus.REVEALED_VALID:
                revealed.append(rec)
            else:
                rec.status = CommitmentStatus.FORFEITED_NO_REVEAL
                griefers.append(rec)

        total_committed_bonds = sum(rnd.commits_by_pubkey[pk].bond_sats for pk in ordered_pks)
        round_inflow = cfg.job_bounty_sats + total_committed_bonds
        total_forfeited = sum(rec.bond_sats for rec in griefers)

        # 1. Refund 100% of honest revealers' locked reveal bonds.
        bond_refunds: dict[str, int] = {}
        for rec in revealed:
            self.ledger.release_from_round(
                cfg.job_id, rec.account_id, rec.bond_sats, note=f"reveal_bond_refund:{rec.pubkey_hex[:16]}"
            )
            bond_refunds[rec.pubkey_hex] = rec.bond_sats

        # 2. Exact-integer forfeiture distribution for commit-without-reveal griefers.
        burn_sats = (total_forfeited * cfg.forfeiture_burn_bps) // BPS_DENOMINATOR
        buyer_grief_comp = (total_forfeited * cfg.forfeiture_buyer_comp_bps) // BPS_DENOMINATOR
        honest_pool_target = total_forfeited - burn_sats - buyer_grief_comp
        grief_bonus: dict[str, int] = {}

        if total_forfeited > 0:
            if len(revealed) > 0:
                per_honest = honest_pool_target // len(revealed)
                honest_paid = per_honest * len(revealed)
                # Route indivisible integer dust deterministically to burn sink (zero drift).
                burn_sats += honest_pool_target - honest_paid
                if per_honest > 0:
                    for rec in revealed:
                        self.ledger.release_from_round(
                            cfg.job_id,
                            rec.account_id,
                            per_honest,
                            note=f"grief_forfeit_bonus:{rec.pubkey_hex[:16]}",
                        )
                        grief_bonus[rec.pubkey_hex] = per_honest
            else:
                # Zero honest revealers: route honest pool to burn so self-griefing cannot profit.
                burn_sats += honest_pool_target

            if buyer_grief_comp > 0:
                self.ledger.release_from_round(
                    cfg.job_id,
                    rnd.buyer_account,
                    buyer_grief_comp,
                    note="grief_buyer_compensation",
                )
            if burn_sats > 0:
                self.ledger.burn_from_round(cfg.job_id, burn_sats, note=BURN_OP_RETURN_TAG)

        # 3. Determine output_sha256 consensus among honest revealers.
        buckets: dict[str, list[CommitRecord]] = {}
        for rec in revealed:
            assert rec.output_sha256_hex is not None
            buckets.setdefault(rec.output_sha256_hex, []).append(rec)

        consensus_output: str | None = None
        consensus_recs: list[CommitRecord] = []
        if len(revealed) >= cfg.min_participants and buckets:
            ranked = sorted(buckets.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            top_out, top_recs = ranked[0]
            # Strict majority when > 2 revealers, or unanimous agreement when == 2 (or min_participants == 1).
            has_majority = (len(top_recs) * 2 > len(revealed)) and (len(top_recs) >= cfg.min_participants)
            if has_majority:
                consensus_output = top_out
                consensus_recs = top_recs

        consensus_reached = consensus_output is not None
        bounty_payouts: dict[str, int] = {}
        buyer_bounty_refund = 0

        if consensus_reached:
            n_win = len(consensus_recs)
            per_winner = cfg.job_bounty_sats // n_win
            bounty_rem = cfg.job_bounty_sats - (per_winner * n_win)
            if per_winner > 0:
                for rec in consensus_recs:
                    self.ledger.release_from_round(
                        cfg.job_id,
                        rec.account_id,
                        per_winner,
                        note=f"job_bounty_payout:{rec.pubkey_hex[:16]}",
                    )
                    bounty_payouts[rec.pubkey_hex] = per_winner
            if bounty_rem > 0:
                self.ledger.release_from_round(
                    cfg.job_id,
                    rnd.buyer_account,
                    bounty_rem,
                    note="job_bounty_integer_remainder_refund",
                )
                buyer_bounty_refund = bounty_rem
            verdict = (
                SettlementVerdict.CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE
                if griefers
                else SettlementVerdict.CONSENSUS_REVEALED_SETTLED
            )
        else:
            if cfg.job_bounty_sats > 0:
                self.ledger.release_from_round(
                    cfg.job_id,
                    rnd.buyer_account,
                    cfg.job_bounty_sats,
                    note="job_bounty_full_refund",
                )
                buyer_bounty_refund = cfg.job_bounty_sats
            verdict = (
                SettlementVerdict.INSUFFICIENT_REVEALS_GRIEF_FORFEITED
                if len(revealed) < cfg.min_participants
                else SettlementVerdict.REVEAL_DISAGREEMENT_ESCALATE_BISECTION
            )

        # 4. Verify zero residual escrow & exact zero-sum conservation.
        residual = self.ledger.locked_in_round(cfg.job_id)
        if residual != 0:
            raise ConservationViolationError(
                f"Residual locked escrow {residual} sats remaining in finalized round {cfg.job_id!r}"
            )
        round_outflow = (
            burn_sats
            + buyer_bounty_refund
            + buyer_grief_comp
            + sum(bond_refunds.values())
            + sum(bounty_payouts.values())
            + sum(grief_bonus.values())
        )
        round_drift = round_outflow - round_inflow
        if round_drift != 0:
            raise ConservationViolationError(
                f"Per-round conservation drift {round_drift} != 0 (in={round_inflow}, out={round_outflow})"
            )
        cons_snap = self.ledger.assert_conserved()

        consensus_lp_roots = tuple(
            sorted({rec.logprob_root_hex for rec in consensus_recs if rec.logprob_root_hex is not None})
        )
        draft_receipt = RoundSettlementReceipt(
            protocol=PROTOCOL_VERSION,
            job_id=cfg.job_id,
            finalized_height=bh,
            verdict=verdict,
            consensus_reached=consensus_reached,
            consensus_output_sha256=consensus_output,
            consensus_logprob_roots=consensus_lp_roots,
            committed_pubkeys=tuple(ordered_pks),
            revealed_pubkeys=tuple(rec.pubkey_hex for rec in revealed),
            consensus_pubkeys=tuple(rec.pubkey_hex for rec in consensus_recs),
            forfeited_griefer_pubkeys=tuple(rec.pubkey_hex for rec in griefers),
            round_inflow_sats=round_inflow,
            job_bounty_sats=cfg.job_bounty_sats,
            total_committed_bonds_sats=total_committed_bonds,
            total_forfeited_sats=total_forfeited,
            burned_sats=burn_sats,
            buyer_bounty_refund_sats=buyer_bounty_refund,
            buyer_grief_comp_sats=buyer_grief_comp,
            bond_refunds_by_pubkey=bond_refunds,
            bounty_payouts_by_pubkey=bounty_payouts,
            grief_bonus_by_pubkey=grief_bonus,
            round_outflow_sats=round_outflow,
            round_drift_sats=round_drift,
            ledger_conservation=cons_snap,
            receipt_sha256=_ZERO_HEX64,
            in_weights=True,
        )
        receipt_hash = self.crypto.sha256_hex(
            RECEIPT_DOMAIN_TAG + _canonical_json_bytes(draft_receipt.body_dict())
        )
        receipt = RoundSettlementReceipt(
            **{
                **{f.name: getattr(draft_receipt, f.name) for f in draft_receipt.__dataclass_fields__.values()},
                "receipt_sha256": receipt_hash,
            }
        )
        rnd.finalized = True
        rnd.settlement = receipt
        return receipt


# =============================================================================
# 9. Exact-Rational Anti-Copycat & Anti-Griefing Game-Theory Engine (Zero Float)
# =============================================================================

def _frac_to_dict(q: Fraction) -> dict[str, Any]:
    return {
        "num": q.numerator,
        "den": q.denominator,
        "exact": f"{q.numerator}/{q.denominator}",
    }


def _strictly_greater_int(q: Fraction) -> int:
    """Smallest integer strictly greater than rational `q` (exact integer arithmetic)."""
    return (q.numerator // q.denominator) + 1


@dataclass(frozen=True)
class GameTheoryAnalysis:
    """Exact rational (`Fraction`, ZERO float) payoff & dominance analysis for `p4i/v2`."""

    bounty_share_sats: int
    honest_compute_cost_sats: int
    cheap_guess_cost_sats: int
    reveal_bond_sats: int
    wrong_reveal_slash_sats: int
    guess_space_size: int
    grief_external_gain_sats: int
    expected_payoff_honest: Fraction
    expected_payoff_unsealed_copycat: Fraction
    expected_payoff_copycat_abort: Fraction
    expected_payoff_copycat_reveal_wrong: Fraction
    expected_payoff_copycat_best: Fraction
    expected_payoff_griefer: Fraction
    honest_participation_profitable: bool
    unsealed_copycat_dominates: bool
    sealed_honest_strictly_dominates: bool
    copycat_negative_ev: bool
    griefer_negative_ev: bool
    dominance_margin_sats: Fraction
    min_bond_dominates_copycat_abort_sats: int
    min_bond_negative_ev_copycat_abort_sats: int
    min_bond_anti_grief_sats: int
    recommended_min_reveal_bond_sats: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "inputs": {
                "bounty_share_sats": self.bounty_share_sats,
                "honest_compute_cost_sats": self.honest_compute_cost_sats,
                "cheap_guess_cost_sats": self.cheap_guess_cost_sats,
                "reveal_bond_sats": self.reveal_bond_sats,
                "wrong_reveal_slash_sats": self.wrong_reveal_slash_sats,
                "guess_space_size": self.guess_space_size,
                "grief_external_gain_sats": self.grief_external_gain_sats,
            },
            "expected_payoffs_sats": {
                "honest_execute_commit_reveal": _frac_to_dict(self.expected_payoff_honest),
                "naive_unsealed_copycat": _frac_to_dict(self.expected_payoff_unsealed_copycat),
                "sealed_copycat_abort_on_miss": _frac_to_dict(self.expected_payoff_copycat_abort),
                "sealed_copycat_reveal_wrong": _frac_to_dict(self.expected_payoff_copycat_reveal_wrong),
                "sealed_copycat_best_response": _frac_to_dict(self.expected_payoff_copycat_best),
                "commit_without_reveal_griefer": _frac_to_dict(self.expected_payoff_griefer),
            },
            "equilibria": {
                "honest_participation_profitable": self.honest_participation_profitable,
                "unsealed_copycat_dominates": self.unsealed_copycat_dominates,
                "sealed_honest_strictly_dominates": self.sealed_honest_strictly_dominates,
                "copycat_negative_ev": self.copycat_negative_ev,
                "griefer_negative_ev": self.griefer_negative_ev,
                "dominance_margin_sats": _frac_to_dict(self.dominance_margin_sats),
            },
            "exact_bond_thresholds_sats": {
                "min_bond_dominates_copycat_abort": self.min_bond_dominates_copycat_abort_sats,
                "min_bond_negative_ev_copycat_abort": self.min_bond_negative_ev_copycat_abort_sats,
                "min_bond_anti_grief": self.min_bond_anti_grief_sats,
                "recommended_min_reveal_bond": self.recommended_min_reveal_bond_sats,
            },
        }


def analyze_commit_reveal_game(
    *,
    bounty_share_sats: int,
    honest_compute_cost_sats: int,
    cheap_guess_cost_sats: int = 0,
    reveal_bond_sats: int = DEFAULT_MIN_REVEAL_BOND_SATS,
    wrong_reveal_slash_sats: int = DEFAULT_MIN_REVEAL_BOND_SATS,
    guess_space_size: int = 1_000,
    grief_external_gain_sats: int = 10_000,
) -> GameTheoryAnalysis:
    """Compute exact rational expected payoffs and minimum reveal-bond thresholds (ZERO float).

    Proves two contrasting equilibria:
      - Unsealed `p4i/v1`: copying Peer A's plaintext output at cost 0 gives `E = R > R - c_h`,
        so lazy copycatting strictly dominates honest execution whenever `c_h > 0`.
      - Sealed `p4i/v2`: a copycat who does not run the advertised model must commit blind
        with guess success probability `1 / M`. On miss `(M - 1) / M`, aborting forfeits
        reveal bond `B` and revealing a wrong output forfeits slash `S`. Honest execution
        strictly dominates every copycat and griefing strategy with strictly negative
        attacker EV whenever `B >= recommended_min_reveal_bond_sats` and `S >= min_bond_negative_ev`.
    """
    r = require_exact_int(bounty_share_sats, "bounty_share_sats", minimum=1, maximum=MAX_UINT64)
    c_h = require_exact_int(honest_compute_cost_sats, "honest_compute_cost_sats", minimum=0, maximum=MAX_UINT64)
    c_g = require_exact_int(cheap_guess_cost_sats, "cheap_guess_cost_sats", minimum=0, maximum=MAX_UINT64)
    b = require_exact_int(reveal_bond_sats, "reveal_bond_sats", minimum=1, maximum=MAX_UINT64)
    s = require_exact_int(wrong_reveal_slash_sats, "wrong_reveal_slash_sats", minimum=0, maximum=MAX_UINT64)
    m = require_exact_int(guess_space_size, "guess_space_size", minimum=2)
    g = require_exact_int(grief_external_gain_sats, "grief_external_gain_sats", minimum=0, maximum=MAX_UINT64)

    e_honest = Fraction(r - c_h, 1)
    e_unsealed_copycat = Fraction(r, 1)
    e_copycat_abort = Fraction(r - (m - 1) * b, m) - Fraction(c_g, 1)
    e_copycat_reveal = Fraction(r - (m - 1) * s, m) - Fraction(c_g, 1)
    e_copycat_best = e_copycat_abort if e_copycat_abort >= e_copycat_reveal else e_copycat_reveal
    e_griefer = Fraction(g - b, 1)

    # Exact closed-form thresholds:
    # 1) E_honest > E_copycat_abort  <=>  B > (M*(c_h - c_g))/(M - 1) - R
    q_dom = Fraction(m * (c_h - c_g), m - 1) - Fraction(r, 1)
    min_b_dom = max(1, _strictly_greater_int(q_dom))

    # 2) E_copycat_abort < 0  <=>  B > (R - M*c_g)/(M - 1)
    q_neg = Fraction(r - m * c_g, m - 1)
    min_b_neg = max(1, _strictly_greater_int(q_neg))

    # 3) E_griefer < 0  <=>  B > G
    min_b_grief = g + 1

    rec_min_bond = max(min_b_dom, min_b_neg, min_b_grief)

    best_adversary = e_copycat_best if e_copycat_best >= e_griefer else e_griefer
    margin = e_honest - best_adversary

    return GameTheoryAnalysis(
        bounty_share_sats=r,
        honest_compute_cost_sats=c_h,
        cheap_guess_cost_sats=c_g,
        reveal_bond_sats=b,
        wrong_reveal_slash_sats=s,
        guess_space_size=m,
        grief_external_gain_sats=g,
        expected_payoff_honest=e_honest,
        expected_payoff_unsealed_copycat=e_unsealed_copycat,
        expected_payoff_copycat_abort=e_copycat_abort,
        expected_payoff_copycat_reveal_wrong=e_copycat_reveal,
        expected_payoff_copycat_best=e_copycat_best,
        expected_payoff_griefer=e_griefer,
        honest_participation_profitable=(e_honest > 0),
        unsealed_copycat_dominates=(e_unsealed_copycat > e_honest),
        sealed_honest_strictly_dominates=(e_honest > best_adversary),
        copycat_negative_ev=(e_copycat_best < 0),
        griefer_negative_ev=(e_griefer < 0),
        dominance_margin_sats=margin,
        min_bond_dominates_copycat_abort_sats=min_b_dom,
        min_bond_negative_ev_copycat_abort_sats=min_b_neg,
        min_bond_anti_grief_sats=min_b_grief,
        recommended_min_reveal_bond_sats=rec_min_bond,
    )


# =============================================================================
# 10. Live Anti-Copycat Cryptographic Proof & `--ablate=round` Break Proof
# =============================================================================

def _hamming_bits_hex(hex_a: str, hex_b: str) -> int:
    """Exact integer Hamming bit distance between two equal-length hex digests."""
    a = int(hex_a, 16)
    b = int(hex_b, 16)
    return (a ^ b).bit_count()


def run_anti_copycat_proof(crypto: WeightSha256Engine) -> dict[str, Any]:
    """Execute a live cryptographic proof that a copycat cannot match `output_sha256`
    before reveal without running the advertised model (strictly in `sha256.*` weights).

    Tests 5 adversarial vectors end-to-end:
      1. Raw commitment replay (`C_copycat == C_honest`) rejected at commit (`DUPLICATE_COMMITMENT_DIGEST`).
      2. Premature reveal fishing (`height <= commit_deadline`) rejected (`PREMATURE_REVEAL_FORBIDDEN`).
      3. Late post-reveal commit (`height > commit_deadline`) and unsealed jump-in reveal rejected.
      4. Blind-guess pre-deadline commit followed by bait-and-switch reveal using Peer A's
         revealed `output_sha256` rejected strictly in `sha256.*` weights (`COMMITMENT_MISMATCH`),
         and salt replay rejected (`SALT_REUSE_DETECTED`); copycat abort triggers 100% reveal-bond
         forfeiture with `supply_drift == 0`.
      5. Salt hiding & avalanche distance proof in `sha256.*` weights showing commitments to
         identical outputs with distinct salts are unlinkable (~128/256 bits flipped) and a
         1-byte output perturbation flips ~128/256 commitment bits.
    """
    job_id = "p4i-v2-anti-copycat-proof-001"
    model_sha = crypto.sha256_hex(b"advertised-model-weights-v2")
    tmpl_sha = crypto.sha256_hex(b"advertised-chat-template-v2")
    ctx_sha = crypto.sha256_hex(b"user: solve exact integer invariant over 252 tensors")

    honest_a = ParticipantKeypair.from_seed(crypto, "honest-worker-A")
    honest_b = ParticipantKeypair.from_seed(crypto, "honest-verifier-B")
    copycat_c = ParticipantKeypair.from_seed(crypto, "copycat-blind-C")
    copycat_d = ParticipantKeypair.from_seed(crypto, "copycat-late-D")

    engine = CommitRevealEngine(crypto)
    engine.register_account("buyer-main", 500_000)
    engine.register_account(honest_a.pubkey_hex, 200_000)
    engine.register_account(honest_b.pubkey_hex, 200_000)
    engine.register_account(copycat_c.pubkey_hex, 200_000)
    engine.register_account(copycat_d.pubkey_hex, 200_000)

    cfg = RoundConfig(
        job_id=job_id,
        model_weights_sha256=model_sha,
        chat_template_sha256=tmpl_sha,
        context_sha256=ctx_sha,
        commit_open_height=100,
        commit_deadline=110,
        reveal_deadline=120,
        min_reveal_bond_sats=100_000,
        job_bounty_sats=10_000,
        min_participants=2,
        require_signatures=True,
    )
    engine.open_round(cfg, buyer_account="buyer-main")

    # True model output & logprobs computed by Honest Peers A and B independently.
    true_output = b"Verified theorem result: exact integer conservation drift == 0 across all 252 tensors."
    true_out_sha = compute_output_sha256(crypto, true_output)
    true_lp_mn = [-12, -5, -18, -3, -9, -11, -4, -7]
    true_lp_root = compute_logprob_root(crypto, true_lp_mn)

    salt_a = derive_unique_salt(crypto, job_id=job_id, pubkey_hex=honest_a.pubkey_hex, entropy_seed=b"rng-A-01")
    salt_b = derive_unique_salt(crypto, job_id=job_id, pubkey_hex=honest_b.pubkey_hex, entropy_seed=b"rng-B-02")

    c_a = compute_commitment(
        crypto,
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        salt_hex=salt_a,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
    )
    c_b = compute_commitment(
        crypto,
        job_id=job_id,
        pubkey_hex=honest_b.pubkey_hex,
        salt_hex=salt_b,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
    )

    sig_ca = sign_commit_envelope(
        crypto,
        seckey=honest_a.seckey,
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        commitment_hex=c_a,
        bond_sats=100_000,
        block_height=101,
    )
    sig_cb = sign_commit_envelope(
        crypto,
        seckey=honest_b.seckey,
        job_id=job_id,
        pubkey_hex=honest_b.pubkey_hex,
        commitment_hex=c_b,
        bond_sats=100_000,
        block_height=102,
    )
    engine.submit_commit(
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        commitment_hex=c_a,
        bond_sats=100_000,
        block_height=101,
        signature_hex=sig_ca,
    )
    engine.submit_commit(
        job_id=job_id,
        pubkey_hex=honest_b.pubkey_hex,
        commitment_hex=c_b,
        bond_sats=100_000,
        block_height=102,
        signature_hex=sig_cb,
    )

    # Vector 1: Copycat C tries to replay Peer A's raw sealed commitment C_a verbatim.
    replay_error_code = ""
    try:
        sig_replay = sign_commit_envelope(
            crypto,
            seckey=copycat_c.seckey,
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            commitment_hex=c_a,
            bond_sats=100_000,
            block_height=103,
        )
        engine.submit_commit(
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            commitment_hex=c_a,
            bond_sats=100_000,
            block_height=103,
            signature_hex=sig_replay,
        )
    except CommitRevealError as exc:
        replay_error_code = exc.code

    # Vector 2: Premature reveal fishing while commit window is still open.
    premature_error_code = ""
    try:
        sig_prem = sign_reveal_envelope(
            crypto,
            seckey=honest_a.seckey,
            job_id=job_id,
            pubkey_hex=honest_a.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=105,
        )
        engine.submit_reveal(
            job_id=job_id,
            pubkey_hex=honest_a.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=105,
            signature_hex=sig_prem,
        )
    except CommitRevealError as exc:
        premature_error_code = exc.code

    # Copycat C commits blind (cheap substitute guess) before commit_deadline.
    guess_output = b"Cheap substitute guess without running advertised weights."
    guess_out_sha = compute_output_sha256(crypto, guess_output)
    guess_lp_root = compute_logprob_root(crypto, [-950, -820, -1100])
    salt_c = derive_unique_salt(crypto, job_id=job_id, pubkey_hex=copycat_c.pubkey_hex, entropy_seed=b"rng-C-03")
    c_c = compute_commitment(
        crypto,
        job_id=job_id,
        pubkey_hex=copycat_c.pubkey_hex,
        salt_hex=salt_c,
        output_sha256_hex=guess_out_sha,
        logprob_root_hex=guess_lp_root,
    )
    sig_cc = sign_commit_envelope(
        crypto,
        seckey=copycat_c.seckey,
        job_id=job_id,
        pubkey_hex=copycat_c.pubkey_hex,
        commitment_hex=c_c,
        bond_sats=100_000,
        block_height=108,
    )
    engine.submit_commit(
        job_id=job_id,
        pubkey_hex=copycat_c.pubkey_hex,
        commitment_hex=c_c,
        bond_sats=100_000,
        block_height=108,
        signature_hex=sig_cc,
    )

    # Reveal window opens (height 111 > commit_deadline 110): Honest A & B reveal true output!
    sig_ra = sign_reveal_envelope(
        crypto,
        seckey=honest_a.seckey,
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        salt_hex=salt_a,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
        block_height=111,
    )
    sig_rb = sign_reveal_envelope(
        crypto,
        seckey=honest_b.seckey,
        job_id=job_id,
        pubkey_hex=honest_b.pubkey_hex,
        salt_hex=salt_b,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
        block_height=112,
    )
    engine.submit_reveal(
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        salt_hex=salt_a,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
        block_height=111,
        output_bytes=true_output,
        logprobs_milli_nats=true_lp_mn,
        signature_hex=sig_ra,
    )
    engine.submit_reveal(
        job_id=job_id,
        pubkey_hex=honest_b.pubkey_hex,
        salt_hex=salt_b,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
        block_height=112,
        output_bytes=true_output,
        logprobs_milli_nats=true_lp_mn,
        signature_hex=sig_rb,
    )

    # Vector 3a: Late Copycat D observes Honest A's reveal and tries to commit after deadline.
    late_commit_error_code = ""
    salt_d = derive_unique_salt(crypto, job_id=job_id, pubkey_hex=copycat_d.pubkey_hex, entropy_seed=b"rng-D-04")
    c_d = compute_commitment(
        crypto,
        job_id=job_id,
        pubkey_hex=copycat_d.pubkey_hex,
        salt_hex=salt_d,
        output_sha256_hex=true_out_sha,
        logprob_root_hex=true_lp_root,
    )
    try:
        sig_cd = sign_commit_envelope(
            crypto,
            seckey=copycat_d.seckey,
            job_id=job_id,
            pubkey_hex=copycat_d.pubkey_hex,
            commitment_hex=c_d,
            bond_sats=100_000,
            block_height=113,
        )
        engine.submit_commit(
            job_id=job_id,
            pubkey_hex=copycat_d.pubkey_hex,
            commitment_hex=c_d,
            bond_sats=100_000,
            block_height=113,
            signature_hex=sig_cd,
        )
    except CommitRevealError as exc:
        late_commit_error_code = exc.code

    # Vector 3b: Late Copycat D tries to jump straight into reveal without a commit.
    unsealed_reveal_error_code = ""
    try:
        sig_rd = sign_reveal_envelope(
            crypto,
            seckey=copycat_d.seckey,
            job_id=job_id,
            pubkey_hex=copycat_d.pubkey_hex,
            salt_hex=salt_d,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=113,
        )
        engine.submit_reveal(
            job_id=job_id,
            pubkey_hex=copycat_d.pubkey_hex,
            salt_hex=salt_d,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=113,
            signature_hex=sig_rd,
        )
    except CommitRevealError as exc:
        unsealed_reveal_error_code = exc.code

    # Vector 4a: Copycat C sees Honest A's revealed `true_out_sha` and tries bait-and-switch reveal!
    bait_switch_error_code = ""
    try:
        sig_rc_bait = sign_reveal_envelope(
            crypto,
            seckey=copycat_c.seckey,
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            salt_hex=salt_c,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=114,
        )
        engine.submit_reveal(
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            salt_hex=salt_c,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=114,
            signature_hex=sig_rc_bait,
        )
    except CommitRevealError as exc:
        bait_switch_error_code = exc.code

    # Vector 4b: Copycat C tries to replay Honest A's revealed `salt_a`.
    salt_replay_error_code = ""
    try:
        sig_rc_salt = sign_reveal_envelope(
            crypto,
            seckey=copycat_c.seckey,
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=115,
        )
        engine.submit_reveal(
            job_id=job_id,
            pubkey_hex=copycat_c.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=true_out_sha,
            logprob_root_hex=true_lp_root,
            block_height=115,
            signature_hex=sig_rc_salt,
        )
    except CommitRevealError as exc:
        salt_replay_error_code = exc.code

    # Copycat C aborts (does not reveal wrong guess) -> reveal deadline passes -> bond forfeited!
    receipt = engine.finalize_round(job_id, block_height=121)

    # Vector 5: Hiding & avalanche proof strictly in `sha256.*` weights.
    perturbed_output = bytearray(true_output)
    perturbed_output[0] ^= 0x01
    perturbed_out_sha = compute_output_sha256(crypto, bytes(perturbed_output))
    c_a_perturbed = compute_commitment(
        crypto,
        job_id=job_id,
        pubkey_hex=honest_a.pubkey_hex,
        salt_hex=salt_a,
        output_sha256_hex=perturbed_out_sha,
        logprob_root_hex=true_lp_root,
    )
    same_output_diff_peer_bits = _hamming_bits_hex(c_a, c_b)
    one_bit_output_flip_bits = _hamming_bits_hex(c_a, c_a_perturbed)

    game = analyze_commit_reveal_game(
        bounty_share_sats=5_000,
        honest_compute_cost_sats=1_500,
        cheap_guess_cost_sats=50,
        reveal_bond_sats=100_000,
        wrong_reveal_slash_sats=100_000,
        guess_space_size=1_000,
        grief_external_gain_sats=10_000,
    )

    proof_passed = (
        replay_error_code == "DUPLICATE_COMMITMENT_DIGEST"
        and premature_error_code == "PREMATURE_REVEAL_FORBIDDEN"
        and late_commit_error_code == "COMMIT_DEADLINE_PASSED"
        and unsealed_reveal_error_code == "NO_PRIOR_COMMITMENT"
        and bait_switch_error_code == "COMMITMENT_MISMATCH"
        and salt_replay_error_code == "DUPLICATE_SALT_IN_ROUND"
        and receipt.verdict == SettlementVerdict.CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE
        and receipt.consensus_output_sha256 == true_out_sha
        and receipt.forfeited_griefer_pubkeys == (copycat_c.pubkey_hex,)
        and receipt.total_forfeited_sats == 100_000
        and receipt.round_drift_sats == 0
        and receipt.ledger_conservation["supply_drift"] == 0
        and receipt.verify_receipt_hash(crypto)
        and same_output_diff_peer_bits >= 80
        and one_bit_output_flip_bits >= 80
        and game.unsealed_copycat_dominates
        and game.sealed_honest_strictly_dominates
        and game.copycat_negative_ev
        and game.griefer_negative_ev
    )

    return {
        "protocol": PROTOCOL_VERSION,
        "proof_passed": proof_passed,
        "in_weights": True,
        "zero_hashlib": True,
        "attack_vectors_blocked": {
            "raw_commitment_replay": replay_error_code,
            "premature_reveal_fishing": premature_error_code,
            "late_post_reveal_commit": late_commit_error_code,
            "unsealed_reveal_jump_in": unsealed_reveal_error_code,
            "bait_and_switch_reveal_of_honest_output": bait_switch_error_code,
            "peer_salt_replay": salt_replay_error_code,
        },
        "hiding_and_avalanche_in_weights": {
            "commitment_honest_a": c_a,
            "commitment_honest_b": c_b,
            "commitment_honest_a_1bit_output_flip": c_a_perturbed,
            "same_output_distinct_salt_hamming_bits_of_256": same_output_diff_peer_bits,
            "one_bit_output_flip_hamming_bits_of_256": one_bit_output_flip_bits,
        },
        "settlement_receipt": receipt.to_dict(),
        "final_balances_sats": {
            "buyer-main": engine.balance_of("buyer-main"),
            "honest_a": engine.balance_of(honest_a.pubkey_hex),
            "honest_b": engine.balance_of(honest_b.pubkey_hex),
            "copycat_c_forfeited": engine.balance_of(copycat_c.pubkey_hex),
            "copycat_d_blocked": engine.balance_of(copycat_d.pubkey_hex),
            "burned_op_return": engine.ledger.burned_sats,
        },
        "game_theory_equilibrium": game.to_dict(),
    }


def run_ablation_round_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
) -> dict[str, Any]:
    """Prove causal weight dependence: ablating `sha256.<stage>` (default `round`) breaks
    `p4i/v2` commitment hashing and causes valid sealed openings to fail verification."""
    if ablate not in ("round", "pad", "schedule", "feed", "all"):
        raise ValueError(f"Ablation stage must be non-empty one of round/pad/schedule/feed/all, got {ablate!r}")

    with WeightSha256Engine(shard_path, ablate="") as intact, WeightSha256Engine(
        shard_path, ablate=ablate
    ) as ablated:
        intact_abc = intact.sha256_hex(b"abc")
        ablated_abc = ablated.sha256_hex(b"abc")

        job_id = "p4i-v2-ablation-control-001"
        worker = ParticipantKeypair.from_seed(intact, "ablation-worker-A")
        salt_hex = derive_unique_salt(
            intact, job_id=job_id, pubkey_hex=worker.pubkey_hex, entropy_seed=b"ablate-seed"
        )
        out_sha = compute_output_sha256(intact, b"verified output payload under intact weights")
        lp_root = compute_logprob_root(intact, [-10, -25, -4, -15])

        c_intact = compute_commitment(
            intact,
            job_id=job_id,
            pubkey_hex=worker.pubkey_hex,
            salt_hex=salt_hex,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        c_ablated = compute_commitment(
            ablated,
            job_id=job_id,
            pubkey_hex=worker.pubkey_hex,
            salt_hex=salt_hex,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )

        # Open a valid round under intact weights, commit `c_intact`, and confirm intact reveal passes.
        cfg = RoundConfig(
            job_id=job_id,
            model_weights_sha256=intact.sha256_hex(b"model-v2"),
            chat_template_sha256=intact.sha256_hex(b"tmpl-v2"),
            context_sha256=intact.sha256_hex(b"ctx-v2"),
            commit_open_height=1,
            commit_deadline=5,
            reveal_deadline=10,
            min_reveal_bond_sats=100_000,
            job_bounty_sats=5_000,
            min_participants=1,
        )

        eng_intact = CommitRevealEngine(intact)
        eng_intact.register_account("buyer", 100_000)
        eng_intact.register_account(worker.pubkey_hex, 200_000)
        eng_intact.open_round(cfg, buyer_account="buyer")
        eng_intact.submit_commit(
            job_id=job_id,
            pubkey_hex=worker.pubkey_hex,
            commitment_hex=c_intact,
            bond_sats=100_000,
            block_height=2,
        )
        eng_intact.submit_reveal(
            job_id=job_id,
            pubkey_hex=worker.pubkey_hex,
            salt_hex=salt_hex,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=6,
        )
        intact_reveal_passed = True

        # Now run the EXACT SAME sealed commitment & valid opening on the ablated engine -> MUST FAIL!
        eng_ablated = CommitRevealEngine(ablated)
        eng_ablated.register_account("buyer", 100_000)
        eng_ablated.register_account(worker.pubkey_hex, 200_000)
        eng_ablated.open_round(cfg, buyer_account="buyer")
        eng_ablated.submit_commit(
            job_id=job_id,
            pubkey_hex=worker.pubkey_hex,
            commitment_hex=c_intact,
            bond_sats=100_000,
            block_height=2,
        )
        ablated_reveal_error = ""
        try:
            eng_ablated.submit_reveal(
                job_id=job_id,
                pubkey_hex=worker.pubkey_hex,
                salt_hex=salt_hex,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=6,
            )
            ablated_reveal_failed = False
        except CommitRevealError as exc:
            ablated_reveal_failed = exc.code == "COMMITMENT_MISMATCH"
            ablated_reveal_error = exc.code

        proof_passed = (
            intact_abc == NIST_ABC_SHA256
            and ablated_abc != NIST_ABC_SHA256
            and c_intact != c_ablated
            and intact_reveal_passed
            and ablated_reveal_failed
        )
        return {
            "mode": "ablation_break_proof",
            "ablate_stage": ablate,
            "proof_passed": proof_passed,
            "in_weights": True,
            "zero_hashlib": True,
            "nist_abc_intact": intact_abc,
            "nist_abc_ablated": ablated_abc,
            "nist_abc_diverged": intact_abc != ablated_abc,
            "commitment_intact": c_intact,
            "commitment_ablated": c_ablated,
            "commitment_diverged": c_intact != c_ablated,
            "commitment_hamming_bits_of_256": _hamming_bits_hex(c_intact, c_ablated),
            "intact_reveal_passed": intact_reveal_passed,
            "ablated_reveal_failed": ablated_reveal_failed,
            "ablated_reveal_error_code": ablated_reveal_error,
        }


# =============================================================================
# 11. Command-Line Interface (`--demo`, `--ablate=round`)
# =============================================================================

def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="p4i/v2 Sealed Commit-Reveal State Machine & Anti-Copycat Engine (Weight-Resident SHA-256)",
    )
    parser.add_argument(
        "--shard",
        default=None,
        help="Optional path to model-qwencoin-circuits.safetensors (auto-discovered if omitted)",
    )
    parser.add_argument(
        "--ablate",
        default="",
        choices=list(VALID_ABLATIONS),
        help="Run causal weight-ablation break proof (e.g. --ablate=round)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run full end-to-end sealed commit-reveal, anti-copycat, and zero-sum conservation demo",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    args = parser.parse_args(argv)

    if args.ablate:
        report = run_ablation_round_proof(args.shard, ablate=args.ablate)
        print(json.dumps(report, indent=2))
        return 0 if report["proof_passed"] else 1

    with WeightSha256Engine(args.shard, ablate="") as crypto:
        ident = crypto.shard_identity()
        proof = run_anti_copycat_proof(crypto)
        out = {
            "mode": "p4i_v2_commit_reveal_demo",
            "timestamp_sec": time.time_ns() // 1_000_000_000,
            "shard_identity": ident,
            "anti_copycat_proof": proof,
            "weight_sha256_calls": crypto.sha256_calls,
            "weight_sha256_blocks": crypto.sha256_blocks,
            "all_passed": bool(ident["nist_abc_match"] and proof["proof_passed"]),
        }
        print(json.dumps(out, indent=2))
        return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
