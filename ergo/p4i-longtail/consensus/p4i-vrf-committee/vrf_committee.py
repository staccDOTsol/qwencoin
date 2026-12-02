#!/usr/bin/env python3
"""Stake-Weighted Unpredictable Block-Hash VRF Verifier & Tie-Breaker Lottery (`p4i/v2`).

Deterministic, exact-integer (ZERO floating-point arithmetic) Verifiable Random
Function (VRF) committee selection for same-as-advertised inference verification
and multi-tier dispute escalation (`k=3` / `k=5`) over Qwencoin Graph rails.

All cryptographic digests execute strictly through the 164 sparse predicate-step
`sha256.*` tensors inside `artifacts/model-qwencoin-circuits.safetensors`
(`140d1f59...a4da`) via `efficacy/fast_qwencoin_runtime.py`, with ZERO `hashlib`
or external crypto library imports (9-module strict crypto poison compliant).

Core Properties:
  1. Unpredictable Block-Hash VRF Ticket:
     `ticket_i = SHA256_weights(domain || anchor_block_hash || job_id || role || pubkey_i)`
     Prefix-free length-tagged canonical encoding prevents field-splicing
     collisions. Standard 32B block hashes + 32B job IDs + 32B BIP-340 pubkeys
     fit in <= 119 bytes (2 SHA-256 blocks, vectorized `sha256_batch` fast path);
     arbitrary longer preimages seamlessly run exact FIPS 180-4 multi-block
     compression strictly through `sha256.{iv,schedule,round,feed}` weights.
  2. Exact-Integer Exponential Stake Weighting (Zero Floats, Sybil-Split Invariant):
     From 256-bit uniform ticket `T_i in [0, 2^256 - 1]`, computes fixed-point
     `L_i = floor(-ln(1 - T_i / 2^256) * 2^256)` via pure big-integer `atanh`
     range reduction (zero floats, strictly monotone and injective on all 2^256
     digests). Peers are ranked ascending by exact rational `L_i / bond_sats_i`
     using pure integer cross-multiplication `L_a * bond_b < L_b * bond_a` with
     deterministic tie-break `(ticket_int, pubkey)`.
     Because `E_i = -ln(1 - U_i) ~ Exp(1)`, `E_i / w_i ~ Exp(w_i)`:
       - Exact 1st-place win probability is `w_i / sum(w_j)`.
       - Top-k ranking is exact weighted sampling without replacement.
       - Splitting stake `w_A = sum_r w_{A,r}` across `m` keys satisfies
         `min_r Exp(w_{A,r}) =d= Exp(w_A)`, giving zero single-seat Sybil boost.
  3. Strict Fail-Closed Filtering & Optional `birth-image` Lineage Diversity:
     Strictly enforces `pubkey != worker_pubkey`, exact `model_weights_sha256`
     and `chat_template_sha256` equality, active/non-slashed status, and
     `bond_sats >= min_bond_sats`. Optional `birth-image` diversity spreads
     committee seats across distinct parent/image/cluster lineages (with strict
     or deterministic VRF backfill policies).
  4. Tie-Breaker Committee Escalation (`k=3` / `k=5`):
     Supports primary verifier selection (`role="verifier"`), Level-1 dispute
     escalation (`k=3`, 2-of-3 quorum, `role="tiebreaker:k3"`), and Level-2
     deadlock/high-value escalation (`k=5`, 3-of-5 quorum, `role="tiebreaker:k5"`),
     with optional fresh escalation anchor block hashes and prior-voter exclusion.

Honesty & Scope Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice. Stake-weighted VRF selection raises economic cost per
  identity under slashable bonds, but valid cryptographic keys and signatures
  prove key possession only, not distinct human operators or real-world identity.
"""
from __future__ import annotations

import argparse
import dataclasses
import functools
import importlib.util
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Protocol Constants (100% Exact Integers)
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = "p4i/v2"
VRF_DOMAIN_TAG = b"p4i2vrf|"
COMMITTEE_COMMIT_TAG = b"p4i2com|"
DEFAULT_SHARD_RELPATH = ("artifacts", "model-qwencoin-circuits.safetensors")
DEFAULT_RUNTIME_RELPATH = ("efficacy", "fast_qwencoin_runtime.py")

ROLE_VERIFIER = "verifier"
ROLE_TIEBREAKER_K3 = "tiebreaker:k3"
ROLE_TIEBREAKER_K5 = "tiebreaker:k5"

ESCALATION_LEVEL_TO_K: dict[int, int] = {
    1: 3,
    2: 5,
}
ESCALATION_K_TO_ROLE: dict[int, str] = {
    3: ROLE_TIEBREAKER_K3,
    5: ROLE_TIEBREAKER_K5,
}

VALID_DIVERSITY_MODES = ("none", "parent", "image", "parent_and_image")
VALID_VOTES = ("MATCH", "MISMATCH")
VALID_ABLATE_STAGES = ("", "all", "pad", "schedule", "round", "feed")

BPS_SCALE = 10_000
CHI2_SCALE = 10_000
MAX_SHA256_SINGLE_CALL_BYTES = 120

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_PUBKEY_RE = re.compile(r"^(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{66})$")

# Fixed-point exact-integer -ln parameters:
# 288 working bits -> 256 output bits (strictly injective on all 2^256 SHA-256 digests).
_EXP_WORK_BITS = 288
_EXP_OUT_BITS = 256
_EXP_SHIFT_DOWN = _EXP_WORK_BITS - _EXP_OUT_BITS
_EXP_ONE_Q = 1 << _EXP_WORK_BITS
_TICKET_MODULUS = 1 << 256


# ---------------------------------------------------------------------------
# Exact-Integer Math Primitives (ZERO Floats)
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Validate that `value` is an exact Python `int` (rejecting `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no bool/float), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _normalize_hex64(value: str, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a 64-char hex string, got {type(value).__name__}")
    s = value.strip().lower()
    if not _HEX64_RE.match(s):
        raise ValueError(f"{name} must be 64 hex characters (32 bytes), got length {len(s)}")
    return s


def _normalize_pubkey(value: str, name: str = "pubkey") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a 64-hex (BIP-340) or 66-hex pubkey string")
    s = value.strip().lower()
    if not _HEX_PUBKEY_RE.match(s):
        raise ValueError(f"{name} must be 64 or 66 hex characters, got length {len(s)}")
    return s


def _atanh_fixed_q(num: int, den: int) -> int:
    """Compute exact integer floor approximation of `atanh(num / den) * 2^_EXP_WORK_BITS`.

    Requires exact integers `0 <= num < den`. Uses the monotonically converging
    odd-power Taylor series `sum_{j>=0} (num/den)^(2j+1) / (2j+1)` strictly in
    arbitrary-precision integer arithmetic.
    """
    if num == 0:
        return 0
    num2 = num * num
    den2 = den * den
    term = (_EXP_ONE_Q * num) // den
    total = term
    k = 3
    while term > 0:
        term = (term * num2) // den2
        contrib = term // k
        if contrib == 0:
            break
        total += contrib
        k += 2
    return total


# Precomputed exact integer floor of ln(2) * 2^288 via ln(2) = 2 * atanh(1/3).
_LN2_Q: int = 2 * _atanh_fixed_q(1, 3)


def neg_ln_fixed_256(ticket_int: int) -> int:
    """Compute exact integer `floor(-ln(1 - ticket_int / 2^256) * 2^256)` with ZERO floats.

    For uniform 256-bit `ticket_int in [0, 2^256 - 1]`:
      - Let `U = (2^256 - ticket_int) / 2^256 in (0, 1]`.
      - Smaller `ticket_int` yields smaller `-ln(U)` (monotonically increasing).
      - Strictly injective: `ticket_int = 0 -> 0`, `ticket_int = 1 -> 1`, `ticket_int = 2 -> 2`.
      - Accuracy is within 1 ULP at `2^-256` (~77 decimal digits).
    """
    t = _require_int(ticket_int, "ticket_int", minimum=0)
    if t >= _TICKET_MODULUS:
        raise ValueError(f"ticket_int out of 256-bit range: {t}")
    if t == 0:
        return 0

    n = _TICKET_MODULUS - t  # in [1, 2^256 - 1]
    bit_len = n.bit_length()
    d = 1 << (bit_len - 1)
    k = 256 - (bit_len - 1)

    # Range-reduce n / d into (1/sqrt(2), sqrt(2)] so |y| = |(n - d)/(n + d)| < 0.1716
    if n * n > 2 * d * d:
        d <<= 1
        k -= 1

    # n / 2^256 = 2^(-k) * (n / d) => -ln(n / 2^256) = k * ln(2) - ln(n / d)
    if n >= d:
        ln_ratio_q = 2 * _atanh_fixed_q(n - d, n + d)
        val_q = k * _LN2_Q - ln_ratio_q
    else:
        ln_ratio_q = 2 * _atanh_fixed_q(d - n, n + d)
        val_q = k * _LN2_Q + ln_ratio_q

    if val_q < 0:
        return 0
    return val_q >> _EXP_SHIFT_DOWN


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 Engine Discovery & Execution (ZERO hashlib, ZERO float)
# ---------------------------------------------------------------------------


def discover_repo_root(start_path: Path | None = None) -> Path:
    """Walk upward from this module to find the workspace root holding `artifacts/` and `efficacy/`."""
    cur = (start_path or Path(__file__).resolve().parent).resolve()
    for candidate in (cur, *cur.parents):
        shard_probe = candidate.joinpath(*DEFAULT_SHARD_RELPATH)
        runtime_probe = candidate.joinpath(*DEFAULT_RUNTIME_RELPATH)
        if shard_probe.is_file() and runtime_probe.is_file():
            return candidate
    raise FileNotFoundError(
        "Could not locate workspace root containing artifacts/model-qwencoin-circuits.safetensors "
        "and efficacy/fast_qwencoin_runtime.py"
    )


def resolve_shard_path(shard_path: str | Path | None = None) -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` from arg, env var, or repo root."""
    if shard_path is not None:
        return Path(shard_path).resolve(strict=True)
    env_override = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_override:
        return Path(env_override).resolve(strict=True)
    root = discover_repo_root()
    return root.joinpath(*DEFAULT_SHARD_RELPATH).resolve(strict=True)


def _load_fast_runtime_class(runtime_path: Path) -> Any:
    """Dynamically load `FastErgoQwencoinWeights` from `efficacy/fast_qwencoin_runtime.py`."""
    mod_name = "_p4i_vrf_fast_qwencoin_runtime"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing.FastErgoQwencoinWeights
    spec = importlib.util.spec_from_file_location(mod_name, str(runtime_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load runtime module from {runtime_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod.FastErgoQwencoinWeights


class WeightResidentSHA256:
    """Exact FIPS 180-4 SHA-256 executor backed strictly by `sha256.*` safetensors weights.

    - Inputs `<= 120` bytes use the full 4-stage `sha256.{pad,schedule,round,feed}`
      sparse circuit directly (single or vectorized 2D `sha256_batch`).
    - Inputs `> 120` bytes apply exact FIPS 180-4 64-byte padding and compress
      every 64-byte block strictly via `sha256.{iv,schedule,round,feed}` weights.
    - ZERO `hashlib`, ZERO external crypto imports, ZERO float literals.
    """

    def __init__(
        self,
        shard_path: str | Path | None = None,
        *,
        ablate: str = "",
    ) -> None:
        if ablate not in VALID_ABLATE_STAGES:
            raise ValueError(f"Invalid ablate stage {ablate!r}; expected one of {VALID_ABLATE_STAGES}")
        root = discover_repo_root()
        resolved_shard = resolve_shard_path(shard_path)
        runtime_path = root.joinpath(*DEFAULT_RUNTIME_RELPATH)
        weights_cls = _load_fast_runtime_class(runtime_path)
        self._weights = weights_cls(resolved_shard, ablate=ablate)
        self.shard_path = resolved_shard
        self.ablate = ablate
        self.tensor_count = len(self._weights.reader.tensor_names())
        self.sha256_calls = 0
        self.sha256_batch_calls = 0
        self.sha256_multiblock_calls = 0

    def close(self) -> None:
        if self._weights is not None:
            self._weights.close()
            self._weights = None

    def __enter__(self) -> WeightResidentSHA256:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _sha256_multiblock(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 for `len(data) > 120` strictly via `sha256.*` weight stages."""
        bit_len = len(data) * 8
        padded = bytearray(data)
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
            blk_bytes = memoryview(padded)[off : off + 64]
            blk_bits = np.unpackbits(
                np.frombuffer(blk_bytes, dtype=np.uint8), bitorder="big"
            ).astype(chain.dtype)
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

        if w.ablate == "" and not np.all((chain == 0) | (chain == 1)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
        bits = (chain.reshape(8, 32)[:, ::-1] * 2) > 1
        self.sha256_multiblock_calls += 1
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 over arbitrary-length bytes strictly in `sha256.*` weights."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Expected bytes-like input, got {type(data).__name__}")
        raw = bytes(data)
        self.sha256_calls += 1
        if len(raw) <= MAX_SHA256_SINGLE_CALL_BYTES:
            return self._weights.sha256_bytes(raw)
        return self._sha256_multiblock(raw)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def sha256_batch(self, items: Sequence[bytes]) -> list[bytes]:
        """Compute exact SHA-256 over a batch of inputs strictly in `sha256.*` weights.

        Uses vectorized 2D `FastErgoQwencoinWeights.sha256_batch` for all items
        with `len(item) <= 120`, seamlessly falling back to `_sha256_multiblock`
        for any longer items while preserving exact input order.
        """
        n = len(items)
        if n == 0:
            return []
        self.sha256_batch_calls += 1
        self.sha256_calls += n

        short_idx: list[int] = []
        short_items: list[bytes] = []
        long_idx: list[int] = []
        long_items: list[bytes] = []

        for idx, item in enumerate(items):
            raw = bytes(item)
            if len(raw) <= MAX_SHA256_SINGLE_CALL_BYTES:
                short_idx.append(idx)
                short_items.append(raw)
            else:
                long_idx.append(idx)
                long_items.append(raw)

        out: list[bytes] = [b""] * n
        if short_items:
            short_digests = self._weights.sha256_batch(short_items)
            for idx, dig in zip(short_idx, short_digests):
                out[idx] = dig
        for idx, raw in zip(long_idx, long_items):
            out[idx] = self._sha256_multiblock(raw)
        return out


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


class InsufficientCommitteeError(ValueError):
    """Raised when eligible peers cannot satisfy the requested committee size or diversity policy."""


@dataclasses.dataclass(frozen=True)
class PeerCandidate:
    """Bonded peer snapshot candidate for VRF verifier or tie-breaker committee selection."""

    pubkey: str
    bond_sats: int
    model_weights_sha256: str
    chat_template_sha256: str
    active: bool = True
    slashed: bool = False
    birth_id: str | None = None
    birth_parent_id: str | None = None
    birth_image_digest: str | None = None
    birth_cluster_id: str | None = None
    peer_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "pubkey", _normalize_pubkey(self.pubkey, "peer.pubkey"))
        _require_int(self.bond_sats, "peer.bond_sats", minimum=0)
        object.__setattr__(
            self,
            "model_weights_sha256",
            _normalize_hex64(self.model_weights_sha256, "peer.model_weights_sha256"),
        )
        object.__setattr__(
            self,
            "chat_template_sha256",
            _normalize_hex64(self.chat_template_sha256, "peer.chat_template_sha256"),
        )
        if not isinstance(self.active, bool):
            raise ValueError("peer.active must be bool")
        if not isinstance(self.slashed, bool):
            raise ValueError("peer.slashed must be bool")
        if self.birth_image_digest is not None:
            norm_img = self.birth_image_digest.strip().lower()
            object.__setattr__(self, "birth_image_digest", norm_img or None)
        if self.birth_parent_id is not None:
            norm_par = self.birth_parent_id.strip().lower()
            object.__setattr__(self, "birth_parent_id", norm_par or None)
        if self.birth_cluster_id is not None:
            norm_cl = self.birth_cluster_id.strip().lower()
            object.__setattr__(self, "birth_cluster_id", norm_cl or None)
        if self.birth_id is not None:
            norm_bid = self.birth_id.strip().lower()
            object.__setattr__(self, "birth_id", norm_bid or None)

    def has_lineage_metadata(self) -> bool:
        return bool(self.birth_cluster_id or self.birth_parent_id or self.birth_image_digest)

    def lineage_tags(self, mode: str) -> tuple[str, ...]:
        """Return conflict-detection lineage tags for the requested diversity mode."""
        if mode == "none":
            return ()
        tags: list[str] = []
        if self.birth_cluster_id:
            tags.append(f"cluster:{self.birth_cluster_id}")
        if mode in ("parent", "parent_and_image") and self.birth_parent_id:
            tags.append(f"parent:{self.birth_parent_id}")
        if mode in ("image", "parent_and_image") and self.birth_image_digest:
            tags.append(f"image:{self.birth_image_digest}")
        if not tags:
            tags.append(f"unclustered:{self.pubkey}")
        return tuple(tags)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class VrfJobSpec:
    """Job parameters anchoring deterministic same-as-advertised VRF committee selection."""

    job_id: str
    anchor_block_hash: str
    anchor_block_height: int
    worker_pubkey: str
    model_weights_sha256: str
    chat_template_sha256: str
    min_bond_sats: int = 1
    worker_birth_parent_id: str | None = None
    worker_birth_image_digest: str | None = None
    worker_birth_cluster_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        object.__setattr__(self, "job_id", self.job_id.strip())
        object.__setattr__(
            self,
            "anchor_block_hash",
            _normalize_hex64(self.anchor_block_hash, "anchor_block_hash"),
        )
        _require_int(self.anchor_block_height, "anchor_block_height", minimum=0)
        object.__setattr__(
            self,
            "worker_pubkey",
            _normalize_pubkey(self.worker_pubkey, "worker_pubkey"),
        )
        object.__setattr__(
            self,
            "model_weights_sha256",
            _normalize_hex64(self.model_weights_sha256, "model_weights_sha256"),
        )
        object.__setattr__(
            self,
            "chat_template_sha256",
            _normalize_hex64(self.chat_template_sha256, "chat_template_sha256"),
        )
        _require_int(self.min_bond_sats, "min_bond_sats", minimum=1)
        if self.worker_birth_parent_id is not None:
            object.__setattr__(
                self, "worker_birth_parent_id", self.worker_birth_parent_id.strip().lower() or None
            )
        if self.worker_birth_image_digest is not None:
            object.__setattr__(
                self,
                "worker_birth_image_digest",
                self.worker_birth_image_digest.strip().lower() or None,
            )
        if self.worker_birth_cluster_id is not None:
            object.__setattr__(
                self, "worker_birth_cluster_id", self.worker_birth_cluster_id.strip().lower() or None
            )

    def worker_lineage_tags(self, mode: str) -> frozenset[str]:
        if mode == "none":
            return frozenset()
        tags: set[str] = set()
        if self.worker_birth_cluster_id:
            tags.add(f"cluster:{self.worker_birth_cluster_id}")
        if mode in ("parent", "parent_and_image") and self.worker_birth_parent_id:
            tags.add(f"parent:{self.worker_birth_parent_id}")
        if mode in ("image", "parent_and_image") and self.worker_birth_image_digest:
            tags.add(f"image:{self.worker_birth_image_digest}")
        return frozenset(tags)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class RejectedCandidate:
    """Audit record explaining why a peer was filtered out before VRF ranking."""

    pubkey: str
    peer_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class VrfTicketEntry:
    """Single peer's deterministic weight-resident VRF ticket and exact-integer score."""

    pubkey: str
    peer_id: str
    bond_sats: int
    role: str
    anchor_block_hash: str
    job_id: str
    preimage_bytes_len: int
    ticket_hex: str
    ticket_int: int
    exp_num_256: int  # exact integer floor(-ln(1 - ticket_int / 2^256) * 2^256)
    lineage_tags: tuple[str, ...]
    rank: int = 0
    selected: bool = False
    selection_phase: str = "unselected"  # "primary_rank" | "diversity_backfill" | "skipped_diversity" | "unselected"

    def to_dict(self) -> dict[str, Any]:
        return {
            "pubkey": self.pubkey,
            "peer_id": self.peer_id,
            "bond_sats": self.bond_sats,
            "role": self.role,
            "anchor_block_hash": self.anchor_block_hash,
            "job_id": self.job_id,
            "preimage_bytes_len": self.preimage_bytes_len,
            "ticket_hex": self.ticket_hex,
            "exp_num_256_hex": format(self.exp_num_256, "x"),
            "lineage_tags": list(self.lineage_tags),
            "rank": self.rank,
            "selected": self.selected,
            "selection_phase": self.selection_phase,
        }


@dataclasses.dataclass(frozen=True)
class CommitteeSelection:
    """Complete verifiable receipt for a deterministic VRF committee draw."""

    protocol_version: str
    job_id: str
    role: str
    anchor_block_hash: str
    anchor_block_height: int
    worker_pubkey: str
    model_weights_sha256: str
    chat_template_sha256: str
    committee_size: int
    quorum_threshold: int
    diversity_mode: str
    diversity_strict: bool
    diversity_backfilled: bool
    distinct_lineage_count: int
    eligible_count: int
    total_eligible_bond_sats: int
    selected_pubkeys: tuple[str, ...]
    selected_entries: tuple[VrfTicketEntry, ...]
    ranked_entries: tuple[VrfTicketEntry, ...]
    diversity_skipped_pubkeys: tuple[str, ...]
    rejected_candidates: tuple[RejectedCandidate, ...]
    committee_digest_sha256: str
    in_weights: bool
    ablate: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "job_id": self.job_id,
            "role": self.role,
            "anchor_block_hash": self.anchor_block_hash,
            "anchor_block_height": self.anchor_block_height,
            "worker_pubkey": self.worker_pubkey,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "committee_size": self.committee_size,
            "quorum_threshold": self.quorum_threshold,
            "diversity_mode": self.diversity_mode,
            "diversity_strict": self.diversity_strict,
            "diversity_backfilled": self.diversity_backfilled,
            "distinct_lineage_count": self.distinct_lineage_count,
            "eligible_count": self.eligible_count,
            "total_eligible_bond_sats": self.total_eligible_bond_sats,
            "selected_pubkeys": list(self.selected_pubkeys),
            "selected_entries": [e.to_dict() for e in self.selected_entries],
            "diversity_skipped_pubkeys": list(self.diversity_skipped_pubkeys),
            "rejected_candidates": [r.to_dict() for r in self.rejected_candidates],
            "committee_digest_sha256": self.committee_digest_sha256,
            "in_weights": self.in_weights,
            "ablate": self.ablate,
        }


# ---------------------------------------------------------------------------
# Canonical Preimage Encoding, Ranking, & Filtering
# ---------------------------------------------------------------------------


def build_vrf_preimage(
    anchor_block_hash: str,
    job_id: str,
    role: str,
    pubkey: str,
) -> bytes:
    """Build canonical prefix-free VRF preimage `domain || anchor_block_hash || job_id || role || pubkey`.

    Encoding layout (collision-free and injective across all field boundaries):
      - `VRF_DOMAIN_TAG` (`b"p4i2vrf|"`, 8 bytes)
      - `anchor_block_hash` (32 raw bytes)
      - `job_id`:
          * 64-hex string -> `b"\x01" + bytes.fromhex(job_id)` (33 bytes)
          * arbitrary UTF-8 string -> `b"\x00" + uint16_be(len) + utf8_bytes`
      - `role`: `uint8(len) + ascii_utf8_bytes` (`1 <= len <= 64`)
      - `pubkey`: `uint8(len) + raw_pubkey_bytes` (32B BIP-340 x-only or 33B compressed)

    For standard 32B `job_id`, `role` <= 12B (e.g. `"verifier"`, `"tiebreaker:k3"`),
    and 32B BIP-340 `pubkey`, total length is 115..119 bytes (<= 119B -> 2 SHA-256
    blocks on the vectorized `sha256_batch` fast path!).
    """
    anchor_bytes = bytes.fromhex(_normalize_hex64(anchor_block_hash, "anchor_block_hash"))
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")
    j_str = job_id.strip()
    if _HEX64_RE.match(j_str):
        job_enc = b"\x01" + bytes.fromhex(j_str.lower())
    else:
        raw_job = j_str.encode("utf-8")
        if len(raw_job) > 65535:
            raise ValueError("job_id exceeds 65535 UTF-8 bytes")
        job_enc = b"\x00" + struct.pack(">H", len(raw_job)) + raw_job

    if not isinstance(role, str) or not role.strip():
        raise ValueError("role must be a non-empty string")
    role_bytes = role.strip().encode("utf-8")
    if len(role_bytes) > 64:
        raise ValueError(f"role exceeds 64 bytes: {len(role_bytes)}")
    role_enc = struct.pack(">B", len(role_bytes)) + role_bytes

    pk_bytes = bytes.fromhex(_normalize_pubkey(pubkey, "pubkey"))
    pk_enc = struct.pack(">B", len(pk_bytes)) + pk_bytes

    return VRF_DOMAIN_TAG + anchor_bytes + job_enc + role_enc + pk_enc


def compute_committee_digest(
    engine: WeightResidentSHA256,
    *,
    anchor_block_hash: str,
    job_id: str,
    role: str,
    selected_pubkeys: Sequence[str],
) -> str:
    """Compute canonical 32-byte commitment over the selected committee strictly in `sha256.*` weights.

    Uses a weight-resident domain-separated hash chain where every step fits inside
    the 120-byte 4-stage `sha256.{pad,schedule,round,feed}` circuit:
      - `H_0 = SHA256_weights(tag || anchor32 || job32 || len1(role) || role || uint16(k))`
      - `H_{i+1} = SHA256_weights(H_i || pk_i)` for each ordered committee member `pk_i`
    """
    anchor32 = bytes.fromhex(_normalize_hex64(anchor_block_hash, "anchor_block_hash"))
    j_str = job_id.strip()
    if _HEX64_RE.match(j_str):
        job32 = bytes.fromhex(j_str.lower())
    else:
        job32 = engine.sha256_bytes(b"p4i2job|" + j_str.encode("utf-8"))
    role_b = role.strip().encode("utf-8")
    if len(role_b) > 40:
        role_b = engine.sha256_bytes(b"p4i2rol|" + role_b)
    header_preimage = (
        COMMITTEE_COMMIT_TAG
        + anchor32
        + job32
        + struct.pack(">B", len(role_b))
        + role_b
        + struct.pack(">H", len(selected_pubkeys))
    )
    acc = engine.sha256_bytes(header_preimage)
    for pk in selected_pubkeys:
        pk_b = bytes.fromhex(_normalize_pubkey(pk, "selected_pubkey"))
        acc = engine.sha256_bytes(acc + pk_b)
    return acc.hex()


def compare_vrf_entries(a: VrfTicketEntry, b: VrfTicketEntry) -> int:
    """Exact-integer total ordering comparator for weighted VRF tickets (ZERO floats).

    Ranks lower rational score `exp_num_256 / bond_sats` first via exact
    cross-multiplication `a.exp_num_256 * b.bond_sats < b.exp_num_256 * a.bond_sats`.
    Deterministic tie-break: smaller `ticket_int`, then lexicographical `pubkey`.
    """
    lhs = a.exp_num_256 * b.bond_sats
    rhs = b.exp_num_256 * a.bond_sats
    if lhs < rhs:
        return -1
    if lhs > rhs:
        return 1
    if a.ticket_int < b.ticket_int:
        return -1
    if a.ticket_int > b.ticket_int:
        return 1
    if a.pubkey < b.pubkey:
        return -1
    if a.pubkey > b.pubkey:
        return 1
    return 0


def compare_naive_ratio_entries(a: VrfTicketEntry, b: VrfTicketEntry) -> int:
    """Biased naive comparator `ticket_int / bond_sats` (for analytical/Sybil contrast ONLY).

    Included solely to demonstrate mathematically and empirically why naive
    linear scaling `ticket / bond` fails proportionality and Sybil-split
    invariance, whereas `compare_vrf_entries` (`-ln(1 - U) / bond`) is exact.
    """
    lhs = a.ticket_int * b.bond_sats
    rhs = b.ticket_int * a.bond_sats
    if lhs < rhs:
        return -1
    if lhs > rhs:
        return 1
    if a.pubkey < b.pubkey:
        return -1
    if a.pubkey > b.pubkey:
        return 1
    return 0


def filter_eligible_peers(
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    excluded_pubkeys: Iterable[str] = (),
    diversity_mode: str = "none",
    require_lineage_metadata: bool = False,
    exclude_worker_lineage: bool = False,
) -> tuple[list[PeerCandidate], list[RejectedCandidate]]:
    """Strictly filter peer candidates for same-as-advertised model & eligibility rules.

    Raises `ValueError` if duplicate `pubkey` entries appear in the same snapshot.
    Returns `(eligible_sorted_by_pubkey, rejected_sorted_by_pubkey)` for strict
    order-independence across differently ordered network snapshots.
    """
    if diversity_mode not in VALID_DIVERSITY_MODES:
        raise ValueError(f"Invalid diversity_mode {diversity_mode!r}; expected {VALID_DIVERSITY_MODES}")

    excluded_set = {_normalize_pubkey(pk, "excluded_pubkey") for pk in excluded_pubkeys}
    worker_lineage = job.worker_lineage_tags(diversity_mode) if exclude_worker_lineage else frozenset()

    seen_pubkeys: set[str] = set()
    eligible: list[PeerCandidate] = []
    rejected: list[RejectedCandidate] = []

    for peer in peers:
        if peer.pubkey in seen_pubkeys:
            raise ValueError(f"Duplicate pubkey in candidate snapshot: {peer.pubkey}")
        seen_pubkeys.add(peer.pubkey)

        if peer.pubkey == job.worker_pubkey:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "self_verification_forbidden"))
            continue
        if peer.pubkey in excluded_set:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "excluded_prior_participant"))
            continue
        if peer.slashed or not peer.active:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "inactive_or_slashed"))
            continue
        if peer.bond_sats <= 0 or peer.bond_sats < job.min_bond_sats:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "insufficient_bond"))
            continue
        if peer.model_weights_sha256 != job.model_weights_sha256:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "model_weights_mismatch"))
            continue
        if peer.chat_template_sha256 != job.chat_template_sha256:
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "chat_template_mismatch"))
            continue
        if require_lineage_metadata and not peer.has_lineage_metadata():
            rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "missing_lineage_metadata"))
            continue
        if exclude_worker_lineage and worker_lineage:
            peer_tags = set(peer.lineage_tags(diversity_mode))
            if peer_tags.intersection(worker_lineage):
                rejected.append(RejectedCandidate(peer.pubkey, peer.peer_id, "worker_lineage_collision"))
                continue

        eligible.append(peer)

    # Canonical pubkey sort guarantees 100% permutation invariance of inputs.
    eligible.sort(key=lambda p: p.pubkey)
    rejected.sort(key=lambda r: r.pubkey)
    return eligible, rejected


# ---------------------------------------------------------------------------
# Core VRF Committee Selection & Verification
# ---------------------------------------------------------------------------


def compute_vrf_ticket(
    engine: WeightResidentSHA256,
    *,
    anchor_block_hash: str,
    job_id: str,
    role: str,
    peer: PeerCandidate,
    diversity_mode: str = "none",
) -> VrfTicketEntry:
    """Compute a single peer's deterministic VRF ticket strictly in `sha256.*` weights."""
    preimage = build_vrf_preimage(anchor_block_hash, job_id, role, peer.pubkey)
    digest = engine.sha256_bytes(preimage)
    t_int = int.from_bytes(digest, "big")
    exp_num = neg_ln_fixed_256(t_int)
    return VrfTicketEntry(
        pubkey=peer.pubkey,
        peer_id=peer.peer_id,
        bond_sats=peer.bond_sats,
        role=role.strip(),
        anchor_block_hash=_normalize_hex64(anchor_block_hash, "anchor_block_hash"),
        job_id=job_id.strip(),
        preimage_bytes_len=len(preimage),
        ticket_hex=digest.hex(),
        ticket_int=t_int,
        exp_num_256=exp_num,
        lineage_tags=peer.lineage_tags(diversity_mode),
    )


def verify_vrf_ticket(
    engine: WeightResidentSHA256,
    *,
    anchor_block_hash: str,
    job_id: str,
    role: str,
    pubkey: str,
    claimed_ticket_hex: str,
    claimed_exp_num_256: int | None = None,
) -> tuple[bool, str]:
    """Independently verify a claimed VRF ticket digest (and optional `exp_num_256`) in weights."""
    preimage = build_vrf_preimage(anchor_block_hash, job_id, role, pubkey)
    expected_bytes = engine.sha256_bytes(preimage)
    expected_hex = expected_bytes.hex()
    norm_claimed = claimed_ticket_hex.strip().lower()
    if norm_claimed != expected_hex:
        return False, "ticket_digest_mismatch"
    if claimed_exp_num_256 is not None:
        exp_int = neg_ln_fixed_256(int.from_bytes(expected_bytes, "big"))
        if _require_int(claimed_exp_num_256, "claimed_exp_num_256", minimum=0) != exp_int:
            return False, "exp_num_mismatch"
    return True, "verified_in_weights"


def select_vrf_committee(
    engine: WeightResidentSHA256,
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    committee_size: int = 1,
    role: str = ROLE_VERIFIER,
    anchor_block_hash_override: str | None = None,
    anchor_block_height_override: int | None = None,
    excluded_pubkeys: Iterable[str] = (),
    diversity_mode: str = "none",
    diversity_strict: bool = False,
    require_lineage_metadata: bool = False,
    exclude_worker_lineage: bool = False,
) -> CommitteeSelection:
    """Deterministically select a stake-weighted VRF committee strictly in `sha256.*` weights.

    Args:
        engine: `WeightResidentSHA256` loaded from `model-qwencoin-circuits.safetensors`.
        job: `VrfJobSpec` defining worker pubkey, model/template hashes, and base anchor block.
        peers: Snapshot of candidate peers (order-invariant).
        committee_size: Exact integer number of committee seats `k >= 1`.
        role: Domain role string (`"verifier"`, `"tiebreaker:k3"`, `"tiebreaker:k5"`, etc.).
        anchor_block_hash_override: Optional fresh anchor block hash (e.g., for dispute escalation).
        anchor_block_height_override: Optional fresh anchor block height paired with override hash.
        excluded_pubkeys: Additional pubkeys to exclude (e.g., primary verifier on escalation).
        diversity_mode: `"none"`, `"parent"`, `"image"`, or `"parent_and_image"`.
        diversity_strict: If True, refuse backfill across colliding lineage clusters (fail closed).
        require_lineage_metadata: If True, reject candidates missing `birth-image` lineage fields.
        exclude_worker_lineage: If True, reject candidates sharing worker's lineage cluster.
    """
    k = _require_int(committee_size, "committee_size", minimum=1)
    if diversity_mode not in VALID_DIVERSITY_MODES:
        raise ValueError(f"Invalid diversity_mode {diversity_mode!r}; expected {VALID_DIVERSITY_MODES}")

    anchor_hash = (
        _normalize_hex64(anchor_block_hash_override, "anchor_block_hash_override")
        if anchor_block_hash_override is not None
        else job.anchor_block_hash
    )
    anchor_height = (
        _require_int(anchor_block_height_override, "anchor_block_height_override", minimum=0)
        if anchor_block_height_override is not None
        else job.anchor_block_height
    )
    norm_role = role.strip()
    if not norm_role:
        raise ValueError("role must be non-empty")

    eligible, rejected = filter_eligible_peers(
        job,
        peers,
        excluded_pubkeys=excluded_pubkeys,
        diversity_mode=diversity_mode,
        require_lineage_metadata=require_lineage_metadata,
        exclude_worker_lineage=exclude_worker_lineage,
    )

    if len(eligible) < k:
        raise InsufficientCommitteeError(
            f"Need {k} eligible peers for role={norm_role!r}, found only {len(eligible)} "
            f"(rejected={len(rejected)})"
        )

    # Batch-compute all VRF tickets strictly in `sha256.*` weights.
    preimages = [build_vrf_preimage(anchor_hash, job.job_id, norm_role, p.pubkey) for p in eligible]
    digests = engine.sha256_batch(preimages)

    raw_entries: list[VrfTicketEntry] = []
    for peer, preimage, dig in zip(eligible, preimages, digests):
        t_int = int.from_bytes(dig, "big")
        exp_num = neg_ln_fixed_256(t_int)
        raw_entries.append(
            VrfTicketEntry(
                pubkey=peer.pubkey,
                peer_id=peer.peer_id,
                bond_sats=peer.bond_sats,
                role=norm_role,
                anchor_block_hash=anchor_hash,
                job_id=job.job_id,
                preimage_bytes_len=len(preimage),
                ticket_hex=dig.hex(),
                ticket_int=t_int,
                exp_num_256=exp_num,
                lineage_tags=peer.lineage_tags(diversity_mode),
            )
        )

    raw_entries.sort(key=functools.cmp_to_key(compare_vrf_entries))

    # Select top-k respecting optional `birth-image` lineage diversity.
    selected_indices: list[int] = []
    skipped_diversity_indices: list[int] = []
    used_lineage_tags: set[str] = set()
    backfilled_indices: set[int] = set()

    if diversity_mode == "none":
        selected_indices = list(range(k))
    else:
        for idx, entry in enumerate(raw_entries):
            if len(selected_indices) >= k:
                break
            entry_tags = set(entry.lineage_tags)
            if entry_tags.intersection(used_lineage_tags):
                skipped_diversity_indices.append(idx)
                continue
            selected_indices.append(idx)
            used_lineage_tags.update(entry_tags)

        if len(selected_indices) < k:
            if diversity_strict:
                raise InsufficientCommitteeError(
                    f"Strict lineage diversity ({diversity_mode}) found only "
                    f"{len(selected_indices)} distinct clusters for k={k}"
                )
            for idx in skipped_diversity_indices:
                if len(selected_indices) >= k:
                    break
                selected_indices.append(idx)
                backfilled_indices.add(idx)

    selected_set = set(selected_indices)
    skipped_only_set = set(skipped_diversity_indices) - selected_set

    ranked_final: list[VrfTicketEntry] = []
    for rank_idx, entry in enumerate(raw_entries, start=1):
        zero_idx = rank_idx - 1
        if zero_idx in backfilled_indices:
            phase = "diversity_backfill"
            is_sel = True
        elif zero_idx in selected_set:
            phase = "primary_rank"
            is_sel = True
        elif zero_idx in skipped_only_set:
            phase = "skipped_diversity"
            is_sel = False
        else:
            phase = "unselected"
            is_sel = False
        ranked_final.append(
            dataclasses.replace(entry, rank=rank_idx, selected=is_sel, selection_phase=phase)
        )

    selected_final = tuple(ranked_final[idx] for idx in selected_indices)
    selected_pubkeys = tuple(e.pubkey for e in selected_final)
    diversity_skipped_pubkeys = tuple(ranked_final[idx].pubkey for idx in skipped_diversity_indices if idx not in selected_set)

    distinct_lineage_count = (
        len({e.lineage_tags for e in selected_final}) if diversity_mode != "none" else len(selected_final)
    )
    total_bond = sum(p.bond_sats for p in eligible)
    quorum = (k // 2) + 1
    committee_digest = compute_committee_digest(
        engine,
        anchor_block_hash=anchor_hash,
        job_id=job.job_id,
        role=norm_role,
        selected_pubkeys=selected_pubkeys,
    )

    return CommitteeSelection(
        protocol_version=PROTOCOL_VERSION,
        job_id=job.job_id,
        role=norm_role,
        anchor_block_hash=anchor_hash,
        anchor_block_height=anchor_height,
        worker_pubkey=job.worker_pubkey,
        model_weights_sha256=job.model_weights_sha256,
        chat_template_sha256=job.chat_template_sha256,
        committee_size=k,
        quorum_threshold=quorum,
        diversity_mode=diversity_mode,
        diversity_strict=diversity_strict,
        diversity_backfilled=bool(backfilled_indices),
        distinct_lineage_count=distinct_lineage_count,
        eligible_count=len(eligible),
        total_eligible_bond_sats=total_bond,
        selected_pubkeys=selected_pubkeys,
        selected_entries=selected_final,
        ranked_entries=tuple(ranked_final),
        diversity_skipped_pubkeys=diversity_skipped_pubkeys,
        rejected_candidates=tuple(rejected),
        committee_digest_sha256=committee_digest,
        in_weights=True,
        ablate=engine.ablate,
    )


def verify_committee_selection(
    engine: WeightResidentSHA256,
    selection: CommitteeSelection,
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    excluded_pubkeys: Iterable[str] = (),
    require_lineage_metadata: bool = False,
    exclude_worker_lineage: bool = False,
) -> tuple[bool, str]:
    """Re-execute and independently verify a `CommitteeSelection` receipt strictly in weights."""
    recomputed = select_vrf_committee(
        engine,
        job,
        peers,
        committee_size=selection.committee_size,
        role=selection.role,
        anchor_block_hash_override=selection.anchor_block_hash,
        anchor_block_height_override=selection.anchor_block_height,
        excluded_pubkeys=excluded_pubkeys,
        diversity_mode=selection.diversity_mode,
        diversity_strict=selection.diversity_strict,
        require_lineage_metadata=require_lineage_metadata,
        exclude_worker_lineage=exclude_worker_lineage,
    )
    if recomputed.selected_pubkeys != selection.selected_pubkeys:
        return False, "selected_pubkeys_mismatch"
    if recomputed.committee_digest_sha256 != selection.committee_digest_sha256:
        return False, "committee_digest_mismatch"
    for exp_e, got_e in zip(recomputed.selected_entries, selection.selected_entries):
        if exp_e.ticket_hex != got_e.ticket_hex or exp_e.exp_num_256 != got_e.exp_num_256:
            return False, f"ticket_mismatch:{got_e.pubkey}"
    return True, "committee_verified_in_weights"


# ---------------------------------------------------------------------------
# Primary Selection & Tie-Breaker Escalation (`k=3` / `k=5`) State Machine
# ---------------------------------------------------------------------------


def select_primary_verifiers(
    engine: WeightResidentSHA256,
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    k: int = 1,
    diversity_mode: str = "none",
    diversity_strict: bool = False,
    require_lineage_metadata: bool = False,
    exclude_worker_lineage: bool = False,
) -> CommitteeSelection:
    """Select the Stage-0 primary same-as-advertised verifier(s) (`role="verifier"`)."""
    return select_vrf_committee(
        engine,
        job,
        peers,
        committee_size=k,
        role=ROLE_VERIFIER,
        diversity_mode=diversity_mode,
        diversity_strict=diversity_strict,
        require_lineage_metadata=require_lineage_metadata,
        exclude_worker_lineage=exclude_worker_lineage,
    )


def escalate_tiebreaker_committee(
    engine: WeightResidentSHA256,
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    escalation_level: int = 1,
    escalation_anchor_block_hash: str | None = None,
    escalation_anchor_block_height: int | None = None,
    excluded_pubkeys: Iterable[str] = (),
    diversity_mode: str = "parent_and_image",
    diversity_strict: bool = False,
    require_lineage_metadata: bool = False,
    exclude_worker_lineage: bool = True,
) -> CommitteeSelection:
    """Escalate a disputed claim to a deterministic tie-breaker committee (`k=3` or `k=5`).

    - `escalation_level == 1`: `k=3` (`quorum=2`, 2-of-3 supermajority, `role="tiebreaker:k3"`).
    - `escalation_level == 2`: `k=5` (`quorum=3`, 3-of-5 supermajority, `role="tiebreaker:k5"`).

    Using a fresh `escalation_anchor_block_hash` (e.g., the block confirming the
    dispute transaction) ensures tie-breakers cannot be predicted when the worker
    originally posted its claim!
    """
    lvl = _require_int(escalation_level, "escalation_level", minimum=1)
    if lvl not in ESCALATION_LEVEL_TO_K:
        raise ValueError(f"Unsupported escalation_level {lvl}; expected 1 (k=3) or 2 (k=5)")
    k = ESCALATION_LEVEL_TO_K[lvl]
    role = ESCALATION_K_TO_ROLE[k]
    return select_vrf_committee(
        engine,
        job,
        peers,
        committee_size=k,
        role=role,
        anchor_block_hash_override=escalation_anchor_block_hash,
        anchor_block_height_override=escalation_anchor_block_height,
        excluded_pubkeys=excluded_pubkeys,
        diversity_mode=diversity_mode,
        diversity_strict=diversity_strict,
        require_lineage_metadata=require_lineage_metadata,
        exclude_worker_lineage=exclude_worker_lineage,
    )


def evaluate_committee_votes(
    selection: CommitteeSelection,
    votes_by_pubkey: dict[str, str],
) -> dict[str, Any]:
    """Evaluate committee verdicts using exact integer quorum math and compute next escalation step.

    Rejects any vote from a pubkey outside `selection.selected_pubkeys` and any
    verdict outside `("MATCH", "MISMATCH")`.
    """
    allowed = set(selection.selected_pubkeys)
    match_voters: list[str] = []
    mismatch_voters: list[str] = []

    for raw_pk, raw_verdict in votes_by_pubkey.items():
        pk = _normalize_pubkey(raw_pk, "voter_pubkey")
        if pk not in allowed:
            raise ValueError(f"Unauthorized voter not in committee: {pk}")
        verdict = str(raw_verdict).strip().upper()
        if verdict not in VALID_VOTES:
            raise ValueError(f"Invalid verdict {raw_verdict!r}; expected one of {VALID_VOTES}")
        if verdict == "MATCH":
            match_voters.append(pk)
        else:
            mismatch_voters.append(pk)

    match_voters.sort()
    mismatch_voters.sort()
    voted_set = set(match_voters) | set(mismatch_voters)
    non_responders = [pk for pk in selection.selected_pubkeys if pk not in voted_set]

    match_count = len(match_voters)
    mismatch_count = len(mismatch_voters)
    quorum = selection.quorum_threshold

    if selection.role == ROLE_VERIFIER and selection.committee_size == 1:
        if match_count == 1:
            status = "CONSENSUS_MATCH"
            next_level: int | None = None
        elif mismatch_count == 1:
            status = "ESCALATE_TO_TIEBREAKER"
            next_level = 1
        else:
            status = "PRIMARY_TIMEOUT_ESCALATE"
            next_level = 1
    else:
        if match_count >= quorum:
            status = "CONSENSUS_MATCH"
            next_level = None
        elif mismatch_count >= quorum:
            status = "CONSENSUS_MISMATCH"
            next_level = None
        elif selection.committee_size < 5:
            status = "DEADLOCK_ESCALATE_K5"
            next_level = 2
        else:
            status = "COMMITTEE_EXHAUSTED_REFUND"
            next_level = None

    return {
        "job_id": selection.job_id,
        "role": selection.role,
        "committee_size": selection.committee_size,
        "quorum_threshold": quorum,
        "match_votes": match_count,
        "mismatch_votes": mismatch_count,
        "non_responders": non_responders,
        "match_voters": match_voters,
        "mismatch_voters": mismatch_voters,
        "status": status,
        "next_escalation_level": next_level,
        "committee_digest_sha256": selection.committee_digest_sha256,
    }


# ---------------------------------------------------------------------------
# Monte-Carlo Fairness, Sybil-Splitting Invariance, & Ablation Proofs (ZERO Float)
# ---------------------------------------------------------------------------


def _derive_anchor_hashes_in_weights(
    engine: WeightResidentSHA256,
    seed_prefix: str,
    rounds: int,
) -> list[str]:
    """Deterministically generate `rounds` 32-byte anchor block hashes strictly in `sha256.*` weights."""
    r = _require_int(rounds, "rounds", minimum=1)
    prefix_bytes = seed_prefix.encode("utf-8")
    inputs = [prefix_bytes + struct.pack(">I", idx) for idx in range(r)]
    return [d.hex() for d in engine.sha256_batch(inputs)]


def run_monte_carlo_fairness(
    engine: WeightResidentSHA256,
    peers: Sequence[PeerCandidate],
    *,
    worker_pubkey: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    rounds: int = 200,
    seed_prefix: str = "p4i/v2/mc/fairness|",
    job_id_prefix: str = "mc-job-",
    role: str = ROLE_VERIFIER,
) -> dict[str, Any]:
    """Run exact-integer Monte-Carlo fairness audit strictly inside `sha256.*` weights.

    Computes all `rounds * len(eligible)` VRF tickets via vectorized `sha256_batch`,
    comparing observed 1st-place win rates against theoretical stake shares
    `bond_i / sum(bond)` in exact basis points (`10_000 = 100.00%`) and exact
    integer scaled Pearson chi-squared (`chi2_x10000`, where `10_000 = 1.0000`).
    """
    r = _require_int(rounds, "rounds", minimum=1)
    anchors = _derive_anchor_hashes_in_weights(engine, seed_prefix, r)
    base_job = VrfJobSpec(
        job_id=f"{job_id_prefix}0",
        anchor_block_hash=anchors[0],
        anchor_block_height=100_000,
        worker_pubkey=worker_pubkey,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
    )
    eligible, rejected = filter_eligible_peers(base_job, peers)
    if len(eligible) < 2:
        raise InsufficientCommitteeError(f"Need >= 2 eligible peers for fairness audit, got {len(eligible)}")

    n_peers = len(eligible)
    total_bond = sum(p.bond_sats for p in eligible)

    # Batch-compute every VRF ticket across all rounds strictly in `sha256.*` weights.
    preimages: list[bytes] = []
    for rd, anchor in enumerate(anchors):
        jid = f"{job_id_prefix}{rd}"
        for peer in eligible:
            preimages.append(build_vrf_preimage(anchor, jid, role, peer.pubkey))
    all_digests = engine.sha256_batch(preimages)

    exp_wins = [0] * n_peers
    naive_wins = [0] * n_peers

    for rd in range(r):
        offset = rd * n_peers
        best_exp_idx = 0
        best_exp_num = neg_ln_fixed_256(int.from_bytes(all_digests[offset], "big"))
        best_exp_bond = eligible[0].bond_sats
        best_exp_t = int.from_bytes(all_digests[offset], "big")

        best_naive_idx = 0
        best_naive_t = best_exp_t
        best_naive_bond = best_exp_bond

        for p_idx in range(1, n_peers):
            t_int = int.from_bytes(all_digests[offset + p_idx], "big")
            bond = eligible[p_idx].bond_sats
            e_num = neg_ln_fixed_256(t_int)

            # Exact-integer exponential score comparison
            lhs = e_num * best_exp_bond
            rhs = best_exp_num * bond
            if lhs < rhs or (lhs == rhs and t_int < best_exp_t):
                best_exp_idx = p_idx
                best_exp_num = e_num
                best_exp_bond = bond
                best_exp_t = t_int

            # Naive linear ratio comparison (for contrast)
            nlhs = t_int * best_naive_bond
            nrhs = best_naive_t * bond
            if nlhs < nrhs:
                best_naive_idx = p_idx
                best_naive_t = t_int
                best_naive_bond = bond

        exp_wins[best_exp_idx] += 1
        naive_wins[best_naive_idx] += 1

    per_peer: list[dict[str, Any]] = []
    max_abs_err_bps = 0
    l1_err_bps = 0
    chi2_x10000 = 0
    naive_chi2_x10000 = 0

    for p_idx, peer in enumerate(eligible):
        expected_bps = (peer.bond_sats * BPS_SCALE) // total_bond
        obs_bps = (exp_wins[p_idx] * BPS_SCALE) // r
        naive_obs_bps = (naive_wins[p_idx] * BPS_SCALE) // r
        abs_err = abs(obs_bps - expected_bps)
        if abs_err > max_abs_err_bps:
            max_abs_err_bps = abs_err
        l1_err_bps += abs_err

        # Exact integer chi2 term: CHI2_SCALE * (O_i * W - R * w_i)^2 // (R * w_i * W)
        diff_num = exp_wins[p_idx] * total_bond - r * peer.bond_sats
        denom = r * peer.bond_sats * total_bond
        chi2_x10000 += (CHI2_SCALE * diff_num * diff_num) // denom

        ndiff_num = naive_wins[p_idx] * total_bond - r * peer.bond_sats
        naive_chi2_x10000 += (CHI2_SCALE * ndiff_num * ndiff_num) // denom

        per_peer.append(
            {
                "pubkey": peer.pubkey,
                "peer_id": peer.peer_id,
                "bond_sats": peer.bond_sats,
                "expected_share_bps": expected_bps,
                "observed_wins": exp_wins[p_idx],
                "observed_share_bps": obs_bps,
                "abs_error_bps": abs_err,
                "naive_ratio_wins": naive_wins[p_idx],
                "naive_ratio_share_bps": naive_obs_bps,
            }
        )

    return {
        "rounds": r,
        "eligible_peers": n_peers,
        "rejected_peers": len(rejected),
        "total_tickets_hashed_in_weights": r * n_peers,
        "total_eligible_bond_sats": total_bond,
        "max_abs_error_bps": max_abs_err_bps,
        "total_variation_distance_bps": l1_err_bps // 2,
        "chi2_x10000": chi2_x10000,
        "degrees_of_freedom": n_peers - 1,
        "naive_ratio_chi2_x10000": naive_chi2_x10000,
        "per_peer": per_peer,
        "in_weights": True,
        "ablate": engine.ablate,
    }


def run_sybil_split_experiment(
    engine: WeightResidentSHA256,
    *,
    target_total_bond_sats: int,
    sybil_splits: int,
    honest_bonds: Sequence[int],
    worker_pubkey: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    rounds: int = 160,
    seed_prefix: str = "p4i/v2/sybil/split|",
) -> dict[str, Any]:
    """Compare 1 unsplit bonded identity vs `sybil_splits` split identities over identical blocks.

    All keys, block hashes, and VRF tickets are derived strictly in `sha256.*` weights.
    Uses exact integer basis points (`10_000 = 100.00%`) to demonstrate stake-proportional
    Sybil-splitting invariance for single-seat VRF selection AND contrasts against biased
    naive `ticket / bond` scoring.
    """
    target_bond = _require_int(target_total_bond_sats, "target_total_bond_sats", minimum=1)
    m = _require_int(sybil_splits, "sybil_splits", minimum=2)
    r = _require_int(rounds, "rounds", minimum=1)
    if not honest_bonds:
        raise ValueError("honest_bonds must be non-empty")
    norm_honest = [_require_int(b, "honest_bond", minimum=1) for b in honest_bonds]

    # Split target_bond across m Sybil keys with exact conservation (sum == target_bond).
    base_slice = target_bond // m
    rem = target_bond % m
    if base_slice <= 0:
        raise ValueError(f"target_total_bond_sats ({target_bond}) too small to split into {m} positive bonds")
    sybil_bonds = [base_slice + (1 if idx < rem else 0) for idx in range(m)]
    assert sum(sybil_bonds) == target_bond

    # Deterministically derive pubkeys strictly in weights.
    key_seeds = [b"p4i2/pk/target/single"]
    key_seeds.extend(f"p4i2/pk/target/sybil/{i}".encode("utf-8") for i in range(m))
    key_seeds.extend(f"p4i2/pk/honest/{i}".encode("utf-8") for i in range(len(norm_honest)))
    derived_pks = [d.hex() for d in engine.sha256_batch(key_seeds)]

    single_pk = derived_pks[0]
    sybil_pks = derived_pks[1 : 1 + m]
    honest_pks = derived_pks[1 + m :]

    honest_peers = [
        PeerCandidate(
            pubkey=pk,
            bond_sats=b,
            model_weights_sha256=model_weights_sha256,
            chat_template_sha256=chat_template_sha256,
            peer_id=f"honest-{i}",
            birth_parent_id=f"honest-parent-{i}",
            birth_image_digest=f"honest-image-{i}",
        )
        for i, (pk, b) in enumerate(zip(honest_pks, norm_honest))
    ]

    unsplit_peers = [
        PeerCandidate(
            pubkey=single_pk,
            bond_sats=target_bond,
            model_weights_sha256=model_weights_sha256,
            chat_template_sha256=chat_template_sha256,
            peer_id="target-unsplit",
            birth_parent_id="target-parent",
            birth_image_digest="target-image",
        ),
        *honest_peers,
    ]
    sybil_peers = [
        PeerCandidate(
            pubkey=pk,
            bond_sats=b,
            model_weights_sha256=model_weights_sha256,
            chat_template_sha256=chat_template_sha256,
            peer_id=f"target-sybil-{i}",
            birth_parent_id="target-parent",
            birth_image_digest="target-image",
        )
        for i, (pk, b) in enumerate(zip(sybil_pks, sybil_bonds))
    ] + honest_peers

    unsplit_stats = run_monte_carlo_fairness(
        engine,
        unsplit_peers,
        worker_pubkey=worker_pubkey,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        rounds=r,
        seed_prefix=seed_prefix,
        job_id_prefix="sybil-job-",
    )
    sybil_stats = run_monte_carlo_fairness(
        engine,
        sybil_peers,
        worker_pubkey=worker_pubkey,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        rounds=r,
        seed_prefix=seed_prefix,
        job_id_prefix="sybil-job-",
    )

    sybil_pk_set = set(sybil_pks)
    total_bond = target_bond + sum(norm_honest)
    expected_share_bps = (target_bond * BPS_SCALE) // total_bond

    unsplit_target_row = next(row for row in unsplit_stats["per_peer"] if row["pubkey"] == single_pk)
    unsplit_wins = unsplit_target_row["observed_wins"]
    unsplit_rate_bps = (unsplit_wins * BPS_SCALE) // r
    unsplit_naive_rate_bps = (unsplit_target_row["naive_ratio_wins"] * BPS_SCALE) // r

    sybil_combined_wins = sum(
        row["observed_wins"] for row in sybil_stats["per_peer"] if row["pubkey"] in sybil_pk_set
    )
    sybil_combined_rate_bps = (sybil_combined_wins * BPS_SCALE) // r
    sybil_naive_combined_wins = sum(
        row["naive_ratio_wins"] for row in sybil_stats["per_peer"] if row["pubkey"] in sybil_pk_set
    )
    sybil_naive_combined_rate_bps = (sybil_naive_combined_wins * BPS_SCALE) // r

    return {
        "rounds": r,
        "target_total_bond_sats": target_bond,
        "sybil_splits": m,
        "sybil_bond_conservation_exact": sum(sybil_bonds) == target_bond,
        "total_network_bond_sats": total_bond,
        "expected_share_bps": expected_share_bps,
        "unsplit_wins": unsplit_wins,
        "unsplit_win_rate_bps": unsplit_rate_bps,
        "sybil_combined_wins": sybil_combined_wins,
        "sybil_combined_win_rate_bps": sybil_combined_rate_bps,
        "sybil_advantage_bps": sybil_combined_rate_bps - unsplit_rate_bps,
        "unsplit_error_vs_expected_bps": abs(unsplit_rate_bps - expected_share_bps),
        "sybil_error_vs_expected_bps": abs(sybil_combined_rate_bps - expected_share_bps),
        "naive_ratio_unsplit_rate_bps": unsplit_naive_rate_bps,
        "naive_ratio_sybil_rate_bps": sybil_naive_combined_rate_bps,
        "naive_ratio_distortion_bps": unsplit_naive_rate_bps - sybil_naive_combined_rate_bps,
        "in_weights": True,
        "ablate": engine.ablate,
    }


def run_ablation_proof(
    job: VrfJobSpec,
    peers: Sequence[PeerCandidate],
    *,
    shard_path: str | Path | None = None,
    ablate_stage: str = "round",
    committee_size: int = 3,
    role: str = ROLE_TIEBREAKER_K3,
    diversity_mode: str = "none",
) -> dict[str, Any]:
    """Prove VRF tickets genuinely execute inside `sha256.*` weights by ablating `ablate_stage`.

    Runs the exact same `(job, peers)` committee draw with intact weights (`ablate=""`)
    and ablated weights (`ablate=ablate_stage`), verifying that every eligible peer's
    VRF ticket digest and the resulting committee commitment mutate under ablation.
    """
    if ablate_stage not in ("all", "pad", "schedule", "round", "feed"):
        raise ValueError(f"ablate_stage must be one of ('all', 'pad', 'schedule', 'round', 'feed'), got {ablate_stage!r}")

    with WeightResidentSHA256(shard_path, ablate="") as intact_eng:
        intact = select_vrf_committee(
            intact_eng,
            job,
            peers,
            committee_size=committee_size,
            role=role,
            diversity_mode=diversity_mode,
        )
    with WeightResidentSHA256(shard_path, ablate=ablate_stage) as ablated_eng:
        ablated = select_vrf_committee(
            ablated_eng,
            job,
            peers,
            committee_size=committee_size,
            role=role,
            diversity_mode=diversity_mode,
        )

    intact_map = {e.pubkey: e.ticket_hex for e in intact.ranked_entries}
    ablated_map = {e.pubkey: e.ticket_hex for e in ablated.ranked_entries}
    tickets_changed = sum(1 for pk, dig in intact_map.items() if ablated_map.get(pk) != dig)
    unique_intact = len(set(intact_map.values()))
    unique_ablated = len(set(ablated_map.values()))
    digest_changed = intact.committee_digest_sha256 != ablated.committee_digest_sha256
    committee_changed = intact.selected_pubkeys != ablated.selected_pubkeys

    return {
        "ablate_stage": ablate_stage,
        "eligible_peers": intact.eligible_count,
        "tickets_changed_count": tickets_changed,
        "all_tickets_mutated": tickets_changed == intact.eligible_count and intact.eligible_count > 0,
        "unique_intact_tickets": unique_intact,
        "unique_ablated_tickets": unique_ablated,
        "entropy_collapsed": unique_ablated < unique_intact,
        "committee_digest_changed": digest_changed,
        "committee_order_changed": committee_changed,
        "intact_committee_digest_sha256": intact.committee_digest_sha256,
        "ablated_committee_digest_sha256": ablated.committee_digest_sha256,
        "intact_selected_pubkeys": list(intact.selected_pubkeys),
        "ablated_selected_pubkeys": list(ablated.selected_pubkeys),
        "ablation_proved": (tickets_changed == intact.eligible_count and intact.eligible_count > 0 and digest_changed),
    }


# ---------------------------------------------------------------------------
# Built-in Deterministic Self-Check Fixture & CLI
# ---------------------------------------------------------------------------


def _build_demo_fixture(engine: WeightResidentSHA256) -> tuple[VrfJobSpec, list[PeerCandidate]]:
    """Build deterministic self-check job + peer pool strictly from weight-resident SHA-256."""
    seeds = [
        b"p4i2/demo/anchor_block_0",
        b"p4i2/demo/model_weights_inkling",
        b"p4i2/demo/chat_template_inkling",
        b"p4i2/demo/worker_pk",
        *(f"p4i2/demo/peer_{i}".encode("utf-8") for i in range(8)),
    ]
    hashes = [d.hex() for d in engine.sha256_batch(seeds)]
    anchor, model_h, tpl_h, worker_pk = hashes[:4]
    peer_pks = hashes[4:]

    job = VrfJobSpec(
        job_id="p4i-vrf-demo-job-0001",
        anchor_block_hash=anchor,
        anchor_block_height=420_000,
        worker_pubkey=worker_pk,
        model_weights_sha256=model_h,
        chat_template_sha256=tpl_h,
        min_bond_sats=100_000,
        worker_birth_parent_id="parent-worker",
        worker_birth_image_digest="img-worker",
    )

    bonds = [500_000, 1_500_000, 1_000_000, 2_000_000, 750_000, 1_250_000, 900_000, 600_000]
    parents = ["p-alpha", "p-alpha", "p-beta", "p-gamma", "p-delta", "p-epsilon", "p-zeta", "p-eta"]
    images = ["img-a", "img-a", "img-b", "img-c", "img-d", "img-e", "img-f", "img-g"]

    peers = [
        PeerCandidate(
            pubkey=worker_pk,
            bond_sats=5_000_000,
            model_weights_sha256=model_h,
            chat_template_sha256=tpl_h,
            peer_id="worker-self",
            birth_parent_id="parent-worker",
            birth_image_digest="img-worker",
        )
    ]
    for idx, (pk, bond, par, img) in enumerate(zip(peer_pks, bonds, parents, images)):
        peers.append(
            PeerCandidate(
                pubkey=pk,
                bond_sats=bond,
                model_weights_sha256=model_h,
                chat_template_sha256=tpl_h,
                peer_id=f"peer-{idx}",
                birth_parent_id=par,
                birth_image_digest=img,
            )
        )
    return job, peers


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="p4i/v2 Stake-Weighted Unpredictable Block-Hash VRF Verifier & Tie-Breaker Lottery"
    )
    parser.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--ablate",
        type=str,
        default="",
        choices=VALID_ABLATE_STAGES,
        help="Run intact vs ablated SHA-256 weight proof (e.g. --ablate=round)",
    )
    parser.add_argument("--self-check", action="store_true", help="Run deterministic VRF & escalation self-check")
    parser.add_argument(
        "--monte-carlo",
        type=int,
        default=0,
        help="Run weight-resident Monte-Carlo fairness & Sybil-split audit for N rounds",
    )
    args = parser.parse_args(argv)

    if args.ablate:
        with WeightResidentSHA256(args.shard, ablate="") as eng:
            job, peers = _build_demo_fixture(eng)
        proof = run_ablation_proof(
            job,
            peers,
            shard_path=args.shard,
            ablate_stage=args.ablate,
            committee_size=3,
            role=ROLE_TIEBREAKER_K3,
        )
        print(json.dumps(proof, indent=2))
        return 0 if proof["ablation_proved"] else 2

    if args.monte_carlo > 0:
        with WeightResidentSHA256(args.shard, ablate="") as eng:
            job, peers = _build_demo_fixture(eng)
            fairness = run_monte_carlo_fairness(
                eng,
                peers,
                worker_pubkey=job.worker_pubkey,
                model_weights_sha256=job.model_weights_sha256,
                chat_template_sha256=job.chat_template_sha256,
                rounds=args.monte_carlo,
            )
            sybil = run_sybil_split_experiment(
                eng,
                target_total_bond_sats=3_000_000,
                sybil_splits=6,
                honest_bonds=[1_000_000, 1_000_000, 1_000_000],
                worker_pubkey=job.worker_pubkey,
                model_weights_sha256=job.model_weights_sha256,
                chat_template_sha256=job.chat_template_sha256,
                rounds=args.monte_carlo,
            )
            print(json.dumps({"fairness": fairness, "sybil_split": sybil}, indent=2))
        return 0

    with WeightResidentSHA256(args.shard, ablate="") as eng:
        job, peers = _build_demo_fixture(eng)
        primary = select_primary_verifiers(eng, job, peers, k=1, diversity_mode="parent_and_image")
        esc_anchor = eng.sha256_hex(b"p4i2/demo/escalation_anchor_1")
        tb3 = escalate_tiebreaker_committee(
            eng,
            job,
            peers,
            escalation_level=1,
            escalation_anchor_block_hash=esc_anchor,
            escalation_anchor_block_height=job.anchor_block_height + 1,
            excluded_pubkeys=primary.selected_pubkeys,
            diversity_mode="parent_and_image",
        )
        esc_anchor2 = eng.sha256_hex(b"p4i2/demo/escalation_anchor_2")
        tb5 = escalate_tiebreaker_committee(
            eng,
            job,
            peers,
            escalation_level=2,
            escalation_anchor_block_hash=esc_anchor2,
            escalation_anchor_block_height=job.anchor_block_height + 2,
            excluded_pubkeys=primary.selected_pubkeys,
            diversity_mode="parent_and_image",
        )
        ok_p, msg_p = verify_committee_selection(eng, primary, job, peers)
        ok_3, msg_3 = verify_committee_selection(
            eng, tb3, job, peers, excluded_pubkeys=primary.selected_pubkeys, exclude_worker_lineage=True
        )
        ok_5, msg_5 = verify_committee_selection(
            eng, tb5, job, peers, excluded_pubkeys=primary.selected_pubkeys, exclude_worker_lineage=True
        )
        summary = {
            "ok": bool(ok_p and ok_3 and ok_5),
            "verifications": {"primary": msg_p, "tiebreaker_k3": msg_3, "tiebreaker_k5": msg_5},
            "primary_verifier": primary.to_dict(),
            "tiebreaker_k3": tb3.to_dict(),
            "tiebreaker_k5": tb5.to_dict(),
            "sha256_calls_in_weights": eng.sha256_calls,
            "tensor_count": eng.tensor_count,
        }
        print(json.dumps(summary, indent=2))
        return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
