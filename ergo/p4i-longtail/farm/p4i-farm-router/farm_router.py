#!/usr/bin/env python3
"""Prefix-Cache-Aware & Anti-Self-Verification Multi-Slot Farm Router (`p4i/v2`).

Pure Python 3 standard library module (zero third-party dependencies, zero
hardcoded local paths, zero secrets).

Routes incoming `p4i/v2` verifiable inference jobs across N concurrent farm
slots (homogeneous `Inkling-2-Mini-QWork-IQ4` fleets or mixed multi-model
clusters) using a transparent composite score combining:

  1. KV Prefix-Cache Affinity (contiguous block-chained prefix overlap bound to
     `chat_template_sha256`, backed by bounded per-slot LRU prefix caches),
  2. Least-In-Flight Queue Depth (normalized against per-slot concurrency), and
  3. EWMA Time-To-First-Token (TTFT) latency tracking.

Hard Consensus Invariant (Fail-Closed):
  For every routed `p4i/v2` job, Worker Peer A, Verifier Peer B (1..k), and
  optional/escalated Tie-Breaker Peer C MUST have:
    - STRICTLY IDENTICAL `(model_weights_sha256, chat_template_sha256)`,
    - STRICTLY DISTINCT `slot_id` values,
    - STRICTLY DISTINCT 32-byte BIP-340 `pubkey` values, and
    - STRICTLY DISTINCT normalized backend `endpoint` URLs (when enabled, default).
  If fewer than 2 distinct eligible same-model slots exist (or fewer than 3 when
  Peer C is requested/escalated), the router FAILS CLOSED with a structured
  `FarmRoutingError` and NEVER falls back to self-verification or cross-model
  substitution.

Verification Scope & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice. Enforcing distinct slot IDs, pubkeys, and endpoints prevents
  accidental or configured self-verification inside a router pool; valid
  signatures prove possession of distinct keys only, not distinct human
  operators or remote hardware/TEE attestation.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import json
import math
import re
import threading
import time
from typing import Any, Callable, Iterable, Sequence
import urllib.parse


SCHEMA_VERSION = "p4i-farm-router/2.0"
PROTOCOL_VERSION = "p4i/v2"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")

# Canonical reference model pins (matches published GGUF SHA-256 receipts)
CANONICAL_MODEL_PINS: dict[str, dict[str, str]] = {
    "staccs/Inkling-2-Mini-QWork-IQ4": {
        "model_weights_sha256": "cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
        "chat_template_sha256": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
    },
    "staccs/Inkling-2-Mini-QWork-Q8": {
        "model_weights_sha256": "d57542f8aea5d7639beba5fc4ae7f584754916f63ac5d5a69328c27f652f45da",
        "chat_template_sha256": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
    },
}


# ---------------------------------------------------------------------------
# Structured Errors & Validation Helpers
# ---------------------------------------------------------------------------


class FarmRoutingError(Exception):
    """Fail-closed routing or invariant violation with machine-readable code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.details = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_code": self.code,
            "message": self.message,
            "details": self.details,
        }


def normalize_hex64(value: Any, field_name: str) -> str:
    """Validate and normalize a 32-byte (64-hex-char) SHA-256 or x-only pubkey."""
    if not isinstance(value, str):
        raise FarmRoutingError(
            "INVALID_HEX64",
            f"{field_name} must be a 64-character hex string",
            details={"field": field_name, "type": type(value).__name__},
        )
    cleaned = value.strip().lower()
    if not _HEX64_RE.match(cleaned):
        raise FarmRoutingError(
            "INVALID_HEX64",
            f"{field_name} must be exactly 64 lowercase hex characters",
            details={"field": field_name, "length": len(cleaned)},
        )
    return cleaned


def normalize_endpoint(endpoint: str) -> str:
    """Normalize a backend HTTP/HTTPS endpoint URL for anti-aliasing comparison."""
    raw = str(endpoint or "").strip()
    if not raw:
        raise FarmRoutingError("INVALID_ENDPOINT", "Slot endpoint must be non-empty")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise FarmRoutingError(
            "INVALID_ENDPOINT",
            f"Slot endpoint must be a valid http(s) URL, got {raw!r}",
            details={"endpoint": raw},
        )
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, path, "", ""))


def _require_non_neg_int(value: Any, field_name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FarmRoutingError(
            "INVALID_INT",
            f"{field_name} must be an exact integer, got {type(value).__name__}",
            details={"field": field_name},
        )
    if value < minimum:
        raise FarmRoutingError(
            "INVALID_INT",
            f"{field_name} must be >= {minimum}, got {value}",
            details={"field": field_name, "value": value, "minimum": minimum},
        )
    return value


def _require_finite_positive_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FarmRoutingError(
            "INVALID_FLOAT",
            f"{field_name} must be a finite positive number",
            details={"field": field_name},
        )
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise FarmRoutingError(
            "INVALID_FLOAT",
            f"{field_name} must be finite and > 0, got {value!r}",
            details={"field": field_name},
        )
    return fval


# ---------------------------------------------------------------------------
# KV Prefix-Cache Block Chaining & Per-Slot LRU Cache
# ---------------------------------------------------------------------------


def tokenize_for_prefix_cache(
    context_messages: Sequence[dict[str, Any]] | None = None,
    *,
    prompt: str = "",
) -> list[str]:
    """Deterministically tokenize `p4i/v2` context messages for KV prefix matching.

    Inserts explicit role boundary markers so identical text across different
    roles does not falsely collide in prefix-cache affinity calculations.
    """
    tokens: list[str] = []
    if context_messages:
        for msg in context_messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role", "user")).strip().lower() or "user"
            content = str(msg.get("content", ""))
            tokens.append(f"<|role:{role}|>")
            if content:
                tokens.extend(_TOKEN_RE.findall(content))
            tokens.append("<|end|>")
    elif prompt:
        tokens.extend(_TOKEN_RE.findall(str(prompt)))
    return tokens


def compute_prefix_block_hashes(
    *,
    chat_template_sha256: str,
    context_messages: Sequence[dict[str, Any]] | None = None,
    prompt: str = "",
    block_size_tokens: int = 16,
) -> tuple[str, ...]:
    """Compute chained SHA-256 KV prefix block digests bound to `chat_template_sha256`.

    Each block hash `H_i` commits to `(H_{i-1}, block_tokens_i)` with `H_0`
    seeded by `chat_template_sha256`. Because every transformer KV block depends
    on all preceding tokens and template formatting, chaining ensures that a
    block hash match at index `i` guarantees an exact prefix match on `0..i`.
    """
    tmpl = normalize_hex64(chat_template_sha256, "chat_template_sha256")
    bsize = _require_non_neg_int(block_size_tokens, "block_size_tokens", minimum=1)
    tokens = tokenize_for_prefix_cache(context_messages, prompt=prompt)
    if not tokens:
        return ()

    chain_prev = hashlib.sha256(f"p4i/v2/kvroot|{tmpl}|{bsize}".encode("utf-8")).digest()
    hashes: list[str] = []
    for start in range(0, len(tokens), bsize):
        chunk = tokens[start : start + bsize]
        chunk_bytes = json.dumps(chunk, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hashlib.sha256(b"p4i/v2/kvblk|" + chain_prev + b"|" + chunk_bytes).digest()
        hashes.append(digest.hex())
        chain_prev = digest
    return tuple(hashes)


class SlotPrefixCache:
    """Bounded per-slot LRU KV prefix-block tracker with optional TTL expiration."""

    def __init__(
        self,
        *,
        max_blocks: int = 2048,
        ttl_sec: float | None = 3600.0,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.max_blocks = _require_non_neg_int(max_blocks, "max_blocks", minimum=1)
        if ttl_sec is not None:
            self.ttl_sec: float | None = _require_finite_positive_float(ttl_sec, "ttl_sec")
        else:
            self.ttl_sec = None
        self._clock = clock_fn or time.monotonic
        # block_hash -> inserted_or_touched_ts (oldest at front, newest at back)
        self._blocks: OrderedDict[str, float] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        if self.ttl_sec is None:
            return
        cutoff = now - self.ttl_sec
        while self._blocks:
            first_key = next(iter(self._blocks))
            if self._blocks[first_key] < cutoff:
                self._blocks.popitem(last=False)
            else:
                break

    def longest_prefix_match(self, block_hashes: Sequence[str]) -> tuple[int, int]:
        """Return `(contiguous_matched_blocks, total_blocks)` from block 0 upward."""
        total = len(block_hashes)
        if total == 0:
            return 0, 0
        now = self._clock()
        self._evict_expired(now)
        matched = 0
        for bh in block_hashes:
            ts = self._blocks.get(bh)
            if ts is None:
                break
            if self.ttl_sec is not None and (now - ts) > self.ttl_sec:
                break
            matched += 1
        return matched, total

    def record_prefix(self, block_hashes: Sequence[str]) -> int:
        """Insert or refresh a prompt's prefix blocks into this slot's LRU KV cache."""
        now = self._clock()
        self._evict_expired(now)
        inserted = 0
        for bh in block_hashes:
            if bh in self._blocks:
                self._blocks.move_to_end(bh)
                self._blocks[bh] = now
            else:
                self._blocks[bh] = now
                inserted += 1
                while len(self._blocks) > self.max_blocks:
                    self._blocks.popitem(last=False)
        return inserted

    def clear(self) -> None:
        self._blocks.clear()

    def __len__(self) -> int:
        self._evict_expired(self._clock())
        return len(self._blocks)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelPin:
    """Cryptographic same-as-advertised model identity pin."""

    model_weights_sha256: str
    chat_template_sha256: str
    advertised_model_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "model_weights_sha256",
            normalize_hex64(self.model_weights_sha256, "model_weights_sha256"),
        )
        object.__setattr__(
            self,
            "chat_template_sha256",
            normalize_hex64(self.chat_template_sha256, "chat_template_sha256"),
        )

    @property
    def pin_key(self) -> tuple[str, str]:
        return (self.model_weights_sha256, self.chat_template_sha256)

    def to_dict(self) -> dict[str, str]:
        return {
            "advertised_model_id": self.advertised_model_id,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
        }


@dataclass(frozen=True)
class ScoringConfig:
    """Configurable weights and EWMA parameters for multi-slot farm scoring."""

    weight_prefix_affinity: float = 0.45
    weight_queue_depth: float = 0.35
    weight_ewma_ttft: float = 0.20
    ewma_alpha: float = 0.30
    default_ttft_ms: float = 250.0
    ttft_reference_ms: float = 500.0
    prefix_block_tokens: int = 16
    max_cached_blocks_per_slot: int = 2048
    prefix_ttl_sec: float | None = 3600.0
    circuit_breaker_failures: int = 3
    require_distinct_endpoints: bool = True
    forbid_buyer_self_serve: bool = True

    def __post_init__(self) -> None:
        for name in ("weight_prefix_affinity", "weight_queue_depth", "weight_ewma_ttft"):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
                raise FarmRoutingError("INVALID_CONFIG", f"{name} must be finite and >= 0")
        total_w = self.weight_prefix_affinity + self.weight_queue_depth + self.weight_ewma_ttft
        if total_w <= 0.0:
            raise FarmRoutingError("INVALID_CONFIG", "At least one scoring weight must be > 0")
        if (
            isinstance(self.ewma_alpha, bool)
            or not isinstance(self.ewma_alpha, (int, float))
            or not math.isfinite(self.ewma_alpha)
            or not (0.0 < self.ewma_alpha <= 1.0)
        ):
            raise FarmRoutingError("INVALID_CONFIG", "ewma_alpha must be in (0.0, 1.0]")
        _require_finite_positive_float(self.default_ttft_ms, "default_ttft_ms")
        _require_finite_positive_float(self.ttft_reference_ms, "ttft_reference_ms")
        _require_non_neg_int(self.prefix_block_tokens, "prefix_block_tokens", minimum=1)
        _require_non_neg_int(self.max_cached_blocks_per_slot, "max_cached_blocks_per_slot", minimum=1)
        _require_non_neg_int(self.circuit_breaker_failures, "circuit_breaker_failures", minimum=1)


@dataclass
class FarmSlot:
    """Single inference slot participating in a `p4i/v2` consensus farm."""

    slot_id: str
    pubkey: str
    endpoint: str
    advertised_model_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    max_concurrency: int = 1
    max_in_flight: int = 4
    bond_sats: int = 100_000
    operator_id: str = ""
    healthy: bool = True
    draining: bool = False
    in_flight: int = 0
    total_assigned: int = 0
    total_completed: int = 0
    total_failed: int = 0
    consecutive_failures: int = 0
    ewma_ttft_ms: float | None = None
    ttft_samples: int = 0
    unhealthy_reason: str = ""
    normalized_endpoint: str = field(init=False)
    prefix_cache: SlotPrefixCache = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.slot_id = str(self.slot_id or "").strip()
        if not self.slot_id:
            raise FarmRoutingError("INVALID_SLOT", "slot_id must be non-empty")
        self.pubkey = normalize_hex64(self.pubkey, "pubkey")
        self.normalized_endpoint = normalize_endpoint(self.endpoint)
        self.advertised_model_id = str(self.advertised_model_id or "").strip()
        self.model_weights_sha256 = normalize_hex64(self.model_weights_sha256, "model_weights_sha256")
        self.chat_template_sha256 = normalize_hex64(self.chat_template_sha256, "chat_template_sha256")
        self.max_concurrency = _require_non_neg_int(self.max_concurrency, "max_concurrency", minimum=1)
        self.max_in_flight = _require_non_neg_int(self.max_in_flight, "max_in_flight", minimum=self.max_concurrency)
        self.bond_sats = _require_non_neg_int(self.bond_sats, "bond_sats", minimum=0)
        self.in_flight = _require_non_neg_int(self.in_flight, "in_flight", minimum=0)
        if self.ewma_ttft_ms is not None:
            self.ewma_ttft_ms = _require_finite_positive_float(self.ewma_ttft_ms, "ewma_ttft_ms")
        self.prefix_cache = SlotPrefixCache()

    @property
    def pin_key(self) -> tuple[str, str]:
        return (self.model_weights_sha256, self.chat_template_sha256)

    def model_pin(self) -> ModelPin:
        return ModelPin(
            model_weights_sha256=self.model_weights_sha256,
            chat_template_sha256=self.chat_template_sha256,
            advertised_model_id=self.advertised_model_id,
        )

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "pubkey": self.pubkey,
            "endpoint": self.endpoint,
            "normalized_endpoint": self.normalized_endpoint,
            "advertised_model_id": self.advertised_model_id,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "bond_sats": self.bond_sats,
            "max_concurrency": self.max_concurrency,
            "max_in_flight": self.max_in_flight,
            "in_flight": self.in_flight,
            "healthy": self.healthy,
            "draining": self.draining,
            "unhealthy_reason": self.unhealthy_reason,
            "ewma_ttft_ms": round(self.ewma_ttft_ms, 3) if self.ewma_ttft_ms is not None else None,
            "ttft_samples": self.ttft_samples,
            "cached_prefix_blocks": len(self.prefix_cache),
            "total_assigned": self.total_assigned,
            "total_completed": self.total_completed,
            "total_failed": self.total_failed,
        }


@dataclass(frozen=True)
class P4IJobRequest:
    """Incoming `p4i/v2` verifiable inference job routing request."""

    job_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    advertised_model_id: str = ""
    context_messages: tuple[dict[str, Any], ...] = ()
    prompt: str = ""
    min_reexec_verifiers: int = 1
    require_tiebreaker: bool = False
    min_bond_sats: int = 0
    buyer_pubkey: str = ""
    anchor_block_hash: str = ""
    preferred_worker_slot_id: str | None = None
    preferred_verifier_slot_ids: tuple[str, ...] = ()
    preferred_tiebreaker_slot_id: str | None = None
    exclude_slot_ids: tuple[str, ...] = ()
    exclude_pubkeys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        jid = str(self.job_id or "").strip()
        if not jid:
            raise FarmRoutingError("INVALID_JOB", "job_id must be non-empty")
        object.__setattr__(self, "job_id", jid)
        object.__setattr__(
            self,
            "model_weights_sha256",
            normalize_hex64(self.model_weights_sha256, "model_weights_sha256"),
        )
        object.__setattr__(
            self,
            "chat_template_sha256",
            normalize_hex64(self.chat_template_sha256, "chat_template_sha256"),
        )
        object.__setattr__(
            self,
            "min_reexec_verifiers",
            _require_non_neg_int(self.min_reexec_verifiers, "min_reexec_verifiers", minimum=0),
        )
        object.__setattr__(
            self,
            "min_bond_sats",
            _require_non_neg_int(self.min_bond_sats, "min_bond_sats", minimum=0),
        )
        if self.buyer_pubkey:
            object.__setattr__(self, "buyer_pubkey", normalize_hex64(self.buyer_pubkey, "buyer_pubkey"))
        if self.anchor_block_hash:
            object.__setattr__(
                self,
                "anchor_block_hash",
                normalize_hex64(self.anchor_block_hash, "anchor_block_hash"),
            )
        if isinstance(self.context_messages, list):
            object.__setattr__(self, "context_messages", tuple(self.context_messages))
        if isinstance(self.preferred_verifier_slot_ids, list):
            object.__setattr__(self, "preferred_verifier_slot_ids", tuple(self.preferred_verifier_slot_ids))
        if isinstance(self.exclude_slot_ids, list):
            object.__setattr__(self, "exclude_slot_ids", tuple(self.exclude_slot_ids))
        if isinstance(self.exclude_pubkeys, list):
            object.__setattr__(self, "exclude_pubkeys", tuple(self.exclude_pubkeys))
        norm_excl_pubs = tuple(normalize_hex64(p, "exclude_pubkeys[]") for p in self.exclude_pubkeys)
        object.__setattr__(self, "exclude_pubkeys", norm_excl_pubs)

    @property
    def pin_key(self) -> tuple[str, str]:
        return (self.model_weights_sha256, self.chat_template_sha256)

    @classmethod
    def from_p4i_envelope(cls, envelope: dict[str, Any], **overrides: Any) -> "P4IJobRequest":
        """Build a `P4IJobRequest` directly from a canonical `p4i/v1` or `p4i/v2` job envelope."""
        if not isinstance(envelope, dict):
            raise FarmRoutingError("INVALID_JOB", "envelope must be a dict")
        kwargs: dict[str, Any] = {
            "job_id": str(envelope.get("job_id") or ""),
            "advertised_model_id": str(envelope.get("advertised_model_id") or ""),
            "model_weights_sha256": str(envelope.get("model_weights_sha256") or ""),
            "chat_template_sha256": str(envelope.get("chat_template_sha256") or ""),
            "context_messages": tuple(envelope.get("context_messages") or ()),
            "prompt": str(envelope.get("prompt") or ""),
            "min_reexec_verifiers": int(envelope.get("min_reexec_verifiers", 1)),
            "buyer_pubkey": str(envelope.get("buyer_pubkey") or ""),
            "anchor_block_hash": str(envelope.get("anchor_block_hash") or ""),
        }
        kwargs.update(overrides)
        return cls(**kwargs)


@dataclass(frozen=True)
class SlotScoreBreakdown:
    """Explainable scoring details for a single slot candidate."""

    slot_id: str
    pubkey: str
    role: str
    matched_prefix_blocks: int
    total_prefix_blocks: int
    prefix_affinity_score: float
    in_flight_at_selection: int
    max_concurrency: int
    queue_depth_score: float
    effective_ttft_ms: float
    ewma_ttft_score: float
    composite_score: float
    vrf_tiebreak_hex: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "pubkey": self.pubkey,
            "role": self.role,
            "matched_prefix_blocks": self.matched_prefix_blocks,
            "total_prefix_blocks": self.total_prefix_blocks,
            "prefix_affinity_score": round(self.prefix_affinity_score, 6),
            "in_flight_at_selection": self.in_flight_at_selection,
            "max_concurrency": self.max_concurrency,
            "queue_depth_score": round(self.queue_depth_score, 6),
            "effective_ttft_ms": round(self.effective_ttft_ms, 3),
            "ewma_ttft_score": round(self.ewma_ttft_score, 6),
            "composite_score": round(self.composite_score, 6),
            "vrf_tiebreak_hex": self.vrf_tiebreak_hex,
        }


@dataclass(frozen=True)
class AssignedPeer:
    """Immutable snapshot of a slot assigned to a consensus role (worker/verifier/tiebreaker)."""

    role: str  # "worker" | "verifier" | "tiebreaker"
    slot_id: str
    pubkey: str
    endpoint: str
    normalized_endpoint: str
    advertised_model_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    bond_sats: int
    score: SlotScoreBreakdown

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "slot_id": self.slot_id,
            "pubkey": self.pubkey,
            "endpoint": self.endpoint,
            "advertised_model_id": self.advertised_model_id,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "bond_sats": self.bond_sats,
            "score": self.score.to_dict(),
        }


@dataclass
class RouteAssignment:
    """Complete verified routing assignment for a `p4i/v2` consensus job."""

    assignment_id: str
    job_id: str
    protocol: str
    model_pin: ModelPin
    worker: AssignedPeer
    verifiers: tuple[AssignedPeer, ...]
    tiebreaker: AssignedPeer | None
    prefix_block_hashes: tuple[str, ...]
    invariant_verified: bool
    created_at_epoch: float
    completed_slots: set[str] = field(default_factory=set)

    def all_peers(self) -> tuple[AssignedPeer, ...]:
        peers: list[AssignedPeer] = [self.worker, *self.verifiers]
        if self.tiebreaker is not None:
            peers.append(self.tiebreaker)
        return tuple(peers)

    def to_dict(self) -> dict[str, Any]:
        return {
            "assignment_id": self.assignment_id,
            "job_id": self.job_id,
            "protocol": self.protocol,
            "model_pin": self.model_pin.to_dict(),
            "worker": self.worker.to_dict(),
            "verifiers": [v.to_dict() for v in self.verifiers],
            "tiebreaker": self.tiebreaker.to_dict() if self.tiebreaker is not None else None,
            "prefix_block_count": len(self.prefix_block_hashes),
            "invariant_verified": self.invariant_verified,
            "distinct_pubkeys": len({p.pubkey for p in self.all_peers()}),
            "distinct_slots": len({p.slot_id for p in self.all_peers()}),
            "completed_slots": sorted(self.completed_slots),
            "created_at_epoch": self.created_at_epoch,
        }


# ---------------------------------------------------------------------------
# Standalone Hard Consensus Invariant Verifier (Defense-In-Depth)
# ---------------------------------------------------------------------------


def verify_consensus_assignment(
    *,
    expected_model_weights_sha256: str,
    expected_chat_template_sha256: str,
    worker: AssignedPeer | FarmSlot,
    verifiers: Sequence[AssignedPeer | FarmSlot],
    tiebreaker: AssignedPeer | FarmSlot | None = None,
    require_distinct_endpoints: bool = True,
) -> tuple[bool, str]:
    """Independently verify the HARD `p4i/v2` anti-self-verification & pinning invariant.

    Checks:
      1. At least 1 verifier exists alongside Worker Peer A (minimum 2 peers).
      2. Every assigned peer (A, all B_i, and optional C) matches BOTH
         `expected_model_weights_sha256` AND `expected_chat_template_sha256`
         byte-for-byte.
      3. All assigned peers have STRICTLY DISTINCT `slot_id`s.
      4. All assigned peers have STRICTLY DISTINCT `pubkey`s.
      5. When `require_distinct_endpoints=True`, all assigned peers have
         STRICTLY DISTINCT normalized `endpoint` URLs.
    """
    try:
        exp_w = normalize_hex64(expected_model_weights_sha256, "expected_model_weights_sha256")
        exp_t = normalize_hex64(expected_chat_template_sha256, "expected_chat_template_sha256")
    except FarmRoutingError:
        return False, "INVALID_EXPECTED_MODEL_PIN"

    if not verifiers:
        return False, "INSUFFICIENT_DISTINCT_PEERS"

    peers: list[tuple[str, AssignedPeer | FarmSlot]] = [("worker", worker)]
    for idx, v in enumerate(verifiers):
        peers.append((f"verifier[{idx}]", v))
    if tiebreaker is not None:
        peers.append(("tiebreaker", tiebreaker))

    seen_slots: set[str] = set()
    seen_pubkeys: set[str] = set()
    seen_endpoints: set[str] = set()

    for role_label, peer in peers:
        p_w = str(peer.model_weights_sha256).strip().lower()
        p_t = str(peer.chat_template_sha256).strip().lower()
        p_slot = str(peer.slot_id).strip()
        p_pub = str(peer.pubkey).strip().lower()
        p_ep = (
            peer.normalized_endpoint
            if hasattr(peer, "normalized_endpoint")
            else normalize_endpoint(peer.endpoint)
        )

        if not _HEX64_RE.match(p_w) or p_w != exp_w:
            return False, f"MODEL_WEIGHTS_MISMATCH:{role_label}"
        if not _HEX64_RE.match(p_t) or p_t != exp_t:
            return False, f"CHAT_TEMPLATE_MISMATCH:{role_label}"
        if not p_slot or not _HEX64_RE.match(p_pub):
            return False, f"INVALID_PEER_IDENTITY:{role_label}"

        if p_slot in seen_slots:
            return False, f"SELF_VERIFICATION_FORBIDDEN:duplicate_slot:{p_slot}"
        if p_pub in seen_pubkeys:
            return False, f"SELF_VERIFICATION_FORBIDDEN:duplicate_pubkey:{p_pub[:12]}"
        if require_distinct_endpoints and p_ep in seen_endpoints:
            return False, f"SELF_VERIFICATION_FORBIDDEN:duplicate_endpoint:{p_ep}"

        seen_slots.add(p_slot)
        seen_pubkeys.add(p_pub)
        seen_endpoints.add(p_ep)

    return True, "CONSENSUS_INVARIANT_VERIFIED"


# ---------------------------------------------------------------------------
# Multi-Slot Prefix-Cache-Aware & Anti-Self-Verification Farm Router
# ---------------------------------------------------------------------------


class FarmRouter:
    """Thread-safe `p4i/v2` multi-slot inference router with fail-closed consensus guards."""

    def __init__(
        self,
        *,
        config: ScoringConfig | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.config = config or ScoringConfig()
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._slots: dict[str, FarmSlot] = {}
        self._assignments: dict[str, RouteAssignment] = {}
        self._assignment_seq = 0

    # ---- Pool Management ----

    def register_slot(self, slot: FarmSlot) -> FarmSlot:
        """Register a validated farm slot and attach a configured per-slot KV prefix cache."""
        with self._lock:
            if slot.slot_id in self._slots:
                raise FarmRoutingError(
                    "DUPLICATE_SLOT_ID",
                    f"Slot {slot.slot_id!r} is already registered",
                    details={"slot_id": slot.slot_id},
                )
            slot.prefix_cache = SlotPrefixCache(
                max_blocks=self.config.max_cached_blocks_per_slot,
                ttl_sec=self.config.prefix_ttl_sec,
                clock_fn=self._clock,
            )
            self._slots[slot.slot_id] = slot
            return slot

    def register_slots(self, slots: Iterable[FarmSlot]) -> list[FarmSlot]:
        """Register multiple slots atomically (rolls back on any validation/duplicate error)."""
        slot_list = list(slots)
        with self._lock:
            seen_new: set[str] = set()
            for s in slot_list:
                if s.slot_id in self._slots or s.slot_id in seen_new:
                    raise FarmRoutingError(
                        "DUPLICATE_SLOT_ID",
                        f"Slot {s.slot_id!r} already exists or is duplicated in batch",
                        details={"slot_id": s.slot_id},
                    )
                seen_new.add(s.slot_id)
            return [self.register_slot(s) for s in slot_list]

    def unregister_slot(self, slot_id: str, *, force: bool = False) -> FarmSlot:
        """Remove a slot from the farm pool (refuses if active in-flight leases exist unless forced)."""
        with self._lock:
            slot = self._slots.get(slot_id)
            if slot is None:
                raise FarmRoutingError("UNKNOWN_SLOT", f"Unknown slot_id {slot_id!r}")
            if slot.in_flight > 0 and not force:
                raise FarmRoutingError(
                    "SLOT_BUSY",
                    f"Cannot unregister slot {slot_id!r} with {slot.in_flight} in-flight jobs",
                    details={"slot_id": slot_id, "in_flight": slot.in_flight},
                )
            return self._slots.pop(slot_id)

    def get_slot(self, slot_id: str) -> FarmSlot:
        with self._lock:
            slot = self._slots.get(slot_id)
            if slot is None:
                raise FarmRoutingError("UNKNOWN_SLOT", f"Unknown slot_id {slot_id!r}")
            return slot

    def list_slots(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._slots[k].to_summary_dict() for k in sorted(self._slots)]

    def set_slot_health(self, slot_id: str, healthy: bool, *, reason: str = "") -> None:
        with self._lock:
            slot = self.get_slot(slot_id)
            slot.healthy = bool(healthy)
            slot.unhealthy_reason = "" if healthy else (reason or "marked_unhealthy")
            if healthy:
                slot.consecutive_failures = 0

    def set_slot_draining(self, slot_id: str, draining: bool) -> None:
        with self._lock:
            slot = self.get_slot(slot_id)
            slot.draining = bool(draining)

    def warm_slot_prefix(
        self,
        slot_id: str,
        *,
        context_messages: Sequence[dict[str, Any]] | None = None,
        prompt: str = "",
    ) -> tuple[str, ...]:
        """Pre-populate a slot's KV prefix cache (e.g., after startup system-prompt warmup)."""
        with self._lock:
            slot = self.get_slot(slot_id)
            block_hashes = compute_prefix_block_hashes(
                chat_template_sha256=slot.chat_template_sha256,
                context_messages=context_messages,
                prompt=prompt,
                block_size_tokens=self.config.prefix_block_tokens,
            )
            slot.prefix_cache.record_prefix(block_hashes)
            return block_hashes

    def model_pool_summary(self) -> dict[str, Any]:
        """Summarize per-pin consensus readiness (`>=2` distinct peers, `>=3` tie-breaker ready)."""
        with self._lock:
            groups: dict[tuple[str, str], list[FarmSlot]] = {}
            for slot in self._slots.values():
                groups.setdefault(slot.pin_key, []).append(slot)

            pools: list[dict[str, Any]] = []
            for (w_sha, t_sha), slots in sorted(groups.items()):
                eligible = [
                    s for s in slots if s.healthy and not s.draining and s.in_flight < s.max_in_flight
                ]
                distinct_all_pubs = {s.pubkey for s in slots}
                distinct_elig_pubs = {s.pubkey for s in eligible}
                distinct_elig_eps = {s.normalized_endpoint for s in eligible}
                effective_distinct = (
                    min(len(distinct_elig_pubs), len(distinct_elig_eps))
                    if self.config.require_distinct_endpoints
                    else len(distinct_elig_pubs)
                )
                ttfts = [s.ewma_ttft_ms for s in slots if s.ewma_ttft_ms is not None]
                pools.append(
                    {
                        "advertised_model_ids": sorted({s.advertised_model_id for s in slots if s.advertised_model_id}),
                        "model_weights_sha256": w_sha,
                        "chat_template_sha256": t_sha,
                        "total_slots": len(slots),
                        "eligible_slots": len(eligible),
                        "distinct_pubkeys_total": len(distinct_all_pubs),
                        "distinct_pubkeys_eligible": len(distinct_elig_pubs),
                        "distinct_endpoints_eligible": len(distinct_elig_eps),
                        "consensus_ready": effective_distinct >= 2,
                        "tiebreaker_ready": effective_distinct >= 3,
                        "total_in_flight": sum(s.in_flight for s in slots),
                        "avg_ewma_ttft_ms": round(sum(ttfts) / len(ttfts), 3) if ttfts else None,
                    }
                )
            return {
                "schema_version": SCHEMA_VERSION,
                "protocol": PROTOCOL_VERSION,
                "total_slots": len(self._slots),
                "active_assignments": len(self._assignments),
                "model_pools": pools,
            }

    # ---- Scoring Engine ----

    def _score_candidate(
        self,
        slot: FarmSlot,
        *,
        role: str,
        block_hashes: Sequence[str],
        job_id: str,
        anchor_block_hash: str = "",
    ) -> SlotScoreBreakdown:
        matched_blocks, total_blocks = slot.prefix_cache.longest_prefix_match(block_hashes)
        prefix_score = (matched_blocks / total_blocks) if total_blocks > 0 else 0.0

        load_ratio = slot.in_flight / float(slot.max_concurrency)
        queue_score = 1.0 / (1.0 + load_ratio)

        effective_ttft = (
            slot.ewma_ttft_ms if slot.ewma_ttft_ms is not None else self.config.default_ttft_ms
        )
        ttft_score = 1.0 / (1.0 + (effective_ttft / self.config.ttft_reference_ms))

        cfg = self.config
        w_sum = cfg.weight_prefix_affinity + cfg.weight_queue_depth + cfg.weight_ewma_ttft
        composite = (
            cfg.weight_prefix_affinity * prefix_score
            + cfg.weight_queue_depth * queue_score
            + cfg.weight_ewma_ttft * ttft_score
        ) / w_sum

        vrf_hex = ""
        if anchor_block_hash:
            seed = f"p4i/v2/router-tiebreak|{anchor_block_hash}|{job_id}|{role}|{slot.pubkey}".encode("utf-8")
            vrf_hex = hashlib.sha256(seed).hexdigest()

        return SlotScoreBreakdown(
            slot_id=slot.slot_id,
            pubkey=slot.pubkey,
            role=role,
            matched_prefix_blocks=matched_blocks,
            total_prefix_blocks=total_blocks,
            prefix_affinity_score=prefix_score,
            in_flight_at_selection=slot.in_flight,
            max_concurrency=slot.max_concurrency,
            queue_depth_score=queue_score,
            effective_ttft_ms=effective_ttft,
            ewma_ttft_score=ttft_score,
            composite_score=composite,
            vrf_tiebreak_hex=vrf_hex,
        )

    def _rank_candidates(
        self,
        candidates: Sequence[FarmSlot],
        *,
        role: str,
        block_hashes: Sequence[str],
        job_id: str,
        anchor_block_hash: str = "",
    ) -> list[tuple[FarmSlot, SlotScoreBreakdown]]:
        scored = [
            (
                s,
                self._score_candidate(
                    s,
                    role=role,
                    block_hashes=block_hashes,
                    job_id=job_id,
                    anchor_block_hash=anchor_block_hash,
                ),
            )
            for s in candidates
        ]
        # Quantize composite score to 9 decimals so floating-point noise does not
        # defeat deterministic tie-breaking (VRF hash when anchor_block_hash is set,
        # otherwise least in-flight -> lowest TTFT -> slot_id).
        scored.sort(
            key=lambda item: (
                -round(item[1].composite_score, 9),
                item[1].vrf_tiebreak_hex if anchor_block_hash else "",
                item[0].in_flight,
                round(item[1].effective_ttft_ms, 6),
                item[0].slot_id,
            )
        )
        return scored

    def _is_slot_disjoint_from(self, candidate: FarmSlot, chosen: Sequence[FarmSlot]) -> bool:
        for peer in chosen:
            if candidate.slot_id == peer.slot_id:
                return False
            if candidate.pubkey == peer.pubkey:
                return False
            if self.config.require_distinct_endpoints and candidate.normalized_endpoint == peer.normalized_endpoint:
                return False
        return True

    def _max_distinct_subset_size(self, candidates: Sequence[FarmSlot]) -> int:
        """Exact maximum number of mutually disjoint peers available in `candidates`.

        Each peer consumes 1 unique pubkey (and 1 unique normalized endpoint when
        `require_distinct_endpoints=True`). Computing maximum bipartite matching
        between distinct pubkeys and distinct endpoints guarantees exact
        feasibility detection even in subtle mixed-alias edge cases.
        """
        if not candidates:
            return 0
        if not self.config.require_distinct_endpoints:
            return len({s.pubkey for s in candidates})

        # Bipartite graph: pubkey -> set of normalized endpoints offered by that pubkey
        adj: dict[str, set[str]] = {}
        for s in candidates:
            adj.setdefault(s.pubkey, set()).add(s.normalized_endpoint)

        match_ep: dict[str, str] = {}

        def _dfs(pub: str, visited: set[str]) -> bool:
            for ep in sorted(adj[pub]):
                if ep in visited:
                    continue
                visited.add(ep)
                if ep not in match_ep or _dfs(match_ep[ep], visited):
                    match_ep[ep] = pub
                    return True
            return False

        matched = 0
        for pub in sorted(adj):
            if _dfs(pub, set()):
                matched += 1
        return matched

    def _eligible_pool_for_pin(
        self,
        *,
        model_weights_sha256: str,
        chat_template_sha256: str,
        min_bond_sats: int,
        exclude_slot_ids: set[str],
        exclude_pubkeys: set[str],
        exclude_endpoints: set[str],
    ) -> tuple[list[FarmSlot], dict[str, int]]:
        """Filter farm slots strictly by exact model pin, health, capacity, bond, and exclusions."""
        stats = {
            "total_slots": len(self._slots),
            "pin_matched_slots": 0,
            "unhealthy_or_draining": 0,
            "at_capacity": 0,
            "under_bonded": 0,
            "excluded": 0,
        }
        eligible: list[FarmSlot] = []
        for slot in self._slots.values():
            if slot.model_weights_sha256 != model_weights_sha256:
                continue
            if slot.chat_template_sha256 != chat_template_sha256:
                continue
            stats["pin_matched_slots"] += 1
            if not slot.healthy or slot.draining:
                stats["unhealthy_or_draining"] += 1
                continue
            if slot.in_flight >= slot.max_in_flight:
                stats["at_capacity"] += 1
                continue
            if slot.bond_sats < min_bond_sats:
                stats["under_bonded"] += 1
                continue
            if slot.slot_id in exclude_slot_ids or slot.pubkey in exclude_pubkeys:
                stats["excluded"] += 1
                continue
            if self.config.require_distinct_endpoints and slot.normalized_endpoint in exclude_endpoints:
                stats["excluded"] += 1
                continue
            eligible.append(slot)
        stats["eligible_slots"] = len(eligible)
        stats["eligible_distinct_pubkeys"] = len({s.pubkey for s in eligible})
        return eligible, stats

    def _validate_preferred_slot(
        self,
        slot_id: str,
        *,
        role: str,
        job: P4IJobRequest,
        chosen_so_far: Sequence[FarmSlot],
        exclude_slot_ids: set[str],
        exclude_pubkeys: set[str],
    ) -> FarmSlot:
        slot = self._slots.get(slot_id)
        if slot is None:
            raise FarmRoutingError(
                "UNKNOWN_PREFERRED_SLOT",
                f"Preferred {role} slot {slot_id!r} is not registered",
                details={"role": role, "slot_id": slot_id},
            )
        if slot.model_weights_sha256 != job.model_weights_sha256:
            raise FarmRoutingError(
                "MODEL_WEIGHTS_MISMATCH",
                f"Preferred {role} slot {slot_id!r} model_weights_sha256 does not match job pin",
                details={
                    "role": role,
                    "slot_id": slot_id,
                    "expected": job.model_weights_sha256,
                    "actual": slot.model_weights_sha256,
                },
            )
        if slot.chat_template_sha256 != job.chat_template_sha256:
            raise FarmRoutingError(
                "CHAT_TEMPLATE_MISMATCH",
                f"Preferred {role} slot {slot_id!r} chat_template_sha256 does not match job pin",
                details={
                    "role": role,
                    "slot_id": slot_id,
                    "expected": job.chat_template_sha256,
                    "actual": slot.chat_template_sha256,
                },
            )
        for peer in chosen_so_far:
            if slot.slot_id == peer.slot_id or slot.pubkey == peer.pubkey:
                raise FarmRoutingError(
                    "SELF_VERIFICATION_FORBIDDEN",
                    f"Preferred {role} slot {slot_id!r} conflicts with already-selected peer {peer.slot_id!r}",
                    details={"role": role, "slot_id": slot_id, "conflicting_slot_id": peer.slot_id},
                )
            if self.config.require_distinct_endpoints and slot.normalized_endpoint == peer.normalized_endpoint:
                raise FarmRoutingError(
                    "SELF_VERIFICATION_FORBIDDEN",
                    f"Preferred {role} slot {slot_id!r} shares backend endpoint with {peer.slot_id!r}",
                    details={"role": role, "slot_id": slot_id, "endpoint": slot.normalized_endpoint},
                )
        if slot.slot_id in exclude_slot_ids or slot.pubkey in exclude_pubkeys:
            raise FarmRoutingError(
                "EXCLUDED_SLOT",
                f"Preferred {role} slot {slot_id!r} is excluded by job policy",
                details={"role": role, "slot_id": slot_id},
            )
        if not slot.healthy or slot.draining:
            raise FarmRoutingError(
                "SLOT_UNAVAILABLE",
                f"Preferred {role} slot {slot_id!r} is unhealthy or draining",
                details={"role": role, "slot_id": slot_id, "healthy": slot.healthy, "draining": slot.draining},
            )
        if slot.in_flight >= slot.max_in_flight:
            raise FarmRoutingError(
                "SLOT_AT_CAPACITY",
                f"Preferred {role} slot {slot_id!r} is at max_in_flight ({slot.max_in_flight})",
                details={"role": role, "slot_id": slot_id, "in_flight": slot.in_flight},
            )
        if slot.bond_sats < job.min_bond_sats:
            raise FarmRoutingError(
                "INSUFFICIENT_BOND",
                f"Preferred {role} slot {slot_id!r} bond_sats ({slot.bond_sats}) < min_bond_sats ({job.min_bond_sats})",
                details={"role": role, "slot_id": slot_id},
            )
        return slot

    def _pick_next_peer(
        self,
        eligible: Sequence[FarmSlot],
        *,
        role: str,
        chosen_so_far: Sequence[FarmSlot],
        remaining_after_this: int,
        block_hashes: Sequence[str],
        job_id: str,
        anchor_block_hash: str,
    ) -> tuple[FarmSlot, SlotScoreBreakdown]:
        """Select the highest-scoring disjoint peer that keeps remaining roles feasible."""
        disjoint_pool = [s for s in eligible if self._is_slot_disjoint_from(s, chosen_so_far)]
        ranked = self._rank_candidates(
            disjoint_pool,
            role=role,
            block_hashes=block_hashes,
            job_id=job_id,
            anchor_block_hash=anchor_block_hash,
        )
        for cand, breakdown in ranked:
            if remaining_after_this == 0:
                return cand, breakdown
            post_pool = [s for s in disjoint_pool if self._is_slot_disjoint_from(s, (cand,))]
            if self._max_distinct_subset_size(post_pool) >= remaining_after_this:
                return cand, breakdown

        code = "INSUFFICIENT_TIEBREAKER_PEERS" if role == "tiebreaker" else "INSUFFICIENT_DISTINCT_PEERS"
        raise FarmRoutingError(
            code,
            f"Unable to select a distinct {role} peer with identical model pin",
            details={"role": role, "disjoint_candidates": len(disjoint_pool)},
        )

    @staticmethod
    def _to_assigned_peer(slot: FarmSlot, role: str, score: SlotScoreBreakdown) -> AssignedPeer:
        return AssignedPeer(
            role=role,
            slot_id=slot.slot_id,
            pubkey=slot.pubkey,
            endpoint=slot.endpoint,
            normalized_endpoint=slot.normalized_endpoint,
            advertised_model_id=slot.advertised_model_id,
            model_weights_sha256=slot.model_weights_sha256,
            chat_template_sha256=slot.chat_template_sha256,
            bond_sats=slot.bond_sats,
            score=score,
        )

    # ---- Primary Routing & Tie-Breaker Escalation ----

    def route_job(self, job: P4IJobRequest) -> RouteAssignment:
        """Route a `p4i/v2` job to distinct same-model Worker A, Verifier B(s), and optional Peer C.

        Fails closed whenever `< 2` distinct same-model `(slot_id, pubkey)` slots
        are eligible (or `< 1 + min_reexec_verifiers + int(require_tiebreaker)`).
        """
        if job.min_reexec_verifiers < 1:
            raise FarmRoutingError(
                "INVALID_CONSENSUS_CONFIG",
                "p4i/v2 consensus routing requires min_reexec_verifiers >= 1 (at least 2 distinct same-model peers)",
                details={"min_reexec_verifiers": job.min_reexec_verifiers},
            )
        if len(job.preferred_verifier_slot_ids) > job.min_reexec_verifiers:
            raise FarmRoutingError(
                "INVALID_CONSENSUS_CONFIG",
                "preferred_verifier_slot_ids length exceeds min_reexec_verifiers",
                details={
                    "preferred_count": len(job.preferred_verifier_slot_ids),
                    "min_reexec_verifiers": job.min_reexec_verifiers,
                },
            )

        required_total = 1 + job.min_reexec_verifiers + (1 if job.require_tiebreaker else 0)
        block_hashes = compute_prefix_block_hashes(
            chat_template_sha256=job.chat_template_sha256,
            context_messages=job.context_messages,
            prompt=job.prompt,
            block_size_tokens=self.config.prefix_block_tokens,
        )

        with self._lock:
            exclude_slots = set(job.exclude_slot_ids)
            exclude_pubs = set(job.exclude_pubkeys)
            if self.config.forbid_buyer_self_serve and job.buyer_pubkey:
                exclude_pubs.add(job.buyer_pubkey)

            eligible, pool_stats = self._eligible_pool_for_pin(
                model_weights_sha256=job.model_weights_sha256,
                chat_template_sha256=job.chat_template_sha256,
                min_bond_sats=job.min_bond_sats,
                exclude_slot_ids=exclude_slots,
                exclude_pubkeys=exclude_pubs,
                exclude_endpoints=set(),
            )

            # Validate any explicit preferred peers first so callers get precise
            # SELF_VERIFICATION_FORBIDDEN / MODEL_WEIGHTS_MISMATCH diagnostics.
            chosen_slots: list[FarmSlot] = []
            worker_pair: tuple[FarmSlot, SlotScoreBreakdown] | None = None
            verifier_pairs: list[tuple[FarmSlot, SlotScoreBreakdown]] = []
            tiebreaker_pair: tuple[FarmSlot, SlotScoreBreakdown] | None = None

            if job.preferred_worker_slot_id is not None:
                w_slot = self._validate_preferred_slot(
                    job.preferred_worker_slot_id,
                    role="worker",
                    job=job,
                    chosen_so_far=chosen_slots,
                    exclude_slot_ids=exclude_slots,
                    exclude_pubkeys=exclude_pubs,
                )
                w_score = self._score_candidate(
                    w_slot,
                    role="worker",
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(w_slot)
                worker_pair = (w_slot, w_score)

            for v_id in job.preferred_verifier_slot_ids:
                v_slot = self._validate_preferred_slot(
                    v_id,
                    role="verifier",
                    job=job,
                    chosen_so_far=chosen_slots,
                    exclude_slot_ids=exclude_slots,
                    exclude_pubkeys=exclude_pubs,
                )
                v_score = self._score_candidate(
                    v_slot,
                    role="verifier",
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(v_slot)
                verifier_pairs.append((v_slot, v_score))

            if job.preferred_tiebreaker_slot_id is not None:
                if not job.require_tiebreaker:
                    raise FarmRoutingError(
                        "INVALID_CONSENSUS_CONFIG",
                        "preferred_tiebreaker_slot_id provided while require_tiebreaker=False",
                    )
                t_slot = self._validate_preferred_slot(
                    job.preferred_tiebreaker_slot_id,
                    role="tiebreaker",
                    job=job,
                    chosen_so_far=chosen_slots,
                    exclude_slot_ids=exclude_slots,
                    exclude_pubkeys=exclude_pubs,
                )
                t_score = self._score_candidate(
                    t_slot,
                    role="tiebreaker",
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(t_slot)
                tiebreaker_pair = (t_slot, t_score)

            # Fail-closed check on total distinct same-model peers available
            max_distinct = self._max_distinct_subset_size(eligible)
            if max_distinct < required_total:
                if job.require_tiebreaker and max_distinct >= (1 + job.min_reexec_verifiers):
                    err_code = "INSUFFICIENT_TIEBREAKER_PEERS"
                else:
                    err_code = "INSUFFICIENT_DISTINCT_PEERS"
                raise FarmRoutingError(
                    err_code,
                    (
                        f"Fail-closed: need >= {required_total} distinct eligible same-model slots "
                        f"for pin ({job.model_weights_sha256[:12]}.. / {job.chat_template_sha256[:12]}..), "
                        f"found {max_distinct}"
                    ),
                    details={
                        "required_distinct_peers": required_total,
                        "available_distinct_peers": max_distinct,
                        "pool_stats": pool_stats,
                    },
                )

            # Fill unpinned roles via prefix-affinity + queue-depth + EWMA TTFT scoring
            remaining_verifiers = job.min_reexec_verifiers - len(verifier_pairs)
            remaining_tiebreaker = 1 if (job.require_tiebreaker and tiebreaker_pair is None) else 0

            if worker_pair is None:
                w_slot, w_score = self._pick_next_peer(
                    eligible,
                    role="worker",
                    chosen_so_far=chosen_slots,
                    remaining_after_this=remaining_verifiers + remaining_tiebreaker,
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(w_slot)
                worker_pair = (w_slot, w_score)

            for idx in range(remaining_verifiers):
                rem_after = (remaining_verifiers - idx - 1) + remaining_tiebreaker
                v_slot, v_score = self._pick_next_peer(
                    eligible,
                    role="verifier",
                    chosen_so_far=chosen_slots,
                    remaining_after_this=rem_after,
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(v_slot)
                verifier_pairs.append((v_slot, v_score))

            if remaining_tiebreaker == 1:
                t_slot, t_score = self._pick_next_peer(
                    eligible,
                    role="tiebreaker",
                    chosen_so_far=chosen_slots,
                    remaining_after_this=0,
                    block_hashes=block_hashes,
                    job_id=job.job_id,
                    anchor_block_hash=job.anchor_block_hash,
                )
                chosen_slots.append(t_slot)
                tiebreaker_pair = (t_slot, t_score)

            worker_peer = self._to_assigned_peer(worker_pair[0], "worker", worker_pair[1])
            verifier_peers = tuple(
                self._to_assigned_peer(s, "verifier", sc) for s, sc in verifier_pairs
            )
            tiebreaker_peer = (
                self._to_assigned_peer(tiebreaker_pair[0], "tiebreaker", tiebreaker_pair[1])
                if tiebreaker_pair is not None
                else None
            )

            # Defense-in-depth post-condition check BEFORE mutating in_flight state
            inv_ok, inv_reason = verify_consensus_assignment(
                expected_model_weights_sha256=job.model_weights_sha256,
                expected_chat_template_sha256=job.chat_template_sha256,
                worker=worker_peer,
                verifiers=verifier_peers,
                tiebreaker=tiebreaker_peer,
                require_distinct_endpoints=self.config.require_distinct_endpoints,
            )
            if not inv_ok:
                raise FarmRoutingError(
                    "CONSENSUS_INVARIANT_VIOLATION",
                    f"Post-condition invariant check rejected route: {inv_reason}",
                    details={"reason": inv_reason},
                )

            # Commit in-flight leases atomically
            for s in chosen_slots:
                s.in_flight += 1
                s.total_assigned += 1

            self._assignment_seq += 1
            assignment_id = f"asgn-{self._assignment_seq:06d}-{hashlib.sha256(f'{job.job_id}|{self._assignment_seq}'.encode('utf-8')).hexdigest()[:8]}"
            assignment = RouteAssignment(
                assignment_id=assignment_id,
                job_id=job.job_id,
                protocol=PROTOCOL_VERSION,
                model_pin=ModelPin(
                    model_weights_sha256=job.model_weights_sha256,
                    chat_template_sha256=job.chat_template_sha256,
                    advertised_model_id=job.advertised_model_id or worker_peer.advertised_model_id,
                ),
                worker=worker_peer,
                verifiers=verifier_peers,
                tiebreaker=tiebreaker_peer,
                prefix_block_hashes=block_hashes,
                invariant_verified=True,
                created_at_epoch=time.time(),
            )
            self._assignments[assignment_id] = assignment
            return assignment

    def escalate_tiebreaker(
        self,
        assignment_id: str,
        *,
        preferred_slot_id: str | None = None,
        min_bond_sats: int = 0,
        anchor_block_hash: str = "",
        exclude_slot_ids: Sequence[str] = (),
        exclude_pubkeys: Sequence[str] = (),
    ) -> AssignedPeer:
        """Assign an independent Tie-Breaker Peer C after a Peer A vs Peer B mismatch.

        Enforces strictly distinct `(slot_id, pubkey, endpoint)` from Worker A
        and ALL Verifier B(s), with IDENTICAL `(model_weights_sha256, chat_template_sha256)`.
        Fails closed if no 3rd distinct same-model slot is available.
        """
        _require_non_neg_int(min_bond_sats, "min_bond_sats", minimum=0)
        norm_anchor = (
            normalize_hex64(anchor_block_hash, "anchor_block_hash") if anchor_block_hash else ""
        )
        norm_excl_pubs = {normalize_hex64(p, "exclude_pubkeys[]") for p in exclude_pubkeys}

        with self._lock:
            assignment = self._assignments.get(assignment_id)
            if assignment is None:
                raise FarmRoutingError(
                    "UNKNOWN_ASSIGNMENT",
                    f"Unknown assignment_id {assignment_id!r}",
                )
            if assignment.tiebreaker is not None:
                raise FarmRoutingError(
                    "TIEBREAKER_ALREADY_ASSIGNED",
                    f"Assignment {assignment_id!r} already has tie-breaker {assignment.tiebreaker.slot_id!r}",
                )

            existing_peers = assignment.all_peers()
            taken_slots = {p.slot_id for p in existing_peers} | set(exclude_slot_ids)
            taken_pubs = {p.pubkey for p in existing_peers} | norm_excl_pubs
            taken_eps = {p.normalized_endpoint for p in existing_peers}

            if preferred_slot_id is not None:
                slot = self._slots.get(preferred_slot_id)
                if slot is None:
                    raise FarmRoutingError(
                        "UNKNOWN_PREFERRED_SLOT",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} is not registered",
                    )
                if slot.model_weights_sha256 != assignment.model_pin.model_weights_sha256:
                    raise FarmRoutingError(
                        "MODEL_WEIGHTS_MISMATCH",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} weights hash mismatch",
                    )
                if slot.chat_template_sha256 != assignment.model_pin.chat_template_sha256:
                    raise FarmRoutingError(
                        "CHAT_TEMPLATE_MISMATCH",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} chat template hash mismatch",
                    )
                if slot.slot_id in taken_slots or slot.pubkey in taken_pubs:
                    raise FarmRoutingError(
                        "SELF_VERIFICATION_FORBIDDEN",
                        f"Tiebreaker slot {preferred_slot_id!r} reuses an existing peer slot_id or pubkey",
                    )
                if self.config.require_distinct_endpoints and slot.normalized_endpoint in taken_eps:
                    raise FarmRoutingError(
                        "SELF_VERIFICATION_FORBIDDEN",
                        f"Tiebreaker slot {preferred_slot_id!r} reuses an existing peer endpoint",
                    )
                if not slot.healthy or slot.draining:
                    raise FarmRoutingError(
                        "SLOT_UNAVAILABLE",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} is unhealthy or draining",
                    )
                if slot.in_flight >= slot.max_in_flight:
                    raise FarmRoutingError(
                        "SLOT_AT_CAPACITY",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} is at capacity",
                    )
                if slot.bond_sats < min_bond_sats:
                    raise FarmRoutingError(
                        "INSUFFICIENT_BOND",
                        f"Preferred tiebreaker slot {preferred_slot_id!r} bond below {min_bond_sats}",
                    )
                tb_slot = slot
                tb_score = self._score_candidate(
                    tb_slot,
                    role="tiebreaker",
                    block_hashes=assignment.prefix_block_hashes,
                    job_id=assignment.job_id,
                    anchor_block_hash=norm_anchor,
                )
            else:
                eligible, pool_stats = self._eligible_pool_for_pin(
                    model_weights_sha256=assignment.model_pin.model_weights_sha256,
                    chat_template_sha256=assignment.model_pin.chat_template_sha256,
                    min_bond_sats=min_bond_sats,
                    exclude_slot_ids=taken_slots,
                    exclude_pubkeys=taken_pubs,
                    exclude_endpoints=taken_eps,
                )
                if not eligible:
                    raise FarmRoutingError(
                        "INSUFFICIENT_TIEBREAKER_PEERS",
                        (
                            f"Fail-closed: no distinct 3rd same-model slot available for "
                            f"tie-breaker escalation on assignment {assignment_id!r}"
                        ),
                        details={"pool_stats": pool_stats},
                    )
                ranked = self._rank_candidates(
                    eligible,
                    role="tiebreaker",
                    block_hashes=assignment.prefix_block_hashes,
                    job_id=assignment.job_id,
                    anchor_block_hash=norm_anchor,
                )
                tb_slot, tb_score = ranked[0]

            tb_peer = self._to_assigned_peer(tb_slot, "tiebreaker", tb_score)

            inv_ok, inv_reason = verify_consensus_assignment(
                expected_model_weights_sha256=assignment.model_pin.model_weights_sha256,
                expected_chat_template_sha256=assignment.model_pin.chat_template_sha256,
                worker=assignment.worker,
                verifiers=assignment.verifiers,
                tiebreaker=tb_peer,
                require_distinct_endpoints=self.config.require_distinct_endpoints,
            )
            if not inv_ok:
                raise FarmRoutingError(
                    "CONSENSUS_INVARIANT_VIOLATION",
                    f"Tie-breaker invariant check rejected peer: {inv_reason}",
                    details={"reason": inv_reason},
                )

            tb_slot.in_flight += 1
            tb_slot.total_assigned += 1
            assignment.tiebreaker = tb_peer
            return tb_peer

    # ---- Completion, EWMA TTFT & KV Prefix Cache Feedback ----

    def record_ttft(self, slot_id: str, ttft_ms: float) -> float:
        """Update a slot's EWMA TTFT directly from an observed first-token latency in ms."""
        obs = _require_finite_positive_float(ttft_ms, "ttft_ms")
        with self._lock:
            slot = self.get_slot(slot_id)
            if slot.ewma_ttft_ms is None:
                slot.ewma_ttft_ms = obs
            else:
                alpha = self.config.ewma_alpha
                slot.ewma_ttft_ms = alpha * obs + (1.0 - alpha) * slot.ewma_ttft_ms
            slot.ttft_samples += 1
            return slot.ewma_ttft_ms

    def complete_slot_execution(
        self,
        assignment_id: str,
        slot_id: str,
        *,
        ttft_ms: float | None = None,
        success: bool = True,
        cache_prefix: bool = True,
    ) -> dict[str, Any]:
        """Release one slot lease from an assignment, update EWMA TTFT, and warm KV cache."""
        if ttft_ms is not None:
            _require_finite_positive_float(ttft_ms, "ttft_ms")

        with self._lock:
            assignment = self._assignments.get(assignment_id)
            if assignment is None:
                raise FarmRoutingError("UNKNOWN_ASSIGNMENT", f"Unknown assignment_id {assignment_id!r}")

            assigned_slot_ids = {p.slot_id for p in assignment.all_peers()}
            if slot_id not in assigned_slot_ids:
                raise FarmRoutingError(
                    "SLOT_NOT_IN_ASSIGNMENT",
                    f"Slot {slot_id!r} is not part of assignment {assignment_id!r}",
                )
            if slot_id in assignment.completed_slots:
                raise FarmRoutingError(
                    "DUPLICATE_COMPLETION",
                    f"Slot {slot_id!r} already completed for assignment {assignment_id!r}",
                )

            assignment.completed_slots.add(slot_id)
            slot = self._slots.get(slot_id)
            new_ewma: float | None = None
            blocks_cached = 0
            circuit_tripped = False

            if slot is not None:
                slot.in_flight = max(0, slot.in_flight - 1)
                if success:
                    slot.total_completed += 1
                    slot.consecutive_failures = 0
                    if ttft_ms is not None:
                        new_ewma = self.record_ttft(slot_id, ttft_ms)
                    if cache_prefix and assignment.prefix_block_hashes:
                        blocks_cached = slot.prefix_cache.record_prefix(assignment.prefix_block_hashes)
                else:
                    slot.total_failed += 1
                    slot.consecutive_failures += 1
                    if slot.consecutive_failures >= self.config.circuit_breaker_failures:
                        slot.healthy = False
                        slot.unhealthy_reason = (
                            f"circuit_breaker:{slot.consecutive_failures}_consecutive_failures"
                        )
                        circuit_tripped = True

            return {
                "assignment_id": assignment_id,
                "slot_id": slot_id,
                "success": success,
                "ewma_ttft_ms": round(new_ewma, 3) if new_ewma is not None else None,
                "new_prefix_blocks_cached": blocks_cached,
                "circuit_tripped": circuit_tripped,
                "remaining_in_flight": slot.in_flight if slot is not None else 0,
            }

    def complete_assignment(
        self,
        assignment_id: str,
        *,
        ttft_by_slot_ms: dict[str, float] | None = None,
        failed_slots: Iterable[str] = (),
        cache_prefix: bool = True,
    ) -> list[dict[str, Any]]:
        """Complete all remaining assigned slots on a consensus assignment."""
        failed_set = set(failed_slots)
        ttft_map = dict(ttft_by_slot_ms or {})
        with self._lock:
            assignment = self._assignments.get(assignment_id)
            if assignment is None:
                raise FarmRoutingError("UNKNOWN_ASSIGNMENT", f"Unknown assignment_id {assignment_id!r}")
            results: list[dict[str, Any]] = []
            for peer in assignment.all_peers():
                if peer.slot_id in assignment.completed_slots:
                    continue
                results.append(
                    self.complete_slot_execution(
                        assignment_id,
                        peer.slot_id,
                        ttft_ms=ttft_map.get(peer.slot_id),
                        success=(peer.slot_id not in failed_set),
                        cache_prefix=cache_prefix,
                    )
                )
            return results

    def get_assignment(self, assignment_id: str) -> RouteAssignment:
        with self._lock:
            asgn = self._assignments.get(assignment_id)
            if asgn is None:
                raise FarmRoutingError("UNKNOWN_ASSIGNMENT", f"Unknown assignment_id {assignment_id!r}")
            return asgn

    def prune_completed_assignments(self, *, keep_latest: int = 1000) -> int:
        """Drop oldest fully completed assignments beyond `keep_latest` to bound memory."""
        keep = _require_non_neg_int(keep_latest, "keep_latest", minimum=0)
        with self._lock:
            completed_ids = [
                aid
                for aid, asgn in self._assignments.items()
                if len(asgn.completed_slots) >= len(asgn.all_peers())
            ]
            if len(completed_ids) <= keep:
                return 0
            to_drop = completed_ids[: len(completed_ids) - keep]
            for aid in to_drop:
                self._assignments.pop(aid, None)
            return len(to_drop)


# ---------------------------------------------------------------------------
# Reference Multi-Slot Farm Factory & CLI Demo
# ---------------------------------------------------------------------------


def deterministic_demo_pubkey(label: str) -> str:
    """Derive a deterministic synthetic 32-byte x-only pubkey hex for demos/tests (not a secret)."""
    return hashlib.sha256(f"p4i/v2/demo-pubkey|{label}".encode("utf-8")).hexdigest()


def create_reference_inkling_farm(
    *,
    slots_count: int = 4,
    base_port: int = 8081,
    model_id: str = "staccs/Inkling-2-Mini-QWork-IQ4",
    config: ScoringConfig | None = None,
) -> FarmRouter:
    """Create a reference homogeneous `Inkling-2-Mini-QWork-IQ4` multi-slot consensus farm."""
    _require_non_neg_int(slots_count, "slots_count", minimum=1)
    pin = CANONICAL_MODEL_PINS.get(model_id)
    if pin is None:
        pin = {
            "model_weights_sha256": hashlib.sha256(f"weights|{model_id}".encode("utf-8")).hexdigest(),
            "chat_template_sha256": hashlib.sha256(f"template|{model_id}".encode("utf-8")).hexdigest(),
        }
    router = FarmRouter(config=config)
    for idx in range(1, slots_count + 1):
        slot_id = f"farm-inkling-iq4-{idx}"
        router.register_slot(
            FarmSlot(
                slot_id=slot_id,
                pubkey=deterministic_demo_pubkey(slot_id),
                endpoint=f"http://127.0.0.1:{base_port + idx - 1}/v1",
                advertised_model_id=model_id,
                model_weights_sha256=pin["model_weights_sha256"],
                chat_template_sha256=pin["chat_template_sha256"],
                max_concurrency=1,
                max_in_flight=4,
                bond_sats=100_000,
            )
        )
    return router


def run_demo(*, slots_count: int = 4) -> dict[str, Any]:
    """Execute a self-contained deterministic routing + tie-breaker + fail-closed demo."""
    router = create_reference_inkling_farm(slots_count=slots_count)
    pin = CANONICAL_MODEL_PINS["staccs/Inkling-2-Mini-QWork-IQ4"]

    system_msg = {
        "role": "system",
        "content": (
            "You are a verifiable inference worker operating under p4i/v2 consensus rules. "
            "Follow deterministic decoding with exact tool transcripts and pinned model hashes."
        ),
    }

    # Turn 1: cold pool -> assigns Worker Peer A and distinct Verifier Peer B
    job1 = P4IJobRequest(
        job_id="job-demo-001",
        advertised_model_id="staccs/Inkling-2-Mini-QWork-IQ4",
        model_weights_sha256=pin["model_weights_sha256"],
        chat_template_sha256=pin["chat_template_sha256"],
        context_messages=(
            system_msg,
            {"role": "user", "content": "Verify block header hash and summarize the QWork difficulty target."},
        ),
        min_reexec_verifiers=1,
        anchor_block_hash=hashlib.sha256(b"demo-anchor-block-100").hexdigest(),
    )
    asgn1 = router.route_job(job1)
    router.complete_assignment(
        asgn1.assignment_id,
        ttft_by_slot_ms={
            asgn1.worker.slot_id: 115.0,
            asgn1.verifiers[0].slot_id: 140.0,
        },
    )

    # Turn 2: multi-turn follow-up sharing system+turn1 prefix -> routes to warm KV slot
    job2 = P4IJobRequest(
        job_id="job-demo-002",
        advertised_model_id="staccs/Inkling-2-Mini-QWork-IQ4",
        model_weights_sha256=pin["model_weights_sha256"],
        chat_template_sha256=pin["chat_template_sha256"],
        context_messages=(
            system_msg,
            {"role": "user", "content": "Verify block header hash and summarize the QWork difficulty target."},
            {"role": "assistant", "content": "Header hash verified and difficulty target matches compact bits."},
            {"role": "user", "content": "Now explain the merkle root step for transaction zero."},
        ),
        min_reexec_verifiers=1,
        anchor_block_hash=hashlib.sha256(b"demo-anchor-block-101").hexdigest(),
    )
    asgn2 = router.route_job(job2)

    # Simulate MISMATCH escalation -> distinct Tie-Breaker Peer C
    tb_peer = None
    if slots_count >= 3:
        tb_peer = router.escalate_tiebreaker(
            asgn2.assignment_id,
            anchor_block_hash=hashlib.sha256(b"demo-anchor-block-101").hexdigest(),
        )
    router.complete_assignment(asgn2.assignment_id)

    # Verify fail-closed behavior on a single-slot farm
    single_router = create_reference_inkling_farm(slots_count=1)
    fail_closed_code = ""
    try:
        single_router.route_job(job1)
    except FarmRoutingError as exc:
        fail_closed_code = exc.code

    return {
        "schema_version": SCHEMA_VERSION,
        "protocol": PROTOCOL_VERSION,
        "pool_summary": router.model_pool_summary(),
        "turn1_assignment": asgn1.to_dict(),
        "turn2_assignment": asgn2.to_dict(),
        "tiebreaker_escalated": tb_peer.to_dict() if tb_peer is not None else None,
        "single_slot_fail_closed_code": fail_closed_code,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prefix-Cache-Aware & Anti-Self-Verification p4i/v2 Multi-Slot Farm Router"
    )
    parser.add_argument(
        "--slots",
        type=int,
        default=4,
        help="Number of homogeneous Inkling-2-Mini-QWork-IQ4 demo slots (default: 4)",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output",
    )
    args = parser.parse_args(argv)

    indent = 2 if args.pretty else None
    try:
        report = run_demo(slots_count=args.slots)
    except FarmRoutingError as exc:
        print(json.dumps(exc.to_dict(), indent=indent, sort_keys=True))
        return 2
    print(json.dumps(report, indent=indent, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
