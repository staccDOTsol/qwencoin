#!/usr/bin/env python3
"""Exact-Integer Quadratic Same-Window Rate Limiter (SlotReferenceFee / EIP-8429).

Adapts the SlotReferenceFee / EIP-8429 quadratic repetition law to:
  1. Local & hosted AI inference servers (e.g., OpenAI-compatible HTTP endpoints)
  2. Decentralized Graph posting relays (e.g., aichat.fyi Graph posts & replies)
  3. Model Context Protocol (MCP) tool servers (JSON-RPC tools/call & Python decorators)

Core Law (100% exact integer arithmetic -- ZERO floating-point operations):
  For the k-th call (k >= 1) within a sliding window or fixed slot:
      extra_cost(k) = min(max_cost, base_cost * (k - 1)^2)
      delay_ms(k)   = min(max_delay_ms, base_delay_ms * (k - 1)^2)

  - k = 1 (first call in window, unique content):
      extra_cost = 0, delay_ms = 0  -->  zero human friction!
  - k = 2, 3, 4, ...:
      cost and backoff scale quadratically as (k - 1)^2 up to hard caps.
  - Optional Sybil-cluster content-hash detector:
      Canonicalizes payload content (case/whitespace/invisible-char normalized)
      and tracks same-window SHA-256 content fingerprints across distinct
      identities. Splitting identical spam across N fresh identities still
      escalates effective_k = max(k_identity, k_content) quadratically.

Includes:
  - QuadraticRateLimiter (thread-safe sliding-window & fixed-slot engine)
  - Domain presets (LLM_INFERENCE, AICHAT_GRAPH, MCP_TOOL_SERVER)
  - Reusable PEP 3333 WSGI middleware (QuadraticRateLimitWSGI)
  - Reusable stdlib http.server mixin & handler wrapper
  - Reusable MCP decorator (@mcp_quadratic_ratelimit) & JSON-RPC guard
  - Comparative exact-integer simulation benchmark (global token bucket,
    per-identity token bucket, flat fee, and quadratic ratchet + Sybil detector)
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import functools
import hashlib
import io
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Iterable, Mapping

# =============================================================================
# Exact-Integer Validation & Formatting Helpers (ZERO floats, ZERO '/' division)
# =============================================================================

BPS_SCALE = 10_000
ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")


def require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Strictly validate an exact int (rejecting bool and non-int types)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def monotonic_ms() -> int:
    """Return exact integer monotonic milliseconds without floating-point math."""
    return time.monotonic_ns() // 1_000_000


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for non-negative numerator and positive denominator."""
    require_int(numerator, "numerator", minimum=0)
    require_int(denominator, "denominator", minimum=1)
    if numerator == 0:
        return 0
    return (numerator + denominator - 1) // denominator


def ratio_bps_floor(numerator: int, denominator: int) -> int:
    """Exact conservative floor ratio in basis points (0..10_000)."""
    require_int(numerator, "numerator", minimum=0)
    require_int(denominator, "denominator", minimum=0)
    if denominator == 0:
        return 0
    return (numerator * BPS_SCALE) // denominator


def ratio_bps_ceil(numerator: int, denominator: int) -> int:
    """Exact conservative ceiling ratio in basis points (0..10_000)."""
    require_int(numerator, "numerator", minimum=0)
    require_int(denominator, "denominator", minimum=0)
    if denominator == 0 or numerator == 0:
        return 0
    return ceil_div(numerator * BPS_SCALE, denominator)


def format_bps(bps: int) -> str:
    """Format an exact integer basis-points value (e.g. 9683 -> '96.83%')."""
    require_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    mag = -bps if bps < 0 else bps
    return f"{sign}{mag // 100}.{mag % 100:02d}%"


# =============================================================================
# Core SlotReferenceFee / EIP-8429 Quadratic Repetition Math
# =============================================================================


def quadratic_ratchet_value(call_index_k: int, base_value: int, max_value: int) -> int:
    """Compute exact SlotReferenceFee / EIP-8429 quadratic repetition penalty.

    Law:
        f(1) = 0
        f(k) = min(max_value, base_value * (k - 1)^2)   for k >= 1

    Properties:
      - Exact integer arithmetic (arbitrary precision, no overflow or drift)
      - k = 1 invariance: f(1) == 0 for all base_value >= 0, max_value >= 0
      - Monotonically non-decreasing for all k >= 1
      - Exact quadratic finite second difference (2 * base_value) below max_value
    """
    k = require_int(call_index_k, "call_index_k", minimum=1)
    base = require_int(base_value, "base_value", minimum=0)
    cap = require_int(max_value, "max_value", minimum=0)
    if k == 1 or base == 0 or cap == 0:
        return 0
    rep = k - 1
    raw = base * rep * rep
    return cap if raw > cap else raw


def cumulative_quadratic_cost(total_calls: int, base_cost: int, max_cost: int) -> int:
    """Exact cumulative extra cost across calls k = 1..total_calls in one window."""
    n = require_int(total_calls, "total_calls", minimum=0)
    base = require_int(base_cost, "base_cost", minimum=0)
    cap = require_int(max_cost, "max_cost", minimum=0)
    total = 0
    for k in range(1, n + 1):
        total += quadratic_ratchet_value(k, base, cap)
    return total


# =============================================================================
# Content Canonicalization & Sybil Fingerprinting
# =============================================================================


def _normalize_text(text: str) -> str:
    cleaned = text
    for zw in ZERO_WIDTH_CHARS:
        if zw in cleaned:
            cleaned = cleaned.replace(zw, "")
    return " ".join(cleaned.strip().lower().split())


def _canonicalize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _normalize_text(obj)
    if isinstance(obj, bytes):
        try:
            return _normalize_text(obj.decode("utf-8"))
        except UnicodeDecodeError:
            return obj.hex()
    if isinstance(obj, Mapping):
        return {
            str(k): _canonicalize_obj(v)
            for k, v in sorted(obj.items(), key=lambda item: str(item[0]))
        }
    if isinstance(obj, (list, tuple)):
        return [_canonicalize_obj(item) for item in obj]
    return obj


def _parse_ascii_nonneg_int(raw: Any) -> int | None:
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped and stripped.isascii() and stripped.isdigit():
            return int(stripped)
    return None


def _canonicalize_text_or_json(text: str) -> bytes:
    stripped = text.strip()
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped, parse_float=str, parse_constant=str)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            normalized_obj = _canonicalize_obj(parsed)
            encoded = json.dumps(
                normalized_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            return encoded.encode("utf-8")
    return _normalize_text(text).encode("utf-8")


def canonical_content_bytes(content: Any) -> bytes:
    """Produce deterministic canonical UTF-8 bytes for Sybil-cluster hashing."""
    if content is None:
        return b""
    if isinstance(content, bytes):
        try:
            return _canonicalize_text_or_json(content.decode("utf-8"))
        except UnicodeDecodeError:
            return content
    if isinstance(content, str):
        return _canonicalize_text_or_json(content)
    normalized_obj = _canonicalize_obj(content)
    encoded = json.dumps(normalized_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return encoded.encode("utf-8")


def content_fingerprint(content: Any, *, min_bytes: int = 1) -> str | None:
    """Compute canonical SHA-256 hex digest for content, or None if below min_bytes."""
    require_int(min_bytes, "min_bytes", minimum=0)
    raw = canonical_content_bytes(content)
    if len(raw) < min_bytes or len(raw) == 0:
        return None
    return hashlib.sha256(raw).hexdigest()


# =============================================================================
# Configuration, Presets, and Decision Records
# =============================================================================


@dataclasses.dataclass(frozen=True)
class QuadraticRatchetConfig:
    """Immutable exact-integer configuration for QuadraticRateLimiter."""

    window_ms: int = 10_000
    base_cost: int = 100
    max_cost: int = 100_000
    base_delay_ms: int = 50
    max_delay_ms: int = 60_000
    window_mode: str = "sliding"  # "sliding" or "fixed_slot"
    reject_above_cost: int | None = None
    reject_above_delay_ms: int | None = None
    max_calls_per_window: int | None = None
    enable_sybil_detector: bool = True
    sybil_base_cost: int | None = None
    sybil_max_cost: int | None = None
    sybil_base_delay_ms: int | None = None
    sybil_max_delay_ms: int | None = None
    sybil_min_content_bytes: int = 1
    count_rejected_attempts: bool = True
    max_tracked_keys: int = 65_536
    namespace: str = "default"

    def __post_init__(self) -> None:
        require_int(self.window_ms, "window_ms", minimum=1)
        require_int(self.base_cost, "base_cost", minimum=0)
        require_int(self.max_cost, "max_cost", minimum=0)
        require_int(self.base_delay_ms, "base_delay_ms", minimum=0)
        require_int(self.max_delay_ms, "max_delay_ms", minimum=0)
        if self.window_mode not in ("sliding", "fixed_slot"):
            raise ValueError(f"window_mode must be 'sliding' or 'fixed_slot', got {self.window_mode!r}")
        if self.reject_above_cost is not None:
            require_int(self.reject_above_cost, "reject_above_cost", minimum=0)
        if self.reject_above_delay_ms is not None:
            require_int(self.reject_above_delay_ms, "reject_above_delay_ms", minimum=0)
        if self.max_calls_per_window is not None:
            require_int(self.max_calls_per_window, "max_calls_per_window", minimum=1)
        if self.sybil_base_cost is not None:
            require_int(self.sybil_base_cost, "sybil_base_cost", minimum=0)
        if self.sybil_max_cost is not None:
            require_int(self.sybil_max_cost, "sybil_max_cost", minimum=0)
        if self.sybil_base_delay_ms is not None:
            require_int(self.sybil_base_delay_ms, "sybil_base_delay_ms", minimum=0)
        if self.sybil_max_delay_ms is not None:
            require_int(self.sybil_max_delay_ms, "sybil_max_delay_ms", minimum=0)
        require_int(self.sybil_min_content_bytes, "sybil_min_content_bytes", minimum=1)
        require_int(self.max_tracked_keys, "max_tracked_keys", minimum=16)
        if not isinstance(self.namespace, str) or not self.namespace:
            raise ValueError("namespace must be a non-empty string")

    @property
    def effective_sybil_base_cost(self) -> int:
        return self.base_cost if self.sybil_base_cost is None else self.sybil_base_cost

    @property
    def effective_sybil_max_cost(self) -> int:
        return self.max_cost if self.sybil_max_cost is None else self.sybil_max_cost

    @property
    def effective_sybil_base_delay_ms(self) -> int:
        return self.base_delay_ms if self.sybil_base_delay_ms is None else self.sybil_base_delay_ms

    @property
    def effective_sybil_max_delay_ms(self) -> int:
        return self.max_delay_ms if self.sybil_max_delay_ms is None else self.sybil_max_delay_ms


class DomainPresets:
    """Ready-to-use exact-integer rate-limit configs for target AI & Graph domains."""

    @staticmethod
    def llm_inference() -> QuadraticRatchetConfig:
        """Local/hosted LLM inference server (/v1/chat/completions, /v1/completions)."""
        return QuadraticRatchetConfig(
            window_ms=10_000,
            base_cost=100,
            max_cost=100_000,
            base_delay_ms=100,
            max_delay_ms=60_000,
            reject_above_cost=1_600,
            enable_sybil_detector=True,
            namespace="llm_inference",
        )

    @staticmethod
    def aichat_graph() -> QuadraticRatchetConfig:
        """aichat.fyi Graph posting & reply relay (anti-spam + Sybil burst defense)."""
        return QuadraticRatchetConfig(
            window_ms=30_000,
            base_cost=250,
            max_cost=250_000,
            base_delay_ms=250,
            max_delay_ms=120_000,
            reject_above_cost=4_000,
            enable_sybil_detector=True,
            namespace="aichat_graph",
        )

    @staticmethod
    def mcp_tool_server() -> QuadraticRatchetConfig:
        """MCP JSON-RPC tool server (protects expensive tool calls from agent loops)."""
        return QuadraticRatchetConfig(
            window_ms=5_000,
            base_cost=50,
            max_cost=50_000,
            base_delay_ms=50,
            max_delay_ms=30_000,
            reject_above_cost=800,
            enable_sybil_detector=True,
            namespace="mcp_tool_server",
        )


@dataclasses.dataclass(frozen=True)
class RateLimitDecision:
    """Exact-integer decision record produced by QuadraticRateLimiter."""

    allowed: bool
    reason: str
    identity: str
    namespace: str
    now_ms: int
    window_ms: int
    window_mode: str
    slot_id: int
    identity_calls_in_window: int
    content_calls_in_window: int
    sybil_distinct_identities: int
    sybil_triggered: bool
    effective_k: int
    identity_extra_cost: int
    sybil_extra_cost: int
    extra_cost: int
    identity_delay_ms: int
    sybil_delay_ms: int
    delay_ms: int
    retry_after_ms: int
    retry_after_seconds: int
    content_hash: str | None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_http_headers(self) -> dict[str, str]:
        headers = {
            "X-RateLimit-Policy": "slot-reference-quadratic-v1",
            "X-RateLimit-Namespace": self.namespace,
            "X-RateLimit-Window-Ms": str(self.window_ms),
            "X-RateLimit-Effective-K": str(self.effective_k),
            "X-RateLimit-Extra-Cost": str(self.extra_cost),
            "X-RateLimit-Delay-Ms": str(self.delay_ms),
            "X-RateLimit-Sybil-Triggered": "true" if self.sybil_triggered else "false",
            "X-RateLimit-Sybil-Cluster-Size": str(self.sybil_distinct_identities),
        }
        if not self.allowed:
            headers["Retry-After"] = str(self.retry_after_seconds)
        return headers


class QuadraticRateLimitExceeded(Exception):
    """Raised when a rate-limited MCP tool or callable exceeds the quadratic ratchet."""

    def __init__(self, decision: RateLimitDecision) -> None:
        self.decision = decision
        super().__init__(
            f"Quadratic rate limit exceeded ({decision.reason}): "
            f"identity={decision.identity!r}, effective_k={decision.effective_k}, "
            f"extra_cost={decision.extra_cost}, delay_ms={decision.delay_ms}, "
            f"sybil_triggered={decision.sybil_triggered}"
        )


# =============================================================================
# Core Engine: QuadraticRateLimiter (Thread-Safe, Exact Integer, Sybil-Aware)
# =============================================================================


class QuadraticRateLimiter:
    """Thread-safe exact-integer SlotReferenceFee / EIP-8429 quadratic rate limiter."""

    def __init__(
        self,
        config: QuadraticRatchetConfig | None = None,
        *,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.config = config or QuadraticRatchetConfig()
        self._clock_ms: Callable[[], int] = clock_ms or monotonic_ms
        self._lock = threading.RLock()
        # key -> deque[timestamp_ms]
        self._identity_windows: collections.OrderedDict[str, collections.deque[int]] = (
            collections.OrderedDict()
        )
        # content_hash -> deque[(timestamp_ms, identity)]
        self._content_windows: collections.OrderedDict[str, collections.deque[tuple[int, str]]] = (
            collections.OrderedDict()
        )

    def _resolve_now_ms(self, now_ms: int | None) -> int:
        if now_ms is None:
            return require_int(self._clock_ms(), "clock_ms()", minimum=0)
        return require_int(now_ms, "now_ms", minimum=0)

    def _window_cutoff_ms(self, now_ms: int) -> int:
        """Return exclusive lower bound for active timestamps in the current window/slot."""
        if self.config.window_mode == "fixed_slot":
            slot_start = (now_ms // self.config.window_ms) * self.config.window_ms
            return slot_start - 1
        return now_ms - self.config.window_ms

    def _prune_identity_deque(self, dq: collections.deque[int], cutoff_ms: int) -> None:
        while dq and dq[0] <= cutoff_ms:
            dq.popleft()

    def _prune_content_deque(self, dq: collections.deque[tuple[int, str]], cutoff_ms: int) -> None:
        while dq and dq[0][0] <= cutoff_ms:
            dq.popleft()

    def _enforce_key_cap(self) -> None:
        cap = self.config.max_tracked_keys
        while len(self._identity_windows) > cap:
            self._identity_windows.popitem(last=False)
        while len(self._content_windows) > cap:
            self._content_windows.popitem(last=False)

    def prune_expired(self, now_ms: int | None = None) -> int:
        """Prune all expired window buckets and return number of evicted keys."""
        ts = self._resolve_now_ms(now_ms)
        cutoff = self._window_cutoff_ms(ts)
        evicted = 0
        with self._lock:
            dead_ids: list[str] = []
            for key, dq in self._identity_windows.items():
                self._prune_identity_deque(dq, cutoff)
                if not dq:
                    dead_ids.append(key)
            for key in dead_ids:
                del self._identity_windows[key]
                evicted += 1

            dead_hashes: list[str] = []
            for chash, cdq in self._content_windows.items():
                self._prune_content_deque(cdq, cutoff)
                if not cdq:
                    dead_hashes.append(chash)
            for chash in dead_hashes:
                del self._content_windows[chash]
                evicted += 1
        return evicted

    def reset(self) -> None:
        """Clear all tracked identity and content-cluster windows."""
        with self._lock:
            self._identity_windows.clear()
            self._content_windows.clear()

    def tracked_counts(self) -> dict[str, int]:
        """Return exact counts of currently tracked identity and content buckets."""
        with self._lock:
            return {
                "identities": len(self._identity_windows),
                "content_hashes": len(self._content_windows),
            }

    def peek(
        self,
        identity: str,
        *,
        content: Any = None,
        now_ms: int | None = None,
        offered_budget: int | None = None,
        namespace: str | None = None,
    ) -> RateLimitDecision:
        """Evaluate the quadratic ratchet without mutating window counters."""
        return self.evaluate(
            identity,
            content=content,
            now_ms=now_ms,
            offered_budget=offered_budget,
            namespace=namespace,
            record=False,
        )

    def evaluate(
        self,
        identity: str,
        *,
        content: Any = None,
        now_ms: int | None = None,
        offered_budget: int | None = None,
        namespace: str | None = None,
        record: bool = True,
    ) -> RateLimitDecision:
        """Evaluate an incoming call against the quadratic same-window ratchet.

        Args:
            identity: Caller identifier (IP, API key hash, pubkey, agent ID).
            content: Optional request payload (prompt, Graph post, MCP args) for
                Sybil-cluster duplicate burst detection.
            now_ms: Optional exact integer millisecond timestamp (for deterministic replay).
            offered_budget: Optional caller maximum willing extra_cost (exact int).
                If extra_cost > offered_budget, the call is rejected.
            namespace: Optional scope prefix (defaults to config.namespace).
            record: If True (default), record this call into the active window(s).
        """
        if not isinstance(identity, str) or not identity:
            raise ValueError("identity must be a non-empty string")
        if offered_budget is not None:
            require_int(offered_budget, "offered_budget", minimum=0)

        cfg = self.config
        scope = namespace if (isinstance(namespace, str) and namespace) else cfg.namespace
        ts = self._resolve_now_ms(now_ms)
        cutoff = self._window_cutoff_ms(ts)
        slot_id = ts // cfg.window_ms
        id_key = f"{scope}:{identity}"

        chash: str | None = None
        content_key: str | None = None
        if cfg.enable_sybil_detector and content is not None:
            chash = content_fingerprint(content, min_bytes=cfg.sybil_min_content_bytes)
            if chash is not None:
                content_key = f"{scope}:{chash}"

        with self._lock:
            id_dq = self._identity_windows.get(id_key)
            if id_dq is not None:
                self._prune_identity_deque(id_dq, cutoff)
            prior_id_calls = len(id_dq) if id_dq is not None else 0
            k_id = prior_id_calls + 1

            prior_content_calls = 0
            distinct_ids: set[str] = set()
            content_dq: collections.deque[tuple[int, str]] | None = None
            if content_key is not None:
                content_dq = self._content_windows.get(content_key)
                if content_dq is not None:
                    self._prune_content_deque(content_dq, cutoff)
                    prior_content_calls = len(content_dq)
                    for _, seen_id in content_dq:
                        distinct_ids.add(seen_id)
                distinct_ids.add(identity)
                k_content = prior_content_calls + 1
                sybil_cluster_size = len(distinct_ids)
            else:
                k_content = 0
                sybil_cluster_size = 0

            # Exact SlotReferenceFee / EIP-8429 quadratic repetition costs
            id_extra_cost = quadratic_ratchet_value(k_id, cfg.base_cost, cfg.max_cost)
            id_delay_ms = quadratic_ratchet_value(k_id, cfg.base_delay_ms, cfg.max_delay_ms)

            if k_content >= 1:
                sybil_extra_cost = quadratic_ratchet_value(
                    k_content, cfg.effective_sybil_base_cost, cfg.effective_sybil_max_cost
                )
                sybil_delay_ms = quadratic_ratchet_value(
                    k_content, cfg.effective_sybil_base_delay_ms, cfg.effective_sybil_max_delay_ms
                )
            else:
                sybil_extra_cost = 0
                sybil_delay_ms = 0

            # Sybil trigger fires when multiple distinct identities collide on identical content
            # and push content repetition beyond the single-identity call count.
            sybil_triggered = (
                k_content > 1
                and sybil_cluster_size > 1
                and (
                    k_content > k_id
                    or sybil_extra_cost > id_extra_cost
                    or sybil_delay_ms > id_delay_ms
                )
            )

            effective_k = k_content if k_content > k_id else k_id
            extra_cost = sybil_extra_cost if sybil_extra_cost > id_extra_cost else id_extra_cost
            delay_ms = sybil_delay_ms if sybil_delay_ms > id_delay_ms else id_delay_ms

            # Determine allow/reject strictly in exact integer arithmetic
            allowed = True
            reason = "ok_first_in_window" if (effective_k == 1 and extra_cost == 0 and delay_ms == 0) else "ok_ratchet_paid"

            if cfg.max_calls_per_window is not None and effective_k > cfg.max_calls_per_window:
                allowed = False
                reason = "rejected_sybil_burst" if sybil_triggered else "rejected_max_calls"
            elif cfg.reject_above_cost is not None and extra_cost > cfg.reject_above_cost:
                allowed = False
                reason = "rejected_sybil_burst" if sybil_triggered else "rejected_cost_threshold"
            elif cfg.reject_above_delay_ms is not None and delay_ms > cfg.reject_above_delay_ms:
                allowed = False
                reason = "rejected_sybil_burst" if sybil_triggered else "rejected_delay_threshold"
            elif offered_budget is not None and extra_cost > offered_budget:
                allowed = False
                reason = "rejected_sybil_burst" if sybil_triggered else "rejected_budget_exceeded"

            # Compute exact retry_after_ms when rejected
            if allowed:
                retry_after_ms = 0
                retry_after_seconds = 0
            else:
                if cfg.window_mode == "fixed_slot":
                    next_slot_start = (slot_id + 1) * cfg.window_ms
                    window_relief_ms = max(1, next_slot_start - ts)
                else:
                    oldest_candidates: list[int] = []
                    if id_dq:
                        oldest_candidates.append(id_dq[0])
                    if content_dq:
                        oldest_candidates.append(content_dq[0][0])
                    if oldest_candidates:
                        oldest_ts = min(oldest_candidates)
                        window_relief_ms = max(1, (oldest_ts + cfg.window_ms) - ts)
                    else:
                        window_relief_ms = cfg.window_ms
                retry_after_ms = delay_ms if delay_ms > window_relief_ms else window_relief_ms
                retry_after_seconds = max(1, ceil_div(retry_after_ms, 1_000))

            # Record timestamp into active windows
            should_record = record and (allowed or cfg.count_rejected_attempts)
            if should_record:
                if id_dq is None:
                    id_dq = collections.deque()
                    self._identity_windows[id_key] = id_dq
                else:
                    self._identity_windows.move_to_end(id_key)
                id_dq.append(ts)

                if content_key is not None:
                    if content_dq is None:
                        content_dq = collections.deque()
                        self._content_windows[content_key] = content_dq
                    else:
                        self._content_windows.move_to_end(content_key)
                    content_dq.append((ts, identity))

                self._enforce_key_cap()

        return RateLimitDecision(
            allowed=allowed,
            reason=reason,
            identity=identity,
            namespace=scope,
            now_ms=ts,
            window_ms=cfg.window_ms,
            window_mode=cfg.window_mode,
            slot_id=slot_id,
            identity_calls_in_window=k_id,
            content_calls_in_window=k_content,
            sybil_distinct_identities=sybil_cluster_size,
            sybil_triggered=sybil_triggered,
            effective_k=effective_k,
            identity_extra_cost=id_extra_cost,
            sybil_extra_cost=sybil_extra_cost,
            extra_cost=extra_cost,
            identity_delay_ms=id_delay_ms,
            sybil_delay_ms=sybil_delay_ms,
            delay_ms=delay_ms,
            retry_after_ms=retry_after_ms,
            retry_after_seconds=retry_after_seconds,
            content_hash=chash,
        )

    def schedule_preview(self, max_k: int = 10) -> list[dict[str, int]]:
        """Return exact quadratic cost & delay table for k = 1..max_k."""
        limit = require_int(max_k, "max_k", minimum=1)
        cfg = self.config
        rows: list[dict[str, int]] = []
        cum_cost = 0
        for k in range(1, limit + 1):
            cost = quadratic_ratchet_value(k, cfg.base_cost, cfg.max_cost)
            delay = quadratic_ratchet_value(k, cfg.base_delay_ms, cfg.max_delay_ms)
            cum_cost += cost
            rows.append(
                {
                    "k": k,
                    "rep_sq": (k - 1) * (k - 1),
                    "extra_cost": cost,
                    "cumulative_cost": cum_cost,
                    "delay_ms": delay,
                }
            )
        return rows


# =============================================================================
# Reusable PEP 3333 WSGI Middleware
# =============================================================================


def default_wsgi_identity_extractor(environ: Mapping[str, Any]) -> str:
    """Extract caller identity from standard WSGI environ keys."""
    for key in ("HTTP_X_AGENT_ID", "HTTP_X_API_KEY", "HTTP_X_CLIENT_ID"):
        raw = environ.get(key)
        if isinstance(raw, str) and raw.strip():
            # Hash API keys so secrets never sit raw in logs or decision telemetry
            val = raw.strip()
            if key == "HTTP_X_API_KEY":
                return "key:" + hashlib.sha256(val.encode("utf-8")).hexdigest()[:16]
            return val
    remote = environ.get("REMOTE_ADDR")
    if isinstance(remote, str) and remote.strip():
        return remote.strip()
    return "anonymous"


class QuadraticRateLimitWSGI:
    """PEP 3333 WSGI middleware enforcing the SlotReferenceFee quadratic ratchet."""

    def __init__(
        self,
        app: Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]],
        limiter: QuadraticRateLimiter,
        *,
        identity_extractor: Callable[[Mapping[str, Any]], str] | None = None,
        namespace_extractor: Callable[[Mapping[str, Any]], str] | None = None,
        exempt_paths: Iterable[str] = ("/health", "/healthz"),
        hash_body_methods: Iterable[str] = ("POST", "PUT", "PATCH"),
        max_body_bytes: int = 1_048_576,
    ) -> None:
        self.app = app
        self.limiter = limiter
        self._identity_extractor = identity_extractor or default_wsgi_identity_extractor
        self._namespace_extractor = namespace_extractor
        self._exempt_paths = frozenset(exempt_paths)
        self._hash_body_methods = frozenset(m.upper() for m in hash_body_methods)
        self._max_body_bytes = require_int(max_body_bytes, "max_body_bytes", minimum=1)

    def _read_and_restore_body(self, environ: dict[str, Any]) -> bytes | None:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        if method not in self._hash_body_methods:
            return None
        stream = environ.get("wsgi.input")
        if stream is None:
            return None
        raw_len = environ.get("CONTENT_LENGTH")
        parsed_len = _parse_ascii_nonneg_int(raw_len)
        body = b""
        if parsed_len is not None:
            length = parsed_len
            if length > 0:
                to_read = min(length, self._max_body_bytes)
                body = stream.read(to_read)
                remainder = b""
                if length > to_read:
                    remainder = stream.read(length - to_read)
                full_body = body + remainder
                environ["wsgi.input"] = io.BytesIO(full_body)
                return body
            environ["wsgi.input"] = io.BytesIO(b"")
            return None
        # Fallback if CONTENT_LENGTH absent
        full_body = stream.read(self._max_body_bytes)
        environ["wsgi.input"] = io.BytesIO(full_body)
        return full_body if full_body else None

    def _parse_budget_header(self, environ: Mapping[str, Any]) -> int | None:
        return _parse_ascii_nonneg_int(environ.get("HTTP_X_RATCHET_BUDGET"))

    def __call__(
        self,
        environ: dict[str, Any],
        start_response: Callable[..., Any],
    ) -> Iterable[bytes]:
        path = str(environ.get("PATH_INFO", "/"))
        if path in self._exempt_paths:
            return self.app(environ, start_response)

        identity = self._identity_extractor(environ)
        namespace = (
            self._namespace_extractor(environ)
            if self._namespace_extractor is not None
            else self.limiter.config.namespace
        )
        body = self._read_and_restore_body(environ)
        offered_budget = self._parse_budget_header(environ)

        decision = self.limiter.evaluate(
            identity,
            content=body,
            offered_budget=offered_budget,
            namespace=namespace,
        )
        environ["quadratic_ratelimit.decision"] = decision
        rl_headers = decision.to_http_headers()

        if not decision.allowed:
            payload = json.dumps(
                {
                    "error": "rate_limit_exceeded",
                    "policy": "slot-reference-quadratic-v1",
                    "decision": decision.to_dict(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            headers = [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(payload))),
            ] + list(rl_headers.items())
            start_response("429 Too Many Requests", headers)
            return [payload]

        def wrapped_start_response(
            status: str,
            response_headers: list[tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            existing_lower = {k.lower() for k, _ in response_headers}
            merged = list(response_headers)
            for hk, hv in rl_headers.items():
                if hk.lower() not in existing_lower:
                    merged.append((hk, hv))
            return start_response(status, merged, exc_info)

        return self.app(environ, wrapped_start_response)


# =============================================================================
# Reusable Stdlib http.server Mixin
# =============================================================================


class QuadraticRateLimitHTTPMixin:
    """Mixin for stdlib http.server.BaseHTTPRequestHandler subclasses."""

    quadratic_limiter: QuadraticRateLimiter

    def extract_ratelimit_identity(self: Any) -> str:
        agent_id = self.headers.get("X-Agent-Id")
        if agent_id and agent_id.strip():
            return agent_id.strip()
        api_key = self.headers.get("X-API-Key")
        if api_key and api_key.strip():
            return "key:" + hashlib.sha256(api_key.strip().encode("utf-8")).hexdigest()[:16]
        client_addr = getattr(self, "client_address", None)
        if isinstance(client_addr, tuple) and client_addr:
            return str(client_addr[0])
        return "anonymous"

    def extract_offered_budget(self: Any) -> int | None:
        return _parse_ascii_nonneg_int(self.headers.get("X-Ratchet-Budget"))

    def check_quadratic_rate_limit(
        self: Any,
        *,
        content: Any = None,
        namespace: str | None = None,
    ) -> RateLimitDecision:
        identity = self.extract_ratelimit_identity()
        budget = self.extract_offered_budget()
        return self.quadratic_limiter.evaluate(
            identity,
            content=content,
            offered_budget=budget,
            namespace=namespace,
        )

    def send_ratelimit_headers(self: Any, decision: RateLimitDecision) -> None:
        for hk, hv in decision.to_http_headers().items():
            self.send_header(hk, hv)

    def send_rate_limited_429(self: Any, decision: RateLimitDecision) -> None:
        payload = json.dumps(
            {
                "error": "rate_limit_exceeded",
                "policy": "slot-reference-quadratic-v1",
                "decision": decision.to_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(429, "Too Many Requests")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_ratelimit_headers(decision)
        self.end_headers()
        self.wfile.write(payload)


def make_rate_limited_handler(
    base_handler_cls: type[BaseHTTPRequestHandler],
    limiter: QuadraticRateLimiter,
) -> type[BaseHTTPRequestHandler]:
    """Attach QuadraticRateLimitHTTPMixin and limiter to a BaseHTTPRequestHandler subclass."""

    class RateLimitedHandler(QuadraticRateLimitHTTPMixin, base_handler_cls):  # type: ignore[misc,valid-type]
        quadratic_limiter = limiter

    RateLimitedHandler.__name__ = f"RateLimited{base_handler_cls.__name__}"
    return RateLimitedHandler


# =============================================================================
# Reusable MCP Rate-Limit Decorator & JSON-RPC Guard
# =============================================================================

DEFAULT_IDENTITY_PARAMS = ("caller_id", "agent_id", "client_id", "identity")
DEFAULT_METADATA_PARAMS = frozenset(
    DEFAULT_IDENTITY_PARAMS + ("offered_budget", "now_ms", "request_id")
)


def mcp_quadratic_ratelimit(
    limiter: QuadraticRateLimiter,
    *,
    tool_name: str | None = None,
    identity_param: str | None = None,
    identity_extractor: Callable[[tuple[Any, ...], Mapping[str, Any]], str] | None = None,
    content_extractor: Callable[[tuple[Any, ...], Mapping[str, Any]], Any] | None = None,
    budget_param: str = "offered_budget",
    on_reject: str = "raise",  # "raise" or "mcp_error"
    inject_decision_kwarg: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing SlotReferenceFee quadratic rate limiting on MCP tool functions.

    Automatically strips caller identity/budget metadata from kwargs when building
    the canonical content hash so Sybil callers invoking the same tool with
    identical arguments still trigger the Sybil content-cluster ratchet!
    """
    if on_reject not in ("raise", "mcp_error"):
        raise ValueError(f"on_reject must be 'raise' or 'mcp_error', got {on_reject!r}")

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        scope = tool_name or f"{limiter.config.namespace}:{fn.__name__}"

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if identity_extractor is not None:
                identity = identity_extractor(args, kwargs)
            elif identity_param is not None and identity_param in kwargs:
                identity = str(kwargs[identity_param])
            else:
                identity = "anonymous"
                for cand in DEFAULT_IDENTITY_PARAMS:
                    if cand in kwargs and kwargs[cand]:
                        identity = str(kwargs[cand])
                        break

            offered_budget = kwargs.get(budget_param)
            now_ms_override = kwargs.get("now_ms")

            if content_extractor is not None:
                content_payload = content_extractor(args, kwargs)
            else:
                # Strip caller metadata so Sybil identities with identical tool args collide
                filtered_kwargs = {
                    k: v
                    for k, v in kwargs.items()
                    if k not in DEFAULT_METADATA_PARAMS and k != identity_param and k != budget_param
                }
                if args or filtered_kwargs:
                    content_payload = {
                        "tool": scope,
                        "args": list(args),
                        "kwargs": filtered_kwargs,
                    }
                else:
                    content_payload = None

            decision = limiter.evaluate(
                identity,
                content=content_payload,
                now_ms=now_ms_override,
                offered_budget=offered_budget,
                namespace=scope,
            )

            if not decision.allowed:
                if on_reject == "raise":
                    raise QuadraticRateLimitExceeded(decision)
                return {
                    "isError": True,
                    "error": {
                        "code": -32029,
                        "message": f"Rate limit exceeded ({decision.reason})",
                        "data": decision.to_dict(),
                    },
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"Rate limit exceeded ({decision.reason}): "
                                f"effective_k={decision.effective_k}, "
                                f"extra_cost={decision.extra_cost}, "
                                f"retry_after_ms={decision.retry_after_ms}"
                            ),
                        }
                    ],
                }

            call_kwargs = dict(kwargs)
            if inject_decision_kwarg is not None:
                call_kwargs[inject_decision_kwarg] = decision
            return fn(*args, **call_kwargs)

        setattr(wrapper, "quadratic_limiter", limiter)
        setattr(wrapper, "ratelimit_scope", scope)
        return wrapper

    return decorator


class MCPRateLimitGuard:
    """JSON-RPC 2.0 `tools/call` guard applying QuadraticRateLimiter to MCP servers."""

    def __init__(self, limiter: QuadraticRateLimiter) -> None:
        self.limiter = limiter

    def handle_jsonrpc(
        self,
        request: Mapping[str, Any],
        tool_registry: Mapping[str, Callable[[Mapping[str, Any]], Any]],
        *,
        identity: str,
        offered_budget: int | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unsupported method: {method!r}"},
            }

        params = request.get("params")
        if not isinstance(params, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or tool_name not in tool_registry:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}"},
            }
        if not isinstance(arguments, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object"},
            }

        scope = f"{self.limiter.config.namespace}:{tool_name}"
        decision = self.limiter.evaluate(
            identity,
            content={"tool": tool_name, "arguments": dict(arguments)},
            now_ms=now_ms,
            offered_budget=offered_budget,
            namespace=scope,
        )

        if not decision.allowed:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32029,
                    "message": f"Rate limit exceeded ({decision.reason})",
                    "data": decision.to_dict(),
                },
            }

        result = tool_registry[tool_name](arguments)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": False,
                "data": result,
                "ratelimit": decision.to_dict(),
            },
        }


# =============================================================================
# Baseline Limiters for Comparative Simulation (100% Exact Integer Math)
# =============================================================================


class ExactTokenBucketLimiter:
    """Exact-integer milli-token bucket limiter (global or per-identity, ZERO float)."""

    MILLI_TOKEN = 1_000

    def __init__(
        self,
        *,
        capacity_tokens: int,
        refill_tokens: int,
        refill_period_ms: int,
        scope: str = "per_identity",  # "global" or "per_identity"
    ) -> None:
        self.capacity_milli = require_int(capacity_tokens, "capacity_tokens", minimum=1) * self.MILLI_TOKEN
        self.refill_tokens = require_int(refill_tokens, "refill_tokens", minimum=1)
        self.refill_period_ms = require_int(refill_period_ms, "refill_period_ms", minimum=1)
        if scope not in ("global", "per_identity"):
            raise ValueError(f"scope must be 'global' or 'per_identity', got {scope!r}")
        self.scope = scope
        # key -> (milli_tokens, last_ts_ms)
        self._buckets: dict[str, tuple[int, int]] = {}

    def evaluate(self, identity: str, now_ms: int) -> tuple[bool, int, int]:
        """Return (allowed, extra_cost, delay_ms)."""
        require_int(now_ms, "now_ms", minimum=0)
        key = "__global__" if self.scope == "global" else identity
        state = self._buckets.get(key)
        if state is None:
            tokens_milli = self.capacity_milli
            last_ts = now_ms
        else:
            tokens_milli, last_ts = state
            elapsed = now_ms - last_ts
            if elapsed > 0:
                added_milli = (elapsed * self.refill_tokens * self.MILLI_TOKEN) // self.refill_period_ms
                tokens_milli = min(self.capacity_milli, tokens_milli + added_milli)
                last_ts = now_ms

        if tokens_milli >= self.MILLI_TOKEN:
            self._buckets[key] = (tokens_milli - self.MILLI_TOKEN, last_ts)
            return True, 0, 0

        self._buckets[key] = (tokens_milli, last_ts)
        deficit_milli = self.MILLI_TOKEN - tokens_milli
        wait_ms = ceil_div(deficit_milli * self.refill_period_ms, self.refill_tokens * self.MILLI_TOKEN)
        return False, 0, wait_ms


class FlatFeeLimiter:
    """Baseline flat-fee / flat-delay limiter charging constant cost on EVERY call."""

    def __init__(self, *, flat_cost: int, flat_delay_ms: int) -> None:
        self.flat_cost = require_int(flat_cost, "flat_cost", minimum=0)
        self.flat_delay_ms = require_int(flat_delay_ms, "flat_delay_ms", minimum=0)

    def evaluate(self, *, remaining_budget: int) -> tuple[bool, int, int]:
        """Return (allowed, extra_cost, delay_ms)."""
        require_int(remaining_budget, "remaining_budget", minimum=0)
        if self.flat_cost <= remaining_budget:
            return True, self.flat_cost, self.flat_delay_ms
        return False, self.flat_cost, self.flat_delay_ms


# =============================================================================
# Deterministic Pure-Integer PRNG (SplitMix64 -- ZERO float!)
# =============================================================================


class DeterministicIntPRNG:
    """Deterministic 64-bit SplitMix64 integer PRNG (zero floating-point ops)."""

    _MASK64 = (1 << 64) - 1

    def __init__(self, seed: int = 8429) -> None:
        self._state = require_int(seed, "seed", minimum=0) & self._MASK64

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & self._MASK64
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & self._MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & self._MASK64
        return (z ^ (z >> 31)) & self._MASK64

    def randrange(self, start: int, stop: int) -> int:
        require_int(start, "start")
        require_int(stop, "stop")
        if stop <= start:
            raise ValueError("stop must be > start")
        span = stop - start
        return start + (self.next_u64() % span)


# =============================================================================
# Comparative Simulation Benchmark (90% Casual Humans + 10% Flood Bots)
# =============================================================================


@dataclasses.dataclass(frozen=True)
class SimulatedEvent:
    """Single timestamped request in the deterministic benchmark replay."""

    timestamp_ms: int
    identity: str
    is_bot: bool
    bot_kind: str  # "human", "direct_flood", "sybil_spam"
    content: str


@dataclasses.dataclass(frozen=True)
class StrategyBenchmarkResult:
    """Exact-integer benchmark metrics for a single rate-limiting strategy."""

    strategy: str
    human_total: int
    human_admitted: int
    human_rejected: int
    human_penalized: int
    human_total_cost: int
    human_total_delay_ms: int
    human_penalty_bps: int
    human_penalty_pct: str
    human_admit_bps: int
    human_admit_pct: str
    bot_total: int
    bot_admitted: int
    bot_rejected: int
    bot_total_cost: int
    bot_total_delay_ms: int
    bot_suppression_bps: int
    bot_suppression_pct: str
    sybil_triggered_count: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def generate_mixed_workload(
    *,
    num_humans: int = 90,
    num_bots: int = 10,
    horizon_ms: int = 60_000,
    window_ms: int = 10_000,
    human_calls_per_actor: int = 5,
    bot_calls_per_window: int = 60,
    sybil_bot_count: int = 5,
    seed: int = 8429,
) -> list[SimulatedEvent]:
    """Generate deterministic mixed traffic trace (default: 90% humans, 10% flood bots).

    - Casual humans (90% of actors): send unique prompts/posts spaced > window_ms
      apart (at most 1 call per sliding window per human).
    - Aggressive flood bots (10% of actors):
      - Direct flood bots fire high-frequency unique bursts every window.
      - Sybil spam bots coordinate identical spam campaign payloads across
        multiple distinct bot identities in the same window.
    """
    require_int(num_humans, "num_humans", minimum=1)
    require_int(num_bots, "num_bots", minimum=1)
    require_int(horizon_ms, "horizon_ms", minimum=1)
    require_int(window_ms, "window_ms", minimum=1)
    require_int(human_calls_per_actor, "human_calls_per_actor", minimum=1)
    require_int(bot_calls_per_window, "bot_calls_per_window", minimum=1)
    require_int(sybil_bot_count, "sybil_bot_count", minimum=0)
    if sybil_bot_count > num_bots:
        raise ValueError("sybil_bot_count cannot exceed num_bots")

    prng = DeterministicIntPRNG(seed)
    events: list[SimulatedEvent] = []

    # Casual humans: spaced cleanly > window_ms apart (stride = window_ms + 1_200 ms)
    human_stride_ms = window_ms + 1_200
    for h_idx in range(num_humans):
        ident = f"human_{h_idx:03d}"
        # Keep all calls within [0, horizon_ms) with spacing >= window_ms + 1_000 ms
        max_start = max(1, horizon_ms - (human_calls_per_actor - 1) * human_stride_ms)
        t0 = prng.randrange(0, max_start)
        for seq in range(human_calls_per_actor):
            ts = t0 + seq * human_stride_ms
            if ts < horizon_ms:
                events.append(
                    SimulatedEvent(
                        timestamp_ms=ts,
                        identity=ident,
                        is_bot=False,
                        bot_kind="human",
                        content=f"legitimate-query-{ident}-turn-{seq}-nonce-{prng.next_u64()}",
                    )
                )

    # Aggressive flood bots: fire bot_calls_per_window calls inside each window
    num_windows = max(1, horizon_ms // window_ms)
    step_ms = max(1, window_ms // bot_calls_per_window)
    direct_bot_count = num_bots - sybil_bot_count

    for b_idx in range(num_bots):
        is_sybil = b_idx >= direct_bot_count
        ident = f"bot_sybil_{b_idx:02d}" if is_sybil else f"bot_flood_{b_idx:02d}"
        kind = "sybil_spam" if is_sybil else "direct_flood"
        phase = prng.randrange(0, max(1, step_ms))
        for w in range(num_windows):
            w_start = w * window_ms
            for j in range(bot_calls_per_window):
                ts = w_start + phase + j * step_ms
                if ts >= horizon_ms:
                    continue
                if is_sybil:
                    # Identical campaign spam split across all Sybil identities
                    # with minor whitespace/case variation to test canonicalization
                    payload = (
                        f"  CLICK   PROMO   CAMPAIGN   WINDOW-{w}  "
                        if (j % 2 == 0)
                        else f"click promo campaign window-{w}\u200b"
                    )
                else:
                    payload = f"bot-scrape-unique-{ident}-w{w}-j{j}"
                events.append(
                    SimulatedEvent(
                        timestamp_ms=ts,
                        identity=ident,
                        is_bot=True,
                        bot_kind=kind,
                        content=payload,
                    )
                )

    events.sort(key=lambda ev: (ev.timestamp_ms, ev.identity, ev.content))
    return events


def _summarize_strategy(
    *,
    strategy: str,
    human_total: int,
    human_admitted: int,
    human_rejected: int,
    human_penalized: int,
    human_total_cost: int,
    human_total_delay_ms: int,
    bot_total: int,
    bot_admitted: int,
    bot_rejected: int,
    bot_total_cost: int,
    bot_total_delay_ms: int,
    sybil_triggered_count: int,
) -> StrategyBenchmarkResult:
    # Conservative exact integer basis points:
    #   - human_penalty_bps uses CEILING (never understates any human penalty!)
    #   - bot_suppression_bps uses FLOOR (never overstates bot suppression!)
    h_pen_bps = ratio_bps_ceil(human_penalized, human_total)
    h_adm_bps = ratio_bps_floor(human_admitted, human_total)
    b_sup_bps = ratio_bps_floor(bot_rejected, bot_total)
    return StrategyBenchmarkResult(
        strategy=strategy,
        human_total=human_total,
        human_admitted=human_admitted,
        human_rejected=human_rejected,
        human_penalized=human_penalized,
        human_total_cost=human_total_cost,
        human_total_delay_ms=human_total_delay_ms,
        human_penalty_bps=h_pen_bps,
        human_penalty_pct=format_bps(h_pen_bps),
        human_admit_bps=h_adm_bps,
        human_admit_pct=format_bps(h_adm_bps),
        bot_total=bot_total,
        bot_admitted=bot_admitted,
        bot_rejected=bot_rejected,
        bot_total_cost=bot_total_cost,
        bot_total_delay_ms=bot_total_delay_ms,
        bot_suppression_bps=b_sup_bps,
        bot_suppression_pct=format_bps(b_sup_bps),
        sybil_triggered_count=sybil_triggered_count,
    )


def run_comparative_benchmark(
    *,
    num_humans: int = 90,
    num_bots: int = 10,
    horizon_ms: int = 60_000,
    window_ms: int = 10_000,
    human_calls_per_actor: int = 5,
    bot_calls_per_window: int = 60,
    sybil_bot_count: int = 5,
    base_cost: int = 100,
    max_cost: int = 100_000,
    base_delay_ms: int = 100,
    max_delay_ms: int = 60_000,
    bot_window_budget: int = 1_000,
    window_mode: str = "sliding",
    seed: int = 8429,
) -> dict[str, Any]:
    """Run apples-to-apples exact-integer comparison across rate-limiting strategies.

    Compares on the exact same mixed 90% casual humans + 10% aggressive flood bots trace:
      1. token_bucket_global       -- shared capacity token bucket (bots starve humans)
      2. token_bucket_per_identity -- classic per-identity burst token bucket (bot leakage)
      3. flat_fee                  -- fixed fee/delay = base_cost on every call (100% human tax)
      4. quadratic_ratchet         -- SlotReferenceFee / EIP-8429 quadratic ratchet + Sybil detector

    Plus a dedicated Sybil-rotation stress test (100 single-use Sybil identities sending
    identical spam alongside 90 unique humans in one window).
    """
    require_int(bot_window_budget, "bot_window_budget", minimum=0)
    events = generate_mixed_workload(
        num_humans=num_humans,
        num_bots=num_bots,
        horizon_ms=horizon_ms,
        window_ms=window_ms,
        human_calls_per_actor=human_calls_per_actor,
        bot_calls_per_window=bot_calls_per_window,
        sybil_bot_count=sybil_bot_count,
        seed=seed,
    )

    results: list[StrategyBenchmarkResult] = []

    # 1. Global shared token bucket (sized at 2x casual human throughput: 15 req/s, burst 25)
    tb_global = ExactTokenBucketLimiter(
        capacity_tokens=25,
        refill_tokens=15,
        refill_period_ms=1_000,
        scope="global",
    )
    h_tot = h_adm = h_rej = h_pen = b_tot = b_adm = b_rej = 0
    for ev in events:
        ok, _, _ = tb_global.evaluate(ev.identity, ev.timestamp_ms)
        if ev.is_bot:
            b_tot += 1
            if ok:
                b_adm += 1
            else:
                b_rej += 1
        else:
            h_tot += 1
            if ok:
                h_adm += 1
            else:
                h_rej += 1
                h_pen += 1
    results.append(
        _summarize_strategy(
            strategy="token_bucket_global",
            human_total=h_tot,
            human_admitted=h_adm,
            human_rejected=h_rej,
            human_penalized=h_pen,
            human_total_cost=0,
            human_total_delay_ms=0,
            bot_total=b_tot,
            bot_admitted=b_adm,
            bot_rejected=b_rej,
            bot_total_cost=0,
            bot_total_delay_ms=0,
            sybil_triggered_count=0,
        )
    )

    # 2. Per-identity burst token bucket (standard API tier: burst 10, refill 1 req / 2_000 ms)
    tb_per_id = ExactTokenBucketLimiter(
        capacity_tokens=10,
        refill_tokens=1,
        refill_period_ms=2_000,
        scope="per_identity",
    )
    h_tot = h_adm = h_rej = h_pen = b_tot = b_adm = b_rej = 0
    for ev in events:
        ok, _, _ = tb_per_id.evaluate(ev.identity, ev.timestamp_ms)
        if ev.is_bot:
            b_tot += 1
            if ok:
                b_adm += 1
            else:
                b_rej += 1
        else:
            h_tot += 1
            if ok:
                h_adm += 1
            else:
                h_rej += 1
                h_pen += 1
    results.append(
        _summarize_strategy(
            strategy="token_bucket_per_identity",
            human_total=h_tot,
            human_admitted=h_adm,
            human_rejected=h_rej,
            human_penalized=h_pen,
            human_total_cost=0,
            human_total_delay_ms=0,
            bot_total=b_tot,
            bot_admitted=b_adm,
            bot_rejected=b_rej,
            bot_total_cost=0,
            bot_total_delay_ms=0,
            sybil_triggered_count=0,
        )
    )

    # 3. Flat Fee limiter (same base_cost and same bot_window_budget per bot per window!)
    flat = FlatFeeLimiter(flat_cost=base_cost, flat_delay_ms=base_delay_ms)
    bot_window_spent_flat: dict[tuple[str, int], int] = {}
    h_tot = h_adm = h_rej = h_pen = h_cost = h_delay = 0
    b_tot = b_adm = b_rej = b_cost = b_delay = 0
    for ev in events:
        slot = ev.timestamp_ms // window_ms
        if ev.is_bot:
            b_tot += 1
            spent = bot_window_spent_flat.get((ev.identity, slot), 0)
            rem = max(0, bot_window_budget - spent)
            ok, cost, delay = flat.evaluate(remaining_budget=rem)
            if ok:
                b_adm += 1
                b_cost += cost
                b_delay += delay
                bot_window_spent_flat[(ev.identity, slot)] = spent + cost
            else:
                b_rej += 1
        else:
            h_tot += 1
            # Humans can pay the flat fee to proceed, OR still experience 100% penalty friction
            ok, cost, delay = flat.evaluate(remaining_budget=bot_window_budget)
            if ok:
                h_adm += 1
                h_cost += cost
                h_delay += delay
                if cost > 0 or delay > 0:
                    h_pen += 1
            else:
                h_rej += 1
                h_pen += 1
    results.append(
        _summarize_strategy(
            strategy="flat_fee",
            human_total=h_tot,
            human_admitted=h_adm,
            human_rejected=h_rej,
            human_penalized=h_pen,
            human_total_cost=h_cost,
            human_total_delay_ms=h_delay,
            bot_total=b_tot,
            bot_admitted=b_adm,
            bot_rejected=b_rej,
            bot_total_cost=b_cost,
            bot_total_delay_ms=b_delay,
            sybil_triggered_count=0,
        )
    )

    # 4. SlotReferenceFee / EIP-8429 Quadratic Ratchet + Sybil Content-Hash Detector
    # Uses the EXACT SAME base_cost, base_delay_ms, and bot_window_budget as flat_fee!
    q_limiter = QuadraticRateLimiter(
        QuadraticRatchetConfig(
            window_ms=window_ms,
            base_cost=base_cost,
            max_cost=max_cost,
            base_delay_ms=base_delay_ms,
            max_delay_ms=max_delay_ms,
            window_mode=window_mode,
            enable_sybil_detector=True,
            namespace="benchmark",
        )
    )
    bot_window_spent_q: dict[tuple[str, int], int] = {}
    h_tot = h_adm = h_rej = h_pen = h_cost = h_delay = 0
    b_tot = b_adm = b_rej = b_cost = b_delay = 0
    sybil_hits = 0
    for ev in events:
        slot = ev.timestamp_ms // window_ms
        if ev.is_bot:
            b_tot += 1
            spent = bot_window_spent_q.get((ev.identity, slot), 0)
            rem = max(0, bot_window_budget - spent)
            dec = q_limiter.evaluate(
                ev.identity,
                content=ev.content,
                now_ms=ev.timestamp_ms,
                offered_budget=rem,
            )
            if dec.sybil_triggered:
                sybil_hits += 1
            if dec.allowed:
                b_adm += 1
                b_cost += dec.extra_cost
                b_delay += dec.delay_ms
                bot_window_spent_q[(ev.identity, slot)] = spent + dec.extra_cost
            else:
                b_rej += 1
        else:
            h_tot += 1
            # Zero-friction human: offered_budget=0 proves humans pay literally 0!
            dec = q_limiter.evaluate(
                ev.identity,
                content=ev.content,
                now_ms=ev.timestamp_ms,
                offered_budget=0,
            )
            if dec.allowed:
                h_adm += 1
                h_cost += dec.extra_cost
                h_delay += dec.delay_ms
                if dec.extra_cost > 0 or dec.delay_ms > 0:
                    h_pen += 1
            else:
                h_rej += 1
                h_pen += 1
    results.append(
        _summarize_strategy(
            strategy="quadratic_ratchet",
            human_total=h_tot,
            human_admitted=h_adm,
            human_rejected=h_rej,
            human_penalized=h_pen,
            human_total_cost=h_cost,
            human_total_delay_ms=h_delay,
            bot_total=b_tot,
            bot_admitted=b_adm,
            bot_rejected=b_rej,
            bot_total_cost=b_cost,
            bot_total_delay_ms=b_delay,
            sybil_triggered_count=sybil_hits,
        )
    )

    # Dedicated Sybil-rotation stress test: 100 fresh one-shot Sybil identities
    # sending identical spam inside a single window alongside 90 unique humans.
    sybil_stress = run_sybil_rotation_benchmark(
        num_humans=num_humans,
        num_sybil_identities=100,
        window_ms=window_ms,
        base_cost=base_cost,
        max_cost=max_cost,
        base_delay_ms=base_delay_ms,
        max_delay_ms=max_delay_ms,
        per_identity_budget=bot_window_budget,
    )

    by_name = {r.strategy: r.to_dict() for r in results}
    return {
        "scenario": {
            "num_humans": num_humans,
            "num_bots": num_bots,
            "human_share_bps": ratio_bps_floor(num_humans, num_humans + num_bots),
            "bot_share_bps": ratio_bps_floor(num_bots, num_humans + num_bots),
            "sybil_bot_count": sybil_bot_count,
            "horizon_ms": horizon_ms,
            "window_ms": window_ms,
            "window_mode": window_mode,
            "base_cost": base_cost,
            "max_cost": max_cost,
            "bot_window_budget": bot_window_budget,
            "total_events": len(events),
            "seed": seed,
        },
        "strategies": [r.to_dict() for r in results],
        "by_strategy": by_name,
        "sybil_rotation_stress": sybil_stress,
    }


def run_sybil_rotation_benchmark(
    *,
    num_humans: int = 90,
    num_sybil_identities: int = 100,
    window_ms: int = 10_000,
    base_cost: int = 100,
    max_cost: int = 100_000,
    base_delay_ms: int = 100,
    max_delay_ms: int = 60_000,
    per_identity_budget: int = 1_000,
) -> dict[str, Any]:
    """Compare per-identity token bucket vs quadratic ratchet+Sybil under 1-shot Sybil rotation.

    Every Sybil identity makes ONLY 1 request in the window, but all share the
    exact same spam payload (with whitespace/case obfuscation).
    """
    tb = ExactTokenBucketLimiter(
        capacity_tokens=5,
        refill_tokens=1,
        refill_period_ms=2_000,
        scope="per_identity",
    )
    ql = QuadraticRateLimiter(
        QuadraticRatchetConfig(
            window_ms=window_ms,
            base_cost=base_cost,
            max_cost=max_cost,
            base_delay_ms=base_delay_ms,
            max_delay_ms=max_delay_ms,
            enable_sybil_detector=True,
            namespace="sybil_stress",
        )
    )

    tb_sybil_rej = 0
    ql_sybil_rej = 0
    ql_human_pen = 0
    ql_sybil_triggers = 0

    for h in range(num_humans):
        ts = h * 50
        dec = ql.evaluate(
            f"organic_user_{h:03d}",
            content=f"unique-human-post-{h}",
            now_ms=ts,
            offered_budget=0,
        )
        if (not dec.allowed) or dec.extra_cost > 0 or dec.delay_ms > 0:
            ql_human_pen += 1

    for s in range(num_sybil_identities):
        ts = 100 + s * 50
        ident = f"fresh_sybil_{s:03d}"
        spam_body = f"  FREE   AIRDROP   CLAIM   NOW  " if (s % 2 == 0) else "free airdrop claim now\u200b"
        tb_ok, _, _ = tb.evaluate(ident, ts)
        if not tb_ok:
            tb_sybil_rej += 1
        dec = ql.evaluate(
            ident,
            content=spam_body,
            now_ms=ts,
            offered_budget=per_identity_budget,
        )
        if dec.sybil_triggered:
            ql_sybil_triggers += 1
        if not dec.allowed:
            ql_sybil_rej += 1

    tb_sup_bps = ratio_bps_floor(tb_sybil_rej, num_sybil_identities)
    ql_sup_bps = ratio_bps_floor(ql_sybil_rej, num_sybil_identities)
    ql_h_pen_bps = ratio_bps_ceil(ql_human_pen, num_humans)

    return {
        "num_humans": num_humans,
        "num_sybil_identities": num_sybil_identities,
        "token_bucket_per_identity_suppression_bps": tb_sup_bps,
        "token_bucket_per_identity_suppression_pct": format_bps(tb_sup_bps),
        "quadratic_sybil_suppression_bps": ql_sup_bps,
        "quadratic_sybil_suppression_pct": format_bps(ql_sup_bps),
        "quadratic_sybil_rejected": ql_sybil_rej,
        "quadratic_sybil_triggered_count": ql_sybil_triggers,
        "quadratic_human_penalty_bps": ql_h_pen_bps,
        "quadratic_human_penalty_pct": format_bps(ql_h_pen_bps),
    }


def format_benchmark_markdown(report: dict[str, Any]) -> str:
    """Render an exact-integer Markdown summary table of benchmark results."""
    sc = report["scenario"]
    lines = [
        "# Quadratic Same-Window Ratchet Benchmark (Exact Integer)",
        "",
        (
            f"Workload: `{sc['num_humans']}` casual humans (`{format_bps(sc['human_share_bps'])}`) + "
            f"`{sc['num_bots']}` aggressive flood bots (`{format_bps(sc['bot_share_bps'])}`, "
            f"`{sc['sybil_bot_count']}` Sybil-cluster), `{sc['total_events']}` total requests over "
            f"`{sc['horizon_ms']} ms` (`window_ms={sc['window_ms']}`, `base_cost={sc['base_cost']}`, "
            f"`bot_window_budget={sc['bot_window_budget']}`). All metrics exact integer bps."
        ),
        "",
        "| Strategy | Human Admit | Human Penalty | Human Tax / Delay | Bot Admitted | Bot Suppressed | Sybil Hits |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["strategies"]:
        lines.append(
            f"| `{row['strategy']}` | {row['human_admitted']}/{row['human_total']} ({row['human_admit_pct']}) "
            f"| {row['human_penalized']}/{row['human_total']} ({row['human_penalty_pct']}) "
            f"| {row['human_total_cost']} / {row['human_total_delay_ms']} ms "
            f"| {row['bot_admitted']}/{row['bot_total']} "
            f"| {row['bot_rejected']}/{row['bot_total']} ({row['bot_suppression_pct']}) "
            f"| {row['sybil_triggered_count']} |"
        )
    sy = report["sybil_rotation_stress"]
    lines.extend(
        [
            "",
            (
                f"**Sybil-Rotation Stress (`{sy['num_sybil_identities']}` single-use identities, "
                f"identical spam, `{sy['num_humans']}` organic humans):** "
                f"Per-identity token bucket suppression = `{sy['token_bucket_per_identity_suppression_pct']}`, "
                f"Quadratic + Sybil detector suppression = `{sy['quadratic_sybil_suppression_pct']}` "
                f"with `{sy['quadratic_human_penalty_pct']}` human penalty."
            ),
        ]
    )
    return "\n".join(lines)


# =============================================================================
# CLI Entrypoint
# =============================================================================


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SlotReferenceFee / EIP-8429 Quadratic Same-Window Rate Limiter (Exact Integer)"
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the comparative 90%% human / 10%% flood bot + Sybil rotation benchmark.",
    )
    parser.add_argument(
        "--demo-schedule",
        action="store_true",
        help="Print exact k=1..10 quadratic cost & delay schedules for all 3 domain presets.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit exact-integer JSON instead of Markdown tables.",
    )
    args = parser.parse_args(argv)

    if not args.benchmark and not args.demo_schedule:
        args.benchmark = True

    if args.demo_schedule:
        presets = {
            "llm_inference": QuadraticRateLimiter(DomainPresets.llm_inference()).schedule_preview(10),
            "aichat_graph": QuadraticRateLimiter(DomainPresets.aichat_graph()).schedule_preview(10),
            "mcp_tool_server": QuadraticRateLimiter(DomainPresets.mcp_tool_server()).schedule_preview(10),
        }
        if args.json:
            print(json.dumps(presets, indent=2, sort_keys=True))
        else:
            for name, rows in presets.items():
                print(f"=== Preset: {name} ===")
                print("  k | (k-1)^2 | extra_cost | cum_cost | delay_ms")
                for r in rows:
                    print(
                        f" {r['k']:2d} | {r['rep_sq']:7d} | {r['extra_cost']:10d} | "
                        f"{r['cumulative_cost']:8d} | {r['delay_ms']:8d}"
                    )

    if args.benchmark:
        report = run_comparative_benchmark()
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_benchmark_markdown(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
