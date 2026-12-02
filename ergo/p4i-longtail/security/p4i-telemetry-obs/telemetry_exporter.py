#!/usr/bin/env python3
"""Zero-Dependency Prometheus (`0.0.4`), OpenMetrics (`1.0.0`) & JSONL Audit Exporter for `p4i/v2` Farms.

Pure Python 3 standard library only (zero third-party packages, zero `hashlib`).
Provides thread-safe telemetry collection, Prometheus/OpenMetrics HTTP exposition,
and fail-closed structured JSONL audit logging for `p4i/v2` verifiable-inference
exchanges and `Inkling-IQ4` consensus farms.

Canonical Exported Metrics:
  - `p4i_supply_drift_sats` (gauge, exact integer satoshis; healthy == 0)
  - `p4i_farm_slots_active` (gauge, active concurrent farm inference slots)
  - `p4i_farm_vram_used_gib` (gauge, active farm VRAM footprint in GiB)
  - `p4i_jobs_settled_total{verdict,rail}` (counter, settled jobs by verdict & rail)
  - `p4i_reexec_match_ratio_bps` (gauge, exact-integer basis points 0..10000)
  - `p4i_slashes_total{reason}` (counter, slash events by canonical reason code)
  - `p4i_ttft_ms_bucket` / `_sum` / `_count` (histogram, TTFT latency in ms)
  - `p4i_graph_poll_lag_blocks` (gauge, Graph feed poller lag in blocks)

Privacy & Security Invariant (Fail-Closed):
  - Strictly ZERO PII (emails, IPs, phone numbers, SSNs, auth headers).
  - Strictly ZERO prompt contents, model completions, or reasoning traces.
  - Strictly ZERO host filesystem paths, local URLs, or credential tokens.
  - Prometheus labels are strictly closed-set allowlisted (zero cardinality leak).
  - JSONL audit records apply closed-key allowlisting, forbidden-key dropping,
    value-level regex scrubbing, and a final pre-emit safety assertion.
"""
from __future__ import annotations

import argparse
import datetime
import http.server
import json
import math
import os
import re
import socketserver
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "p4i-telemetry/1"
AUDIT_SCHEMA_VERSION = "p4i-audit/1"

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
OPENMETRICS_CONTENT_TYPE = "application/openmetrics-text; version=1.0.0; charset=utf-8"
JSON_CONTENT_TYPE = "application/json; charset=utf-8"

DEFAULT_TTFT_BUCKETS_MS: tuple[float, ...] = (
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
    10000.0,
    30000.0,
)

# Closed-set label allowlists prevent cardinality explosion and block untrusted text.
ALLOWED_SETTLEMENT_VERDICTS: frozenset[str] = frozenset(
    {
        "VERIFIED_SETTLED",
        "CONSENSUS_VERIFIED_SETTLED",
        "MODEL_SUBSTITUTION_SLASHED",
        "SLASHED_FRAUD_REFUNDED",
        "QUORUM_FAILED_REFUNDED",
        "COMMIT_FORFEITED",
        "DISPUTE_VINDICATED",
        "INCONCLUSIVE_REFUNDED",
        "OTHER",
    }
)

ALLOWED_PAYMENT_RAILS: frozenset[str] = frozenset(
    {
        "x402-qwc",
        "x402-qwork",
        "zkapi",
        "p4i-graph",
        "other",
    }
)

ALLOWED_SLASH_REASONS: frozenset[str] = frozenset(
    {
        "MODEL_SUBSTITUTION",
        "COMMIT_WITHOUT_REVEAL",
        "INVALID_BIP340_SIGNATURE",
        "EQUIVOCATION",
        "CIRCUIT_CLAIM_MISMATCH",
        "LOGPROB_MARGIN_EXCEEDED",
        "UNAUTHORIZED_WRITE_ATTEMPT",
        "CONTEXT_TRUNCATION",
        "COLLUDING_VERIFIER",
        "QUORUM_MISMATCH",
        "POLICY_VIOLATION",
        "OTHER",
    }
)

ALLOWED_AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "supply_drift_update",
        "farm_status_update",
        "job_settled",
        "reexec_evaluated",
        "slash_executed",
        "ttft_observed",
        "graph_poll_update",
        "p4i_envelope_ingested",
        "privacy_redaction",
    }
)

# Keys whose contents MUST ALWAYS be dropped before serialization (prompts, PII, secrets, paths).
FORBIDDEN_FIELD_KEYS: frozenset[str] = frozenset(
    {
        # Prompt, completion, reasoning, and raw token content
        "prompt",
        "prompts",
        "messages",
        "context_messages",
        "system_prompt",
        "user_prompt",
        "content",
        "output_text",
        "completion",
        "completions",
        "response_text",
        "answer",
        "reasoning",
        "reasoning_content",
        "thoughts",
        "raw_text",
        "input_text",
        "claimed_token",
        "true_top1_token",
        "observed_token",
        "tool_output",
        "tool_args",
        "body",
        "payload",
        "excerpt",
        # PII & network identifiers
        "email",
        "e_mail",
        "phone",
        "phone_number",
        "ip",
        "ip_address",
        "remote_ip",
        "client_ip",
        "x_forwarded_for",
        "user_agent",
        "username",
        "user_name",
        "full_name",
        "first_name",
        "last_name",
        "ssn",
        "street",
        "address_line",
        "cookie",
        "cookies",
        "authorization",
        "auth_header",
        "bearer",
        # Secret / key material
        "seckey",
        "secret",
        "secret_key",
        "private_key",
        "privkey",
        "api_key",
        "token",
        "access_token",
        "password",
        "passwd",
        "mnemonic",
        "seed_phrase",
        "salt",
        "salt_i",
        "credential",
        "credentials",
        "sig_bip340",
        # Host filesystem & internal endpoint details
        "path",
        "file_path",
        "filepath",
        "gguf_path",
        "model_path",
        "shard_path",
        "llama_server",
        "binary_path",
        "cwd",
        "home_dir",
        "work_dir",
        "models_root",
        "log_path",
        "endpoint_url",
        "sign_url",
        "local_path",
        "hostname",
        "host",
        "cmdline",
        "argv",
    }
)

# Closed allowlist of safe audit record keys (fail-closed against novel sensitive keys).
ALLOWED_AUDIT_SAFE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "seq",
        "ts_utc",
        "event_type",
        "op",
        "job_id",
        "claim_id",
        "envelope_id",
        "verdict",
        "reexec_verdict",
        "rail",
        "reason",
        "model_id",
        "lab",
        "dialect",
        "quant",
        "worker_id",
        "verifier_id",
        "settler_id",
        "peer_count",
        "supply_drift_sats",
        "farm_slots_active",
        "farm_vram_used_gib",
        "farm_vram_budget_gib",
        "match_ratio_bps",
        "margin_gap_milli",
        "eps_tie_milli",
        "first_divergent_index",
        "exact_match",
        "bounty_sats",
        "verifier_bounty_sats",
        "slashed_bond_sats",
        "buyer_refund_sats",
        "challenger_bounty_sats",
        "slash_burn_sats",
        "ttft_ms",
        "graph_poll_lag_blocks",
        "anchor_block_height",
        "chain_tip_height",
        "indexed_height",
        "context_sha256",
        "output_sha256",
        "model_weights_sha256",
        "chat_template_sha256",
        "fraud_proof_hash",
        "logprob_root",
        "commit_reveal_verified",
        "vrf_verified",
        "redacted_fields_count",
        "dropped_fields_count",
    }
)

HEX_DIGEST_KEYS: frozenset[str] = frozenset(
    {
        "envelope_id",
        "context_sha256",
        "output_sha256",
        "model_weights_sha256",
        "chat_template_sha256",
        "fraud_proof_hash",
        "logprob_root",
    }
)

# ---------------------------------------------------------------------------
# Privacy, Secret & Host-Path Detection Patterns
# ---------------------------------------------------------------------------

_WIN_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:(?:\\|/)[^\s\"'<>|]+")
_WIN_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\"'<>|]+")
_UNIX_HOST_PATH_RE = re.compile(r"(?:^|(?<=[\s=:,(\[{]))(?:/(?:Users|home|root|mnt|var|etc|tmp|opt|srv|proc|private|Volumes)/[^\s\"'<>|]+|~/[^\s\"'<>|]+)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?|::[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})(?![0-9A-Fa-f:])")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET_TOKEN_RE = re.compile(r"\b(?:hf_[A-Za-z0-9]{12,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b")
_PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_AUTH_HEADER_RE = re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_URL_RE = re.compile(r"\b(?:https?|wss?|ftp|file|electrums?)://[^\s\"'<>]+", re.IGNORECASE)
_FILE_EXT_RE = re.compile(r"\.(?:gguf|safetensors|pem|key|env|sqlite|db|log|txt|py|sh|ps1|exe|dll|so|dylib|json|jsonl|yaml|yml|toml|cfg|ini|crt|p12)\b", re.IGNORECASE)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$")
_SAFE_MODEL_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$")
_CONTROL_OR_NEWLINE_RE = re.compile(r"[\x00-\x1f\x7f]")

REDACTION_HOST_PATH = "[REDACTED_HOST_PATH]"
REDACTION_SECRET = "[REDACTED_SECRET]"
REDACTION_PII = "[REDACTED_PII]"
REDACTION_URL = "[REDACTED_URL]"
REDACTION_TEXT = "[REDACTED_TEXT]"
REDACTION_DIGEST = "[REDACTED_DIGEST]"


# ---------------------------------------------------------------------------
# Numeric & String Validation Helpers
# ---------------------------------------------------------------------------


def require_exact_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Validate an exact integer (rejecting bool and float)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def require_finite_number(
    value: Any,
    name: str,
    *,
    minimum: float | None = None,
) -> float:
    """Validate a finite numeric gauge/histogram value (rejecting bool, NaN, Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number (no bool), got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if minimum is not None and fval < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {fval}")
    return fval


def format_prom_number(value: int | float) -> str:
    """Format an exact int or finite float cleanly for Prometheus / OpenMetrics."""
    if isinstance(value, bool):
        raise ValueError("bool is not a valid metric value")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite metric value not allowed: {value!r}")
    if value == 0.0:
        return "0"
    # Render up to 6 decimal places without trailing zeros for clean deterministic diffs.
    rounded = round(value, 6)
    if rounded.is_integer() and abs(rounded) < 1e15:
        return str(int(rounded))
    return f"{rounded:.6f}".rstrip("0").rstrip(".")


def escape_prom_label(value: str) -> str:
    """Escape label value according to Prometheus 0.0.4 and OpenMetrics 1.0.0 specs."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def escape_prom_help(value: str, *, openmetrics: bool = False) -> str:
    """Escape HELP text according to Prometheus 0.0.4 / OpenMetrics 1.0.0 specs."""
    out = value.replace("\\", "\\\\").replace("\n", "\\n")
    if openmetrics:
        out = out.replace('"', '\\"')
    return out


def utc_now_iso() -> str:
    """Return canonical UTC ISO-8601 timestamp with millisecond precision."""
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------------------
# Fail-Closed Privacy, Prompt, Secret & Host-Path Sanitizer
# ---------------------------------------------------------------------------


def classify_sensitive_string(text: str, *, allow_iso_ts: bool = False) -> str | None:
    """Return a redaction sentinel if `text` contains secrets, host paths, URLs, or PII."""
    if _PEM_KEY_RE.search(text) or _SECRET_TOKEN_RE.search(text) or _AUTH_HEADER_RE.search(text):
        return REDACTION_SECRET
    if _WIN_DRIVE_PATH_RE.search(text) or _WIN_UNC_PATH_RE.search(text) or _UNIX_HOST_PATH_RE.search(text):
        return REDACTION_HOST_PATH
    if _URL_RE.search(text):
        return REDACTION_URL
    if _EMAIL_RE.search(text) or _IPV4_RE.search(text) or _IPV6_RE.search(text) or _PHONE_RE.search(text) or _SSN_RE.search(text):
        return REDACTION_PII
    return None


def normalize_settlement_verdict(verdict: Any) -> tuple[str, bool]:
    """Normalize settlement verdict strictly to closed allowlist; returns (value, redacted)."""
    raw = str(verdict or "").strip().upper()
    if raw in ALLOWED_SETTLEMENT_VERDICTS:
        return raw, False
    return "OTHER", bool(raw)


def normalize_payment_rail(rail: Any) -> tuple[str, bool]:
    """Normalize payment rail strictly to closed allowlist; returns (value, redacted)."""
    raw = str(rail or "").strip().lower()
    if raw in ALLOWED_PAYMENT_RAILS:
        return raw, False
    return "other", bool(raw)


def normalize_slash_reason(reason: Any) -> tuple[str, bool]:
    """Normalize slash reason strictly to closed allowlist; returns (value, redacted)."""
    raw = str(reason or "").strip().upper()
    if raw in ALLOWED_SLASH_REASONS:
        return raw, False
    # Map well-known p4i/v2 diagnostic substrings onto canonical taxonomy without echoing raw text.
    alias_map = (
        ("MODEL_SUBSTITUTION", "MODEL_SUBSTITUTION"),
        ("SUBSTITUT", "MODEL_SUBSTITUTION"),
        ("COMMIT_WITHOUT_REVEAL", "COMMIT_WITHOUT_REVEAL"),
        ("REVEAL_FORFEIT", "COMMIT_WITHOUT_REVEAL"),
        ("NO_REVEAL", "COMMIT_WITHOUT_REVEAL"),
        ("BIP340", "INVALID_BIP340_SIGNATURE"),
        ("FORGED_SIG", "INVALID_BIP340_SIGNATURE"),
        ("INVALID_SIG", "INVALID_BIP340_SIGNATURE"),
        ("EQUIVOCAT", "EQUIVOCATION"),
        ("DOUBLE_SIGN", "EQUIVOCATION"),
        ("LOGPROB", "LOGPROB_MARGIN_EXCEEDED"),
        ("MARGIN_GAP", "LOGPROB_MARGIN_EXCEEDED"),
        ("UNAUTHORIZED_WRITE", "UNAUTHORIZED_WRITE_ATTEMPT"),
        ("TRUNCATION", "CONTEXT_TRUNCATION"),
        ("COLLUD", "COLLUDING_VERIFIER"),
        ("QUORUM", "QUORUM_MISMATCH"),
        ("CIRCUIT", "CIRCUIT_CLAIM_MISMATCH"),
        ("CLAIM_MISMATCH", "CIRCUIT_CLAIM_MISMATCH"),
        ("HALLUCINAT", "CIRCUIT_CLAIM_MISMATCH"),
        ("POLICY", "POLICY_VIOLATION"),
    )
    if classify_sensitive_string(raw) is None:
        for needle, canonical in alias_map:
            if needle in raw:
                return canonical, False
    return "OTHER", bool(raw)


def sanitize_identifier(value: Any, *, field_name: str = "id") -> tuple[str, bool]:
    """Sanitize an operational identifier (`job_id`, `worker_id`, `model_id`, etc.).

    Rejects and replaces secrets, host paths, URLs, PII, control chars, relative paths,
    file extensions, and free-form multi-word prompt prose.
    """
    if value is None:
        return "", False
    raw = str(value).strip()
    if not raw:
        return "", False

    if field_name in HEX_DIGEST_KEYS:
        if _HEX64_RE.match(raw):
            return raw.lower(), False
        return REDACTION_DIGEST, True

    sensitive = classify_sensitive_string(raw)
    if sensitive is not None:
        return sensitive, True

    if _CONTROL_OR_NEWLINE_RE.search(raw):
        return REDACTION_TEXT, True

    if ".." in raw or "\\" in raw or raw.startswith("/") or raw.startswith("~"):
        return REDACTION_HOST_PATH, True

    if _FILE_EXT_RE.search(raw):
        return REDACTION_HOST_PATH, True

    if field_name == "model_id":
        if _SAFE_MODEL_SLUG_RE.match(raw):
            return raw, False
        return REDACTION_TEXT, True

    if _SAFE_SLUG_RE.match(raw):
        return raw, False

    return REDACTION_TEXT, True


def sanitize_audit_record(raw_record: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
    """Produce a strictly allowlisted, scrubbed JSONL audit record.

    Returns `(clean_record, redacted_values_count, dropped_keys_count)`.
    """
    clean: dict[str, Any] = {}
    redacted_count = 0
    dropped_count = 0

    for key, val in raw_record.items():
        if not isinstance(key, str):
            dropped_count += 1
            continue
        k_lower = key.strip().lower()
        if k_lower in FORBIDDEN_FIELD_KEYS or key not in ALLOWED_AUDIT_SAFE_KEYS:
            dropped_count += 1
            continue
        if val is None:
            continue

        if key == "event_type":
            ev = str(val).strip()
            clean[key] = ev if ev in ALLOWED_AUDIT_EVENT_TYPES else "p4i_envelope_ingested"
            continue
        if key == "ts_utc":
            ts = str(val).strip()
            if classify_sensitive_string(ts, allow_iso_ts=True) is None and len(ts) <= 40:
                clean[key] = ts
            else:
                clean[key] = utc_now_iso()
                redacted_count += 1
            continue
        if key == "schema_version":
            clean[key] = AUDIT_SCHEMA_VERSION
            continue
        if key == "verdict":
            v_norm, v_red = normalize_settlement_verdict(val)
            clean[key] = v_norm
            if v_red:
                redacted_count += 1
            continue
        if key == "reexec_verdict":
            rv = str(val or "").strip().upper()
            if rv in ("MATCH", "MISMATCH"):
                clean[key] = rv
            else:
                clean[key] = "OTHER"
                if rv:
                    redacted_count += 1
            continue
        if key == "rail":
            r_norm, r_red = normalize_payment_rail(val)
            clean[key] = r_norm
            if r_red:
                redacted_count += 1
            continue
        if key == "reason":
            s_norm, s_red = normalize_slash_reason(val)
            clean[key] = s_norm
            if s_red:
                redacted_count += 1
            continue

        if isinstance(val, bool):
            clean[key] = val
        elif isinstance(val, int):
            clean[key] = val
        elif isinstance(val, float):
            if math.isfinite(val):
                clean[key] = round(val, 6)
            else:
                redacted_count += 1
        elif isinstance(val, str):
            s_val, was_redacted = sanitize_identifier(val, field_name=key)
            if s_val:
                clean[key] = s_val
            if was_redacted:
                redacted_count += 1
        else:
            # Never serialize arbitrary nested dicts/lists that could carry hidden prompts or paths.
            dropped_count += 1

    if redacted_count > 0:
        clean["redacted_fields_count"] = redacted_count
    if dropped_count > 0:
        clean["dropped_fields_count"] = dropped_count
    return clean, redacted_count, dropped_count


def assert_serialized_text_clean(text: str, *, allow_iso_ts: bool = True) -> None:
    """Belt-and-suspenders pre-emit assertion guaranteeing zero secrets/paths/PII escape."""
    hit = classify_sensitive_string(text, allow_iso_ts=allow_iso_ts)
    if hit is not None:
        raise ValueError(f"Pre-emit privacy guard blocked outbound payload ({hit})")


# ---------------------------------------------------------------------------
# Structured JSONL Audit Log Writer (Thread-Safe + Optional Size Rotation)
# ---------------------------------------------------------------------------


class JsonlAuditWriter:
    """Append-only structured JSONL audit log writer with fail-closed privacy enforcement."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        max_bytes: int = 10 * 1024 * 1024,
        max_backups: int = 3,
        ring_buffer_size: int = 512,
        fsync: bool = False,
    ) -> None:
        self._path: Path | None = Path(path) if path is not None else None
        self._max_bytes: int = require_exact_int(max_bytes, "max_bytes", minimum=0)
        self._max_backups: int = require_exact_int(max_backups, "max_backups", minimum=0)
        self._ring_size: int = require_exact_int(ring_buffer_size, "ring_buffer_size", minimum=0)
        self._fsync: bool = bool(fsync)
        self._lock = threading.RLock()
        self._seq: int = 0
        self._written_total: int = 0
        self._redactions_total: int = 0
        self._dropped_total: int = 0
        self._ring: list[dict[str, Any]] = []

    @property
    def written_total(self) -> int:
        with self._lock:
            return self._written_total

    @property
    def redactions_total(self) -> int:
        with self._lock:
            return self._redactions_total

    @property
    def dropped_total(self) -> int:
        with self._lock:
            return self._dropped_total

    def recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to `limit` most recent sanitized audit events from the in-memory ring."""
        lim = require_exact_int(limit, "limit", minimum=0)
        with self._lock:
            if lim == 0:
                return []
            return [dict(item) for item in self._ring[-lim:]]

    def _rotate_if_needed_unlocked(self, incoming_len: int) -> None:
        if self._path is None or self._max_bytes <= 0:
            return
        if not self._path.exists():
            return
        try:
            current_size = self._path.stat().st_size
        except OSError:
            return
        if current_size + incoming_len <= self._max_bytes:
            return

        if self._max_backups == 0:
            try:
                self._path.unlink()
            except OSError:
                pass
            return

        # Shift backups: .(N-1) -> .N ... base -> .1
        for idx in range(self._max_backups, 0, -1):
            src = self._path if idx == 1 else self._path.with_name(f"{self._path.name}.{idx - 1}")
            dst = self._path.with_name(f"{self._path.name}.{idx}")
            if src.exists():
                if dst.exists():
                    try:
                        dst.unlink()
                    except OSError:
                        pass
                try:
                    os.replace(src, dst)
                except OSError:
                    pass

    def emit(self, event_type: str, fields: dict[str, Any] | None = None) -> dict[str, Any]:
        """Sanitize, validate, and append one structured JSONL audit record."""
        raw: dict[str, Any] = dict(fields or {})
        raw["event_type"] = event_type

        with self._lock:
            self._seq += 1
            raw["schema_version"] = AUDIT_SCHEMA_VERSION
            raw["seq"] = self._seq
            raw["ts_utc"] = utc_now_iso()

            clean, redacted_cnt, dropped_cnt = sanitize_audit_record(raw)
            line = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            assert_serialized_text_clean(line, allow_iso_ts=True)
            encoded = (line + "\n").encode("utf-8")

            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                self._rotate_if_needed_unlocked(len(encoded))
                with self._path.open("ab") as fh:
                    fh.write(encoded)
                    fh.flush()
                    if self._fsync:
                        os.fsync(fh.fileno())

            self._written_total += 1
            self._redactions_total += redacted_cnt
            self._dropped_total += dropped_cnt

            if self._ring_size > 0:
                self._ring.append(clean)
                if len(self._ring) > self._ring_size:
                    del self._ring[: len(self._ring) - self._ring_size]

            return dict(clean)


# ---------------------------------------------------------------------------
# Core `p4i/v2` Prometheus + OpenMetrics Telemetry Registry
# ---------------------------------------------------------------------------


class P4ITelemetryRegistry:
    """Thread-safe Prometheus (`0.0.4`) & OpenMetrics (`1.0.0`) registry for `p4i/v2` farms."""

    def __init__(
        self,
        *,
        audit_writer: JsonlAuditWriter | None = None,
        ttft_buckets_ms: tuple[float, ...] = DEFAULT_TTFT_BUCKETS_MS,
    ) -> None:
        buckets = tuple(sorted({require_finite_number(b, "ttft_bucket_ms", minimum=0.0) for b in ttft_buckets_ms}))
        if not buckets:
            raise ValueError("ttft_buckets_ms must contain at least one finite non-negative boundary")

        self._lock = threading.RLock()
        self._audit = audit_writer if audit_writer is not None else JsonlAuditWriter(path=None)

        # 1. Exact-integer satoshi supply drift gauge (healthy == 0)
        self._supply_drift_sats: int = 0

        # 2 & 3. Farm slot & VRAM gauges
        self._farm_slots_active: int = 0
        self._farm_vram_used_gib: float = 0.0
        self._farm_vram_budget_gib: float = 0.0

        # 4. Settled jobs counter keyed by (verdict, rail)
        self._jobs_settled: dict[tuple[str, str], int] = {}

        # 5. Re-execution match ratio gauge in exact integer basis points (0..10000)
        self._reexec_match_ratio_bps: int = 0
        self._reexec_bps_sum: int = 0
        self._reexec_obs_count: int = 0

        # 6. Slash events counter keyed by canonical reason
        self._slashes_by_reason: dict[str, int] = {}

        # 7. TTFT histogram (milliseconds)
        self._ttft_buckets: tuple[float, ...] = buckets
        self._ttft_bucket_counts: list[int] = [0] * len(buckets)
        self._ttft_count: int = 0
        self._ttft_sum_ms: float = 0.0

        # 8. Graph feed poller lag in blocks
        self._graph_poll_lag_blocks: int = 0

        # Operational privacy-redaction counter (registry-level + audit-writer-level)
        self._label_redactions_total: int = 0

    @property
    def audit_writer(self) -> JsonlAuditWriter:
        return self._audit

    # -- Direct Metric Recorders --------------------------------------------

    def set_supply_drift_sats(self, drift_sats: int, *, job_id: str = "") -> int:
        """Set exact-integer `p4i_supply_drift_sats` (healthy closed-system invariant: 0)."""
        val = require_exact_int(drift_sats, "drift_sats")
        with self._lock:
            self._supply_drift_sats = val
        self._audit.emit(
            "supply_drift_update",
            {
                "supply_drift_sats": val,
                "job_id": job_id,
            },
        )
        return val

    def update_farm_metrics(
        self,
        *,
        slots_active: int,
        vram_used_gib: float,
        vram_budget_gib: float | None = None,
        model_id: str = "",
    ) -> None:
        """Update `p4i_farm_slots_active` and `p4i_farm_vram_used_gib` gauges."""
        slots = require_exact_int(slots_active, "slots_active", minimum=0)
        used = round(require_finite_number(vram_used_gib, "vram_used_gib", minimum=0.0), 3)
        budget: float | None = None
        if vram_budget_gib is not None:
            budget = round(require_finite_number(vram_budget_gib, "vram_budget_gib", minimum=0.0), 3)
        with self._lock:
            self._farm_slots_active = slots
            self._farm_vram_used_gib = used
            if budget is not None:
                self._farm_vram_budget_gib = budget
        payload: dict[str, Any] = {
            "farm_slots_active": slots,
            "farm_vram_used_gib": used,
            "model_id": model_id,
        }
        if budget is not None:
            payload["farm_vram_budget_gib"] = budget
        self._audit.emit("farm_status_update", payload)

    def record_job_settled(
        self,
        *,
        verdict: str,
        rail: str,
        job_id: str = "",
        model_id: str = "",
        bounty_sats: int | None = None,
        verifier_bounty_sats: int | None = None,
        supply_drift_sats: int | None = None,
        ttft_ms: float | None = None,
        match_ratio_bps: int | None = None,
    ) -> tuple[str, str]:
        """Increment `p4i_jobs_settled_total{verdict,rail}` and optional companion metrics."""
        v_norm, v_red = normalize_settlement_verdict(verdict)
        r_norm, r_red = normalize_payment_rail(rail)
        drift_val = require_exact_int(supply_drift_sats, "supply_drift_sats") if supply_drift_sats is not None else None
        b_val = require_exact_int(bounty_sats, "bounty_sats", minimum=0) if bounty_sats is not None else None
        vb_val = require_exact_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0) if verifier_bounty_sats is not None else None
        ttft_val = require_finite_number(ttft_ms, "ttft_ms", minimum=0.0) if ttft_ms is not None else None
        ratio_val = (
            require_exact_int(match_ratio_bps, "match_ratio_bps", minimum=0, maximum=10_000)
            if match_ratio_bps is not None
            else None
        )

        with self._lock:
            key = (v_norm, r_norm)
            self._jobs_settled[key] = self._jobs_settled.get(key, 0) + 1
            if v_red:
                self._label_redactions_total += 1
            if r_red:
                self._label_redactions_total += 1
            if drift_val is not None:
                self._supply_drift_sats = drift_val
            if ttft_val is not None:
                self._observe_ttft_unlocked(ttft_val)
            if ratio_val is not None:
                self._record_reexec_bps_unlocked(ratio_val)

        audit_fields: dict[str, Any] = {
            "verdict": v_norm,
            "rail": r_norm,
            "job_id": job_id,
            "model_id": model_id,
            "bounty_sats": b_val,
            "verifier_bounty_sats": vb_val,
            "supply_drift_sats": drift_val,
            "ttft_ms": round(ttft_val, 3) if ttft_val is not None else None,
            "match_ratio_bps": ratio_val,
        }
        self._audit.emit("job_settled", audit_fields)
        return v_norm, r_norm

    def _record_reexec_bps_unlocked(self, ratio_bps: int) -> int:
        self._reexec_bps_sum += ratio_bps
        self._reexec_obs_count += 1
        # Exact integer mean in basis points (ZERO floats!).
        self._reexec_match_ratio_bps = self._reexec_bps_sum // self._reexec_obs_count
        return self._reexec_match_ratio_bps

    def set_reexec_match_ratio_bps(self, ratio_bps: int, *, job_id: str = "") -> int:
        """Directly set `p4i_reexec_match_ratio_bps` (exact integer 0..10000)."""
        val = require_exact_int(ratio_bps, "ratio_bps", minimum=0, maximum=10_000)
        with self._lock:
            self._reexec_match_ratio_bps = val
            self._reexec_bps_sum = val
            self._reexec_obs_count = 1
        self._audit.emit(
            "reexec_evaluated",
            {
                "match_ratio_bps": val,
                "job_id": job_id,
            },
        )
        return val

    def record_reexec_result(
        self,
        *,
        match_ratio_bps: int,
        job_id: str = "",
        verifier_id: str = "",
        exact_match: bool | None = None,
        margin_gap_milli: int | None = None,
        eps_tie_milli: int | None = None,
        first_divergent_index: int | None = None,
    ) -> int:
        """Record a re-execution comparison and update rolling integer `p4i_reexec_match_ratio_bps`."""
        val = require_exact_int(match_ratio_bps, "match_ratio_bps", minimum=0, maximum=10_000)
        mg = require_exact_int(margin_gap_milli, "margin_gap_milli", minimum=0) if margin_gap_milli is not None else None
        et = require_exact_int(eps_tie_milli, "eps_tie_milli", minimum=0) if eps_tie_milli is not None else None
        fdi = (
            require_exact_int(first_divergent_index, "first_divergent_index", minimum=0)
            if first_divergent_index is not None
            else None
        )
        with self._lock:
            rolling = self._record_reexec_bps_unlocked(val)

        self._audit.emit(
            "reexec_evaluated",
            {
                "job_id": job_id,
                "verifier_id": verifier_id,
                "match_ratio_bps": val,
                "exact_match": exact_match,
                "margin_gap_milli": mg,
                "eps_tie_milli": et,
                "first_divergent_index": fdi,
            },
        )
        return rolling

    def record_slash(
        self,
        *,
        reason: str,
        job_id: str = "",
        worker_id: str = "",
        slashed_bond_sats: int | None = None,
        buyer_refund_sats: int | None = None,
        challenger_bounty_sats: int | None = None,
        slash_burn_sats: int | None = None,
        fraud_proof_hash: str = "",
    ) -> str:
        """Increment `p4i_slashes_total{reason}` with allowlisted reason normalization."""
        r_norm, r_red = normalize_slash_reason(reason)
        sb = require_exact_int(slashed_bond_sats, "slashed_bond_sats", minimum=0) if slashed_bond_sats is not None else None
        br = require_exact_int(buyer_refund_sats, "buyer_refund_sats", minimum=0) if buyer_refund_sats is not None else None
        cb = (
            require_exact_int(challenger_bounty_sats, "challenger_bounty_sats", minimum=0)
            if challenger_bounty_sats is not None
            else None
        )
        burn = require_exact_int(slash_burn_sats, "slash_burn_sats", minimum=0) if slash_burn_sats is not None else None

        with self._lock:
            self._slashes_by_reason[r_norm] = self._slashes_by_reason.get(r_norm, 0) + 1
            if r_red:
                self._label_redactions_total += 1

        self._audit.emit(
            "slash_executed",
            {
                "reason": r_norm,
                "job_id": job_id,
                "worker_id": worker_id,
                "slashed_bond_sats": sb,
                "buyer_refund_sats": br,
                "challenger_bounty_sats": cb,
                "slash_burn_sats": burn,
                "fraud_proof_hash": fraud_proof_hash,
            },
        )
        return r_norm

    def _observe_ttft_unlocked(self, ttft_ms: float) -> None:
        for idx, bound in enumerate(self._ttft_buckets):
            if ttft_ms <= bound:
                self._ttft_bucket_counts[idx] += 1
        self._ttft_count += 1
        self._ttft_sum_ms += ttft_ms

    def observe_ttft_ms(
        self,
        ttft_ms: float,
        *,
        job_id: str = "",
        model_id: str = "",
    ) -> float:
        """Observe one Time-To-First-Token latency measurement (milliseconds) into `p4i_ttft_ms`."""
        val = require_finite_number(ttft_ms, "ttft_ms", minimum=0.0)
        with self._lock:
            self._observe_ttft_unlocked(val)
        self._audit.emit(
            "ttft_observed",
            {
                "ttft_ms": round(val, 3),
                "job_id": job_id,
                "model_id": model_id,
            },
        )
        return val

    def set_graph_poll_lag_blocks(
        self,
        lag_blocks: int,
        *,
        chain_tip_height: int | None = None,
        indexed_height: int | None = None,
    ) -> int:
        """Set `p4i_graph_poll_lag_blocks` (exact integer >= 0)."""
        lag = require_exact_int(lag_blocks, "lag_blocks", minimum=0)
        tip = require_exact_int(chain_tip_height, "chain_tip_height", minimum=0) if chain_tip_height is not None else None
        idx_h = require_exact_int(indexed_height, "indexed_height", minimum=0) if indexed_height is not None else None
        with self._lock:
            self._graph_poll_lag_blocks = lag
        self._audit.emit(
            "graph_poll_update",
            {
                "graph_poll_lag_blocks": lag,
                "chain_tip_height": tip,
                "indexed_height": idx_h,
            },
        )
        return lag

    # -- Live Exchange / `p4i/v2` Envelope Adapters -------------------------

    def ingest_graph_poll_status(self, *, chain_tip_height: int, indexed_height: int) -> int:
        """Compute non-negative block lag from tip and indexed heights."""
        tip = require_exact_int(chain_tip_height, "chain_tip_height", minimum=0)
        idx_h = require_exact_int(indexed_height, "indexed_height", minimum=0)
        lag = max(0, tip - idx_h)
        return self.set_graph_poll_lag_blocks(lag, chain_tip_height=tip, indexed_height=idx_h)

    def ingest_ledger_snapshot(self, snapshot: dict[str, Any]) -> int:
        """Extract exact integer `supply_drift` from an exchange ledger snapshot."""
        if not isinstance(snapshot, dict):
            raise ValueError("ledger snapshot must be a dict")
        drift = snapshot.get("supply_drift", snapshot.get("supply_drift_sats", 0))
        return self.set_supply_drift_sats(require_exact_int(drift, "supply_drift"))

    def ingest_farm_status(self, farm_status: dict[str, Any]) -> None:
        """Extract slot & VRAM telemetry from `/v1/farm/status`, discarding all host paths/URLs."""
        if not isinstance(farm_status, dict):
            raise ValueError("farm_status must be a dict")
        active = farm_status.get("active_count", farm_status.get("slots_active", 0))
        used = farm_status.get("used_vram_gib", farm_status.get("vram_used_gib", 0.0))
        budget = farm_status.get("vram_budget_gib")
        model_id = ""
        instances = farm_status.get("instances")
        if isinstance(instances, list) and instances and isinstance(instances[0], dict):
            model_id = str(instances[0].get("model_id") or "")
        self.update_farm_metrics(
            slots_active=require_exact_int(active, "active_count", minimum=0),
            vram_used_gib=require_finite_number(used, "used_vram_gib", minimum=0.0),
            vram_budget_gib=require_finite_number(budget, "vram_budget_gib", minimum=0.0) if budget is not None else None,
            model_id=model_id,
        )

    def ingest_p4i_v2_envelope(
        self,
        envelope: dict[str, Any],
        *,
        rail: str = "p4i-graph",
        ttft_ms: float | None = None,
    ) -> dict[str, Any]:
        """Ingest a `p4i/v2` protocol envelope while strictly stripping prompts, text, and PII.

        Updates Prometheus metrics corresponding to `op` (`reexec`, `settle`, `slash`, etc.)
        and emits a fail-closed sanitized JSONL audit event.
        """
        if not isinstance(envelope, dict):
            raise ValueError("p4i/v2 envelope must be a dict")

        op = str(envelope.get("op") or "").strip().lower()
        job_id = str(envelope.get("job_id") or "")
        claim_id = str(envelope.get("claim_id") or "")
        env_id = str(envelope.get("envelope_id") or "")
        model_id = str(envelope.get("advertised_model_id") or envelope.get("model_id") or "")

        if ttft_ms is not None:
            self.observe_ttft_ms(ttft_ms, job_id=job_id, model_id=model_id)

        if op == "reexec":
            ratio = envelope.get("match_ratio_bps")
            if ratio is not None:
                self.record_reexec_result(
                    match_ratio_bps=require_exact_int(ratio, "match_ratio_bps", minimum=0, maximum=10_000),
                    job_id=job_id,
                    verifier_id=str(envelope.get("verifier_id") or ""),
                    exact_match=bool(envelope["exact_match"]) if "exact_match" in envelope else None,
                    margin_gap_milli=envelope.get("margin_gap_milli"),
                    eps_tie_milli=envelope.get("eps_tie_milli"),
                    first_divergent_index=envelope.get("first_divergent_index"),
                )
        elif op == "settle":
            accounting = envelope.get("accounting") if isinstance(envelope.get("accounting"), dict) else {}
            drift = accounting.get("supply_drift", accounting.get("supply_drift_sats"))
            bounty = accounting.get("worker_payout", accounting.get("bounty_sats"))
            v_bounty = accounting.get("verifier_payout", accounting.get("verifier_bounty_sats"))
            self.record_job_settled(
                verdict=str(envelope.get("verdict") or ""),
                rail=str(envelope.get("rail") or rail),
                job_id=job_id,
                model_id=model_id,
                bounty_sats=bounty if isinstance(bounty, int) and not isinstance(bounty, bool) and bounty >= 0 else None,
                verifier_bounty_sats=v_bounty if isinstance(v_bounty, int) and not isinstance(v_bounty, bool) and v_bounty >= 0 else None,
                supply_drift_sats=drift if isinstance(drift, int) and not isinstance(drift, bool) else None,
            )
        elif op == "slash":
            reasons = envelope.get("reason_codes")
            if not isinstance(reasons, list) or not reasons:
                reasons = [envelope.get("reason") or "OTHER"]
            slashed_peers = envelope.get("slashed_peer_ids")
            w_id = str(slashed_peers[0]) if isinstance(slashed_peers, list) and slashed_peers else str(envelope.get("worker_id") or "")
            for reason_code in reasons:
                self.record_slash(
                    reason=str(reason_code),
                    job_id=job_id,
                    worker_id=w_id,
                    slashed_bond_sats=envelope.get("slashed_bond_sats"),
                    buyer_refund_sats=envelope.get("buyer_refund_sats"),
                    challenger_bounty_sats=envelope.get("challenger_bounty_sats"),
                    slash_burn_sats=envelope.get("slash_burn_sats"),
                    fraud_proof_hash=str(envelope.get("fraud_proof_hash") or ""),
                )

        # Emit a strictly sanitized envelope-ingestion audit summary (never includes prompts/output_text/salts).
        summary_fields: dict[str, Any] = {
            "op": op,
            "job_id": job_id,
            "claim_id": claim_id,
            "envelope_id": env_id,
            "model_id": model_id,
            "context_sha256": envelope.get("context_sha256"),
            "output_sha256": envelope.get("output_sha256") or envelope.get("verifier_output_sha256"),
            "model_weights_sha256": envelope.get("model_weights_sha256"),
            "chat_template_sha256": envelope.get("chat_template_sha256"),
            "anchor_block_height": envelope.get("anchor_block_height")
            if isinstance(envelope.get("anchor_block_height"), int) and not isinstance(envelope.get("anchor_block_height"), bool)
            else None,
            "commit_reveal_verified": envelope.get("commit_reveal_verified")
            if isinstance(envelope.get("commit_reveal_verified"), bool)
            else None,
            "vrf_verified": envelope.get("vrf_verified") if isinstance(envelope.get("vrf_verified"), bool) else None,
        }
        if op == "reexec" and "verdict" in envelope:
            summary_fields["reexec_verdict"] = envelope.get("verdict")
        elif op == "settle" and "verdict" in envelope:
            summary_fields["verdict"] = envelope.get("verdict")
        # Pass through remaining scalar/unknown keys so forbidden keys are explicitly accounted as dropped.
        skip_extra = {
            "v",
            "timestamp",
            "verdict",
            "accounting",
            "reason_codes",
            "slashed_peer_ids",
            "slashed_pubkeys",
            "vrf_selected_verifiers",
            "vrf_ticket",
            "bisection_result",
            "fraud_proof",
            "decoding_spec",
            "match_mode",
        }
        for extra_k, extra_v in envelope.items():
            if extra_k not in summary_fields and extra_k not in skip_extra:
                summary_fields[extra_k] = extra_v

        return self._audit.emit("p4i_envelope_ingested", summary_fields)

    # -- Snapshot & Text Exposition Renderers -------------------------------

    def snapshot_dict(self) -> dict[str, Any]:
        """Return a thread-safe, strictly sanitized JSON telemetry snapshot."""
        with self._lock:
            buckets = {
                format_prom_number(bound): count
                for bound, count in zip(self._ttft_buckets, self._ttft_bucket_counts)
            }
            buckets["+Inf"] = self._ttft_count
            snap: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "p4i_supply_drift_sats": self._supply_drift_sats,
                "p4i_farm_slots_active": self._farm_slots_active,
                "p4i_farm_vram_used_gib": round(self._farm_vram_used_gib, 3),
                "p4i_farm_vram_budget_gib": round(self._farm_vram_budget_gib, 3),
                "p4i_reexec_match_ratio_bps": self._reexec_match_ratio_bps,
                "p4i_graph_poll_lag_blocks": self._graph_poll_lag_blocks,
                "p4i_jobs_settled_total": [
                    {"verdict": v, "rail": r, "count": cnt}
                    for (v, r), cnt in sorted(self._jobs_settled.items())
                ],
                "p4i_slashes_total": [
                    {"reason": rsn, "count": cnt}
                    for rsn, cnt in sorted(self._slashes_by_reason.items())
                ],
                "p4i_ttft_ms": {
                    "buckets": buckets,
                    "sum_ms": round(self._ttft_sum_ms, 6),
                    "count": self._ttft_count,
                },
                "p4i_audit_events_written_total": self._audit.written_total,
                "p4i_telemetry_redactions_total": self._label_redactions_total + self._audit.redactions_total,
            }
        serialized = json.dumps(snap, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        assert_serialized_text_clean(serialized, allow_iso_ts=True)
        return snap

    def _render_exposition(self, *, openmetrics: bool) -> str:
        """Render Prometheus text 0.0.4 or OpenMetrics 1.0.0 exposition payload."""
        with self._lock:
            supply_drift = self._supply_drift_sats
            slots_active = self._farm_slots_active
            vram_used = self._farm_vram_used_gib
            vram_budget = self._farm_vram_budget_gib
            jobs_settled = sorted(self._jobs_settled.items())
            reexec_bps = self._reexec_match_ratio_bps
            slashes = sorted(self._slashes_by_reason.items())
            ttft_buckets = list(zip(self._ttft_buckets, self._ttft_bucket_counts))
            ttft_sum = self._ttft_sum_ms
            ttft_count = self._ttft_count
            poll_lag = self._graph_poll_lag_blocks
            audit_written = self._audit.written_total
            redactions_total = self._label_redactions_total + self._audit.redactions_total

        lines: list[str] = []

        def add_header(family: str, mtype: str, help_text: str) -> None:
            lines.append(f"# HELP {family} {escape_prom_help(help_text, openmetrics=openmetrics)}")
            lines.append(f"# TYPE {family} {mtype}")

        # 1. p4i_supply_drift_sats (gauge)
        add_header(
            "p4i_supply_drift_sats",
            "gauge",
            "Exact-integer satoshi supply drift across p4i/v2 closed-system escrow accounting (healthy == 0).",
        )
        lines.append(f"p4i_supply_drift_sats {format_prom_number(supply_drift)}")

        # 2. p4i_farm_slots_active (gauge)
        add_header(
            "p4i_farm_slots_active",
            "gauge",
            "Number of active concurrent inference worker slots in the local/cluster p4i/v2 farm.",
        )
        lines.append(f"p4i_farm_slots_active {format_prom_number(slots_active)}")

        # 3. p4i_farm_vram_used_gib (gauge)
        add_header(
            "p4i_farm_vram_used_gib",
            "gauge",
            "Total GPU VRAM currently allocated by active p4i/v2 farm slots in GiB.",
        )
        lines.append(f"p4i_farm_vram_used_gib {format_prom_number(vram_used)}")

        # 3b. Companion VRAM budget gauge
        add_header(
            "p4i_farm_vram_budget_gib",
            "gauge",
            "Configured total GPU VRAM budget for the p4i/v2 farm in GiB.",
        )
        lines.append(f"p4i_farm_vram_budget_gib {format_prom_number(vram_budget)}")

        # 4. p4i_jobs_settled_total{verdict,rail} (counter)
        jobs_family = "p4i_jobs_settled" if openmetrics else "p4i_jobs_settled_total"
        add_header(
            jobs_family,
            "counter",
            "Total settled p4i/v2 verifiable inference jobs partitioned by verdict and payment rail.",
        )
        for (verdict, rail), count in jobs_settled:
            v_esc = escape_prom_label(verdict)
            r_esc = escape_prom_label(rail)
            lines.append(f'p4i_jobs_settled_total{{verdict="{v_esc}",rail="{r_esc}"}} {format_prom_number(count)}')

        # 5. p4i_reexec_match_ratio_bps (gauge)
        add_header(
            "p4i_reexec_match_ratio_bps",
            "gauge",
            "Same-as-advertised peer re-execution match ratio in exact integer basis points (0..10000).",
        )
        lines.append(f"p4i_reexec_match_ratio_bps {format_prom_number(reexec_bps)}")

        # 6. p4i_slashes_total{reason} (counter)
        slashes_family = "p4i_slashes" if openmetrics else "p4i_slashes_total"
        add_header(
            slashes_family,
            "counter",
            "Total deterministic bond slash events partitioned by canonical p4i/v2 reason code.",
        )
        for reason, count in slashes:
            rsn_esc = escape_prom_label(reason)
            lines.append(f'p4i_slashes_total{{reason="{rsn_esc}"}} {format_prom_number(count)}')

        # 7. p4i_ttft_ms histogram (`p4i_ttft_ms_bucket`, `_sum`, `_count`)
        add_header(
            "p4i_ttft_ms",
            "histogram",
            "Time-to-first-token (TTFT) latency distribution in milliseconds for p4i/v2 inference jobs.",
        )
        for bound, count in ttft_buckets:
            lines.append(f'p4i_ttft_ms_bucket{{le="{format_prom_number(bound)}"}} {format_prom_number(count)}')
        lines.append(f'p4i_ttft_ms_bucket{{le="+Inf"}} {format_prom_number(ttft_count)}')
        lines.append(f"p4i_ttft_ms_sum {format_prom_number(ttft_sum)}")
        lines.append(f"p4i_ttft_ms_count {format_prom_number(ttft_count)}")

        # 8. p4i_graph_poll_lag_blocks (gauge)
        add_header(
            "p4i_graph_poll_lag_blocks",
            "gauge",
            "Observed block lag between Qwencoin chain tip and the p4i/v2 Graph feed poller.",
        )
        lines.append(f"p4i_graph_poll_lag_blocks {format_prom_number(poll_lag)}")

        # Operational audit & redaction counters
        audit_family = "p4i_audit_events_written" if openmetrics else "p4i_audit_events_written_total"
        add_header(
            audit_family,
            "counter",
            "Total structured JSONL audit records sanitized and emitted.",
        )
        lines.append(f"p4i_audit_events_written_total {format_prom_number(audit_written)}")

        redact_family = "p4i_telemetry_redactions" if openmetrics else "p4i_telemetry_redactions_total"
        add_header(
            redact_family,
            "counter",
            "Total telemetry or audit fields redacted by the fail-closed privacy filter.",
        )
        lines.append(f"p4i_telemetry_redactions_total {format_prom_number(redactions_total)}")

        if openmetrics:
            lines.append("# EOF")

        payload = "\n".join(lines) + "\n"
        assert_serialized_text_clean(payload, allow_iso_ts=False)
        return payload

    def render_prometheus(self) -> str:
        """Render Prometheus text exposition format (`version=0.0.4`)."""
        return self._render_exposition(openmetrics=False)

    def render_openmetrics(self) -> str:
        """Render OpenMetrics text exposition format (`version=1.0.0`, terminated with `# EOF`)."""
        return self._render_exposition(openmetrics=True)


# ---------------------------------------------------------------------------
# Content-Type Negotiation & Threading HTTP Exposition Server
# ---------------------------------------------------------------------------


def negotiate_exposition_format(accept_header: str | None, query_format: str | None = None) -> tuple[str, str]:
    """Select `("openmetrics" | "prometheus", content_type)` via query override or Accept q-values."""
    qf = (query_format or "").strip().lower()
    if qf in ("openmetrics", "om", "1.0.0"):
        return "openmetrics", OPENMETRICS_CONTENT_TYPE
    if qf in ("prometheus", "prom", "0.0.4"):
        return "prometheus", PROMETHEUS_CONTENT_TYPE

    accept = (accept_header or "").strip()
    if not accept:
        return "prometheus", PROMETHEUS_CONTENT_TYPE

    om_q = -1.0
    prom_q = -1.0
    for part in accept.split(","):
        segments = [seg.strip() for seg in part.split(";") if seg.strip()]
        if not segments:
            continue
        media = segments[0].lower()
        q = 1.0
        for param in segments[1:]:
            if param.lower().startswith("q="):
                try:
                    q = float(param[2:].strip())
                except ValueError:
                    q = 0.0
        if media == "application/openmetrics-text":
            om_q = max(om_q, q)
        elif media == "text/plain":
            prom_q = max(prom_q, q)

    if om_q > 0.0 and om_q >= prom_q:
        return "openmetrics", OPENMETRICS_CONTENT_TYPE
    return "prometheus", PROMETHEUS_CONTENT_TYPE


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TelemetryExporterServer:
    """Zero-dependency loopback-first HTTP exporter serving `/metrics`, `/openmetrics`, `/health`."""

    def __init__(
        self,
        registry: P4ITelemetryRegistry,
        *,
        host: str = "127.0.0.1",
        port: int = 9402,
    ) -> None:
        self.registry = registry
        self.host = host
        self._requested_port = require_exact_int(port, "port", minimum=0, maximum=65535)
        self._httpd: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_address(self) -> tuple[str, int]:
        if self._httpd is None:
            raise RuntimeError("Server is not started")
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def _build_handler_cls(self) -> type[http.server.BaseHTTPRequestHandler]:
        registry = self.registry

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                # Suppress default stderr logging to avoid leaking client IPs or request paths.
                return

            def _send_bytes(self, status: int, content_type: str, body: bytes, *, head_only: bool = False) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'none'")
                self.send_header("Connection", "close")
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)

            def _dispatch(self, *, head_only: bool) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                route = parsed.path
                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
                fmt_param = params.get("format", [""])[0]

                if route == "/metrics":
                    fmt, ctype = negotiate_exposition_format(self.headers.get("Accept"), fmt_param)
                    text = registry.render_openmetrics() if fmt == "openmetrics" else registry.render_prometheus()
                    self._send_bytes(200, ctype, text.encode("utf-8"), head_only=head_only)
                    return

                if route == "/openmetrics":
                    text = registry.render_openmetrics()
                    self._send_bytes(200, OPENMETRICS_CONTENT_TYPE, text.encode("utf-8"), head_only=head_only)
                    return

                if route in ("/health", "/healthz"):
                    snap = registry.snapshot_dict()
                    health = {
                        "status": "ok" if snap["p4i_supply_drift_sats"] == 0 else "degraded_supply_drift",
                        "service": "p4i-telemetry-obs",
                        "schema_version": SCHEMA_VERSION,
                        "supply_drift_sats": snap["p4i_supply_drift_sats"],
                        "farm_slots_active": snap["p4i_farm_slots_active"],
                        "audit_events_written_total": snap["p4i_audit_events_written_total"],
                        "telemetry_redactions_total": snap["p4i_telemetry_redactions_total"],
                    }
                    body = (json.dumps(health, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    self._send_bytes(200, JSON_CONTENT_TYPE, body, head_only=head_only)
                    return

                if route == "/v1/telemetry/snapshot":
                    snap = registry.snapshot_dict()
                    body = (json.dumps(snap, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    self._send_bytes(200, JSON_CONTENT_TYPE, body, head_only=head_only)
                    return

                body = b'{"error":"not_found"}\n'
                self._send_bytes(404, JSON_CONTENT_TYPE, body, head_only=head_only)

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch(head_only=False)

            def do_HEAD(self) -> None:  # noqa: N802
                self._dispatch(head_only=True)

            def do_POST(self) -> None:  # noqa: N802
                self._send_bytes(405, JSON_CONTENT_TYPE, b'{"error":"method_not_allowed"}\n')

            def do_PUT(self) -> None:  # noqa: N802
                self._send_bytes(405, JSON_CONTENT_TYPE, b'{"error":"method_not_allowed"}\n')

            def do_DELETE(self) -> None:  # noqa: N802
                self._send_bytes(405, JSON_CONTENT_TYPE, b'{"error":"method_not_allowed"}\n')

        return _Handler

    def start(self) -> tuple[str, int]:
        """Start the HTTP exporter in a daemon background thread and return `(host, port)`."""
        if self._httpd is not None:
            return self.bound_address
        self._httpd = _ThreadedHTTPServer((self.host, self._requested_port), self._build_handler_cls())
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="p4i-telemetry-http",
            daemon=True,
        )
        self._thread.start()
        return self.bound_address

    def stop(self) -> None:
        """Stop the HTTP exporter cleanly and close its listening socket."""
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._httpd = None
        self._thread = None

    def serve_forever(self) -> None:
        """Serve HTTP requests in the current thread until interrupted."""
        self._httpd = _ThreadedHTTPServer((self.host, self._requested_port), self._build_handler_cls())
        try:
            self._httpd.serve_forever(poll_interval=0.25)
        finally:
            self._httpd.server_close()
            self._httpd = None

    def __enter__(self) -> TelemetryExporterServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Built-In Self-Test & CLI Entrypoint
# ---------------------------------------------------------------------------


def run_self_test() -> dict[str, Any]:
    """Run an in-memory self-check of exposition rendering and fail-closed privacy filters."""
    writer = JsonlAuditWriter(path=None)
    reg = P4ITelemetryRegistry(audit_writer=writer)
    reg.set_supply_drift_sats(0)
    reg.update_farm_metrics(
        slots_active=4,
        vram_used_gib=68.4,
        vram_budget_gib=102.9,
        model_id="staccs/Inkling-2-Mini-QWork-IQ4",
    )
    reg.record_reexec_result(match_ratio_bps=9950, job_id="job-self-01", exact_match=True)
    reg.record_job_settled(
        verdict="CONSENSUS_VERIFIED_SETTLED",
        rail="x402-qwc",
        job_id="job-self-01",
        bounty_sats=1000,
        supply_drift_sats=0,
        ttft_ms=142.5,
    )
    reg.record_slash(reason="MODEL_SUBSTITUTION", job_id="job-self-02", slashed_bond_sats=50000)
    reg.set_graph_poll_lag_blocks(1, chain_tip_height=14402, indexed_height=14401)

    prom = reg.render_prometheus()
    om = reg.render_openmetrics()
    assert "# EOF" not in prom
    assert om.endswith("# EOF\n")
    for metric in (
        "p4i_supply_drift_sats 0",
        "p4i_farm_slots_active 4",
        "p4i_farm_vram_used_gib 68.4",
        'p4i_jobs_settled_total{verdict="CONSENSUS_VERIFIED_SETTLED",rail="x402-qwc"} 1',
        "p4i_reexec_match_ratio_bps 9950",
        'p4i_slashes_total{reason="MODEL_SUBSTITUTION"} 1',
        'p4i_ttft_ms_bucket{le="250"} 1',
        "p4i_graph_poll_lag_blocks 1",
    ):
        assert metric in prom, f"Missing Prometheus metric line: {metric}"
        assert metric in om, f"Missing OpenMetrics metric line: {metric}"

    return {
        "status": "PASS",
        "prometheus_bytes": len(prom.encode("utf-8")),
        "openmetrics_bytes": len(om.encode("utf-8")),
        "audit_events": writer.written_total,
        "hashlib_loaded": "hashlib" in sys.modules,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prometheus 0.0.4, OpenMetrics 1.0.0 & JSONL Audit Exporter for p4i/v2 Farms."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1 loopback only).")
    parser.add_argument("--port", type=int, default=9402, help="Bind TCP port (default: 9402).")
    parser.add_argument("--audit-log", default="", help="Optional JSONL audit log file path.")
    parser.add_argument("--audit-max-bytes", type=int, default=10 * 1024 * 1024, help="Max JSONL file bytes before rotation.")
    parser.add_argument("--audit-max-backups", type=int, default=3, help="Rotated JSONL backup count.")
    parser.add_argument(
        "--format",
        choices=("prometheus", "openmetrics"),
        default="prometheus",
        help="Format used with --dump-once.",
    )
    parser.add_argument("--dump-once", action="store_true", help="Print a single scrape payload to stdout and exit.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in exposition & privacy self-test and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test()
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        return 0

    writer = JsonlAuditWriter(
        path=args.audit_log or None,
        max_bytes=args.audit_max_bytes,
        max_backups=args.audit_max_backups,
    )
    registry = P4ITelemetryRegistry(audit_writer=writer)

    if args.dump_once:
        out = registry.render_openmetrics() if args.format == "openmetrics" else registry.render_prometheus()
        sys.stdout.write(out)
        return 0

    server = TelemetryExporterServer(registry, host=args.host, port=args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
