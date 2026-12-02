#!/usr/bin/env python3
"""Cross-Slot Determinism & Quantization Reproducibility Harness (`p4i-kv-determinism`).

Pure Python 3 standard-library harness for verifying canonical decoding
reproducibility across concurrent OpenAI-compatible inference slots (such as
`llama-server`, `vLLM`, or `SGLang`) in `p4i/v2` verifiable inference farms.

Capabilities:
  1. Canonical Decoding Config Pinning:
     Enforces `temperature=0`, `top_k=1`, `top_p=1.0`, fixed integer `seed`,
     exact integer `reasoning_budget`, pinned `chat_template_sha256`, and
     pinned `model_weights_sha256`.
  2. Concurrent Multi-Slot Probing:
     Dispatches identical canonical prompts concurrently across Slot A and
     Slot B (and optional batch-concurrency stress levels) over standard HTTP
     OpenAI-compatible `/v1/chat/completions`, `/v1/models`, `/props`, and
     `/health` endpoints.
  3. Exact Token & Integer Milli-Nat Margin Comparison:
     Compares exact text/token sequences, identifies exact `first_divergent_index`
     (`t*`), measures shared-prefix logprob jitter in exact integer milli-nats
     (`1000 mn = 1.0 nat`), and checks `margin_gap_mn(t*) = top1_mn - claimed_mn`
     against `eps_tie_mn`.
  4. Drift vs Model-Substitution Classification:
     Distinguishes benign batch-size / KV-cache float non-associativity
     (`KV_BATCH_FLOAT_DRIFT`, no slash) and cross-quantization drift from
     stealth model substitution (`MODEL_SUBSTITUTION_DETECTED`, slash),
     weight/template pin mismatch (`PIN_MISMATCH_SUBSTITUTION`), and
     `reasoning_budget` violations.
  5. False-Slash Probability & `eps_tie_mn` Sensitivity Analysis:
     Combines empirical multi-trial rates with exact Gaussian tail math
     (`erfc`) to compute sequence false-slash probability (`0.00%` under proper
     `eps_tie_mn`) while maintaining `100.00%` substitution detection.
  6. Offline Deterministic Mock-Slot Server + Live-Endpoint CLI Mode:
     Includes a real loopback `ThreadingHTTPServer` OpenAI mock slot for
     offline E2E verification plus `--slot-a URL --slot-b URL` live mode.

Verification Scope & Candor Notice:
  Experimental, unaudited open-source research software. This harness verifies
  reproducibility of observed API outputs, token logprob margins, and declared
  weight/template hashes across queried HTTP slots; it does not provide remote
  hardware/TEE attestation or prove which physical GPU executed an unattested
  remote endpoint.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import http.client
import http.server
import json
import math
import os
import re
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

SCHEMA_VERSION = "1.0.0"
PROTOCOL_VERSION = "p4i/v2"

# Exact integer milli-nat constants (1,000 milli-nats = 1.0 nat)
MILLI_NAT_SCALE = 1_000
DEFAULT_EPS_TIE_MN = 250          # 0.250 nats canonical p4i/v2 tie tolerance
DEFAULT_PREFIX_DRIFT_MAX_MN = 150 # Max per-token shared-prefix drift for same-quant KV/batch noise
DEFAULT_SEED = 42
DEFAULT_MAX_TOKENS = 128
DEFAULT_TOP_LOGPROBS = 5
DEFAULT_TIMEOUT_SEC = 60.0
DEFAULT_BPS_SCALE = 10_000

# Verdict constants
VERDICT_EXACT_MATCH = "EXACT_DETERMINISTIC_MATCH"
VERDICT_KV_BATCH_DRIFT = "KV_BATCH_FLOAT_DRIFT"
VERDICT_QUANT_DRIFT = "QUANTIZATION_MISMATCH_DRIFT"
VERDICT_MODEL_SUBSTITUTION = "MODEL_SUBSTITUTION_DETECTED"
VERDICT_PIN_MISMATCH = "PIN_MISMATCH_SUBSTITUTION"
VERDICT_BUDGET_VIOLATION = "REASONING_BUDGET_VIOLATION"
VERDICT_CONFIG_NON_CANONICAL = "CONFIG_NON_CANONICAL"
VERDICT_SLOT_ERROR = "SLOT_ERROR"

ACCEPTABLE_HONEST_VERDICTS = frozenset({
    VERDICT_EXACT_MATCH,
    VERDICT_KV_BATCH_DRIFT,
})

SLASHABLE_VERDICTS = frozenset({
    VERDICT_MODEL_SUBSTITUTION,
    VERDICT_PIN_MISMATCH,
    VERDICT_BUDGET_VIOLATION,
})

# Well-known canonical open-weight pinned profiles (public SHA-256 digests only)
CANONICAL_MODEL_PROFILES: dict[str, dict[str, Any]] = {
    "inkling-iq4": {
        "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
        "quantization": "IQ4_NL",
        "model_weights_sha256": "cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
        "chat_template_sha256": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
        "default_reasoning_budget": 0,
        "recommended_eps_tie_mn": 250,
    },
    "inkling-q8": {
        "model_id": "staccs/Inkling-2-Mini-QWork-Q8",
        "quantization": "Q8_0",
        "model_weights_sha256": "d57542f8aea5d7639beba5fc4ae7f584754916f63ac5d5a69328c27f652f45da",
        "chat_template_sha256": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
        "default_reasoning_budget": 0,
        "recommended_eps_tie_mn": 250,
    },
    "qwen36-35b-a3b": {
        "model_id": "staccs/Qwen3.6-35B-A3B-Qwencoin",
        "quantization": "IQ4_XS",
        "model_weights_sha256": "6b2e9c41f7a8102d45e91b7c3a8d2f4e9012c4b5d6e7f8a90123456789abcdef",
        "chat_template_sha256": "9c4e21a7b8d053f6e12a4c8b90d3f5a7c1e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0",
        "default_reasoning_budget": 512,
        "recommended_eps_tie_mn": 250,
    },
}

# Built-in deterministic prompt probe battery
CANONICAL_PROBE_SUITE: tuple[dict[str, Any], ...] = (
    {
        "prompt_id": "probe_exact_math",
        "category": "high_confidence_arithmetic",
        "messages": [
            {"role": "system", "content": "Answer concisely and deterministically."},
            {"role": "user", "content": "Compute (1024 * 64) + 250 and output the exact integer."},
        ],
    },
    {
        "prompt_id": "probe_canonical_json",
        "category": "structured_json",
        "messages": [
            {"role": "system", "content": "Emit compact canonical JSON only."},
            {"role": "user", "content": "Serialize status ok, protocol p4i/v2, eps_tie_mn 250."},
        ],
    },
    {
        "prompt_id": "probe_protocol_rules",
        "category": "protocol_reasoning",
        "messages": [
            {"role": "system", "content": "State verifiable inference rules concisely."},
            {"role": "user", "content": "Explain how margin_gap_mn separates float drift from model substitution."},
        ],
    },
    {
        "prompt_id": "probe_near_tie_prose",
        "category": "near_tie_sensitivity",
        "messages": [
            {"role": "system", "content": "Write a crisp technical summary."},
            {"role": "user", "content": "Summarize why concurrent GPU batching can shift low-margin token logits."},
        ],
    },
    {
        "prompt_id": "probe_reasoning_budget",
        "category": "reasoning_budget",
        "messages": [
            {"role": "system", "content": "Respect the exact reasoning budget before answering."},
            {"role": "user", "content": "Verify whether a 3-of-4 committee satisfies exact 2/3 supermajority."},
        ],
    },
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_FALLBACK_RE = re.compile(r"\s?[A-Za-z0-9_]+|\s?[^\sA-Za-z0-9_]")


# ---------------------------------------------------------------------------
# Exact Integer & Canonical Helpers
# ---------------------------------------------------------------------------


def require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Validate that `value` is a true Python `int` (not `bool` or `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def is_valid_sha256_hex(value: Any) -> bool:
    """Return True if `value` is a canonical 64-char hex SHA-256 string."""
    return isinstance(value, str) and bool(_HEX64_RE.match(value.strip().lower()))


def nats_to_milli_nats(logprob: float | int) -> int:
    """Convert a finite log-probability in nats to exact integer milli-nats."""
    if isinstance(logprob, bool) or not isinstance(logprob, (int, float)):
        raise ValueError(f"logprob must be numeric, got {type(logprob).__name__}")
    if isinstance(logprob, float) and (math.isnan(logprob) or math.isinf(logprob)):
        raise ValueError(f"logprob must be finite, got {logprob!r}")
    return int(round(float(logprob) * MILLI_NAT_SCALE))


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Standard SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def tokenize_fallback(text: str) -> list[str]:
    """Deterministic fallback tokenizer when a live endpoint omits `logprobs`."""
    return _TOKEN_FALLBACK_RE.findall(text or "")


def normalize_openai_base_url(url: str) -> tuple[str, str]:
    """Normalize an OpenAI-compatible URL into `(root_url, v1_base_url)`."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Endpoint URL must not be empty")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Endpoint URL must be http:// or https://, got {url!r}")
    if cleaned.endswith("/chat/completions"):
        cleaned = cleaned[: -len("/chat/completions")]
    if cleaned.endswith("/v1"):
        root = cleaned[: -len("/v1")]
        v1 = cleaned
    else:
        root = cleaned
        v1 = f"{cleaned}/v1"
    return root, v1


# ---------------------------------------------------------------------------
# Canonical Decoding Configuration & Pinning
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CanonicalDecodingConfig:
    """Canonical `p4i/v2` deterministic decoding and pinning specification."""

    temperature: float = 0.0
    top_k: int = 1
    top_p: float = 1.0
    seed: int = DEFAULT_SEED
    max_tokens: int = DEFAULT_MAX_TOKENS
    reasoning_budget: int = 0
    chat_template_sha256: str = CANONICAL_MODEL_PROFILES["inkling-iq4"]["chat_template_sha256"]
    model_weights_sha256: str = CANONICAL_MODEL_PROFILES["inkling-iq4"]["model_weights_sha256"]
    logprobs: bool = True
    top_logprobs: int = DEFAULT_TOP_LOGPROBS

    def validate(self, *, require_pins: bool = True) -> tuple[bool, list[str]]:
        """Validate strict canonical determinism invariants."""
        errors: list[str] = []

        if isinstance(self.temperature, bool) or not isinstance(self.temperature, (int, float)):
            errors.append("temperature must be numeric 0.0")
        elif math.isnan(float(self.temperature)) or math.isinf(float(self.temperature)) or float(self.temperature) != 0.0:
            errors.append(f"temperature must be 0.0 for canonical greedy determinism, got {self.temperature!r}")

        if isinstance(self.top_k, bool) or not isinstance(self.top_k, int) or self.top_k != 1:
            errors.append(f"top_k must be exact int 1, got {self.top_k!r}")

        if isinstance(self.top_p, bool) or not isinstance(self.top_p, (int, float)):
            errors.append("top_p must be numeric 1.0")
        elif math.isnan(float(self.top_p)) or math.isinf(float(self.top_p)) or float(self.top_p) != 1.0:
            errors.append(f"top_p must be 1.0 (untruncated greedy), got {self.top_p!r}")

        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            errors.append(f"seed must be a fixed non-negative int, got {self.seed!r}")

        if isinstance(self.max_tokens, bool) or not isinstance(self.max_tokens, int) or self.max_tokens < 1:
            errors.append(f"max_tokens must be int >= 1, got {self.max_tokens!r}")

        if isinstance(self.reasoning_budget, bool) or not isinstance(self.reasoning_budget, int) or self.reasoning_budget < 0:
            errors.append(f"reasoning_budget must be exact int >= 0, got {self.reasoning_budget!r}")

        if isinstance(self.top_logprobs, bool) or not isinstance(self.top_logprobs, int) or self.top_logprobs < 1:
            errors.append(f"top_logprobs must be exact int >= 1, got {self.top_logprobs!r}")

        if require_pins:
            if not is_valid_sha256_hex(self.chat_template_sha256):
                errors.append(f"chat_template_sha256 must be 64-hex SHA-256, got {self.chat_template_sha256!r}")
            if not is_valid_sha256_hex(self.model_weights_sha256):
                errors.append(f"model_weights_sha256 must be 64-hex SHA-256, got {self.model_weights_sha256!r}")

        return (len(errors) == 0), errors

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "temperature": 0 if float(self.temperature) == 0.0 else float(self.temperature),
            "top_k": int(self.top_k),
            "top_p": 1 if float(self.top_p) == 1.0 else float(self.top_p),
            "seed": int(self.seed),
            "max_tokens": int(self.max_tokens),
            "reasoning_budget": int(self.reasoning_budget),
            "chat_template_sha256": str(self.chat_template_sha256).strip().lower(),
            "model_weights_sha256": str(self.model_weights_sha256).strip().lower(),
            "logprobs": bool(self.logprobs),
            "top_logprobs": int(self.top_logprobs),
        }

    def config_fingerprint_sha256(self) -> str:
        """Deterministic SHA-256 fingerprint of the canonical decoding config."""
        return sha256_hex(b"p4i/v2/decoding-config|" + canonical_json_bytes(self.to_canonical_dict()))

    def to_openai_payload(
        self,
        messages: Sequence[dict[str, Any]],
        model: str,
        *,
        include_p4i_pins: bool = True,
    ) -> dict[str, Any]:
        """Build OpenAI `/v1/chat/completions` JSON payload with canonical pins."""
        norm_msgs = [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in messages
        ]
        payload: dict[str, Any] = {
            "model": str(model),
            "messages": norm_msgs,
            "temperature": float(self.temperature),
            "top_p": float(self.top_p),
            "top_k": int(self.top_k),
            "seed": int(self.seed),
            "max_tokens": int(self.max_tokens),
            "reasoning_budget": int(self.reasoning_budget),
            "stream": False,
        }
        if self.logprobs:
            payload["logprobs"] = True
            payload["top_logprobs"] = int(self.top_logprobs)
        if include_p4i_pins:
            payload["p4i_pins"] = {
                "model_weights_sha256": str(self.model_weights_sha256).strip().lower(),
                "chat_template_sha256": str(self.chat_template_sha256).strip().lower(),
                "reasoning_budget": int(self.reasoning_budget),
                "config_fingerprint_sha256": self.config_fingerprint_sha256(),
            }
        return payload


# ---------------------------------------------------------------------------
# Data Models for Slot Probes, Token Traces, Comparisons & Probability
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TokenLogprob:
    """Single generated token with exact integer milli-nat top-k logprobs."""

    token: str
    logprob_mn: int | None
    top_logprobs_mn: tuple[tuple[str, int], ...] = ()

    def top1(self) -> tuple[str, int] | None:
        if self.top_logprobs_mn:
            return self.top_logprobs_mn[0]
        if self.logprob_mn is not None:
            return (self.token, self.logprob_mn)
        return None

    def top2(self) -> tuple[str, int] | None:
        if len(self.top_logprobs_mn) >= 2:
            return self.top_logprobs_mn[1]
        return None

    def lookup_token_mn(self, candidate: str) -> int | None:
        for tok, lp in self.top_logprobs_mn:
            if tok == candidate:
                return lp
        if candidate == self.token and self.logprob_mn is not None:
            return self.logprob_mn
        return None

    def min_topk_mn(self) -> int | None:
        if self.top_logprobs_mn:
            return min(lp for _, lp in self.top_logprobs_mn)
        return self.logprob_mn

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "logprob_mn": self.logprob_mn,
            "top_logprobs_mn": [{"token": t, "logprob_mn": lp} for t, lp in self.top_logprobs_mn],
        }


@dataclasses.dataclass
class SlotMetadata:
    """Discovered OpenAI-compatible slot capabilities & pinned hashes."""

    slot_name: str
    base_url: str
    healthy: bool
    model_id: str = ""
    model_weights_sha256: str = ""
    chat_template_sha256: str = ""
    quantization: str = ""
    total_slots: int = 1
    system_fingerprint: str = ""
    reasoning_budget_supported: bool = True
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class SlotCompletion:
    """Captured deterministic inference completion from one slot."""

    slot_name: str
    prompt_id: str
    batch_index: int
    concurrency: int
    output_text: str
    output_sha256: str
    tokens: list[TokenLogprob]
    has_logprobs: bool
    reasoning_text: str = ""
    reasoning_tokens: int = 0
    finish_reason: str = "stop"
    system_fingerprint: str = ""
    reported_weights_sha256: str = ""
    reported_template_sha256: str = ""
    reported_quantization: str = ""
    latency_ms: float = 0.0
    http_status: int = 200
    error: str = ""

    def token_strings(self) -> list[str]:
        return [t.token for t in self.tokens]

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "slot_name": self.slot_name,
            "prompt_id": self.prompt_id,
            "batch_index": self.batch_index,
            "concurrency": self.concurrency,
            "output_sha256": self.output_sha256,
            "token_count": len(self.tokens),
            "has_logprobs": self.has_logprobs,
            "reasoning_tokens": self.reasoning_tokens,
            "finish_reason": self.finish_reason,
            "system_fingerprint": self.system_fingerprint,
            "reported_weights_sha256": self.reported_weights_sha256,
            "reported_template_sha256": self.reported_template_sha256,
            "reported_quantization": self.reported_quantization,
            "latency_ms": round(self.latency_ms, 3),
            "http_status": self.http_status,
            "error": self.error,
        }


@dataclasses.dataclass
class TrialComparison:
    """Cross-slot comparison & drift-vs-substitution verdict for a single prompt trial."""

    prompt_id: str
    batch_index: int
    concurrency: int
    verdict: str
    should_slash: bool
    reason: str
    canonical_config_ok: bool
    pins_match: bool
    pins_verified_by_slots: bool
    exact_text_match: bool
    exact_token_match: bool
    exact_token_match_bps: int
    token_count_a: int
    token_count_b: int
    first_divergent_index: int | None
    claimed_token_a: str
    observed_token_b: str
    claimed_in_topk_b: bool
    top1_mn_b: int | None
    top2_mn_b: int | None
    confidence_gap_mn_b: int | None
    margin_gap_mn: int
    eps_tie_mn: int
    prefix_match_len: int
    prefix_max_lp_drift_mn: int
    prefix_mean_lp_drift_mn: float
    prefix_lp_deltas_mn: list[int]
    near_tie_positions_b: int
    total_scored_positions_b: int
    output_sha256_a: str
    output_sha256_b: str
    quantization_a: str = ""
    quantization_b: str = ""
    reasoning_tokens_a: int = 0
    reasoning_tokens_b: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        # Keep serialized report compact while preserving all aggregate stats
        data["prefix_lp_deltas_count"] = len(self.prefix_lp_deltas_mn)
        del data["prefix_lp_deltas_mn"]
        return data


@dataclasses.dataclass
class FalseSlashAnalysis:
    """Analytical + empirical false-slash probability model under `eps_tie_mn`."""

    eps_tie_mn: int
    sigma_drift_mn: float
    sequence_length: int
    near_tie_rate: float
    z_score: float | None
    per_token_tail_prob: float
    effective_step_prob: float
    analytical_false_slash_prob: float
    analytical_false_slash_pct: float
    analytical_false_slash_formatted: str
    empirical_honest_trials: int
    empirical_false_slashes: int
    empirical_false_slash_bps: int
    empirical_false_slash_pct: float
    empirical_false_slash_formatted: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# Pure-Stdlib HTTP Client for OpenAI-Compatible Inference Slots
# ---------------------------------------------------------------------------


def http_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    """Send an HTTP/HTTPS JSON request using stdlib `http.client` with guaranteed cleanup."""
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"URL missing host: {url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "p4i-kv-determinism/1.0",
    }
    if headers:
        req_headers.update(headers)

    body_bytes: bytes | None = None
    if payload is not None:
        body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
        req_headers["Content-Length"] = str(len(body_bytes))

    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout_sec, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_sec)

    try:
        conn.request(method.upper(), path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if not raw:
            return resp.status, {}, resp_headers
        try:
            decoded = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            decoded = {"raw_text": raw.decode("utf-8", errors="replace")}
        if not isinstance(decoded, dict):
            decoded = {"data": decoded}
        return resp.status, decoded, resp_headers
    finally:
        conn.close()


def _auth_headers(api_key: str) -> dict[str, str]:
    key = (api_key or "").strip()
    if key:
        return {"Authorization": f"Bearer {key}"}
    return {}


def probe_slot_metadata(
    base_url: str,
    slot_name: str,
    *,
    api_key: str = "",
    timeout_sec: float = 15.0,
) -> SlotMetadata:
    """Probe `/health`, `/v1/models`, and optional `/props` on an OpenAI-compatible slot."""
    root_url, v1_url = normalize_openai_base_url(base_url)
    hdrs = _auth_headers(api_key)

    healthy = False
    model_id = ""
    weights_sha = ""
    template_sha = ""
    quantization = ""
    total_slots = 1
    sys_fp = ""
    rb_supported = True
    errors: list[str] = []

    # 1. /health (optional on some non-llama.cpp endpoints)
    try:
        st, body, _ = http_json_request(f"{root_url}/health", headers=hdrs, timeout_sec=timeout_sec)
        if 200 <= st < 300:
            status_val = str(body.get("status", "ok")).lower()
            healthy = status_val in ("ok", "healthy", "ready", "")
    except Exception as exc:
        errors.append(f"health:{exc}")

    # 2. /v1/models (standard OpenAI endpoint)
    try:
        st, body, resp_hdrs = http_json_request(f"{v1_url}/models", headers=hdrs, timeout_sec=timeout_sec)
        if 200 <= st < 300:
            healthy = True
            data = body.get("data")
            if isinstance(data, list) and data:
                first = data[0] if isinstance(data[0], dict) else {}
                model_id = str(first.get("id") or "")
                weights_sha = str(first.get("model_weights_sha256") or "").strip().lower()
                template_sha = str(first.get("chat_template_sha256") or "").strip().lower()
                quantization = str(first.get("quantization") or "")
                sys_fp = str(first.get("system_fingerprint") or "")
                if "reasoning_budget_supported" in first:
                    rb_supported = bool(first["reasoning_budget_supported"])
            weights_sha = weights_sha or resp_hdrs.get("x-p4i-model-weights-sha256", "").strip().lower()
            template_sha = template_sha or resp_hdrs.get("x-p4i-chat-template-sha256", "").strip().lower()
        else:
            errors.append(f"models:HTTP_{st}")
    except Exception as exc:
        errors.append(f"models:{exc}")

    # 3. /props (llama-server & p4i-aware slots; skip if slot already unreachable)
    if healthy:
        try:
            st, body, _ = http_json_request(f"{root_url}/props", headers=hdrs, timeout_sec=timeout_sec)
            if 200 <= st < 300 and isinstance(body, dict):
                if not weights_sha:
                    weights_sha = str(body.get("model_weights_sha256") or "").strip().lower()
                if not template_sha:
                    template_sha = str(body.get("chat_template_sha256") or "").strip().lower()
                    if not template_sha and isinstance(body.get("chat_template"), str) and body["chat_template"]:
                        template_sha = sha256_hex(body["chat_template"].encode("utf-8"))
                if not quantization:
                    quantization = str(body.get("quantization") or "")
                if isinstance(body.get("total_slots"), int) and body["total_slots"] > 0:
                    total_slots = int(body["total_slots"])
                if not sys_fp:
                    sys_fp = str(body.get("system_fingerprint") or "")
        except Exception:
            # `/props` is optional on vLLM / SGLang / generic OpenAI endpoints
            pass

    return SlotMetadata(
        slot_name=slot_name,
        base_url=v1_url,
        healthy=healthy,
        model_id=model_id,
        model_weights_sha256=weights_sha,
        chat_template_sha256=template_sha,
        quantization=quantization,
        total_slots=total_slots,
        system_fingerprint=sys_fp,
        reasoning_budget_supported=rb_supported,
        error="" if healthy else "; ".join(errors),
    )


def _parse_openai_logprobs(choice: dict[str, Any], fallback_text: str) -> tuple[list[TokenLogprob], bool]:
    """Parse OpenAI `choices[0].logprobs.content` into exact milli-nat `TokenLogprob` entries."""
    lp_block = choice.get("logprobs")
    if isinstance(lp_block, dict) and isinstance(lp_block.get("content"), list) and lp_block["content"]:
        tokens: list[TokenLogprob] = []
        for entry in lp_block["content"]:
            if not isinstance(entry, dict):
                continue
            tok = str(entry.get("token", ""))
            raw_lp = entry.get("logprob")
            lp_mn = nats_to_milli_nats(raw_lp) if isinstance(raw_lp, (int, float)) and not isinstance(raw_lp, bool) else None
            top_items: list[tuple[str, int]] = []
            raw_top = entry.get("top_logprobs")
            if isinstance(raw_top, list):
                for item in raw_top:
                    if not isinstance(item, dict):
                        continue
                    t_str = str(item.get("token", ""))
                    t_lp = item.get("logprob")
                    if isinstance(t_lp, (int, float)) and not isinstance(t_lp, bool):
                        top_items.append((t_str, nats_to_milli_nats(t_lp)))
            # Sort strictly descending by logprob_mn, tie-breaking deterministically by token
            top_items.sort(key=lambda pair: (-pair[1], pair[0]))
            tokens.append(TokenLogprob(token=tok, logprob_mn=lp_mn, top_logprobs_mn=tuple(top_items)))
        if tokens:
            return tokens, True

    # Fallback: tokenize plain text deterministically when live endpoint omitted logprobs
    fallback_toks = [TokenLogprob(token=t, logprob_mn=None, top_logprobs_mn=()) for t in tokenize_fallback(fallback_text)]
    return fallback_toks, False


def query_slot_completion(
    base_url: str,
    slot_name: str,
    model: str,
    messages: Sequence[dict[str, Any]],
    config: CanonicalDecodingConfig,
    *,
    prompt_id: str,
    batch_index: int = 0,
    concurrency: int = 1,
    api_key: str = "",
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> SlotCompletion:
    """Execute one canonical `/v1/chat/completions` request against an OpenAI-compatible slot."""
    _, v1_url = normalize_openai_base_url(base_url)
    url = f"{v1_url}/chat/completions"
    payload = config.to_openai_payload(messages, model)
    headers = _auth_headers(api_key)
    headers["X-P4I-Batch-Concurrency"] = str(concurrency)
    headers["X-P4I-Batch-Index"] = str(batch_index)

    t0 = time.perf_counter()
    try:
        status, body, resp_hdrs = http_json_request(
            url,
            method="POST",
            payload=payload,
            headers=headers,
            timeout_sec=timeout_sec,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
    except Exception as exc:
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return SlotCompletion(
            slot_name=slot_name,
            prompt_id=prompt_id,
            batch_index=batch_index,
            concurrency=concurrency,
            output_text="",
            output_sha256=sha256_hex(b""),
            tokens=[],
            has_logprobs=False,
            latency_ms=latency_ms,
            http_status=0,
            error=f"request_error:{exc}",
        )

    if status < 200 or status >= 300:
        return SlotCompletion(
            slot_name=slot_name,
            prompt_id=prompt_id,
            batch_index=batch_index,
            concurrency=concurrency,
            output_text="",
            output_sha256=sha256_hex(b""),
            tokens=[],
            has_logprobs=False,
            latency_ms=latency_ms,
            http_status=status,
            error=f"http_status_{status}:{body.get('error', '')}",
        )

    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return SlotCompletion(
            slot_name=slot_name,
            prompt_id=prompt_id,
            batch_index=batch_index,
            concurrency=concurrency,
            output_text="",
            output_sha256=sha256_hex(b""),
            tokens=[],
            has_logprobs=False,
            latency_ms=latency_ms,
            http_status=status,
            error="missing_choices",
        )

    choice0 = choices[0]
    msg = choice0.get("message") if isinstance(choice0.get("message"), dict) else {}
    out_text = str(msg.get("content") or "")
    reasoning_text = str(msg.get("reasoning_content") or "")
    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
    comp_details = usage.get("completion_tokens_details") if isinstance(usage.get("completion_tokens_details"), dict) else {}
    raw_r_tokens = comp_details.get("reasoning_tokens", usage.get("reasoning_tokens", 0))
    if isinstance(raw_r_tokens, int) and not isinstance(raw_r_tokens, bool) and raw_r_tokens >= 0:
        reasoning_tokens = raw_r_tokens
    else:
        reasoning_tokens = len(tokenize_fallback(reasoning_text)) if reasoning_text else 0

    tokens, has_lp = _parse_openai_logprobs(choice0, out_text)
    attest = body.get("p4i_attestation") if isinstance(body.get("p4i_attestation"), dict) else {}
    rep_weights = str(
        attest.get("model_weights_sha256")
        or resp_hdrs.get("x-p4i-model-weights-sha256")
        or ""
    ).strip().lower()
    rep_template = str(
        attest.get("chat_template_sha256")
        or resp_hdrs.get("x-p4i-chat-template-sha256")
        or ""
    ).strip().lower()
    rep_quant = str(
        attest.get("quantization")
        or resp_hdrs.get("x-p4i-quantization")
        or ""
    ).strip()

    return SlotCompletion(
        slot_name=slot_name,
        prompt_id=prompt_id,
        batch_index=batch_index,
        concurrency=concurrency,
        output_text=out_text,
        output_sha256=sha256_hex(out_text.encode("utf-8")),
        tokens=tokens,
        has_logprobs=has_lp,
        reasoning_text=reasoning_text,
        reasoning_tokens=reasoning_tokens,
        finish_reason=str(choice0.get("finish_reason") or "stop"),
        system_fingerprint=str(body.get("system_fingerprint") or ""),
        reported_weights_sha256=rep_weights,
        reported_template_sha256=rep_template,
        reported_quantization=rep_quant,
        latency_ms=latency_ms,
        http_status=status,
        error="",
    )


# ---------------------------------------------------------------------------
# Exact Comparison & Drift-vs-Substitution Classifier
# ---------------------------------------------------------------------------


def compare_slot_completions(
    comp_a: SlotCompletion,
    comp_b: SlotCompletion,
    config: CanonicalDecodingConfig,
    *,
    meta_a: SlotMetadata | None = None,
    meta_b: SlotMetadata | None = None,
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    prefix_drift_max_mn: int = DEFAULT_PREFIX_DRIFT_MAX_MN,
    require_pins: bool = True,
    require_slot_attestation: bool = False,
    allow_cross_quant: bool = False,
) -> TrialComparison:
    """Compare Worker Slot A against Verifier Slot B and classify drift vs substitution.

    Classification rules:
      1. Reject non-canonical decoding configs (`CONFIG_NON_CANONICAL`).
      2. Enforce pinned `model_weights_sha256` & `chat_template_sha256` when reported
         (or fail closed if `require_slot_attestation=True` and pins are missing),
         unless `allow_cross_quant=True` for quantization calibration.
      3. Enforce exact `reasoning_budget` compliance (no budget overflow or omitted reasoning).
      4. Compare exact token streams and shared-prefix logprob deltas in exact integer
         milli-nats:
         - Identical tokens & zero logit drift -> `EXACT_DETERMINISTIC_MATCH`.
         - Identical tokens with bounded numeric jitter `<= eps_tie_mn` -> `KV_BATCH_FLOAT_DRIFT` (no slash).
         - Token divergence at `t*` where `claimed_token_a` is in Slot B's top-k AND
           `margin_gap_mn(t*) <= eps_tie_mn` AND `prefix_max_lp_drift_mn <= max(eps_tie_mn, prefix_drift_max_mn)`
           -> `KV_BATCH_FLOAT_DRIFT` (or `QUANTIZATION_MISMATCH_DRIFT` in cross-quant mode), **no slash**.
         - Token divergence at `t*` with `margin_gap_mn(t*) > eps_tie_mn`, or `claimed_token_a`
           absent from Slot B's top-k, or severe prefix logit shift `> eps_tie_mn`
           -> `MODEL_SUBSTITUTION_DETECTED`, **slashable**.
    """
    require_exact_int(eps_tie_mn, "eps_tie_mn", minimum=0)
    require_exact_int(prefix_drift_max_mn, "prefix_drift_max_mn", minimum=0)

    canonical_ok, cfg_errors = config.validate(require_pins=require_pins)
    weights_a = comp_a.reported_weights_sha256 or (meta_a.model_weights_sha256 if meta_a else "")
    weights_b = comp_b.reported_weights_sha256 or (meta_b.model_weights_sha256 if meta_b else "")
    tmpl_a = comp_a.reported_template_sha256 or (meta_a.chat_template_sha256 if meta_a else "")
    tmpl_b = comp_b.reported_template_sha256 or (meta_b.chat_template_sha256 if meta_b else "")
    quant_a = comp_a.reported_quantization or (meta_a.quantization if meta_a else "")
    quant_b = comp_b.reported_quantization or (meta_b.quantization if meta_b else "")

    exp_weights = config.model_weights_sha256.strip().lower()
    exp_tmpl = config.chat_template_sha256.strip().lower()

    # Check pin consistency
    pin_issues: list[str] = []
    if require_pins:
        if require_slot_attestation:
            if not weights_a:
                pin_issues.append("slot_a_missing_weights_sha256_attestation")
            if not weights_b:
                pin_issues.append("slot_b_missing_weights_sha256_attestation")
            if not tmpl_a:
                pin_issues.append("slot_a_missing_template_sha256_attestation")
            if not tmpl_b:
                pin_issues.append("slot_b_missing_template_sha256_attestation")
        if weights_a and weights_a != exp_weights:
            pin_issues.append("slot_a_weights_sha256_mismatch")
        if weights_b and weights_b != exp_weights:
            pin_issues.append("slot_b_weights_sha256_mismatch")
        if weights_a and weights_b and weights_a != weights_b:
            pin_issues.append("cross_slot_weights_sha256_mismatch")
        if tmpl_a and tmpl_a != exp_tmpl:
            pin_issues.append("slot_a_template_sha256_mismatch")
        if tmpl_b and tmpl_b != exp_tmpl:
            pin_issues.append("slot_b_template_sha256_mismatch")
        if tmpl_a and tmpl_b and tmpl_a != tmpl_b:
            pin_issues.append("cross_slot_template_sha256_mismatch")
    pins_match = len(pin_issues) == 0
    pins_verified_by_slots = (
        pins_match
        and bool(weights_a and weights_b and tmpl_a and tmpl_b)
        and weights_a == weights_b == exp_weights
        and tmpl_a == tmpl_b == exp_tmpl
    )

    toks_a = comp_a.tokens
    toks_b = comp_b.tokens
    n_a = len(toks_a)
    n_b = len(toks_b)
    min_len = min(n_a, n_b)
    max_len = max(n_a, n_b)

    # Exact token alignment & first divergent index t*
    first_div: int | None = None
    matched_positions = 0
    for idx in range(min_len):
        if toks_a[idx].token == toks_b[idx].token:
            matched_positions += 1
        elif first_div is None:
            first_div = idx
    if first_div is None and n_a != n_b:
        first_div = min_len

    prefix_len = first_div if first_div is not None else min_len
    exact_token_match = first_div is None and n_a == n_b
    exact_text_match = (comp_a.output_text == comp_b.output_text) and exact_token_match
    if max_len == 0:
        exact_token_match_bps = DEFAULT_BPS_SCALE if exact_text_match else 0
    else:
        exact_token_match_bps = (matched_positions * DEFAULT_BPS_SCALE) // max_len

    # Measure shared-prefix logprob deltas (pure KV-cache / batch float jitter signal)
    prefix_deltas: list[int] = []
    for idx in range(prefix_len):
        lp_a = toks_a[idx].logprob_mn
        lp_b = toks_b[idx].logprob_mn
        if lp_a is not None and lp_b is not None:
            prefix_deltas.append(lp_a - lp_b)

    if prefix_deltas:
        abs_deltas = [abs(d) for d in prefix_deltas]
        prefix_max_drift = max(abs_deltas)
        prefix_mean_drift = round(sum(abs_deltas) / len(abs_deltas), 3)
    else:
        prefix_max_drift = 0
        prefix_mean_drift = 0.0

    # Measure empirical near-tie rate on Slot B's scored positions
    near_tie_positions_b = 0
    total_scored_positions_b = 0
    for tb in toks_b:
        t1 = tb.top1()
        t2 = tb.top2()
        if t1 is not None and t2 is not None:
            total_scored_positions_b += 1
            if (t1[1] - t2[1]) <= eps_tie_mn:
                near_tie_positions_b += 1

    # Evaluate first divergent token t* against Slot B's top_logprobs on identical prefix
    claimed_tok_a = ""
    observed_tok_b = ""
    claimed_in_topk_b = True
    top1_mn_b: int | None = None
    top2_mn_b: int | None = None
    conf_gap_b: int | None = None
    margin_gap_mn = 0

    if first_div is not None:
        claimed_tok_a = toks_a[first_div].token if first_div < n_a else "<EOS>"
        observed_tok_b = toks_b[first_div].token if first_div < n_b else "<EOS>"
        if first_div < n_b:
            tb = toks_b[first_div]
            t1 = tb.top1()
            t2 = tb.top2()
            if t1 is not None:
                top1_mn_b = t1[1]
            if t2 is not None:
                top2_mn_b = t2[1]
            if top1_mn_b is not None and top2_mn_b is not None:
                conf_gap_b = max(0, top1_mn_b - top2_mn_b)

            if comp_b.has_logprobs and top1_mn_b is not None:
                claimed_lp_b = tb.lookup_token_mn(claimed_tok_a)
                if claimed_lp_b is not None:
                    claimed_in_topk_b = True
                    margin_gap_mn = max(0, top1_mn_b - claimed_lp_b)
                else:
                    claimed_in_topk_b = False
                    min_topk = tb.min_topk_mn()
                    lower_bound = (top1_mn_b - min_topk) if min_topk is not None else 0
                    # Absent from top-k means true margin gap strictly exceeds top-k floor
                    margin_gap_mn = max(eps_tie_mn + 1, lower_bound + 1)
            else:
                claimed_in_topk_b = False
                margin_gap_mn = eps_tie_mn + (DEFAULT_BPS_SCALE - exact_token_match_bps) + 1
        else:
            # Length truncation / premature EOS mismatch
            claimed_in_topk_b = False
            margin_gap_mn = eps_tie_mn + (DEFAULT_BPS_SCALE - exact_token_match_bps) + 1

    # Early error/config/pin gates
    if not canonical_ok:
        verdict = VERDICT_CONFIG_NON_CANONICAL
        should_slash = False
        reason = "; ".join(cfg_errors)
    elif comp_a.error or comp_b.error:
        verdict = VERDICT_SLOT_ERROR
        should_slash = False
        reason = f"slot_a={comp_a.error or 'ok'}; slot_b={comp_b.error or 'ok'}"
    elif not pins_match and not allow_cross_quant:
        verdict = VERDICT_PIN_MISMATCH
        should_slash = True
        reason = "; ".join(pin_issues)
    elif (
        comp_a.reasoning_tokens > config.reasoning_budget
        or (config.reasoning_budget > 0 and comp_b.reasoning_tokens > 0 and comp_a.reasoning_tokens == 0)
    ):
        verdict = VERDICT_BUDGET_VIOLATION
        should_slash = True
        reason = (
            f"reasoning_budget={config.reasoning_budget} violated: "
            f"slot_a={comp_a.reasoning_tokens}, slot_b={comp_b.reasoning_tokens}"
        )
    elif first_div is None and exact_text_match:
        if prefix_max_drift == 0:
            verdict = VERDICT_EXACT_MATCH
            should_slash = False
            reason = "bit_exact_tokens_and_logprobs"
        elif prefix_max_drift <= eps_tie_mn:
            if allow_cross_quant and quant_a and quant_b and quant_a != quant_b:
                verdict = VERDICT_QUANT_DRIFT
                reason = f"exact_tokens_with_cross_quant_jitter_max_{prefix_max_drift}mn"
            else:
                verdict = VERDICT_KV_BATCH_DRIFT
                reason = f"exact_tokens_with_kv_batch_jitter_max_{prefix_max_drift}mn"
            should_slash = False
        else:
            if allow_cross_quant:
                verdict = VERDICT_QUANT_DRIFT
                should_slash = False
                reason = f"exact_tokens_but_cross_quant_logit_shift_{prefix_max_drift}mn"
            else:
                verdict = VERDICT_MODEL_SUBSTITUTION
                should_slash = True
                reason = f"severe_prefix_logit_divergence_{prefix_max_drift}mn_gt_eps_{eps_tie_mn}mn"
    else:
        # Divergence occurred at index t* (`first_div`)
        cross_quant_pair = allow_cross_quant and bool(quant_a and quant_b and quant_a != quant_b)
        max_prefix_tol = max(eps_tie_mn, prefix_drift_max_mn)
        if claimed_in_topk_b and margin_gap_mn <= eps_tie_mn and prefix_max_drift <= max_prefix_tol:
            verdict = VERDICT_QUANT_DRIFT if cross_quant_pair else VERDICT_KV_BATCH_DRIFT
            should_slash = False
            reason = (
                f"near_tie_flip_at_t={first_div}: margin_gap={margin_gap_mn}mn <= eps={eps_tie_mn}mn "
                f"(prefix_max_drift={prefix_max_drift}mn)"
            )
        else:
            if cross_quant_pair:
                verdict = VERDICT_QUANT_DRIFT
                should_slash = False
                reason = (
                    f"cross_quant_divergence_at_t={first_div}: margin_gap={margin_gap_mn}mn > eps={eps_tie_mn}mn "
                    f"({quant_a}_vs_{quant_b})"
                )
            else:
                verdict = VERDICT_MODEL_SUBSTITUTION
                should_slash = True
                reason = (
                    f"high_confidence_divergence_at_t={first_div}: claimed={claimed_tok_a!r} vs "
                    f"top1={observed_tok_b!r}, margin_gap={margin_gap_mn}mn > eps={eps_tie_mn}mn "
                    f"(claimed_in_topk={claimed_in_topk_b})"
                )

    return TrialComparison(
        prompt_id=comp_a.prompt_id,
        batch_index=comp_a.batch_index,
        concurrency=comp_a.concurrency,
        verdict=verdict,
        should_slash=should_slash,
        reason=reason,
        canonical_config_ok=canonical_ok,
        pins_match=pins_match,
        pins_verified_by_slots=pins_verified_by_slots,
        exact_text_match=exact_text_match,
        exact_token_match=exact_token_match,
        exact_token_match_bps=exact_token_match_bps,
        token_count_a=n_a,
        token_count_b=n_b,
        first_divergent_index=first_div,
        claimed_token_a=claimed_tok_a,
        observed_token_b=observed_tok_b,
        claimed_in_topk_b=claimed_in_topk_b,
        top1_mn_b=top1_mn_b,
        top2_mn_b=top2_mn_b,
        confidence_gap_mn_b=conf_gap_b,
        margin_gap_mn=margin_gap_mn,
        eps_tie_mn=eps_tie_mn,
        prefix_match_len=prefix_len,
        prefix_max_lp_drift_mn=prefix_max_drift,
        prefix_mean_lp_drift_mn=prefix_mean_drift,
        prefix_lp_deltas_mn=prefix_deltas,
        near_tie_positions_b=near_tie_positions_b,
        total_scored_positions_b=total_scored_positions_b,
        output_sha256_a=comp_a.output_sha256,
        output_sha256_b=comp_b.output_sha256,
        quantization_a=quant_a,
        quantization_b=quant_b,
        reasoning_tokens_a=comp_a.reasoning_tokens,
        reasoning_tokens_b=comp_b.reasoning_tokens,
    )


# ---------------------------------------------------------------------------
# False-Slash Probability & `eps_tie_mn` Sensitivity Sweep
# ---------------------------------------------------------------------------


def estimate_drift_sigma_mn(comparisons: Sequence[TrialComparison]) -> float:
    """Estimate per-token logit drift standard deviation (in milli-nats) from shared prefixes."""
    deltas: list[int] = []
    for cmp_res in comparisons:
        deltas.extend(cmp_res.prefix_lp_deltas_mn)
    if not deltas:
        return 0.0
    # RMS around zero models signed cross-slot float perturbation delta ~ N(0, sigma^2)
    mean_sq = sum(d * d for d in deltas) / len(deltas)
    return round(math.sqrt(mean_sq), 4)


def compute_false_slash_probability(
    *,
    eps_tie_mn: int,
    sigma_drift_mn: float,
    sequence_length: int,
    near_tie_rate: float = 1.0,
    empirical_honest_trials: int = 0,
    empirical_false_slashes: int = 0,
) -> FalseSlashAnalysis:
    """Compute analytical & empirical false-slash probability for an honest same-model peer.

    Models per-token KV-cache / batch-size float perturbation as `delta ~ N(0, sigma^2)`.
    A single position can falsely exceed `eps_tie_mn` with two-sided tail probability:
      `p_tail = erfc(eps_tie_mn / (sigma_drift_mn * sqrt(2)))`
    Scaled by `near_tie_rate` (default `1.0` for a conservative upper bound across all
    `T = sequence_length` tokens), the sequence false-slash probability is:
      `P_seq = 1 - (1 - p_step)^T = -expm1(T * log1p(-p_step))`
    """
    require_exact_int(eps_tie_mn, "eps_tie_mn", minimum=0)
    require_exact_int(sequence_length, "sequence_length", minimum=1)
    require_exact_int(empirical_honest_trials, "empirical_honest_trials", minimum=0)
    require_exact_int(empirical_false_slashes, "empirical_false_slashes", minimum=0)
    if sigma_drift_mn < 0.0 or math.isnan(sigma_drift_mn) or math.isinf(sigma_drift_mn):
        raise ValueError(f"sigma_drift_mn must be finite >= 0, got {sigma_drift_mn!r}")
    nt_rate = max(0.0, min(1.0, float(near_tie_rate)))

    if sigma_drift_mn == 0.0:
        z_score: float | None = None
        per_token_tail = 0.0
    elif eps_tie_mn == 0:
        z_score = 0.0
        per_token_tail = 1.0
    else:
        z_score = round(eps_tie_mn / sigma_drift_mn, 4)
        per_token_tail = math.erfc(eps_tie_mn / (sigma_drift_mn * math.sqrt(2.0)))

    effective_step = min(1.0, per_token_tail * nt_rate)
    if effective_step <= 0.0:
        seq_prob = 0.0
    elif effective_step >= 1.0:
        seq_prob = 1.0
    else:
        seq_prob = -math.expm1(sequence_length * math.log1p(-effective_step))
        seq_prob = max(0.0, min(1.0, seq_prob))

    seq_pct = round(seq_prob * 100.0, 6)
    if empirical_honest_trials > 0:
        emp_bps = (empirical_false_slashes * DEFAULT_BPS_SCALE) // empirical_honest_trials
        emp_pct = round((empirical_false_slashes * 100.0) / empirical_honest_trials, 4)
    else:
        emp_bps = 0
        emp_pct = 0.0

    return FalseSlashAnalysis(
        eps_tie_mn=eps_tie_mn,
        sigma_drift_mn=round(sigma_drift_mn, 4),
        sequence_length=sequence_length,
        near_tie_rate=round(nt_rate, 6),
        z_score=z_score,
        per_token_tail_prob=per_token_tail,
        effective_step_prob=effective_step,
        analytical_false_slash_prob=seq_prob,
        analytical_false_slash_pct=seq_pct,
        analytical_false_slash_formatted=f"{seq_prob * 100.0:.2f}%",
        empirical_honest_trials=empirical_honest_trials,
        empirical_false_slashes=empirical_false_slashes,
        empirical_false_slash_bps=emp_bps,
        empirical_false_slash_pct=emp_pct,
        empirical_false_slash_formatted=f"{emp_pct:.2f}%",
    )


def _would_slash_at_threshold(cmp_res: TrialComparison, eps_mn: int) -> bool:
    """Re-evaluate whether a trial comparison would trigger a slash at threshold `eps_mn`."""
    if cmp_res.verdict in (VERDICT_PIN_MISMATCH, VERDICT_BUDGET_VIOLATION):
        return True
    if cmp_res.verdict in (VERDICT_CONFIG_NON_CANONICAL, VERDICT_SLOT_ERROR):
        return False
    if cmp_res.first_divergent_index is None and cmp_res.exact_text_match:
        return cmp_res.prefix_max_lp_drift_mn > eps_mn
    if not cmp_res.claimed_in_topk_b:
        return True
    return (cmp_res.margin_gap_mn > eps_mn) or (cmp_res.prefix_max_lp_drift_mn > max(eps_mn, DEFAULT_PREFIX_DRIFT_MAX_MN))


def sweep_eps_tie_thresholds(
    honest_comparisons: Sequence[TrialComparison],
    substitution_comparisons: Sequence[TrialComparison],
    *,
    thresholds_mn: Sequence[int] = (0, 25, 50, 100, 150, 200, 250, 350, 500),
    sequence_length: int = DEFAULT_MAX_TOKENS,
) -> dict[str, Any]:
    """Sweep `eps_tie_mn` to quantify false-slash vs substitution-catch trade-offs."""
    sigma_mn = estimate_drift_sigma_mn(honest_comparisons)
    total_scored = sum(c.total_scored_positions_b for c in honest_comparisons)
    total_near = sum(c.near_tie_positions_b for c in honest_comparisons)
    emp_near_rate = (total_near / total_scored) if total_scored > 0 else 1.0

    rows: list[dict[str, Any]] = []
    recommended_eps: int | None = None
    for eps_mn in sorted({require_exact_int(x, "threshold_mn", minimum=0) for x in thresholds_mn}):
        h_total = len(honest_comparisons)
        h_false = sum(1 for c in honest_comparisons if _would_slash_at_threshold(c, eps_mn))
        s_total = len(substitution_comparisons)
        s_caught = sum(1 for c in substitution_comparisons if _would_slash_at_threshold(c, eps_mn))

        fsa = compute_false_slash_probability(
            eps_tie_mn=eps_mn,
            sigma_drift_mn=sigma_mn,
            sequence_length=sequence_length,
            near_tie_rate=1.0,  # Conservative upper bound
            empirical_honest_trials=h_total,
            empirical_false_slashes=h_false,
        )
        catch_bps = (s_caught * DEFAULT_BPS_SCALE) // s_total if s_total > 0 else DEFAULT_BPS_SCALE
        catch_pct = round((s_caught * 100.0) / s_total, 2) if s_total > 0 else 100.0

        row = {
            "eps_tie_mn": eps_mn,
            "honest_trials": h_total,
            "honest_false_slashes": h_false,
            "empirical_false_slash_bps": fsa.empirical_false_slash_bps,
            "empirical_false_slash_formatted": fsa.empirical_false_slash_formatted,
            "analytical_false_slash_formatted": fsa.analytical_false_slash_formatted,
            "analytical_false_slash_prob": fsa.analytical_false_slash_prob,
            "substitution_trials": s_total,
            "substitution_caught": s_caught,
            "substitution_catch_bps": catch_bps,
            "substitution_catch_pct": catch_pct,
        }
        rows.append(row)
        if (
            recommended_eps is None
            and h_false == 0
            and fsa.analytical_false_slash_prob < 1e-4
            and (s_total == 0 or s_caught == s_total)
        ):
            recommended_eps = eps_mn

    return {
        "estimated_sigma_drift_mn": sigma_mn,
        "empirical_near_tie_rate": round(emp_near_rate, 6),
        "sequence_length": sequence_length,
        "recommended_eps_tie_mn": recommended_eps if recommended_eps is not None else DEFAULT_EPS_TIE_MN,
        "sweep": rows,
    }


# ---------------------------------------------------------------------------
# Concurrent Pair Harness Runner (Works on Both Live & Mock Slots)
# ---------------------------------------------------------------------------


def _run_cross_slot_suite_internal(
    slot_a_url: str,
    slot_b_url: str,
    config: CanonicalDecodingConfig,
    *,
    prompts: Sequence[dict[str, Any]] = CANONICAL_PROBE_SUITE,
    model_a: str = "",
    model_b: str = "",
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    concurrency: int = 1,
    concurrency_b: int | None = None,
    require_pins: bool = True,
    require_slot_attestation: bool = False,
    allow_cross_quant: bool = False,
    api_key_a: str = "",
    api_key_b: str = "",
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> tuple[dict[str, Any], list[TrialComparison]]:
    """Run canonical reproducibility suite concurrently across two OpenAI-compatible slots."""
    require_exact_int(eps_tie_mn, "eps_tie_mn", minimum=0)
    require_exact_int(concurrency, "concurrency", minimum=1)
    conc_b = concurrency if concurrency_b is None else require_exact_int(concurrency_b, "concurrency_b", minimum=1)

    canonical_ok, cfg_errors = config.validate(require_pins=require_pins)
    meta_a = probe_slot_metadata(slot_a_url, "slot-a", api_key=api_key_a, timeout_sec=min(15.0, timeout_sec))
    meta_b = probe_slot_metadata(slot_b_url, "slot-b", api_key=api_key_b, timeout_sec=min(15.0, timeout_sec))

    resolved_model_a = model_a or meta_a.model_id or CANONICAL_MODEL_PROFILES["inkling-iq4"]["model_id"]
    resolved_model_b = model_b or meta_b.model_id or resolved_model_a

    # Build concurrent worklist: each prompt x batch_index in 0..concurrency-1
    tasks: list[tuple[int, dict[str, Any], int]] = []
    task_idx = 0
    for prompt in prompts:
        for batch_idx in range(concurrency):
            tasks.append((task_idx, prompt, batch_idx))
            task_idx += 1

    results_a: dict[int, SlotCompletion] = {}
    results_b: dict[int, SlotCompletion] = {}

    if canonical_ok and meta_a.healthy and meta_b.healthy:
        max_workers = max(2, min(32, len(tasks) * 2 + max(0, conc_b - concurrency)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs_a = {
                pool.submit(
                    query_slot_completion,
                    slot_a_url,
                    "slot-a",
                    resolved_model_a,
                    prompt["messages"],
                    config,
                    prompt_id=str(prompt["prompt_id"]),
                    batch_index=b_idx,
                    concurrency=concurrency,
                    api_key=api_key_a,
                    timeout_sec=timeout_sec,
                ): tid
                for tid, prompt, b_idx in tasks
            }
            futs_b = {
                pool.submit(
                    query_slot_completion,
                    slot_b_url,
                    "slot-b",
                    resolved_model_b,
                    prompt["messages"],
                    config,
                    prompt_id=str(prompt["prompt_id"]),
                    batch_index=b_idx,
                    concurrency=conc_b,
                    api_key=api_key_b,
                    timeout_sec=timeout_sec,
                ): tid
                for tid, prompt, b_idx in tasks
            }
            # Launch optional background load requests on Slot B when testing asymmetric batch size B_a != B_b
            extra_b_futs: list[concurrent.futures.Future[SlotCompletion]] = []
            if conc_b > concurrency and prompts:
                for extra_idx in range(concurrency, conc_b):
                    p = prompts[extra_idx % len(prompts)]
                    extra_b_futs.append(
                        pool.submit(
                            query_slot_completion,
                            slot_b_url,
                            "slot-b",
                            resolved_model_b,
                            p["messages"],
                            config,
                            prompt_id=f"{p['prompt_id']}_bg_{extra_idx}",
                            batch_index=extra_idx,
                            concurrency=conc_b,
                            api_key=api_key_b,
                            timeout_sec=timeout_sec,
                        )
                    )
            for fut, tid in futs_a.items():
                results_a[tid] = fut.result()
            for fut, tid in futs_b.items():
                results_b[tid] = fut.result()
            for fut in extra_b_futs:
                fut.result()
    else:
        err_msg = "; ".join(cfg_errors) if not canonical_ok else f"unhealthy_slot(a={meta_a.healthy},b={meta_b.healthy})"
        for tid, prompt, b_idx in tasks:
            empty = SlotCompletion(
                slot_name="slot-a",
                prompt_id=str(prompt["prompt_id"]),
                batch_index=b_idx,
                concurrency=concurrency,
                output_text="",
                output_sha256=sha256_hex(b""),
                tokens=[],
                has_logprobs=False,
                http_status=0,
                error="" if not canonical_ok else err_msg,
            )
            results_a[tid] = empty
            results_b[tid] = dataclasses.replace(empty, slot_name="slot-b", concurrency=conc_b)

    comparisons: list[TrialComparison] = []
    for tid, _, _ in tasks:
        comparisons.append(
            compare_slot_completions(
                results_a[tid],
                results_b[tid],
                config,
                meta_a=meta_a,
                meta_b=meta_b,
                eps_tie_mn=eps_tie_mn,
                require_pins=require_pins,
                require_slot_attestation=require_slot_attestation,
                allow_cross_quant=allow_cross_quant,
            )
        )

    verdict_counts: dict[str, int] = {}
    for cmp_res in comparisons:
        verdict_counts[cmp_res.verdict] = verdict_counts.get(cmp_res.verdict, 0) + 1

    exact_trials = sum(1 for c in comparisons if c.exact_token_match)
    slash_trials = sum(1 for c in comparisons if c.should_slash)
    error_trials = sum(1 for c in comparisons if c.verdict in (VERDICT_SLOT_ERROR, VERDICT_CONFIG_NON_CANONICAL))
    total_trials = len(comparisons)
    pins_verified_all = bool(comparisons) and all(c.pins_verified_by_slots for c in comparisons)

    if not canonical_ok:
        overall_verdict = VERDICT_CONFIG_NON_CANONICAL
    elif error_trials > 0:
        overall_verdict = VERDICT_SLOT_ERROR
    elif verdict_counts.get(VERDICT_PIN_MISMATCH, 0) > 0:
        overall_verdict = VERDICT_PIN_MISMATCH
    elif verdict_counts.get(VERDICT_BUDGET_VIOLATION, 0) > 0:
        overall_verdict = VERDICT_BUDGET_VIOLATION
    elif verdict_counts.get(VERDICT_MODEL_SUBSTITUTION, 0) > 0:
        overall_verdict = VERDICT_MODEL_SUBSTITUTION
    elif verdict_counts.get(VERDICT_QUANT_DRIFT, 0) > 0:
        overall_verdict = VERDICT_QUANT_DRIFT
    elif verdict_counts.get(VERDICT_KV_BATCH_DRIFT, 0) > 0:
        overall_verdict = VERDICT_KV_BATCH_DRIFT
    else:
        overall_verdict = VERDICT_EXACT_MATCH

    sigma_mn = estimate_drift_sigma_mn(comparisons)
    avg_len = max(1, round(sum(max(c.token_count_a, c.token_count_b) for c in comparisons) / max(1, total_trials)))
    false_slash = compute_false_slash_probability(
        eps_tie_mn=eps_tie_mn,
        sigma_drift_mn=sigma_mn,
        sequence_length=avg_len,
        near_tie_rate=1.0,
        empirical_honest_trials=total_trials,
        empirical_false_slashes=slash_trials,
    )

    report = {
        "schema_version": SCHEMA_VERSION,
        "protocol_version": PROTOCOL_VERSION,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_verdict": overall_verdict,
        "should_slash": slash_trials > 0,
        "canonical_config_ok": canonical_ok,
        "canonical_config_errors": cfg_errors,
        "pins_verified_by_slots": pins_verified_all,
        "decoding_config": config.to_canonical_dict(),
        "config_fingerprint_sha256": config.config_fingerprint_sha256(),
        "eps_tie_mn": eps_tie_mn,
        "concurrency": concurrency,
        "concurrency_b": conc_b,
        "slot_a": meta_a.to_dict(),
        "slot_b": meta_b.to_dict(),
        "summary": {
            "total_trials": total_trials,
            "exact_token_match_trials": exact_trials,
            "exact_token_match_bps": (exact_trials * DEFAULT_BPS_SCALE) // max(1, total_trials),
            "slash_triggered_trials": slash_trials,
            "max_margin_gap_mn": max((c.margin_gap_mn for c in comparisons), default=0),
            "max_prefix_lp_drift_mn": max((c.prefix_max_lp_drift_mn for c in comparisons), default=0),
            "estimated_sigma_drift_mn": sigma_mn,
            "verdict_counts": verdict_counts,
        },
        "false_slash_analysis": false_slash.to_dict(),
        "trials": [c.to_dict() for c in comparisons],
    }
    return report, comparisons


def run_cross_slot_suite(
    slot_a_url: str,
    slot_b_url: str,
    config: CanonicalDecodingConfig,
    *,
    prompts: Sequence[dict[str, Any]] = CANONICAL_PROBE_SUITE,
    model_a: str = "",
    model_b: str = "",
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    concurrency: int = 1,
    concurrency_b: int | None = None,
    require_pins: bool = True,
    require_slot_attestation: bool = False,
    allow_cross_quant: bool = False,
    api_key_a: str = "",
    api_key_b: str = "",
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Run canonical reproducibility suite concurrently across two OpenAI-compatible slots."""
    report, _ = _run_cross_slot_suite_internal(
        slot_a_url,
        slot_b_url,
        config,
        prompts=prompts,
        model_a=model_a,
        model_b=model_b,
        eps_tie_mn=eps_tie_mn,
        concurrency=concurrency,
        concurrency_b=concurrency_b,
        require_pins=require_pins,
        require_slot_attestation=require_slot_attestation,
        allow_cross_quant=allow_cross_quant,
        api_key_a=api_key_a,
        api_key_b=api_key_b,
        timeout_sec=timeout_sec,
    )
    return report


def run_batch_size_drift_probe(
    slot_a_url: str,
    slot_b_url: str,
    config: CanonicalDecodingConfig,
    *,
    prompts: Sequence[dict[str, Any]] = CANONICAL_PROBE_SUITE,
    batch_size_a: int = 1,
    batch_size_b: int = 4,
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Stress-test batch-size / KV-cache float drift (`batch_size_a` vs `batch_size_b`)."""
    return run_cross_slot_suite(
        slot_a_url,
        slot_b_url,
        config,
        prompts=prompts,
        eps_tie_mn=eps_tie_mn,
        concurrency=batch_size_a,
        concurrency_b=batch_size_b,
        timeout_sec=timeout_sec,
    )


# ---------------------------------------------------------------------------
# Offline Deterministic Mock OpenAI Slot Server (Real Loopback HTTP E2E)
# ---------------------------------------------------------------------------

_HONEST_VOCAB: tuple[str, ...] = (
    "Verified", " canonical", " decoding", " locks", " greedy", " argmax", " tokens",
    " across", " concurrent", " inference", " slots", " using", " pinned", " model",
    " weights", " and", " chat", " template", " digests", " while", " exact", " integer",
    " milli", " nat", " logprob", " margins", " absorb", " minor", " batch", " float",
    " drift", ".",
)

_NEAR_TIE_ALT_VOCAB: tuple[str, ...] = (
    "Confirmed", " strict", " sampling", " binds", " deterministic", " top", " outputs",
    " over", " parallel", " worker", " lanes", " with", " hashed", " weight",
    " files", " plus", " prompt", " format", " hashes", " whereas", " pure", " int",
    " scaled", " log", " likelihood", " bounds", " tolerate", " tiny", " tile", " numeric",
    " jitter", "!",
)

_SUBSTITUTE_VOCAB: tuple[str, ...] = (
    "Cheap", " proxy", " shortcut", " guesses", " generic", " summary", " text",
    " without", " running", " advertised", " neural", " layers", " or", " checking",
    " exact", " cryptographic", " anchors", " because", " smaller", " draft", " models",
    " emit", " completely", " divergent", " token", " streams", " under", " greedy",
    " replay", " verification", " checks", ".",
)


def _det_int(seed_material: str, lo: int, hi: int) -> int:
    """Pure deterministic hash-derived integer in `[lo, hi]`."""
    digest = hashlib.sha256(seed_material.encode("utf-8")).digest()
    val = int.from_bytes(digest[:8], "big")
    return lo + (val % (hi - lo + 1))


def _generate_mock_trace(
    *,
    prompt_key: str,
    seed: int,
    max_tokens: int,
    reasoning_budget: int,
    mode: str,
    batch_concurrency: int,
    batch_index: int,
    call_counter: int,
    top_logprobs: int,
) -> tuple[str, str, int, list[dict[str, Any]]]:
    """Deterministically synthesize OpenAI `logprobs.content` for any mock slot mode."""
    n_tokens = min(max(12, max_tokens), len(_HONEST_VOCAB))
    # Pick 2 deterministic near-tie positions per prompt so float-drift flips are realistic
    tie_pos_1 = _det_int(f"tie1|{prompt_key}|{seed}", 4, min(11, n_tokens - 2))
    tie_pos_2 = _det_int(f"tie2|{prompt_key}|{seed}", min(12, n_tokens - 2), n_tokens - 2)
    tie_positions = {tie_pos_1, tie_pos_2}

    # Build reasoning content respecting or violating `reasoning_budget`
    if mode == "reasoning_budget_violation":
        r_tokens = reasoning_budget + 19
        reasoning_text = " ".join(f"step_{i}" for i in range(r_tokens))
    elif mode == "reasoning_budget_truncated":
        r_tokens = 0
        reasoning_text = ""
    elif reasoning_budget > 0:
        r_tokens = min(reasoning_budget, 8)
        reasoning_text = " ".join(f"step_{i}" for i in range(r_tokens))
    else:
        r_tokens = 0
        reasoning_text = ""

    # Decide whether this prompt/batch experiences a near-tie flip under KV/batch drift
    flip_tie_this_call = (batch_concurrency >= 2 and (batch_index % 2 == 1)) or (
        _det_int(f"flip|{prompt_key}|{seed}", 0, 1) == 1
    )

    lp_content: list[dict[str, Any]] = []
    chosen_pieces: list[str] = []
    diverged_after_tie = False

    for idx in range(n_tokens):
        base_tok = _HONEST_VOCAB[idx]
        alt_tok = _NEAR_TIE_ALT_VOCAB[idx]
        sub_tok = _SUBSTITUTE_VOCAB[idx]
        filler_1 = f" _f1_{idx}"
        filler_2 = f" _f2_{idx}"

        if idx in tie_positions:
            # Genuine near-tie: top1 ~ -0.680, top2 ~ -0.710 (gap = 22..45 mn for tie1, 55..85 mn for tie2)
            base_top1_mn = -680 - _det_int(f"t1|{prompt_key}|{idx}", 0, 20)
            base_gap_mn = (
                _det_int(f"tg|{prompt_key}|{idx}", 22, 38)
                if idx == tie_pos_1
                else _det_int(f"tg2|{prompt_key}|{idx}", 55, 85)
            )
            base_top2_mn = base_top1_mn - base_gap_mn
        else:
            # High-confidence token: top1 ~ -0.025..-0.110, top2 ~ -2.600..-3.800
            base_top1_mn = -25 - _det_int(f"h1|{prompt_key}|{idx}", 0, 85)
            base_top2_mn = base_top1_mn - _det_int(f"hg|{prompt_key}|{idx}", 2400, 3600)

        cands_mn: list[tuple[str, int]] = [
            (base_tok, base_top1_mn),
            (alt_tok, base_top2_mn),
            (filler_1, base_top2_mn - 900),
            (filler_2, base_top2_mn - 1500),
            (sub_tok, base_top2_mn - 2800),
        ]

        if mode == "exact":
            pass
        elif mode == "kv_batch_drift":
            # Realistic FP16/BF16/IQ4 reduction-order jitter: +/- 4..26 mn (sigma ~ 14 mn)
            jit_1 = _det_int(f"kv1|{prompt_key}|{seed}|{idx}|{batch_concurrency}|{batch_index}", -22, 22)
            jit_2 = _det_int(f"kv2|{prompt_key}|{seed}|{idx}|{batch_concurrency}|{batch_index}", -22, 22)
            if idx == tie_pos_1 and flip_tie_this_call:
                # Realistic near-tie flip within eps_tie_mn (top2 overtakes top1 by ~12 mn)
                jit_1 = -24
                jit_2 = +24
            elif idx == tie_pos_1:
                # Bounded jitter without flipping argmax (token-identical drift trial!)
                jit_1 = -5
                jit_2 = +5
            cands_mn = [
                (base_tok, min(-1, base_top1_mn + jit_1)),
                (alt_tok, min(-1, base_top2_mn + jit_2)),
                (filler_1, base_top2_mn - 900 + jit_1 // 2),
                (filler_2, base_top2_mn - 1500 + jit_2 // 2),
                (sub_tok, base_top2_mn - 2800),
            ]
        elif mode == "quant_iq4_vs_q8":
            # Cross-quantization drift: +/- 20..85 mn (sigma ~ 45 mn)
            jit_1 = _det_int(f"q1|{prompt_key}|{seed}|{idx}", -75, 75)
            jit_2 = _det_int(f"q2|{prompt_key}|{seed}|{idx}", -75, 75)
            if idx in tie_positions:
                jit_1 = -55
                jit_2 = +55
            cands_mn = [
                (base_tok, min(-1, base_top1_mn + jit_1)),
                (alt_tok, min(-1, base_top2_mn + jit_2)),
                (filler_1, base_top2_mn - 850),
                (filler_2, base_top2_mn - 1400),
                (sub_tok, base_top2_mn - 2600),
            ]
        elif mode == "model_substitution":
            # Dishonest provider runs a totally different cheap model!
            # Diverges sharply at idx=2 (a high-confidence honest token)
            if idx >= 2:
                cands_mn = [
                    (sub_tok, -40 - _det_int(f"sub|{prompt_key}|{idx}", 0, 50)),
                    (filler_1, -1800),
                    (filler_2, -2400),
                    (alt_tok, -3200),
                    (base_tok, -4100),
                ]
        elif mode == "non_deterministic":
            # Ignores seed: injects call_counter-dependent large sampling shifts
            if (call_counter % 2) == 1 and idx >= 1:
                cands_mn = [
                    (sub_tok, -120),
                    (alt_tok, -950),
                    (base_tok, -1600),
                    (filler_1, -2200),
                    (filler_2, -2900),
                ]

        # Sort descending by milli-nat logprob to pick greedy top-1 token
        cands_mn.sort(key=lambda pair: (-pair[1], pair[0]))
        if diverged_after_tie and mode in ("kv_batch_drift", "quant_iq4_vs_q8"):
            # Simulate realistic autoregressive cascade after a near-tie flip!
            # Notice: on the exact shared prefix 0..t*, Slot B still sees margin_gap_mn(t*) <= eps_tie_mn!
            top_tok, top_lp = cands_mn[0]
            if idx % 3 == 0:
                top_tok = alt_tok
        else:
            top_tok, top_lp = cands_mn[0]
            if idx == tie_pos_1 and top_tok != base_tok:
                diverged_after_tie = True

        chosen_pieces.append(top_tok)
        top_slice = cands_mn[: max(1, min(top_logprobs, len(cands_mn)))]
        lp_content.append(
            {
                "token": top_tok,
                "logprob": round(top_lp / MILLI_NAT_SCALE, 6),
                "bytes": list(top_tok.encode("utf-8")),
                "top_logprobs": [
                    {
                        "token": t,
                        "logprob": round(lp / MILLI_NAT_SCALE, 6),
                        "bytes": list(t.encode("utf-8")),
                    }
                    for t, lp in top_slice
                ],
            }
        )

    return "".join(chosen_pieces), reasoning_text, r_tokens, lp_content


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MockOpenAISlotServer:
    """Deterministic local OpenAI-compatible HTTP slot for offline E2E testing."""

    def __init__(
        self,
        *,
        slot_name: str = "mock-slot",
        mode: str = "exact",
        model_id: str = CANONICAL_MODEL_PROFILES["inkling-iq4"]["model_id"],
        quantization: str = "IQ4_NL",
        model_weights_sha256: str = CANONICAL_MODEL_PROFILES["inkling-iq4"]["model_weights_sha256"],
        chat_template_sha256: str = CANONICAL_MODEL_PROFILES["inkling-iq4"]["chat_template_sha256"],
        total_slots: int = 4,
        omit_logprobs: bool = False,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.slot_name = slot_name
        self.mode = mode
        self.model_id = model_id
        self.quantization = quantization
        self.model_weights_sha256 = model_weights_sha256.strip().lower()
        self.chat_template_sha256 = chat_template_sha256.strip().lower()
        self.total_slots = total_slots
        self.omit_logprobs = omit_logprobs
        self.host = host
        self._requested_port = port
        self._lock = threading.Lock()
        self._call_count = 0
        self._active_requests = 0
        self.max_observed_concurrency = 0
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            return self._requested_port
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    @property
    def system_fingerprint(self) -> str:
        raw = f"{self.slot_name}|{self.model_weights_sha256[:12]}|{self.quantization}".encode("utf-8")
        return f"fp_{sha256_hex(raw)[:12]}"

    def start(self) -> "MockOpenAISlotServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-P4I-Model-Weights-Sha256", parent.model_weights_sha256)
                self.send_header("X-P4I-Chat-Template-Sha256", parent.chat_template_sha256)
                self.send_header("X-P4I-Quantization", parent.quantization)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                path = urllib.parse.urlparse(self.path).path
                if path == "/health":
                    self._send_json(200, {"status": "ok", "slots_idle": parent.total_slots})
                    return
                if path == "/v1/models":
                    self._send_json(
                        200,
                        {
                            "object": "list",
                            "data": [
                                {
                                    "id": parent.model_id,
                                    "object": "model",
                                    "model_weights_sha256": parent.model_weights_sha256,
                                    "chat_template_sha256": parent.chat_template_sha256,
                                    "quantization": parent.quantization,
                                    "system_fingerprint": parent.system_fingerprint,
                                    "reasoning_budget_supported": True,
                                }
                            ],
                        },
                    )
                    return
                if path == "/props":
                    self._send_json(
                        200,
                        {
                            "total_slots": parent.total_slots,
                            "model_weights_sha256": parent.model_weights_sha256,
                            "chat_template_sha256": parent.chat_template_sha256,
                            "quantization": parent.quantization,
                            "system_fingerprint": parent.system_fingerprint,
                        },
                    )
                    return
                self._send_json(404, {"error": f"unknown_path:{path}"})

            def do_POST(self) -> None:
                path = urllib.parse.urlparse(self.path).path
                if path != "/v1/chat/completions":
                    self._send_json(404, {"error": f"unknown_path:{path}"})
                    return
                content_len = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(content_len) if content_len > 0 else b"{}"
                try:
                    req = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError as exc:
                    self._send_json(400, {"error": f"invalid_json:{exc}"})
                    return

                with parent._lock:
                    parent._call_count += 1
                    call_id = parent._call_count
                    parent._active_requests += 1
                    if parent._active_requests > parent.max_observed_concurrency:
                        parent.max_observed_concurrency = parent._active_requests

                try:
                    messages = req.get("messages") or []
                    prompt_key = sha256_hex(canonical_json_bytes(messages))
                    seed = int(req.get("seed", DEFAULT_SEED))
                    max_tokens = int(req.get("max_tokens", DEFAULT_MAX_TOKENS))
                    reasoning_budget = int(req.get("reasoning_budget", 0))
                    want_lp = bool(req.get("logprobs", True)) and not parent.omit_logprobs
                    top_lp = int(req.get("top_logprobs", DEFAULT_TOP_LOGPROBS))
                    b_conc = int(self.headers.get("X-P4I-Batch-Concurrency", "1"))
                    b_idx = int(self.headers.get("X-P4I-Batch-Index", "0"))

                    # Brief deterministic overlap yield so concurrent threads actually overlap
                    if b_conc > 1:
                        time.sleep(0.005)

                    text, r_text, r_toks, lp_items = _generate_mock_trace(
                        prompt_key=prompt_key,
                        seed=seed,
                        max_tokens=max_tokens,
                        reasoning_budget=reasoning_budget,
                        mode=parent.mode,
                        batch_concurrency=b_conc,
                        batch_index=b_idx,
                        call_counter=call_id,
                        top_logprobs=top_lp,
                    )
                    msg_obj: dict[str, Any] = {"role": "assistant", "content": text}
                    if r_text:
                        msg_obj["reasoning_content"] = r_text
                    choice: dict[str, Any] = {
                        "index": 0,
                        "message": msg_obj,
                        "finish_reason": "stop",
                        "logprobs": {"content": lp_items} if want_lp else None,
                    }
                    self._send_json(
                        200,
                        {
                            "id": f"chatcmpl-{prompt_key[:12]}-{call_id}",
                            "object": "chat.completion",
                            "created": 1764633600,
                            "model": parent.model_id,
                            "system_fingerprint": parent.system_fingerprint,
                            "choices": [choice],
                            "usage": {
                                "prompt_tokens": max(1, len(prompt_key) // 4),
                                "completion_tokens": len(lp_items) + r_toks,
                                "total_tokens": max(1, len(prompt_key) // 4) + len(lp_items) + r_toks,
                                "completion_tokens_details": {"reasoning_tokens": r_toks},
                            },
                            "p4i_attestation": {
                                "model_weights_sha256": parent.model_weights_sha256,
                                "chat_template_sha256": parent.chat_template_sha256,
                                "quantization": parent.quantization,
                            },
                        },
                    )
                finally:
                    with parent._lock:
                        parent._active_requests -= 1

        self._server = _ThreadingHTTPServer((self.host, self._requested_port), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockOpenAISlotServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Offline Full-Matrix Self-Test / Demo Suite
# ---------------------------------------------------------------------------


def run_offline_mock_suite(
    *,
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    concurrency: int = 2,
) -> dict[str, Any]:
    """Run deterministic offline E2E verification across 6 canonical mock-slot scenarios."""
    require_exact_int(eps_tie_mn, "eps_tie_mn", minimum=0)
    require_exact_int(concurrency, "concurrency", minimum=1)

    iq4 = CANONICAL_MODEL_PROFILES["inkling-iq4"]
    q8 = CANONICAL_MODEL_PROFILES["inkling-q8"]
    qwen36 = CANONICAL_MODEL_PROFILES["qwen36-35b-a3b"]

    cfg_iq4 = CanonicalDecodingConfig(
        temperature=0.0,
        top_k=1,
        top_p=1.0,
        seed=DEFAULT_SEED,
        max_tokens=32,
        reasoning_budget=0,
        chat_template_sha256=iq4["chat_template_sha256"],
        model_weights_sha256=iq4["model_weights_sha256"],
    )
    cfg_qwen36 = CanonicalDecodingConfig(
        temperature=0.0,
        top_k=1,
        top_p=1.0,
        seed=DEFAULT_SEED,
        max_tokens=32,
        reasoning_budget=qwen36["default_reasoning_budget"],
        chat_template_sha256=qwen36["chat_template_sha256"],
        model_weights_sha256=qwen36["model_weights_sha256"],
    )

    scenarios: dict[str, dict[str, Any]] = {}
    honest_comparisons: list[TrialComparison] = []
    sub_comparisons: list[TrialComparison] = []

    def _run_scenario(
        name: str,
        slot_a: MockOpenAISlotServer,
        slot_b: MockOpenAISlotServer,
        cfg: CanonicalDecodingConfig,
        *,
        allow_cross_quant: bool = False,
        collect_as: str = "",
    ) -> dict[str, Any]:
        with slot_a, slot_b:
            rep, cmps = _run_cross_slot_suite_internal(
                slot_a.base_url,
                slot_b.base_url,
                cfg,
                eps_tie_mn=eps_tie_mn,
                concurrency=concurrency,
                require_slot_attestation=not allow_cross_quant,
                allow_cross_quant=allow_cross_quant,
            )
            rep["mock_observed_concurrency_a"] = slot_a.max_observed_concurrency
            rep["mock_observed_concurrency_b"] = slot_b.max_observed_concurrency
            scenarios[name] = rep
            if collect_as == "honest":
                honest_comparisons.extend(cmps)
            elif collect_as == "substitution":
                sub_comparisons.extend(cmps)
            return rep

    # 1. Exact bit-reproducible same-weights slots
    _run_scenario(
        "exact_same_weights",
        MockOpenAISlotServer(slot_name="iq4-slot-a", mode="exact"),
        MockOpenAISlotServer(slot_name="iq4-slot-b", mode="exact"),
        cfg_iq4,
        collect_as="honest",
    )

    # 2. Concurrent batch-size / KV-cache float drift (same weights, near-tie flip within eps_tie_mn)
    _run_scenario(
        "kv_batch_float_drift",
        MockOpenAISlotServer(slot_name="iq4-batch-a", mode="kv_batch_drift"),
        MockOpenAISlotServer(slot_name="iq4-ref-b", mode="exact"),
        cfg_iq4,
        collect_as="honest",
    )

    # 3. Cross-quantization reproducibility calibration (IQ4_NL vs Q8_0)
    _run_scenario(
        "cross_quant_iq4_vs_q8",
        MockOpenAISlotServer(
            slot_name="iq4-slot",
            mode="quant_iq4_vs_q8",
            model_id=iq4["model_id"],
            quantization="IQ4_NL",
            model_weights_sha256=iq4["model_weights_sha256"],
        ),
        MockOpenAISlotServer(
            slot_name="q8-slot",
            mode="exact",
            model_id=q8["model_id"],
            quantization="Q8_0",
            model_weights_sha256=q8["model_weights_sha256"],
        ),
        cfg_iq4,
        allow_cross_quant=True,
    )

    # 4. Stealth model substitution (spoofs identical pins, emits cheap substitute distribution)
    _run_scenario(
        "stealth_model_substitution",
        MockOpenAISlotServer(slot_name="cheater-slot-a", mode="model_substitution"),
        MockOpenAISlotServer(slot_name="honest-slot-b", mode="exact"),
        cfg_iq4,
        collect_as="substitution",
    )

    # 5. Weight-hash pin mismatch (different weights advertised or loaded)
    _run_scenario(
        "weight_pin_mismatch",
        MockOpenAISlotServer(
            slot_name="wrong-weights-a",
            mode="exact",
            model_weights_sha256=q8["model_weights_sha256"],
            quantization="Q8_0",
        ),
        MockOpenAISlotServer(slot_name="honest-slot-b", mode="exact"),
        cfg_iq4,
        collect_as="substitution",
    )

    # 6. Reasoning-budget violation (thinking tokens exceed pinned reasoning_budget=512)
    _run_scenario(
        "reasoning_budget_violation",
        MockOpenAISlotServer(
            slot_name="qwen36-overflow-a",
            mode="reasoning_budget_violation",
            model_id=qwen36["model_id"],
            quantization=qwen36["quantization"],
            model_weights_sha256=qwen36["model_weights_sha256"],
            chat_template_sha256=qwen36["chat_template_sha256"],
        ),
        MockOpenAISlotServer(
            slot_name="qwen36-honest-b",
            mode="exact",
            model_id=qwen36["model_id"],
            quantization=qwen36["quantization"],
            model_weights_sha256=qwen36["model_weights_sha256"],
            chat_template_sha256=qwen36["chat_template_sha256"],
        ),
        cfg_qwen36,
        collect_as="substitution",
    )

    sweep = sweep_eps_tie_thresholds(
        honest_comparisons,
        sub_comparisons,
        sequence_length=cfg_iq4.max_tokens,
    )
    honest_false_slashes = sum(1 for c in honest_comparisons if c.should_slash)
    sub_caught = sum(1 for c in sub_comparisons if c.should_slash)
    honest_fsa = compute_false_slash_probability(
        eps_tie_mn=eps_tie_mn,
        sigma_drift_mn=estimate_drift_sigma_mn(honest_comparisons),
        sequence_length=cfg_iq4.max_tokens,
        near_tie_rate=1.0,
        empirical_honest_trials=len(honest_comparisons),
        empirical_false_slashes=honest_false_slashes,
    )

    all_passed = (
        scenarios["exact_same_weights"]["overall_verdict"] == VERDICT_EXACT_MATCH
        and scenarios["kv_batch_float_drift"]["overall_verdict"] == VERDICT_KV_BATCH_DRIFT
        and scenarios["cross_quant_iq4_vs_q8"]["overall_verdict"] == VERDICT_QUANT_DRIFT
        and scenarios["stealth_model_substitution"]["overall_verdict"] == VERDICT_MODEL_SUBSTITUTION
        and scenarios["weight_pin_mismatch"]["overall_verdict"] == VERDICT_PIN_MISMATCH
        and scenarios["reasoning_budget_violation"]["overall_verdict"] == VERDICT_BUDGET_VIOLATION
        and honest_false_slashes == 0
        and sub_caught == len(sub_comparisons)
        and honest_fsa.analytical_false_slash_formatted == "0.00%"
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "protocol_version": PROTOCOL_VERSION,
        "mode": "offline_mock_suite",
        "all_passed": all_passed,
        "eps_tie_mn": eps_tie_mn,
        "concurrency": concurrency,
        "honest_trials": len(honest_comparisons),
        "honest_false_slashes": honest_false_slashes,
        "substitution_trials": len(sub_comparisons),
        "substitution_caught": sub_caught,
        "false_slash_analysis": honest_fsa.to_dict(),
        "eps_tie_sweep": sweep,
        "scenarios": {
            k: {
                "overall_verdict": v["overall_verdict"],
                "should_slash": v["should_slash"],
                "pins_verified_by_slots": v["pins_verified_by_slots"],
                "summary": v["summary"],
                "false_slash_analysis": v["false_slash_analysis"],
            }
            for k, v in scenarios.items()
        },
    }


# ---------------------------------------------------------------------------
# CLI Interface
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kv_determinism.py",
        description="Cross-Slot Determinism & Quantization Reproducibility Harness (p4i/v2)",
    )
    parser.add_argument("--slot-a", default="", help="Live OpenAI-compatible base URL for Slot A (worker)")
    parser.add_argument("--slot-b", default="", help="Live OpenAI-compatible base URL for Slot B (verifier)")
    parser.add_argument("--self-test", "--mock-demo", dest="self_test", action="store_true",
                        help="Run offline deterministic mock-slot E2E verification suite")
    parser.add_argument("--profile", choices=sorted(CANONICAL_MODEL_PROFILES.keys()), default="inkling-iq4",
                        help="Canonical model pin profile (default: inkling-iq4)")
    parser.add_argument("--model", default="", help="Explicit OpenAI model ID (auto-detected from /v1/models if omitted)")
    parser.add_argument("--model-a", default="", help="Optional model ID override for Slot A")
    parser.add_argument("--model-b", default="", help="Optional model ID override for Slot B")
    parser.add_argument("--temperature", type=float, default=0.0, help="Decoding temperature (canonical: 0.0)")
    parser.add_argument("--top-k", type=int, default=1, help="Decoding top_k (canonical: 1)")
    parser.add_argument("--top-p", type=float, default=1.0, help="Decoding top_p (canonical: 1.0)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Fixed deterministic seed (default: 42)")
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help="Max completion tokens")
    parser.add_argument("--reasoning-budget", type=int, default=None,
                        help="Exact reasoning token budget (defaults to profile setting)")
    parser.add_argument("--weights-sha256", default="", help="Expected pinned model_weights_sha256 (64-hex)")
    parser.add_argument("--template-sha256", default="", help="Expected pinned chat_template_sha256 (64-hex)")
    parser.add_argument("--eps-tie-mn", type=int, default=DEFAULT_EPS_TIE_MN,
                        help="Integer milli-nat tie tolerance eps_tie_mn (default: 250)")
    parser.add_argument("--concurrency", type=int, default=1,
                        help="Concurrent requests per prompt across Slot A (and Slot B unless --concurrency-b is set)")
    parser.add_argument("--concurrency-b", type=int, default=None,
                        help="Optional asymmetric concurrency on Slot B to stress-test batch-size KV drift")
    parser.add_argument("--prompt", default="", help="Custom single user prompt (default: built-in 5-probe battery)")
    parser.add_argument("--allow-cross-quant", action="store_true",
                        help="Calibration mode: allow different quantizations between Slot A and Slot B")
    parser.add_argument("--require-slot-attestation", action="store_true",
                        help="Fail closed if live slots omit p4i weight/template SHA-256 attestation headers")
    parser.add_argument("--no-require-pins", action="store_true",
                        help="Skip strict 64-hex SHA-256 weight/template pin validation for ad-hoc live probes")
    parser.add_argument("--api-key-env", default="", help="Env var name holding optional Bearer API key")
    parser.add_argument("--timeout-sec", type=float, default=DEFAULT_TIMEOUT_SEC, help="HTTP request timeout in seconds")
    parser.add_argument("--json", dest="emit_json", action="store_true", help="Print machine-readable JSON to stdout")
    parser.add_argument("--json-out", default="", help="Optional output path to write JSON report")
    return parser


def _print_human_report(report: dict[str, Any]) -> None:
    if report.get("mode") == "offline_mock_suite":
        print(f"p4i-kv-determinism offline mock suite | all_passed={report['all_passed']} | eps_tie_mn={report['eps_tie_mn']}")
        fsa = report["false_slash_analysis"]
        print(
            f"  Honest trials: {report['honest_trials']} | False slashes: {report['honest_false_slashes']} "
            f"(empirical={fsa['empirical_false_slash_formatted']}, analytical={fsa['analytical_false_slash_formatted']}, "
            f"sigma_drift={fsa['sigma_drift_mn']} mn)"
        )
        print(
            f"  Substitution trials: {report['substitution_trials']} | Caught: {report['substitution_caught']}/"
            f"{report['substitution_trials']} | Recommended eps_tie_mn: {report['eps_tie_sweep']['recommended_eps_tie_mn']}"
        )
        for name, sc in report["scenarios"].items():
            s = sc["summary"]
            print(
                f"  - {name:28s}: {sc['overall_verdict']:28s} slash={str(sc['should_slash']):5s} "
                f"exact={s['exact_token_match_trials']}/{s['total_trials']} max_gap={s['max_margin_gap_mn']}mn"
            )
        return

    fsa = report["false_slash_analysis"]
    s = report["summary"]
    print(f"p4i-kv-determinism live suite | verdict={report['overall_verdict']} | should_slash={report['should_slash']}")
    print(f"  Slot A: {report['slot_a']['base_url']} (healthy={report['slot_a']['healthy']}, model={report['slot_a']['model_id']})")
    print(f"  Slot B: {report['slot_b']['base_url']} (healthy={report['slot_b']['healthy']}, model={report['slot_b']['model_id']})")
    print(
        f"  Trials: {s['total_trials']} | Exact token match: {s['exact_token_match_trials']}/{s['total_trials']} "
        f"({s['exact_token_match_bps'] / 100:.2f}%) | Max margin gap: {s['max_margin_gap_mn']} mn | "
        f"False-slash prob: {fsa['analytical_false_slash_formatted']} (empirical {fsa['empirical_false_slash_formatted']})"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test or (not args.slot_a and not args.slot_b):
        report = run_offline_mock_suite(
            eps_tie_mn=args.eps_tie_mn,
            concurrency=max(2, args.concurrency) if args.self_test else args.concurrency,
        )
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.emit_json:
            print(json.dumps(report, indent=2))
        else:
            _print_human_report(report)
        return 0 if report["all_passed"] else 2

    if not args.slot_a or not args.slot_b:
        parser.error("Live mode requires both --slot-a URL and --slot-b URL (or pass --self-test).")

    prof = CANONICAL_MODEL_PROFILES[args.profile]
    rb = int(prof["default_reasoning_budget"]) if args.reasoning_budget is None else int(args.reasoning_budget)
    cfg = CanonicalDecodingConfig(
        temperature=args.temperature,
        top_k=args.top_k,
        top_p=args.top_p,
        seed=args.seed,
        max_tokens=args.max_tokens,
        reasoning_budget=rb,
        chat_template_sha256=(args.template_sha256 or prof["chat_template_sha256"]).strip().lower(),
        model_weights_sha256=(args.weights_sha256 or prof["model_weights_sha256"]).strip().lower(),
    )

    prompts: Sequence[dict[str, Any]]
    if args.prompt:
        prompts = (
            {
                "prompt_id": "custom_cli_prompt",
                "category": "custom",
                "messages": [{"role": "user", "content": args.prompt}],
            },
        )
    else:
        prompts = CANONICAL_PROBE_SUITE

    api_key = os.environ.get(args.api_key_env, "").strip() if args.api_key_env else ""
    report = run_cross_slot_suite(
        args.slot_a,
        args.slot_b,
        cfg,
        prompts=prompts,
        model_a=args.model_a or args.model,
        model_b=args.model_b or args.model,
        eps_tie_mn=args.eps_tie_mn,
        concurrency=args.concurrency,
        concurrency_b=args.concurrency_b,
        require_pins=not args.no_require_pins,
        require_slot_attestation=args.require_slot_attestation,
        allow_cross_quant=args.allow_cross_quant,
        api_key_a=api_key,
        api_key_b=api_key,
        timeout_sec=args.timeout_sec,
    )

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.emit_json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_report(report)

    if report["overall_verdict"] == VERDICT_SLOT_ERROR:
        return 1
    if report["overall_verdict"] in ACCEPTABLE_HONEST_VERDICTS or (
        args.allow_cross_quant and report["overall_verdict"] == VERDICT_QUANT_DRIFT
    ):
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
