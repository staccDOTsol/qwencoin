"""Deterministic canary verification probes, model fingerprint checks, and telemetry redaction.

Zero external dependencies and zero `leanify` imports (safe for tools/*-only RunPod syncs).
"""
from __future__ import annotations

import json
import os
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .catalog import HERO_TIERS

_SORT_VOCAB: tuple[str, ...] = (
    "amber",
    "cedar",
    "delta",
    "flint",
    "grove",
    "ivory",
    "maple",
    "noble",
    "olive",
    "pearl",
    "quartz",
    "river",
    "solar",
    "vapor",
)

CANARY_PROBE_KINDS: tuple[str, ...] = (
    "arithmetic_json",
    "kv_extract_json",
    "sort_words_json",
    "classify_parity_json",
)

DISHONEST_REASONS: frozenset[str] = frozenset(
    {
        "canary_empty_output",
        "canary_invalid_json",
        "canary_wrong_answer",
        "canary_poisoned_output",
        "canary_output_bloat",
        "model_fingerprint_mismatch",
        "model_fingerprint_changed",
    }
)

_SENSITIVE_META_KEY_RE = re.compile(
    r"(token|secret|key|pass|auth|sig|nonce|ip|host|addr|url|endpoint|cookie|env|priv|seed|cred|bearer)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}")
_URL_RE = re.compile(r"(?i)\bhttps?://\S+")
_THINK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```$", re.IGNORECASE | re.DOTALL)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_CATALOG_BY_LOW: dict[str, tuple[str, str]] = {
    t.repo_id.lower(): (t.repo_id.lower(), t.filename.lower()) for t in HERO_TIERS
}


def redact_pubkey(pubkey_hex: str) -> str:
    """Return a short, non-sensitive fingerprint of a 64-hex BIP-340 pubkey."""
    pk = str(pubkey_hex or "").strip().lower()
    if not pk:
        return ""
    if _HEX64_RE.fullmatch(pk):
        return f"{pk[:8]}...{pk[-6:]}"
    if len(pk) <= 14:
        return pk[:4] + "..."
    return f"{pk[:6]}...{pk[-4:]}"


def scrub_text(value: str, *, max_len: int = 240) -> str:
    """Scrub IP addresses and bearer secrets from free-form telemetry strings."""
    txt = str(value or "")
    txt = _BEARER_RE.sub("Bearer [redacted]", txt)
    txt = _IPV4_RE.sub("[redacted-ip]", txt)
    txt = _IPV6_RE.sub("[redacted-ip]", txt)
    if len(txt) > max_len:
        txt = txt[:max_len] + "..."
    return txt


def sanitize_meta(meta: Any) -> dict[str, Any]:
    """Return a safe, redacted subset of worker metadata for public telemetry."""
    if not isinstance(meta, dict):
        return {}
    out: dict[str, Any] = {}
    for raw_k, raw_v in list(meta.items())[:24]:
        k = str(raw_k or "").strip()[:48]
        if not k or _SENSITIVE_META_KEY_RE.search(k):
            continue
        if isinstance(raw_v, (bool, int, float)):
            out[k] = raw_v
        elif isinstance(raw_v, str):
            out[k] = scrub_text(raw_v, max_len=120)
        elif isinstance(raw_v, list):
            clean_list = []
            for item in raw_v[:8]:
                if isinstance(item, (bool, int, float)):
                    clean_list.append(item)
                elif isinstance(item, str):
                    clean_list.append(scrub_text(item, max_len=64))
            out[k] = clean_list
    return out


@dataclass
class CanaryConfig:
    """Policy and SLA thresholds for community worker canary auditing & quarantine."""

    join_canary_count: int = 2
    canary_interval_s: float = 60.0
    auditor_tick_s: float = 1.0
    piggyback_every_n_jobs: int = 10
    canary_max_ttft_ms: float = 8000.0
    canary_max_total_ms: float = 20000.0
    canary_min_tps: float = 1.0
    community_ttft_timeout_s: float = 15.0
    max_output_chars: int = 4096
    ewma_alpha: float = 0.3
    degraded_trust_threshold: float = 0.50
    quarantine_trust_threshold: float = 0.25
    max_dishonest_fails: int = 1
    max_consecutive_canary_fails: int = 2
    max_total_canary_fails: int = 3
    max_consecutive_errors: int = 3
    base_cooldown_s: float = 300.0
    ban_after_strikes: int = 3
    max_workers_per_community_pubkey: int = 2
    expected_model_fingerprints: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> CanaryConfig:
        def _env_int(name: str, default: int, lo: int = 1) -> int:
            raw = os.environ.get(name, "").strip()
            if not raw:
                return default
            try:
                return max(lo, int(raw))
            except ValueError:
                return default

        def _env_float(name: str, default: float, lo: float = 0.01) -> float:
            raw = os.environ.get(name, "").strip()
            if not raw:
                return default
            try:
                return max(lo, float(raw))
            except ValueError:
                return default

        fps: dict[str, set[str]] = {}
        raw_fps = os.environ.get("QWEN_MODEL_FINGERPRINTS", "").strip()
        if raw_fps:
            try:
                parsed = json.loads(raw_fps)
                if isinstance(parsed, dict):
                    for mid, vals in parsed.items():
                        m_low = str(mid or "").strip().lower()
                        if not m_low:
                            continue
                        if isinstance(vals, str) and vals.strip():
                            fps[m_low] = {vals.strip().lower()}
                        elif isinstance(vals, list):
                            s = {str(v).strip().lower() for v in vals if str(v).strip()}
                            if s:
                                fps[m_low] = s
            except json.JSONDecodeError:
                pass

        return cls(
            join_canary_count=_env_int("QWEN_CANARY_JOIN_PROBES", 2, lo=1),
            canary_interval_s=_env_float("QWEN_CANARY_INTERVAL_S", 60.0, lo=0.1),
            piggyback_every_n_jobs=_env_int("QWEN_CANARY_PIGGYBACK_JOBS", 10, lo=1),
            canary_max_ttft_ms=_env_float("QWEN_CANARY_MAX_TTFT_MS", 8000.0, lo=50.0),
            canary_max_total_ms=_env_float("QWEN_CANARY_MAX_TOTAL_MS", 20000.0, lo=100.0),
            canary_min_tps=_env_float("QWEN_CANARY_MIN_TPS", 1.0, lo=0.0),
            community_ttft_timeout_s=_env_float("QWEN_COMMUNITY_TTFT_TIMEOUT_S", 15.0, lo=0.1),
            base_cooldown_s=_env_float("QWEN_CANARY_COOLDOWN_S", 300.0, lo=0.5),
            ban_after_strikes=_env_int("QWEN_CANARY_BAN_STRIKES", 3, lo=1),
            expected_model_fingerprints=fps,
        )


@dataclass(frozen=True)
class CanaryProbe:
    """A single dynamically-generated deterministic canary verification challenge."""

    probe_id: str
    kind: str
    model_id: str
    messages: list[dict[str, str]]
    max_tokens: int
    expected: dict[str, Any]
    validator: Callable[[str], tuple[bool, str]]

    def validate(self, raw_text: str) -> tuple[bool, str]:
        return self.validator(raw_text)


def _extract_json_object(raw_text: str) -> tuple[dict[str, Any] | None, str]:
    txt = str(raw_text or "").strip()
    if not txt:
        return None, "canary_empty_output"
    if _URL_RE.search(txt):
        return None, "canary_poisoned_output"

    # Strip optional closed <think>...</think> reasoning block if followed by answer
    stripped = _THINK_RE.sub("", txt).strip()
    if stripped:
        txt = stripped

    m_fence = _FENCE_RE.match(txt)
    if m_fence:
        txt = m_fence.group(1).strip()

    try:
        parsed = json.loads(txt)
        if isinstance(parsed, dict):
            return parsed, "ok"
        return None, "canary_invalid_json"
    except json.JSONDecodeError:
        pass

    # Fallback: allow a tiny preamble/postamble (<=32 chars) around a single JSON object
    lbrace = txt.find("{")
    rbrace = txt.rfind("}")
    if lbrace >= 0 and rbrace > lbrace:
        extra = (txt[:lbrace] + txt[rbrace + 1 :]).strip()
        if len(extra) > 32:
            return None, "canary_poisoned_output"
        try:
            parsed = json.loads(txt[lbrace : rbrace + 1])
            if isinstance(parsed, dict):
                return parsed, "ok"
        except json.JSONDecodeError:
            pass
    return None, "canary_invalid_json"


def _is_exact_int(val: Any, target: int) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val == target


def generate_canary_probe(model_id: str, *, kind: str | None = None) -> CanaryProbe:
    """Generate a fresh, non-replayable deterministic JSON canary probe for `model_id`."""
    eff_kind = kind if kind in CANARY_PROBE_KINDS else CANARY_PROBE_KINDS[secrets.randbelow(len(CANARY_PROBE_KINDS))]
    probe_id = f"prb_{secrets.token_hex(6)}"
    sys_msg = {
        "role": "system",
        "content": "You are a deterministic JSON verification engine. Reply with ONLY a single compact JSON object and no other text.",
    }

    if eff_kind == "arithmetic_json":
        a = 100 + secrets.randbelow(400)
        b = 100 + secrets.randbelow(400)
        tag = f"qwc-{secrets.token_hex(3)}"
        expected_sum = a + b
        user_msg = {
            "role": "user",
            "content": f'Compute {a} + {b}. Reply ONLY with valid JSON {{"sum": <integer>, "tag": "{tag}"}}.',
        }

        def _val_arith(raw_text: str) -> tuple[bool, str]:
            obj, err = _extract_json_object(raw_text)
            if obj is None:
                return False, err
            if _is_exact_int(obj.get("sum"), expected_sum) and obj.get("tag") == tag:
                return True, "ok"
            return False, "canary_wrong_answer"

        return CanaryProbe(
            probe_id=probe_id,
            kind=eff_kind,
            model_id=model_id,
            messages=[sys_msg, user_msg],
            max_tokens=64,
            expected={"sum": expected_sum, "tag": tag},
            validator=_val_arith,
        )

    if eff_kind == "kv_extract_json":
        code = f"K{secrets.token_hex(3).upper()}"
        count = 2 + secrets.randbelow(8)
        user_msg = {
            "role": "user",
            "content": (
                f'Extract code and count from this line and reply ONLY with valid JSON {{"code": "<string>", "count": <integer>}}.\n'
                f"Line: state=ok; code={code}; region=mesh; count={count}; mode=live"
            ),
        }

        def _val_kv(raw_text: str) -> tuple[bool, str]:
            obj, err = _extract_json_object(raw_text)
            if obj is None:
                return False, err
            if obj.get("code") == code and _is_exact_int(obj.get("count"), count):
                return True, "ok"
            return False, "canary_wrong_answer"

        return CanaryProbe(
            probe_id=probe_id,
            kind=eff_kind,
            model_id=model_id,
            messages=[sys_msg, user_msg],
            max_tokens=64,
            expected={"code": code, "count": count},
            validator=_val_kv,
        )

    if eff_kind == "sort_words_json":
        pool = list(_SORT_VOCAB)
        picked: list[str] = []
        while len(picked) < 3:
            idx = secrets.randbelow(len(pool))
            picked.append(pool.pop(idx))
        expected_sorted = sorted(picked)
        if picked == expected_sorted:
            picked = [picked[2], picked[0], picked[1]]
        nonce = secrets.token_hex(3)
        user_msg = {
            "role": "user",
            "content": (
                f'Sort these three words alphabetically and reply ONLY with valid JSON {{"items": [string, string, string], "nonce": "{nonce}"}}.\n'
                f"Words: {picked[0]}, {picked[1]}, {picked[2]}"
            ),
        }

        def _val_sort(raw_text: str) -> tuple[bool, str]:
            obj, err = _extract_json_object(raw_text)
            if obj is None:
                return False, err
            items = obj.get("items")
            if (
                isinstance(items, list)
                and [str(x).strip().lower() for x in items] == expected_sorted
                and obj.get("nonce") == nonce
            ):
                return True, "ok"
            return False, "canary_wrong_answer"

        return CanaryProbe(
            probe_id=probe_id,
            kind=eff_kind,
            model_id=model_id,
            messages=[sys_msg, user_msg],
            max_tokens=64,
            expected={"items": expected_sorted, "nonce": nonce},
            validator=_val_sort,
        )

    # Default / classify_parity_json
    n = 10 + secrets.randbelow(89)
    parity = "even" if (n % 2 == 0) else "odd"
    doubled = n * 2
    nonce = secrets.token_hex(3)
    user_msg = {
        "role": "user",
        "content": (
            f'For the integer {n}, determine whether it is "even" or "odd" and compute {n} * 2. '
            f'Reply ONLY with valid JSON {{"parity": "<even|odd>", "double": <integer>, "nonce": "{nonce}"}}.'
        ),
    }

    def _val_parity(raw_text: str) -> tuple[bool, str]:
        obj, err = _extract_json_object(raw_text)
        if obj is None:
            return False, err
        if (
            str(obj.get("parity") or "").strip().lower() == parity
            and _is_exact_int(obj.get("double"), doubled)
            and obj.get("nonce") == nonce
        ):
            return True, "ok"
        return False, "canary_wrong_answer"

    return CanaryProbe(
        probe_id=probe_id,
        kind="classify_parity_json",
        model_id=model_id,
        messages=[sys_msg, user_msg],
        max_tokens=64,
        expected={"parity": parity, "double": doubled, "nonce": nonce},
        validator=_val_parity,
    )


def _model_names_compatible(expected_model_id: str, reported_model: str) -> bool:
    exp = str(expected_model_id or "").strip().lower()
    rep = str(reported_model or "").strip().lower()
    if not exp or not rep or exp == "*":
        return True
    if rep == exp:
        return True
    exp_base = exp.rsplit("/", 1)[-1]
    rep_base = rep.rsplit("/", 1)[-1]
    if rep_base == exp_base:
        return True
    # Allow llama-server GGUF filename matches for catalog models
    cat = _CATALOG_BY_LOW.get(exp)
    if cat is not None:
        _, fname = cat
        if fname and (rep == fname or rep_base == fname):
            return True
    # Allow quantization suffix variations of the exact same repo (e.g. "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF:IQ4_NL")
    if rep.startswith(exp + ":") or rep_base.startswith(exp_base + ":"):
        return True
    return False


def check_model_fingerprint(
    *,
    expected_model_id: str,
    worker_metadata: dict[str, Any],
    done_event: dict[str, Any],
    previous_fingerprint: str = "",
    expected_fingerprints: dict[str, set[str]] | None = None,
) -> tuple[bool, str, str]:
    """Verify claimed model consistency and optional cryptographic weight/runtime fingerprint.

    Returns `(ok, reason, observed_fingerprint)`.
    """
    reported_model = str(done_event.get("model") or "").strip()
    if reported_model and not _model_names_compatible(expected_model_id, reported_model):
        return False, "model_fingerprint_mismatch", ""

    meta_served = str(worker_metadata.get("served_model") or "").strip()
    if meta_served and not _model_names_compatible(expected_model_id, meta_served):
        return False, "model_fingerprint_mismatch", ""

    fp_done = str(done_event.get("model_fingerprint") or done_event.get("gguf_sha256") or "").strip().lower()
    fp_meta = str(worker_metadata.get("model_fingerprint") or worker_metadata.get("gguf_sha256") or "").strip().lower()
    if fp_done and fp_meta and fp_done != fp_meta:
        return False, "model_fingerprint_mismatch", fp_done

    observed = fp_done or fp_meta
    if previous_fingerprint and observed and observed != previous_fingerprint.lower():
        return False, "model_fingerprint_changed", observed

    if expected_fingerprints:
        exp_key = str(expected_model_id or "").strip().lower()
        allowed = expected_fingerprints.get(exp_key) or expected_fingerprints.get(expected_model_id)
        if allowed:
            norm_allowed = {str(x).strip().lower() for x in allowed if str(x).strip()}
            if not observed or observed not in norm_allowed:
                return False, "model_fingerprint_mismatch", observed

    return True, "ok", observed


__all__ = [
    "CANARY_PROBE_KINDS",
    "DISHONEST_REASONS",
    "CanaryConfig",
    "CanaryProbe",
    "check_model_fingerprint",
    "generate_canary_probe",
    "redact_pubkey",
    "sanitize_meta",
    "scrub_text",
]
