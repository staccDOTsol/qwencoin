"""Zero-dependency Holosol SuperRPC defaults and starter trial-key helpers.

Routes Solana RPC to https://rpc.holosol.xyz (and EVM chains to
https://holosol.xyz/evm/<chain>, AI inference to https://aichat.fyi/v1) by
default whenever the user has not explicitly set SOLANA_RPC_URL.

Supports:
  - Optional HOLOSOL_API_KEY (hs_... / hk_...) -> https://holosol.xyz/s/<key>
  - Automatic 1-call POST https://holosol.xyz/api/trial-key free starter key
    bootstrap (cached in memory; 50 free calls / 24h) on HTTP 402
  - Graceful fallback to https://api.mainnet-beta.solana.com if 402 persists
    and no API key or x402 signer is configured.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_SOLANA_RPC_URL = "https://rpc.holosol.xyz"
FALLBACK_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com"
HOLOSOL_BASE_URL = "https://holosol.xyz"
HOLOSOL_EVM_RPC_TEMPLATE = "https://holosol.xyz/evm/{chain}"
HOLOSOL_SESSION_URL_TEMPLATE = "https://holosol.xyz/s/{key}"
HOLOSOL_TRIAL_KEY_URL = "https://holosol.xyz/api/trial-key"
DEFAULT_AI_API_BASE = "https://aichat.fyi/v1"

USER_AGENT = "qwencoin/0.5.0"

_TRIAL_LOCK = threading.Lock()
_CACHED_TRIAL: dict[str, Any] | None = None
_CACHED_TRIAL_TS: float = 0.0
_TRIAL_CACHE_TTL_S: float = 1800.0


def _reset_trial_cache() -> None:
    """Clear in-process trial key cache (for tests)."""
    global _CACHED_TRIAL, _CACHED_TRIAL_TS
    with _TRIAL_LOCK:
        _CACHED_TRIAL = None
        _CACHED_TRIAL_TS = 0.0


def _clean_api_key(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    return cleaned or None


def get_holosol_api_key(explicit: str | None = None) -> str | None:
    """Return explicit API key or HOLOSOL_API_KEY env var if set."""
    return _clean_api_key(explicit) or _clean_api_key(os.environ.get("HOLOSOL_API_KEY"))


def build_holosol_session_url(api_key: str, *, chain: str | None = None, base_url: str = HOLOSOL_BASE_URL) -> str:
    """Build universal zero-SDK Holosol plain URL (/s/<key> or /s/<key>/evm/<chain>)."""
    key = _clean_api_key(api_key)
    if not key:
        raise ValueError("Empty Holosol API key")
    root = base_url.rstrip("/")
    if chain and chain.lower() not in ("solana", "sol", "mainnet-beta"):
        return f"{root}/s/{key}/evm/{chain.strip().lower()}"
    return f"{root}/s/{key}"


def get_holosol_evm_rpc_url(
    chain: str = "base",
    *,
    api_key: str | None = None,
    base_url: str = HOLOSOL_BASE_URL,
) -> str:
    """Return Holosol EVM JSON-RPC URL (using /s/<key>/evm/<chain> when HOLOSOL_API_KEY is set)."""
    slug = (chain or "base").strip().lower()
    key = get_holosol_api_key(api_key)
    if key:
        return build_holosol_session_url(key, chain=slug, base_url=base_url)
    return f"{base_url.rstrip('/')}/evm/{slug}"


def claim_holosol_trial_key(
    *,
    trial_url: str = HOLOSOL_TRIAL_KEY_URL,
    timeout: float = 8.0,
    force_refresh: bool = False,
) -> dict[str, Any] | None:
    """Claim (or return cached) 1-call free Holosol starter trial key via POST /api/trial-key."""
    global _CACHED_TRIAL, _CACHED_TRIAL_TS
    now = time.monotonic()
    with _TRIAL_LOCK:
        if (
            not force_refresh
            and _CACHED_TRIAL is not None
            and (now - _CACHED_TRIAL_TS) < _TRIAL_CACHE_TTL_S
        ):
            return dict(_CACHED_TRIAL)

    req = urllib.request.Request(
        trial_url,
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None

    if not isinstance(payload, dict):
        return None
    session_url = str(payload.get("sessionUrl") or "").strip()
    trial_key = str(payload.get("trialKey") or "").strip()
    if not session_url and trial_key:
        session_url = build_holosol_session_url(trial_key)
    if not session_url:
        return None

    normalized = dict(payload)
    normalized["sessionUrl"] = session_url
    if trial_key:
        normalized["trialKey"] = trial_key
    with _TRIAL_LOCK:
        _CACHED_TRIAL = normalized
        _CACHED_TRIAL_TS = time.monotonic()
    return dict(normalized)


def resolve_solana_rpc_url(
    explicit: str | None = None,
    *,
    api_key: str | None = None,
    auto_trial: bool = False,
    trial_url: str = HOLOSOL_TRIAL_KEY_URL,
    timeout: float = 8.0,
) -> str:
    """Resolve effective Solana RPC URL: explicit > SOLANA_RPC_URL > HOLOSOL_API_KEY > trial > rpc.holosol.xyz."""
    if explicit and str(explicit).strip():
        return str(explicit).strip()
    env_rpc = (os.environ.get("SOLANA_RPC_URL") or "").strip()
    if env_rpc:
        return env_rpc
    key = get_holosol_api_key(api_key)
    if key:
        return build_holosol_session_url(key)
    if auto_trial:
        trial = claim_holosol_trial_key(trial_url=trial_url, timeout=timeout)
        if trial and trial.get("sessionUrl"):
            return str(trial["sessionUrl"])
    return DEFAULT_SOLANA_RPC_URL


def _jsonrpc_post(url: str, payload: bytes, *, timeout: float = 15.0) -> Any:
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
    if isinstance(parsed, dict) and "error" in parsed:
        raise RuntimeError(f"RPC error: {parsed['error']}")
    return parsed.get("result") if isinstance(parsed, dict) else parsed


def solana_rpc_call(
    method: str,
    params: list[Any] | None = None,
    *,
    rpc_url: str | None = None,
    api_key: str | None = None,
    auto_trial: bool = True,
    trial_url: str = HOLOSOL_TRIAL_KEY_URL,
    fallback_url: str | None = FALLBACK_SOLANA_RPC_URL,
    timeout: float = 15.0,
) -> Any:
    """Execute a Solana JSON-RPC call routed through Holosol by default with 402 trial-key + safe fallback."""
    target = resolve_solana_rpc_url(rpc_url, api_key=api_key, auto_trial=False)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params or [])}).encode("utf-8")
    is_default_holosol = target.rstrip("/") in (DEFAULT_SOLANA_RPC_URL, f"{HOLOSOL_BASE_URL}/rpc")
    try:
        return _jsonrpc_post(target, body, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code != 402 or not is_default_holosol:
            raise
        if auto_trial:
            trial = claim_holosol_trial_key(trial_url=trial_url, timeout=min(timeout, 8.0))
            if trial and trial.get("sessionUrl"):
                try:
                    return _jsonrpc_post(str(trial["sessionUrl"]), body, timeout=timeout)
                except urllib.error.HTTPError as exc2:
                    if exc2.code != 402:
                        raise
        if fallback_url:
            return _jsonrpc_post(fallback_url, body, timeout=timeout)
        raise
