"""Adaptive PoW free tier, real 5-backend LN BOLT11/L402 + live Elysium 99901 HYPE paid door, and 402 HF graduation builder."""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
import contextlib
from pathlib import Path
from typing import Any, Callable, Iterator

from .worker_auth import derive_pubkey_hex, generate_seckey_hex, schnorr_sign, schnorr_verify

FREE_TIER_MAX_TOKENS = 512
DEFAULT_SPOT_SATS = 25
DEFAULT_WORKER_SHARE_BPS = 8000
DEFAULT_BASE_POW_BITS = 12
DEFAULT_MAX_POW_BITS = 20
RECEIPT_SCHEMA = "aichat-receipt/v1"
MAX_RECEIPT_RESPONSE_CHARS = 65536
RECEIPT_ID_RE = re.compile(r"^rcpt_[0-9a-f]{16}$")
DEFAULT_TAPROOT_DEPOSIT_ADDR = os.environ.get(
    "AICHAT_TAPROOT_DEPOSIT_ADDRESS",
    "bc1p0qwencoinhostedgateway0000000000000000000000000000000s3q8v",
)

SUPPORTED_LN_PROVIDERS = ("phoenixd", "lnd", "lnbits", "alby", "strike")
DEFAULT_ELYSIUM_RPC = "https://rpc.montramarkets.xyz"
DEFAULT_ELYSIUM_CHAIN_ID = 99901
DEFAULT_ELYSIUM_PAY_TO = "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"
# 0.0002 HYPE (~$0.0125 at $62.70/HYPE, matching ~25 sats spot)
DEFAULT_ELYSIUM_MIN_WEI = 200_000_000_000_000
NOFLOWERS_TOKEN_ADDRESS = "0xF761f24d99Df4717DE6ba8d5543b39440a6B726b"
NOFLOWERS_POOL_ID = "0x81ae299992e05c5b44906d1b10261b42ab462bf9926be3d243849f6e84233d9c"
NOFLOWERS_FEE_SPLITTER = "0xe5fd98490ec40554c533b2c6a83dbe1f031f9c65"

DELEGATION_TOKEN_PREFIX = "qwd1."
DELEGATION_SUPPORTED_ALGS = ("hmac-sha256", "bip340")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{4,64}$")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def _normalize_allowed_models(allowed_models: list[str] | tuple[str, ...] | None) -> list[str]:
    if not allowed_models:
        return ["*"]
    out: list[str] = []
    for item in allowed_models:
        s = str(item or "").strip()
        if s and s not in out:
            out.append(s)
    return out or ["*"]


def delegation_model_allowed(allowed_models: list[str], model_id: str) -> bool:
    target = str(model_id or "").strip().lower()
    if not target:
        return False
    for pat in allowed_models:
        p = str(pat or "").strip().lower()
        if p in ("*", "auto"):
            return True
        if fnmatch.fnmatchcase(target, p):
            return True
    return False


def _delegation_models_subset(child_models: list[str], parent_models: list[str]) -> bool:
    if any(str(p).strip().lower() in ("*", "auto") for p in parent_models):
        return True
    for cm in child_models:
        c = str(cm).strip().lower()
        if c in ("*", "auto"):
            return False
        if not any(fnmatch.fnmatchcase(c, str(pm).strip().lower()) for pm in parent_models):
            return False
    return True


def _build_delegation_claims(
    *,
    alg: str,
    issuer: str,
    max_sats: int,
    allowed_models: list[str] | tuple[str, ...] | None = None,
    expires_at: int | None = None,
    ttl_secs: int = 3600,
    max_tokens_per_call: int = 4096,
    nonce: str | None = None,
    funding_ref: str = "admin",
    token_id: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    cur = int(time.time() if now is None else now)
    if alg not in DELEGATION_SUPPORTED_ALGS:
        raise ValueError(f"unsupported_delegation_alg:{alg}")
    if isinstance(max_sats, bool) or not isinstance(max_sats, int) or max_sats <= 0:
        raise ValueError("invalid_max_sats")
    if isinstance(max_tokens_per_call, bool) or not isinstance(max_tokens_per_call, int) or not (1 <= max_tokens_per_call <= 4096):
        raise ValueError("invalid_max_tokens_per_call")
    eff_exp = int(expires_at) if expires_at is not None else (cur + max(1, int(ttl_secs)))
    if eff_exp <= cur:
        raise ValueError("expires_at_must_be_in_future")
    eff_nonce = (str(nonce).strip() if nonce is not None else secrets.token_hex(16))
    if not eff_nonce or len(eff_nonce) > 128:
        raise ValueError("invalid_nonce")
    eff_tid = (str(token_id).strip() if token_id is not None else f"del_{secrets.token_hex(8)}")
    if not _TOKEN_ID_RE.fullmatch(eff_tid):
        raise ValueError("invalid_token_id")
    models = _normalize_allowed_models(allowed_models)
    return {
        "v": 1,
        "alg": alg,
        "token_id": eff_tid,
        "issuer": str(issuer).strip(),
        "max_sats": int(max_sats),
        "allowed_models": models,
        "max_tokens_per_call": int(max_tokens_per_call),
        "issued_at": cur,
        "expires_at": eff_exp,
        "nonce": eff_nonce,
        "funding_ref": str(funding_ref or "admin").strip()[:128],
    }


def mint_hmac_delegation_token(
    hmac_secret: bytes,
    *,
    max_sats: int,
    allowed_models: list[str] | tuple[str, ...] | None = None,
    expires_at: int | None = None,
    ttl_secs: int = 3600,
    max_tokens_per_call: int = 4096,
    nonce: str | None = None,
    funding_ref: str = "admin",
    issuer: str = "gateway",
    token_id: str | None = None,
    now: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Mint a stateless HMAC-SHA256 budget-capped delegation token (`qwd1.<payload>.<sig>`)."""
    claims = _build_delegation_claims(
        alg="hmac-sha256",
        issuer=issuer,
        max_sats=max_sats,
        allowed_models=allowed_models,
        expires_at=expires_at,
        ttl_secs=ttl_secs,
        max_tokens_per_call=max_tokens_per_call,
        nonce=nonce,
        funding_ref=funding_ref,
        token_id=token_id,
        now=now,
    )
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(hmac_secret, b"qwd1:" + payload_bytes, hashlib.sha256).digest()
    token = f"{DELEGATION_TOKEN_PREFIX}{_b64url_encode(payload_bytes)}.{_b64url_encode(sig)}"
    return token, claims


def mint_bip340_delegation_token(
    seckey_hex: str,
    *,
    max_sats: int,
    allowed_models: list[str] | tuple[str, ...] | None = None,
    expires_at: int | None = None,
    ttl_secs: int = 3600,
    max_tokens_per_call: int = 4096,
    nonce: str | None = None,
    funding_ref: str = "bip340",
    token_id: str | None = None,
    now: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Mint a stateless BIP-340 Schnorr budget-capped delegation token (`qwd1.<payload>.<sig>`)."""
    sec = bytes.fromhex(seckey_hex.strip())
    pub_hex = derive_pubkey_hex(seckey_hex)
    claims = _build_delegation_claims(
        alg="bip340",
        issuer=pub_hex,
        max_sats=max_sats,
        allowed_models=allowed_models,
        expires_at=expires_at,
        ttl_secs=ttl_secs,
        max_tokens_per_call=max_tokens_per_call,
        nonce=nonce,
        funding_ref=funding_ref,
        token_id=token_id,
        now=now,
    )
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    msg32 = hashlib.sha256(b"qwd1:" + payload_bytes).digest()
    sig = schnorr_sign(sec, msg32)
    token = f"{DELEGATION_TOKEN_PREFIX}{_b64url_encode(payload_bytes)}.{_b64url_encode(sig)}"
    return token, claims


def verify_delegation_token_stateless(
    token: str,
    *,
    hmac_secret: bytes | None = None,
    allowed_bip340_pubkeys: set[str] | None = None,
    now: float | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Statelessly verify a `qwd1.<payload>.<sig>` delegation token's signature, schema, and expiry."""
    raw = str(token or "").strip()
    if not raw.startswith(DELEGATION_TOKEN_PREFIX):
        return False, "not_delegation_token", {}
    parts = raw.split(".")
    if len(parts) != 3 or parts[0] != "qwd1" or not parts[1] or not parts[2]:
        return False, "malformed_delegation_token", {}
    try:
        payload_bytes = _b64url_decode(parts[1])
        sig_bytes = _b64url_decode(parts[2])
        claims = json.loads(payload_bytes.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return False, "malformed_delegation_payload", {}
    if not isinstance(claims, dict):
        return False, "malformed_delegation_claims", {}

    alg = str(claims.get("alg") or "")
    if claims.get("v") != 1 or alg not in DELEGATION_SUPPORTED_ALGS:
        return False, "unsupported_delegation_version_or_alg", {}

    # Always verify cryptographic signature BEFORE checking expiry or other claims
    if alg == "hmac-sha256":
        if hmac_secret is None:
            return False, "hmac_verification_unavailable", {}
        expected = hmac.new(hmac_secret, b"qwd1:" + payload_bytes, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, expected):
            return False, "delegation_invalid_signature", {}
    elif alg == "bip340":
        issuer = str(claims.get("issuer") or "").strip().lower()
        if not _HEX64_RE.fullmatch(issuer):
            return False, "delegation_invalid_issuer_pubkey", {}
        if allowed_bip340_pubkeys is not None and issuer not in allowed_bip340_pubkeys:
            return False, "delegation_unknown_issuer", {}
        msg32 = hashlib.sha256(b"qwd1:" + payload_bytes).digest()
        if not schnorr_verify(bytes.fromhex(issuer), sig_bytes, msg32):
            return False, "delegation_invalid_signature", {}

    token_id = str(claims.get("token_id") or "").strip()
    if not _TOKEN_ID_RE.fullmatch(token_id):
        return False, "delegation_invalid_token_id", {}
    max_sats = claims.get("max_sats")
    if isinstance(max_sats, bool) or not isinstance(max_sats, int) or max_sats <= 0:
        return False, "delegation_invalid_max_sats", {}
    max_tpc = claims.get("max_tokens_per_call", 4096)
    if isinstance(max_tpc, bool) or not isinstance(max_tpc, int) or not (1 <= max_tpc <= 4096):
        return False, "delegation_invalid_max_tokens_per_call", {}
    models = claims.get("allowed_models")
    if not isinstance(models, list) or not models or not all(isinstance(m, str) and m.strip() for m in models):
        return False, "delegation_invalid_allowed_models", {}
    nonce = str(claims.get("nonce") or "").strip()
    if not nonce:
        return False, "delegation_missing_nonce", {}
    exp = claims.get("expires_at")
    if isinstance(exp, bool) or not isinstance(exp, int):
        return False, "delegation_invalid_expires_at", {}
    cur = time.time() if now is None else float(now)
    if cur >= exp:
        return False, "delegation_expired", {}

    return True, "ok", claims

PREPAID_KEY_PREFIX = "qwc_"
DEFAULT_MODEL_TOKEN_RATES: tuple[int, int] = (3, 10)  # (input_sats_per_1k, output_sats_per_1k)
MODEL_TOKEN_RATES_SATS_PER_1K: dict[str, tuple[int, int]] = {
    "staccs/Qwen3-4B-Instruct-2507-Qwencoin": (2, 6),
    "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF": (3, 10),
    "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin": (6, 20),
    "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF": (12, 40),
}


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def extract_bearer_qwc_key(auth_header: str = "", api_key: str = "") -> str:
    """Extract a `qwc_...` prepaid vault bearer key from Authorization or explicit api_key."""
    ah = (auth_header or "").strip()
    if ah.lower().startswith("bearer "):
        tok = ah.split(None, 1)[1].strip()
        if tok.startswith(PREPAID_KEY_PREFIX):
            return tok
    ak = (api_key or "").strip()
    if ak.startswith(PREPAID_KEY_PREFIX):
        return ak
    return ""


def get_model_token_rates(model_id: str) -> tuple[int, int]:
    mid = (model_id or "").strip()
    if mid in MODEL_TOKEN_RATES_SATS_PER_1K:
        return MODEL_TOKEN_RATES_SATS_PER_1K[mid]
    low = mid.lower()
    for k, rates in MODEL_TOKEN_RATES_SATS_PER_1K.items():
        if k.lower() == low:
            return rates
    return DEFAULT_MODEL_TOKEN_RATES


def pricing_table_dict() -> dict[str, dict[str, int]]:
    return {
        model_id: {"input_sats_per_1k": rates[0], "output_sats_per_1k": rates[1]}
        for model_id, rates in MODEL_TOKEN_RATES_SATS_PER_1K.items()
    }


def estimate_prompt_tokens(messages: list[dict[str, Any]] | None) -> int:
    """Conservative upper-bound prompt token estimate for atomic pre-request reservation."""
    if not messages:
        return 16
    total_chars = 0
    for m in messages:
        if not isinstance(m, dict):
            total_chars += len(str(m))
            continue
        content = m.get("content")
        if isinstance(content, str):
            total_chars += len(content)
        elif content is not None:
            total_chars += len(json.dumps(content, ensure_ascii=False, separators=(",", ":")))
        if m.get("tool_calls"):
            total_chars += len(json.dumps(m["tool_calls"], ensure_ascii=False, separators=(",", ":")))
    return max(1, (total_chars // 3) + (8 * len(messages)) + 8)


def estimate_completion_tokens_from_text(text: str) -> int:
    s = text or ""
    if not s:
        return 0
    return max(1, (len(s) + 3) // 4)


def calculate_token_cost_sats(model_id: str, prompt_tokens: int, completion_tokens: int) -> int:
    """Deterministic integer-sat token metering (ceil to integer sats, min 1 sat for non-zero usage)."""
    pt = max(0, int(prompt_tokens))
    ct = max(0, int(completion_tokens))
    if pt == 0 and ct == 0:
        return 0
    in_rate, out_rate = get_model_token_rates(model_id)
    # Rates are sats per 1,000 tokens -> numerator is exact millisats.
    millisats = (pt * in_rate) + (ct * out_rate)
    return max(1, (millisats + 999) // 1000)


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def solve_pow_stamp(challenge: str, difficulty_bits: int, *, max_iters: int = 2_000_000) -> dict[str, Any]:
    """Deterministic SHA-256 micro-PoW solver for CLI/client/tests (matching WebWorker solver)."""
    prefix = challenge.encode("utf-8") + b":"
    for nonce in range(max_iters):
        dig = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        if leading_zero_bits(dig) >= difficulty_bits:
            return {
                "challenge": challenge,
                "nonce": str(nonce),
                "digest": dig.hex(),
                "bits": difficulty_bits,
            }
    raise RuntimeError(f"Failed to solve {difficulty_bits}-bit PoW within {max_iters} iterations")


def verify_pow_stamp(challenge: str, nonce: str, difficulty_bits: int) -> tuple[bool, str]:
    dig = hashlib.sha256(f"{challenge}:{nonce}".encode("utf-8")).digest()
    ok = leading_zero_bits(dig) >= difficulty_bits
    return ok, dig.hex()


def compute_prompt_hash(messages: list[dict[str, Any]] | str) -> str:
    """Compute canonical SHA-256 hex digest of a prompt string or OpenAI messages list."""
    if isinstance(messages, str):
        raw = messages.encode("utf-8")
    else:
        raw = json.dumps(messages, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def canonical_receipt_payload(receipt: dict[str, Any]) -> dict[str, Any]:
    """Return the exact canonical field map covered by receipt signatures."""
    ts_raw = receipt.get("timestamp")
    if ts_raw is None:
        ts_raw = receipt.get("created_at") or 0
    return {
        "schema": RECEIPT_SCHEMA,
        "receipt_id": str(receipt.get("receipt_id") or ""),
        "model": str(receipt.get("model") or ""),
        "hf_repo": str(receipt.get("hf_repo") or ""),
        "rail": str(receipt.get("rail") or ""),
        "cost_sats": int(receipt.get("cost_sats") or 0),
        "worker_id": str(receipt.get("worker_id") or ""),
        "prompt_hash": str(receipt.get("prompt_hash") or ""),
        "response_hash": str(receipt.get("response_hash") or ""),
        "prompt_tokens": int(receipt.get("prompt_tokens") or 0),
        "completion_tokens": int(receipt.get("completion_tokens") or 0),
        "ttft_ms": int(receipt.get("ttft_ms") or 0),
        "tps": round(float(receipt.get("tps") or 0.0), 2),
        "timestamp": int(ts_raw),
    }


def canonical_receipt_digest(receipt: dict[str, Any]) -> tuple[bytes, str]:
    """Compute the 32-byte domain-separated SHA-256 digest of a completion receipt."""
    body = json.dumps(
        canonical_receipt_payload(receipt),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    dig = hashlib.sha256(b"aichat-receipt-v1:" + body).digest()
    return dig, dig.hex()


def verify_receipt_payload(
    receipt: dict[str, Any],
    *,
    hmac_secret: bytes | None = None,
) -> dict[str, Any]:
    """Verify response hash, canonical digest, BIP-340 Schnorr signature, and optional gateway HMAC."""
    response_text = str(receipt.get("response_text") or "")
    expected_response_hash = hashlib.sha256(response_text.encode("utf-8")).hexdigest()
    recorded_response_hash = str(receipt.get("response_hash") or "").strip().lower()
    response_hash_ok = bool(recorded_response_hash) and hmac.compare_digest(
        expected_response_hash, recorded_response_hash
    )

    dig_bytes, expected_payload_hash = canonical_receipt_digest(receipt)
    recorded_payload_hash = str(receipt.get("payload_hash") or "").strip().lower()
    payload_hash_ok = bool(recorded_payload_hash) and hmac.compare_digest(
        expected_payload_hash, recorded_payload_hash
    )

    pubkey_hex = str(receipt.get("signer_pubkey") or "").strip().lower()
    bip340_sig_hex = str(receipt.get("bip340_sig") or receipt.get("signature") or "").strip().lower()
    bip340_sig_ok = False
    if len(pubkey_hex) == 64 and len(bip340_sig_hex) == 128:
        try:
            bip340_sig_ok = schnorr_verify(
                bytes.fromhex(pubkey_hex),
                bytes.fromhex(bip340_sig_hex),
                dig_bytes,
            )
        except ValueError:
            bip340_sig_ok = False

    hmac_sig_ok: bool | None = None
    if hmac_secret is not None:
        recorded_hmac = str(receipt.get("hmac_sig") or "").strip().lower()
        expected_hmac = hmac.new(hmac_secret, dig_bytes, hashlib.sha256).hexdigest()
        hmac_sig_ok = bool(recorded_hmac) and hmac.compare_digest(expected_hmac, recorded_hmac)

    checks: dict[str, Any] = {
        "response_hash_ok": response_hash_ok,
        "payload_hash_ok": payload_hash_ok,
        "bip340_sig_ok": bip340_sig_ok,
    }
    if hmac_sig_ok is not None:
        checks["hmac_sig_ok"] = hmac_sig_ok

    verified = response_hash_ok and payload_hash_ok and bip340_sig_ok and (
        True if hmac_sig_ok is None else hmac_sig_ok
    )
    if verified:
        reason = "ok"
    elif not response_hash_ok:
        reason = "response_hash_mismatch"
    elif not payload_hash_ok:
        reason = "payload_hash_mismatch"
    elif not bip340_sig_ok:
        reason = "bip340_sig_invalid"
    else:
        reason = "hmac_sig_invalid"

    return {
        "verified": verified,
        "reason": reason,
        "checks": checks,
        "receipt_id": str(receipt.get("receipt_id") or ""),
        "signer_pubkey": pubkey_hex,
        "payload_hash": recorded_payload_hash,
        "expected_payload_hash": expected_payload_hash,
        "response_hash": recorded_response_hash,
        "expected_response_hash": expected_response_hash,
    }


class AdaptivePoWGate:
    """Per-IP concurrency cap, RPM cap, and adaptive micro-PoW difficulty so 1 laptop cannot DoS free slots."""

    def __init__(
        self,
        *,
        base_bits: int = DEFAULT_BASE_POW_BITS,
        max_bits: int = DEFAULT_MAX_POW_BITS,
        max_concurrent_per_ip: int = 2,
        rpm_per_ip: int = 20,
        challenge_ttl_secs: int = 300,
    ) -> None:
        self.base_bits = max(1, int(base_bits))
        self.max_bits = max(self.base_bits, int(max_bits))
        self.max_concurrent_per_ip = max(1, int(max_concurrent_per_ip))
        self.rpm_per_ip = max(1, int(rpm_per_ip))
        self.challenge_ttl_secs = challenge_ttl_secs
        self._lock = threading.Lock()
        self._active_by_ip: dict[str, int] = {}
        self._recent_by_ip: dict[str, deque[float]] = {}
        self._challenges: dict[str, tuple[str, int, float]] = {}  # challenge -> (ip, bits, expires)
        self._used_stamps: set[str] = set()

    def _prune(self, now: float) -> None:
        expired = [k for k, (_, _, exp) in self._challenges.items() if exp <= now]
        for k in expired:
            self._challenges.pop(k, None)
        cutoff = now - 60.0
        for ip, dq in list(self._recent_by_ip.items()):
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                self._recent_by_ip.pop(ip, None)

    def current_difficulty(self, ip: str, global_queue_depth: int = 0) -> int:
        now = time.time()
        with self._lock:
            self._prune(now)
            recent_cnt = len(self._recent_by_ip.get(ip) or ())
            extra = (recent_cnt // 4) + min(4, max(0, global_queue_depth))
            return min(self.max_bits, self.base_bits + extra)

    def issue_challenge(self, ip: str, global_queue_depth: int = 0) -> dict[str, Any]:
        now = time.time()
        bits = self.current_difficulty(ip, global_queue_depth=global_queue_depth)
        ch = f"qwg1.{int(now)}.{secrets.token_hex(8)}"
        exp = now + self.challenge_ttl_secs
        with self._lock:
            self._challenges[ch] = (ip, bits, exp)
        return {
            "challenge": ch,
            "bits": bits,
            "expires_at": int(exp),
            "free_max_tokens": FREE_TIER_MAX_TOKENS,
        }

    def verify_and_consume(
        self,
        ip: str,
        raw_header_or_obj: str | dict[str, Any] | None,
        *,
        consume: bool = True,
    ) -> tuple[bool, str]:
        if not raw_header_or_obj:
            return False, "missing_pow_stamp"
        if isinstance(raw_header_or_obj, dict):
            ch = str(raw_header_or_obj.get("challenge") or "").strip()
            nonce = str(raw_header_or_obj.get("nonce") or "").strip()
        else:
            s = str(raw_header_or_obj).strip()
            if s.startswith("{"):
                try:
                    parsed = json.loads(s)
                    ch = str(parsed.get("challenge") or "").strip()
                    nonce = str(parsed.get("nonce") or "").strip()
                except json.JSONDecodeError:
                    return False, "malformed_pow_json"
            elif ":" in s:
                ch, nonce = s.split(":", 1)
                ch, nonce = ch.strip(), nonce.strip()
            else:
                return False, "malformed_pow_header"

        now = time.time()
        with self._lock:
            self._prune(now)
            rec = self._challenges.get(ch)
            if rec is None:
                return False, "unknown_or_expired_challenge"
            _owner_ip, req_bits, exp = rec
            if exp <= now:
                self._challenges.pop(ch, None)
                return False, "expired_challenge"
            stamp_key = f"{ch}:{nonce}"
            if stamp_key in self._used_stamps:
                return False, "pow_stamp_replayed"
            dq = self._recent_by_ip.setdefault(ip, deque())
            if len(dq) >= self.rpm_per_ip:
                return False, "ip_rate_limit_exceeded"
            ok, _dig = verify_pow_stamp(ch, nonce, req_bits)
            if not ok:
                return False, f"insufficient_pow_bits_need_{req_bits}"
            if not consume:
                return True, "ok"
            if len(self._used_stamps) >= 50_000:
                self._used_stamps.clear()
            self._used_stamps.add(stamp_key)
            self._challenges.pop(ch, None)
            dq.append(now)
            return True, "ok"

    def try_acquire_ip_slot(self, ip: str) -> bool:
        with self._lock:
            cur = self._active_by_ip.get(ip, 0)
            if cur >= self.max_concurrent_per_ip:
                return False
            self._active_by_ip[ip] = cur + 1
            return True

    def release_ip_slot(self, ip: str) -> None:
        with self._lock:
            cur = self._active_by_ip.get(ip, 0)
            if cur <= 1:
                self._active_by_ip.pop(ip, None)
            else:
                self._active_by_ip[ip] = cur - 1


def _http_json_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    form_body: dict[str, str] | None = None,
    timeout: float = 10.0,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Minimal stdlib HTTP/JSON helper for Lightning & Elysium RPC providers."""
    hdrs = {"Accept": "application/json", "User-Agent": "qwencoin-hosted-gateway/0.2"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif form_body is not None:
        data = urllib.parse.urlencode(form_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(raw) if raw.strip() else {}
    return parsed if isinstance(parsed, dict) else {"data": parsed}


def _hex_payment_hash_from_b64_or_hex(val: str) -> str:
    s = (val or "").strip()
    if len(s) == 64:
        try:
            bytes.fromhex(s)
            return s.lower()
        except ValueError:
            pass
    try:
        b = base64.b64decode(s)
        if len(b) == 32:
            return b.hex()
    except Exception:  # noqa: BLE001
        pass
    return ""


class LightningInvoiceBackend:
    """Pluggable real Lightning L402 backend supporting Phoenixd, LND, LNbits, Alby, and Strike via env vars.

    Auto-detects configured provider in priority order (phoenixd -> lnd -> lnbits -> alby -> strike),
    or honors explicit `AICHAT_LN_PROVIDER`. When no live provider is configured, reports `provider='stub'`
    and `live=False` honestly rather than claiming a real BOLT11 invoice.
    """

    def __init__(
        self,
        *,
        provider: str | None = None,
        http_fn: Callable[..., dict[str, Any]] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._http = http_fn or _http_json_request
        self.timeout = float(timeout)
        self.provider = self._detect_provider(provider)

    @staticmethod
    def _detect_provider(explicit: str | None = None) -> str:
        raw = (explicit if explicit is not None else os.environ.get("AICHAT_LN_PROVIDER", "")).strip().lower()
        if raw in SUPPORTED_LN_PROVIDERS:
            return raw
        if raw in ("stub", "none", "off", "disabled"):
            return "stub"
        if os.environ.get("AICHAT_PHOENIXD_URL") and os.environ.get("AICHAT_PHOENIXD_PASSWORD"):
            return "phoenixd"
        if os.environ.get("AICHAT_LND_URL") and (
            os.environ.get("AICHAT_LND_MACAROON_HEX") or os.environ.get("AICHAT_LND_MACAROON_PATH")
        ):
            return "lnd"
        if os.environ.get("AICHAT_LNBITS_URL") and os.environ.get("AICHAT_LNBITS_API_KEY"):
            return "lnbits"
        if os.environ.get("AICHAT_ALBY_TOKEN"):
            return "alby"
        if os.environ.get("AICHAT_STRIKE_API_KEY"):
            return "strike"
        return "stub"

    @property
    def is_live(self) -> bool:
        return self.provider in SUPPORTED_LN_PROVIDERS

    @property
    def supports_preimage_proof(self) -> bool:
        # Strike's REST API settles via invoice polling rather than exposing raw preimage to the merchant.
        return self.provider in ("phoenixd", "lnd", "lnbits", "alby")

    def status_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "live": self.is_live,
            "supports_preimage_proof": self.supports_preimage_proof,
            "supported_providers": list(SUPPORTED_LN_PROVIDERS),
        }

    @staticmethod
    def _lnd_ssl_context() -> ssl.SSLContext | None:
        cert = (os.environ.get("AICHAT_LND_TLS_CERT") or "").strip()
        if cert and Path(cert).is_file():
            return ssl.create_default_context(cafile=cert)
        if os.environ.get("AICHAT_LND_INSECURE", "0") == "1":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        return None

    @staticmethod
    def _lnd_macaroon_hex() -> str:
        mh = (os.environ.get("AICHAT_LND_MACAROON_HEX") or "").strip()
        if mh:
            return mh
        mp = (os.environ.get("AICHAT_LND_MACAROON_PATH") or "").strip()
        if mp and Path(mp).is_file():
            return Path(mp).read_bytes().hex()
        raise RuntimeError("AICHAT_LND_MACAROON_HEX or AICHAT_LND_MACAROON_PATH is required for LND")

    def create_real_invoice(self, amount_sats: int, memo: str) -> dict[str, Any]:
        """Create a real BOLT11 invoice via the active Lightning provider.

        Returns {"payment_hash": 64-hex, "bolt11": "lnbc...", "provider": str, "provider_ref": str}.
        """
        amt = max(1, int(amount_sats))
        p = self.provider

        if p == "phoenixd":
            base = (os.environ.get("AICHAT_PHOENIXD_URL") or "http://127.0.0.1:9740").rstrip("/")
            pw = os.environ.get("AICHAT_PHOENIXD_PASSWORD") or ""
            auth = base64.b64encode(f":{pw}".encode("utf-8")).decode("ascii")
            res = self._http(
                f"{base}/createinvoice",
                method="POST",
                headers={"Authorization": f"Basic {auth}"},
                form_body={"description": memo, "amountSat": str(amt)},
                timeout=self.timeout,
            )
            ph = _hex_payment_hash_from_b64_or_hex(str(res.get("paymentHash") or res.get("payment_hash") or ""))
            b11 = str(res.get("serialized") or res.get("bolt11") or "").strip()
            if not ph or not b11:
                raise RuntimeError(f"phoenixd_invalid_response:{res}")
            return {"payment_hash": ph, "bolt11": b11, "provider": "phoenixd", "provider_ref": ph}

        if p == "lnd":
            base = (os.environ.get("AICHAT_LND_URL") or "https://127.0.0.1:8080").rstrip("/")
            mac = self._lnd_macaroon_hex()
            res = self._http(
                f"{base}/v1/invoices",
                method="POST",
                headers={"Grpc-Metadata-macaroon": mac},
                json_body={"value": str(amt), "memo": memo},
                timeout=self.timeout,
                ssl_context=self._lnd_ssl_context(),
            )
            ph = _hex_payment_hash_from_b64_or_hex(str(res.get("r_hash") or res.get("payment_hash") or ""))
            b11 = str(res.get("payment_request") or "").strip()
            if not ph or not b11:
                raise RuntimeError(f"lnd_invalid_response:{res}")
            return {"payment_hash": ph, "bolt11": b11, "provider": "lnd", "provider_ref": ph}

        if p == "lnbits":
            base = (os.environ.get("AICHAT_LNBITS_URL") or "").rstrip("/")
            key = (os.environ.get("AICHAT_LNBITS_API_KEY") or "").strip()
            res = self._http(
                f"{base}/api/v1/payments",
                method="POST",
                headers={"X-Api-Key": key},
                json_body={"out": False, "amount": amt, "memo": memo},
                timeout=self.timeout,
            )
            ph = _hex_payment_hash_from_b64_or_hex(str(res.get("payment_hash") or ""))
            b11 = str(res.get("bolt11") or res.get("payment_request") or "").strip()
            ref = str(res.get("checking_id") or ph).strip()
            if not ph or not b11:
                raise RuntimeError(f"lnbits_invalid_response:{res}")
            return {"payment_hash": ph, "bolt11": b11, "provider": "lnbits", "provider_ref": ref}

        if p == "alby":
            base = (os.environ.get("AICHAT_ALBY_URL") or "https://api.getalby.com").rstrip("/")
            tok = (os.environ.get("AICHAT_ALBY_TOKEN") or "").strip()
            res = self._http(
                f"{base}/invoices",
                method="POST",
                headers={"Authorization": f"Bearer {tok}"},
                json_body={"amount": amt, "description": memo},
                timeout=self.timeout,
            )
            ph = _hex_payment_hash_from_b64_or_hex(str(res.get("payment_hash") or ""))
            b11 = str(res.get("payment_request") or res.get("bolt11") or "").strip()
            if not ph or not b11:
                raise RuntimeError(f"alby_invalid_response:{res}")
            return {"payment_hash": ph, "bolt11": b11, "provider": "alby", "provider_ref": ph}

        if p == "strike":
            base = (os.environ.get("AICHAT_STRIKE_URL") or "https://api.strike.me").rstrip("/")
            key = (os.environ.get("AICHAT_STRIKE_API_KEY") or "").strip()
            hdr = {"Authorization": f"Bearer {key}"}
            inv_res = self._http(
                f"{base}/v1/invoices",
                method="POST",
                headers=hdr,
                json_body={
                    "description": memo,
                    "amount": {"currency": "BTC", "amount": f"{amt / 1e8:.8f}"},
                },
                timeout=self.timeout,
            )
            inv_id = str(inv_res.get("invoiceId") or "").strip()
            if not inv_id:
                raise RuntimeError(f"strike_invalid_invoice:{inv_res}")
            q_res = self._http(
                f"{base}/v1/invoices/{urllib.parse.quote(inv_id)}/quote",
                method="POST",
                headers=hdr,
                json_body={},
                timeout=self.timeout,
            )
            b11 = str(q_res.get("lnInvoice") or "").strip()
            if not b11:
                raise RuntimeError(f"strike_invalid_quote:{q_res}")
            ph = hashlib.sha256(f"strike:{inv_id}".encode("utf-8")).hexdigest()
            return {"payment_hash": ph, "bolt11": b11, "provider": "strike", "provider_ref": inv_id}

        raise RuntimeError(f"unsupported_ln_provider:{p}")

    def check_invoice_paid(self, payment_hash: str, provider_ref: str = "") -> tuple[bool, str]:
        """Poll the configured Lightning provider for settlement. Returns (is_paid, preimage_hex_or_empty)."""
        p = self.provider
        ref = provider_ref or payment_hash
        if p == "phoenixd":
            base = (os.environ.get("AICHAT_PHOENIXD_URL") or "http://127.0.0.1:9740").rstrip("/")
            pw = os.environ.get("AICHAT_PHOENIXD_PASSWORD") or ""
            auth = base64.b64encode(f":{pw}".encode("utf-8")).decode("ascii")
            res = self._http(
                f"{base}/payments/incoming/{urllib.parse.quote(payment_hash)}",
                headers={"Authorization": f"Basic {auth}"},
                timeout=self.timeout,
            )
            paid = bool(res.get("isPaid"))
            pre = _hex_payment_hash_from_b64_or_hex(str(res.get("preimage") or ""))
            return paid, pre

        if p == "lnd":
            base = (os.environ.get("AICHAT_LND_URL") or "https://127.0.0.1:8080").rstrip("/")
            mac = self._lnd_macaroon_hex()
            res = self._http(
                f"{base}/v1/invoice/{urllib.parse.quote(payment_hash)}",
                headers={"Grpc-Metadata-macaroon": mac},
                timeout=self.timeout,
                ssl_context=self._lnd_ssl_context(),
            )
            paid = bool(res.get("settled")) or str(res.get("state") or "").upper() == "SETTLED"
            pre = _hex_payment_hash_from_b64_or_hex(str(res.get("r_preimage") or ""))
            return paid, pre

        if p == "lnbits":
            base = (os.environ.get("AICHAT_LNBITS_URL") or "").rstrip("/")
            key = (os.environ.get("AICHAT_LNBITS_API_KEY") or "").strip()
            res = self._http(
                f"{base}/api/v1/payments/{urllib.parse.quote(payment_hash)}",
                headers={"X-Api-Key": key},
                timeout=self.timeout,
            )
            paid = bool(res.get("paid"))
            pre = _hex_payment_hash_from_b64_or_hex(str(res.get("preimage") or ""))
            return paid, pre

        if p == "alby":
            base = (os.environ.get("AICHAT_ALBY_URL") or "https://api.getalby.com").rstrip("/")
            tok = (os.environ.get("AICHAT_ALBY_TOKEN") or "").strip()
            res = self._http(
                f"{base}/invoices/{urllib.parse.quote(payment_hash)}",
                headers={"Authorization": f"Bearer {tok}"},
                timeout=self.timeout,
            )
            paid = bool(res.get("settled")) or str(res.get("state") or "").upper() == "SETTLED"
            pre = _hex_payment_hash_from_b64_or_hex(str(res.get("preimage") or ""))
            return paid, pre

        if p == "strike":
            base = (os.environ.get("AICHAT_STRIKE_URL") or "https://api.strike.me").rstrip("/")
            key = (os.environ.get("AICHAT_STRIKE_API_KEY") or "").strip()
            res = self._http(
                f"{base}/v1/invoices/{urllib.parse.quote(ref)}",
                headers={"Authorization": f"Bearer {key}"},
                timeout=self.timeout,
            )
            paid = str(res.get("state") or "").upper() == "PAID"
            return paid, ""

        return False, ""


class ElysiumPaidDoor:
    """Independently verifiable on-chain Elysium (Chain ID 99901) native HYPE paid door.

    Verifies mined transactions directly against Elysium JSON-RPC (`eth_getTransactionByHash` +
    `eth_getTransactionReceipt`), checking status==0x1, to==pay_to, value>=min_wei, and optional
    32-byte payment_hash binding in tx.input. Single-use replay protection is enforced by PaymentLedger.
    """

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        rpc_url: str | None = None,
        chain_id: int | None = None,
        pay_to: str | None = None,
        min_wei: int | None = None,
        rpc_call: Callable[[str, list[Any]], Any] | None = None,
        timeout: float = 10.0,
    ) -> None:
        if enabled is None:
            self.enabled = os.environ.get("AICHAT_ELYSIUM_PAID_DOOR_ENABLED", "1") != "0"
        else:
            self.enabled = bool(enabled)
        self.rpc_url = (rpc_url or os.environ.get("AICHAT_ELYSIUM_RPC") or DEFAULT_ELYSIUM_RPC).strip()
        self.chain_id = int(chain_id if chain_id is not None else os.environ.get("AICHAT_ELYSIUM_CHAIN_ID", DEFAULT_ELYSIUM_CHAIN_ID))
        self.pay_to = (pay_to or os.environ.get("AICHAT_ELYSIUM_PAY_TO") or DEFAULT_ELYSIUM_PAY_TO).strip()
        self.min_wei = int(min_wei if min_wei is not None else os.environ.get("AICHAT_ELYSIUM_MIN_WEI", DEFAULT_ELYSIUM_MIN_WEI))
        self.timeout = float(timeout)
        self._rpc_call = rpc_call or self._default_rpc_call

    def _default_rpc_call(self, method: str, params: list[Any]) -> Any:
        res = _http_json_request(
            self.rpc_url,
            method="POST",
            json_body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=self.timeout,
        )
        if "error" in res and res["error"]:
            raise RuntimeError(f"elysium_rpc_error:{res['error']}")
        return res.get("result")

    def status_dict(self) -> dict[str, Any]:
        return {
            "live": self.enabled and bool(self.pay_to),
            "chain": "Elysium",
            "chain_id": self.chain_id,
            "rpc": self.rpc_url,
            "pay_to": self.pay_to,
            "min_wei": str(self.min_wei),
            "min_hype": round(self.min_wei / 1e18, 6),
            "auth_header": "Authorization: L402-Elysium <macaroon>:<0x_tx_hash>",
            "alt_header": "X-Aichat-Elysium-Tx: <0x_tx_hash>",
        }

    def verify_tx(self, tx_hash: str, *, expected_payment_hash: str = "") -> tuple[bool, str, dict[str, Any]]:
        if not self.enabled:
            return False, "elysium_paid_door_disabled", {}
        txh = (tx_hash or "").strip().lower()
        if txh.startswith("0x"):
            txh_hex = txh[2:]
        else:
            txh_hex = txh
            txh = "0x" + txh_hex
        if len(txh_hex) != 64:
            return False, "invalid_elysium_tx_hash", {}
        try:
            bytes.fromhex(txh_hex)
        except ValueError:
            return False, "non_hex_elysium_tx_hash", {}

        try:
            tx = self._rpc_call("eth_getTransactionByHash", [txh])
            rcpt = self._rpc_call("eth_getTransactionReceipt", [txh])
        except Exception as exc:  # noqa: BLE001
            return False, f"elysium_rpc_unreachable:{exc}", {}

        if not isinstance(tx, dict) or not isinstance(rcpt, dict):
            return False, "elysium_tx_not_mined_or_not_found", {}
        if str(rcpt.get("status") or "").lower() not in ("0x1", "1", "true"):
            return False, "elysium_tx_reverted", {}

        to_addr = str(tx.get("to") or "").strip().lower()
        if to_addr != self.pay_to.lower():
            return False, f"elysium_tx_wrong_recipient:{to_addr}", {}

        try:
            val_wei = int(str(tx.get("value") or "0x0"), 16)
        except ValueError:
            return False, "elysium_tx_invalid_value", {}
        if val_wei < self.min_wei:
            return False, f"elysium_tx_underpaid:{val_wei}_lt_{self.min_wei}", {}

        inp = str(tx.get("input") or "0x").strip().lower()
        inp_hex = inp[2:] if inp.startswith("0x") else inp
        if expected_payment_hash and inp_hex and len(inp_hex) == 64:
            if inp_hex != expected_payment_hash.lower():
                return False, "elysium_tx_payment_hash_mismatch", {}

        block_num = 0
        try:
            block_num = int(str(rcpt.get("blockNumber") or "0x0"), 16)
        except ValueError:
            block_num = 0

        return True, "ok", {
            "tx_hash": txh,
            "from": str(tx.get("from") or "").lower(),
            "to": to_addr,
            "value_wei": str(val_wei),
            "block_number": block_num,
            "chain_id": self.chain_id,
        }


class PaymentLedger:
    """SQLite WAL-backed LN BOLT11/L402 + live Elysium 99901 HYPE + Prepaid Credit Vault ledger."""

    def __init__(
        self,
        db_path: Path,
        *,
        hmac_secret: bytes | None = None,
        receipt_bip340_seckey_hex: str | None = None,
        ln_backend: LightningInvoiceBackend | None = None,
        elysium_door: ElysiumPaidDoor | None = None,
        delegation_seckey_hex: str | None = None,
        delegation_pubkeys: set[str] | list[str] | None = None,
        worker_share_bps: int | None = None,
    ) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ln_backend = ln_backend or LightningInvoiceBackend()
        self.elysium_door = elysium_door or ElysiumPaidDoor()
        if worker_share_bps is None:
            raw_bps = os.environ.get("AICHAT_WORKER_SHARE_BPS", str(DEFAULT_WORKER_SHARE_BPS))
            try:
                eff_bps = int(raw_bps)
            except ValueError:
                eff_bps = DEFAULT_WORKER_SHARE_BPS
        else:
            eff_bps = int(worker_share_bps)
        self.worker_share_bps = min(10_000, max(0, eff_bps))
        raw_dsk = (
            delegation_seckey_hex
            if delegation_seckey_hex is not None
            else os.environ.get("AICHAT_DELEGATION_BIP340_SECKEY", "")
        ).strip().lower()
        self.delegation_seckey_hex = raw_dsk if _HEX64_RE.fullmatch(raw_dsk) else generate_seckey_hex()
        self.delegation_pubkey_hex = derive_pubkey_hex(self.delegation_seckey_hex)
        extra_pks: set[str] = {self.delegation_pubkey_hex}
        raw_env_pks = os.environ.get("AICHAT_DELEGATION_PUBKEYS", "")
        for tok in raw_env_pks.replace(";", ",").split(","):
            k = tok.strip().lower()
            if _HEX64_RE.fullmatch(k):
                extra_pks.add(k)
        for item in delegation_pubkeys or ():
            k = str(item or "").strip().lower()
            if _HEX64_RE.fullmatch(k):
                extra_pks.add(k)
        self.delegation_pubkeys = extra_pks
        self._lock = threading.Lock()
        self._init_db()
        self._secret = self._resolve_hmac_secret(hmac_secret)
        self._receipt_seckey_hex = self._resolve_receipt_bip340_seckey(receipt_bip340_seckey_hex)
        self.receipt_pubkey_hex = derive_pubkey_hex(self._receipt_seckey_hex)

    def _resolve_hmac_secret(self, explicit: bytes | None) -> bytes:
        if explicit is not None:
            return explicit
        env_raw = (os.environ.get("AICHAT_RECEIPT_HMAC_SECRET") or "").strip()
        if env_raw:
            return hashlib.sha256(env_raw.encode("utf-8")).digest()
        with self._write_tx() as c:
            row = c.execute("SELECT value FROM gateway_meta WHERE key = 'hmac_secret_hex'").fetchone()
            if row is not None and row["value"]:
                try:
                    return bytes.fromhex(str(row["value"]))
                except ValueError:
                    pass
            fresh = secrets.token_bytes(32)
            c.execute(
                "INSERT OR REPLACE INTO gateway_meta(key, value) VALUES ('hmac_secret_hex', ?)",
                (fresh.hex(),),
            )
            return fresh

    def _resolve_receipt_bip340_seckey(self, explicit: str | None) -> str:
        raw = (explicit if explicit is not None else os.environ.get("AICHAT_RECEIPT_BIP340_SECKEY", "")).strip().lower()
        if len(raw) == 64:
            try:
                derive_pubkey_hex(raw)
                return raw
            except Exception:  # noqa: BLE001
                pass
        with self._write_tx() as c:
            row = c.execute("SELECT value FROM gateway_meta WHERE key = 'receipt_bip340_seckey_hex'").fetchone()
            if row is not None and len(str(row["value"])) == 64:
                try:
                    derive_pubkey_hex(str(row["value"]))
                    return str(row["value"])
                except Exception:  # noqa: BLE001
                    pass
            fresh = generate_seckey_hex()
            c.execute(
                "INSERT OR REPLACE INTO gateway_meta(key, value) VALUES ('receipt_bip340_seckey_hex', ?)",
                (fresh,),
            )
            return fresh

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=15000")
        c.execute("PRAGMA foreign_keys=ON")
        return c

    @contextlib.contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        """Acquire both in-process lock and SQLite WAL BEGIN IMMEDIATE write transaction."""
        with self._lock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                yield c
                c.execute("COMMIT")
            except BaseException:
                try:
                    if c.in_transaction:
                        c.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                c.close()

    @contextlib.contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        c = self._conn()
        try:
            yield c
        finally:
            c.close()

    def _init_db(self) -> None:
        with self._lock:
            c = self._conn()
            try:
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA synchronous=NORMAL")
                c.execute("BEGIN IMMEDIATE")
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS invoices (
                        payment_hash TEXT PRIMARY KEY,
                        preimage_hex TEXT NOT NULL,
                        bolt11 TEXT NOT NULL,
                        macaroon TEXT NOT NULL,
                        amount_sats INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        consumed_at REAL,
                        provider TEXT NOT NULL DEFAULT 'stub',
                        provider_ref TEXT NOT NULL DEFAULT '',
                        ln_live INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                # Backwards-compatible migration for existing gateway.db files
                cols = {row["name"] for row in c.execute("PRAGMA table_info(invoices)").fetchall()}
                if "provider" not in cols:
                    c.execute("ALTER TABLE invoices ADD COLUMN provider TEXT NOT NULL DEFAULT 'stub'")
                if "provider_ref" not in cols:
                    c.execute("ALTER TABLE invoices ADD COLUMN provider_ref TEXT NOT NULL DEFAULT ''")
                if "ln_live" not in cols:
                    c.execute("ALTER TABLE invoices ADD COLUMN ln_live INTEGER NOT NULL DEFAULT 0")
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS consumed_evm_txs (
                        tx_hash TEXT PRIMARY KEY,
                        chain_id INTEGER NOT NULL,
                        payer TEXT NOT NULL,
                        value_wei TEXT NOT NULL,
                        block_number INTEGER NOT NULL,
                        payment_hash TEXT NOT NULL DEFAULT '',
                        consumed_at REAL NOT NULL
                    )
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS gateway_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS receipts (
                        receipt_id TEXT PRIMARY KEY,
                        model TEXT NOT NULL,
                        hf_repo TEXT NOT NULL,
                        rail TEXT NOT NULL,
                        cost_sats INTEGER NOT NULL,
                        worker_id TEXT NOT NULL,
                        prompt_tokens INTEGER NOT NULL,
                        completion_tokens INTEGER NOT NULL,
                        created_at REAL NOT NULL,
                        prompt_hash TEXT NOT NULL DEFAULT '',
                        response_text TEXT NOT NULL DEFAULT '',
                        response_hash TEXT NOT NULL DEFAULT '',
                        ttft_ms INTEGER NOT NULL DEFAULT 0,
                        tps REAL NOT NULL DEFAULT 0.0,
                        total_ms INTEGER NOT NULL DEFAULT 0,
                        sig_scheme TEXT NOT NULL DEFAULT 'bip340+hmac-sha256',
                        signer_pubkey TEXT NOT NULL DEFAULT '',
                        bip340_sig TEXT NOT NULL DEFAULT '',
                        hmac_sig TEXT NOT NULL DEFAULT '',
                        payload_hash TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                r_cols = {row["name"] for row in c.execute("PRAGMA table_info(receipts)").fetchall()}
                r_migrations = (
                    ("prompt_hash", "TEXT NOT NULL DEFAULT ''"),
                    ("response_text", "TEXT NOT NULL DEFAULT ''"),
                    ("response_hash", "TEXT NOT NULL DEFAULT ''"),
                    ("ttft_ms", "INTEGER NOT NULL DEFAULT 0"),
                    ("tps", "REAL NOT NULL DEFAULT 0.0"),
                    ("total_ms", "INTEGER NOT NULL DEFAULT 0"),
                    ("sig_scheme", "TEXT NOT NULL DEFAULT 'bip340+hmac-sha256'"),
                    ("signer_pubkey", "TEXT NOT NULL DEFAULT ''"),
                    ("bip340_sig", "TEXT NOT NULL DEFAULT ''"),
                    ("hmac_sig", "TEXT NOT NULL DEFAULT ''"),
                    ("payload_hash", "TEXT NOT NULL DEFAULT ''"),
                )
                for col_name, col_def in r_migrations:
                    if col_name not in r_cols:
                        c.execute(f"ALTER TABLE receipts ADD COLUMN {col_name} {col_def}")
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS prepaid_accounts (
                        account_id TEXT PRIMARY KEY,
                        key_hash TEXT UNIQUE NOT NULL,
                        key_prefix TEXT NOT NULL,
                        balance_sats INTEGER NOT NULL DEFAULT 0 CHECK (balance_sats >= 0),
                        reserved_sats INTEGER NOT NULL DEFAULT 0 CHECK (reserved_sats >= 0),
                        total_funded_sats INTEGER NOT NULL DEFAULT 0,
                        total_spent_sats INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS credit_deposits (
                        deposit_id TEXT PRIMARY KEY,
                        rail TEXT NOT NULL,
                        proof_ref TEXT UNIQUE NOT NULL,
                        idempotency_key TEXT,
                        account_id TEXT NOT NULL REFERENCES prepaid_accounts(account_id),
                        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
                        raw_value TEXT NOT NULL DEFAULT '',
                        metadata_json TEXT NOT NULL DEFAULT '{}',
                        created_at REAL NOT NULL
                    )
                    """
                )
                c.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_credit_deposits_idem
                    ON credit_deposits(idempotency_key)
                    WHERE idempotency_key IS NOT NULL AND idempotency_key != ''
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS credit_reservations (
                        reservation_id TEXT PRIMARY KEY,
                        account_id TEXT NOT NULL REFERENCES prepaid_accounts(account_id),
                        model TEXT NOT NULL,
                        reserved_sats INTEGER NOT NULL CHECK (reserved_sats > 0),
                        settled_sats INTEGER,
                        refunded_sats INTEGER,
                        prompt_tokens INTEGER NOT NULL DEFAULT 0,
                        completion_tokens INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        finalized_at REAL,
                        receipt_id TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                c.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_credit_reservations_acct_status
                    ON credit_reservations(account_id, status)
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS delegation_spend (
                        token_id TEXT PRIMARY KEY,
                        issuer TEXT NOT NULL,
                        max_sats INTEGER NOT NULL,
                        spent_sats INTEGER NOT NULL DEFAULT 0,
                        uses INTEGER NOT NULL DEFAULT 0,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        expires_at INTEGER NOT NULL,
                        funding_ref TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL,
                        last_used_at REAL
                    )
                    """
                )
                c.execute(
                    """
                    CREATE TABLE IF NOT EXISTS worker_credits (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        credit_id TEXT UNIQUE NOT NULL,
                        receipt_id TEXT NOT NULL,
                        worker_pubkey TEXT NOT NULL,
                        payout_address TEXT NOT NULL DEFAULT '',
                        payout_rail TEXT NOT NULL DEFAULT 'none',
                        model TEXT NOT NULL,
                        rail TEXT NOT NULL,
                        prompt_tokens INTEGER NOT NULL,
                        completion_tokens INTEGER NOT NULL,
                        sats_earned INTEGER NOT NULL,
                        work_credits INTEGER NOT NULL,
                        ttft_ms REAL,
                        tps REAL,
                        hedged INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        entry_sig TEXT NOT NULL
                    )
                    """
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_worker_credits_pubkey ON worker_credits(worker_pubkey, seq)"
                )
                c.execute("COMMIT")
            except BaseException:
                if c.in_transaction:
                    c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    def create_invoice(self, amount_sats: int = DEFAULT_SPOT_SATS, memo: str = "aichat.fyi inference") -> dict[str, Any]:
        amt = max(1, int(amount_sats))
        provider = "stub"
        provider_ref = ""
        ln_live = False
        preimage_hex = ""
        bolt11 = ""
        payment_hash = ""
        ln_error = ""

        if self.ln_backend.is_live:
            try:
                real = self.ln_backend.create_real_invoice(amt, memo)
                payment_hash = real["payment_hash"]
                bolt11 = real["bolt11"]
                provider = real["provider"]
                provider_ref = real.get("provider_ref") or payment_hash
                ln_live = True
            except Exception as exc:  # noqa: BLE001
                ln_error = str(exc)

        if not ln_live:
            preimage = secrets.token_bytes(32)
            preimage_hex = preimage.hex()
            payment_hash = hashlib.sha256(preimage).hexdigest()
            bolt11 = f"lnbc{amt * 10}n1p{payment_hash[:48]}qwg"

        macaroon = hmac.new(
            self._secret, f"l402:{payment_hash}:{amt}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        now = time.time()
        with self._write_tx() as c:
            c.execute(
                "INSERT OR REPLACE INTO invoices(payment_hash, preimage_hex, bolt11, macaroon, amount_sats, status, created_at, provider, provider_ref, ln_live) "
                "VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)",
                (payment_hash, preimage_hex, bolt11, macaroon, amt, now, provider, provider_ref, 1 if ln_live else 0),
            )
        out: dict[str, Any] = {
            "payment_hash": payment_hash,
            "bolt11": bolt11,
            "macaroon": macaroon,
            "amount_sats": amt,
            "memo": memo,
            "l402_header": f'L402 macaroon="{macaroon}", invoice="{bolt11}"',
            "taproot_l1_address": DEFAULT_TAPROOT_DEPOSIT_ADDR,
            "status": "pending",
            "provider": provider,
            "ln_live": ln_live,
            "elysium_door": {
                **self.elysium_door.status_dict(),
                "memo_data": f"0x{payment_hash}",
                "macaroon": macaroon,
            },
        }
        if ln_error:
            out["ln_error"] = ln_error
        return out

    def get_invoice_status(self, payment_hash: str) -> dict[str, Any] | None:
        """Look up an invoice and poll the live LN provider if still pending."""
        ph = (payment_hash or "").strip().lower()
        with self._read_conn() as c:
            row = c.execute("SELECT * FROM invoices WHERE payment_hash = ?", (ph,)).fetchone()
            if row is None:
                return None
            rec = dict(row)

        status = str(rec["status"])
        preimage_hex = str(rec["preimage_hex"] or "")
        ln_live = bool(rec.get("ln_live"))
        provider = str(rec.get("provider") or "stub")
        provider_ref = str(rec.get("provider_ref") or ph)

        if status == "pending" and ln_live and self.ln_backend.is_live and self.ln_backend.provider == provider:
            try:
                is_paid, live_pre = self.ln_backend.check_invoice_paid(ph, provider_ref=provider_ref)
                if is_paid:
                    status = "paid"
                    if live_pre:
                        preimage_hex = live_pre
                    elif not preimage_hex:
                        # For poll-only providers (e.g. Strike) that do not expose raw preimage, issue deterministic settlement secret
                        preimage_hex = hmac.new(
                            self._secret, f"settled:{ph}".encode("utf-8"), hashlib.sha256
                        ).hexdigest()
                    with self._write_tx() as c:
                        c.execute(
                            "UPDATE invoices SET status = 'paid', preimage_hex = ? WHERE payment_hash = ? AND status = 'pending'",
                            (preimage_hex, ph),
                        )
            except Exception:  # noqa: BLE001
                pass

        res: dict[str, Any] = {
            "payment_hash": ph,
            "bolt11": str(rec["bolt11"]),
            "macaroon": str(rec["macaroon"]),
            "amount_sats": int(rec["amount_sats"]),
            "provider": provider,
            "ln_live": ln_live,
            "status": status,
            "settled": status in ("paid", "consumed"),
        }
        if status == "paid" and preimage_hex:
            # Never leak stub preimages before paid; once legitimately settled by LN provider, allow client to obtain L402 token
            res["l402_token"] = f"{rec['macaroon']}:{preimage_hex}"
        return res

    def settle_invoice_for_test(self, payment_hash: str) -> dict[str, Any] | None:
        """Mark a pending invoice paid and return its preimage (simulates LN payment webhook/settlement)."""
        with self._write_tx() as c:
            row = c.execute("SELECT * FROM invoices WHERE payment_hash = ?", (payment_hash,)).fetchone()
            if row is None:
                return None
            if row["status"] == "pending":
                c.execute("UPDATE invoices SET status = 'paid' WHERE payment_hash = ?", (payment_hash,))
            return {
                "payment_hash": row["payment_hash"],
                "preimage": row["preimage_hex"],
                "macaroon": row["macaroon"],
                "amount_sats": int(row["amount_sats"]),
                "status": "paid" if row["status"] == "pending" else row["status"],
            }

    def verify_and_consume_l402(
        self,
        *,
        auth_header: str = "",
        preimage_hex: str = "",
        min_sats: int = DEFAULT_SPOT_SATS,
        consume: bool = True,
    ) -> tuple[bool, str, int]:
        """Verify L402 `Authorization: L402 <macaroon>:<preimage>` or `preimage_hex` and consume atomically (single-use).

        For live Lightning providers (`ln_live=1`), a 32-byte preimage whose SHA-256 equals `payment_hash`
        is cryptographic proof of HTLC settlement even before polling; for stub/poll-only invoices, `status=='paid'`
        is strictly required.
        """
        mac = ""
        pre = (preimage_hex or "").strip().lower()
        ah = (auth_header or "").strip()
        if ah.lower().startswith(("l402 ", "lsat ")):
            tok = ah.split(None, 1)[1].strip()
            if ":" in tok:
                mac, pre = tok.split(":", 1)
                mac, pre = mac.strip().lower(), pre.strip().lower()
        if len(pre) != 64:
            return False, "missing_or_invalid_preimage", 0
        try:
            pre_bytes = bytes.fromhex(pre)
        except ValueError:
            return False, "non_hex_preimage", 0
        phash = hashlib.sha256(pre_bytes).hexdigest()

        with self._write_tx() as c:
            row = c.execute("SELECT * FROM invoices WHERE payment_hash = ?", (phash,)).fetchone()
            is_poll_token = False
            if row is None and mac:
                # Fallback for poll-only LN providers (e.g. Strike) where server issued deterministic settlement token
                row = c.execute("SELECT * FROM invoices WHERE macaroon = ?", (mac,)).fetchone()
                if row is not None and row["status"] == "paid" and row["preimage_hex"] and hmac.compare_digest(pre, str(row["preimage_hex"]).lower()):
                    is_poll_token = True
                    phash = str(row["payment_hash"])
                else:
                    row = None
            if row is None:
                return False, "unknown_payment_hash", 0
            if mac and not hmac.compare_digest(mac, str(row["macaroon"]).lower()):
                return False, "macaroon_mismatch", 0
            if row["status"] == "consumed":
                return False, "invoice_already_consumed", 0
            ln_live = bool(row["ln_live"])
            # Real LN invoice + valid SHA-256(preimage)==payment_hash is self-authenticating cryptographic proof of payment
            if row["status"] != "paid":
                if not (ln_live and not is_poll_token):
                    return False, "invoice_not_settled", 0
            amt = int(row["amount_sats"])
            if amt < min_sats:
                return False, f"invoice_underpaid_{amt}_lt_{min_sats}", 0
            if not consume:
                return True, "ok", amt
            cur = c.execute(
                "UPDATE invoices SET status = 'consumed', preimage_hex = ?, consumed_at = ? "
                "WHERE payment_hash = ? AND status IN ('paid', 'pending')",
                (pre, time.time(), phash),
            )
            if cur.rowcount != 1:
                return False, "invoice_already_consumed", 0
            return True, "ok", amt

    def verify_and_consume_elysium_tx(
        self,
        *,
        auth_header: str = "",
        tx_hash: str = "",
        consume: bool = True,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Verify an on-chain Elysium (99901) native HYPE payment tx and consume it atomically (single-use)."""
        mac = ""
        txh = (tx_hash or "").strip()
        ah = (auth_header or "").strip()
        if ah.lower().startswith("l402-elysium "):
            tok = ah.split(None, 1)[1].strip()
            if ":" in tok:
                mac, txh = tok.split(":", 1)
                mac, txh = mac.strip().lower(), txh.strip()
            else:
                txh = tok
        if not txh:
            return False, "missing_elysium_tx_hash", {}

        expected_ph = ""
        if mac:
            with self._read_conn() as c:
                row = c.execute("SELECT payment_hash, macaroon FROM invoices WHERE macaroon = ?", (mac,)).fetchone()
                if row is None:
                    return False, "unknown_macaroon", {}
                expected_ph = str(row["payment_hash"])

        norm_txh = txh.lower() if txh.lower().startswith("0x") else ("0x" + txh.lower())
        with self._read_conn() as c:
            seen = c.execute("SELECT tx_hash FROM consumed_evm_txs WHERE tx_hash = ?", (norm_txh,)).fetchone()
            if seen is not None:
                return False, "elysium_tx_already_consumed", {}

        ok, why, info = self.elysium_door.verify_tx(norm_txh, expected_payment_hash=expected_ph)
        if not ok:
            return False, why, {}
        if not consume:
            return True, "ok", info

        with self._write_tx() as c:
            try:
                c.execute(
                    "INSERT INTO consumed_evm_txs(tx_hash, chain_id, payer, value_wei, block_number, payment_hash, consumed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        info["tx_hash"],
                        int(info["chain_id"]),
                        info["from"],
                        info["value_wei"],
                        int(info["block_number"]),
                        expected_ph,
                        time.time(),
                    ),
                )
            except sqlite3.IntegrityError:
                return False, "elysium_tx_already_consumed", {}
        return True, "ok", info

    # --- Prepaid Session Credit Vault (SQLite WAL + Atomic Reserve/Settle) ---

    def _lookup_account_by_key_conn(self, c: sqlite3.Connection, api_key: str) -> sqlite3.Row | None:
        ak = (api_key or "").strip()
        if not ak.startswith(PREPAID_KEY_PREFIX) or len(ak) < 20:
            return None
        kh = hash_api_key(ak)
        return c.execute("SELECT * FROM prepaid_accounts WHERE key_hash = ?", (kh,)).fetchone()

    def get_prepaid_balance(self, api_key: str) -> dict[str, Any] | None:
        """Look up prepaid credit account balance for `Bearer qwc_...`."""
        with self._read_conn() as c:
            row = self._lookup_account_by_key_conn(c, api_key)
            if row is None:
                return None
            acct_id = str(row["account_id"])
            active_res = int(
                c.execute(
                    "SELECT COUNT(*) AS cnt FROM credit_reservations WHERE account_id = ? AND status = 'active'",
                    (acct_id,),
                ).fetchone()["cnt"]
            )
            bal = int(row["balance_sats"])
            res = int(row["reserved_sats"])
            return {
                "account_id": acct_id,
                "key_prefix": str(row["key_prefix"]),
                "balance_sats": bal,
                "available_sats": bal,
                "reserved_sats": res,
                "total_funded_sats": int(row["total_funded_sats"]),
                "total_spent_sats": int(row["total_spent_sats"]),
                "active_reservations": active_res,
                "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]),
                "pricing_sats_per_1k": pricing_table_dict(),
            }

    def _format_idempotent_deposit(
        self,
        c: sqlite3.Connection,
        dep_row: sqlite3.Row,
        acct_row: sqlite3.Row,
    ) -> dict[str, Any]:
        return {
            "ok": True,
            "created": False,
            "idempotent": True,
            "account_id": str(acct_row["account_id"]),
            "key_prefix": str(acct_row["key_prefix"]),
            "rail": str(dep_row["rail"]),
            "deposit_id": str(dep_row["deposit_id"]),
            "credited_sats": 0,
            "original_credited_sats": int(dep_row["amount_sats"]),
            "balance_sats": int(acct_row["balance_sats"]),
            "reserved_sats": int(acct_row["reserved_sats"]),
            "total_funded_sats": int(acct_row["total_funded_sats"]),
            "total_spent_sats": int(acct_row["total_spent_sats"]),
        }

    def fund_prepaid_elysium(
        self,
        *,
        tx_hash: str = "",
        auth_header: str = "",
        macaroon: str = "",
        api_key: str = "",
        idempotency_key: str = "",
        spot_sats: int = DEFAULT_SPOT_SATS,
    ) -> tuple[int, dict[str, Any]]:
        """Verify an Elysium 99901 HYPE tx and atomically mint or top up a `qwc_...` prepaid vault account."""
        mac = (macaroon or "").strip().lower()
        txh = (tx_hash or "").strip()
        ah = (auth_header or "").strip()
        if ah.lower().startswith("l402-elysium "):
            tok = ah.split(None, 1)[1].strip()
            if ":" in tok:
                mac, txh = tok.split(":", 1)
                mac, txh = mac.strip().lower(), txh.strip()
            else:
                txh = tok
        if not txh:
            return 400, {"ok": False, "error": "missing_elysium_tx_hash"}

        norm_txh = txh.lower() if txh.lower().startswith("0x") else ("0x" + txh.lower())
        if len(norm_txh) != 66:
            return 400, {"ok": False, "error": "invalid_elysium_tx_hash"}
        try:
            bytes.fromhex(norm_txh[2:])
        except ValueError:
            return 400, {"ok": False, "error": "non_hex_elysium_tx_hash"}

        idem = (idempotency_key or "").strip()
        proof_ref = f"elysium:{norm_txh}"
        target_account_id: str | None = None

        with self._read_conn() as c:
            if api_key:
                acct_row = self._lookup_account_by_key_conn(c, api_key)
                if acct_row is None:
                    return 401, {"ok": False, "error": "invalid_api_key"}
                target_account_id = str(acct_row["account_id"])
            if idem:
                dep_idem = c.execute("SELECT * FROM credit_deposits WHERE idempotency_key = ?", (idem,)).fetchone()
                if dep_idem is not None:
                    if target_account_id and str(dep_idem["account_id"]) == target_account_id and str(dep_idem["proof_ref"]) == proof_ref:
                        acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (target_account_id,)).fetchone()
                        if acct is not None:
                            return 200, self._format_idempotent_deposit(c, dep_idem, acct)
                    return 409, {"ok": False, "error": "idempotency_key_conflict"}
            if (
                c.execute("SELECT 1 FROM credit_deposits WHERE proof_ref = ?", (proof_ref,)).fetchone() is not None
                or c.execute("SELECT 1 FROM consumed_evm_txs WHERE tx_hash = ?", (norm_txh,)).fetchone() is not None
            ):
                return 409, {"ok": False, "error": "elysium_tx_already_consumed"}

            expected_ph = ""
            if mac:
                inv_row = c.execute("SELECT payment_hash FROM invoices WHERE macaroon = ?", (mac,)).fetchone()
                if inv_row is None:
                    return 402, {"ok": False, "error": "unknown_macaroon"}
                expected_ph = str(inv_row["payment_hash"])

        ok, why, info = self.elysium_door.verify_tx(norm_txh, expected_payment_hash=expected_ph)
        if not ok:
            return 402, {"ok": False, "error": why}

        val_wei = int(info["value_wei"])
        min_wei = max(1, int(self.elysium_door.min_wei))
        credited_sats = max(max(1, int(spot_sats)), (val_wei * max(1, int(spot_sats))) // min_wei)
        now = time.time()
        dep_id = f"dep_{secrets.token_hex(8)}"

        with self._write_tx() as c:
            # Re-verify idempotency + replay under exclusive BEGIN IMMEDIATE write lock
            if target_account_id:
                acct_row = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (target_account_id,)).fetchone()
                if acct_row is None:
                    return 401, {"ok": False, "error": "invalid_api_key"}
            if idem:
                dep_idem = c.execute("SELECT * FROM credit_deposits WHERE idempotency_key = ?", (idem,)).fetchone()
                if dep_idem is not None:
                    if target_account_id and str(dep_idem["account_id"]) == target_account_id and str(dep_idem["proof_ref"]) == proof_ref:
                        acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (target_account_id,)).fetchone()
                        if acct is not None:
                            return 200, self._format_idempotent_deposit(c, dep_idem, acct)
                    return 409, {"ok": False, "error": "idempotency_key_conflict"}
            if (
                c.execute("SELECT 1 FROM credit_deposits WHERE proof_ref = ?", (proof_ref,)).fetchone() is not None
                or c.execute("SELECT 1 FROM consumed_evm_txs WHERE tx_hash = ?", (info["tx_hash"],)).fetchone() is not None
            ):
                return 409, {"ok": False, "error": "elysium_tx_already_consumed"}

            c.execute(
                "INSERT INTO consumed_evm_txs(tx_hash, chain_id, payer, value_wei, block_number, payment_hash, consumed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    info["tx_hash"],
                    int(info["chain_id"]),
                    info["from"],
                    info["value_wei"],
                    int(info["block_number"]),
                    expected_ph,
                    now,
                ),
            )

            created = False
            raw_key = ""
            if target_account_id:
                c.execute(
                    "UPDATE prepaid_accounts SET balance_sats = balance_sats + ?, total_funded_sats = total_funded_sats + ?, updated_at = ? "
                    "WHERE account_id = ?",
                    (credited_sats, credited_sats, now, target_account_id),
                )
                acct_id = target_account_id
            else:
                created = True
                raw_key = f"{PREPAID_KEY_PREFIX}{secrets.token_hex(24)}"
                acct_id = f"acct_{secrets.token_hex(8)}"
                c.execute(
                    "INSERT INTO prepaid_accounts(account_id, key_hash, key_prefix, balance_sats, reserved_sats, total_funded_sats, total_spent_sats, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 0, ?, 0, ?, ?)",
                    (acct_id, hash_api_key(raw_key), raw_key[:12], credited_sats, credited_sats, now, now),
                )

            c.execute(
                "INSERT INTO credit_deposits(deposit_id, rail, proof_ref, idempotency_key, account_id, amount_sats, raw_value, metadata_json, created_at) "
                "VALUES (?, 'elysium_hype', ?, ?, ?, ?, ?, ?, ?)",
                (
                    dep_id,
                    proof_ref,
                    idem or None,
                    acct_id,
                    credited_sats,
                    info["value_wei"],
                    json.dumps(info, separators=(",", ":")),
                    now,
                ),
            )
            acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()

        res: dict[str, Any] = {
            "ok": True,
            "created": created,
            "idempotent": False,
            "account_id": str(acct["account_id"]),
            "key_prefix": str(acct["key_prefix"]),
            "rail": "elysium_hype",
            "deposit_id": dep_id,
            "credited_sats": credited_sats,
            "balance_sats": int(acct["balance_sats"]),
            "reserved_sats": int(acct["reserved_sats"]),
            "total_funded_sats": int(acct["total_funded_sats"]),
            "total_spent_sats": int(acct["total_spent_sats"]),
            "proof": info,
        }
        if created:
            res["api_key"] = raw_key
        return 200, res

    def fund_prepaid_l402(
        self,
        *,
        auth_header: str = "",
        preimage_hex: str = "",
        l402_token: str = "",
        api_key: str = "",
        idempotency_key: str = "",
    ) -> tuple[int, dict[str, Any]]:
        """Verify an LN BOLT11/L402 preimage (or poll-settled token) and atomically mint or top up a `qwc_...` account."""
        mac = ""
        pre = (preimage_hex or "").strip().lower()
        tok_raw = (l402_token or "").strip()
        ah = (auth_header or "").strip()
        if ah.lower().startswith(("l402 ", "lsat ")):
            tok = ah.split(None, 1)[1].strip()
            if ":" in tok:
                mac, pre = tok.split(":", 1)
                mac, pre = mac.strip().lower(), pre.strip().lower()
        elif tok_raw:
            if tok_raw.lower().startswith(("l402 ", "lsat ")):
                tok_raw = tok_raw.split(None, 1)[1].strip()
            if ":" in tok_raw:
                mac, pre = tok_raw.split(":", 1)
                mac, pre = mac.strip().lower(), pre.strip().lower()
            else:
                pre = tok_raw.lower()

        if len(pre) != 64:
            return 400, {"ok": False, "error": "missing_or_invalid_preimage"}
        try:
            pre_bytes = bytes.fromhex(pre)
        except ValueError:
            return 400, {"ok": False, "error": "non_hex_preimage"}

        phash = hashlib.sha256(pre_bytes).hexdigest()
        idem = (idempotency_key or "").strip()
        now = time.time()

        with self._write_tx() as c:
            target_account_id: str | None = None
            if api_key:
                acct_row = self._lookup_account_by_key_conn(c, api_key)
                if acct_row is None:
                    return 401, {"ok": False, "error": "invalid_api_key"}
                target_account_id = str(acct_row["account_id"])

            row = c.execute("SELECT * FROM invoices WHERE payment_hash = ?", (phash,)).fetchone()
            is_poll_token = False
            if row is None and mac:
                row = c.execute("SELECT * FROM invoices WHERE macaroon = ?", (mac,)).fetchone()
                if row is not None and row["status"] in ("paid", "consumed") and row["preimage_hex"] and hmac.compare_digest(pre, str(row["preimage_hex"]).lower()):
                    is_poll_token = True
                    phash = str(row["payment_hash"])
                else:
                    row = None
            if row is None:
                return 402, {"ok": False, "error": "unknown_payment_hash"}
            if mac and not hmac.compare_digest(mac, str(row["macaroon"]).lower()):
                return 402, {"ok": False, "error": "macaroon_mismatch"}

            proof_ref = f"ln:{phash}"
            if idem:
                dep_idem = c.execute("SELECT * FROM credit_deposits WHERE idempotency_key = ?", (idem,)).fetchone()
                if dep_idem is not None:
                    if target_account_id and str(dep_idem["account_id"]) == target_account_id and str(dep_idem["proof_ref"]) == proof_ref:
                        acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (target_account_id,)).fetchone()
                        if acct is not None:
                            return 200, self._format_idempotent_deposit(c, dep_idem, acct)
                    return 409, {"ok": False, "error": "idempotency_key_conflict"}

            if row["status"] == "consumed" or c.execute("SELECT 1 FROM credit_deposits WHERE proof_ref = ?", (proof_ref,)).fetchone() is not None:
                return 409, {"ok": False, "error": "invoice_already_consumed"}

            ln_live = bool(row["ln_live"])
            if row["status"] != "paid":
                if not (ln_live and not is_poll_token):
                    return 402, {"ok": False, "error": "invoice_not_settled"}

            credited_sats = int(row["amount_sats"])
            if credited_sats <= 0:
                return 402, {"ok": False, "error": "invalid_invoice_amount"}

            cur = c.execute(
                "UPDATE invoices SET status = 'consumed', preimage_hex = ?, consumed_at = ? "
                "WHERE payment_hash = ? AND status IN ('paid', 'pending')",
                (pre, now, phash),
            )
            if cur.rowcount != 1:
                return 409, {"ok": False, "error": "invoice_already_consumed"}

            created = False
            raw_key = ""
            if target_account_id:
                c.execute(
                    "UPDATE prepaid_accounts SET balance_sats = balance_sats + ?, total_funded_sats = total_funded_sats + ?, updated_at = ? "
                    "WHERE account_id = ?",
                    (credited_sats, credited_sats, now, target_account_id),
                )
                acct_id = target_account_id
            else:
                created = True
                raw_key = f"{PREPAID_KEY_PREFIX}{secrets.token_hex(24)}"
                acct_id = f"acct_{secrets.token_hex(8)}"
                c.execute(
                    "INSERT INTO prepaid_accounts(account_id, key_hash, key_prefix, balance_sats, reserved_sats, total_funded_sats, total_spent_sats, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 0, ?, 0, ?, ?)",
                    (acct_id, hash_api_key(raw_key), raw_key[:12], credited_sats, credited_sats, now, now),
                )

            dep_id = f"dep_{secrets.token_hex(8)}"
            proof_meta = {
                "payment_hash": phash,
                "amount_sats": credited_sats,
                "provider": str(row["provider"] or "stub"),
                "ln_live": ln_live,
            }
            c.execute(
                "INSERT INTO credit_deposits(deposit_id, rail, proof_ref, idempotency_key, account_id, amount_sats, raw_value, metadata_json, created_at) "
                "VALUES (?, 'ln_l402', ?, ?, ?, ?, ?, ?, ?)",
                (
                    dep_id,
                    proof_ref,
                    idem or None,
                    acct_id,
                    credited_sats,
                    str(credited_sats),
                    json.dumps(proof_meta, separators=(",", ":")),
                    now,
                ),
            )
            acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()

        res: dict[str, Any] = {
            "ok": True,
            "created": created,
            "idempotent": False,
            "account_id": str(acct["account_id"]),
            "key_prefix": str(acct["key_prefix"]),
            "rail": "ln_l402",
            "deposit_id": dep_id,
            "credited_sats": credited_sats,
            "balance_sats": int(acct["balance_sats"]),
            "reserved_sats": int(acct["reserved_sats"]),
            "total_funded_sats": int(acct["total_funded_sats"]),
            "total_spent_sats": int(acct["total_spent_sats"]),
            "proof": proof_meta,
        }
        if created:
            res["api_key"] = raw_key
        return 200, res

    def reserve_credits(
        self,
        *,
        api_key: str,
        model_id: str,
        messages: list[dict[str, Any]] | None,
        requested_max_tokens: int | None = None,
    ) -> tuple[str, str, dict[str, Any]]:
        """Atomically reserve estimated max cost up front from a prepaid `qwc_...` account.

        Returns `(status, reason, data)` where `status` is one of:
          - `"ok"`
          - `"invalid_key"`
          - `"insufficient_balance"`
        """
        est_prompt_tokens = estimate_prompt_tokens(messages)
        now = time.time()

        with self._write_tx() as c:
            row = self._lookup_account_by_key_conn(c, api_key)
            if row is None:
                return "invalid_key", "invalid_api_key", {}
            acct_id = str(row["account_id"])
            balance = int(row["balance_sats"])
            reserved = int(row["reserved_sats"])

            if requested_max_tokens is not None and requested_max_tokens > 0:
                eff_mt = min(int(requested_max_tokens), 4096)
                reserve_sats = calculate_token_cost_sats(model_id, est_prompt_tokens, eff_mt)
            else:
                default_mt = 2048
                default_reserve = calculate_token_cost_sats(model_id, est_prompt_tokens, default_mt)
                if balance >= default_reserve:
                    eff_mt = default_mt
                    reserve_sats = default_reserve
                else:
                    min_reserve = calculate_token_cost_sats(model_id, est_prompt_tokens, 1)
                    if balance >= min_reserve:
                        in_rate, out_rate = get_model_token_rates(model_id)
                        budget_milli = (balance * 1000) - (est_prompt_tokens * in_rate)
                        eff_mt = max(1, min(default_mt, budget_milli // max(1, out_rate)))
                        reserve_sats = min(balance, max(1, calculate_token_cost_sats(model_id, est_prompt_tokens, eff_mt)))
                    else:
                        eff_mt = default_mt
                        reserve_sats = min_reserve

            if reserve_sats <= 0:
                reserve_sats = 1

            cur = c.execute(
                "UPDATE prepaid_accounts "
                "SET balance_sats = balance_sats - ?, reserved_sats = reserved_sats + ?, updated_at = ? "
                "WHERE account_id = ? AND balance_sats >= ?",
                (reserve_sats, reserve_sats, now, acct_id, reserve_sats),
            )
            if cur.rowcount != 1:
                return (
                    "insufficient_balance",
                    "insufficient_credit_balance",
                    {
                        "account_id": acct_id,
                        "key_prefix": str(row["key_prefix"]),
                        "balance_sats": balance,
                        "reserved_sats": reserved,
                        "required_sats": reserve_sats,
                        "requested_max_tokens": eff_mt,
                    },
                )

            res_id = f"res_{secrets.token_hex(8)}"
            c.execute(
                "INSERT INTO credit_reservations(reservation_id, account_id, model, reserved_sats, status, created_at) "
                "VALUES (?, ?, ?, ?, 'active', ?)",
                (res_id, acct_id, model_id, reserve_sats, now),
            )
            return (
                "ok",
                "ok",
                {
                    "reservation_id": res_id,
                    "account_id": acct_id,
                    "key_prefix": str(row["key_prefix"]),
                    "reserved_sats": reserve_sats,
                    "balance_sats": balance - reserve_sats,
                    "account_reserved_sats": reserved + reserve_sats,
                    "max_tokens": eff_mt,
                    "est_prompt_tokens": est_prompt_tokens,
                },
            )

    def settle_reservation(
        self,
        reservation_id: str,
        *,
        model_id: str,
        prompt_tokens: int,
        completion_tokens: int,
        receipt_id: str = "",
    ) -> dict[str, Any] | None:
        """Atomically settle exact token cost for an active reservation and refund unused sats (idempotent)."""
        now = time.time()
        with self._write_tx() as c:
            row = c.execute("SELECT * FROM credit_reservations WHERE reservation_id = ?", (reservation_id,)).fetchone()
            if row is None:
                return None
            acct_id = str(row["account_id"])
            reserved_sats = int(row["reserved_sats"])
            if str(row["status"]) != "active":
                acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()
                return {
                    "reservation_id": reservation_id,
                    "account_id": acct_id,
                    "status": str(row["status"]),
                    "reserved_sats": reserved_sats,
                    "cost_sats": int(row["settled_sats"] or 0),
                    "refunded_sats": int(row["refunded_sats"] or 0),
                    "balance_sats": int(acct["balance_sats"]) if acct is not None else 0,
                    "account_reserved_sats": int(acct["reserved_sats"]) if acct is not None else 0,
                    "prompt_tokens": int(row["prompt_tokens"] or 0),
                    "completion_tokens": int(row["completion_tokens"] or 0),
                }

            pt = max(0, int(prompt_tokens))
            ct = max(0, int(completion_tokens))
            raw_cost = calculate_token_cost_sats(model_id or str(row["model"]), pt, ct)
            actual_cost = max(0, min(reserved_sats, raw_cost))
            refund_sats = reserved_sats - actual_cost

            cur = c.execute(
                "UPDATE credit_reservations "
                "SET status = 'settled', settled_sats = ?, refunded_sats = ?, prompt_tokens = ?, completion_tokens = ?, finalized_at = ?, receipt_id = ? "
                "WHERE reservation_id = ? AND status = 'active'",
                (actual_cost, refund_sats, pt, ct, now, receipt_id, reservation_id),
            )
            if cur.rowcount == 1:
                c.execute(
                    "UPDATE prepaid_accounts "
                    "SET balance_sats = balance_sats + ?, reserved_sats = MAX(0, reserved_sats - ?), total_spent_sats = total_spent_sats + ?, updated_at = ? "
                    "WHERE account_id = ?",
                    (refund_sats, reserved_sats, actual_cost, now, acct_id),
                )
            acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()
            return {
                "reservation_id": reservation_id,
                "account_id": acct_id,
                "status": "settled",
                "reserved_sats": reserved_sats,
                "cost_sats": actual_cost,
                "refunded_sats": refund_sats,
                "balance_sats": int(acct["balance_sats"]) if acct is not None else 0,
                "account_reserved_sats": int(acct["reserved_sats"]) if acct is not None else 0,
                "prompt_tokens": pt,
                "completion_tokens": ct,
            }

    def refund_reservation(self, reservation_id: str, *, reason: str = "") -> dict[str, Any] | None:
        """Atomically refund 100% of an active reservation (e.g. on worker error / pre-stream failure, idempotent)."""
        now = time.time()
        with self._write_tx() as c:
            row = c.execute("SELECT * FROM credit_reservations WHERE reservation_id = ?", (reservation_id,)).fetchone()
            if row is None:
                return None
            acct_id = str(row["account_id"])
            reserved_sats = int(row["reserved_sats"])
            if str(row["status"]) != "active":
                acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()
                return {
                    "reservation_id": reservation_id,
                    "account_id": acct_id,
                    "status": str(row["status"]),
                    "reserved_sats": reserved_sats,
                    "cost_sats": int(row["settled_sats"] or 0),
                    "refunded_sats": int(row["refunded_sats"] or 0),
                    "balance_sats": int(acct["balance_sats"]) if acct is not None else 0,
                    "account_reserved_sats": int(acct["reserved_sats"]) if acct is not None else 0,
                    "reason": reason,
                }
            cur = c.execute(
                "UPDATE credit_reservations "
                "SET status = 'refunded', settled_sats = 0, refunded_sats = ?, finalized_at = ? "
                "WHERE reservation_id = ? AND status = 'active'",
                (reserved_sats, now, reservation_id),
            )
            if cur.rowcount == 1:
                c.execute(
                    "UPDATE prepaid_accounts "
                    "SET balance_sats = balance_sats + ?, reserved_sats = MAX(0, reserved_sats - ?), updated_at = ? "
                    "WHERE account_id = ?",
                    (reserved_sats, reserved_sats, now, acct_id),
                )
            acct = c.execute("SELECT * FROM prepaid_accounts WHERE account_id = ?", (acct_id,)).fetchone()
            return {
                "reservation_id": reservation_id,
                "account_id": acct_id,
                "status": "refunded",
                "reserved_sats": reserved_sats,
                "cost_sats": 0,
                "refunded_sats": reserved_sats,
                "balance_sats": int(acct["balance_sats"]) if acct is not None else 0,
                "account_reserved_sats": int(acct["reserved_sats"]) if acct is not None else 0,
                "reason": reason,
            }

    def reap_stale_reservations(self, max_age_secs: float = 900.0) -> int:
        """Refund any orphaned active reservations older than `max_age_secs`."""
        cutoff = time.time() - max(1.0, float(max_age_secs))
        now = time.time()
        reaped = 0
        with self._write_tx() as c:
            rows = c.execute(
                "SELECT reservation_id, account_id, reserved_sats FROM credit_reservations "
                "WHERE status = 'active' AND created_at <= ?",
                (cutoff,),
            ).fetchall()
            for r in rows:
                res_id = str(r["reservation_id"])
                acct_id = str(r["account_id"])
                reserved_sats = int(r["reserved_sats"])
                cur = c.execute(
                    "UPDATE credit_reservations SET status = 'refunded', settled_sats = 0, refunded_sats = ?, finalized_at = ? "
                    "WHERE reservation_id = ? AND status = 'active'",
                    (reserved_sats, now, res_id),
                )
                if cur.rowcount == 1:
                    c.execute(
                        "UPDATE prepaid_accounts SET balance_sats = balance_sats + ?, reserved_sats = MAX(0, reserved_sats - ?), updated_at = ? "
                        "WHERE account_id = ?",
                        (reserved_sats, reserved_sats, now, acct_id),
                    )
                    reaped += 1
        return reaped

    def record_receipt(
        self,
        *,
        model: str,
        hf_repo: str,
        rail: str,
        cost_sats: int,
        worker_id: str,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        prompt_hash: str = "",
        response_text: str = "",
        ttft_ms: int = 0,
        tps: float = 0.0,
        total_ms: int = 0,
        receipt_id: str | None = None,
        created_at: float | None = None,
    ) -> dict[str, Any]:
        rid = (
            receipt_id
            if (receipt_id and RECEIPT_ID_RE.fullmatch(receipt_id))
            else f"rcpt_{secrets.token_hex(8)}"
        )
        now = float(created_at) if created_at is not None else time.time()
        ts_int = int(now)
        eff_resp = str(response_text or "")[:MAX_RECEIPT_RESPONSE_CHARS]
        resp_hash = hashlib.sha256(eff_resp.encode("utf-8")).hexdigest()
        eff_ttft = max(0, int(ttft_ms))
        eff_tps = round(max(0.0, float(tps)), 2)
        eff_total = max(0, int(total_ms))

        rec_body: dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": rid,
            "model": model,
            "hf_repo": hf_repo,
            "rail": rail,
            "cost_sats": int(cost_sats),
            "worker_id": worker_id,
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "prompt_hash": str(prompt_hash or ""),
            "response_text": eff_resp,
            "response_hash": resp_hash,
            "ttft_ms": eff_ttft,
            "tps": eff_tps,
            "total_ms": eff_total,
            "timestamp": ts_int,
            "created_at": ts_int,
        }
        dig_bytes, payload_hash = canonical_receipt_digest(rec_body)
        bip340_sig = schnorr_sign(bytes.fromhex(self._receipt_seckey_hex), dig_bytes).hex()
        hmac_sig = hmac.new(self._secret, dig_bytes, hashlib.sha256).hexdigest()
        sig_scheme = "bip340+hmac-sha256"

        with self._write_tx() as c:
            c.execute(
                "INSERT OR REPLACE INTO receipts("
                "receipt_id, model, hf_repo, rail, cost_sats, worker_id, prompt_tokens, completion_tokens, created_at, "
                "prompt_hash, response_text, response_hash, ttft_ms, tps, total_ms, "
                "sig_scheme, signer_pubkey, bip340_sig, hmac_sig, payload_hash"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rid,
                    model,
                    hf_repo,
                    rail,
                    int(cost_sats),
                    worker_id,
                    int(prompt_tokens),
                    int(completion_tokens),
                    now,
                    str(prompt_hash or ""),
                    eff_resp,
                    resp_hash,
                    eff_ttft,
                    eff_tps,
                    eff_total,
                    sig_scheme,
                    self.receipt_pubkey_hex,
                    bip340_sig,
                    hmac_sig,
                    payload_hash,
                ),
            )
        rec_body.update(
            {
                "sig_scheme": sig_scheme,
                "signer_pubkey": self.receipt_pubkey_hex,
                "signature": bip340_sig,
                "bip340_sig": bip340_sig,
                "hmac_sig": hmac_sig,
                "payload_hash": payload_hash,
            }
        )
        return rec_body

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        rid = str(receipt_id or "").strip()
        if not RECEIPT_ID_RE.fullmatch(rid):
            return None
        with self._read_conn() as c:
            row = c.execute("SELECT * FROM receipts WHERE receipt_id = ?", (rid,)).fetchone()
            if row is None:
                return None
            r = dict(row)
        ts_int = int(float(r.get("created_at") or 0))
        return {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": str(r["receipt_id"]),
            "model": str(r["model"]),
            "hf_repo": str(r["hf_repo"]),
            "rail": str(r["rail"]),
            "cost_sats": int(r["cost_sats"]),
            "worker_id": str(r["worker_id"]),
            "prompt_tokens": int(r["prompt_tokens"]),
            "completion_tokens": int(r["completion_tokens"]),
            "prompt_hash": str(r.get("prompt_hash") or ""),
            "response_text": str(r.get("response_text") or ""),
            "response_hash": str(r.get("response_hash") or ""),
            "ttft_ms": int(r.get("ttft_ms") or 0),
            "tps": round(float(r.get("tps") or 0.0), 2),
            "total_ms": int(r.get("total_ms") or 0),
            "timestamp": ts_int,
            "created_at": ts_int,
            "sig_scheme": str(r.get("sig_scheme") or "bip340+hmac-sha256"),
            "signer_pubkey": str(r.get("signer_pubkey") or ""),
            "signature": str(r.get("bip340_sig") or ""),
            "bip340_sig": str(r.get("bip340_sig") or ""),
            "hmac_sig": str(r.get("hmac_sig") or ""),
            "payload_hash": str(r.get("payload_hash") or ""),
        }

    def verify_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        rec = self.get_receipt(receipt_id)
        if rec is None:
            return None
        return verify_receipt_payload(rec, hmac_secret=self._secret)

    def update_receipt(
        self,
        receipt_id: str,
        *,
        cost_sats: int,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> None:
        with self._write_tx() as c:
            c.execute(
                "UPDATE receipts SET cost_sats = ?, prompt_tokens = ?, completion_tokens = ? WHERE receipt_id = ?",
                (int(cost_sats), int(prompt_tokens), int(completion_tokens), receipt_id),
            )

    def mint_delegation_token(
        self,
        *,
        max_sats: int,
        allowed_models: list[str] | tuple[str, ...] | None = None,
        ttl_secs: int = 3600,
        expires_at: int | None = None,
        max_tokens_per_call: int = 4096,
        alg: str = "hmac-sha256",
        funding_ref: str = "admin",
        nonce: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        eff_alg = str(alg or "hmac-sha256").strip().lower()
        if eff_alg == "bip340":
            token, claims = mint_bip340_delegation_token(
                self.delegation_seckey_hex,
                max_sats=max_sats,
                allowed_models=allowed_models,
                ttl_secs=ttl_secs,
                expires_at=expires_at,
                max_tokens_per_call=max_tokens_per_call,
                nonce=nonce,
                funding_ref=funding_ref,
                now=now,
            )
        elif eff_alg == "hmac-sha256":
            token, claims = mint_hmac_delegation_token(
                self._secret,
                max_sats=max_sats,
                allowed_models=allowed_models,
                ttl_secs=ttl_secs,
                expires_at=expires_at,
                max_tokens_per_call=max_tokens_per_call,
                nonce=nonce,
                funding_ref=funding_ref,
                now=now,
            )
        else:
            raise ValueError(f"unsupported_delegation_alg:{eff_alg}")
        return {
            "token": token,
            "claims": claims,
            "spent_sats": 0,
            "remaining_sats": int(claims["max_sats"]),
            "revoked": False,
        }

    def inspect_delegation_token(
        self,
        token: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        ok, reason, claims = verify_delegation_token_stateless(
            token,
            hmac_secret=self._secret,
            allowed_bip340_pubkeys=self.delegation_pubkeys,
            now=now,
        )
        if not ok:
            return False, reason, {}
        tid = str(claims["token_id"])
        with self._read_conn() as c:
            row = c.execute("SELECT * FROM delegation_spend WHERE token_id = ?", (tid,)).fetchone()
        spent = int(row["spent_sats"]) if row is not None else 0
        uses = int(row["uses"]) if row is not None else 0
        revoked = bool(row["revoked"]) if row is not None else False
        eff_cap = min(int(claims["max_sats"]), int(row["max_sats"])) if row is not None else int(claims["max_sats"])
        remaining = max(0, eff_cap - spent)
        return True, ("delegation_revoked" if revoked else "ok"), {
            **claims,
            "spent_sats": spent,
            "remaining_sats": remaining,
            "uses": uses,
            "revoked": revoked,
            "active": (not revoked) and remaining > 0,
        }

    def verify_and_debit_delegation(
        self,
        token: str,
        *,
        model_id: str,
        cost_sats: int,
        now: float | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        ok, reason, claims = verify_delegation_token_stateless(
            token,
            hmac_secret=self._secret,
            allowed_bip340_pubkeys=self.delegation_pubkeys,
            now=now,
        )
        if not ok:
            return False, reason, {}
        if not delegation_model_allowed(claims["allowed_models"], model_id):
            return False, f"delegation_model_not_allowed:{model_id}", {}
        charge = max(1, int(cost_sats))
        tid = str(claims["token_id"])
        cur_ts = time.time() if now is None else float(now)
        with self._write_tx() as c:
            c.execute(
                "INSERT OR IGNORE INTO delegation_spend(token_id, issuer, max_sats, spent_sats, uses, revoked, expires_at, funding_ref, created_at) "
                "VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?)",
                (
                    tid,
                    str(claims["issuer"]),
                    int(claims["max_sats"]),
                    int(claims["expires_at"]),
                    str(claims.get("funding_ref") or ""),
                    cur_ts,
                ),
            )
            row = c.execute("SELECT * FROM delegation_spend WHERE token_id = ?", (tid,)).fetchone()
            assert row is not None
            if int(row["revoked"]) != 0:
                return False, "delegation_revoked", {}
            eff_cap = min(int(claims["max_sats"]), int(row["max_sats"]))
            spent = int(row["spent_sats"])
            remaining = max(0, eff_cap - spent)
            if spent + charge > eff_cap:
                return False, f"delegation_budget_exhausted:need_{charge}_remaining_{remaining}", {}
            new_spent = spent + charge
            new_uses = int(row["uses"]) + 1
            c.execute(
                "UPDATE delegation_spend SET spent_sats = ?, uses = ?, last_used_at = ? WHERE token_id = ?",
                (new_spent, new_uses, cur_ts, tid),
            )
        return True, "ok", {
            "token_id": tid,
            "alg": claims["alg"],
            "issuer": claims["issuer"],
            "cost_sats": charge,
            "max_sats": eff_cap,
            "spent_sats": new_spent,
            "remaining_sats": eff_cap - new_spent,
            "uses": new_uses,
            "max_tokens_per_call": int(claims["max_tokens_per_call"]),
            "allowed_models": list(claims["allowed_models"]),
            "expires_at": int(claims["expires_at"]),
        }

    def sub_delegate_token(
        self,
        parent_token: str,
        *,
        max_sats: int,
        allowed_models: list[str] | tuple[str, ...] | None = None,
        ttl_secs: int | None = None,
        expires_at: int | None = None,
        max_tokens_per_call: int | None = None,
        alg: str = "hmac-sha256",
        nonce: str | None = None,
        now: float | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Carve a strictly attenuated child delegation token out of a valid parent delegation token."""
        ok, reason, p_claims = verify_delegation_token_stateless(
            parent_token,
            hmac_secret=self._secret,
            allowed_bip340_pubkeys=self.delegation_pubkeys,
            now=now,
        )
        if not ok:
            return False, reason, {}
        if isinstance(max_sats, bool) or not isinstance(max_sats, int) or max_sats <= 0:
            return False, "invalid_max_sats", {}
        cur_ts = time.time() if now is None else float(now)
        p_exp = int(p_claims["expires_at"])
        if expires_at is not None:
            if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= int(cur_ts):
                return False, "invalid_expires_at", {}
            if expires_at > p_exp:
                return False, "child_expires_after_parent", {}
            eff_exp = expires_at
        elif ttl_secs is not None:
            if isinstance(ttl_secs, bool) or not isinstance(ttl_secs, int) or ttl_secs <= 0:
                return False, "invalid_ttl_secs", {}
            eff_exp = min(int(cur_ts) + ttl_secs, p_exp)
        else:
            eff_exp = p_exp

        p_models = list(p_claims["allowed_models"])
        child_models = _normalize_allowed_models(allowed_models) if allowed_models is not None else p_models
        if not _delegation_models_subset(child_models, p_models):
            return False, "child_models_exceed_parent_scope", {}

        p_mt = int(p_claims["max_tokens_per_call"])
        if max_tokens_per_call is not None:
            if isinstance(max_tokens_per_call, bool) or not isinstance(max_tokens_per_call, int) or max_tokens_per_call <= 0:
                return False, "invalid_max_tokens_per_call", {}
            if max_tokens_per_call > p_mt:
                return False, "child_max_tokens_exceeds_parent", {}
            eff_mt = max_tokens_per_call
        else:
            eff_mt = p_mt

        eff_alg = str(alg or "hmac-sha256").strip().lower()
        if eff_alg not in DELEGATION_SUPPORTED_ALGS:
            return False, f"unsupported_delegation_alg:{eff_alg}", {}

        parent_tid = str(p_claims["token_id"])
        # Reserve child's full max_sats from parent's budget atomically so parent + children can never overspend
        with self._write_tx() as c:
            c.execute(
                "INSERT OR IGNORE INTO delegation_spend(token_id, issuer, max_sats, spent_sats, uses, revoked, expires_at, funding_ref, created_at) "
                "VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?)",
                (
                    parent_tid,
                    str(p_claims["issuer"]),
                    int(p_claims["max_sats"]),
                    p_exp,
                    str(p_claims.get("funding_ref") or ""),
                    cur_ts,
                ),
            )
            row = c.execute("SELECT * FROM delegation_spend WHERE token_id = ?", (parent_tid,)).fetchone()
            assert row is not None
            if int(row["revoked"]) != 0:
                return False, "delegation_revoked", {}
            eff_cap = min(int(p_claims["max_sats"]), int(row["max_sats"]))
            spent = int(row["spent_sats"])
            remaining = max(0, eff_cap - spent)
            if spent + max_sats > eff_cap:
                return False, f"parent_budget_insufficient:need_{max_sats}_remaining_{remaining}", {}
            new_parent_spent = spent + max_sats
            c.execute(
                "UPDATE delegation_spend SET spent_sats = ?, last_used_at = ? WHERE token_id = ?",
                (new_parent_spent, cur_ts, parent_tid),
            )

        minted = self.mint_delegation_token(
            max_sats=max_sats,
            allowed_models=child_models,
            expires_at=eff_exp,
            max_tokens_per_call=eff_mt,
            alg=eff_alg,
            funding_ref=f"parent:{parent_tid}",
            nonce=nonce,
            now=cur_ts,
        )
        minted["parent_token_id"] = parent_tid
        minted["parent_remaining_sats"] = eff_cap - new_parent_spent
        return True, "ok", minted

    def revoke_delegation_token(
        self,
        *,
        token_id: str = "",
        token: str = "",
    ) -> tuple[bool, str, dict[str, Any]]:
        tid = str(token_id or "").strip()
        issuer = "unknown"
        max_sats = 0
        expires_at = 0
        if token:
            ok, reason, claims = verify_delegation_token_stateless(
                token,
                hmac_secret=self._secret,
                allowed_bip340_pubkeys=self.delegation_pubkeys,
            )
            if not ok and reason != "delegation_expired":
                return False, reason, {}
            if ok:
                tid = str(claims["token_id"])
                issuer = str(claims["issuer"])
                max_sats = int(claims["max_sats"])
                expires_at = int(claims["expires_at"])
        if not tid or not _TOKEN_ID_RE.fullmatch(tid):
            return False, "invalid_token_id", {}
        now = time.time()
        with self._write_tx() as c:
            c.execute(
                "INSERT OR IGNORE INTO delegation_spend(token_id, issuer, max_sats, spent_sats, uses, revoked, expires_at, funding_ref, created_at) "
                "VALUES (?, ?, ?, 0, 0, 1, ?, 'revoked', ?)",
                (tid, issuer, max_sats, expires_at, now),
            )
            c.execute("UPDATE delegation_spend SET revoked = 1, last_used_at = ? WHERE token_id = ?", (now, tid))
        return True, "ok", {"token_id": tid, "revoked": True}

    @staticmethod
    def _worker_credit_hash(
        *,
        credit_id: str,
        receipt_id: str,
        worker_pubkey: str,
        payout_address: str,
        model: str,
        rail: str,
        prompt_tokens: int,
        completion_tokens: int,
        sats_earned: int,
        work_credits: int,
        created_at_ms: int,
        prev_hash: str,
    ) -> str:
        canonical = (
            f"qwg-credit-v1|{credit_id}|{receipt_id}|{worker_pubkey}|{payout_address}|"
            f"{model}|{rail}|{prompt_tokens}|{completion_tokens}|{sats_earned}|{work_credits}|"
            f"{created_at_ms}|{prev_hash}"
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record_worker_credit(
        self,
        *,
        receipt_id: str,
        worker_pubkey: str,
        payout_address: str = "",
        payout_rail: str = "none",
        model: str,
        rail: str,
        cost_sats: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        ttft_ms: float | None = None,
        tps: float | None = None,
        hedged: bool = False,
    ) -> dict[str, Any] | None:
        """Append a signed, hash-chained work-credit entry for a verified BIP-340 worker pubkey."""
        pub = str(worker_pubkey or "").strip().lower()
        if len(pub) != 64:
            return None
        try:
            bytes.fromhex(pub)
        except ValueError:
            return None

        cid = f"crd_{secrets.token_hex(8)}"
        p_tok = max(0, int(prompt_tokens))
        c_tok = max(0, int(completion_tokens))
        sats = (max(0, int(cost_sats)) * self.worker_share_bps) // 10_000 if int(cost_sats) > 0 else 0
        credits = c_tok + (sats * 10)
        now_ms = int(time.time() * 1000)
        now_s = now_ms / 1000.0
        p_addr = str(payout_address or "").strip()
        p_rail = str(payout_rail or ("none" if not p_addr else "custom")).strip()

        with self._write_tx() as c:
            prev_row = c.execute("SELECT entry_hash FROM worker_credits ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else ("0" * 64)
            entry_hash = self._worker_credit_hash(
                credit_id=cid,
                receipt_id=receipt_id,
                worker_pubkey=pub,
                payout_address=p_addr,
                model=model,
                rail=rail,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                sats_earned=sats,
                work_credits=credits,
                created_at_ms=now_ms,
                prev_hash=prev_hash,
            )
            entry_sig = hmac.new(self._secret, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
            cur = c.execute(
                "INSERT INTO worker_credits("
                "credit_id, receipt_id, worker_pubkey, payout_address, payout_rail, model, rail, "
                "prompt_tokens, completion_tokens, sats_earned, work_credits, ttft_ms, tps, hedged, "
                "created_at, prev_hash, entry_hash, entry_sig"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cid,
                    receipt_id,
                    pub,
                    p_addr,
                    p_rail,
                    model,
                    rail,
                    p_tok,
                    c_tok,
                    sats,
                    credits,
                    float(ttft_ms) if ttft_ms is not None else None,
                    float(tps) if tps is not None else None,
                    1 if hedged else 0,
                    now_s,
                    prev_hash,
                    entry_hash,
                    entry_sig,
                ),
            )
            seq = int(cur.lastrowid or 0)
        return {
            "seq": seq,
            "credit_id": cid,
            "receipt_id": receipt_id,
            "pubkey": pub,
            "payout_address": p_addr,
            "payout_rail": p_rail,
            "model": model,
            "rail": rail,
            "prompt_tokens": p_tok,
            "completion_tokens": c_tok,
            "sats_earned": sats,
            "work_credits": credits,
            "hedged": bool(hedged),
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "entry_sig": entry_sig,
            "created_at": int(now_s),
        }

    def verify_worker_ledger_chain(self) -> tuple[bool, int, str]:
        """Verify append-only hash chain and HMAC signatures across all worker_credits rows."""
        prev = "0" * 64
        count = 0
        with self._read_conn() as c:
            rows = c.execute("SELECT * FROM worker_credits ORDER BY seq ASC").fetchall()
        for r in rows:
            count += 1
            if str(r["prev_hash"]) != prev:
                return False, count, prev
            created_ms = int(round(float(r["created_at"]) * 1000))
            expected_hash = self._worker_credit_hash(
                credit_id=str(r["credit_id"]),
                receipt_id=str(r["receipt_id"]),
                worker_pubkey=str(r["worker_pubkey"]),
                payout_address=str(r["payout_address"]),
                model=str(r["model"]),
                rail=str(r["rail"]),
                prompt_tokens=int(r["prompt_tokens"]),
                completion_tokens=int(r["completion_tokens"]),
                sats_earned=int(r["sats_earned"]),
                work_credits=int(r["work_credits"]),
                created_at_ms=created_ms,
                prev_hash=prev,
            )
            if str(r["entry_hash"]) != expected_hash:
                return False, count, prev
            expected_sig = hmac.new(self._secret, expected_hash.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(r["entry_sig"]), expected_sig):
                return False, count, prev
            prev = expected_hash
        return True, count, prev

    def worker_leaderboard(
        self,
        *,
        online_by_pubkey: dict[str, dict[str, Any]] | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Return pubkey-keyed, zero-PII worker earnings & throughput leaderboard."""
        eff_limit = min(200, max(1, int(limit)))
        online = online_by_pubkey or {}
        valid, ledger_entries, head_hash = self.verify_worker_ledger_chain()

        by_pub: dict[str, dict[str, Any]] = {}
        with self._read_conn() as c:
            agg_rows = c.execute(
                """
                SELECT
                    worker_pubkey,
                    COUNT(*) AS jobs_completed,
                    SUM(prompt_tokens) AS prompt_tokens,
                    SUM(completion_tokens) AS completion_tokens,
                    SUM(sats_earned) AS sats_earned,
                    SUM(work_credits) AS work_credits,
                    AVG(ttft_ms) AS avg_ttft_ms,
                    AVG(tps) AS avg_tps,
                    SUM(hedged) AS hedged_wins,
                    MAX(created_at) AS last_active_at
                FROM worker_credits
                GROUP BY worker_pubkey
                """
            ).fetchall()
            latest_payouts: dict[str, tuple[str, str]] = {}
            for pr in c.execute(
                """
                SELECT worker_pubkey, payout_address, payout_rail
                FROM worker_credits
                WHERE payout_address != ''
                ORDER BY seq ASC
                """
            ).fetchall():
                latest_payouts[str(pr["worker_pubkey"])] = (str(pr["payout_address"]), str(pr["payout_rail"]))

        for r in agg_rows:
            pub = str(r["worker_pubkey"])
            p_addr, p_rail = latest_payouts.get(pub, ("", "none"))
            by_pub[pub] = {
                "pubkey": pub,
                "payout_address": p_addr,
                "payout_rail": p_rail,
                "online": False,
                "models": [],
                "jobs_completed": int(r["jobs_completed"] or 0),
                "prompt_tokens": int(r["prompt_tokens"] or 0),
                "completion_tokens": int(r["completion_tokens"] or 0),
                "sats_earned": int(r["sats_earned"] or 0),
                "work_credits": int(r["work_credits"] or 0),
                "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 2) if r["avg_ttft_ms"] is not None else None,
                "avg_tps": round(float(r["avg_tps"]), 2) if r["avg_tps"] is not None else None,
                "ewma_ttft_ms": None,
                "ewma_tps": None,
                "hedged_wins": int(r["hedged_wins"] or 0),
                "last_active_at": int(r["last_active_at"] or 0),
            }

        for pub, live in online.items():
            rec = by_pub.get(pub)
            if rec is None:
                rec = {
                    "pubkey": pub,
                    "payout_address": str(live.get("payout_address") or ""),
                    "payout_rail": str(live.get("payout_rail") or "none"),
                    "online": True,
                    "models": list(live.get("models") or []),
                    "jobs_completed": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "sats_earned": 0,
                    "work_credits": 0,
                    "avg_ttft_ms": None,
                    "avg_tps": None,
                    "ewma_ttft_ms": live.get("ewma_ttft_ms"),
                    "ewma_tps": live.get("ewma_tps"),
                    "hedged_wins": int(live.get("hedged_wins") or 0),
                    "last_active_at": 0,
                }
                by_pub[pub] = rec
            else:
                rec["online"] = True
                rec["models"] = list(live.get("models") or [])
                rec["ewma_ttft_ms"] = live.get("ewma_ttft_ms")
                rec["ewma_tps"] = live.get("ewma_tps")
                if live.get("payout_address"):
                    rec["payout_address"] = str(live["payout_address"])
                    rec["payout_rail"] = str(live.get("payout_rail") or rec["payout_rail"])

        ranked = sorted(
            by_pub.values(),
            key=lambda x: (
                -int(x["sats_earned"]),
                -int(x["work_credits"]),
                -int(x["completion_tokens"]),
                -int(x["jobs_completed"]),
                0 if x["online"] else 1,
                str(x["pubkey"]),
            ),
        )
        total_sats = sum(int(x["sats_earned"]) for x in ranked)
        total_comp = sum(int(x["completion_tokens"]) for x in ranked)
        out_rows = []
        for idx, item in enumerate(ranked[:eff_limit], start=1):
            out_rows.append({"rank": idx, **item})

        return {
            "ok": True,
            "schema": "aichat-worker-leaderboard/1",
            "worker_share_bps": self.worker_share_bps,
            "ledger_entries": ledger_entries,
            "ledger_head_hash": head_hash,
            "ledger_valid": valid,
            "total_workers": len(ranked),
            "online_workers": sum(1 for x in ranked if x["online"]),
            "total_sats_earned": total_sats,
            "total_completion_tokens": total_comp,
            "leaderboard": out_rows,
        }


def build_402_payload(
    *,
    hf_repo: str,
    llama_cmd: str,
    invoice: dict[str, Any],
    pow_challenge: dict[str, Any],
    reason: str = "payment_or_pow_required",
    public_base_url: str = "https://aichat.fyi",
    resource: str = "/v1/chat/completions",
) -> dict[str, Any]:
    """Multi-door HTTP 402 / WS payment_required payload: x402 + LN L402 + live Elysium 99901 HYPE + prepaid vault + delegation + $0 local via HF."""
    base = (public_base_url or "https://aichat.fyi").rstrip("/")
    prepaid_fund_url = f"{base}/v1/delegations"
    vault_fund_url = f"{base}/v1/credits/fund"
    hf_url = f"https://huggingface.co/{hf_repo}"
    local_cmd = f"uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run {hf_repo}"
    run_sh = f"curl -fsSL {base}/run.sh | sh"
    l1_addr = invoice["taproot_l1_address"]
    ln_live = bool(invoice.get("ln_live"))
    ln_provider = str(invoice.get("provider") or "stub")
    ely_door = invoice.get("elysium_door") or {}
    ely_chain_id = int(ely_door.get("chain_id") or DEFAULT_ELYSIUM_CHAIN_ID)
    ely_pay_to = str(ely_door.get("pay_to") or DEFAULT_ELYSIUM_PAY_TO)
    ely_min_wei = str(ely_door.get("min_wei") or DEFAULT_ELYSIUM_MIN_WEI)
    ely_min_hype = float(ely_door.get("min_hype") or round(int(ely_min_wei) / 1e18, 6))
    ely_rpc = str(ely_door.get("rpc") or DEFAULT_ELYSIUM_RPC)
    ely_mac = str(ely_door.get("macaroon") or invoice.get("macaroon") or "")
    ely_memo = str(ely_door.get("memo_data") or f"0x{invoice['payment_hash']}")
    ely_live = bool(ely_door.get("live", True))
    l402_elysium_quote = {
        "scheme": "L402-Elysium",
        "live": ely_live,
        "chain": str(ely_door.get("chain") or "Elysium"),
        "chain_id": ely_chain_id,
        "rpc": ely_rpc,
        "asset": "HYPE",
        "pay_to": ely_pay_to,
        "min_wei": ely_min_wei,
        "min_hype": ely_min_hype,
        "macaroon": ely_mac,
        "memo_data": ely_memo,
        "auth_header": "Authorization: L402-Elysium <macaroon>:<0x_tx_hash>",
        "alt_header": "X-Aichat-Elysium-Tx: <0x_tx_hash>",
        "challenge": (
            f'L402-Elysium macaroon="{ely_mac}", chain_id="{ely_chain_id}", '
            f'pay_to="{ely_pay_to}", min_wei="{ely_min_wei}", memo="{ely_memo}"'
        ),
    }
    x402_quote = {
        "x402Version": 1,
        "scheme": "exact",
        "resource": resource,
        "model": hf_repo,
        "spot_sats": int(invoice["amount_sats"]),
        "prepaid_fund_url": prepaid_fund_url,
        "vault_fund_url": vault_fund_url,
        "accepts": [
            {
                "rail": "free_pow",
                "scheme": "x402_qwork_pow",
                "network": "qwencoin-pow",
                "asset": "WORK",
                "maxAmountRequired": "0",
                "maxTokens": FREE_TIER_MAX_TOKENS,
                "challengeUrl": f"{base}/v1/pow-challenge",
                "challenge": pow_challenge.get("challenge", ""),
                "bits": int(pow_challenge.get("bits") or DEFAULT_BASE_POW_BITS),
                "expiresAt": int(pow_challenge.get("expires_at") or 0),
                "header": "X-Qwencoin-Work: <challenge>:<nonce>",
                "live": True,
            },
            {
                "rail": "elysium_hype",
                "scheme": "L402-Elysium",
                "network": f"eip155:{ely_chain_id}",
                "chainId": ely_chain_id,
                "rpc": ely_rpc,
                "asset": "HYPE",
                "payTo": ely_pay_to,
                "maxAmountRequired": ely_min_wei,
                "minHype": ely_min_hype,
                "memoData": ely_memo,
                "macaroon": ely_mac,
                "header": "Authorization: L402-Elysium <macaroon>:<0x_tx_hash>",
                "live": ely_live,
            },
            {
                "rail": "l402",
                "scheme": "L402",
                "network": "bitcoin-lightning",
                "asset": "SATS",
                "maxAmountRequired": str(int(invoice["amount_sats"])),
                "bolt11": invoice["bolt11"],
                "paymentHash": invoice["payment_hash"],
                "macaroon": invoice["macaroon"],
                "provider": ln_provider,
                "invoiceStatusUrl": f"{base}/v1/l402/invoice/{invoice['payment_hash']}",
                "header": "Authorization: L402 <macaroon>:<preimage_hex>",
                "live": ln_live,
            },
            {
                "rail": "prepaid_bearer",
                "scheme": "Bearer",
                "network": "aichat-delegation-v1",
                "asset": "SATS",
                "maxAmountRequired": str(int(invoice["amount_sats"])),
                "tokenPrefix": DELEGATION_TOKEN_PREFIX,
                "vaultTokenPrefix": PREPAID_KEY_PREFIX,
                "fundUrl": prepaid_fund_url,
                "vaultFundUrl": vault_fund_url,
                "inspectUrl": f"{base}/v1/delegations/inspect",
                "balanceUrl": f"{base}/v1/credits/balance",
                "header": "Authorization: Bearer qwd1.<payload>.<sig>",
                "live": True,
            },
        ],
    }
    return {
        "error": {
            "code": "payment_required",
            "message": reason,
        },
        "summary": reason,
        "reason": reason,
        "bolt11": invoice["bolt11"],
        "ln_live": ln_live,
        "ln_provider": ln_provider,
        "amount_sats": invoice["amount_sats"],
        "address": l1_addr,
        "bip21_uri": f"bitcoin:{l1_addr}",
        "elysium_door": ely_door,
        "L402-Elysium": l402_elysium_quote,
        "prepaid_fund_url": prepaid_fund_url,
        "vault_fund_url": vault_fund_url,
        "x402": x402_quote,
        "hf_repo": hf_repo,
        "huggingface_url": hf_url,
        "local_cmd": local_cmd,
        "llama_cmd": llama_cmd,
        "run_sh": run_sh,
        "local_hf": {
            "repo": hf_repo,
            "hf_repo": hf_repo,
            "url": hf_url,
            "huggingface_url": hf_url,
            "local_cmd": local_cmd,
            "llama_cmd": llama_cmd,
            "run_sh": run_sh,
        },
        "invoice": invoice,
        "pow_challenge": pow_challenge,
        "doors": {
            "top_up_instant": {
                "label": (
                    f"Top up {invoice['amount_sats']} sats via live Lightning BOLT11/L402 ({ln_provider})"
                    if ln_live
                    else f"Lightning BOLT11/L402 ({invoice['amount_sats']} sats; stub until AICHAT_LN_PROVIDER is configured on host)"
                ),
                "live": ln_live,
                "provider": ln_provider,
                "bolt11": invoice["bolt11"],
                "payment_hash": invoice["payment_hash"],
                "l402_header": invoice["l402_header"],
                "taproot_l1_address": l1_addr,
            },
            "elysium_hype_onchain": {
                "label": f"Verified on-chain paid door: send >= {ely_min_hype} HYPE on Elysium ({ely_chain_id}) and pass Authorization: L402-Elysium <macaroon>:<tx_hash>",
                **ely_door,
            },
            "prepaid_vault": {
                "label": f"Fund a reusable OpenAI Bearer key (qwc_*) at {vault_fund_url} for token-metered inference",
                "fund_url": vault_fund_url,
                "balance_url": f"{base}/v1/credits/balance",
                "token_prefix": PREPAID_KEY_PREFIX,
                "header": "Authorization: Bearer qwc_<token>",
            },
            "prepaid_delegation": {
                "label": f"Mint a budget-capped prepaid Bearer token (qwd1.*) at {prepaid_fund_url} and reuse across subagents",
                "fund_url": prepaid_fund_url,
                "inspect_url": f"{base}/v1/delegations/inspect",
                "revoke_url": f"{base}/v1/delegations/revoke",
                "token_prefix": DELEGATION_TOKEN_PREFIX,
                "header": "Authorization: Bearer qwd1.<payload>.<sig>",
                "spot_sats_per_turn": int(invoice["amount_sats"]),
            },
            "run_locally_free": {
                "label": f"Graduate to $0 unlimited locally from huggingface.co/{hf_repo}",
                "hf_repo": hf_repo,
                "huggingface_url": hf_url,
                "local_cmd": local_cmd,
                "run_sh": run_sh,
            },
        },
    }
