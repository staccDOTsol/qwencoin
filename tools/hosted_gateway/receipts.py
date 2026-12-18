"""Stateless BIP-340 Schnorr signed inference receipt tokens (`qwr1.<payload>.<sig>`).

Zero database storage, zero external dependencies, verifiable offline with only
the gateway's 32-byte x-only secp256k1 public key and across restarts.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from .worker_auth import G, N, P, _lift_x, _sha256, _tagged_hash, generate_seckey_hex

RECEIPT_TOKEN_PREFIX = "qwr1"
RECEIPT_SCHEME = "bip340-schnorr-secp256k1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_PART_RE = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_RECEIPT_TOKEN_LEN = 4096


# --- Fast Jacobian projective secp256k1 arithmetic (100% BIP-340 compatible with worker_auth.py) ---

def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (b * b) % P
    d = (2 * ((x1 + b) * (x1 + b) - a - c)) % P
    e = (3 * a) % P
    f = (e * e) % P
    x3 = (f - 2 * d) % P
    y3 = (e * (d - x3) - 8 * c) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P
    if u1 == u2:
        if s1 == s2:
            return _jac_double(p1)
        return (0, 1, 0)
    h = (u2 - u1) % P
    hh = (h * h) % P
    hhh = (h * hh) % P
    r = (s2 - s1) % P
    v = (u1 * hh) % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = (z1 * z2 * h) % P
    return (x3, y3, z3)


def _jac_to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def _fast_point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int, int] = (0, 1, 0)
    addend: tuple[int, int, int] = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_affine(res)


def _fast_even_priv(sec: bytes) -> tuple[int, bytes]:
    if len(sec) != 32:
        raise ValueError("seckey must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _fast_point_mul(d0, G)
    assert pt is not None
    d = d0 if (pt[1] % 2 == 0) else (N - d0)
    return d, pt[0].to_bytes(32, "big")


def fast_derive_pubkey_hex(seckey_hex: str) -> str:
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _fast_even_priv(sec)
    return px.hex()


def fast_schnorr_sign(seckey_bytes: bytes, msg32: bytes) -> bytes:
    """Fast pure-stdlib BIP-340 Schnorr signature over a 32-byte digest."""
    d, px = _fast_even_priv(seckey_bytes)
    aux = secrets.token_bytes(32)
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
    r_pt = _fast_point_mul(k0, G)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % N
    s = (k + e * d) % N
    return rx + s.to_bytes(32, "big")


def fast_schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    """Fast pure-stdlib BIP-340 Schnorr verification over a 32-byte digest."""
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = _lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        p1 = _fast_point_mul(s, G)
        p2 = _fast_point_mul(N - e, pt)
        j1 = (0, 1, 0) if p1 is None else (p1[0], p1[1], 1)
        j2 = (0, 1, 0) if p2 is None else (p2[0], p2[1], 1)
        r_pt = _jac_to_affine(_jac_add(j1, j2))
        return r_pt is not None and (r_pt[1] % 2 == 0) and r_pt[0] == r
    except Exception:  # noqa: BLE001
        return False


# --- Compact URL-safe base64url helpers & canonical hashing ---

def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    if not s or not _TOKEN_PART_RE.fullmatch(s):
        raise ValueError("invalid base64url characters")
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def hash_prompt_messages(messages: list[dict[str, Any]] | str) -> str:
    """Deterministic SHA-256 hex digest of prompt messages (or raw prompt string)."""
    if isinstance(messages, str):
        return hashlib.sha256(messages.encode("utf-8")).hexdigest()
    canon = json.dumps(messages, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def hash_output_text(text: str) -> str:
    """Exact UTF-8 SHA-256 hex digest of assistant output text (reproducible with sha256sum)."""
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def receipt_signing_digest(payload_b64url: str) -> bytes:
    return _sha256(f"{RECEIPT_TOKEN_PREFIX}:{payload_b64url}".encode("ascii"))


def verify_receipt_token(
    token: str,
    *,
    expected_pubkey_hex: str | None = None,
    output_text: str | None = None,
    output_sha256: str | None = None,
    prompt_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a stateless `qwr1.<payload>.<sig>` receipt token completely offline.

    Zero DB or server state required. If `expected_pubkey_hex` is supplied, also enforces
    that the token's embedded `gateway_pubkey` matches the trusted gateway public key.
    """
    raw_tok = str(token or "").strip()
    if not raw_tok or len(raw_tok) > MAX_RECEIPT_TOKEN_LEN:
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "invalid_token_length",
            "gateway_match": False,
            "claims": None,
        }

    parts = raw_tok.split(".")
    if len(parts) != 3 or parts[0] != RECEIPT_TOKEN_PREFIX:
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "malformed_token_format",
            "gateway_match": False,
            "claims": None,
        }

    _prefix, payload_b64, sig_b64 = parts
    try:
        payload_bytes = b64url_decode(payload_b64)
        sig_bytes = b64url_decode(sig_b64)
    except Exception:  # noqa: BLE001
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "invalid_base64url_encoding",
            "gateway_match": False,
            "claims": None,
        }

    if len(sig_bytes) != 64:
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "invalid_signature_length",
            "gateway_match": False,
            "claims": None,
        }

    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "invalid_claims_json",
            "gateway_match": False,
            "claims": None,
        }

    if not isinstance(claims, dict) or claims.get("v") != 1:
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "unsupported_receipt_version",
            "gateway_match": False,
            "claims": None,
        }

    required_keys = ("model", "worker_id", "prompt_sha256", "output_sha256", "ttft_ms", "tok_s", "cost_sats", "gateway_pubkey")
    missing = [k for k in required_keys if k not in claims]
    if missing:
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": f"missing_claims:{','.join(missing)}",
            "gateway_match": False,
            "claims": claims,
        }

    pub_hex = str(claims.get("gateway_pubkey") or "").strip().lower()
    if not _HEX64_RE.fullmatch(pub_hex):
        return {
            "ok": True,
            "valid": False,
            "stateless": True,
            "scheme": RECEIPT_SCHEME,
            "reason": "invalid_gateway_pubkey",
            "gateway_match": False,
            "claims": claims,
        }

    digest = receipt_signing_digest(payload_b64)
    sig_ok = fast_schnorr_verify(bytes.fromhex(pub_hex), sig_bytes, digest)
    exp_pub = str(expected_pubkey_hex or "").strip().lower()
    gateway_match = True if not exp_pub else (pub_hex == exp_pub)

    reason = "ok"
    valid = bool(sig_ok)
    if not sig_ok:
        reason = "invalid_signature"
    elif exp_pub and not gateway_match:
        valid = False
        reason = "gateway_pubkey_mismatch"

    content_checks: dict[str, bool] = {}
    if output_text is not None:
        oh_actual = hash_output_text(output_text)
        oh_match = oh_actual == str(claims.get("output_sha256") or "").lower()
        content_checks["output_match"] = oh_match
        if valid and not oh_match:
            valid = False
            reason = "output_hash_mismatch"
    if output_sha256 is not None:
        oh_match2 = str(output_sha256).strip().lower() == str(claims.get("output_sha256") or "").lower()
        content_checks["output_sha256_match"] = oh_match2
        if valid and not oh_match2:
            valid = False
            reason = "output_hash_mismatch"
    if prompt_sha256 is not None:
        ph_match = str(prompt_sha256).strip().lower() == str(claims.get("prompt_sha256") or "").lower()
        content_checks["prompt_sha256_match"] = ph_match
        if valid and not ph_match:
            valid = False
            reason = "prompt_hash_mismatch"

    return {
        "ok": True,
        "valid": valid,
        "signature_valid": sig_ok,
        "gateway_match": gateway_match,
        "stateless": True,
        "scheme": RECEIPT_SCHEME,
        "reason": reason,
        "claims": claims,
        "content_checks": content_checks,
        "signature": sig_bytes.hex(),
        "digest": digest.hex(),
        "token": raw_tok,
    }


class StatelessReceiptAuthority:
    """Issues and verifies compact BIP-340 Schnorr receipt tokens with zero DB storage.

    Persists only a single 32-byte signing key (via `AICHAT_RECEIPT_SECKEY_HEX` or a
    0600 keyfile alongside the gateway config) so receipts stay verifiable across restarts.
    """

    def __init__(
        self,
        *,
        seckey_hex: str | None = None,
        key_path: Path | None = None,
        public_base_url: str = "https://aichat.fyi",
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.key_path = key_path
        self._seckey_hex = self._load_or_create_seckey(seckey_hex, key_path)
        self._seckey_bytes = bytes.fromhex(self._seckey_hex)
        self.pubkey_hex = fast_derive_pubkey_hex(self._seckey_hex)

    @staticmethod
    def _is_valid_seckey(candidate: str) -> bool:
        c = str(candidate or "").strip().lower()
        if not _HEX64_RE.fullmatch(c):
            return False
        d = int(c, 16)
        return 1 <= d < N

    @classmethod
    def _load_or_create_seckey(cls, explicit_hex: str | None, key_path: Path | None) -> str:
        if explicit_hex and cls._is_valid_seckey(explicit_hex):
            return explicit_hex.strip().lower()
        env_key = os.environ.get("AICHAT_RECEIPT_SECKEY_HEX", "").strip().lower()
        if env_key and cls._is_valid_seckey(env_key):
            return env_key
        if key_path is not None:
            try:
                if key_path.is_file():
                    raw = key_path.read_text(encoding="utf-8").strip().lower()
                    if cls._is_valid_seckey(raw):
                        return raw
            except OSError:
                pass
            fresh = generate_seckey_hex()
            try:
                key_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = key_path.with_suffix(".tmp")
                fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, (fresh + "\n").encode("ascii"))
                finally:
                    os.close(fd)
                os.replace(tmp, key_path)
            except OSError:
                pass
            return fresh
        return generate_seckey_hex()

    def sign_receipt(
        self,
        *,
        model: str,
        worker_id: str,
        prompt_sha256: str,
        output_sha256: str,
        ttft_ms: int,
        tok_s: float,
        cost_sats: int,
        rail: str,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        receipt_id: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        eff_ts = int(time.time()) if ts is None else int(ts)
        rid = str(receipt_id or f"rcpt_{secrets.token_hex(6)}")
        claims: dict[str, Any] = {
            "v": 1,
            "receipt_id": rid,
            "model": str(model),
            "worker_id": str(worker_id),
            "prompt_sha256": str(prompt_sha256).lower(),
            "output_sha256": str(output_sha256).lower(),
            "ttft_ms": max(0, int(ttft_ms)),
            "tok_s": round(max(0.0, float(tok_s)), 2),
            "cost_sats": max(0, int(cost_sats)),
            "rail": str(rail),
            "prompt_tokens": max(0, int(prompt_tokens)),
            "completion_tokens": max(0, int(completion_tokens)),
            "ts": eff_ts,
            "gateway_pubkey": self.pubkey_hex,
        }
        payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        payload_b64 = b64url_encode(payload_bytes)
        digest = receipt_signing_digest(payload_b64)
        sig_bytes = fast_schnorr_sign(self._seckey_bytes, digest)
        sig_b64 = b64url_encode(sig_bytes)
        token = f"{RECEIPT_TOKEN_PREFIX}.{payload_b64}.{sig_b64}"
        proof_url = f"{self.public_base_url}/v/{token}"
        return {
            **claims,
            "hf_repo": str(model),
            "created_at": eff_ts,
            "scheme": RECEIPT_SCHEME,
            "signature": sig_bytes.hex(),
            "token": token,
            "proof_url": proof_url,
            "stateless": True,
        }

    def verify(
        self,
        token: str,
        *,
        expected_pubkey_hex: str | None = None,
        output_text: str | None = None,
        output_sha256: str | None = None,
        prompt_sha256: str | None = None,
    ) -> dict[str, Any]:
        eff_pub = self.pubkey_hex if expected_pubkey_hex is None else expected_pubkey_hex
        return verify_receipt_token(
            token,
            expected_pubkey_hex=eff_pub,
            output_text=output_text,
            output_sha256=output_sha256,
            prompt_sha256=prompt_sha256,
        )
