"""Pure Python stdlib BIP-340 Schnorr worker authentication for WS /v1/workers/connect.

Zero external dependencies and zero `leanify` imports (safe for tools/*-only RunPod syncs).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_NONCE = re.compile(r"^[0-9a-f]{1,64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_EVM_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BTC_BECH32 = re.compile(r"^(?:bc1|tb1)[ac-hj-np-z02-9]{11,87}$")
_BTC_BASE58 = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _tagged_hash(tag: str, data: bytes) -> bytes:
    t = _sha256(tag.encode("utf-8"))
    return _sha256(t + t + data)


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _lift_x(x_bytes: bytes) -> tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= P:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("invalid secp256k1 x")
    return (x, y if (y % 2 == 0) else P - y)


def _even_priv(sec: bytes) -> tuple[int, bytes]:
    if len(sec) != 32:
        raise ValueError("seckey must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, G)
    assert pt is not None
    d = d0 if (pt[1] % 2 == 0) else (N - d0)
    return d, pt[0].to_bytes(32, "big")


def generate_seckey_hex() -> str:
    """Generate a cryptographically random 32-byte secp256k1 secret key (hex)."""
    while True:
        raw = secrets.token_bytes(32)
        d = int.from_bytes(raw, "big")
        if 1 <= d < N:
            return raw.hex()


def derive_pubkey_hex(seckey_hex: str) -> str:
    """Derive 64-hex BIP-340 x-only public key from a 64-hex secret key."""
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    return px.hex()


def extract_worker_pubkey(headers: Mapping[str, Any]) -> str:
    """Extract normalized lowercase 64-hex BIP-340 pubkey from request headers, or empty string."""
    val = headers.get("X-Worker-Pubkey")
    if val is None:
        for hk, hv in headers.items():
            if str(hk).lower() == "x-worker-pubkey":
                val = hv
                break
    pub = str(val or "").strip().lower()
    return pub if _HEX64.fullmatch(pub) else ""


def redact_pubkey(pubkey_hex: str) -> str:
    """Return a compact redacted pubkey fingerprint (e.g. '1cba8d82...5a871f')."""
    pk = str(pubkey_hex or "").strip().lower()
    if not pk:
        return ""
    if _HEX64.fullmatch(pk):
        return f"{pk[:8]}...{pk[-6:]}"
    return f"{pk[:6]}...{pk[-4:]}" if len(pk) > 12 else pk


def schnorr_sign(seckey_bytes: bytes, msg32: bytes) -> bytes:
    """BIP-340 Schnorr signature over a 32-byte digest."""
    d, px = _even_priv(seckey_bytes)
    aux = secrets.token_bytes(32)
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
    r_pt = _point_mul(k0, G)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % N
    s = (k + e * d) % N
    return rx + s.to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    """Verify a BIP-340 Schnorr signature over a 32-byte digest."""
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = _lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        r_pt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return r_pt is not None and (r_pt[1] % 2 == 0) and r_pt[0] == r
    except Exception:  # noqa: BLE001
        return False


def worker_auth_digest(path: str, ts: int | str, nonce: str) -> bytes:
    return _sha256(f"qwg-worker-auth-v1:{path}:{ts}:{nonce}".encode("utf-8"))


def validate_payout_address(address: str | None) -> tuple[bool, str, str]:
    """Validate an optional non-PII worker payout address (Elysium 0x, BTC bech32/base58, or 64-hex BIP-340 pubkey).

    Returns `(ok, normalized_address, rail)` where rail is one of
    `'none'`, `'elysium'`, `'btc_bech32'`, `'btc_legacy'`, `'bip340_pubkey'`, or `'invalid'`.
    """
    raw = str(address or "").strip()
    if not raw:
        return True, "", "none"
    if len(raw) > 128 or any(ch.isspace() for ch in raw):
        return False, "", "invalid"
    if _EVM_ADDR.fullmatch(raw):
        return True, raw, "elysium"
    low = raw.lower()
    if _BTC_BECH32.fullmatch(low):
        return True, low, "btc_bech32"
    if _BTC_BASE58.fullmatch(raw):
        return True, raw, "btc_legacy"
    if _HEX64.fullmatch(low):
        return True, low, "bip340_pubkey"
    return False, "", "invalid"


def worker_hello_digest(worker_id: str, pubkey_hex: str, payout_address: str, ts: int | str) -> bytes:
    return _sha256(
        f"qwg-worker-hello-v1:{worker_id}:{pubkey_hex.strip().lower()}:{payout_address.strip()}:{ts}".encode("utf-8")
    )


def sign_worker_hello(
    seckey_hex: str,
    *,
    worker_id: str,
    payout_address: str = "",
    ts: int | None = None,
) -> dict[str, Any]:
    """Sign worker registration hello metadata (binding worker_id + payout_address to BIP-340 pubkey)."""
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    pub_hex = px.hex()
    ok_p, norm_payout, payout_rail = validate_payout_address(payout_address)
    if not ok_p:
        raise ValueError(f"invalid_payout_address:{payout_address}")
    eff_ts = int(time.time()) if ts is None else int(ts)
    digest = worker_hello_digest(worker_id, pub_hex, norm_payout, eff_ts)
    sig = schnorr_sign(sec, digest)
    return {
        "pubkey": pub_hex,
        "payout_address": norm_payout,
        "payout_rail": payout_rail,
        "hello_ts": eff_ts,
        "hello_sig": sig.hex(),
    }


def verify_worker_hello(
    pubkey_hex: str,
    *,
    worker_id: str,
    payout_address: str,
    ts: int | str,
    sig_hex: str,
    max_skew_s: int = 300,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify BIP-340 Schnorr signature over worker hello metadata."""
    pub = str(pubkey_hex or "").strip().lower()
    sig = str(sig_hex or "").strip().lower()
    if not _HEX64.fullmatch(pub):
        return False, "invalid_hello_pubkey"
    if not _HEX128.fullmatch(sig):
        return False, "invalid_hello_sig_format"
    try:
        ts_val = int(ts)
    except (TypeError, ValueError):
        return False, "invalid_hello_ts"
    cur = time.time() if now is None else float(now)
    if abs(cur - ts_val) > max_skew_s:
        return False, "hello_ts_expired"
    ok_p, norm_payout, _rail = validate_payout_address(payout_address)
    if not ok_p:
        return False, "invalid_payout_address"
    digest = worker_hello_digest(worker_id, pub, norm_payout, ts_val)
    if not schnorr_verify(bytes.fromhex(pub), bytes.fromhex(sig), digest):
        return False, "hello_sig_invalid"
    return True, "ok"


def build_bip340_worker_headers(
    seckey_hex: str,
    path: str = "/v1/workers/connect",
    *,
    ts: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Build fresh BIP-340 signed WebSocket upgrade headers for `WS /v1/workers/connect`."""
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    eff_ts = int(time.time()) if ts is None else int(ts)
    eff_nonce = (nonce.strip().lower() if nonce is not None else secrets.token_hex(16))
    digest = worker_auth_digest(path, eff_ts, eff_nonce)
    sig = schnorr_sign(sec, digest)
    return {
        "X-Worker-Pubkey": px.hex(),
        "X-Worker-Ts": str(eff_ts),
        "X-Worker-Nonce": eff_nonce,
        "X-Worker-Sig": sig.hex(),
    }


def load_worker_pubkeys(
    *,
    env_val: str | None = None,
    json_path: Path | None = None,
) -> set[str]:
    """Load allowlisted 64-hex BIP-340 x-only worker pubkeys from env CSV + optional worker_pubkeys.json."""
    out: set[str] = set()
    raw_env = os.environ.get("QWEN_WORKER_PUBKEYS", "") if env_val is None else env_val
    for tok in str(raw_env or "").replace(";", ",").split(","):
        k = tok.strip().lower()
        if _HEX64.fullmatch(k):
            out.add(k)
    jp = json_path if json_path is not None else (Path(__file__).resolve().parent / "worker_pubkeys.json")
    if jp.is_file():
        try:
            obj = json.loads(jp.read_text(encoding="utf-8"))
            pks = obj.get("pubkeys") if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
            for item in pks or []:
                k = str(item or "").strip().lower()
                if _HEX64.fullmatch(k):
                    out.add(k)
        except Exception:  # noqa: BLE001
            pass
    return out


class WorkerBip340Verifier:
    """Thread-safe BIP-340 worker handshake verifier with timestamp skew and nonce replay protection."""

    def __init__(self, *, max_skew_s: int = 120, max_cache: int = 10_000) -> None:
        self.max_skew_s = int(max_skew_s)
        self.max_cache = int(max_cache)
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def verify(
        self,
        headers: Mapping[str, Any],
        path: str,
        allowed_pubkeys: set[str],
        *,
        now: float | None = None,
    ) -> tuple[bool, str]:
        if not allowed_pubkeys:
            return False, "no_worker_pubkeys_configured"

        # Case-insensitive header lookup (supports both dict and http.client.HTTPMessage)
        def _hdr(name: str) -> str:
            val = headers.get(name)
            if val is None:
                low = name.lower()
                for hk, hv in headers.items():
                    if str(hk).lower() == low:
                        val = hv
                        break
            return str(val or "").strip()

        pub_hex = _hdr("X-Worker-Pubkey").lower()
        ts_raw = _hdr("X-Worker-Ts")
        nonce = _hdr("X-Worker-Nonce").lower()
        sig_hex = _hdr("X-Worker-Sig").lower()

        if not _HEX64.fullmatch(pub_hex):
            return False, "invalid_worker_pubkey"
        if pub_hex not in allowed_pubkeys:
            return False, "worker_pubkey_not_allowlisted"
        if not ts_raw or not re.fullmatch(r"-?[0-9]{1,12}", ts_raw):
            return False, "invalid_worker_ts"
        ts_val = int(ts_raw)
        cur = time.time() if now is None else float(now)
        if abs(cur - ts_val) > self.max_skew_s:
            return False, "worker_ts_expired"
        if not _HEX_NONCE.fullmatch(nonce):
            return False, "invalid_worker_nonce"
        if not _HEX128.fullmatch(sig_hex):
            return False, "invalid_worker_sig_format"

        digest = worker_auth_digest(path, ts_val, nonce)
        if not schnorr_verify(bytes.fromhex(pub_hex), bytes.fromhex(sig_hex), digest):
            return False, "worker_bip340_sig_invalid"

        cache_key = f"{pub_hex}:{nonce}"
        with self._lock:
            cutoff = cur - (self.max_skew_s * 2)
            if len(self._seen) >= self.max_cache:
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
            if cache_key in self._seen and self._seen[cache_key] >= cutoff:
                return False, "worker_nonce_replayed"
            self._seen[cache_key] = cur
        return True, "ok"

    def verify_community_bip340(
        self,
        headers: Mapping[str, Any],
        path: str,
        *,
        client_ip: str = "127.0.0.1",
        max_per_ip_per_min: int = 12,
        now: float | None = None,
        quarantine_check: Callable[[str], tuple[bool, float | None, str, bool]] | None = None,
    ) -> tuple[bool, str, str]:
        """Verify any valid fresh BIP-340 Schnorr handshake for the opt-in rate-limited community lane."""
        def _hdr(name: str) -> str:
            val = headers.get(name)
            if val is None:
                low = name.lower()
                for hk, hv in headers.items():
                    if str(hk).lower() == low:
                        val = hv
                        break
            return str(val or "").strip()

        pub_hex = _hdr("X-Worker-Pubkey").lower()
        ts_raw = _hdr("X-Worker-Ts")
        nonce = _hdr("X-Worker-Nonce").lower()
        sig_hex = _hdr("X-Worker-Sig").lower()

        if not _HEX64.fullmatch(pub_hex):
            return False, "invalid_worker_pubkey", ""
        if not ts_raw or not re.fullmatch(r"-?[0-9]{1,12}", ts_raw):
            return False, "invalid_worker_ts", pub_hex
        ts_val = int(ts_raw)
        cur = time.time() if now is None else float(now)
        if abs(cur - ts_val) > self.max_skew_s:
            return False, "worker_ts_expired", pub_hex
        if not _HEX_NONCE.fullmatch(nonce):
            return False, "invalid_worker_nonce", pub_hex
        if not _HEX128.fullmatch(sig_hex):
            return False, "invalid_worker_sig_format", pub_hex

        ip_key = f"ip:{client_ip}"
        with self._lock:
            if not hasattr(self, "_ip_hits"):
                self._ip_hits: dict[str, list[float]] = {}
            hits = [t for t in self._ip_hits.get(ip_key, []) if (cur - t) <= 60.0]
            if len(hits) >= max(1, int(max_per_ip_per_min)):
                self._ip_hits[ip_key] = hits
                return False, "community_worker_rate_limited", pub_hex
            hits.append(cur)
            self._ip_hits[ip_key] = hits

        digest = worker_auth_digest(path, ts_val, nonce)
        if not schnorr_verify(bytes.fromhex(pub_hex), bytes.fromhex(sig_hex), digest):
            return False, "worker_bip340_sig_invalid", pub_hex

        cache_key = f"community:{pub_hex}:{nonce}"
        with self._lock:
            cutoff = cur - (self.max_skew_s * 2)
            if len(self._seen) >= self.max_cache:
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
            if cache_key in self._seen and self._seen[cache_key] >= cutoff:
                return False, "worker_nonce_replayed", pub_hex
            self._seen[cache_key] = cur

        if quarantine_check is not None:
            q_active, _retry_s, _reason, perm_ban = quarantine_check(pub_hex)
            if q_active:
                return False, ("worker_pubkey_banned" if perm_ban else "worker_pubkey_quarantined"), pub_hex
        return True, "community_bip340_ok", pub_hex
