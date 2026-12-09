"""Adaptive PoW free tier, real 5-backend LN BOLT11/L402 + live Elysium 99901 HYPE paid door, and 402 HF graduation builder."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Callable

FREE_TIER_MAX_TOKENS = 512
DEFAULT_SPOT_SATS = 25
DEFAULT_BASE_POW_BITS = 12
DEFAULT_MAX_POW_BITS = 20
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
    """SQLite-backed LN BOLT11/L402 + live Elysium 99901 HYPE ledger with single-use replay protection."""

    def __init__(
        self,
        db_path: Path,
        *,
        hmac_secret: bytes | None = None,
        ln_backend: LightningInvoiceBackend | None = None,
        elysium_door: ElysiumPaidDoor | None = None,
    ) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._secret = hmac_secret or secrets.token_bytes(32)
        self.ln_backend = ln_backend or LightningInvoiceBackend()
        self.elysium_door = elysium_door or ElysiumPaidDoor()
        self._lock = threading.Lock()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path), timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def _init_db(self) -> None:
        with self._conn() as c:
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
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY,
                    model TEXT NOT NULL,
                    hf_repo TEXT NOT NULL,
                    rail TEXT NOT NULL,
                    cost_sats INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )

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
        with self._lock, self._conn() as c:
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
        with self._lock, self._conn() as c:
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
                    with self._lock, self._conn() as c:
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
        with self._lock, self._conn() as c:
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

        with self._lock, self._conn() as c:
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
            with self._lock, self._conn() as c:
                row = c.execute("SELECT payment_hash, macaroon FROM invoices WHERE macaroon = ?", (mac,)).fetchone()
                if row is None:
                    return False, "unknown_macaroon", {}
                expected_ph = str(row["payment_hash"])

        norm_txh = txh.lower() if txh.lower().startswith("0x") else ("0x" + txh.lower())
        with self._lock, self._conn() as c:
            seen = c.execute("SELECT tx_hash FROM consumed_evm_txs WHERE tx_hash = ?", (norm_txh,)).fetchone()
            if seen is not None:
                return False, "elysium_tx_already_consumed", {}

        ok, why, info = self.elysium_door.verify_tx(norm_txh, expected_payment_hash=expected_ph)
        if not ok:
            return False, why, {}
        if not consume:
            return True, "ok", info

        with self._lock, self._conn() as c:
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
    ) -> dict[str, Any]:
        rid = f"rcpt_{secrets.token_hex(8)}"
        now = time.time()
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO receipts(receipt_id, model, hf_repo, rail, cost_sats, worker_id, prompt_tokens, completion_tokens, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rid, model, hf_repo, rail, int(cost_sats), worker_id, int(prompt_tokens), int(completion_tokens), now),
            )
        return {
            "receipt_id": rid,
            "model": model,
            "hf_repo": hf_repo,
            "rail": rail,
            "cost_sats": int(cost_sats),
            "worker_id": worker_id,
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "created_at": int(now),
        }


def build_402_payload(
    *,
    hf_repo: str,
    llama_cmd: str,
    invoice: dict[str, Any],
    pow_challenge: dict[str, Any],
    reason: str = "payment_or_pow_required",
) -> dict[str, Any]:
    """Multi-door HTTP 402 / WS payment_required payload: LN L402 + live Elysium 99901 HYPE + $0 local via HF."""
    hf_url = f"https://huggingface.co/{hf_repo}"
    local_cmd = f"uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run {hf_repo}"
    run_sh = "curl -fsSL https://aichat.fyi/run.sh | sh"
    l1_addr = invoice["taproot_l1_address"]
    ln_live = bool(invoice.get("ln_live"))
    ln_provider = str(invoice.get("provider") or "stub")
    ely_door = invoice.get("elysium_door") or {}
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
                "label": f"Verified on-chain paid door: send >= {ely_door.get('min_hype', 0.0002)} HYPE on Elysium (99901) and pass Authorization: L402-Elysium <macaroon>:<tx_hash>",
                **ely_door,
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
