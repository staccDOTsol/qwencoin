"""Adaptive PoW free tier, LN BOLT11/L402 + Taproot L1 payment ledger, and 402 HF graduation builder."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

FREE_TIER_MAX_TOKENS = 512
DEFAULT_SPOT_SATS = 25
DEFAULT_BASE_POW_BITS = 12
DEFAULT_MAX_POW_BITS = 20
DEFAULT_TAPROOT_DEPOSIT_ADDR = os.environ.get(
    "AICHAT_TAPROOT_DEPOSIT_ADDRESS",
    "bc1p0qwencoinhostedgateway0000000000000000000000000000000s3q8v",
)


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


class PaymentLedger:
    """SQLite-backed LN BOLT11/L402 invoice + Taproot L1 deposit ledger with single-use replay protection."""

    def __init__(self, db_path: Path, *, hmac_secret: bytes | None = None) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._secret = hmac_secret or secrets.token_bytes(32)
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
                    consumed_at REAL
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
        preimage = secrets.token_bytes(32)
        payment_hash = hashlib.sha256(preimage).hexdigest()
        macaroon = hmac.new(
            self._secret, f"l402:{payment_hash}:{amt}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        # Deterministic BOLT11-shaped placeholder invoice (real prod injects LNbits/LND invoice hook via env)
        bolt11 = f"lnbc{amt * 10}n1p{payment_hash[:48]}qwg"
        now = time.time()
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT INTO invoices(payment_hash, preimage_hex, bolt11, macaroon, amount_sats, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                (payment_hash, preimage.hex(), bolt11, macaroon, amt, now),
            )
        return {
            "payment_hash": payment_hash,
            "bolt11": bolt11,
            "macaroon": macaroon,
            "amount_sats": amt,
            "memo": memo,
            "l402_header": f'L402 macaroon="{macaroon}", invoice="{bolt11}"',
            "taproot_l1_address": DEFAULT_TAPROOT_DEPOSIT_ADDR,
            "status": "pending",
        }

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
    ) -> tuple[bool, str, int]:
        """Verify L402 `Authorization: L402 <macaroon>:<preimage>` or `preimage_hex` and consume atomically (single-use)."""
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
            if row is None:
                return False, "unknown_payment_hash", 0
            if mac and not hmac.compare_digest(mac, str(row["macaroon"]).lower()):
                return False, "macaroon_mismatch", 0
            if row["status"] == "consumed":
                return False, "invoice_already_consumed", 0
            if row["status"] != "paid":
                return False, "invoice_not_settled", 0
            amt = int(row["amount_sats"])
            if amt < min_sats:
                return False, f"invoice_underpaid_{amt}_lt_{min_sats}", 0
            c.execute(
                "UPDATE invoices SET status = 'consumed', consumed_at = ? WHERE payment_hash = ? AND status = 'paid'",
                (time.time(), phash),
            )
            return True, "ok", amt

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
    """Dual-door HTTP 402 / WS payment_required payload: Door A (instant sats) vs Door B ($0 local via HF)."""
    hf_url = f"https://huggingface.co/{hf_repo}"
    local_cmd = f"uvx qwencoin run {hf_repo}"
    run_sh = "curl -fsSL https://aichat.fyi/run.sh | sh"
    l1_addr = invoice["taproot_l1_address"]
    return {
        "error": {
            "code": "payment_required",
            "message": reason,
        },
        "summary": reason,
        "reason": reason,
        "bolt11": invoice["bolt11"],
        "amount_sats": invoice["amount_sats"],
        "address": l1_addr,
        "bip21_uri": f"bitcoin:{l1_addr}",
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
                "label": f"Top up {invoice['amount_sats']} sats via Lightning BOLT11/L402 (or Taproot L1)",
                "bolt11": invoice["bolt11"],
                "payment_hash": invoice["payment_hash"],
                "l402_header": invoice["l402_header"],
                "taproot_l1_address": l1_addr,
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
