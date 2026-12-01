#!/usr/bin/env python3
"""OpenZoo Zero-Account HTTP 402 (x402) Pay-Per-Call OpenAI Gateway.

100% pure Python stdlib (zero external dependencies).

Sits in front of any local OpenAI-compatible Qwencoin model server
(`ergo_fleet_router`, `llama-server`, `vLLM`, MLX, etc.):
  - Zero user accounts, zero login cookies, zero API keys required.
  - Emits spec-clean HTTP `402 Payment Required` (`x402`) challenges with
    deterministic integer-satoshi quotes derived from (optionally LeCore-
    compressed) prompt tokens + completion token budget.
  - Cryptographically binds every challenge & receipt to the canonical
    `request_hash` (preventing quote/payload substitution).
  - Verifies signed HMAC-SHA256 receipts (and optional deterministic devnet
    mock receipts) idempotently with thread-safe replay protection.
  - Forwards verified requests to the local model backend and returns the
    OpenAI response with `PAYMENT-RESPONSE` and compression savings headers.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

X402_VERSION = 1
X402_SCHEME = "exact"
DEFAULT_NETWORK = "qwencoin-mainnet"
DEFAULT_ASSET = "QWC-SATS"
DEFAULT_PAY_TO = "qc1qopenzoogatewaydemo0000000000000000000000"

# Pure-stdlib BPE-calibrated token estimator (matches LeCore estimator)
_BPE_APPROX_RE = re.compile(
    r'["\{\}\[\],:]{1,3}|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^\sA-Za-z0-9]'
)


def estimate_tokens_stdlib(text: str) -> int:
    """Deterministic pure-stdlib BPE-calibrated token estimator."""
    if not text:
        return 0
    total = 0
    for match in _BPE_APPROX_RE.finditer(text):
        piece = match.group(0)
        n = len(piece)
        if n <= 6:
            total += 1
        elif "_" in piece:
            parts = [p for p in piece.split("_") if p]
            total += max(1, sum(max(1, (len(p) + 4) // 5) for p in parts))
        else:
            total += (n + 4) // 5
    return total


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_request_hash(payload: Mapping[str, Any]) -> str:
    """Deterministic SHA-256 commitment over the inference-bearing request fields."""
    relevant = {
        "model": payload.get("model", ""),
        "messages": payload.get("messages"),
        "prompt": payload.get("prompt"),
        "tools": payload.get("tools"),
        "max_tokens": payload.get("max_tokens"),
        "max_completion_tokens": payload.get("max_completion_tokens"),
        "temperature": payload.get("temperature"),
        "stream": bool(payload.get("stream", False)),
    }
    return hashlib.sha256(canonical_json_bytes(relevant)).hexdigest()


def estimate_payload_prompt_tokens(payload: Mapping[str, Any]) -> int:
    """Deterministically estimate prompt tokens for a chat/completions request."""
    parts: List[str] = []
    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, Mapping):
                parts.append(str(msg.get("role", "")))
                content = msg.get("content", "")
                if isinstance(content, str):
                    parts.append(content)
                elif content is not None:
                    parts.append(json.dumps(content, separators=(",", ":"), sort_keys=True))
    elif isinstance(payload.get("prompt"), str):
        parts.append(payload["prompt"])
    tools = payload.get("tools")
    if isinstance(tools, list) and tools:
        parts.append(json.dumps(tools, separators=(",", ":"), sort_keys=True))
    return estimate_tokens_stdlib("\n".join(parts))


@dataclass(frozen=True)
class PricingSchedule:
    """Deterministic integer-satoshi micropayment pricing schedule (0 float drift)."""

    base_sats: int = 10
    input_sats_per_1k_tokens: int = 50
    output_sats_per_1k_tokens: int = 150
    min_sats: int = 25
    default_max_tokens: int = 512
    max_allowed_tokens: int = 8192
    network: str = DEFAULT_NETWORK
    asset: str = DEFAULT_ASSET
    pay_to: str = DEFAULT_PAY_TO
    challenge_ttl_seconds: int = 300

    def quote_sats(self, prompt_tokens: int, max_tokens: Optional[int] = None) -> Dict[str, int]:
        """Compute deterministic satoshi quote using exact ceiling integer math."""
        ptok = max(0, int(prompt_tokens))
        mtok = self.default_max_tokens if max_tokens is None else int(max_tokens)
        mtok = max(1, min(self.max_allowed_tokens, mtok))
        input_sats = (ptok * self.input_sats_per_1k_tokens + 999) // 1000
        output_sats = (mtok * self.output_sats_per_1k_tokens + 999) // 1000
        total_sats = max(self.min_sats, self.base_sats + input_sats + output_sats)
        return {
            "prompt_tokens": ptok,
            "max_tokens": mtok,
            "base_sats": self.base_sats,
            "input_sats": input_sats,
            "output_sats": output_sats,
            "amount_sats": total_sats,
        }


def _challenge_mac_message(challenge: Mapping[str, Any]) -> bytes:
    fields = (
        str(challenge["challenge_id"]),
        str(challenge["nonce"]),
        str(challenge["request_hash"]),
        str(challenge["amount_sats"]),
        str(challenge["network"]),
        str(challenge["asset"]),
        str(challenge["pay_to"]),
        str(challenge["issued_at"]),
        str(challenge["expires_at"]),
    )
    return "|".join(fields).encode("utf-8")


def _receipt_signing_message(
    challenge_id: str,
    nonce: str,
    request_hash: str,
    amount_sats: int,
    tx_ref: str,
    payer_id: str,
) -> bytes:
    return (
        f"x402-v1|{challenge_id}|{nonce}|{request_hash}|{int(amount_sats)}|{tx_ref}|{payer_id}"
    ).encode("utf-8")


def create_signed_receipt(
    challenge: Mapping[str, Any],
    verifier_key: bytes,
    tx_ref: Optional[str] = None,
    payer_id: str = "ephemeral-anon",
    amount_sats: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a cryptographically signed HMAC-SHA256 x402 payment receipt."""
    amt = int(challenge["amount_sats"]) if amount_sats is None else int(amount_sats)
    ref = tx_ref or f"qwc_tx_{secrets.token_hex(12)}"
    msg = _receipt_signing_message(
        challenge_id=str(challenge["challenge_id"]),
        nonce=str(challenge["nonce"]),
        request_hash=str(challenge["request_hash"]),
        amount_sats=amt,
        tx_ref=ref,
        payer_id=payer_id,
    )
    sig = hmac.new(verifier_key, msg, hashlib.sha256).hexdigest()
    receipt_id = "x402r_" + hashlib.sha256(f"{challenge['challenge_id']}|{ref}|{sig}".encode("utf-8")).hexdigest()[:24]
    return {
        "x402Version": X402_VERSION,
        "receipt_type": "hmac-sha256",
        "receipt_id": receipt_id,
        "challenge_id": str(challenge["challenge_id"]),
        "nonce": str(challenge["nonce"]),
        "request_hash": str(challenge["request_hash"]),
        "amount_sats": amt,
        "network": str(challenge.get("network", DEFAULT_NETWORK)),
        "asset": str(challenge.get("asset", DEFAULT_ASSET)),
        "tx_ref": ref,
        "payer_id": payer_id,
        "signature": sig,
    }


def create_mock_receipt(
    challenge: Mapping[str, Any],
    tx_ref: Optional[str] = None,
    payer_id: str = "mock-devnet-payer",
    amount_sats: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a deterministic devnet/local mock x402 payment receipt."""
    amt = int(challenge["amount_sats"]) if amount_sats is None else int(amount_sats)
    ref = tx_ref or f"mock_tx_{secrets.token_hex(12)}"
    proof_preimage = (
        f"mock-x402-devnet|{challenge['challenge_id']}|{challenge['nonce']}|"
        f"{challenge['request_hash']}|{amt}|{ref}"
    ).encode("utf-8")
    mock_proof = hashlib.sha256(proof_preimage).hexdigest()
    receipt_id = "x402m_" + hashlib.sha256(f"{challenge['challenge_id']}|{ref}|{mock_proof}".encode("utf-8")).hexdigest()[:24]
    return {
        "x402Version": X402_VERSION,
        "receipt_type": "mock-x402-devnet",
        "receipt_id": receipt_id,
        "challenge_id": str(challenge["challenge_id"]),
        "nonce": str(challenge["nonce"]),
        "request_hash": str(challenge["request_hash"]),
        "amount_sats": amt,
        "network": str(challenge.get("network", DEFAULT_NETWORK)),
        "asset": str(challenge.get("asset", DEFAULT_ASSET)),
        "tx_ref": ref,
        "payer_id": payer_id,
        "mock_proof": mock_proof,
    }


def encode_receipt_header(receipt: Mapping[str, Any]) -> str:
    """Encode an x402 payment receipt as base64url JSON for X-Payment header."""
    return b64url_encode(canonical_json_bytes(receipt))


def decode_receipt_header(header_value: str) -> Dict[str, Any]:
    """Decode raw JSON or base64url-encoded JSON payment receipt header."""
    val = header_value.strip()
    if not val:
        raise ValueError("empty receipt header")
    if val.startswith("{"):
        parsed = json.loads(val)
    else:
        parsed = json.loads(b64url_decode(val).decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("receipt must be a JSON object")
    return parsed


@dataclass
class CachedIdempotentResponse:
    request_hash: str
    receipt_id: str
    status_code: int
    body_bytes: bytes
    content_type: str
    settled_sats: int
    settlement_header: str
    created_at: float


class X402PaymentLedger:
    """Thread-safe x402 challenge issuer, verifier, and replay-protected ledger."""

    def __init__(
        self,
        pricing: Optional[PricingSchedule] = None,
        verifier_key: Optional[bytes] = None,
        allow_mock_receipts: bool = False,
        max_ledger_entries: int = 10000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.pricing = pricing or PricingSchedule()
        self.verifier_key: bytes = (
            bytes(verifier_key) if verifier_key is not None else secrets.token_bytes(32)
        )
        self.allow_mock_receipts = bool(allow_mock_receipts)
        self.max_ledger_entries = max(64, int(max_ledger_entries))
        self._clock = clock
        self._lock = threading.Lock()

        # Bounded state stores
        self._challenges: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._consumed_challenges: OrderedDict[str, float] = OrderedDict()
        self._consumed_receipts: OrderedDict[str, float] = OrderedDict()
        self._consumed_tx_refs: OrderedDict[str, float] = OrderedDict()
        self._in_flight_receipts: set[str] = set()
        self._idempotency_cache: OrderedDict[str, CachedIdempotentResponse] = OrderedDict()

        # Telemetry counters
        self.challenges_issued: int = 0
        self.payments_settled: int = 0
        self.total_sats_settled: int = 0
        self.replays_blocked: int = 0
        self.idempotent_hits: int = 0

    def _prune_ordered(self, store: OrderedDict[str, Any]) -> None:
        while len(store) > self.max_ledger_entries:
            store.popitem(last=False)

    def issue_challenge(
        self,
        request_hash: str,
        prompt_tokens: int,
        max_tokens: Optional[int],
        compression_info: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Mint a deterministic-quote, MAC-protected x402 payment challenge."""
        now = int(self._clock())
        quote = self.pricing.quote_sats(prompt_tokens=prompt_tokens, max_tokens=max_tokens)

        uncompressed_tokens = (
            int(compression_info.get("uncompressed_prompt_tokens", prompt_tokens))
            if compression_info
            else int(prompt_tokens)
        )
        uncompressed_quote = self.pricing.quote_sats(
            prompt_tokens=uncompressed_tokens, max_tokens=max_tokens
        )
        sats_saved = max(0, uncompressed_quote["amount_sats"] - quote["amount_sats"])

        challenge_id = f"x402c_{secrets.token_hex(12)}"
        nonce = secrets.token_hex(16)
        challenge: Dict[str, Any] = {
            "x402Version": X402_VERSION,
            "scheme": X402_SCHEME,
            "challenge_id": challenge_id,
            "nonce": nonce,
            "network": self.pricing.network,
            "asset": self.pricing.asset,
            "pay_to": self.pricing.pay_to,
            "request_hash": request_hash,
            "amount_sats": quote["amount_sats"],
            "quote": quote,
            "compression": {
                "compressed": bool(compression_info.get("compressed", False)) if compression_info else False,
                "uncompressed_prompt_tokens": uncompressed_tokens,
                "compressed_prompt_tokens": quote["prompt_tokens"],
                "tokens_saved": max(0, uncompressed_tokens - quote["prompt_tokens"]),
                "uncompressed_amount_sats": uncompressed_quote["amount_sats"],
                "sats_saved": sats_saved,
            },
            "issued_at": now,
            "expires_at": now + self.pricing.challenge_ttl_seconds,
        }
        challenge["challenge_mac"] = hmac.new(
            self.verifier_key, _challenge_mac_message(challenge), hashlib.sha256
        ).hexdigest()

        with self._lock:
            self._challenges[challenge_id] = challenge
            self._prune_ordered(self._challenges)
            self.challenges_issued += 1
        return challenge

    def verify_and_reserve(
        self,
        receipt: Mapping[str, Any],
        request_hash: str,
        idempotency_key: Optional[str] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """Verify receipt & reserve it atomically against replay.

        Returns `(status, detail)` where `status` is one of:
          - `"ok"`: freshly verified and reserved for backend execution
          - `"idempotent_hit"`: exact idempotent retry; `detail["cached"]` has response
          - `"replay"`: 409 replay or idempotency conflict
          - `"invalid"`: 402 invalid/expired/underpaid/mismatched receipt
        """
        now = int(self._clock())
        receipt_id = str(receipt.get("receipt_id", "")).strip()
        challenge_id = str(receipt.get("challenge_id", "")).strip()
        tx_ref = str(receipt.get("tx_ref", "")).strip()
        receipt_type = str(receipt.get("receipt_type", "")).strip()

        if not receipt_id or not challenge_id or not tx_ref:
            return "invalid", {
                "code": "x402_missing_fields",
                "message": "Receipt requires receipt_id, challenge_id, and tx_ref.",
            }

        with self._lock:
            # 1. Check idempotency key first (safe retry of an already-settled call)
            if idempotency_key:
                cached = self._idempotency_cache.get(idempotency_key)
                if cached is not None:
                    if cached.request_hash == request_hash and cached.receipt_id == receipt_id:
                        self.idempotent_hits += 1
                        return "idempotent_hit", {"cached": cached}
                    self.replays_blocked += 1
                    return "replay", {
                        "code": "x402_idempotency_conflict",
                        "message": "Idempotency-Key was already used with a different request or receipt.",
                    }

            # 2. Strict replay check before touching backend
            if (
                receipt_id in self._consumed_receipts
                or receipt_id in self._in_flight_receipts
                or challenge_id in self._consumed_challenges
                or tx_ref in self._consumed_tx_refs
            ):
                self.replays_blocked += 1
                return "replay", {
                    "code": "x402_receipt_replayed",
                    "message": "Payment receipt, challenge, or tx_ref has already been consumed.",
                }

            # 3. Look up challenge and verify server MAC & expiry
            challenge = self._challenges.get(challenge_id)
            if challenge is None:
                return "invalid", {
                    "code": "x402_unknown_challenge",
                    "message": "Challenge ID is unknown or evicted; request a fresh 402 quote.",
                }

            expected_mac = hmac.new(
                self.verifier_key, _challenge_mac_message(challenge), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected_mac, str(challenge.get("challenge_mac", ""))):
                return "invalid", {
                    "code": "x402_invalid_challenge_mac",
                    "message": "Challenge integrity check failed.",
                }

            if now > int(challenge["expires_at"]):
                return "invalid", {
                    "code": "x402_challenge_expired",
                    "message": "Payment challenge has expired; request a fresh 402 quote.",
                }

            # 4. Bindings: nonce, request_hash, network/asset, amount
            if str(receipt.get("nonce", "")) != str(challenge["nonce"]):
                return "invalid", {
                    "code": "x402_nonce_mismatch",
                    "message": "Receipt nonce does not match issued challenge.",
                }

            if (
                str(receipt.get("request_hash", "")) != request_hash
                or str(challenge["request_hash"]) != request_hash
            ):
                return "invalid", {
                    "code": "x402_request_hash_mismatch",
                    "message": "Receipt is bound to a different request payload hash.",
                }

            try:
                paid_sats = int(receipt.get("amount_sats", 0))
            except (TypeError, ValueError):
                paid_sats = 0
            required_sats = int(challenge["amount_sats"])
            if paid_sats < required_sats:
                return "invalid", {
                    "code": "x402_underpayment",
                    "message": f"Receipt paid {paid_sats} sats, but {required_sats} sats required.",
                }

            # 5. Cryptographic signature or authorized devnet mock proof verification
            if receipt_type == "hmac-sha256":
                payer_id = str(receipt.get("payer_id", ""))
                sig_msg = _receipt_signing_message(
                    challenge_id=challenge_id,
                    nonce=str(challenge["nonce"]),
                    request_hash=request_hash,
                    amount_sats=paid_sats,
                    tx_ref=tx_ref,
                    payer_id=payer_id,
                )
                expected_sig = hmac.new(self.verifier_key, sig_msg, hashlib.sha256).hexdigest()
                provided_sig = str(receipt.get("signature", ""))
                if not hmac.compare_digest(expected_sig, provided_sig):
                    return "invalid", {
                        "code": "x402_invalid_signature",
                        "message": "HMAC-SHA256 payment receipt signature verification failed.",
                    }
            elif receipt_type == "mock-x402-devnet":
                if not self.allow_mock_receipts:
                    return "invalid", {
                        "code": "x402_mock_disabled",
                        "message": "Mock receipts are disabled on this gateway.",
                    }
                preimage = (
                    f"mock-x402-devnet|{challenge_id}|{challenge['nonce']}|"
                    f"{request_hash}|{paid_sats}|{tx_ref}"
                ).encode("utf-8")
                expected_proof = hashlib.sha256(preimage).hexdigest()
                provided_proof = str(receipt.get("mock_proof", ""))
                if not hmac.compare_digest(expected_proof, provided_proof):
                    return "invalid", {
                        "code": "x402_invalid_mock_proof",
                        "message": "Deterministic mock receipt proof mismatch.",
                    }
            else:
                return "invalid", {
                    "code": "x402_unsupported_receipt_type",
                    "message": f"Unsupported receipt_type: {receipt_type!r}.",
                }

            # 6. Atomically reserve in-flight so concurrent replays are blocked immediately
            self._in_flight_receipts.add(receipt_id)
            return "ok", {
                "receipt_id": receipt_id,
                "challenge_id": challenge_id,
                "tx_ref": tx_ref,
                "paid_sats": paid_sats,
                "challenge": challenge,
            }

    def commit_settlement(
        self,
        reservation: Mapping[str, Any],
        request_hash: str,
        status_code: int,
        body_bytes: bytes,
        content_type: str,
        idempotency_key: Optional[str] = None,
    ) -> str:
        """Finalize payment consumption & store idempotent response cache."""
        now = float(self._clock())
        receipt_id = str(reservation["receipt_id"])
        challenge_id = str(reservation["challenge_id"])
        tx_ref = str(reservation["tx_ref"])
        paid_sats = int(reservation["paid_sats"])

        settlement_obj = {
            "x402Version": X402_VERSION,
            "settled": True,
            "receipt_id": receipt_id,
            "challenge_id": challenge_id,
            "tx_ref": tx_ref,
            "amount_sats": paid_sats,
            "network": self.pricing.network,
            "asset": self.pricing.asset,
            "settled_at": int(now),
        }
        settlement_header = b64url_encode(canonical_json_bytes(settlement_obj))

        with self._lock:
            self._in_flight_receipts.discard(receipt_id)
            self._consumed_receipts[receipt_id] = now
            self._consumed_challenges[challenge_id] = now
            self._consumed_tx_refs[tx_ref] = now
            self._prune_ordered(self._consumed_receipts)
            self._prune_ordered(self._consumed_challenges)
            self._prune_ordered(self._consumed_tx_refs)
            self.payments_settled += 1
            self.total_sats_settled += paid_sats

            if idempotency_key:
                self._idempotency_cache[idempotency_key] = CachedIdempotentResponse(
                    request_hash=request_hash,
                    receipt_id=receipt_id,
                    status_code=status_code,
                    body_bytes=body_bytes,
                    content_type=content_type,
                    settled_sats=paid_sats,
                    settlement_header=settlement_header,
                    created_at=now,
                )
                self._prune_ordered(self._idempotency_cache)

        return settlement_header

    def rollback_reservation(self, reservation: Mapping[str, Any]) -> None:
        """Release in-flight reservation if upstream backend fails before completing."""
        receipt_id = str(reservation.get("receipt_id", ""))
        with self._lock:
            self._in_flight_receipts.discard(receipt_id)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "challenges_issued": self.challenges_issued,
                "payments_settled": self.payments_settled,
                "total_sats_settled": self.total_sats_settled,
                "replays_blocked": self.replays_blocked,
                "idempotent_hits": self.idempotent_hits,
                "active_challenges": len(self._challenges),
                "consumed_receipts": len(self._consumed_receipts),
            }


def _load_fallback_models_from_registry(registry_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Load model list from QWENCOIN-MODEL-REGISTRY.json if present (no hardcoded paths)."""
    candidates: List[Path] = []
    if registry_path is not None:
        candidates.append(registry_path)
    env_reg = os.environ.get("QWENCOIN_MODEL_REGISTRY_PATH")
    if env_reg:
        candidates.append(Path(env_reg))
    here = Path(__file__).resolve()
    candidates.extend(
        [
            here.parent / "QWENCOIN-MODEL-REGISTRY.json",
            here.parents[1] / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
            here.parents[2] / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
            Path.cwd() / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
        ]
    )
    for cand in candidates:
        if cand.is_file():
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
                models = []
                for m in data.get("models", []):
                    if isinstance(m, Mapping):
                        models.append(
                            {
                                "id": str(m.get("repo_id") or m.get("id", "unknown")),
                                "object": "model",
                                "owned_by": "qwencoin-local",
                                "metadata": {
                                    "family": m.get("family"),
                                    "precision": m.get("precision"),
                                    "tool_calling_dialect": m.get("tool_calling_dialect"),
                                },
                            }
                        )
                if models:
                    return models
            except (OSError, json.JSONDecodeError):
                continue
    return [{"id": "qwencoin-local", "object": "model", "owned_by": "qwencoin-local"}]


class OpenZooX402Server(http.server.ThreadingHTTPServer):
    """Threaded HTTP server carrying gateway config, ledger, and optional compressor."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        backend_url: str,
        ledger: X402PaymentLedger,
        compressor: Optional[Any] = None,
        upstream_timeout: float = 60.0,
        registry_path: Optional[Path] = None,
    ) -> None:
        self.backend_url = backend_url.rstrip("/")
        self.ledger = ledger
        self.compressor = compressor
        self.upstream_timeout = float(upstream_timeout)
        self.fallback_models = _load_fallback_models_from_registry(registry_path)
        super().__init__(server_address, OpenZooX402Handler)


class OpenZooX402Handler(http.server.BaseHTTPRequestHandler):
    """HTTP handler implementing OpenAI-compatible zero-account x402 proxy."""

    protocol_version = "HTTP/1.1"
    server: OpenZooX402Server

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr spam unless OPENZOO_VERBOSE=1
        if os.environ.get("OPENZOO_VERBOSE") == "1":
            super().log_message(format, *args)

    def _send_json(
        self,
        status: int,
        obj: Mapping[str, Any],
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_raw(status, raw, "application/json", extra_headers=extra_headers)

    def _send_raw(
        self,
        status: int,
        raw: bytes,
        content_type: str,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-402-Zero-Account", "true")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": {"code": "invalid_content_length", "message": "Invalid Content-Length"}})
            return None
        if length <= 0 or length > 16 * 1024 * 1024:
            self._send_json(400, {"error": {"code": "invalid_body_size", "message": "Request body size out of bounds"}})
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": {"code": "invalid_json", "message": "Malformed JSON request body"}})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"error": {"code": "invalid_json", "message": "Request body must be a JSON object"}})
            return None
        return data

    def _extract_receipt_header(self) -> Optional[str]:
        for name in ("X-Payment", "PAYMENT-SIGNATURE", "X-402-Receipt"):
            val = self.headers.get(name)
            if val is not None and val.strip():
                return val.strip()
        return None

    def _send_402_challenge(
        self,
        challenge: Mapping[str, Any],
        error_code: str = "payment_required",
        error_message: str = "HTTP 402 Payment Required: pay exact satoshi quote via x402 receipt.",
    ) -> None:
        encoded = b64url_encode(canonical_json_bytes(challenge))
        amount = challenge["amount_sats"]
        cid = challenge["challenge_id"]
        www_auth = (
            f'x402 scheme="{X402_SCHEME}", network="{challenge["network"]}", '
            f'asset="{challenge["asset"]}", amount="{amount}", challenge="{cid}"'
        )
        body = {
            "x402Version": X402_VERSION,
            "error": {
                "code": error_code,
                "message": error_message,
            },
            "accepts": [
                {
                    "scheme": X402_SCHEME,
                    "network": challenge["network"],
                    "asset": challenge["asset"],
                    "maxAmountRequired": str(amount),
                    "payTo": challenge["pay_to"],
                    "challengeId": cid,
                    "expiresAt": challenge["expires_at"],
                }
            ],
            "challenge": challenge,
        }
        self._send_json(
            402,
            body,
            extra_headers={
                "WWW-Authenticate": www_auth,
                "PAYMENT-REQUIRED": encoded,
                "X-402-Challenge-Id": str(cid),
                "X-402-Amount-Sats": str(amount),
                "X-402-Request-Hash": str(challenge["request_hash"]),
                "Cache-Control": "no-store",
            },
        )

    def _forward_to_backend(
        self, method: str, path: str, body_dict: Optional[Mapping[str, Any]] = None
    ) -> Tuple[int, bytes, str]:
        url = f"{self.server.backend_url}{path}"
        data = canonical_json_bytes(body_dict) if body_dict is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        # Intentionally never forwards Authorization / API keys / payment headers
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.server.upstream_timeout) as resp:
                resp_body = resp.read()
                ctype = resp.headers.get("Content-Type", "application/json")
                return int(resp.status), resp_body, ctype
        except urllib.error.HTTPError as err:
            try:
                err_body = err.read()
                ctype = err.headers.get("Content-Type", "application/json") if err.headers else "application/json"
                return int(err.code), err_body, ctype
            finally:
                err.close()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "openzoo-x402-gateway",
                    "x402Version": X402_VERSION,
                    "zero_account": True,
                    "backend_url": self.server.backend_url,
                    "lecore_compressor_attached": self.server.compressor is not None,
                    "ledger": self.server.ledger.stats(),
                },
            )
            return

        if path == "/v1/x402/pricing":
            self._send_json(
                200,
                {
                    "x402Version": X402_VERSION,
                    "scheme": X402_SCHEME,
                    "zero_account": True,
                    "pricing": asdict(self.server.ledger.pricing),
                },
            )
            return

        if path == "/v1/models":
            try:
                status, raw, ctype = self._forward_to_backend("GET", "/v1/models")
                if status == 200:
                    self._send_raw(status, raw, ctype)
                    return
            except (urllib.error.URLError, OSError):
                pass
            self._send_json(200, {"object": "list", "data": self.server.fallback_models})
            return

        self._send_json(404, {"error": {"code": "not_found", "message": f"Unknown path: {path}"}})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path not in ("/v1/chat/completions", "/v1/completions"):
            self._send_json(404, {"error": {"code": "not_found", "message": f"Unknown POST path: {path}"}})
            return

        payload = self._read_json_body()
        if payload is None:
            return

        # Optional LeCore mid-thought compression BEFORE quoting & hashing
        compression_info: Dict[str, Any] = {"compressed": False}
        effective_payload: Dict[str, Any] = payload
        if self.server.compressor is not None:
            effective_payload, compression_info = self.server.compressor.compress_chat_payload(
                payload
            )
            prompt_tokens = int(compression_info["compressed_prompt_tokens"])
        else:
            prompt_tokens = estimate_payload_prompt_tokens(effective_payload)

        max_tokens = effective_payload.get("max_completion_tokens", effective_payload.get("max_tokens"))
        request_hash = compute_request_hash(effective_payload)

        receipt_header = self._extract_receipt_header()
        if not receipt_header:
            challenge = self.server.ledger.issue_challenge(
                request_hash=request_hash,
                prompt_tokens=prompt_tokens,
                max_tokens=max_tokens,
                compression_info=compression_info,
            )
            self._send_402_challenge(challenge)
            return

        try:
            receipt = decode_receipt_header(receipt_header)
        except Exception:
            self._send_json(
                400,
                {
                    "error": {
                        "code": "x402_malformed_receipt",
                        "message": "Could not parse X-Payment / PAYMENT-SIGNATURE receipt JSON.",
                    }
                },
            )
            return

        idempotency_key = (self.headers.get("Idempotency-Key") or "").strip() or None
        verdict, detail = self.server.ledger.verify_and_reserve(
            receipt=receipt,
            request_hash=request_hash,
            idempotency_key=idempotency_key,
        )

        if verdict == "idempotent_hit":
            cached: CachedIdempotentResponse = detail["cached"]
            self._send_raw(
                cached.status_code,
                cached.body_bytes,
                cached.content_type,
                extra_headers={
                    "PAYMENT-RESPONSE": cached.settlement_header,
                    "X-402-Receipt-Id": cached.receipt_id,
                    "X-402-Settled-Sats": str(cached.settled_sats),
                    "X-402-Idempotent-Replay": "true",
                    "X-LeCore-Compressed": "true" if compression_info.get("compressed") else "false",
                    "X-LeCore-Prompt-Tokens-Saved": str(int(compression_info.get("tokens_saved", 0))),
                },
            )
            return

        if verdict == "replay":
            self._send_json(
                409,
                {
                    "error": {
                        "code": detail["code"],
                        "message": detail["message"],
                    }
                },
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if verdict != "ok":
            fresh_challenge = self.server.ledger.issue_challenge(
                request_hash=request_hash,
                prompt_tokens=prompt_tokens,
                max_tokens=max_tokens,
                compression_info=compression_info,
            )
            self._send_402_challenge(
                fresh_challenge,
                error_code=str(detail.get("code", "x402_invalid_receipt")),
                error_message=str(detail.get("message", "Invalid payment receipt.")),
            )
            return

        # Forward to local model backend with zero accounts or API keys
        try:
            upstream_status, upstream_body, upstream_ctype = self._forward_to_backend(
                "POST", path, effective_payload
            )
        except (urllib.error.URLError, OSError) as exc:
            self.server.ledger.rollback_reservation(detail)
            self._send_json(
                502,
                {
                    "error": {
                        "code": "upstream_backend_unavailable",
                        "message": f"Backend request failed: {exc}",
                    }
                },
            )
            return

        if upstream_status >= 500:
            self.server.ledger.rollback_reservation(detail)
            self._send_raw(upstream_status, upstream_body, upstream_ctype)
            return

        settlement_header = self.server.ledger.commit_settlement(
            reservation=detail,
            request_hash=request_hash,
            status_code=upstream_status,
            body_bytes=upstream_body,
            content_type=upstream_ctype,
            idempotency_key=idempotency_key,
        )
        self._send_raw(
            upstream_status,
            upstream_body,
            upstream_ctype,
            extra_headers={
                "PAYMENT-RESPONSE": settlement_header,
                "X-402-Receipt-Id": str(detail["receipt_id"]),
                "X-402-Settled-Sats": str(detail["paid_sats"]),
                "X-402-Idempotent-Replay": "false",
                "X-LeCore-Compressed": "true" if compression_info.get("compressed") else "false",
                "X-LeCore-Prompt-Tokens-Saved": str(int(compression_info.get("tokens_saved", 0))),
            },
        )


def x402_client_call(
    gateway_url: str,
    payload: Mapping[str, Any],
    receipt_signer: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    path: str = "/v1/chat/completions",
    idempotency_key: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Reference two-step x402 client: 1) receive 402 quote -> 2) pay & complete."""
    url = gateway_url.rstrip("/") + path
    raw_body = canonical_json_bytes(payload)

    # Step 1: Unauthenticated request -> expect HTTP 402 Payment Required
    req1 = urllib.request.Request(
        url,
        data=raw_body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    challenge: Optional[Dict[str, Any]] = None
    try:
        with urllib.request.urlopen(req1, timeout=timeout) as resp:
            return {
                "status": int(resp.status),
                "headers": dict(resp.headers.items()),
                "body": json.loads(resp.read().decode("utf-8")),
                "challenge": None,
            }
    except urllib.error.HTTPError as err:
        try:
            if int(err.code) != 402:
                raise
            body_402 = json.loads(err.read().decode("utf-8"))
            challenge = body_402["challenge"]
        finally:
            err.close()

    # Step 2: Sign/mint receipt and retry with X-Payment header
    receipt = receipt_signer(challenge)
    headers2 = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Payment": encode_receipt_header(receipt),
    }
    if idempotency_key:
        headers2["Idempotency-Key"] = idempotency_key
    req2 = urllib.request.Request(url, data=raw_body, headers=headers2, method="POST")
    with urllib.request.urlopen(req2, timeout=timeout) as resp2:
        return {
            "status": int(resp2.status),
            "headers": dict(resp2.headers.items()),
            "body": json.loads(resp2.read().decode("utf-8")),
            "challenge": challenge,
            "receipt": dict(receipt),
        }


def start_gateway_background(
    backend_url: str,
    host: str = "127.0.0.1",
    port: int = 0,
    pricing: Optional[PricingSchedule] = None,
    verifier_key: Optional[bytes] = None,
    allow_mock_receipts: bool = False,
    compressor: Optional[Any] = None,
) -> Tuple[OpenZooX402Server, threading.Thread, str]:
    """Start OpenZoo x402 gateway on a background thread; returns (server, thread, base_url)."""
    ledger = X402PaymentLedger(
        pricing=pricing,
        verifier_key=verifier_key,
        allow_mock_receipts=allow_mock_receipts,
    )
    server = OpenZooX402Server(
        (host, port),
        backend_url=backend_url,
        ledger=ledger,
        compressor=compressor,
    )
    bound_host, bound_port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://{bound_host}:{bound_port}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="OpenZoo Zero-Account HTTP 402 (x402) Pay-Per-Call OpenAI Proxy"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8402, help="Listen port (default: 8402)")
    parser.add_argument(
        "--backend-url",
        default="http://127.0.0.1:8080",
        help="Upstream local OpenAI-compatible backend (ergo_fleet_router / llama-server / vLLM)",
    )
    parser.add_argument("--pay-to", default=DEFAULT_PAY_TO, help="Recipient Qwencoin address")
    parser.add_argument("--base-sats", type=int, default=10, help="Base sats per call")
    parser.add_argument("--input-sats-per-1k", type=int, default=50, help="Input sats per 1K prompt tokens")
    parser.add_argument("--output-sats-per-1k", type=int, default=150, help="Output sats per 1K max_tokens")
    parser.add_argument("--min-sats", type=int, default=25, help="Minimum satoshi quote per call")
    parser.add_argument(
        "--allow-mock-receipts",
        action="store_true",
        help="Allow deterministic mock-x402-devnet receipts for local testing",
    )
    parser.add_argument(
        "--enable-lecore",
        action="store_true",
        help="Attach LeCore pure-NumPy mid-thought tool compressor before quoting",
    )
    args = parser.parse_args(argv)

    compressor = None
    if args.enable_lecore:
        from lecore_midthought_retriever import LeCoreMidThoughtRetriever

        compressor = LeCoreMidThoughtRetriever()

    pricing = PricingSchedule(
        base_sats=args.base_sats,
        input_sats_per_1k_tokens=args.input_sats_per_1k,
        output_sats_per_1k_tokens=args.output_sats_per_1k,
        min_sats=args.min_sats,
        pay_to=args.pay_to,
    )
    ledger = X402PaymentLedger(
        pricing=pricing,
        allow_mock_receipts=args.allow_mock_receipts,
    )
    server = OpenZooX402Server(
        (args.host, args.port),
        backend_url=args.backend_url,
        ledger=ledger,
        compressor=compressor,
    )
    print(
        json.dumps(
            {
                "event": "openzoo_x402_gateway_started",
                "listen": f"http://{args.host}:{args.port}",
                "backend_url": args.backend_url,
                "lecore_compressor_attached": compressor is not None,
                "allow_mock_receipts": args.allow_mock_receipts,
            }
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
