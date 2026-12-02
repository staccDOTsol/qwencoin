#!/usr/bin/env python3
"""Drop-In OpenAI / MCP / OpenZoo Client Proxy for `p4i/v2` Consensus Inference.

100% pure Python standard library (zero external dependencies).

Provides two drop-in client surfaces over any `p4i/v2` / `Pay4VerifiableWork`
consensus inference exchange:
  1. Local OpenAI-compatible HTTP proxy (`GET /v1/models`, `POST /v1/chat/completions`,
     `GET /v1/receipts/<job_id>`, `POST /v1/verify-receipt`, `GET /health`):
     Works directly with Cursor, Codex, aider, OpenWebUI, and OpenAI SDK clients.
  2. Standard stdio JSON-RPC 2.0 MCP server (`initialize`, `notifications/initialized`,
     `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) exposing:
       - `p4i_infer_verified`: Consensus-enforced chat inference with automatic HTTP 402
         payment negotiation and fail-closed receipt verification.
       - `p4i_verify_receipt`: Standalone offline/cached verification of `p4i/v2`
         same-as-advertised re-execution consensus receipts and zero-sum accounting.
       - `p4i_list_models`: Discovers active non-slashed models, weight/template hashes,
         and consensus readiness (`>= 2` distinct same-model peers).

Core Safety Invariants:
  - Enforces `require_same_model_reexec: true` on every outgoing inference job.
  - Negotiates HTTP `402 Payment Required` automatically across all three accountless
    rails (`x402-qwork`, `zkapi`, `x402-qwc`) under strict exact-integer buyer caps.
  - Buffers streaming requests until consensus passes, then emits verified OpenAI SSE
    chunks so unverified or slashed outputs can NEVER leak mid-stream.
  - Fail-closed verification gate: refuses to return any output that is missing a
    receipt, unsettled, slashed, self-verified (`verifier_pubkey == worker_pubkey`),
    mismatched in `model_weights_sha256` or `chat_template_sha256`, tampered in output
    SHA-256, or failing exact-integer zero-sum conservation (`supply_drift != 0`).

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or investment
  advice, and no promise of price, liquidity, or return. Local receipt checks verify
  protocol receipts, independent peer re-execution metadata, SHA-256 content bindings,
  and exact-integer accounting; they do not prove remote hardware/TEE provenance or
  distinct human operators behind cryptographic keys.
"""

from __future__ import annotations

import argparse
import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import socketserver
import struct
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse


PROXY_NAME = "p4i-openzoo-mcp"
PROXY_VERSION = "1.0.0"
P4I_PROTOCOL_VERSION = "p4i/v2"
SUPPORTED_MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MCP_VERSION = "2025-03-26"

DEFAULT_UPSTREAM_URL = "http://127.0.0.1:8402"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8412
DEFAULT_RAIL_ORDER = ("x402-qwork", "zkapi", "x402-qwc")
VALID_RAILS = frozenset(DEFAULT_RAIL_ORDER)

DEFAULT_MAX_ESCROW_SATS = 50_000
DEFAULT_MAX_QWORK_WORK_FACTOR = 256
DEFAULT_MAX_ZKAPI_CREDITS = 32
DEFAULT_ZKAPI_MINT_CREDITS = 8
DEFAULT_ZKAPI_SAT_PER_CREDIT = 250
DEFAULT_MIN_REEXEC_VERIFIERS = 1
DEFAULT_MIN_MATCH_BPS = 9_500
DEFAULT_EPS_MARGIN_MILLI = 250
DEFAULT_HTTP_TIMEOUT_SEC = 60.0
MAX_HTTP_BODY_BYTES = 1_048_576
DEFAULT_RECEIPT_CACHE_SIZE = 256

# ZKAPI domain separation tags matching `pay4vwork_network.py`
ZKAPI_DOMAIN_BLIND = b"zkapi/v1/blnd\x00"

# Verdicts accepted only when paired with passing same-as-advertised re-execution evidence
CONSENSUS_PASS_VERDICTS = frozenset(
    {
        "CONSENSUS_VERIFIED_SETTLED",
        "REEXEC_CONSENSUS_VERIFIED",
        "P4I_V2_CONSENSUS_VERIFIED",
        "VERIFIED_SETTLED",
        "GROUNDED_PASS",
    }
)

# Adverse / rejected verdicts that ALWAYS cause fail-closed refusal
ADVERSE_VERDICTS = frozenset(
    {
        "MODEL_SUBSTITUTION_SLASHED",
        "HALLUCINATION_SLASHED",
        "POLICY_VIOLATION_SLASHED",
        "EQUIVOCATION_SLASHED",
        "COLLUSION_SLASHED",
        "SLASHED",
        "PENDING_REEXEC_CONSENSUS",
        "DISPUTED",
        "UNVERIFIED",
        "REJECTED",
        "FAILED",
        "REFUNDED",
    }
)

HONESTY_NON_CLAIMS: tuple[str, ...] = (
    "Experimental, unaudited open-source research software — not financial or investment advice, "
    "and no promise of price, liquidity, or return.",
    "A valid QWork hash proves the work-function output, not which GPU ran chat.",
    "Valid signatures do not prove distinct human operators; public addresses do not prove "
    "real-world identity.",
    "Same-as-advertised re-execution verifies that independent peer(s) claiming matching model "
    "weight and chat-template hashes reproduced the output under the pinned decoding spec; it "
    "does not claim remote hardware/TEE attestation.",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Type alias for pluggable HTTP transport:
# (method, url, headers, body_bytes, timeout_sec) -> (status_code, resp_headers_lower, resp_body_bytes)
HttpTransport = Callable[
    [str, str, dict[str, str], bytes | None, float],
    tuple[int, dict[str, str], bytes],
]

# Type alias for pluggable QWork/1 solver:
# (qwork_challenge_dict) -> {"header80_hex": str, "nonce": int, "solver": str}
QWorkSolver = Callable[[dict[str, Any]], dict[str, Any]]


# ---------------------------------------------------------------------------
# Pure-Stdlib Helpers (Exact Integers, Canonical JSON, Base64, HTTP Client)
# ---------------------------------------------------------------------------


def is_exact_int(value: Any) -> bool:
    """Return True strictly for Python `int` excluding `bool` and `float`."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if not is_exact_int(value):
        raise ValueError(f"{name} must be an exact integer (not {type(value).__name__})")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64_json_header(obj: Mapping[str, Any]) -> str:
    raw = canonical_json_bytes(dict(obj))
    return base64.b64encode(raw).decode("ascii")


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value.strip().lower()))


def normalize_messages(
    messages: Sequence[Mapping[str, Any]] | None = None,
    prompt: str | None = None,
) -> list[dict[str, str]]:
    """Normalize chat messages or single prompt into canonical `{role, content}` list."""
    out: list[dict[str, str]] = []
    if messages is not None:
        if not isinstance(messages, (list, tuple)):
            raise ValueError("messages must be a list of {role, content} objects")
        for idx, item in enumerate(messages):
            if not isinstance(item, Mapping):
                raise ValueError(f"messages[{idx}] must be an object")
            role = str(item.get("role") or "user").strip() or "user"
            raw_content = item.get("content", "")
            if isinstance(raw_content, str):
                content = raw_content
            elif isinstance(raw_content, list):
                # Support OpenAI multi-part text content blocks cleanly
                parts: list[str] = []
                for blk in raw_content:
                    if isinstance(blk, Mapping) and blk.get("type") == "text":
                        parts.append(str(blk.get("text") or ""))
                    elif isinstance(blk, str):
                        parts.append(blk)
                content = "\n".join(parts)
            elif raw_content is None:
                content = ""
            else:
                content = json.dumps(raw_content, sort_keys=True, separators=(",", ":"))
            out.append({"role": role, "content": content})
    elif prompt is not None:
        out.append({"role": "user", "content": str(prompt)})
    if not out:
        raise ValueError("At least one message or prompt is required")
    return out


def compute_context_sha256(
    context_messages: Sequence[Mapping[str, Any]],
    decoding_spec: Mapping[str, Any] | None = None,
) -> str:
    """Compute canonical SHA-256 matching `p4i_graph_rail.compute_context_sha256`."""
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, Mapping)
    ]
    payload: dict[str, Any] = {"context_messages": norm_msgs}
    if decoding_spec is not None:
        payload["decoding_spec"] = {
            "temperature": decoding_spec.get("temperature", 0),
            "seed": decoding_spec.get("seed", 0),
            "max_tokens": decoding_spec.get("max_tokens", 256),
            "top_k": decoding_spec.get("top_k", 1),
        }
    return sha256_hex(canonical_json_bytes(payload))


def stdlib_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SEC,
) -> tuple[int, dict[str, str], bytes]:
    """Pure-stdlib HTTP/HTTPS request preserving non-2xx statuses (402, 409, 422)."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"URL missing host: {url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    try:
        req_headers = dict(headers)
        if body is not None and "Content-Length" not in req_headers:
            req_headers["Content-Length"] = str(len(body))
        conn.request(method.upper(), path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), resp_headers, resp_body
    finally:
        conn.close()


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def mine_qwork_header80_stdlib(
    challenge: Mapping[str, Any],
    *,
    max_nonces: int = 200_000,
    hash_fn: Callable[[bytes], bytes] | None = None,
) -> dict[str, Any]:
    """Solve an 80-byte PoW stamp `(header76 || nonce_le32)` for `x402-qwork`.

    Default `hash_fn` uses pure-stdlib double-SHA-256 for zero-dependency local
    compatibility; operators connecting to a full weight-circuit QWork/1 exchange
    pass a custom `qwork_solver` (or weight-circuit `hash_fn`) so stamps are mined
    against the exchange's `QWork/1` weight matrices.
    """
    header76_hex = str(challenge.get("header76_hex") or "").strip().lower()
    if len(header76_hex) != 152:
        raise ValueError("x402-qwork challenge header76_hex must be 76 bytes (152 hex chars)")
    header76 = bytes.fromhex(header76_hex)

    target_hex = str(challenge.get("target_hex") or "").strip().lower()
    if target_hex:
        target = int(target_hex, 16)
    else:
        bits_hex = str(challenge.get("bits_hex") or "").strip().lower()
        if len(bits_hex) != 8:
            raise ValueError("x402-qwork challenge requires target_hex or 8-hex bits_hex")
        target = _compact_bits_to_target(int(bits_hex, 16))

    eval_fn = hash_fn or (lambda h80: hashlib.sha256(hashlib.sha256(h80).digest()).digest())
    limit = max(1, int(max_nonces))
    for nonce in range(limit):
        h80 = header76 + struct.pack("<I", nonce)
        digest = eval_fn(h80)
        if len(digest) != 32:
            raise ValueError("PoW hash_fn must return 32 bytes")
        if int.from_bytes(digest, "little") <= target:
            return {
                "header80_hex": h80.hex(),
                "nonce": nonce,
                "powhash_hex": digest.hex(),
                "attempts": nonce + 1,
                "solver": "custom_qwork_fn" if hash_fn is not None else "stdlib_sha256d_compat",
            }
    raise RuntimeError(f"Failed to solve x402-qwork stamp within {limit} nonces")


# ---------------------------------------------------------------------------
# ZKAPI Blinded PayWord Client Wallet (Pure Stdlib SHA-256)
# ---------------------------------------------------------------------------


@dataclass
class ZkapiVoucherRecord:
    """Client-side state for one blinded PayWord hash-chain voucher."""

    blinding_secret_hex: str
    h0_hex: str
    chain_hex: list[str]  # chain_hex[i] == H^(total_credits - i)(seed), chain_hex[0] == h0
    total_credits: int
    sat_per_credit: int
    epoch: int
    leaf_index: int
    leaf_count: int
    merkle_root_hex: str
    merkle_proof: list[dict[str, str]]
    spent: int = 0

    @property
    def remaining(self) -> int:
        return max(0, self.total_credits - self.spent)

    def peek_next_payment(self, steps: int) -> dict[str, Any]:
        req = require_exact_int(steps, "steps", minimum=1)
        if self.spent + req > self.total_credits:
            raise ValueError("zkapi voucher has insufficient remaining credits")
        new_spent = self.spent + req
        token_hex = self.chain_hex[new_spent]
        return {
            "rail": "zkapi",
            "blinding_secret_hex": self.blinding_secret_hex,
            "h0_hex": self.h0_hex,
            "token_hex": token_hex,
            "total_credits": self.total_credits,
            "sat_per_credit": self.sat_per_credit,
            "epoch": self.epoch,
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "prev_spent": self.spent,
            "steps": req,
            "merkle_root_hex": self.merkle_root_hex,
            "merkle_proof": list(self.merkle_proof),
        }

    def advance(self, steps: int) -> None:
        req = require_exact_int(steps, "steps", minimum=1)
        if self.spent + req > self.total_credits:
            raise ValueError("zkapi voucher exhausted")
        self.spent += req


class ZkapiVoucherWallet:
    """Thread-safe local wallet for blinded PayWord `zkapi` vouchers."""

    def __init__(self, vouchers: Sequence[ZkapiVoucherRecord] | None = None) -> None:
        self._lock = threading.RLock()
        self._vouchers: list[ZkapiVoucherRecord] = list(vouchers or [])

    @staticmethod
    def build_chain(
        total_credits: int,
        *,
        seed: bytes | None = None,
        blinding_secret: bytes | None = None,
    ) -> tuple[str, str, str, list[str]]:
        """Generate `(secret_commit_hex, blinding_secret_hex, h0_hex, chain_hex)`.

        `chain_hex[0] == h0`, and for every `k >= 1`, `SHA256(chain[k]) == chain[k - 1]`.
        Spending `steps` from `prev_spent` reveals `chain[prev_spent + steps]`.
        """
        tc = require_exact_int(total_credits, "total_credits", minimum=1)
        blind = blinding_secret if blinding_secret is not None else secrets.token_bytes(32)
        tip = seed if seed is not None else secrets.token_bytes(32)
        if len(blind) != 32 or len(tip) != 32:
            raise ValueError("blinding_secret and seed must each be 32 bytes")

        # Build backward from tip (index tc) to h0 (index 0)
        rev: list[bytes] = [tip]
        cur = tip
        for _ in range(tc):
            cur = hashlib.sha256(cur).digest()
            rev.append(cur)
        chain_bytes = list(reversed(rev))
        h0 = chain_bytes[0]
        secret_commit = hashlib.sha256(ZKAPI_DOMAIN_BLIND + blind + h0).digest()
        return (
            secret_commit.hex(),
            blind.hex(),
            h0.hex(),
            [b.hex() for b in chain_bytes],
        )

    def add_voucher(self, voucher: ZkapiVoucherRecord) -> None:
        with self._lock:
            self._vouchers.append(voucher)

    def total_remaining_credits(self) -> int:
        with self._lock:
            return sum(v.remaining for v in self._vouchers)

    def reserve_payment(self, steps: int) -> tuple[ZkapiVoucherRecord, dict[str, Any]] | None:
        req = require_exact_int(steps, "steps", minimum=1)
        with self._lock:
            for v in self._vouchers:
                if v.remaining >= req:
                    payment = v.peek_next_payment(req)
                    return v, payment
            return None

    def commit_spent(self, voucher: ZkapiVoucherRecord, steps: int) -> None:
        with self._lock:
            voucher.advance(steps)


# ---------------------------------------------------------------------------
# Fail-Closed `p4i/v2` Consensus Receipt Verifier
# ---------------------------------------------------------------------------


@dataclass
class ReceiptVerificationResult:
    """Structured result of fail-closed `p4i/v2` consensus receipt verification."""

    verified: bool
    verdict: str
    rejection_code: str = ""
    reasons: list[str] = field(default_factory=list)
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    job_id: str = ""
    model_id: str = ""
    model_weights_sha256: str = ""
    chat_template_sha256: str = ""
    worker_pubkey: str = ""
    matched_verifier_pubkeys: list[str] = field(default_factory=list)
    mismatched_verifier_pubkeys: list[str] = field(default_factory=list)
    payment_rail: str = ""
    zero_sum_conserved: bool | None = None
    fraud_proof_present: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "protocol": P4I_PROTOCOL_VERSION,
            "verdict": self.verdict,
            "rejection_code": self.rejection_code,
            "reasons": list(self.reasons),
            "checks_passed": list(self.checks_passed),
            "checks_failed": list(self.checks_failed),
            "job_id": self.job_id,
            "model_id": self.model_id,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "worker_pubkey": self.worker_pubkey,
            "matched_verifier_pubkeys": list(self.matched_verifier_pubkeys),
            "mismatched_verifier_pubkeys": list(self.mismatched_verifier_pubkeys),
            "matched_verifiers_count": len(self.matched_verifier_pubkeys),
            "payment_rail": self.payment_rail,
            "zero_sum_conserved": self.zero_sum_conserved,
            "fraud_proof_present": self.fraud_proof_present,
            "honesty_non_claims": list(HONESTY_NON_CLAIMS),
        }


def _fail_check(
    res: ReceiptVerificationResult,
    code: str,
    detail: str,
) -> None:
    if not res.rejection_code:
        res.rejection_code = code
    res.checks_failed.append(code)
    res.reasons.append(detail)


def verify_p4i_receipt(
    receipt: Any,
    *,
    expected_output_text: str | None = None,
    expected_model_id: str | None = None,
    expected_model_weights_sha256: str | None = None,
    expected_chat_template_sha256: str | None = None,
    expected_context_sha256: str | None = None,
    require_same_model_reexec: bool = True,
    min_reexec_verifiers: int = DEFAULT_MIN_REEXEC_VERIFIERS,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_margin_milli: int = DEFAULT_EPS_MARGIN_MILLI,
) -> ReceiptVerificationResult:
    """Fail-closed verification of a `p4i/v2` / `pay4vwork` consensus receipt.

    Refuses to approve outputs that are:
      - missing a structured receipt
      - marked `slashed=True`, containing slash entries, or carrying an adverse verdict
      - unsettled (`settled != True`)
      - missing same-as-advertised re-execution consensus evidence when required
      - carrying an active fraud proof
      - self-verified (`verifier_pubkey == worker_pubkey`)
      - verified by a peer with mismatched `model_weights_sha256` or `chat_template_sha256`
      - below `min_reexec_verifiers` distinct independent matching peers or failing 2/3 tie-break
      - tampered in `output_sha256` relative to returned text
      - violating exact-integer zero-sum satoshi conservation (`supply_drift != 0`)
    """
    min_v = require_exact_int(min_reexec_verifiers, "min_reexec_verifiers", minimum=1)
    min_bps = require_exact_int(min_match_bps, "min_match_bps", minimum=0)
    max_eps = require_exact_int(eps_margin_milli, "eps_margin_milli", minimum=0)

    res = ReceiptVerificationResult(verified=False, verdict="UNVERIFIED")
    if not isinstance(receipt, Mapping):
        _fail_check(res, "MISSING_RECEIPT", "Upstream response omitted a structured p4i/v2 receipt.")
        return res

    res.job_id = str(receipt.get("job_id") or "")
    res.model_id = str(receipt.get("primary_model_id") or receipt.get("model_id") or "")
    verdict = str(receipt.get("verdict") or "").strip().upper()
    res.verdict = verdict or "UNVERIFIED"
    pay = receipt.get("payment")
    if isinstance(pay, Mapping):
        res.payment_rail = str(pay.get("rail") or "")

    # 1. Slashing / adverse verdict checks
    slashes = receipt.get("slashes")
    if receipt.get("slashed") is True or (isinstance(slashes, list) and len(slashes) > 0):
        _fail_check(res, "WORKER_SLASHED", f"Worker was slashed (verdict={res.verdict}); refusing output.")
    else:
        res.checks_passed.append("not_slashed")

    if verdict in ADVERSE_VERDICTS or "SLASH" in verdict or "FAIL" in verdict or "REJECT" in verdict:
        _fail_check(res, "ADVERSE_VERDICT", f"Receipt carries adverse verdict {res.verdict!r}.")
    elif verdict in CONSENSUS_PASS_VERDICTS:
        res.checks_passed.append("verdict_accepted")
    else:
        _fail_check(res, "UNRECOGNIZED_VERDICT", f"Receipt verdict {res.verdict!r} is not a verified settlement verdict.")

    if receipt.get("settled") is not True:
        _fail_check(res, "NOT_SETTLED", "Receipt is not marked settled=true.")
    else:
        res.checks_passed.append("settled_true")

    # 2. Worker signature & PoGT proof flags (reject explicit False)
    if receipt.get("worker_signature_verified") is False:
        _fail_check(res, "WORKER_SIGNATURE_INVALID", "Worker BIP-340 signature verification failed.")
    elif receipt.get("worker_signature_verified") is True:
        res.checks_passed.append("worker_signature_verified")

    if receipt.get("pogt_proof_verified_in_weights") is False:
        _fail_check(res, "POGT_PROOF_INVALID", "PoGT Merkle trace proof verification failed.")
    elif receipt.get("pogt_proof_verified_in_weights") is True:
        res.checks_passed.append("pogt_proof_verified")

    # 3. Advertised model ID check (if caller pinned one)
    if expected_model_id and res.model_id and res.model_id != expected_model_id:
        _fail_check(
            res,
            "MODEL_ID_MISMATCH",
            f"Receipt model {res.model_id!r} != requested model {expected_model_id!r}.",
        )

    # 4. Same-as-advertised re-execution consensus (`reexec_consensus`)
    reexec = receipt.get("reexec_consensus")
    if require_same_model_reexec:
        if not isinstance(reexec, Mapping):
            _fail_check(
                res,
                "MISSING_REEXEC_CONSENSUS",
                "Receipt lacks `reexec_consensus` proof required by `require_same_model_reexec=true`.",
            )
        else:
            _verify_reexec_consensus_block(
                res,
                reexec,
                expected_output_text=expected_output_text,
                expected_model_weights_sha256=expected_model_weights_sha256,
                expected_chat_template_sha256=expected_chat_template_sha256,
                expected_context_sha256=expected_context_sha256,
                min_reexec_verifiers=min_v,
                min_match_bps=min_bps,
                eps_margin_milli=max_eps,
            )
    elif isinstance(reexec, Mapping):
        _verify_reexec_consensus_block(
            res,
            reexec,
            expected_output_text=expected_output_text,
            expected_model_weights_sha256=expected_model_weights_sha256,
            expected_chat_template_sha256=expected_chat_template_sha256,
            expected_context_sha256=expected_context_sha256,
            min_reexec_verifiers=min_v,
            min_match_bps=min_bps,
            eps_margin_milli=max_eps,
        )

    # 5. Output text SHA-256 binding against receipt `output_hash` if present
    if expected_output_text is not None:
        out_hash_field = str(receipt.get("output_hash") or "").strip().lower()
        actual_sha = sha256_hex(expected_output_text.encode("utf-8"))
        # Note: `claim_envelope.output_sha256` is always raw UTF-8 SHA-256 (checked above).
        # If `receipt.output_hash` is also present and claim was absent, verify it when hex64.
        if not isinstance(reexec, Mapping) and is_hex64(out_hash_field):
            if actual_sha != out_hash_field:
                _fail_check(
                    res,
                    "OUTPUT_HASH_MISMATCH",
                    "Returned output text SHA-256 does not match receipt output_hash.",
                )
            else:
                res.checks_passed.append("output_hash_matches")

    # 6. Exact-integer zero-sum accounting conservation
    acct = receipt.get("escrow_accounting")
    if isinstance(acct, Mapping):
        _verify_zero_sum_accounting(res, acct)
    else:
        _fail_check(res, "MISSING_ACCOUNTING", "Receipt omitted `escrow_accounting` conservation block.")

    res.verified = len(res.checks_failed) == 0
    return res


def _verify_reexec_consensus_block(
    res: ReceiptVerificationResult,
    reexec: Mapping[str, Any],
    *,
    expected_output_text: str | None,
    expected_model_weights_sha256: str | None,
    expected_chat_template_sha256: str | None,
    expected_context_sha256: str | None,
    min_reexec_verifiers: int,
    min_match_bps: int,
    eps_margin_milli: int,
) -> None:
    fraud_proof = reexec.get("fraud_proof")
    if fraud_proof is not None:
        res.fraud_proof_present = True
        _fail_check(res, "FRAUD_PROOF_PRESENT", "Receipt contains an active model-substitution fraud_proof.")

    job_env = reexec.get("job_envelope")
    claim_env = reexec.get("claim_envelope")
    reexec_envs = reexec.get("reexec_envelopes")

    if not isinstance(job_env, Mapping):
        _fail_check(res, "MISSING_JOB_ENVELOPE", "reexec_consensus missing job_envelope.")
        return
    if not isinstance(claim_env, Mapping):
        _fail_check(res, "MISSING_CLAIM_ENVELOPE", "reexec_consensus missing claim_envelope.")
        return
    if not isinstance(reexec_envs, list) or len(reexec_envs) == 0:
        _fail_check(res, "MISSING_REEXEC_ENVELOPES", "reexec_consensus has zero independent verifier re-executions.")
        return

    job_w = str(job_env.get("model_weights_sha256") or "").strip().lower()
    job_t = str(job_env.get("chat_template_sha256") or "").strip().lower()
    job_ctx = str(job_env.get("context_sha256") or "").strip().lower()
    res.model_weights_sha256 = job_w
    res.chat_template_sha256 = job_t

    if not is_hex64(job_w):
        _fail_check(res, "INVALID_JOB_WEIGHTS_SHA256", "job_envelope.model_weights_sha256 is missing or not 64-hex.")
    if not is_hex64(job_t):
        _fail_check(res, "INVALID_JOB_TEMPLATE_SHA256", "job_envelope.chat_template_sha256 is missing or not 64-hex.")

    if expected_model_weights_sha256:
        pin_w = expected_model_weights_sha256.strip().lower()
        if job_w != pin_w:
            _fail_check(
                res,
                "PINNED_WEIGHTS_MISMATCH",
                f"Advertised weights {job_w[:16]}... do not match caller-pinned {pin_w[:16]}...",
            )
        else:
            res.checks_passed.append("pinned_weights_match")

    if expected_chat_template_sha256:
        pin_t = expected_chat_template_sha256.strip().lower()
        if job_t != pin_t:
            _fail_check(
                res,
                "PINNED_TEMPLATE_MISMATCH",
                f"Advertised chat template {job_t[:16]}... does not match caller-pinned {pin_t[:16]}...",
            )
        else:
            res.checks_passed.append("pinned_template_match")

    worker_pub = str(claim_env.get("worker_pubkey") or "").strip().lower()
    res.worker_pubkey = worker_pub
    if not worker_pub:
        _fail_check(res, "MISSING_WORKER_PUBKEY", "claim_envelope missing worker_pubkey.")

    claim_w = str(claim_env.get("model_weights_sha256") or "").strip().lower()
    claim_t = str(claim_env.get("chat_template_sha256") or "").strip().lower()
    claim_ctx = str(claim_env.get("context_sha256") or "").strip().lower()

    if job_w and claim_w != job_w:
        _fail_check(res, "WORKER_WEIGHTS_MISMATCH", "Worker claim model_weights_sha256 != advertised job hash.")
    else:
        res.checks_passed.append("worker_weights_match_job")

    if job_t and claim_t != job_t:
        _fail_check(res, "WORKER_TEMPLATE_MISMATCH", "Worker claim chat_template_sha256 != advertised job hash.")
    else:
        res.checks_passed.append("worker_template_match_job")

    if job_ctx and claim_ctx and claim_ctx != job_ctx:
        _fail_check(res, "CONTEXT_SHA256_MISMATCH", "Worker claim context_sha256 != job context_sha256.")
    elif expected_context_sha256:
        exp_ctx = expected_context_sha256.strip().lower()
        if job_ctx != exp_ctx or (claim_ctx and claim_ctx != exp_ctx):
            _fail_check(res, "CONTEXT_SHA256_MISMATCH", "Job/claim context_sha256 does not match submitted prompt context.")
        else:
            res.checks_passed.append("context_sha256_match")

    # Output SHA-256 check against claim_envelope.output_sha256 (fail-closed)
    claim_out_sha = str(claim_env.get("output_sha256") or "").strip().lower()
    if expected_output_text is not None:
        if not is_hex64(claim_out_sha):
            _fail_check(
                res,
                "MISSING_OUTPUT_SHA256",
                "claim_envelope.output_sha256 is missing or malformed; cannot verify returned text integrity.",
            )
        else:
            actual_sha = sha256_hex(expected_output_text.encode("utf-8"))
            if actual_sha != claim_out_sha:
                _fail_check(
                    res,
                    "OUTPUT_TAMPERED",
                    "Returned assistant text SHA-256 does not match signed claim_envelope.output_sha256.",
                )
            else:
                res.checks_passed.append("output_sha256_matches_claim")

    # Optional p4i/v2 sealed commit-reveal checks if commit/reveal envelopes are included
    commits = reexec.get("commit_envelopes")
    reveals = reexec.get("reveal_envelopes")
    if isinstance(commits, list) and commits:
        if not isinstance(reveals, list) or len(reveals) < len(commits):
            _fail_check(res, "INCOMPLETE_COMMIT_REVEAL", "Sealed commits present without matching reveals.")
        else:
            commit_pubs = {str(c.get("pubkey") or c.get("signer_pubkey") or "").lower() for c in commits if isinstance(c, Mapping)}
            reveal_pubs = {str(r.get("pubkey") or r.get("signer_pubkey") or "").lower() for r in reveals if isinstance(r, Mapping)}
            if any(isinstance(r, Mapping) and r.get("commit_verified") is False for r in reveals):
                _fail_check(res, "COMMIT_REVEAL_MISMATCH", "One or more p4i/v2 reveals failed commitment verification.")
            elif not commit_pubs.issubset(reveal_pubs):
                _fail_check(res, "UNREVEALED_COMMIT", "A sealed p4i/v2 commit was never revealed.")
            else:
                res.checks_passed.append("commit_reveal_consistent")

    # Validate each independent same-as-advertised verifier re-execution envelope
    matched_pubs: set[str] = set()
    mismatched_pubs: set[str] = set()
    seen_all_pubs: set[str] = set()

    for idx, env in enumerate(reexec_envs):
        if not isinstance(env, Mapping):
            _fail_check(res, "MALFORMED_REEXEC_ENVELOPE", f"reexec_envelopes[{idx}] is not an object.")
            continue
        v_pub = str(env.get("verifier_pubkey") or "").strip().lower()
        if not v_pub:
            _fail_check(res, "MISSING_VERIFIER_PUBKEY", f"reexec_envelopes[{idx}] missing verifier_pubkey.")
            continue
        if v_pub == worker_pub:
            _fail_check(
                res,
                "SELF_VERIFICATION_FORBIDDEN",
                f"Verifier pubkey {v_pub[:16]}... equals worker pubkey (self-verification rejected).",
            )
            continue
        if v_pub in seen_all_pubs:
            _fail_check(res, "DUPLICATE_VERIFIER_VOTE", f"Duplicate reexec vote from verifier {v_pub[:16]}...")
            continue
        seen_all_pubs.add(v_pub)

        v_w = str(env.get("model_weights_sha256") or "").strip().lower()
        v_t = str(env.get("chat_template_sha256") or "").strip().lower()
        if v_w != job_w:
            _fail_check(
                res,
                "VERIFIER_WEIGHTS_MISMATCH",
                f"Verifier {v_pub[:16]}... ran wrong model_weights_sha256.",
            )
            continue
        if v_t != job_t:
            _fail_check(
                res,
                "VERIFIER_TEMPLATE_MISMATCH",
                f"Verifier {v_pub[:16]}... ran wrong chat_template_sha256.",
            )
            continue

        v_verdict = str(env.get("verdict") or "").strip().upper()
        match_mode = str(env.get("match_mode") or "greedy_replay").strip().lower()
        ratio_bps = env.get("match_ratio_bps")
        gap_milli = env.get("max_logprob_gap_milli")

        if v_verdict == "MATCH":
            greedy_ok = is_exact_int(ratio_bps) and ratio_bps >= min_match_bps
            logprob_ok = (
                match_mode == "logprob_margin"
                and is_exact_int(gap_milli)
                and 0 <= gap_milli <= eps_margin_milli
            )
            if not (greedy_ok or logprob_ok):
                _fail_check(
                    res,
                    "INSUFFICIENT_MATCH_QUALITY",
                    f"Verifier {v_pub[:16]}... claimed MATCH without satisfying greedy ratio >= {min_match_bps} bps or logprob margin <= {eps_margin_milli} mn.",
                )
                continue
            matched_pubs.add(v_pub)
        elif v_verdict == "MISMATCH":
            mismatched_pubs.add(v_pub)
        else:
            _fail_check(res, "INVALID_VERIFIER_VERDICT", f"Unrecognized reexec verdict {v_verdict!r}.")

    res.matched_verifier_pubkeys = sorted(matched_pubs)
    res.mismatched_verifier_pubkeys = sorted(mismatched_pubs)

    total_votes = len(matched_pubs) + len(mismatched_pubs)
    if len(matched_pubs) < min_reexec_verifiers:
        _fail_check(
            res,
            "INSUFFICIENT_REEXEC_VERIFIERS",
            f"Only {len(matched_pubs)} independent same-model verifier(s) matched; need >= {min_reexec_verifiers}.",
        )
    else:
        res.checks_passed.append("min_reexec_verifiers_met")

    if len(mismatched_pubs) > 0:
        # Require strict >= 2/3 tie-breaker supermajority to override any mismatch
        if total_votes < 3 or (len(matched_pubs) * 3 < total_votes * 2):
            _fail_check(
                res,
                "REEXEC_MISMATCH_UNRESOLVED",
                f"Verifier mismatch detected ({len(matched_pubs)} match vs {len(mismatched_pubs)} mismatch; >=2/3 tie-breaker supermajority not met).",
            )
        else:
            res.checks_passed.append("tiebreaker_supermajority_passed")
    elif len(matched_pubs) >= min_reexec_verifiers:
        res.checks_passed.append("unanimous_same_model_match")


def _verify_zero_sum_accounting(res: ReceiptVerificationResult, acct: Mapping[str, Any]) -> None:
    int_fields = (
        "escrow_in",
        "worker_payout",
        "slash_burn",
    )
    opt_int_fields = (
        "verifier_payout",
        "challenger_bounty",
        "worker_bond_slashed",
        "supply_drift",
    )
    parsed: dict[str, int] = {}
    for k in int_fields:
        val = acct.get(k)
        if not is_exact_int(val) or val < 0:
            _fail_check(res, "ACCOUNTING_TYPE_ERROR", f"escrow_accounting.{k} must be non-negative exact int.")
            res.zero_sum_conserved = False
            return
        parsed[k] = val
    # Support both `payer_refund` (`pay4vwork/1.0`) and `buyer_refund` (`p4i/v2`)
    has_payer = "payer_refund" in acct
    has_buyer = "buyer_refund" in acct
    if not has_payer and not has_buyer:
        _fail_check(res, "ACCOUNTING_TYPE_ERROR", "escrow_accounting.payer_refund (or buyer_refund) is required.")
        res.zero_sum_conserved = False
        return
    if has_payer and has_buyer and acct["payer_refund"] != acct["buyer_refund"]:
        _fail_check(res, "ACCOUNTING_REFUND_CONFLICT", "payer_refund and buyer_refund disagree.")
        res.zero_sum_conserved = False
        return
    refund_val = acct["payer_refund"] if has_payer else acct["buyer_refund"]
    if not is_exact_int(refund_val) or refund_val < 0:
        _fail_check(res, "ACCOUNTING_TYPE_ERROR", "escrow_accounting.payer_refund must be non-negative exact int.")
        res.zero_sum_conserved = False
        return
    parsed["payer_refund"] = refund_val
    for k in opt_int_fields:
        val = acct.get(k, 0)
        if not is_exact_int(val):
            _fail_check(res, "ACCOUNTING_TYPE_ERROR", f"escrow_accounting.{k} must be an exact int.")
            res.zero_sum_conserved = False
            return
        if k != "supply_drift" and val < 0:
            _fail_check(res, "ACCOUNTING_NEGATIVE", f"escrow_accounting.{k} must be >= 0.")
            res.zero_sum_conserved = False
            return
        parsed[k] = val

    if parsed["supply_drift"] != 0:
        _fail_check(res, "ACCOUNTING_SUPPLY_DRIFT", f"Non-zero supply_drift={parsed['supply_drift']}.")
        res.zero_sum_conserved = False
        return
    if acct.get("zero_sum_conserved") is False or acct.get("equation_holds") is False:
        _fail_check(res, "ACCOUNTING_CONSERVATION_FLAG_FALSE", "Receipt accounting reports broken zero-sum conservation.")
        res.zero_sum_conserved = False
        return

    lhs = parsed["escrow_in"] + parsed["worker_bond_slashed"]
    rhs = (
        parsed["worker_payout"]
        + parsed["verifier_payout"]
        + parsed["challenger_bounty"]
        + parsed["slash_burn"]
        + parsed["payer_refund"]
    )
    if lhs != rhs:
        _fail_check(
            res,
            "ACCOUNTING_EQUATION_MISMATCH",
            f"Zero-sum satoshi equation failed: inflows ({lhs}) != outflows ({rhs}).",
        )
        res.zero_sum_conserved = False
        return

    res.zero_sum_conserved = True
    res.checks_passed.append("zero_sum_accounting_conserved")


# ---------------------------------------------------------------------------
# Core `OpenZooP4IProxyClient` (HTTP 402 Negotiator + Consensus Guard)
# ---------------------------------------------------------------------------


@dataclass
class ProxyConfig:
    """Configuration for `OpenZooP4IProxyClient`."""

    upstream_url: str = DEFAULT_UPSTREAM_URL
    caller_id: str = "openzoo-p4i-proxy"
    payer_id: str = "openzoo-buyer"
    rail_order: tuple[str, ...] = DEFAULT_RAIL_ORDER
    enforce_same_model_reexec: bool = True
    min_reexec_verifiers: int = DEFAULT_MIN_REEXEC_VERIFIERS
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS
    eps_margin_milli: int = DEFAULT_EPS_MARGIN_MILLI
    max_escrow_sats: int = DEFAULT_MAX_ESCROW_SATS
    max_qwork_work_factor: int = DEFAULT_MAX_QWORK_WORK_FACTOR
    max_zkapi_credits: int = DEFAULT_MAX_ZKAPI_CREDITS
    zkapi_mint_credits: int = DEFAULT_ZKAPI_MINT_CREDITS
    zkapi_sat_per_credit: int = DEFAULT_ZKAPI_SAT_PER_CREDIT
    auto_mint_zkapi: bool = True
    auto_fund_qwc: bool = False
    allow_remote_qwork_helper: bool = False
    default_verifier_bounty_sats: int = 250
    http_timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC
    receipt_cache_size: int = DEFAULT_RECEIPT_CACHE_SIZE


class ProxyError(Exception):
    """Structured error raised by `OpenZooP4IProxyClient` with HTTP status and code."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 502,
        code: str = "PROXY_ERROR",
        verification: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.verification = verification
        self.details = details or {}


class OpenZooP4IProxyClient:
    """Stateful client engine driving HTTP 402 negotiation & fail-closed `p4i/v2` checks."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        *,
        transport: HttpTransport | None = None,
        qwork_solver: QWorkSolver | None = None,
        zkapi_wallet: ZkapiVoucherWallet | None = None,
    ) -> None:
        self.config = config or ProxyConfig()
        self.upstream_url = self.config.upstream_url.rstrip("/")
        self._transport: HttpTransport = transport or stdlib_http_request
        self._qwork_solver: QWorkSolver | None = qwork_solver
        self.zkapi_wallet = zkapi_wallet or ZkapiVoucherWallet()

        self._lock = threading.RLock()
        self._receipt_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._stats: dict[str, Any] = {
            "started_at": int(time.time()),
            "requests_total": 0,
            "verified_served": 0,
            "rejected_unverified": 0,
            "rejected_slashed": 0,
            "http_402_challenges_seen": 0,
            "payments_by_rail": {"x402-qwork": 0, "zkapi": 0, "x402-qwc": 0},
            "total_escrow_sats_authorized": 0,
        }

    # -- Low-level JSON HTTP helpers --

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        url = f"{self.upstream_url}{path if path.startswith('/') else '/' + path}"
        hdrs: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"{PROXY_NAME}/{PROXY_VERSION}",
            "X-Caller-Id": self.config.caller_id,
            "X-P4I-Protocol": P4I_PROTOCOL_VERSION,
        }
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if extra_headers:
            hdrs.update(extra_headers)
        try:
            st, resp_hdrs, raw = self._transport(method, url, hdrs, body, self.config.http_timeout_sec)
        except Exception as exc:
            raise ProxyError(
                f"Upstream transport failure contacting {url}: {exc}",
                status=502,
                code="UPSTREAM_UNREACHABLE",
            ) from exc

        if not raw:
            return st, resp_hdrs, {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ProxyError(
                f"Upstream returned non-JSON response (HTTP {st}): {exc}",
                status=502,
                code="UPSTREAM_INVALID_JSON",
                details={"http_status": st},
            ) from exc
        if not isinstance(obj, dict):
            raise ProxyError(
                f"Upstream JSON body must be an object (HTTP {st})",
                status=502,
                code="UPSTREAM_INVALID_JSON",
                details={"http_status": st},
            )
        return st, resp_hdrs, obj

    def _cache_receipt(self, job_id: str, receipt: Mapping[str, Any], verification: ReceiptVerificationResult) -> None:
        if not job_id:
            return
        with self._lock:
            self._receipt_cache[job_id] = {
                "job_id": job_id,
                "cached_at": int(time.time()),
                "receipt": dict(receipt),
                "verification": verification.to_dict(),
            }
            self._receipt_cache.move_to_end(job_id)
            while len(self._receipt_cache) > max(16, self.config.receipt_cache_size):
                self._receipt_cache.popitem(last=False)

    def get_cached_receipt(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._receipt_cache.get(job_id)
            return dict(entry) if entry else None

    def fetch_receipt(self, job_id: str) -> dict[str, Any] | None:
        cached = self.get_cached_receipt(job_id)
        if cached is not None:
            return dict(cached["receipt"])
        st, _, data = self._request_json("GET", f"/v1/receipts/{urllib.parse.quote(job_id, safe='')}")
        if st == 200 and isinstance(data, dict) and data.get("job_id"):
            return data
        return None

    def stats_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "proxy": PROXY_NAME,
                "version": PROXY_VERSION,
                "protocol": P4I_PROTOCOL_VERSION,
                "upstream_url": self.upstream_url,
                "enforce_same_model_reexec": self.config.enforce_same_model_reexec,
                "rail_order": list(self.config.rail_order),
                "max_escrow_sats": self.config.max_escrow_sats,
                "max_qwork_work_factor": self.config.max_qwork_work_factor,
                "zkapi_remaining_credits": self.zkapi_wallet.total_remaining_credits(),
                "cached_receipts": len(self._receipt_cache),
                "stats": {
                    **self._stats,
                    "payments_by_rail": dict(self._stats["payments_by_rail"]),
                },
                "honesty_non_claims": list(HONESTY_NON_CLAIMS),
            }

    # -- Model Discovery (`GET /v1/models` & MCP `p4i_list_models`) --

    def list_models(
        self,
        *,
        consensus_only: bool = False,
        include_workers: bool = False,
    ) -> dict[str, Any]:
        """Discover active non-slashed models from upstream `/v1/workers` (fallback `/v1/models`)."""
        workers: list[dict[str, Any]] = []
        source = "upstream_workers"
        st, _, data = self._request_json("GET", "/v1/workers")
        if st == 200 and isinstance(data.get("workers"), list):
            workers = [w for w in data["workers"] if isinstance(w, dict)]
        else:
            st2, _, data2 = self._request_json("GET", "/v1/models")
            if st2 == 200 and isinstance(data2.get("data"), list):
                source = "upstream_models"
                for m in data2["data"]:
                    if isinstance(m, dict) and m.get("id"):
                        p4i_meta = m.get("p4i") if isinstance(m.get("p4i"), dict) else {}
                        workers.append(
                            {
                                "worker_id": str(m.get("id")),
                                "model_id": str(m.get("id")),
                                "lab": str(m.get("owned_by") or "openzoo"),
                                "status": "ACTIVE",
                                "pubkey_hex": str(p4i_meta.get("pubkey_hex") or m.get("id")),
                                "model_weights_sha256": str(p4i_meta.get("model_weights_sha256") or ""),
                                "chat_template_sha256": str(p4i_meta.get("chat_template_sha256") or ""),
                                "quote_sats": int(p4i_meta.get("min_quote_sats") or 0),
                                "active_peers_hint": int(p4i_meta.get("active_peers") or 1),
                            }
                        )
            else:
                raise ProxyError(
                    f"Unable to discover models from upstream (workers HTTP {st}, models HTTP {st2})",
                    status=502,
                    code="UPSTREAM_MODELS_UNAVAILABLE",
                )

        now_ts = int(time.time())
        grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
        for w in workers:
            status_val = str(w.get("status") or "ACTIVE").strip().upper()
            if status_val != "ACTIVE":
                continue
            model_id = str(w.get("model_id") or w.get("advertised_model_id") or "").strip()
            if not model_id:
                continue
            weights_sha = str(w.get("model_weights_sha256") or "").strip().lower()
            template_sha = str(w.get("chat_template_sha256") or "").strip().lower()
            key = (model_id, weights_sha, template_sha)
            entry = grouped.get(key)
            if entry is None:
                entry = {
                    "id": model_id,
                    "object": "model",
                    "created": int(w.get("registered_at") or now_ts),
                    "owned_by": str(w.get("lab") or "p4i-provider"),
                    "_pubkeys": set(),
                    "_quotes": [],
                    "_workers": [],
                    "_peers_hint": int(w.get("active_peers_hint") or 0),
                    "_weights_sha": weights_sha,
                    "_template_sha": template_sha,
                }
                grouped[key] = entry
            pub = str(w.get("pubkey_hex") or w.get("worker_id") or "").strip().lower()
            if pub:
                entry["_pubkeys"].add(pub)
            q_sats = w.get("quote_sats")
            if is_exact_int(q_sats) and q_sats >= 0:
                entry["_quotes"].append(q_sats)
            entry["_workers"].append(
                {
                    "worker_id": str(w.get("worker_id") or ""),
                    "pubkey_hex": pub,
                    "quote_sats": q_sats if is_exact_int(q_sats) else 0,
                    "bond_sats": w.get("bond_sats") if is_exact_int(w.get("bond_sats")) else 0,
                    "dialect": str(w.get("dialect") or "openai"),
                }
            )

        models_out: list[dict[str, Any]] = []
        for entry in grouped.values():
            peer_count = max(len(entry["_pubkeys"]), entry["_peers_hint"])
            consensus_ready = peer_count >= 2
            if consensus_only and not consensus_ready:
                continue
            p4i_block: dict[str, Any] = {
                "protocol": P4I_PROTOCOL_VERSION,
                "model_weights_sha256": entry["_weights_sha"],
                "chat_template_sha256": entry["_template_sha"],
                "active_peers": peer_count,
                "consensus_ready": consensus_ready,
                "min_quote_sats": min(entry["_quotes"]) if entry["_quotes"] else 0,
                "payment_rails": list(self.config.rail_order),
                "require_same_model_reexec": self.config.enforce_same_model_reexec,
            }
            if include_workers:
                p4i_block["workers"] = entry["_workers"]
            models_out.append(
                {
                    "id": entry["id"],
                    "object": "model",
                    "created": entry["created"],
                    "owned_by": entry["owned_by"],
                    "p4i": p4i_block,
                }
            )

        models_out.sort(key=lambda m: (not m["p4i"]["consensus_ready"], m["id"], m["p4i"]["model_weights_sha256"]))
        return {
            "object": "list",
            "source": source,
            "data": models_out,
        }

    # -- HTTP 402 Payment Rail Builders (`x402-qwork`, `zkapi`, `x402-qwc`) --

    def _build_payment_for_rail(
        self,
        rail: str,
        challenge: Mapping[str, Any],
        request_payload: Mapping[str, Any],
    ) -> tuple[dict[str, Any], dict[str, str], Callable[[], None] | None]:
        """Build `(payment_dict, payment_headers, on_admitted_callback)` for one rail."""
        accepted = challenge.get("accepted_rails")
        if not isinstance(accepted, Mapping) or rail not in accepted:
            raise ProxyError(f"Rail {rail!r} not offered in HTTP 402 challenge", status=402, code="RAIL_NOT_OFFERED")
        rail_spec = accepted[rail]
        if not isinstance(rail_spec, Mapping):
            raise ProxyError(f"Malformed {rail!r} rail challenge", status=502, code="MALFORMED_402_CHALLENGE")

        if rail == "x402-qwork":
            wf = rail_spec.get("work_factor", 1)
            require_exact_int(wf, "work_factor", minimum=1)
            if wf > self.config.max_qwork_work_factor:
                raise ProxyError(
                    f"x402-qwork work_factor {wf} exceeds local cap {self.config.max_qwork_work_factor}",
                    status=402,
                    code="QWORK_CAP_EXCEEDED",
                )
            exp = rail_spec.get("expires_at")
            if is_exact_int(exp) and exp < int(time.time()):
                raise ProxyError("x402-qwork challenge already expired", status=402, code="QWORK_EXPIRED")

            if self._qwork_solver is not None:
                solved = self._qwork_solver(dict(rail_spec))
            elif self.config.allow_remote_qwork_helper:
                st_m, _, m_data = self._request_json(
                    "POST",
                    "/v1/ui/mine-qwork",
                    payload={"payload": dict(request_payload), "work_factor": wf},
                )
                if st_m != 200 or not isinstance(m_data.get("payment"), Mapping):
                    raise ProxyError(
                        f"Remote QWork helper failed (HTTP {st_m})",
                        status=402,
                        code="QWORK_HELPER_FAILED",
                    )
                solved = dict(m_data["payment"])
            else:
                solved = mine_qwork_header80_stdlib(rail_spec)

            payment = {
                "rail": "x402-qwork",
                "challenge_id": str(solved.get("challenge_id") or rail_spec.get("challenge_id") or ""),
                "header80_hex": str(solved["header80_hex"]).lower(),
            }
            if "nonce" in solved:
                payment["nonce"] = int(solved["nonce"])
            hdr_b64 = b64_json_header(payment)
            hdrs = {
                "X-Payment-Rail": "x402-qwork",
                "X-Payment-Proof": hdr_b64,
                "X-QWork-Stamp": hdr_b64,
            }
            return payment, hdrs, None

        if rail == "zkapi":
            credits_req = rail_spec.get("credits_required", 1)
            require_exact_int(credits_req, "credits_required", minimum=1)
            if credits_req > self.config.max_zkapi_credits:
                raise ProxyError(
                    f"zkapi credits_required {credits_req} exceeds cap {self.config.max_zkapi_credits}",
                    status=402,
                    code="ZKAPI_CAP_EXCEEDED",
                )
            reserved = self.zkapi_wallet.reserve_payment(credits_req)
            if reserved is None:
                if not self.config.auto_mint_zkapi:
                    raise ProxyError("No zkapi voucher with sufficient remaining credits", status=402, code="ZKAPI_NO_VOUCHER")
                mint_ep = str(rail_spec.get("mint_endpoint") or "/v1/zkapi/mint")
                mint_credits = max(self.config.zkapi_mint_credits, credits_req)
                mint_sats = mint_credits * self.config.zkapi_sat_per_credit
                if mint_sats > self.config.max_escrow_sats:
                    raise ProxyError(
                        f"zkapi auto-mint cost {mint_sats} sats exceeds cap {self.config.max_escrow_sats}",
                        status=402,
                        code="ESCROW_CAP_EXCEEDED",
                    )
                commit_hex, blind_hex, h0_hex, chain_hex = ZkapiVoucherWallet.build_chain(mint_credits)
                st_mint, _, mint_resp = self._request_json(
                    "POST",
                    mint_ep,
                    payload={
                        "secret_commit_hex": commit_hex,
                        "total_credits": mint_credits,
                        "sat_per_credit": self.config.zkapi_sat_per_credit,
                        "payer_id": self.config.payer_id,
                    },
                )
                if st_mint not in (200, 201) or "merkle_root_hex" not in mint_resp:
                    raise ProxyError(
                        f"zkapi mint failed (HTTP {st_mint}): {mint_resp.get('message') or mint_resp.get('error')}",
                        status=402,
                        code="ZKAPI_MINT_FAILED",
                    )
                voucher = ZkapiVoucherRecord(
                    blinding_secret_hex=blind_hex,
                    h0_hex=h0_hex,
                    chain_hex=chain_hex,
                    total_credits=require_exact_int(mint_resp["total_credits"], "total_credits", minimum=1),
                    sat_per_credit=require_exact_int(mint_resp["sat_per_credit"], "sat_per_credit", minimum=0),
                    epoch=require_exact_int(mint_resp["epoch"], "epoch", minimum=0),
                    leaf_index=require_exact_int(mint_resp["leaf_index"], "leaf_index", minimum=0),
                    leaf_count=require_exact_int(mint_resp["leaf_count"], "leaf_count", minimum=1),
                    merkle_root_hex=str(mint_resp["merkle_root_hex"]).lower(),
                    merkle_proof=list(mint_resp["merkle_proof"]),
                )
                self.zkapi_wallet.add_voucher(voucher)
                reserved = self.zkapi_wallet.reserve_payment(credits_req)
                if reserved is None:
                    raise ProxyError("Failed to reserve newly minted zkapi voucher", status=500, code="ZKAPI_INTERNAL")

            voucher, payment = reserved
            hdr_b64 = b64_json_header(payment)
            hdrs = {
                "X-Payment-Rail": "zkapi",
                "X-Payment-Proof": hdr_b64,
                "X-ZKAPI-Voucher": hdr_b64,
            }

            def _commit_zk() -> None:
                self.zkapi_wallet.commit_spent(voucher, credits_req)

            return payment, hdrs, _commit_zk

        if rail == "x402-qwc":
            total_sats = rail_spec.get("total_escrow_sats")
            require_exact_int(total_sats, "total_escrow_sats", minimum=0)
            if total_sats > self.config.max_escrow_sats:
                raise ProxyError(
                    f"x402-qwc escrow {total_sats} sats exceeds local buyer cap {self.config.max_escrow_sats}",
                    status=402,
                    code="ESCROW_CAP_EXCEEDED",
                )
            if self.config.auto_fund_qwc and total_sats > 0:
                fund_ep = str(rail_spec.get("fund_endpoint") or "/v1/escrow/fund")
                st_f, _, f_resp = self._request_json(
                    "POST",
                    fund_ep,
                    payload={
                        "payer_id": self.config.payer_id,
                        "amount_sats": total_sats,
                        "funding_txid": f"p4i-fund-{secrets.token_hex(8)}",
                    },
                )
                if st_f not in (200, 201):
                    raise ProxyError(
                        f"x402-qwc auto-fund failed (HTTP {st_f}): {f_resp.get('message') or f_resp.get('error')}",
                        status=402,
                        code="QWC_FUND_FAILED",
                    )
            payment = {
                "rail": "x402-qwc",
                "payer_id": self.config.payer_id,
                "escrow_sats": total_sats,
                "deposit_id": f"dep-{secrets.token_hex(12)}",
            }
            hdr_b64 = b64_json_header(payment)
            hdrs = {
                "X-Payment-Rail": "x402-qwc",
                "X-Payment-Proof": hdr_b64,
                "X-QWC-Escrow": hdr_b64,
            }
            return payment, hdrs, None

        raise ProxyError(f"Unsupported payment rail {rail!r}", status=400, code="UNSUPPORTED_RAIL")

    # -- Verified Chat Completions (Negotiate 402 + Enforce Re-Exec + Fail-Closed) --

    def chat_completions(
        self,
        request_body: Mapping[str, Any],
        *,
        preferred_rail: str | None = None,
    ) -> dict[str, Any]:
        """Execute an OpenAI-compatible chat completion over `p4i/v2` with strict verification.

        Always:
          1. Enforces `require_same_model_reexec: True` (refuses explicit `False` in strict mode).
          2. Negotiates HTTP `402 Payment Required` automatically across configured rails.
          3. Runs `verify_p4i_receipt` before returning any assistant content.
          4. Raises `ProxyError(status=422)` if the output is unverified, slashed, or tampered.
        """
        with self._lock:
            self._stats["requests_total"] += 1

        if not isinstance(request_body, Mapping):
            raise ProxyError("Request body must be a JSON object", status=400, code="INVALID_REQUEST")

        # Extract optional p4i policy overrides (top-level or nested under `p4i` / `extra_body`)
        p4i_opts: dict[str, Any] = {}
        for container_key in ("extra_body", "p4i"):
            sub = request_body.get(container_key)
            if isinstance(sub, Mapping):
                p4i_opts.update(sub)

        explicit_reexec = request_body.get(
            "require_same_model_reexec",
            p4i_opts.get("require_same_model_reexec", None),
        )
        if explicit_reexec is False and self.config.enforce_same_model_reexec:
            raise ProxyError(
                "Proxy policy forbids disabling `require_same_model_reexec`.",
                status=400,
                code="POLICY_REEXEC_REQUIRED",
            )
        require_reexec = True if self.config.enforce_same_model_reexec else bool(
            True if explicit_reexec is None else explicit_reexec
        )

        try:
            messages = normalize_messages(
                messages=request_body.get("messages"),
                prompt=request_body.get("prompt"),
            )
        except ValueError as exc:
            raise ProxyError(str(exc), status=400, code="INVALID_MESSAGES") from exc

        model_id = str(request_body.get("model") or p4i_opts.get("model") or "").strip()
        if not model_id:
            # Auto-pick first consensus-ready model if caller omitted `model`
            catalog = self.list_models(consensus_only=False)
            data_list = catalog.get("data") or []
            if not data_list:
                raise ProxyError("No active models available on upstream exchange", status=503, code="NO_ACTIVE_MODELS")
            model_id = str(data_list[0]["id"])

        raw_max_tokens = request_body.get("max_tokens", request_body.get("max_completion_tokens", 256))
        try:
            max_tokens = require_exact_int(raw_max_tokens, "max_tokens", minimum=1)
        except ValueError as exc:
            raise ProxyError(str(exc), status=400, code="INVALID_MAX_TOKENS") from exc

        raw_seed = request_body.get("seed", p4i_opts.get("seed", 42))
        try:
            seed = require_exact_int(raw_seed, "seed", minimum=0)
        except ValueError as exc:
            raise ProxyError(str(exc), status=400, code="INVALID_SEED") from exc

        temp = request_body.get("temperature", 0)
        if isinstance(temp, bool) or not isinstance(temp, (int, float)):
            raise ProxyError("temperature must be numeric", status=400, code="INVALID_TEMPERATURE")
        top_k = p4i_opts.get("top_k", 1)
        if not is_exact_int(top_k) or top_k < 1:
            top_k = 1

        decoding_spec = {
            "temperature": 0 if temp == 0 else temp,
            "seed": seed,
            "max_tokens": max_tokens,
            "top_k": top_k,
        }
        expected_context_sha = compute_context_sha256(messages, decoding_spec)

        min_verifiers = p4i_opts.get("min_reexec_verifiers", request_body.get("min_reexec_verifiers", self.config.min_reexec_verifiers))
        try:
            min_verifiers_int = require_exact_int(min_verifiers, "min_reexec_verifiers", minimum=1)
        except ValueError as exc:
            raise ProxyError(str(exc), status=400, code="INVALID_MIN_VERIFIERS") from exc

        expected_weights = str(
            request_body.get("expected_model_weights_sha256")
            or p4i_opts.get("expected_model_weights_sha256")
            or request_body.get("model_weights_sha256")
            or ""
        ).strip().lower() or None
        expected_template = str(
            request_body.get("expected_chat_template_sha256")
            or p4i_opts.get("expected_chat_template_sha256")
            or request_body.get("chat_template_sha256")
            or ""
        ).strip().lower() or None

        verifier_bounty_sats = request_body.get(
            "verifier_bounty_sats",
            p4i_opts.get("verifier_bounty_sats", self.config.default_verifier_bounty_sats),
        )
        try:
            verifier_bounty_int = require_exact_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0)
        except ValueError as exc:
            raise ProxyError(str(exc), status=400, code="INVALID_VERIFIER_BOUNTY") from exc

        # Build canonical upstream payload (ALWAYS non-streaming upstream so we NEVER leak unverified tokens)
        upstream_payload: dict[str, Any] = {
            "protocol": P4I_PROTOCOL_VERSION,
            "model": model_id,
            "messages": messages,
            "temperature": decoding_spec["temperature"],
            "seed": seed,
            "max_tokens": max_tokens,
            "stream": False,
            "require_same_model_reexec": require_reexec,
            "min_reexec_verifiers": min_verifiers_int,
            "verifier_bounty_sats": verifier_bounty_int,
            "decoding_spec": decoding_spec,
            "context_sha256": expected_context_sha,
        }
        if expected_weights:
            upstream_payload["model_weights_sha256"] = expected_weights
        if expected_template:
            upstream_payload["chat_template_sha256"] = expected_template
        if isinstance(request_body.get("tools"), list):
            upstream_payload["tools"] = request_body["tools"]
        if request_body.get("worker_id"):
            upstream_payload["worker_id"] = str(request_body["worker_id"])

        # Determine rail order
        req_rail = (preferred_rail or str(request_body.get("payment_rail") or p4i_opts.get("payment_rail") or "auto")).strip().lower()
        if req_rail and req_rail != "auto":
            if req_rail not in VALID_RAILS:
                raise ProxyError(f"Unsupported payment_rail {req_rail!r}", status=400, code="UNSUPPORTED_RAIL")
            rails_to_try: tuple[str, ...] = (req_rail,)
        else:
            rails_to_try = self.config.rail_order

        # Step 1: Send unauthenticated request (or discover 402 challenge)
        st, resp_hdrs, resp_body = self._request_json("POST", "/v1/chat/completions", payload=upstream_payload)
        used_rail = ""
        rail_errors: list[dict[str, str]] = []

        # Step 2: Automatic HTTP 402 negotiation across configured rails
        if st == 402:
            with self._lock:
                self._stats["http_402_challenges_seen"] += 1
            challenge = resp_body
            settled_http = False
            for rail in rails_to_try:
                accepted = challenge.get("accepted_rails")
                if not isinstance(accepted, Mapping) or rail not in accepted:
                    rail_errors.append({"rail": rail, "error": "not_offered_by_upstream"})
                    continue
                try:
                    payment_obj, pay_hdrs, on_admitted = self._build_payment_for_rail(
                        rail, challenge, upstream_payload
                    )
                except ProxyError as exc:
                    rail_errors.append({"rail": rail, "error": f"{exc.code}: {exc}"})
                    continue

                paid_payload = dict(upstream_payload)
                paid_payload["payment"] = payment_obj
                st2, resp_hdrs2, resp_body2 = self._request_json(
                    "POST",
                    "/v1/chat/completions",
                    payload=paid_payload,
                    extra_headers=pay_hdrs,
                )
                if st2 == 402:
                    rail_errors.append(
                        {
                            "rail": rail,
                            "error": str(resp_body2.get("error") or resp_body2.get("message") or "payment_rejected_402"),
                        }
                    )
                    # Refresh challenge if upstream returned updated terms
                    if isinstance(resp_body2.get("accepted_rails"), Mapping):
                        challenge = resp_body2
                    continue
                # Payment was admitted by upstream (even if work later gets slashed with 422!)
                if on_admitted is not None:
                    on_admitted()
                used_rail = rail
                with self._lock:
                    self._stats["payments_by_rail"][rail] = self._stats["payments_by_rail"].get(rail, 0) + 1
                    if rail == "x402-qwc" and is_exact_int(payment_obj.get("escrow_sats")):
                        self._stats["total_escrow_sats_authorized"] += payment_obj["escrow_sats"]
                    elif rail == "zkapi" and is_exact_int(payment_obj.get("steps")) and is_exact_int(payment_obj.get("sat_per_credit")):
                        self._stats["total_escrow_sats_authorized"] += payment_obj["steps"] * payment_obj["sat_per_credit"]
                st, resp_hdrs, resp_body = st2, resp_hdrs2, resp_body2
                settled_http = True
                break

            if not settled_http:
                raise ProxyError(
                    "HTTP 402 Payment Required negotiation failed across all allowed rails.",
                    status=402,
                    code="PAYMENT_NEGOTIATION_FAILED",
                    details={"attempted_rails": rail_errors, "last_challenge": challenge},
                )

        # Step 3: Extract receipt and assistant text, then run fail-closed verification
        receipt = resp_body.get("pay4vwork_receipt") or resp_body.get("p4i_receipt")
        assistant_text: str | None = None
        choices = resp_body.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
            msg = choices[0].get("message")
            if isinstance(msg, Mapping) and isinstance(msg.get("content"), str):
                assistant_text = msg["content"]

        # Upstream explicitly rejected/slashed (e.g. HTTP 422)
        if st != 200:
            v_res = verify_p4i_receipt(
                receipt,
                expected_output_text=None,
                expected_model_id=model_id,
                expected_model_weights_sha256=expected_weights,
                expected_chat_template_sha256=expected_template,
                expected_context_sha256=expected_context_sha,
                require_same_model_reexec=require_reexec,
                min_reexec_verifiers=min_verifiers_int,
                min_match_bps=self.config.min_match_bps,
                eps_margin_milli=self.config.eps_margin_milli,
            )
            with self._lock:
                if v_res.rejection_code == "WORKER_SLASHED" or v_res.fraud_proof_present or st == 422:
                    self._stats["rejected_slashed"] += 1
                else:
                    self._stats["rejected_unverified"] += 1
            if isinstance(receipt, Mapping) and receipt.get("job_id"):
                self._cache_receipt(str(receipt["job_id"]), receipt, v_res)
            err_msg = (
                f"Refused unverified/slashed upstream output (HTTP {st}, verdict={v_res.verdict}, "
                f"reason={v_res.rejection_code or 'UPSTREAM_REJECTED'})."
            )
            raise ProxyError(
                err_msg,
                status=422 if st in (422, 200) else st,
                code=v_res.rejection_code or "UPSTREAM_VERIFICATION_REJECTED",
                verification=v_res.to_dict(),
                details={"upstream_status": st, "upstream_error": resp_body.get("error")},
            )

        # Upstream returned HTTP 200 — STILL run full local fail-closed receipt verification!
        v_res = verify_p4i_receipt(
            receipt,
            expected_output_text=assistant_text,
            expected_model_id=model_id,
            expected_model_weights_sha256=expected_weights,
            expected_chat_template_sha256=expected_template,
            expected_context_sha256=expected_context_sha,
            require_same_model_reexec=require_reexec,
            min_reexec_verifiers=min_verifiers_int,
            min_match_bps=self.config.min_match_bps,
            eps_margin_milli=self.config.eps_margin_milli,
        )
        if not v_res.verified:
            with self._lock:
                if v_res.rejection_code == "WORKER_SLASHED" or v_res.fraud_proof_present:
                    self._stats["rejected_slashed"] += 1
                else:
                    self._stats["rejected_unverified"] += 1
            if isinstance(receipt, Mapping) and receipt.get("job_id"):
                self._cache_receipt(str(receipt["job_id"]), receipt, v_res)
            raise ProxyError(
                f"Refused to return unverified output: {v_res.rejection_code} ({'; '.join(v_res.reasons)})",
                status=422,
                code=v_res.rejection_code or "RECEIPT_VERIFICATION_FAILED",
                verification=v_res.to_dict(),
            )

        if assistant_text is None:
            with self._lock:
                self._stats["rejected_unverified"] += 1
            raise ProxyError(
                "Upstream returned verified receipt without OpenAI choices[0].message.content.",
                status=502,
                code="MISSING_ASSISTANT_CONTENT",
                verification=v_res.to_dict(),
            )

        if isinstance(receipt, Mapping) and receipt.get("job_id"):
            self._cache_receipt(str(receipt["job_id"]), receipt, v_res)

        with self._lock:
            self._stats["verified_served"] += 1

        # Return standard OpenAI chat.completion object annotated with verified p4i metadata
        out = dict(resp_body)
        out["p4i_verification"] = {
            **v_res.to_dict(),
            "negotiated_payment_rail": used_rail or v_res.payment_rail,
            "require_same_model_reexec": require_reexec,
        }
        return out


# ---------------------------------------------------------------------------
# OpenAI-Compatible Local HTTP Proxy Server
# ---------------------------------------------------------------------------


class OpenZooP4IHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded local OpenAI-compatible HTTP proxy for `p4i/v2` consensus."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        client: OpenZooP4IProxyClient,
        *,
        cors_origin: str = "*",
    ) -> None:
        self.proxy_client = client
        self.cors_origin = cors_origin
        super().__init__(server_address, _OpenZooP4IHTTPHandler)


class _OpenZooP4IHTTPHandler(http.server.BaseHTTPRequestHandler):
    server: OpenZooP4IHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _cors_headers(self) -> dict[str, str]:
        return {
            "Access-Control-Allow-Origin": self.server.cors_origin,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, X-Caller-Id, X-Payment-Rail",
            "Access-Control-Expose-Headers": (
                "X-P4I-Protocol, X-P4I-Verified, X-P4I-Verdict, X-P4I-Job-Id, "
                "X-P4I-Payment-Rail, X-P4I-Model-Weights-SHA256, X-P4I-Verifiers-Matched, "
                "X-P4I-Rejection-Reason"
            ),
        }

    def _send_json(
        self,
        status: int,
        obj: Mapping[str, Any],
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-P4I-Protocol", P4I_PROTOCOL_VERSION)
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_verified_sse(self, completion: Mapping[str, Any], headers: Mapping[str, str]) -> None:
        """Emit OpenAI SSE chunks ONLY AFTER full consensus verification succeeds."""
        cmpl_id = str(completion.get("id") or f"chatcmpl-p4i-{int(time.time())}")
        created = int(completion.get("created") or time.time())
        model_id = str(completion.get("model") or "")
        content = ""
        choices = completion.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
            msg = choices[0].get("message")
            if isinstance(msg, Mapping):
                content = str(msg.get("content") or "")

        chunks: list[bytes] = []
        role_chunk = {
            "id": cmpl_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model_id,
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": content}, "finish_reason": None}],
        }
        end_chunk = {
            "id": cmpl_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model_id,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "p4i_verification": completion.get("p4i_verification"),
        }
        chunks.append(f"data: {json.dumps(role_chunk, separators=(',', ':'), ensure_ascii=False)}\n\n".encode("utf-8"))
        chunks.append(f"data: {json.dumps(end_chunk, separators=(',', ':'), ensure_ascii=False)}\n\n".encode("utf-8"))
        chunks.append(b"data: [DONE]\n\n")
        payload = b"".join(chunks)

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-P4I-Protocol", P4I_PROTOCOL_VERSION)
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ProxyError("Invalid Content-Length header", status=400, code="INVALID_CONTENT_LENGTH") from exc
        if length < 0 or length > MAX_HTTP_BODY_BYTES:
            raise ProxyError(f"Body size exceeds {MAX_HTTP_BODY_BYTES} bytes", status=413, code="BODY_TOO_LARGE")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ProxyError(f"Malformed JSON body: {exc}", status=400, code="INVALID_JSON") from exc
        if not isinstance(obj, dict):
            raise ProxyError("JSON body must be an object", status=400, code="INVALID_JSON")
        return obj

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query)
        client = self.server.proxy_client

        try:
            if path in ("/", "/health", "/v1/proxy/status"):
                self._send_json(200, client.stats_snapshot())
                return
            if path in ("/v1/models", "/models"):
                consensus_only = (qs.get("consensus_only", ["false"])[0].lower() in ("1", "true", "yes"))
                include_workers = (qs.get("include_workers", ["false"])[0].lower() in ("1", "true", "yes"))
                self._send_json(
                    200,
                    client.list_models(consensus_only=consensus_only, include_workers=include_workers),
                )
                return
            if path.startswith("/v1/models/"):
                wanted = urllib.parse.unquote(path[len("/v1/models/") :])
                cat = client.list_models()
                for m in cat.get("data", []):
                    if m.get("id") == wanted:
                        self._send_json(200, m)
                        return
                self._send_json(404, {"error": {"message": f"Model {wanted!r} not found", "type": "not_found", "code": "MODEL_NOT_FOUND"}})
                return
            if path.startswith("/v1/receipts/"):
                jid = urllib.parse.unquote(path[len("/v1/receipts/") :])
                rec = client.fetch_receipt(jid)
                if rec is None:
                    self._send_json(404, {"error": {"message": f"Receipt {jid!r} not found", "type": "not_found", "code": "RECEIPT_NOT_FOUND"}})
                    return
                v_res = verify_p4i_receipt(
                    rec,
                    require_same_model_reexec=client.config.enforce_same_model_reexec,
                    min_reexec_verifiers=client.config.min_reexec_verifiers,
                )
                self._send_json(200, {"receipt": rec, "p4i_verification": v_res.to_dict()})
                return
            self._send_json(404, {"error": {"message": f"Route {path!r} not found", "type": "not_found", "code": "NOT_FOUND"}})
        except ProxyError as exc:
            self._send_json(
                exc.status,
                {
                    "error": {"message": str(exc), "type": "p4i_proxy_error", "code": exc.code},
                    "p4i_verification": exc.verification,
                    "details": exc.details,
                },
                extra_headers={"X-P4I-Verified": "false", "X-P4I-Rejection-Reason": exc.code},
            )

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        client = self.server.proxy_client

        try:
            body = self._read_json_body()
            if path in ("/v1/chat/completions", "/chat/completions"):
                want_stream = bool(body.get("stream", False))
                pref_rail = (self.headers.get("X-Payment-Rail") or "").strip().lower() or None
                completion = client.chat_completions(body, preferred_rail=pref_rail)
                v_meta = completion.get("p4i_verification") or {}
                extra_hdrs = {
                    "X-P4I-Verified": "true",
                    "X-P4I-Verdict": str(v_meta.get("verdict") or ""),
                    "X-P4I-Job-Id": str(v_meta.get("job_id") or ""),
                    "X-P4I-Payment-Rail": str(v_meta.get("negotiated_payment_rail") or ""),
                    "X-P4I-Model-Weights-SHA256": str(v_meta.get("model_weights_sha256") or ""),
                    "X-P4I-Verifiers-Matched": str(v_meta.get("matched_verifiers_count") or 0),
                }
                if want_stream:
                    self._send_verified_sse(completion, extra_hdrs)
                else:
                    self._send_json(200, completion, extra_headers=extra_hdrs)
                return

            if path == "/v1/verify-receipt":
                rec = body.get("receipt")
                if rec is None and body.get("job_id"):
                    rec = client.fetch_receipt(str(body["job_id"]))
                v_res = verify_p4i_receipt(
                    rec,
                    expected_output_text=body.get("expected_output_text"),
                    expected_model_id=body.get("expected_model_id"),
                    expected_model_weights_sha256=body.get("expected_model_weights_sha256"),
                    expected_chat_template_sha256=body.get("expected_chat_template_sha256"),
                    expected_context_sha256=body.get("expected_context_sha256"),
                    require_same_model_reexec=bool(body.get("require_same_model_reexec", True)),
                    min_reexec_verifiers=int(body.get("min_reexec_verifiers", client.config.min_reexec_verifiers)),
                    min_match_bps=int(body.get("min_match_bps", client.config.min_match_bps)),
                )
                self._send_json(200, v_res.to_dict(), extra_headers={"X-P4I-Verified": "true" if v_res.verified else "false"})
                return

            self._send_json(404, {"error": {"message": f"Route {path!r} not found", "type": "not_found", "code": "NOT_FOUND"}})
        except ProxyError as exc:
            self._send_json(
                exc.status,
                {
                    "error": {
                        "message": str(exc),
                        "type": "p4i_verification_failed" if exc.status == 422 else "p4i_proxy_error",
                        "code": exc.code,
                    },
                    "p4i_verification": exc.verification,
                    "details": exc.details,
                },
                extra_headers={"X-P4I-Verified": "false", "X-P4I-Rejection-Reason": exc.code},
            )
        except Exception as exc:
            self._send_json(
                500,
                {"error": {"message": str(exc), "type": "internal_error", "code": "INTERNAL_ERROR"}},
                extra_headers={"X-P4I-Verified": "false", "X-P4I-Rejection-Reason": "INTERNAL_ERROR"},
            )


# ---------------------------------------------------------------------------
# Stdio JSON-RPC 2.0 MCP Server (`p4i_infer_verified`, `p4i_verify_receipt`, `p4i_list_models`)
# ---------------------------------------------------------------------------


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _write_mcp_message(stdout: Any, obj: Any, *, framed: bool = False) -> None:
    encoded = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stdout.write(header)
        stdout.write(encoded)
    else:
        stdout.write(encoded + b"\n")
    stdout.flush()


MCP_RESOURCE_CONFIG_URI = "p4i://proxy/config"
MCP_RESOURCE_SCOPE_URI = "p4i://proxy/honesty-scope"


class OpenZooP4IMCPServer:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server for `p4i/v2` consensus inference."""

    def __init__(self, client: OpenZooP4IProxyClient, *, verbose: bool = False) -> None:
        self.client = client
        self.verbose = verbose
        self.initialized = False
        self.protocol_version = DEFAULT_MCP_VERSION

    def _log(self, msg: str) -> None:
        if self.verbose:
            sys.stderr.write(f"[{PROXY_NAME}] {msg}\n")
            sys.stderr.flush()

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "p4i_infer_verified",
                "description": (
                    "Run OpenAI-compatible chat inference through a p4i/v2 same-as-advertised consensus "
                    "exchange. Automatically attaches require_same_model_reexec=true, negotiates HTTP 402 "
                    "(x402-qwork, zkapi, or x402-qwc), verifies independent peer re-execution and zero-sum "
                    "accounting, and refuses to return unverified or slashed outputs."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "messages": {
                            "type": "array",
                            "description": "Chat messages as [{role, content}]. Required unless `prompt` is provided.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "role": {"type": "string"},
                                    "content": {"type": "string"},
                                },
                                "required": ["role", "content"],
                            },
                        },
                        "prompt": {
                            "type": "string",
                            "description": "Single user prompt convenience alternative to `messages`.",
                        },
                        "model": {
                            "type": "string",
                            "description": "Advertised model ID (auto-selects first active model if omitted).",
                        },
                        "max_tokens": {"type": "integer", "minimum": 1, "default": 256},
                        "temperature": {"type": "number", "minimum": 0, "default": 0},
                        "seed": {"type": "integer", "minimum": 0, "default": 42},
                        "expected_model_weights_sha256": {
                            "type": "string",
                            "description": "Optional 64-hex SHA-256 pin for the advertised model weights.",
                        },
                        "expected_chat_template_sha256": {
                            "type": "string",
                            "description": "Optional 64-hex SHA-256 pin for the chat template.",
                        },
                        "min_reexec_verifiers": {"type": "integer", "minimum": 1, "default": 1},
                        "payment_rail": {
                            "type": "string",
                            "enum": ["auto", "x402-qwork", "zkapi", "x402-qwc"],
                            "default": "auto",
                        },
                        "verifier_bounty_sats": {"type": "integer", "minimum": 0},
                    },
                },
            },
            {
                "name": "p4i_verify_receipt",
                "description": (
                    "Fail-closed verification of a p4i/v2 same-as-advertised consensus receipt (supplied "
                    "inline as `receipt` or fetched by `job_id`). Checks non-slashed settlement, independent "
                    "verifier pubkeys (anti-self-verification), exact model_weights_sha256 + chat_template_sha256 "
                    "match, optional output SHA-256 binding, and exact-integer zero-sum satoshi conservation."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "receipt": {
                            "type": "object",
                            "description": "Full p4i/v2 or pay4vwork receipt JSON object.",
                        },
                        "job_id": {
                            "type": "string",
                            "description": "Job ID to fetch from local proxy cache or upstream /v1/receipts/<job_id>.",
                        },
                        "expected_output_text": {
                            "type": "string",
                            "description": "Optional assistant output text to verify against claim_envelope.output_sha256.",
                        },
                        "expected_model_weights_sha256": {"type": "string"},
                        "expected_chat_template_sha256": {"type": "string"},
                        "expected_context_sha256": {"type": "string"},
                        "min_reexec_verifiers": {"type": "integer", "minimum": 1, "default": 1},
                        "min_match_bps": {"type": "integer", "minimum": 0, "maximum": 10000, "default": 9500},
                    },
                },
            },
            {
                "name": "p4i_list_models",
                "description": (
                    "List active non-slashed models advertised by the upstream p4i/v2 exchange, including "
                    "pinned model_weights_sha256, chat_template_sha256, independent active peer counts, "
                    "consensus_ready (>=2 distinct same-model peers), and supported HTTP 402 payment rails."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "consensus_only": {
                            "type": "boolean",
                            "default": False,
                            "description": "When true, return only models with >= 2 distinct same-model peers.",
                        },
                        "include_workers": {
                            "type": "boolean",
                            "default": False,
                            "description": "When true, include per-worker pubkey, bond, and quote metadata.",
                        },
                    },
                },
            },
        ]

    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": MCP_RESOURCE_CONFIG_URI,
                "name": "p4i-proxy-config",
                "description": "Current p4i-openzoo-mcp proxy policy, payment rail preferences, and counters.",
                "mimeType": "application/json",
            },
            {
                "uri": MCP_RESOURCE_SCOPE_URI,
                "name": "p4i-honesty-scope",
                "description": "Verification scope and explicit non-claims for p4i/v2 consensus inference.",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> dict[str, Any]:
        if uri == MCP_RESOURCE_CONFIG_URI:
            body = json.dumps(self.client.stats_snapshot(), indent=2, ensure_ascii=False)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]}
        if uri == MCP_RESOURCE_SCOPE_URI:
            body = json.dumps(
                {"protocol": P4I_PROTOCOL_VERSION, "honesty_non_claims": list(HONESTY_NON_CLAIMS)},
                indent=2,
                ensure_ascii=False,
            )
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]}
        raise KeyError(f"Unknown resource URI: {uri}")

    @staticmethod
    def _tool_response(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": is_error,
        }

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            raise ValueError("Tool arguments must be a JSON object")

        if name == "p4i_infer_verified":
            try:
                pref_rail = str(args.get("payment_rail") or "auto").strip().lower()
                completion = self.client.chat_completions(args, preferred_rail=pref_rail)
                content = completion["choices"][0]["message"]["content"]
                v_meta = completion["p4i_verification"]
                receipt = completion.get("pay4vwork_receipt") or completion.get("p4i_receipt")
                return self._tool_response(
                    {
                        "verified": True,
                        "model": completion.get("model"),
                        "content": content,
                        "job_id": v_meta.get("job_id"),
                        "verdict": v_meta.get("verdict"),
                        "payment_rail": v_meta.get("negotiated_payment_rail"),
                        "model_weights_sha256": v_meta.get("model_weights_sha256"),
                        "matched_verifier_pubkeys": v_meta.get("matched_verifier_pubkeys"),
                        "p4i_verification": v_meta,
                        "receipt": receipt,
                    },
                    is_error=False,
                )
            except ProxyError as exc:
                return self._tool_response(
                    {
                        "verified": False,
                        "refused": True,
                        "error_code": exc.code,
                        "message": str(exc),
                        "p4i_verification": exc.verification,
                        "details": exc.details,
                    },
                    is_error=True,
                )

        if name == "p4i_verify_receipt":
            receipt = args.get("receipt")
            if receipt is None and args.get("job_id"):
                try:
                    receipt = self.client.fetch_receipt(str(args["job_id"]))
                except ProxyError as exc:
                    return self._tool_response(
                        {"verified": False, "error_code": exc.code, "message": str(exc)},
                        is_error=True,
                    )
                if receipt is None:
                    return self._tool_response(
                        {
                            "verified": False,
                            "rejection_code": "RECEIPT_NOT_FOUND",
                            "message": f"Receipt {args['job_id']!r} not found in cache or upstream.",
                        },
                        is_error=False,
                    )
            try:
                min_v = require_exact_int(args.get("min_reexec_verifiers", self.client.config.min_reexec_verifiers), "min_reexec_verifiers", minimum=1)
                min_bps = require_exact_int(args.get("min_match_bps", self.client.config.min_match_bps), "min_match_bps", minimum=0)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
            v_res = verify_p4i_receipt(
                receipt,
                expected_output_text=args.get("expected_output_text"),
                expected_model_id=args.get("expected_model_id"),
                expected_model_weights_sha256=args.get("expected_model_weights_sha256"),
                expected_chat_template_sha256=args.get("expected_chat_template_sha256"),
                expected_context_sha256=args.get("expected_context_sha256"),
                require_same_model_reexec=True,
                min_reexec_verifiers=min_v,
                min_match_bps=min_bps,
            )
            return self._tool_response(v_res.to_dict(), is_error=False)

        if name == "p4i_list_models":
            try:
                catalog = self.client.list_models(
                    consensus_only=bool(args.get("consensus_only", False)),
                    include_workers=bool(args.get("include_workers", False)),
                )
                return self._tool_response(catalog, is_error=False)
            except ProxyError as exc:
                return self._tool_response(
                    {"error_code": exc.code, "message": str(exc)},
                    is_error=True,
                )

        raise LookupError(f"Unknown MCP tool: {name!r}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return _rpc_error(None, -32600, "Invalid Request: expected JSON object")
        if msg.get("jsonrpc") != "2.0":
            return _rpc_error(msg.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'")

        has_id = "id" in msg
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params", {})

        if not isinstance(method, str):
            return _rpc_error(req_id if has_id else None, -32600, "Invalid Request: missing string `method`")

        # Notifications MUST NOT receive a response
        if not has_id:
            if method == "notifications/initialized":
                self.initialized = True
                self._log("initialized")
            return None

        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "Invalid params: expected object")

        if method == "initialize":
            req_ver = params.get("protocolVersion")
            self.protocol_version = (
                req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_MCP_VERSIONS else DEFAULT_MCP_VERSION
            )
            return _rpc_result(
                req_id,
                {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": PROXY_NAME, "version": PROXY_VERSION},
                    "instructions": (
                        "Drop-in p4i/v2 same-as-advertised consensus inference MCP server. "
                        "Negotiates HTTP 402 (x402-qwork / zkapi / x402-qwc), enforces "
                        "require_same_model_reexec=true, and refuses unverified or slashed outputs."
                    ),
                },
            )

        if method == "ping":
            return _rpc_result(req_id, {})

        if method == "tools/list":
            return _rpc_result(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return _rpc_error(req_id, -32602, "Invalid params: missing tool `name`")
            try:
                result = self.call_tool(tool_name, tool_args)
            except (LookupError, ValueError) as exc:
                return _rpc_error(req_id, -32602, str(exc))
            return _rpc_result(req_id, result)

        if method == "resources/list":
            return _rpc_result(req_id, {"resources": self.list_resources()})

        if method == "resources/templates/list":
            return _rpc_result(req_id, {"resourceTemplates": []})

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return _rpc_error(req_id, -32602, "Invalid params: missing resource `uri`")
            try:
                return _rpc_result(req_id, self.read_resource(uri))
            except KeyError as exc:
                return _rpc_error(req_id, -32002, str(exc))

        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(self, *, stdin: Any = None, stdout: Any = None) -> int:
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer
        self._log(f"stdio MCP ready (upstream={self.client.upstream_url})")
        while True:
            raw_line = in_stream.readline()
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            framed = False
            if stripped.lower().startswith(b"content-length:"):
                framed = True
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    _write_mcp_message(out_stream, _rpc_error(None, -32700, "Invalid Content-Length header"), framed=False)
                    continue
                while True:
                    hdr = in_stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                payload_bytes = in_stream.read(length)
                if len(payload_bytes) < length:
                    break
            else:
                payload_bytes = stripped

            try:
                msg = json.loads(payload_bytes.decode("utf-8"))
            except Exception as exc:
                _write_mcp_message(out_stream, _rpc_error(None, -32700, f"Parse error: {exc}"), framed=framed)
                continue

            if isinstance(msg, list):
                responses = [r for sub in msg if (r := self.handle_message(sub)) is not None]
                if responses:
                    _write_mcp_message(out_stream, responses, framed=framed)
            else:
                res = self.handle_message(msg)
                if res is not None:
                    _write_mcp_message(out_stream, res, framed=framed)

        return 0


# ---------------------------------------------------------------------------
# Drop-In Client Config Generator (Cursor, Claude Code, Codex, aider, OpenWebUI)
# ---------------------------------------------------------------------------


def build_client_config_examples(
    *,
    proxy_url: str = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}/v1",
    upstream_url: str = DEFAULT_UPSTREAM_URL,
) -> dict[str, Any]:
    """Generate portable zero-secret client snippets for major coding & chat tools."""
    mcp_entry = {
        "command": "python3",
        "args": ["-B", "openzoo_p4i_proxy.py", "--mode", "mcp", "--upstream-url", upstream_url],
    }
    return {
        "cursor": {
            "openai_base_url": proxy_url,
            "api_key_placeholder": "p4i-no-key-required",
            "mcp_json": {"mcpServers": {"p4i-openzoo": mcp_entry}},
        },
        "claude_code": {
            "mcp_json": {"mcpServers": {"p4i-openzoo": mcp_entry}},
        },
        "codex": {
            "openai_base_url": proxy_url,
            "env": {"OPENAI_BASE_URL": proxy_url, "OPENAI_API_KEY": "p4i-no-key-required"},
            "mcp_json": {"mcpServers": {"p4i-openzoo": mcp_entry}},
        },
        "aider": {
            "command": f"OPENAI_API_BASE={proxy_url} OPENAI_API_KEY=p4i-no-key-required aider --model openai/staccs/Inkling-2-Mini-QWork-IQ4",
        },
        "openwebui": {
            "openai_api_base_url": proxy_url,
            "openai_api_key": "p4i-no-key-required",
        },
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _parse_rail_order(raw: str) -> tuple[str, ...]:
    parts = tuple(p.strip().lower() for p in raw.split(",") if p.strip())
    if not parts:
        return DEFAULT_RAIL_ORDER
    for p in parts:
        if p not in VALID_RAILS:
            raise ValueError(f"Unknown payment rail {p!r}; expected subset of {sorted(VALID_RAILS)}")
    return parts


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Drop-in OpenAI-compatible HTTP proxy and stdio JSON-RPC 2.0 MCP server "
            "for p4i/v2 same-as-advertised consensus inference."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("http", "mcp", "configs"),
        default="http",
        help="Run mode: `http` OpenAI proxy, `mcp` stdio JSON-RPC 2.0 server, or `configs` snippet printer.",
    )
    parser.add_argument(
        "--upstream-url",
        default=os.environ.get("P4I_UPSTREAM_URL", DEFAULT_UPSTREAM_URL),
        help="Upstream Pay4VerifiableWork / p4i/v2 exchange URL (default: http://127.0.0.1:8402).",
    )
    parser.add_argument("--host", default=DEFAULT_PROXY_HOST, help="HTTP proxy bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT, help="HTTP proxy bind port (default: 8412).")
    parser.add_argument(
        "--rail-order",
        default=",".join(DEFAULT_RAIL_ORDER),
        help="Comma-separated HTTP 402 rail preference order (default: x402-qwork,zkapi,x402-qwc).",
    )
    parser.add_argument("--caller-id", default=os.environ.get("P4I_CALLER_ID", "openzoo-p4i-proxy"))
    parser.add_argument("--payer-id", default=os.environ.get("P4I_PAYER_ID", "openzoo-buyer"))
    parser.add_argument("--max-escrow-sats", type=int, default=DEFAULT_MAX_ESCROW_SATS)
    parser.add_argument("--max-qwork-work-factor", type=int, default=DEFAULT_MAX_QWORK_WORK_FACTOR)
    parser.add_argument("--min-reexec-verifiers", type=int, default=DEFAULT_MIN_REEXEC_VERIFIERS)
    parser.add_argument("--auto-fund-qwc", action="store_true", help="Auto-call /v1/escrow/fund for local dev/testnet x402-qwc.")
    parser.add_argument("--no-auto-mint-zkapi", action="store_true", help="Disable automatic /v1/zkapi/mint when zkapi vouchers are empty.")
    parser.add_argument("--allow-remote-qwork-helper", action="store_true", help="Allow calling upstream /v1/ui/mine-qwork helper.")
    parser.add_argument("--timeout-sec", type=float, default=DEFAULT_HTTP_TIMEOUT_SEC)
    parser.add_argument("--verbose", action="store_true", help="Log MCP diagnostics to stderr.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.mode == "configs":
        proxy_url = f"http://{args.host}:{args.port}/v1"
        print(json.dumps(build_client_config_examples(proxy_url=proxy_url, upstream_url=args.upstream_url), indent=2))
        return 0

    cfg = ProxyConfig(
        upstream_url=args.upstream_url,
        caller_id=args.caller_id,
        payer_id=args.payer_id,
        rail_order=_parse_rail_order(args.rail_order),
        min_reexec_verifiers=args.min_reexec_verifiers,
        max_escrow_sats=args.max_escrow_sats,
        max_qwork_work_factor=args.max_qwork_work_factor,
        auto_mint_zkapi=not args.no_auto_mint_zkapi,
        auto_fund_qwc=args.auto_fund_qwc,
        allow_remote_qwork_helper=args.allow_remote_qwork_helper,
        http_timeout_sec=args.timeout_sec,
    )
    client = OpenZooP4IProxyClient(cfg)

    if args.mode == "mcp":
        server = OpenZooP4IMCPServer(client, verbose=args.verbose)
        return server.serve_stdio()

    httpd = OpenZooP4IHTTPServer((args.host, args.port), client)
    sys.stderr.write(
        f"[{PROXY_NAME}] HTTP OpenAI proxy listening on http://{args.host}:{args.port}/v1 "
        f"-> {client.upstream_url} (require_same_model_reexec=true)\n"
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
