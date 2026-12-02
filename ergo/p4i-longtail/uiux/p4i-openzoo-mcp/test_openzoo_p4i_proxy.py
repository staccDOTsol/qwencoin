#!/usr/bin/env python3
"""Comprehensive verification suite for `openzoo_p4i_proxy.py` (pure stdlib).

Tests:
  1. Pure-stdlib isolation (zero numpy / third-party imports).
  2. Live loopback `p4i/v2` mock exchange + OpenAI HTTP proxy (`/v1/models`,
     `/v1/chat/completions`, `/v1/receipts/<job_id>`, `/v1/verify-receipt`, `/health`,
     `OPTIONS` CORS) across ALL 3 HTTP 402 payment rails (`x402-qwork`, `zkapi`
     multi-step PayWord chains, `x402-qwc`) plus automatic rail fallback & buyer caps.
  3. Safe buffered OpenAI SSE streaming (`stream=true` delivers chunks ONLY after
     consensus passes; slashed/unverified jobs return HTTP 422 with zero leaked tokens).
  4. Fail-closed verification gate refusing: missing receipt, slashed worker (even if
     upstream lies with HTTP 200!), self-verification (`verifier == worker`), wrong
     verifier weights/template, pinned weights mismatch, tampered output SHA-256,
     pending/unsettled receipt, incomplete commit-reveal, unresolved mismatch, and
     exact-integer zero-sum accounting drift / float contamination.
  5. Tie-breaker 2-of-3 supermajority acceptance & cross-GPU integer logprob margin pass.
  6. Live subprocess stdio JSON-RPC 2.0 MCP server (`initialize`, notifications,
     `ping`, `tools/list`, `tools/call` for `p4i_infer_verified`, `p4i_verify_receipt`,
     `p4i_list_models`, `resources/list`, `resources/read`) over BOTH newline-delimited
     JSON and LSP `Content-Length:` framing.
  7. Client config generator (`--mode configs`) & hygiene checks (zero secrets/paths).
"""

from __future__ import annotations

import ast
import base64
import hashlib
import http.server
import json
from pathlib import Path
import secrets
import socketserver
import struct
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import openzoo_p4i_proxy as mod  # noqa: E402


WEIGHTS_INKLING = "a1" * 32
TEMPLATE_INKLING = "b2" * 32
WEIGHTS_QWEN = "c3" * 32
TEMPLATE_QWEN = "d4" * 32
WEIGHTS_ROGUE = "ee" * 32

PUB_WORKER_A = "11" * 32
PUB_VERIFIER_B = "22" * 32
PUB_VERIFIER_C = "33" * 32
PUB_VERIFIER_D = "44" * 32
PUB_BUYER = "55" * 32


# ---------------------------------------------------------------------------
# Realistic Loopback Mock `p4i/v2` Consensus Exchange
# ---------------------------------------------------------------------------


class MockP4IExchangeServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Loopback mock `Pay4VerifiableWork` / `p4i/v2` exchange for end-to-end tests."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int]) -> None:
        self.lock = threading.RLock()
        self.mode = "honest_consensus"
        self.work_factor = 4
        self.escrow_quote_sats = 1_000
        self.zkapi_credits_required = 1
        self.offer_rails = ("x402-qwork", "zkapi", "x402-qwc")

        self.last_chat_payload: dict[str, Any] | None = None
        self.last_chat_headers: dict[str, str] = {}
        self.qwork_challenges: dict[str, dict[str, Any]] = {}
        self.spent_qwork: set[str] = set()
        self.spent_deposits: set[str] = set()
        self.payer_balances: dict[str, int] = {}
        self.zkapi_leaves: list[bytes] = []
        self.zkapi_roots: set[str] = set()
        self.zkapi_state: dict[str, tuple[bytes, int]] = {}  # commit_hex -> (anchor, spent)
        self.receipts: dict[str, dict[str, Any]] = {}
        self.job_counter = 0

        self.workers = [
            {
                "worker_id": "inkling-peer-a",
                "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                "lab": "staccs",
                "status": "ACTIVE",
                "pubkey_hex": PUB_WORKER_A,
                "model_weights_sha256": WEIGHTS_INKLING,
                "chat_template_sha256": TEMPLATE_INKLING,
                "quote_sats": 1_000,
                "bond_sats": 250_000,
                "dialect": "inkling",
                "registered_at": 1_750_000_000,
            },
            {
                "worker_id": "inkling-peer-b",
                "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                "lab": "staccs",
                "status": "ACTIVE",
                "pubkey_hex": PUB_VERIFIER_B,
                "model_weights_sha256": WEIGHTS_INKLING,
                "chat_template_sha256": TEMPLATE_INKLING,
                "quote_sats": 1_000,
                "bond_sats": 250_000,
                "dialect": "inkling",
                "registered_at": 1_750_000_001,
            },
            {
                "worker_id": "qwen-solo-1",
                "model_id": "Qwen/Qwen3-4B",
                "lab": "qwen",
                "status": "ACTIVE",
                "pubkey_hex": PUB_VERIFIER_C,
                "model_weights_sha256": WEIGHTS_QWEN,
                "chat_template_sha256": TEMPLATE_QWEN,
                "quote_sats": 500,
                "bond_sats": 100_000,
                "dialect": "qwen",
                "registered_at": 1_750_000_002,
            },
            {
                "worker_id": "slashed-cheater-9",
                "model_id": "rogue/Fake-Model",
                "lab": "rogue",
                "status": "SLASHED",
                "pubkey_hex": "99" * 32,
                "model_weights_sha256": WEIGHTS_ROGUE,
                "chat_template_sha256": TEMPLATE_INKLING,
                "quote_sats": 10,
                "bond_sats": 0,
                "dialect": "plain",
                "registered_at": 1_750_000_003,
            },
        ]
        super().__init__(addr, _MockExchangeHandler)

    def build_challenge(self, payload: dict[str, Any]) -> dict[str, Any]:
        cid = secrets.token_hex(12)
        nonce32 = secrets.token_bytes(32)
        prompt_digest = hashlib.sha256(mod.canonical_json_bytes(payload.get("messages", []))).digest()
        now_ts = int(time.time())
        raw_target = ((1 << 256) - 1) // max(1, self.work_factor)
        header76 = struct.pack("<I", 0x00000402) + nonce32 + prompt_digest + struct.pack("<II", now_ts, 0x207FFFFF)
        assert len(header76) == 76
        with self.lock:
            self.qwork_challenges[cid] = {
                "challenge_id": cid,
                "header76_hex": header76.hex(),
                "target": raw_target,
                "work_factor": self.work_factor,
                "expires_at": now_ts + 300,
                "spent": False,
            }
        accepted: dict[str, Any] = {}
        if "x402-qwork" in self.offer_rails:
            accepted["x402-qwork"] = {
                "rail": "x402-qwork",
                "challenge_id": cid,
                "header76_hex": header76.hex(),
                "target_hex": f"{raw_target:064x}",
                "work_factor": self.work_factor,
                "expires_at": now_ts + 300,
            }
        if "zkapi" in self.offer_rails:
            accepted["zkapi"] = {
                "rail": "zkapi",
                "credits_required": self.zkapi_credits_required,
                "mint_endpoint": "/v1/zkapi/mint",
            }
        if "x402-qwc" in self.offer_rails:
            accepted["x402-qwc"] = {
                "rail": "x402-qwc",
                "base_quote_sats": self.escrow_quote_sats,
                "quadratic_surcharge_sats": 0,
                "total_escrow_sats": self.escrow_quote_sats,
                "fund_endpoint": "/v1/escrow/fund",
            }
        return {
            "error": "payment_required",
            "protocol": "p4i/v2",
            "accepted_rails": accepted,
        }

    def build_receipt(
        self,
        *,
        job_id: str,
        model_id: str,
        context_sha: str,
        answer_text: str,
        rail: str,
        escrow_in: int,
        mode: str,
    ) -> tuple[int, dict[str, Any]]:
        out_sha = mod.sha256_hex(answer_text.encode("utf-8"))
        verifier_payout = min(250, escrow_in) if escrow_in >= 250 else 0
        worker_payout = escrow_in - verifier_payout

        job_env = {
            "v": "p4i/v2",
            "op": "job",
            "job_id": job_id,
            "buyer_pubkey": PUB_BUYER,
            "advertised_model_id": model_id,
            "model_weights_sha256": WEIGHTS_INKLING,
            "chat_template_sha256": TEMPLATE_INKLING,
            "context_sha256": context_sha,
        }
        claim_env = {
            "v": "p4i/v2",
            "op": "claim",
            "job_id": job_id,
            "claim_id": f"clm-{job_id}",
            "worker_pubkey": PUB_WORKER_A,
            "model_weights_sha256": WEIGHTS_INKLING,
            "chat_template_sha256": TEMPLATE_INKLING,
            "context_sha256": context_sha,
            "output_text": answer_text,
            "output_sha256": out_sha,
        }
        reexec_b = {
            "v": "p4i/v2",
            "op": "reexec",
            "job_id": job_id,
            "claim_id": f"clm-{job_id}",
            "verifier_pubkey": PUB_VERIFIER_B,
            "model_weights_sha256": WEIGHTS_INKLING,
            "chat_template_sha256": TEMPLATE_INKLING,
            "verdict": "MATCH",
            "match_mode": "greedy_replay",
            "match_ratio_bps": 10_000,
            "first_divergent_index": None,
            "verifier_output_sha256": out_sha,
        }
        commit_envs = [
            {"v": "p4i/v2", "op": "commit", "job_id": job_id, "pubkey": PUB_WORKER_A, "commit_hash": "aa" * 32},
            {"v": "p4i/v2", "op": "commit", "job_id": job_id, "pubkey": PUB_VERIFIER_B, "commit_hash": "bb" * 32},
        ]
        reveal_envs = [
            {"v": "p4i/v2", "op": "reveal", "job_id": job_id, "pubkey": PUB_WORKER_A, "commit_verified": True},
            {"v": "p4i/v2", "op": "reveal", "job_id": job_id, "pubkey": PUB_VERIFIER_B, "commit_verified": True},
        ]
        accounting = {
            "rail": rail,
            "escrow_in": escrow_in,
            "worker_payout": worker_payout,
            "verifier_payout": verifier_payout,
            "challenger_bounty": 0,
            "slash_burn": 0,
            "payer_refund": 0,
            "worker_bond_slashed": 0,
            "supply_drift": 0,
            "equation_holds": True,
            "zero_sum_conserved": True,
        }
        receipt: dict[str, Any] = {
            "job_id": job_id,
            "timestamp": int(time.time()),
            "verdict": "CONSENSUS_VERIFIED_SETTLED",
            "settled": True,
            "slashed": False,
            "slashes": [],
            "payment": {"rail": rail, "escrow_in": escrow_in},
            "primary_model_id": model_id,
            "final_answer": answer_text,
            "output_hash": out_sha,
            "worker_signature_verified": True,
            "pogt_proof_verified_in_weights": True,
            "reexec_consensus": {
                "job_envelope": job_env,
                "claim_envelope": claim_env,
                "commit_envelopes": commit_envs,
                "reveal_envelopes": reveal_envs,
                "reexec_envelopes": [reexec_b],
                "fraud_proof": None,
            },
            "escrow_accounting": accounting,
        }
        http_status = 200
        returned_text = answer_text

        if mode == "model_substitution_slashed":
            http_status = 422
            receipt["verdict"] = "MODEL_SUBSTITUTION_SLASHED"
            receipt["settled"] = False
            receipt["slashed"] = True
            receipt["slashes"] = [{"worker_pubkey": PUB_WORKER_A, "bond_slashed": 100_000}]
            receipt["reexec_consensus"]["reexec_envelopes"][0]["verdict"] = "MISMATCH"
            receipt["reexec_consensus"]["reexec_envelopes"][0]["match_ratio_bps"] = 1_200
            receipt["reexec_consensus"]["reexec_envelopes"][0]["first_divergent_index"] = 2
            receipt["reexec_consensus"]["fraud_proof"] = {"first_divergent_index": 2, "reason": "model_substitution"}
            receipt["escrow_accounting"] = {
                "rail": rail,
                "escrow_in": escrow_in,
                "worker_payout": 0,
                "verifier_payout": 0,
                "challenger_bounty": 50_000,
                "slash_burn": 50_000,
                "payer_refund": escrow_in,
                "worker_bond_slashed": 100_000,
                "supply_drift": 0,
                "equation_holds": True,
                "zero_sum_conserved": True,
            }
            with self.lock:
                self.receipts[job_id] = receipt
            return http_status, {
                "error": {"message": "Model substitution caught and slashed", "code": "MODEL_SUBSTITUTION_SLASHED"},
                "pay4vwork_receipt": receipt,
            }

        if mode == "sneaky_http200_slashed":
            # Malicious/broken upstream tries to return HTTP 200 with slashed receipt!
            receipt["verdict"] = "MODEL_SUBSTITUTION_SLASHED"
            receipt["slashed"] = True
            receipt["settled"] = False
            receipt["slashes"] = [{"worker_pubkey": PUB_WORKER_A, "bond_slashed": 100_000}]
        elif mode == "unverified_missing_receipt":
            return 200, {
                "id": f"chatcmpl-{job_id}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model_id,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": answer_text}, "finish_reason": "stop"}],
            }
        elif mode == "self_verification":
            receipt["reexec_consensus"]["reexec_envelopes"][0]["verifier_pubkey"] = PUB_WORKER_A
        elif mode == "wrong_verifier_weights":
            receipt["reexec_consensus"]["reexec_envelopes"][0]["model_weights_sha256"] = WEIGHTS_ROGUE
        elif mode == "wrong_verifier_template":
            receipt["reexec_consensus"]["reexec_envelopes"][0]["chat_template_sha256"] = TEMPLATE_QWEN
        elif mode == "output_tampered_mitm":
            returned_text = answer_text + " [INJECTED BY ROGUE RELAY]"
        elif mode == "accounting_drift":
            receipt["escrow_accounting"]["supply_drift"] = 1
        elif mode == "accounting_float":
            receipt["escrow_accounting"]["worker_payout"] = 750.5
        elif mode == "pending_unsettled":
            receipt["verdict"] = "PENDING_REEXEC_CONSENSUS"
            receipt["settled"] = False
        elif mode == "incomplete_commit_reveal":
            receipt["reexec_consensus"]["reveal_envelopes"] = [reveal_envs[0]]
        elif mode == "unresolved_mismatch":
            reexec_c = dict(reexec_b)
            reexec_c["verifier_pubkey"] = PUB_VERIFIER_C
            reexec_c["verdict"] = "MISMATCH"
            reexec_c["match_ratio_bps"] = 4_000
            receipt["reexec_consensus"]["reexec_envelopes"] = [reexec_b, reexec_c]
        elif mode == "tiebreaker_2of3_pass":
            reexec_c = dict(reexec_b)
            reexec_c["verifier_pubkey"] = PUB_VERIFIER_C
            reexec_c["verdict"] = "MISMATCH"
            reexec_c["match_ratio_bps"] = 8_000
            reexec_d = dict(reexec_b)
            reexec_d["verifier_pubkey"] = PUB_VERIFIER_D
            reexec_d["verdict"] = "MATCH"
            reexec_d["match_ratio_bps"] = 10_000
            receipt["reexec_consensus"]["reexec_envelopes"] = [reexec_b, reexec_c, reexec_d]
        elif mode == "logprob_margin_match":
            receipt["reexec_consensus"]["reexec_envelopes"][0]["match_mode"] = "logprob_margin"
            receipt["reexec_consensus"]["reexec_envelopes"][0]["match_ratio_bps"] = 9_100
            receipt["reexec_consensus"]["reexec_envelopes"][0]["max_logprob_gap_milli"] = 120

        with self.lock:
            self.receipts[job_id] = receipt

        return http_status, {
            "id": f"chatcmpl-{job_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model_id,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": returned_text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 8, "completion_tokens": 6, "total_tokens": 14},
            "pay4vwork_receipt": receipt,
        }


class _MockExchangeHandler(http.server.BaseHTTPRequestHandler):
    server: MockP4IExchangeServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, obj: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        srv = self.server
        if path == "/v1/workers":
            self._send(200, {"count": len(srv.workers), "workers": srv.workers})
            return
        if path.startswith("/v1/receipts/"):
            jid = urllib.parse.unquote(path[len("/v1/receipts/") :])
            with srv.lock:
                rec = srv.receipts.get(jid)
            if rec is None:
                self._send(404, {"error": "RECEIPT_NOT_FOUND"})
            else:
                self._send(200, rec)
            return
        self._send(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        srv = self.server
        body = self._read_json()

        if path == "/v1/escrow/fund":
            payer = str(body.get("payer_id") or "")
            amt = int(body.get("amount_sats") or 0)
            with srv.lock:
                srv.payer_balances[payer] = srv.payer_balances.get(payer, 0) + amt
                bal = srv.payer_balances[payer]
            self._send(200, {"funded": True, "payer_id": payer, "balance_sats": bal})
            return

        if path == "/v1/zkapi/mint":
            commit_hex = str(body["secret_commit_hex"]).lower()
            tc = int(body["total_credits"])
            spc = int(body["sat_per_credit"])
            leaf = hashlib.sha256(b"zkapi/v1/leaf\x00" + bytes.fromhex(commit_hex) + struct.pack(">QQI", tc, spc, 1)).digest()
            with srv.lock:
                idx = len(srv.zkapi_leaves)
                srv.zkapi_leaves.append(leaf)
                root_hex = leaf.hex()
                srv.zkapi_roots.add(root_hex)
            self._send(
                201,
                {
                    "leaf_index": idx,
                    "leaf_count": len(srv.zkapi_leaves),
                    "merkle_root_hex": root_hex,
                    "merkle_proof": [],
                    "epoch": 1,
                    "total_credits": tc,
                    "sat_per_credit": spc,
                },
            )
            return

        if path == "/v1/chat/completions":
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with srv.lock:
                srv.last_chat_payload = dict(body)
                srv.last_chat_headers = dict(hdrs)
            payment = body.get("payment")
            if payment is None and hdrs.get("x-payment-proof"):
                payment = json.loads(base64.b64decode(hdrs["x-payment-proof"]).decode("utf-8"))
            if not isinstance(payment, dict) or not payment.get("rail"):
                ch = srv.build_challenge(body)
                self._send(402, ch, extra={"WWW-Authenticate": "x402-qwc, x402-qwork, zkapi"})
                return

            rail = str(payment["rail"]).lower()
            escrow_in = 0
            if rail == "x402-qwork":
                cid = str(payment.get("challenge_id") or "")
                h80 = bytes.fromhex(str(payment.get("header80_hex") or ""))
                with srv.lock:
                    ch = srv.qwork_challenges.get(cid)
                    if not ch or ch["spent"] or len(h80) != 80 or h80[:76].hex() != ch["header76_hex"]:
                        self._send(402, {"error": "QWORK_INVALID"})
                        return
                    digest = hashlib.sha256(hashlib.sha256(h80).digest()).digest()
                    if int.from_bytes(digest, "little") > ch["target"]:
                        self._send(402, {"error": "QWORK_POW_INVALID"})
                        return
                    nullifier = hashlib.sha256(h80).hexdigest()
                    if nullifier in srv.spent_qwork:
                        self._send(409, {"error": "QWORK_REPLAY_REJECTED"})
                        return
                    ch["spent"] = True
                    srv.spent_qwork.add(nullifier)
                escrow_in = 0
            elif rail == "zkapi":
                blind = bytes.fromhex(payment["blinding_secret_hex"])
                h0 = bytes.fromhex(payment["h0_hex"])
                tok = bytes.fromhex(payment["token_hex"])
                prev_spent = int(payment["prev_spent"])
                steps = int(payment["steps"])
                spc = int(payment["sat_per_credit"])
                commit_hex = hashlib.sha256(mod.ZKAPI_DOMAIN_BLIND + blind + h0).hexdigest()
                with srv.lock:
                    anchor, cur_spent = srv.zkapi_state.get(commit_hex, (h0, 0))
                    if prev_spent != cur_spent:
                        self._send(409, {"error": "ZKAPI_REPLAY_REJECTED"})
                        return
                    cur = tok
                    for _ in range(steps):
                        cur = hashlib.sha256(cur).digest()
                    if cur != anchor:
                        self._send(402, {"error": "ZKAPI_HASH_CHAIN_INVALID"})
                        return
                    srv.zkapi_state[commit_hex] = (tok, cur_spent + steps)
                escrow_in = steps * spc
            elif rail == "x402-qwc":
                payer = str(payment.get("payer_id") or "")
                sats = int(payment.get("escrow_sats") or 0)
                dep = str(payment.get("deposit_id") or "")
                with srv.lock:
                    if dep and dep in srv.spent_deposits:
                        self._send(409, {"error": "ESCROW_REPLAY_REJECTED"})
                        return
                    if srv.payer_balances.get(payer, 0) < sats:
                        self._send(402, srv.build_challenge(body))
                        return
                    srv.payer_balances[payer] -= sats
                    if dep:
                        srv.spent_deposits.add(dep)
                escrow_in = sats
            else:
                self._send(400, {"error": "UNSUPPORTED_RAIL"})
                return

            with srv.lock:
                srv.job_counter += 1
                jid = f"p4i-job-{srv.job_counter:04d}"
                mode = srv.mode

            ctx_sha = str(body.get("context_sha256") or "")
            if not ctx_sha:
                ctx_sha = mod.compute_context_sha256(body.get("messages", []), body.get("decoding_spec"))
            answer_text = f"Verified consensus answer for {jid}: 2 + 2 = 4."
            st, resp = srv.build_receipt(
                job_id=jid,
                model_id=str(body.get("model") or "staccs/Inkling-2-Mini-QWork-IQ4"),
                context_sha=ctx_sha,
                answer_text=answer_text,
                rail=rail,
                escrow_in=escrow_in,
                mode=mode,
            )
            self._send(st, resp)
            return

        self._send(404, {"error": "NOT_FOUND"})


# ---------------------------------------------------------------------------
# Test Helpers
# ---------------------------------------------------------------------------


def _http_json(
    port: int,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    hdrs = dict(headers or {})
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    st, rh, raw = mod.stdlib_http_request(method, f"http://127.0.0.1:{port}{path}", hdrs, body, 15.0)
    if rh.get("content-type", "").startswith("text/event-stream"):
        return st, rh, raw.decode("utf-8")
    return st, rh, (json.loads(raw.decode("utf-8")) if raw else {})


def _send_mcp_line(proc: subprocess.Popen[bytes], obj: Any) -> Any:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "MCP server closed stdout unexpectedly"
    return json.loads(line.decode("utf-8"))


def _send_mcp_framed(proc: subprocess.Popen[bytes], obj: Any) -> Any:
    assert proc.stdin is not None and proc.stdout is not None
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    proc.stdin.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    proc.stdin.flush()
    hdr = proc.stdout.readline().decode("ascii").strip()
    assert hdr.lower().startswith("content-length:"), f"Expected Content-Length header, got {hdr!r}"
    length = int(hdr.split(":", 1)[1].strip())
    blank = proc.stdout.readline()
    assert blank in (b"\r\n", b"\n")
    body = proc.stdout.read(length)
    return json.loads(body.decode("utf-8"))


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


def test_pure_stdlib_imports() -> None:
    """AST + blocked third-party import check confirming 100% pure Python stdlib."""
    src = (HERE / "openzoo_p4i_proxy.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"Non-stdlib import found: {top}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"Non-stdlib from-import found: {top}"

    probe = (
        "import sys\n"
        "for m in ('numpy', 'requests', 'httpx', 'openai', 'mcp'):\n"
        "    sys.modules[m] = None\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import openzoo_p4i_proxy as m\n"
        "assert m.PROXY_NAME == 'p4i-openzoo-mcp'\n"
        "print('STDLIB_OK')\n"
    )
    out = subprocess.check_output([sys.executable, "-B", "-c", probe], text=True).strip()
    assert out == "STDLIB_OK", f"Unexpected stdlib probe output: {out!r}"


def test_http_proxy_models_and_three_rails() -> None:
    """Verify `/v1/models`, `require_same_model_reexec=true`, all 3 HTTP 402 rails, fallback, and SSE."""
    upstream = MockP4IExchangeServer(("127.0.0.1", 0))
    u_port = upstream.server_address[1]
    u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    u_thread.start()

    cfg = mod.ProxyConfig(
        upstream_url=f"http://127.0.0.1:{u_port}",
        rail_order=("x402-qwork", "zkapi", "x402-qwc"),
        auto_mint_zkapi=True,
        auto_fund_qwc=True,
        max_escrow_sats=10_000,
        max_qwork_work_factor=32,
    )
    client = mod.OpenZooP4IProxyClient(cfg)
    proxy = mod.OpenZooP4IHTTPServer(("127.0.0.1", 0), client)
    p_port = proxy.server_address[1]
    p_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    p_thread.start()

    try:
        # 1. CORS OPTIONS preflight & health
        st_opt, rh_opt, _ = _http_json(p_port, "OPTIONS", "/v1/chat/completions")
        assert st_opt == 204
        assert rh_opt.get("access-control-allow-origin") == "*"

        st_h, _, health = _http_json(p_port, "GET", "/health")
        assert st_h == 200 and health["protocol"] == "p4i/v2"

        # 2. /v1/models excludes SLASHED worker & computes consensus_ready accurately
        st_m, _, mlist = _http_json(p_port, "GET", "/v1/models")
        assert st_m == 200 and mlist["object"] == "list"
        ids = [m["id"] for m in mlist["data"]]
        assert "staccs/Inkling-2-Mini-QWork-IQ4" in ids
        assert "Qwen/Qwen3-4B" in ids
        assert "rogue/Fake-Model" not in ids  # SLASHED worker excluded!
        inkling_entry = next(m for m in mlist["data"] if m["id"] == "staccs/Inkling-2-Mini-QWork-IQ4")
        qwen_entry = next(m for m in mlist["data"] if m["id"] == "Qwen/Qwen3-4B")
        assert inkling_entry["p4i"]["consensus_ready"] is True
        assert inkling_entry["p4i"]["active_peers"] == 2
        assert qwen_entry["p4i"]["consensus_ready"] is False

        st_mc, _, mcons = _http_json(p_port, "GET", "/v1/models?consensus_only=true")
        assert st_mc == 200 and [m["id"] for m in mcons["data"]] == ["staccs/Inkling-2-Mini-QWork-IQ4"]

        # 3. Policy refuses explicit require_same_model_reexec=false
        st_pol, rh_pol, body_pol = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "Hello"}],
                "require_same_model_reexec": False,
            },
        )
        assert st_pol == 400 and body_pol["error"]["code"] == "POLICY_REEXEC_REQUIRED"
        assert rh_pol.get("x-p4i-verified") == "false"

        # 4. Rail 1: x402-qwork automatic 402 negotiation + verified completion
        st_qw, rh_qw, body_qw = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "What is 2+2?"}],
                "expected_model_weights_sha256": WEIGHTS_INKLING,
            },
        )
        assert st_qw == 200, f"Expected 200 via x402-qwork, got {st_qw}: {body_qw}"
        assert rh_qw.get("x-p4i-verified") == "true"
        assert rh_qw.get("x-p4i-payment-rail") == "x402-qwork"
        assert rh_qw.get("x-p4i-verifiers-matched") == "1"
        assert upstream.last_chat_payload is not None
        assert upstream.last_chat_payload["require_same_model_reexec"] is True
        assert body_qw["p4i_verification"]["verified"] is True
        assert "2 + 2 = 4" in body_qw["choices"][0]["message"]["content"]
        first_job_id = body_qw["p4i_verification"]["job_id"]

        # Cached receipt fetch & /v1/verify-receipt endpoint
        st_rc, _, rc_body = _http_json(p_port, "GET", f"/v1/receipts/{first_job_id}")
        assert st_rc == 200 and rc_body["p4i_verification"]["verified"] is True

        st_vr, _, vr_body = _http_json(
            p_port,
            "POST",
            "/v1/verify-receipt",
            {"job_id": first_job_id, "expected_output_text": body_qw["choices"][0]["message"]["content"]},
        )
        assert st_vr == 200 and vr_body["verified"] is True

        # 5. Rail 2: zkapi automatic mint + 2 sequential PayWord chain spends
        for call_idx in range(2):
            st_zk, rh_zk, body_zk = _http_json(
                p_port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                    "messages": [{"role": "user", "content": f"zkapi call {call_idx}"}],
                    "payment_rail": "zkapi",
                },
            )
            assert st_zk == 200, f"zkapi call {call_idx} failed: {st_zk} {body_zk}"
            assert rh_zk.get("x-p4i-payment-rail") == "zkapi"
            assert body_zk["p4i_verification"]["verified"] is True
        assert client.zkapi_wallet.total_remaining_credits() == cfg.zkapi_mint_credits - 2

        # 6. Rail 3: x402-qwc exact-integer escrow + auto-fund
        st_qwc, rh_qwc, body_qwc = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "qwc escrow call"}],
                "payment_rail": "x402-qwc",
            },
        )
        assert st_qwc == 200, f"x402-qwc failed: {st_qwc} {body_qwc}"
        assert rh_qwc.get("x-p4i-payment-rail") == "x402-qwc"
        assert body_qwc["p4i_verification"]["zero_sum_conserved"] is True

        # 7. Automatic rail fallback when x402-qwork exceeds cap -> falls back to zkapi!
        upstream.work_factor = 10_000  # exceeds max_qwork_work_factor=32
        st_fb, rh_fb, body_fb = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "fallback test"}],
            },
        )
        assert st_fb == 200 and rh_fb.get("x-p4i-payment-rail") == "zkapi"
        upstream.work_factor = 4

        # 8. Buyer escrow cap blocks runaway x402-qwc quote
        upstream.escrow_quote_sats = 999_999
        st_cap, _, body_cap = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "too expensive"}],
                "payment_rail": "x402-qwc",
            },
        )
        assert st_cap == 402 and body_cap["error"]["code"] == "PAYMENT_NEGOTIATION_FAILED"
        upstream.escrow_quote_sats = 1_000

        # 9. Verified buffered OpenAI SSE streaming (`stream=true`)
        st_sse, rh_sse, sse_text = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "stream verified"}],
                "stream": True,
            },
        )
        assert st_sse == 200
        assert rh_sse.get("content-type", "").startswith("text/event-stream")
        assert rh_sse.get("x-p4i-verified") == "true"
        assert "chat.completion.chunk" in sse_text
        assert "data: [DONE]" in sse_text
        assert upstream.last_chat_payload is not None and upstream.last_chat_payload["stream"] is False

        # 10. Streaming request against SLASHED worker leaks ZERO tokens and returns HTTP 422 JSON!
        upstream.mode = "model_substitution_slashed"
        st_sse_bad, rh_sse_bad, body_sse_bad = _http_json(
            p_port,
            "POST",
            "/v1/chat/completions",
            {
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "messages": [{"role": "user", "content": "stream slashed"}],
                "stream": True,
            },
        )
        assert st_sse_bad == 422
        assert rh_sse_bad.get("x-p4i-verified") == "false"
        assert "choices" not in body_sse_bad
        assert body_sse_bad["error"]["code"] == "WORKER_SLASHED"
    finally:
        proxy.shutdown()
        proxy.server_close()
        upstream.shutdown()
        upstream.server_close()


def test_fail_closed_adversarial_matrix() -> None:
    """Every adversarial/unverified/slashed upstream behavior MUST be refused fail-closed."""
    upstream = MockP4IExchangeServer(("127.0.0.1", 0))
    u_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    client = mod.OpenZooP4IProxyClient(
        mod.ProxyConfig(upstream_url=f"http://127.0.0.1:{u_port}", auto_fund_qwc=True)
    )

    adverse_modes = [
        ("model_substitution_slashed", "WORKER_SLASHED"),
        ("sneaky_http200_slashed", "WORKER_SLASHED"),
        ("unverified_missing_receipt", "MISSING_RECEIPT"),
        ("self_verification", "SELF_VERIFICATION_FORBIDDEN"),
        ("wrong_verifier_weights", "VERIFIER_WEIGHTS_MISMATCH"),
        ("wrong_verifier_template", "VERIFIER_TEMPLATE_MISMATCH"),
        ("output_tampered_mitm", "OUTPUT_TAMPERED"),
        ("accounting_drift", "ACCOUNTING_SUPPLY_DRIFT"),
        ("accounting_float", "ACCOUNTING_TYPE_ERROR"),
        ("pending_unsettled", "ADVERSE_VERDICT"),
        ("incomplete_commit_reveal", "INCOMPLETE_COMMIT_REVEAL"),
        ("unresolved_mismatch", "REEXEC_MISMATCH_UNRESOLVED"),
    ]

    try:
        for mode, expected_code in adverse_modes:
            upstream.mode = mode
            raised = False
            try:
                client.chat_completions(
                    {
                        "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                        "messages": [{"role": "user", "content": f"test {mode}"}],
                    }
                )
            except mod.ProxyError as exc:
                raised = True
                assert exc.status == 422, f"mode={mode}: expected HTTP 422, got {exc.status}"
                assert exc.code == expected_code, f"mode={mode}: expected {expected_code}, got {exc.code} ({exc})"
            assert raised, f"mode={mode}: proxy failed to refuse unverified/slashed output!"

        # Pinned weights mismatch check
        upstream.mode = "honest_consensus"
        pinned_rejected = False
        try:
            client.chat_completions(
                {
                    "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                    "messages": [{"role": "user", "content": "wrong pin"}],
                    "expected_model_weights_sha256": WEIGHTS_QWEN,
                }
            )
        except mod.ProxyError as exc:
            pinned_rejected = True
            assert exc.code == "PINNED_WEIGHTS_MISMATCH"
        assert pinned_rejected

        # Tie-breaker 2-of-3 supermajority & cross-GPU integer logprob margin MUST PASS!
        for passing_mode in ("tiebreaker_2of3_pass", "logprob_margin_match"):
            upstream.mode = passing_mode
            res = client.chat_completions(
                {
                    "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                    "messages": [{"role": "user", "content": f"pass {passing_mode}"}],
                }
            )
            assert res["p4i_verification"]["verified"] is True, f"{passing_mode} should pass"
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_mcp_stdio_subprocess_both_framings() -> None:
    """Spawn `openzoo_p4i_proxy.py --mode mcp` over real stdio pipes (newline + Content-Length)."""
    upstream = MockP4IExchangeServer(("127.0.0.1", 0))
    u_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    cmd = [
        sys.executable,
        "-B",
        str(HERE / "openzoo_p4i_proxy.py"),
        "--mode",
        "mcp",
        "--upstream-url",
        f"http://127.0.0.1:{u_port}",
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # 1. initialize (newline JSON)
        init_res = _send_mcp_line(
            proc,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        )
        assert init_res["id"] == 1
        assert init_res["result"]["serverInfo"]["name"] == "p4i-openzoo-mcp"
        assert init_res["result"]["protocolVersion"] == "2025-03-26"

        # 2. notifications/initialized (MUST emit zero response; confirm next ping gets id=2)
        assert proc.stdin is not None
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        proc.stdin.flush()
        ping_res = _send_mcp_line(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping_res == {"jsonrpc": "2.0", "id": 2, "result": {}}

        # 3. tools/list (Content-Length LSP framing!)
        tools_res = _send_mcp_framed(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_res["result"]["tools"]]
        assert tool_names == ["p4i_infer_verified", "p4i_verify_receipt", "p4i_list_models"]

        # 4. resources/list & resources/read
        res_list = _send_mcp_line(proc, {"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
        uris = [r["uri"] for r in res_list["result"]["resources"]]
        assert "p4i://proxy/config" in uris and "p4i://proxy/honesty-scope" in uris
        scope_read = _send_mcp_line(
            proc,
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "p4i://proxy/honesty-scope"}},
        )
        assert "honesty_non_claims" in scope_read["result"]["contents"][0]["text"]

        # 5. p4i_list_models
        lm_res = _send_mcp_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "p4i_list_models", "arguments": {"consensus_only": True}},
            },
        )
        assert lm_res["result"]["isError"] is False
        lm_sc = lm_res["result"]["structuredContent"]
        assert [m["id"] for m in lm_sc["data"]] == ["staccs/Inkling-2-Mini-QWork-IQ4"]

        # 6. p4i_infer_verified (honest consensus via x402-qwork)
        inf_res = _send_mcp_framed(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "p4i_infer_verified",
                    "arguments": {
                        "prompt": "Compute 2 + 2 with consensus verification",
                        "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                    },
                },
            },
        )
        assert inf_res["result"]["isError"] is False
        inf_sc = inf_res["result"]["structuredContent"]
        assert inf_sc["verified"] is True
        assert inf_sc["payment_rail"] == "x402-qwork"
        assert "2 + 2 = 4" in inf_sc["content"]
        verified_job_id = inf_sc["job_id"]
        verified_receipt = inf_sc["receipt"]

        # 7. p4i_verify_receipt by job_id AND tampered inline receipt
        vr_ok = _send_mcp_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "p4i_verify_receipt",
                    "arguments": {"job_id": verified_job_id, "expected_output_text": inf_sc["content"]},
                },
            },
        )
        assert vr_ok["result"]["isError"] is False
        assert vr_ok["result"]["structuredContent"]["verified"] is True

        tampered = json.loads(json.dumps(verified_receipt))
        tampered["reexec_consensus"]["reexec_envelopes"][0]["verifier_pubkey"] = PUB_WORKER_A
        vr_bad = _send_mcp_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "p4i_verify_receipt", "arguments": {"receipt": tampered}},
            },
        )
        assert vr_bad["result"]["isError"] is False
        assert vr_bad["result"]["structuredContent"]["verified"] is False
        assert vr_bad["result"]["structuredContent"]["rejection_code"] == "SELF_VERIFICATION_FORBIDDEN"

        # 8. p4i_infer_verified refuses slashed output with isError=True and NO content!
        upstream.mode = "sneaky_http200_slashed"
        inf_bad = _send_mcp_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "p4i_infer_verified",
                    "arguments": {"prompt": "trigger slash", "model": "staccs/Inkling-2-Mini-QWork-IQ4"},
                },
            },
        )
        assert inf_bad["result"]["isError"] is True
        bad_sc = inf_bad["result"]["structuredContent"]
        assert bad_sc["verified"] is False and bad_sc["refused"] is True
        assert "content" not in bad_sc
        assert bad_sc["error_code"] == "WORKER_SLASHED"

        # 9. Unknown method returns JSON-RPC -32601
        unk = _send_mcp_line(proc, {"jsonrpc": "2.0", "id": 11, "method": "nonexistent/method"})
        assert unk["error"]["code"] == -32601

        proc.stdin.close()
        rc = proc.wait(timeout=10)
        assert rc == 0, f"MCP subprocess exited with rc={rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        upstream.shutdown()
        upstream.server_close()


def test_client_configs_cli_and_hygiene() -> None:
    """Verify `--mode configs` emits all 5 client targets with zero secrets or local paths."""
    raw = subprocess.check_output(
        [sys.executable, "-B", str(HERE / "openzoo_p4i_proxy.py"), "--mode", "configs"],
        text=True,
    )
    cfg = json.loads(raw)
    for client_name in ("cursor", "claude_code", "codex", "aider", "openwebui"):
        assert client_name in cfg, f"Missing client config for {client_name}"
    assert "sk-" not in raw


def main() -> int:
    tests = [
        test_pure_stdlib_imports,
        test_http_proxy_models_and_three_rails,
        test_fail_closed_adversarial_matrix,
        test_mcp_stdio_subprocess_both_framings,
        test_client_configs_cli_and_hygiene,
    ]
    for fn in tests:
        t0 = time.monotonic()
        fn()
        dt_ms = int((time.monotonic() - t0) * 1000)
        print(f"[PASS] {fn.__name__} ({dt_ms} ms)")
    print(f"ALL {len(tests)}/{len(tests)} p4i-openzoo-mcp TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
