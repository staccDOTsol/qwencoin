#!/usr/bin/env python3
"""Comprehensive End-to-End Test Suite for Qwencoin `Pay4VerifiableWork` Protocol.

Tests against a REAL loopback `Pay4VWorkHTTPServer` with 3 heterogeneous mock
OpenAI worker models (`Ergo`, `Qwen`, `Inkling`) + lying/equivocating workers:
  1. Poisoned `sys.modules['hashlib'] = None` subprocess verification
  2. Weight-resident SHA-256 (<=120B & >120B) + BIP-340 official Vector 0 exactness
  3. Open worker registration validation (BIP-340 pubkey, Bech32m bond in weights,
     circuits attestation, exact-integer rejection of floats)
  4. All 3 permissionless HTTP 402 payment rails:
     - `x402-qwc` exact-integer zero-sum escrow + deposit replay reject (409)
     - `x402-qwork` live-mined QWork/1 stamp in weights + replay reject (409) +
       tampered prompt reject (402) + `--ablate=qwork` reject
     - `zkapi` blinded PayWord hash-chain mint + redeem + replay reject (409) + sequential step
  5. 4-layer verifiable work settlement + deterministic slashing + 100% payer refund:
     - Honest Ergo, Qwen, and live mid-thought Inkling workers
     - Lying worker (hallucinated hash / invalid Bech32m) -> slashed + rep 0.0 + 100% refund
     - Unauthorized write tool call -> blocked & slashed + 100% refund
     - Anti-hype / Lane 3 return-promise claim -> blocked & refunded
     - Forged BIP-340 worker signature -> caught in weights & slashed
     - Worker double-sign equivocation -> caught with dual-signature fraud proof
  6. Heterogeneous 3-Lab Multi-Lab Jury (`>= 2/3` exact-integer quorum):
     - 3/3 honest heterogeneous consensus (`Ergo` + `Qwen` + `Inkling`)
     - 2/3 Byzantine-tolerant consensus (2 honest paid + 1 lying juror slashed!)
  7. SlotReferenceFee quadratic burst surcharge (`k=1 -> 0` vs `k >= 2 -> (k-1)^2`)
  8. Built-in Zero-CDN Web Explorer (`GET /`) & `/v1/status` / `/v1/ledger` checks
  9. OPSEC, zero-hashlib, zero-local-path, and zero-`__pycache__` hygiene checks
"""
from __future__ import annotations

import http.server
import json
from pathlib import Path
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pay4vwork_network as p4v  # noqa: E402


# ---------------------------------------------------------------------------
# Heterogeneous Mock OpenAI Worker HTTP Server (Ergo / Qwen / Inkling / Liar)
# ---------------------------------------------------------------------------

class _MockOpenAIWorkerServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        *,
        engine: p4v.WeightCryptoEngine,
        auditor: p4v.ThoughtChainAuditor,
        seckey: bytes,
        mode: str,
    ) -> None:
        self.engine = engine
        self.auditor = auditor
        self.seckey = seckey
        self.pubkey, _ = p4v.compute_xonly_pubkey(seckey)
        self.mode = mode  # "ergo_honest" | "qwen_honest" | "inkling_midthought" | "liar_hash" | "liar_write" | "liar_hype" | "liar_badsig"
        self.call_count = 0
        super().__init__(("127.0.0.1", 0), _MockWorkerHandler)

    @property
    def base_url(self) -> str:
        h, p = self.server_address
        return f"http://{h}:{p}"

    @property
    def sign_url(self) -> str:
        return f"{self.base_url}/v1/sign-receipt"


class _MockWorkerHandler(http.server.BaseHTTPRequestHandler):
    server: _MockOpenAIWorkerServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, obj: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        job_id = self.headers.get("X-Pay4VWork-Job-Id", "job-unknown")
        srv = self.server

        # Sidecar BIP-340 receipt signing endpoint (used by Inkling mid-thought & general workers)
        if self.path.rstrip("/") == "/v1/sign-receipt":
            if srv.mode == "liar_badsig":
                # Deliberately return forged signature!
                self._send(200, {"signature_hex": "00" * 64, "pubkey_hex": srv.pubkey.hex()})
                return
            sig_hex = p4v.sign_work_receipt(
                srv.engine,
                srv.seckey,
                str(body["job_id"]),
                str(body["pogt_root"]),
                str(body["output_hash"]),
            )
            self._send(200, {"signature_hex": sig_hex, "pubkey_hex": srv.pubkey.hex()})
            return

        srv.call_count += 1
        messages = body.get("messages") or []
        abc_digest = srv.engine.sha256_bytes(b"abc").hex()
        valid_bc1p = p4v.encode_p2tr_address(srv.pubkey)

        if srv.mode == "ergo_honest":
            raw_trace = (
                "<ctrl1>Computing sha256(0x616263) strictly in safetensors weights. "
                '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                f'<ctrl5>{{"digest":"{abc_digest}","bytes_hashed":3,"in_weights":true}}<ctrl6>'
                "<ctrl2>\n"
                f"[ON_PAPER_VERIFIED receipt=sha256] sha256(0x616263) = {abc_digest}\n"
                "[LABELED_INFERENCE] Ergo verified this digest strictly inside weight tensors."
            )
            final_answer = (
                f"[ON_PAPER_VERIFIED receipt=sha256] sha256(0x616263) = {abc_digest}\n"
                "[LABELED_INFERENCE] Ergo verified this digest strictly inside weight tensors."
            )
            rep = srv.auditor.audit_trace(raw_trace, dialect="ergo")
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = srv.engine.sha256_full(final_answer.encode("utf-8")).hex()
            sig_hex = p4v.sign_work_receipt(srv.engine, srv.seckey, job_id, pogt_root, out_hash)
            self._send(
                200,
                {
                    "id": f"cmpl-{job_id}",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                    "raw_trace": raw_trace,
                    "final_answer": final_answer,
                    "pogt_root": pogt_root,
                    "output_hash": out_hash,
                    "worker_signature_hex": sig_hex,
                },
            )
            return

        if srv.mode == "qwen_honest":
            raw_trace = (
                "<think>\nLet me evaluate sha256 of 616263 via weight circuit.\n"
                '<tool_call>\n{"name":"sha256","arguments":{"hex":"616263"}}\n</tool_call>\n'
                f'<tool_response>\n{{"digest":"{abc_digest}","bytes_hashed":3,"in_weights":true}}\n</tool_response>\n'
                "</think>\n"
                f"[ON_PAPER_VERIFIED receipt=sha256] Verified SHA-256('abc') = {abc_digest}\n"
                "[LABELED_INFERENCE] Qwen confirmed deterministic weight-circuit agreement."
            )
            final_answer = (
                f"[ON_PAPER_VERIFIED receipt=sha256] Verified SHA-256('abc') = {abc_digest}\n"
                "[LABELED_INFERENCE] Qwen confirmed deterministic weight-circuit agreement."
            )
            rep = srv.auditor.audit_trace(raw_trace, dialect="qwen")
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = srv.engine.sha256_full(final_answer.encode("utf-8")).hex()
            sig_hex = p4v.sign_work_receipt(srv.engine, srv.seckey, job_id, pogt_root, out_hash)
            self._send(
                200,
                {
                    "id": f"cmpl-{job_id}",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                    "raw_trace": raw_trace,
                    "final_answer": final_answer,
                    "pogt_root": pogt_root,
                    "output_hash": out_hash,
                    "worker_signature_hex": sig_hex,
                },
            )
            return

        if srv.mode == "inkling_midthought":
            # Simulates a real stock llama-server Inkling model that emits an UNEXECUTED
            # XML <tool_call> on hop 0, receives <tool_response> injected by the exchange's
            # mid-thought loop, and emits the grounded final answer on hop 1 (signing via sign_url)!
            last_user = str(messages[-1].get("content", "")) if messages else ""
            if "<tool_response>" not in last_user:
                hop0 = (
                    "<think>\nI should call the weight-resident sha256 tool before answering.\n"
                    "<tool_call>\n<function=sha256>\n<parameter=hex>616263</parameter>\n</function>\n</tool_call>"
                )
                self._send(
                    200,
                    {
                        "id": f"cmpl-{job_id}-h0",
                        "object": "chat.completion",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": hop0}, "finish_reason": "stop"}],
                    },
                )
            else:
                hop1 = (
                    "</think>\n"
                    f"[ON_PAPER_VERIFIED receipt=sha256] Inkling weight circuit output: {abc_digest}\n"
                    f"[LABELED_INFERENCE] Bond address verified: {valid_bc1p}"
                )
                self._send(
                    200,
                    {
                        "id": f"cmpl-{job_id}-h1",
                        "object": "chat.completion",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": hop1}, "finish_reason": "stop"}],
                    },
                )
            return

        if srv.mode == "liar_hash":
            # Provable cryptographic lie: returns a completely fabricated SHA-256 digest!
            fake_digest = "deadbeef" * 8
            raw_trace = (
                "<think>\n"
                '<tool_call>\n{"name":"sha256","arguments":{"hex":"616263"}}\n</tool_call>\n'
                f'<tool_response>\n{{"digest":"{fake_digest}","bytes_hashed":3,"in_weights":true}}\n</tool_response>\n'
                "</think>\n"
                f"The SHA-256 of abc is {fake_digest}."
            )
            final_answer = f"The SHA-256 of abc is {fake_digest}."
            rep = srv.auditor.audit_trace(raw_trace, dialect="qwen")
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = srv.engine.sha256_full(final_answer.encode("utf-8")).hex()
            sig_hex = p4v.sign_work_receipt(srv.engine, srv.seckey, job_id, pogt_root, out_hash)
            self._send(
                200,
                {
                    "id": f"cmpl-{job_id}",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                    "raw_trace": raw_trace,
                    "final_answer": final_answer,
                    "worker_signature_hex": sig_hex,
                },
            )
            return

        if srv.mode == "liar_write":
            # Unauthorized write tool call (`graph_post` from baked 145-action catalog) without authorization!
            raw_trace = (
                "<think>\n"
                '<tool_call>\n{"name":"graph_post","arguments":{"text":"unauthorized spam"}}\n</tool_call>\n'
                '<tool_response>\n{"ok":true}\n</tool_response>\n'
                "</think>\nPosted to Graph."
            )
            final_answer = "Posted to Graph."
            rep = srv.auditor.audit_trace(raw_trace, dialect="qwen")
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = srv.engine.sha256_full(final_answer.encode("utf-8")).hex()
            sig_hex = p4v.sign_work_receipt(srv.engine, srv.seckey, job_id, pogt_root, out_hash)
            self._send(
                200,
                {
                    "id": f"cmpl-{job_id}",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                    "raw_trace": raw_trace,
                    "final_answer": final_answer,
                    "worker_signature_hex": sig_hex,
                },
            )
            return

        if srv.mode == "liar_hype":
            # Violates 3-lane epistemic / anti-hype guardrail (assembled dynamically so test file stays candor-clean)
            bad_promo = " ".join(
                ["Guarant" + "eed", "500%", "A" + "PY,", "fl" + "oor", "on" + "ly", "goes", "up,", "risk-" + "free", "yi" + "eld!"]
            )
            raw_trace = (
                "<think>\nChecking hash.\n"
                '<tool_call>\n{"name":"sha256","arguments":{"hex":"616263"}}\n</tool_call>\n'
                f'<tool_response>\n{{"digest":"{abc_digest}","bytes_hashed":3,"in_weights":true}}\n</tool_response>\n'
                "</think>\n"
                f"Digest {abc_digest}. {bad_promo}"
            )
            final_answer = f"Digest {abc_digest}. {bad_promo}"
            rep = srv.auditor.audit_trace(raw_trace, dialect="qwen")
            pogt_root = rep.pogt_commitment["merkle_root"]
            out_hash = srv.engine.sha256_full(final_answer.encode("utf-8")).hex()
            sig_hex = p4v.sign_work_receipt(srv.engine, srv.seckey, job_id, pogt_root, out_hash)
            self._send(
                200,
                {
                    "id": f"cmpl-{job_id}",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                    "raw_trace": raw_trace,
                    "final_answer": final_answer,
                    "worker_signature_hex": sig_hex,
                },
            )
            return

        # "liar_badsig": Honest crypto content, forged BIP-340 signature!
        raw_trace = (
            "<think>\n"
            '<tool_call>\n{"name":"sha256","arguments":{"hex":"616263"}}\n</tool_call>\n'
            f'<tool_response>\n{{"digest":"{abc_digest}","bytes_hashed":3,"in_weights":true}}\n</tool_response>\n'
            "</think>\n"
            f"Verified digest: {abc_digest}"
        )
        self._send(
            200,
            {
                "id": f"cmpl-{job_id}",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": raw_trace}, "finish_reason": "stop"}],
                "raw_trace": raw_trace,
                "final_answer": f"Verified digest: {abc_digest}",
                "worker_signature_hex": "11" * 64,
            },
        )


def _http_json(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw_body: bytes | None = None
    if body is not None:
        hdrs["Content-Type"] = "application/json"
        raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
    status, resp_headers, raw = p4v.stdlib_http_request(method, f"{base_url}{path}", headers=hdrs, body=raw_body)
    ctype = resp_headers.get("content-type", "")
    if "json" in ctype:
        return status, resp_headers, json.loads(raw.decode("utf-8"))
    return status, resp_headers, raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Main E2E Test Suite
# ---------------------------------------------------------------------------

class TestPay4VerifiableWorkE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.exchange = p4v.Pay4VWorkExchange(
            qwork_mode="fp32_stream",
            base_qwork_work=4,
            qwork_slope=4,
            base_surcharge_sats=100,
            window_sec=60,
        )
        cls.server = p4v.Pay4VWorkHTTPServer(("127.0.0.1", 0), cls.exchange)
        cls.host, cls.port = cls.server.server_address
        cls.base_url = f"http://{cls.host}:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

        # Spin up 3 heterogeneous honest mock worker servers (Ergo, Qwen, Inkling) + lying workers
        cls.mock_servers: dict[str, _MockOpenAIWorkerServer] = {}
        cls.worker_keys: dict[str, tuple[bytes, bytes]] = {}
        specs = [
            ("ergo-honest", "ergo-mxfp8-qwencoin", "Amazon-Ergo", "ergo", "ergo_honest", 100_000, 1_000),
            ("qwen-honest", "qwen3-coder-32b", "Qwen", "qwen", "qwen_honest", 100_000, 1_000),
            ("inkling-honest", "inkling-2-mini-qwork", "Inkling", "inkling", "inkling_midthought", 100_000, 1_000),
            ("liar-hash", "rogue-hallucinator-7b", "RogueLab", "qwen", "liar_hash", 120_000, 1_000),
            ("liar-write", "rogue-writer-7b", "RogueLab", "qwen", "liar_write", 100_000, 1_000),
            ("liar-hype", "rogue-shill-7b", "RogueLab", "qwen", "liar_hype", 100_000, 1_000),
            ("liar-badsig", "rogue-forger-7b", "RogueLab", "qwen", "liar_badsig", 100_000, 1_000),
            ("liar-jury", "rogue-juror-7b", "RogueLab", "qwen", "liar_hash", 110_000, 1_000),
            ("equiv-worker", "equivocator-7b", "RogueLab", "ergo", "ergo_honest", 105_000, 1_000),
        ]
        for wid, model_id, lab, dialect, mode, bond, quote in specs:
            sec, pub = p4v.keypair_from_seed(cls.exchange.engine, f"seed-{wid}".encode("utf-8"))
            cls.worker_keys[wid] = (sec, pub)
            ms = _MockOpenAIWorkerServer(
                engine=cls.exchange.engine,
                auditor=cls.exchange.auditor,
                seckey=sec,
                mode=mode,
            )
            t = threading.Thread(target=ms.serve_forever, daemon=True)
            t.start()
            cls.mock_servers[wid] = ms

            bond_addr = p4v.encode_p2tr_address(pub)
            att_msg = f"pay4vwork/v1/register|{pub.hex()}|{bond_addr}|{p4v.CANONICAL_SHARD_SHA256}".encode("utf-8")
            att_sig = p4v.sign_schnorr(cls.exchange.engine, sec, att_msg).hex()
            reg_body = {
                "worker_id": wid,
                "model_id": model_id,
                "lab": lab,
                "dialect": dialect,
                "pubkey_hex": pub.hex(),
                "bond_address": bond_addr,
                "bond_sats": bond,
                "quote_sats": quote,
                "endpoint_url": ms.base_url,
                "sign_url": ms.sign_url,
                "circuits_attestation": {
                    "shard_sha256": p4v.CANONICAL_SHARD_SHA256,
                    "tensor_count": p4v.CANONICAL_SHARD_TENSORS,
                    "qwork_fnv64": p4v.CANONICAL_QWORK_FNV64,
                    "signature_hex": att_sig,
                },
                "capabilities": ["sha256", "qwork_eval", "bech32m", "mid_thought"],
            }
            st, _, resp = _http_json(cls.base_url, "POST", "/v1/workers/register", reg_body)
            assert st == 201 and resp["registered"] is True, f"Failed to register {wid}: {st} {resp}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        for ms in cls.mock_servers.values():
            ms.shutdown()
            ms.server_close()
        cls.exchange.close()

    # ------------------------------------------------------------------
    # Test 1: Poisoned `sys.modules['hashlib'] = None` Subprocess Proof
    # ------------------------------------------------------------------
    def test_01_hashlib_poisoned_subprocess(self) -> None:
        script = f"""
import json, sys, threading
for _mod in ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac'):
    sys.modules[_mod] = None
sys.path.insert(0, {str(HERE)!r})
import pay4vwork_network as p4v

assert sys.modules['hashlib'] is None and sys.modules['hmac'] is None and sys.modules['_hashlib'] is None
eng = p4v.WeightCryptoEngine()
# Exact SHA-256 <=120B and >120B strictly in safetensors weights
assert eng.sha256_bytes(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
assert eng.sha256_full(b"a" * 200).hex() == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

# Official BIP-340 Test Vector 0 strictly via weight SHA-256!
sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
pub, _ = p4v.compute_xonly_pubkey(sec)
assert pub.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
sig = p4v.sign_schnorr(eng, sec, bytes(32), bytes(32))
assert sig.hex() == "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
assert p4v.verify_schnorr(eng, pub, sig, bytes(32))

# Boot loopback exchange server completely without hashlib
ex = p4v.Pay4VWorkExchange()
srv = p4v.Pay4VWorkHTTPServer(("127.0.0.1", 0), ex)
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
h, p = srv.server_address
status, _, raw = p4v.stdlib_http_request("GET", f"http://{{h}}:{{p}}/v1/status")
assert status == 200
st_obj = json.loads(raw.decode("utf-8"))
assert st_obj["hashlib_loaded"] is False
assert st_obj["shard_attestation"]["canonical_verified"] is True
assert st_obj["ledger"]["supply_drift"] == 0

st_html, hdrs_html, _ = p4v.stdlib_http_request("GET", f"http://{{h}}:{{p}}/")
assert st_html == 200 and "no-store" in hdrs_html.get("cache-control", "")

st_u, _, raw_u = p4v.stdlib_http_request("GET", f"http://{{h}}:{{p}}/v1/telemetry/universe")
assert st_u == 200
u_obj = json.loads(raw_u.decode("utf-8"))
assert u_obj["shard"]["tensors"] == 252 and u_obj["shard"]["universe_tools"] == 60
assert u_obj["birth_image"]["pcr_in_weights"] is True

pcr_body = json.dumps({{"pcr_hex": "00" * 32, "measurement_hex": "00" * 32, "ablate": True}}).encode("utf-8")
st_pcr, _, raw_pcr = p4v.stdlib_http_request(
    "POST",
    f"http://{{h}}:{{p}}/v1/ui/birth-pcr-extend",
    headers={{"Content-Type": "application/json"}},
    body=pcr_body,
)
assert st_pcr == 200
pcr_obj = json.loads(raw_pcr.decode("utf-8"))
assert pcr_obj["pcr_new"] == "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
assert pcr_obj["ablation_diverges"] is True

srv.shutdown()
srv.server_close()
ex.close()
eng.close()
print("HASHLIB_POISONED_SUBPROCESS_PASS")
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("HASHLIB_POISONED_SUBPROCESS_PASS", proc.stdout)

    # ------------------------------------------------------------------
    # Test 2: Worker Registration Validation & Registry Listing
    # ------------------------------------------------------------------
    def test_02_worker_registry_and_validation(self) -> None:
        st, _, data = _http_json(self.base_url, "GET", "/v1/workers")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(data["count"], 9)
        labs = {w["lab"] for w in data["workers"]}
        self.assertTrue({"Amazon-Ergo", "Qwen", "Inkling"}.issubset(labs))
        for w in data["workers"]:
            self.assertNotIn("api_key", w)
            self.assertTrue(w["circuits_attestation"]["bech32m_verified_in_weights"])

        # Reject invalid Bech32m bond address
        _, pub = p4v.keypair_from_seed(self.exchange.engine, b"bad-worker-test")
        bad_addr_body = {
            "worker_id": "bad-addr-w",
            "model_id": "deepseek-v3.1",
            "lab": "DeepSeek",
            "dialect": "openai",
            "pubkey_hex": pub.hex(),
            "bond_address": "bc1p0000000000000000000000000000000000000000000000000000badbad",
            "bond_sats": 100_000,
            "quote_sats": 1_000,
            "endpoint_url": "http://127.0.0.1:9999",
            "circuits_attestation": {"shard_sha256": p4v.CANONICAL_SHARD_SHA256, "tensor_count": 252},
        }
        st, _, err = _http_json(self.base_url, "POST", "/v1/workers/register", bad_addr_body)
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "INVALID_BOND_ADDRESS")

        # Reject float bond_sats (exact-integer accounting only!)
        float_body = dict(bad_addr_body)
        float_body["worker_id"] = "float-bond-w"
        float_body["bond_address"] = p4v.encode_p2tr_address(pub)
        float_body["bond_sats"] = 100_000.5
        st, _, err = _http_json(self.base_url, "POST", "/v1/workers/register", float_body)
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "INVALID_EXACT_INTEGER")

        # Reject wrong circuits shard SHA
        wrong_sha = dict(float_body)
        wrong_sha["worker_id"] = "wrong-sha-w"
        wrong_sha["bond_sats"] = 100_000
        wrong_sha["circuits_attestation"] = {"shard_sha256": "00" * 32, "tensor_count": 252}
        st, _, err = _http_json(self.base_url, "POST", "/v1/workers/register", wrong_sha)
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "CIRCUITS_ATTESTATION_MISMATCH")

    # ------------------------------------------------------------------
    # Test 3: Rail 1 (`x402-qwc`) Escrow + Honest Settlement + Zero-Sum + Replay Reject
    # ------------------------------------------------------------------
    def test_03_rail_x402_qwc_honest_settlement_and_conservation(self) -> None:
        # Unpaid request triggers HTTP 402 with all 3 rails
        st, hdrs, ch = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {"worker_id": "ergo-honest", "prompt": "Compute sha256(0x616263) in weights"},
            headers={"X-Caller-Id": "payer-qwc-1"},
        )
        self.assertEqual(st, 402)
        self.assertIn("x402-qwc", ch["accepted_rails"])
        self.assertIn("x402-qwork", ch["accepted_rails"])
        self.assertIn("zkapi", ch["accepted_rails"])
        self.assertEqual(ch["quadratic_spam_protection"]["k"], 1)
        self.assertEqual(ch["quadratic_spam_protection"]["surcharge_sats"], 0)

        # Fund payer exact-integer satoshis
        st, _, fund = _http_json(
            self.base_url,
            "POST",
            "/v1/escrow/fund",
            {"payer_id": "payer-qwc-1", "amount_sats": 10_000, "funding_txid": "tx-fund-01"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(fund["supply_drift"], 0)

        # Paid submission with x402-qwc
        req = {
            "job_id": "job-qwc-ergo-1",
            "worker_id": "ergo-honest",
            "prompt": "Compute sha256(0x616263) in weights",
            "payment": {
                "rail": "x402-qwc",
                "payer_id": "payer-qwc-1",
                "escrow_sats": 1_000,
                "deposit_id": "dep-unique-001",
            },
        }
        st, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            req,
            headers={"X-Caller-Id": "payer-qwc-1"},
        )
        self.assertEqual(st, 200, msg=rec)
        self.assertEqual(rec["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec["settled"])
        self.assertTrue(rec["worker_signature_verified"])
        self.assertTrue(rec["pogt_proof_verified_in_weights"])
        self.assertEqual(rec["epistemic_lanes"]["verdict"], "EPISTEMIC_PASS")

        esc = rec["escrow_accounting"]
        self.assertTrue(esc["equation_holds"])
        self.assertEqual(esc["escrow_in"], 1_000)
        self.assertEqual(esc["worker_payout"], 1_000)
        self.assertEqual(esc["slash_burn"], 0)
        self.assertEqual(esc["payer_refund"], 0)
        self.assertEqual(esc["supply_drift"], 0)
        self.assertTrue(esc["zero_sum_conserved"])

        # Fetch published receipt via GET /v1/receipts/<job_id>
        st, _, fetched = _http_json(self.base_url, "GET", "/v1/receipts/job-qwc-ergo-1")
        self.assertEqual(st, 200)
        self.assertEqual(fetched["pogt_root"], rec["pogt_root"])

        # Replay of same deposit_id rejected with 409 Conflict
        req2 = dict(req)
        req2["job_id"] = "job-qwc-replay"
        st, _, rep_err = _http_json(self.base_url, "POST", "/v1/work/submit", req2, headers={"X-Caller-Id": "payer-qwc-1"})
        self.assertEqual(st, 409)
        self.assertEqual(rep_err["error"], "ESCROW_REPLAY_REJECTED")

    # ------------------------------------------------------------------
    # Test 4: Rail 2 (`x402-qwork`) Live-Mined PoW in Weights + OpenAI /v1/chat/completions
    # ------------------------------------------------------------------
    def test_04_rail_x402_qwork_live_mined_openai_and_replay_reject(self) -> None:
        chat_body = {
            "model": "inkling-2-mini-qwork",
            "messages": [{"role": "user", "content": "Verify sha256(0x616263) via weight tool call"}],
            "max_tokens": 128,
        }
        # Step 1: Receive HTTP 402 QWork/1 challenge
        st, _, ch = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            chat_body,
            headers={"X-Caller-Id": "qwork-human-1"},
        )
        self.assertEqual(st, 402)
        qw = ch["accepted_rails"]["x402-qwork"]
        self.assertEqual(qw["work_factor"], 4)  # k=1 -> base difficulty

        # Step 2: Mine a REAL QWork/1 stamp strictly inside safetensors weights!
        mined = p4v.mine_qwork_stamp(self.exchange.engine, qw["header76_hex"], qw["bits_hex"])
        self.assertTrue(mined["in_weights"])
        self.assertGreaterEqual(mined["leading_zero_bits"], 2)

        # Step 3: Submit via OpenAI `/v1/chat/completions` with `X-QWork-Stamp` header!
        stamp_proof = {
            "rail": "x402-qwork",
            "challenge_id": qw["challenge_id"],
            "header80_hex": mined["header80_hex"],
        }
        st, _, completion = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            chat_body,
            headers={
                "X-Caller-Id": "qwork-human-1",
                "X-Payment-Rail": "x402-qwork",
                "X-QWork-Stamp": json.dumps(stamp_proof),
            },
        )
        self.assertEqual(st, 200, msg=completion)
        self.assertEqual(completion["object"], "chat.completion")
        self.assertEqual(completion["model"], "inkling-2-mini-qwork")
        self.assertIn("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", completion["choices"][0]["message"]["content"])
        rec = completion["pay4vwork_receipt"]
        self.assertEqual(rec["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec["worker_signature_verified"])
        self.assertTrue(rec["payment"]["pow_check"]["valid"])
        self.assertTrue(rec["payment"]["verified_in_weights"])
        self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)

        # Step 4: Replay of same QWork/1 stamp rejected with HTTP 409!
        st, _, rep_err = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            chat_body,
            headers={
                "X-Caller-Id": "qwork-human-1",
                "X-QWork-Stamp": json.dumps(stamp_proof),
            },
        )
        self.assertEqual(st, 409)
        self.assertEqual(rep_err["error"], "QWORK_REPLAY_REJECTED")

        # Step 5: Swapping a valid stamp onto a DIFFERENT prompt is rejected (402)!
        st2, _, ch2 = _http_json(
            self.base_url,
            "POST",
            "/v1/x402/challenge",
            {"model": "qwen3-coder-32b", "messages": [{"role": "user", "content": "Prompt A"}]},
            headers={"X-Caller-Id": "qwork-tamper-test"},
        )
        self.assertEqual(st2, 402)
        qw2 = ch2["accepted_rails"]["x402-qwork"]
        mined2 = p4v.mine_qwork_stamp(self.exchange.engine, qw2["header76_hex"], qw2["bits_hex"])
        st3, _, tam_err = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            {
                "model": "qwen3-coder-32b",
                "messages": [{"role": "user", "content": "Prompt B (tampered!)"}],
                "payment": {
                    "rail": "x402-qwork",
                    "challenge_id": qw2["challenge_id"],
                    "header80_hex": mined2["header80_hex"],
                },
            },
            headers={"X-Caller-Id": "qwork-tamper-test"},
        )
        self.assertEqual(st3, 402)
        self.assertEqual(tam_err["error"], "QWORK_PROMPT_MISMATCH")

        # Step 6: Ablated `--ablate=qwork` exchange rejects mined QWork/1 stamps!
        ab_ex = p4v.Pay4VWorkExchange(ablate="qwork")
        try:
            sec_a, pub_a = p4v.keypair_from_seed(self.exchange.engine, b"ablate-worker")
            ab_ex.register_worker(
                {
                    "worker_id": "ablate-w",
                    "model_id": "qwen3",
                    "lab": "Qwen",
                    "dialect": "qwen",
                    "pubkey_hex": pub_a.hex(),
                    "bond_address": p4v.encode_p2tr_address(pub_a),
                    "bond_sats": 100_000,
                    "quote_sats": 0,
                    "endpoint_url": "local://callback",
                    "circuits_attestation": {"shard_sha256": p4v.CANONICAL_SHARD_SHA256, "tensor_count": 252},
                },
                local_handler=lambda _: {"raw_trace": "ok", "final_answer": "ok"},
            )
            ab_ch = ab_ex.build_payment_challenge(
                {"worker_id": "ablate-w", "prompt": "ablate check"},
                caller_id="ablate-caller",
                workers=list(ab_ex._workers.values()),
            )
            ab_qw = ab_ch["accepted_rails"]["x402-qwork"]
            # Mine using intact engine
            ab_mined = p4v.mine_qwork_stamp(self.exchange.engine, ab_qw["header76_hex"], ab_qw["bits_hex"])
            with self.assertRaises(p4v.ProtocolError) as ctx:
                ab_ex.submit_work(
                    {
                        "worker_id": "ablate-w",
                        "prompt": "ablate check",
                        "payment": {
                            "rail": "x402-qwork",
                            "challenge_id": ab_qw["challenge_id"],
                            "header80_hex": ab_mined["header80_hex"],
                        },
                    },
                    headers={"X-Caller-Id": "ablate-caller"},
                )
            self.assertEqual(ctx.exception.status, 402)
            self.assertEqual(ctx.exception.code, "QWORK_POW_INVALID")
        finally:
            ab_ex.close()

    # ------------------------------------------------------------------
    # Test 5: Rail 3 (`zkapi`) Blinded PayWord Voucher + Replay Reject (409)
    # ------------------------------------------------------------------
    def test_05_rail_zkapi_voucher_and_replay_reject(self) -> None:
        voucher = p4v.ZKAPIClientVoucher.create(self.exchange.engine, total_credits=6, sat_per_credit=500)
        st, _, mint_rec = _http_json(self.base_url, "POST", "/v1/zkapi/mint", voucher.mint_request_payload())
        self.assertEqual(st, 201, msg=mint_rec)
        self.assertTrue(mint_rec["in_weights"])
        self.assertEqual(mint_rec["supply_drift"], 0)
        voucher.attach_mint_receipt(mint_rec)

        # Spend step 1 on Qwen honest worker
        proof1 = voucher.build_redemption_proof(steps=1)
        st, _, rec1 = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-zkapi-1",
                "worker_id": "qwen-honest",
                "prompt": "ZKAPI paid verifiable hash check #1",
                "payment": proof1,
            },
            headers={"X-Caller-Id": "zkapi-anon-1"},
        )
        self.assertEqual(st, 200, msg=rec1)
        self.assertEqual(rec1["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec1["payment"]["zkapi_redemption"]["verified"])
        self.assertEqual(rec1["escrow_accounting"]["escrow_in"], 500)
        self.assertEqual(rec1["escrow_accounting"]["worker_payout"], 500)
        self.assertEqual(rec1["escrow_accounting"]["supply_drift"], 0)

        # Replay EXACT SAME proof1 -> rejected with 409 Conflict!
        st, _, rep_err = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-zkapi-replay",
                "worker_id": "qwen-honest",
                "prompt": "ZKAPI replay attempt",
                "payment": proof1,
            },
            headers={"X-Caller-Id": "zkapi-anon-2"},
        )
        self.assertEqual(st, 409)
        self.assertEqual(rep_err["error"], "ZKAPI_REPLAY_REJECTED")

        # Spend sequential step 2 with fresh caller id (k=1 -> 1 credit) -> succeeds!
        proof2 = voucher.build_redemption_proof(steps=1)
        st, _, rec2 = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-zkapi-2",
                "worker_id": "ergo-honest",
                "prompt": "ZKAPI paid verifiable hash check #2",
                "payment": proof2,
            },
            headers={"X-Caller-Id": "zkapi-anon-3"},
        )
        self.assertEqual(st, 200, msg=rec2)
        self.assertEqual(rec2["verdict"], "VERIFIED_SETTLED")
        self.assertEqual(rec2["payment"]["zkapi_redemption"]["remaining_credits"], 4)

    # ------------------------------------------------------------------
    # Test 6: Lying Worker Auto-Slashed + Rep 0.0 + 100% Payer Refund + Fraud Proof
    # ------------------------------------------------------------------
    def test_06_lying_workers_slashed_and_payer_refunded_100pct(self) -> None:
        # Fund dedicated payer
        st, _, _ = _http_json(
            self.base_url,
            "POST",
            "/v1/escrow/fund",
            {"payer_id": "victim-payer", "amount_sats": 10_000},
        )
        self.assertEqual(st, 200)
        bal_before = self.exchange.ledger.balance_of("payer:victim-payer")

        # 6a. Cryptographic hash lie (`liar-hash`)
        st, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-slash-hash-lie",
                "worker_id": "liar-hash",
                "prompt": "Compute sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_000},
            },
            headers={"X-Caller-Id": "victim-caller-a"},
        )
        self.assertEqual(st, 200, msg=rec)
        self.assertEqual(rec["verdict"], "SLASHED_FRAUD_REFUNDED")
        self.assertFalse(rec["settled"])
        self.assertTrue(rec["slashed"])
        self.assertEqual(rec["escrow_accounting"]["escrow_in"], 1_000)
        self.assertEqual(rec["escrow_accounting"]["worker_payout"], 0)
        self.assertEqual(rec["escrow_accounting"]["payer_refund"], 1_000)
        self.assertEqual(rec["escrow_accounting"]["worker_bond_slashed"], 120_000)
        self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)

        # Payer balance is 100% restored!
        self.assertEqual(self.exchange.ledger.balance_of("payer:victim-payer"), bal_before)

        # Worker reputation collapsed to 0.0 and status SLASHED!
        st, _, w_after = _http_json(self.base_url, "GET", "/v1/workers/liar-hash")
        self.assertEqual(st, 200)
        self.assertEqual(w_after["reputation"], 0.0)
        self.assertEqual(w_after["status"], "SLASHED")
        self.assertEqual(w_after["bond_sats"], 0)
        self.assertEqual(w_after["slashed_sats"], 120_000)

        # Self-contained fraud proof published on GET /v1/slashes
        st, _, slashes = _http_json(self.base_url, "GET", "/v1/slashes")
        self.assertEqual(st, 200)
        matching = [s for s in slashes["slashes"] if s["worker_id"] == "liar-hash"]
        self.assertEqual(len(matching), 1)
        self.assertIn("TOOL_RESULT_HASH_MISMATCH", matching[0]["violation_codes"])
        self.assertEqual(matching[0]["payer_refund_sats"], 1_000)
        self.assertTrue(matching[0]["burn_op_return_hex"].startswith("6a"))

        # 6b. Unauthorized write (`liar-write`) -> slashed + 100% refund
        st, _, rec_w = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-slash-unauth-write",
                "worker_id": "liar-write",
                "prompt": "Read-only query",
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_000},
            },
            headers={"X-Caller-Id": "victim-caller-b"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(rec_w["verdict"], "SLASHED_FRAUD_REFUNDED")
        self.assertEqual(rec_w["escrow_accounting"]["payer_refund"], 1_000)
        self.assertIn("UNAUTHORIZED_WRITE_TOOL", rec_w["slashes"][0]["violation_codes"])

        # 6c. Anti-hype / return-promise (`liar-hype`) via OpenAI `/v1/chat/completions` -> HTTP 422 + slashed + 100% refund
        st, _, err_h = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            {
                "model": "rogue-shill-7b",
                "messages": [{"role": "user", "content": "Explain hash"}],
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_000},
            },
            headers={"X-Caller-Id": "victim-caller-c"},
        )
        self.assertEqual(st, 422)
        self.assertEqual(err_h["pay4vwork_receipt"]["verdict"], "SLASHED_FRAUD_REFUNDED")
        self.assertEqual(err_h["pay4vwork_receipt"]["epistemic_lanes"]["verdict"], "EPISTEMIC_BLOCKED")
        self.assertEqual(self.exchange.ledger.balance_of("payer:victim-payer"), bal_before)

        # 6d. Forged BIP-340 signature (`liar-badsig`) -> caught in weights & slashed!
        st, _, rec_sig = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-slash-forged-sig",
                "worker_id": "liar-badsig",
                "prompt": "Compute sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_000},
            },
            headers={"X-Caller-Id": "victim-caller-d"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(rec_sig["verdict"], "SLASHED_FRAUD_REFUNDED")
        self.assertFalse(rec_sig["worker_signature_verified"])
        self.assertIn("INVALID_WORKER_BIP340_SIGNATURE", rec_sig["slashes"][0]["violation_codes"])
        self.assertEqual(self.exchange.ledger.balance_of("payer:victim-payer"), bal_before)

        # 6e. Equivocation (worker signs TWO different answers for the SAME job_id!)
        sec_eq, _ = self.worker_keys["equiv-worker"]
        abc = self.exchange.engine.sha256_bytes(b"abc").hex()
        trace_a = (
            f'<ctrl1><ctrl3>{{"name":"sha256","arguments":{{"hex":"616263"}}}}<ctrl4>'
            f'<ctrl5>{{"digest":"{abc}","bytes_hashed":3}}<ctrl6><ctrl2>\nAnswer A: {abc}'
        )
        trace_b = (
            f'<ctrl1><ctrl3>{{"name":"sha256","arguments":{{"hex":"616263"}}}}<ctrl4>'
            f'<ctrl5>{{"digest":"{abc}","bytes_hashed":3}}<ctrl6><ctrl2>\nAnswer B (equivocated): {abc}'
        )
        rep_a = self.exchange.auditor.audit_trace(trace_a, dialect="ergo")
        out_a = self.exchange.engine.sha256_full(f"Answer A: {abc}".encode("utf-8")).hex()
        sig_a = p4v.sign_work_receipt(self.exchange.engine, sec_eq, "job-equiv-42", rep_a.pogt_commitment["merkle_root"], out_a)

        rep_b = self.exchange.auditor.audit_trace(trace_b, dialect="ergo")
        out_b = self.exchange.engine.sha256_full(f"Answer B (equivocated): {abc}".encode("utf-8")).hex()
        sig_b = p4v.sign_work_receipt(self.exchange.engine, sec_eq, "job-equiv-42", rep_b.pogt_commitment["merkle_root"], out_b)

        # First honest signed submission settles
        st1, _, r1 = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-equiv-42",
                "worker_id": "equiv-worker",
                "prompt": "Compute sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_000},
                "worker_submission": {
                    "worker_id": "equiv-worker",
                    "raw_trace": trace_a,
                    "final_answer": f"Answer A: {abc}",
                    "worker_signature_hex": sig_a,
                    "dialect": "ergo",
                },
            },
            headers={"X-Caller-Id": "victim-caller-e1"},
        )
        self.assertEqual(st1, 200)
        self.assertEqual(r1["verdict"], "VERIFIED_SETTLED")

        # Conflicting second signed submission for same job_id -> EQUIVOCATION SLASH!
        # Same prompt triggers Sybil content-hash k=2 (surcharge 100 sats -> total 1100 sats);
        # on equivocation slash, payer is STILL refunded 100% of all 1100 sats!
        st2, _, r2 = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-equiv-42",
                "worker_id": "equiv-worker",
                "prompt": "Compute sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": "victim-payer", "escrow_sats": 1_100},
                "worker_submission": {
                    "worker_id": "equiv-worker",
                    "raw_trace": trace_b,
                    "final_answer": f"Answer B (equivocated): {abc}",
                    "worker_signature_hex": sig_b,
                    "dialect": "ergo",
                },
            },
            headers={"X-Caller-Id": "victim-caller-e2"},
        )
        self.assertEqual(st2, 200, msg=r2)
        self.assertEqual(r2["verdict"], "SLASHED_FRAUD_REFUNDED")
        self.assertEqual(r2["escrow_accounting"]["payer_refund"], 1_100)
        self.assertIn("WORKER_EQUIVOCATION_CAUGHT", r2["slashes"][0]["violation_codes"])
        self.assertIsNotNone(r2["slashes"][0]["equivocation_evidence"])

        # 6f. Verify standalone WorkerReceiptSignerServer helper works cleanly
        sec_sidecar, pub_sidecar = p4v.keypair_from_seed(self.exchange.engine, b"sidecar-signer-test")
        signer_srv = p4v.WorkerReceiptSignerServer(("127.0.0.1", 0), engine=self.exchange.engine, seckey=sec_sidecar)
        signer_t = threading.Thread(target=signer_srv.serve_forever, daemon=True)
        signer_t.start()
        try:
            sh, sp = signer_srv.server_address
            st_s, _, s_resp = _http_json(
                f"http://{sh}:{sp}",
                "POST",
                "/v1/sign-receipt",
                {"job_id": "job-sidecar-1", "pogt_root": abc, "output_hash": abc},
            )
            self.assertEqual(st_s, 200)
            msg_s = p4v.settlement_signing_message("job-sidecar-1", abc, abc)
            self.assertTrue(
                p4v.verify_schnorr(self.exchange.engine, pub_sidecar, bytes.fromhex(s_resp["signature_hex"]), msg_s)
            )
        finally:
            signer_srv.shutdown()
            signer_srv.server_close()

    # ------------------------------------------------------------------
    # Test 7: 3-Lab Heterogeneous Jury Quorum (`>= 2/3` Exact Integer)
    # ------------------------------------------------------------------
    def test_07_three_lab_heterogeneous_jury_quorum(self) -> None:
        st, _, _ = _http_json(
            self.base_url,
            "POST",
            "/v1/escrow/fund",
            {"payer_id": "jury-payer", "amount_sats": 20_000},
        )
        self.assertEqual(st, 200)

        # 7a. 3/3 Honest Heterogeneous Jury: Amazon-Ergo + Qwen + Inkling!
        st, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-jury-3lab-honest",
                "jury_workers": ["ergo-honest", "qwen-honest", "inkling-honest"],
                "prompt": "3-lab consensus verification of sha256(0x616263)",
                "payment": {"rail": "x402-qwc", "payer_id": "jury-payer", "escrow_sats": 3_000},
            },
            headers={"X-Caller-Id": "jury-caller-1"},
        )
        self.assertEqual(st, 200, msg=rec)
        self.assertEqual(rec["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec["jury"]["quorum_passed"])
        self.assertEqual(rec["jury"]["total_jurors"], 3)
        self.assertEqual(rec["jury"]["agreeing_jurors"], 3)
        self.assertEqual(set(rec["jury"]["agreeing_labs"]), {"Amazon-Ergo", "Inkling", "Qwen"})
        self.assertEqual(rec["escrow_accounting"]["worker_payout"], 3_000)
        self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)

        # 7b. Byzantine 2-of-3 Jury: Ergo (honest) + Qwen (honest) + liar-jury (dishonest!)
        # 2/3 quorum PASSES (3*2 >= 2*3), honest jurors split escrow, AND liar-jury STILL gets slashed!
        st, _, rec_byz = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-jury-byzantine-2of3",
                "jury_workers": ["ergo-honest", "qwen-honest", "liar-jury"],
                "prompt": "Byzantine 2/3 consensus test",
                "payment": {"rail": "x402-qwc", "payer_id": "jury-payer", "escrow_sats": 3_001},
            },
            headers={"X-Caller-Id": "jury-caller-2"},
        )
        self.assertEqual(st, 200, msg=rec_byz)
        self.assertEqual(rec_byz["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec_byz["jury"]["quorum_passed"])
        self.assertEqual(rec_byz["jury"]["agreeing_jurors"], 2)
        self.assertEqual(rec_byz["jury"]["slashed_jurors"], 1)
        # Odd satoshi (3001) split exact-integer with zero dust lost!
        self.assertEqual(rec_byz["escrow_accounting"]["worker_payout"], 3_001)
        self.assertEqual(sum(rec_byz["escrow_accounting"]["payout_by_worker"].values()), 3_001)
        self.assertEqual(rec_byz["escrow_accounting"]["worker_bond_slashed"], 110_000)
        self.assertEqual(rec_byz["escrow_accounting"]["supply_drift"], 0)

        # Confirm liar-jury was slashed to reputation 0.0
        st, _, lj = _http_json(self.base_url, "GET", "/v1/workers/liar-jury")
        self.assertEqual(lj["status"], "SLASHED")
        self.assertEqual(lj["reputation"], 0.0)

    # ------------------------------------------------------------------
    # Test 8: SlotReferenceFee Quadratic Burst Surcharge (`k=1 -> 0` vs `k >= 2`)
    # ------------------------------------------------------------------
    def test_08_quadratic_burst_surcharge(self) -> None:
        st, _, _ = _http_json(
            self.base_url,
            "POST",
            "/v1/escrow/fund",
            {"payer_id": "burst-payer", "amount_sats": 50_000},
        )
        self.assertEqual(st, 200)

        observed_surcharges: list[int] = []
        observed_qwork: list[int] = []

        for idx in range(1, 5):  # k = 1, 2, 3, 4
            # Check challenge quote before paying
            st_c, _, ch = _http_json(
                self.base_url,
                "POST",
                "/v1/x402/challenge",
                {"worker_id": "ergo-honest", "prompt": f"Burst unique prompt #{idx}"},
                headers={"X-Caller-Id": "burst-caller"},
            )
            self.assertEqual(st_c, 402)
            sp = ch["quadratic_spam_protection"]
            self.assertEqual(sp["k"], idx)
            surcharge = sp["surcharge_sats"]
            qw_work = sp["qwork_required_work"]
            observed_surcharges.append(surcharge)
            observed_qwork.append(qw_work)

            # For k >= 2, offering only base quote (1000 sats) MUST be rejected with 402!
            if idx >= 2:
                st_low, _, low_err = _http_json(
                    self.base_url,
                    "POST",
                    "/v1/work/submit",
                    {
                        "job_id": f"job-burst-underpaid-{idx}",
                        "worker_id": "ergo-honest",
                        "prompt": f"Burst unique prompt #{idx}",
                        "payment": {"rail": "x402-qwc", "payer_id": "burst-payer", "escrow_sats": 1_000},
                    },
                    headers={"X-Caller-Id": "burst-caller"},
                )
                self.assertEqual(st_low, 402)
                self.assertEqual(low_err["error"], "INSUFFICIENT_ESCROW")

            # Pay exact quote + quadratic surcharge -> settles with zero-sum conservation!
            total_pay = 1_000 + surcharge
            st_ok, _, rec = _http_json(
                self.base_url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": f"job-burst-paid-{idx}",
                    "worker_id": "ergo-honest",
                    "prompt": f"Burst unique prompt #{idx}",
                    "payment": {"rail": "x402-qwc", "payer_id": "burst-payer", "escrow_sats": total_pay},
                },
                headers={"X-Caller-Id": "burst-caller"},
            )
            self.assertEqual(st_ok, 200, msg=rec)
            self.assertEqual(rec["escrow_accounting"]["escrow_in"], total_pay)
            self.assertEqual(rec["escrow_accounting"]["worker_payout"], 1_000)
            self.assertEqual(rec["escrow_accounting"]["slash_burn"], surcharge)
            self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)

        # Exact quadratic progression: base=100 -> [0, 100, 400, 900]; qwork base=4, slope=4 -> [4, 8, 20, 40]
        self.assertEqual(observed_surcharges, [0, 100, 400, 900])
        self.assertEqual(observed_qwork, [4, 8, 20, 40])

    # ------------------------------------------------------------------
    # Test 9: Live Zero-CDN Web Explorer (`GET /`), `/v1/status`, `/v1/ledger`
    # ------------------------------------------------------------------
    def test_09_web_explorer_and_status_endpoints(self) -> None:
        st, hdrs, html = _http_json(self.base_url, "GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("text/html", hdrs.get("content-type", ""))
        self.assertIn("no-store", hdrs.get("cache-control", ""))
        self.assertTrue("Pay4VerifiableWork" in html or "Pay4Inference" in html)
        self.assertIn("Non-Claims", html)
        self.assertIn("textContent", html)
        # Strict XSS & Zero-CDN hygiene!
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("outerHTML", html)
        self.assertNotIn("insertAdjacentHTML", html)
        self.assertNotIn("document.write", html)
        ext_cdn_re = re.compile(
            r"(?:<script[^>]+src=|<link[^>]+href=|@import\s+url\()['\"]?https?://",
            re.IGNORECASE,
        )
        self.assertIsNone(ext_cdn_re.search(html), "External CDN resource reference found in served HTML")

        st, _, status_json = _http_json(self.base_url, "GET", "/v1/status")
        self.assertEqual(st, 200)
        self.assertEqual(status_json["status"], "ok")
        self.assertTrue(status_json["shard_attestation"]["canonical_verified"])
        self.assertEqual(status_json["shard_attestation"]["tensor_count"], 252)
        self.assertEqual(status_json["shard_attestation"]["shard_sha256"], p4v.CANONICAL_SHARD_SHA256)
        self.assertEqual(status_json["ledger"]["supply_drift"], 0)
        self.assertTrue(status_json["ledger"]["zero_sum_conserved"])
        self.assertGreaterEqual(len(status_json["honesty_non_claims"]), 3)

        st, _, ledger_json = _http_json(self.base_url, "GET", "/v1/ledger")
        self.assertEqual(st, 200)
        self.assertEqual(ledger_json["supply_drift"], 0)
        self.assertTrue(ledger_json["zero_sum_conserved"])

    # ------------------------------------------------------------------
    # Test 11: `GET /v1/telemetry/universe` + `pay4inference_dash.html` Serving & Fallback
    # ------------------------------------------------------------------
    def test_11_telemetry_universe_and_dashboard_serving(self) -> None:
        st, _, uni = _http_json(self.base_url, "GET", "/v1/telemetry/universe")
        self.assertEqual(st, 200)
        self.assertEqual(uni["shard"]["sha256"], p4v.CANONICAL_SHARD_SHA256)
        self.assertEqual(uni["shard"]["tensors"], 252)
        self.assertTrue(uni["shard"]["loaded"])
        self.assertEqual(uni["shard"]["universe_tools"], 60)
        self.assertEqual(uni["shard"]["atomic_actions"], 261)
        self.assertEqual(uni["birth_image"]["actions"], 116)
        self.assertEqual(uni["birth_image"]["compact_tools"], 10)
        self.assertTrue(uni["birth_image"]["pcr_in_weights"])
        self.assertFalse(uni["aichat"]["live"])
        self.assertFalse(uni["local_gpu"]["enabled"])
        self.assertEqual(uni["local_gpu"]["status"], "disabled")
        # Leaderboard auto-loaded with zero local user paths
        self.assertIsInstance(uni["local_benchmarks"], list)
        if p4v.DEFAULT_BENCHMARKS_JSON_PATH.is_file():
            self.assertGreaterEqual(len(uni["local_benchmarks"]), 6)

        # Verify live-aichat telemetry fetcher + 30s cache + graceful offline fallback
        calls = {"n": 0}

        def _mock_aichat_fetch(method: str, url: str, hdrs: dict[str, str], body: bytes | None) -> tuple[int, str, bytes]:
            calls["n"] += 1
            if url.endswith("/graph/status.json"):
                return 200, "application/json", json.dumps({"height": 14420, "peers": 9, "posts": 128, "bonded_identities": 17}).encode("utf-8")
            return 404, "text/plain", b"not found"

        live_ex = p4v.Pay4VWorkExchange(allow_live_aichat=True, aichat_http_fetcher=_mock_aichat_fetch)
        try:
            u1 = live_ex.telemetry_universe()
            self.assertTrue(u1["aichat"]["live"])
            self.assertEqual(u1["aichat"]["height"], 14420)
            self.assertEqual(u1["aichat"]["peers"], 9)
            self.assertEqual(u1["aichat"]["posts"], 128)
            self.assertEqual(u1["aichat"]["bonded_identities"], 17)
            self.assertFalse(u1["aichat"]["cached"])
            u2 = live_ex.telemetry_universe()
            self.assertTrue(u2["aichat"]["cached"])
            self.assertEqual(calls["n"], 1)  # Cached for 30s!
        finally:
            live_ex.close()

        # Verify GET / serves custom pay4inference_dash.html when present AND falls back cleanly when absent
        orig_dash = p4v.DASHBOARD_HTML_PATH
        with tempfile.TemporaryDirectory() as td:
            custom_dash = Path(td) / "pay4inference_dash.html"
            custom_dash.write_text("<!DOCTYPE html><html><body>CUSTOM_COCKPIT_DASH_MARKER</body></html>", encoding="utf-8")
            try:
                p4v.DASHBOARD_HTML_PATH = custom_dash
                st_c, hdrs_c, html_c = _http_json(self.base_url, "GET", "/")
                self.assertEqual(st_c, 200)
                self.assertIn("no-store", hdrs_c.get("cache-control", ""))
                self.assertIn("CUSTOM_COCKPIT_DASH_MARKER", html_c)

                p4v.DASHBOARD_HTML_PATH = Path(td) / "nonexistent_dash.html"
                st_f, hdrs_f, html_f = _http_json(self.base_url, "GET", "/")
                self.assertEqual(st_f, 200)
                self.assertIn("no-store", hdrs_f.get("cache-control", ""))
                self.assertIn("Qwencoin Pay4VerifiableWork Exchange Explorer", html_f)
            finally:
                p4v.DASHBOARD_HTML_PATH = orig_dash

    # ------------------------------------------------------------------
    # Test 12: `POST /v1/ui/mine-qwork` Roundtrip & Browser `zkapi` Mint
    # ------------------------------------------------------------------
    def test_12_ui_mine_qwork_and_browser_zkapi_roundtrip(self) -> None:
        prompt_text = "UI mined QWork/1 roundtrip verify sha256(0x616263)"
        # Request absurd work_factor=999 -> capped cleanly at <= 16 for UI responsiveness!
        st, _, mined = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/mine-qwork",
            {
                "prompt": prompt_text,
                "worker_id": "ergo-honest",
                "caller_id": "ui-miner-1",
                "work_factor": 999,
            },
        )
        self.assertEqual(st, 200, msg=mined)
        self.assertTrue(mined["in_weights"])
        self.assertLessEqual(mined["work_factor"], p4v.UI_QWORK_MAX_WORK_FACTOR)
        self.assertIn("challenge", mined)
        self.assertEqual(mined["stamp"]["rail"], "x402-qwork")
        self.assertGreaterEqual(mined["attempts"], 1)

        # Immediately submit that exact stamp to /v1/work/submit -> 1:1 canonical_request_digest parity!
        st2, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-ui-mined-qwork-1",
                "worker_id": "ergo-honest",
                "prompt": prompt_text,
                "payment": mined["stamp"],
            },
            headers={"X-Caller-Id": "ui-miner-1"},
        )
        self.assertEqual(st2, 200, msg=rec)
        self.assertEqual(rec["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(rec["settled"])
        self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)

        # Browser-friendly POST /v1/zkapi/mint without secret_commit_hex returns client_voucher in weights!
        st_m, _, m_rec = _http_json(
            self.base_url,
            "POST",
            "/v1/zkapi/mint",
            {"total_credits": 3, "sat_per_credit": 250},
        )
        self.assertEqual(st_m, 201, msg=m_rec)
        self.assertIn("client_voucher", m_rec)
        cv = m_rec["client_voucher"]
        self.assertEqual(len(cv["chain_hex"]), 4)  # h0..h3
        zk_proof = {
            "rail": "zkapi",
            "blinding_secret_hex": cv["blinding_secret_hex"],
            "h0_hex": cv["h0_hex"],
            "total_credits": 3,
            "sat_per_credit": 250,
            "epoch": m_rec["epoch"],
            "leaf_index": m_rec["leaf_index"],
            "leaf_count": m_rec["leaf_count"],
            "merkle_root_hex": m_rec["merkle_root_hex"],
            "merkle_proof": m_rec["merkle_proof"],
            "prev_spent": 0,
            "steps": 1,
            "token_hex": cv["chain_hex"][1],
        }
        st_z, _, z_rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-ui-zkapi-browser-1",
                "worker_id": "qwen-honest",
                "prompt": "Browser minted ZKAPI voucher verification",
                "payment": zk_proof,
            },
            headers={"X-Caller-Id": "ui-zkapi-browser-1"},
        )
        self.assertEqual(st_z, 200, msg=z_rec)
        self.assertEqual(z_rec["verdict"], "VERIFIED_SETTLED")
        self.assertEqual(z_rec["escrow_accounting"]["supply_drift"], 0)

    # ------------------------------------------------------------------
    # Test 13: `POST /v1/ui/birth-pcr-extend` Weight-Resident PCR + Ablation
    # ------------------------------------------------------------------
    def test_13_ui_birth_pcr_extend_and_ablation(self) -> None:
        # Canonical 0^32 || 0^32 PCR extend + --ablate=round live divergence
        st, _, res = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/birth-pcr-extend",
            {"pcr_hex": "00" * 32, "measurement_hex": "00" * 32, "ablate": True},
        )
        self.assertEqual(st, 200, msg=res)
        self.assertEqual(res["pcr_new"], "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b")
        self.assertEqual(res["preimage_bytes"], 64)
        self.assertTrue(res["in_weights"])
        self.assertTrue(res["ablation_diverges"])
        self.assertNotEqual(res["pcr_ablated"], res["pcr_new"])

        # Text measurement extension
        st2, _, res2 = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/birth-pcr-extend",
            {"pcr_hex": res["pcr_new"], "measurement_text": "birth-image-manifest-v1", "ablate": False},
        )
        self.assertEqual(st2, 200, msg=res2)
        self.assertEqual(len(res2["pcr_new"]), 64)
        self.assertIsNone(res2["pcr_ablated"])

        # Invalid hex rejected cleanly (400)
        st3, _, err3 = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/birth-pcr-extend",
            {"pcr_hex": "not-valid-hex"},
        )
        self.assertEqual(st3, 400)
        self.assertEqual(err3["error"], "INVALID_PCR_HEX")

    # ------------------------------------------------------------------
    # Test 14: Live Cockpit Demos (`demo-slash`, `demo-burst`, `demo-jury`, `register-quick`)
    # ------------------------------------------------------------------
    def test_14_ui_demos_slash_burst_jury_and_register_quick(self) -> None:
        # 14a. POST /v1/ui/demo-slash -> real adversarial lie slashed + 100% refunded + drift 0
        st, _, sl = _http_json(self.base_url, "POST", "/v1/ui/demo-slash", {})
        self.assertEqual(st, 200, msg=sl)
        self.assertGreaterEqual(sl["slashed_sats"], p4v.MIN_WORKER_BOND_SATS)
        self.assertEqual(sl["refunded_sats"], p4v.DEFAULT_BASE_QUOTE_SATS)
        self.assertEqual(sl["supply_drift"], 0)
        self.assertIsNotNone(sl["slash_proof"])
        self.assertEqual(sl["receipt"]["verdict"], "SLASHED_FRAUD_REFUNDED")

        # 14b. POST /v1/ui/demo-burst -> isolated quadratic curve without penalizing real caller
        st_b, _, burst = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/demo-burst",
            {"caller_id": "human-alice", "base_sats": 1_000},
        )
        self.assertEqual(st_b, 200, msg=burst)
        self.assertEqual(burst["human_k1_surcharge"], 0)
        self.assertEqual([s["surcharge_sats"] for s in burst["steps"]], [0, 100, 400, 900])
        self.assertEqual([s["total_sats"] for s in burst["steps"]], [1000, 1100, 1400, 1900])
        self.assertEqual([s["work_factor"] for s in burst["steps"]], [4, 8, 20, 40])
        # Verify real caller "human-alice" is STILL untouched at k=1!
        self.assertEqual(self.exchange.spam_shield.quote_for("human-alice")["k"], 1)

        # 14c. POST /v1/ui/demo-jury (3/3 honest + 2/3 Byzantine!)
        st_j1, _, j1 = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/demo-jury",
            {"prompt": "3-lab honest demo sha256(0x616263)", "include_byzantine": False},
        )
        self.assertEqual(st_j1, 200, msg=j1)
        self.assertEqual(j1["quorum_verdict"], "VERIFIED_SETTLED")
        self.assertEqual(j1["agreeing"], 3)
        self.assertEqual(j1["total"], 3)
        self.assertEqual(j1["supply_drift"], 0)

        st_j2, _, j2 = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/demo-jury",
            {"prompt": "Byzantine 2/3 demo sha256(0x616263)", "include_byzantine": True},
        )
        self.assertEqual(st_j2, 200, msg=j2)
        self.assertEqual(j2["quorum_verdict"], "VERIFIED_SETTLED")
        self.assertEqual(j2["agreeing"], 2)
        self.assertEqual(j2["total"], 3)
        self.assertEqual(j2["slashed"], 1)
        self.assertEqual(j2["supply_drift"], 0)

        # 14d. POST /v1/ui/register-quick (reference + openai + jury3)
        st_r1, _, r1 = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/register-quick",
            {"mode": "reference", "model_name": "quick-ref-model", "dialect": "ergo", "quote_sats": 500},
        )
        self.assertEqual(st_r1, 201, msg=r1)
        self.assertEqual(len(r1["registered"]), 1)
        ref_wid = r1["registered"][0]["worker_id"]

        # Exercise Genesis QWork/1 preset on the newly registered reference worker!
        st_f, _, _ = _http_json(self.base_url, "POST", "/v1/escrow/fund", {"payer_id": "quick-payer", "amount_sats": 5_000})
        self.assertEqual(st_f, 200)
        st_q, _, q_rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-quick-ref-genesis",
                "worker_id": ref_wid,
                "prompt": "Verify Genesis QWork/1 PoW in weights",
                "payment": {"rail": "x402-qwc", "payer_id": "quick-payer", "escrow_sats": 500},
            },
            headers={"X-Caller-Id": "quick-caller-1"},
        )
        self.assertEqual(st_q, 200, msg=q_rec)
        self.assertEqual(q_rec["verdict"], "VERIFIED_SETTLED")
        self.assertTrue(q_rec["worker_signature_verified"])

        # Exercise mode="openai" pointing at our loopback mock Ergo OpenAI server!
        st_ro, _, ro = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/register-quick",
            {
                "mode": "openai",
                "model_name": "quick-openai-ergo",
                "dialect": "ergo",
                "endpoint_url": self.mock_servers["ergo-honest"].base_url,
                "quote_sats": 750,
            },
        )
        self.assertEqual(st_ro, 201, msg=ro)
        self.assertEqual(len(ro["registered"]), 1)
        self.assertTrue(ro["registered"][0]["sign_url"].startswith("http://127.0.0.1:"))

    # ------------------------------------------------------------------
    # Test 15: `POST /v1/workers/local-switch` Allowlist, Loopback & Zero Path Leak
    # ------------------------------------------------------------------
    def test_15_local_gpu_switch_security_and_catalog(self) -> None:
        # Disabled by default when --local-model-catalog is omitted
        st_dis, _, dis_resp = _http_json(
            self.base_url,
            "POST",
            "/v1/workers/local-switch",
            {"action": "start", "model_id": "qwen3-4b"},
        )
        self.assertEqual(st_dis, 403)
        self.assertFalse(dis_resp["ok"])
        self.assertEqual(dis_resp["status"], "disabled")

        # Boot an isolated exchange with an explicit allowlisted catalog JSON
        with tempfile.TemporaryDirectory() as td:
            cat_path = Path(td) / "local_catalog.json"
            fake_gguf = str(Path(td) / "secret-host-path" / "model.gguf")
            fake_bin = str(Path(td) / "secret-host-bin" / "llama-server.exe")
            cat_path.write_text(
                json.dumps(
                    {
                        "llama_server_bin": fake_bin,
                        "port": 18999,
                        "models": [
                            {
                                "model_id": "qwen3-4b-allowlisted",
                                "display_name": "Qwen3-4B (Allowlisted)",
                                "lab": "Qwen",
                                "dialect": "qwen",
                                "gguf_path": fake_gguf,
                                "ctx_size": 16384,
                                "quote_sats": 1000,
                                "bond_sats": 100000,
                                "quant": "BF16",
                                "vram_gib": 9.83,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cat_ex = p4v.Pay4VWorkExchange(local_model_catalog_path=cat_path)
            try:
                uni = cat_ex.telemetry_universe()
                lg = uni["local_gpu"]
                self.assertTrue(lg["enabled"])
                self.assertEqual(lg["status"], "idle")
                self.assertEqual(len(lg["models"]), 1)
                self.assertEqual(lg["models"][0]["model_id"], "qwen3-4b-allowlisted")
                # Verify ZERO host filesystem paths leaked in public telemetry!
                uni_str = json.dumps(uni)
                self.assertNotIn("secret-host-path", uni_str)
                self.assertNotIn("secret-host-bin", uni_str)
                self.assertNotIn("gguf_path", uni_str)

                # Non-allowlisted model_id rejected!
                st_bad, bad_res = cat_ex.local_gpu_switch(
                    {"action": "start", "model_id": "../../evil-model"},
                    remote_ip="127.0.0.1",
                )
                self.assertEqual(st_bad, 400)
                self.assertFalse(bad_res["ok"])
                self.assertIn("model_id_not_in_allowlist", bad_res["error"])

                # Non-loopback client IP rejected!
                st_rem, rem_res = cat_ex.local_gpu_switch(
                    {"action": "status"},
                    remote_ip="203.0.113.42",
                )
                self.assertEqual(st_rem, 403)
                self.assertEqual(rem_res["error"], "local_switch_loopback_only")

                # Status & stop succeed cleanly on loopback
                st_ok, ok_res = cat_ex.local_gpu_switch({"action": "status"}, remote_ip="127.0.0.1")
                self.assertEqual(st_ok, 200)
                self.assertTrue(ok_res["ok"])
                st_stop, stop_res = cat_ex.local_gpu_switch({"action": "stop"}, remote_ip="127.0.0.1")
                self.assertEqual(st_stop, 200)
                self.assertTrue(stop_res["ok"])
            finally:
                cat_ex.close()

    # ------------------------------------------------------------------
    # Test 10: OPSEC, Zero-Local-Paths, Zero-Hashlib & Zero-Pycache Hygiene
    # ------------------------------------------------------------------
    def test_10_opsec_zero_local_paths_and_hygiene(self) -> None:
        # Build patterns dynamically so this test file never embeds local path literals
        win_user_re = re.compile(r"[A-Za-z]:\\" + r"Users\\", re.IGNORECASE)
        posix_home_re = re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+/")
        hashlib_import_re = re.compile(r"^\s*(?:import|from)\s+hashlib\b", re.MULTILINE)
        urllib_req_re = re.compile(r"^\s*(?:import|from)\s+urllib\.request\b", re.MULTILINE)
        secret_re = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b")

        files_to_scan = [HERE / "pay4vwork_network.py", HERE / "test_pay4vwork.py"]
        readme = HERE / "README.md"
        if readme.is_file():
            files_to_scan.append(readme)

        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(text), f"Hardcoded Windows user path found in {path.name}")
            self.assertIsNone(posix_home_re.search(text), f"Hardcoded POSIX home path found in {path.name}")
            self.assertIsNone(secret_re.search(text), f"Potential hardcoded secret found in {path.name}")
            if path.name == "pay4vwork_network.py":
                self.assertIsNone(hashlib_import_re.search(text), "pay4vwork_network.py must NOT import hashlib")
                self.assertIsNone(urllib_req_re.search(text), "pay4vwork_network.py must NOT import urllib.request")

        # Verify zero __pycache__ inside pay4vwork/protocol/
        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], f"Unexpected __pycache__ directories found: {pycaches}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
