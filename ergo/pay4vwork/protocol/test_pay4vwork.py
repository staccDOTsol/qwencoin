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
    status, resp_headers, raw = p4v.stdlib_http_request(
        method, f"{base_url}{path}", headers=hdrs, body=raw_body, timeout=120.0
    )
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

st_fs, _, raw_fs = p4v.stdlib_http_request("GET", f"http://{{h}}:{{p}}/v1/farm/status")
assert st_fs == 200 and json.loads(raw_fs.decode("utf-8"))["enabled"] is False

wch_body = json.dumps({{"wallet_type": "ephemeral", "role": "buyer"}}).encode("utf-8")
st_wc, _, raw_wc = p4v.stdlib_http_request(
    "POST", f"http://{{h}}:{{p}}/v1/wallet/challenge",
    headers={{"Content-Type": "application/json"}}, body=wch_body,
)
assert st_wc == 200
wc = json.loads(raw_wc.decode("utf-8"))
assert wc["bech32m_verified_in_weights"] is True
ws_body = json.dumps({{
    "challenge_id": wc["challenge_id"],
    "address": wc["address"],
    "wallet_type": "ephemeral",
    "role": "buyer",
    "pubkey_hex": wc["pubkey_hex"],
    "signature": wc["signature"],
    "sig_scheme": "bip340",
}}).encode("utf-8")
st_ws, _, raw_ws = p4v.stdlib_http_request(
    "POST", f"http://{{h}}:{{p}}/v1/wallet/session",
    headers={{"Content-Type": "application/json"}}, body=ws_body,
)
assert st_ws == 200
ws = json.loads(raw_ws.decode("utf-8"))
assert ws["session"]["signature_verified_in_weights"] is True
assert ws["session"]["signature_scope"] == "bip340_verified_in_weights"

import p4i_consensus_v2 as p4i2
import p4i_graph_rail as p4ir
sec_p, pub_p = p4v.keypair_from_seed(eng, b"poison-p4i-v2")
c_env = p4i2.make_p4i_v2_commit(
    eng, job_id="job-p2", role="worker", peer_id="w-p2", pubkey_hex=pub_p.hex(),
    model_weights_sha256="11"*32, chat_template_sha256="22"*32,
    salt_hex="aa"*16, output_sha256=eng.sha256_full(b"hello").hex(),
    logprob_root=p4i2.compute_logprob_root(eng, [-50]), seckey=sec_p,
)
r_env = p4i2.make_p4i_v2_reveal(
    eng, commit_envelope=c_env, salt_hex="aa"*16, output_text="hello",
    tool_transcript_merkle_root=p4i2.compute_tool_transcript_merkle_root(eng, []),
    pogt_root="33"*32, logprob_checkpoints=[-50], seckey=sec_p,
)
ok_cr, why_cr = p4i2.verify_commit_reveal_pair(eng, c_env, r_env)
assert ok_cr, why_cr
st_gm, _, raw_gm = p4v.stdlib_http_request("GET", f"http://{{h}}:{{p}}/v1/graph-rail/messages")
assert st_gm == 200 and json.loads(raw_gm.decode("utf-8"))["status"]["protocol"] == "p4i/v2"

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
        self.assertEqual(esc["protocol_fee_bps"], 500)
        self.assertEqual(esc["protocol_fee_sats"], 50)
        self.assertEqual(esc["pol_crank_sats"], 30)
        self.assertEqual(esc["miner_crank_sats"], 20)
        self.assertEqual(esc["worker_payout"], 950)
        self.assertEqual(esc["slash_burn"], 0)
        self.assertEqual(esc["payer_refund"], 0)
        self.assertEqual(esc["supply_drift"], 0)
        self.assertTrue(esc["zero_sum_conserved"])
        self.assertEqual(rec["escrow_settlement"], esc)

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
        self.assertEqual(rec1["escrow_accounting"]["worker_payout"], 475)
        self.assertEqual(rec1["escrow_accounting"]["pol_crank_sats"], 15)
        self.assertEqual(rec1["escrow_accounting"]["miner_crank_sats"], 10)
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
        self.assertEqual(rec["escrow_accounting"]["worker_payout"], 2_850)
        self.assertEqual(rec["escrow_accounting"]["pol_crank_sats"], 90)
        self.assertEqual(rec["escrow_accounting"]["miner_crank_sats"], 60)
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
        # Odd satoshi (3001 - 150 protocol fee = 2851) split exact-integer with zero dust lost!
        self.assertEqual(rec_byz["escrow_accounting"]["worker_payout"], 2_851)
        self.assertEqual(sum(rec_byz["escrow_accounting"]["payout_by_worker"].values()), 2_851)
        self.assertEqual(rec_byz["escrow_accounting"]["pol_crank_sats"], 90)
        self.assertEqual(rec_byz["escrow_accounting"]["miner_crank_sats"], 60)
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
            self.assertEqual(rec["escrow_accounting"]["worker_payout"], 950)
            self.assertEqual(rec["escrow_accounting"]["pol_crank_sats"], 30)
            self.assertEqual(rec["escrow_accounting"]["miner_crank_sats"], 20)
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
    # Test 16: Multi-Instance Local Farm Scaling, VRAM Cap & Round-Robin Auto-Route
    # ------------------------------------------------------------------
    def test_16_multi_instance_farm_scaling_vram_cap_and_autoroute(self) -> None:
        # Default exchange (no catalog) reports farm disabled
        st, _, dis = _http_json(self.base_url, "GET", "/v1/farm/status")
        self.assertEqual(st, 200)
        self.assertFalse(dis["enabled"])

        with tempfile.TemporaryDirectory() as td:
            cat_path = Path(td) / "farm_catalog.json"
            cat_path.write_text(
                json.dumps(
                    {
                        "vram_budget_gib": 102.9,
                        "reserved_headroom_gib": 20.0,
                        "farm_base_port": 18081,
                        "llama_server_bin": str(Path(td) / "host-secret-bin" / "llama-server.exe"),
                        "models": [
                            {
                                "model_id": "inkling-iq4",
                                "display_name": "Inkling-2-Mini-QWork-IQ4",
                                "lab": "Inkling",
                                "dialect": "inkling",
                                "gguf_path": str(Path(td) / "host-secret-dir" / "inkling.gguf"),
                                "ctx_size": 16384,
                                "vram_gib": 17.99,
                                "quote_sats": 1000,
                                "bond_sats": 100000,
                                "quant": "IQ4_NL",
                                "decode_tok_s": 13.9,
                            },
                            {
                                "model_id": "qwen3-4b",
                                "display_name": "Qwen3-4B-Instruct-2507-Qwencoin",
                                "lab": "Qwen",
                                "dialect": "qwen",
                                "gguf_path": str(Path(td) / "host-secret-dir" / "qwen3-4b.gguf"),
                                "ctx_size": 16384,
                                "vram_gib": 9.83,
                                "quote_sats": 500,
                                "bond_sats": 100000,
                                "quant": "BF16",
                                "decode_tok_s": 19.42,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            farm_ex = p4v.Pay4VWorkExchange(local_model_catalog_path=cat_path)
            stopped_ports: list[int] = []

            def _mock_spawner(entry: dict[str, Any], port: int, ctx_size: int) -> dict[str, Any]:
                # Attach our real loopback mock Inkling OpenAI server!
                base = self.mock_servers["inkling-honest"].base_url
                return {
                    "port": port,
                    "pid": 90000 + (port % 1000),
                    "endpoint_url": base,
                    "stop_fn": lambda _p=port: stopped_ports.append(_p),
                }

            farm_ex._farm_mgr._spawn_instance_fn = _mock_spawner
            try:
                st0 = farm_ex.farm_status()
                self.assertTrue(st0["enabled"])
                self.assertEqual(st0["vram_budget_gib"], 102.9)
                self.assertEqual(st0["reserved_headroom_gib"], 20.0)
                self.assertEqual(st0["max_feasible_by_model"]["inkling-iq4"], 4)
                # Smaller ctx_size=8192 fits 5 instances!
                self.assertEqual(farm_ex._farm_mgr.max_feasible_for("inkling-iq4", ctx_size=8192), 5)
                # Zero host filesystem paths leaked!
                st0_json = json.dumps(st0)
                self.assertNotIn("host-secret-dir", st0_json)
                self.assertNotIn("host-secret-bin", st0_json)

                # Over-budget scale request (5x Inkling-IQ4 at 16384 ctx = 89.95 GiB > 82.9 GiB) MUST be refused!
                rc_over, resp_over = farm_ex.farm_scale(
                    {"model_id": "inkling-iq4", "count": 5, "ctx_size": 16384},
                    remote_ip="127.0.0.1",
                )
                self.assertEqual(rc_over, 400)
                self.assertFalse(resp_over["ok"])
                self.assertEqual(resp_over["error"], "vram_budget_exceeded")
                self.assertEqual(resp_over["max_feasible"], 4)

                # Non-loopback scale request rejected (403)
                rc_rem, resp_rem = farm_ex.farm_scale({"model_id": "inkling-iq4", "count": 1}, remote_ip="198.51.100.5")
                self.assertEqual(rc_rem, 403)
                self.assertEqual(resp_rem["error"], "farm_scale_loopback_only")

                # Scale to "max_feasible" -> spawns 4 co-managed Inkling-IQ4 instances on sequential ports!
                rc_max, resp_max = farm_ex.farm_scale(
                    {"model_id": "inkling-iq4", "count": "max_feasible"},
                    remote_ip="127.0.0.1",
                )
                self.assertEqual(rc_max, 200, msg=resp_max)
                self.assertTrue(resp_max["ok"])
                self.assertEqual(resp_max["active_count"], 4)
                self.assertEqual([i["port"] for i in resp_max["instances"]], [18081, 18082, 18083, 18084])
                self.assertAlmostEqual(resp_max["used_vram_gib"], 71.96, places=2)

                # Farm auto-routing ("farm:auto" and "farm:inkling-iq4") load-balances across all 4 instances!
                farm_ex.fund_payer("farm-buyer", 20_000)
                routed_workers: list[str] = []
                for idx in range(4):
                    target = "farm:auto" if idx % 2 == 0 else "farm:inkling-iq4"
                    rec = farm_ex.submit_work(
                        {
                            "job_id": f"job-farm-rr-{idx}",
                            "worker_id": target,
                            "prompt": f"Farm job #{idx} verify sha256(0x616263)",
                            "payment": {"rail": "x402-qwc", "payer_id": "farm-buyer", "escrow_sats": 1_000},
                        },
                        headers={"X-Caller-Id": f"farm-caller-{idx}"},
                    )
                    self.assertEqual(rec["verdict"], "VERIFIED_SETTLED")
                    self.assertEqual(rec["escrow_accounting"]["supply_drift"], 0)
                    routed_workers.append(rec["primary_worker_id"])
                self.assertEqual(len(set(routed_workers)), 4, f"Expected all 4 farm instances hit, got {routed_workers}")

                # Scale down 4 -> 2 cleanly stops 2 excess instances
                rc_dn, resp_dn = farm_ex.farm_scale({"model_id": "inkling-iq4", "count": 2}, remote_ip="127.0.0.1")
                self.assertEqual(rc_dn, 200)
                self.assertEqual(resp_dn["active_count"], 2)
                self.assertEqual(len(stopped_ports), 2)

                # Stop all (count: 0, model_id: "all") cleans up remaining 2 instances!
                rc_z, resp_z = farm_ex.farm_scale({"model_id": "all", "count": 0}, remote_ip="127.0.0.1")
                self.assertEqual(rc_z, 200)
                self.assertEqual(resp_z["active_count"], 0)
                self.assertEqual(resp_z["used_vram_gib"], 0.0)
                self.assertEqual(len(stopped_ports), 4)
            finally:
                farm_ex.close()

    # ------------------------------------------------------------------
    # Test 17: Browser Bitcoin Wallet Sessions (`UniSat`, `OKX`, `ephemeral`) & Escrow Binding
    # ------------------------------------------------------------------
    def test_17_browser_bitcoin_wallets_and_escrow_binding(self) -> None:
        # 17a. UniSat Taproot bc1p... challenge + session + replay rejection
        _, pub_u = p4v.keypair_from_seed(self.exchange.engine, b"unisat-buyer-key")
        unisat_addr = p4v.encode_p2tr_address(pub_u)
        st, _, ch_u = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/challenge",
            {"address": unisat_addr, "wallet_type": "unisat", "role": "buyer"},
        )
        self.assertEqual(st, 200, msg=ch_u)
        self.assertTrue(ch_u["bech32m_verified_in_weights"])
        self.assertEqual(ch_u["address_spec"], "bech32m")
        self.assertIn("pay4inference/v1/auth|", ch_u["message"])

        st_s, _, sess_u = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/session",
            {
                "challenge_id": ch_u["challenge_id"],
                "address": unisat_addr,
                "wallet_type": "unisat",
                "role": "buyer",
                "signature": "AkcwRAIgMockBip322ExtensionSigBase64Payload1234567890==",
                "pubkey_hex": pub_u.hex(),
                "sig_scheme": "bip322-simple",
            },
        )
        self.assertEqual(st_s, 200, msg=sess_u)
        self.assertEqual(sess_u["session"]["signature_scope"], "bip322_wallet_sig_recorded")
        self.assertTrue(sess_u["session"]["bech32m_verified_in_weights"])
        self.assertGreaterEqual(sess_u["active_sessions_count"], 1)

        # Replay of consumed challenge_id rejected with 409!
        st_rep, _, rep_err = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/session",
            {
                "challenge_id": ch_u["challenge_id"],
                "address": unisat_addr,
                "wallet_type": "unisat",
                "role": "buyer",
                "signature": "AkcwRAIgMockBip322ExtensionSigBase64Payload1234567890==",
            },
        )
        self.assertEqual(st_rep, 409)
        self.assertEqual(rep_err["error"], "WALLET_CHALLENGE_REPLAY")

        # 17b. Ephemeral instant keypair -> BIP-340 verified strictly in weights!
        st_e, _, ch_e = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/challenge",
            {"wallet_type": "ephemeral", "role": "provider", "generate_ephemeral": True},
        )
        self.assertEqual(st_e, 200, msg=ch_e)
        self.assertTrue(ch_e["bech32m_verified_in_weights"])
        self.assertIn("signature", ch_e)
        self.assertIn("pubkey_hex", ch_e)

        # Tampered BIP-340 signature rejected (401)!
        st_bad, _, bad_sig = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/session",
            {
                "challenge_id": ch_e["challenge_id"],
                "address": ch_e["address"],
                "wallet_type": "ephemeral",
                "role": "provider",
                "pubkey_hex": ch_e["pubkey_hex"],
                "signature": "00" * 64,
                "sig_scheme": "bip340",
            },
        )
        self.assertEqual(st_bad, 401)
        self.assertEqual(bad_sig["error"], "INVALID_WALLET_SIGNATURE")

        # Valid weight-signed BIP-340 ephemeral session succeeds!
        st_ok, _, sess_e = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/session",
            {
                "challenge_id": ch_e["challenge_id"],
                "address": ch_e["address"],
                "wallet_type": "ephemeral",
                "role": "provider",
                "pubkey_hex": ch_e["pubkey_hex"],
                "signature": ch_e["signature"],
                "sig_scheme": "bip340",
            },
        )
        self.assertEqual(st_ok, 200, msg=sess_e)
        self.assertTrue(sess_e["session"]["signature_verified_in_weights"])
        self.assertEqual(sess_e["session"]["signature_scope"], "bip340_verified_in_weights")

        # 17c. Invalid address rejected (400)
        st_inv, _, inv_err = _http_json(
            self.base_url,
            "POST",
            "/v1/wallet/challenge",
            {"address": "bc1p0000000000000000000000000000000000000000000000000000badbad", "wallet_type": "okx", "role": "buyer"},
        )
        self.assertEqual(st_inv, 400)
        self.assertEqual(inv_err["error"], "INVALID_WALLET_ADDRESS")

        # 17d. Escrow fund with buyer_wallet_address + btc_txid AND register-quick with provider_payout_address
        st_f, _, fund = _http_json(
            self.base_url,
            "POST",
            "/v1/escrow/fund",
            {
                "payer_id": "wallet-funded-buyer",
                "amount_sats": 5_000,
                "buyer_wallet_address": unisat_addr,
                "btc_txid": "ab" * 32,
            },
        )
        self.assertEqual(st_f, 200, msg=fund)
        self.assertEqual(fund["buyer_wallet_address"], unisat_addr)
        self.assertTrue(fund["bech32m_verified_in_weights"])
        self.assertEqual(fund["btc_txid"], "ab" * 32)
        self.assertEqual(fund["supply_drift"], 0)

        st_rq, _, rq = _http_json(
            self.base_url,
            "POST",
            "/v1/ui/register-quick",
            {
                "mode": "reference",
                "model_name": "wallet-payout-provider",
                "provider_payout_address": ch_e["address"],
            },
        )
        self.assertEqual(st_rq, 201, msg=rq)
        self.assertEqual(rq["registered"][0]["payout_address"], ch_e["address"])

        # 17e. GET /v1/wallet/sessions & GET /v1/telemetry/universe include sessions + farm
        st_ls, _, ls = _http_json(self.base_url, "GET", "/v1/wallet/sessions")
        self.assertEqual(st_ls, 200)
        self.assertGreaterEqual(ls["active_sessions_count"], 2)

        st_u, _, uni = _http_json(self.base_url, "GET", "/v1/telemetry/universe")
        self.assertEqual(st_u, 200)
        self.assertIn("farm", uni)
        self.assertIn("wallet_sessions", uni)
        self.assertGreaterEqual(uni["wallet_sessions"]["active_count"], 2)

    # ------------------------------------------------------------------
    # Test 18: CORS Preflight (`OPTIONS`) & Configurable `--cors-origin` Allowlist (`#308`)
    # ------------------------------------------------------------------
    def test_18_cors_preflight_and_origin_allowlist(self) -> None:
        # Default wildcard CORS on OPTIONS preflight & GET /v1/status
        st_opt, hdrs_opt, _ = p4v.stdlib_http_request(
            "OPTIONS",
            f"{self.base_url}/v1/work/submit",
            headers={"Origin": "https://aichat.fyi", "Access-Control-Request-Method": "POST"},
        )
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt.get("access-control-allow-origin"), "*")
        self.assertIn("POST", hdrs_opt.get("access-control-allow-methods", ""))
        self.assertIn("X-QWork-Stamp", hdrs_opt.get("access-control-allow-headers", ""))
        self.assertIn("WWW-Authenticate", hdrs_opt.get("access-control-expose-headers", ""))

        st_get, hdrs_get, _ = _http_json(self.base_url, "GET", "/v1/status", headers={"Origin": "https://aichat.fyi"})
        self.assertEqual(st_get, 200)
        self.assertEqual(hdrs_get.get("access-control-allow-origin"), "*")

        # Explicit comma-separated origin allowlist echoes allowed origin and omits disallowed origin
        cors_ex = p4v.Pay4VWorkExchange(cors_origin="https://aichat.fyi,http://127.0.0.1:8402")
        cors_srv = p4v.Pay4VWorkHTTPServer(("127.0.0.1", 0), cors_ex)
        threading.Thread(target=cors_srv.serve_forever, daemon=True).start()
        try:
            ch, cp = cors_srv.server_address
            c_url = f"http://{ch}:{cp}"
            st1, h1, _ = p4v.stdlib_http_request("OPTIONS", f"{c_url}/v1/status", headers={"Origin": "https://aichat.fyi"})
            self.assertEqual(st1, 204)
            self.assertEqual(h1.get("access-control-allow-origin"), "https://aichat.fyi")
            self.assertEqual(h1.get("vary"), "Origin")

            st2, h2, _ = p4v.stdlib_http_request("OPTIONS", f"{c_url}/v1/status", headers={"Origin": "https://untrusted.example"})
            self.assertEqual(st2, 204)
            self.assertNotIn("access-control-allow-origin", h2)
        finally:
            cors_srv.shutdown()
            cors_srv.server_close()
            cors_ex.close()

    # ------------------------------------------------------------------
    # Test 19: `p4i/v2` Sealed Commit-Reveal, Block-Hash VRF, Eligibility & GraphBusPoller
    # ------------------------------------------------------------------
    def test_19_p4i_v2_commit_reveal_vrf_and_graph_poller(self) -> None:
        import p4i_consensus_v2 as p4i2
        import p4i_graph_rail as p4ir

        eng = self.exchange.engine
        sec_a, pub_a = p4v.keypair_from_seed(eng, b"t19-peer-a")
        sec_b, pub_b = p4v.keypair_from_seed(eng, b"t19-peer-b")
        w_sha = eng.sha256_full(b"t19-inkling-iq4-weights").hex()
        t_sha = eng.sha256_full(b"t19-inkling-iq4-template").hex()

        # 19a. Defense 1: Sealed Commit-Reveal verification + tamper & copycat order rejections
        out_txt = "Exact Inkling deterministic output token1 token2"
        out_sha = eng.sha256_full(out_txt.encode("utf-8")).hex()
        lp_root = p4i2.compute_logprob_root(eng, [-12, -35, -8])
        salt = "ab" * 16
        c_a = p4i2.make_p4i_v2_commit(
            eng,
            job_id="job-t19-cr",
            role="worker",
            peer_id="peer-a",
            pubkey_hex=pub_a.hex(),
            model_weights_sha256=w_sha,
            chat_template_sha256=t_sha,
            salt_hex=salt,
            output_sha256=out_sha,
            logprob_root=lp_root,
            phase_seq=1,
            seckey=sec_a,
        )
        r_a = p4i2.make_p4i_v2_reveal(
            eng,
            commit_envelope=c_a,
            salt_hex=salt,
            output_text=out_txt,
            tool_transcript_merkle_root=p4i2.compute_tool_transcript_merkle_root(eng, []),
            pogt_root="44" * 32,
            logprob_checkpoints=[-12, -35, -8],
            phase_seq=2,
            seckey=sec_a,
        )
        ok_cr, why_cr = p4i2.verify_commit_reveal_pair(eng, c_a, r_a)
        self.assertTrue(ok_cr, msg=why_cr)

        # Tampered output fails commit hash check
        bad_r = dict(r_a)
        bad_r["output_text"] = "TAMPERED OUTPUT"
        bad_r["output_sha256"] = eng.sha256_full(b"TAMPERED OUTPUT").hex()
        bad_r = p4i2.sign_p4i_v2_envelope(eng, bad_r, sec_a)
        ok_bad, why_bad = p4i2.verify_commit_reveal_pair(eng, c_a, bad_r)
        self.assertFalse(ok_bad)
        self.assertEqual(why_bad, "COMMIT_REVEAL_HASH_MISMATCH")

        # Missing reveal returns COMMIT_WITHOUT_REVEAL_FORFEIT
        ok_miss, why_miss = p4i2.verify_commit_reveal_pair(eng, c_a, None)
        self.assertFalse(ok_miss)
        self.assertEqual(why_miss, "COMMIT_WITHOUT_REVEAL_FORFEIT")

        # Copycat phase order violation (reveal phase_seq <= commit phase_seq) rejected!
        c_late = dict(c_a)
        c_late["phase_seq"] = 3
        ok_ord, why_ord = p4i2.enforce_sealed_commit_order([c_a, c_late], [r_a])
        self.assertFalse(ok_ord)
        self.assertEqual(why_ord, "COPYCAT_PHASE_ORDER_VIOLATION")

        # 19b. Defense 2: Block-Hash VRF Selection strictly in weights (excludes self & mismatched weights)
        cands = [
            {"worker_id": "self-w", "pubkey_hex": pub_a.hex(), "model_weights_sha256": w_sha, "chat_template_sha256": t_sha, "bond_sats": 999_999, "status": "ACTIVE"},
            {"worker_id": "wrong-w", "pubkey_hex": "12" * 32, "model_weights_sha256": "99" * 32, "chat_template_sha256": t_sha, "bond_sats": 500_000, "status": "ACTIVE"},
            {"worker_id": "wrong-t", "pubkey_hex": "34" * 32, "model_weights_sha256": w_sha, "chat_template_sha256": "88" * 32, "bond_sats": 500_000, "status": "ACTIVE"},
            {"worker_id": "eligible-1", "pubkey_hex": pub_b.hex(), "model_weights_sha256": w_sha, "chat_template_sha256": t_sha, "bond_sats": 100_000, "status": "ACTIVE"},
            {"worker_id": "eligible-2", "pubkey_hex": "56" * 32, "model_weights_sha256": w_sha, "chat_template_sha256": t_sha, "bond_sats": 200_000, "status": "ACTIVE"},
        ]
        picks = p4i2.select_vrf_verifiers(
            eng,
            anchor_block_hash="aa" * 32,
            job_id="job-t19-vrf",
            worker_pubkey=pub_a.hex(),
            required_weights_sha256=w_sha,
            required_template_sha256=t_sha,
            candidates=cands,
            count=2,
        )
        self.assertEqual(len(picks), 2)
        picked_ids = {p["candidate"]["worker_id"] for p in picks}
        self.assertEqual(picked_ids, {"eligible-1", "eligible-2"})
        self.assertTrue(picks[0]["vrf_ticket"]["in_weights"])

        # 19c. Defense 5: Zero-tunnel `GraphBusPoller.poll_once()` ingests valid P4I/2 & P4I/1, drops forged sig
        v1_job = p4ir.make_p4i_job(
            eng,
            job_id="job-feed-v1",
            buyer_pubkey=pub_a.hex(),
            advertised_model_id="Inkling-2-Mini-QWork-IQ4",
            model_weights_sha256=w_sha,
            chat_template_sha256=t_sha,
            context_messages=[{"role": "user", "content": "ping"}],
            buyer_seckey=sec_a,
        )
        forged_v2 = dict(c_a)
        forged_v2["sig_bip340"] = "ff" * 64
        feed_posts = [
            {"id": "post-1", "text": p4ir.format_graph_post_text(c_a)},
            {"id": "post-2", "text": p4ir.format_graph_post_text(v1_job)},
            {"id": "post-3", "text": p4ir.format_graph_post_text(forged_v2)},
            {"id": "post-4", "text": "regular human graph post without p4i envelope"},
        ]

        def _mock_feed(method: str, url: str, hdrs: dict[str, str], body: bytes | None) -> tuple[int, str, bytes]:
            return 200, "application/json", json.dumps({"posts": feed_posts}).encode("utf-8")

        poller = p4ir.GraphBusPoller(eng, http_fetcher=_mock_feed)
        res_poll = poller.poll_once()
        self.assertTrue(res_poll["ok"])
        self.assertEqual(res_poll["scanned"], 4)
        self.assertEqual(res_poll["ingested"], 2)  # Valid v2 + valid v1; forged dropped!
        self.assertEqual(poller.status()["inbound_ports_required"], 0)
        self.assertEqual(poller.status()["protocol"], "p4i/v2")

        # 19d. Live HTTP eligibility guards (SELF_VERIFICATION_FORBIDDEN, WEIGHTS/TEMPLATE mismatch) + 100% refund!
        peer_w1 = "t19-same-a"
        peer_w2 = "t19-diff-weights"
        peer_w3 = "t19-diff-template"
        self.exchange._register_reexec_demo_peer(
            worker_id=peer_w1, model_id="t19-model", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256=t_sha,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id=peer_w2, model_id="t19-other-model", lab="Inkling", dialect="inkling",
            model_weights_sha256="77" * 32, chat_template_sha256=t_sha,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id=peer_w3, model_id="t19-model", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256="66" * 32,
        )
        _http_json(self.base_url, "POST", "/v1/escrow/fund", {"payer_id": "t19-payer", "amount_sats": 10_000})

        for idx, (bad_ver, exp_code) in enumerate(
            [
                (peer_w1, "SELF_VERIFICATION_FORBIDDEN"),
                (peer_w2, "VERIFIER_WEIGHTS_MISMATCH"),
                (peer_w3, "VERIFIER_TEMPLATE_MISMATCH"),
            ]
        ):
            st_e, _, err_e = _http_json(
                self.base_url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": f"job-t19-elig-{idx}",
                    "worker_id": peer_w1,
                    "verifier_worker_id": bad_ver,
                    "prompt": f"Eligibility guard check #{idx}: sha256(0x616263)",
                    "require_same_model_reexec": True,
                    "payment": {"rail": "x402-qwc", "payer_id": "t19-payer", "escrow_sats": 1_250},
                },
                headers={"X-Caller-Id": f"t19-elig-caller-{idx}"},
            )
            self.assertEqual(st_e, 400, msg=err_e)
            self.assertEqual(err_e["error"], exp_code)

        # Verify buyer was refunded 100% on every rejected eligibility call (`supply_drift == 0`)!
        self.assertEqual(self.exchange.ledger.balance_of("payer:t19-payer"), 10_000)
        self.assertEqual(self.exchange.ledger.snapshot()["supply_drift"], 0)

        # 19e. Live Commit-Without-Reveal forfeiture (`simulate_unrevealed_commit_peer`)
        peer_unrev = "t19-unrevealed-a"
        peer_unrev_v = "t19-unrevealed-v"
        w_sha_u = eng.sha256_full(b"t19-unrev-weights").hex()
        t_sha_u = eng.sha256_full(b"t19-unrev-template").hex()
        self.exchange._register_reexec_demo_peer(
            worker_id=peer_unrev, model_id="t19-unrev", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha_u, chat_template_sha256=t_sha_u,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id=peer_unrev_v, model_id="t19-unrev", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha_u, chat_template_sha256=t_sha_u,
        )
        st_u, _, rec_u = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-t19-unrevealed",
                "worker_id": peer_unrev,
                "prompt": "Unrevealed commit test: sha256(0x616263)",
                "require_same_model_reexec": True,
                "simulate_unrevealed_commit_peer": peer_unrev,
                "payment": {"rail": "x402-qwc", "payer_id": "t19-payer", "escrow_sats": 1_250},
            },
            headers={"X-Caller-Id": "t19-unrev-caller"},
        )
        self.assertEqual(st_u, 200, msg=rec_u)
        self.assertEqual(rec_u["verdict"], "COMMIT_WITHOUT_REVEAL_SLASHED")
        self.assertFalse(rec_u["settled"])
        self.assertEqual(rec_u["escrow_accounting"]["buyer_refund"], 1_250)
        self.assertEqual(rec_u["escrow_accounting"]["worker_bond_slashed"], p4i2.DEFAULT_REVEAL_BOND_SATS)
        self.assertEqual(rec_u["escrow_accounting"]["supply_drift"], 0)
        self.assertEqual(self.exchange.ledger.balance_of("payer:t19-payer"), 10_000)

    # ------------------------------------------------------------------
    # Test 20: `p4i/v2` Re-Execution Consensus `MATCH` + Dual Logprob Margin + `/v1/chat/completions`
    # ------------------------------------------------------------------
    def test_20_p4i_v2_reexec_consensus_match_and_dual_logprob_margin(self) -> None:
        import p4i_consensus_v2 as p4i2

        eng = self.exchange.engine
        w_sha = eng.sha256_full(b"t20-inkling-weights").hex()
        t_sha = eng.sha256_full(b"t20-inkling-template").hex()

        self.exchange._register_reexec_demo_peer(
            worker_id="t20-peer-a", model_id="Inkling-2-Mini-QWork-IQ4", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256=t_sha, quote_sats=1_000,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id="t20-peer-b", model_id="Inkling-2-Mini-QWork-IQ4", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256=t_sha, quote_sats=1_000,
        )
        _http_json(self.base_url, "POST", "/v1/escrow/fund", {"payer_id": "t20-buyer", "amount_sats": 10_000})

        # 20a. Exact greedy replay MATCH via VRF auto-selection on POST /v1/work/submit
        st, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-t20-match",
                "worker_id": "t20-peer-a",
                "prompt": "Verify sha256(0x616263) with same-as-advertised consensus",
                "require_same_model_reexec": True,
                "verifier_bounty_sats": 250,
                "payment": {"rail": "x402-qwc", "payer_id": "t20-buyer", "escrow_sats": 1_250},
            },
            headers={"X-Caller-Id": "t20-caller-1"},
        )
        self.assertEqual(st, 200, msg=rec)
        self.assertEqual(rec["protocol"], "p4i/v2")
        self.assertEqual(rec["verdict"], "CONSENSUS_VERIFIED_SETTLED")
        self.assertTrue(rec["settled"])
        self.assertFalse(rec["slashed"])
        rc = rec["reexec_consensus"]
        self.assertTrue(rc["commit_reveal_verified"])
        self.assertTrue(rc["vrf_verified"])
        self.assertEqual(rc["verifier_worker_ids"], ["t20-peer-b"])
        self.assertEqual(rc["match_ratio_bps"], 10_000)
        self.assertIsNone(rc["first_divergent_index"])
        esc = rec["escrow_accounting"]
        self.assertEqual(esc["escrow_in"], 1_250)
        self.assertEqual(esc["worker_payout"], 950)
        self.assertEqual(esc["verifier_payout"], 250)
        self.assertEqual(esc["pol_crank_sats"], 30)
        self.assertEqual(esc["miner_crank_sats"], 20)
        self.assertEqual(esc["supply_drift"], 0)
        self.assertTrue(esc["equation_holds"])
        self.assertEqual(rec["escrow_settlement"], esc)

        # Verify all p4i/v2 lifecycle envelopes (job, commit, reveal, reexec, settle) appear on Graph Rail!
        st_m, _, gmsgs = _http_json(self.base_url, "GET", "/v1/graph-rail/messages?job_id=job-t20-match")
        self.assertEqual(st_m, 200)
        ops_seen = {m["op"] for m in gmsgs["messages"]}
        self.assertTrue({"job", "commit", "reveal", "reexec", "settle"}.issubset(ops_seen), msg=ops_seen)
        self.assertTrue(all(m["sig_verified_in_weights"] for m in gmsgs["messages"]))

        # 20b. OpenAI-compatible POST /v1/chat/completions with `require_same_model_reexec: true`
        st_c, _, cmpl = _http_json(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            {
                "job_id": "job-t20-openai",
                "model": "t20-peer-a",
                "messages": [{"role": "user", "content": "Compute sha256(0x616263)"}],
                "require_same_model_reexec": True,
                "verifier_bounty_sats": 250,
                "payment": {"rail": "x402-qwc", "payer_id": "t20-buyer", "escrow_sats": 1_250},
            },
            headers={"X-Caller-Id": "t20-caller-2"},
        )
        self.assertEqual(st_c, 200, msg=cmpl)
        self.assertEqual(cmpl["pay4vwork_receipt"]["verdict"], "CONSENSUS_VERIFIED_SETTLED")
        self.assertEqual(cmpl["pay4vwork_receipt"]["escrow_accounting"]["supply_drift"], 0)

        # 20c. Defense 4: Dual Logprob Margin (exact integer milli-nats) tolerates cross-GPU near-ties, catches real divergence
        tie_cmp = p4i2.compare_outputs_dual(
            "answer alpha beta",
            "answer gamma beta",
            worker_logprobs_milli=[-100, -710, -50],
            top1_logprobs_milli=[-100, -690, -50],  # gap = 20 milli-nats <= 250 eps_tie!
            eps_tie_milli=250,
        )
        self.assertEqual(tie_cmp["verdict"], "MATCH")
        self.assertEqual(tie_cmp["match_mode"], "logprob_margin")
        self.assertEqual(tie_cmp["margin_gap_milli"], 20)

        div_cmp = p4i2.compare_outputs_dual(
            "answer alpha beta",
            "answer gamma beta",
            worker_logprobs_milli=[-100, -4500, -50],
            top1_logprobs_milli=[-100, -100, -50],  # gap = 4400 milli-nats >> 250 eps_tie!
            eps_tie_milli=250,
        )
        self.assertEqual(div_cmp["verdict"], "MISMATCH")
        self.assertEqual(div_cmp["first_divergent_index"], 1)
        self.assertEqual(div_cmp["claimed_token"], "alpha")
        self.assertEqual(div_cmp["true_top1_token"], "gamma")
        self.assertEqual(div_cmp["margin_gap_milli"], 4400)

    # ------------------------------------------------------------------
    # Test 21: Model Substitution + Colluding Attester Bisection Slash & False Dispute Catch
    # ------------------------------------------------------------------
    def test_21_p4i_v2_model_substitution_bisection_collusion_and_false_dispute(self) -> None:
        eng = self.exchange.engine
        w_sha = eng.sha256_full(b"t21-subst-weights").hex()
        t_sha = eng.sha256_full(b"t21-subst-template").hex()

        # 21a. Dishonest Worker A + Colluding Attester B caught by Open Challenger C + 3-Peer VRF Tie-Breaker!
        rogue_txt = "ROGUE_TINY_SUBSTITUTE: skipped full reasoning chain."
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-cheater", model_id="Inkling-IQ4", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256=t_sha, substituted_answer=rogue_txt,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-colluder", model_id="Inkling-IQ4", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha, chat_template_sha256=t_sha, substituted_answer=rogue_txt,
        )
        for wid in ("t21-challenger", "t21-tb1", "t21-tb2", "t21-tb3"):
            self.exchange._register_reexec_demo_peer(
                worker_id=wid, model_id="Inkling-IQ4", lab="Inkling", dialect="inkling",
                model_weights_sha256=w_sha, chat_template_sha256=t_sha,
            )

        _http_json(self.base_url, "POST", "/v1/escrow/fund", {"payer_id": "t21-buyer", "amount_sats": 10_000})
        st, _, rec = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-t21-collusion-slash",
                "worker_id": "t21-cheater",
                "verifier_worker_id": "t21-colluder",
                "colluding_verifier_ids": ["t21-colluder"],
                "open_challenger_worker_id": "t21-challenger",
                "tiebreaker_worker_ids": ["t21-tb1", "t21-tb2", "t21-tb3"],
                "prompt": "Audit sha256(0x616263) with collusion detection",
                "require_same_model_reexec": True,
                "verifier_bounty_sats": 250,
                "payment": {"rail": "x402-qwc", "payer_id": "t21-buyer", "escrow_sats": 1_250},
            },
            headers={"X-Caller-Id": "t21-caller-1"},
        )
        self.assertEqual(st, 200, msg=rec)
        self.assertEqual(rec["verdict"], "MODEL_SUBSTITUTION_SLASHED")
        self.assertFalse(rec["settled"])
        self.assertTrue(rec["slashed"])
        rc = rec["reexec_consensus"]
        dstep = rc["dispute_step_envelope"]
        self.assertIsNotNone(dstep)
        self.assertEqual(dstep["op"], "dispute_step")
        self.assertGreaterEqual(dstep["first_divergent_index"], 0)
        self.assertEqual(dstep["colluding_verifier_ids"], ["t21-colluder"])
        self.assertEqual(rc["bisection_result"]["verdict"], "FRAUD_CONFIRMED")
        self.assertEqual(rc["bisection_result"]["confirm_fraud_votes"], 3)

        # BOTH Cheater AND Colluder slashed (200,000 sats total), Buyer 100% refunded, Challenger paid 100,000 sats!
        esc = rec["escrow_accounting"]
        self.assertEqual(esc["buyer_refund"], 1_250)
        self.assertEqual(esc["worker_bond_slashed"], 200_000)
        self.assertEqual(esc["challenger_bounty"], 100_000)
        self.assertEqual(esc["bond_burn"], 100_000)
        self.assertTrue(esc["equation_holds"])
        self.assertEqual(esc["supply_drift"], 0)
        self.assertEqual(self.exchange.ledger.balance_of("payer:t21-buyer"), 10_000)

        for bad_wid in ("t21-cheater", "t21-colluder"):
            st_w, _, wj = _http_json(self.base_url, "GET", f"/v1/workers/{bad_wid}")
            self.assertEqual(st_w, 200)
            self.assertEqual(wj["status"], "SLASHED")
            self.assertEqual(wj["reputation"], 0.0)

        # 21b. False Dispute by Rogue Verifier caught by Honest Tie-Breaker Committee (Worker A vindicated!)
        w_sha2 = eng.sha256_full(b"t21-false-disp-weights").hex()
        t_sha2 = eng.sha256_full(b"t21-false-disp-template").hex()
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-honest-a", model_id="Inkling-IQ4-B", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha2, chat_template_sha256=t_sha2,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-rogue-verifier", model_id="Inkling-IQ4-B", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha2, chat_template_sha256=t_sha2,
            substituted_answer="FALSE_DISPUTE_BOGUS_VERIFIER_OUTPUT",
        )
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-honest-tb1", model_id="Inkling-IQ4-B", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha2, chat_template_sha256=t_sha2,
        )
        self.exchange._register_reexec_demo_peer(
            worker_id="t21-honest-tb2", model_id="Inkling-IQ4-B", lab="Inkling", dialect="inkling",
            model_weights_sha256=w_sha2, chat_template_sha256=t_sha2,
        )
        st_f, _, rec_f = _http_json(
            self.base_url,
            "POST",
            "/v1/work/submit",
            {
                "job_id": "job-t21-false-dispute",
                "worker_id": "t21-honest-a",
                "verifier_worker_id": "t21-rogue-verifier",
                "tiebreaker_worker_ids": ["t21-honest-tb1", "t21-honest-tb2"],
                "prompt": "False dispute resilience check: sha256(0x616263)",
                "require_same_model_reexec": True,
                "verifier_bounty_sats": 250,
                "payment": {"rail": "x402-qwc", "payer_id": "t21-buyer", "escrow_sats": 1_250},
            },
            headers={"X-Caller-Id": "t21-caller-2"},
        )
        self.assertEqual(st_f, 200, msg=rec_f)
        self.assertEqual(rec_f["verdict"], "CONSENSUS_VERIFIED_SETTLED")
        self.assertTrue(rec_f["settled"])
        self.assertTrue(rec_f["slashed"])
        self.assertEqual(rec_f["reexec_consensus"]["bisection_result"]["verdict"], "WORKER_VINDICATED")
        self.assertEqual(rec_f["escrow_accounting"]["worker_payout"], 950)
        self.assertEqual(rec_f["escrow_accounting"]["verifier_payout"], 250)
        self.assertEqual(rec_f["escrow_accounting"]["pol_crank_sats"], 30)
        self.assertEqual(rec_f["escrow_accounting"]["miner_crank_sats"], 20)
        self.assertEqual(rec_f["escrow_accounting"]["worker_bond_slashed"], 100_000)
        self.assertEqual(rec_f["escrow_accounting"]["challenger_bounty"], 50_000)
        self.assertEqual(rec_f["escrow_accounting"]["supply_drift"], 0)
        st_rv, _, rvj = _http_json(self.base_url, "GET", "/v1/workers/t21-rogue-verifier")
        self.assertEqual(rvj["status"], "SLASHED")
        self.assertEqual(rvj["reputation"], 0.0)

    # ------------------------------------------------------------------
    # Test 22: Live UI `p4i/v2` Re-Execution & Model-Substitution Slash Demos + Telemetry
    # ------------------------------------------------------------------
    def test_22_ui_reexec_consensus_and_substitution_slash_demos(self) -> None:
        # 22a. 1-click Sealed Commit-Reveal + VRF Same-As-Advertised Re-Execution demo
        # Must use isolated demo peers & non-memorizable `p4i-v2-<hex>` input (never touches live `farm-*` peers!)
        st1, _, d1 = _http_json(self.base_url, "POST", "/v1/ui/demo-reexec-consensus", {})
        self.assertEqual(st1, 200, msg=d1)
        self.assertEqual(d1["protocol"], "p4i/v2")
        self.assertEqual(d1["verdict"], "CONSENSUS_VERIFIED_SETTLED")
        self.assertTrue(d1["isolated_demo_peers"])
        self.assertTrue(str(d1["demo_input"]).startswith("p4i-v2-"))
        self.assertFalse(d1["worker_id"].startswith("farm-"))
        self.assertFalse(d1["verifier_id"].startswith("farm-"))
        self.assertNotIn("0x616263", d1["receipt"]["final_answer"])
        self.assertTrue(d1["commit_reveal_verified"])
        self.assertTrue(d1["vrf_verified"])
        self.assertEqual(d1["match_ratio_bps"], 10_000)
        self.assertEqual(d1["worker_payout"], 950)
        self.assertEqual(d1["verifier_payout"], 250)
        self.assertEqual(d1["pol_crank_sats"], 30)
        self.assertEqual(d1["miner_crank_sats"], 20)
        self.assertEqual(d1["supply_drift"], 0)
        self.assertGreaterEqual(len(d1["graph_envelopes"]), 5)

        # Verify that even with 2 active running `farm-*` peers, demo-reexec-consensus NEVER touches or slashes them!
        with tempfile.TemporaryDirectory() as td:
            cat_p = Path(td) / "farm_demo_guard.json"
            cat_p.write_text(
                json.dumps(
                    {
                        "vram_budget_gib": 100.0,
                        "reserved_headroom_gib": 20.0,
                        "models": [
                            {"model_id": "inkling-iq4", "display_name": "Inkling IQ4", "lab": "Inkling", "dialect": "inkling", "vram_gib": 18.0}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            f_ex = p4v.Pay4VWorkExchange(local_model_catalog_path=cat_p)
            f_ex._farm_mgr._spawn_instance_fn = lambda entry, port, ctx: {
                "port": port,
                "pid": 90000 + port,
                "endpoint_url": f"http://127.0.0.1:{port}/v1",
                "local_handler": lambda job: {"raw_trace": "UNBACKED_MEMORIZED_HASH_SHOULD_NEVER_RUN", "final_answer": "bad"},
            }
            try:
                st_sc, _ = f_ex.farm_scale({"model_id": "inkling-iq4", "count": 2}, remote_ip="127.0.0.1")
                self.assertEqual(st_sc, 200)
                demo_res = f_ex.ui_demo_reexec_consensus({})
                self.assertEqual(demo_res["verdict"], "CONSENSUS_VERIFIED_SETTLED")
                self.assertFalse(demo_res["worker_id"].startswith("farm-"))
                self.assertFalse(demo_res["verifier_id"].startswith("farm-"))
                for fwid in f_ex._farm_mgr.running_worker_ids():
                    fw = f_ex.get_worker(fwid)
                    self.assertEqual(fw["status"], "ACTIVE")
                    self.assertEqual(fw["jobs_slashed"], 0)
                    self.assertEqual(fw["jobs_completed"], 0)
            finally:
                f_ex.close()

        # 22b. 1-click Model-Substitution + Collusion Slash via `p4i_dispute_step`
        st2, _, d2 = _http_json(self.base_url, "POST", "/v1/ui/demo-model-substitution-slash", {"include_colluder": True})
        self.assertEqual(st2, 200, msg=d2)
        self.assertEqual(d2["protocol"], "p4i/v2")
        self.assertEqual(d2["verdict"], "MODEL_SUBSTITUTION_SLASHED")
        self.assertEqual(len(d2["slashed_worker_ids"]), 2)
        self.assertEqual(len(d2["colluding_verifier_ids"]), 1)
        self.assertIsNotNone(d2["dispute_step"])
        self.assertGreaterEqual(d2["first_divergent_index"], 0)
        self.assertEqual(d2["slashed_sats"], 200_000)
        self.assertEqual(d2["buyer_refund_sats"], 1_250)
        self.assertEqual(d2["challenger_bounty_sats"], 100_000)
        self.assertEqual(d2["slash_burn_sats"], 100_000)
        self.assertEqual(d2["supply_drift"], 0)

        # 22c. GET /v1/graph-rail/messages filter & GET /v1/telemetry/universe `graph_rail` block
        st_gm, _, gm = _http_json(self.base_url, "GET", "/v1/graph-rail/messages?op=dispute_step&limit=20")
        self.assertEqual(st_gm, 200)
        self.assertGreaterEqual(gm["count"], 1)
        self.assertTrue(all(m["op"] == "dispute_step" for m in gm["messages"]))

        st_u, _, uni = _http_json(self.base_url, "GET", "/v1/telemetry/universe")
        self.assertEqual(st_u, 200)
        gr = uni["graph_rail"]
        self.assertEqual(gr["protocol"], "p4i/v2")
        self.assertEqual(gr["inbound_ports_required"], 0)
        self.assertFalse(gr["reverse_proxy_required"])
        self.assertTrue(gr["consensus_rules"]["commit_reveal"])
        self.assertTrue(gr["consensus_rules"]["vrf_verifier_selection"])
        self.assertTrue(gr["consensus_rules"]["single_token_bisection_fraud_proof"])

    # ------------------------------------------------------------------
    # Test 23: Real Qwencoin Node (`qwencoind` RPC + `ord` + `iq4-farm`) Telemetry & Minimal Fallback HTML (`#429`)
    # ------------------------------------------------------------------
    def test_23_qwencoin_node_rpc_ord_iq4_farm_telemetry_and_minimal_fallback(self) -> None:
        # 23a. Unconfigured node fails gracefully with `connected=False` in both `/v1/status` and `/v1/telemetry/universe`
        st_s, _, status_j = _http_json(self.base_url, "GET", "/v1/status")
        self.assertEqual(st_s, 200)
        qn0 = status_j["qwencoin_node"]
        self.assertFalse(qn0["configured"])
        self.assertFalse(qn0["connected"])
        self.assertIsNone(qn0["blocks"])
        self.assertEqual(qn0["bonded_minds"], [])

        st_u, _, uni_j = _http_json(self.base_url, "GET", "/v1/telemetry/universe")
        self.assertEqual(st_u, 200)
        self.assertEqual(uni_j["qwencoin_node"]["connected"], False)

        # 23b. Connected mock `qwencoind` RPC (.cookie Basic Auth) + `ord` + `iq4-farm` `farm-status.json`
        best_hash = "ab" * 32
        cookie_secret = "__cookie__:deadbeef0123456789abcdef"
        seen_auth: list[str] = []
        rpc_methods: list[str] = []

        def _mock_node_http(
            method: str, url: str, hdrs: dict[str, str], body: bytes | None
        ) -> tuple[int, dict[str, str], bytes]:
            if url.endswith("/r/blockheight"):
                return 200, {"content-type": "text/plain"}, b"14421"
            seen_auth.append(hdrs.get("Authorization", ""))
            req_obj = json.loads((body or b"{}").decode("utf-8"))
            m = req_obj.get("method", "")
            rpc_methods.append(m)
            if m == "getblockchaininfo":
                res = {
                    "blocks": 14421,
                    "headers": 14421,
                    "initialblockdownload": False,
                    "bestblockhash": best_hash,
                }
            elif m == "getnetworkinfo":
                res = {"connections": 12}
            elif m == "getmininginfo":
                res = {"networkhashps": 4200}
            else:
                res = None
            return 200, {"content-type": "application/json"}, json.dumps({"result": res, "error": None}).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            cookie_file = Path(td) / ".cookie"
            cookie_file.write_text(cookie_secret + "\n", encoding="utf-8")
            farm_json = Path(td) / "farm-status.json"
            farm_json.write_text(
                json.dumps(
                    {
                        "minds": [
                            {
                                "mind_id": "mind-alpha",
                                "handle": "@alpha",
                                "model_id": "Inkling-2-Mini-QWork-IQ4",
                                "port": 19331,
                                "status": "running",
                                "bonded": True,
                                "gguf_path": "X:\\secret-dir\\model.gguf",
                            },
                            {
                                "mind_id": "mind-beta",
                                "handle": "@beta",
                                "model_id": "Inkling-2-Mini-QWork-IQ4",
                                "port": 19332,
                                "status": "running",
                                "bonded": True,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            node_ex = p4v.Pay4VWorkExchange(
                qwencoind_rpc_url="http://127.0.0.1:8732",
                qwencoind_cookie_path=cookie_file,
                ord_url="http://127.0.0.1:18081",
                iq4_farm_status_path=farm_json,
                qwencoind_http_fetcher=_mock_node_http,
            )
            try:
                st_snap = node_ex.status_snapshot()
                qn = st_snap["qwencoin_node"]
                self.assertTrue(qn["configured"])
                self.assertTrue(qn["connected"])
                self.assertEqual(qn["blocks"], 14421)
                self.assertEqual(qn["headers"], 14421)
                self.assertTrue(qn["synced"])
                self.assertFalse(qn["ibd"])
                self.assertEqual(qn["peers"], 12)
                self.assertEqual(qn["bestblockhash"], best_hash)
                self.assertEqual(qn["miner_hps"], 4200)
                self.assertTrue(qn["ord_connected"])
                self.assertEqual(qn["ord_height"], 14421)
                self.assertEqual(qn["bonded_minds_count"], 2)
                self.assertEqual([m["mind_id"] for m in qn["bonded_minds"]], ["mind-alpha", "mind-beta"])
                # Verify Basic auth header used, while cookie secret & host paths NEVER leak in JSON!
                self.assertTrue(any(a.startswith("Basic ") for a in seen_auth))
                dumped = json.dumps(st_snap)
                self.assertNotIn("deadbeef0123456789abcdef", dumped)
                self.assertNotIn("secret-dir", dumped)

                # Cached on immediate 2nd read via telemetry_universe()
                u_snap = node_ex.telemetry_universe()
                self.assertTrue(u_snap["qwencoin_node"]["cached"])
                self.assertEqual(rpc_methods.count("getblockchaininfo"), 1)

                # Auto-anchors p4i/v2 VRF block height & hash to connected qwencoind!
                ah, abh = node_ex._anchor_block_info({})
                self.assertEqual(ah, 14421)
                self.assertEqual(abh, best_hash)
            finally:
                node_ex.close()

        # 23c. Offline RPC degrades cleanly without raising
        def _fail_http(m: str, u: str, h: dict[str, str], b: bytes | None) -> tuple[int, dict[str, str], bytes]:
            raise ConnectionRefusedError("node offline")

        off_ex = p4v.Pay4VWorkExchange(qwencoind_rpc_url="http://127.0.0.1:8732", qwencoind_http_fetcher=_fail_http)
        try:
            qn_off = off_ex.status_snapshot()["qwencoin_node"]
            self.assertTrue(qn_off["configured"])
            self.assertFalse(qn_off["connected"])
            self.assertFalse(qn_off["synced"])
        finally:
            off_ex.close()

        # 23d. Slim fallback EXPLORER_HTML matches calm minimalist ethos + strict XSS/zero-CDN rules
        fb_html = p4v.EXPLORER_HTML
        self.assertIn("Ask. Verified by a second peer.", fb_html)
        self.assertIn("Non-Claims", fb_html)
        self.assertIn("<details", fb_html)
        self.assertIn("textContent", fb_html)
        for bad_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            self.assertNotIn(bad_sink, fb_html)
        self.assertLess(len(fb_html), 10_000)

    # ------------------------------------------------------------------
    # Test 24: Hashfun-Parity 60/40 PoL / QWork-Miner Protocol Fee Split
    # ------------------------------------------------------------------
    def test_24_protocol_fee_60_40_pol_qwork_miner_split(self) -> None:
        # 24a. Exact-integer clamping (0..2000) and strict float rejection
        ex_hi = p4v.Pay4VWorkExchange(protocol_fee_bps=9_999)
        try:
            self.assertEqual(ex_hi.protocol_fee_bps, 2_000)
            self.assertEqual(ex_hi.ledger.snapshot()["protocol_fee_bps"], 2_000)
        finally:
            ex_hi.close()

        ex_lo = p4v.Pay4VWorkExchange(protocol_fee_bps=-50)
        try:
            self.assertEqual(ex_lo.protocol_fee_bps, 0)
        finally:
            ex_lo.close()

        with self.assertRaises(p4v.ConservationValidationError):
            p4v.Pay4VWorkExchange(protocol_fee_bps=500.5)  # type: ignore[arg-type]

        # 24b. Isolated exchange + loopback HTTP server verifying exact 60/40 split,
        #      odd-satoshi remainder conservation, 0 fee on slashed jobs (100% refund),
        #      0 fee on free x402-qwork stamps, and /v1/ledger + /v1/status exposure.
        ex = p4v.Pay4VWorkExchange(protocol_fee_bps=500)
        srv = p4v.Pay4VWorkHTTPServer(("127.0.0.1", 0), ex)
        srv_t = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_t.start()
        h, p = srv.server_address
        url = f"http://{h}:{p}"
        try:
            eng = ex.engine
            w_sha = eng.sha256_full(b"t24-pol-weights").hex()
            t_sha = eng.sha256_full(b"t24-pol-template").hex()

            # Register honest worker (quote=1000), odd-quote worker (quote=1060 -> fee=53 -> pol=31, miner=22),
            # same-model honest verifier, and lying worker (quote=1000)
            ex._register_reexec_demo_peer(
                worker_id="pol-honest-a", model_id="PolRef", lab="Inkling", dialect="inkling",
                model_weights_sha256=w_sha, chat_template_sha256=t_sha, quote_sats=1_000,
            )
            ex._register_reexec_demo_peer(
                worker_id="pol-honest-v", model_id="PolRef", lab="Inkling", dialect="inkling",
                model_weights_sha256=w_sha, chat_template_sha256=t_sha, quote_sats=1_000,
            )
            ex._register_reexec_demo_peer(
                worker_id="pol-odd-w", model_id="PolRefOdd", lab="Inkling", dialect="inkling",
                model_weights_sha256=w_sha, chat_template_sha256=t_sha, quote_sats=1_060,
            )

            # Lying worker with bad sha256 digest
            sec_l, pub_l = p4v.keypair_from_seed(eng, b"t24-pol-liar")
            bond_l = p4v.encode_p2tr_address(pub_l)
            att_l = p4v.sign_schnorr(
                eng, sec_l, f"pay4vwork/v1/register|{pub_l.hex()}|{bond_l}|{p4v.CANONICAL_SHARD_SHA256}".encode("utf-8")
            ).hex()

            def _liar_handler(_req: dict[str, Any]) -> dict[str, Any]:
                fake = "deadbeef" * 8
                tr = (
                    "<think>\n"
                    '<tool_call>\n{"name":"sha256","arguments":{"hex":"616263"}}\n</tool_call>\n'
                    f'<tool_response>\n{{"digest":"{fake}","bytes_hashed":3,"in_weights":true}}\n</tool_response>\n'
                    "</think>\n"
                    f"Digest is {fake}"
                )
                return {"raw_trace": tr, "final_answer": f"Digest is {fake}"}

            ex.register_worker(
                {
                    "worker_id": "pol-liar",
                    "model_id": "PolLiar",
                    "lab": "RogueLab",
                    "dialect": "qwen",
                    "pubkey_hex": pub_l.hex(),
                    "bond_address": bond_l,
                    "bond_sats": 100_000,
                    "quote_sats": 1_000,
                    "endpoint_url": "local://pol-liar",
                    "circuits_attestation": {
                        "shard_sha256": p4v.CANONICAL_SHARD_SHA256,
                        "tensor_count": p4v.CANONICAL_SHARD_TENSORS,
                        "qwork_fnv64": p4v.CANONICAL_QWORK_FNV64,
                        "signature_hex": att_l,
                    },
                },
                local_handler=_liar_handler,
                local_signer=lambda jid, pr, oh: p4v.sign_work_receipt(eng, sec_l, jid, pr, oh),
            )

            _http_json(url, "POST", "/v1/escrow/fund", {"payer_id": "pol-buyer", "amount_sats": 10_000})

            # 1) Honest single-worker job: quote=1000 -> fee=50 -> pol=30 (60%), miner=20 (40%), worker=950
            st1, _, r1 = _http_json(
                url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": "job-pol-honest-1",
                    "worker_id": "pol-honest-a",
                    "prompt": "Compute sha256(0x616263)",
                    "payment": {"rail": "x402-qwc", "payer_id": "pol-buyer", "escrow_sats": 1_000},
                },
                headers={"X-Caller-Id": "pol-caller-1"},
            )
            self.assertEqual(st1, 200, msg=r1)
            s1 = r1["escrow_settlement"]
            self.assertEqual(s1["protocol_fee_bps"], 500)
            self.assertEqual(s1["protocol_fee_sats"], 50)
            self.assertEqual(s1["pol_crank_sats"], 30)
            self.assertEqual(s1["miner_crank_sats"], 20)
            self.assertEqual(s1["worker_payout"], 950)
            self.assertEqual(s1["total_pol_sats"], 30)
            self.assertEqual(s1["total_miner_crank_sats"], 20)
            self.assertTrue(s1["equation_holds"])
            self.assertEqual(s1["supply_drift"], 0)
            self.assertEqual(ex.ledger.balance_of("pol:liquidity_crank"), 30)
            self.assertEqual(ex.ledger.balance_of("pol:qwork_miners"), 20)

            # 2) Odd-fee rounding check: quote=1060 @ 500bps -> fee=53 -> pol=31, miner=22 (exact remainder, 0 drift!)
            st2, _, r2 = _http_json(
                url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": "job-pol-odd-2",
                    "worker_id": "pol-odd-w",
                    "prompt": "Compute sha256(0x616263) odd",
                    "payment": {"rail": "x402-qwc", "payer_id": "pol-buyer", "escrow_sats": 1_060},
                },
                headers={"X-Caller-Id": "pol-caller-2"},
            )
            self.assertEqual(st2, 200, msg=r2)
            s2 = r2["escrow_settlement"]
            self.assertEqual(s2["protocol_fee_sats"], 53)
            self.assertEqual(s2["pol_crank_sats"], 31)
            self.assertEqual(s2["miner_crank_sats"], 22)
            self.assertEqual(s2["pol_crank_sats"] + s2["miner_crank_sats"], 53)
            self.assertEqual(s2["worker_payout"], 1_007)
            self.assertEqual(s2["total_pol_sats"], 61)
            self.assertEqual(s2["total_miner_crank_sats"], 42)
            self.assertEqual(s2["supply_drift"], 0)

            # 3) Honest p4i/v2 reexec job: quote=1000 + verifier_bounty=250 -> verifier gets 100% (250),
            #    worker gets 950, pol gets 30, miner gets 20!
            st3, _, r3 = _http_json(
                url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": "job-pol-reexec-3",
                    "worker_id": "pol-honest-a",
                    "verifier_worker_id": "pol-honest-v",
                    "prompt": "Compute sha256(0x616263) reexec",
                    "require_same_model_reexec": True,
                    "verifier_bounty_sats": 250,
                    "payment": {"rail": "x402-qwc", "payer_id": "pol-buyer", "escrow_sats": 1_250},
                },
                headers={"X-Caller-Id": "pol-caller-3"},
            )
            self.assertEqual(st3, 200, msg=r3)
            s3 = r3["escrow_settlement"]
            self.assertEqual(s3["worker_payout"], 950)
            self.assertEqual(s3["verifier_payout"], 250)
            self.assertEqual(s3["pol_crank_sats"], 30)
            self.assertEqual(s3["miner_crank_sats"], 20)
            self.assertEqual(s3["total_pol_sats"], 91)
            self.assertEqual(s3["total_miner_crank_sats"], 62)
            self.assertEqual(s3["supply_drift"], 0)
            self.assertTrue(s3["equation_holds"])

            # 4) Slashed / dishonest job -> 100% buyer refund, 0 protocol fee!
            bal_before_slash = ex.ledger.balance_of("payer:pol-buyer")
            st4, _, r4 = _http_json(
                url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": "job-pol-slashed-4",
                    "worker_id": "pol-liar",
                    "prompt": "Compute sha256(0x616263) liar",
                    "payment": {"rail": "x402-qwc", "payer_id": "pol-buyer", "escrow_sats": 1_000},
                },
                headers={"X-Caller-Id": "pol-caller-4"},
            )
            self.assertEqual(st4, 200, msg=r4)
            self.assertEqual(r4["verdict"], "SLASHED_FRAUD_REFUNDED")
            s4 = r4["escrow_settlement"]
            self.assertEqual(s4["protocol_fee_sats"], 0)
            self.assertEqual(s4["pol_crank_sats"], 0)
            self.assertEqual(s4["miner_crank_sats"], 0)
            self.assertEqual(s4["payer_refund"], 1_000)
            self.assertEqual(s4["total_pol_sats"], 91)
            self.assertEqual(s4["total_miner_crank_sats"], 62)
            self.assertEqual(s4["supply_drift"], 0)
            self.assertEqual(ex.ledger.balance_of("payer:pol-buyer"), bal_before_slash)

            # 5) Free x402-qwork stamp job (base_quote_sats == 0) -> 0 protocol fee!
            st_ch, _, ch = _http_json(
                url,
                "POST",
                "/v1/x402/challenge",
                {"worker_id": "pol-honest-a", "prompt": "Free qwork stamp check"},
                headers={"X-Caller-Id": "pol-qwork-caller"},
            )
            self.assertEqual(st_ch, 402)
            qw = ch["accepted_rails"]["x402-qwork"]
            mined = p4v.mine_qwork_stamp(eng, qw["header76_hex"], qw["bits_hex"])
            st5, _, r5 = _http_json(
                url,
                "POST",
                "/v1/work/submit",
                {
                    "job_id": "job-pol-qwork-5",
                    "worker_id": "pol-honest-a",
                    "prompt": "Free qwork stamp check",
                    "payment": {
                        "rail": "x402-qwork",
                        "challenge_id": qw["challenge_id"],
                        "header80_hex": mined["header80_hex"],
                    },
                },
                headers={"X-Caller-Id": "pol-qwork-caller"},
            )
            self.assertEqual(st5, 200, msg=r5)
            s5 = r5["escrow_settlement"]
            self.assertEqual(s5["protocol_fee_sats"], 0)
            self.assertEqual(s5["pol_crank_sats"], 0)
            self.assertEqual(s5["miner_crank_sats"], 0)
            self.assertEqual(s5["total_pol_sats"], 91)
            self.assertEqual(s5["total_miner_crank_sats"], 62)
            self.assertEqual(s5["supply_drift"], 0)

            # 6) Verify /v1/ledger and /v1/status expose exact cumulative totals & 0 drift
            st_l, _, led = _http_json(url, "GET", "/v1/ledger")
            self.assertEqual(st_l, 200)
            self.assertEqual(led["protocol_fee_bps"], 500)
            self.assertEqual(led["pol_crank_sats"], 91)
            self.assertEqual(led["miner_crank_sats"], 62)
            self.assertEqual(led["total_pol_sats"], 91)
            self.assertEqual(led["total_miner_crank_sats"], 62)
            self.assertEqual(led["supply_drift"], 0)
            self.assertTrue(led["zero_sum_conserved"])

            st_s, _, status_obj = _http_json(url, "GET", "/v1/status")
            self.assertEqual(st_s, 200)
            self.assertEqual(status_obj["protocol_fee_bps"], 500)
            self.assertEqual(status_obj["pol_crank_sats"], 91)
            self.assertEqual(status_obj["miner_crank_sats"], 62)
            self.assertEqual(status_obj["total_pol_sats"], 91)
            self.assertEqual(status_obj["total_miner_crank_sats"], 62)
            self.assertEqual(status_obj["ledger"]["total_pol_sats"], 91)
            self.assertEqual(status_obj["ledger"]["total_miner_crank_sats"], 62)
            self.assertEqual(status_obj["ledger"]["supply_drift"], 0)
        finally:
            srv.shutdown()
            srv.server_close()
            ex.close()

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

        proto_modules = {"pay4vwork_network.py", "p4i_consensus_v2.py", "p4i_graph_rail.py"}
        files_to_scan = [
            HERE / "pay4vwork_network.py",
            HERE / "p4i_consensus_v2.py",
            HERE / "p4i_graph_rail.py",
            HERE / "test_pay4vwork.py",
        ]
        readme = HERE / "README.md"
        if readme.is_file():
            files_to_scan.append(readme)

        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(text), f"Hardcoded Windows user path found in {path.name}")
            self.assertIsNone(posix_home_re.search(text), f"Hardcoded POSIX home path found in {path.name}")
            self.assertIsNone(secret_re.search(text), f"Potential hardcoded secret found in {path.name}")
            if path.name in proto_modules:
                self.assertIsNone(hashlib_import_re.search(text), f"{path.name} must NOT import hashlib")
                self.assertIsNone(urllib_req_re.search(text), f"{path.name} must NOT import urllib.request")

        # Verify zero __pycache__ inside pay4vwork/protocol/
        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], f"Unexpected __pycache__ directories found: {pycaches}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
