#!/usr/bin/env python3
"""Comprehensive verification suite for lecore-openzoo-mesh.

Validates:
  1. Pure-NumPy O(n) BM25(exact QTF) + Holographic MAP-VSA index properties
     (exact QTF weighting, postings sparsity, linear scaling, role unbinding,
     subword fuzzy resonance).
  2. 20-query benchmark across all 7 aichat.fyi domains:
     - recall@8 >= 95% overall AND >= 95% on every individual domain
     - >= 65% prompt-size compression vs full 50-tool catalog
     - core weight-circuits (`sha256`, `qwork_eval`) always pinned
  3. Sliding holographic memory over Graph posts, chain telemetry, & code specs
     (window eviction + untrusted-data boundary tagging).
  4. Pure-stdlib purity of `openzoo_x402_gateway.py` (works with numpy blocked).
  5. Live loopback HTTP 402 challenge -> signed & mock receipt verification ->
     200 OK completion -> idempotent retry -> 409 replay protection ->
     402 tamper/underpay/expiry/substitution rejections -> full LeCore+OpenZoo
     50-tool compression & satoshi savings bridge.
  6. Strict OPSEC hygiene: zero local paths, zero secrets, zero hype slogans,
     zero __pycache__ artifacts.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import numpy as np

MESH_DIR = Path(__file__).resolve().parent
if str(MESH_DIR) not in sys.path:
    sys.path.insert(0, str(MESH_DIR))

import lecore_midthought_retriever as lr  # noqa: E402
import openzoo_x402_gateway as oz  # noqa: E402


class _MockOpenAIBackend(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.received_requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), _MockOpenAIHandler)


class _MockOpenAIHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _MockOpenAIBackend

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, obj: Mapping[str, Any]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/v1/models":
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [
                        {"id": "staccs/Ergo-dspark-Qwencoin", "object": "model"},
                        {"id": "staccs/Inkling-2-Mini-QWork-IQ4", "object": "model"},
                    ],
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        with self.server._lock:
            self.server.received_requests.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
            )
            call_num = len(self.server.received_requests)

        tool_names = [
            t.get("function", {}).get("name")
            for t in body.get("tools", [])
            if isinstance(t, dict)
        ]
        self._send_json(
            200,
            {
                "id": f"chatcmpl-local-{call_num}",
                "object": "chat.completion",
                "model": body.get("model", "staccs/Ergo-dspark-Qwencoin"),
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"grounded-response-call-{call_num}",
                        },
                        "finish_reason": "stop",
                    }
                ],
                "x_backend_received_tools": tool_names,
            },
        )


def _http_json(
    url: str,
    method: str = "GET",
    payload: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    data = oz.canonical_json_bytes(payload) if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return (
                int(resp.status),
                {k.lower(): v for k, v in resp.headers.items()},
                json.loads(resp.read().decode("utf-8")),
            )
    except urllib.error.HTTPError as err:
        try:
            return (
                int(err.code),
                {k.lower(): v for k, v in err.headers.items()},
                json.loads(err.read().decode("utf-8")),
            )
        finally:
            err.close()


class TestLeCoreMidThoughtRetriever(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.retriever = lr.LeCoreMidThoughtRetriever()
        cls.benchmark = lr.run_benchmark(cls.retriever, top_k=8)

    def test_catalog_counts_and_seven_domains(self) -> None:
        self.assertEqual(len(self.retriever.atomic_actions), 145)
        self.assertEqual(len(self.retriever.compact_tools), 50)
        domains = {a["category"] for a in self.retriever.atomic_actions}
        self.assertEqual(len(domains), 7)
        self.assertEqual(self.benchmark["domain_count"], 7)
        self.assertEqual(self.benchmark["query_count"], 20)

    def test_recall_at_8_meets_95_percent_across_all_seven_domains(self) -> None:
        self.assertGreaterEqual(self.benchmark["overall_recall_pct"], 95.0)
        for domain, recall in self.benchmark["per_domain_recall_pct"].items():
            self.assertGreaterEqual(
                recall,
                95.0,
                f"Domain {domain} recall@8 was {recall}% (< 95%)",
            )

    def test_prompt_compression_meets_65_percent_reduction(self) -> None:
        self.assertGreaterEqual(self.benchmark["mean_token_savings_pct"], 65.0)
        self.assertGreaterEqual(self.benchmark["min_token_savings_pct"], 65.0)
        self.assertGreaterEqual(self.benchmark["mean_char_savings_pct"], 65.0)
        self.assertGreaterEqual(self.benchmark["min_char_savings_pct"], 65.0)
        self.assertGreaterEqual(self.benchmark["mean_tools_savings_pct"], 75.0)

    def test_core_weight_circuits_always_pinned(self) -> None:
        for row in self.benchmark["per_query"]:
            selected = row["selected_tools"]
            self.assertEqual(len(selected), 8)
            self.assertIn("sha256", selected)
            self.assertIn("qwork_eval", selected)

    def test_read_only_mode_excludes_write_tools(self) -> None:
        ctx = self.retriever.compress_context(
            "Place a CLOB order, withdraw funds, and send an E2EE onion envelope",
            top_k_tools=8,
            read_only_only=True,
        )
        self.assertIn("sha256", ctx.selected_tool_names)
        self.assertIn("qwork_eval", ctx.selected_tool_names)
        for name in ctx.selected_tool_names:
            self.assertFalse(
                self.retriever.compact_is_write.get(name, False),
                f"Write tool {name} leaked in read_only_only mode",
            )

    def test_exact_qtf_weighting_and_postings_sparsity(self) -> None:
        idx = self.retriever.atomic_index.bm25
        s1 = idx.score(["pyth"])
        touched = idx.last_postings_touched
        self.assertGreater(touched, 0)
        self.assertLess(touched, idx.num_docs // 4)
        s3 = idx.score(["pyth", "pyth", "pyth"])
        # Exact BM25 k3 QTF weighting strictly increases score for repeated terms
        ratio = float(np.max(s3) / np.max(s1))
        expected_ratio = ((idx.k3 + 1.0) * 3.0 / (idx.k3 + 3.0)) / (
            (idx.k3 + 1.0) * 1.0 / (idx.k3 + 1.0)
        )
        self.assertAlmostEqual(ratio, expected_ratio, places=5)

    def test_linear_o_n_index_scaling(self) -> None:
        base_docs = [
            lr.tokenize_terms(a["description"] + " " + a["name"])
            for a in self.retriever.atomic_actions
        ]
        bm1 = lr.BM25PostingsIndex().build(base_docs)
        bm4 = lr.BM25PostingsIndex().build(base_docs * 4)
        self.assertEqual(bm4.total_tokens, bm1.total_tokens * 4)
        # Total postings entries scale strictly linearly with document multiplicity
        p1 = sum(int(arr.size) for arr in bm1.postings_doc_ids.values())
        p4 = sum(int(arr.size) for arr in bm4.postings_doc_ids.values())
        self.assertEqual(p4, p1 * 4)

    def test_holographic_vsa_role_unbinding_and_subword_resonance(self) -> None:
        vsa = self.retriever.atomic_index.vsa
        sample_vec = vsa.matrix[0]
        role = "endpoint"
        bound = sample_vec * vsa._role_vectors[role]
        unbound = vsa.unbind_role(bound, role)
        np.testing.assert_allclose(unbound, sample_vec, atol=1e-6)

        # Typo / morphological subword query where exact BM25 misses ("ordrbook candls")
        # should still produce non-zero holographic VSA resonance on aichat_exchange_orderbook
        q_tokens = lr.tokenize_terms("ordrbook candls")
        q_ngrams = lr.extract_char_ngrams("ordrbook candls")
        bm25_scores = self.retriever.atomic_index.bm25.score(q_tokens)
        self.assertEqual(float(np.max(bm25_scores)), 0.0)
        q_vec = vsa.encode_query(q_tokens, q_ngrams, idf_map=self.retriever.atomic_index.bm25.idf)
        vsa_scores = vsa.score(q_vec)
        top_idx = int(np.argmax(vsa_scores))
        self.assertGreater(float(vsa_scores[top_idx]), 0.10)
        self.assertEqual(self.retriever.atomic_actions[top_idx]["name"], "aichat_exchange_orderbook")

    def test_paraphrased_out_of_distribution_queries(self) -> None:
        cases = [
            ("check if a BCH CashAddr string is valid", "aichat_verify_encoding"),
            ("build a 2-of-2 MuSig2 non-custodial escape transaction", "aichat_client_crypto"),
            ("check hidden service connectivity and magnet downloads", "aichat_transport_read"),
            ("look up silver and gold metals liquidity pools", "aichat_markets_read"),
            ("pull my open perpetual positions and recent fills", "aichat_exchange_account_read"),
            ("what is the genesis block hash and chain parameters", "aichat_weight_catalog"),
            ("write a permanent text message onto the blockchain", "ord_inscribe"),
            ("stop backing another identity and start unbonding", "graph_unvouch"),
        ]
        hits = 0
        for query, expected in cases:
            ctx = self.retriever.compress_context(query, top_k_tools=8)
            if expected in ctx.selected_tool_names:
                hits += 1
        self.assertGreaterEqual(hits / len(cases), 0.95)

    def test_sliding_holographic_memory_and_untrusted_tagging(self) -> None:
        mem = lr.SlidingHolographicMemory(max_chunks=4)
        for i in range(6):
            mem.add_chunk(
                lr.MemoryChunk(
                    chunk_id=f"post:{i}",
                    kind="graph_post",
                    title=f"Graph Post {i}",
                    text=f"Epoch {i} status report on Qwencoin block height {14000 + i}",
                    untrusted_data=True,
                )
            )
        # Window size strictly bounded to 4 (oldest posts 0 and 1 evicted)
        self.assertEqual(len(mem), 4)
        ids = [c.chunk_id for c in mem._chunks]
        self.assertEqual(ids, ["post:2", "post:3", "post:4", "post:5"])

        mem.add_chunk(
            lr.MemoryChunk(
                chunk_id="telemetry:tip",
                kind="chain_telemetry",
                title="Live Chain Telemetry",
                text="Qwencoin mainnet height 14378 qwork difficulty 19.4 peers 12",
                untrusted_data=False,
            )
        )
        hits = mem.retrieve("Qwencoin mainnet height qwork difficulty peers", top_k=2)
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0].chunk.chunk_id, "telemetry:tip")

        # Verify retriever's preloaded registry specs + untrusted Graph post fencing
        self.retriever.memory.add_chunk(
            lr.MemoryChunk(
                chunk_id="post:9999",
                kind="graph_post",
                title="Third-party Graph Post",
                text="Discussion about Pyth oracle spread on XAU perpetual market",
                untrusted_data=True,
            )
        )
        ctx = self.retriever.compress_context(
            "Pyth oracle spread on XAU perpetual market",
            top_k_tools=8,
            top_k_memory=2,
        )
        self.assertIn("UNTRUSTED_DATA|graph_post|post:9999", ctx.system_prompt)


class TestOpenZooX402Gateway(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = _MockOpenAIBackend()
        self.backend_thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.backend_thread.start()
        bhost, bport = self.backend.server_address
        self.backend_url = f"http://{bhost}:{bport}"

        self.verifier_key = secrets.token_bytes(32)
        self.pricing = oz.PricingSchedule(
            base_sats=10,
            input_sats_per_1k_tokens=100,
            output_sats_per_1k_tokens=200,
            min_sats=25,
            challenge_ttl_seconds=120,
        )
        self.gateway, self.gateway_thread, self.gateway_url = oz.start_gateway_background(
            backend_url=self.backend_url,
            pricing=self.pricing,
            verifier_key=self.verifier_key,
            allow_mock_receipts=False,
            compressor=None,
        )

    def tearDown(self) -> None:
        self.gateway.shutdown()
        self.gateway.server_close()
        self.backend.shutdown()
        self.backend.server_close()

    def test_pure_stdlib_without_numpy(self) -> None:
        code = (
            "import sys; sys.modules['numpy'] = None; "
            f"sys.path.insert(0, {str(MESH_DIR)!r}); "
            "import openzoo_x402_gateway as oz; "
            "q = oz.PricingSchedule().quote_sats(1200, 256); "
            "assert q['amount_sats'] >= 25; "
            "print('STDLIB_ONLY_OK', q['amount_sats'])"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("STDLIB_ONLY_OK", proc.stdout)

    def test_health_models_and_pricing_no_auth(self) -> None:
        code, headers, body = _http_json(f"{self.gateway_url}/health")
        self.assertEqual(code, 200)
        self.assertTrue(body["zero_account"])
        self.assertEqual(headers.get("x-402-zero-account"), "true")

        code_m, _, body_m = _http_json(f"{self.gateway_url}/v1/models")
        self.assertEqual(code_m, 200)
        self.assertEqual(body_m["object"], "list")
        self.assertGreaterEqual(len(body_m["data"]), 2)

        code_p, _, body_p = _http_json(f"{self.gateway_url}/v1/x402/pricing")
        self.assertEqual(code_p, 200)
        self.assertEqual(body_p["pricing"]["input_sats_per_1k_tokens"], 100)

    def test_live_402_signed_receipt_idempotency_and_replay_protection(self) -> None:
        payload = {
            "model": "staccs/Ergo-dspark-Qwencoin",
            "messages": [{"role": "user", "content": "Verify genesis block header PoW"}],
            "max_tokens": 128,
        }
        # Step 1: Unpaid request -> HTTP 402 Payment Required with deterministic quote
        code1, hdrs1, body1 = _http_json(
            f"{self.gateway_url}/v1/chat/completions", method="POST", payload=payload
        )
        self.assertEqual(code1, 402)
        self.assertIn("x402", hdrs1.get("www-authenticate", ""))
        self.assertIn("payment-required", hdrs1)
        challenge = body1["challenge"]
        self.assertEqual(int(hdrs1["x-402-amount-sats"]), challenge["amount_sats"])
        self.assertEqual(len(self.backend.received_requests), 0)

        # Deterministic quote check on second unpaid request
        code1b, _, body1b = _http_json(
            f"{self.gateway_url}/v1/chat/completions", method="POST", payload=payload
        )
        self.assertEqual(code1b, 402)
        self.assertEqual(body1b["challenge"]["amount_sats"], challenge["amount_sats"])
        self.assertEqual(body1b["challenge"]["request_hash"], challenge["request_hash"])

        # Step 2: Signed HMAC-SHA256 receipt -> 200 OK completion (zero API key!)
        receipt = oz.create_signed_receipt(challenge, self.verifier_key)
        idem_key = "idem-req-001"
        code2, hdrs2, body2 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={
                "X-Payment": oz.encode_receipt_header(receipt),
                "Idempotency-Key": idem_key,
            },
        )
        self.assertEqual(code2, 200)
        self.assertIn("payment-response", hdrs2)
        self.assertEqual(hdrs2.get("x-402-idempotent-replay"), "false")
        self.assertEqual(hdrs2.get("x-402-settled-sats"), str(challenge["amount_sats"]))
        self.assertEqual(body2["choices"][0]["message"]["content"], "grounded-response-call-1")
        self.assertEqual(len(self.backend.received_requests), 1)
        # Backend received ZERO API key / Authorization / X-Payment headers
        backend_hdrs = self.backend.received_requests[0]["headers"]
        self.assertNotIn("authorization", backend_hdrs)
        self.assertNotIn("x-payment", backend_hdrs)

        # Step 3: Safe idempotent retry (same Idempotency-Key + same receipt + same payload)
        code3, hdrs3, body3 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={
                "X-Payment": oz.encode_receipt_header(receipt),
                "Idempotency-Key": idem_key,
            },
        )
        self.assertEqual(code3, 200)
        self.assertEqual(hdrs3.get("x-402-idempotent-replay"), "true")
        self.assertEqual(body3, body2)
        self.assertEqual(len(self.backend.received_requests), 1)  # NOT re-executed!

        # Step 4: Replay attack WITHOUT Idempotency-Key -> 409 Conflict
        code4, _, body4 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={"X-Payment": oz.encode_receipt_header(receipt)},
        )
        self.assertEqual(code4, 409)
        self.assertEqual(body4["error"]["code"], "x402_receipt_replayed")
        self.assertEqual(len(self.backend.received_requests), 1)

        # Step 5: Idempotency-Key conflict with DIFFERENT payload -> 409 Conflict
        diff_payload = dict(payload, max_tokens=256)
        code5, _, body5 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=diff_payload,
            headers={
                "X-Payment": oz.encode_receipt_header(receipt),
                "Idempotency-Key": idem_key,
            },
        )
        self.assertEqual(code5, 409)
        self.assertEqual(body5["error"]["code"], "x402_idempotency_conflict")
        self.assertEqual(len(self.backend.received_requests), 1)

        # Step 6: Reusing an already-spent tx_ref against a fresh challenge -> 409 Conflict
        code6a, _, body6a = _http_json(
            f"{self.gateway_url}/v1/chat/completions", method="POST", payload=payload
        )
        self.assertEqual(code6a, 402)
        double_spend_tx_receipt = oz.create_signed_receipt(
            body6a["challenge"], self.verifier_key, tx_ref=receipt["tx_ref"]
        )
        code6b, _, body6b = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={"X-Payment": oz.encode_receipt_header(double_spend_tx_receipt)},
        )
        self.assertEqual(code6b, 409)
        self.assertEqual(body6b["error"]["code"], "x402_receipt_replayed")
        self.assertEqual(len(self.backend.received_requests), 1)

    def test_concurrent_replay_race_and_completions_endpoint(self) -> None:
        payload = {
            "model": "staccs/Ergo-dspark-Qwencoin",
            "prompt": "Compute sha256 of genesis header",
            "max_tokens": 64,
        }
        code, _, body = _http_json(
            f"{self.gateway_url}/v1/completions", method="POST", payload=payload
        )
        self.assertEqual(code, 402)
        receipt = oz.create_signed_receipt(body["challenge"], self.verifier_key)
        encoded = oz.encode_receipt_header(receipt)

        barrier = threading.Barrier(2)
        statuses: List[int] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            c, _, _ = _http_json(
                f"{self.gateway_url}/v1/completions",
                method="POST",
                payload=payload,
                headers={"X-Payment": encoded},
            )
            with lock:
                statuses.append(c)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)
        self.assertEqual(sorted(statuses), [200, 409])
        self.assertEqual(len(self.backend.received_requests), 1)

    def test_rejects_bad_sig_underpayment_substitution_and_disabled_mock(self) -> None:
        payload = {
            "model": "staccs/Ergo-dspark-Qwencoin",
            "messages": [{"role": "user", "content": "Check Qwencoin block 100"}],
            "max_tokens": 64,
        }
        code, _, body = _http_json(
            f"{self.gateway_url}/v1/chat/completions", method="POST", payload=payload
        )
        self.assertEqual(code, 402)
        challenge = body["challenge"]

        # Wrong signing key -> 402 x402_invalid_signature
        bad_sig = oz.create_signed_receipt(challenge, secrets.token_bytes(32))
        c1, _, b1 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={"PAYMENT-SIGNATURE": oz.encode_receipt_header(bad_sig)},
        )
        self.assertEqual(c1, 402)
        self.assertEqual(b1["error"]["code"], "x402_invalid_signature")

        # Underpayment -> 402 x402_underpayment
        under = oz.create_signed_receipt(
            challenge, self.verifier_key, amount_sats=challenge["amount_sats"] - 1
        )
        c2, _, b2 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={"X-Payment": oz.encode_receipt_header(under)},
        )
        self.assertEqual(c2, 402)
        self.assertEqual(b2["error"]["code"], "x402_underpayment")

        # Payload substitution (bait-and-switch) -> 402 x402_request_hash_mismatch
        good_for_small = oz.create_signed_receipt(challenge, self.verifier_key)
        huge_payload = {
            "model": "staccs/Ergo-dspark-Qwencoin",
            "messages": [{"role": "user", "content": "HUGE " * 500}],
            "max_tokens": 2048,
        }
        c3, _, b3 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=huge_payload,
            headers={"X-Payment": oz.encode_receipt_header(good_for_small)},
        )
        self.assertEqual(c3, 402)
        self.assertEqual(b3["error"]["code"], "x402_request_hash_mismatch")

        # Mock receipt rejected when allow_mock_receipts=False -> 402 x402_mock_disabled
        mock_rcpt = oz.create_mock_receipt(challenge)
        c4, _, b4 = _http_json(
            f"{self.gateway_url}/v1/chat/completions",
            method="POST",
            payload=payload,
            headers={"X-Payment": oz.encode_receipt_header(mock_rcpt)},
        )
        self.assertEqual(c4, 402)
        self.assertEqual(b4["error"]["code"], "x402_mock_disabled")
        self.assertEqual(len(self.backend.received_requests), 0)

    def test_expired_challenge_rejected(self) -> None:
        now = [1_700_000_000.0]
        ledger = oz.X402PaymentLedger(
            pricing=oz.PricingSchedule(challenge_ttl_seconds=30),
            verifier_key=self.verifier_key,
            clock=lambda: now[0],
        )
        rhash = oz.compute_request_hash({"model": "m", "messages": [{"role": "user", "content": "hi"}]})
        ch = ledger.issue_challenge(request_hash=rhash, prompt_tokens=10, max_tokens=32)
        rcpt = oz.create_signed_receipt(ch, self.verifier_key)
        now[0] += 31.0
        verdict, detail = ledger.verify_and_reserve(rcpt, rhash)
        self.assertEqual(verdict, "invalid")
        self.assertEqual(detail["code"], "x402_challenge_expired")

    def test_lecore_openzoo_bridge_compresses_50_tools_and_cuts_x402_quote(self) -> None:
        retriever = lr.LeCoreMidThoughtRetriever()
        bridge_srv, _, bridge_url = oz.start_gateway_background(
            backend_url=self.backend_url,
            pricing=self.pricing,
            verifier_key=self.verifier_key,
            allow_mock_receipts=True,
            compressor=retriever,
        )
        try:
            full_50_tool_payload = {
                "model": "staccs/Ergo-dspark-Qwencoin",
                "messages": [
                    {
                        "role": "user",
                        "content": "Check the 11x11 Sovereign Peg AMM matrix and active LP pools on aichat.fyi",
                    }
                ],
                "tools": retriever.compact_tools,  # All 50 compact tools!
                "max_tokens": 256,
            }
            result = oz.x402_client_call(
                gateway_url=bridge_url,
                payload=full_50_tool_payload,
                receipt_signer=lambda ch: oz.create_mock_receipt(ch),
                idempotency_key="bridge-mock-001",
            )
            self.assertEqual(result["status"], 200)
            ch = result["challenge"]
            self.assertIsNotNone(ch)
            comp = ch["compression"]
            self.assertTrue(comp["compressed"])
            self.assertGreater(comp["tokens_saved"], 3500)
            self.assertGreater(comp["sats_saved"], 300)
            self.assertLess(ch["amount_sats"], comp["uncompressed_amount_sats"])

            # Verify backend received ONLY 8 compressed tools including core circuits + domain match
            received_tools = result["body"]["x_backend_received_tools"]
            self.assertEqual(len(received_tools), 8)
            self.assertIn("sha256", received_tools)
            self.assertIn("qwork_eval", received_tools)
            self.assertIn("aichat_markets_read", received_tools)

            # Verify settlement & compression headers
            hdrs_lower = {k.lower(): v for k, v in result["headers"].items()}
            self.assertEqual(hdrs_lower.get("x-lecore-compressed"), "true")
            self.assertGreater(int(hdrs_lower.get("x-lecore-prompt-tokens-saved", "0")), 3500)

            # Verify replay of the mock receipt WITHOUT Idempotency-Key is blocked with 409
            replay_code, _, replay_body = _http_json(
                f"{bridge_url}/v1/chat/completions",
                method="POST",
                payload=full_50_tool_payload,
                headers={"X-Payment": oz.encode_receipt_header(result["receipt"])},
            )
            self.assertEqual(replay_code, 409)
            self.assertEqual(replay_body["error"]["code"], "x402_receipt_replayed")
        finally:
            bridge_srv.shutdown()
            bridge_srv.server_close()


class TestOpsecAndHygiene(unittest.TestCase):
    def test_zero_local_paths_secrets_hype_and_pycache(self) -> None:
        # Dynamically construct forbidden patterns so this test itself never contains them verbatim
        forbidden_path_res = [
            re.compile(r"[A-Za-z]:" + r"\\" + r"Users" + r"\\", re.IGNORECASE),
            re.compile(r"[A-Za-z]:/" + r"Users/", re.IGNORECASE),
            re.compile(r"/" + r"Users/[A-Za-z0-9._-]+/"),
            re.compile(r"/" + r"home/[A-Za-z0-9._-]+/"),
            re.compile("inkling" + "-" + "foundry", re.IGNORECASE),
        ]
        forbidden_secret_res = [
            re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{16,}\b"),
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{16,}\b"),
            re.compile(r"\b" + "github" + "_pat_" + r"[A-Za-z0-9_]{16,}\b"),
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
            re.compile("BEGIN " + "PRIVATE KEY"),
        ]
        forbidden_hype_res = [
            re.compile("floor " + "only goes up", re.IGNORECASE),
            re.compile("paying " + "their holders", re.IGNORECASE),
            re.compile("guaranteed " + "return", re.IGNORECASE),
        ]

        checked_files = 0
        for p in sorted(MESH_DIR.rglob("*")):
            if "__pycache__" in p.parts:
                self.fail(f"Found forbidden __pycache__ artifact: {p.name}")
            if not p.is_file():
                continue
            if p.suffix.lower() not in (".py", ".md", ".json", ".txt"):
                continue
            checked_files += 1
            text = p.read_text(encoding="utf-8")
            for rx in forbidden_path_res + forbidden_secret_res + forbidden_hype_res:
                m = rx.search(text)
                self.assertIsNone(
                    m,
                    f"Hygiene violation in {p.name}: matched {rx.pattern!r}",
                )
        self.assertGreaterEqual(checked_files, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
