#!/usr/bin/env python3
"""Comprehensive verification suite for `quadratic_limiter.py`.

Verifies:
  1. Exact k=1 -> 0 human invariance (cost=0, delay_ms=0) in sliding & fixed-slot modes
  2. Exact base * (k - 1)^2 monotonicity, second-difference convexity, hard cap, and >2^53 exact int math
  3. Sybil-cluster content-hash burst detection across 10+ distinct identities, including
     case/whitespace/zero-width/JSON-key-order obfuscation resistance
  4. Comparative simulation benchmark (token-bucket global & per-identity vs flat fee vs
     quadratic ratchet) proving 0.00% human penalty & >95% bot flood suppression in both
     sliding-window and fixed-slot modes, plus Sybil-rotation stress test
  5. Reusable PEP 3333 WSGI middleware, live loopback stdlib HTTP server mixin,
     @mcp_quadratic_ratelimit decorator, and MCPRateLimitGuard JSON-RPC dispatcher
  6. Strict AST zero-float, zero-Div, pure-stdlib, CLI subprocess, and OPSEC/hygiene audit
"""
from __future__ import annotations

import ast
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import quadratic_limiter as QL  # noqa: E402


def assert_no_floats(obj: Any, path: str = "root") -> None:
    """Recursively assert that zero Python float values appear anywhere in obj."""
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, v in enumerate(obj):
            assert_no_floats(v, f"{path}[{idx}]")


class TestExactQuadraticMathAndHumanInvariance(unittest.TestCase):
    """Verify exact k=1 -> 0 invariance, (k-1)^2 monotonicity, convexity, caps, and big-int exactness."""

    def test_k1_human_invariance_across_parameters(self) -> None:
        for base in (0, 1, 50, 100, 250, 10_000, (1 << 60) + 17):
            for cap in (0, 1, 500, 100_000, 1 << 90):
                self.assertEqual(
                    QL.quadratic_ratchet_value(1, base, cap),
                    0,
                    f"k=1 must ALWAYS yield 0 (base={base}, cap={cap})",
                )

    def test_exact_quadratic_law_monotonicity_convexity_and_cap(self) -> None:
        base = 100
        cap = 10_000  # Saturates at (k - 1)^2 = 100 -> k = 11
        values = [QL.quadratic_ratchet_value(k, base, cap) for k in range(1, 25)]

        # Exact values below cap: 0, 100, 400, 900, ..., 10_000
        for idx, val in enumerate(values, start=1):
            expected = min(cap, base * (idx - 1) * (idx - 1))
            self.assertEqual(val, expected)

        # Monotonically non-decreasing everywhere
        for i in range(len(values) - 1):
            self.assertLessEqual(values[i], values[i + 1])

        # Strictly increasing below saturation (k = 1..11)
        for i in range(10):
            self.assertLess(values[i], values[i + 1])

        # Exact constant finite second difference = 2 * base below saturation
        for i in range(9):
            second_diff = values[i + 2] - 2 * values[i + 1] + values[i]
            self.assertEqual(second_diff, 2 * base)

        # Saturated cleanly at cap for k >= 11
        for k_idx in range(10, len(values)):
            self.assertEqual(values[k_idx], cap)

        # Cumulative sum below cap matches closed-form sum_{m=0}^{n-1} base*m^2 = base*(n-1)*n*(2n-1)//6
        for n in range(1, 12):
            closed_form = base * (n - 1) * n * (2 * n - 1) // 6
            self.assertEqual(QL.cumulative_quadratic_cost(n, base, cap), closed_form)

    def test_large_integer_exactness_beyond_float64(self) -> None:
        # float64 loses precision above 2^53; verify exact arbitrary-precision integer arithmetic
        huge_base = (1 << 56) + 7
        huge_cap = 1 << 120
        for k in (1, 2, 3, 4, 17):
            expected = huge_base * (k - 1) * (k - 1)
            actual = QL.quadratic_ratchet_value(k, huge_base, huge_cap)
            self.assertEqual(actual, expected)
            self.assertIs(type(actual), int)

    def test_strict_int_validation_rejects_float_and_bool(self) -> None:
        with self.assertRaises(TypeError):
            QL.require_int(1.5, "x")
        with self.assertRaises(TypeError):
            QL.require_int(True, "x")
        with self.assertRaises(TypeError):
            QL.quadratic_ratchet_value(2, 100.0, 1000)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            QL.quadratic_ratchet_value(0, 100, 1000)
        with self.assertRaises(ValueError):
            QL.QuadraticRatchetConfig(window_ms=0)
        with self.assertRaises(ValueError):
            QL.QuadraticRatchetConfig(window_mode="invalid")

    def test_sliding_window_and_fixed_slot_human_invariance(self) -> None:
        # Sliding window mode: boundary at exact t0 + window_ms resets k back to 1
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=10_000,
                base_cost=100,
                max_cost=50_000,
                base_delay_ms=50,
                max_delay_ms=10_000,
                window_mode="sliding",
            )
        )
        d1 = limiter.evaluate("alice", content="unique-1", now_ms=1_000, offered_budget=0)
        self.assertTrue(d1.allowed)
        self.assertEqual(d1.reason, "ok_first_in_window")
        self.assertEqual(d1.effective_k, 1)
        self.assertEqual(d1.extra_cost, 0)
        self.assertEqual(d1.delay_ms, 0)
        self.assertEqual(d1.retry_after_ms, 0)
        assert_no_floats(d1.to_dict())

        # Still inside window at t0 + window_ms - 1 -> k=2
        d2_peek = limiter.peek("alice", content="unique-2", now_ms=10_999)
        self.assertEqual(d2_peek.effective_k, 2)
        self.assertEqual(d2_peek.extra_cost, 100)
        self.assertEqual(d2_peek.delay_ms, 50)
        # Peek must not have mutated state
        d2_peek_again = limiter.peek("alice", content="unique-2", now_ms=10_999)
        self.assertEqual(d2_peek_again.effective_k, 2)

        # Exactly at t0 + window_ms -> t0 expires -> k=1 again with 0 cost!
        d_reset = limiter.evaluate("alice", content="unique-3", now_ms=11_000, offered_budget=0)
        self.assertTrue(d_reset.allowed)
        self.assertEqual(d_reset.effective_k, 1)
        self.assertEqual(d_reset.extra_cost, 0)
        self.assertEqual(d_reset.delay_ms, 0)

        # Fixed-slot mode (exact EIP-8429 slot boundary behavior)
        slot_limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=12_000,
                base_cost=200,
                max_cost=20_000,
                base_delay_ms=100,
                max_delay_ms=10_000,
                window_mode="fixed_slot",
            )
        )
        s0_a = slot_limiter.evaluate("bob", content="msg-a", now_ms=11_990)
        s0_b = slot_limiter.evaluate("bob", content="msg-b", now_ms=11_999)
        # Next millisecond crosses into slot 1 -> clean reset to k=1, cost=0
        s1_a = slot_limiter.evaluate("bob", content="msg-c", now_ms=12_000)
        self.assertEqual((s0_a.slot_id, s0_a.effective_k, s0_a.extra_cost), (0, 1, 0))
        self.assertEqual((s0_b.slot_id, s0_b.effective_k, s0_b.extra_cost), (0, 2, 200))
        self.assertEqual((s1_a.slot_id, s1_a.effective_k, s1_a.extra_cost), (1, 1, 0))

    def test_domain_presets_and_schedule_preview(self) -> None:
        for cfg in (
            QL.DomainPresets.llm_inference(),
            QL.DomainPresets.aichat_graph(),
            QL.DomainPresets.mcp_tool_server(),
        ):
            lim = QL.QuadraticRateLimiter(cfg)
            rows = lim.schedule_preview(8)
            self.assertEqual(len(rows), 8)
            self.assertEqual(rows[0]["k"], 1)
            self.assertEqual(rows[0]["extra_cost"], 0)
            self.assertEqual(rows[0]["delay_ms"], 0)
            for idx, r in enumerate(rows, start=1):
                self.assertEqual(r["extra_cost"], min(cfg.max_cost, cfg.base_cost * (idx - 1) ** 2))
                self.assertEqual(r["delay_ms"], min(cfg.max_delay_ms, cfg.base_delay_ms * (idx - 1) ** 2))
            assert_no_floats(rows)


class TestSybilClusterDetectorAndLifecycle(unittest.TestCase):
    """Verify Sybil-cluster content-hash detection, obfuscation canonicalization, pruning & concurrency."""

    def test_sybil_burst_across_10_distinct_identities(self) -> None:
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=10_000,
                base_cost=100,
                max_cost=50_000,
                base_delay_ms=50,
                max_delay_ms=30_000,
                reject_above_cost=400,  # allows k=1 (0), k=2 (100), k=3 (400); rejects k>=4 (900+)
                enable_sybil_detector=True,
            )
        )
        spam_variants = [
            "Check out this spam link now!",
            "  CHECK   OUT  THIS SPAM LINK NOW! ",
            "check out this spam link now!\u200b",
            "check\tout\nthis \u200cspam link now!",
            "\ufeffCHECK OUT THIS SPAM LINK NOW!",
            "check out this spam link now!",
            "Check   Out   This   Spam   Link   Now!",
            "check out this spam link now!\u2060",
            "  check out this spam link now!  ",
            "CHECK OUT THIS SPAM LINK NOW!",
        ]
        decisions = []
        for idx, variant in enumerate(spam_variants):
            dec = limiter.evaluate(f"sybil_id_{idx}", content=variant, now_ms=1_000 + idx * 100)
            decisions.append(dec)
            assert_no_floats(dec.to_dict())

        # All 10 obfuscated variants must produce the exact same canonical SHA-256 content hash
        hashes = {d.content_hash for d in decisions}
        self.assertEqual(len(hashes), 1)
        self.assertIsNotNone(decisions[0].content_hash)

        # Every Sybil identity has k_id == 1, yet effective_k climbs 1..10 quadratically!
        for idx, dec in enumerate(decisions, start=1):
            self.assertEqual(dec.identity_calls_in_window, 1)
            self.assertEqual(dec.content_calls_in_window, idx)
            self.assertEqual(dec.sybil_distinct_identities, idx)
            self.assertEqual(dec.effective_k, idx)
            self.assertEqual(dec.extra_cost, 100 * (idx - 1) * (idx - 1))
            self.assertEqual(dec.delay_ms, 50 * (idx - 1) * (idx - 1))
            if idx == 1:
                self.assertFalse(dec.sybil_triggered)
                self.assertTrue(dec.allowed)
            elif idx <= 3:
                self.assertTrue(dec.sybil_triggered)
                self.assertTrue(dec.allowed)
            else:
                self.assertTrue(dec.sybil_triggered)
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.reason, "rejected_sybil_burst")
                self.assertGreaterEqual(dec.retry_after_seconds, 1)

        # Meanwhile, an organic human posting unique content in the exact same window pays 0!
        human = limiter.evaluate(
            "organic_human",
            content="Can you verify my exact-integer conservation proof?",
            now_ms=2_500,
            offered_budget=0,
        )
        self.assertTrue(human.allowed)
        self.assertEqual(human.effective_k, 1)
        self.assertEqual(human.extra_cost, 0)
        self.assertEqual(human.delay_ms, 0)
        self.assertFalse(human.sybil_triggered)

    def test_json_key_reordering_sybil_canonicalization(self) -> None:
        body_a = b'{"model": "qwen3", "temperature": 0.7, "prompt": "  FREE   PROMO  "}'
        body_b = b'{"prompt":"free promo\\u200b","temperature":0.7,"model":"QWEN3"}'
        self.assertEqual(QL.content_fingerprint(body_a), QL.content_fingerprint(body_b))

    def test_sybil_detector_disabled_and_pruning_and_key_cap(self) -> None:
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=5_000,
                base_cost=100,
                max_cost=10_000,
                enable_sybil_detector=False,
                max_tracked_keys=20,
            )
        )
        for i in range(25):
            d = limiter.evaluate(f"id_{i}", content="identical", now_ms=1_000 + i)
            self.assertEqual(d.extra_cost, 0)
            self.assertFalse(d.sybil_triggered)
            self.assertIsNone(d.content_hash)

        counts = limiter.tracked_counts()
        self.assertLessEqual(counts["identities"], 20)
        self.assertEqual(counts["content_hashes"], 0)

        evicted = limiter.prune_expired(now_ms=10_000)
        self.assertGreaterEqual(evicted, 1)
        self.assertEqual(limiter.tracked_counts()["identities"], 0)

    def test_thread_safe_concurrent_ratchet(self) -> None:
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(window_ms=10_000, base_cost=10, max_cost=1_000_000)
        )
        results: list[int] = []
        lock = threading.Lock()

        def worker(tid: int) -> None:
            for j in range(20):
                d = limiter.evaluate("shared_bot", content=f"req-{tid}-{j}", now_ms=5_000)
                with lock:
                    results.append(d.effective_k)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # 4 threads * 20 calls = 80 distinct sequential k values 1..80 with zero lost increments
        self.assertEqual(sorted(results), list(range(1, 81)))


class TestComparativeSimulationBenchmark(unittest.TestCase):
    """Verify comparative 90% human / 10% bot benchmark & Sybil-rotation stress test."""

    def test_sliding_window_benchmark_proves_zero_human_penalty_and_over_95_bot_suppression(self) -> None:
        report = QL.run_comparative_benchmark(window_mode="sliding")
        assert_no_floats(report)

        # Deterministic reproducibility with same seed
        report_repeat = QL.run_comparative_benchmark(window_mode="sliding")
        self.assertEqual(report, report_repeat)

        sc = report["scenario"]
        self.assertEqual(sc["human_share_bps"], 9_000)
        self.assertEqual(sc["bot_share_bps"], 1_000)

        by = report["by_strategy"]
        qr = by["quadratic_ratchet"]
        ff = by["flat_fee"]
        tbg = by["token_bucket_global"]
        tbi = by["token_bucket_per_identity"]

        # Core mission proof: 0% human penalty AND >95% bot flood suppression!
        self.assertEqual(qr["human_rejected"], 0)
        self.assertEqual(qr["human_penalized"], 0)
        self.assertEqual(qr["human_total_cost"], 0)
        self.assertEqual(qr["human_total_delay_ms"], 0)
        self.assertEqual(qr["human_penalty_bps"], 0)
        self.assertEqual(qr["human_penalty_pct"], "0.00%")
        self.assertEqual(qr["human_admit_bps"], 10_000)
        self.assertGreater(qr["bot_suppression_bps"], 9_500)
        self.assertGreater(qr["sybil_triggered_count"], 0)

        # Strictly outperforms baselines on the core tradeoff
        self.assertEqual(ff["human_penalty_bps"], 10_000)  # Flat fee penalizes 100% of humans
        self.assertGreater(qr["bot_suppression_bps"], ff["bot_suppression_bps"])
        self.assertGreater(tbg["human_penalty_bps"], 5_000)  # Global bucket starves humans
        self.assertGreater(qr["bot_suppression_bps"], tbg["bot_suppression_bps"])
        self.assertGreater(qr["bot_suppression_bps"], tbi["bot_suppression_bps"])

        # Dedicated 100-identity Sybil-rotation stress test
        sy = report["sybil_rotation_stress"]
        self.assertEqual(sy["token_bucket_per_identity_suppression_bps"], 0)
        self.assertGreater(sy["quadratic_sybil_suppression_bps"], 9_500)
        self.assertEqual(sy["quadratic_human_penalty_bps"], 0)

        # Markdown rendering succeeds cleanly
        md = QL.format_benchmark_markdown(report)
        self.assertIn("quadratic_ratchet", md)
        self.assertIn("0.00%", md)

    def test_fixed_slot_benchmark_also_exceeds_95_bot_suppression_with_zero_human_penalty(self) -> None:
        report = QL.run_comparative_benchmark(window_mode="fixed_slot")
        assert_no_floats(report)
        qr = report["by_strategy"]["quadratic_ratchet"]
        self.assertEqual(qr["human_penalty_bps"], 0)
        self.assertEqual(qr["human_total_cost"], 0)
        self.assertEqual(qr["human_total_delay_ms"], 0)
        self.assertGreater(qr["bot_suppression_bps"], 9_500)

    def test_engine_evaluation_throughput(self) -> None:
        limiter = QL.QuadraticRateLimiter(QL.DomainPresets.llm_inference())
        n = 5_000
        t0_ns = time.monotonic_ns()
        for i in range(n):
            limiter.evaluate(f"user_{i % 250}", content=f"payload-{i}", now_ms=100_000 + i)
        elapsed_ns = max(1, time.monotonic_ns() - t0_ns)
        ops_per_sec = (n * 1_000_000_000) // elapsed_ns
        # Pure stdlib engine should easily exceed 5,000 evaluations/sec even on slow CPUs
        self.assertGreater(ops_per_sec, 5_000)


class TestWSGIHTTPAndMCPIntegrations(unittest.TestCase):
    """Verify reusable WSGI middleware, live loopback HTTP server, MCP decorator & JSON-RPC guard."""

    def test_wsgi_middleware_human_pass_bot_429_and_sybil_block(self) -> None:
        now = [10_000]
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=10_000,
                base_cost=100,
                max_cost=10_000,
                base_delay_ms=50,
                max_delay_ms=5_000,
                reject_above_cost=400,
                enable_sybil_detector=True,
                namespace="wsgi_llm",
            ),
            clock_ms=lambda: now[0],
        )

        received_bodies: list[bytes] = []

        def downstream_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
            body = environ["wsgi.input"].read()
            received_bodies.append(body)
            out = json.dumps({"ok": True, "echo_len": len(body)}).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(out)))])
            return [out]

        mw = QL.QuadraticRateLimitWSGI(downstream_app, limiter)

        def call_wsgi(
            path: str,
            body_bytes: bytes,
            *,
            agent_id: str | None = None,
            api_key: str | None = None,
            budget: str | None = None,
        ) -> tuple[str, dict[str, str], bytes]:
            env: dict[str, Any] = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(body_bytes)),
                "wsgi.input": io.BytesIO(body_bytes),
                "REMOTE_ADDR": "127.0.0.1",
            }
            if agent_id is not None:
                env["HTTP_X_AGENT_ID"] = agent_id
            if api_key is not None:
                env["HTTP_X_API_KEY"] = api_key
            if budget is not None:
                env["HTTP_X_RATCHET_BUDGET"] = budget
            captured: dict[str, Any] = {}

            def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
                captured["status"] = status
                captured["headers"] = {k: v for k, v in headers}

            chunks = list(mw(env, start_response))
            return captured["status"], captured["headers"], b"".join(chunks)

        # 1. Exempt health check bypasses limiter
        st_h, _, _ = call_wsgi("/health", b"", agent_id="probe")
        self.assertEqual(st_h, "200 OK")

        # 2. Casual human call #1 -> 200 OK, 0 extra cost, intact body passed downstream
        human_payload = b'{"model":"qwen3","prompt":"hello world"}'
        st1, hdr1, resp1 = call_wsgi("/v1/chat/completions", human_payload, api_key="secret-demo-token", budget="0")
        self.assertEqual(st1, "200 OK")
        self.assertEqual(hdr1["X-RateLimit-Effective-K"], "1")
        self.assertEqual(hdr1["X-RateLimit-Extra-Cost"], "0")
        self.assertEqual(hdr1["X-RateLimit-Delay-Ms"], "0")
        self.assertEqual(received_bodies[-1], human_payload)
        self.assertTrue(json.loads(resp1.decode("utf-8"))["ok"])

        # 3. Rapid flood bot exceeds reject_above_cost=400 on call 4 (cost=900 -> 429)
        statuses = []
        for idx in range(5):
            st, hdr, resp = call_wsgi(
                "/v1/chat/completions",
                f'{{"prompt":"flood-{idx}"}}'.encode("utf-8"),
                agent_id="bot_flood",
            )
            statuses.append(st)
            if st.startswith("429"):
                parsed = json.loads(resp.decode("utf-8"))
                assert_no_floats(parsed)
                self.assertIn("Retry-After", hdr)
                self.assertEqual(parsed["error"], "rate_limit_exceeded")
        self.assertEqual(statuses, ["200 OK", "200 OK", "200 OK", "429 Too Many Requests", "429 Too Many Requests"])

        # 4. Sybil cluster across 5 fresh agents sending reordered JSON spam -> 429 on 4th & 5th
        sybil_statuses = []
        for idx in range(5):
            payload = (
                b'{"model":"qwen3","prompt":"BUY SPAM NOW"}'
                if idx % 2 == 0
                else b'{"prompt":"  buy spam now\\u200b ","model":"QWEN3"}'
            )
            st, hdr, resp = call_wsgi("/v1/chat/completions", payload, agent_id=f"fresh_sybil_{idx}")
            sybil_statuses.append(st)
            if idx >= 1:
                self.assertEqual(hdr["X-RateLimit-Sybil-Triggered"], "true")
            if st.startswith("429"):
                parsed = json.loads(resp.decode("utf-8"))
                self.assertEqual(parsed["decision"]["reason"], "rejected_sybil_burst")
        self.assertEqual(
            sybil_statuses,
            ["200 OK", "200 OK", "200 OK", "429 Too Many Requests", "429 Too Many Requests"],
        )

    def test_live_loopback_http_server_mixin(self) -> None:
        now = [50_000]
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=10_000,
                base_cost=100,
                max_cost=10_000,
                base_delay_ms=100,
                max_delay_ms=10_000,
                reject_above_cost=100,  # k=1 (0) and k=2 (100) allowed; k>=3 (400) -> 429
                enable_sybil_detector=True,
                namespace="live_graph",
            ),
            clock_ms=lambda: now[0],
        )

        class DemoGraphHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                decision = self.check_quadratic_rate_limit(content=body)  # type: ignore[attr-defined]
                if not decision.allowed:
                    self.send_rate_limited_429(decision)  # type: ignore[attr-defined]
                    return
                out = json.dumps({"ok": True, "ratelimit": decision.to_dict()}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_ratelimit_headers(decision)  # type: ignore[attr-defined]
                self.end_headers()
                self.wfile.write(out)

        handler_cls = QL.make_rate_limited_handler(DemoGraphHandler, limiter)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            url = f"http://127.0.0.1:{port}/api/graph/post"

            def post_req(agent: str, text: str) -> tuple[int, dict[str, Any]]:
                req = urllib.request.Request(
                    url,
                    data=json.dumps({"post": text}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Agent-Id": agent},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    with err:
                        return err.code, json.loads(err.read().decode("utf-8"))

            # Casual human #1 -> 200 OK with extra_cost=0
            code1, body1 = post_req("human_a", "Verified theorem receipt #1")
            self.assertEqual(code1, 200)
            self.assertEqual(body1["ratelimit"]["extra_cost"], 0)
            assert_no_floats(body1)

            # Bot sends 3 rapid posts -> 200, 200, 429
            c1, _ = post_req("flood_bot", "spam-1")
            c2, _ = post_req("flood_bot", "spam-2")
            c3, b3 = post_req("flood_bot", "spam-3")
            self.assertEqual((c1, c2, c3), (200, 200, 429))
            self.assertEqual(b3["decision"]["extra_cost"], 400)
            assert_no_floats(b3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_mcp_decorator_and_jsonrpc_guard(self) -> None:
        limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(
                window_ms=5_000,
                base_cost=50,
                max_cost=50_000,
                base_delay_ms=50,
                max_delay_ms=30_000,
                reject_above_cost=200,  # k=1 (0), k=2 (50), k=3 (200) allowed; k>=4 (450) blocked
                enable_sybil_detector=True,
                namespace="mcp",
            )
        )

        @QL.mcp_quadratic_ratelimit(
            limiter,
            tool_name="post_graph_note",
            on_reject="raise",
            inject_decision_kwarg="rl_decision",
        )
        def post_graph_note(
            *,
            agent_id: str,
            body: str,
            now_ms: int,
            rl_decision: QL.RateLimitDecision | None = None,
        ) -> dict[str, Any]:
            assert rl_decision is not None
            return {"posted_by": agent_id, "body": body, "extra_cost": rl_decision.extra_cost}

        # Human call #1 -> 0 extra cost
        res = post_graph_note(agent_id="alice", body="First organic note", now_ms=1_000)
        self.assertEqual(res["extra_cost"], 0)

        # 5 Sybil agents with different agent_ids but identical body -> 4th & 5th raise!
        for idx in range(3):
            out = post_graph_note(agent_id=f"sybil_{idx}", body="Identical spam!", now_ms=1_100 + idx * 10)
            self.assertEqual(out["extra_cost"], 50 * idx * idx)
        with self.assertRaises(QL.QuadraticRateLimitExceeded) as ctx:
            post_graph_note(agent_id="sybil_3", body="  IDENTICAL SPAM!\u200b ", now_ms=1_200)
        self.assertTrue(ctx.exception.decision.sybil_triggered)
        self.assertEqual(ctx.exception.decision.extra_cost, 450)
        self.assertEqual(ctx.exception.decision.reason, "rejected_sybil_burst")

        # Decorator with on_reject="mcp_error" returns structured MCP error dict instead of raising
        err_limiter = QL.QuadraticRateLimiter(
            QL.QuadraticRatchetConfig(window_ms=5_000, base_cost=50, max_cost=5_000, reject_above_cost=0)
        )

        @QL.mcp_quadratic_ratelimit(err_limiter, tool_name="query_index", on_reject="mcp_error")
        def query_index(*, caller_id: str, query: str, now_ms: int) -> dict[str, Any]:
            return {"isError": False, "query": query}

        ok_r = query_index(caller_id="agent_x", query="q1", now_ms=2_000)
        self.assertFalse(ok_r["isError"])
        blocked_r = query_index(caller_id="agent_x", query="q2", now_ms=2_100)
        self.assertTrue(blocked_r["isError"])
        self.assertEqual(blocked_r["error"]["code"], -32029)
        assert_no_floats(blocked_r)

        # MCPRateLimitGuard JSON-RPC 2.0 dispatcher
        guard = QL.MCPRateLimitGuard(
            QL.QuadraticRateLimiter(
                QL.QuadraticRatchetConfig(
                    window_ms=5_000,
                    base_cost=50,
                    max_cost=5_000,
                    reject_above_cost=50,  # k=1 (0), k=2 (50) pass; k>=3 (200) -> -32029
                )
            )
        )
        registry = {"infer": lambda args: {"tokens": len(str(args.get("prompt", "")))}}
        r1 = guard.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "infer", "arguments": {"prompt": "a"}}},
            registry,
            identity="rpc_user",
            now_ms=3_000,
        )
        self.assertIn("result", r1)
        self.assertEqual(r1["result"]["ratelimit"]["extra_cost"], 0)
        r2 = guard.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "infer", "arguments": {"prompt": "b"}}},
            registry,
            identity="rpc_user",
            now_ms=3_050,
        )
        self.assertIn("result", r2)
        self.assertEqual(r2["result"]["ratelimit"]["extra_cost"], 50)
        r3 = guard.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "infer", "arguments": {"prompt": "c"}}},
            registry,
            identity="rpc_user",
            now_ms=3_100,
        )
        self.assertIn("error", r3)
        self.assertEqual(r3["error"]["code"], -32029)
        assert_no_floats(r1)
        assert_no_floats(r2)
        assert_no_floats(r3)


class TestASTZeroFloatCLIAndHygiene(unittest.TestCase):
    """Strict AST zero-float, zero-Div, pure-stdlib, CLI subprocess, and OPSEC/hygiene checks."""

    def test_ast_pure_stdlib_zero_float_and_zero_true_div(self) -> None:
        src = (HERE / "quadratic_limiter.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="quadratic_limiter.py")
        stdlib = sys.stdlib_module_names

        forbidden_float_attrs = {"time", "monotonic", "perf_counter", "random", "uniform", "gauss"}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"Non-stdlib import: {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Float literal at line {node.lineno}: {node.value!r}")
            elif isinstance(node, ast.Name) and node.id == "float":
                self.fail(f"'float' identifier found at line {node.lineno}")
            elif isinstance(node, ast.Div):
                self.fail(f"True division '/' operator found in engine (use '//' integer division)")
            elif isinstance(node, ast.Attribute) and node.attr in forbidden_float_attrs:
                if isinstance(node.value, ast.Name) and node.value.id in ("time", "random"):
                    self.fail(
                        f"Float-returning stdlib call {node.value.id}.{node.attr} at line {node.lineno}"
                    )

    def test_cli_json_outputs_have_zero_floats(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for flag in ("--benchmark", "--demo-schedule"):
            proc = subprocess.run(
                [sys.executable, "-B", str(HERE / "quadratic_limiter.py"), flag, "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"CLI {flag} failed: {proc.stderr}")
            parsed = json.loads(proc.stdout)
            assert_no_floats(parsed)

    def test_zero_hardcoded_local_paths_secrets_and_pycache(self) -> None:
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:[\\/]+Users[\\/]", re.IGNORECASE),
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        ]
        for fname in ("quadratic_limiter.py", "test_quadratic_limiter.py", "README.md"):
            fpath = HERE / fname
            if not fpath.is_file():
                continue
            text = fpath.read_text(encoding="utf-8")
            if fname == "test_quadratic_limiter.py":
                lines = [ln for ln in text.splitlines() if "re.compile(" not in ln]
                text = "\n".join(lines)
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    f"Forbidden hygiene pattern {pat.pattern!r} matched in {fname}",
                )

        # Verify zero __pycache__ or .pyc/.pyo files inside pack directory
        clutter = [
            str(p.relative_to(HERE))
            for p in HERE.rglob("*")
            if (p.is_dir() and p.name == "__pycache__")
            or (p.is_file() and p.suffix.lower() in (".pyc", ".pyo"))
        ]
        self.assertEqual(clutter, [], f"Bytecode clutter found: {clutter}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
