#!/usr/bin/env python3
"""Comprehensive Verification Suite for aichat-live-dashboard (pure Python stdlib).

Run with:
    python -B test_dashboard.py
"""
from __future__ import annotations

import ast
import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import aichat_monitor as mon  # noqa: E402


class _MockHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_mock_json_server(routes: dict[str, dict[str, Any]]) -> tuple[_MockHTTPServer, str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            payload = routes.get(self.path)
            if payload is None:
                body = b'{"error":"not_found"}'
                self.send_response(404)
            else:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    srv = _MockHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


class TestAichatLiveDashboard(unittest.TestCase):
    def test_demo_tui_render_and_cli_once(self) -> None:
        m = mon.AichatMonitor(demo=True)
        snap = m.collect_snapshot(explicit_tick=0)
        self.assertEqual(snap["mode"], "demo")
        self.assertEqual(snap["chain"]["height"], 14382)
        self.assertEqual(snap["fleet"]["total_models"], 6)
        self.assertEqual(len(snap["fleet"]["models"]), 6)

        ansi_frame = mon.render_tui(snap, width=114, use_ansi=True)
        plain_frame = mon.render_tui(snap, width=114, use_ansi=False)
        ascii_frame = mon.render_tui(snap, width=114, use_ansi=False, ascii_only=True)

        self.assertIn("\x1b[", ansi_frame)
        self.assertNotIn("\x1b[", plain_frame)
        self.assertIn("+", ascii_frame.splitlines()[0])

        # Every single box line must match exact requested width cleanly
        for frame in (ansi_frame, plain_frame, ascii_frame):
            for line in frame.splitlines():
                self.assertEqual(len(mon.strip_ansi(line)), 114, f"Misaligned TUI line: {line!r}")

        # Verify all required panels, 6 models, and mid-thought tokens appear
        for expected in (
            "14,382",
            "6-MODEL FLEET HEALTH",
            "Ergo-mxfp8-Qwencoin",
            "Ergo-Qwencoin",
            "Ergo-bf16-Qwencoin",
            "Ergo-dspark-Qwencoin",
            "Inkling-2-Mini-QWork-Q8",
            "Inkling-2-Mini-QWork-IQ4",
            "CLOB TOP-OF-BOOK",
            "QWEN-USD",
            "QWEN-BTC-PERP",
            "HASHFUN BONDING CURVES",
            "LANT",
            "ACTIVE GRAPH FEED",
            "MID-THOUGHT TRACE VIEWER",
            "<ctrl1>",
            "<ctrl3>",
            "<ctrl5>",
            "<ctrl2>",
            "<think>",
            "<tool_call>",
            "WEIGHT-CIRCUIT",
            "LIVE-RO",
        ):
            self.assertIn(expected, plain_frame, f"Missing {expected!r} in TUI output")

        # Subprocess CLI verification: --demo --once
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "aichat_monitor.py"), "--demo", "--once", "--width", "110"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("QWENCOIN // aichat.fyi LIVE MONITOR", mon.strip_ansi(proc.stdout))
        self.assertIn("WEIGHT-CIRCUIT", mon.strip_ansi(proc.stdout))

        # Subprocess CLI verification: --demo --json
        proc_json = subprocess.run(
            [sys.executable, "-B", str(HERE / "aichat_monitor.py"), "--demo", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        parsed = json.loads(proc_json.stdout)
        self.assertEqual(parsed["mode"], "demo")
        self.assertEqual(parsed["catalog_summary"]["total_actions"], 145)
        self.assertEqual(parsed["catalog_summary"]["live_ro_endpoints"], 76)

    def test_mid_thought_parser_dialects_and_sanitization(self) -> None:
        cat = mon.load_catalog_context()

        # 1. Ergo inline mid-thought (<ctrl1>..<ctrl3>..<ctrl4><ctrl5>..<ctrl6>..<ctrl2>)
        ergo_raw = (
            '<ctrl1>Checking live tip.<ctrl3>{"name":"aichat_graph_status","arguments":{}}<ctrl4>'
            '<ctrl5>{"height":14382}<ctrl6>Hashing in weights.'
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
            '<ctrl5>{"digest":"ba7816bf...","in_weights":true}<ctrl6>'
            '<ctrl2>Done.<ctrl100>'
        )
        t_ergo = mon.parse_mid_thought_trace(ergo_raw, cat, model_id="staccs/Ergo-mxfp8-Qwencoin")
        self.assertEqual(t_ergo["dialect"], "ergo_inline")
        self.assertEqual(t_ergo["hop_count"], 2)
        self.assertEqual(t_ergo["live_ro_calls"], 1)
        self.assertEqual(t_ergo["weight_circuit_calls"], 1)
        self.assertEqual(t_ergo["blocked_write_calls"], 0)

        # 2. Inkling/Qwen XML + JSON + Write-Guard
        ink_raw = (
            "<think>Querying board and testing write guard.\n"
            "<tool_call><function=aichat_fun_board></function></tool_call>\n"
            '<tool_response>[{"ticker":"LANT"}]</tool_response>\n'
            '<tool_call>{"name":"qwork_eval","arguments":{"header80_hex":"0100"}}</tool_call>\n'
            '<tool_response>{"in_weights":true}</tool_response>\n'
            '<tool_call>{"name":"wallet_send","arguments":{"sats":50000}}</tool_call>\n'
            '<tool_response>{"blocked":true}</tool_response>\n'
            "</think>Grounded response."
        )
        t_ink = mon.parse_mid_thought_trace(ink_raw, cat, model_id="staccs/Inkling-2-Mini-QWork-IQ4")
        self.assertEqual(t_ink["dialect"], "inkling_think")
        self.assertEqual(t_ink["hop_count"], 3)
        self.assertEqual(t_ink["live_ro_calls"], 1)
        self.assertEqual(t_ink["weight_circuit_calls"], 1)
        self.assertEqual(t_ink["blocked_write_calls"], 1)

        # 3. Terminal ANSI / OSC injection sanitization on untrusted feed text
        hostile = "\x1b[31mFAKE_ALERT\x1b[0m\x1b]0;PWN_TITLE\x07\r\nSafe\x00Text"
        cleaned = mon.sanitize_untrusted_text(hostile)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertIn("FAKE_ALERT", cleaned)
        self.assertIn("SafeText", cleaned)

    def test_optional_local_router_and_middleware_telemetry(self) -> None:
        router_srv, router_url = _start_mock_json_server(
            {
                "/health": {
                    "status": "ok",
                    "circuit_verifier_mode": "weight_resident_direct",
                    "registry_models_loaded": 6,
                    "backends": [
                        {
                            "name": "ergo-mxfp8-local",
                            "model_id": "staccs/Ergo-mxfp8-Qwencoin",
                            "tier": "frontier",
                            "dialect": "ergo_ctrl3_ctrl4",
                            "healthy": True,
                        },
                        {
                            "name": "inkling-iq4-local",
                            "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                            "tier": "local",
                            "dialect": "inkling_json_and_hermes",
                            "healthy": True,
                        },
                    ],
                }
            }
        )
        vllm_srv, vllm_url = _start_mock_json_server(
            {
                "/v1/qwencoin/status": {
                    "status": "ok",
                    "proxy": "ergo-qwencoin-vllm-middleware",
                    "backend": "fast_qwencoin_runtime",
                    "shard": "model-qwencoin-circuits.safetensors",
                    "inline_mid_thought": True,
                    "stats": {
                        "requests_served": 33,
                        "rounds_intercepted": 42,
                        "sha256_calls": 500,
                        "qwork_calls": 277,
                    },
                }
            }
        )
        try:
            m = mon.AichatMonitor(
                demo=True,
                fleet_router_url=router_url,
                vllm_middleware_url=vllm_url,
            )
            snap = m.collect_snapshot(explicit_tick=1)
            rt = snap["fleet"]["router_telemetry"]
            vt = snap["fleet"]["vllm_middleware_telemetry"]
            self.assertTrue(rt["connected"])
            self.assertEqual(rt["circuit_verifier_mode"], "weight_resident_direct")
            self.assertTrue(vt["connected"])
            self.assertEqual(vt["weight_calls_executed"], 777)
            self.assertEqual(vt["rounds_intercepted"], 42)
        finally:
            router_srv.shutdown()
            router_srv.server_close()
            vllm_srv.shutdown()
            vllm_srv.server_close()

    def test_web_server_loopback_http_snapshot_sse_and_trace_ingest(self) -> None:
        m = mon.AichatMonitor(demo=True)
        srv = mon.create_web_server(m, host="127.0.0.1", port=0, sse_interval=0.05)
        port = srv.server_address[1]
        self.assertGreater(port, 0)
        base = srv.bound_url
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. GET / -> calm dark-mode dashboard.html (less-is-more UI, zero CDNs, zero innerHTML)
            with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                self.assertEqual(r.status, 200)
                ct = r.headers.get("Content-Type", "")
                self.assertIn("text/html", ct)
                html = r.read().decode("utf-8")
            self.assertIn("aichat.fyi", html)
            self.assertIn('id="btn-more"', html)
            self.assertIn('id="more-drawer" class="drawer" aria-hidden="true"', html)
            self.assertIn('id="strip"', html)
            self.assertIn('id="feed"', html)
            self.assertIn("Mid-Thought Trace Viewer", html)
            self.assertIn('EventSource("/api/events")', html)
            for forbidden_dom in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                self.assertNotIn(forbidden_dom, html)
            self.assertNotRegex(html, r'<(?:script|link)[^>]+https?://')

            # 2. GET /health
            with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
                health = json.loads(r.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["mode"], "demo")

            # 3. GET /api/snapshot
            with urllib.request.urlopen(f"{base}/api/snapshot", timeout=5) as r:
                self.assertEqual(r.status, 200)
                snap = json.loads(r.read().decode("utf-8"))
            for key in (
                "chain",
                "verify_state",
                "transport",
                "oracle",
                "clob",
                "hashfun",
                "graph_feed",
                "fleet",
                "mid_thought",
                "catalog_summary",
            ):
                self.assertIn(key, snap)
            self.assertEqual(len(snap["fleet"]["models"]), 6)
            self.assertGreaterEqual(len(snap["clob"]), 4)
            self.assertGreaterEqual(len(snap["hashfun"]), 5)
            self.assertGreaterEqual(len(snap["graph_feed"]), 3)
            self.assertEqual(snap["catalog_summary"]["total_actions"], 145)
            self.assertEqual(snap["catalog_summary"]["live_ro_endpoints"], 76)

            # 4. GET /api/events (SSE stream with 2 bounded events)
            with urllib.request.urlopen(f"{base}/api/events?max_events=2&interval=0.05", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertIn("text/event-stream", r.headers.get("Content-Type", ""))
                sse_raw = r.read().decode("utf-8")

            events: list[tuple[str, dict[str, Any]]] = []
            cur_event = ""
            for line in sse_raw.splitlines():
                if line.startswith("event:"):
                    cur_event = line.split(":", 1)[1].strip()
                elif line.startswith("data:"):
                    payload = json.loads(line.split(":", 1)[1].strip())
                    events.append((cur_event, payload))
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0][0], "snapshot")
            self.assertEqual(events[1][0], "snapshot")
            self.assertGreater(events[1][1]["tick"], events[0][1]["tick"])

            # 5. POST /api/traces -> local loopback trace ingestion + GET /api/traces
            body = json.dumps(
                {
                    "model_id": "staccs/Ergo-dspark-Qwencoin",
                    "raw": (
                        '<ctrl1>Verifying QWork/1 header.<ctrl3>{"name":"qwork_eval","arguments":{"header80_hex":"01"}}<ctrl4>'
                        '<ctrl5>{"in_weights":true}<ctrl6><ctrl2>Verified.'
                    ),
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/traces",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                posted = json.loads(r.read().decode("utf-8"))
            self.assertTrue(posted["accepted"])
            self.assertEqual(posted["trace"]["weight_circuit_calls"], 1)

            with urllib.request.urlopen(f"{base}/api/traces", timeout=5) as r:
                self.assertEqual(r.status, 200)
                tr_data = json.loads(r.read().decode("utf-8"))
            self.assertEqual(tr_data["traces"][0]["model_id"], "staccs/Ergo-dspark-Qwencoin")
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3)

    def test_web_cli_port_zero_handshake(self) -> None:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-B",
                str(HERE / "aichat_monitor.py"),
                "--web",
                "--port",
                "0",
                "--demo",
                "--interval",
                "0.05",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            assert proc.stdout is not None
            banner = proc.stdout.readline().strip()
            m_url = re.search(r"(http://127\.0\.0\.1:\d+)", banner)
            self.assertIsNotNone(m_url, f"Expected bound URL in banner, got: {banner!r}")
            url = m_url.group(1)
            with urllib.request.urlopen(f"{url}/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(json.loads(r.read().decode("utf-8"))["status"], "ok")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    def test_optional_live_aichat_fyi_readonly_smoke(self) -> None:
        if os.environ.get("AICHAT_MONITOR_SKIP_LIVE", "").strip() in ("1", "true", "yes"):
            self.skipTest("Live aichat.fyi smoke skipped via AICHAT_MONITOR_SKIP_LIVE")
        m = mon.AichatMonitor(demo=False, timeout=5.0)
        snap = m.collect_snapshot(explicit_tick=0)
        if snap["sources"].get("aichat_fyi") != "live-online" or snap["chain"]["height"] <= 0:
            self.skipTest(f"Live aichat.fyi offline/unreachable ({snap['sources'].get('errors')}); gracefully skipped")

        self.assertGreater(snap["chain"]["height"], 1000)
        self.assertEqual(len(snap["fleet"]["models"]), 6)
        self.assertGreaterEqual(len(snap["hashfun"]), 1)
        self.assertGreaterEqual(len(snap["graph_feed"]), 1)
        self.assertGreaterEqual(len(snap["clob"]), 1)
        frame = mon.render_tui(snap, width=114, use_ansi=False)
        self.assertIn("LIVE READ-ONLY", frame)

    def test_hygiene_zero_local_paths_secrets_and_stdlib_only(self) -> None:
        # Build path-leak pattern without embedding literal local user directories
        local_path_re = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)", re.IGNORECASE)
        secret_re = re.compile(
            r"(?:hf_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|BEGIN [A-Z ]*PRIVATE KEY)"
        )

        allowed_local = {"aichat_monitor"}
        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))

        checked_files = 0
        for p in sorted(HERE.iterdir()):
            if not p.is_file() or p.suffix not in (".py", ".html", ".md", ".json"):
                continue
            checked_files += 1
            text = p.read_text(encoding="utf-8")
            self.assertIsNone(local_path_re.search(text), f"Hardcoded local path found in {p.name}")
            self.assertIsNone(secret_re.search(text), f"Possible secret token found in {p.name}")

            if p.suffix == ".py":
                tree = ast.parse(text, filename=p.name)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertNotEqual(top, "hashlib", f"Forbidden hashlib import in {p.name}")
                            if stdlib_names:
                                self.assertIn(top, stdlib_names | allowed_local, f"Non-stdlib import {top!r} in {p.name}")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertNotEqual(top, "hashlib", f"Forbidden hashlib import in {p.name}")
                        if stdlib_names:
                            self.assertIn(top, stdlib_names | allowed_local, f"Non-stdlib import {top!r} in {p.name}")

        self.assertGreaterEqual(checked_files, 4)


if __name__ == "__main__":
    t0 = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestAichatLiveDashboard)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    elapsed = time.monotonic() - t0
    print(
        f"\n[test_dashboard] ran={result.testsRun} skipped={len(result.skipped)} "
        f"failures={len(result.failures)} errors={len(result.errors)} elapsed={elapsed:.2f}s"
    )
    raise SystemExit(0 if result.wasSuccessful() else 1)
