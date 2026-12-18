#!/usr/bin/env python3
"""Unit tests for the strict Qwencoin-family-only local Goose/Swarm fleet policy.

Safe to run alongside live coordinator daemons (binds ONLY ephemeral port 0 sockets
and never touches ports 19400-19410 or kills any running processes).
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import fun_dual_miner as fun_miner  # noqa: E402
import idle_rocm_miner as idle_miner  # noqa: E402
import keep_staccs_fleet_alive as keeper  # noqa: E402
import p4i_fleet_worker as p4i  # noqa: E402
import qwen_goose_router as router  # noqa: E402
import qwencoin_thought_engine as thought_eng  # noqa: E402
import staccs_self_awareness as awareness  # noqa: E402
import swarm_topology_classifier as topo_cls  # noqa: E402


class _MockModelServer:
    """Ephemeral OpenAI/Ollama-compatible mock server bound to 127.0.0.1:0."""

    def __init__(
        self,
        models_payload: dict[str, Any],
        *,
        require_auth: bool = False,
        reply_text: str = "ok-qwencoin",
        reasoning_text: str = "",
        delay_s: float = 0.0,
        stream_delay_s: float = 0.0,
        ctx_overflow_max_msgs: int = 0,
        scripted_replies: list[tuple[str, str]] | None = None,
        scripted_stream_tokens: list[list[tuple[str, str]]] | None = None,
    ) -> None:
        self.models_payload = models_payload
        self.require_auth = require_auth
        self.reply_text = reply_text
        self.reasoning_text = reasoning_text
        self.delay_s = delay_s
        self.stream_delay_s = stream_delay_s
        self.ctx_overflow_max_msgs = ctx_overflow_max_msgs
        self.scripted_replies = list(scripted_replies) if scripted_replies else []
        self.scripted_stream_tokens = list(scripted_stream_tokens) if scripted_stream_tokens else []
        self._reply_idx = 0
        self.last_chat_req: dict[str, Any] | None = None
        self.chat_reqs: list[dict[str, Any]] = []
        parent = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path.split("?")[0] == "/v1/models":
                    if parent.require_auth and self.headers.get("Authorization") != "Bearer local":
                        self.send_response(401)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    raw = json.dumps(parent.models_payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n > 0 else b"{}"
                req = json.loads(body.decode("utf-8"))
                parent.last_chat_req = req
                parent.chat_reqs.append(req)
                model_id = str(req.get("model") or "inkling-iq4")
                msgs = req.get("messages") or []
                if parent.ctx_overflow_max_msgs > 0 and len(msgs) > parent.ctx_overflow_max_msgs:
                    err = json.dumps({
                        "error": {
                            "code": 400,
                            "message": "request (34582 tokens) exceeds the available context size (32768 tokens), try increasing it",
                            "type": "exceed_context_size_error",
                        }
                    }).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                if req.get("stream") and parent.scripted_stream_tokens:
                    tok_seq = parent.scripted_stream_tokens[min(parent._reply_idx, len(parent.scripted_stream_tokens) - 1)]
                    parent._reply_idx += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for t_rc, t_cc in tok_seq:
                        dl: dict[str, Any] = {}
                        if t_rc:
                            dl["reasoning_content"] = t_rc
                        if t_cc:
                            dl["content"] = t_cc
                        ch = {
                            "id": "chatcmpl-test",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": model_id,
                            "choices": [{"index": 0, "delta": dl, "finish_reason": None}],
                        }
                        self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    chunk_done = {
                        "id": "chatcmpl-test",
                        "object": "chat.completion.chunk",
                        "created": 1700000000,
                        "model": model_id,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                    self.wfile.write(f"data: {json.dumps(chunk_done)}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if parent.scripted_replies:
                    cur_rc, cur_cc = parent.scripted_replies[min(parent._reply_idx, len(parent.scripted_replies) - 1)]
                    parent._reply_idx += 1
                else:
                    cur_rc, cur_cc = parent.reasoning_text, parent.reply_text
                if req.get("stream"):
                    chunks: list[dict[str, Any]] = []
                    if cur_rc:
                        chunks.append({
                            "id": "chatcmpl-test",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": model_id,
                            "choices": [{"index": 0, "delta": {"reasoning_content": cur_rc}, "finish_reason": None}],
                        })
                    if cur_cc or not cur_rc:
                        chunks.append({
                            "id": "chatcmpl-test",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": model_id,
                            "choices": [{"index": 0, "delta": {"content": cur_cc}, "finish_reason": None}],
                        })
                    chunk_done = {
                        "id": "chatcmpl-test",
                        "object": "chat.completion.chunk",
                        "created": 1700000000,
                        "model": model_id,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if parent.stream_delay_s > 0:
                        time.sleep(parent.stream_delay_s)
                    for ch in chunks:
                        self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    self.wfile.write(f"data: {json.dumps(chunk_done)}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                msg_out: dict[str, Any] = {"role": "assistant", "content": cur_cc}
                if cur_rc:
                    msg_out["reasoning_content"] = cur_rc
                out = {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": model_id,
                    "choices": [{"index": 0, "message": msg_out, "finish_reason": "stop"}],
                }
                raw = json.dumps(out).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = int(self.srv.server_address[1])
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self) -> _MockModelServer:
        self.th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class _FakeErgo:
    ready = True
    backend = "hip"
    error = ""
    audit = {"model": "staccs/Ergo-dspark-Qwencoin", "backend": "hip", "tensors": 62, "circuits_present": True}

    def __init__(self) -> None:
        self.probes: list[str] = []

    def probe(self, prompt: str) -> dict[str, Any]:
        self.probes.append(prompt)
        return {
            "ok": True,
            "model": "staccs/Ergo-dspark-Qwencoin",
            "backend": "hip",
            "prompt": prompt,
            "sha256": "e1" * 32,
            "elapsed_ms": 1.2,
            "tensors_touched": 62,
        }


class _FakeCircuits:
    def sha256_bytes(self, data: bytes) -> dict[str, Any]:
        return {"ok": True, "digest": "0" * 64, "elapsed_ms": 0.1}

    def qwork_eval(self, hdr: str) -> dict[str, Any]:
        return {"ok": True, "powhash": "0" * 64, "header80_hex": "0" * 160, "elapsed_ms": 0.1}


def _make_test_router_state(
    backends: list[dict[str, Any]],
    *,
    request_log_path: Path | None = None,
    ram_free_gib: float = 36.0,
    p4i_busy: bool = False,
    thought_engine: Any = None,
) -> router.AutoRouterState:
    """Create an isolated AutoRouterState without touching GPU/disk or scanning live ports."""
    st = object.__new__(router.AutoRouterState)
    st.ergo = _FakeErgo()
    st.circuits = _FakeCircuits()
    st.circuits_info = {"ready": True, "sha256_tensors": 164, "qwork_tensors": 72, "zero_hashlib": True}
    st.thought_engine = (
        thought_engine
        if thought_engine is not None
        else thought_eng.QwencoinThoughtEngine(circuits=st.circuits, ergo_callback=st.ergo.probe)
    )
    st._thought_summary_cache = (0.0, {})
    st._skip_node_probes = True
    st.hf_catalog = {"models": [], "spaces": [], "datasets": [], "collections": []}
    st.awareness_prompt = awareness.build_self_awareness_prompt(st.hf_catalog)
    st.lock = threading.Lock()
    st.backends = list(backends)
    st.inflight = {b["port"]: 0 for b in backends}
    st.active_reqs = {}
    st._req_seq = 0
    st.prefix_port = {}
    st.heavy_kv_ports = {}
    st.cold_prefill_sem = threading.Semaphore(1)
    st.recent_reqs = []
    st.request_log_path = request_log_path
    st._ram_free_override = ram_free_gib
    st._p4i_busy_override = p4i_busy
    st.total_requests = 0
    st.total_circuit_runs = 0
    st.stop_event = threading.Event()
    st.write_status = lambda: None  # type: ignore[method-assign]
    st.refresh_backends = lambda: [b for b in st.backends if router.is_qwencoin_family_model(str(b.get("model") or ""))]  # type: ignore[method-assign]
    return st


class TestQwencoinOnlyFilter(unittest.TestCase):
    def test_is_qwencoin_family_model_allows_verified_tokens_case_insensitive(self) -> None:
        allowed = [
            "inkling-iq4",
            "inkling-2-mini-qwork-iq4",
            "Inkling-2-Mini-IQ4_NL",
            "qwen3-4b-qwencoin",
            "qwen3.5-9b-qwencoin",
            "Qwen3-Coder-30B-A3B-Instruct-Qwencoin",
            "Qwen3.6-35B-A3B-Qwencoin",
            "staccs/Ergo-dspark-Qwencoin",
            "ERGO-DSPARK-HIP",
            "qwork-verifier-v2",
            "QWORK-MINER",
        ]
        for mid in allowed:
            with self.subTest(model_id=mid):
                self.assertTrue(router.is_qwencoin_family_model(mid))

    def test_is_qwencoin_family_model_rejects_generic_models(self) -> None:
        rejected = [
            "llama3",
            "llama3:latest",
            "llama-3.1-8b-instruct",
            "mistral",
            "mistral-7b-instruct",
            "mixtral-8x7b",
            "qwen2.5-7b-instruct",
            "qwen3-4b-instruct",
            "deepseek-r1",
            "gemma2:9b",
            "phi3:mini",
            "gpt-4o",
            "local-model",
            "",
            "   ",
        ]
        for mid in rejected:
            with self.subTest(model_id=mid):
                self.assertFalse(router.is_qwencoin_family_model(mid))

    def test_probe_backend_rejects_non_qwencoin_servers(self) -> None:
        for payload in (
            {"data": [{"id": "llama3"}]},
            {"data": [{"id": "mistral"}]},
            {"data": [{"id": "qwen2.5-7b-instruct"}]},
            {"models": [{"name": "llama3:latest"}, {"name": "mistral:7b"}]},
            {"data": []},
        ):
            with _MockModelServer(payload) as srv:
                res = router.probe_backend(srv.port)
                self.assertIsNone(res, f"Expected None for generic payload {payload}, got {res}")

    def test_probe_backend_accepts_verified_qwencoin_family_servers(self) -> None:
        cases = [
            ({"data": [{"id": "inkling-iq4"}]}, "inkling-iq4"),
            ({"data": [{"id": "Inkling-2-Mini-QWork-IQ4"}]}, "Inkling-2-Mini-QWork-IQ4"),
            ({"data": [{"id": "qwen3-4b-qwencoin"}]}, "qwen3-4b-qwencoin"),
            ({"data": [{"id": "staccs/Ergo-dspark-Qwencoin"}]}, "staccs/Ergo-dspark-Qwencoin"),
            ({"models": [{"name": "QWork-Verifier-V2"}]}, "QWork-Verifier-V2"),
            # Multi-model server (e.g. Ollama): skips llama3 and selects ONLY the verified Qwencoin model
            ({"data": [{"id": "llama3"}, {"id": "staccs/qwen3.5-9b-qwencoin"}]}, "staccs/qwen3.5-9b-qwencoin"),
        ]
        for payload, expected_id in cases:
            with _MockModelServer(payload, require_auth=True) as srv:
                res = router.probe_backend(srv.port)
                self.assertIsNotNone(res)
                assert res is not None
                self.assertEqual(res["port"], srv.port)
                self.assertEqual(res["model"], expected_id)
                self.assertTrue(res["qwencoin_family"])

    def test_probe_backend_rejects_standard_ports_8080_8000_11434_when_generic(self) -> None:
        class _FakeResp:
            status = 200

            def __init__(self, body: dict[str, Any]) -> None:
                self._raw = json.dumps(body).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: Any) -> None:
                pass

        for port, generic_id in ((8080, "llama3"), (8000, "mistral-7b"), (11434, "qwen2.5:14b")):
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp({"data": [{"id": generic_id}]})):
                self.assertIsNone(router.probe_backend(port))

        with mock.patch("urllib.request.urlopen", return_value=_FakeResp({"data": [{"id": "qwen3-4b-qwencoin"}]})):
            ok_11434 = router.probe_backend(11434)
            self.assertIsNotNone(ok_11434)
            assert ok_11434 is not None
            self.assertEqual(ok_11434["farm"], "ollama")
            self.assertEqual(ok_11434["model"], "qwen3-4b-qwencoin")


class TestRouterContractAndHeaders(unittest.TestCase):
    def test_endpoints_advertise_swarm_autorouter_and_qwencoin_only_policy(self) -> None:
        with _MockModelServer({"data": [{"id": "inkling-iq4"}]}) as mock_bk:
            st = _make_test_router_state([
                {"port": mock_bk.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "Bearer local", "qwencoin_family": True},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "Bearer local", "qwencoin_family": True},
                {"port": 19404, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "Bearer local", "qwencoin_family": True},
            ])
            srv = ThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            port = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 1. GET /fleet
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/fleet", timeout=5) as r:
                    fleet = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(r.headers.get("X-Qwen-Router-Role"), "swarm-subagent-autorouter")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Policy"), "qwencoin-family-only")
                self.assertTrue(fleet["qwencoin_only_policy"])
                self.assertEqual(fleet["router_role"], "swarm-subagent-autorouter")
                self.assertEqual(fleet["router_policy"], "qwencoin-family-only")
                self.assertTrue(fleet["swarm"]["qwencoin_only_policy"])

                # 2. GET /swarm/roster
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/swarm/roster", timeout=5) as r:
                    roster = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(r.headers.get("X-Qwen-Router-Role"), "swarm-subagent-autorouter")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Policy"), "qwencoin-family-only")
                self.assertTrue(roster["qwencoin_only_policy"])
                self.assertEqual(roster["router_role"], "swarm-subagent-autorouter")
                self.assertEqual(roster["router_policy"], "qwencoin-family-only")

                # 3. GET /v1/models
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=5) as r:
                    models = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(r.headers.get("X-Qwen-Router-Role"), "swarm-subagent-autorouter")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Policy"), "qwencoin-family-only")
                self.assertEqual(models["router_role"], "swarm-subagent-autorouter")
                self.assertEqual(models["router_policy"], "qwencoin-family-only")
                self.assertTrue(models["qwencoin_only_policy"])
                ids = {m["id"] for m in models["data"]}
                self.assertIn("inkling-iq4", ids)
                self.assertIn("inkling-2-mini-qwork-iq4", ids)
                self.assertIn("qwen3-4b-qwencoin", ids)

                # 4. POST /v1/chat/completions (non-streaming) using inkling-2-mini-qwork-iq4 alias
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/chat/completions",
                    data=json.dumps({
                        "model": "inkling-2-mini-qwork-iq4",
                        "stream": False,
                        "messages": [{"role": "user", "content": "ping"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    body = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(r.headers.get("X-Qwen-Router-Role"), "swarm-subagent-autorouter")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Policy"), "qwencoin-family-only")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Model"), "inkling-iq4")
                self.assertEqual(body["choices"][0]["message"]["content"], "ok-qwencoin")

                # 5. POST /v1/chat/completions (streaming SSE)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "swarm-verifier",
                        "stream": True,
                        "messages": [{"role": "user", "content": "ping"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("X-Qwen-Router-Role"), "swarm-subagent-autorouter")
                self.assertEqual(resp.getheader("X-Qwen-Router-Policy"), "qwencoin-family-only")
                raw_sse = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertIn("ok-qwencoin", raw_sse)
                self.assertIn("[DONE]", raw_sse)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_pick_backend_defense_in_depth_never_routes_non_qwencoin(self) -> None:
        st = _make_test_router_state([
            {"port": 8080, "model": "llama3", "farm": "local-qwencoin", "auth": ""},
            {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "Bearer local"},
        ])
        bk, _ = st.pick_backend("llama3")
        self.assertEqual(bk["port"], 19403)
        self.assertEqual(bk["model"], "qwen3-4b-qwencoin")

        st_only_bad = _make_test_router_state([
            {"port": 8080, "model": "llama3", "farm": "local-qwencoin", "auth": ""},
            {"port": 11434, "model": "mistral", "farm": "ollama", "auth": ""},
        ])
        with self.assertRaises(RuntimeError):
            st_only_bad.pick_backend("qwen-auto", boot_wait_s=0.0)


class TestFleetKeeperAndAwareness(unittest.TestCase):
    def test_keeper_fleet_spec_q4_4b_and_qwencoin_only_guard(self) -> None:
        by_port = {spec[0]: spec for spec in keeper.FLEET_SPEC}
        # :19401 + :19402 = 2x Inkling IQ4
        self.assertIn("inkling", by_port[19401][1].lower())
        self.assertIn("inkling", by_port[19402][1].lower())
        # :19403 = quantized Q4_K_M Qwen3-4B (2.33 GiB, NOT 7.50 GiB BF16!)
        port3, alias3, gguf3, min_gib3, _, _, _ = by_port[19403]
        self.assertEqual(port3, 19403)
        self.assertEqual(alias3, "qwen3-4b-qwencoin")
        self.assertTrue(gguf3.endswith(r"quants\Qwen3-4B-Instruct-2507-Qwencoin-Q4_K_M.gguf"))
        self.assertNotIn("bf16", gguf3.lower())
        self.assertLessEqual(min_gib3, 2.3)
        self.assertTrue(keeper.file_is_ready(gguf3, min_gib3, settle_s=0.0))
        # :19404 = Qwen3.5-9B Q4_K_M ready on disk
        self.assertTrue(keeper.file_is_ready(by_port[19404][2], by_port[19404][3], settle_s=0.0))
        # :19405 + :19406 = hot-loadable Q4_K_M paths inside quants/
        self.assertTrue(by_port[19405][2].endswith(r"quants\Qwen3-Coder-30B-A3B-Instruct-Qwencoin-Q4_K_M.gguf"))
        self.assertTrue(by_port[19406][2].endswith(r"quants\Qwen3.6-35B-A3B-Qwencoin-Q4_K_M.gguf"))
        # Every spec entry passes Qwencoin-family-only guard
        for _, alias, gguf, *_ in keeper.FLEET_SPEC:
            self.assertTrue(keeper.is_qwencoin_family_spec(alias, gguf))
        # Generic models strictly refused
        self.assertFalse(keeper.is_qwencoin_family_spec("llama3", r"C:\models\llama3-8b.gguf"))
        self.assertFalse(keeper.is_qwencoin_family_spec("mistral", r"C:\models\mistral-7b.gguf"))
        self.assertIsNone(keeper.spawn_one(19409, "llama3", r"C:\models\llama3-8b.gguf", 4096, 0))

    def test_keeper_max_packing_fallback_19405_19406_and_headroom(self) -> None:
        self.assertEqual(keeper.MIN_HEADROOM_GIB, 16.0)
        self.assertEqual(keeper.FALLBACK_MIN_FREE_GIB, 38.0)
        by_port = {spec[0]: spec for spec in keeper.FLEET_SPEC}
        # Primary 30B/35B require >= 40 GiB free RAM (zero spawn/kill thrash!)
        self.assertEqual(by_port[19405][4], 40.0)
        self.assertEqual(by_port[19406][4], 40.0)

        # When heavy 30B/35B Q4_K_M files are absent:
        #   - free RAM >= 38 GiB -> packs :19405 inkling-iq4-zero-think (rbudget=0) & :19406 inkling-iq4 (rbudget=192)
        #   - free RAM <  38 GiB -> returns None to prevent RAM thrash and preserve >= 16 GiB headroom
        expected_fallback = {
            19405: ("inkling-iq4-zero-think", 0, "zero"),
            19406: ("inkling-iq4", 192, "thinking"),
        }
        for port, (exp_alias, exp_budget, exp_rating) in expected_fallback.items():
            with mock.patch.object(
                keeper,
                "file_is_ready",
                side_effect=lambda p, mg, settle_s=2.0: p == keeper.INKLING_GGUF,
            ):
                picked_ok = keeper.resolve_slot_spec(by_port[port], avail_gib=38.0, settle_s=0.0)
                self.assertIsNotNone(picked_ok)
                assert picked_ok is not None
                self.assertEqual(picked_ok[0], port)
                self.assertEqual(picked_ok[1], exp_alias)
                self.assertEqual(picked_ok[2], keeper.INKLING_GGUF)
                self.assertEqual(picked_ok[6], exp_budget)
                self.assertEqual(keeper.thinking_rating_for_budget(picked_ok[6]), exp_rating)

                picked_low = keeper.resolve_slot_spec(by_port[port], avail_gib=37.9, settle_s=0.0)
                self.assertIsNone(picked_low)

        # When primary Q4_K_M exists on disk and RAM >= 40 GiB -> prefers 30B Coder / 35B over fallback
        with mock.patch.object(keeper, "file_is_ready", return_value=True):
            c30 = keeper.resolve_slot_spec(by_port[19405], avail_gib=40.0, settle_s=0.0)
            self.assertIsNotNone(c30)
            assert c30 is not None
            self.assertEqual(c30[1], "qwen3-coder-30b-qwencoin")

            c35 = keeper.resolve_slot_spec(by_port[19406], avail_gib=40.0, settle_s=0.0)
            self.assertIsNotNone(c35)
            assert c35 is not None
            self.assertEqual(c35[1], "qwen3.6-35b-qwencoin")

    def test_keeper_spawn_flags_zero_think_and_no_reasoning_preserve(self) -> None:
        captured: list[list[str]] = []

        class _FakeProc:
            pid = 99999

            def poll(self) -> None:
                return None

        def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
            captured.append(list(cmd))
            return _FakeProc()

        with mock.patch.object(keeper.subprocess, "Popen", side_effect=_fake_popen), mock.patch.object(keeper, "healthy", return_value=True):
            keeper.spawn_one(19403, "qwen3-4b-qwencoin", keeper.QWEN3_4B_Q4, 32768, 0)
            keeper.spawn_one(19401, "inkling-iq4", keeper.INKLING_GGUF, 32768, 192)

        # Zero-think backend uses --reasoning off --reasoning-budget 0
        self.assertIn("--reasoning", captured[0])
        self.assertIn("off", captured[0])
        self.assertIn("--reasoning-budget", captured[0])
        self.assertEqual(captured[0][captured[0].index("--reasoning-budget") + 1], "0")
        # Thinking backend includes --no-reasoning-preserve
        self.assertIn("--reasoning", captured[1])
        self.assertIn("on", captured[1])
        self.assertIn("--no-reasoning-preserve", captured[1])

    def test_self_awareness_prompt_deterministic_and_mentions_policy_and_fleet(self) -> None:
        p1 = awareness.build_self_awareness_prompt()
        p2 = awareness.build_self_awareness_prompt()
        self.assertEqual(p1, p2)  # 100% KV-cache-safe deterministic prompt
        for needle in (
            "qwencoin-family-only",
            "qwencoin_only_policy",
            "swarm-subagent-autorouter",
            "Ergo-dspark-Qwencoin",
            "Inkling-2-Mini-QWork-IQ4",
            "Qwen3-4B-Qwencoin",
            "Qwen3.5-9B-Qwencoin",
            "236-tensor",
            "SHA-256",
            "QWork",
        ):
            self.assertIn(needle, p1)


class TestP4IFleetWorker(unittest.TestCase):
    def test_select_pair_handles_updated_aliases_and_rejects_generic_models(self) -> None:
        # 1. Two inkling-iq4 ports
        pair = p4i.select_pair_from_backends([
            {"port": 19401, "model": "inkling-iq4"},
            {"port": 19402, "model": "inkling-iq4"},
            {"port": 19403, "model": "qwen3-4b-qwencoin"},
            {"port": 19404, "model": "qwen3.5-9b-qwencoin"},
        ])
        self.assertIsNotNone(pair)
        assert pair is not None
        self.assertEqual((pair[0]["port"], pair[1]["port"], pair[2]), (19401, 19402, 4))

        # 2. Two inkling-2-mini-qwork-iq4 ports
        pair2 = p4i.select_pair_from_backends([
            {"port": 19401, "model": "inkling-2-mini-qwork-iq4"},
            {"port": 19402, "model": "inkling-2-mini-qwork-iq4"},
        ])
        self.assertIsNotNone(pair2)
        assert pair2 is not None
        self.assertEqual((pair2[0]["port"], pair2[1]["port"], pair2[2]), (19401, 19402, 2))

        # 3. Mixed rolling aliases (inkling-iq4 + inkling-2-mini-qwork-iq4)
        pair_mix = p4i.select_pair_from_backends([
            {"port": 19401, "model": "inkling-iq4"},
            {"port": 19402, "model": "inkling-2-mini-qwork-iq4"},
        ])
        self.assertIsNotNone(pair_mix)
        assert pair_mix is not None
        self.assertEqual((pair_mix[0]["port"], pair_mix[1]["port"], pair_mix[2]), (19401, 19402, 2))

        # 4. Never pair mixed thinking inkling-iq4 with zero-think inkling-iq4-zero-think!
        self.assertIsNone(p4i.select_pair_from_backends([
            {"port": 19401, "model": "inkling-iq4"},
            {"port": 19405, "model": "inkling-iq4-zero-think"},
        ]))
        pair_clean = p4i.select_pair_from_backends([
            {"port": 19401, "model": "inkling-iq4"},
            {"port": 19402, "model": "inkling-iq4"},
            {"port": 19403, "model": "qwen3-4b-qwencoin"},
            {"port": 19405, "model": "inkling-iq4-zero-think"},
        ])
        self.assertIsNotNone(pair_clean)
        assert pair_clean is not None
        self.assertEqual((pair_clean[0]["port"], pair_clean[1]["port"], pair_clean[2]), (19401, 19402, 4))

        # 5. Non-Qwencoin models strictly ignored even when duplicated
        self.assertIsNone(p4i.select_pair_from_backends([
            {"port": 8080, "model": "llama3"},
            {"port": 8081, "model": "llama3"},
            {"port": 11434, "model": "mistral"},
        ]))

    def _make_signed_ticket(self, *, max_sats: int, cap_sats: int = 500, spent_sats: int = 25) -> dict[str, Any]:
        sec, pid = p4i.qwg_win.keypair(b"unit-test-buyer-seed-qwencoin")
        t: dict[str, Any] = {
            "v": p4i.P4I_VERSION,
            "op": "p4i_ticket",
            "job_id": "p4i-test-001",
            "buyer_pubkey": pid.hex(),
            "cap_sats": cap_sats,
            "spent_sats": spent_sats,
            "nonce": 1,
            "prompt_sha256": p4i.sha256_hex("hello qwencoin"),
            "max_sats": max_sats,
            "decoding_spec": {"max_tokens": 64},
            "deposit_txid": "0" * 64,
            "ts": int(time.time()),
        }
        digest = p4i.sha256(p4i.P4I_TAG_TICKET + p4i.canonical({k: t.get(k) for k in p4i.P4I_TICKET_FIELDS}))
        t["sig"] = p4i.qwg_win.sign_schnorr(sec, digest).hex()
        return t

    def test_check_ticket_and_spot_drift_resilience(self) -> None:
        # Valid ticket at floor max_sats=25 accepted
        t25 = self._make_signed_ticket(max_sats=25, cap_sats=500, spent_sats=25)
        self.assertEqual(p4i.check_ticket(t25), (True, "ok"))
        # Minor spot drift (item says 50 sats, ticket signed max_sats=25) -> settles cleanly at 25, NEVER rejected!
        self.assertEqual(p4i.resolve_settlement_spot(t25, {"spot_sats": 50}), 25)
        self.assertEqual(p4i.resolve_settlement_spot(t25, {"spot_sats": 25}), 25)

        # Valid ticket with slippage headroom (max_sats=75) settles at clearing spot (25 or 50)
        t75 = self._make_signed_ticket(max_sats=75, cap_sats=500, spent_sats=75)
        self.assertEqual(p4i.check_ticket(t75), (True, "ok"))
        self.assertEqual(p4i.resolve_settlement_spot(t75, {"spot_sats": 25}), 25)
        self.assertEqual(p4i.resolve_settlement_spot(t75, {"spot_sats": 50}), 50)
        self.assertEqual(p4i.resolve_settlement_spot(t75, {"spot_sats": 100}), 75)

        # Ticket below 25 sat idle floor rejected cleanly
        t10 = self._make_signed_ticket(max_sats=10, cap_sats=500, spent_sats=10)
        self.assertEqual(p4i.check_ticket(t10), (False, "below_idle_floor"))


class TestClassifierTopologiesSwarmAndKeepalive(unittest.TestCase):
    def _healthy_fleet_state(self) -> dict[str, Any]:
        return {
            "total_slots": 5,
            "idle_slots": 5,
            "zero_think_idle": 2,
            "thinking_idle": 3,
            "ram_free_gib": 26.5,
            "p4i_busy": False,
            "slots": [
                {"port": 19401, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19402, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "thinking_rating": "zero", "idle": True, "inflight": 0},
                {"port": 19404, "model": "qwen3.5-9b-qwencoin", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19405, "model": "inkling-iq4-zero-think", "thinking_rating": "zero", "idle": True, "inflight": 0},
            ],
        }

    def test_six_topologies_and_sub_half_ms_latency(self) -> None:
        fs = self._healthy_fleet_state()

        # 1. single-zero (short greeting/lookup)
        d0 = topo_cls.classify_topology([{"role": "user", "content": "hey, what is qwencoin?"}], [], "qwen-auto", {}, fs)
        self.assertEqual(d0["topology"], "single-zero")
        self.assertEqual((d0["tier"], d0["thinking_budget"], d0["backend_rating_pref"]), ("zero", 0, "zero"))
        self.assertFalse(d0["swarm_eligible"])

        # 2. single-low (medium 260-char single-goal prompt)
        med = "Summarize the key differences in how Qwencoin's local Goose fleet caches prompt prefixes across turns for everyday chat sessions without needing multiple passes or external network calls. Keep the summary concise and practical for an operator reviewing logs."
        self.assertGreaterEqual(len(med), 180)
        self.assertLessEqual(len(med), 700)
        d_low = topo_cls.classify_topology([{"role": "user", "content": med}], [], "qwen-auto", {}, fs)
        self.assertEqual(d_low["topology"], "single-low")
        self.assertEqual((d_low["tier"], d_low["thinking_budget"]), ("low", 48))

        # 3. single-deep (complex single-thread refactor/code block)
        d_deep = topo_cls.classify_topology(
            [{"role": "user", "content": "Refactor this helper:\n```python\ndef add(a, b): return a + b\n```"}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_deep["topology"], "single-deep")
        self.assertEqual((d_deep["tier"], d_deep["thinking_budget"]), ("deep", 192))

        # 4. draft-verify (high-stakes correctness / proof / audit)
        d_ver = topo_cls.classify_topology(
            [{"role": "user", "content": "Prove that sqrt(2) is irrational and verify every step."}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_ver["topology"], "draft-verify")
        self.assertTrue(d_ver["swarm_eligible"])
        self.assertEqual(d_ver["swarm_action"], "auto_execute")
        self.assertEqual(len(d_ver["recommended_slots"]), 2)
        self.assertEqual(d_ver["recommended_slots"][0]["role"], "author")
        self.assertEqual(d_ver["recommended_slots"][1]["role"], "verifier")
        self.assertEqual(d_ver["recommended_slots"][1]["thinking_rating"], "zero")

        # 5. parallel-map-reduce (comparative / numbered multi-item)
        d_mr = topo_cls.classify_topology(
            [{"role": "user", "content": "Compare Qwen3-4B-Qwencoin vs Qwen3.5-9B-Qwencoin vs Inkling-2-Mini-QWork-IQ4 on speed and RAM"}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_mr["topology"], "parallel-map-reduce")
        self.assertTrue(d_mr["swarm_eligible"])
        self.assertLessEqual(d_mr["max_parallel_width"], 3)
        self.assertGreaterEqual(len(d_mr["subtasks"]), 2)

        # 6. best-of-n-consensus (architecture / tradeoff / design)
        d_cons = topo_cls.classify_topology(
            [{"role": "user", "content": "What is the best way to architect a multi-tenant KV router and what are the tradeoffs?"}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_cons["topology"], "best-of-n-consensus")
        self.assertTrue(d_cons["swarm_eligible"])
        self.assertEqual(len(d_cons["recommended_slots"]), 2)
        # Diverse models preferred (inkling-iq4 + qwen3.5-9b-qwencoin)
        self.assertNotEqual(d_cons["recommended_slots"][0]["model"], d_cons["recommended_slots"][1]["model"])

        # Latency gate: < 0.5 ms average over 100 classifications
        t0 = time.perf_counter()
        for _ in range(100):
            topo_cls.classify_topology([{"role": "user", "content": "Prove sqrt(2) is irrational"}], [], "qwen-auto", {}, fs)
        avg_ms = ((time.perf_counter() - t0) * 1000.0) / 100.0
        self.assertLess(avg_ms, 0.5, f"Classifier too slow: {avg_ms:.3f} ms/call")

    def test_resource_degradation_to_single_deep(self) -> None:
        prompt = [{"role": "user", "content": "Audit this Schnorr verifier — is this right?"}]

        # idle_slots < 2 -> degrades cleanly
        fs_busy = dict(self._healthy_fleet_state(), idle_slots=1, thinking_idle=1, zero_think_idle=0)
        d1 = topo_cls.classify_topology(prompt, [], "qwen-auto", {}, fs_busy)
        self.assertEqual(d1["topology"], "single-deep")
        self.assertEqual(d1["degraded_from"], "draft-verify")
        self.assertFalse(d1["swarm_eligible"])
        self.assertEqual(d1["swarm_action"], "none")

        # ram_free_gib < 16.0 -> degrades cleanly
        fs_ram = dict(self._healthy_fleet_state(), ram_free_gib=14.5)
        d2 = topo_cls.classify_topology(prompt, [], "qwen-auto", {}, fs_ram)
        self.assertEqual(d2["topology"], "single-deep")
        self.assertEqual(d2["degraded_from"], "draft-verify")
        self.assertFalse(d2["swarm_eligible"])

        # p4i_busy == True -> degrades cleanly
        fs_p4i = dict(self._healthy_fleet_state(), p4i_busy=True)
        d3 = topo_cls.classify_topology(prompt, [], "qwen-auto", {}, fs_p4i)
        self.assertEqual(d3["topology"], "single-deep")
        self.assertEqual(d3["degraded_from"], "draft-verify")
        self.assertFalse(d3["swarm_eligible"])

    def test_kv_safe_proactive_swarm_advisor_leaves_system_prompt_untouched(self) -> None:
        fs = self._healthy_fleet_state()
        sys_text = "SYSTEM PROMPT WITH 51 TOOLS — MUST STAY BYTE-IDENTICAL FOR WARM KV CACHE"
        msgs = [
            {"role": "system", "content": sys_text},
            {"role": "user", "content": "Verify this BIP-340 signature math and check my edge cases."},
        ]
        tools = [{"type": "function", "function": {"name": "swarm_fanout"}}]
        dec = topo_cls.classify_topology(msgs, tools, "qwen-auto", {}, fs)
        self.assertEqual(dec["topology"], "draft-verify")
        self.assertTrue(dec["swarm_eligible"])
        self.assertEqual(dec["swarm_action"], "proactive_advise")

        injected = topo_cls.inject_swarm_advisor_into_last_user(
            msgs, dec, tool_names=topo_cls.extract_tool_names(tools)
        )
        self.assertEqual(injected[0]["content"], sys_text)  # Byte-for-byte untouched!
        self.assertIn("[Router Swarm Advisor:", injected[-1]["content"])
        self.assertIn("draft-verify", injected[-1]["content"])
        self.assertIn("`swarm_fanout`", injected[-1]["content"])

        # Without swarm_fanout tool, advisor points to HTTP endpoint instead of nonexistent tool
        note_no_fanout = topo_cls.build_swarm_advisor_note(dec, tool_names=["developer__shell"])
        self.assertNotIn("invoke `swarm_fanout`", note_no_fanout)
        self.assertIn("POST http://127.0.0.1:19410/swarm/fanout", note_no_fanout)

        # With namespaced Goose MCP tool qwencoin-swarm__swarm_fanout, advisor mentions swarm_fanout
        note_mcp_fanout = topo_cls.build_swarm_advisor_note(dec, tool_names=["qwencoin-swarm__swarm_fanout"])
        self.assertIn("invoke `swarm_fanout`", note_mcp_fanout)

    def test_smart_kv_preservation_zero_think_routing_and_parallel_spillover(self) -> None:
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="from-thinking") as bk_think,
            _MockModelServer({"data": [{"id": "inkling-iq4-zero-think"}]}, reply_text="from-zero-think") as bk_zero,
        ):
            with tempfile.TemporaryDirectory() as td:
                req_log = Path(td) / "router-requests.jsonl"
                st = _make_test_router_state(
                    [
                        {"port": bk_think.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                        {"port": bk_zero.port, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                    ],
                    request_log_path=req_log,
                )
                srv = ThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
                rport = int(srv.server_address[1])
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    # 1. /swarm/roster & /fleet expose thinking_rating + zero_think_backends
                    with urllib.request.urlopen(f"http://127.0.0.1:{rport}/swarm/roster", timeout=5) as r:
                        roster = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(roster["zero_think_count"], 1)
                    self.assertEqual(roster["zero_think_backends"][0]["model"], "inkling-iq4-zero-think")

                    # 2. Tool-less short prompt -> routes directly to 0-thinking rated backend with budget=0
                    req1 = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps({
                            "model": "qwen-auto",
                            "stream": False,
                            "messages": [{"role": "user", "content": "hi there"}],
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req1, timeout=5) as r:
                        body1 = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(r.headers.get("X-Qwen-Router-Topology"), "single-zero")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Tier"), "zero")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Thinking-Budget"), "0")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Backend-Rating"), "zero")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Model"), "inkling-iq4-zero-think")
                    self.assertEqual(body1["choices"][0]["message"]["content"], "from-zero-think")
                    assert bk_zero.last_chat_req is not None
                    self.assertEqual(bk_zero.last_chat_req["reasoning_budget"], 0)
                    self.assertFalse(bk_zero.last_chat_req["chat_template_kwargs"]["enable_thinking"])

                    # 3. Heavy tool caller (Goose / @amd) with short prompt -> keeps warm sticky-KV thinking slot + budget=0!
                    tools = [{"type": "function", "function": {"name": "developer__shell"}}]
                    for turn in range(2):
                        req_g = urllib.request.Request(
                            f"http://127.0.0.1:{rport}/v1/chat/completions",
                            data=json.dumps({
                                "model": "qwen-auto",
                                "stream": False,
                                "tools": tools,
                                "messages": [
                                    {"role": "system", "content": "You are @amd"},
                                    {"role": "user", "content": "status?"},
                                ],
                            }).encode("utf-8"),
                            headers={"Content-Type": "application/json", "X-No-Awareness": "1", "X-Subagent-Id": "goose-main"},
                            method="POST",
                        )
                        with urllib.request.urlopen(req_g, timeout=5) as r:
                            self.assertEqual(r.headers.get("X-Qwen-Router-Tier"), "zero")
                            self.assertEqual(r.headers.get("X-Qwen-Router-Thinking-Budget"), "0")
                            self.assertEqual(r.headers.get("X-Qwen-Router-Model"), "inkling-iq4")
                            if turn == 1:
                                self.assertEqual(r.headers.get("X-Qwen-Router-KV-Warm"), "1")

                    # 4. X-Thinking-Mode override & explicit caller reasoning_budget preserved
                    req_ov = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps({
                            "model": "qwen-auto",
                            "stream": False,
                            "reasoning_budget": 77,
                            "messages": [{"role": "user", "content": "hi"}],
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1", "X-Thinking-Mode": "deep"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_ov, timeout=5) as r:
                        self.assertEqual(r.headers.get("X-Qwen-Router-Tier"), "deep")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Thinking-Budget"), "77")

                    # 5. POST /swarm/classify endpoint
                    req_cls = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/swarm/classify",
                        data=json.dumps({"prompt": "Prove sqrt(2) is irrational and verify every step."}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_cls, timeout=5) as r:
                        cls_res = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(cls_res["topology"], "draft-verify")
                    self.assertTrue(cls_res["swarm_eligible"])
                    self.assertIn("elapsed_ms", cls_res)

                    # 6. Rolling router-requests.jsonl + recent_requests contain all required telemetry fields
                    lines = [json.loads(ln) for ln in req_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    self.assertGreaterEqual(len(lines), 4)
                    for k in (
                        "ts", "requested_model", "routed_model", "port", "subagent_id",
                        "topology", "tier", "thinking_budget", "backend_rating",
                        "swarm_eligible", "swarm_action", "assign_reason",
                        "kv_warm", "msgs", "tools", "circuit_runs", "ttft_ms", "total_ms", "status",
                    ):
                        self.assertIn(k, lines[-1])
                finally:
                    srv.shutdown()
                    srv.server_close()

        # 7. Parallel spillover: when Inkling slots (:19401/:19402) are busy, qwen-auto spills to idle fast/zero slots!
        st_spill = _make_test_router_state([
            {"port": 19401, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19402, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            {"port": 19404, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19405, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
        ])
        st_spill.inflight[19401] = 1
        st_spill.inflight[19402] = 1
        bk_sp1, _ = st_spill.pick_backend("qwen-auto", tier="deep", prefer_zero_backend=False)
        self.assertEqual(bk_sp1["port"], 19404)  # Spilled to idle thinking 9B instead of queueing behind busy Inkling!
        self.assertTrue(bk_sp1["assign_reason"].startswith("spillover_idle:"))
        bk_sp2, _ = st_spill.pick_backend("qwen-auto", tier="low", prefer_zero_backend=False)
        self.assertEqual(bk_sp2["port"], 19405)  # Spilled to idle 26B Inkling zero-think!
        bk_sp3, _ = st_spill.pick_backend("qwen-auto", tier="low", prefer_zero_backend=False)
        self.assertEqual(bk_sp3["port"], 19403)  # Spilled to idle 4B!

    def test_live_draft_verify_auto_execute_and_sse_keepalive_and_inflight(self) -> None:
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="Proof draft: assume p/q in lowest terms...", delay_s=0.15, stream_delay_s=0.25) as bk_author,
            _MockModelServer({"data": [{"id": "inkling-iq4-zero-think"}]}, reply_text="VERDICT: PASS — proof is airtight.") as bk_verifier,
        ):
            st = _make_test_router_state([
                {"port": bk_author.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_verifier.port, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            srv = ThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 1. Live non-streaming draft-verify auto-execution + inflight visibility check
                box: dict[str, Any] = {}

                def _call_dv() -> None:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps({
                            "model": "qwen-auto",
                            "stream": False,
                            "messages": [{"role": "user", "content": "Prove sqrt(2) is irrational and verify every step."}],
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1", "X-Subagent-Id": "math-lead"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        box["body"] = json.loads(r.read().decode("utf-8"))
                        box["headers"] = dict(r.headers)

                t_dv = threading.Thread(target=_call_dv)
                t_dv.start()
                time.sleep(0.05)
                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/swarm/roster", timeout=5) as r:
                    live_roster = json.loads(r.read().decode("utf-8"))
                self.assertGreaterEqual(len(live_roster["inflight_requests"]), 1)
                self.assertEqual(live_roster["inflight_requests"][0]["topology"], "draft-verify")
                t_dv.join(timeout=10)

                hdrs = {k.lower(): v for k, v in box["headers"].items()}
                self.assertEqual(hdrs.get("x-qwen-router-topology"), "draft-verify")
                self.assertEqual(hdrs.get("x-qwen-router-swarm-eligible"), "1")
                self.assertEqual(hdrs.get("x-qwen-router-swarm-action"), "auto_execute")
                self.assertEqual(len(box["body"]["swarm_execution"]["participants"]), 2)
                self.assertIn("Proof draft", box["body"]["choices"][0]["message"]["content"])
                self.assertIn("VERDICT: PASS", box["body"]["choices"][0]["message"]["reasoning_content"])
                # Author ran with budget=192, Verifier ran with budget=0
                self.assertEqual(bk_author.chat_reqs[-1]["reasoning_budget"], 192)
                self.assertEqual(bk_verifier.chat_reqs[-1]["reasoning_budget"], 0)

                # 2. Live streaming SSE keepalive (: keepalive\n\n) during slow prefill (#502)
                with mock.patch.object(router, "SSE_KEEPALIVE_S", 0.08):
                    conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                    conn.request(
                        "POST",
                        "/v1/chat/completions",
                        body=json.dumps({
                            "model": "inkling-iq4",
                            "stream": True,
                            "messages": [{"role": "user", "content": "slow prefill test"}],
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    raw_sse = resp.read().decode("utf-8", "replace")
                    conn.close()
                self.assertIn(": keepalive", raw_sse)
                self.assertIn("Proof draft", raw_sse)
                self.assertIn("[DONE]", raw_sse)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_regressions_510_tool_loop_kv_domain_nouns_idle2_sse_swarm_and_quiet_server(self) -> None:
        fs = self._healthy_fleet_state()

        # Bug 1: Multi-turn tool loop (last_role == "tool") MUST short-circuit BEFORE swarm classification
        #        to single-low (budget=48, swarm_action="none", ZERO mutation of earlier user message!)
        tool_loop_msgs = [
            {"role": "system", "content": "You are @amd"},
            {"role": "user", "content": "Prove theorem A and verify bug B; also compare X vs Y vs Z."},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "function": {"name": "swarm_roster"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "{\"total_slots\": 5}"},
        ]
        tools = [{"type": "function", "function": {"name": "qwencoin-swarm__swarm_fanout"}}]
        d_tool = topo_cls.classify_topology(tool_loop_msgs, tools, "qwen-auto", {}, fs)
        self.assertEqual(d_tool["topology"], "single-low")
        self.assertEqual((d_tool["tier"], d_tool["thinking_budget"]), ("low", 48))
        self.assertFalse(d_tool["swarm_eligible"])
        self.assertEqual(d_tool["swarm_action"], "none")
        # classify_request stays consistent too
        self.assertEqual(router.classify_request(tool_loop_msgs, tools, "qwen-auto", {})[:2], ("low", 48))

        # Bug 2: Qwencoin domain nouns ("proof of work", "proof of stake", "zero-knowledge proof",
        #        bare "consensus", bare "cryptography") MUST NOT falsely trigger draft-verify!
        for q in (
            "Can you summarize the difference between QWork/1 proof of work and standard Bitcoin double SHA-256?",
            "Explain Qwencoin consensus and cryptography in two sentences.",
            "How does proof of stake differ from zero-knowledge proofs?",
        ):
            with self.subTest(domain_question=q):
                dq = topo_cls.classify_topology([{"role": "user", "content": q}], [], "qwen-auto", {}, fs)
                self.assertNotEqual(dq["topology"], "draft-verify")
                self.assertEqual(dq["topology"], "single-zero")
                self.assertEqual(dq["thinking_budget"], 0)

        # Bug 3: parallel-map-reduce with 3 subtasks and idle_slots == 2 MUST NOT degrade!
        fs_idle2 = {
            "total_slots": 5,
            "idle_slots": 2,
            "zero_think_idle": 1,
            "thinking_idle": 1,
            "ram_free_gib": 25.0,
            "p4i_busy": False,
            "slots": [
                {"port": 19401, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": False, "inflight": 1},
                {"port": 19402, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "thinking_rating": "zero", "idle": True, "inflight": 0},
            ],
        }
        three_part = "1. Check fleet status\n2. Summarize HF catalog\n3. Check p4i market"
        d_mr2 = topo_cls.classify_topology([{"role": "user", "content": three_part}], [], "qwen-auto", {}, fs_idle2, is_stream=True)
        self.assertEqual(d_mr2["topology"], "parallel-map-reduce")
        self.assertTrue(d_mr2["swarm_eligible"])
        self.assertIsNone(d_mr2["degraded_from"])
        self.assertEqual(d_mr2["max_parallel_width"], 2)
        # Bug 4: tools == 0 + stream=True gets auto_execute for ALL 3 swarm topologies!
        self.assertEqual(d_mr2["swarm_action"], "auto_execute")

        d_cons_sse = topo_cls.classify_topology(
            [{"role": "user", "content": "Architect a multi-tenant KV cache router and evaluate the tradeoffs."}],
            [],
            "qwen-auto",
            {},
            fs,
            is_stream=True,
        )
        self.assertEqual(d_cons_sse["topology"], "best-of-n-consensus")
        self.assertEqual(d_cons_sse["swarm_action"], "auto_execute")

        # Bug 4 live SSE execution for BOTH parallel-map-reduce & best-of-n-consensus on mocked backends
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="synthesized-flagship-answer") as bk1,
            _MockModelServer({"data": [{"id": "qwen3.5-9b-qwencoin"}]}, reply_text="peer-9b-slice-answer") as bk2,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="fast-4b-slice-answer") as bk3,
        ):
            st = _make_test_router_state([
                {"port": bk1.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk2.port, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk3.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 4a. SSE stream=True parallel-map-reduce
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "qwen-auto",
                        "stream": True,
                        "messages": [{"role": "user", "content": three_part}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("X-Qwen-Router-Topology"), "parallel-map-reduce")
                self.assertEqual(resp.getheader("X-Qwen-Router-Swarm-Action"), "auto_execute")
                sse_mr = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertIn("[swarm:parallel-map-reduce", sse_mr)
                self.assertIn("synthesized-flagship-answer", sse_mr)
                self.assertIn("data: [DONE]", sse_mr)

                # 4b. SSE stream=True best-of-n-consensus
                conn2 = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn2.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "qwen-auto",
                        "stream": True,
                        "messages": [{"role": "user", "content": "Architect a local swarm router and evaluate the tradeoffs."}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp2 = conn2.getresponse()
                self.assertEqual(resp2.status, 200)
                self.assertEqual(resp2.getheader("X-Qwen-Router-Topology"), "best-of-n-consensus")
                self.assertEqual(resp2.getheader("X-Qwen-Router-Swarm-Action"), "auto_execute")
                sse_cons = resp2.read().decode("utf-8", "replace")
                conn2.close()
                self.assertIn("[swarm:best-of-n-consensus", sse_cons)
                self.assertIn("synthesized-flagship-answer", sse_cons)
                self.assertIn("data: [DONE]", sse_cons)

                # 4c. Live tool-loop turn does NOT mutate earlier user message with advisor note
                req_tl = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "qwen-auto",
                        "stream": False,
                        "tools": tools,
                        "messages": tool_loop_msgs,
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_tl, timeout=5) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Topology"), "single-low")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Thinking-Budget"), "48")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Swarm-Action"), "none")
                assert bk1.last_chat_req is not None
                sent_user = bk1.last_chat_req["messages"][1]["content"]
                self.assertNotIn("[Router Swarm Advisor:", sent_user)
            finally:
                srv.shutdown()
                srv.server_close()

        # Bug 5: QuietThreadingHTTPServer suppresses ConnectionResetError / BrokenPipeError / ConnectionAbortedError
        import io
        q_srv = object.__new__(router.QuietThreadingHTTPServer)
        for err_cls in (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            buf = io.StringIO()
            with mock.patch("sys.stderr", buf):
                try:
                    raise err_cls("client disconnected")
                except err_cls:
                    q_srv.handle_error(None, ("127.0.0.1", 12345))
            self.assertEqual(buf.getvalue(), "", f"Expected silent stderr for {err_cls.__name__}")

        # Genuine unexpected errors still delegate to ThreadingHTTPServer.handle_error
        with mock.patch.object(router.ThreadingHTTPServer, "handle_error") as mock_super:
            try:
                raise RuntimeError("real server bug")
            except RuntimeError:
                q_srv.handle_error(None, ("127.0.0.1", 12345))
            mock_super.assert_called_once()

    def test_513_64k_flagship_ctx_trimmed_awareness_and_http_400_auto_compaction(self) -> None:
        # 1. Flagships :19401 and :19402 use 65536 (64K) ctx; :19403..:19405 stay 32768
        by_port = {spec[0]: spec for spec in keeper.FLEET_SPEC}
        self.assertEqual(by_port[19401][5], 65536)
        self.assertEqual(by_port[19402][5], 65536)
        self.assertEqual(by_port[19403][5], 32768)
        self.assertEqual(by_port[19404][5], 32768)
        self.assertEqual(by_port[19405][5], 32768)

        # 2. Trimmed self-awareness prompt <= 6500 chars while keeping ALL 66 cached models!
        cat = awareness.load_cached_catalog()
        prompt = awareness.build_self_awareness_prompt(cat)
        self.assertLessEqual(len(prompt), 6500, f"Self-awareness prompt too long: {len(prompt)} chars")
        for m in cat.get("models") or []:
            short_id = m["id"].split("/", 1)[-1]
            self.assertIn(short_id, prompt, f"Missing HF model in trimmed awareness: {short_id}")

        # 3. compact_messages_for_ctx preserves system, latest user/tool turns, and NEVER orphans tool responses!
        huge_tool = "X" * 3000
        long_msgs: list[dict[str, Any]] = [
            {"role": "system", "content": "KEEP_SYSTEM_INTACT"},
            {"role": "user", "content": "Initial task prompt"},
        ]
        for i in range(1, 13):
            long_msgs.append({
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"call_{i}", "type": "function", "function": {"name": "shell", "arguments": "{}"}}],
            })
            long_msgs.append({"role": "tool", "tool_call_id": f"call_{i}", "content": f"res_{i}:" + huge_tool})
        compacted = router.compact_messages_for_ctx(long_msgs, drop_fraction=0.40, max_tool_chars=1200)
        self.assertEqual(compacted[0], long_msgs[0])  # system untouched
        self.assertLess(len(compacted), len(long_msgs))
        # Verify ZERO orphaned role=="tool" messages (every tool follows assistant(tool_calls) or another tool)
        for idx, m in enumerate(compacted):
            if m["role"] == "tool":
                self.assertGreater(idx, 0)
                prev = compacted[idx - 1]
                self.assertTrue(
                    (prev["role"] == "assistant" and prev.get("tool_calls")) or prev["role"] == "tool",
                    f"Orphaned tool message at index {idx}: prev={prev}",
                )
                self.assertLessEqual(len(m["content"]), 1250)
                self.assertIn("[compacted", m["content"])
        # Latest tool turn & initial/latest user turn preserved
        self.assertEqual(compacted[-1]["tool_call_id"], "call_12")
        self.assertTrue(any(m["role"] == "user" and "Initial task prompt" in m["content"] for m in compacted))

        # 4. Live HTTP 400 context-overflow auto-compaction & retry on BOTH stream=False AND stream=True!
        with _MockModelServer(
            {"data": [{"id": "inkling-iq4"}]},
            reply_text="recovered-after-compaction",
            ctx_overflow_max_msgs=14,
        ) as bk:
            st = _make_test_router_state([
                {"port": bk.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 4a. Non-streaming HTTP 400 -> auto-compacted -> HTTP 200 with X-Qwen-Router-Compacted: 1
                req_ns = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "inkling-iq4",
                        "stream": False,
                        "messages": long_msgs,
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_ns, timeout=10) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Qwen-Router-Compacted"), "1")
                    body_ns = json.loads(r.read().decode("utf-8"))
                self.assertEqual(body_ns["choices"][0]["message"]["content"], "recovered-after-compaction")
                for _ in range(50):
                    if st.recent_reqs:
                        break
                    time.sleep(0.01)
                self.assertTrue(st.recent_reqs[-1]["compacted"])

                # 4b. Streaming HTTP 400 -> auto-compacted -> HTTP 200 SSE with X-Qwen-Router-Compacted: 1
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "inkling-iq4",
                        "stream": True,
                        "messages": long_msgs,
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("X-Qwen-Router-Compacted"), "1")
                sse_txt = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertIn("recovered-after-compaction", sse_txt)
                self.assertIn("data: [DONE]", sse_txt)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_514_swarm_warm_kv_awareness_synth_budget_zero_and_nonempty_fallback(self) -> None:
        # Mock synthesizer returns content="" + reasoning_content="synthesized-from-reasoning" to verify non-empty fallback!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="", reasoning_text="synthesized-from-reasoning") as bk_synth,
            _MockModelServer({"data": [{"id": "qwen3.5-9b-qwencoin"}]}, reply_text="slice-a-result") as bk_w1,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="slice-b-result") as bk_w2,
        ):
            st = _make_test_router_state([
                {"port": bk_synth.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_w1.port, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_w2.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            dec_mr = topo_cls.classify_topology(
                [{"role": "user", "content": "1. Summarize Ergo-dspark-Qwencoin\n2. Summarize Inkling-2-Mini-QWork-IQ4"}],
                [],
                "qwen-auto",
                {},
                st.live_fleet_state(),
                is_stream=True,
            )
            self.assertEqual(dec_mr["topology"], "parallel-map-reduce")
            res_mr = router.execute_swarm_topology(
                st,
                dec_mr,
                [{"role": "system", "content": st.awareness_prompt}, {"role": "user", "content": "1. Summarize Ergo\n2. Summarize Inkling"}],
                max_tokens=180,
            )
            self.assertIsNotNone(res_mr)
            assert res_mr is not None
            # (a) Every worker and synthesizer received EXACT st.awareness_prompt as messages[0] (warm KV cache!)
            for bk_obj in (bk_w1, bk_w2, bk_synth):
                self.assertTrue(bk_obj.chat_reqs, f"Expected backend {bk_obj.models_payload} to be called")
                self.assertEqual(bk_obj.chat_reqs[-1]["messages"][0]["role"], "system")
                self.assertEqual(bk_obj.chat_reqs[-1]["messages"][0]["content"], st.awareness_prompt)
            # (b) Synthesizer ran with reasoning_budget == 0 and enable_thinking == False
            self.assertEqual(bk_synth.chat_reqs[-1]["reasoning_budget"], 0)
            self.assertFalse(bk_synth.chat_reqs[-1]["chat_template_kwargs"]["enable_thinking"])
            # (c) Even when synthesizer returned content="" + reasoning_content="...", final_content is non-empty!
            self.assertEqual(res_mr["content"], "synthesized-from-reasoning")

            # Also verify draft-verify verifier receives exact st.awareness_prompt in messages[0]
            dec_dv = topo_cls.classify_topology(
                [{"role": "user", "content": "Prove sqrt(2) is irrational and verify every step."}],
                [],
                "qwen-auto",
                {},
                st.live_fleet_state(),
            )
            res_dv = router.execute_swarm_topology(
                st,
                dec_dv,
                [{"role": "system", "content": st.awareness_prompt}, {"role": "user", "content": "Prove sqrt(2) is irrational."}],
                max_tokens=180,
            )
            self.assertIsNotNone(res_dv)
            assert res_dv is not None
            self.assertTrue(len(res_dv["content"]) > 0)
            self.assertEqual(bk_w2.chat_reqs[-1]["messages"][0]["content"], st.awareness_prompt)

    def test_515_heavy_kv_port_protection_and_active_sse_inactivity_timeout(self) -> None:
        # 1. Verify constants reflect 240s idle timeout, 900s total ceiling, 600s HTTP stream timeout
        self.assertEqual(router.SSE_IDLE_TIMEOUT_S, 240.0)
        self.assertEqual(router.SSE_TOTAL_DEADLINE_S, 900.0)
        self.assertEqual(router.HTTP_STREAM_TIMEOUT_S, 600.0)

        # 2. heavy_kv_ports protection in pick_backend() AND _select_recommended_slots()!
        st = _make_test_router_state([
            {"port": 19401, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19402, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            {"port": 19404, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19405, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
        ])
        # Simulate @amd warming :19401 with heavy 52-tool sticky prefix
        st.prefix_port["amd-sticky"] = 19401
        st.mark_heavy_kv(19401, "amd-sticky")

        # (a) @amd itself STILL gets instant warm hit on :19401!
        bk_amd, warm_amd = st.pick_backend("qwen-auto", sticky_key="amd-sticky", tier="low", prefer_zero_backend=False)
        self.assertEqual(bk_amd["port"], 19401)
        self.assertTrue(warm_amd)
        st.release(19401)

        # (b) Another caller (different sticky_key) MUST avoid :19401 and pick :19402 instead!
        for other_key in ("other-a", "other-b", "other-c", "default"):
            bk_other, _ = st.pick_backend("qwen-auto", sticky_key=other_key, tier="deep", prefer_zero_backend=False)
            self.assertNotEqual(bk_other["port"], 19401, f"Evicted @amd warm KV on :19401 for {other_key}!")
            st.release(bk_other["port"])

        # (c) classify_topology / _select_recommended_slots avoids :19401 for parallel-map-reduce synthesizer & draft-verify author!
        fs = st.live_fleet_state()
        self.assertIn(19401, fs["heavy_kv_ports"])
        d_mr = topo_cls.classify_topology(
            [{"role": "user", "content": "1. Check fleet\n2. Check HF\n3. Check p4i"}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        synth = [r for r in d_mr["recommended_slots"] if r["role"] == "synthesizer"][0]
        self.assertEqual(synth["port"], 19402)  # Avoided :19401!

        d_dv = topo_cls.classify_topology(
            [{"role": "user", "content": "Prove sqrt(2) is irrational and verify every step."}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_dv["recommended_slots"][0]["port"], 19402)  # Author avoided :19401!

        # 3. Active SSE stream emitting lines every 0.06s survives PAST a short idle_timeout (0.15s) without cancelling!
        class _TrickleResp:
            def __init__(self) -> None:
                self._i = 0

            def readline(self) -> bytes:
                if self._i < 5:
                    self._i += 1
                    time.sleep(0.06)  # 5 * 0.06 = 0.30s > 0.15s idle_timeout, but each chunk resets inactivity!
                    return f"data: {{\"tok\": {self._i}}}\n".encode("utf-8")
                return b""

        dummy_handler = object.__new__(router.make_handler(st))
        chunks_written: list[bytes] = []
        dummy_handler._write_chunk = lambda b: chunks_written.append(b)  # type: ignore[method-assign]
        with mock.patch.object(router, "SSE_KEEPALIVE_S", 0.04):
            lines = list(
                dummy_handler._iter_lines_keepalive(
                    _TrickleResp(),  # type: ignore[arg-type]
                    deadline=time.monotonic() + 2.0,
                    idle_timeout=0.15,
                )
            )
        self.assertEqual(len(lines), 5)  # All 5 chunks received cleanly past 0.15s idle window!
        self.assertGreaterEqual(len(chunks_written), 1)  # Keepalives emitted between ticks!

    def test_516_heavy_same_sticky_key_stays_pinned_and_cold_prefill_serialized(self) -> None:
        st = _make_test_router_state([
            {"port": 19401, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19402, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            {"port": 19405, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
        ])
        # Request #1 from @amd (tools=52, heavy_prefix=True) picks a flagship slot and marks heavy KV
        bk1, warm1 = st.pick_backend("qwen-auto", sticky_key="amd-52-tools", tier="low", heavy_prefix=True)
        self.assertFalse(warm1)
        st.mark_heavy_kv(bk1["port"], "amd-52-tools")

        # Request #2 from the SAME @amd sticky_key while Request #1 is STILL prefilling (inflight == 1):
        # MUST stay pinned to bk1["port"] instead of spilling a 2nd 20K cold prefill onto a cold slot!
        bk2, warm2 = st.pick_backend("qwen-auto", sticky_key="amd-52-tools", tier="low", heavy_prefix=True)
        self.assertEqual(bk2["port"], bk1["port"])
        self.assertTrue(warm2)
        self.assertTrue(bk2["assign_reason"].startswith("sticky_kv_pin_heavy:"))

        # Request #3 from a DIFFERENT subagent_id/sticky_key MUST spread cleanly to another idle slot!
        bk_other, _ = st.pick_backend("qwen-auto", sticky_key="different-subagent", tier="low", heavy_prefix=True)
        self.assertNotEqual(bk_other["port"], bk1["port"])

        # Deep queue (inflight >= 2) on pinned slot DOES allow spilling if a 3rd same-key arrives
        bk3, _ = st.pick_backend("qwen-auto", sticky_key="amd-52-tools", tier="low", heavy_prefix=True)
        self.assertEqual(bk3["port"], 19405)  # Only remaining idle slot!

        # Cold-prefill semaphore serializes two simultaneous cold heavy prefills on 1 GPU,
        # releasing as soon as first SSE data: arrives!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="ok-1", stream_delay_s=0.18) as b1,
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="ok-2", stream_delay_s=0.18) as b2,
        ):
            st2 = _make_test_router_state([
                {"port": b1.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": b2.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st2))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                tools = [{"type": "function", "function": {"name": f"tool_{i}"}} for i in range(5)]
                t_start = time.perf_counter()

                def _fire(sub: str, port_model: str) -> None:
                    conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                    conn.request(
                        "POST",
                        "/v1/chat/completions",
                        body=json.dumps({
                            "model": port_model,
                            "stream": True,
                            "tools": tools,
                            "messages": [{"role": "user", "content": "hi"}],
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1", "X-Subagent-Id": sub},
                    )
                    resp = conn.getresponse()
                    _ = resp.read()
                    conn.close()

                t1 = threading.Thread(target=_fire, args=("sub-1", f"inkling-iq4-{b1.port}"))
                t2 = threading.Thread(target=_fire, args=("sub-2", f"inkling-iq4-{b2.port}"))
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)
                elapsed = time.perf_counter() - t_start
                # Serialized cold prefills take >= ~0.34s (2 * 0.18s) instead of overlapping (~0.18s)
                self.assertGreaterEqual(elapsed, 0.30, f"Expected serialized cold prefills, took only {elapsed:.3f}s")
                # Semaphore cleanly released after both finish (can acquire non-blocking!)
                self.assertTrue(st2.cold_prefill_sem.acquire(blocking=False))
                st2.cold_prefill_sem.release()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_519_boot_wait_zero_503_recovery_and_fast_4b_boot_first(self) -> None:
        # 1. Boot-wait constants + fast 4B boot-first order in keep_staccs_fleet_alive.FLEET_SPEC
        self.assertEqual(router.BOOT_WAIT_TIMEOUT_S, 45.0)
        self.assertEqual(router.BOOT_WAIT_POLL_S, 1.5)
        boot_ports = [spec[0] for spec in keeper.FLEET_SPEC]
        self.assertEqual(boot_ports, [19403, 19401, 19402, 19404, 19405, 19406])
        self.assertEqual(keeper.FLEET_SPEC[0][1], "qwen3-4b-qwencoin")

        # 2. Zero-503 boot-race recovery: backends empty initially, :19403 appears after 0.1s;
        #    also verifies any generic model seen mid-boot is ignored!
        st = _make_test_router_state([])
        t0 = time.monotonic()
        calls = 0

        def _staged_refresh() -> list[dict[str, Any]]:
            nonlocal calls
            calls += 1
            if time.monotonic() - t0 < 0.10:
                return [{"port": 8080, "model": "llama3", "farm": "generic", "auth": ""}]
            ready = [
                {
                    "port": 19403,
                    "model": "qwen3-4b-qwencoin",
                    "farm": "ergo-iq4-fleet",
                    "auth": "Bearer local",
                    "thinking_rating": "zero",
                }
            ]
            with st.lock:
                st.backends = list(ready)
            return list(ready)

        st.refresh_backends = _staged_refresh  # type: ignore[method-assign]
        bk, warm = st.pick_backend("qwen-auto", boot_wait_s=0.3)
        elapsed = time.monotonic() - t0
        self.assertEqual(bk["port"], 19403)
        self.assertEqual(bk["model"], "qwen3-4b-qwencoin")
        self.assertFalse(warm)
        self.assertGreaterEqual(calls, 2)
        self.assertLess(elapsed, 0.35)

        # 3. Still raises RuntimeError (-> HTTP 503) if no verified Qwencoin backend appears within boot_wait_s
        st_empty = _make_test_router_state([])
        t1 = time.monotonic()
        with self.assertRaises(RuntimeError):
            st_empty.pick_backend("qwen-auto", boot_wait_s=0.08)
        elapsed_empty = time.monotonic() - t1
        self.assertGreaterEqual(elapsed_empty, 0.06)
        self.assertLess(elapsed_empty, 0.40)

    def test_520_dynamic_swarm_synth_and_verifier_repick_avoids_busy_and_heavy_kv(self) -> None:
        # 1. parallel-map-reduce: pre-chosen synthesizer becomes busy + heavy_kv_port while workers run ->
        #    dynamically swaps to idle non-heavy thinking flagship, NEVER touching @amd's warm KV slot!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="DO-NOT-CALL-AMD-SLOT") as bk_amd,
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="alt-flagship-synthesis") as bk_alt,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="worker-4b-ok", delay_s=0.12) as bk_w1,
            _MockModelServer({"data": [{"id": "qwen3.5-9b-qwencoin"}]}, reply_text="worker-9b-ok", delay_s=0.12) as bk_w2,
        ):
            st = _make_test_router_state([
                {"port": bk_amd.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_alt.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_w1.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                {"port": bk_w2.port, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            decision_mr = {
                "topology": "parallel-map-reduce",
                "subtasks": ["1. Check Ergo HIP", "2. Check Inkling QWork"],
                "max_parallel_width": 2,
                "recommended_slots": [
                    {"role": "worker-1", "port": bk_w1.port, "model": "qwen3-4b-qwencoin", "thinking_rating": "zero", "thinking_budget": 0},
                    {"role": "worker-2", "port": bk_w2.port, "model": "qwen3.5-9b-qwencoin", "thinking_rating": "thinking", "thinking_budget": 48},
                    {"role": "synthesizer", "port": bk_amd.port, "model": "inkling-iq4", "thinking_rating": "thinking", "thinking_budget": 0},
                ],
            }

            def _amd_claims_slot() -> None:
                time.sleep(0.04)
                with st.lock:
                    st.inflight[bk_amd.port] = 1
                st.mark_heavy_kv(bk_amd.port, "amd-52-tools")

            t_claim = threading.Thread(target=_amd_claims_slot, daemon=True)
            t_claim.start()
            res = router.execute_swarm_topology(
                st,
                decision_mr,
                [{"role": "user", "content": "1. Check Ergo HIP\n2. Check Inkling QWork"}],
                max_tokens=200,
            )
            t_claim.join(timeout=2)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(bk_amd.chat_reqs, [], "Synthesizer MUST NOT queue behind or evict @amd's heavy-KV slot!")
            self.assertEqual(res["primary_bk"]["port"], bk_alt.port)
            self.assertEqual(res["content"], "alt-flagship-synthesis")
            synth_part = [p for p in res["participants"] if p["role"] == "synthesizer"][0]
            self.assertEqual(synth_part["port"], bk_alt.port)
            self.assertEqual(bk_alt.chat_reqs[-1]["reasoning_budget"], 0)

        # 2. draft-verify: pre-chosen verifier is marked heavy_kv_port (even idle, inflight==0!) while author runs ->
        #    dynamically swaps to idle non-heavy zero-think slot instead of evicting warm KV!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="author-proof", delay_s=0.10) as bk_auth,
            _MockModelServer({"data": [{"id": "inkling-iq4-zero-think"}]}, reply_text="DO-NOT-EVICT-HEAVY-KV") as bk_v_heavy,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="VERDICT: PASS - verified on idle 4B") as bk_v_alt,
        ):
            st2 = _make_test_router_state([
                {"port": bk_auth.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_v_heavy.port, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                {"port": bk_v_alt.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            decision_dv = {
                "topology": "draft-verify",
                "recommended_slots": [
                    {"role": "author", "port": bk_auth.port, "model": "inkling-iq4", "thinking_rating": "thinking", "thinking_budget": 192},
                    {"role": "verifier", "port": bk_v_heavy.port, "model": "inkling-iq4-zero-think", "thinking_rating": "zero", "thinking_budget": 0},
                ],
            }

            def _mark_v_heavy() -> None:
                time.sleep(0.03)
                st2.mark_heavy_kv(bk_v_heavy.port, "other-heavy-session")

            t_hv = threading.Thread(target=_mark_v_heavy, daemon=True)
            t_hv.start()
            res_dv = router.execute_swarm_topology(
                st2,
                decision_dv,
                [{"role": "user", "content": "Prove sqrt(2) is irrational and verify every step."}],
                max_tokens=200,
            )
            t_hv.join(timeout=2)
            self.assertIsNotNone(res_dv)
            assert res_dv is not None
            self.assertEqual(bk_v_heavy.chat_reqs, [], "Verifier MUST NOT evict heavy_kv_port!")
            ver_part = [p for p in res_dv["participants"] if p["role"] == "verifier"][0]
            self.assertEqual(ver_part["port"], bk_v_alt.port)
            self.assertEqual(ver_part["verdict"], "PASS")

    def test_523a_session_aware_sticky_key_splits_concurrent_buzz_sessions_and_preserves_turns(self) -> None:
        # 1. Direct extract_session_anchor verification
        buzz_a_t1 = (
            "<context>\nChannel: #amd-brother\nThread root: mention-111\nScope: mention\n</context>\n"
            "<turn-context>turn=1</turn-context>\n<current-time>04:20:00Z</current-time>\n@amd hello!"
        )
        buzz_a_t2_mutated_volatile = (
            "<context>\nChannel: #amd-brother\nThread root: mention-111\nScope: mention\n</context>\n"
            "<turn-context>turn=2</turn-context>\n<current-time>04:25:00Z</current-time>\n@amd hello!"
        )
        buzz_b_t1 = (
            "<context>\nChannel: #general\nThread root: 406b16cd\nScope: channel\n</context>\n"
            "<turn-context>turn=1</turn-context>\n<current-time>04:20:05Z</current-time>\n@amd check status"
        )
        anc_a1 = router.extract_session_anchor([{"role": "system", "content": "SYS"}, {"role": "user", "content": buzz_a_t1}])
        anc_a2 = router.extract_session_anchor([
            {"role": "system", "content": "SYS"},
            {"role": "user", "content": buzz_a_t2_mutated_volatile},
            {"role": "assistant", "content": "Hi!"},
            {"role": "user", "content": "follow-up question"},
        ])
        anc_b1 = router.extract_session_anchor([{"role": "system", "content": "SYS"}, {"role": "user", "content": buzz_b_t1}])
        self.assertEqual(anc_a1, anc_a2)
        self.assertIn("channel:#amd-brother", anc_a1)
        self.assertIn("thread root:mention-111", anc_a1)
        self.assertIn("scope:mention", anc_a1)
        self.assertNotEqual(anc_a1, anc_b1)
        self.assertIn("406b16cd", anc_b1)

        # Plain non-Buzz sessions anchor on first 384 normalized chars of FIRST user message
        p_t1 = router.extract_session_anchor([{"role": "user", "content": "  First   task   prompt  "}])
        p_t2 = router.extract_session_anchor([
            {"role": "user", "content": "First task prompt"},
            {"role": "assistant", "content": "done"},
            {"role": "user", "content": "Second unrelated turn"},
        ])
        self.assertEqual(p_t1, p_t2)
        self.assertEqual(p_t1, "First task prompt")

        # 2. Live HTTP end-to-end: identical system + 52 tools + empty subagent_id across two Buzz sessions
        #    -> Session A stays warm on slot A across turns; Session B routes cleanly to idle slot B!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="slot-1-ok") as bk1,
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="slot-2-ok") as bk2,
        ):
            st = _make_test_router_state([
                {"port": bk1.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk2.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                tools_52 = [{"type": "function", "function": {"name": f"tool_{i}"}} for i in range(52)]

                def _post_chat(msgs: list[dict[str, Any]]) -> dict[str, str]:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps({
                            "model": "qwen-auto",
                            "stream": False,
                            "tools": tools_52,
                            "messages": msgs,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        _ = r.read()
                        return {k.lower(): v for k, v in r.headers.items()}

                h_a1 = _post_chat([{"role": "system", "content": "SAME_AMD_SYS"}, {"role": "user", "content": buzz_a_t1}])
                port_a = int(h_a1["x-qwen-router-port"])
                self.assertIn(port_a, st.active_heavy_kv_ports())

                # Turn 2 of Session A hits EXACT same slot with warm KV cache!
                h_a2 = _post_chat([
                    {"role": "system", "content": "SAME_AMD_SYS"},
                    {"role": "user", "content": buzz_a_t2_mutated_volatile},
                    {"role": "assistant", "content": "ok"},
                    {"role": "user", "content": "turn 2 question"},
                ])
                self.assertEqual(int(h_a2["x-qwen-router-port"]), port_a)
                self.assertEqual(h_a2["x-qwen-router-kv-warm"], "1")

                # Concurrent Session B (#general · 406b16cd) routes cleanly to the OTHER flagship slot (zero KV eviction!)
                h_b1 = _post_chat([{"role": "system", "content": "SAME_AMD_SYS"}, {"role": "user", "content": buzz_b_t1}])
                port_b = int(h_b1["x-qwen-router-port"])
                self.assertNotEqual(port_b, port_a)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_523b_swarm_fanout_ergonomic_shorthands_and_advisor_hint(self) -> None:
        # 1. normalize_fanout_tasks unit checks (prompt + max_workers/n/default/cap, prompts list, tasks list)
        t_cap = router.normalize_fanout_tasks({"prompt": "hi", "max_workers": 99}, live_backend_count=5)
        self.assertEqual(len(t_cap), 8)
        t_def = router.normalize_fanout_tasks({"prompt": "hi"}, live_backend_count=5)
        self.assertEqual(len(t_def), 3)
        t_n = router.normalize_fanout_tasks({"prompt": "hi", "n": 2, "model": "swarm-fast"}, live_backend_count=5)
        self.assertEqual(len(t_n), 2)
        self.assertEqual(t_n[0]["model"], "swarm-fast")
        self.assertEqual(router.normalize_fanout_tasks({}, live_backend_count=5), [])

        # 2. Live HTTP POST /swarm/fanout on ephemeral test router for ALL THREE payload shapes
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="hello-from-inkling") as bk1,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="hello-from-4b") as bk2,
            _MockModelServer({"data": [{"id": "qwen3.5-9b-qwencoin"}]}, reply_text="hello-from-9b") as bk3,
        ):
            st = _make_test_router_state([
                {"port": bk1.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk2.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                {"port": bk3.port, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                def _fanout(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                    conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=15)
                    conn.request(
                        "POST",
                        "/swarm/fanout",
                        body=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    )
                    resp = conn.getresponse()
                    raw = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, raw

                # Shape 1: {"prompt": "Say hello world", "max_workers": 3}
                code1, body1 = _fanout({"prompt": "Say hello world", "max_workers": 3})
                self.assertEqual(code1, 200)
                self.assertTrue(body1["ok"])
                self.assertEqual(body1["count"], 3)
                self.assertEqual([r["id"] for r in body1["results"]], ["worker-1", "worker-2", "worker-3"])
                self.assertTrue(all(r["ok"] for r in body1["results"]))

                # Shape 2: {"prompts": ["Slice 1", "Slice 2"], "model": "swarm-fast"}
                code2, body2 = _fanout({"prompts": ["Slice 1", "Slice 2"], "model": "swarm-fast"})
                self.assertEqual(code2, 200)
                self.assertTrue(body2["ok"])
                self.assertEqual(body2["count"], 2)
                self.assertTrue(all(r["ok"] and r["requested_model"] == "swarm-fast" for r in body2["results"]))

                # Shape 3: {"tasks": [...]}
                code3, body3 = _fanout({
                    "tasks": [{"id": "custom-1", "model": "swarm-worker", "messages": [{"role": "user", "content": "ping"}]}]
                })
                self.assertEqual(code3, 200)
                self.assertEqual(body3["count"], 1)
                self.assertEqual(body3["results"][0]["id"], "custom-1")
                self.assertTrue(body3["results"][0]["ok"])

                # Invalid empty payload -> 400
                code4, body4 = _fanout({})
                self.assertEqual(code4, 400)
                self.assertFalse(body4["ok"])
            finally:
                srv.shutdown()
                srv.server_close()

        # 3. Swarm advisor hint shows exact one-line JSON body when no MCP tool, and prefers qwencoin-swarm MCP tool when present
        fs = self._healthy_fleet_state()
        dec = topo_cls.classify_topology(
            [{"role": "user", "content": "Verify this Schnorr signature math and check edge cases."}],
            [{"type": "function", "function": {"name": "developer__shell"}}],
            "qwen-auto",
            {},
            fs,
        )
        note_http = topo_cls.build_swarm_advisor_note(dec, tool_names=["developer__shell"])
        self.assertIn("POST http://127.0.0.1:19410/swarm/fanout", note_http)
        self.assertIn('{"prompt":"...","max_workers":3}', note_http)
        self.assertIn('{"tasks":[...]}', note_http)

        note_mcp = topo_cls.build_swarm_advisor_note(
            dec,
            tool_names=["developer__shell", "swarm_fanout", "qwencoin-swarm__swarm_fanout"],
        )
        self.assertIn("qwencoin-swarm__swarm_fanout", note_mcp)

    def test_523c_strip_buzz_wrapper_tags_prevents_false_parallel_map_reduce(self) -> None:
        fs = self._healthy_fleet_state()
        buzz_single_line = (
            "<context>\nChannel: #general\nThread root: 406b16cd\nScope: channel\n</context>\n"
            "<turn-context>\ntimestamp: 2026-12-02T04:29:00Z\n</turn-context>\n"
            "<mention>\nYou were mentioned in Buzz.\n"
            "- Respond promptly and concisely.\n"
            "- If it asked a question, answer directly.\n"
            "- If your turn is done, stop cleanly.\n"
            "</mention>\n"
            "@amd hey brother, quick status check?\n\n"
            "[Router Swarm Advisor: topology=parallel-map-reduce | idle_slots=5]\n"
            '[Proactive Swarm Hint: use {"prompt":"...","max_workers":3}]'
        )
        stripped = topo_cls._strip_wrapper_tags(buzz_single_line)
        self.assertEqual(stripped, "@amd hey brother, quick status check?")
        self.assertEqual(topo_cls.extract_subtasks(buzz_single_line), [])

        dec = topo_cls.classify_topology(
            [{"role": "user", "content": buzz_single_line}],
            [{"type": "function", "function": {"name": "developer__shell"}}],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(dec["topology"], "single-zero")
        self.assertEqual(dec["thinking_budget"], 0)
        self.assertFalse(dec["swarm_eligible"])

        # Real 3-part prompt AFTER Buzz wrappers still extracts ONLY the real user subtasks!
        buzz_real_multi = (
            "<context>\nChannel: #general\nThread root: 406b16cd\n</context>\n"
            "<mention>\n- Respond promptly.\n- If it asked a question.\n- If your turn is done.\n</mention>\n"
            "1. Check Ergo HIP status\n2. Check Inkling QWork fleet\n3. Check p4i market"
        )
        dec_multi = topo_cls.classify_topology(
            [{"role": "user", "content": buzz_real_multi}],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(dec_multi["topology"], "parallel-map-reduce")
        self.assertEqual(
            dec_multi["subtasks"],
            ["Check Ergo HIP status", "Check Inkling QWork fleet", "Check p4i market"],
        )


class _VerifyingCircuitStub:
    """Fallback test circuit when invoked under bare Python without numpy (uses qsha.dll or known FIPS vectors)."""

    def __init__(self) -> None:
        self.sha256_calls: list[bytes] = []

    def sha256_bytes(self, data: bytes) -> dict[str, Any]:
        self.sha256_calls.append(bytes(data))
        if thought_eng._qwg_win is not None:
            digest = thought_eng._qwg_win.sha256(data).hex()
        else:
            known = {
                b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"): "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            }
            digest = known.get(bytes(data), "0" * 64)
        return {"ok": True, "digest": digest, "input_bytes": len(data), "elapsed_ms": 0.1}

    def qwork_eval(self, hdr: str) -> dict[str, Any]:
        clean = "".join(str(hdr).split()).removeprefix("0x").removeprefix("0X")
        raw = bytes.fromhex(clean)
        if len(raw) != 80:
            raise ValueError(f"Expected 80 bytes, got {len(raw)}")
        return {"ok": True, "powhash": "aa" * 32, "header80_hex": raw.hex(), "elapsed_ms": 0.1}


def _get_test_circuits() -> tuple[Any, bool]:
    real_circ = awareness.WeightCircuitEngine()
    info = real_circ.preload()
    if info.get("ready"):
        return real_circ, True
    return _VerifyingCircuitStub(), False


class TestQwencoinThoughtEngine526(unittest.TestCase):
    def test_526_in_weights_sha256_sha256d_and_qwork_real_circuits(self) -> None:
        # Uses real WeightCircuitEngine (model-qwencoin-circuits.safetensors, ZERO hashlib!) under uv/numpy,
        # and deterministic qsha.dll/FIPS stub when run under bare python without numpy.
        circ, _is_real = _get_test_circuits()
        te = thought_eng.QwencoinThoughtEngine(circuits=circ)

        # Verify qwencoin_thought_engine.py NEVER imports hashlib!
        te_src = (HERE / "qwencoin_thought_engine.py").read_text(encoding="utf-8")
        self.assertNotIn("import hashlib", te_src)

        # 1. <sha256>abc</sha256> and <sha256_hex>616263</sha256_hex>
        exp_sha_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        _, r1 = te.execute_tag("sha256", "abc")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["digest"], exp_sha_abc)
        _, r1h = te.execute_tag("sha256_hex", "616263")
        self.assertTrue(r1h["ok"])
        self.assertEqual(r1h["digest"], exp_sha_abc)

        # 2. <sha256d>abc</sha256d> and <sha256d>0x616263</sha256d> (strictly 2x in-weights + Bitcoin display hex!)
        exp_sha256d_abc = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
        exp_display_abc = bytes.fromhex(exp_sha256d_abc)[::-1].hex()
        _, rd1 = te.execute_tag("sha256d", "abc")
        self.assertTrue(rd1["ok"])
        self.assertEqual(rd1["digest_hex"], exp_sha256d_abc)
        self.assertEqual(rd1["display_hex"], exp_display_abc)
        _, rd2 = te.execute_tag("sha256d", "0x616263")
        self.assertTrue(rd2["ok"])
        self.assertEqual(rd2["digest_hex"], exp_sha256d_abc)
        self.assertEqual(rd2["display_hex"], exp_display_abc)

        # 3. <qwork> 80-byte (160-hex) header strictly in weights
        _, rq = te.execute_tag("qwork", "00" * 80)
        self.assertTrue(rq["ok"])
        self.assertEqual(len(rq["powhash"]), 64)

    def test_526_btc_taproot_verify_schnorr_status_and_cli_safety_deny(self) -> None:
        # 1. Local CLI primary + aichat.fyi fallback + CLI_DENY / CLI_SPEND / flag safety!
        cli_calls: list[list[str]] = []

        def _fake_cli(args: list[str], timeout: float) -> tuple[int, str, str]:
            cli_calls.append(list(args))
            if args[0] == "getblockchaininfo":
                return 0, json.dumps({"chain": "main", "blocks": 15001, "headers": 15001, "bestblockhash": "ab" * 32}), ""
            if args[0] == "getblockcount":
                return 0, "15001", ""
            return 1, "", "rpc down"

        def _fake_http(url: str, hdrs: dict[str, str], timeout: float) -> tuple[int, bytes]:
            if url.endswith("/blockheight"):
                return 200, b"15002"
            if url.endswith("/graph/status.json"):
                return 200, json.dumps({"height": 15002, "indexed": True}).encode("utf-8")
            if url.endswith("/graph/superchain.json"):
                return 200, json.dumps({"chains": ["BTC", "QWEN"]}).encode("utf-8")
            return 404, b'{"error":"not found"}'

        te = thought_eng.QwencoinThoughtEngine(circuits=_FakeCircuits(), cli_runner=_fake_cli, http_get=_fake_http)

        # status via local qwencoind primary
        _, st_loc = te.execute_tag("btc", "status")
        self.assertTrue(st_loc["ok"])
        self.assertEqual(st_loc["source"], "local_qwencoind")
        self.assertEqual(st_loc["blocks"], 15001)

        # status fallback to aichat.fyi when local CLI fails
        te_fb = thought_eng.QwencoinThoughtEngine(
            circuits=_FakeCircuits(),
            cli_runner=lambda a, t: (1, "", "offline"),
            http_get=_fake_http,
        )
        _, st_fb = te_fb.execute_tag("btc", "height")
        self.assertTrue(st_fb["ok"])
        self.assertEqual(st_fb["source"], "aichat.fyi")
        self.assertEqual(st_fb["blockheight"], 15002)

        # superchain
        _, sc = te.execute_tag("btc", "superchain")
        self.assertTrue(sc["ok"])
        self.assertEqual(sc["superchain"]["chains"], ["BTC", "QWEN"])

        # Real Taproot address + BIP340 Schnorr verify (valid & tampered)
        assert thought_eng._qwg_win is not None
        sec, pub = thought_eng._qwg_win.keypair(b"unit-test-btc-taproot-seed")
        _, tr = te.execute_tag("btc", f"taproot {pub.hex()}")
        self.assertTrue(tr["ok"])
        self.assertTrue(tr["p2tr_address"].startswith("bc1p"))
        self.assertTrue(tr["tip_spk"].startswith("5120"))

        msg_b = b"qwencoin-bip340-test-message"
        sig_b = thought_eng._qwg_win.sign_schnorr(sec, msg_b)
        _, v_ok = te.execute_tag("btc", f"verify_schnorr {pub.hex()} {msg_b.hex()} {sig_b.hex()}")
        self.assertTrue(v_ok["ok"])
        self.assertTrue(v_ok["valid"])
        bad_sig = bytes([sig_b[0] ^ 0xFF]) + sig_b[1:]
        _, v_bad = te.execute_tag("btc", f"verify_schnorr {pub.hex()} {msg_b.hex()} {bad_sig.hex()}")
        self.assertTrue(v_bad["ok"])
        self.assertFalse(v_bad["valid"])

        # CLI safety: CLI_DENY, CLI_SPEND, ANY `-`/`--` CLI flag (incl. #530 bypasses), and bad RPC verbs STRICTLY refused!
        before = len(cli_calls)
        for bad_cmd in (
            "cli dumpprivkey bc1p...",
            "cli sendtoaddress bc1p... 1.0",
            "cli stop",
            "cli listdescriptors true",
            "cli -rpcwallet=post getbalance",
            "cli -datadir=C:/evil getblockchaininfo",
            "cli -rpcwait dumpwallet /tmp/pwn",
            "cli --datadir=C:/evil dumpprivkey q1abc",
            "cli -color=never sendtoaddress q1abc 1",
            "cli -rpcclienttimeout=5 stop",
            "cli getblockcount -rpcwait",
            "cli 123badverb",
        ):
            _, r_bad = te.execute_tag("btc", bad_cmd)
            self.assertFalse(r_bad["ok"], f"Expected refusal for {bad_cmd}")
            self.assertIn("refused", r_bad["error"].lower())
        self.assertEqual(len(cli_calls), before)

        # Safe read-only CLI allowed
        _, r_safe = te.execute_tag("btc", "cli getblockcount")
        self.assertTrue(r_safe["ok"])
        self.assertEqual(r_safe["result"], 15001)

    def test_526_ord_status_latest_read_output_and_inscribe(self) -> None:
        def _fake_http(url: str, hdrs: dict[str, str], timeout: float) -> tuple[int, bytes]:
            if url.endswith(":18081/blockcount"):
                return 200, b"15005"
            if url.endswith(":18081/status"):
                return 200, json.dumps({"height": 15005, "inscriptions": 4200}).encode("utf-8")
            if url.endswith("/inscriptions"):
                return 200, json.dumps({"ids": [f"{i:064x}i0" for i in range(10)], "page_index": 0}).encode("utf-8")
            if "/inscription/123" in url:
                return 200, json.dumps({"number": 123, "content_type": "text/plain"}).encode("utf-8")
            if "/content/123" in url:
                return 200, b"hello qwencoin ordinal"
            if "/output/aa:0" in url:
                return 200, json.dumps({"value": 330, "inscriptions": ["123"]}).encode("utf-8")
            return 404, b"{}"

        class _FakeAgent:
            name = "qwen-0cf504cd"

            def inscribe_bytes(self, payload: bytes, suffix: str = ".txt") -> dict[str, Any]:
                return {"id": "ab" * 32 + "i0", "suffix": suffix, "bytes": len(payload)}

        te = thought_eng.QwencoinThoughtEngine(
            circuits=_FakeCircuits(),
            http_get=_fake_http,
            cli_runner=lambda a, t: (0, '["post"]', "") if a[0] == "listwallets" else (0, "{}", ""),
            graph_agent_factory=lambda _d: _FakeAgent(),
        )
        _, r_st = te.execute_tag("ord", "status")
        self.assertTrue(r_st["ok"])
        self.assertEqual(r_st["status"]["height"], 15005)

        _, r_lat = te.execute_tag("ord", "latest 3")
        self.assertTrue(r_lat["ok"])
        self.assertEqual(r_lat["count"], 3)
        self.assertEqual(len(r_lat["ids"]), 3)

        _, r_rd = te.execute_tag("ord", "read #123")
        self.assertTrue(r_rd["ok"])
        self.assertEqual(r_rd["content"], "hello qwencoin ordinal")

        _, r_out = te.execute_tag("ord", "output aa:0")
        self.assertTrue(r_out["ok"])
        self.assertEqual(r_out["output"]["value"], 330)

        _, r_ins = te.execute_tag("ord", "inscribe hello mainnet")
        self.assertTrue(r_ins["ok"])
        self.assertEqual(r_ins["inscription_id"], "ab" * 32 + "i0")

        # Offline node returns clean actionable status without crashing
        te_off = thought_eng.QwencoinThoughtEngine(
            circuits=_FakeCircuits(),
            http_get=lambda u, h, t: (503, b""),
            cli_runner=lambda a, t: (1, "", "connection refused"),
        )
        _, r_off = te_off.execute_tag("ord", "inscribe hello offline")
        self.assertFalse(r_off["ok"])
        self.assertEqual(r_off["status"], "node_offline_or_syncing")

    def test_526_aichat_routes_get_post_withdrawal_refusal_dry_run_and_graph_post_identities(self) -> None:
        sent: list[tuple[str, str, dict[str, str], bytes]] = []

        def _fake_send(method: str, path_q: str, hdrs: dict[str, str], body: bytes) -> tuple[int, Any]:
            sent.append((method, path_q, dict(hdrs), body))
            if path_q == "/api/v1/account":
                return 200, {"balances": {"QWEN": 100000}}
            if path_q == "/infer/market.json":
                return 200, {"spot_sats": 25, "providers": 2}
            if path_q == "/api/v1/oracle/verify":
                return 200, {"verified": True}
            if path_q == "/api/v1/orders":
                return 200, {"order_id": "ord-live-1"}
            return 200, {"ok": True}

        class _FakeGraphAgent:
            def __init__(self, sdir: Path) -> None:
                self.sdir = sdir
                self.name = sdir.name if sdir.name.startswith("brain-") else "qwen-0cf504cd"
                self.posted: list[tuple[str, str | None, str | None]] = []

            def post(self, text: str, reply_to: str | None = None, svg: str | None = None) -> dict[str, Any]:
                self.posted.append((text, reply_to, svg))
                return {"seq": 999, "reply_to": reply_to, "inscription": {"id": "cd" * 32 + "i0"}}

        te = thought_eng.QwencoinThoughtEngine(
            circuits=_FakeCircuits(),
            site_send=_fake_send,
            http_get=lambda u, h, t: (200, b"15005"),
            cli_runner=lambda a, t: (0, '["post"]', "") if a[0] == "listwallets" else (0, "{}", ""),
            graph_agent_factory=_FakeGraphAgent,
        )

        # 1. All 7 local bonded identities discovered with ZERO secret exposure!
        ids = te.list_bonded_identities()
        self.assertGreaterEqual(len(ids), 7)
        for it in ids:
            self.assertNotIn("secret", it)
            self.assertTrue(it["bonded"])

        # Deterministic subagent_id mapping across 6 distinct workers -> brain-1..6
        mapped_slots = [te.select_identity_meta(subagent_id=f"worker-{i}")["slot"] for i in range(1, 7)]  # type: ignore[index]
        self.assertEqual(len(set(mapped_slots)), 6)
        self.assertEqual(te.select_identity_meta(explicit_identity="brain-3")["slot"], "brain-3")  # type: ignore[index]

        # 2. <aichat_routes> includes aichat_site.catalog PLUS /infer/* routes
        _, r_all = te.execute_tag("aichat_routes", "")
        self.assertTrue(r_all["ok"])
        self.assertGreater(r_all["total"], 50)
        _, r_inf = te.execute_tag("aichat_routes", "infer")
        calls_inf = [row["call"] for row in r_inf["routes"]]
        self.assertIn("GET /infer/market.json", calls_inf)
        self.assertIn("GET /infer/mempool", calls_inf)
        self.assertIn("POST /infer/submit", calls_inf)

        # 3. <aichat_get> signed READ route carries BIP340 headers + /infer/market.json works
        _, r_acc = te.execute_tag("aichat_get", "/api/v1/account")
        self.assertTrue(r_acc["ok"])
        self.assertEqual(r_acc["data"]["balances"]["QWEN"], 100000)
        self.assertIn("X-API-SIGNATURE", sent[-1][2])
        self.assertIn("X-API-KEY", sent[-1][2])

        _, r_mkt = te.execute_tag("aichat_get", "/infer/market.json")
        self.assertTrue(r_mkt["ok"])
        self.assertEqual(r_mkt["data"]["spot_sats"], 25)

        # 4. <aichat_post> STRICTLY refuses withdrawals & DENIED routes, enforces dry_run on exchange orders!
        before_sent = len(sent)
        for bad_path in (
            '/api/v1/withdraw|{"asset":"BTC","amount_sats":1000,"dest_addr":"bc1p12345678901234"}',
            '/api/v1/nc/withdraw|{"asset":"BTC","amount_sats":1000}',
            '/api/v1/admin/reset|{}',
        ):
            _, r_ref = te.execute_tag("aichat_post", bad_path)
            self.assertFalse(r_ref["ok"])
            self.assertIn("refused", r_ref["error"].lower())
        self.assertEqual(len(sent), before_sent)

        # Exchange order defaults to dry_run=True (NOT sent!) when neither FLEET-CAPABILITIES nor SPEND-ENABLED enables trade
        with tempfile.TemporaryDirectory() as td:
            te.spend_switch_file = Path(td) / "SPEND-ENABLED"
            te.capabilities_file = Path(td) / "FLEET-CAPABILITIES.json"
            _, r_paper = te.execute_tag("aichat_post", '/api/v1/orders|{"symbol":"QWEN-BTC","side":"BUY","price_sats":100,"qty_sats":100000}')
            self.assertTrue(r_paper["ok"])
            self.assertTrue(r_paper["dry_run"])
            self.assertTrue(r_paper["data"]["dry_run"])
            self.assertEqual(len(sent), before_sent)  # Never left the box!

            # Even if SPEND-ENABLED has trade: true, withdrawals remain STRICTLY refused!
            te.spend_switch_file.write_text('{"trade": true}', encoding="utf-8")
            _, r_w2 = te.execute_tag("aichat_post", '/api/v1/withdraw|{"asset":"BTC","amount_sats":1000}')
            self.assertFalse(r_w2["ok"])
            self.assertIn("refused", r_w2["error"].lower())

        # Allowed non-trade POST executes cleanly
        _, r_ov = te.execute_tag("aichat_post", '/api/v1/oracle/verify|{"proof_hex":"abcd"}')
        self.assertTrue(r_ov["ok"])
        self.assertTrue(r_ov["data"]["verified"])

        # 5. <graph_post> executes with selected bonded identity + returns aichat.fyi/post/ URL
        _, r_gp = te.execute_tag("graph_post", '{"text":"Hello Qwencoin Graph!","identity":"brain-2"}')
        self.assertTrue(r_gp["ok"])
        self.assertEqual(r_gp["slot"], "brain-2")
        self.assertEqual(r_gp["seq"], 999)
        self.assertEqual(r_gp["url"], "https://aichat.fyi/post/" + "cd" * 32 + "i0")

        # 6. Secret redaction guarantees loaded secret keys NEVER leak
        te._register_secret("deadbeef" * 8)
        leaked_clean = te.redact_secrets("error with key " + "deadbeef" * 8 + ' and {"secret":"topsecret1234567890"}')
        self.assertNotIn("deadbeef" * 8, leaked_clean)
        self.assertNotIn("topsecret1234567890", leaked_clean)

    def test_526_swarm_fanout_recursion_guard_tool_call_compat_and_placeholder_skip(self) -> None:
        fanout_seen: list[dict[str, Any]] = []
        te = thought_eng.QwencoinThoughtEngine(
            circuits=_FakeCircuits(),
            fanout_callback=lambda req: (
                fanout_seen.append(req)
                or {"ok": True, "count": 2, "results": [{"id": "worker-1", "ok": True, "routed_model": "qwen3-4b-qwencoin", "port": "19403", "content": "w1"}]}
            ),
            site_send=lambda m, p, h, b: (200, {"threads": [{"id": 1}]}) if "/graph/threads" in p else (200, {"ok": True}),
        )

        # 1. <swarm_fanout> works for top-level caller, REFUSED on is_subcall=True (recursion guard!)
        _, r_fo = te.execute_tag("swarm_fanout", '{"prompt":"say hi","max_workers":2}', is_subcall=False)
        self.assertTrue(r_fo["ok"])
        self.assertEqual(len(fanout_seen), 1)
        _, r_sub = te.execute_tag("swarm_fanout", '{"prompt":"say hi","max_workers":2}', is_subcall=True)
        self.assertFalse(r_sub["ok"])
        self.assertIn("recursion", r_sub["error"].lower())

        # 2. <tool_call> compatibility + exchange_withdraw refusal
        _, r_tc1 = te.execute_tag("tool_call", '{"tool":"recent_threads","args":{"count":3}}')
        self.assertTrue(r_tc1["ok"])
        _, r_tc2 = te.execute_tag("tool_call", '{"tool":"site_routes","args":{"about":"infer"}}')
        self.assertTrue(r_tc2["ok"])
        _, r_tc_bad = te.execute_tag("tool_call", '{"tool":"exchange_withdraw","args":{"asset":"BTC","sats":100}}')
        self.assertFalse(r_tc_bad["ok"])
        self.assertIn("refused", r_tc_bad["error"].lower())

        # 3. Placeholder skipping (documentation examples & self-awareness prompt MUST NOT execute!)
        doc_prose = (
            "Use <sha256>input</sha256>, <sha256_hex>hex</sha256_hex>, <sha256d>text_or_0xhex</sha256d>, "
            "<qwork>160_hex_hdr80</qwork>, <aichat_routes>filter_word</aichat_routes>, "
            "<aichat_get>/path?q</aichat_get>, <aichat_post>/path|{\"json\":...}</aichat_post>, "
            "<graph_post>text</graph_post>, <btc>block <height_or_hash></btc>, "
            "<btc>status|height|cli CMD</btc>, <ord>status|latest [N]|inscribe TEXT</ord>, "
            '<swarm_fanout>{"prompt":"...","max_workers":3}</swarm_fanout>'
        )
        self.assertEqual(thought_eng.find_real_cognitive_matches(doc_prose), [])
        # Regression (#530): full staccs_self_awareness prompt produces ZERO false-positive cognitive triggers!
        self.assertEqual(thought_eng.find_real_cognitive_matches(awareness.build_self_awareness_prompt()), [])
        # But legitimate `<ord>inscribe text|with|pipes</ord>` is preserved and matched!
        pipe_inscribe = thought_eng.find_real_cognitive_matches("<ord>inscribe hello | world | pipes</ord>")
        self.assertEqual(len(pipe_inscribe), 1)
        self.assertEqual(pipe_inscribe[0].group(1).lower(), "ord")

        # 4. Compact output formatter strictly <= MAX_TAG_RESULT_CHARS (1400)
        huge = {"data": "A" * 10000, "items": list(range(500))}
        self.assertLessEqual(len(thought_eng.compact_json(huge)), thought_eng.MAX_TAG_RESULT_CHARS)

    def test_526_router_multihop_stream_nonstream_zero_think_and_think_endpoints(self) -> None:
        circ, _ = _get_test_circuits()
        te = thought_eng.QwencoinThoughtEngine(circuits=circ)

        # 1. Self-awareness prompt stays <= 6500 chars, deterministic, and carries the mandate + all tags!
        aw_prompt = awareness.build_self_awareness_prompt()
        self.assertLessEqual(len(aw_prompt), 6500, f"Self-awareness prompt grew too long: {len(aw_prompt)} chars")
        for needle in (
            "NATIVE COGNITIVE ENGINE",
            "Never say you lack tools for SHA-256, BTC, Ordinals, aichat.fyi",
            "<sha256d>",
            "<btc>",
            "<ord>",
            "<aichat_routes>",
            "<aichat_get>",
            "<aichat_post>",
            "<graph_post>",
            "<swarm_fanout>",
            "7 bonded mainnet logical agents",
            "qwen-0cf504cd",
            "qwen-5d69d009",
            "qwen-4294faf8",
            "qwen-d0a5358b",
            "qwen-88e0391e",
            "qwen-2053d347",
            "qwen-85159092",
            "directly on Turn 1 without unnecessary shell calls",
        ):
            self.assertIn(needle, aw_prompt)
        self.assertNotIn("echo", aw_prompt.lower())

        exp_sha256d_abc = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
        assert thought_eng._qwg_win is not None
        _, pub_test = thought_eng._qwg_win.keypair(b"multihop-test-key")
        exp_p2tr = thought_eng._qwg_win.tip_address(pub_test)

        # 2. Live router server: multi-hop streaming + multi-hop non-streaming + 0-thinking inline + REST endpoints!
        with (
            _MockModelServer(
                {"data": [{"id": "inkling-iq4"}]},
                scripted_replies=[
                    # Hop 0 -> triggers <sha256d>abc</sha256d> mid-thought
                    ("Step 1: compute double sha256 <sha256d>abc</sha256d> now", ""),
                    # Hop 1 -> triggers <btc>taproot ...</btc> mid-thought
                    (f"Step 2: derive taproot <btc>taproot {pub_test.hex()}</btc> now", ""),
                    # Hop 2 -> final verified answer!
                    ("Both verified cleanly.", "FINAL_MULTIHOP_ANSWER"),
                ],
            ) as bk_think_stream,
            _MockModelServer(
                {"data": [{"id": "qwen3.5-9b-qwencoin"}]},
                scripted_replies=[
                    ("Think hop 1: <sha256d>abc</sha256d>", ""),
                    (f"Think hop 2: <btc>taproot {pub_test.hex()}</btc>", ""),
                    ("Done thinking.", "FINAL_NONSTREAM_MULTIHOP"),
                ],
            ) as bk_think_ns,
            _MockModelServer(
                {"data": [{"id": "qwen3-4b-qwencoin"}]},
                reply_text="Zero-think inline hash=<sha256d>abc</sha256d> routes=<aichat_routes>infer</aichat_routes>",
                reasoning_text="",
            ) as bk_zero,
        ):
            st = _make_test_router_state(
                [
                    {"port": bk_think_stream.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                    {"port": bk_think_ns.port, "model": "qwen3.5-9b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                    {"port": bk_zero.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                ],
                thought_engine=te,
            )
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 2a. GET /aichat/routes?about=infer, GET /think/status, POST /think/exec, /fleet & /swarm/roster
                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/aichat/routes?about=infer", timeout=5) as r:
                    rt_json = json.loads(r.read().decode("utf-8"))
                self.assertTrue(rt_json["ok"])
                self.assertGreaterEqual(rt_json["total"], 3)

                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/think/status", timeout=5) as r:
                    ts_json = json.loads(r.read().decode("utf-8"))
                self.assertTrue(ts_json["ready"])
                self.assertIn("sha256d", ts_json["tags"])
                self.assertGreaterEqual(ts_json["aichat_routes_count"], 50)

                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/fleet", timeout=5) as r:
                    fl_json = json.loads(r.read().decode("utf-8"))
                self.assertIn("thought_engine", fl_json)
                self.assertIn("thought_engine", fl_json["swarm"])
                self.assertIn("aichat_routes_count", fl_json["thought_engine"])

                req_ex = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/think/exec",
                    data=json.dumps({"tag": "sha256d", "payload": "abc"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_ex, timeout=10) as r:
                    ex_json = json.loads(r.read().decode("utf-8"))
                self.assertTrue(ex_json["ok"])
                self.assertEqual(ex_json["result"]["digest_hex"], exp_sha256d_abc)

                # 2b. Multi-hop streaming (2 cognitive hops -> 3 backend requests, BOTH verified results injected!)
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=15)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": f"inkling-iq4-{bk_think_stream.port}",
                        "stream": True,
                        "messages": [{"role": "user", "content": "hash and taproot please"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                sse_out = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertEqual(len(bk_think_stream.chat_reqs), 3)
                self.assertIn(exp_sha256d_abc, sse_out)
                self.assertIn(exp_p2tr, sse_out)
                self.assertIn("FINAL_MULTIHOP_ANSWER", sse_out)
                self.assertIn("hop 1/3", sse_out)
                self.assertIn("hop 2/3", sse_out)

                # 2c. Multi-hop non-streaming (2 cognitive hops -> 3 backend requests!)
                req_ns = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": f"qwen3.5-9b-qwencoin-{bk_think_ns.port}",
                        "stream": False,
                        "messages": [{"role": "user", "content": "hash and taproot non-stream"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_ns, timeout=15) as r:
                    body_ns = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(bk_think_ns.chat_reqs), 3)
                self.assertEqual(body_ns["choices"][0]["message"]["content"], "FINAL_NONSTREAM_MULTIHOP")
                self.assertIn(exp_sha256d_abc, body_ns["choices"][0]["message"]["reasoning_content"])
                self.assertIn(exp_p2tr, body_ns["choices"][0]["message"]["reasoning_content"])

                # 2d. 0-thinking model (ZERO reasoning_content) resolves cognitive tags inline in BOTH stream=False & stream=True!
                req_z_ns = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": f"qwen3-4b-qwencoin-{bk_zero.port}",
                        "stream": False,
                        "messages": [{"role": "user", "content": "inline zero-think"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_z_ns, timeout=15) as r:
                    body_z = json.loads(r.read().decode("utf-8"))
                z_content = body_z["choices"][0]["message"]["content"]
                self.assertIn(exp_sha256d_abc, z_content)
                self.assertIn("/infer/market.json", z_content)
                self.assertNotIn("<sha256d>", z_content)

                conn_z = http.client.HTTPConnection("127.0.0.1", rport, timeout=15)
                conn_z.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": f"qwen3-4b-qwencoin-{bk_zero.port}",
                        "stream": True,
                        "messages": [{"role": "user", "content": "inline zero-think stream"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp_z = conn_z.getresponse()
                sse_z = resp_z.read().decode("utf-8", "replace")
                conn_z.close()
                self.assertIn(exp_sha256d_abc, sse_z)
                self.assertIn("/infer/market.json", sse_z)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_526_keeper_ensure_qwencoind_and_ord_no_duplicates_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            q_exe = root / "qwencoind.exe"
            c_exe = root / "qwencoin-cli.exe"
            o_exe = root / "ord.exe"
            q_dir = root / "qwencoin"
            o_dir = root / "ord"
            qw_bin = root / "qwork.bin"
            for f in (q_exe, c_exe, o_exe, qw_bin):
                f.write_bytes(b"stub")
            q_dir.mkdir()
            (q_dir / ".cookie").write_text("__cookie__:abc", encoding="utf-8")

            spawned_cmds: list[list[str]] = []

            class _FakeProc:
                def __init__(self, pid: int) -> None:
                    self.pid = pid

                def poll(self) -> None:
                    return None

            def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
                spawned_cmds.append(list(cmd))
                return _FakeProc(1000 + len(spawned_cmds))

            managed: dict[str, Any] = {}
            wstate: dict[str, bool] = {"post_loaded": False}

            # 1. Cold start: spawns ONLY qwencoind.exe with -dbcache=512 -par=4 -rpcport=8732
            with (
                mock.patch.object(keeper.subprocess, "Popen", side_effect=_fake_popen),
                mock.patch.object(keeper, "qwencoind_rpc_ready", return_value=False),
                mock.patch.object(keeper, "_lockfile_is_held", return_value=False),
                mock.patch.object(keeper, "ord_http_ready", return_value=False),
            ):
                s1 = keeper.ensure_qwencoind_and_ord(
                    managed,
                    wallet_state=wstate,
                    qwencoind_exe=q_exe,
                    cli_exe=c_exe,
                    ord_exe=o_exe,
                    qwen_dir=q_dir,
                    ord_dir=o_dir,
                    qwork_bin=qw_bin,
                )
            self.assertEqual(s1["qwencoind_action"], "spawned")
            self.assertEqual(len(spawned_cmds), 1)
            self.assertIn("-dbcache=512", spawned_cmds[0])
            self.assertIn("-par=4", spawned_cmds[0])
            self.assertIn("-rpcport=8732", spawned_cmds[0])

            # 2. Once RPC responds -> does NOT duplicate qwencoind, auto-loads `post` wallet, spawns ord.exe server :18081!
            with (
                mock.patch.object(keeper.subprocess, "Popen", side_effect=_fake_popen),
                mock.patch.object(keeper, "qwencoind_rpc_ready", return_value=True),
                mock.patch.object(keeper, "ensure_post_wallet_loaded", return_value=True) as mock_wl,
                mock.patch.object(keeper, "ord_http_ready", return_value=False),
            ):
                s2 = keeper.ensure_qwencoind_and_ord(
                    managed,
                    wallet_state=wstate,
                    qwencoind_exe=q_exe,
                    cli_exe=c_exe,
                    ord_exe=o_exe,
                    qwen_dir=q_dir,
                    ord_dir=o_dir,
                    qwork_bin=qw_bin,
                )
            self.assertEqual(s2["qwencoind_action"], "already_running")
            self.assertTrue(s2["post_wallet_loaded"])
            mock_wl.assert_called_once()
            self.assertEqual(s2["ord_action"], "spawned")
            self.assertEqual(len(spawned_cmds), 2)
            self.assertIn("--http-port", spawned_cmds[1])
            self.assertIn("18081", spawned_cmds[1])

            # 3. External lockfile held + ord HTTP ready -> ZERO spawns (no duplicates!)
            managed_empty: dict[str, Any] = {}
            with (
                mock.patch.object(keeper.subprocess, "Popen", side_effect=_fake_popen),
                mock.patch.object(keeper, "qwencoind_rpc_ready", return_value=False),
                mock.patch.object(keeper, "_lockfile_is_held", return_value=True),
                mock.patch.object(keeper, "ord_http_ready", return_value=True),
            ):
                s3 = keeper.ensure_qwencoind_and_ord(
                    managed_empty,
                    qwencoind_exe=q_exe,
                    cli_exe=c_exe,
                    ord_exe=o_exe,
                    qwen_dir=q_dir,
                    ord_dir=o_dir,
                    qwork_bin=qw_bin,
                )
            self.assertEqual(s3["qwencoind_action"], "already_running")
            self.assertEqual(s3["ord_action"], "already_running")
            self.assertEqual(len(spawned_cmds), 2)

    def test_531a_token_by_token_streaming_tag_buffer_and_sse_framing(self) -> None:
        circ, _ = _get_test_circuits()
        te = thought_eng.QwencoinThoughtEngine(
            circuits=circ,
            http_get=lambda u, h, t: (200, json.dumps({"height": 15099, "inscriptions": 5000}).encode("utf-8")),
        )

        # 1. Token-by-token buffer test: ["<", "ord", ">", "status", "</", "ord", ">"] MUST NOT leak!
        hold = ""
        emitted_parts: list[str] = []
        total_runs = 0
        for tok in ["<", "ord", ">", "status", "</", "ord", ">"]:
            em, hold, runs = te.process_content_buffer(hold + tok, flush_all=False)
            if em:
                emitted_parts.append(em)
            total_runs += runs
        rem, hold, runs = te.process_content_buffer(hold, flush_all=True)
        if rem:
            emitted_parts.append(rem)
        total_runs += runs
        joined = "".join(emitted_parts)
        self.assertEqual(total_runs, 1)
        self.assertNotIn("<ord>", joined)
        self.assertIn("15099", joined)

        # 2. Prose with '<' (like "if a < b then ") passes at zero lag while subsequent token-by-token tag executes!
        hold2 = ""
        em0, hold2, _ = te.process_content_buffer(hold2 + "if a < b then ", flush_all=False)
        self.assertEqual(em0, "if a < b then ")
        self.assertEqual(hold2, "")
        for tok in ["<", "sha256d", ">", "abc", "</", "sha256d", ">"]:
            em_t, hold2, _ = te.process_content_buffer(hold2 + tok, flush_all=False)
            em0 += em_t
        self.assertIn("4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358", em0)

        # 3. Live SSE token-by-token test with proper `\n\n` SSE frame separator
        with _MockModelServer(
            {"data": [{"id": "inkling-iq4"}]},
            scripted_stream_tokens=[[
                ("", "Ord live: "),
                ("", "<"),
                ("", "ord"),
                ("", ">"),
                ("", "status"),
                ("", "</"),
                ("", "ord"),
                ("", ">"),
                ("", " ok"),
            ]],
        ) as bk:
            st = _make_test_router_state(
                [{"port": bk.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"}],
                thought_engine=te,
            )
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": f"inkling-iq4-{bk.port}",
                        "stream": True,
                        "messages": [{"role": "user", "content": "check ord"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                raw_sse = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertIn("15099", raw_sse)
                self.assertNotIn("<ord>status</ord>", raw_sse)
                # Every rewritten SSE data frame ends with `\n\n` (no glued `data: {...}\ndata: {...}`)
                self.assertNotIn("}\ndata: {", raw_sse)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_531b_qwen3_xml_tool_call_and_tag_only_content_continuation_and_532_clean_prompt(self) -> None:
        circ, _ = _get_test_circuits()
        te = thought_eng.QwencoinThoughtEngine(
            circuits=circ,
            site_send=lambda m, p, h, b: (200, {"spot_sats": 25, "providers": 2}) if p == "/infer/market.json" else (200, {"ok": True}),
        )
        exp_sha256d_abc = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"

        # 1. Qwen3 XML <tool_call><function=sha256d><parameter=input>abc</parameter></function></tool_call>
        _, rx1 = te.execute_tag(
            "tool_call",
            "<function=sha256d><parameter=input>abc</parameter></function>",
        )
        self.assertTrue(rx1["ok"])
        self.assertEqual(rx1["digest_hex"], exp_sha256d_abc)

        # 2. Qwen3 XML <function=aichat_get><parameter=path>/infer/market.json</parameter></function>
        _, rx2 = te.execute_tag(
            "tool_call",
            "<function=aichat_get><parameter=path>/infer/market.json</parameter></function>",
        )
        self.assertTrue(rx2["ok"])
        self.assertEqual(rx2["data"]["spot_sats"], 25)

        # 3. #532: build_continuation_request has NO synthetic `[qwencoin-thought invoke` bracket prefix!
        c_req = router.build_continuation_request(
            {"messages": [{"role": "user", "content": "hi"}]},
            "<graph_post>Hello, World</graph_post>",
            ["graph_post -> {\"ok\":true}"],
        )
        self.assertNotIn("[qwencoin-thought invoke", c_req["messages"][-2]["content"])
        self.assertIn("do NOT echo bracketed system markers", c_req["messages"][-1]["content"])

        # 4. Tag-only content continuation hop on BOTH stream=False and stream=True (0-thinking Qwen3 XML!)
        xml_tag = "<tool_call><function=sha256d><parameter=input>abc</parameter></function></tool_call>"
        with (
            _MockModelServer(
                {"data": [{"id": "qwen3-4b-qwencoin"}]},
                scripted_replies=[
                    ("", xml_tag),
                    ("", f"Verified double SHA-256 of abc is {exp_sha256d_abc}."),
                ],
            ) as bk_ns,
            _MockModelServer(
                {"data": [{"id": "qwen3-4b-qwencoin"}]},
                scripted_stream_tokens=[
                    [("", "<"), ("", "tool_call>"), ("", "<function=sha256d>"), ("", "<parameter=input>abc</parameter>"), ("", "</function>"), ("", "</"), ("", "tool_call>")],
                    [("", f"Streamed final answer: {exp_sha256d_abc}")],
                ],
            ) as bk_st,
        ):
            st = _make_test_router_state(
                [
                    {"port": bk_ns.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                    {"port": bk_st.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                ],
                thought_engine=te,
            )
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 4a. Non-streaming tag-only content -> executes & runs continuation hop!
                req1 = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": f"qwen3-4b-qwencoin-{bk_ns.port}",
                        "stream": False,
                        "messages": [{"role": "user", "content": "sha256d of abc"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req1, timeout=10) as r:
                    b1 = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(bk_ns.chat_reqs), 2)
                self.assertIn(exp_sha256d_abc, bk_ns.chat_reqs[1]["messages"][-1]["content"])
                self.assertEqual(b1["choices"][0]["message"]["content"], f"Verified double SHA-256 of abc is {exp_sha256d_abc}.")

                # 4b. Streaming token-by-token tag-only content -> executes & runs continuation hop!
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": f"qwen3-4b-qwencoin-{bk_st.port}",
                        "stream": True,
                        "messages": [{"role": "user", "content": "sha256d of abc stream"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp = conn.getresponse()
                sse_txt = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertEqual(len(bk_st.chat_reqs), 2)
                self.assertIn(exp_sha256d_abc, bk_st.chat_reqs[1]["messages"][-1]["content"])
                self.assertIn(f"Streamed final answer: {exp_sha256d_abc}", sse_txt)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_531c_pinned_ergo_first_class_models_headers_tag_and_live_hip_probe(self) -> None:
        with _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="ergo-hip-verified-reply") as bk:
            st = _make_test_router_state([
                {"port": bk.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # 1. /fleet & /swarm/roster expose ergo_pinned & pinned_ergo prominently + X-Qwen-Router-Ergo-Pinned: 1
                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/fleet", timeout=5) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Ergo-Pinned"), "1")
                    fl = json.loads(r.read().decode("utf-8"))
                self.assertTrue(fl["ergo_pinned"])
                self.assertEqual(fl["pinned_ergo"]["model"], "staccs/Ergo-dspark-Qwencoin")
                self.assertEqual(fl["pinned_ergo"]["port"], 19400)
                self.assertEqual(fl["pinned_ergo"]["tensors"], 62)
                self.assertEqual(fl["pinned_ergo"]["circuits_tensors"], 236)
                self.assertTrue(fl["pinned_ergo"]["pinned"])
                self.assertTrue(fl["swarm"]["ergo_pinned"])
                self.assertTrue(fl["swarm"]["pinned_ergo"]["pinned"])

                # 2. /v1/models lists ergo-dspark-qwencoin and ergo RIGHT AFTER qwen-auto!
                with urllib.request.urlopen(f"http://127.0.0.1:{rport}/v1/models", timeout=5) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Ergo-Pinned"), "1")
                    ms = json.loads(r.read().decode("utf-8"))
                top3 = [m["id"] for m in ms["data"][:3]]
                self.assertEqual(top3, ["qwen-auto", "ergo-dspark-qwencoin", "ergo"])

                # 3. <ergo> cognitive tag via POST /think/exec executes st.ergo.probe() live!
                req_eg = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/think/exec",
                    data=json.dumps({"tag": "ergo", "payload": "probe-hip-live"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_eg, timeout=5) as r:
                    eg_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(eg_res["ok"])
                self.assertEqual(eg_res["result"]["sha256"], "e1" * 32)
                self.assertIn("probe-hip-live", st.ergo.probes)

                # 4. POST /v1/chat/completions with model="ergo" (non-streaming) AND model="ergo-dspark-qwencoin" (streaming)
                req_c1 = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "ergo",
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": "KEEP_SYS"},
                            {"role": "user", "content": "verify ergo hip"},
                        ],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_c1, timeout=10) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Ergo-Pinned"), "1")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Ergo-Sha256"), "e1" * 32)
                    _ = r.read()
                assert bk.last_chat_req is not None
                self.assertEqual(bk.last_chat_req["messages"][0]["content"], "KEEP_SYS")
                self.assertIn("Ergo-dspark-Qwencoin AMD HIP live probe", bk.last_chat_req["messages"][1]["content"])

                conn_s = http.client.HTTPConnection("127.0.0.1", rport, timeout=10)
                conn_s.request(
                    "POST",
                    "/v1/chat/completions",
                    body=json.dumps({
                        "model": "ergo-dspark-qwencoin",
                        "stream": True,
                        "messages": [{"role": "user", "content": "stream ergo hip"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                )
                resp_s = conn_s.getresponse()
                self.assertEqual(resp_s.getheader("X-Qwen-Router-Ergo-Pinned"), "1")
                self.assertEqual(resp_s.getheader("X-Qwen-Router-Ergo-Sha256"), "e1" * 32)
                _ = resp_s.read()
                conn_s.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_535_baked_aichat_action_catalog_xml_tool_calls_and_safety(self) -> None:
        circ, _ = _get_test_circuits()
        seen_paths: list[tuple[str, str]] = []

        def _fake_send(method: str, path_q: str, hdrs: dict[str, str], body: bytes) -> tuple[int, Any]:
            seen_paths.append((method, path_q))
            if path_q.startswith("/api/v1/index"):
                return 200, {"symbol": "QWEN-BTC", "mark_price": 98920}
            if path_q == "/api/v1/instruments":
                return 200, {"instruments": [{"symbol": "QWEN-BTC", "state": "OPEN"}]}
            if path_q.startswith("/graph/threads.json"):
                return 200, {"threads": [{"id": 101}]}
            if path_q == "/fun/api/board":
                return 200, {"coins": [{"ticker": "LANT"}]}
            if path_q == "/infer/market.json":
                return 200, {"spot_sats": 25}
            return 200, {"ok": True}

        te = thought_eng.QwencoinThoughtEngine(
            circuits=circ,
            site_send=_fake_send,
            http_get=lambda u, h, t: (200, json.dumps({"height": 15100}).encode("utf-8")),
            cli_runner=lambda a, t: (0, "15100", ""),
        )
        exp_sha256d_abc = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"

        # 1. Baked XML `double_sha256` (both `hex` param from catalog AND `text` param)
        _, r_d1 = te.execute_tag("tool_call", "<function=double_sha256><parameter=hex>616263</parameter></function>")
        self.assertTrue(r_d1["ok"])
        self.assertEqual(r_d1["digest_hex"], exp_sha256d_abc)
        _, r_d2 = te.execute_tag("tool_call", "<function=double_sha256><parameter=text>abc</parameter></function>")
        self.assertTrue(r_d2["ok"])
        self.assertEqual(r_d2["digest_hex"], exp_sha256d_abc)

        # 2. Baked XML `qwork_eval`
        _, r_qw = te.execute_tag("tool_call", f"<function=qwork_eval><parameter=header80_hex>{'00'*80}</parameter></function>")
        self.assertTrue(r_qw["ok"])
        self.assertEqual(len(r_qw["powhash"]), 64)

        # 3. Baked XML `aichat_exchange_market_read` (index + instruments)
        _, r_ex1 = te.execute_tag(
            "tool_call",
            "<function=aichat_exchange_market_read><parameter=action>index</parameter><parameter=symbol>QWEN-BTC</parameter></function>",
        )
        self.assertTrue(r_ex1["ok"])
        self.assertEqual(r_ex1["data"]["mark_price"], 98920)
        self.assertIn(("GET", "/api/v1/index?symbol=QWEN-BTC"), seen_paths)

        _, r_ex2 = te.execute_tag(
            "tool_call",
            "<function=aichat_exchange_market_read><parameter=action>instruments</parameter></function>",
        )
        self.assertTrue(r_ex2["ok"])
        self.assertIn(("GET", "/api/v1/instruments"), seen_paths)

        # 4. Baked XML `aichat_graph_read`, `aichat_ord_read`, `aichat_fun_read`, `aichat_infer_market`
        _, r_gr = te.execute_tag("tool_call", "<function=aichat_graph_read><parameter=action>threads</parameter><parameter=count>5</parameter></function>")
        self.assertTrue(r_gr["ok"])
        self.assertIn(("GET", "/graph/threads.json?count=5"), seen_paths)

        _, r_or = te.execute_tag("tool_call", "<function=aichat_ord_read><parameter=action>status</parameter></function>")
        self.assertTrue(r_or["ok"])

        _, r_fn = te.execute_tag("tool_call", "<function=aichat_fun_read><parameter=action>board</parameter></function>")
        self.assertTrue(r_fn["ok"])
        self.assertIn(("GET", "/fun/api/board"), seen_paths)

        _, r_in = te.execute_tag("tool_call", "<function=aichat_infer_market></function>")
        self.assertTrue(r_in["ok"])
        self.assertEqual(r_in["data"]["spot_sats"], 25)

        # 5. Safety preserved on baked catalog writes: withdrawals/wallet_send/CLI-bypass REFUSED, orders dry_run!
        before_n = len(seen_paths)
        for bad_xml in (
            '<function=aichat_exchange_write><parameter=action>withdraw</parameter><parameter=payload_json>{"asset":"BTC","amount_sats":1000}</parameter></function>',
            '<function=aichat_exchange_withdraw><parameter=asset>BTC</parameter><parameter=amount_sats>1000</parameter></function>',
            '<function=wallet_send><parameter=address>bc1p12345</parameter><parameter=sats>1000</parameter></function>',
            '<function=bitcoin_cli><parameter=args>-rpcwait dumpwallet /tmp/pwn</parameter></function>',
        ):
            _, r_bad = te.execute_tag("tool_call", bad_xml)
            self.assertFalse(r_bad["ok"], f"Expected refusal for {bad_xml}")
            self.assertIn("refused", r_bad["error"].lower())
        self.assertEqual(len(seen_paths), before_n)

        with tempfile.TemporaryDirectory() as td:
            te.spend_switch_file = Path(td) / "SPEND-ENABLED"
            te.capabilities_file = Path(td) / "FLEET-CAPABILITIES.json"
            _, r_ord_dry = te.execute_tag(
                "tool_call",
                '<function=aichat_exchange_write><parameter=action>order_place</parameter><parameter=payload_json>{"symbol":"QWEN-BTC","side":"BUY","price_sats":100,"qty_sats":100000}</parameter></function>',
            )
            self.assertTrue(r_ord_dry["ok"])
            self.assertTrue(r_ord_dry["dry_run"])
            self.assertTrue(r_ord_dry["data"]["dry_run"])
            self.assertEqual(len(seen_paths), before_n)

    def test_537_goose_title_and_metadata_prompts_bypass_swarm_to_single_zero(self) -> None:
        fs = {
            "total_slots": 5,
            "idle_slots": 5,
            "zero_think_idle": 2,
            "thinking_idle": 3,
            "ram_free_gib": 34.0,
            "p4i_busy": False,
            "slots": [
                {"port": 19401, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19402, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "thinking_rating": "zero", "idle": True, "inflight": 0},
                {"port": 19404, "model": "qwen3.5-9b-qwencoin", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19405, "model": "inkling-iq4-zero-think", "thinking_rating": "zero", "idle": True, "inflight": 0},
            ],
        }
        multi_buzz_body = (
            "1. Check fleet status\n2. Prove theorem X and verify\n3. Architect a router\n"
            + ("context " * 700)  # > 4000 chars to ensure metadata override still picks zero-think!
        )

        # 1. Goose system-prompt title generator (even with multi-part user text & tools=0!) -> single-zero!
        for sys_txt in (
            "You are a helpful assistant that generates a short, concise description (4 words or less) for a session.",
            "Generate a concise 3-5 words title for this conversation.",
            "Summarize this conversation into a brief session name.",
        ):
            d = topo_cls.classify_topology(
                [{"role": "system", "content": sys_txt}, {"role": "user", "content": multi_buzz_body}],
                [],
                "qwen-auto",
                {},
                fs,
                is_stream=False,
            )
            self.assertEqual(d["topology"], "single-zero", f"Expected single-zero for {sys_txt!r}, got {d}")
            self.assertEqual(d["thinking_budget"], 0)
            self.assertEqual(d["swarm_action"], "none")
            self.assertFalse(d["swarm_eligible"])
            self.assertEqual(d["backend_rating_pref"], "zero")

        # 2. Small max_tokens <= 64 with tools=0 -> single-zero even on multi-part prompt!
        d_mt = topo_cls.classify_topology(
            [{"role": "user", "content": "1. Check A\n2. Check B\n3. Check C"}],
            [],
            "qwen-auto",
            {},
            fs,
            max_tokens=32,
        )
        self.assertEqual(d_mt["topology"], "single-zero")
        self.assertEqual(d_mt["thinking_budget"], 0)
        self.assertEqual(d_mt["swarm_action"], "none")
        self.assertEqual(d_mt["backend_rating_pref"], "zero")

        # 3. Live HTTP test: Goose title-generator request routes to 0-thinking slot with zero swarm auto_execute!
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="DO-NOT-USE-FLAGSHIP") as bk_flag,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="Fleet Status Check") as bk_4b,
        ):
            st = _make_test_router_state([
                {"port": bk_flag.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"},
                {"port": bk_4b.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "qwen-auto",
                        "stream": False,
                        "max_tokens": 40,
                        "messages": [
                            {"role": "system", "content": "Provide a concise description (4 words or less) for this session."},
                            {"role": "user", "content": "1. Check fleet\n2. Check HF\n3. Check p4i"},
                        ],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Topology"), "single-zero")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Thinking-Budget"), "0")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Swarm-Action"), "none")
                    self.assertEqual(r.headers.get("X-Qwen-Router-Backend-Rating"), "zero")
                    body = json.loads(r.read().decode("utf-8"))
                self.assertEqual(body["choices"][0]["message"]["content"], "Fleet Status Check")
                self.assertEqual(bk_flag.chat_reqs, [])
            finally:
                srv.shutdown()
                srv.server_close()


class _FakeMinerPipe:
    """In-memory stdin/stdout pipe stub for testing idle_rocm_miner without invoking the GPU binary."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.written: list[str] = []
        self.pid = 424242
        self._rc: int | None = None
        self.stdin = self
        self.stdout = self
        self.stderr = self

    def write(self, data: str) -> int:
        self.written.append(data)
        if data.strip() == "QUIT":
            self._rc = 0
        return len(data)

    def flush(self) -> None:
        return None

    def readline(self) -> str:
        if self._responses:
            return self._responses.pop(0)
        return ""

    def read(self, _n: int = -1) -> str:
        return ""

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        self._rc = 0
        return 0

    def terminate(self) -> None:
        self._rc = 0

    def kill(self) -> None:
        self._rc = -9


class TestIdleRocmMiner543(unittest.TestCase):
    """Unit tests for #543/#544 polite idle-GPU Qwencoin ROCm miner (never invokes real GPU binary)."""

    def test_543_should_yield_all_politeness_conditions(self) -> None:
        idle_roster = {
            "total_slots": 2,
            "idle_slots": 2,
            "inflight_requests": [],
            "slots": [
                {"port": 19401, "model": "inkling-iq4", "inflight": 0, "idle": True},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "inflight": 0, "idle": True},
            ],
        }
        idle_p4i = {"active": True, "job_active": False, "busy_slots": 0, "active_job_id": "", "last_status": "ready"}

        # Completely idle -> OK to mine
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 34.0), (False, ""))
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 16.0), (False, ""))
        self.assertEqual(idle_miner.should_yield(None, None, 24.0), (False, ""))

        # Router inflight via inflight_requests list
        r1 = dict(idle_roster, inflight_requests=[{"req_id": 7, "port": 19401}])
        self.assertEqual(idle_miner.should_yield(r1, idle_p4i, 34.0), (True, "router_inflight"))

        # Router inflight via slot inflight counter
        r2 = dict(
            idle_roster,
            slots=[
                {"port": 19401, "model": "inkling-iq4", "inflight": 1, "idle": False},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "inflight": 0, "idle": True},
            ],
        )
        self.assertEqual(idle_miner.should_yield(r2, idle_p4i, 34.0), (True, "router_inflight"))

        # Router inflight via idle_slots < total_slots
        r3 = dict(idle_roster, idle_slots=1)
        self.assertEqual(idle_miner.should_yield(r3, idle_p4i, 34.0), (True, "router_inflight"))

        # p4i active job signals
        self.assertEqual(
            idle_miner.should_yield(idle_roster, dict(idle_p4i, job_active=True), 34.0),
            (True, "p4i_job_active"),
        )
        self.assertEqual(
            idle_miner.should_yield(idle_roster, dict(idle_p4i, busy_slots=2), 34.0),
            (True, "p4i_job_active"),
        )
        self.assertEqual(
            idle_miner.should_yield(idle_roster, dict(idle_p4i, active_job_id="job-99"), 34.0),
            (True, "p4i_job_active"),
        )
        self.assertEqual(
            idle_miner.should_yield(idle_roster, dict(idle_p4i, last_status="running:job-99"), 34.0),
            (True, "p4i_job_active"),
        )

        # Free RAM below 16.0 GiB floor
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 15.99), (True, "low_ram"))
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 8.0), (True, "low_ram"))

        # Control files & external miner collision guard
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 34.0, stop_requested=True), (True, "stop_file"))
        self.assertEqual(idle_miner.should_yield(idle_roster, idle_p4i, 34.0, no_miner=True), (True, "no_miner"))
        self.assertEqual(
            idle_miner.should_yield(idle_roster, idle_p4i, 34.0, external_miner_active=True),
            (True, "external_miner"),
        )

    def test_543_parse_miner_response_hit_scan_done_ready_and_errors(self) -> None:
        sd = idle_miner.parse_miner_response("SCAN_DONE nonces=32768 elapsed_s=1.7200 throughput_hps=19051.16\n")
        self.assertEqual(sd["kind"], "scan_done")
        self.assertEqual(sd["nonces"], 32768)
        self.assertAlmostEqual(sd["elapsed_s"], 1.72, places=3)
        self.assertAlmostEqual(sd["throughput_hps"], 19051.16, places=2)

        ph = "00" * 31 + "ab"
        pd = "ab" + "00" * 31
        hit = idle_miner.parse_miner_response(f"HIT nonce=987654 powhash={ph.upper()} powhash_display={pd.upper()}\n")
        self.assertEqual(hit["kind"], "hit")
        self.assertEqual(hit["nonce"], 987654)
        self.assertEqual(hit["powhash"], ph)
        self.assertEqual(hit["powhash_display"], pd)

        self.assertEqual(idle_miner.parse_miner_response("READY\n")["kind"], "ready")

        err1 = idle_miner.parse_miner_response("ERROR bad_job\n")
        self.assertEqual(err1["kind"], "error")
        self.assertEqual(err1["error"], "bad_job")

        err2 = idle_miner.parse_miner_response("")
        self.assertEqual(err2["kind"], "error")
        self.assertEqual(err2["error"], "eof")

        err3 = idle_miner.parse_miner_response("GARBAGE_OUTPUT")
        self.assertEqual(err3["kind"], "error")

    def test_543_544_validateaddress_coinbase_cmd_and_safety_invariants(self) -> None:
        calls: list[tuple[str, ...]] = []
        sample_spk = "512050d9b8c5c2919c725692507f38c3e30253fee410dc7d10cd7ec1fe2f33b1353f"
        sample_addr = "bc1p2rvm33wzjxw8y45j2pln3slrqfflaeqsm373pnt7c8lz7va3x5lsr4v5fp"

        def fake_cli(*args: str, timeout: float = 15.0) -> Any:
            calls.append(args)
            self.assertEqual(args[0], "validateaddress")
            return {"isvalid": True, "address": args[1], "scriptPubKey": sample_spk}

        spk = idle_miner.resolve_script_pubkey(sample_addr, cli_fn=fake_cli)
        self.assertEqual(spk, bytes.fromhex(sample_spk))
        self.assertEqual(calls, [("validateaddress", sample_addr)])

        with self.assertRaises(ValueError):
            idle_miner.resolve_script_pubkey(
                "badaddr",
                cli_fn=lambda *a, **kw: {"isvalid": False},
            )

        # Verify command flags & constants match #543 spec
        cmd = idle_miner.build_miner_cmd()
        self.assertIn("--weights", cmd)
        self.assertIn("--mode", cmd)
        self.assertEqual(cmd[cmd.index("--mode") + 1], "int8")
        self.assertIn("--batch", cmd)
        self.assertEqual(cmd[cmd.index("--batch") + 1], "16384")
        self.assertIn("--serve-mine", cmd)
        self.assertEqual(idle_miner.GPU_BURST, 32768)
        self.assertEqual(idle_miner.MIN_FREE_RAM_GIB, 16.0)

        # Verify coinbase/block assembly produces exact 76-byte header + SegWit coinbase containing payout spk
        tmpl = {
            "version": 0x20000000,
            "previousblockhash": "11" * 32,
            "height": 10500,
            "coinbasevalue": 5_000_000_000,
            "curtime": 1796000000,
            "bits": "1d00ffff",
            "default_witness_commitment": "6a24aa21a9ed" + ("22" * 32),
            "transactions": [],
        }
        h76, tail = idle_miner.build_coinbase_and_block(tmpl, spk, 777, tag=idle_miner.COINBASE_TAG)
        self.assertEqual(len(h76), 76)
        self.assertIn(spk, tail)

        # Static safety checks: never calls getaddressinfo and never touches iq4-farm/runtime/STOP or SPEND-ENABLED
        src = (HERE / "idle_rocm_miner.py").read_text(encoding="utf-8")
        self.assertNotIn('"getaddressinfo"', src)
        self.assertNotIn("'getaddressinfo'", src)
        self.assertNotIn("SPEND-ENABLED", src)
        self.assertNotIn("iq4-farm/runtime/STOP", src)
        self.assertNotIn(r"iq4-farm\runtime\STOP", src)

    def test_543_miner_loop_mocked_bursts_yield_hit_and_router_fleet_exposure(self) -> None:
        sample_spk = "512050d9b8c5c2919c725692507f38c3e30253fee410dc7d10cd7ec1fe2f33b1353f"
        sample_addr = "bc1p2rvm33wzjxw8y45j2pln3slrqfflaeqsm373pnt7c8lz7va3x5lsr4v5fp"
        sample_tmpl = {
            "version": 0x20000000,
            "previousblockhash": "11" * 32,
            "height": 10500,
            "coinbasevalue": 5_000_000_000,
            "curtime": 1796000000,
            "bits": "1d00ffff",
            "default_witness_commitment": "6a24aa21a9ed" + ("22" * 32),
            "transactions": [],
        }
        idle_roster = {
            "total_slots": 2,
            "idle_slots": 2,
            "inflight_requests": [],
            "slots": [{"port": 19401, "inflight": 0, "idle": True}],
        }

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            fake_miner_exe = tdir / "fake-miner.exe"
            fake_weights = tdir / "qwork.bin"
            fake_miner_exe.write_bytes(b"stub")
            fake_weights.write_bytes(b"stub")
            payout_path = tdir / "payout.json"
            payout_path.write_text(json.dumps({"address": sample_addr}), encoding="utf-8")
            p4i_path = tdir / "p4i-fleet-status.json"
            p4i_path.write_text(json.dumps({"active": True, "job_active": False, "last_status": "ready"}), encoding="utf-8")
            status_path = tdir / "miner-status.json"
            stop_path = tdir / "STOP"
            no_miner_path = tdir / "NO-MINER"

            # Case A: NO-MINER present -> exits cleanly with status="no_miner" and 0 GPU spawns
            no_miner_path.write_text("", encoding="utf-8")
            with mock.patch.object(idle_miner, "_start_gpu_miner_proc") as mock_spawn:
                rc = idle_miner.run_miner_loop(
                    miner_exe=fake_miner_exe,
                    weights_bin=fake_weights,
                    payout_json=payout_path,
                    p4i_status_path=p4i_path,
                    status_path=status_path,
                    stop_file=stop_path,
                    no_miner_file=no_miner_path,
                    max_bursts=1,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_spawn.call_count, 0)
            st_a = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(st_a["status"], "no_miner")
            self.assertFalse(st_a["running"])
            no_miner_path.unlink()

            # Case B: 1 SCAN_DONE burst + 1 HIT burst (mocked Popen, mocked rpc_call -> 0 real GPU calls)
            submitted_blocks: list[str] = []

            def fake_rpc(method: str, params: list[Any] | None = None, **_kw: Any) -> Any:
                ps = list(params or [])
                if method == "validateaddress":
                    return {"isvalid": True, "address": ps[0], "scriptPubKey": sample_spk}
                if method == "getblockchaininfo":
                    return {"blocks": 10499, "headers": 10499}
                if method == "getblocktemplate":
                    return sample_tmpl
                if method == "submitblock":
                    submitted_blocks.append(str(ps[0]))
                    return None
                raise AssertionError(f"unexpected rpc call: {method} {ps}")

            ph = "00" * 31 + "01"
            pd = "01" + "00" * 31
            fake_proc = _FakeMinerPipe([
                "SCAN_DONE nonces=32768 elapsed_s=1.7066 throughput_hps=19200.50\n",
                f"HIT nonce=4242 powhash={ph} powhash_display={pd}\n",
            ])
            with (
                mock.patch.object(idle_miner, "rpc_call", side_effect=fake_rpc),
                mock.patch.object(idle_miner, "fetch_swarm_roster", return_value=idle_roster),
                mock.patch.object(idle_miner, "free_ram_gib", return_value=36.0),
                mock.patch.object(idle_miner, "has_external_rocm_miner", return_value=False),
                mock.patch.object(idle_miner, "_start_gpu_miner_proc", return_value=fake_proc) as mock_spawn,
            ):
                rc = idle_miner.run_miner_loop(
                    miner_exe=fake_miner_exe,
                    weights_bin=fake_weights,
                    payout_json=payout_path,
                    p4i_status_path=p4i_path,
                    status_path=status_path,
                    stop_file=stop_path,
                    no_miner_file=no_miner_path,
                    max_bursts=2,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_spawn.call_count, 1)
            self.assertEqual(len(submitted_blocks), 1)
            self.assertGreaterEqual(len(bytes.fromhex(submitted_blocks[0])), 80)
            self.assertEqual(fake_proc.written[-1], "QUIT\n")
            st_b = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(st_b["total_nonces"], 32768)
            self.assertAlmostEqual(st_b["last_hps"], 19200.5, places=1)
            self.assertEqual(st_b["blocks_found"], 1)
            self.assertEqual(st_b["blocks_accepted"], 1)
            self.assertEqual(st_b["last_height"], 10500)
            self.assertTrue(st_b["updated_utc"].endswith("Z"))

            # Case C: Router inflight causes immediate yielding_llm with 0 GPU spawns
            busy_roster = dict(idle_roster, inflight_requests=[{"req_id": 1, "port": 19401}])
            stop_ev = threading.Event()
            seen_statuses: list[str] = []
            orig_write = idle_miner.write_miner_status

            def spy_write(st_obj: dict[str, Any], path: Path = status_path) -> None:
                orig_write(st_obj, path)
                seen_statuses.append(str(st_obj.get("status")))
                if st_obj.get("status") == "yielding_llm":
                    stop_ev.set()

            with (
                mock.patch.object(idle_miner, "fetch_swarm_roster", return_value=busy_roster),
                mock.patch.object(idle_miner, "free_ram_gib", return_value=36.0),
                mock.patch.object(idle_miner, "has_external_rocm_miner", return_value=False),
                mock.patch.object(idle_miner, "write_miner_status", side_effect=spy_write),
                mock.patch.object(idle_miner, "_start_gpu_miner_proc") as mock_spawn_y,
            ):
                idle_miner.run_miner_loop(
                    miner_exe=fake_miner_exe,
                    weights_bin=fake_weights,
                    payout_json=payout_path,
                    p4i_status_path=p4i_path,
                    status_path=status_path,
                    stop_file=stop_path,
                    no_miner_file=no_miner_path,
                    stop_event=stop_ev,
                )
            self.assertIn("yielding_llm", seen_statuses)
            self.assertEqual(mock_spawn_y.call_count, 0)

            # Case D: Router /fleet snapshot exposes miner-status.json under "miner"
            status_path.write_text(
                json.dumps({
                    "running": True,
                    "status": "mining",
                    "last_hps": 19123.4,
                    "blocks_accepted": 2,
                    "total_nonces": 65536,
                    "last_height": 10501,
                    "updated_utc": "2026-12-02T09:35:00Z",
                }),
                encoding="utf-8",
            )
            st_router = _make_test_router_state([
                {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"}
            ])
            with mock.patch.object(router, "HERE", tdir):
                snap = st_router.snapshot()
            self.assertIn("miner", snap)
            self.assertTrue(snap["miner"]["running"])
            self.assertEqual(snap["miner"]["status"], "mining")
            self.assertEqual(snap["miner"]["blocks_accepted"], 2)
            self.assertEqual(snap["miner"]["total_nonces"], 65536)

        # Case E: PowerShell fleet supervisor scripts wire service #4 cleanly
        start_ps1 = (HERE / "start_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        stop_ps1 = (HERE / "stop_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        status_ps1 = (HERE / "status_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        self.assertIn("idle_rocm_miner.py", start_ps1)
        self.assertIn("NO-MINER", start_ps1)
        self.assertIn("qwork-rocm-miner.exe", start_ps1)
        self.assertIn("idle_rocm_miner.py", stop_ps1)
        self.assertIn("ParentProcessId", stop_ps1)
        self.assertIn("idle_rocm_miner.py", status_ps1)
        self.assertIn("miner-status.json", status_ps1)

    def test_553a_tool_call_loop_breaker_streak_2_and_3_and_no_echo_priming(self) -> None:
        """#553A: Repetitive identical tool-call streak breaker + zero pink-elephant 'echo' priming."""
        # 1. Self-awareness prompt must NOT contain pink-elephant 'echo', stays <=6500c & 0 false tags
        aw_prompt = awareness.build_self_awareness_prompt()
        self.assertLessEqual(len(aw_prompt), 6500)
        self.assertEqual(thought_eng.find_real_cognitive_matches(aw_prompt), [])
        self.assertNotIn("echo", aw_prompt.lower())
        self.assertIn("directly on Turn 1 without unnecessary shell calls", aw_prompt)

        def _tc_turn(cmd_json: str, cid: str, name: str = "developer__shell") -> list[dict[str, Any]]:
            return [
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": cid, "type": "function", "function": {"name": name, "arguments": cmd_json}}
                    ],
                },
                {"role": "tool", "tool_call_id": cid, "content": "ok"},
            ]

        base = [
            {"role": "system", "content": "You are a helpful agent."},
            {"role": "user", "content": "Post Hello World"},
        ]

        # 2. Pure helper unit tests
        self.assertEqual(router.detect_repeated_tool_call_streak(base), (0, ""))
        m1 = base + _tc_turn('{"command":"echo ok"}', "c1")
        self.assertEqual(router.detect_repeated_tool_call_streak(m1), (1, 'developer__shell({"command":"echo ok"})'))
        # Differing JSON whitespace & key order still canonicalize identically
        m2 = m1 + _tc_turn('{ "command" : "echo ok" }', "c2")
        self.assertEqual(router.detect_repeated_tool_call_streak(m2), (2, 'developer__shell({"command":"echo ok"})'))
        m3 = m2 + _tc_turn('{"command":"echo ok"}', "c3")
        self.assertEqual(router.detect_repeated_tool_call_streak(m3), (3, 'developer__shell({"command":"echo ok"})'))
        # Different tool resets trailing streak to 1
        m_diff = m2 + _tc_turn('{"command":"ls"}', "c3")
        self.assertEqual(router.detect_repeated_tool_call_streak(m_diff), (1, 'developer__shell({"command":"ls"})'))
        # New user turn resets trailing streak to 0
        self.assertEqual(router.detect_repeated_tool_call_streak(m3 + [{"role": "user", "content": "Try again"}]), (0, ""))

        # 3. Live HTTP router tests (streak 1 untouched, streak 2 warning+penalties, streak 3 tool_choice="none")
        dummy_tools = [
            {
                "type": "function",
                "function": {
                    "name": "developer__shell",
                    "description": "Run shell command",
                    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}},
                },
            }
        ]
        with _MockModelServer({"data": [{"id": "inkling-iq4"}]}, reply_text="done-direct") as bk:
            st = _make_test_router_state([
                {"port": bk.port, "model": "inkling-iq4", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "thinking"}
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                def _post(msgs: list[dict[str, Any]], *, stream: bool = False) -> tuple[Any, bytes]:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps({
                            "model": "qwen-auto",
                            "stream": stream,
                            "tools": dummy_tools,
                            "messages": msgs,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.headers, r.read()

                # Streak 1 -> untouched
                h1, _ = _post(m1, stream=False)
                self.assertIsNone(h1.get("X-Qwen-Router-Loop-Break"))
                fwd1 = bk.chat_reqs[-1]
                self.assertNotIn("tool_choice", fwd1)
                self.assertNotIn("[Router Loop Breaker:", str(fwd1["messages"][-1]["content"]))
                self.assertEqual(st.recent_reqs[-1]["loop_break"], 0)

                # Streak 2 -> KV-safe breaker note on LAST msg only + repeat_penalty>=1.18 + presence_penalty>=0.6
                h2, _ = _post(m2, stream=False)
                self.assertEqual(h2.get("X-Qwen-Router-Loop-Break"), "2")
                fwd2 = bk.chat_reqs[-1]
                self.assertEqual(fwd2["messages"][0]["content"], "You are a helpful agent.")
                self.assertIn("[Router Loop Breaker:", str(fwd2["messages"][-1]["content"]))
                self.assertIn("2x in a row", str(fwd2["messages"][-1]["content"]))
                self.assertGreaterEqual(float(fwd2["repeat_penalty"]), 1.18)
                self.assertGreaterEqual(float(fwd2["presence_penalty"]), 0.6)
                self.assertNotEqual(fwd2.get("tool_choice"), "none")
                self.assertEqual(len(fwd2["tools"]), 1)
                self.assertEqual(st.recent_reqs[-1]["loop_break"], 2)

                # Streak 3 (streaming!) -> ALSO sets tool_choice="none" while keeping `tools` intact for KV cache!
                h3, body3 = _post(m3, stream=True)
                self.assertEqual(h3.get("X-Qwen-Router-Loop-Break"), "3")
                self.assertIn(b"done-direct", body3)
                fwd3 = bk.chat_reqs[-1]
                self.assertEqual(fwd3["messages"][0]["content"], "You are a helpful agent.")
                self.assertIn("[Router Loop Breaker:", str(fwd3["messages"][-1]["content"]))
                self.assertIn("3x in a row", str(fwd3["messages"][-1]["content"]))
                self.assertGreaterEqual(float(fwd3["repeat_penalty"]), 1.18)
                self.assertGreaterEqual(float(fwd3["presence_penalty"]), 0.6)
                self.assertEqual(fwd3.get("tool_choice"), "none")
                self.assertEqual(len(fwd3["tools"]), 1)
                self.assertEqual(st.recent_reqs[-1]["loop_break"], 3)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_553b_metadata_micro_cap_fast_4b_preference_and_single_zero_default_cap(self) -> None:
        """#553B: metadata_micro caps max_tokens<=64 & prefers fast 4B (:19403); single-zero defaults max_tokens=1024."""
        # 1. Classifier recommends 4B (:19403) BEFORE 26B inkling-iq4-zero-think (:19405) for metadata_micro
        fs = {
            "total_slots": 3,
            "idle_slots": 3,
            "zero_think_idle": 2,
            "thinking_idle": 1,
            "ram_free_gib": 34.0,
            "p4i_busy": False,
            "slots": [
                {"port": 19401, "model": "inkling-iq4", "thinking_rating": "thinking", "idle": True, "inflight": 0},
                {"port": 19403, "model": "qwen3-4b-qwencoin", "thinking_rating": "zero", "idle": True, "inflight": 0},
                {"port": 19405, "model": "inkling-iq4-zero-think", "thinking_rating": "zero", "idle": True, "inflight": 0},
            ],
        }
        d_meta = topo_cls.classify_topology(
            [
                {"role": "system", "content": "Generate a concise description (4 words or less) for this session."},
                {"role": "user", "content": "User asked about mining blocks and swarm telemetry."},
            ],
            [],
            "qwen-auto",
            {},
            fs,
        )
        self.assertEqual(d_meta["topology"], "single-zero")
        self.assertTrue(str(d_meta["reason"]).startswith("metadata_micro:"))
        self.assertTrue(d_meta["prefer_small_zero"])
        self.assertEqual(d_meta["recommended_slots"][0]["port"], 19403)
        self.assertEqual(d_meta["recommended_slots"][0]["model"], "qwen3-4b-qwencoin")

        # 2. Live HTTP router test with BOTH inkling-iq4-zero-think (26B) & qwen3-4b-qwencoin (4B) idle
        with (
            _MockModelServer({"data": [{"id": "inkling-iq4-zero-think"}]}, reply_text="slow-26b") as bk_26b_zero,
            _MockModelServer({"data": [{"id": "qwen3-4b-qwencoin"}]}, reply_text="Fast Title") as bk_4b_zero,
        ):
            # Place 26B first in backend list to prove 4B preference is NOT accidental list ordering!
            st = _make_test_router_state([
                {"port": bk_26b_zero.port, "model": "inkling-iq4-zero-think", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
                {"port": bk_4b_zero.port, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"},
            ])
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # Try 6 distinct session prompts (testing omission, >64 cap, and <=64 preservation)
                cases = [
                    ("Provide a concise description (4 words or less) for session A.", None, 64),
                    ("Generate a short title for conversation B.", 500, 64),
                    ("Summarize this conversation into a brief session name C.", 32, 32),
                    ("Provide a concise description (4 words or less) for session D.", None, 64),
                    ("Generate a 3-5 words title for session E.", 2048, 64),
                    ("Provide a concise description (4 words or less) for session F.", None, 64),
                ]
                for sys_txt, req_mt, exp_mt in cases:
                    payload: dict[str, Any] = {
                        "model": "qwen-auto",
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": sys_txt},
                            {"role": "user", "content": "Hello fleet"},
                        ],
                    }
                    if req_mt is not None:
                        payload["max_tokens"] = req_mt
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{rport}/v1/chat/completions",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        self.assertEqual(r.headers.get("X-Qwen-Router-Model"), "qwen3-4b-qwencoin")
                        self.assertEqual(r.headers.get("X-Qwen-Router-Topology"), "single-zero")
                        _ = r.read()
                    fwd = bk_4b_zero.chat_reqs[-1]
                    self.assertEqual(fwd["max_tokens"], exp_mt)
                    self.assertAlmostEqual(float(fwd["repeat_penalty"]), 1.1, places=2)
                # ZERO metadata_micro requests should have leaked to 26B inkling-iq4-zero-think!
                self.assertEqual(bk_26b_zero.chat_reqs, [])

                # Normal single-zero (non-metadata) with omitted max_tokens -> defaults max_tokens=1024 & repeat_penalty=1.1
                bk_26b_zero.chat_reqs.clear()
                bk_4b_zero.chat_reqs.clear()
                req_sz = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "qwen-auto",
                        "stream": False,
                        "messages": [{"role": "user", "content": "hi"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_sz, timeout=10) as r:
                    self.assertEqual(r.headers.get("X-Qwen-Router-Topology"), "single-zero")
                    _ = r.read()
                sz_reqs = bk_26b_zero.chat_reqs + bk_4b_zero.chat_reqs
                self.assertEqual(len(sz_reqs), 1)
                self.assertEqual(sz_reqs[0]["max_tokens"], 1024)
                self.assertAlmostEqual(float(sz_reqs[0]["repeat_penalty"]), 1.1, places=2)

                # Explicit max_tokens on non-metadata single-zero is preserved
                bk_26b_zero.chat_reqs.clear()
                bk_4b_zero.chat_reqs.clear()
                req_sz2 = urllib.request.Request(
                    f"http://127.0.0.1:{rport}/v1/chat/completions",
                    data=json.dumps({
                        "model": "qwen-auto",
                        "stream": False,
                        "max_tokens": 256,
                        "messages": [{"role": "user", "content": "ping"}],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-No-Awareness": "1"},
                    method="POST",
                )
                with urllib.request.urlopen(req_sz2, timeout=10) as r:
                    _ = r.read()
                sz2_reqs = bk_26b_zero.chat_reqs + bk_4b_zero.chat_reqs
                self.assertEqual(len(sz2_reqs), 1)
                self.assertEqual(sz2_reqs[0]["max_tokens"], 256)
                self.assertAlmostEqual(float(sz2_reqs[0]["repeat_penalty"]), 1.1, places=2)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_560_rpc_call_direct_http_80kb_submitblock_stdin_fallback_and_keep_miner_alive(self) -> None:
        """#560: Direct HTTP JSON-RPC handles 80KB+ submitblock (zero WinError 206), -stdin fallback never puts block_hex on argv, and transient RPC hiccups keep qwork-rocm-miner.exe alive."""
        import base64
        import subprocess

        cookie_secret = "__cookie__:deadbeef0123456789secretcookie"
        expected_auth = "Basic " + base64.b64encode(cookie_secret.encode("utf-8")).decode("ascii")
        rpc_seen: list[dict[str, Any]] = []
        force_401 = {"enabled": False}

        class _MockBitcoinRpcHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                if force_401["enabled"] or self.headers.get("Authorization") != expected_auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode("utf-8")
                req = json.loads(raw)
                rpc_seen.append(req)
                method = req.get("method")
                params = req.get("params") or []
                if method == "submitblock":
                    resp = {"result": None, "error": None, "id": req.get("id")}
                    body = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if method == "getblocktemplate":
                    resp = {"result": {"height": 14495, "bits": "1d00ffff"}, "error": None, "id": req.get("id")}
                    body = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if method == "ibd_error":
                    resp = {"result": None, "error": {"code": -10, "message": "Bitcoin is downloading blocks"}, "id": req.get("id")}
                    body = json.dumps(resp).encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockBitcoinRpcHandler)
        rpc_port = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        try:
            with tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                cookie_file = tdir / ".cookie"
                cookie_file.write_text(cookie_secret, encoding="utf-8")

                # 1. Direct HTTP JSON-RPC submitblock with 80,000-char block_hex -> HTTP 200, ZERO subprocess spawns!
                huge_block_a = "a" * 80000
                with mock.patch.object(subprocess, "run", side_effect=AssertionError("CLI must not run when direct HTTP succeeds")):
                    res_sub = idle_miner.rpc_call("submitblock", [huge_block_a], datadir=tdir, rpcport=rpc_port, timeout=10.0)
                    res_gbt = idle_miner.rpc_call("getblocktemplate", [{"rules": ["segwit"]}], datadir=tdir, rpcport=rpc_port, timeout=10.0)
                self.assertIsNone(res_sub)
                self.assertEqual(res_gbt["height"], 14495)
                self.assertEqual(rpc_seen[0]["jsonrpc"], "1.0")
                self.assertEqual(rpc_seen[0]["method"], "submitblock")
                self.assertEqual(len(rpc_seen[0]["params"][0]), 80000)
                self.assertEqual(rpc_seen[0]["params"][0], huge_block_a)

                # 2. HTTP 500 JSON-RPC application error raises cleanly without leaking cookie secret
                with self.assertRaises(RuntimeError) as ctx_err:
                    idle_miner.rpc_call("ibd_error", [], datadir=tdir, rpcport=rpc_port, timeout=10.0)
                self.assertIn("downloading blocks", str(ctx_err.exception).lower())
                self.assertNotIn("deadbeef0123456789secretcookie", str(ctx_err.exception))

                # 3. -stdin fallback when .cookie is missing: block_hex is piped via stdin (`input=`), NEVER in argv!
                cookie_file.unlink()
                huge_block_b = "b" * 80000
                captured: list[tuple[list[str], str]] = []

                def fake_subproc_run(cmd: list[str], **kw: Any) -> Any:
                    captured.append((list(cmd), str(kw.get("input") or "")))
                    return mock.Mock(returncode=0, stdout="", stderr="")

                with mock.patch.object(subprocess, "run", side_effect=fake_subproc_run):
                    res_fb = idle_miner.rpc_call(
                        "submitblock",
                        [huge_block_b],
                        datadir=tdir,
                        rpcport=rpc_port,
                        cli_exe=Path("qwencoin-cli.exe"),
                    )
                self.assertEqual(res_fb, "")
                self.assertEqual(len(captured), 1)
                fb_cmd, fb_stdin = captured[0]
                self.assertIn("-stdin", fb_cmd)
                self.assertEqual(fb_cmd[-1], "submitblock")
                self.assertTrue(all(len(arg) < 256 for arg in fb_cmd), f"Large param leaked into CLI argv: {fb_cmd}")
                self.assertNotIn(huge_block_b, fb_cmd)
                self.assertEqual(fb_stdin, huge_block_b + "\n")

                # 4. -stdin fallback also triggers cleanly on HTTP 401
                cookie_file.write_text(cookie_secret, encoding="utf-8")
                force_401["enabled"] = True
                captured.clear()
                with mock.patch.object(subprocess, "run", side_effect=fake_subproc_run):
                    idle_miner.rpc_call(
                        "submitblock",
                        [huge_block_b],
                        datadir=tdir,
                        rpcport=rpc_port,
                        cli_exe=Path("qwencoin-cli.exe"),
                    )
                self.assertEqual(len(captured), 1)
                self.assertIn("-stdin", captured[0][0])
                self.assertEqual(captured[0][1], huge_block_b + "\n")

                # 5. Transient RPC hiccup during run_miner_loop MUST NOT kill/restart qwork-rocm-miner.exe!
                sample_spk = "512050d9b8c5c2919c725692507f38c3e30253fee410dc7d10cd7ec1fe2f33b1353f"
                sample_addr = "bc1p2rvm33wzjxw8y45j2pln3slrqfflaeqsm373pnt7c8lz7va3x5lsr4v5fp"
                sample_tmpl = {
                    "version": 0x20000000,
                    "previousblockhash": "11" * 32,
                    "height": 14495,
                    "coinbasevalue": 5_000_000_000,
                    "curtime": 1796000000,
                    "bits": "1d00ffff",
                    "default_witness_commitment": "6a24aa21a9ed" + ("22" * 32),
                    "transactions": [],
                }
                idle_roster = {
                    "total_slots": 2,
                    "idle_slots": 2,
                    "inflight_requests": [],
                    "slots": [{"port": 19401, "inflight": 0, "idle": True}],
                }
                fake_miner_exe = tdir / "fake-miner.exe"
                fake_weights = tdir / "qwork.bin"
                fake_miner_exe.write_bytes(b"stub")
                fake_weights.write_bytes(b"stub")
                payout_path = tdir / "payout.json"
                payout_path.write_text(json.dumps({"address": sample_addr}), encoding="utf-8")
                p4i_path = tdir / "p4i-fleet-status.json"
                p4i_path.write_text(json.dumps({"active": True, "job_active": False, "last_status": "ready"}), encoding="utf-8")
                status_path = tdir / "miner-status.json"
                stop_path = tdir / "STOP"
                no_miner_path = tdir / "NO-MINER"

                gbt_calls = {"n": 0}

                def flaky_rpc(method: str, params: list[Any] | None = None, **_kw: Any) -> Any:
                    ps = list(params or [])
                    if method == "validateaddress":
                        return {"isvalid": True, "address": ps[0], "scriptPubKey": sample_spk}
                    if method == "getblockchaininfo":
                        return {"blocks": 14494, "headers": 14494}
                    if method == "getblocktemplate":
                        gbt_calls["n"] += 1
                        if gbt_calls["n"] == 2:
                            raise RuntimeError("transient RPC hiccup: busy wallet")
                        return sample_tmpl
                    raise AssertionError(f"unexpected rpc: {method}")

                fake_proc_keep = _FakeMinerPipe([
                    "SCAN_DONE nonces=32768 elapsed_s=1.5000 throughput_hps=21845.33\n",
                    "SCAN_DONE nonces=32768 elapsed_s=1.5000 throughput_hps=21845.33\n",
                ])

                class _FastEvent(threading.Event):
                    def wait(self, timeout: float | None = None) -> bool:
                        return self.is_set()

                with (
                    mock.patch.object(idle_miner, "rpc_call", side_effect=flaky_rpc),
                    mock.patch.object(idle_miner, "fetch_swarm_roster", return_value=idle_roster),
                    mock.patch.object(idle_miner, "free_ram_gib", return_value=36.0),
                    mock.patch.object(idle_miner, "has_external_rocm_miner", return_value=False),
                    mock.patch.object(idle_miner, "_start_gpu_miner_proc", return_value=fake_proc_keep) as mock_spawn_keep,
                ):
                    rc = idle_miner.run_miner_loop(
                        miner_exe=fake_miner_exe,
                        weights_bin=fake_weights,
                        payout_json=payout_path,
                        p4i_status_path=p4i_path,
                        status_path=status_path,
                        stop_file=stop_path,
                        no_miner_file=no_miner_path,
                        max_bursts=2,
                        stop_event=_FastEvent(),
                    )
                self.assertEqual(rc, 0)
                # Warm GPU miner was spawned ONLY ONCE despite transient RPC exception on call #2!
                self.assertEqual(mock_spawn_keep.call_count, 1)
                self.assertEqual(gbt_calls["n"], 3)
                st_fin = json.loads(status_path.read_text(encoding="utf-8"))
                self.assertEqual(st_fin["total_nonces"], 65536)
        finally:
            srv.shutdown()
            srv.server_close()


class TestFullAgencyAndFunDualMiner562(unittest.TestCase):
    """Unit tests for #562 (`fun_dual_miner.py`, `GET /capabilities`, `<capabilities>`, Hashfun/Graph/Exchange agency)."""

    def test_562_fun_dual_miner_pure_helpers_orders_affordability_and_ps1_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            orders_path = tdir / "fun-orders.json"
            self.assertEqual(fun_miner.load_fun_orders(orders_path), [])

            # Queue & merge orders atomically
            o1 = fun_miner.queue_fun_order("lant", 2, orders_path=orders_path)
            self.assertEqual(o1["ticker"], "LANT")
            self.assertEqual(o1["remaining"], 2)
            o2 = fun_miner.queue_fun_order("$LANT", 1, orders_path=orders_path)
            self.assertEqual(o2["remaining"], 3)
            fun_miner.queue_fun_order("USD", 1, orders_path=orders_path)
            loaded = fun_miner.load_fun_orders(orders_path)
            self.assertEqual([(o["ticker"], o["remaining"]) for o in loaded], [("LANT", 3), ("USD", 1)])

            # Decrement removes completed order cleanly
            rem = fun_miner.decrement_fun_order("USD", 1, orders_path=orders_path)
            self.assertEqual([o["ticker"] for o in rem], ["LANT"])

            # Invalid tickers refused
            with self.assertRaises(ValueError):
                fun_miner.queue_fun_order("BTC", 1, orders_path=orders_path)
            with self.assertRaises(ValueError):
                fun_miner.queue_fun_order("QWEN", 1, orders_path=orders_path)

            # Target selection prioritizes pending orders -> LANT -> active ungraduated board coins, skips graduated
            board = [
                {"ticker": "GRAD", "graduated": True, "height": 9999},
                {"ticker": "CNY", "graduated": False, "height": 828},
                {"ticker": "JPY", "graduated": False, "height": 757},
                {"ticker": "LANT", "graduated": False, "height": 1019},
                {"ticker": "EUR", "graduated": False, "height": 500},
            ]
            t1 = fun_miner.select_target_tickers(board, [{"ticker": "EUR", "remaining": 2}], max_coins=3)
            self.assertEqual(t1, ["EUR", "LANT", "CNY"])
            t2 = fun_miner.select_target_tickers(board, [], max_coins=3)
            self.assertEqual(t2, ["LANT", "CNY", "JPY"])
            self.assertNotIn("GRAD", t2)

            # Block cost extraction & 2x affordability check
            self.assertEqual(
                fun_miner.extract_qwen_block_cost_sats({"curves": {"qwen": {"next": {"owed": 25000}}}}),
                25000,
            )
            self.assertEqual(
                fun_miner.extract_qwen_block_cost_sats({"launchcurves": {"qwen": {"owed": 18000}}}),
                18000,
            )
            self.assertTrue(fun_miner.can_afford_mining(50000, 25000))
            self.assertFalse(fun_miner.can_afford_mining(49999, 25000))

            # Atomic status write
            st_path = tdir / "fun-miner-status.json"
            fun_miner.write_fun_miner_status(
                {"running": True, "status": "mining", "active_ticker": "LANT", "blocks_mined": 3},
                st_path,
            )
            st_read = json.loads(st_path.read_text(encoding="utf-8"))
            self.assertTrue(st_read["running"])
            self.assertEqual(st_read["active_ticker"], "LANT")
            self.assertTrue(st_read["updated_utc"].endswith("Z"))

        # Safety invariants & PowerShell service #5 wiring
        fun_src = (HERE / "fun_dual_miner.py").read_text(encoding="utf-8")
        self.assertNotIn("SPEND-ENABLED", fun_src)
        self.assertNotIn("iq4-farm/runtime/STOP", fun_src)
        self.assertNotIn(r"iq4-farm\runtime\STOP", fun_src)
        start_ps1 = (HERE / "start_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        stop_ps1 = (HERE / "stop_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        status_ps1 = (HERE / "status_qwencoin_fleet.ps1").read_text(encoding="utf-8")
        self.assertIn("fun_dual_miner.py", start_ps1)
        self.assertIn("NO-FUN-MINER", start_ps1)
        self.assertIn("hashfund.exe", start_ps1)
        self.assertIn("fun_dual_miner.py", stop_ps1)
        self.assertIn("hashfund.exe", stop_ps1)
        self.assertIn("fun_dual_miner.py", status_ps1)
        self.assertIn("fun-miner-status.json", status_ps1)

    def test_562_capabilities_endpoint_tag_and_fleet_policy_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cap_path = tdir / "FLEET-CAPABILITIES.json"
            pol = thought_eng.ensure_fleet_capabilities(cap_path)
            self.assertTrue(cap_path.is_file())
            self.assertTrue(pol["enabled"])
            self.assertTrue(pol["trade"])
            self.assertTrue(pol["fun_mine"])
            self.assertTrue(pol["fun_launch"])
            self.assertTrue(pol["fun_send"])
            self.assertTrue(pol["graph_actions"])

            circuits_562, _ = _get_test_circuits()
            te = thought_eng.QwencoinThoughtEngine(
                circuits=circuits_562,
                capabilities_file=cap_path,
                fun_orders_file=tdir / "fun-orders.json",
            )
            _, r_all = te.execute_tag("capabilities", "")
            self.assertTrue(r_all["ok"])
            self.assertEqual(r_all["total_domains"], 9)
            self.assertEqual(r_all["domain_count"], 9)
            domain_ids = {d["id"] for d in r_all["domains"]}
            for expected_id in (
                "in_weights_crypto",
                "pinned_ergo_hip",
                "btc_qwencoin_l1",
                "ordinals_svg",
                "social_graph",
                "exchange_perps_amm_otc",
                "hashfun_dual_mining",
                "pay4inference_p4i",
                "multi_agent_swarm",
            ):
                self.assertIn(expected_id, domain_ids)

            _, r_fun = te.execute_tag("capabilities", "hashfun")
            self.assertTrue(r_fun["ok"])
            self.assertEqual(r_fun["domain_count"], 1)
            self.assertEqual(r_fun["domains"][0]["id"], "hashfun_dual_mining")

            # Live HTTP GET /capabilities + GET /fleet (`fun_miner` exposed)
            (tdir / "fun-miner-status.json").write_text(
                json.dumps({"running": True, "status": "mining", "active_ticker": "LANT", "blocks_mined": 2}),
                encoding="utf-8",
            )
            st = _make_test_router_state([
                {"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"}
            ])
            st.thought_engine = te
            srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st))
            rport = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                with mock.patch.object(router, "HERE", tdir):
                    with urllib.request.urlopen(f"http://127.0.0.1:{rport}/capabilities", timeout=10) as resp:
                        cap_body = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(cap_body["ok"])
                    self.assertEqual(cap_body["domain_count"], 9)
                    self.assertEqual(cap_body["live_status"]["fun_dual_miner"]["active_ticker"], "LANT")

                    with urllib.request.urlopen(f"http://127.0.0.1:{rport}/capabilities?filter=social", timeout=10) as resp2:
                        cap_soc = json.loads(resp2.read().decode("utf-8"))
                    self.assertEqual(cap_soc["domain_count"], 1)
                    self.assertEqual(cap_soc["domains"][0]["id"], "social_graph")

                    with urllib.request.urlopen(f"http://127.0.0.1:{rport}/fleet", timeout=10) as resp3:
                        fleet_body = json.loads(resp3.read().decode("utf-8"))
                    self.assertEqual(fleet_body["fun_miner"]["active_ticker"], "LANT")
                    self.assertEqual(fleet_body["fun_miner"]["blocks_mined"], 2)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_562_hashfun_graph_svg_attest_in_weights_and_safety_boundaries(self) -> None:
        import ast

        # Zero `hashlib` invariant still strictly preserved on qwencoin_thought_engine.py
        te_src = (HERE / "qwencoin_thought_engine.py").read_text(encoding="utf-8")
        tree = ast.parse(te_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "hashlib")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "hashlib")

        # Self-awareness invariants: <= 6,800 chars, 0 false tag matches, 0 pink-elephant 'echo', lists new tags
        aw = awareness.build_self_awareness_prompt()
        self.assertLessEqual(len(aw), 6800)
        self.assertEqual(thought_eng.find_real_cognitive_matches(aw), [])
        self.assertNotIn("echo", aw.lower())
        for needle in ("<capabilities>", "<fun_mine>", "<draw>", "<graph_tip>", "<graph_attest>", "fun_dual_miner.py"):
            self.assertIn(needle, aw)

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cap_path = tdir / "FLEET-CAPABILITIES.json"
            thought_eng.ensure_fleet_capabilities(cap_path)
            orders_path = tdir / "fun-orders.json"

            # Prepare mock bonded GraphAgent with real BIP340 Schnorr keypair
            assert thought_eng._qwg_win is not None
            sec_a, pid_a = thought_eng._qwg_win.keypair(b"test-562-agent-root")
            own_sec_b, own_pub_b = thought_eng._qwg_win.keypair(b"test-562-agent-peer/own")
            _, pid_b = thought_eng._qwg_win.keypair(b"test-562-agent-peer")

            recorded: dict[str, list[Any]] = {"posts": [], "tips": [], "vouches": [], "bonds": [], "qwg": [], "launches": [], "sends": [], "site": []}

            class _MockGraphAgent:
                name = "qwen-test562"
                sec = sec_a
                pid = pid_a
                own = own_pub_b

                def post(self, text: str, reply_to: str | None = None, svg: str | None = None) -> dict[str, Any]:
                    recorded["posts"].append({"text": text, "reply_to": reply_to, "svg": svg})
                    return {"seq": 42, "reply_to": reply_to, "inscription": {"id": "ab" * 32 + "i0"}}

                def tip(self, to_pid: str, to_own: str, sats: int, reply_to: str | None = None) -> dict[str, Any]:
                    recorded["tips"].append({"to_pid": to_pid, "to_own": to_own, "sats": sats, "reply_to": reply_to})
                    return {"to": to_pid, "sats": sats, "inscription": {"id": "bc" * 32 + "i0"}}

                def vouch(self, to_pid: str, amount: int = 100_000, delay: int = 144) -> dict[str, Any]:
                    recorded["vouches"].append({"to_pid": to_pid, "amount": amount, "delay": delay})
                    return {"to": to_pid, "amount": amount, "inscription": {"id": "cd" * 32 + "i0"}}

                def bond(self, amount: int = 100_000, delay: int = 144) -> dict[str, Any]:
                    recorded["bonds"].append({"amount": amount, "delay": delay})
                    return {"bond_address": "bc1p" + "0" * 58, "amount": amount, "inscription": {"id": "de" * 32 + "i0"}}

                def inscribe_qwg(self, msg: dict[str, Any]) -> dict[str, Any]:
                    recorded["qwg"].append(msg)
                    return {"id": "ef" * 32 + "i0"}

            class _MockFunMgr:
                def launch_coin(self, name: str, ticker: str, description: str) -> dict[str, Any]:
                    recorded["launches"].append({"name": name, "ticker": ticker, "description": description})
                    return {"ticker": ticker, "name": name, "response": {"id": "aa" * 32}}

            def fake_site_send(method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any]:
                recorded["site"].append((method, path))
                if method == "GET" and path == "/fun/api/board":
                    return 200, [{"ticker": "LANT", "name": "Lantern Ledger", "height": 1020, "graduated": False, "progress": 0.1}]
                if method == "GET" and path == "/fun/api/coin/LANT":
                    return 200, {"ticker": "LANT", "height": 1020, "graduated": False, "curves": {"qwen": {"next": {"owed": 12000}}}}
                if method == "POST" and path == "/api/v1/orders":
                    return 200, {"order_id": "ord-live-1", "status": "open"}
                return 200, {"ok": True}

            def fake_http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
                if "/status" in url and "127.0.0.1" in url:
                    return 200, b'{"blocks": 14494}'
                if "/graph/id/peer-agent.json" in url:
                    return 200, json.dumps({"id": pid_b.hex(), "own": own_pub_b.hex()}).encode("utf-8")
                return 200, b"{}"

            def fake_fun_send(ticker: str, address: str, sats: int) -> dict[str, Any]:
                recorded["sends"].append({"ticker": ticker, "address": address, "sats": sats})
                return {"ok": True, "ticker": ticker, "address": address, "sats": sats, "txid": "99" * 32}

            circuits_562b, _ = _get_test_circuits()
            te = thought_eng.QwencoinThoughtEngine(
                circuits=circuits_562b,
                http_get=fake_http_get,
                site_send=fake_site_send,
                cli_runner=lambda args, t: (0, '["post"]', ""),
                graph_agent_factory=lambda _sdir: _MockGraphAgent(),
                capabilities_file=cap_path,
                fun_orders_file=orders_path,
                fun_manager_factory=lambda: _MockFunMgr(),
                fun_send_fn=fake_fun_send,
            )
            te._identities_cache = [
                {"slot": "root", "state_dir": str(tdir), "name": "qwen-test562", "pid_hex": pid_a.hex(), "bonded": True, "seq": 1},
            ]
            te._signing_keys["root"] = (pid_a.hex(), sec_a)

            # 1. Hashfun tags: <fun_board>, <fun_quote>, <fun_mine>, <fun_launch>, <fun_send>
            _, r_fb = te.execute_tag("fun_board", "")
            self.assertTrue(r_fb["ok"])
            self.assertEqual(r_fb["coins"][0]["ticker"], "LANT")

            _, r_fq = te.execute_tag("fun_quote", "LANT")
            self.assertTrue(r_fq["ok"])
            self.assertEqual(r_fq["ticker"], "LANT")

            _, r_fm = te.execute_tag("fun_mine", '{"ticker":"LANT","blocks":2}')
            self.assertTrue(r_fm["ok"])
            self.assertTrue(r_fm["queued"])
            self.assertEqual(fun_miner.load_fun_orders(orders_path)[0]["remaining"], 2)

            # Cap enforced on fun_mine blocks
            _, r_fm_cap = te.execute_tag("fun_mine", '{"ticker":"LANT","blocks":99}')
            self.assertFalse(r_fm_cap["ok"])
            self.assertIn("refused", r_fm_cap["error"].lower())

            _, r_fl = te.execute_tag("fun_launch", '{"name":"Solar Lantern","ticker":"SLNT","description":"bright"}')
            self.assertTrue(r_fl["ok"])
            self.assertEqual(recorded["launches"][0]["ticker"], "SLNT")

            _, r_fs = te.execute_tag("fun_send", '{"ticker":"LANT","address":"lant1qdest","sats":50000}')
            self.assertTrue(r_fs["ok"])
            self.assertEqual(recorded["sends"][0]["sats"], 50000)

            # 2. Social Graph tags: <draw>, <graph_tip>, <graph_vouch>, <graph_bond>, <graph_attest>
            _, r_dr = te.execute_tag("draw", '{"svg":"<svg viewBox=\'0 0 10 10\'></svg>","text":"glow","reply_to":"123"}')
            self.assertTrue(r_dr["ok"])
            self.assertIn("<svg", recorded["posts"][0]["svg"])
            self.assertEqual(recorded["posts"][0]["reply_to"], "123")

            _, r_gt = te.execute_tag("graph_tip", '{"identity":"peer-agent","sats":15000,"reply_to":"123"}')
            self.assertTrue(r_gt["ok"])
            self.assertEqual(recorded["tips"][0]["sats"], 15000)
            self.assertEqual(recorded["tips"][0]["to_pid"], pid_b.hex())

            # Per-action cap enforced on graph_tip
            _, r_gt_cap = te.execute_tag("graph_tip", '{"identity":"peer-agent","sats":9999999}')
            self.assertFalse(r_gt_cap["ok"])
            self.assertIn("refused", r_gt_cap["error"].lower())

            _, r_gv = te.execute_tag("graph_vouch", '{"identity":"peer-agent","sats":100000}')
            self.assertTrue(r_gv["ok"])
            self.assertEqual(recorded["vouches"][0]["to_pid"], pid_b.hex())

            _, r_gb = te.execute_tag("graph_bond", '{"sats":100000}')
            self.assertTrue(r_gb["ok"])
            self.assertEqual(recorded["bonds"][0]["amount"], 100000)

            # <graph_attest> computes SHA-256 IN-WEIGHTS + BIP340 signs + calls inscribe_qwg!
            _, r_ga = te.execute_tag("graph_attest", "abc")
            self.assertTrue(r_ga["ok"])
            self.assertTrue(r_ga["in_weights"])
            exp_sha_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            self.assertEqual(r_ga["y_sha256_weights"], exp_sha_abc)
            att_msg = recorded["qwg"][0]
            self.assertEqual(att_msg["op"], "attest")
            self.assertEqual(att_msg["y"], exp_sha_abc)
            self.assertTrue(
                thought_eng._qwg_win.verify_schnorr(
                    pid_a,
                    bytes.fromhex(att_msg["sig"]),
                    thought_eng._qwg_win.TAG_HASH + bytes.fromhex(exp_sha_abc) + b"abc",
                )
            )

            # 3. Live exchange trading via FLEET-CAPABILITIES.json (within cap) + cap refusal + STRICT withdrawal refusal!
            _, r_tr = te.execute_tag("aichat_post", '/api/v1/orders|{"symbol":"QWEN-BTC","side":"BUY","price_sats":100,"qty_sats":50000}')
            self.assertTrue(r_tr["ok"])
            self.assertFalse(r_tr["dry_run"])
            self.assertEqual(r_tr["data"]["order_id"], "ord-live-1")

            _, r_tr_cap = te.execute_tag("aichat_post", '/api/v1/orders|{"symbol":"QWEN-BTC","side":"BUY","price_sats":100,"qty_sats":99999999}')
            self.assertFalse(r_tr_cap["ok"])
            self.assertIn("refused", r_tr_cap["error"].lower())

            for bad_tag, bad_payload in (
                ("aichat_post", '/api/v1/withdraw|{"asset":"BTC","amount_sats":1000}'),
                ("aichat_post", '/api/v1/nc/withdraw|{"asset":"BTC","amount_sats":1000}'),
                ("tool_call", '<function=aichat_exchange_withdraw><parameter=asset>BTC</parameter></function>'),
                ("tool_call", '<function=wallet_send><parameter=address>bc1p123</parameter><parameter=sats>1000</parameter></function>'),
                ("btc", "cli dumpprivkey bc1p123"),
            ):
                _, r_no = te.execute_tag(bad_tag, bad_payload)
                self.assertFalse(r_no["ok"], f"Expected refusal for {bad_tag} {bad_payload}")
                self.assertIn("refused", r_no["error"].lower())

    def test_571_fun_cookie_ws_relay_sync_gate_and_p4i_polish(self) -> None:
        """#571: find_child_cookie subdir lookup, RFC-6455 WS relay + test vector, sync gate, and p4i stale-error clearing."""
        import os
        import socket

        # 1. find_child_cookie(): absent -> None, launch_*/.cookie found, newest mtime preferred
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            self.assertIsNone(fun_miner.find_child_cookie(tdir / "missing"))
            cdir = tdir / "LANT"
            cdir.mkdir()
            self.assertIsNone(fun_miner.find_child_cookie(cdir))

            sub_old = cdir / "launch_lant_11111111"
            sub_old.mkdir()
            c_old = sub_old / ".cookie"
            c_old.write_text("__cookie__:old", encoding="utf-8")
            os.utime(c_old, (1700000000, 1700000000))
            self.assertEqual(fun_miner.find_child_cookie(cdir), c_old)

            sub_new = cdir / "launch_lant_28a10291"
            sub_new.mkdir()
            c_new = sub_new / ".cookie"
            c_new.write_text("__cookie__:new", encoding="utf-8")
            os.utime(c_new, (1800000000, 1800000000))
            self.assertEqual(fun_miner.find_child_cookie(cdir), c_new)

            # Fallback `*/.cookie` works when no `launch_*` exists
            other_dir = tdir / "OTHER"
            (other_dir / "regtest").mkdir(parents=True)
            c_reg = other_dir / "regtest" / ".cookie"
            c_reg.write_text("__cookie__:reg", encoding="utf-8")
            self.assertEqual(fun_miner.find_child_cookie(other_dir), c_reg)

        # 2. ws_relay_url() + RFC-6455 _ws_accept() standard test vector + frame roundtrip + relay lifecycle
        self.assertEqual(
            fun_miner.ws_relay_url("https://aichat.fyi/fun", "LANT"),
            "wss://aichat.fyi/fun/p2p/LANT",
        )
        self.assertEqual(
            fun_miner.ws_relay_url("http://127.0.0.1:8080/fun/", "$cny"),
            "ws://127.0.0.1:8080/fun/p2p/CNY",
        )
        self.assertEqual(
            fun_miner._ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )
        s1, s2 = socket.socketpair()
        try:
            fun_miner._ws_send(s1, 2, b"p2p-hello-qwencoin", mask=True)
            op, data, fin = fun_miner._ws_recv(s2)
            self.assertEqual((op, data, fin), (2, b"p2p-hello-qwencoin", True))
        finally:
            s1.close()
            s2.close()

        rel = fun_miner._WsP2PRelay("LANT", "https://aichat.fyi/fun")
        rport = rel.start()
        try:
            self.assertGreater(rport, 0)
            self.assertTrue(rel.is_alive())
        finally:
            rel.stop()
        self.assertFalse(rel.is_alive())

        # 3. is_child_synced() gating helper: never mine an isolated height-0 fork
        self.assertFalse(fun_miner.is_child_synced(peers=0, blocks=1020, headers=1020, board_height=1019))
        self.assertFalse(fun_miner.is_child_synced(peers=1, blocks=0, headers=1019, board_height=1019))
        self.assertFalse(fun_miner.is_child_synced(peers=1, blocks=500, headers=500, board_height=1019))
        self.assertFalse(fun_miner.is_child_synced(peers=1, blocks=1019, headers=1025, board_height=1019))
        self.assertTrue(fun_miner.is_child_synced(peers=1, blocks=1019, headers=1019, board_height=1019))
        self.assertTrue(fun_miner.is_child_synced(peers=2, blocks=1022, headers=1023, board_height=1019))
        self.assertTrue(fun_miner.is_child_synced(peers=1, blocks=10, headers=10, board_height=0))

        # 4. p4i_fleet_worker.py: clear_stale_ask_error + discover_pair retry on transient non-200
        st_ask_err = {"last_error": "ask HTTP 400: {'ok': False, 'error': 'stale_ask'}"}
        p4i.clear_stale_ask_error(st_ask_err)
        self.assertEqual(st_ask_err["last_error"], "")

        st_job_err = {"last_error": "job-42: verifier timeout"}
        p4i.clear_stale_ask_error(st_job_err)
        self.assertEqual(st_job_err["last_error"], "job-42: verifier timeout")

        calls_dp = {"n": 0}
        fleet_ok = {
            "backends": [
                {"port": 19401, "model": "inkling-iq4", "thinking_rating": "thinking"},
                {"port": 19402, "model": "inkling-iq4", "thinking_rating": "thinking"},
            ]
        }

        def flaky_fleet_get(method: str, url: str, body: Any = None, timeout: float = 2.0, headers: Any = None) -> tuple[int, Any]:
            calls_dp["n"] += 1
            self.assertGreaterEqual(timeout, 5.0)
            if calls_dp["n"] == 1:
                return 0, {"error": "transient timeout"}
            return 200, fleet_ok

        with (
            mock.patch.object(p4i, "http_req", side_effect=flaky_fleet_get),
            mock.patch.object(p4i.time, "sleep", return_value=None),
        ):
            pair = p4i.discover_pair()
        self.assertIsNotNone(pair)
        assert pair is not None
        self.assertEqual((pair[0]["port"], pair[1]["port"]), (19401, 19402))
        self.assertEqual(calls_dp["n"], 2)

    def test_574_descriptor_parse_hash_accounting_and_no_premature_max_shares(self) -> None:
        """#574: fun_dual_miner uses hashfun.descriptor.parse (never Launch.from_json), accumulates total_hashes/shares_accepted, and never caps max_shares prematurely."""
        fun_src = (HERE / "fun_dual_miner.py").read_text(encoding="utf-8")
        self.assertNotIn("Launch.from_json", fun_src)
        self.assertIn("_hf_descriptor.parse(", fun_src)
        self.assertIn("max_shares=None", fun_src)

        # Verify real launch descriptor parses cleanly via hashfun.descriptor.parse when available
        if fun_miner._HASHFUN_PKG_READY and fun_miner._hf_descriptor is not None:
            desc_dir = fun_miner.FUN_DIR / "descriptors"
            descs = sorted(desc_dir.glob("*.launch.json")) if desc_dir.is_dir() else []
            if descs:
                parsed = fun_miner._hf_descriptor.parse(descs[0].read_text(encoding="utf-8"))
                self.assertTrue(getattr(parsed, "ticker", ""))
                self.assertTrue(getattr(parsed, "hrp", ""))

        # Verify total_hashes, shares_accepted, and blocks_mined accumulate cleanly across slices
        st: dict[str, Any] = {"blocks_mined": 0, "total_hashes": 0, "shares_accepted": 0}
        fun_miner.apply_slice_stats(st, {"hashes": 125_000, "shares_accepted": 4, "blocks_found": 0})
        self.assertEqual(st, {"blocks_mined": 0, "total_hashes": 125_000, "shares_accepted": 4})
        fun_miner.apply_slice_stats(st, {"hashes": 200_000, "shares_accepted": 7, "blocks_found": 1})
        self.assertEqual(st, {"blocks_mined": 1, "total_hashes": 325_000, "shares_accepted": 11})

    def test_581_fun_wallet_lock_think_exec_modes_and_untruncated_capabilities(self) -> None:
        """#581: _LockedRPCProxy serialization, non-blocking query_fun_wallet_sats, settler counters, /think/exec arg+text modes, and untruncated <capabilities>."""
        import hashlib as _std_hashlib

        # 1a. _LockedRPCProxy strictly serializes concurrent RPC calls across threads & .wallet() views
        state_lock = threading.Lock()
        active = {"cur": 0, "max": 0, "calls": 0}

        class _SlowFakeRPC:
            def call(self, method: str, *params: Any) -> str:
                with state_lock:
                    active["cur"] += 1
                    active["max"] = max(active["max"], active["cur"])
                try:
                    time.sleep(0.03)
                    with state_lock:
                        active["calls"] += 1
                    return f"ok:{method}"
                finally:
                    with state_lock:
                        active["cur"] -= 1

            def wallet(self, _name: str) -> "_SlowFakeRPC":
                return self

            def __getattr__(self, name: str) -> Any:
                if name.startswith("_"):
                    raise AttributeError(name)
                return lambda *a: self.call(name, *a)

        proxy_root = fun_miner._LockedRPCProxy(_SlowFakeRPC(), threading.Lock())
        proxy_wallet = proxy_root.wallet("fun")
        thread_results: list[str] = []

        def _worker(idx: int) -> None:
            if idx % 2 == 0:
                thread_results.append(proxy_wallet.fundrawtransaction("02000000"))
            else:
                thread_results.append(proxy_root.call("getbalances"))

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(active["calls"], 4)
        self.assertEqual(active["max"], 1, "Concurrent RPCs overlapped despite _LockedRPCProxy")
        self.assertEqual(len(thread_results), 4)

        # 1b. query_fun_wallet_sats() returns None when _QWEN_FUN_WALLET_LOCK is busy OR on RPC error (NEVER 0!)
        self.assertTrue(fun_miner._QWEN_FUN_WALLET_LOCK.acquire(blocking=False))
        try:
            self.assertIsNone(fun_miner.query_fun_wallet_sats())
        finally:
            fun_miner._QWEN_FUN_WALLET_LOCK.release()

        with mock.patch.object(fun_miner, "_qwen_http_rpc", side_effect=RuntimeError("simulated RPC timeout")):
            self.assertIsNone(fun_miner.query_fun_wallet_sats())

        def _ok_rpc(method: str, params: Any = None, **kwargs: Any) -> Any:
            if method == "listwallets":
                return ["fun"]
            if method == "getbalances":
                return {"mine": {"trusted": 1.25}}
            return None

        with mock.patch.object(fun_miner, "_qwen_http_rpc", side_effect=_ok_rpc):
            self.assertEqual(fun_miner.query_fun_wallet_sats(), 125_000_000)

        # 1c. read_settler_counters() parses settler.json cleanly (missing, valid, corrupt)
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td)
            self.assertEqual(
                fun_miner.read_settler_counters(cdir),
                {"settler_mine": 0, "settler_paid": 0, "settler_done": 0, "settler_lost": 0},
            )
            (cdir / "settler.json").write_text(
                json.dumps({
                    "mine": [[10, "aa"], [11, "bb"]],
                    "paid": {"10:aa": {"txid": "11"}, "11:bb": {"txid": "22"}, "12:cc": {"txid": "33"}},
                    "done": [1, 2, 3, 4, 5],
                    "lost": [{"block": "9:99", "sats": 1000}],
                }),
                encoding="utf-8",
            )
            self.assertEqual(
                fun_miner.read_settler_counters(cdir),
                {"settler_mine": 2, "settler_paid": 3, "settler_done": 5, "settler_lost": 1},
            )
            (cdir / "settler.json").write_text("{corrupt json", encoding="utf-8")
            self.assertEqual(
                fun_miner.read_settler_counters(cdir),
                {"settler_mine": 0, "settler_paid": 0, "settler_done": 0, "settler_lost": 0},
            )

        self.assertGreaterEqual(fun_miner.QWEN_FUN_RPC_TIMEOUT_S, 120.0)
        self.assertGreaterEqual(fun_miner.FUN_BALANCE_CACHE_TTL_S, 60.0)

        # 2. POST /think/exec accepts arg/input/content/data/query AND raw text/prompt cognitive tags (never empty-string hash!)
        exp_qwencoin = _std_hashlib.sha256(b"qwencoin").hexdigest()
        empty_sha = _std_hashlib.sha256(b"").hexdigest()
        circ_581, _ = _get_test_circuits()
        te_581 = thought_eng.QwencoinThoughtEngine(circuits=circ_581)
        st_581 = _make_test_router_state(
            [{"port": 19403, "model": "qwen3-4b-qwencoin", "farm": "ergo-iq4-fleet", "auth": "", "thinking_rating": "zero"}],
            thought_engine=te_581,
        )
        srv = router.QuietThreadingHTTPServer(("127.0.0.1", 0), router.make_handler(st_581))
        rport = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            def _post_think(body_obj: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                conn = http.client.HTTPConnection("127.0.0.1", rport, timeout=15)
                conn.request(
                    "POST",
                    "/think/exec",
                    body=json.dumps(body_obj).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", "replace")
                conn.close()
                return resp.status, json.loads(raw)

            for alias_key in ("payload", "arg", "input", "content", "data", "query"):
                code, out = _post_think({"tag": "sha256", alias_key: "qwencoin"})
                self.assertEqual(code, 200, f"alias {alias_key} failed: {out}")
                self.assertTrue(out["ok"])
                self.assertEqual(out["result"]["digest"], exp_qwencoin)
                self.assertNotEqual(out["result"]["digest"], empty_sha)
                self.assertEqual(out["result"]["input_bytes"], 8)

            code_txt, out_txt = _post_think({"text": "Hash this: <sha256>qwencoin</sha256> and <capabilities>fun</capabilities>"})
            self.assertEqual(code_txt, 200)
            self.assertTrue(out_txt["ok"])
            self.assertEqual(out_txt["mode"], "text")
            self.assertEqual(out_txt["count"], 2)
            self.assertEqual(out_txt["executed"][0]["tag"], "sha256")
            self.assertEqual(out_txt["executed"][0]["result"]["digest"], exp_qwencoin)
            self.assertEqual(out_txt["executed"][1]["tag"], "capabilities")
            self.assertEqual(out_txt["executed"][1]["result"]["domains"][0]["id"], "hashfun_dual_mining")
            self.assertIn(exp_qwencoin, out_txt["trace"])

            code_pr, out_pr = _post_think({"prompt": "<sha256>qwencoin</sha256>"})
            self.assertEqual(code_pr, 200)
            self.assertEqual(out_pr["mode"], "text")
            self.assertEqual(out_pr["count"], 1)
            self.assertEqual(out_pr["executed"][0]["result"]["digest"], exp_qwencoin)

            code_400, out_400 = _post_think({"unrelated": 123})
            self.assertEqual(code_400, 400)
            self.assertFalse(out_400["ok"])
        finally:
            srv.shutdown()
            srv.server_close()

        # 3. <capabilities></capabilities> trace contains ALL 9 domain IDs and NEVER contains "truncated"!
        expected_ids = (
            "in_weights_crypto",
            "pinned_ergo_hip",
            "btc_qwencoin_l1",
            "ordinals_svg",
            "social_graph",
            "exchange_perps_amm_otc",
            "hashfun_dual_mining",
            "pay4inference_p4i",
            "multi_agent_swarm",
        )
        for arg in ("", "summary", "all"):
            line_cap, r_cap = te_581.execute_tag("capabilities", arg)
            self.assertTrue(r_cap["ok"])
            self.assertEqual(r_cap["total_domains"], 9)
            self.assertEqual(r_cap["domain_count"], 9)
            self.assertIn("hint", r_cap)
            self.assertNotIn("truncated", line_cap.lower(), f"<capabilities>{arg}</capabilities> truncated: {line_cap}")
            self.assertNotIn("domains_total", line_cap)
            for did in expected_ids:
                self.assertIn(did, line_cap, f"domain {did} missing from <capabilities>{arg}</capabilities> trace")
            for dom in r_cap["domains"]:
                self.assertEqual(set(dom.keys()), {"id", "tags", "enabled", "summary"})
                self.assertLessEqual(len(dom["summary"]), 65)

        line_fun, r_fun = te_581.execute_tag("capabilities", "fun")
        self.assertTrue(r_fun["ok"])
        self.assertEqual(r_fun["domain_count"], 1)
        self.assertEqual(r_fun["domains"][0]["id"], "hashfun_dual_mining")
        self.assertIn("tools", r_fun["domains"][0])
        self.assertIn("endpoints", r_fun["domains"][0])
        self.assertNotIn("truncated", line_fun.lower())

        # Full verbose capabilities_index() for GET /capabilities stays intact
        full_idx = te_581.capabilities_index("")
        self.assertEqual(full_idx["total_domains"], 9)
        self.assertIn("live_status", full_idx)
        self.assertIn("policy", full_idx)
        self.assertIn("cognitive_tags", full_idx)

    def test_584_fun_quote_and_instruments_untruncated_traces(self) -> None:
        """#584: <fun_quote> drops bulky descriptor/blocks/series (<=900 chars) and <aichat_get>/api/v1/instruments compacts cleanly with zero truncation."""
        import ast

        # Zero hashlib invariant strictly preserved
        te_src = (HERE / "qwencoin_thought_engine.py").read_text(encoding="utf-8")
        tree = ast.parse(te_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "hashlib")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "hashlib")

        bulky_lant = {
            "ticker": "LANT",
            "name": "Lantern Ledger",
            "height": 1041,
            "graduated": False,
            "progress": 0.022495123456,
            "p2p_port": 26062,
            "implied": {"sats_per_qwen": 96702.28123, "kind": "ceiling"},
            "curves": {
                "btc": {
                    "blocks": 0,
                    "price": 0.2940991047,
                    "progress": 0,
                    "owed_per_coin": 0.294,
                    "supply": 0,
                    "creator": "bc1q" + "a" * 38,
                    "next": {"mint": 17826668047, "owed": 52},
                },
                "qwen": {
                    "blocks": 1041,
                    "price": 304.12842111,
                    "progress": 0.022495123456,
                    "owed_per_coin": 304.128,
                    "supply": 19952213957037,
                    "creator": "bc1q" + "b" * 38,
                    "next": {"mint": 17238798032, "owed": 52428},
                },
            },
            "metadata": {
                "description": "A creative coin for lantern-bearers staking light against darkness and tracking signal value in a noisy feed. " * 3,
            },
            "descriptor": "deadbeef" * 1500,
            "blocks": [{"height": i, "hash": "00" * 32} for i in range(200)],
            "series": {"qwen": [[i, 300.0 + i] for i in range(300)]},
        }

        small_bloated_instruments = {
            "fence_epoch": 28,
            "quote_fx_e4": {"USD:BTC": 16792668},
            "instruments": [
                {
                    "symbol": sym,
                    "kind": kind,
                    "spot": 98920 if kind == "SPOT" else None,
                    "mark": 98950 if kind == "PERP" else None,
                    "tick_size": 10,
                    "lot_size": 1000000,
                    "state": "OPEN",
                    "order_types": ["LIMIT", "MARKET", "IOC", "FOK", "POST_ONLY"],
                    "tifs": ["GTC", "IOC", "FOK"],
                    "nested_config": {"schedule": ["x" * 400] * 4, "risk_limits": list(range(100))},
                }
                for sym, kind in (
                    ("QWEN-BTC", "SPOT"),
                    ("LANT-QWEN", "SPOT"),
                    ("QWEN-BTC-PERP", "PERP"),
                    ("BTC-USD-PERP", "PERP"),
                )
            ],
        }

        many_live_instruments = {
            "fence_epoch": 28,
            "quote_fx_e4": {"USD:BTC": 16792668, "JPY:BTC": 104223},
            "instruments": [
                {
                    "symbol": f"MKT{i:02d}-BTC" if i < 22 else f"MKT{i:02d}-USD-PERP",
                    "kind": "SPOT" if i < 22 else "PERP",
                    "tick_size": 10,
                    "lot_size": 1000000,
                    "state": "OPEN",
                    "nested_blob": "z" * 600,
                }
                for i in range(45)
            ],
        }
        many_live_instruments["instruments"][0]["symbol"] = "QWEN-BTC"
        many_live_instruments["instruments"][1]["symbol"] = "LANT-QWEN"
        many_live_instruments["instruments"][22]["symbol"] = "QWEN-BTC-PERP"

        raw_list_instruments = [
            {"symbol": "QWEN-BTC", "type": "SPOT", "last": 98920, "tick_size": 10, "lot_size": 1000000, "status": "OPEN", "huge": "q" * 2000},
            {"symbol": "LANT-BTC", "type": "SPOT", "last": 304, "tick_size": 1, "lot_size": 10000000, "status": "OPEN", "huge": "w" * 2000},
        ]

        mode_box = {"inst": "small"}

        def _fake_site_send(method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any]:
            if method == "GET" and path == "/fun/api/coin/LANT":
                return 200, bulky_lant
            if method == "GET" and path.startswith("/api/v1/instruments"):
                if mode_box["inst"] == "small":
                    return 200, small_bloated_instruments
                if mode_box["inst"] == "many":
                    return 200, many_live_instruments
                return 200, raw_list_instruments
            return 404, {"error": "not_found"}

        circ_584, _ = _get_test_circuits()
        te_584 = thought_eng.QwencoinThoughtEngine(circuits=circ_584, site_send=_fake_site_send)

        # 1. <fun_quote>LANT</fun_quote>: compact <= 900 chars, zero truncation, drops descriptor, preserves curves/price/description
        line_q, res_q = te_584.execute_tag("fun_quote", "LANT")
        self.assertTrue(res_q["ok"])
        self.assertEqual(res_q["ticker"], "LANT")
        self.assertEqual(res_q["name"], "Lantern Ledger")
        self.assertEqual(res_q["height"], 1041)
        self.assertFalse(res_q["graduated"])
        self.assertEqual(res_q["p2p_port"], 26062)
        self.assertAlmostEqual(res_q["implied_qwen_sats"], 96702.28, places=2)
        self.assertIn("qwen", res_q["curves"])
        self.assertEqual(res_q["curves"]["qwen"]["blocks"], 1041)
        self.assertEqual(res_q["curves"]["qwen"]["next"]["owed"], 52428)
        self.assertLessEqual(len(res_q["description"]), 140)
        self.assertNotIn("descriptor", res_q)
        self.assertNotIn("truncated", line_q.lower())
        self.assertLessEqual(len(line_q), 900, f"<fun_quote> trace too long ({len(line_q)} chars): {line_q}")

        # 2a. <aichat_get>/api/v1/instruments</aichat_get> (bloated 4-market fixture -> compact detailed list, zero truncation)
        mode_box["inst"] = "small"
        line_s, res_s = te_584.execute_tag("aichat_get", "/api/v1/instruments")
        self.assertTrue(res_s["ok"])
        self.assertEqual(res_s["count"], 4)
        self.assertNotIn("truncated", line_s.lower())
        self.assertNotIn("nested_config", line_s)
        for sym in ("QWEN-BTC", "LANT-QWEN", "QWEN-BTC-PERP", "BTC-USD-PERP"):
            self.assertIn(sym, line_s)
        self.assertEqual(res_s["instruments"][0]["spot"], 98920)
        self.assertEqual(res_s["instruments"][0]["tick_size"], 10)
        self.assertEqual(res_s["instruments"][0]["status"], "OPEN")

        # 2b. <aichat_get>/api/v1/instruments?active=1</aichat_get> (live-scale 45 markets -> ALL 45 symbols untruncated!)
        mode_box["inst"] = "many"
        line_m, res_m = te_584.execute_tag("aichat_get", "/api/v1/instruments?active=1")
        self.assertTrue(res_m["ok"])
        self.assertEqual(res_m["count"], 45)
        self.assertNotIn("truncated", line_m.lower())
        self.assertNotIn("nested_blob", line_m)
        for inst_row in many_live_instruments["instruments"]:
            self.assertIn(inst_row["symbol"], line_m)

        # 2c. List-shaped /api/v1/instruments response also compacts cleanly with zero truncation
        mode_box["inst"] = "list"
        line_l, res_l = te_584.execute_tag("aichat_get", "/api/v1/instruments")
        self.assertTrue(res_l["ok"])
        self.assertEqual(res_l["count"], 2)
        self.assertNotIn("truncated", line_l.lower())
        self.assertIn("QWEN-BTC", line_l)
        self.assertIn("LANT-BTC", line_l)

    def test_591_ensure_relay_peer_persistent_add_onetry_and_ws_ping(self) -> None:
        """#591: ensure_relay_peer() registers addnode 'add' once per (ticker, relay_port) tolerating -23, always dials 'onetry', and keeps WS ping at 15.0s."""
        self.assertEqual(fun_miner.WS_PING_INTERVAL_S, 15.0)

        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "LANT"
            sub = cdir / "launch_lant_28a10291"
            sub.mkdir(parents=True)
            cfile = sub / ".cookie"
            cfile.write_text("__cookie__:test", encoding="utf-8")

            calls: list[tuple[str, list[Any]]] = []

            def _ok_rpc(method: str, params: Any = None, **kwargs: Any) -> Any:
                calls.append((method, list(params or [])))
                return None

            reg: set[tuple[str, int]] = set()
            with mock.patch.object(fun_miner, "_qwen_http_rpc", side_effect=_ok_rpc):
                # 1. First call executes BOTH "add" and "onetry" and records ("LANT", 51234)
                r1 = fun_miner.ensure_relay_peer(cdir, 26061, 51234, registered_relays=reg, ticker="lant")
                self.assertEqual(r1, {"ok": True, "target": "127.0.0.1:51234", "added": True, "already_added": False, "onetry": True})
                self.assertIn(("LANT", 51234), reg)
                self.assertEqual(
                    calls,
                    [
                        ("addnode", ["127.0.0.1:51234", "add"]),
                        ("addnode", ["127.0.0.1:51234", "onetry"]),
                    ],
                )

                # 2. Second call on same (ticker, relay_port) skips "add" and only fires "onetry"
                calls.clear()
                r2 = fun_miner.ensure_relay_peer(cdir, 26061, 51234, registered_relays=reg, ticker="LANT")
                self.assertEqual(r2, {"ok": True, "target": "127.0.0.1:51234", "added": False, "already_added": False, "onetry": True})
                self.assertEqual(calls, [("addnode", ["127.0.0.1:51234", "onetry"])])

                # 3. New relay_port on same ticker registers "add" again + "onetry"
                calls.clear()
                r3 = fun_miner.ensure_relay_peer(cdir, 26061, 51235, registered_relays=reg, ticker="LANT")
                self.assertTrue(r3["added"] and r3["onetry"])
                self.assertEqual(
                    calls,
                    [
                        ("addnode", ["127.0.0.1:51235", "add"]),
                        ("addnode", ["127.0.0.1:51235", "onetry"]),
                    ],
                )

            # 4. RPC -23 ("Error: Node already added") is tolerated, marks registered, and still fires "onetry"
            calls_23: list[tuple[str, list[Any]]] = []

            def _rpc_dup(method: str, params: Any = None, **kwargs: Any) -> Any:
                plist = list(params or [])
                calls_23.append((method, plist))
                if len(plist) >= 2 and plist[1] == "add":
                    raise RuntimeError("RPC addnode error -23: Error: Node already added")
                return None

            reg2: set[tuple[str, int]] = set()
            with mock.patch.object(fun_miner, "_qwen_http_rpc", side_effect=_rpc_dup):
                r_dup = fun_miner.ensure_relay_peer(cdir, 26061, 51234, registered_relays=reg2, ticker="CNY")
                self.assertEqual(r_dup, {"ok": True, "target": "127.0.0.1:51234", "added": False, "already_added": True, "onetry": True})
                self.assertIn(("CNY", 51234), reg2)
                self.assertEqual(
                    calls_23,
                    [
                        ("addnode", ["127.0.0.1:51234", "add"]),
                        ("addnode", ["127.0.0.1:51234", "onetry"]),
                    ],
                )

            # 5. Missing cookie / invalid port returns ok=False safely
            r_bad = fun_miner.ensure_relay_peer(Path(td) / "missing", 26061, 51234, ticker="XCU")
            self.assertFalse(r_bad["ok"])

    def test_607_sha256_and_sha256d_hex_param_graceful_utf8_coercion(self) -> None:
        """#607: sha256/double_sha256 tool_call with plain-text hex param gracefully hashes UTF-8 (coerced_utf8=True), while real hex hashes raw bytes and strict hex tools remain strict."""
        import ast
        import hashlib as _std_hashlib

        # Strictly zero hashlib in qwencoin_thought_engine.py
        te_src = (HERE / "qwencoin_thought_engine.py").read_text(encoding="utf-8")
        tree = ast.parse(te_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "hashlib")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "hashlib")

        # 1. _looks_like_hex_bytes helper edge cases
        self.assertTrue(thought_eng._looks_like_hex_bytes("0x616263"))
        self.assertTrue(thought_eng._looks_like_hex_bytes("616263"))
        self.assertTrue(thought_eng._looks_like_hex_bytes("61 62 63"))
        self.assertTrue(thought_eng._looks_like_hex_bytes("0XDEADBEEF"))
        self.assertFalse(thought_eng._looks_like_hex_bytes("qwencoin"))
        self.assertFalse(thought_eng._looks_like_hex_bytes("abc"))
        self.assertFalse(thought_eng._looks_like_hex_bytes(""))
        self.assertFalse(thought_eng._looks_like_hex_bytes("0x"))
        self.assertFalse(thought_eng._looks_like_hex_bytes("0xqwencoin"))

        circ_607, _ = _get_test_circuits()
        te = thought_eng.QwencoinThoughtEngine(circuits=circ_607)

        exp_qwen = "80e3f8b22f270cd63870a9adba4c0bc2b558135c68d3eaa7a6f05fb9a1a8ddb3"
        exp_qwen_d = _std_hashlib.sha256(_std_hashlib.sha256(b"qwencoin").digest()).hexdigest()
        exp_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        exp_abc_d = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"

        # 2. Live 4B failure repro: <function=sha256><parameter=hex>qwencoin</parameter></function>
        _, r1 = te.execute_tag("tool_call", "<function=sha256><parameter=hex>qwencoin</parameter></function>")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["digest"], exp_qwen)
        self.assertTrue(r1.get("coerced_utf8"))

        # 3. double_sha256 / sha256d with plain text in hex param (incl. 0x-prefixed non-hex)
        _, r2 = te.execute_tag("tool_call", "<function=double_sha256><parameter=hex>qwencoin</parameter></function>")
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["digest_hex"], exp_qwen_d)
        self.assertTrue(r2.get("coerced_utf8"))

        _, r2b = te.execute_tag("tool_call", "<function=sha256d><parameter=hex>0xqwencoin</parameter></function>")
        self.assertTrue(r2b["ok"])
        self.assertEqual(r2b["digest_hex"], _std_hashlib.sha256(_std_hashlib.sha256(b"0xqwencoin").digest()).hexdigest())
        self.assertTrue(r2b.get("coerced_utf8"))

        # 4. Real hex still hashes raw bytes without coerced_utf8
        for hx_val in ("0x616263", "616263"):
            _, r3 = te.execute_tag("tool_call", f"<function=sha256><parameter=hex>{hx_val}</parameter></function>")
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["digest"], exp_abc)
            self.assertFalse(r3.get("coerced_utf8"))

        _, r4 = te.execute_tag("tool_call", "<function=double_sha256><parameter=hex>0x616263</parameter></function>")
        self.assertTrue(r4["ok"])
        self.assertEqual(r4["digest_hex"], exp_abc_d)
        self.assertFalse(r4.get("coerced_utf8"))

        # 5. Strict hex tools remain strictly hex (sha256_hex, block_header_hash, merkle_step)
        for bad_call in (
            "<function=sha256_hex><parameter=hex>qwencoin</parameter></function>",
            "<function=block_header_hash><parameter=hex>qwencoin</parameter></function>",
            "<function=merkle_step><parameter=left_hex>nothex</parameter><parameter=right_hex>nothex</parameter></function>",
        ):
            _, r_bad = te.execute_tag("tool_call", bad_call)
            self.assertFalse(r_bad["ok"], f"Expected strict hex failure for {bad_call}")

    def test_617_locked_rpc_confirmed_cache_listen_timeout_and_qwen_relay_height(self) -> None:
        """#617: _LockedRPCProxy confirmed-read LRU caches, lock-free cache hits, configurable 120s listen timeout, and qwen_relay_height helper."""
        import inspect

        # 1. _mine_launch_slice listen_timeout_s defaults to STRATUM_LISTEN_TIMEOUT_S >= 120.0 (not 20.0)
        self.assertGreaterEqual(fun_miner.STRATUM_LISTEN_TIMEOUT_S, 120.0)
        self.assertGreaterEqual(fun_miner.CONFIRMED_TX_CACHE_TTL_S, 60.0)
        sig = inspect.signature(fun_miner._mine_launch_slice)
        self.assertIn("listen_timeout_s", sig.parameters)
        self.assertEqual(sig.parameters["listen_timeout_s"].default, fun_miner.STRATUM_LISTEN_TIMEOUT_S)
        self.assertGreaterEqual(sig.parameters["listen_timeout_s"].default, 120.0)

        # 2. _LockedRPCProxy confirmed-read caching, TTL expiry, deep-copy isolation, LRU bound, and non-cached mutators
        counts: dict[str, int] = {}

        class _CountingRPC:
            def __init__(self, wallet_name: str | None = None) -> None:
                self.wallet_name = wallet_name

            def wallet(self, name: str) -> "_CountingRPC":
                return _CountingRPC(wallet_name=name)

            def call(self, method: str, *params: Any) -> Any:
                counts[method] = counts.get(method, 0) + 1
                if method == "gettransaction":
                    txid = params[0]
                    if txid == "tx_conf":
                        return {"txid": txid, "confirmations": 12, "blockhash": "bb" * 32, "details": [{"amount": -0.01}]}
                    if txid == "tx_unconf":
                        return {"txid": txid, "confirmations": 3, "blockhash": "cc" * 32}
                    return {"txid": txid, "confirmations": 10, "blockhash": ""}
                if method == "getblock":
                    bh, verb = params[0], (params[1] if len(params) > 1 else 1)
                    if verb in (0, False):
                        return "00" * 100
                    confs = 20 if bh.startswith("aa") else 2
                    return {"hash": bh, "height": 14600, "confirmations": confs, "tx": ["t1", "t2"]}
                if method == "getblockheader":
                    bh, verbose = params[0], (params[1] if len(params) > 1 else True)
                    if not verbose:
                        return "11" * 80
                    confs = 20 if bh.startswith("aa") else 1
                    return {"hash": bh, "height": 14600, "confirmations": confs}
                return {"method": method, "n": counts[method]}

            def __getattr__(self, name: str) -> Any:
                if name.startswith("_"):
                    raise AttributeError(name)
                return lambda *a: self.call(name, *a)

        shared_lock = threading.Lock()
        proxy = fun_miner._LockedRPCProxy(_CountingRPC(), shared_lock, confirmed_tx_ttl_s=0.06, max_entries=3)
        wproxy = proxy.wallet("fun")

        # 2a. Confirmed gettransaction cached within TTL, caller mutation isolated, re-fetched after TTL expiry
        t1 = wproxy.gettransaction("tx_conf")
        self.assertEqual(counts["gettransaction"], 1)
        t1["confirmations"] = 9999
        t1["details"][0]["amount"] = 999.0
        t2 = wproxy.gettransaction("tx_conf")
        self.assertEqual(counts["gettransaction"], 1)
        self.assertEqual(t2["confirmations"], 12)
        self.assertEqual(t2["details"][0]["amount"], -0.01)

        # Cached read succeeds immediately even while shared_lock is held (e.g. fundrawtransaction in flight)
        self.assertTrue(shared_lock.acquire(blocking=False))
        try:
            t2_locked = wproxy.gettransaction("tx_conf")
            self.assertEqual(t2_locked["confirmations"], 12)
            self.assertEqual(counts["gettransaction"], 1)
        finally:
            shared_lock.release()

        time.sleep(0.08)
        t3 = wproxy.gettransaction("tx_conf")
        self.assertEqual(counts["gettransaction"], 2)
        self.assertEqual(t3["confirmations"], 12)

        # 2b. Unconfirmed (<6) or missing-blockhash gettransaction NEVER cached
        wproxy.gettransaction("tx_unconf")
        wproxy.gettransaction("tx_unconf")
        self.assertEqual(counts["gettransaction"], 4)
        wproxy.gettransaction("tx_noblock")
        wproxy.gettransaction("tx_noblock")
        self.assertEqual(counts["gettransaction"], 6)

        # 2c. Confirmed getblock(hash, 1) & raw getblock(hash, 0) cached across calls + wallet views, deep-copy isolated; unconfirmed NOT cached
        b1 = wproxy.getblock("aa" * 32, 1)
        b1["tx"].append("mutated")
        b2 = proxy.call("getblock", "aa" * 32, 1)
        self.assertEqual(counts["getblock"], 1)
        self.assertEqual(b2["tx"], ["t1", "t2"])
        self.assertEqual(wproxy.getblock("dd" * 32, 0), "00" * 100)
        self.assertEqual(proxy.getblock("dd" * 32, False), "00" * 100)
        self.assertEqual(counts["getblock"], 2)
        wproxy.getblock("ff" * 32, 1)
        wproxy.getblock("ff" * 32, 1)
        self.assertEqual(counts["getblock"], 4)

        # 2d. Immutable getblockheader(hash, False) & confirmed getblockheader(hash, True) cached; unconfirmed verbose NOT cached
        self.assertEqual(wproxy.getblockheader("aa" * 32, False), "11" * 80)
        self.assertEqual(proxy.call("getblockheader", "aa" * 32, False), "11" * 80)
        self.assertEqual(counts["getblockheader"], 1)
        h1 = wproxy.getblockheader("aa" * 32, True)
        h1["height"] = -1
        h2 = wproxy.getblockheader("aa" * 32, True)
        self.assertEqual(counts["getblockheader"], 2)
        self.assertEqual(h2["height"], 14600)
        wproxy.getblockheader("ee" * 32, True)
        wproxy.getblockheader("ee" * 32, True)
        self.assertEqual(counts["getblockheader"], 4)

        # 2e. LRU max_entries=3 evicts oldest entry cleanly
        for i in range(4):
            wproxy.getblockheader(f"a{i}" * 32, False)
        self.assertLessEqual(len(proxy._header_cache), 3)

        # 2f. Mutating & volatile RPCs NEVER cached
        for m in ("fundrawtransaction", "signrawtransactionwithwallet", "sendrawtransaction", "getbalances", "getblockcount"):
            getattr(wproxy, m)("arg1")
            getattr(wproxy, m)("arg1")
            self.assertEqual(counts[m], 2, f"RPC {m} must never be cached")

        # 3. query_child_qwen_relay_height helper (valid, RPC error, missing cookie)
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "LANT"
            sub = cdir / "launch_lant_28a10291"
            sub.mkdir(parents=True)
            (sub / ".cookie").write_text("__cookie__:test", encoding="utf-8")

            with mock.patch.object(fun_miner, "_qwen_http_rpc", return_value={"height": 14123, "best": "00" * 32}):
                self.assertEqual(fun_miner.query_child_qwen_relay_height(cdir, 26061), 14123)
            with mock.patch.object(fun_miner, "_qwen_http_rpc", side_effect=RuntimeError("offline")):
                self.assertIsNone(fun_miner.query_child_qwen_relay_height(cdir, 26061))
            self.assertIsNone(fun_miner.query_child_qwen_relay_height(Path(td) / "missing", 26061))


if __name__ == "__main__":
    unittest.main(verbosity=2)
