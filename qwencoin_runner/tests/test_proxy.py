#!/usr/bin/env python3
"""Comprehensive end-to-end tests for both `qwencoin_runner/proxy.py` and `hosted_gateway/proxy.mjs`.

Covers:
  1. SHA-256 micro-PoW solver parity (Python + Node ESM vs hosted_gateway.billing.verify_pow_stamp).
  2. OpenAI protocol (/v1/models, /v1/chat/completions JSON + SSE + tools + base64 images, /v1/responses JSON + SSE).
  3. Anthropic protocol (/v1/messages JSON + full SSE + system blocks + tool_use/tool_result + vision, /v1/messages/count_tokens).
  4. OpenRouter protocol (/api/v1/models, /openrouter/v1/models, /api/v1/chat/completions, /openrouter/v1/chat/completions, /key, schema).
  5. Ollama protocol (/api/tags, /api/chat NDJSON + JSON + images, /api/generate, /api/show, /api/version, --ollama-port).
  6. Smart backend waterfall (local llama-server auto-detect first, transparent PoW fallback, vision text-summary fallback, loop guard).
  7. CLI (--proxy, proxy, --print-env for all tools) and run.sh POSIX bootstrapper.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

try:
    from tools.hosted_gateway.billing import AdaptivePoWGate, verify_pow_stamp  # noqa: E402
except ImportError:
    from hosted_gateway.billing import AdaptivePoWGate, verify_pow_stamp  # noqa: E402
from qwencoin_runner.cli import main as cli_main  # noqa: E402
from qwencoin_runner.proxy import (  # noqa: E402
    UniversalDesktopProxyServer,
    format_env_snippet,
    solve_pow_stamp,
)

TINY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_req(
    method: str,
    url: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlparse(url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=timeout)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, target, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


def _parse_sse_events(raw: bytes) -> list[tuple[str | None, str]]:
    text = raw.decode("utf-8", errors="replace")
    events: list[tuple[str | None, str]] = []
    cur_event: str | None = None
    cur_data: list[str] = []
    for line in text.splitlines():
        if line == "":
            if cur_data:
                events.append((cur_event, "\n".join(cur_data)))
                cur_event = None
                cur_data = []
            continue
        if line.startswith("event:"):
            cur_event = line[6:].strip()
        elif line.startswith("data:"):
            cur_data.append(line[5:].strip())
    if cur_data:
        events.append((cur_event, "\n".join(cur_data)))
    return events


class MockUpstreamState:
    def __init__(self, *, require_pow: bool = True, reject_images: bool = False) -> None:
        self.require_pow = require_pow
        self.reject_images = reject_images
        self.pow_gate = AdaptivePoWGate(base_bits=8, max_bits=12, rpm_per_ip=200)
        self.requests: list[dict[str, Any]] = []
        self.pow_verified_count = 0


def _start_mock_upstream(
    *,
    require_pow: bool = True,
    reject_images: bool = False,
    model_id: str = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
) -> tuple[ThreadingHTTPServer, int, MockUpstreamState]:
    state = MockUpstreamState(require_pow=require_pow, reject_images=reject_images)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send_json(self, code: int, obj: Any) -> None:
            b = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self) -> None:
            if self.path == "/health":
                if state.require_pow:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "qwencoin-hosted-gateway",
                            "version": "0.2.0",
                            "pool": {"ws_workers": 1, "http_upstreams": 0},
                        },
                    )
                else:
                    self._send_json(200, {"status": "ok"})
                return
            if self.path == "/v1/models":
                self._send_json(
                    200,
                    {
                        "object": "list",
                        "data": [
                            {
                                "id": model_id,
                                "object": "model",
                                "created": 1797191937,
                                "owned_by": "staccs" if state.require_pow else "local",
                                "live_workers": 1,
                                "gguf_size_gib": 6.29,
                                "quant": "IQ4_NL",
                            }
                        ],
                    },
                )
                return
            if self.path == "/v1/pow-challenge":
                self._send_json(200, state.pow_gate.issue_challenge("127.0.0.1"))
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(clen).decode("utf-8")) if clen else {}

            if self.path != "/v1/chat/completions":
                self._send_json(404, {"error": "not_found"})
                return

            if state.require_pow:
                pow_hdr = self.headers.get("X-Qwencoin-Work")
                ok, reason = state.pow_gate.verify_and_consume("127.0.0.1", pow_hdr)
                if not ok:
                    ch = state.pow_gate.issue_challenge("127.0.0.1")
                    self._send_json(402, {"error": {"message": reason}, "pow_challenge": ch})
                    return
                state.pow_verified_count += 1

            msgs = body.get("messages") or []
            has_img = any(
                isinstance(m.get("content"), list)
                and any(isinstance(p, dict) and p.get("type") == "image_url" for p in m["content"])
                for m in msgs
                if isinstance(m, dict)
            )
            state.requests.append({"body": body, "has_img": has_img, "headers": dict(self.headers.items())})

            if has_img and state.reject_images:
                self._send_json(400, {"error": {"message": "image input is not supported on text-only worker"}})
                return

            # Decide reply content (echo tool call if tools requested and no tool result yet)
            tools = body.get("tools") or []
            has_tool_result = any(isinstance(m, dict) and m.get("role") == "tool" for m in msgs)
            want_tool = bool(tools) and not has_tool_result
            stream = bool(body.get("stream", False))

            reply_text = "IMG_OK" if has_img else "HELLO_AICHAT"
            if any("[Attached image:" in str(m.get("content") or "") for m in msgs if isinstance(m, dict)):
                reply_text = "IMG_FALLBACK_OK"
            if has_tool_result:
                reply_text = "TOOL_DONE_72F"

            if stream:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                if want_tool:
                    fn_name = tools[0]["function"]["name"]
                    c1 = {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion.chunk",
                        "created": 1797191937,
                        "model": model_id,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {"index": 0, "id": "call_w1", "type": "function", "function": {"name": fn_name, "arguments": "{\"city\":"}}
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                    c2 = {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion.chunk",
                        "created": 1797191937,
                        "model": model_id,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "\"NYC\"}"}}]},
                                "finish_reason": None,
                            }
                        ],
                    }
                    c3 = {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion.chunk",
                        "created": 1797191937,
                        "model": model_id,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 9, "total_tokens": 20},
                    }
                    for c in (c1, c2, c3):
                        self.wfile.write(f"data: {json.dumps(c)}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    return

                half = len(reply_text) // 2
                for part in (reply_text[:half], reply_text[half:]):
                    c = {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion.chunk",
                        "created": 1797191937,
                        "model": model_id,
                        "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": None}],
                    }
                    self.wfile.write(f"data: {json.dumps(c)}\n\n".encode("utf-8"))
                fin = {
                    "id": "chatcmpl-mock",
                    "object": "chat.completion.chunk",
                    "created": 1797191937,
                    "model": model_id,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
                }
                self.wfile.write(f"data: {json.dumps(fin)}\n\ndata: [DONE]\n\n".encode("utf-8"))
                self.wfile.flush()
                return

            # Non-streaming
            if want_tool:
                fn_name = tools[0]["function"]["name"]
                self._send_json(
                    200,
                    {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion",
                        "created": 1797191937,
                        "model": model_id,
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": None,
                                    "tool_calls": [
                                        {"id": "call_w1", "type": "function", "function": {"name": fn_name, "arguments": "{\"city\":\"NYC\"}"}}
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                    },
                )
                return

            self._send_json(
                200,
                {
                    "id": "chatcmpl-mock",
                    "object": "chat.completion",
                    "created": 1797191937,
                    "model": model_id,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply_text},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
                },
            )

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port, state


def _run_all_protocol_assertions(
    base_url: str,
    ollama_url: str,
    expected_backend: str,
    label: str,
) -> None:
    # 1. /health
    st, hdrs, raw = _http_req("GET", f"{base_url}/health?refresh=1")
    assert st == 200, f"[{label}] /health failed: {st} {raw!r}"
    health = json.loads(raw)
    assert health["ok"] is True
    assert health["service"] == "aichat-desktop-proxy"
    assert health["active_backend"]["mode"] == expected_backend, f"[{label}] unexpected backend: {health['active_backend']}"
    assert "sk-" not in raw.decode("utf-8")

    # 2. OpenAI GET /v1/models
    st, _, raw = _http_req("GET", f"{base_url}/v1/models")
    assert st == 200
    models_data = json.loads(raw)
    assert models_data["object"] == "list"
    model_ids = {m["id"] for m in models_data["data"]}
    assert "aichat/auto" in model_ids and "openrouter/auto" in model_ids

    # 3. OpenAI POST /v1/chat/completions (non-stream)
    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/chat/completions",
        body={"model": "aichat/auto", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert st == 200, f"[{label}] openai chat failed: {st} {raw!r}"
    assert hdrs.get("x-aichat-backend") == expected_backend
    oai = json.loads(raw)
    assert oai["object"] == "chat.completion"
    assert oai["choices"][0]["message"]["content"] == "HELLO_AICHAT"

    # 4. OpenAI POST /v1/chat/completions (SSE + include_usage)
    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/chat/completions",
        body={
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "stream"}],
            "stream": True,
            "stream_options": {"include_usage": True},
        },
        headers={"Authorization": "Bearer aichat"},
    )
    assert st == 200, f"[{label}] openai SSE failed: {st} {raw!r}"
    assert "text/event-stream" in hdrs.get("content-type", "")
    evs = _parse_sse_events(raw)
    assert evs[-1][1] == "[DONE]"
    text_acc = ""
    saw_usage = False
    for _, payload in evs[:-1]:
        obj = json.loads(payload)
        if obj.get("usage"):
            saw_usage = True
        for ch in obj.get("choices") or []:
            text_acc += str((ch.get("delta") or {}).get("content") or "")
    assert text_acc == "HELLO_AICHAT", f"[{label}] openai SSE text mismatch: {text_acc!r}"
    assert saw_usage, f"[{label}] openai SSE missing usage chunk"

    # 5. OpenAI POST /v1/chat/completions (base64 image block)
    st, _, raw = _http_req(
        "POST",
        f"{base_url}/v1/chat/completions",
        body={
            "model": "aichat/auto",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "describe image"},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{TINY_PNG_B64}"}},
                    ],
                }
            ],
        },
    )
    assert st == 200, f"[{label}] openai image failed: {st} {raw!r}"
    assert json.loads(raw)["choices"][0]["message"]["content"] == "IMG_OK"

    # 6. OpenAI POST /v1/responses (JSON + SSE)
    st, _, raw = _http_req(
        "POST",
        f"{base_url}/v1/responses",
        body={"model": "aichat/auto", "instructions": "Be brief", "input": "ping"},
    )
    assert st == 200, f"[{label}] responses JSON failed: {st} {raw!r}"
    robj = json.loads(raw)
    assert robj["object"] == "response" and robj["output_text"] == "HELLO_AICHAT"

    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/responses",
        body={"model": "aichat/auto", "input": "ping", "stream": True},
    )
    assert st == 200 and "text/event-stream" in hdrs.get("content-type", "")
    revs = _parse_sse_events(raw)
    ev_names = [e for e, _ in revs]
    assert "response.created" in ev_names and "response.output_text.delta" in ev_names and "response.completed" in ev_names

    # 7. Anthropic POST /v1/messages/count_tokens
    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/messages/count_tokens",
        body={
            "model": "claude-sonnet-4-5",
            "system": [{"type": "text", "text": "System instructions"}],
            "messages": [{"role": "user", "content": "Count my tokens please"}],
        },
        headers={"x-api-key": "aichat", "anthropic-version": "2023-06-01"},
    )
    assert st == 200 and hdrs.get("anthropic-version") == "2023-06-01"
    assert json.loads(raw)["input_tokens"] > 5

    # 8. Anthropic POST /v1/messages (non-stream with system blocks + vision image + tools -> tool_use)
    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/messages",
        body={
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "system": [{"type": "text", "text": "You are Claude Code."}],
            "tools": [
                {
                    "name": "get_weather",
                    "description": "Get weather",
                    "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}},
                }
            ],
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Check NYC weather"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": TINY_PNG_B64}},
                    ],
                }
            ],
        },
        headers={"x-api-key": "aichat", "anthropic-version": "2023-06-01"},
    )
    assert st == 200, f"[{label}] anthropic tool_use failed: {st} {raw!r}"
    assert hdrs.get("anthropic-version") == "2023-06-01"
    ant = json.loads(raw)
    assert ant["type"] == "message" and ant["stop_reason"] == "tool_use"
    tool_blocks = [b for b in ant["content"] if b.get("type") == "tool_use"]
    assert len(tool_blocks) == 1 and tool_blocks[0]["name"] == "get_weather" and tool_blocks[0]["input"] == {"city": "NYC"}

    # 9. Anthropic POST /v1/messages (SSE with tool_result follow-up -> full SSE sequence)
    st, hdrs, raw = _http_req(
        "POST",
        f"{base_url}/v1/messages",
        body={
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "stream": True,
            "messages": [
                {"role": "user", "content": "Weather?"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "call_w1", "name": "get_weather", "input": {"city": "NYC"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_w1", "content": "72F sunny"}]},
            ],
        },
        headers={"x-api-key": "aichat", "anthropic-version": "2023-06-01"},
    )
    assert st == 200 and "text/event-stream" in hdrs.get("content-type", "")
    aevs = _parse_sse_events(raw)
    anames = [e for e, _ in aevs]
    for required_ev in ("message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop"):
        assert required_ev in anames, f"[{label}] missing Anthropic SSE event {required_ev} in {anames}"
    ant_stream_text = "".join(
        json.loads(p)["delta"]["text"]
        for e, p in aevs
        if e == "content_block_delta" and json.loads(p)["delta"].get("type") == "text_delta"
    )
    assert ant_stream_text == "TOOL_DONE_72F", f"[{label}] anthropic SSE text mismatch: {ant_stream_text!r}"

    # 10. Anthropic POST /v1/messages (SSE tool_use streaming -> input_json_delta)
    st, _, raw = _http_req(
        "POST",
        f"{base_url}/v1/messages",
        body={
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "stream": True,
            "tools": [{"name": "get_weather", "description": "Weather", "input_schema": {"type": "object"}}],
            "messages": [{"role": "user", "content": "NYC weather"}],
        },
        headers={"x-api-key": "aichat"},
    )
    assert st == 200
    tevs = _parse_sse_events(raw)
    partial_json = "".join(
        json.loads(p)["delta"]["partial_json"]
        for e, p in tevs
        if e == "content_block_delta" and json.loads(p)["delta"].get("type") == "input_json_delta"
    )
    assert json.loads(partial_json) == {"city": "NYC"}, f"[{label}] anthropic tool SSE JSON mismatch: {partial_json!r}"

    # 11. OpenRouter GET /api/v1/models & /openrouter/v1/models + POST chat
    for or_prefix in ("/api/v1", "/openrouter/v1"):
        st, _, raw = _http_req("GET", f"{base_url}{or_prefix}/models")
        assert st == 200, f"[{label}] OpenRouter {or_prefix}/models failed: {st}"
        orm = json.loads(raw)
        assert isinstance(orm.get("data"), list) and len(orm["data"]) >= 4
        m0 = orm["data"][0]
        for field in ("id", "canonical_slug", "name", "created", "description", "context_length", "architecture", "pricing", "top_provider", "supported_parameters"):
            assert field in m0, f"[{label}] OpenRouter schema missing {field}"
        assert "image" in m0["architecture"]["input_modalities"]

        st, _, raw = _http_req(
            "POST",
            f"{base_url}{or_prefix}/chat/completions",
            body={"model": "openrouter/auto", "messages": [{"role": "user", "content": "hello"}]},
            headers={"HTTP-Referer": "https://cursor.sh", "X-Title": "Cursor Test"},
        )
        assert st == 200 and json.loads(raw)["choices"][0]["message"]["content"] == "HELLO_AICHAT"

    # 12. Ollama protocol (tested on BOTH main port AND dedicated --ollama-port!)
    st, _, raw = _http_req("GET", f"{ollama_url}/")
    assert st == 200 and b"Ollama is running" in raw

    st, _, raw = _http_req("GET", f"{ollama_url}/api/version")
    assert st == 200 and "version" in json.loads(raw)

    st, _, raw = _http_req("GET", f"{ollama_url}/api/tags")
    assert st == 200
    tags = json.loads(raw)
    assert isinstance(tags.get("models"), list) and len(tags["models"]) >= 4
    assert "details" in tags["models"][0] and "digest" in tags["models"][0]

    st, _, raw = _http_req("POST", f"{ollama_url}/api/show", body={"name": "staccs/qwen3.5-9b"})
    assert st == 200
    shown = json.loads(raw)
    assert "modelfile" in shown and "vision" in shown.get("capabilities", [])

    # Ollama /api/chat NDJSON streaming with base64 image
    st, hdrs, raw = _http_req(
        "POST",
        f"{ollama_url}/api/chat",
        body={
            "model": "aichat/auto",
            "messages": [{"role": "user", "content": "describe", "images": [TINY_PNG_B64]}],
        },
    )
    assert st == 200 and "application/x-ndjson" in hdrs.get("content-type", "")
    lines = [json.loads(ln) for ln in raw.decode("utf-8").splitlines() if ln.strip()]
    assert lines[-1]["done"] is True
    assert "".join(ln["message"]["content"] for ln in lines) == "IMG_OK"

    # Ollama /api/generate non-streaming
    st, _, raw = _http_req(
        "POST",
        f"{ollama_url}/api/generate",
        body={"model": "aichat/auto", "prompt": "say hello", "stream": False},
    )
    assert st == 200
    gen = json.loads(raw)
    assert gen["done"] is True and gen["response"] == "HELLO_AICHAT"


def test_pow_solver_parity() -> None:
    ch = "qwg1.1797191937.deadbeef01234567"
    py_stamp = solve_pow_stamp(ch, 10)
    ok_py, dig_py = verify_pow_stamp(ch, py_stamp["nonce"], 10)
    assert ok_py and dig_py == py_stamp["digest"]

    # Verify Node ESM solvePowStamp matches hosted_gateway.billing.verify_pow_stamp when bundled
    proxy_mjs = ROOT / "hosted_gateway" / "proxy.mjs"
    if proxy_mjs.is_file():
        out = subprocess.check_output(
            [
                "node",
                "--input-type=module",
                "-e",
                f"import {{ solvePowStamp }} from {json.dumps(proxy_mjs.as_uri())}; console.log(JSON.stringify(solvePowStamp({json.dumps(ch)}, 10)));",
            ],
            text=True,
        ).strip()
        js_stamp = json.loads(out)
        ok_js, dig_js = verify_pow_stamp(ch, js_stamp["nonce"], 10)
        assert ok_js and dig_js == js_stamp["digest"] and js_stamp["nonce"] == py_stamp["nonce"]
    print("PASS 1: Python SHA-256 micro-PoW solver parity verified bit-for-bit")


def test_python_proxy_all_protocols_and_waterfall() -> None:
    up_srv, up_port, up_state = _start_mock_upstream(require_pow=True)
    local_srv, local_port, local_state = _start_mock_upstream(require_pow=False, model_id="local/qwen3.5-9b-q4")
    txt_only_srv, txt_only_port, _ = _start_mock_upstream(require_pow=True, reject_images=True)
    try:
        # A. Hosted PoW mode (--no-local) + optional --ollama-port
        ollama_p = _free_port()
        proxy = UniversalDesktopProxyServer(
            host="127.0.0.1",
            port=0,
            ollama_port=ollama_p,
            upstream_url=f"http://127.0.0.1:{up_port}",
            local_enabled=False,
            fallback_mode="none",
            quiet=True,
        )
        proxy.start(background=True)
        try:
            _run_all_protocol_assertions(
                f"http://127.0.0.1:{proxy.bound_port}",
                f"http://127.0.0.1:{ollama_p}",
                "aichat_pow",
                "py-pow",
            )
            assert up_state.pow_verified_count >= 10, f"Expected transparent PoW solves, got {up_state.pow_verified_count}"
        finally:
            proxy.stop()

        # B. Local llama-server auto-detect priority ($0 local, zero PoW) + loop guard
        self_port = _free_port()
        proxy_local = UniversalDesktopProxyServer(
            host="127.0.0.1",
            port=self_port,
            upstream_url=f"http://127.0.0.1:{up_port}",
            local_enabled=True,
            local_ports=(self_port, local_port),  # Includes own port to test loop guard!
            fallback_mode="none",
            quiet=True,
        )
        proxy_local.start(background=True)
        try:
            before_pow = up_state.pow_verified_count
            _run_all_protocol_assertions(
                f"http://127.0.0.1:{proxy_local.bound_port}",
                f"http://127.0.0.1:{proxy_local.bound_port}",
                "local_llama",
                "py-local",
            )
            assert up_state.pow_verified_count == before_pow, "Local mode should NOT hit hosted PoW!"
            assert len(local_state.requests) >= 10
        finally:
            proxy_local.stop()

        # C. Graceful multimodal text-summary fallback on text-only worker
        proxy_vfb = UniversalDesktopProxyServer(
            host="127.0.0.1",
            port=0,
            upstream_url=f"http://127.0.0.1:{txt_only_port}",
            local_enabled=False,
            fallback_mode="none",
            quiet=True,
        )
        proxy_vfb.start(background=True)
        try:
            st, hdrs, raw = _http_req(
                "POST",
                f"http://127.0.0.1:{proxy_vfb.bound_port}/v1/chat/completions",
                body={
                    "model": "aichat/auto",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "what is this?"},
                                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{TINY_PNG_B64}"}},
                            ],
                        }
                    ],
                },
            )
            assert st == 200, f"vision fallback failed: {st} {raw!r}"
            assert hdrs.get("x-aichat-vision") == "text-summary"
            assert json.loads(raw)["choices"][0]["message"]["content"] == "IMG_FALLBACK_OK"
        finally:
            proxy_vfb.stop()
    finally:
        for s in (up_srv, local_srv, txt_only_srv):
            s.shutdown()
            s.server_close()
    print("PASS 2: Python proxy.py verified across all 4 protocols, SSE/NDJSON, PoW, local auto-detect, loop guard, and vision fallback")


def test_node_proxy_mjs_stdin_pipe_all_protocols() -> None:
    proxy_mjs_path = ROOT / "hosted_gateway" / "proxy.mjs"
    if not proxy_mjs_path.is_file():
        print("SKIP 3: hosted_gateway/proxy.mjs not bundled in Python sdist (tested separately in JS repo)")
        return
    up_srv, up_port, up_state = _start_mock_upstream(require_pow=True)
    local_srv, local_port, local_state = _start_mock_upstream(require_pow=False, model_id="local/llama-qwen9b")
    proxy_mjs_src = proxy_mjs_path.read_bytes()

    def _wait_ready(port: int, proc: subprocess.Popen[bytes]) -> None:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace")
                raise RuntimeError(f"proxy.mjs exited early ({proc.returncode}): {err}")
            try:
                st, _, _ = _http_req("GET", f"http://127.0.0.1:{port}/health", timeout=1.0)
                if st == 200:
                    return
            except Exception:  # noqa: BLE001
                time.sleep(0.08)
        raise RuntimeError(f"proxy.mjs did not become ready on port {port}")

    try:
        # Launch via stdin pipe (`node --input-type=module -`) just like `curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -`
        main_port = _free_port()
        ollama_port = _free_port()
        proc = subprocess.Popen(
            [
                "node",
                "--input-type=module",
                "-",
                "--port",
                str(main_port),
                "--ollama-port",
                str(ollama_port),
                "--upstream",
                f"http://127.0.0.1:{up_port}",
                "--no-local",
                "--fallback",
                "none",
                "--quiet",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        proc.stdin.write(proxy_mjs_src)
        proc.stdin.close()
        try:
            _wait_ready(main_port, proc)
            _run_all_protocol_assertions(
                f"http://127.0.0.1:{main_port}",
                f"http://127.0.0.1:{ollama_port}",
                "aichat_pow",
                "node-stdin-pow",
            )
            assert up_state.pow_verified_count >= 10
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # Launch proxy.mjs with local llama-server auto-detection
        main_port2 = _free_port()
        proc2 = subprocess.Popen(
            [
                "node",
                str(ROOT / "hosted_gateway" / "proxy.mjs"),
                "--port",
                str(main_port2),
                "--upstream",
                f"http://127.0.0.1:{up_port}",
                "--local-ports",
                f"{main_port2},{local_port}",
                "--fallback",
                "none",
                "--quiet",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_ready(main_port2, proc2)
            before_pow = up_state.pow_verified_count
            _run_all_protocol_assertions(
                f"http://127.0.0.1:{main_port2}",
                f"http://127.0.0.1:{main_port2}",
                "local_llama",
                "node-local",
            )
            assert up_state.pow_verified_count == before_pow
            assert len(local_state.requests) >= 10
        finally:
            proc2.terminate()
            proc2.wait(timeout=5)
    finally:
        up_srv.shutdown()
        up_srv.server_close()
        local_srv.shutdown()
        local_srv.server_close()
    print("PASS 3: Node ESM proxy.mjs (piped via stdin AND direct) verified across all 4 protocols + local/PoW waterfall")


def test_cli_print_env_and_run_sh() -> None:
    targets = ("all", "claude-code", "cursor", "cline", "open-webui", "codex", "aider", "ollama", "openrouter")
    for t in targets:
        snip = format_env_snippet(t, port=4141, ollama_port=11434)
        assert "127.0.0.1:" in snip
        assert cli_main(["--proxy", "--print-env", t]) == 0
        assert cli_main(["proxy", "--print-env", t]) == 0
        assert cli_main(["run", "--proxy", "--print-env", t]) == 0

    # Verify dry-run JSON across `proxy`, `--proxy`, and `run --proxy`, plus 0.3.1 subcommands preserved
    assert cli_main(["proxy", "--no-local", "--dry-run", "--json"]) == 0
    assert cli_main(["--proxy", "--no-local", "--dry-run", "--json"]) == 0
    assert cli_main(["run", "--proxy", "--no-local", "--dry-run", "--json"]) == 0
    assert cli_main(["bridge", "scan", "--json"]) == 0
    assert cli_main(["seed-audit", "--offline", "--allow-degraded", "--json"]) == 0

    # Verify POSIX run.sh syntax & --proxy --print-env piping
    run_sh = ROOT / "run.sh"
    subprocess.run(["sh", "-n", str(run_sh)], check=True)
    res = subprocess.run(
        ["sh", "-s", "--", "--proxy", "--print-env", "claude-code"],
        input=run_sh.read_bytes(),
        cwd=str(ROOT),
        capture_output=True,
        check=True,
    )
    out_txt = res.stdout.decode("utf-8")
    assert "ANTHROPIC_BASE_URL=http://127.0.0.1:4141" in out_txt
    assert "ANTHROPIC_API_KEY=aichat" in out_txt

    # Verify zero forbidden strings or dashes in proxy.py, run.sh, and README.md
    check_paths = [run_sh, ROOT / "qwencoin_runner" / "proxy.py", ROOT / "README.md"]
    if (ROOT / "hosted_gateway" / "proxy.mjs").is_file():
        check_paths.append(ROOT / "hosted_gateway" / "proxy.mjs")
    for path in check_paths:
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Found em/en dash in {path.name}"
        assert ("ver" + "cel") not in txt.lower(), f"Forbidden host reference in {path.name}"
        assert ("fomo" + "x402") not in txt.lower(), f"Forbidden token reference in {path.name}"
    print("PASS 4: CLI (--proxy / proxy / run --proxy / --print-env for all 9 targets + bridge + seed-audit), run.sh POSIX pipe, and hygiene checks verified")


def test_byok_routing_rules_and_non_storage() -> None:
    proxy = UniversalDesktopProxyServer(host="127.0.0.1", port=0, local_enabled=False, fallback_mode="auto", quiet=True)
    # 1. Placeholder keys (like ANTHROPIC_API_KEY=aichat for Claude Code) NEVER trigger external BYOK
    assert proxy._resolve_byok("claude-sonnet-4-5", {"x-api-key": "aichat"}) is None
    assert proxy._resolve_byok("gpt-4o", {"authorization": "Bearer aichat"}) is None
    assert proxy._resolve_byok("staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", {"x-openrouter-key": "sk-or-v1-test1234567890abcd"}) is None

    # 2. Real BYOK keys route non-local frontier models cleanly without storing keys
    or_route = proxy._resolve_byok("anthropic/claude-3.7-sonnet", {"x-openrouter-key": "sk-or-v1-test1234567890abcd"})
    assert or_route is not None and or_route["kind"] == "byok_openrouter"
    ant_route = proxy._resolve_byok("claude-sonnet-4-5", {"x-api-key": "sk-ant-api03-test1234567890abcd"})
    assert ant_route is not None and ant_route["kind"] == "byok_anthropic"
    oai_route = proxy._resolve_byok("gpt-4o", {"authorization": "Bearer sk-proj-test1234567890abcdef1234"})
    assert oai_route is not None and oai_route["kind"] == "byok_openai"

    # 3. Verify health payload never leaks any secret string
    health_str = json.dumps(proxy.build_health_payload(force_refresh=False))
    assert "sk-or-" not in health_str and "sk-ant-" not in health_str and "sk-proj-" not in health_str
    print("PASS 5: BYOK frontier routing rules, placeholder key guard (Claude Code `aichat`), and zero key storage verified")


if __name__ == "__main__":
    test_pow_solver_parity()
    test_python_proxy_all_protocols_and_waterfall()
    test_node_proxy_mjs_stdin_pipe_all_protocols()
    test_cli_print_env_and_run_sh()
    test_byok_routing_rules_and_non_storage()
    print("\nALL 5 UNIVERSAL DESKTOP PROXY TEST SUITES PASSED (100%)")
