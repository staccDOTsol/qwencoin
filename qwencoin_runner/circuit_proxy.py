#!/usr/bin/env python3
"""Local GGUF Circuit & Tool Proxy (`127.0.0.1:8787`) for LM Studio, Ollama, and llama-server.

Pure Python 3 stdlib localhost OpenAI-compatible proxy that shares the exact same deterministic
verifiable circuit contract and BIP-340 proof envelopes as hosted `aichat.fyi`:

  Shared Verifiable Circuit Endpoints ($0 local parity with aichat.fyi):
    - `GET  /v1/circuits`          OpenAI-compatible JSON schemas + attestation pubkey
    - `POST /v1/circuits/execute`  Deterministic execution returning signed proof envelope
    - `POST /v1/circuits/verify`   Stateless verification of any hosted or local proof envelope
    - `POST /v1/chat/completions`  Streaming & non-streaming with OpenAI `tools` / `tool_choice`
                                   forwarding + automatic fulfillment of `qwc_*` & baked circuits

  Supported tool-call dialects:
    1. OpenAI native: `message.tool_calls` array
    2. Qwen XML:      `<tool_call><function=NAME><parameter=k>v</parameter></function></tool_call>`
    3. Qwen JSON:     `<tool_call>{"name": "...", "arguments": {...}}</tool_call>`
    4. Amazon Ergo:   `<ctrl3>{"name": "...", "arguments": {...}}<ctrl4>`
    5. Inkling 2:     `<|content_invoke_tool_json|>{"name": "...", "args": {...}}<|end_message|>`

  Safety & Opt-In Mesh Sharing:
    - Write / fund-moving tools (`send`, `post`, `tip`, `swap`, `order`, `withdraw`) are
      blocked by default unless explicitly authorized.
    - One-flag `--share-idle-slots` enables idle-only background worker sharing (strictly
      paused whenever `active_local_requests > 0`).
    - One-flag `--enable-node` tracks/reports local Qwencoin L1 RPC status alongside the proxy.
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked directly as `python3 qwencoin_runner/circuit_proxy.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tools.hosted_gateway.circuits import (  # noqa: E402
    CIRCUIT_SPECS,
    TRACE_SCHEMA,
    CircuitRuntime,
    ParsedCall,
    compact_bits_to_target,
    extract_execute_request,
    hash160_hex,
    is_verifiable_circuit,
    is_write_tool,
    parse_all_tool_calls,
    resolve_circuit_id,
    ripemd160_bytes,
    verify_bech32_address,
    verify_proof_envelope,
)


# ===========================================================================
# Local Circuit & Read-Only Tool Executor (Write-Blocked by Default)
# ===========================================================================

_LIVE_READ_TOOLS = {
    "graph_status": "/graph/status.json",
    "aichat_graph_status": "/graph/status.json",
    "chain_status": "/graph/status.json",
    "aichat_health": "/health",
    "gateway_health": "/health",
    "aichat_transport": "/api/v1/transport",
    "transport_status": "/api/v1/transport",
}


class LocalCircuitExecutor:
    """Executes deterministic cryptographic circuits (signed BIP-340 envelopes) and read-only lookups locally."""

    def __init__(
        self,
        *,
        aichat_base_url: str = "https://aichat.fyi",
        allow_live_reads: bool = True,
        model_dir: Path | None = None,
        http_timeout: float = 4.0,
        attestation_seckey_hex: str | None = None,
    ) -> None:
        self.aichat_base_url = aichat_base_url.rstrip("/")
        self.allow_live_reads = allow_live_reads
        self.model_dir = model_dir
        self.http_timeout = http_timeout
        self.runtime = CircuitRuntime(
            execution_mode="local_circuit_proxy",
            attestation_seckey_hex=attestation_seckey_hex,
            model_dir=model_dir,
        )

    @property
    def attestation_pubkey(self) -> str:
        return self.runtime.attestation_pubkey

    def _is_write_tool(self, name: str) -> bool:
        return is_write_tool(name)

    def _fetch_json(self, path: str) -> dict[str, Any]:
        if not self.allow_live_reads:
            return {"ok": False, "error": "live_reads_disabled"}
        url = f"{self.aichat_base_url}{path}"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "gguf-circuit-proxy/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return {"ok": True, "source": url, "untrusted_chain_data": True, "data": data}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "source": url, "error": f"{type(exc).__name__}: {exc}"}

    def is_local_tool(self, name: str, *, dialect: str = "openai_tool_calls") -> bool:
        """Return True if `name` is a verifiable Qwencoin circuit, blocked write tool, or local read probe."""
        low = str(name or "").strip().lower()
        if not low:
            return False
        if dialect == "openai_tool_calls":
            # In OpenAI native `tool_calls`, execute `qwc_*` and canonical circuit aliases,
            # while leaving arbitrary user-defined tools (e.g. `get_weather`, `ping_probe`) untouched!
            if is_verifiable_circuit(low, strict_qwc_prefix=False):
                return True
            if low.startswith("qwc_") and is_write_tool(low):
                return True
            return low in _LIVE_READ_TOOLS
        # Baked template tag dialects (Qwen XML/JSON, Ergo, Inkling): also intercept write tools & circuits
        return is_verifiable_circuit(low, strict_qwc_prefix=False) or is_write_tool(low) or (low in _LIVE_READ_TOOLS)

    def execute_envelope(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a circuit or read-only probe and return the shared signed deterministic proof envelope."""
        t0 = time.perf_counter()
        tool = str(name or "").strip().lower()
        norm_args = dict(args) if isinstance(args, dict) else {}

        if tool in _LIVE_READ_TOOLS:
            res = self._fetch_json(_LIVE_READ_TOOLS[tool])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return self.runtime.sign_envelope(
                circuit_id=tool,
                requested_tool=name,
                args=norm_args,
                result=res,
                verified=bool(res.get("ok")),
                deterministic=False,
                runtime_ms=elapsed_ms,
            )

        return self.runtime.execute_envelope(name, norm_args)

    def execute(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a local circuit returning backward-compatible fields plus embedded `proof` envelope."""
        env = self.execute_envelope(name, args)
        inner = dict(env.get("result") or {})
        out: dict[str, Any] = {
            **inner,
            "ok": bool(env.get("ok")),
            "tool": name,
            "circuit_id": env.get("circuit_id"),
            "engine": "local_circuit_proxy",
            "in_weights": False,
            "result": inner,
            "proof": env,
        }
        if env.get("circuit_id") == "qwc_leanify_check":
            has_shard = bool(self.model_dir and (self.model_dir / "model-leanify-circuits.safetensors").is_file())
            out["leanify_shard_present_locally"] = has_shard
        if inner.get("blocked"):
            out["blocked"] = True
            out["reason"] = "write_tool_blocked_in_proxy"
        return out


# ===========================================================================
# Localhost OpenAI-Compatible Proxy Server (127.0.0.1:8787)
# ===========================================================================

DEFAULT_CIRCUIT_SYSTEM_PROMPT = (
    "Local Qwencoin circuit proxy is active ($0). For exact cryptographic verification or verifiable rails, "
    "call qwc_* OpenAI tools or emit <tool_call><function=qwc_sha256><parameter=text>...</parameter></function></tool_call>. "
    "Available verifiable tools: qwc_sha256, qwc_double_sha256, qwc_merkle_step, qwc_ripemd160, qwc_hash160, "
    "qwc_verify_bech32, qwc_qwork_eval, qwc_leanify_check, qwc_pcr_extend, qwc_rails_catalog."
)


class GgufCircuitProxy:
    """OpenAI-compatible localhost proxy executing verifiable circuits with hosted_gateway parity."""

    def __init__(
        self,
        *,
        upstream_url: str,
        host: str = "127.0.0.1",
        port: int = 8787,
        max_hops: int = 4,
        aichat_base_url: str = "https://aichat.fyi",
        allow_live_reads: bool = True,
        inject_circuit_prompt: bool = True,
        share_idle_slots: bool = False,
        enable_node: bool = False,
        node_rpc_url: str = "http://127.0.0.1:8732",
        model_dir: Path | None = None,
        attestation_seckey_hex: str | None = None,
        service_name: str = "gguf-circuit-proxy",
        default_model_id: str | None = None,
    ) -> None:
        self.upstream_url = upstream_url.rstrip("/")
        self.host = host
        self.port = int(port)
        self.max_hops = max(1, int(max_hops))
        self.executor = LocalCircuitExecutor(
            aichat_base_url=aichat_base_url,
            allow_live_reads=allow_live_reads,
            model_dir=model_dir,
            attestation_seckey_hex=attestation_seckey_hex,
        )
        self.circuits = self.executor.runtime
        self.inject_circuit_prompt = bool(inject_circuit_prompt)
        self.share_idle_slots = bool(share_idle_slots)
        self.enable_node = bool(enable_node)
        self.node_rpc_url = node_rpc_url.rstrip("/")
        self.service_name = service_name
        self.default_model_id = default_model_id
        self._lock = threading.Lock()
        self.active_local_requests = 0
        self.total_local_requests = 0
        self.total_tools_executed = 0
        self.total_blocked_writes = 0
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def idle_slot_available(self) -> bool:
        with self._lock:
            return self.share_idle_slots and (self.active_local_requests == 0)

    @staticmethod
    def _next_hop_tool_choice(tool_choice: Any) -> Any:
        if isinstance(tool_choice, dict):
            return "auto"
        if isinstance(tool_choice, str) and tool_choice.strip().lower() == "required":
            return "auto"
        return tool_choice

    def _call_upstream_chat(self, payload: dict[str, Any], *, timeout: float = 120.0) -> tuple[int, dict[str, Any]]:
        req_payload = dict(payload)
        req_payload["stream"] = False
        url = (
            f"{self.upstream_url}/chat/completions"
            if self.upstream_url.endswith("/v1")
            else f"{self.upstream_url}/v1/chat/completions"
        )
        req = urllib.request.Request(
            url,
            data=json.dumps(req_payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, {"error": raw[:400]}
        except Exception as exc:  # noqa: BLE001
            return 502, {"error": f"upstream_unreachable: {exc}"}

    def handle_chat_completions(self, body: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Run multi-hop verifiable circuit/tool execution loop against the local GGUF backend."""
        with self._lock:
            self.active_local_requests += 1
            self.total_local_requests += 1
        try:
            messages = [dict(m) for m in (body.get("messages") or []) if isinstance(m, dict)]
            # Fix #68 GGUF binary-header cliff: GGUFs whose embedded tokenizer.chat_template
            # lacks Qwencoin tool definitions still get local circuit prompt guidance via proxy.
            if self.inject_circuit_prompt:
                has_circuit_hint = any(
                    m.get("role") == "system" and "circuit" in str(m.get("content") or "").lower()
                    for m in messages
                )
                if not has_circuit_hint:
                    messages.insert(0, {"role": "system", "content": DEFAULT_CIRCUIT_SYSTEM_PROMPT})

            cur_payload = dict(body)
            cur_payload.pop("auto_execute_circuits", None)
            cur_payload["messages"] = messages
            tool_choice = body.get("tool_choice")
            auto_exec = (body.get("auto_execute_circuits", True) is not False) and not (
                isinstance(tool_choice, str) and tool_choice.strip().lower() == "none"
            )

            proofs: list[dict[str, Any]] = []
            trace: list[dict[str, Any]] = []
            hops = 0
            last_code = 200
            last_resp: dict[str, Any] = {}

            for hop in range(self.max_hops):
                hops = hop + 1
                code, resp = self._call_upstream_chat(cur_payload)
                last_code, last_resp = code, resp
                if code != 200 or not isinstance(resp, dict):
                    break
                choices = resp.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    break
                msg = choices[0].get("message") or {}
                content = str(msg.get("content") or "")
                reasoning = str(msg.get("reasoning_content") or "")
                openai_tcs = [t for t in (msg.get("tool_calls") or []) if isinstance(t, dict)]
                parsed = parse_all_tool_calls(f"{reasoning}\n{content}", openai_tool_calls=openai_tcs or None)
                if not parsed or not auto_exec:
                    break

                auto_calls = [c for c in parsed if self.executor.is_local_tool(c.name, dialect=c.dialect)]
                user_tcs = [
                    tc for tc in openai_tcs
                    if not self.executor.is_local_tool(
                        str((tc.get("function") or {}).get("name") or tc.get("name") or ""),
                        dialect="openai_tool_calls",
                    )
                ]
                if not auto_calls:
                    # Pure user-defined tool calls: return untouched to OpenAI client
                    break

                has_openai = any(c.dialect == "openai_tool_calls" for c in auto_calls)
                assistant_msg: dict[str, Any] = {"role": "assistant", "content": content or (None if has_openai else "")}
                if has_openai and openai_tcs:
                    assistant_msg["tool_calls"] = openai_tcs
                messages.append(assistant_msg)

                result_blocks: list[str] = []
                for idx, call in enumerate(auto_calls):
                    env = self.executor.execute_envelope(call.name, call.arguments)
                    proofs.append(env)
                    with self._lock:
                        self.total_tools_executed += 1
                        if (env.get("result") or {}).get("blocked"):
                            self.total_blocked_writes += 1
                    trace.append(
                        {
                            "hop": hop + 1,
                            "dialect": call.dialect,
                            "tool": call.name,
                            "circuit_id": env["circuit_id"],
                            "arguments": call.arguments,
                            "result": env["result"],
                            "proof": env,
                        }
                    )
                    env_json = json.dumps(env, separators=(",", ":"), ensure_ascii=False)
                    if call.dialect == "openai_tool_calls":
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call.call_id or f"call_qwc_{hop}_{idx}",
                                "name": call.name,
                                "content": env_json,
                            }
                        )
                    else:
                        result_blocks.append(f'<tool_response name="{call.name}">{env_json}</tool_response>')
                if result_blocks:
                    messages.append(
                        {
                            "role": "user",
                            "content": "\n".join(result_blocks) + "\nUse these verified local circuit proof envelopes to give your final answer.",
                        }
                    )

                # If there were also unfulfilled user-defined tools, return them alongside executed circuit proofs
                if user_tcs:
                    choices[0]["message"] = {**msg, "tool_calls": user_tcs}
                    choices[0]["finish_reason"] = "tool_calls"
                    break

                cur_payload["messages"] = messages
                if "tool_choice" in cur_payload:
                    cur_payload["tool_choice"] = self._next_hop_tool_choice(cur_payload["tool_choice"])

            if isinstance(last_resp, dict) and last_code == 200:
                last_resp["x_qwencoin_circuits"] = {
                    "schema": TRACE_SCHEMA,
                    "proxy": "gguf_circuit_proxy/1.0",
                    "execution_mode": self.circuits.execution_mode,
                    "attestation_pubkey": self.circuits.attestation_pubkey,
                    "hops": hops,
                    "tools_executed": len(trace),
                    "verified_count": sum(1 for p in proofs if p.get("verified")),
                    "proofs": proofs,
                    "trace": trace,
                }
            headers = {
                "X-Qwencoin-Circuit-Hops": str(hops),
                "X-Qwencoin-Tools-Executed": str(len(trace)),
                "X-Qwencoin-Attestation-Pubkey": self.circuits.attestation_pubkey,
                "X-Qwencoin-Idle-Share": "enabled" if self.share_idle_slots else "off",
            }
            return last_code, last_resp, headers
        finally:
            with self._lock:
                self.active_local_requests = max(0, self.active_local_requests - 1)

    def build_server(self) -> ThreadingHTTPServer:
        proxy = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                if proxy.service_name == "qwencoin-runner":
                    sys.stderr.write(f"[qwencoin-runner] {self.address_string()} " + (fmt % args) + "\n")
                    sys.stderr.flush()
                return

            def _send_cors(self) -> None:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.send_header(
                    "Access-Control-Expose-Headers",
                    "X-Qwencoin-Circuit-Id, X-Qwencoin-Circuit-Verified, X-Qwencoin-Circuit-Result-Hash, "
                    "X-Qwencoin-Circuit-Hops, X-Qwencoin-Tools-Executed, X-Qwencoin-Attestation-Pubkey",
                )

            def _send_json(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self._send_cors()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()

            def _send_chat_sse(self, out: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(200)
                self._send_cors()
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.send_header("Connection", "close")
                self.end_headers()

                def _emit(obj: dict[str, Any]) -> None:
                    self.wfile.write(("data: " + json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                    self.wfile.flush()

                cid = str(out.get("id") or f"chatcmpl-local-{int(time.time() * 1000)}")
                model = str(out.get("model") or proxy.default_model_id or "local")
                created = int(out.get("created") or time.time())
                circuits_meta = out.get("x_qwencoin_circuits") if isinstance(out.get("x_qwencoin_circuits"), dict) else {}

                # Emit mid-stream proof chunks matching hosted_gateway SSE parity
                for env in circuits_meta.get("proofs") or []:
                    _emit(
                        {
                            "id": cid,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
                            "x_qwencoin_circuit_proof": env,
                        }
                    )

                choices = out.get("choices") or []
                ch0 = choices[0] if choices and isinstance(choices[0], dict) else {}
                msg = ch0.get("message") if isinstance(ch0.get("message"), dict) else {}
                content = str(msg.get("content") or "")
                tcs = msg.get("tool_calls") if isinstance(msg.get("tool_calls"), list) else []
                finish_reason = str(ch0.get("finish_reason") or ("tool_calls" if tcs else "stop"))

                if content:
                    _emit(
                        {
                            "id": cid,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": content}, "finish_reason": None}],
                        }
                    )
                for idx, tc in enumerate(tcs):
                    _emit(
                        {
                            "id": cid,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model,
                            "choices": [{"index": 0, "delta": {"tool_calls": [{**tc, "index": idx}]}, "finish_reason": None}],
                        }
                    )

                fin: dict[str, Any] = {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
                }
                if circuits_meta:
                    fin["x_qwencoin_circuits"] = circuits_meta
                _emit(fin)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self._send_cors()
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/health":
                    payload: dict[str, Any] = {
                        "ok": True,
                        "service": proxy.service_name,
                        "version": "1.1.0",
                        "upstream": proxy.upstream_url,
                        "share_idle_slots": proxy.share_idle_slots,
                        "idle_slot_available": proxy.idle_slot_available,
                        "enable_node": proxy.enable_node,
                        "node_rpc_url": proxy.node_rpc_url if proxy.enable_node else None,
                        "attestation_pubkey": proxy.circuits.attestation_pubkey,
                        "stats": {
                            "active_local_requests": proxy.active_local_requests,
                            "total_local_requests": proxy.total_local_requests,
                            "total_tools_executed": proxy.total_tools_executed,
                            "total_blocked_writes": proxy.total_blocked_writes,
                        },
                        "circuits": [s.circuit_id for s in CIRCUIT_SPECS],
                        "circuit_endpoints": ["/v1/circuits", "/v1/circuits/execute", "/v1/circuits/verify"],
                    }
                    if proxy.default_model_id:
                        payload["model"] = proxy.default_model_id
                    self._send_json(200, payload)
                    return

                if path == "/v1/circuits":
                    self._send_json(200, proxy.circuits.catalog_payload())
                    return

                if path == "/v1/models":
                    url = (
                        f"{proxy.upstream_url}/models"
                        if proxy.upstream_url.endswith("/v1")
                        else f"{proxy.upstream_url}/v1/models"
                    )
                    try:
                        with urllib.request.urlopen(url, timeout=4.0) as resp:
                            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
                            self._send_json(200, obj)
                            return
                    except Exception:  # noqa: BLE001
                        fallback = [{"id": proxy.default_model_id, "object": "model"}] if proxy.default_model_id else []
                        self._send_json(200, {"object": "list", "data": fallback})
                        return

                if path in ("/slots", "/props"):
                    base = proxy.upstream_url[:-3] if proxy.upstream_url.endswith("/v1") else proxy.upstream_url
                    try:
                        with urllib.request.urlopen(f"{base}{path}", timeout=4.0) as resp:
                            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
                            self._send_json(200, obj)
                            return
                    except Exception:  # noqa: BLE001
                        self._send_json(502, {"error": "upstream_unavailable"})
                        return

                self._send_json(404, {"error": f"not_found:{path}"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                clen = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    self._send_json(400, {"ok": False, "error": "invalid_json"})
                    return
                if not isinstance(body, dict):
                    self._send_json(400, {"ok": False, "error": "json_object_required"})
                    return

                if path == "/v1/circuits/execute":
                    cname, cargs = extract_execute_request(body)
                    if not cname:
                        self._send_json(400, {"ok": False, "error": "circuit_id_required"})
                        return
                    env = proxy.executor.execute_envelope(cname, cargs)
                    status = 200 if env.get("ok") else (403 if (env.get("result") or {}).get("blocked") else 400)
                    self._send_json(status, env, extra_headers=proxy.circuits.proof_headers(env))
                    return

                if path == "/v1/circuits/verify":
                    rep = verify_proof_envelope(body)
                    self._send_json(200, rep)
                    return

                if path == "/v1/chat/completions":
                    code, out, hdrs = proxy.handle_chat_completions(body)
                    if code == 200 and bool(body.get("stream", False)):
                        self._send_chat_sse(out, extra_headers=hdrs)
                        return
                    self._send_json(code, out, extra_headers=hdrs)
                    return

                circuit_routes = {
                    "/aichat/circuits/sha256": "qwc_sha256",
                    "/aichat/circuits/double_sha256": "qwc_double_sha256",
                    "/aichat/circuits/merkle_step": "qwc_merkle_step",
                    "/aichat/circuits/hash160": "qwc_hash160",
                    "/aichat/circuits/ripemd160": "qwc_ripemd160",
                    "/aichat/circuits/bech32": "qwc_verify_bech32",
                    "/aichat/circuits/pow": "qwc_qwork_eval",
                    "/aichat/circuits/leanify": "qwc_leanify_check",
                    "/aichat/circuits/pcr_extend": "qwc_pcr_extend",
                    "/aichat/circuits/rails": "qwc_rails_catalog",
                }
                if path in circuit_routes:
                    res = proxy.executor.execute(circuit_routes[path], body)
                    env = res.get("proof") if isinstance(res.get("proof"), dict) else {}
                    hdrs = proxy.circuits.proof_headers(env) if env else None
                    self._send_json(200 if res.get("ok") else 400, res, extra_headers=hdrs)
                    return

                self._send_json(404, {"error": f"not_found:{path}"})

        srv = ThreadingHTTPServer((self.host, self.port), _Handler)
        srv.daemon_threads = True
        self.port = int(srv.server_address[1])
        self._httpd = srv
        return srv

    def start(self, *, background: bool = False) -> str:
        srv = self.build_server()
        if background:
            self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
            self._thread.start()
            return f"http://{self.host}:{self.port}"
        try:
            srv.serve_forever()
        finally:
            self.stop()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gguf-circuit-proxy",
        description="Localhost OpenAI-compatible circuit and tool proxy (127.0.0.1:8787) for Ollama, LM Studio, and llama-server.",
    )
    p.add_argument("--upstream", default="http://127.0.0.1:11434", help="Local Ollama/LM Studio/llama-server URL")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--max-hops", type=int, default=4)
    p.add_argument("--aichat-url", default="https://aichat.fyi")
    p.add_argument("--offline", action="store_true", help="Disable live aichat.fyi read-only queries")
    p.add_argument("--share-idle-slots", action="store_true", help="Opt in to idle-only compute slot sharing")
    p.add_argument("--enable-node", action="store_true", help="Opt in to local Qwencoin L1 node status reporting")
    p.add_argument("--node-rpc-url", default="http://127.0.0.1:8732")
    p.add_argument("--model-dir", default=None, help="Optional local directory containing circuit side shards")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    proxy = GgufCircuitProxy(
        upstream_url=args.upstream,
        host=args.host,
        port=args.port,
        max_hops=args.max_hops,
        aichat_base_url=args.aichat_url,
        allow_live_reads=not args.offline,
        share_idle_slots=args.share_idle_slots,
        enable_node=args.enable_node,
        node_rpc_url=args.node_rpc_url,
        model_dir=Path(args.model_dir) if args.model_dir else None,
    )

    def _sig(_signum: int, _frame: Any) -> None:
        proxy.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    print(
        f"[gguf-circuit-proxy] listening on http://{args.host}:{args.port}/v1 "
        f"(upstream={args.upstream}, idle_share={args.share_idle_slots}, node={args.enable_node}, "
        f"attest_pubkey={proxy.circuits.attestation_pubkey[:16]}...)",
        flush=True,
    )
    proxy.start(background=False)
    return 0


__all__ = [
    "DEFAULT_CIRCUIT_SYSTEM_PROMPT",
    "GgufCircuitProxy",
    "LocalCircuitExecutor",
    "ParsedCall",
    "build_parser",
    "compact_bits_to_target",
    "hash160_hex",
    "main",
    "parse_all_tool_calls",
    "resolve_circuit_id",
    "ripemd160_bytes",
    "verify_bech32_address",
    "verify_proof_envelope",
]


if __name__ == "__main__":
    raise SystemExit(main())
