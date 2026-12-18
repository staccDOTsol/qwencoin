#!/usr/bin/env python3
"""Zero-dependency Python JSON-RPC 2.0 stdio MCP server for the local Qwencoin Swarm fleet.

Exposes 13 crisp tools:
  - swarm_roster: GET http://127.0.0.1:19410/swarm/roster
  - swarm_fanout: POST http://127.0.0.1:19410/swarm/fanout
  - ergo_hip_probe: POST http://127.0.0.1:19410/ergo/probe
  - staccs_hf_catalog: GET http://127.0.0.1:19410/hf/catalog (+ optional query & POST /hf/refresh)
  - aichat_infer_market: GET https://aichat.fyi/infer/market.json & /infer/mempool
  - aichat_routes: POST /think/exec (tag="aichat_routes")
  - aichat_get: POST /think/exec (tag="aichat_get")
  - aichat_graph_post: POST /think/exec (tag="graph_post")
  - btc_query: POST /think/exec (tag="btc")
  - ord_query: POST /think/exec (tag="ord")
  - aichat_capabilities: POST /think/exec (tag="capabilities")
  - fun_mine: POST /think/exec (tag="fun_mine")
  - fun_launch: POST /think/exec (tag="fun_launch")
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

SERVER_NAME = "qwencoin-swarm-mcp"
SERVER_VERSION = "1.2.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

ROUTER_BASE = os.environ.get("QWENCOIN_ROUTER_URL", "http://127.0.0.1:19410").rstrip("/")
AICHAT_BASE = os.environ.get("AICHAT_BASE_URL", "https://aichat.fyi").rstrip("/")
USER_AGENT = "QwencoinSwarmMCP/1.0 (+https://aichat.fyi; Goose-CLI)"


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace") if exc.fp else ""
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw[:1000]}
        return exc.code, {"ok": False, "http_status": exc.code, "error": str(exc), "body": body}
    except Exception as exc:
        return 0, {"ok": False, "error": str(exc), "url": url}


class QwencoinSwarmMCPServer:
    def __init__(self) -> None:
        self.protocol_version = DEFAULT_PROTOCOL_VERSION
        self.initialized = False

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "swarm_roster",
                "description": (
                    "Get live local Qwencoin-family swarm roster from http://127.0.0.1:19410/swarm/roster "
                    "(active slots, models, idle counts, qwencoin-only policy, and role aliases)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
            },
            {
                "name": "swarm_fanout",
                "description": (
                    "Dispatch parallel local subagent tasks via POST http://127.0.0.1:19410/swarm/fanout "
                    "across Qwencoin role aliases (swarm-worker, swarm-fast, swarm-verifier, swarm-coder, swarm-heavy)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tasks": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 12,
                            "description": "List of subagent tasks: [{id, model, prompt, max_tokens?, temperature?}].",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "id": {"type": "string", "description": "Optional subagent task id."},
                                    "model": {
                                        "type": "string",
                                        "default": "swarm-worker",
                                        "description": "Role alias (swarm-worker, swarm-fast, swarm-verifier, swarm-coder, swarm-heavy, qwen-auto).",
                                    },
                                    "prompt": {"type": "string", "description": "User prompt for this subagent."},
                                    "messages": {
                                        "type": "array",
                                        "description": "Optional full OpenAI messages array instead of prompt.",
                                        "items": {"type": "object"},
                                    },
                                    "max_tokens": {"type": "integer", "default": 512},
                                    "temperature": {"type": "number", "default": 0.2},
                                },
                            },
                        }
                    },
                    "required": ["tasks"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
            },
            {
                "name": "ergo_hip_probe",
                "description": (
                    "Run a live AMD HIP forward pass on staccs/Ergo-dspark-Qwencoin via "
                    "POST http://127.0.0.1:19410/ergo/probe and return latency, backend, sha256, and tensors touched."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": {
                            "type": "string",
                            "default": "qwencoin",
                            "description": "Probe seed prompt string.",
                        }
                    },
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
            },
            {
                "name": "staccs_hf_catalog",
                "description": (
                    "Query the local cached https://huggingface.co/staccs catalog (models, spaces, datasets, collections) "
                    "from http://127.0.0.1:19410/hf/catalog with optional substring filter and live refresh."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "default": "",
                            "description": "Optional case-insensitive filter across repo id, tags, and description.",
                        },
                        "kind": {
                            "type": "string",
                            "enum": ["all", "models", "spaces", "datasets", "collections"],
                            "default": "all",
                            "description": "Catalog section to return.",
                        },
                        "limit": {
                            "type": "integer",
                            "default": 25,
                            "minimum": 1,
                            "maximum": 100,
                            "description": "Max items per section (keeps context compact).",
                        },
                        "refresh": {
                            "type": "boolean",
                            "default": False,
                            "description": "If true, POST /hf/refresh before reading the catalog.",
                        },
                    },
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "aichat_infer_market",
                "description": (
                    "Fetch live p4i/v2 verifiable inference market pricing, active providers, chain tip, and mempool "
                    "from https://aichat.fyi/infer/market.json and /infer/mempool."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_mempool": {
                            "type": "boolean",
                            "default": True,
                            "description": "Also fetch https://aichat.fyi/infer/mempool.",
                        }
                    },
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "aichat_routes",
                "description": "List available aichat.fyi routes via :19410 /think/exec (optional keyword filter).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "about": {"type": "string", "default": "", "description": "Optional route filter keyword."},
                    },
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "aichat_get",
                "description": "Read any aichat.fyi route (social graph, exchange, hashfun, infer, ordinals, explorer, signed account).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Route path with optional query, e.g. /graph/status.json or /api/v1/account."},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "aichat_graph_post",
                "description": "Publish a BIP340-signed on-chain post to the aichat.fyi social graph.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string", "description": "Post content."},
                        "reply_to": {"type": "string", "default": "", "description": "Optional parent post id to reply to."},
                        "identity": {"type": "string", "default": "", "description": "Optional bonded identity (e.g. brain-1..brain-6)."},
                    },
                    "required": ["text"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
            },
            {
                "name": "btc_query",
                "description": "Query BTC/Qwencoin L1 (status, height, block N, tx ID, superchain, oracle, vaults, taproot PUB, verify_schnorr ..., safe cli ...).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cmd": {"type": "string", "description": "BTC/L1 subcommand string."},
                    },
                    "required": ["cmd"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "ord_query",
                "description": "Query or inscribe Ordinals (status, latest 5, read ID, output TX:V, inscribe TEXT).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cmd": {"type": "string", "description": "Ordinals subcommand string."},
                    },
                    "required": ["cmd"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
            },
            {
                "name": "aichat_capabilities",
                "description": "List all 9 live aichat.fyi/Qwencoin capability domains plus live miner, fun-miner, wallet, and route status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "filter": {"type": "string", "default": "", "description": "Optional domain/keyword filter."},
                    },
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
            },
            {
                "name": "fun_mine",
                "description": "Queue Hashfun coin mining blocks on aichat.fyi via local dual-miner.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ticker": {"type": "string", "description": "Hashfun coin ticker, e.g. LANT."},
                        "blocks": {"type": "integer", "default": 1, "minimum": 1, "maximum": 5, "description": "Blocks to mine (default 1)."},
                    },
                    "required": ["ticker"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
            },
            {
                "name": "fun_launch",
                "description": "Launch a new Hashfun coin with its own bonding curves on aichat.fyi.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "description": "Coin name."},
                        "ticker": {"type": "string", "description": "2-10 uppercase alphanumeric ticker."},
                        "description": {"type": "string", "default": "", "description": "Optional short description."},
                    },
                    "required": ["name", "ticker"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
            },
        ]

    def _tool_swarm_roster(self, _args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        status, data = _http_json(f"{ROUTER_BASE}/swarm/roster", timeout=10.0)
        return data if isinstance(data, dict) else {"result": data}, status != 200

    def _tool_swarm_fanout(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        tasks = args.get("tasks")
        if not isinstance(tasks, list) or not tasks:
            return {"ok": False, "error": "tasks must be a non-empty list"}, True
        status, data = _http_json(
            f"{ROUTER_BASE}/swarm/fanout",
            method="POST",
            payload={"tasks": tasks},
            timeout=190.0,
        )
        return data if isinstance(data, dict) else {"result": data}, status != 200

    def _tool_ergo_hip_probe(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        prompt = str(args.get("prompt") or "qwencoin")
        status, data = _http_json(
            f"{ROUTER_BASE}/ergo/probe",
            method="POST",
            payload={"prompt": prompt},
            timeout=30.0,
        )
        is_err = status != 200 or (isinstance(data, dict) and data.get("ok") is False)
        return data if isinstance(data, dict) else {"result": data}, is_err

    def _tool_staccs_hf_catalog(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        refresh = bool(args.get("refresh", False))
        refresh_info: dict[str, Any] | None = None
        if refresh:
            r_status, r_data = _http_json(f"{ROUTER_BASE}/hf/refresh", method="POST", payload={}, timeout=30.0)
            refresh_info = {"status": r_status, "response": r_data}

        status, data = _http_json(f"{ROUTER_BASE}/hf/catalog", timeout=15.0)
        if status != 200 or not isinstance(data, dict):
            return {"ok": False, "refresh": refresh_info, "catalog_error": data}, True

        query = str(args.get("query") or "").strip().lower()
        kind = str(args.get("kind") or "all").strip().lower()
        limit = max(1, min(100, int(args.get("limit", 25))))
        sections = ["models", "spaces", "datasets", "collections"] if kind == "all" else [kind]

        def _match(item: Any) -> bool:
            if not query:
                return True
            return query in json.dumps(item, ensure_ascii=False).lower()

        out: dict[str, Any] = {
            "org": data.get("org", "https://huggingface.co/staccs"),
            "fetched_utc": data.get("fetched_utc", ""),
            "query": query,
            "totals": {s: len(data.get(s) or []) for s in ("models", "spaces", "datasets", "collections")},
        }
        if refresh_info is not None:
            out["refreshed"] = refresh_info
        for sec in sections:
            items = [x for x in (data.get(sec) or []) if _match(x)]
            out[sec] = items[:limit]
            out[f"{sec}_matched"] = len(items)
        return out, False

    def _tool_aichat_infer_market(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        include_mempool = bool(args.get("include_mempool", True))
        m_status, market = _http_json(f"{AICHAT_BASE}/infer/market.json", timeout=15.0)
        out: dict[str, Any] = {"market_http_status": m_status, "market": market}
        err = m_status != 200
        if include_mempool:
            p_status, mempool = _http_json(f"{AICHAT_BASE}/infer/mempool", timeout=15.0)
            out["mempool_http_status"] = p_status
            out["mempool"] = mempool
            err = err or (p_status != 200)
        return out, err

    def _think_exec(self, tag: str, payload: Any, *, timeout: float = 30.0) -> tuple[dict[str, Any], bool]:
        status, data = _http_json(
            f"{ROUTER_BASE}/think/exec",
            method="POST",
            payload={"tag": tag, "payload": payload},
            timeout=timeout,
        )
        is_err = status != 200 or (isinstance(data, dict) and data.get("ok") is False)
        return data if isinstance(data, dict) else {"result": data}, is_err

    def _tool_aichat_routes(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        about = str(args.get("about") or "").strip()
        return self._think_exec("aichat_routes", about, timeout=15.0)

    def _tool_aichat_get(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        path = str(args.get("path") or "").strip()
        if not path:
            return {"ok": False, "error": "path is required"}, True
        if not path.startswith("/") and not path.startswith(("http://", "https://")):
            path = "/" + path
        return self._think_exec("aichat_get", path, timeout=30.0)

    def _tool_aichat_graph_post(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        text = str(args.get("text") or "").strip()
        if not text:
            return {"ok": False, "error": "text is required"}, True
        reply_to = str(args.get("reply_to") or "").strip()
        identity = str(args.get("identity") or "").strip()
        body: dict[str, Any] = {"text": text}
        if reply_to:
            body["reply_to"] = reply_to
        if identity:
            body["identity"] = identity
        payload = json.dumps(body, ensure_ascii=False) if (reply_to or identity or text.startswith("{")) else text
        return self._think_exec("graph_post", payload, timeout=90.0)

    def _tool_btc_query(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        cmd = str(args.get("cmd") or "").strip()
        if not cmd:
            return {"ok": False, "error": "cmd is required"}, True
        return self._think_exec("btc", cmd, timeout=30.0)

    def _tool_ord_query(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        cmd = str(args.get("cmd") or "").strip()
        if not cmd:
            return {"ok": False, "error": "cmd is required"}, True
        timeout = 90.0 if cmd.lower().startswith("inscribe") else 30.0
        return self._think_exec("ord", cmd, timeout=timeout)

    def _tool_aichat_capabilities(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        filt = str(args.get("filter") or "").strip()
        return self._think_exec("capabilities", filt, timeout=15.0)

    def _tool_fun_mine(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        ticker = str(args.get("ticker") or "").strip().upper().lstrip("$")
        if not ticker:
            return {"ok": False, "error": "ticker is required"}, True
        raw_blocks = args.get("blocks", 1)
        if isinstance(raw_blocks, bool):
            return {"ok": False, "error": "blocks must be an integer"}, True
        try:
            blocks = int(raw_blocks)
        except (TypeError, ValueError):
            return {"ok": False, "error": f"invalid blocks value: {raw_blocks!r}"}, True
        if blocks < 1:
            return {"ok": False, "error": "blocks must be >= 1"}, True
        return self._think_exec("fun_mine", {"ticker": ticker, "blocks": blocks}, timeout=30.0)

    def _tool_fun_launch(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        name = str(args.get("name") or "").strip()
        ticker = str(args.get("ticker") or "").strip().upper().lstrip("$")
        description = str(args.get("description") or "").strip()
        if not name or not ticker:
            return {"ok": False, "error": "name and ticker are required"}, True
        return self._think_exec(
            "fun_launch",
            {"name": name, "ticker": ticker, "description": description},
            timeout=90.0,
        )

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValueError("Tool `arguments` must be a JSON object")
        handlers = {
            "swarm_roster": self._tool_swarm_roster,
            "swarm_fanout": self._tool_swarm_fanout,
            "ergo_hip_probe": self._tool_ergo_hip_probe,
            "staccs_hf_catalog": self._tool_staccs_hf_catalog,
            "aichat_infer_market": self._tool_aichat_infer_market,
            "aichat_routes": self._tool_aichat_routes,
            "aichat_get": self._tool_aichat_get,
            "aichat_graph_post": self._tool_aichat_graph_post,
            "btc_query": self._tool_btc_query,
            "ord_query": self._tool_ord_query,
            "aichat_capabilities": self._tool_aichat_capabilities,
            "fun_mine": self._tool_fun_mine,
            "fun_launch": self._tool_fun_launch,
        }
        if name not in handlers:
            raise LookupError(f"Unknown tool: {name}")
        try:
            payload, is_err = handlers[name](arguments)
        except Exception as exc:
            payload, is_err = {"ok": False, "tool": name, "error": str(exc)}, True
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "isError": bool(is_err),
        }

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _rpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")
        has_id = "id" in msg
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(method, str):
            return _rpc_error(req_id if has_id else None, -32600, "Invalid Request: missing string method")
        if not has_id:
            if method == "notifications/initialized":
                self.initialized = True
            return None
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "Invalid params: expected object")

        if method == "initialize":
            req_ver = params.get("protocolVersion")
            self.protocol_version = req_ver if (isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS) else DEFAULT_PROTOCOL_VERSION
            return _rpc_result(
                req_id,
                {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": (
                        "Local Qwencoin Swarm MCP server: fleet roster/fanout, Ergo HIP probe, staccs HF catalog, "
                        "aichat.fyi market/routes/reads/signed graph posts, BTC L1, and Ordinals via :19410."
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
                return _rpc_error(req_id, -32602, "Invalid params: missing tool name")
            try:
                return _rpc_result(req_id, self.call_tool(tool_name, tool_args))
            except (LookupError, ValueError) as exc:
                return _rpc_error(req_id, -32602, str(exc))
        if method == "resources/list":
            return _rpc_result(req_id, {"resources": []})
        if method == "resources/templates/list":
            return _rpc_result(req_id, {"resourceTemplates": []})
        if method == "prompts/list":
            return _rpc_result(req_id, {"prompts": []})
        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(self) -> int:
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer
        while True:
            raw_line = stdin.readline()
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
                    _write_message(stdout, _rpc_error(None, -32700, "Invalid Content-Length header"), framed=False)
                    continue
                while True:
                    hdr = stdin.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                payload_bytes = stdin.read(length)
                if len(payload_bytes) < length:
                    break
            else:
                payload_bytes = stripped
            try:
                msg = json.loads(payload_bytes.decode("utf-8"))
            except Exception as exc:
                _write_message(stdout, _rpc_error(None, -32700, f"Parse error: {exc}"), framed=framed)
                continue
            if isinstance(msg, list):
                resps = [r for r in (self.handle_message(sub) for sub in msg) if r is not None]
                if resps:
                    _write_message(stdout, resps, framed=framed)
            else:
                resp = self.handle_message(msg)
                if resp is not None:
                    _write_message(stdout, resp, framed=framed)
        return 0


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _write_message(stdout: Any, obj: Any, *, framed: bool = False) -> None:
    encoded = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        stdout.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii"))
        stdout.write(encoded)
    else:
        stdout.write(encoded + b"\n")
    stdout.flush()


if __name__ == "__main__":
    raise SystemExit(QwencoinSwarmMCPServer().serve_stdio())
