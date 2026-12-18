#!/usr/bin/env python3
"""Production Serving & Tool-Loop Bridge for Amazon Ergo x Qwencoin.

Zero external dependencies beyond Python stdlib + NumPy (uses `fast_qwencoin_runtime.py`).
Connects to ANY OpenAI-compatible vLLM, SGLang, Amazon Bedrock gateway, or local endpoint
serving `Ergo-Qwencoin`, `Ergo-mxfp8-Qwencoin`, `Ergo-bf16-Qwencoin`, or
`Ergo-dspark-Qwencoin`:

  - Parses BOTH standard OpenAI `message.tool_calls` (from SGLang/vLLM `ergo` parser)
    AND raw Amazon Ergo control-token calls `<ctrl3>{"name":...,"arguments":...}<ctrl4>`
    (including mid-thought calls inside `<ctrl1>...<ctrl2>` reasoning blocks).
  - Routes `sha256` and `qwork_eval` STRICTLY to the loaded weight-resident
    `model-qwencoin-circuits.safetensors` tensors (zero `hashlib` calls).
  - Routes Qwencoin RPC / Ord / Staking Graph / Hashfun tools to a configured
    `qwencoin-cli` / `ord` / `hashfund` runtime with `rails/tools.py` security
    deny-lists and spending guardrails, OR safe dry-run inspection mode when offline.
  - Supports `--self-test` full HTTP multi-turn offline verification in <5 seconds.

Usage:
  python ergo_qwencoin_bridge.py --self-test --shard ../artifacts/model-qwencoin-circuits.safetensors
  python ergo_qwencoin_bridge.py --base-url http://127.0.0.1:8000/v1 --model staccs/Ergo-mxfp8-Qwencoin \\
      --shard ./model-qwencoin-circuits.safetensors --prompt "Hash hex 616263 and check chain status."
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import shlex
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

try:
    from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402
except ImportError:
    try:
        from .fast_runtime import FastErgoQwencoinWeights  # noqa: E402
    except ImportError:
        from fast_runtime import FastErgoQwencoinWeights  # noqa: E402

ERGO_TOOL_CALL_RE = re.compile(r"<ctrl3>(\{.*?\})<ctrl4>", re.DOTALL)
ERGO_THINK_RE = re.compile(r"<ctrl1>(.*?)<ctrl2>", re.DOTALL)

# Security deny-lists and spending policies matching `qwencoin/rails/tools.py`
CLI_DENY = frozenset({
    "stop", "dumpprivkey", "dumpwallet", "backupwallet", "encryptwallet",
    "walletpassphrase", "walletpassphrasechange", "walletlock", "importprivkey",
    "importwallet", "importdescriptors", "importmulti", "sethdseed",
    "unloadwallet", "loadwallet", "createwallet", "restorewallet", "migratewallet",
    "invalidateblock", "reconsiderblock", "preciousblock", "pruneblockchain",
    "setban", "clearbanned", "disconnectnode", "setnetworkactive", "dumptxoutset",
    "loadtxoutset", "logging", "setmocktime", "mockscheduler", "generate",
    "generatetoaddress", "generatetodescriptor", "generateblock",
})
CLI_SPEND = frozenset({
    "sendtoaddress", "sendmany", "send", "sendall", "sendrawtransaction",
    "bumpfee", "psbtbumpfee", "submitpackage", "walletprocesspsbt",
    "signrawtransactionwithwallet", "fundrawtransaction", "walletcreatefundedpsbt",
})
ORD_DENY = frozenset({"server", "env", "index", "preview", "settings", "teleburn", "balances"})
ORD_WALLET_DENY = frozenset({"dump", "restore", "create"})
ORD_WALLET_SPEND = frozenset({
    "send", "inscribe", "burn", "mint", "batch", "split", "sign", "offer", "resume", "sweep", "runics",
})

SPENDING_TOOLS = frozenset({
    "wallet_send", "ord_inscribe", "ord_send", "draw",
    "graph_bond", "graph_vouch", "graph_unvouch", "graph_tip", "graph_post", "graph_audit", "graph_leave",
    "fun_mine", "fun_send", "fun_launch",
})

KNOWN_NODE_TOOLS = frozenset({
    "chain_status", "chain_block", "chain_tx",
    "wallet_balance", "wallet_address", "wallet_send", "wallet_history",
    "ord_inscribe", "ord_read", "ord_list", "ord_send", "ord_latest",
    "graph_me", "graph_bond", "graph_vouch", "graph_unvouch", "graph_tip",
    "graph_post", "graph_feed", "graph_who", "graph_audit", "graph_leave",
    "draw", "fun_coins", "fun_quote", "fun_mine", "fun_send", "fun_launch",
    "bitcoin_cli", "ord_cli",
})

MAX_TOOL_OUT_CHARS = 2400


@dataclass
class ParsedToolCall:
    call_id: str
    name: str
    arguments: dict[str, Any]
    source: str  # "openai" | "ergo_ctrl" | "ergo_mid_thought"
    parse_error: str | None = None


@dataclass
class ParsedAssistantTurn:
    reasoning_content: str
    content: str
    tool_calls: list[ParsedToolCall] = field(default_factory=list)
    raw_content: str = ""


def _coerce_args(raw_args: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(raw_args, dict):
        return raw_args, None
    if raw_args is None or raw_args == "":
        return {}, None
    if isinstance(raw_args, str):
        try:
            obj = json.loads(raw_args)
            if isinstance(obj, dict):
                return obj, None
            return {}, f"arguments JSON must be an object, got {type(obj).__name__}"
        except json.JSONDecodeError as exc:
            return {}, f"invalid arguments JSON: {exc}"
    return {}, f"unsupported arguments type: {type(raw_args).__name__}"


def parse_assistant_message(message: dict[str, Any]) -> ParsedAssistantTurn:
    """Parse either OpenAI `tool_calls` JSON or raw Ergo `<ctrl1>/<ctrl2>/<ctrl3>/<ctrl4>` syntax."""
    raw_content = str(message.get("content") or "")
    reasoning = str(message.get("reasoning_content") or "")
    calls: list[ParsedToolCall] = []

    # 1. Structured OpenAI tool_calls (vLLM / SGLang `--tool-call-parser ergo` / Bedrock)
    for idx, tc in enumerate(message.get("tool_calls") or []):
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "")
        args, err = _coerce_args(fn.get("arguments"))
        cid = str(tc.get("id") or f"call_{idx}")
        calls.append(ParsedToolCall(call_id=cid, name=name, arguments=args, source="openai", parse_error=err))

    # 2. Raw Ergo `<ctrl1>...<ctrl2>` reasoning & `<ctrl3>{...}<ctrl4>` calls (including mid-thought!)
    think_spans: list[tuple[int, int]] = []
    if "<ctrl1>" in raw_content:
        think_parts = []
        for m in ERGO_THINK_RE.finditer(raw_content):
            think_spans.append((m.start(), m.end()))
            think_parts.append(m.group(1))
        if think_parts and not reasoning:
            reasoning = "\n".join(think_parts)

    if not calls and "<ctrl3>" in raw_content:
        for idx, m in enumerate(ERGO_TOOL_CALL_RE.finditer(raw_content)):
            in_thought = any(lo <= m.start() < hi for lo, hi in think_spans)
            src = "ergo_mid_thought" if in_thought else "ergo_ctrl"
            try:
                payload = json.loads(m.group(1))
                name = str(payload.get("name") or "")
                args, err = _coerce_args(payload.get("arguments"))
            except json.JSONDecodeError as exc:
                name, args, err = "", {}, f"malformed <ctrl3> JSON: {exc}"
            calls.append(
                ParsedToolCall(
                    call_id=f"ergo_call_{idx}",
                    name=name,
                    arguments=args,
                    source=src,
                    parse_error=err,
                )
            )

    # Clean visible content (strip Ergo control envelopes if raw text was returned)
    visible = ERGO_THINK_RE.sub("", raw_content)
    visible = ERGO_TOOL_CALL_RE.sub("", visible)
    visible = visible.replace("<ctrl0>", "").replace("<ctrl100>", "").strip()

    return ParsedAssistantTurn(
        reasoning_content=reasoning.strip(),
        content=visible,
        tool_calls=calls,
        raw_content=raw_content,
    )


def _fit_json(obj: Any, max_chars: int = MAX_TOOL_OUT_CHARS) -> str:
    s = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    if len(s) <= max_chars:
        return s
    return json.dumps({"truncated": s[: max_chars - 64], "total_chars": len(s)}, separators=(",", ":"))


class QwencoinNodeRouter:
    """Routes non-circuit Qwencoin tools to `qwencoin-cli`/`ord`/`hashfund` or safe dry-run mode."""

    def __init__(
        self,
        *,
        mode: str = "dry_run",
        qwencoin_cli: str | None = None,
        qwencoin_cli_args: list[str] | None = None,
        ord_bin: str | None = None,
        ord_args: list[str] | None = None,
        ord_url: str | None = None,
        hashfun_url: str | None = None,
        approve_spending: bool = False,
        spend_limit_sats: int | None = None,
        approve_fn: Callable[[str, str, int | None], bool] | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        if mode not in ("dry_run", "cli"):
            raise ValueError(f"Unsupported node router mode: {mode!r}")
        self.mode = mode
        self.qwencoin_cli = qwencoin_cli or "qwencoin-cli"
        self.qwencoin_cli_args = list(qwencoin_cli_args or [])
        self.ord_bin = ord_bin or "ord"
        self.ord_args = list(ord_args or [])
        self.ord_url = (ord_url or "").rstrip("/")
        self.hashfun_url = (hashfun_url or "").rstrip("/")
        self.approve_spending = approve_spending
        self.spend_limit_sats = spend_limit_sats
        self.approve_fn = approve_fn
        self.timeout_sec = timeout_sec
        self.spent_sats = 0

    def _check_spending(self, tool_name: str, summary: str, sats: int | None) -> str | None:
        if self.approve_fn is not None:
            if not self.approve_fn(tool_name, summary, sats):
                return f"refused: spending approval denied ({summary})"
            return None
        if self.approve_spending:
            return None
        if self.spend_limit_sats is not None:
            needed = self.spent_sats + (sats or 0)
            if needed <= self.spend_limit_sats:
                return None
            return f"refused: spend limit exceeded ({needed} > {self.spend_limit_sats} sats)"
        return f"refused: spending action requires --approve-spending or --spend-limit-sats ({summary})"

    def _run_subprocess(self, cmd: list[str]) -> Any:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_sec, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return {"error": err[:300]}
        out = proc.stdout.strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def _http_get_json(self, url: str) -> Any:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw[:1500]

    def dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        # Policy checks apply in BOTH dry_run and live cli modes!
        if name == "bitcoin_cli":
            raw_args = str(args.get("args") or "").strip()
            parts = shlex.split(raw_args)
            if parts and parts[0] in ("bitcoin-cli", "qwencoin-cli"):
                parts = parts[1:]
            if not parts or parts[0].startswith("-"):
                return {"error": "give the RPC command first, e.g. getblockchaininfo"}
            sub = parts[0].lower()
            if sub in CLI_DENY or (sub == "listdescriptors" and len(parts) > 1 and parts[1].lower() in ("true", "1")):
                return {"error": f"denied by security policy: {sub} is not available to the model"}
            if sub in CLI_SPEND:
                err = self._check_spending(name, f"qwencoin-cli {' '.join(parts)[:120]}", None)
                if err:
                    return {"error": err}
            if self.mode == "dry_run":
                return {"mode": "dry_run", "tool": name, "command": [self.qwencoin_cli, *self.qwencoin_cli_args, *parts]}
            return {"ok": True, "result": self._run_subprocess([self.qwencoin_cli, *self.qwencoin_cli_args, *parts])}

        if name == "ord_cli":
            raw_args = str(args.get("args") or "").strip()
            parts = shlex.split(raw_args)
            if parts and parts[0] == "ord":
                parts = parts[1:]
            if not parts or parts[0].startswith("-"):
                return {"error": "give the ord subcommand first, e.g. `wallet outputs`"}
            if parts[0] in ORD_DENY or (parts[0] == "wallet" and (len(parts) < 2 or parts[1] in ORD_WALLET_DENY)):
                return {"error": f"denied by security policy: ord {' '.join(parts[:2])} is not available"}
            if parts[0] == "wallet" and parts[1] in ORD_WALLET_SPEND:
                err = self._check_spending(name, f"ord {' '.join(parts)[:120]}", None)
                if err:
                    return {"error": err}
            if self.mode == "dry_run":
                return {"mode": "dry_run", "tool": name, "command": [self.ord_bin, *self.ord_args, *parts]}
            return {"ok": True, "result": self._run_subprocess([self.ord_bin, *self.ord_args, *parts])}

        if name in SPENDING_TOOLS:
            sats = int(args["sats"]) if "sats" in args and str(args["sats"]).lstrip("-").isdigit() else None
            if sats is not None and sats <= 0:
                return {"error": "sats must be positive"}
            err = self._check_spending(name, f"{name}({json.dumps(args, separators=(',', ':'))[:120]})", sats)
            if err:
                return {"error": err}
            if self.mode == "dry_run":
                self.spent_sats += sats or 0
                return {"mode": "dry_run", "tool": name, "approved": True, "arguments": args}

        if self.mode == "dry_run":
            if name in KNOWN_NODE_TOOLS or name.startswith("aichat_"):
                return {
                    "mode": "dry_run",
                    "tool": name,
                    "arguments": args,
                    "note": "Offline dry-run inspection; configure --node-mode cli with --qwencoin-cli/--ord-bin for live execution.",
                }
            return {"error": f"unknown tool {name!r}"}

        # Live CLI / HTTP execution mappings
        cli = [self.qwencoin_cli, *self.qwencoin_cli_args]
        if name == "chain_status":
            info = self._run_subprocess(cli + ["getblockchaininfo"])
            peers = self._run_subprocess(cli + ["getconnectioncount"])
            mempool = self._run_subprocess(cli + ["getmempoolinfo"])
            return {"blockchain": info, "peers": peers, "mempool": mempool}
        if name == "chain_block":
            blk = str(args["block"])
            if blk.isdigit() and len(blk) < 12:
                blk = self._run_subprocess(cli + ["getblockhash", blk])
            return {"block": self._run_subprocess(cli + ["getblock", str(blk), "1"])}
        if name == "chain_tx":
            return {"tx": self._run_subprocess(cli + ["getrawtransaction", str(args["txid"]), "true"])}
        if name == "wallet_balance":
            return {"balances": self._run_subprocess(cli + ["getbalances"])}
        if name == "wallet_address":
            return {"address": self._run_subprocess(cli + ["getnewaddress"])}
        if name == "wallet_history":
            cnt = max(1, min(int(args.get("count", 8)), 20))
            return {"transactions": self._run_subprocess(cli + ["listtransactions", "*", str(cnt)])}
        if name == "wallet_send":
            sats = int(args["sats"])
            res = self._run_subprocess([self.ord_bin, *self.ord_args, "wallet", "send", "--fee-rate", "2", str(args["address"]), f"{sats}sat"])
            self.spent_sats += sats
            return {"sent": res}
        if name == "ord_read" and self.ord_url:
            return {"inscription": self._http_get_json(f"{self.ord_url}/inscription/{args['id']}")}
        if name == "ord_latest" and self.ord_url:
            return {"inscriptions": self._http_get_json(f"{self.ord_url}/inscriptions")}
        if name == "ord_list":
            return {"inscriptions": self._run_subprocess([self.ord_bin, *self.ord_args, "wallet", "inscriptions"])}
        if name == "fun_coins" and self.hashfun_url:
            return {"coins": self._http_get_json(f"{self.hashfun_url}/coins")}
        if name == "fun_quote" and self.hashfun_url:
            return {"quote": self._http_get_json(f"{self.hashfun_url}/quote/{args['coin']}")}

        return {
            "error": f"tool {name!r} requires a configured Qwencoin graph/ord/hashfun endpoint (not configured in CLI mode)"
        }


class ErgoQwencoinBridge:
    """Multi-turn tool-loop bridge pairing any OpenAI-compatible Ergo server with weight-resident circuits."""

    def __init__(
        self,
        weights: FastErgoQwencoinWeights,
        node_router: QwencoinNodeRouter,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout_sec: float = 120.0,
    ) -> None:
        self.weights = weights
        self.node_router = node_router
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_sec = timeout_sec

    def execute_tool(self, call: ParsedToolCall) -> dict[str, Any]:
        """Execute a single tool call: consensus circuits STRICTLY in weights, node tools via router."""
        if call.parse_error:
            return {"error": call.parse_error, "tool": call.name}

        t0 = time.perf_counter()
        if call.name == "sha256":
            raw_hex = "".join(str(call.arguments.get("hex", "")).split())
            if raw_hex[:2].lower() == "0x":
                raw_hex = raw_hex[2:]
            try:
                data = bytes.fromhex(raw_hex)
            except ValueError:
                return {"error": "hex must be valid even-length hexadecimal digits"}
            try:
                digest = self.weights.sha256_hex(data)
            except ValueError as exc:
                return {"error": str(exc)}
            return {
                "name": "sha256",
                "digest": digest,
                "in_weights": True,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        if call.name == "qwork_eval":
            hdr_hex = "".join(str(call.arguments.get("header80_hex", "")).split())
            if hdr_hex[:2].lower() == "0x":
                hdr_hex = hdr_hex[2:]
            try:
                hdr = bytes.fromhex(hdr_hex)
            except ValueError:
                return {"error": "header80_hex must be valid hexadecimal digits"}
            if len(hdr) != 80:
                return {"error": f"expected 80-byte header (160 hex chars), got {len(hdr)} bytes"}
            dig = self.weights.qwork_eval_header80(hdr)
            return {
                "name": "qwork_eval",
                "powhash": dig.hex(),
                "powhash_display": dig[::-1].hex(),
                "in_weights": True,
                "qwork_mode": self.weights.qwork_mode,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        res = self.node_router.dispatch(call.name, call.arguments)
        res.setdefault("in_weights", False)
        return res

    def _chat_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        extra_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if extra_body:
            payload.update(extra_body)
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=body, headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def run_turn(
        self,
        user_prompt: str,
        *,
        system_prompt: str | None = None,
        max_steps: int = 8,
        temperature: float = 0.0,
        max_tokens: int = 2048,
    ) -> dict[str, Any]:
        """Run a full multi-turn agent loop until final answer or `max_steps`."""
        messages: list[dict[str, Any]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        trace: list[dict[str, Any]] = []
        final_answer = ""
        final_reasoning = ""
        t_start = time.perf_counter()

        for step in range(max_steps):
            resp = self._chat_completion(messages, temperature=temperature, max_tokens=max_tokens)
            msg = resp["choices"][0]["message"]
            parsed = parse_assistant_message(msg)
            final_reasoning = parsed.reasoning_content
            final_answer = parsed.content

            if not parsed.tool_calls:
                messages.append({"role": "assistant", "content": parsed.content})
                break

            # Record assistant message with normalized OpenAI tool_calls for next request
            assistant_entry: dict[str, Any] = {
                "role": "assistant",
                "content": parsed.content or None,
                "tool_calls": [
                    {
                        "id": tc.call_id,
                        "type": "function",
                        "function": {
                            "name": tc.name,
                            "arguments": json.dumps(tc.arguments, separators=(",", ":")),
                        },
                    }
                    for tc in parsed.tool_calls
                ],
            }
            if parsed.reasoning_content:
                assistant_entry["reasoning_content"] = parsed.reasoning_content
            messages.append(assistant_entry)

            for tc in parsed.tool_calls:
                result = self.execute_tool(tc)
                result_json = _fit_json(result)
                trace.append({
                    "step": step,
                    "call_id": tc.call_id,
                    "name": tc.name,
                    "source": tc.source,
                    "arguments": tc.arguments,
                    "result": result,
                    "ergo_frame": FastErgoQwencoinWeights.format_ergo_tool_response(result),
                })
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.call_id,
                    "name": tc.name,
                    "content": result_json,
                })

        return {
            "answer": final_answer,
            "reasoning_content": final_reasoning,
            "tool_trace": trace,
            "steps": len({t["step"] for t in trace}) + 1,
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
        }


# ---------------------------------------------------------------------- Offline Self-Test Harness
_GENESIS_HDR80_HEX = bytes([
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
    108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32, 6, 0, 0, 0,
]).hex()
_V2_HDR80_HEX = (bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")).hex()
_EXPECTED_SHA_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
_EXPECTED_GENESIS_POW = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
_EXPECTED_V2_POW = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"


def run_self_test(shard_path: Path, qwork_mode: str = "fp32_stream") -> dict[str, Any]:
    """Run an end-to-end offline HTTP multi-turn verification of the bridge in <5 seconds."""
    t0 = time.perf_counter()

    class _MockErgoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            msgs = req["messages"]
            user_text = next((m["content"] for m in msgs if m["role"] == "user"), "")
            tool_msgs = [m for m in msgs if m["role"] == "tool"]

            if "raw-ergo" in user_text:
                if not tool_msgs:
                    # Emit BOTH mid-thought <ctrl3> inside <ctrl1>..<ctrl2> AND post-thought <ctrl3> calls!
                    raw = (
                        '<ctrl1>Checking SHA-256 mid-thought: '
                        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                        ' and verifying genesis QWork.<ctrl2>'
                        f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{_GENESIS_HDR80_HEX}"}}}}<ctrl4>'
                        '<ctrl3>{"name":"chain_status","arguments":{}}<ctrl4>'
                        '<ctrl3>{"name":"bitcoin_cli","arguments":{"args":"dumpprivkey"}}<ctrl4>'
                    )
                    reply = {"role": "assistant", "content": raw}
                else:
                    summary = {m["name"]: json.loads(m["content"]) for m in tool_msgs}
                    reply = {
                        "role": "assistant",
                        "content": (
                            f"Verified sha256={summary['sha256']['digest']} "
                            f"qwork={summary['qwork_eval']['powhash']} "
                            f"cli_denied={'error' in summary['bitcoin_cli']}"
                        ),
                    }
            else:
                # Standard OpenAI `tool_calls` format (SGLang/vLLM `--tool-call-parser ergo`)
                if not tool_msgs:
                    reply = {
                        "role": "assistant",
                        "reasoning_content": "Invoking structured OpenAI tool_calls.",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "tc_1",
                                "type": "function",
                                "function": {"name": "sha256", "arguments": '{"hex":"0x616263"}'},
                            },
                            {
                                "id": "tc_2",
                                "type": "function",
                                "function": {
                                    "name": "qwork_eval",
                                    "arguments": json.dumps({"header80_hex": _V2_HDR80_HEX}),
                                },
                            },
                            {
                                "id": "tc_3",
                                "type": "function",
                                "function": {
                                    "name": "wallet_send",
                                    "arguments": '{"address":"qc1qtest","sats":50000}',
                                },
                            },
                        ],
                    }
                else:
                    summary = {m["name"]: json.loads(m["content"]) for m in tool_msgs}
                    reply = {
                        "role": "assistant",
                        "content": (
                            f"OpenAI path OK: sha256={summary['sha256']['digest']} "
                            f"qwork_v2={summary['qwork_eval']['powhash']} "
                            f"spend_blocked={'error' in summary['wallet_send']}"
                        ),
                    }

            payload = json.dumps({
                "id": "chatcmpl-selftest",
                "object": "chat.completion",
                "model": req.get("model", "ergo-mock"),
                "choices": [{"index": 0, "message": reply, "finish_reason": "stop"}],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    class _ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    server = _ReusableTCPServer(("127.0.0.1", 0), _MockErgoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with FastErgoQwencoinWeights(shard_path, qwork_mode=qwork_mode) as weights:
            router = QwencoinNodeRouter(mode="dry_run", approve_spending=False)
            bridge = ErgoQwencoinBridge(
                weights,
                router,
                base_url=f"http://127.0.0.1:{port}/v1",
                model="staccs/Ergo-mxfp8-Qwencoin",
            )

            # Test A: Raw Ergo control tokens (including mid-thought <ctrl3> inside <ctrl1>..<ctrl2>)
            res_raw = bridge.run_turn("Run raw-ergo self-test.")
            by_name_raw = {t["name"]: t for t in res_raw["tool_trace"]}
            assert by_name_raw["sha256"]["source"] == "ergo_mid_thought"
            assert by_name_raw["sha256"]["result"]["in_weights"] is True
            assert by_name_raw["sha256"]["result"]["digest"] == _EXPECTED_SHA_ABC
            assert by_name_raw["qwork_eval"]["result"]["in_weights"] is True
            assert by_name_raw["qwork_eval"]["result"]["powhash"] == _EXPECTED_GENESIS_POW
            assert by_name_raw["chain_status"]["result"]["mode"] == "dry_run"
            assert "denied by security policy" in by_name_raw["bitcoin_cli"]["result"]["error"]

            # Test B: Standard OpenAI structured tool_calls (vLLM / SGLang parser)
            res_oai = bridge.run_turn("Run openai-tools self-test.")
            by_name_oai = {t["name"]: t for t in res_oai["tool_trace"]}
            assert by_name_oai["sha256"]["source"] == "openai"
            assert by_name_oai["sha256"]["result"]["digest"] == _EXPECTED_SHA_ABC
            assert by_name_oai["qwork_eval"]["result"]["powhash"] == _EXPECTED_V2_POW
            assert "refused: spending action" in by_name_oai["wallet_send"]["result"]["error"]

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            report = {
                "verdict": "PASS",
                "elapsed_ms": elapsed_ms,
                "qwork_mode": qwork_mode,
                "tests": {
                    "raw_ergo_ctrl_and_mid_thought": {
                        "sha256_match": True,
                        "qwork_genesis_match": True,
                        "dry_run_node_ok": True,
                        "cli_deny_enforced": True,
                        "answer": res_raw["answer"],
                    },
                    "openai_structured_tool_calls": {
                        "sha256_match": True,
                        "qwork_v2_match": True,
                        "spending_guardrail_enforced": True,
                        "answer": res_oai["answer"],
                    },
                },
            }
            print(json.dumps(report, indent=2))
            return report
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Amazon Ergo x Qwencoin Serving & Tool-Loop Bridge")
    ap.add_argument(
        "--shard",
        type=Path,
        default=ROOT / "artifacts" / "model-qwencoin-circuits.safetensors",
        help="Path to model-qwencoin-circuits.safetensors",
    )
    ap.add_argument(
        "--qwork-mode",
        choices=FastErgoQwencoinWeights.VALID_MODES,
        default="fp32_stream",
        help="QWork/1 execution backend (default: fp32_stream, 42 MiB scratch, 100%% bit-exact)",
    )
    ap.add_argument("--base-url", default=os.environ.get("ERGO_BASE_URL", "http://127.0.0.1:8000/v1"))
    ap.add_argument("--model", default=os.environ.get("ERGO_MODEL", "staccs/Ergo-mxfp8-Qwencoin"))
    ap.add_argument("--api-key", default=os.environ.get("ERGO_API_KEY", ""))
    ap.add_argument("--node-mode", choices=("dry_run", "cli"), default="dry_run")
    ap.add_argument("--qwencoin-cli", default="qwencoin-cli")
    ap.add_argument("--ord-bin", default="ord")
    ap.add_argument("--ord-url", default="")
    ap.add_argument("--hashfun-url", default="")
    ap.add_argument("--approve-spending", action="store_true", help="Allow coin-spending tool calls")
    ap.add_argument("--spend-limit-sats", type=int, default=None, help="Max cumulative sats spendable")
    ap.add_argument("--prompt", default="", help="Single user prompt to run through the bridge")
    ap.add_argument("--interactive", action="store_true", help="Interactive terminal chat loop")
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--self-test", action="store_true", help="Run offline end-to-end HTTP smoke verification")
    args = ap.parse_args()

    if args.self_test:
        run_self_test(args.shard, qwork_mode=args.qwork_mode)
        return

    with FastErgoQwencoinWeights(args.shard, qwork_mode=args.qwork_mode) as weights:
        router = QwencoinNodeRouter(
            mode=args.node_mode,
            qwencoin_cli=args.qwencoin_cli,
            ord_bin=args.ord_bin,
            ord_url=args.ord_url,
            hashfun_url=args.hashfun_url,
            approve_spending=args.approve_spending,
            spend_limit_sats=args.spend_limit_sats,
        )
        bridge = ErgoQwencoinBridge(
            weights,
            router,
            base_url=args.base_url,
            model=args.model,
            api_key=args.api_key,
        )

        if args.prompt:
            res = bridge.run_turn(args.prompt, max_steps=args.max_steps, temperature=args.temperature)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return

        if args.interactive:
            print(f"Ergo x Qwencoin Bridge ready ({args.model} @ {args.base_url}, node={args.node_mode}, qwork={args.qwork_mode})")
            while True:
                try:
                    q = input("\n> ").strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                if not q:
                    continue
                res = bridge.run_turn(q, max_steps=args.max_steps, temperature=args.temperature)
                for tr in res["tool_trace"]:
                    tag = "weights" if tr["result"].get("in_weights") else args.node_mode
                    print(f"  [tool:{tag}] {tr['name']}({tr['arguments']}) -> {_fit_json(tr['result'], 240)}")
                print(res["answer"])
            return

        ap.print_help()


if __name__ == "__main__":
    main()
