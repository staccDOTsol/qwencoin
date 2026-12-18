#!/usr/bin/env python3
"""End-to-end stdio pipe integration tests for `qwencoin_mcp_server.py`.

Spawns `qwencoin_mcp_server.py` as a real subprocess over stdin/stdout pipes and tests:
  1. Static AST zero-hashlib audit of `qwencoin_mcp_server.py` + `qwencoin_ergo_runtime.py`.
  2. JSON validity & portability hygiene of `mcp_config_examples.json` and release files.
  3. MCP `initialize` + `notifications/initialized` + `ping` handshake.
  4. `tools/list` schema & tool catalog verification (7 tools).
  5. Live weight-resident `qwencoin_sha256_weights` (`"abc"` -> `ba7816bf...`, empty, 121-byte
     rejection, and stage ablation divergence).
  6. Live weight-resident `qwencoin_qwork_eval_weights` (genesis -> `1d9d73a7...`, plus
     `qwork` ablation divergence).
  7. Live `qwencoin_verify_shard` full structural + weight-resident self-test verdict PASS.
  8. Live `qwencoin_parse_ergo_tool_calls` over `<ctrl3>{"name":...,"arguments":...}<ctrl4>`
     and `CodeExecutor<ctrl0>...<ctrl100>` formatting.
  9. Safe offline read-only defaults & deny/spend enforcement for `qwencoin_rails_node`,
     `qwencoin_rails_graph`, and `qwencoin_rails_hashfun`.
 10. `resources/list` + `resources/read` (`qwencoin://circuits/metadata` & `qwencoin://rails/catalog`).
 11. JSON-RPC 2.0 error codes (`-32601`, `-32602`, `-32002`) and Content-Length framing support.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SERVER_SCRIPT = HERE / "qwencoin_mcp_server.py"
CONFIG_EXAMPLES = HERE / "mcp_config_examples.json"

GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
        108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32, 6, 0, 0, 0,
    ]
)
EXPECTED_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EXPECTED_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EXPECTED_GENESIS_POWHASH = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
EXPECTED_GENESIS_DISPLAY = "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_QWORK_FNV64 = "0x33a548a33925d201"


def _discover_shard() -> Path:
    for env_key in ("QWENCOIN_SHARD_PATH", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val and Path(val).is_file():
            return Path(val).resolve()
    for root in (HERE, HERE.parent, HERE.parent.parent, HERE.parent.parent.parent, Path.cwd()):
        for rel in (Path("model-qwencoin-circuits.safetensors"), Path("artifacts") / "model-qwencoin-circuits.safetensors"):
            cand = (root / rel).resolve()
            if cand.is_file():
                return cand
    raise FileNotFoundError("Could not locate model-qwencoin-circuits.safetensors; pass --shard <path>.")


def _discover_runtime() -> Path:
    for root in (HERE, HERE.parent, HERE.parent.parent, HERE.parent.parent.parent, Path.cwd()):
        cand = (root / "qwencoin_ergo_runtime.py").resolve()
        if cand.is_file():
            return cand
    raise FileNotFoundError("Could not locate qwencoin_ergo_runtime.py")


def _audit_ast_no_hashlib(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
    forbidden = {"hashlib", "_hashlib", "Crypto", "Cryptodome", "cryptography", "ssl"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden, f"Forbidden import {alias.name} in {path.name}"
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden, f"Forbidden import {node.module} in {path.name}"
        elif isinstance(node, ast.Name):
            assert node.id not in ("hashlib", "_hashlib"), f"Forbidden name {node.id} in {path.name}"


def _audit_release_hygiene() -> None:
    # Verify mcp_config_examples.json validity and required clients
    cfg = json.loads(CONFIG_EXAMPLES.read_text(encoding="utf-8"))
    for client in ("antigravity", "claude_desktop", "cursor", "codex_cli"):
        assert client in cfg, f"Missing client config example: {client}"
    assert "toml_snippet" in cfg["codex_cli"], "Missing TOML snippet for codex_cli"

    # Verify zero hardcoded personal user-home paths in release directory
    user_home_re = re.compile(r"(?:[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|/home/[A-Za-z0-9_.-]+)")
    for p in HERE.iterdir():
        if p.is_file() and p.suffix in (".py", ".json", ".md", ".toml"):
            txt = p.read_text(encoding="utf-8")
            m = user_home_re.search(txt)
            assert m is None, f"Hardcoded user path {m.group(0)!r} found in {p.name}"


class StdioMCPClient:
    """Minimal JSON-RPC 2.0 MCP stdio client over real subprocess pipes."""

    def __init__(self, shard: Path, *, extra_args: list[str] | None = None) -> None:
        cmd = [sys.executable, str(SERVER_SCRIPT), "--shard", str(shard)] + (extra_args or [])
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._next_id = 1

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        raw = json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n"
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None, *, framed: bool = False) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        encoded = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        if framed:
            self.proc.stdin.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
        else:
            self.proc.stdin.write(encoded + b"\n")
        self.proc.stdin.flush()

        if framed:
            hdr = self.proc.stdout.readline()
            assert hdr.lower().startswith(b"content-length:"), f"Expected Content-Length header, got {hdr!r}"
            length = int(hdr.split(b":", 1)[1].strip())
            while True:
                sep = self.proc.stdout.readline()
                if not sep or sep in (b"\r\n", b"\n"):
                    break
            body = self.proc.stdout.read(length)
            resp = json.loads(body.decode("utf-8"))
        else:
            line = self.proc.stdout.readline()
            assert line, f"EOF waiting for response to {method} (stderr={self._drain_stderr()})"
            resp = json.loads(line.decode("utf-8"))

        assert resp.get("jsonrpc") == "2.0"
        assert resp.get("id") == req_id, f"ID mismatch: sent {req_id}, got {resp.get('id')}"
        return resp

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in resp, f"Unexpected JSON-RPC error for tool {name}: {resp}"
        res = resp["result"]
        assert isinstance(res.get("content"), list) and len(res["content"]) >= 1
        assert res["content"][0]["type"] == "text"
        payload = json.loads(res["content"][0]["text"])
        return payload, bool(res.get("isError", False))

    def _drain_stderr(self) -> str:
        if self.proc.stderr is None:
            return ""
        try:
            return self.proc.stderr.read().decode("utf-8", errors="replace")
        except Exception:
            return ""

    def close(self) -> tuple[int, str]:
        if self.proc.stdin:
            self.proc.stdin.close()
        stderr_out = self._drain_stderr()
        rc = self.proc.wait(timeout=10)
        return rc, stderr_out


def run_tests(shard: Path) -> int:
    # 1. Static AST zero-hashlib + release hygiene
    _audit_ast_no_hashlib(SERVER_SCRIPT)
    _audit_ast_no_hashlib(_discover_runtime())
    _audit_release_hygiene()
    print("[PASS] static_audit: zero hashlib AST + valid mcp_config_examples.json + portable paths", flush=True)

    # 2. Full newline-delimited MCP stdio session over real pipes
    client = StdioMCPClient(shard)
    try:
        # 2a. initialize + notifications/initialized + ping
        init_resp = client.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test-mcp-client", "version": "1.0.0"},
            },
        )
        init_res = init_resp["result"]
        assert init_res["protocolVersion"] == "2025-03-26"
        assert init_res["serverInfo"]["name"] == "qwencoin-mcp-server"
        assert "tools" in init_res["capabilities"]
        assert "resources" in init_res["capabilities"]
        client.notify("notifications/initialized")
        ping_resp = client.request("ping")
        assert ping_resp["result"] == {}
        print("[PASS] initialize + notifications/initialized + ping", flush=True)

        # 2b. tools/list
        tools_resp = client.request("tools/list")
        tools = tools_resp["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        expected_tools = [
            "qwencoin_sha256_weights",
            "qwencoin_qwork_eval_weights",
            "qwencoin_verify_shard",
            "qwencoin_parse_ergo_tool_calls",
            "qwencoin_rails_node",
            "qwencoin_rails_graph",
            "qwencoin_rails_hashfun",
        ]
        assert tool_names == expected_tools, f"Unexpected tool list: {tool_names}"
        for t in tools:
            assert t["inputSchema"]["type"] == "object"
        print(f"[PASS] tools/list: {len(tools)} tools advertised ({', '.join(tool_names)})", flush=True)

        # 2c. Live qwencoin_sha256_weights ("abc", empty, 121-byte rejection, ablation)
        sha_abc, err = client.call_tool("qwencoin_sha256_weights", {"text": "abc"})
        assert not err and sha_abc["digest"] == EXPECTED_ABC_SHA256 and sha_abc["in_weights"] is True
        sha_empty, err = client.call_tool("qwencoin_sha256_weights", {"hex": ""})
        assert not err and sha_empty["digest"] == EXPECTED_EMPTY_SHA256
        sha_121, err_121 = client.call_tool("qwencoin_sha256_weights", {"hex": "61" * 121})
        assert err_121 is True and "unsupported_length" in sha_121["error"]
        sha_abl, err_abl = client.call_tool("qwencoin_sha256_weights", {"text": "abc", "ablate": "round"})
        assert not err_abl and sha_abl["digest"] != EXPECTED_ABC_SHA256
        print(
            f"[PASS] qwencoin_sha256_weights: 'abc' -> {sha_abc['digest'][:16]}... "
            f"({sha_abc['elapsed_ms']} ms, 121B rejected, ablation diverged)",
            flush=True,
        )

        # 2d. Live qwencoin_qwork_eval_weights (genesis + ablation)
        qw_gen, err = client.call_tool("qwencoin_qwork_eval_weights", {"header80_hex": GENESIS_HDR80.hex()})
        assert not err
        assert qw_gen["powhash"] == EXPECTED_GENESIS_POWHASH
        assert qw_gen["powhash_display"] == EXPECTED_GENESIS_DISPLAY
        assert qw_gen["nonce"] == 6 and qw_gen["in_weights"] is True
        qw_abl, err_qabl = client.call_tool(
            "qwencoin_qwork_eval_weights", {"header80_hex": GENESIS_HDR80.hex(), "ablate": "qwork"}
        )
        assert not err_qabl and qw_abl["powhash"] != EXPECTED_GENESIS_POWHASH
        print(
            f"[PASS] qwencoin_qwork_eval_weights: genesis -> {qw_gen['powhash'][:16]}... "
            f"({qw_gen['elapsed_ms']} ms, qwork ablation diverged)",
            flush=True,
        )

        # 2e. Live qwencoin_verify_shard
        ver, err = client.call_tool("qwencoin_verify_shard", {"verify_fnv64": False, "verify_ablations": False})
        assert not err and ver["verdict"] == "PASS"
        assert ver["checks"]["tensor_count"] >= 236
        assert ver["checks"]["sha256_tensor_count"] == 164
        assert ver["checks"]["qwork_tensor_count"] == 72
        assert ver["checks"]["qwork_64b_aligned"] is True
        assert ver["checks"]["zero_hashlib_ast"] is True
        assert ver["checks"]["sha256_passed"] is True
        assert ver["checks"]["qwork_genesis_passed"] is True
        print(
            f"[PASS] qwencoin_verify_shard: verdict={ver['verdict']} "
            f"({ver['checks']['tensor_count']} tensors: 164 sha256 + 72 qwork, 64B aligned, "
            f"zero_hashlib_ast=True, {ver['elapsed_ms']} ms)",
            flush=True,
        )

        # 2f. Live qwencoin_parse_ergo_tool_calls
        ergo_sample = (
            '<ctrl1>Checking consensus in weights.<ctrl2>'
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
            f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>'
        )
        parsed, err = client.call_tool("qwencoin_parse_ergo_tool_calls", {"assistant_text": ergo_sample, "execute": True})
        assert not err and parsed["parsed_count"] == 2 and parsed["executed_count"] == 2
        assert parsed["executed_results"][0]["digest"] == EXPECTED_ABC_SHA256
        assert parsed["executed_results"][0]["ergo_response"].startswith("CodeExecutor<ctrl0>")
        assert parsed["executed_results"][1]["powhash"] == EXPECTED_GENESIS_POWHASH
        print("[PASS] qwencoin_parse_ergo_tool_calls: parsed & executed 2 Ergo weight calls", flush=True)

        # 2g. Rails adapters safe offline read-only mode & policy enforcement
        node_ok, err = client.call_tool("qwencoin_rails_node", {"action": "chain_status"})
        assert not err and node_ok["mode"] == "offline_readonly" and node_ok["rpc_enabled"] is False
        assert node_ok["executed"] is False and node_ok["validated"] is True

        graph_ok, err = client.call_tool("qwencoin_rails_graph", {"action": "graph_feed", "arguments": {"count": 4}})
        assert not err and graph_ok["mode"] == "offline_readonly" and graph_ok["validated_arguments"] == {"count": 4}

        fun_ok, err = client.call_tool("qwencoin_rails_hashfun", {"action": "fun_quote", "arguments": {"coin": "CAT"}})
        assert not err and fun_ok["mode"] == "offline_readonly" and fun_ok["validated_arguments"] == {"coin": "CAT"}

        deny_res, deny_err = client.call_tool(
            "qwencoin_rails_node", {"action": "bitcoin_cli", "arguments": {"args": "dumpprivkey test"}}
        )
        assert deny_err is True and deny_res.get("policy_denied") is True

        spend_res, spend_err = client.call_tool(
            "qwencoin_rails_node", {"action": "wallet_send", "arguments": {"address": "qwen1test", "sats": 1000}}
        )
        assert spend_err is True and spend_res.get("executed") is False
        print("[PASS] rails adapters: safe offline default + CLI_DENY + spend-guard verified", flush=True)

        # 2h. resources/list + resources/read
        rlist = client.request("resources/list")["result"]["resources"]
        uris = [r["uri"] for r in rlist]
        assert "qwencoin://circuits/metadata" in uris
        assert "qwencoin://rails/catalog" in uris

        rmeta_resp = client.request("resources/read", {"uri": "qwencoin://circuits/metadata"})
        rmeta_contents = rmeta_resp["result"]["contents"]
        assert len(rmeta_contents) == 1 and rmeta_contents[0]["mimeType"] == "application/json"
        meta_doc = json.loads(rmeta_contents[0]["text"])
        assert meta_doc["metadata"]["qwencoin.qwork_bin_sha256"] == EXPECTED_QWORK_BIN_SHA256
        assert meta_doc["metadata"]["qwencoin.qwork_fnv64"] == EXPECTED_QWORK_FNV64
        assert meta_doc["summary"]["total_tensors"] >= 236
        assert meta_doc["summary"]["sha256_tensors"] == 164
        assert meta_doc["summary"]["qwork_tensors"] == 72
        assert meta_doc["summary"]["qwork_64b_aligned"] is True
        assert len(meta_doc["tensors"]) == meta_doc["summary"]["total_tensors"]

        rcat_resp = client.request("resources/read", {"uri": "qwencoin://rails/catalog"})
        cat_doc = json.loads(rcat_resp["result"]["contents"][0]["text"])
        assert cat_doc["mode"] == "offline_readonly"
        assert "node" in cat_doc["domains"] and "graph" in cat_doc["domains"] and "hashfun" in cat_doc["domains"]
        print(
            f"[PASS] resources/read: qwencoin://circuits/metadata ({meta_doc['summary']['total_tensors']} tensors, "
            "live header) + qwencoin://rails/catalog",
            flush=True,
        )

        # 2i. JSON-RPC 2.0 error codes
        err_method = client.request("nonexistent/method")
        assert err_method["error"]["code"] == -32601
        err_tool = client.request("tools/call", {"name": "no_such_tool", "arguments": {}})
        assert err_tool["error"]["code"] == -32602
        err_res = client.request("resources/read", {"uri": "qwencoin://does/not/exist"})
        assert err_res["error"]["code"] == -32002
        print("[PASS] jsonrpc errors: -32601, -32602, -32002 verified", flush=True)
    finally:
        rc, stderr_out = client.close()
    assert rc == 0, f"MCP server exited with code {rc}: {stderr_out}"

    # 3. Verify Content-Length framed transport compatibility
    framed_client = StdioMCPClient(shard)
    try:
        f_init = framed_client.request("initialize", {"protocolVersion": "2024-11-05"}, framed=True)
        assert f_init["result"]["protocolVersion"] == "2024-11-05"
        f_ping = framed_client.request("ping", framed=True)
        assert f_ping["result"] == {}
    finally:
        frc, fstderr = framed_client.close()
    assert frc == 0, f"Framed MCP server exited with code {frc}: {fstderr}"
    print("[PASS] content_length framing: initialize + ping verified", flush=True)

    print("MCP_QWENCOIN_SERVER_TEST_SUITE_PASS", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    args = parser.parse_args(argv)
    shard = args.shard.resolve(strict=True) if args.shard else _discover_shard()
    return run_tests(shard)


if __name__ == "__main__":
    raise SystemExit(main())
