#!/usr/bin/env python3
"""Unit tests for Holosol SuperRPC defaults (https://rpc.holosol.xyz), HOLOSOL_API_KEY /s/<key>,
automatic 1-call POST /api/trial-key fallback, graceful mainnet-beta fallback, and hs_* proxy pass-through.
"""
from __future__ import annotations

import json
import sys
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner import (  # noqa: E402
    DEFAULT_AI_API_BASE,
    DEFAULT_SOLANA_RPC_URL,
    FALLBACK_SOLANA_RPC_URL,
    HOLOSOL_EVM_RPC_TEMPLATE,
    HOLOSOL_TRIAL_KEY_URL,
    __version__,
    claim_holosol_trial_key,
    get_holosol_evm_rpc_url,
    resolve_solana_rpc_url,
    solana_rpc_call,
)
from qwencoin_runner import holosol as holosol_mod  # noqa: E402
from qwencoin_runner.proxy import UniversalDesktopProxyServer  # noqa: E402


def test_holosol_defaults_and_env_precedence(monkeypatch) -> None:
    holosol_mod._reset_trial_cache()
    monkeypatch.delenv("SOLANA_RPC_URL", raising=False)
    monkeypatch.delenv("HOLOSOL_API_KEY", raising=False)

    assert __version__ == "0.5.0"
    assert DEFAULT_SOLANA_RPC_URL == "https://rpc.holosol.xyz"
    assert FALLBACK_SOLANA_RPC_URL == "https://api.mainnet-beta.solana.com"
    assert HOLOSOL_EVM_RPC_TEMPLATE == "https://holosol.xyz/evm/{chain}"
    assert HOLOSOL_TRIAL_KEY_URL == "https://holosol.xyz/api/trial-key"
    assert DEFAULT_AI_API_BASE == "https://aichat.fyi/v1"

    assert resolve_solana_rpc_url() == "https://rpc.holosol.xyz"
    assert get_holosol_evm_rpc_url("base") == "https://holosol.xyz/evm/base"

    monkeypatch.setenv("HOLOSOL_API_KEY", "hs_test_prepaid_123")
    assert resolve_solana_rpc_url() == "https://holosol.xyz/s/hs_test_prepaid_123"
    assert get_holosol_evm_rpc_url("base") == "https://holosol.xyz/s/hs_test_prepaid_123/evm/base"

    monkeypatch.setenv("SOLANA_RPC_URL", "https://custom.rpc.example")
    assert resolve_solana_rpc_url() == "https://custom.rpc.example"
    assert resolve_solana_rpc_url("https://explicit.rpc.example") == "https://explicit.rpc.example"


def test_402_auto_trial_key_and_graceful_fallback(monkeypatch) -> None:
    holosol_mod._reset_trial_cache()
    monkeypatch.delenv("SOLANA_RPC_URL", raising=False)
    monkeypatch.delenv("HOLOSOL_API_KEY", raising=False)

    calls: list[str] = []

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            calls.append(self.path)
            if self.path == "/api/trial-key":
                body = json.dumps(
                    {
                        "ok": True,
                        "trialKey": "hs_trial_abc123",
                        "sessionUrl": f"http://127.0.0.1:{self.server.server_address[1]}/s/hs_trial_abc123",
                        "credits": 100,
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/s/hs_trial_abc123":
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": 481270001}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/fallback":
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": 481270002}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        orig_post = holosol_mod._jsonrpc_post

        def fake_post(url: str, payload: bytes, *, timeout: float = 15.0):
            if url == DEFAULT_SOLANA_RPC_URL:
                raise urllib.error.HTTPError(url, 402, "Payment Required", {}, None)
            return orig_post(url, payload, timeout=timeout)

        # 1. Default rpc.holosol.xyz returns 402 -> claims trial key -> retries /s/hs_trial_abc123 -> 200
        with mock.patch.object(holosol_mod, "_jsonrpc_post", side_effect=fake_post):
            slot = solana_rpc_call(
                "getSlot",
                trial_url=f"http://127.0.0.1:{port}/api/trial-key",
                fallback_url=f"http://127.0.0.1:{port}/fallback",
            )
            assert slot == 481270001
            assert "/api/trial-key" in calls and "/s/hs_trial_abc123" in calls

        # 2. If trial-key endpoint returns 404/unavailable -> graceful fallback to mainnet-beta
        holosol_mod._reset_trial_cache()
        with mock.patch.object(holosol_mod, "_jsonrpc_post", side_effect=fake_post):
            slot2 = solana_rpc_call(
                "getSlot",
                trial_url=f"http://127.0.0.1:{port}/missing-trial",
                fallback_url=f"http://127.0.0.1:{port}/fallback",
            )
            assert slot2 == 481270002

        # 3. Direct claim_holosol_trial_key caches response
        holosol_mod._reset_trial_cache()
        tr = claim_holosol_trial_key(trial_url=f"http://127.0.0.1:{port}/api/trial-key")
        assert tr is not None and tr["trialKey"] == "hs_trial_abc123"
    finally:
        srv.shutdown()
        srv.server_close()


def test_proxy_health_exposes_holosol_defaults_without_leaking_key(monkeypatch) -> None:
    monkeypatch.setenv("HOLOSOL_API_KEY", "hs_secret_never_leak_999")
    proxy = UniversalDesktopProxyServer(host="127.0.0.1", port=0, local_enabled=False, quiet=True)
    health = proxy.build_health_payload(force_refresh=False)
    assert health["holosol"]["solana_rpc"] == "https://rpc.holosol.xyz"
    assert health["holosol"]["evm_rpc_template"] == "https://holosol.xyz/evm/{chain}"
    assert health["holosol"]["trial_key_url"] == "https://holosol.xyz/api/trial-key"
    assert health["holosol"]["api_key_configured"] is True
    assert "hs_secret_never_leak_999" not in json.dumps(health)


def test_import_and_resolve_make_zero_network_calls() -> None:
    import importlib
    import urllib.request

    with mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("network call on import")):
        importlib.reload(holosol_mod)
        assert holosol_mod.resolve_solana_rpc_url() == "https://rpc.holosol.xyz"
