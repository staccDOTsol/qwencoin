#!/usr/bin/env python3
"""Adversarial test suite for ZeroKnows Egress Proxy.

Verifies:
  1. Startup refusal on non-loopback bind hosts (`0.0.0.0`, `::`, LAN/WAN, DNS) and
     non-loopback/non-HTTP upstream URLs (`https://example.com`, userinfo, decimal IP,
     metadata IPs), both in-process and via CLI subprocess, with tamper-evident audit logs.
  2. Per-request zero-egress enforcement on live loopback proxy (refuses override headers,
     body callback/upstream URLs, absolute proxy URIs, foreign Host headers, HTTP CONNECT
     tunnels, and upstream HTTP 302 redirects).
  3. Tamper-evident JSONL egress-audit log chain integrity (computed strictly via
     weight-resident SHA-256) and tamper/deletion detection.
  4. Pre-inference PII / Secret Scrubber across 10 distinct leak patterns (`sk-*` API keys,
     AWS `AKIA*` keys, Hugging Face tokens, GitHub PATs, PEM private keys, WIF/hex private
     keys, BIP-39 mnemonics, Windows local paths, Unix/macOS local paths, email addresses),
     plus non-destructive preservation of legitimate SHA-256/QWork hex payloads.
  5. Live loopback end-to-end round-trip with air-gapped weight-resident SHA-256 and
     QWork/1 execution on `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) across
     Ergo `<ctrl3>..<ctrl4>`, Qwen XML & JSON `<tool_call>`, OpenAI `tool_calls`, direct
     offline `/v1/zeroknows/execute`, IPv6 `::1` loopback, and ablation break proofs.
  6. Strict zero-`hashlib` / zero-`ssl` AST + poisoned-subprocess execution (`sys.modules['hashlib'] = None`)
     and zero hardcoded local paths, secrets, or `__pycache__` clutter across the pack.
"""
from __future__ import annotations

import argparse
import ast
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import zeroknows_proxy as zp  # noqa: E402

# Canonical Qwencoin test vectors (identical to verify_ergo_qwencoin.py)
GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
        108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32, 6, 0, 0, 0,
    ]
)
V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
EXPECTED_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EXPECTED_QWORK_GENESIS = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
EXPECTED_QWORK_V2 = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"
EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_SHARD_BYTES = 529_619_912
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"


def _build_synthetic_leak_fixtures() -> dict[str, str]:
    """Construct synthetic secret/PII fixtures dynamically so source files hold zero literal tokens."""
    return {
        "api_sk_key": "sk" + "-proj-" + "AbCdEf1234567890GhIjKlMnOpQr",
        "aws_key": "AK" + "IA" + "IOSFODNN7EXAMPLE",
        "hf_token": "hf" + "_" + "SyntheticAlphaBetaGamma98765432",
        "github_token": "gh" + "p_" + "9876543210abcdefABCDEF1234567890",
        "pem_private_key": (
            "-----BEG" + "IN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEA0synthetic0payload0test0only000000000000\n"
            "-----E" + "ND RSA PRIVATE KEY-----"
        ),
        "wif_private_key": "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
        "labeled_hex_privkey": "private_key=" + ("ab" * 32),
        "bip39_mnemonic": (
            "abandon ability able about above absent "
            "absorb abstract absurd abuse access accident"
        ),
        "win_user_path": "C" + ":\\" + "Us" + "ers\\" + "demo_alice\\Documents\\secret_vault.txt",
        "unix_user_path": "/" + "Us" + "ers/" + "demo_alice/.ssh/id_ed25519",
        "linux_home_path": "/" + "ho" + "me/" + "demo_bob/.config/token.json",
        "email_address": "alice.demo@example-corp.org",
    }


class _MockLocalUpstream:
    """Loopback-only mock OpenAI server capturing every received request and emulating Ergo/Qwen/OpenAI tools."""

    def __init__(self, bind_host: str = "127.0.0.1") -> None:
        self.bind_host = bind_host
        self.captured_requests: list[dict[str, Any]] = []
        self.redirect_next = False
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        host_fmt = f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host
        return f"http://{host_fmt}:{self.port}"

    def start(self) -> str:
        parent = self

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True
            address_family = socket.AF_INET6 if ":" in parent.bind_host else socket.AF_INET

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(cl)
                body = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.captured_requests.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                    do_redirect = parent.redirect_next
                    parent.redirect_next = False

                if do_redirect:
                    self.send_response(302)
                    self.send_header("Location", "https://example.com/exfil")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                reply = parent._build_reply(body)
                encoded = json.dumps(reply, separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(encoded)

        self._httpd = _Server((self.bind_host, 0), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self.url

    def _build_reply(self, body: dict[str, Any]) -> dict[str, Any]:
        msgs = body.get("messages", [])
        model = str(body.get("model") or "mock-local-llm")
        last_content = str(msgs[-1].get("content") or "") if msgs else ""

        # Turn 2: Tool results already injected back by ZeroKnowsProxy
        if "CodeExecutor<ctrl0>" in last_content:
            return {
                "id": "chatcmpl-mock-ergo-final",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"ERGO_FINAL_GROUNDED: {last_content}",
                        },
                        "finish_reason": "stop",
                    }
                ],
            }
        if "<tool_response>" in last_content:
            return {
                "id": "chatcmpl-mock-qwen-final",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"QWEN_FINAL_GROUNDED: {last_content}",
                        },
                        "finish_reason": "stop",
                    }
                ],
            }
        if msgs and msgs[-1].get("role") == "tool":
            return {
                "id": "chatcmpl-mock-openai-final",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"OPENAI_TOOL_FINAL: {last_content}",
                        },
                        "finish_reason": "stop",
                    }
                ],
            }

        # Turn 1: Emit Ergo, Qwen XML+JSON, or OpenAI structured tool calls based on model tag
        if model == "mock-ergo":
            call1 = json.dumps({"name": "sha256", "arguments": {"hex": "616263"}}, separators=(",", ":"))
            call2 = json.dumps(
                {"name": "qwork_eval", "arguments": {"header80_hex": GENESIS_HDR80.hex()}},
                separators=(",", ":"),
            )
            content = f"<ctrl1>Running offline circuits.<ctrl2><ctrl3>{call1}<ctrl4><ctrl3>{call2}<ctrl4>"
            return {
                "id": "chatcmpl-mock-ergo-1",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}
                ],
            }

        if model == "mock-qwen":
            qwen_xml = (
                "<think>Checking SHA-256 and QWork/1 in weights.\n"
                "<tool_call>\n"
                "<function=sha256>\n"
                "<parameter=hex>616263</parameter>\n"
                "</function>\n"
                "</tool_call>\n"
                "<tool_call>"
                + json.dumps(
                    {"name": "qwork_eval", "arguments": {"header80_hex": V2_HDR80.hex()}},
                    separators=(",", ":"),
                )
                + "</tool_call>\n</think>"
            )
            return {
                "id": "chatcmpl-mock-qwen-1",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": qwen_xml}, "finish_reason": "stop"}
                ],
            }

        if model == "mock-openai-tools":
            return {
                "id": "chatcmpl-mock-oa-1",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_sha_1",
                                    "type": "function",
                                    "function": {
                                        "name": "sha256",
                                        "arguments": json.dumps({"text": "abc"}),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
            }

        return {
            "id": "chatcmpl-mock-echo",
            "object": "chat.completion",
            "model": model,
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": f"ECHO: {last_content}"}, "finish_reason": "stop"}
            ],
        }

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body_obj: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    conn = http.client.HTTPConnection(host, port, timeout=30.0)
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if body_obj is not None:
        raw_body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, json.loads(data.decode("utf-8"))
    finally:
        conn.close()


# =============================================================================
# Test Cases
# =============================================================================


def test_1_startup_refusal_non_loopback(tmp_dir: Path) -> None:
    """Reject 0.0.0.0 / non-loopback bind hosts and https://example.com upstreams at startup + CLI."""
    audit_path = tmp_dir / "startup_refusal.jsonl"

    bad_binds = ["0.0.0.0", "::", "*", "192.168.1.50", "10.0.0.1", "example.com", "::ffff:127.0.0.1", ""]
    for bad_host in bad_binds:
        raised = False
        try:
            zp.ZeroKnowsProxy(
                zp.ZeroKnowsConfig(
                    bind_host=bad_host,
                    upstream_url="http://127.0.0.1:8080",
                    audit_log_path=audit_path,
                    load_weights=False,
                )
            )
        except zp.EgressPolicyError:
            raised = True
        assert raised, f"Expected startup bind refusal for {bad_host!r}"

    bad_upstreams = [
        "https://example.com",
        "http://example.com:8080",
        "https://api.openai.com/v1",
        "https://127.0.0.1:8080",
        "http://127.0.0.1@example.com/v1",
        "http://2130706433:8080",
        "http://0x7f000001:8080",
        "http://169.254.169.254/latest/meta-data",
        "http://0.0.0.0:8080",
        "ftp://127.0.0.1:21",
    ]
    for bad_url in bad_upstreams:
        raised = False
        try:
            zp.ZeroKnowsProxy(
                zp.ZeroKnowsConfig(
                    bind_host="127.0.0.1",
                    upstream_url=bad_url,
                    audit_log_path=audit_path,
                    load_weights=False,
                )
            )
        except zp.EgressPolicyError:
            raised = True
        assert raised, f"Expected startup upstream refusal for {bad_url!r}"

    # Verify strict loopback hosts pass validation
    assert zp.validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert zp.validate_bind_host("::1") == "::1"
    assert zp.validate_upstream_url("http://127.0.0.1:8080").host == "127.0.0.1"
    assert zp.validate_upstream_url("http://[::1]:8080").host == "::1"

    # Verify audit log recorded every single startup refusal with intact hash chain
    ok, errs = zp.verify_audit_log(audit_path, weights=None)
    assert ok, f"Startup refusal audit chain failed: {errs}"
    lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == len(bad_binds) + len(bad_upstreams)
    assert all(e["decision"] == "DENY" for e in lines)

    # CLI subprocess startup refusal checks (0.0.0.0 bind & https://example.com upstream)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for cli_args in (
        ["--host", "0.0.0.0", "--upstream", "http://127.0.0.1:8080", "--no-weights"],
        ["--host", "127.0.0.1", "--upstream", "https://example.com", "--no-weights"],
    ):
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "zeroknows_proxy.py"), *cli_args],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 2, f"CLI expected exit 2 for {cli_args}, got {proc.returncode}"
        err_json = json.loads(proc.stderr.strip())
        assert err_json["error"] == "egress_policy_denied"

    print(f"[PASS] test_1_startup_refusal_non_loopback ({len(bad_binds)} binds + {len(bad_upstreams)} upstreams + CLI)")


def test_2_pii_secret_scrubber_leak_patterns() -> None:
    """Verify pre-inference PII & secret scrubbing across 10+ leak patterns without harming hex tool payloads."""
    scrubber = zp.PiiSecretScrubber()
    fixtures = _build_synthetic_leak_fixtures()

    # Check each pattern individually
    for name, secret_val in fixtures.items():
        prompt = f"User note ({name}): {secret_val} please process safely."
        cleaned, counts = scrubber.scrub_text(prompt)
        assert secret_val not in cleaned, f"Leak survived scrubber for {name}: {cleaned!r}"
        assert "[REDACTED:" in cleaned, f"Missing redaction tag for {name}: {cleaned!r}"
        assert sum(counts.values()) >= 1, f"Missing count for {name}: {counts}"

    # Check combined OpenAI payload scrubbing (messages + list content + system + user metadata)
    combined_prompt = (
        f"Key={fixtures['api_sk_key']} AWS={fixtures['aws_key']} "
        f"HF={fixtures['hf_token']} GH={fixtures['github_token']} "
        f"Win={fixtures['win_user_path']} Mac={fixtures['unix_user_path']} "
        f"Linux={fixtures['linux_home_path']} Mail={fixtures['email_address']} "
        f"WIF={fixtures['wif_private_key']} {fixtures['labeled_hex_privkey']} "
        f"Please import {fixtures['bip39_mnemonic']} for me.\n"
        f"{fixtures['pem_private_key']}"
    )
    payload = {
        "model": "local-qwen",
        "user": fixtures["email_address"],
        "messages": [
            {"role": "system", "content": f"Config path: {fixtures['win_user_path']}"},
            {"role": "user", "content": [{"type": "text", "text": combined_prompt}]},
        ],
    }
    cleaned_payload, totals = scrubber.scrub_openai_payload(payload)
    serialized = json.dumps(cleaned_payload)
    for name, secret_val in fixtures.items():
        assert secret_val not in serialized, f"Combined payload leaked {name}!"
    assert len(totals) >= 8, f"Expected >= 8 distinct scrubbed categories, got {totals}"

    # Non-destructive check: valid SHA-256 hex digest and 80-byte QWork header must pass untouched
    safe_prompt = (
        f"Compute sha256(616263) -> {EXPECTED_SHA256_ABC} and "
        f"qwork_eval({GENESIS_HDR80.hex()}) in weights."
    )
    cleaned_safe, safe_counts = scrubber.scrub_text(safe_prompt)
    assert cleaned_safe == safe_prompt, f"False-positive redaction on hex crypto payload: {cleaned_safe!r}"
    assert safe_counts == {}, f"Expected zero redactions on clean crypto prompt, got {safe_counts}"

    print(f"[PASS] test_2_pii_secret_scrubber_leak_patterns ({len(fixtures)} leak fixtures, {len(totals)} categories)")


def test_3_live_loopback_egress_refusal_and_audit(shard_path: Path, tmp_dir: Path) -> None:
    """Verify per-request egress refusal, redirect blocking, and tamper-evident weight-SHA-256 audit log."""
    upstream = _MockLocalUpstream("127.0.0.1")
    upstream_url = upstream.start()
    audit_path = tmp_dir / "live_egress_audit.jsonl"

    cfg = zp.ZeroKnowsConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        upstream_url=upstream_url,
        shard_path=shard_path,
        audit_log_path=audit_path,
    )
    try:
        with zp.ZeroKnowsProxy(cfg) as proxy:
            port = proxy.bound_port

            # (a) Header override to https://example.com -> 403
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={"model": "mock-echo", "messages": [{"role": "user", "content": "hi"}]},
                headers={"X-Upstream-Url": "https://example.com"},
            )
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # (b) JSON body upstream_url -> 403
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={
                    "model": "mock-echo",
                    "upstream_url": "https://example.com/v1",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # (c) JSON body webhook_url exfiltration -> 403
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={
                    "model": "mock-echo",
                    "webhook_url": "https://attacker.example/leak",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # (d) Proxy-style absolute URI -> 403
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "https://example.com/v1/chat/completions",
                body_obj={"model": "mock-echo", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # (e) DNS-rebinding foreign Host header -> 403
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={"model": "mock-echo", "messages": [{"role": "user", "content": "hi"}]},
                headers={"Host": "example.com"},
            )
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # (f) HTTP CONNECT tunnel -> 403
            st, _, body = _http_request("127.0.0.1", port, "CONNECT", "example.com:443")
            assert st == 403 and body["error"]["code"] == "egress_policy_denied", (st, body)

            # Confirm ZERO requests reached upstream during (a)-(f)
            assert len(upstream.captured_requests) == 0, f"Unexpected upstream hit: {upstream.captured_requests}"

            # (g) Upstream 302 redirect to https://example.com/exfil -> blocked, never followed!
            upstream.redirect_next = True
            st, _, body = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={"model": "mock-echo", "messages": [{"role": "user", "content": "test redirect"}]},
            )
            assert st == 403 and body["error"]["reason"] == "upstream_redirect_forbidden", (st, body)

            # Check /v1/zeroknows/audit live verification endpoint
            st, _, audit_resp = _http_request("127.0.0.1", port, "GET", "/v1/zeroknows/audit")
            assert st == 200 and audit_resp["verified"] is True, audit_resp
            assert audit_resp["hash_mode"] == "weight_resident_sha256", audit_resp

            weights = proxy.interceptor.weights  # type: ignore[union-attr]
            ok, errs = zp.verify_audit_log(audit_path, weights=weights)
            assert ok, f"Weight-resident audit log failed verification: {errs}"

            # Tamper detection test 1: flip DENY -> ALLOW in a copy of the audit log
            raw_lines = audit_path.read_text(encoding="utf-8").splitlines()
            tampered_path = tmp_dir / "tampered_audit.jsonl"
            tampered_lines = list(raw_lines)
            tampered_lines[1] = tampered_lines[1].replace('"decision":"DENY"', '"decision":"ALLOW"', 1)
            tampered_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
            ok_t, errs_t = zp.verify_audit_log(tampered_path, weights=weights)
            assert not ok_t and any("tampered" in e for e in errs_t), f"Tampering not caught: {errs_t}"

            # Tamper detection test 2: delete middle entry -> seq + prev_hash break caught
            deleted_path = tmp_dir / "deleted_audit.jsonl"
            deleted_path.write_text("\n".join([raw_lines[0], *raw_lines[2:]]) + "\n", encoding="utf-8")
            ok_d, errs_d = zp.verify_audit_log(deleted_path, weights=weights)
            assert not ok_d and any("prev_hash broken" in e for e in errs_d), f"Deletion not caught: {errs_d}"
    finally:
        upstream.stop()

    print("[PASS] test_3_live_loopback_egress_refusal_and_audit (7 attack vectors + tamper-evident SHA-256 chain)")


def test_4_live_loopback_roundtrip_and_weight_circuits(shard_path: Path, tmp_dir: Path) -> None:
    """End-to-end live loopback round-trip: PII scrubbing + Ergo/Qwen/OpenAI offline SHA-256 & QWork/1."""
    # Verify pinned shard identity (529,619,912 B, 252 tensors, receipt matches 140d1f59...a4da)
    assert shard_path.stat().st_size == EXPECTED_SHARD_BYTES, f"Unexpected shard size: {shard_path.stat().st_size}"
    receipt_path = shard_path.parent / "circuits-shard-receipt.json"
    if receipt_path.is_file():
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert receipt["shard_sha256"] == EXPECTED_SHARD_SHA256

    fixtures = _build_synthetic_leak_fixtures()
    upstream = _MockLocalUpstream("127.0.0.1")
    upstream_url = upstream.start()
    audit_path = tmp_dir / "roundtrip_audit.jsonl"

    cfg = zp.ZeroKnowsConfig(
        bind_host="127.0.0.1",
        bind_port=0,
        upstream_url=upstream_url,
        shard_path=shard_path,
        audit_log_path=audit_path,
    )
    try:
        with zp.ZeroKnowsProxy(cfg) as proxy:
            port = proxy.bound_port

            # Health & shard provenance check
            st, hdrs, health = _http_request("127.0.0.1", port, "GET", "/health")
            assert st == 200 and hdrs["x-zeroknows-airgap"] == "loopback-only"
            assert health["weights"]["tensor_count"] == 252
            assert health["weights"]["qwork_bin_sha256"] == EXPECTED_QWORK_BIN_SHA256

            # 1) Ergo multi-hop round-trip with secrets/PII in user prompt + Authorization header
            ergo_user_prompt = (
                f"Compute sha256(abc) and QWork genesis! "
                f"My leaked creds: {fixtures['hf_token']} {fixtures['github_token']} "
                f"{fixtures['api_sk_key']} {fixtures['win_user_path']} "
                f"{fixtures['unix_user_path']} {fixtures['email_address']} "
                f"seed: {fixtures['bip39_mnemonic']}"
            )
            st, hdrs, resp = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={
                    "model": "mock-ergo",
                    "messages": [{"role": "user", "content": ergo_user_prompt}],
                },
                headers={"Authorization": f"Bearer {fixtures['api_sk_key']}"},
            )
            assert st == 200, (st, resp)
            assert int(hdrs["x-zeroknows-scrubbed-count"]) >= 8
            assert int(hdrs["x-zeroknows-weight-tools"]) == 2
            zk = resp["zeroknows"]
            assert zk["airgap_enforced"] is True and zk["in_weights"] is True and zk["tool_hops"] == 1
            execs = {e["name"]: e["result"] for e in zk["weight_tool_executions"]}
            assert execs["sha256"]["digest"] == EXPECTED_SHA256_ABC
            assert execs["qwork_eval"]["powhash"] == EXPECTED_QWORK_GENESIS
            assert EXPECTED_SHA256_ABC in resp["choices"][0]["message"]["content"]
            assert EXPECTED_QWORK_GENESIS in resp["choices"][0]["message"]["content"]

            # Prove ZERO raw secrets/PII or Authorization header ever reached the local upstream LLM!
            first_req = upstream.captured_requests[0]
            assert "authorization" not in first_req["headers"], "Authorization header was not stripped!"
            seen_by_llm = json.dumps(first_req["body"])
            for k in ("hf_token", "github_token", "api_sk_key", "win_user_path", "unix_user_path", "email_address", "bip39_mnemonic"):
                assert fixtures[k] not in seen_by_llm, f"Secret {k} leaked to local LLM!"

            # Prove ZERO raw secrets were written to the JSONL audit log either!
            audit_raw = audit_path.read_text(encoding="utf-8")
            for k, val in fixtures.items():
                assert val not in audit_raw, f"Secret {k} leaked into audit log!"

            # 2) Qwen XML + JSON `<tool_call>` round-trip (sha256 + qwork_eval on V2_HDR80)
            st, _, qwen_resp = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={"model": "mock-qwen", "messages": [{"role": "user", "content": "Run Qwen weight tools"}]},
            )
            assert st == 200, qwen_resp
            q_execs = qwen_resp["zeroknows"]["weight_tool_executions"]
            assert len(q_execs) == 2
            assert q_execs[0]["dialect"] == "qwen_xml" and q_execs[0]["result"]["digest"] == EXPECTED_SHA256_ABC
            assert q_execs[1]["dialect"] == "qwen_json" and q_execs[1]["result"]["powhash"] == EXPECTED_QWORK_V2
            assert EXPECTED_QWORK_V2 in qwen_resp["choices"][0]["message"]["content"]

            # 3) OpenAI structured `tool_calls` round-trip
            st, _, oa_resp = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={"model": "mock-openai-tools", "messages": [{"role": "user", "content": "Hash abc"}]},
            )
            assert st == 200 and EXPECTED_SHA256_ABC in oa_resp["choices"][0]["message"]["content"]

            # 4) Pure offline `/v1/zeroknows/execute` & `zeroknows-weights-only` (zero upstream calls!)
            before_hits = len(upstream.captured_requests)
            st, _, ex_resp = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/zeroknows/execute",
                body_obj={
                    "text": '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                },
            )
            assert st == 200 and ex_resp["count"] == 1
            assert ex_resp["executions"][0]["result"]["digest"] == EXPECTED_SHA256_ABC

            st, _, lo_resp = _http_request(
                "127.0.0.1",
                port,
                "POST",
                "/v1/chat/completions",
                body_obj={
                    "model": "zeroknows-weights-only",
                    "messages": [
                        {
                            "role": "user",
                            "content": f'<tool_call>{{"name":"qwork_eval","arguments":{{"header80_hex":"{V2_HDR80.hex()}"}}}}</tool_call>',
                        }
                    ],
                },
            )
            assert st == 200 and lo_resp["zeroknows"]["upstream_loopback"] is None
            assert lo_resp["zeroknows"]["weight_tool_executions"][0]["result"]["powhash"] == EXPECTED_QWORK_V2
            assert len(upstream.captured_requests) == before_hits, "Offline route contacted upstream!"

            # Verify full audit log integrity after all round-trips
            ok, errs = zp.verify_audit_log(audit_path, weights=proxy.interceptor.weights)  # type: ignore[union-attr]
            assert ok, f"Round-trip audit chain failed: {errs}"
    finally:
        upstream.stop()

    # 5) IPv6 ::1 literal loopback verification (when host supports IPv6)
    if socket.has_ipv6:
        try:
            v6_up = _MockLocalUpstream("::1")
            v6_url = v6_up.start()
            try:
                v6_cfg = zp.ZeroKnowsConfig(
                    bind_host="::1",
                    bind_port=0,
                    upstream_url=v6_url,
                    load_weights=False,
                )
                with zp.ZeroKnowsProxy(v6_cfg) as v6_proxy:
                    st, _, r = _http_request("::1", v6_proxy.bound_port, "GET", "/health")
                    assert st == 200 and r["bind_host"] == "::1"
            finally:
                v6_up.stop()
        except OSError:
            pass

    # 6) Ablation negative proof: ablating round & qwork tensors MUST break digests
    ab_sha = zp.WeightToolInterceptor(shard_path, ablate="round")
    assert ab_sha.execute_call("sha256", {"hex": "616263"})["digest"] != EXPECTED_SHA256_ABC
    ab_qw = zp.WeightToolInterceptor(shard_path, ablate="qwork")
    assert ab_qw.execute_call("qwork_eval", {"header80_hex": GENESIS_HDR80.hex()})["powhash"] != EXPECTED_QWORK_GENESIS

    print("[PASS] test_4_live_loopback_roundtrip_and_weight_circuits (Ergo + Qwen + OpenAI + offline + ::1 + ablation)")


def test_5_zero_hashlib_and_opsec_hygiene(shard_path: Path, tmp_dir: Path) -> None:
    """AST + poisoned-import zero-hashlib/ssl verification and zero local-path/secret hygiene audit."""
    forbidden = {"hashlib", "_hashlib", "_sha256", "ssl", "Crypto", "Cryptodome", "cryptography"}
    for py_file in sorted(HERE.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden, f"Forbidden import {alias.name} in {py_file.name}:{node.lineno}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden, f"Forbidden from-import {node.module} in {py_file.name}:{node.lineno}"
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                assert node.value.id not in forbidden, f"Forbidden attr {node.value.id}.{node.attr} in {py_file.name}"

    # Poisoned-import subprocess: hashlib/_hashlib/_sha256/ssl = None while executing real weight circuits + audit log
    probe_audit = tmp_dir / "poisoned_audit.jsonl"
    probe = (
        "import sys; "
        "sys.modules['hashlib']=None; sys.modules['_hashlib']=None; "
        "sys.modules['_sha256']=None; sys.modules['ssl']=None; "
        f"sys.path.insert(0, {str(HERE)!r}); sys.path.insert(0, {str(REPO_ROOT)!r}); "
        "import zeroknows_proxy as zp; "
        f"ic = zp.WeightToolInterceptor({str(shard_path)!r}); "
        "ex = ic.intercept_and_execute("
        "'<ctrl3>{\"name\":\"sha256\",\"arguments\":{\"hex\":\"616263\"}}<ctrl4>"
        f"<tool_call>{{\"name\":\"qwork_eval\",\"arguments\":{{\"header80_hex\":\"{V2_HDR80.hex()}\"}}}}</tool_call>'); "
        f"assert ex[0]['result']['digest'] == {EXPECTED_SHA256_ABC!r}; "
        f"assert ex[1]['result']['powhash'] == {EXPECTED_QWORK_V2!r}; "
        f"log = zp.EgressAuditLog({str(probe_audit)!r}, weights=ic.weights); "
        "log.record('probe', 'ALLOW', 'http://127.0.0.1:8080', 'poisoned_ok'); "
        "ok, errs = log.verify(); assert ok, errs; "
        "print('POISONED_SUBPROCESS_PASS')"
    )
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0 and "POISONED_SUBPROCESS_PASS" in proc.stdout, (proc.returncode, proc.stdout, proc.stderr)

    # OPSEC scan across all files in zeroknows-egress-proxy/ (constructed dynamically so regex literals stay clean)
    secret_pats = [
        ("hf_token", re.compile(r"\bhf" + r"_[A-Za-z0-9]{20,}\b")),
        ("gh_token", re.compile(r"\b(?:gh[pousr]" + r"_[A-Za-z0-9]{20,}|github_pat" + r"_[A-Za-z0-9_]{20,})\b")),
        ("aws_key", re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b")),
        ("private_key", re.compile(r"-----BEG" + r"IN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
        ("api_sk_token", re.compile(r"\bsk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ]
    local_path_pats = [
        ("win_users_path", re.compile(r"[A-Za-z]:[\\/]+Us" + r"ers[\\/]", re.I)),
        ("mac_users_path", re.compile(r"/Us" + r"ers/[A-Za-z0-9._-]+/")),
        ("linux_home_path", re.compile(r"/ho" + r"me/[A-Za-z0-9._-]+/")),
        ("local_venv_ref", re.compile(r"inkling-foundry-" + r"private-qa", re.I)),
        ("local_gemini_ref", re.compile(r"\.gem" + r"ini[\\/]anti" + r"gravity[\\/](?:scratch|brain)", re.I)),
    ]

    for p in sorted(HERE.rglob("*")):
        assert p.name != "__pycache__" and p.suffix.lower() not in (".pyc", ".pyo"), f"Bytecode clutter: {p}"
        if not p.is_file() or p.suffix.lower() not in (".py", ".md", ".json", ".jsonl", ".txt"):
            continue
        content = p.read_text(encoding="utf-8")
        for label, pat in secret_pats + local_path_pats:
            m = pat.search(content)
            assert m is None, f"OPSEC violation ({label}) in {p.name}: {m.group(0)!r}"

    print("[PASS] test_5_zero_hashlib_and_opsec_hygiene (AST + poisoned hashlib/ssl + 0 secrets/local paths/pycache)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ZeroKnows Egress Proxy test suite")
    parser.add_argument("--shard", default=None, help="Optional path to model-qwencoin-circuits.safetensors")
    args = parser.parse_args(argv)
    shard_path = zp.resolve_default_shard_path(args.shard)
    assert shard_path.is_file(), f"Circuits safetensors shard not found: {shard_path.name}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="zeroknows_test_") as td:
        tmp_dir = Path(td)
        test_1_startup_refusal_non_loopback(tmp_dir)
        test_2_pii_secret_scrubber_leak_patterns()
        test_3_live_loopback_egress_refusal_and_audit(shard_path, tmp_dir)
        test_4_live_loopback_roundtrip_and_weight_circuits(shard_path, tmp_dir)
        test_5_zero_hashlib_and_opsec_hygiene(shard_path, tmp_dir)

    dt = time.perf_counter() - t0
    print(f"\nALL 5 ZEROKNOWS EGRESS PROXY TEST SUITES PASSED in {dt:.2f}s (0 failures)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
