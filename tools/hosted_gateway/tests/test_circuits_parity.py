#!/usr/bin/env python3
"""End-to-end parity & security tests for Approach B:
Unified Local + Hosted Verifiable Circuits Contract, BIP-340 Proof Envelopes,
GET /v1/circuits, POST /v1/circuits/execute, POST /v1/circuits/verify, and
OpenAI tools / tool_choice forwarding + automatic qwc_* fulfillment (streaming & non-streaming)
across HostedGatewayApp, GgufCircuitProxy, and QwencoinSupervisor (`uvx qwencoin run`).

Zero disturbance to live ports; all servers bind to ephemeral localhost port 0.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner.circuit_proxy import GgufCircuitProxy  # noqa: E402
from qwencoin_runner.hardware import HardwareProfile  # noqa: E402
from qwencoin_runner.supervisor import QwencoinSupervisor  # noqa: E402
from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.circuits import (  # noqa: E402
    CIRCUIT_SPECS,
    PROOF_ENVELOPE_SCHEMA,
    build_attestation_digest,
    canonical_sha256,
    schnorr_sign_deterministic,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import (  # noqa: E402
    derive_pubkey_hex,
    generate_seckey_hex,
    schnorr_verify,
)
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402

NIST_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
VALID_BECH32_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def http_req(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


def solve_hosted_pow(port: int) -> dict[str, str]:
    st, _, raw = http_req(port, "GET", "/v1/pow-challenge")
    assert st == 200
    ch = json.loads(raw)
    stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
    return {"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"}


def parse_sse_events(raw: bytes) -> tuple[list[dict[str, Any]], bool]:
    chunks: list[dict[str, Any]] = []
    saw_done = False
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("data:"):
            continue
        payload = s[5:].strip()
        if payload == "[DONE]":
            saw_done = True
            continue
        chunks.append(json.loads(payload))
    return chunks, saw_done


def _make_mock_local_upstream(seen_requests: list[dict[str, Any]]) -> ThreadingHTTPServer:
    """Mock OpenAI upstream supporting multi-hop qwc_* tool calls, Qwen XML/Ergo/Inkling tags, and user tools."""

    class _MockLLM(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                self._send_json(200, {"object": "list", "data": [{"id": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"}]})
            elif self.path == "/slots":
                self._send_json(200, [{"id": 0, "n_ctx": 65536, "speculative": True, "is_processing": False}])
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(clen).decode("utf-8")) if clen else {}
            seen_requests.append(body)
            msgs = body.get("messages") or []
            last = msgs[-1] if msgs else {}
            role = str(last.get("role") or "")
            content = str(last.get("content") or "")

            # Hop 2: synthesize final answer from verified tool response
            if role == "tool":
                env = json.loads(content)
                res = env.get("result") or {}
                ans = f"Verified {env['circuit_id']} digest={res.get('digest') or res.get('pcr_next') or res.get('valid')} result_hash={env['result_hash'][:12]}"
                self._send_json(
                    200,
                    {
                        "id": "mock-local-2",
                        "object": "chat.completion",
                        "created": 1700000001,
                        "model": body.get("model") or "local",
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": ans}}],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 12, "total_tokens": 32},
                    },
                )
                return

            if "<tool_response " in content:
                self._send_json(
                    200,
                    {
                        "id": "mock-local-tag-2",
                        "object": "chat.completion",
                        "created": 1700000002,
                        "model": body.get("model") or "local",
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": f"Tag verified ok: {NIST_SHA256_ABC[:16]}"}}],
                        "usage": {"prompt_tokens": 18, "completion_tokens": 8, "total_tokens": 26},
                    },
                )
                return

            # Hop 1 scenarios driven by prompt
            if "openai_sha256" in content:
                self._send_json(
                    200,
                    {
                        "id": "mock-local-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": body.get("model") or "local",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {
                                    "role": "assistant",
                                    "content": None,
                                    "tool_calls": [
                                        {
                                            "id": "call_sha_1",
                                            "type": "function",
                                            "function": {
                                                "name": "qwc_sha256",
                                                "arguments": json.dumps({"text": "abc"}),
                                            },
                                        }
                                    ],
                                },
                            }
                        ],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 8, "total_tokens": 18},
                    },
                )
                return

            if "xml_sha256" in content:
                self._send_json(
                    200,
                    {
                        "id": "mock-xml-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": body.get("model") or "local",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": "<tool_call><function=qwc_sha256><parameter=text>abc</parameter></function></tool_call>",
                                },
                            }
                        ],
                    },
                )
                return

            if "ergo_hash160" in content:
                self._send_json(
                    200,
                    {
                        "id": "mock-ergo-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": body.get("model") or "local",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": '<ctrl3>{"name":"qwc_hash160","arguments":{"text":"abc"}}<ctrl4>',
                                },
                            }
                        ],
                    },
                )
                return

            if "user_weather" in content:
                self._send_json(
                    200,
                    {
                        "id": "mock-weather-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": body.get("model") or "local",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {
                                    "role": "assistant",
                                    "content": None,
                                    "tool_calls": [
                                        {
                                            "id": "call_weather_1",
                                            "type": "function",
                                            "function": {
                                                "name": "get_weather",
                                                "arguments": '{"city":"Tokyo"}',
                                            },
                                        }
                                    ],
                                },
                            }
                        ],
                    },
                )
                return

            self._send_json(
                200,
                {
                    "id": "mock-plain-1",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": body.get("model") or "local",
                    "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "plain reply"}}],
                },
            )

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockLLM)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        # 1. Start HostedGatewayApp with mock WS worker + distinct attestation key
        hosted_sec = generate_seckey_hex()
        local_sec = generate_seckey_hex()
        test_bearer = "circuits-parity-bearer"

        srv_gw, app_gw = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "gw_circuits.db",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=test_bearer,
            allow_unauthenticated_workers=False,
            circuit_attest_key=hosted_sec,
        )
        gw_port = srv_gw.server_address[1]
        threading.Thread(target=srv_gw.serve_forever, daemon=True).start()

        seen_ws_jobs: list[dict[str, Any]] = []

        def mock_ws_worker_infer(job_msg: dict[str, Any]):
            seen_ws_jobs.append(job_msg)
            msgs = job_msg.get("messages") or []
            last = msgs[-1] if msgs else {}
            role = str(last.get("role") or "")
            content = str(last.get("content") or "")

            if role == "tool":
                env = json.loads(content)
                res = env.get("result") or {}
                yield {"type": "delta", "content": f"Verified {env['circuit_id']} "}
                yield {"type": "delta", "content": f"digest={res.get('digest') or res.get('pcr_next')} "}
                yield {"type": "delta", "content": f"result_hash={env['result_hash'][:12]}"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 22, "completion_tokens": 11, "total_tokens": 33}}
                return

            if "<tool_response " in content:
                yield {"type": "delta", "content": "PCR chain verified from XML!"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 20, "completion_tokens": 6, "total_tokens": 26}}
                return

            if "openai_sha256" in content:
                # Stream OpenAI tool_calls_delta fragments just like real llama-server / OpenAI
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "id": "call_qwc_sha", "type": "function", "function": {"name": "qwc_sha256", "arguments": '{"te'}}],
                }
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "function": {"arguments": 'xt":"abc"}'}}],
                }
                yield {"type": "done", "finish_reason": "tool_calls", "usage": {"prompt_tokens": 15, "completion_tokens": 9, "total_tokens": 24}}
                return

            if "xml_pcr_stream" in content:
                # Split <tool_call> tag across deltas to stress streaming tag buffering!
                yield {"type": "delta", "content": "<tool_"}
                yield {"type": "delta", "content": "call><function=qwc_pcr_extend><parameter=measurement>step-1</parameter></function></tool_call>"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 16, "completion_tokens": 10, "total_tokens": 26}}
                return

            if "user_weather" in content:
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "id": "call_w_1", "type": "function", "function": {"name": "get_weather", "arguments": '{"city":"NYC"}'}}],
                }
                yield {"type": "done", "finish_reason": "tool_calls", "usage": {"prompt_tokens": 12, "completion_tokens": 7, "total_tokens": 19}}
                return

            yield {"type": "delta", "content": "Plain response 1 < 2 ok"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{gw_port}/v1/workers/connect",
            worker_id="circuits-test-worker-1",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
            infer_fn=mock_ws_worker_infer,
            max_concurrent=4,
            auth_token=test_bearer,
        )
        threading.Thread(target=worker.run_once, daemon=True).start()
        deadline = time.monotonic() + 5.0
        while app_gw.pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app_gw.pool.stats()["ws_workers"] == 1

        # 2. Start local mock upstream + GgufCircuitProxy + QwencoinSupervisor
        seen_local_reqs: list[dict[str, Any]] = []
        mock_llm = _make_mock_local_upstream(seen_local_reqs)
        llm_port = mock_llm.server_address[1]

        local_proxy = GgufCircuitProxy(
            upstream_url=f"http://127.0.0.1:{llm_port}",
            host="127.0.0.1",
            port=0,
            allow_live_reads=False,
            attestation_seckey_hex=local_sec,
        )
        local_proxy.start(background=True)
        proxy_port = local_proxy.port

        sup = QwencoinSupervisor(
            host="127.0.0.1",
            port=0,
            upstream_url=f"http://127.0.0.1:{llm_port}",
            ephemeral_test_key=True,
            hw_override=HardwareProfile(
                os_name="darwin",
                arch="arm64",
                cpu_count=12,
                total_ram_gib=24.0,
                unified_memory=True,
                vram_gib=18.0,
                gpu_name="Apple Silicon",
                free_disk_gib=80.0,
                cache_dir=td,
            ),
            db_path=Path(td) / "sup.db",
        )
        sup.start(background=True)
        sup_port = sup.port

        try:
            # ===================================================================
            # TEST 1: GET /v1/circuits OpenAI Tool Schema Parity (Hosted vs Proxy vs Supervisor)
            # ===================================================================
            st_g, _, raw_g = http_req(gw_port, "GET", "/v1/circuits")
            st_p, _, raw_p = http_req(proxy_port, "GET", "/v1/circuits")
            st_s, _, raw_s = http_req(sup_port, "GET", "/v1/circuits")
            assert st_g == 200 and st_p == 200 and st_s == 200
            cat_g, cat_p, cat_s = json.loads(raw_g), json.loads(raw_p), json.loads(raw_s)
            assert cat_g["count"] == len(CIRCUIT_SPECS) == cat_p["count"] == cat_s["count"]
            assert cat_g["tools"] == cat_p["tools"] == cat_s["tools"], "OpenAI tools schema drift between hosted, proxy, and supervisor!"
            assert cat_g["attestation_pubkey"] == derive_pubkey_hex(hosted_sec)
            assert cat_p["attestation_pubkey"] == derive_pubkey_hex(local_sec)
            assert cat_g["execution_mode"] == "hosted_gateway"
            assert cat_p["execution_mode"] == "local_circuit_proxy"
            for tool in cat_g["tools"]:
                assert tool["type"] == "function"
                assert tool["function"]["name"].startswith("qwc_")
                assert tool["function"]["parameters"]["type"] == "object"
            print("PASS 1: GET /v1/circuits OpenAI JSON schema parity across hosted, circuit_proxy, and supervisor verified")

            # ===================================================================
            # TEST 2: All 10 Circuits Bit-Exact Envelope Parity + Cross-Runtime Stateless Verification
            # ===================================================================
            pow_stamp = solve_pow_stamp("parity-test-chal", 8)
            test_vectors: list[tuple[str, dict[str, Any]]] = [
                ("qwc_sha256", {"text": "abc"}),
                ("qwc_double_sha256", {"text": "qwencoin"}),
                ("qwc_merkle_step", {"left": "00" * 32, "right": "11" * 32}),
                ("qwc_ripemd160", {"text": "abc"}),
                ("qwc_hash160", {"text": "abc"}),
                ("qwc_verify_bech32", {"address": VALID_BECH32_ADDR}),
                ("qwc_qwork_eval", {"bits": "1e046f1b", "text": "block-header"}),
                ("qwc_qwork_eval", {"challenge": pow_stamp["challenge"], "nonce": pow_stamp["nonce"], "bits": "8"}),
                ("qwc_leanify_check", {"verdict_line": "derived[h=deadbeef,pure=true]: 2 + 2 = 4"}),
                ("qwc_leanify_check", {"fragment": "check", "term": "Nat.add_comm"}),
                ("qwc_pcr_extend", {"measurement": "checkpoint-0"}),
                ("qwc_rails_catalog", {"cell": "h3_v1"}),
            ]
            for cid, cargs in test_vectors:
                stg, hdrg, rawg = http_req(gw_port, "POST", "/v1/circuits/execute", {"circuit_id": cid, "arguments": cargs})
                stp, hdrp, rawp = http_req(proxy_port, "POST", "/v1/circuits/execute", {"circuit_id": cid, "arguments": cargs})
                assert stg == 200 and stp == 200, f"failed {cid}: {stg}/{stp}"
                env_g, env_p = json.loads(rawg), json.loads(rawp)

                for env in (env_g, env_p):
                    for req_k in ("circuit_id", "args_hash", "result", "result_hash", "verified", "attestation_sig", "runtime_ms"):
                        assert req_k in env, f"missing {req_k} in {cid}"
                    assert env["schema"] == PROOF_ENVELOPE_SCHEMA
                    assert env["circuit_id"] == cid
                    assert env["verified"] is True

                # Bit-exact parity between hosted and local!
                assert env_g["args_hash"] == env_p["args_hash"]
                assert env_g["result"] == env_p["result"]
                assert env_g["result_hash"] == env_p["result_hash"]
                assert env_g["attestation_digest"] == env_p["attestation_digest"]
                assert hdrg["x-qwencoin-circuit-result-hash"] == env_g["result_hash"]
                assert hdrp["x-qwencoin-circuit-result-hash"] == env_p["result_hash"]

                # Independent reference BIP-340 check via worker_auth.schnorr_verify
                dig = build_attestation_digest(cid, env_g["args_hash"], env_g["result_hash"], True)
                assert schnorr_verify(bytes.fromhex(env_g["attestation_pubkey"]), bytes.fromhex(env_g["attestation_sig"]), dig)
                assert schnorr_verify(bytes.fromhex(env_p["attestation_pubkey"]), bytes.fromhex(env_p["attestation_sig"]), dig)

                # Cross-verify: HOSTED proof verified on LOCAL proxy, LOCAL proof verified on HOSTED gateway!
                sv1, _, rv1 = http_req(proxy_port, "POST", "/v1/circuits/verify", {"envelope": env_g, "expected_pubkey": cat_g["attestation_pubkey"]})
                sv2, _, rv2 = http_req(gw_port, "POST", "/v1/circuits/verify", {"envelope": env_p, "expected_pubkey": cat_p["attestation_pubkey"]})
                assert sv1 == 200 and sv2 == 200
                rep1, rep2 = json.loads(rv1), json.loads(rv2)
                assert rep1["valid"] is True and rep1["checks"]["deterministic_reexecution"] is True and rep1["checks"]["signature_valid"] is True
                assert rep2["valid"] is True and rep2["checks"]["deterministic_reexecution"] is True and rep2["checks"]["signature_valid"] is True

            # Verify known NIST SHA-256 vector & micro-PoW check
            _, _, r_sha = http_req(gw_port, "POST", "/v1/circuits/execute", {"circuit_id": "qwc_sha256", "arguments": {"text": "abc"}})
            sha_env = json.loads(r_sha)
            assert sha_env["result"]["digest"] == NIST_SHA256_ABC
            print("PASS 2: All 10 circuits bit-exact envelope parity + BIP-340 + cross-runtime /v1/circuits/verify verified")

            # ===================================================================
            # TEST 3: Adversarial Tamper, Forgery & Write-Tool Blocking
            # ===================================================================
            # 3a. Tampered result
            bad_res = json.loads(json.dumps(sha_env))
            bad_res["result"]["digest"] = "00" * 32
            _, _, r_bad1 = http_req(gw_port, "POST", "/v1/circuits/verify", bad_res)
            j_bad1 = json.loads(r_bad1)
            assert j_bad1["valid"] is False and j_bad1["checks"]["result_hash_matches"] is False

            # 3b. Tampered signature
            bad_sig = json.loads(json.dumps(sha_env))
            bad_sig["attestation_sig"] = ("ff" if bad_sig["attestation_sig"][:2] != "ff" else "00") + bad_sig["attestation_sig"][2:]
            _, _, r_bad2 = http_req(proxy_port, "POST", "/v1/circuits/verify", bad_sig)
            j_bad2 = json.loads(r_bad2)
            assert j_bad2["valid"] is False and j_bad2["checks"]["signature_valid"] is False

            # 3c. Forged-but-validly-signed fake SHA-256 result -> caught by deterministic re-execution!
            attacker_sec = generate_seckey_hex()
            attacker_pub = derive_pubkey_hex(attacker_sec)
            fake_result = {"ok": True, "digest": "deadbeef" * 8, "bytes": 3}
            fake_res_hash = canonical_sha256(fake_result)
            fake_args_hash = canonical_sha256({"text": "abc"})
            fake_dig = build_attestation_digest("qwc_sha256", fake_args_hash, fake_res_hash, True)
            fake_sig = schnorr_sign_deterministic(bytes.fromhex(attacker_sec), fake_dig).hex()
            forged_env = {
                "schema": PROOF_ENVELOPE_SCHEMA,
                "circuit_id": "qwc_sha256",
                "args": {"text": "abc"},
                "args_hash": fake_args_hash,
                "result": fake_result,
                "result_hash": fake_res_hash,
                "verified": True,
                "attestation_pubkey": attacker_pub,
                "attestation_digest": fake_dig.hex(),
                "attestation_sig": fake_sig,
                "runtime_ms": 0.1,
            }
            _, _, r_forg = http_req(gw_port, "POST", "/v1/circuits/verify", forged_env)
            j_forg = json.loads(r_forg)
            assert j_forg["checks"]["signature_valid"] is True
            assert j_forg["checks"]["deterministic_reexecution"] is False
            assert j_forg["valid"] is False and "deterministic_reexecution_mismatch" in j_forg["errors"]

            # 3d. Write-tool blocked (403) on both hosted & local
            for p_target in (gw_port, proxy_port):
                stw, _, raww = http_req(p_target, "POST", "/v1/circuits/execute", {"circuit_id": "wallet_send", "arguments": {"to": "bc1q...", "sats": 100}})
                assert stw == 403
                jw = json.loads(raww)
                assert jw["ok"] is False and jw["verified"] is False and jw["result"]["blocked"] is True
            print("PASS 3: Tamper rejection, forged-result re-execution catch, and write-tool 403 block verified")

            # ===================================================================
            # TEST 4: Hosted /v1/chat/completions OpenAI tools + tool_choice + qwc_* (Non-Stream & SSE)
            # ===================================================================
            qwc_tools = cat_g["tools"]
            seen_ws_jobs.clear()
            st_ns, hdr_ns, raw_ns = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "run openai_sha256"}],
                    "tools": qwc_tools,
                    "tool_choice": {"type": "function", "function": {"name": "qwc_sha256"}},
                    "stream": False,
                },
                headers=solve_hosted_pow(gw_port),
            )
            assert st_ns == 200, f"hosted non-stream failed: {st_ns} {raw_ns}"
            j_ns = json.loads(raw_ns)
            assert NIST_SHA256_ABC in j_ns["choices"][0]["message"]["content"]
            assert len(seen_ws_jobs) == 2
            assert seen_ws_jobs[0]["tool_choice"] == {"type": "function", "function": {"name": "qwc_sha256"}}
            assert seen_ws_jobs[1]["tool_choice"] == "auto", "forced tool_choice must relax to auto on hop 2"
            assert seen_ws_jobs[1]["messages"][-1]["role"] == "tool"
            xc = j_ns["x_qwencoin_circuits"]
            assert xc["hops"] == 2 and xc["tools_executed"] == 1 and xc["verified_count"] == 1
            assert hdr_ns["x-qwencoin-circuit-hops"] == "2" and hdr_ns["x-qwencoin-tools-executed"] == "1"
            # Cross-verify hosted chat proof envelope on LOCAL proxy!
            _, _, r_cv = http_req(proxy_port, "POST", "/v1/circuits/verify", xc["proofs"][0])
            assert json.loads(r_cv)["valid"] is True

            # 4b. Hosted SSE streaming with OpenAI tool_calls_delta fulfillment
            st_sse, _, raw_sse = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "run openai_sha256"}],
                    "tools": qwc_tools,
                    "tool_choice": "required",
                    "stream": True,
                },
                headers=solve_hosted_pow(gw_port),
            )
            assert st_sse == 200
            sse_chunks, saw_done = parse_sse_events(raw_sse)
            assert saw_done is True
            proof_chunks = [c["x_qwencoin_circuit_proof"] for c in sse_chunks if "x_qwencoin_circuit_proof" in c]
            assert len(proof_chunks) == 1 and proof_chunks[0]["result"]["digest"] == NIST_SHA256_ABC
            streamed_text = "".join(
                str(((c.get("choices") or [{}])[0].get("delta") or {}).get("content") or "")
                for c in sse_chunks
            )
            assert NIST_SHA256_ABC in streamed_text
            assert "x_qwencoin_circuits" in sse_chunks[-1]
            _, _, r_cv2 = http_req(proxy_port, "POST", "/v1/circuits/verify", proof_chunks[0])
            assert json.loads(r_cv2)["valid"] is True

            # 4c. Hosted SSE streaming with split Qwen XML `<tool_call>` tag (zero raw tag leakage!)
            st_xml, _, raw_xml = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "run xml_pcr_stream"}],
                    "stream": True,
                },
                headers=solve_hosted_pow(gw_port),
            )
            assert st_xml == 200
            xml_chunks, xml_done = parse_sse_events(raw_xml)
            assert xml_done is True
            xml_text = "".join(
                str(((c.get("choices") or [{}])[0].get("delta") or {}).get("content") or "")
                for c in xml_chunks
            )
            assert "<tool_call" not in xml_text and "PCR chain verified from XML!" in xml_text
            xml_proofs = [c["x_qwencoin_circuit_proof"] for c in xml_chunks if "x_qwencoin_circuit_proof" in c]
            assert len(xml_proofs) == 1 and xml_proofs[0]["circuit_id"] == "qwc_pcr_extend"
            expected_pcr = hashlib.sha256(bytes(32) + hashlib.sha256(b"step-1").digest()).hexdigest()
            assert xml_proofs[0]["result"]["pcr_next"] == expected_pcr

            # 4d. User-defined non-circuit tool (`get_weather`) preserved untouched (non-stream + SSE)
            weather_tool = [
                {
                    "type": "function",
                    "function": {"name": "get_weather", "description": "Weather", "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}},
                }
            ]
            st_u1, _, raw_u1 = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "user_weather"}], "tools": weather_tool, "stream": False},
                headers=solve_hosted_pow(gw_port),
            )
            assert st_u1 == 200
            ju1 = json.loads(raw_u1)
            assert ju1["choices"][0]["finish_reason"] == "tool_calls"
            assert ju1["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "get_weather"

            st_u2, _, raw_u2 = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "user_weather"}], "tools": weather_tool, "stream": True},
                headers=solve_hosted_pow(gw_port),
            )
            assert st_u2 == 200
            u2_chunks, u2_done = parse_sse_events(raw_u2)
            assert u2_done is True and u2_chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"
            assert any(
                (((c.get("choices") or [{}])[0].get("delta") or {}).get("tool_calls") or [{}])[0].get("function", {}).get("name") == "get_weather"
                for c in u2_chunks
                if (((c.get("choices") or [{}])[0].get("delta") or {}).get("tool_calls"))
            )

            # 4e. auto_execute_circuits=False returns raw qwc_* tool_calls directly to client
            st_opt, _, raw_opt = http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "run openai_sha256"}],
                    "tools": qwc_tools,
                    "auto_execute_circuits": False,
                    "stream": False,
                },
                headers=solve_hosted_pow(gw_port),
            )
            assert st_opt == 200
            j_opt = json.loads(raw_opt)
            assert j_opt["choices"][0]["finish_reason"] == "tool_calls"
            assert j_opt["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "qwc_sha256"
            print("PASS 4: Hosted /v1/chat/completions tools/tool_choice + qwc_* fulfillment (non-stream, SSE, XML, user tools, opt-out) verified")

            # ===================================================================
            # TEST 5: Local GgufCircuitProxy & QwencoinSupervisor ($0) Parity (Non-Stream + SSE + Multi-Dialect)
            # ===================================================================
            for label, port_local in (("circuit_proxy", proxy_port), ("supervisor", sup_port)):
                seen_local_reqs.clear()
                st_l1, hdr_l1, raw_l1 = http_req(
                    port_local,
                    "POST",
                    "/v1/chat/completions",
                    {
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "run openai_sha256"}],
                        "tools": qwc_tools,
                        "tool_choice": {"type": "function", "function": {"name": "qwc_sha256"}},
                        "stream": False,
                    },
                )
                assert st_l1 == 200, f"{label} non-stream failed: {st_l1} {raw_l1}"
                jl1 = json.loads(raw_l1)
                assert NIST_SHA256_ABC in jl1["choices"][0]["message"]["content"]
                assert seen_local_reqs[0]["tool_choice"] == {"type": "function", "function": {"name": "qwc_sha256"}}
                assert seen_local_reqs[1]["tool_choice"] == "auto"
                xlc = jl1["x_qwencoin_circuits"]
                assert xlc["hops"] == 2 and xlc["tools_executed"] == 1 and xlc["verified_count"] == 1
                # Local chat proof matches Hosted chat proof's result_hash bit-for-bit!
                assert xlc["proofs"][0]["result_hash"] == xc["proofs"][0]["result_hash"]
                assert xlc["proofs"][0]["args_hash"] == xc["proofs"][0]["args_hash"]
                # Verify local chat proof on HOSTED /v1/circuits/verify!
                _, _, r_l2h = http_req(gw_port, "POST", "/v1/circuits/verify", xlc["proofs"][0])
                assert json.loads(r_l2h)["valid"] is True

                # Local SSE streaming parity!
                st_ls, _, raw_ls = http_req(
                    port_local,
                    "POST",
                    "/v1/chat/completions",
                    {
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "run openai_sha256"}],
                        "tools": qwc_tools,
                        "stream": True,
                    },
                )
                assert st_ls == 200
                l_chunks, l_done = parse_sse_events(raw_ls)
                assert l_done is True
                l_proofs = [c["x_qwencoin_circuit_proof"] for c in l_chunks if "x_qwencoin_circuit_proof" in c]
                assert len(l_proofs) == 1 and l_proofs[0]["result"]["digest"] == NIST_SHA256_ABC

                # Local user-defined tool preservation (never hijacked!)
                st_lw, _, raw_lw = http_req(
                    port_local,
                    "POST",
                    "/v1/chat/completions",
                    {
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "user_weather"}],
                        "tools": weather_tool,
                        "stream": False,
                    },
                )
                assert st_lw == 200
                jlw = json.loads(raw_lw)
                assert jlw["choices"][0]["finish_reason"] == "tool_calls"
                assert jlw["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "get_weather"

            # Multi-dialect check (Qwen XML + Amazon Ergo) on local proxy
            for prompt_key, expected_cid in (("xml_sha256", "qwc_sha256"), ("ergo_hash160", "qwc_hash160")):
                st_d, _, raw_d = http_req(
                    proxy_port,
                    "POST",
                    "/v1/chat/completions",
                    {"model": "local", "messages": [{"role": "user", "content": prompt_key}], "stream": False},
                )
                assert st_d == 200
                jd = json.loads(raw_d)
                assert jd["x_qwencoin_circuits"]["proofs"][0]["circuit_id"] == expected_cid
                _, _, rv_d = http_req(gw_port, "POST", "/v1/circuits/verify", jd["x_qwencoin_circuits"]["proofs"][0])
                assert json.loads(rv_d)["valid"] is True

            print("PASS 5: Local circuit_proxy + QwencoinSupervisor ($0) streaming/non-streaming + multi-dialect + cross-verify parity verified")

            # ===================================================================
            # TEST 6: HostedGateway HTTP-Upstream Fallback (`http_upstreams`) tool_choice + qwc_* Parity
            # ===================================================================
            srv_http_gw, _app_http_gw = create_hosted_gateway(
                host="127.0.0.1",
                port=0,
                db_path=Path(td) / "gw_http.db",
                base_pow_bits=8,
                http_upstreams={"*": f"http://127.0.0.1:{llm_port}"},
            )
            http_gw_port = srv_http_gw.server_address[1]
            threading.Thread(target=srv_http_gw.serve_forever, daemon=True).start()
            try:
                seen_local_reqs.clear()
                st_h1, _, raw_h1 = http_req(
                    http_gw_port,
                    "POST",
                    "/v1/chat/completions",
                    {
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "run openai_sha256"}],
                        "tools": qwc_tools,
                        "tool_choice": "required",
                        "stream": True,
                    },
                    headers=solve_hosted_pow(http_gw_port),
                )
                assert st_h1 == 200, f"HTTP upstream hosted stream failed: {st_h1} {raw_h1}"
                h_chunks, h_done = parse_sse_events(raw_h1)
                assert h_done is True
                h_proofs = [c["x_qwencoin_circuit_proof"] for c in h_chunks if "x_qwencoin_circuit_proof" in c]
                assert len(h_proofs) == 1 and h_proofs[0]["result"]["digest"] == NIST_SHA256_ABC
                assert seen_local_reqs[0]["tool_choice"] == "required"
                assert seen_local_reqs[1]["tool_choice"] == "auto"
                _, _, rv_h = http_req(proxy_port, "POST", "/v1/circuits/verify", h_proofs[0])
                assert json.loads(rv_h)["valid"] is True
                print("PASS 6: HostedGateway HTTP-upstream fallback tool_choice forwarding + SSE qwc_* fulfillment verified")
            finally:
                srv_http_gw.shutdown()
                srv_http_gw.server_close()

            print("\nALL 6 CIRCUITS PARITY & VERIFIABLE PROOF ENVELOPE TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            sup.stop()
            local_proxy.stop()
            mock_llm.shutdown()
            mock_llm.server_close()
            srv_gw.shutdown()
            srv_gw.server_close()


if __name__ == "__main__":
    main()
