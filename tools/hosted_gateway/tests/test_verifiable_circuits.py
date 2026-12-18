#!/usr/bin/env python3
"""End-to-end tests for Approach A: Mid-Stream Verifiable Circuit & Rail Execution inside HostedGateway.

Verifies:
  1. Sandboxed deterministic circuits (sha256, double_sha256, merkle_step, ripemd160, hash160,
     verify_bech32_address, verify_pow, verify_math, leanify_check, rail_lookup, rail_verify,
     catalog_lookup), canonical proof_hash commitment, write-tool blocking, and strict timeouts.
  2. Mid-stream WS `/v1/stream` interception across split token deltas (Qwen XML, Ergo, Inkling):
     emits `type: "tool_proof"` mid-stream, hides raw tags, feeds verified result into Hop 2.
  3. HTTP `/v1/chat/completions` SSE & non-stream + OpenAI `tools` + `verify_rails=true/false` +
     `GET /v1/circuits` + external non-verifiable tool pass-through.
  4. Malformed, unclosed, blocked, and timed-out circuit calls handled safely without hangs/crashes.
  5. Compact verifiable proof pill UI renderer in `web_pages.py` (safe DOM, zero innerHTML, XSS-proof).

Binds strictly to ephemeral localhost port 0; zero disturbance to live services.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.circuits import (  # noqa: E402
    SandboxedCircuitExecutor,
    compute_proof_hash,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402


def http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


def get_pow_header(port: int) -> dict[str, str]:
    st, _, raw = http_req(port, "GET", "/v1/pow-challenge")
    assert st == 200
    ch = json.loads(raw)
    stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
    return {"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"}


def assert_valid_proof_schema(proof: dict, *, expected_rail: str | None = None, expected_verified: bool | None = None) -> None:
    assert proof.get("type") == "tool_proof", f"bad proof type: {proof}"
    for key in ("rail", "input", "output", "proof_hash", "verified", "elapsed_ms"):
        assert key in proof, f"missing key {key!r} in proof: {proof}"
    assert isinstance(proof["proof_hash"], str) and len(proof["proof_hash"]) == 64
    assert isinstance(proof["elapsed_ms"], (int, float)) and proof["elapsed_ms"] >= 0.0
    if expected_rail is not None:
        assert proof["rail"] == expected_rail, f"expected rail={expected_rail!r}, got {proof['rail']!r}"
    if expected_verified is not None:
        assert proof["verified"] is expected_verified, f"expected verified={expected_verified!r}, got {proof}"
    recomputed = compute_proof_hash(
        rail=proof["rail"],
        inp=proof["input"],
        output=proof["output"],
        verified=proof["verified"],
    )
    assert proof["proof_hash"] == recomputed, f"proof_hash mismatch: {proof['proof_hash']} != {recomputed}"


def test_sandboxed_executor_unit() -> None:
    def _slow_handler(_args: dict) -> dict:
        time.sleep(2.0)
        return {"ok": True, "late": True}

    ex = SandboxedCircuitExecutor(timeout_s=0.15, extra_handlers={"slow_rail": _slow_handler})

    # 1. sha256 text & hex
    p1 = ex.execute_with_proof("sha256", {"text": "qwencoin"})
    assert_valid_proof_schema(p1, expected_rail="sha256", expected_verified=True)
    assert p1["output"]["digest"] == hashlib.sha256(b"qwencoin").hexdigest()

    p1b = ex.execute_with_proof("sha256", {"hex": "deadbeef"})
    assert_valid_proof_schema(p1b, expected_rail="sha256", expected_verified=True)
    assert p1b["output"]["digest"] == hashlib.sha256(bytes.fromhex("deadbeef")).hexdigest()

    # 2. double_sha256, merkle_step, ripemd160, hash160
    p2 = ex.execute_with_proof("double_sha256", {"text": "abc"})
    assert_valid_proof_schema(p2, expected_rail="double_sha256", expected_verified=True)
    assert p2["output"]["digest"] == hashlib.sha256(hashlib.sha256(b"abc").digest()).hexdigest()

    z32 = "00" * 32
    pm = ex.execute_with_proof("merkle_step", {"left": z32, "right": z32})
    assert_valid_proof_schema(pm, expected_rail="merkle_step", expected_verified=True)
    assert pm["output"]["parent"] == hashlib.sha256(hashlib.sha256(b"\x00" * 64).digest()).hexdigest()

    ph160 = ex.execute_with_proof("hash160", {"text": "satoshi"})
    assert_valid_proof_schema(ph160, expected_rail="hash160", expected_verified=True)
    assert len(ph160["output"]["digest"]) == 40

    # 3. verify_bech32_address (valid Bech32 + invalid checksum)
    pb_ok = ex.execute_with_proof("verify_bech32_address", {"address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"})
    assert_valid_proof_schema(pb_ok, expected_rail="verify_bech32_address", expected_verified=True)
    assert pb_ok["output"]["valid"] is True and pb_ok["output"]["encoding"] == "bech32"

    pb_bad = ex.execute_with_proof("verify_bech32_address", {"address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"})
    assert_valid_proof_schema(pb_bad, expected_rail="verify_bech32_address", expected_verified=True)
    assert pb_bad["output"]["valid"] is False

    # 4. verify_pow (x402 stamp + compact bits)
    stamp = solve_pow_stamp("unit_ch", 8)
    ppow = ex.execute_with_proof("verify_pow", {"challenge": "unit_ch", "nonce": stamp["nonce"], "bits": 8})
    assert_valid_proof_schema(ppow, expected_rail="verify_pow", expected_verified=True)
    assert ppow["output"]["meets_target"] is True and ppow["output"]["leading_zero_bits"] >= 8

    pqw = ex.execute_with_proof("qwork_eval", {"bits": "207fffff", "hex": "00" * 80})
    assert_valid_proof_schema(pqw, expected_rail="verify_pow", expected_verified=True)
    assert "target_hex" in pqw["output"] and "hash_be_hex" in pqw["output"]

    # 5. verify_math (exact arithmetic + injection/DoS resistance)
    pmath = ex.execute_with_proof("verify_math", {"expression": "pow(2, 16, 65521) + gcd(462, 1071)"})
    assert_valid_proof_schema(pmath, expected_rail="verify_math", expected_verified=True)
    assert pmath["output"]["exact"] == str(pow(2, 16, 65521) + 21)

    for bad_expr in ("__import__('os').system('id')", "2 ** 999999", "1 / 0"):
        pbad = ex.execute_with_proof("verify_math", {"expression": bad_expr})
        assert_valid_proof_schema(pbad, expected_rail="verify_math", expected_verified=False)

    # 6. leanify_check + rail_lookup + rail_verify
    plean = ex.execute_with_proof("leanify_check", {"verdicts": "derived[demo.thm : True]"})
    assert_valid_proof_schema(plean, expected_rail="leanify_check", expected_verified=True)
    assert plean["output"]["backend"] == "leanify_claim_channel"

    prl = ex.execute_with_proof("rail_lookup", {"cell": "h3_v1"})
    assert_valid_proof_schema(prl, expected_rail="rail_lookup", expected_verified=True)
    assert prl["output"]["rail"]["name"] == "DustWarrant"

    prv = ex.execute_with_proof("rail_verify", {"cell": "h3_v1"}, timeout_s=10.0)
    assert_valid_proof_schema(prv, expected_rail="rail_verify", expected_verified=True)
    assert prv["output"]["returncode"] == 0

    # 7. Blocked write tools + timeout + oversized args
    for wtool in ("wallet_send", "place_order", "graph_post", "ord_inscribe"):
        pw = ex.execute_with_proof(wtool, {"sats": 1000})
        assert_valid_proof_schema(pw, expected_rail=wtool, expected_verified=False)
        assert pw["output"].get("blocked") is True

    t0 = time.monotonic()
    pt = ex.execute_with_proof("slow_rail", {})
    dt = time.monotonic() - t0
    assert_valid_proof_schema(pt, expected_rail="slow_rail", expected_verified=False)
    assert pt["error"] == "circuit_timeout" and dt < 0.6, f"timeout took {dt:.2f}s: {pt}"

    pbig = ex.execute_with_proof("sha256", {"text": "A" * 20000})
    assert_valid_proof_schema(pbig, expected_rail="sha256", expected_verified=False)
    assert pbig["error"] == "arguments_too_large"
    print("PASS 1: SandboxedCircuitExecutor (all deterministic rails, proof_hash, math sandbox, write-block, timeout, size cap) verified")


def test_gateway_e2e() -> None:
    with tempfile.TemporaryDirectory() as td:
        bearer = "circuits-e2e-bearer"
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "circuits_gw.db",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=bearer,
            allow_unauthenticated_workers=False,
            circuit_timeout_s=0.18,
            circuit_max_hops=3,
        )
        # Register a deterministic slow test rail for E2E timeout verification
        app.circuit_executor._extra_handlers["slow_test_rail"] = lambda _a: (time.sleep(1.5) or {"ok": True})
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        seen_jobs: list[dict] = []

        def mock_worker(job_msg: dict):
            seen_jobs.append(job_msg)
            msgs = job_msg.get("messages") or []
            last = msgs[-1]
            last_role = str(last.get("role") or "")
            last_content = str(last.get("content") or "")

            # Hop 2 responses: inspect verified tool_response or role=tool payload
            if last_role == "tool":
                payload = json.loads(last_content)
                yield {"type": "delta", "content": f"OpenAI tool verified={payload['verified']} exact={payload['output'].get('exact')}"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20}}
                return

            if "<tool_response" in last_content:
                m = re.search(r'<tool_response name="([^"]+)">(.*?)</tool_response>', last_content, re.S)
                assert m is not None
                tname, raw_json = m.group(1), m.group(2)
                obj = json.loads(raw_json)
                if obj.get("verified"):
                    val = obj["output"].get("digest") or obj["output"].get("exact") or obj["output"].get("valid") or "ok"
                    yield {"type": "delta", "content": f"Verified {tname}: {val}"}
                else:
                    yield {"type": "delta", "content": f"Handled {tname} failure: {obj.get('error')}"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}}
                return

            # Hop 1 scenarios keyed by prompt
            if last_content == "split_sha256":
                yield {"type": "delta", "content": "Hashing now. "}
                yield {"type": "delta", "content": "<tool"}
                yield {"type": "delta", "content": "_call><function=sha256><parameter=text>"}
                yield {"type": "delta", "content": "qwencoin</parameter></function></tool_"}
                yield {"type": "delta", "content": "call> Hallucinated trailing text that must be suppressed!"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 10, "completion_tokens": 9, "total_tokens": 19}}
            elif last_content == "ergo_bech32":
                yield {"type": "delta", "content": 'Checking address. <ctrl3>{"name":"verify_bech32_address","arguments":{"address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}}<ctrl4>'}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}
            elif last_content == "inkling_math":
                yield {"type": "delta", "content": 'Computing. <|content_invoke_tool_json|>{"name":"verify_math","args":{"expression":"(17 * 23) + 9"}}<|end_message|>'}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}
            elif last_content == "openai_tool_math":
                # Emit streamed OpenAI tool_calls_delta
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "id": "call_math_1", "type": "function", "function": {"name": "verify_math", "arguments": '{"expr'}}],
                }
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "function": {"arguments": 'ession": "7 * 6"}'}}],
                }
                yield {"type": "done", "finish_reason": "tool_calls", "usage": {"prompt_tokens": 10, "completion_tokens": 6, "total_tokens": 16}}
            elif last_content == "external_tool":
                yield {
                    "type": "tool_calls_delta",
                    "tool_calls": [{"index": 0, "id": "call_ext_1", "type": "function", "function": {"name": "get_weather", "arguments": '{"city":"Austin"}'}}],
                }
                yield {"type": "done", "finish_reason": "tool_calls", "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}
            elif last_content == "malformed_call":
                yield {"type": "delta", "content": "Trying call. <tool_call>not valid xml or json</tool_call>"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 8, "completion_tokens": 5, "total_tokens": 13}}
            elif last_content == "unclosed_call":
                yield {"type": "delta", "content": "Start <tool_call><function=sha256><parameter=text>oops"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 8, "completion_tokens": 5, "total_tokens": 13}}
            elif last_content == "timeout_call":
                yield {"type": "delta", "content": "<tool_call><function=slow_test_rail></function></tool_call>"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 8, "completion_tokens": 5, "total_tokens": 13}}
            elif last_content == "blocked_write":
                yield {"type": "delta", "content": "<tool_call><function=wallet_send><parameter=address>bc1qtest</parameter><parameter=sats>1000</parameter></function></tool_call>"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 8, "completion_tokens": 5, "total_tokens": 13}}
            else:
                yield {"type": "delta", "content": "Plain < 3 reply"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}}

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="circuits-test-worker",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
            infer_fn=mock_worker,
            max_concurrent=4,
            auth_token=bearer,
        )
        w_th = threading.Thread(target=worker.run_once, daemon=True)
        w_th.start()
        deadline = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 1

        try:
            # 2. GET /v1/circuits + /health report verifiable circuits
            st, _, raw = http_req(port, "GET", "/v1/circuits")
            assert st == 200
            c_obj = json.loads(raw)
            assert c_obj["ok"] is True and "sha256" in c_obj["rails"] and "verify_math" in c_obj["rails"]
            assert any(t["function"]["name"] in ("sha256", "qwc_sha256") for t in c_obj["tools"])
            assert any(t["function"]["name"] == "sha256" for t in c_obj.get("verifiable_tools", c_obj["tools"]))
            st_h, _, raw_h = http_req(port, "GET", "/health")
            assert st_h == 200 and json.loads(raw_h)["verifiable_circuits"]["enabled"] is True
            print("PASS 2: GET /v1/circuits and /health verifiable_circuits metadata verified")

            # 3. WS /v1/stream mid-stream split-token Qwen XML + Ergo + Inkling
            ws = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                def run_ws_chat(prompt: str, *, verify_rails=True) -> tuple[list[dict], str, list[dict]]:
                    ws.send_json({"type": "pow_challenge"})
                    ch = ws.recv_json()
                    pw = solve_pow_stamp(ch["challenge"], ch["bits"])
                    req_obj = {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": prompt}],
                        "stream": True,
                        "pow": pw,
                    }
                    if verify_rails is not None:
                        req_obj["verify_rails"] = verify_rails
                    ws.send_json(req_obj)
                    events = []
                    deltas = []
                    proofs = []
                    while True:
                        ev = ws.recv_json()
                        events.append(ev)
                        if ev["type"] == "delta":
                            deltas.append(ev["content"])
                        elif ev["type"] == "tool_proof":
                            proofs.append(ev)
                        elif ev["type"] in ("done", "error"):
                            break
                    return events, "".join(deltas), proofs

                seen_jobs.clear()
                evs, txt, proofs = run_ws_chat("split_sha256", verify_rails=True)
                types = [e["type"] for e in evs]
                assert types[0] == "meta" and "tool_proof" in types and types[-1] == "done"
                # Confirm tool_proof arrived strictly mid-stream (after Hop 1 prose, before Hop 2 prose)
                first_delta_i = types.index("delta")
                proof_i = types.index("tool_proof")
                last_delta_i = len(types) - 1 - types[::-1].index("delta")
                assert first_delta_i < proof_i < last_delta_i, f"expected mid-stream tool_proof order, got {types}"
                assert len(proofs) == 1
                expected_sha = hashlib.sha256(b"qwencoin").hexdigest()
                assert_valid_proof_schema(proofs[0], expected_rail="sha256", expected_verified=True)
                assert proofs[0]["output"]["digest"] == expected_sha
                assert "<tool_call>" not in txt and "Hallucinated" not in txt
                assert txt == f"Hashing now. Verified sha256: {expected_sha}"
                assert evs[-1]["tool_proofs"] == proofs
                # Verify verify_rails=true injected system hint & built-in tools on Hop 1
                assert "verifiable qwencoin circuits" in seen_jobs[0]["messages"][0]["content"].lower()
                assert isinstance(seen_jobs[0]["tools"], list) and len(seen_jobs[0]["tools"]) >= 10

                # Ergo & Inkling dialects via auto-detection (verify_rails omitted)
                _, txt_e, proofs_e = run_ws_chat("ergo_bech32", verify_rails=None)
                assert len(proofs_e) == 1
                assert_valid_proof_schema(proofs_e[0], expected_rail="verify_bech32_address", expected_verified=True)
                assert proofs_e[0]["output"]["valid"] is True and "<ctrl3>" not in txt_e

                _, txt_i, proofs_i = run_ws_chat("inkling_math", verify_rails=None)
                assert len(proofs_i) == 1
                assert_valid_proof_schema(proofs_i[0], expected_rail="verify_math", expected_verified=True)
                assert proofs_i[0]["output"]["exact"] == "400" and "Verified verify_math: 400" in txt_i

                # Malformed, unclosed, timed-out, and blocked calls over WS
                _, txt_m, proofs_m = run_ws_chat("malformed_call", verify_rails=True)
                assert len(proofs_m) == 1
                assert_valid_proof_schema(proofs_m[0], expected_rail="malformed", expected_verified=False)
                assert "malformed_tool_call" in txt_m

                _, txt_u, proofs_u = run_ws_chat("unclosed_call", verify_rails=True)
                assert len(proofs_u) == 1
                assert_valid_proof_schema(proofs_u[0], expected_rail="malformed", expected_verified=False)
                assert "malformed_or_unclosed_tool_call" in txt_u

                t0 = time.monotonic()
                _, txt_t, proofs_t = run_ws_chat("timeout_call", verify_rails=True)
                dt = time.monotonic() - t0
                assert len(proofs_t) == 1 and dt < 0.8
                assert_valid_proof_schema(proofs_t[0], expected_rail="slow_test_rail", expected_verified=False)
                assert proofs_t[0]["error"] == "circuit_timeout" and "circuit_timeout" in txt_t

                _, txt_b, proofs_b = run_ws_chat("blocked_write", verify_rails=True)
                assert len(proofs_b) == 1
                assert_valid_proof_schema(proofs_b[0], expected_rail="wallet_send", expected_verified=False)
                assert proofs_b[0]["output"]["blocked"] is True and "write_tool_blocked_in_gateway" in txt_b
            finally:
                ws.close()
            print("PASS 3: WS /v1/stream mid-stream proofs (split Qwen XML, Ergo, Inkling, malformed, unclosed, timeout, blocked) verified")

            # 4. HTTP /v1/chat/completions SSE (`stream: true`) emits structured `type: "tool_proof"` SSE frame
            st_sse, _, raw_sse = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "split_sha256"}],
                    "stream": True,
                    "verify_rails": True,
                },
                headers=get_pow_header(port),
            )
            assert st_sse == 200
            sse_lines = [ln[6:] for ln in raw_sse.decode("utf-8").splitlines() if ln.startswith("data: ")]
            assert sse_lines[-1] == "[DONE]"
            sse_objs = [json.loads(x) for x in sse_lines[:-1]]
            sse_proofs = [o for o in sse_objs if o.get("type") == "tool_proof"]
            assert len(sse_proofs) == 1
            assert_valid_proof_schema(sse_proofs[0], expected_rail="sha256", expected_verified=True)
            assert sse_proofs[0]["choices"] == [{"index": 0, "delta": {}, "finish_reason": None}]
            sse_text = "".join(
                str(((o.get("choices") or [{}])[0].get("delta") or {}).get("content") or "")
                for o in sse_objs
                if o.get("type") != "tool_proof"
            )
            assert expected_sha in sse_text and "<tool_call>" not in sse_text

            # 5. HTTP non-stream OpenAI native `tool_calls_delta` (verifiable) + external tool pass-through + verify_rails=false
            st_oa, hdrs_oa, raw_oa = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "openai_tool_math"}],
                    "stream": False,
                    "verify_rails": True,
                },
                headers=get_pow_header(port),
            )
            assert st_oa == 200
            oa_obj = json.loads(raw_oa)
            assert oa_obj["choices"][0]["message"]["content"] == "OpenAI tool verified=True exact=42"
            assert len(oa_obj["tool_proofs"]) == 1
            assert_valid_proof_schema(oa_obj["tool_proofs"][0], expected_rail="verify_math", expected_verified=True)
            assert hdrs_oa["x-aichat-tool-proofs"] == "1"
            assert hdrs_oa["x-aichat-verified-rails"] == "verify_math"

            # External non-verifiable OpenAI tool passes through untouched
            st_ext, _, raw_ext = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "external_tool"}],
                    "stream": False,
                    "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}}],
                },
                headers=get_pow_header(port),
            )
            assert st_ext == 200
            ext_obj = json.loads(raw_ext)
            assert ext_obj["choices"][0]["finish_reason"] == "tool_calls"
            assert ext_obj["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "get_weather"

            # Explicit verify_rails=false disables interception cleanly
            st_off, _, raw_off = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "split_sha256"}],
                    "stream": False,
                    "verify_rails": False,
                },
                headers=get_pow_header(port),
            )
            assert st_off == 200
            off_obj = json.loads(raw_off)
            assert "<tool_call>" in off_obj["choices"][0]["message"]["content"]
            assert "tool_proofs" not in off_obj
            print("PASS 4: HTTP /v1/chat/completions SSE tool_proof, OpenAI tool_calls loop, external tool passthrough & verify_rails=false verified")

            # 6. UI proof pill renderer DOM + XSS verification via Node.js
            st_pg, _, raw_pg = http_req(port, "GET", "/")
            assert st_pg == 200
            home_html = raw_pg.decode("utf-8")
            assert "\u2014" not in home_html and "\u2013" not in home_html
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", home_html, re.S | re.I)
            assert len(scripts) == 1
            home_js = scripts[0]
            assert "innerHTML" not in home_js
            assert "appendToolProofPill" in home_js and 'd.type === "tool_proof"' in home_js
            node_bin = shutil.which("node")
            if node_bin:
                fn_src = home_js[home_js.index("function appendToolProofPill("):home_js.index("function setActiveVisual(")]
                harness = f"""
class Node {{
  constructor(tag) {{ this.tag = tag; this.children = []; this.attrs = {{}}; this.className = ""; this._text = ""; this.classList = {{
    _s: new Set(),
    add: (...xs) => xs.forEach(x => this.classList._s.add(x)),
    remove: (...xs) => xs.forEach(x => this.classList._s.delete(x)),
    contains: (x) => this.classList._s.has(x),
    toggle: (x, f) => {{ const n = f === undefined ? !this.classList._s.has(x) : Boolean(f); if (n) this.classList._s.add(x); else this.classList._s.delete(x); return n; }},
  }}; }}
  appendChild(ch) {{ this.children.push(ch); return ch; }}
  insertBefore(ch, ref) {{ const i = this.children.indexOf(ref); if (i >= 0) this.children.splice(i, 0, ch); else this.children.push(ch); return ch; }}
  set textContent(v) {{ this._text = String(v); this.children = []; }}
  get textContent() {{ return this._text + this.children.map(c => c.textContent).join(""); }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
}}
const document = {{ createElement: (t) => new Node(t) }};
const chat = {{ scrollTop: 0, scrollHeight: 100 }};
const navigator = {{ clipboard: null }};
function flashCopied() {{}}
{fn_src}
function walk(n, acc=[]) {{ acc.push(n); for (const c of n.children) walk(c, acc); return acc; }}
const div = new Node("div");
const body = new Node("div");
div.appendChild(body);
const msgObj = {{ div, body, proofTray: null }};
appendToolProofPill(msgObj, {{
  type: "tool_proof",
  rail: "sha256",
  verified: true,
  elapsed_ms: 0.42,
  proof_hash: "a".repeat(64),
  input: {{ text: "qwencoin" }},
  output: {{ ok: true, digest: "b".repeat(64) }},
}});
appendToolProofPill(msgObj, {{
  type: "tool_proof",
  rail: "<img src=x onerror=alert(1)>",
  verified: false,
  elapsed_ms: 150.2,
  proof_hash: "c".repeat(64),
  input: {{ raw: "<script>alert(1)</script>" }},
  output: {{ ok: false, error: "circuit_timeout" }},
  error: "circuit_timeout",
}});
const all = walk(div);
if (all.some(n => n.tag === "script" || n.tag === "img")) throw new Error("XSS tag created!");
const pills = all.filter(n => n.className.includes("proof-pill"));
if (pills.length !== 2) throw new Error("Expected 2 pills, got " + pills.length);
if (!pills[0].className.includes("is-verified") || !pills[1].className.includes("is-failed")) throw new Error("Bad pill classes");
const details = all.filter(n => n.className === "proof-detail");
if (details[0].classList.contains("open")) throw new Error("Detail must start collapsed");
pills[0].onclick();
if (!details[0].classList.contains("open")) throw new Error("Detail must open on click");
console.log("PROOF_PILL_DOM_OK");
"""
                hp = Path(td) / "pill_harness.js"
                hp.write_text(harness, encoding="utf-8")
                res = subprocess.run([node_bin, str(hp)], capture_output=True, text=True, timeout=5, check=False)
                assert res.returncode == 0 and "PROOF_PILL_DOM_OK" in res.stdout, f"Pill harness failed: {res.stdout} {res.stderr}"
            print(f"PASS 5: UI proof pill renderer verified (safe DOM, toggle drawer, XSS-proof, node_checked={bool(node_bin)})")

            print("\nALL 5 VERIFIABLE CIRCUITS E2E TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            w_th.join(timeout=3.0)
            srv.shutdown()
            srv.server_close()


def main() -> None:
    test_sandboxed_executor_unit()
    test_gateway_e2e()


if __name__ == "__main__":
    main()
