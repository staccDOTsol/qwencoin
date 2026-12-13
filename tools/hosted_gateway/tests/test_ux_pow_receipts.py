#!/usr/bin/env python3
"""E2E tests for Approach A: Pre-Warmed Web Worker PoW, live telemetry / fastest-model preselection,
and server-persisted BIP-340 + HMAC verifiable completion receipts (/r/<id>, /r/<id>.json, /r/<id>/verify).

Runs exclusively on ephemeral localhost ports (`0`), never disturbing live servers.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools.hosted_gateway.billing import (  # noqa: E402
    compute_prompt_hash,
    solve_pow_stamp,
    verify_pow_stamp,
    verify_receipt_payload,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import schnorr_verify  # noqa: E402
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


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "ux_pow_receipts.db"
        token = "ux-pow-a-test-token"
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=token,
            allow_unauthenticated_workers=False,
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Worker A: fast 9B worker
        def fast_infer(job_msg: dict):
            prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
            if prompt == "xss_test":
                yield {"type": "delta", "content": "</script><img src=x onerror=alert(1)> **safe**"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13}}
                return
            yield {"type": "delta", "content": "Fast "}
            time.sleep(0.015)
            yield {"type": "delta", "content": "verified "}
            time.sleep(0.015)
            yield {"type": "delta", "content": "reply!"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 12, "completion_tokens": 18, "total_tokens": 30}}

        # Worker B: slower 35B worker
        def slow_infer(job_msg: dict):
            time.sleep(0.12)
            yield {"type": "delta", "content": "Slower "}
            time.sleep(0.08)
            yield {"type": "delta", "content": "35B reply"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18}}

        w_fast = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="gpu-fast-9b",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
            infer_fn=fast_infer,
            max_concurrent=4,
            auth_token=token,
        )
        w_slow = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="gpu-slow-35b",
            models=["staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"],
            infer_fn=slow_infer,
            max_concurrent=4,
            auth_token=token,
        )
        threading.Thread(target=w_fast.run_once, daemon=True).start()
        threading.Thread(target=w_slow.run_once, daemon=True).start()

        deadline = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 2, "Both workers failed to register"

        try:
            # 1. Verify /health exposes BIP-340 receipt_pubkey + CSP allows blob: Web Workers
            st, _, raw = http_req(port, "GET", "/health")
            assert st == 200
            health = json.loads(raw)
            receipt_pubkey = health["receipt_pubkey"]
            assert re.fullmatch(r"[0-9a-f]{64}", receipt_pubkey), f"invalid receipt_pubkey: {receipt_pubkey}"

            st, hdrs_home, raw_home = http_req(port, "GET", "/")
            assert st == 200
            csp = hdrs_home.get("content-security-policy", "")
            assert "worker-src 'self' blob:" in csp, f"CSP missing blob worker-src: {csp}"
            home_html = raw_home.decode("utf-8")
            assert "\u2014" not in home_html and "\u2013" not in home_html
            for marker in ("warmPow", "acquirePowStamp", "POW_WORKER_SRC", "solvePowMainThread", "Share Proof", "powBadge"):
                assert marker in home_html, f"home HTML missing {marker}"
            print("PASS A1: /health receipt_pubkey, blob worker CSP, and pre-warmed PoW UI markers verified")

            # 2. Verify browser pure-JS SHA-256, Web Worker solver source, main-thread fallback, and pre-warm cache in Node.js!
            node_bin = shutil.which("node")
            assert node_bin, "Node.js is required to test browser SHA-256 & PoW pre-warm engine"
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", home_html, re.S | re.I)
            assert len(scripts) == 1
            home_js = scripts[0]
            assert "innerHTML" not in home_js

            # Extract SHA-256 + PoW pre-warm engine slice
            pow_slice = home_js[home_js.index("const SHA256_K ="):home_js.index("function isSafeHref(")]
            st_ch, _, raw_ch = http_req(port, "GET", "/v1/pow-challenge")
            assert st_ch == 200
            live_ch = json.loads(raw_ch)

            node_harness = f"""
const crypto = require("crypto");
const vm = require("vm");
const liveCh = {json.dumps(live_ch)};
let fetchCalls = 0;
global.fetch = async () => {{
  fetchCalls += 1;
  return {{ ok: true, status: 200, json: async () => liveCh }};
}};
global.performance = {{ now: () => Number(process.hrtime.bigint() / 1000000n) }};
global.document = {{ addEventListener: () => {{}} }};
const powBadgeEl = {{ className: "", textContent: "", title: "" }};
{pow_slice}

(async () => {{
  // 2a. Exact FIPS 180-4 SHA-256 equivalence across edge lengths & UTF-8
  const vectors = ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(64), "a".repeat(128), "qwencoin:\\u{{1F680}}:proof"];
  for (const v of vectors) {{
    const got = sha256HexSync(v);
    const exp = crypto.createHash("sha256").update(v, "utf8").digest("hex");
    if (got !== exp) throw new Error("SHA-256 mismatch for " + JSON.stringify(v) + ": " + got + " != " + exp);
  }}

  // 2b. Verify POW_WORKER_SRC executes cleanly in isolated Worker-like VM sandbox!
  let workerReply = null;
  const workerSandbox = {{
    TextEncoder,
    Uint8Array,
    Int32Array,
    DataView,
    Math,
    String,
    Number,
    self: {{
      postMessage: (m) => {{ workerReply = m; }},
    }},
  }};
  vm.runInNewContext(POW_WORKER_SRC, workerSandbox);
  workerSandbox.self.onmessage({{ data: {{ id: 1, challenge: liveCh.challenge, bits: liveCh.bits, maxIters: 500000 }} }});
  if (!workerReply || !workerReply.ok) throw new Error("Worker solver failed: " + JSON.stringify(workerReply));

  // 2c. Verify main-thread fallback & warmPow -> acquirePowStamp 0ms cache hit!
  const warmed = await warmPow(false);
  if (!warmed || warmed.via !== "main-thread") throw new Error("Expected main-thread fallback in Node, got: " + JSON.stringify(warmed));
  const acq = await acquirePowStamp();
  if (!acq.prewarmed || acq.waitMs !== 0) throw new Error("Expected 0ms prewarmed PoW hit, got: " + JSON.stringify(acq));

  console.log(JSON.stringify({{ workerReply, acqStamp: acq.stamp, fetchCalls }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
            h_path = Path(td) / "pow_harness.js"
            h_path.write_text(node_harness, encoding="utf-8")
            res = subprocess.run([node_bin, str(h_path)], capture_output=True, text=True, timeout=10, check=False)
            assert res.returncode == 0, f"Node PoW harness failed: {res.stderr}"
            parsed_node = json.loads(res.stdout.strip().splitlines()[-1])
            w_stamp = parsed_node["workerReply"]
            ok_v, dig_v = verify_pow_stamp(w_stamp["challenge"], w_stamp["nonce"], int(live_ch["bits"]))
            assert ok_v and dig_v == w_stamp["digest"], "Worker-solved PoW stamp failed Python verification!"

            # Submit the browser-solved PoW stamp to the live HTTP gateway!
            prompt_msgs = [{"role": "user", "content": "Hello browser prewarmed PoW"}]
            st_c, hdrs_c, raw_c = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "auto", "messages": prompt_msgs, "stream": False},
                headers={"X-Qwencoin-Work": f"{w_stamp['challenge']}:{w_stamp['nonce']}"},
            )
            assert st_c == 200, f"Browser-solved PoW rejected by gateway: {st_c} {raw_c}"
            comp_http = json.loads(raw_c)
            assert comp_http["model"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert hdrs_c["x-aichat-worker-id"] == "gpu-fast-9b"
            assert int(hdrs_c["x-aichat-ttft-ms"]) >= 1
            assert float(hdrs_c["x-aichat-tps"]) > 0
            rid_http = hdrs_c["x-aichat-receipt-id"]
            assert hdrs_c["x-aichat-receipt-url"] == f"https://aichat.fyi/r/{rid_http}"
            print("PASS A2: Browser pure-JS SHA-256, Web Worker solver, main-thread fallback, 0ms pre-warm hit & HTTP receipt verified")

            # 3. Trigger a completion on slower 35B worker and verify fastest-model telemetry & auto-preselection
            st_c2, _, raw_c2 = http_req(port, "GET", "/v1/pow-challenge")
            ch2 = json.loads(raw_c2)
            p2 = solve_pow_stamp(ch2["challenge"], ch2["bits"])
            st_slow, hdrs_slow, raw_slow = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
                    "messages": [{"role": "user", "content": "slow test"}],
                    "stream": True,
                },
                headers={"X-Qwencoin-Work": f"{p2['challenge']}:{p2['nonce']}"},
            )
            assert st_slow == 200
            rid_sse = hdrs_slow["x-aichat-receipt-id"]
            assert "data: [DONE]" in raw_slow.decode("utf-8")

            st_m, _, raw_m = http_req(port, "GET", "/v1/models")
            assert st_m == 200
            models = json.loads(raw_m)["data"]
            by_id = {m["id"]: m for m in models}
            m9 = by_id["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"]
            m35 = by_id["staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"]
            assert m9["avg_tps"] is not None and m35["avg_tps"] is not None
            assert m9["avg_tps"] > m35["avg_tps"], f"Expected 9B faster than 35B: {m9} vs {m35}"
            assert models[0]["id"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert models[0]["recommended"] is True
            assert m35["recommended"] is False
            assert app.resolve_model("auto").repo_id == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert app.resolve_model("").repo_id == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            print("PASS A3: Live worker telemetry (TTFT + tok/s), /v1/models ranking, and fastest-model auto-preselection verified")

            # 4. WS /v1/stream signed receipt + SSE receipt + HTTP receipt verification & OG card tests
            ws = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws.send_json({"type": "pow_challenge"})
                ch_w = ws.recv_json()
                p_w = solve_pow_stamp(ch_w["challenge"], ch_w["bits"])
                ws_msgs = [{"role": "user", "content": "xss_test"}]
                ws.send_json({"type": "chat", "model": "auto", "messages": ws_msgs, "stream": True, "pow": p_w})
                meta = ws.recv_json()
                assert meta["type"] == "meta" and meta["worker_id"] == "gpu-fast-9b"
                done_ev = None
                while True:
                    ev = ws.recv_json()
                    if ev["type"] == "done":
                        done_ev = ev
                        break
                assert done_ev is not None
                rid_ws = done_ev["receipt"]["receipt_id"]
                assert done_ev["receipt_url"] == f"https://aichat.fyi/r/{rid_ws}"
                assert done_ev["ttft_ms"] >= 1 and done_ev["tps"] > 0
                assert done_ev["receipt"]["prompt_hash"] == compute_prompt_hash(ws_msgs)
            finally:
                ws.close()

            # Check all 3 receipt permalinks: HTTP non-stream, HTTP SSE, WS stream
            for rid, expected_substr in (
                (rid_http, "Fast verified reply!"),
                (rid_sse, "Slower 35B reply"),
                (rid_ws, "safe"),
            ):
                # 4a. GET /r/<id>.json
                st_j, _, raw_j = http_req(port, "GET", f"/r/{rid}.json")
                assert st_j == 200, f"/r/{rid}.json failed: {st_j} {raw_j}"
                j_obj = json.loads(raw_j)
                assert j_obj["ok"] is True
                rec = j_obj["receipt"]
                assert rec["receipt_id"] == rid
                assert expected_substr in rec["response_text"]
                assert rec["signer_pubkey"] == receipt_pubkey
                assert len(rec["bip340_sig"]) == 128 and len(rec["hmac_sig"]) == 64
                assert j_obj["verification"]["verified"] is True
                assert all(j_obj["verification"]["checks"].values())

                # 4b. Offline third-party BIP-340 verification without gateway HMAC secret!
                offline_v = verify_receipt_payload(rec)
                assert offline_v["verified"] is True and offline_v["checks"]["bip340_sig_ok"] is True
                assert schnorr_verify(
                    bytes.fromhex(receipt_pubkey),
                    bytes.fromhex(rec["bip340_sig"]),
                    bytes.fromhex(rec["payload_hash"]),
                )

                # 4c. GET /r/<id>/verify and /v1/receipts/<id>/verify
                for vpath in (f"/r/{rid}/verify", f"/v1/receipts/{rid}/verify"):
                    st_v, _, raw_v = http_req(port, "GET", vpath)
                    assert st_v == 200
                    v_obj = json.loads(raw_v)
                    assert v_obj["ok"] is True and v_obj["verified"] is True

                # 4d. GET /r/<id> HTML verification card + OG tags + XSS escape + node --check
                st_p, hdrs_p, raw_p = http_req(port, "GET", f"/r/{rid}")
                assert st_p == 200
                p_html = raw_p.decode("utf-8")
                assert "og:title" in p_html and "og:description" in p_html and f"https://aichat.fyi/r/{rid}" in p_html
                assert "twitter:card" in p_html
                assert "Verify Proof" in p_html and f"/r/{rid}.json" in p_html
                assert "\u2014" not in p_html and "\u2013" not in p_html
                p_scripts = re.findall(r"<script[^>]*>(.*?)</script>", p_html, re.S | re.I)
                assert len(p_scripts) == 1 and "innerHTML" not in p_scripts[0]
                chk_p = Path(td) / f"rcpt_{rid}.js"
                chk_p.write_text(p_scripts[0], encoding="utf-8")
                res_p = subprocess.run([node_bin, "--check", str(chk_p)], capture_output=True, text=True, check=False)
                assert res_p.returncode == 0, f"Receipt page JS syntax error: {res_p.stderr}"

            # 4e. Verify XSS payload on rid_ws was safely escaped in HTML and script JSON
            st_xss, _, raw_xss = http_req(port, "GET", f"/r/{rid_ws}")
            xss_html = raw_xss.decode("utf-8")
            assert st_xss == 200
            assert "<img src=x onerror=alert(1)>" not in xss_html
            assert "\\u003c/script\\u003e" in xss_html
            print("PASS A4: Signed receipts (HTTP + SSE + WS), /r/<id> OG card, offline BIP-340 check, and XSS safety verified")

            # 5. Tamper detection + 404 + non-receipt /r/ pass-through + restart key persistence
            # 5a. Nonexistent receipt returns 404
            st_404h, _, _ = http_req(port, "GET", "/r/rcpt_0000000000000000")
            st_404j, _, _ = http_req(port, "GET", "/r/rcpt_0000000000000000.json")
            st_404v, _, _ = http_req(port, "GET", "/r/rcpt_0000000000000000/verify")
            assert st_404h == 404 and st_404j == 404 and st_404v == 404
            # Non-receipt /r/ paths (e.g. ord /r/content/...) are NOT claimed by gateway
            st_ord, _, _ = http_req(port, "GET", "/r/content/abc123")
            assert st_ord == 404

            # 5b. Restart persistence: new gateway on same db_path still verifies prior receipts!
            srv2, app2 = create_hosted_gateway(
                host="127.0.0.1",
                port=0,
                db_path=db_path,
                public_base_url="https://aichat.fyi",
                base_pow_bits=8,
                worker_token=token,
                allow_unauthenticated_workers=False,
            )
            try:
                assert app2.ledger.receipt_pubkey_hex == receipt_pubkey
                ver_after_restart = app2.ledger.verify_receipt(rid_http)
                assert ver_after_restart is not None and ver_after_restart["verified"] is True
                assert ver_after_restart["checks"]["hmac_sig_ok"] is True
                assert ver_after_restart["checks"]["bip340_sig_ok"] is True
            finally:
                srv2.server_close()

            # 5c. Tampering response_text or tps in SQLite immediately fails verification!
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute("UPDATE receipts SET response_text = 'TAMPERED!' WHERE receipt_id = ?", (rid_http,))
                conn.execute("UPDATE receipts SET tps = 9999.9 WHERE receipt_id = ?", (rid_sse,))
            st_t1, _, raw_t1 = http_req(port, "GET", f"/r/{rid_http}/verify")
            t1 = json.loads(raw_t1)
            assert st_t1 == 200 and t1["verified"] is False and t1["checks"]["response_hash_ok"] is False

            st_t2, _, raw_t2 = http_req(port, "GET", f"/r/{rid_sse}/verify")
            t2 = json.loads(raw_t2)
            assert st_t2 == 200 and t2["verified"] is False
            assert t2["checks"]["payload_hash_ok"] is False and t2["checks"]["bip340_sig_ok"] is False and t2["checks"]["hmac_sig_ok"] is False
            print("PASS A5: Receipt tamper detection, restart key persistence, 404 handling, and /r/ ord isolation verified")

            print("\nALL 5 APPROACH-A E2E TEST SUITES PASSED (100%)")
        finally:
            w_fast.stop()
            w_slow.stop()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
