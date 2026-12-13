#!/usr/bin/env python3
"""E2E tests for Approach B: Stateless BIP-340 Proof Tokens, Zero-Wait PoW Pre-warming,
Live Fleet Capacity Heatbar, and Sequenced Resumable Stream Recovery.

Binds exclusively to ephemeral localhost ports (`0`). Zero disturbance to live ports.
"""
from __future__ import annotations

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

from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.receipts import (  # noqa: E402
    StatelessReceiptAuthority,
    b64url_decode,
    b64url_encode,
    hash_output_text,
    hash_prompt_messages,
    receipt_signing_digest,
    verify_receipt_token,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import generate_seckey_hex, schnorr_verify  # noqa: E402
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


def test_offline_crypto_and_tamper_resistance() -> None:
    auth = StatelessReceiptAuthority(public_base_url="https://aichat.fyi")
    other_auth = StatelessReceiptAuthority(seckey_hex=generate_seckey_hex(), public_base_url="https://aichat.fyi")
    msgs = [{"role": "user", "content": "Explain BIP-340"}]
    out_txt = "BIP-340 defines x-only secp256k1 Schnorr signatures."
    rcpt = auth.sign_receipt(
        model="staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        worker_id="amd-z13-proof-1",
        prompt_sha256=hash_prompt_messages(msgs),
        output_sha256=hash_output_text(out_txt),
        ttft_ms=88,
        tok_s=62.5,
        cost_sats=0,
        rail="x402_qwork_pow",
        prompt_tokens=11,
        completion_tokens=9,
    )
    tok = rcpt["token"]
    assert tok.startswith("qwr1.") and len(tok) < 1000
    assert rcpt["proof_url"] == f"https://aichat.fyi/v/{tok}"

    # Pure offline verification using worker_auth.schnorr_verify independently
    prefix, p_b64, s_b64 = tok.split(".")
    assert prefix == "qwr1"
    assert schnorr_verify(
        bytes.fromhex(auth.pubkey_hex),
        b64url_decode(s_b64),
        receipt_signing_digest(p_b64),
    )

    # Full offline verify_receipt_token with content checks
    ver = verify_receipt_token(
        tok,
        expected_pubkey_hex=auth.pubkey_hex,
        output_text=out_txt,
        prompt_sha256=hash_prompt_messages(msgs),
    )
    assert ver["valid"] is True and ver["signature_valid"] is True and ver["gateway_match"] is True
    assert ver["content_checks"]["output_match"] is True and ver["content_checks"]["prompt_sha256_match"] is True

    # Tampered claim must fail signature check
    tampered_claims = json.loads(b64url_decode(p_b64).decode("utf-8"))
    tampered_claims["cost_sats"] = 99999
    tampered_p_b64 = b64url_encode(json.dumps(tampered_claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    tampered_tok = f"qwr1.{tampered_p_b64}.{s_b64}"
    ver_t = verify_receipt_token(tampered_tok, expected_pubkey_hex=auth.pubkey_hex)
    assert ver_t["valid"] is False and ver_t["reason"] == "invalid_signature"

    # Forged self-signed token from another key must fail gateway_match
    forged = other_auth.sign_receipt(
        model="staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        worker_id="rogue",
        prompt_sha256=hash_prompt_messages(msgs),
        output_sha256=hash_output_text(out_txt),
        ttft_ms=10,
        tok_s=999.0,
        cost_sats=0,
        rail="x402_qwork_pow",
    )
    ver_f = verify_receipt_token(forged["token"], expected_pubkey_hex=auth.pubkey_hex)
    assert ver_f["valid"] is False and ver_f["signature_valid"] is True and ver_f["gateway_match"] is False
    assert ver_f["reason"] == "gateway_pubkey_mismatch"

    # Mismatched output text must fail content check
    ver_bad_out = verify_receipt_token(tok, expected_pubkey_hex=auth.pubkey_hex, output_text="different text")
    assert ver_bad_out["valid"] is False and ver_bad_out["reason"] == "output_hash_mismatch"

    # Malformed token formats rejected cleanly
    for bad in ("", "not-a-token", "qwr1.bad!char.sig", "qwr2.abc.def"):
        vb = verify_receipt_token(bad, expected_pubkey_hex=auth.pubkey_hex)
        assert vb["valid"] is False
    print("PASS B1: Offline BIP-340 stateless receipt crypto, cross-verify & tamper rejection verified")


def test_cross_restart_zero_db_and_resumable_streams() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "gw_stateless.db"
        bearer = "approach-b-bearer"

        # --- Gateway Instance #1 ---
        srv1, app1 = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=bearer,
            allow_unauthenticated_workers=False,
            persist_receipts=False,
        )
        port1 = srv1.server_address[1]
        threading.Thread(target=srv1.serve_forever, daemon=True).start()

        crash_worker_ref: list[OutboundWorkerClient] = []

        def mock_worker_infer(job_msg: dict):
            prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
            if prompt == "resume-me":
                for idx in range(1, 5):
                    yield {"type": "delta", "content": f"part{idx} "}
                    time.sleep(0.12)
                yield {
                    "type": "done",
                    "finish_reason": "stop",
                    "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                }
                return
            if prompt == "crash-mid-stream":
                yield {"type": "delta", "content": "partial-before-drop "}
                time.sleep(0.08)
                # Simulate abrupt worker crash by closing worker WS
                if crash_worker_ref:
                    crash_worker_ref[0].stop()
                time.sleep(0.2)
                return
            yield {"type": "delta", "content": "Stateless "}
            time.sleep(0.02)
            yield {"type": "delta", "content": "proof works!"}
            yield {
                "type": "done",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
            }

        w1 = OutboundWorkerClient(
            f"ws://127.0.0.1:{port1}/v1/workers/connect",
            worker_id="amd-z13-b1",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"],
            infer_fn=mock_worker_infer,
            max_concurrent=4,
            auth_token=bearer,
        )
        threading.Thread(target=w1.run_once, daemon=True).start()
        deadline = time.monotonic() + 5.0
        while app1.pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app1.pool.stats()["ws_workers"] == 1

        try:
            # 1. Check /health + /v1/receipts/pubkey
            st_pk, _, raw_pk = http_req(port1, "GET", "/v1/receipts/pubkey")
            assert st_pk == 200
            pk1 = json.loads(raw_pk)["gateway_pubkey"]
            st_h, _, raw_h = http_req(port1, "GET", "/health")
            assert st_h == 200 and json.loads(raw_h)["receipts"]["gateway_pubkey"] == pk1

            # 2. HTTP non-stream -> emits stateless signed receipt token + proof URL + headers
            _, _, raw_ch = http_req(port1, "GET", "/v1/pow-challenge")
            ch = json.loads(raw_ch)
            pow1 = solve_pow_stamp(ch["challenge"], ch["bits"])
            msgs_http = [{"role": "user", "content": "hello nonstream"}]
            st_ns, hdrs_ns, raw_ns = http_req(
                port1,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": msgs_http, "stream": False},
                headers={"X-Qwencoin-Work": f"{pow1['challenge']}:{pow1['nonce']}"},
            )
            assert st_ns == 200
            ns_obj = json.loads(raw_ns)
            tok_ns = ns_obj["qwencoin"]["receipt_token"]
            assert tok_ns.startswith("qwr1.")
            assert hdrs_ns["x-aichat-receipt-token"] == tok_ns
            assert hdrs_ns["x-aichat-proof-url"] == f"https://aichat.fyi/v/{tok_ns}"
            assert "x-aichat-proof-url" in hdrs_ns["access-control-expose-headers"].lower()
            rcpt_ns = ns_obj["qwencoin"]["receipt"]
            assert rcpt_ns["stateless"] is True
            assert rcpt_ns["output_sha256"] == hash_output_text("Stateless proof works!")
            assert rcpt_ns["prompt_sha256"] == hash_prompt_messages(msgs_http)
            assert rcpt_ns["ttft_ms"] >= 0 and rcpt_ns["tok_s"] > 0

            # 3. HTTP SSE stream -> includes `id: <seq>`, JSON `seq` + `stream_id`, and final signed receipt
            _, _, raw_ch2 = http_req(port1, "GET", "/v1/pow-challenge")
            ch2 = json.loads(raw_ch2)
            pow2 = solve_pow_stamp(ch2["challenge"], ch2["bits"])
            st_sse, _, raw_sse = http_req(
                port1,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "sse"}], "stream": True},
                headers={"X-Qwencoin-Work": f"{pow2['challenge']}:{pow2['nonce']}"},
            )
            assert st_sse == 200
            sse_txt = raw_sse.decode("utf-8")
            assert "id: 1\n" in sse_txt and "id: 2\n" in sse_txt and "data: [DONE]" in sse_txt
            sse_chunks = [
                json.loads(line[5:].strip())
                for line in sse_txt.splitlines()
                if line.startswith("data:") and line.strip() != "data: [DONE]"
            ]
            seqs = [c["seq"] for c in sse_chunks]
            assert seqs == list(range(1, len(sse_chunks) + 1)), f"Non-monotonic SSE seqs: {seqs}"
            tok_sse = sse_chunks[-1]["qwencoin"]["receipt_token"]
            assert tok_sse.startswith("qwr1.")

            # 4. Resumable WS /v1/stream: drop socket after seq 1, reconnect on new WS, resume cleanly!
            ws1 = connect_websocket_client(f"ws://127.0.0.1:{port1}/v1/stream", timeout=5.0)
            ws1.send_json({"type": "pow_challenge"})
            ch_w = ws1.recv_json()
            pow_w = solve_pow_stamp(ch_w["challenge"], ch_w["bits"])
            ws1.send_json(
                {
                    "type": "chat",
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "resume-me"}],
                    "stream": True,
                    "pow": pow_w,
                }
            )
            meta = ws1.recv_json()
            assert meta["type"] == "meta" and meta["seq"] == 0
            stream_id = meta["stream_id"]
            resume_token = meta["resume_token"]
            d1 = ws1.recv_json()
            assert d1["type"] == "delta" and d1["seq"] == 1 and d1["content"] == "part1 " and d1["stream_id"] == stream_id
            # Hard-kill client WS #1 mid-stream!
            ws1.sock.close()

            # Reconnect on WS #2 and verify invalid token rejection first, then valid resume!
            ws2 = connect_websocket_client(f"ws://127.0.0.1:{port1}/v1/stream", timeout=5.0)
            try:
                ws2.send_json({"type": "resume", "stream_id": stream_id, "last_seq": 1, "resume_token": "wrong-token"})
                bad_res = ws2.recv_json()
                assert bad_res["type"] == "resume_unavailable"

                ws2.send_json({"type": "resume", "stream_id": stream_id, "last_seq": 1, "resume_token": resume_token})
                res_ack = ws2.recv_json()
                assert res_ack["type"] == "resumed" and res_ack["stream_id"] == stream_id and res_ack["from_seq"] == 1

                got_seqs = [1]
                got_parts = [d1["content"]]
                done_ws = None
                while True:
                    ev = ws2.recv_json()
                    if ev["type"] == "delta":
                        got_seqs.append(ev["seq"])
                        got_parts.append(ev["content"])
                    elif ev["type"] == "done":
                        done_ws = ev
                        break
                    else:
                        raise AssertionError(f"Unexpected resumed WS frame: {ev}")
                assert got_seqs == [1, 2, 3, 4], f"Expected exact seqs [1,2,3,4], got {got_seqs}"
                full_out = "".join(got_parts)
                assert full_out == "part1 part2 part3 part4 "
                assert done_ws is not None and done_ws["last_seq"] == 4
                tok_ws = done_ws["receipt_token"]
                assert done_ws["receipt"]["output_sha256"] == hash_output_text(full_out)
            finally:
                ws2.close()
            print("PASS B2: Sequenced SSE + WS mid-stream socket-drop resume (zero lost/dup tokens + full receipt) verified")

            # 5. Worker crash mid-stream -> delivers partial delta + structured recoverable error with local_cmd
            w_crash = OutboundWorkerClient(
                f"ws://127.0.0.1:{port1}/v1/workers/connect",
                worker_id="amd-z13-crasher",
                models=["staccs/Qwen3-4B-Instruct-2507-Qwencoin"],
                infer_fn=mock_worker_infer,
                max_concurrent=1,
                auth_token=bearer,
            )
            crash_worker_ref.append(w_crash)
            threading.Thread(target=w_crash.run_once, daemon=True).start()
            dl2 = time.monotonic() + 5.0
            while app1.pool.live_worker_count_for("staccs/Qwen3-4B-Instruct-2507-Qwencoin") < 1 and time.monotonic() < dl2:
                time.sleep(0.05)
            ws3 = connect_websocket_client(f"ws://127.0.0.1:{port1}/v1/stream", timeout=5.0)
            try:
                ws3.send_json({"type": "pow_challenge"})
                ch3 = ws3.recv_json()
                pow3 = solve_pow_stamp(ch3["challenge"], ch3["bits"])
                ws3.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
                        "messages": [{"role": "user", "content": "crash-mid-stream"}],
                        "stream": True,
                        "pow": pow3,
                    }
                )
                assert ws3.recv_json()["type"] == "meta"
                part_ev = ws3.recv_json()
                assert part_ev["type"] == "delta" and part_ev["seq"] == 1 and part_ev["content"] == "partial-before-drop "
                err_ev = ws3.recv_json()
                assert err_ev["type"] == "error" and err_ev["recoverable"] is True
                assert err_ev["last_seq"] == 1 and "uvx" in err_ev["local_cmd"]
            finally:
                ws3.close()
            print("PASS B3: Mid-stream worker drop delivers partial tokens + recoverable local_cmd fallback verified")

            # 6. Verify ZERO rows written to SQLite `receipts` table (zero DB growth!)
            conn = sqlite3.connect(str(db_path))
            try:
                rcpt_rows = conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
                assert rcpt_rows == 0, f"Expected 0 SQLite receipt rows, found {rcpt_rows}"
            finally:
                conn.close()
        finally:
            w1.stop()
            srv1.shutdown()
            srv1.server_close()

        # --- Gateway Instance #2 (fresh process/restart, same db_path dir, ZERO receipt DB rows) ---
        srv2, app2 = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            worker_token=bearer,
            allow_unauthenticated_workers=False,
            persist_receipts=False,
        )
        port2 = srv2.server_address[1]
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            # Pubkey persisted cleanly across restart
            st_pk2, _, raw_pk2 = http_req(port2, "GET", "/v1/receipts/pubkey")
            assert st_pk2 == 200 and json.loads(raw_pk2)["gateway_pubkey"] == pk1

            # All 3 tokens from Instance #1 verify on Instance #2 via POST /v1/receipts/verify & GET /v/<token>
            for label, tok, expected_out in (
                ("non-stream", tok_ns, "Stateless proof works!"),
                ("sse", tok_sse, "Stateless proof works!"),
                ("ws-resumed", tok_ws, "part1 part2 part3 part4 "),
            ):
                st_v, _, raw_v = http_req(
                    port2,
                    "POST",
                    "/v1/receipts/verify",
                    {"token": tok, "output": expected_out},
                )
                assert st_v == 200
                vobj = json.loads(raw_v)
                assert vobj["valid"] is True and vobj["gateway_match"] is True and vobj["stateless"] is True
                assert vobj["content_checks"]["output_match"] is True, f"{label} output mismatch"

                # GET /v/<token> HTML proof card
                st_pg, hdrs_pg, raw_pg = http_req(port2, "GET", f"/v/{tok}")
                pg_txt = raw_pg.decode("utf-8")
                assert st_pg == 200
                assert "VERIFIED · BIP-340 SCHNORR" in pg_txt
                assert "Copy Proof URL" in pg_txt and "Run Local ($0)" in pg_txt
                assert "\u2014" not in pg_txt and "\u2013" not in pg_txt
                assert "innerHTML" not in pg_txt
                assert "worker-src 'self' blob:" in hdrs_pg.get("content-security-policy", "")

                # GET /v/<token>?format=json
                st_vj, _, raw_vj = http_req(port2, "GET", f"/v/{tok}?format=json")
                assert st_vj == 200 and json.loads(raw_vj)["valid"] is True

            # Tampered & XSS-hostile /v/<token> returns 400 + escaped HTML
            bad_tok = tok_ns[:-4] + "AAAA"
            st_bad, _, raw_bad = http_req(port2, "GET", f"/v/{bad_tok}")
            assert st_bad == 400 and "INVALID PROOF" in raw_bad.decode("utf-8")

            st_xss, _, raw_xss = http_req(port2, "GET", "/v/%3Cscript%3Ealert(1)%3C/script%3E")
            xss_html = raw_xss.decode("utf-8")
            assert st_xss == 400 and "<script>alert(1)</script>" not in xss_html

            # Verify home page `/` HUD + CSP + Node.js execution of PoW pre-solver & fleet heatbar
            st_home, hdrs_home, raw_home = http_req(port2, "GET", "/")
            home_txt = raw_home.decode("utf-8")
            assert st_home == 200
            assert "worker-src 'self' blob:" in hdrs_home.get("content-security-policy", "")
            for needle in (
                'id="fleetBar"',
                'id="powPill"',
                "Armed",
                "0ms ready",
                "Copy Proof URL",
                "Run Local ($0)",
                'type: "resume"',
                "last_seq",
                "armPowInBackground",
            ):
                assert needle in home_txt, f"/ missing expected UX element {needle!r}"
            assert "\u2014" not in home_txt and "\u2013" not in home_txt
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", home_txt, re.S | re.I)
            assert len(scripts) == 1 and "innerHTML" not in scripts[0]

            # Node.js verification of both verify-page script syntax AND PoW pre-solver + fleet picker logic
            node_bin = shutil.which("node")
            if node_bin:
                # 1. Syntax-check /v/<token> inline script
                _, _, raw_vp = http_req(port2, "GET", f"/v/{tok_ns}")
                v_scripts = re.findall(r"<script[^>]*>(.*?)</script>", raw_vp.decode("utf-8"), re.S | re.I)
                assert len(v_scripts) == 1
                v_chk = Path(td) / "verify_page_check.js"
                v_chk.write_text(v_scripts[0], encoding="utf-8")
                rv = subprocess.run([node_bin, "--check", str(v_chk)], capture_output=True, text=True, check=False)
                assert rv.returncode == 0, f"node --check failed for /v/<token>: {rv.stderr}"

                # 2. Run extracted PoW pre-solver + live model picker against live Gateway #2 in Node.js!
                home_js = scripts[0]
                pow_src = home_js[home_js.index("async function sha256Hex("):home_js.index("\narmPowInBackground();")]
                pick_src = home_js[home_js.index("function pickBestLiveModel("):home_js.index("let preferredModel =")]
                node_harness = f"""
const crypto = require("crypto").webcrypto;
const activeBusy = false;
const powPillEl = {{ className: "", title: "" }};
const powTextEl = {{ textContent: "" }};
const fetch = async (path) => {{
  const res = await globalThis.fetch("http://127.0.0.1:{port2}" + path);
  return res;
}};
{pick_src}
{pow_src}
(async () => {{
  // 1. Live fleet auto-selector never picks 0-worker model when a live model exists
  const picked = pickBestLiveModel([
    {{ id: "staccs/Qwen4-35B", live_workers: 2 }},
    {{ id: "staccs/Qwen3-4B", live_workers: 0 }},
  ]);
  if (picked !== "staccs/Qwen4-35B") throw new Error("Wrong live model picked: " + picked);

  // 2. Background PoW pre-solver arms cleanly & consumeReadyPow returns prewarmed=true in ~0ms!
  await armPowInBackground();
  if (!hasFreshPreSolvedPow()) throw new Error("Expected fresh pre-solved PoW");
  if (!powTextEl.textContent.includes("Armed") || !powTextEl.textContent.includes("0ms ready")) {{
    throw new Error("Expected Armed 0ms ready badge, got: " + powTextEl.textContent);
  }}
  const t0 = Date.now();
  const got = await consumeReadyPow();
  const dt = Date.now() - t0;
  if (!got.prewarmed || !got.pow || !got.pow.challenge || !got.pow.nonce) {{
    throw new Error("Expected prewarmed PoW stamp, got: " + JSON.stringify(got));
  }}
  if (dt > 50) throw new Error("Prewarmed consume took too long: " + dt + "ms");
  if (powState.refreshTimer) clearTimeout(powState.refreshTimer);
  console.log("NODE_UX_POW_OK:" + dt + "ms:" + got.pow.bits);
  process.exit(0);
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"""
                nh_path = Path(td) / "ux_pow_harness.js"
                nh_path.write_text(node_harness, encoding="utf-8")
                rn = subprocess.run([node_bin, str(nh_path)], capture_output=True, text=True, timeout=10, check=False)
                assert rn.returncode == 0 and "NODE_UX_POW_OK:" in rn.stdout, (
                    f"Node PoW pre-warming harness failed: {rn.stdout} {rn.stderr}"
                )
            print(f"PASS B4: Cross-restart stateless /v/<token> + /v1/receipts/verify + zero DB growth + PoW pre-warming UX verified (node_checked={bool(node_bin)})")
        finally:
            srv2.shutdown()
            srv2.server_close()


def main() -> None:
    test_offline_crypto_and_tamper_resistance()
    test_cross_restart_zero_db_and_resumable_streams()
    print("\nALL 4 APPROACH-B STATELESS PROOF & STREAM RESILIENCE SUITES PASSED (100%)")


if __name__ == "__main__":
    main()
