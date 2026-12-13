#!/usr/bin/env python3
"""End-to-end tests for standalone `hosted_gateway` (OpenRouter /v1 SSE + non-stream,
WS /v1/stream matching Buzz v1.0.11 wss: CSP contract, outbound WS worker pool /v1/workers/connect,
adaptive PoW free tier <=512 tok, LN BOLT11/L402 single-use paid rail, HTTP 402 dual-door HF graduation,
and /, /buzz, /lab, /run.sh web funnel pages).

Zero disturbance to live :8089 / :8090 / :8099.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools.hosted_gateway.billing import FREE_TIER_MAX_TOKENS, solve_pow_stamp  # noqa: E402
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


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        test_bearer = "hosted-gw-e2e-bearer-token"
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "hosted_gw.db",
            base_pow_bits=8,  # Fast deterministic PoW in tests
            spot_sats=25,
            allow_test_settle=True,
            worker_token=test_bearer,
            allow_unauthenticated_workers=False,
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Verify unauthenticated worker connect is rejected with 401 (fail-closed!)
        try:
            connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", timeout=3.0)
            raise AssertionError("Unauthenticated worker must be rejected with 401")
        except RuntimeError as exc:
            assert "401" in str(exc), f"Expected 401, got {exc}"

        # Connect an outbound AMD/RunPod mock worker via real RFC 6455 WebSocket to WS /v1/workers/connect!
        seen_jobs: list[dict] = []

        def mock_worker_infer(job_msg: dict):
            seen_jobs.append(job_msg)
            prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
            if prompt == "slow cancel":
                yield {"type": "delta", "content": "chunk1 "}
                time.sleep(0.15)
                yield {"type": "delta", "content": "chunk2 "}
                time.sleep(0.15)
                yield {"type": "delta", "content": "chunk3"}
            else:
                yield {"type": "delta", "content": "Hello "}
                yield {"type": "delta", "content": "from Qwencoin worker!"}
            yield {
                "type": "done",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 14, "completion_tokens": 5, "total_tokens": 19},
            }

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="amd-z13-test-1",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"],
            infer_fn=mock_worker_infer,
            max_concurrent=4,
            auth_token=test_bearer,
        )
        w_th = threading.Thread(target=worker.run_once, daemon=True)
        w_th.start()

        # Wait for worker registration
        deadline = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 1, "Outbound WS worker failed to register!"

        try:
            # 1. /health + /v1/models (canonical staccs/* IDs + HF metadata + live_workers)
            st, _, raw = http_req(port, "GET", "/health")
            assert st == 200
            h_obj = json.loads(raw)
            assert h_obj["ok"] is True and h_obj["pool"]["ws_workers"] == 1

            st, _, raw = http_req(port, "GET", "/v1/models")
            assert st == 200
            m_list = json.loads(raw)["data"]
            assert len(m_list) == 4
            by_id = {m["id"]: m for m in m_list}
            m9b = by_id["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"]
            assert m9b["huggingface_url"] == "https://huggingface.co/staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert m9b["local_cmd"] == "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert m_list[0]["live_workers"] > 0, "live models must sort ahead of 0-worker models"
            assert m9b["ram_gb"] == 16 and m9b["live_workers"] == 1

            st, _, raw = http_req(port, "GET", "/v1/peers")
            assert st == 200
            p_obj = json.loads(raw)
            assert p_obj["ok"] is True and p_obj["clearnet_count"] >= 1 and p_obj["onion_count"] >= 2
            assert p_obj["genesis_hash"] == "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"
            assert all(not ep.startswith(("127.", "10.", "192.168.")) for ep in p_obj["peers"])
            print("PASS 1: /health, /v1/peers, outbound WS worker registration, and canonical staccs/* /v1/models verified")

            # 2. Web funnel surfaces (/, /buzz, /lab, /run.sh) with zero em/en dashes
            for p_path, marker in [
                ("/", "aichat.fyi"),
                ("/buzz", "buzz://plugin-install?repository=https://github.com/staccDOTsol/qwencoin-buzz-plugin&ref=main"),
                ("/lab", "Protocol Lab"),
                ("/run.sh", "uvx"),
                ("/v1/health", "qwencoin-hosted-gateway"),
            ]:
                st, _, raw = http_req(port, "GET", p_path)
                txt = raw.decode("utf-8")
                assert st == 200 and marker in txt, f"{p_path} missing {marker}"
                assert "\u2014" not in txt and "\u2013" not in txt
            print("PASS 2: Web funnel pages (/, /buzz 1-click deep-link, /lab, /run.sh) verified")

            # 3. Unpaid POST /v1/chat/completions -> HTTP 402 dual-door HF graduation payload
            st, hdrs, raw = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert st == 402
            obj402 = json.loads(raw)
            assert obj402["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert obj402["local_cmd"] == "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert obj402["invoice"]["bolt11"].startswith("lnbc")
            assert obj402["bolt11"] == obj402["invoice"]["bolt11"]
            assert obj402["amount_sats"] == obj402["invoice"]["amount_sats"]
            assert obj402["address"] == obj402["invoice"]["taproot_l1_address"]
            assert isinstance(obj402["summary"], str) and obj402["summary"]
            assert obj402["doors"]["top_up_instant"]["taproot_l1_address"].startswith("bc1p")
            assert obj402["doors"]["run_locally_free"]["huggingface_url"].startswith("https://huggingface.co/staccs/")
            assert "www-authenticate" in hdrs and hdrs["x-qwencoin-hf-repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            # 3b. Unpaid chat returns 402 before any no-worker 503, including a model with zero live workers.
            st_off, _, raw_off = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3-4B-Instruct-2507-Qwencoin", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert st_off == 402, f"expected 402 before 503 for unpaid 0-worker model, got {st_off}: {raw_off[:200]}"
            # A solved PoW for that model is checked, then 503, and the stamp is not consumed.
            st_ch0, _, raw_ch0 = http_req(port, "GET", "/v1/pow-challenge")
            assert st_ch0 == 200
            ch0 = json.loads(raw_ch0)
            stamp0 = solve_pow_stamp(ch0["challenge"], ch0["bits"])
            st_pow_off, _, raw_pow_off = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3-4B-Instruct-2507-Qwencoin", "messages": [{"role": "user", "content": "hi"}]},
                headers={"X-Qwencoin-Work": f"{stamp0['challenge']}:{stamp0['nonce']}"},
            )
            assert st_pow_off == 503, f"expected 503 after payment check for 0-worker model, got {st_pow_off}"
            assert "no_live_worker_for_model" in json.loads(raw_pow_off)["error"]
            st_reuse, _, raw_reuse = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "hi"}]},
                headers={"X-Qwencoin-Work": f"{stamp0['challenge']}:{stamp0['nonce']}"},
            )
            assert st_reuse == 200, f"PoW must not be consumed by the 503 path, got {st_reuse}: {raw_reuse[:200]}"
            print("PASS 3: HTTP 402 before no-worker 503; unpaid and paid-but-idle paths verified")

            # 4. Adaptive PoW free tier (POST non-stream + SSE) -> enforces max_tokens <= 512, emits HF headers, blocks PoW replay
            st, _, raw_ch = http_req(port, "GET", "/v1/pow-challenge")
            assert st == 200
            ch = json.loads(raw_ch)
            stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
            seen_jobs.clear()
            st, hdrs, raw = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "hi"}],
                    "max_tokens": 4096,  # Must be capped to FREE_TIER_MAX_TOKENS (512)!
                    "stream": False,
                },
                headers={"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"},
            )
            assert st == 200, f"Expected 200, got {st}: {raw}"
            ns = json.loads(raw)
            assert ns["choices"][0]["message"]["content"] == "Hello from Qwencoin worker!"
            assert seen_jobs[-1]["max_tokens"] == FREE_TIER_MAX_TOKENS
            assert hdrs["x-qwencoin-hf-repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert hdrs["x-qwencoin-run-local"] == "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert hdrs["x-aichat-rail"] == "x402_qwork_pow" and hdrs["x-aichat-cost-sats"] == "0"

            # Replaying same PoW stamp MUST fail with 402
            st_rep, _, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "replay"}]},
                headers={"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"},
            )
            assert st_rep == 402

            # Streaming SSE with fresh PoW
            st, _, raw_ch2 = http_req(port, "GET", "/v1/pow-challenge")
            ch2 = json.loads(raw_ch2)
            stamp2 = solve_pow_stamp(ch2["challenge"], ch2["bits"])
            st, hdrs_s, raw_s = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "stream"}], "stream": True},
                headers={"X-Qwencoin-Work": f"{stamp2['challenge']}:{stamp2['nonce']}"},
            )
            sse_txt = raw_s.decode("utf-8")
            assert st == 200 and "Hello " in sse_txt and "from Qwencoin worker!" in sse_txt and "data: [DONE]" in sse_txt
            assert hdrs_s["x-qwencoin-hf-repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            print("PASS 4: Adaptive PoW free tier (<=512 cap, non-stream + SSE, HF headers, replay rejection) verified")

            # 5. LN BOLT11 / L402 paid invoice flow (full max_tokens > 512 allowed + single-use replay rejection)
            st, _, raw_inv = http_req(port, "POST", "/v1/invoices", {"amount_sats": 50})
            inv = json.loads(raw_inv)["invoice"]
            st, _, raw_set = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv["payment_hash"]})
            settled = json.loads(raw_set)["settled"]
            l402_auth = f"L402 {settled['macaroon']}:{settled['preimage']}"

            st, hdrs_p, raw_p = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
                    "messages": [{"role": "user", "content": "paid"}],
                    "max_tokens": 2048,
                },
                headers={"Authorization": l402_auth},
            )
            assert st == 200 and seen_jobs[-1]["max_tokens"] == 2048
            assert hdrs_p["x-aichat-rail"] == "ln_l402" and hdrs_p["x-aichat-cost-sats"] == "50"
            assert hdrs_p["x-qwencoin-hf-repo"] == "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"

            # Single-use L402 replay MUST fail with 402
            st_lrep, _, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "messages": [{"role": "user", "content": "replay"}]},
                headers={"Authorization": l402_auth},
            )
            assert st_lrep == 402
            # 5b. Paid turn via X-Payment-Token HTTP header alias (raw preimage)
            _, _, raw_i_pt = http_req(port, "POST", "/v1/invoices", {"amount_sats": 25})
            inv_pt = json.loads(raw_i_pt)["invoice"]
            _, _, raw_s_pt = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv_pt["payment_hash"]})
            set_pt = json.loads(raw_s_pt)["settled"]
            st_pt, hdr_pt, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "paid header alias"}]},
                headers={"X-Payment-Token": set_pt["preimage"]},
            )
            assert st_pt == 200 and hdr_pt.get("x-aichat-rail") == "ln_l402"
            print("PASS 5: LN BOLT11/L402 paid rail (Authorization L402 + X-Payment-Token, single-use consume + replay 402) verified")

            # 6. Native RFC 6455 WebSocket client on WS /v1/stream (matching Buzz v1.0.11 wss: CSP contract!)
            ws = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                # 6a. Unpaid chat -> receives payment_required with invoice + hf_repo + local_cmd
                ws.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "unpaid ws"}],
                        "stream": True,
                    }
                )
                pr = ws.recv_json()
                assert pr["type"] == "payment_required"
                assert pr["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                assert pr["local_cmd"] == "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                assert pr["invoice"]["bolt11"].startswith("lnbc")
                assert pr["bolt11"] == pr["invoice"]["bolt11"] and pr["amount_sats"] == pr["invoice"]["amount_sats"]
                assert pr["address"] == pr["invoice"]["taproot_l1_address"] and isinstance(pr["summary"], str)
                assert pr["local_hf"]["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"

                # 6b. Solve returned pow_challenge and stream chat over same WS! Expect meta -> delta -> done
                ws_pow = solve_pow_stamp(pr["pow_challenge"]["challenge"], pr["pow_challenge"]["bits"])
                ws.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "stream ws"}],
                        "stream": True,
                        "pow": ws_pow,
                    }
                )
                meta_msg = ws.recv_json()
                assert meta_msg["type"] == "meta" and meta_msg["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                assert meta_msg["rail"] == "x402_qwork_pow" and meta_msg["cost_sats"] == 0
                assert meta_msg["tier"] == "tier_16_24gb" and meta_msg["worker_id"] == "amd-z13-test-1"
                deltas = []
                done_msg = None
                while True:
                    ev = ws.recv_json()
                    if ev["type"] == "delta":
                        deltas.append(ev["content"])
                    elif ev["type"] == "done":
                        done_msg = ev
                        break
                    else:
                        raise AssertionError(f"Unexpected WS event: {ev}")
                assert "".join(deltas) == "Hello from Qwencoin worker!"
                assert done_msg is not None
                assert done_msg["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                assert done_msg["local_cmd"] == "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                assert done_msg["receipt"]["rail"] == "x402_qwork_pow"

                # 6c. WS idle cancel + mid-stream cancel handled cleanly + WS error includes both `error` and `message`
                ws.send_json({"type": "cancel"})
                c_ack = ws.recv_json()
                assert c_ack == {"type": "cancelled", "ok": True}

                ws.send_json({"type": "pow_challenge"})
                ch_c = ws.recv_json()
                assert ch_c["type"] == "pow_challenge"
                pow_c = solve_pow_stamp(ch_c["challenge"], ch_c["bits"])
                ws.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "slow cancel"}],
                        "stream": True,
                        "pow": pow_c,
                    }
                )
                m_c = ws.recv_json()
                assert m_c["type"] == "meta"
                d1 = ws.recv_json()
                assert d1["type"] == "delta" and d1["content"] == "chunk1 "
                ws.send_json({"type": "cancel"})
                saw_cancelled = False
                for _ in range(5):
                    ev_c = ws.recv_json()
                    if ev_c.get("type") == "cancelled":
                        saw_cancelled = True
                        break
                    assert ev_c.get("type") == "delta"
                assert saw_cancelled is True

                ws.send_json({"type": "chat", "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": []})
                e_msg = ws.recv_json()
                assert e_msg["type"] == "error" and e_msg["error"] == e_msg["message"] and "messages" in e_msg["message"]

                # 6d. WS paid retry via `payment_token` alias (macaroon:preimage)
                st_i2, _, raw_i2 = http_req(port, "POST", "/v1/invoices", {"amount_sats": 30})
                inv2 = json.loads(raw_i2)["invoice"]
                _, _, raw_s2 = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv2["payment_hash"]})
                set2 = json.loads(raw_s2)["settled"]
                ws.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "paid ws via payment_token"}],
                        "stream": True,
                        "payment_token": f"{set2['macaroon']}:{set2['preimage']}",
                    }
                )
                m_paid = ws.recv_json()
                assert m_paid["type"] == "meta" and m_paid["rail"] == "ln_l402" and m_paid["cost_sats"] == 30
                while True:
                    ev2 = ws.recv_json()
                    if ev2["type"] == "done":
                        assert ev2["receipt"]["rail"] == "ln_l402" and ev2["receipt"]["cost_sats"] == 30
                        break
            finally:
                ws.close()
            print("PASS 6: Native WS /v1/stream (payment_required flat+nested, meta->delta->done, cancel, error.message, payment_token) verified")

            # 7. Default aichat.fyi self-awareness system prompt (HTTP + WS), custom system preservation,
            #    invalid invoice validation, and worker reconnect race safety
            # 7a. HTTP request without system prompt injects compact aichat.fyi self-awareness system message
            st_ch7, _, raw_ch7 = http_req(port, "GET", "/v1/pow-challenge")
            assert st_ch7 == 200
            ch7 = json.loads(raw_ch7)
            pow7 = solve_pow_stamp(ch7["challenge"], ch7["bits"])
            seen_jobs.clear()
            st7, _, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [{"role": "user", "content": "What is aichat.fyi?"}],
                    "stream": False,
                },
                headers={"X-Qwencoin-Work": f"{pow7['challenge']}:{pow7['nonce']}"},
            )
            assert st7 == 200 and seen_jobs
            sent_msgs = seen_jobs[-1]["messages"]
            assert len(sent_msgs) == 2 and sent_msgs[0]["role"] == "system"
            sys_txt = sent_msgs[0]["content"]
            for needle in ("aichat.fyi", "Qwencoin", "staccoverflow", "/rails", "/buzz", "/lab", "/run.sh", "qwencoin run", "huggingface.co/staccs/qwencoin"):
                assert needle in sys_txt, f"default system prompt missing {needle!r}"
            assert "\u2014" not in sys_txt and "\u2013" not in sys_txt
            assert len(sys_txt.split()) < 220, f"default system prompt too long: {len(sys_txt.split())} words"

            # 7b. Caller-supplied system prompt is strictly preserved untouched on HTTP
            st_ch7b, _, raw_ch7b = http_req(port, "GET", "/v1/pow-challenge")
            ch7b = json.loads(raw_ch7b)
            pow7b = solve_pow_stamp(ch7b["challenge"], ch7b["bits"])
            seen_jobs.clear()
            custom_sys = "You are a terse pirate."
            st7b, _, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "messages": [
                        {"role": "system", "content": custom_sys},
                        {"role": "user", "content": "ahoy"},
                    ],
                    "stream": False,
                },
                headers={"X-Qwencoin-Work": f"{pow7b['challenge']}:{pow7b['nonce']}"},
            )
            assert st7b == 200 and seen_jobs
            assert seen_jobs[-1]["messages"][0] == {"role": "system", "content": custom_sys}
            assert len(seen_jobs[-1]["messages"]) == 2

            # 7c. WS /v1/stream also injects default system prompt when absent and preserves custom system
            ws7 = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws7.send_json({"type": "pow_challenge"})
                ch_w1 = ws7.recv_json()
                pow_w1 = solve_pow_stamp(ch_w1["challenge"], ch_w1["bits"])
                seen_jobs.clear()
                ws7.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "What is aichat.fyi?"}],
                        "pow": pow_w1,
                    }
                )
                while ws7.recv_json().get("type") != "done":
                    pass
                assert seen_jobs[-1]["messages"][0]["role"] == "system"
                assert "Qwencoin" in seen_jobs[-1]["messages"][0]["content"]

                ws7.send_json({"type": "pow_challenge"})
                ch_w2 = ws7.recv_json()
                pow_w2 = solve_pow_stamp(ch_w2["challenge"], ch_w2["bits"])
                seen_jobs.clear()
                ws7.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [
                            {"role": "system", "content": custom_sys},
                            {"role": "user", "content": "keep custom"},
                        ],
                        "pow": pow_w2,
                    }
                )
                while ws7.recv_json().get("type") != "done":
                    pass
                assert seen_jobs[-1]["messages"][0] == {"role": "system", "content": custom_sys}
            finally:
                ws7.close()

            # 7d. Invalid amount_sats on POST /v1/invoices returns HTTP 400 (never 500 or negative)
            for bad_amt in (-5, 0, "abc", True):
                st_bad, _, _ = http_req(port, "POST", "/v1/invoices", {"amount_sats": bad_amt})
                assert st_bad == 400, f"expected 400 for amount_sats={bad_amt!r}, got {st_bad}"

            # 7e. Worker reconnect race: reconnecting with same worker_id keeps new worker registered when old closes
            worker2 = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="amd-z13-test-1",
                models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
                infer_fn=mock_worker_infer,
                max_concurrent=4,
                auth_token=test_bearer,
            )
            w2_th = threading.Thread(target=worker2.run_once, daemon=True)
            w2_th.start()
            time.sleep(0.25)
            worker.stop()
            w_th.join(timeout=3.0)
            time.sleep(0.15)
            assert app.pool.stats()["ws_workers"] == 1, f"old worker disconnect evicted replacement: {app.pool.stats()}"
            worker2.stop()
            w2_th.join(timeout=3.0)
            print("PASS 7: Default aichat.fyi self-awareness prompt (HTTP+WS), custom system preservation, /v1/invoices validation & reconnect safety verified")

            # 8. Safe DOM Markdown rendering + XSS safety on / and /infer (+ Node.js syntax & DOM execution check)
            st_h, _, raw_h = http_req(port, "GET", "/")
            assert st_h == 200
            home_html = raw_h.decode("utf-8")
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", home_html, re.S | re.I)
            assert len(scripts) == 1
            home_js = scripts[0]
            assert "innerHTML" not in home_js, "render_home_html inline script must never use innerHTML"
            assert "renderMarkdownInto" in home_js and "isSafeHref" in home_js

            infer_html = (ROOT / "tools" / "pay4inference_dash.html").read_text(encoding="utf-8")
            infer_scripts = re.findall(r"<script[^>]*>(.*?)</script>", infer_html, re.S | re.I)
            assert infer_scripts
            infer_js = "\n".join(infer_scripts)
            assert "innerHTML" not in infer_js, "pay4inference_dash.html script must never use innerHTML"
            assert "renderMarkdownInto" in infer_js and "isSafeHref" in infer_js

            node_bin = shutil.which("node")
            if node_bin:
                for label, js_src in (("home", home_js), ("infer", infer_js)):
                    chk_path = Path(td) / f"{label}_check.js"
                    chk_path.write_text(js_src, encoding="utf-8")
                    res = subprocess.run([node_bin, "--check", str(chk_path)], capture_output=True, text=True, check=False)
                    assert res.returncode == 0, f"node --check failed for {label}: {res.stderr}"

                # Execute BOTH home and infer renderMarkdownInto against a minimal DOM shim:
                # verifies Markdown formatting, XSS safety, snake_case preservation, fence info strings,
                # inline triple backticks, bare streaming headings ("## "), and every streaming prefix slice!
                home_md_src = home_js[home_js.index("function isSafeHref("):home_js.index("function addMsg(")]
                infer_md_src = infer_js[infer_js.index("function isSafeHref("):infer_js.index("function revealTextProgressive(")]
                for label, md_fn_src in (("home", home_md_src), ("infer", infer_md_src)):
                    harness = f"""
class Node {{
  constructor(tag) {{ this.tag = tag; this.children = []; this.attrs = {{}}; this.className = ""; this._text = ""; this.href = ""; }}
  get firstChild() {{ return this.children[0] || null; }}
  appendChild(ch) {{ this.children.push(ch); return ch; }}
  removeChild(ch) {{ const i = this.children.indexOf(ch); if (i >= 0) this.children.splice(i, 1); }}
  set textContent(v) {{ this._text = String(v); this.children = []; }}
  get textContent() {{ return this._text + this.children.map(c => c.textContent).join(""); }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); if (k === "href") this.href = String(v); }}
  addEventListener() {{}}
}}
const document = {{
  createElement: (tag) => new Node(tag),
  createTextNode: (t) => {{ const n = new Node("#text"); n._text = String(t); return n; }},
}};
const navigator = {{ clipboard: null }};
function flashCopied() {{}}
function copyText() {{}}
function clearEl(n) {{ while (n.firstChild) n.removeChild(n.firstChild); }}
function el(t, a) {{
  const n = document.createElement(t);
  if (a) {{
    for (const k of Object.keys(a)) {{
      const v = a[k];
      if (v === undefined || v === null || v === false) continue;
      if (k === "className") n.className = String(v);
      else if (k === "text") n.textContent = String(v);
      else n.setAttribute(k, v === true ? "" : String(v));
    }}
  }}
  for (let j = 2; j < arguments.length; j++) {{
    const c = arguments[j];
    if (c === undefined || c === null || c === false) continue;
    n.appendChild((typeof c === "string" || typeof c === "number") ? document.createTextNode(String(c)) : c);
  }}
  return n;
}}
{md_fn_src}
function walk(n, acc=[]) {{ acc.push(n); for (const c of n.children) walk(c, acc); return acc; }}

const md = [
  "## \\uD83D\\uDEE1\\uFE0F Sybil Attack",
  "",
  "A **bold** and *italic* and _emph_ test with `sha256` plus [aichat](https://aichat.fyi) and [rails](/rails).",
  "Snake case: amount_sats and worker_id_v2 and __init__ must stay plain.",
  "Bad links: [xss1](javascript:alert(1)) and [xss2](data:text/html,<script>alert(1)</script>).",
  "Raw HTML: <img src=x onerror=alert(1)> <script>alert(1)</script>",
  "Inline triple: ```hello``` done.",
  "",
  "- item one",
  "- item **two**",
  "",
  "1. first",
  "2. second",
  "",
  "```python title=demo",
  "print('<b>safe</b>')",
  "```",
].join("\\n");

// 1. Adversarial standalone inputs that previously caused infinite loops
for (const edge of ["## ", "### ", "####   ", "```python title=demo\\nx = 1\\n```", "```hello```", "```", "```py title=a b"]) {{
  const eb = new Node("div");
  renderMarkdownInto(eb, edge);
}}

// 2. Prefix-by-prefix streaming simulation (every k from 0..md.length)
for (let k = 0; k <= md.length; k++) {{
  const sb = new Node("div");
  renderMarkdownInto(sb, md.slice(0, k));
}}

// 3. Full render DOM + XSS + snake_case + fence language verification
const box = new Node("div");
renderMarkdownInto(box, md);
const all = walk(box);
const tags = new Set(all.map(n => n.tag));
for (const need of ["h2", "strong", "em", "code", "ul", "ol", "pre", "button"]) {{
  if (!tags.has(need)) throw new Error("Missing tag " + need + " in {label}");
}}
if (tags.has("script") || tags.has("img")) {{
  throw new Error("XSS tag created in DOM for {label}!");
}}
const ems = all.filter(n => n.tag === "em").map(n => n.textContent);
if (ems.some(t => t.includes("sats") || t.includes("worker"))) {{
  throw new Error("snake_case corrupted into <em> in {label}: " + JSON.stringify(ems));
}}
if (!ems.includes("italic") || !ems.includes("emph")) {{
  throw new Error("Expected *italic* and _emph_ in {label}, got: " + JSON.stringify(ems));
}}
if (!box.textContent.includes("amount_sats and worker_id_v2")) {{
  throw new Error("snake_case text lost in {label}");
}}
const langNode = all.find(n => n.className === "md-pre-lang");
if (!langNode || langNode.textContent !== "python") {{
  throw new Error("Expected fence lang 'python' in {label}, got " + (langNode && langNode.textContent));
}}
const links = all.filter(n => n.tag === "a");
if (links.length !== 2) throw new Error("Expected exactly 2 safe links in {label}, got " + links.length);
for (const a of links) {{
  const href = a.href || a.attrs.href || "";
  if (!/^https?:\\/\\//i.test(href) && !href.startsWith("/")) throw new Error("Unsafe href in {label}: " + href);
}}
console.log("MD_DOM_OK:{label}:" + all.length);
"""
                    h_path = Path(td) / f"md_harness_{label}.js"
                    h_path.write_text(harness, encoding="utf-8")
                    res_dom = subprocess.run([node_bin, str(h_path)], capture_output=True, text=True, timeout=5, check=False)
                    assert res_dom.returncode == 0 and f"MD_DOM_OK:{label}:" in res_dom.stdout, (
                        f"Markdown DOM harness failed for {label}: {res_dom.stdout} {res_dom.stderr}"
                    )
            print(f"PASS 8: XSS-safe DOM Markdown renderer verified on / and /infer (node_checked={bool(node_bin)})")

            # 9. Bidirectional HYPE/Elysium nav link (defaults to https://noflowers.fyi + live CA; disable with AICHAT_HYPE_URL="")
            clean_env = {k: v for k, v in os.environ.items() if k not in ("AICHAT_HYPE_URL", "AICHAT_HYPE_LABEL")}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                expected_def = '<a href="https://noflowers.fyi" target="_blank" rel="noopener noreferrer">No Flowers</a>'
                for pg in ("/", "/buzz", "/rails", "/lab"):
                    st_d, _, raw_d = http_req(port, "GET", pg)
                    txt_d = raw_d.decode("utf-8")
                    assert st_d == 200 and expected_def in txt_d, f"{pg} missing default No Flowers link"
                sp_def = app.default_system_prompt(app.resolve_model(""))
                assert "https://noflowers.fyi" in sp_def and "0xF761f24d99Df4717DE6ba8d5543b39440a6B726b" in sp_def

            with mock.patch.dict(os.environ, {**clean_env, "AICHAT_HYPE_URL": ""}, clear=True):
                st0, _, raw0 = http_req(port, "GET", "/")
                assert st0 == 200 and "noflowers.fyi" not in raw0.decode("utf-8")
                assert "noflowers.fyi" not in app.default_system_prompt(app.resolve_model(""))

            with mock.patch.dict(
                os.environ,
                {**clean_env, "AICHAT_HYPE_URL": "https://elysium.aichat.fyi", "AICHAT_HYPE_LABEL": "HYPE"},
                clear=True,
            ):
                expected_a = '<a href="https://elysium.aichat.fyi" target="_blank" rel="noopener noreferrer">HYPE</a>'
                for pg in ("/", "/buzz", "/rails", "/lab"):
                    st_p, _, raw_p = http_req(port, "GET", pg)
                    txt_p = raw_p.decode("utf-8")
                    assert st_p == 200 and expected_a in txt_p, f"{pg} missing HYPE nav link"
                    assert "\u2014" not in txt_p and "\u2013" not in txt_p
                sp_hype = app.default_system_prompt(app.resolve_model(""))
                assert "https://elysium.aichat.fyi" in sp_hype and "HYPE" in sp_hype
                assert "\u2014" not in sp_hype and "\u2013" not in sp_hype

            # Unsafe schemes strictly rejected (never rendered in HTML or system prompt)
            for bad_url in ("javascript:alert(1)", "http://insecure.example/x", "data:text/html,<h1>x</h1>", "https://bad.example/\"><script>"):
                with mock.patch.dict(os.environ, {**clean_env, "AICHAT_HYPE_URL": bad_url, "AICHAT_HYPE_LABEL": "Bad"}, clear=True):
                    _, _, raw_b = http_req(port, "GET", "/")
                    assert bad_url not in raw_b.decode("utf-8") and ">Bad<" not in raw_b.decode("utf-8")
                    assert bad_url not in app.default_system_prompt(app.resolve_model(""))
            print("PASS 9: Env-configured AICHAT_HYPE_URL nav link (/, /buzz, /rails, /lab + system prompt + https-only guard) verified")

            # 10. Honest NAT-resilient mesh_nodes presence & live_summary on /v1/peers
            from tools.hosted_gateway.worker_auth import derive_pubkey_hex, generate_seckey_hex

            nat_sec = generate_seckey_hex()
            nat_pub = derive_pubkey_hex(nat_sec)
            app._explicit_pubkeys = {nat_pub}
            app.worker_pubkeys = {nat_pub}

            tip_v1 = "a" * 64
            tip_v2 = "b" * 64
            nat_state = {
                "behind_nat": True,
                "local_node_reachable": True,
                "node_status": "running",
                "height": 42100,
                "tip": tip_v1,
                "p2p_peers": 7,
                "tor_ready": True,
                "private_ip_attempt": "192.168.1.55:8733",  # Must never leak to active_peers/peers or mesh_nodes!
                "hardware": {"os": "darwin", "arch": "arm64", "ram_gib": 36.0, "gpu": "Apple Silicon Metal"},
            }
            nat_worker = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="nat-home-node-1",
                models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
                infer_fn=mock_worker_infer,
                max_concurrent=2,
                bip340_seckey_hex=nat_sec,
                node_meta_fn=lambda: dict(nat_state),
            )
            nw_th = threading.Thread(target=nat_worker.run_once, daemon=True)
            nw_th.start()
            try:
                dl = time.monotonic() + 5.0
                while len(app.pool.mesh_nodes_snapshot()) < 1 and time.monotonic() < dl:
                    time.sleep(0.05)

                st_p, _, raw_p = http_req(port, "GET", "/v1/peers")
                assert st_p == 200
                p_nat = json.loads(raw_p)
                assert p_nat["mesh_nodes_count"] == 1, f"Expected 1 mesh node, got {p_nat}"
                assert p_nat["live_summary"]["mesh_nodes_total"] == 1
                assert p_nat["live_summary"]["mesh_nodes_behind_nat"] == 1
                assert p_nat["live_summary"]["mesh_nodes_with_local_rpc"] == 1
                assert p_nat["live_summary"]["max_reported_height"] == 42100
                assert p_nat["live_summary"]["public_p2p_peers"] == len(p_nat["active_peers"])

                mn = p_nat["mesh_nodes"][0]
                assert mn["worker_id"] == "nat-home-node-1"
                assert mn["behind_nat"] is True
                assert mn["reachability"] == "outbound_only_nat"
                assert mn["direct_p2p_dialable"] is False
                assert mn["authenticated"] is True
                assert mn["auth_method"] == "bip340_allowlist"
                assert mn["pubkey_prefix"] == nat_pub[:12]
                assert mn["height"] == 42100 and mn["tip"] == tip_v1 and mn["p2p_peers"] == 7
                assert "192.168.1.55" not in raw_p.decode("utf-8")
                assert all("nat-home-node-1" not in ep for ep in p_nat["active_peers"])
                assert all("nat-home-node-1" not in ep for ep in p_nat["peers"])

                # Push live node_heartbeat updating tip + height
                nat_state["height"] = 42105
                nat_state["tip"] = tip_v2
                nat_state["p2p_peers"] = 9
                assert nat_worker.push_node_heartbeat(dict(nat_state)) is True
                dl2 = time.monotonic() + 3.0
                while time.monotonic() < dl2:
                    _, _, raw_p2 = http_req(port, "GET", "/v1/peers")
                    p_nat2 = json.loads(raw_p2)
                    if p_nat2["mesh_nodes"] and p_nat2["mesh_nodes"][0]["height"] == 42105:
                        break
                    time.sleep(0.05)
                assert p_nat2["mesh_nodes"][0]["height"] == 42105
                assert p_nat2["mesh_nodes"][0]["tip"] == tip_v2
                assert p_nat2["mesh_nodes"][0]["p2p_peers"] == 9
                assert p_nat2["live_summary"]["max_reported_height"] == 42105
            finally:
                nat_worker.stop()
                nw_th.join(timeout=3.0)

            # Verify disconnected NAT worker vanishes promptly from /v1/peers mesh_nodes
            dl3 = time.monotonic() + 3.0
            while len(app.pool.mesh_nodes_snapshot()) > 0 and time.monotonic() < dl3:
                time.sleep(0.05)
            _, _, raw_p3 = http_req(port, "GET", "/v1/peers")
            p_after = json.loads(raw_p3)
            assert p_after["mesh_nodes_count"] == 0 and p_after["mesh_nodes"] == []
            assert p_after["live_summary"]["max_reported_height"] is None

            # Verify unauthenticated workers (even if allow_unauthenticated_workers=True) never spoof mesh_nodes
            prev_anon = app.allow_unauthenticated_workers
            app.allow_unauthenticated_workers = True
            anon_worker = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="unauthed-spoof-1",
                models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"],
                infer_fn=mock_worker_infer,
                node_meta_fn=lambda: {"behind_nat": True, "local_node_reachable": True, "height": 999999, "tip": "f" * 64},
            )
            aw_th = threading.Thread(target=anon_worker.run_once, daemon=True)
            aw_th.start()
            try:
                dl4 = time.monotonic() + 3.0
                while app.pool.stats()["ws_workers"] < 2 and time.monotonic() < dl4:
                    time.sleep(0.05)
                _, _, raw_anon = http_req(port, "GET", "/v1/peers")
                p_anon = json.loads(raw_anon)
                assert p_anon["mesh_nodes_count"] == 0, f"Unauthenticated worker must not appear in mesh_nodes: {p_anon}"
            finally:
                anon_worker.stop()
                aw_th.join(timeout=3.0)
                app.allow_unauthenticated_workers = prev_anon
            print("PASS 10: Honest NAT-resilient mesh_nodes + live_summary on /v1/peers (BIP-340, heartbeat, unauthed exclusion, zero active_peers pollution) verified")

            print("\nALL 10 HOSTED_GATEWAY E2E TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
