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
import sys
import tempfile
import threading
import time
from pathlib import Path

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
            assert m9b["local_cmd"] == "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert m9b["ram_gb"] == 16 and m9b["live_workers"] == 1
            print("PASS 1: /health, outbound WS worker registration, and canonical staccs/* /v1/models verified")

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
            assert obj402["local_cmd"] == "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            assert obj402["invoice"]["bolt11"].startswith("lnbc")
            assert obj402["bolt11"] == obj402["invoice"]["bolt11"]
            assert obj402["amount_sats"] == obj402["invoice"]["amount_sats"]
            assert obj402["address"] == obj402["invoice"]["taproot_l1_address"]
            assert isinstance(obj402["summary"], str) and obj402["summary"]
            assert obj402["doors"]["top_up_instant"]["taproot_l1_address"].startswith("bc1p")
            assert obj402["doors"]["run_locally_free"]["huggingface_url"].startswith("https://huggingface.co/staccs/")
            assert "www-authenticate" in hdrs and hdrs["x-qwencoin-hf-repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
            print("PASS 3: HTTP 402 dual-door HF graduation + L402/Taproot L1 invoice payload verified")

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
            assert hdrs["x-qwencoin-run-local"] == "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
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
                assert pr["local_cmd"] == "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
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
                assert done_msg["local_cmd"] == "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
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

            print("\nALL 6 HOSTED_GATEWAY E2E TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
