#!/usr/bin/env python3
"""Tests for Approach B: EWMA TTFT/TPS latency routing, hedged failover + clean loser cancel,
signed worker hello metadata, append-only work-credit ledger, and zero-PII /v1/workers/leaderboard.

Binds exclusively to ephemeral localhost ports (0).
"""
from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools import web as web_mod  # noqa: E402
from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.canary import CanaryConfig  # noqa: E402
from tools.hosted_gateway.server import HostedGatewayApp, create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import (  # noqa: E402
    build_bip340_worker_headers,
    derive_pubkey_hex,
    generate_seckey_hex,
    sign_worker_hello,
    validate_payout_address,
    verify_worker_hello,
)
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402

MODEL_9B = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"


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


def _solve_pow_header(port: int) -> dict[str, str]:
    st, _, raw = http_req(port, "GET", "/v1/pow-challenge")
    assert st == 200
    ch = json.loads(raw)
    stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
    return {"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"}


def test_payout_validation_and_signed_hello() -> None:
    ok, addr, rail = validate_payout_address("0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1")
    assert ok and rail == "elysium" and addr == "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"

    ok, addr, rail = validate_payout_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert ok and rail == "btc_bech32" and addr.startswith("bc1q")

    ok, addr, rail = validate_payout_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert ok and rail == "btc_legacy"

    sec = generate_seckey_hex()
    pub = derive_pubkey_hex(sec)
    ok, addr, rail = validate_payout_address(pub)
    assert ok and rail == "bip340_pubkey" and addr == pub

    ok, addr, rail = validate_payout_address("")
    assert ok and rail == "none" and addr == ""

    for bad in ("alice@example.com", "not an address", "0x1234", "bc1INVALID!@#", "javascript:alert(1)"):
        ok_b, _, rail_b = validate_payout_address(bad)
        assert not ok_b and rail_b == "invalid", f"Expected invalid payout for {bad!r}"

    hello = sign_worker_hello(sec, worker_id="node-a", payout_address="0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1")
    ok_h, why_h = verify_worker_hello(
        hello["pubkey"],
        worker_id="node-a",
        payout_address=hello["payout_address"],
        ts=hello["hello_ts"],
        sig_hex=hello["hello_sig"],
    )
    assert ok_h and why_h == "ok"

    # Tampering payout address MUST fail verification
    ok_bad, why_bad = verify_worker_hello(
        hello["pubkey"],
        worker_id="node-a",
        payout_address="0x0000000000000000000000000000000000000001",
        ts=hello["hello_ts"],
        sig_hex=hello["hello_sig"],
    )
    assert not ok_bad and why_bad == "hello_sig_invalid"
    print("PASS 1: Payout address validation (Elysium/BTC/pubkey, zero-PII) and BIP-340 signed hello verified")


def test_hedged_failover_ewma_routing_and_leaderboard() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "hedged_gw.db"
        # This suite also tests the private WS stream, which never opts in.
        slow_sec = generate_seckey_hex()
        slow_pub = derive_pubkey_hex(slow_sec)
        fast_sec = generate_seckey_hex()
        fast_pub = derive_pubkey_hex(fast_sec)
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token="",
            worker_pubkeys={slow_pub, fast_pub},
            allow_unauthenticated_workers=False,
            community_workers_enabled=True,
            canary_config=CanaryConfig(join_canary_count=0, canary_interval_s=3600.0),
            hedge_ttft_ms=120.0,
            worker_share_bps=8000,
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        bad_sec = generate_seckey_hex()

        slow_payout = "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"
        fast_payout = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

        slow_jobs: list[str] = []
        fast_jobs: list[str] = []

        def slow_infer(job_msg: dict):
            slow_jobs.append(str(job_msg.get("job_id") or ""))
            # Stall past hedge_ttft_ms (120ms) in small steps so cancel can interrupt cleanly
            for _ in range(15):
                time.sleep(0.05)
            yield {"type": "delta", "content": "SLOW_SHOULD_BE_CANCELLED"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}}

        def fast_infer(job_msg: dict):
            fast_jobs.append(str(job_msg.get("job_id") or ""))
            time.sleep(0.01)
            yield {"type": "delta", "content": "FAST_"}
            yield {"type": "delta", "content": "WINNER"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 12, "completion_tokens": 20, "total_tokens": 32}}

        # Verify tampered hello_sig is rejected even with valid BIP-340 WS upgrade handshake!
        ws_bad = connect_websocket_client(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            headers=build_bip340_worker_headers(bad_sec, path="/v1/workers/connect"),
            timeout=5.0,
        )
        try:
            hello_bad = sign_worker_hello(bad_sec, worker_id="tamper-node", payout_address=slow_payout)
            hello_bad["payout_address"] = "0x0000000000000000000000000000000000000001"  # tamper after signing
            ws_bad.send_json(
                {
                    "type": "register",
                    "worker_id": "tamper-node",
                    "models": [MODEL_9B],
                    "max_concurrent": 1,
                    **hello_bad,
                }
            )
            rej = ws_bad.recv_json()
            assert rej.get("type") == "error" and rej.get("error") == "hello_sig_invalid", f"Expected hello_sig_invalid, got {rej}"
        finally:
            ws_bad.close()

        # Connect slow worker FIRST so its older last_seen makes it the initial tie-break primary
        slow_w = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="slow-gpu-secret-hostname-1",
            models=[MODEL_9B],
            infer_fn=slow_infer,
            max_concurrent=2,
            bip340_seckey_hex=slow_sec,
            payout_address=slow_payout,
        )
        fast_w = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="fast-gpu-secret-hostname-2",
            models=[MODEL_9B],
            infer_fn=fast_infer,
            max_concurrent=2,
            bip340_seckey_hex=fast_sec,
            payout_address=fast_payout,
        )
        th_slow = threading.Thread(target=slow_w.run_once, daemon=True)
        th_slow.start()
        dl = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < dl:
            time.sleep(0.02)
        time.sleep(0.05)  # Ensure slow_w has strictly earlier last_seen than fast_w
        th_fast = threading.Thread(target=fast_w.run_once, daemon=True)
        th_fast.start()
        dl = time.monotonic() + 5.0
        while (app.pool.stats()["ws_workers"] < 2 or slow_w.last_registered is None or fast_w.last_registered is None) and time.monotonic() < dl:
            time.sleep(0.02)
        assert app.pool.stats()["ws_workers"] == 2
        assert slow_w.last_registered and slow_w.last_registered["hello_verified"] is True
        assert fast_w.last_registered and fast_w.last_registered["hello_verified"] is True

        try:
            # 1. Request #1: picks slow_w as primary -> stalls >120ms -> hedges to fast_w -> cancels slow_w!
            t0 = time.monotonic()
            st, hdrs, raw = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": MODEL_9B, "messages": [{"role": "user", "content": "hedge test"}], "stream": False},
                headers=_solve_pow_header(port),
            )
            elapsed = time.monotonic() - t0
            assert st == 200, f"Expected 200, got {st}: {raw}"
            obj = json.loads(raw)
            assert obj["choices"][0]["message"]["content"] == "FAST_WINNER"
            assert obj["qwencoin"]["hedged"] is True
            assert hdrs.get("x-aichat-hedged") == "1"
            assert elapsed < 0.65, f"Hedged failover took too long ({elapsed:.3f}s) — slow worker stall was 0.75s"
            assert len(slow_jobs) == 1 and len(fast_jobs) == 1

            # Wait briefly for slow_w I/O loop to receive cancel frame
            cdl = time.monotonic() + 2.0
            while not slow_w.cancelled_jobs and time.monotonic() < cdl:
                time.sleep(0.02)
            assert len(slow_w.cancelled_jobs) == 1, f"Slow worker did not receive cancel: {slow_w.cancelled_jobs}"

            pstats = app.pool.stats()
            assert pstats["hedges_fired"] == 1
            assert pstats["hedges_won_by_backup"] == 1
            assert pstats["cancels_sent"] >= 1
            by_wid = {w["worker_id"]: w for w in pstats["workers"]}
            assert by_wid["slow-gpu-secret-hostname-1"]["active_jobs"] == 0
            assert by_wid["fast-gpu-secret-hostname-2"]["active_jobs"] == 0
            assert by_wid["fast-gpu-secret-hostname-2"]["score"] < by_wid["slow-gpu-secret-hostname-1"]["score"]
            print(
                f"PASS 2: Hedged failover won in {elapsed * 1000:.0f}ms, cancelled slow worker cleanly, "
                f"and updated EWMA scores (fast={by_wid['fast-gpu-secret-hostname-2']['score']} < slow={by_wid['slow-gpu-secret-hostname-1']['score']})"
            )

            # 2. Subsequent requests MUST route directly to fast_w via EWMA score (zero new hedges, zero slow_w dispatches!)
            for idx in range(3):
                st_r, hdrs_r, raw_r = http_req(
                    port,
                    "POST",
                    "/v1/chat/completions",
                    {"model": MODEL_9B, "messages": [{"role": "user", "content": f"fast route {idx}"}], "stream": False},
                    headers=_solve_pow_header(port),
                )
                assert st_r == 200
                assert json.loads(raw_r)["choices"][0]["message"]["content"] == "FAST_WINNER"
                assert hdrs_r.get("x-aichat-hedged") == "0"
            assert len(slow_jobs) == 1, f"EWMA router should have avoided slow worker, got {len(slow_jobs)} slow jobs"
            assert len(fast_jobs) == 4
            assert app.pool.stats()["hedges_fired"] == 1
            print("PASS 3: EWMA TTFT/TPS router routed 3/3 subsequent turns directly to fast worker (0 hedges)")

            # 3. Paid L402 turn + SSE PoW turn + WS /v1/stream turn all credit verified tokens & sats to fast_pub!
            st_i, _, raw_i = http_req(port, "POST", "/v1/invoices", {"amount_sats": 50})
            assert st_i == 200
            inv = json.loads(raw_i)["invoice"]
            st_s, _, raw_s = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv["payment_hash"]})
            assert st_s == 200
            settled = json.loads(raw_s)["settled"]
            st_p, _, raw_p = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": MODEL_9B, "messages": [{"role": "user", "content": "paid turn"}], "stream": False},
                headers={"Authorization": f"L402 {settled['macaroon']}:{settled['preimage']}"},
            )
            assert st_p == 200
            paid_obj = json.loads(raw_p)
            assert paid_obj["qwencoin"]["worker_credit"]["pubkey"] == fast_pub
            assert paid_obj["qwencoin"]["worker_credit"]["sats_earned"] == 40  # 80% of 50 sats

            # SSE streaming turn
            st_sse, _, raw_sse = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": MODEL_9B, "messages": [{"role": "user", "content": "sse turn"}], "stream": True},
                headers=_solve_pow_header(port),
            )
            assert st_sse == 200 and b"FAST_" in raw_sse and b"data: [DONE]" in raw_sse

            # WS /v1/stream turn
            ws_c = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws_c.send_json({"type": "pow_challenge"})
                ch_w = ws_c.recv_json()
                pow_w = solve_pow_stamp(ch_w["challenge"], ch_w["bits"])
                ws_c.send_json(
                    {
                        "type": "chat",
                        "model": MODEL_9B,
                        "messages": [{"role": "user", "content": "ws turn"}],
                        "pow": pow_w,
                    }
                )
                done_ws = None
                while True:
                    ev = ws_c.recv_json()
                    if ev.get("type") == "done":
                        done_ws = ev
                        break
                assert done_ws is not None and done_ws["worker_credit"]["pubkey"] == fast_pub
            finally:
                ws_c.close()

            # 4. Inspect GET /v1/workers/leaderboard (pubkey-keyed, zero PII, valid append-only chain!)
            st_lb, _, raw_lb = http_req(port, "GET", "/v1/workers/leaderboard")
            assert st_lb == 200
            lb_txt = raw_lb.decode("utf-8")
            lb = json.loads(lb_txt)
            assert lb["ok"] is True
            assert lb["schema"] == "aichat-worker-leaderboard/1"
            assert lb["ledger_valid"] is True
            assert lb["ledger_entries"] == 7  # 1 hedged + 3 fast + 1 paid + 1 SSE + 1 WS
            assert lb["total_sats_earned"] == 40
            assert lb["total_completion_tokens"] == 7 * 20
            assert len(lb["leaderboard"]) == 2

            top = lb["leaderboard"][0]
            assert top["rank"] == 1
            assert top["pubkey"] == fast_pub
            assert top["payout_address"] == fast_payout
            assert top["payout_rail"] == "btc_bech32"
            assert top["online"] is True
            assert top["jobs_completed"] == 7
            assert top["completion_tokens"] == 140
            assert top["sats_earned"] == 40
            assert top["ewma_ttft_ms"] is not None and top["ewma_tps"] is not None

            second = lb["leaderboard"][1]
            assert second["pubkey"] == slow_pub
            assert second["payout_address"] == slow_payout
            assert second["payout_rail"] == "elysium"
            assert second["jobs_completed"] == 0

            # Strict ZERO-PII assertion: no worker_ids, no IPs, no hostnames anywhere in leaderboard JSON!
            for forbidden in ("slow-gpu-secret-hostname-1", "fast-gpu-secret-hostname-2", "127.0.0.1", "worker_id"):
                assert forbidden not in lb_txt, f"PII/internal field {forbidden!r} leaked into /v1/workers/leaderboard!"
            print("PASS 4: Signed work-credit append-only ledger + GET /v1/workers/leaderboard (zero PII) verified")

            # 5. Tampering with append-only worker_credits table MUST be detected by verify_worker_ledger_chain()
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute("UPDATE worker_credits SET sats_earned = 999999 WHERE seq = 1")
            valid_after, _, _ = app.ledger.verify_worker_ledger_chain()
            assert valid_after is False, "Ledger tamper MUST invalidate hash chain!"
            print("PASS 5: Append-only worker_credits hash-chain tamper detection verified")
        finally:
            slow_w.stop()
            fast_w.stop()
            th_slow.join(timeout=3.0)
            th_fast.join(timeout=3.0)
            srv.shutdown()
            srv.server_close()


def test_error_failover_and_web_mount_leaderboard() -> None:
    """Verify immediate failover when primary errors before first token, plus /v1/workers/leaderboard on tools/web.py."""
    with tempfile.TemporaryDirectory() as td:
        orig_gw = web_mod.HOSTED_GATEWAY[0]
        app = HostedGatewayApp(
            db_path=Path(td) / "web_lb.db",
            base_pow_bits=8,
            allow_unauthenticated_workers=False,
            community_workers_enabled=True,
            canary_config=CanaryConfig(join_canary_count=0, canary_interval_s=3600.0),
            hedge_ttft_ms=500.0,
        )
        web_mod.HOSTED_GATEWAY[0] = app
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web_mod.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        broken_sec = generate_seckey_hex()
        good_sec = generate_seckey_hex()
        good_pub = derive_pubkey_hex(good_sec)

        def broken_infer(_job: dict):
            yield {"type": "error", "error": "cuda_oom"}

        def good_infer(_job: dict):
            yield {"type": "delta", "content": "RECOVERED_OK"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13}}

        w_bad = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="broken-1",
            models=[MODEL_9B],
            infer_fn=broken_infer,
            bip340_seckey_hex=broken_sec,
        )
        w_good = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="good-2",
            models=[MODEL_9B],
            infer_fn=good_infer,
            bip340_seckey_hex=good_sec,
            payout_address="0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1",
        )
        th1 = threading.Thread(target=w_bad.run_once, daemon=True)
        th1.start()
        dl = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < dl:
            time.sleep(0.02)
        time.sleep(0.05)
        th2 = threading.Thread(target=w_good.run_once, daemon=True)
        th2.start()
        dl = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 2 and time.monotonic() < dl:
            time.sleep(0.02)

        try:
            st, _, raw = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": MODEL_9B, "messages": [{"role": "user", "content": "failover"}], "stream": False, "community": True},
                headers=_solve_pow_header(port),
            )
            assert st == 200, f"Expected seamless failover 200, got {st}: {raw}"
            assert json.loads(raw)["choices"][0]["message"]["content"] == "RECOVERED_OK"

            st_lb, _, raw_lb = http_req(port, "GET", "/v1/workers/leaderboard")
            assert st_lb == 200
            lb = json.loads(raw_lb)
            assert lb["ok"] is True and lb["leaderboard"][0]["pubkey"] == good_pub
            assert lb["leaderboard"][0]["completion_tokens"] == 8
            print("PASS 6: Pre-first-token error failover + mounted tools/web.py /v1/workers/leaderboard verified")
        finally:
            w_bad.stop()
            w_good.stop()
            th1.join(timeout=3.0)
            th2.join(timeout=3.0)
            srv.shutdown()
            srv.server_close()
            web_mod.HOSTED_GATEWAY[0] = orig_gw


if __name__ == "__main__":
    test_payout_validation_and_signed_hello()
    test_hedged_failover_ewma_routing_and_leaderboard()
    test_error_failover_and_web_mount_leaderboard()
    print("\nALL 6 HEDGED ROUTING & WORKER EARNINGS TESTS PASSED (100%)")
