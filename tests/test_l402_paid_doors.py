#!/usr/bin/env python3
"""Unit + HTTP integration tests for all 5 Lightning L402 backends, Elysium 99901 HYPE paid door, and /.well-known/elysium.json."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import secrets
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import web as web_mod  # noqa: E402
from tools.hosted_gateway.billing import (  # noqa: E402
    DEFAULT_ELYSIUM_PAY_TO,
    ElysiumPaidDoor,
    LightningInvoiceBackend,
    PaymentLedger,
)
from tools.hosted_gateway.server import HostedGatewayApp  # noqa: E402
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402


def _http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    out_h = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, out_h, data


def test_all_five_ln_providers() -> None:
    pre = secrets.token_bytes(32)
    ph = hashlib.sha256(pre).hexdigest()
    pre_hex = pre.hex()
    ph_b64 = base64.b64encode(bytes.fromhex(ph)).decode("ascii")
    pre_b64 = base64.b64encode(pre).decode("ascii")

    # 1. phoenixd
    def mock_phoenix(url, method="GET", **_kw):
        if url.endswith("/createinvoice"):
            return {"paymentHash": ph, "serialized": "lnbc250n1phoenixreal"}
        return {"isPaid": True, "preimage": pre_hex}

    with tempfile.TemporaryDirectory() as td:
        b = LightningInvoiceBackend(provider="phoenixd", http_fn=mock_phoenix)
        led = PaymentLedger(Path(td) / "phx.db", ln_backend=b)
        inv = led.create_invoice(25, "test")
        assert inv["ln_live"] is True and inv["provider"] == "phoenixd" and inv["bolt11"] == "lnbc250n1phoenixreal"
        # Real LN preimage verifies cryptographically even while row status is 'pending'
        ok, why, amt = led.verify_and_consume_l402(auth_header=f"L402 {inv['macaroon']}:{pre_hex}", min_sats=25)
        assert ok and why == "ok" and amt == 25
        # Single-use replay MUST fail
        ok2, why2, _ = led.verify_and_consume_l402(auth_header=f"L402 {inv['macaroon']}:{pre_hex}", min_sats=25)
        assert not ok2 and why2 == "invoice_already_consumed"

    # 2. lnd
    orig_lnd_mac = os.environ.get("AICHAT_LND_MACAROON_HEX")
    os.environ["AICHAT_LND_MACAROON_HEX"] = "deadbeef"
    try:
        def mock_lnd(url, method="GET", **_kw):
            if url.endswith("/v1/invoices"):
                return {"r_hash": ph_b64, "payment_request": "lnbc250n1lndreal"}
            return {"settled": True, "r_preimage": pre_b64}

        with tempfile.TemporaryDirectory() as td:
            b = LightningInvoiceBackend(provider="lnd", http_fn=mock_lnd)
            led = PaymentLedger(Path(td) / "lnd.db", ln_backend=b)
            inv = led.create_invoice(25, "test")
            assert inv["ln_live"] is True and inv["provider"] == "lnd" and inv["payment_hash"] == ph
            st = led.get_invoice_status(ph)
            assert st is not None and st["settled"] is True and st["l402_token"].endswith(":" + pre_hex)
    finally:
        if orig_lnd_mac is None:
            os.environ.pop("AICHAT_LND_MACAROON_HEX", None)
        else:
            os.environ["AICHAT_LND_MACAROON_HEX"] = orig_lnd_mac

    # 3. lnbits
    def mock_lnbits(url, method="GET", **_kw):
        if url.endswith("/api/v1/payments"):
            return {"payment_hash": ph, "payment_request": "lnbc250n1lnbitsreal", "checking_id": "chk_1"}
        return {"paid": True, "preimage": pre_hex}

    with tempfile.TemporaryDirectory() as td:
        b = LightningInvoiceBackend(provider="lnbits", http_fn=mock_lnbits)
        led = PaymentLedger(Path(td) / "lnb.db", ln_backend=b)
        inv = led.create_invoice(25, "test")
        assert inv["ln_live"] is True and inv["provider"] == "lnbits" and inv["bolt11"] == "lnbc250n1lnbitsreal"
        paid, got_pre = b.check_invoice_paid(ph)
        assert paid and got_pre == pre_hex

    # 4. alby
    def mock_alby(url, method="GET", **_kw):
        if url.endswith("/invoices"):
            return {"payment_hash": ph, "payment_request": "lnbc250n1albyreal"}
        return {"settled": True, "preimage": pre_hex}

    with tempfile.TemporaryDirectory() as td:
        b = LightningInvoiceBackend(provider="alby", http_fn=mock_alby)
        led = PaymentLedger(Path(td) / "alby.db", ln_backend=b)
        inv = led.create_invoice(25, "test")
        assert inv["ln_live"] is True and inv["provider"] == "alby" and inv["bolt11"] == "lnbc250n1albyreal"

    # 5. strike (poll-only settlement token flow)
    def mock_strike(url, method="GET", **_kw):
        if url.endswith("/v1/invoices"):
            return {"invoiceId": "strk-inv-123"}
        if url.endswith("/quote"):
            return {"lnInvoice": "lnbc250n1strikereal"}
        return {"invoiceId": "strk-inv-123", "state": "PAID"}

    with tempfile.TemporaryDirectory() as td:
        b = LightningInvoiceBackend(provider="strike", http_fn=mock_strike)
        led = PaymentLedger(Path(td) / "strike.db", ln_backend=b)
        inv = led.create_invoice(25, "test")
        assert inv["ln_live"] is True and inv["provider"] == "strike" and inv["bolt11"] == "lnbc250n1strikereal"
        st = led.get_invoice_status(inv["payment_hash"])
        assert st is not None and st["settled"] is True and st.get("l402_token")
        ok, why, amt = led.verify_and_consume_l402(auth_header=f"L402 {st['l402_token']}", min_sats=25)
        assert ok and why == "ok" and amt == 25
    print("PASS 1: All 5 Lightning L402 providers (phoenixd, lnd, lnbits, alby, strike) verified")


def test_elysium_paid_door_and_http_endpoints() -> None:
    good_tx = "0x" + ("ab" * 32)
    underpaid_tx = "0x" + ("cd" * 32)
    wrong_to_tx = "0x" + ("ef" * 32)
    reverted_tx = "0x" + ("11" * 32)
    bound_memo: list[str] = ["0x"]

    def mock_rpc(method: str, params: list) -> dict | None:
        txh = str(params[0]).lower()
        if method == "eth_getTransactionByHash":
            if txh == good_tx:
                return {"from": "0x" + ("22" * 20), "to": DEFAULT_ELYSIUM_PAY_TO, "value": hex(250_000_000_000_000), "input": bound_memo[0]}
            if txh == underpaid_tx:
                return {"from": "0x" + ("22" * 20), "to": DEFAULT_ELYSIUM_PAY_TO, "value": hex(1_000), "input": "0x"}
            if txh == wrong_to_tx:
                return {"from": "0x" + ("22" * 20), "to": "0x" + ("99" * 20), "value": hex(500_000_000_000_000), "input": "0x"}
            if txh == reverted_tx:
                return {"from": "0x" + ("22" * 20), "to": DEFAULT_ELYSIUM_PAY_TO, "value": hex(500_000_000_000_000), "input": "0x"}
            return None
        if method == "eth_getTransactionReceipt":
            if txh == reverted_tx:
                return {"status": "0x0", "blockNumber": "0x10"}
            if txh in (good_tx, underpaid_tx, wrong_to_tx):
                return {"status": "0x1", "blockNumber": "0x2a"}
            return None
        return None

    with tempfile.TemporaryDirectory() as td:
        orig_gw = web_mod.HOSTED_GATEWAY[0]
        ely = ElysiumPaidDoor(enabled=True, pay_to=DEFAULT_ELYSIUM_PAY_TO, min_wei=200_000_000_000_000, rpc_call=mock_rpc)
        app = HostedGatewayApp(
            db_path=Path(td) / "ely.db",
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            allow_unauthenticated_workers=True,
            ln_backend=LightningInvoiceBackend(provider="stub"),
            elysium_door=ely,
        )
        web_mod.HOSTED_GATEWAY[0] = app
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web_mod.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def mock_infer(_job):
            yield {"type": "delta", "content": "paid-door-ok"}
            yield {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}}

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="w1",
            models=["staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"],
            infer_fn=mock_infer,
        )
        threading.Thread(target=worker.run_once, daemon=True).start()
        dl = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < dl:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 1

        try:
            # /v1/l402/status + /.well-known/elysium.json
            st, _, raw = _http_req(port, "GET", "/v1/l402/status")
            assert st == 200
            ls = json.loads(raw)
            assert ls["ok"] is True and ls["lightning"]["live"] is False and ls["elysium_hype"]["live"] is True
            assert ls["any_paid_door_live"] is True

            st, _, raw = _http_req(port, "GET", "/.well-known/elysium.json")
            assert st == 200
            wk = json.loads(raw)
            assert wk["chain_id"] == 99901 and wk["token"]["symbol"] == "NOFLOWERS"

            # 402 challenge returns macaroon + payment_hash + elysium_door
            st, _, raw = _http_req(port, "POST", "/v1/chat/completions", {"model": "auto", "messages": [{"role": "user", "content": "hi"}]})
            assert st == 402
            p402 = json.loads(raw)
            assert p402["ln_live"] is False and p402["elysium_door"]["live"] is True
            mac = p402["invoice"]["macaroon"]
            bound_memo[0] = "0x" + p402["invoice"]["payment_hash"]

            # Underpaid / wrong recipient / reverted all fail with 402
            for bad in (underpaid_tx, wrong_to_tx, reverted_tx):
                st_b, _, _ = _http_req(
                    port,
                    "POST",
                    "/v1/chat/completions",
                    {"model": "auto", "messages": [{"role": "user", "content": "hi"}]},
                    headers={"Authorization": f"L402-Elysium {mac}:{bad}"},
                )
                assert st_b == 402, f"Expected 402 for {bad}, got {st_b}"

            # Valid mined Elysium tx unlocks paid tier once
            st_ok, hdrs_ok, raw_ok = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "auto", "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": f"L402-Elysium {mac}:{good_tx}"},
            )
            assert st_ok == 200 and hdrs_ok.get("x-aichat-rail") == "elysium_hype_l402"
            assert hdrs_ok.get("x-aichat-tx-hash") == good_tx
            assert json.loads(raw_ok)["choices"][0]["message"]["content"] == "paid-door-ok"

            # Replay of same Elysium tx MUST fail with 402
            st_rep, _, raw_rep = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "auto", "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": f"L402-Elysium {mac}:{good_tx}"},
            )
            assert st_rep == 402 and "already_consumed" in raw_rep.decode("utf-8")
            print("PASS 2: Elysium 99901 HYPE paid door + /v1/l402/status + /.well-known/elysium.json verified")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()
            web_mod.HOSTED_GATEWAY[0] = orig_gw


def test_worker_pool_queues_when_single_worker_busy() -> None:
    """Two concurrent chats against a max_concurrent=1 WS worker MUST both succeed via queue."""
    import threading
    from tools.hosted_gateway.worker_pool import ConnectedWorker, WorkerPool

    class _FakeWS:
        def __init__(self, pool: WorkerPool) -> None:
            self.pool = pool

        def send_json(self, msg: dict) -> None:
            jid = msg["job_id"]
            def _reply() -> None:
                time.sleep(0.18)
                with self.pool._lock:
                    q = self.pool._job_queues.get(jid)
                if q is not None:
                    q.put({"type": "delta", "job_id": jid, "content": f"ok:{jid}"})
                    q.put({"type": "done", "job_id": jid, "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
            threading.Thread(target=_reply, daemon=True).start()

    pool = WorkerPool()
    cw = ConnectedWorker(worker_id="solo-1", models=["m/test"], ws=_FakeWS(pool), max_concurrent=1)  # type: ignore[arg-type]
    with pool._cond:
        pool._workers["solo-1"] = cw

    results: list[str] = []
    errors: list[Exception] = []

    def _run() -> None:
        try:
            wid, it = pool.stream_chat(model_id="m/test", messages=[{"role": "user", "content": "hi"}], max_tokens=16, timeout=5.0)
            chunks = [ev.get("content", "") for ev in it if ev.get("type") == "delta"]
            results.append(f"{wid}:{''.join(chunks)}")
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_run)
    t2 = threading.Thread(target=_run)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not errors, f"Concurrent requests failed: {errors}"
    assert len(results) == 2 and all(r.startswith("solo-1:ok:") for r in results), results

    # Missing model still fails fast without waiting
    t0 = time.monotonic()
    try:
        pool.stream_chat(model_id="m/missing", messages=[{"role": "user", "content": "hi"}], max_tokens=16)
        raise AssertionError("Expected RuntimeError for missing model")
    except RuntimeError as exc:
        assert "no_live_worker_for_model:m/missing" in str(exc)
        assert (time.monotonic() - t0) < 0.5
    print("PASS 3: WorkerPool concurrency queue (max_concurrent=1) + fast-fail missing model verified")


def main() -> None:
    test_all_five_ln_providers()
    test_elysium_paid_door_and_http_endpoints()
    test_worker_pool_queues_when_single_worker_busy()
    print("ALL_L402_PAID_DOORS_TESTS_PASSED")


if __name__ == "__main__":
    main()
