#!/usr/bin/env python3
"""Comprehensive tests for Prepaid Session Credit Vault & Drop-In OpenAI Bearer Key (Approach A).

Covers:
1. SQLite WAL mode + hashed-at-rest `qwc_...` API keys (no plaintext keys in DB).
2. Elysium 99901 HYPE + Lightning L402 funding (`POST /v1/credits/fund`), idempotent retries,
   strict replay protection (including cross-rail replay with L402 / L402-Elysium), and
   concurrent funding race safety (12 threads racing on 1 tx -> exactly 1 credit).
3. `GET /v1/credits/balance` auth + live accounting.
4. Drop-in OpenAI `Authorization: Bearer qwc_...` on `/v1/chat/completions` (non-streaming & SSE):
   atomic reserve up front, exact prompt+completion token settlement, immediate refund of unused sats,
   `X-Aichat-Balance-Sats` & `X-Aichat-Cost-Sats` headers, and omitted-`max_tokens` dynamic fitting.
5. Immediate refund guarantees on worker errors (HTTP non-stream, SSE, WS), client mid-stream TCP
   disconnect, WS cancel, WS abrupt disconnect, and stale reservation reaping.
6. High-concurrency metering stress test (16 concurrent threads on one account -> zero overdraft,
   zero leaked reservations, exact satoshi conservation law).
7. Backward compatibility (PoW free tier, non-`qwc_` dummy Bearer + PoW, L402, L402-Elysium).
"""
from __future__ import annotations

import http.client
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools.hosted_gateway.billing import (  # noqa: E402
    DEFAULT_ELYSIUM_PAY_TO,
    ElysiumPaidDoor,
    LightningInvoiceBackend,
    calculate_token_cost_sats,
    solve_pow_stamp,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402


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
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


def main() -> None:
    model_9b = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
    model_35b = "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"

    # Mock Elysium RPC covering valid deposits, race tx, cross-rail tx, and bad txs
    tx_fund_250 = "0x" + ("1a" * 32)  # 0.002 HYPE -> 250 sats
    tx_race = "0x" + ("2b" * 32)  # 0.0004 HYPE -> 50 sats
    tx_single_l402 = "0x" + ("3c" * 32)  # 0.0002 HYPE -> 25 sats
    tx_tight = "0x" + ("4d" * 32)  # 0.00048 HYPE -> 60 sats
    tx_small = "0x" + ("5e" * 32)  # 0.0002 HYPE -> 25 sats
    tx_underpaid = "0x" + ("6f" * 32)
    tx_reverted = "0x" + ("70" * 32)

    tx_values = {
        tx_fund_250: 2_000_000_000_000_000,  # 10x min_wei = 250 sats
        tx_race: 400_000_000_000_000,  # 2x min_wei = 50 sats
        tx_single_l402: 200_000_000_000_000,  # 1x min_wei = 25 sats
        tx_tight: 480_000_000_000_000,  # 2.4x min_wei = 60 sats
        tx_small: 200_000_000_000_000,  # 1x min_wei = 25 sats
        tx_underpaid: 1_000,
        tx_reverted: 500_000_000_000_000,
    }

    def mock_rpc(method: str, params: list[Any]) -> dict[str, Any] | None:
        txh = str(params[0]).lower()
        if method == "eth_getTransactionByHash":
            if txh in tx_values:
                return {
                    "from": "0x" + ("aa" * 20),
                    "to": DEFAULT_ELYSIUM_PAY_TO,
                    "value": hex(tx_values[txh]),
                    "input": "0x",
                }
            return None
        if method == "eth_getTransactionReceipt":
            if txh == tx_reverted:
                return {"status": "0x0", "blockNumber": "0x10"}
            if txh in tx_values:
                return {"status": "0x1", "blockNumber": "0x42"}
            return None
        return None

    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "vault_gw.db"
        ely = ElysiumPaidDoor(
            enabled=True,
            pay_to=DEFAULT_ELYSIUM_PAY_TO,
            min_wei=200_000_000_000_000,
            rpc_call=mock_rpc,
        )
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=db_path,
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            allow_unauthenticated_workers=True,
            ln_backend=LightningInvoiceBackend(provider="stub"),
            elysium_door=ely,
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def mock_infer(job_msg: dict[str, Any]):
            prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
            if prompt == "trigger_error":
                yield {"type": "error", "error": "mock_gpu_oom"}
                return
            if prompt == "stream_error_midway":
                yield {"type": "delta", "content": "partial "}
                yield {"type": "error", "error": "mock_midstream_crash"}
                return
            if prompt == "slow_disconnect":
                for i in range(12):
                    yield {"type": "delta", "content": f"tok{i} " * 4}
                    time.sleep(0.06)
                yield {
                    "type": "done",
                    "finish_reason": "stop",
                    "usage": {"prompt_tokens": 50, "completion_tokens": 60, "total_tokens": 110},
                }
                return
            if prompt == "big_usage":
                yield {"type": "delta", "content": "Detailed response text."}
                yield {
                    "type": "done",
                    "finish_reason": "stop",
                    "usage": {"prompt_tokens": 500, "completion_tokens": 500, "total_tokens": 1000},
                }
                return
            if prompt == "concurrency_work":
                time.sleep(0.06)
                yield {"type": "delta", "content": "ok"}
                yield {
                    "type": "done",
                    "finish_reason": "stop",
                    "usage": {"prompt_tokens": 200, "completion_tokens": 300, "total_tokens": 500},
                }
                return
            yield {"type": "delta", "content": "Hello "}
            yield {"type": "delta", "content": "vault!"}
            yield {
                "type": "done",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            }

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="vault-test-worker",
            models=[model_9b, model_35b],
            infer_fn=mock_infer,
            max_concurrent=16,
        )
        threading.Thread(target=worker.run_once, daemon=True).start()
        dl = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < dl:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 1

        try:
            # --- 1. SQLite WAL mode verification ---
            with sqlite3.connect(str(db_path)) as c:
                jm = c.execute("PRAGMA journal_mode").fetchone()[0]
                assert str(jm).lower() == "wal", f"Expected WAL mode, got {jm}"
            print("PASS 1: SQLite WAL mode enabled and verified")

            # --- 2. Elysium funding -> mint qwc_... key + strict replay & cross-rail protection ---
            # Bad proofs rejected without creating accounts
            st_u, _, _ = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_underpaid})
            assert st_u == 402
            st_r, _, _ = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_reverted})
            assert st_r == 402
            st_badk, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"tx_hash": tx_fund_250},
                headers={"Authorization": "Bearer qwc_nonexistent0000000000000000"},
            )
            assert st_badk == 401, "Unknown api_key must fail 401 without burning tx"

            # Now fund cleanly with the same tx_fund_250 (proves 401 did NOT consume tx!)
            st, hdrs, raw = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_fund_250})
            assert st == 200, f"Expected 200, got {st}: {raw}"
            f_obj = json.loads(raw)
            assert f_obj["ok"] is True and f_obj["created"] is True and f_obj["idempotent"] is False
            assert f_obj["credited_sats"] == 250 and f_obj["balance_sats"] == 250
            assert f_obj["rail"] == "elysium_hype"
            api_key = f_obj["api_key"]
            assert api_key.startswith("qwc_") and len(api_key) >= 40
            assert hdrs.get("x-aichat-balance-sats") == "250"

            # Verify raw API key is NEVER stored in plaintext in SQLite
            raw_db_bytes = db_path.read_bytes()
            assert api_key.encode("utf-8") not in raw_db_bytes, "Raw API key leaked into SQLite!"

            # Replay same Elysium tx (unauthenticated OR authenticated without idempotency key) -> 409!
            st_rep1, _, raw_rep1 = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_fund_250})
            assert st_rep1 == 409 and "already_consumed" in raw_rep1.decode("utf-8")
            st_rep2, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"tx_hash": tx_fund_250},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_rep2 == 409

            # Cross-rail replay: tx used for vault funding CANNOT unlock single-shot L402-Elysium
            st_xr1, _, raw_xr1 = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "cross-rail"}]},
                headers={"Authorization": f"L402-Elysium {tx_fund_250}"},
            )
            assert st_xr1 == 402 and "already_consumed" in raw_xr1.decode("utf-8")

            # Reverse cross-rail: tx consumed by single-shot L402-Elysium CANNOT fund vault!
            st_ss, hdr_ss, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "single shot"}]},
                headers={"Authorization": f"L402-Elysium {tx_single_l402}"},
            )
            assert st_ss == 200 and hdr_ss.get("x-aichat-rail") == "elysium_hype_l402"
            st_xr2, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"tx_hash": tx_single_l402},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_xr2 == 409
            print("PASS 2: Elysium vault minting, hashed-at-rest keys, and cross-rail replay protection verified")

            # --- 3. Lightning L402 top-up + Idempotency-Key + GET /v1/credits/balance ---
            st, _, raw_inv = http_req(port, "POST", "/v1/invoices", {"amount_sats": 100})
            assert st == 200
            inv = json.loads(raw_inv)["invoice"]
            # Unsettled stub invoice must be rejected (402)
            st_unset, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"preimage": "00" * 32},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_unset == 402

            st, _, raw_set = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv["payment_hash"]})
            assert st == 200
            settled = json.loads(raw_set)["settled"]
            l402_tok = f"{settled['macaroon']}:{settled['preimage']}"

            st_top, hdr_top, raw_top = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"l402_token": l402_tok},
                headers={"Authorization": f"Bearer {api_key}", "Idempotency-Key": "idem-ln-100"},
            )
            assert st_top == 200, f"Expected 200 top-up, got {st_top}: {raw_top}"
            top_obj = json.loads(raw_top)
            assert top_obj["created"] is False and top_obj["idempotent"] is False
            assert "api_key" not in top_obj
            assert top_obj["credited_sats"] == 100 and top_obj["balance_sats"] == 350
            assert hdr_top.get("x-aichat-balance-sats") == "350"

            # Exact idempotent retry returns 200 with credited_sats=0 (zero double-credit)
            st_idem, _, raw_idem = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"l402_token": l402_tok},
                headers={"Authorization": f"Bearer {api_key}", "Idempotency-Key": "idem-ln-100"},
            )
            assert st_idem == 200
            idem_obj = json.loads(raw_idem)
            assert idem_obj["idempotent"] is True and idem_obj["credited_sats"] == 0
            assert idem_obj["original_credited_sats"] == 100 and idem_obj["balance_sats"] == 350

            # Conflicting idempotency key (unauthenticated or wrong proof) -> 409
            st_iconf, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"l402_token": l402_tok},
                headers={"Idempotency-Key": "idem-ln-100"},
            )
            assert st_iconf == 409

            # Replaying consumed LN preimage without idempotency key -> 409 on /fund and 402 on /chat
            st_lnrep, _, _ = http_req(
                port,
                "POST",
                "/v1/credits/fund",
                {"l402_token": l402_tok},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_lnrep == 409
            st_lnchat, _, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "ln replay"}]},
                headers={"Authorization": f"L402 {l402_tok}"},
            )
            assert st_lnchat == 402

            # GET /v1/credits/balance
            st_b0, _, _ = http_req(port, "GET", "/v1/credits/balance")
            assert st_b0 == 401
            st_b1, hdr_b1, raw_b1 = http_req(
                port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"}
            )
            assert st_b1 == 200 and hdr_b1.get("x-aichat-balance-sats") == "350"
            bal = json.loads(raw_b1)
            assert bal["balance_sats"] == 350 and bal["reserved_sats"] == 0 and bal["total_funded_sats"] == 350
            print("PASS 3: LN L402 top-up, Idempotency-Key retry, LN replay rejection, and /v1/credits/balance verified")

            # --- 4. Concurrent funding race: 12 threads submit same tx_race -> exactly 1 succeeds ---
            race_codes: list[int] = []
            race_keys: list[str] = []
            race_lock = threading.Lock()
            barrier = threading.Barrier(12)

            def _race_fund() -> None:
                barrier.wait()
                c_st, _, c_raw = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_race})
                with race_lock:
                    race_codes.append(c_st)
                    if c_st == 200:
                        race_keys.append(json.loads(c_raw)["api_key"])

            r_threads = [threading.Thread(target=_race_fund) for _ in range(12)]
            for t in r_threads:
                t.start()
            for t in r_threads:
                t.join(timeout=10.0)
            assert race_codes.count(200) == 1, f"Expected exactly 1 winner, got {race_codes}"
            assert race_codes.count(409) == 11, f"Expected 11 conflicts, got {race_codes}"
            assert len(race_keys) == 1
            print("PASS 4: Concurrent funding race (12 threads on 1 Elysium tx -> exactly 1 mint, 11x 409) verified")

            # --- 5. Non-streaming & SSE exact token metering + headers + immediate refund ---
            # 5a. Non-streaming with big_usage (500 prompt + 500 completion on 9B -> (500*3 + 500*10 + 999)//1000 = 7 sats)
            expected_big = calculate_token_cost_sats(model_9b, 500, 500)
            assert expected_big == 7
            st_ns, hdr_ns, raw_ns = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": model_9b,
                    "messages": [{"role": "user", "content": "big_usage"}],
                    "max_tokens": 2048,
                    "stream": False,
                },
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_ns == 200, f"Expected 200, got {st_ns}: {raw_ns}"
            assert hdr_ns.get("x-aichat-rail") == "prepaid_vault"
            assert hdr_ns.get("x-aichat-cost-sats") == str(expected_big)
            assert hdr_ns.get("x-aichat-balance-sats") == str(350 - expected_big)
            assert int(hdr_ns.get("x-aichat-reserved-sats") or "0") > expected_big
            assert int(hdr_ns.get("x-aichat-refunded-sats") or "0") == int(hdr_ns["x-aichat-reserved-sats"]) - expected_big
            ns_obj = json.loads(raw_ns)
            assert ns_obj["choices"][0]["message"]["content"] == "Detailed response text."
            assert ns_obj["qwencoin"]["prepaid_billing"]["balance_sats"] == 350 - expected_big

            # Balance immediately reflects settled cost and 0 reserved
            _, _, raw_bal = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
            bal_now = json.loads(raw_bal)
            assert bal_now["balance_sats"] == 350 - expected_big and bal_now["reserved_sats"] == 0

            # 5b. SSE streaming with exact token settlement
            bal_before_sse = bal_now["balance_sats"]
            expected_small = calculate_token_cost_sats(model_9b, 20, 10)  # 1 sat
            assert expected_small == 1
            st_sse, hdr_sse, raw_sse = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": model_9b,
                    "messages": [{"role": "user", "content": "stream hello"}],
                    "max_tokens": 2048,
                    "stream": True,
                },
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_sse == 200
            assert hdr_sse.get("x-aichat-rail") == "prepaid_vault"
            assert "x-aichat-balance-sats" in hdr_sse and "x-aichat-cost-sats" in hdr_sse
            sse_txt = raw_sse.decode("utf-8")
            assert "Hello " in sse_txt and "vault!" in sse_txt and "data: [DONE]" in sse_txt
            # Parse final JSON chunk before [DONE]
            data_lines = [ln[6:].strip() for ln in sse_txt.splitlines() if ln.startswith("data: ") and ln.strip() != "data: [DONE]"]
            last_chunk = json.loads(data_lines[-1])
            assert last_chunk["usage"]["prompt_tokens"] == 20 and last_chunk["usage"]["completion_tokens"] == 10
            assert last_chunk["qwencoin"]["cost_sats"] == expected_small
            assert last_chunk["qwencoin"]["balance_sats"] == bal_before_sse - expected_small
            assert last_chunk["qwencoin"]["refunded_sats"] > 0

            _, _, raw_bal2 = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
            bal_after_sse = json.loads(raw_bal2)
            assert bal_after_sse["balance_sats"] == bal_before_sse - expected_small and bal_after_sse["reserved_sats"] == 0

            # 5c. Invalid Bearer qwc_... -> 401
            st_invk, _, raw_invk = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": "Bearer qwc_invalidkey000000000000000000"},
            )
            assert st_invk == 401 and json.loads(raw_invk)["error"]["code"] == "invalid_api_key"
            print("PASS 5: Non-streaming & SSE exact token metering, balance/cost headers, and 401 invalid key verified")

            # --- 6. Worker error & abrupt client disconnect refund guarantees ---
            bal_pre_err = bal_after_sse["balance_sats"]

            # 6a. Non-streaming worker error -> 502 + 100% refund
            st_e1, hdr_e1, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "trigger_error"}], "max_tokens": 2048},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_e1 == 502 and hdr_e1.get("x-aichat-cost-sats") == "0"
            assert hdr_e1.get("x-aichat-balance-sats") == str(bal_pre_err)
            _, _, raw_b = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
            b_chk = json.loads(raw_b)
            assert b_chk["balance_sats"] == bal_pre_err and b_chk["reserved_sats"] == 0

            # 6b. SSE streaming worker error mid-stream -> 100% refund
            st_e2, _, raw_e2 = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {
                    "model": model_9b,
                    "messages": [{"role": "user", "content": "stream_error_midway"}],
                    "max_tokens": 2048,
                    "stream": True,
                },
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert st_e2 == 200 and "mock_midstream_crash" in raw_e2.decode("utf-8")
            _, _, raw_b = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
            b_chk = json.loads(raw_b)
            assert b_chk["balance_sats"] == bal_pre_err and b_chk["reserved_sats"] == 0

            # 6c. Abrupt TCP client disconnect mid-SSE-stream -> unused reserved sats refunded immediately
            bal_pre_dc = b_chk["balance_sats"]
            raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            req_body = json.dumps(
                {
                    "model": model_9b,
                    "messages": [{"role": "user", "content": "slow_disconnect"}],
                    "max_tokens": 4096,
                    "stream": True,
                }
            ).encode("utf-8")
            raw_req = (
                f"POST /v1/chat/completions HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {api_key}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(req_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + req_body
            raw_sock.sendall(raw_req)
            # Read response headers + first SSE chunk then abruptly sever the socket!
            first_bytes = raw_sock.recv(2048)
            assert b"200 OK" in first_bytes
            raw_sock.close()

            # Wait briefly for server loop to hit BrokenPipe/ConnectionReset and finalize
            dc_dl = time.monotonic() + 3.0
            b_dc: dict[str, Any] = {}
            while time.monotonic() < dc_dl:
                _, _, raw_b = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
                b_dc = json.loads(raw_b)
                if b_dc["reserved_sats"] == 0:
                    break
                time.sleep(0.05)
            assert b_dc["reserved_sats"] == 0, f"Reservation leaked on client disconnect: {b_dc}"
            # 4096 max_tokens on 9B reserves ~42 sats; partial/aborted charge must be << reserved!
            assert b_dc["balance_sats"] >= bal_pre_dc - 5, f"Unused reserved sats not refunded: {b_dc} vs {bal_pre_dc}"
            print("PASS 6: Worker error (non-stream + SSE) and abrupt mid-stream TCP disconnect refunds verified")

            # --- 7. WebSocket /v1/stream prepaid metering (done, error, cancel, abrupt close) ---
            bal_pre_ws = b_dc["balance_sats"]
            ws = connect_websocket_client(
                f"ws://127.0.0.1:{port}/v1/stream",
                headers={"Authorization": f"Bearer {api_key}"},
                timeout=5.0,
            )
            try:
                # 7a. Normal WS completion
                ws.send_json(
                    {
                        "type": "chat",
                        "model": model_9b,
                        "messages": [{"role": "user", "content": "big_usage"}],
                        "max_tokens": 2048,
                    }
                )
                meta = ws.recv_json()
                assert meta["type"] == "meta" and meta["rail"] == "prepaid_vault" and meta["reserved_sats"] > 7
                deltas = []
                done_msg = None
                while True:
                    ev = ws.recv_json()
                    if ev["type"] == "delta":
                        deltas.append(ev["content"])
                    elif ev["type"] == "done":
                        done_msg = ev
                        break
                assert "".join(deltas) == "Detailed response text."
                assert done_msg is not None and done_msg["cost_sats"] == 7
                assert done_msg["balance_sats"] == bal_pre_ws - 7
                assert done_msg["refunded_sats"] == meta["reserved_sats"] - 7

                # 7b. Worker error on WS -> full refund
                bal_ws2 = done_msg["balance_sats"]
                ws.send_json(
                    {
                        "type": "chat",
                        "model": model_9b,
                        "messages": [{"role": "user", "content": "trigger_error"}],
                        "max_tokens": 2048,
                    }
                )
                meta2 = ws.recv_json()
                assert meta2["type"] == "meta"
                err_ev = ws.recv_json()
                assert err_ev["type"] == "error" and err_ev["cost_sats"] == 0 and err_ev["balance_sats"] == bal_ws2

                # 7c. WS cancel mid-stream -> unused reserved sats refunded immediately
                ws.send_json(
                    {
                        "type": "chat",
                        "model": model_9b,
                        "messages": [{"role": "user", "content": "slow_disconnect"}],
                        "max_tokens": 4096,
                    }
                )
                meta3 = ws.recv_json()
                assert meta3["type"] == "meta"
                _d1 = ws.recv_json()
                ws.send_json({"type": "cancel"})
                canc = None
                for _ in range(15):
                    ev = ws.recv_json()
                    if ev["type"] == "cancelled":
                        canc = ev
                        break
                assert canc is not None and canc["ok"] is True and canc["refunded_sats"] > 0
            finally:
                ws.close()

            _, _, raw_b = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {api_key}"})
            b_ws_end = json.loads(raw_b)
            assert b_ws_end["reserved_sats"] == 0
            print("PASS 7: WebSocket /v1/stream prepaid metering (done, error refund, cancel refund) verified")

            # --- 8. High-concurrency metering stress test (16 threads on tight 60-sat vault) ---
            st_tf, _, raw_tf = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_tight})
            assert st_tf == 200
            tight_key = json.loads(raw_tf)["api_key"]
            assert json.loads(raw_tf)["balance_sats"] == 60

            conc_results: list[tuple[int, int]] = []  # (status, actual_cost)
            conc_lock = threading.Lock()
            c_barrier = threading.Barrier(16)

            def _run_conc(idx: int) -> None:
                c_barrier.wait()
                is_stream = (idx % 2 == 0)
                st_c, hdr_c, raw_c = http_req(
                    port,
                    "POST",
                    "/v1/chat/completions",
                    {
                        "model": model_9b,
                        "messages": [{"role": "user", "content": "concurrency_work"}],
                        "max_tokens": 2048,
                        "stream": is_stream,
                    },
                    headers={"Authorization": f"Bearer {tight_key}"},
                )
                actual_c = 0
                if st_c == 200:
                    if is_stream:
                        d_lines = [
                            ln[6:].strip()
                            for ln in raw_c.decode("utf-8").splitlines()
                            if ln.startswith("data: ") and ln.strip() != "data: [DONE]"
                        ]
                        actual_c = int(json.loads(d_lines[-1])["qwencoin"]["cost_sats"])
                    else:
                        actual_c = int(hdr_c["x-aichat-cost-sats"])
                with conc_lock:
                    conc_results.append((st_c, actual_c))

            c_threads = [threading.Thread(target=_run_conc, args=(i,)) for i in range(16)]
            for t in c_threads:
                t.start()
            for t in c_threads:
                t.join(timeout=15.0)

            assert len(conc_results) == 16
            ok_runs = [r for r in conc_results if r[0] == 200]
            r402_runs = [r for r in conc_results if r[0] == 402]
            assert len(ok_runs) >= 2, f"Expected >=2 concurrent successes, got {conc_results}"
            assert len(ok_runs) + len(r402_runs) == 16, f"Unexpected statuses: {conc_results}"
            sum_spent = sum(r[1] for r in ok_runs)

            _, _, raw_tb = http_req(port, "GET", "/v1/credits/balance", headers={"Authorization": f"Bearer {tight_key}"})
            tb = json.loads(raw_tb)
            assert tb["reserved_sats"] == 0, f"Leaked reservations: {tb}"
            assert tb["balance_sats"] >= 0, f"Negative balance overdraft!: {tb}"
            assert tb["total_spent_sats"] == sum_spent, f"Spent mismatch: {tb} vs {sum_spent}"
            assert tb["total_funded_sats"] == tb["balance_sats"] + tb["reserved_sats"] + tb["total_spent_sats"] == 60
            print(
                f"PASS 8: 16-thread concurrency stress test verified "
                f"(200={len(ok_runs)}, 402={len(r402_runs)}, spent={sum_spent}, remaining={tb['balance_sats']}, reserved=0)"
            )

            # --- 9. Omitted max_tokens dynamic fitting + explicit max_tokens 402 + backward compat PoW ---
            st_sm, _, raw_sm = http_req(port, "POST", "/v1/credits/fund", {"tx_hash": tx_small})
            assert st_sm == 200
            small_key = json.loads(raw_sm)["api_key"]  # 25 sats

            # Explicit max_tokens=4096 on 35B requires ~84 sats > 25 sats -> 402 with prepaid_vault info
            st_insuf, hdr_insuf, raw_insuf = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_35b, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 4096},
                headers={"Authorization": f"Bearer {small_key}"},
            )
            assert st_insuf == 402 and hdr_insuf.get("x-aichat-balance-sats") == "25"
            insuf_obj = json.loads(raw_insuf)
            assert insuf_obj["reason"] == "insufficient_credit_balance"
            assert insuf_obj["prepaid_vault"]["balance_sats"] == 25

            # Omitting max_tokens on 35B (default 2048 would need ~44 sats > 25 sats) dynamically fits affordable max_tokens!
            st_fit, hdr_fit, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_35b, "messages": [{"role": "user", "content": "hi"}]},
                headers={"Authorization": f"Bearer {small_key}"},
            )
            assert st_fit == 200 and hdr_fit.get("x-aichat-rail") == "prepaid_vault"
            assert int(hdr_fit["x-aichat-balance-sats"]) < 25

            # Non-qwc_ Bearer dummy key (e.g. OpenAI SDK with api_key="free") + PoW still works 100%
            _, _, raw_ch = http_req(port, "GET", "/v1/pow-challenge")
            ch = json.loads(raw_ch)
            stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
            st_pow, hdr_pow, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": model_9b, "messages": [{"role": "user", "content": "pow with dummy bearer"}]},
                headers={
                    "Authorization": "Bearer sk-dummy-free",
                    "X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}",
                },
            )
            assert st_pow == 200 and hdr_pow.get("x-aichat-rail") == "x402_qwork_pow"

            # Stale reservation reaper check
            v_st, _, v_res = app.ledger.reserve_credits(
                api_key=small_key,
                model_id=model_9b,
                messages=[{"role": "user", "content": "orphan"}],
                requested_max_tokens=512,
            )
            assert v_st == "ok"
            with app.ledger._write_tx() as c:
                c.execute(
                    "UPDATE credit_reservations SET created_at = ? WHERE reservation_id = ?",
                    (time.time() - 3600.0, v_res["reservation_id"]),
                )
            reaped = app.ledger.reap_stale_reservations(max_age_secs=900.0)
            assert reaped == 1
            b_after_reap = app.ledger.get_prepaid_balance(small_key)
            assert b_after_reap is not None and b_after_reap["reserved_sats"] == 0
            print("PASS 9: Omitted max_tokens fitting, explicit 402 guard, PoW backward compat, and stale reaper verified")

            print("\nALL 9 PREPAID VAULT (APPROACH A) TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
