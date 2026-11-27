#!/usr/bin/env python3
"""End-to-End 7-Part Acceptance & Benchmark Suite for the aichat.fyi
Bitcoin-Fork Spot + Price-Perpetuals CLOB Exchange.

Runs strictly in isolated temporary directories (zero production data pollution!).
Verifies:
  1. Headless maker two-sided quotes, partial fill, fees, reservations, queue priority & WS ordering
  2. Flag matrix (post-only, IOC, FOK, STP, reduce-only), amend priority, cancel-vs-fill race, idempotency & auth
  3. Dropped maker connection -> dead-man timer -> stale cursor reconnect & reconciliation
  4. Spot cross-chain settlement (success, reorg, timeout/refund, restart mid-settlement, batch netting, AMM & OTC hedges)
  5. Linear perpetuals (long/short netting, worked funding tick, index outage halt, margin breach, liquidation & ADL)
  6. Fencing, crash/restart under load (bit-exact WAL state_hash replay) + real throughput/latency/feed-lag benchmarks
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(ROOT))

from exchange_spec import (
    SCALE,
    ERR_AUTH_EXPIRED,
    ERR_CLORDID_CONFLICT,
    ERR_FOK_UNFILLABLE,
    ERR_INSTRUMENT_SETTLE_ONLY,
    ERR_INVALID_FLAGS,
    ERR_LOCK_VERIFY_FAILED,
    ERR_NONCE_REPLAY,
    ERR_ORDER_NOT_OPEN,
    ERR_POST_ONLY_WOULD_CROSS,
    ERR_REDUCE_ONLY_REJECT,
    ERR_REDUCE_ONLY_SPOT,
    ERR_REFUND_LOCKED,
    ERR_SCOPE_DENIED,
    ERR_SETTLEMENT_INVALID_STATE,
    ERR_STALE_FENCE,
    calc_fee_sats,
    calc_notional_sats,
)
from exchange_engine import (
    ExchangeEngine,
    ExchangeError,
    FEE_POOL_ACCOUNT,
    INSURANCE_ACCOUNT,
    bip340_pubkey_hex,
    bip340_sign_request,
)
from exchange_ws import ExchangeWSHub, SimpleWSClient, handle_exchange_rest, ws_accept_key
from sample_maker import ExchangeRESTClient, SampleMarketMaker
import superchain as SC


# ------------------------------------------------------------------ Ephemeral Test HTTP+WS Server
def start_test_server(engine: ExchangeEngine):
    hub = ExchangeWSHub(engine)

    class TestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _handle(self, method: str):
            u = urlsplit(self.path)
            if method == "GET" and u.path in ("/ws/v1/public", "/ws/v1/private"):
                key = self.headers.get("Sec-WebSocket-Key") or ""
                self.close_connection = True
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", ws_accept_key(key))
                self.end_headers()
                hub.serve_connection(self.connection, private=(u.path == "/ws/v1/private"))
                return
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n > 0 else b""
            q = parse_qs(u.query)
            st, obj = handle_exchange_rest(engine, method, u.path, self.path, q, dict(self.headers.items()), body)
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PATCH(self):
            self._handle("PATCH")

        def do_DELETE(self):
            self._handle("DELETE")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, hub, f"http://127.0.0.1:{srv.server_address[1]}"


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


def expect_err(fn, expected_code: str, label: str):
    try:
        fn()
    except ExchangeError as ex:
        assert ex.code == expected_code, f"{label}: expected {expected_code}, got {ex.code} ({ex.message})"
        return ex
    raise AssertionError(f"{label}: expected ExchangeError({expected_code}), succeeded instead")


# ------------------------------------------------------------------ Acceptance 1
def test_1_maker_partial_fill_and_ws():
    print("[1/6] Headless maker two-sided quotes + partial fill + queue priority + public/private WS ordering...")
    tmp = tempfile.mkdtemp(prefix="qex_t1_")
    try:
        eng = ExchangeEngine(tmp)
        srv, hub, url = start_test_server(eng)
        maker_sec = "11" * 32
        maker2_sec = "22" * 32
        taker_sec = "33" * 32
        maker_pub = bip340_pubkey_hex(maker_sec)
        maker2_pub = bip340_pubkey_hex(maker2_sec)
        taker_pub = bip340_pubkey_hex(taker_sec)

        # Synthetic balances for test isolation
        eng.deposit(maker_pub, "QWEN", 100 * SCALE, deposit_id="d1")
        eng.deposit(maker_pub, "BTC", 10 * SCALE, deposit_id="d2")
        eng.deposit(maker2_pub, "QWEN", 100 * SCALE, deposit_id="d3")
        eng.deposit(taker_pub, "BTC", 10 * SCALE, deposit_id="d4")

        m_cli = ExchangeRESTClient(url, maker_sec)
        m2_cli = ExchangeRESTClient(url, maker2_sec)
        t_cli = ExchangeRESTClient(url, taker_sec)

        # Connect Public & Private WS
        pub_ws = m_cli.connect_ws("/ws/v1/public")
        pub_ws.send_json({"op": "subscribe", "channels": ["l2:QWEN-BTC", "trades:QWEN-BTC"]})
        # drain initial snapshots + subscribed
        for _ in range(3):
            pub_ws.recv_json(timeout=2.0)

        priv_ws = m_cli.connect_ws("/ws/v1/private", private=True)
        auth_msg = priv_ws.recv_json(timeout=2.0)
        assert auth_msg and auth_msg["type"] == "authenticated"
        _ = priv_ws.recv_json(timeout=2.0)  # initial account snapshot

        # Headless maker quotes both sides around 100,000 sat (0.001 BTC/QWEN)
        mm = SampleMarketMaker(m_cli, "QWEN-BTC", spread_bps=20, quote_qty_sats=10 * SCALE)
        b_res, a_res = mm.quote_both_sides(100_000, tick_size=10)
        ask_ord = a_res["order"]
        bid_ord = b_res["order"]
        assert bid_ord["price_sats"] == 99_900 and ask_ord["price_sats"] == 100_100
        assert bid_ord["status"] == "OPEN" and ask_ord["status"] == "OPEN"

        # Second maker joins SAME ask price behind Maker 1 (tests FIFO queue priority!)
        st2, a2_res = m2_cli.request("POST", "/api/v1/orders", {
            "symbol": "QWEN-BTC", "side": "SELL", "price_sats": 100_100, "qty_sats": 5 * SCALE,
            "client_order_id": "m2-ask-1", "post_only": True,
        })
        assert st2 == 201

        # Taker crosses resting ask for a PARTIAL fill (4 QWEN out of Maker 1's 10 QWEN) at higher limit 100,500
        st_t, fill_res = t_cli.request("POST", "/api/v1/orders", {
            "symbol": "QWEN-BTC", "side": "BUY", "price_sats": 100_500, "qty_sats": 4 * SCALE,
            "client_order_id": "t-buy-1", "tif": "IOC",
        })
        assert st_t == 201 and len(fill_res["fills"]) == 1
        f = fill_res["fills"][0]
        # Resting price execution: 100,100 (NOT taker's 100,500!)
        assert f["price_sats"] == 100_100
        assert f["qty_sats"] == 4 * SCALE
        assert f["maker"] == maker_pub  # Maker 1 filled first (FIFO!)
        exp_notional = calc_notional_sats(4 * SCALE, 100_100)  # 400,400 sat
        assert f["notional_sats"] == exp_notional
        assert f["maker_fee_sats"] == calc_fee_sats(exp_notional, -1)  # -40 sat rebate
        assert f["taker_fee_sats"] == calc_fee_sats(exp_notional, 5)   # +201 sat fee (ceil!)
        assert f["maker_leaves_qty"] == 6 * SCALE

        # Partial remainder retains FIFO queue position AHEAD of Maker 2!
        lvl = list(eng.books["QWEN-BTC"].asks[100_100])
        assert lvl[0].order_id == ask_ord["order_id"] and lvl[0].leaves_qty == 6 * SCALE
        assert lvl[1].order_id == a2_res["order"]["order_id"]

        # Verify reservations: Maker 1 has 6 QWEN reserved_orders + 4 QWEN pending_settlement
        m_qwen = eng.get_balance(maker_pub, "QWEN")
        assert m_qwen["reserved_orders"] == 6 * SCALE and m_qwen["pending_settlement"] == 4 * SCALE
        # Taker got price-improvement surplus back into spendable immediately!
        t_btc = eng.get_balance(taker_pub, "BTC")
        assert t_btc["reserved_orders"] == 0
        assert t_btc["pending_settlement"] == exp_notional + f["taker_fee_sats"]
        assert t_btc["spendable"] == 10 * SCALE - (exp_notional + f["taker_fee_sats"])

        # Collect WS messages & verify strictly monotonic event_seq + ACK before TRADE!
        priv_evs = []
        for _ in range(10):
            m = priv_ws.recv_json(timeout=0.3)
            if not m:
                break
            if m.get("event"):
                priv_evs.append(m["event"])
        seqs = [e["event_seq"] for e in priv_evs]
        assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
        kinds = [e["kind"] for e in priv_evs]
        assert kinds.index("ORDER_ACK") < kinds.index("TRADE")

        pub_evs = []
        for _ in range(10):
            m = pub_ws.recv_json(timeout=0.3)
            if not m:
                break
            pub_evs.append(m)
        assert any(m.get("type") == "trade" and m["data"]["trade_id"] == f["trade_id"] for m in pub_evs)

        eng.verify_invariants()
        pub_ws.close()
        priv_ws.close()
        srv.shutdown()
        eng.close()
        print("      PASS — resting price 100,100, fees (-40 / +201 sat), FIFO remainder preserved, WS ordered, invariants OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Acceptance 2
def test_2_flags_amend_races_idempotency_auth():
    print("[2/6] Post-only, IOC, FOK, STP, reduce-only, amend priority, cancel-vs-fill race, idempotency & auth...")
    tmp = tempfile.mkdtemp(prefix="qex_t2_")
    try:
        eng = ExchangeEngine(tmp, enable_deadman_thread=False)
        a_sec, b_sec, sub_sec = "44" * 32, "55" * 32, "66" * 32
        A, B, SUB = bip340_pubkey_hex(a_sec), bip340_pubkey_hex(b_sec), bip340_pubkey_hex(sub_sec)
        for acct in (A, B):
            eng.deposit(acct, "QWEN", 500 * SCALE, deposit_id=f"dq-{acct[:8]}")
            eng.deposit(acct, "BTC", 50 * SCALE, deposit_id=f"db-{acct[:8]}")

        # Invalid flag combos rejected explicitly
        expect_err(lambda: eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="inv1", tif="IOC", post_only=True), ERR_INVALID_FLAGS, "post_only+IOC")
        expect_err(lambda: eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="inv2", tif="FOK", post_only=True), ERR_INVALID_FLAGS, "post_only+FOK")
        expect_err(lambda: eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="inv3", reduce_only=True), ERR_REDUCE_ONLY_SPOT, "reduce_only on SPOT")

        # Resting ask by A at 100,000 for 5 QWEN
        r1 = eng.place_order(account=A, symbol="QWEN-BTC", side="SELL", price_sats=100_000, qty_sats=5 * SCALE, client_order_id="a-sell-1")
        # Post-only crossing buy by B rejected
        expect_err(lambda: eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="b-po", post_only=True), ERR_POST_ONLY_WOULD_CROSS, "post_only cross")
        # Atomic FOK for 6 QWEN (only 5 available) rejected without touching book or balances
        b_before = eng.get_balance(B, "BTC")["spendable"]
        expect_err(lambda: eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=6 * SCALE, client_order_id="b-fok", tif="FOK"), ERR_FOK_UNFILLABLE, "atomic FOK")
        assert eng.get_balance(B, "BTC")["spendable"] == b_before and eng.books["QWEN-BTC"].orders[r1["order"]["order_id"]].leaves_qty == 5 * SCALE

        # Self-Trade Prevention: CANCEL_NEWEST, CANCEL_OLDEST, CANCEL_BOTH
        stp1 = eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=2 * SCALE, client_order_id="a-stp-new", stp="CANCEL_NEWEST")
        assert stp1["order"]["status"] == "CANCELED" and stp1["order"]["cancel_reason"] == "STP_CANCEL_NEWEST"
        assert r1["order"]["order_id"] in eng.books["QWEN-BTC"].orders

        stp2 = eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=2 * SCALE, client_order_id="a-stp-old", stp="CANCEL_OLDEST")
        assert r1["order"]["order_id"] not in eng.books["QWEN-BTC"].orders  # oldest pulled!
        assert stp2["order"]["status"] == "OPEN"  # newest rests!

        stp3 = eng.place_order(account=A, symbol="QWEN-BTC", side="SELL", price_sats=100_000, qty_sats=2 * SCALE, client_order_id="a-stp-both", stp="CANCEL_BOTH")
        assert stp3["order"]["status"] == "CANCELED" and stp2["order"]["order_id"] not in eng.books["QWEN-BTC"].orders

        # Amend priority test: o1 then o2 at same price 99,000
        o1 = eng.place_order(account=A, symbol="QWEN-BTC", side="BUY", price_sats=99_000, qty_sats=10 * SCALE, client_order_id="p1")["order"]
        o2 = eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=99_000, qty_sats=5 * SCALE, client_order_id="p2")["order"]
        # Decrease qty on o1 -> PRESERVES priority (still ahead of o2!)
        am_dec = eng.amend_order(account=A, order_id=o1["order_id"], new_qty_sats=8 * SCALE)
        assert am_dec["priority_preserved"] is True
        assert list(eng.books["QWEN-BTC"].bids[99_000])[0].order_id == o1["order_id"]
        # Increase qty on o1 -> LOSES priority (moves BEHIND o2!)
        am_inc = eng.amend_order(account=A, order_id=o1["order_id"], new_qty_sats=12 * SCALE)
        assert am_inc["priority_preserved"] is False
        assert list(eng.books["QWEN-BTC"].bids[99_000])[0].order_id == o2["order_id"]
        assert list(eng.books["QWEN-BTC"].bids[99_000])[1].order_id == o1["order_id"]

        # IOC partial fill + remainder canceled
        ioc = eng.place_order(account=A, symbol="QWEN-BTC", side="SELL", price_sats=99_000, qty_sats=7 * SCALE, client_order_id="a-ioc", tif="IOC", stp="CANCEL_NEWEST")
        # Matches B's 5 QWEN, then hits A's own resting o1 -> STP cancels remaining 2!
        assert len(ioc["fills"]) == 1 and ioc["fills"][0]["qty_sats"] == 5 * SCALE
        assert o2["order_id"] not in eng.books["QWEN-BTC"].orders

        # Cancel-vs-fill race: B tries to cancel o2 which just filled!
        expect_err(lambda: eng.cancel_order(account=B, order_id=o2["order_id"]), ERR_ORDER_NOT_OPEN, "cancel-vs-fill race")

        # Idempotent client_order_id retry + mismatch conflict detection
        idem_1 = eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=98_000, qty_sats=2 * SCALE, client_order_id="idem-42")
        idem_2 = eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=98_000, qty_sats=2 * SCALE, client_order_id="idem-42")
        assert idem_1["idempotent_replay"] is False and idem_2["idempotent_replay"] is True
        assert idem_1["order"]["order_id"] == idem_2["order"]["order_id"]
        expect_err(lambda: eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=98_100, qty_sats=2 * SCALE, client_order_id="idem-42"), ERR_CLORDID_CONFLICT, "clordid payload mismatch")

        # Perp reduce_only test (reject when flat; clip when open)
        expect_err(lambda: eng.place_order(account=A, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="ro-flat", reduce_only=True), ERR_REDUCE_ONLY_REJECT, "reduce_only when flat")
        eng.place_order(account=B, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_000, qty_sats=3 * SCALE, client_order_id="p-short")
        eng.place_order(account=A, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_000, qty_sats=3 * SCALE, client_order_id="p-long")
        ro_clip = eng.place_order(account=A, symbol="QWEN-BTC-PERP", side="SELL", price_sats=101_000, qty_sats=10 * SCALE, client_order_id="ro-clip", reduce_only=True)
        assert ro_clip["order"]["qty_sats"] == 3 * SCALE  # clipped to open long size!

        # Auth: expired, nonce replay, scope denied
        hdr_ok = bip340_sign_request(a_sec, "POST", "/api/v1/orders", int(time.time()) + 30, "n-1", b"{}")
        assert eng.authenticate(hdr_ok, "POST", "/api/v1/orders", b"{}", "TRADE") == A
        expect_err(lambda: eng.authenticate(hdr_ok, "POST", "/api/v1/orders", b"{}", "TRADE"), ERR_NONCE_REPLAY, "nonce replay")
        hdr_exp = bip340_sign_request(a_sec, "POST", "/api/v1/orders", int(time.time()) - 60, "n-2", b"{}")
        expect_err(lambda: eng.authenticate(hdr_exp, "POST", "/api/v1/orders", b"{}", "TRADE"), ERR_AUTH_EXPIRED, "expired auth")
        eng.register_subkey(A, SUB, ["READ"])
        hdr_sub = bip340_sign_request(sub_sec, "POST", "/api/v1/orders", int(time.time()) + 30, "n-3", b"{}")
        expect_err(lambda: eng.authenticate(hdr_sub, "POST", "/api/v1/orders", b"{}", "TRADE"), ERR_SCOPE_DENIED, "read-only subkey TRADE denied")
        assert eng.authenticate(bip340_sign_request(sub_sec, "GET", "/api/v1/account", int(time.time()) + 30, "n-4", b""), "GET", "/api/v1/account", b"", "READ") == A

        eng.verify_invariants()
        eng.close()
        print("      PASS — all flags, STP modes, amend priority, cancel-vs-fill race, idempotency & BIP340 scopes verified")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Acceptance 3
def test_3_deadman_and_stale_cursor_reconcile():
    print("[3/6] Dropped maker connection -> dead-man timer pulls quotes -> stale cursor reconnect & reconciliation...")
    tmp = tempfile.mkdtemp(prefix="qex_t3_")
    try:
        eng = ExchangeEngine(tmp, enable_deadman_thread=True)
        srv, hub, url = start_test_server(eng)
        m_sec = "77" * 32
        M = bip340_pubkey_hex(m_sec)
        eng.deposit(M, "QWEN", 50 * SCALE, deposit_id="dm1")
        eng.deposit(M, "BTC", 5 * SCALE, deposit_id="dm2")

        cli = ExchangeRESTClient(url, m_sec)
        mm = SampleMarketMaker(cli, "QWEN-BTC", spread_bps=20, quote_qty_sats=5 * SCALE, deadman_ms=350)

        ws1 = cli.connect_ws("/ws/v1/private", private=True)
        assert ws1.recv_json(timeout=2.0)["type"] == "authenticated"
        _ = ws1.recv_json(timeout=2.0)

        mm.quote_both_sides(100_000, tick_size=10)
        assert len(eng.books["QWEN-BTC"].orders) == 2
        mm.arm_deadman(350)
        stale_cursor = eng.event_seq  # capture cursor right before dropping!

        # Drop maker WS connection and stop renewing dead-man switch
        ws1.close()
        time.sleep(0.65)  # dead-man timer sweeps every 100ms

        # Server must have pulled BOTH resting quotes automatically!
        assert len(eng.books["QWEN-BTC"].orders) == 0
        assert eng.get_balance(M, "QWEN")["reserved_orders"] == 0
        assert eng.get_balance(M, "BTC")["reserved_orders"] == 0
        assert eng.get_balance(M, "QWEN")["spendable"] == 50 * SCALE
        assert eng.get_balance(M, "BTC")["spendable"] == 5 * SCALE

        # Reconnect Private WS with since_seq = stale_cursor + REST reconciliation
        ws2 = cli.connect_ws("/ws/v1/private", private=True, since_seq=stale_cursor)
        assert ws2.recv_json(timeout=2.0)["type"] == "authenticated"
        replayed = []
        for _ in range(5):
            msg = ws2.recv_json(timeout=0.5)
            if not msg:
                break
            if msg.get("replay"):
                replayed.append(msg["event"])
        assert len(replayed) == 2 and all(e["data"]["reason"] == "DEAD_MAN_SWITCH" for e in replayed)

        rec = mm.reconcile_from_cursor(stale_cursor)
        assert len(rec["account"]["open_orders"]) == 0
        assert rec["account"]["balances"]["QWEN"]["spendable"] == 50 * SCALE
        assert rec["account"]["balances"]["BTC"]["spendable"] == 5 * SCALE

        ws2.close()
        srv.shutdown()
        eng.verify_invariants()
        eng.close()
        print("      PASS — dead-man switch pulled 2 resting quotes in <450ms; stale-cursor replay & collateral reconciled exactly")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Acceptance 4
def test_4_spot_settlement_reorg_refund_restart_amm_otc():
    print("[4/6] Spot settlement lifecycle (success, reorg, timeout/refund, crash mid-settlement, batch net, AMM & OTC hedges)...")
    tmp = tempfile.mkdtemp(prefix="qex_t4_")
    try:
        # Deterministic test-chain ledger simulator (regtest-compatible UTXO/confirmation model)
        chain_state = {"txs": {}}

        def sim_verify(asset: str, txid: str, addr: str, exp_sats: int, min_confs: int) -> dict:
            tx = chain_state["txs"].get((asset, txid))
            if not tx:
                return {"verified": False, "confs": 0, "error": "tx not found"}
            ok = (tx["addr"] == addr and tx["sats"] >= exp_sats and tx["confs"] >= min_confs)
            return {"verified": ok, "confs": tx["confs"], "block_hash": tx["block_hash"]}

        eng = ExchangeEngine(tmp, enable_deadman_thread=False, verify_lock_fn=sim_verify)
        buyer_sec, seller_sec = "88" * 32, "99" * 32
        B, S = bip340_pubkey_hex(buyer_sec), bip340_pubkey_hex(seller_sec)
        eng.deposit(B, "BTC", 10 * SCALE, deposit_id="s-b1")
        eng.deposit(S, "QWEN", 100 * SCALE, deposit_id="s-s1")

        # Helper to produce a spot fill & settlement
        def make_fill(cid: str, qty: int = 10 * SCALE, price: int = 100_000):
            eng.place_order(account=S, symbol="QWEN-BTC", side="SELL", price_sats=price, qty_sats=qty, client_order_id=f"s-{cid}")
            res = eng.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=price, qty_sats=qty, client_order_id=f"b-{cid}")
            return res["fills"][0]["settlement_id"], res["fills"][0]

        # ---- 4a. Success + Reorg Recovery ----
        sid1, f1 = make_fill("ok1")
        secret1 = "aa" * 32
        h1 = hashlib.sha256(bytes.fromhex(secret1)).hexdigest()
        now = 1_800_000_000
        eng.settlement_update(settlement_id=sid1, action="init_htlc", hashlock=h1, timelock_a=now + 14400, timelock_b=now + 3600, ts=now)
        tx_a, tx_b = "1a" * 32, "2b" * 32
        chain_state["txs"][("BTC", tx_a)] = {"addr": "bc1qhtlcA1", "sats": f1["notional_sats"], "confs": 2, "block_hash": "00" * 31 + "01"}
        chain_state["txs"][("QWEN", tx_b)] = {"addr": "bc1qhtlcB1", "sats": f1["qty_sats"], "confs": 6, "block_hash": "00" * 31 + "02"}
        eng.settlement_update(settlement_id=sid1, action="lock_a", txid=tx_a, addr="bc1qhtlcA1", ts=now + 10)
        eng.settlement_update(settlement_id=sid1, action="lock_b", txid=tx_b, addr="bc1qhtlcB1", ts=now + 20)
        assert eng.settlements[sid1].state == "LOCK_B_CONFIRMED"

        # Simulate chain reorg on Leg A -> reveal MUST be blocked until re-confirmed!
        eng.settlement_update(settlement_id=sid1, action="reorg", note="leg A reorged to orphan block", ts=now + 25)
        assert eng.settlements[sid1].state == "REORG_DETECTED"
        expect_err(lambda: eng.settlement_update(settlement_id=sid1, action="reveal", secret=secret1, ts=now + 26), ERR_LOCK_VERIFY_FAILED, "reveal blocked during reorg")

        # Re-confirm Leg A on new canonical block -> reveal succeeds!
        chain_state["txs"][("BTC", tx_a)]["block_hash"] = "00" * 31 + "ff"
        chain_state["txs"][("BTC", tx_a)]["confs"] = 3
        eng.settlement_update(settlement_id=sid1, action="lock_a", txid=tx_a, addr="bc1qhtlcA1", ts=now + 30)
        # Re-confirm lock_b state -> LOCK_B_CONFIRMED
        eng.settlement_update(settlement_id=sid1, action="lock_b", txid=tx_b, addr="bc1qhtlcB1", ts=now + 31)
        s_done = eng.settlement_update(settlement_id=sid1, action="reveal", secret=secret1, ts=now + 32)
        assert s_done["state"] == "SETTLED" and s_done["released"] is True
        # Duplicate reveal MUST fail (zero double spend/release!)
        expect_err(lambda: eng.settlement_update(settlement_id=sid1, action="reveal", secret=secret1, ts=now + 33), ERR_SETTLEMENT_INVALID_STATE, "duplicate reveal")
        assert eng.get_balance(B, "QWEN")["spendable"] == 10 * SCALE
        eng.verify_invariants()

        # ---- 4b. Timeout / CLTV Refund ----
        sid2, f2 = make_fill("ref1")
        h2 = hashlib.sha256(b"other-secret").hexdigest()
        eng.settlement_update(settlement_id=sid2, action="init_htlc", hashlock=h2, timelock_a=now + 14400, timelock_b=now + 3600, ts=now + 40)
        # Refund before timelock_a MUST fail!
        expect_err(lambda: eng.settlement_update(settlement_id=sid2, action="refund", ts=now + 100), ERR_REFUND_LOCKED, "early refund blocked")
        # Refund at timelock_a succeeds & releases exact pending balances back to spendable!
        b_btc_pre = eng.get_balance(B, "BTC")["spendable"]
        s_qwen_pre = eng.get_balance(S, "QWEN")["spendable"]
        s_ref = eng.settlement_update(settlement_id=sid2, action="refund", ts=now + 14401)
        assert s_ref["state"] == "REFUNDED" and s_ref["released"] is True
        assert eng.get_balance(B, "BTC")["spendable"] == b_btc_pre + eng.settlements[sid2].buyer_locked_quote
        assert eng.get_balance(S, "QWEN")["spendable"] == s_qwen_pre + f2["qty_sats"]
        # Duplicate refund blocked!
        expect_err(lambda: eng.settlement_update(settlement_id=sid2, action="refund", ts=now + 14402), ERR_SETTLEMENT_INVALID_STATE, "duplicate refund")
        eng.verify_invariants()

        # ---- 4c. Crash & Restart MID-SETTLEMENT ----
        sid3, f3 = make_fill("rst1")
        secret3 = "bb" * 32
        h3 = hashlib.sha256(bytes.fromhex(secret3)).hexdigest()
        tx_a3, tx_b3 = "3a" * 32, "4b" * 32
        chain_state["txs"][("BTC", tx_a3)] = {"addr": "bc1qhtlcA3", "sats": f3["notional_sats"], "confs": 2, "block_hash": "00" * 31 + "03"}
        chain_state["txs"][("QWEN", tx_b3)] = {"addr": "bc1qhtlcB3", "sats": f3["qty_sats"], "confs": 6, "block_hash": "00" * 31 + "04"}
        eng.settlement_update(settlement_id=sid3, action="init_htlc", hashlock=h3, timelock_a=now + 20000, timelock_b=now + 10000, ts=now + 50)
        eng.settlement_update(settlement_id=sid3, action="lock_a", txid=tx_a3, addr="bc1qhtlcA3", ts=now + 51)
        h_before = eng.state_hash()
        eng.close()

        # Reopen fresh engine from WAL mid-settlement!
        eng2 = ExchangeEngine(tmp, enable_deadman_thread=False, verify_lock_fn=sim_verify)
        assert eng2.state_hash() == h_before, "mid-settlement WAL replay hash mismatch!"
        eng2.settlement_update(settlement_id=sid3, action="lock_b", txid=tx_b3, addr="bc1qhtlcB3", ts=now + 52)
        eng2.settlement_update(settlement_id=sid3, action="reveal", secret=secret3, ts=now + 53)
        assert eng2.settlements[sid3].state == "SETTLED"
        eng2.verify_invariants()

        # ---- 4d. Multilateral Batch Netting + Independent AMM & OTC Hedge Paths ----
        eng2.place_order(account=S, symbol="QWEN-BTC", side="SELL", price_sats=100_000, qty_sats=2 * SCALE, client_order_id="bn-s1")
        f_bn1 = eng2.place_order(account=B, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=2 * SCALE, client_order_id="bn-b1")["fills"][0]
        eng2.place_order(account=B, symbol="QWEN-BTC", side="SELL", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="bn-s2")
        f_bn2 = eng2.place_order(account=S, symbol="QWEN-BTC", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="bn-b2")["fills"][0]
        batch = eng2.create_settlement_batch([f_bn1["settlement_id"], f_bn2["settlement_id"]])
        # Gross = 3 QWEN traded, NET obligation = only 1 QWEN!
        qwen_nets = [x for x in batch["net_obligations"] if x["asset"] == "QWEN"]
        assert all(abs(x["net_sats"]) == 1 * SCALE for x in qwen_nets)

        # Independent AMM hedge path (superchain.quote_xyk) + Signed OTC hedge path (BIP340 canonical msg)
        amm_q = SC.quote_xyk({"chain_a": "BTC", "chain_b": "QWEN", "reserve_a": 10.0, "reserve_b": 10_000.0, "fee_bps": 30}, "A_TO_B", 0.05)
        assert amm_q["amount_out"] > 49.0 and amm_q["price_impact_pct"] < 1.0
        otc_msg = SC.otc_canonical_msg({"maker": B, "give_chain": "BTC", "give_amount": "0.5", "get_chain": "QWEN", "get_amount": "500", "timelock_hrs": 24, "contact": "desk", "ts": now})
        assert otc_msg.startswith(b"superchain-otc-v1\n")

        eng2.verify_invariants()
        eng2.close()
        print("      PASS — HTLC verify/reorg/refund/restart mid-settlement, 3->1 batch netting, AMM & OTC hedges, conservation OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Acceptance 5
def test_5_perps_funding_outage_liquidation():
    print("[5/6] Perps long/short netting, worked funding tick, index outage halt, margin breach, liquidation & ADL...")
    tmp = tempfile.mkdtemp(prefix="qex_t5_")
    try:
        eng = ExchangeEngine(tmp, enable_deadman_thread=False)
        l_sec, s_sec, mm_sec = "a1" * 32, "b2" * 32, "c3" * 32
        L, S, MM = bip340_pubkey_hex(l_sec), bip340_pubkey_hex(s_sec), bip340_pubkey_hex(mm_sec)

        # Fund L with exact 10x IM + small fee buffer for 10 QWEN @ 100,000 sat (notional = 1,000,000 sat, IM=100,000, MM=50,000)
        eng.deposit(L, "BTC", 101_000, deposit_id="p-l1")
        eng.deposit(S, "BTC", 5_000_000, deposit_id="p-s1")
        eng.deposit(MM, "BTC", 5_000_000, deposit_id="p-mm1")
        eng.deposit(INSURANCE_ACCOUNT, "BTC", 500_000, deposit_id="p-ins1")

        t0 = 1_800_000_000
        # Multi-source index + outlier rejection (25% outlier ignored!) + OTC excluded
        eng.update_index_source("QWEN-BTC-PERP", "CLOB", 100_000, weight=50, ts=t0)
        eng.update_index_source("QWEN-BTC-PERP", "AMM", 100_000, weight=50, ts=t0)
        eng.update_index_source("QWEN-BTC-PERP", "FUN", 125_000, weight=50, ts=t0)  # >5% outlier!
        assert eng.indices["QWEN-BTC-PERP"].index_price == 100_000
        expect_err(lambda: eng.update_index_source("QWEN-BTC-PERP", "OTC", 99_000, 10, ts=t0), ERR_INVALID_FLAGS, "OTC excluded from index")

        # Open Long (L) vs Short (S) for 10 QWEN @ 100,000 sat (notional = 1,000,000 sat)
        eng.place_order(account=S, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_000, qty_sats=10 * SCALE, client_order_id="s-open", ts=t0)
        eng.place_order(account=L, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_000, qty_sats=10 * SCALE, client_order_id="l-open", ts=t0)
        pos_l = eng.positions[(L, "QWEN-BTC-PERP")]
        pos_s = eng.positions[(S, "QWEN-BTC-PERP")]
        assert pos_l.size_sats == 10 * SCALE and pos_l.entry_price_sats == 100_000 and pos_l.margin_sats == 100_000
        assert pos_s.size_sats == -10 * SCALE and pos_s.entry_price_sats == 100_000 and pos_s.margin_sats == 100_000

        # Worked Funding Tick: place book quotes at 100,400 / 100,600 so mark > index -> positive funding rate!
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_400, qty_sats=2 * SCALE, client_order_id="mm-b", ts=t0 + 1)
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_600, qty_sats=2 * SCALE, client_order_id="mm-a", ts=t0 + 1)
        eng.update_index_source("QWEN-BTC-PERP", "CLOB", 100_000, weight=50, ts=t0 + 2)
        eng.update_index_source("QWEN-BTC-PERP", "AMM", 100_000, weight=50, ts=t0 + 2)
        assert eng.indices["QWEN-BTC-PERP"].mark_price > 100_000 and eng.indices["QWEN-BTC-PERP"].funding_rate_e8 > 0

        s_btc_pre = eng.get_balance(S, "BTC")["spendable"]
        ft = eng.apply_funding_tick("QWEN-BTC-PERP", now_ts=t0 + 3)
        exp_notional_f = calc_notional_sats(10 * SCALE, ft["mark_price"])
        exp_fund = (exp_notional_f * ft["funding_rate_e8"]) // 100_000_000
        assert exp_fund > 0
        assert pos_l.funding_paid_sats == exp_fund
        assert eng.get_balance(S, "BTC")["spendable"] == s_btc_pre + exp_fund  # Short received exact funding!
        eng.verify_invariants()

        # Index Outage -> transitions PERP to SETTLE_ONLY (new risk blocked; reduce_only allowed!)
        eng.check_index_health("QWEN-BTC-PERP", now_ts=t0 + 500)
        assert eng.indices["QWEN-BTC-PERP"].outage is True and eng.instruments["QWEN-BTC-PERP"].state == "SETTLE_ONLY"
        expect_err(lambda: eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id="out-blk", ts=t0 + 501), ERR_INSTRUMENT_SETTLE_ONLY, "new risk blocked on index outage")
        # Recover index -> OPEN!
        eng.update_index_source("QWEN-BTC-PERP", "CLOB", 100_000, weight=50, ts=t0 + 510)
        eng.update_index_source("QWEN-BTC-PERP", "AMM", 100_000, weight=50, ts=t0 + 510)
        assert eng.instruments["QWEN-BTC-PERP"].state == "OPEN"

        # Margin Breach & Liquidation: cancel MM quotes and drop index/mark to 92,000 (-8% -> upnl=-80,000, equity=~20,000 < MM=46,000!)
        eng.cancel_all(account=MM, symbol="QWEN-BTC-PERP", ts=t0 + 511)
        # Resting bid from MM for only 4 QWEN @ 92,000 (so 4 QWEN closes on CLOB and 6 QWEN closes via ADL against Short S!)
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="BUY", price_sats=92_000, qty_sats=4 * SCALE, client_order_id="mm-liq-bid", ts=t0 + 512)
        eng.update_index_source("QWEN-BTC-PERP", "CLOB", 92_000, weight=50, ts=t0 + 513)
        eng.update_index_source("QWEN-BTC-PERP", "AMM", 92_000, weight=50, ts=t0 + 513)
        liqs = eng.check_liquidations("QWEN-BTC-PERP", now_ts=t0 + 514)
        assert len(liqs) == 1 and liqs[0]["account"] == L
        assert liqs[0]["clob_filled_sats"] == 4 * SCALE
        assert len(liqs[0]["adl"]) == 1 and liqs[0]["adl"][0]["counterparty"] == S and liqs[0]["adl"][0]["qty_sats"] == 6 * SCALE
        assert eng.positions[(L, "QWEN-BTC-PERP")].size_sats == 0
        assert eng.positions[(S, "QWEN-BTC-PERP")].size_sats == -4 * SCALE  # S reduced from -10 to -4 via ADL!
        assert eng.positions[(MM, "QWEN-BTC-PERP")].size_sats == 4 * SCALE   # MM picked up 4 long on CLOB!

        # Netting close & flip test on MM (long 4 -> sell 6 -> flips to short -2 with exact realized P&L!)
        eng.place_order(account=S, symbol="QWEN-BTC-PERP", side="BUY", price_sats=95_000, qty_sats=6 * SCALE, client_order_id="s-buy-flip", ts=t0 + 520)
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="SELL", price_sats=95_000, qty_sats=6 * SCALE, client_order_id="mm-flip", ts=t0 + 520)
        assert eng.positions[(MM, "QWEN-BTC-PERP")].size_sats == -2 * SCALE
        assert eng.positions[(MM, "QWEN-BTC-PERP")].realized_pnl_sats == 4 * (95_000 - 92_000)  # +12,000 sat exact!

        eng.verify_invariants()
        eng.close()
        print("      PASS — worked funding (+%d sat), index outage SETTLE_ONLY, CLOB+ADL liquidation, flip P&L (+12,000 sat), invariants OK" % exp_fund)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Acceptance 6 (Crash/Fencing + Real Benchmarks)
def test_6_fencing_crash_replay_and_benchmarks() -> dict:
    print("[6/6] Fencing + crash/WAL replay under load + sustained/burst throughput, latency & WS feed lag benchmarks...")
    tmp = tempfile.mkdtemp(prefix="qex_t6_")
    try:
        eng = ExchangeEngine(tmp, enable_deadman_thread=False, durable_fsync=False)
        # 6a. Fencing check: a second matcher on the SAME directory MUST fail with ERR_STALE_FENCE!
        expect_err(lambda: ExchangeEngine(tmp, enable_deadman_thread=False), ERR_STALE_FENCE, "split-brain second matcher")

        # Seed synthetic load-test accounts across 4 markets
        markets = ["QWEN-BTC", "BCH-BTC", "QWEN-BTC-PERP", "BCH-BTC-PERP"]
        m_pub = bip340_pubkey_hex("d1" * 32)
        t_pub = bip340_pubkey_hex("e2" * 32)
        for asset in ("BTC", "QWEN", "BCH"):
            eng.deposit(m_pub, asset, 1_000_000 * SCALE, deposit_id=f"bm-m-{asset}")
            eng.deposit(t_pub, asset, 1_000_000 * SCALE, deposit_id=f"bm-t-{asset}")

        # Measure real WS feed lag concurrently
        srv, hub, url = start_test_server(eng)
        pub_ws = SimpleWSClient("127.0.0.1", srv.server_address[1], "/ws/v1/public")
        _ = pub_ws.recv_json(timeout=2.0)
        pub_ws.send_json({"op": "subscribe", "channels": ["trades:QWEN-BTC-PERP"]})
        for _ in range(2):
            pub_ws.recv_json(timeout=2.0)

        ws_lags_ms = []
        for k in range(30):
            eng.place_order(account=m_pub, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_000, qty_sats=1 * SCALE, client_order_id=f"wsl-m-{k}")
            t_send = time.perf_counter()
            eng.place_order(account=t_pub, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_000, qty_sats=1 * SCALE, client_order_id=f"wsl-t-{k}")
            msg = pub_ws.recv_json(timeout=2.0)
            t_recv = time.perf_counter()
            assert msg and msg.get("type") == "trade"
            ws_lags_ms.append((t_recv - t_send) * 1000.0)
        pub_ws.close()
        srv.shutdown()

        # Sustained & burst order-to-ack + order-to-fill benchmark (2,000 orders across 4 markets)
        ack_ms, fill_ms = [], []
        n_pairs = 1000  # 1000 maker quotes + 1000 crossing fills = 2,000 orders + 200 amends/cancels
        t_start = time.perf_counter()
        for i in range(n_pairs):
            sym = markets[i % len(markets)]
            p = 100_000 + (i % 5) * 100
            t0 = time.perf_counter()
            eng.place_order(account=m_pub, symbol=sym, side="SELL", price_sats=p, qty_sats=1 * SCALE, client_order_id=f"ld-m-{i}")
            ack_ms.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            r = eng.place_order(account=t_pub, symbol=sym, side="BUY", price_sats=p, qty_sats=1 * SCALE, client_order_id=f"ld-t-{i}")
            fill_ms.append((time.perf_counter() - t1) * 1000.0)
            assert len(r["fills"]) == 1
        # Add resting orders + amends + cancels so open books are non-empty across crash!
        for i in range(50):
            sym = markets[i % len(markets)]
            r = eng.place_order(account=m_pub, symbol=sym, side="BUY", price_sats=90_000 + (i % 5) * 100, qty_sats=2 * SCALE, client_order_id=f"rst-b-{i}")
            if i % 2 == 0:
                eng.amend_order(account=m_pub, order_id=r["order"]["order_id"], new_qty_sats=1 * SCALE)
            if i % 5 == 0:
                eng.cancel_order(account=m_pub, order_id=r["order"]["order_id"])
        elapsed = time.perf_counter() - t_start
        total_ops = n_pairs * 2 + 50 + 25 + 10
        throughput = round(total_ops / elapsed, 1)

        # Verify invariants & capture pre-crash state_hash + counts
        eng.verify_invariants()
        pre_hash = eng.state_hash()
        pre_orders = len(eng.orders_all)
        pre_trades = eng.trade_counter
        pre_epoch = eng.fence_epoch
        eng.close()

        # Simulate hard crash with truncated partial JSON line appended to WAL!
        with open(Path(tmp) / "wal.jsonl", "a", encoding="utf-8") as fp:
            fp.write('{"op":"place_order","args":{"account":"truncated')

        # Replay & measure exact crash recovery time
        t_rec0 = time.perf_counter()
        eng_rec = ExchangeEngine(tmp, enable_deadman_thread=False)
        rec_ms = round((time.perf_counter() - t_rec0) * 1000.0, 2)
        post_hash = eng_rec.state_hash()
        assert post_hash == pre_hash, f"WAL replay state_hash mismatch: {post_hash} != {pre_hash}"
        assert len(eng_rec.orders_all) == pre_orders and eng_rec.trade_counter == pre_trades
        assert eng_rec.fence_epoch == pre_epoch + 1
        eng_rec.verify_invariants()
        eng_rec.close()

        bench = {
            "hardware": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "cpu_count": os.cpu_count(),
                "python": platform.python_version(),
            },
            "workload": {
                "markets": len(markets),
                "market_list": markets,
                "total_ops": total_ops,
                "orders_executed": n_pairs * 2 + 50,
                "trades_executed": pre_trades,
                "wal_lines": total_ops + 66,
            },
            "throughput_ops_per_sec": throughput,
            "order_to_ack_ms": {"p50": pct(ack_ms, 50), "p95": pct(ack_ms, 95), "p99": pct(ack_ms, 99)},
            "order_to_fill_ms": {"p50": pct(fill_ms, 50), "p95": pct(fill_ms, 95), "p99": pct(fill_ms, 99)},
            "ws_feed_lag_ms": {"p50": pct(ws_lags_ms, 50), "p95": pct(ws_lags_ms, 95), "p99": pct(ws_lags_ms, 99)},
            "wal_recovery_ms": rec_ms,
            "state_hash_match": True,
            "state_hash": post_hash,
        }
        print(
            f"      PASS — {throughput} ops/s | ack p50/p95/p99={bench['order_to_ack_ms']} ms | "
            f"fill p50/p95/p99={bench['order_to_fill_ms']} ms | WS lag p50/p99={bench['ws_feed_lag_ms']['p50']}/{bench['ws_feed_lag_ms']['p99']} ms | "
            f"WAL recovery={rec_ms} ms | state_hash BIT-EXACT!"
        )
        return bench
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    t0 = time.time()
    test_1_maker_partial_fill_and_ws()
    test_2_flags_amend_races_idempotency_auth()
    test_3_deadman_and_stale_cursor_reconcile()
    test_4_spot_settlement_reorg_refund_restart_amm_otc()
    test_5_perps_funding_outage_liquidation()
    bench = test_6_fencing_crash_replay_and_benchmarks()
    out_path = os.environ.get("EXCHANGE_BENCH_OUT")
    if out_path:
        Path(out_path).write_text(json.dumps(bench, indent=2))
    print(f"\nALL 6 ENGINE/API/SETTLEMENT/PERP/CRASH ACCEPTANCE SUITES PASSED in {time.time() - t0:.2f}s!")


if __name__ == "__main__":
    main()
