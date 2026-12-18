#!/usr/bin/env python3
"""The site's functions as a model calls them: rails/tools.py Node.call, with the exchange's own REST handler behind
it instead of the network (tests/check_site.py Bench). No node, no network.

    python tests/check_site_tools.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import check_site as T  # noqa: E402  (also puts the Windows stand-in for fcntl in place)
from rails import site as S  # noqa: E402
from rails import tools as RT  # noqa: E402


def call(node, name, **args):
    return json.loads(node.call(name, {k: str(v) for k, v in args.items()}))  # a model writes every value as text


def main() -> None:
    names = [t["function"]["name"] for t in RT.TOOLS]
    assert names == RT.NAMES and len(names) == len(set(names)), "a function is declared twice"
    for n in ("site_routes", "site_get", "site_call", "place_order", "cancel_order", "my_positions", "order_book", "market_ticker", "oracle_price"):
        assert n in names, f"{n} is not in the checkpoint's declaration"
    every = [t["function"]["name"] for t in RT.ALL_TOOLS]
    for n in every:
        assert n in RT.SPEC and hasattr(RT.Node, "t_" + n), f"{n} is declared and the node cannot carry it out"
    T.ok(f"{len(names)} functions in a checkpoint's template, {len(every)} with what a caller may add: each has a method")
    mid = [t["function"]["name"] for t in RT.MIND_MIDTHOUGHT_TOOLS]
    for n in ("site_routes", "site_get", "market_trades", "my_account"):
        assert n in mid, f"{n} is not offered in the middle of a thought"
    for n in ("place_order", "exchange_withdraw", "site_call", "otc_offer", "wallet_send"):
        assert n not in mid, f"{n} is offered in the middle of a thought without the owner's switch"
    T.ok("in the middle of a thought a model can read the whole site and move nothing")

    b = T.Bench()
    try:
        sec = "11" * 32
        asked = []
        node = RT.Node(1, approve=lambda name, what, sats: asked.append((name, what, sats)) or True)
        node._site_obj = S.Site("http://bench", signer=T.signer(sec), send=b.send, approve=node._site_approve)
        b.eng.deposit(T.E.bip340_pubkey_hex(sec), "QWEN", 100 * T.SCALE, deposit_id="d1")

        r = call(node, "site_routes", about="order book")
        assert any(x["call"] == "GET /api/v1/orderbook" for x in r), r
        T.ok("site_routes answers with the route for a word")
        r = call(node, "site_get", path="/api/v1/exchange/custody")
        assert "model" in r or "cut" in r, r
        T.ok("site_get reads a route (and a long answer is cut to what a small model can hold)")
        r = call(node, "site_get", path="/api/v1/orders/cancel_all")
        assert "error" in r, r
        T.ok("site_get will not call a route that changes something")

        r = call(node, "place_order", symbol="QWEN-BTC", side="SELL", qty="1.5", price="100000")
        oid = r["order"]["order_id"]
        assert asked[-1][0] == "place_order" and asked[-1][2] == 150_000_000 and node.spent == 150_000_000
        T.ok("place_order goes through the node's approver, which is told the sats it commits")
        assert call(node, "order_book", symbol="QWEN-BTC", depth=5)["best_ask"] == 100_000
        T.ok("order_book reads the book (the path the exchange serves, not the one the old function asked for)")
        r = call(node, "my_account")
        assert "error" not in r, r
        T.ok("my_account is accepted by the exchange")
        assert "error" not in call(node, "my_positions")
        T.ok("my_positions is accepted by the exchange (it was signed over the wrong message before)")
        assert "error" not in call(node, "amend_order", order_id=oid, symbol="QWEN-BTC", price="100050")
        assert "error" not in call(node, "deadman_switch", seconds=20)
        assert "error" not in call(node, "cancel_order", order_id=oid)
        T.ok("amend_order, deadman_switch and cancel_order reach the exchange")
        r = call(node, "site_call", method="POST", path="/api/v1/orders/cancel_all", body='{"symbol":"QWEN-BTC"}')
        assert "canceled" in r and asked[-1][0] == "site_call", (r, asked[-1])
        T.ok("site_call reaches a route with no function of its own, through the approver")
        r = call(node, "site_call", method="POST", path="/api/v1/admin/withdraw_confirm", body="{}")
        assert "operator" in r.get("error", ""), r
        T.ok("site_call cannot reach the operator's routes")
        r = call(node, "place_order", symbol="QWEN-BTC", side="SELL", qty="lots", price="100000")
        assert "must be a number" in r.get("error", ""), r
        T.ok("what the model got wrong comes back as a sentence it can act on")

        no = RT.Node(1, approve=lambda name, what, sats: False)
        no._site_obj = S.Site("http://bench", signer=T.signer(sec), send=b.send, approve=no._site_approve)
        seq = b.eng.event_seq
        r = call(no, "exchange_withdraw", asset="QWEN", sats=5000, address="bc1q" + "q" * 38)
        assert "not approved" in r.get("error", "") and b.eng.event_seq == seq and no.spent == 0, r
        T.ok("a withdrawal the node's approver refuses does not leave, and nothing is counted as spent")
    finally:
        b.close()
    print(f"ALL PASS: {len(T.OK)} checks")


if __name__ == "__main__":
    main()
