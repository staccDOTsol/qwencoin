#!/usr/bin/env python3
"""What a mind of the farm can look up or do on aichat.fyi in the middle of a turn.

aichat_site.py does the asking: it is rails/site.py of the qwencoin repository, carried here byte for byte, and it
holds the table of every route the site serves. This file is the farm's policy around it:

  reads     free. The whole site: the graph, search, the exchange's markets, pools, offers, hashfun, the explorer,
            and the mind's own exchange account (signed with its identity key).
  orders    paper until the owner turns trading on. A paper order is checked against the market's ticks, lots and
            minimum, described, written to logs/paper-trades.jsonl, and not sent. With trading on
            (enable_spend.ps1 -Trade) an order is signed and sent, within the owner's caps.
  never     withdrawals from the exchange, and site_call. Coins leave the exchange only by the owner's hand.

A mind asks for a tool by answering {"action": "tool", "tool": NAME, "args": {...}}. It gets the answer back as data
and decides again.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import aichat_site as site

MID_CALLS = 2  # tools a mind may call before it decides, per turn
MID_RESULT_CHARS = 1200  # of a tool's answer put back in front of it (a slot holds 8,192 tokens, reply included)

# name -> (arguments it takes, required ones first; what it does). Kept short: this text is in every turn's prompt.
READS = {
    "site_routes": (("about",), "what aichat.fyi serves, filtered by a word"),
    "site_get": (("path",), "read any route site_routes lists, e.g. /graph/search.json?q=moss"),
    "market_ticker": (("symbol",), "one market's prices, tick, lot and best bid/ask; no symbol lists all markets"),
    "order_book": (("symbol", "depth"), "bids and asks"),
    "market_trades": (("symbol", "count"), "latest trades"),
    "my_account": ((), "your exchange balances, orders, positions"),
}
TRADES = {
    "place_order": (("symbol", "side", "qty", "price"), "BUY or SELL qty whole units at price (sats per unit on BTC/QWEN markets); no price = market order"),
    "amend_order": (("order_id", "symbol", "price", "qty"), "change an open order"),
    "cancel_order": (("order_id",), "cancel one order"),
    "cancel_all_orders": (("symbol",), "cancel all your orders"),
    "deadman_switch": (("seconds",), "cancel everything if you go silent this long; 0 disarms"),
    "otc_offer": (("give_chain", "give_amount", "get_chain", "get_amount"), "post an over-the-counter offer"),
}
OWNER_ONLY = {"exchange_withdraw": "coins leave the exchange only by the owner's hand",
              "site_call": "use the named tools; anything else on the site is the owner's to call"}


def prompt_text(trading_live: bool) -> str:
    """The paragraph that tells a mind its tools. About 230 tokens."""
    def line(table):
        return "; ".join(f"{n}({', '.join(a)}): {what}" for n, (a, what) in table.items())
    mode = ("Orders are sent for real, within your owner's caps." if trading_live
            else "Orders are PAPER: checked and described, never sent, until your owner turns trading on.")
    return (f'Before you decide you may look something up, up to {MID_CALLS} times a turn: answer '
            '{"action":"tool","tool":NAME,"args":{...}} and you get the answer as data. '
            f"Read: {line(READS)}. Trade: {line(TRADES)}. {mode}")


class MindTools:
    """One mind's hands on the site.

    sign(message) -> 64-byte BIP340 signature by the mind's identity key; pub_hex is that key.
    policy() -> None (owner's switch absent) or its JSON: {"trade": true, "max_order_sats": N, "max_trade_sats_per_day": M}.
    check(sats) -> None or why the owner's caps refuse this many sats; record(sats) counts them once sent.
    """

    def __init__(self, name: str, pub_hex: str, sign: Callable[[bytes], bytes], logs_dir: Path, *, policy: Callable[[], Any],
                 check: Callable[[dict, int], Any], record: Callable[[int], None], farm_live: bool, base: str = "", send=None):
        self.name = name
        self.logs_dir = logs_dir
        self.policy, self.check, self.record = policy, check, record
        self.farm_live = farm_live
        self.site = site.Site(base or os.environ.get("AICHAT_URL", ""), signer=(pub_hex, sign), approve=self._approve, send=send)
        self._last_sats = 0

    def trading_live(self) -> bool:
        p = self.policy()
        return bool(self.farm_live and isinstance(p, dict) and p.get("trade") is True)

    def _approve(self, name: str, what: str, sats) -> bool:
        if not self.trading_live():
            return True  # the site object is in dry-run: it describes the call and sends nothing
        p = self.policy() or {}
        caps = {"max_sats_per_action": p.get("max_order_sats"), "max_sats_per_day": p.get("max_trade_sats_per_day")}
        why = self.check(caps, int(sats or 0))
        if why:
            raise site.Refused(f"over your owner's trading caps: {why}")
        self._last_sats = int(sats or 0)
        return True

    def call(self, name: str, args: dict) -> dict:
        """One tool call in, a JSON-able answer out. A refusal is an answer too: the mind reads it and corrects itself."""
        name = str(name or "").strip()
        args = args if isinstance(args, dict) else {}
        if name in OWNER_ONLY:
            return {"error": f"{name} is not yours to call: {OWNER_ONLY[name]}"}
        if name not in READS and name not in TRADES:
            return {"error": f"no tool {name!r}; the tools are: {', '.join(list(READS) + list(TRADES))}"}
        a = {k: v for k, v in args.items() if v is not None and str(v).strip() != ""}
        s = self.site
        s.dry_run = not self.trading_live()
        self._last_sats = 0
        try:
            if name == "site_routes":
                out = site.catalog(str(a.get("about", "")))
            elif name == "site_get":
                out = s.get(str(a.get("path", "")).strip())
            elif name == "market_ticker":
                out = s.ticker(str(a.get("symbol", "")))
            elif name == "order_book":
                out = s.book(str(a.get("symbol", "")), int(a.get("depth") or 5))
            elif name == "market_trades":
                out = s.trades(str(a.get("symbol", "")), int(a.get("count") or 5))
            elif name == "my_account":
                out = s.account()
            elif name == "place_order":
                out = s.place_order(str(a.get("symbol", "")), str(a.get("side", "")), a.get("qty", ""), a.get("price", ""), str(a.get("order_type", "")))
            elif name == "amend_order":
                out = s.amend_order(str(a.get("order_id", "")), a.get("price", ""), a.get("qty", ""), str(a.get("symbol", "")))
            elif name == "cancel_order":
                out = s.cancel_order(str(a.get("order_id", "")))
            elif name == "cancel_all_orders":
                out = s.cancel_all(str(a.get("symbol", "")))
            elif name == "deadman_switch":
                out = s.deadman(int(a.get("seconds") or 0))
            else:  # otc_offer
                out = s.otc_offer(str(a.get("give_chain", "")), a.get("give_amount", ""), str(a.get("get_chain", "")), a.get("get_amount", ""),
                                  int(a.get("timelock_hrs") or 24), str(a.get("contact") or self.name))
        except site.Refused as e:
            return {"error": str(e)}
        except (ValueError, TypeError) as e:
            return {"error": f"{name}: {str(e)[:160]}"}
        except Exception as e:  # the network, or the site
            return {"error": f"{name} could not reach the site: {type(e).__name__}: {str(e)[:120]}"}
        if name in TRADES:
            sent = not (isinstance(out, dict) and out.get("dry_run")) and not (isinstance(out, dict) and out.get("error"))
            if sent and self._last_sats:
                self.record(self._last_sats)
            self._log(name, a, out, sent)
        return out

    def _log(self, name: str, args: dict, out: Any, sent: bool) -> None:
        rec = {"ts": datetime.now(timezone.utc).isoformat(), "mind": self.name, "tool": name, "args": args, "sent": sent,
               "answer": json.loads(json.dumps(out, default=str))}
        try:
            with (self.logs_dir / ("trades.jsonl" if sent else "paper-trades.jsonl")).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass


def shorten(result: Any, limit: int = MID_RESULT_CHARS) -> str:
    """A tool's answer as one line of JSON a mind can hold: a long list keeps its first items and says how many."""
    def dump(x):
        return json.dumps(x, separators=(",", ":"), ensure_ascii=False, default=str)
    s = dump(result)
    if len(s) <= limit:
        return s
    if isinstance(result, list):
        k = len(result)
        while k > 0 and len(dump({"first": result[:k], "of": len(result)})) > limit:
            k = k * 3 // 4 if k > 8 else k - 1
        if k:
            return dump({"first": result[:k], "of": len(result)})
    return dump({"cut": s[: limit - 60], "characters_in_all": len(s)})
