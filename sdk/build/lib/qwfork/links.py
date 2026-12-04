"""Stable aichat.fyi deeplinks: SITE/d/<kind>/<ref>. The kinds are fixed (this table and tools/web.py DEEPLINKS
are the same list); where each leads can move with the site, and only the site's table changes. Ask any of them
with ?json for where it leads now instead of going there."""
from __future__ import annotations

import os
from urllib.parse import quote

from . import SITE

KINDS = {
    "coin": "a fork's page on the site (ticker)",
    "launch": "a fork's launch file: the descriptor every node of it needs (ticker)",
    "market": "an exchange market (symbol, e.g. XAU-USD-PERP or LANT-BTC)",
    "explain": "every charge to an exchange account, replayed from the exchange's log (64-hex key)",
    "post": "a post on the graph (inscription id or number)",
    "id": "an identity on the graph (key, its first 8+ digits, or name)",
    "oracle": "the verified on-chain Pyth prints the exchange marks on",
    "solvency": "the exchange's rules, ledger invariants and insurance, now",
    "wal": "the exchange's whole log, to replay (tools/exchange_audit.py)",
    "chains": "every chain the superchain radar tracks",
}


def site() -> str:
    return (os.environ.get("QWFORK_SITE") or SITE).rstrip("/")


def link(kind: str, ref: str = "") -> str:
    if kind not in KINDS:
        raise ValueError(f"no deeplink kind {kind!r}: {', '.join(KINDS)}")
    return f"{site()}/d/{kind}" + (f"/{quote(ref, safe='')}" if ref else "")


def for_fork(ticker: str) -> dict:
    t = ticker.upper()
    return {
        "coin": link("coin", t), "launch": link("launch", t),
        "spot_btc": link("market", f"{t}-BTC"), "spot_qwen": link("market", f"{t}-QWEN"),
        "chains": link("chains"),
    }
