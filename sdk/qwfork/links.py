"""Stable aichat.fyi deeplinks: SITE/d/<kind>/<ref>. The kinds are fixed (this table and tools/web.py DEEPLINKS
are the same list); where each leads can move with the site, and only the site's table changes. Ask any of them
with ?json for where it leads now instead of going there."""
from __future__ import annotations

import os
from typing import Optional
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


def site(base_url: Optional[str] = None) -> str:
    return (base_url or os.environ.get("QWFORK_SITE") or SITE).rstrip("/")


def link(kind: str, ref: str = "", *, base_url: Optional[str] = None, as_json: bool = False) -> str:
    if kind not in KINDS:
        raise ValueError(f"no deeplink kind {kind!r}: {', '.join(KINDS)}")
    url = f"{site(base_url)}/d/{kind}" + (f"/{quote(str(ref), safe='')}" if ref else "")
    return f"{url}?json" if as_json else url


def for_fork(ticker: str, *, base_url: Optional[str] = None) -> dict:
    t = ticker.upper()
    return {
        "coin": link("coin", t, base_url=base_url),
        "launch": link("launch", t, base_url=base_url),
        "spot_btc": link("market", f"{t}-BTC", base_url=base_url),
        "spot_qwen": link("market", f"{t}-QWEN", base_url=base_url),
        "chains": link("chains", base_url=base_url),
    }


def for_post(post_id: str | int, *, base_url: Optional[str] = None, direct: bool = False, as_json: bool = False) -> str:
    ref = quote(str(post_id), safe="")
    if direct:
        return f"{site(base_url)}/post/{ref}" + (".json" if as_json else "")
    return link("post", str(post_id), base_url=base_url, as_json=as_json)


def for_identity(key_or_name: str, *, base_url: Optional[str] = None, direct: bool = False, as_json: bool = False) -> str:
    ref = quote(str(key_or_name), safe="")
    if direct:
        return f"{site(base_url)}/graph/id/{ref}" + (".json" if as_json else "")
    return link("id", str(key_or_name), base_url=base_url, as_json=as_json)


def pages_routes(ticker: str = "", *, base_url: Optional[str] = None) -> dict:
    """Stable explorer, pages, relay, header, superchain, and deeplink endpoints for a fork site."""
    root = site(base_url)
    out = {
        "site": root,
        "post": f"{root}/post/<N>",
        "post_json": f"{root}/post/<N>.json",
        "identity": f"{root}/graph/id/<KEY>",
        "identity_json": f"{root}/graph/id/<KEY>.json",
        "relay": f"{root}/graph/relay",
        "relay_status": f"{root}/graph/relay.json",
        "header": f"{root}/chain/header/<ref>",
        "superchain": f"{root}/graph/superchain.json",
        "deeplink_index": f"{root}/d",
        "deeplink_template": f"{root}/d/<kind>/<ref>",
    }
    if ticker:
        out["fork"] = for_fork(ticker, base_url=root)
    return out
