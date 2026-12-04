"""qwfork: ship a Bitcoin fork for a purpose, a la Qwencoin (see qwfork/__init__.py)."""
from __future__ import annotations

import argparse
import json
import sys

from . import base, chains, fork, links, site


def _print(obj) -> None:
    print(json.dumps(obj, indent=1, sort_keys=False, default=str))


def _fork_args(p) -> None:
    p.add_argument("--name", required=True)
    p.add_argument("--ticker", required=True, help="2 to 10 of A-Z 0-9")
    p.add_argument("--creator-address", required=True, help="your Bitcoin address (bc1..): creator fee on the fork, on Bitcoin and on Qwencoin")
    p.add_argument("--purpose", default="", help="what the fork is for (at most 500 bytes; committed in its id)")
    p.add_argument("--website", default="")
    p.add_argument("--x", default="")
    p.add_argument("--telegram", default="")
    p.add_argument("--image", help="PNG, JPEG, GIF or WebP, at most 64 KiB (committed in its id)")
    p.add_argument("--graduation-hashes", type=float, default=1e22)
    p.add_argument("--sats-total", type=float, default=0.7, help="BTC the BTC curve owes in all (default 0.7)")
    p.add_argument("--qwen-total", type=float, default=300.0, help="QWEN the QWEN curve owes in all (default 300)")
    p.add_argument("--fee-bps", type=int, default=100)


def _kw(a) -> dict:
    return {"name": a.name, "ticker": a.ticker, "creator_address": a.creator_address, "purpose": a.purpose,
            "website": a.website, "x": a.x, "telegram": a.telegram, "image": a.image,
            "graduation_hashes": a.graduation_hashes, "sats_total": a.sats_total, "qwen_total": a.qwen_total,
            "fee_bps": a.fee_bps}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="qwfork", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("base", help="the pinned consensus (hashfun release), fetched and checked")
    sub.add_parser("anchors", help="the Bitcoin and Qwencoin blocks a fork made now is anchored to, from public chains")
    t = sub.add_parser("terms", help="the site's terms for a fork whose QWEN curve owes this much")
    t.add_argument("--qwen-total", type=float, default=300.0)
    sub.add_parser("board", help="every fork the site runs")
    p = sub.add_parser("plan", help="a fork previewed locally: nothing is sent")
    _fork_args(p)
    p = sub.add_parser("launch", help="create the fork on the site (no node, no sync), then verify it")
    _fork_args(p)
    v = sub.add_parser("verify", help="a fork (ticker on the site, or a launch file) against the rules and the chains")
    v.add_argument("source")
    v.add_argument("--offline", action="store_true", help="the rules only: no chain or site is asked")
    lk = sub.add_parser("links", help="stable aichat.fyi deeplinks for a fork")
    lk.add_argument("ticker")
    a = ap.parse_args(argv)
    say = lambda *x: print(*x, file=sys.stderr)  # noqa: E731
    try:
        if a.cmd == "base":
            base.hashfun(say)
            _print(base.describe())
        elif a.cmd == "anchors":
            D = base.hashfun(say).descriptor
            out = {}
            for q, src in (("btc", chains.bitcoin()), ("qwen", chains.qwencoin())):
                h, hdr, period = D.btc_anchor_from_rpc(src)
                out[q] = {"height": h, "block": chains.header_hash(bytes.fromhex(hdr)), "period_time": period,
                          "agreed_by": [s.name for s in src.sources]}
            _print(out)
        elif a.cmd == "terms":
            _print(site.terms(int(round(a.qwen_total * fork.COIN))))
        elif a.cmd == "board":
            _print([{k: r.get(k) for k in ("ticker", "name", "height", "graduated", "genesis_time") if k in r} for r in site.board()])
        elif a.cmd == "plan":
            _print(fork.plan(say=say, **_kw(a)))
        elif a.cmd == "launch":
            res = fork.launch(say=say, **_kw(a))
            _print(res)
            return 0 if res["verify"]["ok"] else 1
        elif a.cmd == "verify":
            res = fork.verify(a.source, check_chains=not a.offline, check_site=not a.offline, say=say)
            _print(res)
            return 0 if res["ok"] else 1
        elif a.cmd == "links":
            _print(links.for_fork(a.ticker))
    except (base.BaseRefused, site.SiteRefused, chains.ChainError, ValueError) as e:
        print(f"qwfork: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
