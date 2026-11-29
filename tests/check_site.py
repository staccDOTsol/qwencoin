#!/usr/bin/env python3
"""rails/site.py against the site's own server code: no network, no node, a temporary directory.

  1. coverage   every route tools/web.py and tools/exchange_ws.py dispatch has a row in ROUTES, a reason in
                DENIED, or a JSON twin in PAGES. A new route on the site fails this until someone decides.
  2. signing    a request signed by rails/site.py passes the exchange's own verifier; one signed over the hash of
                the message (what rails/tools.py did before) does not.
  3. exchange   orders, amends, cancels, the dead-man switch, the account, a fill between two accounts and a
                withdrawal, through tools/exchange_ws.handle_exchange_rest and a real ExchangeEngine.
  4. units      prices and quantities as a model writes them, in the exchange's ticks and lots.
  5. policy     a dry run sends nothing, a refusal by the approver sends nothing, a denied path says why, a page
                names its JSON twin.
  6. otc        an offer signed here is the message tools/superchain.py verifies.

    python tests/check_site.py
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
import types
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

try:
    import fcntl  # noqa: F401
except ImportError:  # Windows: the engine uses it only to fence its WAL folder against a second matcher
    sys.modules["fcntl"] = types.SimpleNamespace(flock=lambda *a, **k: None, lockf=lambda *a, **k: None,
                                                 LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, LOCK_SH=1)

from rails import site as S  # noqa: E402

import exchange_engine as E  # noqa: E402
from exchange_ws import handle_exchange_rest  # noqa: E402

SCALE = S.SCALE
OK = []


def ok(what: str) -> None:
    OK.append(what)
    print("  ok  " + what)


def refused(fn, needle: str, what: str) -> None:
    try:
        fn()
    except S.Refused as e:
        assert needle in str(e), f"{what}: refused, but said {e!r} (wanted {needle!r})"
        ok(what)
        return
    raise AssertionError(f"{what}: was not refused")


# ------------------------------------------------------------------ 1. coverage
# Served by the site, and not something a model asks for.
NOT_FOR_A_MODEL = {"/robots.txt", "/sitemap.xml", "/favicon.ico", "/graph/tv-charts.js", "/llms.txt", "/log", "/address",
                   "/node", "/model.log", "/api/v1/", "/fun", "/fun/", "/graph/", "/graph/id/", "/u/", "/post/", "/content/",
                   "/api/v1/tv/config", "/api/v1/tv/time", "/api/v1/tv/symbols", "/api/v1/tv/history", "/graph/pictures",
                   "/graph/bookmarks", "/graph/trade/"}


def served_paths() -> set:
    """Path literals the two servers compare a request's path with."""
    found = set()
    for name in ("web.py", "exchange_ws.py"):
        for line in (ROOT / "tools" / name).read_text(encoding="utf-8").splitlines():
            if "fetch(" in line or "href=" in line or "signedFetch(" in line:
                continue  # the pages' own scripts and links, not the dispatch
            if not re.search(r"\bpath(\.startswith)?\s*(==|in\b|\()", line):
                continue
            for p in re.findall(r"[\"'](/[A-Za-z0-9_./\-]*)[\"']", line):
                if re.match(r"^/(api/v1|graph|fun|ws|post|status|inscriptions?|content|ord|robots|sitemap|favicon|llms|log|address|node|model|u|static)\b", p):
                    found.add(p)
    return found


def accounted(p: str) -> bool:
    if p in NOT_FOR_A_MODEL or p in S.PAGES or S.denied(p) or S.denied(p.rstrip("/") + "/"):
        return True
    for r in S.ROUTES:
        fixed = r.path.split("{")[0]
        if S._pattern(r.path).match(p) or (p.endswith("/") and fixed.startswith(p)) or (fixed.endswith("/") and p == fixed):
            return True
    return False


def coverage() -> None:
    print("[1/6] every route the site dispatches is a row, a refusal with a reason, or a page with a twin")
    paths = served_paths()
    assert len(paths) > 60, f"only {len(paths)} routes found: the extraction no longer reads the dispatch"
    missing = sorted(p for p in paths if not accounted(p))
    assert not missing, "the site serves these and rails/site.py says nothing about them: " + ", ".join(missing)
    ok(f"{len(paths)} dispatched paths accounted for by {len(S.ROUTES)} rows, {len(S.DENIED)} refusals, {len(S.PAGES)} pages")
    seen = set()
    for r in S.ROUTES:
        assert (r.method, r.path) not in seen, f"two rows for {r.method} {r.path}"
        seen.add((r.method, r.path))
        assert r.effect in ("read", "act", "spend") and r.scope in ("", "READ", "TRADE", "WITHDRAW", "BODY"), r
        assert not S.denied(r.path), f"{r.path} is both a row and refused"
    ok("no route is listed twice or both offered and refused")
    assert S.catalog("order book") and S.catalog(kind="spend") and not S.catalog("no-such-word-anywhere")
    ok("the catalog filters by word and by kind")
    carried = ROOT / "contrib" / "win-iq4-farm" / "aichat_site.py"
    if carried.exists():  # the Windows farm kit carries this file under another name, so it needs nothing else of the repository
        same = carried.read_text(encoding="utf-8").splitlines() == (ROOT / "rails" / "site.py").read_text(encoding="utf-8").splitlines()
        assert same, "contrib/win-iq4-farm/aichat_site.py is no longer rails/site.py: copy it again"
        ok("the Windows farm kit's copy is this file")


# ------------------------------------------------------------------ 2. signing
def signer(sec_hex: str):
    sec = bytes.fromhex(sec_hex)
    return E.bip340_pubkey_hex(sec_hex), (lambda msg: E._bip340.sign_schnorr(sec, msg, b"\x00" * 32))


def signing() -> None:
    print("[2/6] a request signed here passes the exchange's own verifier")
    pub, sign = signer("11" * 32)
    body = b'{"symbol":"QWEN-BTC"}'
    h = S.sign_request(sign, pub, "post", "/api/v1/orders/cancel_all", body, now=1_800_000_000)
    assert E.bip340_verify_request(h["X-API-KEY"], h["X-API-SIGNATURE"], "POST", "/api/v1/orders/cancel_all", int(h["X-API-EXPIRES"]), h["X-API-NONCE"], body)
    ok("signature over the message itself verifies")
    assert not E.bip340_verify_request(h["X-API-KEY"], h["X-API-SIGNATURE"], "POST", "/api/v1/orders/cancel_all?x=1", int(h["X-API-EXPIRES"]), h["X-API-NONCE"], body)
    ok("the query string is part of what is signed")
    import hashlib
    msg = f"POST\n/api/v1/orders/cancel_all\n{h['X-API-EXPIRES']}\n{h['X-API-NONCE']}\n{hashlib.sha256(body).hexdigest()}".encode()
    old = sign(hashlib.sha256(msg).digest()).hex()
    assert not E.bip340_verify_request(pub, old, "POST", "/api/v1/orders/cancel_all", int(h["X-API-EXPIRES"]), h["X-API-NONCE"], body)
    ok("a signature over the hash of the message (the old rails/tools.py) is rejected by the exchange")


# ------------------------------------------------------------------ 3-5. the exchange, in process
class Bench:
    """A real engine in a temporary folder, and Site objects wired to its REST handler instead of the network."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="qsite_")
        self.eng = E.ExchangeEngine(self.tmp, enable_deadman_thread=False)
        self.sent = []

    def send(self, method, url_path, headers, body):
        u = urlsplit(url_path)
        self.sent.append((method, u.path))
        return handle_exchange_rest(self.eng, method, u.path, url_path, parse_qs(u.query), headers, body)

    def site(self, sec_hex: str = "", **kw) -> S.Site:
        return S.Site("http://bench", signer=signer(sec_hex) if sec_hex else None, send=self.send, **kw)

    def close(self):
        try:
            self.eng.close()
        finally:
            shutil.rmtree(self.tmp, ignore_errors=True)


def exchange(b: Bench) -> None:
    print("[3/6] orders, the account and a fill, through the exchange's own REST handler")
    maker_sec, taker_sec = "11" * 32, "33" * 32
    maker, taker = b.site(maker_sec), b.site(taker_sec)
    mpub, tpub = E.bip340_pubkey_hex(maker_sec), E.bip340_pubkey_hex(taker_sec)
    b.eng.deposit(mpub, "QWEN", 100 * SCALE, deposit_id="d1")
    b.eng.deposit(mpub, "BTC", 10 * SCALE, deposit_id="d2")
    b.eng.deposit(tpub, "BTC", 10 * SCALE, deposit_id="d3")

    assert "QWEN-BTC" in maker.instruments()
    t = maker.ticker("QWEN-BTC")
    assert t["symbol"] == "QWEN-BTC" and t["tick_size"] and t["best_bid"] is None and t["best_ask"] is None
    ok("market_ticker reads one market with an empty book")
    assert isinstance(maker.ticker(), list) and len(maker.ticker()) >= 5
    ok("market_ticker with no symbol lists every market")

    r = maker.place_order("qwen-btc", "sell", "2", "100000")
    assert r.get("order", {}).get("status") in ("NEW", "OPEN", "RESTING", "ACCEPTED"), r
    oid = r["order"]["order_id"]
    assert r["order"]["price_sats"] == 100_000 and r["order"]["qty_sats"] == 2 * SCALE
    ok("place_order LIMIT rests on the book in the exchange's units")
    book = maker.book("QWEN-BTC", 5)
    assert book["best_ask"] == 100_000 and book["best_bid"] is None, book
    ok("order_book shows it and names the best ask")
    acct = maker.account()
    assert any(o["order_id"] == oid for o in acct["open_orders"])
    ok("my_account is signed, accepted and lists the open order")

    r = maker.amend_order(oid, price="100010", symbol="QWEN-BTC")
    assert (r.get("order") or r).get("price_sats") == 100_010, r
    ok("amend_order moves the price")
    r = taker.place_order("QWEN-BTC", "BUY", "0.5")  # no price: a market order
    fills = r.get("fills") or []
    assert r["order"]["status"] == "FILLED" and r["order"]["tif"] == "IOC", r["order"]
    assert fills and fills[0]["price_sats"] == 100_010 and fills[0]["qty_sats"] == SCALE // 2, fills
    ok("place_order MARKET crosses the book as a bounded IOC limit and fills")
    assert len(taker.trades("QWEN-BTC", 5)) >= 1
    ok("market_trades shows the trade")
    refused(lambda: taker.place_order("QWEN-BTC", "SELL", "1"), "nobody is buying", "a market order against an empty side is refused before it is sent")

    r = maker.deadman(30)
    assert "error" not in r, r
    ok("deadman_switch arms")
    assert "error" not in maker.deadman(0)
    ok("deadman_switch disarms")
    r = maker.cancel_order(oid)
    assert "error" not in r, r
    assert not maker.account()["open_orders"]
    ok("cancel_order takes the rest of the order off the book")
    maker.place_order("QWEN-BTC", "SELL", "1", "200000")
    maker.place_order("QWEN-BTC", "SELL", "1", "200010")
    r = maker.cancel_all("QWEN-BTC")
    assert r.get("count", len(r.get("canceled", []))) == 2 and not maker.account()["open_orders"], r
    ok("cancel_all_orders cancels both")
    assert "positions" in maker.positions()
    ok("my_positions is signed and accepted")

    r = taker.withdraw("btc", 100_000, "bc1q" + "q" * 38)
    assert r.get("ok") and r["withdrawal"]["amount_sats"] == 100_000, r
    ok("exchange_withdraw queues a withdrawal")
    stranger = b.site("77" * 32)
    r = stranger.place_order("QWEN-BTC", "BUY", "1", "90000")
    assert "error" in r and "INSUFFICIENT" in str(r.get("code", "")) + str(r.get("error", "")).upper(), r
    ok("an account with no deposit cannot place an order: the exchange says so")


def units(b: Bench) -> None:
    print("[4/6] prices and quantities as a model writes them")
    s = b.site()
    q, x = s.instrument("QWEN-BTC"), s.instrument("XAU-USD-PERP")
    assert s.price_ticks(q, "98925", "BUY") == 98920 and s.price_ticks(q, "98925", "SELL") == 98930
    ok("a buy rounds down to the tick and a sell up")
    assert s.price_ticks(q, "0.0009892", "BUY") == 98920 and s.price_ticks(q, "98,920 sats", "BUY") == 98920
    ok("sats, sats with a unit, and whole coins with a decimal point are the same price")
    assert s.price_ticks(x, "3648.20", "BUY") == 364820
    ok("a USD-quoted market counts in its price_scale")
    assert s.qty_sats(q, "0.015") == 1_000_000 and s.qty_sats(q, "2") == 2 * SCALE
    ok("a quantity rounds down to the lot")
    refused(lambda: s.qty_sats(q, "0.001"), "smallest order", "a quantity under one lot is refused")
    refused(lambda: s.price_ticks(q, "abc", "BUY"), "must be a number", "a price that is not a number is refused")
    refused(lambda: s.instrument("NOPE-BTC"), "no market", "an unknown market is refused")
    refused(lambda: s.place_order("QWEN-BTC", "BUY", "0.01", "10"), "smallest", "an order under the market's minimum is refused before it is sent")


def policy(b: Bench) -> None:
    print("[5/6] what leaves, and what does not")
    sec = "11" * 32
    seq0, sent0 = b.eng.event_seq, len(b.sent)
    dry = b.site(sec, dry_run=True)
    r = dry.place_order("QWEN-BTC", "SELL", "1", "150000")
    assert r["dry_run"] and r["would_place"]["price_sats"] == 150_000 and r["would"] == "rest on the book", r
    assert b.eng.event_seq == seq0 and not any(m == "POST" for m, _ in b.sent[sent0:])
    ok("a dry-run order is checked and described, and no POST reaches the exchange")
    r = dry.withdraw("BTC", 5000, "bc1q" + "q" * 38)
    assert r["dry_run"] and r["kind"] == "spend" and b.eng.event_seq == seq0
    ok("a dry-run withdrawal is not sent")
    asked = []
    no = b.site(sec, approve=lambda name, what, sats: asked.append((name, what, sats)) and False)
    refused(lambda: no.place_order("QWEN-BTC", "SELL", "1", "150000"), "not approved", "an order the approver refuses is not sent")
    assert asked[0][0] == "place_order" and "SELL 1 QWEN" in asked[0][1] and asked[0][2] == SCALE and b.eng.event_seq == seq0
    ok("the approver is told the order in words and the sats it commits")
    refused(lambda: no.withdraw("BTC", 5000, "bc1q" + "q" * 38), "not approved", "a withdrawal the approver refuses is not sent")
    assert asked[-1] == ("exchange_withdraw", "withdraw 5,000 sats of BTC from the exchange to bc1q" + "q" * 38, 5000)
    ok("the approver is told the amount and the address of a withdrawal")
    assert "error" not in no.account()
    ok("reads do not ask the approver")
    anon = b.site()
    refused(lambda: anon.account(), "no identity key", "a signed route without a key is refused here, not by the exchange")
    refused(lambda: anon.get("/api/v1/admin/withdrawals"), "operator", "an operator route says why it is refused")
    refused(lambda: anon.get("/graph/markets"), "/graph/superchain.json", "a page names its JSON twin")
    refused(lambda: anon.get("/api/v1/nope"), "site_routes", "an unknown path points at the catalog")
    refused(lambda: anon.get("https://example.com/x"), "starts with /", "a full URL is refused: one site only")
    refused(lambda: anon.get("/api/v1/../admin/withdrawals"), "starts with /", "a path that climbs is refused")
    refused(lambda: anon.request("POST", "/graph/swaps", {}), "two chains", "a swap route says why it is refused")
    assert anon.get("/api/v1/exchange/schemas")["auth"]["scheme"] == "BIP340-Schnorr"
    ok("site_get reads a public route")
    r = b.site(sec, dry_run=True).call("POST", "/api/v1/orders/cancel_all", {"symbol": "QWEN-BTC"})
    assert r["dry_run"] and r["kind"] == "act"
    ok("site_call on a route that changes something honours the dry run")


def otc() -> None:
    print("[6/6] an over-the-counter offer signed here is what the site verifies")
    pub, sign = signer("11" * 32)
    posted = {}
    s = S.Site("http://bench", signer=(pub, sign), send=lambda m, p, h, body: (posted.update(m=m, p=p, h=h, body=body) or (201, {"id": "x"})))
    s.otc_offer("qwen", "100", "btc", "0.09", 48, "qwen-11111111")
    import json
    o = json.loads(posted["body"])
    assert posted["m"] == "POST" and posted["p"] == "/graph/otc" and "X-API-KEY" not in posted["h"]
    assert o["maker"] == pub and o["give_chain"] == "QWEN" and o["get_chain"] == "BTC" and o["timelock_hrs"] == 48
    assert E._bip340.verify_schnorr(bytes.fromhex(pub), bytes.fromhex(o["sig"]), S.otc_message(o))
    ok("the offer carries a signature by the node's key over the offer")
    try:
        import superchain
        assert superchain.otc_canonical_msg(o) == S.otc_message(o)
        ok("the signed bytes are tools/superchain.py's canonical message, byte for byte")
    except ImportError as e:
        print(f"  --  tools/superchain.py could not be imported here ({e}); its canonical message was not compared")
    refused(lambda: s.otc_offer("QWEN", "1", "QWEN", "1"), "two different chains", "an offer of a chain for itself is refused")


def main() -> None:
    coverage()
    signing()
    b = Bench()
    try:
        exchange(b)
        units(b)
        policy(b)
    finally:
        b.close()
    otc()
    print(f"ALL PASS: {len(OK)} checks")


if __name__ == "__main__":
    main()
