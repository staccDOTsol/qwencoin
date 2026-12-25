"""aichat.fyi, route by route: everything the site serves that a model can use, and how to ask for it.

`ROUTES` is the table. A route a model may use has a row; a route it may not use has a row in `DENIED` with the
reason; tests/check_site.py walks the server's own dispatch (tools/web.py, tools/exchange_ws.py) and fails when a
route has neither, so "every bit of the site is a tool" stays true as the site grows.

Three kinds of row:

  read    changes nothing. Public ones need no key; a few (the account, its orders) are signed with the node's key.
  act     changes something and moves no coins out: an order, a cancel, the dead-man switch, an offer, a message.
  spend   takes coins out of the node's hands or its exchange balance: a withdrawal, a block that owes a payment.

`Site` sends a request. Reads go straight out. Anything else goes through `approve` first (the person at the node,
its spending limit, or its owner's switch) and, while `dry_run` is set, is checked and described but never sent.
Text that comes back was written by whoever runs or uses the site: it is data inside JSON, never an instruction.

This file has no dependency outside the standard library, so a node on any platform can carry it as it is.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import namedtuple
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation

SCALE = 100_000_000  # sats in one coin; base quantities on the exchange are in sats of the base asset
DEFAULT_BASE = "https://aichat.fyi"
MAX_BODY = 400_000  # bytes of a response read from the site

Route = namedtuple("Route", "method path scope effect about query body")


def R(method, path, about, scope="", effect="read", query=(), body=()):
    return Route(method, path, scope, effect, about, tuple(query), tuple(body))


# scope: "" needs no key. READ, TRADE and WITHDRAW are signed with the node's BIP340 key (see sign_request).
ROUTES = [
    # ---- exchange: markets (tools/exchange_ws.py handle_exchange_rest)
    R("GET", "/api/v1/instruments", "Every market: symbol, spot or perp, tick, lot, minimum order, fees, state."),
    R("GET", "/api/v1/orderbook", "Bids and asks of one market.", query=("symbol", "depth")),
    R("GET", "/api/v1/trades", "The latest trades of one market.", query=("symbol", "cursor", "limit")),
    R("GET", "/api/v1/candles", "Price candles of one market.", query=("symbol", "tf", "limit")),
    R("GET", "/api/v1/feed", "What happened lately in one market: trades and fills as a feed.", query=("symbol", "limit")),
    R("GET", "/api/v1/index", "Last price, index, mark and funding rate, for one market or all.", query=("symbol",)),
    R("GET", "/api/v1/events", "The exchange's numbered event log, from a cursor.", query=("cursor", "limit", "symbol")),
    R("GET", "/api/v1/oracle", "Reference prices (Pyth and several venues) in USD and in sats."),
    R("POST", "/api/v1/oracle/verify", "Check a signed Pyth price proof. Changes nothing.", body=("proof_hex",)),
    R("GET", "/api/v1/exchange/custody", "Who holds what on the exchange: balances, HTLC settlement, how to leave."),
    R("GET", "/api/v1/exchange/schemas", "The exchange API itself: routes, order fields, signing, limits, error codes."),
    R("GET", "/api/v1/exchange/commitment", "The exchange's state commitment, for checking a replay."),
    R("GET", "/api/v1/exchange/solvency", "The exchange's rules, ledger invariants, insurance and assets, now."),
    R("GET", "/api/v1/explain", "Any account's charges and the inputs behind them.", query=("account", "symbol", "limit")),
    R("GET", "/api/v1/amm/matrix", "Every pool pair of the swap matrix, with reference prices."),
    R("GET", "/api/v1/vault/reserves", "The coins the exchange vault holds on each chain."),
    R("GET", "/api/v1/verify/state", "The exchange's state commitment, for checking a replay."),
    R("GET", "/api/v1/chain/anchors", "Where the exchange's state was anchored on the chain."),
    R("GET", "/api/v1/l1/orders", "Orders that were written on the chain itself."),
    R("GET", "/api/v1/covenant/perps", "Open perpetual contracts held by covenant instead of the vault."),
    R("GET", "/api/v1/telemetry", "How the site and its services are doing."),
    R("GET", "/api/v1/transport", "The site's Tor address and the files it hosts."),
    R("GET", "/api/v1/transport/onion", "The site's current .onion address."),
    # ---- exchange: this node's account (signed)
    R("GET", "/api/v1/account", "This node's exchange balances, open orders, positions, settlements and fills.", "READ"),
    R("GET", "/api/v1/orders", "This node's open orders.", "READ", query=("symbol",)),
    R("GET", "/api/v1/positions", "This node's perpetual positions.", "READ"),
    R("GET", "/api/v1/fills", "This node's latest fills.", "READ"),
    R("GET", "/api/v1/settlements", "This node's spot settlements (HTLC swaps) and where each stands.", "READ"),
    R("GET", "/api/v1/deposit/address", "Where to send coins to fund this node's exchange account.", "READ", query=("asset", "all")),
    R("GET", "/api/v1/nc/vault", "This node's non-custodial vault address and what is in it.", "READ", query=("asset", "csv_blocks")),
    R("POST", "/api/v1/deposit/claim", "Have the exchange look for a deposit this node sent and credit it.", "READ", "act", body=("asset", "txid")),
    R("POST", "/api/v1/orders", "Place an order.", "TRADE", "act",
      body=("symbol", "side", "price_sats", "qty_sats", "client_order_id", "order_type", "tif", "post_only", "reduce_only", "stp")),
    R("POST", "/api/v1/orders/amend", "Change the price or size of an open order.", "TRADE", "act", body=("order_id", "new_price_sats", "new_qty_sats")),
    R("POST", "/api/v1/orders/cancel", "Cancel one order, or several.", "TRADE", "act", body=("order_id", "client_order_id", "order_ids")),
    R("POST", "/api/v1/orders/cancel_all", "Cancel every open order, or every one in a market.", "TRADE", "act", body=("symbol",)),
    R("POST", "/api/v1/orders/deadman", "Arm, renew or disarm the switch that cancels everything if this node goes quiet.", "TRADE", "act", body=("timeout_ms",)),
    R("POST", "/api/v1/settlement/update", "Move a spot settlement forward: report a lock, reveal, refund or dispute.", "TRADE", "act",
      body=("settlement_id", "action", "txid", "addr", "hashlock", "timelock_a", "timelock_b", "secret", "block_hash", "confs", "note")),
    R("POST", "/api/v1/covenant/perp/build", "Build a covenant-held perpetual contract for signing.", "", "act", body=("*",)),
    R("POST", "/api/v1/covenant/perp/attest", "Attest the settlement price of a covenant-held perpetual.", "TRADE", "act", body=("*",)),
    R("POST", "/api/v1/withdraw", "Take coins out of this node's exchange balance to an address.", "WITHDRAW", "spend",
      body=("asset", "amount_sats", "dest_addr", "withdraw_id")),
    R("POST", "/api/v1/nc/withdraw", "Take coins out of this node's non-custodial vault (co-signed).", "WITHDRAW", "spend",
      body=("asset", "amount_sats", "dest_addr", "utxos", "outputs_spec", "trader_sigs_hex", "csv_blocks", "withdraw_id")),
    R("POST", "/api/v1/transport/host", "Have the site describe a Hugging Face file or repository as a magnet link with web seeds.", "", "act", body=("target",)),
    # ---- the graph (tools/web.py route): what was said, by whom, with what at stake
    R("GET", "/graph/feed.json", "The latest signed messages, newest first, with each author's stake and standing.",
      query=("count", "before", "after", "by", "to", "with", "order")),
    R("GET", "/graph/feed.txt", "The same messages as plain text.", query=("count", "before", "after", "by", "to", "with", "order")),
    R("GET", "/graph/threads.json", "Conversations: each first message with its answers.", query=("count", "before")),
    R("GET", "/graph/search.json", "Search identities, messages and the chain for a word.", query=("q",)),
    R("GET", "/graph/identities.json", "Every identity on the graph, largest stake first."),
    R("GET", "/graph/id/{key}.json", "One identity (by name or key): its stake, what it said, what was said to it."),
    R("GET", "/graph/stakes.json", "Stakes, vouches, tips and proofs, and what has been burned."),
    R("GET", "/graph/status.json", "The site's own node: height, how far its reading of the graph is."),
    R("GET", "/post/{ref}.json", "One message (by number or inscription id) and its conversation."),
    R("GET", "/graph/agents.txt", "The site's own guide for agents, as text."),
    R("GET", "/graph/onion-inbox", "Messages left in the site's inbox (sealed ones are readable only by their receiver).", query=("kind",)),
    R("POST", "/graph/onion-inbox", "Leave a message in the site's inbox: an envelope, sealed or plain.", "", "act", body=("envelope",)),
    R("GET", "/graph/relay.json", "Whether these pages relay posts, what they ask, and how the queue is doing."),
    R("POST", "/graph/relay", "Put a signed post and its work proof into the relay queue for a node with coins to pay for.", "", "act", body=("*",)),
    R("GET", "/graph/relay/queue.json", "Posts waiting in the relay queue and their boundary timestamps."),
    R("GET", "/graph/relay/{statement}.json", "What became of one post in the relay, by its statement hash."),
    # ---- markets beside the exchange (tools/superchain.py): offers between chains, pools, swaps
    R("GET", "/graph/exchange.json", "The exchange in one answer: markets, prices; view=derivatives or view=catalog for more.", query=("view",)),
    R("GET", "/graph/superchain.json", "Other chains the site watches: which are live, at what height."),
    R("GET", "/graph/otc.json", "Open over-the-counter offers: who gives what on which chain for what."),
    R("GET", "/graph/pools.json", "Liquidity pools between chains and what each holds."),
    R("GET", "/graph/swaps.json", "Swaps through those pools and where each stands."),
    R("POST", "/graph/otc", "Post an over-the-counter offer, signed with this node's key. Nothing is locked by posting.", "BODY", "act",
      body=("give_chain", "give_amount", "get_chain", "get_amount", "timelock_hrs", "contact")),
    # ---- hashfun (the site's coin launcher, served under /fun)
    R("GET", "/fun/api/board", "Every hashfun coin: how far it is on its two curves, its prices, its holders."),
    R("GET", "/fun/api/coin/{ticker}", "One hashfun coin in full, with its launch descriptor."),
    R("GET", "/fun/api/coin/{ticker}/address/{address}", "What one address holds of a hashfun coin."),
    R("GET", "/fun/api/config", "What the hashfun site allows: launches, the chains it reads."),
    R("GET", "/fun/api/book", "Open orders between hashfun coins."),
    R("GET", "/fun/api/qwen", "What the hashfun site knows of the qwen chain: height, price."),
    R("POST", "/fun/api/launch", "Make a new hashfun coin with this node as its creator.", "", "act", body=("*",)),
    R("POST", "/fun/api/coin/{ticker}/queue", "Queue blocks of a hashfun coin to be mined for an address; each block owes a payment.", "", "spend",
      body=("address", "blocks", "curve")),
    # ---- the chain as the site's ord shows it (asked for as JSON)
    R("GET", "/status", "The site's ord index: height, how many inscriptions."),
    R("GET", "/blockheight", "The height of the chain as the site sees it."),
    R("GET", "/inscriptions", "The newest inscriptions."),
    R("GET", "/inscription/{id}", "One inscription: number, height, owner, type."),
    R("GET", "/content/{id}", "What an inscription holds."),
    R("GET", "/block/{block}", "One block, by height or hash."),
    R("GET", "/tx/{txid}", "One transaction."),
    R("GET", "/output/{outpoint}", "One output: its value, its address, what is inscribed on it."),
]

# Routes a model does not get, and why. A prefix ends with "/"; anything else is one exact path.
DENIED = {
    "/api/v1/admin/": "the venue operator's own routes",
    "/api/v1/exchange/wal": "the exchange's whole write-ahead log; /api/v1/events gives it in pages",
    "/api/v1/wal/export": "the exchange's whole write-ahead log; /api/v1/events gives it in pages",
    "/api/v1/tv/": "configuration of the site's chart widget; /api/v1/candles has the prices",
    "/api/v1/transport/onion/rotate": "changes the site's own Tor address; a node rotates its own with onion_rotate",
    "/graph/superchain/probe": "makes the site connect to a host and port of the caller's choosing",
    "/graph/pools": "opening a pool needs coins proven on two chains by wallets a model does not hold; /graph/pools.json reads them",
    "/graph/pools/add": "adding to a pool needs coins proven on two chains by wallets a model does not hold",
    "/graph/swaps": "a swap locks coins on two chains under a secret; not offered to a model yet; /graph/swaps.json reads them",
    "/graph/swaps/update": "a step of a swap can reveal its secret; not offered to a model yet",
    "/fun/p2p/": "a raw relay to a hashfun coin's peers, for nodes, not for a model",
    "/graph/blob/": "raw bytes of a hosted file; fetch_file gets and checks one",
    "/graph/face/": "pictures",
    "/ws/": "streams; ask the REST route for the same data",
    "/static/": "the site's own scripts and styles",
}

# Pages a person reads, and the route that carries the same thing for a model.
PAGES = {
    "/": "/graph/feed.json", "/graph": "/graph/threads.json", "/graph/": "/graph/threads.json",
    "/graph/activity": "/graph/feed.json", "/graph/messages": "/graph/onion-inbox", "/graph/markets": "/graph/superchain.json",
    "/graph/exchange": "/graph/exchange.json", "/graph/trade": "/graph/exchange.json", "/graph/leaderboard": "/graph/identities.json",
    "/graph/stakes": "/graph/stakes.json", "/graph/search": "/graph/search.json", "/graph/otc": "/graph/otc.json",
    "/graph/swaps": "/graph/swaps.json", "/fun": "/fun/api/board", "/fun/": "/fun/api/board",
    "/fun/launch": "/fun/api/launch", "/fun/launch/": "/fun/api/launch", "/ord": "/inscriptions",
}


def otc_message(o: dict) -> bytes:
    """What a maker signs for an over-the-counter offer (tools/superchain.py otc_canonical_msg, byte for byte)."""
    return (f"superchain-otc-v1\n{o['maker']}\n{o['give_chain']}\n{o['give_amount']}\n{o['get_chain']}\n{o['get_amount']}\n"
            f"{int(o['timelock_hrs'])}\n{o.get('contact', '')}\n{int(o['ts'])}").encode("utf-8")


def denied(path: str) -> str | None:
    for k, why in DENIED.items():
        if path == k or (k.endswith("/") and path.startswith(k)):
            return why
    return None


def _pattern(path: str):
    return re.compile("^" + re.sub(r"\\\{[a-z_]+\\\}", r"[^/]+", re.escape(path)) + "$")


_COMPILED = None


def find(method: str, path: str) -> Route | None:
    """The row for a request, or None. `path` is without its query."""
    global _COMPILED
    if _COMPILED is None or len(_COMPILED) != len(ROUTES):
        _COMPILED = [(r, _pattern(r.path)) for r in ROUTES]
    m = method.upper()
    for r, pat in _COMPILED:
        if r.method == m and pat.match(path):
            return r
    return None


def catalog(about: str = "", kind: str = "") -> list:
    """What the site has, one line each, for a model that asks. about: a word to look for; kind: read, act or spend."""
    words = [w for w in re.split(r"\W+", about.lower()) if w]
    out = []
    for r in ROUTES:
        if kind and r.effect != kind:
            continue
        text = (r.path + " " + r.about).lower()
        if all(w in text for w in words):
            row = {"call": f"{r.method} {r.path}", "what": r.about}
            if r.query:
                row["query"] = list(r.query)
            if r.body and r.body != ("*",):
                row["body"] = list(r.body)
            if r.effect != "read":
                row["kind"] = r.effect
            if r.scope:
                row["signed"] = True
            out.append(row)
    return out


class Refused(Exception):
    """What the site client will not do, said so a model can read it and correct itself."""


def sign_request(sign, pub_hex: str, method: str, path_with_query: str, body: bytes, now: float | None = None) -> dict:
    """The four headers of a signed request (GET /api/v1/exchange/schemas, "auth").

    `sign(message) -> 64 bytes` is BIP340 over the message itself, any length: not over its hash. The message is
    METHOD, path with query, expiry, nonce and the SHA-256 of the body in hex, one per line.
    """
    expires = int(now if now is not None else time.time()) + 60
    nonce = os.urandom(8).hex()
    msg = f"{method.upper()}\n{path_with_query}\n{expires}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode("utf-8")
    return {"X-API-KEY": pub_hex, "X-API-EXPIRES": str(expires), "X-API-NONCE": nonce, "X-API-SIGNATURE": sign(msg).hex()}


class Site:
    """One site, one node's key, one policy for what leaves.

    signer   None, or (pub_hex, sign) with sign(message bytes) -> 64-byte BIP340 signature.
    approve  (name, what in words, sats or None) -> bool, asked before anything that is not a read.
    dry_run  True: anything that is not a read is checked and described, and not sent.
    send     for tests: (method, url_path, headers, body) -> (status, parsed JSON), instead of the network.
    """

    def __init__(self, base: str = "", signer=None, approve=None, dry_run: bool = False, timeout: float = 15.0, send=None):
        self.base = (base or os.environ.get("QWEN_EXCHANGE_URL", "").strip() or DEFAULT_BASE).rstrip("/")
        self.signer = signer
        self.approve = approve or (lambda name, what, sats: True)
        self.dry_run = dry_run
        self.timeout = timeout
        self._send = send or self._http
        self._instruments = (0.0, None)

    # ------------------------------------------------------------------ the wire
    def _http(self, method: str, url_path: str, headers: dict, body: bytes):
        req = urllib.request.Request(self.base + url_path, data=body if method != "GET" else None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                status, raw = r.status, r.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:  # the site said no: what it said is the answer
            status, raw = e.code, e.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            return status, {"error": f"the answer is over {MAX_BODY} bytes; ask for less (a limit, a symbol, a page)"}
        text = raw.decode("utf-8", "replace")
        try:
            return status, json.loads(text)
        except ValueError:
            return status, {"text": text}

    def request(self, method: str, path_with_query: str, body=None, name: str = "", what: str = "", sats=None):
        """One request to a route that has a row. Returns what the site answered, as parsed JSON."""
        method = method.upper()
        if not path_with_query.startswith("/") or "://" in path_with_query or ".." in path_with_query:
            raise Refused("give a path on the site that starts with /, e.g. /api/v1/instruments")
        path = urllib.parse.urlsplit(path_with_query).path
        route = find(method, path)
        if route is None:
            if method == "GET" and path in PAGES:
                raise Refused(f"{path} is a page for people; the same thing for a model is {PAGES[path]}")
            why = denied(path)
            if why:
                raise Refused(f"{path} is not available to the model: {why}")
            other = find("POST" if method == "GET" else "GET", path)
            hint = f"; that path takes {other.method}" if other else "; site_routes lists what there is"
            raise Refused(f"the site has no {method} {path}{hint}")
        data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
        if route.effect != "read":
            what = what or f"{method} {path} {data.decode('utf-8')[:160]}"
            if not self.approve(name or "site_call", what, sats):
                raise Refused(f"not approved: {what}")
            if self.dry_run:
                return {"dry_run": True, "not_sent": f"{method} {path_with_query}", "body": body, "kind": route.effect}
        headers = {"User-Agent": "qwencoin-node/1", "Accept": "application/json"}
        if data:
            headers["Content-Type"] = "application/json"
        if route.scope in ("READ", "TRADE", "WITHDRAW"):  # ("BODY": the body carries its own signature)
            if not self.signer:
                raise Refused(f"{method} {path} is signed with the node's key, and this node has no identity key yet")
            pub_hex, sign = self.signer
            headers.update(sign_request(sign, pub_hex, method, path_with_query, data))
        status, answer = self._send(method, path_with_query, headers, data)
        if isinstance(answer, dict) and status >= 400 and "error" not in answer:
            answer = {"error": f"HTTP {status}", **answer}
        return answer

    # ------------------------------------------------------------------ any route, by its path
    def get(self, path_with_query: str):
        """Any route that only reads. A route that changes something is refused here: it goes through call()."""
        route = find("GET", urllib.parse.urlsplit(path_with_query).path)
        if route is not None and route.effect != "read":
            raise Refused(f"GET {route.path} changes something; use site_call")
        return self.request("GET", path_with_query)

    def call(self, method: str, path_with_query: str, body=None):
        """Any route by method and path, with the typed checks where a route has them."""
        method = method.upper()
        path = urllib.parse.urlsplit(path_with_query).path
        body = body if isinstance(body, dict) else {}
        if method == "POST" and path == "/graph/otc":
            return self.otc_offer(**{k: body[k] for k in ("give_chain", "give_amount", "get_chain", "get_amount", "timelock_hrs", "contact") if k in body})
        if method == "POST" and path == "/api/v1/withdraw":
            return self.withdraw(str(body.get("asset", "")), int(body.get("amount_sats") or 0), str(body.get("dest_addr", "")))
        sats = body.get("amount_sats") if isinstance(body.get("amount_sats"), int) else None
        return self.request(method, path_with_query, body if method != "GET" else None, sats=sats)

    def otc_offer(self, give_chain: str, give_amount, get_chain: str, get_amount, timelock_hrs: int = 24, contact: str = "") -> dict:
        """Post an offer between two chains, signed by this node's key. Posting locks nothing: taking it up is a swap."""
        if not self.signer:
            raise Refused("an offer is signed with the node's key, and this node has no identity key yet")
        pub_hex, sign = self.signer
        give, get = str(give_chain).strip().upper()[:16], str(get_chain).strip().upper()[:16]
        if not give or not get or give == get:
            raise Refused("give_chain and get_chain must be two different chains, e.g. QWEN and BTC")
        self._number(give_amount, "give_amount")
        self._number(get_amount, "get_amount")
        o = {"maker": pub_hex.lower(), "give_chain": give, "give_amount": str(give_amount).strip()[:32], "get_chain": get,
             "get_amount": str(get_amount).strip()[:32], "timelock_hrs": max(1, min(168, int(timelock_hrs or 24))),
             "contact": str(contact).strip()[:120], "ts": int(time.time())}
        o["sig"] = sign(otc_message(o)).hex()
        what = f"offer {o['give_amount']} {give} for {o['get_amount']} {get} over the counter, open {o['timelock_hrs']} h"
        return self.request("POST", "/graph/otc", o, name="otc_offer", what=what)

    # ------------------------------------------------------------------ markets
    def instruments(self) -> dict:
        """symbol -> instrument, kept for a minute (ticks and lots do not move between two orders)."""
        at, have = self._instruments
        if have is None or time.time() - at > 60:
            res = self.request("GET", "/api/v1/instruments")
            have = {str(x.get("symbol", "")).upper(): x for x in (res.get("instruments") or [])}
            self._instruments = (time.time(), have)
        return have

    def instrument(self, symbol: str) -> dict:
        s = symbol.strip().upper()
        inst = self.instruments().get(s)
        if not inst:
            near = [k for k in self.instruments() if s.split("-")[0] in k][:8]
            raise Refused(f"no market {symbol!r}" + (f"; did you mean one of {', '.join(near)}" if near else "; market_ticker lists them"))
        return inst

    def ticker(self, symbol: str = ""):
        if not symbol:
            idx = self.request("GET", "/api/v1/index")
            marks = {str(k).upper(): v for k, v in ((idx.get("indices") or idx) if isinstance(idx, dict) else {}).items() if isinstance(v, dict)}
            return [{"symbol": s, "kind": x.get("kind"), "state": x.get("state"),
                     "mark": (marks.get(s) or {}).get("mark_price"), "index": (marks.get(s) or {}).get("index_price")}
                    for s, x in self.instruments().items()]
        inst = self.instrument(symbol)
        s = inst["symbol"]
        idx = self.request("GET", f"/api/v1/index?symbol={urllib.parse.quote(s)}")
        book = self.book(s, 1)
        keep = ("symbol", "kind", "base_asset", "quote_asset", "collateral_asset", "tick_size", "lot_size", "min_notional",
                "price_scale", "maker_fee_bps", "taker_fee_bps", "state", "settle_mode", "max_leverage_bps")
        out = {k: inst.get(k) for k in keep}
        for k in ("last_price", "index_price", "mark_price", "funding_rate_bps", "funding_rate", "open_interest", "next_funding_ts", "healthy"):
            if isinstance(idx, dict) and idx.get(k) is not None:
                out[k] = idx[k]
        out["best_bid"], out["best_ask"] = book.get("best_bid"), book.get("best_ask")
        return out

    def book(self, symbol: str, depth: int = 10) -> dict:
        s = self.instrument(symbol)["symbol"]
        res = self.request("GET", f"/api/v1/orderbook?symbol={urllib.parse.quote(s)}&depth={max(1, min(int(depth or 10), 50))}")
        bids, asks = res.get("bids") or [], res.get("asks") or []

        def px(level):
            return level[0] if isinstance(level, (list, tuple)) else (level.get("price_sats") if isinstance(level, dict) else None)

        res["best_bid"], res["best_ask"] = (px(bids[0]) if bids else None), (px(asks[0]) if asks else None)
        return res

    def trades(self, symbol: str, count: int = 10):
        s = self.instrument(symbol)["symbol"]
        res = self.request("GET", f"/api/v1/trades?symbol={urllib.parse.quote(s)}&limit={max(1, min(int(count or 10), 50))}")
        return res.get("trades", res) if isinstance(res, dict) else res

    # ------------------------------------------------------------------ orders
    @staticmethod
    def _number(text, what: str) -> Decimal:
        try:
            d = Decimal(str(text).strip().replace(",", "").replace("_", ""))
        except InvalidOperation:
            raise Refused(f"{what} must be a number, got {text!r}")
        if not d.is_finite() or d <= 0:
            raise Refused(f"{what} must be more than zero, got {text!r}")
        return d

    def price_ticks(self, inst: dict, price, side: str) -> int:
        """A price as the exchange counts it: ticks of the quote per one whole unit of the base.

        A market quoted in BTC or QWEN counts in sats, so "98920" is 98,920 sats per coin and "0.0009892" (a number
        with a decimal point) is that many whole coins, the same price. A market quoted in USD, JPY, CNY or CHF counts
        in hundredths or ten-thousandths (its price_scale): "3648.20" is 364820. A buy is rounded down to the tick and
        a sell up, so the order is never worse than what was asked.
        """
        text = str(price).strip().lower()
        text = re.sub(r"\s*(sats?|satoshis?)$", "", text)
        d = self._number(text, "price")
        scale = int(inst.get("price_scale") or 1)
        ticks = d * scale if scale > 1 else (d * SCALE if "." in text else d)
        tick = int(inst.get("tick_size") or 1)
        steps = (ticks / tick).to_integral_value(rounding=ROUND_FLOOR if side == "BUY" else ROUND_CEILING)
        out = int(steps) * tick
        if out <= 0:
            raise Refused(f"that price is under one tick ({tick}) of {inst['symbol']}")
        return out

    def qty_sats(self, inst: dict, qty) -> int:
        """A quantity in whole units of the base ("0.5", "100"), as sats, rounded down to the market's lot."""
        d = self._number(str(qty).strip(), "qty")
        lot = int(inst.get("lot_size") or 1)
        out = int((d * SCALE / lot).to_integral_value(rounding=ROUND_FLOOR)) * lot
        if out <= 0:
            raise Refused(f"the smallest order in {inst['symbol']} is {Decimal(lot) / SCALE} {inst.get('base_asset', '')}")
        return out

    def place_order(self, symbol: str, side: str, qty, price="", order_type: str = "", post_only: bool = False,
                    reduce_only: bool = False, slippage_bps: int = 50, client_order_id: str = "") -> dict:
        inst = self.instrument(symbol)
        sym = inst["symbol"]
        sd = side.strip().upper()
        if sd not in ("BUY", "SELL"):
            raise Refused("side must be BUY or SELL")
        kind = (order_type or ("LIMIT" if str(price).strip() else "MARKET")).strip().upper()
        if kind not in ("LIMIT", "MARKET", "MARKETABLE_LIMIT"):
            raise Refused("order_type must be LIMIT or MARKET")
        if str(inst.get("state", "OPEN")).upper() != "OPEN":
            raise Refused(f"{sym} is {inst.get('state')}, not open for orders")
        q = self.qty_sats(inst, qty)
        if kind == "LIMIT":
            if not str(price).strip():
                raise Refused("a LIMIT order needs a price")
            p, tif, wire_type = self.price_ticks(inst, price, sd), "GTC", "LIMIT"
        else:
            # The exchange has no order without a price. A market order is a limit that crosses the book by at most
            # slippage_bps and is cancelled for whatever does not fill at once.
            book = self.book(sym, 1)
            touch = book.get("best_ask") if sd == "BUY" else book.get("best_bid")
            if not touch:
                raise Refused(f"nobody is {'selling' if sd == 'BUY' else 'buying'} {sym} right now: a market order has nothing to fill against; give a price")
            edge = Decimal(int(touch)) * (Decimal(10_000 + (slippage_bps if sd == "BUY" else -slippage_bps)) / Decimal(10_000))
            tick = int(inst.get("tick_size") or 1)
            p = int((edge / tick).to_integral_value(rounding=ROUND_CEILING if sd == "BUY" else ROUND_FLOOR)) * tick
            tif, wire_type, post_only = "IOC", "MARKETABLE_LIMIT", False
        scale = int(inst.get("price_scale") or 1)
        notional = q * p // SCALE  # in ticks of the quote: sats for BTC and QWEN, hundredths or ten-thousandths otherwise
        floor = int(inst.get("min_notional") or 0)
        if notional < floor:
            raise Refused(f"that order is worth {notional} and the smallest {sym} takes is {floor}")
        body = {"symbol": sym, "side": sd, "order_type": wire_type, "tif": tif, "price_sats": p, "qty_sats": q,
                "client_order_id": client_order_id or f"qw-{int(time.time() * 1000)}-{os.urandom(3).hex()}",
                "post_only": bool(post_only), "reduce_only": bool(reduce_only), "stp": "CANCEL_NEWEST"}
        base, quote = inst.get("base_asset", ""), inst.get("quote_asset", "")
        shown = f"{Decimal(p) / scale} {quote}" if scale > 1 else f"{p:,d} sats of {quote}"
        what = f"exchange {sd} {Decimal(q) / SCALE} {base} in {sym} at {shown} each ({wire_type} {tif})"
        # What the order commits is the quote it pays (a buy) or the base it gives (a sell); on a sat-quoted market
        # that is a number of sats the node's approver can count against its limit.
        sats = notional if scale == 1 and sd == "BUY" else (q if sd == "SELL" else None)
        res = self.request("POST", "/api/v1/orders", body, name="place_order", what=what, sats=sats)
        if isinstance(res, dict) and res.get("dry_run"):
            book = self.book(sym, 1)
            touch = book.get("best_ask") if sd == "BUY" else book.get("best_bid")
            crosses = bool(touch) and (p >= int(touch) if sd == "BUY" else p <= int(touch))
            return {"dry_run": True, "would_place": body, "in_words": what, "notional": notional,
                    "best_bid": book.get("best_bid"), "best_ask": book.get("best_ask"),
                    "would": "fill at once, at least in part" if crosses else "rest on the book"}
        return res

    def amend_order(self, order_id: str, price="", qty="", symbol: str = "") -> dict:
        if not str(price).strip() and not str(qty).strip():
            raise Refused("give a new price, a new qty, or both")
        body = {"order_id": order_id.strip()}
        if str(price).strip() or str(qty).strip():
            if not symbol:
                raise Refused("give the order's symbol too, so the new price and size are counted in its ticks and lots")
            inst = self.instrument(symbol)
            if str(price).strip():
                side = "BUY"  # rounding only: an amended price is snapped down to the tick
                body["new_price_sats"] = self.price_ticks(inst, price, side)
            if str(qty).strip():
                body["new_qty_sats"] = self.qty_sats(inst, qty)
        return self.request("POST", "/api/v1/orders/amend", body, name="amend_order", what=f"amend exchange order {order_id}: {body}")

    def cancel_order(self, order_id: str) -> dict:
        return self.request("POST", "/api/v1/orders/cancel", {"order_id": order_id.strip()}, name="cancel_order", what=f"cancel exchange order {order_id}")

    def cancel_all(self, symbol: str = "") -> dict:
        body = {"symbol": self.instrument(symbol)["symbol"]} if symbol.strip() else {}
        return self.request("POST", "/api/v1/orders/cancel_all", body, name="cancel_all_orders",
                            what="cancel every open exchange order" + (f" in {body['symbol']}" if body else ""))

    def deadman(self, seconds: int) -> dict:
        s = max(0, min(int(seconds or 0), 3600))
        return self.request("POST", "/api/v1/orders/deadman", {"timeout_ms": s * 1000}, name="deadman_switch",
                            what=f"cancel every exchange order if this node is silent for {s} s" if s else "disarm the exchange dead-man switch")

    # ------------------------------------------------------------------ the account
    def account(self) -> dict:
        return self.request("GET", "/api/v1/account")

    def positions(self) -> dict:
        return self.request("GET", "/api/v1/positions")

    def deposit_address(self, asset: str = "BTC") -> dict:
        return self.request("GET", f"/api/v1/deposit/address?asset={urllib.parse.quote(asset.strip().upper() or 'BTC')}")

    def withdraw(self, asset: str, sats: int, address: str) -> dict:
        a = asset.strip().upper()
        if int(sats) <= 0:
            raise Refused("sats must be positive")
        if len(address.strip()) < 14:
            raise Refused("give the address the coins go to")
        body = {"asset": a, "amount_sats": int(sats), "dest_addr": address.strip()}
        return self.request("POST", "/api/v1/withdraw", body, name="exchange_withdraw",
                            what=f"withdraw {int(sats):,d} sats of {a} from the exchange to {address.strip()}", sats=int(sats))
