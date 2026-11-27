# Optional local exchange UI. Only allowlisted public GETs reach the loopback
# gateway. The web UI never forwards auth headers nor signs or places orders.
EXCHANGE_ASSET = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,47}\Z")
EXCHANGE_SYMBOL = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,47}(?:/[A-Z0-9][A-Z0-9._-]{0,46})?\Z")


def exchange_port() -> int:
    p = os.environ.get("QWEN_EXCHANGE_LOCAL_PORT", "")
    return int(p) if re.fullmatch(r"[0-9]{1,5}", p) and 0 < int(p) < 65536 else 0


def exchange_link(symbol: str = "") -> str:
    if not exchange_port():
        return ""
    query = "?asset=" + quote(symbol, safe="") if EXCHANGE_ASSET.fullmatch(symbol) else ""
    return "<a class=x-pill-sm href='/graph/exchange" + query + "'>Exchange</a>"


def exchange_public(query: str) -> tuple[int, str]:
    query = parse_qs(query, keep_blank_values=True)
    derivative = query.pop("view", None)
    if derivative not in (None, ["derivatives"]):
        return 400, '{"error":"Invalid market"}'
    prefix = "/api/v1/derivatives" if derivative else "/api/v1"
    if not query:
        route = prefix + "/instruments"
    elif set(query) == {"symbol"} and len(query["symbol"]) == 1 and EXCHANGE_SYMBOL.fullmatch(query["symbol"][0]):
        route = prefix + "/book?symbol=" + quote(query["symbol"][0], safe="")
    else:
        return 400, '{"error":"Invalid market"}'
    conn = http.client.HTTPConnection("127.0.0.1", exchange_port(), timeout=2)
    try:
        conn.request("GET", route, headers={"Accept": "application/json"})
        res = conn.getresponse()
        raw = res.read(262145)
        if res.status == 404:
            return 404, '{"error":"Market not listed"}'
        if res.status != 200 or len(raw) > 262144:
            return 503, '{"error":"Exchange unavailable"}'
        obj = json.loads(raw)
        if not isinstance(obj, (dict, list)):
            return 503, '{"error":"Exchange unavailable"}'
        if "symbol" in query:
            if type(obj) is not dict:
                return 503, '{"error":"Exchange unavailable"}'
            # JSON numbers wider than 53 bits cannot be read exactly by the web runtime.
            projected = {"symbol":query["symbol"][0],"cursor":str(obj.get("cursor",""))}
            for side in ("bids","asks"):
                if type(obj.get(side)) is not list:
                    return 503, '{"error":"Exchange unavailable"}'
                projected[side] = [[str(row[0]),str(row[1])] for row in obj[side][:15]
                                   if type(row) is list and len(row)==2 and
                                   all(type(v) is int and v>0 for v in row)]
            obj = projected
        elif type(obj) is dict:
            rows = obj.get("instruments", [])
            if type(rows) is not list:
                return 503, '{"error":"Exchange unavailable"}'
            instruments = []
            for row in rows[:1000]:
                if type(row) is not dict:
                    continue
                symbol = row.get("symbol")
                if derivative and type(row.get("contract")) is dict:
                    symbol = row["contract"].get("symbol")
                if type(symbol) is not str or not EXCHANGE_SYMBOL.fullmatch(symbol):
                    continue
                public = {"symbol":symbol}
                for name in ("index","mark","last"):
                    if type(row.get(name)) is int:
                        public[name] = str(row[name])
                instruments.append(public)
            obj = {"instruments":instruments}
        return 200, json.dumps(obj, allow_nan=False, separators=(",", ":"))
    except (OSError, ValueError, http.client.HTTPException):
        return 503, '{"error":"Exchange unavailable"}'
    finally:
        conn.close()


def exchange_page(query: str) -> bytes:
    query = parse_qs(query)
    view = "derivatives" if query.get("view") == ["derivatives"] else "spot"
    asset = query.get("asset", [""])[0]
    asset = asset if EXCHANGE_ASSET.fullmatch(asset) else ""
    body = (
        "<div class=x-top><div class=x-top-row>"
        f"<a class=x-back href='/graph/markets' aria-label='Back'>{ICO['back']}</a>"
        "<h1 style='flex:1'>Exchange</h1>"
        "<a class=x-pill-sm href='/graph/markets#swap'>Pools</a>"
        "<a class=x-pill-sm href='/graph/markets#pro'>OTC</a></div></div>"
        f"<section id=x-exchange class=x-fun-shell data-asset='{asset}' data-view='{view}'>"
        "<nav class=x-row-gap aria-label='Venue'>"
        "<a href='/graph/exchange' class=x-pill-sm>Spot</a>"
        "<a href='/graph/exchange?view=derivatives' class=x-pill-sm>Perps / Futures</a></nav>"
        "<p id=x-ex-prices hidden class=dim></p>"
        "<label for=x-ex-market>Market </label><select id=x-ex-market class=x-inp></select>"
        "<p id=x-ex-status role=status>Loading markets…</p>"
        "<div id=x-ex-book hidden class=x-fun-stats style='grid-template-columns:repeat(2,minmax(0,1fr))'>"
        "<div><b>Bids</b><div id=x-ex-bids></div></div>"
        "<div><b>Asks</b><div id=x-ex-asks></div></div></div>"
        "<p class=dim>Local preview · read only</p></section>"
    )
    return page(f"{brand()}: Exchange", body, active="markets", wide=True)
