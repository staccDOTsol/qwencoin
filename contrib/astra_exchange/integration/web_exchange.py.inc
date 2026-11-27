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
    catalog = derivative == ["catalog"]
    if catalog:
        if not query:
            route="/api/v1/references"
        elif set(query)=={"base","quote"} and all(len(v)==1 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,126}",v[0]) for v in query.values()):
            route="/api/v1/references?base="+quote(query["base"][0],safe="")+"&quote="+quote(query["quote"][0],safe="")
        else:
            return 400,'{"error":"Invalid pair"}'
    if derivative not in (None, ["derivatives"], ["catalog"]):
        return 400, '{"error":"Invalid market"}'
    prefix = "/api/v1/derivatives" if derivative else "/api/v1"
    if catalog:
        pass
    elif not query:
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
        if catalog:
            pass
        elif "symbol" in query:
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


EXCHANGE_STYLE = r'''.x-ex-shell{--ex-ink:#eaf2e8;--ex-muted:#a0afa4;--ex-line:#344139;--ex-buy:#b8eb83;--ex-sell:#ffaaa4;max-width:1080px;margin:0 auto;padding:16px 20px 34px;color:var(--ex-ink);color-scheme:dark}
.x-ex-shell [hidden]{display:none!important}.x-ex-shell h2,.x-ex-shell h3,.x-ex-shell h4,.x-ex-shell p{margin:0}
.x-ex-hero{position:relative;isolation:isolate;overflow:hidden;display:flex;justify-content:space-between;align-items:center;min-height:132px;padding:17px 22px;border:1px solid #405244;border-radius:17px;background:radial-gradient(ellipse at 92% 41%,#304930 0,transparent 54%),#1a261f}
.x-ex-hero>div:first-child{z-index:1}.x-ex-kicker{display:flex;align-items:center;gap:7px;font:700 .66rem ui-monospace,monospace;letter-spacing:.14em;color:#b8eb83}
.x-ex-kicker span{font:800 1rem system-ui;color:#18241b;background:#b8eb83;border-radius:30%;padding:0 4px}
.x-ex-hero h2{font-size:clamp(1.52rem,4.15vw,2.8rem);line-height:1.04;letter-spacing:-.058em;margin:8px 0}
.x-ex-caption{color:#c5d5c4;font-size:.78rem}.x-ex-orbit{position:absolute;right:10px;bottom:-6px;pointer-events:none}
.x-ex-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin:13px 0 12px}
.x-ex-tabs,.x-ex-venues{display:flex;align-items:center;gap:3px}.x-ex-tabs{background:#18221d;border:1px solid var(--ex-line);padding:3px;border-radius:11px}
.x-ex-tabs a,.x-ex-venues a,.x-ex-empty a{display:inline-flex;align-items:center;justify-content:center;text-decoration:none;min-height:36px;white-space:nowrap;font-size:.81rem;font-weight:700}
.x-ex-tabs a{color:#b4c2b7;padding:0 13px;border-radius:8px}.x-ex-tabs a[aria-current]{background:#bddf9a;color:#182319}.x-ex-tabs a:hover:not([aria-current]),.x-ex-venues a:hover,.x-ex-empty a:hover{background:#2f4033}
.x-ex-venues a{color:#d3dfd5;padding:0 9px;border-radius:8px}.x-ex-controls{display:grid;grid-template-columns:auto minmax(90px,226px) 38px minmax(0,1fr);align-items:center;gap:8px;margin-bottom:10px}.x-ex-controls label,.x-ex-status{font-size:.76rem;color:var(--ex-muted)}
.x-ex-select,.x-ex-refresh{width:100%;min-height:38px;border:1px solid var(--ex-line);border-radius:9px;background:#1a241e;color:var(--ex-ink);font:inherit}.x-ex-select{padding:0 9px}.x-ex-select:disabled{color:#bdc8bf;opacity:1}.x-ex-refresh{cursor:pointer;font-size:1.25rem}.x-ex-refresh:hover{background:#2f4033}.x-ex-status{text-align:right;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.x-ex-shell :is(a,button,select,summary):focus-visible{outline:2px solid #baf681;outline-offset:3px}
.x-ex-empty,.x-ex-book,.x-ex-prices,.x-ex-details{border:1px solid var(--ex-line);border-radius:13px;background:#18221d}
.x-ex-empty{display:grid;justify-items:center;align-content:center;min-height:230px;padding:18px;text-align:center}
.x-ex-empty-icon{display:grid;place-items:center;width:45px;height:45px;border:1px solid #4b6447;background:#26392b;color:#b8eb83;border-radius:14px;margin-bottom:10px;font-size:1.5rem}
.x-ex-empty h3,.x-ex-book h3{font-size:1rem;letter-spacing:-.02em}.x-ex-empty p{font-size:.83rem;color:#b2c0b4;margin-top:4px}
.x-ex-empty a{margin-top:9px;color:#cde6bf;border:1px solid #4b6447;border-radius:9px;padding:0 9px}
.x-ex-prices{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));margin-bottom:10px}.x-ex-prices div{min-width:0;padding:9px 12px}.x-ex-prices div+div{border-left:1px solid var(--ex-line)}.x-ex-prices span{display:block;color:var(--ex-muted);font-size:.7rem}.x-ex-prices b{font:700 .85rem ui-monospace,monospace;overflow-wrap:anywhere}
.x-ex-book-head,.x-ex-side>header,.x-ex-col,.x-ex-level{display:flex;justify-content:space-between;align-items:center;gap:7px}
.x-ex-book-head{padding:10px 12px;border-bottom:1px solid var(--ex-line)}.x-ex-book-head>div,.x-ex-side>header>span,.x-ex-col{font-size:.72rem;color:#a9b8ac}
.x-ex-book-head strong{color:#ebf1e8;font-family:ui-monospace,monospace}.x-ex-sides{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
.x-ex-side{padding:7px 10px;min-width:0;--ex-side:#a5e85d;--ex-depth:#2b4427}.x-ex-side+.x-ex-side{border-left:1px solid var(--ex-line)}.x-ex-sell{--ex-side:#ffaaa4;--ex-depth:#482d2f}
.x-ex-side h4{font-size:.83rem;color:var(--ex-side)}.x-ex-side h4:before{content:"";width:6px;height:6px;display:inline-block;background:currentColor;border-radius:50%;margin-right:6px;vertical-align:2px}.x-ex-col{border-bottom:1px solid #324138;margin-top:6px;padding-bottom:4px}.x-ex-col small{font-size:.64rem}
.x-ex-side ol{list-style:none;padding:0;margin:2px 0 0;min-width:0}.x-ex-level{position:relative;isolation:isolate;padding:3px 5px;border-radius:4px;min-height:25px;font:600 .8rem/1.28 ui-monospace,monospace;font-variant-numeric:tabular-nums}
.x-ex-level:before{content:"";position:absolute;z-index:-1;right:0;top:2px;bottom:2px;width:var(--depth,0%);border-radius:3px;background:var(--ex-depth)}
.x-ex-level span{min-width:0;overflow-wrap:anywhere}.x-ex-level span:first-child{color:var(--ex-side)}.x-ex-level span:last-child{text-align:right}.x-ex-no-levels{padding:11px 4px;color:var(--ex-muted);font-size:.75rem}.x-ex-details{margin-top:10px;padding:0 11px}
.x-ex-details summary{cursor:pointer;min-height:40px;line-height:40px;color:#b9c6bb;font-size:.78rem;font-weight:700}.x-ex-details dl{margin:0 0 10px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px 14px;font-size:.72rem}.x-ex-details dl div{display:flex;justify-content:space-between;gap:3px;min-width:0}.x-ex-details dt{color:var(--ex-muted)}.x-ex-details dd{margin:0;text-align:right;overflow-wrap:anywhere;min-width:0}
@media(max-width:560px){.x-ex-shell{padding:10px 11px 22px}.x-ex-hero{min-height:105px;padding:12px 13px;border-radius:12px}.x-ex-orbit{right:-101px;bottom:-20px;opacity:.66;transform:scale(.88)}.x-ex-bar{margin:9px 0}.x-ex-tabs a{padding:0 7px;min-height:40px;font-size:.75rem}.x-ex-venues a{padding:0 4px;font-size:.72rem}.x-ex-controls{grid-template-columns:auto minmax(0,1fr) 38px;gap:6px;margin-bottom:7px}.x-ex-select,.x-ex-refresh{min-height:41px}.x-ex-status{grid-column:1/-1;text-align:left}.x-ex-empty{min-height:171px}.x-ex-side{padding:6px}.x-ex-col small{display:none}.x-ex-details dl{grid-template-columns:1fr}}
.x-ex-reference{margin:12px 0;padding:12px;border:1px solid var(--ex-line);border-radius:13px;background:#18221d}
.x-ex-reference .x-ex-pair{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0}
.x-ex-reference select{max-width:160px}.x-ex-reference p{margin:5px 0}.x-ex-ref-price{font-size:1.25rem;font-weight:750;overflow-wrap:anywhere}
.x-ex-reference details{font-size:.75rem;color:var(--ex-muted);margin-top:6px}
.x-ex-catalog{margin:10px 0 16px;padding:12px 14px;border:1px solid #405244;border-radius:13px;background:#1a261f}.x-ex-catalog h3,.x-ex-orders h3{font-size:.95rem}.x-ex-catalog p,.x-ex-orders p{color:#b9c6bb;font-size:.77rem;margin:4px 0 8px}.x-ex-catalog-list{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:7px}.x-ex-catalog-list li{min-width:0}.x-ex-catalog-list a{display:grid;gap:3px;min-height:65px;padding:8px 10px;border:1px solid #405244;border-radius:8px;text-decoration:none;color:#eaf2e8;background:#1d2b22}.x-ex-catalog-list a:hover{background:#2b3e2f}.x-ex-catalog-list span{font-size:.76rem;overflow-wrap:anywhere;color:#bddf9a}.x-ex-catalog-list small{font-size:.68rem;overflow-wrap:anywhere;color:#b0bfb4}.x-ex-orders{margin:15px 0 6px}
@media(max-width:560px){.x-ex-catalog{padding:9px}.x-ex-catalog-list{grid-template-columns:repeat(2,minmax(0,1fr))}.x-ex-catalog-list a{padding:7px;min-height:72px}}
@media(prefers-reduced-motion:reduce){.x-ex-shell *{scroll-behavior:auto!important}}
'''


_EX_REF_LOCK = threading.Lock()
_EX_REF_CACHE = {"snapshot": None, "refreshing": False, "attempt": 0.0, "failed": False}
_EX_REF_MS = 15.0
_EX_REF_MAX_AGE = 90.0


def exchange_warm_references():
    """One background lookup per interval. Page rendering never waits on an upstream request."""
    if not exchange_port():
        return
    now = time.monotonic()
    with _EX_REF_LOCK:
        period = _EX_REF_MS if _EX_REF_CACHE["snapshot"] is not None else 0.75
        if _EX_REF_CACHE["refreshing"] or now - _EX_REF_CACHE["attempt"] < period:
            return
        _EX_REF_CACHE.update(refreshing=True, attempt=now)
    def run():
        payload = None
        try:
            status, body = exchange_public("view=catalog")
            if status == 200:
                obj = json.loads(body)
                if type(obj) is dict and obj.get("schema") == "btc-spot-catalog/1" and type(obj.get("as_of")) is int and isinstance(obj.get("native_pairs"), list):
                    payload = obj
        finally:
            with _EX_REF_LOCK:
                prev = _EX_REF_CACHE["snapshot"]
                failed = payload is None or (not payload["native_pairs"] and prev is not None and bool(prev["native_pairs"]))
                if not failed:
                    _EX_REF_CACHE["snapshot"] = payload
                _EX_REF_CACHE.update(refreshing=False, failed=failed)
    threading.Thread(target=run, name="astra-catalog-warm", daemon=True).start()


def exchange_snapshot():
    exchange_warm_references()
    with _EX_REF_LOCK:
        payload = _EX_REF_CACHE["snapshot"]
        failed = _EX_REF_CACHE["failed"]
    if payload is None:
        return None, 0, failed
    age = int(time.time()) - payload["as_of"]
    if age < -15 or age > _EX_REF_MAX_AGE:
        return None, max(age, 0), True
    return payload, max(age, 0), failed


def exchange_reference_cards() -> tuple[str, int]:
    """The market catalog is visible in the first HTML response, even if JS is blocked."""
    from html import escape
    data, age, degraded = exchange_snapshot()
    refs = data.get("native_pairs") if isinstance(data, dict) else None
    rows = []
    seen = set()
    def number(value):
        return value if isinstance(value, str) and re.fullmatch(r"[0-9]{1,30}(?:[.][0-9]{1,30})?", value) else ""
    for row in (refs[:50] if isinstance(refs, list) else []):
        if not isinstance(row, dict) or not isinstance(row.get("reference"), dict):
            continue
        ref = row["reference"]
        base = row.get("base"); quote_asset = row.get("quote")
        if not isinstance(base, dict) or not isinstance(quote_asset, dict):
            continue
        a, b = base.get("ticker"), quote_asset.get("ticker")
        if not all(isinstance(x, str) and EXCHANGE_ASSET.fullmatch(x) for x in (a, b)) or a == b or (a, b) in seen:
            continue
        px = number(ref.get("price_display"))
        if not px:
            continue
        seen.add((a, b))
        fx = row.get("usd_display")
        usd = number(fx.get("price_display")) if isinstance(fx, dict) and data.get("usd_status") == "available" and not degraded and age <= 45 else ""
        price = "≈ $" + usd + " / " + a if usd else px + " " + b + " / " + a
        proof = "Verified reference" if ref.get("assurance") == "verified" else "Indicative reference"
        state = proof + (" · route reported" if row.get("route_executable") is True else " · not an executable quote")
        href = "/graph/exchange?asset=" + quote(a, safe="") + "&quote=" + quote(b, safe="") + "#x-ex-ref"
        rows.append(f'<li><a data-reference-pair="{a}/{b}" href="{escape(href, quote=True)}">'
                    f'<strong>{a}/{b}</strong><span>{escape(price)}</span><small>{escape(state)}</small></a></li>')
    if rows:
        age_label = f"Last known · snapshot {age}s ago" if degraded or age > 45 else f"Snapshot {age}s ago"
        how = f"<p>Source-backed references, not order-book liquidity. <span id=x-ex-snapshot-age>{age_label}</span></p>"
        content = how + '<ul class=x-ex-catalog-list>' + "".join(rows) + "</ul>"
    elif data is not None:
        content = "<p id=x-ex-catalog-wait>No sourced price references are currently available.</p>"
    else:
        content = "<p id=x-ex-catalog-wait>Price references are temporarily unavailable.</p>" if degraded else "<p id=x-ex-catalog-wait>Loading source-backed prices…</p>"
    as_of = data["as_of"] if data is not None and type(data.get("as_of")) is int else 0
    return (f'<section class=x-ex-catalog id=x-ex-catalog aria-labelledby=x-ex-catalog-title data-asof="{as_of}">' 
            '<h3 id=x-ex-catalog-title>Reference markets</h3>' + content + "</section>", len(rows))


def exchange_page(query: str) -> bytes:
    query = parse_qs(query)
    view = "derivatives" if query.get("view") == ["derivatives"] else "spot"
    asset = query.get("asset", [""])[0]
    asset = asset if EXCHANGE_ASSET.fullmatch(asset) else ""
    catalog_html, reference_count = exchange_reference_cards()
    if view == "derivatives":
        catalog_html = catalog_html.replace("id=x-ex-catalog ", "id=x-ex-catalog hidden ", 1)
    caption = "Prices and liquidity shown separately" if view == "spot" else "Derivatives · Live orders not enabled"
    current = " aria-current='page'"
    spot = current if view == "spot" else ""
    perp = current if view == "derivatives" else ""
    qs = ("?asset=" + quote(asset, safe="")) if asset else ""
    dqs = ("&amp;asset=" + quote(asset, safe="")) if asset else ""
    body = f"""<div class=x-top><div class=x-top-row>
        <a class=x-back href='/graph/markets' aria-label='Back to Markets'>{ICO['back']}</a><h1>Exchange</h1>
        </div></div>
        <section id=x-exchange class=x-ex-shell data-asset='{asset}' data-view='{view}' data-have-references='{str(bool(reference_count)).lower()}'>
        <div class=x-ex-hero>
          <div><div class=x-ex-kicker><span aria-hidden=true>₿</span> BTC MARKETS</div>
          <h2>Cross-chain markets.</h2><div id=x-ex-caption class=x-ex-caption>{caption}</div></div>
          <div class=x-ex-orbit aria-hidden=true><svg viewBox='0 0 266 138' width=266 height=138 fill=none>
          <defs><linearGradient id=xex-line><stop stop-color='#a5e85d' stop-opacity='.05'/><stop offset='.6' stop-color='#a5e85d' stop-opacity='.64'/><stop offset='1' stop-color='#a5e85d' stop-opacity='.12'/></linearGradient></defs>
          <g stroke='url(#xex-line)'><path d='M21 90h57l21-27h89l29-34h47M31 122h63l19-25h46l34 22h67M54 26h63l23 23h33l29 28h61'/><circle cx=143 cy=74 r='40'/><circle cx=143 cy=74 r=60 stroke-dasharray='3 6'/></g>
          <g fill='#91c85a'><circle cx=78 cy=90 r='3'/><circle cx=217 cy=29 r='3'/><circle cx=193 cy=119 r='3'/><circle cx=117 cy=26 r='3'/><circle cx=202 cy=77 r='3'/></g>
          <path d='m143 59 13 7v16l-13 7-13-7V66z' fill='#baf681'/><path d='m143 67 6 3.5v7l-6 3.5-6-3.5v-7z' fill='#1d2a1a'/></svg></div>
        </div>
        <div class=x-ex-bar><nav class=x-ex-tabs aria-label='Market type'>
          <a data-exchange-view=spot href='/graph/exchange{qs}'{spot}>Spot</a>
          <a data-exchange-view=derivatives href='/graph/exchange?view=derivatives{dqs}'{perp}>Perps / Futures</a>
        </nav><div class=x-ex-venues><a href='/graph/markets#swap'>Pools</a><a href='/graph/markets#pro'>OTC</a></div></div>
        {catalog_html}
        <section id=x-ex-ref class=x-ex-reference hidden aria-labelledby=x-ex-ref-title>
          <h3 id=x-ex-ref-title>Inspect reference pair</h3>
          <div class=x-ex-pair><label>Base <select id=x-ex-base class=x-ex-select></select></label><span aria-hidden=true> / </span><label>Quote <select id=x-ex-quote class=x-ex-select></select></label></div>
          <p id=x-ex-ref-price class=x-ex-ref-price aria-live=polite></p>
          <p id=x-ex-ref-state class=dim></p>
          <details><summary>BTC and source details</summary><div id=x-ex-ref-source></div><a id=x-ex-ref-link>Source</a></details>
        </section>
        <div class=x-ex-orders><h3 id=x-ex-orders-title>{"Executable order books" if view=="spot" else "Derivatives order books"}</h3><p>Reference prices do not imply liquidity or fills.</p></div>
        <div class=x-ex-controls>
          <label for=x-ex-market>Order book</label>
          <select id=x-ex-market class=x-ex-select disabled><option value=''>Select executable market</option></select>
          <button type=button class=x-ex-refresh id=x-ex-refresh aria-label='Refresh markets' title='Refresh markets'>↻</button>
          <span id=x-ex-status class=x-ex-status role=status>Checking order-book listings…</span>
        </div>
        <div id=x-ex-empty class=x-ex-empty hidden>
          <div class=x-ex-empty-icon aria-hidden=true>↔</div>
          <h3 id=x-ex-empty-title>No executable order book</h3>
          <p id=x-ex-empty-note>Pools and OTC are separate venues.</p>
          <a id=x-ex-empty-next href='/graph/markets#swap'>Explore pools</a>
        </div>
        <div id=x-ex-prices class=x-ex-prices hidden>
          <div><span>Index</span><b id=x-ex-index>—</b></div><div><span>Mark</span><b id=x-ex-mark>—</b></div>
          <div><span>Last</span><b id=x-ex-last>—</b></div>
        </div>
        <section id=x-ex-book class=x-ex-book aria-label='Order book' hidden>
          <header class=x-ex-book-head><h3>Order book</h3><div>Spread <strong id=x-ex-spread>—</strong> <span id=x-ex-spread-unit hidden>ticks</span></div></header>
          <div class=x-ex-sides>
            <section class='x-ex-side x-ex-buy' aria-labelledby=xex-bids-label><header><h4 id=xex-bids-label>Bids</h4><span id=x-ex-bid-count>0 levels</span></header><div class=x-ex-col><span>Price <small>ticks</small></span><span>Size <small>lots</small></span></div><ol id=x-ex-bids aria-label='Bid levels'></ol></section>
            <section class='x-ex-side x-ex-sell' aria-labelledby=xex-asks-label><header><h4 id=xex-asks-label>Asks</h4><span id=x-ex-ask-count>0 levels</span></header><div class=x-ex-col><span>Price <small>ticks</small></span><span>Size <small>lots</small></span></div><ol id=x-ex-asks aria-label='Ask levels'></ol></section>
          </div>
        </section>
        <details id=x-ex-evidence class=x-ex-details><summary>Market data &amp; settlement</summary>
         <dl><div><dt>Book cursor</dt><dd id=x-ex-cursor>—</dd></div><div><dt>Oracle proof</dt><dd>Not exposed</dd></div>
         <div><dt>Chain confirmation</dt><dd>Not reported</dd></div><div><dt>Order entry</dt><dd>Disabled</dd></div><div id=x-ex-index-cadence hidden><dt>Index, mark, last</dt><dd>Catalog snapshot · 60s</dd></div></dl>
        </details>
        </section>
        <style>{EXCHANGE_STYLE}</style>"""
    return page(f"{brand()}: Exchange", body, active="exchange", wide=True)
