"""Browser acceptance for the Exchange BTC pair picker and USD/source display."""
import json
import os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit,parse_qs
from playwright.sync_api import sync_playwright
from check_web import serving,web
from catalog_source import CatalogSource

ROOT=Path(__file__).resolve().parents[1]
t=1795747561
# Deterministic test inputs only, never seeded or sent to the live site.
SNAP={
    "fun":[{"ticker":"GLD","id":"ab"*32,"curves":{"btc":{"price":100000,"blocks":0},
             "qwen":{"price":8000000,"blocks":12}}}],
    "usd":{"price":"61532.73","time":"2026-11-27T02:44:54Z","trade_id":1,
           "source":"https://api.exchange.coinbase.com/products/BTC-USD/ticker"},
}
import market_catalog
CAT=market_catalog.build_catalog(SNAP,as_of=t)
assert CAT["markets"]

class LocalCatalog(BaseHTTPRequestHandler):
    source=CatalogSource(1)
    source.latest=CAT
    def log_message(self,*args):pass
    def do_GET(self):
        p=urlsplit(self.path)
        if p.path=="/api/v1/references":status,obj=self.source.view(parse_qs(p.query))
        elif p.path=="/api/v1/instruments":status,obj=200,{"instruments":[]}
        else:status,obj=404,{}
        b=json.dumps(obj).encode()
        self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)

web.Handler.graph=SimpleNamespace(snap=None,progress='Waiting')
os.environ['FUN']='0'
with serving(LocalCatalog) as gateway,serving(web.Handler) as app,sync_playwright() as pw:
    os.environ["QWEN_EXCHANGE_LOCAL_PORT"]=str(gateway)
    opts={"executable_path":os.environ["ASTRA_CHROMIUM"]} if os.getenv("ASTRA_CHROMIUM") else {}
    browser=pw.chromium.launch(**opts)
    for w,h in ((1440,900),(390,844),(320,740)):
        page=browser.new_page(viewport={"width":w,"height":h})
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        host=f"http://127.0.0.1:{app}/"
        page.route("**/*",lambda r:r.continue_() if r.request.url.startswith(host) else r.abort())
        page.goto(host+"graph/exchange?asset=GLD")
        page.locator("#x-ex-ref").wait_for()
        page.get_by_text("Indicative only",exact=False).wait_for()
        page.get_by_text("No executable order book",exact=True).wait_for()
        assert page.locator("#x-ex-base").input_value().endswith("ab"*32)
        assert "GLD" in page.locator("#x-ex-ref-price").inner_text()
        page.get_by_text("BTC and source details").click()
        assert "BTC / GLD" in page.locator("#x-ex-ref-source").inner_text()
        qwen=next(v for v,a in CAT["assets"].items() if a["ticker"]=="QWEN")
        page.locator("#x-ex-quote").select_option(value=qwen)
        page.get_by_text("Indicative only",exact=False).wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not errors,errors
        page.close()
        print(f"{w}x{h}: source-bound USD, BTC reference detail, pair selection, no fabricated book/overflow or JS exceptions")
    browser.close()
