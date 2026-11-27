"""Exercise the real v8 CSP, gateway, and responsive shell in local Chromium."""
import os
from playwright.sync_api import sync_playwright
from check_web import serving, web
from check_live_gateway import gateway
from types import SimpleNamespace

web.Handler.graph = SimpleNamespace(snap=None, progress="Waiting")
os.environ["FUN"] = "0"

with gateway() as api, serving(web.Handler) as port, sync_playwright() as pw:
    os.environ["QWEN_EXCHANGE_LOCAL_PORT"] = str(api)
    opts = {"executable_path":os.environ["ASTRA_CHROMIUM"]} if "ASTRA_CHROMIUM" in os.environ else {}
    browser = pw.chromium.launch(**opts)
    for width, height in [(1440, 900), (390, 844), (320, 740)]:
        page = browser.new_page(viewport={"width":width,"height":height})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(f"http://127.0.0.1:{port}/") else r.abort())
        route=f"http://127.0.0.1:{port}/graph/exchange?asset=TEST"
        page.goto(route)
        page.locator("#x-ex-asks li").first.wait_for(timeout=10000)
        assert page.locator("#x-ex-bids li").first.inner_text().split() == ["10","3"]
        assert page.locator("#x-ex-asks li").first.inner_text().split() == ["11","3"]
        assert page.locator("#x-ex-spread").inner_text() == "1"
        assert page.locator("#x-ex-market").input_value() == "TEST/BTC"
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.reload()
        page.locator("#x-ex-asks li").first.wait_for(timeout=10000)
        page.get_by_role('link',name='Perps / Futures').click()
        page.locator("#x-ex-index").get_by_text("10,000", exact=True).wait_for(timeout=10000)
        assert page.locator("#x-ex-market").input_value() == "TEST-PERP"
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not errors, errors
        print(f"{width}x{height}: v8 shell, CSP, actual spot quote and derivatives index, navigation and reload, no overflow or JS exceptions")
        page.close()
    browser.close()
