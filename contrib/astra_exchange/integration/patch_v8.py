"""Apply the optional v8 exchange screen, only against the pinned v8 web source."""
import hashlib
import pathlib
import sys

BASE = "63bbabdc866ba0f75250de93dd3cd9701f49867b"
ROOT = pathlib.Path(__file__).parent
dst = pathlib.Path(sys.argv[1]) / "tools/web.py"
data = dst.read_bytes()
sha = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
if sha != BASE:
    raise SystemExit(f"Refusing to patch non-baseline tools/web.py ({sha})")
text = data.decode()
def substitute(before, after, count=1):
    global text
    if text.count(before) != count:
        raise SystemExit(f"Unexpected v8 source anchor count for {before!r}")
    text = text.replace(before, after)
substitute('LIVE = f"<script>{LIVE_JS}</script>"', 'LIVE_JS += ' + repr("\n" + (ROOT / "web_exchange.js").read_text() + "\n" + (ROOT / "web_rail.js").read_text()) + '\nLIVE = f"<script>{LIVE_JS}</script>"')
substitute('def markets_page(g: Graph) -> bytes:\n', (ROOT / 'web_exchange.py.inc').read_text() + '\n\ndef markets_page(g: Graph) -> bytes:\n')
substitute('        path, q, g = u.path.rstrip("/") or "/", parse_qs(u.query), self.graph\n',
'''        if exchange_port():
            if u.path in ("/graph/exchange", "/graph/exchange/"):
                return self.send(200, exchange_page(u.query), "text/html; charset=utf-8", {"Cache-Control": "no-store"})
            if u.path == "/graph/exchange.json":
                code, payload = exchange_public(u.query)
                return self.send(code, payload, "application/json; charset=utf-8", {"Cache-Control": "no-store"})
        path, q, g = u.path.rstrip("/") or "/", parse_qs(u.query), self.graph
''')
substitute('        + ("<button type=button class=x-pill-sm data-mkt-tab=swap>⇄ Swap</button>" )\n',
'''        + ("<button type=button class=x-pill-sm data-mkt-tab=swap>⇄ Swap</button>" )
        + exchange_link()
''')
substitute('            "<a class=x-pill-sm href=\'/graph/markets#chains\'>🌐 Chains</a>"\n            "</div></div></div>"',
'''            "<a class=x-pill-sm href='/graph/markets#chains'>🌐 Chains</a>"
            + exchange_link()
            + "</div></div></div>"''')
substitute('        "<a class=x-pill-sm href=\'/ord\'>Explorer</a>"\n        "</div></div></div>"',
'''        "<a class=x-pill-sm href='/ord'>Explorer</a>"
        + exchange_link(tk)
        + "</div></div></div>"''')
substitute('''    def do_POST(self) -> None:  # ord answers POST /inscriptions and /outputs (lists of ids): passed on, nothing else
        try:
            u = urlsplit(self.path)
''','''    def do_POST(self) -> None:  # ord answers POST /inscriptions and /outputs (lists of ids): passed on, nothing else
        try:
            u = urlsplit(self.path)
            if u.path in ("/graph/exchange", "/graph/exchange/", "/graph/exchange.json"):
                self.close_connection = True
                return self.send(405, "Read-only preview\\n", "text/plain; charset=utf-8", {"Allow": "GET, HEAD", "Cache-Control": "no-store"})
''')
substitute('    bcls = " class=x-wide" if wide else ""', '    bcls = " class=\\"x-wide x-ex-workspace\\"" if active == "exchange" else " class=x-wide" if wide else ""')
substitute('{left_rail}<main class=x-main>', '{left_rail}<main class=x-main>{rail_toggle}')
nav_start = text.index("    primary_nav = [", text.index("def page(title:"))
nav_end = text.index("    modal = (", nav_start)
text = text[:nav_start] + (ROOT / "web_nav.py.inc").read_text() + text[nav_end:]
substitute("<style>{CSS}</style></head><body{bcls}>", "<style>{CSS}{ASTRA_NAV_STYLE}</style></head><body{bcls}>")
substitute("def page(title:", "ASTRA_NAV_STYLE = " + repr((ROOT / "web_nav.css").read_text()) + "\n\n\ndef page(title:")
substitute('return page(f"{brand()}: FUN", body, active="markets", wide=True)', 'return page(f"{brand()}: FUN", body, active="fun", wide=True)', 2)
substitute('return page(f"{brand()}: ${tk}", body, active="markets", wide=True)', 'return page(f"{brand()}: ${tk}", body, active="fun", wide=True)')
mkt_anchor = '    body = top + f"<div id=x-mkt-term{fb_attr}>{hero}{tabs}{panel_fun}{panel_swap}{panel_chains}{panel_pro}</div>"\n'
substitute(mkt_anchor + '    return page(f"{brand()}: FUN", body, active="fun", wide=True)', mkt_anchor + '    return page(f"{brand()}: FUN", body, active="markets", wide=True)')
serve_anchor = "    threading.Thread(target=_sc_loop, args=(Handler.graph,), daemon=True).start()\n"
substitute(serve_anchor, serve_anchor + "    exchange_warm_references()\n")
substitute("_policy = []", "ASTRA_EARLY_EXCHANGE_JS = " + repr((ROOT / "web_exchange_early.js").read_text()) + "\nASTRA_EARLY_EXCHANGE = f\"<script>{ASTRA_EARLY_EXCHANGE_JS}</script>\"\n_policy = []")
csp_marker = "script-src 'sha256-{base64.b64encode(sha256(LIVE_JS.encode())).decode()}'; base-uri"
substitute(csp_marker, csp_marker.replace("'; base-uri", "' 'sha256-{base64.b64encode(sha256(ASTRA_EARLY_EXCHANGE_JS.encode())).decode()}'; base-uri"))
head_marker = "<html lang=en><head><meta charset=utf-8>"
substitute(head_marker, "<html lang=en><head><meta charset=utf-8>{ASTRA_EARLY_EXCHANGE if active == 'exchange' else ''}")
# HTTP CSP hashes are standard integrity metadata, not chain hashing.
policy_import = "def policy() -> str:\n    if not _policy:\n        import base64\n        from graph.modelhash import sha256"
substitute(policy_import, policy_import.replace("from graph.modelhash import sha256", "from hashlib import sha256 as _http_sha256\n        def sha256(data: bytes) -> bytes:\n            return _http_sha256(data).digest()"))
dst.write_text(text)
