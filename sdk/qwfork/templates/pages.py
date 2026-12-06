"""Explorer & Pages templates (server.py, config.json, index.html, superchain.json)."""
from __future__ import annotations

import html
import json


STABLE_ROUTES = (
    "/post/<N>",
    "/graph/id/<KEY>",
    "/graph/relay",
    "/graph/relay.json",
    "/d/<kind>/<ref>",
    "/chain/header/<height|hash>",
    "/graph/superchain.json",
)


def render_superchain_json(ctx: dict, interop_entry: dict | None = None) -> str:
    """Render pages/superchain.json compatible with tools/superchain.py & tools/web.py."""
    ticker = ctx["ticker"]
    btc_a = ctx["anchors"]["btc"]
    qwen_a = ctx["anchors"]["qwen"]
    if isinstance(interop_entry, dict) and interop_entry.get("ticker"):
        fork_entry = dict(interop_entry)
    else:
        algo = (
            f"QWork ({ctx['pow'].get('qwork_mode') or 'model_hash'})"
            if ctx["pow"]["mode"] == "model_hash"
            else "Hashfun PoW Launch (BTC & QWEN Curves)"
            if ctx["issuance"]["mode"] == "fun_curve"
            else "SHA-256d (Bitcoin Inquisition 29.4)"
        )
        fork_entry = {
            "ticker": ticker,
            "name": ctx["name"],
            "category": "hashfun",
            "is_sha256": True,
            "auxpow": False,
            "magic": ctx["magic"],
            "port": ctx["p2p_port"],
            "hrp": ctx["hrp"],
            "htlc_tier": "P2WSH",
            "safe_confs": int(qwen_a.get("confs") or 6),
            "algo": algo,
            "live": False,
            "method": "kit",
            "height": 0,
            "hashrate": 0,
            "hashrate_str": "",
            "blocks_24h": 0,
            "subver": f"/{ctx['slug']}:29.4/",
            "peer": "",
            "rtt_ms": None,
            "segwit": True,
            "explorer": f"/d/coin/{ticker}",
            "descriptor_hash": ctx["descriptor_hash"],
            "genesis_hash": ctx["genesis_hash"],
            "anchors": {
                "btc": {"height": btc_a["height"], "hash": btc_a["hash"]},
                "qwen": {"height": qwen_a["height"], "hash": qwen_a["hash"]},
            },
            "sources": ["qwfork-kit"],
        }

    chains = [
        fork_entry,
        {
            "ticker": "BTC",
            "name": "Bitcoin",
            "category": "canonical",
            "is_sha256": True,
            "auxpow": False,
            "magic": "f9beb4d9",
            "port": 8333,
            "hrp": "bc",
            "htlc_tier": "P2WSH",
            "safe_confs": int(btc_a.get("confs") or 1),
            "algo": "SHA-256d",
            "live": False,
            "method": "anchor",
            "height": int(btc_a["height"]),
            "anchor_hash": btc_a["hash"],
            "segwit": True,
            "explorer": "https://mempool.space",
            "sources": ["anchor"],
        },
        {
            "ticker": "QWEN",
            "name": "Qwencoin",
            "category": "canonical",
            "is_sha256": True,
            "auxpow": False,
            "magic": "656751cd",
            "port": 21561,
            "hrp": "bc",
            "htlc_tier": "P2WSH",
            "safe_confs": int(qwen_a.get("confs") or 6),
            "algo": "QWork/1 (Qwen3.5 weights + SHA-256)",
            "live": False,
            "method": "anchor",
            "height": int(qwen_a["height"]),
            "anchor_hash": qwen_a["hash"],
            "segwit": True,
            "explorer": "https://aichat.fyi",
            "sources": ["anchor"],
        },
    ]
    payload = {
        "schema": "qwfork/superchain/1",
        "fork_ticker": ticker,
        "descriptor_hash": ctx["descriptor_hash"],
        "updated": int(btc_a.get("period_time") or 0),
        "live_count": sum(1 for c in chains if c.get("live")),
        "offline_count": sum(1 for c in chains if not c.get("live")),
        "total_tracked": len(chains),
        "chains": chains,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_pages_config_json(ctx: dict) -> str:
    """Render pages/config.json with fork metadata, routes, relay policy, and genesis header."""
    genesis_hdr = ctx["genesis_header_hex"]
    genesis_hash = ctx["genesis_hash"]
    genesis_time = ctx["genesis_time"]
    payload = {
        "schema": "qwfork/pages-config/1",
        "ticker": ctx["ticker"],
        "slug": ctx["slug"],
        "name": ctx["name"],
        "hrp": ctx["hrp"],
        "purpose": ctx["purpose"],
        "launch_id": ctx["launch_id"],
        "descriptor_hash": ctx["descriptor_hash"],
        "delta_hash": ctx["delta_hash"],
        "base": ctx["base"],
        "pow": ctx["pow"],
        "issuance": ctx["issuance"],
        "opcodes": ctx["opcodes"],
        "anchors": ctx["anchors"],
        "network": {
            "p2p_port": ctx["p2p_port"],
            "rpc_port": ctx["rpc_port"],
            "ord_port": ctx["ord_port"],
            "pages_port": ctx["pages_port"],
            "magic": ctx["magic"],
            "genesis_hash": genesis_hash,
        },
        "routes": list(STABLE_ROUTES),
        "relay": {
            "enabled": True,
            "holds_key": False,
            "spends_coins": False,
            "pay_enabled": False,
            "bits": 20,
            "bits_staked": 14,
            "max_text_bytes": 2000,
            "max_queue": 32,
            "max_body_bytes": 16384,
            "work_schema": "qwg/post-work/1",
        },
        "security": {
            "mining_off_by_default": True,
            "zero_trust_client_verify": True,
            "never_alter_signed_payload": True,
        },
        "headers": {
            "0": {
                "height": 0,
                "hash": genesis_hash,
                "header": genesis_hdr,
                "time": genesis_time,
                "period_start": 0,
                "period_start_time": genesis_time,
                "confirmations": 1,
            }
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_index_html(ctx: dict) -> str:
    """Render clean dark/monospaced HTML explorer index referencing every stable route."""
    e = html.escape
    name = e(ctx["name"])
    ticker = e(ctx["ticker"])
    hrp = e(ctx["hrp"])
    purpose = e(ctx["purpose"] or "Bitcoin fork generated by qwfork SDK.")
    desc_hash = e(ctx["descriptor_hash"])
    launch_id = e(ctx["launch_id"])
    genesis_hash = e(ctx["genesis_hash"])
    magic = e(ctx["magic"])
    pow_mode = e(ctx["pow"]["mode"])
    iss_mode = e(ctx["issuance"]["mode"])
    inq_ver = e(ctx["base"]["inquisition_version"])
    hf_pkg = e(f"{ctx['base']['hashfun_repo']} {ctx['base']['hashfun_version']}")
    hf_sha = e(ctx["base"]["hashfun_sha256"])
    btc_a = ctx["anchors"]["btc"]
    qwen_a = ctx["anchors"]["qwen"]
    opcodes = ", ".join(ctx["opcodes"]["inquisition"]) or "(none)"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{name} ({ticker}) — Fork Explorer &amp; Pages</title>
<style>
:root {{
  --bg:#000000;--fg:#e7e9ea;--dim:#71767b;--line:#2f3336;--card:#16181c;
  --acc:#1d9bf0;--ok:#00ba7c;--warn:#ffd400;--bad:#f4212e;
}}
* {{ box-sizing:border-box; }}
html,body {{
  margin:0;padding:0;background:var(--bg);color:var(--fg);
  font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}}
a {{ color:var(--acc);text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.wrap {{ max-width:960px;margin:0 auto;padding:28px 18px 64px; }}
header {{ border-bottom:1px solid var(--line);padding-bottom:16px;margin-bottom:20px; }}
h1 {{ margin:0 0 6px;font-size:22px;letter-spacing:-0.01em; }}
h2 {{ margin:22px 0 10px;font-size:15px;color:var(--fg);border-bottom:1px solid var(--line);padding-bottom:6px; }}
.pill {{
  display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;
  border:1px solid var(--line);background:var(--card);margin-right:6px;
}}
.pill.ok {{ color:var(--ok);border-color:rgba(0,186,124,.45); }}
.pill.warn {{ color:var(--warn);border-color:rgba(255,212,0,.4); }}
.grid {{ display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px; }}
.card {{ background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px; }}
table {{ width:100%;border-collapse:collapse;margin-top:8px; }}
th,td {{ text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top; }}
th {{ color:var(--dim);font-weight:600;width:30%; }}
.dim {{ color:var(--dim); }}
code {{ background:#0c0d10;border:1px solid var(--line);border-radius:4px;padding:1px 5px;word-break:break-all; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{name} <span class="dim">({ticker})</span></h1>
    <p class="dim">{purpose}</p>
    <div>
      <span class="pill ok">BASE: Inquisition {inq_ver} + {hf_pkg}</span>
      <span class="pill ok">MINING: OFF BY DEFAULT (gen=0)</span>
      <span class="pill">RELAY: KEYLESS / SPENDS NOTHING</span>
    </div>
  </header>

  <section class="grid">
    <div class="card">
      <strong>Chain Identity</strong>
      <table>
        <tr><th>Ticker / HRP</th><td><code>{ticker}</code> / <code>{hrp}</code></td></tr>
        <tr><th>Launch ID</th><td><code>{launch_id}</code></td></tr>
        <tr><th>Descriptor Hash</th><td><code>{desc_hash}</code></td></tr>
        <tr><th>Genesis Hash</th><td><code>{genesis_hash}</code></td></tr>
        <tr><th>Magic / Ports</th><td><code>{magic}</code> · P2P <code>{ctx['p2p_port']}</code> · RPC <code>{ctx['rpc_port']}</code></td></tr>
      </table>
    </div>
    <div class="card">
      <strong>Consensus &amp; Anchors</strong>
      <table>
        <tr><th>PoW / Issuance</th><td><code>{pow_mode}</code> / <code>{iss_mode}</code> (premint=0)</td></tr>
        <tr><th>Inquisition Opcodes</th><td><code>{e(opcodes)}</code></td></tr>
        <tr><th>BTC Anchor</th><td>#{btc_a['height']} <code>{e(btc_a['hash'][:24])}…</code></td></tr>
        <tr><th>QWEN Anchor</th><td>#{qwen_a['height']} <code>{e(qwen_a['hash'][:24])}…</code></td></tr>
        <tr><th>Pinned hashfun</th><td><code>{hf_sha[:24]}…</code></td></tr>
      </table>
    </div>
  </section>

  <h2>Stable Routes &amp; Deeplinks</h2>
  <div class="card">
    <table>
      <tr>
        <th><code>/post/&lt;N&gt;</code></th>
        <td>Every post in its conversation (<a href="/post/0">/post/0</a> · <a href="/post/0.json">/post/0.json</a>). Clients verify every BIP340 Schnorr signature locally.</td>
      </tr>
      <tr>
        <th><code>/graph/id/&lt;KEY&gt;</code></th>
        <td>Every identity by 64-hex x-only key (<a href="/graph/id/0000000000000000000000000000000000000000000000000000000000000000">/graph/id/&lt;KEY&gt;</a> · <code>.json</code>), separating posts, bonds, and vouches.</td>
      </tr>
      <tr>
        <th><code>/graph/relay</code> &amp; <code>/graph/relay.json</code></th>
        <td>Keyless write relay queue (<a href="/graph/relay.json">/graph/relay.json</a> · <a href="/graph/relay/queue.json">/graph/relay/queue.json</a> · <code>POST /graph/relay</code>). Holds no key, spends nothing, never alters a byte of the signed payload.</td>
      </tr>
      <tr>
        <th><code>/d/&lt;kind&gt;/&lt;ref&gt;</code></th>
        <td>Stable deeplinks (<a href="/d/">/d/</a> · <a href="/d/coin/{ticker}?json">/d/coin/{ticker}</a> · <a href="/d/launch/{ticker}?json">/d/launch/{ticker}</a> · <a href="/d/market/{ticker}-BTC?json">/d/market/{ticker}-BTC</a> · <a href="/d/chains?json">/d/chains</a>).</td>
      </tr>
      <tr>
        <th><code>/chain/header/&lt;height|hash&gt;</code></th>
        <td>80-byte raw block header endpoint for no-sync clients (<a href="/chain/header/0">/chain/header/0</a> · <a href="/chain/header/{genesis_hash}">genesis</a>).</td>
      </tr>
      <tr>
        <th><code>/graph/superchain.json</code></th>
        <td>Interop superchain radar snapshot (<a href="/graph/superchain.json">/graph/superchain.json</a>).</td>
      </tr>
    </table>
  </div>

  <p class="dim" style="margin-top:20px;">
    Zero-trust rule: pages are an untrusted mirror. Verify every BIP340 signature, statement hash, and 80-byte header locally with <code>qwfork</code>.
  </p>
</div>
</body>
</html>
"""


def render_pages_server_py(ctx: dict) -> str:
    """Render self-contained Python 3.10+ stdlib-only explorer/pages HTTP server (pages/server.py)."""
    ticker = ctx["ticker"]
    name_doc = ctx["name"].replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
    desc_literal = json.dumps(f"{ctx['name']} ({ticker}) explorer & pages server (keyless, mining OFF)")
    pages_port = ctx["pages_port"]

    return f'''#!/usr/bin/env python3
"""Self-contained explorer & pages HTTP server for {name_doc} ({ticker}).

Python 3.10+ standard library ONLY. Exposes all stable fork routes:
  - GET  /                                 dark/monospaced explorer index
  - GET  /post/<N>[.json]                  post by inscription number or id
  - GET  /graph/id/<KEY>[.json]            identity by 64-hex pubkey (posts/bonds/vouches separated)
  - GET  /graph/relay & /graph/relay.json  keyless write relay policy & stats
  - GET  /graph/relay/queue.json           queued signed posts (exact untouched payloads)
  - GET  /graph/relay/<STATEMENT>.json     receipt status of a queued post
  - POST /graph/relay                      accepts signed post + work proof into keyless queue
  - GET  /d[/<kind>[/<ref>]]               stable deeplinks aligned with sdk/qwfork/links.py
  - GET/HEAD /chain/header/<height|hash>   80-byte verified header endpoint for no-sync clients
  - GET  /graph/superchain.json            interop superchain radar entry

Security invariants:
  - Holds NO private key and spends NOTHING (relay is purely a keyless staging queue).
  - Never alters a single byte of any signed post payload.
  - Mining is OFF by default (this server never mines or invokes mining RPCs).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

KIT_ROOT = Path(__file__).resolve().parent.parent
PAGES_DIR = Path(__file__).resolve().parent

TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"
POST_WORK_TAG = b"qwg/post-work/1:"
MAX_ATT = 4
INSCRIPTION_ID_RE = re.compile(r"^[0-9a-f]{{64}}i[0-9]{{1,10}}$")

# Exact same 10 deeplink kinds as sdk/qwfork/links.py KINDS and tools/web.py DEEPLINKS.
DEEPLINKS: dict[str, tuple[str, str | None, Any, Any, str]] = {{
    "coin": (
        "a fork's page on the site (ticker)",
        r"[A-Za-z0-9]{{2,10}}",
        lambda r: f"/fun/c/{{r.upper()}}",
        lambda r: f"/fun/api/coin/{{r.upper()}}",
        "{ticker}",
    ),
    "launch": (
        "a fork's launch file: the descriptor every node of it needs (ticker)",
        r"[A-Za-z0-9]{{2,10}}",
        lambda r: "/descriptor.json",
        lambda r: "/descriptor.json",
        "{ticker}",
    ),
    "market": (
        "an exchange market (symbol)",
        r"[A-Za-z0-9]{{2,10}}(-[A-Za-z0-9]{{2,10}}){{1,2}}",
        lambda r: f"/graph/exchange?symbol={{r.upper()}}",
        lambda r: f"/api/v1/orderbook?symbol={{r.upper()}}",
        "{ticker}-BTC",
    ),
    "explain": (
        "every charge to an exchange account, replayed from the exchange's log (64-hex key)",
        r"[0-9a-fA-F]{{64}}",
        lambda r: f"/api/v1/explain?account={{r.lower()}}",
        lambda r: f"/api/v1/explain?account={{r.lower()}}",
        "",
    ),
    "post": (
        "a post on the graph (inscription id or number)",
        r"[0-9a-fA-Fi]{{1,80}}",
        lambda r: f"/post/{{r}}",
        lambda r: f"/post/{{r}}.json",
        "0",
    ),
    "id": (
        "an identity on the graph (key, its first 8+ digits, or name)",
        r"[A-Za-z0-9_.-]{{1,80}}",
        lambda r: f"/graph/id/{{r}}",
        lambda r: f"/graph/id/{{r}}.json",
        "",
    ),
    "oracle": (
        "the verified on-chain Pyth prints the exchange marks on",
        None,
        lambda r: "/api/v1/oracle",
        lambda r: "/api/v1/oracle",
        "",
    ),
    "solvency": (
        "the exchange's rules, ledger invariants and insurance, now",
        None,
        lambda r: "/api/v1/exchange/solvency",
        lambda r: "/api/v1/exchange/solvency",
        "",
    ),
    "wal": (
        "the exchange's whole log, to replay (tools/exchange_audit.py)",
        None,
        lambda r: "/api/v1/exchange/wal",
        lambda r: "/api/v1/exchange/wal",
        "",
    ),
    "chains": (
        "every chain the superchain radar tracks",
        None,
        lambda r: "/graph/superchain.json",
        lambda r: "/graph/superchain.json",
        "",
    ),
}}


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def header_hash(header_bytes: bytes) -> str:
    return _sha256d(header_bytes)[::-1].hex()


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def _is_hex(val: Any, length: int) -> bool:
    return isinstance(val, str) and len(val) == length and all(c in "0123456789abcdef" for c in val)


def post_statement(key: str, seq: int, text: str, re_id: str | None = None, att: list[str] | tuple[str, ...] = ()) -> str:
    pid = bytes.fromhex(key)
    seq_b = int(seq).to_bytes(8, "big")
    if re_id is None and not att:
        return _sha256(TAG_POST + pid + seq_b + _sha256(text.encode("utf-8"))).hex()
    return _sha256(
        TAG_POST2
        + pid
        + seq_b
        + _sha256(text.encode("utf-8"))
        + _sha256((re_id or "").encode("utf-8"))
        + _sha256(",".join(att).encode("utf-8"))
    ).hex()


def post_work_bits(key: str, seq: int, text: str, proof: Any) -> int:
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return -1
    nonce = proof.get("nonce")
    if type(nonce) is not int or not (0 <= nonce < (1 << 64)):
        return -1
    challenge = _sha256(POST_WORK_TAG + bytes.fromhex(key) + int(seq).to_bytes(8, "big") + _sha256(text.encode("utf-8")))
    dig = _sha256(challenge + nonce.to_bytes(8, "little"))
    if proof.get("work_hex") is not None and str(proof["work_hex"]).lower() != dig.hex():
        return -1
    return _leading_zero_bits(dig)


class ForkPagesApp:
    """In-process dispatch engine for the fork's explorer, relay queue, deeplinks, and headers."""

    def __init__(
        self,
        kit_root: Path | str = KIT_ROOT,
        *,
        posts: list[dict[str, Any]] | None = None,
        identities: dict[str, dict[str, Any]] | None = None,
        headers: dict[str, dict[str, Any]] | None = None,
        relay_bits: int | None = None,
        rpc_url: str = "",
    ) -> None:
        self.kit_root = Path(kit_root)
        self.pages_dir = self.kit_root / "pages"
        self.config = json.loads((self.pages_dir / "config.json").read_text(encoding="utf-8"))
        self.index_html = (self.pages_dir / "index.html").read_text(encoding="utf-8")
        self.superchain = json.loads((self.pages_dir / "superchain.json").read_text(encoding="utf-8"))
        self.descriptor = json.loads((self.kit_root / "descriptor.json").read_text(encoding="utf-8"))
        self.rpc_url = rpc_url or os.environ.get("FORK_RPC_URL", "")
        self.mining_enabled = False
        self.holds_key = False
        self.spends_coins = False

        relay_cfg = dict(self.config.get("relay") or {{}})
        if relay_bits is not None:
            relay_cfg["bits"] = int(relay_bits)
            relay_cfg["bits_staked"] = min(int(relay_bits), int(relay_cfg.get("bits_staked", relay_bits)))
        elif os.environ.get("QWG_RELAY_BITS") is not None:
            try:
                relay_cfg["bits"] = max(0, int(os.environ["QWG_RELAY_BITS"]))
            except ValueError:
                pass
        self.relay_cfg = relay_cfg

        self._lock = threading.Lock()
        self._posts_by_num: dict[str, dict[str, Any]] = {{}}
        self._posts_by_id: dict[str, dict[str, Any]] = {{}}
        for p in posts or []:
            self.add_post(p)

        self._identities: dict[str, dict[str, Any]] = {{}}
        for k, v in (identities or {{}}).items():
            self._identities[k.lower()] = dict(v)

        self._headers_by_height: dict[int, dict[str, Any]] = {{}}
        self._headers_by_hash: dict[str, dict[str, Any]] = {{}}
        merged_headers = dict(self.config.get("headers") or {{}})
        if headers:
            merged_headers.update(headers)
        for _, entry in merged_headers.items():
            self.add_header(entry)

        # Keyless relay queue: statement -> record (preserves exact signed post bytes untouched)
        self._relay_queue: dict[str, dict[str, Any]] = {{}}
        self._relay_by_key_seq: dict[tuple[str, int], str] = {{}}

    def add_post(self, post: dict[str, Any]) -> None:
        if "number" in post:
            self._posts_by_num[str(post["number"])] = dict(post)
        if "id" in post:
            self._posts_by_id[str(post["id"])] = dict(post)

    def add_header(self, entry: dict[str, Any]) -> None:
        hdr_hex = str(entry.get("header") or "")
        if len(hdr_hex) == 160:
            calc = header_hash(bytes.fromhex(hdr_hex))
            if entry.get("hash") and str(entry["hash"]).lower() != calc:
                raise ValueError(f"header hash mismatch: {{entry.get('hash')}} != {{calc}}")
            norm = dict(entry)
            norm["hash"] = calc
            if "height" in norm and norm["height"] is not None:
                self._headers_by_height[int(norm["height"])] = norm
            self._headers_by_hash[calc] = norm

    def _json_resp(self, code: int, obj: Any, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        hdrs = {{"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}}
        if extra:
            hdrs.update(extra)
        return code, hdrs, (json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\\n").encode("utf-8")

    def _html_resp(self, code: int, body: str) -> tuple[int, dict[str, str], bytes]:
        return code, {{"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"}}, body.encode("utf-8")

    def _text_resp(self, code: int, body: str, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        hdrs = {{"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}}
        if extra:
            hdrs.update(extra)
        return code, hdrs, body.encode("utf-8")

    def _rpc_call(self, method: str, *params: Any) -> Any:
        if not self.rpc_url:
            raise KeyError("no local RPC configured")
        u = urlsplit(self.rpc_url)
        url = f"{{u.scheme}}://{{u.hostname}}:{{u.port}}{{u.path or '/'}}"
        hdrs = {{"Content-Type": "application/json"}}
        if u.username is not None:
            tok = base64.b64encode(f"{{u.username}}:{{u.password or ''}}".encode("utf-8")).decode("ascii")
            hdrs["Authorization"] = f"Basic {{tok}}"
        payload = json.dumps({{"jsonrpc": "1.0", "id": "qwfork-pages", "method": method, "params": list(params)}}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers=hdrs)
        with urllib.request.urlopen(req, timeout=15) as r:
            out = json.loads(r.read(1 << 20))
        if out.get("error"):
            raise RuntimeError(str(out["error"]))
        return out["result"]

    def _handle_deeplink(self, path: str, query: dict[str, list[str]], accept: str) -> tuple[int, dict[str, str], bytes]:
        tail = path[len("/d"):].lstrip("/")
        if not tail:
            return self._json_resp(
                200,
                {{
                    "deeplinks": {{
                        k: {{"means": v[0], "ref": v[1], "example": f"/d/{{k}}" + (f"/{{v[4]}}" if v[4] else "")}}
                        for k, v in DEEPLINKS.items()
                    }},
                    "rule": "a kind and what it means never change; where it leads may",
                }},
            )
        parts = tail.split("/", 1)
        kind = parts[0]
        ref = unquote(parts[1]) if len(parts) > 1 else ""
        spec = DEEPLINKS.get(kind)
        if spec is None:
            return self._json_resp(404, {{"error": f"no deeplink kind {{kind!r}}", "kinds": sorted(DEEPLINKS)}})
        means, pattern, page_fn, api_fn, _ = spec
        if pattern and not re.fullmatch(pattern, ref):
            return self._json_resp(400, {{"error": f"/d/{{kind}}/<ref>: {{means}}", "ref": ref}})
        to_page, to_api = page_fn(ref), api_fn(ref)
        if "json" in query or "application/json" in accept.lower():
            return self._json_resp(200, {{"kind": kind, "ref": ref or None, "means": means, "page": to_page, "api": to_api}})
        return self._text_resp(302, "", {{"Location": to_page}})

    def _handle_header(self, ref: str) -> tuple[int, dict[str, str], bytes]:
        if not re.fullmatch(r"([0-9]{{1,9}}|[0-9a-f]{{64}})", ref):
            return self._json_resp(400, {{"error": "header ref must be a block height or 64-hex block hash"}})
        entry = self._headers_by_height.get(int(ref)) if ref.isdigit() else self._headers_by_hash.get(ref.lower())
        if entry is None and self.rpc_url:
            try:
                bh = self._rpc_call("getblockhash", int(ref)) if ref.isdigit() else ref.lower()
                info = self._rpc_call("getblockheader", bh, True)
                raw_hdr = self._rpc_call("getblockheader", bh, False)
                height = int(info["height"])
                first = height - (height % 2016)
                start_hash = self._rpc_call("getblockhash", first)
                start_time = int(self._rpc_call("getblockheader", start_hash, True)["time"])
                entry = {{
                    "height": height,
                    "hash": str(info["hash"]).lower(),
                    "header": str(raw_hdr).lower(),
                    "time": int(info["time"]),
                    "period_start": first,
                    "period_start_time": start_time,
                    "confirmations": info.get("confirmations"),
                }}
            except (RuntimeError, ValueError, KeyError, TypeError) as exc:
                msg = str(exc)
                if any(k in msg for k in ("not found", "out of range", "Block height")):
                    return self._json_resp(404, {{"error": f"no such block: {{msg[:160]}}"}})
                return self._json_resp(503, {{"error": f"node did not answer: {{msg[:160]}}"}}, {{"Retry-After": "5"}})
            except (OSError, urllib.error.URLError) as exc:
                return self._json_resp(503, {{"error": f"node unreachable: {{str(exc)[:160]}}"}}, {{"Retry-After": "5"}})
        if entry is None:
            return self._json_resp(404, {{"error": f"no block header indexed for {{ref}}"}})
        hdr_hex = str(entry.get("header") or "")
        if len(hdr_hex) != 160:
            return self._json_resp(500, {{"error": "stored header is not 80 bytes"}})
        calc = header_hash(bytes.fromhex(hdr_hex))
        if calc != str(entry.get("hash") or "").lower():
            return self._json_resp(500, {{"error": "stored header fails self-hash verification"}})
        return self._json_resp(200, entry)

    def _relay_describe(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._relay_queue.values())
        return {{
            "relays": bool(self.relay_cfg.get("enabled", True)),
            "holds_key": False,
            "spends_coins": False,
            "mining_enabled": False,
            "post_to": "/graph/relay",
            "queue_at": "/graph/relay/queue.json",
            "statement": "SHA256 of what the signature is over: receipt at /graph/relay/STATEMENT.json",
            "work": {{
                "schema": "qwg/post-work/1",
                "bits": int(self.relay_cfg.get("bits", 20)),
                "bits_staked": int(self.relay_cfg.get("bits_staked", 14)),
            }},
            "max_text_bytes": int(self.relay_cfg.get("max_text_bytes", 2000)),
            "queue": int(self.relay_cfg.get("max_queue", 32)),
            "waiting": len(items),
            "who_pays": "An external node whose owner enabled QWG_RELAY_PAY=1. These pages hold no key and spend nothing.",
        }}

    def _handle_relay_post(self, body: bytes) -> tuple[int, dict[str, str], bytes]:
        max_body = int(self.relay_cfg.get("max_body_bytes", 16384))
        if not body or len(body) > max_body:
            return self._json_resp(400, {{"error": f"JSON body must be 1..{{max_body}} bytes"}})
        try:
            obj = json.loads(body.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("not a JSON object")
        except (ValueError, UnicodeDecodeError):
            return self._json_resp(400, {{"error": 'send JSON: {{"post": signed_post, "work": {{"schema": "qwg/post-work/1", "nonce": N}}}}'}})

        post = obj.get("post") if "post" in obj else obj
        proof = obj.get("work")
        if not isinstance(post, dict) or post.get("p") != "qwg" or post.get("op") != "post":
            return self._json_resp(400, {{"error": 'post must be a qwg post object {{"p":"qwg","op":"post","id","seq","text","sig"}}'}})

        key, seq, text = post.get("id"), post.get("seq"), post.get("text")
        re_id, att, sig = post.get("re"), post.get("att") or [], post.get("sig")
        if not _is_hex(key, 64) or not _is_hex(sig, 128):
            return self._json_resp(400, {{"error": "id must be 64-hex lowercase and sig must be 128-hex lowercase"}})
        if type(seq) is not int or not (1 <= seq < (1 << 63)):
            return self._json_resp(400, {{"error": "seq must be a positive integer"}})
        if not isinstance(text, str) or not text.strip():
            return self._json_resp(400, {{"error": "text must be a non-empty UTF-8 string"}})
        max_text = int(self.relay_cfg.get("max_text_bytes", 2000))
        if len(text.encode("utf-8")) > max_text:
            return self._json_resp(400, {{"error": f"text exceeds {{max_text}} UTF-8 bytes"}})
        if re_id is not None and (not isinstance(re_id, str) or not INSCRIPTION_ID_RE.fullmatch(re_id)):
            return self._json_resp(400, {{"error": "re must be a valid inscription id"}})
        if not isinstance(att, list) or len(att) > MAX_ATT or len(set(map(str, att))) != len(att) or not all(isinstance(a, str) and INSCRIPTION_ID_RE.fullmatch(a) for a in att):
            return self._json_resp(400, {{"error": f"att must be at most {{MAX_ATT}} unique inscription ids"}})

        need_bits = int(self.relay_cfg.get("bits", 20))
        got_bits = post_work_bits(key, seq, text, proof) if proof is not None else -1
        if (need_bits > 0 and got_bits < need_bits) or (proof is not None and got_bits < 0):
            return self._json_resp(
                422,
                {{
                    "error": f"work proof has {{got_bits}} zero bits; {{need_bits}} required",
                    "bits": need_bits,
                    "schema": "qwg/post-work/1",
                }},
            )

        st = post_statement(key, seq, text, re_id, att)
        # Preserve the exact signed post payload untouched (never alter a byte).
        raw_post_bytes = json.dumps(post, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        payload_sha256 = _sha256(raw_post_bytes).hex()

        with self._lock:
            existing_st = self._relay_by_key_seq.get((key, seq))
            if existing_st is not None:
                if existing_st == st:
                    return self._json_resp(
                        202,
                        {{
                            "ok": True,
                            "status": "queued",
                            "statement": st,
                            "payload_sha256": payload_sha256,
                            "holds_key": False,
                            "spends_coins": False,
                            "see": f"/graph/relay/{{st}}.json",
                        }},
                    )
                return self._json_resp(
                    409,
                    {{"error": f"relay already holds another post for key {{key[:16]}}.. seq {{seq}}"}},
                )
            max_q = int(self.relay_cfg.get("max_queue", 32))
            if len(self._relay_queue) >= max_q:
                return self._json_resp(429, {{"error": "relay queue is full"}})
            rec = {{
                "statement": st,
                "post": post,
                "work": proof,
                "bits": max(0, got_bits),
                "payload_sha256": payload_sha256,
                "at": int(time.time()),
                "status": "queued",
                "holds_key": False,
                "spends_coins": False,
            }}
            self._relay_queue[st] = rec
            self._relay_by_key_seq[(key, seq)] = st
            ahead = len(self._relay_queue) - 1

        return self._json_resp(
            202,
            {{
                "ok": True,
                "status": "queued",
                "statement": st,
                "ahead": ahead,
                "bits": max(0, got_bits),
                "payload_sha256": payload_sha256,
                "holds_key": False,
                "spends_coins": False,
                "see": f"/graph/relay/{{st}}.json",
            }},
        )

    def _handle_post_get(self, ref_raw: str, accept: str) -> tuple[int, dict[str, str], bytes]:
        as_json = ref_raw.endswith(".json") or "application/json" in accept.lower()
        ref = ref_raw[:-5] if ref_raw.endswith(".json") else ref_raw
        post = self._posts_by_num.get(ref) or self._posts_by_id.get(ref)
        if post is None:
            return self._json_resp(404, {{"error": f"no such post: {{ref}}"}})
        if as_json:
            return self._json_resp(200, {{"height": post.get("height", 0), "post": post, "thread": [post]}})
        e = html.escape
        body = (
            f"<!doctype html><html><head><meta charset=utf-8><title>Post #{{e(str(post.get('number', ref)))}}</title></head>"
            f"<body style='background:#000;color:#e7e9ea;font-family:monospace;padding:20px'>"
            f"<h1>Post #{{e(str(post.get('number', ref)))}}</h1>"
            f"<p>Author: <a style='color:#1d9bf0' href='/graph/id/{{e(str(post.get('author') or post.get('id') or ''))}}'>"
            f"{{e(str(post.get('author') or post.get('id') or ''))}}</a></p>"
            f"<pre>{{e(str(post.get('text') or ''))}}</pre>"
            f"<p><a style='color:#1d9bf0' href='/post/{{e(ref)}}.json'>JSON</a> · Verify signature locally.</p>"
            f"</body></html>"
        )
        return self._html_resp(200, body)

    def _handle_identity_get(self, who_raw: str, accept: str) -> tuple[int, dict[str, str], bytes]:
        as_json = who_raw.endswith(".json") or "application/json" in accept.lower()
        who = (who_raw[:-5] if who_raw.endswith(".json") else who_raw).lower()
        ident = self._identities.get(who)
        if ident is None and len(who) >= 8:
            matches = [v for k, v in self._identities.items() if k.startswith(who)]
            if len(matches) == 1:
                ident = matches[0]
        if ident is None:
            return self._json_resp(404, {{"error": f"no such identity: {{who}}"}})
        key = str(ident.get("key") or ident.get("id") or who).lower()
        out = {{
            "key": key,
            "name": ident.get("name", ""),
            "standing": ident.get("standing", "no stake"),
            "posts": list(ident.get("posts") or []),
            "bonds": list(ident.get("bonds") or []),
            "vouches": list(ident.get("vouches") or []),
            "page": f"/graph/id/{{key}}",
        }}
        if as_json:
            return self._json_resp(200, out)
        e = html.escape
        body = (
            f"<!doctype html><html><head><meta charset=utf-8><title>Identity {{e(key[:16])}}</title></head>"
            f"<body style='background:#000;color:#e7e9ea;font-family:monospace;padding:20px'>"
            f"<h1>Identity <code>{{e(key)}}</code></h1>"
            f"<p>Standing: {{e(str(out['standing']))}} · Posts: {{len(out['posts'])}} · Bonds: {{len(out['bonds'])}} · Vouches: {{len(out['vouches'])}}</p>"
            f"<p><a style='color:#1d9bf0' href='/graph/id/{{e(key)}}.json'>JSON</a></p>"
            f"</body></html>"
        )
        return self._html_resp(200, body)

    def dispatch(
        self,
        method: str,
        raw_path: str,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        method = method.upper()
        hdrs = {{k.lower(): v for k, v in (headers or {{}}).items()}}
        accept = hdrs.get("accept", "")
        u = urlsplit(raw_path)
        path = u.path
        query = parse_qs(u.query, keep_blank_values=True)

        if method == "POST":
            if path.rstrip("/") == "/graph/relay":
                return self._handle_relay_post(body)
            return self._json_resp(405, {{"error": f"POST not allowed on {{path}}"}})

        if method not in ("GET", "HEAD"):
            return self._json_resp(405, {{"error": f"method {{method}} not allowed"}})

        if path in ("/", "/index.html"):
            code, rh, content = self._html_resp(200, self.index_html)
        elif path == "/descriptor.json":
            code, rh, content = self._json_resp(200, self.descriptor)
        elif path == "/healthz":
            code, rh, content = self._json_resp(
                200,
                {{
                    "ok": True,
                    "ticker": self.config["ticker"],
                    "descriptor_hash": self.config["descriptor_hash"],
                    "mining_enabled": False,
                    "holds_key": False,
                    "spends_coins": False,
                }},
            )
        elif path == "/d" or path.startswith("/d/"):
            code, rh, content = self._handle_deeplink(path, query, accept)
        elif path.startswith("/chain/header/"):
            ref = unquote(path[len("/chain/header/"):])
            code, rh, content = self._handle_header(ref)
        elif path == "/graph/superchain.json":
            code, rh, content = self._json_resp(200, self.superchain)
        elif path in ("/graph/relay", "/graph/relay.json"):
            code, rh, content = self._json_resp(200, self._relay_describe())
        elif path == "/graph/relay/queue.json":
            with self._lock:
                waiting = sorted(self._relay_queue.values(), key=lambda r: (-r["bits"], r["at"], r["statement"]))
            code, rh, content = self._json_resp(200, {{"waiting": waiting, "holds_key": False, "spends_coins": False}})
        elif path.startswith("/graph/relay/"):
            st = unquote(path[len("/graph/relay/"):]).removesuffix(".json").lower()
            with self._lock:
                rec = self._relay_queue.get(st)
            if rec is None:
                code, rh, content = self._json_resp(404, {{"error": f"no queued post with statement {{st}}"}})
            else:
                code, rh, content = self._json_resp(200, rec)
        elif path.startswith("/post/"):
            code, rh, content = self._handle_post_get(unquote(path[len("/post/"):]), accept)
        elif path.startswith("/graph/id/"):
            code, rh, content = self._handle_identity_get(unquote(path[len("/graph/id/"):]), accept)
        else:
            code, rh, content = self._json_resp(404, {{"error": f"not found: {{path}}", "routes": self.config.get("routes", [])}})

        if method == "HEAD":
            rh["Content-Length"] = str(len(content))
            return code, rh, b""
        return code, rh, content


def make_handler(app: ForkPagesApp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("PAGES_QUIET", "0") != "1":
                super().log_message(fmt, *args)

        def _respond(self, method: str) -> None:
            body = b""
            if method == "POST":
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                if n < 0 or n > int(app.relay_cfg.get("max_body_bytes", 16384)):
                    code, hdrs, out = app._json_resp(400, {{"error": "invalid or oversized Content-Length"}})
                else:
                    body = self.rfile.read(n) if n > 0 else b""
                    code, hdrs, out = app.dispatch(method, self.path, body, dict(self.headers.items()))
            else:
                code, hdrs, out = app.dispatch(method, self.path, b"", dict(self.headers.items()))
            self.send_response(code)
            for k, v in hdrs.items():
                self.send_header(k, v)
            if "Content-Length" not in hdrs:
                self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            if out:
                self.wfile.write(out)

        def do_GET(self) -> None:
            self._respond("GET")

        def do_HEAD(self) -> None:
            self._respond("HEAD")

        def do_POST(self) -> None:
            self._respond("POST")

    return Handler


def make_server(host: str = "127.0.0.1", port: int = {pages_port}, app: ForkPagesApp | None = None) -> ThreadingHTTPServer:
    application = app or ForkPagesApp(KIT_ROOT)
    return ThreadingHTTPServer((host, int(port)), make_handler(application))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description={desc_literal})
    ap.add_argument("--host", default=os.environ.get("PAGES_BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PAGES_PORT", "{pages_port}")))
    ap.add_argument("--rpc-url", default=os.environ.get("FORK_RPC_URL", ""))
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args(argv)
    app = ForkPagesApp(KIT_ROOT, rpc_url=args.rpc_url)
    if args.check_only:
        print(json.dumps({{"ok": True, "ticker": app.config["ticker"], "routes": app.config["routes"], "mining_enabled": False}}))
        return 0
    srv = make_server(args.host, args.port, app)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
