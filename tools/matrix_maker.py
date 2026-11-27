#!/usr/bin/env python3
"""Headless Multi-Market BIP340 Liquidity Maker Daemon for aichat.fyi CLOB & Perps.

Quotes genuine BIP340 Schnorr-signed, WAL-collateralized, post-only 3-level two-sided
limit ladders (±15 bps, ±45 bps, ±100 bps) around live Pyth/spot index prices across
ALL 31 Spot & Perpetual markets (BTC, QWEN, LANT, BCH, FB, DGB, USD, JPY, CNY, EUR,
GBP, CHF, XAU Gold, XAG Silver, XPT Platinum, XPD Palladium, XCU Copper).

- Zero fake UI books: every single resting order is signed with the maker's persistent
  BIP340 private key (run/exchange-maker.key) and accepted through POST /api/v1/orders.
- Collateral & spot inventory are credited once through the localhost-only, .cookie-
  authenticated POST /api/v1/admin/vault_credit WAL deposit endpoint.
- Maintains a renewable server-side dead-man switch (POST /api/v1/orders/deadman) so
  stale quotes automatically cancel if the daemon ever stops unexpectedly.
- Re-quotes any instrument whose index moves by > 12 bps or whose resting depth falls
  below 3 bids / 3 asks.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import signal
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(__file__).resolve().parent
for p in (str(ROOT), str(TOOLS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import net  # noqa: E402
from exchange_spec import SCALE  # noqa: E402
from sample_maker import ExchangeRESTClient  # noqa: E402

LADDER_BPS = (15, 45, 100)
REQUOTE_DRIFT_BPS = 12
DEADMAN_MS = 180_000
VAULT_ASSETS = (
    "BTC", "QWEN", "BCH", "FB", "DGB", "LANT",
    "USD", "JPY", "CNY", "XAU", "XAG", "XPT", "XPD", "XCU",
)


def log(*args) -> None:
    print(time.strftime("%H:%M:%S"), "matrix_maker:", *args, flush=True)


def load_or_create_key(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        raw = path.read_text().strip()
        if len(raw) == 64:
            return raw
    sec = secrets.token_bytes(32).hex()
    path.write_text(sec + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return sec


def admin_cookie_token() -> str:
    cp = net.RUN / "n1" / ".cookie"
    if not cp.is_file():
        return ""
    return hashlib.sha256(cp.read_bytes().strip()).hexdigest()[:32]


def fund_maker_vault(base_url: str, pub_hex: str) -> Tuple[int, dict]:
    tok = admin_cookie_token()
    if not tok:
        return 0, {"error": "no n1/.cookie found"}
    u = urllib.parse.urlsplit(base_url)
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if u.scheme == "https" else 80)
    # 10,000,000 units (10M * 1e8 sats = 1e15 sats) per asset so all 31 books stay deeply collateralized
    credits = [
        {"asset": a, "amount_sats": 10_000_000 * SCALE, "deposit_id": f"matrix-maker-vault-v1-{pub_hex[:12]}-{a}"}
        for a in VAULT_ASSETS
    ]
    body = json.dumps({"account": pub_hex, "credits": credits}, separators=(",", ":")).encode("utf-8")
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    c = conn_cls(host, port, timeout=15)
    try:
        c.request(
            "POST",
            "/api/v1/admin/vault_credit",
            body=body,
            headers={"Content-Type": "application/json", "Accept": "application/json", "X-Qwen-Admin": tok},
        )
        r = c.getresponse()
        raw = r.read()
        return r.status, json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        c.close()


def round_tick(px: int, tick: int, up: bool = False) -> int:
    tick = max(1, int(tick))
    if up:
        return max(tick, ((px + tick - 1) // tick) * tick)
    return max(tick, (px // tick) * tick)


def compute_level_qty(inst: dict, px_sats: int, level_idx: int) -> int:
    lot = max(1, int(inst.get("lot_size") or 1))
    min_not = max(1, int(inst.get("min_notional") or 1_000))
    mult = max(1, int(inst.get("contract_multiplier") or 1))
    # Exact notional formula: (qty_sats * px_sats * mult) // SCALE >= min_not
    # Target 4x min_notional so both bid and ask easily clear min_notional even at lower bid tick
    denom = max(1, px_sats * mult)
    min_qty = ((min_not * 4 * SCALE) + denom - 1) // denom
    base_qty = max(lot * 5, min_qty)
    qty = ((base_qty * (level_idx + 1) + lot - 1) // lot) * lot
    max_pos = int(inst.get("max_position_sats") or 0)
    if inst.get("kind") == "PERP" and max_pos > 0:
        cap = max(lot, (max_pos // 10 // lot) * lot)
        qty = min(qty, cap)
        # Ensure we still clear 1.2x min_notional under cap
        hard_min = (((min_not * 12 // 10) * SCALE) + denom - 1) // denom
        hard_min = ((hard_min + lot - 1) // lot) * lot
        if qty < hard_min <= max_pos // 4:
            qty = hard_min
    return max(lot, qty)


class MatrixMaker:
    def __init__(self, base_url: str, sec_hex: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.client = ExchangeRESTClient(self.base_url, sec_hex)
        self.last_ref: Dict[str, int] = {}
        self.seq = int(time.time() * 100) % 10_000_000

    def _next_cid(self, sym: str, side: str, lvl: int) -> str:
        self.seq += 1
        return f"mx-{sym[:10]}-{side[0]}-{lvl}-{self.seq}"

    def quote_symbol(self, inst: dict, ref_px: int) -> Tuple[int, int]:
        sym = inst["symbol"]
        tick = max(1, int(inst.get("tick_size") or 1))
        # Cancel existing orders for this symbol before replacing ladder
        self.client.request("POST", "/api/v1/orders/cancel_all", {"symbol": sym})
        bids_ok, asks_ok = 0, 0
        for idx, bps in enumerate(LADDER_BPS):
            half = max(tick * (idx + 1), (ref_px * bps) // 10_000)
            bid_px = round_tick(max(tick, ref_px - half), tick, up=False)
            ask_px = round_tick(ref_px + half, tick, up=True)
            if ask_px <= bid_px:
                ask_px = bid_px + tick * (idx + 1)
            qty_b = compute_level_qty(inst, bid_px, idx)
            qty_a = compute_level_qty(inst, ask_px, idx)
            st_b, res_b = self.client.request("POST", "/api/v1/orders", {
                "symbol": sym, "side": "BUY", "order_type": "LIMIT", "tif": "GTC",
                "price_sats": bid_px, "qty_sats": qty_b,
                "client_order_id": self._next_cid(sym, "BUY", idx),
                "post_only": True, "stp": "CANCEL_NEWEST",
            })
            if st_b in (200, 201) and res_b.get("order"):
                bids_ok += 1
            elif idx == 0:
                log(f"reject BUY {sym} px={bid_px} qty={qty_b}: HTTP {st_b} {res_b.get('code')} {str(res_b.get('message', ''))[:100]}")
            st_a, res_a = self.client.request("POST", "/api/v1/orders", {
                "symbol": sym, "side": "SELL", "order_type": "LIMIT", "tif": "GTC",
                "price_sats": ask_px, "qty_sats": qty_a,
                "client_order_id": self._next_cid(sym, "SELL", idx),
                "post_only": True, "stp": "CANCEL_NEWEST",
            })
            if st_a in (200, 201) and res_a.get("order"):
                asks_ok += 1
            elif idx == 0:
                log(f"reject SELL {sym} px={ask_px} qty={qty_a}: HTTP {st_a} {res_a.get('code')} {str(res_a.get('message', ''))[:100]}")
        self.last_ref[sym] = ref_px
        return bids_ok, asks_ok

    def cycle(self, *, force: bool = False) -> dict:
        # Renew deadman before starting sweep so long initial passes never expire mid-way
        self.client.request("POST", "/api/v1/orders/deadman", {"timeout_ms": DEADMAN_MS})
        st_i, data_i = self.client.request("GET", "/api/v1/instruments", auth=False)
        if st_i != 200:
            raise RuntimeError(f"GET /api/v1/instruments -> HTTP {st_i}")
        insts: List[dict] = data_i.get("instruments") or []
        st_c, cat = self.client.request("GET", "/graph/exchange.json?view=catalog", auth=False)
        cat_map = {m["symbol"]: m for m in (cat.get("markets") or [])} if st_c == 200 else {}
        quoted, skipped, total_bids, total_asks = 0, 0, 0, 0
        for inst in insts:
            sym = inst["symbol"]
            if inst.get("state") not in ("OPEN", "POST_ONLY"):
                skipped += 1
                continue
            cm = cat_map.get(sym) or {}
            ref_px = int(cm.get("mark_price") or cm.get("index_price") or 0)
            if ref_px <= 0:
                _, ix = self.client.request("GET", f"/api/v1/index?symbol={urllib.parse.quote(sym)}", auth=False)
                ref_px = int((ix or {}).get("mark_price") or (ix or {}).get("index_price") or 0)
            if ref_px <= 0:
                skipped += 1
                continue
            tick = max(1, int(inst.get("tick_size") or 1))
            min_bid_lvls = 1 if ref_px <= tick * 3 else len(LADDER_BPS)
            prev = self.last_ref.get(sym, 0)
            have_b = int(cm.get("resting_bids") or 0)
            have_a = int(cm.get("resting_asks") or 0)
            drift_bps = (abs(ref_px - prev) * 10_000 // prev) if prev > 0 else 10_000
            if force or prev <= 0 or drift_bps >= REQUOTE_DRIFT_BPS or have_b < min_bid_lvls or have_a < len(LADDER_BPS):
                b_ok, a_ok = self.quote_symbol(inst, ref_px)
                quoted += 1
                total_bids += b_ok
                total_asks += a_ok
        self.client.request("POST", "/api/v1/orders/deadman", {"timeout_ms": DEADMAN_MS})
        return {
            "instruments": len(insts),
            "quoted": quoted,
            "skipped": skipped,
            "placed_bids": total_bids,
            "placed_asks": total_asks,
        }


def main() -> None:
    ap = argparse.ArgumentParser(description="aichat.fyi Multi-Market BIP340 Maker Daemon")
    ap.add_argument("--url", default=f"http://127.0.0.1:{os.environ.get('QWEN_WEB_PORT') or 8080}")
    ap.add_argument("--key", default=str(net.RUN / "exchange-maker.key"))
    ap.add_argument("--interval", type=float, default=20.0)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    pid_file = net.RUN / "pids" / "matrix_maker.pid"
    if not args.once:
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(f"{os.getpid()}\n")

    stop = [False]
    def _sig(*_):
        stop[0] = True
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    sec_hex = load_or_create_key(Path(args.key))
    mm = MatrixMaker(args.url, sec_hex)
    log(f"started pubkey={mm.client.pub_hex[:16]}.. url={args.url}")

    # Wait briefly for web.py + oracle bootstrap on cold start
    funded = False
    for attempt in range(15):
        if stop[0]:
            break
        try:
            st, res = fund_maker_vault(args.url, mm.client.pub_hex)
            if st == 200 and res.get("ok"):
                log(f"vault credited across {len(res.get('balances') or {})} assets")
                funded = True
                break
            log(f"vault credit retry {attempt + 1}: HTTP {st} {str(res)[:120]}")
        except Exception as ex:
            log(f"vault credit retry {attempt + 1}: {type(ex).__name__}: {str(ex)[:120]}")
        time.sleep(2.0)

    first = True
    while not stop[0]:
        try:
            if not funded:
                st, res = fund_maker_vault(args.url, mm.client.pub_hex)
                if st == 200 and res.get("ok"):
                    funded = True
            summary = mm.cycle(force=first)
            if first or summary["quoted"] > 0:
                log(
                    f"cycle instruments={summary['instruments']} quoted={summary['quoted']} "
                    f"skipped={summary['skipped']} placed={summary['placed_bids']}B/{summary['placed_asks']}A"
                )
            first = False
        except Exception as ex:
            log(f"cycle error: {type(ex).__name__}: {str(ex)[:180]}")
        if args.once:
            break
        t_end = time.time() + max(5.0, args.interval)
        while time.time() < t_end and not stop[0]:
            time.sleep(1.0)

    if not args.once:
        try:
            mm.client.request("POST", "/api/v1/orders/cancel_all", {})
        except Exception:
            pass
        pid_file.unlink(missing_ok=True)
        log("stopped cleanly")


if __name__ == "__main__":
    main()
