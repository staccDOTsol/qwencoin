#!/usr/bin/env python3
"""100% Real Mainnet L1-Backed Multi-Market BIP340 Liquidity Maker Daemon.

ZERO unbacked operator credit. ZERO fake orders.
  - Uses persistent BIP340 secp256k1 key (run/exchange-maker.key, 0600 perms).
  - Fetches its real derived mainnet SegWit deposit addresses (`GET /api/v1/deposit/address?all=1`)
    and writes them to `run/maker-deposit-addresses.json` for transparent operator funding.
  - Scans real mainnet L1 chains (`POST /api/v1/deposit/claim`) on startup and periodically to
    credit ONLY real confirmed on-chain deposits (BTC, QWEN, XAU, XAG, XPT, XPD, XCU, USD, JPY, CNY, LANT).
  - Quotes post-only BIP340 ladders strictly within its ACTUAL spendable L1-backed balances:
      * Spot SELL ladders whenever it holds real L1 base asset (e.g. XAU, XAG, USD, JPY, CNY, LANT, QWEN).
      * Spot BUY ladders whenever it holds real L1 quote asset (QWEN or real deposited BTC).
      * Perp two-sided ladders whenever it holds real L1 collateral (QWEN or real deposited BTC),
        sized conservatively to its real spendable margin budget.
  - Renews a server-side dead-man switch (180s) so stale quotes auto-cancel if stopped.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import sys
import threading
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
from exchange_spec import SCALE, calc_margin_sats  # noqa: E402
from sample_maker import ExchangeRESTClient  # noqa: E402

LADDER_BPS = (15, 45, 100)
REQUOTE_DRIFT_BPS = 15
DEADMAN_MS = 180_000
L1_ASSETS = ("BTC", "QWEN", "XAU", "XAG", "XPT", "XPD", "XCU", "USD", "JPY", "CNY", "LANT")
PRIORITY_SYMBOLS = {
    s: idx
    for idx, s in enumerate([
        "XAU-USD-PERP", "BTC-USD-PERP", "XAU-BTC", "XAU-USD", "XAU-USD-LPERP",
        "QWEN-BTC", "QWEN-BTC-PERP", "QWEN-USD",
        "XAG-USD-PERP", "XPT-USD-PERP", "XPD-USD-PERP", "XCU-USD-PERP",
        "USD-JPY-PERP", "USD-CNY-PERP", "EUR-USD-PERP", "GBP-USD-PERP", "USD-CHF-PERP",
        "BTC-USD-LPERP", "XAG-USD", "XAG-USD-LPERP", "XPT-USD", "XPT-USD-LPERP",
        "XPD-USD", "XPD-USD-LPERP", "XCU-USD", "XCU-USD-LPERP",
        "USD-JPY", "USD-CNY", "LANT-QWEN", "LANT-QWEN-PERP",
    ])
}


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


def round_tick(px: int, tick: int, up: bool = False) -> int:
    tick = max(1, int(tick))
    if up:
        return max(tick, ((px + tick - 1) // tick) * tick)
    return max(tick, (px // tick) * tick)


def notional_collateral_sats(inst: dict, qty_sats: int, px_sats: int, quote_fx_e4: dict) -> int:
    mult = max(1, int(inst.get("contract_multiplier") or 1))
    qa, ca = inst.get("quote_asset", ""), inst.get("collateral_asset", "")
    ps = max(1, int(inst.get("price_scale") or 1))
    if qa == ca:
        if ps > 1:
            return (qty_sats * px_sats * mult) // ps
        return (qty_sats * px_sats * mult) // SCALE
    fx = int(quote_fx_e4.get(f"{qa}:{ca}") or 0)
    if fx <= 0:
        return (qty_sats * px_sats * mult) // SCALE
    return (qty_sats * px_sats * mult * fx) // (SCALE * ps * 10_000)


def compute_funded_qty(inst: dict, side: str, px_sats: int, avail_sats: int, quote_fx_e4: dict, level_idx: int) -> int:
    """Compute order qty_sats that both clears min_notional AND stays strictly within `avail_sats`."""
    if avail_sats <= 0 or px_sats <= 0:
        return 0
    lot = max(1, int(inst.get("lot_size") or 1))
    min_not = max(1, int(inst.get("min_notional") or 1_000))
    mult = max(1, int(inst.get("contract_multiplier") or 1))
    ps = max(1, int(inst.get("price_scale") or 1))
    # Minimum qty to clear min_notional (quote ticks)
    min_q = ((min_not * 12 // 10) * SCALE + (px_sats * mult) - 1) // max(1, px_sats * mult)
    min_q = max(lot, ((min_q + lot - 1) // lot) * lot)

    # Budget slice for this level (conservative fraction of available spendable)
    budget = max(0, (avail_sats * (level_idx + 1)) // 18)
    if inst.get("kind") == "SPOT":
        if side == "SELL":
            max_q = (budget // lot) * lot
        else:
            # BUY spot needs quote sats = qty * px / (ps if ps>1 else SCALE) (+ taker fee buffer)
            denom_mult = ps if ps > 1 else SCALE
            max_q = ((budget * 98 // 100) * denom_mult) // max(1, px_sats * mult)
            max_q = (max_q // lot) * lot
    else:
        # PERP needs collateral IM (+ fee buffer)
        im_bps = max(100, int(inst.get("im_bps") or 1000)) + 20
        qa, ca = inst.get("quote_asset", ""), inst.get("collateral_asset", "")
        fx = int(quote_fx_e4.get(f"{qa}:{ca}") or 0)
        if qa != ca and fx > 0:
            max_q = (budget * 10_000 * SCALE * ps * 10_000) // max(1, im_bps * px_sats * mult * fx)
        elif ps > 1:
            max_q = (budget * 10_000 * ps) // max(1, im_bps * px_sats * mult)
        else:
            max_q = (budget * 10_000 * SCALE) // max(1, im_bps * px_sats * mult)
        max_q = (max_q // lot) * lot

    if max_q < min_q:
        # Check if full remaining budget can still fund 1 clean min_q order on level 0
        if level_idx == 0:
            if inst.get("kind") == "SPOT":
                need = min_q if side == "SELL" else (notional_collateral_sats(inst, min_q, px_sats, quote_fx_e4) * 102 // 100)
            else:
                not_c = notional_collateral_sats(inst, min_q, px_sats, quote_fx_e4)
                need = calc_margin_sats(not_c, int(inst.get("im_bps") or 1000) + 20)
            if need <= avail_sats // 2:
                return min_q
        return 0
    return max(min_q, min(max_q, min_q * (level_idx + 2)))


class RealL1MatrixMaker:
    def __init__(self, base_url: str, sec_hex: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.sec_hex = sec_hex
        self.client = ExchangeRESTClient(self.base_url, sec_hex)
        self.claim_client = ExchangeRESTClient(self.base_url, sec_hex)
        self.last_ref: Dict[str, int] = {}
        self.last_bal_sig: str = ""
        self.last_claim: float = 0.0
        self.seq = int(time.time() * 100) % 10_000_000

    def _next_cid(self, sym: str, side: str, lvl: int) -> str:
        self.seq += 1
        return f"l1m-{sym[:9]}-{side[0]}-{lvl}-{self.seq}"

    def export_deposit_addresses(self) -> dict:
        st, d = self.client.request("GET", "/api/v1/deposit/address?all=1")
        if st == 200 and d.get("addresses"):
            out_p = net.RUN / "maker-deposit-addresses.json"
            out_p.write_text(json.dumps(d, indent=2) + "\n")
            btc_a = (d["addresses"].get("BTC") or {}).get("address", "")
            qwen_a = (d["addresses"].get("QWEN") or {}).get("address", "")
            log(f"real mainnet deposit addresses saved -> {out_p} | BTC={btc_a} | QWEN={qwen_a}")
            return d["addresses"]
        return {}

    def scan_real_l1_deposits(self) -> dict:
        credited_any = {}
        for asset in L1_ASSETS:
            try:
                st, res = self.claim_client.request("POST", "/api/v1/deposit/claim", {"asset": asset, "txid": ""})
                if st == 200 and res.get("credited"):
                    tot = sum(int(x.get("amount_sats") or 0) for x in res["credited"])
                    credited_any[asset] = tot
                    log(f"claimed real L1 {asset} deposit: +{tot / 1e8:.6f} {asset}")
            except Exception:
                pass
        self.last_claim = time.time()
        return credited_any

    def start_deposit_scanner(self, stop_flag: List[bool], interval: float = 75.0) -> None:
        def _loop():
            while not stop_flag[0]:
                try:
                    self.scan_real_l1_deposits()
                except Exception:
                    pass
                t_end = time.time() + interval
                while time.time() < t_end and not stop_flag[0]:
                    time.sleep(1.0)
        threading.Thread(target=_loop, name="l1-deposit-scanner", daemon=True).start()

    def get_spendable(self) -> Dict[str, int]:
        st, acct = self.client.request("GET", "/api/v1/account")
        if st != 200:
            return {}
        return {a: int((b or {}).get("spendable") or 0) for a, b in (acct.get("balances") or {}).items()}

    def quote_symbol(self, inst: dict, ref_px: int, spendable: Dict[str, int], quote_fx_e4: dict) -> Tuple[int, int]:
        sym = inst["symbol"]
        tick = max(1, int(inst.get("tick_size") or 1))
        self.client.request("POST", "/api/v1/orders/cancel_all", {"symbol": sym})
        # Refresh spendable after cancel release
        sp = self.get_spendable()
        if sp:
            spendable.update(sp)

        buy_asset = inst["collateral_asset"] if inst["kind"] == "PERP" else inst["quote_asset"]
        sell_asset = inst["collateral_asset"] if inst["kind"] == "PERP" else inst["base_asset"]
        avail_buy = int(spendable.get(buy_asset) or 0)
        avail_sell = int(spendable.get(sell_asset) or 0)
        if avail_buy <= 0 and avail_sell <= 0:
            self.last_ref[sym] = ref_px
            return 0, 0

        bids_ok, asks_ok = 0, 0
        for idx, bps in enumerate(LADDER_BPS):
            half = max(tick * (idx + 1), (ref_px * bps) // 10_000)
            bid_px = round_tick(max(tick, ref_px - half), tick, up=False)
            ask_px = round_tick(ref_px + half, tick, up=True)
            if ask_px <= bid_px:
                ask_px = bid_px + tick * (idx + 1)

            if avail_buy > 0:
                qb = compute_funded_qty(inst, "BUY", bid_px, avail_buy, quote_fx_e4, idx)
                if qb > 0:
                    st_b, res_b = self.client.request("POST", "/api/v1/orders", {
                        "symbol": sym, "side": "BUY", "order_type": "LIMIT", "tif": "GTC",
                        "price_sats": bid_px, "qty_sats": qb,
                        "client_order_id": self._next_cid(sym, "BUY", idx),
                        "post_only": True, "stp": "CANCEL_NEWEST",
                    })
                    if st_b in (200, 201) and res_b.get("order"):
                        bids_ok += 1
                    elif idx == 0:
                        log(f"{sym} BUY lvl0 rejected ({st_b}): {res_b.get('error') or res_b}")

            if avail_sell > 0:
                qa = compute_funded_qty(inst, "SELL", ask_px, avail_sell, quote_fx_e4, idx)
                if qa > 0:
                    st_a, res_a = self.client.request("POST", "/api/v1/orders", {
                        "symbol": sym, "side": "SELL", "order_type": "LIMIT", "tif": "GTC",
                        "price_sats": ask_px, "qty_sats": qa,
                        "client_order_id": self._next_cid(sym, "SELL", idx),
                        "post_only": True, "stp": "CANCEL_NEWEST",
                    })
                    if st_a in (200, 201) and res_a.get("order"):
                        asks_ok += 1
                    elif idx == 0:
                        log(f"{sym} SELL lvl0 rejected ({st_a}): {res_a.get('error') or res_a}")

        self.last_ref[sym] = ref_px
        return bids_ok, asks_ok

    def cycle(self, *, force: bool = False) -> dict:
        self.client.request("POST", "/api/v1/orders/deadman", {"timeout_ms": DEADMAN_MS})
        st_i, data_i = self.client.request("GET", "/api/v1/instruments", auth=False)
        if st_i != 200:
            raise RuntimeError(f"GET /api/v1/instruments -> HTTP {st_i}")
        insts: List[dict] = sorted(
            data_i.get("instruments") or [],
            key=lambda x: (PRIORITY_SYMBOLS.get(x.get("symbol", ""), 999), x.get("symbol", "")),
        )
        quote_fx_e4: dict = data_i.get("quote_fx_e4") or {}
        st_c, cat = self.client.request("GET", "/graph/exchange.json?view=catalog", auth=False)
        cat_map = {m["symbol"]: m for m in (cat.get("markets") or [])} if st_c == 200 else {}
        spendable = self.get_spendable()
        bal_sig = json.dumps({k: v > 0 for k, v in sorted(spendable.items())})
        bal_changed = bal_sig != self.last_bal_sig
        self.last_bal_sig = bal_sig

        quoted, skipped, total_bids, total_asks = 0, 0, 0, 0
        for inst in insts:
            sym = inst["symbol"]
            if inst.get("state") not in ("OPEN", "POST_ONLY"):
                skipped += 1
                continue
            buy_asset = inst["collateral_asset"] if inst["kind"] == "PERP" else inst["quote_asset"]
            sell_asset = inst["collateral_asset"] if inst["kind"] == "PERP" else inst["base_asset"]
            can_buy = int(spendable.get(buy_asset) or 0) > 0
            can_sell = int(spendable.get(sell_asset) or 0) > 0
            if not (can_buy or can_sell):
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
            prev = self.last_ref.get(sym, 0)
            have_b = int(cm.get("resting_bids") or 0)
            have_a = int(cm.get("resting_asks") or 0)
            drift_bps = (abs(ref_px - prev) * 10_000 // prev) if prev > 0 else 10_000
            need_b = can_buy and have_b < 1
            need_a = can_sell and have_a < 1
            if force or bal_changed or prev <= 0 or drift_bps >= REQUOTE_DRIFT_BPS or need_b or need_a:
                if quoted > 0 and quoted % 4 == 0:
                    self.client.request("POST", "/api/v1/orders/deadman", {"timeout_ms": DEADMAN_MS})
                b_ok, a_ok = self.quote_symbol(inst, ref_px, spendable, quote_fx_e4)
                quoted += 1
                total_bids += b_ok
                total_asks += a_ok

        self.client.request("POST", "/api/v1/orders/deadman", {"timeout_ms": DEADMAN_MS})
        return {
            "instruments": len(insts),
            "quoted": quoted,
            "skipped_unfunded": skipped,
            "placed_bids": total_bids,
            "placed_asks": total_asks,
            "funded_assets": sorted(a for a, v in spendable.items() if v > 0),
        }


def main() -> None:
    ap = argparse.ArgumentParser(description="100% Real Mainnet L1-Backed BIP340 Maker Daemon")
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
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))

    sec_hex = load_or_create_key(Path(args.key))
    mm = RealL1MatrixMaker(args.url, sec_hex)
    log(f"started 100% L1-backed maker pubkey={mm.client.pub_hex[:16]}.. url={args.url}")

    for _ in range(15):
        if stop[0]:
            break
        try:
            if mm.export_deposit_addresses():
                break
        except Exception:
            pass
        time.sleep(2.0)

    mm.start_deposit_scanner(stop, interval=75.0)
    first = True
    while not stop[0]:
        try:
            summary = mm.cycle(force=first)
            if first or summary["quoted"] > 0:
                log(
                    f"cycle quoted={summary['quoted']} unfunded={summary['skipped_unfunded']} "
                    f"placed={summary['placed_bids']}B/{summary['placed_asks']}A funded_assets={summary['funded_assets']}"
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
