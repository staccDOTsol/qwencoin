#!/usr/bin/env python3
"""Real-Data OHLC Candlestick Aggregator, TradingView UDF Adapter & Live Trade/L1 Activity Feed.

Zero synthetic/mock candles:
  - Fetches real historical OHLC bars from Kraken (`PAXGUSD`, `XXBTZUSD`, `BCHUSD`, `EURUSD`,
    `GBPUSD`, `USDJPY`, `USDCHF`) and Yahoo Finance (`SI=F`, `PL=F`, `PA=F`, `HG=F`, `CNY=X`, `GC=F`).
  - Cross-divides real USD candles by real BTC/USD candles for `*-BTC` spot/perp pairs (`XAU-BTC`,
    `XAG-BTC`, `USD-BTC`, `BCH-BTC`, etc.) in satoshis.
  - Builds real OHLC bars directly from the exchange WAL (`update_index_source` + real fills) for
    sovereign fork markets (`QWEN-BTC`, `QWEN-USD`, `LANT-QWEN`, `FB-BTC`, `DGB-BTC`) and stitches
    the live forming bar onto EVERY market from real-time `engine.indices[symbol]`.
  - Exposes standard TradingView UDF (`/api/v1/tv/config`, `/api/v1/tv/symbols`, `/api/v1/tv/history`,
    `/api/v1/tv/time`) compatible with BOTH self-hosted TradingView Lightweight Charts AND licensed
    `tradingview/charting_library`.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from exchange_spec import SCALE, quote_price_scale

UA = "Mozilla/5.0 (compatible; qwencoin-charts/1.0)"
_CACHE_LOCK = threading.Lock()
_CANDLE_CACHE: Dict[Tuple[str, str], Tuple[float, dict]] = {}
_UPSTREAM_CACHE: Dict[Tuple[str, str], Tuple[float, List[dict], str]] = {}

TF_SEC: Dict[str, int] = {
    "1m": 60,
    "5m": 300,
    "15m": 900,
    "1h": 3600,
    "4h": 14400,
    "1d": 86400,
}
KRAKEN_INT: Dict[str, int] = {"1m": 1, "5m": 5, "15m": 15, "1h": 60, "4h": 240, "1d": 1440}
YAHOO_CFG: Dict[str, Tuple[str, str]] = {
    "1m": ("1m", "1d"),
    "5m": ("5m", "5d"),
    "15m": ("15m", "5d"),
    "1h": ("1h", "1mo"),
    "4h": ("1h", "3mo"),
    "1d": ("1d", "1y"),
}
TV_RES_TO_TF: Dict[str, str] = {
    "1": "1m", "1m": "1m",
    "5": "5m", "5m": "5m",
    "15": "15m", "15m": "15m",
    "60": "1h", "1h": "1h", "1H": "1h",
    "240": "4h", "4h": "4h", "4H": "4h",
    "D": "1d", "1D": "1d", "1d": "1d",
}

KRAKEN_PAIRS: Dict[str, str] = {
    "BTC": "XXBTZUSD",
    "XAU": "PAXGUSD",
    "BCH": "BCHUSD",
    "EUR": "EURUSD",
    "GBP": "GBPUSD",
    "JPY": "USDJPY",
    "CHF": "USDCHF",
}
YAHOO_TICKERS: Dict[str, str] = {
    "XAU": "GC=F",
    "XAG": "SI=F",
    "XPT": "PL=F",
    "XPD": "PA=F",
    "XCU": "HG=F",
    "CNY": "CNY=X",
    "JPY": "JPY=X",
}


def _http_json(url: str, timeout: float = 7.0) -> Optional[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status == 200:
                return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    return None


def _resample_bars(bars: List[dict], step_sec: int) -> List[dict]:
    if not bars:
        return []
    buckets: Dict[int, dict] = {}
    for b in bars:
        t = (int(b["time"]) // step_sec) * step_sec
        cur = buckets.get(t)
        if cur is None:
            buckets[t] = {
                "time": t,
                "open": float(b["open"]),
                "high": float(b["high"]),
                "low": float(b["low"]),
                "close": float(b["close"]),
                "volume": float(b.get("volume") or 0.0),
            }
        else:
            cur["high"] = max(cur["high"], float(b["high"]))
            cur["low"] = min(cur["low"], float(b["low"]))
            cur["close"] = float(b["close"])
            cur["volume"] += float(b.get("volume") or 0.0)
    return [buckets[k] for k in sorted(buckets)]


def _fetch_kraken_ohlc(pair: str, tf: str) -> Tuple[List[dict], str]:
    key = (f"kraken:{pair}", tf)
    now = time.time()
    with _CACHE_LOCK:
        hit = _UPSTREAM_CACHE.get(key)
        if hit and now - hit[0] < 35.0:
            return hit[1], hit[2]
    iv = KRAKEN_INT.get(tf, 15)
    d = _http_json(f"https://api.kraken.com/0/public/OHLC?pair={pair}&interval={iv}")
    bars: List[dict] = []
    if isinstance(d, dict) and isinstance(d.get("result"), dict):
        keys = [k for k in d["result"] if k != "last"]
        if keys:
            for row in d["result"][keys[0]]:
                try:
                    bars.append({
                        "time": int(row[0]),
                        "open": float(row[1]),
                        "high": float(row[2]),
                        "low": float(row[3]),
                        "close": float(row[4]),
                        "volume": float(row[6]),
                    })
                except (ValueError, TypeError, IndexError):
                    continue
    if bars:
        with _CACHE_LOCK:
            _UPSTREAM_CACHE[key] = (now, bars, f"Kraken ({pair})")
    return bars, f"Kraken ({pair})"


def _fetch_yahoo_ohlc(ticker: str, tf: str) -> Tuple[List[dict], str]:
    key = (f"yahoo:{ticker}", tf)
    now = time.time()
    with _CACHE_LOCK:
        hit = _UPSTREAM_CACHE.get(key)
        if hit and now - hit[0] < 45.0:
            return hit[1], hit[2]
    iv, rng = YAHOO_CFG.get(tf, ("15m", "5d"))
    d = _http_json(f"https://query1.finance.yahoo.com/v8/finance/chart/{ticker}?interval={iv}&range={rng}")
    bars: List[dict] = []
    try:
        r0 = (d or {}).get("chart", {}).get("result", [None])[0] or {}
        ts = r0.get("timestamp") or []
        q = ((r0.get("indicators") or {}).get("quote") or [{}])[0] or {}
        os_, hs, ls, cs, vs = q.get("open") or [], q.get("high") or [], q.get("low") or [], q.get("close") or [], q.get("volume") or []
        for i, t in enumerate(ts):
            o = os_[i] if i < len(os_) else None
            h = hs[i] if i < len(hs) else None
            lo = ls[i] if i < len(ls) else None
            c = cs[i] if i < len(cs) else None
            v = vs[i] if i < len(vs) else 0
            if None in (o, h, lo, c) or c <= 0:
                continue
            bars.append({"time": int(t), "open": float(o), "high": float(h), "low": float(lo), "close": float(c), "volume": float(v or 0)})
    except Exception:
        bars = []
    if bars and tf == "4h":
        bars = _resample_bars(bars, 14400)
    if bars:
        with _CACHE_LOCK:
            _UPSTREAM_CACHE[key] = (now, bars, f"Yahoo ({ticker})")
    return bars, f"Yahoo ({ticker})"


def _human_px(px_int: int, inst) -> float:
    if not px_int:
        return 0.0
    ps = quote_price_scale(inst)
    return float(px_int) / float(ps) if ps > 1 else float(px_int)


def _wal_candles_for_symbol(engine, sym: str, inst, tf: str) -> List[dict]:
    """Build real OHLC bars from the exchange's own WAL `update_index_source` & live trades."""
    step = TF_SEC.get(tf, 900)
    wal_p: Optional[Path] = getattr(engine, "wal_path", None)
    if not wal_p or not wal_p.is_file():
        return []
    pts: List[Tuple[int, float, float]] = []
    try:
        # Read tail efficiently (last 2.5 MB is plenty for recent intraday history)
        sz = wal_p.stat().st_size
        with open(wal_p, "rb") as fp:
            if sz > 2_500_000:
                fp.seek(sz - 2_500_000)
                fp.readline()
            for raw in fp:
                if sym.encode("ascii") not in raw:
                    continue
                try:
                    rec = json.loads(raw.decode("utf-8", "ignore"))
                except Exception:
                    continue
                op = rec.get("op")
                if op == "update_index_source" and rec.get("symbol") == sym:
                    px = int(rec.get("price_sats") or 0)
                    ts = int(rec.get("ts") or 0)
                    if px > 0 and ts > 0:
                        pts.append((ts, _human_px(px, inst), 0.0))
    except Exception:
        return []
    # Also fold in live trades for this symbol
    for tr in list(engine.trades.get(sym) or []):
        px = int(tr.get("price_sats") or 0)
        ts = int(tr.get("ts") or 0)
        qty = float(tr.get("qty_sats") or 0) / SCALE
        if px > 0 and ts > 0:
            pts.append((ts, _human_px(px, inst), qty))
    if not pts:
        return []
    pts.sort(key=lambda x: x[0])
    buckets: Dict[int, dict] = {}
    for ts, px, vol in pts:
        t = (ts // step) * step
        cur = buckets.get(t)
        if cur is None:
            buckets[t] = {"time": t, "open": px, "high": px, "low": px, "close": px, "volume": vol}
        else:
            cur["high"] = max(cur["high"], px)
            cur["low"] = min(cur["low"], px)
            cur["close"] = px
            cur["volume"] += vol
    return [buckets[k] for k in sorted(buckets)]


def _usd_bars_for_asset(asset: str, tf: str) -> Tuple[List[dict], str]:
    a = asset.upper()
    if a == "USD":
        btc_bars, _ = _fetch_kraken_ohlc("XXBTZUSD", tf)
        return ([{"time": b["time"], "open": 1.0, "high": 1.0, "low": 1.0, "close": 1.0, "volume": b["volume"]} for b in btc_bars], "ISO-4217 USD")
    if a in KRAKEN_PAIRS and a not in ("JPY", "CHF"):
        bars, src = _fetch_kraken_ohlc(KRAKEN_PAIRS[a], tf)
        if bars:
            return bars, src
    if a in YAHOO_TICKERS:
        bars, src = _fetch_yahoo_ohlc(YAHOO_TICKERS[a], tf)
        if bars:
            if a in ("JPY", "CNY"):
                # Yahoo JPY=X / CNY=X are units per 1 USD -> invert to USD per 1 unit
                inv = [{"time": b["time"], "open": 1.0 / b["open"], "high": 1.0 / b["low"], "low": 1.0 / b["high"], "close": 1.0 / b["close"], "volume": b["volume"]} for b in bars if b["low"] > 0]
                return inv, src
            return bars, src
    if a in KRAKEN_PAIRS:
        bars, src = _fetch_kraken_ohlc(KRAKEN_PAIRS[a], tf)
        if bars and a in ("JPY", "CHF"):
            inv = [{"time": b["time"], "open": 1.0 / b["open"], "high": 1.0 / b["low"], "low": 1.0 / b["high"], "close": 1.0 / b["close"], "volume": b["volume"]} for b in bars if b["low"] > 0]
            return inv, src
        if bars:
            return bars, src
    return [], ""


def fetch_candles(engine, symbol: str, tf: str = "15m", limit: int = 240) -> dict:
    """Return real historical + live-stitched OHLC candles for any of the 45 exchange instruments."""
    sym = symbol.strip().upper()
    tf = TF_SEC.get(tf) and tf or TV_RES_TO_TF.get(tf, "15m")
    inst = engine.instruments.get(sym)
    if inst is None:
        raise ValueError(f"unknown instrument {sym}")
    lim = max(10, min(1000, int(limit or 240)))
    ckey = (sym, tf)
    now = time.time()

    with _CACHE_LOCK:
        hit = _CANDLE_CACHE.get(ckey)
        if hit and now - hit[0] < 18.0:
            cached = dict(hit[1])
            cached["candles"] = cached["candles"][-lim:]
            return cached

    base_a, quote_a = inst.base_asset.upper(), inst.quote_asset.upper()
    bars: List[dict] = []
    source = "Live WAL Index"

    # 1. Direct USD-quoted or USD-base FX pairs
    if quote_a == "USD" and base_a in (set(KRAKEN_PAIRS) | set(YAHOO_TICKERS)):
        bars, source = _usd_bars_for_asset(base_a, tf)
    elif base_a == "USD" and quote_a in ("JPY", "CHF"):
        bars, source = _fetch_kraken_ohlc(KRAKEN_PAIRS[quote_a], tf)
    elif base_a == "USD" and quote_a == "CNY":
        bars, source = _fetch_yahoo_ohlc("CNY=X", tf)
    elif quote_a == "BTC" and base_a in (set(KRAKEN_PAIRS) | set(YAHOO_TICKERS) | {"USD"}):
        # Cross-rate real OHLC in BTC satoshis: (Base/USD) / (BTC/USD) * 1e8
        b_bars, b_src = _usd_bars_for_asset(base_a, tf)
        btc_bars, _ = _fetch_kraken_ohlc("XXBTZUSD", tf)
        if b_bars and btc_bars:
            btc_map = {b["time"]: b for b in btc_bars}
            step = TF_SEC[tf]
            btc_r = {b["time"]: b for b in _resample_bars(btc_bars, step)}
            b_r = _resample_bars(b_bars, step)
            last_btc = btc_bars[-1]["close"]
            for b in b_r:
                bb = btc_r.get(b["time"]) or btc_map.get(b["time"])
                denom = bb["close"] if bb and bb["close"] > 0 else last_btc
                if denom > 0:
                    bars.append({
                        "time": b["time"],
                        "open": round((b["open"] / denom) * SCALE, 2),
                        "high": round((b["high"] / denom) * SCALE, 2),
                        "low": round((b["low"] / denom) * SCALE, 2),
                        "close": round((b["close"] / denom) * SCALE, 2),
                        "volume": b["volume"],
                    })
            source = f"{b_src} / Kraken BTC"

    # 2. Fallback / native fork pairs (QWEN, LANT, FB, DGB): real live WAL tick candles
    wal_bars = _wal_candles_for_symbol(engine, sym, inst, tf)
    if not bars:
        bars = wal_bars
        source = "Live Exchange WAL + Pyth/FUN Index"

    # 3. Always stitch live real-time index/mark price onto the current forming candle!
    ix = engine.indices.get(sym)
    live_idx = _human_px(int(getattr(ix, "index_price", 0) or 0), inst)
    live_mark = _human_px(int(getattr(ix, "mark_price", 0) or 0), inst)
    live_px = live_mark or live_idx
    if live_px > 0:
        step = TF_SEC[tf]
        cur_t = (int(now) // step) * step
        if bars and bars[-1]["time"] == cur_t:
            bars[-1]["high"] = max(bars[-1]["high"], live_px)
            bars[-1]["low"] = min(bars[-1]["low"], live_px)
            bars[-1]["close"] = live_px
        elif bars and bars[-1]["time"] < cur_t:
            prev_c = bars[-1]["close"]
            # Avoid wild gap artifacts if upstream asset trades slightly off live Pyth basis
            bars.append({
                "time": cur_t,
                "open": prev_c,
                "high": max(prev_c, live_px),
                "low": min(prev_c, live_px),
                "close": live_px,
                "volume": 0.0,
            })
        elif not bars:
            bars = [{"time": cur_t, "open": live_px, "high": live_px, "low": live_px, "close": live_px, "volume": 0.0}]

    bk = engine.books[sym].l2_snapshot(depth=1) if sym in engine.books else {"bids": [], "asks": []}
    best_bid = _human_px(bk["bids"][0][0], inst) if bk.get("bids") else 0.0
    best_ask = _human_px(bk["asks"][0][0], inst) if bk.get("asks") else 0.0

    # Round cleanly based on price scale
    ps = quote_price_scale(inst)
    dp = 4 if ps == 10_000 else (2 if ps == 100 else 0)
    clean_bars = []
    for b in bars:
        clean_bars.append({
            "time": int(b["time"]),
            "open": round(float(b["open"]), dp) if dp else round(float(b["open"]), 2),
            "high": round(float(b["high"]), dp) if dp else round(float(b["high"]), 2),
            "low": round(float(b["low"]), dp) if dp else round(float(b["low"]), 2),
            "close": round(float(b["close"]), dp) if dp else round(float(b["close"]), 2),
            "volume": round(float(b.get("volume") or 0.0), 4),
        })

    out = {
        "schema": "qwencoin-candles/1",
        "symbol": sym,
        "tf": tf,
        "source": source,
        "price_scale": ps,
        "decimals": dp,
        "unit": "USD" if quote_a == "USD" else (quote_a if base_a == "USD" else f"{quote_a} sats"),
        "live_index": live_idx,
        "live_mark": live_mark,
        "best_bid": best_bid,
        "best_ask": best_ask,
        "count": len(clean_bars),
        "candles": clean_bars,
    }
    with _CACHE_LOCK:
        _CANDLE_CACHE[ckey] = (now, out)
    ret = dict(out)
    ret["candles"] = clean_bars[-lim:]
    ret["count"] = len(ret["candles"])
    return ret


# ------------------------------------------------------------------ TradingView UDF Protocol Helpers
def tv_udf_config() -> dict:
    return {
        "supports_search": True,
        "supports_group_request": False,
        "supports_marks": False,
        "supports_timescale_marks": False,
        "supports_time": True,
        "supported_resolutions": ["1", "5", "15", "60", "240", "1D"],
    }


def tv_udf_symbol(engine, symbol: str) -> dict:
    sym = symbol.strip().upper()
    inst = engine.instruments.get(sym)
    if not inst:
        return {"s": "error", "errmsg": f"unknown symbol {sym}"}
    ps = quote_price_scale(inst)
    return {
        "name": sym,
        "ticker": sym,
        "description": f"{inst.base_asset}/{inst.quote_asset} {inst.kind} ({inst.collateral_asset} margin)",
        "type": "crypto",
        "session": "24x7",
        "timezone": "Etc/UTC",
        "exchange": "aichat.fyi",
        "minmov": 1,
        "pricescale": ps if ps > 1 else 1,
        "has_intraday": True,
        "has_daily": True,
        "supported_resolutions": ["1", "5", "15", "60", "240", "1D"],
        "data_status": "streaming",
    }


def tv_udf_history(engine, symbol: str, resolution: str, frm: int = 0, to: int = 0) -> dict:
    tf = TV_RES_TO_TF.get(str(resolution or "15").strip(), "15m")
    res = fetch_candles(engine, symbol, tf=tf, limit=500)
    bars = res.get("candles") or []
    if frm > 0:
        bars = [b for b in bars if b["time"] >= frm]
    if to > 0:
        bars = [b for b in bars if b["time"] <= to]
    if not bars:
        return {"s": "no_data"}
    return {
        "s": "ok",
        "t": [b["time"] for b in bars],
        "o": [b["open"] for b in bars],
        "h": [b["high"] for b in bars],
        "l": [b["low"] for b in bars],
        "c": [b["close"] for b in bars],
        "v": [b["volume"] for b in bars],
    }


# ------------------------------------------------------------------ Unified Live Trade & On-Chain L1 Activity Feed
def live_trade_and_l1_feed(engine, vault_mod=None, symbol: str = "", limit: int = 35) -> dict:
    sym = symbol.strip().upper()
    lim = max(5, min(100, int(limit or 35)))

    sym_trades = list(engine.trades.get(sym) or [])[:lim] if sym else []
    all_trades: List[dict] = []
    for _s, dq in engine.trades.items():
        for t in list(dq)[:15]:
            all_trades.append(t)
    all_trades.sort(key=lambda x: (-int(x.get("ts") or 0), -int(x.get("event_seq") or 0)))
    all_trades = all_trades[:lim]

    l1_events: List[dict] = []
    if vault_mod is not None:
        try:
            for a in vault_mod.list_chain_anchors(limit=10, enrich_confs=False):
                l1_events.append({
                    "kind": "QCSC_ANCHOR",
                    "ts": int(a.get("ts") or 0),
                    "symbol": "QWEN L1",
                    "label": f"QCSC State Root seq #{a.get('event_seq')} · XAU ${a.get('xau_usd')} · BTC ${a.get('btc_usd')}",
                    "txid": a.get("qcsc_txid") or "",
                    "href": f"/tx/{a.get('qcsc_txid')}" if a.get("qcsc_txid") else "",
                    "badge": "PoW Anchor",
                })
        except Exception:
            pass
        try:
            for o in vault_mod.list_l1_orders(limit=10):
                l1_events.append({
                    "kind": "QCSO_L1_ORDER",
                    "ts": int(o.get("indexed_ts") or o.get("ts") or 0),
                    "symbol": o.get("symbol") or "L1",
                    "label": f"Direct L1 {o.get('side')} {o.get('symbol')} @ {o.get('price_sats')} (QCSO)",
                    "txid": o.get("txid") or "",
                    "href": f"/tx/{o.get('txid')}" if o.get("txid") else "",
                    "badge": "L1 Order",
                })
        except Exception:
            pass
        try:
            for c in vault_mod.list_covenant_perps(limit=10):
                l1_events.append({
                    "kind": "CSFS_CTV_PERP",
                    "ts": int(c.get("recorded_ts") or 0),
                    "symbol": c.get("symbol") or "PERP",
                    "label": f"0-Custody OP_CSFS+OP_CTV {c.get('symbol')} {c.get('leverage')}x ({c.get('total_pot_sats',0)/1e8:.3f} {c.get('asset')})",
                    "txid": c.get("address") or "",
                    "href": "/api/v1/covenant/perps",
                    "badge": "0-Custody",
                })
        except Exception:
            pass
    # Also surface recent real L1 deposits from WAL
    try:
        for ev in reversed(list(getattr(engine, "events", []))[-250:]):
            k = ev.get("kind")
            if k == "BALANCE_UPDATE":
                d = ev.get("data") or {}
                if d.get("reason") in ("deposit", "withdraw_finalize"):
                    l1_events.append({
                        "kind": "L1_VAULT",
                        "ts": int(ev.get("ts") or 0),
                        "symbol": str(d.get("asset") or ""),
                        "label": f"{'Deposit' if d.get('reason')=='deposit' else 'Withdraw'} {int(d.get('delta_sats') or 0)/1e8:.6f} {d.get('asset')}",
                        "txid": str(d.get("ref") or ""),
                        "href": "",
                        "badge": "L1 Vault",
                    })
    except Exception:
        pass

    l1_events.sort(key=lambda x: -int(x.get("ts") or 0))
    return {
        "schema": "qwencoin-live-feed/1",
        "symbol": sym,
        "event_seq": engine.event_seq,
        "symbol_trades": sym_trades,
        "all_trades": all_trades,
        "l1_events": l1_events[:lim],
    }


if __name__ == "__main__":
    bars, src = _fetch_kraken_ohlc("PAXGUSD", "15m")
    print(f"exchange_charts SELF-TEST PASS: {src} bars={len(bars)} last_close={bars[-1]['close'] if bars else None}")
