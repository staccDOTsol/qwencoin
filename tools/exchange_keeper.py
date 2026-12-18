#!/usr/bin/env python3
"""What runs the perpetuals and futures between orders: funding, liquidations, expiry, and the audit.

Every few seconds (tools/web.py starts it beside the oracle loop):

  1. Dated futures are listed on the underlyings with on-chain prints (exchange_spec.FUTURE_UNDERLYINGS),
     the next two quarterlies of each, once (WAL `list_future`).
  2. A mark whose verified source just expired is re-checked (WAL `check_index_health`), so an instrument
     goes settle-only the moment its print is no longer good, and that moment is a line in the log.
  3. Funding on each perpetual at its interval boundary (00/08/16 UTC), only with a live mark.
  4. Liquidations at the mark, only with a live mark.
  5. A future past expiry settles at its fixing: the first verified print published at or after expiry.
  6. The ledger invariants (exact conservation per asset, reservations = orders, margin = positions). If they
     ever fail, every instrument is halted with the reason: a broken ledger does not keep trading.

Each step is an engine method that writes its own WAL line, so a replay of the log reproduces all of it, and
GET /api/v1/explain?account=... shows any account's charges with the inputs behind them.
"""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exchange_engine import ExchangeError  # noqa: E402
from exchange_spec import FUTURE_UNDERLYINGS, future_instrument, is_margined, quarterly_expiries  # noqa: E402


def fixing(hub, inst, now: int) -> Optional[tuple]:
    """(price in ticks, publish_time, proof) of the first verified print at or after the future's expiry."""
    if hub is None:
        return None
    ver = hub.verified()
    p = ver.get(inst.base_asset)
    if not p or int(p["publish_time"]) < inst.expiry_ts:
        return None
    v = hub._verified_px(inst, ver, now)
    if v is None:
        return None
    return v[0], int(p["publish_time"]), v[1]


def tick(eng, hub=None, now: Optional[int] = None, *, list_futures: bool = True) -> dict:
    now = int(now if now is not None else time.time())
    did = {"ts": now, "listed": [], "health": [], "funding": [], "liquidations": [], "settled": [], "halted": None}
    if list_futures and int(eng.rules.get("version", 1)) >= 2:
        for base in FUTURE_UNDERLYINGS:
            for exp in quarterly_expiries(now, 2):
                if future_instrument(base, exp).symbol not in eng.instruments:
                    did["listed"].append(eng.list_future(base, exp, ts=now)["symbol"])
    for sym, inst in list(eng.instruments.items()):
        if not is_margined(inst) or inst.state == "EXPIRED":
            continue
        if inst.kind == "FUTURE" and now >= inst.expiry_ts:
            fx = fixing(hub, inst, now)
            if fx is not None:
                px, published, proof = fx
                eng.settle_future(sym, px, publish_time=published, proof=proof, ts=now)
                did["settled"].append(sym)
            continue
        if eng.health_due(sym, now):
            eng.check_index_health(sym, now_ts=now)
            did["health"].append(sym)
        idx = eng.indices[sym]
        if idx.outage or idx.mark_price <= 0:
            continue
        if inst.kind == "PERP" and idx.next_funding_ts and now >= idx.next_funding_ts:
            try:
                eng.apply_funding_tick(sym, now_ts=now)
                did["funding"].append(sym)
            except ExchangeError:
                pass
        liqs = eng.check_liquidations(sym, now_ts=now)
        if liqs:
            did["liquidations"] += [{"symbol": sym, "account": r["account"], "shortfall_sats": r["shortfall_sats"]} for r in liqs]
    try:
        eng.verify_invariants()
    except AssertionError as ex:
        why = f"INVARIANT: {ex}"[:240]
        for sym, inst in list(eng.instruments.items()):
            if inst.state in ("OPEN", "POST_ONLY", "SETTLE_ONLY"):
                eng.set_instrument_state(sym, "HALTED", reason=why, ts=now)
        did["halted"] = why
    return did


def run(get_engine: Callable, get_hub: Callable, every: float = 5.0, log=print, stop: Optional[threading.Event] = None) -> None:
    halted = None
    while not (stop and stop.is_set()):
        eng = get_engine()
        if eng is not None:
            try:
                did = tick(eng, get_hub())
                if did["halted"] and did["halted"] != halted:
                    log(f"{time.strftime('%H:%M:%S')} exchange: HALTED all instruments: {did['halted']}")
                halted = did["halted"] or halted
                for k in ("listed", "funding", "settled"):
                    if did[k]:
                        log(f"{time.strftime('%H:%M:%S')} exchange: {k}: {', '.join(did[k])}")
                if did["liquidations"]:
                    log(f"{time.strftime('%H:%M:%S')} exchange: liquidated {did['liquidations']}")
            except Exception as ex:  # noqa: BLE001  (the next pass tries again; the engine's state is its WAL)
                log(f"{time.strftime('%H:%M:%S')} exchange keeper: {type(ex).__name__}: {str(ex)[:200]}")
        time.sleep(every)
