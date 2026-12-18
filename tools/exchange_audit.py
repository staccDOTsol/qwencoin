#!/usr/bin/env python3
"""Check the exchange from its log alone: replay the WAL line by line from empty, hold the ledger to its
invariants after every line, compare the final state hash, check chain anchors, and say why an account was
charged what it was.

    python3 tools/exchange_audit.py wal.jsonl [--state-hash HEX] [--anchor LINES:HASH ...]
                                    [--account HEX [--symbol SYM]] [--fast]
    python3 tools/exchange_audit.py --url https://aichat.fyi [--account HEX]

--url downloads GET /api/v1/exchange/wal (with the state hash the server computed under the same lock, in
X-State-Hash) and the anchors of GET /api/v1/chain/anchors: each QCSC v2 anchor says "after this many WAL
lines the state hash was this", and the replay is checked against every one of them. An anchor's own bytes
on the qwencoin chain are checked by tools/l1_orders.py --verify (it needs a node).

Exit status 0 only if every line kept the invariants, the final hash matched (when one was given) and every
anchor matched.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exchange_engine import ExchangeEngine, ExchangeError  # noqa: E402


def replay(wal: bytes, *, anchors: Optional[Dict[int, str]] = None, every_line: bool = True,
           account: str = "", symbol: str = "") -> dict:
    anchors = anchors or {}
    with tempfile.TemporaryDirectory(prefix="qwg-audit-") as d:
        eng = ExchangeEngine(d, enable_deadman_thread=False, keep_all_events=True)
        eng._replaying = True
        n, bad, checked, ops = 0, None, {}, {}
        try:
            for raw in wal.split(b"\n")[:-1]:  # whole lines only (a torn last line is not part of the log)
                n += 1
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                op = rec.get("op")
                ops[op] = ops.get(op, 0) + 1
                try:
                    eng._dispatch_wal_op(op, rec.get("args") or {})
                except ExchangeError:
                    pass
                if every_line and bad is None:
                    try:
                        eng.verify_invariants()
                    except AssertionError as ex:
                        bad = {"line": n, "op": op, "error": str(ex)}
                if n in anchors:
                    got = eng.state_hash()
                    checked[n] = {"anchored": anchors[n], "replayed": got, "ok": got == anchors[n]}
            if not every_line:
                try:
                    eng.verify_invariants()
                except AssertionError as ex:
                    bad = {"line": n, "op": "(end)", "error": str(ex)}
            out = {"wal_lines": n, "ops": ops, "state_hash": eng.state_hash(), "rules": dict(eng.rules),
                   "invariant_violation": bad, "anchors": checked,
                   "anchors_missing": sorted(k for k in anchors if k not in checked)}
            if account:
                out["charges"] = [
                    {"event_seq": e["event_seq"], "kind": e["kind"], "symbol": e["symbol"], "ts": e["ts"], "data": e["data"]}
                    for e in eng.events
                    if e["kind"] in ExchangeEngine.CHARGE_KINDS and (not symbol or e["symbol"] == symbol)
                    and account in (e["account"], e["data"].get("maker"), e["data"].get("taker"))
                ]
            return out
        finally:
            eng._replaying = False
            eng.close()


def fetch(url: str):
    base = url.rstrip("/")
    with urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/exchange/wal", headers={"User-Agent": "qwencoin-audit/1"}), timeout=120) as r:
        wal, live = r.read(), r.headers.get("X-State-Hash", "")
    anchors: Dict[int, str] = {}
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/chain/anchors?limit=500", headers={"User-Agent": "qwencoin-audit/1"}), timeout=60) as r:
            for a in json.loads(r.read()).get("anchors") or []:
                if a.get("wal_lines") is not None and len(str(a.get("state_hash") or "")) == 64:  # QCSC v2 only
                    anchors[int(a["wal_lines"])] = str(a["state_hash"])
    except Exception:  # noqa: BLE001
        pass
    return wal, live, anchors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("wal", nargs="?")
    ap.add_argument("--url")
    ap.add_argument("--state-hash", default="")
    ap.add_argument("--anchor", action="append", default=[], help="LINES:STATE_HASH")
    ap.add_argument("--account", default="")
    ap.add_argument("--symbol", default="")
    ap.add_argument("--fast", action="store_true", help="invariants at the end only")
    a = ap.parse_args(argv)
    anchors: Dict[int, str] = {}
    if a.url:
        wal, live, anchors = fetch(a.url)
        a.state_hash = a.state_hash or live
    elif a.wal:
        wal = Path(a.wal).read_bytes()
    else:
        ap.error("a WAL file or --url")
    for s in a.anchor:
        k, v = s.split(":", 1)
        anchors[int(k)] = v.strip().lower()
    res = replay(wal, anchors=anchors, every_line=not a.fast, account=a.account.lower(), symbol=a.symbol.upper())
    res["expected_state_hash"] = a.state_hash or None
    res["state_hash_ok"] = (res["state_hash"] == a.state_hash) if a.state_hash else None
    print(json.dumps(res, indent=1, sort_keys=True))
    ok = (res["invariant_violation"] is None and res["state_hash_ok"] is not False
          and all(c["ok"] for c in res["anchors"].values()) and not res["anchors_missing"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
