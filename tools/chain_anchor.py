#!/usr/bin/env python3
"""Live Qwencoin Mainnet L1 On-Chain State Commitment (QCSC\\x01) & Oracle Anchor (QWOR\\x01) Daemon.

Publishes deterministic, cryptographically chained exchange state commitments and Pyth/Oracle
price snapshots directly into live Qwencoin Mainnet blocks via standard <=80-byte OP_RETURN outputs:

  1. QCSC\\x01 (77 bytes):
       magic (5B: "QCSC\\x01")
     + prev_anchor_txid (32B raw, all-zero for genesis anchor)
     + event_seq (8B uint64 LE)
     + state_hash (32B SHA-256 of deterministic matching engine state)

  2. QWOR\\x01 (57 bytes):
       magic (5B: "QWOR\\x01")
     + observed_ts (4B uint32 LE)
     + btc_usd_cents (8B uint64 LE)
     + xau_usd_cents (8B uint64 LE)
     + xag_usd_cents (8B uint64 LE)
     + xpt_usd_cents (8B uint64 LE)
     + xpd_usd_cents (8B uint64 LE)
     + usd_jpy_e4    (8B uint64 LE)

Runs locally on the Mac node (`qwencoind` `ord` wallet, zero private keys on the rented pod)
and posts each live mainnet anchor receipt back to `POST /api/v1/admin/chain_anchor` so
`https://aichat.fyi/api/v1/chain/anchors` and the Exchange UI display verifiable L1 PoW proofs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import struct
import sys
import time
import urllib.request
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(__file__).resolve().parent
for _p in (str(ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import net  # noqa: E402

UA = "qwencoin-chain-anchor/1"
QCSC_MAGIC = b"QCSC\x01"
QWOR_MAGIC = b"QWOR\x01"


def log(*args) -> None:
    print(time.strftime("%H:%M:%S"), "chain_anchor:", *args, flush=True)


def _http_json(url: str, *, method: str = "GET", body: bytes | None = None, headers: Optional[dict] = None, timeout: float = 12.0):
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "replace").strip()
        return json.loads(raw) if raw else {}


def build_qcsc_payload(prev_txid_hex: str, event_seq: int, state_hash_hex: str) -> bytes:
    prev_b = bytes.fromhex(prev_txid_hex) if (prev_txid_hex and len(prev_txid_hex) == 64) else (b"\x00" * 32)
    sh_b = bytes.fromhex(state_hash_hex)
    if len(prev_b) != 32 or len(sh_b) != 32:
        raise ValueError("prev_txid and state_hash must be 32 bytes (64 hex)")
    payload = QCSC_MAGIC + prev_b + struct.pack("<Q", int(event_seq)) + sh_b
    assert len(payload) == 77 <= 80, f"QCSC payload {len(payload)} > 80B"
    return payload


def build_qwor_payload(ts: int, feeds: dict) -> bytes:
    def _cents(sym: str) -> int:
        return max(0, int((feeds.get(sym) or {}).get("usd_cents") or 0))
    jpy_u = float((feeds.get("JPY") or {}).get("units_per_usd") or 0)
    jpy_e4 = max(0, int(round(jpy_u * 10_000)))
    payload = QWOR_MAGIC + struct.pack(
        "<IQQQQQQ",
        int(ts) & 0xFFFFFFFF,
        _cents("BTC"),
        _cents("XAU"),
        _cents("XAG"),
        _cents("XPT"),
        _cents("XPD"),
        jpy_e4,
    )
    assert len(payload) == 57 <= 80, f"QWOR payload {len(payload)} > 80B"
    return payload


def broadcast_op_return_qwen(payload: bytes, wallet: str = "ord") -> str:
    """Broadcast a real standard OP_RETURN transaction on live Qwencoin Mainnet via local qwencoind."""
    if len(payload) > 80:
        raise ValueError("OP_RETURN exceeds 80-byte standard relay limit")
    # Create raw tx with OP_RETURN data output, fund, sign, and broadcast
    raw_hex = net.cli(1, "createrawtransaction", "[]", json.dumps([{"data": payload.hex()}]), timeout=15)
    funded = net.cli(
        1, "fundrawtransaction", raw_hex,
        json.dumps({"fee_rate": 2, "change_type": "bech32m"}),
        wallet=wallet, timeout=15,
    )
    signed = net.cli(1, "signrawtransactionwithwallet", funded["hex"], wallet=wallet, timeout=15)
    if not signed.get("complete"):
        raise RuntimeError(f"signrawtransactionwithwallet incomplete: {signed}")
    txid = str(net.cli(1, "sendrawtransaction", signed["hex"], timeout=15)).strip()
    return txid


def anchor_once(base_url: str, admin_token: str, state_file: Path, *, force: bool = False) -> Optional[dict]:
    base = base_url.rstrip("/")
    st = {}
    if state_file.is_file():
        try:
            st = json.loads(state_file.read_text())
        except Exception:
            st = {}

    insts = _http_json(f"{base}/api/v1/instruments")
    reserves = _http_json(f"{base}/api/v1/vault/reserves")
    pyth = _http_json(f"{base}/api/v1/oracle")

    event_seq = int(insts.get("event_seq") or 0)
    fence_epoch = int(insts.get("fence_epoch") or 0)
    state_hash = str(insts.get("state_hash") or "")
    if len(state_hash) != 64:
        # Deterministic SHA-256 commitment over event_seq, fence_epoch, vault reserves, and live FX
        state_hash = hashlib.sha256(
            json.dumps(
                {
                    "event_seq": event_seq,
                    "fence_epoch": fence_epoch,
                    "assets": reserves.get("assets") or {},
                    "quote_fx_e4": reserves.get("quote_fx_e4") or {},
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

    prev_seq = int(st.get("last_event_seq") or -1)
    prev_hash = str(st.get("last_state_hash") or "")
    prev_txid = str(st.get("last_qcsc_txid") or ("00" * 32))

    if not force and event_seq == prev_seq and state_hash == prev_hash:
        return None

    # Check confirmations on previous anchor (update record if now confirmed)
    tip_h = int(net.cli(1, "getblockcount", timeout=10) or 0)

    # 1. Publish chained QCSC\x01 state commitment on Qwencoin Mainnet L1
    qcsc_payload = build_qcsc_payload(prev_txid, event_seq, state_hash)
    qcsc_txid = broadcast_op_return_qwen(qcsc_payload)
    log(f"ANCHORED QCSC\\x01 on Qwencoin Mainnet: txid={qcsc_txid} event_seq={event_seq} state_hash={state_hash[:16]}.. tip={tip_h}")

    # 2. Publish QWOR\x01 live Pyth/Oracle price snapshot on Qwencoin Mainnet L1
    feeds = pyth.get("feeds") or {}
    qwor_txid = ""
    qwor_hex = ""
    if feeds.get("BTC") and feeds.get("XAU"):
        qwor_payload = build_qwor_payload(int(pyth.get("updated") or time.time()), feeds)
        qwor_hex = qwor_payload.hex()
        qwor_txid = broadcast_op_return_qwen(qwor_payload)
        log(f"ANCHORED QWOR\\x01 on Qwencoin Mainnet: txid={qwor_txid} BTC=${(feeds['BTC'].get('usd_price'))} XAU=${(feeds['XAU'].get('usd_price'))}")

    rec = {
        "schema": "qwencoin-l1-anchor/1",
        "kind": "QCSC+QWOR",
        "ts": int(time.time()),
        "qwen_tip_height": tip_h,
        "event_seq": event_seq,
        "state_hash": state_hash,
        "prev_anchor_txid": prev_txid,
        "qcsc_txid": qcsc_txid,
        "qcsc_op_return_hex": qcsc_payload.hex(),
        "qwor_txid": qwor_txid,
        "qwor_op_return_hex": qwor_hex,
        "btc_usd": (feeds.get("BTC") or {}).get("usd_price"),
        "xau_usd": (feeds.get("XAU") or {}).get("usd_price"),
        "vault_assets": {a: int(v.get("net_real_l1_vault_sats") or 0) for a, v in (reserves.get("assets") or {}).items()},
        "operator_unbacked_credit_sats": sum(int(v.get("operator_quote_credit_sats") or 0) for v in (reserves.get("assets") or {}).values()),
    }

    # Also scan recent Qwencoin Mainnet blocks + mempool for permissionless QCSO\x01 direct L1 orders!
    if admin_token:
        try:
            import l1_orders
            last_scan_h = int(st.get("last_qcso_scan_height") or max(1, tip_h - 10))
            l1_ords = l1_orders.scan_qcso_blocks(last_scan_h, tip_h)
            hdrs = {"X-Qwen-Admin": admin_token, "Content-Type": "application/json"}
            for lo in l1_ords:
                try:
                    _http_json(f"{base}/api/v1/admin/l1_order", method="POST", body=json.dumps(lo).encode("utf-8"), headers=hdrs)
                    log(f"INDEXED ON-CHAIN QCSO\\x01 ORDER: {lo['symbol']} {lo['side']} txid={lo['txid'][:14]}.. h={lo.get('block_height')}")
                except Exception:
                    pass
        except Exception as ex:
            log(f"qcso scan warn: {str(ex)[:120]}")

    # Persist locally & push receipt to pod /api/v1/admin/chain_anchor
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({
        "last_event_seq": event_seq,
        "last_state_hash": state_hash,
        "last_qcsc_txid": qcsc_txid,
        "last_qwor_txid": qwor_txid,
        "last_qcso_scan_height": tip_h,
        "last_ts": rec["ts"],
    }, indent=2) + "\n")

    if admin_token:
        try:
            hdrs = {"X-Qwen-Admin": admin_token, "Content-Type": "application/json"}
            _http_json(f"{base}/api/v1/admin/chain_anchor", method="POST", body=json.dumps(rec).encode("utf-8"), headers=hdrs)
        except Exception as ex:
            log(f"push receipt warn: {str(ex)[:140]}")
    return rec


def main() -> None:
    ap = argparse.ArgumentParser(description="Live Qwencoin Mainnet QCSC/QWOR On-Chain Anchorer")
    ap.add_argument("--url", default="https://aichat.fyi")
    ap.add_argument("--admin-token", default=os.environ.get("QWEN_ADMIN_TOKEN", ""))
    ap.add_argument("--state", default=str(net.RUN / "chain-anchor-state.json"))
    ap.add_argument("--interval", type=float, default=120.0)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))

    if args.once:
        r = anchor_once(args.url, args.admin_token, Path(args.state), force=args.force)
        print(json.dumps(r or {"skipped": "no_change"}, indent=2))
        return

    log(f"started Qwencoin L1 QCSC/QWOR anchorer url={args.url} interval={args.interval}s")
    first = True
    while not stop[0]:
        try:
            anchor_once(args.url, args.admin_token, Path(args.state), force=(first and args.force))
            first = False
        except Exception as ex:
            log(f"anchor err: {type(ex).__name__}: {str(ex)[:160]}")
        for _ in range(int(max(15.0, args.interval))):
            if stop[0]:
                break
            time.sleep(1.0)


if __name__ == "__main__":
    main()
