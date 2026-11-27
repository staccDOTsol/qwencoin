#!/usr/bin/env python3
"""Live Mainnet HTLC Counterparty Keeper Daemon for aichat.fyi AMM Matrix Swaps.

Watches /graph/swaps (via superchain.swap_load()) for swaps against the 55-pair
Sovereign Peg AMM Matrix pools owned by the pod's matrix desk key:
  1. Auto-commits (`QUOTED` -> `MAKER_QUOTED`) with a BIP340 Schnorr signature so
     takers immediately receive their Bitcoin / L1 P2WSH Lock A HTLC address.
  2. Monitors `TAKER_LOCKED` swaps, re-verifying Lock A on real Bitcoin mainnet / L1.
  3. Once Lock A passes real on-chain confirmation verification (`lock_in_verify.verified`),
     builds the exact matching counter-HTLC (P2WSH) on `out_chain` (`XAU, XAG, XPT,
     XPD, XCU, USD, JPY, CNY, LANT, QWEN`), broadcasts the real L1 funding TX from
     the pod's `fun` wallet if mature spendable coins are available, and submits
     BIP340-signed `lock_out` (`MAKER_LOCKED`) so the taker can reveal the preimage
     and settle atomically!
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(__file__).resolve().parent
for _p in (str(ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import net  # noqa: E402
import superchain  # noqa: E402
from exchange_vault import HASHFUN_ASSETS, asset_hrp, segwit_v0_encode  # noqa: E402

COIN = 100_000_000


def log(*args) -> None:
    print(time.strftime("%H:%M:%S"), "swap_keeper:", *args, flush=True)


def load_desk_key() -> bytes:
    kp = net.RUN / "matrix-desk.key"
    if kp.is_file() and len(kp.read_text().strip()) == 64:
        return bytes.fromhex(kp.read_text().strip())
    sec = secrets.token_bytes(32)
    kp.parent.mkdir(parents=True, exist_ok=True)
    kp.write_text(sec.hex() + "\n")
    try:
        os.chmod(kp, 0o600)
    except OSError:
        pass
    return sec


def _script_num(n: int) -> bytes:
    n = max(1, int(n))
    out = bytearray()
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def _norm_pub33(pub_hex: str) -> bytes:
    h = pub_hex.strip().lower()
    if len(h) == 64:
        return bytes.fromhex("02" + h)
    if len(h) == 66 and h[:2] in ("02", "03"):
        return bytes.fromhex(h)
    raise ValueError("invalid pubkey hex")


def build_p2wsh_htlc(hashlock_hex: str, recip_pub: str, refund_pub: str, locktime: int, hrp: str) -> tuple[str, str]:
    """Matches QWG_E2EE.buildHTLC bit-for-bit."""
    hb = bytes.fromhex(hashlock_hex)
    rpub = _norm_pub33(recip_pub)
    fpub = _norm_pub33(refund_pub)
    ltb = _script_num(locktime)
    script = (
        bytes([0x63, 0x82, 0x01, 0x20, 0x88, 0xA8, 0x20]) + hb + bytes([0x88, 0x21]) + rpub
        + bytes([0x67, len(ltb)]) + ltb + bytes([0xB1, 0x75, 0x21]) + fpub + bytes([0x68, 0xAC])
    )
    wsh = hashlib.sha256(script).digest()
    addr = segwit_v0_encode(hrp, wsh)
    return addr, script.hex()


def sign_step(sec_bytes: bytes, pub_hex: str, swap_id: str, action: str, txid: str = "", htlc_addr: str = "", htlc_script: str = "") -> dict:
    from graph import covenant as C
    ts = int(time.time())
    rec = {
        "actor": pub_hex,
        "swap_id": swap_id,
        "action": action,
        "txid": txid,
        "htlc_addr": htlc_addr,
        "secret": "",
        "ts": ts,
    }
    sig = C.key.sign_schnorr(sec_bytes, superchain.swap_step_canonical_msg(rec), secrets.token_bytes(32)).hex()
    rec["sig"] = sig
    if htlc_script:
        rec["htlc_script"] = htlc_script
    if action == "commit":
        rec["maker_pub_chain_in"] = pub_hex
        rec["maker_bond_qwc"] = "pod-matrix-keeper"
    return rec


def broadcast_counter_lock(chain: str, addr: str, amount_units: float) -> str:
    """Broadcast real L1 Lock B on a local Hashfun peg chain or Qwencoin from the pod's fun wallet."""
    c = chain.upper()
    sats = max(1_000, int(round(float(amount_units) * COIN)))
    if c in HASHFUN_ASSETS:
        import fun
        bals = fun.rpc(c, "getbalances", wallet=fun.WALLET)["mine"]
        trusted = int(round(float(bals.get("trusted") or 0) * COIN))
        if trusted < sats + 2_000:
            raise RuntimeError(f"{c} fun wallet mature balance {trusted} < required {sats + 2_000} sats (coinbase matures after 100 blocks)")
        res = fun.rpc(c, "send", [{addr: f"{sats / COIN:.8f}"}], None, "unset", 2, {"change_type": "bech32"}, wallet=fun.WALLET)
        return str(res["txid"])
    if c == "QWEN":
        import fun
        trusted = fun.balance(1)
        if trusted < sats + 2_000:
            raise RuntimeError(f"QWEN fun wallet balance {trusted} < required {sats + 2_000} sats")
        res = net.cli(1, "send", json.dumps([{addr: f"{sats / COIN:.8f}"}]), "null", "unset", "2", json.dumps({"change_type": "bech32"}), wallet=fun.WALLET)
        return str(res["txid"])
    raise RuntimeError(f"no automated L1 signer for {c}")


def process_once(sec_bytes: bytes, pub_hex: str) -> dict:
    swaps = superchain.swap_load()
    pools = {p["id"]: p for p in superchain.pool_load()}
    committed, locked, waiting = 0, 0, 0
    for sw in swaps:
        sid = sw.get("id", "")
        state = sw.get("state", "")
        pool = pools.get(sw.get("pool_id", ""))
        if not pool or pool.get("creator") != pub_hex:
            continue
        out_chain = str(sw.get("out_chain") or "").upper()
        if state == "QUOTED" and out_chain in (HASHFUN_ASSETS | {"QWEN"}):
            try:
                body = sign_step(sec_bytes, pub_hex, sid, "commit")
                superchain.swap_update(body)
                committed += 1
                log(f"auto-committed swap {sid} ({sw.get('amount_in')} {sw.get('in_chain')} -> {sw.get('amount_out')} {out_chain})")
            except Exception as ex:
                log(f"commit err {sid}: {str(ex)[:140]}")
        elif state == "TAKER_LOCKED" and sw.get("maker") == pub_hex and out_chain in (HASHFUN_ASSETS | {"QWEN"}):
            # Re-verify Lock A on real L1 before broadcasting Lock B
            try:
                v_body = sign_step(sec_bytes, pub_hex, sid, "verify")
                sw_v = superchain.swap_update(v_body)
                vin = sw_v.get("lock_in_verify") or {}
                if not vin.get("verified"):
                    waiting += 1
                    continue
                hrp = asset_hrp(out_chain)
                addr_b, script_b = build_p2wsh_htlc(
                    sw_v["hashlock"], sw_v["taker"], pub_hex, int(sw_v["timelock_b"]), hrp
                )
                txid_b = broadcast_counter_lock(out_chain, addr_b, float(sw_v["amount_out"]))
                l_body = sign_step(sec_bytes, pub_hex, sid, "lock_out", txid=txid_b, htlc_addr=addr_b, htlc_script=script_b)
                superchain.swap_update(l_body)
                locked += 1
                log(f"locked counter-HTLC B for {sid}: {sw_v['amount_out']} {out_chain} -> {addr_b} txid={txid_b[:16]}..")
            except Exception as ex:
                waiting += 1
                log(f"lock_out pending {sid} ({out_chain}): {str(ex)[:160]}")
    return {"committed": committed, "locked": locked, "waiting": waiting}


def process_spot_clob_settlements(exchange_url: str = "http://127.0.0.1:8080") -> int:
    """Counterparty keeper for matched Spot CLOB trades (e.g. XAU-BTC) where matrix_maker is seller:
    when buyer's Lock A is verified on-chain (LOCK_A_CONFIRMED), auto-broadcasts real Lock B on the
    base Hashfun peg chain once mature coins exist and advances settlement via POST /api/v1/settlement/update."""
    mk_path = net.RUN / "exchange-maker.key"
    if not mk_path.is_file():
        return 0
    sec_hex = mk_path.read_text().strip()
    if len(sec_hex) != 64:
        return 0
    from sample_maker import ExchangeRESTClient
    cli = ExchangeRESTClient(exchange_url, sec_hex)
    st, data = cli.request("GET", "/api/v1/settlements")
    if st != 200:
        return 0
    done = 0
    for stl in data.get("settlements") or []:
        if stl.get("seller") != cli.pub_hex:
            continue
        if stl.get("state") != "LOCK_A_CONFIRMED" or not stl.get("verified_a"):
            continue
        base_asset = str(stl.get("base_asset") or "").upper()
        if base_asset not in (HASHFUN_ASSETS | {"QWEN"}):
            continue
        hl = str(stl.get("hashlock") or "")
        tb = int(stl.get("timelock_b") or 0)
        if len(hl) != 64 or tb <= 0:
            continue
        try:
            hrp = asset_hrp(base_asset)
            addr_b, _ = build_p2wsh_htlc(hl, stl["buyer"], cli.pub_hex, tb, hrp)
            txid_b = broadcast_counter_lock(base_asset, addr_b, float(stl["base_qty_sats"]) / COIN)
            st2, res2 = cli.request("POST", "/api/v1/settlement/update", {
                "settlement_id": stl["settlement_id"],
                "action": "lock_b",
                "txid": txid_b,
                "addr": addr_b,
                "confs": 1,
                "note": f"pod-keeper auto-locked {base_asset}",
            })
            if st2 == 200:
                done += 1
                log(f"spot CLOB Lock B broadcast {stl['settlement_id']} ({base_asset}): txid={txid_b[:16]}..")
        except Exception as ex:
            log(f"spot CLOB Lock B pending {stl.get('settlement_id')} ({base_asset}): {str(ex)[:140]}")
    return done


def main() -> None:
    from graph import covenant as C

    pid_file = net.RUN / "pids" / "swap_keeper.pid"
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(f"{os.getpid()}\n")

    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))

    sec = load_desk_key()
    pub = C.key.compute_xonly_pubkey(sec)[0].hex()
    ex_url = f"http://127.0.0.1:{os.environ.get('QWEN_WEB_PORT') or 8080}"
    log(f"started desk_pub={pub[:16]}.. watching mainnet AMM HTLC + Spot CLOB settlements")

    while not stop[0]:
        try:
            process_once(sec, pub)
            process_spot_clob_settlements(ex_url)
        except Exception as ex:
            log(f"loop err: {type(ex).__name__}: {str(ex)[:160]}")
        for _ in range(10):
            if stop[0]:
                break
            time.sleep(1.0)

    pid_file.unlink(missing_ok=True)
    log("stopped cleanly")


if __name__ == "__main__":
    main()
