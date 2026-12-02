#!/usr/bin/env python3
"""Standalone Hashfun (`/fun`) low-CPU dual-miner supervised by QwencoinFamilyFleet (Service #5).

Runs alongside `idle_rocm_miner.py` (Qwencoin L1 on ROCm GPU) with ZERO GPU contention:
  - Uses low-CPU `sha256d` `StratumMiner(duty=0.12)` over localhost `StratumServer` + `LaunchSource`
    + `Settler` (paying Qwen-curve obligations from `qwencoind`'s `fun` wallet).
  - Auto-follows active ungraduated launches from `https://aichat.fyi/fun/api/board`
    (default `FUN_MAX_COINS=3`), always prioritizing pending `local-goose-fleet/runtime/fun-orders.json`
    orders and `LANT`.
  - Only mines while the `fun` wallet trusted balance covers `>= 2 * block_cost` qwen-sats.
  - Single-instance `msvcrt` lock (`runtime/fun-dual-miner.lock`), respects `local-goose-fleet/runtime/STOP`
    and `local-goose-fleet/runtime/NO-FUN-MINER`, NEVER touches `iq4-farm` control files or secrets,
    and atomically writes `fun-miner-status.json`.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import msvcrt
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
RUNTIME_DIR = HERE / "runtime"
STOP_FILE = RUNTIME_DIR / "STOP"
NO_FUN_MINER_FILE = RUNTIME_DIR / "NO-FUN-MINER"
LOCK_FILE = RUNTIME_DIR / "fun-dual-miner.lock"
ORDERS_PATH = RUNTIME_DIR / "fun-orders.json"
STATUS_PATH = HERE / "fun-miner-status.json"

CHAIN_BIN_DIR = Path(
    os.environ.get(
        "QWENCOIN_BIN_DIR",
        r"C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\stage\backends\windows-x64-webgpu\bin",
    )
)
HASHFUND_EXE = CHAIN_BIN_DIR / "hashfund.exe"
HASHFUN_CLI_EXE = CHAIN_BIN_DIR / "hashfun-cli.exe"
IQ4_FARM_DIR = Path(os.environ.get("QWENCOIN_IQ4_FARM_DIR", r"C:\Users\User\qwork-gpu-farm\iq4-farm"))
FUN_DIR = Path(os.environ.get("QWENCOIN_FUN_DIR", str(IQ4_FARM_DIR / "runtime" / "fun")))
QWEN_DIR = Path(os.environ.get("QWENCOIN_DATADIR", str(IQ4_FARM_DIR / "runtime" / "qwencoin")))
QWORK_BIN = Path(
    os.environ.get(
        "QWENCOIN_QWORK_BIN",
        r"C:\Users\User\Downloads\Inkling-Q8-HF\backends\windows-x64-webgpu\model\qwork.bin",
    )
)
HASHFUN_SRC_DIR = Path(
    os.environ.get(
        "QWENCOIN_HASHFUN_SRC",
        r"C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\src\hashfun",
    )
)
QWEN_RPC_PORT = int(os.environ.get("QWENCOIN_RPC_PORT", "8732"))
FUN_SITE_URL = os.environ.get("QWENCOIN_FUN_SITE", "https://aichat.fyi/fun").rstrip("/")
FUN_MAX_COINS = max(1, int(os.environ.get("FUN_MAX_COINS", "3")))
MINER_DUTY = min(0.5, max(0.02, float(os.environ.get("FUN_MINER_DUTY", "0.12"))))
ROTATION_SLICE_S = max(10.0, float(os.environ.get("FUN_ROTATION_SLICE_S", "45.0")))
DEFAULT_PRIORITY_TICKERS: tuple[str, ...] = ("LANT",)
DEFAULT_MIN_BLOCK_COST_SATS = 10_000
COIN = 100_000_000
TICKER_RE = re.compile(r"^[A-Z0-9]{2,10}$")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Cleanly add iq4-farm (`fun_win`) and `hashfun` source package to sys.path when present
if IQ4_FARM_DIR.is_dir() and str(IQ4_FARM_DIR) not in sys.path:
    sys.path.insert(0, str(IQ4_FARM_DIR))
if HASHFUN_SRC_DIR.is_dir() and str(HASHFUN_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(HASHFUN_SRC_DIR))

try:
    import fun_win as _fun_win  # type: ignore[import-not-found]
except Exception:
    _fun_win = None

try:
    from hashfun import descriptor as _hf_descriptor  # type: ignore[import-not-found]
    from hashfun.miner import StratumMiner as _HfStratumMiner  # type: ignore[import-not-found]
    from hashfun.rpc import RPC as _HfRPC  # type: ignore[import-not-found]
    from hashfun.settler import Settler as _HfSettler  # type: ignore[import-not-found]
    from hashfun.stratum import LaunchSource as _HfLaunchSource, StratumServer as _HfStratumServer  # type: ignore[import-not-found]
    _HASHFUN_PKG_READY = True
except Exception:
    _hf_descriptor = None
    _HfStratumMiner = None
    _HfRPC = None
    _HfSettler = None
    _HfLaunchSource = None
    _HfStratumServer = None
    _HASHFUN_PKG_READY = False


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _atomic_write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2)
    tmp = path.with_name(f"{path.stem}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            path.write_text(text, encoding="utf-8")
        except OSError:
            pass


def write_fun_miner_status(status: dict[str, Any], path: Path = STATUS_PATH) -> None:
    payload = dict(status)
    payload["updated_utc"] = utc_now()
    _atomic_write_json(path, payload)


# ---------------------------------------------------------------------------
# Pure Helpers: Orders, Ticker Selection, Affordability, Wallet RPC
# ---------------------------------------------------------------------------

def load_fun_orders(orders_path: Path = ORDERS_PATH) -> list[dict[str, Any]]:
    """Load pending/queued Hashfun mining orders from `runtime/fun-orders.json`."""
    if not orders_path.is_file():
        return []
    try:
        raw = json.loads(orders_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    items = raw.get("orders") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    out: list[dict[str, Any]] = []
    for it in items or []:
        if isinstance(it, str):
            tick = it.strip().upper().lstrip("$")
            if TICKER_RE.match(tick):
                out.append({"ticker": tick, "blocks": 1, "remaining": 1, "curve": "qwen", "address": ""})
        elif isinstance(it, dict):
            tick = str(it.get("ticker") or it.get("coin") or "").strip().upper().lstrip("$")
            if not TICKER_RE.match(tick):
                continue
            blocks = max(1, int(it.get("blocks") or 1))
            rem = int(it.get("remaining") if it.get("remaining") is not None else blocks)
            if rem <= 0:
                continue
            curve = str(it.get("curve") or "qwen").strip().lower()
            if curve not in ("qwen", "btc"):
                curve = "qwen"
            out.append({
                "ticker": tick,
                "blocks": blocks,
                "remaining": rem,
                "curve": curve,
                "address": str(it.get("address") or "").strip(),
                "created_utc": str(it.get("created_utc") or ""),
            })
    return out


def save_fun_orders(orders: list[dict[str, Any]], orders_path: Path = ORDERS_PATH) -> None:
    active = [o for o in orders if isinstance(o, dict) and int(o.get("remaining") or 0) > 0]
    _atomic_write_json(orders_path, {"updated_utc": utc_now(), "orders": active})


def queue_fun_order(
    ticker: str,
    blocks: int = 1,
    *,
    address: str = "",
    curve: str = "qwen",
    orders_path: Path = ORDERS_PATH,
) -> dict[str, Any]:
    """Append or top-up a Hashfun mining order in `local-goose-fleet/runtime/fun-orders.json`."""
    tick = (ticker or "").strip().upper().lstrip("$")
    if not TICKER_RE.match(tick) or tick in ("BTC", "QWEN"):
        raise ValueError(f"invalid Hashfun ticker: {ticker!r}")
    blk = max(1, min(20, int(blocks)))
    curv = (curve or "qwen").strip().lower()
    if curv not in ("qwen", "btc"):
        curv = "qwen"
    orders = load_fun_orders(orders_path)
    entry = {
        "ticker": tick,
        "blocks": blk,
        "remaining": blk,
        "curve": curv,
        "address": (address or "").strip(),
        "created_utc": utc_now(),
    }
    merged = False
    for existing in orders:
        if existing["ticker"] == tick and existing.get("address", "") == entry["address"] and existing.get("curve", "qwen") == curv:
            existing["blocks"] = int(existing["blocks"]) + blk
            existing["remaining"] = int(existing["remaining"]) + blk
            entry = existing
            merged = True
            break
    if not merged:
        orders.append(entry)
    save_fun_orders(orders, orders_path)
    return entry


def decrement_fun_order(
    ticker: str,
    blocks_done: int = 1,
    *,
    orders_path: Path = ORDERS_PATH,
) -> list[dict[str, Any]]:
    tick = (ticker or "").strip().upper().lstrip("$")
    done = max(0, int(blocks_done))
    orders = load_fun_orders(orders_path)
    if done <= 0 or not orders:
        return orders
    rem_to_sub = done
    for o in orders:
        if o["ticker"] != tick or rem_to_sub <= 0:
            continue
        take = min(int(o["remaining"]), rem_to_sub)
        o["remaining"] = int(o["remaining"]) - take
        rem_to_sub -= take
    active = [o for o in orders if int(o.get("remaining") or 0) > 0]
    save_fun_orders(active, orders_path)
    return active


def select_target_tickers(
    board: list[dict[str, Any]],
    orders: list[dict[str, Any]] | None = None,
    *,
    max_coins: int = FUN_MAX_COINS,
    priority_tickers: tuple[str, ...] = DEFAULT_PRIORITY_TICKERS,
) -> list[str]:
    """Select active ungraduated Hashfun launches to follow & dual-mine.

    Priority order:
      1. Explicit pending orders in `fun-orders.json` (that are not marked graduated on the board)
      2. Priority tickers (`LANT` by default) if ungraduated on the board
      3. Remaining active ungraduated board coins (sorted by height descending) up to `max_coins`.
    """
    grad_map: dict[str, bool] = {}
    active_board: list[dict[str, Any]] = []
    for row in board or []:
        if not isinstance(row, dict):
            continue
        tick = str(row.get("ticker") or "").strip().upper().lstrip("$")
        if not TICKER_RE.match(tick):
            continue
        is_grad = bool(row.get("graduated"))
        grad_map[tick] = is_grad
        if not is_grad:
            active_board.append(row)

    chosen: list[str] = []
    seen: set[str] = set()

    def _add(t: str) -> None:
        if t and t not in seen:
            seen.add(t)
            chosen.append(t)

    # 1. Pending explicit orders first (skip only if board explicitly says graduated=True)
    for o in orders or []:
        if not isinstance(o, dict) or int(o.get("remaining") or 0) <= 0:
            continue
        tick = str(o.get("ticker") or "").strip().upper().lstrip("$")
        if TICKER_RE.match(tick) and grad_map.get(tick) is not True:
            _add(tick)

    # 2. Priority tickers (e.g. LANT) whenever active & ungraduated on board
    for pt in priority_tickers:
        tick = pt.strip().upper().lstrip("$")
        if tick in grad_map and grad_map[tick] is False:
            _add(tick)

    # 3. Fill up to max_coins from remaining active ungraduated board coins (most active first)
    cap = max(int(max_coins), len(chosen))
    active_board.sort(key=lambda r: (int(r.get("height") or 0), str(r.get("ticker") or "")), reverse=True)
    for row in active_board:
        if len(chosen) >= cap:
            break
        tick = str(row.get("ticker") or "").strip().upper().lstrip("$")
        _add(tick)

    return chosen


def extract_qwen_block_cost_sats(
    coin_info: dict[str, Any] | None,
    *,
    default_sats: int = DEFAULT_MIN_BLOCK_COST_SATS,
) -> int:
    """Extract the Qwen-curve block obligation (in qwen-sats) from `getlaunchinfo` or `/fun/api/coin/<T>`."""
    if not isinstance(coin_info, dict):
        return int(default_sats)
    curves = coin_info.get("curves")
    if isinstance(curves, dict):
        q = curves.get("qwen")
        if isinstance(q, dict):
            nxt = q.get("next")
            if isinstance(nxt, dict) and nxt.get("owed") is not None:
                try:
                    val = int(nxt["owed"])
                    if val > 0:
                        return val
                except (TypeError, ValueError):
                    pass
            for k in ("next_owed", "owed_per_block", "block_cost_sats", "block_cost"):
                if q.get(k) is not None:
                    try:
                        val = int(q[k])
                        if val > 0:
                            return val
                    except (TypeError, ValueError):
                        pass
    lcurves = coin_info.get("launchcurves")
    if isinstance(lcurves, dict) and isinstance(lcurves.get("qwen"), dict):
        for k in ("owed", "next_owed", "block_cost"):
            if lcurves["qwen"].get(k) is not None:
                try:
                    val = int(lcurves["qwen"][k])
                    if val > 0:
                        return val
                except (TypeError, ValueError):
                    pass
    for k in ("qwen_block_cost_sats", "qwen_block_cost", "block_cost_sats", "block_cost"):
        if coin_info.get(k) is not None:
            try:
                val = int(coin_info[k])
                if val > 0:
                    return val
            except (TypeError, ValueError):
                pass
    return int(default_sats)


def can_afford_mining(fun_wallet_sats: int, block_cost_sats: int) -> bool:
    """True only when `fun` wallet trusted balance covers `>= 2 * block_cost`."""
    try:
        bal = int(fun_wallet_sats)
        cost = max(1, int(block_cost_sats))
        return bal >= (2 * cost)
    except (TypeError, ValueError):
        return False


def _qwen_http_rpc(
    method: str,
    params: list[Any] | None = None,
    *,
    datadir: Path = QWEN_DIR,
    rpcport: int = QWEN_RPC_PORT,
    wallet: str | None = None,
    timeout: float = 15.0,
) -> Any:
    cookie_path = Path(datadir) / ".cookie"
    if not cookie_path.is_file():
        raise RuntimeError(f"qwencoind cookie missing at {cookie_path}")
    cookie_val = cookie_path.read_text(encoding="utf-8").strip()
    auth_b64 = base64.b64encode(cookie_val.encode("utf-8")).decode("ascii")
    path = f"/wallet/{wallet}" if wallet else "/"
    url = f"http://127.0.0.1:{int(rpcport)}{path}"
    body = json.dumps(
        {"jsonrpc": "1.0", "id": "fun-dual-miner", "method": method, "params": list(params or [])},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Basic {auth_b64}", "Content-Type": "text/plain"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            obj = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as he:
        try:
            err_txt = he.read().decode("utf-8", "replace")
        finally:
            try:
                he.close()
            except Exception:
                pass
        try:
            err_obj = json.loads(err_txt)
            if isinstance(err_obj, dict) and err_obj.get("error"):
                e = err_obj["error"]
                raise RuntimeError(f"RPC {method} error {e.get('code')}: {str(e.get('message') or '')[:180]}") from None
        except ValueError:
            pass
        raise RuntimeError(f"RPC {method} HTTP {he.code}") from None
    if isinstance(obj, dict) and obj.get("error") is not None:
        e = obj["error"]
        raise RuntimeError(f"RPC {method} error: {str(e)[:180]}")
    return obj.get("result") if isinstance(obj, dict) else obj


def query_fun_wallet_sats(
    *,
    datadir: Path = QWEN_DIR,
    rpcport: int = QWEN_RPC_PORT,
    wallet: str = "fun",
    timeout: float = 12.0,
) -> int:
    """Return trusted balance (in qwen-sats) of `qwencoind`'s `fun` wallet via direct HTTP RPC."""
    try:
        wallets = _qwen_http_rpc("listwallets", [], datadir=datadir, rpcport=rpcport, timeout=timeout)
        if isinstance(wallets, list) and wallet not in wallets:
            try:
                _qwen_http_rpc("loadwallet", [wallet], datadir=datadir, rpcport=rpcport, timeout=30.0)
            except Exception:
                pass
        bals = _qwen_http_rpc("getbalances", [], datadir=datadir, rpcport=rpcport, wallet=wallet, timeout=timeout)
        if isinstance(bals, dict):
            mine = bals.get("mine")
            if isinstance(mine, dict) and mine.get("trusted") is not None:
                return int(round(float(mine["trusted"]) * COIN))
    except Exception:
        try:
            bal = _qwen_http_rpc("getbalance", [], datadir=datadir, rpcport=rpcport, wallet=wallet, timeout=timeout)
            return int(round(float(bal) * COIN))
        except Exception:
            return 0
    return 0


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _acquire_singleton_lock(lock_path: Path = LOCK_FILE) -> Any | None:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    try:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n")
        fh.flush()
        return fh
    except OSError:
        try:
            fh.close()
        except OSError:
            pass
        return None


def _ensure_child_payout_address(child_rpc: Any, wallet_name: str = "miner") -> str:
    """Ensure a wallet exists on the child `hashfund.exe` node and return a bech32 payout address."""
    try:
        loaded = child_rpc.listwallets()
    except Exception:
        loaded = []
    if wallet_name not in (loaded or []):
        try:
            wdir = [w.get("name") for w in (child_rpc.listwalletdir().get("wallets") or []) if isinstance(w, dict)]
        except Exception:
            wdir = []
        if wallet_name in wdir:
            try:
                child_rpc.loadwallet(wallet_name)
            except Exception:
                pass
        else:
            try:
                child_rpc.createwallet(wallet_name)
            except Exception:
                pass
    w = child_rpc.wallet(wallet_name)
    try:
        addrs = w.getaddressesbylabel("miner")
        if isinstance(addrs, dict) and addrs:
            return next(iter(addrs.keys()))
    except Exception:
        pass
    return str(w.getnewaddress("miner", "bech32"))


def send_fun_coins(
    ticker: str,
    address: str,
    sats: int,
    *,
    fun_dir: Path = FUN_DIR,
    bin_dir: Path = CHAIN_BIN_DIR,
    wallet_name: str = "miner",
) -> dict[str, Any]:
    """Send mined Hashfun launch coins via the local child `hashfund.exe` node (`-stdin` / JSON-RPC)."""
    tick = (ticker or "").strip().upper().lstrip("$")
    if not TICKER_RE.match(tick):
        raise ValueError(f"invalid ticker: {ticker!r}")
    dest = (address or "").strip()
    if not dest:
        raise ValueError("destination address cannot be empty")
    amt_sats = int(sats)
    if amt_sats <= 0:
        raise ValueError("sats must be > 0")
    book_path = Path(fun_dir) / "fun-book.json"
    rpc_port = 0
    if book_path.is_file():
        try:
            book = json.loads(book_path.read_text(encoding="utf-8"))
            meta = (book.get("followed") or {}).get(tick)
            if isinstance(meta, dict):
                rpc_port = int(meta.get("rpc_port") or 0)
        except Exception:
            pass
    child_dir = Path(fun_dir) / "chains" / tick
    if rpc_port <= 0 or not child_dir.is_dir():
        raise RuntimeError(f"child hashfund node for {tick} is not followed/running locally")
    amt_coins = f"{amt_sats / COIN:.8f}"
    cookie_file = child_dir / ".cookie"
    if cookie_file.is_file():
        txid = _qwen_http_rpc(
            "sendtoaddress",
            [dest, float(amt_coins)],
            datadir=child_dir,
            rpcport=rpc_port,
            wallet=wallet_name,
            timeout=30.0,
        )
        return {"ok": True, "ticker": tick, "address": dest, "sats": amt_sats, "txid": str(txid)}
    cli_exe = Path(bin_dir) / "hashfun-cli.exe"
    if not cli_exe.is_file():
        raise RuntimeError(f"hashfun-cli.exe not found at {cli_exe}")
    cmd = [
        str(cli_exe),
        f"-datadir={child_dir}",
        f"-rpcport={rpc_port}",
        f"-rpcwallet={wallet_name}",
        "-stdin",
        "sendtoaddress",
    ]
    r = subprocess.run(
        cmd,
        input=f"{dest}\n{amt_coins}\n",
        capture_output=True,
        text=True,
        timeout=30.0,
        creationflags=_CREATE_NO_WINDOW,
    )
    if r.returncode != 0:
        raise RuntimeError(f"hashfun-cli sendtoaddress failed: {(r.stderr or r.stdout).strip()[:200]}")
    return {"ok": True, "ticker": tick, "address": dest, "sats": amt_sats, "txid": r.stdout.strip()}


async def _mine_launch_slice(
    *,
    ticker: str,
    desc_path: Path,
    child_dir: Path,
    child_rpc_port: int,
    qwen_dir: Path,
    qwen_rpc_port: int,
    duty: float,
    duration_s: float,
    max_shares: int | None,
    payout_override: str,
    stop_event: threading.Event,
) -> dict[str, Any]:
    """Run one bounded CPU `StratumMiner` slice against an ephemeral localhost `StratumServer`."""
    if not _HASHFUN_PKG_READY:
        raise RuntimeError("hashfun python package unavailable")
    assert _hf_descriptor is not None and _HfRPC is not None and _HfSettler is not None
    assert _HfLaunchSource is not None and _HfStratumServer is not None and _HfStratumMiner is not None

    cookie_child = child_dir / ".cookie"
    cookie_qwen = qwen_dir / ".cookie"
    if not cookie_child.is_file():
        raise RuntimeError(f"{ticker} child .cookie not ready yet")
    if not cookie_qwen.is_file():
        raise RuntimeError(f"qwencoind .cookie not ready at {cookie_qwen}")

    d = _hf_descriptor.Launch.from_json(desc_path.read_text(encoding="utf-8"))
    child_rpc = _HfRPC(f"http://127.0.0.1:{child_rpc_port}", cookie_file=str(cookie_child), timeout=30)
    qwen_rpc = _HfRPC(f"http://127.0.0.1:{qwen_rpc_port}", cookie_file=str(cookie_qwen), timeout=30).wallet("fun")

    payout_addr = payout_override.strip() if payout_override else await asyncio.to_thread(_ensure_child_payout_address, child_rpc)
    settler_path = str(child_dir / "settler.json")
    settler = _HfSettler(
        child_rpc,
        None,
        settler_path,
        qwen_wallet=qwen_rpc,
        pay_depth=6,
    )
    src = _HfLaunchSource(
        child_rpc,
        d.hrp,
        d.ticker,
        default_payout=payout_addr,
        settler=settler,
        yield_hrp="bc",
        curve="qwen",
    )
    port = _free_local_port()
    srv = _HfStratumServer(src, "127.0.0.1", port, difficulty=0.0005)
    srv_task = asyncio.create_task(srv.serve())
    t_wait = time.monotonic()
    while not srv.listening and not srv_task.done():
        if stop_event.is_set() or (time.monotonic() - t_wait > 20.0):
            break
        await asyncio.sleep(0.1)
    if srv_task.done():
        srv_task.result()
    if not srv.listening:
        srv_task.cancel()
        raise RuntimeError(f"{ticker} stratum server did not listen within 20s")

    miner = _HfStratumMiner("127.0.0.1", port, f"{payout_addr}/qwen", batch=10000, max_shares=max_shares, duty=duty)
    miner_task = asyncio.create_task(miner.run(duration=duration_s))
    try:
        while not miner_task.done():
            if stop_event.is_set():
                miner_task.cancel()
                break
            await asyncio.sleep(0.25)
        try:
            res = await miner_task
        except asyncio.CancelledError:
            res = {"accepted": miner.accepted, "rejected": miner.rejected, "hashes": miner.hashes}
    finally:
        srv_task.cancel()
        try:
            await srv_task
        except (asyncio.CancelledError, Exception):
            pass
    blocks_found = len(getattr(src, "blocks_found", []) or [])
    return {
        "ticker": ticker,
        "payout": payout_addr,
        "blocks_found": blocks_found,
        "shares_accepted": int(res.get("accepted") or 0),
        "hashes": int(res.get("hashes") or 0),
    }


def run_fun_dual_miner(
    *,
    bin_dir: Path = CHAIN_BIN_DIR,
    qwen_dir: Path = QWEN_DIR,
    qwork_bin: Path = QWORK_BIN,
    fun_dir: Path = FUN_DIR,
    rpc_port: int = QWEN_RPC_PORT,
    site_url: str = FUN_SITE_URL,
    max_coins: int = FUN_MAX_COINS,
    duty: float = MINER_DUTY,
    slice_s: float = ROTATION_SLICE_S,
    orders_path: Path = ORDERS_PATH,
    status_path: Path = STATUS_PATH,
    stop_file: Path = STOP_FILE,
    no_fun_miner_file: Path = NO_FUN_MINER_FILE,
    stop_event: threading.Event | None = None,
) -> int:
    ev = stop_event or threading.Event()
    status: dict[str, Any] = {
        "running": False,
        "status": "starting",
        "active_ticker": "",
        "followed": [],
        "orders": [],
        "fun_wallet_sats": 0,
        "blocks_mined": 0,
        "children": {},
        "duty": round(float(duty), 3),
        "pid": os.getpid(),
        "last_error": "",
    }
    write_fun_miner_status(status, status_path)

    if not (Path(bin_dir) / "hashfund.exe").is_file():
        status["status"] = "missing_hashfund_binary"
        status["last_error"] = f"hashfund.exe not found in {bin_dir}"
        write_fun_miner_status(status, status_path)
        print(f"[fun-dual-miner] {status['last_error']}", flush=True)
        return 0

    if _fun_win is None:
        status["status"] = "missing_fun_win"
        status["last_error"] = "fun_win module unavailable"
        write_fun_miner_status(status, status_path)
        print(f"[fun-dual-miner] {status['last_error']}", flush=True)
        return 0

    mgr = _fun_win.FunManager(
        bin_dir=bin_dir,
        qwen_dir=qwen_dir,
        qwork_bin=qwork_bin,
        fun_dir=fun_dir,
        rpc_port=rpc_port,
        site_url=site_url,
    )
    rot_idx = 0
    last_board_sync = 0.0
    board_cache: list[dict[str, Any]] = []

    try:
        while not ev.is_set():
            if stop_file.is_file() or no_fun_miner_file.is_file():
                lbl = "no_fun_miner" if no_fun_miner_file.is_file() else "stopped"
                status["running"] = False
                status["status"] = lbl
                status["active_ticker"] = ""
                write_fun_miner_status(status, status_path)
                print(f"[fun-dual-miner] stopping ({lbl})", flush=True)
                break

            try:
                orders = load_fun_orders(orders_path)
                status["orders"] = orders
                now_m = time.monotonic()
                if not board_cache or (now_m - last_board_sync) >= 60.0:
                    fresh = mgr.get_board()
                    if fresh:
                        board_cache = fresh
                    last_board_sync = now_m

                targets = select_target_tickers(board_cache, orders, max_coins=max_coins)
                # Ensure hashfund.exe child nodes are up for every target ticker
                for tick in targets:
                    if ev.is_set() or stop_file.is_file() or no_fun_miner_file.is_file():
                        break
                    proc = mgr._procs.get(tick)
                    if proc is None or proc.poll() is not None:
                        try:
                            mgr.follow_coin(tick)
                        except Exception as fe:
                            print(f"[fun-dual-miner] follow {tick} note: {str(fe)[:160]}", flush=True)

                mgr_st = mgr.status()
                children = mgr_st.get("children") or {}
                live_followed = [t for t in targets if isinstance(children.get(t), dict) and children[t].get("running")]
                status["followed"] = live_followed
                status["children"] = children

                fun_sats = query_fun_wallet_sats(datadir=qwen_dir, rpcport=rpc_port, wallet="fun")
                status["fun_wallet_sats"] = fun_sats

                if not live_followed:
                    status["running"] = False
                    status["status"] = "waiting_children"
                    status["active_ticker"] = ""
                    write_fun_miner_status(status, status_path)
                    ev.wait(10.0)
                    continue

                # Prioritize pending orders first, otherwise rotate evenly across followed launches
                ordered_live = [o["ticker"] for o in orders if o["ticker"] in live_followed]
                if ordered_live:
                    tick = ordered_live[0]
                    cur_order = next((o for o in orders if o["ticker"] == tick), None)
                else:
                    tick = live_followed[rot_idx % len(live_followed)]
                    rot_idx += 1
                    cur_order = None

                rpc_p = int(children[tick].get("rpc_port") or 0)
                child_dir = Path(fun_dir) / "chains" / tick
                desc_path = Path(fun_dir) / "descriptors" / f"{tick}.launch.json"

                # Inspect child launch info for graduation & Qwen-curve block cost
                coin_info: dict[str, Any] | None = None
                try:
                    if (child_dir / ".cookie").is_file():
                        coin_info = _qwen_http_rpc("getlaunchinfo", [], datadir=child_dir, rpcport=rpc_p, timeout=10.0)
                except Exception:
                    coin_info = next((r for r in board_cache if str(r.get("ticker", "")).upper() == tick), None)

                if isinstance(coin_info, dict) and coin_info.get("graduated"):
                    status["active_ticker"] = ""
                    ev.wait(2.0)
                    continue

                block_cost = extract_qwen_block_cost_sats(coin_info)
                if not can_afford_mining(fun_sats, block_cost):
                    status["running"] = False
                    status["status"] = "waiting_fun_balance"
                    status["active_ticker"] = tick
                    status["last_error"] = f"fun_wallet_sats={fun_sats} < 2*block_cost ({2 * block_cost}) for {tick}"
                    write_fun_miner_status(status, status_path)
                    ev.wait(15.0)
                    continue

                if not _HASHFUN_PKG_READY or not desc_path.is_file() or not (child_dir / ".cookie").is_file():
                    status["running"] = False
                    status["status"] = "waiting_child_sync"
                    status["active_ticker"] = tick
                    write_fun_miner_status(status, status_path)
                    ev.wait(5.0)
                    continue

                status["running"] = True
                status["status"] = "mining"
                status["active_ticker"] = tick
                status["last_error"] = ""
                write_fun_miner_status(status, status_path)

                max_sh = int(cur_order["remaining"]) if cur_order else None
                payout_ov = str(cur_order.get("address") or "") if cur_order else ""
                res = asyncio.run(
                    _mine_launch_slice(
                        ticker=tick,
                        desc_path=desc_path,
                        child_dir=child_dir,
                        child_rpc_port=rpc_p,
                        qwen_dir=qwen_dir,
                        qwen_rpc_port=rpc_port,
                        duty=duty,
                        duration_s=slice_s,
                        max_shares=max_sh,
                        payout_override=payout_ov,
                        stop_event=ev,
                    )
                )
                blks = int(res.get("blocks_found") or 0)
                if blks > 0:
                    status["blocks_mined"] = int(status["blocks_mined"]) + blks
                    if cur_order is not None:
                        status["orders"] = decrement_fun_order(tick, blks, orders_path=orders_path)
                    print(
                        f"[fun-dual-miner] MINED {blks} block(s) on {tick} "
                        f"(total={status['blocks_mined']}, hashes={res.get('hashes', 0):,})",
                        flush=True,
                    )
                write_fun_miner_status(status, status_path)
            except Exception as e:
                status["running"] = False
                status["status"] = f"error: {str(e)[:80]}"
                status["last_error"] = str(e)[:200]
                write_fun_miner_status(status, status_path)
                print(f"[fun-dual-miner] loop note: {str(e)[:200]}", flush=True)
                ev.wait(10.0)
    finally:
        try:
            mgr.stop_all()
        except Exception:
            pass
        if status.get("status") not in ("stopped", "no_fun_miner"):
            status["running"] = False
            status["status"] = "stopped"
            status["active_ticker"] = ""
            write_fun_miner_status(status, status_path)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--max-coins", type=int, default=FUN_MAX_COINS)
    ap.add_argument("--duty", type=float, default=MINER_DUTY)
    ap.add_argument("--slice-s", type=float, default=ROTATION_SLICE_S)
    args = ap.parse_args()

    lock_fh = _acquire_singleton_lock(LOCK_FILE)
    if lock_fh is None:
        print("[fun-dual-miner] another fun_dual_miner.py instance holds the lock; exiting.", flush=True)
        return 0

    stop_ev = threading.Event()

    def _on_sig(signum: int, _frame: Any) -> None:
        print(f"[fun-dual-miner] signal {signum}: shutting down cleanly...", flush=True)
        stop_ev.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_sig)
        except Exception:
            pass

    try:
        return run_fun_dual_miner(
            max_coins=args.max_coins,
            duty=args.duty,
            slice_s=args.slice_s,
            stop_event=stop_ev,
        )
    finally:
        try:
            lock_fh.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
