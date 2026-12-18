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
import copy
import hashlib
import json
import msvcrt
import os
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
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
QWEN_FUN_RPC_TIMEOUT_S = max(30.0, float(os.environ.get("FUN_QWEN_RPC_TIMEOUT_S", "120.0")))
STRATUM_LISTEN_TIMEOUT_S = max(30.0, float(os.environ.get("FUN_STRATUM_LISTEN_TIMEOUT_S", "120.0")))
CONFIRMED_TX_CACHE_TTL_S = max(10.0, float(os.environ.get("FUN_CONFIRMED_TX_CACHE_TTL_S", "60.0")))
FUN_BALANCE_CACHE_TTL_S = max(15.0, float(os.environ.get("FUN_BALANCE_CACHE_TTL_S", "60.0")))
RPC_CACHE_MAX_ENTRIES = 512

_QWEN_FUN_WALLET_LOCK = threading.Lock()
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


def find_child_cookie(child_dir: Path) -> Path | None:
    """Locate `hashfund.exe`'s `.cookie` inside `child_dir` (handles `launch_<ticker>_<id8>/.cookie`)."""
    base = Path(child_dir)
    if not base.is_dir():
        return None
    direct = base / ".cookie"
    if direct.is_file():
        return direct
    for pattern in ("launch_*/.cookie", "*/.cookie"):
        hits = [p for p in base.glob(pattern) if p.is_file()]
        if hits:
            hits.sort(key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
            return hits[0]
    return None


def is_child_synced(
    *,
    peers: int,
    blocks: int,
    headers: int,
    board_height: int = 0,
) -> bool:
    """True ONLY when a launch child has >=1 peer, caught up to headers, and reached `board_height`."""
    try:
        p = int(peers)
        b = int(blocks)
        h = int(headers)
        bh = max(0, int(board_height))
    except (TypeError, ValueError):
        return False
    if p < 1:
        return False
    if h > b + 1:
        return False
    if bh > 0 and b < bh:
        return False
    return True


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC-6455 WebSocket <-> TCP P2P Relay (Cloudflare-safe P2P)
# ---------------------------------------------------------------------------

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_MAX = 1 << 20
WS_CHUNK = 16384
WS_PING_INTERVAL_S = 15.0


def ws_relay_url(site_url: str, ticker: str) -> str:
    """Map Hashfun HTTP(S) site URL + ticker to WebSocket P2P bridge (`wss://.../p2p/<TICKER>`)."""
    base = (site_url or FUN_SITE_URL).strip().rstrip("/")
    tick = (ticker or "").strip().upper().lstrip("$")
    if "://" in base:
        scheme, rest = base.split("://", 1)
        ws_scheme = "wss" if scheme.lower() == "https" else "ws"
        return f"{ws_scheme}://{rest}/p2p/{tick}"
    return f"wss://{base}/p2p/{tick}"


def _ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


def _ws_send(
    sock: socket.socket,
    opcode: int,
    payload: bytes = b"",
    mask: bool = False,
    lock: threading.Lock | None = None,
) -> None:
    n = len(payload)
    if n < 126:
        length_hdr = bytes([(0x80 if mask else 0) | n])
    elif n < 65536:
        length_hdr = bytes([(0x80 if mask else 0) | 126]) + struct.pack(">H", n)
    else:
        length_hdr = bytes([(0x80 if mask else 0) | 127]) + struct.pack(">Q", n)
    head = bytes([0x80 | opcode]) + length_hdr
    if mask:
        key = os.urandom(4)
        if n:
            mask_rep = (key * (n // 4 + 1))[:n]
            payload = (int.from_bytes(payload, "big") ^ int.from_bytes(mask_rep, "big")).to_bytes(n, "big")
        head += key
    if lock is not None:
        with lock:
            sock.sendall(head + payload)
    else:
        sock.sendall(head + payload)


def _ws_exactly(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        got = sock.recv(n - len(buf))
        if not got:
            raise EOFError("websocket EOF")
        buf += got
    return buf


def _ws_recv(sock: socket.socket) -> tuple[int, bytes, bool]:
    b0, b1 = _ws_exactly(sock, 2)
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", _ws_exactly(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", _ws_exactly(sock, 8))[0]
    if n > WS_MAX:
        raise ValueError(f"websocket frame too large ({n} > {WS_MAX})")
    key = _ws_exactly(sock, 4) if (b1 & 0x80) else None
    data = _ws_exactly(sock, n) if n else b""
    if key and n:
        mask_rep = (key * (n // 4 + 1))[:n]
        data = (int.from_bytes(data, "big") ^ int.from_bytes(mask_rep, "big")).to_bytes(n, "big")
    return b0 & 0x0F, data, bool(b0 & 0x80)


def _ws_dial(url: str, timeout: float = 20.0) -> socket.socket:
    u = urllib.parse.urlsplit(url)
    tls = u.scheme.lower() == "wss"
    host_name = u.hostname or "127.0.0.1"
    port = u.port or (443 if tls else 80)
    s: socket.socket = socket.create_connection((host_name, port), timeout=timeout)
    try:
        if tls:
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host_name)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = host_name + (f":{u.port}" if u.port else "")
        req_path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        req = (
            f"GET {req_path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "User-Agent: qwencoin-fleet-fun-relay/1.0\r\n\r\n"
        ).encode("ascii")
        s.sendall(req)
        head = b""
        while b"\r\n\r\n" not in head:
            got = s.recv(1)
            if not got or len(head) > 8192:
                raise RuntimeError("websocket site closed before handshake")
            head += got
        lines = head.decode("latin-1").split("\r\n")
        hdrs = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        if " 101" not in lines[0] or hdrs.get("sec-websocket-accept") != _ws_accept(key):
            raise RuntimeError(f"websocket handshake rejected ({lines[0][:80]})")
        s.settimeout(None)
        return s
    except Exception:
        try:
            s.close()
        except OSError:
            pass
        raise


def _ws_carry(
    ws: socket.socket,
    tcp: socket.socket,
    client: bool = True,
    idle: float = 900.0,
    first: bytes = b"",
) -> tuple[int, int]:
    """Bidirectionally bridge raw Bitcoin P2P bytes between WebSocket (`ws`) and local TCP (`tcp`)."""
    lock = threading.Lock()
    done = threading.Event()
    moved = [time.time()]
    count = [0, 0]
    for s in (ws, tcp):
        try:
            s.settimeout(idle)
        except OSError:
            pass

    def _down() -> None:
        try:
            if first:
                _ws_send(ws, 2, first, client, lock)
            while not done.is_set():
                r, _, _ = select.select([tcp], [], [], WS_PING_INTERVAL_S)
                if not r:
                    if client:
                        _ws_send(ws, 9, b"", True, lock)
                    continue
                piece = tcp.recv(WS_CHUNK)
                if not piece:
                    break
                _ws_send(ws, 2, piece, client, lock)
                count[1] += len(piece)
                moved[0] = time.time()
        except (OSError, ValueError):
            pass
        try:
            _ws_send(ws, 8, struct.pack(">H", 1000), client, lock)
        except OSError:
            pass
        done.set()

    th = threading.Thread(target=_down, daemon=True)
    th.start()
    try:
        while True:
            r, _, _ = select.select([ws], [], [], 5.0)
            if done.is_set() and not r:
                break
            if not r:
                if time.time() - moved[0] > idle:
                    break
                continue
            op, data, _fin = _ws_recv(ws)
            if op == 8:
                try:
                    tcp.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                th.join(5.0)
                break
            if op == 9:
                _ws_send(ws, 10, data, client, lock)
            elif op in (0, 2):
                tcp.sendall(data)
                count[0] += len(data)
                moved[0] = time.time()
            elif op == 1:
                break
    except (OSError, EOFError, ValueError):
        pass
    done.set()
    for s in (tcp, ws):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            s.close()
        except OSError:
            pass
    th.join(2.0)
    return count[0], count[1]


class _WsP2PRelay:
    """Lightweight localhost TCP listener bridging `hashfund.exe` P2P over `wss://.../p2p/<TICKER>`."""

    def __init__(self, ticker: str, site_url: str, *, idle_s: float | None = None) -> None:
        self.ticker = ticker.strip().upper().lstrip("$")
        self.site_url = site_url.rstrip("/")
        self.url = ws_relay_url(self.site_url, self.ticker)
        self.idle_s = float(idle_s if idle_s is not None else (os.environ.get("FUN_RELAY_IDLE") or 900.0))
        self.port: int = 0
        self._stop = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        if self._thread is not None and self._thread.is_alive() and self.port > 0:
            return self.port
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(1.5)
        self._srv = srv
        self.port = int(srv.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name=f"ws-p2p-{self.ticker}", daemon=True)
        self._thread.start()
        return self.port

    def is_alive(self) -> bool:
        return (not self._stop.is_set()) and self._thread is not None and self._thread.is_alive() and self.port > 0

    def _serve(self) -> None:
        srv = self._srv
        if srv is None:
            return

        def _bridge(conn: socket.socket) -> None:
            try:
                ws = _ws_dial(self.url, timeout=20.0)
            except Exception as e:
                print(f"[fun-dual-miner] ws-relay {self.ticker} dial error: {str(e)[:120]}", flush=True)
                try:
                    conn.close()
                except OSError:
                    pass
                return
            _ws_carry(ws, conn, True, self.idle_s)

        try:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_bridge, args=(conn,), daemon=True).start()
        finally:
            try:
                srv.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None


def ensure_relay_peer(
    child_dir: Path,
    rpc_port: int,
    relay_port: int,
    *,
    cookie_path: Path | None = None,
    registered_relays: set[tuple[str, int]] | None = None,
    ticker: str = "",
) -> dict[str, Any]:
    """Register `127.0.0.1:<relay_port>` as a persistent `addnode` peer (once per `(ticker, relay_port)`)
    AND trigger an immediate `onetry` dial so `hashfund.exe`'s native `addcon` thread auto-redials
    immediately if Cloudflare ever drops an upstream WebSocket mid-slice.
    """
    rp = int(rpc_port or 0)
    lp = int(relay_port or 0)
    cpath = Path(cookie_path) if cookie_path is not None else find_child_cookie(Path(child_dir))
    if cpath is None or rp <= 0 or lp <= 0:
        return {"ok": False, "target": "", "added": False, "already_added": False, "onetry": False}

    target = f"127.0.0.1:{lp}"
    reg_key = (str(ticker or "").strip().upper(), lp)
    added = False
    already_added = False
    onetry = False

    if registered_relays is None or reg_key not in registered_relays:
        try:
            _qwen_http_rpc(
                "addnode",
                [target, "add"],
                datadir=cpath.parent,
                cookie_path=cpath,
                rpcport=rp,
                timeout=8.0,
            )
            added = True
            if registered_relays is not None:
                registered_relays.add(reg_key)
        except Exception as e:
            err_l = str(e).lower()
            if "-23" in err_l or "already added" in err_l:
                already_added = True
                if registered_relays is not None:
                    registered_relays.add(reg_key)

    try:
        _qwen_http_rpc(
            "addnode",
            [target, "onetry"],
            datadir=cpath.parent,
            cookie_path=cpath,
            rpcport=rp,
            timeout=8.0,
        )
        onetry = True
    except Exception:
        pass

    return {
        "ok": bool(added or already_added or onetry),
        "target": target,
        "added": added,
        "already_added": already_added,
        "onetry": onetry,
    }


def _qwen_http_rpc(
    method: str,
    params: list[Any] | None = None,
    *,
    datadir: Path = QWEN_DIR,
    rpcport: int = QWEN_RPC_PORT,
    wallet: str | None = None,
    timeout: float = 15.0,
    cookie_path: Path | None = None,
) -> Any:
    cpath = Path(cookie_path) if cookie_path is not None else (Path(datadir) / ".cookie")
    if not cpath.is_file():
        raise RuntimeError(f"RPC cookie missing at {cpath}")
    cookie_val = cpath.read_text(encoding="utf-8").strip()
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


class _LockedRPCProxy:
    """Thread-safe proxy around a `hashfun.rpc.RPC` object serializing all calls under one lock,
    with bounded confirmed-read LRU caching for `getblock`, `getblockheader`, and `gettransaction`.

    Prevents concurrent `qwencoind` `fun` wallet RPC pileups (`fundrawtransaction`,
    `signrawtransactionwithwallet`, `getbalances`, etc.) and eliminates repeated `cs_wallet` /
    block-read storms during `Settler.proof_outputs()` sweeps.
    """

    def __init__(
        self,
        rpc: Any,
        lock: threading.Lock | None = None,
        *,
        confirmed_tx_ttl_s: float = CONFIRMED_TX_CACHE_TTL_S,
        max_entries: int = RPC_CACHE_MAX_ENTRIES,
        _shared_cache: dict[str, Any] | None = None,
    ) -> None:
        self._rpc = rpc
        self._lock = lock if lock is not None else _QWEN_FUN_WALLET_LOCK
        self._confirmed_tx_ttl_s = max(0.0, float(confirmed_tx_ttl_s))
        self._max_entries = max(1, int(max_entries))
        if _shared_cache is not None:
            self._cache_lock: threading.Lock = _shared_cache["cache_lock"]
            self._block_cache: OrderedDict[Any, Any] = _shared_cache["block_cache"]
            self._header_cache: OrderedDict[Any, Any] = _shared_cache["header_cache"]
            self._tx_cache: OrderedDict[Any, tuple[Any, float]] = _shared_cache["tx_cache"]
        else:
            self._cache_lock = threading.Lock()
            self._block_cache = OrderedDict()
            self._header_cache = OrderedDict()
            self._tx_cache = OrderedDict()

    def _lru_put(self, cache: OrderedDict[Any, Any], key: Any, value: Any) -> None:
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > self._max_entries:
            cache.popitem(last=False)

    def _cache_lookup(self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[bool, Any]:
        if method == "getblock" and len(args) >= 1 and not any(k != "verbosity" for k in kwargs):
            verbosity = args[1] if len(args) >= 2 else kwargs.get("verbosity", 1)
            verb_key = 1 if verbosity is True else (0 if verbosity is False else verbosity)
            if verb_key in (0, 1, 2):
                key = (str(args[0]), verb_key)
                with self._cache_lock:
                    if key in self._block_cache:
                        self._block_cache.move_to_end(key)
                        val = self._block_cache[key]
                        return True, (copy.deepcopy(val) if isinstance(val, dict) else val)
        elif method == "getblockheader" and len(args) >= 1 and not any(k != "verbose" for k in kwargs):
            verbose = bool(args[1]) if len(args) >= 2 else bool(kwargs.get("verbose", True))
            key = (str(args[0]), verbose)
            with self._cache_lock:
                if key in self._header_cache:
                    self._header_cache.move_to_end(key)
                    val = self._header_cache[key]
                    return True, (copy.deepcopy(val) if isinstance(val, dict) else val)
        elif method == "gettransaction" and len(args) >= 1 and self._confirmed_tx_ttl_s > 0:
            try:
                key = (getattr(self._rpc, "wallet_name", None), args, tuple(sorted(kwargs.items())))
                hash(key)
            except TypeError:
                return False, None
            now_m = time.monotonic()
            with self._cache_lock:
                entry = self._tx_cache.get(key)
                if entry is not None:
                    val, ts = entry
                    if (now_m - ts) < self._confirmed_tx_ttl_s:
                        self._tx_cache.move_to_end(key)
                        return True, copy.deepcopy(val)
                    self._tx_cache.pop(key, None)
        return False, None

    def _cache_store(self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any], res: Any) -> None:
        if method == "getblock" and len(args) >= 1 and not any(k != "verbosity" for k in kwargs):
            verbosity = args[1] if len(args) >= 2 else kwargs.get("verbosity", 1)
            verb_key = 1 if verbosity is True else (0 if verbosity is False else verbosity)
            key = (str(args[0]), verb_key)
            if verb_key == 0 and isinstance(res, str) and res:
                with self._cache_lock:
                    self._lru_put(self._block_cache, key, res)
            elif verb_key in (1, 2) and isinstance(res, dict) and int(res.get("confirmations") or 0) >= 6:
                with self._cache_lock:
                    self._lru_put(self._block_cache, key, copy.deepcopy(res))
        elif method == "getblockheader" and len(args) >= 1 and not any(k != "verbose" for k in kwargs):
            verbose = bool(args[1]) if len(args) >= 2 else bool(kwargs.get("verbose", True))
            key = (str(args[0]), verbose)
            if (not verbose) and isinstance(res, str) and res:
                with self._cache_lock:
                    self._lru_put(self._header_cache, key, res)
            elif verbose and isinstance(res, dict) and int(res.get("confirmations") or 0) >= 6:
                with self._cache_lock:
                    self._lru_put(self._header_cache, key, copy.deepcopy(res))
        elif method == "gettransaction" and len(args) >= 1 and self._confirmed_tx_ttl_s > 0:
            if isinstance(res, dict) and int(res.get("confirmations") or 0) >= 6 and res.get("blockhash"):
                try:
                    key = (getattr(self._rpc, "wallet_name", None), args, tuple(sorted(kwargs.items())))
                    hash(key)
                except TypeError:
                    return
                with self._cache_lock:
                    self._lru_put(self._tx_cache, key, (copy.deepcopy(res), time.monotonic()))

    def _invoke(self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any], fn: Any) -> Any:
        hit, cached = self._cache_lookup(method, args, kwargs)
        if hit:
            return cached
        with self._lock:
            res = fn()
        self._cache_store(method, args, kwargs, res)
        return res

    def call(self, method: str, *params: Any) -> Any:
        return self._invoke(str(method), params, {}, lambda: self._rpc.call(method, *params))

    def wallet(self, name: str) -> "_LockedRPCProxy":
        return _LockedRPCProxy(
            self._rpc.wallet(name),
            self._lock,
            confirmed_tx_ttl_s=self._confirmed_tx_ttl_s,
            max_entries=self._max_entries,
            _shared_cache={
                "cache_lock": self._cache_lock,
                "block_cache": self._block_cache,
                "header_cache": self._header_cache,
                "tx_cache": self._tx_cache,
            },
        )

    def close(self) -> None:
        with self._lock:
            if hasattr(self._rpc, "close"):
                self._rpc.close()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        attr = getattr(self._rpc, name)
        if callable(attr):
            def _locked(*args: Any, **kwargs: Any) -> Any:
                return self._invoke(name, args, kwargs, lambda: attr(*args, **kwargs))
            return _locked
        return attr


def query_child_qwen_relay_height(
    child_dir: Path,
    rpc_port: int,
    *,
    cookie_path: Path | None = None,
    timeout: float = 8.0,
) -> int | None:
    """Best-effort read of `getqwenrelay` height on a child `hashfund.exe` node (non-fatal)."""
    rp = int(rpc_port or 0)
    cpath = Path(cookie_path) if cookie_path is not None else find_child_cookie(Path(child_dir))
    if cpath is None or rp <= 0:
        return None
    try:
        res = _qwen_http_rpc(
            "getqwenrelay",
            [],
            datadir=cpath.parent,
            cookie_path=cpath,
            rpcport=rp,
            timeout=timeout,
        )
        if isinstance(res, dict) and res.get("height") is not None:
            return int(res["height"])
    except Exception:
        return None
    return None


def read_settler_counters(child_dir: Path) -> dict[str, int]:
    """Read-only inspect of `child_dir / 'settler.json'` returning live settler counters."""
    out = {"settler_mine": 0, "settler_paid": 0, "settler_done": 0, "settler_lost": 0}
    spath = Path(child_dir) / "settler.json"
    if not spath.is_file():
        return out
    try:
        raw = json.loads(spath.read_text(encoding="utf-8"))
    except Exception:
        return out
    if not isinstance(raw, dict):
        return out
    for key, out_key in (
        ("mine", "settler_mine"),
        ("paid", "settler_paid"),
        ("done", "settler_done"),
        ("lost", "settler_lost"),
    ):
        val = raw.get(key)
        if isinstance(val, (list, dict)):
            out[out_key] = len(val)
    return out


def query_fun_wallet_sats(
    *,
    datadir: Path = QWEN_DIR,
    rpcport: int = QWEN_RPC_PORT,
    wallet: str = "fun",
    timeout: float = 15.0,
) -> int | None:
    """Return trusted balance (in qwen-sats) of `qwencoind`'s `fun` wallet, or `None` if busy/unavailable.

    Acquires `_QWEN_FUN_WALLET_LOCK` non-blocking so balance checks NEVER pile up behind an
    in-flight settlement transaction, and NEVER returns `0` on RPC error/timeout.
    """
    if not _QWEN_FUN_WALLET_LOCK.acquire(blocking=False):
        return None
    try:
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
            pass
        try:
            bal = _qwen_http_rpc("getbalance", [], datadir=datadir, rpcport=rpcport, wallet=wallet, timeout=timeout)
            if bal is not None:
                return int(round(float(bal) * COIN))
        except Exception:
            return None
        return None
    finally:
        _QWEN_FUN_WALLET_LOCK.release()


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
    cookie_file = find_child_cookie(child_dir)
    if cookie_file is not None and cookie_file.is_file():
        txid = _qwen_http_rpc(
            "sendtoaddress",
            [dest, float(amt_coins)],
            datadir=cookie_file.parent,
            cookie_path=cookie_file,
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


def apply_slice_stats(status: dict[str, Any], slice_res: dict[str, Any]) -> dict[str, Any]:
    """Accumulate `total_hashes`, `shares_accepted`, and `blocks_mined` from one mining slice."""
    status["total_hashes"] = int(status.get("total_hashes") or 0) + max(0, int(slice_res.get("hashes") or 0))
    status["shares_accepted"] = int(status.get("shares_accepted") or 0) + max(0, int(slice_res.get("shares_accepted") or 0))
    status["blocks_mined"] = int(status.get("blocks_mined") or 0) + max(0, int(slice_res.get("blocks_found") or 0))
    return status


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
    target_blocks: int | None = None,
    payout_override: str = "",
    stop_event: threading.Event,
    yield_addr: str = "",
    settler: Any = None,
    qwen_rpc: Any = None,
    listen_timeout_s: float = STRATUM_LISTEN_TIMEOUT_S,
) -> dict[str, Any]:
    """Run one bounded CPU `StratumMiner` slice against an ephemeral localhost `StratumServer`."""
    if not _HASHFUN_PKG_READY:
        raise RuntimeError("hashfun python package unavailable")
    assert _hf_descriptor is not None and _HfRPC is not None and _HfSettler is not None
    assert _HfLaunchSource is not None and _HfStratumServer is not None and _HfStratumMiner is not None

    cookie_child = find_child_cookie(child_dir)
    cookie_qwen = qwen_dir / ".cookie"
    if cookie_child is None or not cookie_child.is_file():
        raise RuntimeError(f"{ticker} child .cookie not ready yet in {child_dir}")
    if qwen_rpc is None and not cookie_qwen.is_file():
        raise RuntimeError(f"qwencoind .cookie not ready at {cookie_qwen}")

    d = _hf_descriptor.parse(desc_path.read_text(encoding="utf-8"))
    child_rpc = _HfRPC(f"http://127.0.0.1:{child_rpc_port}", cookie_file=str(cookie_child), timeout=30)
    if qwen_rpc is None:
        raw_qwen_rpc = _HfRPC(
            f"http://127.0.0.1:{qwen_rpc_port}",
            cookie_file=str(cookie_qwen),
            timeout=QWEN_FUN_RPC_TIMEOUT_S,
        ).wallet("fun")
        qwen_rpc = _LockedRPCProxy(raw_qwen_rpc, _QWEN_FUN_WALLET_LOCK)

    payout_addr = payout_override.strip() if payout_override else await asyncio.to_thread(_ensure_child_payout_address, child_rpc)
    if settler is None:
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
        if stop_event.is_set() or (time.monotonic() - t_wait > listen_timeout_s):
            break
        await asyncio.sleep(0.1)
    if srv_task.done():
        srv_task.result()
    if not srv.listening:
        srv_task.cancel()
        raise RuntimeError(f"{ticker} stratum server did not listen within {listen_timeout_s:.0f}s")

    y_addr = (yield_addr or "").strip()
    stratum_user = f"{payout_addr}/qwen,{y_addr}" if y_addr.startswith("bc1") else f"{payout_addr}/qwen"
    # Never cap `max_shares` on StratumMiner (shares at diff=0.0005 != blocks); stop early only on actual blocks_found!
    miner = _HfStratumMiner("127.0.0.1", port, stratum_user, batch=10000, max_shares=None, duty=duty)
    miner_task = asyncio.create_task(miner.run(duration=duration_s))
    try:
        while not miner_task.done():
            if stop_event.is_set():
                miner_task.cancel()
                break
            if target_blocks is not None and len(getattr(src, "blocks_found", []) or []) >= target_blocks:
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
        "total_hashes": 0,
        "shares_accepted": 0,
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
    relays: dict[str, _WsP2PRelay] = {}
    registered_relays: set[tuple[str, int]] = set()
    settlers: dict[str, Any] = {}
    settler_child_keys: dict[str, tuple[int, str, int]] = {}
    qwen_locked_rpc: _LockedRPCProxy | None = None
    qwen_cookie_key: tuple[str, int] | None = None
    cached_fun_sats: int | None = None
    last_bal_sync = 0.0
    fun_yield_addr = ""
    rot_idx = 0
    last_board_sync = 0.0
    board_cache: list[dict[str, Any]] = []

    def _get_or_create_qwen_rpc() -> _LockedRPCProxy:
        nonlocal qwen_locked_rpc, qwen_cookie_key
        assert _HfRPC is not None
        cookie_qwen = Path(qwen_dir) / ".cookie"
        if not cookie_qwen.is_file():
            raise RuntimeError(f"qwencoind .cookie not ready at {cookie_qwen}")
        ckey = (str(cookie_qwen), cookie_qwen.stat().st_mtime_ns)
        if qwen_locked_rpc is None or qwen_cookie_key != ckey:
            raw_q = _HfRPC(
                f"http://127.0.0.1:{rpc_port}",
                cookie_file=str(cookie_qwen),
                timeout=QWEN_FUN_RPC_TIMEOUT_S,
            ).wallet("fun")
            qwen_locked_rpc = _LockedRPCProxy(raw_q, _QWEN_FUN_WALLET_LOCK)
            qwen_cookie_key = ckey
            for s_obj in settlers.values():
                if hasattr(s_obj, "chains") and isinstance(s_obj.chains, dict):
                    s_obj.chains["qwen"] = qwen_locked_rpc
                if hasattr(s_obj, "nodes") and isinstance(s_obj.nodes, dict):
                    s_obj.nodes["qwen"] = qwen_locked_rpc
        return qwen_locked_rpc

    def _get_or_create_settler(tick_name: str, c_dir: Path, c_rpc_port: int, c_cookie: Path) -> tuple[Any, _LockedRPCProxy]:
        assert _HfRPC is not None and _HfSettler is not None
        q_rpc = _get_or_create_qwen_rpc()
        ckey = (int(c_rpc_port), str(c_cookie), c_cookie.stat().st_mtime_ns)
        if tick_name not in settlers:
            c_rpc = _HfRPC(f"http://127.0.0.1:{c_rpc_port}", cookie_file=str(c_cookie), timeout=30)
            settlers[tick_name] = _HfSettler(
                c_rpc,
                None,
                str(c_dir / "settler.json"),
                qwen_wallet=q_rpc,
                pay_depth=6,
            )
            settler_child_keys[tick_name] = ckey
        elif settler_child_keys.get(tick_name) != ckey:
            c_rpc = _HfRPC(f"http://127.0.0.1:{c_rpc_port}", cookie_file=str(c_cookie), timeout=30)
            settlers[tick_name].launch = c_rpc
            settler_child_keys[tick_name] = ckey
        return settlers[tick_name], q_rpc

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
                if not fun_yield_addr:
                    try:
                        with _QWEN_FUN_WALLET_LOCK:
                            addr_f, _ = mgr.ensure_fun_wallet()
                        if isinstance(addr_f, str) and addr_f.strip().startswith("bc1"):
                            fun_yield_addr = addr_f.strip()
                    except Exception:
                        pass

                orders = load_fun_orders(orders_path)
                status["orders"] = orders
                now_m = time.monotonic()
                if not board_cache or (now_m - last_board_sync) >= 60.0:
                    fresh = mgr.get_board()
                    if fresh:
                        board_cache = fresh
                    last_board_sync = now_m

                board_heights: dict[str, int] = {
                    str(r.get("ticker") or "").strip().upper(): int(r.get("height") or 0)
                    for r in board_cache
                    if isinstance(r, dict) and r.get("ticker")
                }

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
                children: dict[str, Any] = {
                    k: dict(v) for k, v in (mgr_st.get("children") or {}).items() if isinstance(v, dict)
                }
                live_followed = [t for t in targets if isinstance(children.get(t), dict) and children[t].get("running")]

                # Inspect each live child node: locate subdir `.cookie`, bridge P2P over WSS when peers==0, check sync
                synced_followed: list[str] = []
                for ct in live_followed:
                    c_meta = children[ct]
                    c_rpc_p = int(c_meta.get("rpc_port") or 0)
                    c_dir = Path(fun_dir) / "chains" / ct
                    c_cookie = find_child_cookie(c_dir)
                    bh = int(board_heights.get(ct, 0))
                    c_blocks = 0
                    c_headers = 0
                    c_peers = 0
                    c_qwen_relay_h: int | None = None
                    c_relay_port = relays[ct].port if (ct in relays and relays[ct].is_alive()) else 0
                    if c_cookie is not None and c_rpc_p > 0:
                        try:
                            bc = _qwen_http_rpc(
                                "getblockchaininfo", [], datadir=c_cookie.parent, cookie_path=c_cookie, rpcport=c_rpc_p, timeout=8.0
                            )
                            if isinstance(bc, dict):
                                c_blocks = int(bc.get("blocks") or 0)
                                c_headers = int(bc.get("headers") or 0)
                        except Exception:
                            pass
                        try:
                            peers_val = _qwen_http_rpc(
                                "getconnectioncount", [], datadir=c_cookie.parent, cookie_path=c_cookie, rpcport=c_rpc_p, timeout=8.0
                            )
                            c_peers = int(peers_val or 0)
                        except Exception:
                            c_peers = 0
                        c_qwen_relay_h = query_child_qwen_relay_height(c_dir, c_rpc_p, cookie_path=c_cookie)
                        if c_peers == 0:
                            rel = relays.get(ct)
                            if rel is None or not rel.is_alive():
                                rel = _WsP2PRelay(ct, site_url)
                                rel.start()
                                relays[ct] = rel
                            c_relay_port = rel.port
                            ensure_relay_peer(
                                c_dir,
                                c_rpc_p,
                                c_relay_port,
                                cookie_path=c_cookie,
                                registered_relays=registered_relays,
                                ticker=ct,
                            )
                    c_synced = (c_cookie is not None) and is_child_synced(
                        peers=c_peers,
                        blocks=c_blocks,
                        headers=c_headers,
                        board_height=bh,
                    )
                    c_meta.update({
                        "height": c_blocks,
                        "headers": c_headers,
                        "board_height": bh,
                        "peers": c_peers,
                        "relay_port": c_relay_port,
                        "synced": c_synced,
                        "qwen_relay_height": c_qwen_relay_h,
                        **read_settler_counters(c_dir),
                    })
                    if c_synced:
                        synced_followed.append(ct)

                for ct_other, c_other_meta in children.items():
                    if "settler_mine" not in c_other_meta:
                        c_other_meta.update(read_settler_counters(Path(fun_dir) / "chains" / ct_other))

                status["followed"] = live_followed
                status["children"] = children

                now_bal = time.monotonic()
                if cached_fun_sats is None or (now_bal - last_bal_sync) >= FUN_BALANCE_CACHE_TTL_S:
                    fresh_sats = query_fun_wallet_sats(datadir=qwen_dir, rpcport=rpc_port, wallet="fun")
                    if fresh_sats is not None:
                        cached_fun_sats = fresh_sats
                        last_bal_sync = now_bal
                if cached_fun_sats is not None:
                    status["fun_wallet_sats"] = cached_fun_sats

                if not live_followed:
                    status["running"] = False
                    status["status"] = "waiting_children"
                    status["active_ticker"] = ""
                    write_fun_miner_status(status, status_path)
                    ev.wait(10.0)
                    continue

                # Never mine an isolated height-0 fork: wait cleanly in `syncing_p2p` until >=1 child is synced!
                if not synced_followed:
                    status["running"] = False
                    status["status"] = "syncing_p2p"
                    status["active_ticker"] = ""
                    status["last_error"] = ""
                    write_fun_miner_status(status, status_path)
                    ev.wait(5.0)
                    continue

                # Prioritize pending orders among synced children first, otherwise rotate across synced children
                ordered_synced = [o["ticker"] for o in orders if o["ticker"] in synced_followed]
                if ordered_synced:
                    tick = ordered_synced[0]
                    cur_order = next((o for o in orders if o["ticker"] == tick), None)
                else:
                    tick = synced_followed[rot_idx % len(synced_followed)]
                    rot_idx += 1
                    cur_order = None

                rpc_p = int(children[tick].get("rpc_port") or 0)
                child_dir = Path(fun_dir) / "chains" / tick
                desc_path = Path(fun_dir) / "descriptors" / f"{tick}.launch.json"
                cookie_child = find_child_cookie(child_dir)

                # Inspect child launch info for graduation & Qwen-curve block cost
                coin_info: dict[str, Any] | None = None
                try:
                    if cookie_child is not None:
                        coin_info = _qwen_http_rpc(
                            "getlaunchinfo", [], datadir=cookie_child.parent, cookie_path=cookie_child, rpcport=rpc_p, timeout=10.0
                        )
                except Exception:
                    coin_info = next((r for r in board_cache if str(r.get("ticker", "")).upper() == tick), None)

                if isinstance(coin_info, dict) and coin_info.get("graduated"):
                    status["active_ticker"] = ""
                    ev.wait(2.0)
                    continue

                block_cost = extract_qwen_block_cost_sats(coin_info)
                if cached_fun_sats is None or not can_afford_mining(cached_fun_sats, block_cost):
                    status["running"] = False
                    status["status"] = "waiting_fun_balance"
                    status["active_ticker"] = tick
                    if cached_fun_sats is None:
                        status["last_error"] = f"fun wallet balance unavailable (RPC busy or qwencoind offline) for {tick}"
                    else:
                        status["last_error"] = f"fun_wallet_sats={cached_fun_sats} < 2*block_cost ({2 * block_cost}) for {tick}"
                        last_bal_sync = 0.0
                    write_fun_miner_status(status, status_path)
                    ev.wait(15.0)
                    continue

                if not _HASHFUN_PKG_READY or not desc_path.is_file() or cookie_child is None:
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

                target_blks = int(cur_order["remaining"]) if cur_order else None
                payout_ov = str(cur_order.get("address") or "") if cur_order else ""
                tick_settler, tick_qwen_rpc = _get_or_create_settler(tick, child_dir, rpc_p, cookie_child)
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
                        target_blocks=target_blks,
                        payout_override=payout_ov,
                        stop_event=ev,
                        yield_addr=fun_yield_addr,
                        settler=tick_settler,
                        qwen_rpc=tick_qwen_rpc,
                    )
                )
                apply_slice_stats(status, res)
                if tick in children:
                    children[tick].update(read_settler_counters(child_dir))
                    post_relay_h = query_child_qwen_relay_height(child_dir, rpc_p, cookie_path=cookie_child)
                    if post_relay_h is not None:
                        children[tick]["qwen_relay_height"] = post_relay_h
                blks = int(res.get("blocks_found") or 0)
                if blks > 0:
                    if cur_order is not None:
                        status["orders"] = decrement_fun_order(tick, blks, orders_path=orders_path)
                    print(
                        f"[fun-dual-miner] MINED {blks} block(s) on {tick} "
                        f"(total_blocks={status['blocks_mined']}, total_hashes={status['total_hashes']:,}, shares={status['shares_accepted']})",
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
        for rel in list(relays.values()):
            try:
                rel.stop()
            except Exception:
                pass
        relays.clear()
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
