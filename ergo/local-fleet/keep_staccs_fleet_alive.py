#!/usr/bin/env python3
"""Daemon keeper for the maxed local `staccs` Qwencoin-family-only fleet on AMD Radeon 8060S (128 GiB).

Enforces strict Qwencoin-family-only policy: ONLY boots verified `staccs` Qwencoin-family
GGUFs (alias and filename must match `qwencoin`/`qwork`/`inkling`/`ergo`), packs the box
to maximum Qwencoin-family capacity while ALWAYS keeping >= 16 GiB free unified RAM
headroom, supervises & auto-restarts any crashed backend, and respects `runtime/STOP`:

  :19403  qwen3-4b-qwencoin          (staccs/Qwen3-4B-Instruct-2507-Qwencoin Q4_K_M, 2.33 GiB, 32K ctx — 0-thinking rated; boots FIRST in ~1.5s)
  :19401  inkling-iq4                (Inkling-2-Mini-QWork-IQ4 / Inkling-2-Mini-IQ4_NL #1, 64K ctx — thinking-rated, Goose / @amd)
  :19402  inkling-iq4                (Inkling-2-Mini-QWork-IQ4 / Inkling-2-Mini-IQ4_NL #2, 64K ctx — thinking-rated, 2-party p4i/v2)
  :19404  qwen3.5-9b-qwencoin        (staccs/Qwen3.5-9B-Qwencoin Q4_K_M, 5.38 GiB, 32K ctx — thinking-rated)
  :19405  qwen3-coder-30b-qwencoin   (Q4_K_M from quants/ if present & >=40 GiB free, ELSE inkling-iq4-zero-think #3 if free RAM >= 38 GiB — 0-thinking rated)
  :19406  qwen3.6-35b-qwencoin       (Q4_K_M from quants/ if present & >=40 GiB free, ELSE inkling-iq4 #4 if free RAM >= 38 GiB — thinking-rated)
"""
from __future__ import annotations

import ctypes
import json
import msvcrt
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

EXE = r"C:\Users\User\inkling-amd-b12600\runner\llama-server.exe"
HERE = Path(__file__).resolve().parent
QUANTS = HERE / "quants"
LOGS = HERE / "logs"
RUNTIME = HERE / "runtime"
STOP_FILE = RUNTIME / "STOP"
LOGS.mkdir(parents=True, exist_ok=True)
RUNTIME.mkdir(parents=True, exist_ok=True)

QWENCOIN_FAMILY_TOKENS: tuple[str, ...] = ("qwencoin", "qwork", "inkling", "ergo")
MIN_HEADROOM_GIB = 16.0
FALLBACK_MIN_FREE_GIB = 38.0

# Optional lightweight chain-node supervision (qwencoind + ord server ONLY: ZERO miner, ZERO farm LLMs)
ENABLE_CHAIN_NODES = True
CHAIN_BIN_DIR = Path(r"C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\stage\backends\windows-x64-webgpu\bin")
QWENCOIND_EXE = CHAIN_BIN_DIR / "qwencoind.exe"
QWENCOIN_CLI_EXE = CHAIN_BIN_DIR / "qwencoin-cli.exe"
ORD_EXE = CHAIN_BIN_DIR / "ord.exe"
IQ4_RUNTIME_DIR = Path(r"C:\Users\User\qwork-gpu-farm\iq4-farm\runtime")
QWENCOIN_DATADIR = IQ4_RUNTIME_DIR / "qwencoin"
ORD_DATADIR = IQ4_RUNTIME_DIR / "ord"
QWORK_BIN = Path(r"C:\Users\User\Downloads\Inkling-Q8-HF\backends\windows-x64-webgpu\model\qwork.bin")
QWENCOIN_RPC_PORT = 8732
ORD_HTTP_PORT = 18081

INKLING_GGUF = r"C:\Users\User\inkling-amd-b12600\Inkling-2-Mini-IQ4_NL.gguf"
QWEN3_4B_Q4 = str(QUANTS / "Qwen3-4B-Instruct-2507-Qwencoin-Q4_K_M.gguf")
QWEN35_9B_Q4 = str(QUANTS / "Qwen3.5-9B-Qwencoin-Q4_K_M.gguf")
QWEN3_CODER_Q4 = str(QUANTS / "Qwen3-Coder-30B-A3B-Instruct-Qwencoin-Q4_K_M.gguf")
QWEN36_35B_Q4 = str(QUANTS / "Qwen3.6-35B-A3B-Qwencoin-Q4_K_M.gguf")

SlotSpec = tuple[int, str, str, float, float, int, int]

# (port, alias, gguf_path, min_file_gib, min_free_ram_gib, ctx, reasoning_budget)
# Boot order puts :19403 qwen3-4b-qwencoin (2.33 GiB, loads in ~1.5s) FIRST so a live
# Qwencoin backend is ready within ~1.5s of any fleet boot/reload (zero-503 boot race).
# Note: `inkling-iq4` alias on :19401/:19402 (and overflow :19406) is preserved for
# compatibility alongside `inkling-2-mini-qwork-iq4` (routed equivalently by router & p4i).
FLEET_SPEC: list[SlotSpec] = [
    (19403, "qwen3-4b-qwencoin", QWEN3_4B_Q4, 2.0, 6.0, 32768, 0),
    (19401, "inkling-iq4", INKLING_GGUF, 15.0, 20.0, 65536, 192),
    (19402, "inkling-iq4", INKLING_GGUF, 15.0, 20.0, 65536, 192),
    (19404, "qwen3.5-9b-qwencoin", QWEN35_9B_Q4, 4.0, 8.0, 32768, 192),
    (19405, "qwen3-coder-30b-qwencoin", QWEN3_CODER_Q4, 14.0, 40.0, 32768, 0),
    (19406, "qwen3.6-35b-qwencoin", QWEN36_35B_Q4, 16.0, 40.0, 32768, 192),
]

# When heavy Q4_K_M quants are not present in quants/, pack extra Inkling-2-Mini-IQ4_NL slots
# (#3 zero-think rated on :19405, #4 thinking-rated on :19406) ONLY when free unified RAM >= 38 GiB
# (~22 GiB Inkling footprint + 16 GiB headroom floor -> zero spawn/kill thrash!).
FALLBACK_SPEC: dict[int, SlotSpec] = {
    19405: (19405, "inkling-iq4-zero-think", INKLING_GGUF, 15.0, FALLBACK_MIN_FREE_GIB, 32768, 0),
    19406: (19406, "inkling-iq4", INKLING_GGUF, 15.0, FALLBACK_MIN_FREE_GIB, 32768, 192),
}


def thinking_rating_for_budget(rbudget: int) -> str:
    """Rate backend as `zero` (0-thinking rated) vs `thinking`."""
    return "zero" if int(rbudget) <= 0 else "thinking"


def is_qwencoin_family_spec(alias: str, gguf_path: str) -> bool:
    """Verify both alias and GGUF filename belong to the staccs Qwencoin family."""
    a = (alias or "").strip().lower()
    fname = Path(gguf_path).name.lower() if gguf_path else ""
    return (
        any(tok in a for tok in QWENCOIN_FAMILY_TOKENS)
        and any(tok in fname for tok in QWENCOIN_FAMILY_TOKENS)
    )


class MemStatus(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def free_gib() -> float:
    s = MemStatus()
    s.dwLength = ctypes.sizeof(s)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.ullAvailPhys / (1024**3)


def healthy(port: int) -> bool:
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/health", headers={"Authorization": "Bearer local"})
        return urllib.request.urlopen(req, timeout=1.5).status == 200
    except Exception:
        return False


def file_is_ready(path_str: str, min_gib: float, settle_s: float = 2.0) -> bool:
    """Confirm the GGUF exists, starts with GGUF magic, exceeds min_gib, and is stable on disk."""
    p = Path(path_str)
    if not p.is_file():
        return False
    try:
        sz1 = p.stat().st_size
        if sz1 < int(min_gib * (1024**3)):
            return False
        with p.open("rb") as fh:
            if fh.read(4) != b"GGUF":
                return False
        if settle_s > 0:
            time.sleep(settle_s)
        sz2 = p.stat().st_size
    except OSError:
        return False
    return sz1 == sz2


def spawn_one(port: int, alias: str, gguf: str, ctx: int, rbudget: int) -> subprocess.Popen | None:
    if not is_qwencoin_family_spec(alias, gguf):
        print(f"[fleet-keeper] REJECT non-Qwencoin spec :{port} alias={alias!r} gguf={gguf!r}", flush=True)
        return None
    cmd = [
        EXE, "-m", gguf, "--host", "127.0.0.1", "--port", str(port),
        "--alias", alias, "--api-key", "local", "--device", "Vulkan0",
        "-ngl", "99", "-c", str(ctx), "--parallel", "1", "-fa", "on",
        "-ctk", "q8_0", "-ctv", "q8_0", "--no-mmproj", "--jinja",
    ]
    if rbudget > 0:
        cmd += ["--reasoning", "on", "--reasoning-effort", "low", "--reasoning-budget", str(rbudget), "--no-reasoning-preserve"]
    else:
        cmd += ["--reasoning", "off", "--reasoning-budget", "0"]
    rating = thinking_rating_for_budget(rbudget)
    with open(LOGS / f"staccs-{port}-{alias}.log", "w", encoding="utf-8") as lf:
        p = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
    for _ in range(120):
        if p.poll() is not None:
            print(f"[fleet-keeper] FAIL :{port} ({alias}, rating={rating}) exited code={p.returncode}", flush=True)
            return None
        if healthy(port):
            print(f"[fleet-keeper] READY :{port} {alias} (rating={rating}, PID {p.pid}, free RAM={free_gib():.1f} GiB)", flush=True)
            return p
        time.sleep(1.0)
    print(f"[fleet-keeper] TIMEOUT :{port} ({alias})", flush=True)
    p.terminate()
    return None


def resolve_slot_spec(
    primary: SlotSpec,
    *,
    avail_gib: float | None = None,
    settle_s: float = 2.0,
) -> SlotSpec | None:
    """Choose the verified Qwencoin-family spec to boot on `primary[0]` given disk + RAM state.

    Prefers the primary spec (e.g. `qwen3-coder-30b-qwencoin` on :19405 or
    `qwen3.6-35b-qwencoin` on :19406) whenever its Q4_K_M GGUF is ready and fits RAM;
    otherwise falls back to `FALLBACK_SPEC` (packing `inkling-iq4` #3 / #4 when
    `avail_gib >= 26.0 GiB`).
    """
    port, alias, gguf, min_gib, min_free, ctx, rbudget = primary
    avail = free_gib() if avail_gib is None else float(avail_gib)
    if (
        is_qwencoin_family_spec(alias, gguf)
        and file_is_ready(gguf, min_gib, settle_s=settle_s)
        and avail >= min_free
    ):
        return primary
    fb = FALLBACK_SPEC.get(port)
    if fb is not None:
        _, fb_alias, fb_gguf, fb_min_gib, fb_min_free, _, _ = fb
        if (
            is_qwencoin_family_spec(fb_alias, fb_gguf)
            and file_is_ready(fb_gguf, fb_min_gib, settle_s=settle_s)
            and avail >= fb_min_free
        ):
            return fb
    return None


def _lockfile_is_held(lock_path: Path) -> bool:
    """Detect whether another process holds `qwencoind`'s `.lock` file without creating/modifying it."""
    if not lock_path.is_file():
        return False
    try:
        with lock_path.open("r+b") as fh:
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                return False
            except OSError:
                return True
    except OSError:
        return True


def qwencoind_rpc_ready(
    cli_exe: Path = QWENCOIN_CLI_EXE,
    datadir: Path = QWENCOIN_DATADIR,
    rpc_port: int = QWENCOIN_RPC_PORT,
) -> bool:
    if not cli_exe.is_file():
        return False
    try:
        p = subprocess.run(
            [str(cli_exe), f"-datadir={datadir}", f"-rpcport={rpc_port}", "getblockchaininfo"],
            capture_output=True,
            text=True,
            timeout=3.0,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return p.returncode == 0
    except Exception:
        return False


def ensure_post_wallet_loaded(
    cli_exe: Path = QWENCOIN_CLI_EXE,
    datadir: Path = QWENCOIN_DATADIR,
    rpc_port: int = QWENCOIN_RPC_PORT,
) -> bool:
    if not cli_exe.is_file():
        return False
    try:
        p = subprocess.run(
            [str(cli_exe), f"-datadir={datadir}", f"-rpcport={rpc_port}", "listwallets"],
            capture_output=True,
            text=True,
            timeout=4.0,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if p.returncode != 0:
            return False
        try:
            wallets = json.loads(p.stdout)
        except ValueError:
            wallets = []
        if isinstance(wallets, list) and "post" in wallets:
            return True
        p2 = subprocess.run(
            [str(cli_exe), f"-datadir={datadir}", f"-rpcport={rpc_port}", "loadwallet", "post"],
            capture_output=True,
            text=True,
            timeout=30.0,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if p2.returncode == 0:
            print("[fleet-keeper] LOADED qwencoind 'post' wallet", flush=True)
            return True
        low = (p2.stderr or p2.stdout or "").lower()
        return ("already loaded" in low) or ("duplicate" in low)
    except Exception:
        return False


def ord_http_ready(port: int = ORD_HTTP_PORT) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/blockcount", timeout=1.5) as r:
            return int(r.status) == 200
    except Exception:
        return False


def ensure_qwencoind_and_ord(
    managed: dict[str, subprocess.Popen],
    *,
    wallet_state: dict[str, bool] | None = None,
    qwencoind_exe: Path = QWENCOIND_EXE,
    cli_exe: Path = QWENCOIN_CLI_EXE,
    ord_exe: Path = ORD_EXE,
    qwen_dir: Path = QWENCOIN_DATADIR,
    ord_dir: Path = ORD_DATADIR,
    qwork_bin: Path = QWORK_BIN,
    rpc_port: int = QWENCOIN_RPC_PORT,
    ord_port: int = ORD_HTTP_PORT,
) -> dict[str, Any]:
    """Supervise ONLY `qwencoind.exe` (-dbcache=512, -par=4) + `ord.exe server` (:18081).

    ZERO miner, ZERO farm LLMs, NEVER touches `iq4-farm/runtime/STOP` or `SPEND-ENABLED`,
    and checks `.lock` + `getblockchaininfo` + `:18081/blockcount` so it never spawns duplicates.
    """
    status: dict[str, Any] = {
        "enabled": bool(ENABLE_CHAIN_NODES),
        "qwencoind_action": "noop",
        "ord_action": "noop",
        "post_wallet_loaded": False,
    }
    if not ENABLE_CHAIN_NODES or STOP_FILE.is_file():
        return status

    # 1. Check / start lightweight qwencoind.exe
    q_proc = managed.get("qwencoind")
    q_managed_alive = q_proc is not None and q_proc.poll() is None
    rpc_up = qwencoind_rpc_ready(cli_exe, qwen_dir, rpc_port)
    lock_held = _lockfile_is_held(qwen_dir / ".lock")
    if q_managed_alive or rpc_up or lock_held:
        status["qwencoind_action"] = "already_running"
    elif qwencoind_exe.is_file() and qwen_dir.is_dir() and qwork_bin.is_file():
        cmd_q = [
            str(qwencoind_exe),
            "-dbcache=512",
            "-par=4",
            f"-datadir={qwen_dir}",
            f"-qwork={qwork_bin}",
            f"-rpcport={rpc_port}",
        ]
        with open(LOGS / "qwencoind-fleet.log", "a", encoding="utf-8") as lf:
            managed["qwencoind"] = subprocess.Popen(
                cmd_q,
                stdout=lf,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        status["qwencoind_action"] = "spawned"
        if wallet_state is not None:
            wallet_state["post_loaded"] = False
        print(
            f"[fleet-keeper] STARTED qwencoind.exe (PID {managed['qwencoind'].pid}, dbcache=512, par=4, rpc={rpc_port})",
            flush=True,
        )

    # 2. Auto-load `post` wallet once qwencoind RPC responds
    if rpc_up:
        if wallet_state is None or not wallet_state.get("post_loaded"):
            loaded = ensure_post_wallet_loaded(cli_exe, qwen_dir, rpc_port)
            if wallet_state is not None and loaded:
                wallet_state["post_loaded"] = True
            status["post_wallet_loaded"] = loaded
        else:
            status["post_wallet_loaded"] = True

    # 3. Check / start lightweight ord.exe server (:18081)
    o_proc = managed.get("ord")
    o_managed_alive = o_proc is not None and o_proc.poll() is None
    ord_up = ord_http_ready(ord_port)
    cookie_path = qwen_dir / ".cookie"
    if o_managed_alive or ord_up:
        status["ord_action"] = "already_running"
    elif rpc_up and ord_exe.is_file() and cookie_path.is_file():
        ord_dir.mkdir(parents=True, exist_ok=True)
        cmd_o = [
            str(ord_exe),
            "--data-dir", str(ord_dir),
            "--bitcoin-data-dir", str(qwen_dir),
            "--bitcoin-rpc-url", f"http://127.0.0.1:{rpc_port}",
            "--cookie-file", str(cookie_path),
            "--index-sats",
            "server",
            "--address", "127.0.0.1",
            "--http-port", str(ord_port),
        ]
        with open(LOGS / "ord-fleet.log", "a", encoding="utf-8") as lf:
            managed["ord"] = subprocess.Popen(
                cmd_o,
                stdout=lf,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        status["ord_action"] = "spawned"
        print(
            f"[fleet-keeper] STARTED ord.exe server (PID {managed['ord'].pid}, http://127.0.0.1:{ord_port})",
            flush=True,
        )

    return status


def main() -> None:
    procs: dict[int, tuple[str, subprocess.Popen]] = {}
    chain_procs: dict[str, subprocess.Popen] = {}
    chain_wallet_state: dict[str, bool] = {"post_loaded": False}
    retry_after: dict[int, float] = {}
    fail_counts: dict[int, int] = {}
    unhealthy_strikes: dict[int, int] = {}

    def _terminate_managed(port: int, reason: str) -> None:
        item = procs.pop(port, None)
        unhealthy_strikes.pop(port, None)
        if item is None:
            return
        alias, proc = item
        print(f"[fleet-keeper] STOP :{port} ({alias}, PID {proc.pid}): {reason}", flush=True)
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def ensure_fleet() -> None:
        now = time.monotonic()
        for primary in FLEET_SPEC:
            if STOP_FILE.is_file():
                return
            port, prim_alias, prim_gguf, prim_min_gib, prim_min_free, _, _ = primary

            # Supervise any managed child process: restart on crash or persistent health failure.
            if port in procs:
                cur_alias, cur_proc = procs[port]
                if cur_proc.poll() is not None:
                    print(
                        f"[fleet-keeper] CRASHED :{port} ({cur_alias}, PID {cur_proc.pid}, code={cur_proc.returncode}); will restart",
                        flush=True,
                    )
                    procs.pop(port, None)
                    unhealthy_strikes.pop(port, None)
                else:
                    if healthy(port):
                        unhealthy_strikes[port] = 0
                        # Hot-upgrade fallback inkling-iq4 on :19405/:19406 if primary Q4_K_M later arrives!
                        if (
                            port in FALLBACK_SPEC
                            and cur_alias != prim_alias
                            and is_qwencoin_family_spec(prim_alias, prim_gguf)
                            and file_is_ready(prim_gguf, prim_min_gib, settle_s=0.0)
                            and free_gib() >= max(MIN_HEADROOM_GIB, prim_min_free - 16.0)
                        ):
                            _terminate_managed(port, f"upgrading fallback {cur_alias} -> {prim_alias}")
                        else:
                            continue
                    else:
                        strikes = unhealthy_strikes.get(port, 0) + 1
                        unhealthy_strikes[port] = strikes
                        if strikes < 6:
                            continue
                        _terminate_managed(port, f"unhealthy for {strikes} consecutive checks")

            if now < retry_after.get(port, 0.0):
                continue
            if healthy(port):
                fail_counts[port] = 0
                continue

            avail = free_gib()
            # Never spawn new expansion slots if already below the 16 GiB RAM headroom floor.
            if port in FALLBACK_SPEC and avail < max(MIN_HEADROOM_GIB, FALLBACK_MIN_FREE_GIB):
                continue

            chosen = resolve_slot_spec(primary, avail_gib=avail)
            if chosen is None:
                continue

            _, alias, gguf, _, _, ctx, rbudget = chosen
            p = spawn_one(port, alias, gguf, ctx, rbudget)
            if p is not None:
                procs[port] = (alias, p)
                fail_counts[port] = 0
                unhealthy_strikes[port] = 0
                # Enforce >= 16 GiB free RAM headroom after booting an expansion slot (:19405/:19406).
                post_free = free_gib()
                if port in FALLBACK_SPEC and post_free < MIN_HEADROOM_GIB:
                    _terminate_managed(
                        port,
                        f"free RAM {post_free:.1f} GiB < {MIN_HEADROOM_GIB:.0f} GiB headroom floor",
                    )
                    retry_after[port] = time.monotonic() + 120.0
            else:
                fc = fail_counts.get(port, 0) + 1
                fail_counts[port] = fc
                backoff = min(120.0, 15.0 * (2 ** min(fc - 1, 3)))
                retry_after[port] = time.monotonic() + backoff
                print(f"[fleet-keeper] BACKOFF :{port} ({alias}) for {backoff:.0f}s (failures={fc})", flush=True)

        ensure_qwencoind_and_ord(chain_procs, wallet_state=chain_wallet_state)

    if STOP_FILE.is_file():
        print(f"[fleet-keeper] STOP file present ({STOP_FILE}); exiting cleanly.", flush=True)
        return

    ensure_fleet()
    print(
        f"[fleet-keeper] Managed backends={[(p, a) for p, (a, _) in sorted(procs.items())]} "
        f"(free RAM={free_gib():.1f} GiB, headroom_floor={MIN_HEADROOM_GIB:.0f} GiB); supervising fleet & watching quants/.",
        flush=True,
    )
    try:
        while not STOP_FILE.is_file():
            time.sleep(10)
            if STOP_FILE.is_file():
                print(f"[fleet-keeper] STOP file detected ({STOP_FILE}); shutting down managed backends.", flush=True)
                break
            ensure_fleet()
    except KeyboardInterrupt:
        pass
    finally:
        for port in list(procs.keys()):
            _terminate_managed(port, "fleet-keeper shutdown")
        for cname, cproc in list(chain_procs.items()):
            if cproc.poll() is None:
                print(f"[fleet-keeper] STOP {cname} (PID {cproc.pid}): fleet-keeper shutdown", flush=True)
                try:
                    cproc.terminate()
                    cproc.wait(timeout=10)
                except Exception:
                    try:
                        cproc.kill()
                    except Exception:
                        pass


if __name__ == "__main__":
    main()
