#!/usr/bin/env python3
"""Polite idle-GPU Qwencoin ROCm miner for the standalone QwencoinFamilyFleet.

Keeps Qwencoin mainnet blocks confirming 24/7 outside Antigravity WITHOUT slowing down
live local LLM inference:

  - Reuses `iq4_farm_supervisor.build_coinbase_and_block` + `find_rocm_bins` (with portable fallback).
  - Drives `qwork-rocm-miner.exe --weights <qwork.bin> --mode int8 --batch 16384 --serve-mine`
    in small `32768`-nonce bursts (~1.6-2.0s on AMD Radeon 8060S).
  - Resolves coinbase `scriptPubKey` via wallet-free `qwencoin-cli validateaddress <payout_addr>`
    (NEVER `getaddressinfo`, avoiding multi-wallet `-19` ambiguity when `farm`/`fun`/`post` are loaded).
  - Yield-first GPU politeness: polls `http://127.0.0.1:19410/swarm/roster`, `p4i-fleet-status.json`,
    and free unified RAM before EVERY burst; if ANY `:19410` request is `inflight` OR `p4i_fleet_worker`
    has an active job OR free RAM < 16.0 GiB, pauses immediately (`status="yielding_llm"`).
  - Respects `local-goose-fleet/runtime/STOP` and optional `local-goose-fleet/runtime/NO-MINER`.
  - NEVER touches `iq4-farm` control files or wallet secrets; writes lightweight `miner-status.json`.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import msvcrt
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
RUNTIME_DIR = HERE / "runtime"
STOP_FILE = RUNTIME_DIR / "STOP"
NO_MINER_FILE = RUNTIME_DIR / "NO-MINER"
LOCK_FILE = RUNTIME_DIR / "idle-rocm-miner.lock"
STATUS_PATH = HERE / "miner-status.json"
P4I_STATUS_PATH = HERE / "p4i-fleet-status.json"

IQ4_FARM_DIR = Path(os.environ.get("QWENCOIN_IQ4_FARM_DIR", r"C:\Users\User\qwork-gpu-farm\iq4-farm"))
ROCM_MINER_EXE = Path(
    os.environ.get("QWENCOIN_ROCM_MINER", r"C:\Users\User\qwork-gpu-farm\rocm-miner\qwork-rocm-miner.exe")
)
QWORK_BIN = Path(
    os.environ.get(
        "QWENCOIN_QWORK_BIN",
        r"C:\Users\User\Downloads\Inkling-Q8-HF\backends\windows-x64-webgpu\model\qwork.bin",
    )
)
QWENCOIN_CLI_EXE = Path(
    os.environ.get(
        "QWENCOIN_CLI",
        r"C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\stage\backends\windows-x64-webgpu\bin\qwencoin-cli.exe",
    )
)
QWENCOIN_DATADIR = Path(
    os.environ.get("QWENCOIN_DATADIR", r"C:\Users\User\qwork-gpu-farm\iq4-farm\runtime\qwencoin")
)
QWENCOIN_RPC_PORT = int(os.environ.get("QWENCOIN_RPC_PORT", "8732"))
PAYOUT_JSON = Path(
    os.environ.get("QWENCOIN_PAYOUT_JSON", r"C:\Users\User\qwork-gpu-farm\iq4-farm\runtime\state\payout.json")
)
ROSTER_URL = os.environ.get("QWENCOIN_ROSTER_URL", "http://127.0.0.1:19410/swarm/roster")

GPU_MODE = "int8"
GPU_BATCH = 16384
GPU_BURST = 32768
MIN_FREE_RAM_GIB = 16.0
YIELD_POLL_INTERVAL_S = 1.0
COINBASE_TAG = b"/qwencoin-fleet-idle-rocm/"

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Reuse canonical coinbase builder + ROCm bin finder from iq4_farm_supervisor when available,
# with a clean portable fallback so this module runs & tests cleanly anywhere.
_REUSED_IQ4_FARM_SUPERVISOR = False
try:
    if IQ4_FARM_DIR.is_dir() and str(IQ4_FARM_DIR) not in sys.path:
        sys.path.insert(0, str(IQ4_FARM_DIR))
    from iq4_farm_supervisor import (  # type: ignore[import-not-found]
        build_coinbase_and_block as _sup_build_coinbase_and_block,
        find_rocm_bins as _sup_find_rocm_bins,
    )

    build_coinbase_and_block = _sup_build_coinbase_and_block
    find_rocm_bins = _sup_find_rocm_bins
    _REUSED_IQ4_FARM_SUPERVISOR = True
except Exception:

    def _sha256d(b: bytes) -> bytes:
        return hashlib.sha256(hashlib.sha256(b).digest()).digest()

    def _varint(n: int) -> bytes:
        if n < 0xFD:
            return struct.pack("<B", n)
        if n <= 0xFFFF:
            return b"\xfd" + struct.pack("<H", n)
        if n <= 0xFFFFFFFF:
            return b"\xfe" + struct.pack("<I", n)
        return b"\xff" + struct.pack("<Q", n)

    def _encode_bip34_height(height: int) -> bytes:
        if height == 0:
            return b"\x00"
        b = height.to_bytes((height.bit_length() + 8) // 8, "little")
        return bytes([len(b)]) + b

    def _merkle_root(txids_le: list[bytes]) -> bytes:
        layer = list(txids_le)
        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer.append(layer[-1])
            layer = [_sha256d(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
        return layer[0]

    def find_rocm_bins() -> list[str]:
        bins: list[str] = []
        for k in ("ROCM_PATH", "HIP_PATH"):
            v = os.environ.get(k)
            if v and (Path(v) / "bin").is_dir():
                bins.append(str(Path(v) / "bin"))
        root = Path(r"C:\Program Files\AMD\ROCm")
        if root.is_dir():
            for ver in sorted(root.iterdir(), reverse=True):
                b = ver / "bin"
                if b.is_dir() and str(b) not in bins:
                    bins.append(str(b))
        return bins

    def build_coinbase_and_block(
        tmpl: dict[str, Any],
        payout_spk: bytes,
        extra_nonce: int,
        tag: bytes = COINBASE_TAG,
        split_spks: list[bytes] | None = None,
    ) -> tuple[bytes, bytes]:
        height = int(tmpl["height"])
        coinbase_value = int(tmpl["coinbasevalue"])
        script_sig = (_encode_bip34_height(height) + tag + struct.pack("<Q", extra_nonce))[:100]
        if split_spks:
            share, rest = divmod(coinbase_value, len(split_spks))
            outputs = [
                struct.pack("<Q", share + (rest if i == 0 else 0)) + _varint(len(spk)) + spk
                for i, spk in enumerate(split_spks)
            ]
        else:
            outputs = [struct.pack("<Q", coinbase_value) + _varint(len(payout_spk)) + payout_spk]
        wc = tmpl.get("default_witness_commitment")
        if wc:
            wc_script = bytes.fromhex(wc)
            outputs.append(struct.pack("<Q", 0) + _varint(len(wc_script)) + wc_script)

        locktime_le = struct.pack("<I", max(0, height - 1))
        tx_in = b"\x00" * 32 + b"\xff\xff\xff\xff" + _varint(len(script_sig)) + script_sig + b"\xfe\xff\xff\xff"
        cb_legacy = struct.pack("<I", 2) + _varint(1) + tx_in + _varint(len(outputs)) + b"".join(outputs) + locktime_le
        cb_txid_le = _sha256d(cb_legacy)
        if wc:
            cb_full = (
                struct.pack("<I", 2)
                + b"\x00\x01"
                + _varint(1)
                + tx_in
                + _varint(len(outputs))
                + b"".join(outputs)
                + b"\x01\x20"
                + (b"\x00" * 32)
                + locktime_le
            )
        else:
            cb_full = cb_legacy

        txs = tmpl.get("transactions", [])
        txids_le = [cb_txid_le] + [bytes.fromhex(t["txid"])[::-1] for t in txs]
        mroot = _merkle_root(txids_le)
        header76 = (
            struct.pack("<I", int(tmpl["version"]))
            + bytes.fromhex(tmpl["previousblockhash"])[::-1]
            + mroot
            + struct.pack("<I", int(tmpl["curtime"]))
            + bytes.fromhex(tmpl["bits"])[::-1]
        )
        block_tail = _varint(1 + len(txs)) + cb_full + b"".join(bytes.fromhex(t["data"]) for t in txs)
        return header76, block_tail


class _MemStatus(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def free_ram_gib() -> float:
    """Return available physical unified RAM in GiB (Windows GlobalMemoryStatusEx)."""
    try:
        s = _MemStatus()
        s.dwLength = ctypes.sizeof(s)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
        return float(s.ullAvailPhys) / float(1024**3)
    except Exception:
        return 0.0


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _roster_has_inflight(roster: dict[str, Any] | None) -> bool:
    if not isinstance(roster, dict):
        return False
    inflight_reqs = roster.get("inflight_requests")
    if isinstance(inflight_reqs, list) and len(inflight_reqs) > 0:
        return True
    slots = roster.get("slots")
    if isinstance(slots, list):
        for slot in slots:
            if not isinstance(slot, dict):
                continue
            try:
                if int(slot.get("inflight") or 0) > 0:
                    return True
            except (TypeError, ValueError):
                pass
            if slot.get("idle") is False:
                return True
    try:
        total_slots = int(roster.get("total_slots") or 0)
        idle_slots = roster.get("idle_slots")
        if total_slots > 0 and idle_slots is not None and int(idle_slots) < total_slots:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _p4i_has_active_job(p4i_status: dict[str, Any] | None) -> bool:
    if not isinstance(p4i_status, dict):
        return False
    if bool(p4i_status.get("job_active")):
        return True
    try:
        if int(p4i_status.get("busy_slots") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    if str(p4i_status.get("active_job_id") or "").strip():
        return True
    last_st = str(p4i_status.get("last_status") or "").strip().lower()
    if last_st.startswith(("running", "decoding", "verifying")):
        return True
    return False


def should_yield(
    roster: dict[str, Any] | None,
    p4i_status: dict[str, Any] | None,
    free_ram: float,
    *,
    min_free_ram_gib: float = MIN_FREE_RAM_GIB,
    stop_requested: bool = False,
    no_miner: bool = False,
    external_miner_active: bool = False,
) -> tuple[bool, str]:
    """Pure yield-first GPU politeness decision before every mining burst.

    Returns `(yield_now, reason)`:
      - `(True, "stop_file")` if `local-goose-fleet/runtime/STOP` is present
      - `(True, "no_miner")` if `local-goose-fleet/runtime/NO-MINER` is present
      - `(True, "external_miner")` if another `qwork-rocm-miner.exe` is already running
      - `(True, "router_inflight")` if `:19410/swarm/roster` has ANY inflight request / busy slot
      - `(True, "p4i_job_active")` if `p4i_fleet_worker` has an active job in flight
      - `(True, "low_ram")` if free unified RAM is below `min_free_ram_gib` (default 16.0 GiB)
      - `(False, "")` when the GPU & RAM are idle and safe for a 32768-nonce burst.
    """
    if stop_requested:
        return True, "stop_file"
    if no_miner:
        return True, "no_miner"
    if external_miner_active:
        return True, "external_miner"
    if _roster_has_inflight(roster):
        return True, "router_inflight"
    if _p4i_has_active_job(p4i_status):
        return True, "p4i_job_active"
    try:
        ram_val = float(free_ram)
    except (TypeError, ValueError):
        ram_val = 0.0
    if ram_val < float(min_free_ram_gib):
        return True, "low_ram"
    return False, ""


_HIT_RE = re.compile(
    r"^HIT\s+nonce=(\d+)\s+powhash=([0-9a-fA-F]{64})\s+powhash_display=([0-9a-fA-F]{64})\s*$"
)
_SCAN_DONE_RE = re.compile(
    r"^SCAN_DONE\s+nonces=(\d+)\s+elapsed_s=([0-9.]+)\s+throughput_hps=([0-9.]+)\s*$"
)


def parse_miner_response(
    line: str,
    *,
    default_nonces: int = GPU_BURST,
    elapsed_s: float = 0.0,
) -> dict[str, Any]:
    """Parse a single stdout line from `qwork-rocm-miner.exe --serve-mine`."""
    raw = (line or "").strip()
    if not raw:
        return {"kind": "error", "error": "eof", "raw": ""}
    if raw == "READY":
        return {"kind": "ready", "raw": raw}
    if raw.startswith("ERROR"):
        detail = raw[5:].strip() or "miner_error"
        return {"kind": "error", "error": detail, "raw": raw}
    m_hit = _HIT_RE.match(raw)
    if m_hit:
        return {
            "kind": "hit",
            "nonce": int(m_hit.group(1)),
            "powhash": m_hit.group(2).lower(),
            "powhash_display": m_hit.group(3).lower(),
            "raw": raw,
        }
    m_scan = _SCAN_DONE_RE.match(raw)
    if m_scan:
        nonces = int(m_scan.group(1))
        sec = float(m_scan.group(2))
        hps = float(m_scan.group(3))
        if hps <= 0.0 and sec > 0.0:
            hps = nonces / sec
        elif hps <= 0.0 and elapsed_s > 0.0:
            hps = nonces / elapsed_s
        return {
            "kind": "scan_done",
            "nonces": nonces if nonces > 0 else int(default_nonces),
            "elapsed_s": sec if sec > 0.0 else float(elapsed_s),
            "throughput_hps": hps,
            "raw": raw,
        }
    return {"kind": "error", "error": f"unexpected_response: {raw[:120]}", "raw": raw}


def load_payout_address(payout_json: Path = PAYOUT_JSON) -> str:
    """Read-only lookup of the Qwencoin payout address from payout.json."""
    if not payout_json.is_file():
        return ""
    try:
        data = json.loads(payout_json.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return str(data.get("address") or "").strip()
    except Exception:
        return ""
    return ""


class _MinerProcessError(RuntimeError):
    """Raised ONLY when the qwork-rocm-miner.exe child process itself fails/exits."""


def _format_stdin_param(val: Any) -> str:
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"))
    if isinstance(val, bool):
        return "true" if val else "false"
    if val is None:
        return "null"
    return str(val)


def run_qwencoin_cli_stdin(
    method: str,
    params: list[Any] | None = None,
    *,
    cli_exe: Path = QWENCOIN_CLI_EXE,
    datadir: Path = QWENCOIN_DATADIR,
    rpcport: int = QWENCOIN_RPC_PORT,
    timeout: float = 20.0,
) -> Any:
    """Invoke `qwencoin-cli.exe -stdin <method>` piping ALL params via stdin (never CLI argv).

    Completely avoids Windows' 32,767-char CreateProcess command-line limit (`WinError 206`)
    even for multi-MB `submitblock` payloads.
    """
    cmd = [
        str(cli_exe),
        f"-datadir={datadir}",
        f"-rpcport={int(rpcport)}",
        "-stdin",
        str(method),
    ]
    param_list = list(params) if params is not None else []
    stdin_text = ("\n".join(_format_stdin_param(p) for p in param_list) + "\n") if param_list else ""
    r = subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=_CREATE_NO_WINDOW,
    )
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip()
        raise RuntimeError(f"qwencoin-cli -stdin {method} failed (rc={r.returncode}): {detail[:240]}")
    out = r.stdout.strip()
    if not out:
        return ""
    try:
        return json.loads(out)
    except ValueError:
        return out


def rpc_call(
    method: str,
    params: list[Any] | None = None,
    *,
    datadir: Path = QWENCOIN_DATADIR,
    rpcport: int = QWENCOIN_RPC_PORT,
    timeout: float = 20.0,
    cli_exe: Path = QWENCOIN_CLI_EXE,
) -> Any:
    """Direct Bitcoin/Qwencoin Core HTTP JSON-RPC 1.0 using `{datadir}/.cookie`, with `-stdin` fallback.

    Reads `.cookie` fresh on each call (handles `qwencoind` restarts automatically, never logs secrets),
    supports arbitrarily large `submitblock` payloads (zero Windows `WinError 206`), and falls back to
    `qwencoin-cli.exe -stdin <method>` (never passing params on argv) if `.cookie` is absent or auth fails.
    """
    param_list = list(params) if params is not None else []
    cookie_path = Path(datadir) / ".cookie"
    cookie_val = ""
    try:
        if cookie_path.is_file():
            cookie_val = cookie_path.read_text(encoding="utf-8").strip()
    except OSError:
        cookie_val = ""

    if cookie_val:
        url = f"http://127.0.0.1:{int(rpcport)}/"
        auth_b64 = base64.b64encode(cookie_val.encode("utf-8")).decode("ascii")
        body = json.dumps(
            {"jsonrpc": "1.0", "id": "idle-miner", "method": str(method), "params": param_list},
            separators=(",", ":"),
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Basic {auth_b64}",
                "Content-Type": "text/plain",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_body = resp.read().decode("utf-8", "replace")
            obj = json.loads(raw_body) if raw_body.strip() else {}
            if isinstance(obj, dict):
                if obj.get("error") is not None:
                    err = obj["error"]
                    if isinstance(err, dict):
                        raise RuntimeError(
                            f"RPC {method} error {err.get('code')}: {str(err.get('message') or '')[:200]}"
                        )
                    raise RuntimeError(f"RPC {method} error: {str(err)[:200]}")
                return obj.get("result")
            return obj
        except urllib.error.HTTPError as he:
            try:
                # 401/403 -> fall back to -stdin CLI (e.g., rpcuser/rpcpassword config instead of .cookie)
                if he.code in (401, 403):
                    pass
                else:
                    err_txt = ""
                    try:
                        err_txt = he.read().decode("utf-8", "replace")
                    except Exception:
                        err_txt = ""
                    try:
                        err_obj = json.loads(err_txt) if err_txt.strip() else {}
                    except ValueError:
                        err_obj = {}
                    if isinstance(err_obj, dict) and err_obj.get("error") is not None:
                        err = err_obj["error"]
                        if isinstance(err, dict):
                            raise RuntimeError(
                                f"RPC {method} error {err.get('code')}: {str(err.get('message') or '')[:200]}"
                            ) from None
                        raise RuntimeError(f"RPC {method} error: {str(err)[:200]}") from None
                    raise RuntimeError(f"RPC {method} HTTP {he.code}: {err_txt[:200]}") from None
            finally:
                try:
                    he.close()
                except Exception:
                    pass
        except (urllib.error.URLError, OSError, TimeoutError) as ue:
            # Connection/transport failure: fall back to -stdin CLI if available, else raise clean error
            if not Path(cli_exe).is_file():
                raise RuntimeError(f"RPC {method} couldn't connect: {ue}") from None

    return run_qwencoin_cli_stdin(
        str(method),
        param_list,
        cli_exe=cli_exe,
        datadir=datadir,
        rpcport=rpcport,
        timeout=timeout,
    )


def run_qwencoin_cli(
    *args: str,
    cli_exe: Path = QWENCOIN_CLI_EXE,
    datadir: Path = QWENCOIN_DATADIR,
    rpcport: int = QWENCOIN_RPC_PORT,
    timeout: float = 20.0,
) -> Any:
    """Backward-compatible helper delegating to `-stdin` CLI (never passes params on argv)."""
    if not args:
        raise ValueError("missing RPC method")
    return run_qwencoin_cli_stdin(
        str(args[0]),
        list(args[1:]),
        cli_exe=cli_exe,
        datadir=datadir,
        rpcport=rpcport,
        timeout=timeout,
    )


def resolve_script_pubkey(
    payout_addr: str,
    *,
    rpc_fn: Callable[..., Any] | None = None,
    cli_fn: Callable[..., Any] | None = None,
) -> bytes:
    """Resolve `scriptPubKey` via wallet-free `validateaddress <payout_addr>`.

    NEVER uses `getaddressinfo`, which fails with `-19` when multiple wallets
    (`farm`, `fun`, `post`) are loaded simultaneously on `qwencoind`.
    """
    addr = (payout_addr or "").strip()
    if not addr:
        raise ValueError("empty payout address")
    if rpc_fn is not None:
        info = rpc_fn("validateaddress", [addr], timeout=15.0)
    elif cli_fn is not None:
        info = cli_fn("validateaddress", addr, timeout=15.0)
    else:
        info = rpc_call("validateaddress", [addr], timeout=15.0)
    if not isinstance(info, dict) or not info.get("isvalid"):
        raise ValueError(f"invalid payout address {addr!r}: {info!r}")
    spk_hex = str(info.get("scriptPubKey") or "").strip()
    if not spk_hex:
        raise ValueError(f"validateaddress returned no scriptPubKey for {addr!r}")
    return bytes.fromhex(spk_hex)


def fetch_swarm_roster(url: str = ROSTER_URL, timeout: float = 1.5) -> dict[str, Any] | None:
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            obj = json.loads(resp.read().decode("utf-8", "replace"))
            return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def read_p4i_status(path: Path = P4I_STATUS_PATH) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def has_external_rocm_miner(own_child_pid: int | None = None) -> bool:
    """Return True if another `qwork-rocm-miner.exe` (not owned by this process) is running."""
    try:
        r = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq qwork-rocm-miner.exe", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if r.returncode != 0:
            return False
        for line in r.stdout.splitlines():
            s = line.strip()
            if not s or "qwork-rocm-miner.exe" not in s.lower():
                continue
            parts = [p.strip().strip('"') for p in s.split(",")]
            if len(parts) >= 2 and parts[1].isdigit():
                pid = int(parts[1])
                if own_child_pid is None or pid != own_child_pid:
                    return True
    except Exception:
        return False
    return False


def write_miner_status(status: dict[str, Any], path: Path = STATUS_PATH) -> None:
    payload = dict(status)
    payload["updated_utc"] = utc_now()
    text = json.dumps(payload, indent=2)
    tmp = path.with_name(f"{path.stem}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            path.write_text(text, encoding="utf-8")
        except OSError:
            pass


def build_miner_cmd(
    *,
    miner_exe: Path = ROCM_MINER_EXE,
    weights_bin: Path = QWORK_BIN,
    mode: str = GPU_MODE,
    batch: int = GPU_BATCH,
) -> list[str]:
    return [
        str(miner_exe),
        "--weights",
        str(weights_bin),
        "--mode",
        str(mode),
        "--batch",
        str(int(batch)),
        "--serve-mine",
    ]


def _stop_child_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if proc.stdin is not None:
            proc.stdin.write("QUIT\n")
            proc.stdin.flush()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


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


def _start_gpu_miner_proc(
    miner_exe: Path,
    weights_bin: Path,
    mode: str,
    batch: int,
) -> subprocess.Popen[str]:
    env = os.environ.copy()
    rocm_bins = find_rocm_bins()
    if rocm_bins:
        env["PATH"] = ";".join(rocm_bins) + ";" + env.get("PATH", "")
    cmd = build_miner_cmd(miner_exe=miner_exe, weights_bin=weights_bin, mode=mode, batch=batch)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
        creationflags=_CREATE_NO_WINDOW,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if ready != "READY":
        err = ""
        try:
            if proc.stderr is not None:
                err = proc.stderr.read(400)
        except Exception:
            pass
        _stop_child_proc(proc)
        raise RuntimeError(f"qwork-rocm-miner failed to start ({ready!r}): {err[:240]}")
    print(f"[idle-miner] ROCm GPU miner READY (pid={proc.pid}, mode={mode}, batch={batch})", flush=True)
    return proc


def run_miner_loop(
    *,
    miner_exe: Path = ROCM_MINER_EXE,
    weights_bin: Path = QWORK_BIN,
    cli_exe: Path = QWENCOIN_CLI_EXE,
    datadir: Path = QWENCOIN_DATADIR,
    rpcport: int = QWENCOIN_RPC_PORT,
    payout_json: Path = PAYOUT_JSON,
    roster_url: str = ROSTER_URL,
    p4i_status_path: Path = P4I_STATUS_PATH,
    status_path: Path = STATUS_PATH,
    stop_file: Path = STOP_FILE,
    no_miner_file: Path = NO_MINER_FILE,
    gpu_mode: str = GPU_MODE,
    gpu_batch: int = GPU_BATCH,
    gpu_burst: int = GPU_BURST,
    min_free_ram_gib: float = MIN_FREE_RAM_GIB,
    dry_run: bool = False,
    max_bursts: int = 0,
    stop_event: threading.Event | None = None,
) -> int:
    ev = stop_event or threading.Event()
    status: dict[str, Any] = {
        "running": False,
        "status": "starting",
        "yield_reason": "",
        "last_hps": 0.0,
        "blocks_found": 0,
        "blocks_accepted": 0,
        "total_nonces": 0,
        "last_height": 0,
        "payout_address": "",
        "gpu_mode": gpu_mode,
        "gpu_batch": int(gpu_batch),
        "gpu_burst": int(gpu_burst),
        "free_ram_gib": round(free_ram_gib(), 2),
        "pid": os.getpid(),
        "reused_iq4_supervisor": _REUSED_IQ4_FARM_SUPERVISOR,
        "last_error": "",
    }
    write_miner_status(status, status_path)

    if not miner_exe.is_file():
        status["status"] = "missing_miner_binary"
        status["last_error"] = f"miner not found: {miner_exe}"
        write_miner_status(status, status_path)
        print(f"[idle-miner] {status['last_error']}", flush=True)
        return 0
    if not weights_bin.is_file():
        status["status"] = "missing_qwork_weights"
        status["last_error"] = f"weights not found: {weights_bin}"
        write_miner_status(status, status_path)
        print(f"[idle-miner] {status['last_error']}", flush=True)
        return 0

    def _rpc(method: str, params: list[Any] | None = None, *, timeout: float = 20.0) -> Any:
        return rpc_call(
            method,
            params,
            datadir=datadir,
            rpcport=rpcport,
            timeout=timeout,
            cli_exe=cli_exe,
        )

    proc: subprocess.Popen[str] | None = None
    payout_addr = ""
    payout_spk: bytes | None = None
    extra_nonce = int(time.time()) & 0xFFFFFFFF
    fails = 0
    bursts_done = 0
    last_ext_check = 0.0
    ext_miner = False
    last_log_t = 0.0

    try:
        while not ev.is_set():
            if max_bursts > 0 and bursts_done >= max_bursts:
                break

            stop_req = stop_file.is_file()
            no_miner_req = no_miner_file.is_file()
            if stop_req or no_miner_req:
                status["running"] = False
                status["status"] = "no_miner" if no_miner_req else "stopped"
                status["yield_reason"] = "no_miner" if no_miner_req else "stop_file"
                write_miner_status(status, status_path)
                print(f"[idle-miner] stopping ({status['status']})", flush=True)
                break

            now_m = time.monotonic()
            if now_m - last_ext_check >= 10.0 or proc is None:
                own_pid = proc.pid if (proc is not None and proc.poll() is None) else None
                ext_miner = has_external_rocm_miner(own_child_pid=own_pid)
                last_ext_check = now_m

            roster = fetch_swarm_roster(roster_url, timeout=1.5)
            p4i_st = read_p4i_status(p4i_status_path)
            ram_now = free_ram_gib()
            status["free_ram_gib"] = round(ram_now, 2)

            yield_now, reason = should_yield(
                roster,
                p4i_st,
                ram_now,
                min_free_ram_gib=min_free_ram_gib,
                stop_requested=stop_req,
                no_miner=no_miner_req,
                external_miner_active=ext_miner,
            )
            if yield_now:
                if reason == "external_miner":
                    _stop_child_proc(proc)
                    proc = None
                    st_label = "yielding_external_miner"
                else:
                    st_label = "yielding_llm"
                if status.get("status") != st_label or status.get("yield_reason") != reason:
                    print(f"[idle-miner] {st_label} (reason={reason}, free_ram={ram_now:.1f} GiB)", flush=True)
                status["running"] = False
                status["status"] = st_label
                status["yield_reason"] = reason
                write_miner_status(status, status_path)
                ev.wait(YIELD_POLL_INTERVAL_S)
                continue

            try:
                if payout_spk is None:
                    addr = load_payout_address(payout_json)
                    if not addr:
                        status["running"] = False
                        status["status"] = "waiting_payout"
                        status["yield_reason"] = ""
                        status["last_error"] = f"no address in {payout_json}"
                        write_miner_status(status, status_path)
                        ev.wait(5.0)
                        continue
                    payout_spk = resolve_script_pubkey(addr, rpc_fn=_rpc)
                    payout_addr = addr
                    status["payout_address"] = payout_addr
                    status["last_error"] = ""
                    print(f"[idle-miner] resolved payout {payout_addr} via validateaddress", flush=True)

                bc_now = _rpc("getblockchaininfo", [], timeout=15.0)
                if isinstance(bc_now, dict) and int(bc_now.get("blocks", 0)) < int(bc_now.get("headers", 0)):
                    status["running"] = False
                    status["status"] = f"catching_tip_{bc_now.get('blocks')}/{bc_now.get('headers')}"
                    status["yield_reason"] = ""
                    write_miner_status(status, status_path)
                    ev.wait(2.0)
                    continue

                tmpl = _rpc("getblocktemplate", [{"rules": ["segwit"]}], timeout=20.0)
                if not isinstance(tmpl, dict) or "height" not in tmpl:
                    raise RuntimeError(f"unexpected getblocktemplate response: {str(tmpl)[:120]}")

                # Final pre-burst yield check right after RPC so an arriving LLM turn gets 100% GPU immediately.
                roster2 = fetch_swarm_roster(roster_url, timeout=1.0)
                p4i_st2 = read_p4i_status(p4i_status_path)
                ram2 = free_ram_gib()
                yield2, reason2 = should_yield(
                    roster2,
                    p4i_st2,
                    ram2,
                    min_free_ram_gib=min_free_ram_gib,
                    stop_requested=stop_file.is_file(),
                    no_miner=no_miner_file.is_file(),
                    external_miner_active=ext_miner,
                )
                if yield2:
                    status["running"] = False
                    status["status"] = "yielding_llm" if reason2 not in ("stop_file", "no_miner") else reason2
                    status["yield_reason"] = reason2
                    status["free_ram_gib"] = round(ram2, 2)
                    write_miner_status(status, status_path)
                    ev.wait(YIELD_POLL_INTERVAL_S)
                    continue

                if proc is None or proc.poll() is not None:
                    try:
                        proc = _start_gpu_miner_proc(miner_exe, weights_bin, gpu_mode, gpu_batch)
                    except Exception as me:
                        raise _MinerProcessError(str(me)) from me

                height = int(tmpl["height"])
                bits_hex = str(tmpl["bits"])
                extra_nonce += 1
                header76, block_tail = build_coinbase_and_block(tmpl, payout_spk, extra_nonce, tag=COINBASE_TAG)

                assert proc.stdin is not None and proc.stdout is not None
                t0 = time.monotonic()
                try:
                    proc.stdin.write(f"{header76.hex()} {bits_hex} 0 {int(gpu_burst)}\n")
                    proc.stdin.flush()
                    resp_line = proc.stdout.readline()
                except Exception as ioe:
                    raise _MinerProcessError(f"ROCm miner pipe I/O error: {ioe}") from ioe
                dt = max(time.monotonic() - t0, 1e-6)

                parsed = parse_miner_response(resp_line, default_nonces=gpu_burst, elapsed_s=dt)
                kind = parsed["kind"]
                if kind == "error":
                    raise _MinerProcessError(f"ROCm miner error: {parsed.get('error')}")

                fails = 0
                bursts_done += 1
                status["last_error"] = ""
                status["yield_reason"] = ""

                if kind == "hit":
                    win_nonce = int(parsed["nonce"])
                    block_hex = (header76 + struct.pack("<I", win_nonce) + block_tail).hex()
                    status["running"] = True
                    status["blocks_found"] = int(status["blocks_found"]) + 1
                    status["last_height"] = height
                    status["status"] = f"hit_height_{height}"
                    write_miner_status(status, status_path)
                    print(
                        f"[idle-miner] BLOCK HIT! height={height} nonce={win_nonce} powhash={parsed['powhash_display']}",
                        flush=True,
                    )
                    if not dry_run:
                        try:
                            sub = _rpc("submitblock", [block_hex], timeout=180.0)
                            accepted = (sub == "" or sub is None)
                            if accepted:
                                status["blocks_accepted"] = int(status["blocks_accepted"]) + 1
                            status["status"] = "mining" if accepted else f"submit_{str(sub)[:40]}"
                            write_miner_status(status, status_path)
                            print(f"[idle-miner] submitblock height={height} -> {sub!r} (accepted={accepted})", flush=True)
                        except Exception as se:
                            status["last_error"] = f"submitblock height={height}: {str(se)[:120]}"
                            write_miner_status(status, status_path)
                            print(f"[idle-miner] {status['last_error']}", flush=True)
                elif kind == "scan_done":
                    scanned = int(parsed["nonces"])
                    hps = float(parsed["throughput_hps"])
                    status["running"] = True
                    status["last_hps"] = round(hps, 2)
                    status["total_nonces"] = int(status["total_nonces"]) + scanned
                    status["last_height"] = height
                    status["status"] = "mining"
                    write_miner_status(status, status_path)
                    if time.monotonic() - last_log_t >= 30.0:
                        last_log_t = time.monotonic()
                        print(
                            f"[idle-miner] height={height} bits={bits_hex} | {hps:,.1f} H/s | "
                            f"nonces={status['total_nonces']:,} | accepted={status['blocks_accepted']}/{status['blocks_found']}",
                            flush=True,
                        )
            except Exception as e:
                fails += 1
                msg = str(e)
                low = msg.lower()
                miner_broken = isinstance(e, _MinerProcessError) or (proc is not None and proc.poll() is not None)
                if (not miner_broken) and (
                    "downloading" in low or "initial sync" in low or "not connected" in low or "couldn't connect" in low
                ):
                    status["running"] = False
                    status["status"] = "waiting_sync"
                    status["last_error"] = msg[:160]
                    write_miner_status(status, status_path)
                    ev.wait(5.0)
                else:
                    delay = min(60.0, 3.0 * (2 ** min(fails - 1, 5)))
                    status["running"] = False
                    status["status"] = f"error: {msg[:80]}"
                    status["last_error"] = msg[:180]
                    write_miner_status(status, status_path)
                    print(f"[idle-miner] exception (retry in {delay:.0f}s): {msg[:200]}", flush=True)
                    # Only tear down/restart qwork-rocm-miner.exe if the miner child itself failed/exited;
                    # transient getblockchaininfo/getblocktemplate RPC hiccups keep the warm GPU miner alive!
                    if miner_broken:
                        _stop_child_proc(proc)
                        proc = None
                    ev.wait(delay)
    finally:
        _stop_child_proc(proc)
        if status.get("status") not in ("stopped", "no_miner"):
            status["running"] = False
            status["status"] = "stopped"
            write_miner_status(status, status_path)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--miner", type=Path, default=ROCM_MINER_EXE)
    ap.add_argument("--weights", type=Path, default=QWORK_BIN)
    ap.add_argument("--cli", type=Path, default=QWENCOIN_CLI_EXE)
    ap.add_argument("--datadir", type=Path, default=QWENCOIN_DATADIR)
    ap.add_argument("--rpcport", type=int, default=QWENCOIN_RPC_PORT)
    ap.add_argument("--payout-json", type=Path, default=PAYOUT_JSON)
    ap.add_argument("--roster-url", type=str, default=ROSTER_URL)
    ap.add_argument("--mode", choices=("int8", "fp32"), default=GPU_MODE)
    ap.add_argument("--batch", type=int, default=GPU_BATCH)
    ap.add_argument("--burst", type=int, default=GPU_BURST)
    ap.add_argument("--min-free-ram", type=float, default=MIN_FREE_RAM_GIB)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--max-bursts", type=int, default=0)
    args = ap.parse_args()

    lock_fh = _acquire_singleton_lock(LOCK_FILE)
    if lock_fh is None:
        print("[idle-miner] another idle_rocm_miner.py instance holds the lock; exiting.", flush=True)
        return 0

    stop_ev = threading.Event()

    def _on_sig(signum: int, _frame: Any) -> None:
        print(f"[idle-miner] received signal {signum}; shutting down cleanly...", flush=True)
        stop_ev.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_sig)
        except Exception:
            pass

    try:
        return run_miner_loop(
            miner_exe=args.miner,
            weights_bin=args.weights,
            cli_exe=args.cli,
            datadir=args.datadir,
            rpcport=args.rpcport,
            payout_json=args.payout_json,
            roster_url=args.roster_url,
            gpu_mode=args.mode,
            gpu_batch=args.batch,
            gpu_burst=args.burst,
            min_free_ram_gib=args.min_free_ram,
            dry_run=args.dry_run,
            max_bursts=args.max_bursts,
            stop_event=stop_ev,
        )
    finally:
        try:
            lock_fh.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
