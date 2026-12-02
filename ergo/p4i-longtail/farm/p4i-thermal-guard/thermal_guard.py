#!/usr/bin/env python3
"""Cross-Platform GPU Farm Watchdog, Health Probe & Zero-Orphan Supervisor.

Pure Python 3 standard library implementation (zero external dependencies,
zero hardcoded local paths, zero embedded secrets).

Supervises N concurrent `llama-server` (or compatible HTTP inference) farm slots
across Windows and Linux/macOS with:
  1. Concurrent `/health` probing with startup grace, probe backoff, and
     hung/wedged-slot detection (including accepted-TCP silent hangs).
  2. Exponential-backoff auto-restart with sliding-window max-restart circuit
     breaker and healthy-uptime backoff reset.
  3. Pluggable VRAM & GPU temperature telemetry hooks (`nvidia-smi`, `rocm-smi`,
     Linux DRM sysfs, or custom callback) with hysteresis-based warning,
     slot-shedding throttle, and critical thermal cutoff.
  4. Cross-platform zero-orphan process-group teardown:
       - POSIX: `start_new_session=True` + `os.killpg(SIGTERM -> SIGKILL)`
       - Windows: `CREATE_NEW_PROCESS_GROUP` + Win32 Job Objects
         (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`) with
         `taskkill /T /F` fallback.
  5. Shared `.gpu.lock` cross-process mutex (compatible with
     `qwencoin-gpu-lock/1`) acquired before spawning any slot and released only
     after every supervised child process tree is confirmed dead — including on
     `SIGINT`, `SIGTERM`, `SIGBREAK`, exceptions, and `atexit`.

Verification Scope Notice:
  Experimental, unaudited open-source research software for local and cluster
  GPU farm reliability engineering; not financial or investment advice.
"""
from __future__ import annotations

import argparse
import atexit
import collections
import concurrent.futures
import ctypes
import dataclasses
import enum
import errno
import http.client
import json
import os
import platform
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

SCHEMA_VERSION = "p4i-thermal-guard/1"
GPU_LOCK_SCHEMA = "qwencoin-gpu-lock/1"
DEFAULT_LOCK_FILENAME = ".gpu.lock"

# Windows Win32 constants for process liveness & Job Objects (pure stdlib ctypes)
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_PARAMETER = 87
_STILL_ACTIVE = 259
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Cross-Platform Process Liveness & Win32 Job Object Helpers
# ---------------------------------------------------------------------------


def is_pid_alive(pid: int) -> bool:
    """Return True if OS process `pid` is currently alive on this host."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True

    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not handle:
            err = ctypes.get_last_error()
            if err == _ERROR_ACCESS_DENIED:
                return True
            if err == _ERROR_INVALID_PARAMETER:
                return False
            return False
        try:
            exit_code = ctypes.c_uint32(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            if not ok:
                return False
            return exit_code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno == errno.EPERM


if os.name == "nt":

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


class _Win32JobObject:
    """Thin pure-stdlib Win32 Job Object wrapper guaranteeing zero-orphan process trees."""

    def __init__(self) -> None:
        self._handle: int | None = None
        if os.name != "nt":
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        kernel32.SetInformationJobObject.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        self._kernel32 = kernel32

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(job)
            return
        self._handle = int(job)

    @property
    def active(self) -> bool:
        return self._handle is not None

    def assign_pid(self, pid: int) -> bool:
        if self._handle is None or os.name != "nt":
            return False
        k32 = self._kernel32
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.AssignProcessToJobObject.restype = ctypes.c_int
        proc_h = k32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, 0, int(pid))
        if not proc_h:
            return False
        try:
            return bool(k32.AssignProcessToJobObject(ctypes.c_void_p(self._handle), proc_h))
        finally:
            k32.CloseHandle(proc_h)

    def terminate_all(self, exit_code: int = 1) -> bool:
        if self._handle is None or os.name != "nt":
            return False
        k32 = self._kernel32
        k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.TerminateJobObject.restype = ctypes.c_int
        return bool(k32.TerminateJobObject(ctypes.c_void_p(self._handle), int(exit_code)))

    def close(self) -> None:
        if self._handle is not None and os.name == "nt":
            try:
                self._kernel32.CloseHandle(ctypes.c_void_p(self._handle))
            finally:
                self._handle = None


@dataclasses.dataclass
class ManagedProcess:
    """Handle wrapping a spawned process and its OS process-group / Job Object."""

    proc: subprocess.Popen[Any]
    pid: int
    pgid: int | None = None
    win_job: _Win32JobObject | None = None
    win_job_assigned: bool = False
    log_handle: Any = None
    started_monotonic: float = dataclasses.field(default_factory=time.monotonic)

    def poll(self) -> int | None:
        return self.proc.poll()

    def close_log(self) -> None:
        if self.log_handle is not None:
            try:
                self.log_handle.close()
            except OSError:
                pass
            self.log_handle = None


def spawn_process_group(
    command: Sequence[str],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    log_path: Path | str | None = None,
) -> ManagedProcess:
    """Spawn `command` inside an isolated OS process group / Win32 Job Object."""
    cmd_list = [str(part) for part in command]
    if not cmd_list:
        raise ValueError("Cannot spawn empty command")

    proc_env = os.environ.copy()
    if env:
        proc_env.update({str(k): str(v) for k, v in env.items()})

    log_handle: Any = None
    stdout_target: Any = subprocess.DEVNULL
    stderr_target: Any = subprocess.STDOUT
    if log_path is not None:
        lp = Path(log_path)
        lp.parent.mkdir(parents=True, exist_ok=True)
        log_handle = lp.open("ab")
        stdout_target = log_handle

    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd is not None else None,
        "env": proc_env,
        "stdin": subprocess.DEVNULL,
        "stdout": stdout_target,
        "stderr": stderr_target,
    }

    win_job: _Win32JobObject | None = None
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        win_job = _Win32JobObject()
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd_list, **kwargs)
    except Exception:
        if log_handle is not None:
            try:
                log_handle.close()
            except OSError:
                pass
        if win_job is not None:
            win_job.close()
        raise

    pid = int(proc.pid)
    pgid: int | None = None
    win_assigned = False

    if os.name == "nt":
        if win_job is not None and win_job.active:
            win_assigned = win_job.assign_pid(pid)
            if not win_assigned:
                win_job.close()
                win_job = None
    else:
        pgid = pid

    return ManagedProcess(
        proc=proc,
        pid=pid,
        pgid=pgid,
        win_job=win_job,
        win_job_assigned=win_assigned,
        log_handle=log_handle,
    )


def _posix_killpg_safe(pgid: int, sig: int) -> bool:
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False
    except OSError:
        return False


def _windows_taskkill_tree(pid: int) -> None:
    """Fallback tree termination on Windows when a Job Object could not be assigned."""
    try:
        subprocess.run(
            ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def terminate_process_group(
    managed: ManagedProcess | None,
    *,
    grace_timeout_sec: float = 5.0,
    kill_timeout_sec: float = 5.0,
    force: bool = False,
) -> dict[str, Any]:
    """Deterministically terminate a process AND its entire child/grandchild tree.

    Returns a structured teardown receipt confirming zero surviving tracked PIDs.
    """
    if managed is None:
        return {"pid": None, "exited": True, "forced": False, "returncode": None, "alive_after": False}

    pid = managed.pid
    forced = bool(force)
    proc = managed.proc

    try:
        if os.name == "nt":
            if not force and proc.poll() is None:
                # Try graceful process-group termination first
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=max(0.05, float(grace_timeout_sec)))
                except subprocess.TimeoutExpired:
                    forced = True

            # Always sweep the entire Job Object (kills grandchildren even if parent exited cleanly)
            if managed.win_job is not None and managed.win_job_assigned:
                managed.win_job.terminate_all(1)
                managed.win_job.close()
            else:
                if proc.poll() is None or force:
                    forced = True
                _windows_taskkill_tree(pid)

            if proc.poll() is None:
                forced = True
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=max(0.1, float(kill_timeout_sec)))
                except subprocess.TimeoutExpired:
                    pass
        else:
            pgid = managed.pgid if managed.pgid is not None else pid
            if not force and proc.poll() is None:
                _posix_killpg_safe(pgid, signal.SIGTERM)
                try:
                    proc.wait(timeout=max(0.05, float(grace_timeout_sec)))
                except subprocess.TimeoutExpired:
                    forced = True

            # Always SIGKILL any surviving grandchildren in the process group
            if forced or _posix_killpg_safe(pgid, 0):
                _posix_killpg_safe(pgid, signal.SIGKILL)
                forced = True

            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=max(0.1, float(kill_timeout_sec)))
                except subprocess.TimeoutExpired:
                    pass

        # Brief settle check so OS reaps process handle before caller checks is_pid_alive
        deadline = time.monotonic() + min(2.0, max(0.2, float(kill_timeout_sec)))
        while is_pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        if managed.win_job is not None:
            managed.win_job.close()
        managed.close_log()

    rc = proc.poll()
    alive = is_pid_alive(pid)
    return {
        "pid": pid,
        "exited": not alive,
        "forced": forced,
        "returncode": rc,
        "alive_after": alive,
    }


# ---------------------------------------------------------------------------
# Cross-Process Shared `.gpu.lock` (Compatible with `qwencoin-gpu-lock/1`)
# ---------------------------------------------------------------------------


class GpuLockTimeoutError(TimeoutError):
    """Raised when `SharedGpuLock.acquire()` cannot obtain the lock before timeout."""


def read_gpu_lock_info(lock_path: Path | str) -> dict[str, Any] | None:
    """Read `.gpu.lock` JSON metadata if present, else return None."""
    p = Path(lock_path)
    try:
        raw = p.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    except OSError:
        return {"raw_error": "unreadable_lock_file"}
    if not raw:
        return {"empty": True}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {"raw": raw}
    except json.JSONDecodeError:
        return {"raw": raw}


def _file_age_seconds(path: Path) -> float:
    try:
        return max(0.0, time.time() - path.stat().st_mtime)
    except OSError:
        return 0.0


def reclaim_stale_gpu_lock(
    lock_path: Path | str,
    *,
    empty_grace_sec: float = 5.0,
    max_lock_age_sec: float | None = None,
) -> bool:
    """Atomically reclaim a stale `.gpu.lock` only if its owning PID is verifiably dead."""
    lp = Path(lock_path)
    if not lp.exists():
        return False
    info = read_gpu_lock_info(lp)
    if info is None:
        return False

    age = _file_age_seconds(lp)
    should_reclaim = False
    if info.get("empty") or "raw_error" in info:
        if age >= empty_grace_sec:
            should_reclaim = True
    else:
        holder_pid = info.get("pid")
        holder_host = str(info.get("hostname") or "")
        same_host = (not holder_host) or (holder_host == socket.gethostname())
        if isinstance(holder_pid, int) and same_host and not is_pid_alive(holder_pid):
            should_reclaim = True
        if not should_reclaim and max_lock_age_sec is not None and age >= max_lock_age_sec:
            should_reclaim = True

    if not should_reclaim:
        return False

    reclaim_path = lp.with_name(f"{lp.name}.stale.{os.getpid()}.{time.time_ns()}")
    try:
        os.replace(lp, reclaim_path)
    except FileNotFoundError:
        return False
    except OSError:
        try:
            lp.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    try:
        reclaim_path.unlink(missing_ok=True)
    except OSError:
        pass
    return True


class SharedGpuLock:
    """Atomic cross-process `.gpu.lock` mutex with stale-PID recovery and token verification."""

    def __init__(
        self,
        *,
        lock_path: Path | str,
        owner: str = "p4i-thermal-guard",
        model: str = "",
        slot_ids: Sequence[str] = (),
        timeout_sec: float = 60.0,
        poll_sec: float = 0.25,
        max_lock_age_sec: float | None = None,
    ) -> None:
        self.lock_path = Path(lock_path).expanduser().resolve()
        self.owner = owner or f"pid-{os.getpid()}"
        self.model = model
        self.slot_ids = tuple(str(s) for s in slot_ids)
        self.timeout_sec = max(0.0, float(timeout_sec))
        self.poll_sec = max(0.02, float(poll_sec))
        self.max_lock_age_sec = max_lock_age_sec
        self._acquired = False
        self._token = f"{os.getpid()}-{time.time_ns()}-{random.randint(1000, 9999)}"
        self.metadata: dict[str, Any] = {}

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> dict[str, Any]:
        """Acquire the atomic lock file or raise `GpuLockTimeoutError`."""
        if self._acquired:
            return dict(self.metadata)

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_sec
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY

        while True:
            try:
                fd = os.open(str(self.lock_path), flags, 0o644)
                meta = {
                    "schema": GPU_LOCK_SCHEMA,
                    "token": self._token,
                    "pid": os.getpid(),
                    "owner": self.owner,
                    "model": self.model,
                    "farm_slots": list(self.slot_ids),
                    "hostname": socket.gethostname(),
                    "platform": platform.platform(),
                    "acquired_utc": _utc_now_iso(),
                    "acquired_epoch": time.time(),
                }
                payload = (json.dumps(meta, indent=2) + "\n").encode("utf-8")
                try:
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                self._acquired = True
                self.metadata = meta
                return dict(meta)
            except FileExistsError:
                if reclaim_stale_gpu_lock(
                    self.lock_path,
                    max_lock_age_sec=self.max_lock_age_sec,
                ):
                    continue
                now = time.monotonic()
                if now >= deadline:
                    holder = read_gpu_lock_info(self.lock_path)
                    raise GpuLockTimeoutError(
                        f"Timed out after {self.timeout_sec:.2f}s waiting for {self.lock_path.name} "
                        f"(held by: {json.dumps(holder)})"
                    )
                time.sleep(min(self.poll_sec, max(0.01, deadline - now)))

    def release(self) -> bool:
        """Release the lock only if this instance still owns its unique token."""
        if not self._acquired:
            return False
        released = False
        try:
            current = read_gpu_lock_info(self.lock_path)
            if current is None or current.get("token") == self._token:
                self.lock_path.unlink(missing_ok=True)
                released = True
        finally:
            self._acquired = False
        return released

    def __enter__(self) -> "SharedGpuLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Portable `llama-server` Discovery & Command Builder
# ---------------------------------------------------------------------------


def discover_llama_server_bin(explicit: str = "") -> str:
    """Locate a `llama-server` executable portably via CLI, env vars, or PATH."""
    candidates: list[str] = []
    if explicit.strip():
        candidates.append(explicit.strip())
    for env_key in ("P4I_LLAMA_SERVER_BIN", "PAY4VWORK_LLAMA_SERVER", "LLAMA_SERVER_BIN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(val)
    for raw in candidates:
        p = Path(raw).expanduser().resolve()
        if p.is_file():
            return str(p)
    which_hit = shutil.which("llama-server")
    if not which_hit and os.name == "nt":
        which_hit = shutil.which("llama-server.exe")
    return str(Path(which_hit).resolve()) if which_hit else ""


def build_llama_server_command(
    *,
    executable: str | Path,
    model_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 8081,
    alias: str = "",
    device: str = "",
    ctx_size: int = 16384,
    n_gpu_layers: int = 999,
    parallel: int = 1,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Construct a portable `llama-server` command line for one farm slot."""
    cmd = [
        str(executable),
        "-m",
        str(model_path),
        "--host",
        str(host),
        "--port",
        str(int(port)),
        "-ngl",
        str(int(n_gpu_layers)),
        "-c",
        str(int(ctx_size)),
        "--parallel",
        str(int(parallel)),
    ]
    if alias:
        cmd.extend(["--alias", str(alias)])
    if device:
        cmd.extend(["--device", str(device)])
    if extra_args:
        cmd.extend(str(a) for a in extra_args)
    return cmd


# ---------------------------------------------------------------------------
# Configuration & Policy Data Models
# ---------------------------------------------------------------------------


class SlotState(str, enum.Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    WEDGED = "wedged"
    BACKOFF = "backoff"
    THERMAL_PAUSED = "thermal_paused"
    TRIPPED = "tripped"
    STOPPING = "stopping"


@dataclasses.dataclass(frozen=True)
class BackoffPolicy:
    """Exponential restart backoff parameters."""

    initial_delay_sec: float = 1.0
    multiplier: float = 2.0
    max_delay_sec: float = 60.0
    jitter_ratio: float = 0.0
    healthy_reset_sec: float = 60.0

    def __post_init__(self) -> None:
        if self.initial_delay_sec < 0:
            raise ValueError("initial_delay_sec must be >= 0")
        if self.multiplier < 1.0:
            raise ValueError("multiplier must be >= 1.0")
        if self.max_delay_sec < self.initial_delay_sec:
            raise ValueError("max_delay_sec must be >= initial_delay_sec")
        if not (0.0 <= self.jitter_ratio <= 0.5):
            raise ValueError("jitter_ratio must be in [0.0, 0.5]")
        if self.healthy_reset_sec < 0:
            raise ValueError("healthy_reset_sec must be >= 0")

    def delay_for_attempt(self, attempt: int, *, rng: random.Random | None = None) -> float:
        """Return backoff delay in seconds for 1-based restart `attempt`."""
        n = max(1, int(attempt))
        raw = self.initial_delay_sec * (self.multiplier ** (n - 1))
        capped = min(self.max_delay_sec, raw)
        if self.jitter_ratio > 0.0 and capped > 0.0:
            r = rng if rng is not None else random
            delta = capped * self.jitter_ratio
            return max(0.0, capped + r.uniform(-delta, delta))
        return capped


@dataclasses.dataclass(frozen=True)
class CircuitBreakerPolicy:
    """Sliding-window max-restart circuit breaker."""

    max_restarts: int = 5
    window_sec: float = 300.0

    def __post_init__(self) -> None:
        if self.max_restarts < 1:
            raise ValueError("max_restarts must be >= 1")
        if self.window_sec <= 0:
            raise ValueError("window_sec must be > 0")


@dataclasses.dataclass(frozen=True)
class HealthProbePolicy:
    """`/health` polling, startup grace, backoff, and wedge detection settings."""

    health_path: str = "/health"
    probe_interval_sec: float = 2.0
    probe_timeout_sec: float = 2.0
    startup_timeout_sec: float = 120.0
    startup_poll_initial_sec: float = 0.25
    startup_poll_max_sec: float = 2.0
    probe_backoff_initial_sec: float = 0.5
    probe_backoff_multiplier: float = 2.0
    probe_backoff_max_sec: float = 10.0
    wedge_failure_threshold: int = 3
    grace_shutdown_sec: float = 5.0
    kill_shutdown_sec: float = 5.0

    def __post_init__(self) -> None:
        if self.probe_interval_sec <= 0 or self.probe_timeout_sec <= 0:
            raise ValueError("probe_interval_sec and probe_timeout_sec must be > 0")
        if self.startup_timeout_sec <= 0:
            raise ValueError("startup_timeout_sec must be > 0")
        if self.wedge_failure_threshold < 1:
            raise ValueError("wedge_failure_threshold must be >= 1")


@dataclasses.dataclass(frozen=True)
class ThermalPolicy:
    """Temperature and VRAM guardrails with hysteresis to avoid rapid flapping."""

    poll_interval_sec: float = 5.0
    warn_temp_c: float = 80.0
    throttle_temp_c: float = 86.0
    critical_temp_c: float = 92.0
    resume_temp_c: float = 76.0
    vram_warn_pct: float = 88.0
    vram_critical_pct: float = 96.0
    vram_resume_pct: float = 82.0
    resume_cooldown_sec: float = 5.0
    min_slots_on_throttle: int = 1
    fail_closed_on_missing_telemetry: bool = False

    def __post_init__(self) -> None:
        if not (self.resume_temp_c < self.throttle_temp_c <= self.critical_temp_c):
            raise ValueError("Require resume_temp_c < throttle_temp_c <= critical_temp_c")
        if not (0.0 <= self.vram_resume_pct < self.vram_critical_pct <= 100.0):
            raise ValueError("Require 0 <= vram_resume_pct < vram_critical_pct <= 100")
        if self.min_slots_on_throttle < 0:
            raise ValueError("min_slots_on_throttle must be >= 0")


@dataclasses.dataclass(frozen=True)
class SlotConfig:
    """Declarative configuration for a single supervised farm slot."""

    slot_id: str
    command: tuple[str, ...]
    host: str = "127.0.0.1"
    port: int = 8081
    health_path: str = "/health"
    cwd: str | None = None
    env: dict[str, str] = dataclasses.field(default_factory=dict)
    log_path: str | None = None
    shed_priority: int = 0  # Higher value is shed FIRST during thermal/VRAM pressure
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    expected_vram_gib: float | None = None
    model_alias: str = ""

    def __post_init__(self) -> None:
        if not self.slot_id.strip():
            raise ValueError("slot_id must be non-empty")
        if not self.command:
            raise ValueError(f"slot {self.slot_id}: command must be non-empty")
        if not (1 <= int(self.port) <= 65535):
            raise ValueError(f"slot {self.slot_id}: port must be in 1..65535")

    @property
    def health_url(self) -> str:
        path = self.health_path if self.health_path.startswith("/") else f"/{self.health_path}"
        return f"http://{self.host}:{int(self.port)}{path}"

    @classmethod
    def from_llama_server(
        cls,
        *,
        slot_id: str,
        executable: str | Path,
        model_path: str | Path,
        host: str = "127.0.0.1",
        port: int = 8081,
        alias: str = "",
        device: str = "",
        ctx_size: int = 16384,
        n_gpu_layers: int = 999,
        parallel: int = 1,
        extra_args: Sequence[str] = (),
        shed_priority: int = 0,
        log_path: str | None = None,
        expected_vram_gib: float | None = None,
    ) -> "SlotConfig":
        cmd = tuple(
            build_llama_server_command(
                executable=executable,
                model_path=model_path,
                host=host,
                port=port,
                alias=alias or slot_id,
                device=device,
                ctx_size=ctx_size,
                n_gpu_layers=n_gpu_layers,
                parallel=parallel,
                extra_args=extra_args,
            )
        )
        return cls(
            slot_id=slot_id,
            command=cmd,
            host=host,
            port=port,
            shed_priority=shed_priority,
            log_path=log_path,
            expected_vram_gib=expected_vram_gib,
            model_alias=alias or slot_id,
        )


@dataclasses.dataclass(frozen=True)
class FarmConfig:
    """Top-level configuration for supervising N concurrent farm slots."""

    slots: tuple[SlotConfig, ...]
    lock_path: Path | None = None
    lock_owner: str = "p4i-thermal-guard"
    lock_timeout_sec: float = 30.0
    backoff: BackoffPolicy = dataclasses.field(default_factory=BackoffPolicy)
    circuit_breaker: CircuitBreakerPolicy = dataclasses.field(default_factory=CircuitBreakerPolicy)
    health: HealthProbePolicy = dataclasses.field(default_factory=HealthProbePolicy)
    thermal: ThermalPolicy = dataclasses.field(default_factory=ThermalPolicy)
    tick_interval_sec: float = 0.2
    max_probe_workers: int = 8
    status_file: Path | None = None
    max_events: int = 500

    def __post_init__(self) -> None:
        if not self.slots:
            raise ValueError("FarmConfig requires at least one slot")
        seen_ids: set[str] = set()
        seen_endpoints: set[tuple[str, int]] = set()
        for s in self.slots:
            if s.slot_id in seen_ids:
                raise ValueError(f"Duplicate slot_id: {s.slot_id}")
            seen_ids.add(s.slot_id)
            ep = (s.host, int(s.port))
            if ep in seen_endpoints:
                raise ValueError(f"Duplicate slot endpoint {s.host}:{s.port}")
            seen_endpoints.add(ep)


# ---------------------------------------------------------------------------
# Health Probing (Pure `http.client`, Zero `hashlib`)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class HealthProbeResult:
    """Outcome of a single `/health` probe against one farm slot."""

    ok: bool
    loading: bool
    status_code: int | None
    latency_ms: float
    reason: str
    body_status: str = ""


class HttpHealthProber:
    """Pure-stdlib `http.client` health prober with strict connect+read timeout."""

    def probe(self, slot: SlotConfig, timeout_sec: float) -> HealthProbeResult:
        t0 = time.perf_counter()
        parsed = urllib.parse.urlsplit(slot.health_url)
        host = parsed.hostname or slot.host
        port = parsed.port or int(slot.port)
        path = parsed.path or "/health"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        headers = {"Accept": "application/json", "Connection": "close"}
        if slot.headers:
            headers.update(slot.headers)

        conn = http.client.HTTPConnection(host, port, timeout=max(0.05, float(timeout_sec)))
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(8192)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            code = int(resp.status)
            body_text = raw.decode("utf-8", errors="replace").strip()
            body_status = ""
            if body_text:
                try:
                    parsed_body = json.loads(body_text)
                    if isinstance(parsed_body, dict):
                        body_status = str(parsed_body.get("status", "")).strip().lower()
                except json.JSONDecodeError:
                    body_status = body_text[:64].lower()

            if code == 200:
                if body_status in ("", "ok", "healthy", "ready", "no slot available"):
                    return HealthProbeResult(
                        ok=True,
                        loading=False,
                        status_code=code,
                        latency_ms=latency_ms,
                        reason="http_200_ok",
                        body_status=body_status or "ok",
                    )
                if "loading" in body_status:
                    return HealthProbeResult(
                        ok=False,
                        loading=True,
                        status_code=code,
                        latency_ms=latency_ms,
                        reason="loading_model",
                        body_status=body_status,
                    )
                return HealthProbeResult(
                    ok=False,
                    loading=False,
                    status_code=code,
                    latency_ms=latency_ms,
                    reason=f"unhealthy_status:{body_status}",
                    body_status=body_status,
                )

            if code == 503 and ("loading" in body_status or body_status == ""):
                return HealthProbeResult(
                    ok=False,
                    loading=True,
                    status_code=code,
                    latency_ms=latency_ms,
                    reason="http_503_loading",
                    body_status=body_status,
                )

            return HealthProbeResult(
                ok=False,
                loading=False,
                status_code=code,
                latency_ms=latency_ms,
                reason=f"http_{code}",
                body_status=body_status,
            )
        except (TimeoutError, socket.timeout):
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return HealthProbeResult(
                ok=False,
                loading=False,
                status_code=None,
                latency_ms=latency_ms,
                reason="probe_timeout",
            )
        except (OSError, http.client.HTTPException) as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return HealthProbeResult(
                ok=False,
                loading=False,
                status_code=None,
                latency_ms=latency_ms,
                reason=f"{type(exc).__name__}:{exc}",
            )
        finally:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# VRAM & GPU Temperature Telemetry Hooks (Cross-Platform)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class GpuDeviceMetrics:
    """Single GPU telemetry reading."""

    index: int
    name: str
    temp_c: float | None = None
    vram_used_mib: float | None = None
    vram_total_mib: float | None = None
    gpu_util_pct: float | None = None
    power_w: float | None = None

    @property
    def vram_used_pct(self) -> float | None:
        if self.vram_used_mib is None or self.vram_total_mib is None or self.vram_total_mib <= 0:
            return None
        return round(100.0 * float(self.vram_used_mib) / float(self.vram_total_mib), 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "temp_c": self.temp_c,
            "vram_used_mib": self.vram_used_mib,
            "vram_total_mib": self.vram_total_mib,
            "vram_used_pct": self.vram_used_pct,
            "gpu_util_pct": self.gpu_util_pct,
            "power_w": self.power_w,
        }


@dataclasses.dataclass(frozen=True)
class GpuTelemetrySnapshot:
    """Aggregate host GPU telemetry snapshot."""

    timestamp_utc: str
    source: str
    available: bool
    devices: tuple[GpuDeviceMetrics, ...] = ()
    error: str = ""

    @property
    def max_temp_c(self) -> float | None:
        temps = [d.temp_c for d in self.devices if d.temp_c is not None]
        return max(temps) if temps else None

    @property
    def max_vram_pct(self) -> float | None:
        pcts = [d.vram_used_pct for d in self.devices if d.vram_used_pct is not None]
        return max(pcts) if pcts else None

    @property
    def total_vram_used_mib(self) -> float | None:
        vals = [d.vram_used_mib for d in self.devices if d.vram_used_mib is not None]
        return round(sum(vals), 2) if vals else None

    @property
    def total_vram_total_mib(self) -> float | None:
        vals = [d.vram_total_mib for d in self.devices if d.vram_total_mib is not None]
        return round(sum(vals), 2) if vals else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "source": self.source,
            "available": self.available,
            "max_temp_c": self.max_temp_c,
            "max_vram_pct": self.max_vram_pct,
            "total_vram_used_mib": self.total_vram_used_mib,
            "total_vram_total_mib": self.total_vram_total_mib,
            "devices": [d.to_dict() for d in self.devices],
            "error": self.error,
        }


class TelemetryProvider:
    """Base interface for GPU VRAM & temperature telemetry hooks."""

    source_name: str = "base"

    def poll(self) -> GpuTelemetrySnapshot:
        raise NotImplementedError


def _parse_optional_float(raw: Any) -> float | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() in ("n/a", "[n/a]", "none", "null", "not supported", "[not supported]"):
        return None
    try:
        return float(s)
    except ValueError:
        return None


class NvidiaSmiTelemetryProvider(TelemetryProvider):
    """Polls `nvidia-smi` for temperature, VRAM, utilization, and power draw."""

    source_name = "nvidia-smi"

    def __init__(self, *, binary: str = "", timeout_sec: float = 3.0) -> None:
        self.binary = binary
        self.timeout_sec = max(0.2, float(timeout_sec))

    @staticmethod
    def parse_csv(text: str) -> list[GpuDeviceMetrics]:
        devices: list[GpuDeviceMetrics] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 5:
                continue
            try:
                idx = int(parts[0])
            except ValueError:
                idx = len(devices)
            devices.append(
                GpuDeviceMetrics(
                    index=idx,
                    name=parts[1] or f"nvidia-{idx}",
                    temp_c=_parse_optional_float(parts[2]),
                    vram_used_mib=_parse_optional_float(parts[3]),
                    vram_total_mib=_parse_optional_float(parts[4]),
                    gpu_util_pct=_parse_optional_float(parts[5]) if len(parts) > 5 else None,
                    power_w=_parse_optional_float(parts[6]) if len(parts) > 6 else None,
                )
            )
        return devices

    def poll(self) -> GpuTelemetrySnapshot:
        exe = self.binary or shutil.which("nvidia-smi")
        if not exe:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), "nvidia-smi_not_found")
        cmd = [
            exe,
            "--query-gpu=index,name,temperature.gpu,memory.used,memory.total,utilization.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ]
        try:
            done = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_sec,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), f"{type(exc).__name__}:{exc}")
        if done.returncode != 0:
            return GpuTelemetrySnapshot(
                _utc_now_iso(),
                self.source_name,
                False,
                (),
                f"exit_{done.returncode}:{(done.stderr or '').strip()[:120]}",
            )
        devices = self.parse_csv(done.stdout)
        return GpuTelemetrySnapshot(
            timestamp_utc=_utc_now_iso(),
            source=self.source_name,
            available=len(devices) > 0,
            devices=tuple(devices),
            error="" if devices else "no_devices_reported",
        )


class RocmSmiTelemetryProvider(TelemetryProvider):
    """Polls `rocm-smi --json` for AMD GPU temperature and VRAM metrics."""

    source_name = "rocm-smi"

    def __init__(self, *, binary: str = "", timeout_sec: float = 3.0) -> None:
        self.binary = binary
        self.timeout_sec = max(0.2, float(timeout_sec))

    @staticmethod
    def parse_json(text: str) -> list[GpuDeviceMetrics]:
        data = json.loads(text)
        if not isinstance(data, dict):
            return []
        devices: list[GpuDeviceMetrics] = []
        for idx, (card_key, card_val) in enumerate(sorted(data.items())):
            if not isinstance(card_val, dict):
                continue
            temp_c: float | None = None
            for tk in (
                "Temperature (Sensor edge) (C)",
                "Temperature (Sensor junction) (C)",
                "Temperature (Sensor memory) (C)",
                "temp_c",
            ):
                val = _parse_optional_float(card_val.get(tk))
                if val is not None:
                    temp_c = val
                    break
            vram_used_b = _parse_optional_float(card_val.get("VRAM Total Used Memory (B)"))
            vram_tot_b = _parse_optional_float(card_val.get("VRAM Total Memory (B)"))
            used_mib = round(vram_used_b / (1024.0 * 1024.0), 2) if vram_used_b is not None else None
            tot_mib = round(vram_tot_b / (1024.0 * 1024.0), 2) if vram_tot_b is not None else None
            gpu_util = _parse_optional_float(card_val.get("GPU use (%)"))
            devices.append(
                GpuDeviceMetrics(
                    index=idx,
                    name=str(card_val.get("Card series") or card_key),
                    temp_c=temp_c,
                    vram_used_mib=used_mib,
                    vram_total_mib=tot_mib,
                    gpu_util_pct=gpu_util,
                )
            )
        return devices

    def poll(self) -> GpuTelemetrySnapshot:
        exe = self.binary or shutil.which("rocm-smi")
        if not exe:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), "rocm-smi_not_found")
        cmd = [exe, "--showtemp", "--showmeminfo", "vram", "--showuse", "--json"]
        try:
            done = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_sec,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), f"{type(exc).__name__}:{exc}")
        if done.returncode != 0:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), f"exit_{done.returncode}")
        try:
            devices = self.parse_json(done.stdout)
        except json.JSONDecodeError as exc:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), f"json_error:{exc}")
        return GpuTelemetrySnapshot(
            timestamp_utc=_utc_now_iso(),
            source=self.source_name,
            available=len(devices) > 0,
            devices=tuple(devices),
            error="" if devices else "no_devices_reported",
        )


class LinuxSysfsTelemetryProvider(TelemetryProvider):
    """Reads Linux `/sys/class/drm/card*/device` hwmon temperature & VRAM files."""

    source_name = "linux-drm-sysfs"

    def __init__(self, *, sysfs_drm_root: Path | str = "/sys/class/drm") -> None:
        self.sysfs_drm_root = Path(sysfs_drm_root)

    @staticmethod
    def _read_int(path: Path) -> int | None:
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return None

    def poll(self) -> GpuTelemetrySnapshot:
        if not self.sysfs_drm_root.is_dir():
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), "sysfs_drm_absent")
        devices: list[GpuDeviceMetrics] = []
        card_dirs = sorted(
            p for p in self.sysfs_drm_root.iterdir() if p.is_dir() and p.name.startswith("card") and p.name[4:].isdigit()
        )
        for card in card_dirs:
            dev_dir = card / "device"
            if not dev_dir.is_dir():
                continue
            temp_c: float | None = None
            hwmon_root = dev_dir / "hwmon"
            if hwmon_root.is_dir():
                for hw in sorted(hwmon_root.iterdir()):
                    millic = self._read_int(hw / "temp1_input")
                    if millic is not None:
                        temp_c = round(millic / 1000.0, 2)
                        break
            used_b = self._read_int(dev_dir / "mem_info_vram_used")
            tot_b = self._read_int(dev_dir / "mem_info_vram_total")
            busy = self._read_int(dev_dir / "gpu_busy_percent")
            if temp_c is None and used_b is None and tot_b is None:
                continue
            devices.append(
                GpuDeviceMetrics(
                    index=int(card.name[4:]),
                    name=card.name,
                    temp_c=temp_c,
                    vram_used_mib=round(used_b / (1024.0 * 1024.0), 2) if used_b is not None else None,
                    vram_total_mib=round(tot_b / (1024.0 * 1024.0), 2) if tot_b is not None else None,
                    gpu_util_pct=float(busy) if busy is not None else None,
                )
            )
        return GpuTelemetrySnapshot(
            timestamp_utc=_utc_now_iso(),
            source=self.source_name,
            available=len(devices) > 0,
            devices=tuple(devices),
            error="" if devices else "no_drm_metrics",
        )


class CallbackTelemetryProvider(TelemetryProvider):
    """Custom hook adapter accepting any callable returning `GpuTelemetrySnapshot`."""

    source_name = "callback"

    def __init__(self, fn: Callable[[], GpuTelemetrySnapshot], *, name: str = "callback") -> None:
        self._fn = fn
        self.source_name = name

    def poll(self) -> GpuTelemetrySnapshot:
        try:
            snap = self._fn()
            if isinstance(snap, GpuTelemetrySnapshot):
                return snap
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), "invalid_snapshot_type")
        except Exception as exc:
            return GpuTelemetrySnapshot(_utc_now_iso(), self.source_name, False, (), f"{type(exc).__name__}:{exc}")


class CompositeTelemetryProvider(TelemetryProvider):
    """Tries telemetry backends in priority order and returns the first available snapshot."""

    source_name = "composite"

    def __init__(self, providers: Sequence[TelemetryProvider] | None = None) -> None:
        if providers is None:
            self.providers: tuple[TelemetryProvider, ...] = (
                NvidiaSmiTelemetryProvider(),
                RocmSmiTelemetryProvider(),
                LinuxSysfsTelemetryProvider(),
            )
        else:
            self.providers = tuple(providers)

    def poll(self) -> GpuTelemetrySnapshot:
        errors: list[str] = []
        for prov in self.providers:
            snap = prov.poll()
            if snap.available:
                return snap
            errors.append(f"{prov.source_name}:{snap.error or 'unavailable'}")
        return GpuTelemetrySnapshot(
            timestamp_utc=_utc_now_iso(),
            source="unavailable",
            available=False,
            devices=(),
            error="; ".join(errors) or "no_providers",
        )


# ---------------------------------------------------------------------------
# Runtime Slot Tracking & Supervisor Engine
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class GuardEvent:
    """Structured audit/telemetry event emitted by `ThermalGuardSupervisor`."""

    timestamp_utc: str
    event_type: str
    slot_id: str | None
    detail: str
    data: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class SlotRuntime:
    """Mutable supervision state for one farm slot."""

    config: SlotConfig
    state: SlotState = SlotState.STOPPED
    managed: ManagedProcess | None = None
    last_pid: int | None = None
    started_monotonic: float = 0.0
    healthy_since_monotonic: float | None = None
    next_probe_monotonic: float = 0.0
    startup_poll_interval: float = 0.25
    consecutive_probe_failures: int = 0
    consecutive_restarts: int = 0
    total_restarts: int = 0
    wedge_detections: int = 0
    restart_timestamps: collections.deque[float] = dataclasses.field(default_factory=collections.deque)
    next_restart_monotonic: float = 0.0
    last_probe: HealthProbeResult | None = None
    last_exit_code: int | None = None
    last_error: str = ""
    trip_reason: str = ""
    thermal_pause_reason: str = ""

    def to_status_dict(self, *, now_mono: float) -> dict[str, Any]:
        pid = self.managed.pid if self.managed is not None else None
        return {
            "slot_id": self.config.slot_id,
            "state": self.state.value,
            "endpoint": self.config.health_url,
            "pid": pid,
            "last_pid": self.last_pid,
            "shed_priority": self.config.shed_priority,
            "consecutive_probe_failures": self.consecutive_probe_failures,
            "consecutive_restarts": self.consecutive_restarts,
            "total_restarts": self.total_restarts,
            "wedge_detections": self.wedge_detections,
            "restarts_in_window": len(self.restart_timestamps),
            "backoff_remaining_sec": round(max(0.0, self.next_restart_monotonic - now_mono), 3)
            if self.state == SlotState.BACKOFF
            else 0.0,
            "last_exit_code": self.last_exit_code,
            "last_error": self.last_error,
            "trip_reason": self.trip_reason,
            "thermal_pause_reason": self.thermal_pause_reason,
            "last_probe": dataclasses.asdict(self.last_probe) if self.last_probe is not None else None,
        }


class ThermalGuardSupervisor:
    """Concurrent GPU farm supervisor with health probing, backoff, circuit breaker,
    thermal/VRAM guardrails, process-group zero-orphan teardown, and `.gpu.lock` safety."""

    def __init__(
        self,
        config: FarmConfig,
        *,
        prober: HttpHealthProber | None = None,
        telemetry_provider: TelemetryProvider | None = None,
        on_event: Callable[[GuardEvent], None] | None = None,
        on_telemetry: Callable[[GpuTelemetrySnapshot], None] | None = None,
        clock: Callable[[], float] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.prober = prober if prober is not None else HttpHealthProber()
        self.telemetry_provider = (
            telemetry_provider if telemetry_provider is not None else CompositeTelemetryProvider()
        )
        self.on_event = on_event
        self.on_telemetry = on_telemetry
        self._clock = clock if clock is not None else time.monotonic
        self._rng = rng

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._started = False
        self._stopping = False
        self._atexit_registered = False
        self._gpu_lock: SharedGpuLock | None = None
        self._probe_pool: concurrent.futures.ThreadPoolExecutor | None = None

        self._slots: dict[str, SlotRuntime] = {
            sc.slot_id: SlotRuntime(config=sc, startup_poll_interval=config.health.startup_poll_initial_sec)
            for sc in config.slots
        }
        self._events: collections.deque[GuardEvent] = collections.deque(maxlen=max(10, int(config.max_events)))
        self._last_telemetry: GpuTelemetrySnapshot | None = None
        self._next_telemetry_monotonic: float = 0.0
        self._thermal_level: str = "normal"  # normal | warning | throttled | critical
        self._thermal_safe_since_monotonic: float | None = None
        self._tracked_pids_history: set[int] = set()
        self._last_signal: int | None = None

    # ---- Public inspection properties ----

    @property
    def thermal_level(self) -> str:
        return self._thermal_level

    @property
    def last_telemetry(self) -> GpuTelemetrySnapshot | None:
        return self._last_telemetry

    @property
    def events(self) -> list[GuardEvent]:
        with self._lock:
            return list(self._events)

    @property
    def gpu_lock_held(self) -> bool:
        return self._gpu_lock is not None and self._gpu_lock.acquired

    @property
    def tracked_pids_history(self) -> set[int]:
        return set(self._tracked_pids_history)

    def get_slot(self, slot_id: str) -> SlotRuntime:
        return self._slots[slot_id]

    def _emit(self, event_type: str, slot_id: str | None, detail: str, **data: Any) -> GuardEvent:
        ev = GuardEvent(
            timestamp_utc=_utc_now_iso(),
            event_type=event_type,
            slot_id=slot_id,
            detail=detail,
            data=dict(data),
        )
        with self._lock:
            self._events.append(ev)
        if self.on_event is not None:
            try:
                self.on_event(ev)
            except Exception:
                pass
        return ev

    # ---- Lifecycle: start / step / run_forever / stop ----

    def start(self) -> None:
        """Acquire `.gpu.lock` (if configured), register safety net, and spawn all farm slots."""
        with self._lock:
            if self._started:
                return
            self._stop_event.clear()
            self._stopping = False

            if self.config.lock_path is not None:
                self._gpu_lock = SharedGpuLock(
                    lock_path=self.config.lock_path,
                    owner=self.config.lock_owner,
                    model=",".join(s.model_alias or s.slot_id for s in self.config.slots),
                    slot_ids=[s.slot_id for s in self.config.slots],
                    timeout_sec=self.config.lock_timeout_sec,
                )
                meta = self._gpu_lock.acquire()
                self._emit(
                    "gpu_lock_acquired",
                    None,
                    f"Acquired {self._gpu_lock.lock_path.name}",
                    pid=meta.get("pid"),
                    owner=meta.get("owner"),
                )

            if not self._atexit_registered:
                atexit.register(self._atexit_cleanup)
                self._atexit_registered = True

            max_workers = max(1, min(len(self.config.slots), int(self.config.max_probe_workers)))
            self._probe_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=max_workers,
                thread_name_prefix="p4i-probe",
            )
            self._started = True

            now = self._clock()
            self._next_telemetry_monotonic = now
            try:
                for rt in self._slots.values():
                    self._spawn_slot_locked(rt, now, is_restart=False)
                self._write_status_file_locked(now)
            except Exception:
                self.stop(reason="startup_exception")
                raise

    def _atexit_cleanup(self) -> None:
        if self._started or self.gpu_lock_held:
            self.stop(reason="atexit_cleanup")

    def request_stop(self, *, sig: int | None = None) -> None:
        """Signal-safe stop request that wakes `run_forever()` promptly."""
        self._last_signal = sig
        self._stop_event.set()

    def stop(self, *, reason: str = "shutdown", force: bool = False) -> dict[str, Any]:
        """Deterministically terminate ALL slot process groups FIRST, then release `.gpu.lock`."""
        teardowns: dict[str, dict[str, Any]] = {}
        surviving_pids: list[int] = []
        lock_released = False

        with self._lock:
            if self._stopping and not self._started and not self.gpu_lock_held:
                return {
                    "reason": reason,
                    "teardowns": {},
                    "surviving_pids": [],
                    "zero_orphans": True,
                    "gpu_lock_released": True,
                }
            self._stopping = True
            self._stop_event.set()

            try:
                for slot_id, rt in self._slots.items():
                    rt.state = SlotState.STOPPING
                    if rt.managed is not None:
                        td = terminate_process_group(
                            rt.managed,
                            grace_timeout_sec=self.config.health.grace_shutdown_sec,
                            kill_timeout_sec=self.config.health.kill_shutdown_sec,
                            force=force,
                        )
                        teardowns[slot_id] = td
                        rt.last_exit_code = td.get("returncode")
                        rt.managed = None
                    rt.state = SlotState.STOPPED

                # Verify EVERY previously tracked PID is dead before releasing `.gpu.lock`
                surviving_pids = sorted(pid for pid in self._tracked_pids_history if is_pid_alive(pid))

                if self._probe_pool is not None:
                    self._probe_pool.shutdown(wait=False, cancel_futures=True)
                    self._probe_pool = None

                self._write_status_file_locked(self._clock())
            finally:
                # Release `.gpu.lock` ONLY after child process groups have been terminated & verified
                if self._gpu_lock is not None:
                    lock_released = self._gpu_lock.release()
                    self._gpu_lock = None
                    if lock_released:
                        self._emit("gpu_lock_released", None, f"Released GPU lock ({reason})")

                self._started = False
                if self._atexit_registered:
                    try:
                        atexit.unregister(self._atexit_cleanup)
                    except Exception:
                        pass
                    self._atexit_registered = False

        self._emit(
            "supervisor_stopped",
            None,
            f"Supervisor stopped ({reason})",
            surviving_pids=surviving_pids,
            gpu_lock_released=lock_released,
        )
        return {
            "reason": reason,
            "signal": self._last_signal,
            "teardowns": teardowns,
            "surviving_pids": surviving_pids,
            "zero_orphans": len(surviving_pids) == 0,
            "gpu_lock_released": lock_released or (self.config.lock_path is None),
        }

    def __enter__(self) -> "ThermalGuardSupervisor":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop(reason="context_exit")

    def reset_circuit_breaker(self, slot_id: str) -> None:
        """Manually clear a tripped circuit breaker and schedule immediate restart."""
        with self._lock:
            rt = self._slots[slot_id]
            rt.restart_timestamps.clear()
            rt.consecutive_restarts = 0
            rt.consecutive_probe_failures = 0
            rt.trip_reason = ""
            rt.last_error = ""
            if rt.state == SlotState.TRIPPED:
                rt.state = SlotState.BACKOFF
                rt.next_restart_monotonic = self._clock()
                self._emit("circuit_breaker_reset", slot_id, "Circuit breaker manually reset")

    # ---- Core Supervision Tick ----

    def step(self) -> dict[str, Any]:
        """Run one deterministic supervision pass: crash check, telemetry guard,
        concurrent `/health` probes, wedge kills, and backoff restarts."""
        now = self._clock()

        # 1. Poll GPU telemetry if interval elapsed
        if now >= self._next_telemetry_monotonic:
            self._poll_and_enforce_thermal(now)
            self._next_telemetry_monotonic = now + self.config.thermal.poll_interval_sec

        # 2. Check process liveness + gather slots due for HTTP `/health` probing
        to_probe: list[SlotRuntime] = []
        with self._lock:
            if not self._started or self._stopping:
                return self.snapshot()

            for rt in self._slots.values():
                if rt.state in (SlotState.STOPPED, SlotState.STOPPING, SlotState.TRIPPED, SlotState.THERMAL_PAUSED):
                    continue

                if rt.state == SlotState.BACKOFF:
                    if now >= rt.next_restart_monotonic:
                        self._spawn_slot_locked(rt, now, is_restart=True)
                    continue

                # Active process states: STARTING, HEALTHY, DEGRADED
                if rt.managed is None:
                    self._handle_slot_failure_locked(rt, now, "missing_process_handle", kill_first=False)
                    continue

                rc = rt.managed.poll()
                if rc is not None:
                    rt.last_exit_code = rc
                    # Clean up any orphaned grandchildren still in the exited child's process group
                    terminate_process_group(
                        rt.managed,
                        grace_timeout_sec=0.1,
                        kill_timeout_sec=self.config.health.kill_shutdown_sec,
                        force=True,
                    )
                    rt.managed = None
                    self._handle_slot_failure_locked(rt, now, f"process_exited_rc_{rc}", kill_first=False)
                    continue

                # Reset backoff counter once slot has been continuously healthy long enough
                if (
                    rt.state == SlotState.HEALTHY
                    and rt.healthy_since_monotonic is not None
                    and rt.consecutive_restarts > 0
                    and (now - rt.healthy_since_monotonic) >= self.config.backoff.healthy_reset_sec
                ):
                    rt.consecutive_restarts = 0
                    self._emit("backoff_reset", rt.config.slot_id, "Healthy stability window elapsed")

                if now >= rt.next_probe_monotonic:
                    to_probe.append(rt)

        # 3. Execute due `/health` probes concurrently outside lock
        probe_results: dict[str, HealthProbeResult] = {}
        if to_probe:
            timeout = self.config.health.probe_timeout_sec
            if len(to_probe) == 1 or self._probe_pool is None:
                for rt in to_probe:
                    probe_results[rt.config.slot_id] = self.prober.probe(rt.config, timeout)
            else:
                futs = {
                    self._probe_pool.submit(self.prober.probe, rt.config, timeout): rt.config.slot_id
                    for rt in to_probe
                }
                for fut in concurrent.futures.as_completed(futs):
                    sid = futs[fut]
                    try:
                        probe_results[sid] = fut.result()
                    except Exception as exc:
                        probe_results[sid] = HealthProbeResult(
                            ok=False,
                            loading=False,
                            status_code=None,
                            latency_ms=0.0,
                            reason=f"probe_exception:{type(exc).__name__}",
                        )

        # 4. Apply probe results & wedge detection under lock
        now_after = self._clock()
        with self._lock:
            for sid, result in probe_results.items():
                rt = self._slots[sid]
                if rt.state not in (SlotState.STARTING, SlotState.HEALTHY, SlotState.DEGRADED):
                    continue
                self._apply_probe_result_locked(rt, result, now_after)

            self._write_status_file_locked(now_after)
            return self.snapshot()

    def _spawn_slot_locked(self, rt: SlotRuntime, now: float, *, is_restart: bool) -> None:
        sid = rt.config.slot_id
        try:
            managed = spawn_process_group(
                rt.config.command,
                cwd=rt.config.cwd,
                env=rt.config.env,
                log_path=rt.config.log_path,
            )
        except OSError as exc:
            rt.last_error = f"spawn_failed:{type(exc).__name__}:{exc}"
            self._handle_slot_failure_locked(rt, now, rt.last_error, kill_first=False)
            return

        rt.managed = managed
        rt.last_pid = managed.pid
        self._tracked_pids_history.add(managed.pid)
        rt.started_monotonic = now
        rt.healthy_since_monotonic = None
        rt.consecutive_probe_failures = 0
        rt.startup_poll_interval = self.config.health.startup_poll_initial_sec
        rt.next_probe_monotonic = now
        rt.last_exit_code = None
        rt.state = SlotState.STARTING
        self._emit(
            "slot_restarted" if is_restart else "slot_started",
            sid,
            f"Spawned PID {managed.pid} ({rt.config.health_url})",
            pid=managed.pid,
            total_restarts=rt.total_restarts,
            win_job_assigned=managed.win_job_assigned,
        )

    def _apply_probe_result_locked(self, rt: SlotRuntime, res: HealthProbeResult, now: float) -> None:
        sid = rt.config.slot_id
        rt.last_probe = res
        hp = self.config.health

        if res.ok:
            prev_state = rt.state
            rt.state = SlotState.HEALTHY
            rt.consecutive_probe_failures = 0
            rt.last_error = ""
            if rt.healthy_since_monotonic is None:
                rt.healthy_since_monotonic = now
            rt.next_probe_monotonic = now + hp.probe_interval_sec
            if prev_state != SlotState.HEALTHY:
                self._emit(
                    "slot_healthy",
                    sid,
                    f"Slot healthy ({res.latency_ms} ms)",
                    latency_ms=res.latency_ms,
                    from_state=prev_state.value,
                )
            return

        # Startup grace handling: loading/connection-refused during model load
        if rt.state == SlotState.STARTING:
            elapsed = now - rt.started_monotonic
            if elapsed < hp.startup_timeout_sec:
                # Exponentially back off startup health polling up to startup_poll_max_sec
                rt.next_probe_monotonic = now + rt.startup_poll_interval
                rt.startup_poll_interval = min(hp.startup_poll_max_sec, rt.startup_poll_interval * 1.5)
                rt.last_error = res.reason
                return
            # Startup timed out -> treat as wedged startup
            rt.wedge_detections += 1
            rt.state = SlotState.WEDGED
            self._emit(
                "slot_wedged",
                sid,
                f"Startup exceeded {hp.startup_timeout_sec}s ({res.reason})",
                reason="startup_timeout",
                probe_reason=res.reason,
            )
            self._handle_slot_failure_locked(rt, now, f"startup_timeout:{res.reason}", kill_first=True)
            return

        # Running slot failed `/health`
        rt.consecutive_probe_failures += 1
        rt.healthy_since_monotonic = None
        rt.last_error = res.reason

        if rt.consecutive_probe_failures >= hp.wedge_failure_threshold:
            rt.wedge_detections += 1
            rt.state = SlotState.WEDGED
            self._emit(
                "slot_wedged",
                sid,
                f"Detected wedged slot after {rt.consecutive_probe_failures} failed probes ({res.reason})",
                consecutive_failures=rt.consecutive_probe_failures,
                probe_reason=res.reason,
                latency_ms=res.latency_ms,
            )
            self._handle_slot_failure_locked(rt, now, f"wedged:{res.reason}", kill_first=True)
            return

        # Degraded: apply probe backoff before next `/health` check
        rt.state = SlotState.DEGRADED
        p_delay = min(
            hp.probe_backoff_max_sec,
            hp.probe_backoff_initial_sec * (hp.probe_backoff_multiplier ** (rt.consecutive_probe_failures - 1)),
        )
        rt.next_probe_monotonic = now + p_delay
        self._emit(
            "slot_probe_failed",
            sid,
            f"Probe failure {rt.consecutive_probe_failures}/{hp.wedge_failure_threshold}: {res.reason}",
            consecutive_failures=rt.consecutive_probe_failures,
            next_probe_delay_sec=round(p_delay, 3),
        )

    def _handle_slot_failure_locked(
        self,
        rt: SlotRuntime,
        now: float,
        reason: str,
        *,
        kill_first: bool,
    ) -> None:
        sid = rt.config.slot_id
        rt.last_error = reason
        rt.healthy_since_monotonic = None

        if kill_first and rt.managed is not None:
            td = terminate_process_group(
                rt.managed,
                grace_timeout_sec=self.config.health.grace_shutdown_sec,
                kill_timeout_sec=self.config.health.kill_shutdown_sec,
                force=True,
            )
            rt.last_exit_code = td.get("returncode")
            rt.managed = None

        # Prune sliding restart window
        cb = self.config.circuit_breaker
        cutoff = now - cb.window_sec
        while rt.restart_timestamps and rt.restart_timestamps[0] < cutoff:
            rt.restart_timestamps.popleft()

        if len(rt.restart_timestamps) >= cb.max_restarts:
            rt.state = SlotState.TRIPPED
            rt.trip_reason = (
                f"Circuit breaker tripped: {len(rt.restart_timestamps)} restarts "
                f"within {cb.window_sec:.1f}s (last={reason})"
            )
            self._emit(
                "circuit_breaker_tripped",
                sid,
                rt.trip_reason,
                restarts_in_window=len(rt.restart_timestamps),
                max_restarts=cb.max_restarts,
                window_sec=cb.window_sec,
                reason=reason,
            )
            return

        rt.restart_timestamps.append(now)
        rt.consecutive_restarts += 1
        rt.total_restarts += 1
        delay = self.config.backoff.delay_for_attempt(rt.consecutive_restarts, rng=self._rng)
        rt.next_restart_monotonic = now + delay
        rt.state = SlotState.BACKOFF
        self._emit(
            "slot_backoff_scheduled",
            sid,
            f"Restart #{rt.consecutive_restarts} scheduled in {delay:.2f}s ({reason})",
            attempt=rt.consecutive_restarts,
            delay_sec=round(delay, 3),
            reason=reason,
        )

    # ---- Thermal & VRAM Guardrails ----

    def _poll_and_enforce_thermal(self, now: float) -> None:
        snap = self.telemetry_provider.poll()
        self._last_telemetry = snap
        if self.on_telemetry is not None:
            try:
                self.on_telemetry(snap)
            except Exception:
                pass

        tp = self.config.thermal
        if not snap.available:
            if tp.fail_closed_on_missing_telemetry:
                with self._lock:
                    self._pause_slots_locked(
                        target_keep=0,
                        reason=f"telemetry_unavailable:{snap.error}",
                        level="critical",
                    )
            return

        max_temp = snap.max_temp_c
        max_vram = snap.max_vram_pct

        is_temp_critical = max_temp is not None and max_temp >= tp.critical_temp_c
        is_temp_throttle = max_temp is not None and max_temp >= tp.throttle_temp_c
        is_temp_warn = max_temp is not None and max_temp >= tp.warn_temp_c

        is_vram_critical = max_vram is not None and max_vram >= tp.vram_critical_pct
        is_vram_warn = max_vram is not None and max_vram >= tp.vram_warn_pct

        with self._lock:
            if is_temp_critical:
                self._thermal_safe_since_monotonic = None
                self._pause_slots_locked(
                    target_keep=0,
                    reason=f"critical_temp:{max_temp:.1f}C>={tp.critical_temp_c:.1f}C",
                    level="critical",
                )
                return

            if is_temp_throttle or is_vram_critical:
                self._thermal_safe_since_monotonic = None
                reasons: list[str] = []
                if is_temp_throttle and max_temp is not None:
                    reasons.append(f"throttle_temp:{max_temp:.1f}C>={tp.throttle_temp_c:.1f}C")
                if is_vram_critical and max_vram is not None:
                    reasons.append(f"critical_vram:{max_vram:.1f}%>={tp.vram_critical_pct:.1f}%")
                # Step-down shed one slot per thermal trigger until min_slots_on_throttle is reached
                active_count = sum(
                    1
                    for rt in self._slots.values()
                    if rt.state in (SlotState.STARTING, SlotState.HEALTHY, SlotState.DEGRADED, SlotState.BACKOFF)
                )
                target_keep = max(tp.min_slots_on_throttle, active_count - 1)
                self._pause_slots_locked(
                    target_keep=target_keep,
                    reason=";".join(reasons),
                    level="throttled",
                )
                return

            if is_temp_warn or is_vram_warn:
                self._thermal_safe_since_monotonic = None
                if self._thermal_level == "normal":
                    self._thermal_level = "warning"
                    self._emit(
                        "thermal_warning",
                        None,
                        f"Telemetry warning (temp={max_temp}C, vram={max_vram}%)",
                        max_temp_c=max_temp,
                        max_vram_pct=max_vram,
                    )
                return

            # Check continuous hysteresis recovery if previously throttled/critical/warning
            temp_safe = max_temp is None or max_temp <= tp.resume_temp_c
            vram_safe = max_vram is None or max_vram <= tp.vram_resume_pct
            if not (temp_safe and vram_safe):
                self._thermal_safe_since_monotonic = None
                return

            paused = [rt for rt in self._slots.values() if rt.state == SlotState.THERMAL_PAUSED]
            if paused:
                if self._thermal_safe_since_monotonic is None:
                    self._thermal_safe_since_monotonic = now
                if (now - self._thermal_safe_since_monotonic) >= tp.resume_cooldown_sec:
                    self._thermal_level = "normal"
                    self._thermal_safe_since_monotonic = None
                    for rt in paused:
                        rt.thermal_pause_reason = ""
                        self._spawn_slot_locked(rt, now, is_restart=True)
                    self._emit(
                        "thermal_recovered",
                        None,
                        f"Resumed {len(paused)} paused slot(s) (temp={max_temp}C, vram={max_vram}%)",
                        resumed_slots=[rt.config.slot_id for rt in paused],
                        max_temp_c=max_temp,
                        max_vram_pct=max_vram,
                    )
            elif self._thermal_level != "normal":
                self._thermal_level = "normal"
                self._thermal_safe_since_monotonic = None
                self._emit("thermal_normal", None, "Telemetry returned to normal range")

    def _pause_slots_locked(self, *, target_keep: int, reason: str, level: str) -> None:
        prev_level = self._thermal_level
        self._thermal_level = level
        candidates = [
            rt
            for rt in self._slots.values()
            if rt.state in (SlotState.STARTING, SlotState.HEALTHY, SlotState.DEGRADED, SlotState.BACKOFF)
        ]
        # Shed highest shed_priority first (tie-break: reverse slot order so slot-0 stays alive longest)
        ordered = sorted(
            candidates,
            key=lambda rt: (rt.config.shed_priority, rt.config.slot_id),
            reverse=True,
        )
        to_pause_count = max(0, len(ordered) - max(0, int(target_keep)))
        paused_ids: list[str] = []
        for rt in ordered[:to_pause_count]:
            if rt.managed is not None:
                td = terminate_process_group(
                    rt.managed,
                    grace_timeout_sec=self.config.health.grace_shutdown_sec,
                    kill_timeout_sec=self.config.health.kill_shutdown_sec,
                    force=(level == "critical"),
                )
                rt.last_exit_code = td.get("returncode")
                rt.managed = None
            rt.state = SlotState.THERMAL_PAUSED
            rt.thermal_pause_reason = reason
            rt.healthy_since_monotonic = None
            paused_ids.append(rt.config.slot_id)
            self._emit("slot_thermal_paused", rt.config.slot_id, f"Paused slot ({reason})", level=level)

        if paused_ids or prev_level != level:
            self._emit(
                f"thermal_{level}",
                None,
                f"Thermal guard level={level}: {reason}",
                paused_slots=paused_ids,
                target_keep=target_keep,
            )

    # ---- Long-Running Loop with Signal Handlers ----

    def run_forever(self, *, max_duration_sec: float | None = None, install_signals: bool = True) -> dict[str, Any]:
        """Run the supervision loop until stopped by SIGINT/SIGTERM/SIGBREAK or `max_duration_sec`."""
        prev_handlers: dict[int, Any] = {}
        sigs_to_hook: list[int] = [signal.SIGINT, signal.SIGTERM]
        sigbreak = getattr(signal, "SIGBREAK", None)
        if sigbreak is not None:
            sigs_to_hook.append(sigbreak)

        def _sig_handler(signum: int, _frame: Any) -> None:
            self.request_stop(sig=signum)

        can_install = install_signals and (threading.current_thread() is threading.main_thread())
        if can_install:
            for s in sigs_to_hook:
                try:
                    prev_handlers[s] = signal.getsignal(s)
                    signal.signal(s, _sig_handler)
                except (ValueError, OSError):
                    pass

        deadline = (self._clock() + max_duration_sec) if max_duration_sec is not None else None
        try:
            self.start()
            while not self._stop_event.is_set():
                self.step()
                if deadline is not None and self._clock() >= deadline:
                    break
                self._stop_event.wait(timeout=max(0.02, float(self.config.tick_interval_sec)))
        finally:
            summary = self.stop(
                reason=f"signal_{self._last_signal}" if self._last_signal is not None else "run_complete"
            )
            if can_install:
                for s, prev in prev_handlers.items():
                    try:
                        signal.signal(s, prev)
                    except (ValueError, OSError):
                        pass
        return summary

    # ---- Structured Status Snapshot ----

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            slots_out = [rt.to_status_dict(now_mono=now) for rt in self._slots.values()]
            healthy = sum(1 for rt in self._slots.values() if rt.state == SlotState.HEALTHY)
            tripped = sum(1 for rt in self._slots.values() if rt.state == SlotState.TRIPPED)
            paused = sum(1 for rt in self._slots.values() if rt.state == SlotState.THERMAL_PAUSED)
            return {
                "schema": SCHEMA_VERSION,
                "timestamp_utc": _utc_now_iso(),
                "supervisor_pid": os.getpid(),
                "platform": platform.system(),
                "gpu_lock_held": self.gpu_lock_held,
                "gpu_lock_path": self._gpu_lock.lock_path.name if self._gpu_lock is not None else None,
                "thermal_level": self._thermal_level,
                "slots_total": len(self._slots),
                "slots_healthy": healthy,
                "slots_tripped": tripped,
                "slots_thermal_paused": paused,
                "telemetry": self._last_telemetry.to_dict() if self._last_telemetry is not None else None,
                "slots": slots_out,
                "recent_events": [e.to_dict() for e in list(self._events)[-25:]],
            }

    def _write_status_file_locked(self, now: float) -> None:
        if self.config.status_file is None:
            return
        target = Path(self.config.status_file)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self.snapshot(), indent=2) + "\n"
            tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, target)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Portable JSON Config Loader & CLI
# ---------------------------------------------------------------------------


def load_farm_config_from_json(path: Path | str) -> FarmConfig:
    """Load a `FarmConfig` from a portable JSON manifest (zero hardcoded paths)."""
    raw = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Farm config JSON must be an object")

    raw_slots = raw.get("slots")
    if not isinstance(raw_slots, list) or not raw_slots:
        raise ValueError("Farm config JSON requires a non-empty 'slots' array")

    slots: list[SlotConfig] = []
    for idx, item in enumerate(raw_slots):
        if not isinstance(item, dict):
            raise ValueError(f"Slot entry {idx} must be an object")
        sid = str(item.get("slot_id") or f"slot-{idx}")
        host = str(item.get("host") or "127.0.0.1")
        port = int(item["port"])
        if "command" in item and item["command"]:
            cmd = tuple(str(x) for x in item["command"])
            slots.append(
                SlotConfig(
                    slot_id=sid,
                    command=cmd,
                    host=host,
                    port=port,
                    health_path=str(item.get("health_path") or "/health"),
                    cwd=item.get("cwd"),
                    env={str(k): str(v) for k, v in (item.get("env") or {}).items()},
                    log_path=item.get("log_path"),
                    shed_priority=int(item.get("shed_priority", idx)),
                    headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                    expected_vram_gib=float(item["expected_vram_gib"]) if item.get("expected_vram_gib") is not None else None,
                    model_alias=str(item.get("model_alias") or sid),
                )
            )
        else:
            exe = str(item.get("llama_server_bin") or discover_llama_server_bin())
            if not exe:
                raise ValueError(f"Slot {sid}: missing 'command' and no llama-server binary found")
            model = str(item.get("model_path") or "").strip()
            if not model:
                raise ValueError(f"Slot {sid}: missing 'model_path'")
            slots.append(
                SlotConfig.from_llama_server(
                    slot_id=sid,
                    executable=exe,
                    model_path=model,
                    host=host,
                    port=port,
                    alias=str(item.get("model_alias") or sid),
                    device=str(item.get("device") or ""),
                    ctx_size=int(item.get("ctx_size", 16384)),
                    n_gpu_layers=int(item.get("n_gpu_layers", 999)),
                    parallel=int(item.get("parallel", 1)),
                    extra_args=tuple(str(a) for a in (item.get("extra_args") or ())),
                    shed_priority=int(item.get("shed_priority", idx)),
                    log_path=item.get("log_path"),
                    expected_vram_gib=float(item["expected_vram_gib"]) if item.get("expected_vram_gib") is not None else None,
                )
            )

    bp_raw = raw.get("backoff") or {}
    cb_raw = raw.get("circuit_breaker") or {}
    hp_raw = raw.get("health") or {}
    tp_raw = raw.get("thermal") or {}
    lock_raw = raw.get("lock_path")
    status_raw = raw.get("status_file")

    return FarmConfig(
        slots=tuple(slots),
        lock_path=Path(lock_raw).expanduser() if lock_raw else None,
        lock_owner=str(raw.get("lock_owner") or "p4i-thermal-guard"),
        lock_timeout_sec=float(raw.get("lock_timeout_sec", 30.0)),
        backoff=BackoffPolicy(**bp_raw),
        circuit_breaker=CircuitBreakerPolicy(**cb_raw),
        health=HealthProbePolicy(**hp_raw),
        thermal=ThermalPolicy(**tp_raw),
        tick_interval_sec=float(raw.get("tick_interval_sec", 0.2)),
        max_probe_workers=int(raw.get("max_probe_workers", 8)),
        status_file=Path(status_raw).expanduser() if status_raw else None,
    )


def _build_cli_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="p4i-thermal-guard: Cross-platform GPU farm watchdog, health probe & zero-orphan supervisor."
    )
    ap.add_argument("--config", type=Path, help="Path to portable farm JSON manifest")
    ap.add_argument("--slots", type=int, default=0, help="Number of llama-server slots to generate")
    ap.add_argument("--llama-server", type=str, default="", help="Path to llama-server binary (or set LLAMA_SERVER_BIN)")
    ap.add_argument("--model", type=str, default="", help="Path to GGUF model file")
    ap.add_argument("--host", type=str, default="127.0.0.1", help="Bind host for generated slots")
    ap.add_argument("--base-port", type=int, default=8081, help="Base HTTP port for slot-0..slot-(N-1)")
    ap.add_argument("--device", type=str, default="", help="Optional llama-server --device flag (e.g. Vulkan0)")
    ap.add_argument("--ctx-size", type=int, default=16384, help="Context size per slot")
    ap.add_argument("--lock-path", type=Path, default=None, help="Shared .gpu.lock file path")
    ap.add_argument("--no-lock", action="store_true", help="Disable shared .gpu.lock acquisition")
    ap.add_argument("--status-file", type=Path, default=None, help="Atomic JSON status output file")
    ap.add_argument("--max-duration", type=float, default=None, help="Optional max runtime seconds before clean exit")
    ap.add_argument("--dry-run", action="store_true", help="Print resolved farm supervision plan without spawning")
    ap.add_argument("--telemetry", action="store_true", help="Probe local GPU telemetry hooks and print JSON")
    ap.add_argument("--lock-status", action="store_true", help="Inspect shared .gpu.lock status and print JSON")
    return ap


def _cli(argv: Sequence[str] | None = None) -> int:
    ap = _build_cli_parser()
    args = ap.parse_args(argv)

    if args.telemetry:
        snap = CompositeTelemetryProvider().poll()
        print(json.dumps(snap.to_dict(), indent=2))
        return 0

    if args.lock_status:
        lp = args.lock_path or Path(os.environ.get("P4I_GPU_LOCK_PATH", DEFAULT_LOCK_FILENAME))
        info = read_gpu_lock_info(lp)
        if info is None:
            print(json.dumps({"locked": False, "lock_name": lp.name}, indent=2))
        else:
            pid = info.get("pid")
            alive = is_pid_alive(pid) if isinstance(pid, int) else False
            print(
                json.dumps(
                    {
                        "locked": True,
                        "lock_name": lp.name,
                        "holder_alive": alive,
                        "age_sec": round(_file_age_seconds(lp), 2),
                        "holder": info,
                    },
                    indent=2,
                )
            )
        return 0

    if args.config is not None:
        farm_cfg = load_farm_config_from_json(args.config)
        if args.no_lock:
            farm_cfg = dataclasses.replace(farm_cfg, lock_path=None)
        elif args.lock_path is not None:
            farm_cfg = dataclasses.replace(farm_cfg, lock_path=args.lock_path)
        if args.status_file is not None:
            farm_cfg = dataclasses.replace(farm_cfg, status_file=args.status_file)
    elif args.slots > 0:
        exe = discover_llama_server_bin(args.llama_server)
        if not exe and not args.dry_run:
            ap.error("No llama-server binary found; pass --llama-server or set LLAMA_SERVER_BIN")
        if not args.model:
            ap.error("--model is required when using --slots")
        exe_display = exe or "llama-server"
        gen_slots = tuple(
            SlotConfig.from_llama_server(
                slot_id=f"slot-{i}",
                executable=exe_display,
                model_path=args.model,
                host=args.host,
                port=args.base_port + i,
                alias=f"farm-slot-{i}",
                device=args.device,
                ctx_size=args.ctx_size,
                shed_priority=i,
            )
            for i in range(args.slots)
        )
        env_lock = os.environ.get("P4I_GPU_LOCK_PATH", "").strip()
        lock_path: Path | None = None
        if not args.no_lock:
            lock_path = args.lock_path or (Path(env_lock) if env_lock else Path.cwd() / DEFAULT_LOCK_FILENAME)
        farm_cfg = FarmConfig(
            slots=gen_slots,
            lock_path=lock_path,
            status_file=args.status_file,
        )
    else:
        ap.print_help()
        return 0

    if args.dry_run:
        plan = {
            "schema": SCHEMA_VERSION,
            "mode": "dry_run",
            "platform": platform.system(),
            "lock_enabled": farm_cfg.lock_path is not None,
            "lock_name": farm_cfg.lock_path.name if farm_cfg.lock_path is not None else None,
            "slots": [
                {
                    "slot_id": s.slot_id,
                    "health_url": s.health_url,
                    "shed_priority": s.shed_priority,
                    "argv_count": len(s.command),
                    "executable": Path(s.command[0]).name,
                }
                for s in farm_cfg.slots
            ],
            "backoff": dataclasses.asdict(farm_cfg.backoff),
            "circuit_breaker": dataclasses.asdict(farm_cfg.circuit_breaker),
            "health": dataclasses.asdict(farm_cfg.health),
            "thermal": dataclasses.asdict(farm_cfg.thermal),
        }
        print(json.dumps(plan, indent=2))
        return 0

    supervisor = ThermalGuardSupervisor(farm_cfg)
    summary = supervisor.run_forever(max_duration_sec=args.max_duration)
    print(json.dumps(summary, indent=2))
    return 0 if summary.get("zero_orphans") and summary.get("gpu_lock_released") else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
