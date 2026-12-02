#!/usr/bin/env python3
"""Cross-process atomic GPU mutex for uncontaminated local multi-model benchmarking.

Uses POSIX/Windows atomic exclusive file creation (`os.O_CREAT | os.O_EXCL`) on
`local-uat/.gpu.lock` with OS-native stale-PID detection and safe rename-before-unlink
recovery so only ONE model server occupies the local GPU (AMD Radeon 8060S) at a time.

Pure Python stdlib, zero hardcoded user paths, zero `hashlib`.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import platform
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_LOCK_PATH = Path(__file__).resolve().parents[1] / ".gpu.lock"

# Windows Win32 constants for stale-PID liveness checks
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_PARAMETER = 87
_STILL_ACTIVE = 259


def is_pid_alive(pid: int) -> bool:
    """Return True if process `pid` is currently running on this host."""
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

    # POSIX path
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno == errno.EPERM


def read_lock_info(lock_path: Path | str = DEFAULT_LOCK_PATH) -> dict[str, Any] | None:
    """Read lock metadata JSON if the lock file currently exists, else return None."""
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


def _try_reclaim_stale_lock(
    lock_path: Path,
    *,
    empty_grace_sec: float = 5.0,
    max_lock_age_sec: float | None = None,
) -> bool:
    """Atomically reclaim a stale lock file only if its owning PID is verifiably dead."""
    if not lock_path.exists():
        return False

    info = read_lock_info(lock_path)
    if info is None:
        return False

    age = _file_age_seconds(lock_path)
    should_reclaim = False
    reason = ""

    if info.get("empty") or "raw_error" in info:
        # Give a newly created file a short grace window while holder finishes writing JSON
        if age >= empty_grace_sec:
            should_reclaim = True
            reason = f"empty_or_corrupt_age={age:.1f}s"
    else:
        holder_pid = info.get("pid")
        holder_host = str(info.get("hostname") or "")
        same_host = (not holder_host) or (holder_host == socket.gethostname())
        if isinstance(holder_pid, int) and same_host:
            if not is_pid_alive(holder_pid):
                should_reclaim = True
                reason = f"dead_pid={holder_pid}"
        if not should_reclaim and max_lock_age_sec is not None and age >= max_lock_age_sec:
            should_reclaim = True
            reason = f"max_age_exceeded={age:.1f}s"

    if not should_reclaim:
        return False

    # Atomic rename-before-unlink prevents two racing waiters from removing a fresh lock.
    reclaim_path = lock_path.with_name(f"{lock_path.name}.stale.{os.getpid()}.{time.time_ns()}")
    try:
        os.replace(lock_path, reclaim_path)
    except FileNotFoundError:
        return False
    except OSError:
        try:
            lock_path.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    try:
        reclaim_path.unlink(missing_ok=True)
    except OSError:
        pass
    print(f"[gpu_lock] Reclaimed stale lock ({reason})", file=sys.stderr, flush=True)
    return True


class GpuLockTimeoutError(TimeoutError):
    """Raised when `GpuLock.acquire()` cannot obtain the GPU lock before `timeout_sec`."""


class GpuLock:
    """Cross-process atomic file lock (`local-uat/.gpu.lock`) with stale-PID recovery.

    Example:
        with GpuLock(owner="uat-qwen-fast", model="Qwen3-4B-Instruct-2507-Qwencoin"):
            # Start GPU server, run 7 scenarios, cleanly shut down server
            ...
    """

    def __init__(
        self,
        *,
        lock_path: Path | str = DEFAULT_LOCK_PATH,
        owner: str = "",
        model: str = "",
        timeout_sec: float = 3600.0,
        poll_sec: float = 1.0,
        max_lock_age_sec: float | None = None,
        quiet: bool = False,
    ):
        self.lock_path = Path(lock_path).resolve()
        self.owner = owner or f"pid-{os.getpid()}"
        self.model = model
        self.timeout_sec = float(timeout_sec)
        self.poll_sec = max(0.05, float(poll_sec))
        self.max_lock_age_sec = max_lock_age_sec
        self.quiet = quiet
        self._acquired = False
        self._token = f"{os.getpid()}-{time.time_ns()}"
        self.metadata: dict[str, Any] = {}

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> dict[str, Any]:
        """Block until the atomic GPU lock is acquired or `timeout_sec` expires."""
        if self._acquired:
            return dict(self.metadata)

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_sec
        last_log = 0.0
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY

        while True:
            try:
                fd = os.open(str(self.lock_path), flags, 0o644)
                meta = {
                    "schema": "qwencoin-gpu-lock/1",
                    "token": self._token,
                    "pid": os.getpid(),
                    "owner": self.owner,
                    "model": self.model,
                    "hostname": socket.gethostname(),
                    "platform": platform.platform(),
                    "acquired_utc": datetime.now(timezone.utc).isoformat(),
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
                if not self.quiet:
                    print(
                        f"[gpu_lock] ACQUIRED {self.lock_path.name} "
                        f"(owner={self.owner}, model={self.model or '-'}, pid={os.getpid()})",
                        file=sys.stderr,
                        flush=True,
                    )
                return dict(meta)
            except FileExistsError:
                if _try_reclaim_stale_lock(
                    self.lock_path,
                    max_lock_age_sec=self.max_lock_age_sec,
                ):
                    continue

                now = time.monotonic()
                if now >= deadline:
                    holder = read_lock_info(self.lock_path)
                    raise GpuLockTimeoutError(
                        f"Timed out after {self.timeout_sec:.1f}s waiting for {self.lock_path} "
                        f"(held by: {json.dumps(holder)})"
                    )

                if not self.quiet and (now - last_log >= 15.0):
                    holder = read_lock_info(self.lock_path) or {}
                    print(
                        f"[gpu_lock] Waiting for GPU lock (owner={holder.get('owner')}, "
                        f"model={holder.get('model')}, pid={holder.get('pid')})...",
                        file=sys.stderr,
                        flush=True,
                    )
                    last_log = now
                time.sleep(min(self.poll_sec, max(0.05, deadline - now)))

    def release(self) -> None:
        """Release the lock only if this instance still owns it."""
        if not self._acquired:
            return
        try:
            current = read_lock_info(self.lock_path)
            if current is None or current.get("token") == self._token:
                self.lock_path.unlink(missing_ok=True)
                if not self.quiet:
                    print(
                        f"[gpu_lock] RELEASED {self.lock_path.name} "
                        f"(owner={self.owner}, model={self.model or '-'}, pid={os.getpid()})",
                        file=sys.stderr,
                        flush=True,
                    )
        finally:
            self._acquired = False

    def __enter__(self) -> "GpuLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.release()


def _cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cross-process atomic GPU lock manager (`local-uat/.gpu.lock`).")
    ap.add_argument("--lock-path", type=Path, default=DEFAULT_LOCK_PATH)
    ap.add_argument("--owner", type=str, default="cli")
    ap.add_argument("--model", type=str, default="")
    ap.add_argument("--timeout", type=float, default=3600.0)
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--status", action="store_true", help="Print current GPU lock holder and PID liveness as JSON")
    ap.add_argument("--reclaim-stale", action="store_true", help="Reclaim lock if holder PID is dead")
    ap.add_argument("--exec", dest="exec_cmd", nargs=argparse.REMAINDER, help="Run a command while holding the GPU lock")
    args = ap.parse_args(argv)

    if args.status:
        info = read_lock_info(args.lock_path)
        if info is None:
            print(json.dumps({"locked": False, "lock_path": str(args.lock_path)}, indent=2))
            return 0
        pid = info.get("pid")
        alive = is_pid_alive(pid) if isinstance(pid, int) else False
        print(
            json.dumps(
                {
                    "locked": True,
                    "lock_path": str(args.lock_path),
                    "holder_alive": alive,
                    "age_sec": round(_file_age_seconds(args.lock_path), 2),
                    "holder": info,
                },
                indent=2,
            )
        )
        return 0

    if args.reclaim_stale:
        reclaimed = _try_reclaim_stale_lock(args.lock_path)
        print(json.dumps({"reclaimed": reclaimed, "lock_path": str(args.lock_path)}))
        return 0

    if args.exec_cmd:
        cmd = list(args.exec_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            ap.error("--exec requires a command to run")
        with GpuLock(
            lock_path=args.lock_path,
            owner=args.owner,
            model=args.model,
            timeout_sec=args.timeout,
            poll_sec=args.poll,
        ):
            proc = subprocess.run(cmd)
            return int(proc.returncode)

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
