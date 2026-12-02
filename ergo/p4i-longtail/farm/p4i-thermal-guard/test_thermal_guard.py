#!/usr/bin/env python3
"""Comprehensive unit and real-process integration test suite for `thermal_guard.py`.

Pure Python 3 standard library (`unittest`), zero external dependencies,
zero hardcoded local paths, zero secrets. Run with:
    python -B test_thermal_guard.py
"""
from __future__ import annotations

import http.server
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import thermal_guard as tg  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers: Free Ephemeral Local Ports & Self-Contained Mock Slot Script
# ---------------------------------------------------------------------------


def _reserve_free_ports(count: int) -> list[int]:
    """Reserve `count` distinct free localhost TCP ports."""
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(int(s.getsockname()[1]))
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


# Inline mock HTTP `llama-server` script executed by child subprocesses during tests.
# Supports:
#   --port <int>
#   --loading-probes <int>    : returns HTTP 503 {"status":"loading model"} N times first
#   --wedge-file <path>       : if this file exists, accept TCP and hang forever (wedged slot)
#   --spawn-grandchild <path> : spawns a long-sleeping grandchild and writes its PID to <path>
#   --crash-after <float>     : exits with rc=1 after <float> seconds
_MOCK_SLOT_CODE = r"""
import argparse, http.server, json, os, signal, socketserver, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--loading-probes", type=int, default=0)
ap.add_argument("--wedge-file", type=str, default="")
ap.add_argument("--spawn-grandchild", type=str, default="")
ap.add_argument("--crash-after", type=float, default=-1.0)
args = ap.parse_args()

if args.crash_after >= 0.0:
    if args.crash_after > 0:
        time.sleep(args.crash_after)
    sys.exit(1)

if args.spawn_grandchild:
    gc = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(300)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(args.spawn_grandchild, "w", encoding="utf-8") as fh:
        fh.write(str(gc.pid))

state = {"remaining_loading": int(args.loading_probes)}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        return

    def do_GET(self):
        if self.path != "/health":
            self.send_response(404)
            self.end_headers()
            return
        if args.wedge_file and os.path.exists(args.wedge_file):
            # Simulate a wedged/deadlocked inference slot: TCP accepted, never responds
            time.sleep(300)
            return
        if state["remaining_loading"] > 0:
            state["remaining_loading"] -= 1
            body = json.dumps({"status": "loading model"}).encode("utf-8")
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"status": "ok", "pid": os.getpid()}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

srv = ThreadedServer(("127.0.0.1", args.port), Handler)

def _stop(_sig, _frame):
    os._exit(0)

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
if hasattr(signal, "SIGBREAK"):
    signal.signal(signal.SIGBREAK, _stop)

srv.serve_forever(poll_interval=0.05)
"""


def _mock_slot_cmd(
    port: int,
    *,
    loading_probes: int = 0,
    wedge_file: Path | None = None,
    grandchild_pid_file: Path | None = None,
    crash_after: float | None = None,
) -> tuple[str, ...]:
    cmd = [
        sys.executable,
        "-B",
        "-c",
        _MOCK_SLOT_CODE,
        "--port",
        str(port),
        "--loading-probes",
        str(loading_probes),
    ]
    if wedge_file is not None:
        cmd.extend(["--wedge-file", str(wedge_file)])
    if grandchild_pid_file is not None:
        cmd.extend(["--spawn-grandchild", str(grandchild_pid_file)])
    if crash_after is not None:
        cmd.extend(["--crash-after", str(crash_after)])
    return tuple(cmd)


def _wait_until(predicate, *, timeout: float = 10.0, step_fn=None, poll: float = 0.04) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if step_fn is not None:
            step_fn()
        if predicate():
            return True
        time.sleep(poll)
    return bool(predicate())


def _make_telemetry(temp_c: float, vram_used_mib: float, vram_total_mib: float = 10000.0) -> tg.GpuTelemetrySnapshot:
    return tg.GpuTelemetrySnapshot(
        timestamp_utc=tg._utc_now_iso(),
        source="mock-telemetry",
        available=True,
        devices=(
            tg.GpuDeviceMetrics(
                index=0,
                name="MockGPU-0",
                temp_c=temp_c,
                vram_used_mib=vram_used_mib,
                vram_total_mib=vram_total_mib,
                gpu_util_pct=50.0,
                power_w=120.0,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 1. Policies, Command Builder & Portable JSON Config Tests
# ---------------------------------------------------------------------------


class TestPoliciesAndConfig(unittest.TestCase):
    def test_backoff_policy_exponential_cap_and_jitter(self) -> None:
        bp = tg.BackoffPolicy(initial_delay_sec=1.0, multiplier=2.0, max_delay_sec=5.0, jitter_ratio=0.0)
        self.assertEqual(bp.delay_for_attempt(1), 1.0)
        self.assertEqual(bp.delay_for_attempt(2), 2.0)
        self.assertEqual(bp.delay_for_attempt(3), 4.0)
        self.assertEqual(bp.delay_for_attempt(4), 5.0)
        self.assertEqual(bp.delay_for_attempt(10), 5.0)

        bp_j = tg.BackoffPolicy(initial_delay_sec=2.0, multiplier=2.0, max_delay_sec=10.0, jitter_ratio=0.25)
        rng = random.Random(42)
        for _ in range(20):
            d = bp_j.delay_for_attempt(2, rng=rng)
            self.assertGreaterEqual(d, 3.0)
            self.assertLessEqual(d, 5.0)

    def test_invalid_policies_rejected(self) -> None:
        with self.assertRaises(ValueError):
            tg.BackoffPolicy(initial_delay_sec=5.0, max_delay_sec=1.0)
        with self.assertRaises(ValueError):
            tg.CircuitBreakerPolicy(max_restarts=0)
        with self.assertRaises(ValueError):
            tg.ThermalPolicy(resume_temp_c=86.0, throttle_temp_c=86.0, critical_temp_c=92.0)
        with self.assertRaises(ValueError):
            tg.ThermalPolicy(vram_resume_pct=96.0, vram_critical_pct=95.0)

    def test_slot_and_farm_validation(self) -> None:
        s0 = tg.SlotConfig.from_llama_server(
            slot_id="slot-0",
            executable="llama-server",
            model_path="model.gguf",
            host="127.0.0.1",
            port=8081,
            device="Vulkan0",
            extra_args=("--jinja",),
        )
        self.assertIn("--jinja", s0.command)
        self.assertIn("--device", s0.command)
        self.assertEqual(s0.health_url, "http://127.0.0.1:8081/health")

        # Duplicate port rejected
        s_dup = tg.SlotConfig(slot_id="slot-1", command=("echo", "ok"), host="127.0.0.1", port=8081)
        with self.assertRaises(ValueError):
            tg.FarmConfig(slots=(s0, s_dup))

        # Duplicate slot_id rejected
        s_dup_id = tg.SlotConfig(slot_id="slot-0", command=("echo", "ok"), host="127.0.0.1", port=8082)
        with self.assertRaises(ValueError):
            tg.FarmConfig(slots=(s0, s_dup_id))

    def test_load_farm_config_from_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "farm.json"
            manifest = {
                "lock_path": str(Path(tmp) / ".gpu.lock"),
                "lock_owner": "test-farm",
                "backoff": {"initial_delay_sec": 0.5, "multiplier": 2.0, "max_delay_sec": 8.0},
                "circuit_breaker": {"max_restarts": 4, "window_sec": 120.0},
                "slots": [
                    {"slot_id": "s0", "command": [sys.executable, "-V"], "port": 18101, "shed_priority": 0},
                    {"slot_id": "s1", "command": [sys.executable, "-V"], "port": 18102, "shed_priority": 1},
                ],
            }
            cfg_path.write_text(json.dumps(manifest), encoding="utf-8")
            fc = tg.load_farm_config_from_json(cfg_path)
            self.assertEqual(len(fc.slots), 2)
            self.assertEqual(fc.backoff.initial_delay_sec, 0.5)
            self.assertEqual(fc.circuit_breaker.max_restarts, 4)
            self.assertEqual(fc.lock_owner, "test-farm")


# ---------------------------------------------------------------------------
# 2. Shared `.gpu.lock` Mutual Exclusion & Stale-PID Recovery Tests
# ---------------------------------------------------------------------------


class TestSharedGpuLock(unittest.TestCase):
    def test_mutual_exclusion_and_token_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            lock1 = tg.SharedGpuLock(lock_path=lp, owner="owner-1", slot_ids=("slot-0",), timeout_sec=0.1)
            meta = lock1.acquire()
            self.assertTrue(lp.is_file())
            self.assertEqual(meta["schema"], tg.GPU_LOCK_SCHEMA)
            self.assertEqual(meta["pid"], os.getpid())

            lock2 = tg.SharedGpuLock(lock_path=lp, owner="owner-2", timeout_sec=0.15, poll_sec=0.03)
            with self.assertRaises(tg.GpuLockTimeoutError):
                lock2.acquire()

            self.assertTrue(lock1.release())
            self.assertFalse(lp.exists())

            # Now lock2 can acquire cleanly
            lock2.acquire()
            self.assertTrue(lp.is_file())
            # Calling release on lock1 again must NOT disturb lock2's lock
            self.assertFalse(lock1.release())
            self.assertTrue(lp.is_file())
            self.assertTrue(lock2.release())
            self.assertFalse(lp.exists())

    def test_stale_dead_pid_lock_reclamation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            # Spawn a trivial process that exits immediately so we get a guaranteed dead PID
            done = subprocess.Popen([sys.executable, "-B", "-c", "pass"])
            dead_pid = int(done.pid)
            done.wait(timeout=10)
            self.assertTrue(_wait_until(lambda: not tg.is_pid_alive(dead_pid), timeout=3.0))

            stale_meta = {
                "schema": tg.GPU_LOCK_SCHEMA,
                "token": "stale-token",
                "pid": dead_pid,
                "owner": "crashed-supervisor",
                "hostname": socket.gethostname(),
            }
            lp.write_text(json.dumps(stale_meta), encoding="utf-8")

            lock = tg.SharedGpuLock(lock_path=lp, owner="fresh-supervisor", timeout_sec=2.0, poll_sec=0.05)
            meta = lock.acquire()
            try:
                self.assertEqual(meta["owner"], "fresh-supervisor")
                self.assertEqual(meta["pid"], os.getpid())
            finally:
                lock.release()
            self.assertFalse(lp.exists())


# ---------------------------------------------------------------------------
# 3. GPU Telemetry Provider Parsers & Hooks Tests
# ---------------------------------------------------------------------------


class TestTelemetryProviders(unittest.TestCase):
    def test_nvidia_smi_csv_parser(self) -> None:
        csv_text = (
            "0, GeForce RTX 4090, 74, 18432, 24576, 88, 315.4\n"
            "1, GeForce RTX 4090, 81, 20480, 24576, [N/A], 340.0\n"
        )
        devs = tg.NvidiaSmiTelemetryProvider.parse_csv(csv_text)
        self.assertEqual(len(devs), 2)
        self.assertEqual(devs[0].temp_c, 74.0)
        self.assertEqual(devs[1].temp_c, 81.0)
        self.assertIsNone(devs[1].gpu_util_pct)
        snap = tg.GpuTelemetrySnapshot(tg._utc_now_iso(), "nvidia-smi", True, tuple(devs))
        self.assertEqual(snap.max_temp_c, 81.0)
        self.assertAlmostEqual(snap.max_vram_pct or 0.0, 83.33, places=2)
        self.assertEqual(snap.total_vram_used_mib, 38912.0)

    def test_rocm_smi_json_parser(self) -> None:
        sample = {
            "card0": {
                "Card series": "Radeon 8060S",
                "Temperature (Sensor junction) (C)": "79.5",
                "VRAM Total Used Memory (B)": str(64 * 1024 * 1024 * 1024),
                "VRAM Total Memory (B)": str(96 * 1024 * 1024 * 1024),
                "GPU use (%)": "92",
            }
        }
        devs = tg.RocmSmiTelemetryProvider.parse_json(json.dumps(sample))
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0].name, "Radeon 8060S")
        self.assertEqual(devs[0].temp_c, 79.5)
        self.assertAlmostEqual(devs[0].vram_used_pct or 0.0, 66.67, places=2)

    def test_linux_sysfs_provider_mock_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            drm = Path(tmp) / "drm"
            hw = drm / "card0" / "device" / "hwmon" / "hwmon0"
            hw.mkdir(parents=True)
            (hw / "temp1_input").write_text("72500\n", encoding="utf-8")
            (drm / "card0" / "device" / "mem_info_vram_used").write_text(str(8192 * 1024 * 1024), encoding="utf-8")
            (drm / "card0" / "device" / "mem_info_vram_total").write_text(str(16384 * 1024 * 1024), encoding="utf-8")
            (drm / "card0" / "device" / "gpu_busy_percent").write_text("67\n", encoding="utf-8")

            prov = tg.LinuxSysfsTelemetryProvider(sysfs_drm_root=drm)
            snap = prov.poll()
            self.assertTrue(snap.available)
            self.assertEqual(snap.max_temp_c, 72.5)
            self.assertEqual(snap.max_vram_pct, 50.0)
            self.assertEqual(snap.devices[0].gpu_util_pct, 67.0)

    def test_callback_and_composite_fail_safe(self) -> None:
        def _boom() -> tg.GpuTelemetrySnapshot:
            raise RuntimeError("sensor read fault")

        bad = tg.CallbackTelemetryProvider(_boom, name="broken")
        good = tg.CallbackTelemetryProvider(lambda: _make_telemetry(62.0, 2500.0), name="good")
        comp = tg.CompositeTelemetryProvider([bad, good])
        snap = comp.poll()
        self.assertTrue(snap.available)
        self.assertEqual(snap.max_temp_c, 62.0)

        comp_none = tg.CompositeTelemetryProvider([bad])
        snap_none = comp_none.poll()
        self.assertFalse(snap_none.available)
        self.assertIn("RuntimeError", snap_none.error)


# ---------------------------------------------------------------------------
# 4. Concurrent N-Slot Supervision, Startup Grace & Atomic Status Tests
# ---------------------------------------------------------------------------


class TestMultiSlotSupervision(unittest.TestCase):
    def test_three_concurrent_slots_with_loading_grace_and_lock(self) -> None:
        ports = _reserve_free_ports(3)
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            status_file = Path(tmp) / "status.json"
            slots = (
                tg.SlotConfig(slot_id="slot-0", command=_mock_slot_cmd(ports[0], loading_probes=2), port=ports[0]),
                tg.SlotConfig(slot_id="slot-1", command=_mock_slot_cmd(ports[1]), port=ports[1]),
                tg.SlotConfig(slot_id="slot-2", command=_mock_slot_cmd(ports[2]), port=ports[2]),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                status_file=status_file,
                health=tg.HealthProbePolicy(
                    probe_interval_sec=0.15,
                    probe_timeout_sec=1.0,
                    startup_timeout_sec=10.0,
                    startup_poll_initial_sec=0.05,
                    startup_poll_max_sec=0.2,
                ),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(60.0, 3000.0)),
            )
            sup.start()
            try:
                self.assertTrue(lp.is_file())
                self.assertTrue(sup.gpu_lock_held)
                ok = _wait_until(
                    lambda: all(sup.get_slot(f"slot-{i}").state == tg.SlotState.HEALTHY for i in range(3)),
                    timeout=10.0,
                    step_fn=sup.step,
                )
                self.assertTrue(ok, f"Slots failed to become healthy: {sup.snapshot()}")
                pids = [sup.get_slot(f"slot-{i}").last_pid for i in range(3)]
                self.assertTrue(all(isinstance(p, int) and tg.is_pid_alive(p) for p in pids))

                # Atomic JSON status snapshot written cleanly
                self.assertTrue(status_file.is_file())
                st = json.loads(status_file.read_text(encoding="utf-8"))
                self.assertEqual(st["slots_healthy"], 3)
                self.assertEqual(st["slots_total"], 3)
                self.assertTrue(st["gpu_lock_held"])
            finally:
                summary = sup.stop(reason="test_done")

            self.assertTrue(summary["zero_orphans"])
            self.assertTrue(summary["gpu_lock_released"])
            self.assertFalse(lp.exists())
            for p in pids:
                assert p is not None
                self.assertFalse(tg.is_pid_alive(p))


# ---------------------------------------------------------------------------
# 5. Wedged / Hung Slot Detection & Non-Blocking Sibling Probes
# ---------------------------------------------------------------------------


class TestWedgedSlotDetection(unittest.TestCase):
    def test_wedged_slot_detected_killed_and_recovered_while_sibling_healthy(self) -> None:
        ports = _reserve_free_ports(2)
        with tempfile.TemporaryDirectory() as tmp:
            wedge_flag = Path(tmp) / "wedge_slot0.flag"
            lp = Path(tmp) / ".gpu.lock"
            slots = (
                tg.SlotConfig(
                    slot_id="slot-0",
                    command=_mock_slot_cmd(ports[0], wedge_file=wedge_flag),
                    port=ports[0],
                ),
                tg.SlotConfig(
                    slot_id="slot-1",
                    command=_mock_slot_cmd(ports[1]),
                    port=ports[1],
                ),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                backoff=tg.BackoffPolicy(initial_delay_sec=0.1, multiplier=2.0, max_delay_sec=1.0),
                health=tg.HealthProbePolicy(
                    probe_interval_sec=0.1,
                    probe_timeout_sec=0.25,
                    startup_timeout_sec=10.0,
                    startup_poll_initial_sec=0.05,
                    probe_backoff_initial_sec=0.05,
                    probe_backoff_multiplier=1.5,
                    probe_backoff_max_sec=0.2,
                    wedge_failure_threshold=2,
                    grace_shutdown_sec=0.2,
                    kill_shutdown_sec=2.0,
                ),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(62.0, 2000.0)),
            )
            sup.start()
            try:
                self.assertTrue(
                    _wait_until(
                        lambda: sup.get_slot("slot-0").state == tg.SlotState.HEALTHY
                        and sup.get_slot("slot-1").state == tg.SlotState.HEALTHY,
                        timeout=10.0,
                        step_fn=sup.step,
                    )
                )
                old_pid = sup.get_slot("slot-0").last_pid
                sibling_pid = sup.get_slot("slot-1").last_pid
                assert old_pid is not None and sibling_pid is not None

                # Wedge slot-0 (accepts TCP on /health and hangs forever!)
                wedge_flag.write_text("wedged", encoding="utf-8")

                # Wait for watchdog to detect wedge and kill old_pid
                detected = _wait_until(
                    lambda: sup.get_slot("slot-0").wedge_detections >= 1,
                    timeout=10.0,
                    step_fn=sup.step,
                )
                self.assertTrue(detected, f"Watchdog failed to detect wedged slot: {sup.snapshot()}")
                self.assertFalse(tg.is_pid_alive(old_pid), "Wedged slot old PID survived kill!")

                # Sibling slot-1 remained healthy and undisturbed
                self.assertEqual(sup.get_slot("slot-1").state, tg.SlotState.HEALTHY)
                self.assertEqual(sup.get_slot("slot-1").last_pid, sibling_pid)

                # Clear wedge condition so restarted slot-0 comes back healthy with a NEW PID
                wedge_flag.unlink(missing_ok=True)
                recovered = _wait_until(
                    lambda: sup.get_slot("slot-0").state == tg.SlotState.HEALTHY
                    and sup.get_slot("slot-0").last_pid != old_pid,
                    timeout=10.0,
                    step_fn=sup.step,
                )
                self.assertTrue(recovered, f"Slot-0 did not recover after wedge recycle: {sup.snapshot()}")
                self.assertGreaterEqual(sup.get_slot("slot-0").total_restarts, 1)
            finally:
                summary = sup.stop(reason="test_done")
            self.assertTrue(summary["zero_orphans"])
            self.assertFalse(lp.exists())


# ---------------------------------------------------------------------------
# 6. Exponential Backoff, Circuit Breaker & Healthy-Stability Reset
# ---------------------------------------------------------------------------


class TestBackoffAndCircuitBreaker(unittest.TestCase):
    def test_exponential_backoff_and_max_restart_circuit_breaker(self) -> None:
        ports = _reserve_free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            slots = (
                tg.SlotConfig(
                    slot_id="crasher",
                    command=_mock_slot_cmd(ports[0], crash_after=0.0),
                    port=ports[0],
                ),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                backoff=tg.BackoffPolicy(initial_delay_sec=0.1, multiplier=2.0, max_delay_sec=1.0),
                circuit_breaker=tg.CircuitBreakerPolicy(max_restarts=3, window_sec=60.0),
                health=tg.HealthProbePolicy(probe_interval_sec=0.1, probe_timeout_sec=0.5),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(55.0, 1000.0)),
            )
            sup.start()
            try:
                tripped = _wait_until(
                    lambda: sup.get_slot("crasher").state == tg.SlotState.TRIPPED,
                    timeout=10.0,
                    step_fn=sup.step,
                )
                self.assertTrue(tripped, f"Circuit breaker did not trip: {sup.snapshot()}")

                rt = sup.get_slot("crasher")
                self.assertEqual(rt.total_restarts, 3)
                self.assertIn("Circuit breaker tripped", rt.trip_reason)

                backoff_events = [e for e in sup.events if e.event_type == "slot_backoff_scheduled"]
                delays = [float(e.data["delay_sec"]) for e in backoff_events]
                self.assertEqual(delays, [0.1, 0.2, 0.4])

                # Stepping further must NOT spawn new processes while tripped
                pids_before = set(sup.tracked_pids_history)
                sup.step()
                self.assertEqual(sup.get_slot("crasher").state, tg.SlotState.TRIPPED)
                self.assertEqual(sup.tracked_pids_history, pids_before)

                # Manual reset moves slot back to BACKOFF ready for restart
                sup.reset_circuit_breaker("crasher")
                self.assertEqual(sup.get_slot("crasher").state, tg.SlotState.BACKOFF)
                self.assertEqual(sup.get_slot("crasher").consecutive_restarts, 0)
            finally:
                summary = sup.stop(reason="test_done")
            self.assertTrue(summary["zero_orphans"])
            self.assertFalse(lp.exists())

    def test_healthy_stability_resets_backoff_counter(self) -> None:
        ports = _reserve_free_ports(1)
        fake_now = [100.0]

        def _clock() -> float:
            return fake_now[0]

        slots = (tg.SlotConfig(slot_id="s0", command=_mock_slot_cmd(ports[0]), port=ports[0]),)
        cfg = tg.FarmConfig(
            slots=slots,
            lock_path=None,
            backoff=tg.BackoffPolicy(initial_delay_sec=1.0, multiplier=2.0, max_delay_sec=8.0, healthy_reset_sec=10.0),
            health=tg.HealthProbePolicy(
                probe_interval_sec=0.1,
                probe_timeout_sec=1.0,
                startup_timeout_sec=30.0,
                startup_poll_initial_sec=0.05,
            ),
        )
        sup = tg.ThermalGuardSupervisor(
            cfg,
            telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(55.0, 1000.0)),
            clock=_clock,
        )
        sup.start()
        try:
            def _step_advancing() -> None:
                fake_now[0] += 0.2
                sup.step()

            self.assertTrue(
                _wait_until(
                    lambda: sup.get_slot("s0").state == tg.SlotState.HEALTHY,
                    timeout=10.0,
                    step_fn=_step_advancing,
                )
            )
            rt = sup.get_slot("s0")
            rt.consecutive_restarts = 3
            fake_now[0] += 11.0
            sup.step()
            self.assertEqual(rt.consecutive_restarts, 0)
            self.assertTrue(any(e.event_type == "backoff_reset" for e in sup.events))
        finally:
            sup.stop(reason="test_done")


# ---------------------------------------------------------------------------
# 7. Thermal & VRAM Telemetry Guardrails with Hysteresis Tests
# ---------------------------------------------------------------------------


class TestThermalAndVramGuardrails(unittest.TestCase):
    def test_warn_throttle_vram_critical_hysteresis_and_recovery(self) -> None:
        ports = _reserve_free_ports(3)
        sensor = {"temp": 64.0, "vram_used": 4000.0, "vram_total": 10000.0}
        telemetry_seen: list[tg.GpuTelemetrySnapshot] = []
        fake_now = [1000.0]

        slots = (
            tg.SlotConfig(slot_id="slot-0", command=_mock_slot_cmd(ports[0]), port=ports[0], shed_priority=0),
            tg.SlotConfig(slot_id="slot-1", command=_mock_slot_cmd(ports[1]), port=ports[1], shed_priority=1),
            tg.SlotConfig(slot_id="slot-2", command=_mock_slot_cmd(ports[2]), port=ports[2], shed_priority=2),
        )
        cfg = tg.FarmConfig(
            slots=slots,
            lock_path=None,
            health=tg.HealthProbePolicy(
                probe_interval_sec=0.2,
                probe_timeout_sec=1.0,
                startup_timeout_sec=30.0,
                startup_poll_initial_sec=0.05,
            ),
            thermal=tg.ThermalPolicy(
                poll_interval_sec=1.0,
                warn_temp_c=80.0,
                throttle_temp_c=86.0,
                critical_temp_c=92.0,
                resume_temp_c=76.0,
                vram_warn_pct=88.0,
                vram_critical_pct=96.0,
                vram_resume_pct=82.0,
                resume_cooldown_sec=3.0,
                min_slots_on_throttle=1,
            ),
        )
        sup = tg.ThermalGuardSupervisor(
            cfg,
            telemetry_provider=tg.CallbackTelemetryProvider(
                lambda: _make_telemetry(sensor["temp"], sensor["vram_used"], sensor["vram_total"])
            ),
            on_telemetry=telemetry_seen.append,
            clock=lambda: fake_now[0],
        )
        sup.start()
        try:
            def _advance_step(dt: float = 0.25) -> None:
                fake_now[0] += dt
                sup.step()

            # 1. All 3 slots come up healthy at normal temp/VRAM
            self.assertTrue(
                _wait_until(
                    lambda: all(sup.get_slot(f"slot-{i}").state == tg.SlotState.HEALTHY for i in range(3)),
                    timeout=10.0,
                    step_fn=lambda: _advance_step(0.2),
                )
            )
            self.assertEqual(sup.thermal_level, "normal")
            self.assertGreaterEqual(len(telemetry_seen), 1)
            pid2 = sup.get_slot("slot-2").last_pid
            pid1 = sup.get_slot("slot-1").last_pid
            pid0 = sup.get_slot("slot-0").last_pid
            assert pid0 is not None and pid1 is not None and pid2 is not None

            # 2. Warning temp (82C) -> warning event, 0 slots paused
            sensor["temp"] = 82.0
            _advance_step(1.5)
            self.assertEqual(sup.thermal_level, "warning")
            self.assertTrue(all(sup.get_slot(f"slot-{i}").state == tg.SlotState.HEALTHY for i in range(3)))

            # 3. Throttle temp (87C) -> sheds highest shed_priority slot-2 cleanly
            sensor["temp"] = 87.0
            _advance_step(1.5)
            self.assertEqual(sup.thermal_level, "throttled")
            self.assertEqual(sup.get_slot("slot-2").state, tg.SlotState.THERMAL_PAUSED)
            self.assertFalse(tg.is_pid_alive(pid2))
            self.assertEqual(sup.get_slot("slot-1").state, tg.SlotState.HEALTHY)
            self.assertEqual(sup.get_slot("slot-0").state, tg.SlotState.HEALTHY)

            # 4. VRAM critical (97%, normal temp) -> sheds slot-1 down to min_slots_on_throttle=1
            sensor["temp"] = 70.0
            sensor["vram_used"] = 9700.0
            _advance_step(1.5)
            self.assertEqual(sup.get_slot("slot-1").state, tg.SlotState.THERMAL_PAUSED)
            self.assertFalse(tg.is_pid_alive(pid1))
            self.assertEqual(sup.get_slot("slot-0").state, tg.SlotState.HEALTHY)

            # 5. Hysteresis band (78C > 76C resume, 85% > 82% resume) -> paused slots MUST remain paused
            sensor["temp"] = 78.0
            sensor["vram_used"] = 8500.0
            _advance_step(5.0)
            self.assertEqual(sup.get_slot("slot-2").state, tg.SlotState.THERMAL_PAUSED)
            self.assertEqual(sup.get_slot("slot-1").state, tg.SlotState.THERMAL_PAUSED)

            # 6. Critical temp (94C) -> emergency pauses slot-0 as well (0 active slots)
            sensor["temp"] = 94.0
            sensor["vram_used"] = 5000.0
            _advance_step(1.5)
            self.assertEqual(sup.thermal_level, "critical")
            self.assertEqual(sup.get_slot("slot-0").state, tg.SlotState.THERMAL_PAUSED)
            self.assertFalse(tg.is_pid_alive(pid0))

            # 7. Cool down below resume thresholds (70C, 40% VRAM):
            # First tick starts cooldown timer; still paused until resume_cooldown_sec=3.0 elapses
            sensor["temp"] = 70.0
            sensor["vram_used"] = 4000.0
            _advance_step(1.5)
            self.assertEqual(sup.get_slot("slot-0").state, tg.SlotState.THERMAL_PAUSED)

            # After >= 3.0s continuous cooldown -> all 3 slots automatically resume and become HEALTHY
            _advance_step(3.5)
            self.assertEqual(sup.thermal_level, "normal")
            recovered = _wait_until(
                lambda: all(sup.get_slot(f"slot-{i}").state == tg.SlotState.HEALTHY for i in range(3)),
                timeout=10.0,
                step_fn=lambda: _advance_step(0.2),
            )
            self.assertTrue(recovered, f"Slots did not recover after thermal cooldown: {sup.snapshot()}")
        finally:
            summary = sup.stop(reason="test_done")
        self.assertTrue(summary["zero_orphans"])


# ---------------------------------------------------------------------------
# 8. Zero-Orphan Process-Group, Signal & Hard-Kill Kernel Job Object Tests
# ---------------------------------------------------------------------------


class TestZeroOrphanAndSignalTeardown(unittest.TestCase):
    def test_grandchild_process_tree_zero_orphans(self) -> None:
        ports = _reserve_free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            gc_pid_file = Path(tmp) / "grandchild.pid"
            lp = Path(tmp) / ".gpu.lock"
            slots = (
                tg.SlotConfig(
                    slot_id="slot-tree",
                    command=_mock_slot_cmd(ports[0], grandchild_pid_file=gc_pid_file),
                    port=ports[0],
                ),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                health=tg.HealthProbePolicy(
                    probe_interval_sec=0.1,
                    probe_timeout_sec=1.0,
                    startup_timeout_sec=10.0,
                    startup_poll_initial_sec=0.05,
                ),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(55.0, 1000.0)),
            )
            sup.start()
            try:
                self.assertTrue(
                    _wait_until(
                        lambda: sup.get_slot("slot-tree").state == tg.SlotState.HEALTHY and gc_pid_file.is_file(),
                        timeout=10.0,
                        step_fn=sup.step,
                    )
                )
                rt = sup.get_slot("slot-tree")
                assert rt.managed is not None
                child_pid = rt.managed.pid
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
                self.assertTrue(tg.is_pid_alive(child_pid))
                self.assertTrue(tg.is_pid_alive(gc_pid))
                if os.name == "nt":
                    self.assertTrue(rt.managed.win_job_assigned, "Win32 Job Object assignment should succeed")
            finally:
                summary = sup.stop(reason="grandchild_test")

            self.assertTrue(summary["zero_orphans"])
            self.assertTrue(summary["gpu_lock_released"])
            self.assertFalse(lp.exists())
            self.assertFalse(tg.is_pid_alive(child_pid), f"Child PID {child_pid} leaked!")
            self.assertTrue(
                _wait_until(lambda: not tg.is_pid_alive(gc_pid), timeout=3.0),
                f"Grandchild PID {gc_pid} survived process-group cleanup!",
            )

    def test_in_process_sigint_releases_lock_and_kills_children(self) -> None:
        ports = _reserve_free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            gc_pid_file = Path(tmp) / "gc_int.pid"
            slots = (
                tg.SlotConfig(
                    slot_id="s0",
                    command=_mock_slot_cmd(ports[0], grandchild_pid_file=gc_pid_file),
                    port=ports[0],
                ),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                tick_interval_sec=0.05,
                health=tg.HealthProbePolicy(
                    probe_interval_sec=0.1,
                    probe_timeout_sec=1.0,
                    startup_timeout_sec=10.0,
                    startup_poll_initial_sec=0.05,
                ),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(55.0, 1000.0)),
            )

            def _send_sigint_when_ready() -> None:
                _wait_until(
                    lambda: sup.get_slot("s0").state == tg.SlotState.HEALTHY and gc_pid_file.is_file(),
                    timeout=10.0,
                )
                signal.raise_signal(signal.SIGINT)

            t = threading.Thread(target=_send_sigint_when_ready, daemon=True)
            t.start()
            summary = sup.run_forever(max_duration_sec=15.0, install_signals=True)
            t.join(timeout=5.0)

            self.assertEqual(summary["signal"], int(signal.SIGINT))
            self.assertTrue(summary["zero_orphans"])
            self.assertTrue(summary["gpu_lock_released"])
            self.assertFalse(lp.exists())
            gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
            self.assertTrue(_wait_until(lambda: not tg.is_pid_alive(gc_pid), timeout=3.0))

    def test_in_process_sigterm_releases_lock_and_kills_children(self) -> None:
        ports = _reserve_free_ports(2)
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / ".gpu.lock"
            gc_pid_file = Path(tmp) / "gc.pid"
            slots = (
                tg.SlotConfig(
                    slot_id="s0",
                    command=_mock_slot_cmd(ports[0], grandchild_pid_file=gc_pid_file),
                    port=ports[0],
                ),
                tg.SlotConfig(slot_id="s1", command=_mock_slot_cmd(ports[1]), port=ports[1]),
            )
            cfg = tg.FarmConfig(
                slots=slots,
                lock_path=lp,
                tick_interval_sec=0.05,
                health=tg.HealthProbePolicy(
                    probe_interval_sec=0.1,
                    probe_timeout_sec=1.0,
                    startup_timeout_sec=10.0,
                    startup_poll_initial_sec=0.05,
                ),
            )
            sup = tg.ThermalGuardSupervisor(
                cfg,
                telemetry_provider=tg.CallbackTelemetryProvider(lambda: _make_telemetry(55.0, 1000.0)),
            )

            def _send_sigterm_when_ready() -> None:
                _wait_until(
                    lambda: sup.get_slot("s0").state == tg.SlotState.HEALTHY
                    and sup.get_slot("s1").state == tg.SlotState.HEALTHY
                    and gc_pid_file.is_file(),
                    timeout=10.0,
                )
                signal.raise_signal(signal.SIGTERM)

            t = threading.Thread(target=_send_sigterm_when_ready, daemon=True)
            t.start()
            summary = sup.run_forever(max_duration_sec=15.0, install_signals=True)
            t.join(timeout=5.0)

            self.assertEqual(summary["signal"], int(signal.SIGTERM))
            self.assertTrue(summary["zero_orphans"])
            self.assertTrue(summary["gpu_lock_released"])
            self.assertFalse(lp.exists())
            gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
            self.assertTrue(_wait_until(lambda: not tg.is_pid_alive(gc_pid), timeout=3.0))

    def test_cross_process_signal_teardown_and_lock_release(self) -> None:
        ports = _reserve_free_ports(2)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lp = tmp_path / ".gpu.lock"
            status_file = tmp_path / "farm-status.json"
            gc_pid_file = tmp_path / "gc.pid"
            cfg_file = tmp_path / "farm.json"

            manifest = {
                "lock_path": str(lp),
                "lock_owner": "subproc-signal-test",
                "status_file": str(status_file),
                "tick_interval_sec": 0.05,
                "health": {
                    "probe_interval_sec": 0.1,
                    "probe_timeout_sec": 1.0,
                    "startup_timeout_sec": 10.0,
                    "startup_poll_initial_sec": 0.05,
                },
                "slots": [
                    {
                        "slot_id": "s0",
                        "command": list(_mock_slot_cmd(ports[0], grandchild_pid_file=gc_pid_file)),
                        "port": ports[0],
                    },
                    {
                        "slot_id": "s1",
                        "command": list(_mock_slot_cmd(ports[1])),
                        "port": ports[1],
                    },
                ],
            }
            cfg_file.write_text(json.dumps(manifest), encoding="utf-8")

            kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                kwargs["start_new_session"] = True

            proc = subprocess.Popen(
                [sys.executable, "-B", str(HERE / "thermal_guard.py"), "--config", str(cfg_file)],
                **kwargs,
            )
            child_pids: list[int] = []
            gc_pid: int | None = None
            try:
                ready = _wait_until(
                    lambda: status_file.is_file()
                    and gc_pid_file.is_file()
                    and lp.is_file()
                    and json.loads(status_file.read_text(encoding="utf-8")).get("slots_healthy") == 2,
                    timeout=12.0,
                    poll=0.1,
                )
                self.assertTrue(ready, "Subprocess supervisor failed to reach 2 healthy slots")
                st = json.loads(status_file.read_text(encoding="utf-8"))
                child_pids = [int(s["pid"]) for s in st["slots"] if s.get("pid")]
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
                self.assertEqual(len(child_pids), 2)
                self.assertTrue(all(tg.is_pid_alive(p) for p in child_pids))
                self.assertTrue(tg.is_pid_alive(gc_pid))

                # Deliver OS termination signal to supervisor process
                if os.name == "nt":
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    proc.send_signal(signal.SIGTERM)

                out, err = proc.communicate(timeout=12.0)
                self.assertEqual(proc.returncode, 0, f"Non-zero exit: rc={proc.returncode} err={err}")
                summary = json.loads(out)
                self.assertTrue(summary["zero_orphans"])
                self.assertTrue(summary["gpu_lock_released"])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            # Confirm lock removed and EVERY child + grandchild PID is dead
            self.assertFalse(lp.exists(), ".gpu.lock was not released on signal shutdown!")
            for p in child_pids:
                self.assertTrue(_wait_until(lambda pid=p: not tg.is_pid_alive(pid), timeout=3.0))
            assert gc_pid is not None
            self.assertTrue(_wait_until(lambda: not tg.is_pid_alive(gc_pid), timeout=3.0))

    @unittest.skipUnless(os.name == "nt", "Win32 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE test applies to Windows")
    def test_windows_hard_kill_supervisor_leaves_zero_orphans_and_reclaims_lock(self) -> None:
        ports = _reserve_free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lp = tmp_path / ".gpu.lock"
            status_file = tmp_path / "hardkill-status.json"
            gc_pid_file = tmp_path / "gc.pid"
            cfg_file = tmp_path / "farm.json"

            manifest = {
                "lock_path": str(lp),
                "lock_owner": "hardkill-test",
                "status_file": str(status_file),
                "tick_interval_sec": 0.05,
                "health": {"probe_interval_sec": 0.1, "startup_poll_initial_sec": 0.05},
                "slots": [
                    {
                        "slot_id": "s0",
                        "command": list(_mock_slot_cmd(ports[0], grandchild_pid_file=gc_pid_file)),
                        "port": ports[0],
                    }
                ],
            }
            cfg_file.write_text(json.dumps(manifest), encoding="utf-8")

            proc = subprocess.Popen(
                [sys.executable, "-B", str(HERE / "thermal_guard.py"), "--config", str(cfg_file)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                ready = _wait_until(
                    lambda: status_file.is_file()
                    and gc_pid_file.is_file()
                    and lp.is_file()
                    and json.loads(status_file.read_text(encoding="utf-8")).get("slots_healthy") == 1,
                    timeout=12.0,
                    poll=0.1,
                )
                self.assertTrue(ready)
                st = json.loads(status_file.read_text(encoding="utf-8"))
                child_pid = int(st["slots"][0]["pid"])
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
                self.assertTrue(tg.is_pid_alive(child_pid))
                self.assertTrue(tg.is_pid_alive(gc_pid))

                # Uncatchable hard kill (TerminateProcess) of the supervisor
                proc.kill()
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            # Win32 kernel MUST have automatically killed BOTH child and grandchild via Job Object!
            self.assertTrue(
                _wait_until(lambda: not tg.is_pid_alive(child_pid), timeout=4.0),
                f"Child PID {child_pid} survived hard kill!",
            )
            self.assertTrue(
                _wait_until(lambda: not tg.is_pid_alive(gc_pid), timeout=4.0),
                f"Grandchild PID {gc_pid} survived hard kill!",
            )

            # Next supervisor must cleanly reclaim the dead supervisor's stale .gpu.lock!
            reclaimed_lock = tg.SharedGpuLock(lock_path=lp, owner="recovery-supervisor", timeout_sec=2.0)
            meta = reclaimed_lock.acquire()
            try:
                self.assertEqual(meta["owner"], "recovery-supervisor")
            finally:
                reclaimed_lock.release()
            self.assertFalse(lp.exists())


# ---------------------------------------------------------------------------
# 9. CLI Mode Smoke Tests
# ---------------------------------------------------------------------------


class TestCliModes(unittest.TestCase):
    def test_cli_dry_run_telemetry_and_lock_status(self) -> None:
        script = str(HERE / "thermal_guard.py")
        p_dry = subprocess.run(
            [
                sys.executable,
                "-B",
                script,
                "--slots",
                "3",
                "--llama-server",
                "llama-server",
                "--model",
                "model.gguf",
                "--base-port",
                "8081",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        plan = json.loads(p_dry.stdout)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertEqual(len(plan["slots"]), 3)
        self.assertEqual(plan["slots"][2]["health_url"], "http://127.0.0.1:8083/health")

        p_tel = subprocess.run(
            [sys.executable, "-B", script, "--telemetry"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(p_tel.returncode, 0, p_tel.stderr)
        tel = json.loads(p_tel.stdout)
        self.assertIn("available", tel)

        with tempfile.TemporaryDirectory() as tmp:
            p_lk = subprocess.run(
                [sys.executable, "-B", script, "--lock-status", "--lock-path", str(Path(tmp) / ".gpu.lock")],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(p_lk.returncode, 0, p_lk.stderr)
            lk = json.loads(p_lk.stdout)
            self.assertFalse(lk["locked"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
