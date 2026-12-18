# `p4i-thermal-guard` — Cross-Platform GPU Farm Watchdog & Zero-Orphan Supervisor

Pure Python 3 standard-library supervisor for running `N` concurrent `llama-server` (or compatible HTTP inference) farm slots on Windows and Linux/macOS with zero hardcoded paths, zero third-party packages, and deterministic child-tree cleanup.

> **Research & Candor Notice:** Experimental, unaudited open-source research software for local and cluster GPU farm reliability engineering — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

Running multiple AI model servers on one GPU workstation can fail in three common ways: a server freezes while keeping its port open, a crash loop burns CPU/GPU time, or killing the launcher leaves hidden background processes holding GPU memory and lock files. `p4i-thermal-guard` watches every slot's `/health` endpoint concurrently, restarts stalled slots with increasing wait times, stops crash loops with a circuit breaker, sheds or pauses slots when GPU heat or memory gets too high, and cleans up every child and grandchild process before releasing `.gpu.lock`.

## Capabilities

- **Concurrent `N`-Slot Supervision:** Manages `N` `llama-server` (or custom HTTP server) slots using a bounded worker pool for `/health` polling so one frozen slot does not block checks on healthy siblings.
- **Health Probing & Wedge Detection:** Uses pure-stdlib `http.client` with strict connect/read timeouts, startup loading grace (`HTTP 503` / `"loading model"`), probe backoff for degraded slots, and automatic process-group kill + restart when `wedge_failure_threshold` consecutive probes fail or hang.
- **Exponential Backoff & Circuit Breaker:** Applies configurable exponential restart delays (`initial_delay_sec * multiplier^(attempt-1)` capped at `max_delay_sec`, optional jitter) with a sliding-window `max_restarts` circuit breaker (`TRIPPED` state + manual `reset_circuit_breaker`) and automatic backoff reset after sustained healthy uptime.
- **VRAM & Temperature Telemetry Guardrails:** Pluggable `TelemetryProvider` hooks (`NvidiaSmiTelemetryProvider`, `RocmSmiTelemetryProvider`, `LinuxSysfsTelemetryProvider`, `CompositeTelemetryProvider`, and `CallbackTelemetryProvider`) enforce warning alerts, step-down slot shedding on thermal/VRAM pressure, critical thermal cutoff, and hysteresis cooldown before resuming paused slots.
- **Zero-Orphan Process-Group Cleanup & `.gpu.lock` Safety:**
  - **Linux/macOS (POSIX):** Spawns each slot in its own session (`start_new_session=True`) and tears down the full process group via `os.killpg` (`SIGTERM` -> `SIGKILL`).
  - **Windows:** Spawns each slot with `CREATE_NEW_PROCESS_GROUP` and attaches it to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`, with `taskkill /T /F` fallback), ensuring child and grandchild processes terminate even on uncatchable supervisor termination.
  - **Shared `.gpu.lock`:** Compatible with `qwencoin-gpu-lock/1` (`os.O_CREAT | os.O_EXCL`, OS-native stale-PID reclamation, token-verified release). Acquired before launching any slot and released only after every tracked slot process tree is confirmed dead — including on `SIGINT`, `SIGTERM`, `SIGBREAK`, exceptions, and `atexit`.

## Quick Start

```bash
# 1. Inspect resolved multi-slot supervision plan (zero GPU/socket side effects)
python -B thermal_guard.py --slots 4 --llama-server llama-server --model path/to/model.gguf --base-port 8081 --dry-run

# 2. Probe local GPU temperature & VRAM telemetry hooks
python -B thermal_guard.py --telemetry

# 3. Inspect shared .gpu.lock status
python -B thermal_guard.py --lock-status --lock-path .gpu.lock

# 4. Run from a portable JSON manifest with atomic status snapshots
python -B thermal_guard.py --config farm-config.json --status-file farm-status.json

# 5. Run the full unit and real-process integration test suite
python -B test_thermal_guard.py
```

## Verification Scope & Candor

- **Verified locally:** Pure-stdlib syntax, unit tests for backoff/circuit-breaker/telemetry parsers/lock exclusion, and real-process integration tests covering 3-slot concurrent startup, accepted-TCP wedged-slot detection and recycle, crash-loop circuit breaking, thermal/VRAM hysteresis shedding and recovery, grandchild process-group termination, cross-process signal shutdown with `.gpu.lock` release, and Windows Job Object hard-kill cleanup.
- **Explicit operational boundaries:** Hardware telemetry accuracy depends on host vendor drivers (`nvidia-smi`, `rocm-smi`, or Linux DRM sysfs); when no sensor backend is present, `CompositeTelemetryProvider` reports `available: false` honestly rather than fabricating metrics. Process-group supervision prevents orphaned local child trees, not external remote hosts or kernel-level GPU driver hangs requiring host reboot.
