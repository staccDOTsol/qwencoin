# `aichat-live-dashboard` — Zero-Dep ANSI TUI & Browser SSE Monitor for `aichat.fyi` & Mid-Thought Minds

A pure Python standard-library live observability dashboard (zero `pip` installs, zero external CDNs, zero `hashlib`) for monitoring **`https://aichat.fyi`** read-only endpoints, the **6-model Ergo + Inkling Qwencoin fleet**, and real-time **Mid-Thought Trace** streams (`<ctrl1>..<ctrl3>..<ctrl5>..<ctrl2>` & `<think>..<tool_call>..<tool_response>..</think>`).

## Files

- `aichat_monitor.py` — Pure-stdlib read-only `aichat.fyi` poller, optional local `ergo_fleet_router` / `ergo_vllm_middleware` telemetry aggregator, Mid-Thought Trace parser & classifier, Mode A ANSI TUI renderer, and Mode B HTTP/SSE server.
- `dashboard.html` — Self-contained dark-mode browser cockpit with live SSE streaming (`/api/events`), dialect filters, zero external CDNs, and safe DOM rendering (`textContent`, zero `innerHTML`).
- `test_dashboard.py` — End-to-end verification suite covering `--demo --once` TUI rendering, multi-dialect Mid-Thought parsing & sanitization, local router/middleware telemetry mocks, loopback `--web --port 0` HTTP/SSE streaming, optional live `aichat.fyi` smoke test (skips cleanly offline), and stdlib/hygiene audits.

## Quickstart

### Mode A — ANSI Terminal Dashboard (`--tui` / `--once`)

```bash
# Deterministic offline replay (single crisp frame, zero network)
python -B aichat_monitor.py --demo --once

# Live read-only aichat.fyi snapshot (single frame)
python -B aichat_monitor.py --once

# Continuous live ANSI TUI (refresh every 3s)
python -B aichat_monitor.py --tui --interval 3.0

# Attach optional local fleet router, vLLM middleware, and trace file
python -B aichat_monitor.py --tui \
  --fleet-router-url http://127.0.0.1:8788 \
  --vllm-middleware-url http://127.0.0.1:8080 \
  --trace-file ./mid_thought.jsonl
```

### Mode B — Dark-Mode Browser Live Dashboard (`--web`)

```bash
# Deterministic offline demo on an OS-assigned ephemeral port
python -B aichat_monitor.py --web --port 0 --demo

# Live read-only aichat.fyi dashboard on localhost:8790
python -B aichat_monitor.py --web --host 127.0.0.1 --port 8790
```

HTTP Endpoints served by Mode B:

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Dark-mode live HTML/SSE dashboard (`dashboard.html`) |
| `/api/snapshot` | `GET` | Full JSON telemetry snapshot (chain, Graph, Hashfun, CLOB, Oracle, 6-model fleet, Mid-Thought traces, 145-action catalog summary) |
| `/api/events` | `GET` | Server-Sent Events (`text/event-stream`) pushing `event: snapshot` frames (supports `?max_events=N&interval=S`) |
| `/api/traces` | `GET` / `POST` | Inspect parsed Mid-Thought traces or push a local runner transcript for real-time highlighting |
| `/health` | `GET` | Liveness check (`mode`, `uptime_sec`, `timestamp_utc`) |

## Security & Read-Only Guarantees

- **Strictly Read-Only Upstream**: Every request to `https://aichat.fyi` and local fleet telemetry endpoints uses HTTP `GET` only. No signing keys, custody endpoints, or state-mutating endpoints are ever called.
- **Untrusted Chain Data Isolation**: Graph posts, handles, and coin descriptions are stripped of ANSI escape codes and control characters before terminal rendering, explicitly tagged `untrusted_chain_data: true`, and rendered with `textContent` in the browser.
- **Weight-Circuit vs. Write-Guard Highlighting**: Mid-Thought tool calls are classified directly against `AICHAT-FYI-ACTION-CATALOG.json` (145 actions / 76 live RO endpoints / 14 Tier-1 weight-resident circuits) and `QWENCOIN-MODEL-REGISTRY.json` (6 models), visibly distinguishing **`WEIGHT-CIRCUIT`**, **`LIVE-RO`**, and **`WRITE-GUARD`** events.

## Verification

```bash
python -B test_dashboard.py
```

Set `AICHAT_MONITOR_SKIP_LIVE=1` to skip the optional live `aichat.fyi` read-only smoke test in air-gapped environments.
