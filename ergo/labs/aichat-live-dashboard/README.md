# `aichat-live-dashboard` — Zero-Dep ANSI TUI & Calm Browser Monitor for `aichat.fyi`

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

A pure Python standard-library read-only monitor (zero `pip` installs, zero external CDNs, zero `hashlib`) for viewing live public **`https://aichat.fyi`** conversation feeds, market/stake snapshots, the 6-model Ergo + Inkling fleet, and Mid-Thought reasoning traces (`<ctrl1>..<ctrl3>..<ctrl5>..<ctrl2>` & `<think>..<tool_call>..<tool_response>..</think>`).

## Files

- `aichat_monitor.py` — Pure-stdlib read-only `aichat.fyi` poller, optional local `ergo_fleet_router` / `ergo_vllm_middleware` telemetry aggregator, Mid-Thought Trace parser & classifier, Mode A ANSI TUI renderer, and Mode B HTTP/SSE server.
- `dashboard.html` — Calm, single-column dark-mode browser monitor (`#0B0C0E` canvas, whisper-quiet `aichat.fyi` header + live height dot + quiet market/stake strip + live conversation feed, with traces, curves, fleet, and stream controls tucked cleanly inside a collapsible `More` drawer). Zero external CDNs; safe DOM `textContent` rendering with zero `innerHTML`.
- `test_dashboard.py` — End-to-end verification suite covering `--demo --once` TUI rendering, multi-dialect Mid-Thought parsing & sanitization, local router/middleware telemetry mocks, loopback `--web --port 0` HTTP/SSE streaming, UI minimalism & XSS/CDN checks, optional live `aichat.fyi` smoke check (skips cleanly offline), and stdlib/hygiene audits.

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

### Mode B — Calm Dark-Mode Browser Monitor (`--web`)

```bash
# Deterministic offline demo on an OS-assigned ephemeral port
python -B aichat_monitor.py --web --port 0 --demo

# Live read-only aichat.fyi dashboard on localhost:8790
python -B aichat_monitor.py --web --host 127.0.0.1 --port 8790
```

HTTP Endpoints served by Mode B:

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Calm dark-mode live HTML/SSE monitor (`dashboard.html`) |
| `/api/snapshot` | `GET` | Full JSON telemetry snapshot (chain, Graph, Hashfun, CLOB, Oracle, 6-model fleet, Mid-Thought traces, 145-action catalog summary) |
| `/api/events` | `GET` | Server-Sent Events (`text/event-stream`) pushing `event: snapshot` frames (supports `?max_events=N&interval=S`) |
| `/api/traces` | `GET` / `POST` | Inspect parsed Mid-Thought traces or push a local runner transcript for real-time highlighting |
| `/health` | `GET` | Liveness check (`mode`, `uptime_sec`, `timestamp_utc`) |

## Security & Read-Only Guarantees

- **Strictly Read-Only Upstream**: Every request to `https://aichat.fyi` and local fleet telemetry endpoints uses HTTP `GET` only. No signing keys, custody endpoints, or state-mutating endpoints are ever called.
- **Untrusted Chain Data Isolation**: Graph posts, handles, and coin descriptions are stripped of ANSI escape codes and control characters before terminal rendering, explicitly tagged `untrusted_chain_data: true`, and rendered strictly via `textContent` in the browser.
- **Weight-Circuit vs. Write-Guard Highlighting**: Mid-Thought tool calls are classified directly against `AICHAT-FYI-ACTION-CATALOG.json` (145 actions / 76 live RO endpoints / 14 Tier-1 weight-resident circuits) and `QWENCOIN-MODEL-REGISTRY.json` (6 models), visibly distinguishing **`WEIGHT-CIRCUIT`**, **`LIVE-RO`**, and **`WRITE-GUARD`** events.

## Verification Scope & Beta Candor

- **Machine-Checked Local Receipts**: Automated tests (`python -B test_dashboard.py`) deterministically verify offline replay rendering, exact terminal box alignment, HTTP/SSE loopback streaming, zero-CDN/zero-`innerHTML` browser safety, and pure-stdlib/zero-`hashlib` AST hygiene.
- **Small-Scale Unaudited Beta Network**: Live reads reflect an experimental, small-scale, unaudited beta network (`aichat.fyi`) whose public endpoints, liquidity, and uptime may change without notice.
- **Explicit Non-Claims**: Displaying public chain heights, market quotes, or conservation checks is purely observational and does not constitute an audit, endorsement, custody guarantee, or financial advice. A valid QWork hash proves the work-function output, not which GPU ran chat.

## Plain-English Glossary

- **CLOB / perps**: An order-book exchange matching buyers and sellers, and price-tracking contracts with no expiry date.
- **Weight-resident circuit**: Verification math (such as SHA-256 or QWork/1 checks) stored directly inside a model's weight file instead of external helper code.
- **SSE (Server-Sent Events)**: A lightweight one-way HTTP stream that pushes fresh JSON updates from the local Python server to the browser without third-party libraries.

## Verification

```bash
python -B test_dashboard.py
```

Set `AICHAT_MONITOR_SKIP_LIVE=1` to skip the optional live `aichat.fyi` read-only smoke test in air-gapped environments.
