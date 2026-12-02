# `p4i-telemetry-obs` — Prometheus `/metrics`, OpenMetrics & JSONL Audit Exporter

Zero-dependency (pure Python 3 standard library, zero `hashlib`) Prometheus text (`0.0.4`) / OpenMetrics (`1.0.0`) HTTP exporter and fail-closed structured JSONL audit log writer for `p4i/v2` exchanges and `Inkling-IQ4` consensus farms.

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

This tool lets farm operators watch the health, memory usage, speed, and settlement accuracy of a local AI verification farm using standard monitoring tools (Prometheus or OpenMetrics) and line-by-line JSON audit logs — while automatically stripping user prompts, model answers, personal details, secrets, and local computer folder paths before anything is logged or served.

- **Slashing:** burning a locked deposit when cryptographic proof shows a worker submitted a false result or conflicting signatures.
- **QWork/1:** a proof-of-work puzzle computed by running fixed neural-network weight matrices on a block header.
- **Exact-integer basis points (`bps`):** hundredths of a percent (`10000 bps = 100.00%`) tracked with integers so rounding drift cannot occur.

## Exported Metrics

| Metric | Type | Labels | Purpose |
| :--- | :--- | :--- | :--- |
| `p4i_supply_drift_sats` | Gauge | — | Closed-system satoshi supply drift (`0` when balanced) |
| `p4i_farm_slots_active` | Gauge | — | Active concurrent `Inkling-IQ4` / model farm worker slots |
| `p4i_farm_vram_used_gib` | Gauge | — | Active GPU VRAM footprint in GiB (`p4i_farm_vram_budget_gib` companion) |
| `p4i_jobs_settled_total` | Counter | `verdict`, `rail` | Settled `p4i/v2` jobs by allowlisted verdict and payment rail |
| `p4i_reexec_match_ratio_bps` | Gauge | — | Exact-integer peer re-execution match ratio (`0..10000` bps) |
| `p4i_slashes_total` | Counter | `reason` | Deterministic slash events by allowlisted reason code |
| `p4i_ttft_ms_bucket` (`_sum`, `_count`) | Histogram | `le` | Time-to-first-token (TTFT) latency distribution in milliseconds |
| `p4i_graph_poll_lag_blocks` | Gauge | — | Block lag between observed chain tip and Graph feed poller |

Companion operational counters: `p4i_audit_events_written_total` and `p4i_telemetry_redactions_total`.

## Privacy & Fail-Closed Redaction Guarantees

- **Zero prompts or completions:** `context_messages`, `prompt`, `output_text`, `reasoning`, `claimed_token`, `salt_i`, and raw signatures are always dropped before serialization.
- **Zero PII, secrets, or host paths:** Windows/macOS/Linux workstation paths, URLs, emails, IPv4/IPv6 addresses, phone numbers, SSNs, API tokens, and PEM keys are rejected or redacted across `/metrics`, `/openmetrics`, `/v1/telemetry/snapshot`, and JSONL audit files.
- **Closed label cardinality:** `verdict`, `rail`, and `reason` normalize onto fixed allowlists so untrusted strings can never inflate Prometheus series cardinality.
- **Pre-emit safety guard:** Every rendered scrape payload and JSONL line passes a final outbound privacy scan before transmission or disk write.

## HTTP Endpoints & Quick Start

Binds strictly to loopback `127.0.0.1:9402` by default with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and quiet request handling (no client-IP request logging).

- `GET /metrics` — Prometheus `0.0.4` by default, or OpenMetrics `1.0.0` via `Accept: application/openmetrics-text` or `?format=openmetrics`
- `GET /openmetrics` — OpenMetrics `1.0.0` directly (terminates with `# EOF`)
- `GET /health` / `GET /healthz` — JSON health check (`ok` when `supply_drift_sats == 0`, else `degraded_supply_drift`)
- `GET /v1/telemetry/snapshot` — Sanitized JSON snapshot of all current metrics

```bash
# Built-in self-test (pure stdlib, zero bytecode cache)
python -B telemetry_exporter.py --self-test

# One-shot OpenMetrics scrape to stdout
python -B telemetry_exporter.py --dump-once --format openmetrics

# Run loopback HTTP exporter with rotating JSONL audit log
python -B telemetry_exporter.py --host 127.0.0.1 --port 9402 --audit-log p4i-audit.jsonl

# Run full unit, HTTP, rotation, concurrency & zero-leakage test suite
python -B test_telemetry_exporter.py
```

## Verification Scope & Beta Candor

- **Verified locally:** Automated tests in `test_telemetry_exporter.py` verify Prometheus `0.0.4` and OpenMetrics `1.0.0` grammar compliance, HTTP content negotiation, JSONL log rotation, multithreaded safety, and fail-closed redaction against synthetic prompts, PII, secrets, and host paths.
- **Unaudited small-scale beta scope:** This exporter is experimental research software intended for local and small-scale beta monitoring; it has not undergone a third-party security audit.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity; and locally exported telemetry counters reflect operator-observed process state only rather than remote hardware attestation.
