# ZeroKnows Egress Proxy

Air-gapped, loopback-only OpenAI-compatible AI router, pre-inference PII/secret firewall, and offline weight-resident circuit interceptor for `Ergo-Qwencoin`.

## Security & Architecture Guarantees

1. **Zero Non-Loopback Egress (Startup + Per-Request)**
   - Accepts **only** literal loopback bind hosts (`127.0.0.1`, `::1`) and plain `http://` loopback upstreams (`http://127.0.0.1:<port>`, `http://[::1]:<port>`).
   - Rejects `0.0.0.0`, `::`, LAN/WAN IPs, DNS hostnames, `https://example.com`, URL userinfo spoofing, decimal/hex IP encodings, foreign `Host` headers (DNS rebinding), proxy-style absolute URIs, `HTTP CONNECT` tunnels, body/header redirect overrides (`X-Upstream-Url`, `upstream_url`, `webhook_url`, etc.), and upstream `3xx` redirects.
   - Records every startup check, denial, scrub summary, loopback forward, and offline tool execution to a **tamper-evident hash-chained JSONL egress-audit log** hashed strictly through weight-resident SHA-256 (`ErgoQwencoinWeights.sha256_bytes`) with zero raw secrets persisted.
2. **Pre-Inference PII & Secret Scrubber**
   - Redacts API keys (`sk-*`, AWS `AKIA*`/`ASIA*`, Bearer tokens, labeled keys), Hugging Face tokens (`hf_*`), GitHub tokens (`ghp_*`, `github_pat_*`), PEM/WIF/xprv/nsec/labeled-hex private keys, 12/24-word BIP-39 mnemonics, local Windows and Unix/macOS home paths, and email addresses **before** forwarding requests to the local LLM, while preserving legitimate SHA-256 and 80-byte QWork hex payloads.
   - Strips `Authorization` and `Proxy-Authorization` headers before forwarding.
3. **Offline Weight-Resident Tool Execution (ZERO `hashlib` / `ssl`)**
   - Intercepts Amazon Ergo (`<ctrl3>{...}<ctrl4>`), Qwen/Inkling (`<tool_call>` XML & JSON), and structured OpenAI `tool_calls` invoking `sha256`, `double_sha256`, `merkle_step`, `qwork_eval`, `verify_pow`, and `verify_bech32`.
   - Executes every cryptographic circuit strictly offline through `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`, 252 tensors) via `qwencoin_ergo_runtime.py`.
   - Pure Python stdlib + NumPy; passes AST and poisoned-import verification (`sys.modules['hashlib'] = None`).

## Files

- `zeroknows_proxy.py` — Loopback policy engine, tamper-evident JSONL egress-audit log, pre-inference PII/secret scrubber, Ergo/Qwen/OpenAI weight-resident tool interceptor, and OpenAI-compatible HTTP server + CLI.
- `test_zeroknows_proxy.py` — End-to-end adversarial test suite covering startup/per-request egress refusal, tamper detection, 10+ PII/secret leak patterns, live loopback round-trips with weight-resident SHA-256 + QWork/1, ablation proofs, poisoned `hashlib=None` execution, and OPSEC/hygiene scans.

## Usage

```bash
# Start strict loopback proxy forwarding to a local OpenAI-compatible server
python -B zeroknows_proxy.py \
  --host 127.0.0.1 --port 8787 \
  --upstream http://127.0.0.1:8080 \
  --audit-log egress-audit.jsonl

# Verify tamper-evident JSONL egress-audit log integrity using weights
python -B zeroknows_proxy.py --verify-audit egress-audit.jsonl

# Run full adversarial test suite
python -B test_zeroknows_proxy.py
```

### HTTP Endpoints

- `GET /health` — Airgap status, loopback upstream target, shard summary, and audit entry count.
- `GET /v1/models` — OpenAI-compatible model listing (`zeroknows-loopback-router`, `zeroknows-weights-only`).
- `GET /v1/zeroknows/audit` — Live hash-chain verification status and head digest.
- `POST /v1/chat/completions` & `POST /v1/completions` — Scrubbed loopback proxy with multi-hop offline weight-resident tool execution (set `"model": "zeroknows-weights-only"` for pure offline weight execution with zero upstream calls).
- `POST /v1/zeroknows/execute` — Direct offline weight-resident circuit execution for Ergo/Qwen/structured tool calls.

## Verification Scope, Candor & Plain-English Terms

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

- **Verification Scope & Beta Candor:** Local test receipts and hash-chained audit logs are machine-checked offline against the pinned safetensors shard (`140d1f59...a4da`); any connected Qwencoin network surface remains an experimental, unaudited small-scale beta.
- **Explicit Non-Claims:** A valid QWork/1 hash proves the work-function output, not which GPU ran chat; loopback proxy enforcement guards traffic routed through this process and does not replace OS-level firewall rules for separate applications.
- **Plain-English Glossary:**
  - *weight-resident circuit*: verification math stored directly inside the model's weight file instead of external helper code.
  - *safetensors*: a safe file format that stores AI weight arrays without runnable code.
  - *QWork/1*: a proof-of-work puzzle computed by running fixed neural-network weight matrices on an 80-byte block header.
  - *ablation*: intentionally disabling one part of a circuit to prove outputs genuinely depend on those weights.

