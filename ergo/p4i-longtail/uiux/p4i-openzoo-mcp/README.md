# `p4i-openzoo-mcp` — Drop-In OpenAI / MCP / OpenZoo Client Proxy for `p4i/v2`

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

Most coding tools and chat apps expect a standard OpenAI endpoint or a Model Context Protocol (MCP) tool server. This pure-Python, zero-dependency local proxy sits between your editor (Cursor, Claude Code, Codex, aider, or OpenWebUI) and any `p4i/v2` consensus inference exchange.

For every prompt, the proxy automatically handles pay-per-request HTTP `402` challenges (small computational stamps, prepaid voucher credits, or satoshi escrow), asks the exchange to have an independent second peer running the exact same model weights re-run the prompt, checks the returned receipt locally, and **refuses to show you any answer that is unverified, tampered, or slashed**.

## What Is Included

- `openzoo_p4i_proxy.py` — Pure Python standard-library local OpenAI HTTP proxy and stdio JSON-RPC 2.0 MCP server.
- `test_openzoo_p4i_proxy.py` — End-to-end loopback HTTP, fail-closed adversarial receipt matrix, and stdio subprocess MCP test suite.

### Endpoints & MCP Tools

| Surface | Route / Tool | Behavior |
|---|---|---|
| OpenAI HTTP Proxy | `GET /v1/models` | Lists active non-slashed models, weight/template hashes, and `consensus_ready` (`>= 2` distinct peers). |
| OpenAI HTTP Proxy | `POST /v1/chat/completions` | Attaches `require_same_model_reexec: true`, negotiates HTTP `402` (`x402-qwork` / `zkapi` / `x402-qwc`), verifies receipts before returning (buffering `stream: true` until verified). |
| OpenAI HTTP Proxy | `GET /v1/receipts/<job_id>`, `POST /v1/verify-receipt` | Fetches cached/upstream receipts and runs local fail-closed verification. |
| Stdio MCP Server | `p4i_infer_verified` | Runs consensus-verified chat inference and fails closed (`isError: true`, no output leaked) if unverified or slashed. |
| Stdio MCP Server | `p4i_verify_receipt` | Audits an inline receipt or `job_id` for non-slashed settlement, independent peers, hash bindings, and exact-integer zero-sum accounting. |
| Stdio MCP Server | `p4i_list_models` | Discovers active models and consensus readiness (`consensus_only` filter supported). |

## Quick Start

### 1. Run Local OpenAI Proxy (Cursor, Codex, aider, OpenWebUI)

```bash
python3 -B openzoo_p4i_proxy.py --mode http --upstream-url http://127.0.0.1:8402 --port 8412
```

Point any OpenAI-compatible client to `http://127.0.0.1:8412/v1` with placeholder API key `p4i-no-key-required`:

```bash
# aider example
OPENAI_API_BASE=http://127.0.0.1:8412/v1 OPENAI_API_KEY=p4i-no-key-required \
  aider --model openai/staccs/Inkling-2-Mini-QWork-IQ4
```

### 2. Run Stdio MCP Server (Claude Code, Cursor, Codex)

```json
{
  "mcpServers": {
    "p4i-openzoo": {
      "command": "python3",
      "args": ["-B", "openzoo_p4i_proxy.py", "--mode", "mcp", "--upstream-url", "http://127.0.0.1:8402"]
    }
  }
}
```

Print drop-in snippets for all five clients:

```bash
python3 -B openzoo_p4i_proxy.py --mode configs
```

### 3. Run Verification Tests

```bash
python3 -B test_openzoo_p4i_proxy.py
```

## Fail-Closed Refusal Policy

The proxy refuses to return assistant output (returning HTTP `422` or MCP `isError: true` with zero leaked content) whenever a response exhibits any of:

- Missing receipt, `settled != true`, `slashed == true`, or adverse verdict (`MODEL_SUBSTITUTION_SLASHED`, `PENDING_REEXEC_CONSENSUS`, etc.).
- Missing `reexec_consensus` evidence or an active `fraud_proof`.
- Self-verification (`verifier_pubkey == worker_pubkey`) or duplicate verifier votes.
- Mismatched `model_weights_sha256` or `chat_template_sha256` between advertised job, worker claim, and verifier peer(s).
- Output text SHA-256 diverging from `claim_envelope.output_sha256`.
- Incomplete commit-reveal pairs or unresolved verifier mismatches failing a `>= 2/3` tie-breaker supermajority.
- Exact-integer zero-sum accounting drift (`supply_drift != 0`, float contamination, or unbalanced inflows/outflows).

## Verification Scope & Beta Candor

- **Verified locally (machine-checked tests):** Pure-stdlib import isolation, live loopback HTTP `402` negotiation across `x402-qwork`, `zkapi`, and `x402-qwc`, buffered SSE streaming refusal on slashed outputs, all fail-closed adversarial receipt rejections, and live stdio JSON-RPC 2.0 MCP framing (both newline-delimited and `Content-Length`).
- **Small-scale unaudited beta status:** Downstream exchanges, provider farms, and network relays remain experimental, unaudited beta software with operator-run infrastructure dependencies.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat. Valid signatures do not prove distinct human operators; public addresses do not prove real-world identity. Same-as-advertised peer re-execution relies on independent bonded peers matching pinned weight and template hashes and does not prove remote hardware or TEE provenance.
