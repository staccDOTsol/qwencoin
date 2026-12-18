# Weight-Resident Qwencoin MCP Server (`mcp-qwencoin-server`)

A zero-dependency Model Context Protocol (MCP) server speaking standard JSON-RPC 2.0 over stdio for **weight-resident Qwencoin** consensus circuits (`model-qwencoin-circuits.safetensors`) and Qwencoin `rails/` node/Graph/Hashfun adapters.

## Highlights

- **Zero external MCP SDK dependencies** — pure Python stdlib + NumPy implementing MCP `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, and `resources/templates/list` (supporting both standard newline-delimited JSON and `Content-Length` stdio framing).
- **100% weight-resident cryptography (zero `hashlib`)** — executes SHA-256 (`164` sparse predicate-step weight tensors, 0..120 bytes) and QWork/1 Proof-of-Work (`72` INT16 gated-MLP matrices, bit-identical to `exec/qwork.c`) strictly from `model-qwencoin-circuits.safetensors`.
- **Safe offline/read-only `rails/` adapters by default** — validates parameters and enforces `rails/tools.py` `CLI_DENY` / `ORD_DENY` / spending policies locally without network or subprocess calls unless `--enable-rpc` (and `--allow-spend` for state-changing actions) is explicitly passed.

## Files

- `qwencoin_mcp_server.py` — Standalone stdio MCP server.
- `mcp_config_examples.json` — Ready-to-paste client configs for Antigravity, Claude Desktop, Cursor, and Codex CLI.
- `test_mcp_server.py` — Subprocess stdin/stdout pipe integration & zero-`hashlib` AST test suite.

## Tools & Resources

### Weight-Resident Consensus Tools (Always Active)

| Tool | Description |
| --- | --- |
| `qwencoin_sha256_weights` | Exact SHA-256 (0..120 bytes, `text` or `hex`) strictly from the 164 sparse weight tensors (supports optional `ablate` for residency proofs). |
| `qwencoin_qwork_eval_weights` | Exact Qwencoin `QWork/1` PoW digest (`powhash` + `powhash_display`) on an 80-byte header from the 72 INT16 matrices + weight-resident SHA-256. |
| `qwencoin_verify_shard` | Audits all 236 tensors, contiguous offsets, 64-byte QWork alignment, zero-`hashlib` AST hygiene, and live SHA-256 + genesis QWork vectors (optional full 528 MB `verify_fnv64` and `verify_ablations`). |
| `qwencoin_parse_ergo_tool_calls` | Parses Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` (and optional Qwen `<tool_call>`) blocks, executes weight-resident calls, and emits `CodeExecutor<ctrl0>...<ctrl100>` turns. |

### Configurable `rails/` Passthrough Adapters (Offline Safe Default)

| Tool | Actions |
| --- | --- |
| `qwencoin_rails_node` | `chain_status`, `chain_block`, `chain_tx`, `wallet_balance`, `wallet_address`, `wallet_history`, `wallet_send`, `ord_read`, `ord_list`, `ord_latest`, `ord_inscribe`, `ord_send`, `draw`, `bitcoin_cli`, `ord_cli` |
| `qwencoin_rails_graph` | `graph_me`, `graph_feed`, `graph_who`, `graph_bond`, `graph_vouch`, `graph_unvouch`, `graph_post`, `graph_tip`, `graph_audit`, `graph_leave` |
| `qwencoin_rails_hashfun` | `fun_coins`, `fun_quote`, `fun_mine`, `fun_send`, `fun_launch` |

### Resources

- `qwencoin://circuits/metadata` — Live safetensors header `__metadata__`, alignment flags, and complete 236-tensor inventory.
- `qwencoin://rails/catalog` — Live safety mode, `CLI_DENY` / `ORD_DENY` / spend rules, and full `rails/` action schemas.

## Quickstart

```bash
# Run in safe offline/read-only mode (auto-discovers shard or use --shard / QWENCOIN_SHARD_PATH)
python3 qwencoin_mcp_server.py --shard ../../artifacts/model-qwencoin-circuits.safetensors

# Optional: enable live read-only Qwencoin node RPC passthrough
python3 qwencoin_mcp_server.py \
  --shard ../../artifacts/model-qwencoin-circuits.safetensors \
  --enable-rpc \
  --qwencoin-src /path/to/qwencoin/src/qwencoin

# Run full real-pipe stdio integration test suite
python3 test_mcp_server.py --shard ../../artifacts/model-qwencoin-circuits.safetensors
```

See `mcp_config_examples.json` for drop-in configurations for Antigravity, Claude Desktop, Cursor, and Codex CLI.
