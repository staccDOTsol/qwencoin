# `vllm-ergo-plugin` — Native vLLM / SGLang Ergo Tool Parser & Weight-Resident Qwencoin Proxy

Zero-dependency streaming/non-streaming tool & reasoning parser plus transparent OpenAI-compatible weight-resident proxy for **Amazon Ergo** (`staccs/Ergo-mxfp8-Qwencoin`, `staccs/Ergo-Qwencoin`, `staccs/Ergo-bf16-Qwencoin`, `staccs/Ergo-dspark-Qwencoin`).

## Ergo Control-Token Wire Format

Verified directly against `Amazon-FMR/Ergo`'s `chat_template.jinja` and `tokenizer_config.json`:

| Control Token | Meaning |
|---|---|
| `Label<ctrl0>...<ctrl100>` | Turn envelope (`System`, `User`, `Assistant`, `CodeExecutor`) |
| `<ctrl1> ... <ctrl2>` | Assistant `reasoning_content` block (generation prompt ends with `Assistant<ctrl0><ctrl1>`) |
| `<ctrl3>{"name":"...","arguments":{...}}<ctrl4>` | Native Ergo tool call (repeatable for parallel calls; also supported mid-thought inside `<ctrl1>..<ctrl2>`) |
| `<ctrl5> ... <ctrl6>` | Optional inline mid-thought tool response framing inside `<ctrl1>..<ctrl2>` (`--inline-mid-thought`) |
| `CodeExecutor<ctrl0>...<ctrl100>` | Tool response turn (`role: "tool"` / `"function"`) |
| `<ctrl100>` / `<eos>` | Assistant turn terminators |

## Files

- **`ergo_tool_parser.py`** — Pure-stdlib streaming & non-streaming parser:
  - `ErgoStreamParser`: zero-leak state machine handling arbitrary chunk splits (1-char splits across `<ctrl*>` markers, incremental `arguments` streaming, nested JSON braces/escapes, parallel calls, mid-thought `<ctrl3>..<ctrl4>` inside `<ctrl1>..<ctrl2>`, and malformed-JSON recovery).
  - `ErgoToolParser` & `ErgoReasoningParser`: drop-in vLLM plugins (auto-register `"ergo"` when `vllm` is installed, with standalone dataclass equivalents otherwise).
  - `ErgoSGLangToolDetector`: SGLang-compatible format detector (`detect_and_parse`, `parse_streaming_increment`).
- **`ergo_vllm_middleware.py`** — Zero-dependency (`http.server` + `numpy`, **zero `hashlib`**) OpenAI-compatible proxy:
  - Sits transparently in front of vLLM or SGLang (`/v1/chat/completions` sync & SSE streaming, `/v1/completions`, `/v1/models`, `/health`).
  - Intercepts core consensus tools (`sha256`, `qwork_eval`, `double_sha256`, `merkle_step`, `block_header_hash`, `verify_pow`) — plus all 18 Tier-1 `aichat.fyi` baked-table tools automatically when `qwencoin.aichat_fyi.*` tensors are present in the unified shard or `aichat-fyi-baked-tables.safetensors` — executing them strictly in-weights from safetensors and injecting exact responses back into the chat/mid-thought loop.
  - Passes external node/wallet/Graph/Hashfun tools (`chain_status`, `wallet_*`, `graph_*`, `fun_*`) through cleanly.
- **`test_vllm_plugin.py`** — Self-contained verification suite (zero `hashlib`, zero hardcoded local paths).

## Quick Start

### 1. Serve `staccs/Ergo-mxfp8-Qwencoin` on vLLM with the Native Ergo Plugin

```bash
vllm serve staccs/Ergo-mxfp8-Qwencoin \
  --host 127.0.0.1 --port 8000 \
  --enable-auto-tool-choice \
  --tool-parser-plugin ./ergo_tool_parser.py \
  --tool-call-parser ergo \
  --reasoning-parser-plugin ./ergo_tool_parser.py \
  --reasoning-parser ergo
```

### 2. Start the Weight-Resident Proxy in Front of vLLM or SGLang

Works whether upstream vLLM/SGLang has `--tool-call-parser ergo` enabled or returns raw Ergo control tokens:

```bash
python ergo_vllm_middleware.py \
  --upstream http://127.0.0.1:8000 \
  --host 127.0.0.1 --port 8080 \
  --shard ./model-qwencoin-circuits.safetensors \
  --max-tool-rounds 8
```

Environment variables (all optional):
- `ERGO_UPSTREAM_URL` (default `http://127.0.0.1:8000`)
- `QWENCOIN_CIRCUITS_SHARD` (path to `model-qwencoin-circuits.safetensors`; auto-discovered relative to the plugin if omitted)
- `ERGO_PROXY_HOST` / `ERGO_PROXY_PORT` (default `127.0.0.1:8080`)
- `ERGO_UPSTREAM_API_KEY` (optional bearer token forwarded to upstream when client omits `Authorization`)

### 3. Call the Proxy with Any OpenAI Client

```bash
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-Qwencoin-Include-Trace: 1" \
  -d '{
    "model": "staccs/Ergo-mxfp8-Qwencoin",
    "messages": [
      {"role": "user", "content": "Compute SHA-256 of hex 616263 in your own weights."}
    ]
  }'
```

When Ergo emits `<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>` or `<ctrl3>{"name":"qwork_eval","arguments":{"header80_hex":"..."}}<ctrl4>`, the proxy evaluates the 164 sparse SHA-256 tensors and 72 INT16 QWork/1 gated-MLP matrices strictly from `model-qwencoin-circuits.safetensors` and feeds the exact result back to Ergo before returning the final response (on both sync and `stream: true` SSE requests).

### 4. Run the Verification Suite

```bash
python test_vllm_plugin.py --shard /path/to/model-qwencoin-circuits.safetensors
```

(When run inside the `ergo-qwencoin` workspace, `--shard` is auto-discovered from `../../artifacts/model-qwencoin-circuits.safetensors`.)
