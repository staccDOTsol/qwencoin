# Amazon Ergo x Qwencoin (`ergo/`)

Portable tooling for pairing all four official **Amazon Ergo** open-weight models with
Qwencoin's unified 252-tensor weight-resident safetensors circuit shard
(`model-qwencoin-circuits.safetensors`: 164 sparse predicate-step **SHA-256** tensors,
72 INT16 gated-MLP **QWork/1** matrices, and 16 **aichat.fyi** baked lookup tables),
natively baked 50-tool mid-thought Ergo `<ctrl0>`..`<ctrl4>`/`<ctrl100>` chat template
(100% coverage of all 145 atomic `aichat.fyi` actions), and a zero-dependency serving bridge.

**Hugging Face Collection:** [https://huggingface.co/collections/staccs/amazon-ergo-x-qwencoin-6b0f27f25200dfedb058ee3b](https://huggingface.co/collections/staccs/amazon-ergo-x-qwencoin-6b0f27f25200dfedb058ee3b)

| Published Checkpoint | Upstream Base | Profile |
|---|---|---|
| [staccs/Ergo-mxfp8-Qwencoin](https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin) (`7eef50c127`) | `Amazon-FMR/Ergo-mxfp8` | **Flagship** — 1.1T MoE MXFP8 (65 base shards) + 252-tensor circuit shard + 50-tool mid-thought template |
| [staccs/Ergo-dspark-Qwencoin](https://huggingface.co/staccs/Ergo-dspark-Qwencoin) (`0ce0ff0490`) | `Amazon-FMR/Ergo-dspark` | 3.24B DSpark speculative drafter (1 base shard) + 252-tensor circuit shard |
| [staccs/Ergo-Qwencoin](https://huggingface.co/staccs/Ergo-Qwencoin) (`faac44380e`) | `Amazon-FMR/Ergo` | 1.1T MoE MXFP4 (65 base shards) + 252-tensor circuit shard + 50-tool mid-thought template |
| [staccs/Ergo-bf16-Qwencoin](https://huggingface.co/staccs/Ergo-bf16-Qwencoin) (`bab23139d7`) | `Amazon-FMR/Ergo-bf16` | 1.1T MoE BF16 (65 base shards) + 252-tensor circuit shard + 50-tool mid-thought template |

## Files

- `build_shard.py` — Builds `model-qwencoin-circuits.safetensors` losslessly from `sha256-plan.gguf`, `qwork.bin`, and `aichat.fyi` lookup tables.
- `runtime.py` — Pure NumPy weight-resident SHA-256 + QWork/1 + `aichat.fyi` evaluator (zero `hashlib` calls).
- `fast_runtime.py` — Optimized zero-loss mmap + exact IEEE-754 FP32 BLAS evaluator for `model-qwencoin-circuits.safetensors`.
- `verify.py` — Full qualification & ablation test suite (SHA-256 NIST/boundary/random vectors, 121-byte rejection, 4/4 stage ablations, 3/3 QWork golden vectors, QWork ablation, `qwork.bin` lossless round-trip, 16 baked `aichat.fyi` tables).
- `bake_template.py` — Bakes all 50 Qwencoin + `aichat.fyi` mid-thought tools into Amazon Ergo's `chat_template.jinja` while preserving byte-exact upstream behavior when explicit `tools` are passed.
- `bridge.py` — OpenAI-compatible serving & Ergo `<ctrl3>...</ctrl4>` tool-call bridge with `--self-test`.
- `weight_baked_registry.py` / `mid_thought_runner.py` / `mid_thought_system_prompt.md` / `AICHAT-FYI-ACTION-CATALOG.json` — Weight-baked `aichat.fyi` 145-action registry and cross-model mid-thought interleaved tool runner.
- `assemble.py` / `merge_ergo_qwencoin.py` — 1-command local/cluster assemblers and vLLM/SGLang launch helpers.
- `ERGO-QWENCOIN-QUALIFICATION-RECEIPT.json` / `circuits-shard-receipt.json` — Recorded bit-exact qualification and cryptographic provenance receipts.

## Local Qwencoin-Only Swarm Fleet & Cognitive Engine (`ergo/local-fleet/`)

Portable local workstation router, harness-agnostic native cognitive engine, and standalone OS supervisor for running a strict Qwencoin-family-only fleet paired with a pinned `staccs/Ergo-dspark-Qwencoin` native AMD HIP daemon (`:19400`, `62` BF16 tensors) and the unquantized `236`-tensor cryptographic circuit core (`164` SHA-256 + `72` QWork/1, plus `16` `aichat.fyi` tables = `252` tensors in `model-qwencoin-circuits.safetensors`, zero `hashlib`):

- `qwen_goose_router.py` — OpenAI-compatible `:19410` router enforcing Qwencoin-family-only backends (`64K`-context `Inkling-2-Mini-QWork-IQ4` thinking slots, `0-thinking`-rated fast slots including `Qwen3-4B-Instruct-2507-Qwencoin` `Q4_K_M` & `inkling-iq4-zero-think`, and `Qwen3.5-9B-Qwencoin` `Q4_K_M`), KV-warm session pinning, parallel spillover, `GET /capabilities` (9-domain capability index), `/swarm/roster`, `/swarm/classify`, `/swarm/fanout`, and live `huggingface.co/staccs` catalog sync (`/hf/catalog`, `/hf/refresh`).
- `swarm_topology_classifier.py` — Deterministic `<0.5ms` resource-aware 6-topology classifier (`single-zero`, `single-low`, `single-deep`, `draft-verify`, `parallel-map-reduce`, `best-of-n-consensus`) with KV-safe proactive advisor injection and automatic resource degradation.
- `qwencoin_thought_engine.py` — Harness-agnostic native cognitive engine working in any OpenAI-compatible client with zero external tools configured (`<capabilities>`, `<sha256>`, `<sha256d>`, `<qwork>`, `<ergo>`, `<btc>`, `<ord>`, `<aichat_routes>`, `<aichat_get>`, `<aichat_post>`, `<graph_post>`, `<swarm_fanout>`, plus Qwen3 `<tool_call>` compatibility; withdrawals always refused, trade writes fail-closed `dry_run=True` unless explicitly enabled locally, zero `hashlib`).
- `keep_staccs_fleet_alive.py` + `start_qwencoin_fleet.ps1` / `stop_qwencoin_fleet.ps1` / `status_qwencoin_fleet.ps1` / `install_qwencoin_fleet_task.ps1` — Standalone OS service supervisor with RAM headroom guards and optional `qwencoind`/`ord` supervision.
- `idle_rocm_miner.py` — Polite yield-first idle-GPU Qwencoin L1 ROCm miner (`qwork-rocm-miner.exe`, direct `.cookie` HTTP JSON-RPC + `-stdin` fallback, `32768`-nonce bursts, wallet-free `validateaddress` payout) that pauses immediately whenever any `:19410` LLM slot or `p4i_fleet_worker` job is active or free RAM `< 16 GiB`.
- `fun_dual_miner.py` — Low-CPU Hashfun `/fun` Stratum dual-miner (`hashfund.exe` / `hashfun-cli.exe`, zero GPU contention, supervised alongside GPU L1 mining with `runtime/NO-FUN-MINER` & spend-cap guards).
- `p4i_fleet_worker.py` — Live 2-party bit-exact `p4i/v2` consensus worker for [`https://aichat.fyi/infer`](https://aichat.fyi/infer) (BIP-340 signed asks, commit-reveal + independent re-execution, `75/15/6/4` settlement split).
- `staccs_self_awareness.py` / `qwencoin_swarm_mcp.py` — Live `huggingface.co/staccs` catalog sync, weight-resident circuit wrapper, and zero-dependency 13-tool stdio MCP server (incl. `aichat_capabilities`, `fun_mine`, `fun_launch`) for Goose/agent harnesses.
- `test_qwencoin_only_fleet.py` — 50-test regression suite covering Qwencoin-family policy, 6-topology classification, KV-safe routing, cognitive engine 9-domain agency & safety gates, GPU L1 + CPU `/fun` dual-mining, and live circuit execution.

Verified quantized GGUF companions on Hugging Face: [`staccs/Qwen3-4B-Instruct-2507-Qwencoin`](https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Qwencoin) (`Q4_K_M`, `2.33 GiB`), [`staccs/Qwen3.5-9B-Qwencoin`](https://huggingface.co/staccs/Qwen3.5-9B-Qwencoin) (`Q4_K_M`, `5.38 GiB`), [`staccs/inkling-2-mini-iq4nl-qwork-v2`](https://huggingface.co/staccs/inkling-2-mini-iq4nl-qwork-v2) (`IQ4_NL`, `16.42 GiB`), and [`staccs/inkling-2-mini-q8-qwork-v2`](https://huggingface.co/staccs/inkling-2-mini-q8-qwork-v2) (`Q8_0`, `25.91 GiB`).

## Quickstart

```bash
# 1. Download only the ~530 MB circuit shard + tools (or full checkpoint on a GPU node)
python ergo/assemble.py --variant mxfp8 --overlay-only --target-dir ./ergo-mxfp8-circuits

# 2. Verify SHA-256 + QWork/1 bit-exactness and all ablations
python ergo/verify.py ./ergo-mxfp8-circuits/model-qwencoin-circuits.safetensors

# 3. Smoke-test the Ergo <ctrl3>...</ctrl4> tool bridge offline
python ergo/bridge.py --shard ./ergo-mxfp8-circuits/model-qwencoin-circuits.safetensors --self-test
```

## License

The code in `ergo/` follows this repository's license. The published Amazon Ergo model
checkpoints remain governed by the **Amazon Ergo Open Weight License** (`LICENSE.md`
included verbatim in each Hugging Face repository).
