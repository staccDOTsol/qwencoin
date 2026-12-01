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
