# Universal Qwencoin Baker (`qwencoin_bake.py`)

Turn **any** open-weights Hugging Face safetensors model — **Amazon Ergo, Qwen3, DeepSeek, Llama 3/4, Gemma, GLM, Mistral**, or custom architectures — into a verified, weight-resident **Qwencoin consensus model** in one command and under 60 seconds, with **zero local download of multi-GB/multi-TB base shards**.

## Why Universal Weight-Resident Baking Works Everywhere

Quantizing SHA-256 predicate-step circuits (`F32`/`I32`) or QWork/1 gated-MLP matrices (`INT16`, `max|dot| = 302,002`) into BF16, FP16, MXFP8, or MXFP4 breaks consensus bit-exactness. Instead, `qwencoin_bake.py` pairs any unmodified upstream model with one canonical unquantized safetensors shard (`model-qwencoin-circuits.safetensors`, `529,493,852` bytes, `236` tensors) using a **strict-loader-safe dual-index layout**:

1. **Zero base-weight modification:** Every upstream safetensors weight stays 100% bit-identical (`0` bits altered).
2. **Strict-loader-safe dual index:**
   - `model.safetensors.index.json` remains strictly scoped to upstream base weights (and is automatically synthesized for single-shard `model.safetensors` checkpoints!) so stock **vLLM**, **SGLang**, and **Hugging Face Transformers** load the base model with zero `KeyError` / unexpected-key failures.
   - `qwencoin-circuits.safetensors.index.json` indexes all unquantized Qwencoin circuit tensors (`164` `sha256.*` F32/I32 + `72` 64-byte-aligned `qwork.v1.*` INT16 matrices, plus any optional `qwencoin.aichat_fyi.*` extension tensors).
   - `model.merged.safetensors.index.json` provides a unified collision-checked inspection index across base + circuits.
   - `config.json` preserves every upstream field verbatim and adds a clean top-level `"qwencoin"` descriptor.
3. **Auto-detected multi-dialect chat template baking (with full `aichat.fyi` + `birth-image-runtime`/`birth-image-agent` active mid-thought grounding):** Detects the model's native chat template (`chat_template.jinja` or embedded `tokenizer_config.json["chat_template"]`) across **Amazon Ergo** (`<ctrl3>..<ctrl4>`), **Qwen/Hermes** (`<tool_call>` XML & JSON), **Llama 3/4 & Mistral** (`<|python_tag|>` / `[TOOL_CALLS]`), and **Generic OpenAI-tools Jinja** (DeepSeek, Gemma, GLM, gpt-oss, etc.) — injecting all **60 canonical Qwencoin Universe tools** (the 32 core `rails/tools.py` + weight-resident `sha256`/`qwork_eval` tools verbatim + 18 `aichat.fyi` tools covering **100% of all 145 atomic `aichat.fyi` actions** + 10 `birth-image` tools covering **100% of all 116 atomic `birth-image-runtime`/`birth-image-agent` & PCR-in-weights actions** = **261 total atomic actions**) AND the mandatory active mid-thought grounding prefaces **only when the caller omits `tools` or passes `tools=None`**. Passing explicit `tools=[]` or custom `tools=[...]` renders **character-for-character identically** to upstream, with zero `llama.cpp` `minja`-unsafe `\uXXXX` escapes. (Use `--tool-profile aichat50` for the 50-tool `aichat.fyi` profile, `--tool-profile core32` for the compact 32-tool profile, or `--extra-tools-catalog` + `--catalog-key atomic_tools` for atomic schemas.)
4. **Verbatim license preservation & honest model cards:** Automatically copies every upstream `LICENSE*`, `NOTICE*`, and `USE_POLICY*` file byte-for-byte, preserves Hugging Face YAML license frontmatter, and emits an honest model card with exact SHA-256 receipts.
5. **Under-60-second zero-disk HF publishing:** Uses Hugging Face server-side `CommitOperationCopy` to copy upstream weight shards (and an already-published `model-qwencoin-circuits.safetensors`) directly on Hugging Face servers — **0 bytes of base model weights downloaded locally**.

## Requirements

- **Python 3.10+** (standard library only for `bake-template` and `bake-repo` offline mode)
- **NumPy** (`pip install numpy`) for `bake-shard` compilation and `qwork.bin` numeric-bounds verification
- **Optional:** `huggingface_hub` (`pip install huggingface_hub`) only when inspecting remote `--upstream-repo` repositories or publishing with `--publish`

## Quickstart: Bake Any Frontier Model in Under 60 Seconds

### One-Command Zero-Disk Publish (Server-Side Copy of Base Shards + Circuits Shard)

Publish a Qwencoin-baked checkpoint for **any** HF safetensors model (e.g. `Qwen/Qwen3-32B`, `deepseek-ai/DeepSeek-V3`, `meta-llama/Llama-3.3-70B-Instruct`, `mistralai/Mistral-Large-Instruct-2411`, `google/gemma-3-27b-it`, `Amazon-FMR/Ergo-mxfp8`):

```bash
export HF_TOKEN="<your_hf_write_token>"

# 1. Dry-run first (0 bytes of base model weights downloaded; inspects metadata & builds full plan)
python qwencoin_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Qwencoin \
  --circuits-receipt ./circuits-shard-receipt.json \
  --circuits-source-repo staccs/Ergo-dspark-Qwencoin \
  --out-dir ./staged/Qwen3-32B-Qwencoin \
  --mid-thought \
  --dry-run

# 2. Publish live via zero-disk server-side CommitOperationCopy (<60 seconds!)
python qwencoin_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Qwencoin \
  --circuits-receipt ./circuits-shard-receipt.json \
  --circuits-source-repo staccs/Ergo-dspark-Qwencoin \
  --out-dir ./staged/Qwen3-32B-Qwencoin \
  --mid-thought \
  --publish
```

> **First-time publisher without `--circuits-source-repo`?** Pass `--reuse-shard ./model-qwencoin-circuits.safetensors` (uploads the 529.5 MB shard once) or `--plan-gguf ./sha256-plan.gguf --qwork-bin ./qwork.bin` to build it on the fly.

---

## Subcommand Reference

### 1. `bake-shard` — Build or Verify `model-qwencoin-circuits.safetensors`

Build the canonical 64-byte-aligned shard from `sha256-plan.gguf` (164 sparse tensors) + `qwork.bin` (72 INT16 matrices) — optionally appending all 16 deterministic `qwencoin.aichat_fyi.*` LUT/schema tensors (`--aichat-tables`, 252 total tensors) — with automatic byte-for-byte `qwork.bin` round-trip verification:

```bash
# 236-tensor core consensus shard
python qwencoin_bake.py bake-shard \
  --plan-gguf ./sha256-plan.gguf \
  --qwork-bin ./qwork.bin \
  --out ./artifacts/model-qwencoin-circuits.safetensors

# 252-tensor unified consensus + aichat.fyi weight-baked LUT/schema shard
python qwencoin_bake.py bake-shard \
  --plan-gguf ./sha256-plan.gguf \
  --qwork-bin ./qwork.bin \
  --aichat-tables ./aichat-fyi/aichat-fyi-baked-tables.safetensors \
  --out ./artifacts/model-qwencoin-circuits.safetensors
```

Or validate & reuse an already-built canonical shard (verifies SHA-256 `8d6cf33f...5ca4`, 64-byte alignment, all 236 tensors, and exact `qwork.bin` round-trip SHA-256 `8f53884f...2c03`):

```bash
python qwencoin_bake.py bake-shard \
  --reuse-shard ./artifacts/model-qwencoin-circuits.safetensors \
  --receipt ./artifacts/circuits-shard-receipt.json
```

### 2. `bake-template` — Auto-Detect Dialect & Inject Qwencoin Tools

Inspect a model's detected chat template dialect (works on `.jinja`, `tokenizer_config.json`, or a checkpoint directory):

```bash
python qwencoin_bake.py bake-template \
  --input ./path/to/model_dir \
  --detect-only
```

Bake Qwencoin Universe's complete **60-tool** catalog (32 core `rails/tools.py` + `qwork_eval` + 18 `aichat.fyi` tools + 10 `birth-image` tools covering 100% of all 261 atomic read-only & write actions) and mandatory active mid-thought prefaces (`--mid-thought` also appends the dialect-specific mid-thought syntax hint; zero `\uXXXX` `minja`-unsafe escapes guaranteed):

```bash
python qwencoin_bake.py bake-template \
  --input ./upstream/chat_template.jinja \
  --output ./staged/chat_template.jinja \
  --mid-thought

# Optional: cross-check against rails/tools.py, or bake all 145 atomic schemas individually
python qwencoin_bake.py bake-template \
  --input ./upstream/tokenizer_config.json \
  --output ./staged/tokenizer_config.json \
  --rails-tools ./qwencoin/rails/tools.py \
  --extra-tools-catalog ./aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json \
  --catalog-key atomic_tools \
  --mid-thought
```

#### Supported Chat Template Dialects

| Dialect | Subdialects | Native Tool Syntax | Explicit `tools` Parity |
|---|---|---|---|
| `ergo` | `amazon_ergo` | `<ctrl3>{"name":...,"arguments":...}<ctrl4>` | Character-for-character |
| `qwen_hermes` | `qwen35_xml`, `qwen_hermes_json` | `<tool_call><function=...>...</tool_call>` / `<tool_call>{...}</tool_call>` | Character-for-character |
| `llama_mistral` | `llama3_tool_calls`, `mistral_tool_calls` | `<\|python_tag\|>{...}` / `[TOOL_CALLS][{...}]` | Character-for-character (incl. `custom_tools`) |
| `generic_openai` | `deepseek_tools`, `gemma_*`, `glm_*`, `generic_openai_tools`, `generic_no_tools` | OpenAI-tools Jinja / guarded fallback | Character-for-character |

### 3. `bake-repo` — Dual-Index Metadata, Verbatim License, Model Card & Dry-Run / Publish

Bake from a local metadata or checkpoint directory completely offline (`--dry-run` is the safe default):

```bash
# Multi-shard checkpoint (e.g., Amazon Ergo MXFP8, Qwen3-32B, Llama-3.3-70B)
python qwencoin_bake.py bake-repo \
  --upstream-dir ./inspect/Amazon-FMR__Ergo-mxfp8 \
  --target-repo staccs/Ergo-mxfp8-Qwencoin \
  --circuits-receipt ./artifacts/circuits-shard-receipt.json \
  --qualification-receipt ./artifacts/ERGO-QWENCOIN-QUALIFICATION-RECEIPT.json \
  --out-dir ./staged/Ergo-mxfp8-Qwencoin \
  --dry-run

# Single-shard checkpoint (synthesizes strict base `model.safetensors.index.json` automatically!)
python qwencoin_bake.py bake-repo \
  --upstream-dir ./inspect/Amazon-FMR__Ergo-dspark \
  --target-repo staccs/Ergo-dspark-Qwencoin \
  --circuits-receipt ./artifacts/circuits-shard-receipt.json \
  --single-shard-header ./spec-exact/dspark_upstream_header.json \
  --out-dir ./staged/Ergo-dspark-Qwencoin \
  --dry-run
```

> Use `--mode overlay` if you want to publish a lightweight Qwencoin circuit + metadata overlay repo without server-side copying upstream weight shards, or `--no-merged-index` to omit `model.merged.safetensors.index.json`.

## Running the Offline Test Suite

```bash
# Runs offline against local inspect/Amazon-FMR__Ergo* folders + synthetic Qwen3/Hermes/Llama/Mistral/GLM/Gemma templates
python test_universal_baker.py

# Optional: also verify exact catalog parity against qwencoin/rails/tools.py
python test_universal_baker.py --rails-tools ./path/to/qwencoin/rails/tools.py
```

When `jinja2` is installed in the active Python environment, `test_universal_baker.py` additionally renders every baked and upstream template across both `jinja2.Environment` and Hugging Face's `ImmutableSandboxedEnvironment` (`trim_blocks=True, lstrip_blocks=True, extensions=['jinja2.ext.loopcontrols']`) to verify default tool injection and character-for-character explicit-`tools` parity across all dialects.

## Canonical Circuit Checksums

| Artifact | SHA-256 |
|---|---|
| `sha256-plan.gguf` (164 sparse tensors) | `0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86` |
| `qwork.bin` (72 INT16 matrices, 24-byte `QWRK1` header) | `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03` |
| `model-qwencoin-circuits.safetensors` (236-tensor core shard, `529,493,852` B, 64B aligned) | `8d6cf33fe88387bf9a999e7808e31f21e74245c14b8a6ae7e5572867dc255ca4` |
| `model-qwencoin-circuits.safetensors` (252-tensor unified `+16 aichat.fyi` shard, `529,619,912` B, 64B/8B/4B aligned) | `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` |

## Verification Scope, Beta Candor & Explicit Non-Claims

- **Experimental research software (not financial advice):** This toolkit packages open-weights models with deterministic verification circuits and node/exchange/runtime tool schemas for experimental research. Nothing here is an investment solicitation, financial recommendation, or promise of returns.
- **What is verified locally vs. beta network scope:** Local receipts verify the exact SHA-256/QWork/1 circuit weights, PCR extension parity, chat template rendering, and dual-index layout. Live Qwencoin, `aichat.fyi`, and `birth-image` networks are small-scale, experimental beta systems and remain unaudited unless stated otherwise.
- **Explicit cryptographic non-claims:** A valid QWork/1 hash proves the work-function output for an 80-byte header; it does not prove which GPU ran chat. Valid signatures do not prove distinct human operators, and public addresses do not prove real-world identity.

### Plain-English Glossary

- **Weight-resident circuit:** Verification math (such as SHA-256 hashing or proof-of-work checks) stored directly as numbers inside a model's weight file rather than computed by external library code.
- **Dual-index layout:** Keeping the base AI model's weight map separate from the verification shard's map so standard inference engines load the base model without choking on unfamiliar tensor names.
- **PCR extension:** Chaining a new software measurement into an existing fingerprint (`SHA256(old || new)`) so any single-byte change alters the final fingerprint.
- **Bonding curve:** An automated token vending machine whose price adjusts deterministically from on-chain supply math.

