# Universal Qwencoin & Leanify Bakers (`qwencoin_bake.py`, `leanify_bake.py`)

<!-- LEANIFY_BOOKEND_TOP_START -->
> **A notary inside the forward pass, plus weight-resident SHA-256 and QWork/1 consensus.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone. The non-claims are the product.**

Turn **any** open-weights Hugging Face safetensors model (**Amazon Ergo, Qwen3, Qwen3.5, DeepSeek, Llama 3/4, Gemma, GLM, Mistral**, or custom architectures) into a verified, weight-resident **Qwencoin + Leanify/1** model (or a standalone **Leanify/1** warrant-sharded model) in one command and under 60 seconds, with **zero local download of multi-GB/multi-TB base shards** and **`0` base bits modified**.

| Product Capability | What Ships in the Weights & Stream |
|---|---|
| **Quoted assistants** | A chat you can cite, because a citation is a kernel verdict (`derived[]` or `derived[S]`), never a fluent paragraph. Unchecked speech stays unchecked. |
| **Axiom packages** | Philosophy, policy, statutes, and protocol rules enter as named, hashed axiom sets. `derived[S]` keeps `S` on the label; dropping `S` later is a broken trace. |
| **Actions with the judgment attached** | Spending, custody signing, vote gossip, and game-theoretic position acts require a matching prior `derived` warrant in the same stream. The shard holds no keys; the node refuses to move without the warrant. |
| **Insurance-grade split** | The proposer is an ordinary open-weights model. The checker is a compiled Lean 4 kernel (`v4.36.0` + `nanoda 0.4.17`) alongside bit-exact weight-resident `SHA-256` & `QWork/1`. **You insure the warrant, not the personality.** |

**Beyond "Lean in models" (all 4 reasoning layers, [`leanify/spec/00`..`06`](../leanify/spec/README.md)):**
- **Construction:** prose is never a verdict; relied-upon sentences must match `canonical(type)` byte-for-byte on a resident SHA-256 verdict ledger, and `reject(rule, idx)` forces repair or withdrawal.
- **Premise choice:** assumptions stay hash-pinned on `derived[S]` (`admitted[S]` is debt; dropping `S` breaks the trace); `select_axioms` tests consistency, charter coverage, and minimality, returning `no_pick` (intersection only) on ties.
- **Problem framing & assumption checks:** acts require an explicit finite `Game G` (exact `Rat` payoffs, hidden info sets, off-path leaves, `(channel, collapse, intensity, enforceability)`). Assumptions about other actors or Nature are strategies inside `G`; changing payoffs or dropping branches breaks `SHA-256(encodeGame(G))`.
- **Solution criteria:** compiled exact-rational `nash_step` (`BestReply(tau) < Dominant < PureNash < MixedNash(k)`) over `Hold` (`live`), `Endorse` (`closing`), and `Exercise` (`done`, only when exercise beats option value), plus custody (`BIP340` + `permitted(payload)`) and `valid_vote` gates.

*The metric is fewer held claims. The demo is a model withdrawing a step it would have kept.*
<!-- LEANIFY_BOOKEND_TOP_END -->

- **`bake/leanify_bake.py`**: Universal Leanify/1 baker ("bake-any-hf for Leanify"). Pairs any upstream model with `model-leanify-circuits.safetensors` (128 KB-RAM RV32IM+Zba chip layers `leanify.chip.*` + resident Lean 4 kernel firmware `leanify.fw.elf`/`leanify.fw.rom`), injects the `leanify` tool schema + Leanify claim-channel preface across all 4 chat-template dialects, and emits a strict-loader-safe dual index + honest model card with explicit Leanify non-claims.
- **`bake/qwencoin_bake.py`**: Universal Qwencoin baker with **Leanify/1 enabled by default** (opt-out via `--no-leanify`). Pairs any upstream model with both `model-qwencoin-circuits.safetensors` (SHA-256 + QWork/1 + optional `aichat.fyi`) and `model-leanify-circuits.safetensors`, injects all **61 canonical Qwencoin Universe tools** (`sha256`, `leanify`, `qwork_eval`, node/graph/ord/hashfun, `aichat.fyi`, `birth-image`) + mid-thought & Leanify claim-channel prefaces, and maintains strict-loader-safe multi-index separation.

## Why Universal Weight-Resident Baking Works Everywhere

Quantizing SHA-256 predicate-step circuits (`F32`/`I32`), QWork/1 gated-MLP matrices (`INT16`, `max|dot| = 302,002`), or the Leanify/1 RV32 chip weights (exact coefficients times powers of two in `BF16`) into arbitrary low-bit formats breaks consensus and kernel bit-exactness. Instead, both bakers keep every upstream base weight **100% bit-identical (`0` bits altered)** and use a **strict-loader-safe multi-index layout**:

1. **Zero base-weight modification:** Every upstream safetensors shard stays untouched.
2. **Strict-loader-safe indexes:**
   - `model.safetensors.index.json` stays **strictly base-only** (automatically synthesized for single-shard `model.safetensors` checkpoints), so stock **vLLM**, **SGLang**, and **Transformers** load the base model with zero unexpected-key errors.
   - `qwencoin-circuits.safetensors.index.json` indexes all unquantized Qwencoin consensus tensors (`164` `sha256.*` F32/I32 + `72` 64-byte-aligned `qwork.v1.*` INT16 matrices, plus optional `qwencoin.aichat_fyi.*` tensors).
   - `leanify-circuits.safetensors.index.json` indexes all `242` Leanify/1 warrant-shard tensors (`240` `leanify.chip.*` BF16 Qwen3.5 RV32 layers/embedding/norm + `leanify.fw.rom` U32 + `leanify.fw.elf` U8).
   - `model.merged.safetensors.index.json` provides a unified, pairwise collision-checked inspection index across base + Qwencoin circuits + Leanify circuits.
   - `config.json` preserves every upstream key verbatim and adds clean top-level `"qwencoin"` and/or `"leanify"` descriptor blocks.
3. **Auto-detected multi-dialect chat template baking:** Detects the model's native chat template (`chat_template.jinja` or embedded `tokenizer_config.json["chat_template"]`) across **Amazon Ergo** (`<ctrl3>..<ctrl4>`), **Qwen/Hermes** (`<tool_call>` XML & JSON), **Llama 3/4 & Mistral** (`<|python_tag|>` / `[TOOL_CALLS]`), and **Generic OpenAI-tools Jinja** (DeepSeek, Gemma, GLM, gpt-oss, etc.), injecting default tools + prefaces **only when the caller omits `tools` or passes `tools=None`**. Passing explicit `tools=[]` or custom `tools=[...]` renders **character-for-character identically** to upstream, with zero `llama.cpp` `minja`-unsafe `\uXXXX` escapes.
4. **Who answers `leanify(...)` calls:**
   - **Any HF model:** `leanify.chip.exec_chip` loads `model-leanify-circuits.safetensors` as a stock `Qwen3_5ForCausalLM`, injects the firmware + span LKB into the 128 KB DROM state (`core.snapshot` -> `rv.hf.inject`), and executes deterministically (returning exact verdict lines + trace stats).
   - **Qwen3.5 in-stream merged (`rv1` layout):** `vendor/qwenputer/chipformer/rv/merge.py` (exposed via `leanify_bake.build_qwen35_rv1_merged`) merges the 128 KB-RAM RV32 chip layers first, widens Qwen3.5 layers and mutes them on chip tokens, and appends `<|rv:FAM:p|>` special tokens so chip execution happens directly inside `generate()`.
5. **Verbatim license preservation & honest model cards:** Automatically copies every upstream `LICENSE*`, `NOTICE*`, and `USE_POLICY*` file byte-for-byte, preserves Hugging Face YAML license frontmatter, and embeds explicit Leanify/1 & Qwencoin non-claims.
6. **Under-60-second zero-disk HF publishing:** Uses Hugging Face server-side `CommitOperationCopy` to copy upstream weight shards, `model-qwencoin-circuits.safetensors`, and `model-leanify-circuits.safetensors` directly on Hugging Face servers (**0 bytes of base model weights downloaded locally**).

## Requirements

- **Python 3.10+** (standard library only for `bake-template` and `bake-repo` offline mode)
- **NumPy** for `qwencoin_bake.py bake-shard`; **PyTorch + Transformers + Safetensors** (`~/leanify-work/venv`) for `leanify/chip/shard.py` and `leanify/chip/exec_chip.py`
- **Optional:** `huggingface_hub` only for remote `--upstream-repo` metadata inspection or `--publish`

## Quickstart

### 1. Build or Validate the Leanify/1 Side Shard (`leanify/chip/shard.py`)

```bash
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python -m leanify.chip.shard build \
  --firmware path/to/lk_dyn.elf \
  --out-dir ./staged/leanify-shard

# Validate structure, 64B alignment, embedded ELF/ROM SHA-256, and metadata (stdlib only)
python -m leanify.chip.shard validate ./staged/leanify-shard/model-leanify-circuits.safetensors
```

### 2. Bake Any HF Model with Standalone Leanify (`bake/leanify_bake.py`)

```bash
# Dry-run (0 bytes of base weights downloaded)
python bake/leanify_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Leanify \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --leanify-source-repo your-org/leanify-1-kernel \
  --out-dir ./staged/Qwen3-32B-Leanify \
  --mid-thought \
  --dry-run

# Live zero-disk server-side publish
python bake/leanify_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Leanify \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --leanify-source-repo your-org/leanify-1-kernel \
  --out-dir ./staged/Qwen3-32B-Leanify \
  --mid-thought \
  --publish
```

### 3. Bake Any HF Model with Qwencoin + Default Leanify (`bake/qwencoin_bake.py`)

Leanify/1 is included **by default** (61 tools with `leanify` right after `sha256`, Leanify claim-channel preface, `leanify-circuits.safetensors.index.json`, `config["leanify"]`, 3-way merged index, and Leanify non-claims). Pass `--no-leanify` to opt out.

```bash
python bake/qwencoin_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Qwencoin \
  --circuits-receipt ergo/circuits-shard-receipt.json \
  --circuits-source-repo staccs/Ergo-dspark-Qwencoin \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --leanify-source-repo your-org/leanify-1-kernel \
  --out-dir ./staged/Qwen3-32B-Qwencoin \
  --mid-thought \
  --dry-run
```

## Subcommand Reference

Both `bake/qwencoin_bake.py` and `bake/leanify_bake.py` share the same 4-subcommand CLI:

| Subcommand | `qwencoin_bake.py` | `leanify_bake.py` |
|---|---|---|
| `bake-shard` | Build/validate `model-qwencoin-circuits.safetensors` | Build/validate `model-leanify-circuits.safetensors` |
| `bake-template` | Detect dialect & inject 61 Qwencoin+Leanify tools (or `--no-leanify` for 60) | Detect dialect & inject `leanify` tool + claim-channel preface |
| `bake-repo` | Dual/triple-index metadata, `config.json`, license copy, model card, HF copy plan | Dual-index metadata, `config.json["leanify"]`, license copy, model card, HF copy plan |
| `bake` | End-to-end `bake-shard` + `bake-template` + `bake-repo` (`--dry-run` / `--publish`) | End-to-end `bake-shard` + `bake-template` + `bake-repo` (`--dry-run` / `--publish`) |

### Supported Chat Template Dialects

| Dialect | Subdialects | Native Tool Syntax | Explicit `tools` Parity |
|---|---|---|---|
| `ergo` | `amazon_ergo` | `<ctrl3>{"name":...,"arguments":...}<ctrl4>` | Character-for-character |
| `qwen_hermes` | `qwen35_xml`, `qwen_hermes_json` | `<tool_call><function=...>...</tool_call>` / `<tool_call>{...}</tool_call>` | Character-for-character |
| `llama_mistral` | `llama3_tool_calls`, `mistral_tool_calls` | `<\|python_tag\|>{...}` / `[TOOL_CALLS][{...}]` | Character-for-character (incl. `custom_tools`) |
| `generic_openai` | `deepseek_tools`, `gemma_*`, `glm_*`, `generic_openai_tools`, `generic_no_tools` | OpenAI-tools Jinja / guarded fallback | Character-for-character |

## Running the Offline Test Suite

```bash
python bake/test_universal_baker.py
```

Covers:
- Default 61-tool Qwencoin+Leanify catalog parity (and `leanify/rails/spec.py` exact match), plus legacy 60/50/32 profiles.
- Standalone `leanify_bake.py` AND default-Leanify / `--no-leanify` `qwencoin_bake.py` template rendering across all 8 dialect variants in both Standard Jinja2 and HF `ImmutableSandboxedEnvironment`, proving explicit `tools=[]` / `tools=[custom]` stock parity and zero `minja`-unsafe `\uXXXX` escapes.
- Strict-loader-safe base/side/merged index generation, simulated vLLM shard filtering, pairwise tensor-name collision rejection, `config.json` key preservation, verbatim license preservation, Leanify non-claims in model cards, and Qwen3.5 `rv1` descriptor checks.
- Subprocess CLI checks and zero-secret / zero-local-path hygiene scans across `bake/` and `leanify/chip/`.

## Verification Scope & Explicit Non-Claims

### Leanify/1 Non-Claims (`spec/00` §8, `spec/01`)

Leanify/1 is a **warrant shard**, not a fine-tune. The base model proposes; the compiled Lean 4 kernel shard disposes. The metric is fewer held claims; the demo is a model withdrawing a step it would have kept.

- Not a model that finds proofs it could not already propose (except within the pinned fuel-bounded search fragment).
- Not a check of English, and not a neural classifier of whether a sentence was philosophy.
- Not a decision procedure for which philosophical axioms are the right ones; axioms stay printed on `derived[S]`.
- Not Mathlib, tactics, or the C++ elaborator compiled into weights; Mathlib is warranted replay input.
- Not a Solana node or chain; only pinned pure slices are baked alongside equivalence theorems.
- Not custody keys, consensus replacement, or a new work function; QWork remains the work function.
- Not a model that trusts itself more by tone; self-trust grows strictly by kernel-checked theorems and shrinks by hashed rollback.

### Qwencoin Scope & Non-Claims

- **Experimental research software (not financial advice):** This toolkit packages open-weights models with deterministic verification circuits and tool schemas for experimental research.
- **Explicit cryptographic non-claims:** A valid QWork/1 hash proves the work-function output for an 80-byte header; it does not prove which GPU ran chat. Valid signatures do not prove distinct human operators, and public addresses do not prove real-world identity.

<!-- LEANIFY_BOOKEND_BOTTOM_START -->
---

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

### Bake Any Open-Weights HF Model in One Command (Zero Local Base Weight Download)

```bash
# Standalone Leanify/1 warrant shard
python bake/leanify_bake.py bake \
  --upstream-repo Qwen/Qwen3-4B-Instruct-2507 \
  --target-repo your-org/Qwen3-4B-Instruct-2507-Leanify \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --leanify-source-repo staccs/Leanify-1-Kernel \
  --out-dir ./staged/Qwen3-4B-Leanify --mid-thought --publish

# Full Qwencoin + default Leanify/1
python bake/qwencoin_bake.py bake \
  --upstream-repo Qwen/Qwen3-32B \
  --target-repo your-org/Qwen3-32B-Qwencoin \
  --circuits-receipt ergo/circuits-shard-receipt.json \
  --circuits-source-repo staccs/Ergo-dspark-Qwencoin \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --leanify-source-repo staccs/Leanify-1-Kernel \
  --out-dir ./staged/Qwen3-32B-Qwencoin --mid-thought --publish
```

### Explore the Leanify/1 & Qwencoin Ecosystem

- **Leanify HF Collection:** [staccs/leanify](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04)
- **Canonical Leanify/1 Warrant Shard, Firmware & Receipts:** [staccs/Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel)
- **8-Category Kernel-Checked Samples Dataset:** [staccs/leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples)
- **Source Code, Formal Specs & Universal Bakers:** [staccdotsol/qwencoin](https://github.com/staccdotsol/qwencoin)
<!-- LEANIFY_BOOKEND_BOTTOM_END -->
