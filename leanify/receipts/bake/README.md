# Leanify/1 Baker Receipts (`leanify/receipts/bake/`)

<!-- LEANIFY_BOOKEND_TOP_START -->
> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone. The non-claims are the product.**

Verifiable receipts for the Leanify/1 warrant shard (`model-leanify-circuits.safetensors`), stock `Qwen3_5ForCausalLM` chip execution (`leanify/chip/exec_chip.py`), standalone `bake/leanify_bake.py`, and Leanify-by-default integration in `bake/qwencoin_bake.py`, enabling **quoted assistants**, **axiom packages**, **actions with the judgment attached**, and an **insurance-grade split** without modifying a single upstream base weight. *The metric is fewer held claims. The demo is a model withdrawing a step it would have kept.*
<!-- LEANIFY_BOOKEND_TOP_END -->

## Claims Verified Here

1. **Vendored RV32 chipformer (`vendor/qwenputer/`):** `chipformer.rv.{hf,merge,bridge,chat,tiny,firmware}` and `chipformer.q35.{emit,merge,mute}` import cleanly under `leanify.chip.modules()` (128 KB RAM, `RAM_WORDS = 2^15`).
2. **Warrant side shard (`model-leanify-circuits.safetensors`):**
   - `240` `leanify.chip.*` BF16 tensors (17 RV32IM+Zba Qwen3.5 linear-attention layers, 2679 IR dims slot-shared into `hidden_size=1280`, 195 heads, 42,014 FFN units, embedding `[230336, 1280]`, final norm `[1280]`), every weight verified by `check_bf16`.
   - `2` embedded firmware tensors: `leanify.fw.rom` (`U32`) and `leanify.fw.elf` (`U8`), verified against `__metadata__` SHA-256 digests.
   - Complete `__metadata__` JSON: memory map, circuit stats, firmware SHA-256, `lk_pins.h` pins table SHA-256, LKB version (`2`), pinned Lean githash (`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`), nanoda version (`0.4.17`), and stock `Qwen3_5TextConfig`.
3. **End-to-end chip execution (`leanify/chip/exec_chip.py`):**
   - Executes real LKB spans (`t1.lkb`) with 0 faults and exact kernel verdicts (`decls=26 derived=25 admitted=1 rejected=0`), AND verifies prefix token-for-token agreement (`wrong == 0`) on stock `Qwen3_5ForCausalLM` loaded directly from `model-leanify-circuits.safetensors` via `core.snapshot` + `rv.hf.inject`.
4. **Universal bakers (`bake/leanify_bake.py` and `bake/qwencoin_bake.py`):**
   - Strict-loader-safe dual/triple index: `model.safetensors.index.json` stays strictly base-only (excludes both `model-qwencoin-circuits.safetensors` and `model-leanify-circuits.safetensors`); `leanify-circuits.safetensors.index.json` indexes all `leanify.*` tensors; `model.merged.safetensors.index.json` is pairwise collision-checked across base + Qwencoin + Leanify.
   - `leanify` tool schema and `LEANIFY_CLAIM_CHANNEL_PREFACE` match `leanify/rails/spec.py` byte-for-byte.
   - All 4 dialects (8 template variants) render identically to upstream character-for-character on explicit `tools=[]` and `tools=[custom]` in both Standard Jinja2 and HF `ImmutableSandboxedEnvironment`, with zero `llama.cpp` `minja`-unsafe `\uXXXX` escapes.
   - Hygiene scan clean (0 secrets, 0 local user paths).

## Reproduce Commands

```bash
# 1. Compile and validate the Leanify warrant shard
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.shard build \
  --firmware ~/leanify-work/rv/lk_dyn.elf \
  --out-dir ~/leanify-work/bake

# 2. Execute a real LKB span with stock Qwen3_5ForCausalLM prefix verification
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.exec_chip \
  --shard ~/leanify-work/bake/model-leanify-circuits.safetensors \
  --lkb ~/leanify-work/t1/t1.lkb \
  --verify-prefix 12

# 3. Run the full offline baker test suite (all dialects, collisions, CLI, hygiene)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python bake/test_universal_baker.py \
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \
  --out-receipt leanify/receipts/bake/baker-tests-receipt.json
```

## Non-Claims (`spec/00` §8, `spec/01`)

- Not a model that finds proofs it could not already propose (except within the pinned fuel-bounded search fragment).
- Not a check of English, and not a neural classifier of whether a sentence was philosophy.
- Not a decision procedure for which philosophical axioms are the right ones; axioms stay printed on `derived[S]`.
- Not Mathlib, tactics, or the C++ elaborator compiled into weights; Mathlib is warranted replay input.
- Not a Solana node or chain; only pinned pure slices are baked alongside equivalence theorems.
- Not custody keys, consensus replacement, or a new work function; QWork remains the work function.
- Not a model that trusts itself more by tone; self-trust grows strictly by kernel-checked theorems and shrinks by hashed rollback.

<!-- LEANIFY_BOOKEND_BOTTOM_START -->
---

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

- **Leanify HF Collection:** [staccs/leanify](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04)
- **Canonical Warrant Shard & Receipts:** [staccs/Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel)
- **8-Category Kernel-Checked Samples Dataset:** [staccs/leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples)
- **Source Code, Formal Specs & Universal Bakers:** [staccdotsol/qwencoin](https://github.com/staccdotsol/qwencoin)
<!-- LEANIFY_BOOKEND_BOTTOM_END -->
