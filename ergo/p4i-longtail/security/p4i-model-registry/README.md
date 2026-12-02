# p4i-model-registry — Canonical 15-Model Multi-Lab Fingerprint Registry

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

When you pay an independent computer to run a specific AI model, you need a way to check that it actually ran the advertised model instead of quietly swapping in a cheaper one. This folder stores the official fingerprint list for all 15 public Qwencoin AI models across 6 AI labs. For each model, it records the exact weight hash, chat template hash, required settings, memory footprint, and allowed cross-GPU tie margin. The matcher function (`can_verify`) checks whether two computers are truly running the exact same model setup before one is allowed to verify the other's work.

Key plain-language terms used below:
- **Fingerprint / hash**: a unique digital checksum calculated from a file so even a single changed byte produces a completely different value.
- **Weight-resident circuit**: verification math stored directly inside the model's weight file instead of external helper code.
- **Milli-nat (`eps_tie_mn`)**: one-thousandth of a natural-log probability unit, used as an exact whole number to allow tiny near-tie rounding differences between different GPU brands without using floating-point math.
- **Speculative draft model**: a small helper model (`Ergo-dspark`) that guesses upcoming words for a large target model; it cannot replace the large model during verification.

## What This Pack Covers

- **`P4I-MODEL-REGISTRY.json`** (`schema: p4i-model-registry/2`): Machine-readable registry covering all **15 live `staccs/*` Hugging Face Qwencoin models across all 6 AI labs** (`Amazon Ergo` x4, `Inkling` x2, `Qwen` x6, `DeepSeek` x1, `GLM` x1, `OpenAI` x1).
- **`model_registry.py`**: Pure Python standard library loader, validator, Merkle-root integrity checker, VRAM slot planner, and strict verifier matcher (`can_verify(worker_entry, verifier_entry)`).
- **`test_model_registry.py`**: Full standard-library unit test suite verifying all 15 models, all 225 (`15 x 15`) pairwise `can_verify` checks, tamper rejection, and CLI commands.

## Pinned Circuit Shard & Tool Profile

Every registered model pins the same unified circuit shard (`model-qwencoin-circuits.safetensors`):
- **Shard hash**: `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` (`529,619,912` bytes, `252` tensors: `164` hash gates + `72` work matrices + `16` catalog tables).
- **Universe-60 tool profile**: `60` tools covering `261` atomic actions (`50` site tools / `145` actions + `10` birth-image tools / `116` actions), with `0` unsafe template escapes.

## Registered 15-Model Multi-Lab Inventory

| Lab | Model Repo (`staccs/*`) | Format | `eps_tie_mn` | Special Decoding Pin | Radeon 8060S UAT Footprint |
|---|---|---|---|---|---|
| Amazon Ergo | `Ergo-mxfp8-Qwencoin` | MXFP8 | `300` | greedy (`temp=0, top_k=1`) | `6.352 GiB` partial shard receipt (`1400 GiB` cluster) |
| Amazon Ergo | `Ergo-Qwencoin` | MXFP4 | `350` | greedy (`temp=0, top_k=1`) | `6.352 GiB` partial shard receipt (`700 GiB` cluster) |
| Amazon Ergo | `Ergo-bf16-Qwencoin` | BF16 | `250` | greedy (`temp=0, top_k=1`) | Not run locally (`2600 GiB` cluster) |
| Amazon Ergo | `Ergo-dspark-Qwencoin` | BF16 | `200` | speculative draft only | `6.48 GiB` full draft (`11.30 tok/s`) |
| Inkling | `Inkling-2-Mini-QWork-IQ4` | IQ4_NL | `300` | `reasoning_effort=low` | `17.992 GiB`, `13.90 tok/s`, Rank #2 (`7/7`, 4 slots) |
| Inkling | `Inkling-2-Mini-QWork-Q8` | Q8_0 | `250` | `reasoning_effort=low` | `27.484 GiB`, `9.66 tok/s`, Rank #4 (`7/7`, 3 slots) |
| Qwen | `Qwen3-4B-Instruct-2507-Qwencoin` | BF16 | `200` | greedy (`reasoning=false`) | `9.834 GiB`, `19.42 tok/s`, Rank #1 (`7/7`, 8 slots) |
| Qwen | `Qwen3.5-9B-Qwencoin` | BF16 | `200` | greedy (`ctx=24576`) | `15.717 GiB`, `10.79 tok/s`, Rank #3 (`7/7`, 5 slots) |
| Qwen | `Qwen3.8-27B-Qwencoin` | BF16 | `200` | greedy (`ctx=24576`) | Not benchmarked locally (`~58 GiB` est., 1 slot) |
| Qwen | `Qwen3-Coder-30B-A3B-Instruct-Qwencoin` | BF16 | `250` | `max_tokens=1536` | `58.67 GiB`, `8.26 tok/s`, Rank #6 (`7/7`, 1 slot) |
| Qwen | `Qwen3.6-35B-A3B-Qwencoin` | BF16 | `250` | **`reasoning_budget=512`** | `64.282 GiB`, `10.48 tok/s`, Rank #5 (`7/7`, 1 slot) |
| Qwen | `Qwen3.5-397B-A17B-FP8-Qwencoin` | FP8 | `300` | greedy (`ctx=32768`) | Not run locally (`480 GiB` cluster) |
| DeepSeek | `DeepSeek-V3.1-Qwencoin` | FP8 | `300` | greedy (`ctx=32768`) | Not run locally (`800 GiB` cluster) |
| GLM | `GLM-5.3-Flash-Qwencoin` | FP8 | `300` | greedy (`ctx=32768`) | Not run locally (`400 GiB` cluster) |
| OpenAI | `gpt-oss-120b-Qwencoin` | MXFP4 | `350` | `reasoning_effort=medium` | Not run locally (`80 GiB` H100/H200 est.) |

## Strict Matcher Rules (`can_verify`)

`can_verify(worker_entry, verifier_entry, registry=reg)` returns a `VerificationCompatibility` result and rejects any mismatch across:
1. Weight fingerprint (`model_weights_sha256`) and quantization format (blocks cross-lab, size, or precision swaps).
2. Chat template hash (`chat_template_sha256`) and unified circuit shard pin (`140d1f59...a4da`, `252` tensors, `60` tools / `261` actions).
3. Distinct bonded identities (blocks self-verification by key or peer ID, inactive peers, and unbonded peers).
4. Speculative draft separation (blocks `Ergo-dspark` from verifying full target checkpoints).
5. Canonical decoding parameters (enforces greedy mode and mandatory `reasoning_budget=512` on `Qwen3.6-35B-A3B`).
6. Tolerance ceilings (blocks peers from inflating `eps_tie_mn` above canonical limits).

## Quick Usage

```bash
python -B model_registry.py --validate
python -B model_registry.py --summary
python -B model_registry.py --show staccs/Qwen3.6-35B-A3B-Qwencoin
python -B model_registry.py --check-pair inkling-iq4 inkling-iq4
python -B test_model_registry.py
```

## Verification Scope & Beta Candor

- **Verified locally**: 6 full generative end-to-end models and 3 Amazon Ergo real-weight HIP receipts were benchmarked on an AMD Radeon 8060S workstation; all 15 model fingerprints, commit OIDs, and test checks are machine-verified locally.
- **Not run locally**: Full 64-layer inference for the 6 frontier cluster checkpoints (`Ergo-bf16`, `Qwen3.5-397B`, `DeepSeek-V3.1`, `GLM-5.3-Flash`, `gpt-oss-120b`, and full 65-shard `Ergo-mxfp8`/`Ergo-Qwencoin`) was not executed on the single workstation and is labeled candidly in `hardware_footprint.uat_status`.
- **Beta status & explicit non-claims**: This pack targets an experimental, unaudited small-scale beta protocol. Explicit non-claims: a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity; and registry matching does not claim remote hardware or TEE attestation.
