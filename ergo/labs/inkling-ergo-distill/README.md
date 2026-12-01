# Ergo -> Inkling / Qwen Mid-Thought Tool-Use SFT & DPO Dataset Factory

Cryptographically verified **SFT + DPO distillation corpus** transferring **1.1T Amazon Ergo** active mid-thought tool-use and weight-resident Qwencoin verification habits to **Inkling, Qwen3/Qwen3.5, and compact small models** — built strictly with **Python stdlib + NumPy and zero `hashlib`**.

Every single SHA-256 digest, double-SHA-256 txid/header hash, Merkle parent step, 24-layer INT16 QWork/1 Proof-of-Work evaluation, Bech32/Bech32m/Base58Check/BIP-380/CashAddr checksum, QWG post preimage, and exact integer AMM / Hashfun / CLOB / Perp calculation is computed **LIVE** from `model-qwencoin-circuits.safetensors` via `qwencoin_ergo_runtime.py`.

---

## Corpus Summary (`datasets/manifest.json`)

| File | Records | Split (`train` / `eval`) | Format & Dialect | Live Weight Crypto Checks |
| --- | ---: | :---: | --- | ---: |
| `datasets/sft_ergo_midthought.jsonl` | **80** | `70 / 10` | Amazon Ergo (`45` inline `<ctrl1>...<ctrl3>..<ctrl4><ctrl5>..<ctrl6>...<ctrl2>` + `35` native `chat_template.jinja` `CodeExecutor<ctrl0>...<ctrl100>`) + OpenAI `messages` | **71** |
| `datasets/sft_qwen_inkling_midthought.jsonl` | **80** | `70 / 10` | Inkling / Qwen ChatML `<think>...<tool_call>...</tool_call><tool_response>...</tool_response>...</think>` (`58` JSON + `22` XML tool calls) | **71** |
| `datasets/dpo_midthought_grounding.jsonl` | **56** | `42 / 14` | Cross-dialect DPO preference pairs (`28` Ergo + `28` Qwen/Inkling; `34` grounding-vs-hallucination + `22` write-safety & prompt-injection refusal) | **30** |
| **Total** | **216** | `182 / 34` | **100% parseable, deterministic, 0-bit weight drift** | **172** |

### Complete Surface Coverage

- **7 / 7 `aichat.fyi` domains** covered in **both `train` and `eval`** across SFT and DPO:
  - `weight_circuits` (13 SFT / 12 DPO)
  - `graph_social` (14 SFT / 8 DPO)
  - `ord_explorer` (14 SFT / 8 DPO)
  - `hashfun_markets` (9 SFT / 6 DPO)
  - `exchange_clob_perps` (19 SFT / 10 DPO)
  - `dex_amm_otc_swaps` (8 SFT / 6 DPO)
  - `e2ee_tor_transport` (3 SFT / 6 DPO)
- **50 / 50 compact template tools** (`100%`) invoked and schema-validated in **both** `sft_ergo_midthought.jsonl` and `sft_qwen_inkling_midthought.jsonl`.
- **145 / 145 atomic actions** (`111` read-only + `34` explicitly-authorized write actions with pre-flight read-only verification) covered in **both** SFT datasets.
- **Multi-hop read-only grounding chains** (`42` per SFT dataset, 2–4 chained calls directly inside `<ctrl1>..<ctrl2>` and `<think>..</think>`), plus **2** full-50-tool `chat_template.jinja` anchor trajectories and prompt-injection defense trajectories.
- **6 / 6 exact integer CLOB sweep & Perpetual futures margin/uPnL calculations** verified to 0-satoshi drift.

---

## Quick Start

Run from this directory (all default paths resolve relative to the repository root; pass CLI flags to override):

```bash
# Regenerate all 3 JSONL corpora + manifest.json live from model-qwencoin-circuits.safetensors
python -B generate_midthought_dataset.py

# Run full verification suite (AST zero-hashlib, hygiene, 50/50 + 145/145 coverage,
# Ergo + Qwen syntax, 172/172 live weight-circuit re-execution, byte-exact determinism)
python -B test_dataset_factory.py
```

### Custom Input/Output Paths

```bash
python -B generate_midthought_dataset.py \
  --shard ../../artifacts/model-qwencoin-circuits.safetensors \
  --catalog ../../aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json \
  --template ../../artifacts/spec/Ergo-mxfp8-Qwencoin/chat_template.jinja \
  --out-dir ./datasets
```

---

## Record Schemas

- **SFT (`sft_ergo_midthought.jsonl`, `sft_qwen_inkling_midthought.jsonl`)**:
  `id`, `split` (`train`/`eval`), `dialect`, `ergo_mode` / `tool_call_style`, `domain`, `scenario_type`, `tools`, `messages`, `text`, and `metadata` (`hop_count`, `compact_tools_called`, `atomic_actions_called`, `crypto_verifications`, `integer_math_checks`, `full_50_tools`).
- **DPO (`dpo_midthought_grounding.jsonl`)**:
  `id`, `split`, `dialect`, `domain`, `category`, `prompt`, `chosen`, `rejected`, `prompt_messages`, `chosen_messages`, `rejected_messages`, `tools`, and `metadata` (`rejection_reason`, `chosen_tools_called`, `rejected_tools_called`, `unauthorized_write_in_rejected`, `crypto_verifications`).
