# Drop-In Documentation Pack: Amazon Ergo × Qwencoin

This file contains three ready-to-use, strictly factual documentation blocks for integrating the Amazon Ergo × Qwencoin release into `staccDOTsol/qwencoin` and Hugging Face:
1. [Drop-In `README.md` Section for `staccDOTsol/qwencoin`](#1-drop-in-readmemd-section-for-staccdotsolqwencoin)
2. [Hugging Face Collection Description (`Amazon Ergo x Qwencoin`)](#2-hugging-face-collection-description)
3. [Public Release Announcement Summary](#3-public-release-announcement-summary)

---

## 1. Drop-In `README.md` Section for `staccDOTsol/qwencoin`

> Suggested placement: directly under `## Checkpoints` (or as a sibling `## Amazon Ergo checkpoints` section) in `staccDOTsol/qwencoin/README.md`, with a matching license line appended under `## License`.

```markdown
## Amazon Ergo checkpoints (weight-resident circuits)

Alongside the merged Qwen3.5 checkpoints and Inkling-2-Mini QWork builds, all four official Amazon FMR **Amazon Ergo** open-weights releases (1.1T total / 55B active MoE, 1M context, plus the 3.24B DSpark speculative draft) are packaged with Qwencoin's weight-resident SHA-256 and QWork/1 consensus circuits:

| Checkpoint | Base Model | Precision | Base Size | Circuit Shard | Role |
|---|---|---|---|---|---|
| [staccs/Ergo-mxfp8-Qwencoin](https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin) | `Amazon-FMR/Ergo-mxfp8` | **MXFP8** + I16/U64/F32/I32/U8 | 1.17 TB (65 shards) | 505.08 MiB (`252` tensors) | Flagship 1.1T MoE |
| [staccs/Ergo-Qwencoin](https://huggingface.co/staccs/Ergo-Qwencoin) | `Amazon-FMR/Ergo` | MXFP4 + I16/U64/F32/I32/U8 | 626 GB (65 shards) | 505.08 MiB (`252` tensors) | Compact 1.1T MoE |
| [staccs/Ergo-bf16-Qwencoin](https://huggingface.co/staccs/Ergo-bf16-Qwencoin) | `Amazon-FMR/Ergo-bf16` | BF16 + I16/U64/F32/I32/U8 | 2.22 TB (65 shards) | 505.08 MiB (`252` tensors) | Full-precision 1.1T MoE |
| [staccs/Ergo-dspark-Qwencoin](https://huggingface.co/staccs/Ergo-dspark-Qwencoin) | `Amazon-FMR/Ergo-dspark` | BF16 + I16/U64/F32/I32/U8 | 6.48 GB (1 shard) | 505.08 MiB (`252` tensors) | 3.24B DSpark speculative draft |

### How the circuits are packaged (`ergo/`)

Quantizing SHA-256 sparse routing tensors (`I32` indices up to `60,981`) or QWork/1's `264,241,152` canonical INT16 weights (`[-2096, 1808]`, worst-case row L1 norm `302,002`) into MXFP8, MXFP4, or BF16 breaks consensus bit-exactness. Instead, every Ergo × Qwencoin repository keeps all upstream Amazon Ergo shards **100% bit-identical** and co-packages the consensus circuits and `aichat.fyi` deterministic tables in one unquantized safetensors shard (`model-qwencoin-circuits.safetensors`, `529,619,912` bytes, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`):

- **72 `qwork.v1.*` matrices (`I16`, 64-byte aligned at `data_offset=26432`)** reconstructing `qwork.bin` byte-for-byte (`528,482,328` bytes, SHA-256 `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`, FNV-64 `0x33a548a33925d201`).
- **164 `sha256.*` tensors (`F32`/`I32`)** compiled from `sha256-plan.gguf` (`0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86`, `0..120` byte envelope).
- **16 `qwencoin.aichat_fyi.*` deterministic tables (`U64`/`I32`/`U8`, natural 8B/4B alignment)** baking chain parameters, Bech32/Bech32m/BIP-380/Base58 LUTs, and the full 145-action `aichat.fyi` routing schema (`111` read-only + `34` write) directly into the shard.
- **Strict-loader dual-index layout:** `model.safetensors.index.json` stays scoped exclusively to upstream base tensors (including a 62-tensor guard index for `Ergo-dspark-Qwencoin`) so stock vLLM, SGLang, and Transformers load base weights with zero unexpected-key errors. `qwencoin-circuits.safetensors.index.json` indexes all 252 circuit & table tensors, and `model.merged.safetensors.index.json` provides the unified tensor map (`1,527` tensors for MXFP8/MXFP4, `1,401` for BF16, `314` for DSpark).
- **Native Ergo mid-thought chat template (`chat_template.jinja`):** For the three 1.1T MoE variants, omitting `tools` (or passing `tools=None`) injects the mid-thought active-tool-use preface and declares all **50 tools** (all 32 core `rails/tools.py` + `qwork_eval` tools verbatim plus 18 `aichat_*` full-surface tools = 100% coverage over all 145 atomic `aichat.fyi` actions) in Ergo's native `<ctrl0>`..`<ctrl4>`/`<ctrl100>` format. Passing explicit `tools=[]` or custom `tools=[...]` renders character-for-character identically to upstream `Amazon-FMR/Ergo`.

### Verify offline and serve

```bash
# Offline bit-exact verification on any machine with Python + NumPy (zero hashlib in runtime)
python3 verify_ergo_qwencoin.py --shard model-qwencoin-circuits.safetensors

# Serve flagship MXFP8 + DSpark speculative draft with SGLang
python3 -m sglang.launch_server \
  --model-path staccs/Ergo-mxfp8-Qwencoin \
  --speculative-algorithm DSPARK \
  --speculative-draft-model-path staccs/Ergo-dspark-Qwencoin \
  --host 0.0.0.0 --port 30000
```

Multi-model operators can pair local Inkling (`IQ4`/`Q8_0`) minds with a cluster-hosted Ergo mind on the same `qwencoind`/`ord`/`hashfund` node using the registry (`QWENCOIN-MODEL-REGISTRY.json`) and stdlib router (`ergo_fleet_router.py`).

### Verification boundary

- **Verified locally (deterministic):** `53/53` SHA-256 weight-circuit vectors (`0..120` B, 0 mismatches), `121`-byte rejection, `4/4` stage ablations (`pad`, `schedule`, `round`, `feed`), `3/3` QWork/1 golden vectors (`genesis`, `receipt_a1b2c3d4`, `receipt_deadbeef`) + QWork weight ablation, lossless `qwork.bin` round-trip (`8f53884f...2c03`), `16/16` `qwencoin.aichat_fyi.*` deterministic weight tables (`145` actions: `111` read-only + `34` write, Bech32/Bech32m LUTs), Ergo `<ctrl3>..<ctrl4>` tool bridge, Jinja2 50-tool mid-thought template parity under `ImmutableSandboxedEnvironment`, and verbatim `LICENSE.md` checks.
- **Not run locally:** End-to-end 1.1T MoE autoregressive generation on `Ergo` (626 GB), `Ergo-mxfp8` (1.17 TB), or `Ergo-bf16` (2.22 TB), and live multi-GPU DSpark speculative decoding (requires multi-GPU H200/B200/MI325X hardware). Upstream Ergo base weights are completely unmodified (0 bits changed).

### License note (append under `## License`)

- **Amazon Ergo × Qwencoin checkpoints** distribute weights derived from `Amazon-FMR/Ergo*` under the **[Amazon Ergo Open-Weights License](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md)** (included verbatim with Exhibit A Acceptable Use Policy in each checkpoint repository). Commercial Model-as-a-Service deployments above US$20,000,000 aggregate 12-month gross revenue require a separate written agreement with Amazon (Section 3). Qwencoin's own repository code remains Apache-2.0.
```

---

## 2. Hugging Face Collection Description

**Collection Title:** `Amazon Ergo x Qwencoin`  
**Owner:** `staccs`

**Description (ready to paste):**
> Official Qwencoin weight-resident consensus editions of all four Amazon FMR **Amazon Ergo** open-weights models: flagship `Ergo-mxfp8-Qwencoin` (1.17 TB MXFP8), `Ergo-Qwencoin` (626 GB MXFP4), `Ergo-bf16-Qwencoin` (2.22 TB BF16), and `Ergo-dspark-Qwencoin` (6.48 GB 3.24B BF16 speculative draft).
>
> Every repository keeps upstream Amazon Ergo base weights 100% bit-identical in a strict-loader dual-index layout compatible with stock vLLM, SGLang, and Transformers, paired with the unquantized `model-qwencoin-circuits.safetensors` shard (`529,619,912` B, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`, `252` tensors) containing all 72 canonical INT16 QWork/1 PoW matrices (lossless round-trip to `qwork.bin` `8f53884f...2c03`, FNV-64 `0x33a548a33925d201`), all 164 sparse SHA-256 tensors (`sha256-plan.gguf` `0770b859...8c86`), and 16 `qwencoin.aichat_fyi.*` deterministic tables covering all 145 `aichat.fyi` actions (`111` read-only + `34` write). The three 1.1T MoE variants also bake all 50 Qwencoin + `aichat.fyi` mid-thought tools natively into Ergo's `<ctrl3>..<ctrl4>` `chat_template.jinja` while preserving exact character-for-character upstream parity when explicit `tools` are supplied.
>
> Weights are distributed under the **Amazon Ergo Open-Weights License** (verbatim `LICENSE.md` + Exhibit A AUP in every repo). Locally verified: all 252 shard tensors, `53/53` SHA-256 vectors + `4/4` ablations, `3/3` QWork golden vectors + ablation, `16/16` `aichat.fyi` weight tables, 50-tool mid-thought template parity, and tool bridge. Multi-GPU 1.1T inference was not run locally; base weights are unmodified.

---

## 3. Public Release Announcement Summary

### Title
**Amazon Ergo × Qwencoin: Weight-Resident SHA-256 & QWork/1 Consensus Circuits Across All 4 Amazon Ergo Releases**

### Summary
All four official Amazon FMR **Amazon Ergo** checkpoints (`Ergo-mxfp8` 1.17 TB flagship, `Ergo` 626 GB MXFP4, `Ergo-bf16` 2.22 TB BF16, and `Ergo-dspark` 6.48 GB 3.24B speculative draft) are now available with Qwencoin's weight-resident SHA-256, QWork/1, and `aichat.fyi` consensus/table shard, alongside a unified global model registry and multi-model fleet router covering both Inkling-2-Mini and Amazon Ergo.

### Key Verified Facts
- **Zero-bit-loss cryptographic consensus:** Quantizing QWork/1's 264,241,152 INT16 weights (`[-2096, 1808]`, worst-case row L1 norm `302,002`) or SHA-256's 164 sparse predicate-step tensors into MXFP8, MXFP4, or BF16 corrupts consensus hashes. Packaging all 252 unquantized tensors (`72` 64-byte-aligned QWork `I16` + `164` SHA-256 `F32`/`I32` + `16` `qwencoin.aichat_fyi.*` `U64`/`I32`/`U8`) in `model-qwencoin-circuits.safetensors` (`529,619,912` B, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`) keeps all upstream Amazon Ergo base shards 100% untouched while matching `qwencoind` bit-for-bit.
- **Offline qualification results (`verify_ergo_qwencoin.py`, zero `hashlib` in runtime):**
  - `qwork.bin` lossless round-trip: `528,482,328` bytes, SHA-256 `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`, FNV-64 `0x33a548a33925d201`.
  - SHA-256 weight circuit: `53/53` exact matches (`0..120` B), `121`-byte rejection, `4/4` stage ablations (`pad`, `schedule`, `round`, `feed`) break digests.
  - QWork/1 weight circuit: `3/3` canonical golden vectors (`genesis`, `receipt_a1b2c3d4`, `receipt_deadbeef`) exact match + weight ablation breaks digest.
  - `aichat.fyi` baked tables: `16/16` tensors verified covering `145` atomic actions (`111` read-only + `34` write) and weight-resident Bech32/Bech32m verification.
- **Strict-loader compatibility & native Ergo mid-thought protocol:** Stock vLLM, SGLang, and Transformers load base weights from the unmodified `model.safetensors.index.json` (plus a 62-tensor guard index for `Ergo-dspark-Qwencoin`). The baked `chat_template.jinja` exposes all 50 Qwencoin + `aichat.fyi` tools (100% coverage of all 145 atomic actions) with mid-thought active-tool-use guidance in Ergo's `<ctrl3>..<ctrl4>` format by default, and matches upstream `Amazon-FMR/Ergo` character-for-character whenever explicit `tools` are passed.
- **Unified multi-model ecosystem:** Local Inkling-2-Mini (`IQ4`/`Q8_0`) minds, `Ergo-dspark-Qwencoin`, and cluster-hosted `Ergo-mxfp8-Qwencoin` minds can share one `qwencoind`/`ord`/`hashfund` node via `QWENCOIN-MODEL-REGISTRY.json` and `ergo_fleet_router.py`.
- **Scope & licensing:** Local testing covered the circuit shard, runtime, ablations, tool bridge, index schemas, and Jinja2 rendering; full 1.1T MoE generation requires multi-GPU H200/B200/MI325X hardware and was not executed locally. Amazon Ergo weights are provided under the **Amazon Ergo Open-Weights License** (including Exhibit A Acceptable Use Policy and Section 3 MaaS terms); Qwencoin code remains Apache-2.0.
