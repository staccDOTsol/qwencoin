---
title: Ergo × Qwencoin Circuit Inspector
emoji: ⚡
colorFrom: indigo
colorTo: cyan
sdk: static
app_file: index.html
pinned: false
short_description: Interactive explorer for Ergo × Qwencoin weight-resident SHA-256 & QWork/1 circuits
---

# Amazon Ergo × Qwencoin — Static Browser Circuit Inspector

A zero-external-CDN, self-contained interactive circuit telemetry explorer for **`model-qwencoin-circuits.safetensors`** (unified 252-tensor shard, `529,619,912` B / `505.08 MiB`, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`), designed for instant deployment on **Hugging Face Static Spaces**, **GitHub Pages**, or offline local inspection via `file://`.

## What It Inspects

1. **SHA-256 Weight-Resident Pipeline (`164` sparse tensors)** — Interactive breakdown of all 4 stages (`pad`, `schedule`, `round`, `feed`; `31` CSR layers, `14,172` predicates, `97,925` nonzeros, `99.71%` sparsity, `ggml_step` margin `0.5`, and live `sha256.iv` words).
2. **QWork/1 24-Layer Exactness & `55.55×` FP32 Proof (`72` INT16 matrices)** — Interactive per-layer `gate`/`up`/`down` magnitudes (`264.24M` weights in `[-2,096, +1,808]`), global weight histogram, and log-scale proof comparing measured `max_row_l1 = 302,002` (Layer 2 `down` row 0) against `FP32` (`2^24 = 16,777,216`, **55.55× headroom**) and unsafe lower-precision ceilings (`MXFP4`, `MXFP8`, `BF16`, `FP16`/`TF32`).
3. **Amazon Ergo × Qwencoin 4-Variant Selector & Hardware Estimator** — Interactive comparison and GQA KV-cache / cluster VRAM calculator across all four models:
   - `Ergo-dspark` (`6.5 GB` BF16 draft + `0.53 GB` circuits)
   - `Ergo` (`626 GB` MXFP4 + `0.53 GB` circuits)
   - `Ergo-mxfp8` (`1.17 TB` MXFP8 **Flagship** + `0.53 GB` circuits)
   - `Ergo-bf16` (`2.22 TB` BF16 + `0.53 GB` circuits)
4. **Live Ablation Proof Scoreboard & 256-Bit Diff Matrix** — Interactive stage fault-injection inspector showing intact `53/53` SHA-256 + `3/3` QWork/1 golden vector parity vs. `5/5` proven ablations (`120–133 / 256` bit flips) and `qwork.bin` byte-for-byte round-trip SHA-256 (`8f53884f...2c03`).
5. **Searchable 252-Tensor Safetensors Inventory** — Instant filtering over all 252 tensor names (`164` SHA-256 + `72` QWork/1 + `16` `aichat.fyi` baked tables), dtypes (`I16`/`F32`/`I32`/`U64`/`U8`), shapes, offsets, and 64-byte AVX-512 alignment.

## Files

| File | Purpose |
|---|---|
| `index.html` | Self-contained dark-mode SPA (inline CSS + JS + SVG/Canvas charts, zero external CDNs, embedded `circuit-telemetry.json`, plus drag-and-drop JSON loader). |
| `circuit-telemetry.json` | Real measured telemetry JSON generated from `model-qwencoin-circuits.safetensors`. |
| `generate_circuit_summary.py` | Zero-copy `numpy.memmap` + streaming telemetry generator & HTML embedder. |
| `test_inspector.py` | Automated JSON schema, HTML5 syntax, JS syntax, zero-CDN, and hygiene validation suite. |

## Regenerate Telemetry from Safetensors

Requires Python 3.10+ and `numpy`:

```bash
python generate_circuit_summary.py \
  --shard path/to/model-qwencoin-circuits.safetensors \
  --output circuit-telemetry.json \
  --embed-html index.html
```

To validate everything (JSON invariants, HTML5 tags, inline JS syntax, zero external CDNs, embedded parity, and zero hardcoded paths):

```bash
python test_inspector.py
```

## Deploy to Hugging Face Static Spaces

This `README.md` already includes the required Hugging Face Static Space YAML frontmatter (`sdk: static`, `app_file: index.html`). To publish directly as a live Space:

```yaml
---
title: Ergo × Qwencoin Circuit Inspector
emoji: ⚡
colorFrom: indigo
colorTo: cyan
sdk: static
app_file: index.html
pinned: false
---
```

```bash
hf repo create ergo-qwencoin-circuit-inspector --type space --space-sdk static
hf upload <your-namespace>/ergo-qwencoin-circuit-inspector . . --repo-type space \
  --include "README.md" "index.html" "circuit-telemetry.json"
```

## Deploy to GitHub Pages

Copy `index.html` and `circuit-telemetry.json` to your repository's `docs/` folder (or `gh-pages` branch) and enable **Settings → Pages**. Because all CSS, JS, SVG/Canvas charts, and fallback telemetry are self-contained with zero external CDN requests, the inspector also opens cleanly directly from local disk (`file://.../index.html`).
