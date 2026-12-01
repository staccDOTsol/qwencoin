# OCP MXFP4 / MXFP8 Codec & Qwencoin Consensus Fragility Report

## 1. Executive Summary

This empirical study evaluates spec-exact **OCP Microscaling Formats (MX v1.0)**—**MXFP4 (`E2M1` + `E8M0`, B=32)** matching `Amazon-FMR/Ergo`, **MXFP8 (`E4M3` + `E8M0`, B=32)** matching flagship `Amazon-FMR/Ergo-mxfp8`, and **MXFP8 (`E5M2` + `E8M0`, B=32)**—directly against the unified `252`-tensor consensus shard `model-qwencoin-circuits.safetensors` (`529,619,912` bytes; `72` `qwork.v1.*` `I16` matrices totaling `264,241,152` weights and `164` `sha256.*` sparse predicate-step tensors).

**Key Empirical Findings:**
1. **QWork/1 Total Consensus Collapse in Every MXFP Format**: Even flagship `Ergo-mxfp8` (**MXFP8-E4M3**, SNR `30.30 dB`, `40.92%` of `264.2M` weights altered) flips **`92/1,024`** Genesis signs at Layer 0, avalanching through 24 binary gated-MLP layers to **`511/1,024`** flipped output bits and **`127.6/256`** mean PoW Hamming distance (`8/8` headers diverged = `100.0%`). Native `Ergo` **MXFP4-E2M1** (`18.69 dB`, `88.74%` altered) flips **`167/1,024` -> `493/1,024`** bits (`124.2/256` Hamming).
2. **Block-Size Reduction (`B=64 -> B=4`) & FP16 Affine Scales Cannot Rescue Consensus**: Even at `B=4` with `FP16` affine scales (SNR up to `>35 dB`), **100% (`8/8`) of headers still diverge** to ~50% random bit flips (`~128/256` PoW Hamming distance). Moreover, under OCP `E8M0 ocp_floor` on `E4M3`, shrinking `B` from `64 -> 4` slightly *degrades* SNR due to more block-maxima hitting the `(1.75, 2.0)*2^k` clip band!
3. **SHA-256 MXFP4 Bias Tie-Breaking Cliff & CSR Topology Destruction**: Under `MXFP4-E2M1` (`E8M0`), every `-2.5` bias (`3,075/14,172 = 21.70%`) lands on the exact E2M1 midpoint tie `-5.0` (unrepresentable at ANY block size `B >= 1`!). Under `RNAZ` (`-2.5 -> -3.0`), **`16/16` (100%) SHA-256 vectors collapse** (`~128/256` Hamming); under `RNE` (`-2.5 -> -2.0`), the intact `0.5` step safety margin collapses to **`0.000`** (zero margin), collapsing `16/16` (100%) on `>= 0.0` or `+1e-6` FMA drift. Meanwhile, quantizing SHA-256's `97` `I32` CSR topology tensors (`127,358` indices up to `60,981`) corrupts `>95%` under MXFP4/MXFP8 and `76.13%` under BF16.
4. **Proven Minimum Precision Floor (`0.00%` Divergence)**: Across all `264,241,152` weights, **even clipping ONE single weight** (`qwork.v1.blk.23.gate.weight[1608, 531] = -2096 -> -2048` under signed `INT12`, `0.00000038%` altered, SNR `83.70 dB`) breaks consensus constructively on real Genesis headers (`nonce=304` and `nonce=389`, `~0.49%` of mined headers). And with exact `INT16` weights, `BF16`, `FP16`, and `TF32` accumulation all diverge (`100%`). Consensus reaches **provable `0.00%` divergence** ONLY at **exact `INT16` storage (`INT13` minimum unscaled integer, or `BF16` 8-bit significand for weights alone) + exact `IEEE-754 FP32` (`2^24 = 16,777,216 >> 302,002`) or `INT32` accumulation**.

## 2. Why QWork/1 Is Hyper-Fragile: Near-Zero Dot-Product Margin Census

Across `8` real 80-byte headers (`1,572,864` total activations, `196,608` per pass):

| Boundary Band | Total Count (8 Headers) | Mean per Pass | Implication |
|---|---:|---:|---|
| Exact `dot == 0` | `453` | `56.62` | Strict `> 0` (`0 -> -1`) boundary; any `+ε` flips sign |
| `|dot| <= 1` | `1,356` | `169.5` | Flipped by `±1` weight or accumulation error |
| `|dot| <= 5` | `4,940` | `617.5` | Flipped by tiny quantization noise |
| `|dot| <= 10` | `9,313` | `1164.12` | Immediately shattered by MXFP8 (`RMSE ~ 1.5`) |
| `|dot| <= 50` | `44,580` | `5572.5` | Vulnerable even to single-weight `INT12` `-48` clip |
| Max observed `|dot|` | `24,022` | — | Exceeds `BF16` (`256`) and `FP16`/`TF32` (`2,048`) exact int ceilings |
| Worst-case row L1 bound | `302,002` | — | `55.55x` below `FP32` (`16,777,216`), `7,110x` below `INT32` |

## 3. QWork/1 Full 24-Layer Fragility Under OCP MXFP4 & MXFP8

### 3.1 Core Format Comparison (`264,241,152` Weights, 8 Headers)

| Format | Bits/Wt | Altered Weights (%) | L0 Altered (%) | SNR (dB) | RMSE | Max Err | L0 Flips (Gen) | L23 Flips (Gen) | PoW Hamming (Gen / Mean) | Divergence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| INT16 Exact (baseline) | 16.00 | 0.00% | 0.00% | ∞ (lossless) | 0.000 | 0.0 | 0/1024 | 0/1024 | 0 / 0.0 | 0/8 (0%) |
| MXFP8-E4M3 (Ergo-mxfp8, B=32, E8M0) | 8.25 | 40.92% | 40.75% | 30.30 dB | 1.380 | 136.0 | 92/1024 | 511/1024 | 133 / 127.6 | 8/8 (100%) |
| MXFP8-E5M2 (OCP, B=32, E8M0) | 8.25 | 61.09% | 61.28% | 25.23 dB | 2.474 | 136.0 | 129/1024 | 545/1024 | 130 / 123.6 | 8/8 (100%) |
| MXFP4-E2M1 (Ergo, B=32, E8M0) | 4.25 | 88.74% | 88.87% | 18.69 dB | 5.253 | 392.0 | 167/1024 | 493/1024 | 132 / 124.2 | 8/8 (100%) |

### 3.2 Per-Layer Sign-Flip Avalanche Cascade (`L0 -> L23`, Genesis Header, out of `1,024` bits)

| Layer | `INT16` Exact | `MXFP8-E4M3` (Ergo-mxfp8) | `MXFP8-E5M2` (OCP) | `MXFP4-E2M1` (Ergo) |
|---:|---:|---:|---:|---:|
| L00 | 0 | 92 (9.0%) | 129 (12.6%) | 167 (16.3%) |
| L01 | 0 | 396 (38.7%) | 433 (42.3%) | 425 (41.5%) |
| L02 | 0 | 489 (47.8%) | 504 (49.2%) | 522 (51.0%) |
| L03 | 0 | 491 (47.9%) | 496 (48.4%) | 515 (50.3%) |
| L04 | 0 | 487 (47.6%) | 493 (48.1%) | 508 (49.6%) |
| L05 | 0 | 526 (51.4%) | 522 (51.0%) | 506 (49.4%) |
| L06 | 0 | 471 (46.0%) | 523 (51.1%) | 486 (47.5%) |
| L07 | 0 | 489 (47.8%) | 504 (49.2%) | 511 (49.9%) |
| L08 | 0 | 513 (50.1%) | 514 (50.2%) | 463 (45.2%) |
| L09 | 0 | 485 (47.4%) | 538 (52.5%) | 513 (50.1%) |
| L10 | 0 | 535 (52.2%) | 488 (47.7%) | 534 (52.1%) |
| L11 | 0 | 474 (46.3%) | 532 (52.0%) | 505 (49.3%) |
| L12 | 0 | 498 (48.6%) | 466 (45.5%) | 543 (53.0%) |
| L13 | 0 | 520 (50.8%) | 499 (48.7%) | 496 (48.4%) |
| L14 | 0 | 514 (50.2%) | 534 (52.1%) | 529 (51.7%) |
| L15 | 0 | 493 (48.1%) | 508 (49.6%) | 498 (48.6%) |
| L16 | 0 | 513 (50.1%) | 536 (52.3%) | 500 (48.8%) |
| L17 | 0 | 513 (50.1%) | 532 (52.0%) | 519 (50.7%) |
| L18 | 0 | 527 (51.5%) | 478 (46.7%) | 503 (49.1%) |
| L19 | 0 | 519 (50.7%) | 499 (48.7%) | 514 (50.2%) |
| L20 | 0 | 527 (51.5%) | 517 (50.5%) | 535 (52.2%) |
| L21 | 0 | 536 (52.3%) | 482 (47.1%) | 491 (47.9%) |
| L22 | 0 | 496 (48.4%) | 527 (51.5%) | 514 (50.2%) |
| L23 | 0 | 511 (49.9%) | 545 (53.2%) | 493 (48.1%) |

### 3.3 Scale Format & Mode Ablation (`B=32`: OCP `E8M0 ocp_floor` vs `E8M0 ceil` vs `FP16` Affine)

| Format & Scale Mode | Bits/Wt | Altered (%) | SNR (dB) | RMSE | L0 Flips (Gen) | L23 Flips (Mean) | PoW Hamming (Mean) | Divergence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| MXFP8-E4M3 (B=32, E8M0 ocp_floor) | 8.25 | 40.92% | 30.30 dB | 1.380 | 92/1024 | 505.0/1024 | 127.6/256 | 8/8 (100%) |
| MXFP8-E4M3 (B=32, E8M0 ceil) | 8.25 | 40.84% | 31.12 dB | 1.255 | 91/1024 | 499.9/1024 | 125.6/256 | 8/8 (100%) |
| MXFP8-E4M3 (B=32, FP16 affine) | 8.50 | 95.41% | 32.46 dB | 1.077 | 104/1024 | 497.6/1024 | 126.2/256 | 8/8 (100%) |
| MXFP8-E5M2 (B=32, E8M0 ocp_floor) | 8.25 | 61.09% | 25.23 dB | 2.474 | 129/1024 | 514.4/1024 | 123.6/256 | 8/8 (100%) |
| MXFP8-E5M2 (B=32, FP16 affine) | 8.50 | 96.01% | 26.46 dB | 2.149 | 146/1024 | 508.2/1024 | 129.8/256 | 8/8 (100%) |
| MXFP4-E2M1 (B=32, E8M0 ocp_floor) | 4.25 | 88.74% | 18.69 dB | 5.253 | 167/1024 | 494.8/1024 | 124.2/256 | 8/8 (100%) |
| MXFP4-E2M1 (B=32, E8M0 ceil) | 4.25 | 90.26% | 18.49 dB | 5.374 | 191/1024 | 497.1/1024 | 132.8/256 | 8/8 (100%) |
| MXFP4-E2M1 (B=32, FP16 affine) | 4.50 | 95.81% | 19.90 dB | 4.569 | 169/1024 | 509.0/1024 | 129.2/256 | 8/8 (100%) |

## 4. Microscaling Block-Size Sweep (`B = 4, 8, 16, 32, 64`)

| Element Format | Scale | Block `B` | Bits/Wt | Altered (%) | SNR (dB) | L0 Flips (Gen) | L23 Flips (Mean) | PoW Hamming (Mean) | Divergence |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| E2M1 | E8M0 | 4 | 6.00 | 84.30% | 18.25 dB | 186/1024 | 508.0/1024 | 121.4/256 | 8/8 (100%) |
| E2M1 | E8M0 | 8 | 5.00 | 86.38% | 18.46 dB | 187/1024 | 508.5/1024 | 128.0/256 | 8/8 (100%) |
| E2M1 | E8M0 | 16 | 4.50 | 87.74% | 18.62 dB | 180/1024 | 492.0/1024 | 127.4/256 | 8/8 (100%) |
| E2M1 | E8M0 | 32 | 4.25 | 88.74% | 18.69 dB | 167/1024 | 494.8/1024 | 124.2/256 | 8/8 (100%) |
| E2M1 | E8M0 | 64 | 4.12 | 89.42% | 18.67 dB | 181/1024 | 498.8/1024 | 130.4/256 | 8/8 (100%) |
| E2M1 | FP16 | 4 | 8.00 | 87.86% | 23.36 dB | 164/1024 | 501.0/1024 | 129.2/256 | 8/8 (100%) |
| E2M1 | FP16 | 8 | 6.00 | 92.25% | 21.61 dB | 149/1024 | 511.8/1024 | 125.1/256 | 8/8 (100%) |
| E2M1 | FP16 | 16 | 5.00 | 94.56% | 20.56 dB | 167/1024 | 504.4/1024 | 128.9/256 | 8/8 (100%) |
| E2M1 | FP16 | 32 | 4.50 | 95.81% | 19.90 dB | 169/1024 | 509.0/1024 | 129.2/256 | 8/8 (100%) |
| E2M1 | FP16 | 64 | 4.25 | 96.52% | 19.47 dB | 162/1024 | 501.1/1024 | 128.9/256 | 8/8 (100%) |
| E4M3 | E8M0 | 4 | 10.00 | 41.82% | 28.93 dB | 98/1024 | 494.6/1024 | 129.1/256 | 8/8 (100%) |
| E4M3 | E8M0 | 8 | 9.00 | 41.27% | 29.42 dB | 111/1024 | 501.8/1024 | 125.1/256 | 8/8 (100%) |
| E4M3 | E8M0 | 16 | 8.50 | 41.03% | 29.90 dB | 97/1024 | 503.5/1024 | 126.8/256 | 8/8 (100%) |
| E4M3 | E8M0 | 32 | 8.25 | 40.92% | 30.30 dB | 92/1024 | 505.0/1024 | 127.6/256 | 8/8 (100%) |
| E4M3 | E8M0 | 64 | 8.12 | 40.87% | 30.56 dB | 106/1024 | 503.2/1024 | 127.5/256 | 8/8 (100%) |
| E4M3 | FP16 | 4 | 12.00 | 91.66% | 35.93 dB | 79/1024 | 500.4/1024 | 124.2/256 | 8/8 (100%) |
| E4M3 | FP16 | 8 | 10.00 | 93.55% | 34.16 dB | 84/1024 | 497.8/1024 | 125.5/256 | 8/8 (100%) |
| E4M3 | FP16 | 16 | 9.00 | 94.67% | 33.10 dB | 87/1024 | 504.4/1024 | 129.0/256 | 8/8 (100%) |
| E4M3 | FP16 | 32 | 8.50 | 95.41% | 32.46 dB | 104/1024 | 497.6/1024 | 126.2/256 | 8/8 (100%) |
| E4M3 | FP16 | 64 | 8.25 | 95.80% | 32.07 dB | 81/1024 | 495.9/1024 | 124.5/256 | 8/8 (100%) |
| E5M2 | E8M0 | 4 | 10.00 | 61.09% | 24.88 dB | 123/1024 | 502.8/1024 | 129.1/256 | 8/8 (100%) |
| E5M2 | E8M0 | 8 | 9.00 | 61.09% | 25.02 dB | 138/1024 | 505.4/1024 | 126.0/256 | 8/8 (100%) |
| E5M2 | E8M0 | 16 | 8.50 | 61.09% | 25.14 dB | 131/1024 | 500.4/1024 | 124.5/256 | 8/8 (100%) |
| E5M2 | E8M0 | 32 | 8.25 | 61.09% | 25.23 dB | 129/1024 | 514.4/1024 | 123.6/256 | 8/8 (100%) |
| E5M2 | E8M0 | 64 | 8.12 | 61.09% | 25.29 dB | 128/1024 | 498.4/1024 | 127.1/256 | 8/8 (100%) |

## 5. SHA-256 Sparse Circuit Collapse Under MXFP4 & MXFP8

### 5.1 Predicate `coeff` (`97,925`) & `bias` (`14,172`) Quantization (`16` Canonical Vectors)

| Experiment | Coeff Alt (%) | Bias Alt (%) | Bias Max Err | Combined SNR | Min Step Margin | Zero-Margin Hits | Vectors Passed | Mean Hamming |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Intact FP32 (baseline) | 0.00% | 0.00% | 0.0000 | ∞ (lossless) | 0.5000 | 0 | 16/16 | 0.0/256 |
| MXFP4-E2M1 (B=32, E8M0 ocp_floor, RNE, step > 0) | 0.00% | 21.70% | 0.5000 | 22.42 dB | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| MXFP4-E2M1 (B=32, E8M0 ocp_floor, RNE, step >= 0) | 0.00% | 21.70% | 0.5000 | 22.42 dB | 0.0000 | 221,246 | 0/16 | 128.1/256 |
| MXFP4-E2M1 (B=32, E8M0 ocp_floor, RNE, +1e-6 FMA drift) | 0.00% | 21.70% | 0.5000 | 22.42 dB | 0.0000 | 0 | 0/16 | 128.1/256 |
| MXFP4-E2M1 (B=32, E8M0 ocp_floor, RNAZ, step > 0) | 0.00% | 21.70% | 0.5000 | 22.42 dB | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| MXFP4-E2M1 (B=32, E8M0 ceil, RNAZ, step > 0) | 0.00% | 21.70% | 0.5000 | 22.42 dB | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| MXFP4-E2M1 (B=32, FP16 affine, RNE, step > 0) | 100.00% | 97.32% | 0.1670 | 28.10 dB | 0.3325 | 0 | 16/16 | 0.0/256 |
| MXFP8-E4M3 (B=32, E8M0 ocp_floor, RNE, step > 0) | 0.00% | 0.00% | 0.0000 | ∞ (lossless) | 0.5000 | 0 | 16/16 | 0.0/256 |
| MXFP8-E4M3 (B=32, FP16 affine, RNE, step > 0) | 100.00% | 100.00% | 0.0713 | 35.91 dB | 0.4290 | 0 | 16/16 | 0.0/256 |
| MXFP8-E5M2 (B=32, E8M0 ocp_floor, RNE, step > 0) | 0.00% | 0.00% | 0.0000 | ∞ (lossless) | 0.5000 | 0 | 16/16 | 0.0/256 |

### 5.2 SHA-256 `MXFP4-E2M1` Block-Size Sweep (`B = 4..64`)

| Block `B` | Scale | Rounding | Bias Alt (%) | Min Margin | Zero-Margin Hits | Passed | Mean Hamming |
|---:|---|---|---:|---:|---:|---:|---:|
| 4 | e8m0 | rne | 21.70% | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| 4 | e8m0 | rnaz | 21.70% | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| 4 | fp16 | rne | 77.11% | 0.3325 | 0 | 16/16 | 0.0/256 |
| 8 | e8m0 | rne | 21.70% | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| 8 | e8m0 | rnaz | 21.70% | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| 8 | fp16 | rne | 97.15% | 0.3325 | 0 | 16/16 | 0.0/256 |
| 16 | e8m0 | rne | 21.70% | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| 16 | e8m0 | rnaz | 21.70% | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| 16 | fp16 | rne | 97.43% | 0.3325 | 0 | 16/16 | 0.0/256 |
| 32 | e8m0 | rne | 21.70% | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| 32 | e8m0 | rnaz | 21.70% | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| 32 | fp16 | rne | 97.32% | 0.3325 | 0 | 16/16 | 0.0/256 |
| 64 | e8m0 | rne | 21.70% | 0.0000 | 511,342 | 16/16 | 0.0/256 |
| 64 | e8m0 | rnaz | 21.70% | 0.0000 | 65,904 | 0/16 | 129.2/256 |
| 64 | fp16 | rne | 95.51% | 0.3325 | 0 | 16/16 | 0.0/256 |

### 5.3 SHA-256 `I32` CSR Topology Corruption (`97` Tensors, `127,358` Elements; `rowptr <= 60,981`, `index/dest/read <= 3,337`)

| Format | Exact Int Ceiling | Corrupted Indices | Corrupted (%) | Max Index Error | Topology Intact? |
|---|---:|---:|---:|---:|---|
| MXFP4-E2M1 (B=32, E8M0) | `4` | `126,187` | 99.08% | `11,829` | **NO** |
| MXFP8-E5M2 (B=32, E8M0) | `8` | `125,367` | 98.44% | `4,084` | **NO** |
| MXFP8-E4M3 (B=32, E8M0) | `16` | `124,324` | 97.62% | `3,637` | **NO** |
| BF16 | `256` | `96,962` | 76.13% | `128` | **NO** |
| FP16 | `2,048` | `8,187` | 6.43% | `16` | **NO** |
| INT16 (signed) | `32,767` | `746` | 0.59% | `28,214` | **NO** |
| FP32 (exact IEEE-754) | `16,777,216` | `0` | 0.00% | `0` | **YES** |
| INT32 (canonical) | `2,147,483,647` | `0` | 0.00% | `0` | **YES** |

## 6. Quantitative Minimum Precision-Floor Proof for QWork/1 (`0.00%` Divergence)

### 6.1 Weight Storage Precision Ladder (with Exact `FP64`/`INT32` Accumulation)

| Storage Format | Bits/Wt | Altered Weights | Altered (%) | SNR (dB) | L0 Flips (Gen) | L23 Flips (Mean) | PoW Hamming (Mean) | Divergence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| FP_E8M1 (1-bit mantissa) | 10.00 | `200,538,365` | 75.892178% | 19.64 dB | 179/1024 | 499.0/1024 | 128.4/256 | 8/8 (100.0%) |
| FP_E8M2 (2-bit mantissa) | 11.00 | `161,415,629` | 61.086484% | 25.40 dB | 126/1024 | 501.5/1024 | 132.9/256 | 8/8 (100.0%) |
| FP_E8M3 (3-bit mantissa) | 12.00 | `107,908,448` | 40.837109% | 31.12 dB | 91/1024 | 499.9/1024 | 125.6/256 | 8/8 (100.0%) |
| FP_E8M4 (4-bit mantissa) | 13.00 | `49,443,069` | 18.711343% | 37.13 dB | 83/1024 | 510.9/1024 | 124.4/256 | 8/8 (100.0%) |
| FP_E8M5 (5-bit mantissa) | 14.00 | `10,532,395` | 3.985903% | 45.77 dB | 42/1024 | 499.0/1024 | 130.2/256 | 8/8 (100.0%) |
| FP_E8M6 (6-bit mantissa) | 15.00 | `2,017,041` | 0.763333% | 53.78 dB | 18/1024 | 499.8/1024 | 127.0/256 | 8/8 (100.0%) |
| FP_E8M7 (BF16 storage) | 16.00 | `0` | 0.000000% | ∞ (lossless) | 0/1024 | 0.0/1024 | 0.0/256 | 0/8 (0.0%) |
| FP16 storage (10-bit mantissa) | 16.00 | `0` | 0.000000% | ∞ (lossless) | 0/1024 | 0.0/1024 | 0.0/256 | 0/8 (0.0%) |
| INT4 symmetric per-block (B=32, FP16 scale) | 4.50 | `257,177,154` | 97.326685% | 20.01 dB | 167/1024 | 501.8/1024 | 127.8/256 | 8/8 (100.0%) |
| INT8 symmetric per-block (B=32, FP16 scale) | 8.50 | `260,632,258` | 98.634242% | 45.20 dB | 52/1024 | 500.8/1024 | 130.2/256 | 8/8 (100.0%) |
| INT12 symmetric per-block (B=32, FP16 scale) | 12.50 | `261,279,512` | 98.879190% | 69.23 dB | 11/1024 | 490.5/1024 | 130.0/256 | 8/8 (100.0%) |
| Unscaled signed INT8 | 8.00 | `4,052,006` | 1.533450% | 16.15 dB | 86/1024 | 503.5/1024 | 129.5/256 | 8/8 (100.0%) |
| Unscaled signed INT10 | 10.00 | `4,270` | 0.001616% | 34.45 dB | 0/1024 | 499.2/1024 | 128.2/256 | 8/8 (100.0%) |
| Unscaled signed INT11 | 11.00 | `153` | 0.000058% | 46.13 dB | 0/1024 | 192.9/1024 | 111.9/256 | 7/8 (87.5%) |
| Unscaled signed INT12 (clips 1 weight: -2096) | 12.00 | `1` | 0.000000% | 83.70 dB | 0/1024 | 3.2/1024 | 34.8/256 | 2/8 (25.0%) |
| Unscaled signed INT13 (minimum unscaled int floor) | 13.00 | `0` | 0.000000% | ∞ (lossless) | 0/1024 | 0.0/1024 | 0.0/256 | 0/8 (0.0%) |
| Unscaled signed INT16 (canonical lossless hardware) | 16.00 | `0` | 0.000000% | ∞ (lossless) | 0/1024 | 0.0/1024 | 0.0/256 | 0/8 (0.0%) |

### 6.2 Matvec Accumulation Precision Ladder (with Exact `INT16` Weights)

| Accumulation Precision | Mantissa Bits | Exact Int Ceiling | `> 302,002` Safe? | L0 Max Dot Err | L0 Flips (Gen) | L23 Flips (Gen) | PoW Hamming (Mean) | Divergence |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| BF16 sequential acc | 7 | `256` | **NO** | 1017.0 | 83/1024 | 489/1024 | 127.5/256 | 8/8 (100.0%) |
| FP16 sequential acc | 10 | `2,048` | **NO** | 313.0 | 0/1024 | 496/1024 | 129.2/256 | 8/8 (100.0%) |
| TF32 sequential acc | 10 | `2,048` | **NO** | 313.0 | 0/1024 | 496/1024 | 129.2/256 | 8/8 (100.0%) |
| FP_E8M14 sequential acc | 14 | `32,768` | **NO** | 0.0 | 0/1024 | 0/1024 | 0.0/256 | 0/8 (0.0%) |
| FP_E8M18 sequential acc | 18 | `524,288` | **YES** | 0.0 | 0/1024 | 0/1024 | 0.0/256 | 0/8 (0.0%) |
| IEEE-754 FP32 acc (SGEMM) | 23 | `16,777,216` | **YES** | 0.0 | 0/1024 | 0/1024 | 0.0/256 | 0/8 (0.0%) |
| Canonical INT32 acc (qwork.c) | 31 (signed int) | `2,147,483,647` | **YES** | 0.0 | 0/1024 | 0/1024 | 0.0/256 | 0/8 (0.0%) |

### 6.3 Formal Precision-Floor Theorem

- **Weight Storage Floor**: Canonical `qwork.bin` integers span `[-2,096, +1,808]` (`1,104` distinct values derived from `rint(4096 * w_bf16)`). Any floating-point format with `< 7` explicit mantissa bits (`E2M1`, `E5M2`, `E4M3`, `E8M4..E8M6`) or any per-block `INT4`/`INT8` quantizer produces non-zero weight error and `100%` PoW divergence. Unscaled signed `INT12` (`[-2048, +2047]`) clips **1 single weight** (`qwork.v1.blk.23.gate.weight[1608, 531] = -2096 -> -2048`), breaking consensus constructively on real Genesis headers (`nonce=304` and `nonce=389`). Thus the unscaled integer floor is **`INT13` -> standard hardware `INT16`** (`0` altered weights, byte-identical `qwork.bin` round-trip).
- **Accumulation Floor**: Even with exact `INT16` weights, worst-case partial sums are bounded by the exact row L1 norm `302,002` (observed `|dot|` reaches `>20,000`). Therefore `BF16` (`2^8 = 256`), `FP16` (`2^11 = 2,048`), `TF32` (`2^11 = 2,048`), and even `14`-bit mantissa accumulators (`2^15 = 32,768`) fail either empirically or in worst-case summation order. Provable `0.00%` divergence across all `2^640` possible 80-byte headers requires exact integer ceiling `> 302,002`, i.e., `>= 19` bits of significand — satisfied by standard **IEEE-754 `FP32` (`2^24 = 16,777,216`, `55.55x` safety margin)** and canonical **`INT32` (`2^31 - 1 = 2,147,483,647`, `7,110x` safety margin)**.
- **Architectural Conclusion for Amazon Ergo**: Keeping Ergo's 1.1T MoE transformer shards untouched in native `MXFP8` (`Ergo-mxfp8`) or `MXFP4` (`Ergo`) while isolating Qwencoin's consensus circuits in the unquantized sibling shard `model-qwencoin-circuits.safetensors` (`I16` QWork + `F32`/`I32` SHA-256 + `U64`/`I32`/`U8` `aichat.fyi` tables) is both mathematically necessary and optimal.
