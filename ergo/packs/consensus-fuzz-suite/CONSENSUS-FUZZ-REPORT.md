# Consensus Fuzz & Single-Bit-Flip Sensitivity Report (`Ergo-Qwencoin`)

## 1. Executive Summary & Integrity Receipt

- **Verdict**: **`PASS`**
- **Generated (UTC)**: `2026-12-01T20:03:32.964634+00:00`
- **Shard**: `model-qwencoin-circuits.safetensors` (`529,619,912` bytes)
- **Shard SHA-256 (Pre-Run)**: `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`
- **Shard SHA-256 (Post-Run)**: `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` (**on-disk immutability verified**: `True`)
- **Circuit Tensors**: `164` `sha256.*` + `72` `qwork.v1.*` + `16` `qwencoin.aichat_fyi.*` (`252` total)
- **Zero-`hashlib` Execution Audit**: `qwencoin_ergo_runtime.py` = `PASS`, `qwork_precision_engine.py` = `PASS` (AST-verified)
- **Deterministic Fuzz Seed**: `20261201` | **Total Wall Time**: `75.15 s`

---

## 2. Suite 1 — Exhaustive SHA-256 Length Sweep (0..120 B) & Edge Patterns

| Sub-Suite | Vectors Tested | Mismatches vs `hashlib.sha256` | Rejection / Match Rate | Elapsed (ms) |
|---|---:|---:|---:|---:|
| Exhaustive byte lengths `0..120` (all 121 lengths) | `121` | **`0`** | **100.00% match** | `2818.95` |
| Edge patterns (`0x00`, `0xFF`, `0x55`/`0xAA`, `0x80`, UTF-8, 80B headers) | `54` | **`0`** | **100.00% match** | `1625.29` |
| Bitcoin mainnet Genesis double-SHA256 (`000000000019d668...`) | `1` | **`0`** | **100.00% match** | included |
| Out-of-range lengths (`121, 122, 128, 256`) | `4` | `n/a` | **`4/4` (100.00% rejected)** | `0.03` |

### Edge-Pattern Category Breakdown

| Category | Tested | Mismatches |
|---|---:|---:|
| `all_0x00` | `8` | **`0`** |
| `all_0xff` | `8` | **`0`** |
| `alternating_0x55` | `6` | **`0`** |
| `alternating_0xaa` | `6` | **`0`** |
| `alternating_0x55aa` | `7` | **`0`** |
| `padding_delimiter_0x80` | `6` | **`0`** |
| `utf8_multibyte` | `6` | **`0`** |
| `block_headers_80b` | `7` | **`0`** |

---

## 3. Suite 2 — Precision Differential Curve on QWork/1 (3 Golden + 32 Random = 35 Headers)

Simulated low-precision formats (`TF32`, `FP16`, `BF16`) use uniform `K=16` tile accumulation with IEEE-754 round-to-nearest-even.

| Format | Mantissa Bits | Exact Int Ceiling | Golden Failed | Random Failed | Consensus Failure Rate | Layer-0 Max Dot Err (g/u/d) | Layer-0 Out Flips | Mean 1st Div Layer | Mean Final QWork Flips (/1024) | Mean PoW Hamming (/256) | Batch Time (ms) |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|
| **INT64** | `63` | `2^63 - 1` | `0/3` | `0/32` | **`0.00%`** (`0/35`) | `0/0/0` | `0` | none | `0.0` | `0.0` | `6382.2` |
| **INT32** | `31` | `2^31 - 1` | `0/3` | `0/32` | **`0.00%`** (`0/35`) | `0/0/0` | `0` | none | `0.0` | `0.0` | `5357.4` |
| **FP64** | `52` | `2^53` | `0/3` | `0/32` | **`0.00%`** (`0/35`) | `0/0/0` | `0` | none | `0.0` | `0.0` | `677.5` |
| **FP32** | `23` | `16,777,216` | `0/3` | `0/32` | **`0.00%`** (`0/35`) | `0/0/0` | `0` | none | `0.0` | `0.0` | `371.7` |
| **TF32** | `10` | `2,048` | `3/3` | `32/32` | **`100.00%`** (`35/35`) | `21/17/255` | `44` | `4.43` | `487.5` | `126.9` | `6262.9` |
| **FP16** | `10` | `2,048` | `3/3` | `32/32` | **`100.00%`** (`35/35`) | `21/17/255` | `44` | `4.43` | `487.5` | `126.9` | `6610.2` |
| **BF16** | `7` | `256` | `3/3` | `32/32` | **`100.00%`** (`35/35`) | `241/107/2193` | `1309` | `0.00` | `508.3` | `129.2` | `4902.5` |

### Accumulation vs Static-Weight Physics & FP16 Worst-Row Overflow Witness

- **Static Weight Representability**: `0` / `264,241,152` weights change when cast to `BF16`, `TF32`, or `FP16` (because canonical `qwork.bin` INT16 weights are scaled BF16 values in `[-2096, 1808]`).
- **Why `TF32` / `FP16` / `BF16` Still Fail 100% of Consensus Headers**: Partial dot-product sums regularly exceed `256` (`BF16` exact integer ceiling) and `2,048` (`TF32`/`FP16` exact integer ceiling), causing rounding drift across QWork's exact `> 0` sign boundary (`~52` exact `dot == 0` activations per pass), which avalanches across 24 gated-MLP layers into ~500/1,024 random flipped bits. *(Note: hardware NVIDIA TensorCore `TF32-in / FP32-acc` only avoids error on `qwork.bin` because the accumulator is 23-bit-mantissa IEEE-754 `FP32` and `qwork.bin` weights happen to be BF16-sourced; any <= 10-bit mantissa accumulator breaks consensus immediately.)*
- **Worst-Case L1 Row Overflow (`qwork.v1.blk.2.down.weight[0]`)**: Exact aligned dot product = **`302,002`** (`55.55x` below `FP32` ceiling `16,777,216`). Under `FP32`: exact `302002` (`err = 0`); under `TF32`: `301824` (`err = 178`); under `FP16` (max finite `65,504`): **`inf` (overflowed to infinity)**; under `BF16`: `305152` (`err = 3150`).

---

## 4. Suite 3 — Single-Weight Bit-Flip Sensitivity Proof (In-Memory Only)

### 4.1 SHA-256 Sparse Predicate Stages (`pad`, `schedule`, `round`, `feed`) — 1 IEEE-754 Bit Flipped

| Stage | Tensor & Index | Bit Flipped | Original -> Perturbed (Hex) | Probes Broken | Mean Hamming (/256) | Detected |
|---|---|---:|---|---:|---:|---|
| `pad` | `sha256.pad.layer0.bias[2]` | `b31` | `-2.5 -> +2.5` (`0xc0200000 -> 0x40200000`) | `5/5` | `125.4` | **YES** |
| `pad` | `sha256.pad.layer0.coeff[52417]` | `b31` | `+1.0 -> -1.0` (`0x3f800000 -> 0xbf800000`) | `1/5` | `134.0` | **YES** |
| `schedule` | `sha256.schedule.layer0.bias[0]` | `b31` | `-0.5 -> +0.5` (`0xbf000000 -> 0x3f000000`) | `5/5` | `127.4` | **YES** |
| `schedule` | `sha256.schedule.layer0.coeff[0]` | `b31` | `+1.0 -> -1.0` (`0x3f800000 -> 0xbf800000`) | `5/5` | `126.2` | **YES** |
| `round` | `sha256.round.layer0.bias[0]` | `b31` | `-0.5 -> +0.5` (`0xbf000000 -> 0x3f000000`) | `5/5` | `132.2` | **YES** |
| `round` | `sha256.round.layer0.coeff[0]` | `b31` | `-1.0 -> +1.0` (`0xbf800000 -> 0x3f800000`) | `5/5` | `125.6` | **YES** |
| `feed` | `sha256.feed.layer0.bias[60]` | `b31` | `-0.5 -> +0.5` (`0xbf000000 -> 0x3f000000`) | `5/5` | `76.8` | **YES** |
| `feed` | `sha256.feed.layer0.coeff[4]` | `b31` | `-1.0 -> +1.0` (`0xbf800000 -> 0x3f800000`) | `5/5` | `75.8` | **YES** |

### 4.2 QWork/1 Layers (`0`, `11`, `23`) — Single-Bit MSB Flip (`^= 0x8000`, 1 Bit in 4.23 Billion Weight Bits)

| Layer | Tensor & Coord | Original -> Perturbed INT16 (Hex) | Headers Broken (3 Golden + 13 Rand) | Mean QWork Flips on Broken (/1024) | Mean PoW Hamming on Broken (/256) | Detected |
|---:|---|---|---:|---:|---:|---|
| `L0` | `qwork.v1.blk.0.gate.weight[0,0]` | `29 -> -32739` (`0x001d -> 0x801d`) | `8/16` | `507.9` | `131.6` | **YES** |
| `L0` | `qwork.v1.blk.0.up.weight[0,0]` | `-2 -> 32766` (`0xfffe -> 0x7ffe`) | `6/16` | `513.8` | `131.2` | **YES** |
| `L0` | `qwork.v1.blk.0.down.weight[0,0]` | `12 -> -32756` (`0x000c -> 0x800c`) | `3/16` | `515.0` | `121.0` | **YES** |
| `L11` | `qwork.v1.blk.11.gate.weight[0,0]` | `-82 -> 32686` (`0xffae -> 0x7fae`) | `14/16` | `503.9` | `122.2` | **YES** |
| `L11` | `qwork.v1.blk.11.up.weight[0,0]` | `-56 -> 32712` (`0xffc8 -> 0x7fc8`) | `10/16` | `507.8` | `125.6` | **YES** |
| `L11` | `qwork.v1.blk.11.down.weight[0,0]` | `572 -> -32196` (`0x023c -> 0x823c`) | `7/16` | `508.1` | `132.6` | **YES** |
| `L23` | `qwork.v1.blk.23.gate.weight[0,0]` | `-124 -> 32644` (`0xff84 -> 0x7f84`) | `7/16` | `5.6` | `121.4` | **YES** |
| `L23` | `qwork.v1.blk.23.up.weight[0,0]` | `-14 -> 32754` (`0xfff2 -> 0x7ff2`) | `6/16` | `7.0` | `126.3` | **YES** |
| `L23` | `qwork.v1.blk.23.down.weight[0,0]` | `-78 -> 32690` (`0xffb2 -> 0x7fb2`) | `10/16` | `1.0` | `125.9` | **YES** |

### 4.3 QWork/1 Layers (`0`, `11`, `23`) — Minimal `+-1` LSB Flip (`^= 0x0001`, 1 Integer ULP at Exact `dot == 0` Genesis Boundary)

| Layer | Tensor & Coord | Original -> Perturbed INT16 (`Delta`) | Dot Transition | Genesis QWork Flips (/1024) | Genesis PoW Hamming (/256) | Detected |
|---:|---|---|---|---:|---:|---|
| `L0` | `qwork.v1.blk.0.down.weight[628,0]` | `23 -> 22` (`-1`) | `0 -> +1` | `501` | `119` | **YES** |
| `L11` | `qwork.v1.blk.11.gate.weight[835,2]` | `45 -> 44` (`-1`) | `0 -> +1` | `492` | `140` | **YES** |
| `L23` | `qwork.v1.blk.23.down.weight[427,0]` | `-26 -> -25` (`+1`) | `0 -> +1` | `1` | `132` | **YES** |

---

## 5. Exact Timings Summary

- **Suite 1 (SHA-256 Exhaustive 0..120 B + Edge Patterns + Rejection)**: `4444.27 ms`
- **Suite 2 (QWork/1 7-Format Precision Curve x 35 Headers + Overflow Witness)**: `41996.98 ms`
- **Suite 3 (Single-Bit Tamper Sensitivity across 4 SHA-256 Stages + 3 QWork Layers)**: `27840.10 ms`
- **Total End-to-End Runtime**: `75151.00 ms` (`75.15 s`)
