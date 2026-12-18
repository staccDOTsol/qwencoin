# OCP MXFP4 / MXFP8 Codec & Consensus Fragility Research Lab

Pure-NumPy, zero-dependency implementation of the **Open Compute Project (OCP) Microscaling Formats (MX) Specification v1.0** and an empirical consensus fragility & precision-floor laboratory targeting the weight-resident Qwencoin circuits (`qwork.v1.*` and `sha256.*`) inside `model-qwencoin-circuits.safetensors`.

## Contents

- [`mxfp_codec.py`](mxfp_codec.py) — Spec-exact OCP MX v1.0 quantize/dequantize codecs (pure NumPy + stdlib, zero external ML libraries, zero `hashlib`):
  - **MXFP4 (`E2M1` + shared `E8M0` exponent, default `B=32`, `4.25 bits/wt`)** — matches `Amazon-FMR/Ergo` (`Ergo-Qwencoin`)
  - **MXFP8-E4M3 (`E4M3FN` + shared `E8M0` exponent, default `B=32`, `8.25 bits/wt`)** — matches flagship `Amazon-FMR/Ergo-mxfp8` (`Ergo-mxfp8-Qwencoin`)
  - **MXFP8-E5M2 (`E5M2` + shared `E8M0` exponent, default `B=32`, `8.25 bits/wt`)** — IEEE-style FP8 variant
  - Custom microscaling block-size sweeps (`B = 4, 8, 16, 32, 64`), scale formats (`E8M0` power-of-2 `ocp_floor` / `ceil` vs `FP16` affine scale), rounding modes (`rne` ties-to-even & `rnaz` ties-away-from-zero), bit-packed MXFP4 nibble storage, and precision-floor reference quantizers (`BF16`, `FP16`, `TF32`, per-block `INT_b`, unscaled `INT_b`, variable-mantissa `FP_E8M{1..23}`).
- [`run_fragility_experiments.py`](run_fragility_experiments.py) — Full 24-layer (`264,241,152`-weight, 8-header) QWork/1 and 16-vector SHA-256 empirical fragility & minimum precision-floor runner.
- [`MXFP-FRAGILITY-REPORT.json`](MXFP-FRAGILITY-REPORT.json) & [`MXFP-FRAGILITY-REPORT.md`](MXFP-FRAGILITY-REPORT.md) — Complete measured tables, L0→L23 sign-flip cascades, block-size sweeps, SHA-256 collapse proofs, and quantitative precision-floor proof.
- [`test_mxfp_lab.py`](test_mxfp_lab.py) — Exhaustive unit & conformance suite verifying every OCP `E2M1` (16), `E4M3` (256), `E5M2` (256), and `E8M0` (256) bit code, midpoints ± 1 ULP, representable round-trips, real circuit spot-checks, emitted report invariants, and zero local paths / secrets / `hashlib`.

## Quick Start

```bash
# Run exhaustive OCP codec, bit-table, circuit spot-check & report test suite
python -B test_mxfp_lab.py

# Re-run full 24-layer (264.2M-weight) empirical lab (regenerates JSON & MD reports)
python -B run_fragility_experiments.py

# Quick 2-layer smoke verification
python -B run_fragility_experiments.py --fast --out-dir /tmp/mxfp-smoke
```

## Codec Usage Example

```python
import numpy as np
import mxfp_codec as mc

w = np.random.default_rng(0).normal(0, 50, size=(64, 128)).astype(np.float32)

# Flagship Amazon Ergo-mxfp8 (E4M3 + E8M0, B=32 -> 8.25 bits/weight)
q8 = mc.quantize_mxfp8_e4m3(w, block_size=32, scale_fmt="e8m0")
w8 = mc.dequantize_mxfp8_e4m3(q8)

# Native Amazon Ergo MXFP4 (E2M1 + E8M0, B=32 -> 4.25 bits/weight, nibble-packed)
q4 = mc.quantize_mxfp4(w, block_size=32, scale_fmt="e8m0")
w4 = mc.dequantize_mxfp4(q4)

print(mc.compute_quantization_metrics(w, w8)["snr_db"])
print(mc.compute_quantization_metrics(w, w4)["snr_db"])
```

## Proven Consensus Precision Floor

See [`MXFP-FRAGILITY-REPORT.md`](MXFP-FRAGILITY-REPORT.md) for all full 24-layer empirical measurements:

- **QWork/1 Weight Storage Floor**: Unscaled signed **`INT13` → hardware `INT16`** (`[-2,096, +1,808]`). Signed `INT12` clips a single weight (`qwork.v1.blk.23.gate.weight[1608, 531] = -2096 → -2048`), constructively breaking real Genesis PoW headers (`nonce=304`, `nonce=389`). All OCP MXFP4/MXFP8 formats (`B=4..64`, `E8M0` or `FP16` affine) diverge on `100%` of headers.
- **QWork/1 Accumulation Floor**: Worst-case row L1 bound is **`302,002`**, requiring `>= 19` bits of significand — proven **`0.00%` divergence** in standard **IEEE-754 `FP32`** (`2^24 = 16,777,216`, `55.55×` headroom) and canonical **`INT32`** (`2^31 - 1`, `7,110×` headroom), while `BF16` (`256`), `FP16` (`2,048`), and `TF32` (`2,048`) all diverge on `100%` of headers.
- **SHA-256 Circuit Floor**: Under `MXFP4-E2M1` (`E8M0`), all `3,075 / 14,172` (`21.70%`) `-2.5` biases hit the exact unrepresentable E2M1 midpoint `-5.0` at every block size `B >= 1` (`100%` digest collapse under `RNAZ`, zero-margin `0.5 → 0.0` collapse under `RNE`), while quantizing the 97 `I32` CSR topology tensors (`127,358` indices up to `60,981`) corrupts `>95%` in MXFP4/MXFP8 and `76.13%` in BF16.
- **Takeaway**: Pairing untouched native `MXFP8` / `MXFP4` Ergo base shards with the unquantized sibling `model-qwencoin-circuits.safetensors` shard is both mathematically mandatory and bit-exact.
