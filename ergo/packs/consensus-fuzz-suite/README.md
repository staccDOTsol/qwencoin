# Consensus Fuzz Suite (`Ergo-Qwencoin`)

Adversarial differential fuzzer, numeric precision curve analyzer, and single-weight bit-flip tamper-sensitivity proof suite for the unified weight-resident consensus shard `model-qwencoin-circuits.safetensors` (`252` tensors = `164` sparse `sha256.*` + `72` INT16 `qwork.v1.*` + `16` `qwencoin.aichat_fyi.*` baked tables; `529,619,912` B; SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`).

## Contents

- `qwork_precision_engine.py` — Pure weight-resident QWork/1 precision differential & in-memory single-bit perturbation engine (**zero `hashlib` imports**, AST-verified; never opens the shard for writing).
- `fuzz_qwencoin_circuits.py` — Main adversarial differential fuzzing CLI that runs all three proof suites and emits `CONSENSUS-FUZZ-REPORT.json` and `CONSENSUS-FUZZ-REPORT.md`.
- `test_consensus_fuzz.py` — Self-test suite verifying AST zero-`hashlib` isolation, release hygiene (zero hardcoded paths/secrets), full report invariants, and live `--quick` CLI execution.
- `CONSENSUS-FUZZ-REPORT.json` / `CONSENSUS-FUZZ-REPORT.md` — Exact measured fuzz counts, precision failure curve, single-bit tamper receipts, and wall-clock timings.

## What Is Proven

1. **Exhaustive SHA-256 Length Sweep (`0..120` B) + Edge Patterns + Out-of-Range Rejection**
   - Every single byte length from `0` through `120` (all `121` lengths covering 1-, 2-, and 3-block SHA-256 schedules) matches `hashlib.sha256` with **0 mismatches**.
   - Adversarial edge patterns (all `0x00`, all `0xFF`, alternating `0x55`/`0xAA`/`0x55AA`, `0x80` padding delimiters, 2/3/4-byte UTF-8 up to exact 120 B, canonical Bitcoin mainnet & Qwencoin 80-byte headers including double-SHA256) match with **0 mismatches**.
   - Out-of-range lengths (`121`, `122`, `128`, `256` B) are **100% rejected** with `ValueError("unsupported_length")`.
2. **QWork/1 Precision Differential Curve (32 Random + 3 Golden 80-Byte Headers)**
   - Proves exact bit-level consensus equivalence **`INT64 == INT32 == FP64 == FP32` (`0.00%` error)** across all 35 headers and all 3 canonical Qwencoin golden vectors (`genesis`, `receipt_a1b2c3d4`, `receipt_deadbeef`).
   - Measures exact consensus failure rate, Layer-0 dot error, first-divergence layer, bit-flip avalanche, and worst-row `FP16` `+inf` overflow (`L2.down[0]`, exact L1 norm `302,002 > 65,504`) for simulated `TF32` (10-bit mantissa), `FP16` (10-bit mantissa), and `BF16` (7-bit mantissa).
3. **Single-Weight Bit-Flip Sensitivity Proof (Strictly In-Memory)**
   - Flips a single IEEE-754 bit in every SHA-256 stage (`pad`, `schedule`, `round`, `feed`) across both `bias` and `coeff` tensors and proves immediate tamper detection.
   - Flips a single INT16 bit in QWork/1 layers `0`, `11`, and `23` in two modes:
     - **Single-bit MSB (`^= 0x8000`)**: 1 bit out of `4,227,858,432` QWork weight bits across `gate`, `up`, and `down`.
     - **Minimal `±1` LSB (`^= 0x0001`)**: 1 integer ULP at exact `dot == 0` canonical genesis boundary rows.
   - Verifies shard SHA-256 before and after the run to prove zero on-disk mutation.

## Usage

```bash
# Run full proof suite (auto-discovers shard via relative ancestor paths)
python fuzz_qwencoin_circuits.py

# Or specify shard & output directory explicitly
python fuzz_qwencoin_circuits.py --shard ../../artifacts/model-qwencoin-circuits.safetensors --out-dir .

# Fast CI smoke run (all 121 SHA-256 lengths + 7 headers + full single-bit tamper proofs)
python fuzz_qwencoin_circuits.py --quick --out-dir /tmp/fuzz-smoke

# Run self-test & hygiene suite
python test_consensus_fuzz.py
```
