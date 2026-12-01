# DSpark Block-8 Speculative Expert-Batching, Zipf Cache & Async NVMe Prefetch Simulator

Byte-exact simulator and live unbuffered NVMe micro-benchmark modeling local NVMe-streamed inference for 1.1T Amazon Ergo (`staccs/Ergo-Qwencoin` MXFP4 `583.56 GiB` & `staccs/Ergo-mxfp8-Qwencoin` MXFP8 `1,087.56 GiB`) paired with `staccs/Ergo-dspark-Qwencoin` (`3.24B` BF16, `block_size=8`).

## Files

- `dspark_nvme_prefetch.py` — Pure Python stdlib + NumPy simulator & real Win32 `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` (POSIX `pread` fallback) NVMe calibrator.
- `DSPARK-NVME-BENCHMARK.json` — Full machine-readable sweep across MXFP4/MXFP8, 4 Zipf/Markov routing regimes (`alpha = 0.0, 0.8, 1.0, 1.2`), 5 cache tiers (`0, 31.9, 54.7, 96.0, 192.0 GiB`), 3 eviction policies (`LRU`, `LFU`, `Belady-Oracle`), synchronous vs async Layer `L+1` prefetch, Fixed Block-8 (`k = 1, 2, 4, 6, 8`), Confidence-Gated (`B = k`), and Gen4/Gen5 SSD sensitivity.
- `DSPARK-NVME-REPORT.md` — Concise Markdown benchmark report generated directly from `DSPARK-NVME-BENCHMARK.json`.
- `test_dspark_prefetch.py` — Verification suite checking 0-byte architecture reconciliation, exact byte conservation, analytical uniform union expectation, strict cache-size and acceptance monotonicity, Belady optimality, live NVMe micro-benchmark with zero leftover temp files (`<=132 MB` peak), CLI round-trip, and strict hygiene.

## What It Models

1. **DSpark Block-8 Batch-Union Expert Deduplication:** Verifying 8 draft tokens in one target pass streams the per-layer set union `U_L` of routed experts from NVMe **once** instead of up to `8x`, cutting cold NVMe reads from `17.97` to `7.41 GB/tok` (MXFP4) and `34.88` to `14.38 GB/tok` (MXFP8) at realistic Zipf+Markov routing (`alpha=1.0, rho=0.55`, `2.43x` dedup) and up to `3.35x` at `alpha=1.2`.
2. **Global LRU Cyclic Thrashing Cliff vs Admission-Filtered LFU vs Belady-Oracle:** Demonstrates that naive global LRU across 63 MoE layers collapses to `0.0-10.2%` hits on Radeon 8060S (`31.9-54.7 GiB`) whenever a Block-8 sweep's working set `63 * E[|U_L|]` exceeds cache slots, whereas 64 KiB-metadata admission-filtered LFU eliminates the cliff (`33.9-45.0%` hits @ `alpha=1.0`, `44.3-55.6%` @ `alpha=1.2`) and provably preserves step-by-step cache inclusion (`Cache(C1) <= Cache(C2)`).
3. **Real Local Unbuffered NVMe Calibration & Layer `L+1` Async Overlap:** Measures direct unbuffered `34 MiB` (`[16, 1, 16, 1] MiB`) and `66 MiB` (`[32, 1, 32, 1] MiB`) sequential (`QD=1`) vs parallel overlapped (`QD=4/8/16`) reads on a `120 MiB` (`125.83 MB <= 132 MB` peak) scratch file deleted immediately in `finally:`, calibrating exact layer-by-layer GPU/NVMe overlap.

## Headline Results (Calibrated Local PCIe Gen4x4 NVMe: `4.83 GB/s` MXFP4 / `4.73 GB/s` MXFP8 Overlapped)

| Variant | Cache Tier (`alpha=1.0`, LFU + Async Prefetch) | Hit% (`B=8`) | `B=1` Async | `k=2` | `k=4` | `k=6` | **`k=8` tok/s** | NVMe GB/tok (`k=8`) | vs Cold Seq `B=1` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **MXFP4** | 31.9 GiB (Win-HIP) | 33.9% | 0.482 | 0.244 | 0.487 | 0.731 | **0.975** | 4.90 GB | **4.53x** |
| **MXFP4** | 54.7 GiB (Vulkan/WSL2) | 45.0% | 0.585 | 0.292 | 0.585 | 0.877 | **1.169** | 4.08 GB | **5.44x** |
| **MXFP4** | 96.0 GiB (128 GB UMA) | 56.3% | 0.752 | 0.367 | 0.734 | 1.101 | **1.468** | 3.24 GB | **6.82x** |
| **MXFP4** | 192.0 GiB (Mac/Workstation) | 71.5% | 1.196 | 0.557 | 1.115 | 1.673 | **2.230** | 2.11 GB | **10.37x** |
| **MXFP8** | 31.9 GiB (Win-HIP) | 22.3% | 0.203 | 0.105 | 0.211 | 0.316 | **0.422** | 11.17 GB | **3.65x** |
| **MXFP8** | 54.7 GiB (Vulkan/WSL2) | 31.5% | 0.236 | 0.119 | 0.239 | 0.358 | **0.478** | 9.84 GB | **4.14x** |
| **MXFP8** | 96.0 GiB (128 GB UMA) | 42.9% | 0.288 | 0.143 | 0.286 | 0.430 | **0.573** | 8.20 GB | **4.96x** |
| **MXFP8** | 192.0 GiB (Mac/Workstation) | 56.9% | 0.392 | 0.189 | 0.379 | 0.568 | **0.757** | 6.19 GB | **6.55x** |

At sticky routing (`alpha=1.2, rho=0.72, k=8`), MXFP4 reaches **`1.983 tok/s`** (`2.38 GB/tok`, `9.22x`) on `54.7 GiB` Vulkan/WSL2 and **`4.404 tok/s`** (`1.04 GB/tok`, `20.48x`) on a `192 GiB` workstation. See [`DSPARK-NVME-REPORT.md`](./DSPARK-NVME-REPORT.md) for full tables.

## Quick Usage

```bash
# Run full live NVMe calibration + simulation + JSON/MD emission (zero bytecode cache):
python -B dspark_nvme_prefetch.py

# Fast synthetic run (skip live disk micro-benchmark):
python -B dspark_nvme_prefetch.py --skip-nvme-bench

# Run full verification suite (conservation, monotonicity, live NVMe cleanup, hygiene):
python -B test_dspark_prefetch.py
```
