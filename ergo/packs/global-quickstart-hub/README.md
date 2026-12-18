# Qwencoin Global Quickstart Hub

One-command, zero-dependency (pure Python stdlib) cross-platform hardware advisor and starter kit for **Windows**, **Linux**, and **macOS**.

Automatically probes your host OS, CPU, RAM, free disk, and GPU(s) (using safe read-only probes with graceful fallbacks), recommends the optimal **Qwencoin** Hugging Face model(s), speculative drafter pair, bit-exact QWork/1 mining backend (`ROCm` / `CUDA` / `WebGPU` / `FP32-BLAS`), exact pull/verify/serve commands, and generates a clean zero-secret `.env` targeting live mainnet seed **`157.157.221.30:21561`**.

## One-Command Quickstart

### Windows (PowerShell)
```powershell
.\quickstart.ps1
.\quickstart.ps1 --emit-env .env
.\quickstart.ps1 --simulate-profile apu-128g-2tb
```

### Linux / macOS
```bash
./quickstart.sh
./quickstart.sh --emit-env .env
./quickstart.sh --simulate-profile 8x-b200
```

### Direct Python (any OS, Python 3.9+, stdlib only)
```bash
python3 qwencoin_quickstart.py --all-profiles
python3 qwencoin_quickstart.py --catalog
python3 qwencoin_quickstart.py --simulate-profile 8x-mi325x --json
```

## Reference Hardware Profile Matrix (`--simulate-profile`)

| Profile | Simulated Hardware | Primary Model | Speculative Drafter | Mining Backend | Serving Parallelism |
|---|---|---|---|---|---|
| `laptop-16g` | 8-core CPU, 16 GB RAM, 256 GB SSD, Integrated WebGPU | `staccs/Inkling-2-Mini-QWork-IQ4` | None | `WebGPU` (`FP32-BLAS` fallback) | TP=1, PP=1 |
| `apu-128g-2tb` | AMD Ryzen AI MAX+ 395, 128 GB unified RAM, Radeon 8060S (`gfx1151`), 2 TB NVMe | `staccs/Inkling-2-Mini-QWork-Q8` (+ `Ergo-dspark-Qwencoin` companion) | None | `ROCm` (`WebGPU` fallback) | TP=1, PP=1 |
| `single-h100` | 32-core Linux, 256 GB RAM, 1x NVIDIA H100 80 GB, 2 TB NVMe | `staccs/Ergo-dspark-Qwencoin` (+ `Inkling-2-Mini-QWork-Q8` companion) | None (is DSpark drafter) | `CUDA` | TP=1, PP=1 |
| `8x-h200` | 8x NVIDIA H200 SXM 141 GB (**1,128 GB HBM3e**) | `staccs/Ergo-Qwencoin` (626 GB MXFP4) | `staccs/Ergo-dspark-Qwencoin` | `CUDA` | TP=8, PP=1 |
| `8x-b200` | 8x NVIDIA B200 SXM 180 GB (**1,440 GB HBM3e**, Blackwell MXFP8) | `staccs/Ergo-mxfp8-Qwencoin` (**1.17 TB Flagship**) | `staccs/Ergo-dspark-Qwencoin` | `CUDA` | TP=8, PP=1 |
| `16x-h100` | 2-Node 16x NVIDIA H100 80 GB (**1,280 GB HBM3**) | `staccs/Ergo-mxfp8-Qwencoin` (**1.17 TB Flagship**) | `staccs/Ergo-dspark-Qwencoin` | `CUDA` | TP=8, PP=2 |
| `8x-mi325x` | 8x AMD Instinct MI325X 256 GB (**2,048 GB HBM3e**, ROCm) | `staccs/Ergo-mxfp8-Qwencoin` (**1.17 TB Flagship**) | `staccs/Ergo-dspark-Qwencoin` | `ROCm` | TP=8, PP=1 |

Clusters with **>= 2,400 GB aggregate VRAM** (e.g., 16x B200 / 16x MI325X / 32x H100) are automatically promoted to **`staccs/Ergo-bf16-Qwencoin`** (2.22 TB BF16) + `staccs/Ergo-dspark-Qwencoin`. Headless CPU-only hosts automatically select **`FP32-BLAS`** (exact integer math up to `2^24 = 16,777,216`, safely above QWork/1's worst-case `max |dot| = 302,002`).

## Official Qwencoin Hugging Face Model Catalog (6 Models)

| Model | Precision | Footprint | Role |
|---|---|---|---|
| [`staccs/Inkling-2-Mini-QWork-IQ4`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-IQ4) | IQ4_NL + INT16 QWork/1 | ~18.3 GB full stack (528.5 MB `qwork.bin`) | Edge / laptop local thinking model & signed macOS MLX / Windows WebGPU stack |
| [`staccs/Inkling-2-Mini-QWork-Q8`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-Q8) | Q8_0 + INT16 QWork/1 | ~28.5 GB full stack (528.5 MB `qwork.bin`) | High-precision 64–128 GB workstation / APU model + ROCm 7.2 GPU miner |
| [`staccs/Ergo-dspark-Qwencoin`](https://huggingface.co/staccs/Ergo-dspark-Qwencoin) | BF16 (3.24B DSpark) + F32/I32/I16 Circuits | 6.48 GB + 529.6 MB circuits shard | Speculative draft pair for 1.1T Ergo targets + single-GPU circuit verifier |
| [`staccs/Ergo-Qwencoin`](https://huggingface.co/staccs/Ergo-Qwencoin) | MXFP4 + F32/I32/I16 Circuits | 626 GB + 529.6 MB circuits shard | Compact 1.1T MoE (55B active, 1M ctx) for 8x H200 & high-concurrency serving |
| [`staccs/Ergo-mxfp8-Qwencoin`](https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin) | **MXFP8** + F32/I32/I16 Circuits | **1.17 TB** + 529.6 MB circuits shard | **Flagship** 1.1T MoE for 8x B200, 16x H100, and 8x MI325X |
| [`staccs/Ergo-bf16-Qwencoin`](https://huggingface.co/staccs/Ergo-bf16-Qwencoin) | BF16 + F32/I32/I16 Circuits | 2.22 TB + 529.6 MB circuits shard | Full-precision 1.1T MoE for multi-node clusters (>= 2.4 TB VRAM) |

### Canonical Provenance Constants
- **Live Mainnet Seed:** `157.157.221.30:21561`
- **Weight-Resident Circuits Shard:** `model-qwencoin-circuits.safetensors` (`529.6 MB` / `529,619,912` bytes, `252` tensors: `164 sha256.*` + `72 qwork.v1.*` + `16 qwencoin.aichat_fyi.*`)
  - SHA-256: `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`
- **Canonical `qwork.bin` Table:** `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`

## Safety Defaults (`--emit-env`)
- **Zero secrets:** No tokens, passwords, or private keys are ever generated or embedded.
- **Mining & wallet OFF by default:** `QWENCOIN_MINING_ENABLED=0`, `QWENCOIN_ENABLE_WALLET=0`, `QWENCOIN_DRY_RUN=1`.
- **Non-destructive:** Refuses to overwrite an existing `.env` unless `--force` is explicitly passed.

## Running Self-Tests
```bash
python3 test_quickstart.py
```
