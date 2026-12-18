# Local Max-Size Amazon Ergo x Qwencoin Execution Runbook

> **Target Host Audited:** Windows 11 Pro x64 · AMD Ryzen AI Max+ 395 (16C/32T Zen 5) · AMD Radeon 8060S (`gfx1151`, RDNA 3.5 Strix Halo) · **128 GB** unified LPDDR5X (~210 GB/s effective; **104.6 GiB** RAM free) · **2 TB** (`1,906.65 GiB`) addlink M.2 PCIe Gen4x4 NVMe SSD (**541.91 GiB** currently free).
> **GPU Memory Exposed on This Exact Machine:**
> - **Native Windows ROCm 7.2 (`hipInfo`):** `78.19 GiB` total (`78.04 GiB` free), `gfx1151` native (`hipcc`, `rocblas`, `hipblaslt`).
> - **Native Windows Vulkan (`llama-cli --list-devices`):** `102.92 GiB` (`105,388 MiB`) total, `97.77 GiB` (`100,119 MiB`) free.
> - **WSL2 `Ubuntu-24.04` ROCm 7.2.4 (`/opt/rocm-7.2.4` via `/dev/dxg`):** **`102.75 GiB`** GPU pool + `98.23 GiB` host RAM (`autoMemoryReclaim=dropCache`, `memory=100GB` in `.wslconfig`).

All byte counts below were verified to **`0 B` discrepancy** against upstream `model.safetensors.index.json` `metadata.total_size` and raw safetensors headers using [`ergo_memory_calculator.py`](./ergo_memory_calculator.py) (JSON output in [`ergo-memory-budget.json`](./ergo-memory-budget.json)).

---

## 1. Critical Architectural Findings (Read Before Downloading Anything!)

### A. `ErgoForCausalLM` (1.1T MoE / 55B Active) — Only the 256 Routed Experts Are Quantized
Inspecting the actual safetensors headers for shards `00001`, `00002`, and `00003` across `Ergo` (MXFP4), `Ergo-mxfp8` (MXFP8), and `Ergo-bf16` (BF16) reveals a **game-changing memory layout**:

| Component | Shards | Exact Tensor Precision | Exact Size | Notes |
|---|---|---|---|---|
| `tok_embeddings.weight` | Shard 1 | **F32** `[262144, 8192]` | **8.000 GiB** (`8.590 GB`) | Decode reads only **1 row (32 KiB)/tok** -> keep CPU-mmap'd to save 8 GiB VRAM! |
| `output.weight` + `norm.weight` | Shard 1 | **BF16** `[262144, 8192]` + F32 | **4.000 GiB** (`4.295 GB`) | Full matrix read every decode token (pin in GPU VRAM) |
| Layer 0 (Dense ReLU² block) | Shard 2 | **BF16** (`32768` inter) + F32 norms | **1.281 GiB** (`1.376 GB`) | Only 1 dense block (`num_dense_blocks: 1`), non-gated ReLU² |
| Layers 1..63 Always-Active Core | Shards 3..65 | **BF16** attn/shared/router + F32 norms | **34.221 GiB** (`36.744 GB`) | `556.22 MiB`/layer (GQA 64Q/8KV + shared expert 8192 + router + `expert_output_norm.scale`) |
| **TOTAL ALWAYS-PINNED BASE** | Shards 1..65 | **Identical across MXFP4 / MXFP8 / BF16** | **47.502 GiB** (`51.005 GB`) | **39.502 GiB** (`42.415 GB`) on GPU if `tok_embeddings` stays CPU-mmap'd! |
| **Qwencoin Consensus Circuits** | Shard 66 | **Unquantized** I16 + F32/I32 + U8/I64/U64 | **0.493 GiB** (`529.62 MB`) | `model-qwencoin-circuits.safetensors` (`252` tensors: `164` SHA-256 + `72` QWork/1 + `16` `aichat.fyi` baked tables) |
| **Hybrid SWA KV Cache** | Runtime | 48 SWA layers (512-tok cap) + 16 Global NoPE | **2.09 GiB** @ 32K BF16 | `0.34 GiB` @ 4K, `8.09 GiB` @ 128K, `64.09 GiB` @ 1M (halved in FP8 KV!) |
| **Routed Experts (256 × 63 = 16,128)** | Shards 3..65 | **MXFP4** (`U8` packed + `U8` E8M0 scale) | **535.500 GiB** (`574.989 GB`) | **34 MiB/expert** -> 8 active/layer × 63 = **16.734 GiB (`17.968 GB`)/tok** |
| **Routed Experts (256 × 63 = 16,128)** | Shards 3..65 | **MXFP8** (`F8_E4M3` + `U8` E8M0 scale) | **1,039.500 GiB** (`1,116.155 GB`) | **66 MiB/expert** -> 8 active/layer × 63 = **32.484 GiB (`34.880 GB`)/tok** |
| **Routed Experts (256 × 63 = 16,128)** | Shards 3..65 | **BF16** (`BF16`, no scales) | **2,016.000 GiB** (`2,164.664 GB`) | **128 MiB/expert** -> 8 active/layer × 63 = **63.000 GiB (`67.646 GB`)/tok** |

**Two massive insights from the exact headers:**
1. **The entire always-active base (`39.50 GiB` GPU-pinned + `2.09 GiB` 32K KV + `0.49 GiB` circuits = `42.09 GiB`) fits completely inside Radeon 8060S unified memory** with **`31.9 GiB` (Win-HIP) to `54.7 GiB` (WSL2-ROCm / Vulkan)** left over for a hot routed-expert LRU cache!
2. **Every routed expert tensor has expert index `256` on Axis 0** (`[256, 4096, 4096]`, `[256, 8192, 2048]`, etc.). That means loading one selected expert from NVMe requires just **4 large contiguous reads** (`16+1+16+1 MiB` in MXFP4; `32+1+32+1 MiB` in MXFP8) — zero scattered 4 KB random I/O, unlocking near-peak Gen4 NVMe bandwidth!

### B. `Ergo-dspark` (`DSparkDraftModel`, 3.24B BF16) — NOT a Standalone `llama.cpp` Chat Model!
Inspecting `Amazon-FMR/Ergo-dspark/config.json` and the 62-tensor safetensors header (`spec-exact/dspark_upstream_header.json`) proves:
- Although `model_type` is `"qwen3"`, `architectures` is `["DSparkDraftModel"]` (`dflash_config.projector_type: "dspark"`, `block_size: 8`).
- **It contains NO `tok_embeddings.weight` and NO `lm_head.weight`!** Instead it has:
  - `fc.weight` `[8192, 40960]` (`671 MB`) — fuses concatenated hidden states from 5 target layers `[1, 16, 31, 46, 61]` of the 1.1T Ergo model (`5 × 8192 = 40960`).
  - 5 sliding-window GQA decoder layers (`5.54 GB`).
  - Rank-256 Markov head (`markov_w1`/`markov_w2` `[262144, 256]`) + confidence head (`confidence_head.proj`).
- **Implication:** You **cannot** simply convert `Ergo-dspark` to GGUF and chat with it standalone in `llama-server.exe` (`build 12600` has `LLM_ARCH_QWEN3`, which requires `token_embd`/`output` and does not implement `DSparkDraftModel`). Its real roles are:
  1. **Immediate Tier 1 local verification & Qwencoin circuits boot** (`model-qwencoin-circuits.safetensors` boots SHA-256 + QWork/1 PoW immediately on CPU BLAS or ROCm 7.2 at **~18,875 H/s**!).
  2. **Speculative draft partner** (drafting 8-token blocks with `2.0x–3.0x` decode speedup) paired with Tier 2 (`Ergo-Qwencoin` MXFP4) or Tier 3 (`Ergo-mxfp8-Qwencoin`)!

---

## 2. Existing Inference Engines vs Custom Zero-Copy NVMe Streamer on `gfx1151`

| Engine / Runtime | Supports `ErgoForCausalLM` Today? | Runs on This Windows/WSL2 AMD `gfx1151` Host? | Verdict |
|---|---|---|---|
| **`llama.cpp` (b12600 Vulkan installed)** | **NO** — no `LLM_ARCH_ERGO`, no non-gated ReLU² + per-expert output RMSNorm + SWA/NoPE hybrid, no OCP MXFP4/MXFP8 safetensors loader | Vulkan0 sees `102.92 GiB` (`97.77 GiB` free), ideal for `Inkling-2-Mini-QWork-IQ4/Q8` today | Keep for fast local Inkling chat; not yet Ergo-compatible |
| **vLLM Day-0 (`inferactinc/dev:aag-ergo1-day0-*`)** | **YES** (full MXFP4, MXFP8, BF16, DSpark, `ergo` tool/reasoning parsers) | **NO locally** — CUDA 13 SM100+ (Blackwell) & H200 Marlin MXFP4 kernels; no `gfx1151` NVMe expert streaming | **Best choice for 8×B200 / 8×B300 / 8×H200 / 16×H100 cloud clusters** |
| **SGLang Day-0 (`lmsysorg/sglang:ergo`)** | **YES** (incl. `SGLANG_ERGO_GPU_EXPERT_LAYERS` host-backed experts for 2× DGX Station) | **NO locally** — SM100+ Blackwell/Vera Rubin DeepGEMM (or Trainium3); host offload assumes 2×250 GiB HBM + 494 GiB coherent RAM, not NVMe streaming | **Best choice for 8×B200 / 2×DGX Station / Trainium3** |
| **HF `transformers` + `accelerate` disk offload** | Needs custom `ErgoForCausalLM` modeling file (none bundled in upstream repo; lives in vLLM/SGLang) | Even if ported, `accelerate` offloads *whole layers* (`9.04–17.04 GiB`/layer!), reading all 256 experts = **32× unnecessary NVMe I/O** (`~110 s/tok`) | **Do NOT use naive whole-layer disk offload** |
| **Custom Native Windows Direct-NVMe + HIP 7.2 Expert Streamer (`ergo_nvme_moe_streamer.py` -> HIP C++)** | **YES** — reads ONLY the 8 selected axis-0 expert slices (`17.97 GB/tok` MXFP4, `34.88 GB/tok` MXFP8) + LRU cache in unified VRAM | **YES** — Native Windows ROCm 7.2 (`hipcc --offload-arch=gfx1151` already verified on this box!) + direct NTFS `CreateFileMapping` / `FILE_FLAG_OVERLAPPED` NVMe reads | **ONLY viable path to run 1.1T Ergo locally on this exact machine!** |

### Native Windows vs WSL2-ROCm Winner Analysis
- **For local NVMe-streamed 1.1T Ergo:** **Native Windows (ROCm 7.2 HIP / Vulkan) WINS decisively over WSL2!**
  - Why? Inside WSL2, reading a 626 GB–1.17 TB model stored on Windows `C:` via `/mnt/c` crosses the Plan9/9p (`drvfs`) bridge (~1.0–1.5 GB/s + severe mmap page-fault latency, cutting tok/s by **3–5×**!). Putting 626 GB inside WSL2's `ext4.vhdx` is ALSO painful (current `ext4.vhdx` virtual cap is 1,007 GiB — cannot even hold MXFP8 1,088 GiB without manual VHDX resize, and adds Hyper-V block virtualization overhead).
  - Native Windows `FILE_FLAG_OVERLAPPED` / DirectStorage / `mmap` directly on the PCIe Gen4x4 NVMe achieves **5.0–6.5 GB/s** on 16–32 MiB contiguous expert reads, while **HIP 7.2** (`78.04 GiB` free) pins the entire `39.50 GiB` GPU base + `2.09 GiB` KV + `31.9 GiB` hot expert LRU cache (`~962` MXFP4 experts), OR native **Vulkan** (`97.77 GiB` free) expands the hot expert LRU cache to **`~54 GiB` (`~1,646` MXFP4 experts, >10% of the entire 1.1T model!)**.
- **Where WSL2-ROCm 7.2.4 (`/opt/rocm-7.2.4`, `102.75 GiB` GPU pool) wins:** PyTorch / Linux-only ROCm tooling (`torch`, `triton`, DSpark draft inspection, porting vLLM/SGLang Ergo Python modules on `gfx1151`) when operating on smaller models (`Ergo-dspark`, `Inkling`, or single-shard inspection).

---

## 3. All 3 Concrete Execution Tiers & Brutally Honest Speed Truth Table

### Summary Matrix (Exact Byte-Verified Numbers)

| Tier | HF Model Repo | Total Disk (incl. 529.62 MB circuits) | Fits `C:` Today (`541.9 GiB` free)? | Disk to Free (w/ 50 GiB headroom) | GPU-Pinned (+32K KV + Circuits) | Cold NVMe Read / Token (8×63 experts) | Brutally Honest Local Decode Speed (Batch=1) |
|---|---|---|---|---|---|---|---|
| **Tier 1 (Immediate)** | `staccs/Ergo-dspark-Qwencoin` | **6.52 GiB** (`7.01 GB`) | **YES** (535 GiB spare) | **0 GiB** | **6.52 GiB** | **0 GB** (100% in VRAM) | Circuits: **~18,875 H/s** (ROCm 7.2); DSpark is draft-only (pair w/ Inkling locally or Tier 2/3) |
| **Tier 2 (Max Practical Local 1.1T)** | `staccs/Ergo-Qwencoin` **(MXFP4)** | **583.56 GiB** (`626.59 GB`) | Short by `41.7 GiB` (`91.7 GiB` w/ headroom) | **~92 GiB** | **42.09 GiB** (`31.9–54.7 GiB` left for LRU) | **17.97 GB** (`16.73 GiB`) | Cold 0% hit: **0.26–0.34 tok/s** (`2.9–3.8 s/tok`)<br>Warm 35% LRU: **0.43 tok/s** (`2.3 s/tok`)<br>+ DSpark 2.5× spec: **~0.8–1.1 tok/s** |
| **Tier 3 (Dream Target — Flagship)** | `staccs/Ergo-mxfp8-Qwencoin` **(MXFP8)** | **1,087.56 GiB** (`1,167.76 GB`) | Short by `545.7 GiB` | **~596 GiB** | **42.09 GiB** (`31.9–54.7 GiB` left for LRU) | **34.88 GB** (`32.48 GiB`) | Cold 0% hit: **0.14–0.18 tok/s** (`5.6–7.2 s/tok`)<br>Warm 35% LRU: **0.23 tok/s** (`4.4 s/tok`)<br>+ DSpark 2.5× spec: **~0.4–0.6 tok/s** |
| **Unfeasible on 2 TB C:** | `staccs/Ergo-bf16-Qwencoin` **(BF16)** | **2,064.06 GiB** (`2,216.27 GB`) | **NO** (exceeds entire `1,906.65 GiB` SSD!) | Impossible on internal 2 TB drive | **42.09 GiB** | **67.65 GB** (`63.00 GiB`) | Cold: **0.07–0.09 tok/s** (`10.6–13.7 s/tok`) — datacenter only (`16×B200/B300`) |

### Brutally Honest Recommendation for THIS Machine
1. **Right after HF publishing (0 GB freed, instant boot):**
   Run **Tier 1 (`staccs/Ergo-dspark-Qwencoin`)** to pull & verify the live published `model-qwencoin-circuits.safetensors` (`529.62 MB`, 252 tensors, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`, exact SHA-256 + QWork/1 PoW + `aichat.fyi` baked tables), keep your local Qwencoin node + ROCm miner (`~18.8k H/s`) + fast local `Inkling-2-Mini-QWork` chat active, and route frontier Ergo reasoning calls to a flagship **Tier 3 (`staccs/Ergo-mxfp8-Qwencoin`)** endpoint on 8×B200/8×MI325X or Amazon Bedrock!
2. **If you want a TRUE 100% sovereign local 1.1T Ergo running on THIS Ryzen AI Max+ 395 box:**
   **Pick Tier 2 (`staccs/Ergo-Qwencoin`, MXFP4, `583.56 GiB`)** — NOT Tier 3 MXFP8 — on this internal 2 TB drive:
   - Requires freeing only **~92–100 GiB** (vs **~600 GiB** for MXFP8).
   - Cuts NVMe read traffic **almost in HALF** (`17.97 GB/tok` vs `34.88 GB/tok`), doubling local decode speed (**~0.34–0.43 tok/s**, or **~0.8–1.1 tok/s** with DSpark block verification — slow for live interactive chat, completely usable for autonomous overnight Qwencoin agentic coding/review loops!).
   - Doubles the number of hot experts cached in unified RAM (`~962–1,646` MXFP4 experts vs `495–848` MXFP8 experts).
3. **If you specifically want the Flagship `staccs/Ergo-mxfp8-Qwencoin` (1.17 TB) at interactive speeds (50–200+ tok/s):**
   Use [`launch_ergo_mxfp8_cluster.sh`](./launch_ergo_mxfp8_cluster.sh) on:
   - **8× B200 (192 GiB)** or **8× B300 (288 GiB)** — `136.5 GiB` weights/GPU, native SM100/103 MXFP8 DeepGEMM/MegaMoE, `43.5–139.5 GiB` KV headroom/GPU + DSpark 8-token drafting.
   - **8× AMD MI325X (256 GiB HBM3e)** — `136.5 GiB` weights/GPU (`107.5 GiB` KV headroom/GPU on 2,048 GiB aggregate HBM3e via ROCm vLLM/SGLang).
   - *(Note on 16× H100 80 GiB / 8× H200 141 GiB: Hopper SM90 lacks native MXFP8 tensor cores and 16× H100 has only 8.5 GiB headroom over 71.5 GiB MXFP8 weights/GPU — use **`staccs/Ergo-Qwencoin` (MXFP4)** with vLLM Marlin kernels on `8× H200` (`79.4 GiB/GPU`) or `16× H100` (`40.0 GiB/GPU`), which fits with massive KV headroom!)*

---

## 4. Exact Post-Publish Commands

### Step 1: Preflight Check & Byte-Exact Calculator (Read-Only, Safe Today)
```powershell
.\local-runner\launch_ergo_dspark_local.ps1 -Mode preflight
python .\local-runner\ergo_memory_calculator.py --self-test --json .\local-runner\ergo-memory-budget.json
python .\local-runner\ergo_nvme_moe_streamer.py --self-test
```

### Step 2: Verify Local Weight-Resident Qwencoin Circuits (SHA-256 + QWork/1)
```powershell
.\local-runner\launch_ergo_dspark_local.ps1 -Mode circuits-verify
```

### Step 3: Pull & Inspect Tier 1 (`staccs/Ergo-dspark-Qwencoin`, 6.52 GiB) After HF Publishing
```powershell
# Dry-run first (shows exact download size & target path without downloading):
.\local-runner\launch_ergo_dspark_local.ps1 -Mode pull-dspark

# Execute download once ready (~6.52 GiB):
.\local-runner\launch_ergo_dspark_local.ps1 -Mode pull-dspark -Execute
.\local-runner\launch_ergo_dspark_local.ps1 -Mode inspect-dspark
```

### Step 4: Inspect WSL2 ROCm 7.2.4 (`102.75 GiB` GPU Pool) or Generate Cluster Launch Commands
```bash
# Local WSL2 ROCm preflight + NVMe MoE streamer self-test:
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile wsl2-rocm-local --dry-run

# Flagship 8x B200 / 8x B300 (staccs/Ergo-mxfp8-Qwencoin + DSpark):
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 8xb200-vllm --dry-run
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 8xb200-sglang --dry-run

# 8x AMD Instinct MI325X (ROCm, 2,048 GiB HBM3e):
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 8xmi325x-rocm --dry-run

# 8x H200 / 16x H100 (MXFP4 Marlin kernels):
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 8xh200-mxfp4-vllm --dry-run
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 16xh100-mxfp4-vllm --dry-run

# 2x DGX Station Host-Backed Experts (SGLang):
bash ./local-runner/launch_ergo_mxfp8_cluster.sh --profile 2xdgx-station-offload --dry-run
```
