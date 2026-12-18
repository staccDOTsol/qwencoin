# `p4i-vram-planner` — Exact Multi-Instance Consensus Farm Bin-Packer

Pure Python 3 standard-library planner and CLI for packing multiple local or cluster AI model slots into GPU memory while keeping enough reserved headroom for the operating system and enforcing `>= 2` same-model slots for Worker + Verifier consensus checks.

## In Plain English

When you run several copies of an AI model on one graphics card or a multi-GPU server, running out of memory crashes the whole machine. This tool uses exact integer memory math (measured in megabytes, never rough guesses) to calculate how many independent copies of one model—or a mix of models—fit safely alongside their working context memory, while always leaving reserved breathing room for the system and requiring at least two matching copies of every model so one copy can check another copy's work.

## Key Capabilities

- **Calibrated to Measured 9-Model Receipts:** Reads `local-uat/scoreboard/LOCAL-EFFICACY-LEADERBOARD.json` read-only when present (covering all 6 live end-to-end models plus 3 real-weight HIP/NVMe receipts on AMD Radeon 8060S) and falls back cleanly to built-in verified profiles when run standalone.
- **Exact Working-Context Memory Budgeting:** Computes exact context memory per model architecture—standard grouped-query attention (`Qwen3-4B`, `Qwen3-Coder-30B`), looped sliding-window attention (`Inkling-2-Mini`: 8 full layers + 40 fixed-window layers), and hybrid recurrent + attention layers (`Qwen3.5-9B`, `Qwen3.6-35B`)—across `fp16`, `bf16`, `fp8`, `q8_0`, and `q4_0` precision modes and parallel slot counts.
- **Hard Consensus Quorum Invariant (`min_same_model_slots >= 2`):** Every included model must fit at least two independent slots (Worker Peer A + Verifier Peer B, plus Tie-Breaker Peer C when `>= 3`). Layouts below quorum fail closed with exact memory deficits and node counts required.
- **Exact Per-GPU and Multi-GPU Placement:** Packs single-GPU, unified-memory, and 8-GPU servers (`Radeon 8060S Vulkan0 / Win-HIP`, `Apple M4 Max 128GB`, `RTX 4090 24GB`, `RTX 5090 32GB`, `8xB200 1440GB`, `8xMI325X 2048GB`, or custom budgets) without illegally splitting a single-GPU replica across two cards, and spreads Worker/Verifier slots onto distinct GPUs whenever possible.
- **Direct Exchange Catalog Export:** Emits zero-local-path farm catalog JSON (`--export-catalog`) with sequential ports (`8081+`) and role assignments ready for `pay4vwork_network.py`.

## Signature Consensus Layouts (Radeon 8060S Vulkan0: `102.9 GiB` total, `20.0 GiB` reserved, `82.9 GiB` usable)

| Layout | Context / KV | Used Memory | Total Headroom | Nominal Aggregate | Simultaneous BW Ceiling | Consensus Quorum |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `Inkling-2-Mini-QWork-IQ4 x4` | `16384 / fp16` | `71.97 GiB` | `30.93 GiB` | `55.60 tok/s` | `52.99 tok/s` | `4` slots (`PASS`) |
| `Qwen3-4B-Instruct (BF16) x8` | `16384 / fp16` | `78.67 GiB` | `24.23 GiB` | `155.36 tok/s` | `25.47 tok/s` | `8` slots (`PASS`) |
| `Inkling-IQ4 x2 + Qwen3.5-9B x2` | `16K/24K / fp16` | `67.42 GiB` | `35.48 GiB` | `49.38 tok/s` | `21.99 tok/s` | `2 + 2` slots (`PASS`) |
| `Inkling-Q8 x3` | `16384 / fp16` | `82.45 GiB` | `20.45 GiB` | `28.98 tok/s` | `28.98 tok/s` | `3` slots (`PASS`) |
| `Inkling-IQ4 x2 + Qwen3.5-9B x2 + Qwen3-4B x2` | `8192 / q8_0` | `81.59 GiB` | `21.31 GiB` | `88.22 tok/s` | `21.87 tok/s` | `2 + 2 + 2` (`PASS`) |
| `Qwen3.6-35B-A3B (BF16)` | `24576 / fp16` | `64.28 GiB` (1 slot) | — | — | — | `NO_QUORUM` (`2` nodes) |

## Cross-Hardware Consensus Summary (Default Contexts, `min_slots = 2`)

| Hardware Preset | Usable / Total | `Inkling-IQ4` | `Qwen3-4B` | `Qwen3.5-9B` | `Qwen3.6-35B` | `Ergo 1.1T MXFP4` | `Ergo 1.1T MXFP8` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `radeon-8060s-vulkan` | `82.9 / 102.9 GiB` | `4` | `8` | `5` | `1` (no quorum) | `0` | `0` |
| `radeon-8060s-win-hip` | `70.2 / 78.2 GiB` | `3` | `7` | `4` | `1` (no quorum) | `0` | `0` |
| `m4-max-128gb` | `104.0 / 128.0 GiB` | `5` | `10` | `6` | `1` (no quorum) | `0` | `0` |
| `rtx-4090-24gb` | `22.5 / 24.0 GiB` | `1` (no quorum) | `2` | `1` (no quorum) | `0` | `0` | `0` |
| `rtx-5090-32gb` | `30.0 / 32.0 GiB` | `1` (no quorum) | `3` | `1` (no quorum) | `0` | `0` | `0` |
| `8x-b200-1440gb` | `1376 / 1440 GiB` | `72` | `136` | `80` | `16` (`2/GPU`) | `2` (`tp=4`) | `1` (`tp=8`, 2 nodes) |
| `8x-mi325x-2048gb` | `1984 / 2048 GiB` | `104` | `200` | `120` | `24` (`3/GPU`) | `2` (`tp=4`) | `1` (`tp=8`, 2 nodes) |

## Usage

```bash
# List loaded 9-model receipts and exact context memory rates
python -B vram_farm_planner.py --list-models

# Plan max feasible Inkling-2-Mini-QWork-IQ4 consensus farm on Radeon 8060S
python -B vram_farm_planner.py --plan-model inkling-iq4

# Plan explicit mixed dual-model consensus farm and export catalog JSON
python -B vram_farm_planner.py --plan-mix inkling-iq4:2,qwen35-9b:2 --export-catalog

# Search optimal 3-model diversity layout with quantized context memory
python -B vram_farm_planner.py --optimize --objective diversity --ctx-size 8192 --kv-dtype q8_0

# Full 7-target cross-hardware matrix (Radeon 8060S, M4 Max, RTX 4090/5090, 8xB200, 8xMI325X)
python -B vram_farm_planner.py --matrix

# Run unit and integration test suite
python -B test_vram_farm_planner.py
```

## Verification Scope & Beta Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software on a small-scale beta network — not financial or investment advice, and no promise of price, liquidity, or return.
>
> - **Measured vs. Estimated Boundary:** Per-slot memory and decode speeds for the 9 built-in models are measured locally on AMD Radeon 8060S (`LOCAL-EFFICACY-LEADERBOARD.json`). Throughput figures for Apple M4 Max, RTX 4090/5090, 8xB200, and 8xMI325X are conservative memory-bandwidth estimates, explicitly tagged in JSON output (`throughput_basis`), and single-GPU simultaneous decode is reported separately from staggered nominal sums.
> - **Explicit Non-Claims:** Running multiple local replicas validates memory packing and local re-execution logic only; a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.
