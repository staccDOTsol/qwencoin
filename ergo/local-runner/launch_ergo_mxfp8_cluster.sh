#!/usr/bin/env bash
# Unified launcher for Flagship Amazon Ergo x Qwencoin across datacenter GPU clusters
# (8x B200/B300, 8x AMD MI325X, 8x H200 / 16x H100 MXFP4, 2x DGX Station host-backed)
# AND local WSL2-ROCm (gfx1151) preflight + zero-copy NVMe MoE streamer prototype.
#
# Defaults to --dry-run (prints exact validated commands without touching GPUs or downloading models).
# Zero hardcoded local user paths or secrets.

set -euo pipefail

PROFILE="8xb200-vllm"
MODE="dry-run"
PORT="${ERGO_PORT:-8000}"
MAX_MODEL_LEN="${ERGO_MAX_MODEL_LEN:-131072}"
ENABLE_DSPARK="${ERGO_ENABLE_DSPARK:-1}"
HF_CACHE_DIR="${HF_HOME:-${HOME}/.cache/huggingface}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ERGO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REPO_MXFP8="${ERGO_MXFP8_REPO:-staccs/Ergo-mxfp8-Qwencoin}"
REPO_MXFP4="${ERGO_MXFP4_REPO:-staccs/Ergo-Qwencoin}"
REPO_DSPARK="${ERGO_DSPARK_REPO:-staccs/Ergo-dspark-Qwencoin}"

VLLM_ERGO_IMAGE="${VLLM_ERGO_IMAGE:-inferactinc/dev:aag-ergo1-day0-x86_64-cu13-7fd7b0f}"
SGLANG_ERGO_IMAGE="${SGLANG_ERGO_IMAGE:-lmsysorg/sglang:ergo}"
ROCM_VLLM_IMAGE="${ROCM_VLLM_IMAGE:-rocm/vllm-dev:nightly}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Profiles (--profile):
  8xb200-vllm           Flagship MXFP8 (${REPO_MXFP8}, TP8/EP8, 136.5 GiB/GPU) on 8x B200/B300 via vLLM
  8xb200-sglang         Flagship MXFP8 (${REPO_MXFP8}, TP8/EP8, shared-attn-tp) on 8x B200/B300 via SGLang
  8xmi325x-rocm         Flagship MXFP8 (${REPO_MXFP8}, TP8/EP8, 2048 GiB HBM3e) on 8x AMD Instinct MI325X
  8xh200-mxfp4-vllm     MXFP4 (${REPO_MXFP4}, DP2xTP4/EP8 Marlin) on 8x H200 (141 GiB/GPU)
  16xh100-mxfp4-vllm    MXFP4 (${REPO_MXFP4}, DP2xTP8/EP16 Marlin) on 2x8 H100 (80 GiB/GPU, ~40 GiB/GPU)
  2xdgx-station-offload MXFP4 (${REPO_MXFP4}, TP2/EP2, SGLANG_ERGO_GPU_EXPERT_LAYERS=38) on 2x DGX Station
  wsl2-rocm-local       Local WSL2 Ubuntu-24.04 ROCm (gfx1151) preflight + NVMe MoE streamer self-test

Options:
  --profile <name>      Select target profile (default: ${PROFILE})
  --port <port>         API server port (default: ${PORT})
  --max-model-len <n>   Context window cap (default: ${MAX_MODEL_LEN}; up to 1048576)
  --no-dspark           Disable DSpark speculative decoding overlay
  --dry-run             Print exact launch commands without executing (default)
  --execute             Execute the selected profile command
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)       PROFILE="$2"; shift 2 ;;
    --port)          PORT="$2"; shift 2 ;;
    --max-model-len) MAX_MODEL_LEN="$2"; shift 2 ;;
    --no-dspark)     ENABLE_DSPARK="0"; shift ;;
    --dry-run)       MODE="dry-run"; shift ;;
    --execute)       MODE="execute"; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

run_or_print() {
  if [[ "${MODE}" == "dry-run" ]]; then
    echo "# [DRY-RUN] Profile: ${PROFILE}"
    printf '%s\n' "$@"
  else
    echo "# [EXECUTE] Profile: ${PROFILE}"
    eval "$1"
  fi
}

DSPARK_VLLM_FLAGS=""
if [[ "${ENABLE_DSPARK}" == "1" ]]; then
  DSPARK_VLLM_FLAGS="  --speculative-config '{\"method\":\"dspark\",\"model\":\"${REPO_DSPARK}\",\"num_speculative_tokens\":8,\"attention_backend\":\"FLASH_ATTN\",\"draft_sample_method\":\"probabilistic\",\"rejection_sample_method\":\"block\"}' \\
  --draft-kv-pool \\"
fi

DSPARK_SGLANG_FLAGS=""
if [[ "${ENABLE_DSPARK}" == "1" ]]; then
  DSPARK_SGLANG_FLAGS="  --speculative-algorithm DSPARK \\
  --speculative-draft-model-path ${REPO_DSPARK} \\
  --speculative-dspark-block-size 8 \\"
fi

case "${PROFILE}" in
  8xb200-vllm)
    CMD=$(cat <<EOF
# 8x NVIDIA B200 (192 GiB) or 8x B300 (288 GiB) — Flagship staccs/Ergo-mxfp8-Qwencoin (136.5 GiB/GPU)
# Note: KV cache uses FP8 on global layers (48 SWA layers stay native precision, 96 MiB total).
docker run --gpus all --privileged --ipc=host -p ${PORT}:8000 \\
  -v "${HF_CACHE_DIR}:/root/.cache/huggingface" \\
  -e VLLM_USE_RUST_FRONTEND=1 \\
  -e VLLM_ENGINE_READY_TIMEOUT_S=1800 \\
  -e VLLM_ERGO_SP_FUSED_ALL_GATHER_MIN_ROWS=2048 \\
  -e VLLM_ENABLE_GEMM_RS=1 \\
  -e PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True \\
  "${VLLM_ERGO_IMAGE}" "${REPO_MXFP8}" \\
  --max-model-len ${MAX_MODEL_LEN} \\
  --override-generation-config '{"max_new_tokens": 131072}' \\
  --enable-prefix-caching \\
  --async-scheduling \\
  --enable-expert-parallel \\
  --tensor-parallel-size 8 \\
  --data-parallel-size 1 \\
  --moe-backend deep_gemm_mega_moe \\
  --attention-backend FLASHINFER \\
  --kv-cache-dtype fp8 \\
  --kv-cache-dtype-skip-layers sliding_window \\
  --enable-auto-tool-choice \\
  --tool-call-parser ergo \\
  --tool-strict-level function \\
  --reasoning-parser ergo \\
${DSPARK_VLLM_FLAGS}
  --host 0.0.0.0 --port 8000
EOF
)
    run_or_print "${CMD}"
    ;;

  8xb200-sglang)
    CMD=$(cat <<EOF
# 8x NVIDIA B200/B300 — Flagship staccs/Ergo-mxfp8-Qwencoin via SGLang Day-0 (TP8 == EP8 required by ErgoMoE)
docker run --gpus all --privileged --ipc=host -p ${PORT}:8000 \\
  -v "${HF_CACHE_DIR}:/root/.cache/huggingface" \\
  "${SGLANG_ERGO_IMAGE}" python3 -m sglang.launch_server \\
  --model-path "${REPO_MXFP8}" \\
  --tp-size 8 --ep-size 8 \\
  --enable-shared-experts-attn-tp \\
  --moe-runner-backend deep_gemm \\
  --kv-cache-dtype fp8_e4m3 \\
  --context-length ${MAX_MODEL_LEN} \\
  --tool-call-parser ergo \\
  --reasoning-parser ergo \\
${DSPARK_SGLANG_FLAGS}
  --host 0.0.0.0 --port 8000
EOF
)
    run_or_print "${CMD}"
    ;;

  8xmi325x-rocm)
    CMD=$(cat <<EOF
# 8x AMD Instinct MI325X (256 GiB HBM3e/GPU = 2,048 GiB total) — Flagship staccs/Ergo-mxfp8-Qwencoin
# Weights: ~136.5 GiB/GPU -> ~107.5 GiB/GPU headroom for 1M-context KV cache + DSpark!
# Note: CDNA3 (MI325X) executes MXFP8 via ROCm/Triton dequant -> FP8/BF16 GEMM (native MXFP8 on MI350X CDNA4).
docker run --rm --ipc=host --network=host \\
  --device=/dev/kfd --device=/dev/dri --group-add video --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \\
  -v "${HF_CACHE_DIR}:/root/.cache/huggingface" \\
  -e VLLM_USE_TRITON_FLASH_ATTN=1 \\
  -e HSA_NO_SCRATCH_RECLAIM=1 \\
  "${ROCM_VLLM_IMAGE}" vllm serve "${REPO_MXFP8}" \\
  --max-model-len ${MAX_MODEL_LEN} \\
  --tensor-parallel-size 8 \\
  --enable-expert-parallel \\
  --enable-prefix-caching \\
  --enable-auto-tool-choice \\
  --tool-call-parser ergo \\
  --reasoning-parser ergo \\
  --host 0.0.0.0 --port ${PORT}
EOF
)
    run_or_print "${CMD}"
    ;;

  8xh200-mxfp4-vllm)
    CMD=$(cat <<EOF
# 8x NVIDIA H200 SXM (141 GiB/GPU) — staccs/Ergo-Qwencoin MXFP4 (DP2 x TP4, EP8, Marlin MXFP4 kernels)
# Weights: ~79.4 GiB/GPU -> ~49.6 GiB/GPU KV headroom. (Hopper SM90 uses Marlin MXFP4; MXFP8 needs SM100+.)
docker run --gpus all --privileged --ipc=host -p ${PORT}:8000 \\
  -v "${HF_CACHE_DIR}:/root/.cache/huggingface" \\
  -e VLLM_USE_RUST_FRONTEND=1 \\
  "${VLLM_ERGO_IMAGE}" "${REPO_MXFP4}" \\
  --max-model-len ${MAX_MODEL_LEN} \\
  --override-generation-config '{"max_new_tokens": 131072}' \\
  --enable-prefix-caching \\
  --async-scheduling \\
  --enable-expert-parallel \\
  --tensor-parallel-size 4 \\
  --data-parallel-size 2 \\
  --enable-auto-tool-choice \\
  --tool-call-parser ergo \\
  --tool-strict-level function \\
  --reasoning-parser ergo \\
${DSPARK_VLLM_FLAGS}
  --host 0.0.0.0 --port 8000
EOF
)
    run_or_print "${CMD}"
    ;;

  16xh100-mxfp4-vllm)
    CMD=$(cat <<EOF
# 16x NVIDIA H100 SXM (2 nodes x 8x 80 GiB = 1,280 GiB HBM) — staccs/Ergo-Qwencoin MXFP4
# Weights: ~40.0 GiB/GPU -> ~28.0 GiB/GPU KV headroom. Run on head node (set NODE_RANK=1 on worker node).
# (Note: Flagship MXFP8 on 16x H100 uses ~71.5 GiB/GPU leaving <9 GiB; use MXFP4 on H100 or 8x B200 for MXFP8.)
MASTER_ADDR="\${MASTER_ADDR:-10.0.0.1}"
NODE_RANK="\${NODE_RANK:-0}"
docker run --gpus all --privileged --ipc=host --network=host \\
  -v "${HF_CACHE_DIR}:/root/.cache/huggingface" \\
  -e VLLM_USE_RUST_FRONTEND=1 \\
  "${VLLM_ERGO_IMAGE}" "${REPO_MXFP4}" \\
  --max-model-len ${MAX_MODEL_LEN} \\
  --tensor-parallel-size 8 \\
  --data-parallel-size 2 \\
  --data-parallel-size-local 1 \\
  --data-parallel-start-rank "\${NODE_RANK}" \\
  --data-parallel-address "\${MASTER_ADDR}" \\
  --data-parallel-rpc-port 13345 \\
  --enable-expert-parallel \\
  --enable-prefix-caching \\
  --enable-auto-tool-choice \\
  --tool-call-parser ergo \\
  --reasoning-parser ergo \\
  --host 0.0.0.0 --port ${PORT}
EOF
)
    run_or_print "${CMD}"
    ;;

  2xdgx-station-offload)
    CMD=$(cat <<EOF
# 2x NVIDIA DGX Station (250 GiB GB300 HBM + 494 GiB coherent host RAM per node over 400G RDMA)
# SGLang host-backed routed experts: pins 38 of 63 MoE layers in HBM, reads remaining 25 in-place from host RAM.
SGLANG_ERGO_GPU_EXPERT_LAYERS=38 \\
python3 -m sglang.launch_server \\
  --model-path "${REPO_MXFP4}" \\
  --tp-size 2 --ep-size 2 \\
  --enable-shared-experts-attn-tp \\
  --moe-runner-backend deep_gemm \\
  --mem-fraction-static 0.846 \\
  --disable-prefill-cuda-graph \\
  --context-length 32768 \\
  --tool-call-parser ergo \\
  --reasoning-parser ergo \\
  --host 0.0.0.0 --port ${PORT}
EOF
)
    run_or_print "${CMD}"
    ;;

  wsl2-rocm-local)
    CMD=$(cat <<EOF
# Local WSL2 Ubuntu-24.04 ROCm 7.2.4 (gfx1151, ~102.75 GiB GPU pool) preflight & NVMe MoE prototype self-test
# Reminder: For 626 GB MXFP4 NVMe streaming, native Windows NTFS mmap beats WSL2 /mnt/c 9p I/O by 3-5x!
/opt/rocm/bin/rocminfo | grep -E "Name:|Marketing Name:|Size:" | head -n 20 || true
python3 "${SCRIPT_DIR}/ergo_memory_calculator.py" --ergo-root "${ERGO_ROOT}" --self-test
python3 "${SCRIPT_DIR}/ergo_nvme_moe_streamer.py" --self-test
EOF
)
    run_or_print "${CMD}"
    ;;

  *)
    echo "Unknown profile: ${PROFILE}" >&2
    usage
    exit 2
    ;;
esac
