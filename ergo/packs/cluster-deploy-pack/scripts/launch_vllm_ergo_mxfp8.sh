#!/usr/bin/env bash
# Production vLLM Launcher for Amazon Ergo MXFP8 x Qwencoin (`staccs/Ergo-mxfp8-Qwencoin`)
#
# Architecture & Strict-Loader Notes:
#   - Target model: staccs/Ergo-mxfp8-Qwencoin (1.17 TB / 1,087.1 GiB MXFP8, 1.1T total / 55B active MoE)
#     with 64 layers, 256 routed + 1 shared expert, 8 KV heads (GQA 64:8), 1M max context.
#   - Draft model:  staccs/Ergo-dspark-Qwencoin (6.48 GB BF16, DSparkDraftModel, block_size=8, layers 1,16,31,46,61).
#   - Strict-loader safety: model.safetensors.index.json indexes ONLY the 1,275 base weights (65 shards),
#     so stock Ergo-enabled vLLM loads zero unexpected circuit keys while ergo_qwencoin_bridge executes
#     model-qwencoin-circuits.safetensors (252 F32/I32/I16/U64/U8 tensors, zero hashlib) strictly in weights.
#
# HONEST UPSTREAM BUILD-TAG NOTICE:
#   - Amazon Ergo (`ErgoForCausalLM`, OCP MXFP8 block-[1,32], hybrid 3:1 local-512/global attention,
#     and `DSparkDraftModel` speculative decoding) requires an Ergo-enabled vLLM build.
#   - Consult https://recipes.vllm.ai/Amazon-FMR/Ergo for the exact vLLM release tag / wheel / container
#     digest matching your CUDA 12.8+ (Blackwell sm_100 / Hopper sm_90) or ROCm 6.3+ (MI325X CDNA3) stack.
#   - Hardware precision note: NVIDIA B200 (sm_100) accelerates MXFP8/MXFP4 natively in Tensor Cores;
#     NVIDIA H100/H200 (sm_90) and AMD MI325X (CDNA3) require software/Marlin/AITER dequant kernels.
#
# License: Amazon Ergo Open-Weights License (verbatim LICENSE.md + Exhibit A AUP); Qwencoin code Apache-2.0.

set -euo pipefail

PROFILE="${ERGO_PROFILE:-8x-b200}"
MODEL_ID="${ERGO_MXFP8_MODEL:-staccs/Ergo-mxfp8-Qwencoin}"
DRAFT_MODEL_ID="${ERGO_DSPARK_MODEL:-staccs/Ergo-dspark-Qwencoin}"
HOST="${ERGO_VLLM_HOST:-0.0.0.0}"
PORT="${ERGO_VLLM_PORT:-8000}"
ENABLE_DSPARK="${ENABLE_DSPARK:-1}"
MAX_MODEL_LEN="${ERGO_MAX_MODEL_LEN:-}"
GPU_MEM_UTIL="${ERGO_GPU_MEM_UTIL:-}"
CIRCUITS_SHARD_PATH="${CIRCUITS_SHARD_PATH:-}"
EXPECTED_CIRCUITS_SHA256="140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: launch_vllm_ergo_mxfp8.sh [options]

Profiles (--profile):
  8x-b200         Single-node 8x NVIDIA B200 (180GB HBM3e, TP=8, EP=on, default len=262144)
  8x-mi325x       Single-node 8x AMD MI325X  (256GB HBM3e, TP=8, EP=on, default len=1048576)
  16x-h100        2-node 16x NVIDIA H100 80GB via Ray (TP=8, PP=2, default len=131072, tight HBM)
  8x-h200-mxfp4   Single-node 8x NVIDIA H200 (141GB HBM3e) serving compact staccs/Ergo-Qwencoin (626GB MXFP4)
  16x-b200-bf16   2-node 16x NVIDIA B200 via Ray serving full staccs/Ergo-bf16-Qwencoin (2.22TB BF16)

Options:
  --profile PROFILE        Hardware profile (default: 8x-b200)
  --model REPO_OR_PATH     Override Hugging Face repo ID or local checkpoint path
  --draft REPO_OR_PATH     Override DSpark draft model repo ID or local path
  --host ADDR              Bind address (default: 0.0.0.0)
  --port PORT              HTTP port (default: 8000)
  --max-model-len INT      Override max context length (up to 1048576)
  --no-dspark              Disable DSpark speculative decoding (frees ~6.5 GB HBM)
  --circuits-shard FILE    Optional local model-qwencoin-circuits.safetensors to verify SHA-256 before launch
  --dry-run                Print resolved environment and vLLM command without executing
  -h, --help               Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)        PROFILE="$2"; shift 2 ;;
    --model)          MODEL_ID="$2"; shift 2 ;;
    --draft)          DRAFT_MODEL_ID="$2"; shift 2 ;;
    --host)           HOST="$2"; shift 2 ;;
    --port)           PORT="$2"; shift 2 ;;
    --max-model-len)  MAX_MODEL_LEN="$2"; shift 2 ;;
    --no-dspark)      ENABLE_DSPARK=0; shift ;;
    --circuits-shard) CIRCUITS_SHARD_PATH="$2"; shift 2 ;;
    --dry-run)        DRY_RUN=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

TP_SIZE=8
PP_SIZE=1
DISTRIBUTED_BACKEND=""
EXTRA_ARGS=()

case "$PROFILE" in
  8x-b200)
    TP_SIZE=8
    PP_SIZE=1
    MAX_MODEL_LEN="${MAX_MODEL_LEN:-262144}"
    GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.90}"
    export CUDA_DEVICE_MAX_CONNECTIONS="${CUDA_DEVICE_MAX_CONNECTIONS:-1}"
    ;;
  8x-mi325x)
    TP_SIZE=8
    PP_SIZE=1
    MAX_MODEL_LEN="${MAX_MODEL_LEN:-1048576}"
    GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.88}"
    export ROCR_VISIBLE_DEVICES="${ROCR_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export HIP_VISIBLE_DEVICES="${HIP_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export NCCL_MIN_NCHANNELS="${NCCL_MIN_NCHANNELS:-16}"
    ;;
  16x-h100)
    # 16x H100 80GB = 1,192 GiB usable HBM vs 1,093.1 GiB weights -> ~99 GiB KV headroom.
    # Start a 2-node Ray cluster first (head on port 6379, worker joined over InfiniBand/RoCE).
    TP_SIZE=8
    PP_SIZE=2
    DISTRIBUTED_BACKEND="ray"
    MAX_MODEL_LEN="${MAX_MODEL_LEN:-131072}"
    GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.92}"
    export NCCL_IB_DISABLE="${NCCL_IB_DISABLE:-0}"
    ;;
  8x-h200-mxfp4)
    if [[ "$MODEL_ID" == "staccs/Ergo-mxfp8-Qwencoin" ]]; then
      MODEL_ID="staccs/Ergo-Qwencoin"
    fi
    TP_SIZE=8
    PP_SIZE=1
    MAX_MODEL_LEN="${MAX_MODEL_LEN:-524288}"
    GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.90}"
    ;;
  16x-b200-bf16)
    if [[ "$MODEL_ID" == "staccs/Ergo-mxfp8-Qwencoin" ]]; then
      MODEL_ID="staccs/Ergo-bf16-Qwencoin"
    fi
    TP_SIZE=8
    PP_SIZE=2
    DISTRIBUTED_BACKEND="ray"
    MAX_MODEL_LEN="${MAX_MODEL_LEN:-524288}"
    GPU_MEM_UTIL="${GPU_MEM_UTIL:-0.90}"
    EXTRA_ARGS+=(--dtype bfloat16)
    ;;
  *)
    echo "ERROR: unsupported profile '$PROFILE'" >&2
    usage >&2
    exit 2
    ;;
esac

if [[ -n "$CIRCUITS_SHARD_PATH" ]]; then
  if [[ ! -f "$CIRCUITS_SHARD_PATH" ]]; then
    echo "ERROR: circuits shard not found: $CIRCUITS_SHARD_PATH" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "$CIRCUITS_SHARD_PATH" | awk '{print $1}' | sed 's/^\\//')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "$CIRCUITS_SHARD_PATH" | awk '{print $1}' | sed 's/^\\//')"
  else
    echo "ERROR: neither sha256sum nor shasum found to verify circuits shard" >&2
    exit 1
  fi
  if [[ "$ACTUAL_SHA" != "$EXPECTED_CIRCUITS_SHA256" ]]; then
    echo "ERROR: circuits shard SHA-256 mismatch: $ACTUAL_SHA != $EXPECTED_CIRCUITS_SHA256" >&2
    exit 1
  fi
  echo "[preflight] Verified circuits shard SHA-256: $ACTUAL_SHA"
fi

export VLLM_USE_V1="${VLLM_USE_V1:-1}"
export HF_HUB_ENABLE_HF_TRANSFER="${HF_HUB_ENABLE_HF_TRANSFER:-1}"

CMD=(
  vllm serve "$MODEL_ID"
  --served-model-name "$MODEL_ID"
  --tensor-parallel-size "$TP_SIZE"
  --pipeline-parallel-size "$PP_SIZE"
  --enable-expert-parallel
  --trust-remote-code
  --max-model-len "$MAX_MODEL_LEN"
  --gpu-memory-utilization "$GPU_MEM_UTIL"
  --enable-prefix-caching
  --host "$HOST"
  --port "$PORT"
)

if [[ -n "$DISTRIBUTED_BACKEND" ]]; then
  CMD+=(--distributed-executor-backend "$DISTRIBUTED_BACKEND")
fi

if [[ "$ENABLE_DSPARK" == "1" ]]; then
  SPEC_JSON="{\"method\":\"dspark\",\"model\":\"${DRAFT_MODEL_ID}\",\"num_speculative_tokens\":8}"
  CMD+=(--speculative-config "$SPEC_JSON")
fi

if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
  CMD+=("${EXTRA_ARGS[@]}")
fi

echo "[ergo-vllm] profile=$PROFILE model=$MODEL_ID tp=$TP_SIZE pp=$PP_SIZE max_len=$MAX_MODEL_LEN dspark=$ENABLE_DSPARK port=$PORT"
echo "[ergo-vllm] upstream recipe: https://recipes.vllm.ai/Amazon-FMR/Ergo"
echo "[ergo-vllm] bridge reminder: route clients through ergo_qwencoin_bridge (:8088) for in-weight <ctrl3>..<ctrl4> sha256/qwork_eval execution"

if [[ "$DRY_RUN" == "1" ]]; then
  printf 'DRY_RUN_CMD:'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  exit 0
fi

if ! command -v vllm >/dev/null 2>&1; then
  echo "ERROR: 'vllm' CLI not found in PATH. Install an Ergo-enabled vLLM build per https://recipes.vllm.ai/Amazon-FMR/Ergo" >&2
  exit 127
fi

exec "${CMD[@]}"
