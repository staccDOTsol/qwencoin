#!/usr/bin/env bash
# Production SGLang Launcher for Amazon Ergo MXFP8 x Qwencoin (`staccs/Ergo-mxfp8-Qwencoin`)
#
# Architecture & Strict-Loader Notes:
#   - Target model: staccs/Ergo-mxfp8-Qwencoin (1.17 TB / 1,087.1 GiB MXFP8, 1.1T total / 55B active MoE)
#     with 64 layers, 256 routed + 1 shared expert, 8 KV heads (GQA 64:8), 1M max context.
#   - Draft model:  staccs/Ergo-dspark-Qwencoin (6.48 GB BF16, DSparkDraftModel, block_size=8, layers 1,16,31,46,61).
#   - Strict-loader safety: model.safetensors.index.json indexes ONLY the 1,275 base weights (65 shards),
#     so SGLang's filter_duplicate_safetensors_files() never feeds circuit tensors into ErgoForCausalLM.
#
# HONEST UPSTREAM BUILD-TAG NOTICE:
#   - Amazon Ergo (`ErgoForCausalLM`, OCP MXFP8/MXFP4, `--speculative-algorithm DSPARK`) requires an
#     Ergo-enabled SGLang release/container build (e.g. `lmsysorg/sglang:ergo` / ROCm equivalent).
#   - Consult https://docs.sglang.io/cookbook/autoregressive/Amazon/Ergo for the exact pinned image digest,
#     CUDA 12.8+ Blackwell or ROCm 6.3+ MI325X wheel tag, and optional Ergo tool/reasoning parser flags.
#   - Hardware precision note: NVIDIA B200 (sm_100) accelerates MXFP8/MXFP4 natively in Tensor Cores;
#     NVIDIA H100/H200 (sm_90) and AMD MI325X (CDNA3) use software/Triton/AITER dequant kernels.
#
# License: Amazon Ergo Open-Weights License (verbatim LICENSE.md + Exhibit A AUP); Qwencoin code Apache-2.0.

set -euo pipefail

PROFILE="${ERGO_PROFILE:-8x-b200}"
MODEL_ID="${ERGO_MXFP8_MODEL:-staccs/Ergo-mxfp8-Qwencoin}"
DRAFT_MODEL_ID="${ERGO_DSPARK_MODEL:-staccs/Ergo-dspark-Qwencoin}"
HOST="${ERGO_SGLANG_HOST:-0.0.0.0}"
PORT="${ERGO_SGLANG_PORT:-30000}"
ENABLE_DSPARK="${ENABLE_DSPARK:-1}"
CONTEXT_LENGTH="${ERGO_MAX_MODEL_LEN:-}"
MEM_FRACTION="${ERGO_MEM_FRACTION_STATIC:-}"
CHUNKED_PREFILL="${ERGO_CHUNKED_PREFILL_SIZE:-}"
NNODES="${NNODES:-1}"
NODE_RANK="${NODE_RANK:-0}"
DIST_INIT_ADDR="${DIST_INIT_ADDR:-127.0.0.1:29500}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
CIRCUITS_SHARD_PATH="${CIRCUITS_SHARD_PATH:-}"
EXPECTED_CIRCUITS_SHA256="140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: launch_sglang_ergo_mxfp8.sh [options]

Profiles (--profile):
  8x-b200         Single-node 8x NVIDIA B200 (180GB HBM3e, TP=8, EP=8, default ctx=262144)
  8x-mi325x       Single-node 8x AMD MI325X  (256GB HBM3e, TP=8, EP=8, default ctx=1048576)
  16x-h100        2-node 16x NVIDIA H100 80GB over RDMA (TP=16, EP=16, nnodes=2, default ctx=131072)
  8x-h200-mxfp4   Single-node 8x NVIDIA H200 (141GB HBM3e) serving staccs/Ergo-Qwencoin (626GB MXFP4)
  16x-b200-bf16   2-node 16x NVIDIA B200 over RDMA serving staccs/Ergo-bf16-Qwencoin (2.22TB BF16)
  16x-mi325x-bf16 2-node 16x AMD MI325X over RDMA serving staccs/Ergo-bf16-Qwencoin (2.22TB BF16)

Options:
  --profile PROFILE        Hardware profile (default: 8x-b200)
  --model REPO_OR_PATH     Override Hugging Face repo ID or local checkpoint path
  --draft REPO_OR_PATH     Override DSpark draft model repo ID or local path
  --host ADDR              Bind address (default: 0.0.0.0)
  --port PORT              HTTP port (default: 30000)
  --context-length INT     Override max context length (up to 1048576)
  --nnodes INT             Number of nodes for distributed launch
  --node-rank INT          This node's rank (0 for master, 1..N-1 for workers)
  --dist-init-addr H:P     Master init address:port (default port 29500)
  --no-dspark              Disable DSpark speculative decoding (frees ~6.5 GB HBM)
  --circuits-shard FILE    Optional local model-qwencoin-circuits.safetensors to verify SHA-256 before launch
  --dry-run                Print resolved environment and SGLang command without executing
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
    --context-length) CONTEXT_LENGTH="$2"; shift 2 ;;
    --nnodes)         NNODES="$2"; shift 2 ;;
    --node-rank)      NODE_RANK="$2"; shift 2 ;;
    --dist-init-addr) DIST_INIT_ADDR="$2"; shift 2 ;;
    --no-dspark)      ENABLE_DSPARK=0; shift ;;
    --circuits-shard) CIRCUITS_SHARD_PATH="$2"; shift 2 ;;
    --dry-run)        DRY_RUN=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

TP_SIZE=8
EP_SIZE=8
EXTRA_ARGS=()

case "$PROFILE" in
  8x-b200)
    TP_SIZE=8
    EP_SIZE=8
    NNODES=1
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-262144}"
    MEM_FRACTION="${MEM_FRACTION:-0.88}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-32768}"
    export CUDA_DEVICE_MAX_CONNECTIONS="${CUDA_DEVICE_MAX_CONNECTIONS:-1}"
    ;;
  8x-mi325x)
    TP_SIZE=8
    EP_SIZE=8
    NNODES=1
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-1048576}"
    MEM_FRACTION="${MEM_FRACTION:-0.88}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-32768}"
    export ROCR_VISIBLE_DEVICES="${ROCR_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export HIP_VISIBLE_DEVICES="${HIP_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export NCCL_MIN_NCHANNELS="${NCCL_MIN_NCHANNELS:-16}"
    ;;
  16x-h100)
    # 16x H100 80GB = 1,192 GiB usable HBM vs 1,093.1 GiB weights -> ~99 GiB KV headroom.
    TP_SIZE=16
    EP_SIZE=16
    NNODES="${NNODES:-2}"
    if [[ "$NNODES" -lt 2 ]]; then NNODES=2; fi
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-131072}"
    MEM_FRACTION="${MEM_FRACTION:-0.92}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-16384}"
    export NCCL_IB_DISABLE="${NCCL_IB_DISABLE:-0}"
    ;;
  8x-h200-mxfp4)
    if [[ "$MODEL_ID" == "staccs/Ergo-mxfp8-Qwencoin" ]]; then
      MODEL_ID="staccs/Ergo-Qwencoin"
    fi
    TP_SIZE=8
    EP_SIZE=8
    NNODES=1
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-524288}"
    MEM_FRACTION="${MEM_FRACTION:-0.88}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-32768}"
    ;;
  16x-b200-bf16)
    if [[ "$MODEL_ID" == "staccs/Ergo-mxfp8-Qwencoin" ]]; then
      MODEL_ID="staccs/Ergo-bf16-Qwencoin"
    fi
    TP_SIZE=16
    EP_SIZE=16
    NNODES="${NNODES:-2}"
    if [[ "$NNODES" -lt 2 ]]; then NNODES=2; fi
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-524288}"
    MEM_FRACTION="${MEM_FRACTION:-0.88}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-32768}"
    EXTRA_ARGS+=(--dtype bfloat16)
    ;;
  16x-mi325x-bf16)
    if [[ "$MODEL_ID" == "staccs/Ergo-mxfp8-Qwencoin" ]]; then
      MODEL_ID="staccs/Ergo-bf16-Qwencoin"
    fi
    TP_SIZE=16
    EP_SIZE=16
    NNODES="${NNODES:-2}"
    if [[ "$NNODES" -lt 2 ]]; then NNODES=2; fi
    CONTEXT_LENGTH="${CONTEXT_LENGTH:-1048576}"
    MEM_FRACTION="${MEM_FRACTION:-0.88}"
    CHUNKED_PREFILL="${CHUNKED_PREFILL:-32768}"
    EXTRA_ARGS+=(--dtype bfloat16)
    export ROCR_VISIBLE_DEVICES="${ROCR_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export HIP_VISIBLE_DEVICES="${HIP_VISIBLE_DEVICES:-0,1,2,3,4,5,6,7}"
    export NCCL_MIN_NCHANNELS="${NCCL_MIN_NCHANNELS:-16}"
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

export HF_HUB_ENABLE_HF_TRANSFER="${HF_HUB_ENABLE_HF_TRANSFER:-1}"

CMD=(
  "$PYTHON_BIN" -m sglang.launch_server
  --model-path "$MODEL_ID"
  --served-model-name "$MODEL_ID"
  --tp-size "$TP_SIZE"
  --ep-size "$EP_SIZE"
  --trust-remote-code
  --context-length "$CONTEXT_LENGTH"
  --chunked-prefill-size "$CHUNKED_PREFILL"
  --mem-fraction-static "$MEM_FRACTION"
  --host "$HOST"
  --port "$PORT"
)

if [[ "$NNODES" -gt 1 ]]; then
  CMD+=(--nnodes "$NNODES" --node-rank "$NODE_RANK" --dist-init-addr "$DIST_INIT_ADDR")
fi

if [[ "$ENABLE_DSPARK" == "1" ]]; then
  CMD+=(
    --speculative-algorithm DSPARK
    --speculative-draft-model-path "$DRAFT_MODEL_ID"
    --speculative-num-draft-tokens 8
  )
fi

if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
  CMD+=("${EXTRA_ARGS[@]}")
fi

echo "[ergo-sglang] profile=$PROFILE model=$MODEL_ID tp=$TP_SIZE ep=$EP_SIZE nnodes=$NNODES ctx=$CONTEXT_LENGTH dspark=$ENABLE_DSPARK port=$PORT"
echo "[ergo-sglang] upstream cookbook: https://docs.sglang.io/cookbook/autoregressive/Amazon/Ergo"
echo "[ergo-sglang] bridge reminder: route clients through ergo_qwencoin_bridge (:8088) for in-weight <ctrl3>..<ctrl4> sha256/qwork_eval execution"

if [[ "$DRY_RUN" == "1" ]]; then
  printf 'DRY_RUN_CMD:'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  exit 0
fi

if ! "$PYTHON_BIN" -c "import sglang" >/dev/null 2>&1; then
  echo "ERROR: Python module 'sglang' not found. Use an Ergo-enabled SGLang build per https://docs.sglang.io/cookbook/autoregressive/Amazon/Ergo" >&2
  exit 127
fi

exec "${CMD[@]}"
