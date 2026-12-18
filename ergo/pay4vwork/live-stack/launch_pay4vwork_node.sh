#!/usr/bin/env bash
# Turnkey Linux / macOS launcher for the Qwencoin Pay4VerifiableWork Multi-Model Node.
# Auto-discovers Python 3.10+ with NumPy (PAY4VWORK_PYTHON, QWENCOIN_PYTHON, local/repo .venv,
# python3, python) and runs launch_pay4vwork_node.py with PYTHONDONTWRITEBYTECODE=1.
# Zero hardcoded user paths, zero secrets.
#
# Examples:
#   ./launch_pay4vwork_node.sh --dashboard
#   ./launch_pay4vwork_node.sh --dashboard --attach-iq4-farm /path/to/iq4-farm/runtime
#   ./launch_pay4vwork_node.sh --dashboard --graph-rail-poll --models-root /path/to/models --farm-model inkling-iq4 --farm-count max_feasible
#   ./launch_pay4vwork_node.sh --demo-consensus-reexec --models-root /path/to/models --farm-model inkling-iq4 --farm-ctx-size 8192
#   ./launch_pay4vwork_node.sh --dashboard --models-root /path/to/models --local-llama-server /path/to/llama-server
#   ./launch_pay4vwork_node.sh --serve
#   ./launch_pay4vwork_node.sh --demo-live
#   ./launch_pay4vwork_node.sh --serve --port 8402 \
#     --worker "ergo|ergo|http://127.0.0.1:30000/v1|staccs/Ergo-mxfp8-Qwencoin|5000"

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ENTRY_SCRIPT="${SCRIPT_DIR}/launch_pay4vwork_node.py"

if [[ ! -f "${ENTRY_SCRIPT}" ]]; then
  printf '%s\n' "Error: launch_pay4vwork_node.py not found next to launch_pay4vwork_node.sh (${ENTRY_SCRIPT})." >&2
  exit 1
fi

check_python() {
  local candidate="$1"
  local require_numpy="$2"
  [[ -n "${candidate}" ]] || return 1
  if ! command -v "${candidate}" >/dev/null 2>&1 && [[ ! -x "${candidate}" ]]; then
    return 1
  fi
  if [[ "${require_numpy}" == "1" ]]; then
    "${candidate}" -B -c "import sys, numpy; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1
  else
    "${candidate}" -B -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1
  fi
}

CANDIDATES=(
  "${PAY4VWORK_PYTHON:-}"
  "${QWENCOIN_PYTHON:-}"
  "./.venv/bin/python3"
  "${SCRIPT_DIR}/.venv/bin/python3"
  "${REPO_ROOT}/.venv/bin/python3"
  "python3"
  "python"
)

PYTHON_BIN=""
for candidate in "${CANDIDATES[@]}"; do
  if check_python "${candidate}" "1"; then
    PYTHON_BIN="${candidate}"
    break
  fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
  for candidate in "${CANDIDATES[@]}"; do
    if check_python "${candidate}" "0"; then
      PYTHON_BIN="${candidate}"
      break
    fi
  done
fi

if [[ -z "${PYTHON_BIN}" ]]; then
  printf '%s\n' "Error: Python 3.10+ (with numpy for weight-resident circuits) is required." >&2
  printf '%s\n' "Export PAY4VWORK_PYTHON=/path/to/python3 or install python3 + numpy." >&2
  exit 1
fi

export PYTHONDONTWRITEBYTECODE=1

if [[ $# -eq 0 ]]; then
  exec "${PYTHON_BIN}" -B "${ENTRY_SCRIPT}" --serve
else
  exec "${PYTHON_BIN}" -B "${ENTRY_SCRIPT}" "$@"
fi
