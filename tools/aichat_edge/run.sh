#!/usr/bin/env sh
# Thin cross-platform bootstrapper for the canonical `qwencoin` local runner & universal desktop proxy.
# Usage:
#   curl -fsSL https://aichat.fyi/run.sh | sh
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --proxy
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --proxy --ollama-port 11434
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --proxy --print-env claude-code
set -eu

FIRST_ARG="${1:-}"
QWENCOIN_PKG="${QWENCOIN_PKG:-qwencoin}"
AICHAT_BASE_URL="${AICHAT_BASE_URL:-https://aichat.fyi}"

say() {
  printf "[qwencoin] %s\n" "$*"
}

run_proxy_mode() {
  if command -v python3 >/dev/null 2>&1; then
    if python3 -c "import qwencoin_runner.proxy" >/dev/null 2>&1; then
      exec python3 -m qwencoin_runner.cli proxy "$@"
    fi
  fi

  if command -v node >/dev/null 2>&1; then
    if [ -f "./hosted_gateway/proxy.mjs" ]; then
      exec node "./hosted_gateway/proxy.mjs" "$@"
    fi
    if command -v curl >/dev/null 2>&1; then
      exec sh -c 'url="$1"; shift; curl -fsSL "$url" | node --input-type=module - "$@"' sh "${AICHAT_BASE_URL%/}/proxy.mjs" "$@"
    fi
  fi

  if command -v uvx >/dev/null 2>&1; then
    say "Launching universal desktop proxy via uvx (${QWENCOIN_PKG})..."
    exec uvx "${QWENCOIN_PKG}" proxy "$@"
  fi

  if ! command -v uv >/dev/null 2>&1; then
    if command -v curl >/dev/null 2>&1; then
      say "Installing uv bootstrapper (https://astral.sh/uv/install.sh)..."
      curl -LsSf https://astral.sh/uv/install.sh | sh
      PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
      export PATH
    else
      say "ERROR: install Node 18+, Python 3.10+, or uv (https://docs.astral.sh/uv/) first."
      exit 1
    fi
  fi

  if command -v uvx >/dev/null 2>&1; then
    exec uvx "${QWENCOIN_PKG}" proxy "$@"
  fi

  say "ERROR: neither node, python3 qwencoin_runner, nor uvx is available on PATH."
  exit 1
}

if [ "${FIRST_ARG}" = "--proxy" ] || [ "${FIRST_ARG}" = "proxy" ]; then
  shift
  run_proxy_mode "$@"
fi

if [ "${FIRST_ARG}" = "--print-env" ]; then
  run_proxy_mode "$@"
fi

REPO_ARG="${FIRST_ARG}"

if command -v uvx >/dev/null 2>&1; then
  say "Launching via uvx (${QWENCOIN_PKG})..."
  if [ -n "${REPO_ARG}" ]; then
    exec uvx "${QWENCOIN_PKG}" run "$@"
  else
    exec uvx "${QWENCOIN_PKG}" run
  fi
fi

if command -v python3 >/dev/null 2>&1; then
  if python3 -c "import qwencoin_runner" >/dev/null 2>&1; then
    say "Launching local python3 -m qwencoin_runner.cli..."
    if [ -n "${REPO_ARG}" ]; then
      exec python3 -m qwencoin_runner.cli run "$@"
    else
      exec python3 -m qwencoin_runner.cli run
    fi
  fi
fi

if ! command -v uv >/dev/null 2>&1; then
  if command -v curl >/dev/null 2>&1; then
    say "Installing uv bootstrapper (https://astral.sh/uv/install.sh)..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
    export PATH
  else
    say "ERROR: install uv (https://docs.astral.sh/uv/) or Python 3.10+ first."
    exit 1
  fi
fi

if command -v uvx >/dev/null 2>&1; then
  if [ -n "${REPO_ARG}" ]; then
    exec uvx "${QWENCOIN_PKG}" run "$@"
  else
    exec uvx "${QWENCOIN_PKG}" run
  fi
fi

say "ERROR: uvx not found on PATH after install. Open a new shell and run: uvx qwencoin run"
exit 1
