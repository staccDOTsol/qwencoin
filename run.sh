#!/usr/bin/env sh
# Thin cross-platform bootstrapper for the canonical `qwencoin` local runner.
# Usage:
#   curl -fsSL https://aichat.fyi/run.sh | sh
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
set -eu

REPO_ARG="${1:-}"
QWENCOIN_PKG="${QWENCOIN_PKG:-git+https://github.com/staccDOTsol/qwencoin}"

say() {
  printf "[qwencoin] %s\n" "$*"
}

launch_uvx() {
  case "${QWENCOIN_PKG}" in
    git+*|https://*|http://*|/*|./*)
      if [ -n "${REPO_ARG}" ]; then
        exec uvx --from "${QWENCOIN_PKG}" qwencoin run "$@"
      else
        exec uvx --from "${QWENCOIN_PKG}" qwencoin run
      fi
      ;;
    *)
      if [ -n "${REPO_ARG}" ]; then
        exec uvx "${QWENCOIN_PKG}" run "$@"
      else
        exec uvx "${QWENCOIN_PKG}" run
      fi
      ;;
  esac
}

if command -v uvx >/dev/null 2>&1; then
  say "Launching via uvx (${QWENCOIN_PKG})..."
  launch_uvx "$@"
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
  launch_uvx "$@"
fi

say "ERROR: uvx not found on PATH after install. Open a new shell and run: uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run"
exit 1
