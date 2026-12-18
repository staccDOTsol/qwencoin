#!/usr/bin/env sh
# Cross-platform POSIX bootstrapper v2 for Qwencoin local runner, zero-redownload bridge,
# GGUF circuit proxy, seed resilience auditor, and preflight Node Doctor.
#
# Usage:
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --join
#   curl -fsSL https://aichat.fyi/run.sh | sh
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --reuse-local-gguf
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --doctor
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --join-worker
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- verify staccs/Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin
set -eu

QWENCOIN_GIT_URL="${QWENCOIN_GIT_URL:-git+https://github.com/staccDOTsol/qwencoin}"
QWENCOIN_TAR_URL="${QWENCOIN_TAR_URL:-https://github.com/staccDOTsol/qwencoin/archive/refs/heads/main.tar.gz}"

say() {
  printf "[qwencoin] %s\n" "$*"
}

resolve_pkg() {
  if [ -n "${QWENCOIN_PKG:-}" ]; then
    printf "%s" "${QWENCOIN_PKG}"
    return 0
  fi
  if command -v git >/dev/null 2>&1; then
    printf "%s" "${QWENCOIN_GIT_URL}"
  else
    printf "%s" "${QWENCOIN_TAR_URL}"
  fi
}

install_uv_if_missing() {
  if command -v uvx >/dev/null 2>&1; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    say "Installing uv bootstrapper (https://astral.sh/uv/install.sh)..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
  elif command -v wget >/dev/null 2>&1; then
    say "Installing uv bootstrapper via wget (https://astral.sh/uv/install.sh)..."
    wget -qO- https://astral.sh/uv/install.sh | sh
  else
    say "ERROR: install uv (https://docs.astral.sh/uv/) or Python 3.10+ first."
    return 1
  fi
  PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
  export PATH
  command -v uvx >/dev/null 2>&1
}

exec_qwencoin() {
  _pkg="$(resolve_pkg)"
  if command -v uvx >/dev/null 2>&1; then
    say "Launching via uvx (${_pkg})..."
    case "${_pkg}" in
      git+*|https://*|http://*|/*|./*)
        exec uvx --from "${_pkg}" qwencoin "$@"
        ;;
      *)
        exec uvx "${_pkg}" "$@"
        ;;
    esac
  fi

  if command -v python3 >/dev/null 2>&1; then
    if python3 -c "import qwencoin_runner" >/dev/null 2>&1; then
      say "Launching local python3 -m qwencoin_runner.cli..."
      exec python3 -m qwencoin_runner.cli "$@"
    fi
  fi

  if install_uv_if_missing; then
    case "${_pkg}" in
      git+*|https://*|http://*|/*|./*)
        exec uvx --from "${_pkg}" qwencoin "$@"
        ;;
      *)
        exec uvx "${_pkg}" "$@"
        ;;
    esac
  fi

  say "ERROR: uvx not found on PATH after install. Open a new shell and run: uvx --from ${_pkg} qwencoin $*"
  exit 1
}

FIRST_ARG="${1:-}"
case "${FIRST_ARG}" in
  -h|--help)
    cat <<'EOF'
Usage: curl -fsSL https://aichat.fyi/run.sh | sh -s -- [MODE] [ARGS...]

Modes:
  --join                 One-command NAT-resilient join: auto-size model, doctor, /v1/peers bootstrap, local API + WS bridge
  --reuse-local-gguf     Scan local HF/LM Studio/Ollama caches and build 0-GiB redownload plan
  --join-worker          Attach running local Ollama/LM Studio/llama-server as a BIP-340 WS worker
  --doctor               Run preflight Node Doctor, multi-seed audit, and 15s live confirmation readout
  --proxy                Start universal localhost AI API proxy (OpenAI + Anthropic + OpenRouter + Ollama on 127.0.0.1:4141)
  --print-env [CLIENT]   Print copy-paste env vars for claude-code, cursor, cline, open-webui, codex, aider, ollama, or openrouter
  --seed-audit           Audit live clearnet/Tor/HF Qwencoin seeds and emit behind-NAT peer config
  join|bridge|proxy|circuit-proxy|doctor|verify|worker|share|hardware|rails|seed-audit|lint|run
                         Pass directly to the canonical qwencoin CLI
  <hf_repo_id>           Launch supervised local runner for the given staccs/* Hugging Face repo
EOF
    exit 0
    ;;
  --join)
    shift
    exec_qwencoin join "$@"
    ;;
  --reuse-local-gguf)
    shift
    exec_qwencoin bridge plan "$@"
    ;;
  --join-worker)
    shift
    exec_qwencoin bridge join "$@"
    ;;
  --doctor)
    shift
    exec_qwencoin doctor --node-preflight "$@"
    ;;
  --proxy|proxy)
    shift
    if command -v python3 >/dev/null 2>&1 && python3 -c "import qwencoin_runner.proxy" >/dev/null 2>&1; then
      exec python3 -m qwencoin_runner.cli proxy "$@"
    fi
    exec_qwencoin proxy "$@"
    ;;
  --print-env)
    if command -v python3 >/dev/null 2>&1 && python3 -c "import qwencoin_runner.proxy" >/dev/null 2>&1; then
      exec python3 -m qwencoin_runner.cli proxy "$@"
    fi
    exec_qwencoin proxy "$@"
    ;;
  --seed-audit)
    shift
    exec_qwencoin seed-audit "$@"
    ;;
  join|bridge|circuit-proxy|doctor|verify|worker|share|hardware|rails|seed-audit|lint|run)
    exec_qwencoin "$@"
    ;;
  "")
    exec_qwencoin run
    ;;
  *)
    exec_qwencoin run "$@"
    ;;
esac
