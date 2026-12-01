#!/usr/bin/env sh
# Thin POSIX (Linux / macOS) bootstrapper for the Qwencoin Global Quickstart Hub.
# Auto-discovers Python 3.9+ (QWENCOIN_PYTHON, local .venv, python3, python)
# and forwards all arguments to qwencoin_quickstart.py with zero hardcoded paths.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ENTRY_SCRIPT="$SCRIPT_DIR/qwencoin_quickstart.py"

if [ ! -f "$ENTRY_SCRIPT" ]; then
    printf '%s\n' "Error: qwencoin_quickstart.py not found next to quickstart.sh ($ENTRY_SCRIPT)." >&2
    exit 1
fi

check_python() {
    candidate="$1"
    [ -n "$candidate" ] || return 1
    if command -v "$candidate" >/dev/null 2>&1 || [ -x "$candidate" ]; then
        "$candidate" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >/dev/null 2>&1 && return 0
    fi
    return 1
}

PYTHON_BIN=""
for candidate in \
    "${QWENCOIN_PYTHON:-}" \
    "./.venv/bin/python3" \
    "$SCRIPT_DIR/.venv/bin/python3" \
    "python3" \
    "python"
do
    if check_python "$candidate"; then
        PYTHON_BIN="$candidate"
        break
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    printf '%s\n' "Error: Python 3.9+ is required to run Qwencoin Quickstart Hub." >&2
    printf '%s\n' "Install Python 3 via Homebrew (macOS: brew install python) or your distro package manager (apt/dnf)." >&2
    printf '%s\n' "Or export QWENCOIN_PYTHON=/path/to/python3." >&2
    exit 1
fi

exec "$PYTHON_BIN" "$ENTRY_SCRIPT" "$@"
