#!/bin/bash
# run_fleet_audit.sh - the command the launchd job runs.
#
# Replaces the old "rebakey" upgrader. Fails CLOSED: if the new baker is not
# present it exits 3 and names the command, rather than falling back to any
# upgrading behaviour.
#
# Override with env vars in the plist's EnvironmentVariables if needed:
#   QWENCOIN_REPO, QWENCOIN_PYTHON, FLEET_AUDIT_OUT, FLEET_AUDIT_LOG
set -uo pipefail

REPO="${QWENCOIN_REPO:-$HOME/qwencoin}"
PY="${QWENCOIN_PYTHON:-/usr/bin/python3}"
OUT="${FLEET_AUDIT_OUT:-$HOME/fleet-audit}"
LOG="${FLEET_AUDIT_LOG:-$HOME/Library/Logs/qwencoin-fleet-audit.log}"

mkdir -p "$(dirname "$LOG")" "$OUT" 2>/dev/null
# Everything below goes to the log; launchd keeps stderr too, but a single
# append-only log is what you actually read at 3am.
exec >>"$LOG" 2>&1

echo "=== $(date -u +%Y-%m-%dT%H:%M:%SZ) fleet_audit start repo=$REPO python=$PY"

if [ ! -d "$REPO" ]; then
  echo "REFUSING: repo not found at $REPO"
  echo "REFUSING: set QWENCOIN_REPO in the plist EnvironmentVariables, or clone the repo."
  echo "REFUSING: the old rebakey upgrader is disabled; new entry point is bake/fleet_audit.py."
  exit 3
fi

if [ ! -f "$REPO/bake/fleet_audit.py" ]; then
  echo "REFUSING: $REPO/bake/fleet_audit.py missing."
  echo "REFUSING: new entry point is: python bake/fleet_audit.py --author staccs --out-dir $OUT"
  exit 3
fi

if [ ! -f "$REPO/bake/qwencoin_bake.py" ]; then
  echo "REFUSING: $REPO/bake/qwencoin_bake.py missing (fleet_audit imports it)."
  echo "REFUSING: new entry point is: python bake/fleet_audit.py --author staccs --out-dir $OUT"
  exit 3
fi

if ! command -v "$PY" >/dev/null 2>&1 && [ ! -x "$PY" ]; then
  echo "REFUSING: python not executable: $PY"
  exit 3
fi

cd "$REPO" || { echo "REFUSING: cannot cd $REPO"; exit 3; }

"$PY" bake/fleet_audit.py --author staccs --out-dir "$OUT"
rc=$?
echo "=== $(date -u +%Y-%m-%dT%H:%M:%SZ) fleet_audit exit=$rc"
exit $rc
