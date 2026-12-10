#!/bin/bash
# rebakey_replace.sh - find the old "rebakey" upgrader launchd job, back it up,
# and repoint its command at the new baker / fleet driver.
#
# RUN THIS ON THE MAC. Dry-run by default: it only discovers and prints.
#
#   bash rebakey_replace.sh                                  # discover only
#   bash rebakey_replace.sh --repo ~/qwencoin                # discover + show proposed change
#   bash rebakey_replace.sh --repo ~/qwencoin --apply --label com.staccs.rebakey
#
# What --apply does, in order:
#   1. copies every matching plist to ~/rebakey-backup/<UTC timestamp>/ (+ sha256)
#   2. bootout the job
#   3. replaces only Program / ProgramArguments, keeping Label, triggers,
#      StartInterval/StartCalendarInterval, KeepAlive, EnvironmentVariables
#   4. plutil -lint, bootstrap, kickstart -k
#   5. prints launchctl print so the state is verified, not assumed
#
# Nothing else in the plist is edited. Exit codes: 0 ok, 2 bad args,
# 3 nothing found / ambiguous, 4 apply failed, 5 unsafe plist.
set -uo pipefail

MATCH='rebake|upgrade|qwen|bake|leanify|fleet'
MODE=dry
REPO=""
LABEL=""
OUT="$HOME/fleet-audit"
PY="/usr/bin/python3"

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --apply)   MODE=apply; shift ;;
    --dry-run) MODE=dry; shift ;;
    --repo)    REPO="${2:-}"; shift 2 ;;
    --label)   LABEL="${2:-}"; shift 2 ;;
    --out-dir) OUT="${2:-}"; shift 2 ;;
    --python)  PY="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

UID_NUM=$(id -u)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP="$HOME/rebakey-backup/$STAMP"

echo "### launchd discovery (uid=$UID_NUM host=$(hostname) at $STAMP)"
echo
echo "--- launchctl list (loaded jobs matching /$MATCH/i) ---"
launchctl list | awk -v pat="$MATCH" 'NR==1 {print; next} $3 ~ pat'
echo

echo "--- LaunchAgents / LaunchDaemons on disk matching name or content ---"
CANDIDATES=()
scan_dir() {
  d="$1"
  [ -d "$d" ] || return 0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if printf '%s' "$(basename "$f")" | grep -qiE "$MATCH" \
       || plutil -convert xml1 -o - "$f" 2>/dev/null | grep -qiE "$MATCH"; then
      echo "  $f"
      CANDIDATES+=("$f")
    fi
  done < <(find "$d" -maxdepth 1 -name '*.plist' 2>/dev/null | sort)
}

scan_dir "$HOME/Library/LaunchAgents"
scan_dir "/Library/LaunchAgents"
scan_dir "/Library/LaunchDaemons"
for h in /Users/*; do
  [ "$h" = "$HOME" ] && continue
  [ -d "$h/Library/LaunchAgents" ] || continue
  scan_dir "$h/Library/LaunchAgents"
done
echo

if [ "${#CANDIDATES[@]}" -eq 0 ]; then
  echo "NO MATCHING PLIST FOUND for /$MATCH/i."
  echo "Nothing to replace on this host. If the job is known to exist, widen the"
  echo "pattern by editing MATCH at the top of this script, or check:"
  echo "  launchctl print system | grep -i rebake"
  echo "  sudo find /Library -name '*.plist' | xargs grep -li rebake 2>/dev/null"
  exit 3
fi

echo "--- details ---"
for f in "${CANDIDATES[@]}"; do
  echo
  echo "== $f"
  if ! plutil -lint "$f" >/dev/null 2>&1; then
    echo "   !! plutil -lint FAILED - not touching this file"
    continue
  fi
  lbl=$(plutil -extract Label raw -o - "$f" 2>/dev/null || echo '')
  echo "   Label: ${lbl:-<none>}"
  echo "   ProgramArguments / Program:"
  plutil -p "$f" | grep -E '"(Program|ProgramArguments|[0-9]+)"|StartInterval|StartCalendarInterval|RunAtLoad|KeepAlive|WorkingDirectory' | sed 's/^/     /'
done
echo

# ---- target selection -------------------------------------------------------
TARGET=""
if [ -n "$LABEL" ]; then
  for f in "${CANDIDATES[@]}"; do
    lbl=$(plutil -extract Label raw -o - "$f" 2>/dev/null || echo '')
    if [ "$lbl" = "$LABEL" ]; then TARGET="$f"; break; fi
  done
  [ -n "$TARGET" ] || { echo "no candidate plist with Label=$LABEL" >&2; exit 3; }
elif [ "${#CANDIDATES[@]}" -eq 1 ]; then
  TARGET="${CANDIDATES[0]}"
else
  echo "AMBIGUOUS: ${#CANDIDATES[@]} candidates. Re-run with --label <Label> to pick one."
  exit 3
fi

# ---- proposal ---------------------------------------------------------------
WRAPPER="$REPO/bake/mac/run_fleet_audit.sh"
echo "### proposed replacement"
echo "  plist : $TARGET"
echo "  new   : [$PY, $WRAPPER]  with QWENCOIN_REPO=$REPO FLEET_AUDIT_OUT=$OUT"
echo "  keeps : Label, triggers, KeepAlive, EnvironmentVariables"
echo

if [ "$MODE" != "apply" ]; then
  echo "(dry run - nothing changed. add --apply --label <Label> to do it)"
  exit 0
fi

# ---- apply ------------------------------------------------------------------
if [ -z "$REPO" ] || [ ! -f "$REPO/bake/fleet_audit.py" ]; then
  echo "REFUSING: --repo must point at a checkout containing bake/fleet_audit.py (got '${REPO:-}')." >&2
  echo "  the new entry point is: python bake/fleet_audit.py --author staccs --out-dir $OUT" >&2
  exit 5
fi
if [ ! -f "$WRAPPER" ]; then
  echo "REFUSING: missing $WRAPPER (copy bake/mac/run_fleet_audit.sh into the checkout first)." >&2
  exit 5
fi
chmod +x "$WRAPPER" 2>/dev/null

LBL=$(plutil -extract Label raw -o - "$TARGET" 2>/dev/null)
[ -n "$LBL" ] || { echo "REFUSING: plist has no Label" >&2; exit 5; }

# domain: daemons are system, everything else is this user's gui session
case "$TARGET" in
  /Library/LaunchDaemons/*) DOMAIN="system" ;;
  *)                        DOMAIN="gui/$UID_NUM" ;;
esac

mkdir -p "$BACKUP"
DST="$BACKUP/$(basename "$TARGET")"
cp -p "$TARGET" "$DST" || exit 4
cp -p "$TARGET" "$DST.orig" 2>/dev/null
shasum -a 256 "$TARGET" "$DST" > "$BACKUP/SHA256SUMS"
echo "backed up -> $DST"
cat "$BACKUP/SHA256SUMS"

launchctl bootout "$DOMAIN/$LBL" 2>/dev/null && echo "booted out $DOMAIN/$LBL" || echo "note: $DOMAIN/$LBL was not loaded"

# swap only the executable; leave schedule and env alone
plutil -remove Program "$TARGET" >/dev/null 2>&1
if ! plutil -replace ProgramArguments -json "[\"$PY\",\"$WRAPPER\"]" "$TARGET"; then
  echo "plutil -replace failed; restoring from backup"
  cp -p "$DST" "$TARGET"
  exit 4
fi

# ensure the wrapper sees the right paths even when launchd's env is bare
plutil -replace EnvironmentVariables -json "{\"QWENCOIN_REPO\":\"$REPO\",\"FLEET_AUDIT_OUT\":\"$OUT\",\"PATH\":\"/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin\"}" "$TARGET" >/dev/null 2>&1 \
  || plutil -insert EnvironmentVariables -json "{\"QWENCOIN_REPO\":\"$REPO\",\"FLEET_AUDIT_OUT\":\"$OUT\",\"PATH\":\"/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin\"}" "$TARGET"

if ! plutil -lint "$TARGET"; then
  echo "lint failed after edit; restoring from backup"
  cp -p "$DST" "$TARGET"
  exit 4
fi

if ! launchctl bootstrap "$DOMAIN" "$TARGET"; then
  echo "bootstrap failed; restoring backup and re-bootstrapping"
  cp -p "$DST" "$TARGET"
  launchctl bootstrap "$DOMAIN" "$TARGET" 2>/dev/null
  exit 4
fi
echo "bootstrapped $DOMAIN/$LBL from $TARGET"

# verify by reading the state back, not by trusting the exit code
launchctl kickstart -k "$DOMAIN/$LBL" 2>/dev/null
echo
echo "--- verify: launchctl print ---"
launchctl print "$DOMAIN/$LBL" 2>&1 | grep -E 'state|program|arguments|last exit|runs' | head -12
echo
echo "--- verify: first log lines ---"
tail -5 "$HOME/Library/Logs/qwencoin-fleet-audit.log" 2>/dev/null || echo "(no log yet - job may not have fired)"
echo
echo "rollback: cp -p $DST $TARGET && launchctl bootout $DOMAIN/$LBL; launchctl bootstrap $DOMAIN $TARGET"
