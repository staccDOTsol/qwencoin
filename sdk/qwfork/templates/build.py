"""Build, delta, release workflow, and verification templates for 4-platform kits."""
from __future__ import annotations

import json


def render_delta_patch(ctx: dict, provided_patch: str | None = None) -> str:
    """Render a soft-fork-only parameter delta patch (targeting ONLY allowlisted delta files)."""
    if provided_patch and provided_patch.strip():
        return provided_patch if provided_patch.endswith("\n") else provided_patch + "\n"

    ticker = ctx["ticker"]
    params_obj = {
        "schema": "qwfork-delta-v2",
        "sdk_version": 2,
        "ticker": ticker,
        "name": ctx["name"],
        "hrp": ctx["hrp"],
        "launch_id": ctx["launch_id"],
        "descriptor_hash": ctx["descriptor_hash"],
        "base": ctx["base"],
        "pow": ctx["pow"],
        "issuance": ctx["issuance"],
        "opcodes": ctx["opcodes"],
        "anchors": ctx["anchors"],
        "network": {
            "p2p_port": ctx["p2p_port"],
            "rpc_port": ctx["rpc_port"],
            "magic": ctx["magic"],
            "genesis_hash": ctx["genesis_hash"],
        },
        "mining": {"enabled": False},
    }
    params_lines = json.dumps(params_obj, indent=2, sort_keys=True).splitlines()
    n = len(params_lines)
    added = "\n".join(f"+{line}" for line in params_lines)
    return (
        "diff --git a/fork-delta-manifest.json b/fork-delta-manifest.json\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/fork-delta-manifest.json\n"
        f"@@ -0,0 +1,{n} @@\n"
        f"{added}\n"
    )


def render_targets_json(ctx: dict) -> str:
    """Render build/targets.json covering all 4 supported release platforms."""
    slug = ctx["slug"]
    targets = [
        {
            "platform": "linux-x86_64",
            "os": "linux",
            "arch": "x86_64",
            "runner": "ubuntu-24.04",
            "archive": f"{slug}-node-linux-x86_64.tar.gz",
            "binaries": [f"{slug}d", f"{slug}-cli", "ord"],
            "pack_format": "tar.gz",
            "mining_off_by_default": True,
        },
        {
            "platform": "linux-aarch64",
            "os": "linux",
            "arch": "aarch64",
            "runner": "ubuntu-24.04-arm",
            "archive": f"{slug}-node-linux-aarch64.tar.gz",
            "binaries": [f"{slug}d", f"{slug}-cli", "ord"],
            "pack_format": "tar.gz",
            "mining_off_by_default": True,
        },
        {
            "platform": "darwin-arm64",
            "os": "darwin",
            "arch": "arm64",
            "runner": "macos-15",
            "archive": f"{slug}-node-darwin-arm64.tar.gz",
            "binaries": [f"{slug}d", f"{slug}-cli", "ord"],
            "pack_format": "tar.gz",
            "mining_off_by_default": True,
        },
        {
            "platform": "windows-x86_64",
            "os": "windows",
            "arch": "x86_64",
            "runner": "windows-2022",
            "archive": f"{slug}-node-windows-x86_64.tar.gz",
            "binaries": [f"{slug}d.exe", f"{slug}-cli.exe", "ord.exe"],
            "pack_format": "tar.gz",
            "mining_off_by_default": True,
        },
    ]
    payload = {
        "schema": "qwfork/build-targets/1",
        "ticker": ctx["ticker"],
        "slug": slug,
        "descriptor_hash": ctx["descriptor_hash"],
        "delta_hash": ctx["delta_hash"],
        "base": {
            "inquisition_repo": "bitcoin-inquisition/bitcoin",
            "inquisition_tag": f"v{ctx['base']['inquisition_version']}-inq",
            "inquisition_version": ctx["base"]["inquisition_version"],
            "hashfun_repo": ctx["base"]["hashfun_repo"],
            "hashfun_version": ctx["base"]["hashfun_version"],
            "hashfun_sha256": ctx["base"]["hashfun_sha256"],
        },
        "platforms": [t["platform"] for t in targets],
        "mining_off_by_default": True,
        "targets": targets,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_build_4platforms_sh(ctx: dict) -> str:
    """Render reproducible 4-platform build script (build/build-4platforms.sh)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    inq_ver = ctx["base"]["inquisition_version"]
    hf_repo = ctx["base"]["hashfun_repo"]
    hf_ver = ctx["base"]["hashfun_version"]
    hf_ver_bare = hf_ver.lstrip("v")
    hf_sha = ctx["base"]["hashfun_sha256"]
    desc_hash = ctx["descriptor_hash"]
    delta_hash = ctx["delta_hash"]
    pow_mode = ctx["pow"]["mode"]
    source_epoch = int(ctx["anchors"]["btc"]["period_time"] or 1700000000)

    return f"""#!/usr/bin/env bash
# Reproducible 4-platform node + ord release builder for {ctx['name']} ({ticker}).
#
# Applies ONLY the declared soft-fork delta on top of pinned Bitcoin Inquisition {inq_ver}
# and pinned hashfun ({hf_repo} {hf_ver}), runs the base-integrity binary scan before
# packaging, and emits deterministic SHA256SUMS across all 4 targets:
#   linux-x86_64, linux-aarch64, darwin-arm64, windows-x86_64
#
# Mining is OFF by default (MINING_ENABLED=0, gen=0, mine=0).
set -euo pipefail

KIT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORK_TICKER="{ticker}"
FORK_SLUG="{slug}"
DESCRIPTOR_HASH="{desc_hash}"
DELTA_HASH="{delta_hash}"
POW_MODE="{pow_mode}"

INQUISITION_REPO="https://github.com/bitcoin-inquisition/bitcoin"
INQUISITION_TAG="v{inq_ver}-inq"
ORD_REPO="https://github.com/ordinals/ord"
ORD_TAG="0.29.1"

HASHFUN_REPO="{hf_repo}"
HASHFUN_VERSION="{hf_ver}"
HASHFUN_SHA256="{hf_sha}"
HASHFUN_URL="https://github.com/${{HASHFUN_REPO}}/releases/download/${{HASHFUN_VERSION}}/hashfun-{hf_ver_bare}.tgz"

PLATFORMS=(linux-x86_64 linux-aarch64 darwin-arm64 windows-x86_64)
MINING_ENABLED=0
FORK_GEN=0
export SOURCE_DATE_EPOCH="${{SOURCE_DATE_EPOCH:-{source_epoch}}}"
export TZ="UTC"
export LC_ALL="C"

TARGET="all"
DRY_RUN=0
VERIFY_BASE_ONLY=0
OUT_DIR="${{OUT_DIR:-$KIT_ROOT/dist}}"

usage() {{
  cat <<'EOF'
usage: build/build-4platforms.sh [--target <all|linux-x86_64|linux-aarch64|darwin-arm64|windows-x86_64>] [--out DIR] [--dry-run] [--verify-base-only]
EOF
}}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${{2:-}}"
      shift 2
      ;;
    --out)
      OUT_DIR="${{2:-}}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --verify-base-only)
      VERIFY_BASE_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "build-4platforms: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

sha256_file() {{
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{{print $1}}'
  else
    shasum -a 256 "$1" | awk '{{print $1}}'
  fi
}}

verify_kit_inputs() {{
  if [ "$MINING_ENABLED" != "0" ] || [ "$FORK_GEN" != "0" ]; then
    echo "build-4platforms: refusing build because mining must remain OFF by default" >&2
    exit 1
  fi
  bash "$KIT_ROOT/build/verify-release.sh" --kit-only
  local got_delta
  got_delta="$(sha256_file "$KIT_ROOT/delta.patch")"
  if [ -z "$got_delta" ]; then
    echo "build-4platforms: missing delta.patch" >&2
    exit 1
  fi
  # Audit delta.patch with strict soft-fork allowlist (never permit arbitrary src/*.cpp or consensus edits).
  python3 - "$KIT_ROOT/delta.patch" <<'PY'
import re, sys
from pathlib import Path

patch_text = Path(sys.argv[1]).read_text(encoding="utf-8")
allowed = {{
    "fork-delta-manifest.json",
    "src/kernel/fork_params_generated.h",
    "src/script/op_success_fork_slots.h",
}}
touched = []
for line in patch_text.splitlines():
    if line.startswith(("GIT binary patch", "Binary files ", "rename from ", "rename to ", "new file mode 120000")):
        raise SystemExit(f"base-integrity violation: forbidden diff directive {{line!r}}")
    if line.startswith("diff --git "):
        parts = line.split()
        if len(parts) != 4 or not parts[2].startswith("a/") or not parts[3].startswith("b/"):
            raise SystemExit(f"base-integrity violation: malformed diff header {{line!r}}")
        for p in (parts[2][2:], parts[3][2:]):
            if ".." in p.split("/") or p.startswith("/") or p not in allowed:
                raise SystemExit(f"base-integrity violation: file outside soft-fork allowlist: {{p}}")
            touched.append(p)
    elif line.startswith(("--- ", "+++ ")):
        target = line[4:].split("\\t", 1)[0].strip()
        if target == "/dev/null":
            continue
        if target.startswith(("a/", "b/")):
            target = target[2:]
        if ".." in target.split("/") or target.startswith("/") or target not in allowed:
            raise SystemExit(f"base-integrity violation: file outside soft-fork allowlist: {{target}}")
        touched.append(target)
    elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
        body = line[1:]
        for pat in (
            r"\\b(CheckProofOfWork|VerifyScript|EvalScript|CheckSchnorrSignature|GetBlockSubsidy|MAX_MONEY)\\b",
            r"\\b(__asm__|asm\\s*\\(|return\\s+true\\s*;)\\b",
        ):
            if re.search(pat, body):
                raise SystemExit(f"base-integrity violation: forbidden consensus pattern in delta hunk")
if not touched:
    raise SystemExit("base-integrity violation: empty delta.patch")
print(f"delta-audit: OK ({{len(set(touched))}} allowlisted soft-fork files)")
PY
}}

fetch_pinned_hashfun() {{
  local work="$1"
  local tgz="$work/hashfun-{hf_ver_bare}.tgz"
  mkdir -p "$work"
  if [ ! -f "$tgz" ]; then
    curl -fsSL "$HASHFUN_URL" -o "$tgz"
  fi
  local got
  got="$(sha256_file "$tgz")"
  if [ "$got" != "$HASHFUN_SHA256" ]; then
    rm -f "$tgz"
    echo "build-4platforms: REFUSED hashfun tarball (got $got, expected $HASHFUN_SHA256)" >&2
    exit 1
  fi
  echo "hashfun-pin: OK ($HASHFUN_SHA256)"
}}

scan_binaries_integrity() {{
  local stage_dir="$1"
  local plat="$2"
  python3 - "$stage_dir" "$plat" "$DESCRIPTOR_HASH" "$HASHFUN_SHA256" <<'PY'
import hashlib, json, sys
from pathlib import Path

stage = Path(sys.argv[1])
plat, desc_hash, hf_sha = sys.argv[2], sys.argv[3], sys.argv[4]
manifest_path = stage / "BASE_INTEGRITY.json"
if not manifest_path.is_file():
    raise SystemExit("base-integrity scan failed: missing BASE_INTEGRITY.json")
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("descriptor_hash") != desc_hash:
    raise SystemExit("base-integrity scan failed: descriptor_hash mismatch")
if manifest.get("hashfun_sha256") != hf_sha:
    raise SystemExit("base-integrity scan failed: hashfun_sha256 mismatch")
if manifest.get("mining_off_by_default") is not True:
    raise SystemExit("base-integrity scan failed: mining_off_by_default must be true")
if manifest.get("platform") != plat:
    raise SystemExit("base-integrity scan failed: platform mismatch")
for rel, want in sorted((manifest.get("binaries") or {{}}).items()):
    p = stage / rel
    if not p.is_file():
        raise SystemExit(f"base-integrity scan failed: missing binary {{rel}}")
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    if got != want:
        raise SystemExit(f"base-integrity scan failed: {{rel}} tampered ({{got}} != {{want}})")
print(f"base-integrity-scan[{{plat}}]: OK ({{len(manifest.get('binaries') or {{}})}} binaries verified)")
PY
}}

pack_deterministic_tar() {{
  local src_dir="$1"
  local plat="$2"
  local archive="$3"
  mkdir -p "$(dirname "$archive")"
  if tar --version 2>/dev/null | grep -qi gnu; then
    tar --sort=name --mtime="@${{SOURCE_DATE_EPOCH}}" --owner=0 --group=0 --numeric-owner \\
      -C "$src_dir" -cf - "$plat" | gzip -n -9 > "$archive"
  else
    COPYFILE_DISABLE=1 tar -C "$src_dir" -cf - "$plat" | gzip -n -9 > "$archive"
  fi
}}

build_target() {{
  local plat="$1"
  local work="$OUT_DIR/work/$plat"
  local stage="$OUT_DIR/stage/$plat"
  local archive="$OUT_DIR/${{FORK_SLUG}}-node-${{plat}}.tar.gz"
  echo "== [$FORK_TICKER] building target: $plat (pow=$POW_MODE, mining=OFF)"
  if [ "$DRY_RUN" = "1" ]; then
    echo "DRY_RUN: would clone $INQUISITION_REPO@$INQUISITION_TAG, apply delta.patch, verify hashfun ($HASHFUN_SHA256), build ord ($ORD_TAG), scan binaries, and pack $archive"
    return 0
  fi

  mkdir -p "$work" "$stage/bin" "$stage/conf"
  fetch_pinned_hashfun "$work"

  if [ ! -d "$work/bitcoin" ]; then
    git clone --depth 1 --branch "$INQUISITION_TAG" "$INQUISITION_REPO" "$work/bitcoin"
  fi
  (
    cd "$work/bitcoin"
    if git apply --reverse --check "$KIT_ROOT/delta.patch" 2>/dev/null; then
      echo "delta.patch already applied on $INQUISITION_TAG"
    elif git apply --check "$KIT_ROOT/delta.patch"; then
      git apply "$KIT_ROOT/delta.patch"
    else
      echo "build-4platforms: REFUSED — delta.patch failed to apply cleanly on $INQUISITION_TAG" >&2
      exit 1
    fi
    cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DBUILD_TESTS=OFF -DENABLE_WALLET=ON
    cmake --build build --target bitcoind bitcoin-cli
  )

  if [ ! -d "$work/ord" ]; then
    git clone --depth 1 --branch "$ORD_TAG" "$ORD_REPO" "$work/ord"
  fi
  (
    cd "$work/ord"
    if git apply --reverse --check "$KIT_ROOT/ord/ord-fork.patch" 2>/dev/null; then
      echo "ord-fork.patch already applied on ord $ORD_TAG"
    elif git apply --check "$KIT_ROOT/ord/ord-fork.patch"; then
      git apply "$KIT_ROOT/ord/ord-fork.patch"
    else
      echo "build-4platforms: REFUSED — ord/ord-fork.patch failed to apply cleanly on ord $ORD_TAG" >&2
      exit 1
    fi
    cargo build --release
  )

  local ext=""
  [ "$plat" = "windows-x86_64" ] && ext=".exe"
  cp "$work/bitcoin/build/bin/bitcoind${{ext}}" "$stage/bin/${{FORK_SLUG}}d${{ext}}"
  cp "$work/bitcoin/build/bin/bitcoin-cli${{ext}}" "$stage/bin/${{FORK_SLUG}}-cli${{ext}}"
  cp "$work/ord/target/release/ord${{ext}}" "$stage/bin/ord${{ext}}"
  cp "$KIT_ROOT/descriptor.json" "$stage/descriptor.json"
  cp "$KIT_ROOT/seed/fork.conf" "$stage/conf/fork.conf"
  printf '%s\n' "$plat" > "$stage/PLATFORM"

  python3 - "$stage" "$plat" "$FORK_SLUG" "$ext" "$DESCRIPTOR_HASH" "$DELTA_HASH" "$HASHFUN_SHA256" <<'PY'
import hashlib, json, sys
from pathlib import Path

stage, plat, slug, ext, desc_hash, delta_hash, hf_sha = sys.argv[1:8]
root = Path(stage)
bins = {{}}
for name in (f"bin/{{slug}}d{{ext}}", f"bin/{{slug}}-cli{{ext}}", f"bin/ord{{ext}}"):
    bins[name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
doc = {{
    "schema": "qwfork/base-integrity/1",
    "platform": plat,
    "descriptor_hash": desc_hash,
    "delta_hash": delta_hash,
    "inquisition_version": "{inq_ver}",
    "hashfun_sha256": hf_sha,
    "mining_off_by_default": True,
    "binaries": bins,
}}
(root / "BASE_INTEGRITY.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
PY

  scan_binaries_integrity "$stage" "$plat"
  pack_deterministic_tar "$OUT_DIR/stage" "$plat" "$archive"
  echo "packed: $archive ($(sha256_file "$archive"))"
}}

verify_kit_inputs
if [ "$VERIFY_BASE_ONLY" = "1" ]; then
  echo "build-4platforms: base and kit inputs verified (mining=OFF)"
  exit 0
fi

if [ "$DRY_RUN" = "0" ]; then
  mkdir -p "$OUT_DIR"
fi
SELECTED=()
if [ "$TARGET" = "all" ]; then
  SELECTED=("${{PLATFORMS[@]}}")
else
  FOUND=0
  for p in "${{PLATFORMS[@]}}"; do
    if [ "$p" = "$TARGET" ]; then
      FOUND=1
      SELECTED=("$p")
      break
    fi
  done
  if [ "$FOUND" != "1" ]; then
    echo "build-4platforms: unsupported target '$TARGET' (expected: ${{PLATFORMS[*]}})" >&2
    exit 2
  fi
fi

for plat in "${{SELECTED[@]}}"; do
  build_target "$plat"
done

if [ "$DRY_RUN" = "0" ]; then
  (
    cd "$OUT_DIR"
    : > SHA256SUMS.tmp
    for plat in "${{PLATFORMS[@]}}"; do
      f="${{FORK_SLUG}}-node-${{plat}}.tar.gz"
      if [ -f "$f" ]; then
        printf '%s  %s\n' "$(sha256_file "$f")" "$f" >> SHA256SUMS.tmp
      fi
    done
    LC_ALL=C sort -k2,2 SHA256SUMS.tmp > SHA256SUMS
    rm -f SHA256SUMS.tmp
  )
  echo "== wrote $OUT_DIR/SHA256SUMS"
fi
"""


def render_verify_release_sh(ctx: dict) -> str:
    """Render deterministic release + kit verification script (build/verify-release.sh)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    hf_sha = ctx["base"]["hashfun_sha256"]
    desc_hash = ctx["descriptor_hash"]
    btc_h = ctx["anchors"]["btc"]["height"]
    btc_hash = ctx["anchors"]["btc"]["hash"]
    qwen_h = ctx["anchors"]["qwen"]["height"]
    qwen_hash = ctx["anchors"]["qwen"]["hash"]

    return f"""#!/usr/bin/env bash
# Deterministic verifier for the {ctx['name']} ({ticker}) fork kit and 4-platform release artifacts.
# Fails closed (exit 1) on any checksum mismatch, missing platform, tampering, or armed mining.
set -euo pipefail

KIT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORK_TICKER="{ticker}"
FORK_SLUG="{slug}"
DESCRIPTOR_HASH="{desc_hash}"
HASHFUN_SHA256="{hf_sha}"
BTC_ANCHOR_HEIGHT="{btc_h}"
BTC_ANCHOR_HASH="{btc_hash}"
QWEN_ANCHOR_HEIGHT="{qwen_h}"
QWEN_ANCHOR_HASH="{qwen_hash}"
PLATFORMS=(linux-x86_64 linux-aarch64 darwin-arm64 windows-x86_64)

MODE="kit"
RELEASE_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --kit-only)
      MODE="kit"
      shift
      ;;
    --release-dir)
      MODE="release"
      RELEASE_DIR="${{2:-}}"
      shift 2
      ;;
    -h|--help)
      echo "usage: build/verify-release.sh [--kit-only | --release-dir DIR]"
      exit 0
      ;;
    *)
      echo "verify-release: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

sha256_file() {{
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{{print $1}}'
  else
    shasum -a 256 "$1" | awk '{{print $1}}'
  fi
}}

verify_sums_file() {{
  local root="$1"
  local sums="$2"
  [ -f "$sums" ] || {{ echo "verify-release: missing $sums" >&2; exit 1; }}
  local count=0
  while IFS= read -r line || [ -n "$line" ]; do
    [ -z "$line" ] && continue
    local want="${{line%%  *}}"
    local rel="${{line#*  }}"
    if [ "$want" = "$line" ] || [ "${{#want}}" != "64" ]; then
      echo "verify-release: malformed SHA256SUMS line: $line" >&2
      exit 1
    fi
    if [ ! -f "$root/$rel" ]; then
      echo "verify-release: missing file referenced in SHA256SUMS: $rel" >&2
      exit 1
    fi
    local got
    got="$(sha256_file "$root/$rel")"
    if [ "$got" != "$want" ]; then
      echo "verify-release: CHECKSUM MISMATCH for $rel (got $got, expected $want)" >&2
      exit 1
    fi
    count=$((count + 1))
  done < "$sums"
  [ "$count" -gt 0 ] || {{ echo "verify-release: empty $sums" >&2; exit 1; }}
  echo "verify-release: verified $count checksums in $sums"
}}

verify_sums_file "$KIT_ROOT" "$KIT_ROOT/SHA256SUMS"

# Verify descriptor anchors, pinned base, and mining-off invariant
python3 - "$KIT_ROOT" "$DESCRIPTOR_HASH" "$HASHFUN_SHA256" "$BTC_ANCHOR_HEIGHT" "$BTC_ANCHOR_HASH" "$QWEN_ANCHOR_HEIGHT" "$QWEN_ANCHOR_HASH" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
want_desc, want_hf, btc_h, btc_hash, qwen_h, qwen_hash = sys.argv[2:8]
manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
desc = json.loads((root / "descriptor.json").read_text(encoding="utf-8"))
if manifest.get("descriptor_hash") != want_desc:
    raise SystemExit("verify-release: manifest descriptor_hash mismatch")
if (manifest.get("base") or {{}}).get("hashfun_sha256") != want_hf:
    raise SystemExit("verify-release: manifest hashfun_sha256 mismatch")
if (manifest.get("security") or {{}}).get("mining_off_by_default") is not True:
    raise SystemExit("verify-release: mining_off_by_default is not true")
if (desc.get("mining") or {{}}).get("enabled") is not False:
    raise SystemExit("verify-release: descriptor mining.enabled must be false")
anchors = manifest.get("anchors") or {{}}
if str((anchors.get("btc") or {{}}).get("height")) != btc_h or (anchors.get("btc") or {{}}).get("hash") != btc_hash:
    raise SystemExit("verify-release: BTC anchor mismatch")
if str((anchors.get("qwen") or {{}}).get("height")) != qwen_h or (anchors.get("qwen") or {{}}).get("hash") != qwen_hash:
    raise SystemExit("verify-release: QWEN anchor mismatch")
print("verify-release: kit manifest, anchors, base pin, and mining-off invariant OK")
PY

if [ "$MODE" = "release" ]; then
  [ -d "$RELEASE_DIR" ] || {{ echo "verify-release: missing release dir $RELEASE_DIR" >&2; exit 1; }}
  verify_sums_file "$RELEASE_DIR" "$RELEASE_DIR/SHA256SUMS"
  for plat in "${{PLATFORMS[@]}}"; do
    archive="${{FORK_SLUG}}-node-${{plat}}.tar.gz"
    if ! grep -q "  ${{archive}}$" "$RELEASE_DIR/SHA256SUMS"; then
      echo "verify-release: missing required platform archive in SHA256SUMS: $archive" >&2
      exit 1
    fi
  done
  echo "verify-release: all 4 platforms verified in $RELEASE_DIR"
fi
"""


def render_release_workflow_yml(ctx: dict) -> str:
    """Render .github/workflows/release-fork.yml (valid YAML, 4 platforms, base-integrity scan, SHA256SUMS)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    inq_ver = ctx["base"]["inquisition_version"]
    hf_repo = ctx["base"]["hashfun_repo"]
    hf_ver = ctx["base"]["hashfun_version"]
    hf_sha = ctx["base"]["hashfun_sha256"]
    desc_hash = ctx["descriptor_hash"]
    delta_hash = ctx["delta_hash"]

    return f"""# Deterministic 4-platform release workflow for {ctx['name']} ({ticker}).
# Applies ONLY the declared soft-fork delta on pinned Bitcoin Inquisition {inq_ver} + {hf_repo} {hf_ver}.
# Runs base-integrity binary scan before publishing and emits deterministic SHA256SUMS.
# Mining is OFF by default (MINING_ENABLED=0, gen=0, mine=0).
name: release-{slug}

on:
  workflow_dispatch:
  push:
    tags:
      - "v*"

permissions:
  contents: write
  id-token: write
  attestations: write

concurrency:
  group: release-{slug}-${{{{ github.ref }}}}
  cancel-in-progress: false

env:
  FORK_TICKER: "{ticker}"
  FORK_SLUG: "{slug}"
  DESCRIPTOR_HASH: "{desc_hash}"
  DELTA_HASH: "{delta_hash}"
  INQUISITION_VERSION: "{inq_ver}"
  HASHFUN_REPO: "{hf_repo}"
  HASHFUN_VERSION: "{hf_ver}"
  HASHFUN_SHA256: "{hf_sha}"
  MINING_ENABLED: "0"
  FORK_GEN: "0"

jobs:
  verify-delta:
    runs-on: ubuntu-24.04
    steps:
      - name: Checkout fork kit
        uses: actions/checkout@v4
      - name: Verify kit SHA256SUMS and soft-fork delta constraints
        shell: bash
        run: |
          set -euo pipefail
          bash build/verify-release.sh --kit-only
          bash build/build-4platforms.sh --verify-base-only

  build:
    needs: verify-delta
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: ubuntu-24.04
            plat: linux-x86_64
          - os: ubuntu-24.04-arm
            plat: linux-aarch64
          - os: macos-15
            plat: darwin-arm64
          - os: windows-2022
            plat: windows-x86_64
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 180
    steps:
      - name: Checkout fork kit
        uses: actions/checkout@v4
      - name: Build node + ord from pinned Inquisition {inq_ver} + hashfun base and soft-fork delta
        shell: bash
        run: |
          set -euo pipefail
          bash build/build-4platforms.sh --target "${{{{ matrix.plat }}}}" --out dist
      - name: Base-integrity binary scan before publishing
        shell: bash
        run: |
          set -euo pipefail
          test -f "dist/{slug}-node-${{{{ matrix.plat }}}}.tar.gz"
          test -f "dist/stage/${{{{ matrix.plat }}}}/BASE_INTEGRITY.json"
          python3 - "dist/stage/${{{{ matrix.plat }}}}" "${{{{ matrix.plat }}}}" <<'PY'
          import hashlib, json, os, sys
          from pathlib import Path
          stage, plat = Path(sys.argv[1]), sys.argv[2]
          m = json.loads((stage / "BASE_INTEGRITY.json").read_text(encoding="utf-8"))
          assert m["platform"] == plat, "platform mismatch"
          assert m["descriptor_hash"] == os.environ["DESCRIPTOR_HASH"], "descriptor_hash mismatch"
          assert m["hashfun_sha256"] == os.environ["HASHFUN_SHA256"], "hashfun_sha256 mismatch"
          assert m["mining_off_by_default"] is True, "mining must be OFF by default"
          for rel, want in m["binaries"].items():
              got = hashlib.sha256((stage / rel).read_bytes()).hexdigest()
              assert got == want, f"binary tampered: {{rel}}"
          print(f"CI base-integrity scan PASSED for {{plat}}")
          PY
      - name: Attest build provenance
        uses: actions/attest-build-provenance@v2
        with:
          subject-path: "dist/{slug}-node-${{{{ matrix.plat }}}}.tar.gz"
      - name: Upload platform tarball
        uses: actions/upload-artifact@v4
        with:
          name: "{slug}-node-${{{{ matrix.plat }}}}"
          if-no-files-found: error
          path: "dist/{slug}-node-${{{{ matrix.plat }}}}.tar.gz"

  release:
    needs: build
    runs-on: ubuntu-24.04
    steps:
      - name: Checkout fork kit
        uses: actions/checkout@v4
      - name: Download all 4 platform artifacts
        uses: actions/download-artifact@v4
        with:
          path: release-dist
          merge-multiple: true
      - name: Generate deterministic SHA256SUMS and verify all 4 platforms
        shell: bash
        run: |
          set -euo pipefail
          cd release-dist
          LC_ALL=C sha256sum \\
            "{slug}-node-darwin-arm64.tar.gz" \\
            "{slug}-node-linux-aarch64.tar.gz" \\
            "{slug}-node-linux-x86_64.tar.gz" \\
            "{slug}-node-windows-x86_64.tar.gz" | LC_ALL=C sort -k2,2 > SHA256SUMS
          cd ..
          bash build/verify-release.sh --release-dir release-dist
      - name: Publish GitHub Release
        uses: softprops/action-gh-release@v2
        with:
          files: |
            release-dist/{slug}-node-linux-x86_64.tar.gz
            release-dist/{slug}-node-linux-aarch64.tar.gz
            release-dist/{slug}-node-darwin-arm64.tar.gz
            release-dist/{slug}-node-windows-x86_64.tar.gz
            release-dist/SHA256SUMS
            descriptor.json
            MANIFEST.json
"""
