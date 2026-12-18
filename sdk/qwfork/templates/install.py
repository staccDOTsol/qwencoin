"""One-command cross-platform installer template (install.sh)."""
from __future__ import annotations


def render_install_sh(ctx: dict) -> str:
    """Render install.sh with 4-platform auto-detect, SHA256SUMS + descriptor/anchor verification, and mining OFF by default."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    name = ctx["name"]
    hf_repo = ctx["base"]["hashfun_repo"]
    hf_ver = ctx["base"]["hashfun_version"]
    hf_sha = ctx["base"]["hashfun_sha256"]
    inq_ver = ctx["base"]["inquisition_version"]
    desc_hash = ctx["descriptor_hash"]
    desc_file_sha = ctx["descriptor_file_sha256"]
    delta_hash = ctx["delta_hash"]
    p2p_port = ctx["p2p_port"]
    rpc_port = ctx["rpc_port"]
    ord_port = ctx["ord_port"]
    pages_port = ctx["pages_port"]
    magic = ctx["magic"]
    btc_h = ctx["anchors"]["btc"]["height"]
    btc_hash = ctx["anchors"]["btc"]["hash"]
    qwen_h = ctx["anchors"]["qwen"]["height"]
    qwen_hash = ctx["anchors"]["qwen"]["hash"]

    return f"""#!/usr/bin/env bash
# {name} ({ticker}) one-command node installer.
#
#   curl -fsSL <release-base>/install.sh | bash
#
# Platforms: linux-x86_64, linux-aarch64, darwin-arm64, windows-x86_64
# Security invariants:
#   - Downloads release tarball + SHA256SUMS and REFUSES any tampered binary.
#   - Verifies exact descriptor.json SHA-256, canonical descriptor_hash, pinned hashfun ({hf_repo} {hf_ver}), and BTC/QWEN anchors.
#   - Mining is OFF by default (mine=0, gen=0, MINING_ENABLED=0). No auto-miner.
#   - Relay holds no key and spends nothing (QWG_RELAY_PAY=0).

main() {{
  set -euo pipefail

  FORK_TICKER="{ticker}"
  FORK_SLUG="{slug}"
  FORK_HRP="{ctx['hrp']}"
  DESCRIPTOR_HASH="{desc_hash}"
  DESCRIPTOR_FILE_SHA256="{desc_file_sha}"
  DELTA_HASH="{delta_hash}"
  INQUISITION_VERSION="{inq_ver}"
  HASHFUN_REPO="{hf_repo}"
  HASHFUN_VERSION="{hf_ver}"
  HASHFUN_SHA256="{hf_sha}"
  BTC_ANCHOR_HEIGHT="{btc_h}"
  BTC_ANCHOR_HASH="{btc_hash}"
  QWEN_ANCHOR_HEIGHT="{qwen_h}"
  QWEN_ANCHOR_HASH="{qwen_hash}"
  FORK_P2P_PORT="${{FORK_P2P_PORT:-{p2p_port}}}"
  FORK_RPC_PORT="${{FORK_RPC_PORT:-{rpc_port}}}"
  FORK_ORD_PORT="${{FORK_ORD_PORT:-{ord_port}}}"
  FORK_PAGES_PORT="${{FORK_PAGES_PORT:-{pages_port}}}"
  FORK_MAGIC="{magic}"

  # Mining is strictly OFF by default; installer never arms mining.
  MINING_ENABLED=0
  FORK_MINE=0
  FORK_GEN=0
  if [ "${{AUTO_MINE:-0}}" != "0" ] || [ "${{ARM_MINING:-0}}" != "0" ]; then
    echo "{slug}: refusing to arm mining during install (mining is OFF by default; configure explicitly after human review)" >&2
    exit 1
  fi

  sha256_file() {{
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$1" | awk '{{print $1}}'
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 "$1" | awk '{{print $1}}'
    else
      echo "{slug}: sha256sum or shasum is required to verify binaries" >&2
      exit 1
    fi
  }}

  detect_platform() {{
    local os_raw arch_raw os_norm arch_norm
    os_raw="${{FORK_OVERRIDE_OS:-$(uname -s)}}"
    arch_raw="${{FORK_OVERRIDE_ARCH:-$(uname -m)}}"
    case "$(printf '%s' "$os_raw" | tr 'A-Z' 'a-z')" in
      linux*) os_norm="linux" ;;
      darwin*) os_norm="darwin" ;;
      mingw*|msys*|cygwin*|windows*) os_norm="windows" ;;
      *) echo "{slug}: unsupported OS '$os_raw' (supported: linux-x86_64, linux-aarch64, darwin-arm64, windows-x86_64)" >&2; exit 1 ;;
    esac
    case "$(printf '%s' "$arch_raw" | tr 'A-Z' 'a-z')" in
      x86_64|amd64) arch_norm="x86_64" ;;
      aarch64|arm64) arch_norm="aarch64" ;;
      *) echo "{slug}: unsupported architecture '$arch_raw'" >&2; exit 1 ;;
    esac
    if [ "$os_norm" = "darwin" ] && [ "$arch_norm" = "aarch64" ]; then
      printf '%s\n' "darwin-arm64"
    elif [ "$os_norm" = "linux" ] && [ "$arch_norm" = "x86_64" ]; then
      printf '%s\n' "linux-x86_64"
    elif [ "$os_norm" = "linux" ] && [ "$arch_norm" = "aarch64" ]; then
      printf '%s\n' "linux-aarch64"
    elif [ "$os_norm" = "windows" ] && [ "$arch_norm" = "x86_64" ]; then
      printf '%s\n' "windows-x86_64"
    else
      echo "{slug}: no node build for ${{os_norm}}-${{arch_norm}} (supported: linux-x86_64, linux-aarch64, darwin-arm64, windows-x86_64)" >&2
      exit 1
    fi
  }}

  verify_archive_against_sums() {{
    local archive_path="$1"
    local sums_path="$2"
    local archive_name want got
    archive_name="$(basename "$archive_path")"
    [ -f "$archive_path" ] || {{ echo "{slug}: archive not found: $archive_path" >&2; exit 1; }}
    [ -f "$sums_path" ] || {{ echo "{slug}: SHA256SUMS not found: $sums_path" >&2; exit 1; }}
    want="$(awk -v f="$archive_name" '$2 == f {{print $1; exit}}' "$sums_path")"
    if [ -z "$want" ] || [ "${{#want}}" != "64" ]; then
      echo "{slug}: REFUSED — $archive_name is not listed with a valid 64-hex digest in SHA256SUMS" >&2
      exit 1
    fi
    got="$(sha256_file "$archive_path")"
    if [ "$got" != "$want" ]; then
      echo "{slug}: REFUSED TAMPERED BINARY — $archive_name sha256=$got does not match SHA256SUMS=$want" >&2
      exit 1
    fi
    echo "{slug}: SHA256SUMS verified OK ($archive_name = $got)"
  }}

  verify_descriptor_anchors() {{
    local desc_path="$1"
    [ -f "$desc_path" ] || {{ echo "{slug}: descriptor.json missing: $desc_path" >&2; exit 1; }}
    python3 - "$desc_path" "$DESCRIPTOR_HASH" "$DESCRIPTOR_FILE_SHA256" "$FORK_TICKER" "$INQUISITION_VERSION" "$HASHFUN_SHA256" "$BTC_ANCHOR_HEIGHT" "$BTC_ANCHOR_HASH" "$QWEN_ANCHOR_HEIGHT" "$QWEN_ANCHOR_HASH" <<'PY'
import hashlib, json, sys
from pathlib import Path

(
    desc_path,
    want_desc,
    want_file_sha,
    want_ticker,
    want_inq,
    want_hf,
    btc_h,
    btc_hash,
    qwen_h,
    qwen_hash,
) = sys.argv[1:11]

raw_bytes = Path(desc_path).read_bytes()
got_file_sha = hashlib.sha256(raw_bytes).hexdigest()
if got_file_sha != want_file_sha:
    raise SystemExit(f"REFUSED: descriptor.json file sha256 mismatch ({{got_file_sha}} != {{want_file_sha}})")

try:
    raw = json.loads(raw_bytes.decode("utf-8"))
except (UnicodeDecodeError, ValueError) as exc:
    raise SystemExit(f"REFUSED: descriptor.json is invalid UTF-8/JSON: {{exc}}")

if not isinstance(raw, dict):
    raise SystemExit("REFUSED: descriptor.json must be a JSON object")

canon = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
got_desc = hashlib.sha256(canon).hexdigest()
if got_desc != want_desc:
    raise SystemExit(f"REFUSED: canonical descriptor_hash mismatch ({{got_desc}} != {{want_desc}})")

if str(raw.get("ticker") or "").upper() != want_ticker:
    raise SystemExit(f"REFUSED: descriptor ticker mismatch (got {{raw.get('ticker')!r}}, expected {{want_ticker!r}})")

if (raw.get("mining") or {{}}).get("enabled") is not False:
    raise SystemExit("REFUSED: descriptor attempts to enable mining")

iss = raw.get("issuance") or {{}}
if type(iss.get("premint")) is not int or iss.get("premint") != 0:
    raise SystemExit(f"REFUSED: descriptor issuance.premint must be 0 (got {{iss.get('premint')!r}})")

base_obj = raw.get("base") or {{}}
if str(base_obj.get("inquisition_version") or "") != want_inq:
    raise SystemExit(f"REFUSED: base.inquisition_version mismatch (got {{base_obj.get('inquisition_version')!r}}, expected {{want_inq!r}})")

base_pkg = str(base_obj.get("hashfun_pkg") or "")
if want_hf not in base_pkg:
    raise SystemExit("REFUSED: descriptor hashfun_pkg does not match pinned SHA-256")

anchors = raw.get("anchors") or {{}}
for label, want_h, want_bh in (("btc", int(btc_h), btc_hash), ("qwen", int(qwen_h), qwen_hash)):
    a = anchors.get(label) or {{}}
    if int(a.get("height", -1)) != want_h:
        raise SystemExit(f"REFUSED: {{label}} anchor height mismatch")
    hdr_hex = str(a.get("header") or "")
    if len(hdr_hex) != 160:
        raise SystemExit(f"REFUSED: {{label}} anchor header is not 80 bytes")
    hdr = bytes.fromhex(hdr_hex)
    got_bh = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()[::-1].hex()
    if got_bh != want_bh:
        raise SystemExit(f"REFUSED: {{label}} anchor header hash mismatch ({{got_bh}} != {{want_bh}})")

print("descriptor+anchors+base-pin: OK")
PY
  }}

  write_safe_config() {{
    local dir="$1"
    mkdir -p "$dir/conf" "$dir/data"
    # Quoted heredoc prevents any shell expansion in fork metadata comments.
    cat > "$dir/conf/fork.conf" <<'EOF'
# {name} ({ticker}) node configuration written by install.sh
# Mining is OFF by default (mine=0, gen=0).
server=1
listen=1
txindex=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
gen=0
mine=0
EOF
    printf 'port=%s\nrpcport=%s\n' "$FORK_P2P_PORT" "$FORK_RPC_PORT" >> "$dir/conf/fork.conf"

    cat > "$dir/local.env" <<EOF
FORK_TICKER=${{FORK_TICKER}}
FORK_SLUG=${{FORK_SLUG}}
FORK_HRP=${{FORK_HRP}}
DESCRIPTOR_HASH=${{DESCRIPTOR_HASH}}
DESCRIPTOR_FILE_SHA256=${{DESCRIPTOR_FILE_SHA256}}
HASHFUN_SHA256=${{HASHFUN_SHA256}}
FORK_P2P_PORT=${{FORK_P2P_PORT}}
FORK_RPC_PORT=${{FORK_RPC_PORT}}
FORK_ORD_PORT=${{FORK_ORD_PORT}}
FORK_PAGES_PORT=${{FORK_PAGES_PORT}}
FORK_MAGIC=${{FORK_MAGIC}}
MINING_ENABLED=0
FORK_MINE=0
FORK_GEN=0
QWG_RELAY=1
QWG_RELAY_PAY=0
BASE_INTEGRITY_GATE=1
EOF
  }}

  # Offline verification & dry-run helpers for auditing and tests
  if [ "${{1:-}}" = "--detect-platform" ]; then
    detect_platform
    exit 0
  fi
  if [ "${{1:-}}" = "--verify-archive" ]; then
    [ $# -ge 3 ] || {{ echo "usage: install.sh --verify-archive <archive.tar.gz> <SHA256SUMS>" >&2; exit 2; }}
    verify_archive_against_sums "$2" "$3"
    exit 0
  fi
  if [ "${{1:-}}" = "--verify-descriptor" ]; then
    [ $# -ge 2 ] || {{ echo "usage: install.sh --verify-descriptor <descriptor.json>" >&2; exit 2; }}
    verify_descriptor_anchors "$2"
    exit 0
  fi

  command -v curl >/dev/null 2>&1 || {{ echo "{slug}: curl is required" >&2; exit 1; }}
  PLAT="$(detect_platform)"
  DIR="${{FORK_DIR:-$PWD/{slug}}}"

  if grep -qi microsoft /proc/version 2>/dev/null; then
    case "$DIR" in
      /mnt/[a-z]/*)
        echo "{slug}: $DIR is on the Windows host drive (slow under WSL2); run from your Linux home (cd ~)" >&2
        exit 1
        ;;
    esac
  fi

  GITHUB_REPO="${{FORK_GITHUB_REPO:-staccDOTsol/{slug}}}"
  RELEASE_BASE="${{FORK_RELEASE_BASE:-https://github.com/${{GITHUB_REPO}}/releases/latest/download}}"
  ARCHIVE_NAME="${{FORK_SLUG}}-node-${{PLAT}}.tar.gz"
  ARCHIVE_URL="${{FORK_NODE_URL:-${{RELEASE_BASE}}/${{ARCHIVE_NAME}}}}"
  SUMS_URL="${{FORK_SUMS_URL:-${{RELEASE_BASE}}/SHA256SUMS}}"
  DESC_URL="${{FORK_DESC_URL:-${{RELEASE_BASE}}/descriptor.json}}"

  mkdir -p "$DIR/downloads" "$DIR/node"
  echo "== {slug}: platform $PLAT (mining OFF by default: mine=0, gen=0)"
  curl -fsSL "$SUMS_URL" -o "$DIR/downloads/SHA256SUMS"
  curl -fsSL "$DESC_URL" -o "$DIR/downloads/descriptor.json"
  verify_descriptor_anchors "$DIR/downloads/descriptor.json"

  curl -fsSL "$ARCHIVE_URL" -o "$DIR/downloads/${{ARCHIVE_NAME}}"
  if ! verify_archive_against_sums "$DIR/downloads/${{ARCHIVE_NAME}}" "$DIR/downloads/SHA256SUMS"; then
    rm -f "$DIR/downloads/${{ARCHIVE_NAME}}"
    exit 1
  fi

  tar -xzf "$DIR/downloads/${{ARCHIVE_NAME}}" -C "$DIR/node"
  [ -f "$DIR/node/$PLAT/PLATFORM" ] || {{ echo "{slug}: unpacked archive missing PLATFORM marker" >&2; exit 1; }}
  cp "$DIR/downloads/descriptor.json" "$DIR/descriptor.json"
  write_safe_config "$DIR"

  echo "== {slug}: installed verified node for $PLAT into $DIR"
  echo "   config: $DIR/conf/fork.conf (gen=0, mine=0 — mining OFF by default)"
  echo "   ports : p2p=$FORK_P2P_PORT rpc=$FORK_RPC_PORT ord=$FORK_ORD_PORT pages=$FORK_PAGES_PORT"
}}

main "$@"
"""
