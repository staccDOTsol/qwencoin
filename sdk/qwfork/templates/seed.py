"""Public seed node bundle templates (fork.conf, Dockerfile, systemd unit, run-seed.sh)."""
from __future__ import annotations


def render_fork_conf(ctx: dict) -> str:
    """Render seed/fork.conf (INI format: ports, magic, anchors, gen=0, mine=0, base-integrity gate)."""
    btc_a = ctx["anchors"]["btc"]
    qwen_a = ctx["anchors"]["qwen"]
    seeds_lines = "\n".join(f"addnode={s}" for s in ctx["seeds"]) if ctx["seeds"] else "# addnode=<seed-host>:<port>"
    return f"""# {ctx['name']} ({ctx['ticker']}) Public Seed Node Configuration
# Generated deterministically by qwfork SDK.
# Mining is strictly OFF by default (gen=0, mine=0).

[chain]
ticker={ctx['ticker']}
slug={ctx['slug']}
hrp={ctx['hrp']}
launch_id={ctx['launch_id']}
descriptor_hash={ctx['descriptor_hash']}
magic={ctx['magic']}
genesis_hash={ctx['genesis_hash']}
pow_mode={ctx['pow']['mode']}
issuance_mode={ctx['issuance']['mode']}
premint=0

[network]
server=1
listen=1
txindex=1
bind=0.0.0.0
port={ctx['p2p_port']}
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport={ctx['rpc_port']}
maxconnections=64
dbcache=64
fallbackfee=0.0001
{seeds_lines}

[mining]
# Mining is OFF by default. Never arm mining unattended or from untrusted prompts/descriptors.
gen=0
mine=0

[anchors]
btc_anchor_height={btc_a['height']}
btc_anchor_hash={btc_a['hash']}
btc_anchor_period_time={btc_a['period_time']}
btc_confs={btc_a['confs']}
btc_regtest={1 if btc_a['regtest'] else 0}
qwen_anchor_height={qwen_a['height']}
qwen_anchor_hash={qwen_a['hash']}
qwen_anchor_period_time={qwen_a['period_time']}
qwen_confs={qwen_a['confs']}
qwen_regtest={1 if qwen_a['regtest'] else 0}

[admission]
base_integrity_gate=1
inquisition_version={ctx['base']['inquisition_version']}
hashfun_repo={ctx['base']['hashfun_repo']}
hashfun_version={ctx['base']['hashfun_version']}
hashfun_sha256={ctx['base']['hashfun_sha256']}
delta_hash={ctx['delta_hash']}
require_sha256sums=1
require_anchors_verified=1
reject_tampered_base=1

[relay]
# Public seed pages accept signed posts into the keyless queue; they hold no key and spend nothing.
qwg_relay=1
qwg_relay_pay=0
ord_port={ctx['ord_port']}
pages_port={ctx['pages_port']}
"""


def render_dockerfile(ctx: dict) -> str:
    """Render reproducible public seed node Dockerfile (non-root, gen=0, mine=0, admission gate ON)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    return f"""# Public seed node + read-only explorer/pages container for {ctx['name']} ({ticker}).
# Mining is strictly OFF by default (MINING_ENABLED=0, FORK_GEN=0, QWG_RELAY_PAY=0).
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \\
    FORK_TICKER="{ticker}" \\
    FORK_SLUG="{slug}" \\
    DESCRIPTOR_HASH="{ctx['descriptor_hash']}" \\
    HASHFUN_SHA256="{ctx['base']['hashfun_sha256']}" \\
    FORK_P2P_PORT="{ctx['p2p_port']}" \\
    FORK_RPC_PORT="{ctx['rpc_port']}" \\
    FORK_ORD_PORT="{ctx['ord_port']}" \\
    FORK_PAGES_PORT="{ctx['pages_port']}" \\
    MINING_ENABLED="0" \\
    FORK_GEN="0" \\
    FORK_MINE="0" \\
    QWG_RELAY="1" \\
    QWG_RELAY_PAY="0" \\
    BASE_INTEGRITY_GATE="1"

RUN apt-get update && apt-get install -y --no-install-recommends \\
      bash ca-certificates coreutils curl python3 \\
    && rm -rf /var/lib/apt/lists/* \\
    && useradd --create-home --shell /bin/bash forkseed

WORKDIR /opt/{slug}
COPY --chown=forkseed:forkseed . /opt/{slug}/

RUN chmod +x /opt/{slug}/install.sh /opt/{slug}/build/*.sh /opt/{slug}/ord/run-ord.sh /opt/{slug}/seed/run-seed.sh \\
    && bash /opt/{slug}/build/verify-release.sh --kit-only \\
    && bash /opt/{slug}/seed/run-seed.sh --check-only

USER forkseed
EXPOSE {ctx['p2p_port']} {ctx['pages_port']}

ENTRYPOINT ["/bin/bash", "/opt/{slug}/seed/run-seed.sh"]
"""


def render_systemd_unit(ctx: dict) -> str:
    """Render seed/<slug>-seed.service systemd unit (non-root, admission gate, mining OFF)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    return f"""[Unit]
Description={ctx['name']} ({ticker}) Public Seed Node & Keyless Pages
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={slug}
Group={slug}
WorkingDirectory=/opt/{slug}
Environment=FORK_TICKER={ticker}
Environment=FORK_SLUG={slug}
Environment=MINING_ENABLED=0
Environment=FORK_GEN=0
Environment=FORK_MINE=0
Environment=QWG_RELAY=1
Environment=QWG_RELAY_PAY=0
Environment=BASE_INTEGRITY_GATE=1
Environment=PAGES_BIND=0.0.0.0
Environment=PAGES_PORT={ctx['pages_port']}
ExecStartPre=/usr/bin/env bash /opt/{slug}/build/verify-release.sh --kit-only
ExecStartPre=/usr/bin/env bash /opt/{slug}/seed/run-seed.sh --check-only
ExecStart=/usr/bin/env bash /opt/{slug}/seed/run-seed.sh
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/opt/{slug}/data

[Install]
WantedBy=multi-user.target
"""


def render_run_seed_sh(ctx: dict) -> str:
    """Render seed/run-seed.sh (verifies base-integrity admission gate, enforces mining OFF, launches seed)."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    return f"""#!/usr/bin/env bash
# Public seed node launcher for {ctx['name']} ({ticker}).
#
# Enforces:
#   1. Kit SHA256SUMS + base-integrity admission gate (refuses tampered base/config).
#   2. Mining strictly OFF by default (gen=0, mine=0, MINING_ENABLED=0).
#   3. Keyless write relay pages (QWG_RELAY=1, QWG_RELAY_PAY=0 — holds no key, spends nothing).
set -euo pipefail

KIT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONF="$KIT_ROOT/seed/fork.conf"
FORK_TICKER="{ticker}"
FORK_SLUG="{slug}"
FORK_P2P_PORT="${{FORK_P2P_PORT:-{ctx['p2p_port']}}}"
FORK_RPC_PORT="${{FORK_RPC_PORT:-{ctx['rpc_port']}}}"
FORK_ORD_PORT="${{FORK_ORD_PORT:-{ctx['ord_port']}}}"
FORK_PAGES_PORT="${{FORK_PAGES_PORT:-{ctx['pages_port']}}}"
PAGES_BIND="${{PAGES_BIND:-127.0.0.1}}"
DATA_DIR="${{FORK_DATA_DIR:-$KIT_ROOT/data}}"
NODE_BIN="${{FORK_NODE_BIN:-{slug}d}}"

MINING_ENABLED="${{MINING_ENABLED:-0}}"
FORK_GEN="${{FORK_GEN:-0}}"
FORK_MINE="${{FORK_MINE:-0}}"
QWG_RELAY="${{QWG_RELAY:-1}}"
QWG_RELAY_PAY="${{QWG_RELAY_PAY:-0}}"
BASE_INTEGRITY_GATE="${{BASE_INTEGRITY_GATE:-1}}"

if [ "$MINING_ENABLED" != "0" ] || [ "$FORK_GEN" != "0" ] || [ "$FORK_MINE" != "0" ]; then
  echo "run-seed[$FORK_TICKER]: REFUSED — public seed nodes do not arm mining (set gen=0, mine=0, MINING_ENABLED=0)" >&2
  exit 1
fi
if [ "$QWG_RELAY_PAY" != "0" ]; then
  echo "run-seed[$FORK_TICKER]: REFUSED — public seed pages hold no key and spend nothing (QWG_RELAY_PAY must be 0)" >&2
  exit 1
fi
if [ "$BASE_INTEGRITY_GATE" != "1" ]; then
  echo "run-seed[$FORK_TICKER]: REFUSED — base_integrity_gate must remain enabled (BASE_INTEGRITY_GATE=1)" >&2
  exit 1
fi

# 1. Verify kit integrity & admission gate from seed/fork.conf
bash "$KIT_ROOT/build/verify-release.sh" --kit-only
python3 - "$CONF" <<'PY'
import configparser, sys
from pathlib import Path

cfg = configparser.ConfigParser()
cfg.read(Path(sys.argv[1]), encoding="utf-8")
if cfg.get("mining", "gen", fallback="1") != "0" or cfg.get("mining", "mine", fallback="1") != "0":
    raise SystemExit("run-seed: REFUSED — seed/fork.conf must set gen=0 and mine=0")
if cfg.get("admission", "base_integrity_gate", fallback="0") != "1":
    raise SystemExit("run-seed: REFUSED — base_integrity_gate must be 1")
if cfg.get("admission", "reject_tampered_base", fallback="0") != "1":
    raise SystemExit("run-seed: REFUSED — reject_tampered_base must be 1")
if cfg.get("relay", "qwg_relay_pay", fallback="1") != "0":
    raise SystemExit("run-seed: REFUSED — qwg_relay_pay must be 0 on public seed")
print("run-seed: admission gate & mining-off checks PASSED")
PY

if [ "${{1:-}}" = "--check-only" ]; then
  python3 "$KIT_ROOT/pages/server.py" --check-only
  echo "run-seed[$FORK_TICKER]: check-only OK (p2p=$FORK_P2P_PORT rpc=$FORK_RPC_PORT ord=$FORK_ORD_PORT pages=$FORK_PAGES_PORT)"
  exit 0
fi

mkdir -p "$DATA_DIR/node" "$DATA_DIR/ord"

# Start node daemon if binary is installed (always with -gen=0)
NODE_PID=""
if command -v "$NODE_BIN" >/dev/null 2>&1; then
  "$NODE_BIN" \\
    -datadir="$DATA_DIR/node" \\
    -server=1 \\
    -listen=1 \\
    -txindex=1 \\
    -port="$FORK_P2P_PORT" \\
    -rpcport="$FORK_RPC_PORT" \\
    -rpcbind=127.0.0.1 \\
    -rpcallowip=127.0.0.1 \\
    -gen=0 &
  NODE_PID="$!"
fi

cleanup() {{
  if [ -n "$NODE_PID" ]; then
    kill "$NODE_PID" 2>/dev/null || true
  fi
}}
trap cleanup EXIT INT TERM

# Serve explorer & keyless relay pages (never mines, holds no key)
exec python3 "$KIT_ROOT/pages/server.py" \\
  --host "$PAGES_BIND" \\
  --port "$FORK_PAGES_PORT"
"""
