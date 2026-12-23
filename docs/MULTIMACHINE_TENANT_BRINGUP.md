# Multi-Machine Tenant Bring-Up Runbook (`Qwencoin` + `aichat.fyi` + `Buzz` Fleet)

Cold-boot recovery and fresh-tenant provisioning guide for every node role in a multi-machine `Qwencoin` + `aichat.fyi` + `Buzz` deployment. All secrets stay in OS keychains, env vars, or local untracked files (never committed).

---

## 1. Fleet Topology & Hardware-to-Model Matrix

| Role / Box | RAM / VRAM | Hero Hugging Face Repo (`staccs/*`) | Quant / Engine Flags | Primary Jobs |
| :--- | :--- | :--- | :--- | :--- |
| **Node 0: Public Hub (`aichat.fyi`)** | RunPod CPU/GPU + `50 GB` persistent volume (`/workspace`) | Pulls code from `staccs/qwencoin` every `10m` | `tools/seed.sh` + `tools/web.py` (`:8080`) | Public `/`, `/v1/*`, `WS /v1/stream`, `WS /v1/workers/connect`, `/buzz`, `/run.sh`, `/lab`, `/infer`, `qwencoind`, `ord`, Tor `.onion` seed |
| **Node 1: 24 GB Mac (`M5 Pro`)** | `24 GB` unified (`14.8 GiB` Metal ceiling) | `staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF` | `IQ4_NL` (`6.29 GiB`), `65536` ctx, `q8_0` KV, MTP `nextn=1` | Dedicated Buzz `:8090` + V5 gateway `:8089` (`T1..T32`) + router `:8099` + `buzz-keepalive` + `qwencoind` + `hf-trending-baker` |
| **Node 2: 36 GB Mac (`M3 Max`)** | `36 GB` unified | `staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin` | `UD-Q3_K_XL`, `llama-b12600+`, `-lzm on` (PLE lazy load), `q8_0` KV | Buzz swarm peer + local heavy reasoning + optional outbound `aichat.fyi` WS worker |
| **Node 3: 126 GB Box (`AMD Z13` / Linux / Win)** | `126 GB+` RAM / ROCm / Vulkan | `staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin` or `staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF` | `UD-Q4_K_XL` / `UD-Q8_K_XL` (`-lzm off`) or `q4k-mtpnative` (`92.31 GiB`) | Primary public GPU worker attached to `wss://aichat.fyi/v1/workers/connect` + Buzz swarm peer + P4I verifier |
| **Node 4: Any Tenant Laptop** | `8 to 16 GB` | `staccs/Qwen3-4B-Instruct-2507-Qwencoin` | `Q4_K_M` via `uvx qwencoin run` | Zero-setup remote chat (`aichat.fyi` / Buzz plugin) graduating to `$0` local inference + ambient rails |

### Canonical Public Endpoints & Repos
- **Core CLI, Gateway, Covenants & Baker**: `https://github.com/staccDOTsol/qwencoin` (`origin/main`)
- **RunPod Live-Deploy Mirror**: `https://huggingface.co/staccs/qwencoin`
- **Buzz Desktop v1.0.11 Plugin**: `https://github.com/staccDOTsol/qwencoin-buzz-plugin` (`buzz://plugin-install?repository=https://github.com/staccDOTsol/qwencoin-buzz-plugin&ref=main`)
- **HF Model Collections**: `staccs/qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53` and `staccs/leanify-6b14afe133d79537dcc10c04`

---

## 2. Fast Path: Any New Tenant Box (2 Minutes)

### A. Zero-Local-GPU Start (Buzz Desktop v1.0.11)
1. Open Buzz Desktop v1.0.11 -> **Plugins** -> **Add from Git** -> enter `staccDOTsol/qwencoin-buzz-plugin` (or open `buzz://plugin-install?repository=https://github.com/staccDOTsol/qwencoin-buzz-plugin&ref=main`).
2. Zero OS-exec prompts (`0` `host.processes`), auto-updates enabled (`updates.defaultEnabled: true`), defaults to `https://aichat.fyi` + `wss://aichat.fyi/v1/stream` with automatic WebCrypto SHA-256 micro-PoW free turns and `402` Lightning/Taproot + `$0` local HF graduation.

### B. One-Command Local Stack (Auto-Sizes RAM, Disk & Hero Model)
```bash
# Preferred (requires uv):
uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin hardware --json
uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run

# Or POSIX bootstrapper:
curl -fsSL https://aichat.fyi/run.sh | sh

# Verify local port :8089, circuits, and live completion probe (<1s):
uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin doctor --json

# Zero-base-download HF model circuit/stamp verification:
uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin verify staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
```

---

## 3. Node 0: Public Hosted Hub (`aichat.fyi` on RunPod + Cloudflare Tunnel)

### Prerequisites (Untracked Local Files on Provisioner Machine Only)
- `$HOME/runpod_key.txt` (or `export RUNPOD_API_KEY=...`)
- `$HOME/cloudflare_tunnel.txt`: line 1 = Cloudflare Tunnel token, line 2 = `aichat.fyi`

### Inspect before provisioning

Run `python3 tools/runpod.py inventory` for a GET-only summary of AIChat and Qwencoin name
matches. This checks Pod status and configured storage and ports. It does not verify chat availability.
Run `python3 tools/runpod.py status` for seed diagnostics. A stopped Pod or a Pod found only
by name is left in place. Check its identity, mounted storage and ports in RunPod before taking any
action. The command can refresh peer addresses for an existing, locally recorded running seed.

### New deployment

The manual `seed` command can incur charges immediately. The hourly rate check runs after
creation. A new seed requests `8733/tcp` and `8080/http`. No SSH port is added automatically.
A host-local volume persists through stops and starts and is lost on termination. CPU Pods
require a network volume for persistence. Use the existing volume's data center.

```bash
git clone https://github.com/staccDOTsol/qwencoin.git "$HOME/qwencoin"
cd "$HOME/qwencoin"

# Default GPU storage is 50 GB at /workspace.
export SEED_VOLUME_MOUNT=/workspace
# To use an existing network volume instead, set both variables below.
# export SEED_VOLUME_GB=0
# export SEED_NETWORK_VOLUME_ID="your-existing-volume-id"
# Zero GB without a network volume explicitly selects ephemeral storage.

python3 tools/runpod.py seed
python3 tools/runpod.py status
python3 tools/runpod.py logs
```

### Live Code Rollout Without Restarting `qwencoind`
The RunPod container polls `staccs/qwencoin` on Hugging Face every `10` minutes (`allow_patterns=["tools/*", "graph/*", "rails/*", "hashformer/*", "leanify/*", "tests/*"]`) and checks `tools/chain.py stale-helpers` (which hashes `tools/web.py`, `tools/hosted_gateway/*.py`, `graph/*.py`, `rails/*.py`).

```bash
# 1. Push verified code to GitHub origin/main
cd "$HOME/qwencoin"
git push origin main

# 2. Mirror updated tracked code files (additive only, never delete weights/qwork.bin) to HF staccs/qwencoin
python3 - <<'PY'
from pathlib import Path
from huggingface_hub import CommitOperationAdd, HfApi
import subprocess

repo = Path(".").resolve()
tracked = subprocess.check_output(["git", "ls-files"], cwd=repo, text=True).splitlines()
prefixes = ("tools/", "graph/", "rails/", "hashformer/", "leanify/", "bake/", "tests/", "qwencoin_runner/")
exact = {"pyproject.toml", "run.sh"}
ops = [
    CommitOperationAdd(path_in_repo=p, path_or_fileobj=str(repo / p))
    for p in tracked
    if (p.startswith(prefixes) or p in exact) and "__pycache__" not in p and not p.endswith(".pyc")
]
sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=repo, text=True).strip()
info = HfApi().create_commit(
    repo_id="staccs/qwencoin",
    repo_type="model",
    operations=ops,
    commit_message=f"qwencoin deploy sync @ {sha}",
)
print("HF commit:", info.commit_url)
PY
```

---

## 4. Node 1: 24 GB Apple Silicon Controller (`M5 Pro`)

### Services & Ports
| Service | LaunchAgent / Process | Port | Purpose |
| :--- | :--- | :--- | :--- |
| `llama-server` (`Qwen3.5-9B-Ablit-Qwencoin-IQ4_NL`) | `com.stacc.inkling-iq4` | `127.0.0.1:8090` | `6.29 GiB` native MTP (`65536` ctx, `q8_0` KV) dedicated to local Buzz |
| V5 Gateway (`T1..T32`) | `com.stacc.aichat-gateway` | `127.0.0.1:8089` | Buzz turn guards (`T1..T32`), tool loop breakers, anti-parrot, fake-shell promotion |
| Option 1 Router + Weight Circuits | `stacc-aichat-router` | `127.0.0.1:8099` | `156`-action catalog (`9` domains) + `21` weight-resident circuits + `T1..T32` parity |
| Buzz Keepalive & Auto-Continue | `com.stacc.buzz-keepalive` | `15s` poll | Silence-only room keepalive (`auto_keepalive_active_channels: true`, `120s` idle), Goose max-actions auto-continue, fail-closed local-work auto-approval |
| Qwencoin L1 Node + `ord` | `com.stacc.qwencoin-node` | `:8732` / `:18081` | Local RPC + ordinals indexer |
| HF Universal Baker | `com.stacc.hf-trending-baker` | periodic | Always-HEAD `origin/main` baker (`sync-head`, `bake-one`, `retro-repair`) |

### Cold-Boot Bring-Up Order (macOS)
```bash
# 1. Start core daemons in dependency order (model -> gateway -> node -> keepalive -> baker)
UID_NUM="$(id -u)"
for svc in \
  com.stacc.inkling-iq4 \
  com.stacc.aichat-gateway \
  com.stacc.qwencoin-node \
  com.stacc.buzz-keepalive \
  com.stacc.hf-trending-baker; do
  launchctl bootstrap "gui/${UID_NUM}" "$HOME/Library/LaunchAgents/${svc}.plist" 2>/dev/null || \
    launchctl kickstart -k "gui/${UID_NUM}/${svc}"
done

# 2. Start Option 1 router backend (:8099) if not already running
cd "$HOME/.gemini/antigravity/scratch/stacc-aichat-buzz"
nohup python3 -u backend/server.py --port 8099 >> /tmp/stacc-aichat-router.log 2>&1 &

# 3. Verify Buzz Desktop v1.0.11 + AGENTS.md + uncapped Goose turns
# Confirm ~/.config/goose/config.yaml contains GOOSE_MAX_TURNS: 1000000
# Refresh local Buzz plugin preflight:
bash "$HOME/.gemini/antigravity/scratch/stacc-aichat-buzz/plugin/install.sh"

# 4. Pair buzz-keepalive with Buzz Desktop once on a fresh macOS profile:
# Open Buzz Desktop -> accept pairing prompt -> verify paired_count: 1
/usr/bin/python3 "$HOME/.local/bin/buzz-keepalive.py" --once

# 5. Keep HF baker pinned to origin/main HEAD:
"$HOME/.gemini/antigravity/scratch/hf-trending-baker/.venv/bin/python" -B \
  "$HOME/.gemini/antigravity/scratch/hf-trending-baker/hf_trending_baker.py" sync-head
```

---

## 5. Node 2: 36 GB Apple Silicon Peer (`M3 Max`)

Uses `staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin` (`UD-Q3_K_XL`) with `llama-b12600+` (`qwen4exp`) and `-lzm on` (lazy-loads the `20.48B` Layer-2 PLE n-gram table on demand so the `35.9B` MoE trunk fits cleanly in `36 GB` unified RAM).

```bash
# Copy buzz-multisystem-fixes/ onto M3 Max, then run:
cd buzz-multisystem-fixes/m3-mac
chmod +x apply.sh start-m3-llama-server.sh rollback.sh
./apply.sh

# Manual llama-server launch equivalent:
llama-server \
  -hf staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin:UD-Q3_K_XL \
  --chat-template-file ../shared/chat_template_qwen4.jinja \
  -ngl 99 -c 65536 -ctk q8_0 -ctv q8_0 -fa on -lzm on \
  --host 127.0.0.1 --port 8090
```

---

## 6. Node 3: 126 GB+ Box (`AMD Strix Halo / Z13` Windows or Linux) + Hosted GPU Worker

Uses `staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin` (`UD-Q4_K_XL` or `UD-Q8_K_XL` with `-lzm off`) or `staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF` (`92.31 GiB` `q4k-mtpnative` on `>= 128 GB` RAM / `>= 185 GiB` free disk).

### A. Windows (PowerShell)
```powershell
cd buzz-multisystem-fixes\amd-win
powershell -ExecutionPolicy Bypass -File .\apply.ps1

# Manual llama-server launch equivalent:
llama-server.exe `
  -hf staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin:UD-Q4_K_XL `
  --chat-template-file ..\shared\chat_template_qwen4.jinja `
  -ngl 99 -c 65536 -ctk q8_0 -ctv q8_0 -fa on -lzm off `
  --host 127.0.0.1 --port 8090
```

### B. Attach AMD Z13 (or M3 / RunPod GPU) as an Outbound `aichat.fyi` Hosted Worker
Zero inbound firewall ports required. The worker dials out over TLS WebSocket to `wss://aichat.fyi/v1/workers/connect` and bridges streaming completions directly from local `http://127.0.0.1:8090`:

```bash
git clone https://github.com/staccDOTsol/qwencoin.git "$HOME/qwencoin" 2>/dev/null || git -C "$HOME/qwencoin" pull --ff-only
cd "$HOME/qwencoin"

# Optional shared worker auth token if QWEN_WORKER_TOKEN is set on the gateway:
# export QWEN_WORKER_TOKEN=<shared_token>

PYTHONPATH=. python3 -u - <<'PY'
import os, signal, time
from tools.hosted_gateway.worker_pool import OutboundWorkerClient

client = OutboundWorkerClient(
    gateway_ws_url=os.environ.get("QWEN_GATEWAY_WS", "wss://aichat.fyi/v1/workers/connect"),
    upstream_http_url=os.environ.get("QWEN_UPSTREAM_URL", "http://127.0.0.1:8090"),
    worker_id=os.environ.get("QWEN_WORKER_ID", "amd-z13-qwen4"),
    models=[
        "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
    ],
    auth_token=os.environ.get("QWEN_WORKER_TOKEN", ""),
)
client.start()
print("Outbound worker started ->", client.gateway_ws_url, flush=True)
stop = False
signal.signal(signal.SIGINT, lambda *_: globals().update(stop=True))
signal.signal(signal.SIGTERM, lambda *_: globals().update(stop=True))
while not stop:
    time.sleep(2)
client.stop()
PY
```

---

## 7. Enabling & Verifying All 12 Nontraditional Rails (`4 H x 3 V`)

```bash
# Verify every rail PoC in isolated stdlib-only Python 3 (0 external deps):
for f in "$HOME/.gemini/antigravity/scratch/qwencoin-rails/poc"/h*_v*.py; do
  printf "=== %s ===\n" "$(basename "$f")"
  python3 -I -B "$f" || exit 1
done

# Verify Phase 2 Qwencoin L1 covenants (v3/P2A TRUC + CPFP), p4i/v3, qwg_v2, and forward-secret e2ee/v2:
cd "$HOME/qwencoin"
PYTHONPATH=. python3 -B tests/test_phase2_respec.py
PYTHONPATH=. python3 -B -m graph.e2ee test
PYTHONPATH=. python3 -B tests/test_web_hosted_gateway.py
PYTHONPATH=. python3 -B bake/test_universal_baker.py
```

---

## 8. Cold-Boot Smoke-Test & Rollback Checklist

```bash
# Local Mac controller checks
curl -fsS http://127.0.0.1:8090/health && echo " [8090 OK]"
curl -fsS http://127.0.0.1:8089/health && echo " [8089 OK]"
curl -fsS http://127.0.0.1:8099/health && echo " [8099 OK]"
tail -n 3 "$HOME/.local/share/buzz-keepalive/keepalive.log"

# Public aichat.fyi + GitHub Buzz plugin checks
curl -fsS https://aichat.fyi/health && echo " [aichat.fyi/health OK]"
curl -fsS https://aichat.fyi/v1/models | head -c 240 && echo ""
curl -fsS https://aichat.fyi/v1/pow-challenge && echo ""
curl -fsSI https://aichat.fyi/buzz | head -n 1
curl -fsSI https://aichat.fyi/run.sh | head -n 1
curl -fsS https://raw.githubusercontent.com/staccDOTsol/qwencoin-buzz-plugin/main/manifest.json

# Public GitHub uvx install doctor check
uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin doctor --json
```

### Fast Rollback Commands
- **M3 Mac**: `cd buzz-multisystem-fixes/m3-mac && ./rollback.sh`
- **AMD Windows**: `cd buzz-multisystem-fixes\amd-win && powershell -ExecutionPolicy Bypass -File .\rollback.ps1`
- **M5 Gateway (`:8089`)**: `launchctl kickstart -k "gui/$(id -u)/com.stacc.aichat-gateway"` (wait until `:8090` is idle)
- **Hosted `aichat.fyi`**: revert on `staccDOTsol/qwencoin` `main` and re-sync `staccs/qwencoin` on HF; RunPod restores the previous `tools/web.py` cleanly on the next 10-minute tick without touching `qwencoind` chainstate.
