# Qwencoin `Pay4VerifiableWork-By-Whatever-Model(s)` — Turnkey Live Stack

Turnkey multi-platform launcher, Docker Compose stack, and live local node runner for the model-agnostic **Qwencoin `Pay4VerifiableWork`** network (`pay4vwork/protocol/pay4vwork_network.py`).

## In Plain English

This launcher starts a local verification exchange where any AI model server can answer questions, run deterministic cryptographic checks inside a shared read-only weight file, and get paid only after the math checks out.

- **QWork/1:** a proof-of-work puzzle computed by running fixed neural-network weight matrices on a block header.
- **BIP-340 / Schnorr:** a compact digital signature standard proving a message was signed by a matching cryptographic key.
- **Merkle root:** a single cryptographic fingerprint summarizing an entire list of records.
- **safetensors:** a safe file format that stores AI weight arrays without runnable code.
- **Slashing:** burning a locked deposit when cryptographic proof shows a worker submitted a provable lie or signed conflicting claims.

## Verification Scope & Candor Notice

- **Experimental research software:** This stack is an experimental unaudited local/cluster verification and settlement protocol. Nothing in this repository is financial advice, an investment offering, or a promise of yield, dividends, or token returns.
- **Exact cryptographic scope:** Automatic escrow settlement verifies deterministic weight-resident circuit outputs (`SHA-256`, `double_sha256`, `QWork/1`, `Bech32m` executed in `model-qwencoin-circuits.safetensors`, SHA-256 `140d1f59...a4da`), exact integer zero-sum escrow conservation (`supply_drift == 0`), `ThoughtChainAuditor` PoGT Merkle roots with read-only/write-gate checks, `p4i/v2` sealed commit-reveal same-as-advertised peer re-execution (`model_weights_sha256` + `chat_template_sha256` + single-token `p4i_dispute_step`), and worker BIP-340 Schnorr signatures.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity; same-as-advertised re-execution relies on at least one honest bonded peer running the advertised weights; and cryptographic settlement does not claim remote hardware attestation of unconstrained natural-language prose.
- **Read-only live grounding:** Live `https://aichat.fyi` grounding is strictly read-only (`approve_write=None` default-deny on all write actions).

## 1-Command Startup (Interactive Pay4Inference Cockpit & Persistent Node)

### Interactive Dual-Persona Pay4Inference Cockpit (`--dashboard`) & Local Inkling-IQ4 Farm

Starts `pay4vwork_network.py` serving the dual-persona `pay4inference_dash.html` (`Retail Buyer` ↔ `Provider Cockpit` + `Verify & Lab`, supporting browser Bitcoin wallets `UniSat`/`OKX`/`Xverse`/`Leather`, ephemeral browser keys, and walletless `x402-qwork` compute-pay), auto-discovers repo-relative `local-uat/` GGUFs and `LOCAL-EFFICACY-LEADERBOARD.json` telemetry (`--benchmarks-json` + `--local-model-catalog` with auto-detected `vram_budget_gib` and `reserved_headroom_gib`), and bootstraps the 3-lab Reference Jury (`--bootstrap-demo-fleet`, opt out via `--no-bootstrap-demo-fleet`):

```powershell
# Windows (PowerShell) — Dual-Persona Cockpit (Buyer + Provider + Verify Lab)
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 --dashboard

# 1-Command Dual-Persona Cockpit + Max Feasible Local Inkling-2-Mini-QWork-IQ4 Farm + Zero-Tunnel Graph Rail:
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 --dashboard `
  --graph-rail-poll --cors-origin "https://aichat.fyi" `
  --models-root <path-to-inkling-gguf-dir> `
  --farm-model inkling-iq4 --farm-count max_feasible --farm-ctx-size 8192 `
  --vram-budget-gib 102.9 --reserved-headroom-gib 20.0
```

```bash
# Linux / macOS (Bash) — Dual-Persona Cockpit + Max Feasible Inkling-IQ4 Farm + Zero-Tunnel Graph Rail
bash pay4vwork/live-stack/launch_pay4vwork_node.sh --dashboard \
  --graph-rail-poll --cors-origin "https://aichat.fyi" \
  --models-root <path-to-inkling-gguf-dir> \
  --farm-model inkling-iq4 --farm-count max_feasible --farm-ctx-size 8192
```

```bash
# Optional: attach a single explicit local GPU model immediately via --model-gguf:
python3 -B pay4vwork/live-stack/launch_pay4vwork_node.py --dashboard \
  --models-root <path-to-extra-gguf-dir> \
  --local-llama-server <path-to-llama-server> \
  --model-gguf <path-to-model.gguf>
```

> **VRAM Headroom Math:** Farm capacity is guarded by `floor((vram_budget_gib - reserved_headroom_gib) / model_vram_gib)` (default `102.9 GiB` budget − `20.0 GiB` OS headroom = `82.9 GiB` usable -> up to `4` concurrent `Inkling-2-Mini-QWork-IQ4` instances at `16K` context or `5` at `8K` context, routed via `worker_id="farm:auto"` or `"farm:inkling-iq4"`).

Once running, open the built-in zero-CDN Cockpit / Web Explorer at:
- **Pay4Inference Dual-Persona Cockpit:** `http://127.0.0.1:8402/` (also drop-in compatible with `https://aichat.fyi/infer` via `--cors-origin`)
- **Zero-Tunnel Graph Rail Stream (`p4i/v2`):** `http://127.0.0.1:8402/v1/graph-rail/messages` (outbound read-only `https://aichat.fyi/graph/feed.json` polling via `--graph-rail-poll`; zero inbound ports or tunnels required)
- **Local Farm Status JSON:** `http://127.0.0.1:8402/v1/farm/status`
- **Universe Telemetry JSON:** `http://127.0.0.1:8402/v1/telemetry/universe`
- **Live Status JSON:** `http://127.0.0.1:8402/v1/status`
- **Registered Workers:** `http://127.0.0.1:8402/v1/workers`
- **Slashing Audit Log:** `http://127.0.0.1:8402/v1/slashes`

## Attaching Directly to a Running `qwencoind` + `ord` + `iq4-farm` Mainnet Node

Attach strictly read-only to an already-running Qwencoin mainnet node (`qwencoind` RPC + `.cookie`, `ord`, and `iq4-farm` bonded minds on ports such as `19331-19334`) **without spawning duplicate `llama-server` instances in RAM** and **without ever touching `SPEND-ENABLED` or spending QWC** (mainnet broadcast stays disabled unless `--live-broadcast` is explicitly passed):

```powershell
# Windows (PowerShell) — 1-command attach to existing iq4-farm runtime dir (read-only):
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 `
  --dashboard --attach-iq4-farm <path-to-iq4-farm-runtime>

# Or pass individual node endpoints explicitly:
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 `
  --dashboard `
  --qwencoind-rpc http://127.0.0.1:8732 `
  --qwencoind-cookie <path-to-qwencoin-.cookie> `
  --ord-url http://127.0.0.1:18081 `
  --iq4-farm-status <path-to-farm-status.json>
```

```bash
# Linux / macOS (Bash):
bash pay4vwork/live-stack/launch_pay4vwork_node.sh \
  --dashboard --attach-iq4-farm /path/to/iq4-farm/runtime
```

- Reads real live `qwencoind` chain status (`getblockchaininfo`: `blocks`, `headers`, `initialblockdownload`, `bestblockhash`, `connections`) using in-memory `.cookie` HTTP Basic Auth (never printed or saved in logs/receipts).
- Registers live `iq4-farm` minds as `p4i/v2` workers & same-model verifiers with pinned `model_weights_sha256` and `chat_template_sha256` so two or more attached minds verify each other directly on their existing ports.

## Registering Any Heterogeneous Model Fleet

Any OpenAI-compatible inference server from any lab can join as a bonded worker via `--worker`, `--probe-worker`, or `PAY4VWORK_WORKERS_JSON`:

- **Local `llama-server`:** `staccs/Inkling-2-Mini-QWork-IQ4`, `staccs/Inkling-2-Mini-QWork-Q8`, `staccs/Qwen3-4B-Instruct-2507-Qwencoin`, `staccs/Qwen3.5-9B-Qwencoin`
- **Remote `vLLM` / `SGLang`:** `staccs/Ergo-mxfp8-Qwencoin`, `DeepSeek-V3.1`, `GLM-5.3-Flash`, `gpt-oss-120b`

```bash
# Print full multi-lab worker JSON templates:
python3 -B pay4vwork/live-stack/launch_pay4vwork_node.py --print-worker-templates

# Serve with local Inkling + remote Ergo-mxfp8 + remote DeepSeek-V3.1:
python3 -B pay4vwork/live-stack/launch_pay4vwork_node.py --serve \
  --worker "inkling-local|inkling|http://127.0.0.1:18001/v1|staccs/Inkling-2-Mini-QWork-IQ4|1000" \
  --worker "ergo-cluster|ergo|http://ergo-host:30000/v1|staccs/Ergo-mxfp8-Qwencoin|5000" \
  --worker "deepseek-v3-1|openai|http://deepseek-host:8000/v1|DeepSeek-V3.1|3500"
```

### Managed Local `llama-server` Mode (With Atomic GPU Lock)

Pass your local `llama-server` binary and GGUF path via flags or environment variables (`PAY4VWORK_LLAMA_SERVER`, `PAY4VWORK_LOCAL_GGUF`, optional `PAY4VWORK_LOCAL_CHAT_TEMPLATE`) — zero paths are hardcoded:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 `
  --serve `
  --local-llama-server <path-to-llama-server.exe> `
  --local-gguf <path-to-Inkling-2-Mini-IQ4_NL.gguf>
```

When `local-uat/scoreboard/gpu_lock.py` is present, local GPU launches automatically coordinate via `local-uat/.gpu.lock` and release both `llama-server` and the lock cleanly on exit or Ctrl-C.

## Live End-to-End Verifiable Work Demo (`--demo-live`)

Runs an accountless `x402-qwork` verifiable work cycle (HTTP `402` challenge -> live micro-difficulty `QWork/1` stamp mined strictly in `model-qwencoin-circuits.safetensors` weights -> live mid-thought inference + read-only `https://aichat.fyi` grounding -> PoGT Merkle + BIP-340 verification + zero-sum escrow settlement -> clean shutdown):

```bash
python3 -B pay4vwork/live-stack/launch_pay4vwork_node.py --demo-live \
  --local-llama-server <path-to-llama-server> \
  --local-gguf <path-to-Inkling-2-Mini-IQ4_NL.gguf> \
  --receipt-out pay4vwork/live-stack/LIVE-PAY4VWORK-RECEIPT.json
```

## Production Docker Compose (`docker-compose.pay4vwork.yml`)

Wires `circuits-init`, `qwencoind` (mainnet seed `157.157.221.30:21561`, P2P `8733`, loopback RPC `8732`), `pay4vwork-exchange` (`:8402`), and optional heterogeneous worker profiles (`inkling`, `qwen`, `ergo-mxfp8`, `all`):

```bash
# Core exchange + qwencoind mainnet node:
docker compose -f pay4vwork/live-stack/docker-compose.pay4vwork.yml up -d

# Core + Inkling + Qwen local workers:
docker compose -f pay4vwork/live-stack/docker-compose.pay4vwork.yml --profile inkling --profile qwen up -d

# Full heterogeneous multi-lab fleet (Inkling + Qwen + Flagship Ergo-mxfp8):
docker compose -f pay4vwork/live-stack/docker-compose.pay4vwork.yml --profile all up -d
```

## Live 2-Peer Same-As-Advertised Consensus Re-Execution Proof (`--demo-consensus-reexec`)

Boots two independent local GPU instances of the exact same model (separate ports, separate BIP-340 keys, identical pinned `model_weights_sha256` and `chat_template_sha256`), proves honest `p4i/v2` sealed commit-reveal same-model re-execution, catches a rogue model-substitution worker via single-token `p4i_dispute_step` + live tie-breaker confirmation, and scales the farm back to `0` releasing `.gpu.lock`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File pay4vwork\live-stack\launch_pay4vwork_node.ps1 `
  --demo-consensus-reexec `
  --models-root <path-to-inkling-gguf-dir> `
  --farm-model inkling-iq4 --farm-ctx-size 8192 `
  --receipt-out pay4vwork\live-stack\LIVE-CONSENSUS-REEXEC-RECEIPT.json
```

## Captured Live 2-Peer Consensus Proof (`LIVE-CONSENSUS-REEXEC-RECEIPT.json`)

Executed live on local hardware (`AMD Radeon 8060S` Vulkan0 running two independent `Inkling-2-Mini-QWork-IQ4` `llama-server` peers on ports `8081` & `8082`, `32.92 GiB` VRAM used of `102.9 GiB` budget with `20.0 GiB` headroom, `hashlib_loaded: false`, `0` lingering processes after teardown):

- **Two Independent Same-Model GPU Peers:** `farm-inkling-iq4-1` (`ff108207...320b`) and `farm-inkling-iq4-2` (`664f60cc...b967`) with distinct BIP-340 keys (`distinct_bip340_keys: true`) and identical pinned GGUF weights SHA-256 (`cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4`, `identical_model_weights_sha256: true`).
- **Honest Sealed Commit-Reveal Re-Execution (`live-reexec-honest-1796176405`, `161.7 s`):** Peer A & Peer B ran independently at `temp=0, seed=42, top_k=1` and matched with `match_ratio_bps=10000` (`first_divergent_index=null`, `commit_reveal_verified=true`, `vrf_verified=true`). Settled `CONSENSUS_VERIFIED_SETTLED` with exact zero-sum payout `1250 == 1000 + 250 + 0 + 0` (Worker A + Verifier B paid, `supply_drift=0`).
- **Live Model-Substitution Attack Caught (`live-reexec-sub-attack-1796176568`, `106.6 s`):** Rogue substitute worker claiming identical weights returned shortcut prose; live `Inkling-IQ4` Peer B detected `match_ratio_bps=0` at token `0` (`claimed_token="Substitution"` vs `true_top1_token="Because"`, `margin_gap_milli=10250`), emitted signed `p4i_dispute_step` (`b2f50c21...6f38`), and live Tie-Breaker Peer A confirmed `FRAUD_CONFIRMED` (`3 * 1 >= 2 * 1`). Settled `MODEL_SUBSTITUTION_SLASHED` (`1250 + 100000 == 1250 + 50000 + 50000`: rogue bond `100,000 -> 0`, buyer 100% refunded `1,250`, honest live peers paid `50,000` bounty, `50,000` burned, `supply_drift=0`).
- **Zero-Tunnel Graph Rail (`p4i/v2`):** `19` signed envelopes (`provider`, `job`, `commit`, `reveal`, `reexec`, `dispute_step`, `slash`, `settle`), `19/19` BIP-340 verified in weights.

## Captured Live Local Proof (`LIVE-PAY4VWORK-RECEIPT.json`)

Executed live on local hardware (`AMD Radeon 8060S` Vulkan0 via `llama-server` serving `Inkling-2-Mini-QWork-IQ4`, coordinated via `local-uat/.gpu.lock`, `hashlib_loaded: false`, `0` lingering processes):

- **Explorer & Shard:** `GET /` HTTP `200` (zero-CDN CSP), `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`, `252` tensors, `canonical_verified: true`), live read-only `https://aichat.fyi` HTTP `200` (mainnet height `14402`).
- **Job 1 (`x402-qwork` Accountless PoW-Paid Inference, `job-b5781615d9daf9e9`):**
  - Mined real micro-difficulty `QWork/1` stamp strictly in weights (`nonce=6`, `attempts=7`, `solve_ms=1445 ms`, `leading_zero_bits=2`, `powhash=ba9c6d64...822b`, `in_weights=true`); replayed stamp rejected `HTTP 409 QWORK_REPLAY_REJECTED`.
  - Live `Inkling-2-Mini-QWork-IQ4` solved BOTH mid-thought tools (`sha256("pay4vwork-live-2026") = 481763aa...d141` in weights + live `aichat.fyi` height `14402`).
  - Settled `VERIFIED_SETTLED` with PoGT Merkle root `a841a736...1762` (`50` weight SHA-256 calls, `EPISTEMIC_PASS`), verified BIP-340 worker signature, and `supply_drift=0`.
- **Job 2 (`x402-qwc` Automatic Escrow Release, `live-escrow-1796163900`):**
  - Live `Inkling-2-Mini-QWork-IQ4` verified Qwencoin genesis `qwork_eval` (`1d9d73a7...8300` / display `0083bfd7...9d1d`) mid-thought.
  - Settled `VERIFIED_SETTLED` with PoGT Merkle root `6f3becc1...1d3b`, verified BIP-340 worker signature, and exact zero-sum automatic escrow release (`1000 == 1000 + 0 + 0`, `worker.earned_sats=1000`, `supply_drift=0`).

## Files in This Directory

| File | Purpose |
|---|---|
| `launch_pay4vwork_node.py` | Zero-dep, zero-`hashlib` Python orchestrator (`--dashboard`, `--serve`, `--demo-live`, `--demo-consensus-reexec`, `--graph-rail-poll`, `--dry-run`, `--self-test`) |
| `launch_pay4vwork_node.ps1` | Windows PowerShell turnkey launcher (PS AST validated, zero hardcoded paths) |
| `launch_pay4vwork_node.sh` | Linux/macOS Bash turnkey launcher (LF-only, `bash -n` validated) |
| `docker-compose.pay4vwork.yml` | Production Compose wiring `pay4vwork-exchange` + `qwencoind` + heterogeneous model workers |
| `LIVE-PAY4VWORK-RECEIPT.json` | Captured real local live `x402-qwork` + Inkling + PoGT + BIP-340 settlement receipt |
| `LIVE-CONSENSUS-REEXEC-RECEIPT.json` | Captured real 2-peer Radeon 8060S `Inkling-2-Mini-QWork-IQ4` `p4i/v2` commit-reveal re-execution & model-substitution slash receipt |
| `README.md` | Quickstart & operational reference |
