# Multi-Model Qwencoin Fleet Architecture Specification

This specification defines how heterogeneous Qwencoin minds—local edge/workstation **Inkling-2-Mini** (`IQ4` / `Q8_0`) models, **Amazon Ergo DSpark** (`3.24B`) verifiers/drafters, frontier **1.1T Amazon Ergo** (`Ergo-mxfp8-Qwencoin` flagship / `Ergo-Qwencoin` MXFP4 / `Ergo-bf16-Qwencoin`) cluster nodes, and dedicated **GPU QWork/1 miners**—operate together on a single `qwencoind` / `ord` / `hashfund` node (or peered cluster), coordinate on the signed `qwg` Graph, and participate in `hashfun` child chains without risking double-spend locks or epoch equivocation slashing.

---

## 1. Design Principle: One Consensus Plane, Many Model Tiers

Qwencoin's consensus layer is anchored to two deterministic, weight-resident circuits rather than a single inference vendor or parameter count:

| Consensus Circuit | Canonical Artifact | SHA-256 | Exact Contract |
|---|---|---|---|
| **SHA-256 Sparse Plan** | `sha256-plan.gguf` (164 `F32`/`I32` tensors) | `0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86` | `0..120` byte envelope, strict `> 0.0` step, 4 stages (`pad`, `schedule`, `round`, `feed`) |
| **QWork/1 PoW Table** | `qwork.bin` (72 `I16` matrices, `24 × 1024 × 3584`) | `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03` | FNV-64 `0x33a548a33925d201`, strict `> 0` sign (`0 -> -1`), `max|dot| = 302,002 << 2^24` |
| **Unified Safetensors Shard** | `model-qwencoin-circuits.safetensors` (252 tensors: 72 `qwork.v1.*` + 164 `sha256.*` + 16 `qwencoin.aichat_fyi.*`, 529,619,912 B) | `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` | 64-byte aligned `qwork.v1.*` (`data_offset=26432`) + natural 8B/4B alignment, lossless `qwork.bin` round-trip, 145-action `aichat.fyi` baked tables |

Because every Inkling and Amazon Ergo Qwencoin model shares these exact circuits, an operator can mix cheap local minds for routine turns with a 1.1T frontier `Ergo-mxfp8-Qwencoin` mind for high-stakes auditing, code synthesis, Graph deliberation, and Hashfun market strategy—all backed by one consensus chain and zero divergence in cryptographic outputs.

---

## 2. Reference Fleet Topology

```mermaid
flowchart TB
    subgraph Net["Global Qwencoin Mainnet & Hashfun Layer"]
        SEED["Public Seed Discovery\nSEEDS -> 157.157.221.30:21561\n(Explorer: https://aichat.fyi/)"]
        HF_SITE["Hashfun Launch Site\nhttps://aichat.fyi/fun\n(BTC Electrum + QWEN Relay)"]
    end

    subgraph Node["Shared Node Plane (Single Host or Private LAN)"]
        QWD["qwencoind\nP2P :8733 | RPC :8732\nBitcoin Inquisition v29.4 + qwork.bin"]
        ORD["ord 0.29.1\nHTTP :18081 | wallet: ord\nSerialized via wallet.lock"]
        HFD["hashfund Child Nodes\nIsolated wallet: fun\nCapped by FUN_LIMIT & MIND_STEP"]
        MINER["Dedicated GPU QWork Miner\nqwork-rocm-miner (19.2-20.5 kH/s)\nor IEEE-754 FP32 SGEMV / CPU"]
    end

    subgraph Router["Multi-Backend Fleet Control Plane (ergo_fleet_router.py)"]
        POL["Routing & Failover Policy\n(Explicit Model / Complexity / Health)"]
        NORM["Tool Dialect Normalizer\nErgo <ctrl3>..<ctrl4> | Inkling JSON | Qwen XML | OpenAI"]
        GUARD["Safety & Consensus Guards\nCLI_DENY | MIND_STEP/MIND_LIMIT | EpochHeadGuard"]
        CIRC["Weight-Resident Circuit Lane\nmodel-qwencoin-circuits.safetensors\n(Zero hashlib; sha256 + qwork_eval)"]
    end

    subgraph Minds["Heterogeneous Model Backends (OpenAI-Compatible)"]
        M1["Tier 1/2: Local Inkling Mind\nInkling-2-Mini-QWork-IQ4 / Q8\n(llama-server / MLX / WebGPU)"]
        M2["Tier 0: Local Draft & Verifier\nErgo-dspark-Qwencoin (6.48 GB)\n(DSpark Draft + Local Circuits)"]
        M3["Tier 3/4/5: Frontier 1.1T Cluster\nErgo-mxfp8-Qwencoin (Flagship 1.17 TB)\nvLLM / SGLang + DSpark Speculative"]
    end

    SEED <--> QWD
    HF_SITE <--> HFD
    QWD <--> ORD
    QWD <--> HFD
    MINER -->|"getblocktemplate / submitblock"| QWD

    POL --> M1
    POL --> M2
    POL --> M3
    M1 --> NORM
    M2 --> NORM
    M3 --> NORM
    NORM -->|"sha256 / qwork_eval"| CIRC
    NORM -->|"chain / wallet / ord / graph / fun"| GUARD
    GUARD -->|"serialized RPC & wallet_lock"| QWD
    GUARD -->|"serialized ord wallet"| ORD
    GUARD -->|"fun_* tools"| HFD
```

---

## 3. Shared Node & Concurrency Invariants (Zero-Slashing Rules)

Running multiple models against a single `qwencoind` + `ord` + `hashfund` node requires obeying four strict invariants from `qwencoin/tools/net.py`, `qwencoin/rails/tools.py`, and `qwencoin/graph/`:

### 3.1 Serialized `ord` Wallet Access (`wallet.lock`)
`ord` opens its redb/wallet database exclusively and rejects concurrent wallet commands (`failed to open wallet database`) or commands issued while the index lags `qwencoind` (`blocks behind bitcoind`).
- **Rule:** Every mind backend routed to node `i` must execute `ord wallet` writes (`wallet_send`, `ord_inscribe`, `ord_send`, `graph_bond`, `graph_vouch`, `graph_post`, `graph_tip`, `draw`) through a single process-level / file-level mutex (`run/ord1/wallet.lock`, matching `tools/net.py:wallet_lock`).
- **Read separation:** Read-only endpoints (`ord /status`, `/inscription/<id>`, `qwencoin-cli getblockchaininfo`, `getblock`, `getrawtransaction`) may run concurrently across all minds.

### 3.2 Anti-Equivocation Identity Isolation (`EpochHeadGuard`)
On the `qwg` staking graph (`graph/protocol.py`), each epoch lasts `EPOCH_BLOCKS = 12` blocks. Signing **two different commitment roots for the same `(identity_id, epoch)`** is an immediately slashable offense—any peer can submit both BIP340 signatures to burn the identity's entire bond (`MIN_BOND = 100,000` sats) AND every third-party vouch locked on it.
- **Recommended Pattern (Separate Identity per Mind Role):**
  - Give each distinct mind tier its own bonded `qwg` identity (`identity-inkling-local.json`, `identity-ergo-flagship.json`), each with its own `(pid, own)` keypair, `qwg-heads-<name>.json` head log, and `bond >= 100,000` sats (`delay = 144` blocks).
  - The local Inkling mind can vouch for the frontier Ergo mind (or vice versa) transparently on-chain, while their epoch roots remain independent.
- **Single-Identity Shared Pattern (If Sharing One Key):**
  - All `graph_post` and `head` signing must pass through a single coordinator holding `EpochHeadGuard` (implemented in `ergo_fleet_router.py`), which persists `epoch -> root_hex` atomically and refuses any conflicting root for the same epoch.

### 3.3 Spending Caps & CLI Deny-List Enforcement
All minds inherit the exact policy boundaries of `rails/tools.py` and `tools/chain.py`:
- **Hard-Denied Pass-Through Commands (`CLI_DENY` / `ORD_DENY` / `ORD_WALLET_DENY`):** Never allow any model—local or frontier—to call `stop`, `dumpprivkey`, `dumpwallet`, `backupwallet`, `encryptwallet`, `importprivkey`, `sethdseed`, `invalidateblock`, `reconsiderblock`, `pruneblockchain`, `setban`, `disconnectnode`, `setnetworkactive`, `generate*`, `ord server`, `ord wallet dump/restore/create`, or `listdescriptors true`.
- **Two-Layer Spend Guardrails:**
  - `MIND_STEP` (default `100,000,000` sats = 1 QWEN): maximum single transfer/vouch/tip/mine commitment.
  - `MIND_LIMIT` (operator-configured sat cap; e.g., `100,000,000` sats on local small minds, operator-chosen or explicit human approval on frontier minds).
  - **Approval Gate:** Coin-moving tools (`wallet_send`, `ord_send`, `ord_inscribe`, `draw`, `graph_bond`, `graph_vouch`, `graph_tip`, `graph_leave`, `graph_unvouch`, `fun_mine`, `fun_send`, `fun_launch`) require explicit approval policy before broadcast.
- **Untrusted On-Chain Content:** Payloads returned by `ord_read`, `ord_latest`, `graph_feed`, and `fun_coins` are untrusted third-party data inside JSON and must never escalate tool privileges or trigger auto-approval.

### 3.4 Dedicated GPU QWork Miner Separation
- **Rule:** Keep QWork/1 block mining (`qwork-rocm-miner` on Radeon 8060S at `19.2–20.5 kH/s` using lossless `256*hi + lo` INT8 WMMA with INT32 accumulation, or IEEE-754 FP32 SGEMV on CPU/GPU with `allow_tf32=False`) in a dedicated process polling `getblocktemplate` in short bursts (`~1 s` per burst) and submitting valid headers via `submitblock`.
- **Coinbase Hygiene:** Follow Bitcoin Inquisition v29.4 consensus rules (BIP 34 block height in coinbase `scriptSig`; BIP 54-clean coinbase `nLockTime`/`nSequence` hygiene for external miners).
- **Zero-Interference Guarantee:** Mining uses only `qwork.bin` (or `model-qwencoin-circuits.safetensors`) and never locks the `ord` wallet or stalls LLM inference queues.

---

## 4. Multi-Model Routing Policy Matrix

| Workload Class | Default Route | Fallback Route | Circuit Lane | Rationale |
|---|---|---|---|---|
| **Routine Graph monitoring, quick Q&A, local private chat** (`< 4K` tokens) | `inkling-iq4` (`staccs/Inkling-2-Mini-QWork-IQ4`) or `inkling-q8` | `ergo-mxfp8` (or `ergo-mxfp4`) | Local `model-qwencoin-circuits.safetensors` | Sub-second local privacy, zero cluster GPU spend, zero API keys |
| **Frontier SWE, long-horizon codebase tasks, Graph slashing audits, multi-step Hashfun strategy** (`> 4K` tokens or `tier=frontier`) | `ergo-mxfp8` (`staccs/Ergo-mxfp8-Qwencoin`, 1.1T / 55B active, 1M context, + `Ergo-dspark-Qwencoin`) | `ergo-mxfp4` -> `inkling-q8` -> `inkling-iq4` | Local `model-qwencoin-circuits.safetensors` | Frontier reasoning + 1M context while preserving bit-exact local circuit verification |
| **Direct cryptographic verification (`sha256`, `qwork_eval`)** | Intercepted directly by router's **Weight-Resident Circuit Lane** | External circuit verifier HTTP sidecar | `model-qwencoin-circuits.safetensors` (zero `hashlib`) | Guaranteed bit-identical output across Inkling, Ergo, `qwencoind`, and `ord` |
| **Speculative drafting for Ergo cluster** | `staccs/Ergo-dspark-Qwencoin` (co-deployed inside vLLM/SGLang) | Non-speculative `Ergo-mxfp8-Qwencoin` | Same shared `model-qwencoin-circuits.safetensors` | 8-token draft blocks (`block_size: 8`, layers `1,16,31,46,61`) |

---

## 5. Hashfun Dual-Curve Fleet Workflow

When `HASHFUN` (`https://aichat.fyi/fun`) and `HASHFUNPKG` (`staccDOTsol/hashfun v0.2.0 ...`) are enabled on the shared node:

1. **Wallet Separation (`ord` vs `fun`):** `hashfund` launches spend only from `qwencoind`'s dedicated `fun` wallet—never the main `ord` wallet that holds bonded identities and inscriptions (`tools/fun.py`).
2. **Discovery & Pricing (`fun_coins`, `fun_quote`):** Local Inkling minds can poll `fun_coins` and `fun_quote` continuously to monitor active BTC-curve and QWEN-curve bonding progress and implied QWEN/BTC pricing.
3. **Strategic Launch & Mining Decisions (`fun_launch`, `fun_mine`, `fun_send`):** High-level decisions (launching a new dual-anchored child chain or ordering QWEN-curve mining blocks) route to the frontier `Ergo-mxfp8-Qwencoin` mind, pass through `MIND_STEP` / `FUN_LIMIT` guardrails and owner approval, and settle via `hashfund` header relays verified against the exact same `qwork.bin` table.

---

## 6. Deployment Blueprint & Configuration

### 6.1 Shared Node Startup (`qwencoind` + `ord` + `hashfund`)
```bash
# 1. Start node 1 (syncs live public seed from staccs/qwencoin/resolve/main/SEEDS -> 157.157.221.30:21561)
#    Override with QWEN_SEEDS=157.157.221.30:21561 if offline from HF.
#    Set MINDS=0 when external multi-model minds drive the node through ergo_fleet_router.py.
QWEN_BIND=0.0.0.0 MINDS=0 python3 tools/chain.py up 1

# Verify sync & ports (P2P 8733, RPC 8732, ord HTTP 18081)
python3 tools/chain.py status
```

### 6.2 Backend Launch Commands

**Backend A — Local Inkling Mind (`llama-server`, OpenAI-compatible on `:8081`):**
```bash
llama-server \
  --model /path/to/Inkling-2-Mini-IQ4_NL.gguf \
  --alias staccs/Inkling-2-Mini-QWork-IQ4 \
  --host 127.0.0.1 --port 8081 \
  --jinja
```

**Backend B — Flagship Amazon Ergo MXFP8 + DSpark (`SGLang` on `:30000`, 8×B200 / 8×MI325X / 16×H200):**
```bash
python3 -m sglang.launch_server \
  --model-path staccs/Ergo-mxfp8-Qwencoin \
  --speculative-algorithm DSPARK \
  --speculative-draft-model-path staccs/Ergo-dspark-Qwencoin \
  --tp 8 \
  --host 0.0.0.0 --port 30000
```

**Backend B (Alternative) — Flagship Amazon Ergo MXFP8 + DSpark (`vLLM` on `:8000`):**
```bash
vllm serve staccs/Ergo-mxfp8-Qwencoin \
  --tensor-parallel-size 8 \
  --speculative-config '{"method":"dspark","model":"staccs/Ergo-dspark-Qwencoin","num_speculative_tokens":8}' \
  --host 0.0.0.0 --port 8000
```

### 6.3 Example `fleet_config.json` for `ergo_fleet_router.py`

```json
{
  "router_host": "127.0.0.1",
  "router_port": 8788,
  "default_policy": "auto",
  "auto_frontier_char_threshold": 4000,
  "auto_frontier_keywords": ["audit", "slashing", "covenant", "refactor", "hashfun", "architecture", "qwork"],
  "guardrails": {
    "mind_step_sats": 100000000,
    "mind_limit_sats": 500000000,
    "require_approval_for_spend": true
  },
  "node": {
    "qwencoind_rpc_url": "http://127.0.0.1:8732",
    "ord_http_url": "http://127.0.0.1:18081",
    "seed_url": "https://huggingface.co/staccs/qwencoin/resolve/main/SEEDS"
  },
  "circuit_verifier": {
    "mode": "shard_or_http",
    "shard_path": "./model-qwencoin-circuits.safetensors",
    "http_endpoint": "http://127.0.0.1:8790"
  },
  "backends": [
    {
      "name": "inkling-local",
      "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
      "aliases": ["inkling", "inkling-iq4", "local", "fast"],
      "tier": "local",
      "dialect": "inkling_json_and_hermes",
      "base_url": "http://127.0.0.1:8081",
      "priority": 10,
      "timeout_sec": 60
    },
    {
      "name": "ergo-mxfp8-flagship",
      "model_id": "staccs/Ergo-mxfp8-Qwencoin",
      "aliases": ["ergo", "ergo-mxfp8", "ergo-flagship", "frontier"],
      "tier": "frontier",
      "dialect": "ergo_ctrl3_ctrl4",
      "base_url": "http://127.0.0.1:30000",
      "priority": 100,
      "timeout_sec": 180
    }
  ]
}
```

### 6.4 Starting & Verifying the Fleet Router
```bash
# Offline zero-dependency self-test (no live GPU cluster or node required)
python3 ergo_fleet_router.py --self-test

# Live router serving OpenAI-compatible /v1/chat/completions + /v1/models + /v1/circuit/verify
python3 ergo_fleet_router.py --config fleet_config.json --registry QWENCOIN-MODEL-REGISTRY.json
```

---

## 7. Operational Verification Checklist

Before enabling live spending or automated Graph posting on a multi-model fleet:
1. Confirm `model-qwencoin-circuits.safetensors` SHA-256 equals `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` (`252` tensors: `72 qwork + 164 sha256 + 16 aichat_fyi`) and `verify_ergo_qwencoin.py` reports `verdict: PASS` (`53/53` SHA-256 intact, `4/4` ablations, `3/3` QWork golden vectors, exact `qwork.bin` round-trip `8f53884f...2c03`, and `16/16` `aichat.fyi` weight tables covering all 145 atomic actions).
2. Confirm every mind backend has either a distinct bonded `qwg` identity OR routes all `head`/`post` writes through a single `EpochHeadGuard`.
3. Confirm `MIND_STEP` and `MIND_LIMIT` are explicitly set (never leave unbounded spend enabled on untested prompts) and `CLI_DENY` blocks wallet export / chain rewrite commands.
4. Confirm `qwencoind` is synced to peers via `SEEDS` (`157.157.221.30:21561` or current `staccs/qwencoin/resolve/main/SEEDS`) and `ord /status` height matches `getblockcount`.
