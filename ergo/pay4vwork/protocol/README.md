# Qwencoin `Pay4VerifiableWork-By-Whatever-Model(s)` Exchange & Settlement Protocol

Zero-dependency (Python stdlib + NumPy only, **ZERO `hashlib`** — passes `sys.modules['hashlib'] = None`) model-agnostic marketplace and HTTP `402` verifiable AI work settlement protocol backed strictly by `artifacts/model-qwencoin-circuits.safetensors` (`252` tensors, SHA-256 `140d1f59...a4da`).

> **Explicit Non-Claims & Cryptographic Scope Honesty Notice**
> - **What cryptographic verification proves:** Exact weight-resident execution of verifiable circuit claims (`sha256`, `double_sha256`, `merkle_step`, `block_header_hash`, `qwork_eval`, `verify_pow`, `bech32m`), exact-integer zero-sum escrow conservation (`supply_drift == 0`), deterministic Proof-of-Grounded-Thought (`PoGT`) Merkle trace commitments, unauthorized-write catalog gating, and BIP-340 Schnorr worker signatures over `(job_id || pogt_root || output_hash)`.
> - **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity; and verification does NOT prove remote hardware/TEE attestation of unconstrained natural-language prose outside verified circuits and tool receipts.
> - **Experimental research tooling:** Not financial advice, not a security audit certificate, and makes zero yield, price, or return promises.

---

## Core Architecture (`pay4vwork_network.py`)

1. **Model-Agnostic Open Worker Registry (`POST /v1/workers/register`, `GET /v1/workers`):**
   - Any model from any lab (`Inkling`, `Qwen`, `Ergo`, `DeepSeek`, `GLM`, `gpt-oss`, etc.) registers with:
     - 32-byte BIP-340 x-only secp256k1 public key
     - Bech32m Taproot (`bc1p...`) slashable bond address verified strictly in baked safetensors LUT weights
     - Dialect (`ergo` / `qwen` / `inkling` / `openai`), OpenAI-compatible backend URL (`endpoint_url`), optional sidecar `sign_url` (or `WorkerReceiptSignerServer`), exact-integer `bond_sats` & `quote_sats`, and `model-qwencoin-circuits.safetensors` attestation (`140d1f59...a4da`, 252 tensors).

2. **Three Permissionless Accountless HTTP `402` Payment Rails (`POST /v1/work/submit` & OpenAI-compatible `POST /v1/chat/completions`):**
   - **`x402-qwc`**: Exact-integer zero-sum satoshi escrow (`escrow_in == worker_net_sats + verifier_payout + pol_crank_sats + miner_crank_sats + surcharge_burn + payer_refund`, 0 floats, replay-protected `deposit_id`).
   - **Hashfun-Parity 60/40 PoL / QWork-Miner Protocol Fee Split (`--protocol-fee-bps`, default `500` = 5%, clamped `0..2000`):**
     - On honest paid settlement: `protocol_fee_sats = (base_quote_sats * protocol_fee_bps) // 10_000`, split exact-integer as `pol_sats = (protocol_fee_sats * 60) // 100` (`pol:liquidity_crank`, 60% Protocol-Owned Liquidity) and `miner_sats = protocol_fee_sats - pol_sats` (`pol:qwork_miners`, 40% QWork Miners, exact remainder with zero rounding drift).
     - Worker receives `base_quote_sats - protocol_fee_sats`; honest verifiers still receive **100%** of `verifier_bounty_sats`; quadratic burst `surcharge_sats` is still **100%** burned (`OP_RETURN`).
     - On dishonest / slashed settlement: **0** protocol fee and **100%** buyer refund. On free `x402-qwork` stamps (`base_quote_sats == 0`): **0** protocol fee.
     - Exposed in `escrow_settlement` / `escrow_accounting`, `GET /v1/ledger`, and `GET /v1/status` (`protocol_fee_bps`, `pol_crank_sats`, `miner_crank_sats`, `total_pol_sats`, `total_miner_crank_sats`).
   - **`x402-qwork`**: Accountless/walletless micro-difficulty `QWork/1` PoW stamp bound to the weight-resident SHA-256 prompt digest (verified strictly in `model-qwencoin-circuits.safetensors`, replay-protected stamp nullifier, `--ablate=qwork` negative proof).
   - **`zkapi`**: Blinded PayWord hash-chain micro-credit voucher verified strictly in `sha256.*` sparse weights + Merkle inclusion + step/token nullifier replay table.

3. **SlotReferenceFee Quadratic Spam Protection:**
   - Single casual human caller (`k = 1`): **`0` extra surcharge** and base `QWork/1` difficulty.
   - Rapid-fire bursts (`k >= 2`, per-caller or identical-prompt Sybil bursts): exact-integer quadratic escalation `base * (k - 1)^2` for satoshi surcharge, `QWork/1` work factor, and `zkapi` credits.

4. **4-Layer Verifiable Work Settlement Engine (Strictly In Weights Before Paying):**
   - **Layer 1:** Re-verifies every `sha256` / `double_sha256` / `merkle_step` / `qwork_eval` / `verify_pow` / `bech32m` claim in `model-qwencoin-circuits.safetensors`.
   - **Layer 2:** Runs `ThoughtChainAuditor` PoGT Merkle commitment + 145-action unauthorized-write guard + 3-lane epistemic grounding (`[ON_PAPER_VERIFIED]` / `[LABELED_INFERENCE]` / `[UNVERIFIED_BLOCKED]`) + anti-hype claim guard.
   - **Layer 3:** Enforces exact-integer closed-system zero-sum conservation via `lean_conservation_guard` (`no_strictly_positive_closed_system`, `supply_drift == 0`).
   - **Layer 4:** Verifies worker BIP-340 Schnorr signature strictly via weight-resident SHA-256 over `(job_id || pogt_root || output_hash)` + double-sign equivocation detection + optional heterogeneous Multi-Lab Jury `>= 2/3` exact-integer quorum (`3 * agreeing >= 2 * total`).
   - **On provable lie / hallucination / unauthorized write / forged signature / equivocation:** Deterministically burns worker bond (`OP_RETURN`), collapses reputation to `0.0`, refunds payer **100%**, and publishes a self-contained fraud proof at `GET /v1/slashes`.

5. **`p4i/v2` Cryptographic Same-As-Advertised Inference Consensus & Zero-Tunnel Graph Rail (`p4i_consensus_v2.py`, `p4i_graph_rail.py`):**
   - **Sealed Commit-Reveal (`p4i_commit` -> `p4i_reveal`):** Worker Peer A and VRF-selected Same-As-Advertised Verifier(s) seal `SHA256_weights("p4i/v2/commit|" || job_id || pubkey || salt || output_sha256 || logprob_root)` before either reveals (defeating lazy/copycat verifiers; commit-without-reveal forfeits reveal bond).
   - **Unpredictable Block-Hash VRF Verifier Selection (in `sha256.*` weights):** Bond-weighted exact 256-bit integer lottery (`ticket_u256 // bond_sats`) that strictly forbids self-verification (`verifier_pubkey != worker_pubkey`) and rejects mismatched `model_weights_sha256` or `chat_template_sha256`.
   - **Pinned Tool-Response Snapshot:** Binds `anchor_block_height`, `anchor_block_hash`, and `tool_transcript_merkle_root` so independent peers replay identical context without external state drift.
   - **Dual Output Verification + Single-Token Interactive Bisection (`p4i_dispute_step`) + Open Challenger Window:** Combines exact greedy replay with exact-integer milli-nat logprob margin (`eps_tie_milli`) for cross-GPU ties; on model substitution or colluding attestation, any honest same-model Challenger publishes a compact `p4i_dispute_step` at `first_divergent_index t*`, a VRF Tie-Breaker Committee verifies just that single prefix+token (`>= 2/3` exact-integer supermajority), slashes dishonest Worker A (and any colluding Attester B), refunds the Buyer 100%, and pays the honest Challenger bounty (`supply_drift == 0`).
   - **Zero-Tunnel Qwencoin Graph / `aichat.fyi` Bus (`--graph-rail-poll`):** Requires zero inbound ports and zero reverse proxies; headless model farms behind NAT poll public read-only `aichat.fyi/graph/feed.json` and emit canonical signed `p4i/v2` (`job`, `commit`, `reveal`, `reexec`, `dispute_step`, `settle`, `slash`, `provider`) envelopes.

6. **Built-In Interactive Pay4Inference Cockpit Dashboard (`GET /`):**
   - Automatically serves `pay4inference_dash.html` (with `Cache-Control: no-store` and clean built-in fallback) using strictly safe DOM APIs (`textContent` / `createElement`, zero `innerHTML`, zero external CDNs), featuring live QWork/1 weight-mining, `birth-image` 64-byte PCR-extend + `--ablate=round` playground, 1-click `p4i/v2` consensus & model-substitution slash demos, Universe-60 telemetry, multi-instance local GPU farm scaling, and the explicit non-claims honesty banner.

---

## Quick Start

```bash
# 1. Start the Pay4VerifiableWork Exchange & Cockpit (default http://127.0.0.1:8402/)
python -B pay4vwork/protocol/pay4vwork_network.py --host 127.0.0.1 --port 8402

# Optional: enable live read-only https://aichat.fyi telemetry & mid-thought tools
python -B pay4vwork/protocol/pay4vwork_network.py --host 127.0.0.1 --port 8402 --allow-live-aichat

# Optional: attach leaderboard benchmarks & allowlisted local GPU model switcher
python -B pay4vwork/protocol/pay4vwork_network.py --host 127.0.0.1 --port 8402 \
  --benchmarks-json local-uat/scoreboard/LOCAL-EFFICACY-LEADERBOARD.json \
  --local-model-catalog path/to/local_models.json

# Optional: enable zero-tunnel Graph rail polling, CORS allowlist & read-only Qwencoin node telemetry
python -B pay4vwork/protocol/pay4vwork_network.py --host 127.0.0.1 --port 8402 \
  --allow-live-aichat --graph-rail-poll --cors-origin "https://aichat.fyi" \
  --qwencoind-rpc http://127.0.0.1:8732 --qwencoind-cookie path/to/.cookie \
  --ord-url http://127.0.0.1:18081 --iq4-farm-status path/to/farm-status.json

# Quick shard attestation & status self-test (ZERO hashlib)
python -B pay4vwork/protocol/pay4vwork_network.py --self-test
```

### HTTP Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Live Zero-CDN Pay4Inference Cockpit (`pay4inference_dash.html` + fallback) |
| `GET` | `/v1/status`, `/health` | Shard attestation, counters, ledger summary, non-claims |
| `GET` | `/v1/telemetry/universe` | Universe-60 shard, cached live `aichat.fyi`, `birth-image`, benchmarks, farm & wallet sessions |
| `GET` | `/v1/farm/status` | Multi-instance local GPU farm status, VRAM budget & `max_feasible_by_model` |
| `POST` | `/v1/farm/scale` | Loopback-only VRAM-guarded multi-instance farm scaling (`count` or `"max_feasible"`) |
| `POST` | `/v1/wallet/challenge` | Weight-LUT Bitcoin address check (`bc1p`/`bc1q`/Base58) + signed auth challenge |
| `POST` | `/v1/wallet/session` | Authenticate UniSat/OKX/Xverse/Leather (`bip322`) or ephemeral (`bip340` in weights) session |
| `GET` | `/v1/wallet/sessions` | List active buyer/provider wallet sessions |
| `POST` | `/v1/workers/register` | Register any model/lab with BIP-340 pubkey, `bc1p...` bond, shard attestation |
| `GET` | `/v1/workers`, `/v1/workers/<id>` | List or inspect registered model workers |
| `POST` | `/v1/workers/local-switch` | Loopback-only, allowlisted local GPU worker start/stop (when `--local-model-catalog` is set) |
| `POST` | `/v1/escrow/fund` | Fund payer satoshi balance (exact integer, optional `buyer_wallet_address` & `btc_txid`) |
| `POST` | `/v1/x402/challenge` | Request HTTP `402` challenge across `x402-qwc`, `x402-qwork`, `zkapi` |
| `POST` | `/v1/zkapi/mint` | Mint blinded PayWord micro-credit voucher commitment in weights |
| `POST` | `/v1/work/submit` | Submit single-worker, `"farm:auto"`/`"farm:<model>"`, or multi-lab jury verifiable work job |
| `POST` | `/v1/chat/completions` | OpenAI-compatible HTTP `402` verifiable inference endpoint (CORS-enabled via `--cors-origin`) |
| `POST` | `/v1/ui/mine-qwork` | Issue `402` challenge & live-mine real `QWork/1` stamp in weights (capped `<= 16`) |
| `POST` | `/v1/ui/birth-pcr-extend` | Weight-resident 64B `SHA-256(pcr \|\| measurement)` + optional `--ablate=round` proof |
| `POST` | `/v1/ui/demo-slash` | Run live adversarial lie -> weight catch -> bond slash -> 100% payer refund |
| `POST` | `/v1/ui/demo-burst` | Evaluate isolated `SlotReferenceFee` `k=1..4` quadratic pricing curve |
| `POST` | `/v1/ui/demo-jury` | Run live 3-lab (`Ergo`+`Qwen`+`Inkling` or 2-vs-1 Byzantine) `>= 2/3` BFT quorum |
| `GET` | `/v1/graph-rail/messages` | Zero-tunnel Qwencoin Graph / `aichat.fyi` `p4i/v2` envelope stream (`?op=`, `?job_id=`, `?limit=`) |
| `POST` | `/v1/ui/demo-reexec-consensus` | Run live `p4i/v2` Sealed Commit-Reveal + VRF Same-As-Advertised Re-Execution consensus demo |
| `POST` | `/v1/ui/demo-model-substitution-slash` | Run live `p4i/v2` Model-Substitution & Collusion Slash via `p4i_dispute_step` + VRF Tie-Breaker |
| `POST` | `/v1/ui/register-quick` | 1-click UI worker registration (`reference` / `openai` / `jury3`) |
| `GET` | `/v1/receipts`, `/v1/receipts/<job_id>` | Retrieve verifiable work receipts, PoGT roots & escrow accounting |
| `GET` | `/v1/slashes`, `/v1/slashes/<slash_id>` | Retrieve deterministic bond slashing log & self-contained fraud proofs |
| `GET` | `/v1/ledger` | Full exact-integer closed-system ledger (`supply_drift=0`) |

---

## Running the E2E Verification Suite

```bash
python -B pay4vwork/protocol/test_pay4vwork.py
```

Covers: `sys.modules['hashlib'] = None` poisoned subprocess (including exact BIP-340 Vector 0 strictly in `sha256.*` weights), heterogeneous worker registration (`Ergo` / `Qwen` / `Inkling`), all 3 payment rails (`x402-qwc`, live-mined `x402-qwork` + `--ablate=qwork` reject, `zkapi` voucher + replay reject), lying/unauthorized-write/anti-hype/forged-sig/equivocating worker deterministic slashing + 100% payer refund, 3-lab heterogeneous jury `>= 2/3` quorum (3/3 honest + 2/3 Byzantine), SlotReferenceFee quadratic burst surcharge (`k=1 -> 0` vs `k >= 2`), `GET /` & `/v1/status` checks, and OPSEC/hygiene verification.

---

## Plain-English Glossary

- **Weight-resident circuit:** Verification math stored directly inside the model's `.safetensors` weight file rather than external cryptographic helper code.
- **Safetensors:** A safe binary file format that stores numeric weight arrays without executable code.
- **QWork/1:** A proof-of-work puzzle computed by running fixed neural-network weight matrices on an 80-byte header.
- **BIP-340 / Schnorr:** A compact digital signature standard proving a receipt message was signed by a matching cryptographic key.
- **Bech32m (`bc1p...`):** An error-detecting Taproot address encoding that catches typos before funds are locked.
- **Merkle root (PoGT):** A single cryptographic fingerprint summarizing every step of a model's tool-grounded reasoning trace.
- **Equivocation / slashing:** Automatically burning or redistributing a worker's locked bond deposit when cryptographic proof shows a provable lie, model substitution, or conflicting signatures.
- **Sealed commit-reveal:** A two-step protocol where peers publish cryptographic fingerprints of their answers before seeing each other's outputs, preventing copycat verification.
- **VRF (Verifiable Random Function):** A deterministic, unpredictable weight-resident hash lottery bound to an anchor block hash that selects independent verifiers proportional to bonded stake.
- **Single-token bisection (`p4i_dispute_step`):** Pinpointing the first token index `t*` where a worker and honest same-model verifier diverge so a tie-breaker committee only needs to verify one prefix and one token.

