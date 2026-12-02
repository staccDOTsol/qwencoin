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
   - **`x402-qwc`**: Exact-integer zero-sum satoshi escrow (`escrow_in == worker_payout + slash_burn + payer_refund`, 0 floats, replay-protected `deposit_id`).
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

5. **Built-In Interactive Pay4Inference Cockpit Dashboard (`GET /`):**
   - Automatically serves `pay4inference_dash.html` (with `Cache-Control: no-store` and clean built-in fallback) using strictly safe DOM APIs (`textContent` / `createElement`, zero `innerHTML`, zero external CDNs), featuring live QWork/1 weight-mining, `birth-image` 64-byte PCR-extend + `--ablate=round` playground, 1-click slashing/burst/3-lab jury demos, Universe-60 telemetry, optional allowlisted local GPU fleet switching, and the explicit non-claims honesty banner.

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

# Quick shard attestation & status self-test (ZERO hashlib)
python -B pay4vwork/protocol/pay4vwork_network.py --self-test
```

### HTTP Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Live Zero-CDN Pay4Inference Cockpit (`pay4inference_dash.html` + fallback) |
| `GET` | `/v1/status`, `/health` | Shard attestation, counters, ledger summary, non-claims |
| `GET` | `/v1/telemetry/universe` | Universe-60 shard, cached live `aichat.fyi`, `birth-image`, benchmarks & local GPU state |
| `POST` | `/v1/workers/register` | Register any model/lab with BIP-340 pubkey, `bc1p...` bond, shard attestation |
| `GET` | `/v1/workers`, `/v1/workers/<id>` | List or inspect registered model workers |
| `POST` | `/v1/workers/local-switch` | Loopback-only, allowlisted local GPU worker start/stop (when `--local-model-catalog` is set) |
| `POST` | `/v1/escrow/fund` | Fund payer satoshi balance (exact integer, zero-sum tracked) |
| `POST` | `/v1/x402/challenge` | Request HTTP `402` challenge across `x402-qwc`, `x402-qwork`, `zkapi` |
| `POST` | `/v1/zkapi/mint` | Mint blinded PayWord micro-credit voucher commitment in weights |
| `POST` | `/v1/work/submit` | Submit single-worker or multi-lab jury verifiable work job |
| `POST` | `/v1/chat/completions` | OpenAI-compatible HTTP `402` verifiable inference endpoint |
| `POST` | `/v1/ui/mine-qwork` | Issue `402` challenge & live-mine real `QWork/1` stamp in weights (capped `<= 16`) |
| `POST` | `/v1/ui/birth-pcr-extend` | Weight-resident 64B `SHA-256(pcr \|\| measurement)` + optional `--ablate=round` proof |
| `POST` | `/v1/ui/demo-slash` | Run live adversarial lie -> weight catch -> bond slash -> 100% payer refund |
| `POST` | `/v1/ui/demo-burst` | Evaluate isolated `SlotReferenceFee` `k=1..4` quadratic pricing curve |
| `POST` | `/v1/ui/demo-jury` | Run live 3-lab (`Ergo`+`Qwen`+`Inkling` or 2-vs-1 Byzantine) `>= 2/3` BFT quorum |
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
- **Equivocation / slashing:** Automatically burning a worker's locked bond deposit when cryptographic proof shows a provable lie or conflicting signatures.

