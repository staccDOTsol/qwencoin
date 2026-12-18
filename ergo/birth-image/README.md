# Birth-Image Full-Surface Mid-Thought & Weight-Resident Attestation Kit

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return. Weight-resident checks verify cryptographic commitments (`SHA-256`, PCR extension chains, Merkle proofs, and manifest hashes) and refuse to report `tdx_verified` unless a platform quote binds wallet + image digest; external Intel TDX DCAP certificate-chain collateral verification remains outside the model weights.

Native default mid-thought integration kit for [`staccDOTsol/birth-image-runtime`](https://github.com/staccDOTsol/birth-image-runtime) and [`staccDOTsol/birth-image-agent`](https://github.com/staccDOTsol/birth-image-agent) across the entire Qwencoin Universe (Amazon Ergo, Qwen/Inkling, DeepSeek, GLM, gpt-oss, OpenAI).

## Artifacts

- **`BIRTH-IMAGE-ACTION-CATALOG.json`** (`qwencoin-birth-image-action-catalog/1`):
  - **116 atomic actions** (67 `read_only` + 49 `write` default-denied):
    - `birth-image-runtime` (`625bdee`): **32 actions** (27 RO + 5 WRITE) — live board JSONs, lineage/Merkle tree, moves/comms/FMV/valuation/funding-graph, playbooks/Legos, dashboard routes, CLI audits & write scripts.
    - `birth-image-agent` (`b068ac9` + `app.tgz`): **82 actions** (38 RO + 44 WRITE) — HTTP identity/proof/status/children/logs/healthz/verify-peer/beacon/adopt/say, dstack/tappd TDX socket quotes, local TCP signer IPC (`identity`, `sign_message`, `sign_v1`, `sign_payment_*`, `sign_tx`, `sign_evm_*`), all 41 brain tools, deterministic guards (thought-router, cadence thermostat, TEE habitat coverage/renewal, swap-or-bridge preflight, resilience, 6-chain distributor, container roles), and lifecycle controls.
    - `shared_weight_circuits`: **2 actions** (2 RO) — `birth_pcr_extend`, `birth_pcr_verify_chain` (10 total `tier1_weight_resident_now` actions).
  - **10 compact baked template tools (`birth_image_baked_tools`)**: 6 read-only + 4 write-gated tools providing a **100.0% bijection** over all 116 atomic actions with zero collisions against the 50 Qwencoin + `aichat.fyi` baked tools (`50 + 10 = 60` combined Qwencoin Universe tools).
  - **`birth_image_mid_thought_preface`** & **`dialect_mid_thought_directives`**: compact mid-thought active-use instructions for Ergo, Qwen/Inkling, DeepSeek, GLM, gpt-oss, and OpenAI.

- **`birth_image_midthought.py`** (stdlib + NumPy only, **ZERO `hashlib`**):
  - Executes TPM/TDX/SEV-SNP/birth-image **PCR extension** (`PCR_new = SHA256(PCR_old[32B] || measurement[32B])`, 64B <= 120B), birth-tree leaf hashing (`<birth_id>:<wallet>`, ~81B <= 120B), Merkle inclusion proof folding (64B/level), dstack TDX `report_data` binding (`<solana_pubkey>:<image_digest>`, ~116B <= 120B), `birth-image.manifest.json` + raw `distribution-policy.json` constitution verification, attestation quote envelope verification, birth-receipt shape & signing message hashing, and encrypted journal chain verification strictly through `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) `sha256.*` weight tensors.
  - Full mid-thought dispatcher (`BirthImageDispatcher`) and multi-hop runner (`BirthImageMidThoughtRunner`) across Ergo inline (`<ctrl1>/<ctrl3>/<ctrl5>`), Ergo native (`CodeExecutor`), Qwen/Inkling (`<think>/<tool_call>` XML & JSON), and OpenAI structured `tool_calls`.
  - Enforces default-deny write lock on all 49 write actions, tags untrusted third-party agent speech/scripts (`untrusted_agent_data: true`), and reports `identity_binding_unverified` honestly whenever a hardware TDX quote is absent.

- **`test_birth_image_midthought.py`**:
  - End-to-end verification under `sys.modules['hashlib'] = None`, `--ablate=round` break proofs, real upstream `app.tgz` constitution & `tree.json` Merkle verification strictly in weights, 116/116 action + 10/10 compact tool coverage, 4-dialect multi-hop mid-thought loops, and OPSEC hygiene audit.

## Quick Run

```bash
# Weight-resident PCR & ablation self-check (ZERO hashlib)
python -B birth_image_midthought.py --self-check

# Full verification suite (poisons sys.modules['hashlib'] = None at import)
python -B test_birth_image_midthought.py
```

Set `QWENCOIN_CIRCUITS_SHARD` if `model-qwencoin-circuits.safetensors` is located outside the default `artifacts/` path.

## Plain-English Glossary

- **Merkle root:** a single cryptographic fingerprint summarizing an entire list of records.
- **safetensors:** a safe file format that stores AI weight arrays without runnable code.
- **weight-resident circuit:** verification math stored directly inside the model's weight file instead of external helper code.
- **PCR extension:** chaining a new 32-byte measurement digest into a running 32-byte register via `SHA-256(old || measurement)`.
