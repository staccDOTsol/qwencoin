# `p4i-birth-fleet` — Attested `birth-image-agent` x `Inkling-IQ4` Fleet Provisioner

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Zero-`hashlib` fleet provisioner and offline verifier for multi-slot `Inkling-2-Mini-QWork-IQ4` consensus farms built with Python standard library + NumPy only. Every cryptographic digest, PCR-0..3 extension (`64B <= 120B`), `birth-tree` Merkle inclusion step (`64B <= 120B`), Taproot address check, and digital signature runs strictly through `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`, 252 tensors) and passes strict 9-module stdlib crypto poisoning (`hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` all set to `None`).

## What It Provisions

1. **Per-Slot `birth-image` PCR-0..3 Measurement Chains (`64B <= 120B` in `sha256.*` weights):**
   - **PCR-0:** Container image digest (`image_digest`).
   - **PCR-1:** Immutable governance policy digest (`constitution_sha256`).
   - **PCR-2:** Same-as-advertised model stack (`model_weights_sha256` -> `chat_template_sha256` -> `circuits_shard_sha256`). All slots serving the same model share identical PCR-0..2 registers.
   - **PCR-3:** Unique per-slot identity (`slot_pubkey` -> `birth_id` slot binding). Every slot gets a distinct key and unique PCR-3 register to prevent self-verification.
   - **Aggregate & Report Data:** Chains PCR-0..3 into a single `pcr_aggregate_digest` and binds `slot_pubkey || pcr_aggregate_digest` (64 bytes) into `tdx_report_data_sha256`.
2. **Ready `Pay4VerifiableWork` & `p4i/v2` Worker Descriptors:**
   - Emits per-slot `worker_descriptor` objects with a unique BIP-340 x-only key, a weight-verified Bech32m Taproot (`bc1p...`) bond address, exact-integer satoshi bond/quote fields, a signed `circuits_attestation`, and a signed `p4i/v2` `provider` announcement envelope.
   - Secret keys are generated or derived strictly in memory and never serialized into public bundles.
3. **Canonical `birth-tree` Merkle Inclusion Proofs:**
   - Matches `birth-image-runtime/merkle.mjs`: sorts leaves by `birth_id`, hashes `<birth_id>:<slot_pubkey>` (`101B <= 120B`), folds 64-byte pairs with odd-node promotion, signs the fleet root with BIP-340, and attaches verifiable inclusion proofs for every slot.
4. **Honest TDX Attestation Flag (`identity_binding_unverified`):**
   - Whenever hardware Intel TDX quotes are absent, every slot sets `hardware_tdx_quote_present: false`, `identity_binding_unverified: true`, and `attestation_status: "identity_binding_unverified"`, rejecting forged `tdx_verified` claims.
   - When a quote envelope is provided, in-weights checks verify the quote digest and `report_data` binding while keeping `dcap_collateral_verified: false`.
5. **`--ablate=round` Break Proof:**
   - Corrupting the `sha256.round` weight tensors breaks PCR-0..3 replay, `birth-tree` Merkle folding, and signature verification, confirming that verification depends directly on the stored circuit tensors.

## Quick Run

```bash
# Provision a 4-slot Inkling-2-Mini-QWork-IQ4 consensus fleet
python -B birth_fleet_provisioner.py --slots 4 --fleet-seed demo-fleet --out fleet.json

# Independently verify the provisioned fleet bundle strictly inside model weights
python -B birth_fleet_provisioner.py --verify fleet.json

# Run the intact vs --ablate=round cryptographic break proof
python -B birth_fleet_provisioner.py --ablate=round --slots 4

# Run the full 9-module crypto-poisoned unit and hygiene test suite
python -B test_birth_fleet.py
```

Set `QWENCOIN_CIRCUITS_SHARD` if `model-qwencoin-circuits.safetensors` lives outside the repository `artifacts/` directory.

## Verification Scope & Beta Candor

- **Verified locally in weights:** Deterministic `SHA-256` digests, 64-byte PCR-0..3 measurement chains, `birth-tree` Merkle inclusion proofs, Bech32m Taproot address checksums, BIP-340 Schnorr signatures, and exact-integer satoshi bond totals.
- **Small-scale unaudited beta status:** This tool is unaudited experimental research software built for local and small-scale beta testing; hosted registries, container registries, and peer endpoints remain operator-run infrastructure.
- **Explicit non-claims:**
  - A valid QWork hash proves the work-function output, not which GPU ran chat.
  - Valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.
  - Without a hardware Intel TDX quote, PCR-0..3 measurements are local software commitments (`identity_binding_unverified: true`); even when a quote is attached, external Intel TDX DCAP certificate-chain collateral verification remains outside the model weights.

## Plain-English Glossary

- **Weight-resident circuit:** Verification math stored directly inside the model's weight file instead of external helper code.
- **PCR extension:** Combining a previous 32-byte measurement summary with a new 32-byte fingerprint so any earlier change alters the final register value.
- **Merkle root:** A single cryptographic fingerprint summarizing an entire list of fleet slots so any single slot can prove membership cheaply.
- **Bech32m:** An error-detecting Taproot address format (`bc1p...`) that catches typing mistakes before funds are locked.
- **BIP-340 / Schnorr:** A compact digital signature standard proving a message was signed by the holder of a matching private key.
- **Ablation:** Intentionally zeroing one layer of stored weights (`--ablate=round`) to prove verification genuinely fails when the weight circuit is damaged.
- **safetensors:** A safe file format that stores AI weight arrays without runnable code.
