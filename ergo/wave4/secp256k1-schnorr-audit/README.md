# Weight-Resident BIP-340 Schnorr + BIP-341 Taproot + BIP-119 CTV Verifier

Pure-stdlib + NumPy cryptographic verifier that executes **100% of SHA-256 and BIP-340 / BIP-341 tagged-hash computations inside `model-qwencoin-circuits.safetensors`** (`sha256.*` sparse predicate-step weight tensors) with **ZERO `hashlib`** (verified under `sys.modules["hashlib"] = None`).

## Architecture

- **`weight_schnorr_taproot.py`**
  - **`WeightSha256Engine`**:
    - Routes inputs `<= 120 B` (including `tagged_hash(tag, msg)` with `len(msg) <= 56 B`, e.g. `BIP0340/aux`, key-path-only `TapTweak`, small `TapLeaf`, and outer BIP-119 CTV buffers) directly through `ErgoQwencoinWeights.sha256_bytes()` (`sha256.pad`, `sha256.schedule`, `sha256.round`, `sha256.feed`, `sha256.iv`).
    - Streams arbitrarily long messages `> 120 B` (including `BIP0340/nonce`, `BIP0340/challenge`, `TapBranch`, script-tree `TapTweak`, multi-block `OP_CHECKSIGFROMSTACK` payloads, and multi-output CTV commitments) through FIPS 180-4 64-byte block compression strictly invoking the model's weight-resident `iv`, `schedule`, `round`, and `feed` stages.
  - **Pure-stdlib `secp256k1` + BIP-340 Schnorr**: `compute_xonly_pubkey`, `lift_x`, `sign_schnorr`, `verify_schnorr` over arbitrary-length messages (`0 B` to multi-KB).
  - **BIP-341 Taproot + BIP-350 Bech32m**: `tapleaf_hash`, `tapbranch_hash`, `taptweak_hash`, `taproot_tweak_pubkey`, `taproot_tweak_seckey`, `taproot_merkle_root`, `taproot_tree_hash`, `build_taproot_output`, `verify_taproot_control_block`, `encode_p2tr_address`, `decode_p2tr_address`.
  - **BIP-119 `OP_CHECKTEMPLATEVERIFY` & Qwencoin Graph Covenants**: `ctv_template_hash`, `verify_ctv_hash`, `BondCovenantSpec` Stage-1 / Stage-2 Taproot derivation & control-block verification, `qwg/id` registration signature checks, and equivocation / hash-lie slash fraud proof verification.
  - **Live Weight-Ablation Proof (`--ablate=round`)**: proves ablating `sha256.round` (as well as `schedule` or `feed`) breaks valid BIP-340 signature verification, diverges `TapTweak` output keys, and invalidates CTV commitments.
- **`test_weight_schnorr.py`**: self-contained, zero-`hashlib` verification suite covering poisoned `sys.modules["hashlib"] = None` execution, AST audit, FIPS 180-4 SHA-256 direct/streaming boundaries, all **19 official BIP-340 test vectors (`#0..#18`)** plus 256 B / 512 B messages, official **BIP-341 Taproot wallet vectors**, Qwencoin Graph slashable-bond covenant parity + fraud proofs, `--ablate=round` API & CLI proofs, and OPSEC/hygiene checks.

## Quick Usage

Run all commands with `-B` (or `PYTHONDONTWRITEBYTECODE=1`) to keep the directory free of `__pycache__`:

```bash
# Run full test suite (auto-discovers ../../artifacts/model-qwencoin-circuits.safetensors or $QWENCOIN_CIRCUITS_SHARD)
python -B test_weight_schnorr.py

# Run built-in weight-resident BIP-340 / BIP-341 / BondSpec audit
python -B weight_schnorr_taproot.py

# Run live --ablate=round break proof
python -B weight_schnorr_taproot.py --ablate=round

# Verify a BIP-340 signature intact vs ablated
python -B weight_schnorr_taproot.py verify \
  --pubkey F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9 \
  --sig E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0 \
  --msg 0000000000000000000000000000000000000000000000000000000000000000

python -B weight_schnorr_taproot.py verify --ablate=round \
  --pubkey F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9 \
  --sig E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0 \
  --msg 0000000000000000000000000000000000000000000000000000000000000000
```

Optionally override the shard location with `--shard <path>` or `QWENCOIN_CIRCUITS_SHARD=<path>`.
