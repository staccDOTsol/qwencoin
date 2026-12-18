# Weight-Resident Cryptographic Reproducibility & Verifiable Research Archive Bundler

Deterministic, tamper-evident research archive bundler (`repro_bundle.py`) that computes every file digest and every RFC-6962 Merkle tree node **strictly inside `artifacts/model-qwencoin-circuits.safetensors`** using pure Python stdlib + NumPy with **zero `hashlib`** (verified under `sys.modules['hashlib'] = None`).

## What It Does

1. **Arbitrary-Length Weight-Resident SHA-256 (FIPS 180-4):**
   - `WeightSHA256Stream` streams files of any length (`0 B`, `55 B`, `120 B`, `512 B`, `4,096 B`, multi-MB) in 64-byte blocks strictly through the neural sparse predicate-step weight tensors (`sha256.iv`, `sha256.schedule`, `sha256.round`, `sha256.feed`) loaded from `model-qwencoin-circuits.safetensors`.
   - Short payloads (`<= 120 B`, including RFC-6962 interior nodes) execute via `ErgoQwencoinWeights.sha256_bytes()` across all four sparse stages (`pad`, `schedule`, `round`, `feed`).
2. **Deterministic RFC-6962 Archive Receipts:**
   - Seals any directory of open-source code, benchmark receipts, JSONL datasets, or formal proofs into:
     - `REPRO-BUNDLE-RECEIPT.json`: canonical UTF-8 sorted manifest, weight-resident SHA-256 digests, block counts, RFC-6962 leaf hashes (`0x00 || entry`), per-file RFC-6962 audit inclusion proofs (`0x01 || left || right`), Merkle root, and bundle commitment.
     - `REPRO-RECEIPT-CARD.md`: portable human-readable reproducibility summary card.
   - Zero wall-clock timestamps and zero absolute/local paths inside generated receipts — repeated runs are byte-for-byte identical.
3. **Independent Verification & Weight-Ablation Sensitivity:**
   - `--verify-bundle` independently re-hashes every file on disk and verifies every RFC-6962 inclusion proof, root, and commitment strictly in weights — catching 1-byte tampers, missing files, extra unverified files, renamed/swapped entries, or tampered proofs.
   - `--ablate=round` disables `sha256.round` predicate weights, causing digests to collapse to the SHA-256 IV (`6a09e667...5be0cd19`) and proving verification genuinely runs inside the safetensors weights.

## Usage

```bash
# Bundle a research archive directory (emits REPRO-BUNDLE-RECEIPT.json + REPRO-RECEIPT-CARD.md)
python -B repro_bundle.py path/to/archive

# Verify a bundled directory strictly in weights (exit 0 = VERIFIED, exit 2 = FAILED)
python -B repro_bundle.py --verify-bundle path/to/archive

# Demonstrate weight-ablation failure on an intact bundle (expected exit 2)
python -B repro_bundle.py --verify-bundle path/to/archive --ablate=round

# Compute exact FIPS 180-4 SHA-256 of any file strictly in weights
python -B repro_bundle.py --hash-file path/to/file.bin --json
```

## Verification Suite

```bash
python -B test_repro_bundle.py
```

Covers:
- AST zero-`hashlib` / zero-external-crypto enforcement and path/secret/`__pycache__` hygiene.
- Poisoned subprocess execution with `sys.modules['hashlib'] = None`.
- Multi-block FIPS 180-4 file digest parity across `0 B`, `55 B`, `56 B`, `64 B`, `119 B`, `120 B`, `121 B`, `512 B`, and `4,096 B` (plus odd 17 B streaming chunk splits).
- Exact RFC-6962 Merkle tree roots and audit inclusion proofs across tree sizes `n = 0..9` plus 5 proof-tamper modes.
- Live end-to-end CLI bundling, determinism, `--verify-bundle`, 1-byte final-block tamper rejection, missing file rejection, extra file rejection, and `--ablate=round` break proof.

## Files

- `repro_bundle.py` — Weight-resident streaming SHA-256 engine, RFC-6962 Merkle tree, receipt/card generator, verifier, and CLI.
- `test_repro_bundle.py` — End-to-end verification and adversarial test suite.
- `README.md` — Usage and architecture overview.
