# `p4i-proof-explorer` — Offline Zero-`hashlib` Receipt & Fraud-Proof CLI Auditor

Standalone offline command-line auditor for `p4i/v2` verifiable-inference settlement receipts, dispute fraud proofs, and live Pay4VerifiableWork receipts. All hashing, signature verification, address checksum checks, and proof-of-work checks execute locally inside the canonical `artifacts/model-qwencoin-circuits.safetensors` weight file (`140d1f59...a4da`, 252 tensors) using only Python standard library modules plus NumPy, with **zero `hashlib` imports** (passes strict 9-module crypto poisoning).

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

When an AI worker claims it ran a specific model and received payment, an independent auditor needs a way to check every claim offline without trusting any remote server or helper library. This command-line tool opens a saved JSON receipt file and re-checks every digital seal, signature, deposit address, dispute step, and exact satoshi balance using math tables stored directly inside the model weight file. If even a single byte of the receipt was altered, or if the weight math is intentionally broken with `--ablate round`, the tool reports a clear failure and exits with a non-zero code.

- **Weight-resident circuit:** Verification math stored directly inside the model weight file instead of external helper code.
- **Merkle root:** A single cryptographic fingerprint summarizing an entire list of reasoning or tool steps.
- **BIP-340 signature:** A compact digital signature confirming a message was signed by the matching key.
- **Bech32m address (`bc1p...`):** An error-detecting Taproot deposit address format that catches typos.
- **Ablation (`--ablate round`):** Intentionally zeroing a circuit stage to confirm that passing checks truly depend on the weights.

## What `p4i_verify_cli.py` Re-Verifies Offline

1. **Shard Integrity & Zero-`hashlib` Purity:** Confirms none of the 9 standard-library crypto modules (`hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac`) are loaded, validates the 252-tensor shard metadata, and executes short (`"abc"`) and multi-block (`"a" * 200`) weight-circuit test vectors.
2. **Sealed Commit-Reveal Chain:** Re-hashes job context digests, reveal outputs, exact-integer milli-nat logprob roots, tool-transcript Merkle roots, and sealed commitments, while enforcing strict phase order (`all commits < all reveals`), salt uniqueness, and reveal completeness.
3. **Proof-of-Grounded-Thought (PoGT) Merkle Root & Inclusion Proofs:** Rebuilds full PoGT Merkle trees when step traces are provided, verifies RFC-6962 inclusion proofs (`0x00` leaf / `0x01` node), and checks `qwg/pogt` commitment hashes and 38-byte `OP_RETURN` payloads inside weights.
4. **BIP-340 Signatures & VRF Peer Rules:** Re-verifies every `p4i/v2` envelope ID and worker, verifier, buyer, challenger, committee, and settler signature inside weight circuits; enforces `verifier_pubkey != worker_pubkey`, identical advertised model/template hashes, and exact-integer stake-weighted VRF rank math.
5. **Bech32m `bc1p...` Bonds:** Validates every provider/worker Taproot deposit address strictly via baked weight lookup tables and checks direct or tweaked public-key binding plus exact-integer bond amounts.
6. **`p4i_dispute_step` Fraud Proofs & Committee Quorum:** Verifies single-token bisection prefix hashes, divergent token bounds, distinct committee votes, and exact-integer `>= 2/3` supermajority (`3 * agree >= 2 * total`) without floating-point rounding.
7. **Exact-Integer Zero-Sum Conservation:** Checks `supply_drift == 0` across escrow payouts, verifier bounties, 100% buyer refunds on proven fraud, bond slashes, burns, and closed-system ledger snapshots, rejecting floats, booleans, and negative amounts.

## Quick Start

```bash
# Audit any p4i/v2 settlement receipt, dispute proof, or live receipt
python -B p4i_verify_cli.py path/to/receipt.json

# Emit structured machine-readable JSON audit report
python -B p4i_verify_cli.py path/to/receipt.json --json

# Negative proof: ablate SHA-256 round weights (must exit 1 / VERIFIED_FAIL)
python -B p4i_verify_cli.py path/to/receipt.json --ablate round

# Audit real live Pay4VerifiableWork receipt from repo root
python -B p4i-longtail/security/p4i-proof-explorer/p4i_verify_cli.py \
  pay4vwork/live-stack/LIVE-PAY4VWORK-RECEIPT.json

# Run full offline verification, 9-module poison, 1-byte tamper & hygiene suite
python -B test_p4i_verify_cli.py
```

Exit codes: `0` (`VERIFIED_PASS`), `1` (`VERIFIED_FAIL`), `2` (`CLI_ERROR` — missing file or malformed JSON).

## Verification Scope & Beta Candor

- **Machine-checked local receipts:** Every check performed by this CLI verifies deterministic local math against the canonical weight file and exact integer arithmetic. Passing a local audit confirms internal cryptographic consistency of the inspected receipt file.
- **Small-scale unaudited beta status:** The surrounding protocol and network components remain experimental, unaudited open-source beta research software with limited peer participation and operator-run public infrastructure.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity; and offline receipt auditing does not prove remote hardware attestation or guarantee future market liquidity or prices.
