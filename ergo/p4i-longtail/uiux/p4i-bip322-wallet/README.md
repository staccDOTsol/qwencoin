# `p4i-bip322-wallet` — BIP-322 & Taproot Browser Wallet Bridge Kit

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Pure-Python (stdlib + NumPy, zero `hashlib`) and zero-CDN JavaScript bridge kit for Bitcoin BIP-322 tagged message hashing, Bech32 (`bc1q`) / Bech32m (`bc1p`) address verification, BIP-340 Schnorr verification, and unified browser wallet sessions across UniSat, OKX, Xverse, Leather, and ephemeral BIP-340 keys.

## In Plain English

- **What this kit does:** Lets a browser app connect to common Bitcoin wallet extensions (UniSat, OKX, Xverse, Leather) or a temporary browser key, ask the wallet to sign a one-time login challenge, and check the address and cryptographic proofs on the verifier side.
- **Weight-resident math:** Instead of calling standard Python crypto libraries (`hashlib`), the Python verifier computes hashes and address checksums directly through numeric tables stored inside the `model-qwencoin-circuits.safetensors` weight file (a safe array file with no runnable code).
- **Plain-language terms:**
  - **BIP-322 tagged message hash:** A domain-labeled digital fingerprint of a text message so a login prompt cannot be confused with another kind of data.
  - **Bech32 (`bc1q`) / Bech32m (`bc1p`):** Error-detecting Bitcoin address formats that catch typos before a transfer or login challenge is accepted.
  - **BIP-340 / Schnorr:** A compact digital signature method proving a message was signed by the matching private key.

## Verification Scope & Candor

This kit is an unaudited beta research component and strictly separates what is mathematically checked from what is merely recorded:

| Session `signature_scope` | What Is Verified in `model-qwencoin-circuits.safetensors` Weights | What Is **NOT** Claimed |
| :--- | :--- | :--- |
| `bip340_verified_in_weights` | Direct 64-byte BIP-340 Schnorr signature over the challenge message, plus `bc1p` output-key match via baked Bech32m LUTs. | Does not execute Bitcoin Script; valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. |
| `bip322_p2tr_witness_verified_in_weights` | Base64 BIP-322 `simple` single-signature Taproot (`bc1p`) key-path witness checked against canonical `to_spend` and BIP-341 `TapSighash` (`0x00`/`0x01`) strictly in `sha256.*` + Bech32m weights. | Key-path single-sig only; does not execute Tapscript, multisig, or general Bitcoin Script; does not prove real-world identity. |
| `bip322_wallet_sig_recorded` | `bc1q` / `bc1p` address checksum (baked Bech32/Bech32m LUTs) and BIP-322 tagged message hash (`sha256.*` weights) are verified; browser extension signature is recorded for session binding. | **Not** full witness verification: does not execute P2WPKH/P2WSH ECDSA or arbitrary Bitcoin Script witnesses. |
| `ephemeral_client_demo_unverified` | Client-side offline demo placeholder only (no backend weight verification). | Provides zero cryptographic proof until verified by a backend running the weight circuit. |

**Explicit non-claims:** Valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. Recorded browser-extension BIP-322 signatures are explicitly distinguished from verified Taproot key-path witnesses and from full Bitcoin Script execution.

## Files

- `bip322_wallet_kit.py` — Weight-resident BIP-322 tagged hasher, `bc1p`/`bc1q` encoder & validator, BIP-340 Schnorr & BIP-322 simple Taproot key-path witness verifier, and replay-safe challenge/session bridge (zero `hashlib`, passes 9-module crypto poison).
- `bip322_browser_bridge.js` — Zero-CDN UMD browser/Node adapter for UniSat (`window.unisat`), OKX (`window.okxwallet.bitcoin`), Xverse (`XverseProviders`), Leather (`LeatherProvider`), and Ephemeral sessions, using text-only DOM rendering (`createElement`/`textContent`).
- `test_bip322_wallet.py` — End-to-end verification suite covering 9-module crypto poison, official BIP-322 & BIP-340 golden vectors, weight-LUT address checks, BIP-322 simple P2TR witness verification, honest scope separation, `ablate="round"` break proof, Node.js JS syntax & adapter tests, and hygiene checks.

## Quick Start

```bash
# Run the complete verification suite (no bytecode clutter)
python -B test_bip322_wallet.py

# Check JavaScript syntax directly
node --check bip322_browser_bridge.js

# CLI examples (strictly inside safetensors weights)
python -B bip322_wallet_kit.py hash-message "Hello World"
python -B bip322_wallet_kit.py validate-address bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l
python -B bip322_wallet_kit.py to-spend bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l "Hello World"
python -B bip322_wallet_kit.py attest
```

Set `QWENCOIN_SHARD` if running outside a repository checkout containing `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`).
