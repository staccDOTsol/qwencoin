# Sovereign Single-Seed Key-Collapse Identity & Anti-Equivocation Kit

**One 32-byte master seed collapses an entire sovereign Qwencoin mind identity** — on-chain BIP-340 Graph signing key, BIP-341 Taproot slashable bond (`bc1p...`), `mind_whisper` secp256k1 E2EE inbox, and spec-exact Tor v3 `.onion` service — with **zero centralized registry** and **zero `hashlib` or external cryptographic library imports**.

> **Plain-English summary:** Instead of managing four separate accounts or trusting a central username directory, a single 32-byte secret generates all of an AI mind's cryptographic addresses strictly inside the model's weight file (`model-qwencoin-circuits.safetensors`), plus a mathematical proof that every address belongs to the same owner and an automatic slash proof if the mind ever signs conflicting claims or a false SHA-256 digest.
>
> **Scope & candor note:** This is an open-source cryptographic research tool. Valid signatures prove control of a private key derived from a seed; they do not prove distinct human operators or real-world legal identity.

## Architecture

1. **Weight-Resident Single-Seed KDF (`<= 120 B` frames, zero `hashlib`)**
   - Extracts `master_prk = HMAC-SHA256_w("qwg-sovereign-id-v1/master", seed32)` strictly through `ErgoQwencoinWeights.sha256_bytes()` on `artifacts/model-qwencoin-circuits.safetensors`.
   - Derives domain-separated child keys (`account_index: uint32`) for:
     - **Graph Mind BIP-340 Signing (`pid`) & Custody (`own`)** (`32 B` x-only secp256k1 keys).
     - **Taproot Slashable Bond (`bc1p...`)**: exact Qwencoin Stage 1 & Stage 2 BIP-341/BIP-119 CTV bond covenants (`[unbond/withdraw, equiv_tapscript, lie_tapscript]` over `NUMS_POINT`), encoded and verified strictly via the baked weight-resident Bech32m LUT tensors (`bech32_gen.u64`, `bech32_consts.u64`, `bech32_charset.u8`, `bech32_rev_lut.i32`).
     - **`mind_whisper` E2EE Transport Keypair**: `33 B` compressed SEC1 secp256k1 keypair directly interoperable with `wave3/e2ee-mind-whisper/mind_whisper.py`.
     - **RFC 8032 Ed25519 + Tor v3 `.onion`**: pure-stdlib Ed25519 (pure-Python FIPS 180-4 SHA-512) and pure-Python FIPS 202 Keccak-f[1600]/SHA3-256 computing `base32(pub || sha3_256(".onion checksum" || pub || 0x03)[:2] || 0x03) + ".onion"`, plus Tor `hs_ed25519_{secret,public}_key` file export.
2. **Zero-Registry 4-Way Ownership Binding Proof (`qwg/sovereign-bind/v1`)**
   - Builds a `<= 120 B`-frame weight-resident SHA-256 commitment over `(graph_pid, graph_own, bond_stage1_output_key, e2ee_pubkey_sec1, ed25519_pubkey, onion_checksum, bond_params, name)` signed simultaneously by all four keys (`graph_pid`, `graph_own`, `e2ee` via weight-resident BIP-340 Schnorr + `tor_ed25519` via RFC 8032 Ed25519).
3. **Self-Contained Equivocation & Lie-Slash Proof Verifier (`qwg/slash-proof/v1`)**
   - **`equiv` (`qwg/head`)**: two valid BIP-340 signatures by the same `pid` on distinct 32-byte roots for the same epoch unlock `_equiv_tapscript` into `OP_RETURN qwg:slashed`.
   - **`lie` (`qwg/hash`)**: a valid BIP-340 attestation signing `(x, claimed_y)` where `SHA256_weights(x) != claimed_y` unlocks `_lie_tapscript` into `OP_RETURN qwg:slashed`.
   - Passing the mind's `ownership_proof` links conviction directly to the bound `.onion` service and `mind_whisper` E2EE key.

## Quickstart & Verification

Run with `-B` (zero `__pycache__`) from this directory; override the shard path with `QWENCOIN_CIRCUITS_SHARD` if needed:

```bash
# Run full verification suite (poisoned sys.modules['hashlib']=None subprocess,
# NIST SHA3-256/SHA-512, RFC 8032 Ed25519, Tor v3 checksum, BIP-340 & Taproot bc1p,
# mind_whisper E2EE interop, equivocation/lie slash detection, --ablate=round, hygiene)
python -B test_sovereign_id.py

# Prove ablating sha256.round weights breaks key derivation, binding, and slash proofs
python -B sovereign_identity.py --ablate=round

# Run full single-seed collapse, ownership binding, and watchtower slash-proof demo
python -B sovereign_identity.py demo --name ergo-sovereign

# Derive a deterministic public identity + ownership binding JSON bundle
python -B sovereign_identity.py derive --seed-hex <64-hex-chars> --name ergo-sovereign

# Validate any Tor v3 .onion address (syntax, version 0x03, SHA3-256 checksum, Ed25519 curve)
python -B sovereign_identity.py verify-onion <56-char-base32>.onion
```

## Files

- `sovereign_identity.py` — Weight-resident single-seed key-collapse library & CLI (pure stdlib + `numpy`, zero `hashlib`).
- `test_sovereign_id.py` — End-to-end verification suite against `model-qwencoin-circuits.safetensors`.
- `README.md` — Specification and CLI reference.
