# Content-Addressed Chunked Context Store (`p4i-context-cas`)

## In Plain English

Long AI conversations and tool logs can easily grow past 32,000 tokens (over 130 KB of text), which is far too large to post directly on a blockchain. This module slices any conversation and tool transcript into fixed-size pieces, fingerprints every piece and a binary summary tree directly inside the model's weight file, and shrinks the entire history down to one 32-byte fingerprint (`context_sha256`).

When an independent verifier peer checks a job, it downloads the pieces from any untrusted mirror and re-checks every single byte against that 32-byte fingerprint before running the model. If even one byte was dropped, altered, or reordered, verification fails immediately.

## How It Works

Every piece fingerprint, tree leaf, padding leaf, tree branch, and final 32-byte root is computed strictly inside the model's `sha256.*` sparse weight file (`artifacts/model-qwencoin-circuits.safetensors`) with Python standard library and NumPy only — zero `hashlib` and zero external crypto packages (passes strict 9-module crypto poisoning).

- **Deterministic framing:** Serializes chat messages, pinned tool transcripts, decoding settings, and optional metadata into compact sorted UTF-8 JSON (`allow_nan=False`), or accepts raw bytes directly.
- **Content-addressed chunks:** Slices bytes into canonical fixed-size chunks (default `1024` bytes) keyed by each chunk's exact 32-byte content fingerprint so shared prefixes across multi-turn conversations are stored once.
- **Domain-separated binary tree (all tree inputs `<= 120 B`):**

```text
chunk_cid   = SHA256_weights(chunk_bytes)
leaf_hash   = SHA256_weights("P4I_CAS_LEAF_V1:" || idx[4] || offset[8] || len[4] || chunk_cid[32])   # 64 B
pad_hash    = SHA256_weights("P4I_CAS_PAD0_V1:" || pad_idx[4])                                       # 20 B
node_hash   = SHA256_weights("P4I_CAS_NODE_V1:" || level[1] || pos[4] || left[32] || right[32])      # 85 B
context_root= SHA256_weights("P4I_CAS_ROOT_V1:" || total_bytes[8] || chunks[4] || size[4] || root)   # 64 B
```

- **Compact proofs & fail-closed checking:** Individual chunk proofs are serialized as compact binary (`P4IP`) or JSON (`O(log2 K)` sibling hashes), and full-context checks catch 1-byte bit flips, 1-byte truncations, dropped chunks, appended bytes, chunk swaps, missing chunks, and forged manifests.
- **Causal weight check (`--ablate=round`):** Disabling the `sha256.round` weight stage causes reference vectors, chunk proofs, and full-context verification to fail, proving the outputs genuinely depend on the weight tables.

## Files

- `context_cas.py` — Weight-backed context chunker, binary summary tree builder, in-memory and atomic disk content store, compact proof verifier, fail-closed Peer B reassembler, `--ablate=round` proof runner, and CLI.
- `test_context_cas.py` — Automated test suite covering 9-module crypto poisoning, AST crypto audit, 32K+ token end-to-end verification, multi-turn prefix deduplication, adversarial 1-byte tamper and truncation attacks, `--ablate=round` break proof, and hygiene checks.

## Usage

Run from `p4i-longtail/messaging/p4i-context-cas/` with `-B` (`PYTHONDONTWRITEBYTECODE=1`) to avoid bytecode clutter:

```bash
# Run built-in 32K+ token demo, compact proof check, and Peer B reassembly
python -B context_cas.py

# Prove disabling sha256.round weights breaks context verification
python -B context_cas.py --ablate=round

# Store a file in a disk CAS directory and verify every byte against the 32-byte root
python -B context_cas.py store --input transcript.json --store ./cas_store
python -B context_cas.py verify-context --root <context_sha256> --store ./cas_store
python -B context_cas.py verify-context --root <context_sha256> --store ./cas_store --ablate=round

# Run the complete adversarial test suite
python -B test_context_cas.py
```

## Verification Scope & Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

- **Verified locally:** Exact byte-for-byte commitment, chunk inclusion, tamper detection, and causal `--ablate=round` weight dependence strictly inside the local weight circuit.
- **Explicit non-claims:** A valid `context_sha256` proves exact integrity of the input conversation and tool transcript bytes only; it does not prove which GPU, runtime, or remote hardware executed the model forward pass, and valid signatures do not prove distinct human operators while public addresses do not prove real-world identity. Same-as-advertised execution requires an independent peer running matching model weights to rerun the verified context.
