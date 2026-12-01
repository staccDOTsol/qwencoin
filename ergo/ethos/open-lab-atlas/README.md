# Open-Source Post-Memecoin Lab Atlas (`open-lab-atlas`)

> **Experimental Research — Not an Investment:** This directory contains experimental open-source documentation, structured metadata, and a static HTML5 research explorer. Nothing here is financial advice, a solicitation, or a promise of price, yield, or liquidity. Every artifact carries an explicit status badge separating verified receipts and merged upstream PRs from small beta testnets and unmerged standards proposals.

## Plain-English Overview

This atlas brings four open-source engineering pillars together in one factual, self-contained showcase so anyone can understand the design in plain English first before inspecting cryptographic hashes, formal Lean 4 theorems, or hardware benchmarks. It generates synchronized JSON, Markdown, and zero-CDN dark-mode HTML outputs deterministically from a single pure-stdlib Python script.

## Four Pillars & Honest Scope

1. **Pillar 1 — Weight-Resident Local AI & Universal Models:** 15 live open-weight models across 6 AI labs (`staccs/qwencoin-universal-models`), the 252-tensor `model-qwencoin-circuits.safetensors` shard (`140d1f59...a4da`, `55.55x` FP32 exactness headroom, `FULL_E2E_UAT_PASS`), 145 `aichat.fyi` mid-thought actions, `qwencoin-circuit-inspector` HF Space, `qwencoin-aichat-midthought-sft-dpo` HF Dataset, native Windows ROCm 7.2 `gfx1151` HIP Ergo engine, plus `leCore` (`3` merged upstream PRs), `ttfx-zoo` (`30%-80%` cost reduction), and `OpenZoo` (`x402` zero-account queries).
2. **Pillar 2 — Machine-Checked Conservation Math (`cascades-lean` + `lean-guard-bridge`):** 92 audited headline theorems (`135` machine-checked Lean 4 proofs, `0` `sorry`s, `0` custom axioms) proving closed-system zero-sum conservation, harmonic depth saturation peaking at `s = 1/2`, and permanent-shock LVR failure boundaries (`|u_a - u_b| > 8 * f`).
3. **Pillar 3 — Anti-Extraction Forensics & Quadratic Bot Standards (`the-book`, `SlotReferenceFee`, `EIP-8429`, `stacc-ladder`, `forensics-bot-shield`):** Descriptive non-attribution on-chain forensics alongside explicitly labeled open/closed upstream proposals (never claimed merged) contrasting zero-surcharge human swaps against quadratic serial-bot speed bumps.
4. **Pillar 4 — Sovereign Key-Collapse & Mid-Thought Grounding (`ouija`, `sovereign-id-collapse`, `e2ee-mind-whisper`, `thought-chain-auditor`):** Single-seed derivation of BIP-340 Graph identity, Taproot `bc1p` address, weight-resident E2EE inbox, and Tor v3 `.onion` address plus Proof-of-Grounded-Thought (`qwg/pogt`) Merkle verification.
5. **Explicit Non-Claims & Verification Status Ledger:** Unmistakable beta-scale disclosures and strict boundaries separating what mathematical/cryptographic proofs establish from what they do not.

## Files

- `generate_lab_atlas.py` — Pure-stdlib deterministic generator (`--out-dir`, `--check`).
- `open-lab-atlas.json` — Canonical machine-readable research manifest & verification ledger.
- `OPEN-LAB-ATLAS.md` — Plain-English-first Markdown showcase & deep receipts.
- `index.html` — Self-contained dark-mode static HTML5 explorer (zero external CDNs, safe DOM `textContent` rendering, copyable SHA-256 receipts, interactive filters & glossary).
- `test_lab_atlas.py` — Automated verification suite (JSON schema, 2-sentence leads, HTML5 balance, zero CDNs, zero unsafe DOM sinks, `node --check`, anti-hype/OPSEC/secret hygiene, deterministic regeneration).

## Usage & Verification

```bash
# Regenerate open-lab-atlas.json, OPEN-LAB-ATLAS.md, and index.html deterministically
python -B generate_lab_atlas.py

# Verify checked-in outputs match generator byte-for-byte
python -B generate_lab_atlas.py --check

# Run full verification suite (zero __pycache__)
python -B test_lab_atlas.py
```

## Static Deployment (GitHub Pages or Hugging Face Static Spaces)

`index.html` has zero external script, font, or stylesheet dependencies and embeds the full verified atlas manifest inline.

- **GitHub Pages:** Publish `index.html` (and optionally `open-lab-atlas.json` / `OPEN-LAB-ATLAS.md`) directly from any static branch or `docs/` folder.
- **Hugging Face Static Space:** Copy `index.html` into a static Space repository whose `README.md` begins with:

```yaml
---
title: Open-Source Post-Memecoin Lab Atlas
sdk: static
pinned: false
---
```
