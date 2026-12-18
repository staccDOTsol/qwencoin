# Plain-English Explainer & 10%-Ceiling Technical Jargon Scorer

A pure Python standard-library CLI and library that translates dense technical Markdown documents across **AI/LLM weights**, **cryptography**, and **DeFi/consensus** into crisp plain English, scores readability with exact **Flesch-Kincaid grade levels**, flags jargon density against a **10.0% ceiling**, highlights top untranslated jargon triggers, and generates side-by-side **Technical ↔ Plain-English** Markdown or JSON reports.

## Features

- **94-Term Curated Glossary (Zero Dependencies):**
  - **AI / LLM Weights (34 terms):** `sparse MoE`, `MXFP4`, `MXFP8`, `speculative draft model`, `weight-resident circuit`, `ablation proof`, `Jinja chat template`, `KV cache`, `BF16`, `INT16`, `FP32`, `safetensors`, `GGUF`, `LoRA`, `vLLM`, `SGLang`, and more.
  - **Cryptography (30 terms):** `SHA-256`, `QWork`, `BIP-340 Schnorr`, `Bech32m`, `Taproot`, `Merkle root`, `Tor v3 .onion`, `Base58Check`, `CashAddr`, `zero-knowledge proof`, `AEAD`, `HMAC`, `multisig`, and more.
  - **DeFi / Consensus (30 terms):** `bonding curve`, `upgrade authority`, `CLMM`, `LVR`, `TWAP`, `Block-0 bundling`, `Lean 4 formal proof`, `SlotReferenceFee`, `AMM`, `MEV`, `UTXO`, `finality`, `timelock`, and more.
  - Every curated term maps to a crisp **5-to-12-word plain-English translation**.
- **Exact Readability & 10%-Ceiling Jargon Scoring:**
  - Deterministic Flesch-Kincaid Grade Level (`0.39 * (words/sentences) + 11.8 * (syllables/words) - 15.59`) and Flesch Reading Ease.
  - Jargon density % before and after translation evaluated against the configurable 10.0% ceiling.
  - Ranked pre-translation jargon triggers and post-translation out-of-glossary trigger candidates.
- **Side-by-Side Markdown & JSON Reports:**
  - Plain-English Executive Summary, Readability Scorecard, Matched Glossary Translation Table, Side-by-Side Section Translation Table, Top Untranslated Jargon Triggers, and Full Plain-English Rewrite.

## Quick Start

```bash
# Generate a full Markdown report for any technical Markdown document
python -B plain_english_explainer.py path/to/README.md \
  --source-label path/to/README.md \
  -o report.md

# Print a concise readability & 10%-ceiling score summary
python -B plain_english_explainer.py path/to/README.md --score-only

# Export structured JSON
python -B plain_english_explainer.py path/to/README.md --format json

# Inspect the full 94-term glossary or look up a single term
python -B plain_english_explainer.py --glossary
python -B plain_english_explainer.py --lookup "BIP-340 Schnorr"
```

## Live Demonstration (`SAMPLE-ERGO-PLAIN-ENGLISH.md`)

Running the tool on `artifacts/spec/Ergo-mxfp8-Qwencoin/README.md` (read-only) produced [`SAMPLE-ERGO-PLAIN-ENGLISH.md`](SAMPLE-ERGO-PLAIN-ENGLISH.md):

| Metric | Original | Plain-English Translation | Delta |
|---|---:|---:|---:|
| Flesch-Kincaid Grade Level | 15.03 | 7.50 | -7.53 grades |
| Flesch Reading Ease | 16.25 | 60.39 | +44.14 |
| Jargon Density (%) | 37.56% | 1.11% | -36.45 pp |
| 10.0% Ceiling Status | EXCEEDS | PASS (`<= 10.0%`) | Improved |
| Matched Glossary Terms | 44 | — | AI/LLM, Crypto, DeFi |

## Tests

Run the pure-stdlib test suite with bytecode generation disabled (`-B`):

```bash
python -B -m unittest discover -s . -p "test_*.py" -v
```

## Files

- `plain_english_explainer.py` — Pure stdlib CLI & library (94-term glossary, FK scorer, jargon detector, translator, Markdown/JSON reporter).
- `test_plain_english.py` — Unit, CLI, determinism, and hygiene/OPSEC test suite.
- `SAMPLE-ERGO-PLAIN-ENGLISH.md` — Live demonstration report generated from `artifacts/spec/Ergo-mxfp8-Qwencoin/README.md`.
- `README.md` — Usage and architecture overview.
