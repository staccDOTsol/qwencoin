# `p4i-receipt-card` — Standalone Zero-CDN Consensus & PoGT Proof Card Generator

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

When someone pays an AI provider to run a specific open-weights model, they want an easy way to inspect the proof afterward. This small Python tool takes a raw JSON receipt from a completed or disputed job and turns it into two portable, offline-ready visual cards:

1. A dark-mode **SVG badge** you can drop into chat, docs, or a web page.
2. A single-file **HTML audit card** you can open directly in any browser without internet access or external libraries.

Both cards display which model file fingerprint was requested, whether a second independent peer running that same model agreed or caught a mismatch, the sealed commit-and-reveal fingerprints, the trace fingerprint, the digital signature, and the exact whole-satoshi accounting equation showing zero rounding drift.

### Short Glossary

- **Commit-Reveal**: both peers lock in a hidden fingerprint of their answer before revealing it, preventing a lazy verifier from copying the worker.
- **PoGT root**: a single summary fingerprint covering each tool call and answer step in a run.
- **Exact zero-sum accounting**: every satoshi entering from escrow or a slashed deposit equals the exact integer sum of payouts, refunds, bounties, and burns (`supply_drift = 0`).

## Features

- **Pure Python 3 standard library** — zero third-party runtime packages and zero floating-point math in satoshi accounting.
- **Dual output** — renders both a full dark-mode standalone `<svg>` badge (plus a compact shield pill) and a self-contained zero-CDN HTML5 audit card.
- **Handles both outcomes** — supports `p4i/v2` settled consensus receipts (`MATCH`), model-substitution slash proofs (`MISMATCH` with `p4i_dispute_step` first divergent token index `t*`, claimed vs true top-1 token, and logprob margin gap), legacy `p4i/v1` receipts, and sparse receipts.
- **Independent integrity checks** — recomputes exact integer conservation (`escrow_in + slashed_bond == worker_payout + verifier_payout + buyer_refund + challenger_bounty + slash_burn`) and flags any non-zero drift, self-verification (`verifier_pubkey == worker_pubkey`), or verifier weight mismatch as an explicit integrity alert.
- **Hardened against XSS and XML injection** — strips illegal XML 1.0 control bytes, escapes every untrusted field with `html.escape(..., quote=True)`, emits strict Content Security Policy headers, uses zero external CDNs or remote fonts, and avoids unsafe DOM HTML injection or dynamic script execution sinks.
- **WCAG AA contrast** — every foreground/background pair in the dark-mode theme is verified above `4.5:1` contrast.

## Usage

### Command Line

```bash
# Render built-in reference receipts for quick offline inspection
python -B receipt_card.py --demo settled --svg-out settled.svg --html-out settled.html
python -B receipt_card.py --demo slash --svg-out slash.svg --html-out slash.html

# Render any p4i/v2 settlement receipt or slash proof JSON file
python -B receipt_card.py path/to/receipt.json \
  --svg-out proof-badge.svg \
  --compact-svg-out proof-pill.svg \
  --html-out proof-audit-card.html
```

### Python Library

```python
from receipt_card import render_svg_badge, render_html_card, render_both

bundle = render_both(receipt_dict)
svg_text = bundle["svg"]
html_text = bundle["html"]
```

## Verification

Run the full standalone test suite (including XSS/XML injection fuzzing, zero-float AST audit, WCAG AA contrast check, HTML5/CSP validation, and `candor_hygiene_gate.py --fail-on warn`):

```bash
python -B test_receipt_card.py
```

## Verification Scope & Beta Candor

- **Verified locally**: deterministic rendering of `p4i/v2` settled receipts, model-substitution slash proofs, legacy `p4i/v1` wrappers, tamper/drift alerting, XSS/XML escaping, WCAG AA contrast ratios, zero-CDN HTML5 structure, and `candor_hygiene_gate.py --fail-on warn` (`0 BLOCKER / 0 WARN`).
- **Beta scope**: this tool is a read-only visualization and structural accounting check for an experimental, unaudited small-scale beta protocol; it renders and cross-checks fields present in the input JSON rather than re-running cryptographic signature verification or GPU inference itself.
- **Explicit non-claims**: valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. A valid QWork hash proves the work-function output, not which GPU ran chat. Same-as-advertised peer checking relies on honest bonded verifiers and does not claim remote hardware enclave attestation.
