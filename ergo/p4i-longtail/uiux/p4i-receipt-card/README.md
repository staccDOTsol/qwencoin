# `p4i-receipt-card` — Minimal Zero-CDN Consensus & PoGT Proof Card Generator

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

This pure Python standard-library tool turns any `p4i/v2` settlement receipt or model-substitution slash proof JSON into two calm, offline-ready visual cards designed around **radical visual restraint**:

1. **Standalone dark-mode SVG badge** (`<svg>`) showing only **3 crisp front-face facts** — Verdict (`Verified by peer` or `Slashed · Refunded`), Model (`Inkling-IQ4`), and Match (`100% · 0-sum settled`) — with a quiet 2-line cryptographic footer.
2. **Self-contained zero-CDN HTML5 audit card** showing the exact same 3 front-face facts, while tucking every cryptographic hash (`model_weights_sha256`, PoGT Merkle root, BIP-340 signatures, commit-reveal hashes, dispute step, and exact satoshi ledger) inside one quiet collapsible `Proof details` drawer.

### Short Glossary

- **Commit-Reveal**: both peers lock in a hidden fingerprint of their answer before revealing it, preventing a lazy verifier from copying the worker.
- **PoGT root**: a single summary fingerprint covering each tool call and answer step in a run.
- **Exact zero-sum accounting**: every satoshi entering from escrow or a slashed deposit equals the exact integer sum of payouts, refunds, bounties, and burns (`supply_drift = 0`).

## Highlights

- **Radical visual restraint** — obsidian `#0B0C0E` / `#14161A` palette, WCAG AA contrast (`>= 7.13:1`), zero crowding on the front face, full cryptographic inspection one click away inside `<details>`.
- **Pure Python 3 standard library** — zero third-party packages and zero floating-point math (`0` floats in `receipt_card.py`).
- **Independent integrity checks** — recomputes exact integer conservation (`escrow_in + slashed_bond == worker_payout + verifier_payout + buyer_refund + challenger_bounty + slash_burn`) and switches the verdict to `Integrity alert` on supply drift, self-verification (`verifier_pubkey == worker_pubkey`), or verifier weight mismatch.
- **Hardened against XSS and XML injection** — strips illegal XML 1.0 control bytes, escapes every untrusted field with `html.escape(..., quote=True)`, emits strict Content Security Policy headers, uses zero external CDNs or remote fonts, and avoids unsafe DOM HTML injection or dynamic script execution sinks.

## Usage

### Command Line

```bash
# Built-in reference receipts
python -B receipt_card.py --demo settled --svg-out settled.svg --html-out settled.html
python -B receipt_card.py --demo slash --svg-out slash.svg --html-out slash.html

# Any p4i/v2 receipt or slash proof JSON file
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

```bash
python -B test_receipt_card.py
```

## Verification Scope & Beta Candor

- **Verified locally**: deterministic rendering of `p4i/v2` settled receipts, model-substitution slash proofs, legacy `p4i/v1` wrappers, front-face visual restraint, tamper/drift alerting, XSS/XML escaping, WCAG AA contrast ratios, zero-CDN HTML5 structure, and `candor_hygiene_gate.py --fail-on warn` (`0 BLOCKER / 0 WARN`).
- **Beta scope**: this tool is a read-only visualization and structural accounting check for an experimental, unaudited small-scale beta protocol; it renders and cross-checks fields present in the input JSON rather than re-running cryptographic signature verification or GPU inference itself.
- **Explicit non-claims**: valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. A valid QWork hash proves the work-function output, not which GPU ran chat. Same-as-advertised peer checking relies on honest bonded verifiers and does not claim remote hardware enclave attestation.
