# Radical-Candor, Plain-English (10% Ceiling) & Anti-Hype Hygiene Gate

> **In Plain English:** `candor_hygiene_gate.py` is a lightweight, zero-dependency scanner that checks public documentation, model cards, JSON manifests, HTML pages, and scripts before release. It blocks token hype, overstated claims, leaked secrets, and workstation paths, and suggests plain-English translations whenever technical jargon exceeds 10% of prose.
>
> **Research & Candor Notice:** Experimental, unaudited open-source engineering hygiene tooling — not financial, legal, or investment advice. Static regex and heuristic checks catch common hype and candor omissions, but do not replace human technical or legal review.

## What It Checks

| Dimension | Severity | What Is Caught |
|---|---|---|
| **Financial-Promotion / Hype** | `BLOCKER` | Price-direction / upward-only slogans, holder-yield or dividend phrasing, rug-protection guarantees, annualized `APR`/`APY` or passive-income return promises, price/liquidity/return guarantees, and urgent purchase solicitations |
| **Overstated Crypto / Decentralization Claims** | `BLOCKER` | Claiming proof-of-work proves chat inference or GPU identity; claiming signatures or public addresses prove distinct human identity; absolute Sybil-immunity boasts; claiming full decentralization or immutability alongside beta/admin/seed-pod keys without experimental beta qualification; claiming zero operator control on hosted beta infrastructure; unqualified audit boasts |
| **Secrets & Local Path Leaks** | `BLOCKER` | HF tokens, GitHub PATs, API keys, AWS keys, PEM private keys, credentialed URLs, and Windows/macOS/Linux/WSL user home paths (secret excerpts are automatically redacted) |
| **Beta Scope & Non-Investment Candor** | `WARN` | Protocol/model cards lacking an experimental/non-investment notice, a Verification Scope / Beta Candor boundary, or explicit cryptographic non-claims (a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity) |
| **10%-Ceiling Plain-English Readability** | `WARN` / `INFO` | Measures prose jargon density against a 10.0% ceiling and generates 1-sentence plain-English glossary suggestions (*bonding curve* -> automated token vending machine; *sparse MoE* -> AI model activating only a small fraction of specialists per word; *weight-resident circuit* -> verification math stored directly inside the model's weight file; *Lean 4* -> academic math proof checker) |

## Verification Scope & Beta Candor

- **Verified locally (machine-checked):** Pure Python 3 stdlib CLI and library (`0` third-party dependencies), positive detection tests across synthetic hype/overclaim/secret/path fixtures, clean-pass verification on candid plain-English cards, and a live read-only audit across the published release surface (`50` on-disk files + `7` live bookended virtual cards).
- **Non-claims:** Passing this gate confirms no banned patterns or path/secret leaks matched the built-in ruleset; it is not a formal security audit or legal compliance sign-off.

## Quick Usage

```bash
# Audit one or more directories/files (strictly read-only; repo-relative paths in reports)
python -B candor_hygiene_gate.py ../../artifacts/spec ../../card-bookender ../../global-ecosystem \
  ../../aichat-fyi ../../local-runner ../../publish/qwencoin-main-push/README.md \
  --base-dir ../.. \
  --json-out CANDOR-AUDIT-REPORT.json \
  --md-out CANDOR-AUDIT-REPORT.md

# Also audit live bookended HF card renders in memory (read-only)
python -B candor_hygiene_gate.py ../../artifacts/spec \
  --base-dir ../.. \
  --bookender-script ../../card-bookender/bookend_hf_cards.py \
  --bookend-card model:staccs/Ergo-mxfp8-Qwencoin=../../artifacts/spec/Ergo-mxfp8-Qwencoin/README.md

# Run the full unit, clean-pass, and self-hygiene test suite
python -B test_candor_gate.py
```

## Files

- `candor_hygiene_gate.py` — Pure Python 3 stdlib CLI and reusable library (`scan_text`, `audit_paths`, `compute_jargon_metrics`, `render_markdown_report`).
- `test_candor_gate.py` — Automated `unittest` suite covering positive detections, clean-pass checks, CLI exit codes, stdlib-only imports, and zero-leak/zero-`__pycache__` self-hygiene.
- `CANDOR-AUDIT-REPORT.json` — Machine-readable live audit output across `artifacts/spec/`, `card-bookender/`, `global-ecosystem/`, `aichat-fyi/`, `local-runner/`, `publish/qwencoin-main-push/README.md`, and `7` live bookended virtual cards.
- `CANDOR-AUDIT-REPORT.md` — Human-readable audit report with exact line numbers, clean replacements, 10%-ceiling readability scorecard, and drop-in plain-English notice.
