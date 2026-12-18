---
title: Qwencoin Circuits
emoji: ⚡
colorFrom: indigo
colorTo: blue
sdk: static
app_file: index.html
pinned: false
short_description: Browser verifier for Qwencoin model weight circuits.
---

# Qwencoin Circuits — Browser Weight Verifier

## In Plain English

Instead of relying on hidden helper software to run hash checks or work proofs, this project stores those exact checking rules directly inside the model file (`model-qwencoin-circuits.safetensors`, `505.08 MiB`, 252 stored number arrays). Open `index.html` in any browser to type an input, view the exact output, and flip the single corruption toggle to see both outputs break right away when the stored numbers are blanked.

Everything beyond the main verifier—the full 252-array inventory, the `55.55×` numeric headroom chart, the 15 published models across 6 labs, and the full verification notes—lives inside the slide-over **Details** drawer so the main screen stays calm and uncluttered.

## Files

| File | Purpose |
|---|---|
| `index.html` | Self-contained dark-mode page (inline styles and script, zero external network assets, zero raw HTML string injection, works offline or on static hosts). |
| `circuit-telemetry.json` | Measured numbers exported directly from `model-qwencoin-circuits.safetensors` (`140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`). |
| `generate_circuit_summary.py` | Streaming reader that measures all 252 stored arrays and embeds the refreshed data into `index.html`. |
| `test_inspector.py` | Automated suite checking data accuracy, valid markup, script syntax, zero external asset links, zero raw HTML sinks, and clean hygiene. |

## Regenerate and Test

Requires Python 3.10+ and `numpy`:

```bash
python -B generate_circuit_summary.py \
  --shard path/to/model-qwencoin-circuits.safetensors \
  --output circuit-telemetry.json \
  --embed-html index.html

python -B test_inspector.py
```

## Static Space Deployment

This `README.md` already includes the Hugging Face Static Space header (`sdk: static`, `app_file: index.html`). Upload `README.md`, `index.html`, and `circuit-telemetry.json` to publish on Hugging Face Spaces or copy them into any GitHub Pages folder.

## Research & Candor

This is experimental open-source research software released as an unaudited beta for educational and engineering review. Nothing in this repository is financial, investment, trading, or legal advice, and there is no promise of price, liquidity, or return.

**Verification Scope:** All 252 stored arrays, file round-trip checksums (`8f53884f...2c03`), and 5/5 corruption checks were verified locally offline against the published weight file. In the browser, typing custom text runs a live preview of the hash rule alongside the offline receipts; full trillion-parameter text generation requires multi-GPU server hardware and was not run locally in a browser.

**What It Does Not Prove:** A valid work hash proves the work-function output from the fixed weight tables, not which GPU or program ran chat. Digital signatures prove key possession only, not distinct human operators, and public addresses do not prove real-world identity.
