# `p4i-kv-determinism` — Cross-Slot Determinism & Quantization Reproducibility Harness

Pure Python 3 standard-library harness for verifying canonical decoding reproducibility across concurrent OpenAI-compatible inference slots in `p4i/v2` multi-slot consensus farms.

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## What It Verifies

When two farm slots serve the same open-weight model for verifiable inference, minor floating-point reduction differences from concurrent batching or working-memory scheduling can occasionally flip a near-tie word choice, whereas dishonest model substitution produces large, high-confidence score mismatches. This harness separates those two cases cleanly:

1. **Canonical Decoding Pinning (`CanonicalDecodingConfig`):** Enforces `temperature=0`, `top_k=1`, `top_p=1.0`, fixed integer `seed`, exact integer `reasoning_budget`, pinned `chat_template_sha256`, and pinned `model_weights_sha256`. Non-canonical settings fail closed before evaluation.
2. **Concurrent OpenAI-Compatible Probing:** Dispatches identical prompts concurrently across Slot A and Slot B (`POST /v1/chat/completions`, `GET /v1/models`, `GET /props`, `GET /health`), including asymmetric batch-size stress tests (`--concurrency` vs `--concurrency-b`).
3. **Exact Token & Milli-Nat Margin Classifier:** Compares exact token streams, locates the first divergent position `t*`, measures shared-prefix log-probability drift in exact integer milli-nats (`1000 mn = 1.0 nat`), and checks `margin_gap_mn(t*) = top1_mn - claimed_mn <= eps_tie_mn`:
   - `EXACT_DETERMINISTIC_MATCH`: Identical tokens and zero score drift (`no slash`).
   - `KV_BATCH_FLOAT_DRIFT`: Identical weights/template with bounded numeric jitter or near-tie flip within `eps_tie_mn` (`no slash`).
   - `QUANTIZATION_MISMATCH_DRIFT`: Cross-quantization calibration mode (`--allow-cross-quant`, e.g., 4-bit vs 8-bit) measuring quantization score shift.
   - `MODEL_SUBSTITUTION_DETECTED`: High-confidence divergence (`margin_gap_mn > eps_tie_mn`) or claimed word missing from top-k (`slashable`).
   - `PIN_MISMATCH_SUBSTITUTION`: Mismatched `model_weights_sha256` or `chat_template_sha256` (`slashable`).
   - `REASONING_BUDGET_VIOLATION`: Reasoning token overflow or omitted reasoning under a pinned `reasoning_budget` (`slashable`).
4. **False-Slash Probability & Threshold Sweep:** Combines empirical trial counts with exact Gaussian tail math (`erfc`) over sequence length `T` to verify `0.00%` false-slash probability under canonical `eps_tie_mn = 250` while retaining `100.00%` substitution detection.

## Quick Start

```bash
# Offline deterministic mock-slot E2E self-test (6 scenarios + eps_tie_mn sweep)
python -B kv_determinism.py --self-test

# Machine-readable JSON output
python -B kv_determinism.py --self-test --json

# Live-endpoint CLI mode across two OpenAI-compatible slots
python -B kv_determinism.py \
  --slot-a http://127.0.0.1:8081/v1 \
  --slot-b http://127.0.0.1:8082/v1 \
  --profile inkling-iq4 \
  --concurrency 2 \
  --eps-tie-mn 250

# Asymmetric batch-size stress test (Slot A batch=1 vs Slot B batch=4)
python -B kv_determinism.py \
  --slot-a http://127.0.0.1:8081/v1 \
  --slot-b http://127.0.0.1:8082/v1 \
  --concurrency 1 \
  --concurrency-b 4

# Run the full unit and mock-slot E2E test suite
python -B test_kv_determinism.py
```

CLI exit codes: `0` for deterministic match or bounded float drift within `eps_tie_mn`, `2` for detected model substitution / pin mismatch / budget violation / non-canonical config, and `1` for HTTP or connectivity errors. Optional API keys are read strictly from environment variables via `--api-key-env`.

## Verification Scope & Beta Candor

- **Verified locally:** Pure standard-library code (`0` third-party dependencies, `0` bytecode cache files), offline loopback mock-slot E2E tests across all six scenarios, live-CLI subprocess checks, and analytical plus empirical false-slash probability (`0.00%` at `eps_tie_mn = 250` with `100.00%` substitution detection).
- **Explicit non-claims:** This small-scale unaudited beta research tool verifies reproducibility of observed HTTP responses, log-probability margins, and declared file hashes; it does not provide remote hardware enclave attestation, a valid QWork hash proves the work-function output, not which GPU ran chat, and valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.

## Plain-English Glossary

- **KV cache:** Working memory holding recent conversation states so an AI model does not recompute every earlier word from scratch.
- **Milli-nat (`mn`):** One thousandth of a natural-log probability unit (`1000 mn = 1.0 nat`), letting scores be compared as exact whole numbers instead of noisy decimals.
- **Near-tie tolerance (`eps_tie_mn`):** The small score margin (default `250 mn`) within which two almost equally likely words are treated as harmless rounding drift rather than cheating.
- **Slashing:** Burning a worker's locked deposit when proof shows a real model substitution, tampered prompt template, or budget rule violation.
- **Quantization (`IQ4_NL`, `Q8_0`):** Compact number storage formats that shrink model memory size at a small cost to numerical precision.
