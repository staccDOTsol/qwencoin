# `p4i-logprob-margin` — Teacher-Forcing Logprob Margin Verifier

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Pure Python standard-library, exact-integer (zero-float AST) verifier for `p4i/v2` Same-As-Advertised inference verification. All log-probabilities and tolerances are represented strictly as integer **milli-nats** (`1000 = 1.000 nat`) and **basis points** (`10000 = 100.00%`).

## In Plain English

When two computers run the exact same AI model on different graphics chips or number formats, tiny rounding differences almost never change confident word choices. However, when two candidate words are nearly tied in score, one machine may pick word A while another picks word B.

If a checker simply tries to regenerate the entire answer from scratch, that single early tie flip causes the rest of the reply to drift onto a different sentence, falsely blaming an honest worker.

Instead, **teacher-forcing verification** feeds the worker's actual prompt and reply into the checker's copy of the model all at once in a single pass. At every word position, the checker asks one question: *given the exact words so far, was the worker's chosen word either the top choice or within a tiny tie margin of the top choice?* Honest tie flips pass cleanly with zero false penalties, while cheap model swaps, dropped context, or tampered words fail immediately at the exact first bad word — and the single-pass check runs roughly 8x to 45x faster than regenerating word by word.

## Core Rules (Exact Integer Milli-Nats)

Given a worker's claimed token trace `(y_0, ..., y_{T-1})` and an independent peer's single-pass teacher-forcing top-k scores at each step `t`:

1. **Margin-Gap Acceptance:** `margin_gap_mn(t) = top1_mn(t) - claimed_mn(t) <= eps_tie_mn`
2. **High-Confidence Argmax Invariance:** `top1_mn(t) - top2_mn(t) > eps_tie_mn ==> y_t == top1(t)`
3. **Top-K Membership:** `y_t` must belong to the verifier's top-k candidate set (`k >= min_k`).
4. **First-Divergent-Index Pinpointing:** Reports exact 0-based `first_divergent_index = t*` and emits compact `p4i-dispute-step-evidence/1` payloads for single-prefix tie-breaker checks.
5. **Systematic-Drift Guard:** Rejects stealth suboptimal bias when aggregate mean gap or tie-flip rate exceeds policy bounds even if individual tokens stay below `eps_tie_mn`.
6. **Peer Identity Binding (Optional):** Rejects self-verification (`worker_pubkey == verifier_pubkey`) and mismatched model weight, chat template, or context hashes before acceptance.

### Built-In Tolerance Presets

| Policy Preset | `eps_tie_mn` | Safe Per-Logit Bound (`eps // 2`) | Max Mean Gap | Max Tie-Flip Rate | Target Pair |
| --- | ---: | ---: | ---: | ---: | --- |
| `strict_same_kernel` | `0 mn` (`0.000 nat`) | `0 mn` | `0 mn` | — | Identical chip and kernel |
| `bf16_cross_gpu` | `50 mn` (`0.050 nat`) | `25 mn` | `15 mn` | `20.00%` | Cross-vendor 16-bit cards |
| `bf16_vs_iq4_quant` | `250 mn` (`0.250 nat`) | `125 mn` | `60 mn` | `25.00%` | 16-bit vs 4-bit quantized weights |

## Measured Benchmark & Speedup Summary

Deterministic 50-trial benchmark (`T = 128` output tokens per trace) verified by `test_logprob_margin.py`:

- **Honest cross-GPU 16-bit tie flips:** `50/50` accepted (`0` false penalties vs `48/50` false rejections under naive word-by-word replay).
- **Honest 16-bit vs 4-bit tie flips:** `50/50` accepted (`0` false penalties vs `50/50` false rejections under naive word-by-word replay).
- **Adversarial attacks (under the widest `250 mn` policy):** `50/50` (`100.00%`) detection with `50/50` exact `first_divergent_index` matches across model substitution, context truncation, single-token random tampering, and rank downgrade.
- **Prefill-vs-decode roofline speedup (`P = 1024`, `T = 512`):** `513x` lower weight-memory traffic (`1` weight read vs `513`), yielding `8.780x` (unified memory) to `15.816x` (consumer card) to `45.259x` (datacenter 70B) verification speedup.

## Usage

```bash
python -B test_logprob_margin.py
python -B logprob_margin.py --benchmark --trials 50 --tokens 128
python -B logprob_margin.py --speedup --prompt-tokens 1024 --output-tokens 512
python -B logprob_margin.py --speedup --json
```

## Verification Scope

- **Verified locally:** Pure standard-library execution, zero-float AST audit across all Python files, 9-module crypto-library poison isolation, exact integer arithmetic invariants, 50-trial cross-hardware tie-flip acceptance vs attack detection, and hardware roofline calculations (`23` unit tests).
- **Explicit non-claims:** Teacher-forcing margin verification checks consistency against an independent peer's prefill run on identical pinned weights and context; it assumes at least one honest peer runs the advertised weights and does not provide remote hardware enclave attestation. Valid signatures prove key possession only, not distinct human operators, and public addresses do not prove real-world identity. This package is unaudited research software for an experimental small-scale beta protocol.
