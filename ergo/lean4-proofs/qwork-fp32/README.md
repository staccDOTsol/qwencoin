# QWork/1 IEEE-754 FP32 Bit-Exactness Proof (Lean 4)

Machine-checked formal arithmetic proofs in pure Lean 4 core standard library (zero external packages, zero Mathlib) establishing why single-precision 32-bit floating-point arithmetic matches exact integer evaluation for the QWork/1 24-layer neural proof-of-work function, and why 16-bit formats cannot guarantee exactness.

## In Plain English

The QWork/1 puzzle runs a fixed 24-block network of integer weight tables on binary inputs (`-1` or `+1`) and converts each row's sum back to `-1` or `+1` using a strict greater-than-zero rule. Because computers often run matrix math in floating-point numbers rather than pure integers, a natural safety question is whether rounding errors could ever flip a sign and break agreement between nodes.

This formal proof shows mathematically that every sum along the way stays below `302,002`, which sits more than `55` times below the exact-integer ceiling (`16,777,216`) of standard 32-bit floating-point numbers (`FP32`). As a result, 32-bit floating-point arithmetic introduces zero rounding error in any summation order across all 24 layers. By contrast, shorter 16-bit formats (`BF16` and `FP16`) cannot even represent the concrete odd sum `302,001` exactly, proving they are unsafe for consensus evaluation.

## Machine-Checked Theorems (`QWorkFP32Exact.lean`)

Verified with Lean `4.36.0` (pure core stdlib, zero gaps, zero custom postulates, zero compiler-trust shortcuts):

| Theorem | Formal Statement Summary | `#print axioms` Result |
|---|---|---|
| `qwork_fp32_exact_bound` | `302,002 < 2^24` and `55 * 302,002 < 2^24` (`>= 55x` exact headroom) | *(no axioms)* |
| `qwork_int32_exact_bound` | `302,002 < 2^31 - 1` and `7,110 * 302,002 < 2^31 - 1` | *(no axioms)* |
| `int_sum_within_fp32_exact` | For any row `w` with `l1Norm w <= 302,002` and binary input `x` in `{-1, +1}`, `|dot w x| <= l1Norm w < 2^24` and `IsBinFloatExact 24 (dot w x)` | `[propext, Quot.sound]` |
| `partial_sums_within_fp32_exact` | Every prefix partial sum `dot (w.take k) (x.take k)` stays inside `(-2^24, 2^24)` | `[propext, Quot.sound]` |
| `dotFP32_eq_dot` | Step-by-step rounded 32-bit multiply-accumulate equals exact integer `dot w x` | `[propext, Quot.sound]` |
| `ReduceTree.evalFP32_eq_evalExact` | Arbitrary binary reduction trees (modeling vector lanes and parallel tree sums) equal exact integer sums in every parenthesization order | `[propext, Quot.sound]` |
| `fp32_preserves_qwork_sign` | Exact equality preserves `qworkSign v := if v > 0 then 1 else -1`, proves `qworkSign 0 = -1`, and proves `qworkSign 0 != buggyGeZeroSign 0` | *(no axioms)* |
| `unit_rounding_error_flips_zero_sign` | Proves `qworkSign (0 + 1) != qworkSign 0`, showing even a `+1` rounding error at zero flips consensus sign | *(no axioms)* |
| `bf16_fp16_insufficient` | Proves `2^8 < 302,002`, `2^11 < 302,002`, and exhibits odd `k = 302,001 <= 302,002` not divisible by `2`, formally unrepresentable in `BF16` and `FP16` yet exact in `FP32` | `[propext, Quot.sound]` |
| `low_precision_formats_insufficient` | Generalizes impossibility of `302,001` to every binary floating-point format with `p <= 18` significand bits (`E2M1`, `E4M3`, `BF16`, `FP16`, `TF32`) | `[propext, Quot.sound]` |
| `qwork_int16_row_witness_fails_bf16_fp16` | Constructs an explicit 303-entry weight row inside `[-2096, 1808]` whose binary dot product equals `302,001` | `[propext, Classical.choice, Quot.sound]` |
| `two_layer_exact_chain` | Proves exact 2-layer composition preserving binary `{-1, +1}` outputs | `[propext, Quot.sound]` |
| `multi_layer_exact_chain` | Inductive proof over arbitrary depth `L` of signed layers | `[propext, Quot.sound]` |
| `qwork_24_layer_exact_chain` | Direct specialization of the inductive chain to `L = 24` layers | `[propext, Quot.sound]` |
| `qwork_24block_gated_mlp_exact_chain` | Full 24-block `(gate, up, down)` gated network chain (72 matrices plus elementwise binary gate product) | `[propext, Quot.sound]` |

## Reproducing Locally

Run the Lean 4 kernel directly on the standalone proof file from this directory:

```bash
lean QWorkFP32Exact.lean
```

Expected result: exit code `0`, zero errors or warnings, and `#print axioms` output confirming only Lean 4 core axioms across all theorems.

## Verification Scope & Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software on a small-scale beta network — **not financial or investment advice**, and no promise of price, liquidity, or return.

- **What this proof checks (verification boundary):** Given the measured worst-case row absolute-sum bound `302,002` across the 72 canonical weight matrices and an arithmetic model of binary floating-point rounding that preserves exact representable integers, the Lean 4 kernel checks every inequality, representability impossibility, sign-boundary identity, and inductive multi-layer theorem listed above.
- **What this proof does not check (explicit non-claims):** A valid QWork hash proves the work-function output for a block header and nonce, not which GPU or program ran chat inference. This standalone proof does not audit full node networking, consensus rule code outside these arithmetic bounds, or vendor hardware silicon compliance with IEEE-754 rounding rules.
