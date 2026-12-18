# Interactive Log-N Token Bisection & Logprob Margin Soundness

Machine-checked formal proofs in pure standard-library Lean 4 (`BisectionCompleteness.lean`) for interactive binary-search token dispute resolution and exact integer milli-nat log-probability margin adjudication.

## In Plain English

When two computers disagree on a long generated text of up to 4,096 tokens, checking every position one by one is slow. Instead, both sides play a simple guessing game: they check whether their outputs match halfway through, keep only the half where the first difference lives, and repeat. Each round cuts the search range in half, so a 4,096-token disagreement always narrows down to the exact first differing token in at most 12 rounds.

At that single differing token, the verifier checks how confident the model was using exact whole-number milli-nat scores rather than approximate decimal floats. If the top token was clearly ahead of every other choice and the worker picked something else, the check catches the mismatch every time. If two candidate tokens were nearly tied within the allowed margin (as can happen across different graphics cards), the check accepts the token so honest nodes are not wrongly penalized.

## Headline Theorems

All theorems live in `BisectionCompleteness.lean` and use only the built-in standard library (no external libraries, zero `sorry`, zero `admit`, zero custom axioms, zero `native_decide`, and zero `Classical.choice`).

| # | Theorem | Formal Statement Summary | Kernel Dependencies |
| - | ------- | ------------------------ | ------------------- |
| 1 | `first_divergent_index_exists_unique` | Any two sequences `a, b : Nat -> Nat` differing below horizon `T` have a unique earliest index `tStar < T` with `∀ j < tStar, a j = b j` and `a tStar ≠ b tStar`. | `[propext, Quot.sound]` |
| 2 | `bisection_step_preserves_invariant` | On any active bracket `lo + 1 < hi` with `agree lo` and `¬ agree hi`, querying `mid = (lo + hi) / 2` preserves `(agree lo', ¬ agree hi')` and strictly decreases bracket width. (`bisection_dichotomy_of_lt` covers every `lo < hi`, separating terminal `hi = lo + 1` from active steps.) | `[propext, Quot.sound]` |
| 3 | `bisection_terminates_exact_first_divergence` | Recursive `bisect a b 0 T` terminates at the exact unit bracket `(lo, lo + 1)` with `lo < T`, `(∀ j < lo, a j = b j) ∧ a lo ≠ b lo`, and `lo = tStar`. | `[propext, Quot.sound]` |
| 4 | `bisection_round_bound_general`, `bisection_round_bound_4096`, `bisectionRounds_4096_eq_12` | For any bracket with `hi - lo ≤ 2 ^ k`, both worst-case `bisectionRounds (hi - lo)` and actual `bisectRounds a b lo hi` are at most `k`. For `T = 4096 = 2 ^ 12`, `bisectionRounds 4096 = 12` and actual rounds are `≤ 12`. | `[propext, Quot.sound]` |
| 5 | `logprob_margin_soundness`, `near_tie_top2_zero_false_slash` | In exact milli-nats (`Int`), if `top1 ≥ top2`, `top1 - top2 > epsTie`, and `claimed ≤ top2`, then `top1 - claimed > epsTie` and `isWithinMargin = false`; conversely, if `top1 - claimed ≤ epsTie`, then `isWithinMargin = true`. | `[propext]` |
| + | `bisection_end_to_end_soundness` | Composes Theorems 1–5 into a single end-to-end theorem from diverging streams to unit-bracket termination, round bound `≤ k`, and exact margin adjudication. | `[propext, Quot.sound]` |

## How to Verify Locally

From this directory, run Lean 4 (verified with Lean `4.36.0`):

```bash
lean BisectionCompleteness.lean
```

Expected result: exit code `0`, zero errors or warnings, and `#print axioms` output listing only standard constructive kernel axioms (`propext`, `Quot.sound`) for every headline theorem.

## Verification Scope

This package is experimental, unaudited open-source research software provided for research and educational purposes only, and is not investment, financial, or legal advice.

- **Verified locally**: The mathematical existence and uniqueness of the first divergent position, single-step bracket invariant preservation, termination of recursive binary-search bisection at `(tStar, tStar + 1)`, exact logarithmic round bounds (`≤ 12` rounds for `4096` tokens), and exact integer milli-nat margin acceptance/rejection rules in `BisectionCompleteness.lean`.
- **Outside proof scope**: Concrete network message framing, commitment hashing, cryptographic signature libraries, and GPU floating-point inference runtimes are modeled abstractly through `agree` and exact integer milli-nat inputs; valid signatures prove key possession only, not distinct human operators.
