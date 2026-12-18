# `p4i/v2` Collusion Deterrence and Whistleblower Dominance Proofs

Machine-checked exact-integer game-theory proofs for the `p4i/v2` paid inference
verification protocol, written in pure standard-library proof code (`CartelDeterrence.lean`)
with zero external packages and zero floating-point arithmetic.

## Plain-English Summary

When a buyer pays an AI worker to run a specific model, three cheating failure modes
can arise:

1. **Silent model swap:** the worker secretly runs a cheaper, smaller model to save
   compute costs while charging full price.
2. **Two-party bribe:** the worker pays a hired checker to rubber-stamp a fake answer
   instead of reporting it.
3. **Lazy copycat checker:** a checker skips running the model and tries to copy or
   guess the answer for easy pay.

This proof file checks the exact whole-number incentive math showing how security
deposits (slashable bonds), whistleblower bounties, and blind sealed commitments
make each shortcut lose money on average:

- If a cheating worker's deposit plus forfeited payment outweighs the compute saved
  divided by the chance of getting caught, honest work beats cheating.
- If a worker and a bribed checker team up, their combined deposits plus forfeited
  escrow make the joint payoff negative whenever an open challenger can catch them.
- If reporting fraud pays a larger bounty from the cheater's forfeited deposit than
  any bribe the worker can fund out of job escrow, the checker always earns more by
  turning the worker in than by taking the bribe.
- If a checker must seal a blind commitment before seeing the answer, guessing among
  two or more distinct answers has a negative average payoff whenever the deposit
  exceeds the checking reward.

## Checked Theorems (`CartelDeterrence.lean`)

All expected values are scaled by the strictly positive common denominator (`D > 0`
for detection/challenge rates `p / D` and `q / D`, or `K >= 2` for blind output
guessing). Scaling by a positive integer preserves exact order with zero rounding error.

| Theorem | Exact Integer Condition | Machine-Checked Result |
|---|---|---|
| `single_cheater_negative_ev` | `0 < p <= D`, `p * (bondA + payout) > D * deltaC` | `cheatEVScaled < honestEVScaled` |
| `min_bond_sufficiency` | `0 < p <= D`, `bondA > (D * deltaC) / p` | `cheatGainScaled < 0` for all `payout >= 0` |
| `cartel_joint_ev_negative` | `0 < q <= D`, `q * (bondA + bondB + escrow) > D * (deltaC + bribeOverhead)` | `cartelJointGainScaled < 0` |
| `whistleblower_defection_dominates` | `0 < D`, `q <= D`, `challengerBounty slashA bps > escrow` | For every `bribe <= escrow`, `attesterColludeEVScaled < attesterWhistleblowEVScaled` |
| `copycat_fails_commit_binding` | `K >= 2`, `bond > bounty`, `verifyCost <= bounty` | `copycatEVScaled < honestVerifierEVScaled` (and `< 0`) |

Supporting lemmas and concrete witnesses also checked in the same file:

- `cheatGainScaled_eq` and `min_bond_exact_tightness` (shows `(D * deltaC) / p` is
  exact break-even when `p` divides `D * deltaC` and `payout = 0`).
- `cartel_internal_bribe_cancels` (proves the internal bribe transfer cancels cleanly
  when summing Worker A and Attester B payoffs) and
  `cartel_joint_ev_negative_with_coord_cost`.
- `whistleblower_dominates_for_bribe`, `no_collusion_nash_equilibrium` (formal
  refutation of `(Cheat, Collude)` as a Nash equilibrium),
  `whistleblower_50pct_full_escrow_bribe` (`bps = 5000`, `bondA >= 2 * escrow + 2`),
  and `whistleblower_50pct_strict_bribe` (`bps = 5000`, `bribe < escrow`,
  `bondA > 2 * escrow`).
- `copycat_strictly_negative_ev`, `copycat_non_reveal_also_loses`, and
  `p4i_v2_concrete_protocol_deterrence` (simultaneous concrete parameter witness).

## How to Verify Locally

From this directory, run the proof checker directly on the standalone file:

```bash
lean CartelDeterrence.lean
```

Expected behavior:

- Exit code `0` with zero errors and zero warnings.
- Every `#print axioms` check prints only `[propext, Quot.sound]` (standard core logic
  only, with zero incomplete placeholders and zero custom assumptions).

## Scope and Limitations (Experimental Research Notice)

- **Experimental unaudited software:** This module is research code and has not
  undergone an independent external security audit.
- **Model boundary:** The proofs verify algebraic payoff inequalities under the stated
  assumptions (rational payoff maximization, enforced slashing rules, honest open
  challenge probability `q > 0` for joint cartel deterrence, and distinct candidate
  outputs `K >= 2` for blind commitment guessing).
- **Non-claims:** Valid cryptographic signatures prove key possession only and do not
  prove distinct human operators behind separate keys. These proofs do not cover
  off-model failures such as private key theft, implementation bugs outside the
  algebraic model, hardware faults, or a network with zero honest challengers.
- **Not financial advice:** Nothing in this directory is investment advice, a profit
  promise, or a guarantee of market value or liquidity.
