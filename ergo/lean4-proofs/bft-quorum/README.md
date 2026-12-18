# BFT Quorum Intersection & Anti-Self-Verification Safety (Lean 4)

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Machine-checked Lean 4 proof module ([BFTQuorumSafety.lean](BFTQuorumSafety.lean)) verifying multi-lab `>= 2/3` quorum intersection, non-conflicting verdict finalization, concrete `(N = 3, f = 0)` and `(N = 4, f = 1)` threshold specializations, and anti-self-verification committee safety using only the pure Lean 4 standard library.

## In Plain English

When independent verifier nodes re-run an AI inference job to check whether the worker produced the claimed output, the group decides by counting votes from a fixed list of committee members. This Lean 4 file (an academic math proof checker that verifies formal statements mechanically) proves four practical rules using exact whole-number math:

1. **Two `>= 2/3` majorities must overlap by at least `1/3` of the committee.** Even without fractions or floating-point rounding, any two duplicate-free groups that each reach `3 * votes >= 2 * total` share at least `total / 3` members.
2. **If fewer than `1/3` of the committee are dishonest, the overlap contains an honest member.** Because the overlap is strictly larger than the dishonest subset, at least one honest peer voted in both groups.
3. **Honest non-equivocation prevents split decisions.** Since an honest peer never votes for both `MATCH` and `MISMATCH` on the same job, the committee cannot simultaneously finalize conflicting verdicts.
4. **Workers cannot grade their own homework.** Removing the worker from the duplicate-free verifier list and pinning every verifier to the job's model hash guarantees the worker contributes `0` votes and every counted verifier ran the advertised model fingerprint.

## Proved Theorems & Axiom Audit

All theorems compile cleanly with pure Lean 4 core stdlib (zero external libraries, zero unproven gaps, zero custom axioms, zero compiler-trusted evaluation shortcuts):

| Theorem | Formal Guarantee | `#print axioms` |
|---|---|---|
| `BFTQuorumSafety.quorum_intersection_pigeonhole` | Duplicate-free `Q1, Q2 ⊆ U` (`|U| = N`) with `3 * |Q1| >= 2 * N` and `3 * |Q2| >= 2 * N` satisfy `3 * |Q1 ∩ Q2| >= N` | `[propext, Quot.sound]` |
| `BFTQuorumSafety.quorum_intersection_has_honest_peer` | For faulty subset `B ⊆ U` with `3 * |B| < N`, `|Q1 ∩ Q2| > |B|` and `∃ h ∈ Q1 ∩ Q2, h ∉ B` | `[propext, Quot.sound]` |
| `BFTQuorumSafety.no_conflicting_finalization` | Honest non-equivocation + `3 * |B| < |U|` rules out simultaneous `>= 2/3` quorums on `MATCH` and `MISMATCH` | `[propext, Quot.sound]` |
| `BFTQuorumSafety.three_peer_tiebreaker_safety` | Exact integer threshold `3 * agreeing >= 2 * total` specialized to `N = 3, f = 0` (`>= 2` votes) and `N = 4, f = 1` (`>= 3` votes, `3 * 1 < 4`) | `[propext, Classical.choice, Quot.sound]` |
| `BFTQuorumSafety.anti_self_verification_safety` | `worker ∉ verifiers`, `verifiers.Nodup`, and `∀ v ∈ verifiers, v.modelHash = job.modelHash` imply `0` worker votes, `<= 1` vote per verifier, and same-model pinning on every quorum vote | `[propext, Classical.choice, Quot.sound]` |

Additional verified corollaries in the same file:
- `BFTQuorumSafety.bft_n4_f1_quorum_overlap`: Any two 3-of-4 quorums share at least `2` peers (`> f = 1`).
- `BFTQuorumSafety.anti_self_verification_by_peer_id`: Excluding `worker.peerId` blocks even model-hash-spoofed self-voting entries.
- `BFTQuorumSafety.multi_lab_verification_safety`: Combines anti-self-verification, same-model pinning, and non-conflicting finalization over one verifier committee.
- Two pure kernel-checked non-vacuity `example` witnesses confirm that the hypotheses are concretely satisfiable.

## How to Verify Locally

Tested with Lean `4.36.0` (standard library only, no build manifest or external dependencies required):

```bash
lean --version
lean BFTQuorumSafety.lean
```

Expected result: exit code `0`, zero warnings, zero errors, and `#print axioms` listing only standard Lean kernel axioms (`propext`, `Quot.sound`, `Classical.choice`).

## Verification Scope & Beta Candor

- **What is verified locally:** The finite-list combinatorics, exact integer quorum inequalities, non-conflicting verdict logic, and committee exclusion properties written in `BFTQuorumSafety.lean` are mechanically checked by the Lean 4 kernel.
- **What is not verified by this file:** This standalone mathematical specification does not verify external networking code, cryptographic signature implementations, GPU re-execution runtimes, or liveness under asynchronous message delays.
- **Explicit non-claims:** Valid signatures prove possession of a private key only and do not prove distinct human operators; public addresses do not prove real-world identity. Fault tolerance depends on the `< 1/3` distinct-operator assumption holding in practice on any small-scale unaudited beta network.
