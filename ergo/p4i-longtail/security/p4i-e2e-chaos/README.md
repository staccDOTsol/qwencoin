# `p4i/v2` Full-Stack 12-Peer Chaos, Partition & Reorg Simulator

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

This module is a deterministic, pure-standard-library simulator that stress-tests the `p4i/v2` verifiable AI inference protocol before deployment. Twelve peers post refundable coin deposits ("bonds") across four open-weight model families (`Inkling-IQ4`, `Qwen3-4B`, `Qwen3.5-9B`, and `Ergo-MXFP4`) and process 50 paid inference jobs while the simulator injects real-world failures: two temporary network splits, one two-block chain reorganization, three workers secretly swapping in a cheap fake model, one lazy checker trying to copy answers without running the model, and one participant committing to an answer and refusing to open it.

Across every single simulation step, the simulator checks that total coin supply never drifts by even one satoshi (`supply_drift == 0`), dishonest workers lose their locked deposit while affected buyers receive a full escrow refund, honest checkers earn positive net returns after compute costs, and zero honest peers are falsely penalized during network splits, chain reorganizations, or cross-hardware near-tie flips.

Key terms in plain English:
- **Slashing**: burning or redistributing a peer's locked deposit when cryptographic evidence proves cheating.
- **Sealed commit-reveal**: publishing a hidden fingerprint of an answer first, then opening the answer only after all peers have locked their fingerprints, preventing lazy copying.
- **VRF committee**: a deterministic lottery weighted by each peer's locked bond and recent block hash so a worker cannot predict or choose its own checker.
- **Chain reorganization**: a brief fork where two recent blocks are replaced by a heavier competing branch, requiring unfinalized jobs to re-anchor cleanly.

## Chaos Matrix (12 Peers, 4 Model Families, 50 Jobs)

| Fault / Scenario | Injected Behavior | Verified `p4i/v2` Defense & Outcome |
|---|---|---|
| **3 Model-Substituting Cheaters** (`peer-03`, `peer-06`, `peer-09`) | Advertise official family weights but run a cheap surrogate model | Dual greedy + exact integer milli-nat logprob comparison -> single-token `p4i_dispute_step` -> `k=3` tie-breaker `>= 2/3` supermajority -> **100% bond slash** (`50%` challenger bounty, `15%` committee fees, `35%` burn) and **100% buyer escrow refund** |
| **1 Lazy Copycat Verifier** (`peer-11`) | Skips inference, commits a blind hash, then copies worker output on reveal | Sealed commit-reveal detects `COMMIT_REVEAL_HASH_MISMATCH` -> copycat bond slashed while honest worker keeps job and settles via replacement checker |
| **1 Commit-Without-Reveal Griefer** (`peer-12`) | Publishes sealed commit and withholds reveal past deadline | `COMMIT_WITHOUT_REVEAL_FORFEIT` forfeits locked reveal bond (`50%` counterparty compensation, `50%` burn) and jails griefer once below minimum bond |
| **2 Temporary Network Partitions** | Splits peers across two disjoint groups for 11 ticks each, quarantining packets until heal | Buffered messages deliver after heal before reveal deadlines expire -> **0 false slashes** of honest peers |
| **1 Two-Block Chain Reorg** | Orphans 2 canonical blocks and replaces them with a heavier 3-block branch | Finality depth (`3` blocks) protects settled jobs; unfinalized anchored jobs atomically unlock reveal bonds and re-anchor to the new canonical tip -> **0 false slashes**, `supply_drift == 0` |
| **Cross-Hardware Near-Tie Flips** | Honest peers on mixed GPU tiers flip near-tie tokens within `eps_tie_milli = 250` | Accepted via exact-integer `logprob_margin` mode -> **0 false slashes** |

## Exact-Integer Accounting & Verified Seed-42 Snapshot

All ledger buckets, stake-weighted VRF ranks (`ticket_u256 // bond_sats`), logprob margins (milli-nats), basis-point ratios, and tie-breaker votes (`3 * agree >= 2 * total`) use exact integers with zero floating-point operations (AST-enforced in tests).

Running `python -B chaos_simulator.py --seed 42`:
- **Peers & Families:** 12 bonded peers across `Inkling-IQ4` (13 jobs), `Qwen3-4B` (13 jobs), `Qwen3.5-9B` (12 jobs), `Ergo-MXFP4` (12 jobs) -> 50/50 settled (`47 MATCH`, `3 SLASHED`, `0 unresolved`).
- **Supply Conservation:** `max_abs_supply_drift_sats == 0` across all `269` audited ticks and `406` atomic ledger transfers (`escrow_remaining == 0`, `reveal_locks_remaining == 0`).
- **Fault Recovery:** `2/2` partitions healed (`11/11` delayed packets delivered), `1` depth-2 reorg (`3` jobs re-anchored cleanly), `3/3` cheaters slashed (`10000` bps), `100%` buyer refund (`10000` bps), `1/1` copycat slashed, `6` reveal-bond forfeitures jailing griefer, `9` cross-hardware near-tie flips accepted.
- **Economics & Safety:** Honest verifier/challenger net ROI = `+786,500` sats (`104,172` bps), every honest peer strictly positive, every adversarial peer strictly negative, and **0 false slashes** of honest peers.

## Verification Scope & Beta Candor

- **Machine-checked local receipts:** `test_chaos_simulator.py` verifies bit-for-bit determinism, a 10-seed stress sweep across all invariants, unit tests for sealed commit-reveal, dual logprob margins, `>= 2/3` bisection voting, VRF eligibility, ledger conservation, 2-block reorgs, zero-float AST compliance, pure-stdlib imports, CLI JSON parity, and hygiene checks.
- **Small-scale unaudited beta network status:** This simulator models `p4i/v2` discrete-event protocol mechanics offline on a synthetic in-memory chain and synthetic token traces; live multi-node GPU inference and on-chain settlement belong to an experimental, unaudited small-scale beta network.
- **Explicit non-claims:** Valid signatures prove possession of a private key only; they do not prove distinct human operators, and public addresses do not prove real-world identity. This simulation does not provide remote hardware/TEE attestation or prove production security outside the modeled threat assumptions.

## Usage

```bash
# Run deterministic 12-peer, 50-job chaos simulation (default seed=42)
python -B chaos_simulator.py --seed 42

# Emit full machine-readable JSON audit report
python -B chaos_simulator.py --seed 42 --json

# Run complete verification test suite
python -B test_chaos_simulator.py
```
