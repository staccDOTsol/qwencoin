# Consensus-ordered spot matching: regtest adapter

**The chain's selected block order is the matching authority.** The gateway may
relay an Ed25519-signed intent and return a provisional acknowledgment; receiving
or previewing an intent makes no match, consumes no nonce, and moves no inventory.
Once a block is selected, each validator independently walks orders by native
transaction index, then output index. Each runs the existing fixed-point CLOB
in that order. At one price, matching priority is inclusion order, not API arrival.
The proposer can order, delay, and omit transactions. This iteration implements
neither fair ordering nor censorship resistance beyond the underlying native chain.

## What runs

- `state.py`: immutable regtest descriptor (network, native genesis, activation
  checkpoint/height, market definitions, authorized public keys, synthetic
  genesis balances), chain-separated intent signatures, order validation,
  purely local speculative proposal, committed apply/disconnect and tip-tagged
  reads. The state commitment binds the domain, existing matching-engine state,
  accepted order nonces and block outcomes. The intent-list root is a domain-separated
  SHA-256 of the canonical **ordered list**; it is not an individual-order Merkle proof.
- `carrier.py`: maps transaction and vout order to signed envelopes (`QCSO\\x01`)
  and a single trailing commitment (`QCSC\\x01`). The commitment carries both
  the prior app block ID and the **actual native parent hash**. The native block
  hash itself is derived by Bitcoin Core, not circularly included in its own
  payload. `NativeFeed` checks regtest, genesis, activation anchor, canonical tip
  ancestry, block hash/height/parent, and parses native output bytes. That feed
  synchronizes one trusted local node; it is not a competing fork-choice rule or
  proof of an arbitrary external RPC response. Blocks without tagged records
  replay an empty application block. The native hash accompanies every native
  application receipt.
- `regtest.py`: creates two disconnected Bitcoin Core regtests, moves blocks
  between them with local `submitblock`, and uses explicit `generateblock` to
  embed tagged data. Order plus commitment pushes exceed default normal relay
  policy on the tested Bitcoin Core version. Neither carrier funding from the
  temporary wallets nor their tiny fees imply the simulated venue inventory is
  redeemable or externally backed.
- `test_consensus.py`: tampered hashes/signatures, foreign forks, anti-replay,
  admin denial, replay/restart, matching, reorg and cursor tests.

## Reproduce

From the repository root:

```sh
python -m unittest consensus_spot.test_consensus clob.test_engine -v
python -m consensus_spot.regtest --bitcoin-bin /path/to/bitcoin-core-28.1/bin
```

`native-regtest.json` records an execution with two Bitcoin Core 28.1 nodes.
In the first carrier block the ask at 100 ran before an IOC bid, giving the same
three-lot fill and pending credit on both validators. After invalidating that
native block on both nodes they independently reversed the fill and credit. A
replacement at the same native height put the same bid first; it had no
maker to fill. Both nodes agreed on the new state root and a restarted validator
reconstructed it. Deliberate invalid commitment: both stock Bitcoin nodes still
accepted the Bitcoin block, while both application validators rejected it and
retained the last valid app tip.

## Wire, replay and risk decisions

An intent is canonical version-1 JSON (ASCII, sorted keys, compact, signed 64-bit
integers, no floats or duplicate keys). It signs `v, domain, account, nonce,
expires, command` with the prefix `QWEN/SPOT/ORDER/V1` followed by a zero byte.
The domain is SHA-256 over the exact immutable descriptor with a separate tag;
both native genesis and the activation checkpoint are included. Thus user
signatures from another network, fork or policy descriptor do not authorize
orders here, even with identical account keys. Same-domain competing blocks are
different histories: when one disappears, its still-unexpired nonce can be
included on the replacement chain. Per-account nonces start at one and must be
consecutive on the active history. Multiple intents from one account remain
ordered by that rule. This design admits account-local head-of-line blocking;
repair by authorized resubmission or a future explicit nonce-skip rule.
An authenticated deterministic business rejection consumes its nonce with no
execution; an invalid signature, forbidden operation or wrong nonce invalidates
the application block. `expires` limits **inclusion height**, not already-resting
order lifetime. Client-order retry aliases never generate duplicate fills.

The only user commands are place, amend, cancel, batch-cancel and cancel-all.
Account and request ID are bound by verified signer and nonce, not supplied
inside the command. No post-genesis credit, venue/operator settlement, wall-clock
tick or server dead-man is admitted. The harness invokes the previous matching
implementation in an in-memory SQLite instance per validator, not via an API
and not by sharing a database; SQLite is not a sequencer here. Trade proceeds
remain nonspendable pending. Existing offchain gateway/risk/settlement paths
must not be used as authorities for this matching mode. Derivatives, funding,
liquidations, oracle/market-governance transitions, credit/withdrawal proofs,
and exit paths must be ported to the same branch-aware rulebook before any
live integration. The current fixed key list and synthetic genesis balance
table are not a permissionless deposit or custody system.

`propose()` is a speculative pure read; `connect()` is the committed state
transition. An included fill is **canonical on the current tip and reversible**,
not final or settled. Reorgs discard branch claims and roll back reservations,
nonces, events and fills. On branch change consumers must resnapshot using
the tip ID and not trust a monotonic integer event cursor across branches.
Where the feed fails closed, serve neither fresh nor canonical claims until
the active feed is reconciled. Orders and executed transitions are visible or
derivable from public block contents; an authenticated API by itself does not
provide chain-level order privacy.

## Activation is a separate milestone

Stock Bitcoin Core does not enforce this sidecar format, signatures or state
roots. A block accepted by native PoW can contain bad carrier data and halt
this projection. There is no native fork activation, production venue,
wallet deposit, mainnet, native mempool integration, or settlement proof in
this package. Actual activation requires a bounded, independently implemented
validator in native connect/disconnect and mining/mempool entry points, storage
and migration design, exact wire test vectors, finality/confirmation policy,
and cross-implementation test coverage. Standard relay policy and how proposers
commit to eligible data need specification. Use a non-legacy network or
explicit consensus activation; do not advertise stock Bitcoin as enforcing
this rule.

Fixture ceilings (128 intents/block, 4 KiB per intent, 128 KiB order list and
512 open orders) bound local tests only. This prototype clones engine state on
block validation and replays the active prefix to roll back; it does not
demonstrate sustainably bounded long-history node resources. Native activation
requires resource/gas limits, rollback journaling and multiblock performance
testing. Inclusion latency is block cadence plus selected confirmation depth;
the separate prior offchain SQLite latency measurements are not chain-fill
latencies.
