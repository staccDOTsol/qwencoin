# qwfork

Ship a Bitcoin fork for a purpose, a la Qwencoin, without running or syncing a node.

```
pip install "git+https://github.com/staccDOTsol/qwencoin#subdirectory=sdk"
qwfork base                       # the pinned consensus, fetched and checked by sha256
qwfork anchors                    # the Bitcoin and Qwencoin blocks a fork made now is anchored to
qwfork terms --qwen-total 300     # what the QWEN curve's settlement needs (confirmations, deadline)
qwfork plan   --name "Lantern Ledger" --ticker LANT --creator-address bc1q... --purpose "..."
qwfork launch --name "Lantern Ledger" --ticker LANT --creator-address bc1q... --purpose "..."
qwfork verify LANT                # or a launch file
qwfork links LANT                 # stable aichat.fyi deeplinks
```

Python 3.10+, standard library only. As a library: `from qwfork import fork; fork.plan(...)`, `fork.launch(...)`,
`fork.verify("LANT")`.

## What a fork is

A hashfun launch: a chain of its own, run by hashfund (one node program for every fork), mined into existence
along two curves over the same coin, one owing BTC and one owing QWEN, anchored to a real Bitcoin block and a
real Qwencoin block, and swappable with both by one HTLC contract. Every exchange asset on aichat.fyi is such a
fork (the metal and currency pegs, LANT). A fork's purpose is its own: its name, its curve, its fee, its
description and links (committed in its id), and what its creator builds on it.

## The base, enforced

What a fork cannot change, because no fork carries consensus code:

- **One consensus.** hashfund runs every fork; a descriptor only sets parameters, inside the bounds hashfund's
  parser enforces. The SDK checks every fork with hashfun's own Python model of those rules (mirrored byte for byte
  from the node), taken only from the release Qwencoin pins (`HASHFUNPKG`: repository, version, sha256 of the
  package). Other bytes are refused (`qwfork base`).
- **Issuance priced by work** along both curves; sniping buys exactly its work's worth.
- **Anchors**: a real Bitcoin block and a real Qwencoin block, hashed into the fork's id.
- **No replay**: every coinbase names its launch id, so nothing spent on one fork replays on another.
- **Exits**: HTLC swaps fork/BTC, fork/QWEN, BTC/QWEN.

## No node, no sync, and how it is still checked

- **Bitcoin** is read from two Esplora servers run by different operators (mempool.space, blockstream.info).
  Every answer must match across them, and every header must hash to its block hash.
- **Qwencoin** is read from a public Qwencoin node (aichat.fyi: `/chain/header`, or ord's `/r/blockinfo`).
  The header is rebuilt and must hash to the block's hash.
- **Launches** are created by the site of a public node (`POST /fun/api/launch`), which takes its own anchors,
  grinds the genesis and starts the fork's node. `launch` then verifies what it made: every rule, the genesis, the
  committed metadata, both anchors against the public chains, and no ticker or address prefix collision with the
  forks already running.

Raise the bar yourself: `QWFORK_BTC_RPC` and `QWFORK_QWEN_RPC` add your own nodes to the quorum;
`QWFORK_BTC_ESPLORA` and `QWFORK_QWEN_PUBLIC` replace the public servers. `QWFORK_SITE` points at another site.
`QWFORK_HASHFUN_PY` runs a hashfun checkout instead of the pinned release, and says so.

## Deeplinks

`https://aichat.fyi/d/<kind>/<ref>`: a kind and what it means never change; where it leads may. `?json` answers
where it leads instead of going. `/d` lists the kinds: `coin`, `launch`, `market`, `explain`, `post`, `id`,
`oracle`, `solvency`, `wal`, `chains`.

## What it does not do

It does not mine (that is `hashfun mine`, and a node), hold keys or sign anything: the creator address is all it
takes, and the site never sees a secret. A fork that verifies is a well-formed chain anchored where it says; it is
not a price, liquidity or a promise that anyone mines it.
