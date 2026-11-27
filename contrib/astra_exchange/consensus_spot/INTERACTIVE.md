# Interactive chain-ordered spot exchange (isolated regtest)

This is a real **signed-action** path, not a read-only UI or the old local
instant-fill engine. A wallet signs placement/cancellation using its own file in
a separate process. A loopback HTTP relay sees the public-key registry and
signed envelopes, never the signing seeds. Relay acknowledgment deliberately
does **not** match or reserve anything. When a controlled local proposer places
the envelopes in Bitcoin Core regtest blocks, two independent application
validators replay the native transaction order and report the same result.
The private and native signing mechanisms are different: the user's Ed25519
signature authenticates an intent; a temporary Bitcoin regtest wallet funds
the carrier transaction. There are no real UTXOs, assets, or users on this path.

## Automated acceptance

From the repository root, with the existing Python dependencies and Bitcoin
Core 28.1 binaries available:

```sh
python -m unittest consensus_spot.test_intent_relay consensus_spot.test_consensus -v
python -m consensus_spot.interactive_regtest --bitcoin-bin /path/to/bitcoin-core-28.1/bin
```

The second command launches two disconnected nodes and a loopback HTTP server
and invokes the **normal intent CLI as a separate client process**. The receipt
`interactive-regtest.json` records the run, including:

1. Both Ed25519-signed orders return provisional, with an unchanged empty book.
   Foreign-domain and conflicting same-nonce intents are refused; exact retries
   return the original provisional receipt. Cross-origin browser requests fail.
2. A native carrier block executes a five-lot maker ask then a three-lot
   IOC taker at the resting price 100. Both validators agree. The API shows the
   carrier position, same native block hash and pending fill; two lots remain.
3. Signed cancellation stages with the same provisional semantics. After the
   next mined carrier block, the book is empty. The API shows the order canceled.
4. Invalidate the cancellation block: the remaining ask returns and the cancel
   receipt becomes `reorged`. Invalidate the first block: the fill and pending
   inventory disappear, and the observed orphan is not silently requeued.
5. The HTTP `mine`, `rpc` and `settle` routes are all absent.

Run manually with `--interactive`. The parent terminal prints a loopback port,
the pinned domain, current height, and paths to the *test-only* Maker and Taker
wallet files. With those exact fixture values set in another terminal:

```sh
python -m consensus_spot.intent_cli submit --port "$PORT" --domain "$DOMAIN" \
  --key "$MAKER_SEED" --account Maker --nonce 1 --expires "$EXPIRES" \
  --command '{"op":"place","symbol":"GLD/BTC","client_order_id":"my-ask","side":"sell","price":100,"qty":5,"post_only":true}'
python -m consensus_spot.intent_cli book --port "$PORT" --symbol GLD/BTC
```

`EXPIRES` is an inclusive native height (e.g., the printed activation height
plus eight). Use the Taker file with `--account Taker --nonce 1`, a distinct
client order ID, `side:"buy"`, `price:103`, `qty:3`, and `tif:"IOC"` for the
second contract. Before mining, the book stays unchanged. Type `mine` at the
operator terminal, then query:

```sh
python -m consensus_spot.intent_cli status --port "$PORT" "$INTENT_ID"
python -m consensus_spot.intent_cli book --port "$PORT" --symbol GLD/BTC
```

To cancel the remainder, have Maker sign
`{"op":"cancel","symbol":"GLD/BTC","client_order_id":"my-ask"}` with nonce 2
and mine the new candidate. `reorg` invalidates the latest disposable test block
on both nodes; `quit` cleans up both nodes and temporary keys. The parent terminal
does not accept arbitrary RPC/wallet commands and no HTTP request can mine or
invalidate blocks.

## HTTP contract

All routes are bound to IPv4 loopback. They require a 127.0.0.1 Host, with no
Origin or the exact same Origin. No public/non-loopback listening option exists
in the demo. No wildcard proxy, custody API, body-authenticated balance access,
or arbitrary wallet backend is exposed.

| Method and path | Meaning |
|---|---|
| GET `/v1/spot/config` | Test network identity/domain, registry public keys, instruments, tip and disabled settlement |
| GET `/v1/spot/tip` | Active native hash, application block ID/state root, height and domain |
| GET `/v1/spot/book?symbol=GLD%2FBTC` | Tip-tagged application order book, excluding every provisional intent |
| POST `/v1/spot/intents` | Canonical v1 signed envelope, at most 4 KiB; HTTP 202 means provisional only |
| GET `/v1/spot/intents/<id>` | Exact intent state and, when canonically included by the application projection, native locator and outcome |

A placement/cancel intent is the compact ASCII JSON defined in the consensus
README, with sorted keys, no duplicate keys/floats, and fields `v, domain,
account, nonce, expires, command, sig`; signature computed over the unsigned
fields plus the domain tag. The CLI independently takes a pinned `--domain` and
a permission-checked local key path; it uses only direct 127.0.0.1 HTTP and
does not follow redirects. The public request ID is the domain-separated hash
of the full wire envelope. Anyone who has this ID can look up its status;
canonical IDs can be reconstructed from the native carrier. No full account,
balance or private stream is exposed.

Provisional means `included:false, fills:[], exchange_final:false`. Canonical
means the current native history contains the exact envelope and both test
application validators accept its state transition; it is not shipped native
validity, funded settlement or nonreversible finality. The exact intent's
`fills` are its public execution events at inclusion; `order` separately shows
the referenced order's current visible remainder/status, including subsequent
maker fills or cancellation. An included deterministic business rejection still
consumes the nonce and has no fills. On an observed reorg, `reorged` removes the old
locator/fills from the current authoritative receipt and reports the orphan hash.
Relay does not put observed orphans back in the candidate queue. Reusing the same
packet returns that receipt; to stage again deliberately, sign a fresh envelope
with the currently eligible nonce and different (e.g., updated expiry) signed
contents. The underlying same-domain consensus rules can still validly reinclude
such an envelope through a different proposer until it expires. It is not
forcibly revoked by an API status.

Other states: `stale` after conflicting nonce wins, `expired` after block
height advances. Invalid framing is 400, invalid signature/unknown signer 401,
wrong domain/nonce conflicts 409, oversized body 413, capacity busy 429. A
missing hash gets 404, not a guessed status. Invalid carrier history or native
read failure returns 503 rather than cached-looking canonical state.

## What must exist before a real venue

- The stock Bitcoin Core nodes in this fixture do **not** enforce the sidecar
  roots or signatures. Native connect/disconnect, validation activation,
  mempool and block-assembler policy, and cross-implementation vectors are
  not delivered. The large fixture carrier requires explicit `generateblock`;
  stock ordinary peer relay rules were not changed. This is an application
  projection over real regtest block history, not an activated new fork rule.
- The local proposer chooses FIFO only as a fixture convention. Native
  consensus commits order, not fairness. Proposer censorship/reordering,
  distributed submission/discovery, write liveness and fee policy remain open.
- Queue/stale/orphan receipts are bounded (32 staged, 128 tracked, 128 native
  heights); stage is memory-only. Restart replays active canonical data but
  loses unmined/orphaned local receipts. Polling and ephemeral client keys
  demonstrate behavior only, not a remote API deployment, browser wallet or
  globally available exchange.
- Secure deposits/withdrawals, cross-chain settlement with branch-aware
  commitments, provable balances, liquidation/funding/perp transitions,
  configurable oracle/FUN control policies and collateral must be integrated
  in the same consensus layer before external orders. Canonical application
  fill is not settlement and never unlocks spendable proceeds here.
