# Spot CLOB and settlement ledger

This component matches **simulated spot inventory**. It does not take deposits, sign transactions, broadcast trades, custody funds, verify chain proofs or infer balances from production. It starts with no data. A gateway authenticates the account and supplies its identity; trusted local bootstrap creates markets/credits. The separate settlement adapter verifies both chain legs before requesting terminal ledger credit/refund. Never expose bootstrap, clock or settlement commands to ordinary users.

## Entry point

Run from the parent directory of `clob/`, with Python 3.10+ and SQLite. All units are integers; do not send UI floats.

```sh
python -m unittest clob.test_engine -v
python -m clob --db ./LOCAL-REGTEST.sqlite exec <<'JSONL'
{"op":"instrument","id":"gold","symbol":"GOLD/BTC","base":"GOLD:g-atom","quote":"BTC:sat","lot_size":1,"tick_size":1}
{"op":"credit","id":"s","account":"seller","asset":"GOLD:g-atom","amount":10}
{"op":"credit","id":"b","account":"buyer","asset":"BTC:sat","amount":1010}
{"op":"place","id":"ask1","client_order_id":"a1","account":"seller","symbol":"GOLD/BTC","side":"sell","price":100,"qty":5,"post_only":true}
{"op":"place","id":"bid1","client_order_id":"b1","account":"buyer","symbol":"GOLD/BTC","side":"buy","price":101,"qty":3,"tif":"IOC"}
JSONL
python -m clob --db ./LOCAL-REGTEST.sqlite book GOLD/BTC
python -m clob --db ./LOCAL-REGTEST.sqlite account buyer
python -m clob --db ./LOCAL-REGTEST.sqlite audit
python -m clob --db ./LOCAL-REGTEST.sqlite replay
```

Expected bid fill 3 @ 100, 2 remaining @ 100; before settlement buyer has 710 spendable sats and 3 pending GOLD atoms, not spendable GOLD. Use the returned fill's `trade_id`, not a guessed sequence. This example uses fabricated regtest denominations and no real mints.

## Data contract

`Engine(path).execute(dict)` accepts these operations. All include `op` and unique request `id` in their account scope (all trusted administrative commands share a distinct scope). An accepted command retry returns its original receipt. A place retry with the same account, instrument, and client-order ID but fresh request ID returns its original receipt when the economic payload is identical, even after cancel/close. Mismatched payloads reject. Rejected commands never reserve, mint, log events or allocate a sequence; failed conditions may be reevaluated after market state changes.

| Op | Required fields | Optional |
|---|---|---|
| instrument (admin) | symbol, base, quote | tick_size, lot_size, min_notional (1); maker_fee_ppm, taker_fee_ppm (0) |
| credit (regtest admin) | account, asset, amount | never a deposit proof |
| place | account, symbol, client_order_id, side, price, qty | tif=GTC, post_only=false |
| amend | account, symbol, client_order_id, one or both of price/qty | post_only=false |
| cancel | account, symbol, client_order_id | |
| batch_cancel | account, symbol, client_order_ids (1..100 distinct) | atomic; one closed/unknown rejects batch |
| cancel_all | account | symbol to restrict |
| deadman | account, deadline_ms | absolute ms; 0 disarms |
| tick (server) | now_ms | monotonic input to persisted logical clock |
| settle (proof adapter) | trade_id, outcome: settled or refunded | one-way terminal transformation |

Price is **quote atoms per lot**, quantity is whole lots, one lot is `lot_size` base atoms, tick is a price multiple, minimum notional is quote atoms excluding fees. All stored amounts bound to signed 64-bit nonnegative integers; products use checked range and fee arithmetic uses Python integer math. Order IDs cannot be reused across that account/market's lifetime. Requests violating schema (including floats and bools as ints) reject. `Reject.code` is the machine-readable rejection. Incoming IOC/FOK marketable limits require an explicit maximum buy/minimum sell price; no unbounded market order. All orders require their full cap price reservation at submit. No margin or futures in this spot engine.

Resting price, price/time priority. A partial maker fill retains priority. Amend quantity means **new open remainder**, not total original size. A reduction at unchanged price retains priority; increase or reprice loses priority and rematches. Only the amend's explicit `post_only` protects that amendment from crossing. Invalid post-only changes roll back intact. Post-only is GTC only; a crossing post-only rejects before reservation. FOK preflights reachable inventory and is all-or-nothing. Self-trade prevention is **cancel incoming remainder** at own best; it never skips the owner's resting order, removes it, or reverses legitimately earlier fills. FOK stops measuring at first own order.

Fees in quote atoms, floor per fill; no negative rebates. Very small/split fills can have zero fee; this is an explicit regtest convention. A buy reserves cap notional plus ceiling of the larger maker/taker fee; sells reserve base units. Per fill the buyer's excess limit price and unused fee buffer become spendable. Buyer base, net seller quote, and house fees remain pending until terminal outcome. On verified settle, pending becomes available. On verified bilateral refund, the buyer gets gross quote plus buyer fee back and seller gets base; no fee retained. A single-leg-done, disputed, or expired observation alone is **not** bilateral refund evidence. Order cancellations release only unfilled reserves, never pending claims. The `audit()` implementation recomputes open-order reserves, pending trade claims and total issuance independently from balances.

## Streams, recovery and limitations

`book(symbol)`, `instruments()` and `account(account)` return consistent snapshots with `seq` (last command) and `cursor` (correct public or private stream). `events(after,limit,account=None)` returns ordered exclusive-cursor events, 1–1,000 at a time. `head(account=None)` returns that stream's latest cursor. Consumers apply nonzero absolute `level.qty` or delete at zero. Public events are `instrument`, `level`, `trade`, not identities or client IDs. Private events are `order`, `fill`, `balance`, `settlement`, and dead-man changes. Return receipts include only caller's private events and public events generated by that command. Multiple streams use **independent contiguous cursors**. `settlement_claim(id)` is proof-adapter-only, contains identities and must not be a public route.

SQLite WAL/FULL, one transaction per command, no acknowledgment before COMMIT. SQLite's write lock serializes independent processes on **the same file**. Lost responses are safe to retry; `verify_replay()` rebuilds an independent in-memory engine and compares all materialized tables, commands, receipts, and events. This is not a quorum, cross-host lease/fence or disaster-proof custody model. Do not run copies of one book as simultaneous primaries or use a filesystem with broken locks/fsync. Back up using the SQLite online backup facility with a consistent snapshot; do not copy the main file alone while WAL writers run. Replay does not externally attest history and is not a substitute for secure backup. Out-of-space/uncertain commit: pause, reopen database, retry original request ID, verify audit/replay.

Server scheduler must post `tick` on time and process expired deadlines before admitting fresh orders, including at restart; mere disconnect is not cancellation. Idle clients must explicitly renew. `next_deadline_ms()` is the earliest positive deadline. No stale-time guarantee if the entire service is offline. The API owner handles wall-clock binding, signatures, ACLs, replay protection, rate limiting and subscriptions. Large snapshots/events and orders should have gateway pagination, batch sizing, and load tests before any production rollout.

## Benchmark

`python -m clob.benchmark --cycles 250 --workers 4`. See `benchmark-result.json` for the actual host, filesystem, sample counts, latencies and limitations. Measures synchronous local command-to-return, fill-in-ack, and first in-process read visibility after ack. Not wire↔wire, exchange-hosted, sustained multi-hour, deep-book, power-loss or mainnet evidence. No feeds, real money or live orders involved.
