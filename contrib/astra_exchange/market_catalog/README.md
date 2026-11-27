# Source-backed BTC market catalog

Discover real prices without manufacturing markets, best bids, ask sizes, or reserves. The canonical unit is whole BTC per whole asset (or named reference unit); the presentation unit defaults to USD where a separately timestamped BTC/USD leg is available. Quotes use exact rational decimal strings, including fractional satoshis; display strings are truncated, explanatory only, and never substituted for fixed-point settlement math.

## Reproduce

```bash
python -B -m unittest market_catalog.test_catalog -v
python -B -m market_catalog --snapshot market_catalog/live-snapshot-fixture.json --as-of 1795747426
python -B -m market_catalog --snapshot market_catalog/live-snapshot-fixture.json --as-of 1795747426 --pair LANT QWEN
python -B -m market_catalog --live --show-usd --coin-details
```

The fixture is actual read-only source JSON with no invented orders, depths, or assets; it does not seed production. It omits the large non-price radar array. The independent `read-only-receipt.json` is a fresh 02:46:01 UTC GET projection with full radar count and a separate FX rate. Sources can move and freshness must be recomputed at the new as_of, not borrowed from these captures.

## Sources and meaning

- [FUN board](https://aichat.fyi/fun/api/board): BTC and QWEN mining-curve terms in the denomination’s atomic units per **whole** launch coin, checked against [pinned Hashfun implementation](https://github.com/staccDOTsol/hashfun/blob/3cbd94cababeae27f3f483439d552a7ee33bc881/hashfun/web.py#L207). Retains work counters, actual observed timestamp when present, and launch identifier. Never counts these as spot trades. `last_time=null` with zero blocks identifies unmined launch terms, not a fresh price observation. `/fun/api/coin/<ticker>` may add a matching descriptor’s genesis; without it, keep the verified form of the launch ID and explicitly leave genesis unknown. Never use a launch ID as a substitute for genesis.
- [QWEN index](https://aichat.fyi/fun/api/qwen): independently include reported launch-curve median if it is non-null. Retain individual one-sided ceiling/floor/two-sided nature from FUN; the ratio is not a trade or external signed spot. On the audit read the aggregate was null and bid/ask empty, with historical LANT-based ceiling only.
- [Public FUN book](https://aichat.fyi/fun/api/book) reports its own accepted/open/backed offers and original amount ratios in atoms; use their exact currency scales and optional source expiry. [Swap](https://aichat.fyi/graph/swaps.json), [pools](https://aichat.fyi/graph/pools.json), [OTC](https://aichat.fyi/graph/otc.json) expose source-reported prices, portfolio reserves for pools, or historical/apparently offered amounts. Reporting is not restricted to BTC pairs but no reported reserve becomes funded book depth. No funded settlement was attempted. Product-backed quotes from a configured maker may require their own transport/offer adapter; there was no verified LANT maker quote to include.
- [Superchain Radar](https://aichat.fyi/graph/superchain.json) sees forks and some infrastructure but does not independently prove currency prices. Reachability, blocks and hash rates are excluded from pricing. Different fork namespaces may share a genesis; never merge by symbol/name or genesis alone.
- Engine instruments can establish listing and book quantities from a separate trusted local source, never from price eligibility. The engine's fixed-point quote uses quote atoms per lot; use configured identity denominations and lot size to display whole asset ratio. Real executable settlement must be established outside this discovery library and no source published here proves it. No auto-listing on the engine and no funds seeded.
- Trusted offline oracle registry (versioned feeds, identities and signing quorum) plus committed raw proofs can add verified BTC references. A reference becomes spot-eligible for the cross grid only through explicit local classification in `oracle_round.spot_assets`. Two genuine verified legs produce exact rational cross price `(BTC per A)/(BTC per B)`; conservative endpoints are `A low/B high` and `A high/B low`; both asset paths, proofs and oldest timestamp retained. Configured time skew and staleness gate the result; there is no synthesis from stale, ceiling, or reported observations. Pair-page generation uses bounded output and no N² stored grid. Pair lookup handles either orientation. Pure BTC identity has no unverified external leg.
- The optional [Coinbase Exchange BTC/USD last print](https://api.exchange.coinbase.com/products/BTC-USD/ticker) is marked **indicative presentation only** (trade ID, time, rate). A trusted registry and its `oracle_round.usd_feed_id` can supply a separate signed BTC/USD presentation leg. BTC rates and settlement denominations stay unchanged either way. Blank/stale FX yields no USD display. When the underlying value is a stale bound, any fresh-dollar calculation remains a **stale ceiling/floor reference**, not current spot or inferred parity.

## Read-only API for integration

`build_catalog(snapshot, as_of=epoch_seconds, oracle_registry=None, oracle_round=None, assets=None)`; input normalized source keys from `SOURCES`, and optional `usd`, `coin_details`, `engine_books`. `markets` contains BTC-facing rows; `native_pairs` adds other quote currencies; `reference`, `btc_display` and `usd_display` never become order book depth. `listed`, `active`, `liquidity`, and `route_executable` are distinct. `pair(catalog, base, quote)` yields verified cross-reference or explicit missing/stale/divergent reason with any known indicative source. `pair_page(catalog, offset=0, limit=50, verified_only=False)` enumerates each unordered pair once. Test eligibility/coverage with synthetic protocol proofs in the tests only.

### Audit snapshot

183 reachable out of 222 at scan time, 2 BTC-facing priced references, 3 native pairs, and **0 pairs with verified spot legs**. LANT's BTC launch curve was about 0.294099 sat/LANT with zero BTC-side work; its QWEN curve about 297.314745 QWEN atoms/LANT with 367 work blocks. QWEN/BTC was a stale **98,918.4390738562 sat/QWEN ceiling** inferred from LANT. Catalog does not assert any is executable, a verified spot quote, or has CLOB depth.
