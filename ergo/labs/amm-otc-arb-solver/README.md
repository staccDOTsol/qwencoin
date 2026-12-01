# Cross-Venue AMM + Hashfun + CLOB + OTC Router & Arbitrage Solver

Pure Python standard library (`100%` exact arbitrary-precision integer / satoshi math, zero floating-point drift) smart-order-router and cyclic arbitrage engine for the Qwencoin / `aichat.fyi` market surface.

## Files

- `cross_venue_router.py` — Unified venue graph, exact integer split-order execution solver, deterministic multi-hop cyclic arbitrage detector, `aichat.fyi` snapshot loader, native Ergo (`<ctrl3>..<ctrl4>`) & Qwen (`<tool_call>`) mid-thought tool adapter, and CLI.
- `test_cross_venue_router.py` — `unittest` suite verifying AST zero-float compliance, exact invariant & satoshi conservation (including bit-for-bit Hashfun curve parity), split-order dominance over every single venue, cyclic arbitrage detection with zero false positives on equilibrated markets, OTC-vs-AMM benchmarking, and Ergo/Qwen mid-thought execution.

## Unified Venue Graph (Zero Float Drift)

All amounts are exact integer satoshis (`COIN = 100_000_000`, `BPS_DENOM = 10_000`):

1. **`AMMPoolVenue`** — Constant-product DEX AMM pools (`x * y = k`), supporting Uniswap-v2 `"retained"` fees (exact parity with `aichat.fyi` `quote_amm_cp`) and `"extracted"` protocol fees. Guarantees `k_after >= k_before`, `reserve_out >= 1`, and exact satoshi conservation.
2. **`HashfunCurveVenue`** — Constant-product Hashfun child-chain bonding curves (`hashfun_sdk.py` bit-for-bit parity): graduation quote/token capping (`cap_at_graduation`), real-reserve sell solvency (`tokens_in <= tokens_sold`, `gross_out <= real_quote_reserve`), and `k_after >= k_before`.
3. **`CLOBOrderbookVenue`** — Discrete L2 orderbook ladders (`OrderbookLevel(price_sats_per_coin, size_base_sats)`), non-crossed validation, level-by-level matching (`ceil_div` on buys, exact floor on sells), and output-side taker fee bps.
4. **`OTCTicketVenue`** — Fixed-quote OTC RFQ tickets (`max_out_sats / max_in_sats` exact rational rate) with partial fills, `min_fill_in_sats`, `all_or_none` (AON/FOK), `expiry_ts`, and untrusted-note prompt-injection flagging.

`VenueGraph.from_aichat_snapshots(...)` ingests `/graph/pools.json`, `/api/v1/amm/matrix`, `/fun/api/board`, `/api/v1/orderbook`, and `/graph/otc.json` shapes directly into exact integer sats.

## Core Algorithms

- **Optimal Split-Order Execution (`CrossVenueRouter.route_swap_quote`)**:
  - **Stage 1**: 96-bit normalized fixed-point marginal-price binary search using closed-form exact `math.isqrt` inverses for concave curves (AMM & Hashfun) and exact rational tier bounds for CLOB & partial OTC venues.
  - **Stage 2**: Exact integer pairwise ternary-search & neighborhood coordinate ascent directly on venue quote functions to eliminate discrete rounding artifacts.
  - **Stage 3**: Discrete subset search over AON / min-fill OTC tickets, multi-hop simple-path search, venue-disjoint cross-path splitting (e.g. `BTC -> CAT` direct Hashfun curve + `BTC -> QWEN -> CAT` 2-hop), and guaranteed strict dominance over every single venue.
- **Cyclic Arbitrage Detector (`CrossVenueRouter.scan_cross_venue_arb`)**:
  - Exact-rational (zero-float) Bellman-Ford witness detection (`dist[u] * r_e > dist[v]` via cross-multiplication) paired with canonical bounded-hop simple-cycle enumeration (distinct venues per hop).
  - Exact integer profitability verifier with exponential unimodal bracketing, prefix-inversion for discrete CLOB/AON/graduation boundaries, and ternary optimal-input sizing enforcing fees, `dust_sats`, `min_profit_sats`, capital caps, and `k` conservation.
- **OTC vs AMM Verifier (`CrossVenueRouter.verify_otc_vs_amm`)**:
  - Compares an OTC RFQ offer against the best direct AMM pool, the full non-OTC split router, and an instant reverse-market unwind to return deterministic verdicts (`OTC_ARBITRAGE`, `TAKE_OTC`, `TIE`, `USE_ROUTER`).

## Mid-Thought Tool Adapter (Ergo & Qwen)

`CrossVenueToolAdapter` exposes three read-only tools (`ROUTER_TOOLS`):
- `route_swap_quote`
- `scan_cross_venue_arb`
- `verify_otc_vs_amm`

Supports:
- **Amazon Ergo**: parses balanced JSON in `<ctrl3>{"name":...,"arguments":...}<ctrl4>`, emits `CodeExecutor<ctrl0>...<ctrl100>` (Mode A) or inline mid-thought `<ctrl5>...<ctrl6>` inside `<ctrl1>..<ctrl2>` (Mode B).
- **Qwen / Inkling**: parses both XML (`<tool_call><function=...><parameter=...>...</function></tool_call>`) and JSON (`<tool_call>{...}</tool_call>`), emits `<tool_response>...</tool_response>`.

## Quick Usage & Tests

```bash
# Run full deterministic test suite (no .pyc bytecode)
python -B test_cross_venue_router.py

# Route a deep 4 BTC -> QWEN order across AMM + CLOB + OTC + dual Hashfun curves
python -B cross_venue_router.py --pretty route --in BTC --out QWEN --amount 400000000

# Scan for verified multi-hop cyclic arbitrage
python -B cross_venue_router.py --pretty scan-arb --start BTC

# Verify zero false positives on equilibrated multi-venue market
python -B cross_venue_router.py --pretty --graph equilibrated scan-arb

# Verify an OTC RFQ quote against AMM & split router
python -B cross_venue_router.py --pretty --graph equilibrated verify-otc --in BTC --out QWEN --amount 100000000 --otc-out 105000000000
```
