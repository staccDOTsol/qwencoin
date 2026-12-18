# `clob-perps-mind` — Autonomous Mid-Thought CLOB Orderbook & Perps Risk Engine for `aichat.fyi`

Pure-stdlib, 100% deterministic exact-integer (`satoshi` / `bps` / `ppm`) CLOB microstructure analyzer, perpetual futures risk engine, hard pre-trade guardrail gate, and native **Amazon Ergo** + **Qwen / Inkling** mid-thought tool adapter matching the exact 38-action `aichat.fyi` `exchange_clob_perps` catalog.

---

## Key Capabilities

1. **Zero-Float Exact Integer Arithmetic (`SATS_PER_COIN = 10^8`, `BPS_SCALE = 10^4`, `PPM_SCALE = 10^6`)**
   - Every price, quantity, notional, VWAP, spread, basis, funding rate, unrealized PnL, effective leverage, margin ratio, bankruptcy price, and liquidation price is computed using Python arbitrary-precision integers with explicit conservative rounding (`div_floor`, `div_ceil`, `div_round_half_up`).
   - Zero `float` literals or `float()` conversions anywhere in the engine; accurate far beyond IEEE-754 `2^53` limits.

2. **CLOB L2 Orderbook Microstructure Analyzer (`OrderBookAnalyzer`)**
   - Best bid/ask, mid-price, exact volume-weighted microprice, spread (`sats`, `bps`, `ppm`), and crossed/locked book detection.
   - Top-N quantity and notional imbalance (`[-10_000, +10_000]` bps) and cumulative resting depth within 50 bps / 100 bps.
   - Multi-level `BUY`/`SELL` VWAP sweep simulator for target quote notional (`simulate_notional_sweep`) or base quantity (`simulate_qty_sweep`), with exact slippage vs top-of-book, impact vs mid-price, lot-size quantization, limit capping, and book exhaustion detection.
   - Depth cliff detection (`detect_depth_cliffs`) flagging price-gap voids and sharp liquidity drop-offs (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).

3. **Exact Perpetual Futures Engine (`PerpEngine`)**
   - Mark/index basis (`sats`, `bps`, `ppm`), deadband-clamped funding rate derivation, exact annualized funding rate, and conservative funding cashflows.
   - Cash-and-carry (`CASH_AND_CARRY_SHORT_PERP`) & reverse-carry (`REVERSE_CARRY_LONG_PERP`) funding arbitrage detector incorporating round-trip fees, sweep slippage, spot borrow APR, breakeven intervals, and oracle health.
   - Exact single-satoshi LONG and SHORT liquidation prices for both **ISOLATED** and multi-position **CROSS** margin portfolios (accounting for cross-position unrealized PnL and maintenance margin sharing).

4. **Hard Pre-Trade Risk Guardrails & Unauthorized Write Lock (`PreTradeRiskEngine`, `RiskPolicy`)**
   - Enforces max effective leverage (`max_leverage_bps` and instrument cap), max position % of equity (`max_position_pct_bps`), minimum liquidation buffer (`min_liq_buffer_bps`), force-reduce-only distress mode (`force_reduce_only_below_buffer_bps`), fat-finger price band, sweep slippage cap, critical depth cliff protection, FOK depth, tick/lot alignment, instrument status, and exchange solvency (`six_bucket_conservation_ok` & zero unbacked credit).
   - Strict `post_only` (non-crossing `LIMIT`/`GTC`) and `reduce_only` (strictly reducing, non-flipping) enforcement.
   - **Default-Deny Unauthorized Write Lock**: all 9 `aichat.fyi` write actions (atomic and compact `aichat_exchange_write`) are locked by default until explicitly authorized, and hard risk guardrails still block unsafe orders/amends even when write authorization is granted.

5. **Native Mid-Thought Tool Adapter (`ClobPerpsMidThoughtAdapter`)**
   - Exact 1:1 bijection with all **38** `exchange_clob_perps` actions (**29** auto-executing read-only + **9** write-locked) plus all **4** compact template tools (`aichat_exchange_market_read`, `aichat_exchange_proof_read`, `aichat_exchange_account_read`, `aichat_exchange_write`) and **4** local read-only analytical helpers (`clob_analyze_orderbook`, `perps_analyze_position`, `perps_detect_funding_arb`, `perps_evaluate_order_risk`).
   - Supports **Amazon Ergo** inline (`<ctrl1>...<ctrl3>{"name":...}<ctrl4>` -> `<ctrl5>...<ctrl6>` -> `<ctrl2>...<ctrl100>`), **Amazon Ergo** native multi-turn (`CodeExecutor<ctrl0>...<ctrl100>`), and **Qwen / Inkling** (`<think>...<tool_call>` JSON & XML -> `<tool_response>...</think>`).

---

## Files

- `clob_perps_mind.py` — Pure-stdlib exact integer CLOB/Perps risk engine, 38-action registry, offline simulator, and Ergo/Qwen mid-thought adapter.
- `test_clob_perps_mind.py` — Offline unit, hygiene, catalog bijection, single-satoshi liquidation grid, guardrail, and multi-hop Ergo + Qwen trace verification suite.
- `README.md` — Architecture overview and usage guide.

---

## Quick Verification

```bash
# Run full offline test suite (no bytecode writes)
python -B test_clob_perps_mind.py

# Print deterministic offline engine demo JSON
python -B clob_perps_mind.py --demo
```
