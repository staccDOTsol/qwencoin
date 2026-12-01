# EIP-8429 / Stale-Quote Shield & Anti-JIT AMM Hook Simulator

Pure Python standard library (`100%` exact arbitrary-precision integer / basis-point math, zero floats) discrete-event AMM simulator benchmarking an unprotected constant-product pool (`x * y = k`) against a composite **Stale-Quote Shield + EIP-8429 `SlotReferenceFee` Quadratic Same-Slot Ratchet** hook.

## Files

- `stale_quote_shield.py` — Exact-integer constant-product AMM engine (`ShieldedAMMPool`), multi-block cumulative-price TWAP oracle, directional stale-quote surcharge, EIP-8429 quadratic same-slot swap & anti-JIT LP exit ratchet, 4-scenario replay benchmark, Amazon Ergo (`<ctrl3>..<ctrl4>`) & Qwen (`<tool_call>`) mid-thought tool adapter (`simulate_stale_quote_shield`), and CLI.
- `test_stale_quote_shield.py` — Deterministic `unittest` suite verifying AST zero-float & hygiene compliance, exact `0 bps` extra fee for single casual human swaps, stale-quote & JIT bot extraction reduction (including adaptive optimal-sizing arb bots), honest multi-block LP `0 bps` exits, legitimate 12-block repricing convergence, exact conservation of global token supply + reserves + fees across both `retained` and `extracted` modes, and Ergo/Qwen mid-thought execution.

## Hook Mechanics (Exact Integer / BPS Math)

All token balances, reserves, oracle prices (`COIN = 10^8`, `PRICE_SCALE = 10^8`), and fees (`BPS_DENOM = 10_000`) use exact integers:

1. **Stale-Quote Shield (Directional Oracle / Multi-Block TWAP Dynamic Fee)**:
   - Resolves reference price `ref` from an external oracle (with automatic fallback to an on-chain multi-block cumulative-price TWAP oracle, or `twap_only` / `blended` modes).
   - Computes the exact symmetric no-arbitrage break-even divergence:
     `divergence_bps = abs(ref - spot) * 10_000 // max(ref, spot)`
   - Applies a directional surcharge **only** when `divergence_bps > deadband_bps` (default `10 bps`) **and** the swap trades in the stale-picking (LVR-extracting) direction (`quote_to_base` when `spot < ref`; `base_to_quote` when `spot > ref`):
     `stale_surcharge_bps = min(stale_max_surcharge_bps, (divergence_bps - deadband_bps) * stale_slope_bps // 10_000)`
   - Aligned and pool-helping human swaps incur `0 bps` stale surcharge.

2. **EIP-8429 / `SlotReferenceFee` Quadratic Same-Slot Ratchet**:
   - Tracks transient per-slot pool interaction count `n` and same-slot minted LP shares (automatically reset when slot advances).
   - First call in any slot (`n = 0`) pays **exact `0 bps`** extra fee.
   - Serial same-slot calls (`n = 1, 2, 3, ...`) escalate quadratically:
     `slot_ratchet_bps = min(ratchet_max_bps, ratchet_step_bps * n * n)` (default `40 bps * n^2`: `0, 40, 160, 360, 640, ...`).
   - Same-slot JIT liquidity withdrawals (`remove_liquidity` burning shares minted in the same slot) incur the quadratic exit surcharge retained for remaining passive LPs; multi-block LPs pay `0 bps`.

## Default 4-Scenario Benchmark Results (`1,000 ETH` / `2,000,000 USDC`, `30 bps` Base Fee)

| Scenario | Shielded Avg Swap Extra Fee | Shielded Max Total Fee | Unprotected Attacker PnL (USDC) | Shielded Attacker PnL (USDC) | Passive LP Improvement (USDC) | Conservation |
|---|---:|---:|---:|---:|---:|---|
| `casual_human_swap` | `0 bps` | `30 bps` | n/a | n/a | `0` (exact parity) | Exact |
| `stale_quote_latency_arb` (`+400 bps` shock) | `317 bps` | `347 bps` | `+669.82` | `-496.34` (adaptive opt: `-98.81%` max LVR) | `+1,166.16` | Exact |
| `same_slot_jit_sandwich` (5-tx slot 15) | `926 bps` | `2,648 bps` | `+32,932.64` | `-73,415.52` (deterred) | `+109,413.55` | Exact |
| `legitimate_multiblock_repricing` (12 blocks) | `8 bps` (`0 bps` ratchet) | `39 bps` | n/a | n/a | `+19.30` (`1 bps` tracking err) | Exact |

## Mid-Thought Tool Adapter (`simulate_stale_quote_shield`)

`StaleQuoteShieldToolAdapter` exposes `simulate_stale_quote_shield` (`SHIELD_TOOLS`):
- **Amazon Ergo**: parses `<ctrl3>{"name":"simulate_stale_quote_shield","arguments":{...}}<ctrl4>` and emits either `CodeExecutor<ctrl0>...<ctrl100>` (Mode A) or inline `<ctrl5>...<ctrl6>` (Mode B).
- **Qwen / Inkling**: parses both XML (`<tool_call><function=simulate_stale_quote_shield>...</function></tool_call>`) and JSON (`<tool_call>{...}</tool_call>`), emitting `<tool_response>...</tool_response>`.
- Strictly rejects floating-point arguments and malformed tool payloads.

## Quick Usage & Tests

```bash
# Run full deterministic test suite (no .pyc bytecode)
python -B test_stale_quote_shield.py

# Run all 4 benchmark scenarios (summary + metrics)
python -B stale_quote_shield.py --pretty benchmark --no-receipts

# Inspect a single scenario with full per-step receipts
python -B stale_quote_shield.py --pretty scenario --name same_slot_jit_sandwich

# Execute an Ergo mid-thought tool trace
python -B stale_quote_shield.py --pretty mid-thought --text '<ctrl1><ctrl3>{"name":"simulate_stale_quote_shield","arguments":{"scenario":"casual_human_swap","include_receipts":false}}<ctrl4><ctrl2>'
```

## Methodological Scope

This repository is a deterministic discrete-event mechanism-design simulator using constant-product reserves (`x * y = k`). It abstracts away transaction gas costs, block-builder auctions, oracle latency/manipulation edge cases, and concentrated-liquidity tick ranges. Output figures are synthetic replay measurements only and make no guarantees regarding live LP returns or MEV immunity.
