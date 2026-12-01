# Hashfun Market SDK (Qwencoin × Amazon Ergo)

Deterministic, pure-stdlib Python SDK for **Qwencoin Hashfun** bonding curves, dual-curve child-chain analytics, graduation watching, and autonomous agent risk guardrails.

- **Zero external dependencies**: 100% Python standard library.
- **Zero float drift**: all curve reserves, quotes, basis points, obligations, NAV, and exposure math use arbitrary-precision Python `int` (enforced by AST tests: 0 `/` float divisions, 0 `float()` calls, 0 float literals).
- **Qwencoin-native**: aligned with Qwencoin's `tools/fun.py` and `rails/tools.py` conventions (1 coin = `100,000,000` sats, `[A-Z0-9]{2,10}` ticker rules excluding `BTC`/`QWEN`, dual BTC/QWEN curves, fixed-point `max((work * owed_num) >> owed_shift, min_payment)` block obligations, 80%/10%/10% payout splits, and `MIND_STEP` / `FUN_LIMIT` spending caps).
- **Dual agent framing**: offline-capable JSON tool adapter supporting **Amazon Ergo** (`<ctrl3>{"name":...,"arguments":...}<ctrl4>` → `CodeExecutor<ctrl0>...<ctrl100>`) and **Inkling/Qwen** (`<tool_call>...</tool_call>` → `<tool_response>...</tool_response>`).

## Files

| File | Purpose |
|---|---|
| `hashfun_sdk.py` | Core SDK, exact integer bonding-curve simulator, `BoardScanner`, `GraduationWatcher`, `PortfolioRiskEngine`, Ergo/Qwen/JSON tool adapter, optional loopback RPC client, and CLI. |
| `test_hashfun_sdk.py` | Offline `unittest` suite (21 test cases covering round-trip conservation, 256-bit zero-overflow boundaries, 1-sat graduation thresholds, Hashfun conformance, Ergo/Qwen tool execution, CLI, and AST zero-float audit). |

## Exact Integer Curve Math

For reserves $(x, y) \in \mathbb{Z}_{>0}^2$ with invariant $k = x \cdot y$ and basis-point denominator $B = 10{,}000$:

- **`quote_buy(curve, quote_in)`**:
  - Fee (ceiling): $f = \lceil \text{quote\_in} \cdot \text{fee\_bps} / B \rceil$, $\Delta x = \text{quote\_in} - f$.
  - Tokens out (floor): $\Delta y = \lfloor (y \cdot \Delta x) / (x + \Delta x) \rfloor$.
  - Guarantees $y' = y - \Delta y \ge 1$ (never drains to zero) and $k' = x' \cdot y' \ge k$.
- **`quote_sell(curve, tokens_in)`**:
  - Gross quote out (floor): $\Delta x = \lfloor (x \cdot \text{tokens\_in}) / (y + \text{tokens\_in}) \rfloor$, fee $f = \lceil \Delta x \cdot \text{fee\_bps} / B \rceil$.
  - Enforces bonding-curve solvency ($\text{tokens\_in} \le \text{tokens\_sold}$ and $\Delta x \le \text{real\_quote\_reserve}$) when `enforce_real_reserves=True`.
  - Guarantees exact round-trip conservation: $\text{quote\_returned} + \Delta\text{pool\_quote} + \Delta\text{fees} = \text{quote\_in}$ and $\text{quote\_returned} \le \text{quote\_in}$ (zero rounding arbitrage).
- **`price_impact_bps(curve, amount_in, side)`**: exact rational execution impact in basis points from reserve ratios (never truncated by integer spot prices).
- **`graduation_progress_bps(curve)`**: floored integer basis points in `0..10_000`; hits `10_000` if and only if the exact graduation threshold is met.
- **`reserve_invariants(curve)`**: audits positivity, $k \ge k_{\text{anchor}}$, real-quote solvency, token bounds, fee range, and graduation consistency.

## Quickstart (Python)

```python
import hashfun_sdk as sdk

# Exact constant-product quote & round-trip conservation check
curve = sdk.BondingCurveState.from_hashfun_curve(
    virtual_quote=3_529_189_258,
    virtual_tokens=12_000_000 * sdk.COIN,
    graduation_quote=100 * sdk.COIN,
)
buy = sdk.quote_buy(curve, 1_000_000)
sell = sdk.quote_sell(buy.next_state, buy.amount_out)
inv = sdk.reserve_invariants(sell.next_state)
assert inv.all_ok and sell.amount_out <= 1_000_000

# Offline Ergo tool adapter execution (exact rails/tools.py FUN signatures)
launches, portfolio = sdk.build_demo_board()
backend = sdk.OfflineHashfunBackend(launches, portfolio=portfolio)
adapter = sdk.HashfunToolAdapter(backend, approve=lambda name, what, sats: True)

out = adapter.handle_ergo_tool_calls(
    '<ctrl3>{"name":"fun_quote","arguments":{"coin":"CAT"}}<ctrl4>'
    '<ctrl3>{"name":"fun_quote_buy","arguments":{"coin":"CAT","quote_in":"1,000,000 sats"}}<ctrl4>'
)
print(out[0]["ergo_response"])
```

## Quickstart (CLI)

```bash
# Bonding-curve buy quote
python hashfun_sdk.py --pretty quote-buy \
  --quote-reserve 3000000000 --token-reserve 100000000000000 \
  --amount-in 100000000 --graduation-quote 10000000000

# Exact Hashfun block obligation + 80/10/10 payout split
python hashfun_sdk.py --pretty block-cost \
  --bits 207fffff --owed-num 2882303767281724974 --owed-shift 58 --min-payment 10000

# Multi-token board scan & graduation watcher
python hashfun_sdk.py --pretty scan --sort-by progress_desc
python hashfun_sdk.py --pretty watch --imminent-bps 9500

# Portfolio exposure & pre-action risk check
python hashfun_sdk.py --pretty risk-check --action portfolio

# Execute Ergo <ctrl3>{...}<ctrl4> tool calls offline
python hashfun_sdk.py --pretty ergo-exec \
  --text '<ctrl3>{"name":"fun_quote","arguments":{"coin":"QLEG2"}}<ctrl4>'

# Export canonical Qwencoin rails/tools.py FUN tool schemas
python hashfun_sdk.py --pretty schemas --include-extended
```

## Canonical + Extended Tool Adapter

- **Canonical Qwencoin `rails/tools.py` FUN tools**: `fun_coins`, `fun_quote`, `fun_mine`, `fun_send`, `fun_launch` (identical parameter names, integer coercion with `sats` suffix support, approval callbacks, and `MAX_OUT = 2400` compact valid-JSON output fitting).
- **Extended deterministic analytics & guardrail tools**: `fun_quote_buy`, `fun_quote_sell`, `fun_scan_board`, `fun_risk_check`, `fun_watch_graduations`.
- **Untrusted metadata hygiene**: flags prompt-injection patterns in coin names/descriptions (`prompt_injection_flagged`) while keeping untrusted fields strictly inside JSON data.

## Verification

```bash
python test_hashfun_sdk.py
```
