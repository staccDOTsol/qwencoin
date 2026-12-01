# `forensics-bot-shield` — On-Chain Forensics & Quadratic Bot-Defense Mid-Thought Tooling

Pure-stdlib, exact-integer (`bps` / `ppm`) on-chain pool forensics analyzer, quadratic `SlotReferenceFee` / `EIP-8429` bot-defense simulator, and native **Amazon Ergo** (`<ctrl3>..<ctrl4>`) + **Qwen / Inkling** (`<tool_call>`) mid-thought tool adapter for Qwencoin.

**Plain-English overview:** This module gives reasoning models two read-only calculators to measure common on-chain market-structure traps (such as 50%–98% hidden fee pools, empty price ladders, Block-0 bundled buying, and same-slot sandwich ordering) and compare flat swap fees against a quadratic same-slot bot speed bump that charges `0` extra fee on a single human swap per slot.

---

## Methodological & Scope Boundary

> **Descriptive Measurement Only:** *"A measurement that argues for nothing cannot be dismissed as advocacy."*
> - **Non-Attribution Limit:** Public addresses do not establish operator identity, beneficial ownership, coordination intent, or real-world attribution without external KYC or verified off-chain evidence. All counts, ratios, curve-shape similarities, and Wilson 95% confidence intervals are strictly descriptive on-chain statistics.
> - **Public Standards Scope:** References to `the-book`, Solana Token-2022 `SlotReferenceFee`, Ethereum `EIP-8429`, and `stacc-ladder` refer to public open-source counter-design research specifications and proposals (not claimed as mainnet-merged protocol defaults).
> - **Experimental Research Software:** This package is a deterministic offline analytical simulator — not investment, trading, or legal advice, and makes no price, liquidity, or return guarantees.

---

## Capabilities

1. **Zero-Float Exact Integer & Wilson 95% CI Arithmetic**
   - All fees, ratios, depth cliffs, curve-shape vectors, similarities, and Wilson 95% confidence intervals (`z = 196/100`) are computed with arbitrary-precision integers (`math.isqrt` conservative outer enclosure), eliminating IEEE-754 floating-point drift.

2. **Pool & Launch Forensics Analyzer (`audit_launch_forensics` / tool `audit_pool_forensics`)**
   - **Fee-Trap Detector:** Flags pools with effective fee `>= 5000 bps` (50%+), highlights the `the-book` 70%–98% severe/extreme fee-trap band, measures hidden discrepancies between declared vs realized swap fees, detects asymmetric buy/sell fee spreads, and reports exact compounded taxes + Wilson 95% CI on trapped swaps.
   - **Empty-Pool Artificial Price Ladder Detector:** Measures interior empty/dust price voids, consecutive non-zero price jumps, liquidity cliff drop-offs, hollow depth ratios vs uniform peak backing, displayed-vs-weighted price premiums, and empty-bin Wilson 95% CIs.
   - **Block-0 Bundled Buying & Curve-Shape Fingerprinting:** Computes creation-slot buy counts, volume share, contiguous/bundle-ID grouping, HHI concentration across distinct public addresses, Wilson 95% CIs, and a scale-invariant 12-element integer `shape_score_vector_bps` + SHA-256 digest with exact integer cosine and L1 similarity matching.
   - **Same-Slot JIT Sandwich Detector:** Identifies same-slot swap sandwiches (`BUY -> victim BUY -> SELL` and reverse) and JIT liquidity brackets (`ADD_LIQ -> victim swap -> REMOVE_LIQ`) with gross spread estimates, victim price impact (`bps`), and Wilson 95% CIs.

3. **Quadratic `SlotReferenceFee` / `EIP-8429` Simulator (`simulate_quadratic_bot_ratchet` / tool `simulate_slot_ref_fee`)**
   - **Exact Quadratic Formula:** Charges `0 bps` extra surcharge on swap `#1` in a slot or rolling `window_slots` window (human single swap = `0 bps` surcharge), scaling quadratically as `min(max_bps, base_bps * (k - 1)^2)` for repeated calls `k = 2, 3, ...`. Pool-wide counting resists Sybil wallet splitting across the same slot.
   - **Stale-Quote Shield (`stacc-ladder` / `EIP-8429`):** Rejects quotes exceeding `max_quote_age_slots`, invalid future-dated `quote_slot` values, or price deviations exceeding `max_price_deviation_bps` before execution.
   - **Comparative Extraction Replay:** Replays identical swap traffic under a flat `100 bps` (1.00%) extractive fee baseline vs the quadratic bot-targeted ratchet, reporting exact fee burden shifts, human fee savings, and cohort Wilson 95% CIs.

4. **Native Ergo & Qwen/Inkling Mid-Thought Tool Adapter (`ForensicsBotShieldAdapter`)**
   - Exposes read-only tools `audit_pool_forensics` and `simulate_slot_ref_fee` with strict integer schema validation.
   - Supports **Amazon Ergo** inline (`<ctrl1>...<ctrl3>{...}<ctrl4>` -> `<ctrl5>...<ctrl6>` -> `<ctrl2>...<ctrl100>`), **Amazon Ergo** multi-turn (`CodeExecutor<ctrl0>...<ctrl100>`), and **Qwen / Inkling** (`<think>...<tool_call>` JSON & XML -> `<tool_response>...</think>`).

---

## Files

- `forensics_bot_shield.py` — Pure-stdlib exact-integer forensics engine, quadratic bot-defense simulator, Ergo/Qwen mid-thought adapter, and CLI.
- `test_forensics_shield.py` — Offline verification suite covering AST zero-float & OPSEC hygiene, 40-digit Decimal Wilson CI parity, 70%–98% fee traps, hollow ladders, Block-0 & JIT patterns, quadratic ratchet math, and Ergo + Qwen mid-thought traces.
- `README.md` — Architecture overview, methodological boundary, and quickstart commands.

---

## Quick Verification

```bash
# Run full offline test suite without creating __pycache__
python -B test_forensics_shield.py

# Print deterministic offline demo JSON
python -B forensics_bot_shield.py --demo
```
