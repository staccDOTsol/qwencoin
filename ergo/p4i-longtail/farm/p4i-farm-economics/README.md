# `p4i-farm-economics` — Exact-Integer Provider Farm ROI, Pricing & Verifier-Bounty Equilibrium Calculator

Pure Python standard library (`0` external dependencies, **ZERO floats in AST**, `0` `hashlib`) exact-integer satoshi, basis-point (`1 bps = 1/10,000`), and rational (`fractions.Fraction`) economic model for `p4i/v2` verifiable-inference provider farms — defaulting to a 4-slot `Inkling-2-Mini-QWork-IQ4` consensus farm and generalizing to arbitrary `N`-slot fleets.

> **Research & Candor Notice:** Experimental, unaudited open-source research software for engineering and economic modeling only — **not financial, investment, trading, or legal advice**, and makes **no promise of price, liquidity, or return**. Modeled outputs depend entirely on user-supplied utilization, power/hosting expenses, and market prices (which can fall to zero).

---

## In Plain English

When an operator runs multiple copies ("slots") of an AI model on one GPU machine, some slots generate answers for paying users (**Workers**) while other slots double-check other providers' answers (**Verifiers**).

Checking an already-written answer is about **10 times faster** than writing it word by word, because the GPU processes the entire answer in one parallel pass ("teacher-forcing prefill") instead of one word at a time ("autoregressive decode"). Because checking is so much cheaper than generating:
1. A 4-slot `Inkling-2-Mini-QWork-IQ4` farm can dedicate **3 slots to Workers and 1 slot to a Verifier (`3W/1V`)** instead of splitting `2W/2V` — increasing verified output by **50%** on the same hardware.
2. The verifier fee share needed for equal hourly earnings between Worker and Verifier slots drops sharply compared with naive full re-execution.
3. Every satoshi paid into escrow is accounted for with **exact whole-number math** so nothing ever disappears into floating-point rounding drift (`escrow_in == worker_payout + verifier_payout + burn`).
4. Each worker posts a refundable deposit ("slashable bond") sized so cheating has strictly negative expected value.

---

## Core Economic Capabilities (`farm_economics.py`)

| Module Function | Exact-Integer Guarantee |
| :--- | :--- |
| `compute_job_timing` | Models ~10x faster prefill teacher-forcing verification (`143.350` vs `13.900 tok/s` for `Inkling-2-Mini-QWork-IQ4`) against naive `full_reexec` and `bisection_spot`. |
| `settle_job_zero_sum` | Proves `escrow_in_sats == worker_payout_sats + verifier_payout_sats + burn_sats` (`supply_drift_sats == 0`) with conservative multi-verifier splits. |
| `settle_slash_zero_sum` | Proves `100%` buyer refund plus exact conservation over `escrow_in + worker_bond_in` (`supply_drift_sats == 0`). |
| `compute_verifier_bounty_equilibrium` | Solves exact slot-parity fee `f_v* = (1 - f_b) * (k * p * T_v) / (T_w + k * p * T_v)` equating Worker and Verifier sat/GPU-hour. |
| `calculate_minimum_slashable_bond` | Derives exact tight integer bond floors for strictly negative cheating EV (`EV_cheat < 0`), strict honest dominance (`EV_cheat < EV_honest`), and positive challenger bounty (`bounty > C_verify`), including multi-job concurrency risk. |
| `evaluate_slot_allocations` & `analyze_farm_economics` | Sweeps every `(W, V)` split with `W + V == N`, checks VRAM fit, computes exact breakeven escrow floors, and flags unprofitable inputs cleanly. |

---

## Quick Start

```bash
# Run full 4-slot Inkling-2-Mini-QWork-IQ4 exact-integer modeling report
python -B farm_economics.py --slots 4 --model Inkling-2-Mini-QWork-IQ4

# Emit deterministic zero-float JSON for an arbitrary N-slot farm
python -B farm_economics.py --slots 8 --model Qwen3-4B-Instruct-2507-Qwencoin --json

# Run full verification & AST zero-float test suite
python -B test_farm_economics.py
```

---

## Verification Scope & Beta Candor

- **Verified locally (machine-checked):** Running `python -B test_farm_economics.py` verifies exact zero-sum settlement conservation (`supply_drift_sats == 0`), ~10x teacher-forcing vs full re-execution equilibrium math, `3W/1V` vs `2W/2V` 4-slot farm balance, `+/- 1 sat` mathematical tightness of minimum slashable bonds and breakeven escrow floors, zero-float AST purity across all Python files, and zero-float CLI JSON output.
- **Experimental unaudited beta status:** This package is a standalone mathematical calculator for an experimental small-scale beta protocol. Illustrative default presets (such as throughput, utilization, or daily electricity cost in satoshis) are configurable engineering inputs, not empirical market forecasts.
- **Explicit cryptographic non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.
