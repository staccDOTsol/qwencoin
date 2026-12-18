# TowerSync Multi-Slot Vote-Batching Economics x Autonomous Mind-Fleet & Graph Merkle Batching

Pure Python standard-library, 100% exact integer / basis-point / `fractions.Fraction` fee, vsize, Pareto-frontier, and adaptive batch scheduling package (`ZERO` floating-point arithmetic, `ZERO` third-party dependencies, `ZERO` `hashlib` usage).

## Cross-Pollination Architecture

Unbatched small validators and autonomous mind nodes bleed capital on fixed per-transaction base overhead (`N = 1` per slot/post). Batching `N = 1..32` items amortizes fixed BIP-141/BIP-341 Taproot headers, inputs, outputs, Schnorr signatures, and optional protocol base signature fees across four commitment rails:

1. **`taproot_op_return_merkle`** — Qwencoin PoGT / Graph Merkle root anchored in a single P2TR key-path `OP_RETURN` (`38B` single `QPOG\x01` -> `44B` batched `QWTS\x01` with 32-slot bitmap + Merkle root).
2. **`towersync_vote_batch`** — TowerSync multi-slot validator/mind vote batch (`48B` tower root/epoch/bitmap header + `1B`/slot lockout delta = `49B..80B`, hitting the exact `80B` standard `OP_RETURN` relay cap at `N = 32`).
3. **`taproot_witness_graph`** — Qwencoin Graph posts batched into a shared P2TR commit + Tapscript script-path witness reveal envelope (`64B` default compact post payload under BIP-141 75% witness discount).
4. **`hybrid_pogt_witness_bundle`** — Combined L1 `OP_RETURN` PoGT Merkle root (light-client anchor) + Taproot witness archive of per-trace leaf receipts (`36B`/trace).

## Exact Fee & Vsize Savings Curves (`N = 1, 2, 4, 8, 16, 31, 32`)

All values are computed via exact BIP-141/BIP-341 integer wire serialization (`weight_units = 4 * base_bytes + witness_bytes`, `vsize = ceil(weight_units / 4)` per tx).

### 1. `taproot_op_return_merkle` (PoGT / Graph Merkle `OP_RETURN`)

| N | vsize (vB) | vB/item | vsize save | 1 sat/vB (sat/item, save) | 5 sat/vB (sat/item, save) | 20 sat/vB (sat/item, save) | 100 sat/vB (sat/item, save) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 160 | 160.000 | 0.00% | 160.000 (0.00%) | 800.000 (0.00%) | 3200.000 (0.00%) | 16000.000 (0.00%) |
| 2 | 166 | 83.000 | 48.12% | 83.000 (48.12%) | 415.000 (48.12%) | 1660.000 (48.12%) | 8300.000 (48.12%) |
| 4 | 166 | 41.500 | 74.06% | 41.500 (74.06%) | 207.500 (74.06%) | 830.000 (74.06%) | 4150.000 (74.06%) |
| 8 | 166 | 20.750 | 87.03% | 20.750 (87.03%) | 103.750 (87.03%) | 415.000 (87.03%) | 2075.000 (87.03%) |
| 16 | 166 | 10.375 | 93.51% | 10.375 (93.51%) | 51.875 (93.51%) | 207.500 (93.51%) | 1037.500 (93.51%) |
| 31 | 166 | 5.355 | 96.65% | 5.355 (96.65%) | 26.774 (96.65%) | 107.097 (96.65%) | 535.484 (96.65%) |
| 32 | 166 | 5.188 | 96.75% | 5.188 (96.75%) | 25.938 (96.75%) | 103.750 (96.75%) | 518.750 (96.75%) |

### 2. `towersync_vote_batch` (Multi-Slot Vote Batching, `49B..80B OP_RETURN`)

| N | vsize (vB) | vB/item | vsize save | 1 sat/vB (sat/item, save) | 5 sat/vB (sat/item, save) | 20 sat/vB (sat/item, save) | 100 sat/vB (sat/item, save) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 171 | 171.000 | 0.00% | 171.000 (0.00%) | 855.000 (0.00%) | 3420.000 (0.00%) | 17100.000 (0.00%) |
| 2 | 172 | 86.000 | 49.70% | 86.000 (49.70%) | 430.000 (49.70%) | 1720.000 (49.70%) | 8600.000 (49.70%) |
| 4 | 174 | 43.500 | 74.56% | 43.500 (74.56%) | 217.500 (74.56%) | 870.000 (74.56%) | 4350.000 (74.56%) |
| 8 | 178 | 22.250 | 86.98% | 22.250 (86.98%) | 111.250 (86.98%) | 445.000 (86.98%) | 2225.000 (86.98%) |
| 16 | 186 | 11.625 | 93.20% | 11.625 (93.20%) | 58.125 (93.20%) | 232.500 (93.20%) | 1162.500 (93.20%) |
| 31 | 202 | 6.516 | 96.18% | 6.516 (96.18%) | 32.581 (96.18%) | 130.323 (96.18%) | 651.613 (96.18%) |
| 32 | 203 | 6.344 | 96.29% | 6.344 (96.29%) | 31.719 (96.29%) | 126.875 (96.29%) | 634.375 (96.29%) |

### 3. `taproot_witness_graph` (Qwencoin Graph Posts in Taproot Witness)

| N | vsize (vB) | vB/item | vsize save | 1 sat/vB (sat/item, save) | 5 sat/vB (sat/item, save) | 20 sat/vB (sat/item, save) | 100 sat/vB (sat/item, save) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 303 | 303.000 | 0.00% | 303.000 (0.00%) | 1515.000 (0.00%) | 6060.000 (0.00%) | 30300.000 (0.00%) |
| 2 | 329 | 164.500 | 45.70% | 164.500 (45.70%) | 822.500 (45.70%) | 3290.000 (45.70%) | 16450.000 (45.70%) |
| 4 | 361 | 90.250 | 70.21% | 90.250 (70.21%) | 451.250 (70.21%) | 1805.000 (70.21%) | 9025.000 (70.21%) |
| 8 | 426 | 53.250 | 82.42% | 53.250 (82.42%) | 266.250 (82.42%) | 1065.000 (82.42%) | 5325.000 (82.42%) |
| 16 | 554 | 34.625 | 88.57% | 34.625 (88.57%) | 173.125 (88.57%) | 692.500 (88.57%) | 3462.500 (88.57%) |
| 31 | 796 | 25.677 | 91.52% | 25.677 (91.52%) | 128.387 (91.52%) | 513.548 (91.52%) | 2567.742 (91.52%) |
| 32 | 812 | 25.375 | 91.62% | 25.375 (91.62%) | 126.875 (91.62%) | 507.500 (91.62%) | 2537.500 (91.62%) |

### 4. `hybrid_pogt_witness_bundle` (PoGT `OP_RETURN` Root + Witness Archive)

| N | vsize (vB) | vB/item | vsize save | 1 sat/vB (sat/item, save) | 5 sat/vB (sat/item, save) | 20 sat/vB (sat/item, save) | 100 sat/vB (sat/item, save) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 345 | 345.000 | 0.00% | 345.000 (0.00%) | 1725.000 (0.00%) | 6900.000 (0.00%) | 34500.000 (0.00%) |
| 2 | 370 | 185.000 | 46.37% | 185.000 (46.37%) | 925.000 (46.37%) | 3700.000 (46.37%) | 18500.000 (46.37%) |
| 4 | 388 | 97.000 | 71.88% | 97.000 (71.88%) | 485.000 (71.88%) | 1940.000 (71.88%) | 9700.000 (71.88%) |
| 8 | 424 | 53.000 | 84.63% | 53.000 (84.63%) | 265.000 (84.63%) | 1060.000 (84.63%) | 5300.000 (84.63%) |
| 16 | 497 | 31.063 | 90.99% | 31.063 (90.99%) | 155.313 (90.99%) | 621.250 (90.99%) | 3106.250 (90.99%) |
| 31 | 633 | 20.419 | 94.08% | 20.419 (94.08%) | 102.097 (94.08%) | 408.387 (94.08%) | 2041.935 (94.08%) |
| 32 | 642 | 20.063 | 94.18% | 20.063 (94.18%) | 100.313 (94.18%) | 401.250 (94.18%) | 2006.250 (94.18%) |

### Pareto-Optimal Batch Sizes & Small-Operator Epoch Impact

With default latency shadow price (`5,000` milli-sats/slot = `5` sats/slot average wait):

| Channel | 1 sat/vB `N*` | 5 sat/vB `N*` | 20 sat/vB `N*` | 100 sat/vB `N*` | Utopia Knee `N` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `taproot_op_return_merkle` | `8` (87.03%) | `16` (93.51%) | `32` (96.75%) | `32` (96.75%) | `8` |
| `towersync_vote_batch` | `8` (86.98%) | `16` (93.20%) | `32` (96.29%) | `32` (96.29%) | `4` |
| `taproot_witness_graph` | `8` (82.42%) | `31` (91.52%) | `32` (91.62%) | `32` (91.62%) | `8` |
| `hybrid_pogt_witness_bundle` | `16` (90.99%) | `31` (94.08%) | `32` (94.18%) | `32` (94.18%) | `8` |

Over a `1,440`-slot epoch at `20 sat/vB`:
- `towersync_vote_batch` (`5,000,000` sat epoch budget): unbatched fee bleed drops from **98.49%** (`4,924,800` sats) to **3.65%** (`182,700` sats) at `N = 32` (`4,742,100` sats saved).
- `taproot_witness_graph` (`10,000,000` sat epoch budget): unbatched fee bleed drops from **87.26%** (`8,726,400` sats) to **7.30%** (`730,800` sats) at `N = 32` (`7,995,600` sats saved).

## `AdaptiveBatchScheduler` (`ergo_fleet_router`) & Mid-Thought Tool Adapter

- **`AdaptiveBatchScheduler`** dynamically updates target `N*` via exact-integer EWMA arrival cadence and live mempool fee regimes, flushes deterministically at `max_wait_slots` (or `max_wait_slots // 2` for `high` priority) under low volume, flushes immediately on `urgent` priority or `24,000B` witness cap / epoch boundary, enforces `mind_step_fee_cap_sats` and `EpochHeadLedger` anti-equivocation locks, and outputs `ergo_fleet_router`-ready dispatch envelopes with exact integer fee allocation (`sum(alloc) == fee_sats`).
- **`optimize_batch_schedule`** executes read-only mid-thought tool calls in both Amazon Ergo (`<ctrl3>{"name":"optimize_batch_schedule","arguments":{...}}<ctrl4>` -> `<ctrl5>...</ctrl6>`) and Qwen/Inkling (`<tool_call>` XML & JSON -> `<tool_response>...</tool_response>`), rejecting non-integer numeric inputs and unauthorized tool names.

## Verification

```bash
python -B batch_econ_model.py
python -B batch_econ_model.py --channel towersync_vote_batch --json
python -B test_batch_econ.py
```

All 23 tests pass with `0` floats (AST-verified), `0` `hashlib` imports (poisoned-subprocess verified), and `0` `__pycache__` artifacts.
