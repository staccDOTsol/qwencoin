# Reproducible Launchpad Curve-Shape Fingerprint & Near-Duplicate Cluster Scanner

Pure Python standard library + NumPy descriptive statistical toolkit for fingerprinting public launchpad time-series curves, clustering near-duplicate trajectory templates by cosine similarity, and summarizing holder concentration and creation-slot (Block-0) early-buy distributions with exact Wilson 95% confidence intervals.

> **Methodological Candor & Non-Attribution:** This tool computes purely descriptive public-ledger statistics. **Public network addresses do not identify operators without KYC or verified off-chain records.** High curve-shape similarity, holder concentration, or Block-0 activity does not prove real-world identity, common control, intent, or misconduct.

## Files

- `curve_shape_scanner.py` — Core deterministic fingerprinting engine, cosine-similarity cluster scanner, exact Gini/HHI concentration indices, Block-0 early-buy ratio + Wilson 95% CI, mandatory `methodological_limits` emitter, synthetic benchmark generator, CLI, and Ergo/Qwen mid-thought tool adapter (`scan_launch_clusters`).
- `test_curve_scanner.py` — Unit and benchmark suite verifying `>= 99%` precision/recall synthetic template recovery across seeds, clean organic launch separation, scale/affine/order invariance, exact Gini/HHI and Wilson CI identities, mandatory disclaimer presence, mid-thought tool adapters, and hygiene.

## Core Capabilities

1. **Deterministic Curve-Shape Fingerprinting (`compute_curve_fingerprint`)**
   - Resamples `(timestamps, prices, volumes)` onto a uniform `N`-bin normalized-time grid (default `N = 32`, vector dimension `6N - 3 = 189`).
   - Encodes six Tikhonov-regularized channels: resampled `log(p / p_0)` trajectory, 3-tap smoothed price velocity, cumulative volume CDF deviation, smoothed relative volume density, event-arrival cadence CDF deviation, and smoothed relative arrival density.
   - Concatenates weighted channels and normalizes to exact unit L2 norm (`||v||_2 = 1.0`).
   - Invariant to multiplicative price scaling, multiplicative volume scaling, positive affine timestamp transforms, and input launch ordering.

2. **Near-Duplicate Cluster Detection (`scan_launch_clusters`)**
   - Computes the exact symmetric cosine similarity matrix (`V @ V.T`) and extracts connected-component clusters above `similarity_threshold` (default `0.95`).
   - Emits per-cluster cohesion stats (`mean/min/max_pairwise_cosine`, `centroid_cohesion`), mean Gini/HHI, pooled Block-0 Wilson 95% CI, and overall clustered-fraction Wilson 95% CI.

3. **Holder Concentration & Block-0 Early-Buy Statistics**
   - **Gini (`compute_gini`)**: Exact population Gini coefficient over non-negative holder balances.
   - **HHI (`compute_hhi`)**: Exact Herfindahl-Hirschman Index on `[0, 1]` and `[0, 10000]` scales, normalized HHI, effective holder count (`1 / HHI`), and top-1/5/10 shares.
   - **Block-0 Early-Buy Ratio (`compute_block0_early_buy_metrics`)**: Buy-count and buy-volume shares inside `creation_slot + early_slot_window` (default `0` = exact creation slot), paired with exact Wilson score 95% confidence intervals (`statistics.NormalDist().inv_cdf`).

4. **Mandatory `methodological_limits` Block**
   - Automatically embedded in every `ScanReport` and every `CurveScannerMidThoughtAdapter` response (including error responses), enumerating `scope`, `non_attribution_statement`, `what_metrics_measure`, `what_metrics_do_not_prove`, and `statistical_caveats`.

5. **Mid-Thought Tool Adapter (`CurveScannerMidThoughtAdapter`, tool `scan_launch_clusters`)**
   - **Amazon Ergo inline**: `<ctrl3>{"name":"scan_launch_clusters","arguments":{...}}<ctrl4>` -> `<ctrl5>{...}<ctrl6>`
   - **Amazon Ergo multi-turn**: `<ctrl3>...<ctrl4><ctrl100>` -> `CodeExecutor<ctrl0>{...}<ctrl100>`
   - **Qwen / Inkling**: JSON or XML `<tool_call>...</tool_call>` -> `<tool_response>...</tool_response>`

## Quick Usage

Run the deterministic synthetic benchmark demo:

```bash
python -B curve_shape_scanner.py --demo --threshold 0.95
```

Scan a custom JSON launch dataset (`[{"launch_id": ..., "timestamps": [...], "prices": [...], "volumes": [...], ...}]`):

```bash
python -B curve_shape_scanner.py --input launches.json --threshold 0.95 --num-bins 32
```

Run the full verification suite:

```bash
python -B test_curve_scanner.py
```
