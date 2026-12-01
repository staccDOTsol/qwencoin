#!/usr/bin/env python3
"""Comprehensive verification suite for the DSpark Block-8 & Async NVMe Prefetch Simulator.

Verifies:
  1. Exact 0-byte reconciliation against Ergo MXFP4 / MXFP8 / DSpark architecture constants
     (and optional cross-check against read-only local-runner/ergo-memory-budget.json).
  2. Exact integer & byte conservation across batch-union deduplication and cache hits/misses.
  3. Analytical uniform batch-union expectation check: E[|U_L|] = 256 * (1 - (248/256)^8).
  4. Strict monotonicity:
       - Larger GPU cache (0 -> 31.9 -> 54.7 -> 96 -> 192 GiB) NEVER decreases hit rate or tok/s.
       - Higher DSpark acceptance (k = 1 -> 2 -> 4 -> 6 -> 8) NEVER decreases tok/s
         (checked for both Fixed Block-8 and Confidence-Gated Adaptive B=k).
       - Belady-Oracle NEVER loses to LRU or LFU on full-trace hit rate.
       - Async FILE_FLAG_OVERLAPPED prefetch NEVER performs worse than synchronous blocking I/O.
  5. Live local NVMe micro-benchmark in an isolated temp dir verifying <=132 MB peak cap,
     valid positive bandwidth measurements, and ZERO leftover scratch files.
  6. Clean CLI JSON & Markdown report generation + artifact validation + strict hygiene audit
     (zero hardcoded user paths or secrets).
"""
from __future__ import annotations

import json
import math
import re
import sys
import tempfile
from pathlib import Path

import numpy as np

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import dspark_nvme_prefetch as sim  # noqa: E402


def test_exact_architecture_constants() -> None:
    # Exact byte reconciliation of pinned VRAM read (B=1)
    reconstructed_pinned_b1 = (
        sim.NON_MOE_FIXED_READ_BYTES
        + sim.NUM_MOE_LAYERS
        * (
            sim.MOE_ATTN_ROUTER_PER_LAYER_BYTES
            + sim.MOE_SHARED_PER_LAYER_BYTES
            + sim.TOP_K_EXPERTS * sim.EXPERT_OUT_NORM_ROW_BYTES
        )
    )
    assert reconstructed_pinned_b1 == sim.ACTIVE_PINNED_VRAM_READ_B1_BYTES, (
        f"Pinned VRAM mismatch: {reconstructed_pinned_b1} != {sim.ACTIVE_PINNED_VRAM_READ_B1_BYTES}"
    )

    # Exact expert and cold-token sizes
    assert sim.VARIANT_SPECS["mxfp4"]["expert_bytes"] == 34 * sim.MIB
    assert sim.VARIANT_SPECS["mxfp8"]["expert_bytes"] == 66 * sim.MIB
    assert (
        sim.NUM_MOE_LAYERS * sim.TOP_K_EXPERTS * sim.VARIANT_SPECS["mxfp4"]["expert_bytes"]
        == sim.VARIANT_SPECS["mxfp4"]["cold_nvme_bytes_per_tok"]
        == 17_968_398_336
    )
    assert (
        sim.NUM_MOE_LAYERS * sim.TOP_K_EXPERTS * sim.VARIANT_SPECS["mxfp8"]["expert_bytes"]
        == sim.VARIANT_SPECS["mxfp8"]["cold_nvme_bytes_per_tok"]
        == 34_879_832_064
    )

    # Cross-check against read-only budget JSON if present in repo tree
    budget_path = THIS_DIR.parents[1] / "local-runner" / "ergo-memory-budget.json"
    rec = sim.reconcile_with_budget_json(budget_path if budget_path.is_file() else None)
    assert rec["byte_reconciliation_diff"] == 0

    # Verify exact cache slot math across all 4 target VRAM tiers
    assert sim.cache_capacity_experts(31.9, 34 * sim.MIB) == 960
    assert sim.cache_capacity_experts(54.7, 34 * sim.MIB) == 1647
    assert sim.cache_capacity_experts(96.0, 34 * sim.MIB) == 2891
    assert sim.cache_capacity_experts(192.0, 34 * sim.MIB) == 5782
    assert sim.cache_capacity_experts(31.9, 66 * sim.MIB) == 494
    assert sim.cache_capacity_experts(54.7, 66 * sim.MIB) == 848
    assert sim.cache_capacity_experts(96.0, 66 * sim.MIB) == 1489
    assert sim.cache_capacity_experts(192.0, 66 * sim.MIB) == 2978


def test_analytical_uniform_union_and_trace_invariants() -> None:
    trace = sim.generate_routing_trace(num_tokens=192, alpha=0.0, rho_sticky=0.0, seed=12345)
    assert trace.shape == (192, sim.NUM_MOE_LAYERS, sim.TOP_K_EXPERTS)
    assert trace.min() >= 0 and trace.max() < sim.NUM_EXPERTS_PER_LAYER

    # Every token-layer must select exactly 8 DISTINCT experts
    for t in range(0, 192, 16):
        for l in range(0, sim.NUM_MOE_LAYERS, 7):
            assert len(set(trace[t, l].tolist())) == sim.TOP_K_EXPERTS

    # Closed-form uniform B=8 union size: 256 * (1 - (248/256)^8) = 57.42505...
    expected_u8 = 256.0 * (1.0 - (248.0 / 256.0) ** 8)
    seq, n_blocks, _ = sim.build_block_union_sequence(trace, block_size=8)
    assert n_blocks == 24
    empirical_u8 = sum(len(x) for x in seq) / len(seq)
    assert abs(empirical_u8 - expected_u8) < 0.75, (
        f"Uniform B=8 empirical {empirical_u8:.3f} deviated from closed form {expected_u8:.3f}"
    )


def _assert_full_result_invariants(data: dict) -> None:
    """Assert conservation, monotonicity, Belady optimality, and physical ordering on a full result."""
    tier_ids = [t["id"] for t in sim.CACHE_TIERS]
    regime_ids = [r["id"] for r in sim.ROUTING_REGIMES]
    ks = [str(k) for k in sim.ACCEPTANCE_LENGTHS]

    # 1. Dedup strictly increases as Zipf alpha / stickiness increases (uniform -> 0.8 -> 1.0 -> 1.2)
    for vkey in ("mxfp4", "mxfp8"):
        vobj = data["variants"][vkey]
        prev_u8 = float("inf")
        for rid in regime_ids:
            u8 = vobj["regimes"][rid]["batch_union_dedup_by_block_size"]["8"]["mean_unique_per_layer"]
            assert u8 < prev_u8, f"{vkey}: expected decreasing |U_L| across regimes, got {u8} >= {prev_u8}"
            prev_u8 = u8

    # 2. Byte conservation, cache-size monotonicity, acceptance monotonicity, Belady optimality, async dominance
    for vkey in ("mxfp4", "mxfp8"):
        vobj = data["variants"][vkey]
        exp_cold_gb = sim.VARIANT_SPECS[vkey]["cold_nvme_bytes_per_tok"] / sim.GB
        assert abs(vobj["b1_cold_nvme_gb_per_tok"] - exp_cold_gb) < 0.002

        for rid in regime_ids:
            reg_obj = vobj["regimes"][rid]

            # (a) Cache-size monotonicity per policy across 0 -> 31.9 -> 54.7 -> 96 -> 192 GiB
            for pol in sim.CACHE_POLICIES:
                prev_b1_hit = -1.0
                prev_b8_hit = -1.0
                prev_b1_tps = -1.0
                prev_b8_tps = {k: -1.0 for k in ks}
                prev_b8_nvme = float("inf")

                for tid in tier_ids:
                    pobj = reg_obj["cache_tiers"][tid]["policies"][pol]
                    m1 = pobj["b1_autoregressive"]
                    m8 = pobj["b8_dspark_block"]
                    curve = pobj["b8_acceptance_curve"]["by_k"]

                    # Exact 0-byte conservation residual
                    for m in (m1, m8):
                        cb = m["conservation_bytes"]
                        assert cb["exact_residual_bytes"] == 0, f"Non-zero residual: {cb}"
                        assert cb["cold_naive_nvme_bytes"] == (
                            cb["actual_nvme_bytes"] + cb["dedup_saved_bytes"] + cb["cache_saved_bytes"]
                        )
                        assert 0.0 <= m["cache_hit_rate"] <= 1.0
                        assert m["mean_block_async_s"] <= m["mean_block_sync_s"] + 1e-12
                        assert m["async_prefetch_speedup"] >= 1.0

                    # 0 GiB cache must have exactly 0.0 hit rate
                    if tid == "cold_0g":
                        assert m1["cache_hit_rate"] == 0.0
                        assert m8["cache_hit_rate"] == 0.0

                    # Monotonic non-decreasing hit rate & tok/s as cache grows
                    assert m1["cache_hit_rate"] >= prev_b1_hit - 1e-12, (
                        f"B=1 hit rate dropped: {vkey}/{rid}/{pol}/{tid}: {m1['cache_hit_rate']} < {prev_b1_hit}"
                    )
                    assert m8["cache_hit_rate"] >= prev_b8_hit - 1e-12, (
                        f"B=8 hit rate dropped: {vkey}/{rid}/{pol}/{tid}: {m8['cache_hit_rate']} < {prev_b8_hit}"
                    )
                    b1_tps = 1.0 / m1["mean_block_async_s"]
                    assert b1_tps >= prev_b1_tps - 1e-12
                    assert m8["mean_block_nvme_gb"] <= prev_b8_nvme + 1e-9

                    prev_b1_hit = m1["cache_hit_rate"]
                    prev_b8_hit = m8["cache_hit_rate"]
                    prev_b1_tps = b1_tps
                    prev_b8_nvme = m8["mean_block_nvme_gb"]

                    # Monotonic strictly increasing tok/s across acceptance k=1,2,4,6,8 (Fixed Block-8)
                    prev_k_tps_sync = -1.0
                    prev_k_tps_async = -1.0
                    prev_k_gb = float("inf")
                    for k in ks:
                        entry = curve[k]
                        assert entry["tok_per_sec_sync"] > prev_k_tps_sync
                        assert entry["tok_per_sec_async"] > prev_k_tps_async
                        assert entry["nvme_gb_per_tok"] <= prev_k_gb + 1e-9
                        assert entry["tok_per_sec_async"] >= entry["tok_per_sec_sync"] - 1e-12
                        # Cache-size monotonicity at every k
                        assert entry["tok_per_sec_async"] >= prev_b8_tps[k] - 1e-12
                        prev_b8_tps[k] = entry["tok_per_sec_async"]
                        prev_k_tps_sync = entry["tok_per_sec_sync"]
                        prev_k_tps_async = entry["tok_per_sec_async"]
                        prev_k_gb = entry["nvme_gb_per_tok"]

                    # Confidence-gated adaptive B=k monotonicity (LFU)
                    if pol == "lfu":
                        ad = pobj["confidence_gated_bk_curve"]
                        prev_ad_tps = -1.0
                        for k in ks:
                            tps_a = ad[k]["tok_per_sec_async"]
                            assert tps_a >= prev_ad_tps - 1e-9, (
                                f"Adaptive B=k non-monotonic: {vkey}/{rid}/{tid} k={k}: {tps_a} < {prev_ad_tps}"
                            )
                            prev_ad_tps = tps_a

            # (b) Belady-Oracle optimality vs LRU and LFU on full trace at every tier
            for tid in tier_ids:
                pols = reg_obj["cache_tiers"][tid]["policies"]
                for blk_key in ("b1_autoregressive", "b8_dspark_block"):
                    bel_full = pols["belady_oracle"][blk_key]["full_trace_hit_rate"]
                    lru_full = pols["lru"][blk_key]["full_trace_hit_rate"]
                    lfu_full = pols["lfu"][blk_key]["full_trace_hit_rate"]
                    assert bel_full >= lru_full - 1e-9, (
                        f"Belady < LRU full trace: {vkey}/{rid}/{tid}/{blk_key}: {bel_full} < {lru_full}"
                    )
                    assert bel_full >= lfu_full - 1e-9, (
                        f"Belady < LFU full trace: {vkey}/{rid}/{tid}/{blk_key}: {bel_full} < {lfu_full}"
                    )

    # 3. MXFP4 always beats MXFP8 at identical (regime, tier, policy, k)
    for rid in regime_ids:
        for tid in tier_ids:
            for pol in sim.CACHE_POLICIES:
                p4 = data["variants"]["mxfp4"]["regimes"][rid]["cache_tiers"][tid]["policies"][pol]
                p8 = data["variants"]["mxfp8"]["regimes"][rid]["cache_tiers"][tid]["policies"][pol]
                for k in ks:
                    t4 = p4["b8_acceptance_curve"]["by_k"][k]["tok_per_sec_async"]
                    t8 = p8["b8_acceptance_curve"]["by_k"][k]["tok_per_sec_async"]
                    assert t4 > t8, f"Expected MXFP4 > MXFP8 at {rid}/{tid}/{pol}/k={k}: {t4} <= {t8}"


def test_live_nvme_microbenchmark_and_zero_leftovers() -> None:
    # Enforce hard 132 MB peak ceiling guard
    try:
        sim.run_local_nvme_microbenchmark(scratch_mib=140)
        raise AssertionError("Expected ValueError for scratch_mib=140 (>132 MB)")
    except ValueError:
        pass

    with tempfile.TemporaryDirectory(prefix="dspark_nvme_test_") as td:
        td_path = Path(td)
        # 72 MiB = 75.5 MB <= 132 MB peak; covers full 34 MiB MXFP4 and 66 MiB MXFP8 reads
        cal = sim.run_local_nvme_microbenchmark(scratch_mib=72, temp_dir=td_path)
        assert cal.cleaned_up is True
        assert cal.scratch_file_bytes <= sim.NVME_BENCH_MAX_PEAK_BYTES
        assert list(td_path.iterdir()) == [], f"Leftover scratch files found: {list(td_path.iterdir())}"

        # All measured bandwidths must be positive finite numbers
        for field in (
            cal.mxfp4_seq_34mib_gbps,
            cal.mxfp4_ovl_34mib_qd4_gbps,
            cal.mxfp4_ovl_34mib_qd8_gbps,
            cal.mxfp4_ovl_4slice_1x_gbps,
            cal.mxfp4_ovl_4slice_4x_gbps,
            cal.mxfp8_seq_66mib_gbps,
            cal.mxfp8_ovl_66mib_qd4_gbps,
            cal.mxfp8_ovl_66mib_qd8_gbps,
            cal.mxfp8_ovl_4slice_1x_gbps,
            cal.mxfp8_ovl_4slice_4x_gbps,
        ):
            assert math.isfinite(field) and field > 0.1, f"Invalid measured NVMe BW: {field}"

        assert cal.effective_bw_gbps["mxfp4"]["async_overlapped_gbps"] >= cal.effective_bw_gbps["mxfp4"]["sync_seq_gbps"]
        assert cal.effective_bw_gbps["mxfp8"]["async_overlapped_gbps"] >= cal.effective_bw_gbps["mxfp8"]["sync_seq_gbps"]


def test_cli_roundtrip_and_committed_artifacts() -> None:
    # 1. CLI clean generation round-trip into isolated temp dir
    with tempfile.TemporaryDirectory(prefix="dspark_cli_test_") as td:
        out_json = Path(td) / "bench.json"
        out_md = Path(td) / "report.md"
        rc = sim.main(
            [
                "--out-json", str(out_json),
                "--out-md", str(out_md),
                "--tokens", "96",
                "--warmup", "48",
                "--skip-nvme-bench",
            ]
        )
        assert rc == 0
        assert out_json.is_file() and out_md.is_file()
        parsed = json.loads(out_json.read_text(encoding="utf-8"))
        _assert_full_result_invariants(parsed)
        md_text = out_md.read_text(encoding="utf-8")
        for token in ("MXFP4", "MXFP8", "31.9 GiB", "54.7 GiB", "96.0 GiB", "192.0 GiB", "Belady", "LFU", "LRU"):
            assert token in md_text, f"Missing expected section/token {token!r} in generated report"

    # 2. Validate committed DSPARK-NVME-BENCHMARK.json and DSPARK-NVME-REPORT.md
    bench_path = THIS_DIR / "DSPARK-NVME-BENCHMARK.json"
    report_path = THIS_DIR / "DSPARK-NVME-REPORT.md"
    assert bench_path.is_file(), "Missing DSPARK-NVME-BENCHMARK.json"
    assert report_path.is_file(), "Missing DSPARK-NVME-REPORT.md"

    committed = json.loads(bench_path.read_text(encoding="utf-8"))
    assert committed["nvme_calibration"]["cleaned_up"] is True
    assert committed["nvme_calibration"]["scratch_file_bytes"] <= sim.NVME_BENCH_MAX_PEAK_BYTES
    assert committed["nvme_calibration"]["io_backend"] != "synthetic_override"
    _assert_full_result_invariants(committed)

    report_text = report_path.read_text(encoding="utf-8")
    assert len(report_text) > 2000
    for token in ("FILE_FLAG_OVERLAPPED", "31.9 GiB", "54.7 GiB", "96.0 GiB", "192.0 GiB", "k=8"):
        assert token in report_text


def test_hygiene_zero_user_paths_secrets_and_temp_files() -> None:
    forbidden_patterns = [
        re.compile(r"[A-Za-z]:\\" + "Us" + r"ers\\", re.IGNORECASE),
        re.compile("/" + "Us" + "ers/" + "Us" + "er", re.IGNORECASE),
        re.compile("h" + "f_" + r"[A-Za-z0-9]{20,}"),
        re.compile("s" + "k-" + r"[A-Za-z0-9]{20,}"),
        re.compile("g" + "hp_" + r"[A-Za-z0-9]{20,}"),
        re.compile("AK" + "IA" + r"[0-9A-Z]{16}"),
    ]
    checked = 0
    for p in THIS_DIR.iterdir():
        if p.name == "__pycache__":
            raise AssertionError("Unexpected __pycache__ directory present (use python -B)")
        assert not p.name.startswith("dspark_nvme_cal_"), f"Leftover temp file found: {p.name}"
        if p.is_file() and p.suffix.lower() in (".py", ".json", ".md", ".txt"):
            text = p.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                m = pat.search(text)
                if m:
                    raise AssertionError(f"Hygiene violation in {p.name}: matched {m.group(0)!r}")
            checked += 1
    assert checked >= 4, f"Expected >=4 artifact/source files checked, got {checked}"


def main() -> int:
    tests = [
        ("exact_architecture_constants", test_exact_architecture_constants),
        ("analytical_uniform_union_and_trace_invariants", test_analytical_uniform_union_and_trace_invariants),
        ("live_nvme_microbenchmark_and_zero_leftovers", test_live_nvme_microbenchmark_and_zero_leftovers),
        ("cli_roundtrip_and_committed_artifacts", test_cli_roundtrip_and_committed_artifacts),
        ("hygiene_zero_user_paths_secrets_and_temp_files", test_hygiene_zero_user_paths_secrets_and_temp_files),
    ]
    for name, fn in tests:
        fn()
        print(f"[PASS] {name}")
    print(f"ALL_DSPARK_NVME_PREFETCH_TESTS_PASSED: {len(tests)}/{len(tests)} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
