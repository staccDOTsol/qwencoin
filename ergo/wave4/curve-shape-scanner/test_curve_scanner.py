#!/usr/bin/env python3
"""Comprehensive verification suite for `curve_shape_scanner.py`.

Covers:
  1. Synthetic near-duplicate template cluster recovery (>= 99% precision & recall across seeds)
  2. Clean separation of distinct organic launches (zero false merges)
  3. Fingerprint L2-norm, scale/affine invariance, order invariance, and edge cases
  4. Exact Gini & Herfindahl-Hirschman Index (HHI) analytical and pairwise verification
  5. Exact Block-0 / creation-slot early-buy ratio and Wilson 95% confidence interval math
  6. Mandatory `methodological_limits` & non-attribution disclaimer enforcement
  7. Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>` mid-thought tool adapter (`scan_launch_clusters`)
  8. CLI execution, dependency discipline (stdlib + numpy), zero-pycache, and OPSEC hygiene
"""
from __future__ import annotations

import ast
import json
import math
import os
from pathlib import Path
import re
from statistics import NormalDist
import subprocess
import sys
import tempfile
import unittest

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import curve_shape_scanner as css  # noqa: E402


class TestCurveFingerprintAndInvariance(unittest.TestCase):
    def _sample_record(self, launch_id: str = "sample_001") -> css.LaunchCurveRecord:
        u = np.linspace(0.0, 1.0, 40)
        ts = 1000.0 + 600.0 * np.power(u, 0.7)
        ps = 0.05 * np.exp(0.9 * np.sin(2.5 * math.pi * u) + 0.6 * u)
        vs = 100.0 * (0.2 + np.exp(-((u - 0.3) / 0.1) ** 2) + 0.7 * np.exp(-((u - 0.8) / 0.12) ** 2))
        return css.LaunchCurveRecord(
            launch_id=launch_id,
            timestamps=tuple(float(x) for x in ts),
            prices=tuple(float(x) for x in ps),
            volumes=tuple(float(x) for x in vs),
            creation_slot=500,
        )

    def test_unit_l2_norm_and_vector_dimension(self) -> None:
        rec = self._sample_record()
        for bins in (8, 16, 32, 64):
            fp = css.compute_curve_fingerprint(rec, num_bins=bins)
            self.assertEqual(fp.vector_dim, 6 * bins - 3)
            self.assertEqual(len(fp.vector), 6 * bins - 3)
            self.assertFalse(fp.is_degenerate_flat)
            self.assertAlmostEqual(fp.l2_norm, 1.0, places=12)
            self.assertAlmostEqual(float(np.linalg.norm(fp.as_numpy())), 1.0, places=12)

    def test_scale_and_affine_time_invariance(self) -> None:
        base = self._sample_record("base")
        # Exact price/volume scaling + moderate affine time shift -> float64 machine precision
        scaled_exact = css.LaunchCurveRecord(
            launch_id="scaled_exact",
            timestamps=tuple(7.5 * t + 5000.0 for t in base.timestamps),
            prices=tuple(12345.67 * p for p in base.prices),
            volumes=tuple(0.00042 * v for v in base.volumes),
            creation_slot=999_999,
        )
        fp_a = css.compute_curve_fingerprint(base)
        fp_b = css.compute_curve_fingerprint(scaled_exact)
        self.assertAlmostEqual(css.cosine_similarity(fp_a.vector, fp_b.vector), 1.0, places=12)
        np.testing.assert_allclose(fp_a.as_numpy(), fp_b.as_numpy(), atol=1e-12, rtol=1e-12)

        # Large Unix-epoch timestamp offset (~1.7e9 s): cosine stays 1.0 to 12 places,
        # elementwise within IEEE-754 subtraction tolerance (~1e-9)
        scaled_epoch = css.LaunchCurveRecord(
            launch_id="scaled_epoch",
            timestamps=tuple(7.5 * t + 1_700_000_000.0 for t in base.timestamps),
            prices=tuple(12345.67 * p for p in base.prices),
            volumes=tuple(0.00042 * v for v in base.volumes),
            creation_slot=999_999,
        )
        fp_c = css.compute_curve_fingerprint(scaled_epoch)
        self.assertAlmostEqual(css.cosine_similarity(fp_a.vector, fp_c.vector), 1.0, places=12)
        np.testing.assert_allclose(fp_a.as_numpy(), fp_c.as_numpy(), atol=1e-9, rtol=1e-9)

    def test_coincident_timestamps_and_degenerate_flat_curve(self) -> None:
        # Coincident timestamps should collapse deterministically without NaN/Inf
        rec_tie = css.LaunchCurveRecord(
            launch_id="ties",
            timestamps=(10.0, 10.0, 20.0, 20.0, 30.0),
            prices=(1.0, 1.2, 1.5, 1.7, 2.0),
            volumes=(10.0, 20.0, 5.0, 15.0, 30.0),
        )
        fp_tie = css.compute_curve_fingerprint(rec_tie)
        self.assertTrue(np.all(np.isfinite(fp_tie.as_numpy())))
        self.assertAlmostEqual(fp_tie.l2_norm, 1.0, places=12)

        # Completely constant price, uniform volume, uniform timestamps -> degenerate flat
        rec_flat = css.LaunchCurveRecord(
            launch_id="flat",
            timestamps=(0.0, 1.0, 2.0, 3.0, 4.0),
            prices=(1.0, 1.0, 1.0, 1.0, 1.0),
            volumes=(10.0, 10.0, 10.0, 10.0, 10.0),
        )
        fp_flat = css.compute_curve_fingerprint(rec_flat)
        self.assertTrue(fp_flat.is_degenerate_flat)
        self.assertEqual(fp_flat.l2_norm, 0.0)
        self.assertEqual(css.cosine_similarity(fp_flat.vector, fp_tie.vector), 0.0)

    def test_order_invariance_of_scan_report(self) -> None:
        recs, _ = css.generate_synthetic_launchpad_benchmark(
            seed=77, replicas_per_template=4, organic_count=10
        )
        rng = np.random.default_rng(123)
        perm = rng.permutation(len(recs)).tolist()
        shuffled = [recs[i] for i in perm]

        rep_a = css.scan_launch_clusters(recs).to_dict(include_vectors=True)
        rep_b = css.scan_launch_clusters(shuffled).to_dict(include_vectors=True)
        self.assertEqual(
            json.dumps(rep_a, sort_keys=True),
            json.dumps(rep_b, sort_keys=True),
        )

    def test_invalid_curve_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("too_short", (0.0,), (1.0,), (10.0,))
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("mismatch", (0.0, 1.0), (1.0,), (10.0, 20.0))
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("unsorted", (2.0, 1.0), (1.0, 2.0), (10.0, 20.0))
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("zero_price", (0.0, 1.0), (0.0, 2.0), (10.0, 20.0))
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("neg_vol", (0.0, 1.0), (1.0, 2.0), (10.0, -1.0))
        with self.assertRaises(ValueError):
            css.LaunchCurveRecord("nan_price", (0.0, 1.0), (float("nan"), 2.0), (10.0, 20.0))
        rec = self._sample_record("dup")
        with self.assertRaises(ValueError):
            css.scan_launch_clusters([rec, rec])


class TestClusterRecoveryAndOrganicSeparation(unittest.TestCase):
    def test_synthetic_template_cluster_recovery_multi_seed_ge_99pct(self) -> None:
        """Template cluster recovery must achieve >= 99% precision & recall across seeds."""
        seeds = (20260401, 42, 1337, 99999, 777777)
        for seed in seeds:
            recs, truth = css.generate_synthetic_launchpad_benchmark(
                seed=seed,
                replicas_per_template=8,
                organic_count=24,
            )
            report = css.scan_launch_clusters(recs, similarity_threshold=0.95)
            ev = css.evaluate_cluster_recovery(report, truth)

            self.assertGreaterEqual(
                ev["pairwise"]["precision"],
                0.99,
                msg=f"seed={seed} pairwise precision below 99%: {ev}",
            )
            self.assertGreaterEqual(
                ev["pairwise"]["recall"],
                0.99,
                msg=f"seed={seed} pairwise recall below 99%: {ev}",
            )
            self.assertGreaterEqual(
                ev["membership"]["precision"],
                0.99,
                msg=f"seed={seed} membership precision below 99%: {ev}",
            )
            self.assertGreaterEqual(
                ev["membership"]["recall"],
                0.99,
                msg=f"seed={seed} membership recall below 99%: {ev}",
            )
            self.assertEqual(len(report.clusters), 4)
            self.assertEqual(len(report.singleton_ids), 24)
            for cl in report.clusters:
                self.assertEqual(cl.size, 8)
                self.assertGreaterEqual(cl.min_pairwise_cosine, 0.95)
                self.assertGreaterEqual(cl.centroid_cohesion, 0.97)

    def test_large_scale_synthetic_recovery_ge_99pct(self) -> None:
        recs, truth = css.generate_synthetic_launchpad_benchmark(
            seed=20260505,
            replicas_per_template=12,
            organic_count=40,
        )
        report = css.scan_launch_clusters(recs, similarity_threshold=0.95)
        ev = css.evaluate_cluster_recovery(report, truth)
        self.assertGreaterEqual(ev["pairwise"]["precision"], 0.99)
        self.assertGreaterEqual(ev["pairwise"]["recall"], 0.99)
        self.assertGreaterEqual(ev["membership"]["precision"], 0.99)
        self.assertGreaterEqual(ev["membership"]["recall"], 0.99)
        self.assertEqual(report.total_launches, 88)
        self.assertEqual(report.total_pair_count, 88 * 87 // 2)

    def test_distinct_organic_launches_separated_cleanly(self) -> None:
        """Pure organic population should produce zero spurious near-duplicate clusters."""
        recs, _ = css.generate_synthetic_launchpad_benchmark(
            seed=8080,
            replicas_per_template=0,
            organic_count=30,
        )
        report = css.scan_launch_clusters(recs, similarity_threshold=0.95)
        self.assertEqual(len(report.clusters), 0)
        self.assertEqual(report.clustered_launch_count, 0)
        self.assertEqual(len(report.singleton_ids), 30)
        self.assertEqual(report.near_duplicate_pair_count, 0)

        # Verify distinct handcrafted archetypes also stay well separated
        u = np.linspace(0.0, 1.0, 48)
        shapes = [
            css.LaunchCurveRecord(
                "arch_up_ramp",
                tuple(u),
                tuple(np.exp(1.5 * u)),
                tuple(1.0 + 3.0 * u),
            ),
            css.LaunchCurveRecord(
                "arch_down_fade",
                tuple(u),
                tuple(np.exp(-1.5 * u)),
                tuple(4.0 - 3.0 * u),
            ),
            css.LaunchCurveRecord(
                "arch_mid_spike",
                tuple(u),
                tuple(np.exp(1.8 * np.exp(-((u - 0.5) / 0.08) ** 2))),
                tuple(0.2 + 5.0 * np.exp(-((u - 0.5) / 0.06) ** 2)),
            ),
            css.LaunchCurveRecord(
                "arch_two_peaks",
                tuple(u),
                tuple(np.exp(1.2 * np.sin(3.0 * math.pi * u) ** 2)),
                tuple(0.5 + 3.0 * np.sin(3.0 * math.pi * u) ** 2),
            ),
        ]
        rep_shapes = css.scan_launch_clusters(shapes, similarity_threshold=0.95)
        self.assertEqual(len(rep_shapes.clusters), 0)
        sim_mat = css.compute_cosine_similarity_matrix([a.fingerprint for a in rep_shapes.launches])
        off_diag = [float(sim_mat[i, j]) for i in range(4) for j in range(i + 1, 4)]
        self.assertLess(max(off_diag), 0.75)


class TestExactGiniHHIAndWilsonMath(unittest.TestCase):
    def test_gini_exact_analytical_cases(self) -> None:
        self.assertEqual(css.compute_gini([]), 0.0)
        self.assertEqual(css.compute_gini([0.0, 0.0, 0.0]), 0.0)
        self.assertEqual(css.compute_gini([42.0]), 0.0)
        self.assertAlmostEqual(css.compute_gini([25.0, 25.0, 25.0, 25.0]), 0.0, places=12)
        self.assertAlmostEqual(css.compute_gini([100.0, 0.0, 0.0, 0.0]), 0.75, places=12)
        self.assertAlmostEqual(css.compute_gini([10.0, 20.0, 30.0, 40.0]), 0.25, places=12)
        self.assertAlmostEqual(css.compute_gini([1.0, 1.0, 1.0, 97.0]), 0.72, places=12)

        # Scale & permutation invariance
        base = [5.0, 15.0, 80.0, 200.0, 700.0]
        scaled = [x * 1e6 for x in reversed(base)]
        self.assertAlmostEqual(css.compute_gini(base), css.compute_gini(scaled), places=12)

    def test_gini_matches_direct_pairwise_definition(self) -> None:
        rng = np.random.default_rng(314159)
        for _ in range(25):
            n = int(rng.integers(2, 40))
            x = rng.exponential(scale=10.0, size=n)
            # Introduce occasional zeros
            x[rng.random(n) < 0.15] = 0.0
            if float(np.sum(x)) == 0.0:
                x[0] = 1.0
            pairwise = float(np.sum(np.abs(x[:, None] - x[None, :]))) / (2.0 * n * float(np.sum(x)))
            self.assertAlmostEqual(css.compute_gini(x), pairwise, places=12)

    def test_hhi_and_holder_concentration_exact(self) -> None:
        # Equal 4 holders
        eq = css.compute_holder_concentration([25.0, 25.0, 25.0, 25.0])
        self.assertEqual(eq.holder_count, 4)
        self.assertEqual(eq.positive_holder_count, 4)
        self.assertAlmostEqual(eq.gini, 0.0, places=12)
        self.assertAlmostEqual(eq.hhi, 0.25, places=12)
        self.assertAlmostEqual(eq.hhi_10k, 2500.0, places=12)
        self.assertAlmostEqual(eq.normalized_hhi, 0.0, places=12)
        self.assertAlmostEqual(eq.effective_holders, 4.0, places=12)
        self.assertAlmostEqual(eq.top1_share, 0.25, places=12)
        self.assertEqual(eq.min_holders_for_50pct, 2)

        # Arithmetic [10, 20, 30, 40]
        arith = css.compute_holder_concentration([10.0, 20.0, 30.0, 40.0])
        self.assertAlmostEqual(arith.gini, 0.25, places=12)
        self.assertAlmostEqual(arith.hhi, 0.30, places=12)
        self.assertAlmostEqual(arith.hhi_10k, 3000.0, places=12)
        self.assertAlmostEqual(arith.normalized_hhi, 1.0 / 15.0, places=12)
        self.assertAlmostEqual(arith.effective_holders, 10.0 / 3.0, places=12)
        self.assertAlmostEqual(arith.top1_share, 0.40, places=12)
        self.assertEqual(arith.min_holders_for_50pct, 2)

        # Monopoly with zeros [100, 0, 0, 0]
        mono = css.compute_holder_concentration([100.0, 0.0, 0.0, 0.0])
        self.assertEqual(mono.positive_holder_count, 1)
        self.assertAlmostEqual(mono.gini, 0.75, places=12)
        self.assertAlmostEqual(mono.hhi, 1.0, places=12)
        self.assertAlmostEqual(mono.hhi_10k, 10000.0, places=12)
        self.assertAlmostEqual(mono.normalized_hhi, 1.0, places=12)
        self.assertAlmostEqual(mono.effective_holders, 1.0, places=12)
        self.assertEqual(mono.min_holders_for_50pct, 1)

        # Empty and negative validation
        empty = css.compute_holder_concentration([])
        self.assertEqual(empty.gini, 0.0)
        self.assertEqual(empty.hhi, 0.0)
        with self.assertRaises(ValueError):
            css.compute_gini([10.0, -1.0])
        with self.assertRaises(ValueError):
            css.compute_hhi([10.0, -0.5])

    def test_wilson_95_ci_exact_identities(self) -> None:
        z95 = NormalDist().inv_cdf(0.975)
        self.assertAlmostEqual(z95, 1.959963984540054, places=12)

        # k=0, n=100 -> exact analytic upper = z^2 / (n + z^2)
        w0 = css.wilson_confidence_interval(0, 100, confidence=0.95)
        self.assertEqual(w0.lower, 0.0)
        self.assertAlmostEqual(w0.upper, (z95 * z95) / (100.0 + z95 * z95), places=12)
        self.assertEqual(w0.point_estimate, 0.0)

        # k=100, n=100 -> exact analytic lower = n / (n + z^2)
        w1 = css.wilson_confidence_interval(100, 100, confidence=0.95)
        self.assertAlmostEqual(w1.lower, 100.0 / (100.0 + z95 * z95), places=12)
        self.assertEqual(w1.upper, 1.0)
        self.assertEqual(w1.point_estimate, 1.0)

        # k=50, n=100 -> symmetric around 0.5
        w_half = css.wilson_confidence_interval(50, 100, confidence=0.95)
        self.assertAlmostEqual(w_half.point_estimate, 0.5, places=12)
        self.assertAlmostEqual(w_half.lower + w_half.upper, 1.0, places=12)
        expected_hw = (z95 / (1.0 + z95 * z95 / 100.0)) * math.sqrt(0.25 / 100.0 + z95 * z95 / 40000.0)
        self.assertAlmostEqual(w_half.upper - 0.5, expected_hw, places=12)

        # Zero trials edge case
        w_empty = css.wilson_confidence_interval(0, 0, confidence=0.95)
        self.assertEqual((w_empty.point_estimate, w_empty.lower, w_empty.upper), (0.0, 0.0, 1.0))

        # Exact complement symmetry & monotonicity for n=25
        n = 25
        prev_lo = -1.0
        prev_hi = -1.0
        for k in range(n + 1):
            a = css.wilson_confidence_interval(k, n, confidence=0.95)
            b = css.wilson_confidence_interval(n - k, n, confidence=0.95)
            self.assertAlmostEqual(a.lower, 1.0 - b.upper, places=12)
            self.assertAlmostEqual(a.upper, 1.0 - b.lower, places=12)
            self.assertLessEqual(a.lower, a.point_estimate + 1e-15)
            self.assertLessEqual(a.point_estimate, a.upper + 1e-15)
            self.assertGreaterEqual(a.lower, prev_lo)
            self.assertGreaterEqual(a.upper, prev_hi)
            prev_lo, prev_hi = a.lower, a.upper

        # Exact binomial coverage check at p=0.3, n=40
        p_true = 0.30
        n_cov = 40
        coverage = 0.0
        for k in range(n_cov + 1):
            ci = css.wilson_confidence_interval(k, n_cov, confidence=0.95)
            if ci.lower <= p_true <= ci.upper:
                coverage += math.comb(n_cov, k) * (p_true ** k) * ((1.0 - p_true) ** (n_cov - k))
        self.assertGreaterEqual(coverage, 0.93)
        self.assertLessEqual(coverage, 0.98)

        # Invalid arguments
        with self.assertRaises(ValueError):
            css.wilson_confidence_interval(5, 4)
        with self.assertRaises(ValueError):
            css.wilson_confidence_interval(-1, 10)
        with self.assertRaises(ValueError):
            css.wilson_confidence_interval(1, 10, confidence=1.0)

    def test_block0_early_buy_ratio_trades_and_summary_parity(self) -> None:
        trades = (
            css.TradeEvent(slot=100, side="buy", volume=50.0),
            css.TradeEvent(slot=100, side="buy", volume=30.0),
            css.TradeEvent(slot=100, side="sell", volume=999.0),  # sells excluded from buy ratio
            css.TradeEvent(slot=101, side="buy", volume=20.0),
            css.TradeEvent(slot=105, side="buy", volume=100.0),
        )
        rec_trades = css.LaunchCurveRecord(
            launch_id="b0_trades",
            timestamps=(0.0, 1.0, 2.0),
            prices=(1.0, 1.2, 1.3),
            volumes=(80.0, 20.0, 100.0),
            creation_slot=100,
            trades=trades,
        )
        m0 = css.compute_block0_early_buy_metrics(rec_trades, early_slot_window=0)
        self.assertEqual(m0.data_source, "trades")
        self.assertEqual((m0.block0_buy_count, m0.total_buy_count), (2, 4))
        self.assertAlmostEqual(m0.block0_buy_count_ratio, 0.5, places=12)
        self.assertAlmostEqual(m0.block0_buy_volume, 80.0, places=12)
        self.assertAlmostEqual(m0.total_buy_volume, 200.0, places=12)
        self.assertAlmostEqual(m0.block0_buy_volume_ratio, 0.4, places=12)
        expected_ci = css.wilson_confidence_interval(2, 4, confidence=0.95)
        self.assertEqual(m0.block0_buy_count_wilson_95, expected_ci)

        # Expanded slot window = 1 includes slot 101 -> 3/4 count, 100/200 volume
        m1 = css.compute_block0_early_buy_metrics(rec_trades, early_slot_window=1)
        self.assertEqual((m1.block0_buy_count, m1.total_buy_count), (3, 4))
        self.assertAlmostEqual(m1.block0_buy_volume_ratio, 0.5, places=12)

        # Summary fields parity
        rec_summary = css.LaunchCurveRecord(
            launch_id="b0_summary",
            timestamps=(0.0, 1.0, 2.0),
            prices=(1.0, 1.2, 1.3),
            volumes=(80.0, 20.0, 100.0),
            creation_slot=100,
            block0_buy_count=2,
            total_buy_count=4,
            block0_buy_volume=80.0,
            total_buy_volume=200.0,
        )
        ms = css.compute_block0_early_buy_metrics(rec_summary, early_slot_window=0)
        self.assertEqual(ms.data_source, "summary_fields")
        self.assertAlmostEqual(ms.block0_buy_count_ratio, m0.block0_buy_count_ratio, places=12)
        self.assertAlmostEqual(ms.block0_buy_volume_ratio, m0.block0_buy_volume_ratio, places=12)
        self.assertEqual(ms.block0_buy_count_wilson_95, m0.block0_buy_count_wilson_95)

        # Trade before creation_slot must fail
        bad = css.LaunchCurveRecord(
            launch_id="b0_bad",
            timestamps=(0.0, 1.0),
            prices=(1.0, 1.1),
            volumes=(10.0, 10.0),
            creation_slot=100,
            trades=(css.TradeEvent(slot=99, side="buy", volume=10.0),),
        )
        with self.assertRaises(ValueError):
            css.compute_block0_early_buy_metrics(bad)


class TestMethodologicalLimitsAndNonAttribution(unittest.TestCase):
    def _assert_limits_valid(self, limits: dict) -> None:
        self.assertIsInstance(limits, dict)
        self.assertEqual(limits.get("scope"), "descriptive_public_ledger_statistics_only")
        stmt = str(limits.get("non_attribution_statement", "")).lower()
        self.assertIn("public network addresses do not identify operators without kyc", stmt)
        self.assertGreaterEqual(len(limits.get("what_metrics_measure", [])), 3)
        do_not_prove = limits.get("what_metrics_do_not_prove", [])
        self.assertGreaterEqual(len(do_not_prove), 3)
        self.assertTrue(
            any("public network addresses do not identify operators without kyc" in s.lower() for s in do_not_prove)
        )
        self.assertGreaterEqual(len(limits.get("statistical_caveats", [])), 2)

    def test_scan_report_always_emits_methodological_limits(self) -> None:
        # Empty scan still emits methodological_limits
        empty_rep = css.scan_launch_clusters([]).to_dict()
        self.assertIn("methodological_limits", empty_rep)
        self._assert_limits_valid(empty_rep["methodological_limits"])

        # Populated scan emits methodological_limits
        recs, _ = css.generate_synthetic_launchpad_benchmark(
            seed=101, replicas_per_template=3, organic_count=5
        )
        rep = css.scan_launch_clusters(recs).to_dict()
        self.assertIn("methodological_limits", rep)
        self._assert_limits_valid(rep["methodological_limits"])

    def test_adapter_always_emits_methodological_limits_even_on_errors(self) -> None:
        adapter = css.CurveScannerMidThoughtAdapter()
        err_unknown = adapter.execute_tool("nonexistent_tool", {})
        self.assertFalse(err_unknown["ok"])
        self._assert_limits_valid(err_unknown["methodological_limits"])

        err_missing = adapter.execute_tool("scan_launch_clusters", {})
        self.assertFalse(err_missing["ok"])
        self._assert_limits_valid(err_missing["methodological_limits"])


class TestMidThoughtToolAdaptersAndCLI(unittest.TestCase):
    def _mini_launches(self) -> list[dict]:
        u = np.linspace(0.0, 1.0, 24)
        p_dup = np.exp(1.2 * np.exp(-((u - 0.25) / 0.12) ** 2))
        v_dup = 0.2 + 2.0 * np.exp(-((u - 0.25) / 0.08) ** 2)
        p_org = np.exp(1.4 * np.power(u, 2.5) - 0.3 * np.sin(4.0 * math.pi * u))
        v_org = 0.2 + 2.5 * np.power(u, 3.0)
        return [
            {
                "launch_id": "L_dup_A",
                "creation_slot": 1000,
                "timestamps": [float(x * 300.0) for x in u],
                "prices": [float(x * 0.01) for x in p_dup],
                "volumes": [float(x * 500.0) for x in v_dup],
                "holder_balances": [500.0, 300.0, 150.0, 50.0],
                "trades": [
                    {"slot": 1000, "side": "buy", "volume": 120.0},
                    {"slot": 1000, "side": "buy", "volume": 80.0},
                    {"slot": 1004, "side": "buy", "volume": 100.0},
                ],
            },
            {
                "launch_id": "L_dup_B",
                "creation_slot": 2000,
                "timestamps": [float(10_000.0 + x * 900.0) for x in u],
                "prices": [float(x * 2.5) for x in p_dup],
                "volumes": [float(x * 12_000.0) for x in v_dup],
                "holder_balances": [520.0, 280.0, 150.0, 50.0],
                "trades": [
                    {"slot": 2000, "side": "buy", "volume": 140.0},
                    {"slot": 2003, "side": "buy", "volume": 60.0},
                ],
            },
            {
                "launch_id": "L_org_C",
                "creation_slot": 3000,
                "timestamps": [float(x * 600.0) for x in u],
                "prices": [float(x * 0.5) for x in p_org],
                "volumes": [float(x * 800.0) for x in v_org],
                "holder_balances": [100.0, 100.0, 100.0, 100.0, 100.0],
                "trades": [
                    {"slot": 3005, "side": "buy", "volume": 90.0},
                    {"slot": 3010, "side": "buy", "volume": 110.0},
                ],
            },
        ]

    def test_ergo_inline_and_multiturn_mid_thought(self) -> None:
        mini = self._mini_launches()
        adapter = css.CurveScannerMidThoughtAdapter(datasets={"mini_batch": mini})

        # 1. Ergo inline (<ctrl3>..<ctrl4> -> <ctrl5>..<ctrl6>) with inline launches payload
        inline_hops = [
            (
                "Need descriptive curve-shape clusters first."
                "<ctrl3>"
                + json.dumps(
                    {
                        "name": "scan_launch_clusters",
                        "arguments": {"launches": mini, "similarity_threshold": 0.95},
                    }
                )
                + "<ctrl4>"
            ),
            (
                "Verified 1 near-duplicate cluster (L_dup_A, L_dup_B) and 1 singleton (L_org_C).<ctrl2>"
                "Detected 1 near-duplicate cluster of size 2; per methodological_limits, public addresses do not identify operators without KYC.<ctrl100>"
            ),
        ]
        idx = {"i": 0}

        def gen_inline(stream: str) -> str:
            if idx["i"] == 1:
                self.assertIn("<ctrl5>", stream)
                self.assertIn("<ctrl6>", stream)
                self.assertIn("methodological_limits", stream)
                self.assertIn("L_dup_A", stream)
            out = inline_hops[idx["i"]]
            idx["i"] += 1
            return out

        tr = adapter.run_ergo_inline("Analyze mini launches", gen_inline)
        self.assertEqual(tr.dialect, "ergo_inline")
        self.assertEqual(tr.total_calls, 1)
        self.assertEqual(tr.succeeded_calls, 1)
        self.assertEqual(tr.failed_calls, 0)
        resp = tr.hops[0].calls[0]["response"]
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["result"]["cluster_count"], 1)
        self.assertEqual(resp["result"]["clusters"][0]["member_ids"], ["L_dup_A", "L_dup_B"])
        self.assertEqual(resp["result"]["singleton_ids"], ["L_org_C"])

        # 2. Ergo multi-turn (CodeExecutor) using registered dataset_id
        mt_turns = [
            (
                "Checking registered dataset.<ctrl2><ctrl3>"
                '{"name":"scan_launch_clusters","arguments":{"dataset_id":"mini_batch","similarity_threshold":0.95}}'
                "<ctrl4><ctrl100>"
            ),
            "Done.<ctrl2>1 cluster detected.<ctrl100>",
        ]
        mt_idx = {"i": 0}

        def gen_mt(stream: str) -> str:
            if mt_idx["i"] == 1:
                self.assertIn("CodeExecutor<ctrl0>", stream)
                self.assertIn("cluster_001", stream)
            out = mt_turns[mt_idx["i"]]
            mt_idx["i"] += 1
            return out

        tr_mt = adapter.run_ergo_multiturn("Scan mini_batch", gen_mt)
        self.assertEqual(tr_mt.dialect, "ergo_multiturn")
        self.assertEqual(tr_mt.succeeded_calls, 1)
        self.assertEqual(tr_mt.final_answer, "1 cluster detected.")

    def test_qwen_json_and_xml_mid_thought(self) -> None:
        mini = self._mini_launches()
        adapter = css.CurveScannerMidThoughtAdapter(datasets={"mini_batch": mini})

        # 2-hop Qwen trace: hop 0 uses JSON <tool_call>, hop 1 uses XML <tool_call>
        qwen_chunks = [
            (
                "Let me scan with threshold 0.95.\n"
                "<tool_call>\n"
                '{"name": "scan_launch_clusters", "arguments": {"dataset_id": "mini_batch", "similarity_threshold": 0.95}}\n'
                "</tool_call>"
            ),
            (
                "Let me double-check sensitivity at threshold 0.99 using XML form.\n"
                "<tool_call>\n"
                "<function=scan_launch_clusters>\n"
                "<parameter=dataset_id>mini_batch</parameter>\n"
                "<parameter=similarity_threshold>0.99</parameter>\n"
                "</function>\n"
                "</tool_call>"
            ),
            (
                "Both thresholds isolate L_dup_A and L_dup_B cleanly.\n"
                "</think>\n"
                "Cluster count is 1 at both 0.95 and 0.99 thresholds."
            ),
        ]
        q_idx = {"i": 0}

        def gen_qwen(stream: str) -> str:
            if q_idx["i"] >= 1:
                self.assertIn("<tool_response>", stream)
                self.assertIn("methodological_limits", stream)
            out = qwen_chunks[q_idx["i"]]
            q_idx["i"] += 1
            return out

        tr = adapter.run_qwen_inkling("Run sensitivity scan", gen_qwen)
        self.assertEqual(tr.dialect, "qwen_inkling")
        self.assertEqual(tr.total_calls, 2)
        self.assertEqual(tr.succeeded_calls, 2)
        self.assertEqual(tr.failed_calls, 0)
        self.assertEqual(tr.hops[0].calls[0]["dialect"], "qwen_json")
        self.assertEqual(tr.hops[1].calls[0]["dialect"], "qwen_xml")
        self.assertIn("Cluster count is 1", tr.final_answer)

    def test_cli_demo_and_input_file(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        script = HERE / "curve_shape_scanner.py"

        proc = subprocess.run(
            [sys.executable, "-B", str(script), "--demo", "--seed", "20260401"],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["mode"], "synthetic_benchmark_demo")
        self.assertGreaterEqual(payload["recovery_evaluation"]["pairwise"]["precision"], 0.99)
        self.assertGreaterEqual(payload["recovery_evaluation"]["pairwise"]["recall"], 0.99)
        self.assertIn("methodological_limits", payload["report"])

        # CLI --input test using temporary JSON file
        with tempfile.TemporaryDirectory() as td:
            in_path = Path(td) / "mini.json"
            in_path.write_text(json.dumps({"launches": self._mini_launches()}), encoding="utf-8")
            proc_in = subprocess.run(
                [sys.executable, "-B", str(script), "--input", str(in_path), "--threshold", "0.95"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            rep_in = json.loads(proc_in.stdout)
            self.assertEqual(rep_in["cluster_count"], 1)
            self.assertIn("methodological_limits", rep_in)


class TestHygieneAndDependencyDiscipline(unittest.TestCase):
    def test_dependencies_are_stdlib_plus_numpy_only(self) -> None:
        src = (HERE / "curve_shape_scanner.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="curve_shape_scanner.py")
        stdlib = set(sys.stdlib_module_names)
        allowed = stdlib | {"numpy"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        disallowed = imported - allowed
        self.assertEqual(disallowed, set(), msg=f"Unexpected non-stdlib/numpy imports: {disallowed}")
        self.assertNotIn("hashlib", imported)

    def test_zero_pycache_secrets_and_local_paths(self) -> None:
        # 1. Zero __pycache__ or .pyc/.pyo inside pack directory
        clutter = [
            p for p in HERE.rglob("*")
            if (p.is_dir() and p.name == "__pycache__")
            or (p.is_file() and p.suffix.lower() in (".pyc", ".pyo"))
        ]
        self.assertEqual(clutter, [], msg=f"Bytecode clutter found: {clutter}")

        # 2. Zero hardcoded local paths or leaked secret tokens across all pack text files
        win_users_re = re.compile(r"[A-Za-z]:[\\/]+" + "Us" + "ers" + r"[\\/]", re.I)
        mac_users_re = re.compile(r"/" + "Us" + "ers" + r"/[A-Za-z0-9._-]+/")
        gemini_re = re.compile(r"\.gem" + "ini" + r"[\\/]anti" + "gravity", re.I)
        venv_re = re.compile("inkling-foundry-" + "private-qa", re.I)
        secret_patterns = [
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
        ]

        text_files = [
            p for p in sorted(HERE.rglob("*"))
            if p.is_file() and p.suffix.lower() in (".py", ".md", ".json", ".jsonl", ".txt")
        ]
        self.assertGreaterEqual(len(text_files), 2)
        for path in text_files:
            content = path.read_text(encoding="utf-8")
            for label, pat in (
                ("win_users", win_users_re),
                ("mac_users", mac_users_re),
                ("gemini_local", gemini_re),
                ("local_venv", venv_re),
            ):
                self.assertIsNone(
                    pat.search(content),
                    msg=f"Local path pattern {label!r} matched in {path.name}",
                )
            for pat in secret_patterns:
                self.assertIsNone(
                    pat.search(content),
                    msg=f"Secret-like token matched in {path.name}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
