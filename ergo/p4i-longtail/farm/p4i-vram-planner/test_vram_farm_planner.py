#!/usr/bin/env python3
"""Comprehensive unit and integration tests for `vram_farm_planner.py`.

Pure Python 3 standard library (`unittest`). Covers:
  - Built-in 9-model Radeon 8060S verified profiles & live read-only
    `LOCAL-EFFICACY-LEADERBOARD.json` reconciliation (plus custom synthetic JSON).
  - Exact integer MiB / rational KV-cache budgeting for pure GQA, looped SWA
    (Inkling-2-Mini 8 full + 40 SWA layers), hybrid DeltaNet + full attention
    (Qwen3.5-9B, Qwen3.6-35B), KV quantization (`fp16`, `fp8`, `q8_0`, `q4_0`),
    non-flash-attention penalty, and TP KV-head sharding limits.
  - Signature Radeon 8060S layouts: `Inkling-2-Mini-QWork-IQ4 x4`, `Qwen3-4B x8`,
    `Inkling-IQ4 x2 + Qwen3.5-9B x2`, `Inkling-Q8 x3`, and 3-model `q8_0 @ 8K`.
  - Fail-closed consensus quorum enforcement (`min_same_model_slots >= 2` and `3`).
  - Exact per-GPU bin-packing and disjoint TP placement across M4 Max 128GB,
    RTX 4090/5090, 8xB200 (1440 GiB), and 8xMI325X (2048 GiB).
  - Exact branch-and-bound mixed/homogeneous optimizer across all 5 objectives.
  - `pay4vwork_network.py`-compatible farm catalog JSON export (zero local paths).
  - CLI end-to-end tests and pure-stdlib / zero-hashlib / zero-leak hygiene checks.
"""

from __future__ import annotations

import ast
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import vram_farm_planner as vfp  # noqa: E402


class TestProfilesAndReceipts(unittest.TestCase):
    """Verify built-in 9-model receipts and read-only leaderboard loader."""

    def test_builtin_catalog_has_all_nine_measured_models(self) -> None:
        profiles, meta = vfp.load_model_profiles(auto_discover=False)
        self.assertFalse(meta["leaderboard_loaded"])
        self.assertEqual(len(profiles), 9)

        live_e2e = [m for m in profiles.values() if m.is_live_generative_e2e]
        draft = [m for m in profiles.values() if m.is_draft_model]
        nvme_partial = [m for m in profiles.values() if m.is_nvme_partial_receipt]
        self.assertEqual(len(live_e2e), 6)
        self.assertEqual(len(draft), 1)
        self.assertEqual(len(nvme_partial), 2)

    def test_baseline_budget_matches_measured_vram_exactly(self) -> None:
        """At measured baseline ctx/fp16/fa=on/np=1, exact MiB sum == measured receipt."""
        profiles, _ = vfp.load_model_profiles(auto_discover=False)
        for slug, model in profiles.items():
            if model.is_nvme_partial_receipt:
                partial_b = vfp.compute_instance_memory_budget(
                    model, allow_nvme_partial=True
                )
                self.assertEqual(
                    partial_b.total_mib,
                    model.measured_vram_mib,
                    msg=f"Partial receipt mismatch for {slug}",
                )
                full_b = vfp.compute_instance_memory_budget(
                    model, allow_nvme_partial=False
                )
                self.assertEqual(full_b.execution_mode, "full_vram")
                self.assertGreater(full_b.total_mib, 500_000)
            else:
                b = vfp.compute_instance_memory_budget(model)
                self.assertEqual(
                    b.total_mib,
                    model.measured_vram_mib,
                    msg=f"Baseline MiB mismatch for {slug}: {b.total_mib} != {model.measured_vram_mib}",
                )

    def test_live_leaderboard_reconciliation_if_present(self) -> None:
        """If repo leaderboard exists, all 9 receipts reconcile cleanly read-only."""
        lb_path = vfp.discover_leaderboard_path()
        if lb_path is None:
            self.skipTest("LOCAL-EFFICACY-LEADERBOARD.json not present in standalone tree")

        profiles, meta = vfp.load_model_profiles(leaderboard_path=lb_path)
        self.assertTrue(meta["leaderboard_loaded"])
        self.assertEqual(meta["receipts_reconciled"], 9)
        self.assertEqual(len(profiles), 9)
        self.assertAlmostEqual(
            vfp.mib_to_gib(profiles["inkling-iq4"].measured_vram_mib, 3), 17.992, places=2
        )
        self.assertAlmostEqual(profiles["inkling-iq4"].decode_tok_s_8060s, 13.90, places=2)
        self.assertAlmostEqual(
            vfp.mib_to_gib(profiles["qwen3-4b-instruct-2507-qwencoin"].measured_vram_mib, 3),
            9.834,
            places=2,
        )
        self.assertAlmostEqual(
            vfp.mib_to_gib(profiles["qwen35-9b-qwencoin"].measured_vram_mib, 3),
            15.717,
            places=2,
        )

    def test_synthetic_custom_leaderboard_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lb_file = Path(td) / "synthetic-leaderboard.json"
            payload = {
                "schema": "qwencoin-local-efficacy-leaderboard/1",
                "hardware": {
                    "gpu": "Test Unified GPU",
                    "vram_vulkan_wsl2_rocm_gib": 102.9,
                },
                "live_generative_e2e_models": [
                    {
                        "entry_type": "live_generative_e2e_uat",
                        "model_slug": "inkling-iq4",
                        "display_name": "Inkling-2-Mini-QWork-IQ4",
                        "vram_gib": 18.25,
                        "avg_decode_tok_s": 14.5,
                        "composite_efficacy_score": 92.0,
                        "notes": "Test run (-c 16384 -fa on)",
                    },
                    {
                        "entry_type": "live_generative_e2e_uat",
                        "model_slug": "custom-test-7b",
                        "display_name": "Custom Test 7B (BF16)",
                        "params_total_b": 7.0,
                        "params_active_b": 7.0,
                        "vram_gib": 15.0,
                        "avg_decode_tok_s": 16.0,
                        "composite_efficacy_score": 88.0,
                        "notes": "Synthetic custom entry (-c 16384)",
                    },
                ],
                "ergo_real_weight_hip_receipts": [],
            }
            lb_file.write_text(json.dumps(payload), encoding="utf-8")
            profiles, meta = vfp.load_model_profiles(leaderboard_path=lb_file)
            self.assertTrue(meta["leaderboard_loaded"])
            self.assertEqual(meta["receipts_reconciled"], 2)
            self.assertEqual(profiles["inkling-iq4"].measured_vram_mib, vfp.gib_to_mib(18.25))
            self.assertEqual(profiles["inkling-iq4"].decode_tok_s_8060s, 14.5)
            self.assertIn("custom-test-7b", profiles)
            b_custom = vfp.compute_instance_memory_budget(profiles["custom-test-7b"])
            self.assertEqual(b_custom.total_mib, vfp.gib_to_mib(15.0))

    def test_alias_resolution_and_missing_model_error(self) -> None:
        profiles, _ = vfp.load_model_profiles(auto_discover=False)
        self.assertEqual(vfp.resolve_model_slug("qwen3-4b", profiles), "qwen3-4b-instruct-2507-qwencoin")
        self.assertEqual(vfp.resolve_model_slug("Qwen3.5-9B", profiles), "qwen35-9b-qwencoin")
        self.assertEqual(vfp.resolve_model_slug("Inkling-2-Mini-QWork-IQ4", profiles), "inkling-iq4")
        with self.assertRaises(KeyError):
            vfp.resolve_model_slug("nonexistent-model-xyz", profiles)


class TestExactKvCacheBudgeting(unittest.TestCase):
    """Verify exact MiB KV cache geometry, SWA capping, quantization, and TP sharding."""

    def setUp(self) -> None:
        self.profiles, _ = vfp.load_model_profiles(auto_discover=False)

    def test_exact_measured_kv_sizes_from_llama_server_logs(self) -> None:
        # Inkling-2-Mini: 8 non-SWA full layers (512 MiB @ 16384) + 40 SWA layers (240 MiB @ 1536 cells)
        ink = self.profiles["inkling-iq4"]
        b_16k = vfp.compute_instance_memory_budget(ink, ctx_size=16_384, kv_dtype="fp16")
        self.assertEqual(b_16k.kv_full_mib, 512)
        self.assertEqual(b_16k.kv_swa_mib, 240)
        self.assertEqual(b_16k.kv_total_mib, 752)

        # Scaling Inkling from 16K to 128K scales ONLY non-SWA (512 -> 4096 MiB), SWA stays 240 MiB!
        b_128k = vfp.compute_instance_memory_budget(ink, ctx_size=131_072, kv_dtype="fp16")
        self.assertEqual(b_128k.kv_full_mib, 4096)
        self.assertEqual(b_128k.kv_swa_mib, 240)
        self.assertEqual(b_128k.total_mib - b_16k.total_mib, 4096 - 512)

        # Qwen3.5-9B hybrid DeltaNet: 8 full layers * 4 kv_heads * 256 dim = 32 KiB/tok -> 768 MiB @ 24576
        q35 = self.profiles["qwen35-9b-qwencoin"]
        b_q35 = vfp.compute_instance_memory_budget(q35, ctx_size=24_576, kv_dtype="fp16")
        self.assertEqual(b_q35.kv_full_mib, 768)
        self.assertEqual(b_q35.recurrent_state_mib, 50)
        self.assertEqual(b_q35.total_mib, 16_094)

        # Qwen3.6-35B-A3B hybrid DeltaNet: 10 full layers * 2 kv_heads * 256 dim = 20 KiB/tok -> 480 MiB @ 24576
        q36 = self.profiles["qwen36-35b-a3b"]
        b_q36 = vfp.compute_instance_memory_budget(q36, ctx_size=24_576, kv_dtype="fp16")
        self.assertEqual(b_q36.kv_full_mib, 480)

        # Qwen3-Coder-30B-A3B pure GQA: 48 layers * 4 kv_heads * 128 dim = 96 KiB/tok -> 2304 MiB @ 24576
        qc = self.profiles["qwen3-coder-30b-a3b"]
        b_qc = vfp.compute_instance_memory_budget(qc, ctx_size=24_576, kv_dtype="fp16")
        self.assertEqual(b_qc.kv_full_mib, 2304)

        # Qwen3-4B pure GQA: 36 layers * 8 kv_heads * 128 dim = 144 KiB/tok -> 2304 MiB @ 16384
        q4 = self.profiles["qwen3-4b-instruct-2507-qwencoin"]
        b_q4 = vfp.compute_instance_memory_budget(q4, ctx_size=16_384, kv_dtype="fp16")
        self.assertEqual(b_q4.kv_full_mib, 2304)

    def test_kv_quantization_ratios_monotonic_and_exact(self) -> None:
        q4 = self.profiles["qwen3-4b-instruct-2507-qwencoin"]
        b_fp16 = vfp.compute_instance_memory_budget(q4, ctx_size=16_384, kv_dtype="fp16")
        b_q8 = vfp.compute_instance_memory_budget(q4, ctx_size=16_384, kv_dtype="q8_0")
        b_fp8 = vfp.compute_instance_memory_budget(q4, ctx_size=16_384, kv_dtype="fp8")
        b_q4 = vfp.compute_instance_memory_budget(q4, ctx_size=16_384, kv_dtype="q4_0")

        self.assertEqual(b_fp16.kv_total_mib, 2304)
        self.assertEqual(b_q8.kv_total_mib, 1224)  # 2304 * 34 / 64 = 1224 exact
        self.assertEqual(b_fp8.kv_total_mib, 1152)  # 2304 / 2 = 1152 exact
        self.assertEqual(b_q4.kv_total_mib, 648)  # 2304 * 18 / 64 = 648 exact
        self.assertLess(b_q4.total_mib, b_fp8.total_mib)
        self.assertLess(b_fp8.total_mib, b_q8.total_mib)
        self.assertLess(b_q8.total_mib, b_fp16.total_mib)

    def test_parallel_slots_and_no_flash_attn_increase_memory(self) -> None:
        q35 = self.profiles["qwen35-9b-qwencoin"]
        b1 = vfp.compute_instance_memory_budget(q35, ctx_size=16_384, parallel_slots=1, flash_attn=True)
        b2 = vfp.compute_instance_memory_budget(q35, ctx_size=16_384, parallel_slots=2, flash_attn=True)
        b_nofa = vfp.compute_instance_memory_budget(q35, ctx_size=16_384, parallel_slots=1, flash_attn=False)

        self.assertEqual(b2.kv_total_mib, 2 * b1.kv_total_mib)
        self.assertEqual(b2.recurrent_state_mib, 2 * b1.recurrent_state_mib)
        self.assertGreater(b_nofa.compute_mib, b1.compute_mib)

    def test_tp_kv_head_sharding_respects_kv_heads_bound(self) -> None:
        # Qwen3.6-35B-A3B has only kv_heads=2. At tp=4, KV cannot shard beyond 2!
        q36 = self.profiles["qwen36-35b-a3b"]
        b_tp2 = vfp.compute_instance_memory_budget(q36, ctx_size=65_536, tp_size=2)
        b_tp4 = vfp.compute_instance_memory_budget(q36, ctx_size=65_536, tp_size=4)
        # Per-GPU KV stays identical between tp=2 and tp=4 (replicated across ranks > kv_heads)
        kv_per_gpu_tp2 = vfp.ceil_div(b_tp2.kv_total_mib, 2)
        kv_per_gpu_tp4 = vfp.ceil_div(b_tp4.kv_total_mib, 2)
        self.assertEqual(kv_per_gpu_tp2, kv_per_gpu_tp4)
        # Total replica memory with tp=4 > total with tp=2 because weights are fixed + extra comm + KV dup
        self.assertGreater(b_tp4.total_mib, b_tp2.total_mib)
        self.assertLess(b_tp4.per_gpu_mib, b_tp2.per_gpu_mib)


class TestRadeon8060SFarmLayouts(unittest.TestCase):
    """Verify exact signature layouts on AMD Radeon 8060S Vulkan0 (102.9 GiB)."""

    def setUp(self) -> None:
        self.profiles, _ = vfp.load_model_profiles(auto_discover=False)
        self.hw_8060s = vfp.resolve_hardware("radeon-8060s-vulkan")

    def test_inkling_iq4_x4_signature_layout(self) -> None:
        plan = vfp.plan_homogeneous_layout("inkling-iq4", self.hw_8060s, self.profiles)
        self.assertTrue(plan.feasible)
        self.assertTrue(plan.consensus_ready)
        self.assertEqual(plan.model_counts, {"inkling-iq4": 4})
        self.assertEqual(plan.total_instances, 4)
        # 4 * 17.992 GiB = 71.969 GiB (~71.96-71.97 GiB); headroom ~30.93 GiB > 20 GiB reserved
        used_gib = vfp.mib_to_gib(plan.used_vram_mib, 2)
        headroom_gib = vfp.mib_to_gib(plan.total_headroom_mib, 2)
        self.assertAlmostEqual(used_gib, 71.97, delta=0.02)
        self.assertGreaterEqual(headroom_gib, 30.90)
        self.assertAlmostEqual(plan.aggregate_nominal_tok_s, 55.60, places=2)
        self.assertEqual(plan.throughput_basis, "measured_radeon_8060s")
        self.assertEqual(
            [inst.consensus_role for inst in plan.instances],
            ["worker_peer_a", "verifier_peer_b", "tiebreaker_peer_c", "consensus_pool"],
        )
        self.assertEqual([inst.port for inst in plan.instances], [8081, 8082, 8083, 8084])

        # Requesting 5 slots at 16K MUST fail closed (89.96 GiB > 82.9 GiB usable)
        over = vfp.plan_homogeneous_layout("inkling-iq4", self.hw_8060s, self.profiles, count=5)
        self.assertFalse(over.feasible)
        self.assertIn("total_vram_exceeded", over.reason)

    def test_qwen3_4b_x8_signature_layout(self) -> None:
        plan = vfp.plan_homogeneous_layout("qwen3-4b", self.hw_8060s, self.profiles)
        self.assertTrue(plan.feasible)
        self.assertTrue(plan.consensus_ready)
        self.assertEqual(plan.model_counts, {"qwen3-4b-instruct-2507-qwencoin": 8})
        self.assertAlmostEqual(vfp.mib_to_gib(plan.used_vram_mib, 2), 78.67, delta=0.02)
        self.assertAlmostEqual(plan.aggregate_nominal_tok_s, 155.36, places=2)
        # Bandwidth-adjusted simultaneous ceiling is strictly below nominal sum on single GPU
        self.assertLess(plan.bw_adjusted_concurrent_tok_s, plan.aggregate_nominal_tok_s)
        self.assertGreater(plan.bw_adjusted_concurrent_tok_s, 20.0)

        # With q8_0 KV cache at 16K, 9 slots fit cleanly!
        plan_q8 = vfp.plan_homogeneous_layout(
            "qwen3-4b", self.hw_8060s, self.profiles, kv_dtype="q8_0"
        )
        self.assertTrue(plan_q8.feasible)
        self.assertEqual(plan_q8.total_instances, 9)

    def test_mixed_inkling_iq4_x2_plus_qwen35_9b_x2(self) -> None:
        plan = vfp.plan_mixed_layout(
            {"inkling-iq4": 2, "qwen3.5-9b": 2},
            self.hw_8060s,
            self.profiles,
        )
        self.assertTrue(plan.feasible)
        self.assertTrue(plan.consensus_ready)
        self.assertEqual(plan.distinct_models, 2)
        self.assertEqual(plan.total_instances, 4)
        self.assertAlmostEqual(vfp.mib_to_gib(plan.used_vram_mib, 2), 67.42, delta=0.02)
        self.assertGreaterEqual(vfp.mib_to_gib(plan.total_headroom_mib, 2), 35.4)
        self.assertAlmostEqual(plan.aggregate_nominal_tok_s, 49.38, places=2)

    def test_three_model_consensus_unlocked_by_q8_kv_at_8k(self) -> None:
        mix = {"inkling-iq4": 2, "qwen35-9b": 2, "qwen3-4b": 2}
        # Baseline fp16 @ 16K/24K exceeds 82.9 GiB usable (87.09 GiB)
        plan_fp16 = vfp.plan_mixed_layout(mix, self.hw_8060s, self.profiles)
        self.assertFalse(plan_fp16.feasible)

        # Exact KV budgeting: q8_0 KV @ 8192 ctx brings total to 81.59 GiB <= 82.90 GiB!
        plan_q8_8k = vfp.plan_mixed_layout(
            mix, self.hw_8060s, self.profiles, ctx_size=8_192, kv_dtype="q8_0"
        )
        self.assertTrue(plan_q8_8k.feasible)
        self.assertTrue(plan_q8_8k.consensus_ready)
        self.assertEqual(plan_q8_8k.distinct_models, 3)
        self.assertEqual(plan_q8_8k.total_instances, 6)
        self.assertLessEqual(plan_q8_8k.used_vram_mib, self.hw_8060s.usable_vram_mib)

    def test_heavy_bf16_models_fail_closed_for_local_consensus_on_8060s(self) -> None:
        for heavy in ("qwen36-35b-a3b", "qwen3-coder-30b-a3b"):
            plan = vfp.plan_homogeneous_layout(heavy, self.hw_8060s, self.profiles)
            self.assertFalse(plan.feasible, msg=f"{heavy} should fail >=2 consensus on 8060S")
            self.assertEqual(plan.reason, "insufficient_vram_for_consensus_quorum")
            self.assertEqual(plan.nodes_required_for_consensus, 2)

            # Explicitly setting min_same_model_slots=1 succeeds for single-node inference only
            single = vfp.plan_homogeneous_layout(
                heavy, self.hw_8060s, self.profiles, min_same_model_slots=1
            )
            self.assertTrue(single.feasible)
            self.assertEqual(single.total_instances, 1)
            self.assertFalse(single.consensus_ready)


class TestConsensusQuorumAndMultiHardware(unittest.TestCase):
    """Verify hard consensus invariant and multi-hardware / multi-GPU bin-packing."""

    def setUp(self) -> None:
        self.profiles, _ = vfp.load_model_profiles(auto_discover=False)

    def test_mixed_layout_rejects_any_model_below_quorum(self) -> None:
        hw = vfp.resolve_hardware("radeon-8060s-vulkan")
        bad = vfp.plan_mixed_layout({"inkling-iq4": 2, "qwen3-4b": 1}, hw, self.profiles)
        self.assertFalse(bad.feasible)
        self.assertEqual(bad.reason, "consensus_quorum_not_met")

        # Require tie-breaker quorum (min_same_model_slots=3)
        bad_3 = vfp.plan_mixed_layout(
            {"inkling-iq4": 2, "qwen3-4b": 3}, hw, self.profiles, min_same_model_slots=3
        )
        self.assertFalse(bad_3.feasible)
        self.assertEqual(bad_3.reason, "consensus_quorum_not_met")

    def test_m4_max_128gb_layouts(self) -> None:
        hw = vfp.resolve_hardware("m4-max-128gb")
        plan = vfp.plan_homogeneous_layout("inkling-iq4", hw, self.profiles)
        self.assertTrue(plan.feasible)
        self.assertEqual(plan.total_instances, 5)  # 89.96 GiB <= 104.0 GiB usable
        self.assertEqual(plan.throughput_basis, "bandwidth_scaled_estimate")
        # 3-model consensus fits at full baseline fp16 contexts on M4 Max 128GB!
        mix = vfp.plan_mixed_layout(
            {"inkling-iq4": 2, "qwen35-9b": 2, "qwen3-4b": 2}, hw, self.profiles
        )
        self.assertTrue(mix.feasible)
        self.assertEqual(mix.total_instances, 6)

    def test_rtx_4090_and_5090_consensus_boundaries(self) -> None:
        hw_4090 = vfp.resolve_hardware("rtx-4090-24gb")
        hw_5090 = vfp.resolve_hardware("rtx-5090-32gb")

        # Qwen3-4B fits 2 on 4090 (19.67 <= 22.5) and 3 on 5090 (29.50 <= 30.0)
        p4090 = vfp.plan_homogeneous_layout("qwen3-4b", hw_4090, self.profiles)
        p5090 = vfp.plan_homogeneous_layout("qwen3-4b", hw_5090, self.profiles)
        self.assertTrue(p4090.feasible)
        self.assertEqual(p4090.total_instances, 2)
        self.assertTrue(p5090.feasible)
        self.assertEqual(p5090.total_instances, 3)

        # Inkling-IQ4 (17.99 GiB) fits only 1 on both 4090 & 5090 -> fails consensus quorum!
        for hw in (hw_4090, hw_5090):
            fail_plan = vfp.plan_homogeneous_layout("inkling-iq4", hw, self.profiles)
            self.assertFalse(fail_plan.feasible)
            self.assertEqual(fail_plan.reason, "insufficient_vram_for_consensus_quorum")
            self.assertEqual(fail_plan.nodes_required_for_consensus, 2)

    def test_8xb200_and_8xmi325x_exact_per_gpu_and_tp_packing(self) -> None:
        hw_b200 = vfp.resolve_hardware("8x-b200-1440gb")
        hw_mi325 = vfp.resolve_hardware("8x-mi325x-2048gb")

        # 1. Exact per-GPU floor (no naive sum-of-VRAM splitting!):
        # Qwen3.6-35B-A3B = 64.28 GiB -> 2/GPU on B200 (172 GiB/GPU) = 16 (NOT 21!)
        #                             -> 3/GPU on MI325X (248 GiB/GPU) = 24 (NOT 30!)
        b200_q36 = vfp.plan_homogeneous_layout("qwen36-35b-a3b", hw_b200, self.profiles)
        mi325_q36 = vfp.plan_homogeneous_layout("qwen36-35b-a3b", hw_mi325, self.profiles)
        self.assertTrue(b200_q36.feasible)
        self.assertEqual(b200_q36.total_instances, 16)
        self.assertTrue(mi325_q36.feasible)
        self.assertEqual(mi325_q36.total_instances, 24)
        for ga in b200_q36.gpu_allocations:
            self.assertLessEqual(ga.used_mib, ga.usable_mib)
            self.assertEqual(len(ga.assigned_instances), 2)

        # Attempting 17 slots on 8xB200 MUST fail closed (per-GPU fragmentation!)
        b200_17 = vfp.plan_homogeneous_layout("qwen36-35b-a3b", hw_b200, self.profiles, count=17)
        self.assertFalse(b200_17.feasible)
        self.assertIn("per_gpu_fragmentation_infeasible", b200_17.reason)

        # 2. Full 1.1T Ergo-Qwencoin MXFP4: tp=4 x 2 disjoint consensus replicas!
        b200_ergo4 = vfp.plan_homogeneous_layout("ergo-mxfp4", hw_b200, self.profiles)
        self.assertTrue(b200_ergo4.feasible)
        self.assertTrue(b200_ergo4.consensus_ready)
        self.assertEqual(b200_ergo4.total_instances, 2)
        self.assertEqual(b200_ergo4.instances[0].gpu_ids, (0, 1, 2, 3))
        self.assertEqual(b200_ergo4.instances[1].gpu_ids, (4, 5, 6, 7))
        self.assertTrue(set(b200_ergo4.instances[0].gpu_ids).isdisjoint(b200_ergo4.instances[1].gpu_ids))

        # 3. Full 1.1T Ergo-MXFP8: fits 1 replica (tp=8) on 1 node -> fails quorum (needs 2 nodes),
        #    but passes on a 16-GPU (2-node) cluster override!
        mi325_ergo8 = vfp.plan_homogeneous_layout("ergo-mxfp8", hw_mi325, self.profiles)
        self.assertFalse(mi325_ergo8.feasible)
        self.assertEqual(mi325_ergo8.nodes_required_for_consensus, 2)

        hw_16x_mi325 = vfp.resolve_hardware("8x-mi325x-2048gb", gpus=16)
        cluster_ergo8 = vfp.plan_homogeneous_layout("ergo-mxfp8", hw_16x_mi325, self.profiles)
        self.assertTrue(cluster_ergo8.feasible)
        self.assertEqual(cluster_ergo8.total_instances, 2)
        self.assertEqual(len(cluster_ergo8.instances[0].gpu_ids), 8)
        self.assertTrue(
            set(cluster_ergo8.instances[0].gpu_ids).isdisjoint(cluster_ergo8.instances[1].gpu_ids)
        )

        # 4. Mixed TP=4 (1.1T MXFP4 x2) + TP=1 (Inkling-IQ4 x2) co-packed cleanly on 8xMI325X!
        mi325_mix = vfp.plan_mixed_layout(
            {"ergo-mxfp4": 2, "inkling-iq4": 2}, hw_mi325, self.profiles
        )
        self.assertTrue(mi325_mix.feasible)
        self.assertEqual(mi325_mix.total_instances, 4)
        ink_slots = [i for i in mi325_mix.instances if i.model_slug == "inkling-iq4"]
        # Worker and Verifier replicas of Inkling-IQ4 are spread onto distinct GPUs!
        self.assertNotEqual(ink_slots[0].gpu_ids, ink_slots[1].gpu_ids)
        for ga in mi325_mix.gpu_allocations:
            self.assertLessEqual(ga.used_mib, ga.usable_mib)


class TestOptimizerAndExport(unittest.TestCase):
    """Verify exact optimizer objectives, cross-hardware matrix, and catalog export."""

    def setUp(self) -> None:
        self.profiles, _ = vfp.load_model_profiles(auto_discover=False)
        self.hw_8060s = vfp.resolve_hardware("radeon-8060s-vulkan")

    def test_optimizer_respects_all_objectives_and_invariants(self) -> None:
        for obj in vfp.VALID_OBJECTIVES:
            plans = vfp.search_optimal_layouts(
                self.hw_8060s,
                self.profiles,
                objective=obj,
                top_k=5,
                min_same_model_slots=2,
            )
            self.assertGreater(len(plans), 0, msg=f"No layouts for objective={obj}")
            for p in plans:
                self.assertTrue(p.feasible)
                self.assertTrue(p.consensus_ready)
                self.assertLessEqual(p.used_vram_mib, self.hw_8060s.usable_vram_mib)
                for cnt in p.model_counts.values():
                    self.assertGreaterEqual(cnt, 2)

        # Throughput objective picks Qwen3-4B x8 at #1 on 8060S
        top_tp = vfp.search_optimal_layouts(
            self.hw_8060s, self.profiles, objective="throughput", top_k=1
        )[0]
        self.assertEqual(top_tp.model_counts, {"qwen3-4b-instruct-2507-qwencoin": 8})

        # Diversity objective with q8_0 @ 8192 picks a 3-model consensus layout!
        top_div = vfp.search_optimal_layouts(
            self.hw_8060s,
            self.profiles,
            objective="diversity",
            ctx_size=8_192,
            kv_dtype="q8_0",
            top_k=1,
        )[0]
        self.assertEqual(top_div.distinct_models, 3)

    def test_export_pay4vwork_catalog_schema_and_zero_host_paths(self) -> None:
        plan = vfp.plan_mixed_layout(
            {"inkling-iq4": 2, "qwen35-9b": 2},
            self.hw_8060s,
            self.profiles,
            farm_base_port=18081,
        )
        cat = vfp.export_pay4vwork_farm_catalog(plan, self.profiles, farm_base_port=18081)
        self.assertEqual(cat["vram_budget_gib"], 102.9)
        self.assertEqual(cat["reserved_headroom_gib"], 20.0)
        self.assertEqual(cat["farm_base_port"], 18081)
        self.assertTrue(cat["consensus_ready"])
        self.assertEqual(len(cat["models"]), 2)
        self.assertEqual(len(cat["planned_slots"]), 4)
        self.assertEqual([s["port"] for s in cat["planned_slots"]], [18081, 18082, 18083, 18084])

        serialized = json.dumps(cat)
        for forbidden_prefix in (
            "C:" + "\\Us" + "ers",
            "/ho" + "me/",
            "/Us" + "ers/",
        ):
            self.assertNotIn(forbidden_prefix, serialized)

        # Infeasible plan cannot be exported
        bad = vfp.plan_homogeneous_layout(
            "inkling-iq4", vfp.resolve_hardware("rtx-4090-24gb"), self.profiles
        )
        with self.assertRaises(ValueError):
            vfp.export_pay4vwork_farm_catalog(bad, self.profiles)

    def test_cross_hardware_matrix_covers_all_seven_presets(self) -> None:
        mat = vfp.build_cross_hardware_matrix(self.profiles)
        expected_hw = {
            "radeon-8060s-vulkan",
            "radeon-8060s-win-hip",
            "m4-max-128gb",
            "rtx-4090-24gb",
            "rtx-5090-32gb",
            "8x-b200-1440gb",
            "8x-mi325x-2048gb",
        }
        self.assertEqual(set(mat["targets"].keys()), expected_hw)
        for hw_id in expected_hw:
            self.assertEqual(len(mat["targets"][hw_id]["models"]), 9)


class TestCliAndHygiene(unittest.TestCase):
    """End-to-end CLI checks and static stdlib / zero-hashlib / zero-leak checks."""

    def test_cli_json_plan_model_and_mix_and_fail_closed(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vfp.main(["--no-auto-leaderboard", "--plan-model", "inkling-iq4", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["feasible"])
        self.assertEqual(data["model_counts"], {"inkling-iq4": 4})

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = vfp.main(
                ["--no-auto-leaderboard", "--plan-mix", "inkling-iq4:2,qwen35-9b:2", "--export-catalog"]
            )
        self.assertEqual(rc2, 0)
        cat = json.loads(buf2.getvalue())
        self.assertEqual(len(cat["planned_slots"]), 4)

        buf3 = io.StringIO()
        err3 = io.StringIO()
        with redirect_stdout(buf3), redirect_stderr(err3):
            rc3 = vfp.main(
                ["--no-auto-leaderboard", "--hardware", "rtx-4090", "--plan-model", "inkling-iq4", "--json"]
            )
        self.assertEqual(rc3, 1)
        data3 = json.loads(buf3.getvalue())
        self.assertFalse(data3["feasible"])
        self.assertEqual(data3["reason"], "insufficient_vram_for_consensus_quorum")

    def test_pure_stdlib_and_zero_hashlib_imports(self) -> None:
        src = (HERE / "vram_farm_planner.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        self.assertNotIn("hashlib", imported)
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        if stdlib:
            non_stdlib = imported - set(stdlib)
            self.assertEqual(non_stdlib, set(), msg=f"Non-stdlib imports: {non_stdlib}")

    def test_subprocess_cli_zero_pycache(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HERE / "vram_farm_planner.py"),
                "--no-auto-leaderboard",
                "--list-hardware",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(len(payload["hardware_presets"]), 7)
        self.assertFalse((HERE / "__pycache__").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
