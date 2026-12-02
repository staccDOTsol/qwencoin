#!/usr/bin/env python3
"""Comprehensive verification suite for `p4i-logprob-margin`.

Pure Python standard library — 100% EXACT INTEGER ZERO-FLOAT AST across both
core module and test suite.

Covers:
  1. Exact integer milli-nat parsing, formatting, validation, and non-int rejection.
  2. Core per-step invariants: `margin_gap_mn(t) <= eps_tie_mn`, high-confidence
     argmax invariance (`top1_mn - top2_mn > eps_tie_mn => claimed == top1`),
     top-k membership, lower-bound gap tracking, and canonical tie ordering.
  3. Full-trace verification, exact `first_divergent_index` pinpointing,
     `DisputeStepEvidence` emission, length/position guards, `PeerIdentityBinding`,
     and aggregate systematic-drift detection.
  4. Cross-hardware BF16 / IQ4 near-tie acceptance (0% false slashes + triangle
     inequality bound) vs naive autoregressive greedy false-slash cascade, plus
     100% detection of model substitution, context truncation, random tampering,
     and subtle rank downgrade.
  5. Exact-integer prefill-vs-decode throughput & hardware roofline speedup math.
  6. AST zero-float purity, 9-module crypto poison subprocess pass, CLI modes,
     and strict OPSEC / zero-__pycache__ hygiene.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import logprob_margin as lm  # noqa: E402


def _make_step(
    pos: int,
    pairs: list[tuple[int, int]],
    *,
    outside_mn: int | None = None,
) -> lm.StepDistribution:
    return lm.StepDistribution(
        position=pos,
        top_k=tuple(lm.TopKEntry(token_id=tid, logp_mn=lp) for tid, lp in pairs),
        claimed_logp_outside_topk_mn=outside_mn,
    )


class TestExactIntegerPrimitives(unittest.TestCase):
    """Verify exact integer milli-nat parsing, formatting, and strict type checks."""

    def test_parse_nats_to_milli_nats_exact_and_rounding(self) -> None:
        self.assertEqual(lm.parse_nats_to_milli_nats("0"), 0)
        self.assertEqual(lm.parse_nats_to_milli_nats("-0.000"), 0)
        self.assertEqual(lm.parse_nats_to_milli_nats("-0.042"), -42)
        self.assertEqual(lm.parse_nats_to_milli_nats("0.25"), 250)
        self.assertEqual(lm.parse_nats_to_milli_nats("+1.5"), 1_500)
        self.assertEqual(lm.parse_nats_to_milli_nats("-2.302585"), -2_303)
        self.assertEqual(lm.parse_nats_to_milli_nats("-0.0005"), -1)
        self.assertEqual(lm.parse_nats_to_milli_nats("-0.0004"), 0)
        self.assertEqual(lm.parse_nats_to_milli_nats("  -1.000  "), -1_000)

        for bad in ("", "  ", "-", "+", "abc", "-1.2.3", "1e-3", "nan"):
            with self.assertRaises(ValueError):
                lm.parse_nats_to_milli_nats(bad)

    def test_formatters_and_integer_division(self) -> None:
        self.assertEqual(lm.format_milli_nats(0), "0.000 nats")
        self.assertEqual(lm.format_milli_nats(-42), "-0.042 nats")
        self.assertEqual(lm.format_milli_nats(1_250), "1.250 nats")
        self.assertEqual(lm.format_bps(9_575), "95.75%")
        self.assertEqual(lm.format_bps(-125), "-1.25%")
        self.assertEqual(lm.format_milli_x(24_500), "24.500x")
        self.assertEqual(lm.ceil_div(0, 5), 0)
        self.assertEqual(lm.ceil_div(1, 5), 1)
        self.assertEqual(lm.ceil_div(10, 5), 2)
        self.assertEqual(lm.ceil_div(11, 5), 3)
        self.assertEqual(lm.round_half_up_div(5, 2), 3)
        self.assertEqual(lm.round_half_up_div(4, 2), 2)
        self.assertEqual(lm.max_safe_perturbation_mn(50), 25)
        self.assertEqual(lm.max_safe_perturbation_mn(250), 125)

    def test_strict_int_validation_rejects_bool_and_json_parsed_floats(self) -> None:
        # Obtain a runtime non-int decimal via json.loads without any float literal in source
        parsed_decimal = json.loads("0.25")
        with self.assertRaises(ValueError):
            lm.require_exact_int(True, "flag")
        with self.assertRaises(ValueError):
            lm.require_exact_int(False, "flag")
        with self.assertRaises(ValueError):
            lm.require_exact_int(parsed_decimal, "eps")
        with self.assertRaises(ValueError):
            lm.TopKEntry(token_id=1, logp_mn=1)  # positive logp forbidden
        with self.assertRaises(ValueError):
            lm.TopKEntry(token_id=-1, logp_mn=-10)
        with self.assertRaises(ValueError):
            lm.StepDistribution(
                position=0,
                top_k=(lm.TopKEntry(7, -10), lm.TopKEntry(7, -20)),
            )  # duplicate token_id forbidden

    def test_canonical_topk_ordering_and_tie_break(self) -> None:
        # Deliberately pass unsorted entries with exact logp tie at top-1 between tokens 50 and 12
        dist = _make_step(0, [(99, -900), (50, -693), (12, -693), (3, -1_200)])
        self.assertEqual([e.token_id for e in dist.top_k], [12, 50, 99, 3])
        self.assertEqual(dist.top1.token_id, 12)
        self.assertEqual(dist.top2.token_id, 50)
        self.assertEqual(dist.top1_top2_margin_mn, 0)

        # Outside logp cannot exceed tail_logp_mn (-1_200)
        with self.assertRaises(ValueError):
            _make_step(0, [(12, -100), (50, -500)], outside_mn=-400)


class TestStepMarginAndArgmaxInvariance(unittest.TestCase):
    """Test single-step margin gap, high-confidence argmax invariance, and top-k bounds."""

    def test_exact_boundary_eps_tie_acceptance_and_rejection(self) -> None:
        policy = lm.MarginPolicy(name="custom_50", eps_tie_mn=50, min_k=3)
        # Near-tie at exact boundary: top1 - top2 == 50 == eps_tie_mn
        step_boundary = _make_step(0, [(10, -670), (20, -720), (30, -900)])
        self.assertEqual(step_boundary.top1_top2_margin_mn, 50)

        a_top1 = lm.verify_step(10, step_boundary, policy)
        self.assertTrue(a_top1.passed)
        self.assertEqual(a_top1.status, lm.STEP_EXACT_TOP1)
        self.assertEqual(a_top1.margin_gap_mn, 0)
        self.assertFalse(a_top1.is_high_confidence)

        a_top2 = lm.verify_step(20, step_boundary, policy)
        self.assertTrue(a_top2.passed)
        self.assertEqual(a_top2.status, lm.STEP_ACCEPTED_TIE_FLIP)
        self.assertEqual(a_top2.margin_gap_mn, 50)
        self.assertTrue(a_top2.is_tie_flip)
        self.assertEqual(a_top2.claimed_rank, 2)

        # Rank-3 token in the same near-tie step has gap 230 > 50 -> MARGIN_GAP_EXCEEDED
        a_top3 = lm.verify_step(30, step_boundary, policy)
        self.assertFalse(a_top3.passed)
        self.assertEqual(a_top3.status, lm.STEP_MARGIN_GAP_EXCEEDED)
        self.assertEqual(a_top3.margin_gap_mn, 230)
        self.assertTrue(a_top3.in_top_k)

        # Token outside top-k on near-tie step -> OUTSIDE_TOP_K with lower bound gap >= 230
        a_out = lm.verify_step(999, step_boundary, policy)
        self.assertFalse(a_out.passed)
        self.assertEqual(a_out.status, lm.STEP_OUTSIDE_TOP_K)
        self.assertFalse(a_out.in_top_k)
        self.assertTrue(a_out.margin_gap_is_lower_bound)
        self.assertEqual(a_out.margin_gap_mn, 230)

    def test_high_confidence_argmax_invariance_strict_boundary(self) -> None:
        # top1 - top2 == eps_tie_mn + 1 (51 > 50) ==> ONLY top1 can pass!
        policy = lm.MarginPolicy(name="custom_50", eps_tie_mn=50, min_k=3)
        step_hc = _make_step(0, [(10, -670), (20, -721), (30, -1_200)])
        self.assertEqual(step_hc.top1_top2_margin_mn, 51)

        a_top1 = lm.verify_step(10, step_hc, policy)
        self.assertTrue(a_top1.passed)
        self.assertTrue(a_top1.is_high_confidence)
        self.assertEqual(a_top1.status, lm.STEP_EXACT_TOP1)

        # Any non-top-1 token MUST trigger HIGH_CONFIDENCE_ARGMAX_VIOLATION
        for bad_tok, expected_in_k in ((20, True), (30, True), (777, False)):
            audit = lm.verify_step(bad_tok, step_hc, policy)
            self.assertFalse(audit.passed)
            self.assertTrue(audit.is_high_confidence)
            self.assertEqual(audit.status, lm.STEP_HIGH_CONFIDENCE_ARGMAX_VIOLATION)
            self.assertEqual(audit.in_top_k, expected_in_k)
            self.assertGreater(audit.margin_gap_mn, policy.eps_tie_mn)

    def test_mathematical_equivalence_property_sweep(self) -> None:
        # Exhaustive check: whenever top1 - top2 > eps_tie_mn, no non-top-1 token can pass
        for eps in (0, 25, 50, 250):
            policy = lm.MarginPolicy(name=f"eps_{eps}", eps_tie_mn=eps, min_k=3)
            for gap2 in (0, eps, eps + 1, eps + 200):
                step = _make_step(0, [(1, -100), (2, -100 - gap2), (3, -100 - gap2 - 500)])
                for candidate in (1, 2, 3, 99):
                    audit = lm.verify_step(candidate, step, policy)
                    if gap2 > eps:
                        self.assertEqual(audit.passed, candidate == 1)
                    if audit.passed:
                        self.assertLessEqual(audit.margin_gap_mn, eps)
                        self.assertTrue(audit.in_top_k)

    def test_strict_same_kernel_zero_eps_exact_tie_vs_1mn_gap(self) -> None:
        strict = lm.POLICY_PRESETS["strict_same_kernel"]
        # Exact 0 mn tie passes margin_gap_mn <= 0
        exact_tie = _make_step(0, [(10, -693), (20, -693)])
        a_tie = lm.verify_step(20, exact_tie, strict)
        self.assertTrue(a_tie.passed)
        self.assertEqual(a_tie.margin_gap_mn, 0)

        # Even 1 mn difference fails strict_same_kernel
        gap_1mn = _make_step(0, [(10, -693), (20, -694)])
        a_fail = lm.verify_step(20, gap_1mn, strict)
        self.assertFalse(a_fail.passed)
        self.assertEqual(a_fail.status, lm.STEP_HIGH_CONFIDENCE_ARGMAX_VIOLATION)

    def test_underpopulated_topk_rejected(self) -> None:
        policy = lm.POLICY_PRESETS["bf16_cross_gpu"]  # min_k = 5
        short_step = _make_step(0, [(1, -10), (2, -20), (3, -30)])
        with self.assertRaises(ValueError):
            lm.verify_step(1, short_step, policy)


class TestFullTraceAndDisputeEvidence(unittest.TestCase):
    """Test full trace auditing, first_divergent_index, identity binding, and systematic drift."""

    def test_exact_first_divergent_index_with_multiple_violations(self) -> None:
        _, steps, _ = lm.generate_realistic_reference_trace(num_tokens=40, top_k_size=8, seed=77)
        claimed = [s.top1.token_id for s in steps]
        # Inject two distinct violations at indices 11 and 27 (27 has a worse gap than 11)
        # Ensure index 11 fails with a moderate gap > 250 and index 27 is outside top-k
        claimed[11] = steps[11].top_k[-1].token_id
        claimed[27] = 99_999

        res = lm.verify_trace(claimed, steps, lm.POLICY_PRESETS["bf16_vs_iq4_quant"], job_id="job-multi")
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, lm.VERDICT_REJECT_DIVERGENT_TOKEN)
        # Must pinpoint the EARLIEST violation (11), never 27!
        self.assertEqual(res.first_divergent_index, 11)
        self.assertIsNotNone(res.dispute_evidence)
        assert res.dispute_evidence is not None
        self.assertEqual(res.dispute_evidence.job_id, "job-multi")
        self.assertEqual(res.dispute_evidence.first_divergent_index, 11)
        self.assertEqual(res.dispute_evidence.prefix_length, 11)
        self.assertEqual(res.dispute_evidence.claimed_token_id, steps[11].top_k[-1].token_id)
        self.assertEqual(res.dispute_evidence.true_top1_token_id, steps[11].top1.token_id)
        self.assertGreater(res.dispute_evidence.margin_gap_mn, 250)

    def test_peer_identity_binding_guards(self) -> None:
        _, steps, _ = lm.generate_realistic_reference_trace(num_tokens=16, top_k_size=6, seed=9)
        claimed = [s.top1.token_id for s in steps]

        good_id = lm.PeerIdentityBinding(
            worker_pubkey="aa" * 32,
            verifier_pubkey="bb" * 32,
            worker_model_weights_sha256="11" * 32,
            verifier_model_weights_sha256="11" * 32,
            worker_chat_template_sha256="22" * 32,
            verifier_chat_template_sha256="22" * 32,
            worker_context_sha256="33" * 32,
            verifier_context_sha256="33" * 32,
        )
        ok_res = lm.verify_trace(claimed, steps, identity_binding=good_id)
        self.assertTrue(ok_res.accepted)
        self.assertEqual(ok_res.verdict, lm.VERDICT_ACCEPT_EXACT)
        self.assertIsNone(ok_res.worst_gap_index)

        # Self-verification must be rejected
        self_id = lm.PeerIdentityBinding(
            worker_pubkey="aa" * 32,
            verifier_pubkey="aa" * 32,
            worker_model_weights_sha256="11" * 32,
            verifier_model_weights_sha256="11" * 32,
            worker_chat_template_sha256="22" * 32,
            verifier_chat_template_sha256="22" * 32,
            worker_context_sha256="33" * 32,
            verifier_context_sha256="33" * 32,
        )
        r_self = lm.verify_trace(claimed, steps, identity_binding=self_id)
        self.assertFalse(r_self.accepted)
        self.assertEqual(r_self.verdict, lm.VERDICT_REJECT_IDENTITY_MISMATCH)
        self.assertEqual(r_self.reason, "SELF_VERIFICATION_FORBIDDEN")

        # Mismatched model weights hash must be rejected
        bad_model = lm.PeerIdentityBinding(
            worker_pubkey="aa" * 32,
            verifier_pubkey="bb" * 32,
            worker_model_weights_sha256="11" * 32,
            verifier_model_weights_sha256="99" * 32,
            worker_chat_template_sha256="22" * 32,
            verifier_chat_template_sha256="22" * 32,
            worker_context_sha256="33" * 32,
            verifier_context_sha256="33" * 32,
        )
        r_mod = lm.verify_trace(claimed, steps, identity_binding=bad_model)
        self.assertFalse(r_mod.accepted)
        self.assertEqual(r_mod.reason, "MODEL_WEIGHTS_HASH_MISMATCH")

        # Mismatched chat template & context hashes rejected
        bad_tpl = lm.PeerIdentityBinding(
            worker_pubkey="aa" * 32,
            verifier_pubkey="bb" * 32,
            worker_model_weights_sha256="11" * 32,
            verifier_model_weights_sha256="11" * 32,
            worker_chat_template_sha256="22" * 32,
            verifier_chat_template_sha256="44" * 32,
            worker_context_sha256="33" * 32,
            verifier_context_sha256="33" * 32,
        )
        self.assertEqual(lm.verify_trace(claimed, steps, identity_binding=bad_tpl).reason, "CHAT_TEMPLATE_HASH_MISMATCH")

        bad_ctx = lm.PeerIdentityBinding(
            worker_pubkey="aa" * 32,
            verifier_pubkey="bb" * 32,
            worker_model_weights_sha256="11" * 32,
            verifier_model_weights_sha256="11" * 32,
            worker_chat_template_sha256="22" * 32,
            verifier_chat_template_sha256="22" * 32,
            worker_context_sha256="33" * 32,
            verifier_context_sha256="55" * 32,
        )
        self.assertEqual(lm.verify_trace(claimed, steps, identity_binding=bad_ctx).reason, "CONTEXT_HASH_MISMATCH")

    def test_length_mismatch_and_empty_trace(self) -> None:
        _, steps, _ = lm.generate_realistic_reference_trace(num_tokens=16, top_k_size=6, seed=12)
        claimed = [s.top1.token_id for s in steps]

        r_short = lm.verify_trace(claimed[:10], steps)
        self.assertFalse(r_short.accepted)
        self.assertEqual(r_short.verdict, lm.VERDICT_REJECT_LENGTH_MISMATCH)
        self.assertEqual(r_short.first_divergent_index, 10)

        r_empty = lm.verify_trace([], steps)
        self.assertFalse(r_empty.accepted)
        self.assertEqual(r_empty.reason, "EMPTY_TRACE")

        # Non-contiguous positions raise ValueError
        bad_steps = list(steps)
        bad_steps[3] = _make_step(99, [(1, -10), (2, -20), (3, -30), (4, -40), (5, -50)])
        with self.assertRaises(ValueError):
            lm.verify_trace(claimed, bad_steps)

    def test_systematic_drift_guard_catches_stealth_suboptimal_bias(self) -> None:
        # Build 20 near-tie steps where adversary ALWAYS picks rank-2 at gap = 45 mn <= 50 mn
        steps = tuple(
            _make_step(
                t,
                [(100 + t, -670), (200 + t, -715), (300 + t, -1_200), (400 + t, -1_500), (500 + t, -1_900)],
            )
            for t in range(20)
        )
        # Every single step has margin_gap_mn = 45 <= eps_tie_mn (50), yet mean_gap = 45 > 15
        # and tie_flip_rate = 10000 bps > 2000 bps!
        stealth_claimed = [200 + t for t in range(20)]
        res = lm.verify_trace(stealth_claimed, steps, lm.POLICY_PRESETS["bf16_cross_gpu"], job_id="stealth")
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, lm.VERDICT_REJECT_SYSTEMATIC_DRIFT)
        self.assertEqual(res.mean_margin_gap_mn, 45)
        self.assertEqual(res.tie_flip_rate_bps, 10_000)
        self.assertIn("MEAN_GAP_EXCEEDED", res.reason)
        self.assertIn("TIE_FLIP_RATE_EXCEEDED", res.reason)
        self.assertIsNotNone(res.dispute_evidence)

    def test_build_step_distributions_from_dicts_and_float_rejection(self) -> None:
        raw = [
            {
                "position": 0,
                "top_k": [
                    {"token_id": 10, "logp_nats": "-0.025", "token_text": "hello"},
                    {"token_id": 20, "logp_mn": -60, "token_text": "hi"},
                    {"token_id": 30, "logp_nats": "-1.200", "token_text": "hey"},
                ],
            }
        ]
        steps = lm.build_step_distributions_from_dicts(raw)
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].top1.logp_mn, -25)
        self.assertEqual(steps[0].top1_top2_margin_mn, 35)

        # Float value inside dict must be strictly rejected
        bad_float_raw = json.loads('[{"position":0,"top_k":[{"token_id":10,"logp_mn":-0.5}]}]')
        with self.assertRaises(ValueError):
            lm.build_step_distributions_from_dicts(bad_float_raw)


class TestCrossHardwareTieFlipsVsAttacks(unittest.TestCase):
    """Verify 0% false slashes on cross-GPU BF16/IQ4 tie flips vs 100% attack detection."""

    def test_zero_false_slashes_and_100pct_attack_detection_50_trials(self) -> None:
        bench = lm.run_verification_benchmark(
            trials_per_scenario=50,
            tokens_per_trace=128,
            base_seed=20260401,
        )
        bf16 = bench["honest_bf16_cross_gpu"]
        iq4 = bench["honest_bf16_vs_iq4"]

        # ZERO false slashes on honest cross-GPU BF16 and BF16-vs-IQ4 traces!
        self.assertEqual(bf16["accepted"], 50)
        self.assertEqual(bf16["false_slashes"], 0)
        self.assertEqual(bf16["false_slash_rate_bps"], 0)
        self.assertGreaterEqual(bf16["accepted_tie_flips_total"], 50)

        self.assertEqual(iq4["accepted"], 50)
        self.assertEqual(iq4["false_slashes"], 0)
        self.assertEqual(iq4["false_slash_rate_bps"], 0)
        self.assertGreaterEqual(iq4["accepted_tie_flips_total"], 50)

        # Contrast: naive autoregressive greedy replay suffers severe false slashes from tie cascades!
        self.assertGreater(bf16["naive_greedy_false_slashes"], 35)
        self.assertGreater(iq4["naive_greedy_false_slashes"], 35)

        # 100% detection AND 100% exact first_divergent_index across ALL 4 attack classes!
        attacks = bench["attack_detection_under_iq4_policy"]
        for kind in ("model_substitution", "context_truncation", "random_tampering", "subtle_rank_downgrade"):
            stats = attacks[kind]
            self.assertEqual(stats["detected"], 50, f"missed attack in {kind}")
            self.assertEqual(stats["detection_rate_bps"], 10_000, f"detection < 100% in {kind}")
            self.assertEqual(
                stats["exact_first_divergent_index_matches"],
                50,
                f"exact first_divergent_index mismatch in {kind}",
            )

    def test_triangle_inequality_zero_false_slash_theorem(self) -> None:
        # Even at the EXACT maximum safe per-logit noise bound delta = eps // 2,
        # NO single token can EVER violate margin_gap_mn(t) <= eps_tie_mn!
        for preset_name in ("bf16_cross_gpu", "bf16_vs_iq4_quant"):
            policy = lm.POLICY_PRESETS[preset_name]
            delta_max = lm.max_safe_perturbation_mn(policy.eps_tie_mn)
            for trial in range(20):
                _, steps, _ = lm.generate_realistic_reference_trace(
                    num_tokens=96, top_k_size=8, seed=9000 + trial
                )
                worker_toks, _ = lm.simulate_cross_hardware_worker_trace(
                    steps, max_perturbation_mn=delta_max, seed=5000 + trial
                )
                res = lm.verify_trace(worker_toks, steps, policy)
                self.assertTrue(res.accepted, f"{preset_name} trial {trial}: {res.reason}")
                self.assertLessEqual(res.max_margin_gap_mn, policy.eps_tie_mn)
                self.assertEqual(res.high_confidence_violations, 0)
                self.assertIsNone(res.first_divergent_index)

    def test_random_tampering_pinpoints_edge_indices_zero_and_last(self) -> None:
        _, steps, _ = lm.generate_realistic_reference_trace(num_tokens=64, top_k_size=8, seed=31415)
        policy = lm.POLICY_PRESETS["bf16_vs_iq4_quant"]
        for target_idx in (0, 1, 31, 63):
            tampered, expected = lm.simulate_attack_trace(
                steps, attack_kind="random_tampering", seed=777, tamper_index=target_idx
            )
            self.assertEqual(expected, target_idx)
            res = lm.verify_trace(tampered, steps, policy)
            self.assertFalse(res.accepted)
            self.assertEqual(res.first_divergent_index, target_idx)


class TestPrefillVsDecodeSpeedupMath(unittest.TestCase):
    """Verify exact-integer conservation, monotonicity, and roofline speedup physics."""

    def test_throughput_speedup_conservation_and_monotonicity(self) -> None:
        prev_speedup = 0
        for out_toks in (32, 128, 512, 2_048):
            s = lm.compute_prefill_vs_decode_speedup(
                prompt_tokens=1_024,
                output_tokens=out_toks,
                prefill_tok_per_sec=2_400,
                decode_tok_per_sec=60,
                fixed_overhead_us=5_000,
                bisection_probe_index=out_toks // 2,
            )
            # Exact microsecond conservation
            self.assertEqual(
                s.decode_replay_total_us,
                s.fixed_overhead_us + s.decode_replay_prefill_us + s.decode_replay_gen_us,
            )
            self.assertEqual(
                s.teacher_forcing_total_us,
                s.fixed_overhead_us + s.teacher_forcing_prefill_us,
            )
            self.assertEqual(s.time_saved_us, s.decode_replay_total_us - s.teacher_forcing_total_us)
            self.assertEqual(s.asymptotic_speedup_milli_x, 40_000)  # 2400 / 60 = 40.000x
            self.assertGreater(s.speedup_milli_x, prev_speedup)
            self.assertLessEqual(s.speedup_milli_x, s.asymptotic_speedup_milli_x)
            # Single-token bisection tie-break is strictly faster than or equal to full prefill
            self.assertLessEqual(s.bisection_single_pass_us, s.teacher_forcing_total_us)
            self.assertGreaterEqual(s.bisection_speedup_milli_x, s.speedup_milli_x)
            prev_speedup = s.speedup_milli_x

    def test_hardware_roofline_presets_conservation_and_physics(self) -> None:
        for name, spec in lm.HARDWARE_ROOFLINE_PRESETS.items():
            rf = lm.compute_roofline_speedup(spec, prompt_tokens=1_024, output_tokens=512)
            # Exact weight-traffic conservation: decode reads weights (1 + T)x vs 1x for teacher forcing
            self.assertEqual(rf.decode_weight_reads_mb, (1 + 512) * spec.active_weights_mb)
            self.assertEqual(rf.teacher_forcing_weight_reads_mb, spec.active_weights_mb)
            self.assertEqual(rf.weight_traffic_reduction_milli_x, 513_000)
            # Every modern hardware preset achieves > 8x verification speedup on P=1024, T=512
            self.assertGreater(rf.roofline_speedup_milli_x, 8_000, f"{name} speedup too low")
            # Verifier GPU time is < 15% of worker decode time (< 1500 bps)
            self.assertLess(rf.verifier_cost_fraction_bps, 1_500, f"{name} verifier cost fraction")
            if name != "unified_apu_iq4":
                self.assertGreater(rf.roofline_speedup_milli_x, 14_000, f"{name} discrete GPU speedup")
                self.assertLess(rf.verifier_cost_fraction_bps, 750, f"{name} discrete GPU cost")
            self.assertGreater(rf.derived_prefill_tok_per_sec, rf.derived_decode_tok_per_sec)


class TestASTZeroFloatCryptoPoisonAndHygiene(unittest.TestCase):
    """Enforce zero-float AST purity, 9-module crypto poison pass, CLI, and OPSEC hygiene."""

    def test_ast_zero_float_purity_across_all_python_files(self) -> None:
        py_files = sorted(HERE.glob("*.py"))
        self.assertEqual([p.name for p in py_files], ["logprob_margin.py", "test_logprob_margin.py"])
        forbidden_modules = {
            "math",
            "cmath",
            "statistics",
            "numpy",
            "scipy",
            "decimal",
            "hashlib",
            "hmac",
            "secrets",
            "urllib",
        }
        for py_path in py_files:
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant):
                    self.assertNotEqual(
                        type(node.value).__name__,
                        "float",
                        f"Float literal found in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, ast.Name):
                    self.assertNotEqual(
                        node.id,
                        "float",
                        f"Identifier 'float' referenced in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
                    self.fail(
                        f"True division operator '/' found in {py_path.name}:{getattr(node, 'lineno', '?')}"
                    )
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {top} in {py_path.name}")
                if isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(
                        top, forbidden_modules, f"Forbidden from-import {top} in {py_path.name}"
                    )

    def test_nine_module_crypto_poison_subprocess(self) -> None:
        code = (
            "import sys; "
            "poison = ('hashlib','hmac','secrets','ssl','cryptography','Crypto','nacl','ecdsa','coincurve'); "
            "[sys.modules.__setitem__(m, None) for m in poison]; "
            "import logprob_margin as lm; "
            "b = lm.run_verification_benchmark(trials_per_scenario=5, tokens_per_trace=32); "
            "assert b['honest_bf16_cross_gpu']['false_slashes'] == 0; "
            "assert b['honest_bf16_vs_iq4']['false_slashes'] == 0; "
            "assert b['attack_detection_under_iq4_policy']['model_substitution']['detected'] == 5; "
            "print('CRYPTO_POISON_9_PASS')"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("CRYPTO_POISON_9_PASS", proc.stdout)

    def test_cli_benchmark_and_speedup_modes(self) -> None:
        script = str(HERE.joinpath("logprob_margin.py"))
        p_bench = subprocess.run(
            [sys.executable, "-B", script, "--benchmark", "--trials", "5", "--tokens", "32", "--json"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bench.returncode, 0, msg=p_bench.stderr)
        parsed = json.loads(p_bench.stdout)
        self.assertTrue(parsed["exact_integer_zero_float"])
        self.assertEqual(parsed["honest_bf16_vs_iq4"]["false_slashes"], 0)

        p_spd = subprocess.run(
            [sys.executable, "-B", script, "--speedup", "--json"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_spd.returncode, 0, msg=p_spd.stderr)
        spd = json.loads(p_spd.stdout)
        self.assertIn("throughput_model_consumer", spd)
        self.assertIn("roofline_presets", spd)

    def test_opsec_and_hygiene_scan(self) -> None:
        caches = list(HERE.rglob("__pycache__"))
        self.assertEqual(caches, [], f"Found unexpected __pycache__: {caches}")

        local_path_patterns = [
            re.compile(r"[A-Za-z]:" + r"\\" + "Us" + "ers" + r"\\"),
            re.compile("/" + "Us" + "ers/"),
            re.compile("/" + "ho" + "me/"),
        ]
        secret_patterns = [
            re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        ]
        for path in sorted(HERE.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pat in local_path_patterns:
                self.assertIsNone(pat.search(text), f"Hardcoded local path in {path.name}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(text), f"Secret-like token in {path.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
