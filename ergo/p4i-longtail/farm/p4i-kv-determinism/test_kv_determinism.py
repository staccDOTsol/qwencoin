#!/usr/bin/env python3
"""Offline E2E & unit verification suite for `p4i-kv-determinism`.

Pure Python standard library (`python -B test_kv_determinism.py`). Tests:
  - Canonical decoding config validation & fingerprinting
  - Exact integer milli-nat conversion & OpenAI URL normalization
  - Concurrent cross-slot exact reproducibility (`EXACT_DETERMINISTIC_MATCH`)
  - Batch-size / KV-cache float drift classification (`KV_BATCH_FLOAT_DRIFT`, 0% false slash)
  - Asymmetric batch stress probing (`batch=1` vs `batch=4`)
  - Cross-quantization calibration (`IQ4_NL` vs `Q8_0`) vs strict weight-pin slashing
  - Stealth model substitution detection (100% catch rate + exact `t*` & `margin_gap_mn`)
  - Chat-template pin mismatch & `reasoning_budget` overflow/truncation detection
  - Fallback behavior when live endpoints omit `logprobs`
  - Analytical (`erfc`) + empirical false-slash probability (`0.00%` at `eps_tie_mn=250`)
  - Live-endpoint CLI mode (`--slot-a URL --slot-b URL`) and `--self-test` subprocesses
  - Pure stdlib AST check & zero `__pycache__` hygiene check
"""
from __future__ import annotations

import ast
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import kv_determinism as kvd  # noqa: E402


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestCanonicalConfigAndHelpers(unittest.TestCase):
    def test_canonical_decoding_config_validation_and_fingerprint(self) -> None:
        iq4 = kvd.CANONICAL_MODEL_PROFILES["inkling-iq4"]
        cfg = kvd.CanonicalDecodingConfig(
            temperature=0.0,
            top_k=1,
            top_p=1.0,
            seed=42,
            max_tokens=128,
            reasoning_budget=0,
            chat_template_sha256=iq4["chat_template_sha256"],
            model_weights_sha256=iq4["model_weights_sha256"],
        )
        ok, errs = cfg.validate(require_pins=True)
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])
        fp1 = cfg.config_fingerprint_sha256()
        fp2 = cfg.config_fingerprint_sha256()
        self.assertEqual(len(fp1), 64)
        self.assertEqual(fp1, fp2)

        payload = cfg.to_openai_payload([{"role": "user", "content": "hi"}], iq4["model_id"])
        self.assertEqual(payload["temperature"], 0.0)
        self.assertEqual(payload["top_k"], 1)
        self.assertEqual(payload["seed"], 42)
        self.assertEqual(payload["reasoning_budget"], 0)
        self.assertTrue(payload["logprobs"])
        self.assertEqual(payload["p4i_pins"]["model_weights_sha256"], iq4["model_weights_sha256"])
        self.assertEqual(payload["p4i_pins"]["chat_template_sha256"], iq4["chat_template_sha256"])

        # Changing reasoning_budget changes canonical fingerprint
        cfg_rb = kvd.CanonicalDecodingConfig(
            reasoning_budget=512,
            chat_template_sha256=iq4["chat_template_sha256"],
            model_weights_sha256=iq4["model_weights_sha256"],
        )
        self.assertTrue(cfg_rb.validate()[0])
        self.assertNotEqual(fp1, cfg_rb.config_fingerprint_sha256())

        # Invalid non-canonical configurations must fail closed
        bad_cases = [
            kvd.CanonicalDecodingConfig(temperature=0.7),
            kvd.CanonicalDecodingConfig(temperature=float("nan")),
            kvd.CanonicalDecodingConfig(top_k=40),
            kvd.CanonicalDecodingConfig(top_p=0.9),
            kvd.CanonicalDecodingConfig(seed=-1),
            kvd.CanonicalDecodingConfig(reasoning_budget=-5),
            kvd.CanonicalDecodingConfig(model_weights_sha256="not-a-sha256"),
            kvd.CanonicalDecodingConfig(chat_template_sha256="abcd"),
        ]
        for bad in bad_cases:
            ok_bad, errs_bad = bad.validate(require_pins=True)
            self.assertFalse(ok_bad)
            self.assertGreater(len(errs_bad), 0)

    def test_milli_nat_conversion_and_url_normalization(self) -> None:
        self.assertEqual(kvd.nats_to_milli_nats(0.0), 0)
        self.assertEqual(kvd.nats_to_milli_nats(-0.250), -250)
        self.assertEqual(kvd.nats_to_milli_nats(-1.2346), -1235)
        with self.assertRaises(ValueError):
            kvd.nats_to_milli_nats(float("nan"))
        with self.assertRaises(ValueError):
            kvd.nats_to_milli_nats(float("-inf"))
        with self.assertRaises(ValueError):
            kvd.nats_to_milli_nats(True)

        self.assertEqual(
            kvd.normalize_openai_base_url("http://127.0.0.1:8081"),
            ("http://127.0.0.1:8081", "http://127.0.0.1:8081/v1"),
        )
        self.assertEqual(
            kvd.normalize_openai_base_url("http://127.0.0.1:8081/v1/"),
            ("http://127.0.0.1:8081", "http://127.0.0.1:8081/v1"),
        )
        self.assertEqual(
            kvd.normalize_openai_base_url("http://127.0.0.1:8081/v1/chat/completions"),
            ("http://127.0.0.1:8081", "http://127.0.0.1:8081/v1"),
        )
        with self.assertRaises(ValueError):
            kvd.normalize_openai_base_url("ftp://127.0.0.1:8081")


class TestCrossSlotMockE2E(unittest.TestCase):
    def setUp(self) -> None:
        iq4 = kvd.CANONICAL_MODEL_PROFILES["inkling-iq4"]
        self.cfg_iq4 = kvd.CanonicalDecodingConfig(
            temperature=0.0,
            top_k=1,
            top_p=1.0,
            seed=42,
            max_tokens=32,
            reasoning_budget=0,
            chat_template_sha256=iq4["chat_template_sha256"],
            model_weights_sha256=iq4["model_weights_sha256"],
        )

    def test_exact_same_weights_concurrent_reproducibility(self) -> None:
        with (
            kvd.MockOpenAISlotServer(slot_name="slot-a", mode="exact") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="slot-b", mode="exact") as slot_b,
        ):
            report = kvd.run_cross_slot_suite(
                slot_a.base_url,
                slot_b.base_url,
                self.cfg_iq4,
                eps_tie_mn=250,
                concurrency=4,
                require_slot_attestation=True,
            )
            self.assertEqual(report["overall_verdict"], kvd.VERDICT_EXACT_MATCH)
            self.assertFalse(report["should_slash"])
            self.assertTrue(report["pins_verified_by_slots"])
            self.assertEqual(report["summary"]["total_trials"], 20)
            self.assertEqual(report["summary"]["exact_token_match_trials"], 20)
            self.assertEqual(report["summary"]["exact_token_match_bps"], 10_000)
            self.assertEqual(report["summary"]["max_margin_gap_mn"], 0)
            self.assertEqual(report["summary"]["max_prefix_lp_drift_mn"], 0)
            self.assertEqual(report["false_slash_analysis"]["analytical_false_slash_formatted"], "0.00%")
            self.assertEqual(report["false_slash_analysis"]["empirical_false_slash_formatted"], "0.00%")
            # Confirm concurrent threads genuinely overlapped on the HTTP slots
            self.assertGreaterEqual(slot_a.max_observed_concurrency, 2)
            self.assertGreaterEqual(slot_b.max_observed_concurrency, 2)

    def test_kv_batch_float_drift_detected_with_zero_false_slashes(self) -> None:
        with (
            kvd.MockOpenAISlotServer(slot_name="batch-a", mode="kv_batch_drift") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="ref-b", mode="exact") as slot_b,
        ):
            report = kvd.run_cross_slot_suite(
                slot_a.base_url,
                slot_b.base_url,
                self.cfg_iq4,
                eps_tie_mn=250,
                concurrency=2,
                require_slot_attestation=True,
            )
            self.assertEqual(report["overall_verdict"], kvd.VERDICT_KV_BATCH_DRIFT)
            self.assertFalse(report["should_slash"])
            self.assertEqual(report["summary"]["slash_triggered_trials"], 0)
            self.assertGreater(report["summary"]["max_prefix_lp_drift_mn"], 0)
            self.assertLessEqual(report["summary"]["max_margin_gap_mn"], 250)
            self.assertEqual(report["false_slash_analysis"]["empirical_false_slash_formatted"], "0.00%")
            self.assertEqual(report["false_slash_analysis"]["analytical_false_slash_formatted"], "0.00%")

            # Must include both token-exact numeric-jitter trials and near-tie flip trials
            exact_count = report["summary"]["exact_token_match_trials"]
            self.assertGreater(exact_count, 0)
            self.assertLess(exact_count, report["summary"]["total_trials"])
            for tr in report["trials"]:
                self.assertEqual(tr["verdict"], kvd.VERDICT_KV_BATCH_DRIFT)
                self.assertFalse(tr["should_slash"])
                if tr["first_divergent_index"] is not None:
                    self.assertTrue(tr["claimed_in_topk_b"])
                    self.assertLessEqual(tr["margin_gap_mn"], 250)

            # Asymmetric batch-size stress probe (B=1 vs B=4)
            stress = kvd.run_batch_size_drift_probe(
                slot_a.base_url,
                slot_b.base_url,
                self.cfg_iq4,
                batch_size_a=1,
                batch_size_b=4,
                eps_tie_mn=250,
            )
            self.assertEqual(stress["overall_verdict"], kvd.VERDICT_KV_BATCH_DRIFT)
            self.assertFalse(stress["should_slash"])
            self.assertEqual(stress["concurrency"], 1)
            self.assertEqual(stress["concurrency_b"], 4)

    def test_cross_quantization_calibration_vs_strict_pin_enforcement(self) -> None:
        iq4 = kvd.CANONICAL_MODEL_PROFILES["inkling-iq4"]
        q8 = kvd.CANONICAL_MODEL_PROFILES["inkling-q8"]
        with (
            kvd.MockOpenAISlotServer(
                slot_name="iq4",
                mode="quant_iq4_vs_q8",
                model_id=iq4["model_id"],
                quantization="IQ4_NL",
                model_weights_sha256=iq4["model_weights_sha256"],
            ) as slot_iq4,
            kvd.MockOpenAISlotServer(
                slot_name="q8",
                mode="exact",
                model_id=q8["model_id"],
                quantization="Q8_0",
                model_weights_sha256=q8["model_weights_sha256"],
            ) as slot_q8,
        ):
            # Calibration mode allows cross-quant comparison to measure drift
            cal = kvd.run_cross_slot_suite(
                slot_iq4.base_url,
                slot_q8.base_url,
                self.cfg_iq4,
                eps_tie_mn=250,
                allow_cross_quant=True,
            )
            self.assertEqual(cal["overall_verdict"], kvd.VERDICT_QUANT_DRIFT)
            self.assertFalse(cal["should_slash"])
            self.assertGreater(cal["summary"]["estimated_sigma_drift_mn"], 10.0)

            # Strict Same-As-Advertised mode catches weight-hash mismatch immediately
            strict = kvd.run_cross_slot_suite(
                slot_iq4.base_url,
                slot_q8.base_url,
                self.cfg_iq4,
                eps_tie_mn=250,
                allow_cross_quant=False,
            )
            self.assertEqual(strict["overall_verdict"], kvd.VERDICT_PIN_MISMATCH)
            self.assertTrue(strict["should_slash"])

    def test_stealth_model_substitution_caught_100_percent(self) -> None:
        with (
            kvd.MockOpenAISlotServer(slot_name="cheater-a", mode="model_substitution") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="honest-b", mode="exact") as slot_b,
        ):
            report = kvd.run_cross_slot_suite(
                slot_a.base_url,
                slot_b.base_url,
                self.cfg_iq4,
                eps_tie_mn=250,
                concurrency=2,
            )
            self.assertEqual(report["overall_verdict"], kvd.VERDICT_MODEL_SUBSTITUTION)
            self.assertTrue(report["should_slash"])
            self.assertEqual(report["summary"]["slash_triggered_trials"], report["summary"]["total_trials"])
            self.assertGreater(report["summary"]["max_margin_gap_mn"], 2000)
            for tr in report["trials"]:
                self.assertEqual(tr["verdict"], kvd.VERDICT_MODEL_SUBSTITUTION)
                self.assertTrue(tr["should_slash"])
                self.assertEqual(tr["first_divergent_index"], 2)
                self.assertGreater(tr["margin_gap_mn"], 2000)

    def test_chat_template_pin_mismatch_caught(self) -> None:
        bad_template_sha = "f" * 64
        with (
            kvd.MockOpenAISlotServer(
                slot_name="bad-template-a",
                mode="exact",
                chat_template_sha256=bad_template_sha,
            ) as slot_a,
            kvd.MockOpenAISlotServer(slot_name="honest-b", mode="exact") as slot_b,
        ):
            report = kvd.run_cross_slot_suite(slot_a.base_url, slot_b.base_url, self.cfg_iq4)
            self.assertEqual(report["overall_verdict"], kvd.VERDICT_PIN_MISMATCH)
            self.assertTrue(report["should_slash"])
            self.assertIn("template_sha256_mismatch", report["trials"][0]["reason"])

    def test_reasoning_budget_honest_overflow_and_truncation(self) -> None:
        qwen36 = kvd.CANONICAL_MODEL_PROFILES["qwen36-35b-a3b"]
        cfg_rb = kvd.CanonicalDecodingConfig(
            temperature=0.0,
            top_k=1,
            top_p=1.0,
            seed=42,
            max_tokens=32,
            reasoning_budget=512,
            chat_template_sha256=qwen36["chat_template_sha256"],
            model_weights_sha256=qwen36["model_weights_sha256"],
        )
        common_kw = dict(
            model_id=qwen36["model_id"],
            quantization=qwen36["quantization"],
            model_weights_sha256=qwen36["model_weights_sha256"],
            chat_template_sha256=qwen36["chat_template_sha256"],
        )

        # Honest reasoning_budget=512 pair matches cleanly
        with (
            kvd.MockOpenAISlotServer(slot_name="rb-a", mode="exact", **common_kw) as a,
            kvd.MockOpenAISlotServer(slot_name="rb-b", mode="exact", **common_kw) as b,
        ):
            rep_ok = kvd.run_cross_slot_suite(a.base_url, b.base_url, cfg_rb)
            self.assertEqual(rep_ok["overall_verdict"], kvd.VERDICT_EXACT_MATCH)
            self.assertFalse(rep_ok["should_slash"])
            self.assertGreater(rep_ok["trials"][0]["reasoning_tokens_a"], 0)
            self.assertLessEqual(rep_ok["trials"][0]["reasoning_tokens_a"], 512)

        # Overflow (> 512) is caught and slashable
        with (
            kvd.MockOpenAISlotServer(slot_name="rb-over", mode="reasoning_budget_violation", **common_kw) as a,
            kvd.MockOpenAISlotServer(slot_name="rb-b", mode="exact", **common_kw) as b,
        ):
            rep_over = kvd.run_cross_slot_suite(a.base_url, b.base_url, cfg_rb)
            self.assertEqual(rep_over["overall_verdict"], kvd.VERDICT_BUDGET_VIOLATION)
            self.assertTrue(rep_over["should_slash"])

        # Truncation (0 reasoning tokens when honest verifier emitted > 0) is caught
        with (
            kvd.MockOpenAISlotServer(slot_name="rb-trunc", mode="reasoning_budget_truncated", **common_kw) as a,
            kvd.MockOpenAISlotServer(slot_name="rb-b", mode="exact", **common_kw) as b,
        ):
            rep_trunc = kvd.run_cross_slot_suite(a.base_url, b.base_url, cfg_rb)
            self.assertEqual(rep_trunc["overall_verdict"], kvd.VERDICT_BUDGET_VIOLATION)
            self.assertTrue(rep_trunc["should_slash"])

        # Budget == 0 overflow is also caught
        with (
            kvd.MockOpenAISlotServer(slot_name="rb-zero-over", mode="reasoning_budget_violation") as a,
            kvd.MockOpenAISlotServer(slot_name="rb-zero-b", mode="exact") as b,
        ):
            rep_z = kvd.run_cross_slot_suite(a.base_url, b.base_url, self.cfg_iq4)
            self.assertEqual(rep_z["overall_verdict"], kvd.VERDICT_BUDGET_VIOLATION)
            self.assertTrue(rep_z["should_slash"])

    def test_non_deterministic_slot_and_omit_logprobs_fallback(self) -> None:
        # Non-deterministic slot ignoring fixed seed
        with (
            kvd.MockOpenAISlotServer(slot_name="nondet-a", mode="non_deterministic") as a,
            kvd.MockOpenAISlotServer(slot_name="det-b", mode="exact") as b,
        ):
            rep = kvd.run_cross_slot_suite(a.base_url, b.base_url, self.cfg_iq4, concurrency=2)
            self.assertEqual(rep["overall_verdict"], kvd.VERDICT_MODEL_SUBSTITUTION)
            self.assertTrue(rep["should_slash"])

        # Fallback tokenization when live endpoint omits `logprobs`
        with (
            kvd.MockOpenAISlotServer(slot_name="nolp-a", mode="exact", omit_logprobs=True) as a,
            kvd.MockOpenAISlotServer(slot_name="nolp-b", mode="exact", omit_logprobs=True) as b,
        ):
            rep_exact = kvd.run_cross_slot_suite(a.base_url, b.base_url, self.cfg_iq4)
            self.assertEqual(rep_exact["overall_verdict"], kvd.VERDICT_EXACT_MATCH)
            self.assertFalse(rep_exact["should_slash"])

        with (
            kvd.MockOpenAISlotServer(slot_name="nolp-sub", mode="model_substitution", omit_logprobs=True) as a,
            kvd.MockOpenAISlotServer(slot_name="nolp-b", mode="exact", omit_logprobs=True) as b,
        ):
            rep_sub = kvd.run_cross_slot_suite(a.base_url, b.base_url, self.cfg_iq4)
            self.assertEqual(rep_sub["overall_verdict"], kvd.VERDICT_MODEL_SUBSTITUTION)
            self.assertTrue(rep_sub["should_slash"])

    def test_non_canonical_config_and_missing_attestation_gates(self) -> None:
        bad_cfg = kvd.CanonicalDecodingConfig(temperature=0.6, top_k=1)
        with (
            kvd.MockOpenAISlotServer(slot_name="a", mode="exact") as a,
            kvd.MockOpenAISlotServer(slot_name="b", mode="exact") as b,
        ):
            rep = kvd.run_cross_slot_suite(a.base_url, b.base_url, bad_cfg)
            self.assertEqual(rep["overall_verdict"], kvd.VERDICT_CONFIG_NON_CANONICAL)
            self.assertFalse(rep["canonical_config_ok"])
            self.assertFalse(rep["should_slash"])

        # Missing slot attestation fails closed when require_slot_attestation=True
        tok = [kvd.TokenLogprob(token="ok", logprob_mn=-10, top_logprobs_mn=(("ok", -10), ("no", -3000)))]
        c_a = kvd.SlotCompletion("a", "p", 0, 1, "ok", kvd.sha256_hex(b"ok"), tok, True)
        c_b = kvd.SlotCompletion("b", "p", 0, 1, "ok", kvd.sha256_hex(b"ok"), tok, True)
        cmp_strict = kvd.compare_slot_completions(c_a, c_b, self.cfg_iq4, require_slot_attestation=True)
        self.assertEqual(cmp_strict.verdict, kvd.VERDICT_PIN_MISMATCH)
        self.assertTrue(cmp_strict.should_slash)
        self.assertFalse(cmp_strict.pins_verified_by_slots)

        cmp_relaxed = kvd.compare_slot_completions(c_a, c_b, self.cfg_iq4, require_slot_attestation=False)
        self.assertEqual(cmp_relaxed.verdict, kvd.VERDICT_EXACT_MATCH)
        self.assertFalse(cmp_relaxed.pins_verified_by_slots)


class TestFalseSlashProbabilityAndSweep(unittest.TestCase):
    def test_analytical_false_slash_math(self) -> None:
        # Zero tolerance with non-zero KV float drift -> 100.00% false slash
        f0 = kvd.compute_false_slash_probability(eps_tie_mn=0, sigma_drift_mn=20.0, sequence_length=256)
        self.assertEqual(f0.analytical_false_slash_formatted, "100.00%")

        # Overly tight eps_tie_mn=50 with sigma=20 -> non-trivial false-slash risk
        f50 = kvd.compute_false_slash_probability(eps_tie_mn=50, sigma_drift_mn=20.0, sequence_length=256)
        self.assertGreater(f50.analytical_false_slash_prob, 0.5)

        # Canonical eps_tie_mn=250 with sigma=20 over T=256 -> strictly 0.00%
        f250 = kvd.compute_false_slash_probability(eps_tie_mn=250, sigma_drift_mn=20.0, sequence_length=256)
        self.assertEqual(f250.z_score, 12.5)
        self.assertLess(f250.analytical_false_slash_prob, 1e-20)
        self.assertEqual(f250.analytical_false_slash_formatted, "0.00%")

        # Even across T=4096 with cross-GPU sigma=35 mn, eps_tie_mn=250 gives 0.00%
        f_long = kvd.compute_false_slash_probability(eps_tie_mn=250, sigma_drift_mn=35.0, sequence_length=4096)
        self.assertEqual(f_long.analytical_false_slash_formatted, "0.00%")

    def test_offline_mock_suite_and_eps_sweep(self) -> None:
        report = kvd.run_offline_mock_suite(eps_tie_mn=250, concurrency=2)
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["honest_false_slashes"], 0)
        self.assertEqual(report["substitution_caught"], report["substitution_trials"])
        self.assertEqual(report["false_slash_analysis"]["empirical_false_slash_formatted"], "0.00%")
        self.assertEqual(report["false_slash_analysis"]["analytical_false_slash_formatted"], "0.00%")

        sweep_by_eps = {row["eps_tie_mn"]: row for row in report["eps_tie_sweep"]["sweep"]}
        # Naive eps=0 must false-slash honest KV-drift trials!
        self.assertGreater(sweep_by_eps[0]["honest_false_slashes"], 0)
        # Canonical eps=250 achieves 0.00% false-slash AND 100% substitution catch!
        self.assertEqual(sweep_by_eps[250]["honest_false_slashes"], 0)
        self.assertEqual(sweep_by_eps[250]["empirical_false_slash_formatted"], "0.00%")
        self.assertEqual(sweep_by_eps[250]["analytical_false_slash_formatted"], "0.00%")
        self.assertEqual(sweep_by_eps[250]["substitution_catch_pct"], 100.0)


class TestCLISubprocessAndHygiene(unittest.TestCase):
    def test_cli_live_mode_and_self_test(self) -> None:
        script = str(HERE / "kv_determinism.py")

        # 1. --self-test --json
        proc_self = subprocess.run(
            [sys.executable, "-B", script, "--self-test", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_self.returncode, 0, proc_self.stderr)
        data_self = json.loads(proc_self.stdout)
        self.assertTrue(data_self["all_passed"])
        self.assertEqual(data_self["false_slash_analysis"]["analytical_false_slash_formatted"], "0.00%")

        # 2. Live CLI mode: --slot-a URL --slot-b URL (honest exact + json-out)
        with (
            kvd.MockOpenAISlotServer(slot_name="cli-a", mode="exact") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="cli-b", mode="exact") as slot_b,
            tempfile.TemporaryDirectory() as tmpdir,
        ):
            out_path = Path(tmpdir) / "report.json"
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "--slot-a",
                    slot_a.base_url,
                    "--slot-b",
                    slot_b.base_url,
                    "--concurrency",
                    "2",
                    "--require-slot-attestation",
                    "--json",
                    "--json-out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            live_ok = json.loads(proc_ok.stdout)
            self.assertEqual(live_ok["overall_verdict"], kvd.VERDICT_EXACT_MATCH)
            self.assertTrue(out_path.exists())
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["overall_verdict"], kvd.VERDICT_EXACT_MATCH)

        # 3. Live CLI mode: KV drift returns rc=0 (no slash)
        with (
            kvd.MockOpenAISlotServer(slot_name="cli-drift-a", mode="kv_batch_drift") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="cli-ref-b", mode="exact") as slot_b,
        ):
            proc_drift = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "--slot-a",
                    slot_a.base_url,
                    "--slot-b",
                    slot_b.base_url,
                    "--eps-tie-mn",
                    "250",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_drift.returncode, 0, proc_drift.stderr)
            live_drift = json.loads(proc_drift.stdout)
            self.assertEqual(live_drift["overall_verdict"], kvd.VERDICT_KV_BATCH_DRIFT)
            self.assertFalse(live_drift["should_slash"])

        # 4. Live CLI mode: Stealth model substitution returns rc=2 (slash!)
        with (
            kvd.MockOpenAISlotServer(slot_name="cli-cheat-a", mode="model_substitution") as slot_a,
            kvd.MockOpenAISlotServer(slot_name="cli-ref-b", mode="exact") as slot_b,
        ):
            proc_sub = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "--slot-a",
                    slot_a.base_url,
                    "--slot-b",
                    slot_b.base_url,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sub.returncode, 2, proc_sub.stderr)
            live_sub = json.loads(proc_sub.stdout)
            self.assertEqual(live_sub["overall_verdict"], kvd.VERDICT_MODEL_SUBSTITUTION)
            self.assertTrue(live_sub["should_slash"])

        # 5. Live CLI mode: Unreachable slot returns rc=1 (`SLOT_ERROR`)
        dead_port = _unused_loopback_port()
        proc_err = subprocess.run(
            [
                sys.executable,
                "-B",
                script,
                "--slot-a",
                f"http://127.0.0.1:{dead_port}/v1",
                "--slot-b",
                f"http://127.0.0.1:{dead_port}/v1",
                "--timeout-sec",
                "1.5",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_err.returncode, 1, proc_err.stderr)
        live_err = json.loads(proc_err.stdout)
        self.assertEqual(live_err["overall_verdict"], kvd.VERDICT_SLOT_ERROR)

    def test_pure_stdlib_imports_and_no_pycache(self) -> None:
        src = (HERE / "kv_determinism.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        non_stdlib = sorted(m for m in imported if m not in sys.stdlib_module_names)
        self.assertEqual(non_stdlib, [], f"Non-stdlib imports detected: {non_stdlib}")

        pycache_dirs = list(HERE.rglob("__pycache__"))
        pyc_files = list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_dirs, [], f"Unexpected __pycache__ directories: {pycache_dirs}")
        self.assertEqual(pyc_files, [], f"Unexpected .pyc files: {pyc_files}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
