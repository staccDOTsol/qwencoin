#!/usr/bin/env python3
"""Comprehensive Verification Suite for `p4i/v2` Full-Stack Chaos Simulator.

Pure Python 3 standard library test runner. Execute with:
    python -B test_chaos_simulator.py
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import chaos_simulator as cs  # noqa: E402


class TestP4IChaosSimulator(unittest.TestCase):
    """End-to-end chaos, partition, reorg, economic, and cryptographic defense tests."""

    def test_01_full_50_job_12_peer_chaos_run_seed_42(self) -> None:
        report = cs.run_chaos_simulation(seed=42, num_jobs=50)
        topo = report["topology"]
        jobs = report["jobs"]
        acc = report["accounting"]
        flt = report["fault_injections"]
        inv = report["security_invariants"]

        # 1. Exact 12-peer, 4-model-family topology
        self.assertEqual(topo["total_peers"], 12)
        self.assertEqual(
            topo["model_families"],
            ["Inkling-IQ4", "Qwen3-4B", "Qwen3.5-9B", "Ergo-MXFP4"],
        )
        for fam in cs.MODEL_FAMILIES:
            self.assertEqual(topo["peers_per_primary_family"][fam], 3)
            self.assertGreaterEqual(jobs["jobs_by_family"][fam], 10)
        self.assertEqual(topo["honest_peer_count"], 7)
        self.assertEqual(topo["cheater_peer_count"], 3)
        self.assertEqual(topo["copycat_peer_count"], 1)
        self.assertEqual(topo["griefer_peer_count"], 1)

        # 2. All 50 jobs settled canonically with zero leftover escrow or reveal locks
        self.assertEqual(jobs["total_jobs"], 50)
        self.assertEqual(jobs["unresolved_jobs"], 0)
        self.assertEqual(
            jobs["settled_match"] + jobs["settled_slashed_cheater"] + jobs["settled_grief_refunded"],
            50,
        )
        self.assertEqual(acc["escrow_remaining_sats"], 0)
        self.assertEqual(acc["reveal_locks_remaining_sats"], 0)

        # 3. Exact supply_drift == 0 on EVERY SINGLE TICK
        self.assertEqual(acc["initial_supply_sats"], acc["final_supply_sats"])
        self.assertEqual(acc["final_supply_drift_sats"], 0)
        self.assertEqual(acc["max_abs_supply_drift_sats"], 0)
        self.assertTrue(acc["zero_drift_every_tick"])
        self.assertGreater(acc["ticks_audited"], 100)
        self.assertGreaterEqual(acc["min_bucket_balance_sats"], 0)
        self.assertGreater(acc["total_burned_sats"], 0)

        # 4. 2 temporary network partitions injected, delayed real traffic, healed cleanly
        self.assertEqual(flt["partitions_injected"], 2)
        self.assertEqual(flt["partitions_healed"], 2)
        self.assertGreater(flt["packets_delayed_during_partitions"], 0)
        self.assertEqual(
            flt["packets_healed_from_partitions"],
            flt["packets_delayed_during_partitions"],
        )
        self.assertEqual(len(flt["partition_history"]), 2)
        for prec in flt["partition_history"]:
            self.assertTrue(prec["healed"])
            self.assertGreater(prec["packets_quarantined"], 0)
        self.assertEqual(inv["false_slashes_during_partitions"], 0)

        # 5. 1 two-block chain reorg injected and cleanly re-anchored
        self.assertEqual(flt["reorgs_injected"], 1)
        self.assertEqual(flt["reorg_depth_blocks"], 2)
        self.assertEqual(len(flt["orphaned_block_hashes"]), 2)
        self.assertGreaterEqual(len(flt["reorg_reanchored_jobs"]), 1)
        self.assertEqual(report["chain_tip"]["orphaned_blocks_total"], 2)
        self.assertEqual(inv["false_slashes_from_reorg"], 0)

        # 6. 100% cheater slashing (3/3) & 100% buyer refund
        self.assertEqual(flt["cheaters_attempted"], 3)
        self.assertEqual(flt["cheaters_slashed"], 3)
        self.assertEqual(flt["cheater_slash_rate_bps"], 10_000)
        self.assertGreater(flt["buyer_refund_due_sats"], 0)
        self.assertEqual(flt["buyer_refund_paid_sats"], flt["buyer_refund_due_sats"])
        self.assertEqual(flt["buyer_refund_rate_bps"], 10_000)
        self.assertTrue(inv["cheater_slashing_100pct"])
        self.assertTrue(inv["buyer_refund_100pct"])

        # 7. Lazy copycat caught & slashed + Commit-without-reveal griefer forfeited
        self.assertGreaterEqual(flt["copycat_attacks_attempted"], 1)
        self.assertEqual(flt["copycat_attacks_caught"], flt["copycat_attacks_attempted"])
        self.assertTrue(inv["copycat_caught_and_slashed"])
        self.assertGreaterEqual(flt["grief_attacks_attempted"], 1)
        self.assertEqual(flt["grief_attacks_forfeited"], flt["grief_attacks_attempted"])
        self.assertTrue(inv["griefer_reveal_bond_forfeited"])

        # 8. Cross-hardware near-tie flips accepted without false slashes
        self.assertGreaterEqual(jobs["cross_hardware_tie_flips_accepted"], 1)

        # 9. Positive net ROI for honest verifiers/challengers; negative ROI for all adversaries
        self.assertGreater(inv["honest_verifier_challenger_net_roi_sats"], 0)
        self.assertGreater(inv["honest_verifier_challenger_roi_bps"], 0)
        self.assertTrue(inv["honest_verifier_challenger_positive_roi"])
        self.assertTrue(inv["adversaries_all_negative_net_roi"])

        # 10. Zero false slashes of honest peers; all 7 honest peers keep 100% bond intact
        self.assertEqual(inv["honest_peers_false_slashes"], 0)
        for p in report["peers"]:
            if p["behavior"] == cs.BEHAVIOR_HONEST:
                self.assertEqual(p["status"], "ACTIVE")
                self.assertEqual(p["final_bond_sats"], p["initial_bond_sats"])
                self.assertEqual(p["slashed_sats"], 0)
                self.assertEqual(p["forfeited_reveal_sats"], 0)
                self.assertGreater(p["verifier_challenger_net_roi_sats"], 0)
            elif p["behavior"] in (cs.BEHAVIOR_MODEL_SUBSTITUTOR, cs.BEHAVIOR_LAZY_COPYCAT):
                self.assertEqual(p["status"], "SLASHED")
                self.assertEqual(p["final_bond_sats"], 0)
                self.assertLess(p["overall_net_roi_sats"], 0)
            else:
                self.assertGreaterEqual(p["forfeited_reveal_sats"], cs.REVEAL_BOND_SATS)
                self.assertLess(p["overall_net_roi_sats"], 0)

        self.assertTrue(inv["all_invariants_passed"])

    def test_02_bit_for_bit_determinism(self) -> None:
        r1 = cs.run_chaos_simulation(seed=42, num_jobs=50)
        r2 = cs.run_chaos_simulation(seed=42, num_jobs=50)
        self.assertEqual(r1["transcript_sha256"], r2["transcript_sha256"])
        self.assertEqual(r1, r2)

        r3 = cs.run_chaos_simulation(seed=99, num_jobs=50)
        self.assertNotEqual(r1["transcript_sha256"], r3["transcript_sha256"])
        self.assertTrue(r3["security_invariants"]["all_invariants_passed"])

    def test_03_multi_seed_chaos_stress_sweep(self) -> None:
        seeds = (1, 7, 19, 42, 77, 101, 256, 512, 2026, 9999)
        for seed in seeds:
            with self.subTest(seed=seed):
                rep = cs.run_chaos_simulation(seed=seed, num_jobs=50)
                inv = rep["security_invariants"]
                acc = rep["accounting"]
                flt = rep["fault_injections"]
                self.assertTrue(inv["all_invariants_passed"], f"seed={seed} failed invariants")
                self.assertEqual(acc["max_abs_supply_drift_sats"], 0)
                self.assertTrue(acc["zero_drift_every_tick"])
                self.assertEqual(inv["honest_peers_false_slashes"], 0)
                self.assertEqual(flt["cheater_slash_rate_bps"], 10_000)
                self.assertEqual(flt["buyer_refund_rate_bps"], 10_000)
                self.assertEqual(flt["partitions_healed"], 2)
                self.assertEqual(flt["reorg_depth_blocks"], 2)

    def test_04_sealed_commit_reveal_and_copycat_defenses(self) -> None:
        pub = cs.sha256_hex(b"peer-pub")
        salt = "aa" * 16
        text = "verified circuit anchor quorum"
        out_sha = cs.sha256_hex(text.encode("utf-8"))
        lps = [-20, -30, -25, -18]
        lp_root = cs.compute_logprob_root(lps)
        c_hash = cs.compute_commit_hash(
            job_id="job-unit",
            pubkey_hex=pub,
            salt_hex=salt,
            output_sha256=out_sha,
            logprob_root=lp_root,
        )
        commit_env = {
            "v": cs.P4I_V2_VERSION,
            "op": "commit",
            "job_id": "job-unit",
            "pubkey_hex": pub,
            "commit_hash": c_hash,
            "phase_seq": 1,
            "envelope_id": cs.sha256_hex(b"commit-1"),
        }
        reveal_env = {
            "v": cs.P4I_V2_VERSION,
            "op": "reveal",
            "job_id": "job-unit",
            "pubkey_hex": pub,
            "commit_envelope_id": commit_env["envelope_id"],
            "salt_hex": salt,
            "output_text": text,
            "output_sha256": out_sha,
            "logprob_checkpoints": lps,
            "logprob_root": lp_root,
            "phase_seq": 2,
            "envelope_id": cs.sha256_hex(b"reveal-1"),
        }

        # Valid pair passes
        ok, reason = cs.verify_commit_reveal_pair(commit_env, reveal_env)
        self.assertTrue(ok, reason)

        # Missing reveal -> COMMIT_WITHOUT_REVEAL_FORFEIT
        ok_m, reason_m = cs.verify_commit_reveal_pair(commit_env, None)
        self.assertFalse(ok_m)
        self.assertEqual(reason_m, "COMMIT_WITHOUT_REVEAL_FORFEIT")

        # Copycat swaps reveal text after committing blind hash -> COMMIT_REVEAL_HASH_MISMATCH
        swapped = dict(reveal_env)
        swapped["output_text"] = "copied worker output text"
        swapped["output_sha256"] = cs.sha256_hex(swapped["output_text"].encode("utf-8"))
        ok_s, reason_s = cs.verify_commit_reveal_pair(commit_env, swapped)
        self.assertFalse(ok_s)
        self.assertEqual(reason_s, "COMMIT_REVEAL_HASH_MISMATCH")

        # Late commit after worker reveal -> COPYCAT_PHASE_ORDER_VIOLATION
        late_commit = dict(commit_env)
        late_commit["phase_seq"] = 2
        late_commit["envelope_id"] = cs.sha256_hex(b"commit-late")
        late_reveal = dict(reveal_env)
        late_reveal["commit_envelope_id"] = late_commit["envelope_id"]
        late_reveal["phase_seq"] = 3
        ok_ord, reason_ord = cs.enforce_sealed_commit_order([commit_env, late_commit], [reveal_env, late_reveal])
        self.assertFalse(ok_ord)
        self.assertEqual(reason_ord, "COPYCAT_PHASE_ORDER_VIOLATION")

    def test_05_dual_comparator_and_bisection_supermajority(self) -> None:
        # Cross-GPU near-tie flip within eps_tie_milli (180 <= 250) -> MATCH via logprob_margin
        res_tie = cs.compare_outputs_dual(
            "alpha beta gamma_alt delta",
            "alpha beta gamma delta",
            worker_logprobs_milli=[-20, -30, -210, -25],
            top1_logprobs_milli=[-20, -30, -30, -25],
            eps_tie_milli=250,
        )
        self.assertEqual(res_tie["verdict"], "MATCH")
        self.assertEqual(res_tie["match_mode"], "logprob_margin")
        self.assertEqual(res_tie["margin_gap_milli"], 180)

        # Model substitution divergence (gap 1800 > 250) -> MISMATCH with exact first_divergent_index
        res_sub = cs.compare_outputs_dual(
            "alpha beta surrogate_2 surrogate_3",
            "alpha beta gamma delta",
            worker_logprobs_milli=[-20, -30, -1830, -2100],
            top1_logprobs_milli=[-20, -30, -30, -25],
            eps_tie_milli=250,
        )
        self.assertEqual(res_sub["verdict"], "MISMATCH")
        self.assertEqual(res_sub["first_divergent_index"], 2)
        self.assertEqual(res_sub["claimed_token"], "surrogate_2")
        self.assertEqual(res_sub["true_top1_token"], "gamma")

        # Tie-breaker exact-integer >= 2/3 supermajority checks
        step = {"claimed_token": "surrogate_2", "eps_tie_milli": 250, "first_divergent_index": 2, "prefix_sha256": "0" * 64}
        v_fraud = cs.evaluate_bisection_committee(
            dispute_step=step,
            committee_votes=[
                {"observed_token": "gamma", "margin_gap_milli": 1800},
                {"observed_token": "gamma", "margin_gap_milli": 1750},
                {"observed_token": "surrogate_2", "margin_gap_milli": 0},
            ],
        )
        self.assertEqual(v_fraud["verdict"], "FRAUD_CONFIRMED")

        v_honest = cs.evaluate_bisection_committee(
            dispute_step=step,
            committee_votes=[
                {"observed_token": "surrogate_2", "margin_gap_milli": 0},
                {"observed_token": "other", "margin_gap_milli": 100},  # within eps_tie -> agrees
                {"observed_token": "gamma", "margin_gap_milli": 1800},
            ],
        )
        self.assertEqual(v_honest["verdict"], "WORKER_VINDICATED")

        v_split = cs.evaluate_bisection_committee(
            dispute_step=step,
            committee_votes=[
                {"observed_token": "gamma", "margin_gap_milli": 1800},
                {"observed_token": "surrogate_2", "margin_gap_milli": 0},
            ],
        )
        self.assertEqual(v_split["verdict"], "INCONCLUSIVE")

    def test_06_vrf_eligibility_ledger_and_reorg_primitives(self) -> None:
        specs = cs.build_model_specs()
        spec = specs["Inkling-IQ4"]
        w_pub = cs.sha256_hex(b"worker")
        v_pub = cs.sha256_hex(b"verifier")
        models = {"Inkling-IQ4": (spec.model_weights_sha256, spec.chat_template_sha256)}

        # Anti-self-verification & weight/template match
        self.assertEqual(
            cs.validate_peer_eligibility(
                worker_pubkey=w_pub,
                required_weights_sha256=spec.model_weights_sha256,
                required_template_sha256=spec.chat_template_sha256,
                verifier_pubkey=w_pub,
                verifier_supported_models=models,
                model_family="Inkling-IQ4",
            ),
            (False, "SELF_VERIFICATION_FORBIDDEN"),
        )
        self.assertEqual(
            cs.validate_peer_eligibility(
                worker_pubkey=w_pub,
                required_weights_sha256="deadbeef" * 8,
                required_template_sha256=spec.chat_template_sha256,
                verifier_pubkey=v_pub,
                verifier_supported_models=models,
                model_family="Inkling-IQ4",
            ),
            (False, "VERIFIER_WEIGHTS_MISMATCH"),
        )

        # Higher bond produces strictly lower (better) weighted VRF rank for same ticket
        t_low = cs.compute_vrf_ticket(
            anchor_block_hash="a" * 64,
            job_id="job-1",
            role="verifier",
            pubkey_hex=v_pub,
            bond_sats=100_000,
        )
        t_high = cs.compute_vrf_ticket(
            anchor_block_hash="a" * 64,
            job_id="job-1",
            role="verifier",
            pubkey_hex=v_pub,
            bond_sats=300_000,
        )
        self.assertLess(t_high["weighted_rank_int"], t_low["weighted_rank_int"])

        # Closed-system ledger rejects float/bool/overdraft/post-seal mint
        ledger = cs.ClosedSystemLedger()
        ledger.mint_genesis("alice", 1_000)
        ledger.seal_genesis()
        with self.assertRaises(RuntimeError):
            ledger.mint_genesis("alice", 1)
        with self.assertRaises(ValueError):
            ledger.transfer("alice", "bob", 1.5)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ledger.transfer("alice", "bob", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ledger.transfer("alice", "bob", 1_001)
        ledger.transfer("alice", "bob", 400)
        self.assertEqual(ledger.supply_drift_sats(), 0)
        self.assertEqual(ledger.balance_of("alice"), 600)
        self.assertEqual(ledger.balance_of("bob"), 400)

        # ChainState 2-block reorg
        chain = cs.ChainState(seed=42)
        b1 = chain.mine_next_block(10)
        b2 = chain.mine_next_block(20)
        b3 = chain.mine_next_block(30)
        reorg = chain.execute_two_block_reorg(35)
        self.assertEqual(reorg["reorg_depth_blocks"], 2)
        self.assertTrue(chain.is_canonical(b1.block_hash))
        self.assertFalse(chain.is_canonical(b2.block_hash))
        self.assertFalse(chain.is_canonical(b3.block_hash))
        self.assertEqual(chain.confirmations_of(b2.height, b2.block_hash), 0)
        self.assertEqual(chain.tip.height, 4)

    def test_07_zero_float_ast_and_pure_stdlib_and_hygiene(self) -> None:
        src_path = HERE / "chaos_simulator.py"
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(src_path))

        # 1. Verify ZERO float literals, ZERO float() calls, ZERO true-division (/) ops
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Forbidden float literal {node.value!r} at line {node.lineno}")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                self.fail(f"Forbidden float() call at line {node.lineno}")
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                self.fail(f"Forbidden true-division (/) operator at line {node.lineno}")

        # 2. Verify strictly Python standard library imports
        stdlib_names = set(sys.stdlib_module_names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib_names, f"Non-stdlib import: {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib_names, f"Non-stdlib import: {top}")

        # 3. Local hygiene check across all files in package directory
        self.assertFalse((HERE / "__pycache__").exists(), "__pycache__ must not exist")
        forbidden_patterns = (
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"[A-Za-z]:/Users/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
            re.compile("private" + "-qa", re.IGNORECASE),
        )
        for path in sorted(HERE.iterdir()):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), start=1):
                if path.name == "test_chaos_simulator.py" and "re.compile(" in line:
                    continue
                for pat in forbidden_patterns:
                    self.assertIsNone(
                        pat.search(line),
                        f"Hygiene violation in {path.name}:{idx} matching {pat.pattern}",
                    )

    def test_08_cli_json_smoke(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "chaos_simulator.py"), "--seed", "42", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
        cli_report = json.loads(proc.stdout)
        in_proc = cs.run_chaos_simulation(seed=42, num_jobs=50)
        self.assertTrue(cli_report["security_invariants"]["all_invariants_passed"])
        self.assertEqual(cli_report["transcript_sha256"], in_proc["transcript_sha256"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestP4IChaosSimulator)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
