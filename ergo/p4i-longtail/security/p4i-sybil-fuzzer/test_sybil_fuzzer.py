#!/usr/bin/env python3
"""Unit & Subprocess Verification Suite for `p4i-sybil-fuzzer` (10-Vector `p4i/v2` Attack Suite).

Verifies:
  - Positive control (honest `p4i/v2` consensus round settles cleanly with `supply_drift == 0`)
  - All 10 distinct adversarial vectors reject fail-closed with exact codes, statuses, slashing,
    buyer refund, and `supply_drift == 0`
  - CLI `--json` / `--out` execution and deterministic multi-seed runs
  - Strict 9-module crypto-poisoned subprocess (`hashlib`, `_hashlib`, `_sha256`, `_sha512`,
    `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` all poisoned to `None`)
  - Strict hygiene: zero secrets, zero hardcoded local paths, zero private repo names,
    zero `__pycache__`, and `candor_hygiene_gate.py --fail-on warn` = `PASS (0/0/0)`.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sybil_attack_fuzzer as saf  # noqa: E402


class TestP4ISybilAttackFuzzer(unittest.TestCase):
    fuzzer: saf.SybilAttackFuzzer
    report: saf.FuzzerReport
    by_id: dict[str, saf.AttackVectorResult]

    @classmethod
    def setUpClass(cls) -> None:
        cls.fuzzer = saf.SybilAttackFuzzer(seed=1337, trials_per_vector=3)
        cls.report = cls.fuzzer.run_all()
        cls.by_id = {v.vector_id: v for v in cls.report.vectors}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fuzzer.close()

    def test_00_positive_control_honest_baseline(self) -> None:
        pos = self.report.positive_control
        self.assertTrue(pos["passed"], msg=pos)
        self.assertEqual(pos["verdict"], "CONSENSUS_VERIFIED_SETTLED")
        self.assertEqual(pos["worker_payout_sats"], saf.DEFAULT_JOB_BOUNTY_SATS)
        self.assertEqual(pos["verifier_payout_sats"], saf.DEFAULT_VERIFIER_BOUNTY_SATS)
        self.assertEqual(pos["supply_drift"], 0)

    def test_01_vector_self_verification(self) -> None:
        res = self.by_id["V01_SELF_VERIFICATION"]
        self.assertEqual(res.vector_num, 1)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertEqual(res.http_status, 403)
        self.assertIn("SELF_VERIFICATION_FORBIDDEN", res.rejection_codes)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_02_vector_forged_model_weights(self) -> None:
        res = self.by_id["V02_FORGED_MODEL_WEIGHTS"]
        self.assertEqual(res.vector_num, 2)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("VERIFIER_WEIGHTS_MISMATCH", res.rejection_codes)
        self.assertIn("WORKER_WEIGHTS_MISMATCH", res.rejection_codes)
        self.assertIn("MODEL_SUBSTITUTION_SLASHED", res.rejection_codes)
        self.assertEqual(res.slashed_bond_sats, saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.buyer_refund_sats, saf.DEFAULT_JOB_BOUNTY_SATS + saf.DEFAULT_VERIFIER_BOUNTY_SATS)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_03_vector_silent_chat_template_swap(self) -> None:
        res = self.by_id["V03_SILENT_CHAT_TEMPLATE_SWAP"]
        self.assertEqual(res.vector_num, 3)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("VERIFIER_TEMPLATE_MISMATCH", res.rejection_codes)
        self.assertIn("CHAT_TEMPLATE_MISMATCH", res.rejection_codes)
        self.assertIn("TEMPLATE_DRIFT_REEXEC_MISMATCH", res.rejection_codes)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_04_vector_context_truncation(self) -> None:
        res = self.by_id["V04_CONTEXT_TRUNCATION"]
        self.assertEqual(res.vector_num, 4)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("CONTEXT_SHA256_MISMATCH", res.rejection_codes)
        self.assertIn("CONTEXT_TRUNCATION_SLASHED", res.rejection_codes)
        self.assertEqual(res.slashed_bond_sats, saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.buyer_refund_sats, saf.DEFAULT_JOB_BOUNTY_SATS + saf.DEFAULT_VERIFIER_BOUNTY_SATS)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_05_vector_lazy_copycat_verifier(self) -> None:
        res = self.by_id["V05_LAZY_COPYCAT_VERIFIER"]
        self.assertEqual(res.vector_num, 5)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("MISSING_SEALED_COMMIT", res.rejection_codes)
        self.assertIn("COPYCAT_PHASE_ORDER_VIOLATION", res.rejection_codes)
        self.assertIn("COMMIT_REVEAL_HASH_MISMATCH", res.rejection_codes)
        self.assertIn("COMMIT_REVEAL_PUBKEY_MISMATCH", res.rejection_codes)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_06_vector_commit_without_reveal_griefing(self) -> None:
        res = self.by_id["V06_COMMIT_WITHOUT_REVEAL_GRIEFING"]
        self.assertEqual(res.vector_num, 6)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("COMMIT_WITHOUT_REVEAL_FORFEIT", res.rejection_codes)
        self.assertEqual(res.slashed_bond_sats, 2 * saf.DEFAULT_REVEAL_BOND_SATS)
        self.assertEqual(res.buyer_refund_sats, saf.DEFAULT_JOB_BOUNTY_SATS + saf.DEFAULT_VERIFIER_BOUNTY_SATS)
        self.assertEqual(res.supply_drift, 0)

    def test_07_vector_replay_attack_409(self) -> None:
        res = self.by_id["V07_REPLAY_ATTACK_409"]
        self.assertEqual(res.vector_num, 7)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertEqual(res.http_status, 409)
        for expected_code in (
            "ENVELOPE_REPLAY_REJECTED",
            "ESCROW_REPLAY_REJECTED",
            "QWORK_REPLAY_REJECTED",
            "ZKAPI_REPLAY_REJECTED",
            "WALLET_CHALLENGE_REPLAY",
        ):
            self.assertIn(expected_code, res.rejection_codes)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_08_vector_sub_satoshi_conservation_drift(self) -> None:
        res = self.by_id["V08_SUB_SATOSHI_CONSERVATION_DRIFT"]
        self.assertEqual(res.vector_num, 8)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertIn("INVALID_EXACT_INTEGER", res.rejection_codes)
        self.assertIn("ZERO_SUM_CONSERVATION_VIOLATION", res.rejection_codes)
        self.assertIn("VIOLATION_VALUE_CONJURED", res.rejection_codes)
        self.assertIn("INSUFFICIENT_BALANCE", res.rejection_codes)
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_09_vector_forged_bip340_signature(self) -> None:
        res = self.by_id["V09_FORGED_BIP340_SIGNATURE"]
        self.assertEqual(res.vector_num, 9)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertEqual(res.http_status, 401)
        self.assertIn("INVALID_BIP340_SIGNATURE", res.rejection_codes)
        self.assertIn("ENVELOPE_ID_MISMATCH", res.rejection_codes)
        self.assertIn("MISSING_SIG_BIP340", res.rejection_codes)
        self.assertTrue(res.subchecks["ablate_round_breaks_bip340_verification"])
        self.assertEqual(res.mutations_rejected, res.mutations_tested)
        self.assertEqual(res.supply_drift, 0)

    def test_10_vector_collusion_caught_by_honest_challenger(self) -> None:
        res = self.by_id["V10_COLLUSION_CAUGHT_BY_HONEST_CHALLENGER"]
        self.assertEqual(res.vector_num, 10)
        self.assertTrue(res.rejected_fail_closed, msg=res.subchecks)
        self.assertEqual(len(res.slashed_peers), 2)
        self.assertEqual(res.slashed_bond_sats, 2 * saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.buyer_refund_sats, saf.DEFAULT_JOB_BOUNTY_SATS + saf.DEFAULT_VERIFIER_BOUNTY_SATS)
        self.assertEqual(res.challenger_bounty_sats, saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.slash_burn_sats, saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.details["cartel_net_pnl_sats"], -2 * saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.details["challenger_net_pnl_sats"], saf.DEFAULT_BOND_SATS)
        self.assertEqual(res.details["buyer_net_loss_sats"], 0)
        self.assertEqual(res.supply_drift, 0)

    def test_11_full_suite_summary_and_text_report(self) -> None:
        rep = self.report
        self.assertTrue(rep.positive_control_passed)
        self.assertEqual(rep.vectors_total, 10)
        self.assertEqual(rep.vectors_rejected, 10)
        self.assertTrue(rep.all_fail_closed)
        self.assertEqual(rep.total_mutations_rejected, rep.total_mutations_tested)
        self.assertEqual(rep.final_supply_drift, 0)
        self.assertGreaterEqual(len(rep.honesty_non_claims), 3)

        as_dict = rep.to_dict()
        self.assertEqual(len(as_dict["vectors"]), 10)
        txt = saf.format_report_text(rep)
        self.assertIn("10/10 vectors fail-closed", txt)
        self.assertIn("supply_drift=0", txt)

    def test_12_nine_module_crypto_poison_and_cli_json_subprocess(self) -> None:
        """Execute full CLI `--json --out` under strict 9-module stdlib crypto poisoning."""
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "poisoned_cli_report.json"
            script = f"""
import sys
for _m in ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac'):
    sys.modules[_m] = None
sys.path.insert(0, {str(HERE)!r})
import sybil_attack_fuzzer as saf
rc = saf.main(['--seed', '2026', '--trials', '1', '--json', '--out', {str(out_json)!r}])
assert rc == 0, f'Expected exit 0, got {{rc}}'
"""
            proc = subprocess.run(
                [sys.executable, "-B", "-c", script],
                capture_output=True,
                text=True,
                timeout=240,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            parsed = json.loads(proc.stdout)
            written = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(parsed["hashlib_loaded"])
            self.assertTrue(parsed["positive_control_passed"])
            self.assertEqual(parsed["vectors_total"], 10)
            self.assertEqual(parsed["vectors_rejected"], 10)
            self.assertTrue(parsed["all_fail_closed"])
            self.assertEqual(parsed["final_supply_drift"], 0)
            self.assertEqual(written["seed"], 2026)

    def test_13_strict_hygiene_opsec_and_candor_gate(self) -> None:
        win_user_re = re.compile(r"[A-Za-z]:\\" + r"Users\\", re.IGNORECASE)
        win_fwd_re = re.compile(r"[A-Za-z]:/" + r"Users/", re.IGNORECASE)
        posix_home_re = re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+/")
        venv_path_re = re.compile(r"\.venv(?:\\|/)(?:Scripts|bin)(?:\\|/)", re.IGNORECASE)
        secret_re = re.compile(r"\b(?:hf_|ghp_|sk-proj-|AKIA)[A-Za-z0-9_-]{16,}\b")
        forbidden_imp_re = re.compile(r"^\s*(?:import|from)\s+(?:hashlib|hmac|secrets|urllib\.request)\b", re.MULTILINE)

        files_to_scan = [
            HERE / "sybil_attack_fuzzer.py",
            HERE / "test_sybil_fuzzer.py",
            HERE / "README.md",
        ]
        for path in files_to_scan:
            self.assertTrue(path.is_file(), f"Missing required deliverable: {path.name}")
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(text), f"Hardcoded Windows user path in {path.name}")
            self.assertIsNone(win_fwd_re.search(text), f"Hardcoded Windows fwd path in {path.name}")
            self.assertIsNone(posix_home_re.search(text), f"Hardcoded POSIX home path in {path.name}")
            self.assertIsNone(venv_path_re.search(text), f"Hardcoded local .venv path in {path.name}")
            self.assertIsNone(secret_re.search(text), f"Secret-like token found in {path.name}")
            if path.name == "sybil_attack_fuzzer.py":
                self.assertIsNone(forbidden_imp_re.search(text), f"Forbidden crypto/http import in {path.name}")

        # Zero __pycache__ inside owned directory
        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], f"Unexpected __pycache__ directories: {pycaches}")

        # Candor Hygiene Gate must return PASS (0/0/0) with --fail-on warn
        gate_script = REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
        if gate_script.is_file():
            with tempfile.TemporaryDirectory() as td:
                rep_path = Path(td) / "candor.json"
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(gate_script),
                        str(HERE),
                        "--base-dir",
                        str(REPO_ROOT),
                        "--fail-on",
                        "warn",
                        "--json-out",
                        str(rep_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, msg=f"Candor gate failed:\n{proc.stdout}\n{proc.stderr}")
                audit = json.loads(rep_path.read_text(encoding="utf-8"))
                self.assertEqual(audit["verdict"], "PASS", msg=audit)
                self.assertEqual(audit["total_blockers"], 0, msg=audit)
                self.assertEqual(audit["total_warnings"], 0, msg=audit)
                self.assertEqual(audit["total_infos"], 0, msg=audit)


if __name__ == "__main__":
    unittest.main(verbosity=2)
