#!/usr/bin/env python3
"""Comprehensive Adversarial Verification Suite for Weight-Resident Merkle-Sum Solvency Proofs.

Covers:
  1. Runtime `sys.modules['hashlib'] = None` poison pass in a fresh `-B` subprocess.
  2. Static AST audit: ZERO external crypto imports/refs and ZERO `float` usage in `merkle_sum_solvency.py`.
  3. 64-holder Merkle-Sum tree build + ALL 64 offline inclusion proofs PASS strictly in weights.
  4. Non-power-of-two holder counts, blinded `tree_salt`, and long `> 120 B` account IDs.
  5. 1-satoshi hidden liability & inflation attacks (supply drift, holder balance tamper, sibling tamper, omitted account).
  6. Under-collateralized reserve attacks caught with exact `fractions.Fraction` (including `1 / 10^18` shortfall).
  7. Negative-balance, negative-sibling-sum, uint64 overflow, float/bool, duplicate-account, and split-tree equivocation attacks.
  8. `--ablate=feed` causal break proof (in-process + CLI `--ablate=feed` + CLI `verify-inclusion --ablate=feed`).
  9. Strict OPSEC, anti-hype, zero hardcoded local paths/secrets, and zero `__pycache__` hygiene scan.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for cand in (_THIS_DIR, *_THIS_DIR.parents):
        if (cand / "qwencoin_ergo_runtime.py").is_file():
            return cand
    return _THIS_DIR.parents[1]


_REPO_ROOT = _discover_repo_root()
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import merkle_sum_solvency as mss  # noqa: E402


class MerkleSumSolvencyTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = mss.default_shard_path()
        if not cls.shard_path.is_file():
            raise FileNotFoundError(f"Missing unified circuits shard: {cls.shard_path}")
        cls.weights = mss.load_weights(cls.shard_path, ablate="")
        cls.ablated_feed = mss.load_weights(cls.shard_path, ablate="feed")
        cls.holders_64 = mss.generate_canonical_holders(64)
        cls.tree_64 = mss.MerkleSumTree.build(cls.holders_64, cls.weights)

    # ------------------------------------------------------------------ 1. Poisoned hashlib subprocess
    def test_01_sys_modules_hashlib_poison_pass(self) -> None:
        """Verify `merkle_sum_solvency` executes end-to-end with `sys.modules['hashlib'] = None`."""
        script = "\n".join(
            [
                "import json, sys",
                "from fractions import Fraction",
                "for mod in ('hashlib', '_hashlib', '_sha256', 'hmac', 'ssl', 'cryptography', 'Crypto'):",
                "    sys.modules[mod] = None",
                "try:",
                "    import hashlib  # noqa: F401",
                "    raise SystemExit('POISON_FAILED')",
                "except ModuleNotFoundError:",
                "    pass",
                f"sys.path.insert(0, {str(_THIS_DIR)!r})",
                "import merkle_sum_solvency as mss",
                "w = mss.load_weights(ablate='')",
                "st = mss.check_weight_circuit_self_test(w)",
                "assert st['passed'] is True",
                "holders = mss.generate_canonical_holders(8)",
                "tree = mss.MerkleSumTree.build(holders, w)",
                "rep = tree.audit_solvency(tree.root_sum, Fraction(tree.root_sum, 1), Fraction(1, 1))",
                "assert rep.solvent and rep.supply_drift == 0 and rep.reserve_backed",
                "att = tree.export_attestation(rep)",
                "att_ok = mss.verify_solvency_attestation(att, weights=w)",
                "assert att_ok.solvent and att_ok.statement_valid",
                "passed = 0",
                "for pr in tree.all_proofs():",
                "    res = mss.verify_inclusion(pr.account_id, pr.balance, pr, tree.root_hash, tree.root_sum, weights=w)",
                "    assert res.valid and bool(res) and res['valid'] and res.in_weights",
                "    passed += 1",
                "print(json.dumps({'poison_active': True, 'passed': passed, 'root_sum': tree.root_sum}))",
            ]
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Hashlib-poisoned subprocess failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        payload = json.loads(proc.stdout.strip())
        self.assertTrue(payload["poison_active"])
        self.assertEqual(payload["passed"], 8)
        self.assertGreater(payload["root_sum"], 0)

    # ------------------------------------------------------------------ 2. AST Zero-Hashlib & Zero-Float Audit
    def test_02_ast_zero_hashlib_and_zero_float(self) -> None:
        """AST-verify zero external crypto imports/refs AND zero float literals/calls in solvency module."""
        forbidden_modules = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "hmac",
            "ssl",
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "importlib",
        }
        forbidden_names = {"hashlib", "_hashlib", "_sha256", "hmac", "importlib", "__import__"}

        for src_path in (_THIS_DIR / "merkle_sum_solvency.py", _REPO_ROOT / "qwencoin_ergo_runtime.py"):
            tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=src_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {alias.name!r} in {src_path.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden from-import {node.module!r} in {src_path.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_names, f"Forbidden name {node.id!r} in {src_path.name}")
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_names, f"Forbidden attr {node.attr!r} in {src_path.name}")

        # Verify ZERO float constants or `float(...)` calls inside `merkle_sum_solvency.py`
        solv_tree = ast.parse((_THIS_DIR / "merkle_sum_solvency.py").read_text(encoding="utf-8"))
        for node in ast.walk(solv_tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Float literal {node.value!r} forbidden in merkle_sum_solvency.py (line {node.lineno})")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                self.fail(f"float() call forbidden in merkle_sum_solvency.py (line {node.lineno})")

    # ------------------------------------------------------------------ 3. 64-Holder Tree & All 64 Inclusion Proofs
    def test_03_64_holder_merkle_sum_tree_and_all_64_inclusions(self) -> None:
        """Build 64-holder Merkle-Sum tree and verify ALL 64 inclusion proofs + exact NAV solvency in weights."""
        self_test = mss.check_weight_circuit_self_test(self.weights)
        self.assertTrue(self_test["passed"])

        tree = self.tree_64
        expected_sum = sum(h.balance for h in self.holders_64)
        self.assertEqual(tree.holder_count, 64)
        self.assertEqual(tree.padded_leaf_count, 64)
        self.assertEqual(tree.depth, 6)
        self.assertEqual(tree.hash_calls, 127)  # 64 leaves + 63 internal nodes
        self.assertEqual(tree.root_sum, expected_sum)
        self.assertEqual(len(tree.root_hash), 32)

        # (a) & (b): Exact 1:1 NAV floor and 105% over-collateralized NAV floor
        rep_1to1 = tree.audit_solvency(
            reported_total_supply=expected_sum,
            backing_reserves=Fraction(expected_sum, 1),
            nav_floor=Fraction(1, 1),
        )
        self.assertTrue(rep_1to1.solvent)
        self.assertTrue(rep_1to1.supply_conserved)
        self.assertEqual(rep_1to1.supply_drift, 0)
        self.assertTrue(rep_1to1.reserve_backed)
        self.assertEqual(rep_1to1.reserve_surplus, Fraction(0, 1))
        self.assertEqual(rep_1to1.nav_actual, Fraction(1, 1))
        self.assertEqual(rep_1to1.collateral_ratio, Fraction(1, 1))
        self.assertEqual(rep_1to1.errors, ())

        floor_105 = Fraction(105, 100)
        reserves_110 = Fraction(expected_sum * 110, 100)
        rep_105 = tree.audit_solvency(
            reported_total_supply=expected_sum,
            backing_reserves=reserves_110,
            nav_floor=floor_105,
        )
        self.assertTrue(rep_105.solvent)
        self.assertEqual(rep_105.nav_actual, Fraction(11, 10))
        self.assertEqual(rep_105.collateral_ratio, Fraction(22, 21))
        self.assertGreater(rep_105.reserve_surplus, Fraction(0, 1))

        # Re-verify exported JSON solvency attestation strictly offline
        att_json = json.dumps(tree.export_attestation(rep_105))
        att_check = mss.verify_solvency_attestation(json.loads(att_json), weights=self.weights)
        self.assertTrue(att_check.solvent)
        self.assertTrue(att_check.statement_valid)
        self.assertEqual(att_check.supply_drift, 0)

        # (c): Verify ALL 64 holder inclusion proofs strictly offline in weights!
        proofs = tree.all_proofs()
        self.assertEqual(len(proofs), 64)
        for idx, proof in enumerate(proofs):
            self.assertEqual(len(proof.steps), 6)
            # Test both native dataclass and JSON round-trip dict input
            proof_input = json.loads(json.dumps(proof.to_dict())) if (idx % 8 == 0) else proof
            res = mss.verify_inclusion(
                proof.account_id,
                proof.balance,
                proof_input,
                tree.root_hash,
                tree.root_sum,
                weights=self.weights,
            )
            self.assertTrue(res.valid, f"Holder {proof.account_id} inclusion failed: {res.error}")
            self.assertTrue(bool(res))
            self.assertEqual(res.computed_root_sum, expected_sum)
            self.assertEqual(res.computed_root_hash, tree.root_hash_hex)
            self.assertEqual(res.steps_verified, 6)
            self.assertTrue(res.in_weights)

    # ------------------------------------------------------------------ 4. Non-Power-of-Two, Salt & Long Account IDs
    def test_04_non_power_of_two_salted_and_long_account_ids(self) -> None:
        """Verify non-power-of-two padding, deterministic leaf nonces, and >120 B account IDs."""
        holders = [
            ("acct-short-0", 12345),
            ("acct-zero-balance", 0),
            ("acct-long-" + ("x" * 150), 999_999_999),  # > 120 B triggers bounded chunk hashing
            ("acct-unicode-holder", 42),
            ("acct-vault-4", 7_777_777),
        ]
        tree = mss.MerkleSumTree.build(holders, self.weights, tree_salt=b"epoch-2026-audit-salt")
        self.assertEqual(tree.holder_count, 5)
        self.assertEqual(tree.padded_leaf_count, 8)
        self.assertEqual(tree.depth, 3)
        self.assertEqual(tree.root_sum, sum(b for _, b in holders))

        # Verify blinding salt changes root compared to unsalted tree
        unsalted = mss.MerkleSumTree.build(holders, self.weights)
        self.assertNotEqual(tree.root_hash, unsalted.root_hash)
        self.assertEqual(tree.root_sum, unsalted.root_sum)

        for acct, bal in holders:
            pr = tree.get_proof(acct)
            self.assertNotEqual(pr.leaf_nonce, b"\x00" * mss.LEAF_NONCE_BYTES)
            res = mss.verify_inclusion(acct, bal, pr, tree.root_hash, tree.root_sum, weights=self.weights)
            self.assertTrue(res.valid, f"Failed for {acct}: {res.error}")

        # Single-holder tree edge case
        single = mss.MerkleSumTree.build([("solo", 500)], self.weights)
        self.assertEqual(single.depth, 0)
        self.assertEqual(single.root_sum, 500)
        pr_solo = single.get_proof("solo")
        self.assertTrue(mss.verify_inclusion("solo", 500, pr_solo, single.root_hash, 500, weights=self.weights).valid)

    # ------------------------------------------------------------------ 5. 1-Satoshi Hidden Inflation & Hidden Liability
    def test_05_one_satoshi_hidden_inflation_and_liability_caught(self) -> None:
        """Verify 1-satoshi hidden liability, supply inflation, balance tamper, sibling tamper, and omitted holder all fail."""
        tree = self.tree_64
        true_sum = tree.root_sum

        # 5a. Hidden 1-satoshi liability (reported_total_supply = root_sum - 1)
        hidden_1sat = tree.audit_solvency(
            reported_total_supply=true_sum - 1,
            backing_reserves=Fraction(true_sum, 1),
            nav_floor=Fraction(1, 1),
        )
        self.assertFalse(hidden_1sat.solvent)
        self.assertFalse(hidden_1sat.supply_conserved)
        self.assertEqual(hidden_1sat.supply_drift, 1)

        # 5b. Phantom 1-satoshi supply inflation (reported_total_supply = root_sum + 1)
        inflated_1sat = tree.audit_solvency(
            reported_total_supply=true_sum + 1,
            backing_reserves=Fraction(true_sum + 1, 1),
            nav_floor=Fraction(1, 1),
        )
        self.assertFalse(inflated_1sat.solvent)
        self.assertFalse(inflated_1sat.supply_conserved)
        self.assertEqual(inflated_1sat.supply_drift, -1)

        # 5c. Holder claims +1 satoshi or -1 satoshi against honest root
        p0 = tree.get_proof("acct-000")
        res_plus1 = mss.verify_inclusion(p0.account_id, p0.balance + 1, p0, tree.root_hash, true_sum, weights=self.weights)
        self.assertFalse(res_plus1.valid)
        self.assertEqual(res_plus1.error, "root_sum_and_hash_mismatch")

        res_minus1 = mss.verify_inclusion(p0.account_id, p0.balance - 1, p0, tree.root_hash, true_sum, weights=self.weights)
        self.assertFalse(res_minus1.valid)

        # 5d. Prover inflates claimed root_sum by 1 satoshi
        res_root_plus1 = mss.verify_inclusion(p0.account_id, p0.balance, p0, tree.root_hash, true_sum + 1, weights=self.weights)
        self.assertFalse(res_root_plus1.valid)
        self.assertEqual(res_root_plus1.error, "root_sum_mismatch")

        # 5e. Prover inflates a sibling step by +1 satoshi and adjusts claimed root_sum by +1 satoshi
        tampered_steps = list(p0.steps)
        tampered_steps[0] = mss.ProofStep(
            sibling_hash=tampered_steps[0].sibling_hash,
            sibling_sum=tampered_steps[0].sibling_sum + 1,
            side=tampered_steps[0].side,
        )
        tampered_proof = mss.InclusionProof(
            account_id=p0.account_id,
            balance=p0.balance,
            leaf_index=p0.leaf_index,
            leaf_hash=p0.leaf_hash,
            leaf_nonce=p0.leaf_nonce,
            steps=tuple(tampered_steps),
            root_hash=p0.root_hash,
            root_sum=true_sum + 1,
        )
        res_sib_plus1 = mss.verify_inclusion(
            p0.account_id, p0.balance, tampered_proof, tree.root_hash, true_sum + 1, weights=self.weights
        )
        self.assertFalse(res_sib_plus1.valid)
        self.assertEqual(res_sib_plus1.error, "root_hash_mismatch")

        # 5f. Omitted 65th holder (hidden liability excluded from tree) cannot verify with any proof
        res_omitted = mss.verify_inclusion("acct-hidden-064", p0.balance, p0, tree.root_hash, true_sum, weights=self.weights)
        self.assertFalse(res_omitted.valid)
        self.assertEqual(res_omitted.error, "root_hash_mismatch")

        # 5g. Tampered solvency attestation (changing reserves or supply breaks statement_hash)
        valid_rep = tree.audit_solvency(true_sum, Fraction(true_sum, 1), Fraction(1, 1))
        att = tree.export_attestation(valid_rep)
        att["backing_reserves"] = {"num": true_sum + 1, "den": 1, "exact": f"{true_sum + 1}/1"}
        tampered_att = mss.verify_solvency_attestation(att, weights=self.weights)
        self.assertFalse(tampered_att.statement_valid)
        self.assertFalse(tampered_att.solvent)

    # ------------------------------------------------------------------ 6. Under-Collateralized Reserve & Exact Fraction
    def test_06_under_collateralized_reserve_and_float_rejection(self) -> None:
        """Verify under-collateralized reserves (including sub-float64 1/10^18 shortfall) & float inputs are rejected."""
        tree = self.tree_64
        true_sum = tree.root_sum

        # 1 satoshi under-collateralized
        short_1sat = tree.audit_solvency(
            reported_total_supply=true_sum,
            backing_reserves=Fraction(true_sum - 1, 1),
            nav_floor=Fraction(1, 1),
        )
        self.assertTrue(short_1sat.supply_conserved)
        self.assertFalse(short_1sat.reserve_backed)
        self.assertFalse(short_1sat.solvent)
        self.assertEqual(short_1sat.reserve_surplus, Fraction(-1, 1))

        # Sub-float64 shortfall: 1 / 10^18 below exact floor (float64 would round this to == required!)
        floor = Fraction(103, 100)
        required = Fraction(true_sum, 1) * floor
        micro_short = tree.audit_solvency(
            reported_total_supply=true_sum,
            backing_reserves=required - Fraction(1, 10**18),
            nav_floor=floor,
        )
        self.assertFalse(micro_short.reserve_backed)
        self.assertFalse(micro_short.solvent)
        self.assertEqual(micro_short.reserve_surplus, Fraction(-1, 10**18))
        self.assertLess(micro_short.collateral_ratio, Fraction(1, 1))

        # Float & bool inputs strictly rejected across accounting & build APIs
        with self.assertRaises(TypeError):
            mss.MerkleSumTree.build([("a", 100.0)], self.weights)  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            mss.MerkleSumTree.build([("a", True)], self.weights)  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            tree.audit_solvency(true_sum, 1.0, Fraction(1, 1))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tree.audit_solvency(true_sum, Fraction(true_sum, 1), 1.0)  # type: ignore[arg-type]

        p0 = tree.get_proof("acct-000")
        res_float = mss.verify_inclusion("acct-000", 100.0, p0, tree.root_hash, true_sum, weights=self.weights)  # type: ignore[arg-type]
        self.assertFalse(res_float.valid)
        self.assertEqual(res_float.error, "non_integer_balance")

    # ------------------------------------------------------------------ 7. Negative Balance, Overflow & Split-Tree Attacks
    def test_07_negative_balance_overflow_and_split_tree_attacks(self) -> None:
        """Reject negative balances, negative sibling sums, uint64 wrap-around, duplicates, and split-tree equivocation."""
        # 7a. Negative balance at tree build
        with self.assertRaises(ValueError):
            mss.MerkleSumTree.build([("honest", 1000), ("negative-attacker", -1)], self.weights)

        # 7b. Duplicate account_id at tree build
        with self.assertRaises(ValueError):
            mss.MerkleSumTree.build([("dup-acct", 500), ("dup-acct", 500)], self.weights)

        # 7c. Uint64 overflow at tree build (single leaf and cumulative sum)
        with self.assertRaises(ValueError):
            mss.MerkleSumTree.build([("huge", mss.MAX_UINT64 + 1)], self.weights)
        with self.assertRaises(ValueError):
            mss.MerkleSumTree.build([("h1", mss.MAX_UINT64), ("h2", 1)], self.weights)

        # 7d. Negative balance in verify_inclusion
        p0 = self.tree_64.get_proof("acct-000")
        res_neg_bal = mss.verify_inclusion(
            "acct-000", -1, p0, self.tree_64.root_hash, self.tree_64.root_sum, weights=self.weights
        )
        self.assertFalse(res_neg_bal.valid)
        self.assertEqual(res_neg_bal.error, "negative_balance")

        # 7e. Negative sibling_sum cancellation attack (inflating user balance by +500 and sibling by -500!)
        neg_steps = list(p0.steps)
        neg_steps[0] = mss.ProofStep(
            sibling_hash=neg_steps[0].sibling_hash,
            sibling_sum=-500,
            side=neg_steps[0].side,
        )
        neg_proof = mss.InclusionProof(
            account_id=p0.account_id,
            balance=p0.balance + 500,
            leaf_index=p0.leaf_index,
            leaf_hash=p0.leaf_hash,
            leaf_nonce=p0.leaf_nonce,
            steps=tuple(neg_steps),
            root_hash=p0.root_hash,
            root_sum=self.tree_64.root_sum,
        )
        res_neg_sib = mss.verify_inclusion(
            p0.account_id, p0.balance + 500, neg_proof, self.tree_64.root_hash, self.tree_64.root_sum, weights=self.weights
        )
        self.assertFalse(res_neg_sib.valid)
        self.assertEqual(res_neg_sib.error, "negative_sibling_sum")

        # 7f. Uint64 wrap-around attack in proof sibling_sum
        ovf_steps = list(p0.steps)
        ovf_steps[0] = mss.ProofStep(
            sibling_hash=ovf_steps[0].sibling_hash,
            sibling_sum=mss.MAX_UINT64,
            side=ovf_steps[0].side,
        )
        ovf_proof = mss.InclusionProof(
            account_id=p0.account_id,
            balance=p0.balance,
            leaf_index=p0.leaf_index,
            leaf_hash=p0.leaf_hash,
            leaf_nonce=p0.leaf_nonce,
            steps=tuple(ovf_steps),
            root_hash=p0.root_hash,
            root_sum=self.tree_64.root_sum,
        )
        res_ovf = mss.verify_inclusion(
            p0.account_id, p0.balance, ovf_proof, self.tree_64.root_hash, self.tree_64.root_sum, weights=self.weights
        )
        self.assertFalse(res_ovf.valid)
        self.assertEqual(res_ovf.error, "uint64_sum_overflow")

        # 7g. Side-flip attack ("L" <-> "R")
        flip_steps = list(p0.steps)
        flip_steps[0] = mss.ProofStep(
            sibling_hash=flip_steps[0].sibling_hash,
            sibling_sum=flip_steps[0].sibling_sum,
            side="L" if flip_steps[0].side == "R" else "R",
        )
        flip_proof = mss.InclusionProof(
            account_id=p0.account_id,
            balance=p0.balance,
            leaf_index=p0.leaf_index,
            leaf_hash=p0.leaf_hash,
            leaf_nonce=p0.leaf_nonce,
            steps=tuple(flip_steps),
            root_hash=p0.root_hash,
            root_sum=self.tree_64.root_sum,
        )
        res_flip = mss.verify_inclusion(
            p0.account_id, p0.balance, flip_proof, self.tree_64.root_hash, self.tree_64.root_sum, weights=self.weights
        )
        self.assertFalse(res_flip.valid)
        self.assertEqual(res_flip.error, "root_hash_mismatch")

        # 7h. Maxwell Split-Tree / Sibling-Sum Equivocation Attack:
        # Left leaf = 500, Right leaf = 400; malicious custodian tries to commit parent total = 600
        # by hashing (left_sum=500, right_sum=100) and lying to Right that sibling_sum = 200!
        left_h = mss.hash_leaf_in_weights(self.weights, "alice", 500)
        right_h = mss.hash_leaf_in_weights(self.weights, "bob", 400)
        forged_root_h, forged_root_s = mss.hash_internal_node_in_weights(self.weights, left_h, 500, right_h, 100)
        self.assertEqual(forged_root_s, 600)
        bob_forged_proof = mss.InclusionProof(
            account_id="bob",
            balance=400,
            leaf_index=1,
            leaf_hash=right_h,
            leaf_nonce=b"\x00" * mss.LEAF_NONCE_BYTES,
            steps=(mss.ProofStep(sibling_hash=left_h, sibling_sum=200, side="L"),),
            root_hash=forged_root_h,
            root_sum=600,
        )
        bob_res = mss.verify_inclusion("bob", 400, bob_forged_proof, forged_root_h, 600, weights=self.weights)
        self.assertFalse(bob_res.valid)
        self.assertEqual(bob_res.error, "root_hash_mismatch")

    # ------------------------------------------------------------------ 8. `--ablate=feed` Break Proof (In-Process & CLI)
    def test_08_ablate_feed_breaks_solvency_verification(self) -> None:
        """Prove ablating `sha256.feed` breaks solvency verification both in-process and via CLI."""
        # In-process ablation proof
        rep = mss.run_ablation_proof(self.shard_path, ablate="feed", holder_count=8)
        self.assertTrue(rep["proof_passed"])
        self.assertEqual(rep["ablate"], "feed")
        self.assertEqual(rep["intact_inclusion_passed"], 8)
        self.assertEqual(rep["ablated_inclusion_passed"], 0)
        self.assertTrue(rep["statement_intact_valid"])
        self.assertFalse(rep["statement_ablated_valid"])
        self.assertTrue(rep["nist_self_test_intact"])
        self.assertFalse(rep["nist_self_test_ablated"])
        self.assertTrue(rep["ablation_broke_verification"])
        self.assertTrue(rep["ablated_1sat_collision"])

        # Direct verification of a 64-holder intact proof with ablated `sha256.feed` weights
        p0 = self.tree_64.get_proof("acct-000")
        ab_res = mss.verify_inclusion(
            p0.account_id, p0.balance, p0, self.tree_64.root_hash, self.tree_64.root_sum, weights=self.ablated_feed
        )
        self.assertFalse(ab_res.valid)
        self.assertEqual(ab_res.error, "root_hash_mismatch")
        self.assertEqual(ab_res.ablate_mode, "feed")

        # CLI `python -B merkle_sum_solvency.py --ablate=feed`
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cli_path = str(_THIS_DIR / "merkle_sum_solvency.py")
        p_ab = subprocess.run(
            [sys.executable, "-B", cli_path, "--ablate=feed"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(p_ab.returncode, 0, f"CLI --ablate=feed failed:\n{p_ab.stdout}\n{p_ab.stderr}")
        cli_rep = json.loads(p_ab.stdout)
        self.assertTrue(cli_rep["proof_passed"])
        self.assertTrue(cli_rep["ablation_broke_verification"])
        self.assertEqual(cli_rep["ablated_inclusion_passed"], 0)

        # CLI `verify-inclusion`: intact exits 0, `--ablate=feed` exits 1
        with tempfile.TemporaryDirectory() as tmpdir:
            proof_file = Path(tmpdir) / "proof_acct000.json"
            proof_file.write_text(json.dumps(p0.to_dict()), encoding="utf-8")

            p_ok = subprocess.run(
                [sys.executable, "-B", cli_path, "verify-inclusion", "--proof", str(proof_file)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertTrue(json.loads(p_ok.stdout)["valid"])

            p_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    cli_path,
                    "verify-inclusion",
                    "--proof",
                    str(proof_file),
                    "--ablate=feed",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_bad.returncode, 1)
            bad_out = json.loads(p_bad.stdout)
            self.assertFalse(bad_out["valid"])
            self.assertEqual(bad_out["error"], "root_hash_mismatch")

    # ------------------------------------------------------------------ 9. OPSEC, Zero Local Paths/Secrets & Hygiene
    def test_09_opsec_zero_local_paths_secrets_hype_and_pycache(self) -> None:
        """Verify zero hardcoded local paths, secrets, return/APR hype promises, or `__pycache__` clutter."""
        # Dynamically construct forbidden regexes so no literal markers appear in source
        win_user_re = re.compile(r"[A-Za-z]:\\" + "Users" + r"\\", re.IGNORECASE)
        mac_user_re = re.compile(r"/" + "Users" + r"/")
        lin_home_re = re.compile(r"/" + "home" + r"/[A-Za-z0-9_.-]+/")
        secret_patterns = [
            re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{10,}"),
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{10,}"),
            re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{10,}"),
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9]{16,}"),
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
            re.compile(r"BEGIN [A-Z ]*" + "PRIVATE KEY"),
        ]
        hype_patterns = [
            re.compile(r"guaranteed\s+(return|yield|profit)", re.IGNORECASE),
            re.compile(r"risk[- ]free\s+(return|yield|profit)", re.IGNORECASE),
            re.compile(r"\b\d+\s*%\s*(APR|APY)\b", re.IGNORECASE),
        ]

        targets = [p for p in _THIS_DIR.iterdir() if p.is_file() and p.suffix in (".py", ".md", ".json")]
        self.assertTrue(any(p.name == "merkle_sum_solvency.py" for p in targets))
        self.assertTrue(any(p.name == "test_solvency_proof.py" for p in targets))

        for path in targets:
            txt = path.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(txt), f"Hardcoded Windows user path in {path.name}")
            self.assertIsNone(mac_user_re.search(txt), f"Hardcoded macOS user path in {path.name}")
            self.assertIsNone(lin_home_re.search(txt), f"Hardcoded Linux home path in {path.name}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(txt), f"Secret-like pattern {pat.pattern!r} in {path.name}")
            for pat in hype_patterns:
                self.assertIsNone(pat.search(txt), f"Hype/return promise pattern {pat.pattern!r} in {path.name}")

        # Zero __pycache__ or .pyc/.pyo artifacts inside our directory
        clutter = [
            p
            for p in _THIS_DIR.rglob("*")
            if p.name == "__pycache__" or p.suffix in (".pyc", ".pyo")
        ]
        self.assertEqual(clutter, [], f"Bytecode clutter found: {clutter}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
