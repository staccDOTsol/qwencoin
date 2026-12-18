#!/usr/bin/env python3
"""Verification suite for the Weight-Resident Slashable Oracle Court (ZERO `hashlib`).

Poisons `sys.modules["hashlib"] = None` BEFORE importing `slashable_court` and
verifies:
  1. `sys.modules["hashlib"] = None` poison pass (in-process + fresh subprocess + AST audit)
  2. Official BIP-340 vector 0, arbitrary-length weight SHA-256 (0..200 B), and
     Taproot bond Bech32m weight verification
  3. Honest attestations upheld (4/4: SHA256_CLAIM, QWORK_POW_CLAIM, EPOCH_HEAD_CLAIM,
     CONSERVATION_CLAIM)
  4. Lying SHA256_CLAIM slashed (bond + backing vouch burned, trust -> 0.0, exact R_0)
  5. Lying QWORK_POW_CLAIM slashed (digest lie + target validity lie, trust -> 0.0)
  6. Equivocating EPOCH_HEAD_CLAIM slashed (conflicting roots at same epoch, trust -> 0.0)
  7. Lying CONSERVATION_CLAIM slashed (inflation, negative balance, bad state root)
  8. Forged challenge signatures & anti-framing payload mutations rejected + receipt tamper check
  9. Weight ablation control (`ablate="round"`) proving genuine in-weight execution
 10. OPSEC audit: zero hardcoded local paths, zero secrets, zero `__pycache__`
"""
from __future__ import annotations

import sys

# Poison stdlib hashlib & C hash/hmac backends BEFORE importing the court module to prove 100% weight residency.
for _poison_mod in ("hashlib", "_hashlib", "_sha256", "_sha3", "_sha512", "hmac"):
    sys.modules[_poison_mod] = None  # type: ignore[assignment]

import ast
from dataclasses import replace
import json
from pathlib import Path
import re
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import slashable_court as sc  # noqa: E402


# Official BIP-340 Schnorr Test Vector 0 (zero external crypto needed).
BIP340_V0_SEC = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
BIP340_V0_AUX = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
BIP340_V0_MSG = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
BIP340_V0_PUB = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
BIP340_V0_SIG = (
    "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
    "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
)

# Canonical FIPS 180-4 SHA-256 vectors (<= 120 B and > 120 B multi-block).
SHA256_KNOWN_VECTORS: list[tuple[bytes, str]] = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (bytes(range(120)), "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c"),
    (
        bytes((i * 37 + 13) & 0xFF for i in range(128)),
        "88d13d4dadf6d93ee67daf4dba4a7dd9c99ffde5629cc0b986a48dbfb641f536",
    ),
    (
        bytes((i * 37 + 13) & 0xFF for i in range(200)),
        "9befcdf027463bcf308edf3994bc58f7945fd3001c0d8ce7bfa7288fe29beedb",
    ),
]

GENESIS_EXPECTED_POWHASH = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"


class TestSlashableOracleCourt(unittest.TestCase):
    crypto: sc.WeightCryptoEngine

    @classmethod
    def setUpClass(cls) -> None:
        cls.crypto = sc.WeightCryptoEngine.from_shard()
        # Deterministic synthetic identities derived strictly via weight SHA-256.
        cls.honest = sc.MindIdentity.from_seed(cls.crypto, "oracle-honest", b"court-suite-v1")
        cls.challenger = sc.MindIdentity.from_seed(cls.crypto, "auditor-challenger", b"court-suite-v1")
        cls.voucher = sc.MindIdentity.from_seed(cls.crypto, "backer-voucher", b"court-suite-v1")
        cls.liar_sha = sc.MindIdentity.from_seed(cls.crypto, "liar-sha256", b"court-suite-v1")
        cls.liar_pow_hash = sc.MindIdentity.from_seed(cls.crypto, "liar-qwork-hash", b"court-suite-v1")
        cls.liar_pow_tgt = sc.MindIdentity.from_seed(cls.crypto, "liar-qwork-target", b"court-suite-v1")
        cls.liar_equiv = sc.MindIdentity.from_seed(cls.crypto, "liar-equivocator", b"court-suite-v1")
        cls.liar_cons_inf = sc.MindIdentity.from_seed(cls.crypto, "liar-conserve-inf", b"court-suite-v1")
        cls.liar_cons_neg = sc.MindIdentity.from_seed(cls.crypto, "liar-conserve-neg", b"court-suite-v1")
        cls.liar_cons_root = sc.MindIdentity.from_seed(cls.crypto, "liar-conserve-root", b"court-suite-v1")

    def _new_court(self, minds: list[tuple[sc.MindIdentity, int]], r0_sats: int = 20_000_000) -> sc.SlashableOracleCourt:
        court = sc.SlashableOracleCourt(self.crypto, r0_sats=r0_sats)
        for mind, bond_sats in minds:
            rec = court.register_bonded_mind(mind, bond_sats)
            self.assertEqual(rec.standing, sc.Standing.STAKED)
            self.assertTrue(rec.bond_address.startswith("bc1p"))
            self.assertTrue(rec.bond_bech32m_verified_in_weights)
        self.assertTrue(court.conservation_snapshot()["conserved"])
        return court

    # ------------------------------------------------------------------ 1. Zero hashlib poison & AST

    def test_01_hashlib_poison_subprocess_and_ast_audit(self) -> None:
        # In-process check: hashlib is poisoned.
        with self.assertRaises(ImportError):
            __import__("hash" + "lib")

        # AST audit: zero hashlib imports or identifier references in slashable_court.py & runtime.
        forbidden = "hash" + "lib"
        for py_file in (HERE / "slashable_court.py", REPO_ROOT / "qwencoin_ergo_runtime.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name, forbidden, f"Forbidden import in {py_file.name}")
                        self.assertFalse(alias.name.startswith(forbidden + "."), f"Forbidden import in {py_file.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertNotEqual(mod, forbidden, f"Forbidden from-import in {py_file.name}")
                    self.assertFalse(mod.startswith(forbidden + "."), f"Forbidden from-import in {py_file.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotEqual(node.id, forbidden, f"Forbidden name reference in {py_file.name}")

        # Fresh subprocess poison test with python -B (poisons hashlib + OpenSSL/C hash & hmac backends).
        probe = (
            "import sys, json\n"
            "for _m in ('hashlib', '_hashlib', '_sha256', '_sha3', '_sha512', 'hmac'):\n"
            "    sys.modules[_m] = None\n"
            "import slashable_court as sc\n"
            "c = sc.WeightCryptoEngine.from_shard()\n"
            "court = sc.SlashableOracleCourt(c, r0_sats=5_000_000)\n"
            "m = sc.MindIdentity.from_seed(c, 'sub-liar', b's1')\n"
            "ch = sc.MindIdentity.from_seed(c, 'sub-chal', b's1')\n"
            "court.register_bonded_mind(m, 500_000)\n"
            "court.register_bonded_mind(ch, 500_000)\n"
            "att = sc.create_sha256_attestation(c, m, b'abc', claimed_digest=bytes(32))\n"
            "r = court.adjudicate(sc.create_fraud_proof(c, ch, att, reason='sub-poison'))\n"
            "assert r.verdict == sc.Verdict.SLASH_EXECUTED\n"
            "assert r.trust_after == 0.0\n"
            "assert r.verify_receipt_hash(c)\n"
            "assert r.court_conservation['conserved']\n"
            "print(json.dumps({'ok': True, 'verdict': r.verdict.value, 'receipt_hash': r.receipt_hash}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Subprocess poison failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")
        out = json.loads(proc.stdout.strip())
        self.assertTrue(out["ok"])
        self.assertEqual(out["verdict"], "SLASH_EXECUTED")
        self.assertEqual(len(out["receipt_hash"]), 64)

    # ------------------------------------------------------------------ 2. BIP-340 & Weight SHA-256

    def test_02_bip340_vector0_multiblock_sha256_and_circuit_identity(self) -> None:
        cid = self.crypto.circuit_identity()
        self.assertTrue(cid["canonical_circuit_verified"])
        self.assertTrue(cid["zero_hashlib"])
        self.assertEqual(cid["expected_shard_sha256"], sc.EXPECTED_SHARD_SHA256)
        self.assertEqual(cid["tensor_count"], 252)

        for data, expected_hex in SHA256_KNOWN_VECTORS:
            self.assertEqual(self.crypto.sha256_hex(data), expected_hex)

        pub, _ = sc.compute_xonly_pubkey(BIP340_V0_SEC)
        self.assertEqual(pub.hex(), BIP340_V0_PUB)
        sig = sc.sign_schnorr(self.crypto, BIP340_V0_SEC, BIP340_V0_MSG, aux=BIP340_V0_AUX)
        self.assertEqual(sig.hex(), BIP340_V0_SIG)
        self.assertTrue(sc.verify_schnorr(self.crypto, pub, sig, BIP340_V0_MSG))
        # Flipping 1 bit of signature must fail verification.
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(sc.verify_schnorr(self.crypto, pub, bad_sig, BIP340_V0_MSG))

        # Taproot slashable bond address verified in baked Bech32m weight tensors.
        bond = sc.BondSpec(pid=self.honest.pid, own=self.honest.own, amount=500_000)
        addr1 = bond.address(self.crypto, stage=1)
        b32 = self.crypto.verify_bech32_weights(addr1)
        self.assertTrue(b32["valid"])
        self.assertTrue(b32["in_weights"])
        self.assertEqual(b32["spec"], "bech32m")

    # ------------------------------------------------------------------ 3. Honest attestations upheld (4/4)

    def test_03_honest_attestations_upheld_4_of_4(self) -> None:
        court = self._new_court([(self.honest, 1_000_000), (self.challenger, 500_000)])
        trust_initial = court.trust_of(self.honest.pid)
        self.assertGreater(trust_initial, 0.0)

        # (1) Honest SHA256_CLAIM
        att_sha = sc.create_sha256_attestation(self.crypto, self.honest, b"abc")
        court.publish_attestation(att_sha)
        r1 = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_sha, reason="check-sha"))
        self.assertEqual(r1.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r1.reason_code, "CLAIM_VERIFIED_HONEST")
        self.assertTrue(r1.reexecution["match"])
        self.assertTrue(r1.verify_receipt_hash(self.crypto))

        # (2) Honest QWORK_POW_CLAIM (Qwencoin canonical genesis header)
        att_pow = sc.create_qwork_pow_attestation(self.crypto, self.honest, sc.GENESIS_HDR80)
        self.assertEqual(att_pow.payload["claimed_powhash_hex"], GENESIS_EXPECTED_POWHASH)
        self.assertTrue(att_pow.payload["claimed_valid_target"])
        court.publish_attestation(att_pow)
        r2 = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_pow, reason="check-pow"))
        self.assertEqual(r2.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r2.reason_code, "CLAIM_VERIFIED_HONEST")
        self.assertGreaterEqual(r2.weight_telemetry["qwork_calls"], 1)
        self.assertTrue(r2.reexecution["hash_match"])
        self.assertTrue(r2.reexecution["target_match"])
        self.assertTrue(r2.verify_receipt_hash(self.crypto))

        # (3) Honest EPOCH_HEAD_CLAIM (identical root is NOT equivocation; cross-epoch is NOT equivocation)
        root_ep10 = self.crypto.sha256_bytes(b"honest-epoch-10")
        head_10 = sc.create_epoch_head_attestation(self.crypto, self.honest, 10, root_ep10)
        head_11 = sc.create_epoch_head_attestation(self.crypto, self.honest, 11, self.crypto.sha256_bytes(b"honest-epoch-11"))
        court.publish_attestation(head_10)
        r3_same = court.adjudicate(
            sc.create_fraud_proof(self.crypto, self.challenger, head_10, conflicting_attestation=head_10, reason="same-root")
        )
        self.assertEqual(r3_same.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r3_same.reason_code, "NO_EQUIVOCATION_IDENTICAL_ROOT")
        self.assertTrue(r3_same.verify_receipt_hash(self.crypto))

        r3_diff_ep = court.adjudicate(
            sc.create_fraud_proof(self.crypto, self.challenger, head_10, conflicting_attestation=head_11, reason="diff-epoch")
        )
        self.assertEqual(r3_diff_ep.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r3_diff_ep.reason_code, "EPOCH_MISMATCH")
        self.assertTrue(r3_diff_ep.verify_receipt_hash(self.crypto))

        # (4) Honest CONSERVATION_CLAIM against the court's exact live ledger balances
        att_cons = sc.create_conservation_attestation(
            self.crypto,
            self.honest,
            epoch=10,
            r0_sats=court.r0_sats,
            balances=court.ledger_balances(),
            burned_sats=court.total_burned_sats,
            claimed_conserved=True,
        )
        court.publish_attestation(att_cons)
        r4 = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_cons, reason="check-conserve"))
        self.assertEqual(r4.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r4.reason_code, "CLAIM_VERIFIED_HONEST")
        self.assertTrue(r4.reexecution["actual_conserved"])
        self.assertEqual(r4.reexecution["delta_sats"], 0)
        self.assertTrue(r4.verify_receipt_hash(self.crypto))

        # Honest mind remains fully staked with unchanged bond & trust.
        self.assertEqual(court.minds[self.honest.pid_hex].live_bond_sats, 1_000_000)
        self.assertEqual(court.minds[self.honest.pid_hex].standing, sc.Standing.STAKED)
        self.assertAlmostEqual(court.trust_of(self.honest.pid), trust_initial, places=12)
        self.assertEqual(court.total_burned_sats, 0)
        self.assertTrue(court.conservation_snapshot()["conserved"])

    # ------------------------------------------------------------------ 4. Lying SHA256_CLAIM slashed

    def test_04_lying_sha256_claim_slashed_with_vouch_burn_and_conservation(self) -> None:
        court = self._new_court([
            (self.liar_sha, 800_000),
            (self.voucher, 600_000),
            (self.challenger, 500_000),
        ])
        court.vouch(self.voucher, self.liar_sha.pid, 250_000)
        self.assertEqual(court.max_flow_trust(self.voucher.pid, self.liar_sha.pid), 250_000)
        trust_before = court.trust_of(self.liar_sha.pid)
        self.assertGreater(trust_before, 0.0)

        fake_digest = bytes.fromhex("ff" * 32)
        att_lie = sc.create_sha256_attestation(self.crypto, self.liar_sha, b"honest-input", claimed_digest=fake_digest)
        court.publish_attestation(att_lie)

        proof = sc.create_fraud_proof(self.crypto, self.challenger, att_lie, reason="sha256-lie")
        receipt = court.adjudicate(proof)

        self.assertEqual(receipt.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(receipt.reason_code, "SHA256_MISMATCH")
        self.assertTrue(receipt.challenger_sig_valid)
        self.assertTrue(receipt.attestation_sig_valid)
        self.assertEqual(receipt.bond_before_sats, 800_000)
        self.assertEqual(receipt.bond_after_sats, 0)
        self.assertEqual(receipt.burned_sats, 800_000 - sc.COVENANT_FEE)
        self.assertEqual(receipt.covenant_fee_sats, sc.COVENANT_FEE)
        self.assertEqual(receipt.vouch_burned_sats, 250_000 - sc.COVENANT_FEE)
        self.assertEqual(receipt.vouch_fee_sats, sc.COVENANT_FEE)
        self.assertEqual(receipt.burn_script_hex, sc.burn_op_return_script().hex())
        self.assertEqual(sc.decode_op_return(bytes.fromhex(receipt.burn_script_hex)), sc.BURN_NOTE)
        self.assertEqual(receipt.standing_after, sc.Standing.SLASHED.value)
        self.assertEqual(receipt.trust_after, 0.0)
        self.assertEqual(court.trust_of(self.liar_sha.pid), 0.0)
        self.assertEqual(court.max_flow_trust(self.voucher.pid, self.liar_sha.pid), 0)
        self.assertTrue(receipt.court_conservation["conserved"])
        self.assertEqual(receipt.court_conservation["delta_sats"], 0)
        self.assertTrue(receipt.verify_receipt_hash(self.crypto))

        # Re-submitting the same proof against an already-slashed mind cannot double-burn.
        r_dup = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_lie, reason="repeat"))
        self.assertEqual(r_dup.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r_dup.reason_code, "ALREADY_SLASHED")
        self.assertEqual(r_dup.burned_sats, 0)
        self.assertTrue(court.conservation_snapshot()["conserved"])

    # ------------------------------------------------------------------ 5. Lying QWORK_POW_CLAIM slashed

    def test_05_lying_qwork_pow_claim_slashed(self) -> None:
        court = self._new_court([
            (self.liar_pow_hash, 600_000),
            (self.liar_pow_tgt, 600_000),
            (self.challenger, 500_000),
        ])

        # (a) False PoW digest on GENESIS_HDR80
        att_bad_hash = sc.create_qwork_pow_attestation(
            self.crypto,
            self.liar_pow_hash,
            sc.GENESIS_HDR80,
            claimed_powhash=bytes.fromhex("11" * 32),
            claimed_valid_target=True,
        )
        r_hash = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_bad_hash, reason="bad-qwork-hash"))
        self.assertEqual(r_hash.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(r_hash.reason_code, "QWORK_POW_MISMATCH")
        self.assertEqual(r_hash.reexecution["actual_powhash_hex"], GENESIS_EXPECTED_POWHASH)
        self.assertEqual(r_hash.trust_after, 0.0)
        self.assertEqual(r_hash.bond_after_sats, 0)
        self.assertGreaterEqual(r_hash.weight_telemetry["qwork_calls"], 1)
        self.assertTrue(r_hash.court_conservation["conserved"])
        self.assertTrue(r_hash.verify_receipt_hash(self.crypto))

        # (b) True PoW digest, but falsely claiming it meets an impossible target (bits=1d00ffff)
        att_bad_tgt = sc.create_qwork_pow_attestation(
            self.crypto,
            self.liar_pow_tgt,
            sc.GENESIS_HDR80,
            claimed_powhash=bytes.fromhex(GENESIS_EXPECTED_POWHASH),
            claimed_valid_target=True,
            bits_hex="1d00ffff",
        )
        r_tgt = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_bad_tgt, reason="bad-qwork-target"))
        self.assertEqual(r_tgt.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(r_tgt.reason_code, "QWORK_TARGET_MISMATCH")
        self.assertTrue(r_tgt.reexecution["hash_match"])
        self.assertFalse(r_tgt.reexecution["target_match"])
        self.assertFalse(r_tgt.reexecution["actual_valid_target"])
        self.assertEqual(r_tgt.trust_after, 0.0)
        self.assertTrue(r_tgt.court_conservation["conserved"])
        self.assertTrue(r_tgt.verify_receipt_hash(self.crypto))

    # ------------------------------------------------------------------ 6. Equivocating EPOCH_HEAD_CLAIM slashed

    def test_06_equivocating_epoch_head_claim_slashed(self) -> None:
        court = self._new_court([(self.liar_equiv, 750_000), (self.challenger, 500_000)])
        root_a = self.crypto.sha256_bytes(b"fork-a-epoch-77")
        root_b = self.crypto.sha256_bytes(b"fork-b-epoch-77")
        head_a = sc.create_epoch_head_attestation(self.crypto, self.liar_equiv, 77, root_a)
        head_b = sc.create_epoch_head_attestation(self.crypto, self.liar_equiv, 77, root_b)

        proof = sc.create_fraud_proof(
            self.crypto,
            self.challenger,
            head_a,
            conflicting_attestation=head_b,
            reason="double-signed-epoch-77",
        )
        receipt = court.adjudicate(proof)
        self.assertEqual(receipt.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(receipt.reason_code, "EPOCH_HEAD_EQUIVOCATION")
        self.assertTrue(receipt.challenger_sig_valid)
        self.assertTrue(receipt.attestation_sig_valid)
        self.assertTrue(receipt.conflicting_sig_valid)
        self.assertTrue(receipt.reexecution["equivocation"])
        self.assertEqual(receipt.bond_after_sats, 0)
        self.assertEqual(receipt.burned_sats, 750_000 - sc.COVENANT_FEE)
        self.assertEqual(receipt.trust_after, 0.0)
        self.assertEqual(court.trust_of(self.liar_equiv.pid), 0.0)
        self.assertTrue(receipt.court_conservation["conserved"])
        self.assertTrue(receipt.verify_receipt_hash(self.crypto))

    # ------------------------------------------------------------------ 7. Lying CONSERVATION_CLAIM slashed

    def test_07_lying_conservation_claim_slashed(self) -> None:
        court = self._new_court([
            (self.liar_cons_inf, 500_000),
            (self.liar_cons_neg, 500_000),
            (self.liar_cons_root, 500_000),
            (self.challenger, 500_000),
        ])

        # (a) Supply inflation lie: sum(balances) + burned == R_0 + 250_000
        att_inf = sc.create_conservation_attestation(
            self.crypto,
            self.liar_cons_inf,
            epoch=20,
            r0_sats=1_000_000,
            balances={"vault": 850_000, "minted_lie": 400_000},
            burned_sats=0,
            claimed_conserved=True,
        )
        r_inf = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_inf, reason="inflation"))
        self.assertEqual(r_inf.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(r_inf.reason_code, "CONSERVATION_VIOLATION")
        self.assertEqual(r_inf.reexecution["delta_sats"], 250_000)
        self.assertEqual(r_inf.trust_after, 0.0)
        self.assertTrue(r_inf.court_conservation["conserved"])
        self.assertTrue(r_inf.verify_receipt_hash(self.crypto))

        # (b) Negative-balance solvency lie hiding excess credit
        att_neg = sc.create_conservation_attestation(
            self.crypto,
            self.liar_cons_neg,
            epoch=21,
            r0_sats=1_000_000,
            balances={"inflated": 1_200_000, "debt_mask": -200_000},
            burned_sats=0,
            claimed_conserved=True,
        )
        r_neg = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_neg, reason="negative-bal"))
        self.assertEqual(r_neg.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(r_neg.reason_code, "CONSERVATION_VIOLATION")
        self.assertFalse(r_neg.reexecution["non_negative_ok"])
        self.assertEqual(r_neg.reexecution["negative_accounts"], ["debt_mask"])
        self.assertEqual(r_neg.trust_after, 0.0)
        self.assertTrue(r_neg.court_conservation["conserved"])
        self.assertTrue(r_neg.verify_receipt_hash(self.crypto))

        # (c) Mismatched state root commitment lie
        att_root = sc.create_conservation_attestation(
            self.crypto,
            self.liar_cons_root,
            epoch=22,
            r0_sats=1_000_000,
            balances={"vault": 700_000, "reserve": 200_000},
            burned_sats=100_000,
            claimed_conserved=True,
            claimed_state_root=bytes.fromhex("aa" * 32),
        )
        r_root = court.adjudicate(sc.create_fraud_proof(self.crypto, self.challenger, att_root, reason="bad-root"))
        self.assertEqual(r_root.verdict, sc.Verdict.SLASH_EXECUTED)
        self.assertEqual(r_root.reason_code, "CONSERVATION_STATE_ROOT_MISMATCH")
        self.assertFalse(r_root.reexecution["root_match"])
        self.assertEqual(r_root.trust_after, 0.0)
        self.assertTrue(r_root.court_conservation["conserved"])
        self.assertTrue(r_root.verify_receipt_hash(self.crypto))

    # ------------------------------------------------------------------ 8. Forged challenge & anti-framing

    def test_08_forged_challenge_signature_and_anti_framing_rejected(self) -> None:
        court = self._new_court([
            (self.liar_sha, 600_000),
            (self.honest, 600_000),
            (self.challenger, 500_000),
        ])
        trust_liar_before = court.trust_of(self.liar_sha.pid)
        trust_honest_before = court.trust_of(self.honest.pid)

        # (a) Forged challenger signature (1-byte flip on an otherwise valid lie proof)
        att_lie = sc.create_sha256_attestation(self.crypto, self.liar_sha, b"abc", claimed_digest=bytes(32))
        valid_proof = sc.create_fraud_proof(self.crypto, self.challenger, att_lie, reason="real-challenge")
        bad_sig_bytes = bytearray.fromhex(valid_proof.challenger_sig_hex)
        bad_sig_bytes[0] ^= 0x01
        forged_proof = replace(valid_proof, challenger_sig_hex=bytes(bad_sig_bytes).hex())

        r_forged = court.adjudicate(forged_proof)
        self.assertEqual(r_forged.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r_forged.reason_code, "INVALID_CHALLENGE_SIGNATURE")
        self.assertFalse(r_forged.challenger_sig_valid)
        self.assertEqual(r_forged.burned_sats, 0)
        self.assertEqual(court.minds[self.liar_sha.pid_hex].live_bond_sats, 600_000)
        self.assertAlmostEqual(court.trust_of(self.liar_sha.pid), trust_liar_before, places=12)
        self.assertTrue(r_forged.verify_receipt_hash(self.crypto))

        # (b) Tampered reason after challenger signed -> signature invalidated
        tampered_reason = replace(valid_proof, reason="tampered-after-sign")
        r_tampered = court.adjudicate(tampered_reason)
        self.assertEqual(r_tampered.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r_tampered.reason_code, "INVALID_CHALLENGE_SIGNATURE")
        self.assertFalse(r_tampered.challenger_sig_valid)
        self.assertTrue(r_tampered.verify_receipt_hash(self.crypto))

        # (c) Anti-framing: challenger mutates honest mind's CONSERVATION_CLAIM balances to try to frame them
        honest_cons = sc.create_conservation_attestation(
            self.crypto,
            self.honest,
            epoch=30,
            r0_sats=1_000_000,
            balances={"vault": 900_000},
            burned_sats=100_000,
            claimed_conserved=True,
        )
        framed_payload = dict(honest_cons.payload)
        framed_payload["balances"] = {"vault": 999_999}
        framed_att = replace(honest_cons, payload=framed_payload)
        framing_proof = sc.create_fraud_proof(self.crypto, self.challenger, framed_att, reason="frame-attempt")

        r_frame = court.adjudicate(framing_proof)
        self.assertEqual(r_frame.verdict, sc.Verdict.CHALLENGE_REJECTED)
        self.assertEqual(r_frame.reason_code, "INVALID_ATTESTATION_SIGNATURE")
        self.assertTrue(r_frame.challenger_sig_valid)
        self.assertFalse(r_frame.attestation_sig_valid)
        self.assertEqual(court.minds[self.honest.pid_hex].live_bond_sats, 600_000)
        self.assertAlmostEqual(court.trust_of(self.honest.pid), trust_honest_before, places=12)
        self.assertTrue(r_frame.verify_receipt_hash(self.crypto))

        # (d) Receipt tampering detection
        tampered_receipt = replace(r_frame, verdict=sc.Verdict.SLASH_EXECUTED)
        self.assertFalse(tampered_receipt.verify_receipt_hash(self.crypto))

    # ------------------------------------------------------------------ 9. Weight ablation control

    def test_09_weight_ablation_proves_weight_residency(self) -> None:
        ablated = sc.WeightCryptoEngine.from_shard(ablate="round")
        self.assertFalse(ablated.circuit_identity()["canonical_circuit_verified"])
        self.assertNotEqual(
            ablated.sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        # Valid BIP-340 vector 0 fails when sha256.round tensors are ablated.
        self.assertFalse(
            sc.verify_schnorr(
                ablated,
                bytes.fromhex(BIP340_V0_PUB),
                bytes.fromhex(BIP340_V0_SIG),
                BIP340_V0_MSG,
            )
        )

    # ------------------------------------------------------------------ 10. OPSEC & hygiene audit

    def test_10_opsec_zero_local_paths_secrets_and_pycache(self) -> None:
        # Ensure zero __pycache__ directories or .pyc bytecode files in our directory.
        pycache_hits = list(HERE.rglob("__pycache__")) + list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_hits, [], f"Forbidden bytecode artifacts found: {pycache_hits}")

        # Construct OPSEC patterns without embedding literal forbidden paths in this source file.
        win_drive_pat = re.compile(r"[A-Za-z]:" + r"\\" + r"(?:Users|Program Files|Windows)", re.IGNORECASE)
        unix_home_pat = re.compile(r"(?:/Users/|/home/|/root/)[A-Za-z0-9._-]+")
        secret_pat = re.compile(
            r"(?:BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY"
            r"|AKIA[0-9A-Z]{16}"
            r"|ghp_[A-Za-z0-9]{20,}"
            r"|sk-[A-Za-z0-9]{20,})"
        )

        checked = 0
        for p in sorted(HERE.iterdir()):
            if not p.is_file() or p.suffix not in (".py", ".md", ".json"):
                continue
            text = p.read_text(encoding="utf-8")
            checked += 1
            self.assertIsNone(win_drive_pat.search(text), f"Hardcoded Windows path found in {p.name}")
            self.assertIsNone(unix_home_pat.search(text), f"Hardcoded Unix home path found in {p.name}")
            self.assertIsNone(secret_pat.search(text), f"Secret/token pattern found in {p.name}")

        self.assertGreaterEqual(checked, 3, "Expected slashable_court.py, test_slashable_court.py, README.md")


if __name__ == "__main__":
    unittest.main(verbosity=2)
