#!/usr/bin/env python3
"""Comprehensive adversarial verification suite for `p4i-commit-reveal` (ZERO `hashlib`, ZERO `float`).

Poisons ALL 9 stdlib/C crypto modules BEFORE importing `commit_reveal_engine`:
    hashlib, _hashlib, _sha256, _sha512, _sha3, _blake2, _md5, _sha1, hmac = None

Verifies:
  1. 9-module strict crypto poison (in-process + fresh `python -B` subprocess + AST audit)
     AND zero-float AST audit on `commit_reveal_engine.py`
  2. Canonical FIPS 180-4 SHA-256 vectors (0..200 B), BIP-340 test vector 0, shard pinning
     (`252` tensors, `529,619,912` B), and exact `p4i/v2` commitment byte preimage sensitivity
  3. Commit/reveal deadline boundaries, temporal anti-copycat barrier, duplicate/replay rejection,
     BIP-340 envelope signatures, and output/logprob payload binding
  4. Salt uniqueness enforcement (zero-salt, in-round duplicate, cross-round replay)
  5. Commit-without-reveal griefing forfeiture (all-honest, partial grief, prime-number dust,
     total grief, reveal disagreement escalation) with exact integer `supply_drift == 0`
     and strict rejection of floats/bools/negatives
  6. Live anti-copycat cryptographic attack proof + exact rational game-theory equilibrium
     and tight minimum-bond boundaries
  7. `--ablate=round` causal weight-dependence break proof (library + CLI subprocess + `--demo`)
  8. Strict OPSEC & hygiene audit (0 secrets, 0 hardcoded local paths, 0 `__pycache__`)
"""
from __future__ import annotations

import sys

# Poison all 9 stdlib/C cryptographic hash & HMAC modules BEFORE importing engine code.
POISON_CRYPTO_MODULES: tuple[str, ...] = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)
for _mod in POISON_CRYPTO_MODULES:
    sys.modules[_mod] = None  # type: ignore[assignment]

import ast
from fractions import Fraction
import json
from pathlib import Path
import re
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import commit_reveal_engine as cre  # noqa: E402


# Official BIP-340 Schnorr Test Vector 0 (embedded constants; zero external crypto libs).
BIP340_V0_SEC = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
BIP340_V0_AUX = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
BIP340_V0_MSG = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
BIP340_V0_PUB = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
BIP340_V0_SIG = (
    "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
    "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
)

# Canonical FIPS 180-4 SHA-256 vectors (single-shot <= 120B and multi-block > 120B).
SHA256_KNOWN_VECTORS: tuple[tuple[bytes, str], ...] = (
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
)


class TestP4ICommitReveal(unittest.TestCase):
    crypto: cre.WeightSha256Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.crypto = cre.WeightSha256Engine()
        cls.alice = cre.ParticipantKeypair.from_seed(cls.crypto, "peer-alice")
        cls.bob = cre.ParticipantKeypair.from_seed(cls.crypto, "peer-bob")
        cls.carol = cre.ParticipantKeypair.from_seed(cls.crypto, "peer-carol")
        cls.griefer = cre.ParticipantKeypair.from_seed(cls.crypto, "peer-griefer")
        cls.model_sha = cls.crypto.sha256_hex(b"model-weights-sha256-v2")
        cls.tmpl_sha = cls.crypto.sha256_hex(b"chat-template-sha256-v2")
        cls.ctx_sha = cls.crypto.sha256_hex(b"context-messages-sha256-v2")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.crypto.close()

    def _base_config(
        self,
        job_id: str,
        *,
        commit_open_height: int = 10,
        commit_deadline: int = 20,
        reveal_deadline: int = 30,
        min_reveal_bond_sats: int = 100_000,
        job_bounty_sats: int = 10_000,
        min_participants: int = 2,
        require_signatures: bool = False,
    ) -> cre.RoundConfig:
        return cre.RoundConfig(
            job_id=job_id,
            model_weights_sha256=self.model_sha,
            chat_template_sha256=self.tmpl_sha,
            context_sha256=self.ctx_sha,
            commit_open_height=commit_open_height,
            commit_deadline=commit_deadline,
            reveal_deadline=reveal_deadline,
            min_reveal_bond_sats=min_reveal_bond_sats,
            job_bounty_sats=job_bounty_sats,
            min_participants=min_participants,
            require_signatures=require_signatures,
        )

    # ------------------------------------------------------------------ 1. 9-Module Poison & AST Audits

    def test_01_nine_module_crypto_poison_and_zero_float_ast(self) -> None:
        # In-process poison verification: every poisoned module raises ImportError & stays None.
        loaded = [m for m in POISON_CRYPTO_MODULES if sys.modules.get(m) is not None]
        self.assertEqual(loaded, [])
        for mod_name in POISON_CRYPTO_MODULES:
            with self.assertRaises(ImportError):
                __import__(mod_name)

        # AST audit on commit_reveal_engine.py AND efficacy/fast_qwencoin_runtime.py for 0 crypto imports.
        forbidden_set = set(POISON_CRYPTO_MODULES)
        runtime_path = cre._REPO_ROOT / "efficacy" / "fast_qwencoin_runtime.py"
        for py_file in (HERE / "commit_reveal_engine.py", runtime_path):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_set, f"Forbidden import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden_set, f"Forbidden from-import {node.module} in {py_file.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_set, f"Forbidden identifier {node.id} in {py_file.name}")

        # Strict ZERO-FLOAT AST audit on commit_reveal_engine.py.
        eng_tree = ast.parse((HERE / "commit_reveal_engine.py").read_text(encoding="utf-8"))
        float_hits: list[str] = []
        for node in ast.walk(eng_tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_hits.append(f"L{node.lineno}: float literal {node.value!r}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                float_hits.append(f"L{node.lineno}: float() call")
        self.assertEqual(float_hits, [], f"Zero-float violation in commit_reveal_engine.py: {float_hits}")

        # Fresh python -B subprocess with all 9 modules poisoned running full commitment + proof.
        probe = (
            "import sys, json\n"
            "POISON = ('hashlib','_hashlib','_sha256','_sha512','_sha3','_blake2','_md5','_sha1','hmac')\n"
            "for _m in POISON:\n"
            "    sys.modules[_m] = None\n"
            "import commit_reveal_engine as cre\n"
            "with cre.WeightSha256Engine() as c:\n"
            "    proof = cre.run_anti_copycat_proof(c)\n"
            "    loaded = [m for m in POISON if sys.modules.get(m) is not None]\n"
            "    assert loaded == [], loaded\n"
            "    assert proof['proof_passed']\n"
            "    assert proof['settlement_receipt']['ledger_conservation']['supply_drift'] == 0\n"
            "    print(json.dumps({'ok': True, 'loaded': loaded, 'verdict': proof['settlement_receipt']['verdict']}))\n"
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
        self.assertEqual(out["loaded"], [])
        self.assertEqual(out["verdict"], "CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE")

    # ------------------------------------------------------------------ 2. FIPS 180-4, BIP-340 & Commitment Formula

    def test_02_fips180_bip340_shard_identity_and_commitment_formula(self) -> None:
        ident = self.crypto.shard_identity()
        self.assertTrue(ident["file_bytes_match"])
        self.assertTrue(ident["tensor_count_match"])
        self.assertEqual(ident["tensor_count"], 252)
        self.assertEqual(ident["expected_shard_sha256"], cre.CANONICAL_SHARD_SHA256)
        self.assertTrue(ident["nist_empty_match"])
        self.assertTrue(ident["nist_abc_match"])
        self.assertTrue(ident["in_weights"])
        self.assertTrue(ident["zero_hashlib"])

        for data, expected_hex in SHA256_KNOWN_VECTORS:
            self.assertEqual(self.crypto.sha256_hex(data), expected_hex)

        # Official BIP-340 Schnorr Test Vector 0 parity in weights.
        pub, _ = cre.compute_xonly_pubkey(BIP340_V0_SEC)
        self.assertEqual(pub.hex(), BIP340_V0_PUB)
        sig = cre.sign_schnorr(self.crypto, BIP340_V0_SEC, BIP340_V0_MSG, aux=BIP340_V0_AUX)
        self.assertEqual(sig.hex(), BIP340_V0_SIG)
        self.assertTrue(cre.verify_schnorr(self.crypto, pub, sig, BIP340_V0_MSG))
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(cre.verify_schnorr(self.crypto, pub, bad_sig, BIP340_V0_MSG))

        # Exact p4i/v2 commitment preimage layout & single-bit sensitivity across all 5 fields.
        job_id = "job-formula-check-42"
        salt = cre.derive_unique_salt(
            self.crypto, job_id=job_id, pubkey_hex=self.alice.pubkey_hex, entropy_seed=b"s0"
        )
        out_sha = cre.compute_output_sha256(self.crypto, b"exact output bytes")
        lp_root = cre.compute_logprob_root(self.crypto, [-15, -3, -40, -1])

        preimage = cre.build_commitment_preimage(
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        expected_preimage = (
            b"p4i/v2/commit|"
            + job_id.encode("utf-8")
            + bytes.fromhex(self.alice.pubkey_hex)
            + bytes.fromhex(salt)
            + bytes.fromhex(out_sha)
            + bytes.fromhex(lp_root)
        )
        self.assertEqual(preimage, expected_preimage)
        self.assertEqual(len(preimage), 14 + len(job_id.encode("utf-8")) + 128)

        c0 = cre.compute_commitment(
            self.crypto,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        self.assertEqual(c0, self.crypto.sha256_hex(expected_preimage))

        def _flip_hex(h: str) -> str:
            b = bytearray(bytes.fromhex(h))
            b[0] ^= 1
            return b.hex()

        # Mutating any single bound field must alter C_i completely.
        self.assertNotEqual(
            c0,
            cre.compute_commitment(
                self.crypto,
                job_id=job_id + "x",
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
            ),
        )
        self.assertNotEqual(
            c0,
            cre.compute_commitment(
                self.crypto,
                job_id=job_id,
                pubkey_hex=_flip_hex(self.alice.pubkey_hex),
                salt_hex=salt,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
            ),
        )
        self.assertNotEqual(
            c0,
            cre.compute_commitment(
                self.crypto,
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=_flip_hex(salt),
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
            ),
        )
        self.assertNotEqual(
            c0,
            cre.compute_commitment(
                self.crypto,
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt,
                output_sha256_hex=_flip_hex(out_sha),
                logprob_root_hex=lp_root,
            ),
        )
        self.assertNotEqual(
            c0,
            cre.compute_commitment(
                self.crypto,
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt,
                output_sha256_hex=out_sha,
                logprob_root_hex=_flip_hex(lp_root),
            ),
        )

    # ------------------------------------------------------------------ 3. Deadlines, Signatures & Barriers

    def test_03_deadlines_barriers_signatures_and_payload_checks(self) -> None:
        eng = cre.CommitRevealEngine(self.crypto)
        eng.register_account("buyer", 100_000)
        eng.register_account(self.alice.pubkey_hex, 250_000)
        eng.register_account(self.bob.pubkey_hex, 250_000)
        eng.register_account(self.carol.pubkey_hex, 250_000)

        job_id = "job-deadlines-01"
        cfg = self._base_config(job_id, require_signatures=True)
        rnd = eng.open_round(cfg, buyer_account="buyer")
        self.assertEqual(rnd.phase_at(10), cre.RoundPhase.COMMIT_OPEN)
        self.assertEqual(rnd.phase_at(20), cre.RoundPhase.COMMIT_OPEN)
        self.assertEqual(rnd.phase_at(21), cre.RoundPhase.REVEAL_OPEN)

        out_bytes = b"deterministic model output payload"
        out_sha = cre.compute_output_sha256(self.crypto, out_bytes)
        lp_mn = [-5, -12, -2, -9]
        lp_root = cre.compute_logprob_root(self.crypto, lp_mn)
        salt_a = cre.derive_unique_salt(
            self.crypto, job_id=job_id, pubkey_hex=self.alice.pubkey_hex, entropy_seed=b"dl-a"
        )
        salt_b = cre.derive_unique_salt(
            self.crypto, job_id=job_id, pubkey_hex=self.bob.pubkey_hex, entropy_seed=b"dl-b"
        )
        c_a = cre.compute_commitment(
            self.crypto,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        c_b = cre.compute_commitment(
            self.crypto,
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=salt_b,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )

        # Commit before open window -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                commitment_hex=c_a,
                bond_sats=100_000,
                block_height=9,
            )
        self.assertEqual(ctx.exception.code, "COMMIT_WINDOW_NOT_OPEN")

        # Unsigned commit when require_signatures=True -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                commitment_hex=c_a,
                bond_sats=100_000,
                block_height=10,
            )
        self.assertEqual(ctx.exception.code, "MISSING_COMMIT_SIGNATURE")

        # Forged commit signature (signed by Bob's key claiming Alice's pubkey) -> rejected.
        forged_sig = cre.sign_commit_envelope(
            self.crypto,
            seckey=self.bob.seckey,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=c_a,
            bond_sats=100_000,
            block_height=10,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                commitment_hex=c_a,
                bond_sats=100_000,
                block_height=10,
                signature_hex=forged_sig,
            )
        self.assertEqual(ctx.exception.code, "INVALID_COMMIT_SIGNATURE")

        # Insufficient bond -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                commitment_hex=c_a,
                bond_sats=99_999,
                block_height=10,
            )
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_REVEAL_BOND")

        # Valid signed commits at exact boundaries: height=10 (open) and height=20 (deadline).
        sig_ca = cre.sign_commit_envelope(
            self.crypto,
            seckey=self.alice.seckey,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=c_a,
            bond_sats=100_000,
            block_height=10,
        )
        sig_cb = cre.sign_commit_envelope(
            self.crypto,
            seckey=self.bob.seckey,
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=c_b,
            bond_sats=100_000,
            block_height=20,
        )
        rec_a = eng.submit_commit(
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=c_a,
            bond_sats=100_000,
            block_height=10,
            signature_hex=sig_ca,
        )
        self.assertTrue(rec_a.commit_sig_verified)
        eng.submit_commit(
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=c_b,
            bond_sats=100_000,
            block_height=20,
            signature_hex=sig_cb,
        )

        # Duplicate commit by Alice -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                commitment_hex=self.crypto.sha256_hex(b"other"),
                bond_sats=100_000,
                block_height=15,
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_COMMIT_FOR_PUBKEY")

        # Late commit at commit_deadline + 1 -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_commit(
                job_id=job_id,
                pubkey_hex=self.carol.pubkey_hex,
                commitment_hex=self.crypto.sha256_hex(b"late"),
                bond_sats=100_000,
                block_height=21,
            )
        self.assertEqual(ctx.exception.code, "COMMIT_DEADLINE_PASSED")

        # Premature reveal at exact commit_deadline (20) -> rejected!
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt_a,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=20,
            )
        self.assertEqual(ctx.exception.code, "PREMATURE_REVEAL_FORBIDDEN")

        # Forged reveal signature -> rejected.
        sig_ra_forged = cre.sign_reveal_envelope(
            self.crypto,
            seckey=self.bob.seckey,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=21,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt_a,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
                signature_hex=sig_ra_forged,
            )
        self.assertEqual(ctx.exception.code, "INVALID_REVEAL_SIGNATURE")

        # Mismatched output_bytes or logprobs_milli_nats -> rejected.
        sig_ra = cre.sign_reveal_envelope(
            self.crypto,
            seckey=self.alice.seckey,
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=21,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt_a,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
                output_bytes=b"wrong output bytes",
                signature_hex=sig_ra,
            )
        self.assertEqual(ctx.exception.code, "OUTPUT_DIGEST_MISMATCH")

        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt_a,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
                output_bytes=out_bytes,
                logprobs_milli_nats=[-5, -12, -2, -999],
                signature_hex=sig_ra,
            )
        self.assertEqual(ctx.exception.code, "LOGPROB_ROOT_MISMATCH")

        # Valid signed reveals at exact boundaries: height=21 (first reveal slot) and height=30 (deadline).
        eng.submit_reveal(
            job_id=job_id,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=salt_a,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=21,
            output_bytes=out_bytes,
            logprobs_milli_nats=lp_mn,
            signature_hex=sig_ra,
        )
        # Duplicate reveal rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=salt_a,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=22,
                signature_hex=sig_ra,
            )
        self.assertEqual(ctx.exception.code, "ALREADY_REVEALED")

        # Late reveal at reveal_deadline + 1 -> rejected.
        sig_rb_late = cre.sign_reveal_envelope(
            self.crypto,
            seckey=self.bob.seckey,
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=salt_b,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=31,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=self.bob.pubkey_hex,
                salt_hex=salt_b,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=31,
                signature_hex=sig_rb_late,
            )
        self.assertEqual(ctx.exception.code, "REVEAL_DEADLINE_PASSED")

        # Valid reveal for Bob right at reveal_deadline=30.
        sig_rb = cre.sign_reveal_envelope(
            self.crypto,
            seckey=self.bob.seckey,
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=salt_b,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=30,
        )
        eng.submit_reveal(
            job_id=job_id,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=salt_b,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=30,
            output_bytes=out_bytes,
            logprobs_milli_nats=lp_mn,
            signature_hex=sig_rb,
        )

        # Finalize at exact reveal_deadline=30 -> rejected; at 31 -> succeeds; double-finalize -> rejected.
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.finalize_round(job_id, block_height=30)
        self.assertEqual(ctx.exception.code, "REVEAL_WINDOW_STILL_OPEN")

        receipt = eng.finalize_round(job_id, block_height=31)
        self.assertEqual(receipt.verdict, cre.SettlementVerdict.CONSENSUS_REVEALED_SETTLED)
        self.assertEqual(rnd.phase_at(31), cre.RoundPhase.FINALIZED)
        self.assertEqual(receipt.round_drift_sats, 0)
        self.assertEqual(receipt.ledger_conservation["supply_drift"], 0)
        self.assertEqual(eng.balance_of(self.alice.pubkey_hex), 255_000)
        self.assertEqual(eng.balance_of(self.bob.pubkey_hex), 255_000)
        self.assertEqual(eng.balance_of("buyer"), 90_000)
        self.assertTrue(receipt.verify_receipt_hash(self.crypto))

        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.finalize_round(job_id, block_height=32)
        self.assertEqual(ctx.exception.code, "ROUND_ALREADY_FINALIZED")

    # ------------------------------------------------------------------ 4. Salt Uniqueness (Zero, In-Round, Cross-Round)

    def test_04_salt_uniqueness_zero_in_round_and_cross_round(self) -> None:
        eng = cre.CommitRevealEngine(self.crypto)
        eng.register_account("buyer", 200_000)
        eng.register_account(self.alice.pubkey_hex, 500_000)
        eng.register_account(self.bob.pubkey_hex, 500_000)

        out_sha = cre.compute_output_sha256(self.crypto, b"salt-test-output")
        lp_root = cre.compute_logprob_root(self.crypto, [-1, -2])

        # Round 1: Zero salt rejected even if committed with all-zero salt; duplicate salt in round rejected.
        j1 = "job-salt-r1"
        eng.open_round(self._base_config(j1, min_participants=1), buyer_account="buyer")
        zero_salt = "0" * 64
        reused_salt = cre.derive_unique_salt(
            self.crypto, job_id=j1, pubkey_hex=self.alice.pubkey_hex, entropy_seed=b"salt-1"
        )
        c_alice_zero = cre.compute_commitment(
            self.crypto,
            job_id=j1,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=zero_salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        eng.submit_commit(
            job_id=j1,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=c_alice_zero,
            bond_sats=100_000,
            block_height=11,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=j1,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=zero_salt,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
            )
        self.assertEqual(ctx.exception.code, "ZERO_SALT_FORBIDDEN")

        # Bob commits with `reused_salt` and reveals validly in Round 1.
        c_bob_r1 = cre.compute_commitment(
            self.crypto,
            job_id=j1,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=reused_salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        eng.submit_commit(
            job_id=j1,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=c_bob_r1,
            bond_sats=100_000,
            block_height=12,
        )
        eng.submit_reveal(
            job_id=j1,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=reused_salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
            block_height=22,
        )
        r1 = eng.finalize_round(j1, block_height=31)
        # Alice's zero-salt commitment could never reveal -> forfeited!
        self.assertEqual(r1.forfeited_griefer_pubkeys, (self.alice.pubkey_hex,))
        self.assertEqual(r1.ledger_conservation["supply_drift"], 0)

        # Round 2: Cross-round salt replay MUST be rejected (`SALT_REUSE_DETECTED`)!
        j2 = "job-salt-r2"
        eng.open_round(self._base_config(j2, min_participants=1), buyer_account="buyer")
        c_bob_r2_replay = cre.compute_commitment(
            self.crypto,
            job_id=j2,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=reused_salt,
            output_sha256_hex=out_sha,
            logprob_root_hex=lp_root,
        )
        eng.submit_commit(
            job_id=j2,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=c_bob_r2_replay,
            bond_sats=100_000,
            block_height=11,
        )
        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.submit_reveal(
                job_id=j2,
                pubkey_hex=self.bob.pubkey_hex,
                salt_hex=reused_salt,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
            )
        self.assertEqual(ctx.exception.code, "SALT_REUSE_DETECTED")
        r2 = eng.finalize_round(j2, block_height=31)
        self.assertEqual(r2.ledger_conservation["supply_drift"], 0)

    # ------------------------------------------------------------------ 5. Griefing Forfeiture & Zero-Sum Conservation

    def test_05_griefing_forfeiture_prime_dust_disagreement_and_strict_ints(self) -> None:
        # Scenario A: 3 Honest + 1 Griefer with prime bond 100_003 sats and prime bounty 10_001 sats.
        eng = cre.CommitRevealEngine(self.crypto)
        eng.register_account("buyer", 200_000)
        for kp in (self.alice, self.bob, self.carol, self.griefer):
            eng.register_account(kp.pubkey_hex, 300_000)

        job_id = "job-prime-dust"
        eng.open_round(
            self._base_config(job_id, job_bounty_sats=10_001, min_participants=2),
            buyer_account="buyer",
        )
        out_sha = cre.compute_output_sha256(self.crypto, b"prime-dust-consensus")
        lp_root = cre.compute_logprob_root(self.crypto, [-7, -8, -9])

        honest_salts: dict[str, str] = {}
        for idx, kp in enumerate((self.alice, self.bob, self.carol)):
            s = cre.derive_unique_salt(
                self.crypto, job_id=job_id, pubkey_hex=kp.pubkey_hex, entropy_seed=f"h-{idx}".encode()
            )
            honest_salts[kp.pubkey_hex] = s
            c = cre.compute_commitment(
                self.crypto,
                job_id=job_id,
                pubkey_hex=kp.pubkey_hex,
                salt_hex=s,
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
            )
            eng.submit_commit(
                job_id=job_id, pubkey_hex=kp.pubkey_hex, commitment_hex=c, bond_sats=100_000, block_height=11
            )

        # Griefer locks prime bond 100_003 sats and never reveals.
        eng.submit_commit(
            job_id=job_id,
            pubkey_hex=self.griefer.pubkey_hex,
            commitment_hex=self.crypto.sha256_hex(b"griefer-never-reveals"),
            bond_sats=100_003,
            block_height=12,
        )

        for kp in (self.alice, self.bob, self.carol):
            eng.submit_reveal(
                job_id=job_id,
                pubkey_hex=kp.pubkey_hex,
                salt_hex=honest_salts[kp.pubkey_hex],
                output_sha256_hex=out_sha,
                logprob_root_hex=lp_root,
                block_height=21,
            )

        rec = eng.finalize_round(job_id, block_height=31)
        self.assertEqual(rec.verdict, cre.SettlementVerdict.CONSENSUS_SETTLED_WITH_GRIEF_FORFEITURE)
        self.assertEqual(rec.total_forfeited_sats, 100_003)
        self.assertEqual(rec.round_drift_sats, 0)
        self.assertEqual(rec.ledger_conservation["supply_drift"], 0)
        # 10_001 // 3 = 3_333 each (9_999), remainder 2 sats refunded to buyer!
        self.assertEqual(rec.buyer_bounty_refund_sats, 2)
        self.assertEqual(sum(rec.bounty_payouts_by_pubkey.values()), 9_999)
        # 100_003 forfeiture: buyer_comp = 20_000, burn = 50_001 + dust, honest_pool = 30_002 -> 10_000 * 3 + 2 dust to burn!
        self.assertEqual(rec.buyer_grief_comp_sats, 20_000)
        self.assertEqual(sum(rec.grief_bonus_by_pubkey.values()), 30_000)
        self.assertEqual(rec.burned_sats, 50_003)
        self.assertEqual(
            rec.burned_sats + rec.buyer_grief_comp_sats + sum(rec.grief_bonus_by_pubkey.values()),
            100_003,
        )
        self.assertEqual(eng.balance_of(self.griefer.pubkey_hex), 199_997)
        self.assertTrue(rec.verify_receipt_hash(self.crypto))

        # Scenario B: Total Griefing (0 honest revealers, 2 griefers) -> buyer refunded 100% bounty, honest share burned.
        j_total = "job-total-grief"
        eng.open_round(self._base_config(j_total, job_bounty_sats=12_000), buyer_account="buyer")
        eng.submit_commit(
            job_id=j_total,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=self.crypto.sha256_hex(b"tg-1"),
            bond_sats=100_000,
            block_height=11,
        )
        eng.submit_commit(
            job_id=j_total,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=self.crypto.sha256_hex(b"tg-2"),
            bond_sats=100_000,
            block_height=12,
        )
        rec_tg = eng.finalize_round(j_total, block_height=31)
        self.assertEqual(rec_tg.verdict, cre.SettlementVerdict.INSUFFICIENT_REVEALS_GRIEF_FORFEITED)
        self.assertEqual(rec_tg.buyer_bounty_refund_sats, 12_000)
        self.assertEqual(rec_tg.total_forfeited_sats, 200_000)
        self.assertEqual(rec_tg.buyer_grief_comp_sats, 40_000)
        self.assertEqual(rec_tg.burned_sats, 160_000)
        self.assertEqual(rec_tg.round_drift_sats, 0)
        self.assertEqual(rec_tg.ledger_conservation["supply_drift"], 0)

        # Scenario C: Honest Reveal Disagreement -> escalate to bisection court, refund buyer bounty & reveal bonds.
        j_dis = "job-disagree"
        eng.open_round(self._base_config(j_dis, job_bounty_sats=15_000), buyer_account="buyer")
        out_a = cre.compute_output_sha256(self.crypto, b"answer-A")
        out_b = cre.compute_output_sha256(self.crypto, b"answer-B-divergent")
        sa = cre.derive_unique_salt(self.crypto, job_id=j_dis, pubkey_hex=self.alice.pubkey_hex, entropy_seed=b"da")
        sb = cre.derive_unique_salt(self.crypto, job_id=j_dis, pubkey_hex=self.bob.pubkey_hex, entropy_seed=b"db")
        eng.submit_commit(
            job_id=j_dis,
            pubkey_hex=self.alice.pubkey_hex,
            commitment_hex=cre.compute_commitment(
                self.crypto,
                job_id=j_dis,
                pubkey_hex=self.alice.pubkey_hex,
                salt_hex=sa,
                output_sha256_hex=out_a,
                logprob_root_hex=lp_root,
            ),
            bond_sats=100_000,
            block_height=11,
        )
        eng.submit_commit(
            job_id=j_dis,
            pubkey_hex=self.bob.pubkey_hex,
            commitment_hex=cre.compute_commitment(
                self.crypto,
                job_id=j_dis,
                pubkey_hex=self.bob.pubkey_hex,
                salt_hex=sb,
                output_sha256_hex=out_b,
                logprob_root_hex=lp_root,
            ),
            bond_sats=100_000,
            block_height=12,
        )
        eng.submit_reveal(
            job_id=j_dis,
            pubkey_hex=self.alice.pubkey_hex,
            salt_hex=sa,
            output_sha256_hex=out_a,
            logprob_root_hex=lp_root,
            block_height=21,
        )
        eng.submit_reveal(
            job_id=j_dis,
            pubkey_hex=self.bob.pubkey_hex,
            salt_hex=sb,
            output_sha256_hex=out_b,
            logprob_root_hex=lp_root,
            block_height=22,
        )
        rec_dis = eng.finalize_round(j_dis, block_height=31)
        self.assertEqual(rec_dis.verdict, cre.SettlementVerdict.REVEAL_DISAGREEMENT_ESCALATE_BISECTION)
        self.assertFalse(rec_dis.consensus_reached)
        self.assertEqual(rec_dis.buyer_bounty_refund_sats, 15_000)
        self.assertEqual(rec_dis.total_forfeited_sats, 0)
        self.assertEqual(rec_dis.burned_sats, 0)
        self.assertEqual(rec_dis.round_drift_sats, 0)
        self.assertEqual(rec_dis.ledger_conservation["supply_drift"], 0)

        # Strict rejection of float, bool, and negative integer amounts.
        for bad_val in (100_000.0, True, False, "100000"):
            with self.assertRaises(cre.CommitRevealError) as ctx:
                eng.register_account(f"bad-{bad_val!r}", bad_val)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_INTEGER_AMOUNT")

        with self.assertRaises(cre.CommitRevealError) as ctx:
            eng.register_account("neg-acct", -1)
        self.assertEqual(ctx.exception.code, "INTEGER_BELOW_MINIMUM")

    # ------------------------------------------------------------------ 6. Anti-Copycat Proof & Game Theory

    def test_06_anti_copycat_proof_and_exact_game_theory_bounds(self) -> None:
        proof = cre.run_anti_copycat_proof(self.crypto)
        self.assertTrue(proof["proof_passed"])
        blocked = proof["attack_vectors_blocked"]
        self.assertEqual(blocked["raw_commitment_replay"], "DUPLICATE_COMMITMENT_DIGEST")
        self.assertEqual(blocked["premature_reveal_fishing"], "PREMATURE_REVEAL_FORBIDDEN")
        self.assertEqual(blocked["late_post_reveal_commit"], "COMMIT_DEADLINE_PASSED")
        self.assertEqual(blocked["unsealed_reveal_jump_in"], "NO_PRIOR_COMMITMENT")
        self.assertEqual(blocked["bait_and_switch_reveal_of_honest_output"], "COMMITMENT_MISMATCH")
        self.assertEqual(blocked["peer_salt_replay"], "DUPLICATE_SALT_IN_ROUND")
        self.assertEqual(proof["settlement_receipt"]["round_drift_sats"], 0)
        self.assertEqual(proof["settlement_receipt"]["ledger_conservation"]["supply_drift"], 0)

        # Exact rational game-theory equilibrium & tight boundary verification.
        g = cre.analyze_commit_reveal_game(
            bounty_share_sats=10_000,
            honest_compute_cost_sats=3_000,
            cheap_guess_cost_sats=0,
            reveal_bond_sats=50_000,
            wrong_reveal_slash_sats=50_000,
            guess_space_size=10,
            grief_external_gain_sats=5_000,
        )
        self.assertTrue(g.honest_participation_profitable)
        self.assertTrue(g.unsealed_copycat_dominates)
        self.assertTrue(g.sealed_honest_strictly_dominates)
        self.assertTrue(g.copycat_negative_ev)
        self.assertTrue(g.griefer_negative_ev)
        self.assertEqual(g.expected_payoff_honest, Fraction(7_000, 1))
        self.assertEqual(g.expected_payoff_unsealed_copycat, Fraction(10_000, 1))
        self.assertEqual(g.expected_payoff_copycat_abort, Fraction(10_000 - 9 * 50_000, 10))
        self.assertEqual(g.expected_payoff_griefer, Fraction(5_000 - 50_000, 1))

        # Tightness check on `min_bond_negative_ev_copycat_abort_sats` (= floor(10000/9)+1 = 1112):
        self.assertEqual(g.min_bond_negative_ev_copycat_abort_sats, 1_112)
        g_at = cre.analyze_commit_reveal_game(
            bounty_share_sats=10_000,
            honest_compute_cost_sats=3_000,
            reveal_bond_sats=1_112,
            wrong_reveal_slash_sats=1_112,
            guess_space_size=10,
            grief_external_gain_sats=0,
        )
        g_below = cre.analyze_commit_reveal_game(
            bounty_share_sats=10_000,
            honest_compute_cost_sats=3_000,
            reveal_bond_sats=1_111,
            wrong_reveal_slash_sats=1_111,
            guess_space_size=10,
            grief_external_gain_sats=0,
        )
        self.assertLess(g_at.expected_payoff_copycat_abort, 0)
        self.assertGreater(g_below.expected_payoff_copycat_abort, 0)

        # Tightness check on `min_bond_anti_grief_sats` (= G + 1 = 5001):
        self.assertEqual(g.min_bond_anti_grief_sats, 5_001)
        g_grief_eq = cre.analyze_commit_reveal_game(
            bounty_share_sats=10_000,
            honest_compute_cost_sats=3_000,
            reveal_bond_sats=5_000,
            wrong_reveal_slash_sats=5_000,
            guess_space_size=10,
            grief_external_gain_sats=5_000,
        )
        self.assertEqual(g_grief_eq.expected_payoff_griefer, 0)
        self.assertFalse(g_grief_eq.griefer_negative_ev)

    # ------------------------------------------------------------------ 7. `--ablate=round` & CLI Proof

    def test_07_ablate_round_break_proof_and_cli(self) -> None:
        ab = cre.run_ablation_round_proof(ablate="round")
        self.assertTrue(ab["proof_passed"])
        self.assertTrue(ab["nist_abc_diverged"])
        self.assertTrue(ab["commitment_diverged"])
        self.assertTrue(ab["intact_reveal_passed"])
        self.assertTrue(ab["ablated_reveal_failed"])
        self.assertEqual(ab["ablated_reveal_error_code"], "COMMITMENT_MISMATCH")
        self.assertGreater(ab["commitment_hamming_bits_of_256"], 0)

        # Subprocess CLI `--ablate=round` check.
        proc_ab = subprocess.run(
            [sys.executable, "-B", str(HERE / "commit_reveal_engine.py"), "--ablate=round"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_ab.returncode, 0, f"CLI --ablate=round failed:\n{proc_ab.stderr}")
        ab_json = json.loads(proc_ab.stdout)
        self.assertTrue(ab_json["proof_passed"])
        self.assertEqual(ab_json["ablated_reveal_error_code"], "COMMITMENT_MISMATCH")

        # Subprocess CLI `--demo` check.
        proc_demo = subprocess.run(
            [sys.executable, "-B", str(HERE / "commit_reveal_engine.py"), "--demo"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_demo.returncode, 0, f"CLI --demo failed:\n{proc_demo.stderr}")
        demo_json = json.loads(proc_demo.stdout)
        self.assertTrue(demo_json["all_passed"])
        self.assertEqual(
            demo_json["anti_copycat_proof"]["settlement_receipt"]["ledger_conservation"]["supply_drift"],
            0,
        )

    # ------------------------------------------------------------------ 8. OPSEC & Hygiene Self-Audit

    def test_08_opsec_and_hygiene_self_audit(self) -> None:
        # Zero __pycache__ / .pyc clutter inside owned directory.
        pycache_dirs = list(HERE.rglob("__pycache__"))
        pyc_files = list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_dirs, [], f"Found __pycache__: {pycache_dirs}")
        self.assertEqual(pyc_files, [], f"Found .pyc files: {pyc_files}")

        # Zero secrets or hardcoded workstation user paths across all files in owned directory.
        secret_patterns = (
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        )
        local_path_patterns = (
            re.compile(r"[A-Za-z]:\\Users\\[^\s`\"')>,;]+"),
            re.compile(r"[A-Za-z]:/Users/[^\s`\"')>,;]+"),
            re.compile(r"(?<![A-Za-z0-9_.-])/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+/"),
        )
        for path in sorted(HERE.iterdir()):
            if not path.is_file() or path.suffix.lower() not in (".py", ".md", ".json", ".txt"):
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if path.suffix.lower() == ".py" and "re.compile(" in line:
                    continue
                for pat in (*secret_patterns, *local_path_patterns):
                    self.assertIsNone(
                        pat.search(line),
                        f"OPSEC leak in {path.name}:{lineno}: {line.strip()!r}",
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
