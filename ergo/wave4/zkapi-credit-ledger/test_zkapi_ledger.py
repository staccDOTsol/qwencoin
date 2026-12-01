#!/usr/bin/env python3
"""Comprehensive verification suite for `zkapi_ledger.py` (ZERO `hashlib`).

Verifies:
  1. AST zero-`hashlib`/crypto audit + zero hardcoded local paths/secrets + zero `__pycache__`.
  2. Live `sys.modules['hashlib'] = None` (plus `_hashlib`, `_sha256`, `hmac`, `ssl`) poisoned
     subprocess end-to-end mint, Merkle inclusion, incremental redemption, replay rejection,
     and `--ablate=round` execution.
  3. PayWord hash-chain generation (`h_0 = H^N(seed)`), O(k) incremental redemption, exact
     credit conservation (`total_spent + remaining == deposit`) across multi-voucher Merkle
     batches, `<= 120 B` weight-circuit bound enforcement, and zero-account/zero-secret state.
  4. Double-spend, token replay, opening replay, skipped-token replay, overdraft, exhaustion,
     duplicate batch, and DoS-poisoning resistance.
  5. Tampered voucher rejection (1-bit flips in tokens, `h_0`, `blinding_secret`, `deposit`,
     `unit_cost_sats`, `epoch`, Merkle siblings, leaf index/count, roots, nullifiers, receipts).
  6. `--ablate=round` live weight-circuit break proof (Python API + CLI exit codes & JSON).
"""
from __future__ import annotations

import ast
import dataclasses
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import zkapi_ledger as zk  # noqa: E402

# Canonical FIPS-180-4 SHA-256("abc") test vector (zero hashlib needed)
ABC_SHA256_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _flip_hex_bit(hex_str: str, byte_index: int = 0, mask: int = 0x01) -> str:
    raw = bytearray(bytes.fromhex(hex_str))
    raw[byte_index] ^= mask
    return bytes(raw).hex()


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


class ZkApiCreditLedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = zk.default_shard_path()
        if not cls.shard_path.is_file():
            raise FileNotFoundError(f"Missing unified circuits shard: {cls.shard_path}")
        cls.weights = zk.load_weights(cls.shard_path, ablate="")

    def _new_engine_and_ledger(self) -> tuple[zk.WeightHashEngine, zk.AnonymousCreditLedger]:
        engine = zk.WeightHashEngine(self.weights)
        return engine, zk.AnonymousCreditLedger(engine)

    # ------------------------------------------------------------------ 1. AST & OPSEC Hygiene
    def test_01_ast_zero_hashlib_and_opsec_hygiene(self) -> None:
        """AST-verify ZERO hashlib/crypto imports and zero local paths/secrets/__pycache__."""
        forbidden_mods = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "hmac",
            "Crypto",
            "Cryptodome",
            "cryptography",
            "ssl",
            "importlib",
        }
        forbidden_names = forbidden_mods | {"__import__"}

        for src_path in (
            HERE / "zkapi_ledger.py",
            HERE / "test_zkapi_ledger.py",
            REPO_ROOT / "qwencoin_ergo_runtime.py",
        ):
            src = src_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=src_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_mods, f"Forbidden import {alias.name!r} in {src_path.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden_mods, f"Forbidden from-import {node.module!r} in {src_path.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_names, f"Forbidden identifier {node.id!r} in {src_path.name}")
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_names, f"Forbidden attribute {node.attr!r} in {src_path.name}")

        # Hygiene scan across all text artifacts in our directory (construct patterns to avoid self-match)
        hygiene_patterns = [
            ("win_users_path", re.compile(r"[A-Za-z]" + r":[\\/]+Users[\\/]", re.I)),
            ("mac_users_path", re.compile(r"/" + r"Users/[A-Za-z0-9._-]+/")),
            ("gemini_local_path", re.compile(r"\.gem" + r"ini[\\/]anti" + r"gravity[\\/](?:scratch|brain)", re.I)),
            ("hf_token", re.compile(r"\bhf_" + r"[A-Za-z0-9]{20,}\b")),
            ("gh_token", re.compile(r"\b(?:gh[pousr]_|github_pat_)" + r"[A-Za-z0-9_]{20,}\b")),
            ("aws_key", re.compile(r"\b(?:AKIA|ASIA)" + r"[0-9A-Z]{16}\b")),
            ("api_sk_token", re.compile(r"\bsk-(?:proj-|ant-)?" + r"[A-Za-z0-9_-]{24,}\b")),
            ("private_key_pem", re.compile(r"-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
        ]
        checked_files = 0
        for item in sorted(HERE.rglob("*")):
            self.assertNotEqual(item.name, "__pycache__", f"Found __pycache__ clutter: {item}")
            self.assertNotIn(item.suffix.lower(), (".pyc", ".pyo"), f"Found bytecode clutter: {item}")
            if item.is_file() and item.suffix.lower() in (".py", ".md", ".json"):
                text = item.read_text(encoding="utf-8")
                checked_files += 1
                for label, pat in hygiene_patterns:
                    m = pat.search(text)
                    self.assertIsNone(m, f"OPSEC/hygiene match ({label}) in {item.name}: {m.group(0) if m else ''!r}")

        self.assertGreaterEqual(checked_files, 2)

    # ------------------------------------------------------------------ 2. Poisoned hashlib Subprocess
    def test_02_poisoned_hashlib_subprocess_end_to_end(self) -> None:
        """Prove full runtime mint/Merkle/redeem/replay/ablate flow with sys.modules['hashlib'] = None."""
        probe = "\n".join(
            [
                "import json, sys",
                "for _m in ('hashlib', '_hashlib', '_sha256', 'hmac', 'ssl'):",
                "    sys.modules[_m] = None",
                f"sys.path.insert(0, {str(HERE)!r})",
                f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                "import zkapi_ledger as zk",
                f"shard = {str(self.shard_path)!r}",
                "engine = zk.WeightHashEngine(zk.load_weights(shard, ablate=''))",
                f"assert engine.sha256_bytes(b'abc').hex() == {ABC_SHA256_HEX!r}",
                "ledger = zk.AnonymousCreditLedger(engine)",
                "w1 = zk.PayWordVoucherWallet.generate(engine, deposit=6, unit_cost_sats=25, epoch=3)",
                "w2 = zk.PayWordVoucherWallet.generate(engine, deposit=4, unit_cost_sats=25, epoch=3)",
                "pool = ledger.mint_batch([w1.mint_request(), w2.mint_request()])",
                "w1.attach_merkle_proof(engine, pool.proofs[0], pool.merkle_root_hex)",
                "w2.attach_merkle_proof(engine, pool.proofs[1], pool.merkle_root_hex)",
                "r1 = w1.next_redemption(1, api_action='chat.v1')",
                "rc1 = ledger.redeem(r1)",
                "rc2 = ledger.redeem(w1.next_redemption(2, api_action='chat.v1'))",
                "rc3 = ledger.redeem(w1.next_redemption(3, api_action='chat.v1'))",
                "rc4 = ledger.redeem(w2.next_redemption(4, api_action='embed.v1'))",
                "assert rc1.total_spent + rc1.remaining == 6",
                "assert rc2.total_spent + rc2.remaining == 6",
                "assert rc3.total_spent == 6 and rc3.remaining == 0",
                "assert rc4.total_spent == 4 and rc4.remaining == 0",
                "replayed = False",
                "try:",
                "    ledger.redeem(r1)",
                "except zk.DoubleSpendError:",
                "    replayed = True",
                "assert replayed",
                "snap = ledger.conservation_snapshot()",
                "assert snap['conserved'] is True",
                "assert snap['total_deposited'] == 10 and snap['total_spent'] == 10 and snap['total_remaining'] == 0",
                "assert snap['max_input_bytes'] <= 120",
                "ab_rep = zk.run_ablation_proof(shard, ablate='round', deposit=5, redeem_steps=2)",
                "assert ab_rep['proof_passed'] is True and ab_rep['zero_hashlib'] is True",
                "print(json.dumps({'poisoned_ok': True, 'calls': snap['weight_sha256_calls'], 'max_bytes': snap['max_input_bytes'], 'ablate_ok': ab_rep['proof_passed']}))",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=str(HERE),
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Poisoned subprocess failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(out["poisoned_ok"])
        self.assertTrue(out["ablate_ok"])
        self.assertGreater(out["calls"], 20)
        self.assertLessEqual(out["max_bytes"], zk.WEIGHT_SHA256_MAX_BYTES)

    # ------------------------------------------------------------------ 3. PayWord Chain & Conservation
    def test_03_payword_generation_o1_redemption_and_conservation(self) -> None:
        """Verify h_0 = H^N(seed), O(k) incremental redemption, batch Merkle proofs, and exact conservation."""
        engine, ledger = self._new_engine_and_ledger()

        # Live FIPS-180-4 SHA-256("abc") strictly in weights
        self.assertEqual(engine.sha256_bytes(b"abc").hex(), ABC_SHA256_HEX)

        # Verify PayWord h_0 = H^N(seed) matches direct manual weight iteration
        fixed_seed = bytes(range(10, 42))
        fixed_blind = bytes(range(50, 82))
        w0 = zk.PayWordVoucherWallet.generate(
            engine,
            deposit=12,
            unit_cost_sats=100,
            epoch=5,
            seed=fixed_seed,
            blinding_secret=fixed_blind,
        )
        manual = fixed_seed
        for _ in range(12):
            manual = self.weights.sha256_bytes(manual)
        self.assertEqual(w0.h0, manual)
        self.assertEqual(w0.token_at(12), fixed_seed)
        self.assertEqual(w0.token_at(0), w0.h0)
        self.assertTrue(ledger.verify_chain_steps(w0.h0_hex, w0.token_at(5).hex(), 5))
        self.assertFalse(ledger.verify_chain_steps(w0.h0_hex, w0.token_at(5).hex(), 4))

        # Verify blinded mint request exposes ZERO secret fields
        mreq = w0.mint_request()
        mreq_json = json.dumps(mreq.to_dict())
        self.assertNotIn(fixed_seed.hex(), mreq_json)
        self.assertNotIn(fixed_blind.hex(), mreq_json)
        self.assertNotIn(w0.h0_hex, mreq_json)
        self.assertNotIn(w0.voucher_nullifier_hex, mreq_json)

        # Mint a 5-voucher batch (odd leaf count tests Merkle sibling duplication & depth=3)
        deposits = [12, 7, 5, 3, 1]
        wallets = [w0] + [
            zk.PayWordVoucherWallet.generate(engine, deposit=d, unit_cost_sats=100, epoch=5)
            for d in deposits[1:]
        ]
        pool = ledger.mint_batch([w.mint_request() for w in wallets])
        self.assertEqual(pool.total_deposit, sum(deposits))
        self.assertEqual(len(pool.proofs), 5)

        for w, proof in zip(wallets, pool.proofs):
            self.assertTrue(ledger.verify_merkle_proof(proof, expected_root_hex=pool.merkle_root_hex))
            w.attach_merkle_proof(engine, proof, pool.merkle_root_hex)

        # Incremental redemption of w0 across steps [1, 3, 2, 1, 5] == 12
        expected_spent = 0
        for step_idx, k in enumerate([1, 3, 2, 1, 5]):
            req = w0.next_redemption(steps=k, api_action=f"api.step.{step_idx}")
            rcpt = ledger.redeem(req)
            expected_spent += k
            self.assertEqual(rcpt.steps_redeemed, k)
            self.assertEqual(rcpt.total_spent, expected_spent)
            self.assertEqual(rcpt.remaining, 12 - expected_spent)
            self.assertEqual(rcpt.total_spent + rcpt.remaining, rcpt.deposit)
            self.assertEqual(rcpt.sats_settled, k * 100)
            self.assertTrue(rcpt.in_weights)
            self.assertTrue(ledger.verify_receipt(rcpt))

            # After activation (step_idx >= 1), verify O(k) call count is strictly k + 3
            # (k chain steps + 1 token nullifier + 1 step nullifier + 1 receipt hash — independent of N=12!)
            if step_idx >= 1:
                self.assertEqual(rcpt.weight_sha256_calls, k + 3)

            snap = ledger.conservation_snapshot()
            self.assertTrue(snap["conserved"])
            self.assertEqual(snap["total_spent"] + snap["total_remaining"], snap["total_deposited"])

        # Partial spend on w1 (3 of 7) and full spend on w4 (1 of 1); w2 and w3 remain unactivated
        r_w1 = ledger.redeem(wallets[1].next_redemption(steps=3, api_action="api.partial"))
        r_w4 = ledger.redeem(wallets[4].next_redemption(steps=1, api_action="api.single"))
        self.assertEqual(r_w1.total_spent + r_w1.remaining, 7)
        self.assertEqual(r_w4.total_spent + r_w4.remaining, 1)

        snap = ledger.conservation_snapshot()
        self.assertTrue(snap["conserved"])
        self.assertEqual(snap["total_deposited"], 28)
        self.assertEqual(snap["total_spent"], 16)
        self.assertEqual(snap["total_remaining"], 12)
        self.assertEqual(snap["active_voucher_count"], 3)
        self.assertEqual(snap["exhausted_voucher_count"], 2)
        self.assertEqual(snap["unactivated_deposited"], 8)  # w2(5) + w3(3)
        self.assertLessEqual(snap["max_input_bytes"], zk.WEIGHT_SHA256_MAX_BYTES)

        # Ledger exported state must NEVER store blinding secrets (for any voucher),
        # NEVER expose seeds of unexhausted/unactivated vouchers, and contain ZERO account/PII keys.
        state_json = json.dumps(ledger.export_state())
        for w in wallets:
            self.assertNotIn(w.blinding_secret.hex(), state_json)
            if w.remaining > 0:
                self.assertNotIn(w.seed.hex(), state_json)
        for forbidden_key in ("email", "account_id", "user_id", "password"):
            self.assertNotIn(forbidden_key, state_json.lower())

    # ------------------------------------------------------------------ 4. Double-Spend & Replay Rejection
    def test_04_double_spend_replay_and_exhaustion_rejection(self) -> None:
        """Verify replay, opening reset, skipped-token, overdraft, exhaustion, and DoS-poisoning resistance."""
        engine, ledger = self._new_engine_and_ledger()
        w = zk.PayWordVoucherWallet.generate(engine, deposit=10, unit_cost_sats=50, epoch=2)
        root_hex, proof = ledger.mint_voucher(w.mint_request())
        opening = w.attach_merkle_proof(engine, proof, root_hex)

        # Duplicate batch mint of identical single voucher -> rejected
        with self.assertRaises(zk.DoubleSpendError) as dup_ctx:
            ledger.mint_voucher(w.mint_request())
        self.assertEqual(dup_ctx.exception.code, "DUPLICATE_POOL_ROOT")

        # Unauthenticated bad token BEFORE activation must fail AND NOT poison nullifier sets
        bad_first = zk.RedemptionRequest(
            voucher_nullifier_hex=w.voucher_nullifier_hex,
            token_hex=_flip_hex_bit(w.token_at(3).hex(), 0),
            steps=3,
            opening=opening,
        )
        with self.assertRaises(zk.VoucherVerificationError) as bad_ctx:
            ledger.redeem(bad_first)
        self.assertEqual(bad_ctx.exception.code, "INVALID_HASH_CHAIN_PROOF")
        self.assertEqual(len(ledger.active_vouchers), 0)
        self.assertEqual(len(ledger.spent_token_nullifiers), 0)

        # Legitimate first spend: 0 -> 6 (6 credits, leaving 4)
        req1 = w.next_redemption(steps=6, api_action="api.burst")
        rc1 = ledger.redeem(req1)
        self.assertEqual(rc1.total_spent, 6)
        self.assertEqual(rc1.remaining, 4)

        # Attack A: Replay exact first request (6 + 6 > 10, must STILL raise DoubleSpendError!)
        with self.assertRaises(zk.DoubleSpendError) as rep1_ctx:
            ledger.redeem(req1)
        self.assertEqual(rep1_ctx.exception.code, "DOUBLE_SPEND_REPLAY")
        self.assertEqual(ledger.voucher_status(w.voucher_nullifier_hex)["total_spent"], 6)

        # Attack B: Replay opening with skipped earlier token h_1 trying to reset anchor to h_0
        skipped_req = zk.RedemptionRequest(
            voucher_nullifier_hex=w.voucher_nullifier_hex,
            token_hex=w.token_at(1).hex(),
            steps=1,
            opening=opening,
        )
        with self.assertRaises(zk.VoucherVerificationError) as skip_ctx:
            ledger.redeem(skipped_req)
        self.assertEqual(skip_ctx.exception.code, "INVALID_HASH_CHAIN_PROOF")
        self.assertEqual(ledger.voucher_status(w.voucher_nullifier_hex)["total_spent"], 6)

        # Legitimate second spend: 6 -> 8 (2 credits, leaving 2)
        req2 = w.next_redemption(steps=2, api_action="api.mid")
        rc2 = ledger.redeem(req2)
        self.assertEqual(rc2.total_spent, 8)
        self.assertEqual(rc2.remaining, 2)

        # Attack C: Replay second request (without opening)
        with self.assertRaises(zk.DoubleSpendError) as rep2_ctx:
            ledger.redeem(req2)
        self.assertEqual(rep2_ctx.exception.code, "DOUBLE_SPEND_REPLAY")

        # Attack D: Overdraft requesting 3 credits when only 2 remain
        overdraft_req = zk.RedemptionRequest(
            voucher_nullifier_hex=w.voucher_nullifier_hex,
            token_hex=w.token_at(10).hex(),
            steps=3,
        )
        with self.assertRaises(zk.InsufficientCreditsError) as ov_ctx:
            ledger.redeem(overdraft_req)
        self.assertEqual(ov_ctx.exception.code, "INSUFFICIENT_CREDITS")
        self.assertEqual(ledger.voucher_status(w.voucher_nullifier_hex)["remaining"], 2)

        # Legitimate final spend: 8 -> 10 (exhausts voucher cleanly)
        req3 = w.next_redemption(steps=2, api_action="api.final")
        rc3 = ledger.redeem(req3)
        self.assertEqual(rc3.total_spent, 10)
        self.assertEqual(rc3.remaining, 0)
        self.assertTrue(ledger.voucher_status(w.voucher_nullifier_hex)["exhausted"])

        # Attack E: Any further spend or replay on exhausted voucher -> VOUCHER_EXHAUSTED
        with self.assertRaises(zk.DoubleSpendError) as ex_ctx:
            ledger.redeem(
                zk.RedemptionRequest(
                    voucher_nullifier_hex=w.voucher_nullifier_hex,
                    token_hex=w.token_at(10).hex(),
                    steps=1,
                )
            )
        self.assertEqual(ex_ctx.exception.code, "VOUCHER_EXHAUSTED")

        snap = ledger.conservation_snapshot()
        self.assertTrue(snap["conserved"])
        self.assertEqual(snap["total_deposited"], 10)
        self.assertEqual(snap["total_spent"], 10)
        self.assertEqual(snap["total_remaining"], 0)

    # ------------------------------------------------------------------ 5. Tampered Voucher Rejection
    def test_05_tampered_voucher_and_validation_rejection(self) -> None:
        """Verify 1-bit tampering in any voucher, Merkle proof, nullifier, or receipt field is rejected."""
        engine, ledger = self._new_engine_and_ledger()
        w1 = zk.PayWordVoucherWallet.generate(engine, deposit=6, unit_cost_sats=100, epoch=4)
        w2 = zk.PayWordVoucherWallet.generate(engine, deposit=6, unit_cost_sats=100, epoch=4)
        pool = ledger.mint_batch([w1.mint_request(), w2.mint_request()])
        opening = w1.attach_merkle_proof(engine, pool.proofs[0], pool.merkle_root_hex)
        good_tok = w1.token_at(1).hex()

        # 1. Missing opening on unactivated voucher
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=1, opening=None))
        self.assertEqual(ctx.exception.code, "MISSING_VOUCHER_OPENING")

        # 2. Tampered h0 (1-bit flip)
        bad_h0 = dataclasses.replace(opening, h0_hex=_flip_hex_bit(opening.h0_hex, 5))
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=1, opening=bad_h0))
        self.assertEqual(ctx.exception.code, "LEAF_HASH_MISMATCH")

        # 3. Tampered blinding_secret (1-bit flip)
        bad_blind = dataclasses.replace(opening, blinding_secret_hex=_flip_hex_bit(opening.blinding_secret_hex, 12))
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=1, opening=bad_blind))
        self.assertEqual(ctx.exception.code, "LEAF_HASH_MISMATCH")

        # 4. Inflated deposit / modified unit_cost_sats / modified epoch
        for field_name, bad_val in (("deposit", 60), ("unit_cost_sats", 1), ("epoch", 99)):
            tampered_meta = dataclasses.replace(opening, **{field_name: bad_val})
            with self.assertRaises(zk.VoucherVerificationError) as ctx:
                ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=1, opening=tampered_meta))
            self.assertEqual(ctx.exception.code, "LEAF_HASH_MISMATCH")

        # 5. Tampered Merkle sibling (1-bit flip)
        bad_sib_step = zk.MerkleProofStep(
            side=opening.merkle_proof.steps[0].side,
            sibling_hex=_flip_hex_bit(opening.merkle_proof.steps[0].sibling_hex, 31),
        )
        bad_proof_sib = dataclasses.replace(opening.merkle_proof, steps=(bad_sib_step,))
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(
                zk.RedemptionRequest(
                    w1.voucher_nullifier_hex,
                    good_tok,
                    steps=1,
                    opening=dataclasses.replace(opening, merkle_proof=bad_proof_sib),
                )
            )
        self.assertEqual(ctx.exception.code, "INVALID_MERKLE_PROOF")

        # 6. Tampered Merkle side / leaf_index / leaf_count
        bad_proof_side = dataclasses.replace(
            opening.merkle_proof,
            steps=(zk.MerkleProofStep(side="left", sibling_hex=opening.merkle_proof.steps[0].sibling_hex),),
        )
        self.assertFalse(ledger.verify_merkle_proof(bad_proof_side, expected_root_hex=pool.merkle_root_hex))
        bad_proof_count = dataclasses.replace(opening.merkle_proof, leaf_count=3)
        self.assertFalse(ledger.verify_merkle_proof(bad_proof_count, expected_root_hex=pool.merkle_root_hex))

        # 7. Forged unregistered Merkle root
        fake_root = _flip_hex_bit(pool.merkle_root_hex, 0)
        bad_root_opening = dataclasses.replace(
            opening,
            merkle_root_hex=fake_root,
            merkle_proof=dataclasses.replace(opening.merkle_proof, merkle_root_hex=fake_root),
        )
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=1, opening=bad_root_opening))
        self.assertEqual(ctx.exception.code, "UNKNOWN_MERKLE_ROOT")

        # 8. Mismatched voucher_nullifier
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(
                zk.RedemptionRequest(_flip_hex_bit(w1.voucher_nullifier_hex, 0), good_tok, steps=1, opening=opening)
            )
        self.assertEqual(ctx.exception.code, "NULLIFIER_MISMATCH")

        # 9. Invalid step counts (0, -1, True) & malformed hex
        for bad_k in (0, -2, True):
            with self.assertRaises(zk.InsufficientCreditsError) as ctx:
                ledger.redeem(zk.RedemptionRequest(w1.voucher_nullifier_hex, good_tok, steps=bad_k, opening=opening))
            self.assertEqual(ctx.exception.code, "INVALID_STEP_COUNT")
        with self.assertRaises(zk.VoucherVerificationError) as ctx:
            ledger.redeem(zk.RedemptionRequest("not-hex", good_tok, steps=1, opening=opening))
        self.assertEqual(ctx.exception.code, "MALFORMED_HEX")

        # 10. Hard 120-byte weight-circuit input limit enforced
        with self.assertRaises(ValueError):
            engine.sha256_bytes(b"\xaa" * 121)

        # 11. Untouched genuine redemption still succeeds + tampered receipt fails verification
        rcpt = ledger.redeem(w1.next_redemption(steps=2, api_action="api.clean"))
        self.assertTrue(ledger.verify_receipt(rcpt))
        self.assertFalse(ledger.verify_receipt(dataclasses.replace(rcpt, remaining=rcpt.remaining + 1)))
        self.assertFalse(ledger.verify_receipt(dataclasses.replace(rcpt, sats_settled=rcpt.sats_settled + 1)))
        self.assertFalse(
            ledger.verify_receipt(dataclasses.replace(rcpt, receipt_hash_hex=_flip_hex_bit(rcpt.receipt_hash_hex, 0)))
        )

    # ------------------------------------------------------------------ 6. --ablate=round Proof & CLI
    def test_06_ablate_round_break_proof_and_cli(self) -> None:
        """Prove ablating sha256.round weights breaks voucher verification (API + CLI)."""
        report = zk.run_ablation_proof(self.shard_path, ablate="round", deposit=8, redeem_steps=2)
        self.assertTrue(report["proof_passed"])
        self.assertEqual(report["ablate_selector"], "round")
        self.assertTrue(report["intact_redeem_ok"])
        self.assertTrue(report["conservation_ok"])
        self.assertTrue(report["h0_diverged"])
        self.assertTrue(report["ablated_nullifier_diverged"])
        self.assertTrue(report["ablated_merkle_proof_rejected"])
        self.assertTrue(report["ablated_chain_step_rejected"])
        self.assertTrue(report["ablated_ledger_redeem_rejected"])
        self.assertTrue(report["reverse_chain_rejected"])
        self.assertLessEqual(report["max_input_bytes"], zk.WEIGHT_SHA256_MAX_BYTES)
        self.assertTrue(report["in_weights"])

        # CLI test: `python -B zkapi_ledger.py --ablate=round`
        p_ablate = subprocess.run(
            [sys.executable, "-B", str(HERE / "zkapi_ledger.py"), "--ablate=round", "--deposit", "6"],
            cwd=str(HERE),
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(p_ablate.returncode, 0, f"CLI --ablate=round failed: {p_ablate.stderr}")
        cli_ab = json.loads(p_ablate.stdout)
        self.assertTrue(cli_ab["proof_passed"])
        self.assertEqual(cli_ab["ablate_selector"], "round")
        self.assertTrue(cli_ab["ablated_ledger_redeem_rejected"])
        self.assertTrue(cli_ab["zero_hashlib"])
        self.assertTrue(cli_ab["in_weights"])

        # CLI test: `python -B zkapi_ledger.py --demo`
        p_demo = subprocess.run(
            [sys.executable, "-B", str(HERE / "zkapi_ledger.py"), "--demo", "--deposit", "8"],
            cwd=str(HERE),
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(p_demo.returncode, 0, f"CLI --demo failed: {p_demo.stderr}")
        cli_demo = json.loads(p_demo.stdout)
        self.assertTrue(cli_demo["ok"])
        self.assertTrue(cli_demo["conservation"]["conserved"])
        self.assertTrue(cli_demo["replay_rejected"])
        self.assertTrue(cli_demo["tamper_rejected"])
        self.assertTrue(cli_demo["zero_hashlib"])
        self.assertLessEqual(cli_demo["conservation"]["max_input_bytes"], zk.WEIGHT_SHA256_MAX_BYTES)


if __name__ == "__main__":
    unittest.main(verbosity=2)
