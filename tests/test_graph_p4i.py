"""Unit tests for graph/p4i.py (p4i/v2 consensus and market rules). Stdlib only.

Run from the repo root:  python -B tests/test_graph_p4i.py
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from graph import p4i  # noqa: E402

SEC_BUYER = hashlib.sha256(b"p4i-test-buyer").digest()
SEC_WORKER = hashlib.sha256(b"p4i-test-worker").digest()
SEC_VERIFIER = hashlib.sha256(b"p4i-test-verifier").digest()
BUYER, WORKER, VERIFIER = (p4i.pubkey_xonly(s).hex() for s in (SEC_BUYER, SEC_WORKER, SEC_VERIFIER))
PROMPT = "c" * 64
DEPOSIT = "d" * 64
TIP = "e" * 64
NOW = 1_800_000_000


def ticket(job_id="job-1", cap=1000, spent=100, nonce=1, max_sats=500, sec=SEC_BUYER, **kw):
    return p4i.build_ticket(sec, job_id, cap, spent, nonce, PROMPT, max_sats, {"temperature": 0, "top_k": 1},
                            DEPOSIT, ts=NOW, aux=bytes(32), **kw)


def resign(t, **changes):
    t = {**t, **changes}
    t["sig"] = p4i.schnorr_sign(SEC_BUYER, p4i.ticket_digest(t), bytes(32)).hex()
    return t


class Bip340(unittest.TestCase):
    def test_official_vectors(self):
        # BIP340 test vector 0 (secret key 3, zero message, zero aux) and a verify-only vector
        sk = (3).to_bytes(32, "big")
        self.assertEqual(p4i.pubkey_xonly(sk).hex().upper(), "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
        sig = p4i.schnorr_sign(sk, bytes(32), bytes(32))
        self.assertEqual(sig.hex().upper(), "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
        self.assertTrue(p4i.schnorr_verify(p4i.pubkey_xonly(sk), sig, bytes(32)))

    def test_tamper_rejected(self):
        sig = p4i.schnorr_sign(SEC_BUYER, bytes(32), bytes(32))
        pub = bytes.fromhex(BUYER)
        self.assertTrue(p4i.schnorr_verify(pub, sig, bytes(32)))
        self.assertFalse(p4i.schnorr_verify(pub, sig, b"\x01" * 32))
        self.assertFalse(p4i.schnorr_verify(pub, bytes([sig[0] ^ 1]) + sig[1:], bytes(32)))
        self.assertFalse(p4i.schnorr_verify(bytes.fromhex(WORKER), sig, bytes(32)))
        self.assertFalse(p4i.schnorr_verify(pub, sig[:63], bytes(32)))


class SpendCapTicket(unittest.TestCase):
    def test_first_ticket_ok(self):
        self.assertEqual(p4i.verify_spend_cap_ticket(ticket(), -1, 0), (True, "ok"))
        self.assertEqual(ticket()["v"], "p4i/v2")

    def test_forged_signature(self):
        t = ticket()
        self.assertEqual(p4i.verify_spend_cap_ticket({**t, "spent_sats": 101}, 0, 0), (False, "bad_signature"))
        self.assertEqual(p4i.verify_spend_cap_ticket({**t, "buyer_pubkey": WORKER}, 0, 0), (False, "bad_signature"))
        self.assertEqual(p4i.verify_spend_cap_ticket({**t, "decoding_spec": {"temperature": 1}}, 0, 0), (False, "bad_signature"))

    def test_nonce_monotonic(self):
        t = ticket(nonce=5)
        self.assertTrue(p4i.verify_spend_cap_ticket(t, 4, 0)[0])
        self.assertEqual(p4i.verify_spend_cap_ticket(t, 5, 0), (False, "nonce_not_monotonic"))
        self.assertEqual(p4i.verify_spend_cap_ticket(t, 9, 0), (False, "nonce_not_monotonic"))

    def test_spent_monotonic_and_cost(self):
        t = ticket(spent=300, nonce=3)
        self.assertTrue(p4i.verify_spend_cap_ticket(t, 2, 250, cost_sats=50)[0])
        self.assertEqual(p4i.verify_spend_cap_ticket(t, 2, 250, cost_sats=51), (False, "spent_below_prev_plus_cost"))
        self.assertEqual(p4i.verify_spend_cap_ticket(t, 2, 301), (False, "spent_below_prev_plus_cost"))

    def test_overdraft_rejected(self):
        t = ticket(cap=1000, spent=1001, max_sats=5000)
        self.assertEqual(p4i.verify_spend_cap_ticket(t, 0, 0), (False, "overdraft"))
        self.assertTrue(p4i.verify_spend_cap_ticket(ticket(cap=1000, spent=1000, max_sats=5000), 0, 0)[0])

    def test_step_over_max_sats(self):
        self.assertEqual(p4i.verify_spend_cap_ticket(ticket(spent=600, max_sats=500), 0, 0), (False, "exceeds_max_sats"))
        self.assertTrue(p4i.verify_spend_cap_ticket(ticket(spent=600, max_sats=500), 0, 100)[0])

    def test_shape_errors(self):
        t = ticket()
        for k, bad, why in (("v", "p4i/v1", "bad_version"), ("op", "x", "bad_op"), ("cap_sats", -1, "bad_field:cap_sats"),
                            ("nonce", True, "bad_field:nonce"), ("spent_sats", 1.5, "bad_field:spent_sats"),
                            ("deposit_txid", "zz", "bad_field:deposit_txid"), ("sig", "00", "bad_field:sig"),
                            ("decoding_spec", "greedy", "bad_field:decoding_spec")):
            self.assertEqual(p4i.verify_spend_cap_ticket({**t, k: bad}, -1, 0), (False, why), k)
        self.assertEqual(p4i.verify_spend_cap_ticket("nope", -1, 0), (False, "not_object"))

    def test_tier1_stochastic_decoding_spec_rejected(self):
        for bad_spec, want in (
            ({"temperature": 0.7}, "non_deterministic_temperature"),
            ({"temperature": 1}, "non_deterministic_temperature"),
            ({"temperature": -0.1}, "non_deterministic_temperature"),
            ({"temperature": float("nan")}, "non_deterministic_temperature"),
            ({}, "non_deterministic_temperature"),
            ({"temperature": 0, "top_p": 0.9}, "non_deterministic_top_p"),
            ({"temperature": 0, "top_k": 40}, "non_deterministic_top_k"),
            ({"temperature": 0, "top_k": 0}, "non_deterministic_top_k"),
            ({"temperature": 0, "do_sample": True}, "non_deterministic_do_sample"),
            ({"temperature": 0, "min_p": 0.05}, "non_deterministic_min_p"),
            ({"temperature": 0, "mirostat": 1}, "non_deterministic_mirostat"),
        ):
            self.assertEqual(p4i.validate_tier1_decoding_spec(bad_spec), (False, want), bad_spec)
            if bad_spec.get("temperature") == bad_spec.get("temperature"):  # skip NaN for JSON signing
                t = p4i.build_ticket(SEC_BUYER, "job-stoch", 1000, 100, 1, PROMPT, 500, bad_spec, DEPOSIT, ts=NOW, aux=bytes(32))
                self.assertEqual(p4i.verify_spend_cap_ticket(t, -1, 0), (False, want), bad_spec)
        for good_spec in (
            {"temperature": 0},
            {"temperature": 0, "top_k": 1},
            {"temperature": 0.0, "top_k": 1, "top_p": 1.0, "do_sample": False, "min_p": 0, "mirostat": 0},
        ):
            self.assertEqual(p4i.validate_tier1_decoding_spec(good_spec), (True, "ok"), good_spec)
            t = p4i.build_ticket(SEC_BUYER, "job-greedy", 1000, 100, 1, PROMPT, 500, good_spec, DEPOSIT, ts=NOW, aux=bytes(32))
            self.assertEqual(p4i.verify_spend_cap_ticket(t, -1, 0), (True, "ok"), good_spec)


class EpochBatch(unittest.TestCase):
    @staticmethod
    def jobs(n):
        return [{"job_id": "j%03d" % i, "buyer_pubkey": BUYER, "worker_pubkey": WORKER, "verifier_pubkey": VERIFIER,
                 "spot_sats": 100 + i, "slashed": False, "prompt_sha256": PROMPT, "output_sha256": "f" * 64, "nonce": i}
                for i in range(n)]

    def test_deterministic_and_order_independent(self):
        js = self.jobs(7)
        a = p4i.build_epoch_batch(js, 3, TIP)
        b = p4i.build_epoch_batch(list(reversed(js)), 3, TIP)
        self.assertEqual(a, b)
        self.assertEqual((a["op"], a["epoch_blocks"], a["n_jobs"], a["total_sats"]), ("p4i_batch", 12, 7, sum(100 + i for i in range(7))))
        self.assertEqual(len(a["merkle_root"]), 64)

    def test_root_changes_with_any_receipt(self):
        js = self.jobs(5)
        root = p4i.build_epoch_batch(js, 1, TIP)["merkle_root"]
        js[2] = {**js[2], "spot_sats": js[2]["spot_sats"] + 1}
        self.assertNotEqual(root, p4i.build_epoch_batch(js, 1, TIP)["merkle_root"])

    def test_ignores_bookkeeping_fields(self):
        js = self.jobs(3)
        r1 = p4i.build_epoch_batch(js, 1, TIP)["merkle_root"]
        r2 = p4i.build_epoch_batch([{**j, "settled_ts": 99, "note": "x"} for j in js], 1, TIP)["merkle_root"]
        self.assertEqual(r1, r2)

    def test_single_and_empty(self):
        one = self.jobs(1)
        self.assertEqual(p4i.build_epoch_batch(one, 0, TIP)["merkle_root"], p4i.receipt_leaf(one[0]).hex())
        self.assertEqual(p4i.build_epoch_batch([], 0, TIP)["merkle_root"], hashlib.sha256(b"p4i/v2/empty").hexdigest())

    def test_inclusion_proofs_for_every_size(self):
        for n in range(1, 10):
            js = self.jobs(n)
            root = p4i.build_epoch_batch(js, 1, TIP)["merkle_root"]
            for j in js:
                self.assertTrue(p4i.verify_merkle_proof(j, p4i.merkle_proof(js, j["job_id"]), root), (n, j["job_id"]))
            forged = {**js[0], "spot_sats": 1}
            self.assertFalse(p4i.verify_merkle_proof(forged, p4i.merkle_proof(js, js[0]["job_id"]), root))

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            p4i.build_epoch_batch(self.jobs(2) + self.jobs(1), 1, TIP)
        with self.assertRaises(ValueError):
            p4i.build_epoch_batch([], -1, TIP)
        with self.assertRaises(ValueError):
            p4i.build_epoch_batch([], 1, "short")


class SlashProof(unittest.TestCase):
    ANSWER = "The capital of France is Paris."

    def envs(self, delivered=None, committed=None, ref=None, top1=None, tokens=(1, 2, 3),
             *, commit_tokens=None, logit_argmaxs=None, logit_workers=None,
             worker_sec=SEC_WORKER, verifier_sec=SEC_VERIFIER, signed=True):
        delivered = self.ANSWER if delivered is None else delivered
        commit = {"job_id": "job-1", "worker_pubkey": WORKER, "output_sha256": p4i.sha256_hex(committed or delivered)}
        if commit_tokens is not None:
            commit["tokens_sha256"] = p4i.hash_token_ids(list(commit_tokens))
        reveal = {"job_id": "job-1", "worker_pubkey": WORKER, "answer": delivered, "tokens": list(tokens)}
        re_ex = {"job_id": "job-1", "verifier_pubkey": VERIFIER}
        if ref is not None:
            re_ex["answer"] = ref
        if top1 is not None:
            re_ex["top1_tokens"] = list(top1)
        if logit_argmaxs is not None:
            re_ex["logit_argmaxs"] = list(logit_argmaxs)
        if logit_workers is not None:
            re_ex["logit_workers"] = list(logit_workers)
        if signed:
            commit = p4i.sign_envelope(worker_sec, "commit", commit, aux=bytes(32))
            reveal = p4i.sign_envelope(worker_sec, "reveal", reveal, aux=bytes(32))
            re_ex = p4i.sign_envelope(verifier_sec, "reexec", re_ex, aux=bytes(32))
        return commit, reveal, re_ex

    JOB = {"job_id": "job-1", "buyer_pubkey": BUYER, "spent_sats": 777, "worker_bond_sats": 100_000}

    def test_reexec_hash_fault_and_equal_verifier_pay(self):
        pr = p4i.build_slash_proof(self.JOB, *self.envs(ref="The capital of France is Lyon."))
        self.assertEqual(pr["op"], "p4i_slash")
        self.assertEqual(pr["faults"], ["reexec_hash_mismatch"])
        self.assertTrue(pr["burn_worker_bond"])
        want_ver = (777 * 15) // 100
        self.assertEqual((pr["protocol_fee_sats"], pr["buyer_refund_sats"]), (0, 777))
        self.assertEqual(pr["settlement"]["worker_sats"], 0)
        self.assertEqual(pr["settlement"]["verifier_sats"], want_ver)
        self.assertTrue(pr["settlement"]["verifier_funded_from_bond"])
        self.assertEqual(pr["settlement"]["bond_burn_sats"], 100_000 - want_ver)
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

    def test_prefill_mismatch_fault(self):
        pr = p4i.build_slash_proof(self.JOB, *self.envs(top1=(1, 2, 9)))
        self.assertEqual(pr["faults"], ["prefill_argmax_mismatch@2"])
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

    def test_commit_reveal_fault(self):
        pr = p4i.build_slash_proof(self.JOB, *self.envs(committed="something else"))
        self.assertIn("reveal_hash_mismatch_commit", pr["faults"])
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

    def test_token_id_commit_mismatch_fault(self):
        # Identical UTF-8 answer text, different committed token IDs -> still caught & slashed!
        pr = p4i.build_slash_proof(self.JOB, *self.envs(tokens=(1, 2, 4), commit_tokens=(1, 2, 3)))
        self.assertIn("reveal_tokens_hash_mismatch_commit", pr["faults"])
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

    def test_logit_margin_prevents_fp_drift_false_slash(self):
        # Sub-margin FP drift (5.0 - 4.80 = 0.20 <= 0.25) MUST NOT slash!
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(
                self.JOB,
                *self.envs(
                    ref="The capital of France is Paris!",
                    tokens=(1, 2, 3),
                    top1=(1, 2, 9),
                    logit_argmaxs=(5.0, 5.0, 5.0),
                    logit_workers=(5.0, 5.0, 4.80),
                ),
            )
        # Boundary equality (margin == 0.25 <= 0.25) MUST NOT slash!
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(
                self.JOB,
                *self.envs(
                    tokens=(1, 2, 3),
                    top1=(1, 2, 9),
                    logit_argmaxs=(5.0, 5.0, 5.0),
                    logit_workers=(5.0, 5.0, 4.75),
                ),
            )
        # Above-margin divergence (5.0 - 4.50 = 0.50 > 0.25) DOES slash!
        pr = p4i.build_slash_proof(
            self.JOB,
            *self.envs(
                tokens=(1, 2, 3),
                top1=(1, 2, 9),
                logit_argmaxs=(5.0, 5.0, 5.0),
                logit_workers=(5.0, 5.0, 4.50),
            ),
        )
        self.assertEqual(pr["faults"], ["prefill_argmax_mismatch@2"])
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

        # Attack: downgrade epsilon_margin=0.0 to falsely slash sub-margin FP drift -> rejected by verify_slash_proof!
        downgraded = p4i.build_slash_proof(
            self.JOB,
            *self.envs(
                tokens=(1, 2, 3),
                top1=(1, 2, 9),
                logit_argmaxs=(5.0, 5.0, 5.0),
                logit_workers=(5.0, 5.0, 4.85),
            ),
            epsilon_margin=0.0,
        )
        self.assertEqual(p4i.verify_slash_proof(downgraded), (False, "bad_epsilon_margin"))

    def test_scalar_logit_margin_does_not_hide_subsequent_or_length_fraud(self):
        # Single mismatch within margin + equal length -> NOT slashable
        c = p4i.sign_envelope(SEC_WORKER, "commit", {"job_id": "job-1", "output_sha256": p4i.sha256_hex("ok")}, aux=bytes(32))
        r = p4i.sign_envelope(SEC_WORKER, "reveal", {"job_id": "job-1", "answer": "ok", "tokens": [10, 20, 30]}, aux=bytes(32))
        x_tol = p4i.sign_envelope(
            SEC_VERIFIER,
            "reexec",
            {"job_id": "job-1", "answer": "ok2", "top1_tokens": [11, 20, 30], "logit_argmax": 5.0, "logit_worker": 4.9},
            aux=bytes(32),
        )
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, r, x_tol)

        # Attack (Defect 2): index 0 within margin, but subsequent tokens & length diverge -> MUST SLASH!
        r_bad = p4i.sign_envelope(SEC_WORKER, "reveal", {"job_id": "job-1", "answer": "ok", "tokens": [10, 999, 888, 777]}, aux=bytes(32))
        x_bad = p4i.sign_envelope(
            SEC_VERIFIER,
            "reexec",
            {"job_id": "job-1", "answer": "good", "top1_tokens": [11, 20, 30, 40, 50, 60], "logit_argmax": 5.0, "logit_worker": 4.9},
            aux=bytes(32),
        )
        pr = p4i.build_slash_proof(self.JOB, c, r_bad, x_bad)
        self.assertIn("prefill_argmax_mismatch@1", pr["faults"])
        self.assertEqual(p4i.verify_slash_proof(pr), (True, "ok"))

        # Attack: index 0 within margin, same prefix, but trailing length mismatch -> MUST SLASH!
        x_len = p4i.sign_envelope(
            SEC_VERIFIER,
            "reexec",
            {"job_id": "job-1", "answer": "good", "top1_tokens": [11, 20, 30, 40], "logit_argmax": 5.0, "logit_worker": 4.9},
            aux=bytes(32),
        )
        pr_len = p4i.build_slash_proof(self.JOB, c, r, x_len)
        self.assertIn("prefill_argmax_mismatch@3", pr_len["faults"])
        self.assertEqual(p4i.verify_slash_proof(pr_len), (True, "ok"))

    def test_unbound_commit_hash_and_contradictory_answer_hash_rejected(self):
        # Attack (Defect 1): commit_env with unbound commit_hash (no output_sha256/tokens_sha256) or mismatched commit_hash
        c_unbound = p4i.sign_envelope(SEC_WORKER, "commit", {"job_id": "job-1", "commit_hash": "11" * 32}, aux=bytes(32))
        r = p4i.sign_envelope(SEC_WORKER, "reveal", {"job_id": "job-1", "answer": "a", "tokens": [1]}, aux=bytes(32))
        x = p4i.sign_envelope(SEC_VERIFIER, "reexec", {"job_id": "job-1", "answer": "b"}, aux=bytes(32))
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c_unbound, r, x)

        c_grind = p4i.sign_envelope(
            SEC_WORKER,
            "commit",
            {"job_id": "job-1", "output_sha256": p4i.sha256_hex("a"), "commit_hash": "22" * 32},
            aux=bytes(32),
        )
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c_grind, r, x)

        # Attack (Defect 5): reveal or reexec with answer contradicting output_sha256 -> rejected!
        c_ok = p4i.sign_envelope(SEC_WORKER, "commit", {"job_id": "job-1", "output_sha256": p4i.sha256_hex("a")}, aux=bytes(32))
        r_contra = p4i.sign_envelope(
            SEC_WORKER,
            "reveal",
            {"job_id": "job-1", "answer": "a", "output_sha256": p4i.sha256_hex("z"), "tokens": [1]},
            aux=bytes(32),
        )
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c_ok, r_contra, x)

        x_contra = p4i.sign_envelope(
            SEC_VERIFIER,
            "reexec",
            {"job_id": "job-1", "answer": "b", "output_sha256": p4i.sha256_hex("a")},
            aux=bytes(32),
        )
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c_ok, r, x_contra)

    def test_honest_worker_cannot_be_slashed(self):
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, *self.envs(ref=self.ANSWER, top1=(1, 2, 3)))

    def test_unsigned_or_forged_envelopes_rejected(self):
        # Unsigned envelopes rejected at build time
        c_u, r_u, x_u = self.envs(ref="other", signed=False)
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c_u, r_u, x_u)

        c, r, x = self.envs(ref="other", signed=True)
        # Missing sig on any one envelope rejected at build time
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, {k: v for k, v in c.items() if k != "sig"}, r, x)
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, {k: v for k, v in r.items() if k != "sig"}, x)
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, r, {k: v for k, v in x.items() if k != "sig"})

        # Wrong signer key rejected at build time
        wrong_r = p4i.sign_envelope(SEC_BUYER, "reveal", {"job_id": "job-1", "answer": self.ANSWER, "tokens": [1, 2, 3]}, aux=bytes(32))
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, wrong_r, x)

        # Build a valid proof, then attack verify_slash_proof directly with recomputed proof_id
        pr = p4i.build_slash_proof(self.JOB, c, r, x)

        # Attack 1: strip signed envelopes and recompute proof_id
        no_env = {k: v for k, v in pr.items() if k not in ("proof_id", "envelopes")}
        no_env["proof_id"] = hashlib.sha256(p4i.canonical(no_env)).hexdigest()
        self.assertEqual(p4i.verify_slash_proof(no_env), (False, "missing_signed_envelopes"))

        # Attack 2: corrupt signature on each of commit / reveal / reexec and recompute proof_id
        for key_name, want_err in (("commit", "bad_commit_signature"), ("reveal", "bad_reveal_signature"), ("reexec", "bad_reexec_signature")):
            forged = json.loads(json.dumps(pr))
            forged.pop("proof_id")
            forged["envelopes"][key_name]["sig"] = "0" * 128
            forged["proof_id"] = hashlib.sha256(p4i.canonical(forged)).hexdigest()
            self.assertEqual(p4i.verify_slash_proof(forged), (False, want_err), key_name)

        # Attack 3: old inverted payoff (verifier_sats=0) with recomputed proof_id -> rejected!
        zero_ver = json.loads(json.dumps(pr))
        zero_ver.pop("proof_id")
        zero_ver["settlement"]["verifier_sats"] = 0
        zero_ver["verifier_sats"] = 0
        zero_ver["proof_id"] = hashlib.sha256(p4i.canonical(zero_ver)).hexdigest()
        self.assertEqual(p4i.verify_slash_proof(zero_ver), (False, "bad_refund"))

        # Attack 4: honest validly-signed envelopes with fabricated faults -> rejected!
        c_ok, r_ok, x_ok = self.envs(ref=self.ANSWER, top1=(1, 2, 3), signed=True)
        fake = json.loads(json.dumps(pr))
        fake.pop("proof_id")
        fake["envelopes"] = {"commit": c_ok, "reveal": r_ok, "reexec": x_ok}
        fake["proof_id"] = hashlib.sha256(p4i.canonical(fake)).hexdigest()
        self.assertEqual(p4i.verify_slash_proof(fake), (False, "fault_not_proven"))

    def test_job_and_party_checks(self):
        c, r, x = self.envs(ref="other")
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, {**r, "job_id": "job-2"}, x)
        same_x = p4i.sign_envelope(SEC_WORKER, "reexec", {"job_id": "job-1", "verifier_pubkey": WORKER, "answer": "other"}, aux=bytes(32))
        with self.assertRaises(ValueError):
            p4i.build_slash_proof(self.JOB, c, r, same_x)

    def test_tampered_proof_rejected(self):
        pr = p4i.build_slash_proof(self.JOB, *self.envs(ref="other"))
        self.assertEqual(p4i.verify_slash_proof({**pr, "buyer_refund_sats": 1}), (False, "bad_proof_id"))
        body = {k: v for k, v in pr.items() if k != "proof_id"}
        body["protocol_fee_sats"] = 5
        forged = {**body, "proof_id": hashlib.sha256(p4i.canonical(body)).hexdigest()}
        self.assertEqual(p4i.verify_slash_proof(forged), (False, "bad_terms"))
        self.assertEqual(p4i.verify_slash_proof({"op": "p4i_slash"}), (False, "bad_op"))


class Verification(unittest.TestCase):
    def test_prefill_match(self):
        r = p4i.verify_prefill_argmax([5, 6, 7, 8], [5, 6, 7, 8])
        self.assertEqual((r["matched"], r["first_mismatch_idx"], r["bit_exact"], r["slashable"]), (True, -1, True, False))
        self.assertEqual(p4i.verify_prefill_argmax([], [])["matched"], True)

    def test_prefill_first_mismatch(self):
        r = p4i.verify_prefill_argmax([5, 6, 7, 8], [5, 6, 0, 9])
        self.assertEqual((r["matched"], r["first_mismatch_idx"], r["bit_exact"], r["slashable"]), (False, 2, False, True))

    def test_prefill_length_mismatch(self):
        self.assertEqual(p4i.verify_prefill_argmax([1, 2, 3], [1, 2])["first_mismatch_idx"], 2)
        self.assertEqual(p4i.verify_prefill_argmax([1, 2], [1, 2, 3])["first_mismatch_idx"], 2)
        self.assertFalse(p4i.verify_prefill_argmax([1, 2], [1, 2, 3])["matched"])

    def test_prefill_rejects_non_int(self):
        self.assertFalse(p4i.verify_prefill_argmax([True], [1])["matched"])
        self.assertFalse(p4i.verify_prefill_argmax([1.0], [1])["matched"])

    def test_exact_hash(self):
        ok = p4i.verify_output_hash_exact("héllo", "héllo")
        self.assertEqual((ok["matched"], ok["bit_exact"], ok["worker_sha256"]), (True, True, hashlib.sha256("héllo".encode()).hexdigest()))
        for other in ("héllo ", "Héllo", "hello"):
            self.assertFalse(p4i.verify_output_hash_exact("héllo", other)["matched"])

    def test_token_ids_hash_injective_and_strict(self):
        self.assertEqual(p4i.hash_token_ids([1, 2, 3]), p4i.hash_token_ids((1, 2, 3)))
        self.assertNotEqual(p4i.hash_token_ids([1, 23]), p4i.hash_token_ids([12, 3]))
        self.assertNotEqual(p4i.hash_token_ids([]), p4i.hash_token_ids([0]))
        self.assertTrue(p4i.verify_token_ids_hash([10, 20], [10, 20])["matched"])
        self.assertFalse(p4i.verify_token_ids_hash([10, 20], [10, 21])["matched"])
        for bad in ([True], [-1], [1.5], ["1"], [1 << 32], "123"):
            with self.assertRaises(ValueError):
                p4i.hash_token_ids(bad)

    def test_logit_margin_rules(self):
        self.assertEqual(p4i.verify_logit_margin(7, 7, 5.0, 5.0)["slashable"], False)
        self.assertEqual(p4i.verify_logit_margin(7, 7, 5.0, 5.0)["reason"], "exact_argmax_match")
        # Near-tied FP drift within margin (<= 0.25) MUST NOT slash
        sub = p4i.verify_logit_margin(8, 7, 5.0, 4.85, epsilon_margin=0.25)
        self.assertEqual((sub["matched"], sub["slashable"], sub["reason"]), (False, False, "within_fp_margin"))
        boundary = p4i.verify_logit_margin(8, 7, 5.0, 4.75, epsilon_margin=0.25)
        self.assertEqual((boundary["matched"], boundary["slashable"], boundary["reason"]), (False, False, "within_fp_margin"))
        # Strictly above margin (> 0.25) MUST slash
        over = p4i.verify_logit_margin(8, 7, 5.0, 4.74, epsilon_margin=0.25)
        self.assertEqual((over["matched"], over["slashable"], over["reason"]), (False, True, "logit_margin_exceeded"))

    def test_verdict_commit_reveal_and_canary(self):
        c = p4i.commit_verdict(VERIFIER, "OK", "nonce-xyz")
        self.assertEqual(len(c), 64)
        self.assertTrue(p4i.verify_verdict_commit(c, VERIFIER, "ok", "nonce-xyz"))
        self.assertFalse(p4i.verify_verdict_commit(c, VERIFIER, "SLASH", "nonce-xyz"))
        self.assertFalse(p4i.verify_verdict_commit(c, VERIFIER, "OK", "wrong-nonce"))
        self.assertFalse(p4i.verify_verdict_commit(c, WORKER, "OK", "nonce-xyz"))
        with self.assertRaises(ValueError):
            p4i.commit_verdict(VERIFIER, "BOGUS", "nonce-xyz")

        # Rubber-stamping OK on a planted wrong canary MUST fail & flag verifier slash!
        bad_v = p4i.verify_canary_verdict(True, True, "OK")
        self.assertEqual((bad_v["ok"], bad_v["slash_verifier"]), (False, True))
        # Honest verifier catching planted fault passes
        good_v = p4i.verify_canary_verdict(True, True, "SLASH")
        self.assertEqual((good_v["ok"], good_v["slash_verifier"]), (True, False))
        # Clean canary passed by OK, failed by blind SLASH
        self.assertEqual((p4i.verify_canary_verdict(True, False, "OK")["ok"], p4i.verify_canary_verdict(True, False, "OK")["slash_verifier"]), (True, False))
        self.assertEqual((p4i.verify_canary_verdict(True, False, "SLASH")["ok"], p4i.verify_canary_verdict(True, False, "SLASH")["slash_verifier"]), (False, True))
        # Non-canary never triggers canary slash
        self.assertEqual((p4i.verify_canary_verdict(False, False, "OK")["ok"], p4i.verify_canary_verdict(False, False, "OK")["slash_verifier"]), (True, False))

    def test_canonical_json_utf8_parity(self):
        obj = {"text": "héllo — 東京", "a": 1}
        raw = p4i.canonical(obj)
        self.assertEqual(raw, '{"a":1,"text":"héllo — 東京"}'.encode("utf-8"))
        # Legacy ASCII fallback still available for historical reads
        legacy = p4i.canonical(obj, ensure_ascii=True)
        self.assertIn(b"\\u2014", legacy)

    def test_post_commit_election_never_picks_worker_and_is_deterministic(self):
        keys = [p4i.pubkey_xonly(hashlib.sha256(b"k%d" % i).digest()).hex() for i in range(12)]
        bonds = {k: 100_000 for k in keys}
        worker = keys[3]
        seen = set()
        for i in range(60):
            tip = hashlib.sha256(b"tip%d" % i).hexdigest()
            commit_h = hashlib.sha256(b"commit%d" % i).hexdigest()
            v = p4i.elect_verifier(tip, commit_h, bonds, worker)
            self.assertNotEqual(v, worker)
            self.assertIn(v, keys)
            rev_bonds = {k: 100_000 for k in reversed(keys)}
            self.assertEqual(v, p4i.elect_verifier(tip, commit_h, rev_bonds, worker))
            seen.add(v)
        self.assertGreater(len(seen), 3)  # spread across the pool, not a fixed favourite

    def test_post_commit_election_formula_and_bond_weighting(self):
        commit_h = hashlib.sha256(b"worker-output-commit").hexdigest()
        bonds = {BUYER: 100_000, VERIFIER: 100_000, WORKER: 100_000}
        want = min((k for k in bonds if k != WORKER), key=lambda k: hashlib.sha256((TIP + commit_h + k).encode()).digest())
        self.assertEqual(p4i.elect_verifier(TIP, commit_h, bonds, WORKER), want)

        # Rejects pre-commit non-64-hex commit_hash & empty anchor
        with self.assertRaises(ValueError):
            p4i.elect_verifier(TIP, "job-1", bonds, WORKER)
        with self.assertRaises(ValueError):
            p4i.elect_verifier(TIP, "", bonds, WORKER)
        with self.assertRaises(ValueError):
            p4i.elect_verifier("", commit_h, bonds, WORKER)

        # Rejects zero-bond / negative-bond candidates
        self.assertEqual(p4i.elect_verifier(TIP, commit_h, {BUYER: 0, VERIFIER: 100_000, WORKER: 500_000}, WORKER), VERIFIER)
        self.assertIsNone(p4i.elect_verifier(TIP, commit_h, {BUYER: 0, VERIFIER: -5, WORKER: 500_000}, WORKER))

        # Proportional bond weighting: 900k vs 100k wins ~90% of elections
        heavy_wins = 0
        weighted = {BUYER: 900_000, VERIFIER: 100_000, WORKER: 500_000}
        for i in range(300):
            ch = hashlib.sha256(b"weight-test-%d" % i).hexdigest()
            picked = p4i.elect_verifier(TIP, ch, weighted, WORKER)
            if picked == BUYER:
                heavy_wins += 1
        self.assertGreater(heavy_wins, 230)
        self.assertLess(heavy_wins, 295)

    def test_election_edge_cases(self):
        commit_h = hashlib.sha256(b"edge-commit").hexdigest()
        self.assertIsNone(p4i.elect_verifier(TIP, commit_h, {}, WORKER))
        self.assertIsNone(p4i.elect_verifier(TIP, commit_h, {WORKER: 100_000}, WORKER))
        self.assertEqual(p4i.elect_verifier(TIP, commit_h, {WORKER: 100_000, VERIFIER: 100_000}, WORKER), VERIFIER)


class SpotMarket(unittest.TestCase):
    def test_idle_floor_and_anchors(self):
        self.assertEqual(p4i.IDLE_FLOOR_SATS, 25)
        self.assertEqual(p4i.compute_utilization_price_sats(0, 0, 8), 25)
        anchors = [(0, 25), (25, 50), (50, 100), (75, 250), (100, 500), (150, 1000), (200, 2500)]
        for load_pct, sats in anchors:
            self.assertEqual(p4i.compute_utilization_price_sats(load_pct, 0, 100), sats, load_pct)
        self.assertEqual(p4i.compute_utilization_price_sats(100, 500, 100), 2500)  # capped
        self.assertEqual(p4i.compute_utilization_price_sats(3, 0, 0), 2500)  # no capacity at all

    def test_curve_is_monotone_integer(self):
        prev = 0
        for demand in range(0, 260):
            p = p4i.compute_utilization_price_sats(demand, 0, 100)
            self.assertIs(type(p), int)
            self.assertGreaterEqual(p, prev)
            self.assertGreaterEqual(p, 25)
            prev = p
        self.assertEqual(p4i.compute_utilization_price_sats(2, 3, 10), p4i.compute_utilization_price_sats(5, 0, 10))

    def test_idle_clearing_is_floor(self):
        c = p4i.compute_clearing_price_sats(0, 0, 8, [], NOW)
        self.assertEqual((c["clearing_sats"], c["mode"], c["curve_sats"]), (25, "idle_floor", 25))

    def test_reverse_auction_undercuts_curve(self):
        asks = [{"provider_pubkey": "a" * 64, "ask_sats": 40, "ts": NOW - 5},
                {"provider_pubkey": "b" * 64, "ask_sats": 30, "ts": NOW - 59},
                {"provider_pubkey": "c" * 64, "ask_sats": 10, "ts": NOW - 61}]  # stale: ignored
        c = p4i.compute_clearing_price_sats(2, 0, 8, asks, NOW)  # 2 of 8 slots = 25% load -> curve 50
        self.assertEqual((c["curve_sats"], c["lowest_ask_sats"], c["clearing_sats"]), (50, 30, 30))
        self.assertEqual((c["mode"], c["fresh_asks"], c["stale_asks"]), ("reverse_auction", 2, 1))

    def test_ask_never_below_floor_or_above_curve(self):
        low = [{"provider_pubkey": "a" * 64, "ask_sats": 1, "ts": NOW}]
        self.assertEqual(p4i.compute_clearing_price_sats(2, 0, 8, low, NOW)["clearing_sats"], 25)
        high = [{"provider_pubkey": "a" * 64, "ask_sats": 9999, "ts": NOW}]
        self.assertEqual(p4i.compute_clearing_price_sats(2, 0, 8, high, NOW)["clearing_sats"], 50)

    def test_unbonded_busy_malformed_asks_ignored(self):
        asks = [{"provider_pubkey": "a" * 64, "ask_sats": 26, "ts": NOW, "bonded": False},
                {"provider_pubkey": "b" * 64, "ask_sats": 26, "ts": NOW, "idle": False},
                {"provider_pubkey": "c" * 64, "ask_sats": 0, "ts": NOW},
                {"provider_pubkey": "d" * 64, "ask_sats": 26.5, "ts": NOW},
                {"provider_pubkey": "e" * 64, "ask_sats": 26, "ts": NOW + 3600}]
        c = p4i.compute_clearing_price_sats(2, 0, 8, asks, NOW)
        self.assertEqual((c["fresh_asks"], c["clearing_sats"], c["mode"]), (0, 50, "utilization_curve"))

    def test_newest_ask_per_provider_wins(self):
        asks = [{"provider_pubkey": "a" * 64, "ask_sats": 20, "ts": NOW - 30},
                {"provider_pubkey": "a" * 64, "ask_sats": 45, "ts": NOW - 1}]
        self.assertEqual(p4i.compute_clearing_price_sats(2, 0, 8, asks, NOW)["lowest_ask_sats"], 45)

    def test_surge_rises_and_ignores_asks(self):
        asks = [{"provider_pubkey": "a" * 64, "ask_sats": 25, "ts": NOW}]
        prices = [p4i.compute_clearing_price_sats(a, q, 8, asks, NOW)["clearing_sats"]
                  for a, q in ((0, 0), (2, 0), (4, 0), (6, 0), (8, 0), (8, 4), (8, 8), (8, 16))]
        # an idle provider's 25-sat ask undercuts the curve only while a slot is free and nothing is queued
        self.assertEqual(prices, [25, 25, 25, 25, 500, 1000, 2500, 2500])
        no_asks = [p4i.compute_clearing_price_sats(a, q, 8, None, NOW)["clearing_sats"]
                   for a, q in ((0, 0), (2, 0), (4, 0), (6, 0), (8, 0), (8, 4), (8, 8), (8, 16))]
        self.assertEqual(no_asks, [25, 50, 100, 250, 500, 1000, 2500, 2500])
        c = p4i.compute_clearing_price_sats(8, 4, 8, asks, NOW)
        self.assertEqual(c["mode"], "utilization_curve")


class SettlementSplit(unittest.TestCase):
    PARTS = ("worker_sats", "verifier_sats", "pol_crank_sats", "miner_crank_sats")

    def test_exact_conservation_0_to_5000(self):
        for s in range(0, 5001):
            d = p4i.compute_settlement_split(s)
            self.assertEqual(sum(d[k] for k in self.PARTS), s, s)
            self.assertEqual(d["pol_crank_sats"] + d["miner_crank_sats"], d["protocol_fee_sats"], s)
            self.assertEqual(d["buyer_refund_sats"], 0)
            self.assertEqual(d["protocol_fee_sats"], s * 10 // 100)
            self.assertEqual(d["verifier_sats"], s * 15 // 100)
            self.assertEqual(d["pol_crank_sats"], d["protocol_fee_sats"] * 60 // 100)
            self.assertTrue(all(type(d[k]) is int and d[k] >= 0 for k in self.PARTS), s)

    def test_hundred_sats_is_75_15_6_4(self):
        d = p4i.compute_settlement_split(100)
        self.assertEqual((d["worker_sats"], d["verifier_sats"], d["pol_crank_sats"], d["miner_crank_sats"]), (75, 15, 6, 4))
        d = p4i.compute_settlement_split(5000)
        self.assertEqual((d["worker_sats"], d["verifier_sats"], d["pol_crank_sats"], d["miner_crank_sats"]), (3750, 750, 300, 200))

    def test_slashed_full_refund_equal_verifier_pay_and_bond_burn(self):
        for s in (0, 1, 25, 99, 100, 777, 5000):
            honest = p4i.compute_settlement_split(s, slashed=False)
            d = p4i.compute_settlement_split(s, slashed=True)
            self.assertEqual(d["buyer_refund_sats"], s)
            self.assertEqual(d["worker_sats"], 0)
            self.assertEqual(d["protocol_fee_sats"], 0)
            self.assertEqual(d["pol_crank_sats"], 0)
            self.assertEqual(d["miner_crank_sats"], 0)
            # Identical verifier_sats whether slashed=True or slashed=False!
            self.assertEqual(d["verifier_sats"], honest["verifier_sats"])
            self.assertEqual(d["verifier_sats"], (s * 15) // 100)
            self.assertTrue(d["verifier_funded_from_bond"])
            self.assertTrue(d["slashed"])
            # With explicit worker_bond_sats: verifier_sats + bond_burn_sats == worker_bond_sats
            bond = 100_000
            db = p4i.compute_settlement_split(s, slashed=True, worker_bond_sats=bond)
            self.assertEqual(db["verifier_sats"], honest["verifier_sats"])
            self.assertEqual(db["verifier_sats"] + db["bond_burn_sats"], bond)
            self.assertEqual(db["buyer_refund_sats"], s)
        # Insufficient worker bond for verifier_sats raises ValueError
        with self.assertRaises(ValueError):
            p4i.compute_settlement_split(1000, slashed=True, worker_bond_sats=149)
        self.assertEqual(p4i.compute_settlement_split(1000, slashed=True, worker_bond_sats=150)["bond_burn_sats"], 0)

    def test_rejects_bad_amounts(self):
        for bad in (-1, 1.5, "10", True, None):
            with self.assertRaises(ValueError):
                p4i.compute_settlement_split(bad)
        for bad_bond in (-1, 1.5, "10", True):
            with self.assertRaises(ValueError):
                p4i.compute_settlement_split(100, slashed=True, worker_bond_sats=bad_bond)


class Mempool(unittest.TestCase):
    def test_round_trip_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sub" / "p4i-mempool.jsonl"
            mp = p4i.P4IMempool(path, total_slots=4)
            rec = mp.submit_job(ticket("job-a", spent=100, nonce=1), now_ts=NOW)
            mp.submit_job(ticket("job-b", spent=60, nonce=1), now_ts=NOW + 1)
            self.assertEqual((rec["status"], rec["spent_sats"], rec["buyer_pubkey"]), ("open", 100, BUYER))
            self.assertEqual([j["job_id"] for j in mp.list_open_jobs()], ["job-a", "job-b"])
            self.assertEqual([j["job_id"] for j in mp.list_open_jobs(limit=1)], ["job-a"])

            mp.record_ask(p4i.build_ask(SEC_WORKER, 30, ts=NOW, aux=bytes(32)))
            snap = mp.get_market_snapshot(now_ts=NOW + 1)
            self.assertEqual((snap["open_jobs"], snap["active_jobs"], snap["fresh_asks"], snap["total_slots"]), (2, 0, 1, 4))
            # 2 queued jobs on 4 slots = 50% load: the queue is non-empty, so the curve (100) sets the price, not the ask
            self.assertEqual((snap["curve_sats"], snap["clearing_sats"], snap["mode"]), (100, 100, "utilization_curve"))

            mp.claim_job("job-a", WORKER, now_ts=NOW + 2)
            self.assertEqual([j["job_id"] for j in mp.list_open_jobs()], ["job-b"])
            self.assertEqual(mp.get_job("job-a")["status"], "active")

            # streaming vouchers: newer ticket accepted, replay and rollback rejected
            mp.submit_job(ticket("job-a", spent=250, nonce=2), now_ts=NOW + 3)
            for bad, why in ((ticket("job-a", spent=250, nonce=2), "nonce_not_monotonic"),
                             (ticket("job-a", spent=240, nonce=3), "spent_below_prev_plus_cost"),
                             (ticket("job-a", spent=2000, nonce=4, max_sats=5000), "overdraft")):
                with self.assertRaises(ValueError) as cm:
                    mp.submit_job(bad, now_ts=NOW + 4)
                self.assertEqual(str(cm.exception), why)

            rc = mp.settle_job("job-a", verifier_pubkey=VERIFIER, output_sha256="f" * 64, now_ts=NOW + 5)
            self.assertEqual((rc["spot_sats"], rc["worker_sats"], rc["verifier_sats"], rc["protocol_fee_sats"]), (250, 188, 37, 25))
            self.assertEqual(rc["worker_sats"] + rc["verifier_sats"] + rc["pol_crank_sats"] + rc["miner_crank_sats"], 250)
            with self.assertRaises(ValueError):
                mp.settle_job("job-a")
            with self.assertRaises(ValueError):
                mp.submit_job(ticket("job-a", spent=260, nonce=9), now_ts=NOW + 6)

            # replay from disk reproduces identical state
            mp2 = p4i.P4IMempool(path, total_slots=4)
            self.assertEqual(mp2.get_job("job-a"), mp.get_job("job-a"))
            self.assertEqual(mp2.list_open_jobs(), mp.list_open_jobs())
            self.assertEqual(mp2.list_settled_jobs(), [rc])
            self.assertEqual(mp2.get_market_snapshot(now_ts=NOW + 1), mp.get_market_snapshot(now_ts=NOW + 1))
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertTrue(all(json.loads(x)["k"] in ("ticket", "claim", "ask", "settle") for x in lines))
            self.assertNotIn(b"\r\n", path.read_bytes())

            batch = p4i.build_epoch_batch(mp2.list_settled_jobs(), 1, TIP)
            self.assertEqual((batch["n_jobs"], batch["total_sats"]), (1, 250))

    def test_buyer_wide_tab_across_jobs(self):
        # one tab: job-1 costs 40 (spent 40), job-2 costs 25 (spent 65); max_sats bounds each job's own price
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.jsonl"
            mp = p4i.P4IMempool(path)
            mp.submit_job(ticket("job-1", spent=40, nonce=1, max_sats=40))
            mp.claim_job("job-1", WORKER)
            r1 = mp.settle_job("job-1", verifier_pubkey=VERIFIER)
            self.assertEqual(r1["spot_sats"], 40)
            with self.assertRaises(ValueError) as cm:
                mp.submit_job(ticket("job-2", spent=65, nonce=2, max_sats=25))  # defaults: prev tab 0 -> step 65 > 25
            self.assertEqual(str(cm.exception), "exceeds_max_sats")
            j2 = mp.submit_job(ticket("job-2", spent=65, nonce=2, max_sats=25), prev_nonce=1, prev_spent=40)
            self.assertEqual((j2["spent_sats"], j2["base_spent_sats"]), (65, 40))
            with self.assertRaises(ValueError) as cm:  # replayed nonce on a new job
                mp.submit_job(ticket("job-3", spent=90, nonce=2, max_sats=25), prev_nonce=2, prev_spent=65)
            self.assertEqual(str(cm.exception), "nonce_not_monotonic")
            with self.assertRaises(ValueError):
                mp.submit_job(ticket("job-3", spent=90, nonce=3), prev_nonce="x", prev_spent=65)
            mp.claim_job("job-2", WORKER)
            self.assertEqual(mp.settle_job("job-2", verifier_pubkey=VERIFIER)["spot_sats"], 25)
            with self.assertRaises(ValueError):
                mp2 = p4i.P4IMempool(path)
                mp2.submit_job(ticket("job-4", spent=70, nonce=4, max_sats=25), prev_nonce=3, prev_spent=65)
                mp2.settle_job("job-4", worker_pubkey=WORKER, spot_sats=6)  # only 5 sats of the tab belong to job-4
            self.assertEqual(p4i.P4IMempool(path).get_job("job-2")["base_spent_sats"], 40)

    def test_slashed_settlement_refunds(self):
        mp = p4i.P4IMempool()
        mp.submit_job(ticket("job-s", spent=400, nonce=1))
        mp.claim_job("job-s", WORKER, worker_bond_sats=100_000)
        rc = mp.settle_job("job-s", verifier_pubkey=VERIFIER, slashed=True)
        self.assertEqual(
            (rc["buyer_refund_sats"], rc["worker_sats"], rc["verifier_sats"], rc["bond_burn_sats"], rc["protocol_fee_sats"], rc["slashed"]),
            (400, 0, 60, 99_940, 0, True),
        )
        self.assertEqual(mp.get_job("job-s")["status"], "slashed")
        self.assertEqual(mp.get_market_snapshot()["slashed_jobs"], 1)

    def test_rejections(self):
        mp = p4i.P4IMempool()
        with self.assertRaises(ValueError):
            mp.submit_job({**ticket(), "spent_sats": 5})
        with self.assertRaises(ValueError):
            mp.submit_job({"junk": 1})
        mp.submit_job(ticket("job-r", nonce=1))
        other = ticket("job-r", nonce=2, sec=SEC_WORKER)
        with self.assertRaises(ValueError):
            mp.submit_job(other)  # a different key cannot take over a job
        with self.assertRaises(ValueError):
            mp.claim_job("job-r", BUYER)  # buyer cannot be its own worker
        with self.assertRaises(ValueError):
            mp.claim_job("nope", WORKER)
        with self.assertRaises(ValueError):
            mp.settle_job("job-r", spot_sats=10_000, worker_pubkey=WORKER)
        with self.assertRaises(ValueError):
            mp.settle_job("job-r", worker_pubkey=WORKER, verifier_pubkey=WORKER)
        with self.assertRaises(ValueError):
            mp.settle_job("job-r")  # no worker yet
        with self.assertRaises(ValueError):
            mp.record_ask({"provider_pubkey": WORKER, "ask_sats": 0, "ts": NOW})
        forged = p4i.build_ask(SEC_WORKER, 30, ts=NOW, aux=bytes(32))
        with self.assertRaises(ValueError):
            mp.record_ask({**forged, "ask_sats": 1})
        mp.record_ask(forged)
        with self.assertRaises(ValueError):
            mp.record_ask(p4i.build_ask(SEC_WORKER, 31, ts=NOW - 10, aux=bytes(32)))
        self.assertIsNone(mp.get_job("missing"))

    def test_returned_records_are_copies(self):
        mp = p4i.P4IMempool()
        mp.submit_job(ticket("job-c", nonce=1))
        mp.get_job("job-c")["status"] = "hacked"
        mp.list_open_jobs()[0]["spent_sats"] = 0
        self.assertEqual(mp.get_job("job-c")["status"], "open")
        self.assertEqual(mp.get_job("job-c")["spent_sats"], 100)

    def test_torn_line_does_not_block_startup(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.jsonl"
            mp = p4i.P4IMempool(path)
            mp.submit_job(ticket("job-t", nonce=1))
            with open(path, "a", encoding="utf-8") as f:
                f.write('{"k":"ticket","tick\n{"k":"nope"}\n')
            self.assertEqual(p4i.P4IMempool(path).get_job("job-t")["status"], "open")

    def test_thread_safe_appends(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.jsonl"
            mp = p4i.P4IMempool(path)
            sigs = [ticket("job-%02d" % i, nonce=1) for i in range(16)]
            errs = []

            def run(t):
                try:
                    mp.submit_job(t)
                    mp.record_ask({"provider_pubkey": "%064x" % int(t["job_id"][-2:]), "ask_sats": 30, "ts": NOW})
                except Exception as e:  # noqa: BLE001
                    errs.append(e)

            ths = [threading.Thread(target=run, args=(t,)) for t in sigs]
            [t.start() for t in ths]
            [t.join() for t in ths]
            self.assertEqual(errs, [])
            self.assertEqual(len(mp.list_open_jobs()), 16)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 32)
            self.assertEqual(len(p4i.P4IMempool(path).list_open_jobs()), 16)


class SelfTest(unittest.TestCase):
    def test_module_self_test(self):
        p4i.self_test()


if __name__ == "__main__":
    unittest.main(verbosity=2)
