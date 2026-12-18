"""Comprehensive Phase 2 Re-Spec verification suite (stdlib + vendor test_framework, no network).

Covers:
  1. graph/covenant.py: TRUC v3 + 0-sat P2A (51024e73) on unbond/equiv/lie/p4i_fault/withdraw + build_cpfp_child
  2. graph/p4i.py + tools/p4i_web_index.py: p4i/v3 fake deposit_txid rejection, fail-closed L1 UTXO / LN hold-invoice
     verification, bonded stake & assigned_verifier enforcement, deterministic fault slashing wired to v3/P2A burn tx
  3. graph/qwg_v2.py: decoupled BIP-340 SQLite feed, persistence across reopen, Merkle root + inclusion proof,
     65-byte QWG2 OP_RETURN anchors (hourly Qwencoin + daily Bitcoin), and pluggable QWork/1 PoW stamps
  4. graph/e2ee.py: e2ee/v2 ephemeral forward-secret ECDH + RFC 5869 HKDF-SHA256 + key separation +
     hmac.compare_digest tamper rejection

Run from repo root: `PYTHONPATH=. python3 -B tests/test_phase2_respec.py`
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from graph import covenant as C  # noqa: E402
from graph import e2ee  # noqa: E402
from graph import p4i  # noqa: E402
from graph import qwg_v2  # noqa: E402
from graph.modelhash import sha256 as model_sha256  # noqa: E402

import p4i_web_index as web_index  # noqa: E402
from test_framework.messages import CTransaction, CTxOut  # noqa: E402
from test_framework.script import CScript, TaprootSignatureHash  # noqa: E402


def _sec(tag: str) -> bytes:
    return hashlib.sha256(b"phase2-respec/" + tag.encode("utf-8")).digest()


def _rand_txid(tag: str) -> str:
    return hashlib.sha256(b"phase2-txid/" + tag.encode("utf-8")).hexdigest()


def _deser_tx(hex_str: str) -> CTransaction:
    tx = CTransaction()
    tx.deserialize(io.BytesIO(bytes.fromhex(hex_str)))
    return tx


# ============================================================================
# 1. Covenant TRUC v3 + 0-sat P2A (51024e73) + CPFP Child Bumping
# ============================================================================
class TestCovenantV3P2A(unittest.TestCase):
    def setUp(self) -> None:
        self.w_sec, self.w_pub = C.keypair(b"p2-worker")
        self.o_sec, self.o_pub = C.keypair(b"p2-owner")
        self.v_sec, self.v_pub = C.keypair(b"p2-verifier")
        self.f_sec, self.f_pub = C.keypair(b"p2-funder")
        self.bond = C.Bond(self.w_pub, self.o_pub, 250_000, delay=12, p4i_verifier=self.v_pub)
        self.outpoint = _rand_txid("bond-utxo") + ":0"

    def test_template_defaults_to_v3_and_differs_from_v2(self) -> None:
        outs = C.burn_outputs(249_000)
        self.assertEqual(len(outs), 2)
        self.assertEqual(outs[1].nValue, 0)
        self.assertEqual(outs[1].scriptPubKey.hex(), "51024e73")
        h3 = C.template(outs)
        h2 = C.template(outs, version=2)
        self.assertEqual(len(h3), 32)
        self.assertNotEqual(h3, h2)

    def test_all_bond_spends_are_v3_with_zero_sat_p2a(self) -> None:
        # 1. unbond (Stage 1 -> Stage 2)
        tx_unb = self.bond.unbond(self.outpoint, self.o_sec)
        self.assertEqual(tx_unb.version, 3)
        self.assertEqual(len(tx_unb.vout), 2)
        self.assertEqual(tx_unb.vout[0].nValue, 249_000)
        self.assertEqual(tx_unb.vout[1].nValue, 0)
        self.assertEqual(tx_unb.vout[1].scriptPubKey.hex(), "51024e73")
        self.assertEqual(tx_unb.get_standard_template_hash(0), C.template(self.bond._unbond_outs(), version=3))

        # 2. equivocation burn
        ra, rb = model_sha256(b"root-A"), model_sha256(b"root-B")
        tx_eq = self.bond.slash_equivocation(
            self.outpoint, 1, 7,
            ra, C.sign(self.w_sec, C.head_msg(7, ra)),
            rb, C.sign(self.w_sec, C.head_msg(7, rb)),
        )
        self.assertEqual(tx_eq.version, 3)
        self.assertTrue(tx_eq.vout[0].scriptPubKey.hex().startswith("6a"))
        self.assertEqual(tx_eq.vout[0].nValue, 249_000)
        self.assertEqual(tx_eq.vout[1].nValue, 0)
        self.assertEqual(tx_eq.vout[1].scriptPubKey.hex(), "51024e73")
        self.assertEqual(tx_eq.get_standard_template_hash(0), C.template(self.bond._burn_outs(249_000), version=3))

        # 3. SHA-256 lie burn
        x = b"block-header-preimage"
        real_y = model_sha256(x)
        fake_y = bytes([real_y[0] ^ 0xFF]) + real_y[1:]
        tx_lie = self.bond.slash_lie(self.outpoint, 1, x, fake_y, C.sign(self.w_sec, C.hash_msg(x, fake_y)))
        self.assertEqual(tx_lie.version, 3)
        self.assertEqual(tx_lie.vout[1].nValue, 0)
        self.assertEqual(tx_lie.vout[1].scriptPubKey.hex(), "51024e73")
        self.assertEqual(tx_lie.get_standard_template_hash(0), C.template(self.bond._burn_outs(249_000), version=3))

        # 4. deterministic p4i_fault burn
        jid = model_sha256(b"job-det-1")
        clm = model_sha256(b"fake-qwork-digest")
        exp = model_sha256(b"real-qwork-digest")
        tx_p4i = self.bond.slash_p4i_fault(
            self.outpoint, 1, jid,
            clm, C.sign(self.w_sec, C.p4i_claim_msg(jid, clm)),
            exp, C.sign(self.v_sec, C.p4i_fault_msg(jid, clm, exp)),
        )
        self.assertEqual(tx_p4i.version, 3)
        self.assertEqual(tx_p4i.vout[0].nValue, 249_000)
        self.assertEqual(tx_p4i.vout[1].nValue, 0)
        self.assertEqual(tx_p4i.vout[1].scriptPubKey.hex(), "51024e73")
        self.assertEqual(tx_p4i.get_standard_template_hash(0), C.template(self.bond._burn_outs(249_000), version=3))

        # 5. Stage 2 withdraw
        dest_spk = C.tip_spk(self.o_pub)
        tx_wd = self.bond.withdraw(f"{tx_unb.rehash()}:0", self.o_sec, dest_spk)
        self.assertEqual(tx_wd.version, 3)
        self.assertEqual(tx_wd.vin[0].nSequence, 12)
        self.assertEqual(tx_wd.vout[0].nValue, 248_000)
        self.assertEqual(tx_wd.vout[1].nValue, 0)
        self.assertEqual(tx_wd.vout[1].scriptPubKey.hex(), "51024e73")

    def test_cpfp_child_bumps_package_above_10_and_100_sat_vb(self) -> None:
        x = b"cpfp-test"
        fake_y = bytes([model_sha256(x)[0] ^ 1]) + model_sha256(x)[1:]
        parent = self.bond.slash_lie(self.outpoint, 1, x, fake_y, C.sign(self.w_sec, C.hash_msg(x, fake_y)))
        parent_txid = parent.rehash()
        parent_vsize = parent.get_vsize()
        # Base parent fee is only ~6 sat/vB (< 10 sat/vB miner floor)
        self.assertLess(self.bond.fee / parent_vsize, 10.0)

        # Bump package to >= 100 sat/vB via TRUC 1P1C child spending P2A vout 1
        fee_utxo = {"txid": _rand_txid("fee-coin"), "vout": 0, "value": 100_000, "seckey": self.f_sec}
        child = C.build_cpfp_child(parent_txid, C.P2A_VOUT, fee_utxo, 35_000, C.tip_spk(self.f_pub))
        self.assertEqual(child.version, 3)
        self.assertLessEqual(child.get_vsize(), C.TRUC_CHILD_MAX_VSIZE)
        # Input 0 (P2A) MUST have empty witness; Input 1 has valid BIP-341 key-path sig
        self.assertEqual(child.wit.vtxinwit[0].scriptWitness.stack, [])
        self.assertEqual(len(child.wit.vtxinwit[1].scriptWitness.stack), 1)
        spent = [CTxOut(0, C.P2A_SCRIPT), CTxOut(100_000, CScript(C.tip_spk(self.f_pub)))]
        sighash = TaprootSignatureHash(child, spent, 0, 1)
        self.assertTrue(C.verify(self.f_pub, child.wit.vtxinwit[1].scriptWitness.stack[0], sighash))
        self.assertEqual(child.vout[0].nValue, 65_000)

        pkg_vsize = parent_vsize + child.get_vsize()
        pkg_rate = (self.bond.fee + 35_000) / pkg_vsize
        self.assertGreaterEqual(pkg_rate, 100.0)

        # Rejects dust change and underfunded fee_input
        with self.assertRaises(ValueError):
            C.build_cpfp_child(parent_txid, 1, {"txid": _rand_txid("small"), "vout": 0, "value": 5_100}, 5_000, C.tip_spk(self.f_pub))
        with self.assertRaises(ValueError):
            C.build_cpfp_child(parent_txid, 1, {"txid": _rand_txid("short"), "vout": 0, "value": 4_000}, 5_000, C.tip_spk(self.f_pub))


# ============================================================================
# 2. p4i/v3 Hardening: Funding Proofs, Bond/Verifier Enforcement, Covenant Slash
# ============================================================================
class TestP4IV3Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.mp_dir = Path(self.tmp.name) / "p4i"
        web_index._STORES.clear()

        self.buyer_sec = _sec("buyer")
        self.worker_sec, self.worker_pub_b = C.keypair(b"p4i-v3-worker")
        self.owner_sec, self.owner_pub_b = C.keypair(b"p4i-v3-owner")
        self.ver_sec, self.ver_pub_b = C.keypair(b"p4i-v3-verifier")
        self.ver2_sec, self.ver2_pub_b = C.keypair(b"p4i-v3-verifier2")
        self.mallory_sec = _sec("mallory")

        self.wpub = self.worker_pub_b.hex()
        self.vpub = self.ver_pub_b.hex()
        self.v2pub = self.ver2_pub_b.hex()
        self.mpub = p4i.pubkey_xonly(self.mallory_sec).hex()

        self.bond = C.Bond(self.worker_pub_b, self.owner_pub_b, 200_000, delay=12, p4i_verifier=self.ver_pub_b)
        self.bond_outpoint = _rand_txid("worker-bond") + ":0"
        self.bond_lookup = {
            self.wpub: {"bond": self.bond, "outpoint": self.bond_outpoint, "stage": 1},
        }
        self.snap = {
            "posts": [],
            "identities": {
                self.wpub: {"key": self.wpub, "name": "worker-1", "standing": "staked", "own_bond_sats": 200_000, "at_stake_sats": 200_000},
                self.vpub: {"key": self.vpub, "name": "verifier-1", "standing": "staked", "own_bond_sats": 200_000, "at_stake_sats": 200_000},
                self.v2pub: {"key": self.v2pub, "name": "verifier-2", "standing": "staked", "own_bond_sats": 200_000, "at_stake_sats": 200_000},
                self.mpub: {"key": self.mpub, "name": "mallory", "standing": "no stake", "own_bond_sats": 0, "at_stake_sats": 0},
            },
            "stakes": [
                {"id": "b1", "number": 1, "kind": "bond", "identity": self.wpub, "sats": 200_000, "status": "active"},
                {"id": "b2", "number": 2, "kind": "bond", "identity": self.vpub, "sats": 200_000, "status": "active"},
                {"id": "b3", "number": 3, "kind": "bond", "identity": self.v2pub, "sats": 200_000, "status": "active"},
            ],
            "status": {"height": 16825, "tip": _rand_txid("tip-16825"), "updated": "2026-12-06T20:00:00Z"},
            "peers": 4,
        }

    def tearDown(self) -> None:
        web_index._STORES.clear()
        self.tmp.cleanup()

    def _post(self, path: str, obj: dict, **kw):
        res = web_index.dispatch_infer_post(
            path,
            json.dumps(obj).encode("utf-8"),
            self.snap,
            mempool_dir=self.mp_dir,
            **kw,
        )
        assert res is not None
        code, body, _, _ = res
        return code, json.loads(body.decode("utf-8"))

    def _register_bonded_ask(self, verifier_pub: str | None = None) -> None:
        a = p4i.build_ask(self.worker_sec, 50, int(time.time()), aux=b"\x01" * 32, version=p4i.VERSION_V3)
        a.update(
            busy_slots=0,
            idle_slots=4,
            queue_depth=0,
            total_slots=4,
            model="staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
            verifier_pubkey=verifier_pub or self.vpub,
        )
        code, rep = self._post("/infer/ask", a)
        self.assertEqual((code, rep["ok"]), (200, True), rep)

    def test_zero_and_placeholder_deposit_txid_killed(self) -> None:
        self._register_bonded_ask()
        prompt = "compute sha256"
        # Fake 0*64 rejected on both v2 and v3
        for ver in (p4i.VERSION, p4i.VERSION_V3):
            t_zero = p4i.build_ticket(
                self.buyer_sec, f"job-zero-{ver.replace('/', '-')}", 1000, 50, 1,
                p4i.sha256_hex(prompt), 500, {"temperature": 0}, "0" * 64, ts=int(time.time()), version=ver,
            )
            code, err = self._post("/infer/submit", {"ticket": t_zero, "prompt": prompt})
            self.assertEqual((code, err["error"]), (400, "placeholder_deposit_txid"), (ver, err))

        # Repeated-nibble placeholder ("b"*64) rejected on p4i/v3
        t_rep = p4i.build_v3_ticket(
            self.buyer_sec, "job-rep-v3", 1000, 50, 1,
            p4i.sha256_hex(prompt), 500, {"temperature": 0}, deposit_txid="b" * 64,
        )
        code, err = self._post("/infer/submit", {"ticket": t_rep, "prompt": prompt})
        self.assertEqual((code, err["error"]), (400, "placeholder_deposit_txid"), err)

    def test_v3_fail_closed_without_funding_verifier_and_passes_with_utxo_or_ln(self) -> None:
        self._register_bonded_ask()
        prompt = "verify funding"
        real_txid = _rand_txid("real-deposit-1")
        t_v3 = p4i.build_v3_ticket(
            self.buyer_sec, "job-v3-utxo", 1000, 50, 1,
            p4i.sha256_hex(prompt), 500, {"temperature": 0}, deposit_txid=real_txid,
        )
        # Fail-closed when no utxo_verifier is provided
        code, err = self._post("/infer/submit", {"ticket": t_v3, "prompt": prompt})
        self.assertEqual((code, err["error"]), (402, "unverified_deposit"), err)

        # Fail-closed when UTXO value < cap_sats
        low_utxo = lambda txid, cap, buyer, t: {"ok": True, "value_sats": 500, "unspent": True}
        code, err = self._post("/infer/submit", {"ticket": t_v3, "prompt": prompt}, utxo_verifier=low_utxo)
        self.assertEqual((code, err["error"]), (402, "deposit_below_cap"), err)

        # Passes when RPC/UTXO verifier confirms unspent UTXO >= cap_sats
        rpc_ok = lambda txid, cap, buyer, t: p4i.verify_utxo_via_rpc(
            lambda cmd, tx, vout, mempool: {"confirmations": 3, "value": 0.00005000} if tx == real_txid else None,
            txid, cap, vout=t.get("deposit_vout", 0),
        )
        code, ok_rep = self._post("/infer/submit", {"ticket": t_v3, "prompt": prompt}, utxo_verifier=rpc_ok)
        self.assertEqual((code, ok_rep["ok"]), (201, True), ok_rep)

        # LN hold-invoice rail: fail-closed without ln_verifier, passes when verified
        ln_hash = _rand_txid("ln-hold-invoice-1")
        t_ln = p4i.build_v3_ticket(
            self.buyer_sec, "job-v3-ln", 1000, 100, 2,
            p4i.sha256_hex(prompt), 500, {"temperature": 0}, ln_payment_hash=ln_hash,
        )
        code, err = self._post("/infer/submit", {"ticket": t_ln, "prompt": prompt})
        self.assertEqual((code, err["error"]), (402, "unverified_ln_hold_invoice"), err)

        ln_ok = lambda ph, cap, buyer, t: {"ok": ph == ln_hash, "amount_sats": 2000}
        code, ok_ln = self._post("/infer/submit", {"ticket": t_ln, "prompt": prompt}, ln_verifier=ln_ok)
        self.assertEqual((code, ok_ln["ok"]), (201, True), ok_ln)

    def test_unbonded_ask_and_wrong_verifier_settlement_rejected(self) -> None:
        # Unbonded worker ask rejected (403)
        bad_ask = p4i.build_ask(self.mallory_sec, 25, int(time.time()), version=p4i.VERSION_V3)
        bad_ask.update(busy_slots=0, idle_slots=2, total_slots=2, verifier_pubkey=self.vpub)
        code, err = self._post("/infer/ask", bad_ask)
        self.assertEqual((code, err["error"]), (403, "unbonded_worker"), err)

        # Bonded worker with unbonded verifier rejected (403)
        bad_ver_ask = p4i.build_ask(self.worker_sec, 25, int(time.time()), version=p4i.VERSION_V3)
        bad_ver_ask.update(busy_slots=0, idle_slots=2, total_slots=2, verifier_pubkey=self.mpub)
        code, err = self._post("/infer/ask", bad_ver_ask)
        self.assertEqual((code, err["error"]), (403, "unbonded_verifier"), err)

        # Register valid bonded ask (assigned verifier = self.vpub)
        self._register_bonded_ask(verifier_pub=self.vpub)
        prompt = "wrong verifier test"
        t_v3 = p4i.build_v3_ticket(
            self.buyer_sec, "job-wrong-v", 1000, 50, 1,
            p4i.sha256_hex(prompt), 500, {"temperature": 0}, deposit_txid=_rand_txid("dep-wv"),
        )
        utxo_ok = lambda txid, cap, buyer, t: {"ok": True, "value_sats": 5000, "unspent": True}
        self.assertEqual(self._post("/infer/submit", {"ticket": t_v3, "prompt": prompt}, utxo_verifier=utxo_ok)[0], 201)

        ans = "42"
        cm = p4i.sign_envelope(self.worker_sec, "commit", {
            "job_id": "job-wrong-v", "output_sha256": p4i.sha256_hex(ans), "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        code, c_rep = self._post("/infer/commit", {"job_id": "job-wrong-v", "commit": cm})
        self.assertEqual((code, c_rep["assigned_verifier"]), (200, self.vpub), c_rep)

        # Wrong bonded verifier (ver2) blocked at verdict-commit AND settle
        vc_wrong = p4i.sign_envelope(self.ver2_sec, "verdict_commit", {
            "job_id": "job-wrong-v",
            "verdict_commit": p4i.commit_verdict(self.v2pub, "OK", "n1"),
            "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        code, err = self._post("/infer/verdict-commit", {"job_id": "job-wrong-v", "verdict_commit": vc_wrong})
        self.assertEqual((code, err["error"]), (403, "wrong_verifier"), err)

        # Even after valid verifier commits verdict, wrong verifier cannot settle
        vc_right = p4i.sign_envelope(self.ver_sec, "verdict_commit", {
            "job_id": "job-wrong-v",
            "verdict_commit": p4i.commit_verdict(self.vpub, "OK", "n1"),
            "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        self.assertEqual(self._post("/infer/verdict-commit", {"job_id": "job-wrong-v", "verdict_commit": vc_right})[0], 200)

        rev = p4i.sign_envelope(self.worker_sec, "reveal", {
            "job_id": "job-wrong-v", "answer": ans, "output_sha256": p4i.sha256_hex(ans), "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        reex_wrong = p4i.sign_envelope(self.ver2_sec, "reexec", {
            "job_id": "job-wrong-v", "output_sha256": p4i.sha256_hex(ans), "bit_exact": True,
            "verify_mode": "full_reexec", "verdict": "OK", "verdict_nonce": "n1", "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        code, err = self._post("/infer/settle", {"job_id": "job-wrong-v", "reveal": rev, "reexec": reex_wrong})
        self.assertEqual((code, err["error"]), (403, "wrong_verifier"), err)

    def _run_det_slash(self, job_id: str, nonce: int, det_fault: dict, **settle_kw) -> dict:
        prompt = f"deterministic job {job_id}"
        t_v3 = p4i.build_v3_ticket(
            self.buyer_sec, job_id, 5000, nonce * 50, nonce,
            p4i.sha256_hex(prompt), 500, {"temperature": 0}, deposit_txid=_rand_txid(job_id),
        )
        utxo_ok = lambda txid, cap, buyer, t: {"ok": True, "value_sats": 10_000, "unspent": True}
        code, rep = self._post("/infer/submit", {"ticket": t_v3, "prompt": prompt}, utxo_verifier=utxo_ok)
        self.assertEqual(code, 201, rep)

        ans = "forged-answer"
        cm = p4i.sign_envelope(self.worker_sec, "commit", {
            "job_id": job_id, "output_sha256": p4i.sha256_hex(ans), "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        code, c_rep = self._post("/infer/commit", {"job_id": job_id, "commit": cm})
        self.assertEqual(code, 200, c_rep)

        vc = p4i.sign_envelope(self.ver_sec, "verdict_commit", {
            "job_id": job_id,
            "verdict_commit": p4i.commit_verdict(self.vpub, "SLASH", f"vn-{job_id}"),
            "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        self.assertEqual(self._post("/infer/verdict-commit", {"job_id": job_id, "verdict_commit": vc})[0], 200)

        rev = p4i.sign_envelope(self.worker_sec, "reveal", {
            "job_id": job_id, "answer": ans, "output_sha256": p4i.sha256_hex(ans), "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        reex = p4i.sign_envelope(self.ver_sec, "reexec", {
            "job_id": job_id, "output_sha256": p4i.sha256_hex("honest-answer"), "bit_exact": False,
            "verify_mode": "full_reexec", "verdict": "SLASH", "verdict_nonce": f"vn-{job_id}", "ts": int(time.time()),
        }, version=p4i.VERSION_V3)
        code, s_rep = self._post(
            "/infer/settle",
            {"job_id": job_id, "reveal": rev, "reexec": reex, "deterministic_fault": det_fault},
            bond_lookup=self.bond_lookup,
            **settle_kw,
        )
        self.assertEqual((code, s_rep["state"]), (200, "slashed"), s_rep)
        return s_rep

    def test_deterministic_faults_emit_real_v3_p2a_covenant_burn_tx(self) -> None:
        self._register_bonded_ask()

        # Case A: SHA256(x) != y lie -> Bond.slash_lie v3 + P2A burn tx
        x_bytes = b"qwork-header-sample-80bytes"
        real_y = hashlib.sha256(x_bytes).digest()
        fake_y = bytes([real_y[0] ^ 0x55]) + real_y[1:]
        lie_fault = {
            "kind": "sha256_lie",
            "x_hex": x_bytes.hex(),
            "claimed_y": fake_y.hex(),
            "worker_sig": C.sign(self.worker_sec, C.hash_msg(x_bytes, fake_y)).hex(),
        }
        r_lie = self._run_det_slash("job-det-sha256", 1, lie_fault)
        btx = r_lie["covenant_burn_tx"]
        self.assertIsNotNone(btx)
        self.assertEqual((btx["fault_kind"], btx["version"], btx["p2a_vout"], btx["p2a_spk"]), ("sha256_lie", 3, 1, "51024e73"))
        parsed = _deser_tx(btx["tx_hex"])
        self.assertEqual(parsed.version, 3)
        self.assertEqual(parsed.vout[0].nValue, 199_000)
        self.assertTrue(parsed.vout[0].scriptPubKey.hex().startswith("6a"))
        self.assertEqual(parsed.vout[1].nValue, 0)
        self.assertEqual(parsed.vout[1].scriptPubKey.hex(), "51024e73")
        self.assertEqual(parsed.get_standard_template_hash(0), C.template(self.bond._burn_outs(199_000), version=3))

        # Case B: QWork/1 mismatch -> Bond.slash_p4i_fault v3 + P2A burn tx
        hdr = b"header-qwork-v1"
        nonce_qw = 42
        qwork_fn = lambda h, n: hashlib.sha256(b"qwork-sim:" + h + n.to_bytes(8, "little")).digest()
        exp_qw = qwork_fn(hdr, nonce_qw)
        clm_qw = bytes([exp_qw[0] ^ 1]) + exp_qw[1:]
        jid_qw = p4i._job_id_hash32("job-det-qwork")
        qw_fault = {
            "kind": "qwork_mismatch",
            "job_id": "job-det-qwork",
            "header_hex": hdr.hex(),
            "nonce": nonce_qw,
            "claimed_work_hex": clm_qw.hex(),
            "expected_work_hex": exp_qw.hex(),
            "worker_sig": C.sign(self.worker_sec, C.p4i_claim_msg(jid_qw, clm_qw)).hex(),
            "verifier_sig": C.sign(self.ver_sec, C.p4i_fault_msg(jid_qw, clm_qw, exp_qw)).hex(),
        }
        r_qw = self._run_det_slash("job-det-qwork", 2, qw_fault, qwork_eval=qwork_fn)
        btx2 = r_qw["covenant_burn_tx"]
        self.assertEqual((btx2["fault_kind"], btx2["version"], btx2["p2a_spk"]), ("qwork_mismatch", 3, "51024e73"))
        parsed2 = _deser_tx(btx2["tx_hex"])
        self.assertEqual(parsed2.version, 3)
        self.assertEqual(parsed2.vout[1].scriptPubKey.hex(), "51024e73")

        # Case C: Lean 4 nanoda warrant mismatch -> Bond.slash_p4i_fault v3 + P2A burn tx
        thm_hash = _rand_txid("lean-thm-1")
        warrant_bytes = b"bad-nanoda-warrant-payload"
        clm_ln = hashlib.sha256(b"claimed-valid").digest()
        exp_ln = hashlib.sha256(b"nanoda-rejected").digest()
        jid_ln = p4i._job_id_hash32("job-det-leanify")
        ln_fault = {
            "kind": "leanify_warrant_mismatch",
            "job_id": "job-det-leanify",
            "theorem_hash": thm_hash,
            "warrant_hex": warrant_bytes.hex(),
            "claimed_warrant_digest": clm_ln.hex(),
            "expected_warrant_digest": exp_ln.hex(),
            "worker_sig": C.sign(self.worker_sec, C.p4i_claim_msg(jid_ln, clm_ln)).hex(),
            "verifier_sig": C.sign(self.ver_sec, C.p4i_fault_msg(jid_ln, clm_ln, exp_ln)).hex(),
        }
        # First confirm false slash is rejected if leanify_verify says the warrant is actually valid
        ok_false, why_false, _ = p4i.verify_deterministic_fault(
            ln_fault,
            worker_pubkey=self.wpub,
            verifier_pubkey=self.vpub,
            leanify_verify=lambda wb, th: {"valid": True},
        )
        self.assertEqual((ok_false, why_false), (False, "warrant_actually_valid"))

        # Now confirm invalid warrant triggers real v3/P2A burn tx
        r_ln = self._run_det_slash(
            "job-det-leanify", 3, ln_fault,
            leanify_verify=lambda wb, th: {"valid": False, "expected_digest": exp_ln.hex()},
        )
        btx3 = r_ln["covenant_burn_tx"]
        self.assertEqual((btx3["fault_kind"], btx3["version"], btx3["p2a_spk"]), ("leanify_warrant_mismatch", 3, "51024e73"))
        job_view = web_index.build_job("job-det-leanify", self.mp_dir)
        self.assertIsNotNone(job_view)
        self.assertEqual(job_view["covenant_burn_tx"]["txid"], btx3["txid"])


# ============================================================================
# 3. qwg/v2 Decoupled SQLite Feed + Merkle Anchors + QWork/1 PoW Stamps
# ============================================================================
class TestQwgV2FeedAndAnchors(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "qwg_v2.sqlite3"
        self.alice = _sec("qwg2-alice")
        self.bob = _sec("qwg2-bob")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sqlite_ingestion_bip340_verify_qwork_stamp_and_persistence(self) -> None:
        qwork_custom = lambda ch, n: hashlib.sha256(b"qwork-mlp-test:" + ch + n.to_bytes(8, "little")).digest()
        store = qwg_v2.QwgV2Store(self.db_path)
        ts0 = 1_796_580_000  # deterministic hour & day bucket

        ev1 = qwg_v2.sign_event(self.alice, "post", "First off-chain BIP-340 post", seq=1, ts=ts0)
        # Missing QWork stamp rejected when require_work=True
        self.assertEqual(store.ingest(ev1, require_work=True, min_zero_bits=6, qwork_eval=qwork_custom), (False, "bad_work_schema"))

        # Mine pluggable QWork/1 stamp bound 1:1 to ev1["id"]
        stamp1 = qwg_v2.mine_qwork_stamp(ev1["id"], min_zero_bits=6, qwork_eval=qwork_custom)
        ev1["work"] = stamp1
        self.assertEqual(store.ingest(ev1, require_work=True, min_zero_bits=6, qwork_eval=qwork_custom), (True, "ok"))
        # Duplicate rejected
        self.assertEqual(store.ingest(ev1, require_work=True, min_zero_bits=6, qwork_eval=qwork_custom), (False, "duplicate_event"))

        # Tampered content fails id/signature check
        tampered = dict(ev1, content="tampered text")
        self.assertEqual(store.ingest(tampered), (False, "id_mismatch"))

        # Reply event with mismatched work stamp from ev1 rejected
        ev2 = qwg_v2.sign_event(self.bob, "reply", "Replying to Alice", seq=1, ts=ts0 + 15, re=ev1["id"])
        ev2_stolen_work = dict(ev2, work=stamp1)
        self.assertEqual(
            store.ingest(ev2_stolen_work, require_work=True, min_zero_bits=6, qwork_eval=qwork_custom),
            (False, "work_challenge_mismatch"),
        )
        ev2["work"] = qwg_v2.mine_qwork_stamp(ev2["id"], min_zero_bits=6, qwork_eval=qwork_custom)
        self.assertEqual(store.ingest(ev2, require_work=True, min_zero_bits=6, qwork_eval=qwork_custom), (True, "ok"))

        ev3 = qwg_v2.sign_event(self.alice, "post", "Third post in epoch", seq=2, ts=ts0 + 30)
        self.assertEqual(store.ingest(ev3), (True, "ok"))
        store.close()

        # Instant SQLite reopen (zero re-crawl!)
        store2 = qwg_v2.QwgV2Store(self.db_path)
        self.assertEqual(store2.count(), 3)
        self.assertEqual(store2.get_event(ev1["id"])["content"], "First off-chain BIP-340 post")
        self.assertEqual(len(store2.feed(limit=10)), 3)

        # Hourly Qwencoin L1 anchor + Merkle proof
        ep_qwc = qwg_v2.epoch_for_ts(ts0, chain="qwencoin")
        anc_qwc = store2.build_epoch_anchor(ep_qwc, chain="qwencoin")
        self.assertEqual(anc_qwc["event_count"], 3)
        self.assertEqual(anc_qwc["op_return_bytes"], 65)
        self.assertLessEqual(anc_qwc["op_return_bytes"], 80)
        self.assertTrue(anc_qwc["op_return_script_hex"].startswith("6a41"))
        decoded_qwc = qwg_v2.parse_op_return_anchor(bytes.fromhex(anc_qwc["op_return_script_hex"]))
        self.assertEqual(decoded_qwc["chain"], "qwencoin")
        self.assertEqual(decoded_qwc["epoch"], ep_qwc)
        self.assertEqual(decoded_qwc["merkle_root"], anc_qwc["merkle_root"])

        # Inclusion proof for every event in epoch + tamper rejection
        for ev in (ev1, ev2, ev3):
            proof = store2.merkle_proof(ep_qwc, ev["id"], chain="qwencoin")
            self.assertTrue(qwg_v2.verify_merkle_proof(ev["id"], proof, anc_qwc["merkle_root"]))
            self.assertFalse(qwg_v2.verify_merkle_proof(_rand_txid("not-in-epoch"), proof, anc_qwc["merkle_root"]))

        # Daily Bitcoin L1 anchor (chains cleanly & stays <= 80B OP_RETURN)
        ep_btc = qwg_v2.epoch_for_ts(ts0, chain="bitcoin")
        anc_btc = store2.build_epoch_anchor(ep_btc, chain="bitcoin")
        decoded_btc = qwg_v2.parse_op_return_anchor(bytes.fromhex(anc_btc["op_return_payload_hex"]))
        self.assertEqual((decoded_btc["chain"], decoded_btc["event_count"], decoded_btc["merkle_root"]), ("bitcoin", 3, anc_qwc["merkle_root"]))

        # Next hourly epoch automatically chains prev_root prefix
        ev_next = qwg_v2.sign_event(self.bob, "post", "Next hour post", seq=2, ts=ts0 + 3600)
        self.assertEqual(store2.ingest(ev_next), (True, "ok"))
        anc_qwc_next = store2.build_epoch_anchor(ep_qwc + 1, chain="qwencoin")
        dec_next = qwg_v2.parse_op_return_anchor(bytes.fromhex(anc_qwc_next["op_return_payload_hex"]))
        self.assertEqual(dec_next["prev_root_prefix"], anc_qwc["merkle_root"][:32])
        store2.close()


# ============================================================================
# 4. e2ee/v2 Ephemeral Forward-Secret ECDH + HKDF-SHA256 + hmac.compare_digest
# ============================================================================
class TestE2EEV2ForwardSecrecy(unittest.TestCase):
    def test_constant_time_mac_check_and_rfc5869_hkdf_vector(self) -> None:
        src = inspect.getsource(e2ee.aead_decrypt)
        self.assertIn("hmac.compare_digest", src)
        self.assertNotIn("sum(a ^ b", src)

        # Official RFC 5869 Appendix A.1 Test Case 1 (SHA-256)
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        expected_okm = bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )
        self.assertEqual(e2ee.hkdf_sha256(ikm, salt=salt, info=info, length=42), expected_okm)

    def test_ephemeral_dm_v2_forward_secrecy_key_separation_and_tamper_reject(self) -> None:
        alice_sign = _sec("alice-bip340-sign")
        bob_sign = _sec("bob-bip340-sign")
        eve_sign = _sec("eve-bip340-sign")

        # Dedicated encryption subkeys strictly separated from BIP-340 signing keys
        bob_enc_sec, bob_enc_pub = e2ee.derive_encryption_keypair(bob_sign)
        self.assertNotEqual(bob_enc_sec, bob_sign)
        self.assertNotEqual(bob_enc_pub, e2ee.pubkey_xonly(bob_sign))

        msg = "forward-secret phase2 payload"
        env1 = e2ee.encrypt_dm_v2(bob_enc_pub, msg, sender_sign_sec=alice_sign)
        env2 = e2ee.encrypt_dm_v2(bob_enc_pub, msg, sender_sign_sec=alice_sign)
        self.assertTrue(env1.startswith(e2ee.DM2_PREFIX))
        p1, p2 = e2ee.parse_envelope(env1), e2ee.parse_envelope(env2)
        self.assertEqual((p1["v"], p1["kdf"]), (2, "hkdf-sha256"))
        # Distinct per-message ephemeral pubkeys, salts, and ciphertexts
        self.assertNotEqual(p1["eph"], p2["eph"])
        self.assertNotEqual(p1["salt"], p2["salt"])
        self.assertNotEqual(p1["ct"], p2["ct"])
        # Static sender signing key is NOT the ephemeral ECDH pubkey
        self.assertNotEqual(p1["eph"], e2ee.pubkey_xonly(alice_sign).hex())

        # Bob decrypts with his encryption subkey and verifies Alice's BIP-340 signature
        dec = e2ee.decrypt_envelope(bob_enc_sec, env1)
        self.assertEqual(dec["version"], 2)
        self.assertEqual(dec["text"], msg)
        self.assertEqual(dec["from"], e2ee.pubkey_xonly(alice_sign).hex())
        self.assertTrue(dec["sender_verified"])

        # Forward secrecy: compromising Alice's static signing key (or Eve's key or Bob's signing key) CANNOT decrypt!
        for wrong_key in (alice_sign, bob_sign, eve_sign):
            with self.assertRaises(ValueError):
                e2ee.decrypt_envelope(wrong_key, env1)

        # Tampering with Poly1305 tag / ciphertext fails cleanly via hmac.compare_digest
        tampered_obj = dict(p1)
        raw_ct = bytearray(e2ee._b64d(tampered_obj["ct"]))
        raw_ct[-1] ^= 0x01
        tampered_obj["ct"] = e2ee._b64e(bytes(raw_ct))
        tampered_env = e2ee.DM2_PREFIX + e2ee._b64e(json.dumps(tampered_obj, separators=(",", ":")).encode("utf-8"))
        with self.assertRaises(ValueError):
            e2ee.decrypt_dm_v2(bob_enc_sec, tampered_env, verify_sender=False)
        # And tampering also fails sender BIP-340 signature check when verify_sender=True
        with self.assertRaises(ValueError):
            e2ee.decrypt_dm_v2(bob_enc_sec, tampered_env, verify_sender=True)

    def test_ephemeral_gc_v2_roundtrip_and_non_member_reject(self) -> None:
        alice_sign = _sec("gc-alice-sign")
        bob_enc_sec, bob_enc_pub = e2ee.derive_encryption_keypair(_sec("gc-bob"))
        carol_enc_sec, carol_enc_pub = e2ee.derive_encryption_keypair(_sec("gc-carol"))
        eve_enc_sec, _ = e2ee.derive_encryption_keypair(_sec("gc-eve"))

        gc_env = e2ee.encrypt_gc_v2([bob_enc_pub, carol_enc_pub], "phase2-room", "group secret", sender_sign_sec=alice_sign)
        self.assertTrue(gc_env.startswith(e2ee.GC2_PREFIX))
        for member_sec in (bob_enc_sec, carol_enc_sec):
            dec = e2ee.decrypt_envelope(member_sec, gc_env)
            self.assertEqual((dec["version"], dec["room"], dec["text"], dec["sender_verified"]), (2, "phase2-room", "group secret", True))
        with self.assertRaises(ValueError):
            e2ee.decrypt_envelope(eve_enc_sec, gc_env)


if __name__ == "__main__":
    unittest.main(verbosity=2)
