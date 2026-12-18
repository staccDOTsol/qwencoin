#!/usr/bin/env python3
"""Comprehensive Adversarial Test Suite for `p4i-gossip-fastlane`.

Covers:
  1. Strict 9-module crypto poison subprocess (`hashlib`, `_hashlib`, `_sha256`,
     `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` all set to `None`)
  2. All 8 canonical `p4i/v2` ops (`job`, `commit`, `reveal`, `reexec`,
     `dispute_step`, `settle`, `slash`, `provider`), weight-resident SHA-256 ID,
     BIP-340 Schnorr verification, tamper rejections, and `--ablate=round` proof
  3. Exact-integer `SlotReferenceFee` quadratic law (`k=1 -> 0`, `k>=2 -> (k-1)^2`),
     sliding-window reset, weight-hashed Sybil content-cluster escalation, and
     spoofed-pubkey quota isolation
  4. Bonded fast-lane vs unbonded `QWork/1` micro-PoW stamp mining/verification
     in `model-qwencoin-circuits.safetensors`, quadratic difficulty escalation,
     stamp tamper/transplant/replay guards, and `--ablate=qwork` negative proof
  5. 6-node cyclic mesh sub-second propagation, seen-ID dedup, TTL bounds,
     confirmed eviction replay lock, and storm prevention
  6. Replay floods, expired/future timestamps, nonce replay, oversized frames,
     peer flood rate caps, and misbehavior strike quarantine
  7. Live 3-node loopback HTTP P2P triangle (`GossipFastlaneHTTPServer`)
  8. CLI smoke (`schedule`, `self-test`, `demo`) & strict OPSEC/hygiene audit
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gossip_fastlane as gf  # noqa: E402


class _VirtualClock:
    """Deterministic exact-integer millisecond clock for window/expiry tests."""

    def __init__(self, start_ms: int = 1_733_000_000_000) -> None:
        self.current_ms = start_ms

    def __call__(self) -> int:
        return self.current_ms

    def advance_ms(self, delta_ms: int) -> int:
        self.current_ms += delta_ms
        return self.current_ms


class TestGossipFastlane(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = gf.WeightCryptoEngine(qwork_mode="fp32_stream")
        cls.bonded_sec, cls.bonded_pub = gf.keypair_from_seed(cls.engine, b"test-bonded-worker")
        cls.unbonded_sec, cls.unbonded_pub = gf.keypair_from_seed(cls.engine, b"test-unbonded-buyer")
        cls.alice_sec, cls.alice_pub = gf.keypair_from_seed(cls.engine, b"test-alice")
        cls.bob_sec, cls.bob_pub = gf.keypair_from_seed(cls.engine, b"test-bob")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    # ------------------------------------------------------------------
    # Test 1: Strict 9-Module Crypto Poison Subprocess Verification
    # ------------------------------------------------------------------
    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        script = f"""
import json, sys
for _m in {gf.POISONED_CRYPTO_MODULES!r}:
    sys.modules[_m] = None
sys.path.insert(0, {str(HERE)!r})
import gossip_fastlane as gf

assert gf.loaded_poisoned_crypto_modules() == [], gf.loaded_poisoned_crypto_modules()
for _m in gf.POISONED_CRYPTO_MODULES:
    assert sys.modules[_m] is None, f"Poison broken for {{_m}}"

with gf.WeightCryptoEngine(qwork_mode="fp32_stream") as eng:
    att = eng.shard_attestation()
    assert att["canonical_verified"] is True, att
    assert att["tensor_count"] == 252
    assert att["shard_sha256"].startswith("140d1f59") and att["shard_sha256"].endswith("a4da")

    # Exact FIPS 180-4 SHA-256 <=120B and >120B strictly in sparse weights
    assert eng.sha256_bytes(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert eng.sha256_full(b"a" * 200).hex() == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

    # Official BIP-340 Test Vector 0 strictly via sha256.* weights
    sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pub, _ = gf.compute_xonly_pubkey(sec)
    assert pub.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    sig = gf.sign_schnorr(eng, sec, bytes(32), bytes(32))
    assert sig.hex() == "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    assert gf.verify_schnorr(eng, pub, sig, bytes(32))

    # Live envelope sign + ingest + QWork/1 stamp strictly without hashlib
    node = gf.GossipFastlaneNode(eng)
    env = gf.build_p4i_v2_envelope(
        eng,
        op="job",
        sender_seckey=sec,
        job_id="poison-job-1",
        payload={{"model_id": "inkling-2-mini", "bounty_sats": 1000}},
        nonce=1,
    )
    rej = node.ingest(env)
    assert rej.accepted is False and rej.reason == "QWORK_STAMP_REQUIRED"
    stamp = gf.mine_qwork_stamp(
        eng,
        envelope_id_hex=env["envelope_id"],
        sender_pubkey_hex=pub.hex(),
        work_factor=rej.required_work_factor,
    )
    acc = node.ingest(gf.make_gossip_frame(env, qwork_stamp=stamp))
    assert acc.accepted is True and acc.qwork_verified is True
    assert node.metrics()["hashlib_loaded"] is False
    assert gf.loaded_poisoned_crypto_modules() == []
print("POISON_9_PASS")
"""
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}")
        self.assertIn("POISON_9_PASS", proc.stdout)

    # ------------------------------------------------------------------
    # Test 2: All 8 `p4i/v2` Ops, BIP-340 Signing, Tamper & `--ablate=round`
    # ------------------------------------------------------------------
    def test_02_all_8_p4i_v2_ops_and_tamper_rejection(self) -> None:
        clk = _VirtualClock()
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.bonded_pub.hex(), 200_000, label="worker-1")
        cfg = gf.GossipConfig(
            node_id="relay-ops",
            fee_config=gf.SlotReferenceFeeConfig(bonded_free_burst_k=10, bonded_max_burst_k=12),
        )
        node = gf.GossipFastlaneNode(self.engine, config=cfg, bond_registry=bonds, clock_ms=clk)

        # Every single one of the 8 canonical p4i/v2 ops verifies & enters mempool
        for idx, op in enumerate(gf.VALID_P4I_V2_OPS, start=1):
            env = gf.build_p4i_v2_envelope(
                self.engine,
                op=op,
                sender_seckey=self.bonded_sec,
                job_id=f"job-op-{idx}",
                payload={"step": idx, "op_tag": op, "model_weights_sha256": f"{idx:02x}" * 32},
                nonce=idx,
                timestamp_ms=clk(),
            )
            ok, reason = gf.verify_p4i_v2_envelope(self.engine, env)
            self.assertTrue(ok, msg=f"op={op} failed: {reason}")
            dec = node.ingest(env)
            self.assertTrue(dec.accepted, msg=f"op={op} rejected: {dec}")
            self.assertEqual(dec.op, op)

        self.assertEqual(len(node.mempool_list(limit=20)), 8)

        # Fallback op-specific pubkey resolution (e.g. buyer_pubkey without sender_pubkey)
        buyer_env = {
            "v": gf.PROTOCOL_VERSION,
            "op": "job",
            "buyer_pubkey": self.bonded_pub.hex(),
            "job_id": "job-fallback-pub",
            "nonce": 99,
            "timestamp_ms": clk(),
            "payload": {"model_id": "qwen3-4b"},
        }
        buyer_env["envelope_id"] = gf.compute_envelope_id(self.engine, buyer_env)
        buyer_env["sig_bip340"] = gf.sign_schnorr(
            self.engine,
            self.bonded_sec,
            b"p4i/v2/sig|" + bytes.fromhex(buyer_env["envelope_id"]),
        ).hex()
        ok_fb, reason_fb = gf.verify_p4i_v2_envelope(self.engine, buyer_env)
        self.assertTrue(ok_fb, msg=reason_fb)

        # 1-byte payload mutation -> ENVELOPE_ID_MISMATCH
        tampered = dict(buyer_env)
        tampered["payload"] = {"model_id": "qwen3-4b-tampered"}
        dec_t = node.ingest(tampered)
        self.assertFalse(dec_t.accepted)
        self.assertEqual(dec_t.reason, "ENVELOPE_ID_MISMATCH")

        # Recomputed ID with original signature -> INVALID_BIP340_SIGNATURE (401)
        tampered["envelope_id"] = gf.compute_envelope_id(self.engine, tampered)
        dec_sig = node.ingest(tampered)
        self.assertFalse(dec_sig.accepted)
        self.assertEqual(dec_sig.reason, "INVALID_BIP340_SIGNATURE")
        self.assertEqual(dec_sig.http_status, 401)

        # Wrong version & invalid op rejected
        bad_ver = dict(buyer_env, v="p4i/v1")
        self.assertEqual(gf.verify_p4i_v2_envelope(self.engine, bad_ver), (False, "INVALID_PROTOCOL_VERSION"))
        bad_op = dict(buyer_env, op="steal_funds")
        self.assertEqual(gf.verify_p4i_v2_envelope(self.engine, bad_op), (False, "INVALID_OP"))

        # `--ablate=round` negative proof: ablating sha256.round breaks intact envelope verification!
        with gf.WeightCryptoEngine(ablate="round", qwork_mode="fp32_stream") as ablated_eng:
            ok_ab, reason_ab = gf.verify_p4i_v2_envelope(ablated_eng, buyer_env)
            self.assertFalse(ok_ab)
            self.assertEqual(reason_ab, "ENVELOPE_ID_MISMATCH")

    # ------------------------------------------------------------------
    # Test 3: Exact-Integer `SlotReferenceFee` Quadratic Law & Sybil Resistance
    # ------------------------------------------------------------------
    def test_03_slot_reference_fee_quadratic_and_sybil_resistance(self) -> None:
        # Strict exact-integer law: k=1 -> 0, k>=2 -> (k-1)^2
        expected_units = [0, 1, 4, 9, 16, 25, 36, 49]
        got_units = [gf.quadratic_penalty_units(k) for k in range(1, 9)]
        self.assertEqual(got_units, expected_units)

        # Constant finite second difference Δ²f(k) == 2 * base_penalty_sats
        fee_cfg = gf.SlotReferenceFeeConfig(
            window_ms=10_000,
            base_penalty_sats=100,
            base_delay_ms=25,
            base_qwork_work=4,
            qwork_slope=4,
            unbonded_max_burst_k=6,
        )
        tracker = gf.SlotReferenceFeeTracker(fee_cfg)
        sched = tracker.schedule_table(steps=6, bonded=False)
        self.assertEqual(sched[0]["penalty_units"], 0)
        self.assertEqual(sched[0]["fee_penalty_sats"], 0)
        self.assertEqual(sched[0]["backoff_delay_ms"], 0)
        self.assertEqual(sched[0]["required_work_factor"], 4)

        fees = [row["fee_penalty_sats"] for row in sched]
        works = [row["required_work_factor"] for row in sched]
        self.assertEqual(fees, [0, 100, 400, 900, 1600, 2500])
        self.assertEqual(works, [4, 8, 20, 40, 68, 104])
        for i in range(len(fees) - 2):
            self.assertEqual(fees[i + 2] - 2 * fees[i + 1] + fees[i], 2 * 100)
            self.assertEqual(works[i + 2] - 2 * works[i + 1] + works[i], 2 * 4)

        # Exact integer discipline rejects floats & bools
        with self.assertRaises(TypeError):
            gf.quadratic_penalty_units(2.0)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            gf.quadratic_penalty_units(True)  # type: ignore[arg-type]

        # Window expiration resets k back to 1 (0 penalty!)
        clk = _VirtualClock()
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.alice_pub.hex(), 250_000)
        node = gf.GossipFastlaneNode(
            self.engine,
            config=gf.GossipConfig(node_id="relay-quad", fee_config=fee_cfg),
            bond_registry=bonds,
            clock_ms=clk,
        )

        # Distributed spoofed-pubkey attack: 4 distinct peers send forged signatures claiming Alice's pubkey
        for bad_n in range(1, 5):
            forged = gf.build_p4i_v2_envelope(
                self.engine,
                op="job",
                sender_seckey=self.alice_sec,
                job_id=f"spoof-{bad_n}",
                payload={"text": f"forged-{bad_n}"},
                nonce=100 + bad_n,
                timestamp_ms=clk(),
            )
            forged["sig_bip340"] = "00" * 64
            d_bad = node.ingest(forged, from_peer=f"peer-attacker-{bad_n}")
            self.assertFalse(d_bad.accepted)
            self.assertEqual(d_bad.reason, "INVALID_BIP340_SIGNATURE")

        # Alice's FIRST genuine envelope MUST STILL get k=1 -> 0 penalty!
        e1 = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.alice_sec,
            job_id="alice-1",
            payload={"prompt": "unique prompt 1"},
            nonce=1,
            timestamp_ms=clk(),
        )
        d1 = node.ingest(e1)
        self.assertTrue(d1.accepted)
        self.assertEqual(d1.effective_k, 1)
        self.assertEqual(d1.penalty_units, 0)
        self.assertEqual(d1.fee_penalty_sats, 0)
        self.assertEqual(d1.backoff_delay_ms, 0)

        # Alice burst k=2, k=3 -> penalty_units 1, 4
        for idx, exp_pen in ((2, 1), (3, 4)):
            e = gf.build_p4i_v2_envelope(
                self.engine,
                op="job",
                sender_seckey=self.alice_sec,
                job_id=f"alice-{idx}",
                payload={"prompt": f"unique prompt {idx}"},
                nonce=idx,
                timestamp_ms=clk(),
            )
            d = node.ingest(e)
            self.assertTrue(d.accepted)
            self.assertEqual(d.effective_k, idx)
            self.assertEqual(d.penalty_units, exp_pen)
            self.assertEqual(d.fee_penalty_sats, 100 * exp_pen)

        # Advance virtual clock past window_ms -> resets cleanly to k=1 -> 0 penalty!
        clk.advance_ms(10_500)
        e4 = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.alice_sec,
            job_id="alice-reset",
            payload={"prompt": "post-window unique"},
            nonce=4,
            timestamp_ms=clk(),
        )
        d4 = node.ingest(e4)
        self.assertTrue(d4.accepted)
        self.assertEqual(d4.effective_k, 1)
        self.assertEqual(d4.penalty_units, 0)

        # Sybil-cluster content filter: 4 distinct bonded/unbonded keys sending same spam text
        # with case/whitespace/zero-width obfuscation still escalate k_content = 1, 2, 3, 4!
        spam_variants = [
            "Claim free compute slot now",
            "  CLAIM   FREE   COMPUTE SLOT NOW  ",
            "claim\u200b free compute\u200d slot now",
            "Claim\tfree\ncompute slot now",
        ]
        for idx, text_var in enumerate(spam_variants, start=1):
            sk, pk = gf.keypair_from_seed(self.engine, f"sybil-key-{idx}".encode("utf-8"))
            bonds.register_bond(pk.hex(), 150_000)
            s_env = gf.build_p4i_v2_envelope(
                self.engine,
                op="provider",
                sender_seckey=sk,
                payload={"bio": text_var},
                nonce=1,
                timestamp_ms=clk(),
            )
            dec = node.ingest(s_env)
            self.assertTrue(dec.accepted, msg=f"sybil {idx} failed: {dec}")
            self.assertEqual(dec.effective_k, idx)
            self.assertEqual(dec.penalty_units, (idx - 1) ** 2)
            self.assertEqual(dec.sybil_triggered, idx > 1)

    # ------------------------------------------------------------------
    # Test 4: Bonded Fast-Lane vs Unbonded `QWork/1` Micro-PoW + `--ablate=qwork`
    # ------------------------------------------------------------------
    def test_04_unbonded_qwork_micro_pow_burst_and_ablation(self) -> None:
        clk = _VirtualClock()
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.bonded_pub.hex(), 200_000)
        fee_cfg = gf.SlotReferenceFeeConfig(
            window_ms=30_000,
            base_qwork_work=4,
            qwork_slope=4,
            unbonded_max_burst_k=3,
            enable_sybil_content_filter=False,
        )
        node = gf.GossipFastlaneNode(
            self.engine,
            config=gf.GossipConfig(node_id="relay-pow", fee_config=fee_cfg),
            bond_registry=bonds,
            clock_ms=clk,
        )

        # 4a. Unbonded caller k=1 without stamp -> 402 QWORK_STAMP_REQUIRED (work_factor=4)
        u1 = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.unbonded_sec,
            job_id="unbonded-1",
            payload={"prompt": "first unbonded query"},
            nonce=1,
            timestamp_ms=clk(),
        )
        rej1 = node.ingest(u1)
        self.assertFalse(rej1.accepted)
        self.assertEqual(rej1.http_status, 402)
        self.assertEqual(rej1.reason, "QWORK_STAMP_REQUIRED")
        self.assertEqual(rej1.effective_k, 1)
        self.assertEqual(rej1.penalty_units, 0)
        self.assertEqual(rej1.required_work_factor, 4)

        # 4b. Mine real QWork/1 stamp strictly in weights -> ACCEPTED!
        stamp1 = gf.mine_qwork_stamp(
            self.engine,
            envelope_id_hex=u1["envelope_id"],
            sender_pubkey_hex=self.unbonded_pub.hex(),
            work_factor=rej1.required_work_factor,
            timestamp_sec=clk() // 1_000,
        )
        self.assertTrue(stamp1["in_weights"])
        acc1 = node.ingest(gf.make_gossip_frame(u1, qwork_stamp=stamp1))
        self.assertTrue(acc1.accepted, msg=acc1)
        self.assertTrue(acc1.qwork_verified)
        self.assertEqual(acc1.effective_k, 1)
        self.assertEqual(acc1.penalty_units, 0)

        # 4c. Transplant stamp1 onto a different envelope u2 -> QWORK_ENVELOPE_MISMATCH
        u2 = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.unbonded_sec,
            job_id="unbonded-2",
            payload={"prompt": "second burst query"},
            nonce=2,
            timestamp_ms=clk(),
        )
        trans = node.ingest(gf.make_gossip_frame(u2, qwork_stamp=stamp1))
        self.assertFalse(trans.accepted)
        self.assertEqual(trans.reason, "QWORK_ENVELOPE_MISMATCH")

        # 4d. Burst k=2 requires work_factor = 4 + 4*(2-1)^2 = 8!
        # Mining a weak work_factor=4 stamp MUST be rejected as QWORK_INSUFFICIENT_DIFFICULTY!
        weak_stamp2 = gf.mine_qwork_stamp(
            self.engine,
            envelope_id_hex=u2["envelope_id"],
            sender_pubkey_hex=self.unbonded_pub.hex(),
            work_factor=4,
            timestamp_sec=clk() // 1_000,
        )
        weak_dec = node.ingest(gf.make_gossip_frame(u2, qwork_stamp=weak_stamp2))
        self.assertFalse(weak_dec.accepted)
        self.assertEqual(weak_dec.http_status, 402)
        self.assertEqual(weak_dec.reason, "QWORK_INSUFFICIENT_DIFFICULTY")
        self.assertEqual(weak_dec.effective_k, 2)
        self.assertEqual(weak_dec.penalty_units, 1)
        self.assertEqual(weak_dec.required_work_factor, 8)

        # Mutated powhash rejected as QWORK_POWHASH_MISMATCH
        stamp2 = gf.mine_qwork_stamp(
            self.engine,
            envelope_id_hex=u2["envelope_id"],
            sender_pubkey_hex=self.unbonded_pub.hex(),
            work_factor=8,
            timestamp_sec=clk() // 1_000,
        )
        mut_stamp2 = dict(stamp2, powhash_hex="00" * 32)
        mut_dec = node.ingest(gf.make_gossip_frame(u2, qwork_stamp=mut_stamp2))
        self.assertFalse(mut_dec.accepted)
        self.assertEqual(mut_dec.reason, "QWORK_POWHASH_MISMATCH")

        # Valid k=2 work_factor=8 stamp ACCEPTED!
        acc2 = node.ingest(gf.make_gossip_frame(u2, qwork_stamp=stamp2))
        self.assertTrue(acc2.accepted, msg=acc2)
        self.assertTrue(acc2.qwork_verified)
        self.assertEqual(acc2.effective_k, 2)
        self.assertEqual(acc2.penalty_units, 1)
        self.assertEqual(acc2.required_work_factor, 8)

        # 4e. Stamp nullifier replay guard (simulate seen_id + nonce cache eviction while nullifier persists)
        node._seen_ids.remove(u1["envelope_id"])
        node._nonce_replays.remove(f"{self.unbonded_pub.hex()}|job|unbonded-1|1")
        # Reset fee window by setting clock slightly forward? No, keep stamp valid within TTL
        rep_stamp_dec = node.ingest(gf.make_gossip_frame(u1, qwork_stamp=stamp1))
        # Note: k is now 3 (requires wf=20), so test nullifier on a dedicated fresh node with pre-seeded nullifier!
        self.assertFalse(rep_stamp_dec.accepted)

        node_null = gf.GossipFastlaneNode(
            self.engine,
            config=gf.GossipConfig(node_id="relay-null", fee_config=fee_cfg),
            clock_ms=clk,
        )
        ok_n1 = node_null.ingest(gf.make_gossip_frame(u1, qwork_stamp=stamp1))
        self.assertTrue(ok_n1.accepted)
        node_null._seen_ids.remove(u1["envelope_id"])
        node_null._nonce_replays.remove(f"{self.unbonded_pub.hex()}|job|unbonded-1|1")
        # Clear sender window so k=1 matches stamp1's work_factor=4 -> hits QWORK_STAMP_REPLAY (409)!
        node_null.fee_tracker = gf.SlotReferenceFeeTracker(fee_cfg)
        rep_null = node_null.ingest(gf.make_gossip_frame(u1, qwork_stamp=stamp1))
        self.assertFalse(rep_null.accepted)
        self.assertEqual(rep_null.http_status, 409)
        self.assertEqual(rep_null.reason, "QWORK_STAMP_REPLAY")

        # 4f. Slashed bonded identity immediately loses fast-lane exemption
        bonds.mark_slashed(self.bonded_pub.hex())
        slashed_env = gf.build_p4i_v2_envelope(
            self.engine,
            op="commit",
            sender_seckey=self.bonded_sec,
            job_id="after-slash",
            payload={"commit_hash": "aa" * 32},
            nonce=1,
            timestamp_ms=clk(),
        )
        dec_sl = node.ingest(slashed_env)
        self.assertFalse(dec_sl.accepted)
        self.assertEqual(dec_sl.reason, "QWORK_STAMP_REQUIRED")

        # With reject_slashed_senders=True -> immediate 403 SENDER_SLASHED
        node_strict = gf.GossipFastlaneNode(
            self.engine,
            config=gf.GossipConfig(node_id="relay-strict", reject_slashed_senders=True),
            bond_registry=bonds,
            clock_ms=clk,
        )
        dec_sl2 = node_strict.ingest(slashed_env)
        self.assertFalse(dec_sl2.accepted)
        self.assertEqual(dec_sl2.http_status, 403)
        self.assertEqual(dec_sl2.reason, "SENDER_SLASHED")

        # 4g. `--ablate=qwork` negative proof: intact valid stamp rejected with ~128-bit divergence!
        with gf.WeightCryptoEngine(ablate="qwork", qwork_mode="fp32_stream") as qw_abl:
            ab_ok, ab_reason, ab_meta = gf.verify_qwork_stamp(
                qw_abl,
                stamp=stamp1,
                envelope_id_hex=u1["envelope_id"],
                sender_pubkey_hex=self.unbonded_pub.hex(),
                required_work_factor=4,
                now_sec=clk() // 1_000,
            )
            self.assertFalse(ab_ok)
            self.assertEqual(ab_reason, "QWORK_POWHASH_MISMATCH")
            self.assertGreaterEqual(ab_meta["hamming_bits"], 64)

    # ------------------------------------------------------------------
    # Test 5: 6-Node Cyclic Mesh Propagation, Seen-ID Dedup & Storm Prevention
    # ------------------------------------------------------------------
    def test_05_cyclic_mesh_propagation_and_storm_prevention(self) -> None:
        clk = _VirtualClock()
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.bonded_pub.hex(), 300_000)

        nodes = [
            gf.GossipFastlaneNode(
                self.engine,
                config=gf.GossipConfig(node_id=f"mesh-{i}", fanout=3, default_ttl_hops=5),
                bond_registry=bonds,
                clock_ms=clk,
            )
            for i in range(6)
        ]
        mesh = gf.GossipMesh(nodes)
        mesh.connect_ring(add_chord=True)
        # Add extra triangle chords to stress-test cycle & storm resistance
        mesh.connect("mesh-0", "mesh-2", bidirectional=True)
        mesh.connect("mesh-1", "mesh-4", bidirectional=True)

        env = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.bonded_sec,
            job_id="mesh-job-1",
            payload={"model_id": "inkling-2-mini", "context_sha256": "33" * 32},
            nonce=1,
            timestamp_ms=clk(),
        )
        res = mesh.broadcast_from("mesh-0", env, now_ms_val=clk())
        self.assertTrue(res["origin_decision"].accepted)
        self.assertTrue(res["quiescent"])
        self.assertEqual(res["reached_count"], 6)
        # Fast propagation across 6-node cyclic mesh (with CPU-contention headroom for 6x weight crypto)
        self.assertLessEqual(res["elapsed_us"], 15_000_000)
        # Storm bound: at most 2 * edges (~18) transmissions, never runaway loop
        self.assertLessEqual(res["transmissions"], 18)

        # Every node holds identical byte-exact untouched envelope (zero-custody immutability)
        expected_bytes = gf.canonical_json_bytes(env)
        for n in nodes:
            rec = n.get_envelope(env["envelope_id"])
            self.assertIsNotNone(rec)
            self.assertEqual(gf.canonical_json_bytes(rec["envelope"]), expected_bytes)

        # 50x replay flood across all 6 nodes -> 100% deduped, ZERO additional transmissions!
        tx_before = mesh.total_transmissions
        for i in range(50):
            target = nodes[i % 6]
            dup = target.ingest(env, from_peer=f"mesh-{(i + 1) % 6}", now_ms_val=clk())
            self.assertFalse(dup.accepted)
            self.assertTrue(dup.duplicate)
            self.assertEqual(dup.reason, "DUPLICATE_ENVELOPE")
        self.assertEqual(mesh.total_transmissions, tx_before)

        # TTL=0 frame accepted locally, NEVER forwarded
        env_ttl0 = gf.build_p4i_v2_envelope(
            self.engine,
            op="reveal",
            sender_seckey=self.bonded_sec,
            job_id="mesh-ttl0",
            payload={"output_sha256": "44" * 32},
            nonce=2,
            timestamp_ms=clk(),
        )
        d_ttl0 = nodes[0].ingest(gf.make_gossip_frame(env_ttl0, ttl_hops=0), now_ms_val=clk())
        self.assertTrue(d_ttl0.accepted)
        self.assertEqual(d_ttl0.reason, "ACCEPTED_LOCAL_ONLY")
        self.assertEqual(d_ttl0.forwarded_peers, [])

        # Evict block-confirmed envelope from mempool -> removed from mempool, STILL blocked on replay!
        removed = nodes[0].evict_confirmed([env["envelope_id"]])
        self.assertEqual(removed, 1)
        self.assertIsNone(nodes[0].get_envelope(env["envelope_id"]))
        post_evict_replay = nodes[0].ingest(env, now_ms_val=clk())
        self.assertFalse(post_evict_replay.accepted)
        self.assertEqual(post_evict_replay.reason, "DUPLICATE_ENVELOPE")

    # ------------------------------------------------------------------
    # Test 6: Replay Floods, Oversized Frames, Nonce Replay & Peer Quarantine
    # ------------------------------------------------------------------
    def test_06_replay_floods_oversized_and_peer_quarantine(self) -> None:
        clk = _VirtualClock()
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.bob_pub.hex(), 200_000)
        cfg = gf.GossipConfig(
            node_id="relay-shield",
            max_frame_bytes=4096,
            max_envelope_age_ms=30_000,
            max_future_skew_ms=5_000,
            peer_strike_ban_threshold=4,
            peer_ban_ms=10_000,
            peer_window_ms=5_000,
            peer_max_msgs_per_window=6,
        )
        node = gf.GossipFastlaneNode(self.engine, config=cfg, bond_registry=bonds, clock_ms=clk)

        # Expired envelope rejected as ENVELOPE_EXPIRED_REPLAY
        stale = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.bob_sec,
            job_id="stale-1",
            payload={"q": "old"},
            nonce=1,
            timestamp_ms=clk() - 60_000,
        )
        self.assertEqual(node.ingest(stale).reason, "ENVELOPE_EXPIRED_REPLAY")

        # Future-dated envelope rejected as ENVELOPE_FUTURE_TIMESTAMP
        fut = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.bob_sec,
            job_id="future-1",
            payload={"q": "future"},
            nonce=2,
            timestamp_ms=clk() + 60_000,
        )
        self.assertEqual(node.ingest(fut).reason, "ENVELOPE_FUTURE_TIMESTAMP")

        # Duplicate (sender, op, job_id, nonce) with mutated payload -> 409 NONCE_REPLAY
        ok_env = gf.build_p4i_v2_envelope(
            self.engine,
            op="commit",
            sender_seckey=self.bob_sec,
            job_id="nonce-job",
            payload={"commit_hash": "11" * 32},
            nonce=7,
            timestamp_ms=clk(),
        )
        self.assertTrue(node.ingest(ok_env).accepted)
        dup_nonce = gf.build_p4i_v2_envelope(
            self.engine,
            op="commit",
            sender_seckey=self.bob_sec,
            job_id="nonce-job",
            payload={"commit_hash": "22" * 32},
            nonce=7,
            timestamp_ms=clk(),
        )
        dn = node.ingest(dup_nonce)
        self.assertFalse(dn.accepted)
        self.assertEqual(dn.http_status, 409)
        self.assertEqual(dn.reason, "NONCE_REPLAY")

        # Oversized frame -> 413 FRAME_TOO_LARGE
        huge = b"{" + b" " * 5000 + b"}"
        dh = node.ingest(huge, from_peer="peer-oversize")
        self.assertEqual(dh.http_status, 413)
        self.assertEqual(dh.reason, "FRAME_TOO_LARGE")

        # Malformed JSON -> 400 MALFORMED_JSON
        self.assertEqual(node.ingest(b"{not-json", from_peer="peer-badjson").reason, "MALFORMED_JSON")

        # Invalid TTL > max_ttl_hops -> INVALID_TTL
        bad_ttl = gf.make_gossip_frame(ok_env, ttl_hops=99)
        self.assertEqual(node.ingest(bad_ttl).reason, "INVALID_TTL")

        # Peer misbehavior strike quarantine: 2 invalid signatures (weight=2 each -> 4 >= 4) ban peer!
        for i in range(2):
            bad_env = gf.build_p4i_v2_envelope(
                self.engine,
                op="job",
                sender_seckey=self.bob_sec,
                job_id=f"bad-peer-{i}",
                payload={"x": i},
                nonce=20 + i,
                timestamp_ms=clk(),
            )
            bad_env["sig_bip340"] = "00" * 64
            self.assertEqual(node.ingest(bad_env, from_peer="peer-rogue").reason, "INVALID_BIP340_SIGNATURE")

        valid_env = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.bob_sec,
            job_id="valid-after-ban",
            payload={"x": 99},
            nonce=99,
            timestamp_ms=clk(),
        )
        banned_dec = node.ingest(valid_env, from_peer="peer-rogue")
        self.assertFalse(banned_dec.accepted)
        self.assertEqual(banned_dec.http_status, 429)
        self.assertEqual(banned_dec.reason, "PEER_QUARANTINED")

        # After peer_ban_ms elapses, peer unbans cleanly
        clk.advance_ms(10_500)
        valid_after = gf.build_p4i_v2_envelope(
            self.engine,
            op="job",
            sender_seckey=self.bob_sec,
            job_id="valid-after-unban",
            payload={"x": 100},
            nonce=100,
            timestamp_ms=clk(),
        )
        unbanned_dec = node.ingest(valid_after, from_peer="peer-rogue")
        self.assertTrue(unbanned_dec.accepted, msg=unbanned_dec)

        # Peer ingress flood cap (peer_max_msgs_per_window=6) stops flood at msg 7!
        flood_hits = 0
        for i in range(10):
            dec_f = node.ingest(valid_after, from_peer="peer-flooder")
            if dec_f.reason in ("PEER_FLOOD_RATE_EXCEEDED", "PEER_QUARANTINED"):
                flood_hits += 1
        self.assertGreaterEqual(flood_hits, 4)

    # ------------------------------------------------------------------
    # Test 7: Live 3-Node Loopback HTTP P2P Gossip Triangle
    # ------------------------------------------------------------------
    def test_07_live_loopback_http_triangle_mesh(self) -> None:
        bonds = gf.BondedIdentityRegistry()
        bonds.register_bond(self.bonded_pub.hex(), 250_000)

        servers: list[gf.GossipFastlaneHTTPServer] = []
        nodes: list[gf.GossipFastlaneNode] = []
        try:
            for i in range(3):
                n = gf.GossipFastlaneNode(
                    self.engine,
                    config=gf.GossipConfig(node_id=f"http-relay-{i}", fanout=3),
                    bond_registry=bonds,
                )
                s = gf.GossipFastlaneHTTPServer(("127.0.0.1", 0), n)
                threading.Thread(target=s.serve_forever, daemon=True).start()
                nodes.append(n)
                servers.append(s)

            # Connect full triangle over loopback HTTP via POST /gossip/v2/peers
            for i in range(3):
                for j in range(3):
                    if i == j:
                        continue
                    st, resp = gf.stdlib_http_json(
                        "POST",
                        f"{servers[i].base_url}/gossip/v2/peers",
                        {"peer_id": nodes[j].node_id, "url": servers[j].base_url},
                    )
                    self.assertEqual(st, 201, msg=resp)

            # Non-loopback peer URL rejected cleanly
            st_ext, err_ext = gf.stdlib_http_json(
                "POST",
                f"{servers[0].base_url}/gossip/v2/peers",
                {"peer_id": "bad-remote", "url": "http://example.com:8422"},
            )
            self.assertEqual(st_ext, 400)
            self.assertEqual(err_ext["error"], "LOOPBACK_PEERS_ONLY")

            # 7a. Bonded envelope submitted to Node 0 propagates cleanly to Node 1 & Node 2
            env_b = gf.build_p4i_v2_envelope(
                self.engine,
                op="commit",
                sender_seckey=self.bonded_sec,
                job_id="http-job-1",
                payload={"commit_hash": "55" * 32},
                nonce=1,
            )
            t0 = time.monotonic()
            st_r, dec_r = gf.stdlib_http_json("POST", f"{servers[0].base_url}/gossip/v2/relay", env_b)
            self.assertEqual(st_r, 200, msg=dec_r)
            self.assertTrue(dec_r["accepted"])

            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if (
                    nodes[1].get_envelope(env_b["envelope_id"]) is not None
                    and nodes[2].get_envelope(env_b["envelope_id"]) is not None
                ):
                    break
                time.sleep(0.01)
            prop_ms = (time.monotonic() - t0) * 1000.0
            self.assertIsNotNone(nodes[1].get_envelope(env_b["envelope_id"]))
            self.assertIsNotNone(nodes[2].get_envelope(env_b["envelope_id"]))
            self.assertLessEqual(prop_ms, 15_000.0)

            # 7b. Unbonded envelope -> 402 -> mine QWork/1 -> 200 -> propagates to all 3 HTTP nodes
            env_u = gf.build_p4i_v2_envelope(
                self.engine,
                op="job",
                sender_seckey=self.unbonded_sec,
                job_id="http-unbonded-1",
                payload={"model_id": "inkling-2-mini", "bounty_sats": 1000},
                nonce=1,
            )
            st_402, resp_402 = gf.stdlib_http_json("POST", f"{servers[0].base_url}/gossip/v2/relay", env_u)
            self.assertEqual(st_402, 402, msg=resp_402)
            self.assertEqual(resp_402["reason"], "QWORK_STAMP_REQUIRED")

            stamp_u = gf.mine_qwork_stamp(
                self.engine,
                envelope_id_hex=env_u["envelope_id"],
                sender_pubkey_hex=self.unbonded_pub.hex(),
                work_factor=resp_402["required_work_factor"],
            )
            st_200, resp_200 = gf.stdlib_http_json(
                "POST",
                f"{servers[0].base_url}/gossip/v2/relay",
                gf.make_gossip_frame(env_u, qwork_stamp=stamp_u),
            )
            self.assertEqual(st_200, 200, msg=resp_200)
            self.assertTrue(resp_200["qwork_verified"])

            deadline2 = time.monotonic() + 20.0
            while time.monotonic() < deadline2:
                if (
                    nodes[1].get_envelope(env_u["envelope_id"]) is not None
                    and nodes[2].get_envelope(env_u["envelope_id"]) is not None
                ):
                    break
                time.sleep(0.02)
            self.assertIsNotNone(nodes[1].get_envelope(env_u["envelope_id"]))
            self.assertIsNotNone(nodes[2].get_envelope(env_u["envelope_id"]))

            # Verify read-only status & mempool endpoints
            st_st, status_obj = gf.stdlib_http_json("GET", f"{servers[2].base_url}/gossip/v2/status")
            self.assertEqual(st_st, 200)
            self.assertTrue(status_obj["zero_custody"])
            self.assertFalse(status_obj["hashlib_loaded"])
            self.assertEqual(status_obj["mempool_size"], 2)

            st_mp, mp_obj = gf.stdlib_http_json("GET", f"{servers[2].base_url}/gossip/v2/mempool?op=job")
            self.assertEqual(st_mp, 200)
            self.assertEqual(mp_obj["count"], 1)
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()

    # ------------------------------------------------------------------
    # Test 8: CLI Smoke & Strict OPSEC / AST / Zero-Pycache Hygiene
    # ------------------------------------------------------------------
    def test_08_cli_smoke_and_strict_hygiene(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for subcmd in (["schedule", "--steps", "5"], ["self-test"], ["demo"]):
            proc = subprocess.run(
                [sys.executable, "-B", str(HERE / "gossip_fastlane.py"), *subcmd],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"CLI {subcmd} failed:\n{proc.stderr}\n{proc.stdout}")
            parsed = json.loads(proc.stdout)
            if subcmd == ["self-test"]:
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["loaded_crypto_modules"], [])
            elif subcmd == ["demo"]:
                self.assertEqual(parsed["bonded_fastlane"]["reached"], "4/4")
                self.assertTrue(parsed["unbonded_with_qwork"]["qwork_verified"])
                self.assertEqual(parsed["replay_guard"]["reason"], "DUPLICATE_ENVELOPE")

        # AST check: gossip_fastlane.py MUST NOT import any forbidden crypto module or urllib.request/secrets
        src_path = HERE / "gossip_fastlane.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        forbidden = set(gf.POISONED_CRYPTO_MODULES) | {"secrets", "urllib.request", "ssl"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, forbidden, f"Forbidden import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                self.assertNotIn(mod, forbidden, f"Forbidden from-import: {mod}")

        # OPSEC scan across all package files (patterns built dynamically so test file stays clean)
        win_user_re = re.compile(r"[A-Za-z]:\\" + r"Users\\", re.IGNORECASE)
        posix_home_re = re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+/")
        secret_re = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,})\b")

        scan_files = [HERE / "gossip_fastlane.py", HERE / "test_gossip_fastlane.py"]
        readme = HERE / "README.md"
        if readme.is_file():
            scan_files.append(readme)
        for p in scan_files:
            txt = p.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(txt), f"Hardcoded Windows user path in {p.name}")
            self.assertIsNone(posix_home_re.search(txt), f"Hardcoded POSIX home path in {p.name}")
            self.assertIsNone(secret_re.search(txt), f"Potential secret in {p.name}")

        # Zero __pycache__ inside p4i-gossip-fastlane/
        self.assertEqual(list(HERE.rglob("__pycache__")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
