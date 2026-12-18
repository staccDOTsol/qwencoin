#!/usr/bin/env python3
"""Comprehensive Zero-`hashlib` Test Suite for `p4i-birth-fleet` Attested Fleet Provisioner.

Poisons ALL 9 stdlib crypto modules (`hashlib`, `_hashlib`, `_sha256`, `_sha512`,
`_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac`) BEFORE importing `birth_fleet_provisioner`,
and verifies:
  1. 9-module crypto poison in-process AND in a fresh poisoned subprocess (`--self-check` & `--ablate=round`).
  2. Canonical FIPS 180-4 SHA-256 KATs (<=120B single-shot & >120B multi-block),
     BIP-340 Schnorr Official Vector 0, and canonical circuits shard attestation (`140d1f59...a4da`, 252 tensors).
  3. Per-slot `birth-image` PCR-0..3 measurement chains (`64B <= 120B` strictly in `sha256.*` weights)
     binding `(image_digest, constitution_sha256, model_weights_sha256, chat_template_sha256, slot_pubkey)`
     with 1-bit tamper rejection across every bound parameter.
  4. `birth-tree` Merkle tree & inclusion proofs (`merkle.mjs` compatible) across even (4) and odd (3, 5)
     fleet sizes + BIP-340 signed root + tamper & non-member rejection.
  5. Honest hardware TDX attestation invariant:
     - Absent quote -> `identity_binding_unverified: true` everywhere (rejects forged `tdx_verified` overclaims!).
     - Present quote -> verifies `quote_sha256`, `report_data_sha256`, and `rtmr_pcr_aggregate` strictly in
       weights while keeping `dcap_collateral_verified: false` (honest boundary!).
  6. Ready `Pay4VerifiableWork` worker descriptors + `p4i/v2` provider envelopes + weight-verified
     Bech32m Taproot (`bc1p...`) bonds + exact-integer accounting (zero floats) + zero secret leaks.
  7. `--ablate=round` break proof: breaks PCR-0..3, `birth-tree` Merkle folding, BIP-340 verification,
     and full fleet bundle verification (both in-process and CLI).
  8. Strict OPSEC hygiene: zero `hashlib` imports, zero hardcoded local user paths, zero secrets,
     and zero `__pycache__` directories.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

POISON_MODULES = (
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
for _m in POISON_MODULES:
    sys.modules[_m] = None  # type: ignore[assignment]

import ast
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import birth_fleet_provisioner as bfp  # noqa: E402


# Independent FIPS 180-4 & BIP-340 canonical test vectors (ZERO hashlib!)
SHA256_ABC_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA256_ZERO64_HEX = "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
# Standard NIST 112-byte multi-block vector (fits in single-shot 120B envelope -> 2 compression blocks)
NIST_112B_MSG = (
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
    b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
)
NIST_112B_SHA256 = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"

# Official BIP-340 Test Vector 0 (seckey = 3, aux = 0^32, msg = 0^32)
BIP340_V0_SECKEY = bytes.fromhex(
    "0000000000000000000000000000000000000000000000000000000000000003"
)
BIP340_V0_PUBKEY = bytes.fromhex(
    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
)
BIP340_V0_AUX = bytes(32)
BIP340_V0_MSG = bytes(32)
BIP340_V0_SIG = bytes.fromhex(
    "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
    "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
)


def _flip_last_hex_nibble(hex64: str) -> str:
    last = int(hex64[-1], 16) ^ 0x1
    return hex64[:-1] + f"{last:x}"


class TestBirthFleetProvisioner(unittest.TestCase):
    engine_ok: bfp.WeightSha256Engine
    engine_ablate: bfp.WeightSha256Engine
    fleet4_bundle: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine_ok = bfp.WeightSha256Engine(ablate="")
        cls.engine_ablate = bfp.WeightSha256Engine(ablate="round")
        cfg = bfp.FleetProvisionConfig(
            slots=4,
            model_id=bfp.DEFAULT_MODEL_ID,
            fleet_seed="test-inkling-iq4-fleet-v1",
        )
        cls.fleet4_bundle = bfp.provision_attested_fleet(
            cfg, cls.engine_ok, provisioned_at=1_795_500_000
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine_ok.close()
        cls.engine_ablate.close()

    # 1. Strict 9-module crypto poison (in-process + fresh subprocess)
    def test_01_nine_module_crypto_poison_inproc_and_subprocess(self) -> None:
        poison_st = bfp.crypto_poison_status()
        self.assertTrue(poison_st["zero_stdlib_crypto_loaded"])
        self.assertTrue(poison_st["all_9_poisoned"])
        self.assertEqual(poison_st["loaded_crypto_modules"], [])

        sub_script = (
            "import sys, json; sys.dont_write_bytecode = True; "
            "POISON = ('hashlib','_hashlib','_sha256','_sha512','_sha3','_blake2','_md5','_sha1','hmac'); "
            "exec('for m in POISON: sys.modules[m] = None'); "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import birth_fleet_provisioner as bfp; "
            "rc = bfp.main(['--self-check', '--slots', '2', '--ablate', 'round']); "
            "assert all(sys.modules[m] is None for m in POISON); "
            "raise SystemExit(rc)"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", sub_script],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertTrue(out["in_weights"])
        self.assertTrue(out["intact_fleet_verified"])
        self.assertFalse(out["ablated_fleet_verified"])
        self.assertTrue(out["ablation_breaks_pcr_merkle_and_schnorr"])
        self.assertTrue(out["crypto_poison"]["all_9_poisoned"])
        self.assertTrue(out["crypto_poison"]["zero_stdlib_crypto_loaded"])

    # 2. Canonical FIPS 180-4 SHA-256 KATs, BIP-340 Vector 0, & Shard Attestation
    def test_02_weight_sha256_kats_bip340_and_shard_attestation(self) -> None:
        att = self.engine_ok.shard_attestation()
        self.assertTrue(att["canonical_verified"])
        self.assertEqual(att["shard_sha256"], bfp.CANONICAL_SHARD_SHA256)
        self.assertEqual(att["tensor_count"], 252)
        self.assertEqual(att["shard_bytes"], 529_619_912)
        self.assertTrue(att["kat_sha256_abc_ok"])

        self.assertEqual(self.engine_ok.sha256_hex(b"abc"), SHA256_ABC_HEX)
        self.assertEqual(self.engine_ok.sha256_hex(bytes(64)), SHA256_ZERO64_HEX)
        self.assertEqual(self.engine_ok.sha256_hex(NIST_112B_MSG), NIST_112B_SHA256)

        # >120B multi-block strictly through sha256.* weight stages (still zero hashlib!)
        msg_192 = b"qwencoin-birth-fleet-multiblock!" * 6
        self.assertEqual(len(msg_192), 192)
        h_ok = self.engine_ok.sha256_hex(msg_192)
        h_ab = self.engine_ablate.sha256_hex(msg_192)
        self.assertEqual(len(h_ok), 64)
        self.assertNotEqual(h_ok, h_ab)

        # Official BIP-340 Test Vector 0 strictly in weights
        pub_x, _ = bfp.compute_xonly_pubkey(BIP340_V0_SECKEY)
        self.assertEqual(pub_x, BIP340_V0_PUBKEY)
        sig = bfp.sign_schnorr_weights(
            self.engine_ok, BIP340_V0_SECKEY, BIP340_V0_MSG, aux=BIP340_V0_AUX
        )
        self.assertEqual(sig, BIP340_V0_SIG)
        self.assertTrue(
            bfp.verify_schnorr_weights(self.engine_ok, BIP340_V0_PUBKEY, BIP340_V0_SIG, BIP340_V0_MSG)
        )
        self.assertFalse(
            bfp.verify_schnorr_weights(self.engine_ablate, BIP340_V0_PUBKEY, BIP340_V0_SIG, BIP340_V0_MSG)
        )

    # 3. Per-slot PCR-0..3 measurement chains (64B <= 120B) & 5-parameter tamper sensitivity
    def test_03_pcr0_to_pcr3_chains_and_five_binding_tamper_detection(self) -> None:
        # Base 64-zero PCR extend KAT
        z_ext = bfp.pcr_extend_weights(self.engine_ok, bfp.ZERO_PCR_HEX, bfp.ZERO_PCR_HEX)
        self.assertEqual(z_ext["pcr_after"], SHA256_ZERO64_HEX)
        self.assertEqual(z_ext["input_bytes"], 64)
        self.assertTrue(z_ext["single_shot_in_weights"])

        slots = self.fleet4_bundle["slots"]
        self.assertEqual(len(slots), 4)

        # Homogeneous same-model fleet invariant: PCR-0, PCR-1, PCR-2 identical; PCR-3 unique per slot!
        pcr0_vals = {s["pcr_bank"]["registers"]["pcr0"] for s in slots}
        pcr1_vals = {s["pcr_bank"]["registers"]["pcr1"] for s in slots}
        pcr2_vals = {s["pcr_bank"]["registers"]["pcr2"] for s in slots}
        pcr3_vals = {s["pcr_bank"]["registers"]["pcr3"] for s in slots}
        agg_vals = {s["pcr_bank"]["pcr_aggregate_digest"] for s in slots}
        self.assertEqual(len(pcr0_vals), 1)
        self.assertEqual(len(pcr1_vals), 1)
        self.assertEqual(len(pcr2_vals), 1)
        self.assertEqual(len(pcr3_vals), 4)
        self.assertEqual(len(agg_vals), 4)

        # Verify every single PCR step is strictly 64B <= 120B single-shot
        s0_bank = slots[0]["pcr_bank"]
        self.assertTrue(s0_bank["all_extensions_64b_single_shot"])
        for reg_name in ("pcr0", "pcr1", "pcr2", "pcr3"):
            chain = s0_bank["chains"][reg_name]
            self.assertTrue(chain["all_steps_64b_single_shot"])
            self.assertGreaterEqual(chain["depth"], 1)
            for st in chain["steps"]:
                self.assertEqual(st["input_bytes"], 64)
                self.assertTrue(st["single_shot_in_weights"])

        # Re-verify intact bank passes
        ok_rep = bfp.verify_slot_pcr_bank(self.engine_ok, s0_bank)
        self.assertTrue(ok_rep["valid"])

        # 1-bit tamper test on EACH of the 5 core bindings!
        binding_to_register = (
            ("image_digest", "pcr0"),
            ("constitution_sha256", "pcr1"),
            ("model_weights_sha256", "pcr2"),
            ("chat_template_sha256", "pcr2"),
            ("slot_pubkey", "pcr3"),
        )
        for field_name, expected_reg in binding_to_register:
            tampered = copy.deepcopy(s0_bank)
            old_val = tampered["bindings"][field_name]
            if field_name == "image_digest":
                raw_hex = old_val.removeprefix("sha256:")
                tampered["bindings"][field_name] = "sha256:" + _flip_last_hex_nibble(raw_hex)
            else:
                tampered["bindings"][field_name] = _flip_last_hex_nibble(old_val)
            rep = bfp.verify_slot_pcr_bank(self.engine_ok, tampered)
            self.assertFalse(rep["valid"], f"Tampering {field_name} MUST fail PCR bank verification")
            self.assertIn(f"{expected_reg}_mismatch", rep["errors"])
            self.assertIn("pcr_aggregate_digest_mismatch", rep["errors"])

    # 4. Canonical `birth-tree` Merkle proofs (even + odd leaf counts) & tamper rejection
    def test_04_birth_tree_merkle_proofs_even_and_odd_sizes(self) -> None:
        # Full 4-slot provisioned fleet Merkle check
        bt4 = self.fleet4_bundle["birth_tree"]
        self.assertEqual(bt4["leaf_count"], 4)
        self.assertEqual(bt4["tree_depth"], 2)
        self.assertEqual(bt4["merkle_compat"], "birth-image-runtime/merkle.mjs")
        bids4 = [lf["birth_id"] for lf in bt4["leaves"]]
        self.assertEqual(bids4, sorted(bids4))
        for slot in self.fleet4_bundle["slots"]:
            incl = slot["birth_tree_inclusion"]
            leaf_info = bfp.birth_leaf_hash_weights(
                self.engine_ok, slot["birth_id"], slot["slot_pubkey"]
            )
            self.assertEqual(leaf_info["input_bytes"], 101)
            self.assertTrue(leaf_info["single_shot_in_weights"])
            self.assertEqual(leaf_info["leaf_hex"], incl["leaf_hex"])
            proof_res = bfp.verify_birth_merkle_proof_weights(
                self.engine_ok,
                proof=incl["proof"],
                root_hex=bt4["root_hex"],
                birth_id=slot["birth_id"],
                wallet=slot["slot_pubkey"],
            )
            self.assertTrue(proof_res["valid"])

        # Odd and edge leaf counts (1, 3, 5) directly via build_birth_tree_weights (merkle.mjs odd promotion)
        for n_leaves in (1, 3, 5):
            entries = []
            for i in range(n_leaves):
                bid_raw = self.engine_ok.sha256_bytes(f"odd-merkle|{n_leaves}|{i}".encode("utf-8"))
                wal = self.engine_ok.sha256_bytes(f"odd-wallet|{n_leaves}|{i}".encode("utf-8")).hex()
                entries.append(
                    {
                        "birth_id": bfp.format_uuid_from_bytes16(bid_raw[:16]),
                        "wallet": wal,
                        "slot_index": i,
                        "worker_id": f"slot-{i}",
                    }
                )
            bt = bfp.build_birth_tree_weights(self.engine_ok, entries)
            self.assertEqual(bt["leaf_count"], n_leaves)
            bids = [lf["birth_id"] for lf in bt["leaves"]]
            self.assertEqual(bids, sorted(bids))
            for lf in bt["leaves"]:
                proof = bt["proofs"][lf["wallet"]]
                res = bfp.verify_birth_merkle_proof_weights(
                    self.engine_ok,
                    proof=proof,
                    root_hex=bt["root_hex"],
                    birth_id=lf["birth_id"],
                    wallet=lf["wallet"],
                )
                self.assertTrue(res["valid"])

        # Tamper checks on 4-slot fleet: swapped wallet/birth_id and 1-bit sibling flip MUST fail
        s0 = self.fleet4_bundle["slots"][0]
        s1 = self.fleet4_bundle["slots"][1]
        wrong_wallet = bfp.verify_birth_merkle_proof_weights(
            self.engine_ok,
            proof=s0["birth_tree_inclusion"]["proof"],
            root_hex=bt4["root_hex"],
            birth_id=s0["birth_id"],
            wallet=s1["slot_pubkey"],
        )
        self.assertFalse(wrong_wallet["valid"])

        bad_proof = copy.deepcopy(s0["birth_tree_inclusion"]["proof"])
        bad_proof[0]["hash"] = _flip_last_hex_nibble(bad_proof[0]["hash"])
        bad_sib = bfp.verify_birth_merkle_proof_weights(
            self.engine_ok,
            proof=bad_proof,
            root_hex=bt4["root_hex"],
            birth_id=s0["birth_id"],
            wallet=s0["slot_pubkey"],
        )
        self.assertFalse(bad_sib["valid"])

    # 5. Honest hardware TDX attestation gate (`identity_binding_unverified` invariant)
    def test_05_honest_tdx_attestation_and_identity_binding_unverified_gate(self) -> None:
        # Default fleet without hardware TDX quotes MUST mark every slot unverified!
        summary = self.fleet4_bundle["fleet_summary"]
        self.assertEqual(summary["hardware_tdx_quotes_present"], 0)
        self.assertEqual(summary["slots_identity_binding_unverified"], 4)
        self.assertTrue(summary["fleet_identity_binding_unverified"])
        for slot in self.fleet4_bundle["slots"]:
            self.assertFalse(slot["tdx_attestation"]["hardware_tdx_quote_present"])
            self.assertTrue(slot["tdx_attestation"]["identity_binding_unverified"])
            self.assertEqual(slot["tdx_attestation"]["attestation_status"], "identity_binding_unverified")
            self.assertFalse(slot["tdx_attestation"]["tdx_verified"])
            self.assertFalse(slot["tdx_attestation"]["dcap_collateral_verified"])
            self.assertTrue(slot["worker_descriptor"]["birth_attestation"]["identity_binding_unverified"])
            self.assertTrue(slot["p4i_v2_provider_envelope"]["identity_binding_unverified"])

        # Attempting to forge `claimed_tdx_verified=True` without a quote MUST be rejected!
        s0_bank = self.fleet4_bundle["slots"][0]["pcr_bank"]
        forged_no_quote = bfp.evaluate_tdx_attestation_weights(
            self.engine_ok,
            expected_report_data_sha256=s0_bank["tdx_report_data_sha256"],
            expected_pcr_aggregate_digest=s0_bank["pcr_aggregate_digest"],
            tdx_quote={"claimed_tdx_verified": True, "attestation_status": "tdx_verified"},
        )
        self.assertFalse(forged_no_quote["hardware_tdx_quote_present"])
        self.assertTrue(forged_no_quote["identity_binding_unverified"])
        self.assertEqual(forged_no_quote["attestation_status"], "identity_binding_unverified")
        self.assertTrue(forged_no_quote["overclaim_rejected"])

        # Tampering bundle to hide `identity_binding_unverified` without a quote MUST fail verify!
        tampered_bundle = copy.deepcopy(self.fleet4_bundle)
        tampered_bundle["slots"][0]["tdx_attestation"]["identity_binding_unverified"] = False
        tampered_bundle["slots"][0]["tdx_attestation"]["attestation_status"] = "tdx_verified"
        v_bad = bfp.verify_attested_fleet(tampered_bundle, self.engine_ok)
        self.assertFalse(v_bad["valid"])
        self.assertTrue(
            any("honest_tdx_invariant_violated_missing_quote" in e for e in v_bad["errors"])
        )

        # Valid in-weights quote envelope: verifies report_data & quote_sha256, keeps dcap_collateral_verified=False
        raw_quote = "tdx-dstack-quote-v4-sample-payload-slot-0"
        quote_sha = self.engine_ok.sha256_hex(raw_quote.encode("utf-8"))
        valid_q = bfp.evaluate_tdx_attestation_weights(
            self.engine_ok,
            expected_report_data_sha256=s0_bank["tdx_report_data_sha256"],
            expected_pcr_aggregate_digest=s0_bank["pcr_aggregate_digest"],
            tdx_quote={
                "quote": raw_quote,
                "quote_sha256": quote_sha,
                "report_data_sha256": s0_bank["tdx_report_data_sha256"],
                "rtmr_pcr_aggregate": s0_bank["pcr_aggregate_digest"],
            },
        )
        self.assertTrue(valid_q["hardware_tdx_quote_present"])
        self.assertFalse(valid_q["identity_binding_unverified"])
        self.assertEqual(valid_q["attestation_status"], "tdx_quote_binding_verified_in_weights")
        self.assertTrue(valid_q["report_data_match"])
        self.assertTrue(valid_q["quote_sha256_match"])
        self.assertTrue(valid_q["rtmr_pcr_aggregate_match"])
        self.assertFalse(valid_q["dcap_collateral_verified"])
        self.assertFalse(valid_q["tdx_verified"])

        # Mismatched report_data_sha256 in TDX quote MUST fail!
        bad_q = bfp.evaluate_tdx_attestation_weights(
            self.engine_ok,
            expected_report_data_sha256=s0_bank["tdx_report_data_sha256"],
            expected_pcr_aggregate_digest=s0_bank["pcr_aggregate_digest"],
            tdx_quote={
                "quote": raw_quote,
                "quote_sha256": quote_sha,
                "report_data_sha256": _flip_last_hex_nibble(s0_bank["tdx_report_data_sha256"]),
            },
        )
        self.assertTrue(bad_q["hardware_tdx_quote_present"])
        self.assertTrue(bad_q["identity_binding_unverified"])
        self.assertEqual(bad_q["attestation_status"], "tdx_quote_binding_mismatch")
        self.assertIn("report_data_sha256_mismatch", bad_q["errors"])

        # Mixed-TDX fleet provisioning: slot 0 has valid quote, slot 1 has no quote -> fleet stays honestly flagged!
        mixed_cfg = bfp.FleetProvisionConfig(slots=2, fleet_seed="test-inkling-iq4-fleet-v1")
        mixed_bundle = bfp.provision_attested_fleet(
            mixed_cfg,
            self.engine_ok,
            slot_tdx_quotes={
                0: {
                    "quote": raw_quote,
                    "quote_sha256": quote_sha,
                    "report_data_sha256": s0_bank["tdx_report_data_sha256"],
                    "rtmr_pcr_aggregate": s0_bank["pcr_aggregate_digest"],
                }
            },
            provisioned_at=1_795_500_000,
        )
        self.assertEqual(mixed_bundle["fleet_summary"]["hardware_tdx_quotes_present"], 1)
        self.assertEqual(mixed_bundle["fleet_summary"]["slots_identity_binding_unverified"], 1)
        self.assertTrue(mixed_bundle["fleet_summary"]["fleet_identity_binding_unverified"])
        self.assertFalse(mixed_bundle["slots"][0]["tdx_attestation"]["identity_binding_unverified"])
        self.assertTrue(mixed_bundle["slots"][1]["tdx_attestation"]["identity_binding_unverified"])
        mixed_ver = bfp.verify_attested_fleet(mixed_bundle, self.engine_ok)
        self.assertTrue(mixed_ver["valid"], mixed_ver["errors"])

    # 6. Ready Pay4VerifiableWork descriptors, Bech32m in weights, BIP-340, & exact-int accounting
    def test_06_pay4vwork_descriptors_exact_int_and_zero_secret_leaks(self) -> None:
        rep = bfp.verify_attested_fleet(self.fleet4_bundle, self.engine_ok)
        self.assertTrue(rep["valid"], f"Expected valid fleet, got errors={rep['errors']}")
        self.assertEqual(rep["slots_verified"], 4)
        self.assertEqual(rep["distinct_pubkeys"], 4)
        self.assertTrue(rep["uniform_pcr2_model_binding"])
        self.assertEqual(rep["total_fleet_bond_sats"], 4 * bfp.MIN_WORKER_BOND_SATS)
        self.assertTrue(self.fleet4_bundle["fleet_summary"]["same_model_consensus_ready"])

        descs = self.fleet4_bundle["pay4vwork_worker_descriptors"]
        self.assertEqual(len(descs), 4)
        seen_addrs: set[str] = set()
        for idx, d in enumerate(descs):
            self.assertEqual(d["model_id"], bfp.DEFAULT_MODEL_ID)
            self.assertEqual(d["dialect"], "inkling")
            self.assertEqual(d["endpoint_url"], f"http://127.0.0.1:{8081 + idx}")
            self.assertTrue(d["bond_address"].startswith("bc1p"))
            self.assertNotIn(d["bond_address"], seen_addrs)
            seen_addrs.add(d["bond_address"])

            bech = self.engine_ok.verify_bech32_weights(d["bond_address"])
            self.assertTrue(bech["valid"])
            self.assertEqual(bech["spec"], "bech32m")
            self.assertEqual(bech["witness_version"], 1)
            self.assertEqual(bech["program_hex"], d["pubkey_hex"])

            # Verify exact-integer satoshi fields (not bool, not float)
            self.assertIs(type(d["bond_sats"]), int)
            self.assertIs(type(d["quote_sats"]), int)

            # Verify circuits_attestation matches Pay4VerifiableWork register_worker contract
            ca = d["circuits_attestation"]
            self.assertEqual(ca["shard_sha256"], bfp.CANONICAL_SHARD_SHA256)
            self.assertEqual(ca["tensor_count"], 252)
            att_msg = (
                f"pay4vwork/v1/register|{d['pubkey_hex']}|{d['bond_address']}|{bfp.CANONICAL_SHARD_SHA256}"
            ).encode("utf-8")
            self.assertTrue(
                bfp.verify_schnorr_weights(
                    self.engine_ok,
                    bytes.fromhex(d["pubkey_hex"]),
                    bytes.fromhex(ca["signature_hex"]),
                    att_msg,
                )
            )

        # Ensure ZERO secret key material leaked anywhere in serialized bundle
        serialized = json.dumps(self.fleet4_bundle)
        self.assertNotIn("seckey", serialized.lower())
        self.assertNotIn("private_key", serialized.lower())

        # Exact-int rejection of float bond_sats & drift detection
        with self.assertRaises(ValueError):
            bfp.FleetProvisionConfig(slots=2, bond_sats=100_000.5).validate()  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            bfp.FleetProvisionConfig(slots=2, bond_sats=50_000).validate()

        drift_bundle = copy.deepcopy(self.fleet4_bundle)
        drift_bundle["fleet_summary"]["total_fleet_bond_sats"] += 1
        drift_rep = bfp.verify_attested_fleet(drift_bundle, self.engine_ok)
        self.assertFalse(drift_rep["valid"])
        self.assertTrue(any("total_fleet_bond_sats_drift" in e for e in drift_rep["errors"]))

    # 7. `--ablate=round` Break Proof (in-process + CLI `--verify` intact vs ablated roundtrip)
    def test_07_ablate_round_break_proof_and_cli_verify(self) -> None:
        proof = bfp.run_ablation_break_proof(ablate="round", slots=2, fleet_seed="ablate-unit-seed")
        self.assertTrue(proof["intact_fleet_verified"])
        self.assertFalse(proof["ablated_fleet_verified"])
        self.assertNotEqual(proof["pcr0_intact"], proof["pcr0_ablated"])
        self.assertNotEqual(proof["pcr_aggregate_intact"], proof["pcr_aggregate_ablated"])
        self.assertTrue(proof["merkle_valid_intact"])
        self.assertFalse(proof["merkle_valid_ablated"])
        self.assertNotEqual(proof["merkle_root_intact"], proof["merkle_root_ablated"])
        self.assertFalse(proof["schnorr_valid_ablated"])
        self.assertTrue(proof["ablation_breaks_pcr_merkle_and_schnorr"])
        self.assertGreater(proof["intact_pcr_extend_calls"], 0)

        # CLI `--verify` on serialized 4-slot bundle: intact PASS (rc=0) vs --ablate=round FAIL (rc=1)
        tmp_bundle = HERE / ".tmp_verify_bundle.json"
        try:
            tmp_bundle.write_text(json.dumps(self.fleet4_bundle), encoding="utf-8")
            proc_ok = subprocess.run(
                [sys.executable, "-B", str(HERE / "birth_fleet_provisioner.py"), "--verify", str(tmp_bundle)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            rep_ok = json.loads(proc_ok.stdout)
            self.assertTrue(rep_ok["valid"])
            self.assertEqual(rep_ok["slots_verified"], 4)

            proc_ab = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HERE / "birth_fleet_provisioner.py"),
                    "--verify",
                    str(tmp_bundle),
                    "--ablate=round",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ab.returncode, 1)
            rep_ab = json.loads(proc_ab.stdout)
            self.assertFalse(rep_ab["valid"])
            self.assertEqual(rep_ab["ablate"], "round")
        finally:
            if tmp_bundle.exists():
                tmp_bundle.unlink()

    # 8. Strict OPSEC, AST zero-hashlib source, zero local paths, zero __pycache__
    def test_08_strict_opsec_zero_hashlib_and_zero_pycache(self) -> None:
        win_path_re = re.compile(r"[A-Za-z]:\\" + "Us" + "ers" + r"\\")
        win_fwd_re = re.compile(r"[A-Za-z]:/" + "Us" + "ers/")
        unix_home_re = re.compile(
            r"(?<![A-Za-z0-9_.-])/(?:" + "Us" + "ers|" + "ho" + "me)/[A-Za-z0-9._-]+/"
        )
        secret_re = re.compile(
            r"\b(?:" + "hf" + r"_[A-Za-z0-9]{20,}|" + "ghp" + r"_[A-Za-z0-9]{20,}|"
            + "AK" + r"IA[0-9A-Z]{16})\b"
        )
        forbidden_crypto = set(POISON_MODULES)

        # AST audit: birth_fleet_provisioner.py must have ZERO forbidden crypto imports
        prov_src = (HERE / "birth_fleet_provisioner.py").read_text(encoding="utf-8")
        tree = ast.parse(prov_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_crypto)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_crypto)

        # Check all source & docs in this folder
        for path in sorted(HERE.iterdir()):
            if path.is_dir():
                self.assertNotEqual(path.name, "__pycache__", f"Forbidden __pycache__ in {HERE}")
                continue
            if path.suffix.lower() not in (".py", ".md", ".json"):
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(win_path_re.search(text), f"Hardcoded Windows user path in {path.name}")
            self.assertIsNone(win_fwd_re.search(text), f"Hardcoded forward-slash user path in {path.name}")
            self.assertIsNone(unix_home_re.search(text), f"Hardcoded unix home path in {path.name}")
            self.assertIsNone(secret_re.search(text), f"Possible secret leaked in {path.name}")


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestBirthFleetProvisioner)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
