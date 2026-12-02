#!/usr/bin/env python3
"""Comprehensive stdlib test suite for `p4i-model-registry`."""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import model_registry as mr  # noqa: E402


class TestCanonicalRegistryIntegrity(unittest.TestCase):
    """Verify the 15-model, 6-lab canonical registry data & integrity hashes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.json_path = HERE / "P4I-MODEL-REGISTRY.json"
        cls.registry = mr.ModelRegistry.from_json_file(cls.json_path)

    def test_json_matches_deterministic_builder_exactly(self) -> None:
        on_disk = json.loads(self.json_path.read_text(encoding="utf-8"))
        rebuilt = mr.build_canonical_registry_dict()
        self.assertEqual(on_disk, rebuilt)

    def test_registry_self_validation_clean(self) -> None:
        self.assertEqual(self.registry.validate(), [])

    def test_exact_15_models_across_6_labs(self) -> None:
        self.assertEqual(len(self.registry.entries), 15)
        counts: dict[str, int] = {}
        for entry in self.registry.entries:
            counts[entry.lab] = counts.get(entry.lab, 0) + 1
            self.assertTrue(entry.repo_id.startswith("staccs/"))
        self.assertEqual(counts, mr.EXPECTED_LAB_COUNTS)
        self.assertEqual(len(counts), 6)
        self.assertEqual(len(self.registry.list_by_lab("Amazon Ergo")), 4)
        self.assertEqual(len(self.registry.list_by_lab("Inkling")), 2)
        self.assertEqual(len(self.registry.list_by_lab("Qwen")), 6)
        self.assertEqual(len(self.registry.list_by_lab("DeepSeek")), 1)
        self.assertEqual(len(self.registry.list_by_lab("GLM")), 1)
        self.assertEqual(len(self.registry.list_by_lab("OpenAI")), 1)

    def test_all_15_models_pinned_to_unified_circuits_shard_and_universe60(self) -> None:
        data = self.registry.to_dict()
        shard = data["circuits_shard"]
        self.assertEqual(shard["sha256"], mr.CANONICAL_CIRCUITS_SHARD_SHA256)
        self.assertEqual(shard["sha256_short"], "140d1f59...a4da")
        self.assertEqual(shard["bytes"], 529_619_912)
        self.assertEqual(shard["tensor_count"], 252)
        self.assertEqual(
            shard["sha256_tensor_count"] + shard["qwork_tensor_count"] + shard["aichat_fyi_tensor_count"],
            252,
        )
        self.assertEqual(shard["universe_tools_total"], 60)
        self.assertEqual(shard["aichat_fyi_tools"] + shard["birth_image_tools"], 60)
        self.assertEqual(shard["universe_atomic_actions_total"], 261)
        self.assertEqual(
            shard["aichat_fyi_atomic_actions"] + shard["birth_image_atomic_actions"],
            261,
        )

        for entry in self.registry.entries:
            fp = entry.raw["fingerprints"]
            self.assertEqual(fp["circuits_shard_sha256"], mr.CANONICAL_CIRCUITS_SHARD_SHA256)
            self.assertEqual(fp["circuits_tensor_count"], 252)
            self.assertEqual(fp["universe_tools"], 60)
            self.assertEqual(fp["universe_atomic_actions"], 261)
            self.assertEqual(fp["chat_template_minja_u_escapes"], 0)
            self.assertTrue(mr.is_valid_sha256_hex(entry.model_weights_sha256))
            self.assertTrue(mr.is_valid_sha256_hex(entry.chat_template_sha256))
            self.assertTrue(mr.is_valid_sha256_hex(entry.entry_fingerprint_sha256))

    def test_qwen36_35b_a3b_pins_reasoning_budget_512(self) -> None:
        entry = self.registry.get("staccs/Qwen3.6-35B-A3B-Qwencoin")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.decoding_spec["reasoning_budget"], 512)
        self.assertEqual(entry.decoding_spec["temperature"], 0)
        self.assertEqual(entry.decoding_spec["top_k"], 1)
        self.assertEqual(entry.decoding_spec["reasoning_format"], "deepseek")
        self.assertAlmostEqual(entry.hardware_footprint["uat_vram_gib"], 64.282, places=3)
        self.assertEqual(entry.hardware_footprint["uat_rank"], 5)

    def test_verified_radeon_8060s_uat_leaderboard_footprints(self) -> None:
        live_e2e = self.registry.list_local_uat_models(live_e2e_only=True)
        self.assertEqual(len(live_e2e), 6)
        expected_vram_and_rank = {
            "qwen3-4b-instruct-2507-qwencoin": (1, 9.834, 19.42, 8),
            "inkling-iq4": (2, 17.992, 13.9, 4),
            "qwen35-9b-qwencoin": (3, 15.717, 10.79, 5),
            "inkling-q8": (4, 27.484, 9.66, 3),
            "qwen36-35b-a3b": (5, 64.282, 10.48, 1),
            "qwen3-coder-30b-a3b": (6, 58.67, 8.26, 1),
        }
        for entry in live_e2e:
            rank, vram, tok_s, slots = expected_vram_and_rank[entry.model_id]
            hw = entry.hardware_footprint
            self.assertEqual(hw["uat_rank"], rank)
            self.assertAlmostEqual(hw["uat_vram_gib"], vram, places=3)
            self.assertAlmostEqual(hw["uat_decode_tok_s"], tok_s, places=2)
            self.assertEqual(hw["max_concurrent_slots_8060s_102_9_gib"], slots)

        all_local = self.registry.list_local_uat_models(live_e2e_only=False)
        self.assertEqual(len(all_local), 9)  # 6 live E2E + 3 Ergo real-weight HIP receipts

        dspark = self.registry.get("staccs/Ergo-dspark-Qwencoin")
        assert dspark is not None
        self.assertTrue(dspark.is_speculative_draft)
        self.assertAlmostEqual(dspark.hardware_footprint["uat_vram_gib"], 6.48, places=2)

        # Verify VRAM planner excludes oversized cluster models cleanly
        fitting = self.registry.list_fitting_vram(102.9, headroom_gib=20.0, exclude_drafts=True)
        fitting_ids = {row["model_id"] for row in fitting}
        self.assertIn("inkling-iq4", fitting_ids)
        self.assertIn("qwen3-4b-instruct-2507-qwencoin", fitting_ids)
        self.assertIn("qwen36-35b-a3b", fitting_ids)
        self.assertNotIn("ergo-mxfp8-qwencoin", fitting_ids)
        self.assertNotIn("deepseek-v3.1-qwencoin", fitting_ids)
        self.assertNotIn("ergo-dspark-qwencoin", fitting_ids)

    def test_lookup_by_id_repo_and_weights_sha256(self) -> None:
        iq4 = self.registry.get("inkling-iq4")
        self.assertIsNotNone(iq4)
        assert iq4 is not None
        self.assertEqual(self.registry.get("staccs/Inkling-2-Mini-QWork-IQ4"), iq4)
        self.assertEqual(self.registry.get("STACCS/INKLING-2-MINI-QWORK-IQ4"), iq4)
        self.assertEqual(self.registry.get(iq4.model_weights_sha256), iq4)
        self.assertEqual(
            iq4.model_weights_sha256,
            "cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
        )
        self.assertIsNone(self.registry.get("staccs/NonExistent-Model"))

    def test_tamper_detection_on_entry_and_merkle_root(self) -> None:
        tampered = self.registry.to_dict()
        tampered["models"][0]["verification_tolerances"]["eps_tie_mn"] = 301
        errs = mr.ModelRegistry.from_dict(tampered).validate()
        self.assertTrue(any("entry_fingerprint_sha256 mismatch" in e for e in errs))
        self.assertTrue(any("registry_merkle_root mismatch" in e for e in errs))

        tampered_budget = self.registry.to_dict()
        for m in tampered_budget["models"]:
            if m["repo_id"] == "staccs/Qwen3.6-35B-A3B-Qwencoin":
                m["decoding_spec"]["reasoning_budget"] = None
                m["fingerprints"]["entry_fingerprint_sha256"] = mr.compute_entry_fingerprint_sha256(m)
        tampered_budget["registry_merkle_root"] = mr.compute_registry_merkle_root(tampered_budget["models"])
        errs_budget = mr.ModelRegistry.from_dict(tampered_budget).validate()
        self.assertTrue(any("reasoning_budget=512" in e for e in errs_budget))


class TestStrictCanVerifyMatcher(unittest.TestCase):
    """Test strict `can_verify(worker_entry, verifier_entry)` compatibility rules."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.reg = mr.ModelRegistry.load_default()
        cls.worker_pk = "aa" * 32
        cls.verifier_pk = "bb" * 32

    def _pair(
        self,
        worker_model: str,
        verifier_model: str,
        *,
        w_vendor: str = "amd",
        w_arch: str = "gfx1151",
        w_backend: str = "llama-vulkan",
        v_vendor: str = "nvidia",
        v_arch: str = "sm_90",
        v_backend: str = "vllm",
    ) -> tuple[dict, dict]:
        w = self.reg.to_p4i_peer_descriptor(
            worker_model,
            peer_id="peer-worker-a",
            pubkey_hex=self.worker_pk,
            bond_sats=250_000,
            hardware_vendor=w_vendor,
            gpu_arch=w_arch,
            backend=w_backend,
        )
        v = self.reg.to_p4i_peer_descriptor(
            verifier_model,
            peer_id="peer-verifier-b",
            pubkey_hex=self.verifier_pk,
            bond_sats=250_000,
            hardware_vendor=v_vendor,
            gpu_arch=v_arch,
            backend=v_backend,
        )
        return w, v

    def test_full_15x15_pairwise_compatibility_matrix(self) -> None:
        entries = self.reg.entries
        self.assertEqual(len(entries), 15)
        passes = 0
        fails = 0
        for w_entry in entries:
            for v_entry in entries:
                w_peer, v_peer = self._pair(w_entry.model_id, v_entry.model_id)
                res = mr.can_verify(w_peer, v_peer, registry=self.reg)
                if w_entry.model_id == v_entry.model_id:
                    self.assertTrue(res.compatible, f"Diagonal failed for {w_entry.model_id}: {res.reasons}")
                    self.assertTrue(bool(res))
                    self.assertEqual(res.effective_eps_tie_mn, w_entry.eps_tie_mn)
                    self.assertEqual(res.min_match_bps, 9500)
                    self.assertEqual(res.matched_repo_id, w_entry.repo_id)
                    passes += 1
                else:
                    self.assertFalse(
                        res.compatible,
                        f"Off-diagonal unexpectedly matched: {w_entry.model_id} vs {v_entry.model_id}",
                    )
                    self.assertFalse(bool(res))
                    self.assertIn("MODEL_WEIGHTS_SHA256_MISMATCH", res.reasons)
                    self.assertIsNone(res.effective_eps_tie_mn)
                    fails += 1
        self.assertEqual(passes, 15)
        self.assertEqual(fails, 210)

    def test_same_model_entry_objects_direct_call(self) -> None:
        iq4 = self.reg.get("inkling-iq4")
        q8 = self.reg.get("inkling-q8")
        assert iq4 is not None and q8 is not None
        ok_res = mr.can_verify(iq4, iq4, registry=self.reg)
        self.assertTrue(ok_res.compatible)
        self.assertEqual(ok_res.effective_eps_tie_mn, 300)

        bad_res = mr.can_verify(iq4, q8, registry=self.reg)
        self.assertFalse(bad_res.compatible)
        self.assertIn("MODEL_WEIGHTS_SHA256_MISMATCH", bad_res.reasons)
        self.assertIn("QUANT_FORMAT_MISMATCH", bad_res.reasons)

    def test_anti_self_verification_pubkey_and_peer_id(self) -> None:
        w, v = self._pair("inkling-iq4", "inkling-iq4")
        v_same_pub = copy.deepcopy(v)
        v_same_pub["pubkey_hex"] = w["pubkey_hex"]
        res_pub = mr.can_verify(w, v_same_pub, registry=self.reg)
        self.assertFalse(res_pub.compatible)
        self.assertIn("SELF_VERIFICATION_FORBIDDEN_PUBKEY", res_pub.reasons)

        v_same_pid = copy.deepcopy(v)
        v_same_pid["peer_id"] = w["peer_id"]
        res_pid = mr.can_verify(w, v_same_pid, registry=self.reg)
        self.assertFalse(res_pid.compatible)
        self.assertIn("SELF_VERIFICATION_FORBIDDEN_PEER_ID", res_pid.reasons)

    def test_rejects_inactive_or_unbonded_verifier(self) -> None:
        w, v = self._pair("qwen3-4b-instruct-2507-qwencoin", "qwen3-4b-instruct-2507-qwencoin")
        v_slashed = copy.deepcopy(v)
        v_slashed["status"] = "SLASHED"
        res_s = mr.can_verify(w, v_slashed, registry=self.reg)
        self.assertFalse(res_s.compatible)
        self.assertIn("VERIFIER_NOT_ACTIVE", res_s.reasons)

        for bad_bond in (0, -100, True):
            v_unbonded = copy.deepcopy(v)
            v_unbonded["bond_sats"] = bad_bond
            res_b = mr.can_verify(w, v_unbonded, registry=self.reg)
            self.assertFalse(res_b.compatible)
            self.assertIn("VERIFIER_UNBONDED", res_b.reasons)

    def test_rejects_tampered_circuits_shard_or_chat_template(self) -> None:
        w, v = self._pair("ergo-mxfp8-qwencoin", "ergo-mxfp8-qwencoin")
        v_bad_shard = copy.deepcopy(v)
        v_bad_shard["circuits_shard_sha256"] = "00" * 32
        res_shard = mr.can_verify(w, v_bad_shard, registry=self.reg)
        self.assertFalse(res_shard.compatible)
        self.assertIn("NON_CANONICAL_CIRCUITS_SHARD", res_shard.reasons)
        self.assertIn("CIRCUITS_SHARD_SHA256_MISMATCH", res_shard.reasons)

        v_stale_tmpl = copy.deepcopy(v)
        v_stale_tmpl["chat_template_sha256"] = "90a7cae96b9869f7d0b4422be5533a0ca459f971aa960a5b38d67a6ad364c951"
        res_tmpl = mr.can_verify(w, v_stale_tmpl, registry=self.reg)
        self.assertFalse(res_tmpl.compatible)
        self.assertIn("CHAT_TEMPLATE_SHA256_MISMATCH", res_tmpl.reasons)

    def test_rejects_draft_verifying_target_even_with_spoofed_fields(self) -> None:
        w, v = self._pair("ergo-mxfp8-qwencoin", "ergo-dspark-qwencoin")
        res = mr.can_verify(w, v, registry=self.reg)
        self.assertFalse(res.compatible)
        self.assertIn("SPECULATIVE_DRAFT_ROLE_MISMATCH", res.reasons)
        self.assertIn("MODEL_WEIGHTS_SHA256_MISMATCH", res.reasons)

        # Even if a buggy caller overwrote weights hash, draft flag mismatch still rejects
        v_spoof = copy.deepcopy(w)
        v_spoof["peer_id"] = "peer-verifier-spoof"
        v_spoof["pubkey_hex"] = "cc" * 32
        v_spoof["is_speculative_draft"] = True
        res_spoof = mr.can_verify(w, v_spoof, registry=self.reg)
        self.assertFalse(res_spoof.compatible)
        self.assertIn("SPECULATIVE_DRAFT_ROLE_MISMATCH", res_spoof.reasons)

    def test_rejects_qwen36_missing_or_mismatched_reasoning_budget_512(self) -> None:
        w, v = self._pair("qwen36-35b-a3b", "qwen36-35b-a3b")
        self.assertTrue(mr.can_verify(w, v, registry=self.reg).compatible)

        # Verifier drops reasoning_budget -> mismatch
        v_unbounded = copy.deepcopy(v)
        v_unbounded["decoding_spec"]["reasoning_budget"] = None
        res_unb = mr.can_verify(w, v_unbounded, registry=self.reg)
        self.assertFalse(res_unb.compatible)
        self.assertIn("DECODING_SPEC_MISMATCH:reasoning_budget", res_unb.reasons)
        self.assertIn("CANONICAL_REASONING_BUDGET_REQUIRED", res_unb.reasons)

        # Both worker and verifier drop reasoning_budget -> still rejected against canonical registry!
        w_unbounded = copy.deepcopy(w)
        w_unbounded["decoding_spec"]["reasoning_budget"] = None
        res_both = mr.can_verify(w_unbounded, v_unbounded, registry=self.reg)
        self.assertFalse(res_both.compatible)
        self.assertIn("CANONICAL_REASONING_BUDGET_REQUIRED", res_both.reasons)

    def test_rejects_non_deterministic_decoding_and_insufficient_ctx(self) -> None:
        w, v = self._pair("qwen35-9b-qwencoin", "qwen35-9b-qwencoin")
        w_hot = copy.deepcopy(w)
        v_hot = copy.deepcopy(v)
        w_hot["decoding_spec"]["temperature"] = 1
        v_hot["decoding_spec"]["temperature"] = 1
        res_hot = mr.can_verify(w_hot, v_hot, registry=self.reg)
        self.assertFalse(res_hot.compatible)
        self.assertIn("NON_DETERMINISTIC_TEMPERATURE", res_hot.reasons)

        v_small_ctx = copy.deepcopy(v)
        v_small_ctx["decoding_spec"]["ctx_size"] = 8192
        res_ctx = mr.can_verify(w, v_small_ctx, registry=self.reg)
        self.assertFalse(res_ctx.compatible)
        self.assertIn("VERIFIER_CTX_SIZE_INSUFFICIENT", res_ctx.reasons)

    def test_rejects_eps_tie_inflation_attack(self) -> None:
        w, v = self._pair("inkling-iq4", "inkling-iq4")
        w_inflated = copy.deepcopy(w)
        w_inflated["verification_tolerances"]["hardware_profiles_eps_tie_mn"]["cross_vendor_gpu"] = 9999
        res = mr.can_verify(w_inflated, v, registry=self.reg)
        self.assertFalse(res.compatible)
        self.assertIn("EPS_TIE_EXCEEDS_CANONICAL_CEILING:worker", res.reasons)

        # Even below global 500 ceiling, inflating Qwen3-4B (canonical 200) to 400 is rejected against registry
        w4, v4 = self._pair("qwen3-4b-instruct-2507-qwencoin", "qwen3-4b-instruct-2507-qwencoin")
        w4["verification_tolerances"]["hardware_profiles_eps_tie_mn"]["cross_vendor_gpu"] = 400
        res4 = mr.can_verify(w4, v4, registry=self.reg)
        self.assertFalse(res4.compatible)
        self.assertIn("EPS_TIE_EXCEEDS_MODEL_CANONICAL:worker", res4.reasons)

    def test_registry_entries_are_mutation_isolated(self) -> None:
        entry = self.reg.get("qwen3-4b-instruct-2507-qwencoin")
        assert entry is not None
        tol = entry.verification_tolerances
        tol["hardware_profiles_eps_tie_mn"]["cross_vendor_gpu"] = 99999
        ds = entry.decoding_spec
        ds["stop_sequences"].append("HACK")
        hw = entry.hardware_footprint
        hw["uat_vram_gib"] = 0.01
        self.assertEqual(
            entry.verification_tolerances["hardware_profiles_eps_tie_mn"]["cross_vendor_gpu"],
            200,
        )
        self.assertEqual(entry.decoding_spec["stop_sequences"], [])
        self.assertAlmostEqual(entry.hardware_footprint["uat_vram_gib"], 9.834, places=3)

    def test_hardware_pair_tolerance_monotonicity(self) -> None:
        w_same, v_same = self._pair(
            "inkling-iq4",
            "inkling-iq4",
            w_vendor="amd",
            w_arch="gfx1151",
            w_backend="llama-vulkan",
            v_vendor="amd",
            v_arch="gfx1151",
            v_backend="llama-vulkan",
        )
        r_same = mr.can_verify(w_same, v_same, registry=self.reg)
        self.assertTrue(r_same.compatible)
        self.assertEqual(r_same.hardware_pair, "same_backend_same_gpu")
        self.assertEqual(r_same.effective_eps_tie_mn, 50)

        w_cb, v_cb = self._pair(
            "inkling-iq4",
            "inkling-iq4",
            w_vendor="amd",
            w_arch="gfx1151",
            w_backend="llama-vulkan",
            v_vendor="amd",
            v_arch="gfx1151",
            v_backend="rocm-hip",
        )
        r_cb = mr.can_verify(w_cb, v_cb, registry=self.reg)
        self.assertTrue(r_cb.compatible)
        self.assertEqual(r_cb.hardware_pair, "cross_backend_same_vendor")
        self.assertEqual(r_cb.effective_eps_tie_mn, 175)

        w_cv, v_cv = self._pair("inkling-iq4", "inkling-iq4")
        r_cv = mr.can_verify(w_cv, v_cv, registry=self.reg)
        self.assertTrue(r_cv.compatible)
        self.assertEqual(r_cv.hardware_pair, "cross_vendor_gpu")
        self.assertEqual(r_cv.effective_eps_tie_mn, 300)

        w_cpu, v_cpu = self._pair(
            "inkling-iq4",
            "inkling-iq4",
            w_vendor="amd",
            w_arch="gfx1151",
            w_backend="llama-vulkan",
            v_vendor="cpu",
            v_arch="x86_64",
            v_backend="llama-cpu",
        )
        r_cpu = mr.can_verify(w_cpu, v_cpu, registry=self.reg)
        self.assertTrue(r_cpu.compatible)
        self.assertEqual(r_cpu.hardware_pair, "cpu_vs_gpu")
        self.assertEqual(r_cpu.effective_eps_tie_mn, 350)

        self.assertLess(r_same.effective_eps_tie_mn, r_cb.effective_eps_tie_mn)  # type: ignore[arg-type]
        self.assertLess(r_cb.effective_eps_tie_mn, r_cv.effective_eps_tie_mn)  # type: ignore[arg-type]
        self.assertLess(r_cv.effective_eps_tie_mn, r_cpu.effective_eps_tie_mn)  # type: ignore[arg-type]

    def test_select_compatible_verifiers_pool_filtering(self) -> None:
        worker = self.reg.to_p4i_peer_descriptor("inkling-iq4", peer_id="w-1", pubkey_hex="10" * 32)
        honest_1 = self.reg.to_p4i_peer_descriptor("inkling-iq4", peer_id="v-1", pubkey_hex="20" * 32)
        honest_2 = self.reg.to_p4i_peer_descriptor("inkling-iq4", peer_id="v-2", pubkey_hex="30" * 32)
        self_peer = self.reg.to_p4i_peer_descriptor("inkling-iq4", peer_id="w-1", pubkey_hex="10" * 32)
        wrong_quant = self.reg.to_p4i_peer_descriptor("inkling-q8", peer_id="v-q8", pubkey_hex="40" * 32)
        wrong_lab = self.reg.to_p4i_peer_descriptor("qwen3-4b-instruct-2507-qwencoin", peer_id="v-q4", pubkey_hex="50" * 32)
        unbonded = self.reg.to_p4i_peer_descriptor("inkling-iq4", peer_id="v-0", pubkey_hex="60" * 32, bond_sats=0)

        eligible, rejected = self.reg.select_compatible_verifiers(
            worker,
            [honest_1, honest_2, self_peer, wrong_quant, wrong_lab, unbonded],
        )
        self.assertEqual([e["candidate"]["peer_id"] for e in eligible], ["v-1", "v-2"])
        self.assertEqual(len(rejected), 4)

    def test_rejects_unregistered_model_when_registry_enforced(self) -> None:
        fake_w = {
            "peer_id": "fake-w",
            "pubkey_hex": "aa" * 32,
            "bond_sats": 100_000,
            "model_weights_sha256": "fe" * 32,
            "chat_template_sha256": "ed" * 32,
            "circuits_shard_sha256": mr.CANONICAL_CIRCUITS_SHARD_SHA256,
        }
        fake_v = copy.deepcopy(fake_w)
        fake_v["peer_id"] = "fake-v"
        fake_v["pubkey_hex"] = "bb" * 32
        res_open = mr.can_verify(fake_w, fake_v, registry=None)
        self.assertTrue(res_open.compatible)
        res_strict = mr.can_verify(fake_w, fake_v, registry=self.reg)
        self.assertFalse(res_strict.compatible)
        self.assertIn("UNREGISTERED_MODEL_FINGERPRINT", res_strict.reasons)


class TestCLIAndPureStdlibHygiene(unittest.TestCase):
    """Verify CLI subcommands, pure stdlib imports, and zero __pycache__."""

    def test_cli_validate_summary_show_and_check_pair(self) -> None:
        script = str(HERE / "model_registry.py")
        py = sys.executable

        r_val = subprocess.run([py, "-B", script, "--validate"], capture_output=True, text=True, check=False)
        self.assertEqual(r_val.returncode, 0, r_val.stderr)
        val_json = json.loads(r_val.stdout)
        self.assertTrue(val_json["ok"])
        self.assertEqual(val_json["models"], 15)
        self.assertEqual(val_json["labs"], 6)

        r_show = subprocess.run(
            [py, "-B", script, "--show", "staccs/Qwen3.6-35B-A3B-Qwencoin"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_show.returncode, 0, r_show.stderr)
        show_json = json.loads(r_show.stdout)
        self.assertEqual(show_json["decoding_spec"]["reasoning_budget"], 512)

        r_ok = subprocess.run(
            [py, "-B", script, "--check-pair", "inkling-iq4", "inkling-iq4"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertTrue(json.loads(r_ok.stdout)["compatible"])

        r_bad = subprocess.run(
            [py, "-B", script, "--check-pair", "inkling-iq4", "inkling-q8"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 2)
        self.assertFalse(json.loads(r_bad.stdout)["compatible"])

    def test_pure_stdlib_imports_only(self) -> None:
        stdlib = sys.stdlib_module_names
        tree = ast.parse((HERE / "model_registry.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import found: {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"Non-stdlib from-import found: {top}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
