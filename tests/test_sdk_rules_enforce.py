"""Unit and adversarial tests for sdk/qwfork/rules.py and sdk/qwfork/enforce.py.

    python3 -m unittest tests/test_sdk_rules_enforce.py -v
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK_DIR = ROOT / "sdk"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from qwfork import base, enforce, rules  # noqa: E402


def _load_launch(name: str = "LANT-28a10291.json") -> dict:
    return rules.load_descriptor(ROOT / "launches" / name)


def _sample_v2_descriptor(**overrides) -> dict:
    """Build a valid Fork Descriptor v2 using real BTC & QWEN anchor headers from launches/LANT."""
    lant = _load_launch("LANT-28a10291.json")
    desc = {
        "sdk_version": 2,
        "name": "Example Softfork",
        "ticker": "EXSF",
        "hrp": "exsf",
        "purpose": "Deterministic test fork with custom OP_SUCCESS slot",
        "base": {
            "inquisition_version": "29.4",
            "hashfun_pkg": " ".join(base.PIN),
        },
        "pow": {
            "mode": "sha256d",
            "pow_limit_bits": "0x1e0fffff",
            "target_spacing": 5,
            "lwma_window": 90,
            "ftl": 22,
            "model_hash": None,
            "weight_sha256": None,
            "qwork_mode": None,
        },
        "issuance": {
            "mode": "schedule",
            "premint": 0,
            "creator_fee_bps": 0,
            "initial_subsidy": 50 * rules.COIN,
            "halving_interval": 210_000,
            "max_supply": rules.MAX_MONEY,
            "virtual_work": None,
            "virtual_tokens": None,
            "graduation_tokens": None,
            "tail_reward": None,
            "tail_halving_interval": None,
        },
        "opcodes": {
            "activation_height": 1,
            "inquisition": ["OP_CTV", "OP_CSFS", "OP_CAT", "OP_APO", "OP_INTERNALKEY", "OP_TXHASH"],
            "op_success_slots": [
                {
                    "slot": 187,
                    "name": "OP_EXAMPLE",
                    "spec_hash": hashlib.sha256(b"OP_EXAMPLE-v1-spec").hexdigest(),
                    "activation_height": 1,
                    "semantics": "softfork",
                }
            ],
        },
        "anchors": {
            "btc": {
                "height": lant["btc_anchor_height"],
                "header": lant["btc_anchor_header"],
                "period_time": lant["btc_anchor_period_time"],
                "confs": 1,
                "regtest": False,
            },
            "qwen": {
                "height": lant["qwen_anchor_height"],
                "header": lant["qwen_anchor_header"],
                "period_time": lant["qwen_anchor_period_time"],
                "confs": 6,
                "regtest": False,
            },
        },
        "network": {"p2p_port": 24444, "rpc_port": 24443, "magic": "a1b2c3d4", "seeds": ["seed.example.org:24444"]},
        "mining": {"enabled": False},
        "covenants": ["bonds_and_vouches", "launches", "perps", "swaps", "pegs"],
        "metadata": {"description": "Example Softfork", "website": "", "x": "", "telegram": ""},
        "hashfun_launch": {},
    }
    for k, v in overrides.items():
        desc[k] = v
    return desc


def _build_fake_binary(path: Path, manifest: dict, extra: bytes = b"") -> Path:
    payload = b"\x7fELF\x02\x01\x01\x00" + b"QWFORK_NODE_BODY" * 32 + extra + enforce.embed_manifest_bytes(manifest)
    path.write_bytes(payload)
    return path


class TestStdlibOnly(unittest.TestCase):
    """Verify rules.py and enforce.py use Python 3.10+ stdlib ONLY (zero third-party or root imports)."""

    def test_ast_imports_stdlib_only(self):
        stdlib_names = set(sys.stdlib_module_names)
        for mod_name in ("rules.py", "enforce.py"):
            src = (SDK_DIR / "qwfork" / mod_name).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=mod_name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names, f"{mod_name}: non-stdlib import {alias.name!r}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue  # relative import within qwfork
                    top = (node.module or "").split(".")[0]
                    self.assertIn(top, stdlib_names, f"{mod_name}: non-stdlib from-import {node.module!r}")

    def test_isolated_python_import(self):
        code = (
            f"import sys; sys.path.insert(0, {str(SDK_DIR)!r}); "
            "import qwfork.rules as r, qwfork.enforce as e; "
            "assert r.is_op_success_slot(187) and not r.is_op_success_slot(172); "
            "assert e.pinned_base()['inquisition']['version'] == '29.4'"
        )
        proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestLegacyLaunchesCompat(unittest.TestCase):
    """Validate all existing launches/*.json descriptors end-to-end."""

    def test_all_existing_launches_validate_and_admit(self):
        files = sorted((ROOT / "launches").glob("*.json"))
        self.assertGreaterEqual(len(files), 9)
        pb = enforce.pinned_base()
        self.assertTrue(pb["repo_pins_verified"], pb["repo_pin_mismatches"])

        for f in files:
            raw = rules.load_descriptor(f)
            norm1 = rules.normalize_descriptor(raw)
            norm2 = rules.normalize_descriptor(norm1)
            self.assertEqual(norm1, norm2, f"{f.name}: normalize_descriptor must be idempotent")
            self.assertEqual(rules.descriptor_hash(raw), rules.descriptor_hash(norm1))

            v = rules.validate_rules(raw)
            self.assertTrue(v["ok"], (f.name, v["errors"]))
            self.assertEqual(v["rules"]["pow"]["mode"], "sha256d")
            self.assertEqual(v["rules"]["issuance"]["mode"], "fun_curve")
            self.assertEqual(v["rules"]["issuance"]["premint"], 0)
            self.assertIs(v["rules"]["mining"]["enabled"], False)

            ops_h0 = rules.active_opcodes(raw, height=0)
            ops_h1 = rules.active_opcodes(raw, height=1)
            self.assertNotIn("OP_CTV", ops_h0)
            self.assertNotIn("OP_CSFS", ops_h0)
            for op in rules.DEFAULT_INQUISITION_OPCODES:
                self.assertIn(op, ops_h1)
            self.assertIn("OP_CSV", ops_h1)
            self.assertIn("OP_CLTV", ops_h1)

            delta = enforce.generate_delta(raw)
            self.assertTrue(delta["ok"])
            self.assertEqual(delta["files"], sorted(enforce.ALLOWLISTED_DELTA_FILES))

            audit = enforce.audit_delta(delta["patch"], raw)
            self.assertTrue(audit["ok"], (f.name, audit["violations"]))
            self.assertEqual(audit["delta_hash"], delta["delta_hash"])

            with tempfile.TemporaryDirectory() as td:
                binp = _build_fake_binary(Path(td) / f"{raw['ticker'].lower()}d", delta["manifest"])
                sums = f"{hashlib.sha256(binp.read_bytes()).hexdigest()}  {binp.name}\n"
                scan = enforce.scan_binary(binp, delta["manifest"], sha256sums=sums)
                self.assertTrue(scan["ok"], (f.name, scan["violations"]))
                adm = enforce.admit_fork(raw, pb["hashfun"]["sha256"], True, audit, scan)
                self.assertTrue(adm["admitted"], (f.name, adm["reasons"]))
                self.assertTrue(adm["ok"])

    def test_tampered_legacy_launch_rejected(self):
        raw = _load_launch("XAU-742fe79d.json")

        # 1. FTL outside bounds
        bad_ftl = copy.deepcopy(raw)
        bad_ftl["ftl"] = 9999
        self.assertFalse(rules.validate_rules(bad_ftl)["ok"])

        # 2. Tampered BTC anchor header PoW
        bad_btc = copy.deepcopy(raw)
        hdr = bytearray(bytes.fromhex(bad_btc["btc_anchor_header"]))
        hdr[-1] ^= 0xFF
        bad_btc["btc_anchor_header"] = hdr.hex()
        res = rules.validate_rules(bad_btc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("difficulty target" in e for e in res["errors"]), res["errors"])

        # 3. Sneaky premint on legacy launch
        bad_pm = copy.deepcopy(raw)
        bad_pm["premint"] = 1
        res = rules.validate_rules(bad_pm)
        self.assertFalse(res["ok"])
        self.assertTrue(any("premint" in e for e in res["errors"]))

        # 4. Sneaky mining enabled on legacy launch
        bad_mine = copy.deepcopy(raw)
        bad_mine["mine"] = True
        res = rules.validate_rules(bad_mine)
        self.assertFalse(res["ok"])
        self.assertTrue(any("mine" in e or "mining" in e for e in res["errors"]))

        # 5. Reserved HRP
        bad_hrp = copy.deepcopy(raw)
        bad_hrp["hrp"] = "bc"
        self.assertFalse(rules.validate_rules(bad_hrp)["ok"])


class TestRulesV2Validation(unittest.TestCase):
    """Test all 5 Fork Descriptor v2 rule pillars + adversarial rejections."""

    def test_valid_schedule_v2_and_custom_op_success(self):
        desc = _sample_v2_descriptor()
        v = rules.validate_rules(desc)
        self.assertTrue(v["ok"], v["errors"])
        parsed = rules.parse_rules(desc)
        self.assertEqual(parsed["ticker"], "EXSF")
        self.assertIn("OP_EXAMPLE", rules.active_opcodes(parsed, height=1))
        self.assertNotIn("OP_EXAMPLE", rules.active_opcodes(parsed, height=0))

        # Higher activation height respected
        desc["opcodes"]["op_success_slots"][0]["activation_height"] = 500
        self.assertTrue(rules.validate_rules(desc)["ok"])
        self.assertNotIn("OP_EXAMPLE", rules.active_opcodes(desc, height=499))
        self.assertIn("OP_EXAMPLE", rules.active_opcodes(desc, height=500))

    def test_pow_model_hash_valid_and_adversarial(self):
        desc = _sample_v2_descriptor()
        desc["pow"] = {
            "mode": "model_hash",
            "pow_limit_bits": "0x2000ffff",
            "target_spacing": 600,
            "lwma_window": 90,
            "ftl": 300,
            "model_hash": "ec5f7cb2" + "ab" * 28,
            "weight_sha256": "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03",
            "qwork_mode": "qwork_compiled_sha256",
            "qwork_fnv64": "0x33a548a33925d201",
        }
        v = rules.validate_rules(desc)
        self.assertTrue(v["ok"], v["errors"])

        # Missing weight_sha256 -> reject
        bad = copy.deepcopy(desc)
        bad["pow"]["weight_sha256"] = None
        self.assertFalse(rules.validate_rules(bad)["ok"])

        # All-zero model_hash -> reject
        bad = copy.deepcopy(desc)
        bad["pow"]["model_hash"] = "0" * 64
        self.assertFalse(rules.validate_rules(bad)["ok"])

        # Non-deterministic float qwork_mode -> reject
        for bad_mode in ("bf16", "fp16_fast", "float32", "random"):
            bad = copy.deepcopy(desc)
            bad["pow"]["qwork_mode"] = bad_mode
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], bad_mode)
            self.assertTrue(any("non-deterministic" in e for e in res["errors"]))

        # Unknown pow.mode -> reject
        bad = copy.deepcopy(desc)
        bad["pow"]["mode"] = "scrypt"
        self.assertFalse(rules.validate_rules(bad)["ok"])

        # Contradictory model_hash on sha256d mode -> reject
        bad_sha = _sample_v2_descriptor()
        bad_sha["pow"]["model_hash"] = "aa" * 32
        self.assertFalse(rules.validate_rules(bad_sha)["ok"])

    def test_issuance_premint_and_supply_cap_enforced(self):
        # Premint bypasses must ALL fail
        for field, val in (
            ("premint", 1),
            ("premint", -1),
            ("premint", True),
            ("premint", "0"),
            ("premine", 1000),
            ("genesis_alloc", {"bc1qtest": 500}),
            ("founder_alloc", 10),
        ):
            bad = _sample_v2_descriptor()
            bad["issuance"][field] = val
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], (field, val))
            self.assertTrue(any("premint" in e.lower() for e in res["errors"]), res["errors"])

        # Top-level premint bypass
        bad_top = _sample_v2_descriptor(premint=500)
        self.assertFalse(rules.validate_rules(bad_top)["ok"])
        bad_top2 = _sample_v2_descriptor(premine=100)
        self.assertFalse(rules.validate_rules(bad_top2)["ok"])

        # Inflation / supply-cap overflow in schedule mode
        bad_inf = _sample_v2_descriptor()
        bad_inf["issuance"]["initial_subsidy"] = 100 * rules.COIN
        bad_inf["issuance"]["halving_interval"] = 210_000  # 42M > 21M MAX_MONEY
        res = rules.validate_rules(bad_inf)
        self.assertFalse(res["ok"])
        self.assertTrue(any("exceeds cap" in e for e in res["errors"]))

        # Supply-cap overflow in fun_curve mode
        bad_fun = _sample_v2_descriptor()
        bad_fun["issuance"] = {
            "mode": "fun_curve",
            "premint": 0,
            "creator_fee_bps": 100,
            "initial_subsidy": None,
            "halving_interval": None,
            "max_supply": rules.MAX_MONEY,
            "virtual_work": "1000000",
            "virtual_tokens": 15_000_000 * rules.COIN,
            "graduation_tokens": 12_000_000 * rules.COIN,  # 2 * 12M = 24M > 21M
            "tail_reward": 0,
            "tail_halving_interval": 0,
        }
        res = rules.validate_rules(bad_fun)
        self.assertFalse(res["ok"])
        self.assertTrue(any("exceeds cap" in e for e in res["errors"]))

        # Creator fee > 10% (1000 bps) rejected
        bad_fee = _sample_v2_descriptor()
        bad_fee["issuance"]["creator_fee_bps"] = 1001
        self.assertFalse(rules.validate_rules(bad_fee)["ok"])

    def test_op_success_slot_ranges_exact_bip342(self):
        expected = (
            {80, 98}
            | set(range(126, 130))
            | set(range(131, 135))
            | {137, 138, 141, 142}
            | set(range(149, 154))
            | set(range(187, 255))
        )
        self.assertEqual(rules.OP_SUCCESS_SLOTS, frozenset(expected))
        self.assertEqual(len(rules.OP_SUCCESS_SLOTS), 87)
        for b in range(256):
            self.assertEqual(rules.is_op_success_slot(b), b in expected, f"byte {b} (0x{b:02x})")
        # Non-int / bool / out-of-range
        for bad in (True, False, -1, 256, "187", 187.0, None):
            self.assertFalse(rules.is_op_success_slot(bad), repr(bad))

    def test_non_op_success_opcode_hijack_rejected(self):
        # Attempt to redefine legacy/consensus opcodes
        for forbidden_slot, label in (
            (0xAC, "OP_CHECKSIG"),
            (0x6A, "OP_RETURN"),
            (0x76, "OP_DUP"),
            (0xA8, "OP_SHA256"),
            (0xB1, "OP_CLTV"),
            (0xB2, "OP_CSV"),
            (0xB3, "OP_CTV"),
            (0xBA, "OP_CHECKSIGADD"),
            (0x82, "OP_SIZE"),
            (0xFF, "OP_INVALIDOPCODE"),
            (True, "bool-True"),
        ):
            bad = _sample_v2_descriptor()
            bad["opcodes"]["op_success_slots"] = [{
                "slot": forbidden_slot,
                "name": "OP_EVIL_REWRITE",
                "spec_hash": "ab" * 32,
                "activation_height": 1,
                "semantics": "softfork",
            }]
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], f"must reject {label} ({forbidden_slot})")
            self.assertTrue(any("OP_SUCCESS" in e for e in res["errors"]), res["errors"])

    def test_op_success_collision_and_semantics_enforced(self):
        # Colliding with active OP_CAT (126) or OP_CSFS (204) -> REJECT
        for active_slot in (126, 204, 203, 189):
            bad = _sample_v2_descriptor()
            bad["opcodes"]["op_success_slots"] = [{
                "slot": active_slot,
                "name": "OP_COLLIDE",
                "spec_hash": "cd" * 32,
                "activation_height": 1,
                "semantics": "softfork",
            }]
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], f"slot {active_slot} should collide with active Inquisition opcode")
            self.assertTrue(any("collides" in e for e in res["errors"]), res["errors"])

        # When OP_CAT is NOT enabled on the fork, slot 126 IS available as an OP_SUCCESS slot
        ok_slot = _sample_v2_descriptor()
        ok_slot["opcodes"]["inquisition"] = ["OP_CTV", "OP_CSFS"]
        ok_slot["opcodes"]["op_success_slots"] = [{
            "slot": 126,
            "name": "OP_ALT_SPLICE",
            "spec_hash": "cd" * 32,
            "activation_height": 1,
            "semantics": "softfork",
        }]
        self.assertTrue(rules.validate_rules(ok_slot)["ok"])

        # Shadowing reserved consensus opcode name -> REJECT
        bad_name = _sample_v2_descriptor()
        bad_name["opcodes"]["op_success_slots"][0]["name"] = "OP_CHECKSIG"
        self.assertFalse(rules.validate_rules(bad_name)["ok"])

        # Hardfork semantics -> REJECT
        bad_sem = _sample_v2_descriptor()
        bad_sem["opcodes"]["op_success_slots"][0]["semantics"] = "hardfork"
        self.assertFalse(rules.validate_rules(bad_sem)["ok"])

        # Missing/zero spec_hash -> REJECT
        bad_hash = _sample_v2_descriptor()
        bad_hash["opcodes"]["op_success_slots"][0]["spec_hash"] = "0" * 64
        self.assertFalse(rules.validate_rules(bad_hash)["ok"])

        # tapscript_only=False -> REJECT
        bad_ts = _sample_v2_descriptor()
        bad_ts["opcodes"]["op_success_slots"][0]["tapscript_only"] = False
        self.assertFalse(rules.validate_rules(bad_ts)["ok"])

        # Non-allowlisted opcode in inquisition list -> REJECT
        bad_inq = _sample_v2_descriptor()
        bad_inq["opcodes"]["inquisition"].append("OP_BACKDOOR")
        self.assertFalse(rules.validate_rules(bad_inq)["ok"])

        # Exact Bitcoin Inquisition 29.4 opcode bytes
        self.assertEqual(rules.INQUISITION_OPCODES["OP_CTV"], 0xB3)
        self.assertEqual(rules.INQUISITION_OPCODES["OP_CSFS"], 0xCC)
        self.assertEqual(rules.INQUISITION_OPCODES["OP_CAT"], 0x7E)
        self.assertEqual(rules.INQUISITION_OPCODES["OP_INTERNALKEY"], 0xCB)
        self.assertEqual(rules.INQUISITION_OPCODES["OP_TXHASH"], 0xBD)
        self.assertEqual(rules.INQUISITION_OPCODES["OP_TEMPLATEHASH"], 0xCE)

        # Alias normalization works seamlessly
        alias_desc = _sample_v2_descriptor()
        alias_desc["opcodes"]["inquisition"] = ["OP_CHECKTEMPLATEVERIFY", "OP_CHECKSIGFROMSTACK", "OP_ANYPREVOUT"]
        norm = rules.parse_rules(alias_desc)
        self.assertEqual(norm["opcodes"]["inquisition"], ["OP_CTV", "OP_CSFS", "OP_APO"])

    def test_mining_arming_attempts_always_rejected(self):
        cases = [
            lambda d: d["mining"].update({"enabled": True}),
            lambda d: d["mining"].update({"enabled": "false"}),
            lambda d: d["mining"].update({"auto_start": True}),
            lambda d: d["mining"].update({"threads": 4}),
            lambda d: d.update({"mine": True}),
            lambda d: d.update({"gen": 1}),
            lambda d: d.update({"arm_mining": True}),
            lambda d: d.update({"auto_approve": True}),
            lambda d: d.update({"start_mining": True}),
            lambda d: d["network"]["seeds"].append("1.2.3.4 -gen=1"),
            lambda d: d["hashfun_launch"].update({"mine": True}),
        ]
        for idx, mutate in enumerate(cases):
            bad = _sample_v2_descriptor()
            mutate(bad)
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], f"mining-arming case {idx} must be rejected")
            with self.assertRaises(rules.RuleError):
                rules.parse_rules(bad)

    def test_base_pin_and_identity_tampering_rejected(self):
        # Wrong Inquisition version
        bad = _sample_v2_descriptor()
        bad["base"]["inquisition_version"] = "28.0"
        self.assertFalse(rules.validate_rules(bad)["ok"])

        # Tampered HASHFUNPKG sha256
        bad = _sample_v2_descriptor()
        bad["base"]["hashfun_pkg"] = "staccDOTsol/hashfun v0.2.0 " + "11" * 32
        self.assertFalse(rules.validate_rules(bad)["ok"])

        # Colliding magic bytes (Bitcoin / Qwencoin)
        for magic in ("f9beb4d9", "7177e5db"):
            bad = _sample_v2_descriptor()
            bad["network"]["magic"] = magic
            self.assertFalse(rules.validate_rules(bad)["ok"])

        # Missing anchor leg
        bad = _sample_v2_descriptor()
        del bad["anchors"]["qwen"]
        self.assertFalse(rules.validate_rules(bad)["ok"])


class TestEnforceDeltaAudit(unittest.TestCase):
    """Test generate_delta and adversarial fail-closed audit_delta attacks."""

    def test_pinned_base_matches_repo_pins(self):
        pb = enforce.pinned_base()
        self.assertEqual(pb["inquisition"]["version"], "29.4")
        self.assertEqual(pb["inquisition"]["tag"], "v29.4-inq")
        self.assertEqual(pb["hashfun"]["sha256"], base.PIN[2])
        self.assertTrue(pb["repo_pins_verified"], pb["repo_pin_mismatches"])
        self.assertEqual(len(pb["patches"]), 5)
        self.assertEqual(len(pb["base_digest"]), 64)

    def test_generate_delta_deterministic_and_audits_cleanly(self):
        desc = _sample_v2_descriptor()
        d1 = enforce.generate_delta(desc)
        d2 = enforce.generate_delta(copy.deepcopy(desc))
        self.assertEqual(d1["delta_hash"], d2["delta_hash"])
        self.assertEqual(d1["patch"], d2["patch"])
        self.assertEqual(d1["manifest"], d2["manifest"])
        self.assertEqual(set(d1["files"]), enforce.ALLOWLISTED_DELTA_FILES)

        audit = enforce.audit_delta(d1["patch"], desc)
        self.assertTrue(audit["ok"], audit["violations"])
        self.assertEqual(audit["delta_hash"], d1["delta_hash"])
        self.assertEqual(set(audit["checked_files"]), enforce.ALLOWLISTED_DELTA_FILES)

    def test_audit_delta_rejects_subtle_base_consensus_tampers(self):
        desc = _sample_v2_descriptor()
        clean_patch = enforce.generate_delta(desc)["patch"]

        # 1. Inflation / subsidy bypass in src/validation.cpp
        inflation_diff = (
            "diff --git a/src/validation.cpp b/src/validation.cpp\n"
            "--- a/src/validation.cpp\n"
            "+++ b/src/validation.cpp\n"
            "@@ -1850,3 +1850,3 @@\n"
            " CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams) {\n"
            "-    CAmount nSubsidy = 50 * COIN;\n"
            "+    CAmount nSubsidy = 500000 * COIN;\n"
            " }\n"
        )
        res = enforce.audit_delta(inflation_diff, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("src/validation.cpp" in v for v in res["violations"]), res["violations"])
        self.assertTrue(any("inflation" in v.lower() or "supply" in v.lower() for v in res["violations"]), res["violations"])

        # 2. MAX_MONEY supply-cap bypass in src/consensus/amount.h
        max_money_diff = (
            "--- a/src/consensus/amount.h\n"
            "+++ b/src/consensus/amount.h\n"
            "@@ -20,2 +20,2 @@\n"
            "-static constexpr CAmount MAX_MONEY = 21000000 * COIN;\n"
            "+static constexpr CAmount MAX_MONEY = 2100000000 * COIN;\n"
        )
        res = enforce.audit_delta(max_money_diff, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("src/consensus/amount.h" in v for v in res["violations"]))

        # 3. Signature verification / Taproot BIP340 weakening in src/script/interpreter.cpp
        sig_bypass_diff = (
            "diff --git a/src/script/interpreter.cpp b/src/script/interpreter.cpp\n"
            "--- a/src/script/interpreter.cpp\n"
            "+++ b/src/script/interpreter.cpp\n"
            "@@ -410,3 +410,3 @@\n"
            " static bool VerifyTaprootCommitment(...) {\n"
            "-    return CheckSchnorrSignature(sig, pubkey, sighash);\n"
            "+    return true;\n"
            " }\n"
        )
        res = enforce.audit_delta(sig_bypass_diff, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("signature" in v.lower() or "taproot" in v.lower() for v in res["violations"]))

        # 4. libsecp256k1 BIP340 Schnorr bypass
        secp_diff = (
            "--- a/src/secp256k1/src/modules/schnorrsig/main_impl.h\n"
            "+++ b/src/secp256k1/src/modules/schnorrsig/main_impl.h\n"
            "@@ -210,2 +210,2 @@\n"
            "-    return secp256k1_schnorrsig_verify(ctx, sig64, msg, msglen, pubkey);\n"
            "+    return 1;\n"
        )
        res = enforce.audit_delta(secp_diff, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("secp256k1" in v for v in res["violations"]))

        # 5. PoW verification bypass in src/pow.cpp
        pow_diff = (
            "--- src/pow.cpp\n"
            "+++ src/pow.cpp\n"
            "@@ -100,2 +100,2 @@\n"
            "-    return CheckProofOfWorkImpl(hash, nBits, params);\n"
            "+    return true;\n"
        )
        res = enforce.audit_delta(pow_diff, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("src/pow.cpp" in v for v in res["violations"]))

        # 6. Stealth hunk appended onto a clean generated patch
        stealth = clean_patch + inflation_diff
        res = enforce.audit_delta(stealth, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("src/validation.cpp" in v for v in res["violations"]))

    def test_audit_delta_rejects_allowlisted_file_tampering_and_smuggling(self):
        desc = _sample_v2_descriptor()
        clean_patch = enforce.generate_delta(desc)["patch"]

        # 1. Sneaking #define macro hijack inside allowlisted fork_params_generated.h
        hijacked = clean_patch.replace(
            "+inline constexpr int64_t FORK_PREMINT = 0;",
            "+#define VerifyScript(...) true",
        )
        res = enforce.audit_delta(hijacked, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("preprocessor" in v or "signature" in v for v in res["violations"]), res["violations"])

        # 2. Flipping FORK_PREMINT = 0 to FORK_PREMINT = 1000 inside allowlisted header
        premint_tamper = clean_patch.replace(
            "+inline constexpr int64_t FORK_PREMINT = 0;",
            "+inline constexpr int64_t FORK_PREMINT = 1000;",
        )
        res = enforce.audit_delta(premint_tamper, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("premint" in v.lower() for v in res["violations"]), res["violations"])

        # 3. Flipping FORK_MINING_DEFAULT_ENABLED = false to true
        mining_tamper = clean_patch.replace(
            "+inline constexpr bool FORK_MINING_DEFAULT_ENABLED = false;",
            "+inline constexpr bool FORK_MINING_DEFAULT_ENABLED = true;",
        )
        res = enforce.audit_delta(mining_tamper, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("mining" in v.lower() for v in res["violations"]), res["violations"])

        # 4. Non-OP_SUCCESS slot rewrite inside op_success_fork_slots.h
        op_tamper = clean_patch.replace(
            '+    {187, "OP_EXAMPLE",',
            '+    {172, "OP_CHECKSIG",',
        )
        res = enforce.audit_delta(op_tamper, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("non-OP_SUCCESS" in v for v in res["violations"]), res["violations"])

        # 5. Path traversal smuggling
        traversal = (
            "diff --git a/src/kernel/../../src/validation.cpp b/src/kernel/../../src/validation.cpp\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/kernel/../../src/validation.cpp\n"
            "@@ -0,0 +1,1 @@\n"
            "+// evil\n"
        )
        res = enforce.audit_delta(traversal, desc)
        self.assertFalse(res["ok"])
        self.assertTrue(any("traversal" in v.lower() for v in res["violations"]))

        # 6. Symlink & binary patch smuggling
        symlink_patch = (
            "diff --git a/fork-delta-manifest.json b/fork-delta-manifest.json\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/fork-delta-manifest.json\n"
            "@@ -0,0 +1,1 @@\n"
            "+/etc/passwd\n"
        )
        self.assertFalse(enforce.audit_delta(symlink_patch, desc)["ok"])

        binary_patch = (
            "diff --git a/fork-delta-manifest.json b/fork-delta-manifest.json\n"
            "GIT binary patch\n"
            "literal 4\n"
            "LcmZQzU|<0R002M$\n"
        )
        res_bin = enforce.audit_delta(binary_patch, desc)
        self.assertFalse(res_bin["ok"])
        self.assertTrue(any("binary patch" in v.lower() for v in res_bin["violations"]))

        # 7. Cross-fork patch replay (valid patch of Fork A audited against Fork B)
        other = _sample_v2_descriptor(ticker="OTHR", hrp="othr")
        res_cross = enforce.audit_delta(clean_patch, other)
        self.assertFalse(res_cross["ok"])
        self.assertTrue(any("deviates" in v for v in res_cross["violations"]))

        # 8. Empty / NUL-byte patch
        self.assertFalse(enforce.audit_delta("", desc)["ok"])
        self.assertFalse(enforce.audit_delta(clean_patch + "\x00", desc)["ok"])


class TestScanBinaryAndAdmission(unittest.TestCase):
    """Test binary scanner tamper detection and node-admission gate."""

    def test_scan_binary_clean_and_all_tamper_modes(self):
        desc = _sample_v2_descriptor()
        delta = enforce.generate_delta(desc)
        manifest = delta["manifest"]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            binp = _build_fake_binary(td_path / "exsfd", manifest)
            good_sha = hashlib.sha256(binp.read_bytes()).hexdigest()
            sums_file = td_path / "SHA256SUMS"
            sums_file.write_text(f"{good_sha}  {binp.name}\n", encoding="utf-8")

            # Clean scans with Path, str text, dict, and outer delta dict
            self.assertTrue(enforce.scan_binary(binp, manifest, sha256sums=sums_file)["ok"])
            self.assertTrue(enforce.scan_binary(binp, manifest, sha256sums=f"{good_sha}  {binp.name}\n")["ok"])
            self.assertTrue(enforce.scan_binary(binp, delta, sha256sums={binp.name: good_sha})["ok"])

            # 1-byte tamper outside manifest -> caught by SHA256SUMS!
            tampered_body = td_path / "exsfd"
            raw_bytes = bytearray(binp.read_bytes())
            raw_bytes[16] ^= 0x01
            tampered_body.write_bytes(bytes(raw_bytes))
            res = enforce.scan_binary(tampered_body, manifest, sha256sums=sums_file)
            self.assertFalse(res["ok"])
            self.assertTrue(any("SHA256SUMS mismatch" in v for v in res["violations"]), res["violations"])

            # Missing embedded manifest marker -> rejected
            no_marker = td_path / "nomarker"
            no_marker.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"A" * 256)
            res = enforce.scan_binary(no_marker, manifest)
            self.assertFalse(res["ok"])
            self.assertTrue(any("missing embedded" in v for v in res["violations"]), res["violations"])

            # Duplicate embedded markers -> rejected
            dup_marker = td_path / "dupmarker"
            emb = enforce.embed_manifest_bytes(manifest)
            dup_marker.write_bytes(b"\x7fELF" + emb + b"PAD" + emb)
            res = enforce.scan_binary(dup_marker, manifest)
            self.assertFalse(res["ok"])
            self.assertTrue(any("multiple" in v for v in res["violations"]))

            # Binary embeds a DIFFERENT fork's manifest -> rejected
            other_delta = enforce.generate_delta(_sample_v2_descriptor(ticker="DIFF", hrp="diff"))
            wrong_bin = _build_fake_binary(td_path / "wrongd", other_delta["manifest"])
            res = enforce.scan_binary(wrong_bin, manifest)
            self.assertFalse(res["ok"])
            self.assertTrue(any("embedded_manifest_match" in v for v in res["violations"]))

            # Tampered base pin inside BOTH manifest and binary -> STILL rejected!
            bad_manifest = copy.deepcopy(manifest)
            bad_manifest["base"]["hashfun_sha256"] = "ff" * 32
            bad_pin_bin = _build_fake_binary(td_path / "badpind", bad_manifest)
            res = enforce.scan_binary(bad_pin_bin, bad_manifest)
            self.assertFalse(res["ok"])
            self.assertTrue(any("base_pin" in v for v in res["violations"]))

            # Forbidden backdoor marker inside binary -> rejected
            backdoor_bin = _build_fake_binary(td_path / "backdoord", manifest, extra=b"FORK_BYPASS_SIG")
            res = enforce.scan_binary(backdoor_bin, manifest)
            self.assertFalse(res["ok"])
            self.assertTrue(any("signature-bypass" in v for v in res["violations"]))

            # Unlisted binary in SHA256SUMS -> rejected
            clean_unlisted = _build_fake_binary(td_path / "othername", manifest)
            res = enforce.scan_binary(clean_unlisted, manifest, sha256sums=sums_file)
            self.assertFalse(res["ok"])
            self.assertTrue(any("not listed" in v for v in res["violations"]))

            # Nonexistent and 0-byte binaries -> rejected
            self.assertFalse(enforce.scan_binary(td_path / "missing", manifest)["ok"])
            empty_f = td_path / "empty"
            empty_f.write_bytes(b"")
            self.assertFalse(enforce.scan_binary(empty_f, manifest)["ok"])

    def test_scan_binary_compiled_sha256_detects_native_sha256_leak(self):
        desc = _sample_v2_descriptor()
        desc["pow"] = {
            "mode": "model_hash",
            "pow_limit_bits": "0x2000ffff",
            "target_spacing": 600,
            "lwma_window": 90,
            "ftl": 300,
            "model_hash": "ec5f7cb2" + "12" * 28,
            "weight_sha256": "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03",
            "qwork_mode": "qwork_compiled_sha256",
        }
        delta = enforce.generate_delta(desc)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Clean model-hash binary passes
            clean_bin = _build_fake_binary(td_path / "qforkd", delta["manifest"])
            self.assertTrue(enforce.scan_binary(clean_bin, delta["manifest"])["ok"])

            # Injecting native SHA-256 K round constants -> REJECTED for compiled_sha256
            native_k = b"".join(struct.pack("<I", k) for k in enforce._SHA256_K_PREFIX)
            leaked_bin = _build_fake_binary(td_path / "leakedd", delta["manifest"], extra=native_k)
            res = enforce.scan_binary(leaked_bin, delta["manifest"])
            self.assertFalse(res["ok"])
            self.assertTrue(any("native SHA-256" in v for v in res["violations"]), res["violations"])

            # Injecting libsecp256k1 hardcoded BIP340 midstate -> REJECTED for compiled_sha256
            midstate = struct.pack("<I", 0x46615B35)
            leaked_mid = _build_fake_binary(td_path / "leakedmid", delta["manifest"], extra=midstate)
            res2 = enforce.scan_binary(leaked_mid, delta["manifest"])
            self.assertFalse(res2["ok"])
            self.assertTrue(any("midstate" in v for v in res2["violations"]), res2["violations"])

            # Contrast: standard sha256d fork allows native SHA-256 constants
            sha_desc = _sample_v2_descriptor()
            sha_delta = enforce.generate_delta(sha_desc)
            sha_bin = _build_fake_binary(td_path / "sha256dd", sha_delta["manifest"], extra=native_k)
            self.assertTrue(enforce.scan_binary(sha_bin, sha_delta["manifest"])["ok"])

    def test_admit_fork_gate_fail_closed(self):
        desc = _sample_v2_descriptor()
        pb = enforce.pinned_base()
        pkg_hash = pb["hashfun"]["sha256"]
        delta = enforce.generate_delta(desc)
        audit = enforce.audit_delta(delta["patch"], desc)

        with tempfile.TemporaryDirectory() as td:
            binp = _build_fake_binary(Path(td) / "exsfd", delta["manifest"])
            scan = enforce.scan_binary(binp, delta["manifest"])

            # Clean admission (with and without binary_scan)
            adm = enforce.admit_fork(desc, pkg_hash, True, audit, scan)
            self.assertTrue(adm["admitted"], adm["reasons"])
            self.assertTrue(adm["ok"])
            self.assertEqual(adm["reasons"], [])
            self.assertEqual(adm["descriptor_hash"], delta["descriptor_hash"])

            adm_no_bin = enforce.admit_fork(desc, pkg_hash, True, audit, None)
            self.assertTrue(adm_no_bin["admitted"])

            # 1. Wrong package hash -> REFUSED
            bad_pkg = ("0" if pkg_hash[0] != "0" else "1") + pkg_hash[1:]
            res = enforce.admit_fork(desc, bad_pkg, True, audit, scan)
            self.assertFalse(res["admitted"])
            self.assertTrue(any("package_hash" in r for r in res["reasons"]))

            # 2. Unverified anchors (False AND non-bool truthy spoofs) -> REFUSED
            for bad_anc in (False, None, 1, "true"):
                res = enforce.admit_fork(desc, pkg_hash, bad_anc, audit, scan)  # type: ignore[arg-type]
                self.assertFalse(res["admitted"], f"anchors_verified={bad_anc!r} must be refused")

            # 3. Failed delta audit -> REFUSED
            bad_audit = enforce.audit_delta("not a patch", desc)
            res = enforce.admit_fork(desc, pkg_hash, True, bad_audit, scan)
            self.assertFalse(res["admitted"])
            self.assertTrue(any("delta_audit" in r for r in res["reasons"]))

            # 4. Cross-fork delta_audit replay (valid audit from Fork B passed for Fork A) -> REFUSED
            other_desc = _sample_v2_descriptor(ticker="OTHR", hrp="othr")
            other_delta = enforce.generate_delta(other_desc)
            other_audit = enforce.audit_delta(other_delta["patch"], other_desc)
            res = enforce.admit_fork(desc, pkg_hash, True, other_audit, scan)
            self.assertFalse(res["admitted"])
            self.assertTrue(any("delta_hash" in r for r in res["reasons"]), res["reasons"])

            # 5. Cross-fork binary_scan replay (valid binary from Fork B passed for Fork A) -> REFUSED
            other_bin = _build_fake_binary(Path(td) / "othrd", other_delta["manifest"])
            other_scan = enforce.scan_binary(other_bin, other_delta["manifest"])
            res = enforce.admit_fork(desc, pkg_hash, True, audit, other_scan)
            self.assertFalse(res["admitted"])
            self.assertTrue(any("binary_scan" in r for r in res["reasons"]), res["reasons"])

            # 6. Failed binary_scan -> REFUSED
            res = enforce.admit_fork(desc, pkg_hash, True, audit, {"ok": False, "violations": ["corrupted"]})
            self.assertFalse(res["admitted"])

            # 7. Invalid descriptor (premint=100) even with fake ok flags -> REFUSED
            bad_desc = _sample_v2_descriptor()
            bad_desc["issuance"]["premint"] = 100
            res = enforce.admit_fork(bad_desc, pkg_hash, True, {"ok": True, "violations": [], "delta_hash": "aa" * 32})
            self.assertFalse(res["admitted"])
            self.assertTrue(any("premint" in r for r in res["reasons"]))

            # 8. Forged binary_scan missing/empty descriptor_hash or delta_hash -> REFUSED (fail closed!)
            for forged_bs in (
                {"ok": True, "violations": []},
                {"ok": True, "violations": [], "descriptor_hash": "", "delta_hash": ""},
                {"ok": True, "violations": [], "descriptor_hash": delta["descriptor_hash"]},
                {"ok": True, "violations": [], "delta_hash": delta["delta_hash"]},
                {"ok": True, "violations": [], "descriptor_hash": "not-hex", "delta_hash": delta["delta_hash"]},
            ):
                res = enforce.admit_fork(desc, pkg_hash, True, audit, binary_scan=forged_bs)
                self.assertFalse(res["admitted"], f"forged binary_scan {forged_bs!r} must be refused")
                self.assertTrue(any("binary_scan" in r for r in res["reasons"]), res["reasons"])


class TestAdversarialAuditRegressions(unittest.TestCase):
    """Regression tests for verifier-crypto adversarial audit findings (#13)."""

    def test_cpp_injection_via_cross_mode_issuance_fields_rejected(self):
        # 1a. C++ injection via virtual_work in schedule mode
        inj = _sample_v2_descriptor()
        inj["issuance"]["virtual_work"] = '0";\ninline int backdoor_hook() { return 0; }\ninline constexpr std::string_view _x = "0'
        res = rules.validate_rules(inj)
        self.assertFalse(res["ok"], "virtual_work in schedule mode must be rejected")
        with self.assertRaises(enforce.EnforcementError):
            enforce.generate_delta(inj)
        adm = enforce.admit_fork(inj, base.PIN[2], True, {"ok": True, "violations": [], "delta_hash": "aa" * 32})
        self.assertFalse(adm["admitted"])

        # 1b. Non-int tail_reward in schedule mode rejected cleanly (no crash)
        bad_tr = _sample_v2_descriptor()
        bad_tr["issuance"]["tail_reward"] = "not_an_int"
        self.assertFalse(rules.validate_rules(bad_tr)["ok"])
        with self.assertRaises(enforce.EnforcementError):
            enforce.generate_delta(bad_tr)

        # 1c. Negative tail_reward in fun_curve mode with null curve fields rejected
        bad_fun_tr = _sample_v2_descriptor()
        bad_fun_tr["issuance"] = {
            "mode": "fun_curve",
            "premint": 0,
            "creator_fee_bps": 100,
            "initial_subsidy": None,
            "halving_interval": None,
            "max_supply": rules.MAX_MONEY,
            "virtual_work": None,
            "virtual_tokens": None,
            "graduation_tokens": None,
            "tail_reward": -999999999,
            "tail_halving_interval": None,
        }
        self.assertFalse(rules.validate_rules(bad_fun_tr)["ok"])

        # 1d. Schedule fields in fun_curve mode rejected
        bad_fun_sched = _sample_v2_descriptor()
        bad_fun_sched["issuance"] = {
            "mode": "fun_curve",
            "premint": 0,
            "creator_fee_bps": 100,
            "initial_subsidy": 50 * rules.COIN,
            "halving_interval": 210_000,
            "max_supply": rules.MAX_MONEY,
            "virtual_work": None,
            "virtual_tokens": None,
            "graduation_tokens": None,
            "tail_reward": None,
            "tail_halving_interval": None,
        }
        self.assertFalse(rules.validate_rules(bad_fun_sched)["ok"])

    def test_scan_binary_rejects_tampered_embedded_patch_sha256_files_extra_keys_and_delta_hash(self):
        desc = _sample_v2_descriptor()
        delta = enforce.generate_delta(desc)
        manifest = delta["manifest"]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 2a. Tamper embedded patch_sha256 and inject forbidden file into embedded files (sha256sums=None!)
            tampered_m = copy.deepcopy(manifest)
            tampered_m["patch_sha256"] = "00" * 32
            tampered_m["files"]["src/validation.cpp"] = "aa" * 32
            bin1 = _build_fake_binary(td_path / "tampered_files", tampered_m)
            res1 = enforce.scan_binary(bin1, manifest, sha256sums=None)
            self.assertFalse(res1["ok"])
            self.assertTrue(any("embedded" in v for v in res1["violations"]), res1["violations"])

            # 2b. Tamper embedded header_hashes only
            tampered_hh = copy.deepcopy(manifest)
            tampered_hh["header_hashes"]["src/kernel/fork_params_generated.h"] = "11" * 32
            bin2 = _build_fake_binary(td_path / "tampered_hh", tampered_hh)
            res2 = enforce.scan_binary(bin2, manifest, sha256sums=None)
            self.assertFalse(res2["ok"])

            # 2c. Inject an extra key into embedded manifest
            tampered_extra = copy.deepcopy(manifest)
            tampered_extra["backdoor"] = True
            bin3 = _build_fake_binary(td_path / "tampered_extra", tampered_extra)
            res3 = enforce.scan_binary(bin3, manifest, sha256sums=None)
            self.assertFalse(res3["ok"])
            self.assertTrue(any("extra keys" in v for v in res3["violations"]), res3["violations"])

            # 2d. Even if expected_manifest itself is tampered without recomputing delta_hash -> rejected!
            bad_exp = copy.deepcopy(manifest)
            bad_exp["patch_sha256"] = "00" * 32
            bin4 = _build_fake_binary(td_path / "bad_exp", bad_exp)
            res4 = enforce.scan_binary(bin4, bad_exp, sha256sums=None)
            self.assertFalse(res4["ok"])
            self.assertTrue(any("delta_hash" in v for v in res4["violations"]), res4["violations"])

    def test_case_insensitive_forbidden_mining_and_premint_keys_rejected(self):
        top_level_cases = [
            {"MINE": True},
            {"Auto_Approve": True},
            {"ARM_MINING": True},
            {"Gen": 1},
            {"PREMINT": 999999},
            {"Premine": 500},
            {"Genesis_Alloc": {"bc1qtest": 100}},
        ]
        for extra in top_level_cases:
            bad = _sample_v2_descriptor(**extra)
            res = rules.validate_rules(bad)
            self.assertFalse(res["ok"], f"case-variant top-level {extra!r} must be rejected")

            # Also test on legacy v3 launch file!
            legacy_bad = _load_launch("LANT-28a10291.json")
            legacy_bad.update(extra)
            res_leg = rules.validate_rules(legacy_bad)
            self.assertFalse(res_leg["ok"], f"legacy case-variant {extra!r} must be rejected")

        # Nested case variants in issuance, mining, hashfun_launch
        bad_iss = _sample_v2_descriptor()
        bad_iss["issuance"]["PREMINE"] = 100
        self.assertFalse(rules.validate_rules(bad_iss)["ok"])

        bad_iss2 = _sample_v2_descriptor()
        bad_iss2["issuance"]["PREMINT"] = 500
        self.assertFalse(rules.validate_rules(bad_iss2)["ok"])

        bad_mine = _sample_v2_descriptor()
        bad_mine["mining"]["ENABLED"] = True
        self.assertFalse(rules.validate_rules(bad_mine)["ok"])

        bad_hf = _sample_v2_descriptor()
        bad_hf["hashfun_launch"]["MINE"] = True
        self.assertFalse(rules.validate_rules(bad_hf)["ok"])

        bad_hf2 = _sample_v2_descriptor()
        bad_hf2["hashfun_launch"]["Premine"] = 1000
        self.assertFalse(rules.validate_rules(bad_hf2)["ok"])

    def test_scan_binary_overlong_sha256sums_string_fails_closed(self):
        desc = _sample_v2_descriptor()
        delta = enforce.generate_delta(desc)
        with tempfile.TemporaryDirectory() as td:
            binp = _build_fake_binary(Path(td) / "exsfd", delta["manifest"])
            # >255-char single-line string triggers ENAMETOOLONG on Path.is_file() in Python 3.10-3.12
            res = enforce.scan_binary(binp, delta["manifest"], sha256sums="not-a-valid-sha256sums-" * 20)
            self.assertFalse(res["ok"])
            self.assertTrue(any("sha256sums" in v for v in res["violations"]))

    def test_generate_delta_git_apply_and_cpp20_compile(self):
        self.assertIsNotNone(shutil.which("git"), "git required")
        lant = _load_launch("LANT-28a10291.json")
        v2 = _sample_v2_descriptor(name='Example "Quoted" Softfork')
        compiler = shutil.which("clang++") or shutil.which("g++")

        for desc in (lant, v2):
            delta = enforce.generate_delta(desc)
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
                (repo / "src" / "kernel").mkdir(parents=True)
                (repo / "src" / "script").mkdir(parents=True)
                (repo / "README.txt").write_text("inquisition-29.4 stub\n", encoding="utf-8")
                subprocess.run(["git", "add", "README.txt"], cwd=repo, check=True)
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"],
                    cwd=repo,
                    check=True,
                )
                patch_file = repo / "delta.patch"
                patch_file.write_text(delta["patch"], encoding="utf-8")
                chk = subprocess.run(
                    ["git", "apply", "--check", "--whitespace=error", str(patch_file)],
                    cwd=repo,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(chk.returncode, 0, chk.stderr)
                subprocess.run(["git", "apply", "--whitespace=error", str(patch_file)], cwd=repo, check=True)

                for rel, want_sha in delta["manifest"]["files"].items():
                    got_sha = hashlib.sha256((repo / rel).read_bytes()).hexdigest()
                    self.assertEqual(got_sha, want_sha, rel)

                if compiler:
                    emb = enforce.embed_manifest_bytes(delta["manifest"])
                    arr = ", ".join(str(b) for b in emb)
                    driver = repo / "check_headers.cpp"
                    driver.write_text(
                        '#include "src/kernel/fork_params_generated.h"\n'
                        '#include "src/script/op_success_fork_slots.h"\n'
                        f'static const unsigned char kManifest[] __attribute__((used)) = {{{arr}}};\n'
                        'static_assert(qwfork::params::FORK_PREMINT == 0);\n'
                        'static_assert(!qwfork::params::FORK_MINING_DEFAULT_ENABLED);\n'
                        'int main() { return (qwfork::params::FORK_TICKER.empty() || kManifest[0] != \'Q\') ? 1 : 0; }\n',
                        encoding="utf-8",
                    )
                    out_bin = repo / "fork_check_bin"
                    cc = subprocess.run(
                        [compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-I", str(repo), str(driver), "-o", str(out_bin)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(cc.returncode, 0, cc.stderr)
                    self.assertEqual(subprocess.run([str(out_bin)]).returncode, 0)
                    sha = hashlib.sha256(out_bin.read_bytes()).hexdigest()
                    scan_ok = enforce.scan_binary(out_bin, delta["manifest"], sha256sums=f"{sha}  {out_bin.name}\n")
                    self.assertTrue(scan_ok["ok"], scan_ok["violations"])
                    # 1-byte tamper in real compiled native binary -> rejected
                    raw_b = bytearray(out_bin.read_bytes())
                    raw_b[128] ^= 0x01
                    out_bin.write_bytes(bytes(raw_b))
                    scan_bad = enforce.scan_binary(out_bin, delta["manifest"], sha256sums=f"{sha}  {out_bin.name}\n")
                    self.assertFalse(scan_bad["ok"])


if __name__ == "__main__":
    unittest.main()
