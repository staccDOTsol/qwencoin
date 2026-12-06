"""Comprehensive unit & adversarial tests for sdk/qwfork/covenants.py and sdk/qwfork/interop.py.

Run with:
    python3 -m unittest tests/test_sdk_covenants_interop.py -v
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK_DIR = ROOT / "sdk"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from qwfork import covenants as C  # noqa: E402
from qwfork import interop as I  # noqa: E402


# Deterministic test-only secp256k1 key helper (NEVER used in production SDK code)
def _test_keypair(label: bytes) -> tuple[bytes, str]:
    sec = hashlib.sha256(b"qwfork-test-key:" + label).digest()
    d = int.from_bytes(sec, "big") % C._SECP_N
    pt = C._pmul(d, C._SECP_G)
    assert pt is not None
    return sec, pt[0].to_bytes(32, "big").hex()


def _test_bip340_sign(sec: bytes, msg: bytes) -> bytes:
    d0 = int.from_bytes(sec, "big")
    pt = C._pmul(d0, C._SECP_G)
    assert pt is not None
    d = d0 if (pt[1] & 1) == 0 else C._SECP_N - d0
    pub = pt[0].to_bytes(32, "big")
    aux = b"\x00" * 32
    t = (d ^ int.from_bytes(C.tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(C.tagged_hash("BIP0340/nonce", t + pub + msg), "big") % C._SECP_N
    R = C._pmul(k0, C._SECP_G)
    assert R is not None
    k = k0 if (R[1] & 1) == 0 else C._SECP_N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(C.tagged_hash("BIP0340/challenge", rx + pub + msg), "big") % C._SECP_N
    s = (k + e * d) % C._SECP_N
    return rx + s.to_bytes(32, "big")


def _load_all_launches() -> list[tuple[Path, dict]]:
    files = sorted((ROOT / "launches").glob("*.json"))
    assert len(files) >= 9, f"expected >= 9 launch files, found {len(files)}"
    return [(p, json.loads(p.read_text())) for p in files]


def _sample_v2_descriptor(
    ticker: str = "DEMO",
    name: str = "Demo Fork",
    inquisition: list[str] | None = None,
    activation_height: int = 1,
    premint: int = 0,
) -> dict:
    xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
    return {
        "sdk_version": 2,
        "name": name,
        "ticker": ticker,
        "hrp": ticker.lower(),
        "purpose": "test v2 fork descriptor",
        "base": {
            "inquisition_version": "29.4",
            "hashfun_pkg": "staccDOTsol/hashfun v0.2.0 8fdaefc6a69337b406b15a208f7f47f8074f55388e10c419dc88a101120d2194",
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
            "mode": "fun_curve",
            "premint": premint,
            "creator_fee_bps": 100,
            "virtual_work": 70_583_785_146,
            "virtual_tokens": 1_200_000_000_000_000,
            "graduation_tokens": 886_971_109_040_074,
            "tail_reward": 12_407_601,
            "tail_halving_interval": 12_614_400,
        },
        "opcodes": {
            "activation_height": activation_height,
            "inquisition": list(C.DEFAULT_INQUISITION_OPCODES) if inquisition is None else list(inquisition),
            "op_success_slots": [],
        },
        "anchors": {
            "btc": {
                "height": xau["btc_anchor_height"],
                "header": xau["btc_anchor_header"],
                "period_time": xau["btc_anchor_period_time"],
                "confs": xau["btc_confs"],
                "regtest": False,
            },
            "qwen": {
                "height": xau["qwen_anchor_height"],
                "header": xau["qwen_anchor_header"],
                "period_time": xau["qwen_anchor_period_time"],
                "confs": xau["qwen_confs"],
                "regtest": False,
            },
        },
        "network": {"p2p_port": None, "rpc_port": None, "magic": None, "seeds": []},
        "mining": {"enabled": False},
        "covenants": list(C.COVENANT_FAMILIES),
        "metadata": {"description": "test v2 fork", "website": "", "x": "", "telegram": ""},
        "hashfun_launch": {},
    }


class TestStdlibPurity(unittest.TestCase):
    def test_ast_only_stdlib_and_local_imports(self):
        stdlib = sys.stdlib_module_names
        for fname in ("covenants.py", "interop.py"):
            path = SDK_DIR / "qwfork" / fname
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib, f"{fname} imports non-stdlib module {alias.name!r}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        # Relative import within qwfork
                        self.assertIn(node.module or "", ("", "covenants", "interop"))
                    else:
                        top = (node.module or "").split(".")[0]
                        self.assertIn(top, stdlib, f"{fname} imports non-stdlib module {node.module!r}")

    def test_isolated_python_import(self):
        code = (
            f"import sys; sys.path.insert(0, {str(SDK_DIR)!r}); "
            "from qwfork import covenants, interop; "
            "assert len(covenants.list_covenants()) == 6; "
            "assert interop.QuoteFact and interop.RouteFact and interop.CounterpartyFact"
        )
        res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


class TestCovenantsAllFiveFamilies(unittest.TestCase):
    def setUp(self):
        self.sec_a, self.pub_a = _test_keypair(b"alice")
        self.sec_b, self.pub_b = _test_keypair(b"bob")
        self.sec_o, self.pub_o = _test_keypair(b"oracle")
        self.full_rules = _sample_v2_descriptor()

    def test_catalog_lists_all_five_families(self):
        cat = C.list_covenants()
        self.assertEqual([x["family"] for x in cat], list(C.COVENANT_FAMILIES))
        for item in cat:
            self.assertFalse(item["operator_key_present"])
            self.assertTrue(item["unsigned_only"])
            self.assertTrue(item["required_opcodes"])

    # 1. bonds_and_vouches
    def test_bond_exact_parity_with_graph_covenant_and_unspendable_burn(self):
        # Cross-check exact scripts, CTV hashes, merkle roots, and SPKs against vendor/test_framework
        vendor_dir = str(ROOT / "vendor")
        if vendor_dir not in sys.path:
            sys.path.insert(0, vendor_dir)
        from test_framework import key as tf_key, messages as tf_msg, script as tf_scr

        pid_b = bytes.fromhex(self.pub_a)
        own_b = bytes.fromhex(self.pub_b)
        amt, delay, fee = 250_000, 144, 1000

        def ref_tpl(outputs):
            tx = tf_msg.CTransaction()
            tx.version = 2
            tx.vin = [tf_msg.CTxIn(tf_msg.COutPoint(0, 0), nSequence=0xFFFFFFFD)]
            tx.vout = outputs
            return tx.get_standard_template_hash(0)

        burn_out = lambda v: tf_msg.CTxOut(v, tf_scr.CScript([tf_scr.OP_RETURN, b"qwg:slashed"]))
        ref_tb2 = ref_tpl([burn_out(amt - 2 * fee)])
        ref_s2 = tf_scr.taproot_construct(bytes.fromhex(tf_key.H_POINT), [
            ("withdraw", tf_scr.CScript([delay, tf_scr.OP_CHECKSEQUENCEVERIFY, tf_scr.OP_DROP, own_b, tf_scr.OP_CHECKSIG])),
            ("equiv", tf_scr.CScript([
                tf_scr.OP_SIZE, 8, tf_scr.OP_EQUALVERIFY, b"qwg/head", tf_scr.OP_SWAP, tf_scr.OP_CAT,
                tf_scr.OP_TUCK, tf_scr.OP_SWAP, tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY, tf_scr.OP_DUP, tf_scr.OP_TOALTSTACK, tf_scr.OP_CAT,
                tf_scr.OP_ROT, tf_scr.OP_SWAP, pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                tf_scr.OP_SWAP, tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY,
                tf_scr.OP_DUP, tf_scr.OP_FROMALTSTACK, tf_scr.OP_EQUAL, tf_scr.OP_NOT, tf_scr.OP_VERIFY,
                tf_scr.OP_CAT, pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                ref_tb2, tf_scr.OP_CHECKTEMPLATEVERIFY])),
            ("lie", tf_scr.CScript([
                tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY, tf_scr.OP_2DUP, tf_scr.OP_SWAP, tf_scr.OP_SHA256, tf_scr.OP_EQUAL, tf_scr.OP_NOT, tf_scr.OP_VERIFY,
                b"qwg/hash", tf_scr.OP_SWAP, tf_scr.OP_CAT, tf_scr.OP_SWAP, tf_scr.OP_CAT,
                pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                ref_tb2, tf_scr.OP_CHECKTEMPLATEVERIFY])),
        ])
        ref_tb1 = ref_tpl([burn_out(amt - fee)])
        ref_unb = ref_tpl([tf_msg.CTxOut(amt - fee, ref_s2.scriptPubKey)])
        ref_s1 = tf_scr.taproot_construct(bytes.fromhex(tf_key.H_POINT), [
            ("unbond", tf_scr.CScript([own_b, tf_scr.OP_CHECKSIGVERIFY, ref_unb, tf_scr.OP_CHECKTEMPLATEVERIFY])),
            ("equiv", tf_scr.CScript([
                tf_scr.OP_SIZE, 8, tf_scr.OP_EQUALVERIFY, b"qwg/head", tf_scr.OP_SWAP, tf_scr.OP_CAT,
                tf_scr.OP_TUCK, tf_scr.OP_SWAP, tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY, tf_scr.OP_DUP, tf_scr.OP_TOALTSTACK, tf_scr.OP_CAT,
                tf_scr.OP_ROT, tf_scr.OP_SWAP, pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                tf_scr.OP_SWAP, tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY,
                tf_scr.OP_DUP, tf_scr.OP_FROMALTSTACK, tf_scr.OP_EQUAL, tf_scr.OP_NOT, tf_scr.OP_VERIFY,
                tf_scr.OP_CAT, pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                ref_tb1, tf_scr.OP_CHECKTEMPLATEVERIFY])),
            ("lie", tf_scr.CScript([
                tf_scr.OP_SIZE, 32, tf_scr.OP_EQUALVERIFY, tf_scr.OP_2DUP, tf_scr.OP_SWAP, tf_scr.OP_SHA256, tf_scr.OP_EQUAL, tf_scr.OP_NOT, tf_scr.OP_VERIFY,
                b"qwg/hash", tf_scr.OP_SWAP, tf_scr.OP_CAT, tf_scr.OP_SWAP, tf_scr.OP_CAT,
                pid_b, tf_scr.OP_CHECKSIGFROMSTACK, tf_scr.OP_VERIFY,
                ref_tb1, tf_scr.OP_CHECKTEMPLATEVERIFY])),
        ])

        bond = C.compile_bond(
            pid_xonly=self.pub_a, own_xonly=self.pub_b, amount_sats=amt, delay_blocks=delay, fee_sats=fee,
            fork_rules=self.full_rules,
        )
        self.assertEqual(bond["script_pubkey"], bytes(ref_s1.scriptPubKey).hex())
        self.assertEqual(bond["merkle_root"], ref_s1.merkle_root.hex())
        self.assertEqual(bond["stage2"]["script_pubkey"], bytes(ref_s2.scriptPubKey).hex())
        self.assertEqual(bond["stage2"]["merkle_root"], ref_s2.merkle_root.hex())
        self.assertEqual(bond["internal_xonly"], C.NUMS_XONLY_HEX)
        self.assertFalse(bond["key_path_spendable"])
        self.assertTrue(bond["burn_policy"]["unspendable_op_return"])
        self.assertEqual(bond["burn_policy"]["slash_profit_sats"], 0)
        self.assertIsNone(bond["burn_policy"]["slash_recipient"])
        self.assertTrue(bond["burn_policy"]["burn_script_pubkey"].startswith("6a"))
        self.assertTrue(C.verify_covenant(bond, fork_rules=self.full_rules)["ok"])

        # Adversarial: forged burn policy paying a slasher instead of OP_RETURN must be rejected even with recomputed hash
        forged = copy.deepcopy(bond)
        forged["burn_policy"]["burn_script_pubkey"] = "5120" + self.pub_b
        body = {k: v for k, v in forged.items() if k != "commitment_hash"}
        forged["commitment_hash"] = C.canonical_hash(body)
        vr = C.verify_covenant(forged)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("unspendable_burn" in e for e in vr["errors"]))

    def test_vouch_separation_and_fault_proofs(self):
        vouch = C.compile_covenant(
            "bonds_and_vouches",
            {"kind": "vouch", "voucher_xonly": self.pub_a, "target_xonly": self.pub_b, "amount_sats": 150_000},
            fork_rules=self.full_rules,
        )
        self.assertEqual(vouch["kind"], "vouch")
        self.assertEqual(vouch["voucher_xonly"], self.pub_a)
        self.assertEqual(vouch["target_xonly"], self.pub_b)
        self.assertEqual(vouch["record_separation"]["this_record"], "vouch")
        self.assertTrue(C.verify_covenant(vouch, fork_rules=self.full_rules)["ok"])

        # Self-vouch rejected
        with self.assertRaises(C.CovenantError):
            C.compile_vouch(voucher_xonly=self.pub_a, target_xonly=self.pub_a)
        # Conflating post into bond/vouch rejected
        with self.assertRaises(C.CovenantError):
            C.compile_bond(pid_xonly=self.pub_a, op="post")
        with self.assertRaises(C.CovenantError):
            C.compile_vouch(voucher_xonly=self.pub_a, target_xonly=self.pub_b, op="post")

        # Real BIP340 equivocation fault proof
        ra = hashlib.sha256(b"root-a").digest()
        rb = hashlib.sha256(b"root-b").digest()
        sig_a = _test_bip340_sign(self.sec_a, C.head_msg_bytes(42, ra))
        sig_b = _test_bip340_sign(self.sec_a, C.head_msg_bytes(42, rb))
        eq = C.verify_equivocation_proof(
            pid_xonly=self.pub_a, epoch=42,
            root_a=ra.hex(), sig_a=sig_a.hex(),
            root_b=rb.hex(), sig_b=sig_b.hex(),
        )
        self.assertTrue(eq["ok"] and eq["slashable"])
        # Same root is NOT an equivocation
        eq_same = C.verify_equivocation_proof(
            pid_xonly=self.pub_a, epoch=42,
            root_a=ra.hex(), sig_a=sig_a.hex(),
            root_b=ra.hex(), sig_b=sig_a.hex(),
        )
        self.assertFalse(eq_same["ok"])

        # Real BIP340 false-hash-attestation ("lie") proof
        x = b"block-header-sample"
        y_true = hashlib.sha256(x).digest()
        y_false = hashlib.sha256(b"wrong").digest()
        sig_lie = _test_bip340_sign(self.sec_a, C.hash_msg_bytes(x, y_false))
        sig_truth = _test_bip340_sign(self.sec_a, C.hash_msg_bytes(x, y_true))
        self.assertTrue(C.verify_lie_proof(pid_xonly=self.pub_a, x_hex=x.hex(), y_hex=y_false.hex(), sig=sig_lie.hex())["slashable"])
        self.assertFalse(C.verify_lie_proof(pid_xonly=self.pub_a, x_hex=x.hex(), y_hex=y_true.hex(), sig=sig_truth.hex())["slashable"])

    # 2. launches
    def test_launch_covenants_for_all_existing_launches_and_zero_premint(self):
        for path, desc in _load_all_launches():
            cov = C.compile_covenant("launches", {"descriptor": desc, "drawn_holder_xonly": self.pub_a}, fork_rules=desc)
            self.assertEqual(cov["family"], "launches", path.name)
            self.assertEqual(cov["premint"], 0)
            self.assertTrue(cov["zero_premint_enforced"])
            self.assertFalse(cov["operator_key_present"])
            self.assertTrue(cov["unsigned_only"])
            vr = C.verify_covenant(cov, fork_rules=desc)
            self.assertTrue(vr["ok"], (path.name, vr))

        # Nonzero premint MUST be rejected
        bad_v2 = _sample_v2_descriptor(premint=100_000)
        with self.assertRaisesRegex(C.CovenantError, "premint"):
            C.compile_launch(bad_v2)

    # 3. perps
    def test_perp_exact_parity_with_covenant_perp_and_funding_margin_replay(self):
        tools_dir = str(ROOT / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import covenant_perp as CP

        l_addr = C.segwit_encode("bc", 1, bytes.fromhex(self.pub_a))
        s_addr = C.segwit_encode("bc", 1, bytes.fromhex(self.pub_b))
        ref = CP.build_covenant_perp_contract(
            contract_id="cperp-parity-1",
            symbol="XAU-USD-PERP",
            asset="QWEN",
            long_xonly_hex=self.pub_a,
            short_xonly_hex=self.pub_b,
            long_payout_addr=l_addr,
            short_payout_addr=s_addr,
            oracle_xonly_hex=self.pub_o,
            long_collateral_sats=50_000_000,
            short_collateral_sats=50_000_000,
            entry_price_int=365_000,
            leverage=10,
            fee_sats=10_000,
            csv_blocks=144,
            num_buckets=9,
        )
        perp = C.compile_covenant(
            "perps",
            {
                "contract_id": "cperp-parity-1",
                "symbol": "XAU-USD-PERP",
                "asset": "QWEN",
                "long_xonly": self.pub_a,
                "short_xonly": self.pub_b,
                "long_payout_addr": l_addr,
                "short_payout_addr": s_addr,
                "oracle_xonly": self.pub_o,
                "long_collateral_sats": 50_000_000,
                "short_collateral_sats": 50_000_000,
                "entry_price_int": 365_000,
                "leverage": 10,
                "fee_sats": 10_000,
                "csv_blocks": 144,
                "num_buckets": 9,
                "funding_rate_bps": 12,
            },
            fork_rules=self.full_rules,
        )
        self.assertEqual(perp["address"], ref["address"])
        self.assertEqual(perp["script_pubkey"], ref["script_pubkey"])
        self.assertEqual(perp["merkle_root"], ref["merkle_root"])
        self.assertEqual(perp["internal_xonly"], ref["internal_xonly"])
        self.assertEqual(perp["leaf0_mutual_refund"]["script_hex"], ref["leaf0_mutual_refund"]["script_hex"])
        self.assertEqual(perp["leaf1_coop_2of2"]["script_hex"], ref["leaf1_coop_2of2"]["script_hex"])
        for i in range(9):
            self.assertEqual(perp["outcome_leaves"][i]["script_hex"], ref["outcome_leaves"][i]["script_hex"])
            self.assertEqual(perp["outcome_leaves"][i]["control_block_hex"], ref["outcome_leaves"][i]["control_block_hex"])
        self.assertFalse(perp["operator_key_present"])
        self.assertTrue(C.verify_covenant(perp, fork_rules=self.full_rules)["ok"])

        # Passing an operator key MUST be rejected
        with self.assertRaisesRegex(C.CovenantError, "operator"):
            C.compile_perp(
                contract_id="bad", symbol="BTC-USD-PERP",
                long_xonly=self.pub_a, short_xonly=self.pub_b, oracle_xonly=self.pub_o,
                operator_key=self.pub_o,
            )

        # Replayable funding & margin liquidation check
        fm_liq = C.compute_perp_funding_margin(
            long_collateral_sats=10_000_000, short_collateral_sats=10_000_000,
            entry_price_int=100_000, mark_price_int=92_000, leverage=10, funding_rate_bps=5,
        )
        self.assertTrue(fm_liq["conservation_ok"])
        self.assertTrue(fm_liq["long_liquidatable"])
        self.assertFalse(fm_liq["short_liquidatable"])

        # Tampering with an outcome leaf payout breaks verify_covenant
        tampered = copy.deepcopy(perp)
        tampered["leaves"][2]["long_payout_sats"] = 12345
        vr = C.verify_covenant(tampered)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("commitment_hash" in e for e in vr["errors"]))
        self.assertTrue(any("csfs_ctv_outcome_tree" in e for e in vr["errors"]))

    # 4. swaps
    def test_swap_covenant_cltv_csv_preimage_and_nash_safety(self):
        secret = hashlib.sha256(b"atomic-swap-secret").digest()
        secret_hash = hashlib.sha256(secret).hexdigest()

        for mode in ("cltv", "csv"):
            for sm in ("taproot", "p2wsh", "p2sh"):
                sw = C.compile_covenant(
                    "swaps",
                    {
                        "secret_hash": secret_hash,
                        "initiator_xonly": self.pub_a,
                        "responder_xonly": self.pub_b,
                        "timelock_a": 144,
                        "timelock_b": 72,
                        "initiator_hrp": "xau",
                        "responder_hrp": "lant",
                        "timelock_mode": mode,
                        "script_mode": sm,
                    },
                    fork_rules=self.full_rules,
                )
                self.assertTrue(C.verify_covenant(sw, fork_rules=self.full_rules)["ok"], (mode, sm))
                self.assertEqual(sw["initiator_leg"]["secret_hash"], secret_hash)
                self.assertEqual(sw["responder_leg"]["secret_hash"], secret_hash)

        # Nash safety violation (timelock_a <= timelock_b) MUST raise
        with self.assertRaisesRegex(C.CovenantError, "Nash"):
            C.compile_swap(
                secret_hash=secret_hash, initiator_xonly=self.pub_a, responder_xonly=self.pub_b,
                timelock_a=72, timelock_b=72,
            )

        # Secret preimage verification
        self.assertTrue(C.verify_htlc_preimage(secret.hex(), secret_hash)["ok"])
        self.assertFalse(C.verify_htlc_preimage((b"\x00" * 32).hex(), secret_hash)["ok"])
        self.assertFalse(C.verify_htlc_preimage((b"\x01" * 31).hex(), secret_hash)["ok"])

    # 5. pegs
    def test_peg_covenants_all_sovereign_pegs_and_anchor_binding(self):
        peg_tickers = {"XAU", "XAG", "XPT", "XPD", "XCU", "USD", "JPY", "CNY"}
        seen = set()
        for path, desc in _load_all_launches():
            if desc["ticker"] not in peg_tickers:
                continue
            seen.add(desc["ticker"])
            peg = C.compile_covenant(
                "pegs",
                {
                    "descriptor": desc,
                    "oracle_xonly": self.pub_o,
                    "holder_xonly": self.pub_a,
                    "rate_sats_per_unit": 3_500_000,
                    "collateral_sats": 1_000_000,
                },
                fork_rules=desc,
            )
            self.assertEqual(peg["internal_xonly"], C.NUMS_XONLY_HEX)
            self.assertFalse(peg["operator_key_present"])
            self.assertTrue(C.verify_covenant(peg, fork_rules=desc)["ok"], path.name)
        self.assertEqual(seen, peg_tickers)

        # Changing BTC or QWEN anchor hash MUST change the peg Taproot output key
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        peg1 = C.compile_peg(descriptor=xau, oracle_xonly=self.pub_o, holder_xonly=self.pub_a)
        peg2 = C.compile_peg(
            descriptor=xau, oracle_xonly=self.pub_o, holder_xonly=self.pub_a,
            btc_anchor_hash="11" * 32,
        )
        self.assertNotEqual(peg1["output_xonly"], peg2["output_xonly"])
        self.assertNotEqual(peg1["leaves"][0]["attestation_msg"], peg2["leaves"][0]["attestation_msg"])

        # Opaque operator key forbidden
        with self.assertRaisesRegex(C.CovenantError, "operator"):
            C.compile_peg(descriptor=xau, oracle_xonly=self.pub_o, holder_xonly=self.pub_a, operator_xonly=self.pub_b)

    # Opcode compatibility rejection
    def test_opcode_mismatch_rejection_across_families(self):
        no_csfs = _sample_v2_descriptor(inquisition=["OP_CTV", "OP_CAT"])
        no_ctv = _sample_v2_descriptor(inquisition=["OP_CSFS", "OP_CAT"])
        no_cat = _sample_v2_descriptor(inquisition=["OP_CSFS", "OP_CTV"])
        future_act = _sample_v2_descriptor(activation_height=100)
        no_sha256 = {**_sample_v2_descriptor(), "disabled_opcodes": ["OP_SHA256"]}

        # Perps rejected if OP_CSFS or OP_CTV inactive or activation height not yet reached
        for ruleset, missing_op in ((no_csfs, "OP_CSFS"), (no_ctv, "OP_CTV"), (future_act, "OP_CSFS")):
            compat = C.check_compatibility("perps", ruleset, height=1)
            self.assertFalse(compat["compatible"])
            self.assertIn(missing_op, compat["missing_opcodes"])
            with self.assertRaises(C.IncompatibleForkError):
                C.compile_covenant(
                    "perps",
                    {
                        "contract_id": "rej-1", "symbol": "BTC-USD-PERP",
                        "long_xonly": self.pub_a, "short_xonly": self.pub_b, "oracle_xonly": self.pub_o,
                    },
                    fork_rules=ruleset,
                    height=1,
                )

        # At height=100, future_act activates Inquisition opcodes and allows perps!
        self.assertTrue(C.check_compatibility("perps", future_act, height=100)["compatible"])

        # Bonds/vouches require OP_CAT + OP_CSFS + OP_CTV
        self.assertFalse(C.check_compatibility("bonds_and_vouches", no_cat)["compatible"])
        with self.assertRaises(C.IncompatibleForkError):
            C.compile_bond(pid_xonly=self.pub_a, fork_rules=no_cat)

        # Pegs require OP_CSFS + OP_CTV
        self.assertFalse(C.check_compatibility("pegs", no_csfs)["compatible"])
        self.assertFalse(C.check_compatibility("pegs", no_ctv)["compatible"])

        # Launches require OP_CTV (compatible on no_csfs, rejected on no_ctv)
        self.assertTrue(C.check_compatibility("launches", no_csfs)["compatible"])
        self.assertFalse(C.check_compatibility("launches", no_ctv)["compatible"])

        # Swaps work without OP_CSFS/OP_CTV, but rejected if OP_SHA256 disabled
        self.assertTrue(C.check_compatibility("swaps", no_csfs)["compatible"])
        self.assertTrue(C.check_compatibility("swaps", no_ctv)["compatible"])
        self.assertFalse(C.check_compatibility("swaps", no_sha256)["compatible"])
        with self.assertRaises(C.IncompatibleForkError):
            C.compile_swap(
                secret_hash="aa" * 32, initiator_xonly=self.pub_a, responder_xonly=self.pub_b,
                fork_rules=no_sha256,
            )

        # verify_covenant catches incompatibility when checked against a restricted fork
        perp = C.compile_perp(
            contract_id="v-1", symbol="BTC-USD-PERP",
            long_xonly=self.pub_a, short_xonly=self.pub_b, oracle_xonly=self.pub_o,
        )
        vr = C.verify_covenant(perp, fork_rules=no_csfs)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("fork_compatibility" in e for e in vr["errors"]))


class TestInteropLayer(unittest.TestCase):
    def setUp(self):
        _, self.pub_a = _test_keypair(b"swap-init")
        _, self.pub_b = _test_keypair(b"swap-resp")

    def test_anchor_bundle_all_launches_and_tamper_detection(self):
        for path, desc in _load_all_launches():
            bundle = I.build_anchor_bundle(desc)
            vr = I.verify_anchor_bundle(bundle)
            self.assertTrue(vr["ok"], (path.name, vr))
            self.assertTrue(vr["btc"]["pow_ok"])
            self.assertTrue(vr["qwen"]["pow_ok"])

        # Mock RPC verification: exact match passes, mismatch fails
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        bundle = I.build_anchor_bundle(xau)

        class MockRPC:
            def __init__(self, height, bhash, hdr):
                self._h, self._bh, self._hdr = height, bhash, hdr

            def getblockhash(self, h):
                assert h == self._h
                return self._bh

            def getblockheader(self, bh, verbose=True):
                assert bh == self._bh and not verbose
                return self._hdr

        ok_btc = MockRPC(bundle["btc"]["height"], bundle["btc"]["block_hash"], bundle["btc"]["header"])
        ok_qwen = MockRPC(bundle["qwen"]["height"], bundle["qwen"]["block_hash"], bundle["qwen"]["header"])
        self.assertTrue(I.verify_anchor_bundle(bundle, btc_rpc=ok_btc, qwen_rpc=ok_qwen)["ok"])

        bad_btc = MockRPC(bundle["btc"]["height"], "00" * 32, bundle["btc"]["header"])
        self.assertFalse(I.verify_anchor_bundle(bundle, btc_rpc=bad_btc, qwen_rpc=ok_qwen)["ok"])

        # Tampered 1-byte BTC header fails PoW & hash
        tampered = copy.deepcopy(bundle)
        raw = bytearray.fromhex(tampered["btc"]["header"])
        raw[-1] ^= 0x01
        tampered["btc"]["header"] = raw.hex()
        vr_bad = I.verify_anchor_bundle(tampered)
        self.assertFalse(vr_bad["ok"])
        self.assertFalse(vr_bad["btc"]["ok"])

        # Single-chain anchor bundle (missing qwen) fails
        single = copy.deepcopy(bundle)
        del single["qwen"]
        self.assertFalse(I.verify_anchor_bundle(single)["ok"])

    def test_htlc_tier_classifier_all_tiers(self):
        full_inq = _sample_v2_descriptor()
        t_full = I.classify_htlc_tier(full_inq)
        self.assertEqual((t_full["tier"], t_full["radar_tier"]), ("TAPROOT+CSFS+CTV", "P2WSH"))
        self.assertTrue(t_full["segwit"] and t_full["taproot"] and t_full["covenants"])

        tr_only = _sample_v2_descriptor(inquisition=[])
        t_tr = I.classify_htlc_tier(tr_only)
        self.assertEqual((t_tr["tier"], t_tr["radar_tier"]), ("TAPROOT-HTLC", "P2WSH"))
        self.assertTrue(t_tr["taproot"] and not t_tr["covenants"])

        sw_only = {"ticker": "LTC", "segwit": True, "taproot": False}
        t_sw = I.classify_htlc_tier(sw_only)
        self.assertEqual((t_sw["tier"], t_sw["radar_tier"]), ("SEGWIT-HTLC", "P2WSH"))
        self.assertTrue(t_sw["segwit"] and not t_sw["taproot"])

        legacy = {"ticker": "DOGE", "segwit": False, "taproot": False}
        t_leg = I.classify_htlc_tier(legacy)
        self.assertEqual((t_leg["tier"], t_leg["radar_tier"]), ("LEGACY-HTLC", "P2SH"))
        self.assertFalse(t_leg["segwit"])

        forkid = {"ticker": "BCH"}
        t_fk = I.classify_htlc_tier(forkid)
        self.assertEqual((t_fk["tier"], t_fk["radar_tier"]), ("LEGACY-FORKID-HTLC", "P2SH-FORKID"))

        non_htlc = {"ticker": "NOHTLC", "htlc_enabled": False}
        t_no = I.classify_htlc_tier(non_htlc)
        self.assertEqual((t_no["tier"], t_no["radar_tier"]), ("NON-HTLC", "NON-HTLC"))
        self.assertFalse(t_no["swappable"])

    def test_radar_entries_for_all_launches_and_validation(self):
        entries = []
        for path, desc in _load_all_launches():
            anchors = I.build_anchor_bundle(desc)
            tier = I.classify_htlc_tier(desc)
            entry = I.build_radar_entry(desc, anchors=anchors, htlc_tier=tier)
            vr = I.validate_radar_entry(entry)
            self.assertTrue(vr["ok"], (path.name, vr))
            # Launch ID prefix must match real launches/<TICKER>-<8HEX>.json filename!
            self.assertEqual(entry["launch_id"][:8], path.stem.split("-")[1])
            self.assertEqual(entry["htlc_tier"], "P2WSH")
            self.assertEqual(entry["sdk_htlc_tier"], "TAPROOT+CSFS+CTV")
            self.assertFalse(entry["live"])  # honest default: offline descriptor is not claimed live
            entries.append(entry)

        snap = I.build_superchain_snapshot(entries, updated=1_800_000_000)
        self.assertEqual(snap["total_tracked"], len(entries))
        self.assertEqual(snap["live_count"], 0)
        # Exact 12 top-level keys & 23 per-chain keys matching live https://aichat.fyi/graph/superchain.json
        expected_top = {
            "btc_auxpow", "chains", "github_stealth", "live_count", "offline_count",
            "scan_sec", "sha256_live", "sha256_total", "sources", "total_tracked",
            "updated", "utxo_live",
        }
        expected_chain = {
            "algo", "auxpow", "blocks_24h", "category", "explorer", "hashrate",
            "hashrate_str", "height", "hrp", "htlc_tier", "is_sha256", "live",
            "magic", "method", "name", "peer", "port", "rtt_ms", "safe_confs",
            "segwit", "sources", "subver", "ticker",
        }
        self.assertEqual(set(snap.keys()), expected_top)
        for ent in entries:
            self.assertTrue(expected_chain.issubset(set(ent.keys())))

        # Tampered radar entry rejected (segwit=False with P2WSH, or altered anchor hash)
        bad = copy.deepcopy(entries[0])
        bad["segwit"] = False
        self.assertFalse(I.validate_radar_entry(bad)["ok"])
        bad2 = copy.deepcopy(entries[0])
        bad2["anchors"]["btc"]["block_hash"] = "ff" * 32
        self.assertFalse(I.validate_radar_entry(bad2)["ok"])

    def test_cross_fork_swap_planner_all_pairs_and_mixed_tiers(self):
        launches = _load_all_launches()
        # Every pair of existing launches is cross-fork swappable
        for i in range(len(launches)):
            for j in range(i + 1, len(launches)):
                plan = I.plan_cross_fork_swap(
                    launches[i][1], launches[j][1], Decimal("0.025"),
                    initiator_pub=self.pub_a, responder_pub=self.pub_b,
                )
                self.assertTrue(plan["ok"] and plan["swappable"] and plan["unsigned_only"])
                self.assertFalse(plan["operator_key_present"])
                self.assertEqual(plan["amount_btc_sats"], 2_500_000)
                self.assertTrue(C.verify_covenant(plan["htlc_swap"])["ok"])
                self.assertTrue(I.verify_trade_record(plan["trade_record"])["ok"])

        # Mixed-tier swap: Taproot+CSFS+CTV fork <-> Legacy P2SH-FORKID chain downgrades cleanly to p2sh
        xau = launches[0][1]
        bch = {"ticker": "BCH", "name": "Bitcoin Cash", "hrp": "bitcoincash", "safe_confs": 6}
        mixed = I.plan_cross_fork_swap(
            xau, bch, 0.01,
            initiator_pub=self.pub_a, responder_pub=self.pub_b,
            price_b_sats_per_unit=500_000,
        )
        self.assertEqual(mixed["script_mode"], "p2sh")
        self.assertEqual(mixed["route"]["dest_htlc_tier"], "P2SH-FORKID")
        self.assertTrue(I.verify_trade_record(mixed["trade_record"])["ok"])

        # Swapping with a NON-HTLC chain MUST be rejected
        non_htlc = {"ticker": "DEAD", "htlc_enabled": False}
        with self.assertRaisesRegex(I.InteropError, "NON-HTLC"):
            I.plan_cross_fork_swap(xau, non_htlc, 0.01, initiator_pub=self.pub_a, responder_pub=self.pub_b)

        # Swapping a fork with itself MUST be rejected
        with self.assertRaises(I.InteropError):
            I.plan_cross_fork_swap(xau, xau, 0.01, initiator_pub=self.pub_a, responder_pub=self.pub_b)

    def test_strict_three_fact_separation_and_btc_unit_of_account(self):
        quote = I.btc_quote_from_rate("XAU", Decimal("0.035"), amount_units=2 * I.COIN, source="oracle:pyth", timestamp=1795811759)
        route = I.RouteFact(
            source_fork="XAU", dest_fork="LANT", hops=("XAU", "LANT"),
            settlement_mechanism="HTLC-TAPROOT", source_htlc_tier="P2WSH", dest_htlc_tier="P2WSH",
            initiator_timelock=144, responder_timelock=72,
        )
        cp = I.CounterpartyFact(
            pubkey_hex=self.pub_b, role="maker", identity_status="bonded",
            bond_sats=500_000, vouch_sats=100_000, settlement_status="quoted",
        )
        rec = I.make_trade_record(quote, route, cp)
        self.assertEqual(rec["unit_of_account"], "BTC")
        self.assertEqual(rec["price"]["notional_btc_sats"], 7_000_000)
        self.assertEqual(set(("price", "route", "counterparty")) & set(rec), {"price", "route", "counterparty"})
        self.assertTrue(I.verify_trade_record(rec)["ok"])

        # Non-BTC unit of account rejected
        with self.assertRaisesRegex(I.InteropError, "BTC"):
            I.QuoteFact(base_ticker="XAU", price_sats_per_unit=3_500_000, quote_ticker="USD")

        # Claiming settled trade with no counterparty rejected
        with self.assertRaisesRegex(I.InteropError, "counterparty"):
            I.CounterpartyFact(pubkey_hex="", role="none", identity_status="unmatched", settlement_status="settled")

        # Adversarial: contaminating price fact with counterparty or route keys fails verification
        contam = copy.deepcopy(rec)
        contam["price"]["pubkey_hex"] = self.pub_b
        self.assertFalse(I.verify_trade_record(contam)["ok"])

        # Adversarial: flattening price into top-level record fails verification
        flat = copy.deepcopy(rec)
        flat["price_sats_per_unit"] = 3_500_000
        self.assertFalse(I.verify_trade_record(flat)["ok"])

        # Adversarial: 1-satoshi price tamper fails verification
        tamp = copy.deepcopy(rec)
        tamp["price"]["price_sats_per_unit"] += 1
        vr_t = I.verify_trade_record(tamp)
        self.assertFalse(vr_t["ok"])
        self.assertTrue(any("btc_unit_of_account" in e for e in vr_t["errors"]))
        self.assertTrue(any("replay_hashes" in e for e in vr_t["errors"]))

        # Adversarial: claiming is_fill=True with unmatched counterparty fails verification
        unmatched_cp = I.CounterpartyFact(pubkey_hex="", role="none", identity_status="unmatched", settlement_status="unmatched")
        fake_fill = I.QuoteFact(base_ticker="XAU", price_sats_per_unit=3_500_000, is_fill=True)
        bad_rec = I.make_trade_record(fake_fill, route, unmatched_cp)
        vr_fill = I.verify_trade_record(bad_rec)
        self.assertFalse(vr_fill["ok"])
        self.assertTrue(any("counterparty_honesty" in e for e in vr_fill["errors"]))

        # Adversarial: smuggling renamed counterparty key into price fact AND recomputing hashes still fails closed
        smuggled = copy.deepcopy(rec)
        smuggled["price"]["hidden_maker"] = self.pub_b
        p_body = {k: v for k, v in smuggled["price"].items() if k != "fact_hash"}
        smuggled["price"]["fact_hash"] = C.canonical_hash(p_body)
        smuggled["fact_hashes"]["price"] = smuggled["price"]["fact_hash"]
        r_body = {k: v for k, v in smuggled.items() if k != "record_hash"}
        smuggled["record_hash"] = C.canonical_hash(r_body)
        vr_smug = I.verify_trade_record(smuggled)
        self.assertFalse(vr_smug["ok"])
        self.assertTrue(any("no_fact_contamination" in e for e in vr_smug["errors"]))

        # Adversarial: bool passed where strict integer is required MUST fail closed
        with self.assertRaises(I.InteropError):
            I.QuoteFact(base_ticker="XAU", price_sats_per_unit=True)
        with self.assertRaises(C.CovenantError):
            C.compile_bond(pid_xonly=self.pub_a, amount_sats=True)
        with self.assertRaises(C.CovenantError):
            C.compile_perp(
                contract_id="bad2", symbol="BTC-USD-PERP",
                long_xonly=self.pub_a, short_xonly=self.pub_b, oracle_xonly=self.pub_b,
                OPERATOR_KEY=self.pub_b,
            )

        # Adversarial: duplicate BTC & QWEN header reused as both anchors fails verify_anchor_bundle
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        dup = I.build_anchor_bundle(xau)
        dup["qwen"] = copy.deepcopy(dup["btc"])
        dup["qwen"]["chain"] = "qwencoin"
        dup["bundle_hash"] = C.canonical_hash({k: v for k, v in dup.items() if k != "bundle_hash"})
        self.assertFalse(I.verify_anchor_bundle(dup)["ok"])


class TestAdversarialAuditRegressions(unittest.TestCase):
    """Regression suite covering every defect identified in adversarial audit #21."""

    def setUp(self):
        _, self.pub_a = _test_keypair(b"reg-alice")
        _, self.pub_b = _test_keypair(b"reg-bob")
        _, self.pub_o = _test_keypair(b"reg-oracle")
        _, self.pub_evil = _test_keypair(b"reg-evil-operator")

    def test_defect1_hidden_and_extra_backdoor_taproot_leaf_rejected(self):
        bond = C.compile_bond(pid_xonly=self.pub_a, own_xonly=self.pub_a, amount_sats=200_000)
        evil_script = C.push_bytes(bytes.fromhex(self.pub_evil)) + bytes([C.OP_CHECKSIG])

        # Build a 4-leaf Taproot tree hiding a 4th <evil_operator> OP_CHECKSIG leaf
        leaves_4 = [
            {"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])}
            for lf in bond["leaves"]
        ] + [{"name": "evil_backdoor", "role": "operator-steal", "script": evil_script}]
        evil_tree = C.build_taproot_tree(C.NUMS_XONLY, leaves_4, hrp="bc")

        # 1a: Keeping all 4 leaves visible must fail exact leaf-count/name check
        forged_4 = copy.deepcopy(bond)
        for k in ("internal_xonly", "output_xonly", "output_parity", "merkle_root", "script_pubkey", "address", "leaves"):
            forged_4[k] = evil_tree[k]
        forged_4["stage1"] = evil_tree
        forged_4["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_4.items() if k != "commitment_hash"})
        vr4 = C.verify_covenant(forged_4)
        self.assertFalse(vr4["ok"])
        self.assertTrue(any("exact_bond_leaves" in e for e in vr4["errors"]))

        # 1b: Stripping the 4th backdoor leaf while keeping the 3 honest 2-hop control blocks must fail tree reconstruction!
        stripped_tree = copy.deepcopy(evil_tree)
        stripped_tree["leaves"] = evil_tree["leaves"][:3]
        tree_errs = C.verify_taproot_tree(stripped_tree)
        self.assertTrue(tree_errs, "verify_taproot_tree must detect hidden omitted leaf")

        forged_hidden = copy.deepcopy(bond)
        for k in ("internal_xonly", "output_xonly", "output_parity", "merkle_root", "script_pubkey", "address", "leaves"):
            forged_hidden[k] = stripped_tree[k]
        forged_hidden["stage1"] = stripped_tree
        forged_hidden["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_hidden.items() if k != "commitment_hash"})
        vr_hid = C.verify_covenant(forged_hidden)
        self.assertFalse(vr_hid["ok"])
        self.assertTrue(any("taproot_tree" in e for e in vr_hid["errors"]))

        # Extra backdoor leaf on launch & peg also rejected
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        peg = C.compile_peg(descriptor=xau, oracle_xonly=self.pub_o, holder_xonly=self.pub_a)
        peg_4 = C.build_taproot_tree(
            C.NUMS_XONLY,
            [{"name": lf["name"], "role": lf["role"], "script": bytes.fromhex(lf["script_hex"])} for lf in peg["leaves"]]
            + [{"name": "evil", "role": "steal", "script": evil_script}],
            hrp=peg["hrp"],
        )
        forged_peg = copy.deepcopy(peg)
        for k in ("output_xonly", "output_parity", "merkle_root", "script_pubkey", "address", "leaves"):
            forged_peg[k] = peg_4[k]
        forged_peg["commitment_hash"] = C.canonical_hash({k: v for k, v in forged_peg.items() if k != "commitment_hash"})
        self.assertFalse(C.verify_covenant(forged_peg)["ok"])

    def test_defect2_perp_and_peg_payout_redirect_to_attacker_rejected(self):
        l_addr = C.segwit_encode("bc", 1, bytes.fromhex(self.pub_a))
        s_addr = C.segwit_encode("bc", 1, bytes.fromhex(self.pub_b))
        evil_addr = C.segwit_encode("bc", 1, bytes.fromhex(self.pub_evil))
        evil_spk = C.address_to_spk(evil_addr)

        # Forged perp redirecting mutual refund & LONG_LIQ payout to evil_addr with valid CTV + Taproot tree
        perp = C.compile_perp(
            contract_id="p-redir", symbol="BTC-USD-PERP", asset="QWEN",
            long_xonly=self.pub_a, short_xonly=self.pub_b,
            long_payout_addr=l_addr, short_payout_addr=s_addr,
            oracle_xonly=self.pub_o,
            long_collateral_sats=50_000_000, short_collateral_sats=50_000_000,
            entry_price_int=100_000, leverage=10, fee_sats=10_000, csv_blocks=144, num_buckets=5,
        )
        forged = copy.deepcopy(perp)
        net_pot = forged["net_pot_sats"]
        # Redirect Leaf 0 refund and Leaf 2 (LONG_LIQ) to evil_addr and re-derive CTV, scripts, tree, commitment_hash
        forged_leaves = []
        ctv_ref_evil = C.compute_ctv_hash(outputs=[(evil_spk, net_pot)], sequences=[144], input_index=0)
        l0 = copy.deepcopy(forged["leaves"][0])
        l0["outputs_spec"] = [{"addr": evil_addr, "sats": net_pot}]
        l0["ctv_hash"] = ctv_ref_evil.hex()
        l0["script"] = C._leaf_csv_ctv_refund(144, ctv_ref_evil)
        forged_leaves.append({k: v for k, v in l0.items() if k not in ("script_hex", "leaf_hash", "control_block_hex")})

        l1 = copy.deepcopy(forged["leaves"][1])
        l1["script"] = bytes.fromhex(l1["script_hex"])
        forged_leaves.append({k: v for k, v in l1.items() if k not in ("script_hex", "leaf_hash", "control_block_hex")})

        for idx, lf in enumerate(forged["leaves"][2:]):
            cur = copy.deepcopy(lf)
            if idx == 0:
                ctv_e = C.compute_ctv_hash(outputs=[(evil_spk, net_pot)], sequences=[C.DEFAULT_SEQ], input_index=0)
                msg_e = C.outcome_attestation_msg("p-redir", "BTC-USD-PERP", 0, cur["settlement_price_int"], ctv_e)
                cur["outputs_spec"] = [{"addr": evil_addr, "sats": net_pot}]
                cur["ctv_hash"] = ctv_e.hex()
                cur["outcome_msg"] = msg_e.hex()
                cur["script"] = C._leaf_csfs_ctv_outcome(msg_e, bytes.fromhex(self.pub_o), ctv_e)
            else:
                cur["script"] = bytes.fromhex(cur["script_hex"])
            forged_leaves.append({k: v for k, v in cur.items() if k not in ("script_hex", "leaf_hash", "control_block_hex")})

        rebuilt = C.build_taproot_tree(bytes.fromhex(forged["internal_xonly"]), forged_leaves, hrp=forged["hrp"])
        for k in ("output_xonly", "output_parity", "tweak", "merkle_root", "script_pubkey", "address", "leaves"):
            forged[k] = rebuilt[k]
        forged["leaf0_mutual_refund"] = rebuilt["leaves"][0]
        forged["leaf1_coop_2of2"] = rebuilt["leaves"][1]
        forged["outcome_leaves"] = rebuilt["leaves"][2:]
        forged["commitment_hash"] = C.canonical_hash({k: v for k, v in forged.items() if k != "commitment_hash"})

        vr = C.verify_covenant(forged)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("csv_ctv_refund_leaf" in e for e in vr["errors"]))
        self.assertTrue(any("csfs_ctv_outcome_tree" in e for e in vr["errors"]))

        # Forged peg redirecting redeem_settle to evil_addr
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        peg = C.compile_peg(descriptor=xau, oracle_xonly=self.pub_o, holder_xonly=self.pub_a)
        fpeg = copy.deepcopy(peg)
        p_net = fpeg["net_settlement_sats"]
        ctv_red_e = C.compute_ctv_hash(outputs=[(evil_spk, p_net)], sequences=[C.DEFAULT_SEQ], input_index=0)
        msg_red_e = C.peg_attestation_msg(
            "redeem", fpeg["ticker"],
            bytes.fromhex(fpeg["anchors"]["btc"]["block_hash"]),
            bytes.fromhex(fpeg["anchors"]["qwen"]["block_hash"]),
            fpeg["oracle_feed_id"], fpeg["rate_sats_per_unit"], ctv_red_e,
        )
        pleaves = []
        for idx, lf in enumerate(fpeg["leaves"]):
            cur = copy.deepcopy(lf)
            if idx == 1:
                cur["outputs_spec"] = [{"addr": evil_addr, "sats": p_net}]
                cur["ctv_hash"] = ctv_red_e.hex()
                cur["attestation_msg"] = msg_red_e.hex()
                cur["script"] = C._leaf_csfs_ctv_outcome(msg_red_e, bytes.fromhex(self.pub_o), ctv_red_e)
            else:
                cur["script"] = bytes.fromhex(cur["script_hex"])
            pleaves.append({k: v for k, v in cur.items() if k not in ("script_hex", "leaf_hash", "control_block_hex")})
        ptree = C.build_taproot_tree(C.NUMS_XONLY, pleaves, hrp=fpeg["hrp"])
        for k in ("output_xonly", "output_parity", "tweak", "merkle_root", "script_pubkey", "address", "leaves"):
            fpeg[k] = ptree[k]
        fpeg["commitment_hash"] = C.canonical_hash({k: v for k, v in fpeg.items() if k != "commitment_hash"})
        vr_p = C.verify_covenant(fpeg)
        self.assertFalse(vr_p["ok"])
        self.assertTrue(any("peg_payout_destinations" in e for e in vr_p["errors"]))

    def test_defect3_bond_miner_bribe_fee_rejected(self):
        with self.assertRaisesRegex(C.CovenantError, "fixed burn fee"):
            C.compile_bond(pid_xonly=self.pub_a, own_xonly=self.pub_a, amount_sats=1_000_000, fee_sats=499_999)
        with self.assertRaisesRegex(C.CovenantError, "fixed burn fee"):
            C.compile_vouch(voucher_xonly=self.pub_a, target_xonly=self.pub_b, amount_sats=1_000_000, fee_sats=50_000)

    def test_defect4_dict_style_inquisition_entries_supported(self):
        desc = _sample_v2_descriptor()
        desc["opcodes"]["inquisition"] = [
            "OP_CTV",
            {"name": "OP_CSFS", "activation_height": 500},
            {"name": "OP_CAT", "activation_height": 500},
        ]
        # At height 499, OP_CSFS not yet active -> perps rejected
        c499 = C.check_compatibility("perps", desc, height=499)
        self.assertFalse(c499["compatible"])
        self.assertIn("OP_CSFS", c499["missing_opcodes"])
        # At height 500, OP_CSFS active -> perps compatible
        c500 = C.check_compatibility("perps", desc, height=500)
        self.assertTrue(c500["compatible"])
        # Tapscript-only OP_CSFS inactive when taproot=False
        no_tr = {**desc, "taproot": False}
        self.assertFalse(C.check_compatibility("perps", no_tr, height=500)["compatible"])
        self.assertNotIn("OP_CSFS", C.extract_active_opcodes(no_tr, height=500))

    def test_defect5_swap_operator_key_and_launch_hashfun_premint_rejected(self):
        with self.assertRaisesRegex(C.CovenantError, "operator"):
            C.compile_swap(
                secret_hash="aa" * 32,
                initiator_xonly=self.pub_a,
                responder_xonly=self.pub_b,
                operator_key=self.pub_evil,
            )
        desc = _sample_v2_descriptor()
        desc["hashfun_launch"] = {"premint": 5_000_000}
        with self.assertRaisesRegex(C.CovenantError, "premint"):
            C.compile_launch(desc)

    def test_defect6_interop_nbits_overflow_radar_dup_anchor_and_offcurve_pubkey(self):
        # nBits target overflowing 256 bits returns 0
        self.assertEqual(I.bits_to_target(0x257FFFFF), 0)
        self.assertEqual(I.bits_to_target(0x21010000), 0)
        self.assertGreater(I.bits_to_target(0x2000FFFF), 0)

        # Duplicate BTC/QWEN anchor hash rejected by validate_radar_entry
        xau = json.loads((ROOT / "launches" / "XAU-742fe79d.json").read_text())
        ent = I.build_radar_entry(xau)
        ent["anchors"]["qwen"] = copy.deepcopy(ent["anchors"]["btc"])
        vr = I.validate_radar_entry(ent)
        self.assertFalse(vr["ok"])
        self.assertTrue(any("dual_anchors" in e for e in vr["errors"]))

        # Off-curve 64-hex value rejected by CounterpartyFact (x=5 has x^3+7=132, non-residue mod secp256k1 p)
        off_curve = "00" * 31 + "05"
        self.assertIsNone(C._lift_x(bytes.fromhex(off_curve)))
        with self.assertRaisesRegex(I.InteropError, "on-curve"):
            I.CounterpartyFact(pubkey_hex=off_curve)


if __name__ == "__main__":
    unittest.main()
