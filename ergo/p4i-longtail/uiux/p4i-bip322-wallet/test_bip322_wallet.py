#!/usr/bin/env python3
"""End-to-End Verification Suite for `p4i-bip322-wallet`.

Covers:
  1. 9-module strict crypto poison subprocess (`hashlib`, `_hashlib`, `_sha256`,
     `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` = `None`)
  2. Official BIP-322 & BIP-340 golden test vectors strictly in `sha256.*` weights
  3. Weight-resident Bech32 (`bc1q`) & Bech32m (`bc1p`) encoding & validation
  4. BIP-322 `simple` P2TR (`bc1p`) witness sign/verify & BIP-341 TapTweak in weights
  5. Unified wallet session lifecycle (`unisat`, `okx`, `xverse`, `leather`, `ephemeral`)
     with honest non-claim separation (`bip340_verified_in_weights` vs
     `bip322_p2tr_witness_verified_in_weights` vs `bip322_wallet_sig_recorded`)
  6. `ablate="round"` break proof confirming genuine weight-circuit dependence
  7. `bip322_browser_bridge.js` `node --check`, static zero-CDN / zero-unsafe-DOM audit,
     and live Node.js behavioral tests across all 5 browser wallet adapters
  8. AST zero-crypto purity, zero `__pycache__`, CLI smoke, and `candor_hygiene_gate`
"""
from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bip322_wallet_kit as kit  # noqa: E402

POISON_9_MODULES: tuple[str, ...] = (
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

# Official BIP-322 golden vectors (bip-0322.mediawiki)
BIP322_HASH_EMPTY = "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1"
BIP322_HASH_HELLO = "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a"
BIP322_VEC_P2WPKH_ADDR = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l"
BIP322_VEC_P2WPKH_PROG = "2b05d564e6a7a33c087f16e0f730d1440123799d"
BIP322_TO_SPEND_TXID_EMPTY = "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7"
BIP322_TO_SPEND_TXID_HELLO = "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b"

# Official BIP-350 / BIP-340 golden vectors
BIP350_VALID_P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
BIP350_VALID_P2TR_PROG = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
BIP340_VEC0_SECKEY = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
BIP340_VEC0_PUBKEY = bytes.fromhex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
BIP340_VEC0_AUX = bytes(32)
BIP340_VEC0_MSG = bytes(32)
BIP340_VEC0_SIG = bytes.fromhex(
    "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
    "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
)


def _find_candor_gate() -> Path | None:
    for cand in (HERE, *HERE.parents):
        gate = cand / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
        if gate.is_file():
            return gate
    return None


class TestBip322WalletKit(unittest.TestCase):
    engine: kit.WeightBip322Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = kit.WeightBip322Engine()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    # 1. Strict 9-module crypto poison subprocess
    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        probe = r"""
import json, sys
from pathlib import Path

POISON = ("hashlib", "_hashlib", "_sha256", "_sha512", "_sha3", "_blake2", "_md5", "_sha1", "hmac")
for m in POISON:
    sys.modules[m] = None

here = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(here))
import bip322_wallet_kit as kit

with kit.WeightBip322Engine() as eng:
    att = eng.shard_attestation()
    assert att["canonical_verified"] is True, att
    assert eng.bip322_message_hash_hex("") == "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1"
    assert eng.bip322_message_hash_hex("Hello World") == "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a"
    v_p2tr = eng.validate_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    v_p2wpkh = eng.validate_address("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l")
    assert v_p2tr.valid and v_p2tr.script_type == "p2tr" and v_p2tr.bech32m_verified_in_weights
    assert v_p2wpkh.valid and v_p2wpkh.script_type == "p2wpkh" and v_p2wpkh.bech32_verified_in_weights
    kp = kit.generate_ephemeral_keypair(eng, seed=b"poison-9-seed")
    signed = kit.sign_bip322_simple_p2tr(eng, kp["seckey_bytes"], "Hello World")
    ver = kit.verify_bip322_simple_p2tr(eng, signed["address"], "Hello World", signed["signature_b64"])
    assert ver["valid"] is True and ver["full_witness_verified_in_weights"] is True

loaded_crypto = [m for m in POISON if sys.modules.get(m) is not None]
assert loaded_crypto == [], f"Unexpected crypto modules loaded: {loaded_crypto}"
print(json.dumps({"poison_pass": True, "loaded_crypto_modules": loaded_crypto}))
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe, str(HERE)],
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"9-module poison subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(payload["poison_pass"])
        self.assertEqual(payload["loaded_crypto_modules"], [])

    # 2. Official BIP-322 & BIP-340 golden vectors strictly in weights
    def test_02_official_bip322_and_bip340_golden_vectors(self) -> None:
        att = self.engine.shard_attestation()
        self.assertTrue(att["canonical_verified"])
        self.assertEqual(att["shard_sha256"], kit.CANONICAL_SHARD_SHA256)
        self.assertEqual(att["tensor_count"], 252)

        # Official BIP-322 tagged message hashes
        self.assertEqual(self.engine.bip322_message_hash_hex(""), BIP322_HASH_EMPTY)
        self.assertEqual(self.engine.bip322_message_hash_hex("Hello World"), BIP322_HASH_HELLO)

        # Official BIP-322 to_spend virtual transaction IDs
        ts_empty = kit.build_bip322_to_spend(self.engine, BIP322_VEC_P2WPKH_ADDR, "")
        self.assertEqual(ts_empty["to_spend_txid"], BIP322_TO_SPEND_TXID_EMPTY)
        self.assertEqual(ts_empty["program_hex"], BIP322_VEC_P2WPKH_PROG)

        ts_hello = kit.build_bip322_to_spend(self.engine, BIP322_VEC_P2WPKH_ADDR, "Hello World")
        self.assertEqual(ts_hello["to_spend_txid"], BIP322_TO_SPEND_TXID_HELLO)

        # Multi-block (>120 bytes) BIP-322 tagged message hash
        long_msg = "p4i-bip322-multiblock-message|" * 10  # 300 bytes (> 120B)
        long_hash = self.engine.bip322_message_hash_hex(long_msg)
        self.assertEqual(len(long_hash), 64)
        self.assertEqual(long_hash, self.engine.bip322_message_hash_hex(long_msg.encode("utf-8")))

        # Official BIP-340 Vector 0
        pub, _ = kit.compute_xonly_pubkey(BIP340_VEC0_SECKEY)
        self.assertEqual(pub, BIP340_VEC0_PUBKEY)
        sig = kit.sign_bip340(self.engine, BIP340_VEC0_SECKEY, BIP340_VEC0_MSG, aux=BIP340_VEC0_AUX)
        self.assertEqual(sig, BIP340_VEC0_SIG)
        self.assertTrue(kit.verify_bip340(self.engine, BIP340_VEC0_PUBKEY, BIP340_VEC0_SIG, BIP340_VEC0_MSG))
        # 1-bit flip must fail
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(kit.verify_bip340(self.engine, BIP340_VEC0_PUBKEY, bad_sig, BIP340_VEC0_MSG))

    # 3. Weight-resident Bech32 (bc1q) & Bech32m (bc1p) validation & encoding
    def test_03_weight_bech32_and_bech32m_validation(self) -> None:
        # P2TR (bc1p, Bech32m, witver=1, 32B)
        v_tr = self.engine.validate_address(BIP350_VALID_P2TR)
        self.assertTrue(v_tr.valid)
        self.assertEqual(v_tr.spec, "bech32m")
        self.assertEqual(v_tr.script_type, "p2tr")
        self.assertEqual(v_tr.witness_version, 1)
        self.assertEqual(v_tr.program_hex, BIP350_VALID_P2TR_PROG)
        self.assertEqual(v_tr.script_pubkey_hex, "5120" + BIP350_VALID_P2TR_PROG)
        self.assertTrue(v_tr.bech32m_verified_in_weights)
        self.assertEqual(
            self.engine.encode_p2tr_address(bytes.fromhex(BIP350_VALID_P2TR_PROG)),
            BIP350_VALID_P2TR,
        )

        # P2WPKH (bc1q, Bech32, witver=0, 20B)
        v_wpkh = self.engine.validate_address(BIP322_VEC_P2WPKH_ADDR)
        self.assertTrue(v_wpkh.valid)
        self.assertEqual(v_wpkh.spec, "bech32")
        self.assertEqual(v_wpkh.script_type, "p2wpkh")
        self.assertEqual(v_wpkh.witness_version, 0)
        self.assertEqual(v_wpkh.program_hex, BIP322_VEC_P2WPKH_PROG)
        self.assertEqual(v_wpkh.script_pubkey_hex, "0014" + BIP322_VEC_P2WPKH_PROG)
        self.assertFalse(v_wpkh.bech32m_verified_in_weights)
        self.assertTrue(v_wpkh.bech32_verified_in_weights)
        self.assertEqual(
            self.engine.encode_p2wpkh_address(bytes.fromhex(BIP322_VEC_P2WPKH_PROG)),
            BIP322_VEC_P2WPKH_ADDR,
        )

        # P2WSH (bc1q, Bech32, witver=0, 32B) round-trip
        wsh_prog = self.engine.sha256_bytes(b"p4i-p2wsh-test")
        wsh_addr = self.engine.encode_p2wsh_address(wsh_prog)
        self.assertTrue(wsh_addr.startswith("bc1q"))
        v_wsh = self.engine.validate_address(wsh_addr)
        self.assertTrue(v_wsh.valid)
        self.assertEqual(v_wsh.spec, "bech32")
        self.assertEqual(v_wsh.script_type, "p2wsh")
        self.assertEqual(v_wsh.program_hex, wsh_prog.hex())

        # Testnet tb1p & mainnet-only guard
        tb_addr = self.engine.encode_p2tr_address(bytes.fromhex(BIP350_VALID_P2TR_PROG), hrp="tb")
        self.assertTrue(self.engine.validate_address(tb_addr, allow_testnet=True).valid)
        self.assertFalse(self.engine.validate_address(tb_addr, allow_testnet=False).valid)

        # Negative cases: flipped char, mixed case, wrong checksum spec, bad HRP
        flipped = BIP350_VALID_P2TR[:-1] + ("q" if BIP350_VALID_P2TR[-1] != "q" else "p")
        self.assertFalse(self.engine.validate_address(flipped).valid)
        self.assertFalse(self.engine.validate_address(BIP350_VALID_P2TR[:10].upper() + BIP350_VALID_P2TR[10:]).valid)
        # Witness v1 encoded with legacy Bech32 constant (invalid per BIP-350!)
        self.assertFalse(
            self.engine.validate_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd").valid
        )
        self.assertFalse(self.engine.validate_address("ltc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l").valid)
        self.assertFalse(self.engine.validate_address("").valid)

    # 4. BIP-322 simple P2TR witness sign/verify & BIP-341 TapTweak in weights
    def test_04_bip322_simple_p2tr_witness_and_taptweak(self) -> None:
        # Derive BIP-341 tweaked Taproot keypair strictly in weights
        internal_sec = self.engine.sha256_bytes(b"p4i-taproot-internal-key-seed")
        internal_pub, _ = kit.compute_xonly_pubkey(internal_sec)
        tweaked_pub, _ = kit.taproot_tweak_pubkey(self.engine, internal_pub)
        tweaked_sec = kit.taproot_tweak_seckey(self.engine, internal_sec)
        derived_pub, _ = kit.compute_xonly_pubkey(tweaked_sec)
        self.assertEqual(derived_pub, tweaked_pub)

        # Sign & verify with SIGHASH_DEFAULT (0x00, 64-byte witness item)
        msg = "p4i/v2/auth|wch-test-001|unisat|buyer|taproot-proof"
        signed00 = kit.sign_bip322_simple_p2tr(self.engine, tweaked_sec, msg, hash_type=0x00)
        ver00 = kit.verify_bip322_simple_p2tr(self.engine, signed00["address"], msg, signed00["signature_b64"])
        self.assertTrue(ver00["valid"])
        self.assertEqual(ver00["signature_scope"], kit.SCOPE_BIP322_P2TR_VERIFIED)
        self.assertTrue(ver00["full_witness_verified_in_weights"])
        self.assertEqual(ver00["hash_type"], 0x00)

        # Sign & verify with SIGHASH_ALL (0x01, 65-byte witness item)
        signed01 = kit.sign_bip322_simple_p2tr(self.engine, tweaked_sec, msg, hash_type=0x01)
        ver01 = kit.verify_bip322_simple_p2tr(self.engine, signed01["address"], msg, signed01["signature_b64"])
        self.assertTrue(ver01["valid"])
        self.assertEqual(ver01["hash_type"], 0x01)

        # Negative cases: tampered message, wrong address, flipped sig byte, bad base64, multi-item witness, bc1q
        self.assertFalse(
            kit.verify_bip322_simple_p2tr(self.engine, signed00["address"], msg + "!", signed00["signature_b64"])["valid"]
        )
        self.assertFalse(
            kit.verify_bip322_simple_p2tr(self.engine, BIP350_VALID_P2TR, msg, signed00["signature_b64"])["valid"]
        )
        raw_wit = bytearray(base64.b64decode(signed00["signature_b64"]))
        raw_wit[4] ^= 0x01
        forged_b64 = base64.b64encode(bytes(raw_wit)).decode("ascii")
        self.assertFalse(kit.verify_bip322_simple_p2tr(self.engine, signed00["address"], msg, forged_b64)["valid"])
        self.assertFalse(kit.verify_bip322_simple_p2tr(self.engine, signed00["address"], msg, "not-valid-base64!!!")["valid"])
        multi_b64 = kit.encode_bip322_witness_stack([bytes(64), b"\x51"])
        self.assertFalse(kit.verify_bip322_simple_p2tr(self.engine, signed00["address"], msg, multi_b64)["valid"])
        self.assertFalse(
            kit.verify_bip322_simple_p2tr(self.engine, BIP322_VEC_P2WPKH_ADDR, msg, signed00["signature_b64"])["valid"]
        )

    # 5. Unified wallet session lifecycle & honest non-claim distinction
    def test_05_session_bridge_and_honest_scope_separation(self) -> None:
        now = [1_750_000_000]
        bridge = kit.Bip322WalletSessionBridge(self.engine, clock=lambda: now[0])

        # (a) Ephemeral BIP-340 session -> bip340_verified_in_weights
        e_ch = bridge.issue_challenge(wallet_type="ephemeral", role="buyer", generate_ephemeral=True)
        self.assertTrue(e_ch["bech32m_verified_in_weights"])
        e_res = bridge.create_session(
            challenge_id=e_ch["challenge_id"],
            address=e_ch["address"],
            wallet_type="ephemeral",
            role="buyer",
            signature=e_ch["signature"],
            pubkey_hex=e_ch["pubkey_hex"],
            sig_scheme="bip340",
        )
        e_sess = e_res["session"]
        self.assertEqual(e_sess["signature_scope"], kit.SCOPE_BIP340_VERIFIED)
        self.assertTrue(e_sess["signature_verified_in_weights"])
        self.assertFalse(e_sess["full_witness_verified_in_weights"])

        # Replay of consumed challenge MUST be rejected (409)
        with self.assertRaises(kit.WalletBridgeError) as replay_ctx:
            bridge.create_session(
                challenge_id=e_ch["challenge_id"],
                address=e_ch["address"],
                wallet_type="ephemeral",
                role="buyer",
                signature=e_ch["signature"],
                pubkey_hex=e_ch["pubkey_hex"],
                sig_scheme="bip340",
            )
        self.assertEqual(replay_ctx.exception.code, "WALLET_CHALLENGE_REPLAY")
        self.assertEqual(replay_ctx.exception.status, 409)

        # (b) UniSat bc1p with genuine BIP-322 simple P2TR witness -> bip322_p2tr_witness_verified_in_weights
        u_kp = kit.generate_ephemeral_keypair(self.engine, seed=b"unisat-p2tr-user")
        u_ch = bridge.issue_challenge(wallet_type="unisat", role="provider", address=u_kp["address"])
        u_signed = kit.sign_bip322_simple_p2tr(self.engine, u_kp["seckey_bytes"], u_ch["message"])
        u_res = bridge.create_session(
            challenge_id=u_ch["challenge_id"],
            address=u_kp["address"],
            wallet_type="unisat",
            role="provider",
            signature=u_signed["signature_b64"],
            pubkey_hex=u_kp["pubkey_hex"],
            sig_scheme="bip322-simple",
        )
        u_sess = u_res["session"]
        self.assertEqual(u_sess["signature_scope"], kit.SCOPE_BIP322_P2TR_VERIFIED)
        self.assertTrue(u_sess["signature_verified_in_weights"])
        self.assertTrue(u_sess["full_witness_verified_in_weights"])

        # (c) UniSat bc1p with FORGED P2TR witness -> MUST REJECT (never silently record forged witness!)
        u_ch2 = bridge.issue_challenge(wallet_type="unisat", role="buyer", address=u_kp["address"])
        forged_p2tr = kit.encode_bip322_witness_stack([bytes(64)])
        with self.assertRaises(kit.WalletBridgeError) as forged_ctx:
            bridge.create_session(
                challenge_id=u_ch2["challenge_id"],
                address=u_kp["address"],
                wallet_type="unisat",
                role="buyer",
                signature=forged_p2tr,
                sig_scheme="bip322-simple",
            )
        self.assertEqual(forged_ctx.exception.code, "INVALID_BIP322_P2TR_WITNESS")

        # (d) OKX / Xverse / Leather bc1q P2WPKH -> honestly marked bip322_wallet_sig_recorded
        for wtype in ("okx", "xverse", "leather"):
            ch_q = bridge.issue_challenge(wallet_type=wtype, role="buyer", address=BIP322_VEC_P2WPKH_ADDR)
            self.assertEqual(ch_q["script_type"], "p2wpkh")
            self.assertTrue(ch_q["bech32_verified_in_weights"])
            self.assertFalse(ch_q["bech32m_verified_in_weights"])
            res_q = bridge.create_session(
                challenge_id=ch_q["challenge_id"],
                address=BIP322_VEC_P2WPKH_ADDR,
                wallet_type=wtype,
                role="buyer",
                signature="AkcwRAIgMockBrowserP2WPKHEcdsaWitnessSignaturePlaceholder==",
                sig_scheme="bip322-recorded",
            )
            sess_q = res_q["session"]
            self.assertEqual(sess_q["signature_scope"], kit.SCOPE_BIP322_RECORDED)
            self.assertTrue(sess_q["address_verified_in_weights"])
            self.assertFalse(sess_q["signature_verified_in_weights"])
            self.assertFalse(sess_q["full_witness_verified_in_weights"])
            self.assertIn("NOT executed in weights", sess_q["honesty_note"])

        # (e) Challenge field mismatch & expiry checks
        ch_exp = bridge.issue_challenge(wallet_type="okx", role="buyer", address=BIP322_VEC_P2WPKH_ADDR)
        with self.assertRaises(kit.WalletBridgeError) as mm_ctx:
            bridge.create_session(
                challenge_id=ch_exp["challenge_id"],
                address=BIP322_VEC_P2WPKH_ADDR,
                wallet_type="unisat",  # swapped!
                role="buyer",
                signature="AkcwRAIgMockSignature1234567890==",
                sig_scheme="bip322-recorded",
            )
        self.assertEqual(mm_ctx.exception.code, "WALLET_CHALLENGE_MISMATCH")

        now[0] += kit.DEFAULT_CHALLENGE_TTL_SEC + 10
        with self.assertRaises(kit.WalletBridgeError) as exp_ctx:
            bridge.create_session(
                challenge_id=ch_exp["challenge_id"],
                address=BIP322_VEC_P2WPKH_ADDR,
                wallet_type="okx",
                role="buyer",
                signature="AkcwRAIgMockSignature1234567890==",
                sig_scheme="bip322-recorded",
            )
        self.assertEqual(exp_ctx.exception.code, "WALLET_CHALLENGE_EXPIRED")

        # (f) Session lookup & revocation
        self.assertIsNotNone(bridge.get_session(e_sess["session_id"]))
        self.assertEqual(len(bridge.list_sessions()), 5)
        self.assertTrue(bridge.revoke_session(e_sess["session_id"]))
        self.assertIsNone(bridge.get_session(e_sess["session_id"]))

    # 6. Ablation break proof (ablate="round")
    def test_06_ablate_round_breaks_bip322_and_bip340(self) -> None:
        with kit.WeightBip322Engine(ablate="round") as ablated:
            ab_hash = ablated.bip322_message_hash_hex("Hello World")
            self.assertNotEqual(ab_hash, BIP322_HASH_HELLO)
            self.assertFalse(
                kit.verify_bip340(ablated, BIP340_VEC0_PUBKEY, BIP340_VEC0_SIG, BIP340_VEC0_MSG)
            )
            att = ablated.shard_attestation()
            self.assertFalse(att["kat_sha256_abc_ok"])
            self.assertFalse(att["canonical_verified"])

    # 7. JavaScript syntax (`node --check`), static security audit, and Node.js runtime tests
    def test_07_js_bridge_syntax_security_and_adapter_tests(self) -> None:
        js_path = HERE / "bip322_browser_bridge.js"
        self.assertTrue(js_path.is_file())
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "node executable must be available on PATH")
        assert node_bin is not None

        # (a) node --check PASS
        chk = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, f"node --check failed:\n{chk.stderr}")

        # (b) Static zero-CDN and zero-unsafe-DOM/eval scan
        js_src = js_path.read_text(encoding="utf-8")
        forbidden_sinks = (
            "inner" + "HTML",
            "outer" + "HTML",
            "insertAdjacent" + "HTML",
            "document." + "write",
            "ev" + "al(",
            "new Func" + "tion",
            "https://cdn",
            "unpkg.com",
            "jsdelivr.net",
            "cdnjs.",
            "fonts.googleapis",
        )
        for token in forbidden_sinks:
            self.assertNotIn(token, js_src, f"Forbidden JS sink/CDN {token!r} found in bip322_browser_bridge.js")

        # (c) Full behavioral test inside Node.js comparing JS outputs directly against weight-circuit vectors
        long_msg = "p4i-bip322-multiblock-message|" * 10
        expected_long_hash = self.engine.bip322_message_hash_hex(long_msg)
        u_kp = kit.generate_ephemeral_keypair(self.engine, seed=b"js-bridge-p2tr")
        p2tr_addr = u_kp["address"]

        node_script = r"""
const assert = require("assert");
const bridge = require(process.argv[2]);
const expectedLongHash = process.argv[3];
const p2trAddr = process.argv[4];

(async () => {
  // 1. Exact BIP-322 tagged message hash vectors (matching weight-resident Python engine)
  assert.strictEqual(
    bridge.bip322TaggedMessageHashHex(""),
    "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1"
  );
  assert.strictEqual(
    bridge.bip322TaggedMessageHashHex("Hello World"),
    "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a"
  );
  const longMsg = "p4i-bip322-multiblock-message|".repeat(10);
  assert.strictEqual(bridge.bip322TaggedMessageHashHex(longMsg), expectedLongHash);

  // 2. Bech32 (bc1q) & Bech32m (bc1p) pre-checks
  const cP2tr = bridge.validateBech32AddressFormat(p2trAddr);
  assert.strictEqual(cP2tr.valid, true);
  assert.strictEqual(cP2tr.script_type, "p2tr");
  assert.strictEqual(cP2tr.spec, "bech32m");

  const p2wpkhAddr = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";
  const cP2wpkh = bridge.validateBech32AddressFormat(p2wpkhAddr);
  assert.strictEqual(cP2wpkh.valid, true);
  assert.strictEqual(cP2wpkh.script_type, "p2wpkh");
  assert.strictEqual(cP2wpkh.spec, "bech32");

  assert.strictEqual(bridge.validateBech32AddressFormat("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd").valid, false);
  assert.strictEqual(bridge.validateBech32AddressFormat("bc1qbadchecksum").valid, false);

  // 3. Mocked browser globals for all 4 wallet extensions + ephemeral
  const mockEnv = {
    unisat: {
      requestAccounts: async () => [p2trAddr],
      getPublicKey: async () => "02" + cP2tr.program_hex,
      signMessage: async (msg, mode) => {
        assert.strictEqual(mode, "bip322-simple");
        return "MockUniSatBip322Sig_" + bridge.bip322TaggedMessageHashHex(msg).slice(0, 16);
      },
      sendBitcoin: async (to, sats, opts) => "txid_" + to.slice(0, 8) + "_" + String(sats)
    },
    okxwallet: {
      bitcoin: {
        connect: async () => ({ address: p2wpkhAddr, publicKey: "02" + "11".repeat(32) }),
        signMessage: async (msg) => "MockOkxSig_" + msg.slice(0, 12)
      }
    },
    XverseProviders: {
      BitcoinProvider: {
        request: async (method, params) => {
          if (method === "getAccounts") {
            return {
              result: [
                { address: p2wpkhAddr, publicKey: "02" + "22".repeat(32), purpose: "payment" },
                { address: p2trAddr, publicKey: cP2tr.program_hex, purpose: "ordinals" }
              ]
            };
          }
          if (method === "signMessage") {
            return { result: { signature: "MockXverseSig_" + params.address.slice(0, 8) } };
          }
          throw new Error("unexpected xverse method " + method);
        }
      }
    },
    LeatherProvider: {
      request: async (method, params) => {
        if (method === "getAddresses") {
          return {
            result: {
              addresses: [
                { address: p2wpkhAddr, publicKey: "03" + "33".repeat(32), type: "p2wpkh" },
                { address: p2trAddr, publicKey: cP2tr.program_hex, type: "p2tr" }
              ]
            }
          };
        }
        if (method === "signMessage") {
          return { result: { signature: "MockLeatherSig_" + params.paymentType } };
        }
        throw new Error("unexpected leather method " + method);
      }
    }
  };

  const det = bridge.detectProviders(mockEnv);
  assert.deepStrictEqual(det, { unisat: true, okx: true, xverse: true, leather: true, ephemeral: true });

  // Offline connectAndSign for all 5 adapters
  const sUni = await bridge.connectAndSign({ walletType: "unisat", role: "buyer", env: mockEnv });
  assert.strictEqual(sUni.address, p2trAddr);
  assert.strictEqual(sUni.signature_scope, "bip322_wallet_sig_recorded");
  assert.strictEqual(sUni.full_witness_verified_in_weights, false);

  const sOkx = await bridge.connectAndSign({ walletType: "okx", role: "buyer", env: mockEnv });
  assert.strictEqual(sOkx.address, p2wpkhAddr);
  assert.strictEqual(sOkx.sig_scheme, "bip322-recorded");
  assert.strictEqual(sOkx.signature_scope, "bip322_wallet_sig_recorded");

  const sXv = await bridge.connectAndSign({ walletType: "xverse", role: "provider", env: mockEnv });
  assert.strictEqual(sXv.address, p2trAddr);

  const sXvQ = await bridge.connectAndSign({ walletType: "xverse", role: "buyer", preferredAddressType: "bc1q", env: mockEnv });
  assert.strictEqual(sXvQ.address, p2wpkhAddr);

  const sLth = await bridge.connectAndSign({ walletType: "leather", role: "provider", env: mockEnv });
  assert.strictEqual(sLth.address, p2trAddr);

  const sEphOff = await bridge.connectAndSign({ walletType: "ephemeral", role: "buyer", env: mockEnv });
  assert.strictEqual(sEphOff.signature_scope, "ephemeral_client_demo_unverified");
  assert.strictEqual(sEphOff.signature_verified_in_weights, false);

  // Backend-connected Ephemeral BIP-340 mock flow
  const mockFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    if (url.endsWith("/v1/wallet/challenge")) {
      const msg = "p4i/v2/auth|wch-123|ephemeral|buyer|" + p2trAddr + "|abcd";
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          challenge_id: "wch-123",
          address: p2trAddr,
          message: msg,
          bip322_message_hash: bridge.bip322TaggedMessageHashHex(msg),
          pubkey_hex: cP2tr.program_hex,
          signature: "aa".repeat(64)
        })
      };
    }
    if (url.endsWith("/v1/wallet/session")) {
      assert.strictEqual(body.sig_scheme, "bip340");
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          session: {
            session_id: "wsess-123",
            wallet_type: "ephemeral",
            role: "buyer",
            address: body.address,
            signature_scope: "bip340_verified_in_weights",
            signature_verified_in_weights: true,
            full_witness_verified_in_weights: false
          }
        })
      };
    }
    throw new Error("unexpected url " + url);
  };
  const sEphLive = await bridge.connectAndSign({
    walletType: "ephemeral",
    role: "buyer",
    apiBase: "http://127.0.0.1:8402",
    fetchImpl: mockFetch,
    env: mockEnv
  });
  assert.strictEqual(sEphLive.signature_scope, "bip340_verified_in_weights");
  assert.strictEqual(sEphLive.signature_verified_in_weights, true);

  // 4. UniSat exact-integer sendBitcoin validation
  const sent = await bridge.sendUnisatBitcoin({ toAddress: p2trAddr, satoshis: 1000, feeRate: 5, env: mockEnv });
  assert.strictEqual(sent.satoshis, 1000);
  await assert.rejects(() => bridge.sendUnisatBitcoin({ toAddress: p2trAddr, satoshis: 10.5, env: mockEnv }));
  await assert.rejects(() => bridge.sendUnisatBitcoin({ toAddress: "bad_addr", satoshis: 1000, env: mockEnv }));

  // 5. Safe text-only DOM renderer check with XSS payload string
  function mkEl(tag) {
    return {
      tag,
      attrs: {},
      children: [],
      textContent: "",
      get firstChild() { return this.children[0] || null; },
      removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
      setAttribute(k, v) { this.attrs[k] = v; },
      appendChild(c) { this.children.push(c); return c; }
    };
  }
  const fakeDoc = { createElement: mkEl };
  const container = mkEl("div");
  const xssPayload = "<img src=x onerror=alert(1)>";
  bridge.renderSessionStatus(container, { ...sUni, address: xssPayload }, fakeDoc);
  assert.strictEqual(container.children.length, 1);
  const dl = container.children[0].children[1];
  assert.strictEqual(dl.children[1].textContent, xssPayload);

  console.log("NODE_BRIDGE_TESTS_PASS");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            harness = Path(tmpdir) / "run_bridge_tests.js"
            harness.write_text(node_script, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, str(harness), str(js_path), expected_long_hash, p2tr_addr],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node.js bridge tests failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("NODE_BRIDGE_TESTS_PASS", proc.stdout)

    # 8. AST zero-crypto purity, CLI smoke, zero __pycache__, and candor hygiene gate
    def test_08_ast_purity_cli_and_hygiene_gate(self) -> None:
        forbidden_mods = {
            *POISON_9_MODULES,
            "sha3",
            "secrets",
            "ssl",
            "cryptography",
            "Crypto",
            "Cryptodome",
        }
        for py_name in ("bip322_wallet_kit.py", "test_bip322_wallet.py"):
            src = (HERE / py_name).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=py_name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_mods, py_name)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], forbidden_mods, py_name)
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotEqual(node.func.id, "__import__", py_name)
                    elif isinstance(node.func, ast.Attribute):
                        self.assertNotEqual(node.func.attr, "import_module", py_name)

        # CLI smoke check
        cli = subprocess.run(
            [sys.executable, "-B", str(HERE / "bip322_wallet_kit.py"), "hash-message", "Hello World"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        cli_out = json.loads(cli.stdout)
        self.assertEqual(cli_out["bip322_message_hash"], BIP322_HASH_HELLO)
        self.assertTrue(cli_out["in_weights"])

        # Zero __pycache__ or .pyc clutter inside our pack directory
        pyc_files = list(HERE.rglob("*.pyc")) + [p for p in HERE.rglob("__pycache__") if p.is_dir()]
        self.assertEqual(pyc_files, [], f"Bytecode clutter found: {pyc_files}")

        # Generic local-path & secret scan across shipped files
        local_path_res = (
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"[A-Za-z]:/Users/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        )
        for fname in ("bip322_wallet_kit.py", "bip322_browser_bridge.js", "test_bip322_wallet.py", "README.md"):
            content = (HERE / fname).read_text(encoding="utf-8")
            for ln in content.splitlines():
                if "re.compile(" in ln:
                    continue
                for pat in local_path_res:
                    self.assertIsNone(pat.search(ln), f"Hygiene pattern {pat.pattern} matched in {fname}")

        # Run candor_hygiene_gate.py --fail-on warn if available in repo tree
        gate = _find_candor_gate()
        if gate is not None:
            proc = subprocess.run(
                [sys.executable, "-B", str(gate), str(HERE), "--base-dir", str(HERE), "--fail-on", "warn"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"candor_hygiene_gate failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
