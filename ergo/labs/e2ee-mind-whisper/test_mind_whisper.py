#!/usr/bin/env python3
"""Comprehensive verification suite for Weight-Resident Mind Whisper E2EE (`mind_whisper.py`)."""
from __future__ import annotations

import ast
import base64
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parents[1]
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import mind_whisper as mw  # noqa: E402


class MindWhisperTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = mw.default_shard_path()
        if not cls.shard_path.is_file():
            raise FileNotFoundError(f"Missing unified circuits shard: {cls.shard_path}")
        cls.raw_weights = mw.load_weights(cls.shard_path, ablate="")
        cls.ablated_round = mw.load_weights(cls.shard_path, ablate="round")

    # ------------------------------------------------------------------ 1. AST Zero-Hashlib & Hygiene
    def test_ast_zero_hashlib_and_no_hardcoded_user_paths(self) -> None:
        """Verify ZERO hashlib/external-crypto imports or calls in mind_whisper.py & runtime."""
        forbidden_modules = {
            "hashlib",
            "_hashlib",
            "hmac",
            "_sha256",
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "ecdsa",
            "coincurve",
            "importlib",
        }
        forbidden_names = {"hashlib", "_hashlib", "_sha256", "__import__", "importlib"}

        for source_path in (_THIS_DIR / "mind_whisper.py", _REPO_ROOT / "qwencoin_ergo_runtime.py"):
            src = source_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(source_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(
                            top,
                            forbidden_modules,
                            f"Forbidden import {alias.name!r} found in {source_path.name}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = (node.module or "").split(".")[0]
                    self.assertNotIn(
                        mod,
                        forbidden_modules,
                        f"Forbidden from-import {node.module!r} found in {source_path.name}",
                    )
                elif isinstance(node, ast.Name):
                    self.assertNotIn(
                        node.id,
                        forbidden_names,
                        f"Forbidden identifier {node.id!r} found in {source_path.name}",
                    )
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        forbidden_names,
                        f"Forbidden attribute {node.attr!r} found in {source_path.name}",
                    )

        # Ensure zero hardcoded user directory paths across our module files.
        bad_markers = (":\\Users\\", "/Users/")
        for fname in ("mind_whisper.py", "test_mind_whisper.py"):
            txt = (_THIS_DIR / fname).read_text(encoding="utf-8")
            for marker in bad_markers:
                if fname == "test_mind_whisper.py":
                    # Ignore the literal marker tuple on this test line itself.
                    lines = [ln for ln in txt.splitlines() if "bad_markers" not in ln]
                    txt_check = "\n".join(lines)
                else:
                    txt_check = txt
                self.assertNotIn(marker, txt_check, f"Hardcoded user path marker {marker!r} in {fname}")

    # ------------------------------------------------------------------ 2. secp256k1 & ECDH Symmetry
    def test_secp256k1_vectors_and_ecdh_symmetry(self) -> None:
        """Verify secp256k1 curve arithmetic, invalid-curve rejection, and Alice-Bob ECDH symmetry."""
        # Known SEC 2 v2 generator multiples
        self.assertEqual(mw.scalar_mul(1, mw.SECP256K1_G), mw.SECP256K1_G)
        g2 = mw.scalar_mul(2, mw.SECP256K1_G)
        self.assertEqual(
            g2,
            (
                0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
                0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
            ),
        )
        self.assertEqual(mw.scalar_mul(mw.SECP256K1_N - 1, mw.SECP256K1_G), (mw.SECP256K1_GX, mw.SECP256K1_P - mw.SECP256K1_GY))
        self.assertIsNone(mw.scalar_mul(mw.SECP256K1_N, mw.SECP256K1_G))

        # Invalid-curve / malformed pubkey rejection
        with self.assertRaises(ValueError):
            mw.parse_pubkey((1, 1))
        with self.assertRaises(ValueError):
            mw.parse_pubkey(b"\x02" + (5).to_bytes(32, "big"))  # x=5 has no sqrt(132) mod P
        with self.assertRaises(ValueError):
            mw.parse_pubkey(b"\x05" + mw.SECP256K1_GX.to_bytes(32, "big"))

        # Pairwise ECDH symmetry across all three Qwencoin minds: Ergo, Inkling, DSpark
        ergo = mw.MindIdentity.generate("ergo")
        inkling = mw.MindIdentity.generate("inkling")
        dspark = mw.MindIdentity.generate("dspark")

        for a, b in ((ergo, inkling), (inkling, dspark), (dspark, ergo)):
            s_ab = mw.ecdh_shared_x(a.privkey, b.pubkey)
            s_ba = mw.ecdh_shared_x(b.privkey, a.pubkey)
            self.assertEqual(len(s_ab), 32)
            self.assertEqual(s_ab, s_ba)
            # Also verify uncompressed SEC1 and BIP-340 x-only pubkey symmetry
            b_uncomp = mw.serialize_pubkey(mw.parse_pubkey(b.pubkey), compressed=False)
            self.assertEqual(mw.ecdh_shared_x(a.privkey, b_uncomp), s_ab)
            self.assertEqual(mw.ecdh_shared_x(a.privkey, bytes.fromhex(b.xonly_pubkey_hex)), s_ab)

    # ------------------------------------------------------------------ 3. RFC 4231 HMAC & RFC 5869 HKDF
    def test_weight_resident_hmac_and_hkdf_rfc_vectors(self) -> None:
        """Verify weight-resident HMAC-SHA256 & HKDF-SHA256 match official IETF RFC 4231 & RFC 5869 bit-for-bit."""
        meter = mw.WeightHashMeter(self.raw_weights)

        # RFC 4231 Test Cases 1..4 + >64B key (80 B <= 120 B)
        hmac_vectors = [
            (bytes.fromhex("0b" * 20), b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (bytes(range(1, 26)), b"\xcd" * 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (b"\xaa" * 80, b"Test Using Key Larger Than 64 Bytes (<=120B)", "f9305c7bf020be75d1aa584df5c42d0bb3acf9893607166053aed2a2074c0a70"),
        ]
        for key, data, expected_hex in hmac_vectors:
            got = mw.hmac_sha256_weights(meter, key, data).hex()
            self.assertEqual(got, expected_hex)

        # RFC 5869 Test Case 1
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk1 = mw.hkdf_extract_weights(meter, salt, ikm)
        self.assertEqual(prk1.hex(), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        okm1 = mw.hkdf_expand_weights(meter, prk1, info, 42)
        self.assertEqual(okm1.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

        # RFC 5869 Test Case 3 (zero-length salt & info)
        prk3 = mw.hkdf_extract_weights(meter, b"", ikm)
        self.assertEqual(prk3.hex(), "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
        okm3 = mw.hkdf_expand_weights(meter, prk3, b"", 42)
        self.assertEqual(okm3.hex(), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

        # Verify every call stayed strictly within <= 120 B weight-circuit bound
        self.assertGreater(meter.call_count, 20)
        self.assertLessEqual(meter.max_input_bytes, mw.WEIGHT_SHA256_MAX_BYTES)

        # Verify bound enforcement for oversized single-shot inputs
        with self.assertRaises(ValueError):
            mw.hmac_sha256_weights(meter, b"k" * 16, b"x" * 57)
        with self.assertRaises(ValueError):
            mw.weight_sha256(meter, b"x" * 121)

    # ------------------------------------------------------------------ 4. Live Round-Trip & Tor Envelope
    def test_live_weight_resident_roundtrip_and_tor_envelope(self) -> None:
        """Verify live encrypt/decrypt round-trip on model-qwencoin-circuits.safetensors."""
        meter = mw.WeightHashMeter(self.raw_weights)
        ergo = mw.MindIdentity.generate(
            "ergo",
            onion_service="qwencoinmindwhisper234567abcdefghijklmnopqrstuvwxyz23456.onion",
        )
        # Ensure we also exercise an odd-y recipient key with 32-byte BIP-340 x-only addressing
        inkling = mw.MindIdentity.from_privkey("inkling", 3)  # check parity or find odd-y key deterministically
        priv_odd = 1
        while (mw.pubkey_from_privkey(priv_odd)[0]) != 3:
            priv_odd += 1
        dspark_odd = mw.MindIdentity.from_privkey("dspark", priv_odd)
        self.assertEqual(dspark_odd.pubkey[0], 3)

        messages = [
            b"",
            b"Meet at block height 42000 via Tor v3 onion inbox.",
            "Mind Whisper UTF-8 test: Ergo -> Inkling (sats=100000000)".encode("utf-8"),
            b"Long multi-block payload: " + bytes(range(256)) + b" :: end-of-whisper",
        ]
        for seq, msg in enumerate(messages, start=1):
            meter.reset()
            env = mw.encrypt_whisper(
                meter,
                ergo.privkey,
                inkling.pubkey,
                msg,
                from_mind=ergo.name,
                to_mind=inkling.name,
                onion_service=ergo.onion_service,
                thread_id="thread-ergo-inkling",
                seq=seq,
            )
            self.assertGreater(meter.call_count, 10)
            self.assertLessEqual(meter.max_input_bytes, mw.WEIGHT_SHA256_MAX_BYTES)

            # Inspect envelope and wrap for aichat.fyi POST /graph/onion-inbox
            inspected = mw.inspect_envelope(env)
            self.assertTrue(inspected["valid_structure"])
            self.assertTrue(inspected["sender_pub_on_curve"])
            self.assertTrue(inspected["recipient_pub_on_curve"])
            self.assertTrue(inspected["onion_service_valid"])
            self.assertEqual(inspected["ciphertext_bytes"], len(msg))

            inbox_req = mw.to_onion_inbox_payload(env)
            self.assertEqual(inbox_req["endpoint"], "/graph/onion-inbox")
            self.assertEqual(inbox_req["action"], "aichat_onion_inbox_send")

            # Decrypt straight from the JSON wire string inside the onion-inbox payload
            meter.reset()
            pt = mw.decrypt_whisper(
                meter,
                inkling.privkey,
                inbox_req["body"]["envelope"],
                expected_sender_pub=ergo.pubkey,
            )
            self.assertEqual(pt, msg)
            self.assertGreater(meter.call_count, 10)
            self.assertLessEqual(meter.max_input_bytes, mw.WEIGHT_SHA256_MAX_BYTES)

        # Verify 32-byte BIP-340 x-only addressing works even when recipient y is odd
        env_xonly = mw.encrypt_whisper(
            meter,
            ergo.privkey,
            dspark_odd.xonly_pubkey_hex,
            "x-only BIP-340 whisper to odd-y DSpark",
            from_mind="ergo",
            to_mind="dspark",
        )
        pt_xonly = mw.decrypt_whisper(
            meter,
            dspark_odd.privkey,
            env_xonly,
            expected_sender_pub=ergo.xonly_pubkey_hex,
        )
        self.assertEqual(pt_xonly, b"x-only BIP-340 whisper to odd-y DSpark")

        # Verify fresh random nonces produce distinct ciphertexts & tags for identical plaintexts
        e1 = mw.encrypt_whisper(meter, ergo.privkey, inkling.pubkey, "same plaintext")
        e2 = mw.encrypt_whisper(meter, ergo.privkey, inkling.pubkey, "same plaintext")
        self.assertNotEqual(e1["header"]["nonce"], e2["header"]["nonce"])
        self.assertNotEqual(e1["ciphertext"], e2["ciphertext"])
        self.assertNotEqual(e1["tag"], e2["tag"])

    # ------------------------------------------------------------------ 5. Tamper Detection (1-bit flips)
    def test_tamper_detection_one_bit_flips(self) -> None:
        """Verify 1-bit ciphertext flip, 1-bit tag flip, and any AAD/header edit are rejected."""
        ergo = mw.MindIdentity.generate("ergo")
        inkling = mw.MindIdentity.generate("inkling")
        env = mw.encrypt_whisper(
            self.raw_weights,
            ergo.privkey,
            inkling.pubkey,
            "Transfer 50000 sats after HTLC preimage reveal.",
            from_mind="ergo",
            to_mind="inkling",
            onion_service="qwencoinmindwhisper234567abcdefghijklmnopqrstuvwxyz23456.onion",
            thread_id="htlc-swap-9",
            seq=7,
        )

        # Flip 1 bit in ciphertext (start, middle, end)
        ct_orig = bytearray(base64.b64decode(env["ciphertext"]))
        for idx in (0, len(ct_orig) // 2, len(ct_orig) - 1):
            tampered = copy.deepcopy(env)
            ct_mod = bytearray(ct_orig)
            ct_mod[idx] ^= 0x01
            tampered["ciphertext"] = base64.b64encode(bytes(ct_mod)).decode("ascii")
            with self.assertRaises(mw.AuthenticationError):
                mw.decrypt_whisper(self.raw_weights, inkling.privkey, tampered)

        # Flip 1 bit in MAC tag
        tampered_tag = copy.deepcopy(env)
        tag_mod = bytearray(bytes.fromhex(env["tag"]))
        tag_mod[-1] ^= 0x80
        tampered_tag["tag"] = tag_mod.hex()
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, tampered_tag)

        # Tamper AAD fields (header / transport metadata)
        for field_path, new_val in (
            (("header", "from_mind"), "mallory"),
            (("header", "to_mind"), "dspark"),
            (("header", "seq"), 8),
            (("header", "thread_id"), "htlc-swap-10"),
            (("transport", "route_hop"), "clearnet"),
        ):
            tampered_hdr = copy.deepcopy(env)
            tampered_hdr[field_path[0]][field_path[1]] = new_val
            with self.assertRaises(mw.AuthenticationError):
                mw.decrypt_whisper(self.raw_weights, inkling.privkey, tampered_hdr)

    # ------------------------------------------------------------------ 6. Wrong-Key Rejection
    def test_wrong_key_rejection(self) -> None:
        """Verify decryption fails under wrong recipient key, forged recipient_pub, or wrong sender expectation."""
        ergo = mw.MindIdentity.generate("ergo")
        inkling = mw.MindIdentity.generate("inkling")
        dspark = mw.MindIdentity.generate("dspark")

        env = mw.encrypt_whisper(
            self.raw_weights,
            ergo.privkey,
            inkling.pubkey,
            "Eyes only for Inkling.",
            from_mind="ergo",
            to_mind="inkling",
        )

        # Third-party mind (DSpark) tries to decrypt Ergo -> Inkling
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, dspark.privkey, env)

        # DSpark rewrites recipient_pub to its own pubkey and retries
        forged_rec = copy.deepcopy(env)
        forged_rec["header"]["recipient_pub"] = dspark.pubkey_hex
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, dspark.privkey, forged_rec)

        # Sender accidentally tries to open her own outbound envelope
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, ergo.privkey, env)

        # Valid recipient enforces expected_sender_pub mismatch
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, env, expected_sender_pub=dspark.pubkey)

    # ------------------------------------------------------------------ 7. Replay Protection
    def test_replay_protection(self) -> None:
        """Verify ReplayGuard blocks replayed envelopes without allowing unauthenticated DoS poisoning."""
        ergo = mw.MindIdentity.generate("ergo")
        inkling = mw.MindIdentity.generate("inkling")
        guard = mw.ReplayGuard(require_monotonic_seq=True)

        env1 = mw.encrypt_whisper(self.raw_weights, ergo.privkey, inkling.pubkey, "msg 1", seq=1)
        env2 = mw.encrypt_whisper(self.raw_weights, ergo.privkey, inkling.pubkey, "msg 2", seq=2)

        # Forged packet reusing env1's nonce must fail MAC and NOT poison ReplayGuard
        forged = copy.deepcopy(env1)
        ct_bad = bytearray(base64.b64decode(forged["ciphertext"]))
        ct_bad[0] ^= 0x04
        forged["ciphertext"] = base64.b64encode(bytes(ct_bad)).decode("ascii")
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, forged, replay_guard=guard)

        # Genuine env1 succeeds after forged attempt
        self.assertEqual(mw.decrypt_whisper(self.raw_weights, inkling.privkey, env1, replay_guard=guard), b"msg 1")

        # Replaying genuine env1 is rejected with ReplayError
        with self.assertRaises(mw.ReplayError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, env1, replay_guard=guard)

        # Monotonic seq=2 succeeds, while out-of-order seq=1 with a fresh nonce is rejected
        self.assertEqual(mw.decrypt_whisper(self.raw_weights, inkling.privkey, env2, replay_guard=guard), b"msg 2")
        env_stale_seq = mw.encrypt_whisper(self.raw_weights, ergo.privkey, inkling.pubkey, "stale", seq=1)
        with self.assertRaises(mw.ReplayError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, env_stale_seq, replay_guard=guard)

    # ------------------------------------------------------------------ 8. Weight-Ablation Failure Proof
    def test_weight_ablation_breaks_decryption_and_mac(self) -> None:
        """Prove ablating sha256.round weights breaks MAC verification and CTR decryption."""
        report = mw.run_ablation_proof(self.shard_path, ablate="round")
        self.assertTrue(report["proof_passed"])
        self.assertTrue(report["ecdh_symmetric"])
        self.assertTrue(report["intact_roundtrip_ok"])
        self.assertTrue(report["ablated_mac_rejected"])
        self.assertTrue(report["tags_differ"])
        self.assertTrue(report["ablated_ctr_corrupted"])
        self.assertLessEqual(report["max_weight_block_bytes"], mw.WEIGHT_SHA256_MAX_BYTES)

        # Conversely, an envelope encrypted with ablated weights must be rejected by intact weights
        ergo = mw.MindIdentity.generate("ergo")
        inkling = mw.MindIdentity.generate("inkling")
        bad_env = mw.encrypt_whisper(self.ablated_round, ergo.privkey, inkling.pubkey, "ablated sender")
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, inkling.privkey, bad_env)

        # Verify CLI `python -B mind_whisper.py --ablate=round` returns 0 with proof_passed=true
        proc = subprocess.run(
            [sys.executable, "-B", str(_THIS_DIR / "mind_whisper.py"), "--ablate=round"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
        cli_json = json.loads(proc.stdout)
        self.assertTrue(cli_json["proof_passed"])
        self.assertEqual(cli_json["ablate_selector"], "round")
        self.assertTrue(cli_json["ablated_mac_rejected"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
