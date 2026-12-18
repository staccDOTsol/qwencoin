#!/usr/bin/env python3
"""Comprehensive verification suite for Sovereign Single-Seed Key-Collapse Identity Kit."""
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
_MIND_WHISPER_DIR = _REPO_ROOT / "wave3" / "e2ee-mind-whisper"
_GRAPH_SDK_DIR = _REPO_ROOT / "longtail" / "graph-social-sdk"

for _p in (_THIS_DIR, _MIND_WHISPER_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mind_whisper as mw  # noqa: E402
import sovereign_identity as sid  # noqa: E402


class SovereignIdentityTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = sid.default_shard_path()
        if not cls.shard_path.is_file():
            raise FileNotFoundError(f"Missing unified circuits shard: {cls.shard_path}")
        cls.raw_weights = sid.load_weights(cls.shard_path, ablate="")
        cls.ablated_round = sid.load_weights(cls.shard_path, ablate="round")

    # --------------------------------------------------------- 1. AST Zero-Hashlib & OPSEC Hygiene
    def test_ast_zero_hashlib_and_hygiene(self) -> None:
        """Verify ZERO hashlib/external-crypto imports or hardcoded local paths/secrets."""
        forbidden_modules = {
            "hashlib",
            "_hashlib",
            "hmac",
            "secrets",
            "_sha256",
            "_sha3",
            "_sha512",
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "ecdsa",
            "coincurve",
            "importlib",
        }
        forbidden_names = {"hashlib", "_hashlib", "_sha256", "_sha3", "_sha512", "hmac", "secrets", "__import__", "importlib"}

        for source_path in (_THIS_DIR / "sovereign_identity.py", _REPO_ROOT / "qwencoin_ergo_runtime.py"):
            src = source_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(source_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_modules, source_path.name)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], forbidden_modules, source_path.name)
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_names, source_path.name)
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_names, source_path.name)

        bad_path_markers = (":\\Users\\", "/Users/", "/home/")
        bad_secret_markers = ("hf_", "ghp_", "github_pat_", "AKIA", "BEGIN PRIVATE KEY")
        files_to_scan = ["sovereign_identity.py", "test_sovereign_id.py"]
        if (_THIS_DIR / "README.md").is_file():
            files_to_scan.append("README.md")

        for fname in files_to_scan:
            txt = (_THIS_DIR / fname).read_text(encoding="utf-8")
            if fname == "test_sovereign_id.py":
                txt = "\n".join(
                    ln for ln in txt.splitlines()
                    if "bad_path_markers" not in ln and "bad_secret_markers" not in ln
                )
            for marker in bad_path_markers:
                self.assertNotIn(marker, txt, f"Hardcoded local path marker {marker!r} in {fname}")
            for marker in bad_secret_markers:
                self.assertNotIn(marker, txt, f"Potential secret marker {marker!r} in {fname}")

    # --------------------------------------------------------- 2. Poisoned hashlib + hmac Subprocess
    def test_poisoned_hashlib_subprocess_full_flow(self) -> None:
        """Prove zero transitive hashlib/_hashlib/hmac imports AND full flow under strict poisoning."""
        # 2a. Unpoisoned import must NOT transitively load hashlib, _hashlib, hmac, or _sha*
        clean_probe = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import sovereign_identity as sid
w = sid.load_weights(ablate="")
ident = sid.derive_sovereign_identity(w, sid.generate_master_seed(), name="purity-check")
bind = sid.create_ownership_binding_proof(w, ident)
assert sid.verify_ownership_binding_proof(w, bind)["valid"]
leaked = [m for m in ("hashlib", "_hashlib", "hmac", "_sha256", "_sha3", "_sha512", "secrets") if m in sys.modules]
print(json.dumps({"leaked": leaked, "onion_valid": sid.verify_onion_v3_address(ident.onion_address)["valid"]}))
"""
        proc_clean = subprocess.run(
            [sys.executable, "-B", "-c", clean_probe, str(_THIS_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_clean.returncode, 0, f"Unpoisoned purity probe failed:\n{proc_clean.stderr}")
        clean_out = json.loads(proc_clean.stdout)
        self.assertEqual(clean_out["leaked"], [], f"Transitive crypto modules leaked: {clean_out['leaked']}")
        self.assertTrue(clean_out["onion_valid"])

        # 2b. Strictly poison hashlib + _hashlib + _sha256 + _sha3 + _sha512 + hmac + secrets
        strict_probe = r"""
import json, sys
for mod in ("hashlib", "_hashlib", "_sha256", "_sha3", "_sha512", "hmac", "secrets"):
    sys.modules[mod] = None
sys.path.insert(0, sys.argv[1])
import sovereign_identity as sid
meter = sid.WeightCircuitMeter(sid.load_weights(ablate=""))
alice = sid.derive_sovereign_identity(meter, bytes.fromhex("10" * 32), name="ergo-alice")
kdf_max_frame = meter.max_frame_bytes
kdf_calls = meter.sha256_frame_calls
bind_a = sid.create_ownership_binding_proof(meter, alice)
bind_a_res = sid.verify_ownership_binding_proof(meter, bind_a)
onion_a = sid.verify_onion_v3_address(alice.onion_address)
h1 = sid.sign_graph_head(meter, alice, 9, sid.weight_sha256_frame(meter, b"r1"))
h2 = sid.sign_graph_head(meter, alice, 9, sid.weight_sha256_frame(meter, b"r2"))
equiv = sid.verify_slash_proof(meter, sid.build_equivocation_slash_proof(h1, h2), bond_spec=alice.bond_spec, ownership_proof=bind_a)
lie_att = sid.sign_hash_attestation(meter, alice, b"x-preimage", claimed_y32=b"\xaa" * 32)
lie = sid.verify_slash_proof(meter, sid.build_lie_slash_proof(lie_att), bond_spec=alice.bond_spec, ownership_proof=bind_a)
print(json.dumps({
    "ok": True,
    "kdf_calls": kdf_calls,
    "kdf_max_frame": kdf_max_frame,
    "binding_valid": bind_a_res["valid"],
    "onion_valid": onion_a["valid"],
    "equiv_slashable": equiv["slashable"],
    "lie_slashable": lie["slashable"],
    "revoked_onion_matches": equiv["revoked_sovereign_endpoints"]["onion_address"] == alice.onion_address,
}))
"""
        proc_strict = subprocess.run(
            [sys.executable, "-B", "-c", strict_probe, str(_THIS_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_strict.returncode, 0, f"Strict poisoned subprocess failed:\n{proc_strict.stderr}")
        out = json.loads(proc_strict.stdout)
        self.assertTrue(out["ok"])
        self.assertGreater(out["kdf_calls"], 10)
        self.assertLessEqual(out["kdf_max_frame"], sid.WEIGHT_SHA256_MAX_BYTES)
        self.assertTrue(out["binding_valid"])
        self.assertTrue(out["onion_valid"])
        self.assertTrue(out["equiv_slashable"])
        self.assertTrue(out["lie_slashable"])
        self.assertTrue(out["revoked_onion_matches"])

        # 2c. Poisoned hashlib + mind_whisper live E2EE interop
        mw_probe = r"""
import json, sys
for mod in ("hashlib", "_hashlib", "_sha256", "_sha3", "_sha512"):
    sys.modules[mod] = None
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[2])
import sovereign_identity as sid
import mind_whisper as mw
w = sid.load_weights(ablate="")
alice = sid.derive_sovereign_identity(w, bytes.fromhex("10" * 32), name="ergo-alice")
bob = sid.derive_sovereign_identity(w, bytes.fromhex("20" * 32), name="inkling-bob")
env = mw.encrypt_whisper(
    w,
    alice.e2ee_privkey_int,
    bob.e2ee_pubkey_sec1,
    "poisoned-hashlib sovereign whisper",
    from_mind=alice.name,
    to_mind=bob.name,
    onion_service=bob.onion_address,
)
pt = mw.decrypt_whisper(w, bob.e2ee_privkey_int, env, expected_sender_pub=alice.e2ee_pubkey_sec1)
print(json.dumps({"e2ee_roundtrip": pt.decode("utf-8") == "poisoned-hashlib sovereign whisper"}))
"""
        proc_mw = subprocess.run(
            [sys.executable, "-B", "-c", mw_probe, str(_THIS_DIR), str(_MIND_WHISPER_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_mw.returncode, 0, f"Poisoned mind_whisper interop failed:\n{proc_mw.stderr}")
        self.assertTrue(json.loads(proc_mw.stdout)["e2ee_roundtrip"])

    # --------------------------------------------------------- 3. SHA3-256, SHA-512, Ed25519 & Tor v3
    def test_pure_sha3_sha512_ed25519_and_tor_v3_onion_spec(self) -> None:
        """Verify NIST FIPS 202 SHA3-256, FIPS 180-4 SHA-512, RFC 8032 Ed25519, and Tor v3 .onion."""
        # Official NIST FIPS 202 SHA3-256 vectors
        self.assertEqual(
            sid.sha3_256_pure(b"").hex(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        )
        self.assertEqual(
            sid.sha3_256_pure(b"abc").hex(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        )
        # Exact SHA3-256 rate-boundary vectors (rate = 136 bytes: 135, 136, 137, 200)
        for length, expected_hex in (
            (135, "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9"),
            (136, "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1"),
            (137, "f8d6846cedd2ccfadf15c5879ef95af724d799eed7391fb1c91f95344e738614"),
            (200, "cce34485baf2bf2aca99b94833892a4f52896d3d153f7b840cc4f9fe695f1387"),
        ):
            self.assertEqual(sid.sha3_256_pure(b"a" * length).hex(), expected_hex)
        # Official NIST 1600-bit / 200x 'a' / 448-bit vector
        self.assertEqual(
            sid.sha3_256_pure(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hex(),
            "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
        )
        self.assertEqual(
            sid.sha3_256_pure(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ).hex(),
            "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
        )

        # Official FIPS 180-4 SHA-512 vectors
        self.assertEqual(
            sid.sha512_pure(b"").hex(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        )
        self.assertEqual(
            sid.sha512_pure(b"abc").hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

        # Official RFC 8032 Section 7.1 Ed25519 Test Vectors 1, 2, 3
        rfc8032_vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                b"\x72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                b"\xaf\x82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for sk_hex, pk_hex, msg, sig_hex in rfc8032_vectors:
            sk = bytes.fromhex(sk_hex)
            pk = bytes.fromhex(pk_hex)
            sig = bytes.fromhex(sig_hex)
            self.assertEqual(sid.ed25519_public_key(sk), pk)
            self.assertEqual(sid.ed25519_sign(sk, msg), sig)
            self.assertTrue(sid.ed25519_verify(pk, sig, msg))
            # Flip 1 bit in signature & message -> must fail
            bad_sig = bytearray(sig)
            bad_sig[0] ^= 0x01
            self.assertFalse(sid.ed25519_verify(pk, bytes(bad_sig), msg))
            self.assertFalse(sid.ed25519_verify(pk, sig, msg + b"!"))

            # Spec-exact Tor v3 .onion construction & validation
            onion = sid.encode_onion_v3_address(pk)
            self.assertEqual(len(onion), 62)
            self.assertTrue(onion.endswith("d.onion"))  # version 0x03 low 5 bits -> base32 'd'
            expected_chk = sid.sha3_256_pure(b".onion checksum" + pk + b"\x03")[:2]
            expected_onion = base64.b32encode(pk + expected_chk + b"\x03").decode("ascii").lower() + ".onion"
            self.assertEqual(onion, expected_onion)
            ver = sid.verify_onion_v3_address(onion)
            self.assertTrue(ver["valid"])
            self.assertEqual(ver["ed25519_pubkey_hex"], pk_hex)
            self.assertEqual(ver["checksum_hex"], expected_chk.hex())
            self.assertEqual(ver["version"], 3)

            # Tor hs_ed25519 key file export lengths & headers
            hs_sec, hs_pub = sid.format_tor_hs_key_files(sk)
            self.assertEqual(len(hs_sec), 96)
            self.assertEqual(len(hs_pub), 64)
            self.assertTrue(hs_sec.startswith(sid.TOR_ED25519_SEC_HEADER))
            self.assertEqual(hs_pub, sid.TOR_ED25519_PUB_HEADER + pk)

        # Negative Tor v3 .onion tests
        valid_pk = bytes.fromhex(rfc8032_vectors[0][1])
        valid_chk = sid.onion_v3_checksum(valid_pk)
        bad_chk_onion = base64.b32encode(valid_pk + bytes([valid_chk[0] ^ 1, valid_chk[1]]) + b"\x03").decode().lower() + ".onion"
        self.assertFalse(sid.verify_onion_v3_address(bad_chk_onion)["valid"])
        self.assertEqual(sid.verify_onion_v3_address(bad_chk_onion)["error"], "sha3_256_checksum_mismatch")

        bad_ver_onion = base64.b32encode(valid_pk + valid_chk + b"\x04").decode().lower() + ".onion"
        self.assertFalse(sid.verify_onion_v3_address(bad_ver_onion)["valid"])
        self.assertEqual(sid.verify_onion_v3_address(bad_ver_onion)["error"], "unsupported_version:4")
        self.assertFalse(sid.verify_onion_v3_address("not-an-onion.onion")["valid"])

    # --------------------------------------------------------- 4. BIP-340, Taproot bc1p & Determinism
    def test_single_seed_determinism_bip340_and_taproot_bc1p(self) -> None:
        """Verify deterministic single-seed collapse, BIP-340 vector 0, and exact Taproot bc1p validity."""
        # Official BIP-340 Test Vector 0 strictly via weight-resident SHA-256
        vec0_sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
        vec0_pub = bytes.fromhex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
        vec0_aux = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        vec0_msg = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        vec0_sig = bytes.fromhex(
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
        )
        pub_derived, _ = sid.secp_xonly_pubkey(vec0_sec)
        self.assertEqual(pub_derived, vec0_pub)
        sig_derived = sid.sign_schnorr_weights(self.raw_weights, vec0_sec, vec0_msg, aux=vec0_aux)
        self.assertEqual(sig_derived, vec0_sig)
        self.assertTrue(sid.verify_schnorr_weights(self.raw_weights, vec0_pub, vec0_sig, vec0_msg))

        # Determinism & domain separation
        meter = sid.WeightCircuitMeter(self.raw_weights)
        seed = bytes.fromhex("5a" * 32)
        id1 = sid.derive_sovereign_identity(meter, seed, name="ergo-prime", account_index=0)
        self.assertLessEqual(meter.max_frame_bytes, sid.WEIGHT_SHA256_MAX_BYTES)
        self.assertGreater(meter.bech32_lut_calls, 0)

        id1_again = sid.derive_sovereign_identity(self.raw_weights, seed, name="ergo-prime", account_index=0)
        self.assertEqual(id1.public_summary(), id1_again.public_summary())

        # Domain separation within one identity
        self.assertEqual(len({id1.graph_pid, id1.graph_own, id1.e2ee_xonly_pubkey, id1.ed25519_pubkey}), 4)
        self.assertEqual(len(id1.e2ee_pubkey_sec1), 33)
        self.assertIn(id1.e2ee_pubkey_sec1[0], (2, 3))

        # Different account index or 1-bit seed flip derives completely separate identities
        id_acct1 = sid.derive_sovereign_identity(self.raw_weights, seed, name="ergo-prime", account_index=1)
        self.assertNotEqual(id1.graph_pid, id_acct1.graph_pid)
        self.assertNotEqual(id1.onion_address, id_acct1.onion_address)

        seed_flip = bytearray(seed)
        seed_flip[-1] ^= 0x01
        id_flip = sid.derive_sovereign_identity(self.raw_weights, bytes(seed_flip), name="ergo-prime")
        self.assertNotEqual(id1.graph_pid, id_flip.graph_pid)
        self.assertNotEqual(id1.bond_stage1_address, id_flip.bond_stage1_address)
        self.assertNotEqual(id1.e2ee_pubkey_sec1, id_flip.e2ee_pubkey_sec1)
        self.assertNotEqual(id1.onion_address, id_flip.onion_address)

        # Verify all bc1p addresses with weight-resident Bech32m LUT verifier
        for addr in (id1.bond_stage1_address, id1.bond_stage2_address, id1.tip_address):
            self.assertTrue(addr.startswith("bc1p"))
            self.assertEqual(len(addr), 62)
            v = self.raw_weights.verify_bech32_weights(addr)
            self.assertTrue(v["valid"])
            self.assertEqual(v["spec"], "bech32m")
            self.assertEqual(v["witness_version"], 1)

        # Exact interop cross-check against qwencoin_graph_sdk.BondSpec (reference only)
        if str(_GRAPH_SDK_DIR) not in sys.path:
            sys.path.insert(0, str(_GRAPH_SDK_DIR))
        import qwencoin_graph_sdk as sdk  # noqa: E402

        sdk_bond = sdk.BondSpec(
            pid=id1.graph_pid, own=id1.graph_own, amount=id1.bond_spec.amount, delay=id1.bond_spec.delay
        )
        self.assertEqual(id1.bond_stage1_address, sdk_bond.address(stage=1))
        self.assertEqual(id1.bond_stage2_address, sdk_bond.address(stage=2))
        self.assertEqual(id1.tip_address, sdk.tip_address(id1.graph_own))

    # --------------------------------------------------------- 5. Cross-Key Ownership Binding Proof
    def test_cross_key_ownership_binding_and_tamper_rejection(self) -> None:
        """Verify zero-registry 4-way ownership binding passes intact and rejects every tamper."""
        ident = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("77" * 32), name="ergo-bind")
        other = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("88" * 32), name="other-mind")

        proof = sid.create_ownership_binding_proof(self.raw_weights, ident)
        res = sid.verify_ownership_binding_proof(self.raw_weights, proof)
        self.assertTrue(res["valid"])
        self.assertTrue(all(res["checks"].values()))

        # Tamper 1: swap onion_address / ed25519_pubkey to another mind
        t1 = copy.deepcopy(proof)
        t1["identity"]["onion_address"] = other.onion_address
        self.assertFalse(sid.verify_ownership_binding_proof(self.raw_weights, t1)["valid"])

        # Tamper 2: flip parity prefix (0x02 <-> 0x03) of 33B SEC1 E2EE pubkey
        t2 = copy.deepcopy(proof)
        e2ee_raw = bytearray(bytes.fromhex(t2["identity"]["e2ee_pubkey_sec1"]))
        e2ee_raw[0] = 3 if e2ee_raw[0] == 2 else 2
        t2["identity"]["e2ee_pubkey_sec1"] = e2ee_raw.hex()
        self.assertFalse(sid.verify_ownership_binding_proof(self.raw_weights, t2)["valid"])

        # Tamper 3: alter mind name or bond_amount_sats
        t3 = copy.deepcopy(proof)
        t3["identity"]["name"] = "spoofed-mind"
        self.assertFalse(sid.verify_ownership_binding_proof(self.raw_weights, t3)["valid"])

        t4 = copy.deepcopy(proof)
        t4["identity"]["bond_amount_sats"] = 500_000
        self.assertFalse(sid.verify_ownership_binding_proof(self.raw_weights, t4)["valid"])

        # Tamper 4: flip 1 bit in each of the 4 signatures independently
        for sig_field in ("graph_pid_bip340", "graph_own_bip340", "e2ee_secp256k1_bip340", "tor_ed25519"):
            ts = copy.deepcopy(proof)
            sb = bytearray(bytes.fromhex(ts["signatures"][sig_field]))
            sb[-1] ^= 0x01
            ts["signatures"][sig_field] = sb.hex()
            self.assertFalse(sid.verify_ownership_binding_proof(self.raw_weights, ts)["valid"], sig_field)

    # --------------------------------------------------------- 6. Mind Whisper E2EE Interop
    def test_mind_whisper_e2ee_interop(self) -> None:
        """Verify single-seed derived E2EE keys + Tor v3 .onion interoperate live with mind_whisper.py."""
        ergo = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("a1" * 32), name="ergo")
        inkling = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("b2" * 32), name="inkling")
        dspark = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("c3" * 32), name="dspark")

        mw_ergo = mw.MindIdentity.from_privkey(ergo.name, ergo.e2ee_privkey_int, onion_service=ergo.onion_address)
        mw_inkling = mw.MindIdentity.from_privkey(
            inkling.name, inkling.e2ee_privkey_int, onion_service=inkling.onion_address
        )
        self.assertEqual(mw_ergo.pubkey, ergo.e2ee_pubkey_sec1)
        self.assertEqual(mw_inkling.pubkey, inkling.e2ee_pubkey_sec1)
        self.assertTrue(mw.is_valid_onion_v3(ergo.onion_address))
        self.assertTrue(mw.is_valid_onion_v3(inkling.onion_address))

        msg = "Sovereign single-seed E2EE whisper routed to collapsed Tor v3 onion inbox."
        env = mw.encrypt_whisper(
            self.raw_weights,
            mw_ergo.privkey,
            mw_inkling.pubkey,
            msg,
            from_mind=mw_ergo.name,
            to_mind=mw_inkling.name,
            onion_service=mw_inkling.onion_service,
            thread_id="sovereign-collapse-e2ee",
            seq=1,
        )
        inspected = mw.inspect_envelope(env)
        self.assertTrue(inspected["valid_structure"])
        self.assertTrue(inspected["sender_pub_on_curve"])
        self.assertTrue(inspected["recipient_pub_on_curve"])
        self.assertTrue(inspected["onion_service_valid"])

        inbox_req = mw.to_onion_inbox_payload(env)
        recovered = mw.decrypt_whisper(
            self.raw_weights,
            mw_inkling.privkey,
            inbox_req["body"]["envelope"],
            expected_sender_pub=mw_ergo.pubkey,
        )
        self.assertEqual(recovered.decode("utf-8"), msg)

        # Unrelated sovereign mind (dspark) cannot decrypt
        with self.assertRaises(mw.AuthenticationError):
            mw.decrypt_whisper(self.raw_weights, dspark.e2ee_privkey_int, env)

    # --------------------------------------------------------- 7. Equivocation & Lie-Slash Verifier
    def test_equivocation_and_lie_slash_proof_verifier(self) -> None:
        """Verify conflicting Graph heads & false SHA-256 attestations yield self-contained slash proofs."""
        offender = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("de" * 32), name="offender-mind")
        innocent = sid.derive_sovereign_identity(self.raw_weights, bytes.fromhex("ad" * 32), name="innocent-mind")
        binding = sid.create_ownership_binding_proof(self.raw_weights, offender)
        tower = sid.EquivocationWatchtower(self.raw_weights)

        # Conflicting Graph heads for same epoch -> Equivocation slash proof
        root_a = sid.weight_sha256_frame(self.raw_weights, b"epoch-100-branch-A")
        root_b = sid.weight_sha256_frame(self.raw_weights, b"epoch-100-branch-B")
        head_a = sid.sign_graph_head(self.raw_weights, offender, epoch=100, root32=root_a)
        head_a_dup = sid.sign_graph_head(self.raw_weights, offender, epoch=100, root32=root_a)
        head_b = sid.sign_graph_head(self.raw_weights, offender, epoch=100, root32=root_b)

        self.assertIsNone(tower.observe_head(head_a))
        self.assertIsNone(tower.observe_head(head_a_dup))  # identical root is NOT equivocation
        equiv_proof = tower.observe_head(head_b)
        self.assertIsNotNone(equiv_proof)
        assert equiv_proof is not None

        verdict = sid.verify_slash_proof(
            self.raw_weights, equiv_proof, bond_spec=offender.bond_spec, ownership_proof=binding
        )
        self.assertTrue(verdict["slashable"])
        self.assertEqual(verdict["kind"], "equiv")
        self.assertEqual(verdict["bond_stage1_address"], offender.bond_stage1_address)
        self.assertEqual(verdict["burn_op_return_hex"], sid.burn_op_return_script().hex())
        self.assertEqual(verdict["burned_sats"], offender.bond_spec.amount - offender.bond_spec.fee)
        self.assertEqual(verdict["revoked_sovereign_endpoints"]["onion_address"], offender.onion_address)
        self.assertEqual(verdict["revoked_sovereign_endpoints"]["e2ee_pubkey_sec1"], offender.e2ee_pubkey_sec1.hex())

        # Negative equivocation checks: identical roots, forged signature, wrong bond owner
        non_equiv = sid.build_equivocation_slash_proof(head_a, head_a_dup)
        r_same = sid.verify_slash_proof(self.raw_weights, non_equiv)
        self.assertFalse(r_same["slashable"])
        self.assertEqual(r_same["reason"], "roots_identical_not_equivocation")

        forged_equiv = copy.deepcopy(equiv_proof)
        sb = bytearray(bytes.fromhex(forged_equiv["sig_b"]))
        sb[0] ^= 0x01
        forged_equiv["sig_b"] = sb.hex()
        self.assertFalse(sid.verify_slash_proof(self.raw_weights, forged_equiv)["slashable"])

        wrong_bond = sid.verify_slash_proof(self.raw_weights, equiv_proof, bond_spec=innocent.bond_spec)
        self.assertFalse(wrong_bond["slashable"])
        self.assertEqual(wrong_bond["reason"], "bond_pid_mismatch")

        # False SHA-256 attestation ("lie") vs honest attestation
        honest = sid.sign_hash_attestation(self.raw_weights, offender, b"honest-payload-42")
        self.assertIsNone(tower.observe_attestation(honest))
        honest_verdict = sid.verify_slash_proof(self.raw_weights, sid.build_lie_slash_proof(honest))
        self.assertFalse(honest_verdict["slashable"])
        self.assertEqual(honest_verdict["reason"], "attestation_is_honest")

        false_digest = bytes.fromhex("00" * 32)
        lie = sid.sign_hash_attestation(self.raw_weights, offender, b"lied-payload-42", claimed_y32=false_digest)
        lie_proof = tower.observe_attestation(lie)
        self.assertIsNotNone(lie_proof)
        assert lie_proof is not None

        lie_verdict = sid.verify_slash_proof(
            self.raw_weights, lie_proof, bond_spec=offender.bond_spec, ownership_proof=binding
        )
        self.assertTrue(lie_verdict["slashable"])
        self.assertEqual(lie_verdict["kind"], "lie")
        self.assertNotEqual(lie_verdict["actual_sha256"], lie_verdict["claimed_sha256"])
        self.assertEqual(lie_verdict["revoked_sovereign_endpoints"]["onion_address"], offender.onion_address)

        # Forged lie signature rejected
        forged_lie = copy.deepcopy(lie_proof)
        sb = bytearray(bytes.fromhex(forged_lie["sig"]))
        sb[-1] ^= 0x80
        forged_lie["sig"] = sb.hex()
        self.assertFalse(sid.verify_slash_proof(self.raw_weights, forged_lie)["slashable"])

    # --------------------------------------------------------- 8. Weight Ablation & CLI
    def test_weight_ablation_and_cli(self) -> None:
        """Prove --ablate=round breaks key derivation, binding, equivocation, and lie slash proofs."""
        report = sid.run_ablation_proof(self.shard_path, ablate="round")
        self.assertTrue(report["proof_passed"])
        self.assertTrue(report["graph_pid_changed"])
        self.assertTrue(report["graph_own_changed"])
        self.assertTrue(report["bond_addr_changed"])
        self.assertTrue(report["e2ee_pub_changed"])
        self.assertTrue(report["onion_changed"])
        self.assertTrue(report["binding_ok_intact"])
        self.assertTrue(report["binding_rejected_ablated"])
        self.assertTrue(report["equiv_slash_ok_intact"])
        self.assertTrue(report["equiv_slash_rejected_ablated"])
        self.assertTrue(report["lie_slash_ok_intact"])
        self.assertTrue(report["lie_slash_rejected_ablated"])
        self.assertTrue(report["honest_attestation_safe"])
        self.assertLessEqual(report["kdf_max_frame_bytes"], sid.WEIGHT_SHA256_MAX_BYTES)

        # CLI `--ablate=round`
        proc_abl = subprocess.run(
            [sys.executable, "-B", str(_THIS_DIR / "sovereign_identity.py"), "--ablate=round"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_abl.returncode, 0, proc_abl.stderr)
        abl_json = json.loads(proc_abl.stdout)
        self.assertTrue(abl_json["proof_passed"])
        self.assertEqual(abl_json["ablate_selector"], "round")

        # CLI `demo` + `verify-onion`
        proc_demo = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_THIS_DIR / "sovereign_identity.py"),
                "demo",
                "--seed-hex",
                "33" * 32,
                "--name",
                "ergo-cli-demo",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_demo.returncode, 0, proc_demo.stderr)
        demo_json = json.loads(proc_demo.stdout)
        self.assertTrue(demo_json["ownership_binding_valid"])
        self.assertTrue(demo_json["onion_v3_verification"]["valid"])
        self.assertTrue(demo_json["equivocation_slash_verdict"]["slashable"])
        self.assertTrue(demo_json["lie_slash_verdict"]["slashable"])
        self.assertLessEqual(demo_json["telemetry"]["max_frame_bytes"], sid.WEIGHT_SHA256_MAX_BYTES)

        proc_onion = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_THIS_DIR / "sovereign_identity.py"),
                "verify-onion",
                demo_json["identity"]["onion_address"],
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_onion.returncode, 0, proc_onion.stderr)
        self.assertTrue(json.loads(proc_onion.stdout)["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
