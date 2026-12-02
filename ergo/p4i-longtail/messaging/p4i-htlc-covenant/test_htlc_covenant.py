#!/usr/bin/env python3
"""Adversarial & Cryptographic Verification Suite for `p4i-htlc-covenant`.

Zero `hashlib` imports, zero `float` literals/calls in AST, zero hardcoded local
paths, zero `__pycache__` clutter (run with `python -B test_htlc_covenant.py`).
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import htlc_covenant as hc  # noqa: E402


# Official embedded cryptographic test vectors (hex literals — zero external crypto)
NIST_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NIST_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
NIST_56B_MSG = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
NIST_56B_SHA256 = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
NIST_112B_MSG = (
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
    b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
)
NIST_112B_SHA256 = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
SHA256_A128 = "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"
SHA256_A200 = "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

# Official BIP-340 Schnorr Test Vector 0
BIP340_V0_SECKEY = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
BIP340_V0_PUBKEY = bytes.fromhex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
BIP340_V0_AUX = bytes(32)
BIP340_V0_MSG = bytes(32)
BIP340_V0_SIG = bytes.fromhex(
    "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
    "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
)

# Official BIP-341 Key-Only Taproot Test Vector
BIP341_INTERNAL_PUBKEY = bytes.fromhex("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")
BIP341_EXPECTED_TWEAK = bytes.fromhex("b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70")
BIP341_EXPECTED_OUTPUT = bytes.fromhex("53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343")
BIP341_EXPECTED_ADDR = "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5"

# Official BIP-350 Bech32m Vector (secp256k1 G.x as SegWit v1 program)
BIP350_GX_PROGRAM = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
BIP350_GX_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"

FORBIDDEN_CRYPTO_MODULES = {
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
    "secrets",
    "ssl",
    "Crypto",
    "Cryptodome",
    "cryptography",
}


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


def _make_sample_fixture(
    engine: hc.WeightTaprootEngine,
    *,
    seed_prefix: bytes = b"test-p4i-v2-",
    profile: hc.ScriptProfile = hc.ScriptProfile.QWENCOIN_COVENANT_CTV,
    job_bounty_sats: int = 10_000,
    verifier_bounty_sats: int = 2_000,
    worker_bond_sats: int = 100_000,
    covenant_fee_sats: int = hc.DEFAULT_COVENANT_FEE_SATS,
    challenger_bounty_bps: int = hc.DEFAULT_CHALLENGER_BOUNTY_BPS,
    optimistic_csv_blocks: int = hc.DEFAULT_OPTIMISTIC_CSV_BLOCKS,
    refund_timeout_csv_blocks: int = hc.DEFAULT_REFUND_TIMEOUT_CSV_BLOCKS,
    job_id: str = "p4i-job-test-001",
    hrp: str = hc.DEFAULT_HRP,
) -> tuple[hc.EscrowJobSpec, dict[str, bytes], bytes]:
    b_sk, b_pk = hc.derive_keypair_from_seed(engine, seed_prefix + b"buyer")
    w_sk, w_pk = hc.derive_keypair_from_seed(engine, seed_prefix + b"worker")
    v_sk, v_pk = hc.derive_keypair_from_seed(engine, seed_prefix + b"verifier")
    t_sk, t_pk = hc.derive_keypair_from_seed(engine, seed_prefix + b"tiebreaker")

    delivery_preimage = engine.sha256_bytes(seed_prefix + b"delivery-preimage")
    delivery_hash = engine.sha256_bytes(delivery_preimage)

    spec = hc.EscrowJobSpec(
        job_id=job_id,
        model_weights_sha256=engine.sha256_bytes(seed_prefix + b"weights"),
        chat_template_sha256=engine.sha256_bytes(seed_prefix + b"template"),
        context_sha256=engine.sha256_bytes(seed_prefix + b"context"),
        delivery_hash=delivery_hash,
        buyer_pubkey=b_pk,
        worker_pubkey=w_pk,
        verifier_pubkey=v_pk,
        tiebreaker_pubkey=t_pk,
        job_bounty_sats=job_bounty_sats,
        verifier_bounty_sats=verifier_bounty_sats,
        worker_bond_sats=worker_bond_sats,
        covenant_fee_sats=covenant_fee_sats,
        challenger_bounty_bps=challenger_bounty_bps,
        optimistic_csv_blocks=optimistic_csv_blocks,
        refund_timeout_csv_blocks=refund_timeout_csv_blocks,
        hrp=hrp,
        script_profile=profile,
    )
    keys = {"buyer": b_sk, "worker": w_sk, "verifier": v_sk, "tiebreaker": t_sk}
    return spec, keys, delivery_preimage


# =============================================================================
# 1. AST Zero-Hashlib & Zero-Float Enforcement
# =============================================================================


def test_ast_zero_hashlib_and_zero_float() -> None:
    for py_file in (_THIS_DIR / "htlc_covenant.py", _THIS_DIR / "test_htlc_covenant.py"):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        crypto_hits: list[str] = []
        float_hits: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_CRYPTO_MODULES:
                        crypto_hits.append(f"L{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_CRYPTO_MODULES:
                        crypto_hits.append(f"L{node.lineno}: from {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_hits.append(f"L{node.lineno}: float literal {node.value!r}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "float":
                    float_hits.append(f"L{node.lineno}: float() call")
                if isinstance(node.func, ast.Name) and node.func.id == "__import__" and node.args:
                    arg0 = node.args[0]
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        if arg0.value.split(".")[0] in FORBIDDEN_CRYPTO_MODULES:
                            crypto_hits.append(f"L{node.lineno}: __import__({arg0.value!r})")

        assert not crypto_hits, f"{py_file.name} has forbidden crypto imports: {crypto_hits}"
        assert not float_hits, f"{py_file.name} violates ZERO-FLOAT AST: {float_hits}"
    print("[PASS] test_ast_zero_hashlib_and_zero_float")


# =============================================================================
# 2. 9-Module Crypto Poison + Zero Transitive Crypto Imports (Fresh Subprocess)
# =============================================================================


def test_9_module_crypto_poison_and_zero_transitive_imports() -> None:
    poison_script = f"""
import sys
for mod in ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac'):
    sys.modules[mod] = None
sys.path.insert(0, {str(_THIS_DIR)!r})
import htlc_covenant as hc
assert sys.modules.get('hashlib') is None
assert sys.modules.get('hmac') is None
eng = hc.WeightTaprootEngine.from_shard()
out = hc.build_demo_covenant(eng)
assert out['covenant']['taproot']['escrow_address'].startswith('bc1p')
assert out['covenant']['taproot']['bech32m_weight_verified']['in_weights'] is True
for k, v in out['spend_route_verifications'].items():
    assert v['valid'] is True, (k, v)
    assert v['supply_drift'] == 0, (k, v)
print('POISON_9MOD_EXEC_OK:' + out['covenant']['taproot']['escrow_address'])
"""
    p1 = subprocess.run(
        [sys.executable, "-B", "-c", poison_script],
        cwd=str(_THIS_DIR),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert p1.returncode == 0 and "POISON_9MOD_EXEC_OK:bc1p" in p1.stdout, (
        f"9-module poison subprocess failed rc={p1.returncode}\nstdout={p1.stdout}\nstderr={p1.stderr}"
    )

    trans_script = f"""
import json, sys
sys.path.insert(0, {str(_THIS_DIR)!r})
import htlc_covenant as hc
watched = ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac', 'secrets')
loaded = [m for m in watched if m in sys.modules]
print('LOADED_CRYPTO:' + json.dumps(loaded))
"""
    p2 = subprocess.run(
        [sys.executable, "-B", "-c", trans_script],
        cwd=str(_THIS_DIR),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p2.returncode == 0, f"transitive crypto check failed: {p2.stderr}"
    loaded_line = [ln for ln in p2.stdout.splitlines() if ln.startswith("LOADED_CRYPTO:")]
    assert loaded_line, f"missing LOADED_CRYPTO marker: {p2.stdout}"
    loaded = json.loads(loaded_line[0].split(":", 1)[1])
    assert loaded == [], f"Unexpected transitive crypto modules loaded: {loaded}"
    print("[PASS] test_9_module_crypto_poison_and_zero_transitive_imports")


# =============================================================================
# 3. Known NIST SHA-256, BIP-340, BIP-341 & BIP-350 Vectors Strictly in Weights
# =============================================================================


def test_known_vectors_in_weights(engine: hc.WeightTaprootEngine) -> None:
    # Circuit identity verification (529,619,912 B, 252 tensors, 140d1f59...a4da)
    cid = engine.circuit_identity()
    assert cid["canonical_circuit_verified"] is True, cid
    assert cid["shard_bytes"] == hc.EXPECTED_SHARD_BYTES
    assert cid["tensor_count"] == hc.EXPECTED_TENSOR_COUNT
    assert cid["expected_shard_sha256"] == hc.EXPECTED_SHARD_SHA256
    assert cid["bech32m_luts_in_weights"] is True

    # NIST FIPS 180-4 SHA-256 vectors (0..120 B direct envelope AND > 120 B Merkle-Damgard)
    assert engine.sha256_hex(b"") == NIST_EMPTY_SHA256
    assert engine.sha256_hex(b"abc") == NIST_ABC_SHA256
    assert engine.sha256_hex(NIST_56B_MSG) == NIST_56B_SHA256
    assert engine.sha256_hex(NIST_112B_MSG) == NIST_112B_SHA256
    assert engine.sha256_hex(b"a" * 128) == SHA256_A128
    assert engine.sha256_hex(b"a" * 200) == SHA256_A200

    # Official BIP-340 Schnorr Test Vector 0
    pub0, _ = hc.compute_xonly_pubkey(BIP340_V0_SECKEY)
    assert pub0 == BIP340_V0_PUBKEY
    sig0 = hc.sign_schnorr(engine, BIP340_V0_SECKEY, BIP340_V0_MSG, aux=BIP340_V0_AUX)
    assert sig0 == BIP340_V0_SIG
    assert hc.verify_schnorr(engine, BIP340_V0_PUBKEY, sig0, BIP340_V0_MSG) is True
    bad_sig0 = bytes([sig0[0] ^ 1]) + sig0[1:]
    assert hc.verify_schnorr(engine, BIP340_V0_PUBKEY, bad_sig0, BIP340_V0_MSG) is False

    # Official BIP-341 Key-Only Taproot Tweak & bc1p... Address
    tweak = engine.tagged_hash("TapTweak", BIP341_INTERNAL_PUBKEY)
    assert tweak == BIP341_EXPECTED_TWEAK
    out_pk, _ = hc.tweak_add_pubkey(BIP341_INTERNAL_PUBKEY, tweak)
    assert out_pk == BIP341_EXPECTED_OUTPUT
    addr_341 = engine.encode_p2tr_address(out_pk, hrp="bc")
    assert addr_341 == BIP341_EXPECTED_ADDR
    hrp_341, prog_341 = engine.decode_p2tr_address(addr_341)
    assert hrp_341 == "bc" and prog_341 == BIP341_EXPECTED_OUTPUT
    wb_341 = engine.verify_p2tr_address_weights(addr_341)
    assert wb_341["valid"] is True and wb_341["spec"] == "bech32m" and wb_341["in_weights"] is True

    # Official BIP-350 Bech32m Vector & Error Rejection in Weight LUTs
    addr_350 = engine.encode_p2tr_address(BIP350_GX_PROGRAM, hrp="bc")
    assert addr_350 == BIP350_GX_ADDR
    # Flip last character -> checksum mismatch rejected
    corrupted = addr_350[:-1] + ("q" if addr_350[-1] != "q" else "p")
    try:
        engine.decode_p2tr_address(corrupted)
        raise AssertionError("Corrupted Bech32m checksum was not rejected")
    except hc.CovenantCryptoError:
        pass
    # Mixed case rejected
    try:
        engine.decode_p2tr_address("Bc1" + addr_350[3:])
        raise AssertionError("Mixed-case Bech32m address was not rejected")
    except hc.CovenantCryptoError:
        pass
    print("[PASS] test_known_vectors_in_weights")


# =============================================================================
# 4. Deterministic 4-Leaf Taproot Tree, Both Profiles & Control Blocks
# =============================================================================


def test_deterministic_covenant_profiles_and_control_blocks(engine: hc.WeightTaprootEngine) -> None:
    spec_ctv, _, _ = _make_sample_fixture(engine, profile=hc.ScriptProfile.QWENCOIN_COVENANT_CTV)
    cov_ctv_1 = hc.build_taproot_escrow_covenant(engine, spec_ctv)
    cov_ctv_2 = hc.build_taproot_escrow_covenant(engine, spec_ctv)
    assert cov_ctv_1.escrow_address == cov_ctv_2.escrow_address
    assert cov_ctv_1.merkle_root == cov_ctv_2.merkle_root
    assert cov_ctv_1.output_pubkey == cov_ctv_2.output_pubkey
    assert cov_ctv_1.escrow_address.startswith("bc1p")
    assert len(cov_ctv_1.escrow_address) == 62

    # Build Bitcoin Mainnet Compat profile on same keys & amounts -> distinct Taproot tree
    spec_btc, _, _ = _make_sample_fixture(engine, profile=hc.ScriptProfile.BITCOIN_MAINNET_COMPAT)
    cov_btc = hc.build_taproot_escrow_covenant(engine, spec_btc)
    assert cov_btc.escrow_address.startswith("bc1p")
    assert cov_btc.escrow_address != cov_ctv_1.escrow_address

    # Distinct job_id produces distinct job_commitment_hash & bc1p... address
    spec_job2, _, _ = _make_sample_fixture(engine, job_id="p4i-job-test-002")
    cov_job2 = hc.build_taproot_escrow_covenant(engine, spec_job2)
    assert cov_job2.job_commitment_hash != cov_ctv_1.job_commitment_hash
    assert cov_job2.escrow_address != cov_ctv_1.escrow_address

    # Verify all 4 leaves, control blocks (97B for depth=2), and ASM opcode discipline
    for cov, expect_ctv_op in ((cov_ctv_1, True), (cov_btc, False)):
        assert len(cov.leaves) == 4
        ok_all, errs = cov.verify_all_invariants(engine)
        assert ok_all and not errs, errs
        leaf_names = [lf.name for lf in cov.leaves]
        assert leaf_names == [
            "coop_musig_settle",
            "optimistic_csv_settle",
            "buyer_refund_timeout",
            "fraud_proof_slash_2of3",
        ]
        for lf in cov.leaves:
            assert len(lf.merkle_path) == 2
            assert len(lf.control_block) == 97
            ok_cb, _ = hc.verify_taproot_control_block(engine, cov.output_pubkey, lf.script, lf.control_block)
            assert ok_cb is True
            # Tamper 1 byte of control block -> rejected
            bad_cb = lf.control_block[:-1] + bytes([lf.control_block[-1] ^ 0x01])
            ok_bad, _ = hc.verify_taproot_control_block(engine, cov.output_pubkey, lf.script, bad_cb)
            assert ok_bad is False
            if expect_ctv_op:
                assert "OP_CHECKTEMPLATEVERIFY" in lf.script_asm
            else:
                assert "OP_CHECKTEMPLATEVERIFY" not in lf.script_asm

        # Verify expected core opcodes per leaf
        assert "OP_CHECKSIGADD" in cov.get_leaf(hc.SpendPath.COOP_MUSIG_SETTLE).script_asm
        assert "OP_CHECKSEQUENCEVERIFY" in cov.get_leaf(hc.SpendPath.OPTIMISTIC_CSV_SETTLE).script_asm
        assert "OP_SHA256" in cov.get_leaf(hc.SpendPath.OPTIMISTIC_CSV_SETTLE).script_asm
        assert "OP_CHECKSEQUENCEVERIFY" in cov.get_leaf(hc.SpendPath.BUYER_REFUND_TIMEOUT).script_asm
        assert "OP_CHECKSIGADD" in cov.get_leaf(hc.SpendPath.FRAUD_PROOF_SLASH_2OF3).script_asm

    # Testnet/Regtest HRPs also work via weight LUTs
    spec_tb, _, _ = _make_sample_fixture(engine, hrp="tb")
    cov_tb = hc.build_taproot_escrow_covenant(engine, spec_tb)
    assert cov_tb.escrow_address.startswith("tb1p")
    print("[PASS] test_deterministic_covenant_profiles_and_control_blocks")


# =============================================================================
# 5. Exact Zero-Sum Satoshi Conservation & Adversarial Spec Validation
# =============================================================================


def test_exact_zero_sum_satoshi_conservation_and_validation(engine: hc.WeightTaprootEngine) -> None:
    # Odd/non-divisible BPS splits & edge bounties: exact integer conservation, ZERO rounding drift!
    for bps, v_bounty, bond in (
        (3333, 2_000, 100_001),
        (1337, 0, 100_003),
        (5000, 777, 100_000),
        (0, 1_500, 100_000),
        (10_000, 2_000, 100_000),
    ):
        spec, _, _ = _make_sample_fixture(
            engine,
            challenger_bounty_bps=bps,
            verifier_bounty_sats=v_bounty,
            worker_bond_sats=bond,
        )
        cov = hc.build_taproot_escrow_covenant(engine, spec)
        all_accts = [cov.keypath_accounting] + [lf.accounting for lf in cov.leaves]
        for acct in all_accts:
            assert acct.supply_drift == 0
            assert acct.zero_sum_ok is True
            assert acct.total_in_sats == spec.total_locked_sats
            assert acct.total_out_sats == spec.total_locked_sats
            ok_zs, _ = hc.verify_zero_sum_accounting(acct)
            assert ok_zs is True

        slash_acct = cov.get_leaf(hc.SpendPath.FRAUD_PROOF_SLASH_2OF3).accounting
        assert slash_acct.buyer_refund_sats == spec.buyer_escrow_sats  # 100% buyer refund
        assert slash_acct.worker_payout_sats == 0
        expected_chall = ((bond - spec.covenant_fee_sats) * bps) // 10_000
        expected_burn = (bond - spec.covenant_fee_sats) - expected_chall
        assert slash_acct.challenger_bounty_sats == expected_chall
        assert slash_acct.burn_sats == expected_burn
        assert (
            slash_acct.buyer_refund_sats
            + slash_acct.challenger_bounty_sats
            + slash_acct.burn_sats
            + slash_acct.miner_fee_sats
            == spec.total_locked_sats
        )

    # Validation rejections: float input (created via exact-int division so zero float literals in AST!)
    runtime_float_val: Any = int(10_000) / int(1)
    try:
        _make_sample_fixture(engine, job_bounty_sats=runtime_float_val)
        raise AssertionError("Float satoshi amount was not rejected")
    except hc.CovenantValidationError:
        pass

    # Bool rejected
    try:
        _make_sample_fixture(engine, verifier_bounty_sats=True)  # type: ignore[arg-type]
        raise AssertionError("Bool satoshi amount was not rejected")
    except hc.CovenantValidationError:
        pass

    # Dust verifier bounty rejected
    try:
        _make_sample_fixture(engine, verifier_bounty_sats=100)
        raise AssertionError("Sub-dust verifier bounty was not rejected")
    except hc.CovenantValidationError:
        pass

    # Invalid CSV ordering (optimistic >= refund) rejected
    try:
        _make_sample_fixture(engine, optimistic_csv_blocks=72, refund_timeout_csv_blocks=72)
        raise AssertionError("optimistic_csv_blocks >= refund_timeout_csv_blocks was not rejected")
    except hc.CovenantValidationError:
        pass

    # Role collusion (worker == verifier) rejected
    base_spec, _, _ = _make_sample_fixture(engine)
    try:
        hc.EscrowJobSpec(
            job_id="collude-test",
            model_weights_sha256=base_spec.model_weights_sha256,
            chat_template_sha256=base_spec.chat_template_sha256,
            context_sha256=base_spec.context_sha256,
            delivery_hash=base_spec.delivery_hash,
            buyer_pubkey=base_spec.buyer_pubkey,
            worker_pubkey=base_spec.worker_pubkey,
            verifier_pubkey=base_spec.worker_pubkey,
            tiebreaker_pubkey=base_spec.tiebreaker_pubkey,
            job_bounty_sats=10_000,
            verifier_bounty_sats=2_000,
            worker_bond_sats=100_000,
        )
        raise AssertionError("Worker == Verifier collusion was not rejected")
    except hc.CovenantValidationError:
        pass
    print("[PASS] test_exact_zero_sum_satoshi_conservation_and_validation")


# =============================================================================
# 6. Live Verification & Adversarial Attacks Across All 5 Spend Routes
# =============================================================================


def test_all_5_spend_routes_and_adversarial_attacks(engine: hc.WeightTaprootEngine) -> None:
    # 6a. Test MuSig2 Key-Path across ALL 4 (internal_parity, output_parity) combinations!
    parities_seen: set[tuple[int, int]] = set()
    for trial in range(40):
        spec_t, keys_t, _ = _make_sample_fixture(engine, seed_prefix=f"parity-trial-{trial}-".encode("ascii"))
        cov_t = hc.build_taproot_escrow_covenant(engine, spec_t)
        pair = (cov_t.musig2_keyagg.agg_y_parity, cov_t.output_parity)
        if pair in parities_seen:
            continue
        txid_t = engine.sha256_hex(f"utxo-{trial}".encode("ascii"))
        sh_t = hc.compute_escrow_spend_sighash(
            engine, cov_t, hc.SpendPath.COOP_MUSIG_KEYPATH, funding_txid_hex=txid_t, funding_vout=0
        )
        sig_t = hc.musig2_taproot_keypath_sign(
            engine, cov_t.musig2_keyagg, cov_t.merkle_root, [keys_t["worker"], keys_t["verifier"]], sh_t
        )
        res_t = hc.verify_coop_keypath_spend(engine, cov_t, funding_txid_hex=txid_t, funding_vout=0, musig_sig64=sig_t)
        assert res_t.valid is True and res_t.supply_drift == 0, (pair, res_t)
        parities_seen.add(pair)
        if len(parities_seen) == 4:
            break
    assert parities_seen == {(0, 0), (0, 1), (1, 0), (1, 1)}, f"Did not hit all 4 parities: {parities_seen}"

    # Main fixture for all 5 routes + adversarial attacks
    spec, keys, delivery_preimage = _make_sample_fixture(engine)
    cov = hc.build_taproot_escrow_covenant(engine, spec)
    txid = engine.sha256_hex(b"funding-tx-001")

    # Key-path witness must be strictly smaller in vBytes than script-path leaf 0
    leaf0 = cov.get_leaf(hc.SpendPath.COOP_MUSIG_SETTLE)
    assert cov.keypath_estimated_witness_vbytes < leaf0.estimated_witness_vbytes

    # Path 1a adversarial: single-party rogue signature rejected on key-path
    sh_kp = hc.compute_escrow_spend_sighash(engine, cov, hc.SpendPath.COOP_MUSIG_KEYPATH, funding_txid_hex=txid, funding_vout=0)
    rogue_sig = hc.sign_schnorr(engine, keys["worker"], sh_kp)
    bad_kp = hc.verify_coop_keypath_spend(engine, cov, funding_txid_hex=txid, funding_vout=0, musig_sig64=rogue_sig)
    assert bad_kp.valid is False and bad_kp.reason == "invalid_musig2_keypath_signature"

    # Path 1b (Leaf 0 Cooperative Script Settle): valid passes, forged verifier sig fails
    sh_s1 = hc.compute_escrow_spend_sighash(engine, cov, hc.SpendPath.COOP_MUSIG_SETTLE, funding_txid_hex=txid, funding_vout=0)
    w_s1 = hc.sign_schnorr(engine, keys["worker"], sh_s1)
    v_s1 = hc.sign_schnorr(engine, keys["verifier"], sh_s1)
    ok_s1 = hc.verify_coop_script_spend(engine, cov, funding_txid_hex=txid, funding_vout=0, worker_sig64=w_s1, verifier_sig64=v_s1)
    assert ok_s1.valid is True and ok_s1.supply_drift == 0
    bad_s1 = hc.verify_coop_script_spend(engine, cov, funding_txid_hex=txid, funding_vout=0, worker_sig64=w_s1, verifier_sig64=w_s1)
    assert bad_s1.valid is False and bad_s1.reason == "invalid_verifier_signature"

    # Path 2 (Leaf 1 Optimistic CSV Settle): valid passes; early CSV & wrong preimage rejected
    sh_s2 = hc.compute_escrow_spend_sighash(engine, cov, hc.SpendPath.OPTIMISTIC_CSV_SETTLE, funding_txid_hex=txid, funding_vout=0)
    w_s2 = hc.sign_schnorr(engine, keys["worker"], sh_s2)
    ok_s2 = hc.verify_optimistic_csv_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.optimistic_csv_blocks, delivery_preimage=delivery_preimage, worker_sig64=w_s2,
    )
    assert ok_s2.valid is True and ok_s2.supply_drift == 0
    early_s2 = hc.verify_optimistic_csv_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.optimistic_csv_blocks - 1, delivery_preimage=delivery_preimage, worker_sig64=w_s2,
    )
    assert early_s2.valid is False and early_s2.reason == "csv_timelock_not_elapsed"
    wrong_pre_s2 = hc.verify_optimistic_csv_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.optimistic_csv_blocks, delivery_preimage=b"wrong-delivery-preimage", worker_sig64=w_s2,
    )
    assert wrong_pre_s2.valid is False and wrong_pre_s2.reason == "invalid_htlc_delivery_preimage"

    # Path 3 (Leaf 2 Buyer Refund Timeout): valid passes; early refund & worker impersonation rejected
    sh_s3 = hc.compute_escrow_spend_sighash(engine, cov, hc.SpendPath.BUYER_REFUND_TIMEOUT, funding_txid_hex=txid, funding_vout=0)
    b_s3 = hc.sign_schnorr(engine, keys["buyer"], sh_s3)
    ok_s3 = hc.verify_buyer_refund_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.refund_timeout_csv_blocks, buyer_sig64=b_s3,
    )
    assert ok_s3.valid is True and ok_s3.supply_drift == 0
    assert ok_s3.accounting["buyer_refund_sats"] == spec.buyer_escrow_sats
    early_s3 = hc.verify_buyer_refund_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.refund_timeout_csv_blocks - 1, buyer_sig64=b_s3,
    )
    assert early_s3.valid is False and early_s3.reason == "refund_csv_timelock_not_elapsed"
    impostor_s3 = hc.verify_buyer_refund_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0,
        elapsed_blocks=spec.refund_timeout_csv_blocks, buyer_sig64=hc.sign_schnorr(engine, keys["worker"], sh_s3),
    )
    assert impostor_s3.valid is False and impostor_s3.reason == "invalid_buyer_signature"

    # Path 4 (Leaf 3 Tie-Breaker 2-of-3 Fraud-Proof Slash): all 3 valid pairs pass
    fp = hc.FraudProofBinding(
        job_id=spec.job_id,
        model_weights_sha256=spec.model_weights_sha256,
        worker_output_sha256=engine.sha256_bytes(b"substituted-tiny-model-output"),
        tiebreaker_output_sha256=engine.sha256_bytes(b"honest-advertised-model-output"),
        first_divergent_index=3,
    )
    sh_s4 = hc.compute_escrow_spend_sighash(
        engine, cov, hc.SpendPath.FRAUD_PROOF_SLASH_2OF3,
        funding_txid_hex=txid, funding_vout=0, fraud_proof_digest=fp.digest(engine),
    )
    b_s4 = hc.sign_schnorr(engine, keys["buyer"], sh_s4)
    v_s4 = hc.sign_schnorr(engine, keys["verifier"], sh_s4)
    t_s4 = hc.sign_schnorr(engine, keys["tiebreaker"], sh_s4)

    for pair_kwargs in (
        {"buyer_sig64": b_s4, "verifier_sig64": v_s4},
        {"verifier_sig64": v_s4, "tiebreaker_sig64": t_s4},
        {"buyer_sig64": b_s4, "tiebreaker_sig64": t_s4},
    ):
        ok_s4 = hc.verify_fraud_proof_slash_spend(
            engine, cov, funding_txid_hex=txid, funding_vout=0, fraud_proof=fp, **pair_kwargs
        )
        assert ok_s4.valid is True and ok_s4.supply_drift == 0 and ok_s4.ctv_verified is True
        assert ok_s4.accounting["buyer_refund_sats"] == spec.buyer_escrow_sats

    # Adversarial Slash Attacks:
    # (a) 1-of-3 only -> rejected
    one_of_three = hc.verify_fraud_proof_slash_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0, fraud_proof=fp, verifier_sig64=v_s4
    )
    assert one_of_three.valid is False and "quorum_threshold_mismatch" in one_of_three.reason

    # (b) 3-of-3 (OP_2 OP_NUMEQUAL requires exact 2 signatures + 1 empty slot per BIP-342) -> rejected
    three_of_three = hc.verify_fraud_proof_slash_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0, fraud_proof=fp,
        buyer_sig64=b_s4, verifier_sig64=v_s4, tiebreaker_sig64=t_s4,
    )
    assert three_of_three.valid is False and "quorum_threshold_mismatch" in three_of_three.reason

    # (c) Fake fraud proof with identical output hashes (no divergence) -> rejected
    fake_fp = hc.FraudProofBinding(
        job_id=spec.job_id,
        model_weights_sha256=spec.model_weights_sha256,
        worker_output_sha256=fp.tiebreaker_output_sha256,
        tiebreaker_output_sha256=fp.tiebreaker_output_sha256,
        first_divergent_index=0,
    )
    no_div = hc.verify_fraud_proof_slash_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0, fraud_proof=fake_fp,
        verifier_sig64=v_s4, tiebreaker_sig64=t_s4,
    )
    assert no_div.valid is False and no_div.reason == "fraud_proof_no_output_divergence"

    # (d) Tampered outputs trying to steal 1 satoshi from buyer's 100% refund -> rejected by CTV!
    slash_leaf = cov.get_leaf(hc.SpendPath.FRAUD_PROOF_SLASH_2OF3)
    tampered_outs = [
        (slash_leaf.accounting.outputs[0].value_sats - 1, slash_leaf.accounting.outputs[0].script_pubkey),
        (slash_leaf.accounting.outputs[1].value_sats + 1, slash_leaf.accounting.outputs[1].script_pubkey),
        (slash_leaf.accounting.outputs[2].value_sats, slash_leaf.accounting.outputs[2].script_pubkey),
    ]
    sh_tamp = hc.compute_escrow_spend_sighash(
        engine, cov, hc.SpendPath.FRAUD_PROOF_SLASH_2OF3,
        funding_txid_hex=txid, funding_vout=0, proposed_outputs=tampered_outs, fraud_proof_digest=fp.digest(engine),
    )
    tamp_res = hc.verify_fraud_proof_slash_spend(
        engine, cov, funding_txid_hex=txid, funding_vout=0, fraud_proof=fp,
        verifier_sig64=hc.sign_schnorr(engine, keys["verifier"], sh_tamp),
        tiebreaker_sig64=hc.sign_schnorr(engine, keys["tiebreaker"], sh_tamp),
        proposed_outputs=tampered_outs,
    )
    assert tamp_res.valid is False and tamp_res.reason == "ctv_template_mismatch"
    print("[PASS] test_all_5_spend_routes_and_adversarial_attacks")


# =============================================================================
# 7. Causal Weight-Ablation Break Proof (`ablate="round"`)
# =============================================================================


def test_causal_weight_ablation_breaks_covenant(intact_engine: hc.WeightTaprootEngine) -> None:
    spec, keys, _ = _make_sample_fixture(intact_engine, seed_prefix=b"ablation-check-")
    cov_intact = hc.build_taproot_escrow_covenant(intact_engine, spec)

    ablated_engine = hc.WeightTaprootEngine.from_shard(ablate="round")
    assert ablated_engine.circuit_identity()["canonical_circuit_verified"] is False
    assert ablated_engine.sha256_hex(b"abc") != NIST_ABC_SHA256

    # Re-verifying intact Taproot control block under ablated weights MUST FAIL!
    leaf0 = cov_intact.get_leaf(hc.SpendPath.COOP_MUSIG_SETTLE)
    ok_cb_ablated, _ = hc.verify_taproot_control_block(
        ablated_engine, cov_intact.output_pubkey, leaf0.script, leaf0.control_block
    )
    assert ok_cb_ablated is False

    # Re-verifying intact BIP-340 signature under ablated weights MUST FAIL!
    sig_intact = hc.sign_schnorr(intact_engine, keys["worker"], b"p4i/v2/ablation-probe")
    assert hc.verify_schnorr(intact_engine, spec.worker_pubkey, sig_intact, b"p4i/v2/ablation-probe") is True
    assert hc.verify_schnorr(ablated_engine, spec.worker_pubkey, sig_intact, b"p4i/v2/ablation-probe") is False
    print("[PASS] test_causal_weight_ablation_breaks_covenant")


# =============================================================================
# 8. Mainnet Activation Candor & Pack Hygiene Guards
# =============================================================================


def test_mainnet_activation_candor_and_hygiene(engine: hc.WeightTaprootEngine) -> None:
    spec, _, _ = _make_sample_fixture(engine)
    cov = hc.build_taproot_escrow_covenant(engine, spec)
    notes = cov.mainnet_script_activation_notes
    blob = json.dumps(notes).lower()
    assert "bip-119" in blob and "not active on bitcoin mainnet" in blob
    assert "op_return" in blob and "non-standard" in blob
    assert "pre-signed" in blob
    assert len(notes["explicit_non_claims"]) >= 3

    # Verify zero __pycache__ / .pyc clutter inside pack directory
    clutter = [
        p for p in _THIS_DIR.rglob("*")
        if (p.is_dir() and p.name == "__pycache__") or (p.is_file() and p.suffix.lower() in (".pyc", ".pyo"))
    ]
    assert not clutter, f"Found bytecode clutter: {clutter}"
    print("[PASS] test_mainnet_activation_candor_and_hygiene")


def main() -> int:
    test_ast_zero_hashlib_and_zero_float()
    test_9_module_crypto_poison_and_zero_transitive_imports()
    engine = hc.WeightTaprootEngine.from_shard()
    test_known_vectors_in_weights(engine)
    test_deterministic_covenant_profiles_and_control_blocks(engine)
    test_exact_zero_sum_satoshi_conservation_and_validation(engine)
    test_all_5_spend_routes_and_adversarial_attacks(engine)
    test_causal_weight_ablation_breaks_covenant(engine)
    test_mainnet_activation_candor_and_hygiene(engine)
    print(f"ALL 8 TEST GROUPS PASSED | telemetry={json.dumps(engine.telemetry_snapshot())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
