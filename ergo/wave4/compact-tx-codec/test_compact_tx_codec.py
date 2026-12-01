#!/usr/bin/env python3
"""Verification & adversarial test suite for `compact_tx_codec.py`.

Tests:
  1. Static AST audit (ZERO `hashlib` in `compact_tx_codec.py`) + strict OPSEC/hygiene scan
     (zero local paths, zero secrets, zero `__pycache__`).
  2. Hard `sys.modules['hashlib'] = None` poison subprocess pass (import + genesis txid +
     BIP-54 audit with `hashlib` completely blocked).
  3. CompactSize canonical round-trip & non-minimal / truncated rejection.
  4. Weight-resident SHA-256 & double-SHA-256 parity across `<=120 B` fast path (including
     an 82-byte compact transaction) and `>120 B` multi-block neural compression
     (`schedule`/`round`/`feed`).
  5. Canonical Qwencoin genesis coinbase (188 B) and Bitcoin genesis coinbase (204 B) parse,
     round-trip serialize, exact weight/vsize, and bit-exact weight-resident `txid`.
  6. SegWit v0 (P2WPKH/P2WSH), Taproot v1 (P2TR key-path & script-path + annex), mixed
     legacy+SegWit multi-input round-trip, exact `weight_units`/`vsize` math, and malformed
     wire rejections.
  7. Strict BIP-54 + BIP-34 + BIP-141 coinbase validation: valid multi-height (incl. 1, 16,
     17, 128, 975524) & multi-tx blocks vs every invalid mutation (`nLockTime`, `nSequence`,
     BIP-34 height & non-minimal push, missing/tampered witness commitment, missing/malformed
     witness nonce, last-index commitment override, 64-byte stripped ban, non-coinbase).
  8. `--ablate=feed` divergence proof (library + CLI before/after subcommand).
  9. Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` (JSON + XML) mid-thought adapters + CLI
     subcommands (`decode`, `audit-coinbase`, `mid-thought`).
"""
from __future__ import annotations

import ast
import hashlib  # Test oracle ONLY; compact_tx_codec.py has ZERO hashlib (verified below).
import json
import math
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compact_tx_codec as codec  # noqa: E402

_CACHED_HASHER: codec.WeightResidentTxHasher | None = None


def _get_hasher(hasher: codec.WeightResidentTxHasher | None = None) -> codec.WeightResidentTxHasher:
    global _CACHED_HASHER
    if hasher is not None:
        return hasher
    if _CACHED_HASHER is None:
        _CACHED_HASHER = codec.WeightResidentTxHasher.from_shard()
    return _CACHED_HASHER


# ---------------------------------------------------------------------------
# Canonical Public Genesis Coinbase Reference Vectors
# ---------------------------------------------------------------------------


def _build_genesis_coinbase_bytes(timestamp_ascii: bytes, pubkey_hex: str) -> bytes:
    """Reproduce Bitcoin/Qwencoin `CreateGenesisBlock` coinbase wire bytes."""
    push_ts = (
        bytes([len(timestamp_ascii)])
        if len(timestamp_ascii) <= 75
        else b"\x4c" + bytes([len(timestamp_ascii)])
    ) + timestamp_ascii
    script_sig = bytes.fromhex("04ffff001d0104") + push_ts
    pk = bytes.fromhex(pubkey_hex)
    script_pubkey = bytes([len(pk)]) + pk + b"\xac"
    return (
        struct.pack("<i", 1)
        + b"\x01"
        + (b"\x00" * 32)
        + b"\xff\xff\xff\xff"
        + bytes([len(script_sig)])
        + script_sig
        + b"\xff\xff\xff\xff"
        + b"\x01"
        + struct.pack("<q", 50 * 100_000_000)
        + bytes([len(script_pubkey)])
        + script_pubkey
        + struct.pack("<I", 0)
    )


QWENCOIN_GENESIS_TIMESTAMP = (
    b"qwencoin BTC 975523 00000000000000000000ec0eb912dacc509b283075b70d6fd250c47e10fdbf4a"
)
QWENCOIN_GENESIS_PUBKEY_HEX = "0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
QWENCOIN_GENESIS_COINBASE = _build_genesis_coinbase_bytes(
    QWENCOIN_GENESIS_TIMESTAMP, QWENCOIN_GENESIS_PUBKEY_HEX
)
QWENCOIN_GENESIS_TXID = "23dc9bf99c1982b80a89976c64e8e38dc5e429db3600dbaba1431fbe70e080a8"

BITCOIN_GENESIS_TIMESTAMP = b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
BITCOIN_GENESIS_PUBKEY_HEX = (
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de"
    "b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)
BITCOIN_GENESIS_COINBASE = _build_genesis_coinbase_bytes(
    BITCOIN_GENESIS_TIMESTAMP, BITCOIN_GENESIS_PUBKEY_HEX
)
BITCOIN_GENESIS_TXID = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"


def _oracle_sha256d_display(raw: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def _make_compact_legacy_tx_82b() -> codec.Transaction:
    """82-byte compact transaction (`<= 120 B`) exercising the 4-stage neural fast path."""
    return codec.Transaction(
        version=2,
        inputs=(
            codec.TxInput(
                prev_txid=bytes([0x09] * 32),
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFD,
            ),
        ),
        outputs=(codec.TxOutput(value=500_000, script_pubkey=b"\x00\x14" + bytes([0x77] * 20)),),
        locktime=0,
    )


def _make_segwit_v0_tx() -> codec.Transaction:
    """1-in P2WPKH -> 2-out (P2WPKH + P2WSH) SegWit v0 transaction."""
    prev_txid = bytes(range(1, 33))
    der_sig = (
        bytes([0x30, 0x45, 0x02, 0x21])
        + bytes([0x11] * 33)
        + bytes([0x02, 0x20])
        + bytes([0x22] * 32)
        + b"\x01"
    )
    comp_pk = bytes.fromhex(QWENCOIN_GENESIS_PUBKEY_HEX)
    p2wpkh_spk = b"\x00\x14" + bytes([0xAB] * 20)
    p2wsh_spk = b"\x00\x20" + bytes([0xCD] * 32)
    return codec.Transaction(
        version=2,
        inputs=(
            codec.TxInput(
                prev_txid=prev_txid,
                prev_vout=1,
                script_sig=b"",
                sequence=0xFFFFFFFD,
                witness=(der_sig, comp_pk),
            ),
        ),
        outputs=(
            codec.TxOutput(value=1_500_000, script_pubkey=p2wpkh_spk),
            codec.TxOutput(value=849_500, script_pubkey=p2wsh_spk),
        ),
        locktime=975_523,
    )


def _make_taproot_keypath_tx() -> codec.Transaction:
    """1-in P2TR key-path (64B Schnorr sig) -> 2-out P2TR Taproot v1 transaction."""
    prev_txid = bytes(range(0x20, 0x40))
    schnorr_sig = bytes([0x5A] * 64)
    p2tr_out0 = b"\x51\x20" + bytes([0x19] * 32)
    p2tr_out1 = b"\x51\x20" + bytes([0x2A] * 32)
    return codec.Transaction(
        version=2,
        inputs=(
            codec.TxInput(
                prev_txid=prev_txid,
                prev_vout=0,
                script_sig=b"",
                sequence=0xFFFFFFFD,
                witness=(schnorr_sig,),
            ),
        ),
        outputs=(
            codec.TxOutput(value=2_000_000, script_pubkey=p2tr_out0),
            codec.TxOutput(value=499_600, script_pubkey=p2tr_out1),
        ),
        locktime=975_600,
    )


def _make_mixed_legacy_and_taproot_scriptpath_tx() -> codec.Transaction:
    """2-in (legacy P2PKH empty-witness + Taproot v1 script-path with annex) -> 2-out tx."""
    legacy_sig = bytes([0x47]) + bytes([0x30] * 71) + bytes([0x21]) + bytes.fromhex(QWENCOIN_GENESIS_PUBKEY_HEX)
    tapscript = b"\x20" + bytes([0x77] * 32) + b"\xac"  # <32B xonly pk> OP_CHECKSIG
    control_block = bytes([0xC1]) + bytes([0x33] * 32) + bytes([0x44] * 32)
    annex = b"\x50" + b"\x01\x02\x03\x04"
    script_arg = bytes([0x99] * 64)

    p2pkh_out = b"\x76\xa9\x14" + bytes([0x55] * 20) + b"\x88\xac"
    p2tr_out = b"\x51\x20" + bytes([0x66] * 32)
    return codec.Transaction(
        version=2,
        inputs=(
            codec.TxInput(
                prev_txid=bytes([0x01] * 32),
                prev_vout=0,
                script_sig=legacy_sig,
                sequence=0xFFFFFFFE,
                witness=(),
            ),
            codec.TxInput(
                prev_txid=bytes([0x02] * 32),
                prev_vout=3,
                script_sig=b"",
                sequence=0xFFFFFFFD,
                witness=(script_arg, tapscript, control_block, annex),
            ),
        ),
        outputs=(
            codec.TxOutput(value=750_000, script_pubkey=p2pkh_out),
            codec.TxOutput(value=249_000, script_pubkey=p2tr_out),
        ),
        locktime=975_700,
    )


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


def test_ast_zero_hashlib_and_hygiene() -> None:
    codec_path = HERE / "compact_tx_codec.py"
    src = codec_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=codec_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "hashlib" and not alias.name.startswith("hashlib."), (
                    f"Forbidden hashlib import: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert mod != "hashlib" and not mod.startswith("hashlib."), f"Forbidden hashlib import: {mod}"
        elif isinstance(node, ast.Name) and node.id == "hashlib":
            raise AssertionError("Forbidden hashlib identifier in compact_tx_codec.py")

    win_home_pat = re.compile(r"[A-Za-z]:\\" + r"Users\\", re.IGNORECASE)
    unix_home_pat = re.compile(r"/(?:Users|home)/[A-Za-z0-9_.-]+/")
    secret_pats = [
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ]
    for path in sorted(HERE.iterdir()):
        if path.is_dir():
            assert path.name != "__pycache__", f"Forbidden __pycache__ directory present: {path.name}"
            continue
        if path.suffix.lower() not in (".py", ".md", ".json", ".txt"):
            continue
        text = path.read_text(encoding="utf-8")
        assert not win_home_pat.search(text), f"Hardcoded Windows user path in {path.name}"
        assert not unix_home_pat.search(text), f"Hardcoded Unix user path in {path.name}"
        for pat in secret_pats:
            assert not pat.search(text), f"Potential secret pattern in {path.name}"


def test_hashlib_poison_subprocess() -> None:
    """Prove `compact_tx_codec` runs end-to-end with `sys.modules['hashlib'] = None`."""
    script = (
        "import json, sys\n"
        "sys.modules['hashlib'] = None\n"
        "try:\n"
        "    import hashlib\n"
        "    raise SystemExit('hashlib poison failed!')\n"
        "except ModuleNotFoundError:\n"
        "    pass\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import compact_tx_codec as c\n"
        "h = c.WeightResidentTxHasher.from_shard()\n"
        f"q_raw = bytes.fromhex({QWENCOIN_GENESIS_COINBASE.hex()!r})\n"
        f"b_raw = bytes.fromhex({BITCOIN_GENESIS_COINBASE.hex()!r})\n"
        "q_tx = c.parse_transaction(q_raw)\n"
        "b_tx = c.parse_transaction(b_raw)\n"
        "q_txid = q_tx.txid(h)\n"
        "b_txid = b_tx.txid(h)\n"
        "cb = c.build_bip54_coinbase(height=975524, payout_sats=5000000000, "
        "payout_script=b'\\x51\\x20' + b'\\x11'*32, hasher=h, block_wtxids_display=[])\n"
        "aud = c.audit_bip54_coinbase(cb.serialize(), height=975524, hasher=h, block_wtxids_display=[])\n"
        "assert 'hashlib' not in sys.modules or sys.modules['hashlib'] is None\n"
        "print(json.dumps({'q_txid': q_txid, 'b_txid': b_txid, 'audit_valid': aud['valid'], "
        "'fast_calls': h.fast_path_calls, 'multi_calls': h.multiblock_calls}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"hashlib-poison subprocess failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["q_txid"] == QWENCOIN_GENESIS_TXID
    assert payload["b_txid"] == BITCOIN_GENESIS_TXID
    assert payload["audit_valid"] is True
    assert payload["fast_calls"] > 0 and payload["multi_calls"] > 0


def test_compact_size_codec_and_rejections() -> None:
    for val in (0, 1, 0xFC, 0xFD, 0xFE, 0xFFFF, 0x10000, 0xFFFFFF, 0xFFFFFFFF, 0x100000000, (1 << 64) - 1):
        enc = codec.encode_compact_size(val)
        dec, next_off = codec.decode_compact_size(enc, 0, max_value=-1)
        assert dec == val and next_off == len(enc), f"CompactSize roundtrip failed for {val}"

    for bad in (
        b"\xfd\x00\x00",
        b"\xfd\xfc\x00",
        b"\xfe\xff\xff\x00\x00",
        b"\xff\xff\xff\xff\xff\x00\x00\x00\x00",
        b"\xfd\x01",
        b"",
    ):
        try:
            codec.decode_compact_size(bad, 0, strict_minimal=True, max_value=-1)
            raise AssertionError(f"Failed to reject malformed CompactSize: {bad.hex()}")
        except codec.TxCodecError:
            pass


def test_weight_resident_sha256_fast_and_multiblock_parity(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)
    fast_before = hasher.fast_path_calls
    multi_before = hasher.multiblock_calls

    # <= 120 B fast path boundaries
    for length in (0, 1, 32, 55, 56, 64, 119, 120):
        msg = bytes((i * 37 + length) & 0xFF for i in range(length))
        assert hasher.sha256_hex(msg) == hashlib.sha256(msg).hexdigest()
    assert hasher.fast_path_calls == fast_before + 8

    # Compact 82-byte transaction (`<= 120 B` fast path on BOTH passes of double_sha256)
    tx82 = _make_compact_legacy_tx_82b()
    raw82 = tx82.serialize()
    assert len(raw82) == 82 <= 120
    fast_pre_tx82 = hasher.fast_path_calls
    multi_pre_tx82 = hasher.multiblock_calls
    assert tx82.txid(hasher) == _oracle_sha256d_display(raw82)
    assert hasher.fast_path_calls == fast_pre_tx82 + 2
    assert hasher.multiblock_calls == multi_pre_tx82

    # > 120 B multi-block weight-resident path boundaries
    for length in (121, 128, 188, 204, 320, 512):
        msg = bytes((i * 53 + length) & 0xFF for i in range(length))
        assert hasher.sha256_hex(msg) == hashlib.sha256(msg).hexdigest()
        assert hasher.double_sha256_display_hex(msg) == _oracle_sha256d_display(msg)
    assert hasher.multiblock_calls >= multi_before + 12


def test_canonical_qwencoin_and_bitcoin_genesis_coinbase(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)

    # 1. Qwencoin genesis coinbase (188 bytes)
    q_tx = codec.parse_transaction(QWENCOIN_GENESIS_COINBASE)
    assert q_tx.serialize() == QWENCOIN_GENESIS_COINBASE
    assert q_tx.serialize_stripped() == QWENCOIN_GENESIS_COINBASE
    assert q_tx.version == 1
    assert q_tx.is_coinbase is True
    assert q_tx.has_witness is False
    assert q_tx.locktime == 0
    assert q_tx.inputs[0].sequence == 0xFFFFFFFF
    assert q_tx.outputs[0].value == 5_000_000_000
    assert QWENCOIN_GENESIS_TIMESTAMP in q_tx.inputs[0].script_sig

    q_dec = codec.decode_raw_tx_weights(QWENCOIN_GENESIS_COINBASE, hasher=hasher)
    assert q_dec["txid"] == QWENCOIN_GENESIS_TXID
    assert q_dec["wtxid"] == QWENCOIN_GENESIS_TXID
    assert q_dec["base_size"] == 188
    assert q_dec["total_size"] == 188
    assert q_dec["witness_size"] == 0
    assert q_dec["weight_units"] == 752
    assert q_dec["vsize"] == 188
    assert q_dec["outputs"][0]["script_type"] == "pubkey"
    assert q_dec["outputs"][0]["script_info"]["pubkey_hex"] == QWENCOIN_GENESIS_PUBKEY_HEX
    assert q_dec["in_weights"] is True

    # 2. Bitcoin genesis coinbase (204 bytes)
    b_tx = codec.parse_transaction(BITCOIN_GENESIS_COINBASE)
    assert b_tx.serialize() == BITCOIN_GENESIS_COINBASE
    assert b_tx.version == 1
    assert b_tx.is_coinbase is True
    assert b_tx.has_witness is False
    assert b_tx.outputs[0].value == 5_000_000_000
    assert BITCOIN_GENESIS_TIMESTAMP in b_tx.inputs[0].script_sig

    b_dec = codec.decode_raw_tx_weights(BITCOIN_GENESIS_COINBASE, hasher=hasher)
    assert b_dec["txid"] == BITCOIN_GENESIS_TXID
    assert b_dec["wtxid"] == BITCOIN_GENESIS_TXID
    assert b_dec["base_size"] == 204
    assert b_dec["total_size"] == 204
    assert b_dec["weight_units"] == 816
    assert b_dec["vsize"] == 204


def test_segwit_v0_and_taproot_v1_roundtrip_and_vsize(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)

    # 1. SegWit v0 P2WPKH + P2WSH
    sw_tx = _make_segwit_v0_tx()
    sw_raw = sw_tx.serialize()
    sw_stripped = sw_tx.serialize_stripped()
    assert sw_raw[4:6] == b"\x00\x01"
    assert codec.parse_transaction(sw_raw) == sw_tx
    assert codec.parse_transaction(sw_raw).serialize() == sw_raw

    sw_dec = codec.decode_raw_tx_weights(sw_raw, hasher=hasher)
    expected_weight = len(sw_stripped) * 3 + len(sw_raw)
    expected_vsize = math.ceil(expected_weight / 4)
    assert sw_dec["base_size"] == len(sw_stripped)
    assert sw_dec["total_size"] == len(sw_raw)
    assert sw_dec["witness_size"] == len(sw_raw) - len(sw_stripped)
    assert sw_dec["weight_units"] == expected_weight
    assert sw_dec["vsize"] == expected_vsize
    assert expected_weight % 4 != 0, "Test vector should exercise non-integer ceil(weight/4) rounding"
    assert sw_dec["txid"] == _oracle_sha256d_display(sw_stripped)
    assert sw_dec["wtxid"] == _oracle_sha256d_display(sw_raw)
    assert sw_dec["txid"] != sw_dec["wtxid"]
    assert sw_dec["inputs"][0]["witness_info"]["kind"] == "segwit_v0_p2wpkh"
    assert sw_dec["outputs"][0]["script_type"] == "witness_v0_keyhash"
    assert sw_dec["outputs"][1]["script_type"] == "witness_v0_scripthash"

    # 2. Taproot v1 key-path
    tr_tx = _make_taproot_keypath_tx()
    tr_raw = tr_tx.serialize()
    tr_stripped = tr_tx.serialize_stripped()
    assert codec.parse_transaction(tr_raw).serialize() == tr_raw
    tr_dec = codec.decode_raw_tx_weights(tr_raw, hasher=hasher)
    assert tr_dec["base_size"] == 137
    assert tr_dec["total_size"] == 205
    assert tr_dec["weight_units"] == 137 * 3 + 205 == 616
    assert tr_dec["vsize"] == 154
    assert tr_dec["txid"] == _oracle_sha256d_display(tr_stripped)
    assert tr_dec["wtxid"] == _oracle_sha256d_display(tr_raw)
    assert tr_dec["txid"] != tr_dec["wtxid"]
    assert tr_dec["inputs"][0]["witness_info"]["kind"] == "taproot_keypath"
    assert tr_dec["inputs"][0]["witness_info"]["sighash_type"] == "SIGHASH_DEFAULT"
    assert tr_dec["outputs"][0]["script_type"] == "witness_v1_taproot"

    # 3. Mixed legacy + Taproot v1 script-path with annex
    mix_tx = _make_mixed_legacy_and_taproot_scriptpath_tx()
    mix_raw = mix_tx.serialize()
    mix_stripped = mix_tx.serialize_stripped()
    assert codec.parse_transaction(mix_raw).serialize() == mix_raw
    mix_dec = codec.decode_raw_tx_weights(mix_raw, hasher=hasher)
    assert mix_dec["weight_units"] == len(mix_stripped) * 3 + len(mix_raw)
    assert mix_dec["vsize"] == math.ceil(mix_dec["weight_units"] / 4)
    assert mix_dec["txid"] == _oracle_sha256d_display(mix_stripped)
    assert mix_dec["wtxid"] == _oracle_sha256d_display(mix_raw)
    assert mix_dec["inputs"][0]["witness_info"]["kind"] == "empty"
    assert mix_dec["inputs"][1]["witness_info"]["kind"] == "taproot_scriptpath"
    assert mix_dec["inputs"][1]["witness_info"]["has_annex"] is True
    assert mix_dec["inputs"][1]["witness_info"]["merkle_depth"] == 1
    assert mix_dec["inputs"][1]["witness_info"]["leaf_version"] == "0xc0"

    # 4. Malformed wire rejections
    superfluous = tr_stripped[:4] + b"\x00\x01" + tr_stripped[4:-4] + b"\x00" + tr_stripped[-4:]
    bad_flag = tr_stripped[:4] + b"\x00\x02" + tr_stripped[4:-4] + b"\x00" + tr_stripped[-4:]
    trailing = tr_raw + b"\x00"
    truncated = tr_raw[:-3]
    neg_val = (
        struct.pack("<i", 2)
        + b"\x01"
        + bytes(32)
        + struct.pack("<I", 0)
        + b"\x00"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<q", -1)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )
    for bad_raw in (superfluous, bad_flag, trailing, truncated, neg_val):
        try:
            codec.parse_transaction(bad_raw)
            raise AssertionError(f"Failed to reject malformed tx: {bad_raw.hex()[:32]}...")
        except codec.TxCodecError:
            pass


def test_bip54_coinbase_valid_and_invalid_rejections(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)
    p2tr_payout = b"\x51\x20" + bytes([0x42] * 32)
    sw_wtxid = _make_segwit_v0_tx().wtxid(hasher)
    tr_wtxid = _make_taproot_keypath_tx().wtxid(hasher)

    # 1. Valid BIP-54 coinbases across height encoding regimes (OP_1, OP_16, 1B push, sign-padded 128, 3B push)
    for height, wtxids in (
        (1, []),
        (16, [sw_wtxid]),
        (17, [sw_wtxid, tr_wtxid]),
        (128, [tr_wtxid]),
        (975_524, [sw_wtxid, tr_wtxid]),
    ):
        cb = codec.build_bip54_coinbase(
            height=height,
            payout_sats=5_000_000_000,
            payout_script=p2tr_payout,
            hasher=hasher,
            block_wtxids_display=wtxids,
        )
        raw = cb.serialize()
        assert codec.parse_transaction(raw).serialize() == raw
        aud = codec.audit_bip54_coinbase(raw, height=height, hasher=hasher, block_wtxids_display=wtxids)
        assert aud["valid"] is True, f"Valid BIP-54 coinbase rejected at height {height}: {aud['errors']}"
        assert aud["decoded_bip34_height"] == height
        assert aud["n_locktime"] == height - 1
        assert aud["n_sequence"] == "0xfffffffe"
        assert aud["checks"]["witness_commitment_hash_verified"] is True
        assert aud["txid"] == _oracle_sha256d_display(cb.serialize_stripped())
        assert aud["wtxid"] == _oracle_sha256d_display(raw)

    # Verify sign-bit boundary minimal encoding for 128 (`02 80 00`) vs non-minimal 127 (`02 7f 00`)
    assert codec.encode_bip34_height(128) == b"\x02\x80\x00"
    assert codec.decode_bip34_height_prefix(b"\x02\x7f\x00")["valid"] is False

    # Base valid coinbase for targeted invalid-mutation testing
    height = 975_524
    valid_cb = codec.build_bip54_coinbase(
        height=height,
        payout_sats=5_000_000_000,
        payout_script=p2tr_payout,
        hasher=hasher,
        block_wtxids_display=[sw_wtxid],
    )
    inp0 = valid_cb.inputs[0]

    # 2a. Wrong nLockTime (height instead of height - 1)
    bad_lock = codec.Transaction(valid_cb.version, valid_cb.inputs, valid_cb.outputs, height)
    res_lock = codec.audit_bip54_coinbase(bad_lock, height=height, hasher=hasher, block_wtxids_display=[sw_wtxid])
    assert res_lock["valid"] is False and not res_lock["checks"]["bip54_locktime_valid"]

    # 2b. Wrong nSequence (0xFFFFFFFF instead of 0xFFFFFFFE)
    bad_seq_in = codec.TxInput(inp0.prev_txid, inp0.prev_vout, inp0.script_sig, 0xFFFFFFFF, inp0.witness)
    bad_seq = codec.Transaction(valid_cb.version, (bad_seq_in,), valid_cb.outputs, valid_cb.locktime)
    res_seq = codec.audit_bip54_coinbase(bad_seq, height=height, hasher=hasher, block_wtxids_display=[sw_wtxid])
    assert res_seq["valid"] is False and not res_seq["checks"]["bip54_sequence_valid"]

    # 2c. Wrong BIP-34 height
    wrong_h_sig = codec.encode_bip34_height(height + 1) + b"\x04TEST"
    bad_h_in = codec.TxInput(inp0.prev_txid, inp0.prev_vout, wrong_h_sig, inp0.sequence, inp0.witness)
    bad_h = codec.Transaction(valid_cb.version, (bad_h_in,), valid_cb.outputs, valid_cb.locktime)
    res_h = codec.audit_bip54_coinbase(bad_h, height=height, hasher=hasher, block_wtxids_display=[sw_wtxid])
    assert res_h["valid"] is False and not res_h["checks"]["bip34_height_valid"]

    # 2d. Non-minimal BIP-34 height push (`01 05` for height 5 instead of `OP_5`)
    cb_h5 = codec.build_bip54_coinbase(height=5, payout_sats=5_000_000_000, payout_script=p2tr_payout, hasher=hasher)
    nonmin_in = codec.TxInput(
        cb_h5.inputs[0].prev_txid,
        cb_h5.inputs[0].prev_vout,
        b"\x01\x05" + b"\x04TEST",
        cb_h5.inputs[0].sequence,
        cb_h5.inputs[0].witness,
    )
    bad_nonmin = codec.Transaction(cb_h5.version, (nonmin_in,), cb_h5.outputs, cb_h5.locktime)
    res_nonmin = codec.audit_bip54_coinbase(bad_nonmin, height=5, hasher=hasher)
    assert res_nonmin["valid"] is False and not res_nonmin["checks"]["bip34_height_valid"]

    # 2e. Missing SegWit witness commitment output
    no_comm_in = codec.TxInput(inp0.prev_txid, inp0.prev_vout, inp0.script_sig, inp0.sequence, ())
    no_comm_tx = codec.Transaction(valid_cb.version, (no_comm_in,), (valid_cb.outputs[0],), valid_cb.locktime)
    res_nocomm = codec.audit_bip54_coinbase(no_comm_tx, height=height, hasher=hasher, require_witness_commitment=True)
    assert res_nocomm["valid"] is False and not res_nocomm["checks"]["segwit_commitment_valid"]

    # 2f. Wrong-size witness nonce when commitment output is present
    bad_wit_in = codec.TxInput(inp0.prev_txid, inp0.prev_vout, inp0.script_sig, inp0.sequence, (b"\x00" * 31,))
    bad_wit = codec.Transaction(valid_cb.version, (bad_wit_in,), valid_cb.outputs, valid_cb.locktime)
    res_wit = codec.audit_bip54_coinbase(bad_wit, height=height, hasher=hasher)
    assert res_wit["valid"] is False and not res_wit["checks"]["witness_nonce_valid"]

    # 2g. Tampered 1-bit witness commitment hash
    orig_comm_spk = bytearray(valid_cb.outputs[1].script_pubkey)
    orig_comm_spk[-1] ^= 0x01
    bad_comm_out = codec.TxOutput(value=0, script_pubkey=bytes(orig_comm_spk))
    bad_comm = codec.Transaction(valid_cb.version, valid_cb.inputs, (valid_cb.outputs[0], bad_comm_out), valid_cb.locktime)
    res_comm = codec.audit_bip54_coinbase(bad_comm, height=height, hasher=hasher, block_wtxids_display=[sw_wtxid])
    assert res_comm["valid"] is False and res_comm["checks"]["witness_commitment_hash_verified"] is False

    # 2h. BIP-141 last-matching-output rule: valid commitment followed by a tampered commitment must FAIL
    multi_comm = codec.Transaction(
        valid_cb.version, valid_cb.inputs, (valid_cb.outputs[0], valid_cb.outputs[1], bad_comm_out), valid_cb.locktime
    )
    res_multi = codec.audit_bip54_coinbase(multi_comm, height=height, hasher=hasher, block_wtxids_display=[sw_wtxid])
    assert res_multi["valid"] is False and res_multi["witness_commitment_vout"] == 2

    # 2i. Exact 64-byte stripped coinbase tx banned by BIP-54
    tx_64b = codec.Transaction(
        version=2,
        inputs=(codec.TxInput(codec.COINBASE_PREV_TXID, codec.COINBASE_PREV_VOUT, b"\x51\x00", codec.BIP54_COINBASE_SEQUENCE),),
        outputs=(codec.TxOutput(value=5_000_000_000, script_pubkey=b"\x51\x00"),),
        locktime=0,
    )
    assert len(tx_64b.serialize_stripped()) == 64
    res_64b = codec.audit_bip54_coinbase(tx_64b, height=1, hasher=hasher, require_witness_commitment=False)
    assert res_64b["valid"] is False and not res_64b["checks"]["bip54_not_64_bytes"]

    # 2j. Pre-BIP-54 Genesis coinbase (height=0) & non-coinbase tx rejected
    res_gen = codec.audit_bip54_coinbase(QWENCOIN_GENESIS_COINBASE, height=0, hasher=hasher)
    assert res_gen["valid"] is False
    res_noncb = codec.audit_bip54_coinbase(_make_taproot_keypath_tx(), height=height, hasher=hasher)
    assert res_noncb["valid"] is False and not res_noncb["checks"]["is_coinbase_structure"]


def test_ablate_feed_divergence_proof(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)
    abl = codec.WeightResidentTxHasher.from_shard(ablate="feed")
    assert abl.ablate == "feed"

    # Fast path (<= 120 B) divergence
    tx82_raw = _make_compact_legacy_tx_82b().serialize()
    assert abl.double_sha256_display_hex(tx82_raw) != hasher.double_sha256_display_hex(tx82_raw)

    # Multi-block (> 120 B) Qwencoin genesis coinbase + Taproot tx divergence
    intact_q = codec.decode_raw_tx_weights(QWENCOIN_GENESIS_COINBASE, hasher=hasher)
    abl_q = codec.decode_raw_tx_weights(QWENCOIN_GENESIS_COINBASE, hasher=abl)
    assert intact_q["txid"] == QWENCOIN_GENESIS_TXID
    assert abl_q["txid"] != QWENCOIN_GENESIS_TXID
    assert abl_q["ablate"] == "feed"

    tr_raw = _make_taproot_keypath_tx().serialize()
    intact_tr = codec.decode_raw_tx_weights(tr_raw, hasher=hasher)
    abl_tr = codec.decode_raw_tx_weights(tr_raw, hasher=abl)
    assert abl_tr["txid"] != intact_tr["txid"]
    assert abl_tr["wtxid"] != intact_tr["wtxid"]

    # CLI `--ablate=feed` divergence proof (both before and after subcommand)
    codec_py = str(HERE / "compact_tx_codec.py")
    for cli_args in (
        [sys.executable, "-B", codec_py, "--ablate=feed", "decode", "--hex", QWENCOIN_GENESIS_COINBASE.hex()],
        [sys.executable, "-B", codec_py, "decode", "--ablate=feed", "--hex", QWENCOIN_GENESIS_COINBASE.hex()],
    ):
        proc = subprocess.run(cli_args, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"CLI --ablate=feed failed: {proc.stderr}"
        out = json.loads(proc.stdout)
        assert out["ablate"] == "feed"
        assert out["txid"] != QWENCOIN_GENESIS_TXID


def test_ergo_qwen_midthought_adapters_and_cli(
    hasher: codec.WeightResidentTxHasher | None = None,
) -> None:
    hasher = _get_hasher(hasher)
    adapter = codec.CompactTxToolAdapter(hasher)
    p2tr_payout = b"\x51\x20" + bytes([0x7E] * 32)
    cb = codec.build_bip54_coinbase(
        height=975_525,
        payout_sats=5_000_000_000,
        payout_script=p2tr_payout,
        hasher=hasher,
        block_wtxids_display=[],
    )
    cb_hex = cb.serialize().hex()
    q_hex = QWENCOIN_GENESIS_COINBASE.hex()

    # 1. Ergo <ctrl3>..<ctrl4> mid-thought trace
    ergo_prompt = (
        "<ctrl1>Verify genesis txid and BIP-54 coinbase strictly in safetensors weights."
        + f'<ctrl3>{{"name":"decode_raw_tx_weights","arguments":{{"raw_tx_hex":"{q_hex}"}}}}<ctrl4>'
        + f'<ctrl3>{{"name":"audit_bip54_coinbase","arguments":{{"raw_tx_hex":"{cb_hex}","height":975525,"block_wtxids":[]}}}}<ctrl4>'
        + "<ctrl2>"
    )
    ergo_res, ergo_inline = adapter.handle_ergo_text(ergo_prompt, inline=True)
    assert len(ergo_res) == 2
    assert ergo_res[0]["response"]["ok"] is True
    assert ergo_res[0]["response"]["txid"] == QWENCOIN_GENESIS_TXID
    assert ergo_res[1]["response"]["ok"] is True
    assert ergo_res[1]["response"]["valid"] is True
    assert ergo_inline.startswith("<ctrl5>") and ergo_inline.endswith("<ctrl6>")

    _, ergo_turn = adapter.handle_ergo_text(ergo_prompt, inline=False)
    assert ergo_turn.startswith("CodeExecutor<ctrl0>") and ergo_turn.endswith("<ctrl100>")

    # 2. Qwen <tool_call> (both JSON and XML dialects inside <think>...</think>)
    qwen_prompt = (
        "<think>Decoding Qwencoin genesis and auditing BIP-54 coinbase in weights.\n"
        f'<tool_call>{{"name":"decode_raw_tx_weights","arguments":{{"raw_tx_hex":"{q_hex}","include_scripts":false}}}}</tool_call>\n'
        "<tool_call>\n"
        "<function=audit_bip54_coinbase>\n"
        f"<parameter=raw_tx_hex>{cb_hex}</parameter>\n"
        "<parameter=height>975525</parameter>\n"
        "<parameter=block_wtxids>[]</parameter>\n"
        "</function>\n"
        "</tool_call>\n"
        "</think>"
    )
    qwen_res, qwen_fmt = adapter.handle_qwen_text(qwen_prompt)
    assert len(qwen_res) == 2
    assert qwen_res[0]["dialect"] == "qwen_json"
    assert qwen_res[0]["response"]["txid"] == QWENCOIN_GENESIS_TXID
    assert qwen_res[1]["dialect"] == "qwen_xml"
    assert qwen_res[1]["response"]["valid"] is True
    assert qwen_fmt.count("<tool_response>") == 2 and qwen_fmt.count("</tool_response>") == 2

    # 3. CLI end-to-end checks (`decode`, valid & invalid `audit-coinbase`, `mid-thought`)
    codec_py = str(HERE / "compact_tx_codec.py")
    p_dec = subprocess.run(
        [sys.executable, "-B", codec_py, "decode", "--hex", q_hex],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_dec.returncode == 0 and json.loads(p_dec.stdout)["txid"] == QWENCOIN_GENESIS_TXID

    p_aud_ok = subprocess.run(
        [sys.executable, "-B", codec_py, "audit-coinbase", "--hex", cb_hex, "--height", "975525"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_aud_ok.returncode == 0 and json.loads(p_aud_ok.stdout)["valid"] is True

    p_aud_bad = subprocess.run(
        [sys.executable, "-B", codec_py, "audit-coinbase", "--hex", q_hex, "--height", "0"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_aud_bad.returncode == 1 and json.loads(p_aud_bad.stdout)["valid"] is False

    p_mt = subprocess.run(
        [sys.executable, "-B", codec_py, "mid-thought", "--text", ergo_prompt],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mt.returncode == 0 and json.loads(p_mt.stdout)["ergo_count"] == 2


def main() -> int:
    tests_no_hasher = [
        ("ast_zero_hashlib_and_hygiene", test_ast_zero_hashlib_and_hygiene),
        ("hashlib_poison_subprocess", test_hashlib_poison_subprocess),
        ("compact_size_codec_and_rejections", test_compact_size_codec_and_rejections),
    ]
    for name, fn in tests_no_hasher:
        fn()
        print(f"PASS {name}", flush=True)

    hasher = _get_hasher()
    tests_with_hasher = [
        ("weight_resident_sha256_fast_and_multiblock_parity", test_weight_resident_sha256_fast_and_multiblock_parity),
        ("canonical_qwencoin_and_bitcoin_genesis_coinbase", test_canonical_qwencoin_and_bitcoin_genesis_coinbase),
        ("segwit_v0_and_taproot_v1_roundtrip_and_vsize", test_segwit_v0_and_taproot_v1_roundtrip_and_vsize),
        ("bip54_coinbase_valid_and_invalid_rejections", test_bip54_coinbase_valid_and_invalid_rejections),
        ("ablate_feed_divergence_proof", test_ablate_feed_divergence_proof),
        ("ergo_qwen_midthought_adapters_and_cli", test_ergo_qwen_midthought_adapters_and_cli),
    ]
    for name, fn in tests_with_hasher:
        fn(hasher)
        print(f"PASS {name}", flush=True)

    print(
        f"COMPACT_TX_CODEC_TESTS_PASS total={len(tests_no_hasher) + len(tests_with_hasher)} "
        f"weight_sha256_calls={hasher.calls} fast={hasher.fast_path_calls} "
        f"multiblock={hasher.multiblock_calls} blocks={hasher.blocks_compressed}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
