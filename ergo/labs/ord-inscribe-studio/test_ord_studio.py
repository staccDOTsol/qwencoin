#!/usr/bin/env python3
"""Comprehensive verification suite for `ord_inscribe_studio.py`.

Exercises:
  1. Strict zero-`hashlib` AST audit + runtime `sys.modules["hashlib"]=None` poison test
  2. Multi-chunk (>520 B) Taproot inscription envelope build, parse, boundary pushdata,
     multi-chunk metadata, Tapscript pubkey-collision resistance, and cursed flaw detection
  3. Exact BIP-141/BIP-341 Commit & Reveal witness weight, vsize, sat/vB ceiling fees,
     dust guard, and SegWit 75% witness discount math
  4. Spec-exact Runes LEB128 u128 VarInt, bijective base-26 spaced names, `OP_RETURN OP_13`
     Runestone etching/mint/delta-edicts round-trip, and exhaustive Cenotaph guard
  5. Weight-Residency Circuit Receipt / Model Identity Card packing, BIP-341 TapLeaf/TapTweak
     parity vs independent pure-Python FIPS 180-4 oracle, offline Commit/Reveal validator,
     tamper rejection, and live neural weight ablation (`pad`, `round`, `qwork`) failure proof
  6. Ergo `<ctrl3>` and Qwen `<tool_call>` (JSON + XML) mid-thought read-only preview tools
     + 29-action `ord_explorer` catalog check (24 RO / 5 W hard write blocks)
  7. Hygiene audit: zero hardcoded local paths, zero secrets, zero `__pycache__` clutter
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ord_inscribe_studio as studio  # noqa: E402


# ---------------------------------------------------------------------------
# Independent Pure-Python FIPS 180-4 SHA-256 Reference Oracle (Zero hashlib)
# Used strictly in tests to independently verify the neural weight circuit.
# ---------------------------------------------------------------------------

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)
_SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def ref_sha256(data: bytes) -> bytes:
    """Independent pure-Python FIPS 180-4 SHA-256 reference for test parity."""
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", len(data) * 8))
    h0, h1, h2, h3, h4, h5, h6, h7 = _SHA256_IV
    for off in range(0, len(padded), 64):
        w = list(struct.unpack_from(">16I", padded, off))
        for t in range(16, 64):
            s0 = _rotr32(w[t - 15], 7) ^ _rotr32(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = _rotr32(w[t - 2], 17) ^ _rotr32(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for t in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
            t1 = (h + S1 + ch + _SHA256_K[t] + w[t]) & 0xFFFFFFFF
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + maj) & 0xFFFFFFFF
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF
        h5 = (h5 + f) & 0xFFFFFFFF
        h6 = (h6 + g) & 0xFFFFFFFF
        h7 = (h7 + h) & 0xFFFFFFFF
    return struct.pack(">8I", h0, h1, h2, h3, h4, h5, h6, h7)


def ref_tagged_hash(tag: str, msg: bytes) -> bytes:
    th = ref_sha256(tag.encode("utf-8"))
    return ref_sha256(th + th + msg)


# ---------------------------------------------------------------------------
# Test Runner Helpers
# ---------------------------------------------------------------------------


def _run_test(name: str, fn: Any, results: list[tuple[str, bool, str]]) -> None:
    try:
        detail = fn()
        results.append((name, True, str(detail or "OK")))
        print(f"  [PASS] {name}: {detail or 'OK'}")
    except Exception as exc:
        results.append((name, False, f"{type(exc).__name__}: {exc}"))
        print(f"  [FAIL] {name}: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# 1. Zero-Hashlib AST & Runtime Poisoning Proof
# ---------------------------------------------------------------------------


def test_zero_hashlib_ast_and_runtime_poison(shard_path: Path) -> str:
    forbidden = {"hash" + "lib", "Crypto", "Cryptodome", "cryptography", "ssl", "_hash" + "lib", "_sha256"}
    for py_file in sorted(HERE.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        hits: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in forbidden:
                        hits.append(f"{py_file.name}:L{node.lineno}:import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in forbidden:
                    hits.append(f"{py_file.name}:L{node.lineno}:from {node.module}")
        assert not hits, f"Forbidden crypto imports detected: {hits}"

    # Runtime poison test: block hashlib completely in a fresh subprocess and run receipt pack + validate!
    mod_name = "hash" + "lib"
    probe = (
        f"import sys; sys.modules[{mod_name!r}] = None; "
        f"sys.path.insert(0, {str(HERE)!r}); "
        "import ord_inscribe_studio as s; "
        f"h = s.WeightResidentHasher.from_shard({str(shard_path)!r}); "
        "art = s.pack_weight_residency_inscription(h, challenge_nonce='poison-proof'); "
        "val = s.validate_commit_reveal_roundtrip(art, h); "
        "assert val['valid'], val; "
        "print('POISON_OK', val['tapleaf_hash'][:16])"
    )
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0 and "POISON_OK" in proc.stdout, (
        f"Poison test failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}"
    )
    return f"AST clean across {len(list(HERE.glob('*.py')))} files; poisoned runtime -> {proc.stdout.strip()}"


# ---------------------------------------------------------------------------
# 2. Taproot Inscription Envelope Multi-Chunk (>520 B) & Cursed Flaw Suite
# ---------------------------------------------------------------------------


def test_envelope_multichunk_and_boundaries() -> str:
    # Exact byte-level check on minimal inscription:
    # OP_FALSE OP_IF "ord" OP_PUSH1 1 <content-type> OP_0 <body...> OP_ENDIF
    ct = "text/plain;charset=utf-8"
    body = b"Hello Qwencoin!"
    env = studio.serialize_inscription_envelope(ct, body)
    expected_prefix = (
        bytes([studio.OP_FALSE, studio.OP_IF, 3])
        + b"ord"
        + bytes([0x01, 0x01, len(ct)])
        + ct.encode("utf-8")
        + bytes([studio.OP_0, len(body)])
        + body
        + bytes([studio.OP_ENDIF])
    )
    assert env == expected_prefix, f"Exact byte layout mismatch:\n{env.hex()}\n!=\n{expected_prefix.hex()}"

    # Pushdata boundaries: 0, 1 (byte 0x01 must push as 01 01!), 75, 76, 255, 256, 520, 521, 1600, 24000
    for size in (0, 1, 75, 76, 255, 256, 520, 521, 1600, studio.QWENCOIN_MAX_INSCRIBE_BYTES):
        payload = bytes([(i % 251) + 1 for i in range(size)])
        if size == 1:
            payload = b"\x01"
        raw = studio.serialize_inscription_envelope("application/octet-stream", payload)
        parsed = studio.parse_inscription_envelopes(raw)
        assert len(parsed) == 1, f"Expected 1 envelope for size={size}"
        p = parsed[0]
        assert not p.cursed and p.flaws == [], f"Unexpected flaws at size={size}: {p.flaws}"
        assert p.envelope.body == payload, f"Body round-trip mismatch at size={size}"
        assert all(cs <= 520 for cs in p.chunk_sizes), f"Chunk > 520 at size={size}: {p.chunk_sizes}"
        if size == 521:
            assert p.chunk_sizes == [520, 1]
        elif size == 1600:
            assert p.chunk_sizes == [520, 520, 520, 40]
        elif size == 24000:
            assert len(p.chunk_sizes) == 47 and p.chunk_sizes[0] == 520 and p.chunk_sizes[-1] == 80

    # Verify Qwencoin 24,000-byte limit guard
    try:
        studio.serialize_inscription_envelope("text/plain", b"x" * (studio.QWENCOIN_MAX_INSCRIBE_BYTES + 1))
        raise AssertionError("Expected ValueError for >24000 bytes")
    except ValueError:
        pass

    # Full optional fields + multi-chunk metadata (>520 B) + Tapscript pubkey collision test
    big_meta = bytes((i * 13) & 0xFF for i in range(700))
    rune_comm = studio.rune_commitment_bytes("ERGO•QWENCOIN")
    parent_id = b"\xaa" * 32 + b"\x01"
    delegate_id = b"\xbb" * 32
    full_body = b"M" * 1337
    env_full = studio.serialize_inscription_envelope(
        "application/json;charset=utf-8",
        full_body,
        metaprotocol=studio.WEIGHT_RESIDENCY_PROTOCOL,
        content_encoding="br",
        metadata=big_meta,
        pointer=546,
        parent=parent_id,
        delegate=delegate_id,
        rune_commitment=rune_comm,
    )
    # Craft an adversarial 32-byte x-only pubkey that embeds `00 63 03 6f 72 64` inside the key!
    tricky_pk = b"\x00\x63\x03ord" + b"\x11" * 26
    tapscript = studio.build_inscription_tapscript(tricky_pk, env_full)
    parsed_ts = studio.parse_inscription_envelopes(tapscript)
    assert len(parsed_ts) == 1, f"Pubkey byte sequence caused false match: {len(parsed_ts)}"
    pe = parsed_ts[0]
    assert not pe.cursed
    assert pe.envelope.body == full_body and pe.chunk_sizes == [520, 520, 297]
    assert pe.envelope.metadata == big_meta
    assert pe.envelope.metaprotocol == studio.WEIGHT_RESIDENCY_PROTOCOL
    assert pe.envelope.content_encoding == "br"
    assert pe.envelope.pointer == 546
    assert pe.envelope.parent == parent_id
    assert pe.envelope.delegate == delegate_id
    assert pe.envelope.rune_commitment == rune_comm

    # Cursed envelope flaw tests
    # (a) Chunk exceeding 520 bytes (521-byte push)
    oversized = (
        bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord"
        + bytes([0x01, 0x01, 4]) + b"text"
        + bytes([studio.OP_0, studio.OP_PUSHDATA2]) + struct.pack("<H", 521) + (b"Z" * 521)
        + bytes([studio.OP_ENDIF])
    )
    p_over = studio.parse_inscription_envelopes(oversized)[0]
    assert p_over.cursed and any("chunk_exceeds_520_bytes" in f for f in p_over.flaws)

    # (b) Unrecognized even tag (tag 66) -> cursed; unrecognized odd tag (tag 67) -> NOT cursed
    even_bad = (
        bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord"
        + bytes([0x01, 0x01, 4]) + b"text"
        + bytes([0x01, 66, 2]) + b"hi"
        + bytes([studio.OP_0, 1]) + b"x"
        + bytes([studio.OP_ENDIF])
    )
    assert studio.parse_inscription_envelopes(even_bad)[0].cursed

    odd_ok = (
        bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord"
        + bytes([0x01, 0x01, 4]) + b"text"
        + bytes([0x01, 67, 2]) + b"hi"
        + bytes([studio.OP_0, 1]) + b"x"
        + bytes([studio.OP_ENDIF])
    )
    p_odd = studio.parse_inscription_envelopes(odd_ok)[0]
    assert not p_odd.cursed and p_odd.envelope.extra_fields == {67: [b"hi"]}

    # (c) Duplicate tag 1 + non-push opcode + unterminated envelope
    dup_env = (
        bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord"
        + bytes([0x01, 0x01, 4]) + b"text"
        + bytes([0x01, 0x01, 4]) + b"json"
        + bytes([studio.OP_0, 1]) + b"x"
        + bytes([studio.OP_ENDIF])
    )
    assert studio.parse_inscription_envelopes(dup_env)[0].cursed

    nonpush = bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord" + bytes([studio.OP_1, studio.OP_ENDIF])
    assert studio.parse_inscription_envelopes(nonpush)[0].cursed

    unterm = bytes([studio.OP_FALSE, studio.OP_IF, 3]) + b"ord" + bytes([0x01, 0x01, 1]) + b"a"
    assert studio.parse_inscription_envelopes(unterm)[0].cursed

    return "0..24000B boundaries, 1337B/1600B/24000B multi-chunk, pubkey-collision, and 5 cursed cases PASS"


# ---------------------------------------------------------------------------
# 3. Exact BIP-141 / BIP-341 Witness Weight, vSize & sat/vB Fee Math
# ---------------------------------------------------------------------------


def test_exact_vsize_and_fee_math() -> str:
    # Famous Bitcoin Core P2TR key-path 1-in 2-out = exactly 154 vB (616 WU)
    c_1in_2out = studio.estimate_p2tr_commit_tx(num_inputs=1, has_change_output=True, fee_rate_sat_vb=10)
    assert c_1in_2out.base_bytes == 137
    assert c_1in_2out.witness_bytes == 68
    assert c_1in_2out.weight_units == 616
    assert c_1in_2out.vsize == 154
    assert c_1in_2out.fee_sats == 1540

    # 1-in 1-out P2TR key-path = exactly 111 vB (444 WU)
    c_1in_1out = studio.estimate_p2tr_commit_tx(num_inputs=1, has_change_output=False, fee_rate_sat_vb=1)
    assert c_1in_1out.base_bytes == 94 and c_1in_1out.weight_units == 444 and c_1in_1out.vsize == 111

    # Multi-chunk 1,500-byte inscription fee plan at fractional 1.5 sat/vB
    payload = b"Q" * 1500
    env = studio.serialize_inscription_envelope("text/plain;charset=utf-8", payload)
    plan = studio.calculate_inscription_fee_plan(env, len(payload), 3, fee_rate_sat_vb=1.5, postage_sats=546)

    # Independently verify reveal tx byte accounting:
    # base = 4 (ver) + 1 (vin) + 41 (in) + 1 (vout) + 43 (P2TR out) + 4 (locktime) = 94 B
    # witness = 2 (marker+flag) + 1 (3 items) + 65 (1+64 sig) + (3 + tapscript_len) + 34 (1+33 control)
    ts_len = 34 + len(env)
    exp_wit = 2 + 1 + 65 + studio.compact_size_len(ts_len) + ts_len + 34
    exp_wu = 94 * 4 + exp_wit
    exp_vb = (exp_wu + 3) // 4
    exp_rev_fee = (exp_vb * 1500 + 999) // 1000
    assert plan.reveal_tx.base_bytes == 94
    assert plan.reveal_tx.witness_bytes == exp_wit
    assert plan.reveal_tx.weight_units == exp_wu
    assert plan.reveal_tx.vsize == exp_vb
    assert plan.reveal_tx.fee_sats == exp_rev_fee
    assert plan.commit_output_sats == 546 + exp_rev_fee
    assert plan.total_funding_needed_sats == plan.commit_output_sats + plan.commit_tx.fee_sats
    assert plan.witness_discount_saved_vbytes > 1000  # ~75% discount on >1500B witness

    # Merkle depth 2 control block = 33 + 64 = 97 bytes (+64 WU = +16 vB vs depth 0)
    r_d0 = studio.estimate_p2tr_reveal_tx(ts_len, merkle_depth=0, fee_rate_sat_vb=2)
    r_d2 = studio.estimate_p2tr_reveal_tx(ts_len, merkle_depth=2, fee_rate_sat_vb=2)
    assert r_d2.witness_bytes - r_d0.witness_bytes == 64
    assert r_d2.weight_units - r_d0.weight_units == 64
    assert r_d2.vsize - r_d0.vsize == 16

    # Dust postage guard (< 330 sats rejected)
    try:
        studio.calculate_inscription_fee_plan(env, len(payload), 3, postage_sats=329)
        raise AssertionError("Expected ValueError for sub-dust postage")
    except ValueError:
        pass

    return (
        f"commit_1in2out=154vB(616WU), reveal_1500B={plan.reveal_tx.vsize}vB "
        f"(saved {plan.witness_discount_saved_vbytes}vB), depth+2=+16vB, dust guard PASS"
    )


# ---------------------------------------------------------------------------
# 4. Runes LEB128 VarInt, Base-26 Names, Runestone Codec & Cenotaph Guard
# ---------------------------------------------------------------------------


def test_runes_leb128_runestone_and_cenotaph_guard() -> str:
    # 1. LEB128 u128 exact vectors
    leb_vectors = [
        (0, b"\x00"),
        (1, b"\x01"),
        (127, b"\x7f"),
        (128, b"\x80\x01"),
        (16383, b"\xff\x7f"),
        (16384, b"\x80\x80\x01"),
        ((1 << 64) - 1, b"\xff" * 9 + b"\x01"),
        ((1 << 126) - 1, b"\xff" * 17 + b"\x7f"),
        (1 << 126, b"\x80" * 18 + b"\x01"),
        (studio.U128_MAX, b"\xff" * 18 + b"\x03"),
    ]
    for val, exp_bytes in leb_vectors:
        enc = studio.encode_leb128_u128(val)
        assert enc == exp_bytes, f"LEB128 encode mismatch for {val}: {enc.hex()} != {exp_bytes.hex()}"
        dec, nxt, err = studio.decode_leb128_u128(enc, 0)
        assert err is None and dec == val and nxt == len(enc)

    # LEB128 error cases
    _, _, e_trunc = studio.decode_leb128_u128(b"\x80")
    assert e_trunc == "varint_truncated"
    _, _, e_ovf = studio.decode_leb128_u128(b"\xff" * 18 + b"\x04")
    assert e_ovf == "varint_overflow"
    _, _, e_overlong = studio.decode_leb128_u128(b"\x80" * 19 + b"\x00")
    assert e_overlong == "varint_overlong"

    # 2. Official Runes bijective base-26 name vectors
    assert studio.encode_rune_name("A") == (0, 0)
    assert studio.encode_rune_name("Z") == (25, 0)
    assert studio.encode_rune_name("AA") == (26, 0)
    u_ug, sp_ug = studio.encode_rune_name("UNCOMMON•GOODS")
    assert (u_ug, sp_ug) == (2055900680524219742, 128)
    assert studio.decode_rune_name(u_ug, sp_ug) == "UNCOMMON•GOODS"
    assert studio.decode_rune_name(studio.U128_MAX) == "BCGDENLQRQWDSLRUGSNLBTMFIJAV"
    assert studio.encode_rune_name("BCGDENLQRQWDSLRUGSNLBTMFIJAV") == (studio.U128_MAX, 0)

    # 3. Full Runestone Etching + Mint + Unsorted Multi-Edict Round-Trip
    r_val, r_sp = studio.encode_rune_name("ERGO•QWENCOIN")
    rs = studio.Runestone(
        etching=studio.RuneEtching(
            rune=r_val,
            spacers=r_sp,
            divisibility=8,
            symbol="Q",
            premine=1_000_000_000,
            terms=studio.RuneTerms(
                amount=100_000,
                cap=21_000,
                height_start=840_000,
                height_end=1_050_000,
                offset_start=6,
                offset_end=1440,
            ),
            turbo=True,
        ),
        mint=studio.RuneId(840_000, 1),
        pointer=1,
        edicts=[
            # Deliberately unsorted to verify canonical (block, tx) sorting + delta encoding
            studio.RuneEdict(studio.RuneId(840_010, 2), 500, 2),
            studio.RuneEdict(studio.RuneId(0, 0), 250_000, 0),
            studio.RuneEdict(studio.RuneId(840_010, 7), 750, 3),
            studio.RuneEdict(studio.RuneId(840_000, 1), 1000, 1),
        ],
    )
    script = studio.encode_runestone_script(rs)
    assert script[:2] == bytes([studio.OP_RETURN, studio.OP_13])
    dec = studio.decode_runestone_script(script, tx_num_outputs=3)
    assert isinstance(dec, studio.Runestone), f"Expected Runestone, got {dec}"
    assert dec.etching is not None
    assert dec.etching.spaced_name == "ERGO•QWENCOIN"
    assert dec.etching.divisibility == 8 and dec.etching.symbol == "Q" and dec.etching.turbo is True
    assert dec.etching.premine == 1_000_000_000
    assert dec.etching.terms is not None and dec.etching.terms.cap == 21_000 and dec.etching.terms.amount == 100_000
    assert dec.etching.terms.height_start == 840_000 and dec.etching.terms.offset_end == 1440
    assert dec.mint == studio.RuneId(840_000, 1)
    assert dec.pointer == 1
    assert [(str(e.rune_id), e.amount, e.output) for e in dec.edicts] == [
        ("0:0", 250_000, 0),
        ("840000:1", 1000, 1),
        ("840010:2", 500, 2),
        ("840010:7", 750, 3),  # output == tx_num_outputs (3) is valid broadcast edict!
    ]

    # Non-Runestone OP_RETURN (e.g. Qwencoin QCSC anchor) -> None
    qcsc = bytes([studio.OP_RETURN, 5]) + bytes.fromhex("5143534301")
    assert studio.decode_runestone_script(qcsc) is None

    # Unrecognized ODD tag (e.g. Tag 99 or NOP 127) -> NOT a Cenotaph
    odd_payload = b"".join(studio.encode_leb128_u128(x) for x in [99, 42, 127, 0, 22, 0])
    odd_sc = bytes([studio.OP_RETURN, studio.OP_13]) + studio.push_bytes(odd_payload)
    dec_odd = studio.decode_runestone_script(odd_sc, tx_num_outputs=2)
    assert isinstance(dec_odd, studio.Runestone) and dec_odd.pointer == 0

    # 4. Exhaustive Cenotaph Guard Tests (11 distinct Cenotaph flaws)
    cenotaph_cases: list[tuple[str, bytes, int | None]] = [
        ("opcode", bytes([studio.OP_RETURN, studio.OP_13, studio.OP_1]), None),
        ("invalid_script", bytes([studio.OP_RETURN, studio.OP_13, 0x05, 0x01, 0x02]), None),
        ("varint_truncated", bytes([studio.OP_RETURN, studio.OP_13, 0x01, 0x80]), None),
        ("varint_overflow", bytes([studio.OP_RETURN, studio.OP_13, 19]) + b"\xff" * 18 + b"\x04", None),
        ("varint_overlong", bytes([studio.OP_RETURN, studio.OP_13, 20]) + b"\x80" * 19 + b"\x00", None),
        (
            "truncated_field",
            bytes([studio.OP_RETURN, studio.OP_13]) + studio.push_bytes(studio.encode_leb128_u128(22)),
            None,
        ),
        (
            "unrecognized_even_tag",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [126, 0])),
            None,
        ),
        (
            "unrecognized_flag",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [2, 1 << 5])),
            None,
        ),
        (
            "supply_overflow",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(
                b"".join(
                    studio.encode_leb128_u128(x)
                    for x in [2, 3, 6, studio.U128_MAX, 8, 2, 10, 1]
                )
            ),
            None,
        ),
        (
            "trailing_integers",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [0, 840000, 1, 100])),
            None,
        ),
        (
            "edict_rune_id",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [0, 0, 1, 50, 0])),
            2,
        ),
        (
            "edict_output",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [0, 840000, 1, 50, 5])),
            3,
        ),
        (
            "pointer_out_of_bounds",
            bytes([studio.OP_RETURN, studio.OP_13])
            + studio.push_bytes(b"".join(studio.encode_leb128_u128(x) for x in [22, 3])),
            3,
        ),
    ]
    for exp_flaw, sc_bytes, tx_outs in cenotaph_cases:
        c = studio.decode_runestone_script(sc_bytes, tx_num_outputs=tx_outs)
        assert isinstance(c, studio.Cenotaph) and c.flaw == exp_flaw, (
            f"Cenotaph mismatch for {exp_flaw}: got {c}"
        )

    return f"10 LEB128 vectors, official base-26 names, full Runestone round-trip, and {len(cenotaph_cases)} Cenotaph guards PASS"


# ---------------------------------------------------------------------------
# 5. Weight-Residency Circuit Receipt, BIP-341 Parity & Neural Ablation Proof
# ---------------------------------------------------------------------------


def test_weight_residency_receipt_and_ablation(shard_path: Path) -> str:
    hasher = studio.WeightResidentHasher.from_shard(shard_path)

    # 1. Verify exact FIPS 180-4 & BIP-341 parity for <=120 B AND >120 B strictly in weights
    for sample in (b"", b"abc", b"a" * 55, b"b" * 56, b"c" * 120, b"a" * 1000):
        got = hasher.sha256_bytes(sample)
        exp = ref_sha256(sample)
        assert got == exp, f"Weight SHA-256 mismatch at len={len(sample)}: {got.hex()} != {exp.hex()}"

    # Official NIST vector checks
    assert hasher.sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert hasher.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hasher.sha256_hex(b"a" * 1000) == "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"

    # Official BIP-341 TapLeaf / TapBranch / TapTweak parity against independent reference
    demo_script = b"\x20" + bytes.fromhex(studio.SECP256K1_G_XONLY_HEX) + b"\xac"
    leaf_w = hasher.tapleaf_hash(demo_script)
    leaf_r = ref_tagged_hash("TapLeaf", b"\xc0" + studio.encode_compact_size(len(demo_script)) + demo_script)
    assert leaf_w == leaf_r
    tw_w = hasher.taptweak_hash(bytes.fromhex(studio.SECP256K1_G_XONLY_HEX), leaf_w)
    tw_r = ref_tagged_hash("TapTweak", bytes.fromhex(studio.SECP256K1_G_XONLY_HEX) + leaf_r)
    assert tw_w == tw_r
    br_w = hasher.tapbranch_hash(leaf_w, tw_w)
    a, b = (leaf_w, tw_w) if leaf_w <= tw_w else (tw_w, leaf_w)
    assert br_w == ref_tagged_hash("TapBranch", a + b)

    # 2. Pack compact + expanded (with live QWork probe + Rune etching + BIP-350 bc1p Taproot recipient!)
    bip350_taproot_addr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    art = studio.pack_weight_residency_inscription(
        hasher,
        model_id=studio.DEFAULT_MODEL_ID,
        challenge_nonce="wave3-verify-2026",
        fee_rate_sat_vb=3,
        postage_sats=546,
        rune_name="ERGO•QWENCOIN",
        recipient_address=bip350_taproot_addr,
        expanded=True,
        include_qwork_probe=True,
    )
    assert art.receipt["model_id"] == "staccs/Ergo-mxfp8-Qwencoin"
    assert art.receipt["shard_sha256"] == studio.CANONICAL_SHARD_SHA256
    assert art.receipt["shard_bytes"] == studio.CANONICAL_SHARD_BYTES
    assert art.receipt["tensor_counts"] == studio.CANONICAL_TENSOR_COUNTS
    assert len(art.receipt_json_bytes) > 1040  # multi-chunk (>2x 520 B)
    assert art.recipient_address_check is not None and art.recipient_address_check["valid"] is True
    assert art.recipient_address_check["spec"] == "bech32m"

    # Cross-check live_weight_sha256 and receipt_commitment against independent pure-Python SHA-256
    pre = art.receipt["probe_preimage_utf8"].encode("utf-8")
    assert art.receipt["live_weight_sha256"] == ref_sha256(pre).hex()
    assert art.receipt["live_weight_double_sha256"] == ref_sha256(ref_sha256(pre)).hex()
    body_no_comm = {k: v for k, v in art.receipt.items() if k != "receipt_commitment"}
    assert art.receipt["receipt_commitment"] == ref_sha256(studio._canonical_json_bytes(body_no_comm)).hex()

    # 3. Full offline Commit/Reveal Tapscript + Witness round-trip validation
    val = studio.validate_commit_reveal_roundtrip(art, hasher)
    assert val["valid"] is True, f"Round-trip validation failed: {val}"
    assert val["checks"]["live_qwork_probe_verified_in_weights"] is True
    assert len(val["chunk_sizes"]) >= 3

    # 4. Tamper rejection: flipping 1 byte inside Tapscript breaks TapLeaf + commitment!
    tampered_ts = bytearray(art.tapscript_bytes)
    tampered_ts[-10] ^= 0x01
    tampered_art = studio.WeightResidencyArtifact(
        receipt=art.receipt,
        receipt_json_bytes=art.receipt_json_bytes,
        envelope_bytes=art.envelope_bytes,
        tapscript_bytes=bytes(tampered_ts),
        reveal_pubkey_xonly_hex=art.reveal_pubkey_xonly_hex,
        internal_pubkey_xonly_hex=art.internal_pubkey_xonly_hex,
        control_block_hex=art.control_block_hex,
        tapleaf_hash_hex=art.tapleaf_hash_hex,
        taptweak_hash_hex=art.taptweak_hash_hex,
        fee_plan=art.fee_plan,
        runestone_script_hex=art.runestone_script_hex,
        recipient_address_check=art.recipient_address_check,
    )
    val_tamper = studio.validate_commit_reveal_roundtrip(tampered_art, hasher)
    assert val_tamper["valid"] is False and not val_tamper["checks"]["tapleaf_hash_parity_in_weights"]

    # 5. Live neural weight ablation proofs: ablate="pad", "round", "qwork" MUST fail validation!
    for ab_mode in ("pad", "round", "qwork"):
        ab_hasher = studio.WeightResidentHasher.from_shard(shard_path, ablate=ab_mode)
        ab_val = studio.validate_commit_reveal_roundtrip(art, ab_hasher)
        assert ab_val["valid"] is False, f"Ablation {ab_mode!r} unexpectedly passed validation!"

    return (
        f"expanded receipt={len(art.receipt_json_bytes)}B ({val['chunk_sizes']} chunks), "
        f"BIP-341 parity=0-bit diff, tamper+3 neural ablations(pad/round/qwork) all caught"
    )


# ---------------------------------------------------------------------------
# 6. Ergo `<ctrl3>` & Qwen `<tool_call>` Mid-Thought Bridge + Write Safety Gate
# ---------------------------------------------------------------------------


def test_ergo_and_qwen_tool_bridge(shard_path: Path) -> str:
    hasher = studio.WeightResidentHasher.from_shard(shard_path)
    bridge = studio.OrdInscribeToolBridge(hasher)

    # Catalog introspection: exact 29 ord_explorer actions (24 RO / 5 W)
    cat_res = bridge.execute_tool("ord_catalog_info", {})
    assert cat_res["ok"] is True
    assert cat_res["total_ord_explorer_actions"] == 29
    assert cat_res["read_only_count"] == 24
    assert cat_res["write_count"] == 5
    assert set(cat_res["write_actions"]) == {"wallet_send", "ord_inscribe", "ord_send", "bitcoin_cli", "ord_cli"}

    # Ergo `<ctrl3>` multi-call turn: preview inscription + runestone + blocked ord_inscribe write!
    ergo_turn = (
        '<ctrl1>Let me preview an inscription and test the write gate.'
        '<ctrl3>{"name":"ord_preview_inscription","arguments":{"content_type":"text/plain;charset=utf-8","text":"Ergo Weight-Resident Ord","fee_rate_sat_vb":2}}<ctrl4>'
        + '<ctrl3>{"name":"ord_preview_runestone","arguments":{"mode":"encode","rune_name":"ERGO•QWENCOIN","divisibility":8,"symbol":"Q","premine":100000,"pointer":0}}<ctrl4>'
        + '<ctrl3>{"name":"ord_inscribe","arguments":{"text":"Unauthorized write attempt"}}<ctrl4>'
        + '<ctrl3>{"name":"aichat_ord_read","arguments":{"action":"status"}}<ctrl4>'
    )
    ergo_results, ergo_fmt = bridge.handle_ergo_text(ergo_turn, inline=False)
    assert len(ergo_results) == 4
    assert ergo_results[0]["response"]["ok"] is True and ergo_results[0]["response"]["in_weights"] is True
    assert ergo_results[1]["response"]["ok"] is True and ergo_results[1]["response"]["script_hex"].startswith("6a5d")
    assert ergo_results[2]["response"]["blocked"] is True and "offline_dry_run_preview" in ergo_results[2]["response"]
    assert ergo_results[3]["response"]["ok"] is True and ergo_results[3]["response"]["endpoint"] == "/status"
    assert "CodeExecutor<ctrl0>" in ergo_fmt and "<ctrl100>" in ergo_fmt

    # Inline Ergo `<ctrl5>...<ctrl6>` format check
    _, ergo_inline = bridge.handle_ergo_text(
        '<ctrl3>{"name":"ord_catalog_info","arguments":{}}<ctrl4>',
        inline=True,
    )
    assert ergo_inline.startswith("<ctrl5>") and ergo_inline.endswith("<ctrl6>")

    # Qwen `<tool_call>` (both XML and JSON formats!)
    env_hex = ergo_results[0]["response"]["envelope_hex"]
    qwen_turn = (
        "<think>\n"
        "<tool_call>\n"
        "<function=ord_parse_envelope>\n"
        f"<parameter=script_hex>{env_hex}</parameter>\n"
        "</function>\n"
        "</tool_call>\n"
        "<tool_call>\n"
        '{"name":"ord_pack_weight_receipt","arguments":{"challenge_nonce":"qwen-mid-thought","fee_rate_sat_vb":2}}\n'
        "</tool_call>\n"
        "<tool_call>\n"
        '{"name":"ord_send","arguments":{"id":"abc123i0","address":"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"}}\n'
        "</tool_call>\n"
        "</think>"
    )
    qwen_results, qwen_fmt = bridge.handle_qwen_text(qwen_turn)
    assert len(qwen_results) == 3
    assert qwen_results[0]["response"]["ok"] is True and qwen_results[0]["response"]["untrusted_chain_data"] is True
    assert qwen_results[0]["response"]["envelopes"][0]["body_preview"] == "Ergo Weight-Resident Ord"
    assert qwen_results[1]["response"]["ok"] is True and qwen_results[1]["response"]["validation"]["valid"] is True
    assert qwen_results[2]["response"]["blocked"] is True
    assert "<tool_response>" in qwen_fmt and "</tool_response>" in qwen_fmt

    # Verify all remaining write actions are blocked
    for w_act in ("wallet_send", "bitcoin_cli", "ord_cli"):
        w_res = bridge.execute_tool(w_act, {"args": "getblockchaininfo"})
        assert w_res["ok"] is False and w_res["blocked"] is True

    return "29/29 ord_explorer actions (24 RO / 5 W blocked), Ergo <ctrl3> & Qwen <tool_call> XML+JSON PASS"


# ---------------------------------------------------------------------------
# 7. Pack Hygiene: Zero Hardcoded Local Paths, Zero Secrets, Zero __pycache__
# ---------------------------------------------------------------------------


def test_pack_hygiene() -> str:
    # Build patterns without embedding literal forbidden strings in this test file
    local_patterns = [
        ("win_user_dir", re.compile(r"[A-Za-z]:[\\/]+" + "Us" + r"ers[\\/]", re.I)),
        ("mac_user_dir", re.compile(r"/" + "Us" + r"ers/[A-Za-z0-9._-]+/")),
        ("private_venv", re.compile("inkling-foundry-" + "private-qa", re.I)),
        ("local_gemini", re.compile(r"\.gem" + r"ini[\\/]anti" + r"gravity[\\/]", re.I)),
    ]
    secret_patterns = [
        ("hf_tok", re.compile(r"\b" + "hf_" + r"[A-Za-z0-9]{20,}\b")),
        ("gh_tok", re.compile(r"\b(?:gh" + r"[pousr]_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{20,})\b")),
        ("aws_key", re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b")),
        ("priv_key", re.compile("-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRI" + "VATE KEY-----")),
        ("api_sk", re.compile(r"\b" + "sk-" + r"(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ]

    pycache_dirs = [p for p in HERE.rglob("__pycache__")]
    assert not pycache_dirs, f"Found __pycache__ directories: {pycache_dirs}"

    checked = 0
    for f in sorted(HERE.rglob("*")):
        if not f.is_file():
            continue
        if f.suffix.lower() not in (".py", ".md", ".json", ".txt", ".yml", ".yaml"):
            continue
        checked += 1
        txt = f.read_text(encoding="utf-8")
        for label, rx in local_patterns + secret_patterns:
            m = rx.search(txt)
            assert m is None, f"Hygiene violation ({label}) in {f.name}: {m.group(0)!r}"

    return f"checked {checked} pack files: 0 local paths, 0 secrets, 0 __pycache__"


# ---------------------------------------------------------------------------
# Main Entrypoint
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="Run ord-inscribe-studio verification suite")
    ap.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    ns = ap.parse_args()
    shard_path = studio.discover_shard_path(ns.shard)

    print(f"Running ord-inscribe-studio test suite (shard={shard_path.name}, bytes={shard_path.stat().st_size})")
    results: list[tuple[str, bool, str]] = []
    _run_test("1_zero_hashlib_ast_and_runtime_poison", lambda: test_zero_hashlib_ast_and_runtime_poison(shard_path), results)
    _run_test("2_envelope_multichunk_and_cursed_guards", test_envelope_multichunk_and_boundaries, results)
    _run_test("3_exact_vsize_and_sat_vb_fee_math", test_exact_vsize_and_fee_math, results)
    _run_test("4_runes_leb128_runestone_and_cenotaph_guard", test_runes_leb128_runestone_and_cenotaph_guard, results)
    _run_test("5_weight_residency_receipt_and_ablation", lambda: test_weight_residency_receipt_and_ablation(shard_path), results)
    _run_test("6_ergo_and_qwen_tool_bridge_and_write_gate", lambda: test_ergo_and_qwen_tool_bridge(shard_path), results)
    _run_test("7_pack_hygiene_paths_secrets_pycache", test_pack_hygiene, results)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\nSUMMARY: {passed}/{total} PASS ({total - passed} FAIL)")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
