#!/usr/bin/env python3
"""Comprehensive verification suite for the GF(32) Bech32/Bech32m & BIP-380 neural step-predicate circuit.

Tests:
  1. Exhaustive formal equivalence of every compiled sparse neural stage over its full domain
     (all 256 ASCII/byte inputs, all 32 GF(32) symbols, all 32 generator masks, all 39 BIP-380 trit groups)
  2. Official BIP-173 valid & invalid checksum strings + SegWit v0 vectors
  3. Official BIP-350 valid & invalid checksum strings + SegWit v0..v16 valid & invalid vectors
  4. Real Qwencoin ecosystem addresses (`bc1q`, `bc1p`, `usd1q`, `cny1q`, `jpy1q`, `lant1q`, `qleg21q`)
     — both neural verification AND neural encoding round-trip parity vs independent reference oracle
  5. BIP-380 descriptor checksum neural encoding, verification, tamper rejection, and edge cases
  6. Exhaustive single-character tamper rejection across every position of valid Bech32/Bech32m/BIP-380 vectors
  7. 100% ablation failure across all four modes (`--ablate=polymod|xor|shift|all`) both in-process and via CLI
  8. Safetensors binary format, 64-byte data_offset alignment, 4-byte tensor alignment, CSR invariants,
     and deterministic byte-for-byte compilation reproducibility
  9. Static AST & hygiene audit: zero `hashlib`, zero Python bitwise (`^`, `<<`, `>>`, `&`, `|`) in compiler/executor,
     zero hardcoded local paths, zero leaked tokens/secrets
"""
from __future__ import annotations

import ast
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bech32m_circuit_compiler as bcc  # noqa: E402


# ---------------------------------------------------------------------------
# Independent textbook reference oracles (ONLY inside test suite for cross-checking!)
# ---------------------------------------------------------------------------
def _ref_bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _ref_bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _ref_bech32_encode(hrp: str, data: list[int], spec: str) -> str:
    const = 1 if spec == "bech32" else 0x2BC830A3
    vals = _ref_bech32_hrp_expand(hrp.lower()) + data
    pm = _ref_bech32_polymod(vals + [0, 0, 0, 0, 0, 0]) ^ const
    cs = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp.lower() + "1" + "".join(bcc.BECH32_CHARSET[d] for d in data + cs)


def _ref_convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _ref_segwit_encode(hrp: str, witver: int, prog: bytes) -> str:
    spec = "bech32" if witver == 0 else "bech32m"
    return _ref_bech32_encode(hrp, [witver] + _ref_convertbits(prog, 8, 5, pad=True), spec)


def _ref_bip380_checksum(body: str) -> str:
    gen = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)
    c = 1
    cls = 0
    clscount = 0
    for ch in body:
        pos = bcc.BIP380_INPUT_CHARSET.find(ch)
        assert pos >= 0
        for sym in (pos & 31,):
            c0 = c >> 35
            c = ((c & 0x7FFFFFFFF) << 5) ^ sym
            for i in range(5):
                if (c0 >> i) & 1:
                    c ^= gen[i]
        cls = cls * 3 + (pos >> 5)
        clscount += 1
        if clscount == 3:
            c0 = c >> 35
            c = ((c & 0x7FFFFFFFF) << 5) ^ cls
            for i in range(5):
                if (c0 >> i) & 1:
                    c ^= gen[i]
            cls = 0
            clscount = 0
    if clscount > 0:
        c0 = c >> 35
        c = ((c & 0x7FFFFFFFF) << 5) ^ cls
        for i in range(5):
            if (c0 >> i) & 1:
                c ^= gen[i]
    for _ in range(8):
        c0 = c >> 35
        c = ((c & 0x7FFFFFFFF) << 5)
        for i in range(5):
            if (c0 >> i) & 1:
                c ^= gen[i]
    c ^= 1
    return "".join(bcc.BECH32_CHARSET[(c >> (5 * (7 - i))) & 31] for i in range(8))


# ---------------------------------------------------------------------------
# Official BIP-173 & BIP-350 Test Vectors
# ---------------------------------------------------------------------------
BIP173_VALID_CHECKSUM: tuple[str, ...] = (
    "A12UEL5L",
    "a12uel5l",
    "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
    "?1ezyfcl",
)

BIP173_INVALID_CHECKSUM: tuple[str, ...] = (
    "\x201nwldj5",
    "\x7f1axkwrx",
    "\x801eym55h",
    "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
    "pzry9x0s0muk",
    "1pzry9x0s0muk",
    "x1b4n0q5v",
    "li1dgmt3",
    "de1lg7wt\xff",
    "A1G7SGD8",
    "10a06t8",
    "1qzzfhee",
)

BIP350_VALID_CHECKSUM: tuple[str, ...] = (
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
)

BIP350_INVALID_CHECKSUM: tuple[str, ...] = (
    "\x201xj0phk",
    "\x7f1g6xzxy",
    "\x801vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
)

# Official BIP-173 (v0 Bech32) + BIP-350 (v1..v16 Bech32m) valid SegWit addresses
BIP350_VALID_SEGWIT: tuple[tuple[str, str, int, str, str], ...] = (
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "bc",
        0,
        "751e76e8199196d454941c45d1b3a323f1433bd6",
        "bech32",
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        "tb",
        0,
        "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
        "bech32",
    ),
    (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        "bc",
        1,
        "751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
        "bech32m",
    ),
    (
        "BC1SW50QGDZ25J",
        "bc",
        16,
        "751e",
        "bech32m",
    ),
    (
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        "bc",
        2,
        "751e76e8199196d454941c45d1b3a323",
        "bech32m",
    ),
    (
        "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
        "tb",
        0,
        "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        "bech32",
    ),
    (
        "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
        "tb",
        1,
        "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        "bech32m",
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "bc",
        1,
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "bech32m",
    ),
)

BIP350_INVALID_SEGWIT: tuple[str, ...] = (
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # v1 using Bech32
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",  # v2 using Bech32
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",  # v16 using Bech32
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",                      # v0 using Bech32m
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",  # v0 using Bech32m
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",  # invalid char 'o'
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",  # witness version 17
    "bc1pw5dgrnzv",                                                    # 1-byte program
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",  # 41-byte program
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",                            # 16-byte v0 program
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",  # mixed case
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",  # >4 zero-padding bits
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",  # non-zero padding
    "bc1gmk9yu",                                                       # empty data section
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",  # legacy BIP-173 v1 Bech32
    "BC1SW50QA3JX3S",                                                  # legacy BIP-173 v16 Bech32
    "bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj",                            # legacy BIP-173 v2 Bech32
)

QWENCOIN_REAL_ADDRESSES: tuple[tuple[str, str, int, str, str], ...] = (
    ("bc1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh60u39hv", "bc", 0, "P2WPKH", "bech32"),
    ("bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc", "bc", 1, "P2TR", "bech32m"),
    ("usd1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6s5xg5e", "usd", 0, "P2WPKH", "bech32"),
    ("cny1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6dhdu0a", "cny", 0, "P2WPKH", "bech32"),
    ("jpy1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6zeaeck", "jpy", 0, "P2WPKH", "bech32"),
    ("lant1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh65jnuam", "lant", 0, "P2WPKH", "bech32"),
    ("qleg21q676flud2rj5yayhnrzcea2n0jztfkjd0m9zlwy", "qleg2", 0, "P2WPKH", "bech32"),
)

BIP380_VALID_DESCRIPTORS: tuple[str, ...] = (
    "raw(deadbeef)#89f8spxm",
    "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7",
    "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)#8zl0zxma",
    "tr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gxjkeue2",
    "sh(multi(2,022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4,025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc))#0zm2ysl2",
)


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------
def test_safetensors_compile_alignment_and_reproducibility() -> Path:
    circuit_path = HERE / "bech32m-circuit.safetensors"
    stats = bcc.compile_circuit_safetensors(circuit_path)
    assert stats["data_offset_aligned_64"] is True
    assert stats["data_offset"] % 64 == 0
    assert stats["tensor_count"] == 142
    assert stats["stage_count"] == 15
    assert stats["total_layers"] == 22

    # Inspect binary safetensors layout directly from disk
    raw = circuit_path.read_bytes()
    hdr_len = struct.unpack_from("<Q", raw, 0)[0]
    data_offset = 8 + hdr_len
    assert data_offset % 64 == 0, f"data_offset {data_offset} not 64-byte aligned"
    header = json.loads(raw[8:data_offset].decode("utf-8"))
    meta = header["__metadata__"]
    assert meta["format"] == "pt"
    assert meta["general.architecture"] == "inkling_bech32m_sparse"

    # Verify zero gaps, natural 4-byte alignment, valid F32/I32 dtypes, and exact size
    spans: list[tuple[int, int, str]] = []
    for name, info in header.items():
        if name == "__metadata__":
            continue
        assert info["dtype"] in ("F32", "I32"), f"Unexpected dtype {info['dtype']} for {name}"
        assert len(info["shape"]) == 1 and info["shape"][0] >= 1
        s, e = info["data_offsets"]
        assert (data_offset + s) % 4 == 0, f"Tensor {name} unaligned @ {data_offset + s}"
        assert e - s == info["shape"][0] * 4
        spans.append((s, e, name))
    spans.sort()
    cursor = 0
    for s, e, name in spans:
        assert s == cursor, f"Gap/overlap before tensor {name}: {s} != {cursor}"
        cursor = e
    assert data_offset + cursor == len(raw)

    # Verify byte-for-byte deterministic compilation reproducibility
    with tempfile.TemporaryDirectory() as td:
        tmp_out = Path(td) / "recompiled.safetensors"
        bcc.compile_circuit_safetensors(tmp_out)
        assert tmp_out.read_bytes() == raw, "Non-deterministic safetensors compilation!"

    insp = bcc.inspect_safetensors(circuit_path)
    assert insp["data_offset_aligned_64"] is True
    assert insp["all_tensors_4b_aligned"] is True
    assert insp["tensor_count"] == 142

    print(
        f"[PASS] test_safetensors_compile_alignment_and_reproducibility "
        f"(bytes={stats['file_bytes']:,}, tensors={stats['tensor_count']}, "
        f"stages={stats['stage_count']}, layers={stats['total_layers']}, "
        f"preds={stats['total_predicates']}, nnz={stats['total_nnz']}, data_offset={data_offset}%64==0)"
    )
    return circuit_path


def test_exhaustive_neural_stage_truth_tables(circuit_path: Path) -> None:
    rt = bcc.Bech32mNeuralCircuit(circuit_path)

    # 1. Exhaustive bech32m.char_encode over all 32 GF(32) symbols
    for v in range(32):
        bits5 = np.array([(v >> k) & 1 for k in range(5)], dtype=np.float32)
        out7 = rt.bech32m_char_encode.run(bits5)
        got_ch = chr(sum(int(out7[k] > 0.5) << k for k in range(7)))
        assert got_ch == bcc.BECH32_CHARSET[v], f"char_encode({v}): {got_ch!r} != {bcc.BECH32_CHARSET[v]!r}"

    # 2. Exhaustive bech32m.char_decode over all 256 byte codes
    lower_map = {ord(ch): idx for idx, ch in enumerate(bcc.BECH32_CHARSET)}
    upper_map = {ord(ch.upper()): idx for idx, ch in enumerate(bcc.BECH32_CHARSET)}
    for code in range(256):
        bits8 = np.array([(code >> k) & 1 for k in range(8)], dtype=np.float32)
        out8 = rt.bech32m_char_decode.run(bits8)
        got_val = sum(int(out8[k] > 0.5) << k for k in range(5))
        got_valid = out8[5] > 0.5
        got_lower = out8[6] > 0.5
        got_upper = out8[7] > 0.5
        exp_valid = (code in lower_map) or (code in upper_map)
        assert got_valid == exp_valid, f"char_decode valid mismatch at {code}"
        if exp_valid:
            exp_val = lower_map.get(code, upper_map.get(code, -1))
            assert got_val == exp_val, f"char_decode val mismatch at {code}: {got_val} != {exp_val}"
            assert got_lower == (97 <= code <= 122)
            assert got_upper == (65 <= code <= 90)
        else:
            assert got_val == 0 and not got_lower and not got_upper

    # 3. Exhaustive bech32m.hrp_char over all 256 byte codes
    for code in range(256):
        bits8 = np.array([(code >> k) & 1 for k in range(8)], dtype=np.float32)
        out13 = rt.bech32m_hrp_char.run(bits8)
        got_hi = sum(int(out13[k] > 0.5) << k for k in range(5))
        got_lo = sum(int(out13[5 + k] > 0.5) << k for k in range(5))
        got_valid = out13[10] > 0.5
        got_lower = out13[11] > 0.5
        got_upper = out13[12] > 0.5
        exp_valid = 33 <= code <= 126
        assert got_valid == exp_valid, f"hrp_char valid mismatch at {code}"
        if exp_valid:
            norm = code + 32 if (65 <= code <= 90) else code
            assert got_hi == (norm >> 5) and got_lo == (norm & 31)
            assert got_lower == (97 <= code <= 122)
            assert got_upper == (65 <= code <= 90)
        else:
            assert got_hi == 0 and got_lo == 0 and not got_lower and not got_upper

    # 4. Exhaustive bech32m.polymod over all 32 top-5-bit generator masks
    for top in range(32):
        top_bits = np.array([(top >> k) & 1 for k in range(5)], dtype=np.float32)
        out30 = rt.bech32m_polymod.run(top_bits)
        got = sum(int(out30[k] > 0.5) << k for k in range(30))
        exp = 0
        for i in range(5):
            if (top >> i) & 1:
                exp ^= bcc.BECH32_GEN[i]
        assert got == exp, f"bech32m.polymod({top}): {got:#x} != {exp:#x}"

    # 5. Exhaustive bip380.polymod over all 32 top-5-bit generator masks
    for top in range(32):
        top_bits = np.array([(top >> k) & 1 for k in range(5)], dtype=np.float32)
        out40 = rt.bip380_polymod.run(top_bits)
        got = sum(int(out40[k] > 0.5) << k for k in range(40))
        exp = 0
        for i in range(5):
            if (top >> i) & 1:
                exp ^= bcc.BIP380_GEN[i]
        assert got == exp, f"bip380.polymod({top}): {got:#x} != {exp:#x}"

    # 6. Exhaustive bip380.char_decode over all 256 byte codes
    bip380_map = {ord(ch): idx for idx, ch in enumerate(bcc.BIP380_INPUT_CHARSET)}
    for code in range(256):
        bits8 = np.array([(code >> k) & 1 for k in range(8)], dtype=np.float32)
        out8 = rt.bip380_char_decode.run(bits8)
        got_sym = sum(int(out8[k] > 0.5) << k for k in range(5))
        got_grp = sum(int(out8[5 + k] > 0.5) << k for k in range(2))
        got_valid = out8[7] > 0.5
        exp_valid = code in bip380_map
        assert got_valid == exp_valid
        if exp_valid:
            idx = bip380_map[code]
            assert got_sym == (idx & 31) and got_grp == (idx >> 5)
        else:
            assert got_sym == 0 and got_grp == 0

    # 7. Exhaustive bip380.group_pack over all 39 valid (count, trits) combinations
    for g0 in range(3):
        inp = np.array([g0 & 1, (g0 >> 1) & 1, 0, 0, 0, 0, 1, 0], dtype=np.float32)
        out5 = rt.bip380_group_pack.run(inp)
        assert sum(int(out5[k] > 0.5) << k for k in range(5)) == g0
    for g0 in range(3):
        for g1 in range(3):
            inp = np.array([g0 & 1, (g0 >> 1) & 1, g1 & 1, (g1 >> 1) & 1, 0, 0, 0, 1], dtype=np.float32)
            out5 = rt.bip380_group_pack.run(inp)
            assert sum(int(out5[k] > 0.5) << k for k in range(5)) == 3 * g0 + g1
    for g0 in range(3):
        for g1 in range(3):
            for g2 in range(3):
                inp = np.array(
                    [g0 & 1, (g0 >> 1) & 1, g1 & 1, (g1 >> 1) & 1, g2 & 1, (g2 >> 1) & 1, 1, 1],
                    dtype=np.float32,
                )
                out5 = rt.bip380_group_pack.run(inp)
                assert sum(int(out5[k] > 0.5) << k for k in range(5)) == 9 * g0 + 3 * g1 + g2

    print(
        "[PASS] test_exhaustive_neural_stage_truth_tables "
        "(char_encode[32], char_decode[256], hrp_char[256], bech32m.polymod[32], "
        "bip380.polymod[32], bip380.char_decode[256], bip380.group_pack[39])"
    )


def test_bip173_and_bip350_vectors(circuit_path: Path) -> None:
    rt = bcc.Bech32mNeuralCircuit(circuit_path)

    # BIP-173 valid checksum strings + re-encode round-trip
    for s in BIP173_VALID_CHECKSUM:
        res = rt.decode_bech32(s)
        assert res["valid"] is True and res["spec"] == "bech32", f"BIP-173 valid failed: {s} -> {res}"
        assert res["neural_passes"] > 0
        reenc = rt.encode_bech32(res["hrp"], res["data"], spec="bech32")
        assert reenc["encoded"] == s.lower(), f"BIP-173 round-trip mismatch: {reenc['encoded']} != {s.lower()}"

    # BIP-173 invalid checksum strings
    for s in BIP173_INVALID_CHECKSUM:
        res = rt.decode_bech32(s)
        assert res["valid"] is False, f"BIP-173 invalid accepted: {s!r} -> {res}"

    # BIP-350 valid checksum strings + re-encode round-trip
    for s in BIP350_VALID_CHECKSUM:
        res = rt.decode_bech32(s)
        assert res["valid"] is True and res["spec"] == "bech32m", f"BIP-350 valid failed: {s} -> {res}"
        reenc = rt.encode_bech32(res["hrp"], res["data"], spec="bech32m")
        assert reenc["encoded"] == s.lower(), f"BIP-350 round-trip mismatch: {reenc['encoded']} != {s.lower()}"

    # BIP-350 invalid checksum strings
    for s in BIP350_INVALID_CHECKSUM:
        res = rt.decode_bech32(s)
        assert res["valid"] is False, f"BIP-350 invalid accepted: {s!r} -> {res}"

    # BIP-173 + BIP-350 valid SegWit addresses (decode + re-encode exact parity!)
    for addr, hrp, witver, prog_hex, spec in BIP350_VALID_SEGWIT:
        res = rt.verify_address(addr, expected_hrp=hrp)
        assert res["valid"] is True, f"Valid SegWit failed: {addr} -> {res}"
        assert res["hrp"] == hrp
        assert res["witness_version"] == witver
        assert res["witness_program_hex"] == prog_hex
        assert res["spec"] == spec
        reenc = rt.encode_address(hrp, witver, prog_hex)
        assert reenc["address"] == addr.lower()
        assert reenc["address"] == _ref_segwit_encode(hrp, witver, bytes.fromhex(prog_hex))

    # BIP-350 invalid SegWit addresses
    for addr in BIP350_INVALID_SEGWIT:
        res = rt.verify_address(addr)
        assert res["valid"] is False, f"Invalid SegWit accepted: {addr} -> {res}"

    # Invalid HRP check on official BIP-350 vector `tc1p...`
    tc_addr = "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut"
    assert rt.verify_address(tc_addr, expected_hrp="bc")["valid"] is False
    assert rt.verify_address(tc_addr, expected_hrp="tb")["valid"] is False

    print(
        f"[PASS] test_bip173_and_bip350_vectors "
        f"(bip173={len(BIP173_VALID_CHECKSUM)}v/{len(BIP173_INVALID_CHECKSUM)}i, "
        f"bip350={len(BIP350_VALID_CHECKSUM)}v/{len(BIP350_INVALID_CHECKSUM)}i, "
        f"segwit={len(BIP350_VALID_SEGWIT)}v/{len(BIP350_INVALID_SEGWIT)+1}i)"
    )


def test_qwencoin_addresses_and_encoding_parity(circuit_path: Path) -> None:
    rt = bcc.Bech32mNeuralCircuit(circuit_path)

    for addr, hrp, witver, script_type, spec in QWENCOIN_REAL_ADDRESSES:
        res = rt.verify_address(addr, expected_hrp=hrp)
        assert res["valid"] is True, f"Qwencoin address failed: {addr} -> {res}"
        assert res["hrp"] == hrp
        assert res["witness_version"] == witver
        assert res["script_type"] == script_type
        assert res["spec"] == spec
        assert res["in_weights"] is True

        # Uppercase variant must also verify identically
        res_upper = rt.verify_address(addr.upper(), expected_hrp=hrp)
        assert res_upper["valid"] is True and res_upper["witness_program_hex"] == res["witness_program_hex"]

        # Neural re-encode must match original address AND independent reference oracle
        enc = rt.encode_address(hrp, witver, res["witness_program_hex"])
        assert enc["address"] == addr
        ref_addr = _ref_segwit_encode(hrp, witver, bytes.fromhex(res["witness_program_hex"]))
        assert enc["address"] == ref_addr

    # Additional deterministic synthetic programs across bc/usd/cny/jpy/lant (both v0 P2WPKH/P2WSH and v1 P2TR)
    rng = np.random.default_rng(20260409)
    synth_count = 0
    for hrp in ("bc", "usd", "cny", "jpy", "lant"):
        for witver, prog_len in ((0, 20), (0, 32), (1, 32)):
            prog = bytes(rng.integers(0, 256, size=prog_len, dtype=np.uint8).tolist())
            neural_addr = rt.encode_address(hrp, witver, prog)["address"]
            ref_addr = _ref_segwit_encode(hrp, witver, prog)
            assert neural_addr == ref_addr, f"Encode mismatch for {hrp} v{witver}: {neural_addr} != {ref_addr}"
            dec = rt.verify_address(neural_addr, expected_hrp=hrp)
            assert dec["valid"] is True and dec["witness_program_hex"] == prog.hex()
            synth_count += 1

    print(
        f"[PASS] test_qwencoin_addresses_and_encoding_parity "
        f"(real_qwencoin={len(QWENCOIN_REAL_ADDRESSES)}, synthetic_cross_hrp={synth_count})"
    )


def test_bip380_descriptor_checksums(circuit_path: Path) -> None:
    rt = bcc.Bech32mNeuralCircuit(circuit_path)

    for desc in BIP380_VALID_DESCRIPTORS:
        body, expected_cs = desc.split("#", 1)
        assert _ref_bip380_checksum(body) == expected_cs
        enc = rt.encode_descriptor(body)
        assert enc["valid"] is True and enc["checksum"] == expected_cs and enc["descriptor"] == desc
        ver = rt.verify_descriptor(desc)
        assert ver["valid"] is True and ver["in_weights"] is True

    # Invalid BIP-380 cases
    assert rt.verify_descriptor("raw(deadbeef)")["valid"] is False  # missing #checksum
    assert rt.verify_descriptor("raw(deadbeef)#89f8spx")["valid"] is False  # 7 chars
    assert rt.verify_descriptor("raw(deadbeef)#89f8spxmm")["valid"] is False  # 9 chars
    assert rt.verify_descriptor("raw(deadbeef)#89F8SPXM")["valid"] is False  # uppercase checksum forbidden
    assert rt.verify_descriptor("raw(deadbeef)#89f8spxa")["valid"] is False  # tampered checksum
    assert rt.verify_descriptor("raw(deadbeef)\x01#89f8spxm")["valid"] is False  # invalid body char
    assert rt.verify_descriptor("raw(deadbeef)#89f8spxm#extra")["valid"] is False  # multiple #

    # Verify all remainder group lengths (len % 3 == 0, 1, 2) against reference oracle
    for body in ("raw(aa)", "raw(aabb)", "raw(aabbcc)", "addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)"):
        expected = _ref_bip380_checksum(body)
        enc = rt.encode_descriptor(body)
        assert enc["valid"] and enc["checksum"] == expected
        assert rt.verify_descriptor(f"{body}#{expected}")["valid"] is True

    print(f"[PASS] test_bip380_descriptor_checksums (vectors={len(BIP380_VALID_DESCRIPTORS)+4}, negative=7)")


def test_single_char_tamper_rejection(circuit_path: Path) -> None:
    rt = bcc.Bech32mNeuralCircuit(circuit_path)

    # Every single character position mutated across Bech32, Bech32m, and Qwencoin addresses
    tamper_targets = [
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "bc1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh60u39hv",
        "bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc",
        "usd1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6s5xg5e",
        "cny1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6dhdu0a",
        "jpy1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6zeaeck",
        "lant1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh65jnuam",
    ]
    checked = 0
    for addr in tamper_targets:
        assert rt.verify_address(addr)["valid"] is True
        sep = addr.rfind("1")
        for idx, ch in enumerate(addr):
            if idx == sep:
                mut = addr[:idx] + "2" + addr[idx + 1 :]
            elif idx < sep:
                alt = "x" if ch != "x" else "y"
                mut = addr[:idx] + alt + addr[idx + 1 :]
            else:
                # Pick next valid Bech32 charset symbol so failure MUST come from checksum/witness rules
                pos_in_cs = bcc.BECH32_CHARSET.index(ch)
                alt = bcc.BECH32_CHARSET[(pos_in_cs + 1) % 32]
                mut = addr[:idx] + alt + addr[idx + 1 :]
            assert mut != addr
            res = rt.verify_address(mut)
            assert res["valid"] is False, f"Tampered address accepted! orig={addr} idx={idx} mut={mut}"
            checked += 1

    # Single-char tamper on BIP-380 descriptor (every body position + every checksum position)
    desc = "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7"
    body, cs = desc.split("#", 1)
    for idx, ch in enumerate(body):
        alt = "a" if ch != "a" else "b"
        mut = f"{body[:idx]}{alt}{body[idx + 1 :]}#{cs}"
        assert rt.verify_descriptor(mut)["valid"] is False, f"Tampered BIP-380 body accepted at {idx}"
        checked += 1
    for idx, ch in enumerate(cs):
        alt = bcc.BECH32_CHARSET[(bcc.BECH32_CHARSET.index(ch) + 1) % 32]
        mut = f"{body}#{cs[:idx]}{alt}{cs[idx + 1 :]}"
        assert rt.verify_descriptor(mut)["valid"] is False, f"Tampered BIP-380 checksum accepted at {idx}"
        checked += 1

    print(f"[PASS] test_single_char_tamper_rejection (single_char_mutations_rejected={checked}/{checked})")


def test_100_percent_ablation_failure_and_cli(circuit_path: Path) -> None:
    all_valid_addresses = (
        [row[0] for row in BIP350_VALID_SEGWIT]
        + [row[0] for row in QWENCOIN_REAL_ADDRESSES]
    )
    all_valid_generic = list(BIP173_VALID_CHECKSUM) + list(BIP350_VALID_CHECKSUM)

    intact = bcc.Bech32mNeuralCircuit(circuit_path, ablate="")
    for addr in all_valid_addresses:
        assert intact.verify_address(addr)["valid"] is True
    for s in all_valid_generic:
        assert intact.decode_bech32(s)["valid"] is True
    for desc in BIP380_VALID_DESCRIPTORS:
        assert intact.verify_descriptor(desc)["valid"] is True

    # Test ALL 4 ablation modes: polymod, xor, shift, all -> 100% MUST fail on EVERY valid vector!
    for mode in ("polymod", "xor", "shift", "all"):
        abl = bcc.Bech32mNeuralCircuit(circuit_path, ablate=mode)
        for addr in all_valid_addresses:
            res = abl.verify_address(addr)
            assert res["valid"] is False, f"ablate={mode} did not break address {addr}: {res}"
        for s in all_valid_generic:
            res = abl.decode_bech32(s)
            assert res["valid"] is False, f"ablate={mode} did not break generic {s}: {res}"
        for desc in BIP380_VALID_DESCRIPTORS:
            res = abl.verify_descriptor(desc)
            assert res["valid"] is False, f"ablate={mode} did not break descriptor {desc}: {res}"

        # Verify encoding also breaks under ablation:
        # - polymod/xor/shift emit a corrupted checksum that fails intact verification
        # - all also ablates hrp_char so encoding immediately rejects HRP validation
        if mode == "all":
            try:
                abl.encode_address("bc", 0, "751e76e8199196d454941c45d1b3a323f1433bd6")
            except ValueError:
                pass
            else:
                raise AssertionError("ablate=all encode_address unexpectedly succeeded!")
        else:
            corrupted = abl.encode_address("bc", 0, "751e76e8199196d454941c45d1b3a323f1433bd6")["address"]
            assert intact.verify_address(corrupted)["valid"] is False, f"ablate={mode} encode remained valid!"

    # End-to-end CLI verification with PYTHONDONTWRITEBYTECODE=1
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    compiler_py = str(HERE / "bech32m_circuit_compiler.py")

    for mode in ("polymod", "xor", "shift", "all"):
        proc = subprocess.run(
            [sys.executable, "-B", compiler_py, f"--ablate={mode}", "--circuit", str(circuit_path)],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        rep = json.loads(proc.stdout)
        assert rep["ablate"] == mode
        assert rep["intact_passed"] == rep["total_vectors"] >= 11
        assert rep["ablated_passed"] == 0
        assert rep["ablation_failure_rate"] == 1.0

    # CLI --verify intact (exit 0) vs ablated (exit 1)
    p_ok = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--verify",
            "bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc",
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert p_ok.returncode == 0 and json.loads(p_ok.stdout)["valid"] is True

    p_fail = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--verify",
            "bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc",
            "--ablate=polymod",
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert p_fail.returncode == 1 and json.loads(p_fail.stdout)["valid"] is False

    # CLI --encode-segwit & --verify-descriptor
    p_enc = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--encode-segwit",
            "bc",
            "0",
            "751e76e8199196d454941c45d1b3a323f1433bd6",
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert json.loads(p_enc.stdout)["address"] == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

    p_desc = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--verify-descriptor",
            "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7",
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert json.loads(p_desc.stdout)["valid"] is True

    total_checked = len(all_valid_addresses) + len(all_valid_generic) + len(BIP380_VALID_DESCRIPTORS)
    print(
        f"[PASS] test_100_percent_ablation_failure_and_cli "
        f"(modes=polymod|xor|shift|all, vectors_per_mode={total_checked}, ablated_pass=0/{total_checked})"
    )


def test_static_ast_purity_and_hygiene() -> None:
    # 1. AST purity check on bech32m_circuit_compiler.py:
    #    - ZERO hashlib / ssl / Crypto / cryptography imports
    #    - ZERO bitwise ^ / << / >> / & / | operators anywhere in the compiler or executor!
    compiler_src = (HERE / "bech32m_circuit_compiler.py").read_text(encoding="utf-8")
    tree = ast.parse(compiler_src)
    forbidden_modules = {"hashlib", "ssl", "Crypto", "cryptography", "hmac"}
    allowed_third_party = {"numpy"}
    stdlib = set(sys.stdlib_module_names)

    # Collect AST nodes inside PEP 604 type annotations so `X | Y` annotations aren't flagged as bitwise OR
    annotation_nodes: set[int] = set()
    for node in ast.walk(tree):
        ann_roots: list[ast.AST] = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                ann_roots.append(node.returns)
            for arg in (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
                + ([node.args.vararg] if node.args.vararg else [])
                + ([node.args.kwarg] if node.args.kwarg else [])
            ):
                if arg.annotation is not None:
                    ann_roots.append(arg.annotation)
        elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
            ann_roots.append(node.annotation)
        for root_ann in ann_roots:
            for sub in ast.walk(root_ann):
                annotation_nodes.add(id(sub))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in forbidden_modules, f"Forbidden import {alias.name}"
                assert root in stdlib or root in allowed_third_party, f"Unexpected third-party import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root not in forbidden_modules, f"Forbidden from-import {node.module}"
            assert root in stdlib or root in allowed_third_party, f"Unexpected third-party from-import {node.module}"
        elif id(node) not in annotation_nodes:
            if isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(
                node.op, (ast.BitXor, ast.LShift, ast.RShift, ast.BitAnd, ast.BitOr)
            ):
                raise AssertionError(
                    f"Runtime bitwise op {type(node.op).__name__} at line {node.lineno} of bech32m_circuit_compiler.py"
                )
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
                raise AssertionError(f"Runtime bitwise Invert at line {node.lineno} of bech32m_circuit_compiler.py")

    # Also verify test_bech32m_circuit.py has zero hashlib imports
    test_tree = ast.parse((HERE / "test_bech32m_circuit.py").read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_modules

    # 2. Zero local user paths or secrets across all text files + safetensors header metadata
    local_path_patterns = [
        re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
        re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE),
        re.compile(r"/Users/[A-Za-z0-9._-]+/"),
        re.compile(r"/home/[A-Za-z0-9._-]+/"),
    ]
    secret_patterns = [
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
    ]

    scanned_files = 0
    for p in sorted(HERE.iterdir()):
        if p.name == "__pycache__":
            raise AssertionError("Unexpected __pycache__ directory present!")
        if p.suffix in (".py", ".md", ".json"):
            text = p.read_text(encoding="utf-8")
            # Ignore our own regex definitions inside test_static_ast_purity_and_hygiene
            if p.name == "test_bech32m_circuit.py":
                marker = "def test_static_ast_purity_and_hygiene"
                text = text.split(marker, 1)[0]
            for pat in local_path_patterns + secret_patterns:
                m = pat.search(text)
                assert m is None, f"Hygiene violation in {p.name}: matched {pat.pattern!r}"
            scanned_files += 1
        elif p.suffix == ".safetensors":
            raw = p.read_bytes()
            hl = struct.unpack_from("<Q", raw, 0)[0]
            hdr_text = raw[8 : 8 + hl].decode("utf-8")
            for pat in local_path_patterns + secret_patterns:
                m = pat.search(hdr_text)
                assert m is None, f"Hygiene violation in safetensors header {p.name}: matched {pat.pattern!r}"
            scanned_files += 1

    print(
        f"[PASS] test_static_ast_purity_and_hygiene "
        f"(zero_hashlib=True, zero_bitwise_ops_in_compiler_and_executor=True, scanned_files={scanned_files})"
    )


def main() -> int:
    circuit_path = test_safetensors_compile_alignment_and_reproducibility()
    test_exhaustive_neural_stage_truth_tables(circuit_path)
    test_bip173_and_bip350_vectors(circuit_path)
    test_qwencoin_addresses_and_encoding_parity(circuit_path)
    test_bip380_descriptor_checksums(circuit_path)
    test_single_char_tamper_rejection(circuit_path)
    test_100_percent_ablation_failure_and_cli(circuit_path)
    test_static_ast_purity_and_hygiene()
    print("ALL_BECH32M_CIRCUIT_FORGE_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
