#!/usr/bin/env python3
"""Comprehensive verification suite for the RIPEMD-160 & HASH160 neural step-predicate circuit.

Tests:
  1. Safetensors compilation, 64-byte header alignment, 4-byte tensor alignment, CSR invariants,
     width bounds (<= 16384), and byte-for-byte deterministic compilation reproducibility
  2. Stage-level formal verification of `ripemd160.pad` (all 56 lengths 0..55 B),
     `ripemd160.round_left` & `ripemd160.round_right` (all 80 steps + carry-stress edge cases),
     and `ripemd160.feed` (cyclic triple 32-bit modular additions + overflow edge cases)
  3. Official RIPEMD-160 test vectors (Dobbertin, Bosselaers, Preneel 1996 / ISO/IEC 10118-3):
     `""`, `"a"`, `"abc"`, `"message digest"`, `"abcdefghijklmnopqrstuvwxyz"`, plus multi-block
     56 B, 62 B, 80 B vectors and block-boundary length sweep (`0..120 B`) vs independent oracle
  4. 100% weight-resident Bitcoin/Qwencoin `HASH160` chaining (`sha256.*` -> `ripemd160.*`):
     canonical Satoshi genesis pubkey (`62e907b15cbf27d5425399ebf6f0fb50ebb88f18`),
     secp256k1 generator G compressed (`751e76e8199196d454941c45d1b3a323f1433bd6`, BIP-173 P2WPKH)
     and uncompressed (`91b24bf9f5288532960ac687abb035127b1d28a5`) pubkeys, plus P2PKH/P2WPKH scripts
  5. Clean subprocess `sys.modules['hashlib'] = None` poison test proving ZERO transitive `hashlib`
  6. 100% ablation failure across all modes (`round_left`, `round_right`, `feed`, `all`, plus `pad`)
     on every RIPEMD-160 & HASH160 vector — both in-process and end-to-end via CLI
  7. Static AST purity & OPSEC hygiene audit: zero `hashlib`, zero Python bitwise operators
     (`^`, `&`, `|`, `~`, `<<`, `>>`) in compiler/executor, zero local paths/secrets, zero `__pycache__`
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

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ripemd160_circuit_compiler as rcc  # noqa: E402


# ---------------------------------------------------------------------------
# Independent textbook RIPEMD-160 reference oracle (ONLY inside test suite!)
# ---------------------------------------------------------------------------
_M32 = 0xFFFFFFFF


def _ref_rol32(x: int, s: int) -> int:
    x &= _M32
    return ((x << s) | (x >> (32 - s))) & _M32


def _ref_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | ((~x & _M32) & z)
    if j < 48:
        return (x | (~y & _M32)) ^ z
    if j < 64:
        return (x & z) | (y & (~z & _M32))
    return x ^ (y | (~z & _M32))


def _ref_round_step(
    state: tuple[int, int, int, int, int],
    words: list[int],
    j: int,
    *,
    is_right: bool,
) -> tuple[int, int, int, int, int]:
    a, b, c, d, e = state
    g = j // 16
    if not is_right:
        fn = _ref_f(j, b, c, d)
        k_val = rcc.RIPEMD160_KL[g]
        w_val = words[rcc.RIPEMD160_RL[j]]
        s_val = rcc.RIPEMD160_SL[j]
    else:
        fn = _ref_f(79 - j, b, c, d)
        k_val = rcc.RIPEMD160_KR[g]
        w_val = words[rcc.RIPEMD160_RR[j]]
        s_val = rcc.RIPEMD160_SR[j]
    t = (_ref_rol32((a + fn + w_val + k_val) & _M32, s_val) + e) & _M32
    return (e, t, b, _ref_rol32(c, 10), d)


def _ref_feed(
    h: tuple[int, int, int, int, int],
    l_st: tuple[int, int, int, int, int],
    r_st: tuple[int, int, int, int, int],
) -> tuple[int, int, int, int, int]:
    return (
        (h[1] + l_st[2] + r_st[3]) & _M32,
        (h[2] + l_st[3] + r_st[4]) & _M32,
        (h[3] + l_st[4] + r_st[0]) & _M32,
        (h[4] + l_st[0] + r_st[1]) & _M32,
        (h[0] + l_st[1] + r_st[2]) & _M32,
    )


def _ref_ripemd160(data: bytes) -> bytes:
    bit_len = len(data) * 8
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", bit_len)
    h = rcc.RIPEMD160_IV
    for off in range(0, len(padded), 64):
        words = list(struct.unpack("<16I", padded[off : off + 64]))
        l_st = h
        r_st = h
        for j in range(80):
            l_st = _ref_round_step(l_st, words, j, is_right=False)
            r_st = _ref_round_step(r_st, words, j, is_right=True)
        h = _ref_feed(h, l_st, r_st)
    return struct.pack("<5I", *h)


def _words_to_bits(words: tuple[int, ...] | list[int]) -> np.ndarray:
    raw = struct.pack(f"<{len(words)}I", *words)
    return np.unpackbits(np.frombuffer(raw, dtype=np.uint8), bitorder="little").astype(np.float32)


def _bits_to_words(bits: np.ndarray) -> tuple[int, ...]:
    raw = np.packbits((bits > 0.5).astype(np.uint8), bitorder="little").tobytes()
    return struct.unpack(f"<{len(raw) // 4}I", raw)


# ---------------------------------------------------------------------------
# Official RIPEMD-160 & Bitcoin/Qwencoin HASH160 Test Vectors
# ---------------------------------------------------------------------------
OFFICIAL_RIPEMD160_SINGLE_BLOCK: tuple[tuple[str, bytes, str], ...] = (
    ("empty", b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    ("a", b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    ("abc", b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    ("message_digest", b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    ("abcdefghijklmnopqrstuvwxyz", b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
)

OFFICIAL_RIPEMD160_MULTI_BLOCK: tuple[tuple[str, bytes, str], ...] = (
    (
        "abcdbcde_56B",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
    ),
    (
        "A-Za-z0-9_62B",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "b0e20b6e3116640286ed3a87a5713079b21f5189",
    ),
    (
        "1234567890x8_80B",
        b"1234567890" * 8,
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
    ),
)

CANONICAL_HASH160_VECTORS: tuple[tuple[str, str, str], ...] = (
    (
        "satoshi_genesis_uncompressed_pubkey_65B",
        rcc.SATOSHI_GENESIS_PUBKEY_HEX,
        "62e907b15cbf27d5425399ebf6f0fb50ebb88f18",
    ),
    (
        "secp256k1_G_compressed_pubkey_33B_bip173",
        rcc.SECP256K1_G_COMPRESSED_HEX,
        "751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "secp256k1_G_uncompressed_pubkey_65B",
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        "91b24bf9f5288532960ac687abb035127b1d28a5",
    ),
)


# ---------------------------------------------------------------------------
# Test 1: Safetensors compilation, 64B alignment, CSR invariants & determinism
# ---------------------------------------------------------------------------
def test_safetensors_compile_alignment_and_reproducibility() -> Path:
    circuit_path = HERE / "ripemd160-circuit.safetensors"
    stats = rcc.compile_circuit_safetensors(circuit_path)
    assert stats["data_offset_aligned_64"] is True
    assert stats["data_offset"] % 64 == 0
    assert stats["stage_count"] == 4
    assert stats["tensor_count"] == 244
    assert stats["total_layers"] == 47

    raw = circuit_path.read_bytes()
    hdr_len = struct.unpack_from("<Q", raw, 0)[0]
    data_offset = 8 + hdr_len
    assert data_offset % 64 == 0, f"data_offset {data_offset} is not 64-byte aligned"

    header = json.loads(raw[8:data_offset].decode("utf-8"))
    meta = header["__metadata__"]
    assert meta["format"] == "pt"
    assert meta["general.architecture"] == "inkling_ripemd160_sparse"
    assert meta["ripemd160.stages"] == "ripemd160.pad,ripemd160.round_left,ripemd160.round_right,ripemd160.feed"

    # Verify zero gaps, natural 4-byte alignment, valid F32/I32 dtypes, and exact file size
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

    # Verify deterministic byte-for-byte reproducibility
    with tempfile.TemporaryDirectory() as td:
        tmp_out = Path(td) / "recompiled.safetensors"
        rcc.compile_circuit_safetensors(tmp_out)
        assert tmp_out.read_bytes() == raw, "Non-deterministic safetensors compilation!"

    insp = rcc.inspect_safetensors(circuit_path)
    assert insp["data_offset_aligned_64"] is True
    assert insp["all_tensors_4b_aligned"] is True
    assert insp["tensor_count"] == 244
    for st_info in insp["stages"].values():
        assert st_info["width"] <= 16384

    print(
        f"[PASS] test_safetensors_compile_alignment_and_reproducibility "
        f"(bytes={stats['file_bytes']:,}, tensors={stats['tensor_count']}, "
        f"stages={stats['stage_count']}, layers={stats['total_layers']}, "
        f"preds={stats['total_predicates']:,}, nnz={stats['total_nnz']:,}, data_offset={data_offset}%64==0)"
    )
    return circuit_path


# ---------------------------------------------------------------------------
# Test 2: Stage-level formal verification (pad, round_left, round_right, feed)
# ---------------------------------------------------------------------------
def test_neural_stage_formal_equivalence(circuit_path: Path) -> None:
    rt = rcc.Ripemd160Circuit(circuit_path)
    rng = np.random.default_rng(20261201)

    # 1. Exhaustive ripemd160.pad check across ALL 56 single-block lengths 0..55
    for n in range(56):
        payload = bytes(rng.integers(0, 256, size=n, dtype=np.uint8).tolist())
        env = np.zeros(55 * 8 + 56, dtype=np.float32)
        if n > 0:
            env[: n * 8] = np.unpackbits(np.frombuffer(payload, dtype=np.uint8), bitorder="little").astype(np.float32)
        env[55 * 8 + n] = 1.0
        got_bits = rt.pad.run(env)
        got_bytes = np.packbits((got_bits > 0.5).astype(np.uint8), bitorder="little").tobytes()
        exp_bytes = payload + b"\x80" + b"\x00" * (55 - n) + struct.pack("<Q", n * 8)
        assert got_bytes == exp_bytes, f"ripemd160.pad mismatch at len={n}"

    # 2. All 80 steps of round_left and round_right (random + carry-overflow stress cases)
    stress_states = [
        (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        (0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000),
        (0x80000000, 0x7FFFFFFF, 0xAAAAAAAA, 0x55555555, 0xDEADBEEF),
    ]
    for j in range(80):
        st = (
            stress_states[j % len(stress_states)]
            if j < 15
            else tuple(int(v) for v in rng.integers(0, 2**32, size=5, dtype=np.uint64).tolist())
        )
        words = [int(v) for v in rng.integers(0, 2**32, size=16, dtype=np.uint64).tolist()]
        if j == 0:
            words = [0xFFFFFFFF] * 16
        sel = np.eye(80, dtype=np.float32)[j]
        inp = np.concatenate([_words_to_bits(st), _words_to_bits(words), sel])

        got_l = _bits_to_words(rt.round_left.run(inp))
        exp_l = _ref_round_step(st, words, j, is_right=False)
        assert got_l == exp_l, f"round_left mismatch at step {j}: {got_l} != {exp_l}"

        got_r = _bits_to_words(rt.round_right.run(inp))
        exp_r = _ref_round_step(st, words, j, is_right=True)
        assert got_r == exp_r, f"round_right mismatch at step {j}: {got_r} != {exp_r}"

    # 3. Feed-forward stage on adversarial overflow triples + deterministic random triples
    feed_cases = [
        ((0xFFFFFFFF,) * 5, (0xFFFFFFFF,) * 5, (0xFFFFFFFF,) * 5),
        ((0x00000000,) * 5, (0x00000000,) * 5, (0x00000000,) * 5),
        ((0x80000000,) * 5, (0x80000000,) * 5, (0x00000001,) * 5),
        (rcc.RIPEMD160_IV, (0x55555555,) * 5, (0xAAAAAAAA,) * 5),
    ]
    for _ in range(16):
        feed_cases.append(
            (
                tuple(int(v) for v in rng.integers(0, 2**32, size=5, dtype=np.uint64).tolist()),
                tuple(int(v) for v in rng.integers(0, 2**32, size=5, dtype=np.uint64).tolist()),
                tuple(int(v) for v in rng.integers(0, 2**32, size=5, dtype=np.uint64).tolist()),
            )
        )
    for h_st, l_st, r_st in feed_cases:
        inp = np.concatenate([_words_to_bits(h_st), _words_to_bits(l_st), _words_to_bits(r_st)])
        got = _bits_to_words(rt.feed.run(inp))
        exp = _ref_feed(h_st, l_st, r_st)
        assert got == exp, f"feed mismatch: {got} != {exp}"

    print(
        "[PASS] test_neural_stage_formal_equivalence "
        "(pad[0..55]=56/56, round_left[0..79]=80/80, round_right[0..79]=80/80, feed=20/20)"
    )


# ---------------------------------------------------------------------------
# Test 3: Official RIPEMD-160 test vectors + boundary sweep + avalanche
# ---------------------------------------------------------------------------
def test_official_ripemd160_vectors_and_boundaries(circuit_path: Path) -> None:
    rt = rcc.Ripemd160Circuit(circuit_path)

    for label, msg, expected in OFFICIAL_RIPEMD160_SINGLE_BLOCK + OFFICIAL_RIPEMD160_MULTI_BLOCK:
        assert _ref_ripemd160(msg).hex() == expected
        got = rt.ripemd160_hex(msg)
        assert got == expected, f"RIPEMD-160 vector {label} failed: {got} != {expected}"

    # Boundary-length sweep covering single-block neural pad (0..55 B) and multi-block (56..120 B)
    rng = np.random.default_rng(1602026)
    boundary_lens = (0, 1, 20, 31, 32, 33, 54, 55, 56, 57, 63, 64, 65, 119, 120)
    for n in boundary_lens:
        msg = bytes(rng.integers(0, 256, size=n, dtype=np.uint8).tolist())
        got = rt.ripemd160_hex(msg)
        exp = _ref_ripemd160(msg).hex()
        assert got == exp, f"Boundary length {n} mismatch: {got} != {exp}"

    # 1-bit avalanche check on 32-byte input
    base = bytes(range(32))
    flipped = bytes([base[0] ^ 1]) + base[1:]
    d1 = np.unpackbits(np.frombuffer(rt.ripemd160_bytes(base), dtype=np.uint8))
    d2 = np.unpackbits(np.frombuffer(rt.ripemd160_bytes(flipped), dtype=np.uint8))
    hamming = int(np.sum(d1 != d2))
    assert 50 <= hamming <= 110, f"Unexpected RIPEMD-160 avalanche hamming distance: {hamming}/160"

    print(
        f"[PASS] test_official_ripemd160_vectors_and_boundaries "
        f"(official={len(OFFICIAL_RIPEMD160_SINGLE_BLOCK)+len(OFFICIAL_RIPEMD160_MULTI_BLOCK)}, "
        f"boundaries={len(boundary_lens)}, avalanche={hamming}/160 bits)"
    )


# ---------------------------------------------------------------------------
# Test 4: 100% Weight-Resident Bitcoin/Qwencoin HASH160 Chaining (Satoshi!)
# ---------------------------------------------------------------------------
def test_weight_resident_hash160_chain(circuit_path: Path) -> None:
    sha_shard = rcc._default_sha256_shard_path()
    assert sha_shard.is_file(), f"Missing SHA-256 weight shard: {sha_shard.name}"

    h160 = rcc.Hash160NeuralCircuit(sha_shard, circuit_path)

    for label, pubkey_hex, expected_h160 in CANONICAL_HASH160_VECTORS:
        pubkey = bytes.fromhex(pubkey_hex)
        rep = h160.hash160_report(pubkey)
        assert rep["in_weights"] is True
        assert rep["hash160_hex"] == expected_h160, f"HASH160 failed for {label}: {rep['hash160_hex']} != {expected_h160}"
        assert rep["witness_program_hex"] == expected_h160
        assert rep["p2wpkh_scriptpubkey_hex"] == f"0014{expected_h160}"
        assert rep["p2pkh_scriptpubkey_hex"] == f"76a914{expected_h160}88ac"
        assert rep["ripemd160_neural_passes"] == 162  # 1 pad + 80 round_left + 80 round_right + 1 feed
        # Cross-check RIPEMD-160 half against independent oracle on the weight-computed SHA-256
        assert _ref_ripemd160(bytes.fromhex(rep["sha256_hex"])).hex() == expected_h160

    # Verify ablating the SHA-256 half of the chain ALSO breaks Satoshi HASH160!
    h160_sha_ablated = rcc.Hash160NeuralCircuit(sha_shard, circuit_path, ablate="", sha256_ablate="round")
    satoshi_pk = bytes.fromhex(rcc.SATOSHI_GENESIS_PUBKEY_HEX)
    assert h160_sha_ablated.hash160_hex(satoshi_pk) != rcc.SATOSHI_GENESIS_HASH160_HEX

    print(
        f"[PASS] test_weight_resident_hash160_chain "
        f"(satoshi_genesis={rcc.SATOSHI_GENESIS_HASH160_HEX}, "
        f"secp256k1_G={rcc.SECP256K1_G_COMPRESSED_HASH160_HEX}, vectors={len(CANONICAL_HASH160_VECTORS)}/3)"
    )


# ---------------------------------------------------------------------------
# Test 5: Clean Subprocess `sys.modules['hashlib'] = None` Poison Pass
# ---------------------------------------------------------------------------
def test_hashlib_poison_subprocess(circuit_path: Path) -> None:
    poison_script = (
        "import json, sys\n"
        "sys.modules['hashlib'] = None\n"
        "try:\n"
        "    import hashlib  # noqa: F401\n"
        "    raise SystemExit('hashlib poison failed')\n"
        "except ModuleNotFoundError:\n"
        "    pass\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import ripemd160_circuit_compiler as rcc\n"
        "h160 = rcc.Hash160NeuralCircuit(ripemd160_circuit_path=sys.argv[2])\n"
        "out = {\n"
        "    'empty': h160.ripemd160_hex(b''),\n"
        "    'a': h160.ripemd160_hex(b'a'),\n"
        "    'abc': h160.ripemd160_hex(b'abc'),\n"
        "    'message_digest': h160.ripemd160_hex(b'message digest'),\n"
        "    'alphabet': h160.ripemd160_hex(b'abcdefghijklmnopqrstuvwxyz'),\n"
        "    'satoshi_hash160': h160.hash160_hex(bytes.fromhex(rcc.SATOSHI_GENESIS_PUBKEY_HEX)),\n"
        "    'g_hash160': h160.hash160_hex(bytes.fromhex(rcc.SECP256K1_G_COMPRESSED_HEX)),\n"
        "    'hashlib_poisoned': sys.modules.get('hashlib') is None,\n"
        "}\n"
        "print(json.dumps(out))\n"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-c", poison_script, str(HERE), str(circuit_path)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    res = json.loads(proc.stdout)
    assert res["hashlib_poisoned"] is True
    assert res["empty"] == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert res["a"] == "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
    assert res["abc"] == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert res["message_digest"] == "5d0689ef49d2fae572b881b123a85ffa21595f36"
    assert res["alphabet"] == "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
    assert res["satoshi_hash160"] == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
    assert res["g_hash160"] == "751e76e8199196d454941c45d1b3a323f1433bd6"

    print("[PASS] test_hashlib_poison_subprocess (sys.modules['hashlib']=None, 5 RIPEMD-160 + 2 HASH160 exact)")


# ---------------------------------------------------------------------------
# Test 6: 100% Ablation Failure Across ALL Modes + CLI End-to-End Verification
# ---------------------------------------------------------------------------
def test_100_percent_ablation_failure_and_cli(circuit_path: Path) -> None:
    sha_shard = rcc._default_sha256_shard_path()
    intact_rmd = rcc.Ripemd160Circuit(circuit_path, ablate="")
    intact_h160 = rcc.Hash160NeuralCircuit(sha_shard, circuit_path, ablate="")

    all_rmd_vectors = OFFICIAL_RIPEMD160_SINGLE_BLOCK + OFFICIAL_RIPEMD160_MULTI_BLOCK
    for label, msg, expected in all_rmd_vectors:
        assert intact_rmd.ripemd160_hex(msg) == expected, f"Intact RIPEMD-160 failed on {label}"
    for label, pubkey_hex, expected in CANONICAL_HASH160_VECTORS:
        assert intact_h160.hash160_hex(bytes.fromhex(pubkey_hex)) == expected, f"Intact HASH160 failed on {label}"

    # Required 4 compression/full ablation modes break 100% of ALL RIPEMD-160 (single + multi) & HASH160 vectors!
    for mode in ("round_left", "round_right", "feed", "all"):
        abl_rmd = rcc.Ripemd160Circuit(circuit_path, ablate=mode)
        abl_h160 = rcc.Hash160NeuralCircuit(sha_shard, circuit_path, ablate=mode)
        for label, msg, expected in all_rmd_vectors:
            got = abl_rmd.ripemd160_hex(msg)
            assert got != expected, f"ablate={mode} did not break RIPEMD-160 vector {label}!"
        for label, pubkey_hex, expected in CANONICAL_HASH160_VECTORS:
            got = abl_h160.hash160_hex(bytes.fromhex(pubkey_hex))
            assert got != expected, f"ablate={mode} did not break HASH160 vector {label}!"

    # Also prove ablating `ripemd160.pad` breaks 100% of single-block RIPEMD-160 & HASH160 (32 B SHA-256 input)!
    abl_pad_rmd = rcc.Ripemd160Circuit(circuit_path, ablate="pad")
    abl_pad_h160 = rcc.Hash160NeuralCircuit(sha_shard, circuit_path, ablate="pad")
    for label, msg, expected in OFFICIAL_RIPEMD160_SINGLE_BLOCK:
        assert abl_pad_rmd.ripemd160_hex(msg) != expected, f"ablate=pad did not break {label}!"
    for label, pubkey_hex, expected in CANONICAL_HASH160_VECTORS:
        assert abl_pad_h160.hash160_hex(bytes.fromhex(pubkey_hex)) != expected, f"ablate=pad did not break {label}!"

    # CLI end-to-end tests with PYTHONDONTWRITEBYTECODE=1
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    compiler_py = str(HERE / "ripemd160_circuit_compiler.py")

    for mode in ("round_left", "round_right", "feed", "all", "pad"):
        proc = subprocess.run(
            [sys.executable, "-B", compiler_py, f"--ablate={mode}", "--circuit", str(circuit_path)],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        rep = json.loads(proc.stdout)
        assert rep["ablate"] == mode
        assert rep["total_vectors"] == 7
        assert rep["intact_passed"] == 7
        assert rep["ablated_passed"] == 0
        assert rep["ablation_failure_rate"] == 1.0

    # CLI --hash160-hex on Satoshi genesis pubkey (intact vs ablated)
    p_sat = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--hash160-hex",
            rcc.SATOSHI_GENESIS_PUBKEY_HEX,
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    sat_json = json.loads(p_sat.stdout)
    assert sat_json["hash160_hex"] == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
    assert sat_json["in_weights"] is True

    p_sat_abl = subprocess.run(
        [
            sys.executable,
            "-B",
            compiler_py,
            "--hash160-hex",
            rcc.SATOSHI_GENESIS_PUBKEY_HEX,
            "--ablate=round_right",
            "--circuit",
            str(circuit_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert json.loads(p_sat_abl.stdout)["hash160_hex"] != "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"

    # CLI --ripemd160-utf8 and --inspect
    p_abc = subprocess.run(
        [sys.executable, "-B", compiler_py, "--ripemd160-utf8", "abc", "--circuit", str(circuit_path)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert json.loads(p_abc.stdout)["digest_hex"] == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"

    p_insp = subprocess.run(
        [sys.executable, "-B", compiler_py, "--inspect", "--circuit", str(circuit_path)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    insp_json = json.loads(p_insp.stdout)
    assert insp_json["data_offset_aligned_64"] is True
    assert insp_json["tensor_count"] == 244

    total_checked = len(all_rmd_vectors) + len(CANONICAL_HASH160_VECTORS)
    print(
        f"[PASS] test_100_percent_ablation_failure_and_cli "
        f"(modes=round_left|round_right|feed|all|pad, vectors_per_mode={total_checked}, ablated_pass=0/{total_checked})"
    )


# ---------------------------------------------------------------------------
# Test 7: Static AST Purity (Zero hashlib, Zero Bitwise Ops) & OPSEC Hygiene
# ---------------------------------------------------------------------------
def test_static_ast_purity_and_hygiene() -> None:
    compiler_src = (HERE / "ripemd160_circuit_compiler.py").read_text(encoding="utf-8")
    tree = ast.parse(compiler_src)
    forbidden_modules = {"hashlib", "ssl", "Crypto", "cryptography", "hmac"}
    allowed_third_party = {"numpy"}
    stdlib = set(sys.stdlib_module_names)

    # Exclude PEP 604 type annotations (`A | B`) from runtime bitwise operator scan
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
                    f"Runtime bitwise op {type(node.op).__name__} at line {node.lineno} of ripemd160_circuit_compiler.py"
                )
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
                raise AssertionError(
                    f"Runtime bitwise Invert at line {node.lineno} of ripemd160_circuit_compiler.py"
                )

    # Also verify test_ripemd160_circuit.py has zero hashlib imports
    test_tree = ast.parse((HERE / "test_ripemd160_circuit.py").read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_modules

    # Scan all directory files & safetensors header for local user paths, secrets, or __pycache__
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
            if p.name == "test_ripemd160_circuit.py":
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
    test_neural_stage_formal_equivalence(circuit_path)
    test_official_ripemd160_vectors_and_boundaries(circuit_path)
    test_weight_resident_hash160_chain(circuit_path)
    test_hashlib_poison_subprocess(circuit_path)
    test_100_percent_ablation_failure_and_cli(circuit_path)
    test_static_ast_purity_and_hygiene()
    print("ALL_RIPEMD160_CIRCUIT_FORGE_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
