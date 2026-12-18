#!/usr/bin/env python3
"""Full portable qualification, round-trip & ablation suite for `model-qwencoin-circuits.safetensors`.

Zero hardcoded local paths — embeds all 28 canonical NIST + boundary SHA-256 vectors (0..120 B)
directly and optionally accepts `--vectors <path>` for external conformance JSON files.

Verifies:
  1. Safetensors structural integrity (72 `qwork.v1.*` I16 + 164 `sha256.*` F32/I32 +
     0 or 16 `qwencoin.aichat_fyi.*` U64/I32/U8 tensors, contiguous offsets, 64-byte alignment
     of all 72 QWork matrices, 8-byte alignment of all U64/I64 tensors, 4-byte alignment of F32/I32).
  2. Exact lossless byte-for-byte round-trip reconstruction of `qwork.bin` ->
     SHA-256 `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`.
  3. Zero `hashlib` imports/calls inside `qwencoin_ergo_runtime.py` (AST audit).
  4. SHA-256 weight circuit: 100% bit-exact vs stdlib oracle on all 28 embedded NIST/boundary
     vectors (0..120 B) + 25 fresh deterministic random messages + 121-byte rejection +
     4/4 stage ablations (`pad`, `schedule`, `round`, `feed`) breaking digests.
  5. QWork/1 weight circuit: 100% bit-exact vs canonical Qwencoin genesis + receipt vectors
     `a1b2c3d4` and `deadbeef` + `qwork` ablation proving the 72 INT16 matrices compute PoW.
  6. Baked `aichat.fyi` weight tables (when present): 16 canonical tensors, 145 atomic actions
     (111 read-only + 34 write), genesis hash cross-check vs weight-resident SHA-256d(GENESIS_HDR80),
     consensus params, and weight-resident Bech32/Bech32m verification + tamper rejection.
  7. Ergo native `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool-call execution path.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import random
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from qwencoin_ergo_runtime import ErgoQwencoinWeights, SafetensorsReader  # noqa: E402
except ImportError:
    try:
        from .runtime import ErgoQwencoinWeights, SafetensorsReader  # noqa: E402
    except ImportError:
        from runtime import ErgoQwencoinWeights, SafetensorsReader  # noqa: E402

EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_GENESIS_HASH_DISPLAY = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"

# All 28 canonical conformance vectors (<= 120 bytes) embedded verbatim for 100% offline portability.
EMBEDDED_SHA256_VECTORS: list[tuple[str, str, str]] = [
    ("empty", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("abc", "616263", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("ascending-55", bytes(range(55)).hex(), "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"),
    ("ascending-56", bytes(range(56)).hex(), "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"),
    ("ascending-63", bytes(range(63)).hex(), "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488"),
    ("ascending-64", bytes(range(64)).hex(), "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"),
    ("ascending-65", bytes(range(65)).hex(), "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781"),
    ("ascending-119", bytes(range(119)).hex(), "da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6"),
    ("ascending-120", bytes(range(120)).hex(), "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c"),
    ("fixed-seed-random-1", "7d", "d10b36aa74a59bcf4a88185837f658afaf3646eff2bb16c3928d0e9335e945d2"),
    ("fixed-seed-random-2", "4f6e", "130011756125313c72f2cab730db4347e2841526d236a89cb25f38789fa49229"),
    ("fixed-seed-random-21", "5d60ce0a75c56e3efd832c49aa518e52f0549a14d2", "ab6b10dd03faea3faacc20ab92293e54f543bc3b3bd867580a2fd8a6eb287e5a"),
    ("fixed-seed-random-54", "8b498e29b4450cf08977fe08beda67fdc437b59024c6cad706a7420230226c5e5dfff47248d7f37ac9f3e013298a4f41ae6786b8d639", "35f23078191de739e4f39c85d31f6b90a4528ccf3d9e62ecf1b267fc827b636a"),
    ("fixed-seed-random-55", "1de6eed391a96dbe0310580aedd92a46b21d00eaf037dff8c9353a673fd570da913188fbaab7526d0c9f7bba4b5cf97c05f3718dd6ed99", "eb8cb36d8f7bc25cdb2e72bf26dd8a639c0346a9da0c7ea9610d59499ce626c5"),
    ("fixed-seed-random-56", "ef768dcd009bb25f7afa7004cc05621b633b0247a3ae3a119f84b304f0ae1ddd2b1b4bf541428f0437ab49386c1923be3fa4f27031dd6357", "475b42f873ede353e3f38b9f5a7b39b5b98def5d8e98eed7014422f7276f43e0"),
    ("fixed-seed-random-57", "68b3b93b5f0e5c5c7e40306983b78cf189790d031b784d3ee059dbf793a353f508d5f4afe9c57742c1872929a4f1343d977a9299172620c6ee", "d9aa1b500f17844242988a0201c88fa4fd12bafb70099f67761a3142de2c8239"),
    ("fixed-seed-random-62", "253f2abfcf2bdd8b02a8cb793040813a0ca078814ef61af9a6a325d00beb20d28d2a548a004aeddc5109c8377f688fdd7691e5b7e17b391b19d0c8def7bb", "dfe578a86c2faf85a0de42b687b0ad4fd1e7f77feba2a04f7c2d9d59f2a047ff"),
    ("fixed-seed-random-63", "3acb2e3e57e507f9bc6a194d49751ebab477bb490b04ab772407b6ab53a79966daa4b7ad2e2a63bbf1f4cca4a058ea64a67f8ee3db0afa5b32656e6db1999c", "99b65825b5f27c53284bbfe327cc0b313e92269cef8e7ca870a00abae1e1d2de"),
    ("fixed-seed-random-64", "09386a69a226909d241609fbca8632d2f4df00c81a6fb8d54843276291d1c785e2e4a600aeb3a17ea96e4d53dbdfac7bcdf31fafbcc5ed9481a357750cca23a9", "e4380d68fce0d1db79d80d1b3c5a5fd049dc9adc924d30b8b9daa42c79e70052"),
    ("fixed-seed-random-65", "b2f521ec30bcd573f5d73d2480f51a3e5f96ea6109b4faf8a80f542d34d9956952b2aac37bc695e9947c78d6ca8738fcf632d4d8e8ccc109f01cf8854cc35607f8", "0e422ed14fc6a08e178cad1d479caf27c4877268be6b5b0a643d625040f61209"),
    ("fixed-seed-random-66", "9fca4218b8424a2d6a447ea4fa2387ba8957007156f329b9f70d6f6f3d0c488e961f4bbf627b5d46295c3b3a4ed36cedc3a014114709cd0e3e980b22dcee7549f8ef", "d71fdba69c5ebe7feaf2b58f717cea3ff4fe3b3f238ccdcd7c37491cc1b50742"),
    ("fixed-seed-random-95", "cbb1157b5d0289de5366954c129a077dff6b2f4ee31d46ef8633a3cbfd206e6ae42d4c69a2c6332cf882eb121ed50fb50d3ab77f3f6e8b0a5072d70faac9f5dca0ff8d348ceab512f45476f02c0e65ef8451f06b77eef4280ec05235542365", "78eb0e321f50c5f935adfea55952258064083d4f6b6dee4df0c44f4137b46ce7"),
    ("fixed-seed-random-119", "b9d343d73f84631f1e7bac3b82190e4562499a20676f83b2af0fa4fbda2eef779eb2cff36a42d0c421a496abc7b212d2eccf0e0ca183b4992f8d276c5a27f4848f84aa914810780db0c5ae77b3561b5201fd5159d75fb6ef139859b02cf5989785d19e36b68cda532d9e646f545a8c02fba800e7e2ee8f", "bc5ef2980975c14c602a9e8d784a198c715a685b0a8b45dd445bfc693ffb106c"),
    ("fixed-seed-random-120", "2eff2f5468f3adc2b23f0004bb4eee5f2bebaa5c62f9c11e16433bc1158f5ad838f339c1b84056a771ccd98465b6ec9cc633c1762ec548539f8b0ca88face72e4a9ca22f5729145a02b204fa354a50957219b6395f53bcb412298c1b571beb1ee587893c84d27555223e2f7a29e357ff26de97773de16343", "68c35863dbc0d5db1d030630de027b87c48f2030fdbb0e17681f43b9c624bd7a"),
    ("all-zero-64", "00" * 64, "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"),
    ("all-ff-64", "ff" * 64, "8667e718294e9e0df1d30600ba3eeb201f764aad2dad72748643e4a285e1d1f7"),
    ("zero-highbit-ff", "0080ff", "5240672d7b51756b829ad0ef8d9468b7a078afa2f410484fd3892dab47becb72"),
    ("nist-multiblock", "6162636462636465636465666465666765666768666768696768696a68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]

GENESIS_HDR80 = bytes([
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    168,128,224,112,190,31,67,161,171,219,0,54,219,41,228,197,141,227,232,100,
    108,151,137,10,184,130,25,156,249,155,220,35,96,73,245,106,255,255,0,32,6,0,0,0
])
V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
V3_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")

QWORK_EXPECTED = {
    "genesis": (GENESIS_HDR80, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"),
    "receipt_a1b2c3d4": (V2_HDR80, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"),
    "receipt_deadbeef": (V3_HDR80, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"),
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_runtime_no_hashlib(runtime_path: Path) -> None:
    """AST-verify that `qwencoin_ergo_runtime.py` never imports or calls `hashlib`."""
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=runtime_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "hashlib" and not alias.name.startswith("hashlib."), "hashlib import forbidden!"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "hashlib" and not (node.module or "").startswith("hashlib."), "hashlib import forbidden!"
        elif isinstance(node, ast.Name) and node.id == "hashlib":
            raise AssertionError("hashlib reference forbidden in qwencoin_ergo_runtime.py!")


def audit_safetensors_structure(shard: Path) -> dict[str, object]:
    """Verify exact tensor inventory, contiguous offsets, and natural hardware alignment."""
    reader = SafetensorsReader(shard)
    names = reader.tensor_names()
    sha_names = [n for n in names if n.startswith("sha256.")]
    qw_names = [n for n in names if n.startswith("qwork.v1.")]
    aichat_names = [n for n in names if n.startswith("qwencoin.aichat_fyi.")]
    assert len(sha_names) == 164, f"Expected 164 sha256.* tensors, got {len(sha_names)}"
    assert len(qw_names) == 72, f"Expected 72 qwork.v1.* tensors, got {len(qw_names)}"
    assert len(aichat_names) in (0, 16), f"Expected 0 or 16 qwencoin.aichat_fyi.* tensors, got {len(aichat_names)}"
    assert len(names) == 164 + 72 + len(aichat_names), f"Unexpected extra tensors: {len(names)}"
    assert reader.data_offset % 8 == 0, f"Safetensors data_offset {reader.data_offset} not 8-byte aligned"

    spans = sorted((reader.tensor_info(n)["data_offsets"][0], reader.tensor_info(n)["data_offsets"][1], n) for n in names)
    cursor = 0
    for start, end, name in spans:
        assert start == cursor, f"Gap or overlap at {name}: expected {cursor}, got {start}"
        cursor = end
    assert cursor == reader.data_bytes, f"Unconsumed trailing bytes: {reader.data_bytes - cursor}"

    aligned_64 = all((reader.data_offset + reader.tensor_info(n)["data_offsets"][0]) % 64 == 0 for n in qw_names)
    aligned_u64 = all(
        (reader.data_offset + reader.tensor_info(n)["data_offsets"][0]) % 8 == 0
        for n in names
        if reader.tensor_info(n)["dtype"] in ("U64", "I64")
    )
    aligned_32 = all(
        (reader.data_offset + reader.tensor_info(n)["data_offsets"][0]) % 4 == 0
        for n in names
        if reader.tensor_info(n)["dtype"] in ("F32", "I32")
    )
    assert aligned_64 and aligned_u64 and aligned_32, "Natural tensor alignment check failed!"
    assert reader.metadata.get("qwencoin.sha256_plan_sha256") == EXPECTED_PLAN_SHA256
    assert reader.metadata.get("qwencoin.qwork_bin_sha256") == EXPECTED_QWORK_SHA256
    return {
        "tensor_count": len(names),
        "sha256_tensor_count": len(sha_names),
        "qwork_tensor_count": len(qw_names),
        "aichat_fyi_tensor_count": len(aichat_names),
        "data_offset": reader.data_offset,
        "qwork_64b_aligned": aligned_64,
        "u64_8b_aligned": aligned_u64,
        "f32_i32_4b_aligned": aligned_32,
        "contiguous_verified": True,
    }


def verify_qwork_roundtrip(shard: Path) -> str:
    """Stream-reconstruct canonical qwork.bin from the shard and verify exact SHA-256."""
    reader = SafetensorsReader(shard)
    layers = int(reader.metadata["qwork.layers"])
    n_dim = int(reader.metadata["qwork.n"])
    m_dim = int(reader.metadata["qwork.m"])
    h = hashlib.sha256()
    h.update(struct.pack("<8s4I", b"QWRK1\x00\x00\x00", layers, n_dim, m_dim, 0))
    total_bytes = 24
    with shard.open("rb") as f:
        for layer in range(layers):
            for role in ("gate", "up", "down"):
                info = reader.tensor_info(f"qwork.v1.blk.{layer}.{role}.weight")
                assert info["dtype"] == "I16"
                start, end = info["data_offsets"]
                f.seek(reader.data_offset + start)
                chunk = f.read(end - start)
                assert len(chunk) == end - start
                h.update(chunk)
                total_bytes += len(chunk)
    assert total_bytes == 528_482_328, f"Unexpected reconstructed qwork.bin size: {total_bytes}"
    digest = h.hexdigest()
    assert digest == EXPECTED_QWORK_SHA256, f"qwork.bin round-trip SHA-256 mismatch: {digest} != {EXPECTED_QWORK_SHA256}"
    return digest


def _default_shard() -> Path:
    candidates = [
        HERE / "model-qwencoin-circuits.safetensors",
        HERE / "artifacts" / "model-qwencoin-circuits.safetensors",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard_pos", nargs="?", type=Path, help="Optional positional path to safetensors shard")
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--vectors", type=Path, default=None, help="Optional external SHA-256 vectors.json file")
    parser.add_argument("--random-count", type=int, default=25, help="Number of deterministic random SHA-256 inputs")
    parser.add_argument("--receipt", type=Path, default=None, help="Optional receipt JSON output path")
    args = parser.parse_args(argv)

    shard = args.shard or args.shard_pos or _default_shard()
    shard = shard.resolve(strict=True)
    shard_sha = sha256_file(shard)

    # 0. Structural, no-hashlib AST, and lossless qwork.bin round-trip checks
    audit_runtime_no_hashlib((HERE / "qwencoin_ergo_runtime.py" if (HERE / "qwencoin_ergo_runtime.py").is_file() else HERE / "runtime.py"))
    structure = audit_safetensors_structure(shard)
    rt_sha = verify_qwork_roundtrip(shard)
    print(
        f"STRUCT tensors={structure['tensor_count']} "
        f"(72 qwork + 164 sha256 + {structure['aichat_fyi_tensor_count']} aichat_fyi) "
        f"aligned=(64B:{structure['qwork_64b_aligned']},8B:{structure['u64_8b_aligned']},4B:{structure['f32_i32_4b_aligned']})",
        flush=True,
    )
    print(f"QWORK  roundtrip_qwork_bin     MATCH {rt_sha}", flush=True)

    # Load SHA-256 test vectors (embedded + optional --vectors + deterministic fresh randoms)
    fixed_inputs: list[bytes] = []
    seen_hex: set[str] = set()
    for _, in_hex, exp_hex in EMBEDDED_SHA256_VECTORS:
        raw = bytes.fromhex(in_hex)
        assert hashlib.sha256(raw).hexdigest() == exp_hex, f"Embedded oracle mismatch for {in_hex}"
        if in_hex not in seen_hex:
            fixed_inputs.append(raw)
            seen_hex.add(in_hex)

    if args.vectors is not None:
        ext_data = json.loads(args.vectors.read_text(encoding="utf-8"))
        for v in ext_data.get("vectors", []):
            if v["byte_length"] <= 120 and v["input_hex"] not in seen_hex:
                fixed_inputs.append(bytes.fromhex(v["input_hex"]))
                seen_hex.add(v["input_hex"])

    rng = random.Random(20261201)
    boundary_lens = [0, 1, 55, 56, 63, 64, 65, 119, 120]
    extra_count = max(0, args.random_count - len(boundary_lens))
    fresh_lens = (boundary_lens[: args.random_count]) + list(rng.choices(range(1, 121), k=extra_count))
    fresh = [rng.randbytes(n) for n in fresh_lens]
    all_inputs = fixed_inputs + fresh
    expected = [hashlib.sha256(x).hexdigest() for x in all_inputs]

    receipt: dict[str, object] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "shard": shard.name,
        "shard_bytes": shard.stat().st_size,
        "shard_sha256": shard_sha,
        "structure": structure,
        "runtime_zero_hashlib_verified": True,
        "qwork_roundtrip_sha256": rt_sha,
        "qwork_roundtrip_match": True,
        "sha256_cases": len(all_inputs),
        "sha256_embedded_cases": len(EMBEDDED_SHA256_VECTORS),
        "sha256_random_cases": len(fresh),
        "sha256_modes": {},
        "sha256_121_byte_rejected": False,
        "qwork_vectors": {},
        "qwork_ablation_broke_digest": False,
        "aichat_fyi_baked": {"present": False},
        "ergo_tool_bridge_ok": False,
        "verdict": "PENDING",
    }

    # 1. Intact + 4 stage ablations for SHA-256 weight circuit
    intact = ErgoQwencoinWeights(shard)
    for mode in ("intact", "pad", "schedule", "round", "feed"):
        eng = intact if mode == "intact" else ErgoQwencoinWeights(shard, ablate=mode)
        test_in = all_inputs if mode == "intact" else all_inputs[:6]
        test_exp = expected if mode == "intact" else expected[:6]
        mismatches = 0
        for x, exp in zip(test_in, test_exp):
            if eng.sha256_hex(x) != exp:
                mismatches += 1
        receipt["sha256_modes"][mode] = {"tested": len(test_in), "mismatches": mismatches}
        print(f"SHA256 mode={mode:8s} tested={len(test_in):2d} mismatches={mismatches}", flush=True)
        if mode == "intact":
            assert mismatches == 0, "Intact SHA-256 weight circuit had mismatches!"
        else:
            assert mismatches > 0, f"Ablation {mode} did not break digests!"

    # Verify 121-byte rejection
    rejected_121 = False
    try:
        intact.sha256_hex(b"a" * 121)
    except ValueError:
        rejected_121 = True
    assert rejected_121, "Failed to reject 121-byte input"
    receipt["sha256_121_byte_rejected"] = True
    print("SHA256 boundary=121_bytes      REJECTED", flush=True)

    # 2. QWork/1 weight circuit parity (3/3 golden vectors) + ablation
    for name, (hdr, want) in QWORK_EXPECTED.items():
        got = intact.qwork_eval_header80(hdr).hex()
        assert got == want, f"QWork {name} mismatch: {got} != {want}"
        receipt["qwork_vectors"][name] = {"digest": got, "display": bytes.fromhex(got)[::-1].hex(), "match": True}
        print(f"QWORK  vector={name:16s} MATCH {got}", flush=True)

    abl_qw = ErgoQwencoinWeights(shard, ablate="qwork")
    abl_dig = abl_qw.qwork_eval_header80(GENESIS_HDR80).hex()
    assert abl_dig != QWORK_EXPECTED["genesis"][1], "QWork ablation did not break digest!"
    receipt["qwork_ablation_broke_digest"] = True
    print(f"QWORK  ablation=qwork          BROKE_DIGEST {abl_dig}", flush=True)

    # 3. Baked aichat.fyi deterministic weight tables verification (when embedded in shard)
    if intact.has_aichat_fyi_tables():
        actions = intact.aichat_fyi_actions()
        summary = actions["summary"]
        assert summary["total_atomic_actions"] == len(actions["atomic_actions"]) == 145
        assert summary["read_only_actions"] == 111 and summary["write_actions"] == 34
        prompt_text = intact.aichat_fyi_mid_thought_prompt()
        assert len(prompt_text) > 100
        params = intact.aichat_fyi_chain_params()
        assert (
            params["qwork_layers"] == 24
            and params["qwork_n"] == 1024
            and params["qwork_m"] == 3584
            and params["qwork_scale"] == 4096
            and params["sha256_max_bytes"] == 120
        )
        # Cross-circuit proof: baked genesis_hash.u8 equals weight-resident SHA-256d(GENESIS_HDR80)[::-1]
        baked_genesis = intact.reader.read_raw("qwencoin.aichat_fyi.genesis_hash.u8").hex()
        computed_genesis = intact.double_sha256_bytes(GENESIS_HDR80)[::-1].hex()
        assert baked_genesis == computed_genesis == EXPECTED_GENESIS_HASH_DISPLAY
        # Weight-resident Bech32 (v0) & Bech32m (v1 Taproot) verification + tamper rejection
        b32_v0 = intact.verify_bech32_weights("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        b32_v1 = intact.verify_bech32_weights("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
        b32_bad = intact.verify_bech32_weights("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jjq")
        assert b32_v0["valid"] and b32_v0["spec"] == "bech32" and b32_v0["witness_version"] == 0
        assert b32_v1["valid"] and b32_v1["spec"] == "bech32m" and b32_v1["witness_version"] == 1
        assert not b32_bad["valid"]
        pow_check = intact.verify_pow_header80(GENESIS_HDR80)
        assert pow_check["valid"] and pow_check["powhash"] == QWORK_EXPECTED["genesis"][1]
        receipt["aichat_fyi_baked"] = {
            "present": True,
            "tensor_count": structure["aichat_fyi_tensor_count"],
            "total_actions": summary["total_atomic_actions"],
            "read_only_actions": summary["read_only_actions"],
            "write_actions": summary["write_actions"],
            "genesis_cross_circuit_match": True,
            "bech32_and_bech32m_weights_verified": True,
            "pow_target_verified": True,
        }
        print(
            f"AICHAT baked_tables=16 actions={summary['total_atomic_actions']} "
            f"(ro={summary['read_only_actions']},w={summary['write_actions']}) "
            f"genesis_xcheck=MATCH bech32m=PASS",
            flush=True,
        )

    # 4. Ergo native <ctrl3>...<ctrl4> tool call execution check
    sample_reply = (
        '<ctrl1>Checking SHA-256 and QWork in my own weights.<ctrl2>'
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
        f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>'
    )
    tool_res = intact.handle_ergo_tool_calls(sample_reply)
    assert len(tool_res) == 2
    assert tool_res[0]["digest"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert tool_res[1]["powhash"] == QWORK_EXPECTED["genesis"][1]
    assert tool_res[1]["powhash_display"] == "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"
    formatted = intact.format_ergo_tool_response(tool_res[0])
    assert formatted.startswith("CodeExecutor<ctrl0>") and formatted.endswith("<ctrl100>")
    receipt["ergo_tool_bridge_ok"] = True
    receipt["verdict"] = "PASS"

    out_rec = args.receipt if args.receipt is not None else (shard.parent / "ERGO-QWENCOIN-QUALIFICATION-RECEIPT.json")
    out_rec.parent.mkdir(parents=True, exist_ok=True)
    out_rec.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"ERGO_QWENCOIN_QUALIFICATION_PASS -> {out_rec.name}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
