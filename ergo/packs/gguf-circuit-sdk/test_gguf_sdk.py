#!/usr/bin/env python3
"""End-to-end verification suite for the Qwencoin GGUF Circuit SDK.

Zero hardcoded local paths — locates `model-qwencoin-circuits.safetensors` via
`--circuits` / `QWENCOIN_CIRCUITS_SAFETENSORS` or relative repository layout, and
optionally cross-checks against upstream `sha256-plan.gguf` (`--plan-gguf` /
`QWENCOIN_PLAN_GGUF`) and `qwork.bin` (`--qwork-bin` / `QWENCOIN_QWORK_BIN`).

Verifies:
  (a) Byte-exact `qwork.bin` extraction (`8f53884f...2c03`)
  (b) Full 164-tensor & metadata parity + byte-exact SHA-256 (`0770b859...c86`)
      on exported `sha256-plan.gguf`
  (c) Universal GGUF v3 injection into synthetic multi-quant models (32B & 64B
      alignment, unpadded base EOF, large tokenizer arrays, SHA-256-only and
      SHA-256 + QWork/1 modes) reading EVERY original & injected tensor back
  (d) Bidirectional round-trip (`gguf-to-safetensors`) recovering canonical
      `model-qwencoin-circuits.safetensors` (`8d6cf33f...5ca4`) byte-for-byte
  (e) CLI subprocess flows & negative safety guards
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import qwencoin_gguf_circuits as sdk  # noqa: E402


def _write_synthetic_gguf(
    out_path: Path,
    *,
    architecture: str = "qwen3",
    model_name: str = "Synthetic-GGUF-v3-Test",
    alignment: int = 32,
    pad_final_tensor: bool = True,
    include_split_key: bool = False,
) -> tuple[dict[str, tuple[int, tuple[int, ...], bytes]], dict[str, Any]]:
    """Create a valid minimal GGUF v3 model exercising diverse metadata & GGML tensor types."""
    rng = np.random.default_rng(20261201)

    kv_raw: list[bytes] = [
        sdk.encode_gguf_kv("general.architecture", sdk.GGUF_TYPE_STRING, architecture),
        sdk.encode_gguf_kv("general.name", sdk.GGUF_TYPE_STRING, model_name),
        sdk.encode_gguf_kv("general.file_type", sdk.GGUF_TYPE_UINT32, 2),
        sdk.encode_gguf_kv(f"{architecture}.block_count", sdk.GGUF_TYPE_UINT32, 2),
        sdk.encode_gguf_kv(f"{architecture}.attention.layer_norm_rms_epsilon", sdk.GGUF_TYPE_FLOAT32, 1e-6),
        sdk.encode_gguf_kv(f"{architecture}.rope.freq_base", sdk.GGUF_TYPE_FLOAT64, 1_000_000.0),
        sdk.encode_gguf_kv("custom.signed_flag", sdk.GGUF_TYPE_INT32, -42),
        sdk.encode_gguf_kv("custom.enabled", sdk.GGUF_TYPE_BOOL, True),
        sdk.encode_gguf_kv("custom.u64_id", sdk.GGUF_TYPE_UINT64, 0x0123456789ABCDEF),
        # >256-entry string array exercises GGUFArraySummary + lossless raw byte preservation.
        sdk.encode_gguf_kv(
            "tokenizer.ggml.tokens",
            sdk.GGUF_TYPE_ARRAY,
            (sdk.GGUF_TYPE_STRING, [f"<tok_{i:04d}>" for i in range(320)]),
        ),
        sdk.encode_gguf_kv(
            "tokenizer.ggml.scores",
            sdk.GGUF_TYPE_ARRAY,
            (sdk.GGUF_TYPE_FLOAT32, [float(i) * 0.25 for i in range(16)]),
        ),
        sdk.encode_gguf_kv(
            "custom.nested_i32",
            sdk.GGUF_TYPE_ARRAY,
            (sdk.GGUF_TYPE_ARRAY, [(sdk.GGUF_TYPE_INT32, [1, 2]), (sdk.GGUF_TYPE_INT32, [3, 4, 5])]),
        ),
    ]
    if alignment != 32:
        kv_raw.append(sdk.encode_gguf_kv("general.alignment", sdk.GGUF_TYPE_UINT32, alignment))
    if include_split_key:
        kv_raw.append(sdk.encode_gguf_kv("split.count", sdk.GGUF_TYPE_UINT16, 2))

    # Build diverse base tensors covering uncompressed + quantized GGML types.
    # Dims in GGML are inner-first (ne0, ne1); numpy arrays use row-major (ne1, ne0).
    f32_norm = rng.standard_normal(17).astype("<f4")
    f16_attn = rng.standard_normal((8, 16)).astype("<f2")
    i16_proj = rng.integers(-2000, 2000, size=(6, 12), dtype="<i2")
    i32_ids = np.arange(11, dtype="<i4") * 7 - 5
    bf16_raw = rng.integers(0, 256, size=(4 * 16 * 2,), dtype=np.uint8).tobytes()
    q4_0_raw = rng.integers(0, 256, size=((64 // 32) * 4 * 18,), dtype=np.uint8).tobytes()
    q8_0_raw = rng.integers(0, 256, size=((32 // 32) * 3 * 34,), dtype=np.uint8).tobytes()
    iq4_nl_raw = rng.integers(0, 256, size=((32 // 32) * 2 * 18,), dtype=np.uint8).tobytes()
    q4_k_raw = rng.integers(0, 256, size=((256 // 256) * 2 * 144,), dtype=np.uint8).tobytes()
    mxfp4_raw = rng.integers(0, 256, size=((32 // 32) * 2 * 17,), dtype=np.uint8).tobytes()
    # Final tensor intentionally has a non-32-byte-multiple size (3 * 4 = 12 bytes) to test unpadded tail handling!
    f32_tail = np.array([1.25, -2.5, 3.75], dtype="<f4")

    tensor_defs: list[tuple[str, int, tuple[int, ...], bytes]] = [
        ("blk.0.attn_norm.weight", 0, (17,), f32_norm.tobytes()),
        ("blk.0.attn_q.weight", 1, (16, 8), f16_attn.tobytes()),
        ("blk.0.ffn_gate.i16", 25, (12, 6), i16_proj.tobytes()),
        ("blk.0.router.ids", 26, (11,), i32_ids.tobytes()),
        ("blk.0.attn_k.bf16", 30, (16, 4), bf16_raw),
        ("blk.0.ffn_up.q4_0", 2, (64, 4), q4_0_raw),
        ("blk.0.ffn_down.q8_0", 8, (32, 3), q8_0_raw),
        ("blk.0.attn_v.iq4_nl", 20, (32, 2), iq4_nl_raw),
        ("blk.0.mlp.q4_k", 12, (256, 2), q4_k_raw),
        ("blk.0.mlp.mxfp4", 39, (32, 2), mxfp4_raw),
        ("output_norm.weight", 0, (3,), f32_tail.tobytes()),
    ]

    dir_raw: list[bytes] = []
    payloads: list[bytes] = []
    rel_off = 0
    expected_tensors: dict[str, tuple[int, tuple[int, ...], bytes]] = {}
    for idx, (tname, tkind, tdims, traw) in enumerate(tensor_defs):
        dir_raw.append(sdk.encode_gguf_tensor_info_prefix(tname, tdims, tkind) + struct.pack("<Q", rel_off))
        expected_tensors[tname] = (tkind, tdims, traw)
        is_last = idx == len(tensor_defs) - 1
        if is_last and not pad_final_tensor:
            payloads.append(traw)
            rel_off += len(traw)
        else:
            padded = sdk.align_up(len(traw), alignment)
            payloads.append(traw + b"\x00" * (padded - len(traw)))
            rel_off += padded

    header = (
        sdk.GGUF_MAGIC
        + struct.pack("<IQQ", sdk.GGUF_VERSION, len(tensor_defs), len(kv_raw))
        + b"".join(kv_raw)
        + b"".join(dir_raw)
    )
    header_padded = header.ljust(sdk.align_up(len(header), alignment), b"\x00")
    out_path.write_bytes(header_padded + b"".join(payloads))

    expected_arrays = {
        "blk.0.attn_norm.weight": f32_norm,
        "blk.0.attn_q.weight": f16_attn,
        "blk.0.ffn_gate.i16": i16_proj,
        "blk.0.router.ids": i32_ids,
        "output_norm.weight": f32_tail,
    }
    return expected_tensors, expected_arrays


def _discover_default_circuits() -> Path:
    env = os.environ.get("QWENCOIN_CIRCUITS_SAFETENSORS")
    if env:
        return Path(env)
    candidates = [
        HERE.parents[1] / "artifacts" / "model-qwencoin-circuits.safetensors",
        HERE.parents[2] / "artifacts" / "model-qwencoin-circuits.safetensors",
        HERE / "model-qwencoin-circuits.safetensors",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[0]


def _assert_files_byte_equal(a: Path, b: Path, label: str) -> None:
    sa, sb = a.stat().st_size, b.stat().st_size
    assert sa == sb, f"{label}: size mismatch {sa} != {sb}"
    with a.open("rb") as fa, b.open("rb") as fb:
        offset = 0
        while True:
            ca = fa.read(1 << 20)
            cb = fb.read(1 << 20)
            assert ca == cb, f"{label}: byte mismatch around offset {offset}"
            if not ca:
                break
            offset += len(ca)


def run_suite(
    circuits_path: Path,
    canonical_plan_gguf: Path | None = None,
    canonical_qwork_bin: Path | None = None,
) -> dict[str, Any]:
    circuits_path = circuits_path.resolve(strict=True)
    circuits_sha = sdk.sha256_file(circuits_path)
    assert circuits_sha in sdk.KNOWN_CANONICAL_SAFETENSORS_SHA256, (
        f"Input safetensors SHA mismatch: {circuits_sha} not in {sdk.KNOWN_CANONICAL_SAFETENSORS_SHA256}"
    )
    st = sdk.SafetensorsFile(circuits_path)
    receipts: dict[str, Any] = {
        "input_safetensors_sha256": circuits_sha,
        "input_safetensors_tensors": len(st.tensors),
    }

    with tempfile.TemporaryDirectory(prefix="qwencoin-gguf-sdk-test-") as tmp:
        td = Path(tmp)

        # ------------------------------------------------------------------
        # (a) Byte-exact qwork.bin extraction
        # ------------------------------------------------------------------
        out_qwork = td / "qwork.bin"
        qw_res = sdk.safetensors_to_qwork_bin(circuits_path, out_qwork)
        assert qw_res["bytes"] == 528_482_328, f"Unexpected qwork.bin size: {qw_res['bytes']}"
        assert qw_res["sha256"] == sdk.EXPECTED_QWORK_BIN_SHA256, (
            f"qwork.bin SHA mismatch: {qw_res['sha256']} != {sdk.EXPECTED_QWORK_BIN_SHA256}"
        )
        assert qw_res["matches_canonical_qwork_sha256"] is True
        assert qw_res["verified_against_metadata"] is True
        if canonical_qwork_bin is not None:
            _assert_files_byte_equal(out_qwork, canonical_qwork_bin, "qwork.bin vs canonical")
        receipts["qwork_bin_sha256"] = qw_res["sha256"]
        receipts["qwork_bin_bytes"] = qw_res["bytes"]
        print(f"[PASS] (a) safetensors-to-qwork-bin   bytes={qw_res['bytes']:,} sha256={qw_res['sha256']}")

        # ------------------------------------------------------------------
        # (b) Full sha256.* tensor & metadata parity + byte-exact plan GGUF
        # ------------------------------------------------------------------
        out_plan = td / "sha256-plan.gguf"
        plan_res = sdk.safetensors_to_sha256_gguf(circuits_path, out_plan)
        assert plan_res["bytes"] == 999_360, f"Unexpected sha256-plan.gguf size: {plan_res['bytes']}"
        assert plan_res["sha256"] == sdk.EXPECTED_PLAN_GGUF_SHA256, (
            f"sha256-plan.gguf SHA mismatch: {plan_res['sha256']} != {sdk.EXPECTED_PLAN_GGUF_SHA256}"
        )
        assert plan_res["tensor_count"] == 164
        assert plan_res["metadata_count"] == 13
        assert plan_res["matches_canonical_plan_sha256"] is True

        g_out_plan = sdk.parse_gguf(out_plan)
        assert len(g_out_plan.tensors) == 164
        with out_plan.open("rb") as pf:
            for tname, expected_kind in sdk.canonical_sha256_tensor_specs():
                gt = g_out_plan.tensors[tname]
                assert gt.kind == expected_kind
                assert gt.offset % 32 == 0
                arr_gguf = g_out_plan.read_tensor_numpy(pf, tname)
                arr_st = st.read_numpy(tname)
                assert arr_gguf.dtype == arr_st.dtype and arr_gguf.shape == arr_st.shape
                assert np.array_equal(arr_gguf, arr_st), f"Tensor parity failure for {tname}"

        if canonical_plan_gguf is not None:
            g_canon = sdk.parse_gguf(canonical_plan_gguf)
            assert list(g_out_plan.meta.keys()) == list(g_canon.meta.keys()), "Metadata key order differs"
            for mk in g_canon.meta:
                assert g_out_plan.meta[mk].raw_entry == g_canon.meta[mk].raw_entry, f"Metadata mismatch: {mk}"
            assert list(g_out_plan.tensors.keys()) == list(g_canon.tensors.keys()), "Tensor order differs"
            with out_plan.open("rb") as fa, canonical_plan_gguf.open("rb") as fb:
                for tname in g_canon.tensors:
                    assert g_out_plan.tensors[tname].dims == g_canon.tensors[tname].dims
                    assert g_out_plan.tensors[tname].kind == g_canon.tensors[tname].kind
                    assert g_out_plan.tensors[tname].offset == g_canon.tensors[tname].offset
                    assert np.array_equal(
                        g_out_plan.read_tensor_numpy(fa, tname),
                        g_canon.read_tensor_numpy(fb, tname),
                    ), f"Canonical tensor mismatch: {tname}"
            _assert_files_byte_equal(out_plan, canonical_plan_gguf, "sha256-plan.gguf vs canonical")

        # Verify inspect-gguf on exported sha256-plan.gguf + custom 64-byte alignment export.
        insp_plan = sdk.inspect_gguf(out_plan, include_tensor_digests=True)
        assert insp_plan["sha256_circuit"]["complete"] is True
        assert insp_plan["sha256_circuit"]["matches_canonical_plan_sha256"] is True
        assert insp_plan["qwork_circuit"]["present_tensors"] == 0
        assert len(insp_plan["circuit_tensor_digests"]) == 164

        out_plan_64 = td / "sha256-plan-a64.gguf"
        plan64_res = sdk.safetensors_to_sha256_gguf(circuits_path, out_plan_64, alignment=64)
        assert plan64_res["alignment"] == 64
        insp_plan_64 = sdk.inspect_gguf(out_plan_64)
        assert insp_plan_64["alignment"] == 64
        assert insp_plan_64["sha256_circuit"]["matches_canonical_plan_sha256"] is True
        receipts["sha256_plan_gguf_sha256"] = plan_res["sha256"]
        receipts["sha256_plan_gguf_bytes"] = plan_res["bytes"]
        print(f"[PASS] (b) safetensors-to-sha256-gguf bytes={plan_res['bytes']:,} sha256={plan_res['sha256']}")

        # ------------------------------------------------------------------
        # (c1) Universal GGUF v3 injection (SHA-256 only, unpadded base EOF, 32B align)
        # ------------------------------------------------------------------
        base_qwen = td / "synthetic-qwen3-unpadded.gguf"
        base_tensors, base_arrays = _write_synthetic_gguf(
            base_qwen,
            architecture="qwen3",
            model_name="Synthetic-Qwen3-MultiQuant",
            alignment=32,
            pad_final_tensor=False,
        )
        g_base_qwen = sdk.parse_gguf(base_qwen)
        assert g_base_qwen.data_size % 32 != 0, "Expected unpadded base tail to test padding logic"

        inj_sha_path = td / "synthetic-qwen3-sha256.gguf"
        inj_sha_res = sdk.inject_gguf(base_qwen, inj_sha_path, circuits_safetensors=circuits_path, include_qwork=False)
        assert inj_sha_res["base_architecture"] == "qwen3"
        assert inj_sha_res["alignment"] == 32
        assert inj_sha_res["base_tail_pad_bytes"] > 0
        assert inj_sha_res["base_tensor_count"] == len(base_tensors)
        assert inj_sha_res["injected_sha256_tensors"] == 164
        assert inj_sha_res["injected_qwork_tensors"] == 0
        assert inj_sha_res["total_tensor_count"] == len(base_tensors) + 164

        g_inj_sha = sdk.parse_gguf(inj_sha_path)
        assert g_inj_sha.meta_str("general.architecture") == "qwen3"
        assert g_inj_sha.meta_str("general.name") == "Synthetic-Qwen3-MultiQuant"
        for k, entry in g_base_qwen.meta.items():
            assert g_inj_sha.meta[k].raw_entry == entry.raw_entry, f"Base metadata altered: {k}"

        with inj_sha_path.open("rb") as f_inj:
            for tname, (tkind, tdims, traw) in base_tensors.items():
                gt = g_inj_sha.tensors[tname]
                assert gt.kind == tkind and gt.dims == tdims and gt.offset % 32 == 0
                assert g_inj_sha.read_tensor_raw(f_inj, tname) == traw, f"Base tensor corrupted: {tname}"
            for tname, exp_arr in base_arrays.items():
                got_arr = g_inj_sha.read_tensor_numpy(f_inj, tname)
                assert np.array_equal(got_arr, exp_arr), f"Base NumPy tensor mismatch: {tname}"
            for tname, expected_kind in sdk.canonical_sha256_tensor_specs():
                gt = g_inj_sha.tensors[tname]
                assert gt.kind == expected_kind and gt.offset % 32 == 0
                got_arr = g_inj_sha.read_tensor_numpy(f_inj, tname)
                assert np.array_equal(got_arr, st.read_numpy(tname)), f"Injected SHA tensor mismatch: {tname}"

        insp_inj_sha = sdk.inspect_gguf(inj_sha_path)
        assert insp_inj_sha["general_architecture"] == "qwen3"
        assert insp_inj_sha["sha256_circuit"]["complete"] is True
        assert insp_inj_sha["sha256_circuit"]["matches_canonical_plan_sha256"] is True
        assert insp_inj_sha["qwork_circuit"]["present_tensors"] == 0
        print(
            f"[PASS] (c1) inject-gguf (SHA-256)     tensors={inj_sha_res['base_tensor_count']}+164 "
            f"base_tail_pad={inj_sha_res['base_tail_pad_bytes']}B align=32"
        )

        # ------------------------------------------------------------------
        # (c2) Universal GGUF v3 injection (SHA-256 + QWork/1, custom 64B alignment)
        # ------------------------------------------------------------------
        base_ergo = td / "synthetic-ergo-dspark-a64.gguf"
        base_ergo_tensors, base_ergo_arrays = _write_synthetic_gguf(
            base_ergo,
            architecture="ergo_dspark",
            model_name="Synthetic-Ergo-dspark-A64",
            alignment=64,
            pad_final_tensor=True,
        )
        inj_full_path = td / "synthetic-ergo-dspark-full-circuits.gguf"
        inj_full_res = sdk.inject_gguf(
            base_ergo,
            inj_full_path,
            circuits_safetensors=circuits_path,
            include_qwork=True,
        )
        assert inj_full_res["alignment"] == 64
        assert inj_full_res["injected_sha256_tensors"] == 164
        assert inj_full_res["injected_qwork_tensors"] == 72
        assert inj_full_res["total_tensor_count"] == len(base_ergo_tensors) + 236

        g_inj_full = sdk.parse_gguf(inj_full_path)
        assert g_inj_full.alignment == 64
        assert all(t.offset % 64 == 0 for t in g_inj_full.tensors.values()), "Unaligned tensor in 64B GGUF!"

        with inj_full_path.open("rb") as f_full:
            for tname, (_, _, traw) in base_ergo_tensors.items():
                assert g_inj_full.read_tensor_raw(f_full, tname) == traw
            for tname, exp_arr in base_ergo_arrays.items():
                assert np.array_equal(g_inj_full.read_tensor_numpy(f_full, tname), exp_arr)
            # Spot-check all 164 SHA-256 tensors and all 72 QWork INT16 matrices!
            for tname, _ in sdk.canonical_sha256_tensor_specs():
                assert np.array_equal(g_inj_full.read_tensor_numpy(f_full, tname), st.read_numpy(tname))
            for tname, exp_shape in sdk.canonical_qwork_tensor_specs():
                gt = g_inj_full.tensors[tname]
                assert gt.kind == sdk.GGML_TYPE_I16 and gt.shape_row_major == exp_shape
                arr_g = g_inj_full.read_tensor_numpy(f_full, tname)
                arr_s = st.read_numpy(tname)
                assert arr_g.shape == exp_shape and arr_g.dtype == np.dtype("<i2")
                assert np.array_equal(arr_g, arr_s), f"Injected QWork tensor mismatch: {tname}"

        insp_full = sdk.inspect_gguf(inj_full_path, compute_file_sha256=False)
        assert insp_full["sha256_circuit"]["complete"] is True
        assert insp_full["sha256_circuit"]["matches_canonical_plan_sha256"] is True
        assert insp_full["qwork_circuit"]["complete"] is True
        assert insp_full["qwork_circuit"]["matches_canonical_qwork_sha256"] is True
        print(
            f"[PASS] (c2) inject-gguf (SHA+QWork)   tensors={inj_full_res['base_tensor_count']}+164+72 "
            f"align=64 bytes={inj_full_res['bytes']:,}"
        )

        # ------------------------------------------------------------------
        # (c3) Inject from standalone plan GGUF + qwork.bin alternative path
        # ------------------------------------------------------------------
        inj_alt_path = td / "synthetic-from-plan-and-bin.gguf"
        inj_alt_res = sdk.inject_gguf(
            base_qwen,
            inj_alt_path,
            plan_gguf=out_plan,
            qwork_bin=out_qwork,
            include_qwork=True,
        )
        assert inj_alt_res["injected_sha256_tensors"] == 164
        assert inj_alt_res["injected_qwork_tensors"] == 72
        insp_alt = sdk.inspect_gguf(inj_alt_path, compute_file_sha256=False)
        assert insp_alt["sha256_circuit"]["matches_canonical_plan_sha256"] is True
        assert insp_alt["qwork_circuit"]["matches_canonical_qwork_sha256"] is True
        print(f"[PASS] (c3) inject-gguf (plan+qwork)  verified canonical SHA-256 & QWork digests")

        # ------------------------------------------------------------------
        # (d) Bidirectional closed-loop round-trip: injected LLM GGUF -> exact .safetensors
        # ------------------------------------------------------------------
        rt_safetensors = td / "roundtrip-model-qwencoin-circuits.safetensors"
        rt_res = sdk.gguf_to_safetensors(inj_full_path, rt_safetensors)
        assert rt_res["sha256"] == sdk.EXPECTED_SAFETENSORS_SHA256, (
            f"Round-trip safetensors SHA mismatch: {rt_res['sha256']} != {sdk.EXPECTED_SAFETENSORS_SHA256}"
        )
        assert rt_res["matches_canonical_safetensors_sha256"] is True
        assert rt_res["tensor_count"] == 236
        assert rt_res["data_offset"] % 64 == 0
        receipts["roundtrip_safetensors_sha256"] = rt_res["sha256"]

        # Also test gguf-to-safetensors from standalone sha256-plan.gguf + qwork.bin.
        rt_from_pair = td / "roundtrip-from-pair.safetensors"
        rt_pair_res = sdk.gguf_to_safetensors(out_plan, rt_from_pair, qwork_bin_path=out_qwork)
        assert rt_pair_res["sha256"] == sdk.EXPECTED_SAFETENSORS_SHA256

        # Also test --sha256-only reverse compilation.
        rt_sha_only = td / "sha256-only.safetensors"
        rt_sha_res = sdk.gguf_to_safetensors(out_plan, rt_sha_only, include_qwork=False)
        assert rt_sha_res["tensor_count"] == 164 and rt_sha_res["qwork_tensor_count"] == 0
        print(f"[PASS] (d) gguf-to-safetensors        round-trip EXACT sha256={rt_res['sha256']}")

        # ------------------------------------------------------------------
        # (e) CLI subprocess tests + negative safety guards
        # ------------------------------------------------------------------
        cli_script = str(HERE / "qwencoin_gguf_circuits.py")
        cli_insp = subprocess.run(
            [sys.executable, cli_script, "inspect-gguf", str(inj_sha_path), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        cli_insp_data = json.loads(cli_insp.stdout)
        assert cli_insp_data["sha256_circuit"]["matches_canonical_plan_sha256"] is True

        cli_plan = td / "cli-sha256-plan.gguf"
        cli_run = subprocess.run(
            [sys.executable, cli_script, "safetensors-to-sha256-gguf", str(circuits_path), "-o", str(cli_plan), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        cli_plan_data = json.loads(cli_run.stdout)
        assert cli_plan_data["sha256"] == sdk.EXPECTED_PLAN_GGUF_SHA256

        # Negative guard 1: refuse double injection.
        try:
            sdk.inject_gguf(inj_sha_path, td / "double.gguf", circuits_safetensors=circuits_path)
            raise AssertionError("Expected ValueError on double injection")
        except ValueError as exc:
            assert "already contains sha256." in str(exc)

        # Negative guard 2: refuse split GGUF shard.
        split_gguf = td / "split.gguf"
        _write_synthetic_gguf(split_gguf, include_split_key=True)
        try:
            sdk.inject_gguf(split_gguf, td / "split-out.gguf", circuits_safetensors=circuits_path)
            raise AssertionError("Expected ValueError on split GGUF")
        except ValueError as exc:
            assert "Split GGUF" in str(exc)

        # Negative guard 3: refuse GGUF v2 and non-zero header padding.
        bad_ver = td / "bad-v2.gguf"
        bad_ver.write_bytes(b"GGUF" + struct.pack("<IQQ", 2, 0, 0))
        try:
            sdk.parse_gguf(bad_ver)
            raise AssertionError("Expected ValueError on GGUF v2")
        except ValueError as exc:
            assert "v3" in str(exc)

        bad_pad = td / "bad-pad.gguf"
        bad_pad.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + b"\x01" + b"\x00" * 7)
        try:
            sdk.parse_gguf(bad_pad)
            raise AssertionError("Expected ValueError on non-zero header padding")
        except ValueError as exc:
            assert "padding" in str(exc)

        print("[PASS] (e) CLI subprocess + 4 negative safety guards verified")

    return receipts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--circuits",
        type=Path,
        default=_discover_default_circuits(),
        help="Path to model-qwencoin-circuits.safetensors (or set QWENCOIN_CIRCUITS_SAFETENSORS)",
    )
    parser.add_argument(
        "--plan-gguf",
        type=Path,
        default=Path(os.environ["QWENCOIN_PLAN_GGUF"]) if os.environ.get("QWENCOIN_PLAN_GGUF") else None,
        help="Optional path to canonical upstream sha256-plan.gguf for direct parity check",
    )
    parser.add_argument(
        "--qwork-bin",
        type=Path,
        default=Path(os.environ["QWENCOIN_QWORK_BIN"]) if os.environ.get("QWENCOIN_QWORK_BIN") else None,
        help="Optional path to canonical upstream qwork.bin for direct byte-for-byte check",
    )
    args = parser.parse_args(argv)

    receipts = run_suite(args.circuits, args.plan_gguf, args.qwork_bin)
    print("ALL_GGUF_SDK_TESTS_PASSED")
    print(json.dumps(receipts, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
