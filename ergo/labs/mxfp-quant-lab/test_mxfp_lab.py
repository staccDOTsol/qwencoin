#!/usr/bin/env python3
"""Comprehensive Unit, Bit-Table Conformance & Empirical Report Test Suite for MXFP Quant Lab.

Validates:
  1. Spec-exact OCP MX v1.0 bit tables & round-trip representable values for:
     - FP4 E2M1 (all 16 codes, all 7 midpoints ± 1 ULP, RNE & RNAZ, -0.0 sign preservation)
     - FP8 E4M3 (all 256 codes, subnormals, max normal ±448, no Inf, NaN at 0x7F/0xFF, exact ints 0..16)
     - FP8 E5M2 (all 256 codes, subnormals, max normal ±57344, ±Inf at 0x7C/0xFC, NaN, exact ints 0..8)
     - E8M0 shared scale (all 256 codes: 2^-127..2^+127 exact in f32/f64, 0xFF -> NaN propagation)
  2. Microscaling packing (`4.25 bpw` MXFP4, `8.25 bpw` MXFP8 at B=32), arbitrary block sizes
     `B in {4, 8, 16, 32, 64}`, non-multiple tail shapes, all-zero blocks, `ocp_floor` vs `ceil`,
     and `E8M0` vs `FP16` affine scales.
  3. Reference precision-floor quantizers (`BF16`, `FP16`, `TF32`, per-block `INT_b`, unscaled `INT_b`).
  4. Real circuit empirical spot-checks on `model-qwencoin-circuits.safetensors` (`qwork.v1.*` L0
     and `sha256.*` MXFP4 tie-breaking cliff).
  5. Generated `MXFP-FRAGILITY-REPORT.json` & `MXFP-FRAGILITY-REPORT.md` schema & quantitative proofs.
  6. Portability & hygiene (zero hardcoded local user paths, zero secrets, zero `hashlib`).
"""
from __future__ import annotations

import ast
import json
import math
import re
import sys
import unittest
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mxfp_codec as mc  # noqa: E402
from qwencoin_ergo_runtime import ErgoQwencoinWeights, SafetensorsReader  # noqa: E402


def _brute_nearest_encode(vals: np.ndarray, pos_table: np.ndarray, rounding: str, sign_bit_mask: int) -> np.ndarray:
    """Independent scalar reference quantizer against exact sorted positive representable table."""
    pos = pos_table.astype(np.float64)
    out = np.empty(len(vals), dtype=np.uint8)
    for i, x in enumerate(vals):
        ax = abs(float(x))
        idx = int(np.searchsorted(pos, ax))
        if idx == 0:
            code = 0
        elif idx >= len(pos):
            code = len(pos) - 1
        else:
            dlo = ax - float(pos[idx - 1])
            dhi = float(pos[idx]) - ax
            if dlo < dhi:
                code = idx - 1
            elif dhi < dlo:
                code = idx
            else:
                if rounding == "rne":
                    code = (idx - 1) if ((idx - 1) % 2 == 0) else idx
                else:
                    code = idx
        sign = sign_bit_mask if bool(np.signbit(x)) else 0
        out[i] = sign | code
    return out


class TestOCPMXBitTables(unittest.TestCase):
    """Exact OCP MX v1.0 bit-level table & scalar round-trip verification."""

    def test_e2m1_exact_16_code_table_and_roundtrip(self) -> None:
        expected = np.array(
            [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0, -4.0, -6.0],
            dtype=np.float32,
        )
        self.assertEqual(mc.E2M1_DECODE_TABLE.shape, (16,))
        np.testing.assert_array_equal(mc.E2M1_DECODE_TABLE, expected)
        # Preserve -0.0 sign bit at code 8
        self.assertFalse(bool(np.signbit(mc.E2M1_DECODE_TABLE[0])))
        self.assertTrue(bool(np.signbit(mc.E2M1_DECODE_TABLE[8])))
        self.assertTrue(bool(np.all(np.isfinite(mc.E2M1_DECODE_TABLE))))

        codes = np.arange(16, dtype=np.uint8)
        for rmode in ("rne", "rnaz"):
            rt = mc.encode_e2m1(mc.decode_e2m1(codes), rounding=rmode)
            np.testing.assert_array_equal(rt, codes)

    def test_e2m1_midpoints_and_saturation(self) -> None:
        mids = np.array([0.25, 0.75, 1.25, 1.75, 2.5, 3.5, 5.0], dtype=np.float32)
        # RNE ties-to-even -> codes [0, 2, 2, 4, 4, 6, 6]
        np.testing.assert_array_equal(mc.encode_e2m1(mids, rounding="rne"), np.array([0, 2, 2, 4, 4, 6, 6], dtype=np.uint8))
        # RNAZ ties-away-from-zero -> codes [1, 2, 3, 4, 5, 6, 7]
        np.testing.assert_array_equal(mc.encode_e2m1(mids, rounding="rnaz"), np.array([1, 2, 3, 4, 5, 6, 7], dtype=np.uint8))
        # Negative midpoint -5.0: RNE -> -4.0 (0xE), RNAZ -> -6.0 (0xF)
        self.assertEqual(float(mc.decode_e2m1(mc.encode_e2m1(np.array([-5.0], dtype=np.float32), rounding="rne"))[0]), -4.0)
        self.assertEqual(float(mc.decode_e2m1(mc.encode_e2m1(np.array([-5.0], dtype=np.float32), rounding="rnaz"))[0]), -6.0)
        # Saturation above 6.0
        sat = mc.decode_e2m1(mc.encode_e2m1(np.array([7.0, 1e9, -7.0, -1e9], dtype=np.float32)))
        np.testing.assert_array_equal(sat, np.array([6.0, 6.0, -6.0, -6.0], dtype=np.float32))

    def test_e4m3_exact_256_code_table_and_roundtrip(self) -> None:
        tbl = mc.E4M3_DECODE_TABLE
        self.assertEqual(tbl.shape, (256,))
        # No Inf anywhere; NaN ONLY at 0x7F and 0xFF
        self.assertFalse(bool(np.any(np.isinf(tbl))))
        nan_idx = np.flatnonzero(np.isnan(tbl)).tolist()
        self.assertEqual(nan_idx, [0x7F, 0xFF])
        # Key OCP landmarks
        self.assertEqual(float(tbl[0x00]), 0.0)
        self.assertTrue(bool(np.signbit(tbl[0x80])))
        self.assertEqual(float(tbl[0x01]), 2.0**-9)
        self.assertEqual(float(tbl[0x07]), 7.0 * 2.0**-9)
        self.assertEqual(float(tbl[0x08]), 2.0**-6)
        self.assertEqual(float(tbl[0x38]), 1.0)
        self.assertEqual(float(tbl[0x7E]), 448.0)
        self.assertEqual(float(tbl[0xFE]), -448.0)

        # All 254 finite codes round-trip identically
        finite_codes = np.array([c for c in range(256) if c not in (0x7F, 0xFF)], dtype=np.uint8)
        for rmode in ("rne", "rnaz"):
            rt = mc.encode_e4m3(mc.decode_e4m3(finite_codes), rounding=rmode)
            np.testing.assert_array_equal(rt, finite_codes)

        # NaN encodes to 0x7F / 0xFF
        self.assertEqual(int(mc.encode_e4m3(np.array([np.nan], dtype=np.float32))[0]) & 0x7F, 0x7F)
        # Exact consecutive integers 0..16; 17 is NOT exact
        ints = np.arange(0, 17, dtype=np.float32)
        np.testing.assert_array_equal(mc.decode_e4m3(mc.encode_e4m3(ints)), ints)
        self.assertEqual(float(mc.decode_e4m3(mc.encode_e4m3(np.array([17.0], dtype=np.float32), rounding="rne"))[0]), 16.0)
        self.assertEqual(float(mc.decode_e4m3(mc.encode_e4m3(np.array([17.0], dtype=np.float32), rounding="rnaz"))[0]), 18.0)

    def test_e5m2_exact_256_code_table_and_roundtrip(self) -> None:
        tbl = mc.E5M2_DECODE_TABLE
        self.assertEqual(tbl.shape, (256,))
        inf_idx = np.flatnonzero(np.isinf(tbl)).tolist()
        nan_idx = np.flatnonzero(np.isnan(tbl)).tolist()
        self.assertEqual(inf_idx, [0x7C, 0xFC])
        self.assertEqual(nan_idx, [0x7D, 0x7E, 0x7F, 0xFD, 0xFE, 0xFF])
        self.assertEqual(float(tbl[0x01]), 2.0**-16)
        self.assertEqual(float(tbl[0x04]), 2.0**-14)
        self.assertEqual(float(tbl[0x3C]), 1.0)
        self.assertEqual(float(tbl[0x7B]), 57344.0)
        self.assertEqual(float(tbl[0xFB]), -57344.0)

        finite_codes = np.array([c for c in range(256) if (c & 0x7F) <= 0x7B], dtype=np.uint8)
        for rmode in ("rne", "rnaz"):
            rt = mc.encode_e5m2(mc.decode_e5m2(finite_codes), rounding=rmode)
            np.testing.assert_array_equal(rt, finite_codes)

        # Exact consecutive integers 0..8; 9 is NOT exact
        ints = np.arange(0, 9, dtype=np.float32)
        np.testing.assert_array_equal(mc.decode_e5m2(mc.encode_e5m2(ints)), ints)
        self.assertEqual(float(mc.decode_e5m2(mc.encode_e5m2(np.array([9.0], dtype=np.float32), rounding="rne"))[0]), 8.0)
        self.assertEqual(float(mc.decode_e5m2(mc.encode_e5m2(np.array([9.0], dtype=np.float32), rounding="rnaz"))[0]), 10.0)

    def test_exhaustive_midpoints_and_ulp_vs_brute_oracle(self) -> None:
        rng = np.random.default_rng(12345)
        for tbl, enc, npos, smask in (
            (mc.E2M1_DECODE_TABLE, mc.encode_e2m1, 8, 0x08),
            (mc.E4M3_DECODE_TABLE, mc.encode_e4m3, 127, 0x80),
            (mc.E5M2_DECODE_TABLE, mc.encode_e5m2, 124, 0x80),
        ):
            pos = tbl[:npos]
            mids = (0.5 * (pos[:-1].astype(np.float64) + pos[1:].astype(np.float64))).astype(np.float32)
            pts = np.concatenate(
                [
                    pos,
                    -pos,
                    mids,
                    -mids,
                    np.nextafter(mids, np.float32(np.inf)),
                    np.nextafter(mids, np.float32(-np.inf)),
                    rng.normal(0.0, 20.0, 1000).astype(np.float32),
                    rng.uniform(-1e-3, 1e-3, 500).astype(np.float32),
                ]
            ).astype(np.float32)
            for rmode in ("rne", "rnaz"):
                got = enc(pts, rounding=rmode)
                ref = _brute_nearest_encode(pts, pos, rmode, smask)
                np.testing.assert_array_equal(got, ref)

    def test_e8m0_exact_256_code_table_and_nan_propagation(self) -> None:
        self.assertEqual(mc.E8M0_DECODE_TABLE_F32.shape, (256,))
        self.assertTrue(math.isnan(float(mc.E8M0_DECODE_TABLE_F32[255])))
        self.assertTrue(math.isnan(float(mc.E8M0_DECODE_TABLE_F64[255])))
        for u in range(255):
            expected = math.ldexp(1.0, u - 127)
            self.assertEqual(float(mc.E8M0_DECODE_TABLE_F64[u]), expected)
            self.assertEqual(float(mc.E8M0_DECODE_TABLE_F32[u]), float(np.float32(expected)))
        # Round-trip unbiased exponents [-127, 127]
        exps = np.arange(-127, 128, dtype=np.int32)
        codes = mc.encode_e8m0(exps)
        np.testing.assert_array_equal(codes, np.arange(255, dtype=np.uint8))
        # NaN inside one block propagates NaN to that entire block only
        x = np.ones((2, 32), dtype=np.float32)
        x[1, 17] = np.nan
        q = mc.quantize_mxfp8_e4m3(x)
        self.assertNotEqual(int(q.scales[0, 0]), 255)
        self.assertEqual(int(q.scales[1, 0]), 255)
        dq = mc.dequantize_mxfp8_e4m3(q)
        np.testing.assert_array_equal(dq[0], np.ones(32, dtype=np.float32))
        self.assertTrue(bool(np.all(np.isnan(dq[1]))))


class TestMXMicroscalingCodec(unittest.TestCase):
    """Packing, block-size sweeps, scale formats, and exact representable microscaled blocks."""

    def test_packing_and_bits_per_weight(self) -> None:
        x = np.arange(64, dtype=np.float32).reshape(2, 32)
        q4 = mc.quantize_mxfp4(x, block_size=32, scale_fmt="e8m0")
        self.assertEqual(q4.payload.shape, (2, 16))
        self.assertEqual(q4.scales.shape, (2, 1))
        self.assertEqual(q4.nbytes, 2 * (16 + 1))
        self.assertAlmostEqual(q4.bits_per_element, 4.25, places=6)

        q8 = mc.quantize_mxfp8_e4m3(x, block_size=32, scale_fmt="e8m0")
        self.assertEqual(q8.payload.shape, (2, 32))
        self.assertEqual(q8.scales.shape, (2, 1))
        self.assertEqual(q8.nbytes, 2 * (32 + 1))
        self.assertAlmostEqual(q8.bits_per_element, 8.25, places=6)

    def test_representable_microscaled_blocks_roundtrip_exact(self) -> None:
        rng = np.random.default_rng(99)
        for B in (4, 8, 16, 32, 64):
            # Construct blocks guaranteed representable in E2M1 * 2^k with max element = 4.0 or 6.0
            for fmt, tbl, max_code in (
                ("e2m1", mc.E2M1_DECODE_TABLE, 7),
                ("e4m3", mc.E4M3_DECODE_TABLE, 0x7E),
                ("e5m2", mc.E5M2_DECODE_TABLE, 0x7B),
            ):
                codes = rng.integers(0, max_code + 1, size=(5, B), dtype=np.uint8)
                # Ensure block max equals exact 2^emax (4.0 for E2M1, 256.0 for E4M3, 32768.0 for E5M2)
                # so ocp_floor chooses exact scale 2^k!
                codes[:, 0] = max_code
                signs = rng.choice(np.array([-1.0, 1.0], dtype=np.float32), size=(5, B))
                exps = rng.integers(-6, 7, size=(5, 1), dtype=np.int32)
                vals = np.ldexp(tbl[codes] * signs, exps).astype(np.float32)
                dq = mc.quantize_dequantize_mxfp(vals, fmt, block_size=B, scale_fmt="e8m0", scale_mode="ocp_floor")
                np.testing.assert_array_equal(dq, vals)

    def test_ocp_floor_vs_ceil_and_fp16_scale_and_tail_padding(self) -> None:
        # 7.0 in E2M1: ocp_floor -> scale=1.0 -> clips to 6.0; ceil -> scale=2.0 -> 3.5 -> RNE 4.0 -> 8.0
        blk = np.array([7.0, 1.0, 0.5, 0.0], dtype=np.float32)
        dq_floor = mc.quantize_dequantize_mxfp(blk, "e2m1", block_size=4, scale_fmt="e8m0", scale_mode="ocp_floor")
        dq_ceil = mc.quantize_dequantize_mxfp(blk, "e2m1", block_size=4, scale_fmt="e8m0", scale_mode="ceil")
        self.assertEqual(float(dq_floor[0]), 6.0)
        self.assertEqual(float(dq_ceil[0]), 8.0)

        # Non-multiple tail shape (3, 19) with B=8 and all-zero row
        arr = np.arange(57, dtype=np.float32).reshape(3, 19)
        arr[1, :] = 0.0
        for sfmt in ("e8m0", "fp16"):
            for fmt in ("e2m1", "e4m3", "e5m2"):
                dq = mc.quantize_dequantize_mxfp(arr, fmt, block_size=8, scale_fmt=sfmt)
                self.assertEqual(dq.shape, arr.shape)
                np.testing.assert_array_equal(dq[1], np.zeros(19, dtype=np.float32))

    def test_reference_precision_floor_quantizers(self) -> None:
        x = np.array([-2096.0, -2048.0, 256.0, 257.0, 2048.0, 2049.0], dtype=np.float32)
        # BF16 exact on 256, rounds 257 -> 256 (even!)
        bf = mc.quantize_dequantize_bf16(x)
        self.assertEqual(float(bf[0]), -2096.0)
        self.assertEqual(float(bf[2]), 256.0)
        self.assertEqual(float(bf[3]), 256.0)
        # FP16 & TF32 exact on 2048, round 2049 -> 2048
        fp16 = mc.quantize_dequantize_fp16(x)
        tf32 = mc.quantize_dequantize_tf32(x)
        self.assertEqual(float(fp16[4]), 2048.0)
        self.assertEqual(float(fp16[5]), 2048.0)
        self.assertEqual(float(tf32[5]), 2048.0)
        # Unscaled signed INT12 clips -2096 -> -2048, INT13 preserves -2096
        i12 = mc.quantize_dequantize_raw_signed_int(x, bits=12)
        i13 = mc.quantize_dequantize_raw_signed_int(x, bits=13)
        self.assertEqual(float(i12[0]), -2048.0)
        self.assertEqual(float(i13[0]), -2096.0)


class TestRealCircuitsAndReport(unittest.TestCase):
    """Spot-check real circuit tensors and validate full emitted empirical reports."""

    def test_real_qwork_layer0_exact_altered_counts(self) -> None:
        self.assertTrue(SHARD_PATH.is_file(), "Unified 252-tensor shard must exist")
        reader = SafetensorsReader(SHARD_PATH)
        mats = [reader.view(f"qwork.v1.blk.0.{role}.weight") for role in ("gate", "up", "down")]

        alt_fp4 = sum(
            int(mc.compute_quantization_metrics(w, mc.quantize_dequantize_mxfp(w, "e2m1", block_size=32))["altered_count"])
            for w in mats
        )
        alt_fp8 = sum(
            int(mc.compute_quantization_metrics(w, mc.quantize_dequantize_mxfp(w, "e4m3", block_size=32))["altered_count"])
            for w in mats
        )
        # Exact canonical counts across Layer 0 (11,010,048 weights)
        self.assertEqual(alt_fp4, 9_784_254)
        self.assertEqual(alt_fp8, 4_486_852)

    def test_real_sha256_mxfp4_bias_collapse(self) -> None:
        ew_ref = ErgoQwencoinWeights(SHARD_PATH)
        expected = ew_ref.sha256_bytes(b"abc")

        ew_rnaz = ErgoQwencoinWeights(SHARD_PATH)
        ew_rnaz.ablate = "quant_test"
        bias_alt = 0
        for st in (ew_rnaz.pad, ew_rnaz.schedule, ew_rnaz.round, ew_rnaz.feed):
            new_layers = []
            for ix, pr, cf, bs, ds in st.layers:
                cf_q = mc.quantize_dequantize_mxfp(cf, "e2m1", block_size=32, scale_fmt="e8m0", rounding="rnaz")
                bs_q = mc.quantize_dequantize_mxfp(bs, "e2m1", block_size=32, scale_fmt="e8m0", rounding="rnaz")
                bias_alt += int(np.count_nonzero(bs_q != bs))
                new_layers.append((ix, pr, cf_q, bs_q, ds))
            st.layers = new_layers
        self.assertEqual(bias_alt, 3075)
        got = ew_rnaz.sha256_bytes(b"abc")
        self.assertNotEqual(got, expected)

    def test_emitted_full_fragility_reports_valid(self) -> None:
        json_path = HERE / "MXFP-FRAGILITY-REPORT.json"
        md_path = HERE / "MXFP-FRAGILITY-REPORT.md"
        self.assertTrue(json_path.is_file(), "MXFP-FRAGILITY-REPORT.json missing")
        self.assertTrue(md_path.is_file(), "MXFP-FRAGILITY-REPORT.md missing")

        rep = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(rep["mode"], "full")
        self.assertEqual(rep["shard_info"]["tensor_count"], 252)
        self.assertEqual(rep["qwork_margin_census"]["theoretical_max_row_l1_bound"], 302002)
        self.assertEqual(len(rep["qwork_margin_census"]["int12_clipped_weights"]), 1)

        core = {r["label"]: r for r in rep["qwork_core_ocp_formats"]}
        self.assertEqual(core["INT16 Exact (baseline)"]["consensus_divergence_pct"], 0.0)
        self.assertEqual(core["MXFP4-E2M1 (Ergo, B=32, E8M0)"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(core["MXFP8-E4M3 (Ergo-mxfp8, B=32, E8M0)"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(core["MXFP8-E5M2 (OCP, B=32, E8M0)"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(len(core["MXFP4-E2M1 (Ergo, B=32, E8M0)"]["genesis_sign_flips_by_layer"]), 24)

        # Verify precision-floor proof: INT12 diverges, INT13/INT16 = 0%; BF16/FP16/TF32 acc diverge, FP32/INT32 = 0%
        stor = {r["label"]: r for r in rep["qwork_precision_floor"]["storage_precision_ladder"]}
        int12_rows = [v for k, v in stor.items() if "INT12 (" in k]
        int16_rows = [v for k, v in stor.items() if "INT16 (" in k]
        self.assertGreater(int12_rows[0]["consensus_diverged"], 0)
        self.assertEqual(int16_rows[0]["consensus_diverged"], 0)

        acc = {r["mode"]: r for r in rep["qwork_precision_floor"]["accumulation_precision_ladder"]}
        self.assertEqual(acc["bf16"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(acc["fp16"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(acc["tf32"]["consensus_divergence_pct"], 100.0)
        self.assertEqual(acc["fp32"]["consensus_divergence_pct"], 0.0)
        self.assertEqual(acc["int32"]["consensus_divergence_pct"], 0.0)

        md_text = md_path.read_text(encoding="utf-8")
        self.assertIn("MXFP4-E2M1", md_text)
        self.assertIn("MXFP8-E4M3", md_text)
        self.assertIn("302,002", md_text)


class TestHygieneAndPortability(unittest.TestCase):
    """Ensure zero hardcoded local paths, zero secrets, and zero hashlib in lab modules."""

    def test_zero_local_paths_and_secrets(self) -> None:
        # Build regex patterns dynamically so this test file itself contains no literal local path
        bad_path_re = re.compile(r"([A-Za-z]:[/\\]Users[/\\]|/Users/[A-Za-z0-9_.-]+/)")
        secret_re = re.compile(r"\b(hf_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})\b")
        for p in sorted(HERE.iterdir()):
            if p.is_file() and p.suffix in (".py", ".md", ".json"):
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(bad_path_re.search(text), f"Hardcoded local path found in {p.name}")
                self.assertIsNone(secret_re.search(text), f"Potential secret found in {p.name}")

    def test_zero_hashlib_in_lab_modules(self) -> None:
        for fname in ("mxfp_codec.py", "run_fragility_experiments.py"):
            src = (HERE / fname).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=fname)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name, "hashlib")
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(node.module, "hashlib")


if __name__ == "__main__":
    unittest.main(verbosity=2)
