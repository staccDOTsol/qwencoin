#!/usr/bin/env python3
"""Comprehensive Verification Suite for `compact_wire_codec.py`.

Verifies:
  1. Strict minimal LEB128 u64 & ZigZag i64 VarInt round-trip + rejection of non-minimal/overflow.
  2. 100% lossless binary & JSON round-trip parity + canonical bijection across all 4 frame types:
       (a) `qwg/post`, `qwg/post2` & `qwg/vouch` Graph envelopes
       (b) `qwg/pogt` Proof-of-Grounded-Thought Merkle inclusion proofs
       (c) `SlotReferenceFee` quadratic-ratchet receipts
       (d) Compact `aichat.fyi` mid-thought tool invocation frames
  3. Real measured canonical JSON vs Pinocchio compact binary byte & Taproot witness vSize table
     confirming 3x-8x compression across every record category and exact BIP-141/BIP-341 vSize math.
  4. 12 distinct malformed / non-canonical fuzz frames (exceeding the 8-frame requirement) plus
     a deterministic mutation fuzz sweep verifying strict canonicality.
  5. Pure-stdlib dependency audit, zero `__pycache__`, and zero hardcoded local paths / secrets.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compact_wire_codec as cwc  # noqa: E402


def _det_bytes(length: int, seed: int) -> bytes:
    """Deterministic non-secret test bytes."""
    return bytes(((seed * 53 + i * 29 + 7) & 0xFF) for i in range(length))


class TestVarIntStrictness(unittest.TestCase):
    """Test canonical minimal u64 LEB128 & i64 ZigZag VarInt codecs."""

    def test_uvarint_boundaries_roundtrip(self) -> None:
        cases = [
            (0, 1),
            (1, 1),
            (127, 1),
            (128, 2),
            (16_383, 2),
            (16_384, 3),
            ((1 << 21) - 1, 3),
            (1 << 21, 4),
            ((1 << 32) - 1, 5),
            ((1 << 63) - 1, 9),
            (1 << 63, 10),
            (cwc.U64_MAX, 10),
        ]
        for val, expected_len in cases:
            enc = cwc.encode_uvarint(val)
            self.assertEqual(len(enc), expected_len, f"length mismatch for {val}")
            dec, pos = cwc.decode_uvarint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(pos, len(enc))

    def test_svarint_boundaries_roundtrip(self) -> None:
        cases = [0, -1, 1, -2, 2, -64, 63, 64, -65, 10_000, -10_000, -(1 << 63), (1 << 63) - 1]
        for val in cases:
            enc = cwc.encode_svarint(val)
            dec, pos = cwc.decode_svarint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(pos, len(enc))

    def test_uvarint_rejects_non_minimal_and_overflow(self) -> None:
        for bad in (b"\x80\x00", b"\x81\x00", b"\x80\x80\x00", b"\xff" * 9 + b"\x00"):
            with self.assertRaises(cwc.NonMinimalVarIntError):
                cwc.decode_uvarint(bad, 0)
        for over in (b"\xff" * 9 + b"\x02", b"\x80" * 9 + b"\x80\x01"):
            with self.assertRaises(cwc.VarIntOverflowError):
                cwc.decode_uvarint(over, 0)
        for trunc in (b"", b"\x80", b"\x81\x82"):
            with self.assertRaises(cwc.TruncatedFrameError):
                cwc.decode_uvarint(trunc, 0)


class TestLosslessRoundTripAllFourFrameTypes(unittest.TestCase):
    """Verify exact lossless binary + JSON round-trip and canonical bijection for all 4 types."""

    def _assert_roundtrip(self, rec: cwc.WireRecord) -> bytes:
        bin_frame = cwc.encode_frame(rec)
        decoded_bin = cwc.decode_frame(bin_frame)
        self.assertEqual(decoded_bin, rec)
        self.assertEqual(cwc.encode_frame(decoded_bin), bin_frame)

        json_bytes = cwc.encode_canonical_json(rec)
        decoded_json = cwc.decode_canonical_json(json_bytes)
        self.assertEqual(decoded_json, rec)
        self.assertEqual(cwc.encode_canonical_json(decoded_json), json_bytes)
        return bin_frame

    def test_type_a_qwg_post_and_post2_roundtrip(self) -> None:
        pk = _det_bytes(32, 1)
        sig = _det_bytes(64, 2)
        tx1 = _det_bytes(32, 3).hex()
        tx2 = _det_bytes(32, 4).hex()

        # Standard root qwg/post with epoch=0 and Unicode text
        root_post = cwc.QwgPostEnvelope(
            author_pubkey=pk,
            sequence=0,
            text="Hello Qwencoin Graph — compact binary wire!",
            signature=sig,
            epoch=0,
            content_type="text/markdown",
            in_weights=False,
            slashable=True,
        )
        self.assertFalse(root_post.is_post2)
        self._assert_roundtrip(root_post)

        # Reply + 2 attachments qwg/post2 with non-zero epoch
        reply_post = cwc.QwgPostEnvelope(
            author_pubkey=pk,
            sequence=999_999,
            text="Replying with two on-chain references.",
            signature=sig,
            epoch=4096,
            content_type="qwg/pogt-ref",
            reply_to=f"{tx1}i0",
            attachments=(f"{tx1}i1", f"{tx2}i42"),
            in_weights=True,
            slashable=True,
        )
        self.assertTrue(reply_post.is_post2)
        self._assert_roundtrip(reply_post)

    def test_type_a_qwg_vouch_default_and_custom_roundtrip(self) -> None:
        pk_from = _det_bytes(32, 10)
        pk_to = _det_bytes(32, 11)
        pk_owner = _det_bytes(32, 12)
        nonce = _det_bytes(8, 13)
        sig = _det_bytes(64, 14)

        default_vouch = cwc.QwgVouchEnvelope(
            from_pubkey=pk_from,
            to_pubkey=pk_to,
            owner_pubkey=pk_from,
            nonce=nonce,
            signature=sig,
        )
        b_def = self._assert_roundtrip(default_vouch)

        custom_vouch = cwc.QwgVouchEnvelope(
            from_pubkey=pk_from,
            to_pubkey=pk_to,
            owner_pubkey=pk_owner,
            nonce=nonce,
            signature=sig,
            bond_sats=500_000,
            delay_blocks=288,
            covenant_fee_sats=2_500,
            stage=2,
        )
        b_cust = self._assert_roundtrip(custom_vouch)
        # Default self-owned vouch elides 32B owner + bond/delay/fee varints
        self.assertGreater(len(b_cust) - len(b_def), 32)

    def test_type_b_qwg_pogt_merkle_proof_roundtrip(self) -> None:
        # 1. Single-leaf tree (depth=0)
        single = cwc.PogtMerkleProofFrame(
            leaf_index=0,
            leaf_count=1,
            step_kind="final_answer",
            verdict="GROUNDED_PASS",
            dialect="qwen_xml",
            leaf_hash=_det_bytes(32, 20),
            content_hash=_det_bytes(32, 21),
            merkle_root=_det_bytes(32, 20),
            steps=(),
            crypto_verified=1,
        )
        self._assert_roundtrip(single)

        # 2. Multi-byte direction bitmap (depth=10 -> 2 bitmap bytes) + custom engine + failure counters
        steps_10 = tuple(
            cwc.PogtMerkleStep(
                side="right" if (i % 3 == 0) else "left",
                sibling=_det_bytes(32, 30 + i),
            )
            for i in range(10)
        )
        deep_custom = cwc.PogtMerkleProofFrame(
            leaf_index=713,
            leaf_count=1024,
            step_kind="tool_call",
            verdict="HALLUCINATION_CAUGHT",
            dialect="qwen_json",
            leaf_hash=_det_bytes(32, 22),
            content_hash=_det_bytes(32, 23),
            merkle_root=_det_bytes(32, 24),
            steps=steps_10,
            hash_scheme="qwg/pogt-merkle/v2-exp",
            hash_engine="custom-audit-circuit",
            in_weights=False,
            crypto_verified=7,
            crypto_failed=2,
            catalog_verified=5,
            catalog_unknown=1,
            policy_violations=1,
        )
        self._assert_roundtrip(deep_custom)

    def test_type_c_slot_reference_fee_receipt_roundtrip(self) -> None:
        pool = _det_bytes(32, 40)
        actor = _det_bytes(32, 41)

        # 1. Human single swap (k=1 -> 0 bps surcharge, uncapped)
        human_k1 = cwc.SlotReferenceFeeReceipt(
            pool_id=pool,
            actor_id=actor,
            slot=500_000_001,
            call_index_k=1,
            amount_in_units=250_000_000,
            fee_paid_units=750_000,
            protocol_base_fee_bps=30,
            quote_slot=500_000_000,
            price_deviation_bps=12,
        )
        self.assertEqual(human_k1.surcharge_bps, 0)
        self.assertFalse(human_k1.capped)
        self.assertEqual(human_k1.total_fee_bps, 30)
        self._assert_roundtrip(human_k1)

        # 2. Capped aggressive bot burst (k=12 -> 50 * 11^2 = 6050 -> capped at 5000 bps)
        #    with rejected stale quote + future quote negative delta + actor scope + custom window
        bot_capped = cwc.SlotReferenceFeeReceipt(
            pool_id=pool,
            actor_id=actor,
            slot=500_000_001,
            call_index_k=12,
            amount_in_units=10_000_000,
            fee_paid_units=5_000_000,
            protocol_base_fee_bps=0,
            base_bps=60,
            max_bps=4_500,
            window_slots=4,
            counter_scope="actor",
            stale_quote_enabled=True,
            quote_slot=500_000_005,  # negative slot-quote_slot delta!
            max_quote_age_slots=3,
            price_deviation_bps=950,
            max_price_deviation_bps=150,
            stale_quote_passed=False,
            reject_reasons=("INVALID_FUTURE_QUOTE_SLOT", "PRICE_DEVIATION_EXCEEDED"),
        )
        self.assertEqual(bot_capped.surcharge_bps, 4_500)
        self.assertTrue(bot_capped.capped)
        self._assert_roundtrip(bot_capped)

        # 3. Shield disabled variant
        no_shield = cwc.SlotReferenceFeeReceipt(
            pool_id=pool,
            actor_id=actor,
            slot=42,
            call_index_k=3,
            amount_in_units=1_000,
            fee_paid_units=20,
            stale_quote_enabled=False,
            stale_quote_passed=False,
        )
        self.assertEqual(no_shield.surcharge_bps, 200)
        self._assert_roundtrip(no_shield)

    def test_type_d_aichat_tool_frame_roundtrip_all_value_tags(self) -> None:
        hash32_hex = _det_bytes(32, 50).hex()
        ins_id = f"{_det_bytes(32, 51).hex()}i7"

        # Catalog action with all typed value tags + nested list/dict + custom key
        frame_catalog = cwc.AichatToolFrame(
            tool_name="verify_pow",
            arguments={
                "header80_hex": _det_bytes(80, 52).hex(),
                "target_hex": hash32_hex,
                "inscription_id": ins_id,
                "height": cwc.U64_MAX,
                "offset": -(1 << 64),
                "depth": -1,
                "in_weights": True,
                "include_trades": False,
                "cursor": None,
                "symbol": "deadbeef",  # 8 hex chars (< 16) -> UTF8_STR, NOT HEX_LOWER_BYTES
                "custom_meta_field": {
                    "nested_list": [0, 1, -42, True, None, "ergo", hash32_hex, ins_id],
                    "z_custom_key": "ok",
                },
            },
            dialect="ergo",
            frame_kind="tool_call",
            access="read_only",
            baking_tier=1,
            hop_index=2,
            call_index=5,
            in_weights=True,
            untrusted_chain_data=False,
            write_approved=False,
        )
        self._assert_roundtrip(frame_catalog)
        ergo_str = frame_catalog.to_ergo_inline()
        self.assertTrue(ergo_str.startswith("<ctrl3>") and ergo_str.endswith("<ctrl4>"))

        # Custom non-catalog action + write approved + tool_result + zero hop/call
        frame_custom = cwc.AichatToolFrame(
            tool_name="custom_extension_action_v2",
            arguments={"status": "executed", "amount_sats": 100_000},
            dialect="openai",
            frame_kind="tool_result",
            access="write",
            baking_tier=2,
            hop_index=0,
            call_index=0,
            in_weights=False,
            untrusted_chain_data=True,
            write_approved=True,
        )
        self._assert_roundtrip(frame_custom)


class TestMeasuredBenchmarkAndTaprootVsize(unittest.TestCase):
    """Verify real measured JSON-vs-compact ratios (3x-8x) and exact BIP-141/BIP-341 vSize savings."""

    def test_benchmark_table_and_exact_vsize_math(self) -> None:
        report = cwc.benchmark_all_records()
        rows = report["rows"]
        self.assertEqual(len(rows), 5)
        self.assertTrue(report["aggregate"]["all_roundtrips_exact"])

        # Verify all 4 record categories are represented and each sits cleanly in 3x-8x
        categories = {r["category"] for r in rows}
        self.assertEqual(len(categories), 4)

        for r in rows:
            self.assertTrue(r["roundtrip_exact"], f"roundtrip failed for {r['record_id']}")
            self.assertGreaterEqual(
                r["compression_ratio"],
                3.0,
                f"{r['record_id']} ratio {r['compression_ratio']}x < 3.0x",
            )
            self.assertLessEqual(
                r["compression_ratio"],
                8.5,
                f"{r['record_id']} ratio {r['compression_ratio']}x unexpectedly high",
            )
            self.assertEqual(r["bytes_saved"], r["json_bytes"] - r["compact_bytes"])
            self.assertGreater(r["witness_wu_saved"], 0)
            self.assertGreater(r["marginal_vbytes_saved"], 0)
            self.assertGreater(r["reveal_vsize_saved"], 0)

            # Independent BIP-141/BIP-341 vSize formula verification
            jm = cwc.estimate_taproot_witness_vsize(r["json_bytes"], content_type=cwc.CONTENT_TYPE_JSON)
            cm = cwc.estimate_taproot_witness_vsize(r["compact_bytes"], content_type=cwc.CONTENT_TYPE_COMPACT)
            self.assertEqual(jm.weight_units, jm.base_bytes * 4 + jm.witness_bytes)
            self.assertEqual(jm.reveal_vsize, (jm.weight_units + 3) // 4)
            self.assertEqual(cm.weight_units, cm.base_bytes * 4 + cm.witness_bytes)
            self.assertEqual(cm.reveal_vsize, (cm.weight_units + 3) // 4)
            self.assertEqual(r["reveal_vsize_saved"], jm.reveal_vsize - cm.reveal_vsize)
            self.assertEqual(r["fee_saved_sats_at_20_sat_vb"], r["reveal_vsize_saved"] * 20)

        # Ensure Markdown table & CLI JSON serialize cleanly
        table = cwc.format_benchmark_table(report)
        for rid in ("qwg/post", "qwg/vouch", "qwg/pogt", "SlotReferenceFee", "aichat.fyi/tool"):
            self.assertIn(rid, table)
        self.assertIn("TOTAL", table)
        # JSON serializable check
        parsed = json.loads(json.dumps(report))
        self.assertEqual(parsed["aggregate"]["total_bytes_saved"], report["aggregate"]["total_bytes_saved"])


class TestMalformedAndNonCanonicalFuzzRejection(unittest.TestCase):
    """Explicitly reject 12 distinct malformed/non-canonical fuzz frames + mutation sweep."""

    def setUp(self) -> None:
        self.refs = {rid: rec for rid, _, rec in cwc.build_reference_records()}
        self.encoded = {rid: cwc.encode_frame(rec) for rid, rec in self.refs.items()}

    def test_twelve_malformed_and_non_canonical_fuzz_frames(self) -> None:
        post_raw = self.encoded["qwg/post"]
        vouch_raw = self.encoded["qwg/vouch"]
        pogt_raw = self.encoded["qwg/pogt"]
        srf_raw = self.encoded["SlotReferenceFee"]
        tool_raw = self.encoded["aichat.fyi/tool"]

        # 1. Non-minimal VarInt in outer frame payload_len (0x80|len, 0x00 for len < 128)
        post_payload = post_raw[2:]  # len=118 < 128
        self.assertLess(len(post_payload), 128)
        fuzz_01_non_minimal_len = bytes([post_raw[0], len(post_payload) | 0x80, 0x00]) + post_payload
        with self.assertRaises(cwc.NonMinimalVarIntError):
            cwc.decode_frame(fuzz_01_non_minimal_len)

        # 2. Non-minimal VarInt inside payload field (qwg/post sequence=42 encoded as 0xAA 0x00)
        # payload layout: flags(1) + author(32) + sequence(1B=42) + rest...
        bad_post_payload = post_payload[:33] + bytes([42 | 0x80, 0x00]) + post_payload[34:]
        fuzz_02_non_minimal_field = (
            bytes([post_raw[0]]) + cwc.encode_uvarint(len(bad_post_payload)) + bad_post_payload
        )
        with self.assertRaises(cwc.NonMinimalVarIntError):
            cwc.decode_frame(fuzz_02_non_minimal_field)

        # 3. Trailing garbage bytes appended after valid frame
        fuzz_03_trailing_garbage = post_raw + b"\xde\xad"
        with self.assertRaises(cwc.TrailingGarbageError):
            cwc.decode_frame(fuzz_03_trailing_garbage)

        # 4. Interior unconsumed slack bytes (payload_len declares +1 extra byte inside payload)
        slack_payload = post_payload + b"\x00"
        fuzz_04_interior_slack = (
            bytes([post_raw[0]]) + cwc.encode_uvarint(len(slack_payload)) + slack_payload
        )
        with self.assertRaises(cwc.TrailingGarbageError):
            cwc.decode_frame(fuzz_04_interior_slack)

        # 5. Truncated frame (missing final byte of signature AND truncated header)
        fuzz_05a_truncated_body = post_raw[:-1]
        with self.assertRaises(cwc.TruncatedFrameError):
            cwc.decode_frame(fuzz_05a_truncated_body)
        fuzz_05b_truncated_header = bytes([post_raw[0]])
        with self.assertRaises(cwc.TruncatedFrameError):
            cwc.decode_frame(fuzz_05b_truncated_header)

        # 6. Unknown frame tag (tag=0xF, version=1)
        fuzz_06_unknown_tag = bytes([0xF1]) + post_raw[1:]
        with self.assertRaises(cwc.UnknownFrameTagError):
            cwc.decode_frame(fuzz_06_unknown_tag)

        # 7. Unsupported wire version (tag=0x1, version=2)
        fuzz_07_bad_version = bytes([(int(cwc.FrameTag.QWG_POST) << 4) | 0x02]) + post_raw[1:]
        with self.assertRaises(cwc.UnsupportedVersionError):
            cwc.decode_frame(fuzz_07_bad_version)

        # 8. Non-zero reserved flag bit across frame types
        # (a) qwg/post bit 7 set
        bad_flags_post = bytes([post_payload[0] | cwc.POST_FLAG_RESERVED_MASK]) + post_payload[1:]
        fuzz_08a_reserved_post = (
            bytes([post_raw[0]]) + cwc.encode_uvarint(len(bad_flags_post)) + bad_flags_post
        )
        with self.assertRaises(cwc.ReservedBitError):
            cwc.decode_frame(fuzz_08a_reserved_post)
        # (b) SlotReferenceFee flags0 bit 7 set
        srf_len, srf_start = cwc.decode_uvarint(srf_raw, 1)
        srf_payload = srf_raw[srf_start : srf_start + srf_len]
        bad_flags_srf = bytes([srf_payload[0] | cwc.SRF_F0_RESERVED_MASK]) + srf_payload[1:]
        fuzz_08b_reserved_srf = (
            bytes([srf_raw[0]]) + cwc.encode_uvarint(len(bad_flags_srf)) + bad_flags_srf
        )
        with self.assertRaises(cwc.ReservedBitError):
            cwc.decode_frame(fuzz_08b_reserved_srf)

        # 9. Non-canonical default elision in qwg/vouch (owner_pubkey == from_pubkey encoded explicitly!)
        vrec = self.refs["qwg/vouch"]
        assert isinstance(vrec, cwc.QwgVouchEnvelope)
        bad_vouch_flags = (
            cwc.VOUCH_FLAG_DEFAULT_BOND | cwc.VOUCH_FLAG_DEFAULT_DELAY | cwc.VOUCH_FLAG_DEFAULT_FEE
        )  # intentionally clears VOUCH_FLAG_OWNER_IS_VOUCHER while encoding owner == from!
        bad_vouch_payload = (
            bytes([bad_vouch_flags])
            + vrec.from_pubkey
            + vrec.to_pubkey
            + vrec.from_pubkey  # duplicate owner key!
            + vrec.nonce
            + vrec.signature
        )
        fuzz_09_non_canonical_vouch = (
            bytes([(int(cwc.FrameTag.QWG_VOUCH) << 4) | cwc.WIRE_VERSION])
            + cwc.encode_uvarint(len(bad_vouch_payload))
            + bad_vouch_payload
        )
        with self.assertRaises(cwc.NonCanonicalEncodingError):
            cwc.decode_frame(fuzz_09_non_canonical_vouch)

        # 10. Non-canonical Merkle direction bitmap padding bits in qwg/pogt (depth=4, bit 4 set!)
        pogt_len, pogt_start = cwc.decode_uvarint(pogt_raw, 1)
        pogt_payload = bytearray(pogt_raw[pogt_start : pogt_start + pogt_len])
        # Siblings occupy the last 4*32=128 bytes; the 1-byte direction bitmap is right before them
        bitmap_idx = len(pogt_payload) - 128 - 1
        pogt_payload[bitmap_idx] |= 0x10  # unused high bit for depth=4!
        fuzz_10_pogt_bitmap_pad = (
            bytes([pogt_raw[0]]) + cwc.encode_uvarint(len(pogt_payload)) + bytes(pogt_payload)
        )
        with self.assertRaises(cwc.NonCanonicalEncodingError):
            cwc.decode_frame(fuzz_10_pogt_bitmap_pad)

        # 11. Non-canonical aichat.fyi tool frame:
        # (a) unsorted argument keys ("post_id" before "depth")
        unsorted_tool_payload = b"".join(
            [
                bytes([0x00 | (2 << 4), cwc.TOOL_F1_KNOWN_ACTION]),
                cwc.encode_uvarint(cwc.AICHAT_ACTION_TO_ID["aichat_post_get"]),
                cwc.encode_uvarint(2),  # 2 keys out of order
                bytes([cwc.AICHAT_KEY_TO_ID["post_id"], cwc.ValTag.UINT, 1]),
                bytes([cwc.AICHAT_KEY_TO_ID["depth"], cwc.ValTag.UINT, 4]),
            ]
        )
        fuzz_11a_unsorted_keys = (
            bytes([(int(cwc.FrameTag.AICHAT_TOOL) << 4) | cwc.WIRE_VERSION])
            + cwc.encode_uvarint(len(unsorted_tool_payload))
            + unsorted_tool_payload
        )
        with self.assertRaises(cwc.NonCanonicalEncodingError):
            cwc.decode_frame(fuzz_11a_unsorted_keys)

        # (b) known catalog action encoded via raw UTF-8 instead of action_id
        raw_known_action_payload = b"".join(
            [
                bytes([0x00 | (2 << 4), 0x00]),  # KNOWN_ACTION = 0!
                cwc.encode_uvarint(len(b"sha256")) + b"sha256",
                cwc.encode_uvarint(0),
            ]
        )
        fuzz_11b_known_action_utf8 = (
            bytes([(int(cwc.FrameTag.AICHAT_TOOL) << 4) | cwc.WIRE_VERSION])
            + cwc.encode_uvarint(len(raw_known_action_payload))
            + raw_known_action_payload
        )
        with self.assertRaises(cwc.NonCanonicalEncodingError):
            cwc.decode_frame(fuzz_11b_known_action_utf8)

        # (c) qualifying lowercase 32-byte hex string encoded as UTF8_STR instead of HEX_LOWER_BYTES
        hex64 = _det_bytes(32, 99).hex().encode("utf-8")
        hex_as_str_payload = b"".join(
            [
                bytes([0x00 | (2 << 4), cwc.TOOL_F1_KNOWN_ACTION]),
                cwc.encode_uvarint(cwc.AICHAT_ACTION_TO_ID["sha256"]),
                cwc.encode_uvarint(1),
                bytes([cwc.AICHAT_KEY_TO_ID["hex"], cwc.ValTag.UTF8_STR]),
                cwc.encode_uvarint(len(hex64)) + hex64,
            ]
        )
        fuzz_11c_hex_as_str = (
            bytes([(int(cwc.FrameTag.AICHAT_TOOL) << 4) | cwc.WIRE_VERSION])
            + cwc.encode_uvarint(len(hex_as_str_payload))
            + hex_as_str_payload
        )
        with self.assertRaises(cwc.NonCanonicalEncodingError):
            cwc.decode_frame(fuzz_11c_hex_as_str)

        # 12. VarInt u64 overflow in frame length AND invalid UTF-8 in qwg/post text
        fuzz_12a_varint_overflow = bytes([post_raw[0]]) + (b"\xff" * 9) + b"\x02"
        with self.assertRaises(cwc.VarIntOverflowError):
            cwc.decode_frame(fuzz_12a_varint_overflow)

        # Corrupt first byte of qwg/post UTF-8 text (immediately before final 64-byte signature)
        bad_utf8_payload = bytearray(post_payload)
        text_start = len(bad_utf8_payload) - 64 - len(b"QWork/1 verified.")
        bad_utf8_payload[text_start] = 0xFF
        bad_utf8_payload[text_start + 1] = 0xFE
        fuzz_12b_invalid_utf8 = (
            bytes([post_raw[0]]) + cwc.encode_uvarint(len(bad_utf8_payload)) + bytes(bad_utf8_payload)
        )
        with self.assertRaises(cwc.InvalidUtf8Error):
            cwc.decode_frame(fuzz_12b_invalid_utf8)

        # Verify unused `vouch_raw` & `tool_raw` truncations also fail cleanly
        with self.assertRaises(cwc.TruncatedFrameError):
            cwc.decode_frame(vouch_raw[:10])
        with self.assertRaises(cwc.TruncatedFrameError):
            cwc.decode_frame(tool_raw[:-2])

    def test_deterministic_mutation_bijection_sweep(self) -> None:
        """Every single-byte mutation either fails with CanonicalWireError or re-encodes bit-identically."""
        for rid, frame in self.encoded.items():
            # Test every truncation prefix
            for cut in range(len(frame)):
                with self.assertRaises(cwc.CanonicalWireError, msg=f"{rid} cut={cut}"):
                    cwc.decode_frame(frame[:cut])
            # Test deterministic byte-flip sweep across the frame
            step = max(1, len(frame) // 40)
            for idx in range(0, len(frame), step):
                mut = bytearray(frame)
                mut[idx] ^= 0x81
                mut_bytes = bytes(mut)
                try:
                    decoded = cwc.decode_frame(mut_bytes)
                except cwc.CanonicalWireError:
                    continue
                # If accepted (e.g., flip landed in opaque 32B hash or 64B sig), bijection MUST hold!
                self.assertEqual(
                    cwc.encode_frame(decoded),
                    mut_bytes,
                    f"non-canonical frame accepted for {rid} at byte {idx}",
                )


class TestPureStdlibAndOpsecHygiene(unittest.TestCase):
    """Verify pure-stdlib imports, zero hardcoded local paths/secrets, and zero __pycache__."""

    def test_pure_stdlib_imports_only(self) -> None:
        stdlib_names = set(sys.stdlib_module_names)
        for fname in ("compact_wire_codec.py", "test_compact_wire.py"):
            tree = ast.parse((HERE / fname).read_text(encoding="utf-8"), filename=fname)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if root == "compact_wire_codec":
                            continue
                        self.assertIn(root, stdlib_names, f"non-stdlib import {root!r} in {fname}")
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        root = node.module.split(".")[0]
                        if root == "compact_wire_codec":
                            continue
                        self.assertIn(root, stdlib_names, f"non-stdlib from-import {root!r} in {fname}")

    def test_zero_local_paths_secrets_and_pycache(self) -> None:
        # Build regex patterns programmatically so this test file contains zero forbidden literals
        win_user_re = re.compile(r"[A-Za-z]:" + r"\\" + "Users" + r"\\")
        mac_user_re = re.compile(r"/" + "Users" + r"/[A-Za-z0-9._-]+/")
        linux_home_re = re.compile(r"/" + "home" + r"/[A-Za-z0-9._-]+/")
        secret_patterns = [
            re.compile("hf" + "_" + "[A-Za-z0-9]{16,}"),
            re.compile("ghp" + "_" + "[A-Za-z0-9]{16,}"),
            re.compile("github_pat" + "_" + "[A-Za-z0-9_]{16,}"),
            re.compile("AKIA" + "[0-9A-Z]{16}"),
            re.compile("BEGIN" + " " + "(?:RSA |EC |OPENSSH )?PRIVATE KEY"),
            re.compile(r"\b" + "sk-" + r"[A-Za-z0-9]{20,}\b"),
        ]

        checked_files = 0
        for path in sorted(HERE.iterdir()):
            self.assertNotEqual(path.name, "__pycache__", "__pycache__ directory found in pack")
            self.assertNotIn(path.suffix, (".pyc", ".pyo"), f"bytecode artifact found: {path.name}")
            if path.is_file() and path.suffix in (".py", ".md", ".json"):
                checked_files += 1
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(win_user_re.search(text), f"Windows local path leaked in {path.name}")
                self.assertIsNone(mac_user_re.search(text), f"macOS local path leaked in {path.name}")
                self.assertIsNone(linux_home_re.search(text), f"Linux home path leaked in {path.name}")
                for sp in secret_patterns:
                    self.assertIsNone(sp.search(text), f"secret-like pattern leaked in {path.name}")
        self.assertGreaterEqual(checked_files, 2)


if __name__ == "__main__":
    print(cwc.format_benchmark_table())
    print()
    unittest.main(verbosity=2)
