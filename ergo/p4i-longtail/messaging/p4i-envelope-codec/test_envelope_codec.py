#!/usr/bin/env python3
"""Comprehensive Verification & Adversarial Fuzz Suite for `envelope_codec.py`.

Verifies:
  1. Strict 9-module crypto poison subprocess (`hashlib`/`_hashlib`/`_sha256`/
     `_sha512`/`_sha3`/`_blake2`/`_md5`/`_sha1`/`hmac` all set to `None`) with
     official FIPS 180-4 SHA-256 vectors (<=120B & >120B) and all 8 `p4i/v2` ops
     computing `envelope_sha256` strictly in `model-qwencoin-circuits.safetensors`.
  2. Minimal LEB128 u64 & ZigZag i64 VarInt round-trip + rejection of non-minimal/overflow.
  3. Deterministic lossless round-trip & canonical bijection across ALL 8 `p4i/v2` ops
     (`job`, `commit`, `reveal`, `reexec`, `dispute_step`, `settle`, `slash`, `provider`)
     for both default-elided and custom variants in compact binary (`P4I2`) AND canonical JSON.
  4. Weight-resident `sha256.*` ablation break proof (`ablate="round"` breaks all 8 digests).
  5. Exact BIP-141 / BIP-341 Taproot witness vByte & fee savings math + 8-op CLI benchmark.
  6. Extensive adversarial fuzzing: bad magic, wrong version, unknown op, reserved bits,
     non-canonical defaults, non-zero Merkle padding bits, truncation at every offset,
     trailing/interior garbage, oversized frames/fields/collections, invalid UTF-8,
     consensus invariant violations, single-byte mutation bijection sweep, and 500 random frames.
  7. AST zero-crypto-import check and zero `__pycache__` hygiene check.
"""
from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import envelope_codec as ec  # noqa: E402

POISONED_CRYPTO_MODULES: tuple[str, ...] = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)


def _det_bytes(length: int, seed: int) -> bytes:
    """Deterministic non-secret test bytes."""
    return bytes(((seed * 59 + i * 31 + 13) & 0xFF) for i in range(length))


class TestCryptoPoisonAndWeights(unittest.TestCase):
    """Verify strict 9-module crypto poisoning & weight-resident SHA-256 execution."""

    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        script = f"""
import json, sys
POISON = {POISONED_CRYPTO_MODULES!r}
for m in POISON:
    sys.modules[m] = None

sys.path.insert(0, {str(HERE)!r})
import envelope_codec as ec

loaded = [m for m in POISON if sys.modules.get(m) is not None]
assert loaded == [], f"Unexpected crypto modules loaded: {{loaded}}"

with ec.WeightSha256Engine() as eng:
    info = eng.shard_info()
    assert info["tensor_count"] == ec.CANONICAL_SHARD_TENSORS
    assert info["file_size_bytes"] == ec.CANONICAL_SHARD_BYTES

    # Official FIPS 180-4 test vectors strictly in sha256.* sparse weights
    assert eng.sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert eng.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert eng.sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == (
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    )
    # Multi-block (>120B) FIPS 180-4 vector strictly via sha256.{{iv,schedule,round,feed}}
    assert eng.sha256_hex(b"a" * 200) == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

    intact_hashes = {{}}
    for name, env in ec.build_reference_envelopes():
        raw_bin = ec.encode_binary(env)
        raw_json = ec.encode_json(env)
        d_bin = ec.decode_binary(raw_bin)
        d_json = ec.decode_json(raw_json, strict_canonical=True)
        assert d_bin == env and d_json == env
        h_bin = ec.compute_envelope_sha256_hex(eng, d_bin)
        h_json = ec.compute_envelope_sha256_hex(eng, d_json)
        assert h_bin == h_json and len(h_bin) == 64
        assert ec.verify_envelope_sha256(eng, raw_bin, h_bin) is True
        assert ec.verify_envelope_sha256(eng, raw_json, h_bin) is True
        intact_hashes[name] = h_bin

    assert eng.sha256_block_calls > 20

# Ablation proof: ablating sha256.round breaks every envelope_sha256
with ec.WeightSha256Engine(ablate="round") as ab_eng:
    for name, env in ec.build_reference_envelopes():
        ab_h = ec.compute_envelope_sha256_hex(ab_eng, env)
        assert ab_h != intact_hashes[name], f"ablate=round did not change digest for {{name}}"

loaded_after = [m for m in POISON if sys.modules.get(m) is not None]
assert loaded_after == [], f"Crypto modules loaded during execution: {{loaded_after}}"
print(json.dumps({{"ok": True, "loaded_crypto_modules": loaded_after, "ops": len(intact_hashes)}}))
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"9-module crypto poison subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertTrue(res["ok"])
        self.assertEqual(res["loaded_crypto_modules"], [])
        self.assertEqual(res["ops"], 8)


class TestVarIntStrictness(unittest.TestCase):
    """Verify canonical minimal LEB128 u64 & ZigZag i64 codecs."""

    def test_uvarint_boundaries(self) -> None:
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
            (ec.U64_MAX, 10),
        ]
        for val, exp_len in cases:
            enc = ec.encode_uvarint(val)
            self.assertEqual(len(enc), exp_len)
            dec, pos = ec.decode_uvarint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(pos, exp_len)

    def test_svarint_boundaries(self) -> None:
        for val in (0, -1, 1, -2, 2, -64, 63, 64, -65, 10_000, -10_000, -(1 << 63), (1 << 63) - 1):
            enc = ec.encode_svarint(val)
            dec, pos = ec.decode_svarint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(pos, len(enc))

    def test_uvarint_rejects_non_minimal_overflow_and_truncation(self) -> None:
        for bad in (b"\x80\x00", b"\x81\x00", b"\x80\x80\x00", b"\xff" * 9 + b"\x00"):
            with self.assertRaises(ec.NonMinimalVarIntError):
                ec.decode_uvarint(bad, 0)
        for over in (b"\xff" * 9 + b"\x02", b"\x80" * 9 + b"\x80\x01"):
            with self.assertRaises(ec.VarIntOverflowError):
                ec.decode_uvarint(over, 0)
        for trunc in (b"", b"\x80", b"\x81\x82"):
            with self.assertRaises(ec.TruncatedFrameError):
                ec.decode_uvarint(trunc, 0)


class TestAllEightOpsLosslessRoundTrip(unittest.TestCase):
    """Verify deterministic lossless binary + JSON round-trips and weight digest parity for all 8 ops."""

    engine: ec.WeightSha256Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = ec.WeightSha256Engine()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    def _assert_full_parity(self, env: ec.P4IEnvelope) -> bytes:
        bin_frame = ec.encode_binary(env)
        self.assertTrue(bin_frame.startswith(ec.P4I2_MAGIC))
        dec_bin = ec.decode_binary(bin_frame)
        self.assertEqual(dec_bin, env)
        self.assertEqual(ec.encode_binary(dec_bin), bin_frame)

        json_bytes = ec.encode_json(env)
        dec_json = ec.decode_json(json_bytes, strict_canonical=True)
        self.assertEqual(dec_json, env)
        self.assertEqual(ec.encode_json(dec_json), json_bytes)

        graph_txt = ec.encode_graph_text(env)
        self.assertTrue(graph_txt.startswith(ec.GRAPH_TEXT_PREFIX))
        self.assertEqual(ec.decode_graph_text(graph_txt, strict_canonical=True), env)

        fmt_b, auto_b = ec.decode_any(bin_frame)
        fmt_j, auto_j = ec.decode_any(json_bytes)
        fmt_g, auto_g = ec.decode_any(graph_txt)
        self.assertEqual((fmt_b, auto_b), ("binary", env))
        self.assertEqual((fmt_j, auto_j), ("json", env))
        self.assertEqual((fmt_g, auto_g), ("json", env))

        # Weight-resident format-invariant envelope_sha256
        h_bin = ec.compute_envelope_sha256(self.engine, dec_bin)
        h_json = ec.compute_envelope_sha256(self.engine, dec_json)
        self.assertEqual(len(h_bin), 32)
        self.assertEqual(h_bin, h_json)
        self.assertTrue(ec.verify_envelope_sha256(self.engine, bin_frame, h_bin.hex()))
        self.assertTrue(ec.verify_envelope_sha256(self.engine, json_bytes, h_bin.hex()))
        flipped = f"{(h_bin[0] ^ 0x01):02x}" + h_bin[1:].hex()
        self.assertFalse(ec.verify_envelope_sha256(self.engine, bin_frame, flipped))

        # Signature independence of envelope_sha256 vs wire_sha256 sensitivity
        unsigned = replace(env, sig_bip340=None)
        self.assertEqual(
            ec.compute_envelope_sha256(self.engine, unsigned),
            h_bin,
        )
        sig_dig = ec.compute_signing_digest(self.engine, env)
        self.assertEqual(len(sig_dig), 32)
        self.assertEqual(sig_dig, ec.compute_signing_digest(self.engine, unsigned))

        if env.sig_bip340 is not None:
            w_signed = ec.compute_wire_sha256(self.engine, bin_frame)
            w_unsigned = ec.compute_wire_sha256(self.engine, ec.encode_binary(unsigned))
            self.assertNotEqual(w_signed, w_unsigned)
        return bin_frame

    def test_all_reference_8_ops(self) -> None:
        refs = ec.build_reference_envelopes()
        self.assertEqual(tuple(name for name, _ in refs), ec.ALL_P4I_V2_OPS)
        for _, env in refs:
            self._assert_full_parity(env)

    def test_op_01_job_custom_flags_and_parent(self) -> None:
        custom_job = ec.JobEnvelope(
            job_id=_det_bytes(32, 101),
            buyer_pubkey=_det_bytes(32, 102),
            advertised_model_id="qwen/Qwen3.5-9B-FP8-λ",
            model_weights_sha256=_det_bytes(32, 103),
            chat_template_sha256=_det_bytes(32, 104),
            context_sha256=_det_bytes(32, 105),
            anchor_block_height=999_999,
            anchor_block_hash=_det_bytes(32, 106),
            max_tokens=4096,
            seed=1337,
            temperature_milli=700,
            top_k=40,
            bounty_sats=25_000,
            verifier_bounty_sats=5_000,
            min_reexec_verifiers=3,
            commit_deadline_blocks=10,
            reveal_deadline_blocks=12,
            challenge_window_blocks=36,
            eps_tie_milli=150,
            timestamp=1_765_100_000,
            parent_inscription=f"{_det_bytes(32, 107).hex()}i7",
            sig_bip340=None,
        )
        self._assert_full_parity(custom_job)

    def test_op_02_commit_all_roles_and_custom_bond(self) -> None:
        for idx, role in enumerate(ec.PEER_ROLES):
            env = ec.CommitEnvelope(
                job_id=_det_bytes(32, 110),
                committer_pubkey=_det_bytes(32, 111 + idx),
                role=role,
                commitment_sha256=_det_bytes(32, 115),
                vrf_ticket_sha256=_det_bytes(32, 116),
                model_weights_sha256=_det_bytes(32, 117),
                chat_template_sha256=_det_bytes(32, 118),
                reveal_bond_sats=ec.DEFAULT_BOND_SATS if idx == 0 else 250_000 + idx,
                anchor_block_height=50_000 + idx,
                timestamp=1_765_100_010 + idx,
                sig_bip340=_det_bytes(64, 120 + idx) if idx % 2 == 0 else None,
            )
            self._assert_full_parity(env)

    def test_op_03_reveal_empty_and_unicode_preview(self) -> None:
        empty_prev = ec.RevealEnvelope(
            job_id=_det_bytes(32, 130),
            committer_pubkey=_det_bytes(32, 131),
            role="verifier",
            salt=_det_bytes(32, 132),
            output_sha256=_det_bytes(32, 133),
            logprob_root=_det_bytes(32, 134),
            tool_transcript_root=_det_bytes(32, 135),
            prefix_merkle_root=_det_bytes(32, 136),
            token_count=2048,
            output_preview="",
            timestamp=1_765_100_020,
        )
        uni_prev = replace(empty_prev, output_preview="Consensus verified ✓ — café 日本語", sig_bip340=_det_bytes(64, 137))
        b_empty = self._assert_full_parity(empty_prev)
        b_uni = self._assert_full_parity(uni_prev)
        self.assertGreater(len(b_uni), len(b_empty))

    def test_op_04_reexec_match_and_mismatch_variants(self) -> None:
        # Logprob margin tie-flip MATCH with non-zero gap & divergent index
        lp_match = ec.ReexecEnvelope(
            job_id=_det_bytes(32, 140),
            claim_envelope_sha256=_det_bytes(32, 141),
            worker_pubkey=_det_bytes(32, 142),
            verifier_pubkey=_det_bytes(32, 143),
            model_weights_sha256=_det_bytes(32, 144),
            chat_template_sha256=_det_bytes(32, 145),
            verifier_output_sha256=_det_bytes(32, 146),
            verdict="MATCH",
            match_mode="logprob_margin",
            match_ratio_bps=9_850,
            max_logprob_gap_milli=115,
            first_divergent_index=77,
            timestamp=1_765_100_030,
        )
        mismatch = replace(
            lp_match,
            verdict="MISMATCH",
            match_mode="bisection_mismatch",
            match_ratio_bps=1_200,
            max_logprob_gap_milli=4_100,
            first_divergent_index=12,
            sig_bip340=_det_bytes(64, 147),
        )
        self._assert_full_parity(lp_match)
        self._assert_full_parity(mismatch)

    def test_op_05_dispute_step_merkle_depths_0_1_9_and_empty_text(self) -> None:
        for depth in (0, 1, 9):
            dirs = tuple("right" if (i % 2 == 0) else "left" for i in range(depth))
            sibs = tuple(_det_bytes(32, 150 + i) for i in range(depth))
            env = ec.DisputeStepEnvelope(
                job_id=_det_bytes(32, 160),
                claim_envelope_sha256=_det_bytes(32, 161),
                challenger_pubkey=_det_bytes(32, 162),
                worker_pubkey=_det_bytes(32, 163),
                round_index=depth,
                range_lo=0,
                range_hi=4095,
                first_divergent_index=1024,
                prefix_sha256=_det_bytes(32, 164),
                claimed_token_id=42,
                true_top1_token_id=99,
                claimed_token_text="" if depth == 0 else "foo",
                true_top1_token_text="" if depth == 0 else "bar",
                margin_gap_milli=2_900,
                eps_tie_milli=ec.DEFAULT_EPS_TIE_MILLI if depth == 0 else 180,
                merkle_directions=dirs,
                merkle_siblings=sibs,
                timestamp=1_765_100_040 + depth,
            )
            self._assert_full_parity(env)

    def test_op_06_settle_all_verdicts_and_zero_sum(self) -> None:
        # Buyer timeout refund + partial burn, no verifiers, no settlement txid
        refund_env = ec.SettleEnvelope(
            job_id=_det_bytes(32, 170),
            claim_envelope_sha256=_det_bytes(32, 171),
            settler_pubkey=_det_bytes(32, 172),
            worker_pubkey=_det_bytes(32, 173),
            verdict="BUYER_TIMEOUT_REFUNDED",
            escrow_in_sats=5_000,
            worker_payout_sats=0,
            verifier_payout_sats=0,
            buyer_refund_sats=4_900,
            burn_sats=100,
            verifier_pubkeys=(),
            settlement_txid=None,
            timestamp=1_765_100_050,
        )
        self.assertEqual(refund_env.supply_drift, 0)
        self._assert_full_parity(refund_env)

    def test_op_07_slash_custom_quorum_and_all_reasons(self) -> None:
        for idx, reason in enumerate(ec.SLASH_REASONS):
            env = ec.SlashEnvelope(
                job_id=_det_bytes(32, 180),
                dispute_envelope_sha256=_det_bytes(32, 181),
                challenger_pubkey=_det_bytes(32, 182),
                slashed_pubkeys=(_det_bytes(32, 183),),
                reason=reason,
                first_divergent_index=None if idx == 3 else idx * 7,
                escrow_in_sats=2_000,
                slashed_bond_sats=100_000,
                buyer_refund_sats=2_000,
                challenger_bounty_sats=50_000,
                burn_sats=50_000,
                tiebreaker_quorum_yes=2 if idx == 0 else 4,
                tiebreaker_quorum_total=3 if idx == 0 else 5,
                burn_op_return_hash=_det_bytes(32, 184),
                timestamp=1_765_100_060 + idx,
            )
            self.assertEqual(env.supply_drift, 0)
            self._assert_full_parity(env)

    def test_op_08_provider_canonical_shard_elision_vs_custom(self) -> None:
        canonical_p = ec.ProviderEnvelope(
            provider_pubkey=_det_bytes(32, 190),
            model_id="staccs/Inkling-2-Mini-QWork-IQ4",
            model_weights_sha256=_det_bytes(32, 191),
            chat_template_sha256=_det_bytes(32, 192),
            circuits_shard_sha256=ec.CANONICAL_SHARD_SHA256_BYTES,
            birth_lineage_sha256=None,
            dialect="ergo",
            bond_sats=ec.DEFAULT_BOND_SATS,
            quote_sats_per_1k_tok=800,
            max_context_tokens=16_384,
            concurrent_slots=2,
            accepts_reexec=True,
            accepts_tiebreak=False,
            payout_address="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            timestamp=1_765_100_070,
        )
        custom_p = replace(
            canonical_p,
            circuits_shard_sha256=_det_bytes(32, 193),
            birth_lineage_sha256=_det_bytes(32, 194),
            bond_sats=500_000,
            dialect="openai",
            accepts_reexec=False,
            accepts_tiebreak=True,
        )
        b_can = self._assert_full_parity(canonical_p)
        b_cust = self._assert_full_parity(custom_p)
        # Canonical shard + default bond + no lineage saves >= 64 bytes
        self.assertGreaterEqual(len(b_cust) - len(b_can), 64)


class TestTaprootWitnessSizerAndBenchmark(unittest.TestCase):
    """Verify exact BIP-141 / BIP-341 Taproot witness math & 8-op savings benchmark."""

    def test_script_push_and_520b_chunking_boundaries(self) -> None:
        self.assertEqual(ec.script_push_len(0), 1)
        self.assertEqual(ec.script_push_len(75), 76)
        self.assertEqual(ec.script_push_len(76), 78)  # OP_PUSHDATA1
        self.assertEqual(ec.script_push_len(255), 257)
        self.assertEqual(ec.script_push_len(256), 259)  # OP_PUSHDATA2
        self.assertEqual(ec.script_push_len(520), 523)

        self.assertEqual(ec.script_chunked_payload_bytes(0), 0)
        self.assertEqual(ec.script_chunked_payload_bytes(520), 523)
        # 521 bytes splits into 520B (523B push) + 1B (2B push) = 525B
        self.assertEqual(ec.script_chunked_payload_bytes(521), 525)
        self.assertEqual(ec.script_chunked_payload_bytes(1040), 1046)

    def test_merkle_depth_adds_exact_32_witness_bytes(self) -> None:
        m0 = ec.estimate_taproot_witness_vsize(300, content_type=ec.CONTENT_TYPE_P4I2, merkle_depth=0)
        m2 = ec.estimate_taproot_witness_vsize(300, content_type=ec.CONTENT_TYPE_P4I2, merkle_depth=2)
        self.assertEqual(m2.witness_bytes - m0.witness_bytes, 64)
        self.assertEqual(m2.weight_units - m0.weight_units, 64)
        self.assertEqual(m2.reveal_vsize - m0.reveal_vsize, 16)
        self.assertEqual(m2.fee_sats(25), m2.reveal_vsize * 25)

    def test_8_op_benchmark_and_cli(self) -> None:
        with ec.WeightSha256Engine() as eng:
            report = ec.benchmark_all_ops(engine=eng)
        self.assertEqual(report["ops_count"], 8)
        self.assertTrue(report["in_weights_sha256"])
        agg = report["aggregate"]
        self.assertTrue(agg["all_roundtrips_exact"])
        self.assertGreater(agg["total_bytes_saved"], 5_000)
        self.assertGreaterEqual(agg["aggregate_ratio_x100"], 290)
        self.assertGreater(agg["total_reveal_vsize_saved"], 1_400)
        self.assertEqual(agg["fee_saved_sats_at_20_sat_vb"], agg["total_reveal_vsize_saved"] * 20)
        self.assertEqual(agg["fee_saved_sats_at_50_sat_vb"], agg["total_reveal_vsize_saved"] * 50)
        for row in report["rows"]:
            self.assertTrue(row["roundtrip_exact"])
            self.assertEqual(len(row["envelope_sha256"]), 64)
            self.assertGreater(row["bytes_saved"], 400)
            self.assertGreater(row["reveal_vsize_saved"], 100)
            self.assertGreaterEqual(row["ratio_x100"], 240)

        md = ec.format_benchmark_markdown(report)
        for op in ec.ALL_P4I_V2_OPS:
            self.assertIn(f"`{op}`", md)

        # CLI --json smoke check (fast with --no-weights)
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "envelope_codec.py"), "--json", "--no-weights"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_rep = json.loads(proc.stdout)
        self.assertEqual(cli_rep["ops_count"], 8)
        self.assertTrue(cli_rep["aggregate"]["all_roundtrips_exact"])


class TestAdversarialFuzzRejections(unittest.TestCase):
    """Verify strict rejection of malformed, truncated, oversized, non-canonical, and fuzzed frames."""

    def test_header_magic_version_op_and_reserved_flags(self) -> None:
        ref = dict(ec.build_reference_envelopes())
        job_bin = ec.encode_binary(ref["job"])

        # 1. Bad magic
        with self.assertRaises(ec.BadMagicError):
            ec.decode_binary(b"P4I1" + job_bin[4:])
        with self.assertRaises(ec.BadMagicError):
            ec.decode_binary(b"XXXX\x02\x01\x00\x00")

        # 2. Unsupported version
        for bad_ver in (0, 1, 3, 255):
            with self.assertRaises(ec.UnsupportedVersionError):
                ec.decode_binary(b"P4I2" + bytes([bad_ver]) + job_bin[5:])

        # 3. Unknown op code
        for bad_op in (0x00, 0x09, 0xFF):
            with self.assertRaises(ec.UnknownOpError):
                ec.decode_binary(b"P4I2\x02" + bytes([bad_op]) + job_bin[6:])

        # 4. Reserved common_flags bits
        for bit in (0x04, 0x08, 0x10, 0x20, 0x40, 0x80):
            mut = bytearray(job_bin)
            mut[6] |= bit
            with self.assertRaises(ec.ReservedBitError):
                ec.decode_binary(bytes(mut))

        # 5. Reserved op_flags bits on every op that has reserved bits
        op_reserved_bits = {
            "job": 0x80,
            "commit": 0x08,
            "reveal": 0x08,
            "reexec": 0x40,
            "dispute_step": 0x08,
            "settle": 0x40,
            "slash": 0x20,
        }
        for name, bit in op_reserved_bits.items():
            env = replace(ref[name], parent_inscription=None)
            raw = bytearray(ec.encode_binary(env))
            # payload starts right after magic(4)+ver(1)+op(1)+cflags(1)+payload_len_varint
            _, p_start = ec.decode_uvarint(raw, 7)
            raw[p_start] |= bit
            with self.assertRaises(ec.ReservedBitError, msg=f"reserved bit accepted for {name}"):
                ec.decode_binary(bytes(raw))

    def test_truncation_every_offset_all_8_ops(self) -> None:
        for name, env in ec.build_reference_envelopes():
            raw = ec.encode_binary(env)
            for cut in range(len(raw)):
                with self.assertRaises(ec.TruncatedFrameError, msg=f"{name} cut={cut}"):
                    ec.decode_binary(raw[:cut])

    def test_trailing_garbage_and_interior_slack_all_8_ops(self) -> None:
        for name, env in ec.build_reference_envelopes():
            raw = ec.encode_binary(env)
            with self.assertRaises(ec.TrailingGarbageError, msg=f"{name} trailing 1B"):
                ec.decode_binary(raw + b"\x00")
            with self.assertRaises(ec.TrailingGarbageError, msg=f"{name} trailing 16B"):
                ec.decode_binary(raw + b"\xaa" * 16)

            # Interior slack byte: increment payload_len by 1 and inject 0x00 before sig (or end)
            p_len, p_start = ec.decode_uvarint(raw, 7)
            has_sig = bool(raw[6] & ec.COMMON_FLAG_HAS_SIG)
            payload = raw[p_start:]
            if has_sig:
                slack_payload = payload[:-64] + b"\x00" + payload[-64:]
            else:
                slack_payload = payload + b"\x00"
            crafted = raw[:7] + ec.encode_uvarint(p_len + 1) + slack_payload
            with self.assertRaises(ec.TrailingGarbageError, msg=f"{name} interior slack"):
                ec.decode_binary(crafted)

    def test_oversized_frames_payloads_json_and_collections(self) -> None:
        # 1. Raw binary frame > MAX_FRAME_BYTES
        with self.assertRaises(ec.OversizedFrameError):
            ec.decode_binary(b"P4I2\x02\x01\x00" + b"\x00" * ec.MAX_FRAME_BYTES)

        # 2. Declared payload_len > MAX_PAYLOAD_BYTES (even in tiny buffer)
        with self.assertRaises(ec.OversizedFrameError):
            ec.decode_binary(b"P4I2\x02\x01\x00" + ec.encode_uvarint(ec.MAX_PAYLOAD_BYTES + 1) + b"\x00")

        # 3. Declared payload_len = U64_MAX
        with self.assertRaises(ec.OversizedFrameError):
            ec.decode_binary(b"P4I2\x02\x01\x00" + ec.encode_uvarint(ec.U64_MAX))

        # 4. Oversized JSON > MAX_JSON_BYTES
        with self.assertRaises(ec.OversizedFrameError):
            ec.decode_json(b"{" + b" " * ec.MAX_JSON_BYTES + b"}")

        # 5. Oversized string fields
        ref = dict(ec.build_reference_envelopes())
        with self.assertRaises(ec.OversizedFrameError):
            replace(ref["job"], advertised_model_id="m" * (ec.MAX_MODEL_ID_BYTES + 1))
        with self.assertRaises(ec.OversizedFrameError):
            replace(ref["reveal"], output_preview="x" * (ec.MAX_OUTPUT_PREVIEW_BYTES + 1))

        # 6. Oversized collections (Merkle depth, verifier_pubkeys, slashed_pubkeys)
        with self.assertRaises(ec.OversizedFrameError):
            replace(
                ref["dispute_step"],
                merkle_directions=("left",) * (ec.MAX_MERKLE_DEPTH + 1),
                merkle_siblings=tuple(_det_bytes(32, i) for i in range(ec.MAX_MERKLE_DEPTH + 1)),
            )
        with self.assertRaises(ec.OversizedFrameError):
            replace(
                ref["settle"],
                verifier_pubkeys=tuple(_det_bytes(32, 200 + i) for i in range(ec.MAX_VERIFIER_PUBKEYS + 1)),
            )
        with self.assertRaises(ec.OversizedFrameError):
            replace(
                ref["slash"],
                slashed_pubkeys=tuple(_det_bytes(32, 250 + i) for i in range(ec.MAX_SLASHED_PUBKEYS + 1)),
            )

    def test_non_canonical_defaults_and_merkle_bitmap_padding(self) -> None:
        ref = dict(ec.build_reference_envelopes())

        # 1. Explicit canonical circuits_shard_sha256 under CUSTOM_SHARD flag in provider
        prov = replace(ref["provider"], parent_inscription=None, sig_bip340=None)
        raw_p = bytearray(ec.encode_binary(prov))
        _, p_start = ec.decode_uvarint(raw_p, 7)
        # Re-craft with CUSTOM_SHARD bit set and canonical 32B hash inserted after chat_template_sha256
        flags = raw_p[p_start] | ec.PROVIDER_FLAG_CUSTOM_SHARD
        # Offset in provider payload: 1(flags) + 32(pk) + len(model_id_enc) + 32(w) + 32(t)
        m_enc = ec._encode_utf8(prov.model_id, max_bytes=ec.MAX_MODEL_ID_BYTES)
        ins_off = 1 + 32 + len(m_enc) + 32 + 32
        body = bytearray(raw_p[p_start:])
        body[0] = flags
        crafted_body = bytes(body[:ins_off]) + ec.CANONICAL_SHARD_SHA256_BYTES + bytes(body[ins_off:])
        crafted = raw_p[:7] + ec.encode_uvarint(len(crafted_body)) + crafted_body
        with self.assertRaises(ec.NonCanonicalEncodingError):
            ec.decode_binary(bytes(crafted))

        # 2. Non-zero padding bits in Merkle direction bitmap (depth=3 -> upper 5 bits must be 0)
        disp = replace(
            ref["dispute_step"],
            merkle_directions=("left", "right", "left"),
            merkle_siblings=tuple(_det_bytes(32, 300 + i) for i in range(3)),
            parent_inscription=None,
            sig_bip340=None,
        )
        raw_d = bytearray(ec.encode_binary(disp))
        # Find bitmap byte: right before the 3*32B siblings + timestamp varint
        ts_len = len(ec.encode_uvarint(disp.timestamp))
        bmap_idx = len(raw_d) - ts_len - (3 * 32) - 1
        raw_d[bmap_idx] |= 0x80  # set unused high padding bit
        with self.assertRaises(ec.ReservedBitError):
            ec.decode_binary(bytes(raw_d))

        # 3. Non-minimal varint in outer payload_len
        job_bin = ec.encode_binary(ref["job"])
        p_len, p_start = ec.decode_uvarint(job_bin, 7)
        non_min_len = ec.encode_uvarint(p_len)
        # Force a trailing 0x00 continuation byte
        bad_len = non_min_len[:-1] + bytes([non_min_len[-1] | 0x80, 0x00])
        with self.assertRaises(ec.NonMinimalVarIntError):
            ec.decode_binary(job_bin[:7] + bad_len + job_bin[p_start:])

        # 4. Invalid UTF-8 inside binary string field
        rev = replace(ref["reveal"], output_preview="abcd", parent_inscription=None, sig_bip340=None)
        raw_r = bytearray(ec.encode_binary(rev))
        idx = raw_r.find(b"abcd")
        self.assertGreater(idx, 0)
        raw_r[idx : idx + 4] = b"\xff\xfe\xfd\xfc"
        with self.assertRaises(ec.InvalidUtf8Error):
            ec.decode_binary(bytes(raw_r))

    def test_consensus_invariants_and_json_strictness(self) -> None:
        ref = dict(ec.build_reference_envelopes())

        # Self-verification forbidden
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["reexec"], verifier_pubkey=ref["reexec"].worker_pubkey)
        # Mismatch requires first_divergent_index
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["reexec"], verdict="MISMATCH", first_divergent_index=None)
        # Dispute bounds & self-challenge
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["dispute_step"], challenger_pubkey=ref["dispute_step"].worker_pubkey)
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["dispute_step"], range_lo=200, range_hi=250, first_divergent_index=100)
        # Zero-sum conservation enforced in settle & slash
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["settle"], worker_payout_sats=ref["settle"].worker_payout_sats + 1)
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["slash"], burn_sats=ref["slash"].burn_sats + 1)
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["slash"], slashed_pubkeys=(ref["slash"].challenger_pubkey,))
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            replace(ref["slash"], tiebreaker_quorum_yes=4, tiebreaker_quorum_total=3)

        # JSON rejections
        job_json = ec.encode_json(ref["job"])
        with self.assertRaises(ec.InvalidUtf8Error):
            ec.decode_json(b"\xff\xfe")
        with self.assertRaises(ec.TruncatedFrameError):
            ec.decode_json(b"")
        with self.assertRaises(ec.UnsupportedVersionError):
            ec.decode_json(job_json.replace(b'"p4i/v2"', b'"p4i/v1"'))
        with self.assertRaises(ec.UnknownOpError):
            ec.decode_json(job_json.replace(b'"op":"job"', b'"op":"bogus"'))
        # Duplicate JSON key
        dup = job_json[:-1] + b',"seed":42}'
        with self.assertRaises(ec.NonCanonicalEncodingError):
            ec.decode_json(dup)
        # Non-canonical pretty-printed JSON rejected under strict_canonical=True
        pretty = json.dumps(ref["job"].to_canonical_dict(), indent=2).encode("utf-8")
        self.assertEqual(ec.decode_json(pretty, strict_canonical=False), ref["job"])
        with self.assertRaises(ec.NonCanonicalEncodingError):
            ec.decode_json(pretty, strict_canonical=True)
        # Uppercase hex rejected
        d = ref["job"].to_canonical_dict()
        d["job_id"] = d["job_id"].upper()
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            ec.decode_json(json.dumps(d))
        # Float or bool rejected where exact int required
        d2 = ref["job"].to_canonical_dict()
        d2["bounty_sats"] = 1000.5
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            ec.decode_json(json.dumps(d2))
        d3 = ref["job"].to_canonical_dict()
        d3["bounty_sats"] = True
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            ec.decode_json(json.dumps(d3))
        # Non-finite JSON constant (NaN) rejected
        with self.assertRaises(ec.InvalidEnvelopeValueError):
            ec.decode_json(job_json.replace(b'"bounty_sats":1000', b'"bounty_sats":NaN'))

    def test_single_byte_mutation_bijection_and_500_random_fuzz_frames(self) -> None:
        # 1. Targeted single-byte mutation sweep across every op:
        #    Every mutated frame MUST either raise P4IWireError OR satisfy exact bijection!
        for name, env in ec.build_reference_envelopes():
            raw = ec.encode_binary(env)
            # Sample header bytes + strided payload bytes so all 8 ops finish in milliseconds
            offsets = sorted(set(range(min(24, len(raw)))) | set(range(0, len(raw), 7)) | {len(raw) - 1})
            for off in offsets:
                mut = bytearray(raw)
                mut[off] ^= 0xFF
                mut_b = bytes(mut)
                try:
                    dec = ec.decode_binary(mut_b)
                except ec.P4IWireError:
                    continue
                self.assertNotEqual(dec, env, f"{name} mutation at {off} decoded equal to original")
                self.assertEqual(
                    ec.encode_binary(dec),
                    mut_b,
                    f"{name} mutation at {off} broke canonical bijection",
                )

        # 2. 500 deterministic pseudo-random malformed frames (zero external RNG deps)
        state = 0x5EED1234
        rejected = 0
        for i in range(500):
            state = (state * 1_664_525 + 1_013_904_223) & 0xFFFFFFFF
            length = state % 256
            buf = bytearray(length)
            for j in range(length):
                state = (state * 1_664_525 + 1_013_904_223) & 0xFFFFFFFF
                buf[j] = (state >> 24) & 0xFF
            if i % 3 == 0 and length >= 8:
                # Force valid magic/version/op prefix to exercise deep payload parser fuzzing
                buf[0:4] = ec.P4I2_MAGIC
                buf[4] = ec.WIRE_VERSION
                buf[5] = (i % 8) + 1
                buf[6] = buf[6] & 0x03
            try:
                dec = ec.decode_binary(bytes(buf))
                # In the astronomically unlikely event random bytes form a valid frame, bijection must hold
                self.assertEqual(ec.encode_binary(dec), bytes(buf))
            except ec.P4IWireError:
                rejected += 1
        self.assertGreaterEqual(rejected, 495)


class TestAstAndHygieneAudit(unittest.TestCase):
    """Verify zero forbidden crypto imports in AST and zero __pycache__ artifacts."""

    def test_ast_zero_forbidden_crypto_imports(self) -> None:
        forbidden = set(POISONED_CRYPTO_MODULES)
        for fname in ("envelope_codec.py", "test_envelope_codec.py"):
            src = (HERE / fname).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=fname)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, forbidden, f"Forbidden import {root!r} in {fname}")
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        root = node.module.split(".")[0]
                        self.assertNotIn(root, forbidden, f"Forbidden import from {root!r} in {fname}")

    def test_zero_pycache_artifacts(self) -> None:
        pycaches = list(HERE.rglob("__pycache__"))
        pycs = list(HERE.rglob("*.pyc"))
        self.assertEqual(pycaches, [], f"Found __pycache__: {pycaches}")
        self.assertEqual(pycs, [], f"Found .pyc files: {pycs}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
