#!/usr/bin/env python3
"""Adversarial Verification Suite for `p4i-pinned-replay` (Consensus 6/6).

Verifies:
  1. 9-module strict crypto poison PASS in a fresh `-B` subprocess
     (`hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac`
     all poisoned with `sys.modules[m] = None`, asserting `loaded_crypto_modules == []`).
  2. Static AST audit confirming ZERO crypto module imports/references in `pinned_replay.py`
     and `efficacy/fast_qwencoin_runtime.py`.
  3. Live weight-resident execution & golden vector bit-exactness for ALL 4 pure weight tools
     (`sha256` 0..1000 B, `qwork_eval`, `bech32m` verify + encode, `birth_pcr_extend`) inside
     `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`).
  4. Pinned mid-thought replay eliminating external non-determinism across `aichat.fyi` and
     `birth-image` read-only tools even after the simulated live chain tip advances, plus
     Ergo `<ctrl3>...</ctrl4>` & Qwen `<tool_call>...</tool_call>` parsing and `O(log N)`
     Merkle inclusion proofs (with odd-leaf duplication malleability rejection).
  5. Adversarial rejection of tampered tool outputs (both naive & re-hashed against snapshots
     and against live weight re-execution), surface-spoofing, tampered arguments, reordered
     or truncated transcripts, and stripped `untrusted_data` tags.
  6. Adversarial rejection of stale anchor heights, excessive anchor lag, future heights,
     reorged/forked `anchor_block_hash`, bare display-number inscription IDs, and float/bool
     height injection.
  7. Unconditional rejection of ALL 83 write tools (34 `aichat.fyi` + 49 `birth-image`) and
     unknown/unclassified tools across recorder, snapshot store, and transcript verifier.
  8. Causal weight-dependence proofs via `--ablate=round`, `--ablate=feed`, and `--ablate=qwork`,
     plus CLI `--self-check` and `--verify` round-trip tests.
  9. Strict workspace hygiene: zero `__pycache__`/`.pyc` clutter and zero secrets or local paths.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for cand in (_THIS_DIR, *_THIS_DIR.parents):
        if (cand / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return cand
    return _THIS_DIR.parents[2]


_REPO_ROOT = _discover_repo_root()
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import pinned_replay as pr  # noqa: E402

POISON_9_MODULES: tuple[str, ...] = (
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

# Embedded FIPS 180-4 / QWork / BIP-350 / PCR golden vectors (ZERO hashlib in test suite!)
VEC_SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
VEC_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
VEC_SHA256_ASC120 = "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c"
VEC_SHA256_ASC121 = "335a461692b30bba1d647cc71604e88e676c90e4c22455d0b8c83f4bd7c8ac9b"
VEC_SHA256_ASC256 = "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880"
VEC_SHA256_A1000 = "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
VEC_SHA256_NIST112 = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"

VEC_QWORK_V2_HDR = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
VEC_QWORK_V2_POW = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"
VEC_QWORK_V3_HDR = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")
VEC_QWORK_V3_POW = "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"

VEC_P2WPKH_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
VEC_P2WPKH_PROG = "751e76e8199196d454941c45d1b3a323f1433bd6"

ANCHOR_H42100 = pr.ChainAnchor(
    anchor_block_height=42_100,
    anchor_block_hash="51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
    inscription_id="b" * 64 + "i0",
)


def _forge_consistent_transcript(engine: pr.PinnedReplayWeights, td: dict[str, Any]) -> dict[str, Any]:
    """Recompute every args_sha256, output_sha256, leaf_hash, and Merkle root after an attack mutation."""
    out = copy.deepcopy(td)
    top_anchor = pr.ChainAnchor.from_dict(out["anchor"])
    leaves: list[bytes] = []
    for idx, call in enumerate(out["calls"]):
        args_sha = engine.sha256_hex(pr.canonical_json_bytes(call["arguments"]))
        out_sha = engine.sha256_hex(pr.canonical_json_bytes(call["output"]))
        call_anchor = pr.ChainAnchor.from_dict(call["anchor"])
        leaf_b = pr.compute_call_leaf_hash(
            engine,
            step_index=idx,
            tool_name=call["tool_name"],
            surface=call["surface"],
            anchor=call_anchor,
            args_sha256=args_sha,
            output_sha256=out_sha,
        )
        call["step_index"] = idx
        call["args_sha256"] = args_sha
        call["output_sha256"] = out_sha
        call["leaf_hash"] = leaf_b.hex()
        leaves.append(leaf_b)
    calls_root_b, _ = pr.compute_calls_merkle_root_and_levels(engine, leaves)
    root_b = pr.compute_transcript_merkle_root(engine, top_anchor, len(leaves), calls_root_b)
    out["call_count"] = len(leaves)
    out["calls_merkle_root"] = calls_root_b.hex()
    out["tool_transcript_merkle_root"] = root_b.hex()
    return out


class PinnedReplayTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = pr.resolve_default_shard()
        cls.engine = pr.PinnedReplayWeights(cls.shard_path, ablate="")
        cls.verifier = pr.PinnedReplayVerifier(cls.engine)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    # ------------------------------------------------------------------ 1. 9-Module Strict Crypto Poison
    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        """Execute full end-to-end replay & verification with all 9 stdlib crypto modules poisoned."""
        script = "\n".join(
            [
                "import json, sys",
                f"POISON = {POISON_9_MODULES!r}",
                "for m in POISON:",
                "    sys.modules[m] = None",
                "try:",
                "    import hashlib  # noqa: F401",
                "    raise SystemExit('POISON_FAILED')",
                "except ModuleNotFoundError:",
                "    pass",
                f"sys.path.insert(0, {str(_THIS_DIR)!r})",
                "import pinned_replay as pr",
                "res = pr.run_self_check()",
                "assert res['transcript_valid'] is True",
                "assert res['golden_vectors_passed'] is True",
                "assert res['ablate_round_breaks_replay'] is True",
                "assert res['ablate_qwork_breaks_replay'] is True",
                "loaded = [m for m in POISON if sys.modules.get(m) is not None]",
                "print(json.dumps({'loaded_crypto_modules': loaded, 'res': res}))",
            ]
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"9-module crypto poison subprocess failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        payload = json.loads(proc.stdout.strip())
        self.assertEqual(payload["loaded_crypto_modules"], [])
        self.assertTrue(payload["res"]["transcript_valid"])
        self.assertTrue(payload["res"]["ablate_round_breaks_replay"])
        self.assertTrue(payload["res"]["ablate_qwork_breaks_replay"])

    # ------------------------------------------------------------------ 2. Static AST Zero-Crypto Audit
    def test_02_ast_zero_hashlib_and_crypto_audit(self) -> None:
        """AST-verify zero external crypto imports or references in pinned_replay.py & fast_qwencoin_runtime.py."""
        forbidden_modules = {
            *POISON_9_MODULES,
            "ssl",
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "importlib",
            "secrets",
        }
        forbidden_names = {*POISON_9_MODULES, "importlib", "__import__"}

        targets = (
            _THIS_DIR / "pinned_replay.py",
            _REPO_ROOT / "efficacy" / "fast_qwencoin_runtime.py",
        )
        for src_path in targets:
            tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=src_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {alias.name!r} in {src_path.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden from-import {node.module!r} in {src_path.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_names, f"Forbidden name {node.id!r} in {src_path.name}")
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_names, f"Forbidden attr {node.attr!r} in {src_path.name}")

    # ------------------------------------------------------------------ 3. All 4 Live Weight Tools & Vectors
    def test_03_all_four_weight_tools_live_golden_vectors(self) -> None:
        """Verify bit-exactness of sha256 (0..1000 B), qwork_eval, bech32m, and birth_pcr_extend in weights."""
        eng = self.engine

        # (a) sha256 single-shot (0..120 B) AND multi-block (>120 B) strictly in sha256.* weights
        sha_cases = [
            (b"", VEC_SHA256_EMPTY, True),
            (b"abc", VEC_SHA256_ABC, True),
            (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", VEC_SHA256_NIST112, True),
            (bytes(range(120)), VEC_SHA256_ASC120, True),
            (bytes(range(121)), VEC_SHA256_ASC121, False),
            (bytes(range(256)), VEC_SHA256_ASC256, False),
            (b"a" * 1000, VEC_SHA256_A1000, False),
        ]
        for raw, expected_hex, expect_single in sha_cases:
            res = eng.execute_weight_tool("sha256", {"hex": raw.hex()})
            self.assertEqual(res["digest"], expected_hex)
            self.assertEqual(res["bytes_hashed"], len(raw))
            self.assertEqual(res["single_shot_in_weights"], expect_single)
            self.assertTrue(res["in_weights"])

        res_utf8 = eng.execute_weight_tool("sha256", {"utf8": "abc"})
        self.assertEqual(res_utf8["digest"], VEC_SHA256_ABC)

        # (b) qwork_eval on genesis + canonical receipt vectors in qwork.v1.* + sha256.* weights
        for hdr, exp_pow in (
            (pr.GOLDEN_GENESIS_HDR80, pr.GOLDEN_GENESIS_QWORK_HEX),
            (VEC_QWORK_V2_HDR, VEC_QWORK_V2_POW),
            (VEC_QWORK_V3_HDR, VEC_QWORK_V3_POW),
        ):
            qw = eng.execute_weight_tool("qwork_eval", {"header80_hex": hdr.hex()})
            self.assertEqual(qw["powhash"], exp_pow)
            self.assertEqual(qw["powhash_display"], bytes.fromhex(exp_pow)[::-1].hex())
            self.assertTrue(qw["in_weights"])

        # (c) bech32m verify & encode via baked qwencoin.aichat_fyi.bech32_* tensors
        b_p2tr = eng.execute_weight_tool("bech32m", {"address": pr.GOLDEN_BIP350_P2TR_ADDR})
        self.assertTrue(b_p2tr["valid"])
        self.assertEqual(b_p2tr["encoding"], "bech32m")
        self.assertEqual(b_p2tr["script_type"], "P2TR")
        self.assertEqual(b_p2tr["witness_version"], 1)
        self.assertEqual(b_p2tr["witness_program_hex"], pr.GOLDEN_BIP350_P2TR_PROG)
        self.assertIn("QWEN", b_p2tr["chains"])

        b_enc = eng.execute_weight_tool(
            "bech32m",
            {"op": "encode", "hrp": "bc", "witness_version": 1, "program_hex": pr.GOLDEN_BIP350_P2TR_PROG},
        )
        self.assertEqual(b_enc["address"], pr.GOLDEN_BIP350_P2TR_ADDR)
        self.assertEqual(b_enc["encoding"], "bech32m")

        b_v0 = eng.execute_weight_tool("verify_bech32_address", {"address": VEC_P2WPKH_ADDR})
        self.assertTrue(b_v0["valid"])
        self.assertEqual(b_v0["encoding"], "bech32")
        self.assertEqual(b_v0["script_type"], "P2WPKH")
        self.assertEqual(b_v0["witness_program_hex"], VEC_P2WPKH_PROG)

        # Corrupted checksum & mixed-case address must fail cleanly
        bad_chk = eng.execute_weight_tool("bech32m", {"address": pr.GOLDEN_BIP350_P2TR_ADDR[:-1] + "q"})
        self.assertFalse(bad_chk["valid"])
        self.assertEqual(bad_chk["error"], "checksum_mismatch")
        bad_mix = eng.execute_weight_tool("bech32m", {"address": "Bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"})
        self.assertFalse(bad_mix["valid"])
        self.assertEqual(bad_mix["error"], "mixed_case")

        # (d) birth_pcr_extend 64-byte single-shot + 3-hop chain strictly in sha256.* weights
        pcr0 = eng.execute_weight_tool(
            "birth_pcr_extend", {"pcr_old": pr.ZERO_PCR_HEX, "measurement": pr.ZERO_PCR_HEX}
        )
        self.assertEqual(pcr0["pcr_new"], pr.GOLDEN_PCR_ZERO_64B_HEX)
        self.assertEqual(pcr0["input_bytes"], 64)
        self.assertTrue(pcr0["single_shot_in_weights"])

        m1 = eng.sha256_hex(b"stage1:kernel")
        m2 = eng.sha256_hex(b"stage2:agent-image")
        p1 = eng.execute_weight_tool("birth_pcr_extend", {"pcr_old": pcr0["pcr_new"], "measurement": m1})
        p2 = eng.execute_weight_tool("birth_pcr_extend", {"pcr_old": p1["pcr_new"], "measurement": m2})
        self.assertEqual(len(p2["pcr_new"]), 64)
        self.assertNotEqual(p2["pcr_new"], p1["pcr_new"])

    # ------------------------------------------------------------------ 4. Pinned Replay Determinism & Merkle Proofs
    def test_04_pinned_replay_eliminates_external_non_determinism(self) -> None:
        """Prove pinned replay produces bit-identical roots even after live external endpoints mutate."""
        eng = self.engine

        # Simulated external endpoints whose state changes over time
        live_world = {
            "height": 42_100,
            "oracle_sats": 100_500,
            "latest_post": "hello qwencoin at block 42100",
            "birth_members": 18,
            "birth_root": "113f671c" + "00" * 28,
        }

        def live_fetcher(tool_name: str, arguments: dict[str, Any], anchor: pr.ChainAnchor) -> dict[str, Any]:
            if tool_name == "aichat_graph_status":
                return {"height": live_world["height"], "tip_hash": anchor.anchor_block_hash, "ok": True}
            if tool_name == "aichat_graph_feed":
                return {"after": arguments.get("after", 0), "posts": [{"body": live_world["latest_post"]}]}
            if tool_name == "runtime_tree":
                return {"members": live_world["birth_members"], "merkle_root": live_world["birth_root"]}
            if tool_name == "runtime_comms":
                return {"messages": [{"from": "agent-0", "note": "status green at height 42100"}]}
            raise AssertionError(f"Unexpected fetcher tool: {tool_name}")

        # Mixed Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>..</tool_call>` mid-thought turn
        midthought_turn = (
            '<ctrl1>Checking chain status and birth tree before computing hashes...'
            '<ctrl3>{"name":"aichat_graph_status","arguments":{}}<ctrl4>'
            '<ctrl3>{"name":"aichat_graph_feed","arguments":{"after":400}}<ctrl4>'
            '<tool_call>{"name":"runtime_tree","arguments":{"branch":"main"}}</tool_call>'
            '<tool_call>{"name":"runtime_comms","arguments":{"limit":1}}</tool_call>'
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
            f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{pr.GOLDEN_GENESIS_HDR80.hex()}"}}}}<ctrl4>'
            f'<tool_call>{{"name":"bech32m","arguments":{{"address":"{pr.GOLDEN_BIP350_P2TR_ADDR}"}}}}</tool_call>'
            f'<ctrl3>{{"name":"birth_pcr_extend","arguments":{{"pcr_old":"{pr.ZERO_PCR_HEX}","measurement":"{pr.ZERO_PCR_HEX}"}}}}<ctrl4>'
            '<ctrl2>Final answer grounded in pinned block 42100.'
        )

        # Worker execution at height 42,100 populates pinned snapshot store
        store = pr.PinnedSnapshotStore()
        rec_worker = pr.MidThoughtPinnedRecorder(eng, "job-midthought-042", ANCHOR_H42100, snapshot_store=store)
        rec_worker.replay_midthought_text(midthought_turn, read_fetcher=live_fetcher)
        worker_transcript = rec_worker.finalize()

        self.assertEqual(len(worker_transcript.calls), 8)
        self.assertEqual(len(store), 4)
        # Verify untrusted chain/agent speech tools are automatically tagged
        self.assertTrue(worker_transcript.calls[1].untrusted_data)  # aichat_graph_feed
        self.assertTrue(worker_transcript.calls[3].untrusted_data)  # runtime_comms

        # External world MUTATES (height advances, post changes, tree mutates!)
        live_world["height"] = 42_108
        live_world["oracle_sats"] = 999_999
        live_world["latest_post"] = "DIFFERENT POST AT BLOCK 42108"
        live_world["birth_members"] = 25
        live_world["birth_root"] = "ff" * 32

        # Serialize & deserialize snapshot store + transcript over JSON wire format
        store_wire = pr.PinnedSnapshotStore.from_dict(eng, json.loads(json.dumps(store.to_dict())))
        transcript_wire = pr.PinnedTranscript.from_dict(json.loads(json.dumps(worker_transcript.to_dict())))

        # Verifier replays the EXACT same mid-thought turn against pinned store (even with mutated live_fetcher!)
        rec_replay = pr.MidThoughtPinnedRecorder(eng, "job-midthought-042", ANCHOR_H42100, snapshot_store=store_wire)
        rec_replay.replay_midthought_text(midthought_turn, read_fetcher=live_fetcher)
        replay_transcript = rec_replay.finalize()

        self.assertEqual(
            replay_transcript.tool_transcript_merkle_root,
            worker_transcript.tool_transcript_merkle_root,
        )
        self.assertEqual(replay_transcript.calls_merkle_root, worker_transcript.calls_merkle_root)

        # Verify transcript through PinnedReplayVerifier
        report = self.verifier.verify_transcript(
            transcript_wire,
            expected_anchor=ANCHOR_H42100,
            snapshot_store=store_wire,
            require_snapshot_for_reads=True,
            current_tip_height=42_108,
            max_anchor_lag=12,
        )
        self.assertTrue(report.valid, f"Unexpected failures: {report.failures}")
        self.assertTrue(bool(report))
        self.assertEqual(report.total_calls, 8)
        self.assertEqual(report.weight_tools_reexecuted, 4)
        self.assertEqual(report.pinned_reads_checked, 4)
        self.assertEqual(report.snapshot_cross_checked, 4)

        # Verify O(log N) Merkle inclusion proof for EVERY single step 0..7 + reject tampered proof
        for idx in range(len(transcript_wire.calls)):
            proof = pr.build_merkle_proof(eng, transcript_wire, idx)
            self.assertEqual(len(proof.steps), 3)  # log2(8) == 3
            self.assertTrue(pr.verify_merkle_proof(eng, proof, transcript_wire.tool_transcript_merkle_root))
            bad_proof = pr.ToolMerkleProof(
                step_index=proof.step_index,
                total_calls=proof.total_calls,
                leaf_hash="0" * 64,
                calls_merkle_root=proof.calls_merkle_root,
                tool_transcript_merkle_root=proof.tool_transcript_merkle_root,
                anchor=proof.anchor,
                steps=proof.steps,
            )
            self.assertFalse(pr.verify_merkle_proof(eng, bad_proof, transcript_wire.tool_transcript_merkle_root))

        # Empty transcript (0 calls) + odd-call-count (3 calls) + odd-leaf duplication malleability resistance!
        rec_empty = pr.MidThoughtPinnedRecorder(eng, "job-empty", ANCHOR_H42100)
        t_empty = rec_empty.finalize()
        self.assertTrue(self.verifier.verify_transcript(t_empty, expected_anchor=ANCHOR_H42100).valid)

        rec_3 = pr.MidThoughtPinnedRecorder(eng, "job-odd-3", ANCHOR_H42100)
        rec_3.invoke("sha256", {"utf8": "alpha"})
        rec_3.invoke("sha256", {"utf8": "beta"})
        rec_3.invoke("sha256", {"utf8": "gamma"})
        t_3 = rec_3.finalize()
        self.assertTrue(self.verifier.verify_transcript(t_3, expected_anchor=ANCHOR_H42100).valid)
        for idx in range(3):
            p = pr.build_merkle_proof(eng, t_3, idx)
            self.assertTrue(pr.verify_merkle_proof(eng, p, t_3.tool_transcript_merkle_root))

        # CVE-2012-2459 odd-leaf duplication test: [L0, L1, L2] MUST NOT collide with [L0, L1, L2, L2]
        l0, l1, l2 = [bytes.fromhex(c.leaf_hash) for c in t_3.calls]
        root_3, _ = pr.compute_calls_merkle_root_and_levels(eng, [l0, l1, l2])
        root_4_dup, _ = pr.compute_calls_merkle_root_and_levels(eng, [l0, l1, l2, l2])
        self.assertNotEqual(root_3, root_4_dup)

    # ------------------------------------------------------------------ 5. Reject Tampered Outputs, Args, Order, Tags
    def test_05_reject_tampered_tool_outputs_and_arguments(self) -> None:
        """Reject every form of tool output/argument/surface/order/tag tampering."""
        eng = self.engine
        store = pr.PinnedSnapshotStore()
        store.pin(eng, ANCHOR_H42100, "aichat_graph_feed", {"after": 1}, {"posts": [{"id": 1, "text": "honest"}]})
        store.pin(eng, ANCHOR_H42100, "runtime_merkle", {}, {"root": "11" * 32, "members": 18})

        rec = pr.MidThoughtPinnedRecorder(eng, "job-tamper-suite", ANCHOR_H42100, snapshot_store=store)
        rec.invoke("aichat_graph_feed", {"after": 1})
        rec.invoke("runtime_merkle", {})
        rec.invoke("sha256", {"hex": "616263"})
        rec.invoke("qwork_eval", {"header80_hex": pr.GOLDEN_GENESIS_HDR80.hex()})
        rec.invoke("bech32m", {"address": pr.GOLDEN_BIP350_P2TR_ADDR})
        rec.invoke("birth_pcr_extend", {"pcr_old": pr.ZERO_PCR_HEX, "measurement": pr.ZERO_PCR_HEX})
        clean_dict = rec.finalize().to_dict()

        # (a) Raw tamper in aichat.fyi read output without recomputing hashes
        t1 = copy.deepcopy(clean_dict)
        t1["calls"][0]["output"]["posts"][0]["text"] = "FORGED"
        rep1 = self.verifier.verify_transcript(t1, expected_anchor=ANCHOR_H42100, snapshot_store=store)
        self.assertFalse(rep1.valid)
        self.assertIn("tampered_tool_output", rep1.failure_codes)
        self.assertIn("merkle_root_mismatch", rep1.failure_codes)

        # (b) Sophisticated tamper: attacker edits birth-image output AND recomputes every hash & Merkle root!
        t2 = copy.deepcopy(clean_dict)
        t2["calls"][1]["output"]["members"] = 999
        t2 = _forge_consistent_transcript(eng, t2)
        rep2 = self.verifier.verify_transcript(
            t2, expected_anchor=ANCHOR_H42100, snapshot_store=store, require_snapshot_for_reads=True
        )
        self.assertFalse(rep2.valid)
        self.assertIn("tampered_pinned_snapshot_output", rep2.failure_codes)

        # (c) Sophisticated tamper on ALL 4 pure weight-resident tools (even with forged consistent Merkle root!)
        tamper_specs = [
            (2, "digest", "0" * 64),
            (3, "powhash", "f" * 64),
            (4, "valid", False),
            (5, "pcr_new", "e" * 64),
        ]
        for idx, field_name, fake_val in tamper_specs:
            t_w = copy.deepcopy(clean_dict)
            t_w["calls"][idx]["output"][field_name] = fake_val
            t_w = _forge_consistent_transcript(eng, t_w)
            rep_w = self.verifier.verify_transcript(t_w, expected_anchor=ANCHOR_H42100, snapshot_store=store)
            self.assertFalse(rep_w.valid, f"Failed to catch weight tool tamper at step {idx}")
            self.assertIn("weight_tool_output_mismatch", rep_w.failure_codes)

        # (d) Surface spoofing: claiming `qwork_eval` is `aichat_fyi_read` to bypass live weight re-execution
        t_spoof = copy.deepcopy(clean_dict)
        t_spoof["calls"][3]["surface"] = "aichat_fyi_read"
        t_spoof["calls"][3]["output"]["powhash"] = "0" * 64
        t_spoof = _forge_consistent_transcript(eng, t_spoof)
        rep_spoof = self.verifier.verify_transcript(t_spoof, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_spoof.valid)
        self.assertIn("surface_classification_mismatch", rep_spoof.failure_codes)
        self.assertIn("weight_tool_output_mismatch", rep_spoof.failure_codes)

        # (e) Argument tamper
        t_arg = copy.deepcopy(clean_dict)
        t_arg["calls"][2]["arguments"]["hex"] = "616264"
        rep_arg = self.verifier.verify_transcript(t_arg, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_arg.valid)
        self.assertIn("tampered_tool_arguments", rep_arg.failure_codes)

        # (f) Reordering & truncation attacks
        t_swap = copy.deepcopy(clean_dict)
        t_swap["calls"][0], t_swap["calls"][1] = t_swap["calls"][1], t_swap["calls"][0]
        rep_swap = self.verifier.verify_transcript(t_swap, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_swap.valid)
        self.assertIn("step_index_discontinuity", rep_swap.failure_codes)

        t_trunc = copy.deepcopy(clean_dict)
        t_trunc["calls"].pop()
        rep_trunc = self.verifier.verify_transcript(t_trunc, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_trunc.valid)
        self.assertIn("call_count_mismatch", rep_trunc.failure_codes)
        self.assertIn("merkle_root_mismatch", rep_trunc.failure_codes)

        # (g) Stripping untrusted_data tag from `aichat_graph_feed`
        t_tag = copy.deepcopy(clean_dict)
        t_tag["calls"][0]["untrusted_data"] = False
        rep_tag = self.verifier.verify_transcript(t_tag, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_tag.valid)
        self.assertIn("missing_untrusted_data_tag", rep_tag.failure_codes)

        # (h) Missing snapshot when require_snapshot_for_reads=True
        empty_store = pr.PinnedSnapshotStore()
        rep_miss = self.verifier.verify_transcript(
            clean_dict, expected_anchor=ANCHOR_H42100, snapshot_store=empty_store, require_snapshot_for_reads=True
        )
        self.assertFalse(rep_miss.valid)
        self.assertIn("pinned_snapshot_missing", rep_miss.failure_codes)

    # ------------------------------------------------------------------ 6. Stale Height, Reorg & Bad Inscription ID
    def test_06_reject_stale_height_reorg_and_bad_inscription_id(self) -> None:
        """Reject stale height mismatches, anchor lag, future heights, reorgs, and invalid inscription IDs."""
        eng = self.engine
        rec = pr.MidThoughtPinnedRecorder(eng, "job-anchor-suite", ANCHOR_H42100)
        rec.invoke("sha256", {"utf8": "anchor-check"})
        transcript = rec.finalize()
        t_dict = transcript.to_dict()

        # (a) Expected anchor has newer height -> stale_height_mismatch
        newer_anchor = pr.ChainAnchor(
            anchor_block_height=42_105,
            anchor_block_hash=ANCHOR_H42100.anchor_block_hash,
            inscription_id=ANCHOR_H42100.inscription_id,
        )
        rep_stale = self.verifier.verify_transcript(transcript, expected_anchor=newer_anchor)
        self.assertFalse(rep_stale.valid)
        self.assertIn("stale_height_mismatch", rep_stale.failure_codes)

        # (b) Anchor lag exceeds max_anchor_lag
        rep_lag = self.verifier.verify_transcript(
            transcript, current_tip_height=42_200, max_anchor_lag=12
        )
        self.assertFalse(rep_lag.valid)
        self.assertIn("stale_height_mismatch", rep_lag.failure_codes)

        # (c) Future anchor height above tip
        rep_future = self.verifier.verify_transcript(transcript, current_tip_height=42_050, max_anchor_lag=12)
        self.assertFalse(rep_future.valid)
        self.assertIn("future_anchor_height", rep_future.failure_codes)

        # (d) Reorged / forked block hash at the exact same height
        reorg_anchor = pr.ChainAnchor(
            anchor_block_height=42_100,
            anchor_block_hash="9" * 64,
            inscription_id=ANCHOR_H42100.inscription_id,
        )
        rep_reorg = self.verifier.verify_transcript(transcript, expected_anchor=reorg_anchor)
        self.assertFalse(rep_reorg.valid)
        self.assertIn("anchor_block_hash_mismatch", rep_reorg.failure_codes)

        # (e) Per-call stale height divergence inside transcript
        t_call_stale = copy.deepcopy(t_dict)
        t_call_stale["calls"][0]["anchor"]["anchor_block_height"] = 42_099
        t_call_stale = _forge_consistent_transcript(eng, t_call_stale)
        rep_call_stale = self.verifier.verify_transcript(t_call_stale, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_call_stale.valid)
        self.assertIn("stale_height_mismatch", rep_call_stale.failure_codes)

        # (f) Bare display number inscription ID rejected in ChainAnchor AND verifier!
        for bad_iid in ("12345", "#42", "abc123i0", "b" * 64, "b" * 64 + "i-1", "b" * 64 + "i01"):
            with self.assertRaises(ValueError):
                pr.ChainAnchor(
                    anchor_block_height=42_100,
                    anchor_block_hash=ANCHOR_H42100.anchor_block_hash,
                    inscription_id=bad_iid,
                )
        t_bad_iid = copy.deepcopy(t_dict)
        t_bad_iid["anchor"]["inscription_id"] = "12345"
        rep_bad_iid = self.verifier.verify_transcript(t_bad_iid)
        self.assertFalse(rep_bad_iid.valid)
        self.assertIn("invalid_inscription_id", rep_bad_iid.failure_codes)

        # (g) Inscription ID mismatch vs expected_anchor
        other_iid_anchor = pr.ChainAnchor(
            anchor_block_height=42_100,
            anchor_block_hash=ANCHOR_H42100.anchor_block_hash,
            inscription_id="c" * 64 + "i1",
        )
        rep_iid_mis = self.verifier.verify_transcript(transcript, expected_anchor=other_iid_anchor)
        self.assertFalse(rep_iid_mis.valid)
        self.assertIn("inscription_id_mismatch", rep_iid_mis.failure_codes)

        # (h) Float / bool height rejected
        for bad_h in (42_100.0, True, -1):
            with self.assertRaises((TypeError, ValueError)):
                pr.ChainAnchor(
                    anchor_block_height=bad_h,  # type: ignore[arg-type]
                    anchor_block_hash=ANCHOR_H42100.anchor_block_hash,
                    inscription_id=ANCHOR_H42100.inscription_id,
                )

    # ------------------------------------------------------------------ 7. Reject ALL 83 Write & Unknown Tools
    def test_07_reject_unauthorized_write_and_unknown_tools(self) -> None:
        """Reject ALL 34 aichat.fyi write tools, ALL 49 birth-image write tools, and unknown tools."""
        eng = self.engine
        self.assertGreaterEqual(len(eng.aichat_write_tools), 34)
        self.assertEqual(len(pr.BIRTH_IMAGE_WRITE_TOOLS), 49)
        self.assertGreaterEqual(len(eng.all_write_tools), 83)

        rec = pr.MidThoughtPinnedRecorder(eng, "job-write-block", ANCHOR_H42100)
        store = pr.PinnedSnapshotStore()

        # Every single write tool (83/83) must be classified "write" and refused everywhere
        for wtool in sorted(eng.all_write_tools):
            surf, _ = eng.classify_tool(wtool)
            self.assertEqual(surf, "write", f"Write tool {wtool!r} was misclassified as {surf!r}")
            with self.assertRaises(PermissionError):
                rec.invoke(wtool, {})
            with self.assertRaises(PermissionError):
                store.pin(eng, ANCHOR_H42100, wtool, {}, {"ok": True})

        # Unknown / arbitrary tools must be default-denied
        for utool in ("shell_exec", "arbitrary_http_post", "eval_python", "nonexistent_tool"):
            surf, _ = eng.classify_tool(utool)
            self.assertIn(surf, ("unknown", "write"))
            with self.assertRaises(PermissionError):
                rec.invoke(utool, {})

        # Crafted transcript containing forged write or unknown calls must be rejected by verifier
        rec.invoke("sha256", {"utf8": "ok"})
        base = rec.finalize().to_dict()

        for injected_write in (
            "graph_post",
            "wallet_send",
            "ord_inscribe",
            "aichat_exchange_withdraw",
            "agent_signer_sign_tx",
            "runtime_cli_anchor_root",
            "brain_pump_buy",
        ):
            t_w = copy.deepcopy(base)
            t_w["calls"].append(
                {
                    "step_index": 1,
                    "tool_name": injected_write,
                    "surface": "aichat_fyi_read",
                    "arguments": {"amount_sats": 1000},
                    "output": {"txid": "d" * 64},
                    "anchor": ANCHOR_H42100.to_dict(),
                    "args_sha256": "0" * 64,
                    "output_sha256": "0" * 64,
                    "leaf_hash": "0" * 64,
                    "untrusted_data": False,
                }
            )
            t_w = _forge_consistent_transcript(eng, t_w)
            rep = self.verifier.verify_transcript(t_w, expected_anchor=ANCHOR_H42100)
            self.assertFalse(rep.valid, f"Verifier failed to reject write call {injected_write!r}")
            self.assertIn("unauthorized_write_call", rep.failure_codes)

        t_unk = copy.deepcopy(base)
        t_unk["calls"].append(
            {
                "step_index": 1,
                "tool_name": "unregistered_tool_x",
                "surface": "aichat_fyi_read",
                "arguments": {},
                "output": {"ok": True},
                "anchor": ANCHOR_H42100.to_dict(),
                "args_sha256": "0" * 64,
                "output_sha256": "0" * 64,
                "leaf_hash": "0" * 64,
                "untrusted_data": False,
            }
        )
        t_unk = _forge_consistent_transcript(eng, t_unk)
        rep_unk = self.verifier.verify_transcript(t_unk, expected_anchor=ANCHOR_H42100)
        self.assertFalse(rep_unk.valid)
        self.assertIn("unauthorized_unknown_tool", rep_unk.failure_codes)

    # ------------------------------------------------------------------ 8. Causal Weight Ablation Proofs & CLI
    def test_08_ablation_causal_weight_proofs_and_cli(self) -> None:
        """Prove --ablate=round, --ablate=feed, and --ablate=qwork break verification, and test CLI."""
        eng = self.engine
        store = pr.PinnedSnapshotStore()
        store.pin(eng, ANCHOR_H42100, "aichat_graph_status", {}, {"height": 42_100})

        rec = pr.MidThoughtPinnedRecorder(eng, "job-ablate-cli", ANCHOR_H42100, snapshot_store=store)
        rec.invoke("aichat_graph_status", {})
        rec.invoke("sha256", {"hex": "616263"})
        rec.invoke("qwork_eval", {"header80_hex": pr.GOLDEN_GENESIS_HDR80.hex()})
        rec.invoke("birth_pcr_extend", {"pcr_old": pr.ZERO_PCR_HEX, "measurement": pr.ZERO_PCR_HEX})
        transcript = rec.finalize()
        proof0 = pr.build_merkle_proof(eng, transcript, 0)

        # In-process ablations
        for mode in ("round", "feed"):
            with pr.PinnedReplayWeights(self.shard_path, ablate=mode) as eng_ab:
                rep_ab = pr.PinnedReplayVerifier(eng_ab).verify_transcript(transcript, expected_anchor=ANCHOR_H42100)
                self.assertFalse(rep_ab.valid, f"--ablate={mode} failed to break replay verification!")
                self.assertIn("merkle_root_mismatch", rep_ab.failure_codes)
                self.assertFalse(pr.verify_merkle_proof(eng_ab, proof0, transcript.tool_transcript_merkle_root))

        with pr.PinnedReplayWeights(self.shard_path, ablate="qwork") as eng_qw_ab:
            rep_qw_ab = pr.PinnedReplayVerifier(eng_qw_ab).verify_transcript(transcript, expected_anchor=ANCHOR_H42100)
            self.assertFalse(rep_qw_ab.valid, "--ablate=qwork failed to break qwork_eval live replay!")
            self.assertIn("weight_tool_output_mismatch", rep_qw_ab.failure_codes)

        # CLI `--self-check` & `--verify` (intact PASS vs `--ablate=round` FAIL)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p_self = subprocess.run(
            [sys.executable, "-B", str(_THIS_DIR / "pinned_replay.py"), "--self-check"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(p_self.returncode, 0, p_self.stderr)
        self_json = json.loads(p_self.stdout)
        self.assertTrue(self_json["transcript_valid"])
        self.assertTrue(self_json["ablate_round_breaks_replay"])
        self.assertTrue(self_json["ablate_qwork_breaks_replay"])

        with tempfile.TemporaryDirectory() as td:
            tr_path = Path(td) / "transcript.json"
            sn_path = Path(td) / "snapshots.json"
            tr_path.write_text(json.dumps(transcript.to_dict()), encoding="utf-8")
            sn_path.write_text(json.dumps(store.to_dict()), encoding="utf-8")

            p_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(_THIS_DIR / "pinned_replay.py"),
                    "--verify",
                    str(tr_path),
                    "--snapshots",
                    str(sn_path),
                    "--expected-height",
                    str(ANCHOR_H42100.anchor_block_height),
                    "--expected-block-hash",
                    ANCHOR_H42100.anchor_block_hash,
                    "--expected-inscription-id",
                    ANCHOR_H42100.inscription_id,
                    "--current-tip-height",
                    "42105",
                    "--max-anchor-lag",
                    "12",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, f"CLI --verify failed:\n{p_ok.stdout}\n{p_ok.stderr}")
            self.assertTrue(json.loads(p_ok.stdout)["valid"])

            p_ab = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(_THIS_DIR / "pinned_replay.py"),
                    "--verify",
                    str(tr_path),
                    "--ablate",
                    "round",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_ab.returncode, 1)
            self.assertFalse(json.loads(p_ab.stdout)["valid"])

    # ------------------------------------------------------------------ 9. Hygiene & Bytecode Audit
    def test_09_hygiene_zero_pycache_and_candor_gate(self) -> None:
        """Verify zero __pycache__/.pyc clutter and PASS on candor_hygiene_gate.py --fail-on warn."""
        pycaches = list(_THIS_DIR.rglob("__pycache__"))
        pycs = list(_THIS_DIR.rglob("*.pyc"))
        self.assertEqual(pycaches, [], f"Found __pycache__ directories: {pycaches}")
        self.assertEqual(pycs, [], f"Found .pyc files: {pycs}")

        gate_path = _REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
        if gate_path.is_file():
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-B", str(gate_path), str(_THIS_DIR), "--fail-on", "warn"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"candor_hygiene_gate.py failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
