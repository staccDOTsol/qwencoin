#!/usr/bin/env python3
"""Adversarial & End-to-End Verification Suite for `p4i-context-cas`.

Covers:
  1. Strict 9-module crypto poison subprocess PASS (`hashlib`, `_hashlib`,
     `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` = None).
  2. Static AST zero-crypto audit on `context_cas.py` and `fast_qwencoin_runtime.py`.
  3. 32K+ token conversation + tool transcript canonical chunking, L1 32-byte
     `context_sha256` commitment, Verifier Peer B full reassembly, and compact
     inclusion proofs (JSON + binary `P4IP` round-trip).
  4. Multi-turn prefix deduplication & atomic disk-backed CAS persistence.
  5. Edge cases (empty bytes, 1-byte, exact chunk boundaries, non-power-of-two
     chunk counts, Unicode, malformed inputs).
  6. Adversarial 1-byte truncation, 1-byte tampering (start/middle/end), whole-
     chunk drop, 1-byte append, chunk swap, missing chunk, and forged manifest
     attacks — all caught fail-closed.
  7. Inclusion proof forgery attacks (bit flip, truncation, side flip, sibling
     tamper, offset lie, pad-leaf impersonation).
  8. Causal `--ablate=round` break proof (in-process + CLI `verify-context` &
     `verify-proof`).
  9. Strict OPSEC hygiene (zero hardcoded local paths, secrets, private repo
     names, hype claims, or `__pycache__` clutter).
"""
from __future__ import annotations

import ast
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for cand in (_THIS_DIR, *_THIS_DIR.parents):
        if (cand / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return cand
        if (cand / "qwencoin_ergo_runtime.py").is_file():
            return cand
    return _THIS_DIR.parents[2]


_REPO_ROOT = _discover_repo_root()
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import context_cas as cas  # noqa: E402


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


class ContextCASTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = cas.default_shard_path()
        cls.engine = cas.WeightSHA256Engine(cls.shard_path, ablate="")
        cls.ablated_round = cas.WeightSHA256Engine(cls.shard_path, ablate="round")

        # Build canonical 32K+ token conversation + pinned tool transcript once for reuse
        cls.large_msgs, cls.large_tools, cls.large_dspec = cas.generate_large_context(
            target_tokens=34_000
        )
        cls.large_store = cas.ContextCASStore(cls.engine)
        cls.large_tree = cls.large_store.put_context(
            cls.large_msgs,
            tool_transcript=cls.large_tools,
            decoding_spec=cls.large_dspec,
            metadata={"anchor_block_height": 100_360},
            chunk_size=cas.DEFAULT_CHUNK_SIZE,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()
        cls.ablated_round.close()

    # ------------------------------------------------------------------ 1. 9-Module Poison Subprocess
    def test_01_nine_module_crypto_poison_subprocess_pass(self) -> None:
        """Execute full CAS store, proof generation, and Peer B verify with 9 crypto modules poisoned."""
        script = "\n".join(
            [
                "import json, sys",
                f"for _m in {POISON_9_MODULES!r}:",
                "    sys.modules[_m] = None",
                "for _chk in ('hashlib', 'hmac', '_sha256'):",
                "    try:",
                "        __import__(_chk)",
                "        raise SystemExit(f'POISON_FAILED:{_chk}')",
                "    except ModuleNotFoundError:",
                "        pass",
                f"sys.path.insert(0, {str(_THIS_DIR)!r})",
                "import context_cas as cas",
                "with cas.WeightSHA256Engine(ablate='') as eng:",
                "    st = eng.self_test()",
                "    assert st['passed'] is True and st['hashlib_loaded'] is False",
                "    msgs, tools, dspec = cas.generate_large_context(target_tokens=1600)",
                "    store = cas.ContextCASStore(eng)",
                "    tree = store.put_context(msgs, tool_transcript=tools, decoding_spec=dspec)",
                "    pr = tree.get_proof(tree.chunk_count // 2)",
                "    pr_rt = cas.ChunkInclusionProof.from_bytes(pr.to_bytes())",
                "    v_pr = cas.verify_chunk_inclusion(tree.chunks_bytes[pr.chunk_index], pr_rt, tree.context_sha256, eng)",
                "    assert v_pr.valid and bool(v_pr)",
                "    peer_b = cas.verify_and_reassemble_for_reexec(",
                "        tree.context_sha256, manifest=tree.manifest, chunk_fetcher=store.get_chunk, engine=eng",
                "    )",
                "    assert peer_b.verified and peer_b.chunks_verified == tree.chunk_count",
                "    assert peer_b.parsed_context is not None and len(peer_b.parsed_context['messages']) == len(msgs)",
                "    print(json.dumps({",
                "        'poison_9_active': all(sys.modules[m] is None for m in " + repr(POISON_9_MODULES) + "),",
                "        'chunks': tree.chunk_count,",
                "        'root': tree.context_sha256,",
                "        'proof_bytes': pr.compact_byte_size,",
                "    }))",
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
            f"9-module poisoned subprocess failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        payload = json.loads(proc.stdout.strip())
        self.assertTrue(payload["poison_9_active"])
        self.assertGreater(payload["chunks"], 1)
        self.assertEqual(len(payload["root"]), 64)
        self.assertGreater(payload["proof_bytes"], 128)

    # ------------------------------------------------------------------ 2. Static AST Zero-Crypto Audit
    def test_02_ast_zero_hashlib_and_external_crypto(self) -> None:
        """AST-verify zero external cryptographic module imports or references."""
        forbidden_modules = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "_sha512",
            "_sha3",
            "_blake2",
            "_md5",
            "_sha1",
            "hmac",
            "ssl",
            "secrets",
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "importlib",
            "urllib",
        }
        forbidden_names = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "_sha512",
            "hmac",
            "importlib",
            "__import__",
        }
        for src in (_THIS_DIR / "context_cas.py", _REPO_ROOT / "efficacy" / "fast_qwencoin_runtime.py"):
            tree = ast.parse(src.read_text(encoding="utf-8"), filename=src.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {alias.name!r} in {src.name}")
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden from-import {node.module!r} in {src.name}")
                elif isinstance(node, ast.Name):
                    self.assertNotIn(node.id, forbidden_names, f"Forbidden name {node.id!r} in {src.name}")
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_names, f"Forbidden attr {node.attr!r} in {src.name}")

    # ------------------------------------------------------------------ 3. 32K+ Token E2E, L1 Root & Peer B Verify
    def test_03_32k_token_context_merkle_l1_commitment_and_peer_b_verify(self) -> None:
        """Verify 32K+ token context chunking, deterministic root, L1 commitment, Peer B verify & inclusion proofs."""
        st = self.engine.self_test()
        self.assertTrue(st["passed"], f"NIST weight self-test failed: {st}")
        self.assertEqual(self.engine.tensor_count, cas.CANONICAL_SHARD_TENSORS)

        tree = self.large_tree
        self.assertGreaterEqual(tree.manifest.estimated_tokens, 32_768)
        self.assertGreater(tree.total_bytes, 128_000)
        self.assertGreater(tree.chunk_count, 120)
        self.assertEqual(len(tree.context_sha256_bytes), 32)
        self.assertGreater(tree.total_bytes // 32, 4_000)  # >4,000x L1 inscription byte savings

        # Canonical determinism: reordered dict keys produce byte-identical canonical bytes & root
        reordered_dspec = {k: self.large_dspec[k] for k in reversed(list(self.large_dspec.keys()))}
        reordered_msgs = [{k: m[k] for k in reversed(list(m.keys()))} for m in self.large_msgs]
        canon_a = cas.canonicalize_context(
            self.large_msgs,
            tool_transcript=self.large_tools,
            decoding_spec=self.large_dspec,
            metadata={"anchor_block_height": 100_360},
        )
        canon_b = cas.canonicalize_context(
            reordered_msgs,
            tool_transcript=self.large_tools,
            decoding_spec=reordered_dspec,
            metadata={"anchor_block_height": 100_360},
        )
        self.assertEqual(canon_a, canon_b)

        # Compact L1 p4i_job commitment stores only 32-byte context_sha256 root
        l1_job = cas.build_l1_p4i_job_commitment(
            tree.manifest,
            job_id="job-32k-test-001",
            advertised_model_id="inkling-2-mini-qwork-iq4",
            model_weights_sha256="aa" * 32,
            chat_template_sha256="bb" * 32,
            cas_uri="cas://peer-a/context",
        )
        self.assertEqual(l1_job["context_sha256"], tree.context_sha256)
        self.assertEqual(l1_job["context_bytes"], tree.total_bytes)
        self.assertEqual(l1_job["context_chunk_count"], tree.chunk_count)
        self.assertNotIn("context_messages", l1_job)

        # Verifier Peer B fetches every chunk via untrusted callback and verifies every byte strictly in weights
        manifest_wire = json.loads(json.dumps(tree.manifest.to_dict()))
        peer_b = cas.verify_and_reassemble_for_reexec(
            l1_job["context_sha256"],
            manifest=manifest_wire,
            chunk_fetcher=self.large_store.get_chunk,
            engine=self.engine,
        )
        self.assertTrue(peer_b.verified, f"Peer B verification failed: {peer_b.error}")
        self.assertTrue(bool(peer_b))
        self.assertEqual(peer_b.chunks_verified, tree.chunk_count)
        self.assertEqual(peer_b.total_bytes_verified, tree.total_bytes)
        self.assertEqual(peer_b.canonical_bytes, canon_a)
        assert peer_b.parsed_context is not None
        self.assertEqual(len(peer_b.parsed_context["messages"]), len(self.large_msgs))
        self.assertEqual(len(peer_b.parsed_context["tool_transcript"]), len(self.large_tools))
        self.assertEqual(peer_b.parsed_context["decoding_spec"], self.large_dspec)

        # Compact inclusion proofs across start, middle, last chunks (JSON + binary P4IP round-trip)
        sample_indices = sorted({0, 1, tree.chunk_count // 3, tree.chunk_count // 2, tree.chunk_count - 2, tree.chunk_count - 1})
        for idx in sample_indices:
            pr = tree.get_proof(idx)
            self.assertEqual(len(pr.steps), tree.depth)
            self.assertLess(pr.compact_byte_size, 512)
            # Test binary P4IP round-trip
            pr_bin = cas.ChunkInclusionProof.from_bytes(pr.to_bytes())
            self.assertEqual(pr_bin, pr)
            # Test JSON dict round-trip
            pr_json = json.loads(json.dumps(pr.to_dict()))
            res = cas.verify_chunk_inclusion(tree.chunks_bytes[idx], pr_json, l1_job["context_sha256"], self.engine)
            self.assertTrue(res.valid, f"Chunk {idx} inclusion failed: {res.error}")
            self.assertEqual(res.steps_verified, tree.depth)
            self.assertEqual(res.computed_context_sha256, tree.context_sha256)

    # ------------------------------------------------------------------ 4. Multi-Turn Dedup & Disk CAS Persistence
    def test_04_multi_turn_prefix_deduplication_and_disk_cas(self) -> None:
        """Verify multi-turn conversations deduplicate shared prefix chunks and persist atomically to disk."""
        msgs1, tools1, dspec = cas.generate_large_context(target_tokens=2_000)
        msgs2 = list(msgs1) + [
            {"role": "user", "content": "Follow-up turn: summarize checkpoint delta."},
            {"role": "assistant", "content": "Checkpoint delta verified across all prior turns."},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            store = cas.ContextCASStore(self.engine, store_dir=tmpdir)
            t1 = store.put_context(msgs1, tool_transcript=tools1, decoding_spec=dspec)
            t2 = store.put_context(msgs2, tool_transcript=tools1, decoding_spec=dspec)
            self.assertNotEqual(t1.context_sha256, t2.context_sha256)

            st = store.stats()
            # Nearly all prefix chunks of Turn 1 are byte-identical in Turn 2 and deduplicate!
            self.assertGreater(st["dedup_chunk_hits"], t1.chunk_count - 3)
            self.assertGreater(st["dedup_bytes_saved"], (t1.chunk_count - 3) * cas.DEFAULT_CHUNK_SIZE)

            # Cold-reload CAS store strictly from disk (empty in-memory caches)
            cold_store = cas.ContextCASStore(self.engine, store_dir=tmpdir)
            for root, expected_len in ((t1.context_sha256, len(msgs1)), (t2.context_sha256, len(msgs2))):
                self.assertTrue(cold_store.has_manifest(root))
                man = cold_store.get_manifest(root)
                res = cas.verify_and_reassemble_for_reexec(
                    root,
                    manifest=man,
                    chunk_fetcher=cold_store.get_chunk,
                    engine=self.engine,
                )
                self.assertTrue(res.verified, f"Cold disk CAS verify failed: {res.error}")
                assert res.parsed_context is not None
                self.assertEqual(len(res.parsed_context["messages"]), expected_len)

    # ------------------------------------------------------------------ 5. Boundary, Non-Pow2 & Malformed Edge Cases
    def test_05_edge_cases_empty_boundaries_non_pow2_and_unicode(self) -> None:
        """Verify empty payload, 1-byte, exact boundaries, non-power-of-two padding, Unicode, and validation."""
        for payload, cs in (
            (b"", 128),
            (b"X", 128),
            (b"A" * 128, 128),
            (b"B" * 129, 128),
            (b"C" * (128 * 3 - 1), 128),  # 3 chunks -> padded to 4
            (b"D" * (128 * 5 + 7), 128),  # 6 chunks -> padded to 8
            ("Unicode context: café naïve — 東京 — Ω≈π".encode("utf-8") * 25, 128),
        ):
            store = cas.ContextCASStore(self.engine)
            tree = store.put_bytes(payload, chunk_size=cs)
            peer_b = cas.verify_and_reassemble_for_reexec(
                tree.context_sha256,
                manifest=tree.manifest,
                chunk_fetcher=store.get_chunk,
                engine=self.engine,
                parse_structured_context=False,
            )
            self.assertTrue(peer_b.verified, f"Edge case len={len(payload)} failed: {peer_b.error}")
            self.assertEqual(peer_b.canonical_bytes, payload)
            for pr in tree.all_proofs():
                vres = cas.verify_chunk_inclusion(tree.chunks_bytes[pr.chunk_index], pr, tree.context_sha256, self.engine)
                self.assertTrue(vres.valid, f"Edge proof failed for len={len(payload)} idx={pr.chunk_index}: {vres.error}")

        # Reject NaN/Inf floats and malformed message entries
        with self.assertRaises(ValueError):
            cas.canonicalize_context([{"role": "user", "content": "hi"}], decoding_spec={"temp": float("nan")})
        with self.assertRaises(ValueError):
            cas.canonicalize_context([{"role": "", "content": "hi"}])
        with self.assertRaises(TypeError):
            cas.split_canonical_chunks(b"abc", chunk_size=True)  # type: ignore[arg-type]

    # ------------------------------------------------------------------ 6. 1-Byte Truncation, Tampering & Swap Attacks
    def test_06_adversarial_1byte_truncation_tampering_swap_and_manifest_lies(self) -> None:
        """Catch 1-byte bit flips, 1-byte truncation, chunk drops, appends, chunk swaps, and missing chunks."""
        # 6a. Direct 1-byte middle-chunk bit-flip & 1-byte end truncation on the full 32K+ token context!
        large_man = self.large_tree.manifest
        large_mid = self.large_tree.chunk_count // 2
        large_last = self.large_tree.chunk_count - 1
        large_mid_cid = large_man.chunks[large_mid].chunk_cid

        def _large_mid_flip(cid: str) -> bytes:
            raw = bytearray(self.large_store.get_chunk(cid))
            if cid == large_mid_cid:
                raw[len(raw) // 2] ^= 0x01
            return bytes(raw)

        res_large_flip = cas.verify_and_reassemble_for_reexec(
            self.large_tree.context_sha256,
            manifest=large_man,
            chunk_fetcher=_large_mid_flip,
            engine=self.engine,
        )
        self.assertFalse(res_large_flip.verified)
        self.assertEqual(res_large_flip.error, "chunk_cid_mismatch")
        self.assertEqual(res_large_flip.bad_chunk_indices, (large_mid,))
        self.assertIsNone(res_large_flip.canonical_bytes)
        self.assertIsNone(res_large_flip.parsed_context)

        large_last_cid = large_man.chunks[large_last].chunk_cid

        def _large_trunc(cid: str) -> bytes:
            raw = self.large_store.get_chunk(cid)
            return raw[:-1] if cid == large_last_cid else raw

        res_large_trunc = cas.verify_and_reassemble_for_reexec(
            self.large_tree.context_sha256,
            manifest=large_man,
            chunk_fetcher=_large_trunc,
            engine=self.engine,
        )
        self.assertFalse(res_large_trunc.verified)
        self.assertEqual(res_large_trunc.error, "chunk_byte_length_mismatch")
        self.assertEqual(res_large_trunc.bad_chunk_indices, (large_last,))

        # 6b. Exhaustive forged-manifest, boundary-flip, drop, append, swap & missing-chunk battery
        #     on a multi-chunk conversation (~10 chunks, non-power-of-two with pad leaves)
        msgs, tools, dspec = cas.generate_large_context(target_tokens=2_200)
        store = cas.ContextCASStore(self.engine)
        tree = store.put_context(msgs, tool_transcript=tools, decoding_spec=dspec)
        l1_root = tree.context_sha256
        man = tree.manifest
        mid_idx = tree.chunk_count // 2
        last_idx = tree.chunk_count - 1
        self.assertGreaterEqual(tree.chunk_count, 6)

        for target_idx in (0, last_idx):
            target_cid = man.chunks[target_idx].chunk_cid

            def _flip_fetcher(cid: str, _tcid: str = target_cid) -> bytes:
                raw = bytearray(store.get_chunk(cid))
                if cid == _tcid:
                    raw[len(raw) // 2] ^= 0x01
                return bytes(raw)

            res = cas.verify_and_reassemble_for_reexec(
                l1_root, manifest=man, chunk_fetcher=_flip_fetcher, engine=self.engine
            )
            self.assertFalse(res.verified)
            self.assertEqual(res.error, "chunk_cid_mismatch")
            self.assertEqual(res.bad_chunk_indices, (target_idx,))

        # 6c. 1-byte context truncation WITH a self-consistent forged manifest (attacker drops 1 byte
        #     and rebuilds entire tree/manifest to try to fool Peer B against honest L1 root!)
        full_canon = b"".join(tree.chunks_bytes)
        truncated_1b_store = cas.ContextCASStore(self.engine)
        truncated_1b_tree = truncated_1b_store.put_bytes(
            full_canon[:-1], chunk_size=man.chunk_size, content_encoding=man.content_encoding
        )
        res_trunc_forged = cas.verify_and_reassemble_for_reexec(
            l1_root,
            manifest=truncated_1b_tree.manifest,
            chunk_fetcher=truncated_1b_store.get_chunk,
            engine=self.engine,
        )
        self.assertFalse(res_trunc_forged.verified)
        self.assertEqual(res_trunc_forged.error, "context_sha256_mismatch")
        self.assertIsNone(res_trunc_forged.canonical_bytes)

        # 6d. Whole-chunk truncation (attacker drops last chunk and rebuilds manifest)
        dropped_store = cas.ContextCASStore(self.engine)
        dropped_tree = dropped_store.put_bytes(
            b"".join(tree.chunks_bytes[:-1]), chunk_size=man.chunk_size, content_encoding="raw-bytes"
        )
        res_drop = cas.verify_and_reassemble_for_reexec(
            l1_root,
            manifest=dropped_tree.manifest,
            chunk_fetcher=dropped_store.get_chunk,
            engine=self.engine,
            parse_structured_context=False,
        )
        self.assertFalse(res_drop.verified)
        self.assertEqual(res_drop.error, "context_sha256_mismatch")

        # 6e. 1-byte append attack
        appended_store = cas.ContextCASStore(self.engine)
        appended_tree = appended_store.put_bytes(
            full_canon + b" ", chunk_size=man.chunk_size, content_encoding="raw-bytes"
        )
        res_append = cas.verify_and_reassemble_for_reexec(
            l1_root,
            manifest=appended_tree.manifest,
            chunk_fetcher=appended_store.get_chunk,
            engine=self.engine,
            parse_structured_context=False,
        )
        self.assertFalse(res_append.verified)
        self.assertEqual(res_append.error, "context_sha256_mismatch")

        # 6f. Chunk swap attack (swapping two valid CAS chunks 1 and 2!)
        cid1 = man.chunks[1].chunk_cid
        cid2 = man.chunks[2].chunk_cid
        self.assertNotEqual(cid1, cid2)

        def _swap_fetcher(cid: str) -> bytes:
            if cid == cid1:
                return store.get_chunk(cid2)
            if cid == cid2:
                return store.get_chunk(cid1)
            return store.get_chunk(cid)

        res_swap = cas.verify_and_reassemble_for_reexec(
            l1_root, manifest=man, chunk_fetcher=_swap_fetcher, engine=self.engine
        )
        self.assertFalse(res_swap.verified)
        self.assertEqual(res_swap.error, "chunk_cid_mismatch")
        self.assertEqual(res_swap.bad_chunk_indices, (1, 2))

        # 6g. Chunk swap inside manifest (swapping chunk_cid in manifest records 1 and 2)
        swapped_recs = list(man.chunks)
        swapped_recs[1] = replace(swapped_recs[1], chunk_cid=cid2)
        swapped_recs[2] = replace(swapped_recs[2], chunk_cid=cid1)
        swapped_man = replace(man, chunks=tuple(swapped_recs))
        res_man_swap = cas.verify_and_reassemble_for_reexec(
            l1_root, manifest=swapped_man, chunk_fetcher=store.get_chunk, engine=self.engine
        )
        self.assertFalse(res_man_swap.verified)
        self.assertEqual(res_man_swap.error, "leaf_hash_mismatch")
        self.assertEqual(res_man_swap.bad_chunk_indices, (1, 2))

        # 6h. Missing chunk in untrusted CAS mirror -> fail-closed
        def _missing_fetcher(cid: str) -> bytes:
            if cid == man.chunks[mid_idx].chunk_cid:
                raise KeyError("unavailable")
            return store.get_chunk(cid)

        res_miss = cas.verify_and_reassemble_for_reexec(
            l1_root, manifest=man, chunk_fetcher=_missing_fetcher, engine=self.engine
        )
        self.assertFalse(res_miss.verified)
        self.assertEqual(res_miss.error, "missing_chunk")
        self.assertEqual(res_miss.bad_chunk_indices, (mid_idx,))

    # ------------------------------------------------------------------ 7. Inclusion Proof Forgery Attacks
    def test_07_inclusion_proof_forgery_attacks_caught(self) -> None:
        """Reject tampered chunk bytes, truncation, side flip, sibling tamper, depth drop, and pad impersonation."""
        tree = self.large_tree
        idx = 7
        chunk_b = tree.chunks_bytes[idx]
        pr = tree.get_proof(idx)
        root = tree.context_sha256

        # 7a. 1-byte flip in chunk bytes
        flipped = bytearray(chunk_b)
        flipped[0] ^= 0x80
        r_flip = cas.verify_chunk_inclusion(bytes(flipped), pr, root, self.engine)
        self.assertFalse(r_flip.valid)
        self.assertEqual(r_flip.error, "chunk_cid_mismatch")

        # 7b. 1-byte truncation of chunk bytes
        r_trunc = cas.verify_chunk_inclusion(chunk_b[:-1], pr, root, self.engine)
        self.assertFalse(r_trunc.valid)
        self.assertEqual(r_trunc.error, "chunk_byte_length_mismatch")

        # 7c. Proof side-flip attack ("L" <-> "R")
        bad_steps = list(pr.steps)
        bad_steps[0] = replace(bad_steps[0], side="R" if bad_steps[0].side == "L" else "L")
        r_side = cas.verify_chunk_inclusion(chunk_b, replace(pr, steps=tuple(bad_steps)), root, self.engine)
        self.assertFalse(r_side.valid)
        self.assertEqual(r_side.error, "proof_side_parity_mismatch")

        # 7d. Sibling hash 1-bit tamper
        sib_steps = list(pr.steps)
        orig_sib = bytearray.fromhex(sib_steps[0].sibling_hash)
        orig_sib[-1] ^= 0x01
        sib_steps[0] = replace(sib_steps[0], sibling_hash=orig_sib.hex())
        r_sib = cas.verify_chunk_inclusion(chunk_b, replace(pr, steps=tuple(sib_steps)), root, self.engine)
        self.assertFalse(r_sib.valid)
        self.assertEqual(r_sib.error, "merkle_root_mismatch")

        # 7e. Truncated Merkle path
        r_depth = cas.verify_chunk_inclusion(chunk_b, replace(pr, steps=pr.steps[:-1]), root, self.engine)
        self.assertFalse(r_depth.valid)
        self.assertEqual(r_depth.error, "proof_depth_mismatch")

        # 7f. Wrong byte_offset claim
        r_off = cas.verify_chunk_inclusion(chunk_b, replace(pr, byte_offset=pr.byte_offset + 1), root, self.engine)
        self.assertFalse(r_off.valid)
        self.assertEqual(r_off.error, "byte_offset_mismatch")

        # 7g. Pad-leaf impersonation (chunk_index == chunk_count)
        r_pad = cas.verify_chunk_inclusion(chunk_b, replace(pr, chunk_index=pr.chunk_count), root, self.engine)
        self.assertFalse(r_pad.valid)
        self.assertEqual(r_pad.error, "chunk_index_out_of_range")

        # 7h. Wrong expected L1 context_sha256
        wrong_root = "00" * 32
        r_root = cas.verify_chunk_inclusion(chunk_b, pr, wrong_root, self.engine)
        self.assertFalse(r_root.valid)
        self.assertEqual(r_root.error, "context_sha256_mismatch")

    # ------------------------------------------------------------------ 8. `--ablate=round` Break Proof (In-Process + CLI)
    def test_08_ablate_round_causal_break_proof_in_process_and_cli(self) -> None:
        """Prove ablating `sha256.round` breaks NIST vectors, Peer B verify, and inclusion proofs."""
        rep = cas.run_ablation_proof(self.shard_path, ablate="round")
        self.assertTrue(rep["proof_passed"])
        self.assertEqual(rep["ablate"], "round")
        self.assertTrue(rep["nist_self_test_intact"])
        self.assertFalse(rep["nist_self_test_ablated"])
        self.assertTrue(rep["peer_b_intact_verified"])
        self.assertFalse(rep["peer_b_ablated_verified"])
        self.assertEqual(rep["intact_inclusion_passed"], rep["chunk_count"])
        self.assertEqual(rep["ablated_inclusion_passed"], 0)
        self.assertNotEqual(rep["intact_context_sha256"], rep["ablated_context_sha256"])
        self.assertTrue(rep["ablation_broke_verification"])

        # Direct Peer B verify of the 32K+ token context under ablated `sha256.round` fails!
        pr0 = self.large_tree.get_proof(0)
        ab_pr = cas.verify_chunk_inclusion(
            self.large_tree.chunks_bytes[0], pr0, self.large_tree.context_sha256, self.ablated_round
        )
        self.assertFalse(ab_pr.valid)
        self.assertEqual(ab_pr.ablate_mode, "round")

        # CLI tests: --ablate=round, store, verify-context, verify-proof
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cli = str(_THIS_DIR / "context_cas.py")

        p_ab = subprocess.run(
            [sys.executable, "-B", cli, "--ablate=round"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(p_ab.returncode, 0, f"CLI --ablate=round failed:\n{p_ab.stdout}\n{p_ab.stderr}")
        cli_rep = json.loads(p_ab.stdout)
        self.assertTrue(cli_rep["proof_passed"])
        self.assertEqual(cli_rep["ablated_inclusion_passed"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            in_file = tmp / "sample_context.txt"
            in_file.write_bytes(b"Deterministic context transcript line.\n" * 120)
            store_dir = tmp / "cas_store"

            p_store = subprocess.run(
                [sys.executable, "-B", cli, "store", "--input", str(in_file), "--store", str(store_dir)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_store.returncode, 0, p_store.stderr)
            stored_root = json.loads(p_store.stdout)["context_sha256"]

            # Intact verify-context exits 0
            p_vc_ok = subprocess.run(
                [sys.executable, "-B", cli, "verify-context", "--root", stored_root, "--store", str(store_dir)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_vc_ok.returncode, 0, p_vc_ok.stderr)
            self.assertTrue(json.loads(p_vc_ok.stdout)["verified"])

            # Ablated verify-context (--ablate=round) exits 1
            p_vc_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    cli,
                    "verify-context",
                    "--root",
                    stored_root,
                    "--store",
                    str(store_dir),
                    "--ablate=round",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_vc_bad.returncode, 1)
            self.assertFalse(json.loads(p_vc_bad.stdout)["verified"])

            # CLI verify-proof: intact exits 0, --ablate=round exits 1
            proof_file = tmp / "proof0.json"
            chunk_file = tmp / "chunk0.bin"
            proof_file.write_text(json.dumps(pr0.to_dict()), encoding="utf-8")
            chunk_file.write_bytes(self.large_tree.chunks_bytes[0])

            p_vp_ok = subprocess.run(
                [sys.executable, "-B", cli, "verify-proof", "--proof", str(proof_file), "--chunk", str(chunk_file)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_vp_ok.returncode, 0, p_vp_ok.stderr)
            self.assertTrue(json.loads(p_vp_ok.stdout)["valid"])

            p_vp_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    cli,
                    "verify-proof",
                    "--proof",
                    str(proof_file),
                    "--chunk",
                    str(chunk_file),
                    "--ablate=round",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p_vp_bad.returncode, 1)
            self.assertFalse(json.loads(p_vp_bad.stdout)["valid"])

    # ------------------------------------------------------------------ 9. OPSEC & Hygiene Scan
    def test_09_opsec_zero_local_paths_secrets_hype_and_pycache(self) -> None:
        """Verify zero hardcoded local paths, secrets, private repo names, hype claims, or `__pycache__` clutter."""
        win_user_re = re.compile(r"[A-Za-z]:\\" + "Users" + r"\\", re.IGNORECASE)
        win_fwd_re = re.compile(r"[A-Za-z]:/" + "Users" + r"/", re.IGNORECASE)
        mac_user_re = re.compile(r"/" + "Users" + r"/[A-Za-z0-9._-]+/")
        lin_home_re = re.compile(r"/" + "home" + r"/[A-Za-z0-9._-]+/")
        priv_repo_re = re.compile("private" + "-qa", re.IGNORECASE)
        secret_patterns = (
            re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{10,}"),
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{10,}"),
            re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{10,}"),
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9]{16,}"),
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
            re.compile(r"BEGIN [A-Z ]*" + "PRIVATE KEY"),
        )
        hype_patterns = (
            re.compile(r"guaranteed\s+(return|yield|profit)", re.IGNORECASE),
            re.compile(r"risk[- ]free\s+(return|yield|profit)", re.IGNORECASE),
            re.compile(r"\b\d+\s*%\s*(APR|APY)\b", re.IGNORECASE),
        )

        targets = [p for p in _THIS_DIR.iterdir() if p.is_file() and p.suffix in (".py", ".md", ".json")]
        names = {p.name for p in targets}
        self.assertIn("context_cas.py", names)
        self.assertIn("test_context_cas.py", names)
        self.assertIn("README.md", names)

        for path in targets:
            txt = path.read_text(encoding="utf-8")
            self.assertIsNone(win_user_re.search(txt), f"Hardcoded Windows path in {path.name}")
            self.assertIsNone(win_fwd_re.search(txt), f"Hardcoded Windows fwd path in {path.name}")
            self.assertIsNone(mac_user_re.search(txt), f"Hardcoded macOS path in {path.name}")
            self.assertIsNone(lin_home_re.search(txt), f"Hardcoded Linux home path in {path.name}")
            self.assertIsNone(priv_repo_re.search(txt), f"Private repo reference in {path.name}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(txt), f"Secret-like pattern in {path.name}")
            for pat in hype_patterns:
                self.assertIsNone(pat.search(txt), f"Hype pattern in {path.name}")

        clutter = [
            p
            for p in _THIS_DIR.rglob("*")
            if p.name == "__pycache__" or p.suffix in (".pyc", ".pyo")
        ]
        self.assertEqual(clutter, [], f"Bytecode clutter found: {clutter}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
