"""Self-contained tests for leanify.mathlib (resident SHA-256, Pin-Merkle, cite, rejections).

Run:
    OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
      ~/leanify-work/venv/bin/python -m unittest leanify.mathlib.test_mathlib -v
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from leanify.mathlib.cite import MathlibStore, cite, mutate_dep_body, mutate_target_body
from leanify.mathlib.index import build_index, get_merkle_proof
from leanify.mathlib.sha import (
    hash_merkle_leaf,
    hash_merkle_node,
    resident_sha256,
    resident_sha256_file,
    verify_merkle_proof,
)


class TestResidentShaAndMerkle(unittest.TestCase):
    def test_resident_sha256_matches_hashlib(self) -> None:
        for msg in [b"", b"a", b"abc", b"x" * 64, b"y" * 127, b"mathlib warranted replay" * 5]:
            got = resident_sha256(msg, cross_check=True)
            want = hashlib.sha256(msg).digest()
            self.assertEqual(got, want)

    def test_resident_sha256_file_matches_hashlib(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as f:
            payload = bytes(range(256)) * 3 + b"tail"
            f.write(payload)
            p = Path(f.name)
        try:
            got = resident_sha256_file(p, cross_check=True)
            self.assertEqual(got, hashlib.sha256(payload).digest())
        finally:
            p.unlink(missing_ok=True)

    def test_merkle_proof_accept_and_reject(self) -> None:
        pins = [hashlib.sha256(f"decl-{i}".encode()).digest() for i in range(3)]
        names = ["A.thm", "B.thm", "C.thm"]
        l0 = hash_merkle_leaf(names[0], pins[0], use_circuit=True)
        l1 = hash_merkle_leaf(names[1], pins[1], use_circuit=True)
        l2 = hash_merkle_leaf(names[2], pins[2], use_circuit=True)
        n01 = hash_merkle_node(l0, l1, use_circuit=True)
        n22 = hash_merkle_node(l2, l2, use_circuit=True)
        root = hash_merkle_node(n01, n22, use_circuit=True)

        proof0 = [{"side": "R", "hash": l1.hex()}, {"side": "R", "hash": n22.hex()}]
        self.assertTrue(verify_merkle_proof(names[0], pins[0], proof0, root, use_circuit=True))
        # Mutated pin digest must fail
        bad_pin = bytes([pins[0][0] ^ 1]) + pins[0][1:]
        self.assertFalse(verify_merkle_proof(names[0], bad_pin, proof0, root, use_circuit=True))
        # Wrong name must fail
        self.assertFalse(verify_merkle_proof("Wrong.thm", pins[0], proof0, root, use_circuit=True))


class TestCitePipeline(unittest.TestCase):
    def test_index_and_cite_on_t1_fixture(self) -> None:
        t1 = Path.home() / "leanify-work/t1/t1.ndjson"
        if not t1.exists():
            self.skipTest("t1.ndjson fixture not present")
        with tempfile.TemporaryDirectory() as td:
            idx_dir = Path(td) / "idx"
            manifest = build_index(
                t1,
                idx_dir,
                mathlib_commit="fixture-t1",
                module_count=1,
                mathlib_tag="fixture",
            )
            self.assertEqual(manifest["decl_count"], 26)
            self.assertTrue(manifest["sha_crosscheck"]["warrant_h_circuit_eq_hashlib"])

            with MathlibStore(idx_dir) as store:
                # Valid citation
                ok = cite("two_two", store=store)
                self.assertEqual(ok["verdict"], "derived")
                self.assertEqual(ok["axioms"], [])
                self.assertEqual(ok["library_hash"], manifest["library_hash"])
                self.assertTrue(ok["merkle_verified"])
                self.assertTrue(ok["warrant_verified"])
                self.assertTrue(ok["lk_pin_matches"])

                # Mutated target body -> reject
                mb = cite("two_two", store=store, mutate_fn=lambda r: mutate_target_body(r, "two_two"))
                self.assertEqual(mb["verdict"], "reject")
                self.assertEqual(mb["rule"], "hash_mismatch")

                # Mutated dependency body -> reject
                md = cite("two_two", store=store, mutate_fn=lambda r: mutate_dep_body(r, "two_two"))
                self.assertEqual(md["verdict"], "reject")
                self.assertEqual(md["rule"], "hash_mismatch")

                # Absent declaration -> reject
                ab = cite("NonExistent.FakeDecl", store=store)
                self.assertEqual(ab["verdict"], "reject")
                self.assertEqual(ab["rule"], "absent_decl")


if __name__ == "__main__":
    unittest.main()
