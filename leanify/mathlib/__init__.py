"""Mathlib by warranted replay (spec/02 §4, HANDOFF §6.2).

Provides:
- Resident SHA-256 circuit hashing (hashformer.executor.sha256 / libqsha.so)
  cross-checked bit-for-bit against hashlib.sha256.
- Pin-Merkle tree over exported Mathlib declarations (alpha-invariant LKP1 pin digests).
- Library warrant hash H binding the Mathlib commit, lean githash, export SHA-256,
  and declaration pin-Merkle root.
- `cite` CLI and Python API: pulls a single declaration + its transitive / delta-reduction
  dependency bodies, verifies every body against H via the resident SHA-256 circuit,
  packs to LKB, kernel-checks with `lk`, and emits a verdict carrying H.
"""

from .sha import (
    hash_merkle_leaf,
    hash_merkle_node,
    resident_sha256,
    resident_sha256_file,
    resident_sha256_hex,
    verify_merkle_proof,
)

__all__ = [
    "MathlibStore",
    "cite",
    "build_index",
    "mutate_target_body",
    "mutate_dep_body",
    "resident_sha256",
    "resident_sha256_hex",
    "resident_sha256_file",
    "hash_merkle_leaf",
    "hash_merkle_node",
    "verify_merkle_proof",
]


def __getattr__(name: str):
    if name in ("MathlibStore", "cite", "mutate_target_body", "mutate_dep_body"):
        from . import cite as _cite
        return getattr(_cite, name)
    if name == "build_index":
        from . import index as _index
        return _index.build_index
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
