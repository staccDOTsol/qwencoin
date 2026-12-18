#!/usr/bin/env python3
"""Weight-Resident Cryptographic Reproducibility & Verifiable Research Archive Bundler.

Produces deterministic, tamper-evident Reproducibility Archive Receipts
(`REPRO-BUNDLE-RECEIPT.json` + `REPRO-RECEIPT-CARD.md`) for any directory of
open-source code, benchmark receipts, JSONL datasets, or formal proofs with
ZERO `hashlib` or external cryptography libraries:

1. Every file digest of arbitrary length (0 B, 55 B, 120 B, 512 B, 4,096 B,
   multi-MB) is computed as exact FIPS 180-4 SHA-256 via streaming 64-byte
   multi-block compression strictly through the sparse neural weight tensors
   (`sha256.iv`, `sha256.schedule`, `sha256.round`, `sha256.feed`) in
   `artifacts/model-qwencoin-circuits.safetensors`.
2. Every RFC-6962 Merkle leaf (`0x00 || entry_bytes`), interior node
   (`0x01 || left32 || right32`), audit inclusion proof, and bundle commitment
   is computed strictly inside `model-qwencoin-circuits.safetensors`.
3. `--verify-bundle` independently re-hashes every file on disk and verifies
   every RFC-6962 inclusion proof and bundle root strictly in weights, catching
   1-byte tampers, missing files, extra unverified files, renamed/swapped files,
   tampered proofs, or ablated weights (`--ablate=round`).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import fnmatch
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Sequence

import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

DEFAULT_SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

SCHEMA_VERSION = "repro-bundle/v1"
RECEIPT_JSON_NAME = "REPRO-BUNDLE-RECEIPT.json"
RECEIPT_CARD_NAME = "REPRO-RECEIPT-CARD.md"

RFC6962_LEAF_PREFIX = b"\x00"
RFC6962_NODE_PREFIX = b"\x01"
LEAF_DOMAIN_PREFIX = b"repro-bundle/v1\x00"
COMMITMENT_DOMAIN_PREFIX = b"repro-bundle-root/v1\x00"

VALID_ABLATIONS = ("", "none", "all", "pad", "schedule", "round", "feed")

_PROOF_EXTS = frozenset({".lean", ".coq", ".v", ".agda", ".thy", ".smt2", ".tla", ".dfy"})
_DATASET_EXTS = frozenset({".jsonl", ".ndjson", ".csv", ".tsv", ".parquet", ".arrow"})
_RECEIPT_EXTS = frozenset({".json", ".sha256", ".sig", ".receipt"})
_CODE_EXTS = frozenset(
    {
        ".py",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".rs",
        ".go",
        ".js",
        ".ts",
        ".sh",
        ".ps1",
        ".cu",
        ".hip",
        ".wgsl",
        ".sql",
        ".toml",
        ".yaml",
        ".yml",
        ".jinja",
    }
)
_DOCS_EXTS = frozenset({".md", ".rst", ".txt", ".tex", ".bib", ".org"})


def _normalize_ablate(ablate: str | None) -> str:
    val = (ablate or "").strip().lower()
    if val not in VALID_ABLATIONS:
        raise ValueError(f"Unsupported ablation mode {ablate!r}; expected one of {VALID_ABLATIONS}")
    return "" if val in ("", "none") else val


def classify_archive_file(rel_path: str) -> str:
    """Deterministically categorize a bundled research archive file by extension/name."""
    p = Path(rel_path)
    ext = p.suffix.lower()
    name_low = p.name.lower()
    if ext in _PROOF_EXTS:
        return "proof"
    if ext in _DATASET_EXTS:
        return "dataset"
    if ext in _RECEIPT_EXTS:
        return "receipt"
    if ext in _CODE_EXTS or name_low in ("makefile", "dockerfile"):
        return "code"
    if ext in _DOCS_EXTS or name_low in ("readme", "license"):
        return "docs"
    return "other"


# ---------------------------------------------------------------------------
# Weight-Resident Streaming Multi-Block FIPS 180-4 SHA-256 (ZERO hashlib)
# ---------------------------------------------------------------------------


def _compress_block_in_weights(
    weights: ErgoQwencoinWeights,
    chain: np.ndarray,
    block64: bytes | bytearray | memoryview,
) -> np.ndarray:
    """Compress one 64-byte SHA-256 block strictly via `schedule`/`round`/`feed` weight tensors."""
    if len(block64) != 64:
        raise ValueError(f"Expected 64-byte SHA-256 block, got {len(block64)} bytes")

    # Convert 16 big-endian uint32 words to LSB-first (16, 32) float32 bit vectors
    # matching the exact wire layout consumed by `sha256.schedule` and `sha256.round`.
    be_words_bytes = np.frombuffer(block64, dtype=np.uint8).reshape(16, 4)
    le_words_bytes = be_words_bytes[:, ::-1]
    bit_matrix = np.unpackbits(le_words_bytes, axis=1, bitorder="little").astype(np.float32)
    words: list[np.ndarray] = [bit_matrix[i] for i in range(16)]

    work = chain
    select = weights._select
    sched_run = weights.schedule.run
    round_run = weights.round.run
    for t in range(64):
        if t >= 16:
            w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
            words.append(sched_run(w_in))
        work = round_run(np.concatenate([work, words[t], select[t]]))

    return weights.feed.run(np.concatenate([chain, work]))


def _chain_to_digest_bytes(weights: ErgoQwencoinWeights, chain: np.ndarray) -> bytes:
    """Pack a 256-bit LSB-first word-order chaining state into a 32-byte big-endian digest."""
    if weights.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
        raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
    bits_8x32 = (chain > 0.5).astype(np.uint8).reshape(8, 32)
    packed_le = np.packbits(bits_8x32, axis=1, bitorder="little")
    return packed_le[:, ::-1].tobytes()


class WeightSHA256Stream:
    """Streaming arbitrary-length FIPS 180-4 SHA-256 executing strictly in safetensors weights."""

    block_size = 64
    digest_size = 32

    def __init__(
        self,
        weights: ErgoQwencoinWeights,
        engine: WeightSHA256Engine | None = None,
    ) -> None:
        self.weights = weights
        self._engine = engine
        self._chain: np.ndarray = weights.iv.copy()
        self._buf = bytearray()
        self._total_bytes = 0
        self._blocks_compressed = 0

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    def update(self, data: bytes | bytearray | memoryview) -> WeightSHA256Stream:
        view = memoryview(data).cast("B")
        n = len(view)
        if n == 0:
            return self
        self._total_bytes += n
        offset = 0

        if self._buf:
            need = 64 - len(self._buf)
            if n < need:
                self._buf.extend(view)
                return self
            self._buf.extend(view[:need])
            self._chain = _compress_block_in_weights(self.weights, self._chain, self._buf)
            self._blocks_compressed += 1
            self._buf.clear()
            offset = need

        end_full = offset + ((n - offset) // 64) * 64
        while offset < end_full:
            self._chain = _compress_block_in_weights(
                self.weights, self._chain, view[offset : offset + 64]
            )
            self._blocks_compressed += 1
            offset += 64

        if offset < n:
            self._buf.extend(view[offset:])
        return self

    def finalize_with_stats(self) -> tuple[bytes, int, int]:
        """Non-destructively pad and compress the tail blocks in weights -> `(digest32, size, blocks)`."""
        tail = bytes(self._buf) + b"\x80"
        pad_zeros = (56 - (len(tail) % 64)) % 64
        final_padded = tail + (b"\x00" * pad_zeros) + struct.pack(">Q", self._total_bytes * 8)

        chain = self._chain.copy()
        final_blocks = len(final_padded) // 64
        for off in range(0, len(final_padded), 64):
            chain = _compress_block_in_weights(self.weights, chain, final_padded[off : off + 64])

        digest = _chain_to_digest_bytes(self.weights, chain)
        total_blocks = self._blocks_compressed + final_blocks
        if self._engine is not None:
            self._engine._record_stream(self._total_bytes, total_blocks)
        return digest, self._total_bytes, total_blocks

    def digest(self) -> bytes:
        dig, _, _ = self.finalize_with_stats()
        return dig

    def hexdigest(self) -> str:
        return self.digest().hex()


class WeightSHA256Engine:
    """Weight-resident SHA-256 execution engine backed by `model-qwencoin-circuits.safetensors`."""

    def __init__(self, weights: ErgoQwencoinWeights) -> None:
        self.weights = weights
        self.total_blocks_compressed = 0
        self.total_bytes_hashed = 0
        self.single_pass_calls = 0
        self.streaming_calls = 0

    def _record_stream(self, n_bytes: int, n_blocks: int) -> None:
        self.streaming_calls += 1
        self.total_bytes_hashed += n_bytes
        self.total_blocks_compressed += n_blocks

    def new_stream(self) -> WeightSHA256Stream:
        return WeightSHA256Stream(self.weights, engine=self)

    def hash_stream(self, data: bytes | bytearray | memoryview) -> tuple[bytes, int]:
        """Hash arbitrary bytes via streaming multi-block `schedule`/`round`/`feed` compression."""
        stream = self.new_stream()
        stream.update(data)
        digest, _, blocks = stream.finalize_with_stats()
        return digest, blocks

    def hash_file(self, path: Path, chunk_size: int = 65536) -> tuple[bytes, int, int]:
        """Stream a file from disk strictly through weight-resident `schedule`/`round`/`feed` tensors."""
        stream = self.new_stream()
        with path.open("rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                stream.update(chunk)
        return stream.finalize_with_stats()

    def hash_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 strictly in weights (`pad`+compression <=120B; streaming >120B)."""
        if len(data) <= self.weights.MAX_BYTES:
            digest = self.weights.sha256_bytes(data)
            self.single_pass_calls += 1
            self.total_bytes_hashed += len(data)
            self.total_blocks_compressed += (len(data) + 9 + 63) // 64
            return digest
        digest, _ = self.hash_stream(data)
        return digest

    @property
    def total_sha256_calls(self) -> int:
        return self.single_pass_calls + self.streaming_calls


# ---------------------------------------------------------------------------
# Exact RFC-6962 Merkle Tree & Audit Path Verification (Strictly in Weights)
# ---------------------------------------------------------------------------


def largest_power_of_two_less_than(n: int) -> int:
    """Return the largest power of two strictly less than `n` (`n > 1`), per RFC-6962 Section 2.1."""
    if n <= 1:
        raise ValueError(f"Expected n > 1, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


def encode_leaf_entry(rel_path: str, size_bytes: int, file_sha256: bytes) -> bytes:
    """Canonical injective leaf payload binding POSIX path, exact byte size, and file SHA-256."""
    if "\x00" in rel_path or not rel_path:
        raise ValueError(f"Invalid relative path for leaf encoding: {rel_path!r}")
    if size_bytes < 0:
        raise ValueError(f"Negative file size: {size_bytes}")
    if len(file_sha256) != 32:
        raise ValueError(f"Expected 32-byte file digest, got {len(file_sha256)}")
    return LEAF_DOMAIN_PREFIX + rel_path.encode("utf-8") + b"\x00" + struct.pack(">Q", size_bytes) + file_sha256


def rfc6962_leaf_hash(engine: WeightSHA256Engine, leaf_data: bytes) -> bytes:
    """RFC-6962 Section 2.1 leaf hash: `SHA256_w(0x00 || leaf_data)` strictly in weights."""
    return engine.hash_bytes(RFC6962_LEAF_PREFIX + leaf_data)


def rfc6962_node_hash(engine: WeightSHA256Engine, left32: bytes, right32: bytes) -> bytes:
    """RFC-6962 Section 2.1 interior node: `SHA256_w(0x01 || left32 || right32)` strictly in weights."""
    if len(left32) != 32 or len(right32) != 32:
        raise ValueError(f"Expected 32-byte child hashes, got {len(left32)} and {len(right32)}")
    return engine.hash_bytes(RFC6962_NODE_PREFIX + left32 + right32)


def compute_bundle_commitment(
    engine: WeightSHA256Engine,
    merkle_root: bytes,
    file_count: int,
    total_bytes: int,
) -> bytes:
    """Compute compact 69-byte domain-separated bundle commitment strictly via weight SHA-256."""
    if len(merkle_root) != 32:
        raise ValueError(f"Expected 32-byte merkle_root, got {len(merkle_root)}")
    preimage = COMMITMENT_DOMAIN_PREFIX + merkle_root + struct.pack(">QQ", file_count, total_bytes)
    return engine.hash_bytes(preimage)


class RFC6962MerkleTree:
    """Exact RFC-6962 Merkle Hash Tree with memoized subtree roots and audit inclusion proofs."""

    def __init__(self, engine: WeightSHA256Engine, leaf_hashes: Sequence[bytes]) -> None:
        self.engine = engine
        self.leaf_hashes: list[bytes] = list(leaf_hashes)
        for idx, h in enumerate(self.leaf_hashes):
            if len(h) != 32:
                raise ValueError(f"Leaf {idx} hash must be 32 bytes, got {len(h)}")
        self._memo: dict[tuple[int, int], bytes] = {}
        if not self.leaf_hashes:
            self.root: bytes = engine.hash_bytes(b"")
        else:
            self.root = self._mth(0, len(self.leaf_hashes))

    def _mth(self, lo: int, hi: int) -> bytes:
        key = (lo, hi)
        cached = self._memo.get(key)
        if cached is not None:
            return cached
        span = hi - lo
        if span == 1:
            val = self.leaf_hashes[lo]
        else:
            k = largest_power_of_two_less_than(span)
            left = self._mth(lo, lo + k)
            right = self._mth(lo + k, hi)
            val = rfc6962_node_hash(self.engine, left, right)
        self._memo[key] = val
        return val

    def inclusion_proof(self, leaf_index: int) -> list[dict[str, str]]:
        """Generate RFC-6962 Section 2.1.1 audit path for `leaf_index` (bottom-to-top)."""
        n = len(self.leaf_hashes)
        if not (0 <= leaf_index < n):
            raise IndexError(f"leaf_index {leaf_index} out of range [0, {n - 1}]")
        return self._path(leaf_index, 0, n)

    def _path(self, m: int, lo: int, hi: int) -> list[dict[str, str]]:
        span = hi - lo
        if span == 1:
            return []
        k = largest_power_of_two_less_than(span)
        if m < k:
            return self._path(m, lo, lo + k) + [
                {"side": "right", "hash": self._mth(lo + k, hi).hex()}
            ]
        return self._path(m - k, lo + k, hi) + [
            {"side": "left", "hash": self._mth(lo, lo + k).hex()}
        ]


def verify_rfc6962_inclusion_proof(
    engine: WeightSHA256Engine,
    *,
    leaf_index: int,
    tree_size: int,
    leaf_hash: bytes,
    proof: Sequence[dict[str, Any]],
    expected_root: bytes,
) -> tuple[bool, str]:
    """Verify an RFC-6962 / RFC-9162 inclusion audit path strictly via weight-resident SHA-256."""
    if tree_size <= 0 or not (0 <= leaf_index < tree_size):
        return False, f"invalid leaf_index={leaf_index} for tree_size={tree_size}"
    if len(leaf_hash) != 32 or len(expected_root) != 32:
        return False, "leaf_hash and expected_root must be 32 bytes"

    fn = leaf_index
    sn = tree_size - 1
    cur = leaf_hash

    for step_idx, step in enumerate(proof):
        if sn == 0:
            return False, f"unexpected trailing proof step at index {step_idx}"
        if not isinstance(step, dict) or "hash" not in step:
            return False, f"malformed proof step at index {step_idx}"
        try:
            sib = bytes.fromhex(str(step["hash"]))
        except ValueError:
            return False, f"non-hex sibling hash at step {step_idx}"
        if len(sib) != 32:
            return False, f"sibling hash must be 32 bytes at step {step_idx}"

        declared_side = step.get("side")
        if (fn & 1) or (fn == sn):
            expected_side = "left"
            if declared_side is not None and declared_side != expected_side:
                return (
                    False,
                    f"proof side mismatch at step {step_idx}: got {declared_side!r}, expected 'left'",
                )
            cur = rfc6962_node_hash(engine, sib, cur)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            expected_side = "right"
            if declared_side is not None and declared_side != expected_side:
                return (
                    False,
                    f"proof side mismatch at step {step_idx}: got {declared_side!r}, expected 'right'",
                )
            cur = rfc6962_node_hash(engine, cur, sib)

        fn >>= 1
        sn >>= 1

    if sn != 0:
        return False, "truncated RFC-6962 audit path"
    if cur != expected_root:
        return False, "recomputed root does not match expected merkle_root"
    return True, "ok"


# ---------------------------------------------------------------------------
# Deterministic Directory Scanner, Receipt Builder, Card Renderer & Verifier
# ---------------------------------------------------------------------------


def _rel_if_inside(root_resolved: Path, target_path: Path) -> str | None:
    try:
        rel = target_path.resolve().relative_to(root_resolved)
    except ValueError:
        return None
    return rel.as_posix()


def _scan_directory(
    bundle_dir: Path,
    *,
    excluded_rel_paths: set[str],
    exclude_globs: Sequence[str] = (),
) -> tuple[list[tuple[str, Path]], list[str]]:
    """Deterministically collect all regular files under `bundle_dir` sorted by UTF-8 POSIX path."""
    root_resolved = bundle_dir.resolve(strict=True)
    if not root_resolved.is_dir():
        raise NotADirectoryError(f"Bundle target is not a directory: {bundle_dir.name}")

    collected: list[tuple[str, Path]] = []
    errors: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_dir = Path(dirpath)
        for fname in filenames:
            fpath = cur_dir / fname
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            if rel_posix in excluded_rel_paths:
                continue
            if any(fnmatch.fnmatch(rel_posix, pat) for pat in exclude_globs):
                continue
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve(strict=True)
                    resolved.relative_to(root_resolved)
                except (OSError, ValueError):
                    errors.append(f"symlink_escapes_bundle_root:{rel_posix}")
                    continue
            if not fpath.is_file():
                continue
            collected.append((rel_posix, fpath))

    collected.sort(key=lambda item: item[0].encode("utf-8"))
    return collected, errors


@dataclass
class VerificationFinding:
    code: str
    path: str
    detail: str


@dataclass
class VerificationReport:
    verified: bool
    status: str
    schema_version: str
    bundle_name: str
    ablate: str
    files_expected: int
    files_found: int
    files_verified: int
    missing_files: list[str] = field(default_factory=list)
    extra_files: list[str] = field(default_factory=list)
    tampered_files: list[str] = field(default_factory=list)
    proof_failures: list[str] = field(default_factory=list)
    expected_merkle_root: str = ""
    computed_merkle_root: str = ""
    expected_commitment: str = ""
    computed_commitment: str = ""
    total_blocks_compressed: int = 0
    total_sha256_calls: int = 0
    in_weights: bool = True
    zero_hashlib: bool = True
    findings: list[VerificationFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "status": self.status,
            "schema_version": self.schema_version,
            "bundle_name": self.bundle_name,
            "ablate": self.ablate,
            "files_expected": self.files_expected,
            "files_found": self.files_found,
            "files_verified": self.files_verified,
            "missing_files": list(self.missing_files),
            "extra_files": list(self.extra_files),
            "tampered_files": list(self.tampered_files),
            "proof_failures": list(self.proof_failures),
            "expected_merkle_root": self.expected_merkle_root,
            "computed_merkle_root": self.computed_merkle_root,
            "expected_commitment": self.expected_commitment,
            "computed_commitment": self.computed_commitment,
            "total_blocks_compressed": self.total_blocks_compressed,
            "total_sha256_calls": self.total_sha256_calls,
            "in_weights": self.in_weights,
            "zero_hashlib": self.zero_hashlib,
            "findings": [asdict(f) for f in self.findings],
        }


def render_receipt_card(receipt: dict[str, Any]) -> str:
    """Render a deterministic, portable Markdown Reproducibility Receipt Card (`REPRO-RECEIPT-CARD.md`)."""
    summary = receipt["summary"]
    engine = receipt["weight_engine"]
    bundle_name = receipt["bundle_name"]
    files = receipt["files"]
    cat_counts: dict[str, int] = summary.get("category_counts", {})
    cat_bytes: dict[str, int] = summary.get("category_bytes", {})

    lines: list[str] = [
        f"# Reproducibility Archive Receipt Card — `{bundle_name}`",
        "",
        "Deterministic, tamper-evident reproducibility receipt computed strictly inside",
        f"`{engine['shard_filename']}` neural weight tensors with **zero `hashlib`**.",
        "",
        "## Cryptographic Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Schema Version | `{receipt['schema_version']}` |",
        f"| Bundle Name | `{bundle_name}` |",
        f"| Hash Algorithm | `{receipt['hash_algorithm']}` |",
        f"| Merkle Specification | `{receipt['merkle_spec']}` |",
        f"| Weight Shard | `{engine['shard_filename']}` ({engine['shard_tensor_count']} tensors) |",
        f"| SHA-256 Weight Stages | `{', '.join(engine['sha256_stages'])}` |",
        f"| Weight Ablation Mode | `{engine['ablate']}` |",
        f"| In-Weights Execution | `{engine['in_weights']}` (`zero_hashlib={engine['zero_hashlib']}`) |",
        f"| Files Sealed | `{summary['file_count']}` |",
        f"| Total Archive Size | `{summary['total_bytes']}` bytes |",
        f"| SHA-256 Weight Blocks | `{summary['total_sha256_blocks']}` (64-byte compressions) |",
        f"| **RFC-6962 Merkle Root** | `{summary['merkle_root']}` |",
        f"| **Bundle Commitment** | `{summary['bundle_commitment']}` |",
        "",
        "## Archive Composition",
        "",
        "| Category | Files | Bytes |",
        "| --- | ---: | ---: |",
    ]

    for cat in ("code", "receipt", "dataset", "proof", "docs", "other"):
        cnt = cat_counts.get(cat, 0)
        b_sz = cat_bytes.get(cat, 0)
        if cnt > 0:
            lines.append(f"| `{cat}` | {cnt} | {b_sz} |")
    if not any(cat_counts.values()):
        lines.append("| *(empty archive)* | 0 | 0 |")

    lines.extend(
        [
            "",
            "## Sealed File Manifest",
            "",
            "| # | Relative Path | Category | Size (B) | Blocks | File SHA-256 (Weight-Resident) | RFC-6962 Leaf Hash |",
            "| ---: | --- | --- | ---: | ---: | --- | --- |",
        ]
    )

    if files:
        for entry in files:
            lines.append(
                f"| {entry['index']} | `{entry['path']}` | `{entry['category']}` | "
                f"{entry['size_bytes']} | {entry['sha256_blocks']} | "
                f"`{entry['sha256']}` | `{entry['leaf_hash'][:16]}...` |"
            )
    else:
        lines.append("| - | *(no files)* | - | 0 | 0 | - | - |")

    excluded = receipt.get("excluded_paths", [])
    if excluded:
        lines.extend(
            [
                "",
                "## Excluded Receipt Artifacts",
                "",
                "Excluded from archive hashing so in-place receipts verify cleanly:",
                "",
            ]
        )
        for ex in excluded:
            lines.append(f"- `{ex}`")

    lines.extend(
        [
            "",
            "## Independent Weight-Resident Verification",
            "",
            "Re-hash every file and RFC-6962 inclusion proof strictly in safetensors weights:",
            "",
            "```bash",
            f"python -B repro_bundle.py --verify-bundle <archive_dir>",
            "```",
            "",
            "Prove weight sensitivity via round-stage ablation (expected to fail verification):",
            "",
            "```bash",
            f"python -B repro_bundle.py --verify-bundle <archive_dir> --ablate=round",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def create_bundle(
    bundle_dir: Path | str,
    *,
    output_dir: Path | str | None = None,
    receipt_json_path: Path | str | None = None,
    receipt_card_path: Path | str | None = None,
    bundle_name: str | None = None,
    exclude_globs: Sequence[str] = (),
    shard_path: Path | str = DEFAULT_SHARD_PATH,
    ablate: str = "",
    weights: ErgoQwencoinWeights | None = None,
    write_outputs: bool = True,
) -> dict[str, Any]:
    """Scan `bundle_dir`, compute weight-resident file digests & RFC-6962 Merkle root, and emit receipts."""
    ablate_norm = _normalize_ablate(ablate)
    if weights is None:
        weights = ErgoQwencoinWeights(shard_path, ablate=ablate_norm)
    engine = WeightSHA256Engine(weights)

    root_dir = Path(bundle_dir).resolve(strict=True)
    if not root_dir.is_dir():
        raise NotADirectoryError(f"Expected a directory to bundle: {bundle_dir}")

    out_dir = Path(output_dir).resolve() if output_dir is not None else root_dir
    json_out = Path(receipt_json_path).resolve() if receipt_json_path is not None else (out_dir / RECEIPT_JSON_NAME)
    card_out = Path(receipt_card_path).resolve() if receipt_card_path is not None else (out_dir / RECEIPT_CARD_NAME)

    excluded_rel: set[str] = {RECEIPT_JSON_NAME, RECEIPT_CARD_NAME}
    for candidate in (json_out, card_out):
        rel = _rel_if_inside(root_dir, candidate)
        if rel is not None:
            excluded_rel.add(rel)

    norm_globs = sorted({str(g) for g in exclude_globs if str(g).strip()})
    scanned_files, scan_errors = _scan_directory(
        root_dir,
        excluded_rel_paths=excluded_rel,
        exclude_globs=norm_globs,
    )
    if scan_errors:
        raise ValueError(f"Unsafe entries detected in bundle directory: {scan_errors}")

    file_records: list[dict[str, Any]] = []
    leaf_hashes: list[bytes] = []
    cat_counts: dict[str, int] = {}
    cat_bytes: dict[str, int] = {}
    total_bytes = 0
    total_file_blocks = 0

    for idx, (rel_posix, fpath) in enumerate(scanned_files):
        digest32, size_bytes, blocks = engine.hash_file(fpath)
        leaf_payload = encode_leaf_entry(rel_posix, size_bytes, digest32)
        leaf_h = rfc6962_leaf_hash(engine, leaf_payload)
        cat = classify_archive_file(rel_posix)

        leaf_hashes.append(leaf_h)
        total_bytes += size_bytes
        total_file_blocks += blocks
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        cat_bytes[cat] = cat_bytes.get(cat, 0) + size_bytes

        file_records.append(
            {
                "index": idx,
                "path": rel_posix,
                "size_bytes": size_bytes,
                "sha256": digest32.hex(),
                "sha256_blocks": blocks,
                "category": cat,
                "leaf_hash": leaf_h.hex(),
            }
        )

    tree = RFC6962MerkleTree(engine, leaf_hashes)
    for idx, rec in enumerate(file_records):
        rec["merkle_proof"] = tree.inclusion_proof(idx)

    commitment = compute_bundle_commitment(engine, tree.root, len(file_records), total_bytes)

    resolved_name = (bundle_name or root_dir.name or "research-archive").strip()
    shard_filename = weights.reader.path.name
    shard_tensor_count = len(weights.reader.tensor_names())

    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "bundle_name": resolved_name,
        "hash_algorithm": "SHA-256 (FIPS 180-4)",
        "merkle_spec": "RFC-6962",
        "weight_engine": {
            "shard_filename": shard_filename,
            "shard_tensor_count": shard_tensor_count,
            "sha256_stages": ["pad", "schedule", "round", "feed"],
            "ablate": weights.ablate or "none",
            "in_weights": True,
            "zero_hashlib": True,
        },
        "excluded_paths": sorted(excluded_rel),
        "exclude_globs": norm_globs,
        "summary": {
            "file_count": len(file_records),
            "total_bytes": total_bytes,
            "total_sha256_blocks": total_file_blocks,
            "merkle_root": tree.root.hex(),
            "bundle_commitment": commitment.hex(),
            "category_counts": {k: cat_counts[k] for k in sorted(cat_counts)},
            "category_bytes": {k: cat_bytes[k] for k in sorted(cat_bytes)},
        },
        "files": file_records,
    }

    if write_outputs:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        card_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps(receipt, indent=2, sort_keys=False, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        card_out.write_text(render_receipt_card(receipt), encoding="utf-8")

    return receipt


def verify_bundle(
    bundle_dir: Path | str,
    *,
    receipt_path: Path | str | None = None,
    shard_path: Path | str = DEFAULT_SHARD_PATH,
    ablate: str = "",
    weights: ErgoQwencoinWeights | None = None,
) -> VerificationReport:
    """Independently re-hash every file & RFC-6962 inclusion proof strictly in safetensors weights."""
    ablate_norm = _normalize_ablate(ablate)
    if weights is None:
        weights = ErgoQwencoinWeights(shard_path, ablate=ablate_norm)
    engine = WeightSHA256Engine(weights)

    root_dir = Path(bundle_dir).resolve(strict=True)
    if not root_dir.is_dir():
        raise NotADirectoryError(f"Expected a directory to verify: {bundle_dir}")

    rec_file = Path(receipt_path).resolve() if receipt_path is not None else (root_dir / RECEIPT_JSON_NAME)
    if not rec_file.is_file():
        return VerificationReport(
            verified=False,
            status="FAILED",
            schema_version=SCHEMA_VERSION,
            bundle_name=root_dir.name,
            ablate=weights.ablate or "none",
            files_expected=0,
            files_found=0,
            files_verified=0,
            findings=[
                VerificationFinding(
                    code="RECEIPT_NOT_FOUND",
                    path=rec_file.name,
                    detail="Bundle receipt JSON file does not exist.",
                )
            ],
        )

    try:
        receipt = json.loads(rec_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return VerificationReport(
            verified=False,
            status="FAILED",
            schema_version=SCHEMA_VERSION,
            bundle_name=root_dir.name,
            ablate=weights.ablate or "none",
            files_expected=0,
            files_found=0,
            files_verified=0,
            findings=[
                VerificationFinding(
                    code="RECEIPT_PARSE_ERROR",
                    path=rec_file.name,
                    detail=f"Could not parse receipt JSON: {exc}",
                )
            ],
        )

    findings: list[VerificationFinding] = []

    schema_ver = str(receipt.get("schema_version", ""))
    if schema_ver != SCHEMA_VERSION:
        findings.append(
            VerificationFinding(
                code="SCHEMA_VERSION_MISMATCH",
                path=rec_file.name,
                detail=f"Expected schema_version={SCHEMA_VERSION!r}, got {schema_ver!r}",
            )
        )

    rec_engine = receipt.get("weight_engine") or {}
    if str(rec_engine.get("ablate", "none")) != "none":
        findings.append(
            VerificationFinding(
                code="RECEIPT_ABLATED",
                path=rec_file.name,
                detail=f"Receipt was generated under ablated weights (ablate={rec_engine.get('ablate')!r}).",
            )
        )
    if weights.ablate != "":
        findings.append(
            VerificationFinding(
                code="ABLATED_WEIGHTS_ACTIVE",
                path=weights.reader.path.name,
                detail=f"Verification running with ablated weight stage: ablate={weights.ablate!r}.",
            )
        )

    bundle_name = str(receipt.get("bundle_name", root_dir.name))
    summary = receipt.get("summary") or {}
    expected_root_hex = str(summary.get("merkle_root", "")).lower()
    expected_commit_hex = str(summary.get("bundle_commitment", "")).lower()
    manifest_files = receipt.get("files")
    if not isinstance(manifest_files, list):
        findings.append(
            VerificationFinding(
                code="MANIFEST_INTEGRITY_ERROR",
                path=rec_file.name,
                detail="Receipt 'files' field is missing or not a list.",
            )
        )
        manifest_files = []

    excluded_rel: set[str] = {str(p) for p in receipt.get("excluded_paths", [RECEIPT_JSON_NAME, RECEIPT_CARD_NAME])}
    rel_receipt = _rel_if_inside(root_dir, rec_file)
    if rel_receipt is not None:
        excluded_rel.add(rel_receipt)
    exclude_globs = [str(g) for g in receipt.get("exclude_globs", [])]

    scanned_files, scan_errors = _scan_directory(
        root_dir,
        excluded_rel_paths=excluded_rel,
        exclude_globs=exclude_globs,
    )
    for err in scan_errors:
        findings.append(
            VerificationFinding(
                code="UNSAFE_ARCHIVE_ENTRY",
                path=err,
                detail="Detected unsafe or escaping symlink inside bundle directory.",
            )
        )

    actual_by_path: dict[str, Path] = {rel: fpath for rel, fpath in scanned_files}
    expected_paths_order: list[str] = []
    seen_manifest_paths: set[str] = set()

    for pos, entry in enumerate(manifest_files):
        if not isinstance(entry, dict) or "path" not in entry:
            findings.append(
                VerificationFinding(
                    code="MANIFEST_INTEGRITY_ERROR",
                    path=f"index:{pos}",
                    detail="Malformed manifest entry.",
                )
            )
            continue
        rpath = str(entry["path"])
        if rpath in seen_manifest_paths:
            findings.append(
                VerificationFinding(
                    code="MANIFEST_DUPLICATE_PATH",
                    path=rpath,
                    detail="Duplicate file entry in receipt manifest.",
                )
            )
        seen_manifest_paths.add(rpath)
        expected_paths_order.append(rpath)
        if entry.get("index") != pos:
            findings.append(
                VerificationFinding(
                    code="MANIFEST_INDEX_MISMATCH",
                    path=rpath,
                    detail=f"Expected index {pos}, found {entry.get('index')!r}.",
                )
            )

    if expected_paths_order != sorted(expected_paths_order, key=lambda s: s.encode("utf-8")):
        findings.append(
            VerificationFinding(
                code="MANIFEST_ORDER_INVALID",
                path=rec_file.name,
                detail="Manifest entries are not canonically sorted by UTF-8 POSIX relative path.",
            )
        )

    # Detect extra unverified files on disk
    extra_files = sorted(set(actual_by_path.keys()) - seen_manifest_paths)
    for ex in extra_files:
        findings.append(
            VerificationFinding(
                code="EXTRA_UNVERIFIED_FILE",
                path=ex,
                detail="File exists in bundle directory but is not sealed in REPRO-BUNDLE-RECEIPT.json.",
            )
        )

    try:
        expected_root_bytes = bytes.fromhex(expected_root_hex)
        if len(expected_root_bytes) != 32:
            raise ValueError("merkle_root length != 32")
    except ValueError:
        expected_root_bytes = b""
        findings.append(
            VerificationFinding(
                code="INVALID_MERKLE_ROOT",
                path=rec_file.name,
                detail=f"Malformed expected merkle_root: {expected_root_hex!r}",
            )
        )

    missing_files: list[str] = []
    tampered_files: list[str] = []
    proof_failures: list[str] = []
    files_verified = 0

    recomputed_leaf_hashes: list[bytes] = []
    recomputed_total_bytes = 0
    recomputed_total_blocks = 0
    tree_size = len(manifest_files)

    for pos, entry in enumerate(manifest_files):
        if not isinstance(entry, dict) or "path" not in entry:
            continue
        rel_posix = str(entry["path"])
        exp_size = int(entry.get("size_bytes", -1))
        exp_sha = str(entry.get("sha256", "")).lower()
        exp_leaf = str(entry.get("leaf_hash", "")).lower()
        proof = entry.get("merkle_proof", [])

        fpath = actual_by_path.get(rel_posix)
        if fpath is None:
            missing_files.append(rel_posix)
            findings.append(
                VerificationFinding(
                    code="MISSING_FILE",
                    path=rel_posix,
                    detail="Sealed file is missing from bundle directory.",
                )
            )
            continue

        digest32, actual_size, blocks = engine.hash_file(fpath)
        actual_sha = digest32.hex()
        recomputed_total_bytes += actual_size
        recomputed_total_blocks += blocks

        file_ok = True
        if actual_size != exp_size:
            file_ok = False
            findings.append(
                VerificationFinding(
                    code="FILE_SIZE_MISMATCH",
                    path=rel_posix,
                    detail=f"Expected {exp_size} bytes, observed {actual_size} bytes.",
                )
            )

        if actual_sha != exp_sha:
            file_ok = False
            findings.append(
                VerificationFinding(
                    code="FILE_DIGEST_MISMATCH",
                    path=rel_posix,
                    detail=f"Weight-resident SHA-256 mismatch: expected {exp_sha}, computed {actual_sha}.",
                )
            )

        leaf_payload = encode_leaf_entry(rel_posix, actual_size, digest32)
        computed_leaf = rfc6962_leaf_hash(engine, leaf_payload)
        recomputed_leaf_hashes.append(computed_leaf)

        if computed_leaf.hex() != exp_leaf:
            file_ok = False
            findings.append(
                VerificationFinding(
                    code="LEAF_HASH_MISMATCH",
                    path=rel_posix,
                    detail=f"RFC-6962 leaf hash mismatch: expected {exp_leaf}, computed {computed_leaf.hex()}.",
                )
            )

        if expected_root_bytes:
            proof_ok, proof_reason = verify_rfc6962_inclusion_proof(
                engine,
                leaf_index=pos,
                tree_size=tree_size,
                leaf_hash=computed_leaf,
                proof=proof if isinstance(proof, list) else [],
                expected_root=expected_root_bytes,
            )
            if not proof_ok:
                file_ok = False
                proof_failures.append(rel_posix)
                findings.append(
                    VerificationFinding(
                        code="MERKLE_PROOF_INVALID",
                        path=rel_posix,
                        detail=f"RFC-6962 inclusion proof failed in weights: {proof_reason}",
                    )
                )

        if file_ok:
            files_verified += 1
        else:
            tampered_files.append(rel_posix)

    # Recompute complete RFC-6962 Merkle root & commitment strictly in weights
    recomputed_tree = RFC6962MerkleTree(engine, recomputed_leaf_hashes)
    computed_root_hex = recomputed_tree.root.hex()
    if computed_root_hex != expected_root_hex:
        findings.append(
            VerificationFinding(
                code="MERKLE_ROOT_MISMATCH",
                path=rec_file.name,
                detail=f"Expected RFC-6962 root {expected_root_hex}, computed {computed_root_hex}.",
            )
        )

    computed_commit_hex = compute_bundle_commitment(
        engine,
        recomputed_tree.root,
        len(recomputed_leaf_hashes),
        recomputed_total_bytes,
    ).hex()
    if computed_commit_hex != expected_commit_hex:
        findings.append(
            VerificationFinding(
                code="BUNDLE_COMMITMENT_MISMATCH",
                path=rec_file.name,
                detail=f"Expected bundle commitment {expected_commit_hex}, computed {computed_commit_hex}.",
            )
        )

    if summary.get("file_count") != len(manifest_files):
        findings.append(
            VerificationFinding(
                code="SUMMARY_MISMATCH",
                path=rec_file.name,
                detail=f"summary.file_count={summary.get('file_count')} != len(files)={len(manifest_files)}",
            )
        )
    if not missing_files and summary.get("total_bytes") != recomputed_total_bytes:
        findings.append(
            VerificationFinding(
                code="SUMMARY_MISMATCH",
                path=rec_file.name,
                detail=f"summary.total_bytes={summary.get('total_bytes')} != recomputed={recomputed_total_bytes}",
            )
        )
    if not missing_files and summary.get("total_sha256_blocks") != recomputed_total_blocks:
        findings.append(
            VerificationFinding(
                code="SUMMARY_MISMATCH",
                path=rec_file.name,
                detail=(
                    f"summary.total_sha256_blocks={summary.get('total_sha256_blocks')} "
                    f"!= recomputed={recomputed_total_blocks}"
                ),
            )
        )

    verified = len(findings) == 0
    return VerificationReport(
        verified=verified,
        status="VERIFIED" if verified else "FAILED",
        schema_version=schema_ver or SCHEMA_VERSION,
        bundle_name=bundle_name,
        ablate=weights.ablate or "none",
        files_expected=len(manifest_files),
        files_found=len(actual_by_path),
        files_verified=files_verified,
        missing_files=missing_files,
        extra_files=extra_files,
        tampered_files=tampered_files,
        proof_failures=proof_failures,
        expected_merkle_root=expected_root_hex,
        computed_merkle_root=computed_root_hex,
        expected_commitment=expected_commit_hex,
        computed_commitment=computed_commit_hex,
        total_blocks_compressed=engine.total_blocks_compressed,
        total_sha256_calls=engine.total_sha256_calls,
        in_weights=True,
        zero_hashlib=True,
        findings=findings,
    )


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Weight-Resident Cryptographic Reproducibility & Verifiable Research Archive Bundler "
            "(strictly inside model-qwencoin-circuits.safetensors, ZERO hashlib)."
        )
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target archive directory to bundle (or verify when --verify-bundle is set without a path).",
    )
    parser.add_argument(
        "--dir",
        dest="dir_opt",
        default=None,
        help="Target archive directory (alternative to positional target).",
    )
    parser.add_argument(
        "--verify-bundle",
        nargs="?",
        const="__USE_DIR__",
        default=None,
        metavar="DIR",
        help="Verify a bundled directory against its REPRO-BUNDLE-RECEIPT.json strictly in weights.",
    )
    parser.add_argument(
        "--hash-file",
        default=None,
        metavar="FILE",
        help="Compute exact FIPS 180-4 SHA-256 of a single file strictly via weight-resident streaming.",
    )
    parser.add_argument(
        "--receipt",
        default=None,
        help="Explicit path to REPRO-BUNDLE-RECEIPT.json when verifying.",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory to write REPRO-BUNDLE-RECEIPT.json and REPRO-RECEIPT-CARD.md (defaults to archive dir).",
    )
    parser.add_argument(
        "--bundle-name",
        default=None,
        help="Override bundle_name metadata recorded in the receipt (defaults to archive directory basename).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Repeatable glob pattern of archive-relative POSIX paths to exclude.",
    )
    parser.add_argument(
        "--shard",
        default=str(DEFAULT_SHARD_PATH),
        help="Path to model-qwencoin-circuits.safetensors.",
    )
    parser.add_argument(
        "--ablate",
        default="",
        choices=list(VALID_ABLATIONS),
        help="Ablate SHA-256 weight circuit stage (e.g., --ablate=round) to prove weight execution.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output to stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    ablate_norm = _normalize_ablate(args.ablate)

    if args.hash_file is not None:
        weights = ErgoQwencoinWeights(args.shard, ablate=ablate_norm)
        engine = WeightSHA256Engine(weights)
        target_file = Path(args.hash_file)
        digest32, size_bytes, blocks = engine.hash_file(target_file)
        payload = {
            "file": target_file.name,
            "size_bytes": size_bytes,
            "sha256": digest32.hex(),
            "sha256_blocks": blocks,
            "ablate": weights.ablate or "none",
            "in_weights": True,
            "zero_hashlib": True,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"{payload['sha256']}  {payload['file']} ({size_bytes} B, {blocks} weight blocks)")
        return 0

    if args.verify_bundle is not None:
        verify_dir = args.dir_opt or args.target if args.verify_bundle == "__USE_DIR__" else args.verify_bundle
        if not verify_dir:
            parser.error("--verify-bundle requires a directory path (positional, --dir, or --verify-bundle DIR)")
        report = verify_bundle(
            verify_dir,
            receipt_path=args.receipt,
            shard_path=args.shard,
            ablate=ablate_norm,
        )
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(
                f"STATUS={report.status} bundle={report.bundle_name} "
                f"verified={report.files_verified}/{report.files_expected} "
                f"ablate={report.ablate} root={report.computed_merkle_root}"
            )
            for finding in report.findings:
                print(f"  [{finding.code}] {finding.path}: {finding.detail}")
        return 0 if report.verified else 2

    bundle_dir = args.dir_opt or args.target
    if not bundle_dir:
        parser.error("Provide a directory to bundle or pass --verify-bundle DIR / --hash-file FILE")

    receipt = create_bundle(
        bundle_dir,
        output_dir=args.output_dir,
        bundle_name=args.bundle_name,
        exclude_globs=args.exclude,
        shard_path=args.shard,
        ablate=ablate_norm,
        write_outputs=True,
    )
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        s = receipt["summary"]
        print(
            f"BUNDLED={receipt['bundle_name']} files={s['file_count']} "
            f"bytes={s['total_bytes']} blocks={s['total_sha256_blocks']} "
            f"merkle_root={s['merkle_root']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
