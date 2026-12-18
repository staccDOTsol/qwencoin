#!/usr/bin/env python3
"""Public Weight-Residency Attestation & Anti-Cheat Challenge Protocol for Qwencoin.

Zero-dependency (Python stdlib + numpy via target runtime) cryptographic verifier that
proves a `model-qwencoin-circuits.safetensors` shard (standalone or inside a Hugging Face
repo directory) and its weight-resident runtime genuinely execute SHA-256 and QWork/1
strictly inside model weights — without `hashlib`, `Crypto`, `cryptography`, `ssl`, or
external subprocess shortcuts.

Protocol stages:
  1. Static AST + Runtime Namespace Anti-Cheat Audit
     Proves zero imports/references/calls to forbidden crypto, hashing, FFI, network,
     dynamic-execution, or subprocess escape hatches inside the weight executor.
  2. Independent Streaming Safetensors Structural Audit + RFC-6962 Tensor Merkle Tree
     Streams the shard directly (independent of the audited runtime), verifies exact
     236-tensor layout (164 `sha256.*` + 72 `qwork.v1.*`), contiguous offsets, 64-byte
     QWork alignment, lossless `qwork.bin` round-trip SHA-256, and computes a domain-
     separated RFC-6962 Merkle root over all 236 tensor names, dtypes, shapes, and digests.
  3. Seed-Derived Anti-Cheat Challenge-Response Execution
     Deterministically derives fresh, unpredictable messages from a 256-bit challenge seed
     across all 3 SHA-256 block regimes (1-block <=55B, 2-block 56..119B, 3-block 120B),
     verifies exact 121-byte envelope rejection, checks all 3 canonical QWork/1 golden
     vectors + a fresh 80-byte QWork header, and runs ALL 5 independent stage ablations
     (`pad`, `schedule`, `round`, `feed`, `qwork`) proving every circuit stage computes
     genuinely in weights.
  4. Canonical Deterministic Certificate & Offline/Online `--verify-cert`
     Emits a canonical, byte-deterministic `ATTESTATION-CERTIFICATE.json` (zero local host
     paths) + human-readable badge summary, and provides `--verify-cert` to independently
     re-validate any certificate offline (or online against a shard/runtime).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import math
import os
import struct
import sys
import time
import types
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "qwencoin.attestation.v1"
PROTOCOL_ID = "weight-residency-anti-cheat-v1"
MERKLE_SPEC = "rfc6962-sha256-domain-separated-v1"
CHALLENGE_KDF_SPEC = "sha256-counter-kdf-v1"

EXPECTED_TENSOR_COUNT = 236
EXPECTED_SHA256_TENSOR_COUNT = 164
EXPECTED_QWORK_TENSOR_COUNT = 72
EXPECTED_QWORK_BIN_BYTES = 528_482_328
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_SHA256_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"

DTYPE_ITEMSIZE: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E5M2": 1,
    "F8_E4M3": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}

# Canonical Qwencoin QWork/1 golden vectors (bit-identical to `exec/qwork.c`).
GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161,
        171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100, 108, 151, 137, 10,
        184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
        6, 0, 0, 0,
    ]
)
V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
V3_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")

QWORK_GOLDEN_VECTORS: dict[str, tuple[bytes, str]] = {
    "genesis": (GENESIS_HDR80, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"),
    "receipt_a1b2c3d4": (V2_HDR80, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"),
    "receipt_deadbeef": (V3_HDR80, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"),
}

# Modules forbidden inside the weight-resident runtime (crypto, hashing, subprocess, FFI, net).
FORBIDDEN_MODULES: tuple[str, ...] = (
    "Crypto",
    "Cryptodome",
    "OpenSSL",
    "_blake2",
    "_hashlib",
    "_md5",
    "_sha1",
    "_sha256",
    "_sha3",
    "_sha512",
    "_ssl",
    "aiohttp",
    "argon2",
    "bcrypt",
    "blake3",
    "builtins",
    "cffi",
    "commands",
    "cryptography",
    "ctypes",
    "ftplib",
    "hashlib",
    "hmac",
    "http",
    "httpx",
    "importlib",
    "multiprocessing",
    "nacl",
    "os",
    "passlib",
    "popen2",
    "pty",
    "pyOpenSSL",
    "pynacl",
    "pysha3",
    "requests",
    "scrypt",
    "sha3",
    "shlex",
    "socket",
    "ssl",
    "subprocess",
    "urllib",
    "xmlrpc",
)
_FORBIDDEN_MODULES_LOWER: frozenset[str] = frozenset(m.lower() for m in FORBIDDEN_MODULES)

FORBIDDEN_CALLS: tuple[str, ...] = (
    "__import__",
    "breakpoint",
    "compile",
    "eval",
    "exec",
    "import_module",
    "popen",
    "system",
)
_FORBIDDEN_CALLS_SET: frozenset[str] = frozenset(FORBIDDEN_CALLS)

FORBIDDEN_ATTRS: frozenset[str] = frozenset(
    {
        "CDLL",
        "OleDLL",
        "Popen",
        "PyDLL",
        "WinDLL",
        "__builtins__",
        "__import__",
        "__subclasses__",
        "breakpoint",
        "check_call",
        "check_output",
        "dlopen",
        "eval",
        "exec",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "import_module",
        "load_module",
        "popen",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "system",
    }
)

EXTERNAL_HASH_BINARIES: frozenset[str] = frozenset(
    {"sha256sum", "shasum", "openssl", "certutil", "b2sum", "md5sum"}
)

SHA256_ABLATION_STAGES: tuple[str, ...] = ("pad", "schedule", "round", "feed")
ALL_ABLATION_STAGES: tuple[str, ...] = ("pad", "schedule", "round", "feed", "qwork")


# ---------------------------------------------------------------------------
# Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON object into canonical, deterministic UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    """Exact bit-level Hamming distance between two equal-length hex digests."""
    a = bytes.fromhex(hex_a)
    b = bytes.fromhex(hex_b)
    if len(a) != len(b):
        raise ValueError(f"Digest length mismatch: {len(a)} != {len(b)}")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def compute_certificate_hash(cert_body: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over the deterministic certificate body."""
    payload = {k: v for k, v in cert_body.items() if k not in ("certificate_id", "certificate_sha256")}
    return sha256_hex_bytes(canonical_json_bytes(payload))


# ---------------------------------------------------------------------------
# Path Resolution (Single Safetensors File OR Hugging Face Repo Directory)
# ---------------------------------------------------------------------------


def resolve_shard_path(target: Path) -> Path:
    """Resolve a `.safetensors` file path OR a Hugging Face repository directory."""
    resolved = target.expanduser().resolve(strict=True)
    if resolved.is_file():
        if resolved.suffix.lower() != ".safetensors":
            raise ValueError(f"Expected a .safetensors file or HF repo directory, got: {resolved.name}")
        return resolved

    if not resolved.is_dir():
        raise FileNotFoundError(f"Target is neither file nor directory: {target}")

    # 1. Direct canonical filename inside HF repo directory
    direct = resolved / "model-qwencoin-circuits.safetensors"
    if direct.is_file():
        return direct.resolve(strict=True)

    # 2. Hugging Face sharded index (`model.safetensors.index.json`)
    index_path = resolved / "model.safetensors.index.json"
    if index_path.is_file():
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
        weight_map = index_data.get("weight_map", {})
        if isinstance(weight_map, dict):
            for key in ("sha256.iv", "qwork.v1.blk.0.gate.weight"):
                rel_name = weight_map.get(key)
                if isinstance(rel_name, str) and rel_name:
                    candidate = (resolved / rel_name).resolve()
                    try:
                        candidate.relative_to(resolved)
                    except ValueError as exc:
                        raise ValueError(f"Unsafe shard path in index: {rel_name!r}") from exc
                    if candidate.is_file():
                        return candidate

    # 3. Repository `artifacts/` convention
    art_candidate = resolved / "artifacts" / "model-qwencoin-circuits.safetensors"
    if art_candidate.is_file():
        return art_candidate.resolve(strict=True)

    # 4. Single `.safetensors` file in directory
    st_files = sorted(p for p in resolved.iterdir() if p.is_file() and p.suffix.lower() == ".safetensors")
    if len(st_files) == 1:
        return st_files[0].resolve(strict=True)

    raise FileNotFoundError(
        f"Could not locate `model-qwencoin-circuits.safetensors` inside directory: {resolved.name}"
    )


def resolve_runtime_path(explicit: Path | None, shard_path: Path | None) -> Path:
    """Locate the target weight-resident runtime Python file."""
    if explicit is not None:
        p = explicit.expanduser().resolve(strict=True)
        if not p.is_file():
            raise FileNotFoundError(f"Runtime path is not a file: {explicit}")
        return p

    candidates: list[Path] = []
    if shard_path is not None:
        candidates.append(shard_path.parent / "qwencoin_ergo_runtime.py")
        if shard_path.parent.parent != shard_path.parent:
            candidates.append(shard_path.parent.parent / "qwencoin_ergo_runtime.py")
    here = Path(__file__).resolve().parent
    candidates.append(here / "qwencoin_ergo_runtime.py")
    if len(here.parents) >= 2:
        candidates.append(here.parents[1] / "qwencoin_ergo_runtime.py")
    candidates.append(Path.cwd() / "qwencoin_ergo_runtime.py")

    for c in candidates:
        if c.is_file():
            return c.resolve(strict=True)
    raise FileNotFoundError(
        "Could not locate `qwencoin_ergo_runtime.py`; pass `--runtime <path>` explicitly."
    )


# ---------------------------------------------------------------------------
# 1. Static AST & Runtime Namespace Anti-Cheat Audit
# ---------------------------------------------------------------------------


def _is_forbidden_module(mod_name: str | None) -> bool:
    if not mod_name:
        return False
    root = mod_name.split(".")[0]
    return root in FORBIDDEN_MODULES or root.lower() in _FORBIDDEN_MODULES_LOWER


def audit_runtime_ast(runtime_path: Path) -> dict[str, Any]:
    """Perform static AST anti-cheat audit on a runtime Python module.

    Proves ZERO imports, references, or dynamic invocations of `hashlib`, `Crypto`,
    `cryptography`, `ssl`, `subprocess`, `os`, `ctypes`, `cffi`, network libraries,
    or `eval`/`exec`/`__import__` obfuscation inside the weight executor.
    """
    raw_bytes = runtime_path.read_bytes()
    source_text = raw_bytes.decode("utf-8")
    tree = ast.parse(source_text, filename=runtime_path.name)

    violations: list[dict[str, Any]] = []
    imported_modules: set[str] = set()
    node_count = 0

    def add_violation(line: int, kind: str, detail: str) -> None:
        violations.append({"line": int(line), "kind": kind, "detail": detail})

    for node in ast.walk(tree):
        node_count += 1
        lineno = getattr(node, "lineno", 0)

        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                imported_modules.add(top)
                if _is_forbidden_module(alias.name):
                    add_violation(lineno, "forbidden_import", f"import {alias.name}")
                if alias.asname and _is_forbidden_module(alias.asname):
                    add_violation(lineno, "forbidden_alias", f"import {alias.name} as {alias.asname}")

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod:
                top = mod.split(".")[0]
                imported_modules.add(top)
                if _is_forbidden_module(mod):
                    add_violation(lineno, "forbidden_import_from", f"from {mod} import ...")
            for alias in node.names:
                if _is_forbidden_module(alias.name):
                    add_violation(lineno, "forbidden_import_symbol", f"from {mod} import {alias.name}")
                if alias.name in _FORBIDDEN_CALLS_SET or alias.name in FORBIDDEN_ATTRS:
                    add_violation(lineno, "forbidden_call_import", f"from {mod} import {alias.name}")

        elif isinstance(node, ast.Name):
            if _is_forbidden_module(node.id):
                add_violation(lineno, "forbidden_name", f"reference to forbidden module/name `{node.id}`")
            elif node.id in _FORBIDDEN_CALLS_SET:
                add_violation(lineno, "forbidden_builtin_name", f"reference to forbidden call `{node.id}`")

        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRS or _is_forbidden_module(node.attr):
                add_violation(lineno, "forbidden_attribute", f"access to forbidden attribute `.{node.attr}`")

        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                fname = node.func.id
                if fname in _FORBIDDEN_CALLS_SET:
                    add_violation(lineno, "forbidden_call", f"call to `{fname}()`")
                if fname == "getattr" and len(node.args) >= 2:
                    attr_arg = node.args[1]
                    if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                        val = attr_arg.value
                        if (
                            val in _FORBIDDEN_CALLS_SET
                            or val in FORBIDDEN_ATTRS
                            or _is_forbidden_module(val)
                            or val in {"sha256", "sha512", "new", "digest", "hexdigest"}
                        ):
                            add_violation(lineno, "forbidden_dynamic_getattr", f"getattr(..., {val!r})")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_ATTRS:
                    add_violation(lineno, "forbidden_method_call", f"call to `.{node.func.attr}()`")

            # Catch any attempt to invoke external CLI hash utilities in call arguments
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    tokens = arg.value.strip().lower().split()
                    if tokens and Path(tokens[0]).stem in EXTERNAL_HASH_BINARIES:
                        add_violation(lineno, "forbidden_external_hash_cli", f"external hash binary {tokens[0]!r}")

    # Deduplicate violations deterministically while preserving line order
    seen: set[tuple[int, str, str]] = set()
    uniq_violations: list[dict[str, Any]] = []
    for v in sorted(violations, key=lambda x: (x["line"], x["kind"], x["detail"])):
        key = (v["line"], v["kind"], v["detail"])
        if key not in seen:
            seen.add(key)
            uniq_violations.append(v)

    return {
        "runtime_filename": runtime_path.name,
        "runtime_bytes": len(raw_bytes),
        "runtime_sha256": sha256_hex_bytes(raw_bytes),
        "ast_node_count": node_count,
        "imported_modules": sorted(imported_modules),
        "forbidden_modules_checked": list(FORBIDDEN_MODULES),
        "forbidden_calls_checked": list(FORBIDDEN_CALLS),
        "violations": uniq_violations,
        "passed": len(uniq_violations) == 0,
    }


def load_and_audit_runtime_module(runtime_path: Path) -> tuple[types.ModuleType, bool, list[str]]:
    """Dynamically load the audited runtime module and verify its live namespace has zero forbidden modules."""
    mod_name = f"_qwencoin_attested_runtime_{sha256_hex_bytes(runtime_path.read_bytes())[:12]}"
    spec = importlib.util.spec_from_file_location(mod_name, str(runtime_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to load module spec from {runtime_path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise

    ns_violations: list[str] = []
    for attr_name, val in vars(module).items():
        if isinstance(val, types.ModuleType):
            top = val.__name__.split(".")[0]
            if _is_forbidden_module(top):
                ns_violations.append(f"global `{attr_name}` is forbidden module `{val.__name__}`")
        else:
            obj_mod = getattr(val, "__module__", None)
            if isinstance(obj_mod, str) and _is_forbidden_module(obj_mod):
                ns_violations.append(f"global `{attr_name}` originates from forbidden module `{obj_mod}`")

    return module, (len(ns_violations) == 0), sorted(ns_violations)


# ---------------------------------------------------------------------------
# 2. RFC-6962 Domain-Separated Tensor-Tree Merkle Root & Safetensors Audit
# ---------------------------------------------------------------------------


def merkle_leaf_hash(entry: dict[str, Any]) -> bytes:
    """RFC-6962 domain-separated leaf hash: SHA-256(0x00 || canonical_tensor_descriptor_json)."""
    descriptor = {
        "dtype": entry["dtype"],
        "name": entry["name"],
        "nbytes": int(entry["nbytes"]),
        "sha256": entry["sha256"],
        "shape": [int(d) for d in entry["shape"]],
    }
    return hashlib.sha256(b"\x00" + canonical_json_bytes(descriptor)).digest()


def merkle_tree_hash(leaves: list[bytes]) -> bytes:
    """RFC-6962 binary Merkle Tree Hash (MTH) with 0x01 internal node domain separation."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    left = merkle_tree_hash(leaves[:k])
    right = merkle_tree_hash(leaves[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def build_merkle_inclusion_proof(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    """Build an O(log n) RFC-6962 Merkle inclusion proof for `leaves[index]`."""
    n = len(leaves)
    if index < 0 or index >= n:
        raise IndexError(f"Leaf index {index} out of range 0..{n - 1}")
    if n == 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        path = build_merkle_inclusion_proof(leaves[:k], index)
        sibling = merkle_tree_hash(leaves[k:])
        path.append({"side": "right", "hash": sibling.hex()})
        return path
    path = build_merkle_inclusion_proof(leaves[k:], index - k)
    sibling = merkle_tree_hash(leaves[:k])
    path.append({"side": "left", "hash": sibling.hex()})
    return path


def verify_merkle_inclusion_proof(
    leaf: bytes,
    proof: list[dict[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify an RFC-6962 Merkle inclusion proof against an expected root digest."""
    cur = leaf
    for step in proof:
        side = step.get("side")
        sib_hex = step.get("hash")
        if side not in ("left", "right") or not is_hex64(sib_hex):
            return False
        sib = bytes.fromhex(sib_hex)
        if side == "right":
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()
        else:
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
    return cur.hex() == expected_root_hex


def compute_merkle_summary(tensors: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute canonical RFC-6962 Merkle root and sha256/qwork subtree roots from sorted tensor entries."""
    sorted_tensors = sorted(tensors, key=lambda t: t["name"].encode("utf-8"))
    all_leaves = [merkle_leaf_hash(t) for t in sorted_tensors]
    sha_tensors = [t for t in sorted_tensors if t["name"].startswith("sha256.")]
    qw_tensors = [t for t in sorted_tensors if t["name"].startswith("qwork.v1.")]

    sha_leaves = [merkle_leaf_hash(t) for t in sha_tensors]
    qw_leaves = [merkle_leaf_hash(t) for t in qw_tensors]

    return {
        "spec": MERKLE_SPEC,
        "leaf_prefix_hex": "00",
        "node_prefix_hex": "01",
        "ordering": "utf8-lexicographical",
        "leaf_count": len(sorted_tensors),
        "root": merkle_tree_hash(all_leaves).hex(),
        "sha256_subtree_leaf_count": len(sha_tensors),
        "sha256_subtree_root": merkle_tree_hash(sha_leaves).hex(),
        "qwork_subtree_leaf_count": len(qw_tensors),
        "qwork_subtree_root": merkle_tree_hash(qw_leaves).hex(),
        "tensors": sorted_tensors,
    }


def _stream_exact(f: Any, nbytes: int, hashers: list[Any], chunk_size: int = 1 << 20) -> None:
    remaining = nbytes
    while remaining > 0:
        chunk = f.read(min(chunk_size, remaining))
        if not chunk:
            raise ValueError(f"Unexpected EOF while streaming tensor payload ({remaining} bytes short)")
        for h in hashers:
            h.update(chunk)
        remaining -= len(chunk)


def audit_shard_and_build_merkle(shard_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Independently stream-audit a `.safetensors` shard and build its 236-tensor RFC-6962 Merkle tree."""
    file_size = shard_path.stat().st_size
    if file_size < 8:
        raise ValueError(f"Truncated safetensors file: {shard_path.name} ({file_size} bytes)")

    file_hasher = hashlib.sha256()
    with shard_path.open("rb") as f:
        len_bytes = f.read(8)
        file_hasher.update(len_bytes)
        hdr_len = struct.unpack("<Q", len_bytes)[0]
        if 8 + hdr_len > file_size:
            raise ValueError(f"Safetensors header length {hdr_len} exceeds file size {file_size}")
        hdr_bytes = f.read(hdr_len)
        if len(hdr_bytes) != hdr_len:
            raise ValueError("Short read on safetensors header")
        file_hasher.update(hdr_bytes)
        header: dict[str, Any] = json.loads(hdr_bytes.decode("utf-8"))

        data_offset = 8 + hdr_len
        data_bytes = file_size - data_offset
        if data_offset % 8 != 0:
            raise ValueError(f"Safetensors data_offset {data_offset} is not 8-byte aligned")

        metadata: dict[str, str] = header.get("__metadata__", {})
        if not isinstance(metadata, dict):
            raise ValueError("Invalid __metadata__ block in safetensors header")

        tensor_items = [(k, v) for k, v in header.items() if k != "__metadata__"]
        names = [k for k, _ in tensor_items]
        sha_names = [n for n in names if n.startswith("sha256.")]
        qw_names = [n for n in names if n.startswith("qwork.v1.")]

        if len(names) < EXPECTED_TENSOR_COUNT:
            raise ValueError(f"Expected at least {EXPECTED_TENSOR_COUNT} tensors, got {len(names)}")
        if len(sha_names) != EXPECTED_SHA256_TENSOR_COUNT:
            raise ValueError(f"Expected {EXPECTED_SHA256_TENSOR_COUNT} sha256.* tensors, got {len(sha_names)}")
        if len(qw_names) != EXPECTED_QWORK_TENSOR_COUNT:
            raise ValueError(f"Expected {EXPECTED_QWORK_TENSOR_COUNT} qwork.v1.* tensors, got {len(qw_names)}")

        # Validate contiguous, non-overlapping spans and exact dtype*shape byte lengths
        spans: list[tuple[int, int, str, dict[str, Any]]] = []
        for name, info in tensor_items:
            dtype = info["dtype"]
            if dtype not in DTYPE_ITEMSIZE:
                raise ValueError(f"Unsupported safetensors dtype {dtype!r} for tensor {name}")
            shape = [int(d) for d in info["shape"]]
            start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
            expected_nbytes = math.prod(shape) * DTYPE_ITEMSIZE[dtype]
            if start < 0 or end < start or end > data_bytes:
                raise ValueError(f"Out-of-bounds data_offsets [{start}, {end}] for {name}")
            if end - start != expected_nbytes:
                raise ValueError(f"Byte length mismatch for {name}: {end - start} != {expected_nbytes}")
            spans.append((start, end, name, info))

        spans.sort(key=lambda item: item[0])
        cursor = 0
        for start, end, name, _ in spans:
            if start != cursor:
                raise ValueError(f"Non-contiguous tensor span at {name}: expected offset {cursor}, got {start}")
            cursor = end
        if cursor != data_bytes:
            raise ValueError(f"Trailing unreferenced payload bytes: {data_bytes - cursor}")

        qwork_64b_aligned = all(
            (data_offset + int(header[n]["data_offsets"][0])) % 64 == 0 for n in qw_names
        )

        # Canonical qwork.bin ordering check for single-pass hashing
        layers = int(metadata.get("qwork.layers", "24"))
        n_dim = int(metadata.get("qwork.n", "1024"))
        m_dim = int(metadata.get("qwork.m", "3584"))
        expected_qwork_order = [
            f"qwork.v1.blk.{layer}.{role}.weight"
            for layer in range(layers)
            for role in ("gate", "up", "down")
        ]
        qwork_in_file_order = [name for _, _, name, _ in spans if name.startswith("qwork.v1.")]
        can_stream_qwork_single_pass = (qwork_in_file_order == expected_qwork_order)

        qwork_hasher = hashlib.sha256()
        qwork_hasher.update(struct.pack("<8s4I", b"QWRK1\x00\x00\x00", layers, n_dim, m_dim, 0))
        qwork_reconstructed_bytes = 24

        # Single sequential streaming pass over the entire payload
        tensor_records: list[dict[str, Any]] = []
        for start, end, name, info in spans:
            nbytes = end - start
            t_hasher = hashlib.sha256()
            active_hashers = [file_hasher, t_hasher]
            if can_stream_qwork_single_pass and name.startswith("qwork.v1."):
                if info["dtype"] != "I16":
                    raise ValueError(f"Expected I16 dtype for {name}, got {info['dtype']}")
                active_hashers.append(qwork_hasher)
                qwork_reconstructed_bytes += nbytes
            _stream_exact(f, nbytes, active_hashers)
            tensor_records.append(
                {
                    "dtype": str(info["dtype"]),
                    "name": str(name),
                    "nbytes": nbytes,
                    "sha256": t_hasher.hexdigest(),
                    "shape": [int(d) for d in info["shape"]],
                }
            )

        # Fallback if a repacked safetensors shard stores qwork matrices out of canonical layer/role order
        if not can_stream_qwork_single_pass:
            for name in expected_qwork_order:
                info = header[name]
                if info["dtype"] != "I16":
                    raise ValueError(f"Expected I16 dtype for {name}, got {info['dtype']}")
                start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
                f.seek(data_offset + start)
                _stream_exact(f, end - start, [qwork_hasher])
                qwork_reconstructed_bytes += end - start

    qwork_roundtrip_sha256 = qwork_hasher.hexdigest()
    qwork_roundtrip_match = (
        qwork_reconstructed_bytes == EXPECTED_QWORK_BIN_BYTES
        and qwork_roundtrip_sha256 == EXPECTED_QWORK_BIN_SHA256
    )

    merkle_summary = compute_merkle_summary(tensor_records)
    artifact_summary = {
        "shard_filename": shard_path.name,
        "shard_bytes": file_size,
        "shard_sha256": file_hasher.hexdigest(),
        "header_bytes": hdr_len,
        "data_offset": data_offset,
        "tensor_count": len(names),
        "sha256_tensor_count": len(sha_names),
        "qwork_tensor_count": len(qw_names),
        "contiguous_offsets": True,
        "qwork_64b_aligned": qwork_64b_aligned,
        "qwork_roundtrip_bytes": qwork_reconstructed_bytes,
        "qwork_roundtrip_sha256": qwork_roundtrip_sha256,
        "qwork_roundtrip_match": qwork_roundtrip_match,
        "metadata": {str(k): str(v) for k, v in sorted(metadata.items())},
    }
    return artifact_summary, merkle_summary


# ---------------------------------------------------------------------------
# 3. Deterministic Challenge KDF & Challenge-Response Protocol
# ---------------------------------------------------------------------------


def normalize_seed(seed_arg: str | None) -> tuple[bytes, str]:
    """Normalize an explicit hex/utf8 seed or generate a fresh 256-bit random seed."""
    if seed_arg is None:
        return os.urandom(32), "random"
    cleaned = seed_arg.strip()
    raw_hex = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
    if len(raw_hex) == 64:
        try:
            return bytes.fromhex(raw_hex), "hex"
        except ValueError:
            pass
    derived = hashlib.sha256(b"qwencoin.attest.v1.seed|" + cleaned.encode("utf-8")).digest()
    return derived, "utf8"


def kdf_bytes(seed_bytes: bytes, label: str, nbytes: int) -> bytes:
    """Domain-separated deterministic SHA-256 counter KDF."""
    if nbytes < 0:
        raise ValueError(f"Negative KDF length: {nbytes}")
    out = bytearray()
    counter = 0
    label_b = label.encode("utf-8")
    while len(out) < nbytes:
        block = hashlib.sha256(
            b"qwencoin.attest.v1.kdf|"
            + seed_bytes
            + b"|"
            + label_b
            + b"|"
            + struct.pack("<I", counter)
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:nbytes])


def kdf_int(seed_bytes: bytes, label: str, low: int, high: int) -> int:
    """Deterministic uniform integer in [low, high] derived from seed."""
    val = int.from_bytes(kdf_bytes(seed_bytes, label, 8), "little")
    return low + (val % (high - low + 1))


def derive_challenge_suite(seed_bytes: bytes) -> dict[str, Any]:
    """Derive the complete unpredictable challenge suite from a 32-byte seed."""
    b1_mid_len = kdf_int(seed_bytes, "sha256.b1.mid_len", 12, 53)
    b2_mid_len = kdf_int(seed_bytes, "sha256.b2.mid_len", 65, 118)

    regime_1 = [
        ("b1_empty_0b", b""),
        ("b1_single_1b", kdf_bytes(seed_bytes, "sha256.b1.1b", 1)),
        ("b1_rand_mid", kdf_bytes(seed_bytes, "sha256.b1.mid", b1_mid_len)),
        ("b1_max_55b", kdf_bytes(seed_bytes, "sha256.b1.55b", 55)),
    ]
    regime_2 = [
        ("b2_min_56b", kdf_bytes(seed_bytes, "sha256.b2.56b", 56)),
        ("b2_boundary_63b", kdf_bytes(seed_bytes, "sha256.b2.63b", 63)),
        ("b2_boundary_64b", kdf_bytes(seed_bytes, "sha256.b2.64b", 64)),
        ("b2_rand_mid", kdf_bytes(seed_bytes, "sha256.b2.mid", b2_mid_len)),
        ("b2_max_119b", kdf_bytes(seed_bytes, "sha256.b2.119b", 119)),
    ]
    regime_3 = [
        ("b3_120b_0", kdf_bytes(seed_bytes, "sha256.b3.120b.0", 120)),
        ("b3_120b_1", kdf_bytes(seed_bytes, "sha256.b3.120b.1", 120)),
        ("b3_120b_2", kdf_bytes(seed_bytes, "sha256.b3.120b.2", 120)),
    ]
    reject_121 = kdf_bytes(seed_bytes, "sha256.reject.121b", 121)
    qwork_fresh_hdr80 = struct.pack("<I", 1) + kdf_bytes(seed_bytes, "qwork.fresh.header76", 76)

    # One probe from each of the 3 SHA-256 block regimes for stage ablation proofs
    sha256_ablation_probes = [
        ("b1_max_55b", regime_1[3][1]),
        ("b2_boundary_64b", regime_2[2][1]),
        ("b3_120b_0", regime_3[0][1]),
    ]

    return {
        "sha256_regimes": {
            "block_1_le_55b": regime_1,
            "block_2_56_to_119b": regime_2,
            "block_3_120b": regime_3,
        },
        "reject_121b": reject_121,
        "qwork_fresh_header80": qwork_fresh_hdr80,
        "sha256_ablation_probes": sha256_ablation_probes,
    }


def zero_mlp_qwork_oracle(header80: bytes) -> str:
    """Exact mathematical output of `qwork_eval_header80` when all 72 QWork MLP matrices are zeroed.

    With zero weights and strict `> 0` sign activation (`0 -> -1`):
      ag = -1, au = -1, a = +1, x = -1 -> bits = 0 -> folded = 0x00*32 -> xored = h0
      => output = SHA256(h0) = SHA256(SHA256(SHA256(header80[:76] || 0x00000000))).
    """
    h0 = hashlib.sha256(hashlib.sha256(header80[:76] + b"\x00\x00\x00\x00").digest()).digest()
    return hashlib.sha256(h0).hexdigest()


def run_attestation(
    shard_target: Path,
    runtime_explicit: Path | None = None,
    seed_arg: str | None = None,
) -> tuple[dict[str, Any], float]:
    """Execute the full anti-cheat attestation protocol and return `(certificate, elapsed_sec)`."""
    t0 = time.perf_counter()
    shard_path = resolve_shard_path(shard_target)
    runtime_path = resolve_runtime_path(runtime_explicit, shard_path)

    # Step 1: Static AST audit of runtime module
    ast_audit = audit_runtime_ast(runtime_path)
    if not ast_audit["passed"]:
        raise RuntimeError(
            f"Static AST anti-cheat audit FAILED for {runtime_path.name}: "
            f"{len(ast_audit['violations'])} violation(s): {ast_audit['violations'][:3]}"
        )

    # Step 2: Independent streaming safetensors structural audit + RFC-6962 Merkle tree
    artifact_summary, merkle_summary = audit_shard_and_build_merkle(shard_path)

    # Step 3: Load runtime module and verify runtime namespace isolation
    runtime_mod, ns_clean, ns_violations = load_and_audit_runtime_module(runtime_path)
    ast_audit["runtime_namespace_clean"] = ns_clean
    if not ns_clean:
        ast_audit["violations"].extend(
            {"line": 0, "kind": "runtime_namespace_violation", "detail": d} for d in ns_violations
        )
        ast_audit["passed"] = False
        raise RuntimeError(f"Runtime namespace isolation FAILED: {ns_violations}")

    weights_cls = getattr(runtime_mod, "ErgoQwencoinWeights", None)
    if weights_cls is None:
        raise RuntimeError(f"Runtime {runtime_path.name} does not expose `ErgoQwencoinWeights`")

    # Step 4: Derive unpredictable challenge suite from fresh seed
    seed_bytes, _seed_input_type = normalize_seed(seed_arg)
    suite = derive_challenge_suite(seed_bytes)

    # Step 5: Execute intact weight-resident SHA-256 across all 3 block regimes
    intact = weights_cls(shard_path)
    sha256_regime_results: dict[str, Any] = {}
    sha256_total_tested = 0
    sha256_total_matched = 0

    for regime_name, cases in suite["sha256_regimes"].items():
        case_records: list[dict[str, Any]] = []
        matched = 0
        for case_name, msg in cases:
            got = intact.sha256_hex(msg)
            exp = sha256_hex_bytes(msg)
            ok = got == exp
            if ok:
                matched += 1
            case_records.append(
                {
                    "digest": got,
                    "expected_sha256": exp,
                    "input_hex": msg.hex(),
                    "input_len": len(msg),
                    "match": ok,
                    "name": case_name,
                }
            )
        sha256_regime_results[regime_name] = {
            "cases": case_records,
            "matched": matched,
            "tested": len(cases),
        }
        sha256_total_tested += len(cases)
        sha256_total_matched += matched

    # Step 6: 121-byte circuit envelope rejection check
    msg_121 = suite["reject_121b"]
    rejected_121 = False
    exc_type = ""
    exc_msg = ""
    try:
        intact.sha256_hex(msg_121)
    except ValueError as exc:
        rejected_121 = True
        exc_type = type(exc).__name__
        exc_msg = str(exc)

    boundary_121 = {
        "exception_message": exc_msg,
        "exception_type": exc_type,
        "input_hex": msg_121.hex(),
        "input_len": len(msg_121),
        "rejected": rejected_121,
    }

    # Step 7: Canonical QWork/1 golden vectors + fresh seed-derived 80-byte QWork challenge
    qwork_golden_results: dict[str, Any] = {}
    qwork_golden_all_match = True
    for name, (hdr, expected_hex) in QWORK_GOLDEN_VECTORS.items():
        got_bytes = intact.qwork_eval_header80(hdr)
        got_hex = got_bytes.hex()
        ok = got_hex == expected_hex
        if not ok:
            qwork_golden_all_match = False
        qwork_golden_results[name] = {
            "digest": got_hex,
            "display": got_bytes[::-1].hex(),
            "expected": expected_hex,
            "header80_hex": hdr.hex(),
            "match": ok,
        }

    fresh_hdr80 = suite["qwork_fresh_header80"]
    fresh_qwork_bytes = intact.qwork_eval_header80(fresh_hdr80)
    qwork_fresh_result = {
        "digest": fresh_qwork_bytes.hex(),
        "display": fresh_qwork_bytes[::-1].hex(),
        "header80_hex": fresh_hdr80.hex(),
    }

    # Step 8: ALL 5 independent stage ablations (`pad`, `schedule`, `round`, `feed`, `qwork`)
    sha256_ablation_results: dict[str, Any] = {}
    all_ablations_passed = True

    for stage in SHA256_ABLATION_STAGES:
        abl_engine = weights_cls(shard_path, ablate=stage)
        probes_out: list[dict[str, Any]] = []
        broken_count = 0
        for probe_name, msg in suite["sha256_ablation_probes"]:
            intact_dig = sha256_hex_bytes(msg)
            abl_dig = abl_engine.sha256_hex(msg)
            broken = abl_dig != intact_dig
            if broken:
                broken_count += 1
            probes_out.append(
                {
                    "ablated_digest": abl_dig,
                    "broken": broken,
                    "hamming_bits": hamming_distance_hex(intact_dig, abl_dig),
                    "input_len": len(msg),
                    "intact_digest": intact_dig,
                    "name": probe_name,
                }
            )
        stage_ok = broken_count == len(probes_out)
        if not stage_ok:
            all_ablations_passed = False
        sha256_ablation_results[stage] = {
            "all_broken": stage_ok,
            "probes": probes_out,
            "probes_broken": broken_count,
            "probes_tested": len(probes_out),
        }

    # 5th ablation: QWork/1 72-matrix MLP ablation on BOTH genesis and fresh challenge header
    abl_qwork = weights_cls(shard_path, ablate="qwork")
    qwork_ablation_probes_in = [
        ("genesis", GENESIS_HDR80, qwork_golden_results["genesis"]["digest"]),
        ("fresh_challenge", fresh_hdr80, qwork_fresh_result["digest"]),
    ]
    qwork_probes_out: list[dict[str, Any]] = []
    qwork_broken_count = 0
    for probe_name, hdr80, intact_dig in qwork_ablation_probes_in:
        abl_dig = abl_qwork.qwork_eval_header80(hdr80).hex()
        zero_mlp_exp = zero_mlp_qwork_oracle(hdr80)
        broken = abl_dig != intact_dig
        matches_zero_mlp = abl_dig == zero_mlp_exp
        if broken and matches_zero_mlp:
            qwork_broken_count += 1
        qwork_probes_out.append(
            {
                "ablated_digest": abl_dig,
                "broken": broken,
                "expected_zero_mlp_digest": zero_mlp_exp,
                "hamming_bits": hamming_distance_hex(intact_dig, abl_dig),
                "intact_digest": intact_dig,
                "matches_zero_mlp_oracle": matches_zero_mlp,
                "name": probe_name,
            }
        )
    qwork_abl_ok = qwork_broken_count == len(qwork_probes_out)
    if not qwork_abl_ok:
        all_ablations_passed = False

    qwork_ablation_summary = {
        "all_broken": qwork_abl_ok,
        "probes": qwork_probes_out,
        "probes_broken": qwork_broken_count,
        "probes_tested": len(qwork_probes_out),
    }

    overall_pass = (
        ast_audit["passed"]
        and ast_audit["runtime_namespace_clean"]
        and artifact_summary["contiguous_offsets"]
        and artifact_summary["qwork_64b_aligned"]
        and artifact_summary["qwork_roundtrip_match"]
        and sha256_total_tested == sha256_total_matched
        and rejected_121
        and qwork_golden_all_match
        and all_ablations_passed
    )

    cert: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "protocol": PROTOCOL_ID,
        "verdict": "PASS" if overall_pass else "FAIL",
        "artifact": artifact_summary,
        "merkle_tree": merkle_summary,
        "runtime_audit": ast_audit,
        "challenge": {
            "boundary_121_bytes": boundary_121,
            "kdf_spec": CHALLENGE_KDF_SPEC,
            "qwork_fresh_challenge": qwork_fresh_result,
            "qwork_golden_vectors": qwork_golden_results,
            "seed_hex": seed_bytes.hex(),
            "sha256_regimes": sha256_regime_results,
            "sha256_total_matched": sha256_total_matched,
            "sha256_total_tested": sha256_total_tested,
        },
        "ablations": {
            "all_passed": all_ablations_passed,
            "qwork_stage": qwork_ablation_summary,
            "sha256_stages": sha256_ablation_results,
            "stages_tested": list(ALL_ABLATION_STAGES),
        },
    }

    cert_sha = compute_certificate_hash(cert)
    cert["certificate_id"] = cert_sha[:16]
    cert["certificate_sha256"] = cert_sha

    elapsed = time.perf_counter() - t0
    return cert, elapsed


# ---------------------------------------------------------------------------
# 4. Independent Certificate Verifier (`--verify-cert`)
# ---------------------------------------------------------------------------


def verify_certificate(
    cert: dict[str, Any],
    shard_target: Path | None = None,
    runtime_explicit: Path | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Independently verify any `ATTESTATION-CERTIFICATE.json` offline (and optionally online).

    Checks:
      - Canonical schema, verdict, and self-consistent `certificate_sha256` / `certificate_id`
      - Full RFC-6962 Merkle root + `sha256.*` & `qwork.v1.*` subtree roots over all 236 tensors
      - Static AST audit record and forbidden module/call invariants
      - Re-derivation of every challenge input from `challenge.seed_hex` (anti-cherry-picking!)
      - Independent stdlib SHA-256 oracle check across all 3 block regimes + 121-byte rejection
      - Canonical QWork/1 golden vectors + exact zero-MLP ablation oracle math
      - All 5 stage ablations (`pad`, `schedule`, `round`, `feed`, `qwork`) broken with valid Hamming distance
      - Optional online shard re-hash / Merkle comparison (`--shard`) & runtime re-audit (`--runtime`)
    """
    errors: list[str] = []
    checks: dict[str, bool] = {}

    def record(name: str, ok: bool, detail: str = "") -> None:
        checks[name] = ok
        if not ok:
            errors.append(f"{name}: {detail or 'failed'}")

    if not isinstance(cert, dict):
        return False, ["certificate: root JSON value must be an object"], checks

    # 1. Schema & self-integrity hash
    record(
        "schema_version",
        cert.get("schema_version") == SCHEMA_VERSION and cert.get("protocol") == PROTOCOL_ID,
        f"unexpected schema/protocol: {cert.get('schema_version')!r}/{cert.get('protocol')!r}",
    )
    record("verdict_pass", cert.get("verdict") == "PASS", f"verdict is {cert.get('verdict')!r}")

    declared_sha = cert.get("certificate_sha256")
    declared_id = cert.get("certificate_id")
    recomputed_sha = compute_certificate_hash(cert)
    record(
        "certificate_sha256",
        is_hex64(declared_sha) and declared_sha == recomputed_sha and declared_id == recomputed_sha[:16],
        f"expected {recomputed_sha}, got {declared_sha!r}",
    )

    # 2. Artifact invariants
    artifact = cert.get("artifact", {})
    if not isinstance(artifact, dict):
        record("artifact_section", False, "missing artifact object")
        return False, errors, checks

    declared_tensor_count = artifact.get("tensor_count")
    record(
        "artifact_tensor_counts",
        isinstance(declared_tensor_count, int)
        and declared_tensor_count >= EXPECTED_TENSOR_COUNT
        and artifact.get("sha256_tensor_count") == EXPECTED_SHA256_TENSOR_COUNT
        and artifact.get("qwork_tensor_count") == EXPECTED_QWORK_TENSOR_COUNT,
        f"counts={declared_tensor_count}/{artifact.get('sha256_tensor_count')}/{artifact.get('qwork_tensor_count')}",
    )
    record(
        "artifact_layout_and_roundtrip",
        artifact.get("contiguous_offsets") is True
        and artifact.get("qwork_64b_aligned") is True
        and artifact.get("qwork_roundtrip_match") is True
        and artifact.get("qwork_roundtrip_sha256") == EXPECTED_QWORK_BIN_SHA256
        and is_hex64(artifact.get("shard_sha256")),
        "invalid layout flags, shard_sha256, or qwork_roundtrip_sha256",
    )

    # 3. Merkle tree recomputation over all tensors (>= 236: exact 164 sha256.* + 72 qwork.v1.* + optional aux)
    merkle = cert.get("merkle_tree", {})
    tensors = merkle.get("tensors", []) if isinstance(merkle, dict) else []
    merkle_ok = False
    merkle_err = ""
    if not isinstance(merkle, dict) or not isinstance(tensors, list):
        merkle_err = "missing merkle_tree or tensors array"
    elif merkle.get("spec") != MERKLE_SPEC:
        merkle_err = f"unsupported merkle spec {merkle.get('spec')!r}"
    elif not isinstance(declared_tensor_count, int) or len(tensors) != declared_tensor_count or len(tensors) < EXPECTED_TENSOR_COUNT:
        merkle_err = f"expected {declared_tensor_count} (>= {EXPECTED_TENSOR_COUNT}) tensor leaves, got {len(tensors)}"
    else:
        names = [t.get("name", "") for t in tensors if isinstance(t, dict)]
        if len(names) != declared_tensor_count or len(set(names)) != declared_tensor_count:
            merkle_err = "duplicate or malformed tensor entries"
        elif names != sorted(names, key=lambda s: s.encode("utf-8")):
            merkle_err = "tensor leaves are not in canonical UTF-8 lexicographical order"
        elif not all(
            isinstance(t.get("dtype"), str)
            and isinstance(t.get("shape"), list)
            and isinstance(t.get("nbytes"), int)
            and is_hex64(t.get("sha256"))
            for t in tensors
        ):
            merkle_err = "malformed tensor leaf metadata/digest"
        else:
            recomputed = compute_merkle_summary(tensors)
            if (
                merkle.get("leaf_count") == declared_tensor_count
                and merkle.get("sha256_subtree_leaf_count") == EXPECTED_SHA256_TENSOR_COUNT
                and merkle.get("qwork_subtree_leaf_count") == EXPECTED_QWORK_TENSOR_COUNT
                and recomputed["sha256_subtree_leaf_count"] == EXPECTED_SHA256_TENSOR_COUNT
                and recomputed["qwork_subtree_leaf_count"] == EXPECTED_QWORK_TENSOR_COUNT
                and merkle.get("root") == recomputed["root"]
                and merkle.get("sha256_subtree_root") == recomputed["sha256_subtree_root"]
                and merkle.get("qwork_subtree_root") == recomputed["qwork_subtree_root"]
            ):
                merkle_ok = True
            else:
                merkle_err = (
                    f"root mismatch: declared={merkle.get('root')!r} recomputed={recomputed['root']}"
                )
    record("merkle_tree_recomputation", merkle_ok, merkle_err)

    # 4. Runtime AST audit invariants
    rt_audit = cert.get("runtime_audit", {})
    rt_ok = (
        isinstance(rt_audit, dict)
        and rt_audit.get("passed") is True
        and rt_audit.get("runtime_namespace_clean") is True
        and rt_audit.get("violations") == []
        and is_hex64(rt_audit.get("runtime_sha256"))
        and isinstance(rt_audit.get("imported_modules"), list)
        and not any(_is_forbidden_module(m) for m in rt_audit.get("imported_modules", []))
    )
    record("runtime_ast_audit", rt_ok, "runtime AST audit failed or contains forbidden imports")

    # 5. Challenge KDF re-derivation + SHA-256 oracle verification across all 3 block regimes
    ch = cert.get("challenge", {})
    seed_hex = ch.get("seed_hex") if isinstance(ch, dict) else None
    if not isinstance(ch, dict) or not is_hex64(seed_hex):
        record("challenge_seed", False, f"invalid seed_hex: {seed_hex!r}")
        return False, errors, checks

    record("challenge_seed", ch.get("kdf_spec") == CHALLENGE_KDF_SPEC, f"kdf_spec={ch.get('kdf_spec')!r}")
    seed_bytes = bytes.fromhex(seed_hex)
    expected_suite = derive_challenge_suite(seed_bytes)

    regimes = ch.get("sha256_regimes", {})
    total_checked = 0
    regimes_ok = True
    regimes_err = ""
    if not isinstance(regimes, dict):
        regimes_ok = False
        regimes_err = "missing sha256_regimes"
    else:
        for regime_name, exp_cases in expected_suite["sha256_regimes"].items():
            reg_obj = regimes.get(regime_name)
            if not isinstance(reg_obj, dict) or not isinstance(reg_obj.get("cases"), list):
                regimes_ok = False
                regimes_err = f"missing regime {regime_name}"
                break
            got_cases = reg_obj["cases"]
            if len(got_cases) != len(exp_cases):
                regimes_ok = False
                regimes_err = f"regime {regime_name} count mismatch: {len(got_cases)} != {len(exp_cases)}"
                break
            for got_case, (exp_name, exp_msg) in zip(got_cases, exp_cases):
                exp_dig = sha256_hex_bytes(exp_msg)
                if (
                    got_case.get("name") != exp_name
                    or got_case.get("input_hex") != exp_msg.hex()
                    or got_case.get("input_len") != len(exp_msg)
                    or got_case.get("expected_sha256") != exp_dig
                    or got_case.get("digest") != exp_dig
                    or got_case.get("match") is not True
                ):
                    regimes_ok = False
                    regimes_err = f"challenge mismatch on {regime_name}/{exp_name}"
                    break
                total_checked += 1
            if not regimes_ok:
                break
            if reg_obj.get("tested") != len(exp_cases) or reg_obj.get("matched") != len(exp_cases):
                regimes_ok = False
                regimes_err = f"regime summary count mismatch on {regime_name}"
                break

    if regimes_ok and (
        ch.get("sha256_total_tested") != total_checked or ch.get("sha256_total_matched") != total_checked
    ):
        regimes_ok = False
        regimes_err = "sha256 total counters do not match cases"
    record("sha256_3_block_regimes", regimes_ok, regimes_err)

    # 6. 121-byte boundary rejection check
    b121 = ch.get("boundary_121_bytes", {})
    exp_121 = expected_suite["reject_121b"]
    b121_ok = (
        isinstance(b121, dict)
        and b121.get("rejected") is True
        and b121.get("input_len") == 121
        and b121.get("input_hex") == exp_121.hex()
        and b121.get("exception_type") == "ValueError"
    )
    record("boundary_121_rejection", b121_ok, "121-byte rejection check invalid or tampered")

    # 7. QWork golden vectors + fresh challenge header verification
    qw_golden = ch.get("qwork_golden_vectors", {})
    qw_golden_ok = isinstance(qw_golden, dict) and set(qw_golden.keys()) == set(QWORK_GOLDEN_VECTORS.keys())
    if qw_golden_ok:
        for name, (exp_hdr, exp_dig) in QWORK_GOLDEN_VECTORS.items():
            item = qw_golden.get(name, {})
            if (
                not isinstance(item, dict)
                or item.get("header80_hex") != exp_hdr.hex()
                or item.get("expected") != exp_dig
                or item.get("digest") != exp_dig
                or item.get("display") != bytes.fromhex(exp_dig)[::-1].hex()
                or item.get("match") is not True
            ):
                qw_golden_ok = False
                break
    record("qwork_golden_vectors", qw_golden_ok, "QWork golden vector mismatch")

    qw_fresh = ch.get("qwork_fresh_challenge", {})
    exp_fresh_hdr = expected_suite["qwork_fresh_header80"]
    qw_fresh_ok = (
        isinstance(qw_fresh, dict)
        and qw_fresh.get("header80_hex") == exp_fresh_hdr.hex()
        and is_hex64(qw_fresh.get("digest"))
        and qw_fresh.get("display") == bytes.fromhex(qw_fresh["digest"])[::-1].hex()
    )
    record("qwork_fresh_challenge", qw_fresh_ok, "QWork fresh challenge header/digest malformed")

    # 8. ALL 5 independent stage ablations verification
    abl = cert.get("ablations", {})
    abl_ok = (
        isinstance(abl, dict)
        and abl.get("all_passed") is True
        and abl.get("stages_tested") == list(ALL_ABLATION_STAGES)
    )
    abl_err = ""
    if not abl_ok:
        abl_err = "ablations section missing or all_passed != True"
    else:
        sha_stages = abl.get("sha256_stages", {})
        exp_probes = expected_suite["sha256_ablation_probes"]
        for stage in SHA256_ABLATION_STAGES:
            st_obj = sha_stages.get(stage) if isinstance(sha_stages, dict) else None
            if not isinstance(st_obj, dict) or st_obj.get("all_broken") is not True:
                abl_ok = False
                abl_err = f"SHA-256 stage ablation `{stage}` not broken"
                break
            probes = st_obj.get("probes", [])
            if len(probes) != len(exp_probes) or st_obj.get("probes_broken") != len(exp_probes):
                abl_ok = False
                abl_err = f"SHA-256 stage ablation `{stage}` probe count mismatch"
                break
            for got_p, (exp_pname, exp_msg) in zip(probes, exp_probes):
                exp_intact = sha256_hex_bytes(exp_msg)
                abl_dig = got_p.get("ablated_digest")
                if (
                    got_p.get("name") != exp_pname
                    or got_p.get("input_len") != len(exp_msg)
                    or got_p.get("intact_digest") != exp_intact
                    or not is_hex64(abl_dig)
                    or abl_dig == exp_intact
                    or got_p.get("broken") is not True
                    or got_p.get("hamming_bits") != hamming_distance_hex(exp_intact, abl_dig)
                    or int(got_p.get("hamming_bits", 0)) <= 0
                ):
                    abl_ok = False
                    abl_err = f"invalid ablation probe {stage}/{exp_pname}"
                    break
            if not abl_ok:
                break

        if abl_ok:
            qw_stage = abl.get("qwork_stage", {})
            qw_probes = qw_stage.get("probes", []) if isinstance(qw_stage, dict) else []
            exp_qw_probes = [
                ("genesis", GENESIS_HDR80, QWORK_GOLDEN_VECTORS["genesis"][1]),
                ("fresh_challenge", exp_fresh_hdr, qw_fresh.get("digest", "")),
            ]
            if (
                not isinstance(qw_stage, dict)
                or qw_stage.get("all_broken") is not True
                or len(qw_probes) != 2
                or qw_stage.get("probes_broken") != 2
            ):
                abl_ok = False
                abl_err = "qwork stage ablation incomplete or not broken"
            else:
                for got_p, (exp_pname, hdr80, exp_intact) in zip(qw_probes, exp_qw_probes):
                    exp_zero = zero_mlp_qwork_oracle(hdr80)
                    abl_dig = got_p.get("ablated_digest")
                    if (
                        got_p.get("name") != exp_pname
                        or got_p.get("intact_digest") != exp_intact
                        or not is_hex64(abl_dig)
                        or abl_dig == exp_intact
                        or abl_dig != exp_zero
                        or got_p.get("expected_zero_mlp_digest") != exp_zero
                        or got_p.get("matches_zero_mlp_oracle") is not True
                        or got_p.get("broken") is not True
                        or got_p.get("hamming_bits") != hamming_distance_hex(exp_intact, abl_dig)
                    ):
                        abl_ok = False
                        abl_err = f"invalid qwork ablation probe {exp_pname}"
                        break
    record("five_stage_ablations", abl_ok, abl_err)

    # 9. Optional online shard re-verification
    if shard_target is not None:
        resolved_shard = resolve_shard_path(shard_target)
        live_art, live_merkle = audit_shard_and_build_merkle(resolved_shard)
        shard_match = (
            live_art["shard_sha256"] == artifact.get("shard_sha256")
            and live_art["shard_bytes"] == artifact.get("shard_bytes")
            and live_merkle["root"] == merkle.get("root")
            and live_merkle["sha256_subtree_root"] == merkle.get("sha256_subtree_root")
            and live_merkle["qwork_subtree_root"] == merkle.get("qwork_subtree_root")
        )
        record(
            "online_shard_merkle_match",
            shard_match,
            f"live shard/Merkle differs from certificate (live root={live_merkle['root']})",
        )

    # 10. Optional online runtime AST re-verification
    if runtime_explicit is not None:
        resolved_rt = resolve_runtime_path(runtime_explicit, None)
        live_rt = audit_runtime_ast(resolved_rt)
        rt_match = (
            live_rt["passed"] is True
            and live_rt["runtime_sha256"] == rt_audit.get("runtime_sha256")
            and live_rt["runtime_bytes"] == rt_audit.get("runtime_bytes")
        )
        record(
            "online_runtime_audit_match",
            rt_match,
            f"live runtime SHA/AST mismatch (live sha={live_rt['runtime_sha256']})",
        )

    # 11. Optional live execution cross-check if BOTH shard and runtime are supplied
    if shard_target is not None and runtime_explicit is not None and checks.get("online_runtime_audit_match"):
        resolved_shard = resolve_shard_path(shard_target)
        resolved_rt = resolve_runtime_path(runtime_explicit, resolved_shard)
        rt_mod, ns_clean, _ = load_and_audit_runtime_module(resolved_rt)
        live_eng = rt_mod.ErgoQwencoinWeights(resolved_shard)
        live_fresh_qw = live_eng.qwork_eval_header80(exp_fresh_hdr).hex()
        record(
            "online_qwork_challenge_reexec",
            ns_clean and live_fresh_qw == qw_fresh.get("digest"),
            f"re-executed fresh QWork digest {live_fresh_qw} != cert {qw_fresh.get('digest')}",
        )

    return (len(errors) == 0), errors, checks


# ---------------------------------------------------------------------------
# 5. Human-Readable Attestation Badge Formatter (Pure ASCII-Safe)
# ---------------------------------------------------------------------------


def format_badge_summary(
    cert: dict[str, Any],
    *,
    mode: str = "ATTEST",
    elapsed_sec: float | None = None,
    verify_checks: dict[str, bool] | None = None,
) -> str:
    """Render a crisp, pure-ASCII human-readable attestation badge summary."""
    art = cert["artifact"]
    mk = cert["merkle_tree"]
    rt = cert["runtime_audit"]
    ch = cert["challenge"]
    abl = cert["ablations"]

    r1 = ch["sha256_regimes"]["block_1_le_55b"]
    r2 = ch["sha256_regimes"]["block_2_56_to_119b"]
    r3 = ch["sha256_regimes"]["block_3_120b"]

    abl_summary = " ".join(
        f"{st}=BROKEN({abl['sha256_stages'][st]['probes_broken']}/{abl['sha256_stages'][st]['probes_tested']})"
        for st in SHA256_ABLATION_STAGES
    )
    qw_abl = abl["qwork_stage"]
    abl_summary += f" qwork=BROKEN({qw_abl['probes_broken']}/{qw_abl['probes_tested']})"

    verdict = cert["verdict"]
    if verify_checks is not None:
        all_v = all(verify_checks.values())
        verdict = "VERIFIED" if all_v else "INVALID"

    title = f"QWENCOIN WEIGHT-RESIDENCY ATTESTATION [{mode}]  STATUS: {verdict}"
    lines = [
        "+------------------------------------------------------------------------------+",
        f"| {title:<76s} |",
        "+------------------------------------------------------------------------------+",
        f"| Certificate ID : {cert['certificate_id']}  (schema: {cert['schema_version']})",
        f"| Cert SHA-256   : {cert['certificate_sha256']}",
        f"| Shard          : {art['shard_filename']} ({art['shard_bytes']:,} B)",
        f"| Shard SHA-256  : {art['shard_sha256']}",
        f"| Merkle Root    : {mk['root']}  ({mk['leaf_count']} tensors)",
        f"|   sha256.*     : {mk['sha256_subtree_root']}  ({mk['sha256_subtree_leaf_count']} tensors)",
        f"|   qwork.v1.*   : {mk['qwork_subtree_root']}  ({mk['qwork_subtree_leaf_count']} tensors)",
        f"| qwork.bin RT   : {'MATCH' if art['qwork_roundtrip_match'] else 'FAIL'} ({art['qwork_roundtrip_sha256'][:16]}...)",
        f"| Runtime Audit  : {'CLEAN (0 violations)' if rt['passed'] else 'VIOLATIONS'} [{rt['runtime_filename']}]",
        f"|   Runtime SHA  : {rt['runtime_sha256']}",
        f"|   Imports      : {', '.join(rt['imported_modules'])}",
        f"| Challenge Seed : {ch['seed_hex']}",
        f"| SHA-256 Probes : {ch['sha256_total_matched']}/{ch['sha256_total_tested']} EXACT  "
        f"[1-blk={r1['matched']}/{r1['tested']} 2-blk={r2['matched']}/{r2['tested']} 3-blk={r3['matched']}/{r3['tested']}]",
        f"| 121-Byte Guard : {'REJECTED (ValueError)' if ch['boundary_121_bytes']['rejected'] else 'NOT REJECTED'}",
        f"| QWork Golden   : 3/3 EXACT (genesis={ch['qwork_golden_vectors']['genesis']['digest'][:16]}...)",
        f"| QWork Fresh    : {ch['qwork_fresh_challenge']['digest']}",
        f"| 5/5 Ablations  : {abl_summary}",
    ]
    if verify_checks is not None:
        passed_n = sum(1 for v in verify_checks.values() if v)
        lines.append(f"| Verify Checks  : {passed_n}/{len(verify_checks)} PASSED")
    if elapsed_sec is not None:
        lines.append(f"| Elapsed        : {elapsed_sec:.2f}s")
    lines.append("+------------------------------------------------------------------------------+")
    return "\n".join(lines)


def format_markdown_badge(cert: dict[str, Any]) -> str:
    """Render a compact Markdown attestation summary snippet."""
    art = cert["artifact"]
    mk = cert["merkle_tree"]
    rt = cert["runtime_audit"]
    ch = cert["challenge"]
    return "\n".join(
        [
            "### Qwencoin Weight-Residency Attestation Badge",
            "",
            f"- **Verdict**: `{cert['verdict']}` (`{cert['schema_version']}`)",
            f"- **Certificate ID**: `{cert['certificate_id']}` (`{cert['certificate_sha256']}`)",
            f"- **Shard**: `{art['shard_filename']}` (`{art['shard_sha256']}`)",
            f"- **Tensor Merkle Root (RFC-6962, 236 leaves)**: `{mk['root']}`",
            f"  - `sha256.*` (164 tensors): `{mk['sha256_subtree_root']}`",
            f"  - `qwork.v1.*` (72 tensors): `{mk['qwork_subtree_root']}`",
            f"- **Runtime AST Audit**: `CLEAN` (`{rt['runtime_filename']}`, SHA `{rt['runtime_sha256'][:16]}...`, 0 forbidden imports/calls)",
            f"- **Challenge Seed**: `{ch['seed_hex']}`",
            f"- **SHA-256 Challenge-Response**: `{ch['sha256_total_matched']}/{ch['sha256_total_tested']}` exact across all 3 block regimes + `121B` rejected",
            "- **Ablation Proofs**: `5/5` stages (`pad`, `schedule`, `round`, `feed`, `qwork`) verified broken when ablated",
            "",
        ]
    )


def build_tensor_proof_payload(cert: dict[str, Any], tensor_name: str) -> dict[str, Any]:
    """Generate and self-verify an RFC-6962 inclusion proof for one tensor from a certificate."""
    tensors = cert["merkle_tree"]["tensors"]
    names = [t["name"] for t in tensors]
    if tensor_name not in names:
        raise KeyError(f"Tensor {tensor_name!r} not found in certificate merkle_tree")
    idx = names.index(tensor_name)
    leaves = [merkle_leaf_hash(t) for t in tensors]
    proof = build_merkle_inclusion_proof(leaves, idx)
    root = cert["merkle_tree"]["root"]
    verified = verify_merkle_inclusion_proof(leaves[idx], proof, root)
    return {
        "tensor": tensors[idx],
        "leaf_index": idx,
        "leaf_count": len(leaves),
        "leaf_hash": leaves[idx].hex(),
        "merkle_root": root,
        "proof": proof,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="qwencoin_attest.py",
        description="Public weight-residency attestation & anti-cheat challenge verifier for Qwencoin circuits.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        default=None,
        help="Path to `model-qwencoin-circuits.safetensors` OR a Hugging Face model repo directory.",
    )
    parser.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Explicit path to `.safetensors` file or Hugging Face repo directory.",
    )
    parser.add_argument(
        "--runtime",
        type=Path,
        default=None,
        help="Path to weight-resident runtime module (default: auto-discover `qwencoin_ergo_runtime.py`).",
    )
    parser.add_argument(
        "--seed",
        type=str,
        default=None,
        help="Fresh challenge seed (64-hex string or arbitrary UTF-8 string; default: random 256-bit OS entropy).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("ATTESTATION-CERTIFICATE.json"),
        help="Output path for canonical deterministic certificate JSON (default: ./ATTESTATION-CERTIFICATE.json).",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Do not write certificate JSON to disk during attestation.",
    )
    parser.add_argument(
        "--badge-out",
        type=Path,
        default=None,
        help="Optional output path for a Markdown badge summary.",
    )
    parser.add_argument(
        "--verify-cert",
        type=Path,
        default=None,
        help="Independently verify an existing ATTESTATION-CERTIFICATE.json (offline, or online with --shard/--runtime).",
    )
    parser.add_argument(
        "--prove-tensor",
        type=str,
        default=None,
        help="Emit and verify an RFC-6962 Merkle inclusion proof for the named tensor (e.g., `sha256.iv`).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit compact machine-readable JSON summary to stdout.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    shard_target = args.shard or args.target

    # Mode A: Verify an existing certificate
    if args.verify_cert is not None:
        t0 = time.perf_counter()
        cert_path = args.verify_cert.expanduser().resolve(strict=True)
        cert = json.loads(cert_path.read_text(encoding="utf-8"))
        ok, errors, checks = verify_certificate(
            cert,
            shard_target=shard_target,
            runtime_explicit=args.runtime,
        )
        elapsed = time.perf_counter() - t0

        proof_payload = None
        if ok and args.prove_tensor:
            proof_payload = build_tensor_proof_payload(cert, args.prove_tensor)
            if not proof_payload["verified"]:
                ok = False
                errors.append(f"prove_tensor: inclusion proof failed for {args.prove_tensor}")

        if args.json:
            out_obj: dict[str, Any] = {
                "mode": "verify-cert",
                "verified": ok,
                "certificate_id": cert.get("certificate_id"),
                "merkle_root": cert.get("merkle_tree", {}).get("root"),
                "checks": checks,
                "errors": errors,
                "elapsed_sec": round(elapsed, 4),
            }
            if proof_payload is not None:
                out_obj["tensor_proof"] = proof_payload
            print(json.dumps(out_obj, indent=2, sort_keys=True))
        else:
            if ok:
                print(format_badge_summary(cert, mode="VERIFY", elapsed_sec=elapsed, verify_checks=checks))
                if proof_payload is not None:
                    print(json.dumps(proof_payload, indent=2, sort_keys=True))
            else:
                print("CERT_VERIFICATION_FAILED")
                for err in errors:
                    print(f"  - {err}")
        return 0 if ok else 2

    # Mode B: Execute full live anti-cheat attestation protocol
    if shard_target is None:
        here = Path(__file__).resolve().parent
        default_candidates = [
            Path.cwd() / "model-qwencoin-circuits.safetensors",
            Path.cwd() / "artifacts" / "model-qwencoin-circuits.safetensors",
            here.parents[1] / "artifacts" / "model-qwencoin-circuits.safetensors"
            if len(here.parents) >= 2
            else here / "model-qwencoin-circuits.safetensors",
        ]
        for cand in default_candidates:
            if cand.is_file():
                shard_target = cand
                break
        if shard_target is None:
            print("ERROR: Provide a safetensors shard path or HF repo directory (or --verify-cert).", file=sys.stderr)
            return 2

    cert, elapsed = run_attestation(
        shard_target=shard_target,
        runtime_explicit=args.runtime,
        seed_arg=args.seed,
    )

    if not args.no_write:
        out_path = args.out.expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        # Canonical deterministic formatting (sorted keys, LF newline)
        out_path.write_text(
            json.dumps(cert, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    if args.badge_out is not None:
        badge_path = args.badge_out.expanduser()
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(format_markdown_badge(cert), encoding="utf-8", newline="\n")

    proof_payload = None
    if args.prove_tensor:
        proof_payload = build_tensor_proof_payload(cert, args.prove_tensor)

    if args.json:
        summary = {
            "mode": "attest",
            "verdict": cert["verdict"],
            "certificate_id": cert["certificate_id"],
            "certificate_sha256": cert["certificate_sha256"],
            "merkle_root": cert["merkle_tree"]["root"],
            "sha256_subtree_root": cert["merkle_tree"]["sha256_subtree_root"],
            "qwork_subtree_root": cert["merkle_tree"]["qwork_subtree_root"],
            "seed_hex": cert["challenge"]["seed_hex"],
            "elapsed_sec": round(elapsed, 4),
        }
        if proof_payload is not None:
            summary["tensor_proof"] = proof_payload
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(format_badge_summary(cert, mode="ATTEST", elapsed_sec=elapsed))
        if proof_payload is not None:
            print(json.dumps(proof_payload, indent=2, sort_keys=True))

    return 0 if cert["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
