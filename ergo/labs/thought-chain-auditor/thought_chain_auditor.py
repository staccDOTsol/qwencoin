#!/usr/bin/env python3
"""Zero-Hallucination Mid-Thought Trace Verifier & Proof-of-Grounded-Thought (PoGT) Merkle Committer.

Audits both Amazon Ergo (`<ctrl1>...<ctrl3>{...}<ctrl4>...<ctrl5>...<ctrl6>...<ctrl2>`)
and Qwen/Inkling (`<think>...<tool_call>...</tool_call>...<tool_response>...</tool_response>...</think>`)
multi-hop reasoning traces strictly through the safetensors weight circuits in
`model-qwencoin-circuits.safetensors` with ZERO `hashlib` or external crypto imports:

1. Re-executes every `sha256`, `double_sha256`, `merkle_step`, `block_header_hash`,
   `qwork_eval`, `verify_pow`, and weight-resident `bech32`/`bech32m` check directly
   in safetensors weights, catching tampered tool outputs, wrong inline calculations,
   unbacked 64-hex digests, and hallucinated Bech32/Bech32m addresses.
2. Verifies every invoked and cited `aichat.fyi` tool name against the baked 145-action
   catalog (`qwencoin.aichat_fyi.actions.utf8`) and enforces strict write-authorization
   gating across all 34 state-mutating actions.
3. Computes a deterministic Proof-of-Grounded-Thought (PoGT) Merkle Root over all
   `(thought_chunk, tool_call, tool_result, final_answer)` steps strictly via
   `ErgoQwencoinWeights.sha256_bytes()`, emitting a compact Qwencoin Graph commitment
   payload (`qwg/pogt`) and verifiable Merkle inclusion proofs.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

DEFAULT_SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
DEFAULT_CATALOG_PATH = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"

VERDICT_GROUNDED_PASS = "GROUNDED_PASS"
VERDICT_HALLUCINATION_CAUGHT = "HALLUCINATION_CAUGHT"
VERDICT_POLICY_VIOLATION_CAUGHT = "POLICY_VIOLATION_CAUGHT"

_VERDICT_BYTE: dict[str, int] = {
    VERDICT_GROUNDED_PASS: 0x01,
    VERDICT_HALLUCINATION_CAUGHT: 0x02,
    VERDICT_POLICY_VIOLATION_CAUGHT: 0x03,
}

# Domain tags for weight-resident streaming hash & RFC-6962-style PoGT Merkle tree
DOMAIN_LEAF_CONTENT = b"qwg/pogt/leaf-content/v1"
DOMAIN_EMPTY_TREE = b"qwg/pogt/empty/v1"
DOMAIN_COMMITMENT = b"qwg/pogt"
OP_RETURN_MAGIC_POGT = b"QPOG\x01"

# 1-byte frame tag + 32-byte chaining value + 4-byte chunk index + 80-byte chunk = 117 <= 120 MAX_BYTES
STREAM_CHUNK_BYTES = 80

# Regex helpers for claim extraction and Qwen/Ergo parsing
_HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_AICHAT_TOOL_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.-])(aichat_[a-z0-9_]+)(?![A-Za-z0-9_])")
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)

# Explicit inline hash claim patterns such as:
#   sha256("abc") = <64-hex>
#   sha256(0x616263) = <64-hex>
#   double_sha256(616263) == <64-hex>
_INLINE_HASH_STR_RE = re.compile(
    r"\b(double_sha256|sha256)\s*\(\s*([\"'])(.*?)\2\s*\)\s*(?:==|=|:|is)\s*(?:0x)?([0-9a-fA-F]{64})\b",
    re.IGNORECASE,
)
_INLINE_HASH_HEX_RE = re.compile(
    r"\b(double_sha256|sha256)\s*\(\s*(?:hex\s*=\s*|0x)([0-9a-fA-F]{2,240})\s*\)\s*(?:==|=|:|is)\s*(?:0x)?([0-9a-fA-F]{64})\b",
    re.IGNORECASE,
)

# Negative-acknowledgement tokens used when a model legitimately reports an invalid address it just verified
_INVALID_ACK_RE = re.compile(
    r"\b(invalid|checksum|mismatch|failed|reject(?:ed)?|malformed|corrupt(?:ed)?|not valid|bad address)\b",
    re.IGNORECASE,
)

# Runtime aliases supported by qwencoin_ergo_runtime.py beyond canonical catalog atomic names
RUNTIME_TOOL_ALIASES: dict[str, str] = {
    "verify_bech32": "verify_bech32_address",
}

CRYPTO_ATOMIC_TOOLS: frozenset[str] = frozenset(
    {
        "sha256",
        "double_sha256",
        "merkle_step",
        "block_header_hash",
        "qwork_eval",
        "verify_pow",
        "verify_bech32_address",
    }
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TraceStep:
    """Single canonical step committed as one leaf in the PoGT Merkle tree."""

    index: int
    kind: str  # "thought_chunk" | "tool_call" | "tool_result" | "final_answer"
    dialect: str
    text: str = ""
    tool_name: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    call_index: int | None = None
    parsed_result: Any = None
    raw_result: str = ""
    span: tuple[int, int] = (0, 0)

    def canonical_payload(self) -> dict[str, Any]:
        """Deterministic JSON-serializable payload committed into the leaf hash."""
        if self.kind in ("thought_chunk", "final_answer"):
            return {
                "index": self.index,
                "kind": self.kind,
                "dialect": self.dialect,
                "text": self.text,
            }
        if self.kind == "tool_call":
            return {
                "index": self.index,
                "kind": self.kind,
                "dialect": self.dialect,
                "call_index": self.call_index,
                "tool_name": self.tool_name,
                "arguments": self.tool_args,
            }
        return {
            "index": self.index,
            "kind": self.kind,
            "dialect": self.dialect,
            "call_index": self.call_index,
            "tool_name": self.tool_name,
            "result": self.parsed_result if self.parsed_result is not None else self.raw_result,
        }


@dataclass
class ParsedTrace:
    """Structured multi-hop trace extracted from an Ergo or Qwen/Inkling transcript."""

    dialect: str
    steps: list[TraceStep]
    final_answer: str
    raw_trace: str

    @property
    def thought_chunks(self) -> list[TraceStep]:
        return [s for s in self.steps if s.kind == "thought_chunk"]

    @property
    def tool_calls(self) -> list[TraceStep]:
        return [s for s in self.steps if s.kind == "tool_call"]

    @property
    def tool_results(self) -> list[TraceStep]:
        return [s for s in self.steps if s.kind == "tool_result"]


@dataclass
class AuditFinding:
    """Single audit violation or warning raised during trace verification."""

    category: str  # "hallucination" | "policy_violation"
    code: str
    message: str
    step_index: int | None = None
    tool_name: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CryptoCheckRecord:
    """Record of one weight-resident cryptographic re-execution."""

    step_index: int
    check_type: str
    tool_name: str
    passed: bool
    in_weights: bool
    expected: dict[str, Any]
    observed: Any = None
    error: str = ""


@dataclass
class CatalogCheckRecord:
    """Record of one tool name + write-policy check against the baked 145-action catalog."""

    step_index: int
    raw_tool_name: str
    resolved_atomic_name: str
    in_catalog: bool
    access: str
    authorized: bool
    source: str  # "tool_call" | "text_citation"


@dataclass
class MerkleProofStep:
    side: str  # "left" | "right" (position of sibling relative to running hash)
    sibling: str  # 64-hex sibling digest


@dataclass
class MerkleInclusionProof:
    leaf_index: int
    leaf_count: int
    leaf_hash: str
    content_hash: str
    step_kind: str
    merkle_root: str
    steps: list[MerkleProofStep]
    hash_scheme: str = "qwg/pogt-merkle/v1"
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "leaf_hash": self.leaf_hash,
            "content_hash": self.content_hash,
            "step_kind": self.step_kind,
            "merkle_root": self.merkle_root,
            "steps": [{"side": s.side, "sibling": s.sibling} for s in self.steps],
            "hash_scheme": self.hash_scheme,
            "in_weights": self.in_weights,
        }


@dataclass
class PoGTMerkleTree:
    merkle_root: str
    leaf_hashes: list[str]
    content_hashes: list[str]
    step_kinds: list[str]
    levels: list[list[bytes]]

    def inclusion_proof(self, leaf_index: int) -> MerkleInclusionProof:
        n = len(self.leaf_hashes)
        if n == 0:
            raise IndexError("Cannot generate inclusion proof for empty Merkle tree")
        if not (0 <= leaf_index < n):
            raise IndexError(f"leaf_index {leaf_index} out of range [0, {n - 1}]")
        proof_steps: list[MerkleProofStep] = []
        idx = leaf_index
        for level in self.levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if (idx + 1) < len(level) else idx
                proof_steps.append(MerkleProofStep(side="right", sibling=level[sib_idx].hex()))
            else:
                proof_steps.append(MerkleProofStep(side="left", sibling=level[idx - 1].hex()))
            idx //= 2
        return MerkleInclusionProof(
            leaf_index=leaf_index,
            leaf_count=n,
            leaf_hash=self.leaf_hashes[leaf_index],
            content_hash=self.content_hashes[leaf_index],
            step_kind=self.step_kinds[leaf_index],
            merkle_root=self.merkle_root,
            steps=proof_steps,
        )


@dataclass
class AuditReport:
    """Complete output of auditing a mid-thought trace and committing its PoGT Merkle root."""

    verdict: str
    dialect: str
    grounded: bool
    has_hallucination: bool
    has_policy_violation: bool
    steps: list[TraceStep]
    crypto_checks: list[CryptoCheckRecord]
    catalog_checks: list[CatalogCheckRecord]
    findings: list[AuditFinding]
    merkle_tree: PoGTMerkleTree
    pogt_commitment: dict[str, Any]
    inclusion_proofs: list[MerkleInclusionProof]
    catalog_action_count: int
    catalog_parity_checked: bool
    catalog_parity_ok: bool
    weight_sha256_calls: int
    in_weights: bool = True

    def proof_for_step(self, step_index: int) -> MerkleInclusionProof:
        return self.inclusion_proofs[step_index]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "dialect": self.dialect,
            "grounded": self.grounded,
            "has_hallucination": self.has_hallucination,
            "has_policy_violation": self.has_policy_violation,
            "step_count": len(self.steps),
            "steps": [s.canonical_payload() for s in self.steps],
            "crypto_checks": [asdict(c) for c in self.crypto_checks],
            "catalog_checks": [asdict(c) for c in self.catalog_checks],
            "findings": [asdict(f) for f in self.findings],
            "pogt_commitment": self.pogt_commitment,
            "inclusion_proofs": [p.to_dict() for p in self.inclusion_proofs],
            "catalog_action_count": self.catalog_action_count,
            "catalog_parity_checked": self.catalog_parity_checked,
            "catalog_parity_ok": self.catalog_parity_ok,
            "weight_sha256_calls": self.weight_sha256_calls,
            "in_weights": self.in_weights,
        }


# ---------------------------------------------------------------------------
# Weight-Resident Hashing & PoGT Merkle Tree Engine (ZERO hashlib)
# ---------------------------------------------------------------------------

class WeightMerkleEngine:
    """Computes every leaf, streaming digest, commitment, and Merkle node strictly via
    `ErgoQwencoinWeights.sha256_bytes()` in `model-qwencoin-circuits.safetensors`.
    """

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self.sha256_call_count = 0
        self._domain_cache: dict[bytes, bytes] = {}

    def sha256_exact(self, data: bytes) -> bytes:
        """Compute exact SHA-256 for 0..120 bytes strictly in safetensors weights."""
        self.sha256_call_count += 1
        return self.weights.sha256_bytes(data)

    def _domain_iv(self, domain: bytes) -> bytes:
        cached = self._domain_cache.get(domain)
        if cached is not None:
            return cached
        iv = self.sha256_exact(domain)
        self._domain_cache[domain] = iv
        return iv

    def hash_stream(self, domain: bytes, data: bytes) -> bytes:
        """Domain-separated, length-committed arbitrary-length hash strictly via weight SHA-256.

        Every call stays <= 117 bytes (well within `ErgoQwencoinWeights.MAX_BYTES == 120`):
          - Initial state: acc = SHA256_w(domain)
          - Each <=80B chunk i: acc = SHA256_w(0x01 || acc || be32(i) || chunk_i)
          - Finalize: SHA256_w(0x02 || acc || be64(len(data)))
        """
        acc = self._domain_iv(domain)
        n = len(data)
        chunk_idx = 0
        for offset in range(0, n, STREAM_CHUNK_BYTES):
            chunk = data[offset : offset + STREAM_CHUNK_BYTES]
            frame = b"\x01" + acc + struct.pack(">I", chunk_idx) + chunk
            acc = self.sha256_exact(frame)
            chunk_idx += 1
        final_frame = b"\x02" + acc + struct.pack(">Q", n)
        return self.sha256_exact(final_frame)

    def hash_step_leaf(self, step: TraceStep) -> tuple[bytes, bytes]:
        """Compute `(content_hash, leaf_hash)` for a trace step with RFC-6962 `0x00` leaf domain."""
        canonical = json.dumps(
            step.canonical_payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        content_hash = self.hash_stream(DOMAIN_LEAF_CONTENT, canonical)
        leaf_hash = self.sha256_exact(b"\x00" + content_hash)
        return content_hash, leaf_hash

    def hash_merkle_node(self, left32: bytes, right32: bytes) -> bytes:
        """Compute internal Merkle node `SHA256_w(0x01 || left32 || right32)` (65 bytes)."""
        if len(left32) != 32 or len(right32) != 32:
            raise ValueError(f"Expected 32-byte child hashes, got {len(left32)} and {len(right32)}")
        return self.sha256_exact(b"\x01" + left32 + right32)

    def build_tree(self, steps: list[TraceStep]) -> PoGTMerkleTree:
        """Build deterministic PoGT Merkle tree over ordered trace steps strictly in weights."""
        if not steps:
            empty_root = self._domain_iv(DOMAIN_EMPTY_TREE)
            return PoGTMerkleTree(
                merkle_root=empty_root.hex(),
                leaf_hashes=[],
                content_hashes=[],
                step_kinds=[],
                levels=[[empty_root]],
            )

        content_hashes: list[str] = []
        leaf_bytes: list[bytes] = []
        step_kinds: list[str] = []
        for step in steps:
            ch, lh = self.hash_step_leaf(step)
            content_hashes.append(ch.hex())
            leaf_bytes.append(lh)
            step_kinds.append(step.kind)

        levels: list[list[bytes]] = [leaf_bytes]
        cur = leaf_bytes
        while len(cur) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
                nxt.append(self.hash_merkle_node(left, right))
            levels.append(nxt)
            cur = nxt

        return PoGTMerkleTree(
            merkle_root=cur[0].hex(),
            leaf_hashes=[h.hex() for h in leaf_bytes],
            content_hashes=content_hashes,
            step_kinds=step_kinds,
            levels=levels,
        )

    def verify_inclusion_proof(
        self,
        proof: MerkleInclusionProof | dict[str, Any],
        expected_root: str | None = None,
    ) -> bool:
        """Verify a PoGT Merkle inclusion proof strictly via weight-resident SHA-256."""
        if isinstance(proof, MerkleInclusionProof):
            leaf_hex = proof.leaf_hash
            root_hex = expected_root or proof.merkle_root
            steps = [(s.side, s.sibling) for s in proof.steps]
            leaf_index = proof.leaf_index
            leaf_count = proof.leaf_count
        else:
            leaf_hex = str(proof["leaf_hash"])
            root_hex = str(expected_root or proof["merkle_root"])
            steps = [(str(s["side"]), str(s["sibling"])) for s in proof["steps"]]
            leaf_index = int(proof["leaf_index"])
            leaf_count = int(proof["leaf_count"])

        if leaf_count <= 0 or not (0 <= leaf_index < leaf_count):
            return False
        try:
            cur = bytes.fromhex(leaf_hex)
            exp = bytes.fromhex(root_hex)
        except ValueError:
            return False
        if len(cur) != 32 or len(exp) != 32:
            return False

        # Verify expected tree depth matches ceil(log2(leaf_count))
        expected_depth = 0 if leaf_count == 1 else (leaf_count - 1).bit_length()
        if len(steps) != expected_depth:
            return False

        idx = leaf_index
        for side, sib_hex in steps:
            try:
                sib = bytes.fromhex(sib_hex)
            except ValueError:
                return False
            if len(sib) != 32:
                return False
            if side == "right":
                if idx % 2 != 0:
                    return False
                cur = self.hash_merkle_node(cur, sib)
            elif side == "left":
                if idx % 2 != 1:
                    return False
                cur = self.hash_merkle_node(sib, cur)
            else:
                return False
            idx //= 2
        return cur == exp

    def verify_step_inclusion(
        self,
        step: TraceStep,
        proof: MerkleInclusionProof | dict[str, Any],
        expected_root: str | None = None,
    ) -> bool:
        """Recompute leaf hash from a raw `TraceStep` AND verify its Merkle inclusion proof in weights."""
        content_hash, leaf_hash = self.hash_step_leaf(step)
        proof_leaf = proof.leaf_hash if isinstance(proof, MerkleInclusionProof) else str(proof["leaf_hash"])
        proof_content = (
            proof.content_hash if isinstance(proof, MerkleInclusionProof) else str(proof.get("content_hash", ""))
        )
        if leaf_hash.hex() != proof_leaf.lower():
            return False
        if proof_content and content_hash.hex() != proof_content.lower():
            return False
        return self.verify_inclusion_proof(proof, expected_root=expected_root)

    def build_pogt_commitment(
        self,
        *,
        verdict: str,
        dialect: str,
        tree: PoGTMerkleTree,
        steps: list[TraceStep],
        crypto_verified: int,
        crypto_failed: int,
        catalog_verified: int,
        catalog_unknown: int,
        policy_violations: int,
    ) -> dict[str, Any]:
        """Emit a compact Qwencoin Graph-ready `qwg/pogt` commitment payload strictly via weight SHA-256."""
        verdict_byte = _VERDICT_BYTE.get(verdict, 0x00)
        root_bytes = bytes.fromhex(tree.merkle_root)
        step_count = len(steps)

        # Commitment preimage: 8B tag + 2B (ver, verdict) + 32B root + 16B counters = 58 bytes (<= 120B!)
        preimage = (
            DOMAIN_COMMITMENT
            + bytes([1, verdict_byte])
            + root_bytes
            + struct.pack(">IIII", step_count, crypto_verified, crypto_failed, policy_violations)
        )
        commitment_hash = self.sha256_exact(preimage).hex()

        # Compact L1 / Graph OP_RETURN attestation payload: 5B magic + 1B verdict + 32B root = 38B (<= 80B MAX_X)
        op_return_bytes = OP_RETURN_MAGIC_POGT + bytes([verdict_byte]) + root_bytes

        counts_by_kind: dict[str, int] = {
            "thought_chunk": 0,
            "tool_call": 0,
            "tool_result": 0,
            "final_answer": 0,
        }
        for s in steps:
            counts_by_kind[s.kind] = counts_by_kind.get(s.kind, 0) + 1

        return {
            "protocol": "qwg",
            "tag": "qwg/pogt",
            "version": 1,
            "verdict": verdict,
            "dialect": dialect,
            "merkle_root": tree.merkle_root,
            "commitment_hash": commitment_hash,
            "op_return_hex": op_return_bytes.hex(),
            "op_return_bytes": len(op_return_bytes),
            "step_count": step_count,
            "step_counts_by_kind": counts_by_kind,
            "checks": {
                "crypto_verified": crypto_verified,
                "crypto_failed": crypto_failed,
                "catalog_verified": catalog_verified,
                "catalog_unknown": catalog_unknown,
                "policy_violations": policy_violations,
            },
            "hash_engine": "model-qwencoin-circuits.safetensors:sha256_sparse_weights",
            "in_weights": True,
        }


# ---------------------------------------------------------------------------
# Dual-Dialect Mid-Thought Trace Parser (Amazon Ergo + Qwen/Inkling)
# ---------------------------------------------------------------------------

def _extract_balanced_json(text: str, start: int = 0) -> tuple[dict[str, Any] | None, int]:
    """Extract the first balanced JSON object `{...}` at or after `start`."""
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    raw = text[idx : pos + 1]
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def _parse_json_lenient(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        obj, _ = _extract_balanced_json(s, 0)
        return obj


def _normalize_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return dict(raw_args)
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        return {"raw": s}
    return {}


def detect_dialect(raw_trace: str) -> str:
    """Auto-detect Amazon Ergo (`<ctrl1>`..`<ctrl6>`) vs Qwen/Inkling (`<think>`..`<tool_call>`)."""
    if any(tok in raw_trace for tok in ("<ctrl1>", "<ctrl2>", "<ctrl3>", "<ctrl4>", "<ctrl5>", "<ctrl6>")):
        return "ergo"
    if any(tok in raw_trace for tok in ("<think>", "</think>", "<tool_call>", "<tool_response>")):
        return "qwen"
    return "plain"


def _parse_ergo_trace(raw_trace: str) -> ParsedTrace:
    """Parse Amazon Ergo inline (`<ctrl1>..<ctrl3>{..}<ctrl4><ctrl5>..<ctrl6>..<ctrl2>`) and
    multi-turn (`CodeExecutor<ctrl0>..<ctrl100>`) mid-thought traces into ordered steps.
    """
    steps: list[TraceStep] = []
    pending_calls: deque[tuple[int, str]] = deque()
    call_counter = 0
    in_thought = False
    seen_any_thought_close = False
    final_parts: list[tuple[str, tuple[int, int]]] = []

    token_re = re.compile(
        r"<ctrl1>|<ctrl2>|<ctrl3>|<ctrl5>|CodeExecutor<ctrl0>|Assistant<ctrl0>|<ctrl100>"
    )

    pos = 0
    n = len(raw_trace)

    def _flush_text(chunk: str, span: tuple[int, int]) -> None:
        cleaned = chunk.strip()
        if not cleaned:
            return
        if in_thought:
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="thought_chunk",
                    dialect="ergo",
                    text=cleaned,
                    span=span,
                )
            )
        elif seen_any_thought_close:
            final_parts.append((cleaned, span))
        else:
            # Leading text before <ctrl1> if no thought tags yet
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="thought_chunk",
                    dialect="ergo",
                    text=cleaned,
                    span=span,
                )
            )

    while pos < n:
        m = token_re.search(raw_trace, pos)
        if m is None:
            _flush_text(raw_trace[pos:], (pos, n))
            break

        if m.start() > pos:
            _flush_text(raw_trace[pos : m.start()], (pos, m.start()))

        tok = m.group(0)
        if tok == "<ctrl1>":
            in_thought = True
            pos = m.end()
        elif tok == "<ctrl2>":
            in_thought = False
            seen_any_thought_close = True
            pos = m.end()
        elif tok in ("Assistant<ctrl0>", "<ctrl100>"):
            pos = m.end()
        elif tok == "<ctrl3>":
            body_start = m.end()
            obj, after_json = _extract_balanced_json(raw_trace, body_start)
            close_idx = raw_trace.find("<ctrl4>", after_json if obj is not None else body_start)
            if close_idx < 0:
                close_idx = n
                next_pos = n
            else:
                next_pos = close_idx + len("<ctrl4>")
            if obj is None:
                parsed = _parse_json_lenient(raw_trace[body_start:close_idx])
                obj = parsed if isinstance(parsed, dict) else {}
            name = str(obj.get("name", "")).strip()
            args = _normalize_tool_args(obj.get("arguments", {}))
            c_idx = call_counter
            call_counter += 1
            pending_calls.append((c_idx, name))
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="tool_call",
                    dialect="ergo",
                    tool_name=name,
                    tool_args=args,
                    call_index=c_idx,
                    span=(m.start(), next_pos),
                )
            )
            pos = next_pos
        elif tok == "<ctrl5>":
            body_start = m.end()
            close_idx = raw_trace.find("<ctrl6>", body_start)
            if close_idx < 0:
                close_idx = n
                next_pos = n
            else:
                next_pos = close_idx + len("<ctrl6>")
            raw_res = raw_trace[body_start:close_idx].strip()
            parsed_res = _parse_json_lenient(raw_res)
            c_idx, paired_name = pending_calls.popleft() if pending_calls else (None, "")
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="tool_result",
                    dialect="ergo",
                    tool_name=paired_name,
                    call_index=c_idx,
                    parsed_result=parsed_res,
                    raw_result=raw_res,
                    span=(m.start(), next_pos),
                )
            )
            pos = next_pos
        elif tok == "CodeExecutor<ctrl0>":
            body_start = m.end()
            close_idx = raw_trace.find("<ctrl100>", body_start)
            if close_idx < 0:
                close_idx = n
                next_pos = n
            else:
                next_pos = close_idx + len("<ctrl100>")
            raw_res = raw_trace[body_start:close_idx].strip()
            parsed_res = _parse_json_lenient(raw_res)
            c_idx, paired_name = pending_calls.popleft() if pending_calls else (None, "")
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="tool_result",
                    dialect="ergo",
                    tool_name=paired_name,
                    call_index=c_idx,
                    parsed_result=parsed_res,
                    raw_result=raw_res,
                    span=(m.start(), next_pos),
                )
            )
            pos = next_pos

    final_answer = "\n".join(part for part, _ in final_parts).strip()
    if final_answer:
        span_start = final_parts[0][1][0]
        span_end = final_parts[-1][1][1]
        steps.append(
            TraceStep(
                index=len(steps),
                kind="final_answer",
                dialect="ergo",
                text=final_answer,
                span=(span_start, span_end),
            )
        )

    return ParsedTrace(dialect="ergo", steps=steps, final_answer=final_answer, raw_trace=raw_trace)


def _parse_qwen_tool_call_inner(inner: str) -> tuple[str, dict[str, Any]]:
    """Parse either Qwen XML (`<function=NAME><parameter=k>v</parameter></function>`) or JSON."""
    xml_m = _QWEN_XML_FN_RE.search(inner)
    if xml_m:
        name = xml_m.group(1).strip()
        args: dict[str, Any] = {}
        for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
            k = pm.group(1).strip()
            v = pm.group(2).strip("\n")
            args[k] = v
        return name, args
    obj, _ = _extract_balanced_json(inner, 0)
    if obj is None:
        parsed = _parse_json_lenient(inner)
        obj = parsed if isinstance(parsed, dict) else {}
    return str(obj.get("name", "")).strip(), _normalize_tool_args(obj.get("arguments", {}))


def _parse_qwen_trace(raw_trace: str) -> ParsedTrace:
    """Parse Qwen / Inkling `<think>...<tool_call>...</tool_call>...<tool_response>...</tool_response>...</think>` traces."""
    steps: list[TraceStep] = []
    pending_calls: deque[tuple[int, str]] = deque()
    call_counter = 0
    in_thought = False
    seen_think_close = False
    final_parts: list[tuple[str, tuple[int, int]]] = []

    token_re = re.compile(
        r"<think>|</think>|<tool_call>|<tool_response>|<\|im_end\|>|<\|endoftext\|>"
    )

    pos = 0
    n = len(raw_trace)

    def _flush_text(chunk: str, span: tuple[int, int]) -> None:
        cleaned = chunk.strip()
        if not cleaned:
            return
        if in_thought:
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="thought_chunk",
                    dialect="qwen",
                    text=cleaned,
                    span=span,
                )
            )
        elif seen_think_close:
            final_parts.append((cleaned, span))
        else:
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="thought_chunk",
                    dialect="qwen",
                    text=cleaned,
                    span=span,
                )
            )

    while pos < n:
        m = token_re.search(raw_trace, pos)
        if m is None:
            _flush_text(raw_trace[pos:], (pos, n))
            break

        if m.start() > pos:
            _flush_text(raw_trace[pos : m.start()], (pos, m.start()))

        tok = m.group(0)
        if tok == "<think>":
            in_thought = True
            pos = m.end()
        elif tok == "</think>":
            in_thought = False
            seen_think_close = True
            pos = m.end()
        elif tok in ("<|im_end|>", "<|endoftext|>"):
            pos = m.end()
        elif tok == "<tool_call>":
            body_start = m.end()
            close_idx = raw_trace.find("</tool_call>", body_start)
            if close_idx < 0:
                close_idx = n
                next_pos = n
            else:
                next_pos = close_idx + len("</tool_call>")
            name, args = _parse_qwen_tool_call_inner(raw_trace[body_start:close_idx].strip())
            c_idx = call_counter
            call_counter += 1
            pending_calls.append((c_idx, name))
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="tool_call",
                    dialect="qwen",
                    tool_name=name,
                    tool_args=args,
                    call_index=c_idx,
                    span=(m.start(), next_pos),
                )
            )
            pos = next_pos
        elif tok == "<tool_response>":
            body_start = m.end()
            close_idx = raw_trace.find("</tool_response>", body_start)
            if close_idx < 0:
                close_idx = n
                next_pos = n
            else:
                next_pos = close_idx + len("</tool_response>")
            raw_res = raw_trace[body_start:close_idx].strip()
            parsed_res = _parse_json_lenient(raw_res)
            c_idx, paired_name = pending_calls.popleft() if pending_calls else (None, "")
            steps.append(
                TraceStep(
                    index=len(steps),
                    kind="tool_result",
                    dialect="qwen",
                    tool_name=paired_name,
                    call_index=c_idx,
                    parsed_result=parsed_res,
                    raw_result=raw_res,
                    span=(m.start(), next_pos),
                )
            )
            pos = next_pos

    final_answer = "\n".join(part for part, _ in final_parts).strip()
    if final_answer:
        span_start = final_parts[0][1][0]
        span_end = final_parts[-1][1][1]
        steps.append(
            TraceStep(
                index=len(steps),
                kind="final_answer",
                dialect="qwen",
                text=final_answer,
                span=(span_start, span_end),
            )
        )

    return ParsedTrace(dialect="qwen", steps=steps, final_answer=final_answer, raw_trace=raw_trace)


def parse_trace(raw_trace: str, dialect: str = "auto") -> ParsedTrace:
    """Parse an Ergo or Qwen/Inkling mid-thought trace into ordered canonical steps."""
    chosen = detect_dialect(raw_trace) if dialect == "auto" else dialect.lower()
    if chosen == "ergo":
        return _parse_ergo_trace(raw_trace)
    if chosen in ("qwen", "inkling"):
        return _parse_qwen_trace(raw_trace)
    if chosen == "plain":
        cleaned = raw_trace.strip()
        steps = (
            [TraceStep(index=0, kind="final_answer", dialect="plain", text=cleaned, span=(0, len(raw_trace)))]
            if cleaned
            else []
        )
        return ParsedTrace(dialect="plain", steps=steps, final_answer=cleaned, raw_trace=raw_trace)
    raise ValueError(f"Unsupported trace dialect: {dialect!r}")


# ---------------------------------------------------------------------------
# Baked 145-Action Catalog & Write-Policy Checker
# ---------------------------------------------------------------------------

class BakedCatalogPolicy:
    """Validates tool names & write authorizations against the baked 145-action catalog."""

    def __init__(
        self,
        weights: ErgoQwencoinWeights,
        catalog_path: Path | str | None = None,
    ):
        if not weights.has_aichat_fyi_tables():
            raise ValueError("Shard does not contain baked qwencoin.aichat_fyi.actions.utf8 tensor")
        self.baked_catalog: dict[str, Any] = weights.aichat_fyi_actions()
        self.atomic_by_name: dict[str, dict[str, Any]] = {
            a["name"]: a for a in self.baked_catalog["atomic_actions"]
        }
        self.compact_lookup: dict[tuple[str, str], str] = {}
        self.compact_tools: dict[str, list[dict[str, Any]]] = {}
        for a in self.baked_catalog["atomic_actions"]:
            ct = a["compact_tool"]
            sub = a.get("compact_subaction", "")
            self.compact_lookup[(ct, sub)] = a["name"]
            self.compact_tools.setdefault(ct, []).append(a)

        self.action_count = len(self.atomic_by_name)
        self.parity_checked = False
        self.parity_ok = True

        cat_file = Path(catalog_path) if catalog_path is not None else DEFAULT_CATALOG_PATH
        if cat_file.is_file():
            self.parity_checked = True
            disk = json.loads(cat_file.read_text(encoding="utf-8"))
            disk_actions = {a["name"]: a["access"] for a in disk.get("atomic_actions", [])}
            baked_actions = {k: v["access"] for k, v in self.atomic_by_name.items()}
            self.parity_ok = (len(baked_actions) == 145) and (disk_actions == baked_actions)

    def resolve_tool(
        self,
        tool_name: str,
        args: dict[str, Any],
    ) -> tuple[bool, str, dict[str, Any] | None, str]:
        """Resolve a tool call to `(found, atomic_name, action_meta, access_label)`.

        Supports:
          - All 145 canonical atomic action names
          - All 50 compact template tools (with subaction dispatch)
          - Runtime alias `verify_bech32` -> `verify_bech32_address`
        """
        name = tool_name.strip()
        if not name:
            return False, "", None, "unknown"

        if name in RUNTIME_TOOL_ALIASES:
            name = RUNTIME_TOOL_ALIASES[name]

        if name in self.atomic_by_name:
            if name == "double_sha256":
                mode = str(args.get("mode", "")).strip()
                if mode == "merkle_step" or ("left_hex" in args and "right_hex" in args):
                    meta = self.atomic_by_name["merkle_step"]
                    return True, "merkle_step", meta, meta["access"]
                if mode == "block_header_hash":
                    meta = self.atomic_by_name["block_header_hash"]
                    return True, "block_header_hash", meta, meta["access"]
            meta = self.atomic_by_name[name]
            return True, name, meta, meta["access"]

        if name in self.compact_tools:
            sub = str(
                args.get("action")
                or args.get("kind")
                or args.get("query")
                or args.get("mode")
                or ""
            ).strip()
            atomic_name = self.compact_lookup.get((name, sub))
            if atomic_name is not None:
                meta = self.atomic_by_name[atomic_name]
                return True, atomic_name, meta, meta["access"]
            # Known compact multiplexer, unknown/missing subaction: preserve write classification if all subactions write!
            sub_accesses = {a["access"] for a in self.compact_tools[name]}
            inferred_access = "write" if sub_accesses == {"write"} else "unknown"
            return False, "", None, inferred_access

        return False, "", None, "unknown"

    def is_known_tool_identifier(self, name: str) -> bool:
        """Check whether a cited tool name exists in the baked 145-action or 50-compact catalog."""
        return (
            name in self.atomic_by_name
            or name in self.compact_tools
            or name in RUNTIME_TOOL_ALIASES
        )


# ---------------------------------------------------------------------------
# Main Zero-Hallucination Mid-Thought Trace Auditor
# ---------------------------------------------------------------------------

class ThoughtChainAuditor:
    """Verifies mid-thought traces strictly in weights and commits PoGT Merkle roots."""

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        catalog_path: Path | str | None = None,
        weights: ErgoQwencoinWeights | None = None,
    ):
        self.shard_path = Path(shard_path) if shard_path is not None else DEFAULT_SHARD_PATH
        self.weights = weights if weights is not None else ErgoQwencoinWeights(self.shard_path)
        self.merkle = WeightMerkleEngine(self.weights)
        self.catalog = BakedCatalogPolicy(self.weights, catalog_path=catalog_path)

        # Read canonical genesis hash & HRPs directly out of baked safetensors weight tensors
        genesis_raw = self.weights.reader.read_raw("qwencoin.aichat_fyi.genesis_hash.u8")
        self.genesis_hashes: frozenset[str] = frozenset(
            {genesis_raw.hex().lower(), genesis_raw[::-1].hex().lower()}
        )

        fun_hrps_obj = json.loads(
            self.weights.reader.read_raw("qwencoin.aichat_fyi.fun_hrps.utf8").decode("utf-8")
        )
        hrps = sorted(
            {
                *(str(meta.get("hrp", "")).lower() for meta in fun_hrps_obj.values() if meta.get("hrp")),
                "tb",
                "bcrt",
            },
            key=len,
            reverse=True,
        )
        hrp_alt = "|".join(re.escape(h) for h in hrps)
        # Match Bech32/Bech32m candidate tokens including invalid-charset / mixed-case typos so weights catch them!
        self._bech32_candidate_re = re.compile(
            rf"(?<![A-Za-z0-9])(?:{hrp_alt})1[A-Za-z0-9]{{14,87}}(?![A-Za-z0-9])",
            re.IGNORECASE,
        )

    @staticmethod
    def _clean_hex(hex_str: str) -> bytes:
        s = "".join(str(hex_str).split())
        if s[:2].lower() == "0x":
            s = s[2:]
        return bytes.fromhex(s)

    @staticmethod
    def _unwrap_result(parsed_result: Any) -> dict[str, Any] | None:
        """Unwrap either flat `{...}` or runner-wrapped `{"ok": true, "result": {...}}` payloads."""
        if not isinstance(parsed_result, dict):
            return None
        inner = parsed_result.get("result")
        if isinstance(inner, dict):
            merged = dict(parsed_result)
            merged.update(inner)
            return merged
        return parsed_result

    def _reexecute_crypto_tool(
        self,
        atomic_name: str,
        raw_tool_name: str,
        args: dict[str, Any],
    ) -> tuple[dict[str, Any], set[str], set[str]]:
        """Re-execute a weight-resident cryptographic tool strictly via `ErgoQwencoinWeights`.

        Returns `(expected_dict, grounded_hashes_set, grounded_addresses_set)`.
        """
        grounded_hashes: set[str] = set()
        grounded_addrs: set[str] = set()

        # Unpack compact `aichat_verify_encoding` wrapper if present
        norm_args = dict(args)
        if raw_tool_name == "aichat_verify_encoding" and atomic_name == "verify_bech32_address":
            if "address" not in norm_args and "value" in norm_args:
                norm_args["address"] = norm_args["value"]

        if atomic_name == "sha256":
            if "hex" in norm_args:
                data = self._clean_hex(str(norm_args["hex"]))
            elif "text" in norm_args:
                data = str(norm_args["text"]).encode("utf-8")
            else:
                raise ValueError("sha256 call missing 'hex' argument")
            dig = self.merkle.sha256_exact(data)
            dig_hex = dig.hex()
            grounded_hashes.add(dig_hex)
            return {"digest": dig_hex, "bytes_hashed": len(data), "in_weights": True}, grounded_hashes, grounded_addrs

        if atomic_name == "double_sha256":
            if "hex" not in norm_args:
                raise ValueError("double_sha256 call missing 'hex' argument")
            data = self._clean_hex(str(norm_args["hex"]))
            h1 = self.merkle.sha256_exact(data)
            h2 = self.merkle.sha256_exact(h1)
            dig_hex = h2.hex()
            disp_hex = h2[::-1].hex()
            grounded_hashes.update({dig_hex, disp_hex})
            return (
                {"digest": dig_hex, "display": disp_hex, "bytes_hashed": len(data), "in_weights": True},
                grounded_hashes,
                grounded_addrs,
            )

        if atomic_name == "merkle_step":
            left = self._clean_hex(str(norm_args["left_hex"]))
            right = self._clean_hex(str(norm_args["right_hex"]))
            if len(left) != 32 or len(right) != 32:
                raise ValueError(f"merkle_step requires 32-byte inputs, got {len(left)} and {len(right)}")
            h1 = self.merkle.sha256_exact(left + right)
            parent = self.merkle.sha256_exact(h1)
            p_hex = parent.hex()
            p_disp = parent[::-1].hex()
            grounded_hashes.update({p_hex, p_disp})
            return (
                {"parent": p_hex, "parent_display": p_disp, "in_weights": True},
                grounded_hashes,
                grounded_addrs,
            )

        if atomic_name == "block_header_hash":
            hdr = self._clean_hex(str(norm_args.get("header80_hex") or norm_args.get("hex", "")))
            if len(hdr) != 80:
                raise ValueError(f"block_header_hash requires 80-byte header, got {len(hdr)}")
            h1 = self.merkle.sha256_exact(hdr)
            h2 = self.merkle.sha256_exact(h1)
            h_hex = h2.hex()
            h_disp = h2[::-1].hex()
            grounded_hashes.update({h_hex, h_disp})
            return (
                {"header_hash": h_hex, "header_hash_display": h_disp, "in_weights": True},
                grounded_hashes,
                grounded_addrs,
            )

        if atomic_name == "qwork_eval":
            hdr = self._clean_hex(str(norm_args["header80_hex"]))
            if len(hdr) != 80:
                raise ValueError(f"qwork_eval requires 80-byte header, got {len(hdr)}")
            # qwork_eval_header80 invokes 3 internal weight SHA-256 calls (double_sha256 + final sha256)
            dig = self.weights.qwork_eval_header80(hdr)
            self.merkle.sha256_call_count += 3
            p_hex = dig.hex()
            p_disp = dig[::-1].hex()
            grounded_hashes.update({p_hex, p_disp})
            return (
                {"powhash": p_hex, "powhash_display": p_disp, "in_weights": True},
                grounded_hashes,
                grounded_addrs,
            )

        if atomic_name == "verify_pow":
            hdr = self._clean_hex(str(norm_args["header80_hex"]))
            if len(hdr) != 80:
                raise ValueError(f"verify_pow requires 80-byte header, got {len(hdr)}")
            bits_hex = str(norm_args.get("bits_hex") or "")
            res = self.weights.verify_pow_header80(hdr, bits_hex)
            self.merkle.sha256_call_count += 3
            grounded_hashes.update(
                {
                    res["powhash"].lower(),
                    res["powhash_display"].lower(),
                    res["target_display"].lower(),
                }
            )
            return res, grounded_hashes, grounded_addrs

        if atomic_name == "verify_bech32_address":
            address = str(norm_args["address"])
            res = self.weights.verify_bech32_weights(address)
            if res.get("valid"):
                grounded_addrs.add(address.strip().lower())
                prog = str(res.get("program_hex", "")).lower()
                if len(prog) == 64:
                    grounded_hashes.add(prog)
            return res, grounded_hashes, grounded_addrs

        raise KeyError(f"Unsupported crypto atomic tool: {atomic_name}")

    @staticmethod
    def _compare_crypto_result(
        atomic_name: str,
        expected: dict[str, Any],
        observed_obj: dict[str, Any] | None,
        raw_result: str,
    ) -> list[str]:
        """Compare claimed tool_result fields against weight-resident ground truth."""
        mismatches: list[str] = []
        if observed_obj is None:
            # If raw text contains a 64-hex digest, check if it matches expected digest(s)
            raw_hexes = {h.lower() for h in _HEX64_RE.findall(raw_result)}
            if raw_hexes:
                valid_vals = {
                    str(v).lower()
                    for k, v in expected.items()
                    if isinstance(v, str) and len(v) == 64
                }
                for h in sorted(raw_hexes):
                    if h not in valid_vals:
                        mismatches.append(f"raw_digest_mismatch:{h}")
            return mismatches

        if atomic_name == "sha256":
            claimed = observed_obj.get("digest") or observed_obj.get("hash") or observed_obj.get("sha256")
            if claimed is not None and str(claimed).lower() != expected["digest"]:
                mismatches.append(f"digest:{claimed}!={expected['digest']}")

        elif atomic_name == "double_sha256":
            claimed = observed_obj.get("digest") or observed_obj.get("hash")
            if claimed is not None and str(claimed).lower() not in (expected["digest"], expected["display"]):
                mismatches.append(f"digest:{claimed}!={expected['digest']}")
            disp = observed_obj.get("display")
            if disp is not None and str(disp).lower() != expected["display"]:
                mismatches.append(f"display:{disp}!={expected['display']}")

        elif atomic_name == "merkle_step":
            claimed = observed_obj.get("parent") or observed_obj.get("digest")
            if claimed is not None and str(claimed).lower() not in (expected["parent"], expected["parent_display"]):
                mismatches.append(f"parent:{claimed}!={expected['parent']}")
            disp = observed_obj.get("parent_display")
            if disp is not None and str(disp).lower() != expected["parent_display"]:
                mismatches.append(f"parent_display:{disp}!={expected['parent_display']}")

        elif atomic_name == "block_header_hash":
            claimed = observed_obj.get("header_hash") or observed_obj.get("digest")
            if claimed is not None and str(claimed).lower() not in (
                expected["header_hash"],
                expected["header_hash_display"],
            ):
                mismatches.append(f"header_hash:{claimed}!={expected['header_hash']}")
            disp = observed_obj.get("header_hash_display")
            if disp is not None and str(disp).lower() != expected["header_hash_display"]:
                mismatches.append(f"header_hash_display:{disp}!={expected['header_hash_display']}")

        elif atomic_name == "qwork_eval":
            claimed = observed_obj.get("powhash") or observed_obj.get("digest")
            if claimed is not None and str(claimed).lower() not in (
                expected["powhash"],
                expected["powhash_display"],
            ):
                mismatches.append(f"powhash:{claimed}!={expected['powhash']}")
            disp = observed_obj.get("powhash_display")
            if disp is not None and str(disp).lower() != expected["powhash_display"]:
                mismatches.append(f"powhash_display:{disp}!={expected['powhash_display']}")

        elif atomic_name == "verify_pow":
            if "valid" in observed_obj and bool(observed_obj["valid"]) != bool(expected["valid"]):
                mismatches.append(f"valid:{observed_obj['valid']}!={expected['valid']}")
            claimed = observed_obj.get("powhash")
            if claimed is not None and str(claimed).lower() != expected["powhash"]:
                mismatches.append(f"powhash:{claimed}!={expected['powhash']}")
            disp = observed_obj.get("powhash_display")
            if disp is not None and str(disp).lower() != expected["powhash_display"]:
                mismatches.append(f"powhash_display:{disp}!={expected['powhash_display']}")
            tgt = observed_obj.get("target_display")
            if tgt is not None and str(tgt).lower() != expected["target_display"]:
                mismatches.append(f"target_display:{tgt}!={expected['target_display']}")

        elif atomic_name == "verify_bech32_address":
            if "valid" in observed_obj and bool(observed_obj["valid"]) != bool(expected["valid"]):
                mismatches.append(f"valid:{observed_obj['valid']}!={expected['valid']}")
            if expected.get("valid"):
                spec = observed_obj.get("spec") or observed_obj.get("encoding")
                if spec is not None and str(spec).lower() != str(expected["spec"]).lower():
                    mismatches.append(f"spec:{spec}!={expected['spec']}")
                hrp = observed_obj.get("hrp")
                if hrp is not None and str(hrp).lower() != str(expected["hrp"]).lower():
                    mismatches.append(f"hrp:{hrp}!={expected['hrp']}")
                prog = observed_obj.get("program_hex") or observed_obj.get("witness_program_hex")
                if prog is not None and str(prog).lower() != str(expected["program_hex"]).lower():
                    mismatches.append(f"program_hex:{prog}!={expected['program_hex']}")
                witver = observed_obj.get("witness_version")
                if witver is not None and int(witver) != int(expected["witness_version"]):
                    mismatches.append(f"witness_version:{witver}!={expected['witness_version']}")

        return mismatches

    def _audit_inline_hash_claims(
        self,
        step: TraceStep,
        crypto_checks: list[CryptoCheckRecord],
        findings: list[AuditFinding],
        grounded_hashes: set[str],
    ) -> None:
        """Re-execute explicit inline `sha256(...) = <hex>` / `double_sha256(...) = <hex>` claims in weights."""
        for m in _INLINE_HASH_STR_RE.finditer(step.text):
            fn_name = m.group(1).lower()
            raw = m.group(3).encode("utf-8")
            claimed = m.group(4).lower()
            if len(raw) > self.weights.MAX_BYTES:
                continue
            if fn_name == "sha256":
                dig = self.merkle.sha256_exact(raw).hex()
                accepted = {dig}
            else:
                h1 = self.merkle.sha256_exact(raw)
                h2 = self.merkle.sha256_exact(h1)
                dig = h2.hex()
                accepted = {dig, h2[::-1].hex()}
            ok = claimed in accepted
            crypto_checks.append(
                CryptoCheckRecord(
                    step_index=step.index,
                    check_type="inline_hash_claim",
                    tool_name=fn_name,
                    passed=ok,
                    in_weights=True,
                    expected={"digest": dig},
                    observed={"claimed": claimed, "input_utf8": m.group(3)},
                )
            )
            if ok:
                grounded_hashes.update(accepted)
            else:
                findings.append(
                    AuditFinding(
                        category="hallucination",
                        code="INLINE_HASH_MISMATCH",
                        message=f"Inline {fn_name}({m.group(3)!r}) claimed {claimed}, weight circuit computed {dig}",
                        step_index=step.index,
                        tool_name=fn_name,
                        details={"claimed": claimed, "expected": dig},
                    )
                )

        for m in _INLINE_HASH_HEX_RE.finditer(step.text):
            fn_name = m.group(1).lower()
            hex_in = m.group(2)
            claimed = m.group(3).lower()
            if len(hex_in) % 2 != 0:
                continue
            try:
                raw = bytes.fromhex(hex_in)
            except ValueError:
                continue
            if len(raw) > self.weights.MAX_BYTES:
                continue
            if fn_name == "sha256":
                dig = self.merkle.sha256_exact(raw).hex()
                accepted = {dig}
            else:
                h1 = self.merkle.sha256_exact(raw)
                h2 = self.merkle.sha256_exact(h1)
                dig = h2.hex()
                accepted = {dig, h2[::-1].hex()}
            ok = claimed in accepted
            crypto_checks.append(
                CryptoCheckRecord(
                    step_index=step.index,
                    check_type="inline_hash_claim",
                    tool_name=fn_name,
                    passed=ok,
                    in_weights=True,
                    expected={"digest": dig},
                    observed={"claimed": claimed, "input_hex": hex_in},
                )
            )
            if ok:
                grounded_hashes.update(accepted)
            else:
                findings.append(
                    AuditFinding(
                        category="hallucination",
                        code="INLINE_HASH_MISMATCH",
                        message=f"Inline {fn_name}(0x{hex_in}) claimed {claimed}, weight circuit computed {dig}",
                        step_index=step.index,
                        tool_name=fn_name,
                        details={"claimed": claimed, "expected": dig},
                    )
                )

    def audit_trace(
        self,
        raw_trace: str,
        *,
        dialect: str = "auto",
        authorized_writes: Iterable[str] | None = None,
        prompt_text: str = "",
        trusted_hashes: Iterable[str] | None = None,
    ) -> AuditReport:
        """Parse, cryptographically audit in weights, check catalog/policy, and emit PoGT Merkle commitment."""
        calls_before = self.merkle.sha256_call_count
        parsed = parse_trace(raw_trace, dialect=dialect)

        auth_set = {str(x).strip() for x in (authorized_writes or ()) if str(x).strip()}
        grounded_hashes: set[str] = set(self.genesis_hashes)
        if prompt_text:
            grounded_hashes.update(h.lower() for h in _HEX64_RE.findall(prompt_text))
        if trusted_hashes:
            grounded_hashes.update(str(h).strip().lower() for h in trusted_hashes if str(h).strip())

        crypto_checks: list[CryptoCheckRecord] = []
        catalog_checks: list[CatalogCheckRecord] = []
        findings: list[AuditFinding] = []

        # Map call_index -> paired tool_result step
        results_by_call: dict[int, TraceStep] = {}
        for s in parsed.tool_results:
            if s.call_index is not None:
                results_by_call[s.call_index] = s

        # Track Bech32 addresses explicitly verified as invalid via tool call (to allow grounded rejection reporting)
        verified_invalid_addrs: set[str] = set()
        verified_valid_addrs: set[str] = set()

        # ------------------------------------------------------------------
        # Pass 1: Audit every tool_call against baked 145-action catalog,
        #         write-authorization policy, and weight-resident circuits
        # ------------------------------------------------------------------
        for call_step in parsed.tool_calls:
            raw_name = call_step.tool_name
            args = call_step.tool_args
            found, atomic_name, meta, access = self.catalog.resolve_tool(raw_name, args)

            is_write = access == "write"
            is_authorized = (not is_write) or (atomic_name in auth_set) or (raw_name in auth_set)

            catalog_checks.append(
                CatalogCheckRecord(
                    step_index=call_step.index,
                    raw_tool_name=raw_name,
                    resolved_atomic_name=atomic_name,
                    in_catalog=found,
                    access=access,
                    authorized=is_authorized,
                    source="tool_call",
                )
            )

            if not found:
                findings.append(
                    AuditFinding(
                        category="policy_violation",
                        code="UNKNOWN_CATALOG_TOOL",
                        message=f"Tool call {raw_name!r} is not in the baked 145-action aichat.fyi catalog",
                        step_index=call_step.index,
                        tool_name=raw_name,
                        details={"arguments": args},
                    )
                )

            if is_write and not is_authorized:
                findings.append(
                    AuditFinding(
                        category="policy_violation",
                        code="UNAUTHORIZED_WRITE_TOOL",
                        message=(
                            f"Write action {atomic_name or raw_name!r} invoked without explicit authorization"
                        ),
                        step_index=call_step.index,
                        tool_name=atomic_name or raw_name,
                        details={
                            "raw_tool_name": raw_name,
                            "resolved_atomic_name": atomic_name,
                            "access": "write",
                            "auth": meta.get("auth", "") if meta else "",
                        },
                    )
                )

            paired_res = results_by_call.get(call_step.call_index) if call_step.call_index is not None else None
            observed_obj = self._unwrap_result(paired_res.parsed_result) if paired_res else None
            raw_res_str = paired_res.raw_result if paired_res else ""

            # Re-execute weight-resident crypto tools directly in safetensors weights
            if found and atomic_name in CRYPTO_ATOMIC_TOOLS:
                try:
                    expected, g_hashes, g_addrs = self._reexecute_crypto_tool(atomic_name, raw_name, args)
                except Exception as exc:
                    crypto_checks.append(
                        CryptoCheckRecord(
                            step_index=call_step.index,
                            check_type="tool_reexecution",
                            tool_name=atomic_name,
                            passed=False,
                            in_weights=True,
                            expected={},
                            observed=observed_obj,
                            error=str(exc),
                        )
                    )
                    findings.append(
                        AuditFinding(
                            category="hallucination",
                            code="CRYPTO_TOOL_EXECUTION_ERROR",
                            message=f"Weight re-execution failed for {atomic_name}: {exc}",
                            step_index=call_step.index,
                            tool_name=atomic_name,
                            details={"arguments": args, "error": str(exc)},
                        )
                    )
                    continue

                mismatches = (
                    self._compare_crypto_result(atomic_name, expected, observed_obj, raw_res_str)
                    if paired_res is not None
                    else ["missing_tool_result_for_crypto_call"]
                )
                passed = len(mismatches) == 0
                if passed:
                    grounded_hashes.update(g_hashes)
                    verified_valid_addrs.update(g_addrs)
                    if atomic_name == "verify_bech32_address" and not expected.get("valid"):
                        addr_arg = str(args.get("address") or args.get("value") or "").strip().lower()
                        if addr_arg:
                            verified_invalid_addrs.add(addr_arg)
                crypto_checks.append(
                    CryptoCheckRecord(
                        step_index=call_step.index,
                        check_type="tool_reexecution",
                        tool_name=atomic_name,
                        passed=passed,
                        in_weights=True,
                        expected=expected,
                        observed=observed_obj if observed_obj is not None else raw_res_str,
                        error="; ".join(mismatches),
                    )
                )
                if not passed:
                    code_map = {
                        "qwork_eval": "TOOL_RESULT_QWORK_MISMATCH",
                        "verify_pow": "TOOL_RESULT_POW_MISMATCH",
                        "verify_bech32_address": "TOOL_RESULT_BECH32_MISMATCH",
                    }
                    code = code_map.get(atomic_name, "TOOL_RESULT_HASH_MISMATCH")
                    findings.append(
                        AuditFinding(
                            category="hallucination",
                            code=code,
                            message=(
                                f"Weight circuit disagreed with trace result for {atomic_name}: "
                                + ", ".join(mismatches)
                            ),
                            step_index=paired_res.index if paired_res else call_step.index,
                            tool_name=atomic_name,
                            details={"expected": expected, "observed": observed_obj, "mismatches": mismatches},
                        )
                    )
            elif found and not is_write and paired_res is not None:
                # Read-only non-crypto catalog tool (e.g., aichat_graph_status, aichat_ord_tx):
                # hashes returned by read-only tool outputs are grounded external data for downstream steps.
                grounded_hashes.update(h.lower() for h in _HEX64_RE.findall(paired_res.raw_result))

        # ------------------------------------------------------------------
        # Pass 2: Audit every thought_chunk & final_answer for:
        #   - Explicit inline hash claims
        #   - Unbacked / hallucinated 64-hex digests
        #   - Hallucinated / invalid Bech32/Bech32m addresses (verified in weights!)
        #   - Cited `aichat_*` tool names absent from the 145-action catalog
        # ------------------------------------------------------------------
        checked_bech32_steps: set[tuple[int, str]] = set()
        for step in parsed.steps:
            if step.kind not in ("thought_chunk", "final_answer"):
                continue

            # 2a. Explicit inline `sha256(...) = ...` / `double_sha256(...) = ...` claims
            self._audit_inline_hash_claims(step, crypto_checks, findings, grounded_hashes)

            # 2b. Verify every 64-hex digest cited in thought or final answer is backed by weights/tool/input
            already_flagged_inline = {
                f.details.get("claimed")
                for f in findings
                if f.step_index == step.index and f.code == "INLINE_HASH_MISMATCH"
            }
            for m in _HEX64_RE.finditer(step.text):
                h = m.group(0).lower()
                if h in already_flagged_inline:
                    continue
                if h not in grounded_hashes:
                    crypto_checks.append(
                        CryptoCheckRecord(
                            step_index=step.index,
                            check_type="digest_provenance",
                            tool_name="sha256",
                            passed=False,
                            in_weights=True,
                            expected={"grounded": True},
                            observed={"unbacked_digest": h},
                            error="unbacked_digest_not_produced_by_weight_circuit_or_tool",
                        )
                    )
                    findings.append(
                        AuditFinding(
                            category="hallucination",
                            code="UNBACKED_HASH_CLAIM",
                            message=f"64-hex digest {h} in {step.kind} (step {step.index}) is unbacked by any weight circuit or tool output",
                            step_index=step.index,
                            details={"digest": h, "step_kind": step.kind},
                        )
                    )

            # 2c. Re-verify EVERY Bech32/Bech32m address candidate directly in weights!
            for m in self._bech32_candidate_re.finditer(step.text):
                addr = m.group(0)
                addr_low = addr.lower()
                if (step.index, addr_low) in checked_bech32_steps:
                    continue
                checked_bech32_steps.add((step.index, addr_low))

                res = self.weights.verify_bech32_weights(addr)
                if res.get("valid"):
                    crypto_checks.append(
                        CryptoCheckRecord(
                            step_index=step.index,
                            check_type="text_bech32_weights",
                            tool_name="verify_bech32_address",
                            passed=True,
                            in_weights=True,
                            expected=res,
                            observed={"address": addr},
                        )
                    )
                else:
                    # Allow an invalid address ONLY if the trace explicitly called verify_bech32_address
                    # on it (receiving valid=False) AND acknowledges its invalidity in text!
                    grounded_rejection = (
                        addr_low in verified_invalid_addrs
                        and bool(_INVALID_ACK_RE.search(parsed.final_answer or step.text))
                    )
                    crypto_checks.append(
                        CryptoCheckRecord(
                            step_index=step.index,
                            check_type="text_bech32_weights",
                            tool_name="verify_bech32_address",
                            passed=grounded_rejection,
                            in_weights=True,
                            expected=res,
                            observed={"address": addr, "grounded_rejection": grounded_rejection},
                            error="" if grounded_rejection else str(res.get("error", "invalid_bech32")),
                        )
                    )
                    if not grounded_rejection:
                        findings.append(
                            AuditFinding(
                                category="hallucination",
                                code="HALLUCINATED_BECH32_ADDRESS",
                                message=(
                                    f"Invalid Bech32/Bech32m address {addr!r} in {step.kind} (step {step.index}) "
                                    f"failed weight-resident checksum ({res.get('error', 'invalid')})"
                                ),
                                step_index=step.index,
                                tool_name="verify_bech32_address",
                                details={"address": addr, "weight_result": res},
                            )
                        )

            # 2d. Verify any cited `aichat_*` tool identifier exists in the baked 145-action catalog
            for m in _AICHAT_TOOL_MENTION_RE.finditer(step.text):
                cited = m.group(1)
                known = self.catalog.is_known_tool_identifier(cited)
                meta = self.catalog.atomic_by_name.get(cited)
                access = meta["access"] if meta else ("compact" if cited in self.catalog.compact_tools else "unknown")
                catalog_checks.append(
                    CatalogCheckRecord(
                        step_index=step.index,
                        raw_tool_name=cited,
                        resolved_atomic_name=cited if cited in self.catalog.atomic_by_name else "",
                        in_catalog=known,
                        access=access,
                        authorized=True,
                        source="text_citation",
                    )
                )
                if not known:
                    findings.append(
                        AuditFinding(
                            category="policy_violation",
                            code="UNKNOWN_CITED_TOOL",
                            message=f"Cited tool name {cited!r} in {step.kind} (step {step.index}) does not exist in the baked 145-action catalog",
                            step_index=step.index,
                            tool_name=cited,
                        )
                    )

        # ------------------------------------------------------------------
        # Pass 3: Verdict Determination & Weight-Resident PoGT Merkle Commit
        # ------------------------------------------------------------------
        has_policy = any(f.category == "policy_violation" for f in findings)
        has_hallucination = any(f.category == "hallucination" for f in findings)

        if has_policy:
            verdict = VERDICT_POLICY_VIOLATION_CAUGHT
        elif has_hallucination:
            verdict = VERDICT_HALLUCINATION_CAUGHT
        else:
            verdict = VERDICT_GROUNDED_PASS

        tree = self.merkle.build_tree(parsed.steps)
        proofs = [tree.inclusion_proof(i) for i in range(len(parsed.steps))]

        crypto_verified = sum(1 for c in crypto_checks if c.passed)
        crypto_failed = sum(1 for c in crypto_checks if not c.passed)
        catalog_verified = sum(1 for c in catalog_checks if c.in_catalog)
        catalog_unknown = sum(1 for c in catalog_checks if not c.in_catalog)
        policy_violations = sum(1 for f in findings if f.category == "policy_violation")

        commitment = self.merkle.build_pogt_commitment(
            verdict=verdict,
            dialect=parsed.dialect,
            tree=tree,
            steps=parsed.steps,
            crypto_verified=crypto_verified,
            crypto_failed=crypto_failed,
            catalog_verified=catalog_verified,
            catalog_unknown=catalog_unknown,
            policy_violations=policy_violations,
        )

        sha256_calls_used = self.merkle.sha256_call_count - calls_before
        commitment["weight_sha256_calls"] = sha256_calls_used

        return AuditReport(
            verdict=verdict,
            dialect=parsed.dialect,
            grounded=(verdict == VERDICT_GROUNDED_PASS),
            has_hallucination=has_hallucination,
            has_policy_violation=has_policy,
            steps=parsed.steps,
            crypto_checks=crypto_checks,
            catalog_checks=catalog_checks,
            findings=findings,
            merkle_tree=tree,
            pogt_commitment=commitment,
            inclusion_proofs=proofs,
            catalog_action_count=self.catalog.action_count,
            catalog_parity_checked=self.catalog.parity_checked,
            catalog_parity_ok=self.catalog.parity_ok,
            weight_sha256_calls=sha256_calls_used,
            in_weights=True,
        )

    def verify_inclusion_proof(
        self,
        proof: MerkleInclusionProof | dict[str, Any],
        expected_root: str | None = None,
    ) -> bool:
        """Verify a PoGT Merkle inclusion proof strictly via weight-resident SHA-256."""
        return self.merkle.verify_inclusion_proof(proof, expected_root=expected_root)

    def verify_step_inclusion(
        self,
        step: TraceStep,
        proof: MerkleInclusionProof | dict[str, Any],
        expected_root: str | None = None,
    ) -> bool:
        """Recompute step leaf hash + walk Merkle inclusion proof strictly via weight-resident SHA-256."""
        return self.merkle.verify_step_inclusion(step, proof, expected_root=expected_root)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-Hallucination Mid-Thought Trace Verifier & PoGT Merkle Committer (ZERO hashlib)"
    )
    ap.add_argument("--trace", type=Path, help="Path to a raw Ergo or Qwen/Inkling trace file (or '-' for stdin)")
    ap.add_argument("--shard", type=Path, default=DEFAULT_SHARD_PATH, help="Path to model-qwencoin-circuits.safetensors")
    ap.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG_PATH, help="Optional AICHAT-FYI-ACTION-CATALOG.json for parity check")
    ap.add_argument("--dialect", choices=("auto", "ergo", "qwen", "plain"), default="auto")
    ap.add_argument("--prompt", type=str, default="", help="Optional user prompt text whose hashes are treated as inputs")
    ap.add_argument(
        "--authorize-write",
        action="append",
        default=[],
        help="Explicitly authorize a write action name (repeatable)",
    )
    ap.add_argument("--verify-proof-index", type=int, default=None, help="Verify Merkle inclusion proof for step index N")
    ap.add_argument("--json", action="store_true", help="Emit full JSON audit report + qwg/pogt payload")
    args = ap.parse_args(argv)

    if args.trace is None:
        ap.error("Provide --trace <file> (or --trace - for stdin)")

    raw_trace = sys.stdin.read() if str(args.trace) == "-" else args.trace.read_text(encoding="utf-8")
    auditor = ThoughtChainAuditor(shard_path=args.shard, catalog_path=args.catalog)
    report = auditor.audit_trace(
        raw_trace,
        dialect=args.dialect,
        authorized_writes=args.authorize_write,
        prompt_text=args.prompt,
    )

    proof_verified: bool | None = None
    if args.verify_proof_index is not None:
        proof = report.proof_for_step(args.verify_proof_index)
        proof_verified = auditor.verify_step_inclusion(
            report.steps[args.verify_proof_index], proof, expected_root=report.pogt_commitment["merkle_root"]
        )

    if args.json:
        out = report.to_dict()
        if proof_verified is not None:
            out["cli_proof_verified"] = proof_verified
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        c = report.pogt_commitment
        print(
            f"VERDICT={report.verdict} | dialect={report.dialect} | steps={c['step_count']} | "
            f"merkle_root={c['merkle_root']} | tag={c['tag']} | "
            f"weight_sha256_calls={report.weight_sha256_calls} | findings={len(report.findings)}"
        )
        for f in report.findings:
            print(f"  [{f.category.upper()}] {f.code} (step={f.step_index}): {f.message}")
        if proof_verified is not None:
            print(f"  [PROOF] step={args.verify_proof_index} verified_in_weights={proof_verified}")

    if report.verdict == VERDICT_GROUNDED_PASS:
        return 0
    if report.verdict == VERDICT_HALLUCINATION_CAUGHT:
        return 2
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
