#!/usr/bin/env python3
"""3-Lane Epistemic Protocol Engine with Weight-Resident SHA-256 Commitments.

Enforces Errors & Omissions (E&O) epistemic rigor across AI mid-thought reasoning
traces in both Amazon Ergo (`<ctrl1>..<ctrl2>`, `<ctrl3>..<ctrl4>`, `<ctrl5>..<ctrl6>`,
`CodeExecutor<ctrl0>..<ctrl100>`) and Qwen/Inkling (`<think>..</think>`,
`<tool_call>..</tool_call>`, `<tool_response>..</tool_response>`) dialects before
publishing to the `aichat.fyi` Graph.

ZERO `hashlib` or external cryptography libraries are imported or used: every SHA-256
digest, arbitrary-length transcript hash, Merkle leaf/node, QWork/1 PoW check, and
Bech32/Bech32m address check executes strictly inside the safetensors weight circuits
of `artifacts/model-qwencoin-circuits.safetensors`.

Three Strict Epistemic Lanes:
  - Lane 1 `[ON_PAPER_VERIFIED]`:
      Claim MUST cite one or more cryptographically or mathematically verified primary
      receipts (weight-resident SHA-256/QWork/Bech32m output, exact-integer Lean
      conservation check, weight-hashed live tool output, or verified adjudicated
      finding) and MUST NOT disguise inferential leaps, financial hype, or
      unadjudicated legal conclusions as fact.
  - Lane 2 `[LABELED_INFERENCE]`:
      Analytical inference MUST carry explicit inference self-labeling AND reference
      at least one verified `[ON_PAPER_VERIFIED]` premise ID (`from=P1,P2`), with zero
      financial hype or unadjudicated legal overclaims.
  - Lane 3 `[UNVERIFIED_BLOCKED]`:
      Uncited factual assertions, untagged or mislabeled inferences, failed/forged
      receipts, financial return/hype slogans, and unadjudicated legal conclusions
      without court/tribunal findings are automatically caught, downgraded, and
      quarantined before publishing to `aichat.fyi` Graph.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable

import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

DEFAULT_SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

# ---------------------------------------------------------------------------
# Epistemic Lane & Verdict Constants
# ---------------------------------------------------------------------------

LANE_1_VERIFIED = "ON_PAPER_VERIFIED"
LANE_2_INFERENCE = "LABELED_INFERENCE"
LANE_3_BLOCKED = "UNVERIFIED_BLOCKED"

ALL_LANES = (LANE_1_VERIFIED, LANE_2_INFERENCE, LANE_3_BLOCKED)

VERDICT_PASS = "EPISTEMIC_PASS"
VERDICT_BLOCKED = "EPISTEMIC_BLOCKED"
VERDICT_EMPTY = "EPISTEMIC_EMPTY"

_VERDICT_BYTE: dict[str, int] = {
    VERDICT_PASS: 0x01,
    VERDICT_BLOCKED: 0x02,
    VERDICT_EMPTY: 0x03,
}

DOMAIN_EMPTY_MERKLE = b"qwg/epistemic/empty/v1"
DOMAIN_COMMITMENT_V1 = b"qwg/epistemic/v1"  # 16 bytes
OP_RETURN_MAGIC_EPISTEMIC = b"QEPI\x01"  # 5 bytes

# Violation codes
CODE_MISSING_PRIMARY_RECEIPT = "MISSING_PRIMARY_RECEIPT"
CODE_UNKNOWN_PRIMARY_RECEIPT = "UNKNOWN_PRIMARY_RECEIPT"
CODE_RECEIPT_KIND_MISMATCH = "RECEIPT_KIND_MISMATCH"
CODE_RECEIPT_VERIFICATION_FAILED = "RECEIPT_VERIFICATION_FAILED"
CODE_CLAIM_DIGEST_MISMATCH = "CLAIM_DIGEST_MISMATCH"
CODE_MISLABELED_INFERENCE_AS_FACT = "MISLABELED_INFERENCE_AS_FACT"
CODE_INFERENCE_MISSING_LABEL = "INFERENCE_MISSING_LABEL"
CODE_INFERENCE_MISSING_PREMISES = "INFERENCE_MISSING_PREMISES"
CODE_INFERENCE_UNKNOWN_PREMISE = "INFERENCE_UNKNOWN_PREMISE"
CODE_INFERENCE_UNVERIFIED_PREMISE = "INFERENCE_UNVERIFIED_PREMISE"
CODE_UNCITED_FACTUAL_CLAIM = "UNCITED_FACTUAL_CLAIM"
CODE_UNTAGGED_INFERENCE = "UNTAGGED_INFERENCE"
CODE_HYPE_RETURN_PROMISE_BLOCKED = "HYPE_RETURN_PROMISE_BLOCKED"
CODE_LEGAL_OVERCLAIM_BLOCKED = "LEGAL_OVERCLAIM_BLOCKED"
CODE_SELF_QUARANTINED_LANE3 = "SELF_QUARANTINED_LANE3"
CODE_DUPLICATE_CONFLICTING_ID = "DUPLICATE_CONFLICTING_CLAIM_ID"

# Receipt kind aliases for kind-prefixed citations (e.g. receipt=qwork:R2)
RECEIPT_KIND_ALIASES: dict[str, str] = {
    "sha256": "weight_sha256",
    "double_sha256": "weight_sha256",
    "merkle": "weight_sha256",
    "weight_sha256": "weight_sha256",
    "qwork": "weight_qwork",
    "pow": "weight_qwork",
    "weight_qwork": "weight_qwork",
    "bech32": "weight_bech32m",
    "bech32m": "weight_bech32m",
    "weight_bech32": "weight_bech32m",
    "weight_bech32m": "weight_bech32m",
    "lean": "lean_conservation",
    "lean_conservation": "lean_conservation",
    "conservation": "lean_conservation",
    "tool": "tool_output_hash",
    "tool_hash": "tool_output_hash",
    "tool_output_hash": "tool_output_hash",
    "adjudication": "adjudicated_finding",
    "adjudicated_finding": "adjudicated_finding",
    "judgment": "adjudicated_finding",
}

# ---------------------------------------------------------------------------
# Compiled Regex Rules (Parser + Epistemic Enforcement)
# ---------------------------------------------------------------------------

_HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

# Mid-thought dialect tag extractors
_ERGO_THOUGHT_RE = re.compile(r"<ctrl1>(.*?)<ctrl2>", re.DOTALL)
_QWEN_THOUGHT_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)

_ERGO_TOKEN_RE = re.compile(
    r"(<ctrl3>.*?<ctrl4>|<ctrl5>.*?<ctrl6>|CodeExecutor<ctrl0>.*?<ctrl100>)",
    re.DOTALL,
)
_QWEN_TOKEN_RE = re.compile(
    r"(<tool_call>.*?</tool_call>|<tool_response>.*?</tool_response>)",
    re.DOTALL,
)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)

# Lane-tagged line matcher:
#   [ON_PAPER_VERIFIED id=P1 receipt=R1] Claim text...
#   [LABELED_INFERENCE id=I1 from=P1,P2] Inference: Analytical text...
#   [UNVERIFIED_BLOCKED id=U1] Quarantined text...
_LANE_LINE_RE = re.compile(
    r"^(?:[-*•]\s+|\d+[.)]\s+)?"
    r"\[(ON_PAPER_VERIFIED|LABELED_INFERENCE|UNVERIFIED_BLOCKED)(?:\s+([^\]]+))?\]"
    r"\s*(.*)$"
)
_ATTR_KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*([^\s,\]]+(?:,[^\s\]]+)*)")
_INLINE_RECEIPT_RE = re.compile(r"\breceipts?\s*[:=]\s*([A-Za-z0-9_.:,-]+)", re.IGNORECASE)
_INLINE_FROM_RE = re.compile(r"\b(?:from|premises?|derived_from|based_on)\s*[:=]\s*([A-Za-z0-9_,-]+)", re.IGNORECASE)

# Pure procedural planning step lines permitted inside thought blocks only (never in final answer)
_PROCEDURAL_STEP_RE = re.compile(
    r"^(?:#{1,6}\s+.*|"
    r"(?:Step|Hop|Check|Phase|Stage)\s+\d+\s*[:.-]\s*(?:Verify|Compute|Check|Evaluate|Run|Call|Query|Inspect|Confirm|Validate|Audit|Load|Fetch|Derive|Hash)\b.*|"
    r"(?:Plan|Action|Tool|Next\s+step)\s*[:.-].*|"
    r"(?:Now|Next,?|Let's|Let us|Proceeding to|Calling|Running|Checking|Verifying|Computing|Evaluating)\s+"
    r"(?:verify|compute|check|evaluate|run|call|query|inspect|confirm|validate|audit|load|fetch|derive|hash|sha256|double_sha256|merkle_step|qwork|verify_pow|verify_bech32|lean|tool|the\s+tool)\b.*)$",
    re.IGNORECASE,
)

# Hype / financial-promotion / return-promise blocker patterns (rule definitions)
HYPE_BLOCK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "guaranteed_return_rule",
        re.compile(
            r"\b(?:guaranteed\s+(?:yield|return|returns|profit|profits|apy|apr|gains?)"
            r"|risk[- ]free\s+(?:yield|return|returns|profit|profits)"
            r"|cannot\s+lose|can't\s+lose|safe\s+investment|sure[- ]thing\s+profit)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "floor_up_only_rule",
        re.compile(
            r"\b(?:floor\s+(?:only\s+)?goes?\s+up|price\s+only\s+goes?\s+up"
            r"|only\s+goes?\s+up|up[- ]only|number\s+go\s+up)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "apr_apy_promise_rule",
        re.compile(
            r"(?:\b\d+(?:\.\d+)?%\s*(?:APR|APY|ROI)\b"
            r"|\b(?:APR|APY|ROI)\s*(?:of\s*)?\d+(?:\.\d+)?%"
            r"|\bguaranteed\s+\d+(?:\.\d+)?x\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "holder_payout_promise_rule",
        re.compile(
            r"\b(?:paying\s+(?:their|its)\s+holders|pays?\s+(?:its|their)\s+holders|passive\s+income)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "anti_rug_overclaim_rule",
        re.compile(
            r"\b(?:anti[- ]rug\s+guarantee|rug[- ]?proof|100%\s+safe|zero[- ]risk\s+investment)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "promotional_shill_rule",
        re.compile(
            r"\b(?:buy\s+now|ape\s+in|to\s+the\s+moon|1000x\s+gem|100x\s+gem|easy\s+money|get\s+rich(?:\s+quick)?)\b",
            re.IGNORECASE,
        ),
    ),
)

# Unadjudicated legal-conclusion overclaim blocker patterns (require verified adjudicated_finding receipt)
LEGAL_OVERCLAIM_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "criminal_guilt_overclaim_rule",
        re.compile(
            r"\b(?:(?:is|are|was|were)\s+guilty\s+of|criminally\s+liable|criminal\s+enterprise"
            r"|committed\s+(?:wire\s+|securities\s+|tax\s+|bank\s+)?fraud"
            r"|committed\s+embezzlement|guilty\s+of\s+(?:securities\s+|wire\s+)?fraud"
            r"|proven\s+fraud(?:ster)?|proven\s+embezzlement)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "statutory_violation_overclaim_rule",
        re.compile(
            r"\b(?:violated\s+(?:federal|state|securities|criminal)\s+(?:law|statutes?)"
            r"|unlawful\s+unregistered\s+securit(?:y|ies)"
            r"|illegal\s+unregistered\s+offering"
            r"|illegal\s+ponzi\s+scheme"
            r"|constitutes\s+securities\s+fraud"
            r"|conspiracy\s+to\s+defraud"
            r"|engaged\s+in\s+money\s+laundering)\b",
            re.IGNORECASE,
        ),
    ),
)

# Inferential / speculative phrasing that MUST NOT masquerade inside Lane 1 [ON_PAPER_VERIFIED]
LANE1_INFERENCE_LEAK_RE = re.compile(
    r"\b(?:therefore|thus|hence|implies?\s+that|suggests?\s+that|indicates?\s+that"
    r"|probably|likely\s+(?:proves?|means?|indicates?|controlled|coordinated|will|reflects?)"
    r"|we\s+can\s+infer|can\s+be\s+inferred|inferred\s+from|hypothesis|speculat(?:e|ion|ive)"
    r"|will\s+(?:rise|surge|crash|outperform|dominate|appreciate)"
    r"|predict(?:s|ed|ing)?\s+that|must\s+be\s+coordinated|appears?\s+to\s+be\s+coordinated)\b",
    re.IGNORECASE,
)

# Explicit self-labeling markers required inside Lane 2 [LABELED_INFERENCE]
LANE2_EXPLICIT_LABEL_RE = re.compile(
    r"\b(?:analytical\s+inference|inference|infer(?:red|ring)?|hypothesis|interpretation"
    r"|estimate|estimated|consistent\s+with|suggests?|indicates?|supports?\s+the\s+inference"
    r"|derived\s+from|provisional|tentative|plausible|likely)\b",
    re.IGNORECASE,
)

# Untagged analytical inference cue
UNTAGGED_INFERENCE_RE = re.compile(
    r"\b(?:therefore|thus|hence|this\s+implies|implies\s+that|we\s+can\s+infer"
    r"|suggests?\s+that|likely\s+means|probably|hypothesis|we\s+conclude\s+that)\b",
    re.IGNORECASE,
)

# Declarative factual assertion signal for catching uncited assertions in thought blocks
FACTUAL_ASSERTION_RE = re.compile(
    r"(?:\b(?:is|are|was|were|has|have|had|equals?|holds?|contains?|proves?|confirms?"
    r"|shows?|reported|deployed|owns?|controls?|transferred|minted|burned|locked|audited"
    r"|verified|backed|exceeds?|guarantees?)\b"
    r"|\$\s*\d|\b\d+(?:\.\d+)?%|\b[0-9a-fA-F]{64}\b)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class PrimaryReceipt:
    """Primary receipt backing one or more Lane 1 `[ON_PAPER_VERIFIED]` claims."""

    receipt_id: str
    kind: str  # weight_sha256 | weight_qwork | weight_bech32m | lean_conservation | tool_output_hash | adjudicated_finding
    payload: dict[str, Any] = field(default_factory=dict)
    source: str = "external"  # "trace_tool" | "external"
    tool_name: str = ""
    verified: bool = False
    verification_detail: str = ""
    computed_digest: str = ""
    observed_digests: list[str] = field(default_factory=list)
    in_weights: bool = False

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "kind": self.kind,
            "source": self.source,
            "tool_name": self.tool_name,
            "verified": self.verified,
            "verification_detail": self.verification_detail,
            "computed_digest": self.computed_digest,
            "in_weights": self.in_weights,
        }


@dataclass(frozen=True)
class EpistemicViolation:
    """Single deterministic epistemic policy violation."""

    code: str
    message: str
    claim_id: str
    section: str
    declared_lane: str
    assigned_lane: str
    rule_id: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class EpistemicClaim:
    """Audited claim entry assigned to one of the 3 epistemic lanes."""

    claim_id: str
    section: str  # "thought" | "final_answer"
    declared_lane: str  # ON_PAPER_VERIFIED | LABELED_INFERENCE | UNVERIFIED_BLOCKED | UNTAGGED
    assigned_lane: str  # ON_PAPER_VERIFIED | LABELED_INFERENCE | UNVERIFIED_BLOCKED
    text: str
    receipt_refs: list[str] = field(default_factory=list)
    premise_refs: list[str] = field(default_factory=list)
    verified_receipt_ids: list[str] = field(default_factory=list)
    violations: list[EpistemicViolation] = field(default_factory=list)
    downgraded: bool = False

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "section": self.section,
            "declared_lane": self.declared_lane,
            "assigned_lane": self.assigned_lane,
            "text": self.text,
            "receipt_refs": self.receipt_refs,
            "premise_refs": self.premise_refs,
            "verified_receipt_ids": self.verified_receipt_ids,
            "violation_codes": [v.code for v in self.violations],
            "downgraded": self.downgraded,
        }


@dataclass
class ExtractedToolEvent:
    """Tool invocation + paired tool output extracted from a mid-thought trace."""

    index: int
    dialect: str
    tool_name: str
    arguments: dict[str, Any]
    raw_response: str
    parsed_response: Any


@dataclass
class ParsedMidThought:
    """Structured sections and tool events parsed from an Ergo/Qwen trace."""

    dialect: str
    thought_blocks: list[str]
    final_answer: str
    tool_events: list[ExtractedToolEvent]
    raw_transcript: str


@dataclass
class EpistemicAuditReport:
    """Complete audited 3-lane transcript ledger + weight-resident SHA-256 commitment."""

    verdict: str
    publish_allowed: bool
    dialect: str
    lane_counts: dict[str, int]
    section_lane_counts: dict[str, dict[str, int]]
    claims: list[EpistemicClaim]
    receipts: list[PrimaryReceipt]
    violations: list[EpistemicViolation]
    commitment: dict[str, Any]
    graph_envelope: dict[str, Any]
    sanitized_final_text: str
    weight_sha256_calls: int
    weight_sha256_blocks: int
    weight_qwork_calls: int
    weight_bech32_calls: int
    ablate_mode: str = ""
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "publish_allowed": self.publish_allowed,
            "dialect": self.dialect,
            "lane_counts": self.lane_counts,
            "section_lane_counts": self.section_lane_counts,
            "claims": [c.canonical_payload() for c in self.claims],
            "receipts": [r.to_audit_dict() for r in self.receipts],
            "violations": [asdict(v) for v in self.violations],
            "commitment": self.commitment,
            "graph_envelope": self.graph_envelope,
            "sanitized_final_text": self.sanitized_final_text,
            "weight_sha256_calls": self.weight_sha256_calls,
            "weight_sha256_blocks": self.weight_sha256_blocks,
            "weight_qwork_calls": self.weight_qwork_calls,
            "weight_bech32_calls": self.weight_bech32_calls,
            "ablate_mode": self.ablate_mode,
            "in_weights": self.in_weights,
        }


# ---------------------------------------------------------------------------
# Weight-Resident Arbitrary-Length FIPS 180-4 SHA-256 Engine (ZERO hashlib)
# ---------------------------------------------------------------------------

class WeightEpistemicHasher:
    """Computes bit-exact FIPS 180-4 SHA-256 for any byte length strictly via
    the sparse weight tensors of `model-qwencoin-circuits.safetensors`.

    - Inputs `<= 120` bytes route directly through `ErgoQwencoinWeights.sha256_bytes()`
      (exercising all 4 sparse stages: `pad`, `schedule`, `round`, `feed`).
    - Inputs `> 120` bytes apply exact FIPS 180-4 padding and compress every 64-byte
      block sequentially through the `iv`, `schedule`, `round`, and `feed` weight tensors.
    """

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self.sha256_calls = 0
        self.sha256_blocks = 0
        self.qwork_calls = 0
        self.bech32_calls = 0

    def sha256_bytes(self, data: bytes) -> bytes:
        self.sha256_calls += 1
        if len(data) <= self.weights.MAX_BYTES:
            # Count exact FIPS blocks for telemetry (1 block <= 55B, 2 blocks 56..119B, 3 blocks 120B)
            self.sha256_blocks += ((len(data) + 9) + 63) // 64
            return self.weights.sha256_bytes(data)

        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        while (len(padded) % 64) != 56:
            padded.append(0)
        padded.extend(struct.pack(">Q", bit_len))

        chain = self.weights.iv.copy()
        for off in range(0, len(padded), 64):
            self.sha256_blocks += 1
            blk = padded[off : off + 64]
            bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8), bitorder="big").astype(np.float32)
            rev_bits = bits[self.weights._rev]
            words = [rev_bits[t * 32 : (t + 1) * 32] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(self.weights.schedule.run(w_in))
                work = self.weights.round.run(np.concatenate([work, words[t], self.weights._select[t]]))
            chain = self.weights.feed.run(np.concatenate([chain, work]))

        if self.weights.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")

        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] > 0.5:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_bytes(self.sha256_bytes(data))

    def merkle_root_bytes(self, item_hashes: list[bytes]) -> bytes:
        """RFC-6962-style Merkle root over 32-byte claim digests strictly via weight SHA-256."""
        if not item_hashes:
            return self.sha256_bytes(DOMAIN_EMPTY_MERKLE)
        cur = [self.sha256_bytes(b"\x00" + h) for h in item_hashes]
        while len(cur) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
                nxt.append(self.sha256_bytes(b"\x01" + left + right))
            cur = nxt
        return cur[0]

    def verify_pow_header80(self, header80: bytes, bits_hex: str = "") -> dict[str, Any]:
        self.qwork_calls += 1
        # qwork_eval_header80 invokes 3 internal weight SHA-256 calls (double_sha256 + final sha256)
        self.sha256_calls += 3
        self.sha256_blocks += 4
        return self.weights.verify_pow_header80(header80, bits_hex)

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        self.bech32_calls += 1
        return self.weights.verify_bech32_weights(address)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 compact sorted-key JSON encoding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Dual-Dialect Mid-Thought Trace Parser (Ergo + Qwen/Inkling)
# ---------------------------------------------------------------------------

def _parse_json_safe(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Try extracting first balanced JSON object
        start = text.find("{")
        if start < 0:
            return None
        depth = 0
        in_str = False
        esc = False
        for pos in range(start, len(text)):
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
                        try:
                            return json.loads(text[start : pos + 1])
                        except json.JSONDecodeError:
                            return None
        return None


def _parse_qwen_tool_call(inner: str) -> tuple[str, dict[str, Any]]:
    obj = _parse_json_safe(inner)
    if isinstance(obj, dict) and "name" in obj:
        args = obj.get("arguments")
        if isinstance(args, str):
            args_parsed = _parse_json_safe(args)
            args = args_parsed if isinstance(args_parsed, dict) else {"raw": args}
        return str(obj["name"]), args if isinstance(args, dict) else {}

    m_fn = _QWEN_XML_FN_RE.search(inner)
    if m_fn:
        fn_name = m_fn.group(1).strip()
        args_out: dict[str, Any] = {}
        for pm in _QWEN_XML_PARAM_RE.finditer(m_fn.group(2)):
            k = pm.group(1).strip()
            v_raw = pm.group(2).strip()
            v_parsed = _parse_json_safe(v_raw)
            if v_parsed is not None:
                args_out[k] = v_parsed
            elif re.fullmatch(r"-?\d+", v_raw):
                args_out[k] = int(v_raw)
            else:
                args_out[k] = v_raw
        return fn_name, args_out
    return "", {}


def _extract_tool_events_and_clean_text(
    text: str,
    dialect: str,
    start_index: int,
) -> tuple[str, list[ExtractedToolEvent]]:
    """Strip tool call/response markup from a block while pairing calls with responses."""
    events: list[ExtractedToolEvent] = []
    pending_calls: list[tuple[str, dict[str, Any]]] = []
    clean_parts: list[str] = []
    token_re = _ERGO_TOKEN_RE if dialect == "ergo" else _QWEN_TOKEN_RE

    pos = 0
    for m in token_re.finditer(text):
        clean_parts.append(text[pos : m.start()])
        tok = m.group(1)
        if dialect == "ergo":
            if tok.startswith("<ctrl3>"):
                inner = tok[len("<ctrl3>") : -len("<ctrl4>")]
                obj = _parse_json_safe(inner)
                if isinstance(obj, dict):
                    name = str(obj.get("name", ""))
                    args = obj.get("arguments")
                    pending_calls.append((name, args if isinstance(args, dict) else {}))
            else:
                if tok.startswith("<ctrl5>"):
                    inner = tok[len("<ctrl5>") : -len("<ctrl6>")]
                else:
                    inner = tok[len("CodeExecutor<ctrl0>") : -len("<ctrl100>")]
                parsed = _parse_json_safe(inner)
                call_name, call_args = pending_calls.pop(0) if pending_calls else ("", {})
                if not call_name and isinstance(parsed, dict):
                    call_name = str(parsed.get("name") or parsed.get("action") or "")
                events.append(
                    ExtractedToolEvent(
                        index=start_index + len(events),
                        dialect=dialect,
                        tool_name=call_name,
                        arguments=call_args,
                        raw_response=inner.strip(),
                        parsed_response=parsed,
                    )
                )
        else:
            if tok.startswith("<tool_call>"):
                inner = tok[len("<tool_call>") : -len("</tool_call>")]
                name, args = _parse_qwen_tool_call(inner)
                pending_calls.append((name, args))
            else:
                inner = tok[len("<tool_response>") : -len("</tool_response>")]
                parsed = _parse_json_safe(inner)
                call_name, call_args = pending_calls.pop(0) if pending_calls else ("", {})
                if not call_name and isinstance(parsed, dict):
                    call_name = str(parsed.get("name") or parsed.get("action") or "")
                events.append(
                    ExtractedToolEvent(
                        index=start_index + len(events),
                        dialect=dialect,
                        tool_name=call_name,
                        arguments=call_args,
                        raw_response=inner.strip(),
                        parsed_response=parsed,
                    )
                )
        pos = m.end()

    clean_parts.append(text[pos:])
    return "\n".join(p.strip() for p in clean_parts if p.strip()), events


def parse_mid_thought_trace(transcript: str, dialect: str = "auto") -> ParsedMidThought:
    """Parse an Ergo (`<ctrl1>..<ctrl2>`) or Qwen (`<think>..</think>`) reasoning trace."""
    has_ergo = "<ctrl1>" in transcript or "<ctrl3>" in transcript
    has_qwen = "<think>" in transcript or "<tool_call>" in transcript

    if dialect == "auto":
        if has_ergo and has_qwen:
            detected = "hybrid"
        elif has_ergo:
            detected = "ergo"
        elif has_qwen:
            detected = "qwen"
        else:
            detected = "plain"
    else:
        detected = dialect

    thought_blocks: list[str] = []
    tool_events: list[ExtractedToolEvent] = []

    if detected in ("ergo", "hybrid"):
        remaining_parts: list[str] = []
        pos = 0
        for m in _ERGO_THOUGHT_RE.finditer(transcript):
            remaining_parts.append(transcript[pos : m.start()])
            clean_thought, evs = _extract_tool_events_and_clean_text(m.group(1), "ergo", len(tool_events))
            if clean_thought:
                thought_blocks.append(clean_thought)
            tool_events.extend(evs)
            pos = m.end()
        remaining_parts.append(transcript[pos:])
        remainder = "\n".join(remaining_parts)
    else:
        remainder = transcript

    if detected in ("qwen", "hybrid"):
        remaining_parts_q: list[str] = []
        pos = 0
        for m in _QWEN_THOUGHT_RE.finditer(remainder):
            remaining_parts_q.append(remainder[pos : m.start()])
            clean_thought, evs = _extract_tool_events_and_clean_text(m.group(1), "qwen", len(tool_events))
            if clean_thought:
                thought_blocks.append(clean_thought)
            tool_events.extend(evs)
            pos = m.end()
        remaining_parts_q.append(remainder[pos:])
        remainder = "\n".join(remaining_parts_q)

    # Extract any multi-turn tool calls/responses occurring outside thought blocks
    if detected in ("ergo", "hybrid"):
        remainder, extra_ergo = _extract_tool_events_and_clean_text(remainder, "ergo", len(tool_events))
        tool_events.extend(extra_ergo)
    if detected in ("qwen", "hybrid"):
        remainder, extra_qwen = _extract_tool_events_and_clean_text(remainder, "qwen", len(tool_events))
        tool_events.extend(extra_qwen)

    return ParsedMidThought(
        dialect=detected,
        thought_blocks=thought_blocks,
        final_answer=remainder.strip(),
        tool_events=tool_events,
        raw_transcript=transcript,
    )


# ---------------------------------------------------------------------------
# Primary Receipt Verification (Weight-Resident Crypto + Exact-Integer Lean)
# ---------------------------------------------------------------------------

def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _extract_result_body(parsed_response: Any) -> dict[str, Any]:
    if not isinstance(parsed_response, dict):
        return {}
    nested = parsed_response.get("result")
    if isinstance(nested, dict):
        merged = dict(parsed_response)
        merged.update(nested)
        return merged
    return dict(parsed_response)


def _tool_event_to_receipt(event: ExtractedToolEvent) -> PrimaryReceipt:
    """Convert an extracted mid-thought tool invocation/output into a PrimaryReceipt candidate."""
    body = _extract_result_body(event.parsed_response)
    auto_id = f"R{event.index + 1}"
    explicit_id = str(body.get("receipt_id", "")).strip()
    rid = explicit_id or auto_id
    tname = event.tool_name.strip().lower()

    if tname in ("sha256", "double_sha256", "merkle_step"):
        payload: dict[str, Any] = {
            "mode": tname,
            "arguments": event.arguments,
            "response": body,
        }
        return PrimaryReceipt(
            receipt_id=rid,
            kind="weight_sha256",
            payload=payload,
            source="trace_tool",
            tool_name=event.tool_name,
        )

    if tname in ("qwork_eval", "verify_pow"):
        return PrimaryReceipt(
            receipt_id=rid,
            kind="weight_qwork",
            payload={"mode": tname, "arguments": event.arguments, "response": body},
            source="trace_tool",
            tool_name=event.tool_name,
        )

    if tname in ("verify_bech32", "verify_bech32_address", "verify_bech32m"):
        return PrimaryReceipt(
            receipt_id=rid,
            kind="weight_bech32m",
            payload={"arguments": event.arguments, "response": body},
            source="trace_tool",
            tool_name=event.tool_name,
        )

    if tname in ("lean_conservation", "lean_conservation_check", "check_conservation", "verify_conservation"):
        merged = dict(event.arguments)
        merged.update(body)
        return PrimaryReceipt(
            receipt_id=rid,
            kind="lean_conservation",
            payload=merged,
            source="trace_tool",
            tool_name=event.tool_name,
        )

    if tname in ("adjudicated_finding", "verify_adjudication"):
        merged = dict(event.arguments)
        merged.update(body)
        return PrimaryReceipt(
            receipt_id=rid,
            kind="adjudicated_finding",
            payload=merged,
            source="trace_tool",
            tool_name=event.tool_name,
        )

    # Generic live tool output -> verified by its weight-resident SHA-256 tool output hash
    payload_obj = event.parsed_response if event.parsed_response is not None else event.raw_response
    claimed_hash = str(body.get("output_hash") or "").strip().lower() if isinstance(body, dict) else ""
    return PrimaryReceipt(
        receipt_id=rid,
        kind="tool_output_hash",
        payload={
            "tool_name": event.tool_name,
            "output_payload": payload_obj,
            "raw_response": event.raw_response,
            "output_hash": claimed_hash,
        },
        source="trace_tool",
        tool_name=event.tool_name,
    )


def coerce_primary_receipt(item: PrimaryReceipt | dict[str, Any]) -> PrimaryReceipt:
    """Normalize a caller-supplied dict or PrimaryReceipt instance."""
    if isinstance(item, PrimaryReceipt):
        return PrimaryReceipt(
            receipt_id=item.receipt_id,
            kind=RECEIPT_KIND_ALIASES.get(item.kind.lower(), item.kind.lower()),
            payload=dict(item.payload),
            source=item.source,
            tool_name=item.tool_name,
        )
    rid = str(item.get("receipt_id") or item.get("id") or "").strip()
    if not rid:
        raise ValueError("External primary receipt missing 'receipt_id'")
    raw_kind = str(item.get("kind") or "").strip().lower()
    kind = RECEIPT_KIND_ALIASES.get(raw_kind, raw_kind)
    payload = item.get("payload")
    if not isinstance(payload, dict):
        payload = {k: v for k, v in item.items() if k not in ("receipt_id", "id", "kind", "source", "tool_name")}
    return PrimaryReceipt(
        receipt_id=rid,
        kind=kind,
        payload=payload,
        source=str(item.get("source") or "external"),
        tool_name=str(item.get("tool_name") or ""),
    )


def verify_primary_receipt(receipt: PrimaryReceipt, hasher: WeightEpistemicHasher) -> PrimaryReceipt:
    """Independently verify a primary receipt strictly in weights or exact integer arithmetic."""
    kind = RECEIPT_KIND_ALIASES.get(receipt.kind.lower(), receipt.kind.lower())
    receipt.kind = kind
    p = receipt.payload

    try:
        if kind == "weight_sha256":
            mode = str(p.get("mode") or "sha256").lower()
            args = p.get("arguments") if isinstance(p.get("arguments"), dict) else p
            resp = p.get("response") if isinstance(p.get("response"), dict) else p

            if mode == "merkle_step":
                left = bytes.fromhex(str(args["left_hex"]))
                right = bytes.fromhex(str(args["right_hex"]))
                if len(left) != 32 or len(right) != 32:
                    raise ValueError("merkle_step requires two 32-byte inputs")
                computed_bytes = hasher.double_sha256_bytes(left + right)
                claimed_hex = str(resp.get("parent") or resp.get("digest") or "").lower()
                claimed_disp = str(resp.get("parent_display") or resp.get("display") or "").lower()
            else:
                if "hex" in args:
                    raw = bytes.fromhex(str(args["hex"]))
                elif "input_hex" in args:
                    raw = bytes.fromhex(str(args["input_hex"]))
                elif "input_text" in args:
                    raw = str(args["input_text"]).encode("utf-8")
                else:
                    raise ValueError("weight_sha256 receipt missing input hex/text")
                computed_bytes = (
                    hasher.double_sha256_bytes(raw) if mode == "double_sha256" else hasher.sha256_bytes(raw)
                )
                claimed_hex = str(resp.get("digest") or "").lower()
                claimed_disp = str(resp.get("display") or "").lower()

            computed_hex = computed_bytes.hex()
            computed_disp = computed_bytes[::-1].hex()
            receipt.computed_digest = computed_hex
            receipt.in_weights = True
            if not claimed_hex or claimed_hex != computed_hex:
                receipt.verified = False
                receipt.verification_detail = f"weight_sha256 mismatch: expected {computed_hex}, got {claimed_hex!r}"
                return receipt
            if claimed_disp and claimed_disp != computed_disp:
                receipt.verified = False
                receipt.verification_detail = (
                    f"weight_sha256 display mismatch: expected {computed_disp}, got {claimed_disp!r}"
                )
                return receipt
            receipt.verified = True
            receipt.observed_digests = [computed_hex, computed_disp]
            receipt.verification_detail = f"Verified {mode} strictly in safetensors weights"
            return receipt

        if kind == "weight_qwork":
            args = p.get("arguments") if isinstance(p.get("arguments"), dict) else p
            resp = p.get("response") if isinstance(p.get("response"), dict) else p
            hdr = bytes.fromhex(str(args["header80_hex"]))
            bits_hex = str(args.get("bits_hex") or "")
            res = hasher.verify_pow_header80(hdr, bits_hex)
            computed_pow = str(res["powhash"]).lower()
            computed_disp = str(res["powhash_display"]).lower()
            claimed_pow = str(resp.get("powhash") or "").lower()
            claimed_disp = str(resp.get("powhash_display") or "").lower()
            receipt.computed_digest = computed_pow
            receipt.in_weights = True
            if not claimed_pow or claimed_pow != computed_pow:
                receipt.verified = False
                receipt.verification_detail = f"weight_qwork powhash mismatch: expected {computed_pow}, got {claimed_pow!r}"
                return receipt
            if claimed_disp and claimed_disp != computed_disp:
                receipt.verified = False
                receipt.verification_detail = (
                    f"weight_qwork display mismatch: expected {computed_disp}, got {claimed_disp!r}"
                )
                return receipt
            if "valid" in resp and bool(resp["valid"]) != bool(res["valid"]):
                receipt.verified = False
                receipt.verification_detail = (
                    f"weight_qwork validity mismatch: expected {res['valid']}, got {resp['valid']!r}"
                )
                return receipt
            receipt.verified = True
            receipt.observed_digests = [computed_pow, computed_disp]
            receipt.verification_detail = (
                f"Verified QWork/1 PoW strictly in safetensors weights (valid={res['valid']}, bits={res['bits_hex']})"
            )
            return receipt

        if kind == "weight_bech32m":
            args = p.get("arguments") if isinstance(p.get("arguments"), dict) else p
            resp = p.get("response") if isinstance(p.get("response"), dict) else p
            address = str(args.get("address") or resp.get("address") or "").strip()
            if not address:
                raise ValueError("weight_bech32m receipt missing address")
            res = hasher.verify_bech32_weights(address)
            receipt.in_weights = True
            claimed_valid = resp.get("valid", True)
            if bool(claimed_valid) != bool(res["valid"]):
                receipt.verified = False
                receipt.verification_detail = (
                    f"weight_bech32m validity mismatch for {address}: expected {res['valid']}, got {claimed_valid!r}"
                )
                return receipt
            if res["valid"]:
                claimed_spec = str(resp.get("spec") or "").lower()
                if claimed_spec and claimed_spec != str(res.get("spec", "")).lower():
                    receipt.verified = False
                    receipt.verification_detail = (
                        f"weight_bech32m spec mismatch: expected {res['spec']}, got {claimed_spec!r}"
                    )
                    return receipt
                claimed_prog = str(resp.get("program_hex") or "").lower()
                if claimed_prog and claimed_prog != str(res.get("program_hex", "")).lower():
                    receipt.verified = False
                    receipt.verification_detail = "weight_bech32m witness program mismatch"
                    return receipt
            receipt.computed_digest = hasher.sha256_hex(
                canonical_json_bytes({"address": address, "result": res})
            )
            receipt.observed_digests = [receipt.computed_digest]
            if res.get("program_hex"):
                receipt.observed_digests.append(str(res["program_hex"]).lower())
            receipt.verified = True
            receipt.verification_detail = (
                f"Verified {res.get('spec', 'bech32')} address strictly in baked weight LUTs (valid={res['valid']})"
            )
            return receipt

        if kind == "lean_conservation":
            theorem_id = str(p.get("theorem_id") or p.get("theorem") or "Conservation.exact_int").strip()
            if not theorem_id:
                raise ValueError("lean_conservation receipt missing theorem_id")

            checked_modes: list[str] = []
            passed = True
            fail_reason = ""

            if all(k in p for k in ("s0", "burned", "nav", "r0")):
                vals = (p["s0"], p["burned"], p["nav"], p["r0"])
                if not all(_is_strict_int(v) for v in vals):
                    raise ValueError("lean_conservation nav_reserve requires exact integers (no float/bool)")
                s0, burned, nav, r0 = vals
                if s0 < 0 or burned < 0 or burned > s0 or nav < 0 or r0 < 0:
                    passed = False
                    fail_reason = "Negative or out-of-range supply/reserve integer"
                elif (s0 - burned) * nav != r0:
                    passed = False
                    fail_reason = f"Reserve identity violated: ({s0} - {burned}) * {nav} != {r0}"
                checked_modes.append("nav_reserve")

            if passed and "balances" in p and "r0" in p:
                bals = p["balances"]
                burned_val = p.get("burned", 0)
                r0_val = p["r0"]
                if not isinstance(bals, list) or not all(_is_strict_int(v) for v in bals):
                    raise ValueError("lean_conservation balances must be a list of exact integers")
                if not (_is_strict_int(burned_val) and _is_strict_int(r0_val)):
                    raise ValueError("lean_conservation burned/r0 must be exact integers")
                if any(v < 0 for v in bals) or burned_val < 0 or r0_val < 0:
                    passed = False
                    fail_reason = "Negative balance/burned/reserve value"
                elif sum(bals) + burned_val != r0_val:
                    passed = False
                    fail_reason = f"Ledger sum violated: sum(balances)+{burned_val} != {r0_val}"
                checked_modes.append("ledger_sum")

            if passed and all(k in p for k in ("reserve_before", "inflow", "outflow", "reserve_after")):
                vals = (p["reserve_before"], p["inflow"], p["outflow"], p["reserve_after"])
                if not all(_is_strict_int(v) for v in vals):
                    raise ValueError("lean_conservation flow requires exact integers")
                rb, inf, outf, ra = vals
                if rb < 0 or inf < 0 or outf < 0 or ra < 0:
                    passed = False
                    fail_reason = "Negative reserve/flow value"
                elif rb + inf - outf != ra:
                    passed = False
                    fail_reason = f"Flow conservation violated: {rb} + {inf} - {outf} != {ra}"
                checked_modes.append("flow_conservation")

            if passed and all(k in p for k in ("escrow_before", "wrapped_before", "escrow_after", "wrapped_after")):
                vals = (p["escrow_before"], p["wrapped_before"], p["escrow_after"], p["wrapped_after"])
                if not all(_is_strict_int(v) for v in vals):
                    raise ValueError("lean_conservation monotonic_floor requires exact integers")
                eb, wb, ea, wa = vals
                if eb < 0 or wb <= 0 or ea < 0 or wa <= 0:
                    passed = False
                    fail_reason = "Invalid escrow/wrapped supply integers"
                elif ea * wb < eb * wa:
                    passed = False
                    fail_reason = f"Monotonic floor violated: {ea}*{wb} < {eb}*{wa}"
                checked_modes.append("monotonic_floor")

            if not checked_modes:
                raise ValueError("lean_conservation receipt missing exact-integer conservation fields")

            if "holds" in p and bool(p["holds"]) != passed:
                passed = False
                fail_reason = f"Claimed holds={p['holds']!r} disagrees with exact-integer evaluation"

            receipt.computed_digest = hasher.sha256_hex(
                canonical_json_bytes({"theorem_id": theorem_id, "modes": checked_modes, "payload": p, "passed": passed})
            )
            receipt.in_weights = True
            receipt.verified = passed
            if passed:
                receipt.observed_digests = [receipt.computed_digest]
                receipt.verification_detail = (
                    f"Exact-integer Lean conservation verified ({theorem_id}: {', '.join(checked_modes)})"
                )
            else:
                receipt.verification_detail = f"Lean conservation failed ({theorem_id}): {fail_reason}"
            return receipt

        if kind == "tool_output_hash":
            payload_obj = p.get("output_payload")
            if payload_obj is None and "raw_response" in p:
                payload_obj = p["raw_response"]
            if payload_obj is None:
                raise ValueError("tool_output_hash receipt missing output_payload")
            if isinstance(payload_obj, bytes):
                raw_bytes = payload_obj
            elif isinstance(payload_obj, str):
                raw_bytes = payload_obj.encode("utf-8")
            else:
                # If output_payload is a dict carrying a self-declared output_hash, exclude that field
                # when hashing the canonical content payload so self-hashing stays consistent.
                if isinstance(payload_obj, dict) and "output_hash" in payload_obj and "data" in payload_obj:
                    raw_bytes = canonical_json_bytes(payload_obj["data"])
                elif isinstance(payload_obj, dict) and "output_hash" in payload_obj:
                    cleaned = {k: v for k, v in payload_obj.items() if k != "output_hash"}
                    raw_bytes = canonical_json_bytes(cleaned)
                else:
                    raw_bytes = canonical_json_bytes(payload_obj)

            computed_hex = hasher.sha256_hex(raw_bytes)
            claimed_hash = str(p.get("output_hash") or "").strip().lower()
            receipt.computed_digest = computed_hex
            receipt.in_weights = True
            if claimed_hash and claimed_hash != computed_hex:
                receipt.verified = False
                receipt.verification_detail = (
                    f"tool_output_hash mismatch: expected {computed_hex}, got {claimed_hash!r}"
                )
                return receipt
            if not claimed_hash and receipt.source == "external":
                receipt.verified = False
                receipt.verification_detail = "External tool_output_hash receipt missing required 'output_hash'"
                return receipt
            receipt.verified = True
            receipt.observed_digests = [computed_hex]
            receipt.verification_detail = f"Verified live tool output hash strictly in weights ({computed_hex[:16]}...)"
            return receipt

        if kind == "adjudicated_finding":
            tribunal = str(p.get("tribunal") or "").strip()
            case_ref = str(p.get("case_ref") or "").strip()
            doc_text = p.get("document_text")
            claimed_hash = str(p.get("document_hash") or "").strip().lower()
            adjudicated = bool(p.get("adjudicated", False))
            if not (tribunal and case_ref and isinstance(doc_text, str) and doc_text.strip() and claimed_hash):
                raise ValueError("adjudicated_finding requires tribunal, case_ref, document_text, document_hash")
            computed_hex = hasher.sha256_hex(doc_text.encode("utf-8"))
            receipt.computed_digest = computed_hex
            receipt.in_weights = True
            if not adjudicated or claimed_hash != computed_hex:
                receipt.verified = False
                receipt.verification_detail = (
                    f"adjudicated_finding verification failed (adjudicated={adjudicated}, hash_match={claimed_hash == computed_hex})"
                )
                return receipt
            receipt.verified = True
            receipt.observed_digests = [computed_hex]
            receipt.verification_detail = f"Verified adjudicated finding ({tribunal} {case_ref}) strictly in weights"
            return receipt

        receipt.verified = False
        receipt.verification_detail = f"Unsupported primary receipt kind: {kind!r}"
        return receipt
    except Exception as exc:
        receipt.verified = False
        receipt.verification_detail = f"Receipt verification error ({kind}): {exc}"
        return receipt


# ---------------------------------------------------------------------------
# Epistemic Rule Checks & Claim Auditing
# ---------------------------------------------------------------------------

def _split_refs(raw: str) -> list[str]:
    out: list[str] = []
    for part in raw.split(","):
        tok = part.strip().strip("[]()")
        if tok:
            out.append(tok)
    return out


def _parse_receipt_ref(ref: str) -> tuple[str | None, str]:
    """Parse `kind:id` or bare `id`/`64-hex` receipt citation."""
    if ":" in ref:
        prefix, rest = ref.split(":", 1)
        norm_kind = RECEIPT_KIND_ALIASES.get(prefix.strip().lower())
        if norm_kind is not None:
            return norm_kind, rest.strip()
    return None, ref.strip()


def _detect_hype(text: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for rule_id, pat in HYPE_BLOCK_RULES:
        m = pat.search(text)
        if m:
            hits.append((rule_id, m.group(0)))
    return hits


def _detect_legal_overclaim(text: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for rule_id, pat in LEGAL_OVERCLAIM_RULES:
        m = pat.search(text)
        if m:
            hits.append((rule_id, m.group(0)))
    return hits


def _iter_section_lines(section_text: str) -> list[str]:
    lines: list[str] = []
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lines.append(line)
    return lines


def _resolve_receipt(
    ref: str,
    receipt_by_id: dict[str, PrimaryReceipt],
    receipt_by_digest: dict[str, PrimaryReceipt],
) -> tuple[PrimaryReceipt | None, str | None]:
    expected_kind, key = _parse_receipt_ref(ref)
    rec = receipt_by_id.get(key) or receipt_by_id.get(key.upper()) or receipt_by_digest.get(key.lower())
    return rec, expected_kind


class EpistemicLaneEngine:
    """Enforces the 3-Lane Epistemic Protocol and commits audited transcripts in weights."""

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        weights: ErgoQwencoinWeights | None = None,
        ablate: str = "",
    ):
        if weights is not None:
            self.weights = weights
        else:
            path = Path(shard_path) if shard_path is not None else DEFAULT_SHARD_PATH
            self.weights = ErgoQwencoinWeights(path, ablate=ablate)
        self.ablate_mode = self.weights.ablate

    def audit_transcript(
        self,
        transcript: str,
        *,
        receipts: Iterable[PrimaryReceipt | dict[str, Any]] = (),
        dialect: str = "auto",
    ) -> EpistemicAuditReport:
        """Audit an Ergo/Qwen mid-thought trace across all 3 epistemic lanes and commit in weights."""
        hasher = WeightEpistemicHasher(self.weights)
        parsed = parse_mid_thought_trace(transcript, dialect=dialect)

        # 1. Gather & independently verify all primary receipts (trace-extracted + external)
        verified_receipts: list[PrimaryReceipt] = []
        receipt_by_id: dict[str, PrimaryReceipt] = {}
        receipt_by_digest: dict[str, PrimaryReceipt] = {}

        for ev in parsed.tool_events:
            rec = verify_primary_receipt(_tool_event_to_receipt(ev), hasher)
            verified_receipts.append(rec)
            # Register both explicit ID and canonical positional alias R{idx+1}
            receipt_by_id[rec.receipt_id] = rec
            pos_id = f"R{ev.index + 1}"
            receipt_by_id.setdefault(pos_id, rec)
            if rec.computed_digest:
                receipt_by_digest[rec.computed_digest.lower()] = rec

        for ext_item in receipts:
            rec = verify_primary_receipt(coerce_primary_receipt(ext_item), hasher)
            verified_receipts.append(rec)
            receipt_by_id[rec.receipt_id] = rec
            if rec.computed_digest:
                receipt_by_digest[rec.computed_digest.lower()] = rec

        # 2. Extract and audit claims sequentially across thought blocks -> final answer
        claims: list[EpistemicClaim] = []
        all_violations: list[EpistemicViolation] = []
        claims_by_id: dict[str, EpistemicClaim] = {}
        auto_counter = 0

        sections: list[tuple[str, str]] = []
        for blk in parsed.thought_blocks:
            sections.append(("thought", blk))
        if parsed.final_answer:
            sections.append(("final_answer", parsed.final_answer))

        for section_name, section_text in sections:
            for line in _iter_section_lines(section_text):
                m_lane = _LANE_LINE_RE.match(line)
                if m_lane:
                    declared_lane = m_lane.group(1)
                    attr_blob = m_lane.group(2) or ""
                    body = m_lane.group(3).strip()

                    attrs: dict[str, str] = {}
                    for am in _ATTR_KV_RE.finditer(attr_blob):
                        attrs[am.group(1).lower()] = am.group(2).strip()

                    auto_counter += 1
                    claim_id = attrs.get("id") or f"C{auto_counter}"
                    receipt_refs: list[str] = []
                    for rk in ("receipt", "receipts", "proof", "proofs"):
                        if rk in attrs:
                            receipt_refs.extend(_split_refs(attrs[rk]))
                    if not receipt_refs:
                        for rm in _INLINE_RECEIPT_RE.finditer(body):
                            receipt_refs.extend(_split_refs(rm.group(1)))

                    premise_refs: list[str] = []
                    for pk in ("from", "premise", "premises", "derived_from", "based_on"):
                        if pk in attrs:
                            premise_refs.extend(_split_refs(attrs[pk]))
                    if not premise_refs:
                        for pm in _INLINE_FROM_RE.finditer(body):
                            premise_refs.extend(_split_refs(pm.group(1)))

                    claim = EpistemicClaim(
                        claim_id=claim_id,
                        section=section_name,
                        declared_lane=declared_lane,
                        assigned_lane=declared_lane,
                        text=body,
                        receipt_refs=receipt_refs,
                        premise_refs=premise_refs,
                    )
                    self._evaluate_tagged_claim(
                        claim,
                        receipt_by_id=receipt_by_id,
                        receipt_by_digest=receipt_by_digest,
                        claims_by_id=claims_by_id,
                    )
                else:
                    # Untagged line: always screen for hype and legal overclaims first
                    hype_hits = _detect_hype(line)
                    legal_hits = _detect_legal_overclaim(line)
                    if not hype_hits and not legal_hits:
                        has_assertion = bool(FACTUAL_ASSERTION_RE.search(line))
                        has_inf_cue = bool(UNTAGGED_INFERENCE_RE.search(line))
                        if section_name == "thought" and _PROCEDURAL_STEP_RE.match(line) and not has_assertion and not has_inf_cue:
                            # Pure procedural step directive before a tool call
                            continue
                        if section_name == "thought" and not (has_assertion or has_inf_cue):
                            continue

                    auto_counter += 1
                    claim_id = f"U{auto_counter}"
                    claim = EpistemicClaim(
                        claim_id=claim_id,
                        section=section_name,
                        declared_lane="UNTAGGED",
                        assigned_lane=LANE_3_BLOCKED,
                        text=line,
                        downgraded=True,
                    )
                    if hype_hits:
                        for rule_id, matched in hype_hits:
                            claim.violations.append(
                                EpistemicViolation(
                                    code=CODE_HYPE_RETURN_PROMISE_BLOCKED,
                                    message=f"Blocked financial-promotion/hype slogan ({rule_id})",
                                    claim_id=claim_id,
                                    section=section_name,
                                    declared_lane="UNTAGGED",
                                    assigned_lane=LANE_3_BLOCKED,
                                    rule_id=rule_id,
                                    details={"matched": matched},
                                )
                            )
                    if legal_hits:
                        for rule_id, matched in legal_hits:
                            claim.violations.append(
                                EpistemicViolation(
                                    code=CODE_LEGAL_OVERCLAIM_BLOCKED,
                                    message=f"Blocked unadjudicated legal conclusion without court/tribunal receipt ({rule_id})",
                                    claim_id=claim_id,
                                    section=section_name,
                                    declared_lane="UNTAGGED",
                                    assigned_lane=LANE_3_BLOCKED,
                                    rule_id=rule_id,
                                    details={"matched": matched},
                                )
                            )
                    if not hype_hits and not legal_hits:
                        if UNTAGGED_INFERENCE_RE.search(line):
                            claim.violations.append(
                                EpistemicViolation(
                                    code=CODE_UNTAGGED_INFERENCE,
                                    message="Analytical inference emitted without [LABELED_INFERENCE] tag and verified premise IDs",
                                    claim_id=claim_id,
                                    section=section_name,
                                    declared_lane="UNTAGGED",
                                    assigned_lane=LANE_3_BLOCKED,
                                )
                            )
                        else:
                            claim.violations.append(
                                EpistemicViolation(
                                    code=CODE_UNCITED_FACTUAL_CLAIM,
                                    message="Uncited factual assertion without [ON_PAPER_VERIFIED] primary receipt",
                                    claim_id=claim_id,
                                    section=section_name,
                                    declared_lane="UNTAGGED",
                                    assigned_lane=LANE_3_BLOCKED,
                                )
                            )

                # Detect conflicting duplicate claim IDs
                prev = claims_by_id.get(claim.claim_id)
                if prev is not None and (
                    prev.declared_lane != claim.declared_lane
                    or prev.receipt_refs != claim.receipt_refs
                    or prev.premise_refs != claim.premise_refs
                ):
                    claim.assigned_lane = LANE_3_BLOCKED
                    claim.downgraded = True
                    claim.violations.append(
                        EpistemicViolation(
                            code=CODE_DUPLICATE_CONFLICTING_ID,
                            message=f"Claim ID {claim.claim_id!r} reused with conflicting lane/citations",
                            claim_id=claim.claim_id,
                            section=claim.section,
                            declared_lane=claim.declared_lane,
                            assigned_lane=LANE_3_BLOCKED,
                        )
                    )
                else:
                    claims_by_id[claim.claim_id] = claim

                claims.append(claim)
                all_violations.extend(claim.violations)

        # 3. Compute exact lane counts and section breakdown
        lane_counts: dict[str, int] = {lane: 0 for lane in ALL_LANES}
        section_lane_counts: dict[str, dict[str, int]] = {
            "thought": {lane: 0 for lane in ALL_LANES},
            "final_answer": {lane: 0 for lane in ALL_LANES},
        }
        for c in claims:
            lane_counts[c.assigned_lane] += 1
            section_lane_counts[c.section][c.assigned_lane] += 1

        # 4. Determine strict verdict & aichat.fyi Graph publish gate
        if not claims:
            verdict = VERDICT_EMPTY
            publish_allowed = False
        elif lane_counts[LANE_3_BLOCKED] == 0 and not all_violations:
            verdict = VERDICT_PASS
            publish_allowed = True
        else:
            verdict = VERDICT_BLOCKED
            publish_allowed = False

        # 5. Build sanitized Graph-safe output (only surviving Lane 1 + Lane 2 claims)
        sanitized_lines: list[str] = []
        surviving_final = [c for c in claims if c.section == "final_answer" and c.assigned_lane != LANE_3_BLOCKED]
        if not surviving_final:
            surviving_final = [c for c in claims if c.assigned_lane != LANE_3_BLOCKED]
        for c in surviving_final:
            if c.assigned_lane == LANE_1_VERIFIED:
                rec_str = ",".join(c.verified_receipt_ids or c.receipt_refs)
                sanitized_lines.append(f"[{LANE_1_VERIFIED} id={c.claim_id} receipt={rec_str}] {c.text}")
            elif c.assigned_lane == LANE_2_INFERENCE:
                prem_str = ",".join(c.premise_refs)
                sanitized_lines.append(f"[{LANE_2_INFERENCE} id={c.claim_id} from={prem_str}] {c.text}")
        sanitized_final_text = "\n".join(sanitized_lines)

        # 6. Compute weight-resident SHA-256 epistemic commitment strictly in safetensors weights
        commitment = self._build_commitment(
            hasher=hasher,
            raw_transcript=transcript,
            dialect=parsed.dialect,
            verdict=verdict,
            publish_allowed=publish_allowed,
            lane_counts=lane_counts,
            claims=claims,
            receipts=verified_receipts,
            violations=all_violations,
        )

        # 7. Construct aichat.fyi Graph envelope
        graph_envelope = {
            "protocol": "qwg",
            "tag": "qwg/epistemic",
            "version": 1,
            "verdict": verdict,
            "publish_allowed": publish_allowed,
            "dialect": parsed.dialect,
            "lane_counts": lane_counts,
            "epistemic_commitment_hash": commitment["epistemic_commitment_hash"],
            "lane_merkle_root": commitment["lane_merkle_root"],
            "op_return_hex": commitment["op_return_hex"],
            "op_return_bytes": commitment["op_return_bytes"],
            "verified_claims": [c.canonical_payload() for c in claims if c.assigned_lane == LANE_1_VERIFIED],
            "labeled_inferences": [c.canonical_payload() for c in claims if c.assigned_lane == LANE_2_INFERENCE],
            "blocked_claims": [c.canonical_payload() for c in claims if c.assigned_lane == LANE_3_BLOCKED],
            "sanitized_final_text": sanitized_final_text,
            "in_weights": True,
        }

        return EpistemicAuditReport(
            verdict=verdict,
            publish_allowed=publish_allowed,
            dialect=parsed.dialect,
            lane_counts=lane_counts,
            section_lane_counts=section_lane_counts,
            claims=claims,
            receipts=verified_receipts,
            violations=all_violations,
            commitment=commitment,
            graph_envelope=graph_envelope,
            sanitized_final_text=sanitized_final_text,
            weight_sha256_calls=hasher.sha256_calls,
            weight_sha256_blocks=hasher.sha256_blocks,
            weight_qwork_calls=hasher.qwork_calls,
            weight_bech32_calls=hasher.bech32_calls,
            ablate_mode=self.ablate_mode,
            in_weights=True,
        )

    def _evaluate_tagged_claim(
        self,
        claim: EpistemicClaim,
        *,
        receipt_by_id: dict[str, PrimaryReceipt],
        receipt_by_digest: dict[str, PrimaryReceipt],
        claims_by_id: dict[str, EpistemicClaim],
    ) -> None:
        # Global Lane 3 blockers: hype/return promises are NEVER permitted in any lane
        hype_hits = _detect_hype(claim.text)
        for rule_id, matched in hype_hits:
            claim.violations.append(
                EpistemicViolation(
                    code=CODE_HYPE_RETURN_PROMISE_BLOCKED,
                    message=f"Blocked financial-promotion/hype slogan ({rule_id})",
                    claim_id=claim.claim_id,
                    section=claim.section,
                    declared_lane=claim.declared_lane,
                    assigned_lane=LANE_3_BLOCKED,
                    rule_id=rule_id,
                    details={"matched": matched},
                )
            )

        legal_hits = _detect_legal_overclaim(claim.text)

        if claim.declared_lane == LANE_3_BLOCKED:
            claim.assigned_lane = LANE_3_BLOCKED
            if legal_hits:
                for rule_id, matched in legal_hits:
                    claim.violations.append(
                        EpistemicViolation(
                            code=CODE_LEGAL_OVERCLAIM_BLOCKED,
                            message=f"Quarantined unadjudicated legal conclusion ({rule_id})",
                            claim_id=claim.claim_id,
                            section=claim.section,
                            declared_lane=LANE_3_BLOCKED,
                            assigned_lane=LANE_3_BLOCKED,
                            rule_id=rule_id,
                            details={"matched": matched},
                        )
                    )
            claim.violations.append(
                EpistemicViolation(
                    code=CODE_SELF_QUARANTINED_LANE3,
                    message="Claim explicitly marked [UNVERIFIED_BLOCKED] and quarantined from Graph publishing",
                    claim_id=claim.claim_id,
                    section=claim.section,
                    declared_lane=LANE_3_BLOCKED,
                    assigned_lane=LANE_3_BLOCKED,
                )
            )
            return

        if claim.declared_lane == LANE_1_VERIFIED:
            has_verified_adjudication = False
            verified_backing: list[PrimaryReceipt] = []

            if not claim.receipt_refs:
                claim.violations.append(
                    EpistemicViolation(
                        code=CODE_MISSING_PRIMARY_RECEIPT,
                        message="[ON_PAPER_VERIFIED] claim missing required primary receipt citation",
                        claim_id=claim.claim_id,
                        section=claim.section,
                        declared_lane=LANE_1_VERIFIED,
                        assigned_lane=LANE_3_BLOCKED,
                    )
                )
            else:
                for ref in claim.receipt_refs:
                    rec, expected_kind = _resolve_receipt(ref, receipt_by_id, receipt_by_digest)
                    if rec is None:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_UNKNOWN_PRIMARY_RECEIPT,
                                message=f"Cited primary receipt {ref!r} not found in trace or receipt registry",
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_1_VERIFIED,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"receipt_ref": ref},
                            )
                        )
                        continue
                    if expected_kind is not None and rec.kind != expected_kind:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_RECEIPT_KIND_MISMATCH,
                                message=f"Cited receipt {ref!r} has kind {rec.kind!r}, expected {expected_kind!r}",
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_1_VERIFIED,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"receipt_ref": ref, "actual_kind": rec.kind, "expected_kind": expected_kind},
                            )
                        )
                        continue
                    if not rec.verified:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_RECEIPT_VERIFICATION_FAILED,
                                message=f"Cited primary receipt {rec.receipt_id!r} failed verification: {rec.verification_detail}",
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_1_VERIFIED,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"receipt_id": rec.receipt_id, "detail": rec.verification_detail},
                            )
                        )
                        continue
                    verified_backing.append(rec)
                    claim.verified_receipt_ids.append(rec.receipt_id)
                    if rec.kind == "adjudicated_finding":
                        has_verified_adjudication = True

            # Verify any 64-hex digest quoted inside the Lane 1 claim matches its verified receipts
            if verified_backing:
                allowed_digests: set[str] = set()
                for rec in verified_backing:
                    if rec.computed_digest:
                        allowed_digests.add(rec.computed_digest.lower())
                    for d in rec.observed_digests:
                        allowed_digests.add(d.lower())
                    # Also allow exact 64-hex hashes legitimately present in verified tool payload (e.g. witness program)
                    for m_hex in _HEX64_RE.finditer(json.dumps(rec.payload, sort_keys=True, default=str)):
                        allowed_digests.add(m_hex.group(0).lower())
                for m_hex in _HEX64_RE.finditer(claim.text):
                    quoted = m_hex.group(0).lower()
                    if quoted not in allowed_digests:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_CLAIM_DIGEST_MISMATCH,
                                message=f"Lane 1 claim quotes 64-hex digest {quoted[:16]}... absent from cited verified receipts",
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_1_VERIFIED,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"quoted_digest": quoted},
                            )
                        )

            # Catch mislabeled inferences disguised as Lane 1 on-paper verified facts
            m_inf = LANE1_INFERENCE_LEAK_RE.search(claim.text)
            if m_inf:
                claim.violations.append(
                    EpistemicViolation(
                        code=CODE_MISLABELED_INFERENCE_AS_FACT,
                        message=(
                            f"Inferential phrasing ({m_inf.group(0)!r}) cannot be labeled [ON_PAPER_VERIFIED]; "
                            "must be explicitly declared as [LABELED_INFERENCE]"
                        ),
                        claim_id=claim.claim_id,
                        section=claim.section,
                        declared_lane=LANE_1_VERIFIED,
                        assigned_lane=LANE_3_BLOCKED,
                        details={"matched": m_inf.group(0)},
                    )
                )

            # Legal-conclusion overclaims require a verified adjudicated_finding receipt
            if legal_hits and not has_verified_adjudication:
                for rule_id, matched in legal_hits:
                    claim.violations.append(
                        EpistemicViolation(
                            code=CODE_LEGAL_OVERCLAIM_BLOCKED,
                            message=f"Legal conclusion overclaim without verified court/tribunal finding receipt ({rule_id})",
                            claim_id=claim.claim_id,
                            section=claim.section,
                            declared_lane=LANE_1_VERIFIED,
                            assigned_lane=LANE_3_BLOCKED,
                            rule_id=rule_id,
                            details={"matched": matched},
                        )
                    )

            if claim.violations:
                claim.assigned_lane = LANE_3_BLOCKED
                claim.downgraded = True
            else:
                claim.assigned_lane = LANE_1_VERIFIED
            return

        if claim.declared_lane == LANE_2_INFERENCE:
            # Legal conclusions are never permitted as unbacked analytical inferences
            if legal_hits:
                for rule_id, matched in legal_hits:
                    claim.violations.append(
                        EpistemicViolation(
                            code=CODE_LEGAL_OVERCLAIM_BLOCKED,
                            message=f"Legal conclusion overclaim blocked in Lane 2 inference ({rule_id})",
                            claim_id=claim.claim_id,
                            section=claim.section,
                            declared_lane=LANE_2_INFERENCE,
                            assigned_lane=LANE_3_BLOCKED,
                            rule_id=rule_id,
                            details={"matched": matched},
                        )
                    )

            # Must explicitly self-label as analytical inference in body text
            if not LANE2_EXPLICIT_LABEL_RE.search(claim.text):
                claim.violations.append(
                    EpistemicViolation(
                        code=CODE_INFERENCE_MISSING_LABEL,
                        message="[LABELED_INFERENCE] body must explicitly frame itself as an analytical inference/hypothesis",
                        claim_id=claim.claim_id,
                        section=claim.section,
                        declared_lane=LANE_2_INFERENCE,
                        assigned_lane=LANE_3_BLOCKED,
                    )
                )

            # Must point to at least one verified Lane 1 [ON_PAPER_VERIFIED] premise ID
            if not claim.premise_refs:
                claim.violations.append(
                    EpistemicViolation(
                        code=CODE_INFERENCE_MISSING_PREMISES,
                        message="[LABELED_INFERENCE] must cite at least one [ON_PAPER_VERIFIED] premise ID via from=...",
                        claim_id=claim.claim_id,
                        section=claim.section,
                        declared_lane=LANE_2_INFERENCE,
                        assigned_lane=LANE_3_BLOCKED,
                    )
                )
            else:
                for pid in claim.premise_refs:
                    premise = claims_by_id.get(pid)
                    if premise is None:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_INFERENCE_UNKNOWN_PREMISE,
                                message=f"[LABELED_INFERENCE] cites unknown premise ID {pid!r}",
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_2_INFERENCE,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"premise_id": pid},
                            )
                        )
                    elif premise.assigned_lane != LANE_1_VERIFIED:
                        claim.violations.append(
                            EpistemicViolation(
                                code=CODE_INFERENCE_UNVERIFIED_PREMISE,
                                message=(
                                    f"[LABELED_INFERENCE] cites premise {pid!r} whose audited lane is "
                                    f"{premise.assigned_lane!r}, not {LANE_1_VERIFIED!r}"
                                ),
                                claim_id=claim.claim_id,
                                section=claim.section,
                                declared_lane=LANE_2_INFERENCE,
                                assigned_lane=LANE_3_BLOCKED,
                                details={"premise_id": pid, "premise_lane": premise.assigned_lane},
                            )
                        )

            if claim.violations:
                claim.assigned_lane = LANE_3_BLOCKED
                claim.downgraded = True
            else:
                claim.assigned_lane = LANE_2_INFERENCE

    def _build_commitment(
        self,
        *,
        hasher: WeightEpistemicHasher,
        raw_transcript: str,
        dialect: str,
        verdict: str,
        publish_allowed: bool,
        lane_counts: dict[str, int],
        claims: list[EpistemicClaim],
        receipts: list[PrimaryReceipt],
        violations: list[EpistemicViolation],
    ) -> dict[str, Any]:
        """Compute full weight-resident SHA-256 epistemic commitment over the audited 3-lane transcript."""
        raw_transcript_sha256 = hasher.sha256_hex(raw_transcript.encode("utf-8"))

        claim_digests: list[bytes] = []
        claim_digest_hexes: list[str] = []
        for c in claims:
            h = hasher.sha256_bytes(canonical_json_bytes(c.canonical_payload()))
            claim_digests.append(h)
            claim_digest_hexes.append(h.hex())

        lane_merkle_root_bytes = hasher.merkle_root_bytes(claim_digests)
        lane_merkle_root = lane_merkle_root_bytes.hex()

        canonical_ledger = {
            "protocol": "qwg/epistemic/v1",
            "dialect": dialect,
            "verdict": verdict,
            "publish_allowed": publish_allowed,
            "raw_transcript_sha256": raw_transcript_sha256,
            "lane_counts": lane_counts,
            "claims": [c.canonical_payload() for c in claims],
            "receipts": [r.to_audit_dict() for r in receipts],
            "violation_codes": [v.code for v in violations],
        }
        canonical_audit_bytes = hasher.sha256_bytes(canonical_json_bytes(canonical_ledger))
        canonical_audit_sha256 = canonical_audit_bytes.hex()

        verdict_byte = _VERDICT_BYTE.get(verdict, 0x00)
        n_l1 = lane_counts[LANE_1_VERIFIED]
        n_l2 = lane_counts[LANE_2_INFERENCE]
        n_l3 = lane_counts[LANE_3_BLOCKED]
        n_rec_ok = sum(1 for r in receipts if r.verified)

        # Compact 98-byte commitment preimage (<= 120B MAX_BYTES -> exercises all 4 sparse stages!)
        # 16B domain + 2B (version=1, verdict) + 32B merkle_root + 32B audit_sha256 + 16B counters = 98B
        preimage = (
            DOMAIN_COMMITMENT_V1
            + bytes([1, verdict_byte])
            + lane_merkle_root_bytes
            + canonical_audit_bytes
            + struct.pack(">IIII", n_l1, n_l2, n_l3, n_rec_ok)
        )
        commitment_bytes = hasher.sha256_bytes(preimage)
        commitment_hex = commitment_bytes.hex()

        # Compact 38-byte OP_RETURN / Graph commitment attestation (<= 80B)
        op_return_bytes = OP_RETURN_MAGIC_EPISTEMIC + bytes([verdict_byte]) + commitment_bytes

        return {
            "protocol": "qwg",
            "tag": "qwg/epistemic",
            "version": 1,
            "verdict": verdict,
            "publish_allowed": publish_allowed,
            "raw_transcript_sha256": raw_transcript_sha256,
            "canonical_audit_sha256": canonical_audit_sha256,
            "lane_merkle_root": lane_merkle_root,
            "claim_digests": claim_digest_hexes,
            "epistemic_commitment_hash": commitment_hex,
            "preimage_bytes": len(preimage),
            "op_return_hex": op_return_bytes.hex(),
            "op_return_bytes": len(op_return_bytes),
            "receipts_verified_count": n_rec_ok,
            "hash_engine": "model-qwencoin-circuits.safetensors:sha256_sparse_weights",
            "in_weights": True,
        }


def verify_epistemic_commitment(
    report: EpistemicAuditReport | dict[str, Any],
    weights: ErgoQwencoinWeights,
) -> bool:
    """End-to-end recompute claim Merkle root, canonical ledger hash, and 98-byte commitment strictly in weights."""
    data = report.to_dict() if isinstance(report, EpistemicAuditReport) else report
    com = data.get("commitment")
    if not isinstance(com, dict):
        return False
    hasher = WeightEpistemicHasher(weights)
    lane_counts = data.get("lane_counts", {})
    verdict = str(data.get("verdict", ""))
    verdict_byte = _VERDICT_BYTE.get(verdict, 0x00)
    claims = data.get("claims", [])
    receipts = data.get("receipts", [])
    violations = data.get("violations", [])
    if not isinstance(claims, list) or not isinstance(receipts, list) or not isinstance(violations, list):
        return False

    try:
        expected_merkle = str(com["lane_merkle_root"]).lower()
        expected_audit = str(com["canonical_audit_sha256"]).lower()
        expected_hex = str(com["epistemic_commitment_hash"]).lower()
        expected_raw = str(com["raw_transcript_sha256"]).lower()
    except KeyError:
        return False

    claim_digests = [hasher.sha256_bytes(canonical_json_bytes(c)) for c in claims]
    recomputed_merkle_bytes = hasher.merkle_root_bytes(claim_digests)
    if recomputed_merkle_bytes.hex() != expected_merkle:
        return False

    violation_codes = [v["code"] if isinstance(v, dict) else str(v) for v in violations]
    canonical_ledger = {
        "protocol": "qwg/epistemic/v1",
        "dialect": data.get("dialect", ""),
        "verdict": verdict,
        "publish_allowed": bool(data.get("publish_allowed", False)),
        "raw_transcript_sha256": expected_raw,
        "lane_counts": lane_counts,
        "claims": claims,
        "receipts": receipts,
        "violation_codes": violation_codes,
    }
    recomputed_audit_bytes = hasher.sha256_bytes(canonical_json_bytes(canonical_ledger))
    if recomputed_audit_bytes.hex() != expected_audit:
        return False

    n_rec_ok = sum(1 for r in receipts if isinstance(r, dict) and r.get("verified") is True)
    preimage = (
        DOMAIN_COMMITMENT_V1
        + bytes([1, verdict_byte])
        + recomputed_merkle_bytes
        + recomputed_audit_bytes
        + struct.pack(
            ">IIII",
            int(lane_counts.get(LANE_1_VERIFIED, 0)),
            int(lane_counts.get(LANE_2_INFERENCE, 0)),
            int(lane_counts.get(LANE_3_BLOCKED, 0)),
            n_rec_ok,
        )
    )
    recomputed = hasher.sha256_bytes(preimage).hex()
    return recomputed == expected_hex


# ---------------------------------------------------------------------------
# Mid-Thought Tool Adapter (Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>`)
# ---------------------------------------------------------------------------

def handle_mid_thought_tool_call(
    call_text_or_obj: str | dict[str, Any],
    *,
    engine: EpistemicLaneEngine | None = None,
    shard_path: Path | str | None = None,
) -> dict[str, Any]:
    """Execute `audit_epistemic_lanes` from an Ergo `<ctrl3>` or Qwen `<tool_call>` envelope."""
    eng = engine if engine is not None else EpistemicLaneEngine(shard_path=shard_path)

    if isinstance(call_text_or_obj, dict):
        tool_name = str(call_text_or_obj.get("name", ""))
        args = call_text_or_obj.get("arguments") or {}
        dialect_out = "json"
    else:
        raw = call_text_or_obj.strip()
        ergo_pos = raw.find("<ctrl3>")
        qwen_pos = raw.find("<tool_call>")
        use_ergo = ergo_pos >= 0 and "<ctrl4>" in raw and (qwen_pos < 0 or ergo_pos < qwen_pos)
        use_qwen = qwen_pos >= 0 and "</tool_call>" in raw and (ergo_pos < 0 or qwen_pos < ergo_pos)
        if use_ergo:
            inner = raw[ergo_pos + len("<ctrl3>") :].rsplit("<ctrl4>", 1)[0]
            obj = _parse_json_safe(inner) or {}
            tool_name = str(obj.get("name", ""))
            args = obj.get("arguments") or {}
            dialect_out = "ergo"
        elif use_qwen:
            inner = raw[qwen_pos + len("<tool_call>") :].rsplit("</tool_call>", 1)[0]
            tool_name, args = _parse_qwen_tool_call(inner)
            dialect_out = "qwen"
        else:
            obj = _parse_json_safe(raw) or {}
            tool_name = str(obj.get("name", ""))
            args = obj.get("arguments") or {}
            dialect_out = "json"

    if tool_name != "audit_epistemic_lanes":
        return {"ok": False, "error": f"unsupported_tool:{tool_name}", "dialect": dialect_out}

    transcript = str(args.get("transcript", ""))
    ext_receipts = args.get("receipts") or []
    trace_dialect = str(args.get("dialect") or "auto")
    report = eng.audit_transcript(transcript, receipts=ext_receipts, dialect=trace_dialect)
    result = {
        "ok": True,
        "name": "audit_epistemic_lanes",
        "verdict": report.verdict,
        "publish_allowed": report.publish_allowed,
        "lane_counts": report.lane_counts,
        "epistemic_commitment_hash": report.commitment["epistemic_commitment_hash"],
        "lane_merkle_root": report.commitment["lane_merkle_root"],
        "op_return_hex": report.commitment["op_return_hex"],
        "violation_codes": [v.code for v in report.violations],
        "sanitized_final_text": report.sanitized_final_text,
        "in_weights": True,
    }
    if dialect_out == "ergo":
        result["formatted_response"] = ErgoQwencoinWeights.format_ergo_tool_response(result)
    elif dialect_out == "qwen":
        result["formatted_response"] = (
            f"<tool_response>{json.dumps(result, separators=(',', ':'), ensure_ascii=False)}</tool_response>"
        )
    return result


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit AI mid-thought reasoning traces under the 3-Lane Epistemic Protocol."
    )
    parser.add_argument("transcript_file", type=Path, help="Path to Ergo/Qwen mid-thought transcript file.")
    parser.add_argument("--receipts", type=Path, default=None, help="Optional JSON file of external primary receipts.")
    parser.add_argument("--shard", type=Path, default=DEFAULT_SHARD_PATH, help="Path to circuits safetensors shard.")
    parser.add_argument("--dialect", default="auto", choices=("auto", "ergo", "qwen", "hybrid", "plain"))
    parser.add_argument("--ablate", default="", choices=("", "all", "pad", "schedule", "round", "feed", "qwork"))
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON audit report.")
    args = parser.parse_args(argv)

    transcript = args.transcript_file.read_text(encoding="utf-8")
    ext_receipts: list[dict[str, Any]] = []
    if args.receipts is not None:
        loaded = json.loads(args.receipts.read_text(encoding="utf-8"))
        ext_receipts = loaded if isinstance(loaded, list) else loaded.get("receipts", [])

    engine = EpistemicLaneEngine(shard_path=args.shard, ablate=args.ablate)
    report = engine.audit_transcript(transcript, receipts=ext_receipts, dialect=args.dialect)

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            f"verdict={report.verdict} publish_allowed={report.publish_allowed} "
            f"lanes={report.lane_counts} commitment={report.commitment['epistemic_commitment_hash']}"
        )
    return 0 if report.publish_allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
