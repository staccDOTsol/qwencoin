#!/usr/bin/env python3
"""6-AI-Lab Heterogeneous Mid-Thought Jury & Weight-Resident Quorum PoGT Verifier (ZERO hashlib).

Orchestrates a Byzantine-Fault-Tolerant (BFT) heterogeneous jury spanning 6 distinct AI labs
and their native reasoning/tool-calling dialects, auditing every juror's mid-thought trace
strictly through the safetensors weight circuits in `model-qwencoin-circuits.safetensors`
(`140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`) with ZERO `hashlib`:

  1. Amazon Ergo              (`ergo_ctrl`       — `<ctrl1>..<ctrl3>{...}<ctrl4><ctrl5>..<ctrl6>..<ctrl2>`)
  2. Thinking Machines Inkling(`inkling_json`    — `<|message_model|>..<|content_invoke_tool_json|>{...}<|end_message|>` / Hermes JSON)
  3. Alibaba Qwen             (`qwen_xml`        — `<think>..<tool_call><function=..><parameter=..>..</tool_call><tool_response>..</think>`)
  4. DeepSeek                 (`deepseek_native` — `<think>..<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>..<｜tool▁sep｜>..<｜tool▁output▁begin｜>..`)
  5. Z.ai GLM                 (`zai_glm_xml`     — `<|assistant|><think>..</think><tool_call>NAME<arg_key>..</arg_key><arg_value>..</arg_value></tool_call><|observation|>..`)
  6. OpenAI gpt-oss           (`openai_harmony`  — `<|start|>assistant<|channel|>analysis|commentary|final<|message|>..` & OpenAI ChatCompletion JSON)

Pipeline per Jury Deliberation:
  (a) Dialect Normalization & Native Trace Commitment:
      Losslessly bridges each lab's native framing into `ThoughtChainAuditor` while committing
      the untouched raw native transcript strictly via `sha256.*` sparse weight tensors.
  (b) Weight-Resident Anti-Hallucination & Write-Policy Audit:
      Audits EVERY juror trace via `ThoughtChainAuditor` against `model-qwencoin-circuits.safetensors`
      (re-executing SHA-256, double-SHA-256, Merkle steps, QWork/1 PoW, Bech32/Bech32m checksums,
      and enforcing the baked 145-action `aichat.fyi` catalog & 34-action write policy). Any juror
      that hallucinates a digest/address, tampers a tool output, violates write policy, spoofs its
      claim, or equivocates under the same AI family is automatically disqualified.
  (c) BFT Quorum Consensus (`>= 2/3` across distinct AI families):
      Requires `agreeing_grounded_families * 3 >= 2 * panel_size` (for the 6-lab panel: `>= 4/6`
      distinct AI families agreeing on the exact canonical grounded claim). Fails closed
      (`NO_QUORUM`, `certificate=None`) whenever grounded consensus falls below `2/3`.
  (d) Weight-Resident Multi-Family Quorum PoGT Certificate:
      Computes the binary Merkle root of all grounded agreeing juror PoGT roots strictly via
      `sha256.*` weights (`0x00 || juror_pogt_root_32` leaves, `0x01 || left || right` nodes),
      generates verifiable per-family Merkle inclusion proofs, emits a 119-byte weight-hashed
      `certificate_hash` + 41-byte L1/Graph `op_return_hex` (`QJRY\x01`), and supports full
      independent weight-resident certificate verification.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
THOUGHT_AUDITOR_DIR = REPO_ROOT / "wave3" / "thought-chain-auditor"
for _p in (REPO_ROOT, THOUGHT_AUDITOR_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402
from thought_chain_auditor import (  # noqa: E402
    AuditReport,
    MerkleProofStep,
    ThoughtChainAuditor,
    VERDICT_GROUNDED_PASS,
    VERDICT_HALLUCINATION_CAUGHT,
    VERDICT_POLICY_VIOLATION_CAUGHT,
    WeightMerkleEngine,
)

DEFAULT_SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
DEFAULT_REGISTRY_PATH = REPO_ROOT / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json"
DEFAULT_CATALOG_PATH = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"

# Canonical pinned circuit constants (zero hashlib — cross-checked against QWENCOIN-MODEL-REGISTRY.json)
PINNED_UNIFIED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
PINNED_UNIFIED_SHARD_BYTES = 529619912
PINNED_UNIFIED_TENSOR_COUNT = 252
PINNED_SHA256_TENSOR_COUNT = 164
PINNED_QWORK_TENSOR_COUNT = 72
PINNED_AICHAT_TENSOR_COUNT = 16
PINNED_SHA256_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
PINNED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
PINNED_AICHAT_TABLES_SHA256 = "619e8aae40cf04e0981f79d5f067d61084fc49ea8efa3ed04bdb03ea1aed556a"
FIPS_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# Verdicts & statuses
JURY_VERDICT_QUORUM_PASS = "QUORUM_PASS"
JURY_VERDICT_NO_QUORUM = "NO_QUORUM"

JUROR_STATUS_GROUNDED = "GROUNDED_ELIGIBLE"
JUROR_STATUS_DISQUALIFIED_HALLUCINATION = "DISQUALIFIED_HALLUCINATION"
JUROR_STATUS_DISQUALIFIED_POLICY = "DISQUALIFIED_POLICY_VIOLATION"
JUROR_STATUS_DISQUALIFIED_CLAIM_MISMATCH = "DISQUALIFIED_CLAIM_MISMATCH"
JUROR_STATUS_DISQUALIFIED_MALFORMED = "DISQUALIFIED_MALFORMED_TRACE"
JUROR_STATUS_DISQUALIFIED_EQUIVOCATION = "DISQUALIFIED_FAMILY_EQUIVOCATION"
JUROR_STATUS_DUPLICATE_IGNORED = "DUPLICATE_FAMILY_IGNORED"

# Domain-separation tags for strictly weight-resident SHA-256 commitments (all <= 120B MAX_BYTES)
DOMAIN_NATIVE_TRACE = b"qwg/jury/native-trace/v1"
DOMAIN_CANONICAL_CLAIM = b"qwg/jury/canonical-claim/v1"
DOMAIN_FAMILY_ROSTER = b"qwg/jury/family-roster/v1"
DOMAIN_QUORUM_CERT = b"qwg/jury-pogt/v1"  # 16 bytes -> total cert preimage = 119 bytes <= 120B!
OP_RETURN_MAGIC_JURY = b"QJRY\x01"  # 5 bytes -> total OP_RETURN = 41 bytes <= 80B!

_HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_CLAIM_JSON_RE = re.compile(r"CANONICAL_CLAIM\s*:\s*(\{.*)", re.DOTALL)


# ---------------------------------------------------------------------------
# Canonical 6-AI-Lab Family Registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ModelFamilySpec:
    family_id: str
    lab_name: str
    default_model_repo: str
    native_dialect: str
    dialect_summary: str
    aliases: tuple[str, ...]


SIX_LAB_FAMILIES: dict[str, ModelFamilySpec] = {
    "amazon_ergo": ModelFamilySpec(
        family_id="amazon_ergo",
        lab_name="Amazon Ergo",
        default_model_repo="staccs/Ergo-mxfp8-Qwencoin",
        native_dialect="ergo_ctrl",
        dialect_summary="<ctrl1>..<ctrl3>{\"name\":...,\"arguments\":...}<ctrl4><ctrl5>..<ctrl6>..<ctrl2>",
        aliases=("amazon ergo", "amazon_ergo", "amazon-ergo", "ergo", "ergo-mxfp8", "ergo-dspark"),
    ),
    "thinking_machines_inkling": ModelFamilySpec(
        family_id="thinking_machines_inkling",
        lab_name="Thinking Machines Inkling",
        default_model_repo="staccs/Inkling-2-Mini-QWork-Q8",
        native_dialect="inkling_json",
        dialect_summary="<|message_model|>..<|content_invoke_tool_json|>{\"name\":...,\"args\":...}<|end_message|> / Hermes JSON",
        aliases=(
            "thinking machines inkling",
            "thinking_machines_inkling",
            "thinking-machines-inkling",
            "thinking machines",
            "inkling",
            "inkling-2-mini",
        ),
    ),
    "alibaba_qwen": ModelFamilySpec(
        family_id="alibaba_qwen",
        lab_name="Alibaba Qwen",
        default_model_repo="staccs/Qwen3.8-27B-Qwencoin",
        native_dialect="qwen_xml",
        dialect_summary="<think>..<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call><tool_response>..</think>",
        aliases=("alibaba qwen", "alibaba_qwen", "alibaba-qwen", "qwen", "qwen3", "qwen3.5", "qwen3.8"),
    ),
    "deepseek": ModelFamilySpec(
        family_id="deepseek",
        lab_name="DeepSeek",
        default_model_repo="staccs/DeepSeek-V3.1-Qwencoin",
        native_dialect="deepseek_native",
        dialect_summary="<think>..<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>NAME<｜tool▁sep｜>{...}<｜tool▁call▁end｜><｜tool▁output▁begin｜>..",
        aliases=("deepseek", "deepseek-v3", "deepseek-v3.1", "deepseek-r1", "deepseek_native"),
    ),
    "zai_glm": ModelFamilySpec(
        family_id="zai_glm",
        lab_name="Z.ai GLM",
        default_model_repo="staccs/GLM-5.3-Flash-Qwencoin",
        native_dialect="zai_glm_xml",
        dialect_summary="<|assistant|><think>..</think><tool_call>NAME<arg_key>K</arg_key><arg_value>V</arg_value></tool_call><|observation|>..",
        aliases=("z.ai glm", "zai glm", "zai_glm", "zai-glm", "glm", "glm-5", "glm-5.3-flash", "zhipu"),
    ),
    "openai_gpt_oss": ModelFamilySpec(
        family_id="openai_gpt_oss",
        lab_name="OpenAI gpt-oss",
        default_model_repo="staccs/gpt-oss-120b-Qwencoin",
        native_dialect="openai_harmony",
        dialect_summary="<|start|>assistant<|channel|>analysis|commentary|final<|message|>.. / OpenAI ChatCompletion JSON",
        aliases=("openai gpt-oss", "openai_gpt_oss", "openai-gpt-oss", "gpt-oss", "gpt-oss-120b", "openai"),
    ),
}

_FAMILY_ALIAS_MAP: dict[str, ModelFamilySpec] = {}
for _spec in SIX_LAB_FAMILIES.values():
    _FAMILY_ALIAS_MAP[_spec.family_id.lower()] = _spec
    _FAMILY_ALIAS_MAP[_spec.lab_name.lower()] = _spec
    for _alias in _spec.aliases:
        _FAMILY_ALIAS_MAP[_alias.lower()] = _spec


def resolve_family(family_name: str) -> ModelFamilySpec:
    """Resolve any lab/family name or alias to its canonical 6-Lab `ModelFamilySpec`."""
    key = " ".join(str(family_name).strip().lower().split())
    spec = _FAMILY_ALIAS_MAP.get(key)
    if spec is None:
        supported = ", ".join(s.lab_name for s in SIX_LAB_FAMILIES.values())
        raise ValueError(f"Unknown AI lab family {family_name!r}; expected one of: {supported}")
    return spec


# ---------------------------------------------------------------------------
# Multi-Dialect Lossless Trace Bridge (All 6 AI Labs -> ThoughtChainAuditor)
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


def _normalize_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            obj, _ = _extract_balanced_json(s, 0)
            if isinstance(obj, dict):
                return obj
        return {"raw": s}
    return {}


def _strip_code_fence(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        nl = s.find("\n")
        if nl >= 0:
            s = s[nl + 1 :]
        if s.endswith("```"):
            s = s[:-3]
    return s.strip()


def _unwrap_harmony_tool_payload(raw_body: str) -> str:
    """Unwrap JSON-string-encoded tool responses produced by Harmony's `content|tojson` filter."""
    s = raw_body.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            unwrapped = json.loads(s)
            if isinstance(unwrapped, str):
                return unwrapped.strip()
        except json.JSONDecodeError:
            pass
    return s


def _emit_canonical_qwen_trace(events: list[tuple[str, Any]]) -> str:
    """Serialize ordered `(thought | tool_call | tool_result | final)` events into canonical
    `<think>...<tool_call>{...}</tool_call><tool_response>...</tool_response>...</think>\\n<final>`
    format for lossless auditing by `ThoughtChainAuditor(dialect="qwen")`.

    Any `final` event occurring prior to a later `tool_call` or `tool_result` is preserved inside
    `<think>` so intermediate model output never escapes weight-resident auditing.
    """
    last_tool_idx = -1
    for i, ev in enumerate(events):
        if ev[0] in ("tool_call", "tool_result"):
            last_tool_idx = i

    think_parts: list[str] = []
    final_parts: list[str] = []

    for i, ev in enumerate(events):
        kind = ev[0]
        if kind == "thought":
            txt = str(ev[1]).strip()
            if txt:
                think_parts.append(txt)
        elif kind == "tool_call":
            name, args = ev[1]
            payload = json.dumps(
                {"name": str(name).strip(), "arguments": _normalize_args(args)},
                separators=(",", ":"),
                ensure_ascii=False,
            )
            think_parts.append(f"<tool_call>{payload}</tool_call>")
        elif kind == "tool_result":
            raw_res = str(ev[1]).strip()
            think_parts.append(f"<tool_response>{raw_res}</tool_response>")
        elif kind == "final":
            txt = str(ev[1]).strip()
            if not txt:
                continue
            if i < last_tool_idx:
                think_parts.append(txt)
            else:
                final_parts.append(txt)

    final_str = "\n".join(final_parts).strip()
    if think_parts:
        body = "\n".join(think_parts)
        return f"<think>\n{body}\n</think>\n{final_str}" if final_str else f"<think>\n{body}\n</think>"
    return final_str


def detect_native_dialect(raw_trace: str | list[Any] | dict[str, Any]) -> str:
    """Auto-detect which of the 6 AI-lab native dialects a trace uses."""
    if isinstance(raw_trace, (list, dict)):
        return "openai_chat"
    text = str(raw_trace)
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, list) and obj and isinstance(obj[0], dict) and "role" in obj[0]:
                return "openai_chat"
            if isinstance(obj, dict) and ("messages" in obj or "choices" in obj):
                return "openai_chat"
        except json.JSONDecodeError:
            pass

    if any(t in text for t in ("<ctrl1>", "<ctrl2>", "<ctrl3>", "<ctrl4>", "<ctrl5>", "CodeExecutor<ctrl0>")):
        return "ergo_ctrl"
    if any(t in text for t in ("<|channel|>", "<|call|>", "<|return|>", "to=functions.")):
        return "openai_harmony"
    if any(
        t in text
        for t in (
            "<｜tool▁calls▁begin｜>",
            "<｜tool▁call▁begin｜>",
            "<｜tool▁sep｜>",
            "<｜tool▁output▁begin｜>",
            "<|tool_calls_begin|>",
            "<|tool_call_begin|>",
            "<|tool_sep|>",
            "<|tool_output_begin|>",
        )
    ):
        return "deepseek_native"
    if any(
        t in text
        for t in (
            "<|content_invoke_tool_json|>",
            "<|message_model|>",
            "<|message_tool|>",
            "<|content_thought|>",
        )
    ):
        return "inkling_json"
    if "<arg_key>" in text or "<|observation|>" in text or "<|assistant|>" in text:
        return "zai_glm_xml"
    if "<function=" in text and "<tool_call>" in text:
        return "qwen_xml"
    if "<tool_call>" in text or "<think>" in text:
        return "inkling_json"
    return "plain"


# --- Dialect Translator: Thinking Machines Inkling ---
_INKLING_TOKEN_RE = re.compile(
    r"<think>|</think>|<\|thought\|>|</\|thought\|>|"
    r"<\|message_model\|>|<\|content_invoke_tool_json\|>|<\|message_tool\|>|"
    r"<\|tool_response\|>|<tool_call>|<tool_response>|<\|end_message\|>"
)


def _translate_inkling_trace(raw_trace: str) -> str:
    """Losslessly normalize Inkling native `<|content_invoke_tool_json|>` or Hermes JSON traces."""
    events: list[tuple[str, Any]] = []
    pos = 0
    n = len(raw_trace)
    in_think = False
    seen_think_close = False

    def _emit_plain(chunk: str) -> None:
        cleaned = chunk.strip()
        if not cleaned:
            return
        if in_think or not seen_think_close:
            events.append(("thought", cleaned))
        else:
            events.append(("final", cleaned))

    while pos < n:
        m = _INKLING_TOKEN_RE.search(raw_trace, pos)
        if m is None:
            _emit_plain(raw_trace[pos:])
            break
        if m.start() > pos:
            _emit_plain(raw_trace[pos : m.start()])

        tok = m.group(0)
        if tok in ("<think>", "<|thought|>"):
            in_think = True
            pos = m.end()
        elif tok in ("</think>", "</|thought|>"):
            in_think = False
            seen_think_close = True
            pos = m.end()
        elif tok == "<|end_message|>":
            pos = m.end()
        elif tok == "<|message_model|>":
            end_idx = raw_trace.find("<|end_message|>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("<|end_message|>") if end_idx >= 0 else n
            block = raw_trace[m.end() : block_end]
            if "<|content_invoke_tool_json|>" in block:
                hdr, body = block.split("<|content_invoke_tool_json|>", 1)
                fallback_name = hdr.strip()
                obj, _ = _extract_balanced_json(body, 0)
                if obj is None:
                    obj = {}
                name = str(obj.get("name") or fallback_name).strip()
                args = _normalize_args(obj.get("args") if "args" in obj else obj.get("arguments", {}))
                events.append(("tool_call", (name, args)))
            elif "<|content_thought|>" in block:
                _, body = block.split("<|content_thought|>", 1)
                if body.strip():
                    events.append(("thought", body.strip()))
            elif "<|content_text|>" in block:
                _, body = block.split("<|content_text|>", 1)
                if body.strip():
                    events.append(("final", body.strip()))
            elif block.strip():
                events.append(("thought", block.strip()))
            pos = next_pos
        elif tok == "<|content_invoke_tool_json|>":
            end_idx = raw_trace.find("<|end_message|>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("<|end_message|>") if end_idx >= 0 else n
            body = raw_trace[m.end() : block_end]
            obj, _ = _extract_balanced_json(body, 0)
            obj = obj or {}
            name = str(obj.get("name", "")).strip()
            args = _normalize_args(obj.get("args") if "args" in obj else obj.get("arguments", {}))
            events.append(("tool_call", (name, args)))
            pos = next_pos
        elif tok in ("<|message_tool|>", "<|tool_response|>"):
            end_idx = raw_trace.find("<|end_message|>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("<|end_message|>") if end_idx >= 0 else n
            events.append(("tool_result", raw_trace[m.end() : block_end].strip()))
            pos = next_pos
        elif tok == "<tool_call>":
            end_idx = raw_trace.find("</tool_call>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("</tool_call>") if end_idx >= 0 else n
            body = raw_trace[m.end() : block_end].strip()
            obj, _ = _extract_balanced_json(body, 0)
            obj = obj or {}
            name = str(obj.get("name", "")).strip()
            args = _normalize_args(obj.get("args") if "args" in obj else obj.get("arguments", {}))
            events.append(("tool_call", (name, args)))
            pos = next_pos
        elif tok == "<tool_response>":
            end_idx = raw_trace.find("</tool_response>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("</tool_response>") if end_idx >= 0 else n
            events.append(("tool_result", raw_trace[m.end() : block_end].strip()))
            pos = next_pos

    return _emit_canonical_qwen_trace(events)


# --- Dialect Translator: DeepSeek V3.1 / R1 ---
_DS_CALL_BEGIN = r"<[｜|]tool[▁_]call[▁_]begin[｜|]>"
_DS_CALL_END = r"<[｜|]tool[▁_]call[▁_]end[｜|]>"
_DS_SEP = r"<[｜|]tool[▁_]sep[｜|]>"
_DS_OUT_BEGIN = r"<[｜|]tool[▁_]output[▁_]begin[｜|]>"
_DS_OUT_END = r"<[｜|]tool[▁_]output[▁_]end[｜|]>"
_DS_NOISE = (
    r"<[｜|]tool[▁_]calls[▁_]begin[｜|]>|<[｜|]tool[▁_]calls[▁_]end[｜|]>|"
    r"<[｜|]tool[▁_]outputs[▁_]begin[｜|]>|<[｜|]tool[▁_]outputs[▁_]end[｜|]>|"
    r"<[｜|]Assistant[｜|]>|<[｜|]end[▁_]of[▁_]sentence[｜|]>"
)
_DS_TOKEN_RE = re.compile(rf"<think>|</think>|{_DS_CALL_BEGIN}|{_DS_OUT_BEGIN}|{_DS_NOISE}")
_DS_CALL_END_RE = re.compile(_DS_CALL_END)
_DS_OUT_END_RE = re.compile(_DS_OUT_END)
_DS_SEP_RE = re.compile(_DS_SEP)


def _parse_deepseek_call_body(body: str) -> tuple[str, dict[str, Any]]:
    sep_m = _DS_SEP_RE.search(body)
    if sep_m is None:
        obj, _ = _extract_balanced_json(body, 0)
        if obj is not None:
            return str(obj.get("name", "")).strip(), _normalize_args(obj.get("arguments", {}))
        return body.strip(), {}

    left = body[: sep_m.start()].strip()
    right = body[sep_m.end() :].strip()
    if left.lower() == "function":
        lines = [ln for ln in right.splitlines() if ln.strip()]
        name = lines[0].strip() if lines else ""
        rest = "\n".join(lines[1:]) if len(lines) > 1 else "{}"
        args = _normalize_args(_strip_code_fence(rest))
        return name, args
    return left, _normalize_args(_strip_code_fence(right))


def _translate_deepseek_trace(raw_trace: str) -> str:
    """Losslessly normalize DeepSeek V3.1/R1 fullwidth or ASCII native tool-call traces."""
    events: list[tuple[str, Any]] = []
    pos = 0
    n = len(raw_trace)
    in_think = False
    seen_think_close = False

    def _emit_plain(chunk: str) -> None:
        cleaned = chunk.strip()
        if not cleaned:
            return
        if in_think or not seen_think_close:
            events.append(("thought", cleaned))
        else:
            events.append(("final", cleaned))

    while pos < n:
        m = _DS_TOKEN_RE.search(raw_trace, pos)
        if m is None:
            _emit_plain(raw_trace[pos:])
            break
        if m.start() > pos:
            _emit_plain(raw_trace[pos : m.start()])

        tok = m.group(0)
        if tok == "<think>":
            in_think = True
            pos = m.end()
        elif tok == "</think>":
            in_think = False
            seen_think_close = True
            pos = m.end()
        elif re.fullmatch(_DS_CALL_BEGIN, tok):
            end_m = _DS_CALL_END_RE.search(raw_trace, m.end())
            block_end = end_m.start() if end_m else n
            next_pos = end_m.end() if end_m else n
            name, args = _parse_deepseek_call_body(raw_trace[m.end() : block_end])
            events.append(("tool_call", (name, args)))
            pos = next_pos
        elif re.fullmatch(_DS_OUT_BEGIN, tok):
            end_m = _DS_OUT_END_RE.search(raw_trace, m.end())
            block_end = end_m.start() if end_m else n
            next_pos = end_m.end() if end_m else n
            events.append(("tool_result", raw_trace[m.end() : block_end].strip()))
            pos = next_pos
        else:
            pos = m.end()

    return _emit_canonical_qwen_trace(events)


# --- Dialect Translator: Z.ai GLM-5.3-Flash ---
_GLM_TOKEN_RE = re.compile(
    r"<\|assistant\|>|<\|observation\|>|<\|user\|>|<think>|</think>|<tool_call>|<tool_response>"
)
_GLM_ARG_PAIR_RE = re.compile(r"<arg_key>(.*?)</arg_key>\s*<arg_value>(.*?)</arg_value>", re.DOTALL)


def _parse_glm_tool_call(body: str) -> tuple[str, dict[str, Any]]:
    s = body.strip()
    if "<arg_key>" in s:
        name = s.split("<arg_key>", 1)[0].strip()
        args: dict[str, Any] = {}
        for pm in _GLM_ARG_PAIR_RE.finditer(s):
            k = pm.group(1).strip()
            v_raw = pm.group(2).strip()
            if v_raw.startswith("{") or v_raw.startswith("["):
                try:
                    args[k] = json.loads(v_raw)
                except json.JSONDecodeError:
                    args[k] = v_raw
            else:
                args[k] = v_raw
        return name, args
    if s.startswith("{"):
        obj, _ = _extract_balanced_json(s, 0)
        obj = obj or {}
        return str(obj.get("name", "")).strip(), _normalize_args(obj.get("arguments", {}))
    return s, {}


def _translate_glm_trace(raw_trace: str) -> str:
    """Losslessly normalize Z.ai GLM `<tool_call>NAME<arg_key>K</arg_key><arg_value>V</arg_value></tool_call>` traces."""
    events: list[tuple[str, Any]] = []
    pos = 0
    n = len(raw_trace)
    in_think = False
    seen_think_close = False

    def _emit_plain(chunk: str) -> None:
        cleaned = chunk.strip()
        if not cleaned:
            return
        if in_think or not seen_think_close:
            events.append(("thought", cleaned))
        else:
            events.append(("final", cleaned))

    while pos < n:
        m = _GLM_TOKEN_RE.search(raw_trace, pos)
        if m is None:
            _emit_plain(raw_trace[pos:])
            break
        if m.start() > pos:
            _emit_plain(raw_trace[pos : m.start()])

        tok = m.group(0)
        if tok in ("<|assistant|>", "<|observation|>", "<|user|>"):
            pos = m.end()
        elif tok == "<think>":
            in_think = True
            pos = m.end()
        elif tok == "</think>":
            in_think = False
            seen_think_close = True
            pos = m.end()
        elif tok == "<tool_call>":
            end_idx = raw_trace.find("</tool_call>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("</tool_call>") if end_idx >= 0 else n
            name, args = _parse_glm_tool_call(raw_trace[m.end() : block_end])
            events.append(("tool_call", (name, args)))
            pos = next_pos
        elif tok == "<tool_response>":
            end_idx = raw_trace.find("</tool_response>", m.end())
            block_end = end_idx if end_idx >= 0 else n
            next_pos = end_idx + len("</tool_response>") if end_idx >= 0 else n
            events.append(("tool_result", raw_trace[m.end() : block_end].strip()))
            pos = next_pos

    return _emit_canonical_qwen_trace(events)


# --- Dialect Translator: OpenAI gpt-oss (Harmony Channels + Structured ChatCompletion JSON) ---
_HARMONY_MSG_RE = re.compile(
    r"<\|start\|>(.*?)<\|message\|>(.*?)(?:<\|call\|>|<\|return\|>|<\|end\|>|$)",
    re.DOTALL,
)
_HARMONY_TO_FN_RE = re.compile(r"to=(?:functions\.)?([A-Za-z0-9_.-]+)")


def _translate_openai_harmony_trace(raw_trace: str) -> str:
    """Losslessly normalize OpenAI gpt-oss Harmony channel traces into canonical audited form."""
    events: list[tuple[str, Any]] = []
    for m in _HARMONY_MSG_RE.finditer(raw_trace):
        header = m.group(1).strip()
        body = m.group(2).strip()
        if "<|channel|>analysis" in header:
            if body:
                events.append(("thought", body))
        elif "<|channel|>final" in header:
            if body:
                events.append(("final", body))
        elif header.startswith("assistant") and "to=" in header:
            fn_m = _HARMONY_TO_FN_RE.search(header)
            name = fn_m.group(1).strip() if fn_m else ""
            args = _normalize_args(body)
            events.append(("tool_call", (name, args)))
        elif "to=assistant" in header or header.startswith("functions."):
            events.append(("tool_result", _unwrap_harmony_tool_payload(body)))
        elif header.startswith("assistant") and body:
            events.append(("final", body))

    if not events and raw_trace.strip():
        return raw_trace.strip()
    return _emit_canonical_qwen_trace(events)


def _translate_openai_chat_trace(raw_trace: str | list[Any] | dict[str, Any]) -> str:
    """Losslessly normalize structured OpenAI ChatCompletion message lists into canonical audited form."""
    obj: Any = json.loads(raw_trace) if isinstance(raw_trace, str) else raw_trace
    if isinstance(obj, dict):
        if isinstance(obj.get("messages"), list):
            messages = obj["messages"]
        elif isinstance(obj.get("choices"), list) and obj["choices"]:
            messages = [c.get("message", {}) for c in obj["choices"] if isinstance(c, dict)]
        else:
            messages = [obj]
    elif isinstance(obj, list):
        messages = obj
    else:
        return str(raw_trace)

    events: list[tuple[str, Any]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role", "")).strip().lower()
        if role == "assistant":
            thought = msg.get("reasoning_content") or msg.get("thinking") or ""
            if isinstance(thought, str) and thought.strip():
                events.append(("thought", thought.strip()))
            tool_calls = msg.get("tool_calls") or []
            content = msg.get("content") or ""
            if isinstance(tool_calls, list) and tool_calls:
                if isinstance(content, str) and content.strip():
                    events.append(("thought", content.strip()))
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                    name = str(fn.get("name", "")).strip()
                    args = _normalize_args(fn.get("arguments", {}))
                    events.append(("tool_call", (name, args)))
            elif isinstance(content, str) and content.strip():
                events.append(("final", content.strip()))
        elif role == "tool":
            content = msg.get("content", "")
            raw_res = content if isinstance(content, str) else json.dumps(content, separators=(",", ":"), ensure_ascii=False)
            events.append(("tool_result", raw_res.strip()))

    return _emit_canonical_qwen_trace(events)


def normalize_dialect_trace(
    raw_trace: str | list[Any] | dict[str, Any],
    *,
    dialect: str = "auto",
) -> tuple[str, str, str, bytes]:
    """Normalize any of the 6 AI-lab native dialects for `ThoughtChainAuditor`.

    Returns `(native_dialect, auditor_dialect, normalized_trace, raw_native_bytes)`.
    """
    if isinstance(raw_trace, (list, dict)):
        raw_native_bytes = json.dumps(
            raw_trace, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    else:
        raw_native_bytes = str(raw_trace).encode("utf-8")

    detected = detect_native_dialect(raw_trace) if dialect == "auto" else dialect.strip().lower()

    if detected in ("ergo", "ergo_ctrl"):
        return "ergo_ctrl", "ergo", str(raw_trace), raw_native_bytes
    if detected in ("qwen", "qwen_xml"):
        return "qwen_xml", "qwen", str(raw_trace), raw_native_bytes
    if detected in ("inkling", "inkling_json", "hermes"):
        return "inkling_json", "qwen", _translate_inkling_trace(str(raw_trace)), raw_native_bytes
    if detected in ("deepseek", "deepseek_native"):
        return "deepseek_native", "qwen", _translate_deepseek_trace(str(raw_trace)), raw_native_bytes
    if detected in ("glm", "zai_glm", "zai_glm_xml"):
        return "zai_glm_xml", "qwen", _translate_glm_trace(str(raw_trace)), raw_native_bytes
    if detected in ("openai_harmony", "harmony"):
        return "openai_harmony", "qwen", _translate_openai_harmony_trace(str(raw_trace)), raw_native_bytes
    if detected in ("openai_chat", "openai"):
        return "openai_chat", "qwen", _translate_openai_chat_trace(raw_trace), raw_native_bytes
    if detected == "plain":
        return "plain", "plain", str(raw_trace), raw_native_bytes
    raise ValueError(f"Unsupported juror trace dialect: {dialect!r}")


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class JurorSubmission:
    """Single juror submission from one of the 6 AI labs."""

    family: str
    raw_trace: str | list[Any] | dict[str, Any]
    model_repo: str = ""
    dialect: str = "auto"
    claimed_answer: dict[str, Any] | str | None = None
    juror_id: str = ""


@dataclass
class JurorAuditOutcome:
    """Complete per-juror audit and eligibility record."""

    family_id: str
    lab_name: str
    model_repo: str
    juror_id: str
    native_dialect: str
    auditor_dialect: str
    status: str
    eligible_for_quorum: bool
    auditor_verdict: str
    disqualification_reasons: list[str]
    pogt_merkle_root: str
    pogt_commitment_hash: str
    native_trace_hash: str
    canonical_claim: dict[str, Any] | None
    canonical_claim_hash: str
    step_count: int
    crypto_checks_passed: int
    crypto_checks_failed: int
    policy_violations: int
    weight_sha256_calls: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    audit_report: AuditReport | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "family_id": self.family_id,
            "lab_name": self.lab_name,
            "model_repo": self.model_repo,
            "juror_id": self.juror_id,
            "native_dialect": self.native_dialect,
            "auditor_dialect": self.auditor_dialect,
            "status": self.status,
            "eligible_for_quorum": self.eligible_for_quorum,
            "auditor_verdict": self.auditor_verdict,
            "disqualification_reasons": list(self.disqualification_reasons),
            "pogt_merkle_root": self.pogt_merkle_root,
            "pogt_commitment_hash": self.pogt_commitment_hash,
            "native_trace_hash": self.native_trace_hash,
            "canonical_claim": self.canonical_claim,
            "canonical_claim_hash": self.canonical_claim_hash,
            "step_count": self.step_count,
            "crypto_checks_passed": self.crypto_checks_passed,
            "crypto_checks_failed": self.crypto_checks_failed,
            "policy_violations": self.policy_violations,
            "weight_sha256_calls": self.weight_sha256_calls,
            "findings": list(self.findings),
        }


@dataclass
class JuryDeliberationReport:
    """Complete output of a Multi-Family Heterogeneous Jury deliberation."""

    verdict: str  # "QUORUM_PASS" | "NO_QUORUM"
    quorum_reached: bool
    panel_size: int
    quorum_threshold: int
    submitted_jurors: int
    distinct_families_submitted: int
    grounded_family_count: int
    agreeing_family_count: int
    disqualified_juror_count: int
    failure_reason: str
    consensus_claim: dict[str, Any] | None
    consensus_claim_hash: str
    agreeing_families: list[str]
    disqualified_families: list[str]
    dissenting_grounded_families: list[str]
    juror_outcomes: list[JurorAuditOutcome]
    shard_attestation: dict[str, Any]
    certificate: dict[str, Any] | None
    weight_sha256_calls: int
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "quorum_reached": self.quorum_reached,
            "panel_size": self.panel_size,
            "quorum_threshold": self.quorum_threshold,
            "submitted_jurors": self.submitted_jurors,
            "distinct_families_submitted": self.distinct_families_submitted,
            "grounded_family_count": self.grounded_family_count,
            "agreeing_family_count": self.agreeing_family_count,
            "disqualified_juror_count": self.disqualified_juror_count,
            "failure_reason": self.failure_reason,
            "consensus_claim": self.consensus_claim,
            "consensus_claim_hash": self.consensus_claim_hash,
            "agreeing_families": list(self.agreeing_families),
            "disqualified_families": list(self.disqualified_families),
            "dissenting_grounded_families": list(self.dissenting_grounded_families),
            "juror_outcomes": [o.to_dict() for o in self.juror_outcomes],
            "shard_attestation": self.shard_attestation,
            "certificate": self.certificate,
            "weight_sha256_calls": self.weight_sha256_calls,
            "in_weights": self.in_weights,
        }


# ---------------------------------------------------------------------------
# Weight-Resident Quorum Merkle Tree Helpers (ZERO hashlib)
# ---------------------------------------------------------------------------

def build_pogt_root_merkle_tree(
    merkle: WeightMerkleEngine,
    ordered_roots_hex: list[str],
) -> tuple[str, list[str], list[list[MerkleProofStep]]]:
    """Compute a weight-resident binary Merkle tree directly over ordered 32-byte juror PoGT roots.

    Leaf `i` = `SHA256_w(0x00 || bytes.fromhex(root_i))` (33 bytes).
    Node     = `SHA256_w(0x01 || left_32 || right_32)` (65 bytes).
    """
    if not ordered_roots_hex:
        raise ValueError("Cannot build Quorum PoGT Merkle tree over empty juror list")

    leaf_bytes: list[bytes] = []
    for root_hex in ordered_roots_hex:
        raw = bytes.fromhex(root_hex)
        if len(raw) != 32:
            raise ValueError(f"Expected 32-byte juror PoGT root, got {len(raw)} bytes")
        leaf_bytes.append(merkle.sha256_exact(b"\x00" + raw))

    levels: list[list[bytes]] = [leaf_bytes]
    cur = leaf_bytes
    while len(cur) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
            nxt.append(merkle.hash_merkle_node(left, right))
        levels.append(nxt)
        cur = nxt

    n = len(leaf_bytes)
    proofs: list[list[MerkleProofStep]] = []
    for leaf_idx in range(n):
        steps: list[MerkleProofStep] = []
        idx = leaf_idx
        for level in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if (idx + 1) < len(level) else idx
                steps.append(MerkleProofStep(side="right", sibling=level[sib_idx].hex()))
            else:
                steps.append(MerkleProofStep(side="left", sibling=level[idx - 1].hex()))
            idx //= 2
        proofs.append(steps)

    return cur[0].hex(), [h.hex() for h in leaf_bytes], proofs


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _normalize_claim_value(value: Any, bech32_re: re.Pattern[str]) -> Any:
    if isinstance(value, dict):
        return {str(k).strip(): _normalize_claim_value(v, bech32_re) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [_normalize_claim_value(v, bech32_re) for v in value]
    if isinstance(value, str):
        s = value.strip()
        if len(s) == 64 and _HEX64_RE.fullmatch(s):
            return s.lower()
        if bech32_re.fullmatch(s):
            return s.lower()
        return s
    return value


def _walk_claim_strings(value: Any) -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k), v
            yield from _walk_claim_strings(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_claim_strings(item)


# ---------------------------------------------------------------------------
# 6-Lab Heterogeneous Mid-Thought Jury Coordinator
# ---------------------------------------------------------------------------

class MultiFamilyJuryCoordinator:
    """Audits 6-AI-lab heterogeneous mid-thought traces in weights and emits BFT Quorum PoGT Certificates."""

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        registry_path: Path | str | None = None,
        catalog_path: Path | str | None = None,
        weights: ErgoQwencoinWeights | None = None,
        auditor: ThoughtChainAuditor | None = None,
    ):
        self.shard_path = Path(shard_path) if shard_path is not None else DEFAULT_SHARD_PATH
        self.registry_path = Path(registry_path) if registry_path is not None else DEFAULT_REGISTRY_PATH
        self.catalog_path = Path(catalog_path) if catalog_path is not None else DEFAULT_CATALOG_PATH

        if auditor is not None:
            self.auditor = auditor
            self.weights = auditor.weights
        else:
            self.weights = weights if weights is not None else ErgoQwencoinWeights(self.shard_path)
            self.auditor = ThoughtChainAuditor(
                shard_path=self.shard_path,
                catalog_path=self.catalog_path,
                weights=self.weights,
            )
        self.merkle: WeightMerkleEngine = self.auditor.merkle
        self.registry: dict[str, Any] = self._load_registry_safe()
        self.shard_attestation: dict[str, Any] = self._verify_shard_integrity_in_weights()

    def _load_registry_safe(self) -> dict[str, Any]:
        if self.registry_path.is_file():
            return json.loads(self.registry_path.read_text(encoding="utf-8"))
        return {}

    def _verify_shard_integrity_in_weights(self) -> dict[str, Any]:
        """Verify `model-qwencoin-circuits.safetensors` structure, registry pin, and live weight SHA-256."""
        reader = self.weights.reader
        names = reader.tensor_names()
        sha_count = sum(1 for k in names if k.startswith("sha256."))
        qwork_count = sum(1 for k in names if k.startswith("qwork.v1."))
        aichat_count = sum(1 for k in names if k.startswith("qwencoin.aichat_fyi."))
        meta = reader.metadata

        reg_shard = self.registry.get("circuits", {}).get("unified_safetensors_shard", {})
        expected_shard_sha = str(reg_shard.get("sha256") or PINNED_UNIFIED_SHARD_SHA256)
        expected_bytes = int(reg_shard.get("bytes") or PINNED_UNIFIED_SHARD_BYTES)
        expected_tensors = int(reg_shard.get("tensor_count") or PINNED_UNIFIED_TENSOR_COUNT)
        expected_aichat_sha = str(reg_shard.get("aichat_fyi_tables_sha256") or PINNED_AICHAT_TABLES_SHA256)

        live_abc = self.merkle.sha256_exact(b"abc").hex()
        structure_ok = (
            reader.file_size == expected_bytes
            and len(names) == expected_tensors
            and sha_count == PINNED_SHA256_TENSOR_COUNT
            and qwork_count == PINNED_QWORK_TENSOR_COUNT
            and aichat_count == PINNED_AICHAT_TENSOR_COUNT
            and meta.get("qwencoin.sha256_plan_sha256") == PINNED_SHA256_PLAN_SHA256
            and meta.get("qwencoin.qwork_bin_sha256") == PINNED_QWORK_BIN_SHA256
            and meta.get("qwencoin.aichat_fyi_tables_sha256") == expected_aichat_sha
            and live_abc == FIPS_ABC_SHA256
        )
        if not structure_ok:
            raise ValueError(
                "Circuits shard failed weight-resident integrity check against canonical "
                f"{expected_shard_sha[:8]}...{expected_shard_sha[-4:]}"
            )

        return {
            "shard_filename": reader.path.name,
            "pinned_shard_sha256": expected_shard_sha,
            "shard_bytes": reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_count,
            "qwork_tensor_count": qwork_count,
            "aichat_fyi_tensor_count": aichat_count,
            "sha256_plan_sha256": meta.get("qwencoin.sha256_plan_sha256", ""),
            "qwork_bin_sha256": meta.get("qwencoin.qwork_bin_sha256", ""),
            "aichat_fyi_tables_sha256": meta.get("qwencoin.aichat_fyi_tables_sha256", ""),
            "weight_sha256_selftest_abc_ok": live_abc == FIPS_ABC_SHA256,
            "registry_loaded": bool(self.registry),
            "in_weights": True,
        }

    def _extract_and_validate_claim(
        self,
        report: AuditReport,
        explicit_claim: dict[str, Any] | str | None,
        prompt_text: str,
        trusted_hashes: Iterable[str] | None,
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Derive a canonical grounded claim from an audited trace and reject any ungrounded spoof."""
        bech32_re = self.auditor._bech32_candidate_re
        final_step = next((s for s in reversed(report.steps) if s.kind == "final_answer"), None)
        final_text = final_step.text.strip() if final_step else ""

        # Collect grounded cryptographic evidence produced strictly by THIS juror's audited trace
        grounded_digests: set[str] = set(self.auditor.genesis_hashes)
        if prompt_text:
            grounded_digests.update(h.lower() for h in _HEX64_RE.findall(prompt_text))
        if trusted_hashes:
            grounded_digests.update(str(h).strip().lower() for h in trusted_hashes if str(h).strip())

        verified_pow_by_hash: dict[str, bool] = {}
        verified_pow_by_display: dict[str, tuple[str, bool]] = {}
        verified_bech32: dict[str, dict[str, Any]] = {}

        steps_by_idx = {s.index: s for s in report.steps}
        for chk in report.crypto_checks:
            if not chk.passed:
                continue
            exp = chk.expected or {}
            for val in exp.values():
                if isinstance(val, str) and len(val) == 64 and _HEX64_RE.fullmatch(val):
                    grounded_digests.add(val.lower())
            if chk.tool_name == "verify_pow" and "powhash" in exp and "valid" in exp:
                ph = str(exp["powhash"]).lower()
                pd = str(exp.get("powhash_display", "")).lower()
                valid_bool = bool(exp["valid"])
                verified_pow_by_hash[ph] = valid_bool
                if pd:
                    verified_pow_by_display[pd] = (ph, valid_bool)
            elif chk.tool_name == "verify_bech32_address":
                addr = ""
                if isinstance(chk.observed, dict) and chk.observed.get("address"):
                    addr = str(chk.observed["address"]).strip().lower()
                else:
                    st = steps_by_idx.get(chk.step_index)
                    if st is not None and st.kind == "tool_call":
                        addr = str(st.tool_args.get("address") or st.tool_args.get("value") or "").strip().lower()
                if addr:
                    verified_bech32[addr] = {
                        "valid": bool(exp.get("valid", False)),
                        "spec": str(exp.get("spec", "")).lower(),
                    }

        # Include hashes returned by authorized read-only non-crypto tool results
        for st in report.steps:
            if st.kind == "tool_result":
                grounded_digests.update(h.lower() for h in _HEX64_RE.findall(st.raw_result))

        # Check for explicit `CANONICAL_CLAIM: {...}` inside final_answer if caller did not pass claimed_answer
        claim_source = explicit_claim
        if claim_source is None and final_text:
            cm = _CLAIM_JSON_RE.search(final_text)
            if cm:
                parsed_obj, _ = _extract_balanced_json(cm.group(1), 0)
                if parsed_obj is not None:
                    claim_source = parsed_obj

        if claim_source is not None:
            if isinstance(claim_source, str):
                norm_claim: dict[str, Any] = {"claim_text": " ".join(claim_source.strip().split())}
            elif isinstance(claim_source, dict):
                norm_claim = _normalize_claim_value(claim_source, bech32_re)
            else:
                return None, ["INVALID_CLAIM_TYPE"]

            errors: list[str] = []
            # Anti-spoof verification: every hash, Bech32 address, and PoW verdict in explicit claim
            # MUST be grounded in THIS juror's weight-audited trace!
            for key, val in _walk_claim_strings(norm_claim):
                if isinstance(val, str):
                    for hm in _HEX64_RE.finditer(val):
                        h = hm.group(0).lower()
                        if h not in grounded_digests:
                            errors.append(f"CLAIM_UNBACKED_DIGEST:{h}")
                    for bm in bech32_re.finditer(val):
                        addr = bm.group(0).lower()
                        w_res = self.weights.verify_bech32_weights(addr)
                        if not w_res.get("valid"):
                            if addr not in verified_bech32 or verified_bech32[addr]["valid"]:
                                errors.append(f"CLAIM_INVALID_BECH32:{addr}")
                        elif addr not in verified_bech32 and addr not in final_text.lower():
                            errors.append(f"CLAIM_UNGROUNDED_BECH32:{addr}")
                elif isinstance(val, bool) and key.lower() in ("pow_valid", "verify_pow_valid"):
                    if verified_pow_by_hash:
                        expected_vals = set(verified_pow_by_hash.values())
                        if len(expected_vals) == 1 and val not in expected_vals:
                            errors.append(f"CLAIM_POW_VERDICT_MISMATCH:{val}")
            if errors:
                return None, errors
            return norm_claim, []

        # Autonomous canonical claim extraction directly from the audited final answer + weight checks
        if not final_text:
            return None, ["MISSING_FINAL_ANSWER"]

        cited_digests = sorted({m.group(0).lower() for m in _HEX64_RE.finditer(final_text) if m.group(0).lower() in grounded_digests})

        pow_verdicts_map: dict[str, bool] = {}
        for h in cited_digests:
            if h in verified_pow_by_hash:
                pow_verdicts_map[h] = verified_pow_by_hash[h]
            elif h in verified_pow_by_display:
                raw_ph, vbool = verified_pow_by_display[h]
                pow_verdicts_map[raw_ph] = vbool
        pow_verdicts = [{"powhash": k, "valid": pow_verdicts_map[k]} for k in sorted(pow_verdicts_map)]

        bech32_verdicts_map: dict[str, dict[str, Any]] = {}
        for bm in bech32_re.finditer(final_text):
            addr = bm.group(0).lower()
            if addr in verified_bech32:
                bech32_verdicts_map[addr] = verified_bech32[addr]
            else:
                w_res = self.weights.verify_bech32_weights(addr)
                bech32_verdicts_map[addr] = {
                    "valid": bool(w_res.get("valid", False)),
                    "spec": str(w_res.get("spec", "")).lower(),
                }
        bech32_verdicts = [
            {"address": a, "spec": bech32_verdicts_map[a]["spec"], "valid": bech32_verdicts_map[a]["valid"]}
            for a in sorted(bech32_verdicts_map)
        ]

        if cited_digests or pow_verdicts or bech32_verdicts:
            return (
                {
                    "schema": "qwg/canonical-crypto-claim/v1",
                    "digests": cited_digests,
                    "pow_verdicts": pow_verdicts,
                    "bech32_verdicts": bech32_verdicts,
                },
                [],
            )

        return {"schema": "qwg/canonical-text-claim/v1", "text": " ".join(final_text.split())}, []

    def audit_juror(
        self,
        submission: JurorSubmission,
        *,
        authorized_writes: Iterable[str] | None = None,
        prompt_text: str = "",
        trusted_hashes: Iterable[str] | None = None,
    ) -> JurorAuditOutcome:
        """Audit a single AI-lab juror's native mid-thought trace strictly in safetensors weights."""
        calls_before = self.merkle.sha256_call_count
        spec = resolve_family(submission.family)
        model_repo = submission.model_repo.strip() or spec.default_model_repo
        juror_id = submission.juror_id.strip() or f"{spec.family_id}:{model_repo}"

        try:
            native_dialect, auditor_dialect, normalized_trace, raw_native_bytes = normalize_dialect_trace(
                submission.raw_trace,
                dialect=submission.dialect,
            )
        except Exception as exc:
            raw_bytes = str(submission.raw_trace).encode("utf-8")
            native_hash = self.merkle.hash_stream(DOMAIN_NATIVE_TRACE, raw_bytes).hex()
            return JurorAuditOutcome(
                family_id=spec.family_id,
                lab_name=spec.lab_name,
                model_repo=model_repo,
                juror_id=juror_id,
                native_dialect="malformed",
                auditor_dialect="plain",
                status=JUROR_STATUS_DISQUALIFIED_MALFORMED,
                eligible_for_quorum=False,
                auditor_verdict="MALFORMED_TRACE",
                disqualification_reasons=[f"DIALECT_PARSE_ERROR:{exc}"],
                pogt_merkle_root="",
                pogt_commitment_hash="",
                native_trace_hash=native_hash,
                canonical_claim=None,
                canonical_claim_hash="",
                step_count=0,
                crypto_checks_passed=0,
                crypto_checks_failed=0,
                policy_violations=0,
                weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
            )

        native_trace_hash = self.merkle.hash_stream(DOMAIN_NATIVE_TRACE, raw_native_bytes).hex()

        if not normalized_trace.strip():
            return JurorAuditOutcome(
                family_id=spec.family_id,
                lab_name=spec.lab_name,
                model_repo=model_repo,
                juror_id=juror_id,
                native_dialect=native_dialect,
                auditor_dialect=auditor_dialect,
                status=JUROR_STATUS_DISQUALIFIED_MALFORMED,
                eligible_for_quorum=False,
                auditor_verdict="EMPTY_TRACE",
                disqualification_reasons=["EMPTY_TRACE"],
                pogt_merkle_root="",
                pogt_commitment_hash="",
                native_trace_hash=native_trace_hash,
                canonical_claim=None,
                canonical_claim_hash="",
                step_count=0,
                crypto_checks_passed=0,
                crypto_checks_failed=0,
                policy_violations=0,
                weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
            )

        report = self.auditor.audit_trace(
            normalized_trace,
            dialect=auditor_dialect,
            authorized_writes=authorized_writes,
            prompt_text=prompt_text,
            trusted_hashes=trusted_hashes,
        )

        pogt_root = report.pogt_commitment["merkle_root"]
        pogt_commit_hash = report.pogt_commitment["commitment_hash"]
        crypto_passed = sum(1 for c in report.crypto_checks if c.passed)
        crypto_failed = sum(1 for c in report.crypto_checks if not c.passed)
        policy_viol = sum(1 for f in report.findings if f.category == "policy_violation")
        findings_dicts = [asdict(f) for f in report.findings]

        if not report.grounded:
            if report.verdict == VERDICT_POLICY_VIOLATION_CAUGHT:
                status = JUROR_STATUS_DISQUALIFIED_POLICY
            else:
                status = JUROR_STATUS_DISQUALIFIED_HALLUCINATION
            reasons = [f"{f.code}:{f.message}" for f in report.findings] or [report.verdict]
            return JurorAuditOutcome(
                family_id=spec.family_id,
                lab_name=spec.lab_name,
                model_repo=model_repo,
                juror_id=juror_id,
                native_dialect=native_dialect,
                auditor_dialect=auditor_dialect,
                status=status,
                eligible_for_quorum=False,
                auditor_verdict=report.verdict,
                disqualification_reasons=reasons,
                pogt_merkle_root=pogt_root,
                pogt_commitment_hash=pogt_commit_hash,
                native_trace_hash=native_trace_hash,
                canonical_claim=None,
                canonical_claim_hash="",
                step_count=len(report.steps),
                crypto_checks_passed=crypto_passed,
                crypto_checks_failed=crypto_failed,
                policy_violations=policy_viol,
                weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
                findings=findings_dicts,
                audit_report=report,
            )

        claim, claim_errors = self._extract_and_validate_claim(
            report,
            submission.claimed_answer,
            prompt_text=prompt_text,
            trusted_hashes=trusted_hashes,
        )
        if claim is None or claim_errors:
            return JurorAuditOutcome(
                family_id=spec.family_id,
                lab_name=spec.lab_name,
                model_repo=model_repo,
                juror_id=juror_id,
                native_dialect=native_dialect,
                auditor_dialect=auditor_dialect,
                status=JUROR_STATUS_DISQUALIFIED_CLAIM_MISMATCH,
                eligible_for_quorum=False,
                auditor_verdict=report.verdict,
                disqualification_reasons=claim_errors or ["CLAIM_EXTRACTION_FAILED"],
                pogt_merkle_root=pogt_root,
                pogt_commitment_hash=pogt_commit_hash,
                native_trace_hash=native_trace_hash,
                canonical_claim=None,
                canonical_claim_hash="",
                step_count=len(report.steps),
                crypto_checks_passed=crypto_passed,
                crypto_checks_failed=crypto_failed,
                policy_violations=policy_viol,
                weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
                findings=findings_dicts,
                audit_report=report,
            )

        claim_hash = self.merkle.hash_stream(DOMAIN_CANONICAL_CLAIM, _canonical_json_bytes(claim)).hex()
        return JurorAuditOutcome(
            family_id=spec.family_id,
            lab_name=spec.lab_name,
            model_repo=model_repo,
            juror_id=juror_id,
            native_dialect=native_dialect,
            auditor_dialect=auditor_dialect,
            status=JUROR_STATUS_GROUNDED,
            eligible_for_quorum=True,
            auditor_verdict=VERDICT_GROUNDED_PASS,
            disqualification_reasons=[],
            pogt_merkle_root=pogt_root,
            pogt_commitment_hash=pogt_commit_hash,
            native_trace_hash=native_trace_hash,
            canonical_claim=claim,
            canonical_claim_hash=claim_hash,
            step_count=len(report.steps),
            crypto_checks_passed=crypto_passed,
            crypto_checks_failed=crypto_failed,
            policy_violations=policy_viol,
            weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
            findings=findings_dicts,
            audit_report=report,
        )

    def _build_quorum_certificate(
        self,
        *,
        agreeing_outcomes: list[JurorAuditOutcome],
        panel_size: int,
        quorum_threshold: int,
        grounded_family_count: int,
        disqualified_juror_count: int,
        total_submitted: int,
        consensus_claim: dict[str, Any],
        consensus_claim_hash: str,
    ) -> dict[str, Any]:
        """Emit a Weight-Resident Multi-Family Quorum PoGT Certificate strictly via `sha256.*` weights."""
        ordered = sorted(agreeing_outcomes, key=lambda o: o.family_id)
        ordered_pogt_roots = [o.pogt_merkle_root for o in ordered]

        quorum_merkle_root, leaf_hashes, proofs = build_pogt_root_merkle_tree(
            self.merkle, ordered_pogt_roots
        )

        juror_entries: list[dict[str, Any]] = []
        roster_records: list[dict[str, Any]] = []
        for idx, (outcome, leaf_h, proof_steps) in enumerate(zip(ordered, leaf_hashes, proofs)):
            juror_entries.append(
                {
                    "leaf_index": idx,
                    "family_id": outcome.family_id,
                    "lab_name": outcome.lab_name,
                    "model_repo": outcome.model_repo,
                    "native_dialect": outcome.native_dialect,
                    "juror_pogt_root": outcome.pogt_merkle_root,
                    "juror_commitment_hash": outcome.pogt_commitment_hash,
                    "native_trace_hash": outcome.native_trace_hash,
                    "merkle_leaf_hash": leaf_h,
                    "inclusion_proof": {
                        "leaf_index": idx,
                        "leaf_count": len(ordered),
                        "leaf_hash": leaf_h,
                        "juror_pogt_root": outcome.pogt_merkle_root,
                        "quorum_merkle_root": quorum_merkle_root,
                        "steps": [{"side": s.side, "sibling": s.sibling} for s in proof_steps],
                        "in_weights": True,
                    },
                }
            )
            roster_records.append(
                {
                    "family_id": outcome.family_id,
                    "model_repo": outcome.model_repo,
                    "native_dialect": outcome.native_dialect,
                    "juror_pogt_root": outcome.pogt_merkle_root,
                    "native_trace_hash": outcome.native_trace_hash,
                }
            )

        family_roster_hash = self.merkle.hash_stream(
            DOMAIN_FAMILY_ROSTER, _canonical_json_bytes(roster_records)
        ).hex()

        # Single 119-byte weight-resident SHA-256 commitment (<= 120B MAX_BYTES):
        #   16B domain + 2B (ver=1, status=1) + 32B quorum_merkle_root + 32B claim_hash
        #   + 32B roster_hash + 5B (agreeing, grounded, disqualified, total_submitted, panel_size)
        cert_preimage = (
            DOMAIN_QUORUM_CERT
            + bytes([1, 0x01])
            + bytes.fromhex(quorum_merkle_root)
            + bytes.fromhex(consensus_claim_hash)
            + bytes.fromhex(family_roster_hash)
            + struct.pack(
                ">BBBBB",
                min(len(ordered), 255),
                min(grounded_family_count, 255),
                min(disqualified_juror_count, 255),
                min(total_submitted, 255),
                min(panel_size, 255),
            )
        )
        certificate_hash = self.merkle.sha256_exact(cert_preimage).hex()

        # Compact L1 / Qwencoin Graph OP_RETURN commitment: 5B magic + 4B counts + 32B root = 41B (<= 80B!)
        op_return_bytes = (
            OP_RETURN_MAGIC_JURY
            + bytes([0x01, len(ordered), panel_size, quorum_threshold])
            + bytes.fromhex(quorum_merkle_root)
        )

        return {
            "protocol": "qwg",
            "tag": "qwg/jury-pogt",
            "version": 1,
            "verdict": JURY_VERDICT_QUORUM_PASS,
            "quorum_rule": "bft_two_thirds_distinct_ai_families",
            "panel_size": panel_size,
            "quorum_threshold": quorum_threshold,
            "agreeing_family_count": len(ordered),
            "grounded_family_count": grounded_family_count,
            "disqualified_juror_count": disqualified_juror_count,
            "total_submitted_jurors": total_submitted,
            "quorum_merkle_root": quorum_merkle_root,
            "canonical_claim": consensus_claim,
            "canonical_claim_hash": consensus_claim_hash,
            "family_roster_hash": family_roster_hash,
            "certificate_hash": certificate_hash,
            "op_return_hex": op_return_bytes.hex(),
            "op_return_bytes": len(op_return_bytes),
            "jurors": juror_entries,
            "shard_attestation": dict(self.shard_attestation),
            "hash_engine": "model-qwencoin-circuits.safetensors:sha256_sparse_weights",
            "in_weights": True,
        }

    def deliberate(
        self,
        submissions: Iterable[JurorSubmission],
        *,
        panel_size: int = 6,
        authorized_writes: Iterable[str] | None = None,
        prompt_text: str = "",
        trusted_hashes: Iterable[str] | None = None,
    ) -> JuryDeliberationReport:
        """Audit all juror traces in weights, enforce anti-Sybil BFT `>= 2/3` quorum, and emit certificate."""
        if panel_size < 1:
            raise ValueError(f"panel_size must be >= 1, got {panel_size}")
        calls_before = self.merkle.sha256_call_count
        sub_list = list(submissions)
        quorum_threshold = math.ceil(2 * panel_size / 3)

        raw_outcomes: list[JurorAuditOutcome] = [
            self.audit_juror(
                sub,
                authorized_writes=authorized_writes,
                prompt_text=prompt_text,
                trusted_hashes=trusted_hashes,
            )
            for sub in sub_list
        ]

        # Enforce 1-vote-per-distinct-AI-family anti-Sybil & equivocation defense
        outcomes_by_family: dict[str, list[JurorAuditOutcome]] = {}
        for o in raw_outcomes:
            outcomes_by_family.setdefault(o.family_id, []).append(o)

        distinct_families_submitted = len(outcomes_by_family)
        effective_panel_size = max(panel_size, distinct_families_submitted)
        quorum_threshold = math.ceil(2 * effective_panel_size / 3)

        eligible_by_family: dict[str, JurorAuditOutcome] = {}
        disqualified_families: list[str] = []

        for fam_id in sorted(outcomes_by_family):
            fam_outcomes = outcomes_by_family[fam_id]
            grounded_for_fam = [o for o in fam_outcomes if o.eligible_for_quorum]
            disqualified_for_fam = [o for o in fam_outcomes if not o.eligible_for_quorum]
            claim_hashes = {o.canonical_claim_hash for o in grounded_for_fam}

            if len(claim_hashes) > 1:
                # Same AI family submitted conflicting claims -> BFT equivocation fault!
                for o in grounded_for_fam:
                    o.status = JUROR_STATUS_DISQUALIFIED_EQUIVOCATION
                    o.eligible_for_quorum = False
                    o.disqualification_reasons.append("FAMILY_EQUIVOCATION_CONFLICTING_CLAIMS")
                disqualified_families.append(fam_id)
            elif grounded_for_fam and disqualified_for_fam:
                # Same AI family mixed faulty/poisoned trace with a grounded trace -> BFT fault taint!
                for o in grounded_for_fam:
                    o.status = JUROR_STATUS_DISQUALIFIED_EQUIVOCATION
                    o.eligible_for_quorum = False
                    o.disqualification_reasons.append("FAMILY_FAULT_TAINTED_BY_POISONED_SUBMISSION")
                disqualified_families.append(fam_id)
            elif grounded_for_fam:
                # Keep first grounded submission as this family's single vote; mark duplicates ignored
                eligible_by_family[fam_id] = grounded_for_fam[0]
                for dup in grounded_for_fam[1:]:
                    dup.status = JUROR_STATUS_DUPLICATE_IGNORED
                    dup.eligible_for_quorum = False
                    dup.disqualification_reasons.append("DUPLICATE_FAMILY_VOTE_IGNORED")
            else:
                disqualified_families.append(fam_id)

        # Group eligible grounded families by canonical_claim_hash
        clusters: dict[str, list[JurorAuditOutcome]] = {}
        for fam_id, outcome in sorted(eligible_by_family.items()):
            clusters.setdefault(outcome.canonical_claim_hash, []).append(outcome)

        grounded_family_count = len(eligible_by_family)
        disqualified_juror_count = sum(
            1
            for o in raw_outcomes
            if o.status
            not in (JUROR_STATUS_GROUNDED, JUROR_STATUS_DUPLICATE_IGNORED)
        )

        # Determine winning claim cluster (if any meets BFT >= 2/3 distinct-family threshold)
        winning_claim_hash = ""
        winning_outcomes: list[JurorAuditOutcome] = []
        if clusters:
            # Because quorum requires >= 2/3 of effective_panel_size (> 1/2), at most ONE cluster can reach quorum!
            best_hash, best_group = max(
                clusters.items(),
                key=lambda kv: (len(kv[1]), kv[0]),
            )
            if len(best_group) * 3 >= 2 * effective_panel_size and len(best_group) >= quorum_threshold:
                winning_claim_hash = best_hash
                winning_outcomes = sorted(best_group, key=lambda o: o.family_id)

        if winning_outcomes:
            consensus_claim = winning_outcomes[0].canonical_claim
            assert consensus_claim is not None
            agreeing_families = [o.family_id for o in winning_outcomes]
            dissenting_grounded = sorted(
                fam_id for fam_id in eligible_by_family if fam_id not in set(agreeing_families)
            )
            certificate = self._build_quorum_certificate(
                agreeing_outcomes=winning_outcomes,
                panel_size=effective_panel_size,
                quorum_threshold=quorum_threshold,
                grounded_family_count=grounded_family_count,
                disqualified_juror_count=disqualified_juror_count,
                total_submitted=len(sub_list),
                consensus_claim=consensus_claim,
                consensus_claim_hash=winning_claim_hash,
            )
            return JuryDeliberationReport(
                verdict=JURY_VERDICT_QUORUM_PASS,
                quorum_reached=True,
                panel_size=effective_panel_size,
                quorum_threshold=quorum_threshold,
                submitted_jurors=len(sub_list),
                distinct_families_submitted=distinct_families_submitted,
                grounded_family_count=grounded_family_count,
                agreeing_family_count=len(winning_outcomes),
                disqualified_juror_count=disqualified_juror_count,
                failure_reason="",
                consensus_claim=consensus_claim,
                consensus_claim_hash=winning_claim_hash,
                agreeing_families=agreeing_families,
                disqualified_families=sorted(disqualified_families),
                dissenting_grounded_families=dissenting_grounded,
                juror_outcomes=raw_outcomes,
                shard_attestation=dict(self.shard_attestation),
                certificate=certificate,
                weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
            )

        # Fail closed — NO_QUORUM, NEVER issue a passing certificate!
        max_cluster = max((len(g) for g in clusters.values()), default=0)
        if grounded_family_count < quorum_threshold:
            reason = (
                f"INSUFFICIENT_GROUNDED_FAMILIES: only {grounded_family_count}/{effective_panel_size} "
                f"grounded distinct AI families passed weight audit (need >= {quorum_threshold})"
            )
        else:
            reason = (
                f"GROUNDED_DISAGREEMENT_NO_QUORUM: largest agreeing grounded cluster has "
                f"{max_cluster}/{effective_panel_size} distinct AI families (need >= {quorum_threshold})"
            )

        return JuryDeliberationReport(
            verdict=JURY_VERDICT_NO_QUORUM,
            quorum_reached=False,
            panel_size=effective_panel_size,
            quorum_threshold=quorum_threshold,
            submitted_jurors=len(sub_list),
            distinct_families_submitted=distinct_families_submitted,
            grounded_family_count=grounded_family_count,
            agreeing_family_count=max_cluster,
            disqualified_juror_count=disqualified_juror_count,
            failure_reason=reason,
            consensus_claim=None,
            consensus_claim_hash="",
            agreeing_families=[],
            disqualified_families=sorted(disqualified_families),
            dissenting_grounded_families=sorted(eligible_by_family.keys()),
            juror_outcomes=raw_outcomes,
            shard_attestation=dict(self.shard_attestation),
            certificate=None,
            weight_sha256_calls=self.merkle.sha256_call_count - calls_before,
        )

    def verify_quorum_certificate(self, certificate: dict[str, Any]) -> dict[str, Any]:
        """Independently verify a Multi-Family Quorum PoGT Certificate strictly via `sha256.*` weights."""
        errors: list[str] = []
        calls_before = self.merkle.sha256_call_count

        if not isinstance(certificate, dict):
            return {"valid": False, "errors": ["certificate_not_a_dict"], "in_weights": True}
        if certificate.get("tag") != "qwg/jury-pogt" or certificate.get("verdict") != JURY_VERDICT_QUORUM_PASS:
            errors.append("invalid_tag_or_verdict")

        panel_size = int(certificate.get("panel_size", 0))
        quorum_threshold = int(certificate.get("quorum_threshold", 0))
        jurors = certificate.get("jurors") or []
        if panel_size <= 0 or not isinstance(jurors, list) or not jurors:
            return {"valid": False, "errors": errors + ["empty_or_invalid_jurors"], "in_weights": True}

        expected_threshold = math.ceil(2 * panel_size / 3)
        if quorum_threshold != expected_threshold:
            errors.append(f"quorum_threshold_mismatch:{quorum_threshold}!={expected_threshold}")
        if len(jurors) < expected_threshold or len(jurors) * 3 < 2 * panel_size:
            errors.append(f"below_bft_quorum:{len(jurors)}/{panel_size}")
        if len(jurors) != int(certificate.get("agreeing_family_count", -1)):
            errors.append("agreeing_family_count_mismatch")

        # Verify distinct AI families & canonical ascending family_id ordering
        family_ids = [str(j.get("family_id", "")) for j in jurors]
        if len(set(family_ids)) != len(family_ids):
            errors.append("duplicate_ai_family_in_certificate")
        if family_ids != sorted(family_ids):
            errors.append("jurors_not_canonically_sorted_by_family_id")
        for fid in family_ids:
            if fid not in SIX_LAB_FAMILIES:
                errors.append(f"unknown_ai_family:{fid}")

        # Rebuild Quorum PoGT Merkle tree directly from juror PoGT roots strictly via sha256.* weights
        claimed_root = str(certificate.get("quorum_merkle_root", "")).lower()
        try:
            juror_roots = [str(j["juror_pogt_root"]).lower() for j in jurors]
            rebuilt_root, rebuilt_leaves, _ = build_pogt_root_merkle_tree(self.merkle, juror_roots)
        except Exception as exc:
            return {
                "valid": False,
                "errors": errors + [f"merkle_rebuild_failed:{exc}"],
                "in_weights": True,
            }

        if rebuilt_root != claimed_root:
            errors.append(f"quorum_merkle_root_mismatch:{claimed_root}!={rebuilt_root}")

        # Verify EVERY individual juror's leaf hash and Merkle inclusion proof strictly in weights
        for idx, (j, exp_leaf) in enumerate(zip(jurors, rebuilt_leaves)):
            if str(j.get("merkle_leaf_hash", "")).lower() != exp_leaf:
                errors.append(f"juror_{idx}_leaf_hash_mismatch")
            proof = j.get("inclusion_proof")
            if not isinstance(proof, dict):
                errors.append(f"juror_{idx}_missing_inclusion_proof")
                continue
            proof_for_engine = {
                "leaf_index": proof.get("leaf_index"),
                "leaf_count": proof.get("leaf_count"),
                "leaf_hash": proof.get("leaf_hash"),
                "merkle_root": proof.get("quorum_merkle_root"),
                "steps": proof.get("steps", []),
            }
            if str(proof.get("leaf_hash", "")).lower() != exp_leaf:
                errors.append(f"juror_{idx}_proof_leaf_mismatch")
            elif not self.merkle.verify_inclusion_proof(proof_for_engine, expected_root=claimed_root):
                errors.append(f"juror_{idx}_inclusion_proof_invalid")

        # Recompute canonical_claim_hash strictly in weights
        rebuilt_claim_hash = self.merkle.hash_stream(
            DOMAIN_CANONICAL_CLAIM, _canonical_json_bytes(certificate.get("canonical_claim"))
        ).hex()
        if rebuilt_claim_hash != str(certificate.get("canonical_claim_hash", "")).lower():
            errors.append("canonical_claim_hash_mismatch")

        # Recompute family_roster_hash strictly in weights
        roster_records = [
            {
                "family_id": j.get("family_id"),
                "model_repo": j.get("model_repo"),
                "native_dialect": j.get("native_dialect"),
                "juror_pogt_root": str(j.get("juror_pogt_root", "")).lower(),
                "native_trace_hash": str(j.get("native_trace_hash", "")).lower(),
            }
            for j in jurors
        ]
        rebuilt_roster_hash = self.merkle.hash_stream(
            DOMAIN_FAMILY_ROSTER, _canonical_json_bytes(roster_records)
        ).hex()
        if rebuilt_roster_hash != str(certificate.get("family_roster_hash", "")).lower():
            errors.append("family_roster_hash_mismatch")

        # Recompute certificate_hash (single 119-byte sha256.* call!)
        try:
            cert_preimage = (
                DOMAIN_QUORUM_CERT
                + bytes([int(certificate.get("version", 1)), 0x01])
                + bytes.fromhex(rebuilt_root)
                + bytes.fromhex(rebuilt_claim_hash)
                + bytes.fromhex(rebuilt_roster_hash)
                + struct.pack(
                    ">BBBBB",
                    min(len(jurors), 255),
                    min(int(certificate.get("grounded_family_count", 0)), 255),
                    min(int(certificate.get("disqualified_juror_count", 0)), 255),
                    min(int(certificate.get("total_submitted_jurors", 0)), 255),
                    min(panel_size, 255),
                )
            )
            rebuilt_cert_hash = self.merkle.sha256_exact(cert_preimage).hex()
            if rebuilt_cert_hash != str(certificate.get("certificate_hash", "")).lower():
                errors.append("certificate_hash_mismatch")
        except Exception as exc:
            errors.append(f"certificate_hash_compute_error:{exc}")

        # Verify OP_RETURN payload
        expected_op_return = (
            OP_RETURN_MAGIC_JURY
            + bytes([0x01, len(jurors), panel_size, quorum_threshold])
            + bytes.fromhex(rebuilt_root)
        ).hex()
        if str(certificate.get("op_return_hex", "")).lower() != expected_op_return:
            errors.append("op_return_hex_mismatch")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "verified_families": family_ids,
            "quorum_merkle_root": rebuilt_root,
            "weight_sha256_calls": self.merkle.sha256_call_count - calls_before,
            "in_weights": True,
        }


# ---------------------------------------------------------------------------
# Built-in 6-Lab Demo Trace Builder & CLI
# ---------------------------------------------------------------------------

def build_demo_six_lab_submissions(weights: ErgoQwencoinWeights) -> list[JurorSubmission]:
    """Construct 6 authentic, distinct-dialect grounded mid-thought traces across all 6 AI labs."""
    abc_hex = "616263"
    abc_sha = weights.sha256_hex(bytes.fromhex(abc_hex))
    addr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    b32_res = weights.verify_bech32_weights(addr)
    b32_json = json.dumps(b32_res, separators=(",", ":"))
    sha_json = json.dumps({"digest": abc_sha, "in_weights": True}, separators=(",", ":"))

    return [
        # 1. Amazon Ergo (<ctrl1>/<ctrl3>/<ctrl4>/<ctrl5>/<ctrl6>/<ctrl2>)
        JurorSubmission(
            family="Amazon Ergo",
            raw_trace=(
                f"<ctrl1>Verify SHA-256('abc') and Taproot Bech32m address strictly in weights."
                f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{abc_hex}"}}}}<ctrl4>'
                f"<ctrl5>{sha_json}<ctrl6>"
                f'<ctrl3>{{"name":"verify_bech32_address","arguments":{{"address":"{addr}"}}}}<ctrl4>'
                f"<ctrl5>{b32_json}<ctrl6>"
                f"Both weight-circuit checks succeeded.<ctrl2>"
                f"Amazon Ergo verified in weights: sha256(abc)={abc_sha}; valid bech32m={addr}.<ctrl100>"
            ),
        ),
        # 2. Thinking Machines Inkling (<|message_model|>...<|content_invoke_tool_json|>{...}<|end_message|>)
        JurorSubmission(
            family="Thinking Machines Inkling",
            raw_trace=(
                f"<think>Compute sha256(0x{abc_hex}) via weight circuit.\n"
                f'<|message_model|>sha256<|content_invoke_tool_json|>{{"name":"sha256","args":{{"hex":"{abc_hex}"}}}}<|end_message|>\n'
                f"<|message_tool|>{sha_json}<|end_message|>\n"
                f"Verify Bech32m checksum from baked tables.\n"
                f'<|message_model|>verify_bech32_address<|content_invoke_tool_json|>{{"name":"verify_bech32_address","args":{{"address":"{addr}"}}}}<|end_message|>\n'
                f"<|message_tool|>{b32_json}<|end_message|>\n"
                f"Both results grounded.</think>\n"
                f"Inkling verdict: digest {abc_sha} and Bech32m address {addr} verified."
            ),
        ),
        # 3. Alibaba Qwen (<think>...<tool_call><function=...><parameter=...>...</tool_call>)
        JurorSubmission(
            family="Alibaba Qwen",
            raw_trace=(
                "<think>\n"
                "Step 1: weight-resident SHA-256 on 616263.\n"
                "<tool_call>\n<function=sha256>\n"
                f"<parameter=hex>{abc_hex}</parameter>\n"
                "</function>\n</tool_call>\n"
                f"<tool_response>{sha_json}</tool_response>\n"
                "Step 2: verify Bech32m Taproot address.\n"
                "<tool_call>\n<function=verify_bech32_address>\n"
                f"<parameter=address>{addr}</parameter>\n"
                "</function>\n</tool_call>\n"
                f"<tool_response>{b32_json}</tool_response>\n"
                "Grounded in safetensors weights.\n"
                "</think>\n"
                f"Qwen confirmation: {abc_sha} matches sha256('abc'); {addr} is valid bech32m.<|im_end|>"
            ),
        ),
        # 4. DeepSeek (<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>NAME<｜tool▁sep｜>{...}<｜tool▁output▁begin｜>...)
        JurorSubmission(
            family="DeepSeek",
            raw_trace=(
                "<｜Assistant｜><think>Run sha256 weight circuit on 616263.</think>"
                f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>sha256<｜tool▁sep｜>{{"hex":"{abc_hex}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜><｜end▁of▁sentence｜>'
                f"<｜tool▁output▁begin｜>{sha_json}<｜tool▁output▁end｜>"
                "<think>Now validate the Taproot Bech32m address.</think>"
                f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>verify_bech32_address<｜tool▁sep｜>{{"address":"{addr}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜><｜end▁of▁sentence｜>'
                f"<｜tool▁output▁begin｜>{b32_json}<｜tool▁output▁end｜>"
                f"<think>Both checks verified.</think>DeepSeek result: sha256={abc_sha}, address={addr} valid.<｜end▁of▁sentence｜>"
            ),
        ),
        # 5. Z.ai GLM (<|assistant|><think>..</think><tool_call>NAME<arg_key>..</arg_key><arg_value>..</arg_value></tool_call><|observation|>..)
        JurorSubmission(
            family="Z.ai GLM",
            raw_trace=(
                "<|assistant|><think>Evaluate sha256 weight tensor circuit.</think>"
                f"<tool_call>sha256<arg_key>hex</arg_key><arg_value>{abc_hex}</arg_value></tool_call>"
                f"<|observation|><tool_response>{sha_json}</tool_response>"
                "<|assistant|><think>Check Bech32m Taproot encoding in baked weights.</think>"
                f"<tool_call>verify_bech32_address<arg_key>address</arg_key><arg_value>{addr}</arg_value></tool_call>"
                f"<|observation|><tool_response>{b32_json}</tool_response>"
                f"<|assistant|><think>All verified.</think>GLM-5.3-Flash verified {abc_sha} and {addr}."
            ),
        ),
        # 6. OpenAI gpt-oss (Harmony <|start|>assistant<|channel|>analysis|commentary|final<|message|>...)
        JurorSubmission(
            family="OpenAI gpt-oss",
            raw_trace=(
                "<|start|>assistant<|channel|>analysis<|message|>Compute weight-resident sha256(616263).<|end|>"
                f'<|start|>assistant to=functions.sha256<|channel|>commentary json<|message|>{{"hex":"{abc_hex}"}}<|call|>'
                f"<|start|>functions.sha256 to=assistant<|channel|>commentary<|message|>{json.dumps(sha_json)}<|end|>"
                "<|start|>assistant<|channel|>analysis<|message|>Check Bech32m address checksum.<|end|>"
                f'<|start|>assistant to=functions.verify_bech32_address<|channel|>commentary json<|message|>{{"address":"{addr}"}}<|call|>'
                f"<|start|>functions.verify_bech32_address to=assistant<|channel|>commentary<|message|>{json.dumps(b32_json)}<|end|>"
                f"<|start|>assistant<|channel|>final<|message|>gpt-oss verified digest {abc_sha} and valid address {addr}.<|return|>"
            ),
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="6-AI-Lab Heterogeneous Mid-Thought Jury & Quorum PoGT Verifier (ZERO hashlib)"
    )
    ap.add_argument("--submissions", type=Path, help="Path to JSON array of juror submissions (or '-' for stdin)")
    ap.add_argument("--demo", action="store_true", help="Run built-in 6-AI-lab heterogeneous quorum demo")
    ap.add_argument("--shard", type=Path, default=DEFAULT_SHARD_PATH, help="Path to model-qwencoin-circuits.safetensors")
    ap.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY_PATH, help="Path to QWENCOIN-MODEL-REGISTRY.json")
    ap.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG_PATH, help="Path to AICHAT-FYI-ACTION-CATALOG.json")
    ap.add_argument("--panel-size", type=int, default=6, help="Configured jury panel size for >= 2/3 BFT quorum")
    ap.add_argument("--prompt", type=str, default="", help="Optional prompt text whose hashes are treated as inputs")
    ap.add_argument("--authorize-write", action="append", default=[], help="Authorized write action (repeatable)")
    ap.add_argument("--json", action="store_true", help="Emit full JSON deliberation report and Quorum PoGT certificate")
    args = ap.parse_args(argv)

    if not args.demo and args.submissions is None:
        ap.error("Provide --demo or --submissions <file.json>")

    coordinator = MultiFamilyJuryCoordinator(
        shard_path=args.shard,
        registry_path=args.registry,
        catalog_path=args.catalog,
    )

    if args.demo:
        submissions = build_demo_six_lab_submissions(coordinator.weights)
    else:
        raw_json = sys.stdin.read() if str(args.submissions) == "-" else args.submissions.read_text(encoding="utf-8")
        items = json.loads(raw_json)
        submissions = [
            JurorSubmission(
                family=str(it["family"]),
                raw_trace=it["raw_trace"],
                model_repo=str(it.get("model_repo", "")),
                dialect=str(it.get("dialect", "auto")),
                claimed_answer=it.get("claimed_answer"),
                juror_id=str(it.get("juror_id", "")),
            )
            for it in items
        ]

    report = coordinator.deliberate(
        submissions,
        panel_size=args.panel_size,
        authorized_writes=args.authorize_write,
        prompt_text=args.prompt,
    )

    cert_check = (
        coordinator.verify_quorum_certificate(report.certificate)
        if report.certificate is not None
        else None
    )

    if args.json:
        out = report.to_dict()
        if cert_check is not None:
            out["certificate_self_verification"] = cert_check
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        cert = report.certificate
        root_str = cert["quorum_merkle_root"] if cert else "NONE"
        print(
            f"VERDICT={report.verdict} | agreeing={report.agreeing_family_count}/{report.panel_size} "
            f"(threshold>={report.quorum_threshold}) | grounded={report.grounded_family_count} | "
            f"disqualified={report.disqualified_juror_count} | quorum_merkle_root={root_str} | "
            f"weight_sha256_calls={report.weight_sha256_calls}"
        )
        for o in report.juror_outcomes:
            print(
                f"  [{o.status}] {o.lab_name} ({o.native_dialect}) -> {o.auditor_verdict} "
                f"| pogt_root={o.pogt_merkle_root[:16]}..."
            )
        if cert_check is not None:
            print(f"  [CERT_VERIFY] valid={cert_check['valid']} families={len(cert_check['verified_families'])}")

    return 0 if report.quorum_reached else 2


if __name__ == "__main__":
    raise SystemExit(main())
