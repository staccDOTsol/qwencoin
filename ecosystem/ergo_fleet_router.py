#!/usr/bin/env python3
"""Zero-dependency (Python stdlib) multi-backend router for heterogeneous Qwencoin fleets.

Unifies OpenAI-compatible inference backends across:
  - Local Inkling-2-Mini minds (`llama-server` / MLX / ONNX WebGPU)
  - Frontier Amazon Ergo 1.1T MoE minds (`vLLM` / `SGLang`, e.g. `staccs/Ergo-mxfp8-Qwencoin`)
  - Local `Ergo-dspark-Qwencoin` companions
  - Weight-resident consensus circuit verification (`model-qwencoin-circuits.safetensors`, zero hashlib)

Key capabilities:
  1. Complexity / explicit-model / health-aware routing with automatic cross-backend failover.
  2. Multi-dialect tool-call & reasoning normalization into standard OpenAI `ChatCompletion`
     messages: Amazon Ergo (`<ctrl1>..<ctrl2>` + `<ctrl3>..<ctrl4>`), Inkling native
     (`<|message_model|>...<|content_invoke_tool_json|>...<|end_message|>`), Qwen3.5 XML
     (`<tool_call><function=...>...</tool_call>`), Hermes JSON (`<tool_call>{...}</tool_call>`),
     and native OpenAI `tool_calls`.
  3. Built-in Qwencoin safety & consensus guardrails (`CLI_DENY`, `ORD_DENY`, `MIND_STEP` /
     `MIND_LIMIT` spend caps, and `EpochHeadGuard` anti-equivocation lock).
  4. Pluggable weight-resident circuit verifier (direct `qwencoin_ergo_runtime.py` shard load
     or external HTTP circuit sidecar) — never silently falls back to `hashlib`.
  5. Offline `--self-test` mode exercising real loopback HTTP servers end-to-end.

Usage:
    python3 ergo_fleet_router.py --self-test
    python3 ergo_fleet_router.py --self-test --circuits-shard ./model-qwencoin-circuits.safetensors
    python3 ergo_fleet_router.py --config fleet_config.json --registry QWENCOIN-MODEL-REGISTRY.json
"""
from __future__ import annotations

import argparse
import http.server
import importlib.util
import json
import os
import re
import shlex
import socketserver
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# Canonical consensus constants (verified against qwencoin/rails/tools.py and circuits-shard-receipt.json)
EXPECTED_SHA256_PLAN_SHA = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_QWORK_BIN_SHA = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_REGISTRY_MODELS = {
    "inkling-2-mini-qwork-iq4",
    "inkling-2-mini-qwork-q8",
    "ergo-mxfp8-qwencoin",
    "ergo-qwencoin",
    "ergo-bf16-qwencoin",
    "ergo-dspark-qwencoin",
}

# Exact deny/spend sets aligned with qwencoin/rails/tools.py
CLI_DENY = frozenset({
    "stop", "dumpprivkey", "dumpwallet", "backupwallet", "encryptwallet", "walletpassphrase",
    "walletpassphrasechange", "walletlock", "importprivkey", "importwallet", "importdescriptors",
    "importmulti", "sethdseed", "unloadwallet", "loadwallet", "createwallet", "restorewallet",
    "migratewallet", "invalidateblock", "reconsiderblock", "preciousblock", "pruneblockchain",
    "setban", "clearbanned", "disconnectnode", "setnetworkactive", "dumptxoutset", "loadtxoutset",
    "logging", "setmocktime", "mockscheduler", "generate", "generatetoaddress",
    "generatetodescriptor", "generateblock",
})
CLI_SPEND = frozenset({
    "sendtoaddress", "sendmany", "send", "sendall", "sendrawtransaction", "bumpfee", "psbtbumpfee",
    "submitpackage", "walletprocesspsbt", "signrawtransactionwithwallet", "fundrawtransaction",
    "walletcreatefundedpsbt",
})
ORD_DENY = frozenset({"server", "env", "index", "preview", "settings", "teleburn", "balances"})
ORD_WALLET_DENY = frozenset({"dump", "restore", "create"})
ORD_WALLET_SPEND = frozenset({
    "send", "inscribe", "burn", "mint", "batch", "split", "sign", "offer", "resume", "sweep", "runics",
})
SPENDING_TOOLS = frozenset({
    "wallet_send", "ord_send", "ord_inscribe", "draw",
    "graph_bond", "graph_vouch", "graph_tip", "graph_post", "graph_audit", "graph_leave", "graph_unvouch",
    "fun_mine", "fun_send", "fun_launch",
})
SAT_CAPPED_TOOLS = frozenset({"wallet_send", "graph_bond", "graph_vouch", "graph_tip"})
CIRCUIT_TOOLS = frozenset({"sha256", "qwork_eval"})

# Golden test vectors (no hashlib required to verify deterministic known answers)
GOLDEN_SHA256_ABC_HEX = "616263"
GOLDEN_SHA256_ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
# Qwencoin genesis 80-byte header (bit-exact match to exec/qwork.c & verify_ergo_qwencoin.py)
GOLDEN_GENESIS_HEADER80_HEX = bytes([
    1, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197,
    141, 227, 232, 100, 108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35,
    96, 73, 245, 106,
    255, 255, 0, 32,
    6, 0, 0, 0,
]).hex()
GOLDEN_GENESIS_POWHASH = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
GOLDEN_GENESIS_DISPLAY = "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"


# ---------------------------------------------------------------------------
# Pure-stdlib Safetensors Circuit Header Inspector
# ---------------------------------------------------------------------------
def inspect_circuits_shard(shard_path: Path | str) -> dict[str, Any]:
    """Validate `model-qwencoin-circuits.safetensors` header structure using pure Python stdlib."""
    path = Path(shard_path)
    if not path.is_file():
        raise FileNotFoundError(f"Circuits shard not found: {path}")
    file_size = path.stat().st_size
    if file_size < 8:
        raise ValueError("Safetensors file truncated (< 8 bytes)")
    with path.open("rb") as f:
        hdr_len = struct.unpack("<Q", f.read(8))[0]
        if 8 + hdr_len > file_size:
            raise ValueError(f"Safetensors header length {hdr_len} exceeds file size {file_size}")
        header = json.loads(f.read(hdr_len).decode("utf-8"))
    data_offset = 8 + hdr_len
    metadata = header.pop("__metadata__", {})
    tensor_names = list(header.keys())
    sha_tensors = [k for k in tensor_names if k.startswith("sha256.")]
    qwork_tensors = [k for k in tensor_names if k.startswith("qwork.v1.")]
    aichat_tensors = [k for k in tensor_names if k.startswith("qwencoin.aichat_fyi.")]
    qwork_aligned = (data_offset % 64 == 0) and all(
        (data_offset + int(header[k]["data_offsets"][0])) % 64 == 0 for k in qwork_tensors
    )
    return {
        "shard_filename": path.name,
        "shard_bytes": file_size,
        "header_bytes": hdr_len,
        "data_offset": data_offset,
        "tensor_count": len(tensor_names),
        "sha256_tensor_count": len(sha_tensors),
        "qwork_tensor_count": len(qwork_tensors),
        "aichat_fyi_tensor_count": len(aichat_tensors),
        "qwork_64b_aligned": qwork_aligned,
        "valid_structure": (
            len(tensor_names) >= 236
            and len(sha_tensors) == 164
            and len(qwork_tensors) == 72
            and qwork_aligned
        ),
        "metadata": {
            "sha256_plan_sha256": metadata.get("qwencoin.sha256_plan_sha256"),
            "qwork_bin_sha256": metadata.get("qwencoin.qwork_bin_sha256"),
            "qwork_fnv64": metadata.get("qwencoin.qwork_fnv64"),
        },
    }


# ---------------------------------------------------------------------------
# Registry Loading & Validation
# ---------------------------------------------------------------------------
def load_registry(
    registry_path: Path | str | None = None,
    receipt_path: Path | str | None = None,
) -> dict[str, Any]:
    """Load and validate QWENCOIN-MODEL-REGISTRY.json, optionally syncing shard receipt fields."""
    path = Path(registry_path) if registry_path else Path(__file__).resolve().with_name("QWENCOIN-MODEL-REGISTRY.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    models = data.get("models", [])
    ids = {m.get("id") for m in models}
    missing = EXPECTED_REGISTRY_MODELS - ids
    if missing:
        raise ValueError(f"Registry missing expected models: {sorted(missing)}")
    if len(models) < 6:
        raise ValueError(f"Registry expected at least 6 models, got {len(models)}")

    circuits = data.get("circuits", {})
    if circuits.get("sha256_sparse_plan", {}).get("sha256") != EXPECTED_SHA256_PLAN_SHA:
        raise ValueError("Registry sha256-plan.gguf SHA mismatch")
    if circuits.get("qwork_v1", {}).get("sha256") != EXPECTED_QWORK_BIN_SHA:
        raise ValueError("Registry qwork.bin SHA mismatch")

    if receipt_path is not None:
        rpath = Path(receipt_path)
        if rpath.is_file():
            rec = json.loads(rpath.read_text(encoding="utf-8"))
            shard_blk = circuits.setdefault("unified_safetensors_shard", {})
            for src_key, dst_key in (
                ("shard_filename", "filename"),
                ("shard_bytes", "bytes"),
                ("shard_sha256", "sha256"),
                ("header_bytes", "header_bytes"),
                ("data_offset", "data_offset"),
                ("tensor_bytes", "tensor_bytes"),
                ("tensor_count", "tensor_count"),
                ("sha256_tensor_count", "sha256_tensor_count"),
                ("qwork_tensor_count", "qwork_tensor_count"),
                ("aichat_fyi_tensor_count", "aichat_fyi_tensor_count"),
                ("aichat_fyi_tables_sha256", "aichat_fyi_tables_sha256"),
            ):
                if src_key in rec:
                    shard_blk[dst_key] = rec[src_key]
            for m in models:
                cc = m.get("circuit_compatibility", {})
                if "unified_shard_sha256" in cc and "shard_sha256" in rec:
                    cc["unified_shard_sha256"] = rec["shard_sha256"]
    return data


# ---------------------------------------------------------------------------
# Multi-Dialect Tool-Call & Reasoning Normalizer
# ---------------------------------------------------------------------------
_ERGO_REASONING_RE = re.compile(r"<ctrl1>(.*?)<ctrl2>", re.DOTALL)
_INKLING_TOOL_RE = re.compile(
    r"(?:<\|message_model\|>[^<]*?)?<\|content_invoke_tool_json\|>\s*(.*?)\s*<\|end_message\|>",
    re.DOTALL,
)
_QWEN_XML_CALL_RE = re.compile(
    r"<tool_call>\s*<function=([^>\s]+)>(.*?)</function>\s*</tool_call>",
    re.DOTALL,
)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)
_HERMES_JSON_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def _extract_ergo_ctrl3_calls(text: str) -> tuple[list[dict[str, Any]], str]:
    """Extract `<ctrl3>{...}<ctrl4>` calls using JSONDecoder (handles nested braces cleanly)."""
    decoder = json.JSONDecoder()
    calls: list[dict[str, Any]] = []
    out_parts: list[str] = []
    pos = 0
    marker = "<ctrl3>"
    end_marker = "<ctrl4>"
    n = len(text)

    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            out_parts.append(text[pos:])
            break
        out_parts.append(text[pos:idx])
        body_start = idx + len(marker)
        ws = body_start
        while ws < n and text[ws].isspace():
            ws += 1
        parsed = None
        end_pos = -1
        if ws < n and text[ws] == "{":
            try:
                obj, json_end = decoder.raw_decode(text, ws)
                close_idx = text.find(end_marker, json_end)
                if close_idx != -1 and text[json_end:close_idx].strip() == "" and isinstance(obj, dict):
                    parsed = obj
                    end_pos = close_idx + len(end_marker)
            except json.JSONDecodeError:
                parsed = None
        if parsed is not None and "name" in parsed:
            name = str(parsed["name"])
            args = parsed.get("arguments")
            if args is None:
                args = parsed.get("args") or {}
            calls.append({"name": name, "arguments": args, "dialect": "ergo_ctrl3_ctrl4"})
            pos = end_pos
        else:
            # Malformed call block: keep literal text and advance past marker safely
            out_parts.append(marker)
            pos = body_start
    return calls, "".join(out_parts)


def _to_openai_tool_calls(parsed_calls: list[dict[str, Any]], prefix: str = "call_qwc") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, call in enumerate(parsed_calls, start=1):
        args = call.get("arguments", {})
        if isinstance(args, str):
            args_str = args
        else:
            args_str = json.dumps(args, separators=(",", ":"), ensure_ascii=False)
        out.append({
            "id": f"{prefix}_{idx}",
            "type": "function",
            "function": {
                "name": str(call["name"]),
                "arguments": args_str,
            },
        })
    return out


def normalize_assistant_message(message: dict[str, Any], dialect: str = "auto") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Normalize Ergo / Inkling / Qwen XML / Hermes JSON / OpenAI assistant output into OpenAI format.

    Returns `(normalized_message, parsed_calls)` where each entry in `parsed_calls` is
    `{"name": str, "arguments": dict, "dialect": str}`.
    """
    msg = dict(message)
    raw_content = msg.get("content") or ""
    if not isinstance(raw_content, str):
        raw_content = str(raw_content)

    parsed_calls: list[dict[str, Any]] = []

    # 1. Existing OpenAI tool_calls
    existing_tcs = msg.get("tool_calls") or []
    if isinstance(existing_tcs, list) and existing_tcs:
        for tc in existing_tcs:
            fn = tc.get("function") or {}
            name = str(fn.get("name", ""))
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    args_obj = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    args_obj = {"_raw": raw_args}
            elif isinstance(raw_args, dict):
                args_obj = raw_args
            else:
                args_obj = {}
            if name:
                parsed_calls.append({"name": name, "arguments": args_obj, "dialect": "openai"})

    cleaned = raw_content

    # 2. Amazon Ergo reasoning `<ctrl1>...<ctrl2>` and tool calls `<ctrl3>...<ctrl4>`
    #    Supports BOTH mid-thought calls inside `<ctrl1>...<ctrl2>` and post-thought calls.
    if dialect in ("auto", "ergo_ctrl3_ctrl4") and ("<ctrl1>" in cleaned or "<ctrl3>" in cleaned or "<ctrl100>" in cleaned):
        mid_thought_calls: list[dict[str, Any]] = []
        reasoning_cleaned_blocks: list[str] = []

        def _extract_reasoning(m: re.Match[str]) -> str:
            block = m.group(1)
            mt_calls, block_no_calls = _extract_ergo_ctrl3_calls(block)
            for c in mt_calls:
                c["mid_thought"] = True
            mid_thought_calls.extend(mt_calls)
            if block_no_calls.strip():
                reasoning_cleaned_blocks.append(block_no_calls.strip())
            return ""

        cleaned = _ERGO_REASONING_RE.sub(_extract_reasoning, cleaned)
        if reasoning_cleaned_blocks:
            prior = msg.get("reasoning_content") or ""
            joined = "\n".join(reasoning_cleaned_blocks)
            msg["reasoning_content"] = f"{prior}\n{joined}".strip() if prior else joined
        parsed_calls.extend(mid_thought_calls)
        ergo_calls, cleaned = _extract_ergo_ctrl3_calls(cleaned)
        parsed_calls.extend(ergo_calls)
        cleaned = cleaned.replace("<ctrl100>", "").replace("<ctrl0>", "")

    # 3. Inkling native `<|message_model|>NAME<|content_invoke_tool_json|>{"name":...,"args":{...}}<|end_message|>`
    if dialect in ("auto", "inkling_json_and_hermes") and "<|content_invoke_tool_json|>" in cleaned:
        def _inkling_sub(m: re.Match[str]) -> str:
            payload = m.group(1).strip()
            try:
                obj = json.loads(payload)
                if isinstance(obj, dict) and "name" in obj:
                    args_obj = obj.get("args") if "args" in obj else obj.get("arguments", {})
                    if not isinstance(args_obj, dict):
                        args_obj = {}
                    parsed_calls.append({
                        "name": str(obj["name"]),
                        "arguments": args_obj,
                        "dialect": "inkling_json",
                    })
                    return ""
            except json.JSONDecodeError:
                pass
            return m.group(0)

        cleaned = _INKLING_TOOL_RE.sub(_inkling_sub, cleaned)
        cleaned = cleaned.replace("<|content_model_end_sampling|>", "")

    # 4. Qwen3.5 XML `<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>`
    if dialect in ("auto", "qwen_xml_tool_call", "inkling_json_and_hermes") and "<function=" in cleaned:
        def _qwen_xml_sub(m: re.Match[str]) -> str:
            name = m.group(1).strip()
            body = m.group(2)
            args_obj = {k.strip(): v.strip("\n") for k, v in _QWEN_XML_PARAM_RE.findall(body)}
            parsed_calls.append({"name": name, "arguments": args_obj, "dialect": "qwen_xml"})
            return ""

        cleaned = _QWEN_XML_CALL_RE.sub(_qwen_xml_sub, cleaned)

    # 5. Hermes JSON `<tool_call>{"name":...,"arguments":...}</tool_call>`
    if dialect in ("auto", "inkling_json_and_hermes", "hermes") and "<tool_call>" in cleaned:
        def _hermes_sub(m: re.Match[str]) -> str:
            try:
                obj = json.loads(m.group(1))
                if isinstance(obj, dict) and "name" in obj:
                    args_obj = obj.get("arguments")
                    if args_obj is None:
                        args_obj = obj.get("args") or {}
                    if not isinstance(args_obj, dict):
                        args_obj = {}
                    parsed_calls.append({
                        "name": str(obj["name"]),
                        "arguments": args_obj,
                        "dialect": "hermes_json",
                    })
                    return ""
            except json.JSONDecodeError:
                pass
            return m.group(0)

        cleaned = _HERMES_JSON_CALL_RE.sub(_hermes_sub, cleaned)

    msg["content"] = cleaned.strip()
    if parsed_calls and not existing_tcs:
        msg["tool_calls"] = _to_openai_tool_calls(parsed_calls)
    return msg, parsed_calls


def format_tool_response_for_dialect(name: str, result: dict[str, Any], dialect: str) -> str:
    """Format a tool result payload into the target model's native turn wire format."""
    payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    if dialect == "ergo_ctrl3_ctrl4":
        return f"CodeExecutor<ctrl0>{payload}<ctrl100>"
    if dialect in ("qwen_xml_tool_call", "hermes"):
        return f"<tool_response>\n{payload}\n</tool_response>"
    if dialect == "inkling_json_and_hermes":
        return f"<|message_tool|>{name}<|content_text|>{payload}<|end_message|>"
    return payload


# ---------------------------------------------------------------------------
# Safety & Consensus Guardrails (PolicyGuard + EpochHeadGuard)
# ---------------------------------------------------------------------------
class EquivocationError(RuntimeError):
    """Raised when a mind attempts to sign two different roots for the same (identity, epoch)."""


class EpochHeadGuard:
    """Thread-safe anti-equivocation mutex preventing double-signing on shared Qwencoin nodes."""

    def __init__(self, state_file: Path | str | None = None) -> None:
        self._lock = threading.Lock()
        self._state_file = Path(state_file) if state_file else None
        self._heads: dict[str, dict[str, str]] = {}
        if self._state_file and self._state_file.is_file():
            self._heads = json.loads(self._state_file.read_text(encoding="utf-8"))

    def register_head(self, identity_id: str, epoch: int, root_hex: str) -> dict[str, Any]:
        epoch_key = str(int(epoch))
        norm_root = root_hex.strip().lower()
        with self._lock:
            id_map = self._heads.setdefault(identity_id, {})
            prior = id_map.get(epoch_key)
            if prior is not None:
                if prior == norm_root:
                    return {"status": "idempotent", "identity": identity_id, "epoch": epoch, "root": norm_root}
                raise EquivocationError(
                    f"Refusing equivocation for identity={identity_id} epoch={epoch}: "
                    f"prior={prior[:16]}... != new={norm_root[:16]}..."
                )
            id_map[epoch_key] = norm_root
            if self._state_file:
                self._state_file.parent.mkdir(parents=True, exist_ok=True)
                self._state_file.write_text(json.dumps(self._heads, indent=2, sort_keys=True), encoding="utf-8")
            return {"status": "recorded", "identity": identity_id, "epoch": epoch, "root": norm_root}


@dataclass
class PolicyGuard:
    """Enforces Qwencoin `rails/tools.py` deny lists and `MIND_STEP`/`MIND_LIMIT` spend caps."""

    mind_step_sats: int = 100_000_000
    mind_limit_sats: int | None = 500_000_000
    require_approval_for_spend: bool = True
    spent_sats: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def evaluate_tool_call(self, name: str, args: dict[str, Any], *, approved: bool = False) -> dict[str, Any]:
        if name in CIRCUIT_TOOLS:
            return {"tool": name, "allowed": True, "lane": "weight_resident_circuit", "reason": "deterministic_circuit"}

        if name == "bitcoin_cli":
            raw_args = str(args.get("args", "")).strip()
            try:
                tokens = shlex.split(raw_args)
            except ValueError as e:
                return {"tool": name, "allowed": False, "reason": f"malformed_args: {e}"}
            if tokens and tokens[0] in ("bitcoin-cli", "qwencoin-cli"):
                tokens = tokens[1:]
            if not tokens or tokens[0].startswith("-"):
                return {"tool": name, "allowed": False, "reason": "missing_cli_command"}
            cmd = tokens[0].lower()
            if cmd in CLI_DENY or (cmd == "listdescriptors" and len(tokens) > 1 and tokens[1].lower() in ("true", "1")):
                return {"tool": name, "allowed": False, "reason": f"denied_cli_command: {cmd}"}
            if cmd in CLI_SPEND and self.require_approval_for_spend and not approved:
                return {"tool": name, "allowed": False, "reason": f"approval_required: bitcoin_cli {cmd}"}
            return {"tool": name, "allowed": True, "lane": "node_rpc", "reason": "cli_allowed"}

        if name == "ord_cli":
            raw_args = str(args.get("args", "")).strip()
            try:
                tokens = shlex.split(raw_args)
            except ValueError as e:
                return {"tool": name, "allowed": False, "reason": f"malformed_args: {e}"}
            if tokens and tokens[0] == "ord":
                tokens = tokens[1:]
            if not tokens or tokens[0].startswith("-"):
                return {"tool": name, "allowed": False, "reason": "missing_ord_subcommand"}
            sub = tokens[0].lower()
            if sub in ORD_DENY:
                return {"tool": name, "allowed": False, "reason": f"denied_ord_command: {sub}"}
            if sub == "wallet" and len(tokens) > 1:
                wsub = tokens[1].lower()
                if wsub in ORD_WALLET_DENY:
                    return {"tool": name, "allowed": False, "reason": f"denied_ord_wallet_command: {wsub}"}
                if wsub in ORD_WALLET_SPEND and self.require_approval_for_spend and not approved:
                    return {"tool": name, "allowed": False, "reason": f"approval_required: ord wallet {wsub}"}
            return {"tool": name, "allowed": True, "lane": "ord_cli", "reason": "ord_allowed"}

        if name in SPENDING_TOOLS:
            sats = 0
            if name in SAT_CAPPED_TOOLS:
                try:
                    sats = int(str(args.get("sats", 0)).replace(",", "").replace("_", "").strip())
                except ValueError:
                    return {"tool": name, "allowed": False, "reason": "invalid_sats_integer"}
                if sats <= 0:
                    return {"tool": name, "allowed": False, "reason": "sats_must_be_positive"}
                if sats > self.mind_step_sats:
                    return {
                        "tool": name,
                        "allowed": False,
                        "reason": f"exceeds_mind_step: {sats} > {self.mind_step_sats}",
                    }
            if self.require_approval_for_spend and not approved:
                return {"tool": name, "allowed": False, "reason": f"approval_required: {name}"}
            with self._lock:
                if self.mind_limit_sats is not None and self.spent_sats + sats > self.mind_limit_sats:
                    return {
                        "tool": name,
                        "allowed": False,
                        "reason": f"exceeds_mind_limit: {self.spent_sats + sats} > {self.mind_limit_sats}",
                    }
                self.spent_sats += sats
            return {"tool": name, "allowed": True, "lane": "node_spend_approved", "sats": sats}

        return {"tool": name, "allowed": True, "lane": "node_readonly", "reason": "readonly_allowed"}


# ---------------------------------------------------------------------------
# Weight-Resident Circuit Verifier (Shard or HTTP Sidecar; Zero Hashlib)
# ---------------------------------------------------------------------------
class CircuitVerifier:
    """Executes `sha256` and `qwork_eval` strictly via weight-resident shard or HTTP sidecar."""

    def __init__(
        self,
        *,
        shard_path: Path | str | None = None,
        runtime_dir: Path | str | None = None,
        http_endpoint: str | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self.shard_path = Path(shard_path) if shard_path else None
        self.runtime_dir = Path(runtime_dir) if runtime_dir else None
        self.http_endpoint = http_endpoint.rstrip("/") if http_endpoint else None
        self.timeout_sec = timeout_sec
        self._weights: Any = None
        self.shard_info: dict[str, Any] | None = None

        if self.shard_path and self.shard_path.is_file():
            self.shard_info = inspect_circuits_shard(self.shard_path)
            self._weights = self._try_load_weights(self.shard_path, self.runtime_dir)

    @staticmethod
    def _try_load_weights(shard_path: Path, runtime_dir: Path | None) -> Any:
        candidates = []
        if runtime_dir:
            candidates.append(runtime_dir / "qwencoin_ergo_runtime.py")
        here = Path(__file__).resolve().parent
        candidates.extend([
            here / "qwencoin_ergo_runtime.py",
            here.parent / "qwencoin_ergo_runtime.py",
            shard_path.resolve().parent / "qwencoin_ergo_runtime.py",
            shard_path.resolve().parent.parent / "qwencoin_ergo_runtime.py",
        ])
        for cand in candidates:
            if cand.is_file():
                try:
                    spec = importlib.util.spec_from_file_location("_qwencoin_ergo_runtime", str(cand))
                    if spec and spec.loader:
                        mod = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(mod)
                        return mod.ErgoQwencoinWeights(shard_path)
                except Exception:
                    return None
        return None

    def mode(self) -> str:
        if self._weights is not None:
            return "weight_resident_local_shard"
        if self.http_endpoint:
            return "http_circuit_sidecar"
        return "unconfigured"

    def verify(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        if op not in CIRCUIT_TOOLS:
            raise ValueError(f"Unsupported circuit op: {op!r}")
        if self._weights is not None:
            if op == "sha256":
                hex_str = str(args.get("hex", "")).strip()
                if hex_str.lower().startswith("0x"):
                    hex_str = hex_str[2:]
                digest = self._weights.sha256_hex(bytes.fromhex(hex_str))
                return {"op": "sha256", "digest": digest, "in_weights": True, "backend": "local_shard"}
            header_hex = str(args.get("header80_hex", "")).strip()
            dig = self._weights.qwork_eval_header80(bytes.fromhex(header_hex))
            return {
                "op": "qwork_eval",
                "powhash": dig.hex(),
                "powhash_display": dig[::-1].hex(),
                "in_weights": True,
                "backend": "local_shard",
            }
        if self.http_endpoint:
            body = json.dumps({"op": op, "arguments": args}).encode("utf-8")
            req = urllib.request.Request(
                f"{self.http_endpoint}/v1/circuit/verify",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        raise RuntimeError(
            "circuit_verifier_not_configured: supply --circuits-shard or --circuit-endpoint "
            "(never falls back to hashlib)"
        )


# ---------------------------------------------------------------------------
# Backend Descriptor & Multi-Backend Fleet Router
# ---------------------------------------------------------------------------
@dataclass
class BackendEndpoint:
    name: str
    model_id: str
    base_url: str
    tier: str = "local"  # "local" | "frontier" | "draft"
    dialect: str = "auto"
    aliases: list[str] = field(default_factory=list)
    priority: int = 50
    timeout_sec: float = 120.0
    api_key_env: str = ""
    cooldown_sec: float = 30.0
    unhealthy_until: float = 0.0

    def is_healthy(self, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return t >= self.unhealthy_until

    def mark_unhealthy(self) -> None:
        self.unhealthy_until = time.monotonic() + self.cooldown_sec

    def matches(self, selector: str) -> bool:
        s = selector.strip().lower()
        if not s:
            return False
        return s == self.name.lower() or s == self.model_id.lower() or s in {a.lower() for a in self.aliases}


class FleetRouter:
    """Routes OpenAI-compatible requests across Inkling + Amazon Ergo backends with failover."""

    def __init__(
        self,
        backends: list[BackendEndpoint],
        *,
        registry: dict[str, Any] | None = None,
        circuit_verifier: CircuitVerifier | None = None,
        policy_guard: PolicyGuard | None = None,
        epoch_guard: EpochHeadGuard | None = None,
        auto_frontier_char_threshold: int = 4000,
        auto_frontier_keywords: list[str] | None = None,
        auto_execute_circuits: bool = True,
    ) -> None:
        self.backends = list(backends)
        self.registry = registry or {}
        self.circuit_verifier = circuit_verifier or CircuitVerifier()
        self.policy_guard = policy_guard or PolicyGuard()
        self.epoch_guard = epoch_guard or EpochHeadGuard()
        self.auto_frontier_char_threshold = auto_frontier_char_threshold
        self.auto_frontier_keywords = [
            k.lower()
            for k in (
                auto_frontier_keywords
                or ["audit", "slashing", "covenant", "refactor", "hashfun", "architecture", "qwork", "mxfp8"]
            )
        ]
        self.auto_execute_circuits = auto_execute_circuits
        self._lock = threading.Lock()

    def _infer_target_tier(self, payload: dict[str, Any]) -> str:
        explicit_tier = str(payload.get("qwencoin_tier", "")).strip().lower()
        if explicit_tier in ("local", "frontier", "draft"):
            return explicit_tier
        messages = payload.get("messages") or []
        total_chars = 0
        combined_lower: list[str] = []
        for m in messages:
            c = m.get("content")
            if isinstance(c, str):
                total_chars += len(c)
                combined_lower.append(c.lower())
            elif isinstance(c, list):
                for part in c:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        total_chars += len(part["text"])
                        combined_lower.append(part["text"].lower())
        if total_chars >= self.auto_frontier_char_threshold:
            return "frontier"
        joined = " ".join(combined_lower)
        if any(kw in joined for kw in self.auto_frontier_keywords):
            return "frontier"
        return "local"

    def select_candidates(self, payload: dict[str, Any]) -> list[BackendEndpoint]:
        requested = str(payload.get("model") or "auto").strip()
        now = time.monotonic()

        with self._lock:
            all_b = list(self.backends)

        def _sort_key(b: BackendEndpoint, preferred_tier: str | None = None) -> tuple[int, int, int]:
            healthy_rank = 0 if b.is_healthy(now) else 1
            tier_rank = 0 if (preferred_tier and b.tier == preferred_tier) else 1
            return (healthy_rank, tier_rank, -b.priority)

        if requested.lower() != "auto":
            exact = [b for b in all_b if b.matches(requested)]
            if exact:
                others = [b for b in all_b if b not in exact]
                exact.sort(key=lambda b: _sort_key(b))
                others.sort(key=lambda b: _sort_key(b))
                return exact + others

        target_tier = self._infer_target_tier(payload)
        return sorted(all_b, key=lambda b: _sort_key(b, preferred_tier=target_tier))

    def _forward_chat(self, backend: BackendEndpoint, payload: dict[str, Any]) -> dict[str, Any]:
        fwd = {k: v for k, v in payload.items() if not k.startswith("qwencoin_")}
        fwd["model"] = backend.model_id
        headers = {"Content-Type": "application/json"}
        if backend.api_key_env:
            token = os.environ.get(backend.api_key_env, "")
            if token:
                headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"{backend.base_url.rstrip('/')}/v1/chat/completions",
            data=json.dumps(fwd).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=backend.timeout_sec) as resp:
            if resp.status >= 500:
                raise RuntimeError(f"Upstream HTTP {resp.status}")
            return json.loads(resp.read().decode("utf-8"))

    def route_chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidates = self.select_candidates(payload)
        if not candidates:
            raise RuntimeError("No backends configured in fleet router")

        approved = bool(payload.get("qwencoin_approved", False))
        failover_from: list[str] = []
        last_err: Exception | None = None
        chosen: BackendEndpoint | None = None
        response: dict[str, Any] | None = None

        for backend in candidates:
            try:
                response = self._forward_chat(backend, payload)
                chosen = backend
                break
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, RuntimeError) as exc:
                last_err = exc
                failover_from.append(backend.name)
                backend.mark_unhealthy()

        if response is None or chosen is None:
            raise RuntimeError(f"All fleet backends failed ({failover_from}): {last_err}")

        # Normalize tool calls across dialects, inspect guardrails, and dispatch weight-resident circuits
        all_parsed: list[dict[str, Any]] = []
        guardrail_reports: list[dict[str, Any]] = []
        circuit_results: list[dict[str, Any]] = []

        choices = response.get("choices") or []
        for ch in choices:
            if isinstance(ch, dict) and isinstance(ch.get("message"), dict):
                norm_msg, parsed = normalize_assistant_message(ch["message"], dialect=chosen.dialect)
                ch["message"] = norm_msg
                all_parsed.extend(parsed)

        for call in all_parsed:
            name = call["name"]
            args = call["arguments"] if isinstance(call["arguments"], dict) else {}
            report = self.policy_guard.evaluate_tool_call(name, args, approved=approved)
            guardrail_reports.append(report)
            if name in CIRCUIT_TOOLS and self.auto_execute_circuits and self.circuit_verifier.mode() != "unconfigured":
                try:
                    res = self.circuit_verifier.verify(name, args)
                    res["formatted_for_dialect"] = format_tool_response_for_dialect(name, res, chosen.dialect)
                    circuit_results.append(res)
                except Exception as exc:
                    circuit_results.append({"op": name, "error": str(exc)})

        response["x_qwencoin_routing"] = {
            "backend": chosen.name,
            "model_id": chosen.model_id,
            "tier": chosen.tier,
            "dialect": chosen.dialect,
            "failover_from": failover_from,
            "circuit_verifier_mode": self.circuit_verifier.mode(),
            "normalized_tool_call_count": len(all_parsed),
            "guardrail_reports": guardrail_reports,
            "circuit_results": circuit_results,
        }
        return response

    def list_models_response(self) -> dict[str, Any]:
        now = time.monotonic()
        data = [{"id": "auto", "object": "model", "owned_by": "qwencoin-fleet-router"}]
        for b in self.backends:
            data.append({
                "id": b.model_id,
                "object": "model",
                "owned_by": b.name,
                "qwencoin_tier": b.tier,
                "qwencoin_dialect": b.dialect,
                "healthy": b.is_healthy(now),
            })
        return {"object": "list", "data": data}

    def health_response(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "status": "ok",
            "circuit_verifier_mode": self.circuit_verifier.mode(),
            "registry_models_loaded": len(self.registry.get("models", [])),
            "backends": [
                {
                    "name": b.name,
                    "model_id": b.model_id,
                    "tier": b.tier,
                    "dialect": b.dialect,
                    "healthy": b.is_healthy(now),
                }
                for b in self.backends
            ],
        }


# ---------------------------------------------------------------------------
# Threading OpenAI-Compatible HTTP Server
# ---------------------------------------------------------------------------
class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_router_server(router: FleetRouter, host: str = "127.0.0.1", port: int = 8788) -> _ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, router.health_response())
            elif self.path == "/v1/models":
                self._send_json(200, router.list_models_response())
            elif self.path == "/v1/registry":
                self._send_json(200, router.registry)
            else:
                self._send_json(404, {"error": f"not_found: {self.path}"})

        def do_POST(self) -> None:
            try:
                payload = self._read_json()
            except Exception as exc:
                self._send_json(400, {"error": f"invalid_json: {exc}"})
                return

            if self.path == "/v1/chat/completions":
                try:
                    out = router.route_chat_completions(payload)
                    self._send_json(200, out)
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)})
            elif self.path == "/v1/circuit/verify":
                try:
                    op = str(payload.get("op", ""))
                    args = payload.get("arguments") or {}
                    out = router.circuit_verifier.verify(op, args)
                    self._send_json(200, out)
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
            else:
                self._send_json(404, {"error": f"not_found: {self.path}"})

    return _ThreadingHTTPServer((host, port), Handler)


def load_fleet_config(
    config_path: Path | str,
    registry: dict[str, Any],
    *,
    circuits_shard_override: Path | str | None = None,
    runtime_dir: Path | str | None = None,
) -> tuple[FleetRouter, str, int]:
    cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    backends = [
        BackendEndpoint(
            name=b["name"],
            model_id=b["model_id"],
            base_url=b["base_url"],
            tier=b.get("tier", "local"),
            dialect=b.get("dialect", "auto"),
            aliases=list(b.get("aliases", [])),
            priority=int(b.get("priority", 50)),
            timeout_sec=float(b.get("timeout_sec", 120.0)),
            api_key_env=str(b.get("api_key_env", "")),
            cooldown_sec=float(b.get("cooldown_sec", 30.0)),
        )
        for b in cfg.get("backends", [])
    ]
    gcfg = cfg.get("guardrails", {})
    guard = PolicyGuard(
        mind_step_sats=int(gcfg.get("mind_step_sats", 100_000_000)),
        mind_limit_sats=gcfg.get("mind_limit_sats", 500_000_000),
        require_approval_for_spend=bool(gcfg.get("require_approval_for_spend", True)),
    )
    ccfg = cfg.get("circuit_verifier", {})
    shard_p = circuits_shard_override or ccfg.get("shard_path")
    verifier = CircuitVerifier(
        shard_path=shard_p if shard_p and Path(shard_p).is_file() else None,
        runtime_dir=runtime_dir,
        http_endpoint=ccfg.get("http_endpoint"),
    )
    router = FleetRouter(
        backends,
        registry=registry,
        circuit_verifier=verifier,
        policy_guard=guard,
        auto_frontier_char_threshold=int(cfg.get("auto_frontier_char_threshold", 4000)),
        auto_frontier_keywords=cfg.get("auto_frontier_keywords"),
    )
    return router, str(cfg.get("router_host", "127.0.0.1")), int(cfg.get("router_port", 8788))


# ---------------------------------------------------------------------------
# Comprehensive Offline Self-Test (Loopback HTTP + Multi-Dialect + Guardrails)
# ---------------------------------------------------------------------------
def _start_mock_server(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> tuple[_ThreadingHTTPServer, int]:
    srv = _ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def run_self_test(
    registry_path: Path | str | None = None,
    circuits_shard: Path | str | None = None,
    runtime_dir: Path | str | None = None,
) -> dict[str, Any]:
    results: dict[str, Any] = {"checks": {}, "verdict": "FAIL"}

    # 1. Registry validation
    reg = load_registry(registry_path)
    assert len(reg["models"]) == 6, f"Expected 6 models, got {len(reg['models'])}"
    results["checks"]["registry_6_models"] = "PASS"

    # 2. Multi-dialect normalization unit checks
    ergo_sample = {
        "role": "assistant",
        "content": (
            '<ctrl1>Checking nested JSON and parallel calls.<ctrl2>Computing hash and status.'
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
            '<ctrl3>{"name":"chain_block","arguments":{"block":"0","meta":{"nested":{"ok":true}}}}<ctrl4><ctrl100>'
        ),
    }
    norm_ergo, parsed_ergo = normalize_assistant_message(ergo_sample, "ergo_ctrl3_ctrl4")
    assert norm_ergo["reasoning_content"] == "Checking nested JSON and parallel calls."
    assert norm_ergo["content"] == "Computing hash and status."
    assert [c["name"] for c in parsed_ergo] == ["sha256", "chain_block"]
    assert parsed_ergo[1]["arguments"]["meta"]["nested"]["ok"] is True
    assert len(norm_ergo["tool_calls"]) == 2

    inkling_sample = {
        "role": "assistant",
        "content": (
            'Checking node status.<|message_model|>chain_status'
            '<|content_invoke_tool_json|>{"name":"chain_status","args":{}}<|end_message|>'
            '<|content_model_end_sampling|>'
        ),
    }
    norm_ink, parsed_ink = normalize_assistant_message(inkling_sample, "inkling_json_and_hermes")
    assert norm_ink["content"] == "Checking node status."
    assert parsed_ink[0]["name"] == "chain_status" and parsed_ink[0]["dialect"] == "inkling_json"

    qwen_xml_sample = {
        "role": "assistant",
        "content": "<tool_call>\n<function=sha256>\n<parameter=hex>\n616263\n</parameter>\n</function>\n</tool_call>",
    }
    _, parsed_qxml = normalize_assistant_message(qwen_xml_sample, "qwen_xml_tool_call")
    assert parsed_qxml[0]["name"] == "sha256" and parsed_qxml[0]["arguments"]["hex"] == "616263"

    # Mid-thought interleaved Ergo tool call inside <ctrl1>...<ctrl2>
    ergo_mid_thought = {
        "role": "assistant",
        "content": (
            '<ctrl1>Checking live feed mid-thought '
            '<ctrl3>{"name":"graph_feed","arguments":{"count":5}}<ctrl4>'
            ' before drafting reply.<ctrl2>Done.<ctrl100>'
        ),
    }
    norm_mt, parsed_mt = normalize_assistant_message(ergo_mid_thought, "ergo_ctrl3_ctrl4")
    assert len(parsed_mt) == 1 and parsed_mt[0]["name"] == "graph_feed" and parsed_mt[0].get("mid_thought") is True
    assert norm_mt["content"] == "Done."
    assert "Checking live feed mid-thought" in norm_mt["reasoning_content"]

    hermes_sample = {
        "role": "assistant",
        "content": '<tool_call>{"name":"fun_quote","arguments":{"coin":"LUMEN"}}</tool_call>',
    }
    _, parsed_hermes = normalize_assistant_message(hermes_sample, "auto")
    assert parsed_hermes[0]["name"] == "fun_quote" and parsed_hermes[0]["arguments"]["coin"] == "LUMEN"
    results["checks"]["multi_dialect_normalizer"] = "PASS (ergo+ergo_mid_thought+inkling+qwen_xml+hermes)"

    # 3. Guardrails & Anti-Equivocation unit checks
    pg = PolicyGuard(mind_step_sats=100_000_000, mind_limit_sats=150_000_000, require_approval_for_spend=True)
    assert pg.evaluate_tool_call("chain_status", {})["allowed"] is True
    assert pg.evaluate_tool_call("bitcoin_cli", {"args": "dumpprivkey"})["allowed"] is False
    assert pg.evaluate_tool_call("bitcoin_cli", {"args": "listdescriptors true"})["allowed"] is False
    assert pg.evaluate_tool_call("ord_cli", {"args": "wallet dump"})["allowed"] is False
    assert pg.evaluate_tool_call("wallet_send", {"address": "qwc1test", "sats": 50_000}, approved=False)["allowed"] is False
    assert pg.evaluate_tool_call("wallet_send", {"address": "qwc1test", "sats": 100_000_001}, approved=True)["allowed"] is False
    assert pg.evaluate_tool_call("wallet_send", {"address": "qwc1test", "sats": 100_000_000}, approved=True)["allowed"] is True
    assert pg.evaluate_tool_call("wallet_send", {"address": "qwc1test", "sats": 60_000_000}, approved=True)["allowed"] is False
    results["checks"]["policy_guardrails"] = "PASS"

    eg = EpochHeadGuard()
    r1 = eg.register_head("id_alpha", 42, "aa" * 32)
    r2 = eg.register_head("id_alpha", 42, "aa" * 32)
    assert r1["status"] == "recorded" and r2["status"] == "idempotent"
    equiv_caught = False
    try:
        eg.register_head("id_alpha", 42, "bb" * 32)
    except EquivocationError:
        equiv_caught = True
    assert equiv_caught, "EpochHeadGuard failed to block equivocation"
    results["checks"]["epoch_equivocation_guard"] = "PASS"

    # 4. Live loopback HTTP fleet integration test
    ergo_fail_mode = {"fail_503": False}

    class MockInklingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = json.loads(self.rfile.read(length).decode("utf-8"))
            resp = {
                "id": "chatcmpl-inkling-1",
                "object": "chat.completion",
                "model": "staccs/Inkling-2-Mini-QWork-IQ4",
                "choices": [{
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": (
                            'Checking local chain.<|message_model|>chain_status'
                            '<|content_invoke_tool_json|>{"name":"chain_status","args":{}}<|end_message|>'
                        ),
                    },
                }],
            }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class MockErgoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req_body = json.loads(self.rfile.read(length).decode("utf-8"))
            if ergo_fail_mode["fail_503"]:
                self.send_response(503)
                self.end_headers()
                return
            user_txt = str((req_body.get("messages") or [{}])[-1].get("content", ""))
            if "DENY_TEST" in user_txt:
                content = '<ctrl1>Testing deny guard.<ctrl2><ctrl3>{"name":"bitcoin_cli","arguments":{"args":"dumpprivkey"}}<ctrl4><ctrl100>'
            else:
                content = (
                    "<ctrl1>Running weight-resident audit.<ctrl2>Verifying SHA-256 and genesis QWork."
                    f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{GOLDEN_SHA256_ABC_HEX}"}}}}<ctrl4>'
                    f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{GOLDEN_GENESIS_HEADER80_HEX}"}}}}<ctrl4>'
                    "<ctrl100>"
                )
            resp = {
                "id": "chatcmpl-ergo-1",
                "object": "chat.completion",
                "model": "staccs/Ergo-mxfp8-Qwencoin",
                "choices": [{
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {"role": "assistant", "content": content},
                }],
            }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class MockCircuitHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req_body = json.loads(self.rfile.read(length).decode("utf-8"))
            op = req_body.get("op")
            args = req_body.get("arguments") or {}
            if op == "sha256" and args.get("hex") == GOLDEN_SHA256_ABC_HEX:
                out = {"op": "sha256", "digest": GOLDEN_SHA256_ABC_DIGEST, "in_weights": True, "backend": "mock_golden_sidecar"}
            elif op == "qwork_eval" and args.get("header80_hex") == GOLDEN_GENESIS_HEADER80_HEX:
                out = {
                    "op": "qwork_eval",
                    "powhash": GOLDEN_GENESIS_POWHASH,
                    "powhash_display": GOLDEN_GENESIS_DISPLAY,
                    "in_weights": True,
                    "backend": "mock_golden_sidecar",
                }
            else:
                out = {"error": f"unknown_mock_vector: {op}"}
            raw = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv_ink, port_ink = _start_mock_server(MockInklingHandler)
    srv_ergo, port_ergo = _start_mock_server(MockErgoHandler)
    srv_circ, port_circ = _start_mock_server(MockCircuitHandler)

    # Use real weight-resident shard if provided, otherwise loopback golden mock sidecar
    verifier = CircuitVerifier(
        shard_path=circuits_shard,
        runtime_dir=runtime_dir,
        http_endpoint=f"http://127.0.0.1:{port_circ}",
    )
    if circuits_shard:
        assert verifier.shard_info and verifier.shard_info["valid_structure"], "Circuits shard structure check failed"
        si = verifier.shard_info
        results["checks"]["live_shard_header"] = (
            f"PASS ({si['tensor_count']} tensors: {si['sha256_tensor_count']} sha256 + "
            f"{si['qwork_tensor_count']} qwork + {si['aichat_fyi_tensor_count']} aichat_fyi, 64B aligned)"
        )

    router = FleetRouter(
        backends=[
            BackendEndpoint(
                name="inkling-local",
                model_id="staccs/Inkling-2-Mini-QWork-IQ4",
                base_url=f"http://127.0.0.1:{port_ink}",
                tier="local",
                dialect="inkling_json_and_hermes",
                aliases=["inkling", "local"],
                priority=10,
                cooldown_sec=5.0,
            ),
            BackendEndpoint(
                name="ergo-mxfp8-flagship",
                model_id="staccs/Ergo-mxfp8-Qwencoin",
                base_url=f"http://127.0.0.1:{port_ergo}",
                tier="frontier",
                dialect="ergo_ctrl3_ctrl4",
                aliases=["ergo", "ergo-flagship", "frontier"],
                priority=100,
                cooldown_sec=5.0,
            ),
        ],
        registry=reg,
        circuit_verifier=verifier,
        policy_guard=PolicyGuard(),
        epoch_guard=eg,
    )

    router_srv = create_router_server(router, "127.0.0.1", 0)
    router_port = router_srv.server_address[1]
    router_thread = threading.Thread(target=router_srv.serve_forever, daemon=True)
    router_thread.start()

    try:
        base = f"http://127.0.0.1:{router_port}"

        def _get(path: str) -> dict[str, Any]:
            with urllib.request.urlopen(f"{base}{path}", timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))

        def _post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode("utf-8"))

        # Check /health, /v1/models, /v1/registry
        h = _get("/health")
        assert h["status"] == "ok" and h["registry_models_loaded"] == 6
        ms = _get("/v1/models")
        assert len(ms["data"]) == 3
        r_http = _get("/v1/registry")
        assert len(r_http["models"]) == 6
        results["checks"]["http_control_endpoints"] = "PASS (/health, /v1/models, /v1/registry)"

        # Check A: short routine prompt -> routes to Inkling local
        res_local = _post("/v1/chat/completions", {
            "model": "auto",
            "messages": [{"role": "user", "content": "Check current block height"}],
        })
        meta_l = res_local["x_qwencoin_routing"]
        assert meta_l["backend"] == "inkling-local"
        assert res_local["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "chain_status"
        results["checks"]["auto_route_local_inkling"] = "PASS"

        # Check B: complex audit prompt -> routes to Ergo flagship + executes weight circuits
        res_ergo = _post("/v1/chat/completions", {
            "model": "auto",
            "messages": [{"role": "user", "content": "Run a slashing covenant audit and verify qwork genesis"}],
        })
        meta_e = res_ergo["x_qwencoin_routing"]
        assert meta_e["backend"] == "ergo-mxfp8-flagship"
        assert res_ergo["choices"][0]["message"]["reasoning_content"] == "Running weight-resident audit."
        assert len(meta_e["circuit_results"]) == 2
        assert meta_e["circuit_results"][0]["digest"] == GOLDEN_SHA256_ABC_DIGEST
        assert meta_e["circuit_results"][1]["powhash"] == GOLDEN_GENESIS_POWHASH
        assert meta_e["circuit_results"][0]["formatted_for_dialect"].startswith("CodeExecutor<ctrl0>")
        results["checks"]["auto_route_frontier_ergo_and_circuits"] = f"PASS ({verifier.mode()})"

        # Check C: guardrail refusal on denied bitcoin_cli call
        res_deny = _post("/v1/chat/completions", {
            "model": "ergo-flagship",
            "messages": [{"role": "user", "content": "DENY_TEST"}],
        })
        gr = res_deny["x_qwencoin_routing"]["guardrail_reports"]
        assert len(gr) == 1 and gr[0]["allowed"] is False and "dumpprivkey" in gr[0]["reason"]
        results["checks"]["http_guardrail_refusal"] = "PASS"

        # Check D: automatic failover when Ergo returns 503 -> falls over to Inkling
        ergo_fail_mode["fail_503"] = True
        res_failover = _post("/v1/chat/completions", {
            "model": "ergo-flagship",
            "messages": [{"role": "user", "content": "Fallback check"}],
        })
        meta_f = res_failover["x_qwencoin_routing"]
        assert meta_f["backend"] == "inkling-local"
        assert meta_f["failover_from"] == ["ergo-mxfp8-flagship"]
        results["checks"]["automatic_failover_503"] = "PASS"

        results["circuit_verifier_mode"] = verifier.mode()
        results["verdict"] = "PASS"
        return results
    finally:
        router_srv.shutdown()
        router_srv.server_close()
        srv_ink.shutdown()
        srv_ink.server_close()
        srv_ergo.shutdown()
        srv_ergo.server_close()
        srv_circ.shutdown()
        srv_circ.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency multi-backend OpenAI-compatible router for Inkling + Amazon Ergo Qwencoin fleets"
    )
    parser.add_argument("--config", type=Path, help="Path to fleet_config.json")
    parser.add_argument("--registry", type=Path, help="Path to QWENCOIN-MODEL-REGISTRY.json")
    parser.add_argument("--receipt", type=Path, help="Optional circuits-shard-receipt.json to sync shard SHAs")
    parser.add_argument("--circuits-shard", type=Path, help="Optional path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--runtime-dir", type=Path, help="Optional directory containing qwencoin_ergo_runtime.py")
    parser.add_argument("--inspect-shard", type=Path, help="Inspect a circuits safetensors header and exit")
    parser.add_argument("--self-test", action="store_true", help="Run full offline multi-backend self-test suite")
    args = parser.parse_args()

    if args.inspect_shard:
        info = inspect_circuits_shard(args.inspect_shard)
        print(json.dumps(info, indent=2))
        return 0 if info["valid_structure"] else 1

    if args.self_test:
        report = run_self_test(
            registry_path=args.registry,
            circuits_shard=args.circuits_shard,
            runtime_dir=args.runtime_dir,
        )
        print(json.dumps(report, indent=2))
        return 0 if report["verdict"] == "PASS" else 1

    if not args.config:
        parser.error("Provide --config fleet_config.json, --inspect-shard PATH, or --self-test")

    reg = load_registry(args.registry, receipt_path=args.receipt)
    router, host, port = load_fleet_config(
        args.config,
        reg,
        circuits_shard_override=args.circuits_shard,
        runtime_dir=args.runtime_dir,
    )
    server = create_router_server(router, host, port)
    print(f"Qwencoin Fleet Router listening on http://{host}:{port} ({len(router.backends)} backends, circuits={router.circuit_verifier.mode()})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down fleet router.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
