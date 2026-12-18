#!/usr/bin/env python3
"""Universal Leanify Baker: turn ANY open-weights Hugging Face safetensors model
(Amazon Ergo, Qwen3, Qwen3.5, DeepSeek, Llama, Gemma, GLM, Mistral, etc.) into a
warrant-sharded Leanify/1 model in one command.

Subcommands:
  bake-shard      Compile or validate `model-leanify-circuits.safetensors` (128 KB-RAM
                  RV32IM+Zba chip layers prefixed `leanify.chip.*` + embedded Lean 4
                  kernel firmware `leanify.fw.elf`/`leanify.fw.rom` + full metadata).
  bake-template   Auto-detect a model's chat template dialect (Amazon Ergo,
                  Qwen/Hermes, Llama/Mistral, or Generic OpenAI-tools Jinja) and
                  inject the `leanify` tool schema + Leanify claim-channel preface
                  while preserving explicit `tools` (including `tools=[]`) character-
                  for-character with zero `llama.cpp` `minja`-unsafe `\\uXXXX` escapes.
  bake-repo       Generate strict-loader-safe dual-index metadata
                  (`leanify-circuits.safetensors.index.json`, strict base
                  `model.safetensors.index.json`, collision-checked
                  `model.merged.safetensors.index.json`, additive `config.json`
                  `"leanify"` descriptor), preserve upstream `LICENSE*` files verbatim,
                  emit an honest model card with explicit Leanify non-claims, and
                  support `--dry-run` or zero-disk HF server-side `CommitOperationCopy`
                  publishing (`--publish`).
  bake            One-command end-to-end pipeline chaining `bake-shard`, `bake-template`,
                  and `bake-repo`.

For Qwen3.5 models, in-stream chip merging (`rv1` layout: chip layers first, widened Qwen
layers muted on chip tokens, `<|rv:FAM:p|>` special tokens appended) is supported via the
vendored `vendor/qwenputer/chipformer/rv/merge.py` helper (`build_qwen35_rv1_merged`).
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
for _p in (str(HERE), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import qwencoin_bake as qb  # noqa: E402

try:
    from leanify.rails.spec import (
        LEAN_GITHASH,
        LEAN_VERSION,
        LEANIFY_CLAIM_CHANNEL_PREFACE,
        LEANIFY_NON_CLAIMS,
        LEANIFY_TOOL,
        LKB_VERSION,
        NANODA_VERSION,
    )
except ImportError:  # Standalone fallback (byte-identical to leanify/rails/spec.py)
    LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
    LEAN_VERSION = "v4.36.0"
    NANODA_VERSION = "0.4.17"
    LKB_VERSION = 2
    LEANIFY_TOOL = {
        "type": "function",
        "function": {
            "name": "leanify",
            "description": (
                "Check a Lean 4 export 3.1.0 declaration (NDJSON or hex-encoded LKB v2) or run a "
                "resident pure step on the compiled Lean 4 kernel. Returns kernel verdict lines "
                "(derived[], derived[S], admitted[S], reject(rule, idx), selected[S], or search_exhausted)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "fragment": {
                        "type": "string",
                        "description": "Lean 4 export 3.1.0 NDJSON fragment or hex-encoded LKB v2 span to check.",
                    },
                    "mode": {
                        "type": "string",
                        "description": "Optional kernel mode: check (default), canonical, search, tactic, elab, select, or env_check.",
                    },
                    "fuel": {
                        "type": "integer",
                        "description": "Optional deterministic fuel bound for search, tactic, elab, select, or env_check.",
                    },
                },
                "required": ["fragment"],
            },
        },
    }
    LEANIFY_CLAIM_CHANNEL_PREFACE = (
        "LEANIFY CLAIM CHANNEL (MANDATORY): One claim channel governs math, logic, rules, and philosophy. "
        "Free prose is never a verdict; trust starts only at a kernel verdict token from leanify "
        "(derived[] or derived[S]). derived[S] keeps axiom set S attached -- dropping S in later tokens is "
        "a broken trace. admitted[S] is debt, not self-trust. reject(rule, idx) and search_exhausted are "
        "never premises; on reject, repair the term or withdraw the step. Any guarded tool call (spending, "
        "custody signing, vote gossip, position acts, or protocol claims) requires a matching prior derived "
        "verdict in the same stream whose canonical print matches byte-for-byte."
    )
    LEANIFY_NON_CLAIMS = (
        "Not a model that finds proofs it could not already propose (except within the pinned fuel-bounded search fragment).",
        "Not a check of English, and not a neural classifier of whether a sentence was philosophy.",
        "Not a decision procedure for which philosophical axioms are the right ones; axioms stay printed on derived[S].",
        "Not Mathlib, tactics, or the C++ elaborator compiled into weights; Mathlib is warranted replay input.",
        "Not a Solana node or chain; only pinned pure slices are baked alongside equivalence theorems.",
        "Not custody keys, consensus replacement, or a new work function; QWork remains the work function.",
        "Not a model that trusts itself more by tone; self-trust grows strictly by kernel-checked theorems and shrinks by hashed rollback.",
        "Not a proof that natural-language rules or figures agree; mechanical checks, official records, and dual readings stay tagged outside the derived[] claim channel.",
    )


# ---------------------------------------------------------------------------
# Canonical Leanify Constants
# ---------------------------------------------------------------------------

LEANIFY_SHARD_NAME = "model-leanify-circuits.safetensors"
LEANIFY_INDEX_NAME = "leanify-circuits.safetensors.index.json"
LEANIFY_RECEIPT_NAME = "leanify-shard-receipt.json"
LEANIFY_MANIFEST_NAME = "LEANIFY-BAKE-MANIFEST.json"
BASE_INDEX_NAME = qb.BASE_INDEX_NAME
MERGED_INDEX_NAME = qb.MERGED_INDEX_NAME

LEANIFY_TOOLS: list[dict[str, Any]] = [LEANIFY_TOOL]

LEANIFY_MID_THOUGHT_DIRECTIVES: dict[str, str] = {
    "ergo": (
        "Mid-thought framing (Ergo): inside your reasoning block (<ctrl1>...<ctrl2>), invoke `leanify` "
        "via <ctrl3>{\"name\":\"leanify\",\"arguments\":...}<ctrl4> before relying on any math, logic, "
        "rule, or philosophical derivation; withdraw or repair any step that returns `reject(rule, idx)`."
    ),
    "qwen_hermes": (
        "Mid-thought framing (Qwen/Hermes): inside <think>...</think>, invoke `leanify` via "
        "<tool_call>...</tool_call> and read <tool_response>...</tool_response> before relying on any "
        "math, logic, rule, or philosophical derivation; withdraw or repair any step that returns `reject(rule, idx)`."
    ),
    "llama_mistral": (
        "Mid-thought framing (Llama/Mistral): invoke `leanify` before relying on any math, logic, rule, "
        "or philosophical derivation; withdraw or repair any step that returns `reject(rule, idx)`."
    ),
    "generic_openai": (
        "Mid-thought framing: invoke `leanify` during reasoning before relying on any math, logic, rule, "
        "or philosophical derivation; withdraw or repair any step that returns `reject(rule, idx)`."
    ),
}

DEFAULT_RECEIPT_CANDIDATES: tuple[Path, ...] = (
    REPO_ROOT / "leanify" / "receipts" / "bake" / LEANIFY_RECEIPT_NAME,
)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


# ---------------------------------------------------------------------------
# Qwen3.5 Merged Layout Helper (`rv1` via vendored `rv/merge.py`)
# ---------------------------------------------------------------------------


def qwen35_rv1_merge_descriptor(upstream_config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Describe the optional Qwen3.5 in-stream `rv1` merge layout referencing vendored `rv/merge.py`."""
    archs = list((upstream_config or {}).get("architectures") or [])
    model_type = str((upstream_config or {}).get("model_type") or "")
    is_qwen35 = any("Qwen3_5" in a or "Qwen3.5" in a for a in archs) or model_type.startswith("qwen3_5")
    return {
        "upstream_is_qwen35": is_qwen35,
        "layout": "rv1",
        "merge_module": "vendor/qwenputer/chipformer/rv/merge.py",
        "bridge_module": "vendor/qwenputer/chipformer/rv/bridge.py",
        "mute_module": "vendor/qwenputer/chipformer/q35/mute.py",
        "chat_module": "vendor/qwenputer/chipformer/rv/chat.py",
        "chip_token_pattern": "<|rv:FAM:p|>",
        "summary": (
            "Chip layers placed first (128 KB RAM RV32IM+Zba), Qwen3.5 layers widened and muted on chip "
            "tokens, text features embedded in chip dims with <tool_call>/</tool_call> flags, and RV32 "
            "chip tokens appended after text vocabulary as <|rv:FAM:p|> specials."
        ),
    }


def build_qwen35_rv1_merged(
    src_dir: Path,
    dst_dir: Path,
    *,
    mute_qwen: bool = True,
    hidden: int | None = None,
    ballast: int | None = None,
) -> dict[str, Any]:
    """Merge the 128 KB-RAM Leanify RV32 chip directly into a local Qwen3.5 checkpoint (layout `rv1`)."""
    from leanify import chip

    chip.modules()  # sets RAM_WORDS = 2^15 (128 KB) before building the RV32 core
    from chipformer.rv import merge as rv_merge

    return rv_merge.build_merged(src_dir, dst_dir, mute_qwen=mute_qwen, hidden=hidden, m=ballast)


# ---------------------------------------------------------------------------
# Pillar 1: `bake-shard` — Build / Validate `model-leanify-circuits.safetensors`
# ---------------------------------------------------------------------------


def load_leanify_receipt(
    receipt_path: Path | None = None,
    shard_path: Path | None = None,
) -> dict[str, Any]:
    """Load and validate a Leanify shard receipt from JSON or directly from a safetensors shard."""
    from leanify.chip.shard import validate_leanify_shard

    if receipt_path is not None and receipt_path.is_file():
        rec = json.loads(receipt_path.read_text(encoding="utf-8"))
        _require(int(rec.get("chip_tensor_count", 0)) >= 1, "Invalid Leanify receipt: missing chip tensors")
        _require(int(rec.get("fw_tensor_count", 0)) >= 2, "Invalid Leanify receipt: missing firmware tensors")
        _require(bool(rec.get("shard_sha256")), "Invalid Leanify receipt: missing shard_sha256")
        _require(bool(rec.get("tensor_names")), "Invalid Leanify receipt: missing tensor_names")
        return rec
    if shard_path is not None and shard_path.is_file():
        return validate_leanify_shard(shard_path, expected_sha256=None)
    for cand in DEFAULT_RECEIPT_CANDIDATES:
        if cand.is_file():
            return load_leanify_receipt(receipt_path=cand)
    raise FileNotFoundError(
        "Provide --leanify-receipt PATH or --leanify-shard PATH (or --firmware-elf PATH to build the shard)."
    )


def build_leanify_index(receipt: dict[str, Any]) -> dict[str, Any]:
    from leanify.chip.shard import build_leanify_index as _build_idx

    return _build_idx(receipt)


def build_merged_index_with_leanify(
    base_index: dict[str, Any],
    leanify_index: dict[str, Any],
    *,
    circuits_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build collision-checked `model.merged.safetensors.index.json` across base (+ optional qwencoin) + leanify."""
    base_wm = dict(base_index["weight_map"])
    lean_wm = dict(leanify_index["weight_map"])
    circ_wm = dict(circuits_index["weight_map"]) if circuits_index is not None else {}

    overlap_bl = set(base_wm.keys()) & set(lean_wm.keys())
    _require(not overlap_bl, f"Tensor name collision between base model and Leanify circuits: {sorted(overlap_bl)[:5]}")
    if circ_wm:
        overlap_bc = set(base_wm.keys()) & set(circ_wm.keys())
        _require(not overlap_bc, f"Tensor name collision between base model and Qwencoin circuits: {sorted(overlap_bc)[:5]}")
        overlap_cl = set(circ_wm.keys()) & set(lean_wm.keys())
        _require(not overlap_cl, f"Tensor name collision between Qwencoin and Leanify circuits: {sorted(overlap_cl)[:5]}")

    merged_wm: dict[str, str] = {}
    merged_wm.update(base_wm)
    if circ_wm:
        merged_wm.update(circ_wm)
    merged_wm.update(lean_wm)

    base_size = int(base_index.get("metadata", {}).get("total_size", 0))
    circ_size = int(circuits_index["metadata"]["total_size"]) if circuits_index is not None else 0
    lean_size = int(leanify_index["metadata"]["total_size"])

    meta: dict[str, Any] = {
        "total_size": base_size + circ_size + lean_size,
        "base_total_size": base_size,
        "leanify_total_size": lean_size,
        "base_tensors": len(base_wm),
        "leanify_tensors": len(lean_wm),
        "total_tensors": len(merged_wm),
        "note": (
            "Unified inspection index combining base model weights and Leanify circuit weights"
            + (" (plus Qwencoin consensus circuits)" if circ_wm else "")
            + ". Stock vLLM/SGLang/Transformers read `model.safetensors.index.json` instead."
        ),
    }
    if circ_wm:
        meta["circuits_total_size"] = circ_size
        meta["circuits_tensors"] = len(circ_wm)
    return {"metadata": meta, "weight_map": merged_wm}


# ---------------------------------------------------------------------------
# Pillar 2: `bake-template` — Multi-Dialect Leanify Tool & Claim-Channel Injection
# ---------------------------------------------------------------------------


def bake_leanify_template(
    template: str,
    *,
    tools: list[dict[str, Any]] | None = None,
    preface: str = LEANIFY_CLAIM_CHANNEL_PREFACE,
    dialect: str = "auto",
    include_mid_thought: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Auto-detect dialect and inject `leanify` tool + claim-channel preface across all 4 dialects.

    Invariants:
      1. When `tools` is omitted or `None`, injects `LEANIFY_TOOL` + Leanify claim-channel preface.
      2. When caller passes explicit `tools=[]` or `tools=[...]`, output matches upstream
         CHARACTER-FOR-CHARACTER.
      3. Strictly idempotent and losslessly reversible via `qwencoin_bake.strip_qwencoin_baking`.
      4. Zero `llama.cpp` `minja`-unsafe `\\uXXXX` / `\\UXXXXXXXX` / `\\xXX` escapes.
    """
    catalog = LEANIFY_TOOLS if tools is None else tools
    stock = qb.strip_qwencoin_baking(template)
    det = qb.detect_template_dialect(stock)
    chosen = det["dialect"] if dialect == "auto" else dialect
    _require(
        chosen in ("ergo", "qwen_hermes", "llama_mistral", "generic_openai"),
        f"Unsupported dialect: {chosen}",
    )

    effective_preface = preface
    if include_mid_thought:
        directive = LEANIFY_MID_THOUGHT_DIRECTIVES[chosen]
        if directive not in effective_preface:
            effective_preface = f"{effective_preface} {directive}"

    baked, info = qb.bake_template(
        stock,
        tools=catalog,
        preface=effective_preface,
        dialect=chosen,
        include_mid_thought=False,
    )
    info["mid_thought_enabled"] = include_mid_thought
    info["leanify_baked"] = True
    return baked, info


def bake_leanify_templates_in_dir(
    src_dir: Path,
    out_dir: Path,
    *,
    tools: list[dict[str, Any]] | None = None,
    preface: str = LEANIFY_CLAIM_CHANNEL_PREFACE,
    dialect: str = "auto",
    include_mid_thought: bool = False,
) -> dict[str, Any]:
    """Detect and bake `chat_template.jinja` and/or embedded `tokenizer_config.json["chat_template"]`."""
    jinja_src = src_dir / "chat_template.jinja"
    tok_cfg_src = src_dir / "tokenizer_config.json"

    baked_files: list[str] = []
    detected_info: dict[str, Any] | None = None
    template_source: str | None = None

    if jinja_src.is_file():
        raw = jinja_src.read_text(encoding="utf-8")
        baked, info = bake_leanify_template(
            raw, tools=tools, preface=preface, dialect=dialect, include_mid_thought=include_mid_thought
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "chat_template.jinja").write_text(baked, encoding="utf-8", newline="\n")
        baked_files.append("chat_template.jinja")
        detected_info = info
        template_source = "chat_template.jinja"

    if tok_cfg_src.is_file():
        tok_cfg = json.loads(tok_cfg_src.read_text(encoding="utf-8"))
        ct = tok_cfg.get("chat_template")
        if isinstance(ct, str) and ct.strip():
            baked, info = bake_leanify_template(
                ct, tools=tools, preface=preface, dialect=dialect, include_mid_thought=include_mid_thought
            )
            tok_cfg["chat_template"] = baked
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "tokenizer_config.json").write_text(
                json.dumps(tok_cfg, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            baked_files.append("tokenizer_config.json")
            if detected_info is None:
                detected_info = info
                template_source = "tokenizer_config.json"
            else:
                template_source = "chat_template.jinja+tokenizer_config.json"
        elif isinstance(ct, list) and ct:
            changed = False
            new_list = []
            for entry in ct:
                if isinstance(entry, dict) and isinstance(entry.get("template"), str):
                    entry_copy = dict(entry)
                    baked_entry, info = bake_leanify_template(
                        entry["template"],
                        tools=tools,
                        preface=preface,
                        dialect=dialect,
                        include_mid_thought=include_mid_thought,
                    )
                    entry_copy["template"] = baked_entry
                    new_list.append(entry_copy)
                    changed = True
                    if detected_info is None:
                        detected_info = info
                else:
                    new_list.append(entry)
            if changed:
                tok_cfg["chat_template"] = new_list
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "tokenizer_config.json").write_text(
                    json.dumps(tok_cfg, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
                baked_files.append("tokenizer_config.json")
                template_source = (
                    "chat_template.jinja+tokenizer_config.json"
                    if template_source
                    else "tokenizer_config.json"
                )

    return {
        "baked": bool(baked_files),
        "baked_files": baked_files,
        "template_source": template_source,
        "dialect_info": detected_info,
    }


# ---------------------------------------------------------------------------
# Pillar 3: `bake-repo` — Dual-Index Metadata, Config, Model Card & HF Copy
# ---------------------------------------------------------------------------


def build_leanify_config_block(
    *,
    upstream_config: dict[str, Any],
    upstream_repo: str,
    upstream_sha: str | None,
    base_index: dict[str, Any] | None,
    receipt: dict[str, Any],
    template_result: dict[str, Any],
    mode: str,
    include_merged_index: bool,
    baker_id: str = "leanify-universal-baker/1.0",
) -> dict[str, Any]:
    """Build the additive top-level `"leanify"` descriptor for `config.json`."""
    base_shards = sorted(set(base_index["weight_map"].values())) if base_index else []
    dialect_info = template_result.get("dialect_info") or {}
    fw = receipt.get("firmware") or {}
    return {
        "schema_version": "1.0",
        "baker": baker_id,
        "distribution_mode": mode,
        "loader_mode": "dual-index-strict-safe",
        "upstream_repo": upstream_repo,
        "upstream_commit": upstream_sha or "local",
        "architectures": upstream_config.get("architectures") or [],
        "model_type": upstream_config.get("model_type") or "unknown",
        "base_shards_count": len(base_shards),
        "base_tensors_count": len(base_index["weight_map"]) if base_index else 0,
        "leanify_shard": receipt.get("shard_filename", LEANIFY_SHARD_NAME),
        "leanify_index": LEANIFY_INDEX_NAME,
        "merged_index": MERGED_INDEX_NAME if (include_merged_index and base_index is not None) else None,
        "leanify_shard_bytes": int(receipt["shard_bytes"]),
        "leanify_shard_sha256": str(receipt["shard_sha256"]),
        "leanify_tensor_bytes": int(receipt["tensor_bytes"]),
        "leanify_tensor_count": int(receipt["tensor_count"]),
        "chip_tensor_count": int(receipt["chip_tensor_count"]),
        "fw_tensor_count": int(receipt["fw_tensor_count"]),
        "leanify_dtypes": ["BF16", "U32", "U8"],
        "firmware_filename": fw.get("filename"),
        "firmware_sha256": fw.get("elf_sha256"),
        "firmware_rom_sha256": fw.get("rom_sha256"),
        "firmware_drom_dynamic": bool(fw.get("drom_dynamic", False)),
        "pins_table_sha256": receipt.get("pins_table_sha256"),
        "pins_digests_sha256": receipt.get("pins_digests_sha256"),
        "lkb_version": int(receipt.get("lkb_version", LKB_VERSION)),
        "lean_version": str(receipt.get("lean_version", LEAN_VERSION)),
        "lean_githash": str(receipt.get("lean_githash", LEAN_GITHASH)),
        "nanoda_version": str(receipt.get("nanoda_version", NANODA_VERSION)),
        "circuit_stats": receipt.get("circuit_stats"),
        "memory_map": receipt.get("memory_map"),
        "qwen35_merged_layout": qwen35_rv1_merge_descriptor(upstream_config),
        "chat_template_baked": bool(template_result.get("baked")),
        "chat_template_dialect": dialect_info.get("dialect") if template_result.get("baked") else None,
        "chat_template_subdialect": dialect_info.get("subdialect") if template_result.get("baked") else None,
        "chat_template_tool_syntax": dialect_info.get("tool_call_syntax") if template_result.get("baked") else None,
        "chat_template_source": template_result.get("template_source"),
        "baked_tool_count": int(dialect_info.get("baked_tool_count", 0)) if template_result.get("baked") else 0,
        "mid_thought_enabled": bool(dialect_info.get("mid_thought_enabled", False)) if template_result.get("baked") else False,
    }


def build_baked_config(
    upstream_config: dict[str, Any],
    upstream_repo: str,
    upstream_sha: str | None,
    base_index: dict[str, Any] | None,
    receipt: dict[str, Any],
    template_result: dict[str, Any],
    mode: str,
    include_merged_index: bool,
) -> dict[str, Any]:
    cfg = json.loads(json.dumps(upstream_config))
    cfg["leanify"] = build_leanify_config_block(
        upstream_config=upstream_config,
        upstream_repo=upstream_repo,
        upstream_sha=upstream_sha,
        base_index=base_index,
        receipt=receipt,
        template_result=template_result,
        mode=mode,
        include_merged_index=include_merged_index,
    )
    return cfg


LEANIFY_BOOKEND_TOP_START = "<!-- LEANIFY_BOOKEND_TOP_START -->"
LEANIFY_BOOKEND_TOP_END = "<!-- LEANIFY_BOOKEND_TOP_END -->"
LEANIFY_BOOKEND_BOTTOM_START = "<!-- LEANIFY_BOOKEND_BOTTOM_START -->"
LEANIFY_BOOKEND_BOTTOM_END = "<!-- LEANIFY_BOOKEND_BOTTOM_END -->"

URL_LEANIFY_COLLECTION = "https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04"
URL_LEANIFY_KERNEL = "https://huggingface.co/staccs/Leanify-1-Kernel"
URL_LEANIFY_SAMPLES = "https://huggingface.co/datasets/staccs/leanify-1-samples"
URL_QWENCOIN_GITHUB = "https://github.com/staccdotsol/qwencoin"


def build_leanify_marketing_top_bookend(
    *,
    upstream_repo: str | None = None,
    include_qwencoin: bool = False,
) -> str:
    """Build the top pure-marketing-collateral hero bookend (aligned 100% with spec/01 & spec/02)."""
    stack_line = (
        "Verify-gated sidecar **Qwencoin** consensus circuits (`SHA-256` + `QWork/1`) paired by default with the **Leanify/1** Lean 4 warrant shard"
        if include_qwencoin
        else "A **Leanify/1** Lean 4 warrant shard"
    )
    base_line = f" alongside unmodified [{upstream_repo}](https://huggingface.co/{upstream_repo}) (`0` base bits modified)" if upstream_repo else " alongside any unmodified open-weights Hugging Face model (`0` base bits modified)"
    return f"""{LEANIFY_BOOKEND_TOP_START}
> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone. The non-claims are the product.**

{stack_line}{base_line}. The model may still talk freely, but it cannot promote a step (mathematical, logical, protocol, or philosophical) unless a compiled Lean 4 kernel in that same stream has typed it. Every circuit weight is an exact coefficient times a power of two; nothing in the checker is learned.

| Product Capability | What Ships in the Weights & Stream |
|---|---|
| **Quoted assistants** | A chat you can cite, because a citation is a kernel verdict (`derived[]` or `derived[S]`), never a fluent paragraph. Unchecked speech stays unchecked, never promoted by tone. |
| **Axiom packages** | Philosophy, policy, statutes, and protocol rules enter as named, hashed axiom sets. `derived[S]` keeps `S` on the label; dropping `S` in later tokens is a broken trace. |
| **Actions with the judgment attached** | Spending, custody signing, vote gossip, and game-theoretic position acts require a matching prior `derived` warrant in the same stream. The shard holds no keys; the node refuses to move without the warrant. |
| **Insurance-grade split** | The proposer is an ordinary open-weights model and is not insurable. The checker is a compiled Lean 4 kernel, dual-oracled against pinned Lean `{LEAN_VERSION}` and `nanoda {NANODA_VERSION}`, replayable without the weights that guessed the term. **You insure the warrant, not the personality.** |

**Beyond "Lean in models" (all 4 reasoning layers, [`spec/00`..`06`]({URL_QWENCOIN_GITHUB}/tree/main/leanify/spec)):**
- **Construction:** prose is never a verdict; relied-upon sentences must match `canonical(type)` byte-for-byte on a resident SHA-256 verdict ledger, and `reject(rule, idx)` forces repair or withdrawal.
- **Premise choice:** assumptions stay hash-pinned on `derived[S]` (`admitted[S]` is debt; dropping `S` breaks the trace); `select_axioms` tests consistency, charter coverage, and minimality, returning `no_pick` (intersection only) on ties.
- **Problem framing & assumption checks:** acts require an explicit finite `Game G` (exact `Rat` payoffs, hidden info sets, off-path leaves, `(channel, collapse, intensity, enforceability)`). Assumptions about other actors or Nature are strategies inside `G`; changing payoffs or dropping branches breaks `SHA-256(encodeGame(G))`.
- **Solution criteria:** compiled exact-rational `nash_step` (`BestReply(tau) < Dominant < PureNash < MixedNash(k)`) over `Hold` (`live`), `Endorse` (`closing`), and `Exercise` (`done`, only when exercise beats option value), plus custody (`BIP340` + `permitted(payload)`) and `valid_vote` gates.

*The metric is fewer held claims. The demo is a model withdrawing a step it would have kept.*
{LEANIFY_BOOKEND_TOP_END}"""


def build_leanify_marketing_bottom_bookend(*, baker_script: str = "bake/leanify_bake.py") -> str:
    """Build the bottom pure-marketing-collateral CTA & ecosystem footer bookend."""
    if baker_script == "bake/qwencoin_bake.py":
        cta_cmd = """```bash
python bake/qwencoin_bake.py bake \\
  --upstream-repo Qwen/Qwen3-32B \\
  --target-repo your-org/Qwen3-32B-Qwencoin \\
  --circuits-receipt ergo/circuits-shard-receipt.json \\
  --circuits-source-repo staccs/Ergo-dspark-Qwencoin \\
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \\
  --leanify-source-repo staccs/Leanify-1-Kernel \\
  --out-dir ./staged/Qwen3-32B-Qwencoin --mid-thought --publish
```"""
    else:
        cta_cmd = """```bash
python bake/leanify_bake.py bake \\
  --upstream-repo Qwen/Qwen3-4B-Instruct-2507 \\
  --target-repo your-org/Qwen3-4B-Instruct-2507-Leanify \\
  --leanify-receipt leanify/receipts/bake/leanify-shard-receipt.json \\
  --leanify-source-repo staccs/Leanify-1-Kernel \\
  --out-dir ./staged/Qwen3-4B-Leanify --mid-thought --publish
```"""
    return f"""{LEANIFY_BOOKEND_BOTTOM_START}
---

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

### Bake Any Open-Weights HF Model in One Command (Zero Local Base Weight Download)

{cta_cmd}

### Explore the Leanify/1 & Qwencoin Ecosystem

- **Leanify HF Collection:** [staccs/leanify]({URL_LEANIFY_COLLECTION})
- **Canonical Warrant Shard, Firmware & Receipts:** [staccs/Leanify-1-Kernel]({URL_LEANIFY_KERNEL})
- **8-Category Kernel-Checked Samples Dataset:** [staccs/leanify-1-samples]({URL_LEANIFY_SAMPLES})
- **Source Code, Formal Specs & Universal Bakers:** [staccdotsol/qwencoin]({URL_QWENCOIN_GITHUB})
{LEANIFY_BOOKEND_BOTTOM_END}"""


def build_leanify_non_claims_markdown() -> str:
    """Render the explicit Leanify/1 non-claims section (spec/00 §8, spec/01)."""
    bullets = "\n".join(f"- {nc}" for nc in LEANIFY_NON_CLAIMS)
    return (
        "## Leanify/1 Non-Claims (The Non-Claims Are the Product)\n\n"
        "Leanify/1 is a **warrant shard**, not a fine-tune. The base model proposes; the compiled "
        "Lean 4 kernel shard disposes. The metric is fewer held claims; the demo is a model "
        "withdrawing a step it would have kept.\n\n"
        f"{bullets}\n\n"
        "| It does not | What that guarantees |\n"
        "|---|---|\n"
        "| Find proofs the proposer could not already write (outside pinned fuel-bounded search) | No forged certificates. A warrant exists only if the circuit accepted a term. |\n"
        "| Grade English or classify prose as philosophy | One claim channel. Prose, however confident, is never a premise. |\n"
        "| Pick the true philosophical axioms | Axioms stay printed on `derived[S]`. Dropping `S` in later tokens is a broken trace. |\n"
        "| Bake Mathlib, tactics, or the C++ elaborator into weights | Libraries and rules are warranted replay input; weight budget stays fixed. |\n"
        "| Replace QWork, hold custody keys, or fork consensus | Same dual-index layout and native tool-call slot as `sha256`; the node enforces warrants before acting. |\n"
    )


def build_leanify_model_card(
    target_repo: str,
    upstream_repo: str,
    upstream_sha: str | None,
    upstream_config: dict[str, Any],
    upstream_fm: dict[str, Any],
    base_index: dict[str, Any] | None,
    merged_index: dict[str, Any] | None,
    receipt: dict[str, Any],
    template_result: dict[str, Any],
    preserved_licenses: list[dict[str, Any]],
    mode: str,
) -> str:
    """Generate an honest, license-compliant Hugging Face model card for a Leanify-baked repo."""
    fm_lines = ["---"]
    fm_lines.append(f"library_name: {upstream_fm.get('library_name', 'transformers')}")
    fm_lines.append(f"base_model: {upstream_repo}")

    if "license" in upstream_fm:
        fm_lines.append(f"license: {upstream_fm['license']}")
    elif preserved_licenses:
        fm_lines.append("license: other")
    if "license_name" in upstream_fm:
        fm_lines.append(f"license_name: {upstream_fm['license_name']}")
    if "license_link" in upstream_fm:
        local_lic_names = {lic["filename"] for lic in preserved_licenses}
        raw_link = str(upstream_fm["license_link"])
        matched_local = next((name for name in sorted(local_lic_names) if raw_link.endswith(name)), None)
        fm_lines.append(f"license_link: {matched_local or raw_link}")
    elif preserved_licenses and upstream_fm.get("license") == "other":
        fm_lines.append(f"license_link: {preserved_licenses[0]['filename']}")

    if "pipeline_tag" in upstream_fm:
        fm_lines.append(f"pipeline_tag: {upstream_fm['pipeline_tag']}")

    langs = upstream_fm.get("language")
    if isinstance(langs, list) and langs:
        fm_lines.append("language:")
        for lang in langs:
            fm_lines.append(f"- {lang}")
    elif isinstance(langs, str) and langs:
        fm_lines.append(f"language: {langs}")

    tags: list[str] = []
    up_tags = upstream_fm.get("tags")
    if isinstance(up_tags, list):
        tags.extend(up_tags)
    elif isinstance(up_tags, str) and up_tags:
        tags.append(up_tags)
    for t in ("leanify", "lean4", "warrant-shard", "verify-gated-sidecar-circuits"):
        if t not in tags:
            tags.append(t)
    fm_lines.append("tags:")
    for t in tags:
        fm_lines.append(f"- {t}")
    fm_lines.append("---")
    yaml_frontmatter = "\n".join(fm_lines)

    archs = ", ".join(upstream_config.get("architectures") or ["Unknown"])
    model_type = upstream_config.get("model_type") or "unknown"
    hidden_size = upstream_config.get("hidden_size", "n/a")
    num_layers = upstream_config.get("num_hidden_layers", "n/a")
    vocab_size = upstream_config.get("vocab_size", "n/a")

    base_shards = len(set(base_index["weight_map"].values())) if base_index else 0
    base_tensors = len(base_index["weight_map"]) if base_index else 0
    base_bytes = int(base_index.get("metadata", {}).get("total_size", 0)) if base_index else 0
    lean_tensors = int(receipt["tensor_count"])
    total_tensors = len(merged_index["weight_map"]) if merged_index else (base_tensors + lean_tensors)

    shard_sha = str(receipt["shard_sha256"])
    shard_bytes = int(receipt["shard_bytes"])
    shard_size_str = qb._format_mib(shard_bytes)
    cstats = receipt.get("circuit_stats") or {}
    fw = receipt.get("firmware") or {}
    rv1 = qwen35_rv1_merge_descriptor(upstream_config)

    dialect_info = template_result.get("dialect_info") or {}
    if template_result.get("baked"):
        tmpl_desc = (
            f"Baked (`{dialect_info.get('dialect')}` / `{dialect_info.get('subdialect')}`, "
            f"`{dialect_info.get('baked_tool_count', 1)}` tool(s): `leanify`, Leanify claim-channel preface, "
            f"syntax `{dialect_info.get('tool_call_syntax')}`, explicit `tools` 100% stock-identical)"
        )
    else:
        tmpl_desc = "None in upstream checkpoint (base checkpoint ships without chat template)"

    if preserved_licenses:
        lic_lines = ", ".join(
            f"[`{lic['filename']}`]({lic['filename']}) (`sha256:{lic['sha256'][:12]}...`)"
            for lic in preserved_licenses
        )
    else:
        lic_lines = f"Preserved per upstream [{upstream_repo}](https://huggingface.co/{upstream_repo})"

    sha_note = f" (commit `{upstream_sha}`)" if upstream_sha else ""
    base_weight_desc = (
        f"`{base_tensors}` tensors across `{base_shards}` shard(s) ({qb._format_size(base_bytes)}, untouched: 0 bits modified)"
        if base_index
        else "Upstream safetensors weights untouched (0 bits modified)"
    )

    non_claims_md = build_leanify_non_claims_markdown()
    top_bookend = build_leanify_marketing_top_bookend(upstream_repo=upstream_repo, include_qwencoin=False)
    bottom_bookend = build_leanify_marketing_bottom_bookend(baker_script="bake/leanify_bake.py")

    return f"""{yaml_frontmatter}

# {target_repo}

{top_bookend}

Verify-gated sidecar **Leanify/1** Lean 4 kernel warrant shard baked alongside [{upstream_repo}](https://huggingface.co/{upstream_repo}){sha_note} using `bake/leanify_bake.py`.

## Architecture & Packaging

| Field | Value |
|---|---|
| Target Repository | `{target_repo}` |
| Upstream Base Model | [{upstream_repo}](https://huggingface.co/{upstream_repo}){sha_note} |
| Architecture / Model Type | `{archs}` (`model_type: {model_type}`, `hidden_size: {hidden_size}`, `layers: {num_layers}`, `vocab_size: {vocab_size}`) |
| Base Model Weights | {base_weight_desc} |
| Leanify Warrant Shard | `{receipt.get('shard_filename', LEANIFY_SHARD_NAME)}` ({shard_size_str}, `{lean_tensors}` tensors: `{receipt.get('chip_tensor_count')}` `leanify.chip.*` BF16 + `{receipt.get('fw_tensor_count')}` `leanify.fw.*` U32/U8) |
| Leanify Shard SHA-256 | `{shard_sha}` |
| RV32 Chip Circuit | `{cstats.get('layers', 17)}` layers, `{cstats.get('dims', 2679)}` dims, `{cstats.get('heads', 195)}` heads, `{cstats.get('ffn_units', 42014)}` FFN units, `{cstats.get('ram_kb', 128)}` KB RAM, hidden `{cstats.get('hidden_size', 'n/a')}` |
| Kernel Firmware | `{fw.get('filename', 'n/a')}` (`sha256:{fw.get('elf_sha256', 'n/a')}`, `drom_dynamic={fw.get('drom_dynamic', False)}`) |
| Pinned References | Lean `{receipt.get('lean_version', LEAN_VERSION)}` (`{receipt.get('lean_githash', LEAN_GITHASH)}`), nanoda `{receipt.get('nanoda_version', NANODA_VERSION)}`, LKB v`{receipt.get('lkb_version', LKB_VERSION)}` |
| Pins Table SHA-256 | `{receipt.get('pins_table_sha256', 'n/a')}` |
| Unified Tensor Count | `{total_tensors}` tensors (`{MERGED_INDEX_NAME if merged_index else LEANIFY_INDEX_NAME}`) |
| Loader Layout | `dual-index-strict-safe` (`{BASE_INDEX_NAME}` + `{LEANIFY_INDEX_NAME}`) |
| Distribution Mode | `{mode}` |
| Chat Template | {tmpl_desc} |
| Upstream License | {lic_lines} |

## Loader-Safe Dual-Index Layout & Claim Channel

Every upstream base weight stays bit-identical (`0` bits altered). The Leanify/1 RV32 chip weights (exact coefficients times powers of two) and resident Lean 4 kernel firmware ship in `{LEANIFY_SHARD_NAME}` alongside a strict-loader-safe dual index:

1. `{BASE_INDEX_NAME}`: strictly scoped to upstream base weights only, so stock **vLLM**, **SGLang**, and **Transformers** load the base model with zero unexpected-key failures.
2. `{LEANIFY_INDEX_NAME}`: indexes all `{lean_tensors}` `leanify.chip.*` and `leanify.fw.*` tensors in `{LEANIFY_SHARD_NAME}`.
3. `{MERGED_INDEX_NAME}`: unified collision-checked inspection index across base + Leanify tensors.
4. `config.json`: preserves every upstream key verbatim and adds an additive top-level `"leanify"` descriptor.
5. **Qwen3.5 `rv1` in-stream merge:** `{rv1['merge_module']}` supports merging the RV32 chip layers directly in-stream into Qwen3.5 checkpoints (`{rv1['chip_token_pattern']}` specials, Qwen layers muted on chip tokens). On any other HF model, `leanify.chip.exec_chip` executes `leanify(...)` calls on stock `Qwen3_5ForCausalLM` loaded from `{LEANIFY_SHARD_NAME}`.

### Claim-Channel Verdicts

| Verdict | Meaning | Later steps may |
|---|---|---|
| `derived[]` | Term checks in the pinned kernel theory (no extra axioms) | Use as a premise |
| `derived[S]` | Term checks only given axiom set `S` | Use only with `S` kept attached |
| `admitted[S]` | `S` was added as a postulate, not proved | Never self-trust; `S` is a debt |
| `reject(rule, idx)` | Kernel error at rule and expr index | Never a premise; repair or withdraw |

{non_claims_md}

## License

Upstream license terms are preserved verbatim in this repository ({lic_lines}). All rights and acceptable-use restrictions of the upstream model license apply.

{bottom_bookend}
"""


def bake_repo(
    *,
    out_dir: Path,
    target_repo: str,
    upstream_dir: Path | None = None,
    upstream_repo: str | None = None,
    upstream_sha: str | None = None,
    leanify_receipt_path: Path | None = None,
    leanify_shard_path: Path | None = None,
    single_shard_header_path: Path | None = None,
    tools: list[dict[str, Any]] | None = None,
    preface: str = LEANIFY_CLAIM_CHANNEL_PREFACE,
    dialect: str = "auto",
    include_mid_thought: bool = False,
    include_merged_index: bool = True,
    mode: str = "full",
    extra_files: dict[str, Path] | None = None,
    publish: bool = False,
    leanify_source_repo: str | None = None,
    leanify_source_rev: str = "main",
    token_file: Path | None = None,
    private: bool = False,
) -> dict[str, Any]:
    """Generate all Leanify-baked repository artifacts locally and optionally publish via HF CommitOperationCopy."""
    _require(upstream_dir is not None or upstream_repo is not None, "Provide --upstream-dir or --upstream-repo")
    _require(mode in ("full", "overlay"), f"Unsupported mode: {mode}")

    token = qb._load_hf_token(token_file) if (publish or upstream_repo is not None) else None
    remote_inventory: dict[str, Any] | None = None
    src_dir: Path

    if upstream_dir is not None:
        src_dir = upstream_dir.resolve()
        _require(src_dir.is_dir(), f"Upstream directory not found: {src_dir}")
        effective_upstream_repo = upstream_repo or src_dir.name.replace("__", "/")
    else:
        assert upstream_repo is not None
        effective_upstream_repo = upstream_repo
        cache_dir = out_dir / ".upstream_meta_cache"
        src_dir, remote_inventory = qb._fetch_remote_upstream_metadata(
            upstream_repo,
            cache_dir,
            revision=upstream_sha,
            token=token,
        )
        upstream_sha = remote_inventory["sha"]

    out_dir.mkdir(parents=True, exist_ok=True)
    receipt = load_leanify_receipt(leanify_receipt_path, leanify_shard_path)

    # 1. Load upstream config.json
    cfg_path = src_dir / "config.json"
    _require(cfg_path.is_file(), f"Missing config.json in {src_dir}")
    upstream_config = json.loads(cfg_path.read_text(encoding="utf-8"))

    # 2. Load or synthesize strict base `model.safetensors.index.json`
    warnings: list[str] = []
    base_index: dict[str, Any] | None = None
    base_index_source = "none"
    upstream_index_path = src_dir / BASE_INDEX_NAME

    if upstream_index_path.is_file():
        base_index = json.loads(upstream_index_path.read_text(encoding="utf-8"))
        shutil.copy2(upstream_index_path, out_dir / BASE_INDEX_NAME)
        base_index_source = "upstream_verbatim"
    elif single_shard_header_path is not None and single_shard_header_path.is_file():
        hdr = json.loads(single_shard_header_path.read_text(encoding="utf-8"))
        base_index = qb.build_base_index_from_safetensors_header(hdr, "model.safetensors")
        (out_dir / BASE_INDEX_NAME).write_text(json.dumps(base_index, indent=2) + "\n", encoding="utf-8", newline="\n")
        base_index_source = "synthesized_from_header_json"
    elif (src_dir / "model.safetensors").is_file():
        hdr, _ = qb.read_safetensors_header(src_dir / "model.safetensors")
        base_index = qb.build_base_index_from_safetensors_header(hdr, "model.safetensors")
        (out_dir / BASE_INDEX_NAME).write_text(json.dumps(base_index, indent=2) + "\n", encoding="utf-8", newline="\n")
        base_index_source = "synthesized_from_local_model_safetensors"
    elif remote_inventory is not None and any(f["path"] == "model.safetensors" for f in remote_inventory["files"]):
        hdr = qb.fetch_remote_safetensors_header(
            effective_upstream_repo,
            filename="model.safetensors",
            revision=upstream_sha or "main",
            token=token,
        )
        base_index = qb.build_base_index_from_safetensors_header(hdr, "model.safetensors")
        (out_dir / BASE_INDEX_NAME).write_text(json.dumps(base_index, indent=2) + "\n", encoding="utf-8", newline="\n")
        base_index_source = "synthesized_from_remote_http_range"
    else:
        warnings.append(
            "Single-shard or metadata-only upstream directory has no model.safetensors.index.json and no "
            "model.safetensors header; pass --single-shard-header to synthesize a strict loader-safe base index."
        )

    # 3. Emit `leanify-circuits.safetensors.index.json` + optional collision-checked merged index
    leanify_index = build_leanify_index(receipt)
    (out_dir / LEANIFY_INDEX_NAME).write_text(
        json.dumps(leanify_index, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    merged_index: dict[str, Any] | None = None
    if include_merged_index and base_index is not None:
        merged_index = build_merged_index_with_leanify(base_index, leanify_index)
        (out_dir / MERGED_INDEX_NAME).write_text(
            json.dumps(merged_index, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    # 4. Auto-detect & bake chat template with Leanify tool + claim-channel preface
    template_result = bake_leanify_templates_in_dir(
        src_dir,
        out_dir,
        tools=tools,
        preface=preface,
        dialect=dialect,
        include_mid_thought=include_mid_thought,
    )
    minja_hits = (template_result.get("dialect_info") or {}).get("minja_unsafe_escapes") or []
    if minja_hits:
        warnings.append(
            f"Upstream template contains llama.cpp minja-unsafe escapes in Jinja tags: {minja_hits[:5]}"
        )

    # 5. Write additive `config.json` with `"leanify"` descriptor
    baked_cfg = build_baked_config(
        upstream_config=upstream_config,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        base_index=base_index,
        receipt=receipt,
        template_result=template_result,
        mode=mode,
        include_merged_index=include_merged_index,
    )
    (out_dir / "config.json").write_text(
        json.dumps(baked_cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    # 6. Preserve ALL upstream LICENSE*/NOTICE*/USE_POLICY* files byte-for-byte verbatim
    preserved_licenses: list[dict[str, Any]] = []
    for item in sorted(src_dir.iterdir()):
        if item.is_file() and qb.LICENSE_NAME_RE.match(item.name):
            dst = out_dir / item.name
            raw_lic = item.read_bytes()
            dst.write_bytes(raw_lic)
            preserved_licenses.append(
                {
                    "filename": item.name,
                    "bytes": len(raw_lic),
                    "sha256": qb.sha256_bytes(raw_lic),
                }
            )
    if not preserved_licenses:
        warnings.append("No LICENSE* file found in upstream metadata directory.")

    # 7. Write receipt, copy extra files, generate honest model card
    upstream_readme_path = src_dir / "README.md"
    upstream_fm = (
        qb.parse_yaml_frontmatter(upstream_readme_path.read_text(encoding="utf-8", errors="ignore"))
        if upstream_readme_path.is_file()
        else {}
    )
    (out_dir / LEANIFY_RECEIPT_NAME).write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    extra_copied: list[str] = []
    if extra_files:
        for repo_rel, local_src in sorted(extra_files.items()):
            _require(local_src.is_file(), f"Extra file not found: {local_src}")
            dst = out_dir / repo_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(local_src, dst)
            extra_copied.append(repo_rel)

    readme_text = build_leanify_model_card(
        target_repo=target_repo,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        upstream_config=upstream_config,
        upstream_fm=upstream_fm,
        base_index=base_index,
        merged_index=merged_index,
        receipt=receipt,
        template_result=template_result,
        preserved_licenses=preserved_licenses,
        mode=mode,
    )
    (out_dir / "README.md").write_text(readme_text, encoding="utf-8", newline="\n")

    meta_cache = out_dir / ".upstream_meta_cache"
    if meta_cache.is_dir():
        shutil.rmtree(meta_cache)

    # 8. Build publishing plan (CommitOperationCopy + CommitOperationAdd)
    staged_files: dict[str, dict[str, Any]] = {}
    for item in sorted(out_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(out_dir).as_posix()
        if rel == LEANIFY_MANIFEST_NAME:
            continue
        staged_files[rel] = {
            "bytes": item.stat().st_size,
            "sha256": qb.sha256_file(item),
        }

    copy_ops_plan: list[dict[str, Any]] = []
    add_ops_plan: list[dict[str, Any]] = [
        {"path_in_repo": rel, "bytes": info["bytes"], "source": "staged"}
        for rel, info in sorted(staged_files.items())
    ]

    if remote_inventory is not None:
        upstream_ordered = sorted(
            remote_inventory["files"],
            key=lambda f: (0 if f["path"] == ".gitattributes" else 1, f["path"]),
        )
        for uf in upstream_ordered:
            p = uf["path"]
            if p in staged_files or p == "SHA256SUMS":
                continue
            if mode == "overlay" and uf["is_base_shard"]:
                continue
            copy_ops_plan.append(
                {
                    "path_in_repo": p,
                    "src_repo_id": effective_upstream_repo,
                    "src_path_in_repo": p,
                    "src_revision": remote_inventory["sha"],
                    "is_lfs": uf["is_lfs"],
                    "bytes": uf["size"],
                    "has_xet_hash": uf["has_xet_hash"],
                }
            )
    elif base_index is not None and mode == "full":
        for shard_name in sorted(set(base_index["weight_map"].values())):
            if shard_name not in staged_files:
                copy_ops_plan.append(
                    {
                        "path_in_repo": shard_name,
                        "src_repo_id": effective_upstream_repo,
                        "src_path_in_repo": shard_name,
                        "src_revision": upstream_sha or "main",
                        "is_lfs": True,
                        "bytes": None,
                        "has_xet_hash": None,
                    }
                )

    shard_filename = str(receipt.get("shard_filename", LEANIFY_SHARD_NAME))
    if leanify_source_repo:
        copy_ops_plan.append(
            {
                "path_in_repo": shard_filename,
                "src_repo_id": leanify_source_repo,
                "src_path_in_repo": shard_filename,
                "src_revision": leanify_source_rev,
                "is_lfs": True,
                "bytes": int(receipt["shard_bytes"]),
                "has_xet_hash": True,
            }
        )
    elif leanify_shard_path is not None and leanify_shard_path.is_file():
        add_ops_plan.append(
            {
                "path_in_repo": shard_filename,
                "bytes": leanify_shard_path.stat().st_size,
                "source": "local_leanify_shard",
            }
        )

    # 9. Pre-flight hygiene scan across ALL staged files
    hygiene_failures = qb.scan_dir_for_hygiene(out_dir, active_token=token or "")

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "baker": "leanify-universal-baker/1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "target_repo": target_repo,
        "upstream_repo": effective_upstream_repo,
        "upstream_commit": upstream_sha or "local",
        "mode": mode,
        "publish_executed": False,
        "base_index_source": base_index_source,
        "base_shards_count": len(set(base_index["weight_map"].values())) if base_index else 0,
        "base_tensors_count": len(base_index["weight_map"]) if base_index else 0,
        "leanify_shard": shard_filename,
        "leanify_shard_sha256": receipt["shard_sha256"],
        "leanify_tensor_count": int(receipt["tensor_count"]),
        "merged_index_generated": merged_index is not None,
        "template_baking": template_result,
        "preserved_licenses": preserved_licenses,
        "extra_files": extra_copied,
        "staged_files": staged_files,
        "publish_plan": {
            "copy_ops_count": len(copy_ops_plan),
            "add_ops_count": len(add_ops_plan),
            "copy_ops": copy_ops_plan,
            "add_ops": add_ops_plan,
        },
        "hygiene_failures": hygiene_failures,
        "warnings": warnings,
    }

    (out_dir / LEANIFY_MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    # 10. Optional live HF zero-disk server-side publishing (`--publish`)
    if publish:
        _require(not hygiene_failures, f"Refusing --publish due to hygiene failures: {hygiene_failures}")
        _require(
            remote_inventory is not None,
            "--publish requires --upstream-repo so upstream files can be server-side copied with CommitOperationCopy",
        )
        _require(bool(token), "HF token required for --publish (set HF_TOKEN or pass --token-file)")
        HfApi, CommitOperationAdd, CommitOperationCopy, _ = qb._import_hf()
        api = HfApi(token=token)
        api.create_repo(repo_id=target_repo, repo_type="model", private=private, exist_ok=True)

        operations: list[Any] = []
        for cop in copy_ops_plan:
            operations.append(
                CommitOperationCopy(
                    src_path_in_repo=cop["src_path_in_repo"],
                    path_in_repo=cop["path_in_repo"],
                    src_revision=cop["src_revision"],
                    src_repo_id=cop["src_repo_id"],
                    src_repo_type="model",
                )
            )
        for aop in add_ops_plan:
            repo_path = aop["path_in_repo"]
            if aop["source"] == "local_leanify_shard":
                assert leanify_shard_path is not None
                operations.append(CommitOperationAdd(path_in_repo=repo_path, path_or_fileobj=str(leanify_shard_path)))
            else:
                operations.append(CommitOperationAdd(path_in_repo=repo_path, path_or_fileobj=str(out_dir / repo_path)))
        operations.append(
            CommitOperationAdd(path_in_repo=LEANIFY_MANIFEST_NAME, path_or_fileobj=str(out_dir / LEANIFY_MANIFEST_NAME))
        )

        commit_info = api.create_commit(
            repo_id=target_repo,
            repo_type="model",
            operations=operations,
            commit_message=(
                f"Bake Leanify/1 warrant shard into {effective_upstream_repo}@{(upstream_sha or 'main')[:10]} "
                f"({mode} mode, dual-index strict-safe)"
            ),
        )
        manifest["publish_executed"] = True
        manifest["publish_result"] = {
            "repo_url": f"https://huggingface.co/{target_repo}",
            "commit_oid": commit_info.oid,
            "commit_url": commit_info.commit_url,
        }
        (out_dir / LEANIFY_MANIFEST_NAME).write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    return manifest


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _cmd_bake_shard(args: argparse.Namespace) -> int:
    from leanify.chip.shard import build_leanify_shard, validate_leanify_shard

    if args.reuse_shard is not None:
        rec = validate_leanify_shard(args.reuse_shard, expected_sha256=args.expected_sha256)
        target_shard = args.out if args.out is not None else args.reuse_shard
        if args.out is not None and args.out.resolve() != args.reuse_shard.resolve():
            args.out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(args.reuse_shard, args.out)
            rec["shard_filename"] = args.out.name
        out_dir = target_shard.parent
        receipt_path = args.receipt if args.receipt is not None else (out_dir / LEANIFY_RECEIPT_NAME)
        receipt_path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        (out_dir / LEANIFY_INDEX_NAME).write_text(
            json.dumps(build_leanify_index(rec), indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(
            f"VERIFIED_LEANIFY_SHARD: {target_shard.name} | bytes={rec['shard_bytes']:,} "
            f"| tensors={rec['tensor_count']} | sha256={rec['shard_sha256']}"
        )
        return 0

    if args.firmware_elf is None:
        raise SystemExit("Provide --reuse-shard PATH or --firmware-elf PATH.")
    out_dir = args.out_dir if args.out_dir is not None else Path(".")
    rec = build_leanify_shard(
        args.firmware_elf,
        out_dir,
        slot_share=not args.no_slot_share,
        drom_dynamic=args.drom_dynamic,
    )
    if args.receipt is not None and args.receipt.resolve() != (out_dir / LEANIFY_RECEIPT_NAME).resolve():
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"BUILT_LEANIFY_SHARD: {rec['shard_filename']} | bytes={rec['shard_bytes']:,} "
        f"| tensors={rec['tensor_count']} | sha256={rec['shard_sha256']}"
    )
    return 0


def _cmd_bake_template(args: argparse.Namespace) -> int:
    in_path: Path = args.input
    include_mt = bool(getattr(args, "mid_thought", False))

    if args.detect_only:
        if in_path.is_dir():
            jinja_p = in_path / "chat_template.jinja"
            tok_p = in_path / "tokenizer_config.json"
            if jinja_p.is_file():
                info = qb.detect_template_dialect(jinja_p.read_text(encoding="utf-8"))
                info["source"] = "chat_template.jinja"
            elif tok_p.is_file():
                ct = json.loads(tok_p.read_text(encoding="utf-8")).get("chat_template")
                _require(isinstance(ct, str), "No string chat_template in tokenizer_config.json")
                info = qb.detect_template_dialect(ct)
                info["source"] = "tokenizer_config.json"
            else:
                info = {"dialect": None, "source": None, "has_tools_support": False}
        elif in_path.suffix == ".json":
            ct = json.loads(in_path.read_text(encoding="utf-8")).get("chat_template")
            _require(isinstance(ct, str), "No string chat_template in JSON input")
            info = qb.detect_template_dialect(ct)
            info["source"] = in_path.name
        else:
            info = qb.detect_template_dialect(in_path.read_text(encoding="utf-8"))
            info["source"] = in_path.name
        print(json.dumps(info, indent=2))
        return 0

    if in_path.is_dir():
        out_dir = in_path if args.in_place else args.output
        if out_dir is None:
            raise SystemExit("Provide --output DIR or --in-place when --input is a directory.")
        res = bake_leanify_templates_in_dir(
            in_path, out_dir, dialect=args.dialect, include_mid_thought=include_mt
        )
        print(json.dumps(res, indent=2))
        return 0

    if in_path.suffix == ".json":
        tok_cfg = json.loads(in_path.read_text(encoding="utf-8"))
        ct = tok_cfg.get("chat_template")
        _require(isinstance(ct, str), "Expected string 'chat_template' field in JSON file")
        baked, info = bake_leanify_template(ct, dialect=args.dialect, include_mid_thought=include_mt)
        tok_cfg["chat_template"] = baked
        out_path = in_path if args.in_place else args.output
        if out_path is None:
            raise SystemExit("Provide --output FILE or --in-place.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(tok_cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print(
            f"BAKED_LEANIFY_TEMPLATE: {out_path} | dialect={info['dialect']}/{info['subdialect']} "
            f"| tools={info['baked_tool_count']}"
        )
        return 0

    raw = in_path.read_text(encoding="utf-8")
    baked, info = bake_leanify_template(raw, dialect=args.dialect, include_mid_thought=include_mt)
    out_path = in_path if args.in_place else args.output
    if out_path is None:
        raise SystemExit("Provide --output FILE or --in-place.")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(baked, encoding="utf-8", newline="\n")
    print(
        f"BAKED_LEANIFY_TEMPLATE: {out_path} | dialect={info['dialect']}/{info['subdialect']} "
        f"| tools={info['baked_tool_count']} | bytes={len(baked)}"
    )
    return 0


def _cmd_bake_repo(args: argparse.Namespace) -> int:
    target_repo = args.target_repo
    if not target_repo:
        base_name = (
            args.upstream_repo.split("/")[-1]
            if args.upstream_repo
            else args.upstream_dir.name.split("__")[-1]
        )
        target_repo = f"local/{base_name}-Leanify"

    manifest = bake_repo(
        out_dir=args.out_dir,
        target_repo=target_repo,
        upstream_dir=args.upstream_dir,
        upstream_repo=args.upstream_repo,
        upstream_sha=args.upstream_sha,
        leanify_receipt_path=args.leanify_receipt,
        leanify_shard_path=args.leanify_shard,
        single_shard_header_path=args.single_shard_header,
        dialect=args.dialect,
        include_mid_thought=bool(getattr(args, "mid_thought", False)),
        include_merged_index=not args.no_merged_index,
        mode=args.mode,
        extra_files=qb._parse_extra_files(args.extra_file),
        publish=bool(args.publish),
        leanify_source_repo=args.leanify_source_repo,
        leanify_source_rev=args.leanify_source_rev,
        token_file=args.token_file,
        private=bool(args.private),
    )
    print(
        f"BAKED_LEANIFY_REPO: {manifest['target_repo']} | upstream={manifest['upstream_repo']} "
        f"| base_shards={manifest['base_shards_count']} | template_baked={manifest['template_baking']['baked']} "
        f"| dialect={(manifest['template_baking'].get('dialect_info') or {}).get('dialect')} "
        f"| copy_ops={manifest['publish_plan']['copy_ops_count']} "
        f"| add_ops={manifest['publish_plan']['add_ops_count']} "
        f"| hygiene_issues={len(manifest['hygiene_failures'])} "
        f"| published={manifest['publish_executed']}"
    )
    return 0


def _cmd_bake_all(args: argparse.Namespace) -> int:
    from leanify.chip.shard import build_leanify_shard, validate_leanify_shard

    shard_path: Path | None = args.leanify_shard
    receipt_path: Path | None = args.leanify_receipt

    if args.reuse_shard is not None:
        rec = validate_leanify_shard(args.reuse_shard, expected_sha256=args.expected_sha256)
        shard_path = args.reuse_shard
        args.out_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = args.out_dir / LEANIFY_RECEIPT_NAME
        receipt_path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
    elif args.firmware_elf is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        rec = build_leanify_shard(
            args.firmware_elf,
            args.out_dir,
            slot_share=not args.no_slot_share,
            drom_dynamic=args.drom_dynamic,
        )
        shard_path = args.out_dir / LEANIFY_SHARD_NAME
        receipt_path = args.out_dir / LEANIFY_RECEIPT_NAME

    args.leanify_receipt = receipt_path
    args.leanify_shard = shard_path
    return _cmd_bake_repo(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leanify_bake.py",
        description="Universal Leanify Baker — bake a verify-gated sidecar Lean 4 kernel warrant shard into ANY HF safetensors model.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. bake-shard
    p_shard = sub.add_parser("bake-shard", help="Build or validate model-leanify-circuits.safetensors")
    p_shard.add_argument("--firmware-elf", type=Path, default=None, help="RV32 kernel firmware ELF (e.g. lk_dyn.elf)")
    p_shard.add_argument("--reuse-shard", type=Path, default=None, help="Existing model-leanify-circuits.safetensors to verify & reuse")
    p_shard.add_argument("--expected-sha256", default=None, help="Optional exact expected shard SHA-256")
    p_shard.add_argument("--no-slot-share", action="store_true", help="Disable residual slot sharing")
    p_shard.add_argument("--drom-dynamic", action="store_true", default=None, help="Force drom_dynamic metadata flag")
    p_shard.add_argument("--out-dir", type=Path, default=None, help="Output directory for build")
    p_shard.add_argument("--out", type=Path, default=None, help="Output shard path for reuse")
    p_shard.add_argument("--receipt", type=Path, default=None, help="Output receipt JSON path")
    p_shard.set_defaults(func=_cmd_bake_shard)

    # 2. bake-template
    p_tmpl = sub.add_parser("bake-template", help="Auto-detect chat template dialect and inject leanify tool + claim-channel preface")
    p_tmpl.add_argument("--input", "-i", type=Path, required=True, help="Input chat_template.jinja, tokenizer_config.json, or model dir")
    p_tmpl.add_argument("--output", "-o", type=Path, default=None, help="Output file or directory")
    p_tmpl.add_argument("--in-place", action="store_true", help="Rewrite input file/directory in place")
    p_tmpl.add_argument("--dialect", choices=["auto", "ergo", "qwen_hermes", "llama_mistral", "generic_openai"], default="auto")
    p_tmpl.add_argument("--mid-thought", action="store_true", help="Append dialect-specific mid-thought Leanify framing hint")
    p_tmpl.add_argument("--detect-only", action="store_true", help="Only print detected template dialect JSON")
    p_tmpl.set_defaults(func=_cmd_bake_template)

    def _add_repo_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--upstream-dir", type=Path, default=None, help="Local upstream metadata/checkpoint directory")
        p.add_argument("--upstream-repo", default=None, help="Upstream Hugging Face repo_id (e.g. Qwen/Qwen3-32B)")
        p.add_argument("--upstream-sha", default=None, help="Optional upstream commit SHA")
        p.add_argument("--target-repo", default=None, help="Target Hugging Face repo_id (e.g. myorg/Qwen3-32B-Leanify)")
        p.add_argument("--out-dir", type=Path, required=True, help="Local staging output directory")
        p.add_argument("--leanify-receipt", type=Path, default=None, help="Path to leanify-shard-receipt.json")
        p.add_argument("--leanify-shard", type=Path, default=None, help="Path to model-leanify-circuits.safetensors")
        p.add_argument("--single-shard-header", type=Path, default=None, help="Optional safetensors header JSON for single-shard offline repos")
        p.add_argument("--mid-thought", action="store_true", help="Append dialect-specific mid-thought Leanify framing hint")
        p.add_argument("--dialect", choices=["auto", "ergo", "qwen_hermes", "llama_mistral", "generic_openai"], default="auto")
        p.add_argument("--no-merged-index", action="store_true", help="Skip generating model.merged.safetensors.index.json")
        p.add_argument("--mode", choices=["full", "overlay"], default="full", help="full (zero-disk server-side Copy) or overlay")
        p.add_argument("--extra-file", action="append", default=None, help="Attach extra file (LOCAL_PATH or REPO_PATH=LOCAL_PATH)")
        pub_group = p.add_mutually_exclusive_group()
        pub_group.add_argument("--dry-run", action="store_true", help="Generate staged files + publish plan without mutating HF (default)")
        pub_group.add_argument("--publish", action="store_true", help="Publish to Hugging Face via server-side CommitOperationCopy")
        p.add_argument("--leanify-source-repo", default=None, help="Reuse model-leanify-circuits.safetensors via server-side copy from this HF repo")
        p.add_argument("--leanify-source-rev", default="main", help="Revision of --leanify-source-repo (default: main)")
        p.add_argument("--token-file", type=Path, default=None, help="Optional HF write token file (defaults to HF_TOKEN env var)")
        p.add_argument("--private", action="store_true", help="Create target HF repo as private")

    # 3. bake-repo
    p_repo = sub.add_parser("bake-repo", help="Generate dual-index metadata, license, model card, and optional HF publish")
    _add_repo_args(p_repo)
    p_repo.set_defaults(func=_cmd_bake_repo)

    # 4. bake (one-command end-to-end)
    p_all = sub.add_parser("bake", help="One-command end-to-end bake: shard + template + repo + optional HF publish")
    p_all.add_argument("--firmware-elf", type=Path, default=None, help="RV32 kernel firmware ELF (e.g. lk_dyn.elf)")
    p_all.add_argument("--reuse-shard", type=Path, default=None, help="Existing verified model-leanify-circuits.safetensors")
    p_all.add_argument("--expected-sha256", default=None, help="Optional exact expected shard SHA-256 when reusing")
    p_all.add_argument("--no-slot-share", action="store_true", help="Disable residual slot sharing")
    p_all.add_argument("--drom-dynamic", action="store_true", default=None, help="Force drom_dynamic metadata flag")
    _add_repo_args(p_all)
    p_all.set_defaults(func=_cmd_bake_all)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))



# --- verify-or-sidecar gate (2026-12-09): route through TensorFold bake.py checker ---
# Gate module: $QWENCOIN_BAKE_DIR/qwencoin_verify_gate.py when set, else the copy next to this file.
def _load_verify_gate():
    import importlib.util as _ilu
    import os as _os
    _env = _os.environ.get("QWENCOIN_BAKE_DIR", "").strip()
    _dir = Path(_env).expanduser() if _env else Path(__file__).resolve().parent
    _path = _dir / "qwencoin_verify_gate.py"
    if not _path.is_file():
        raise ImportError(f"qwencoin_verify_gate.py not found in {_dir} (set QWENCOIN_BAKE_DIR or unset it to use bake/)")
    _spec = _ilu.spec_from_file_location("qwencoin_verify_gate", _path)
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod


_qvg = _load_verify_gate()
_bake_repo_unverified = bake_repo


def bake_repo(**kwargs):  # noqa: F811
    """Legacy bake, gated: SHA-256 circuit must be 15/15 hashlib-exact or publish is forced off.
    Side shards are recorded as sidecar_native in qwencoin-circuits.json, never in_weight."""
    return _qvg.gated_bake(_bake_repo_unverified, kwargs)


if __name__ == "__main__":
    raise SystemExit(main())
