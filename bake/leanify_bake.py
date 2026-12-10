#!/usr/bin/env python3
"""Leanify/1 baker. One circuit, any model, in the weights that run.

Subcommands:
  bake-shard      Compile or validate `model-leanify-circuits.safetensors` as a component
                  (128 KB-RAM RV32IM+Zba chip layers + resident Lean 4 kernel firmware).
  bake-template   Auto-detect the model's native tool slot and inject the `leanify` schema
                  plus the claim-channel preface. This is the call, not the circuit.
  bake-repo       Stage an in-place construction and run the seven-row gate. No sidecar is
                  success. A host with no recipe gets a work list, not a stamp.
  bake            One-command end-to-end: shard component when inputs are given, then the
                  construction, then the gate, then optional publish.
  gate            Re-run the seven rows on a staged checkpoint.

For Qwen3.5 the reference construction is the vendored `rv1` merge
(`build_qwen35_rv1_merged`): extra Gated DeltaNet + SwiGLU layers loaded by stock
`Qwen3_5ForCausalLM`. That construction still widens and mutes base tensors, so the base
byte-identity row fails until it is revised. Rows 5 and 6 fail closed until the Lean kernel
trace and the node invariant exist. The rules are in `bake/FLEET-REFOCUS.md`.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import traceback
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
# Pillar 3: gate-derived config, model card, and HF publish
# ---------------------------------------------------------------------------


def build_leanify_non_claims_markdown() -> str:
    """Render the explicit Leanify/1 non-claims section (spec/00 §8, spec/01)."""
    bullets = "\n".join(f"- {nc}" for nc in LEANIFY_NON_CLAIMS)
    return (
        "## Leanify/1 Non-Claims (The Non-Claims Are the Product)\n\n"
        "Leanify/1 is a **warrant shard**, not a fine-tune. The base model proposes; the compiled "
        "Lean 4 kernel shard disposes. The metric is fewer held claims; the demo is a model "
        "withdrawing a step it would have kept.\n\n"
        f"{bullets}\n"
    )


def build_leanify_model_card(
    target_repo: str,
    upstream_repo: str,
    upstream_sha: str | None,
    upstream_config: dict[str, Any],
    upstream_fm: dict[str, Any],
    preserved_licenses: list[dict[str, Any]],
    gate: dict[str, Any],
    worklist: dict[str, Any] | None,
    construction: dict[str, Any] | None,
    family: dict[str, Any],
    template_result: dict[str, Any],
    bake_commit: str,
    mode: str,
) -> str:
    """Standalone Leanify card. Same gate, same fail-closed rule, no bookends."""
    return qb.build_model_card(
        target_repo=target_repo,
        upstream_repo=upstream_repo,
        upstream_sha=upstream_sha,
        upstream_config=upstream_config,
        upstream_fm=upstream_fm,
        preserved_licenses=preserved_licenses,
        gate=gate,
        worklist=worklist,
        construction=construction,
        family=family,
        template_result=template_result,
        bake_commit=bake_commit,
        mode=mode,
        product="leanify",
    )


def bake_repo(
    *,
    out_dir: Path,
    target_repo: str,
    upstream_dir: Path | None = None,
    upstream_repo: str | None = None,
    upstream_sha: str | None = None,
    leanify_receipt_path: Path | None = None,
    leanify_shard_path: Path | None = None,
    dialect: str = "auto",
    include_mid_thought: bool = False,
    extra_files: dict[str, Path] | None = None,
    publish: bool = False,
    token_file: Path | None = None,
    private: bool = False,
    mode: str = "full",
    conformance_dir: Path | None = None,
    fetch_weights: bool = True,
) -> dict[str, Any]:
    """Stage the Leanify construction for any model and publish only after the gate passes."""
    _require(upstream_dir is not None or upstream_repo is not None, "Provide --upstream-dir or --upstream-repo")
    _require(mode == "full", "overlay is not a bake: the construction has to ship inside the repository")

    token = qb._load_hf_token(token_file) if (publish or upstream_repo is not None) else None
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    qb._clean_stale_bake_artifacts(out_dir)
    remote_inventory: dict[str, Any] | None = None

    if upstream_dir is not None:
        src_dir = upstream_dir.resolve()
        _require(src_dir.is_dir(), f"Upstream directory not found: {src_dir}")
        effective_upstream_repo = upstream_repo or src_dir.name.replace("__", "/")
        upstream_sha = upstream_sha or qb._commit_from_snapshot(src_dir)
    else:
        assert upstream_repo is not None
        effective_upstream_repo = upstream_repo
        src_dir, remote_inventory = qb._fetch_remote_upstream_metadata(
            upstream_repo, out_dir / ".upstream_meta_cache", revision=upstream_sha, token=token
        )
        upstream_sha = remote_inventory["sha"]

    cfg_path = src_dir / "config.json"
    if not cfg_path.is_file():
        qb.ensure_gguf_config(
            src_dir,
            inventory=remote_inventory,
            repo=effective_upstream_repo,
            sha=upstream_sha,
            token=token,
        )
    _require(cfg_path.is_file(), f"Missing config.json in {src_dir} (and no GGUF metadata to derive one)")
    upstream_config = json.loads(cfg_path.read_text(encoding="utf-8"))
    family = qb.detect_family(upstream_config, effective_upstream_repo)
    family["format"] = qb.detect_artifact_format(src_dir, remote_inventory, upstream_config, effective_upstream_repo)
    recipe = qb.match_recipe(family, qb.load_recipes())
    warnings: list[str] = []

    remote_weights_dir: Path | None = None
    if upstream_dir is None and recipe is not None and fetch_weights:
        deps_missing = False
        for dep in [str(m) for m in recipe.get("builder_requires") or []]:
            try:
                __import__(dep)
            except ImportError:
                deps_missing = True
                break
        if not deps_missing:
            try:
                remote_weights_dir = qb._fetch_remote_checkpoint(
                    effective_upstream_repo, out_dir / ".upstream_weights", upstream_sha, token
                )
                src_dir = remote_weights_dir
            except Exception as exc:  # noqa: BLE001 - recorded as an open bake
                warnings.append(f"checkpoint download failed: {type(exc).__name__}: {exc}")

    local_weights = sorted(src_dir.glob("*.safetensors"))
    construction: dict[str, Any] | None = None
    construction_report: dict[str, Any] | None = None
    construction_attempt: dict[str, Any] | None = None
    open_reason: str | None = None

    if recipe is None:
        open_reason = f"no recipe exists for {family['primary_architecture']}"
    elif not local_weights:
        open_reason = (
            "upstream weights are not on disk; a construction executes against the checkpoint it ships, "
            "not against metadata"
        )
    else:
        builder = qb._resolve_builder(str(recipe.get("builder") or ""))
        for stale in out_dir.glob("*.safetensors"):
            stale.unlink()
        stale_index = out_dir / qb.BASE_INDEX_NAME
        if stale_index.is_file():
            stale_index.unlink()
        staged_construction = out_dir / ".construction"
        if staged_construction.exists():
            shutil.rmtree(staged_construction)
        try:
            construction_report = builder(src_dir, staged_construction)
        except Exception as exc:  # noqa: BLE001 - the failure is the work item
            construction_attempt = {
                "recipe": recipe["recipe_id"],
                "builder": recipe.get("builder"),
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=8)[-4000:],
            }
            construction_report = None
            open_reason = f"construction {recipe['recipe_id']} failed on this host: {construction_attempt['error']}"
            shutil.rmtree(staged_construction, ignore_errors=True)
        for item in (staged_construction.iterdir() if staged_construction.is_dir() else []):
            dst = out_dir / item.name
            if dst.is_dir():
                shutil.rmtree(dst)
            elif dst.exists():
                dst.unlink()
            shutil.move(str(item), str(dst))
        if staged_construction.is_dir():
            shutil.rmtree(staged_construction)
        if construction_report is not None:
            construction = {
                "recipe": recipe["recipe_id"],
                "builder": recipe.get("builder"),
                "site": recipe.get("site"),
                "report": construction_report,
            }

    if construction is None:
        for name in (
            "config.json",
            "chat_template.jinja",
            "tokenizer_config.json",
            "tokenizer.json",
            "tokenizer.model",
            "special_tokens_map.json",
            "generation_config.json",
            "README.md",
        ):
            source = src_dir / name
            if source.is_file():
                shutil.copy2(source, out_dir / name)

    template_result = qb.apply_template_in_place(
        out_dir,
        tools=LEANIFY_TOOLS,
        preface=LEANIFY_CLAIM_CHANNEL_PREFACE,
        dialect=dialect,
        include_mid_thought=include_mid_thought,
    )
    minja_hits = (template_result.get("dialect_info") or {}).get("minja_unsafe_escapes") or []
    if minja_hits:
        warnings.append(f"Upstream template contains llama.cpp minja-unsafe escapes: {minja_hits[:5]}")

    preserved_licenses: list[dict[str, Any]] = []
    for item in sorted(src_dir.iterdir()):
        if item.is_file() and qb.LICENSE_NAME_RE.match(item.name):
            raw = item.read_bytes()
            (out_dir / item.name).write_bytes(raw)
            preserved_licenses.append({"filename": item.name, "bytes": len(raw), "sha256": qb.sha256_bytes(raw)})
    if not preserved_licenses:
        warnings.append("No LICENSE* file found in upstream metadata directory.")

    receipt: dict[str, Any] | None = None
    if leanify_receipt_path is not None and leanify_receipt_path.is_file():
        receipt = json.loads(leanify_receipt_path.read_text(encoding="utf-8"))
        shutil.copy2(leanify_receipt_path, out_dir / leanify_receipt_path.name)

    if extra_files:
        for repo_rel, local_src in sorted(extra_files.items()):
            _require(local_src.is_file(), f"Extra file not found: {local_src}")
            dst = out_dir / repo_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(local_src, dst)

    upstream_readme = src_dir / "README.md"
    upstream_fm = (
        qb.parse_yaml_frontmatter(upstream_readme.read_text(encoding="utf-8", errors="ignore"))
        if upstream_readme.is_file()
        else {}
    )
    final_config = (
        json.loads((out_dir / "config.json").read_text(encoding="utf-8"))
        if (out_dir / "config.json").is_file()
        else upstream_config
    )
    gate = qb.run_gate(
        staged_dir=out_dir,
        upstream_dir=src_dir if local_weights else None,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        config=final_config,
        family=family,
        recipe=recipe,
        construction_report=construction_report,
        conformance_dir=conformance_dir,
        required_components=("leanify",),
    )
    if open_reason is None and not gate["publish_allowed"]:
        open_reason = f"construction {recipe['recipe_id']} ran; gate fails {gate['failed']}"
    worklist: dict[str, Any] | None = None
    if not gate["publish_allowed"]:
        worklist = qb.derive_worklist(
            family=family,
            artifact_format=family["format"],
            template_result=template_result,
            reason=open_reason or "gate has not passed",
            recipe=recipe,
            construction_attempt=construction_attempt,
        )
        qb.save_worklist(out_dir, worklist)

    bake_commit = qb._staged_content_hash(out_dir)
    card = build_leanify_model_card(
        target_repo=target_repo,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        upstream_config=final_config,
        upstream_fm=upstream_fm,
        preserved_licenses=preserved_licenses,
        gate=gate,
        worklist=worklist,
        construction=construction,
        family=family,
        template_result=template_result,
        bake_commit=bake_commit,
        mode=mode,
    )
    gate = qb.run_gate(
        staged_dir=out_dir,
        upstream_dir=src_dir if local_weights else None,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        config=final_config,
        family=family,
        recipe=recipe,
        construction_report=construction_report,
        conformance_dir=conformance_dir,
        card_text=card,
        required_components=("leanify",),
    )
    card = build_leanify_model_card(
        target_repo=target_repo,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        upstream_config=final_config,
        upstream_fm=upstream_fm,
        preserved_licenses=preserved_licenses,
        gate=gate,
        worklist=worklist,
        construction=construction,
        family=family,
        template_result=template_result,
        bake_commit=bake_commit,
        mode=mode,
    )
    (out_dir / "README.md").write_text(card, encoding="utf-8", newline="\n")

    baked_cfg = qb.build_baked_config(
        final_config,
        upstream_repo=effective_upstream_repo,
        upstream_sha=upstream_sha,
        gate=gate,
        construction=construction,
        worklist=worklist,
        template_result=template_result,
        bake_commit=bake_commit,
        family=family,
        target_repo=target_repo,
    )
    (out_dir / "config.json").write_text(
        json.dumps(baked_cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    (out_dir / qb.GATE_REPORT_NAME).write_text(json.dumps(gate, indent=2) + "\n", encoding="utf-8", newline="\n")

    for cache_name in (".upstream_meta_cache", ".bake_meta"):
        cache = out_dir / cache_name
        if cache.is_dir():
            shutil.rmtree(cache)
    if remote_weights_dir is not None and remote_weights_dir.is_dir() and remote_weights_dir.parent == out_dir:
        shutil.rmtree(remote_weights_dir, ignore_errors=True)

    staged_files: dict[str, dict[str, Any]] = {}
    for item in sorted(out_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(out_dir).as_posix()
        if rel == LEANIFY_MANIFEST_NAME:
            continue
        staged_files[rel] = {"bytes": item.stat().st_size, "sha256": qb.sha256_file(item)}

    copy_ops_plan: list[dict[str, Any]] = []
    if remote_inventory is not None:
        for uf in sorted(remote_inventory["files"], key=lambda f: f["path"]):
            path = uf["path"]
            if path in staged_files or path == "SHA256SUMS" or uf["is_base_shard"]:
                continue
            copy_ops_plan.append(
                {
                    "path_in_repo": path,
                    "src_repo_id": effective_upstream_repo,
                    "src_path_in_repo": path,
                    "src_revision": remote_inventory["sha"],
                    "is_lfs": uf["is_lfs"],
                    "bytes": uf["size"],
                }
            )

    hygiene_failures = qb.scan_dir_for_hygiene(out_dir, active_token=token or "")
    manifest: dict[str, Any] = {
        "schema_version": "2.0",
        "baker": "leanify-universal-baker/2.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "status": "gate_pass" if gate["publish_allowed"] else "open",
        "target_repo": target_repo,
        "upstream_repo": effective_upstream_repo,
        "upstream_commit": upstream_sha or "local",
        "bake_commit": bake_commit,
        "family": family,
        "recipe": (recipe or {}).get("recipe_id"),
        "construction": construction,
        "gate": gate,
        "worklist": qb.WORKLIST_NAME if worklist is not None else None,
        "leanify_receipt": receipt,
        "template_baking": template_result,
        "preserved_licenses": preserved_licenses,
        "staged_files": staged_files,
        "publish_plan": {"copy_ops_count": len(copy_ops_plan), "add_ops_count": len(staged_files), "copy_ops": copy_ops_plan},
        "hygiene_failures": hygiene_failures,
        "warnings": warnings,
        "publish_executed": False,
    }
    (out_dir / LEANIFY_MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    if publish:
        _require(
            gate["publish_allowed"],
            f"Refusing --publish: gate remains open on {gate['failed']}. See {qb.GATE_REPORT_NAME} and {qb.REFOCUS_DOC}.",
        )
        _require(not hygiene_failures, f"Refusing --publish due to hygiene failures: {hygiene_failures}")
        _require(bool(token), "HF token required for --publish (set HF_TOKEN or pass --token-file)")
        _require(
            any(p.suffix == ".safetensors" for p in out_dir.glob("*.safetensors")),
            "Refusing --publish: no staged weights; a metadata-only directory is not a bake",
        )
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
        for rel in sorted(staged_files):
            operations.append(CommitOperationAdd(path_in_repo=rel, path_or_fileobj=str(out_dir / rel)))
        operations.append(
            CommitOperationAdd(path_in_repo=LEANIFY_MANIFEST_NAME, path_or_fileobj=str(out_dir / LEANIFY_MANIFEST_NAME))
        )
        commit_info = api.create_commit(
            repo_id=target_repo,
            repo_type="model",
            operations=operations,
            commit_message=(
                f"Bake in-weight Leanify/1 into {effective_upstream_repo}@{(upstream_sha or 'local')[:10]}; "
                f"gate pass, {bake_commit[:12]}"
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
        target_repo = f"local/{base_name}"

    manifest = bake_repo(
        out_dir=args.out_dir,
        target_repo=target_repo,
        upstream_dir=args.upstream_dir,
        upstream_repo=args.upstream_repo,
        upstream_sha=args.upstream_sha,
        leanify_receipt_path=args.leanify_receipt,
        leanify_shard_path=args.leanify_shard,
        dialect=args.dialect,
        include_mid_thought=bool(getattr(args, "mid_thought", False)),
        mode=args.mode,
        extra_files=qb._parse_extra_files(args.extra_file),
        publish=bool(args.publish),
        token_file=args.token_file,
        private=bool(args.private),
        conformance_dir=getattr(args, "conformance_dir", None),
        fetch_weights=not bool(getattr(args, "no_fetch_weights", False)),
    )
    gate = manifest["gate"]
    work_items: list[dict[str, Any]] = []
    if manifest.get("worklist"):
        work_items = json.loads((args.out_dir / qb.WORKLIST_NAME).read_text(encoding="utf-8"))["work_items"]
    print(
        f"BAKED_LEANIFY_REPO: {manifest['target_repo']} | upstream={manifest['upstream_repo']} "
        f"| status={manifest['status']} | gate_pass={gate['publish_allowed']} "
        f"| failed={','.join(gate['failed']) or 'none'} "
        f"| worklist={manifest['worklist'] or 'none'} ({len(work_items)} items: "
        f"{','.join(i['id'] for i in work_items[:6])}{'...' if len(work_items) > 6 else ''}) "
        f"| template_baked={manifest['template_baking']['baked']} "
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
        description=(
            "Leanify/1 baker. The chip has to land in the weights a stock forward of this family "
            "executes; the same seven-row gate gates --publish."
        ),
        epilog=f"Read {qb.REFOCUS_DOC} before changing the success path.",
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
    p_tmpl = sub.add_parser("bake-template", help="Auto-detect the native tool slot and bake the Leanify claim channel")
    p_tmpl.add_argument("--input", "-i", type=Path, required=True, help="Input chat_template.jinja, tokenizer_config.json, or model dir")
    p_tmpl.add_argument("--output", "-o", type=Path, default=None, help="Output file or directory")
    p_tmpl.add_argument("--in-place", action="store_true", help="Rewrite input file/directory in place")
    p_tmpl.add_argument("--dialect", choices=["auto", "ergo", "qwen_hermes", "llama_mistral", "generic_openai"], default="auto")
    p_tmpl.add_argument("--mid-thought", action="store_true", help="Append the dialect-specific syntax hint (not a substitute for the circuit)")
    p_tmpl.add_argument("--detect-only", action="store_true", help="Only print detected template dialect JSON")
    p_tmpl.set_defaults(func=_cmd_bake_template)

    def _add_repo_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--upstream-dir", type=Path, default=None, help="Local upstream checkpoint directory (weights required to construct)")
        p.add_argument("--upstream-repo", default=None, help="Upstream Hugging Face repo_id")
        p.add_argument("--upstream-sha", default=None, help="Optional upstream commit SHA")
        p.add_argument("--target-repo", default=None, help="Target Hugging Face repo_id (rewritten in place)")
        p.add_argument("--out-dir", type=Path, required=True, help="Local staging output directory")
        p.add_argument("--leanify-receipt", type=Path, default=None, help="Leanify construction input receipt")
        p.add_argument("--leanify-shard", type=Path, default=None, help="Leanify construction input shard")
        p.add_argument("--mid-thought", action="store_true", help="Append the dialect-specific syntax hint (not a substitute for the circuit)")
        p.add_argument("--dialect", choices=["auto", "ergo", "qwen_hermes", "llama_mistral", "generic_openai"], default="auto")
        p.add_argument("--mode", choices=["full"], default="full", help="Only full: the construction has to ship inside the repository")
        p.add_argument("--conformance-dir", type=Path, default=None, help="Directory holding SHA256/LEANIFY/NODE conformance receipts")
        p.add_argument("--no-fetch-weights", action="store_true", help="Audit only: do not download a remote checkpoint for construction")
        p.add_argument("--extra-file", action="append", default=None, help="Attach extra file (LOCAL_PATH or REPO_PATH=LOCAL_PATH)")
        pub_group = p.add_mutually_exclusive_group()
        pub_group.add_argument("--dry-run", action="store_true", help="Stage, derive, and report the gate without mutating HF (default)")
        pub_group.add_argument("--publish", action="store_true", help="Publish only if every gate row passes on the staged checkpoint")
        p.add_argument("--token-file", type=Path, default=None, help="Optional HF write token file (defaults to HF_TOKEN env var)")
        p.add_argument("--private", action="store_true", help="Create the target HF repo as private")

    # 3. bake-repo
    p_repo = sub.add_parser("bake-repo", help="Stage an in-place Leanify bake and run the gate")
    _add_repo_args(p_repo)
    p_repo.set_defaults(func=_cmd_bake_repo)

    # 4. bake (one-command end-to-end)
    p_all = sub.add_parser("bake", help="One-command end-to-end bake: shard + construction + gate + optional publish")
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
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(f"BAKE REFUSED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
