#!/usr/bin/env python3
"""Offline test suite for `bake/qwencoin_bake.py` and `bake/leanify_bake.py`.

Tests:
  1. Canonical 61-tool Qwencoin+Leanify catalog (`leanify` in the native slot right after
     `sha256`, byte-for-byte parity with `leanify/rails/spec.py`) + legacy 60/50/32 profiles +
     optional `rails/tools.py`, `aichat.fyi`, and `birth-image` catalog parity.
  2. `bake-shard` validation & reuse for Qwencoin and Leanify shards when local shards exist.
  3. `bake-template` auto-detection, lossless baking, idempotency, strip round-trip, mid-thought
     directives, zero `llama.cpp` `minja`-unsafe `\\uXXXX` escapes, and full Standard + HF
     `ImmutableSandboxedEnvironment` Jinja2 rendering across ALL 4 dialects / 8 variants:
       - Amazon Ergo (`ergo/amazon_ergo`, local or synthetic)
       - Qwen3.5 XML (`qwen_hermes/qwen35_xml`)
       - Qwen3 / Hermes JSON (`qwen_hermes/qwen_hermes_json`)
       - Llama 3.1/3.3 (`llama_mistral/llama3_tool_calls`, incl. `custom_tools`)
       - Mistral Instruct (`llama_mistral/mistral_tool_calls`)
       - Generic OpenAI-tools Jinja (`generic_openai/generic_openai_tools`)
       - GLM tools (`generic_openai/glm_tools`)
       - Gemma plain no-tools (`generic_openai/gemma_plain`)
     Covers BOTH `qwencoin_bake.py` (default Leanify ON) AND `leanify_bake.py` standalone,
     proving explicit `tools=[]`, `tools=[custom]`, and `custom_tools=[custom]` match upstream
     CHARACTER-FOR-CHARACTER across every dialect!
  4. `leanify_bake.py` `bake-repo` offline dual-index, additive `config["leanify"]`, Qwen3.5 `rv1`
     layout descriptor, verbatim license preservation, explicit Leanify non-claims model card,
     strict-loader vLLM shard filtering, overlay mode, and tensor-name collision rejection.
  5. `qwencoin_bake.py` `bake-repo` with DEFAULT Leanify included (3-way collision-checked
     `model.merged.safetensors.index.json`, strict base-only `model.safetensors.index.json`
     excluding BOTH circuit shards, additive `config["qwencoin"]` + `config["leanify"]`, Leanify
     non-claims in model card) AND `--no-leanify` opt-out parity.
  6. Subprocess CLI tests for both `leanify_bake.py` and `qwencoin_bake.py`, plus zero-secret /
     zero-local-path hygiene scans across `bake/` and `leanify/chip/`.

Zero hardcoded local user paths. Zero network access required.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
WORK_ROOT = HERE.parent
for _p in (str(HERE), str(WORK_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import leanify_bake as lb  # noqa: E402
import qwencoin_bake as qb  # noqa: E402

try:
    from jinja2 import Environment
    from jinja2.sandbox import ImmutableSandboxedEnvironment

    HAS_JINJA2 = True
except ImportError:
    HAS_JINJA2 = False


# ---------------------------------------------------------------------------
# Realistic Synthetic Templates for All 4 Dialects (8 Variants)
# ---------------------------------------------------------------------------

SYNTHETIC_ERGO_TEMPLATE = """\
{%- macro text_of(content) -%}
    {{- content or '' -}}
{%- endmacro -%}
{%- macro tool_definitions(ts) -%}
    {{- '\\n\\n# Tools\\n' -}}
    {%- for t in ts -%}
        {{- t | tojson ~ '\\n' -}}
    {%- endfor -%}
{%- endmacro -%}
{%- set labels = {'system': 'System', 'user': 'User', 'assistant': 'Assistant', 'tool': 'CodeExecutor'} -%}
{%- set state = namespace(started=false, tools=tools, answered=false) -%}
{%- if state.tools and (not messages or messages[0].role != 'system') -%}
    {%- set messages = [{'role': 'system', 'content': ''}] + messages -%}
{%- endif -%}
{%- for message in messages -%}
    {{- labels[message.role] ~ '<ctrl0>' -}}
    {%- if message.role == 'assistant' and message.tool_calls -%}
        {%- if message.reasoning_content -%}
            {{- '<ctrl1>' ~ message.reasoning_content ~ '<ctrl2>' -}}
        {%- endif -%}
        {%- for tc in message.tool_calls -%}
            {{- '<ctrl3>{"name":"' ~ tc.function.name ~ '","arguments":' ~ (tc.function.arguments | tojson) ~ '}<ctrl4>' -}}
        {%- endfor -%}
    {%- else -%}
        {{- text_of(message.content) -}}
        {#- The tool definitions go at the end of the first system turn. -#}
        {%- if labels[message.role] == 'System' and state.tools -%}
            {{- tool_definitions(state.tools) -}}
            {%- set state.tools = none -%}
        {%- endif -%}
    {%- endif -%}
    {{- '<ctrl100>' -}}
{%- endfor -%}
{%- if add_generation_prompt -%}
    {{- 'Assistant<ctrl0>' -}}
{%- endif -%}
"""

SYNTHETIC_QWEN35_XML_TEMPLATE = """\
{%- if tools %}
    {{- '<|im_start|>system\\n' }}
    {%- if messages[0].role == 'system' %}
        {{- messages[0].content + '\\n\\n' }}
    {%- endif %}
    {{- "# Tools\\n\\nYou have access to the following functions:\\n\\n<tools>" }}
    {%- for tool in tools %}
        {{- "\\n" }}
        {{- tool | tojson }}
    {%- endfor %}
    {{- "\\n</tools>\\n\\nIf you choose to call a function ONLY reply in the following format:\\n\\n<tool_call>\\n<function=example_function_name>\\n<parameter=example_parameter_1>\\nvalue_1\\n</parameter>\\n</function>\\n</tool_call><|im_end|>\\n" }}
{%- else %}
    {%- if messages[0].role == 'system' %}
        {{- '<|im_start|>system\\n' + messages[0].content + '<|im_end|>\\n' }}
    {%- endif %}
{%- endif %}
{%- for message in messages %}
    {%- if message.role == 'user' %}
        {{- '<|im_start|>user\\n' + message.content + '<|im_end|>\\n' }}
    {%- elif message.role == 'assistant' %}
        {{- '<|im_start|>assistant\\n' + (message.content or '') + '<|im_end|>\\n' }}
    {%- endif %}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- '<|im_start|>assistant\\n' }}
{%- endif %}
"""

SYNTHETIC_QWEN3_HERMES_JSON_TEMPLATE = """\
{%- if tools %}
    {{- '<|im_start|>system\\n' }}
    {%- if messages[0]['role'] == 'system' %}
        {{- messages[0]['content'] }}
    {%- else %}
        {{- 'You are Qwen, created by Alibaba Cloud. You are a helpful assistant.' }}
    {%- endif %}
    {{- "\\n\\n# Tools\\n\\nYou may call one or more functions to assist with the user query.\\n\\nYou are provided with function signatures within <tools></tools> XML tags:\\n<tools>" }}
    {%- for tool in tools %}
        {{- "\\n" }}
        {{- tool | tojson }}
    {%- endfor %}
    {{- "\\n</tools>\\n\\nFor each function call, return a json object within <tool_call></tool_call> XML tags:\\n<tool_call>\\n{\\"name\\": <function-name>, \\"arguments\\": <args-json-object>}\\n</tool_call><|im_end|>\\n" }}
{%- else %}
    {%- if messages[0]['role'] == 'system' %}
        {{- '<|im_start|>system\\n' + messages[0]['content'] + '<|im_end|>\\n' }}
    {%- endif %}
{%- endif %}
{%- for message in messages %}
    {%- if message.role == 'user' %}
        {{- '<|im_start|>user\\n' + message.content + '<|im_end|>\\n' }}
    {%- elif message.role == 'assistant' %}
        {{- '<|im_start|>assistant\\n' + (message.content or '') + '<|im_end|>\\n' }}
    {%- endif %}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- '<|im_start|>assistant\\n' }}
{%- endif %}
"""

SYNTHETIC_LLAMA3_TEMPLATE = """\
{{- bos_token }}
{%- if custom_tools is defined %}
    {%- set tools = custom_tools %}
{%- endif %}
{{- "<|start_header_id|>system<|end_header_id|>\\n\\n" }}
{%- if tools is defined and tools is not none %}
    {{- "Environment: ipython\\n" }}
{%- endif %}
{{- "Cutting Knowledge Date: December 2023\\n\\n" }}
{%- if messages[0]['role'] == 'system' %}
    {{- messages[0]['content'] + "\\n\\n" }}
{%- endif %}
{%- if tools is defined and tools is not none %}
    {{- "Given the following functions, please respond with a JSON for a function call:\\n" }}
    {%- for t in tools %}
        {{- t | tojson }}
        {{- "\\n" }}
    {%- endfor %}
{%- endif %}
{{- "<|eot_id|>" }}
{%- for message in messages %}
    {%- if message.role == 'user' %}
        {{- "<|start_header_id|>user<|end_header_id|>\\n\\n" + message.content + "<|eot_id|>" }}
    {%- elif message.role == 'assistant' %}
        {{- "<|start_header_id|>assistant<|end_header_id|>\\n\\n" }}
        {%- if message.tool_calls %}
            {{- "<|python_tag|>" + (message.tool_calls | tojson) }}
        {%- else %}
            {{- message.content }}
        {%- endif %}
        {{- "<|eot_id|>" }}
    {%- endif %}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- "<|start_header_id|>assistant<|end_header_id|>\\n\\n" }}
{%- endif %}
"""

SYNTHETIC_MISTRAL_TEMPLATE = """\
{{- bos_token }}
{%- if custom_tools is defined %}
    {%- set tools = custom_tools %}
{%- endif %}
{%- if tools is defined and tools is not none and tools | length > 0 %}
    {{- "[AVAILABLE_TOOLS]" + (tools | tojson) + "[/AVAILABLE_TOOLS]" }}
{%- endif %}
{%- for message in messages %}
    {%- if message.role == 'user' %}
        {{- "[INST] " + message.content + " [/INST]" }}
    {%- elif message.role == 'assistant' %}
        {%- if message.tool_calls %}
            {{- "[TOOL_CALLS]" + (message.tool_calls | tojson) + eos_token }}
        {%- else %}
            {{- " " + message.content + eos_token }}
        {%- endif %}
    {%- endif %}
{%- endfor %}
"""

SYNTHETIC_GENERIC_OPENAI_TOOLS_TEMPLATE = """\
{{- bos_token }}
{%- if tools is defined and tools %}
    {{- "System:\\n# Tools\\n" }}
    {%- for tool in tools %}
        {{- tool | tojson + "\\n" }}
    {%- endfor %}
    {{- "\\n" }}
{%- endif %}
{%- for message in messages %}
    {{- message.role + ": " + message.content + "\\n" }}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- "assistant: " }}
{%- endif %}
"""

SYNTHETIC_GLM_TOOLS_TEMPLATE = """\
{{- bos_token }}
{%- if tools is defined and tools %}
    {{- "<|system|>\\n# Tools\\n" }}
    {%- for tool in tools %}
        {{- tool | tojson + "\\n" }}
    {%- endfor %}
    {{- "<|end|>\\n" }}
{%- endif %}
{%- for message in messages %}
    {{- "<|" + message.role + "|>\\n" + message.content + "<|end|>\\n" }}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- "<|assistant|>\\n" }}
{%- endif %}
"""

SYNTHETIC_GEMMA_NO_TOOLS_TEMPLATE = """\
{{- bos_token }}
{%- for message in messages %}
    {{- "<start_of_turn>" + message.role + "\\n" + message.content + "<end_of_turn>\\n" }}
{%- endfor %}
{%- if add_generation_prompt %}
    {{- "<start_of_turn>model\\n" }}
{%- endif %}
"""


# ---------------------------------------------------------------------------
# Jinja2 Test Environments (matching HF Transformers chat_template rendering)
# ---------------------------------------------------------------------------


def _raise_exception(message: str) -> None:
    raise RuntimeError(message)


def _hf_tojson(
    x: Any,
    ensure_ascii: bool = False,
    indent: int | None = None,
    separators: tuple[str, str] | None = None,
    sort_keys: bool = False,
) -> str:
    return json.dumps(
        x,
        ensure_ascii=ensure_ascii,
        indent=indent,
        separators=separators,
        sort_keys=sort_keys,
    )


def _make_jinja_envs() -> list[tuple[str, Any]]:
    exts = ["jinja2.ext.loopcontrols"]
    envs = [
        ("standard", Environment(keep_trailing_newline=True, extensions=exts)),
        (
            "hf_sandboxed",
            ImmutableSandboxedEnvironment(
                trim_blocks=True,
                lstrip_blocks=True,
                keep_trailing_newline=True,
                extensions=exts,
            ),
        ),
    ]
    for _, env in envs:
        env.globals["raise_exception"] = _raise_exception
        env.filters["tojson"] = _hf_tojson
    return envs


# ---------------------------------------------------------------------------
# Test Helpers
# ---------------------------------------------------------------------------


def _write_minimal_safetensors(path: Path, tensor_names: list[str]) -> None:
    """Create a valid minimal binary safetensors file for single-shard auto-indexing tests."""
    header: dict[str, Any] = {"__metadata__": {"format": "pt"}}
    cursor = 0
    blobs: list[bytes] = []
    for name in tensor_names:
        blob = b"\x00\x00\x80\x3f" * 4  # 4 x F32 = 16 bytes
        header[name] = {"dtype": "F32", "shape": [4], "data_offsets": [cursor, cursor + len(blob)]}
        cursor += len(blob)
        blobs.append(blob)
    hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    with path.open("wb") as f:
        f.write(struct.pack("<Q", len(hdr_bytes)))
        f.write(hdr_bytes)
        for b in blobs:
            f.write(b)


def _simulate_vllm_safetensors_filter(repo_dir: Path, shard_files: list[str]) -> list[str]:
    """Simulate vLLM/SGLang `filter_duplicate_safetensors_files`: if `model.safetensors.index.json`
    exists, load ONLY shards listed in `weight_map`; otherwise glob all `*.safetensors`."""
    idx_path = repo_dir / qb.BASE_INDEX_NAME
    if idx_path.is_file():
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
        return sorted(set(idx["weight_map"].values()))
    return sorted(s for s in shard_files if s.endswith(".safetensors"))


def _make_synthetic_circuits_receipt() -> dict[str, Any]:
    sha_names = sorted(qb._expected_sha256_tensor_specs().keys())
    qw_names = sorted(qb._expected_qwork_tensor_specs().keys())
    names = qw_names + sha_names
    return {
        "shard_filename": qb.CIRCUITS_SHARD_NAME,
        "shard_bytes": 529_493_852,
        "shard_sha256": qb.CANONICAL_SHARD_SHA256,
        "tensor_bytes": 529_470_000,
        "tensor_count": len(names),
        "sha256_tensor_count": 164,
        "qwork_tensor_count": 72,
        "tensor_names": names,
    }


def _make_synthetic_leanify_receipt() -> dict[str, Any]:
    chip_names = [f"leanify.chip.layers.{i}.linear_attn.in_proj_qkv.weight" for i in range(17)] + [
        "leanify.chip.embed_tokens.weight",
        "leanify.chip.norm.weight",
    ]
    fw_names = ["leanify.fw.rom", "leanify.fw.elf"]
    names = chip_names + fw_names
    return {
        "schema_version": "1.0",
        "shard_filename": lb.LEANIFY_SHARD_NAME,
        "shard_bytes": 2_510_187_448,
        "shard_sha256": "a" * 64,
        "tensor_bytes": 2_510_150_000,
        "tensor_count": len(names),
        "chip_tensor_count": len(chip_names),
        "fw_tensor_count": len(fw_names),
        "lkb_version": lb.LKB_VERSION,
        "lean_version": lb.LEAN_VERSION,
        "lean_githash": lb.LEAN_GITHASH,
        "nanoda_version": lb.NANODA_VERSION,
        "pins_table_sha256": "b" * 64,
        "pins_digests_sha256": "c" * 64,
        "firmware": {
            "filename": "lk_dyn.elf",
            "elf_bytes": 128_000,
            "elf_sha256": "d" * 64,
            "rom_words": 28_000,
            "rom_bytes": 112_000,
            "rom_sha256": "e" * 64,
            "drom_dynamic": True,
        },
        "circuit_stats": {
            "layers": 17,
            "dims": 2679,
            "heads": 195,
            "ffn_units": 42014,
            "ram_kb": 128,
            "hidden_size": 1280,
        },
        "memory_map": {
            "arch": "RV32IM+Zba",
            "ram_base": 0,
            "ram_bytes": 131072,
            "drom_base": 0x20000,
            "drom_bytes": 131072,
            "rom_base": 0x40000,
            "rom_bytes": 262144,
        },
        "tensor_names": names,
    }


def _template_cases(ergo_src: str) -> list[tuple[str, str, str, str, bool]]:
    return [
        ("ergo", ergo_src, "ergo", "amazon_ergo", True),
        ("qwen35_xml", SYNTHETIC_QWEN35_XML_TEMPLATE, "qwen_hermes", "qwen35_xml", True),
        ("qwen3_hermes_json", SYNTHETIC_QWEN3_HERMES_JSON_TEMPLATE, "qwen_hermes", "qwen_hermes_json", True),
        ("llama3", SYNTHETIC_LLAMA3_TEMPLATE, "llama_mistral", "llama3_tool_calls", True),
        ("mistral", SYNTHETIC_MISTRAL_TEMPLATE, "llama_mistral", "mistral_tool_calls", True),
        ("generic_openai_tools", SYNTHETIC_GENERIC_OPENAI_TOOLS_TEMPLATE, "generic_openai", "generic_openai_tools", True),
        ("glm_tools", SYNTHETIC_GLM_TOOLS_TEMPLATE, "generic_openai", "glm_tools", True),
        ("gemma_plain_no_tools", SYNTHETIC_GEMMA_NO_TOOLS_TEMPLATE, "generic_openai", "gemma_plain", False),
    ]


# ---------------------------------------------------------------------------
# Test Suite Sections
# ---------------------------------------------------------------------------


def test_tool_catalog(
    rails_tools_path: Path | None,
    aichat_catalog_path: Path | None,
    birth_catalog_path: Path | None,
) -> int:
    checks = 0
    core32_names = [t["function"]["name"] for t in qb.CORE_32_TOOLS]
    assert len(core32_names) == 32 and len(set(core32_names)) == 32
    core33_names = [t["function"]["name"] for t in qb.CORE_33_TOOLS]
    assert len(core33_names) == 33 and len(set(core33_names)) == 33
    assert core33_names[0] == "sha256" and core33_names[1] == "leanify" and core33_names[2] == "qwork_eval"

    aichat50_names = [t["function"]["name"] for t in qb.AICHAT_50_TOOLS]
    assert len(aichat50_names) == 50 and len(set(aichat50_names)) == 50
    u60_names = [t["function"]["name"] for t in qb.UNIVERSE_60_TOOLS]
    assert len(u60_names) == 60 and len(set(u60_names)) == 60

    compact3_names = [t["function"]["name"] for t in qb.ALL_QWENCOIN_TOOLS]
    assert compact3_names == ["aichat_catalog", "aichat_exec", "leanify_verify"], f"Unexpected default compact tools: {compact3_names}"
    assert [t["function"]["name"] for t in qb.COMPACT_META_2_TOOLS] == ["aichat_catalog", "aichat_exec"]
    assert "MID-THOUGHT" in qb.QWENCOIN_PREFACE and "LEANIFY CLAIM CHANNEL" in qb.QWENCOIN_PREFACE

    names = [t["function"]["name"] for t in qb.FULL_UNIVERSE_61_TOOLS]
    assert len(names) == 61, f"Expected 61 full Qwencoin+Leanify tools, got {len(names)}"
    assert len(set(names)) == 61, "Duplicate tool names in FULL_UNIVERSE_61_TOOLS"
    assert names[0] == "sha256" and names[1] == "leanify" and names[2] == "qwork_eval"
    for req in (
        "sha256", "leanify", "qwork_eval",
        "chain_status", "wallet_send", "ord_inscribe", "graph_bond", "graph_tip", "draw", "fun_launch",
        "double_sha256", "verify_pow", "aichat_verify_encoding", "aichat_quote_math", "aichat_weight_catalog",
        "aichat_graph_read", "aichat_ord_read", "aichat_fun_read", "aichat_exchange_market_read",
        "aichat_exchange_proof_read", "aichat_markets_read", "aichat_transport_read",
        "birth_pcr_extend", "birth_verify_attestation", "birth_runtime_read", "birth_agent_read",
        "birth_brain_read", "birth_policy_read", "birth_runtime_write", "birth_agent_ipc_write",
        "birth_brain_write", "birth_lifecycle_write",
    ):
        assert req in names, f"Missing expected tool {req}"
    assert "MID-THOUGHT ACTIVE TOOL USE (MANDATORY)" in qb.UNIVERSE_WITH_LEANIFY_PREFACE
    assert "BIRTH-IMAGE RUNTIME & AGENT MID-THOUGHT DEFAULT (MANDATORY)" in qb.UNIVERSE_WITH_LEANIFY_PREFACE
    assert "LEANIFY CLAIM CHANNEL (MANDATORY)" in qb.UNIVERSE_WITH_LEANIFY_PREFACE
    assert qb.LEANIFY_TOOL == lb.LEANIFY_TOOL
    assert qb.LEANIFY_CLAIM_CHANNEL_PREFACE == lb.LEANIFY_CLAIM_CHANNEL_PREFACE
    checks += 1

    # Verify byte-for-byte parity with leanify/rails/spec.py
    from leanify.rails import spec as lean_spec

    assert qb.LEANIFY_TOOL == lean_spec.LEANIFY_TOOL
    assert lb.LEANIFY_TOOL == lean_spec.LEANIFY_TOOL
    assert qb.LEANIFY_CLAIM_CHANNEL_PREFACE == lean_spec.LEANIFY_CLAIM_CHANNEL_PREFACE
    assert lb.LEANIFY_CLAIM_CHANNEL_PREFACE == lean_spec.LEANIFY_CLAIM_CHANNEL_PREFACE
    checks += 1

    # Verify optional rails/tools.py parity when provided
    if rails_tools_path is not None and rails_tools_path.is_file():
        loaded_with = qb.load_tools_from_rails_py(rails_tools_path, include_leanify=True)
        loaded_without = qb.load_tools_from_rails_py(rails_tools_path, include_leanify=False)
        assert loaded_with[0]["function"]["name"] == "sha256"
        assert loaded_with[1]["function"]["name"] == "leanify"
        assert loaded_without[0]["function"]["name"] == "sha256"
        assert "leanify" not in [t["function"]["name"] for t in loaded_without]
        checks += 1

    if aichat_catalog_path is not None and aichat_catalog_path.is_file():
        raw_cat = json.loads(aichat_catalog_path.read_text(encoding="utf-8"))
        assert raw_cat["ergo_baked_template_tools"] == qb.AICHAT_50_TOOLS
        assert raw_cat["mid_thought_preface"] == qb.AICHAT_MID_THOUGHT_PREFACE
        atomic_loaded = qb.load_extra_tools_catalog(aichat_catalog_path, catalog_key="atomic_tools")
        assert len(atomic_loaded) == 145
        checks += 1

    if birth_catalog_path is not None and birth_catalog_path.is_file():
        raw_birth = json.loads(birth_catalog_path.read_text(encoding="utf-8"))
        assert raw_birth["birth_image_baked_tools"] == qb.BIRTH_IMAGE_EXTRA_TOOLS
        assert raw_birth["birth_image_mid_thought_preface"] == qb.BIRTH_IMAGE_MID_THOUGHT_PREFACE
        birth_atomic = qb.load_extra_tools_catalog(birth_catalog_path, catalog_key="atomic_tools")
        assert len(birth_atomic) == 116
        checks += 1

    # Test extra catalog loading & deduplicating merge
    with tempfile.TemporaryDirectory() as td:
        cat_path = Path(td) / "CUSTOM-CATALOG.json"
        cat_path.write_text(
            json.dumps(
                {
                    "actions": [
                        {"name": "sha256", "description": "duplicate should be skipped"},
                        {"name": "leanify", "description": "duplicate should be skipped"},
                        {
                            "name": "aichat_custom_probe",
                            "description": "Custom probe action.",
                            "parameters": {
                                "type": "object",
                                "properties": {"limit": {"type": "integer", "description": "max posts"}},
                                "required": [],
                            },
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        extra = qb.load_extra_tools_catalog(cat_path)
        merged = qb.merge_tool_catalogs(qb.FULL_UNIVERSE_61_TOOLS, extra)
        assert len(merged) == 62, f"Expected 62 merged tools, got {len(merged)}"
        assert merged[0]["function"]["description"] == qb.SHA256_TOOL["function"]["description"]
        assert merged[1]["function"]["description"] == qb.LEANIFY_TOOL["function"]["description"]
        assert merged[-1]["function"]["name"] == "aichat_custom_probe"
        checks += 1

    return checks


def test_bake_shard(shard_path: Path | None, receipt_path: Path | None) -> int:
    checks = 0
    if shard_path is None or not shard_path.is_file():
        print("  [skip] bake-shard real-shard check (no local Qwencoin circuits shard found)")
        return checks

    exp_sha = None
    if receipt_path is not None and receipt_path.is_file():
        exp_sha = json.loads(receipt_path.read_text(encoding="utf-8")).get("shard_sha256")
    rec = qb.validate_circuits_shard(shard_path, expected_sha256=exp_sha)
    assert rec["tensor_count"] >= 236
    assert rec["sha256_tensor_count"] == 164
    assert rec["qwork_tensor_count"] == 72
    assert rec["qwork_roundtrip_verified"] is True
    assert rec["data_offset"] % 64 == 0
    checks += 1

    try:
        qb.validate_circuits_shard(shard_path, expected_sha256="0" * 64)
        raise AssertionError("Expected SHA mismatch failure")
    except ValueError as e:
        assert "SHA-256 mismatch" in str(e)
        checks += 1

    return checks


def test_templates_all_dialects(inspect_dir: Path) -> int:
    checks = 0
    ergo_tmpl_path = inspect_dir / "Amazon-FMR__Ergo" / "chat_template.jinja"
    ergo_src = ergo_tmpl_path.read_text(encoding="utf-8") if ergo_tmpl_path.is_file() else SYNTHETIC_ERGO_TEMPLATE

    if ergo_tmpl_path.is_file():
        for dirname in ("Amazon-FMR__Ergo", "Amazon-FMR__Ergo-mxfp8", "Amazon-FMR__Ergo-bf16"):
            p = inspect_dir / dirname / "chat_template.jinja"
            if p.is_file():
                det = qb.detect_template_dialect(p.read_text(encoding="utf-8"))
                assert det["dialect"] == "ergo" and det["subdialect"] == "amazon_ergo", (dirname, det)
                checks += 1

    cases = _template_cases(ergo_src)
    custom_tools = [
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Look up current weather.",
                "parameters": {
                    "type": "object",
                    "properties": {"city": {"type": "string", "description": "City name"}},
                    "required": ["city"],
                },
            },
        }
    ]
    sample_messages = [
        {"role": "user", "content": "Check Qwencoin block height and hash abc."},
    ]
    sample_messages_with_sys = [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "Check Qwencoin block height."},
    ]

    envs = _make_jinja_envs() if HAS_JINJA2 else []

    for label, stock_src, exp_dialect, exp_sub, exp_has_tools in cases:
        stock_lf = stock_src.replace("\r\n", "\n")
        det = qb.detect_template_dialect(stock_lf)
        assert det["dialect"] == exp_dialect, f"{label}: got {det['dialect']} != {exp_dialect}"
        assert det["subdialect"] == exp_sub, f"{label}: got {det['subdialect']} != {exp_sub}"
        assert det["has_tools_support"] is exp_has_tools, f"{label}: has_tools_support mismatch"
        assert det["already_baked"] is False

        # --- A. Qwencoin default (compact 3 meta tools, mid-thought + Leanify ON, opt-in full 61) ---
        baked, info = qb.bake_template(stock_lf)
        assert info["dialect"] == exp_dialect
        assert info["baked_tool_count"] == 3
        assert info["full_optin_tool_count"] == 61
        assert info["mid_thought_enabled"] is True
        assert info["minja_unsafe_escapes"] == []

        baked2, _ = qb.bake_template(baked)
        assert baked2 == baked, f"{label}: qwencoin baking is NOT idempotent!"
        assert qb.strip_qwencoin_baking(baked) == stock_lf, f"{label}: strip did NOT recover stock verbatim!"
        assert qb.detect_template_dialect(baked)["already_baked"] is True

        baked_mt, info_mt = qb.bake_template(stock_lf, include_mid_thought=True)
        assert info_mt["mid_thought_enabled"] is True
        assert baked_mt == baked
        assert qb.strip_qwencoin_baking(baked_mt) == stock_lf

        # --- B. Standalone Leanify (`leanify_bake.bake_leanify_template`, 1 tool) ---
        lbaked, linfo = lb.bake_leanify_template(stock_lf)
        assert linfo["dialect"] == exp_dialect
        assert linfo["baked_tool_count"] == 1
        assert linfo["leanify_baked"] is True
        assert linfo["minja_unsafe_escapes"] == []
        lbaked2, _ = lb.bake_leanify_template(lbaked)
        assert lbaked2 == lbaked, f"{label}: leanify baking is NOT idempotent!"
        assert qb.strip_qwencoin_baking(lbaked) == stock_lf, f"{label}: strip(leanify) failed!"

        lbaked_mt, linfo_mt = lb.bake_leanify_template(stock_lf, include_mid_thought=True)
        assert linfo_mt["mid_thought_enabled"] is True
        assert qb.strip_qwencoin_baking(lbaked_mt) == stock_lf
        checks += 1

        if HAS_JINJA2:
            for env_name, env in envs:
                common_ctx: dict[str, Any] = {
                    "messages": sample_messages,
                    "add_generation_prompt": True,
                    "bos_token": "<bos>",
                    "eos_token": "<eos>",
                }
                # 1) Qwencoin default (tools omitted AND tools=None -> compact 3 meta tools + mid-thought + claim-channel preface)
                r_omitted = env.from_string(baked).render(**common_ctx)
                r_none = env.from_string(baked).render(**common_ctx, tools=None)
                assert r_omitted == r_none, f"{label}/{env_name}: tools omitted != tools=None"
                assert qb.QWENCOIN_PREFACE in r_omitted
                assert "LEANIFY CLAIM CHANNEL" in r_omitted
                assert "Mid-thought framing" in r_omitted
                for tname in ("aichat_catalog", "aichat_exec", "leanify_verify"):
                    assert tname in r_omitted, f"{label}/{env_name}: missing compact baked tool {tname}"
                assert "birth_lifecycle_write" not in r_omitted, f"{label}/{env_name}: default leaked full 61-tool bloat!"

                # 1b) Opt-in qwencoin_tools="full" -> legacy full 61-tool schema + full preface
                r_full = env.from_string(baked).render(**common_ctx, qwencoin_tools="full")
                assert qb.UNIVERSE_WITH_LEANIFY_PREFACE in r_full
                for tname in ("sha256", "leanify", "qwork_eval", "chain_status", "birth_pcr_extend"):
                    assert tname in r_full, f"{label}/{env_name}: missing full opt-in tool {tname}"

                # 1c) Opt-out qwencoin_tools=False / 'none' -> 0 tools, exact stock parity
                s_none = env.from_string(stock_lf).render(**common_ctx, tools=None)
                assert env.from_string(baked).render(**common_ctx, qwencoin_tools=False) == s_none, f"{label}/{env_name}: qwencoin_tools=False mismatch"
                assert env.from_string(baked).render(**common_ctx, qwencoin_tools="none") == s_none, f"{label}/{env_name}: qwencoin_tools='none' mismatch"

                # 2) Standalone Leanify (tools omitted AND tools=None -> leanify tool + claim-channel preface only)
                lr_omitted = env.from_string(lbaked).render(**common_ctx)
                lr_none = env.from_string(lbaked).render(**common_ctx, tools=None)
                assert lr_omitted == lr_none, f"{label}/{env_name}: leanify tools omitted != tools=None"
                assert lb.LEANIFY_CLAIM_CHANNEL_PREFACE in lr_omitted
                assert "leanify" in lr_omitted
                assert "qwork_eval" not in lr_omitted and "aichat_graph_read" not in lr_omitted
                lr_mt = env.from_string(lbaked_mt).render(**common_ctx)
                assert "Mid-thought framing" in lr_mt and "reject(rule, idx)" in lr_mt

                # 3) Explicit tools=[] -> MUST match stock CHARACTER-FOR-CHARACTER for BOTH bakers!
                s_empty = env.from_string(stock_lf).render(**common_ctx, tools=[])
                assert env.from_string(baked).render(**common_ctx, tools=[]) == s_empty, f"{label}/{env_name}: qb tools=[] mismatch"
                assert env.from_string(baked_mt).render(**common_ctx, tools=[]) == s_empty, f"{label}/{env_name}: qb mt tools=[] mismatch"
                assert env.from_string(lbaked).render(**common_ctx, tools=[]) == s_empty, f"{label}/{env_name}: lb tools=[] mismatch"
                assert env.from_string(lbaked_mt).render(**common_ctx, tools=[]) == s_empty, f"{label}/{env_name}: lb mt tools=[] mismatch"

                # 4) Explicit custom tools=[...] -> MUST match stock CHARACTER-FOR-CHARACTER!
                s_custom = env.from_string(stock_lf).render(**common_ctx, tools=custom_tools)
                b_custom = env.from_string(baked).render(**common_ctx, tools=custom_tools)
                lb_custom = env.from_string(lbaked).render(**common_ctx, tools=custom_tools)
                assert b_custom == s_custom and lb_custom == s_custom
                assert "leanify" not in lb_custom and lb.LEANIFY_CLAIM_CHANNEL_PREFACE not in lb_custom

                # 5) System message + custom tools parity
                sys_ctx = {**common_ctx, "messages": sample_messages_with_sys}
                s_sys = env.from_string(stock_lf).render(**sys_ctx, tools=custom_tools)
                assert env.from_string(baked).render(**sys_ctx, tools=custom_tools) == s_sys
                assert env.from_string(lbaked).render(**sys_ctx, tools=custom_tools) == s_sys

                # 6) Llama/Mistral custom_tools parity
                if exp_dialect == "llama_mistral":
                    s_ct = env.from_string(stock_lf).render(**common_ctx, custom_tools=custom_tools)
                    assert env.from_string(baked).render(**common_ctx, custom_tools=custom_tools) == s_ct
                    assert env.from_string(lbaked).render(**common_ctx, custom_tools=custom_tools) == s_ct

                checks += 1

    # Minja-unsafe escape regression check across all 8 dialects
    assert qb.find_minja_unsafe_escapes('{%- set x = "2\\u201310" -%}') == ["\\u2013"]
    assert qb.find_minja_unsafe_escapes('{%- set x = "2\\\\u201310" -%}') == []
    unicode_tools = [
        {
            "type": "function",
            "function": {
                "name": "leanify",
                "description": "Leanify check \u2014 verify \u2264 128 KB & \u201cderived[]\u201d\x07",
                "parameters": {
                    "type": "object",
                    "properties": {"fragment": {"type": "string", "description": "Range 1\u2013128 KB"}},
                    "required": ["fragment"],
                },
            },
        }
    ]
    unicode_preface = lb.LEANIFY_CLAIM_CHANNEL_PREFACE + " Note: 1\u2013128 KB \u2014 \u2264 128 KB.\x07"
    for label, stock_src, _, _, _ in cases:
        stock_lf = stock_src.replace("\r\n", "\n")
        baked_uni, info_uni = lb.bake_leanify_template(stock_lf, tools=unicode_tools, preface=unicode_preface)
        assert info_uni["minja_unsafe_escapes"] == []
        assert qb.find_minja_unsafe_escapes(baked_uni) == []
        assert "\\u2014" not in baked_uni and "\\u0007" not in baked_uni
        assert qb.strip_qwencoin_baking(baked_uni) == stock_lf
        checks += 1

    # Native Qwencoin checkpoint regression check (merged hashformer checkpoints declaring their own
    # trained `sha256` tool via NATIVE_QWENCOIN_TOOLS_MARK): default render must keep the native block,
    # with compact 3-tool set available as opt-in `qwencoin_tools="compact"`.
    native_stock = (
        f"{qb.NATIVE_QWENCOIN_TOOLS_MARK}\n"
        "{%- if tools is not defined or tools is none %}\n"
        '    {%- set tools = [{"type":"function","function":{"name":"sha256","description":"SHA-256","parameters":{"type":"object","properties":{"hex":{"type":"string"}},"required":["hex"]}}}] %}\n'
        "{%- endif %}\n"
        + SYNTHETIC_QWEN35_XML_TEMPLATE.replace("\r\n", "\n")
    )
    assert qb.has_native_qwencoin_tools(native_stock)
    nbaked, ninfo = qb.bake_template(native_stock)
    assert ninfo["native_default_preserved"] is True
    assert qb.bake_template(nbaked)[0] == nbaked, "native_default baking is NOT idempotent!"
    assert qb.strip_qwencoin_baking(nbaked) == native_stock, "strip(native_default) failed!"
    if HAS_JINJA2:
        for env_name, env in envs:
            ctx = {"messages": sample_messages, "add_generation_prompt": True, "bos_token": "<bos>", "eos_token": "<eos>"}
            r_def = env.from_string(nbaked).render(**ctx)
            r_off = env.from_string(nbaked).render(**ctx, qwencoin_tools="off")
            r_stock = env.from_string(native_stock).render(**ctx)
            assert r_def == r_off == r_stock, f"native/{env_name}: default render shadowed native tools!"
            assert '"sha256"' in r_def and "aichat_exec" not in r_def
            r_cmp = env.from_string(nbaked).render(**ctx, qwencoin_tools="compact")
            assert "aichat_exec" in r_cmp and "aichat_catalog" in r_cmp and "leanify_verify" in r_cmp
            r_full = env.from_string(nbaked).render(**ctx, qwencoin_tools="full")
            assert "birth_pcr_extend" in r_full and "sha256" in r_full
            assert env.from_string(nbaked).render(**ctx, tools=[]) == env.from_string(native_stock).render(**ctx, tools=[])
    checks += 1

    return checks


def test_leanify_and_qwencoin_bake_repo(
    circuits_receipt_path: Path | None,
    leanify_receipt_path: Path | None,
) -> int:
    checks = 0
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td)

        # Resolve or synthesize receipts
        if circuits_receipt_path is not None and circuits_receipt_path.is_file():
            c_rec_path = circuits_receipt_path
        else:
            c_rec_path = tmp_root / "circuits-shard-receipt.json"
            c_rec_path.write_text(json.dumps(_make_synthetic_circuits_receipt(), indent=2), encoding="utf-8")
        c_rec = json.loads(c_rec_path.read_text(encoding="utf-8"))
        circ_count = int(c_rec["tensor_count"])

        if leanify_receipt_path is not None and leanify_receipt_path.is_file():
            l_rec_path = leanify_receipt_path
        else:
            l_rec_path = tmp_root / "leanify-shard-receipt.json"
            l_rec_path.write_text(json.dumps(_make_synthetic_leanify_receipt(), indent=2), encoding="utf-8")
        l_rec = json.loads(l_rec_path.read_text(encoding="utf-8"))
        lean_count = int(l_rec["tensor_count"])

        # Synthetic Qwen3.5 multi-shard upstream repo
        q35_dir = tmp_root / "Qwen__Qwen3.5-4B"
        q35_dir.mkdir()
        (q35_dir / "config.json").write_text(
            json.dumps(
                {
                    "architectures": ["Qwen3_5ForCausalLM"],
                    "model_type": "qwen3_5_text",
                    "hidden_size": 2560,
                    "num_hidden_layers": 32,
                    "vocab_size": 248320,
                    "torch_dtype": "bfloat16",
                }
            ),
            encoding="utf-8",
        )
        (q35_dir / "tokenizer_config.json").write_text(
            json.dumps({"tokenizer_class": "Qwen2Tokenizer", "chat_template": SYNTHETIC_QWEN35_XML_TEMPLATE}),
            encoding="utf-8",
        )
        (q35_dir / qb.BASE_INDEX_NAME).write_text(
            json.dumps(
                {
                    "metadata": {"total_size": 8_000_000_000},
                    "weight_map": {
                        "model.embed_tokens.weight": "model-00001-of-00002.safetensors",
                        "model.norm.weight": "model-00002-of-00002.safetensors",
                        "lm_head.weight": "model-00002-of-00002.safetensors",
                    },
                }
            ),
            encoding="utf-8",
        )
        (q35_dir / "LICENSE").write_text("Apache License Version 2.0\n", encoding="utf-8")
        (q35_dir / "README.md").write_text(
            "---\nlicense: apache-2.0\nlanguage:\n- en\npipeline_tag: text-generation\n---\n# Qwen3.5-4B\n",
            encoding="utf-8",
        )

        # 1) Standalone `leanify_bake.bake_repo` on Qwen3.5-4B
        lean_out = tmp_root / "out_q35_leanify"
        m_lean = lb.bake_repo(
            out_dir=lean_out,
            target_repo="community/Qwen3.5-4B-Leanify",
            upstream_dir=q35_dir,
            leanify_receipt_path=l_rec_path,
            leanify_source_repo="staccs/leanify-1-kernel",
            include_mid_thought=True,
        )
        assert m_lean["hygiene_failures"] == {}
        assert m_lean["publish_executed"] is False
        assert m_lean["base_tensors_count"] == 3
        assert m_lean["leanify_tensor_count"] == lean_count
        assert m_lean["template_baking"]["baked"] is True
        assert m_lean["template_baking"]["dialect_info"]["dialect"] == "qwen_hermes"

        # Strict-loader-safe dual index checks
        base_idx = json.loads((lean_out / qb.BASE_INDEX_NAME).read_text(encoding="utf-8"))
        assert not any(k.startswith("leanify.") for k in base_idx["weight_map"])
        lean_idx = json.loads((lean_out / lb.LEANIFY_INDEX_NAME).read_text(encoding="utf-8"))
        assert len(lean_idx["weight_map"]) == lean_count
        merged_idx = json.loads((lean_out / qb.MERGED_INDEX_NAME).read_text(encoding="utf-8"))
        assert len(merged_idx["weight_map"]) == 3 + lean_count
        loaded = _simulate_vllm_safetensors_filter(
            lean_out,
            ["model-00001-of-00002.safetensors", "model-00002-of-00002.safetensors", lb.LEANIFY_SHARD_NAME],
        )
        assert lb.LEANIFY_SHARD_NAME not in loaded and len(loaded) == 2

        # Additive config.json["leanify"] & Qwen3.5 rv1 descriptor
        cfg = json.loads((lean_out / "config.json").read_text(encoding="utf-8"))
        assert cfg["hidden_size"] == 2560 and cfg["vocab_size"] == 248320
        assert cfg["leanify"]["loader_mode"] == "dual-index-strict-safe"
        assert cfg["leanify"]["leanify_shard_sha256"] == l_rec["shard_sha256"]
        assert cfg["leanify"]["qwen35_merged_layout"]["upstream_is_qwen35"] is True
        assert "rv/merge.py" in cfg["leanify"]["qwen35_merged_layout"]["merge_module"]

        # Model card carries pure marketing collateral top & bottom bookends, explicit non-claims & preserves Apache-2.0 license verbatim
        card = (lean_out / "README.md").read_text(encoding="utf-8")
        assert lb.LEANIFY_BOOKEND_TOP_START in card and lb.LEANIFY_BOOKEND_TOP_END in card
        assert lb.LEANIFY_BOOKEND_BOTTOM_START in card and lb.LEANIFY_BOOKEND_BOTTOM_END in card
        assert card.index(lb.LEANIFY_BOOKEND_TOP_END) < card.index("## Architecture & Packaging")
        assert card.index("## License") < card.index(lb.LEANIFY_BOOKEND_BOTTOM_START)
        assert "\u2014" not in card and "\u2013" not in card, "Generated Leanify model card must have zero em/en dashes"
        for phrase in (
            "A notary inside the forward pass",
            "The model proposes. The shard disposes.",
            "Self-trust becomes a token, not a tone",
            "Quoted assistants",
            "Axiom packages",
            "Actions with the judgment attached",
            "Insurance-grade split",
            "You don't get a wiser model.",
            lb.URL_LEANIFY_COLLECTION,
            lb.URL_LEANIFY_KERNEL,
            lb.URL_LEANIFY_SAMPLES,
            lb.URL_QWENCOIN_GITHUB,
            "bake/leanify_bake.py",
        ):
            assert phrase in card, f"Missing marketing bookend phrase in Leanify card: {phrase}"
        assert "Leanify/1 Non-Claims" in card
        assert "withdrawing a step it would have kept" in card
        assert "derived[S]" in card
        assert (lean_out / "LICENSE").read_bytes() == (q35_dir / "LICENSE").read_bytes()
        fm = qb.parse_yaml_frontmatter(card)
        assert fm.get("license") == "apache-2.0" and "leanify" in (fm.get("tags") or [])

        # Verify server-side copy op for --leanify-source-repo
        copy_paths = {c["path_in_repo"]: c["src_repo_id"] for c in m_lean["publish_plan"]["copy_ops"]}
        assert copy_paths.get(lb.LEANIFY_SHARD_NAME) == "staccs/leanify-1-kernel"
        checks += 1

        # 2) Overlay mode test (omits base weight shards from copy ops)
        overlay_out = tmp_root / "out_q35_overlay"
        m_ov = lb.bake_repo(
            out_dir=overlay_out,
            target_repo="community/Qwen3.5-4B-Leanify-Overlay",
            upstream_dir=q35_dir,
            leanify_receipt_path=l_rec_path,
            leanify_source_repo="staccs/leanify-1-kernel",
            mode="overlay",
        )
        ov_paths = [c["path_in_repo"] for c in m_ov["publish_plan"]["copy_ops"]]
        assert "model-00001-of-00002.safetensors" not in ov_paths
        assert lb.LEANIFY_SHARD_NAME in ov_paths
        checks += 1

        # 3) Collision detection check (fail closed on overlapping tensor name!)
        bad_base = {"metadata": {"total_size": 16}, "weight_map": {l_rec["tensor_names"][0]: "model.safetensors"}}
        try:
            lb.build_merged_index_with_leanify(bad_base, lean_idx)
            raise AssertionError("Expected collision error between base and leanify")
        except ValueError as e:
            assert "collision" in str(e).lower()
            checks += 1

        bad_circ = {"metadata": {"total_size": 16}, "weight_map": {l_rec["tensor_names"][0]: qb.CIRCUITS_SHARD_NAME}}
        try:
            qb.build_merged_index(base_idx, bad_circ, leanify_index=lean_idx)
            raise AssertionError("Expected collision error between qwencoin circuits and leanify")
        except ValueError as e:
            assert "collision" in str(e).lower()
            checks += 1

        # 4) `qwencoin_bake.bake_repo` with DEFAULT Leanify enabled!
        qw_out = tmp_root / "out_q35_qwencoin_default"
        m_qw = qb.bake_repo(
            out_dir=qw_out,
            target_repo="community/Qwen3.5-4B-Qwencoin",
            upstream_dir=q35_dir,
            circuits_receipt_path=c_rec_path,
            leanify_receipt_path=l_rec_path,
            circuits_source_repo="staccs/Ergo-dspark-Qwencoin",
            leanify_source_repo="staccs/leanify-1-kernel",
            include_mid_thought=True,
        )
        assert m_qw["hygiene_failures"] == {}
        assert m_qw["leanify_included"] is True
        assert m_qw["leanify_tensor_count"] == lean_count
        assert (qw_out / qb.CIRCUITS_INDEX_NAME).is_file()
        assert (qw_out / qb.LEANIFY_INDEX_NAME).is_file()
        assert (qw_out / qb.LEANIFY_RECEIPT_NAME).is_file()
        assert (qw_out / qb.MERGED_INDEX_NAME).is_file()

        qw_base_idx = json.loads((qw_out / qb.BASE_INDEX_NAME).read_text(encoding="utf-8"))
        assert not any(k.startswith(("sha256.", "qwork.v1.", "qwencoin.", "leanify.")) for k in qw_base_idx["weight_map"])
        qw_merged = json.loads((qw_out / qb.MERGED_INDEX_NAME).read_text(encoding="utf-8"))
        assert len(qw_merged["weight_map"]) == 3 + circ_count + lean_count
        assert qw_merged["metadata"]["leanify_tensors"] == lean_count

        # Simulated vLLM filter MUST exclude BOTH model-qwencoin-circuits.safetensors AND model-leanify-circuits.safetensors
        vllm_loaded = _simulate_vllm_safetensors_filter(
            qw_out,
            [
                "model-00001-of-00002.safetensors",
                "model-00002-of-00002.safetensors",
                qb.CIRCUITS_SHARD_NAME,
                qb.LEANIFY_SHARD_NAME,
            ],
        )
        assert qb.CIRCUITS_SHARD_NAME not in vllm_loaded and qb.LEANIFY_SHARD_NAME not in vllm_loaded
        assert len(vllm_loaded) == 2

        qw_cfg = json.loads((qw_out / "config.json").read_text(encoding="utf-8"))
        assert qw_cfg["qwencoin"]["leanify_included"] is True
        assert qw_cfg["leanify"]["leanify_shard_sha256"] == l_rec["shard_sha256"]
        assert qw_cfg["qwencoin"]["baked_tool_count"] == 3

        qw_card = (qw_out / "README.md").read_text(encoding="utf-8")
        assert qb.QWENCOIN_BOOKEND_TOP_START in qw_card and qb.QWENCOIN_BOOKEND_TOP_END in qw_card
        assert qb.QWENCOIN_BOOKEND_BOTTOM_START in qw_card and qb.QWENCOIN_BOOKEND_BOTTOM_END in qw_card
        assert qw_card.index(qb.QWENCOIN_BOOKEND_TOP_END) < qw_card.index("## Architecture & Packaging")
        assert qw_card.index("## License") < qw_card.index(qb.QWENCOIN_BOOKEND_BOTTOM_START)
        assert "\u2014" not in qw_card and "\u2013" not in qw_card, "Generated Qwencoin model card must have zero em/en dashes"
        for phrase in (
            "A notary inside the forward pass",
            "The model proposes. The shard disposes.",
            "Self-trust becomes a token, not a tone",
            "Quoted assistants",
            "Axiom packages",
            "Actions with the judgment attached",
            "Insurance-grade split",
            "You don't get a wiser model.",
            qb.URL_LEANIFY_COLLECTION,
            qb.URL_LEANIFY_KERNEL,
            qb.URL_LEANIFY_SAMPLES,
            qb.URL_QWENCOIN_GITHUB,
            "bake/qwencoin_bake.py",
        ):
            assert phrase in qw_card, f"Missing marketing bookend phrase in Qwencoin card: {phrase}"
        assert "Leanify/1 Warrant Shard & Non-Claims" in qw_card
        assert "withdrawing a step it would have kept" in qw_card
        qw_fm = qb.parse_yaml_frontmatter(qw_card)
        assert "leanify" in (qw_fm.get("tags") or []) and "qwencoin" in (qw_fm.get("tags") or [])

        qw_copy = {c["path_in_repo"]: c["src_repo_id"] for c in m_qw["publish_plan"]["copy_ops"]}
        assert qw_copy.get(qb.CIRCUITS_SHARD_NAME) == "staccs/Ergo-dspark-Qwencoin"
        assert qw_copy.get(qb.LEANIFY_SHARD_NAME) == "staccs/leanify-1-kernel"
        checks += 1

        # 5) `qwencoin_bake.bake_repo` with `--no-leanify` opt-out
        qw_nolean_out = tmp_root / "out_q35_qwencoin_noleanify"
        m_nl = qb.bake_repo(
            out_dir=qw_nolean_out,
            target_repo="community/Qwen3.5-4B-Qwencoin-NoLeanify",
            upstream_dir=q35_dir,
            circuits_receipt_path=c_rec_path,
            include_leanify=False,
        )
        assert m_nl["leanify_included"] is False
        assert not (qw_nolean_out / qb.LEANIFY_INDEX_NAME).exists()
        nl_cfg = json.loads((qw_nolean_out / "config.json").read_text(encoding="utf-8"))
        assert "leanify" not in nl_cfg
        assert nl_cfg["qwencoin"]["leanify_included"] is False
        assert nl_cfg["qwencoin"]["baked_tool_count"] == 2
        nl_merged = json.loads((qw_nolean_out / qb.MERGED_INDEX_NAME).read_text(encoding="utf-8"))
        assert len(nl_merged["weight_map"]) == 3 + circ_count
        checks += 1

        # 6) Single-shard Mistral auto-synthesizing strict base index for `leanify_bake.py`
        mis_dir = tmp_root / "mistralai__Mistral-Small-SingleShard"
        mis_dir.mkdir()
        (mis_dir / "config.json").write_text(
            json.dumps({"architectures": ["MistralForCausalLM"], "model_type": "mistral", "hidden_size": 4096}),
            encoding="utf-8",
        )
        (mis_dir / "chat_template.jinja").write_text(SYNTHETIC_MISTRAL_TEMPLATE, encoding="utf-8")
        (mis_dir / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
        _write_minimal_safetensors(
            mis_dir / "model.safetensors",
            ["model.embed_tokens.weight", "model.norm.weight", "lm_head.weight"],
        )
        mis_out = tmp_root / "out_mistral_leanify"
        m_mis = lb.bake_repo(
            out_dir=mis_out,
            target_repo="community/Mistral-Small-Leanify",
            upstream_dir=mis_dir,
            leanify_receipt_path=l_rec_path,
        )
        assert m_mis["base_index_source"] == "synthesized_from_local_model_safetensors"
        assert _simulate_vllm_safetensors_filter(mis_out, ["model.safetensors", lb.LEANIFY_SHARD_NAME]) == [
            "model.safetensors"
        ]
        checks += 1

        # 7) CLI subprocess tests for BOTH `leanify_bake.py` and `qwencoin_bake.py`
        cli_lean_out = tmp_root / "cli_leanify"
        cp_lb = subprocess.run(
            [
                sys.executable,
                str(HERE / "leanify_bake.py"),
                "bake",
                "--upstream-dir",
                str(q35_dir),
                "--target-repo",
                "community/Qwen3.5-4B-Leanify",
                "--leanify-receipt",
                str(l_rec_path),
                "--out-dir",
                str(cli_lean_out),
                "--mid-thought",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "BAKED_LEANIFY_REPO: community/Qwen3.5-4B-Leanify" in cp_lb.stdout
        assert (cli_lean_out / lb.LEANIFY_MANIFEST_NAME).is_file()
        assert (cli_lean_out / lb.LEANIFY_INDEX_NAME).is_file()

        cli_qw_out = tmp_root / "cli_qwencoin"
        cp_qb = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake",
                "--upstream-dir",
                str(q35_dir),
                "--target-repo",
                "community/Qwen3.5-4B-Qwencoin",
                "--circuits-receipt",
                str(c_rec_path),
                "--leanify-receipt",
                str(l_rec_path),
                "--out-dir",
                str(cli_qw_out),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "BAKED_REPO: community/Qwen3.5-4B-Qwencoin" in cp_qb.stdout
        assert (cli_qw_out / qb.LEANIFY_INDEX_NAME).is_file()
        assert (cli_qw_out / qb.CIRCUITS_INDEX_NAME).is_file()

        cli_qw_nl = tmp_root / "cli_qwencoin_noleanify"
        cp_nl = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake",
                "--upstream-dir",
                str(q35_dir),
                "--target-repo",
                "community/Qwen3.5-4B-Qwencoin-NoLeanify",
                "--circuits-receipt",
                str(c_rec_path),
                "--out-dir",
                str(cli_qw_nl),
                "--no-leanify",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "BAKED_REPO: community/Qwen3.5-4B-Qwencoin-NoLeanify" in cp_nl.stdout
        assert not (cli_qw_nl / qb.LEANIFY_INDEX_NAME).exists()
        checks += 1

    return checks


def test_verify_gate_portability() -> int:
    checks = 0
    # 1. Default repo-relative gate load and fail-closed publish gating under isolated HOME / TENSORFOLD_DIR.
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td)
        iso_home = tmp_root / "home"
        iso_home.mkdir()
        out_dir = tmp_root / "gated_out"
        env = dict(os.environ)
        env["HOME"] = str(iso_home)
        env.pop("QWENCOIN_BAKE_DIR", None)
        env.pop("TENSORFOLD_DIR", None)
        code = (
            "import json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(HERE)!r})\n"
            "import qwencoin_bake as qb, leanify_bake as lb\n"
            f"exp = (Path({str(HERE)!r}) / 'qwencoin_verify_gate.py').resolve()\n"
            "assert Path(qb._qvg.__file__).resolve() == exp, qb._qvg.__file__\n"
            "assert Path(lb._qvg.__file__).resolve() == exp, lb._qvg.__file__\n"
            "seen = {}\n"
            "def _inner(**kw):\n"
            "    seen.update(kw)\n"
            "    return {'ok': True}\n"
            f"qb._qvg.gated_bake(_inner, {{'out_dir': Path({str(out_dir)!r}), 'target_repo': 'demo/m', 'publish': True}})\n"
            "assert seen['publish'] is False, seen\n"
            f"m = json.loads((Path({str(out_dir)!r}) / 'qwencoin-circuits.json').read_text(encoding='utf-8'))\n"
            "assert m['sha256']['kept'] == 'sidecar'\n"
            "assert m['sha256']['verification'] == 'unavailable'\n"
            "assert m['published'] is False\n"
        )
        subprocess.run([sys.executable, "-B", "-c", code], env=env, check=True, capture_output=True, text=True)
        checks += 1

        # 2. QWENCOIN_BAKE_DIR override loads external gate module.
        ov_dir = tmp_root / "override_gate"
        ov_dir.mkdir()
        (ov_dir / "qwencoin_verify_gate.py").write_text(
            "OVERRIDE_MARKER = 'ok'\ndef gated_bake(inner, kwargs):\n    return inner(**kwargs)\n",
            encoding="utf-8",
        )
        env_ov = dict(env)
        env_ov["QWENCOIN_BAKE_DIR"] = str(ov_dir)
        code_ov = (
            "import sys\n"
            f"sys.path.insert(0, {str(HERE)!r})\n"
            "import qwencoin_bake as qb\n"
            "assert getattr(qb._qvg, 'OVERRIDE_MARKER', None) == 'ok'\n"
        )
        subprocess.run([sys.executable, "-B", "-c", code_ov], env=env_ov, check=True, capture_output=True, text=True)
        checks += 1

    # 3. Generated model card tags have no spaces.
    for mod in (qb, lb):
        src = (HERE / f"{mod.__name__}.py").read_text(encoding="utf-8")
        assert '"verify-gated-sidecar-circuits"' in src
        assert '"verify-gated sidecar-circuits"' not in src
    checks += 1
    return checks


def test_self_hygiene() -> int:
    failures_bake = qb.scan_dir_for_hygiene(HERE)
    assert not failures_bake, f"Hygiene failures inside bake/: {failures_bake}"
    bake_readme = (HERE / "README.md").read_text(encoding="utf-8")
    assert lb.LEANIFY_BOOKEND_TOP_START in bake_readme and lb.LEANIFY_BOOKEND_TOP_END in bake_readme
    assert lb.LEANIFY_BOOKEND_BOTTOM_START in bake_readme and lb.LEANIFY_BOOKEND_BOTTOM_END in bake_readme
    assert "A notary inside the forward pass" in bake_readme
    assert "You don't get a wiser model." in bake_readme
    assert lb.URL_LEANIFY_COLLECTION in bake_readme
    assert "\u2014" not in bake_readme and "\u2013" not in bake_readme, "bake/README.md must have zero em/en dashes"
    receipt_readme = WORK_ROOT / "leanify" / "receipts" / "bake" / "README.md"
    if receipt_readme.is_file():
        rr_txt = receipt_readme.read_text(encoding="utf-8")
        assert "\u2014" not in rr_txt and "\u2013" not in rr_txt, "leanify/receipts/bake/README.md must have zero em/en dashes"
    chip_dir = WORK_ROOT / "leanify" / "chip"
    if chip_dir.is_dir():
        failures_chip = qb.scan_dir_for_hygiene(chip_dir)
        assert not failures_chip, f"Hygiene failures inside leanify/chip/: {failures_chip}"
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline test suite for Universal Qwencoin & Leanify Bakers.")
    ap.add_argument("--inspect-dir", type=Path, default=WORK_ROOT / "inspect")
    ap.add_argument("--circuits-shard", type=Path, default=WORK_ROOT / "artifacts" / qb.CIRCUITS_SHARD_NAME)
    ap.add_argument("--circuits-receipt", type=Path, default=WORK_ROOT / "ergo" / qb.CIRCUITS_RECEIPT_NAME)
    ap.add_argument(
        "--leanify-receipt",
        type=Path,
        default=WORK_ROOT / "leanify" / "receipts" / "bake" / lb.LEANIFY_RECEIPT_NAME,
    )
    ap.add_argument("--aichat-catalog", type=Path, default=WORK_ROOT / "ergo" / "AICHAT-FYI-ACTION-CATALOG.json")
    ap.add_argument(
        "--birth-catalog",
        type=Path,
        default=WORK_ROOT / "ergo" / "birth-image" / "BIRTH-IMAGE-ACTION-CATALOG.json",
    )
    ap.add_argument("--rails-tools", type=Path, default=WORK_ROOT / "rails" / "tools.py")
    ap.add_argument("--out-receipt", type=Path, default=None, help="Optional JSON summary receipt path")
    args = ap.parse_args()

    total = 0
    c1 = test_tool_catalog(
        args.rails_tools if args.rails_tools.is_file() else None,
        args.aichat_catalog if args.aichat_catalog.is_file() else None,
        args.birth_catalog if args.birth_catalog.is_file() else None,
    )
    print(f"[PASS] tool_catalog: {c1} checks")
    total += c1

    c2 = test_bake_shard(args.circuits_shard, args.circuits_receipt)
    print(f"[PASS] bake_shard: {c2} checks")
    total += c2

    c3 = test_templates_all_dialects(args.inspect_dir)
    print(f"[PASS] bake_template (qwencoin + leanify, all 8 dialect variants, jinja2={HAS_JINJA2}): {c3} checks")
    total += c3

    c4 = test_leanify_and_qwencoin_bake_repo(
        args.circuits_receipt if args.circuits_receipt.is_file() else None,
        args.leanify_receipt if args.leanify_receipt.is_file() else None,
    )
    print(f"[PASS] bake_repo (leanify + qwencoin default + --no-leanify + collisions + CLI): {c4} checks")
    total += c4

    c5 = test_verify_gate_portability()
    print(f"[PASS] verify_gate_portability: {c5} checks (env override, fail-closed, tags)")
    total += c5

    c6 = test_self_hygiene()
    print(f"[PASS] self_hygiene: {c6} checks (0 secrets, 0 local paths)")
    total += c6

    summary = {
        "status": "PASSED",
        "total_checks": total,
        "jinja2_verified": HAS_JINJA2,
        "sections": {
            "tool_catalog": c1,
            "bake_shard": c2,
            "bake_template": c3,
            "bake_repo": c4,
            "verify_gate_portability": c5,
            "self_hygiene": c6,
        },
    }
    if args.out_receipt is not None:
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"\nALL_UNIVERSAL_BAKER_TESTS_PASSED: {total} checks (jinja2_verified={HAS_JINJA2})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
