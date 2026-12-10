#!/usr/bin/env python3
"""Offline test suite for `bake/qwencoin_bake.py` and `bake/leanify_bake.py`.

Tests:
  1. Canonical 61-tool catalog (`leanify` in the native slot right after `sha256`, byte-for-byte
     parity with `leanify/rails/spec.py`) plus legacy profiles and optional catalogs.
  2. `bake-shard` validation and reuse when local component shards exist.
  3. `bake-template` detection, lossless baking, idempotency, strip round-trip, mid-thought
     directives, zero `llama.cpp` `minja`-unsafe escapes, and full Standard + HF
     `ImmutableSandboxedEnvironment` Jinja2 rendering across all 4 dialects / 8 variants.
  4. The fleet contract from `bake/FLEET-REFOCUS.md`:
     - an unknown family writes a work list and never publishes;
     - a metadata-only host is an open bake, with the name off the card;
     - a sidecar that the loader index does not map fails gate row 3;
     - a retargeted base tensor fails gate row 2;
     - the gate goes green only with added tensors in the loader map plus all three
       conformance receipts;
     - removing a receipt re-opens the gate;
     - `--no-leanify` is a usage error that points at the document.
  5. Subprocess CLI checks and zero-secret / zero-local-path hygiene scans across `bake/` and
     `leanify/chip/`.

Zero hardcoded local user paths. Zero network access required.
"""
from __future__ import annotations

import argparse
import json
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

import conformance  # noqa: E402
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

    names = [t["function"]["name"] for t in qb.ALL_QWENCOIN_TOOLS]
    assert len(names) == 61, f"Expected 61 default Qwencoin+Leanify tools, got {len(names)}"
    assert len(set(names)) == 61, "Duplicate tool names in ALL_QWENCOIN_TOOLS"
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
    assert "MID-THOUGHT ACTIVE TOOL USE (MANDATORY)" in qb.QWENCOIN_PREFACE
    assert "BIRTH-IMAGE RUNTIME & AGENT MID-THOUGHT DEFAULT (MANDATORY)" in qb.QWENCOIN_PREFACE
    assert "LEANIFY CLAIM CHANNEL (MANDATORY)" in qb.QWENCOIN_PREFACE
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
        merged = qb.merge_tool_catalogs(qb.ALL_QWENCOIN_TOOLS, extra)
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

        # --- A. Qwencoin default (61 tools, Leanify ON) ---
        baked, info = qb.bake_template(stock_lf)
        assert info["dialect"] == exp_dialect
        assert info["baked_tool_count"] == 61
        assert info["minja_unsafe_escapes"] == []

        baked2, _ = qb.bake_template(baked)
        assert baked2 == baked, f"{label}: qwencoin baking is NOT idempotent!"
        assert qb.strip_qwencoin_baking(baked) == stock_lf, f"{label}: strip did NOT recover stock verbatim!"
        assert qb.detect_template_dialect(baked)["already_baked"] is True

        baked_mt, info_mt = qb.bake_template(stock_lf, include_mid_thought=True)
        assert info_mt["mid_thought_enabled"] is True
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
                # 1) Qwencoin default (tools omitted AND tools=None -> 61 tools incl. leanify + claim-channel preface)
                r_omitted = env.from_string(baked).render(**common_ctx)
                r_none = env.from_string(baked).render(**common_ctx, tools=None)
                assert r_omitted == r_none, f"{label}/{env_name}: tools omitted != tools=None"
                assert qb.QWENCOIN_PREFACE in r_omitted
                assert "LEANIFY CLAIM CHANNEL (MANDATORY)" in r_omitted
                for tname in ("sha256", "leanify", "qwork_eval", "chain_status", "birth_pcr_extend"):
                    assert tname in r_omitted, f"{label}/{env_name}: missing baked tool {tname}"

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

    return checks


def _write_safetensors(path: Path, tensors: dict[str, bytes]) -> None:
    """Write a valid F32 safetensors file from raw 16-byte row blobs."""
    header: dict[str, Any] = {"__metadata__": {"format": "pt"}}
    cursor = 0
    for name, blob in tensors.items():
        header[name] = {"dtype": "F32", "shape": [4], "data_offsets": [cursor, cursor + len(blob)]}
        cursor += len(blob)
    hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    with path.open("wb") as handle:
        handle.write(struct.pack("<Q", len(hdr_bytes)))
        handle.write(hdr_bytes)
        for blob in tensors.values():
            handle.write(blob)


def _write_index(path: Path, names: list[str], shard: str = "model.safetensors") -> None:
    path.write_text(
        json.dumps({"metadata": {"total_size": len(names) * 16}, "weight_map": {n: shard for n in names}}),
        encoding="utf-8",
    )


def _qwen35_open_dir(tmp_root: Path) -> Path:
    upstream = tmp_root / "Qwen__Qwen3.5-0.8B"
    upstream.mkdir()
    (upstream / "config.json").write_text(
        json.dumps(
            {
                "architectures": ["Qwen3_5ForCausalLM"],
                "model_type": "qwen3_5_text",
                "text_config": {
                    "hidden_size": 1024,
                    "num_hidden_layers": 24,
                    "vocab_size": 151936,
                    "layer_types": ["linear_attention", "full_attention"],
                },
            }
        ),
        encoding="utf-8",
    )
    (upstream / "tokenizer_config.json").write_text(
        json.dumps({"tokenizer_class": "Qwen2Tokenizer", "chat_template": SYNTHETIC_QWEN35_XML_TEMPLATE}),
        encoding="utf-8",
    )
    (upstream / "LICENSE").write_text("Apache License Version 2.0\n", encoding="utf-8")
    (upstream / "README.md").write_text(
        "---\nlicense: apache-2.0\nlanguage:\n- en\npipeline_tag: text-generation\ntags:\n- qwen\n---\n# Qwen3.5-0.8B\n",
        encoding="utf-8",
    )
    return upstream


def _mistral_single_shard_dir(tmp_root: Path) -> Path:
    upstream = tmp_root / "mistralai__Mistral-Small"
    upstream.mkdir()
    (upstream / "config.json").write_text(
        json.dumps({"architectures": ["MistralForCausalLM"], "model_type": "mistral", "hidden_size": 4096}),
        encoding="utf-8",
    )
    (upstream / "chat_template.jinja").write_text(SYNTHETIC_MISTRAL_TEMPLATE, encoding="utf-8")
    (upstream / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    _write_safetensors(
        upstream / "model.safetensors",
        {
            "model.embed_tokens.weight": b"\x00\x00\x80\x3f" * 4,
            "model.norm.weight": b"\x00\x00\x80\x3f" * 4,
            "lm_head.weight": b"\x00\x00\x80\x3f" * 4,
        },
    )
    _write_index(
        upstream / qb.BASE_INDEX_NAME,
        ["model.embed_tokens.weight", "model.norm.weight", "lm_head.weight"],
    )
    return upstream


def _conformance_dir(root: Path, staged: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    subject = conformance.subject_digest(staged)
    (root / qb.SHA256_CONFORMANCE_NAME).write_text(
        json.dumps({"vectors": 4, "wrong": 0, "implementation": "independent-c", "subject": subject}),
        encoding="utf-8",
    )
    (root / qb.LEANIFY_CONFORMANCE_NAME).write_text(
        json.dumps(
            {
                "export_version": "3.1.0",
                "wrong": 0,
                "checkers": ["lean4lean", "nanoda"],
                "lean_githash": "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9",
                "teacher_forced": True,
                "full_vocabulary": True,
                "subject": subject,
            }
        ),
        encoding="utf-8",
    )
    (root / qb.NODE_CONFORMANCE_NAME).write_text(
        json.dumps(
            {
                "env_required": False,
                "traps": [
                    {"id": "equality_premise", "verdict": "reject"},
                    {"id": "entailment_premise", "verdict": "reject"},
                ],
                "subject": subject,
            }
        ),
        encoding="utf-8",
    )
    return root


def test_fleet_contract(circuits_receipt_path: Path | None, leanify_receipt_path: Path | None) -> int:
    checks = 0
    original_probe = qb._probe_stock_load
    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td)

        # 1) Qwen3.5 metadata-only upstream: open bake, work list, names off the card.
        q35_dir = _qwen35_open_dir(tmp_root)
        q35_out = tmp_root / "out_q35"
        m_q35 = qb.bake_repo(out_dir=q35_out, target_repo="community/Qwen3.5-0.8B", upstream_dir=q35_dir)
        assert m_q35["status"] == "open" and m_q35["gate"]["publish_allowed"] is False
        assert (q35_out / qb.WORKLIST_NAME).is_file()
        worklist = json.loads((q35_out / qb.WORKLIST_NAME).read_text(encoding="utf-8"))
        assert worklist["publish_allowed"] is False
        assert {"circuit-site", "circuit-coverage", "base-integrity"} <= {i["id"] for i in worklist["work_items"]}
        assert "not on disk" in worklist["reason"] or "construction not run" in worklist["reason"]
        q35_card = (q35_out / "README.md").read_text(encoding="utf-8")
        assert "open bake" in q35_card and "Not Qwencoin. Not Leanify." in q35_card
        assert "\n- qwencoin" not in q35_card and "\n- leanify" not in q35_card
        assert not (q35_out / lb.LEANIFY_INDEX_NAME).exists()
        assert not (q35_out / qb.CIRCUITS_INDEX_NAME).exists()
        checks += 1

        # 2) Standalone Leanify on the same metadata-only host: same refusal, same work list.
        lean_out = tmp_root / "out_lean"
        m_lean = lb.bake_repo(
            out_dir=lean_out,
            target_repo="community/Qwen3.5-0.8B",
            upstream_dir=q35_dir,
            leanify_receipt_path=leanify_receipt_path,
        )
        assert m_lean["status"] == "open" and m_lean["gate"]["publish_allowed"] is False
        assert (lean_out / qb.WORKLIST_NAME).is_file()
        checks += 1

        # 3) Unknown family with real local weights: no recipe -> work list, never a stamp.
        mis_dir = _mistral_single_shard_dir(tmp_root)
        mis_out = tmp_root / "out_mistral"
        m_mis = qb.bake_repo(out_dir=mis_out, target_repo="community/Mistral-Small", upstream_dir=mis_dir)
        assert m_mis["status"] == "open"
        mis_wl = json.loads((mis_out / qb.WORKLIST_NAME).read_text(encoding="utf-8"))
        assert "no recipe exists for MistralForCausalLM" in mis_wl["reason"]
        assert any("Qwen layer names do not exist here" in i["action"] for i in mis_wl["work_items"])
        assert "open bake" in (mis_out / "README.md").read_text(encoding="utf-8")
        checks += 1

        # 4) CLI: dry-run on an unknown family exits 0 with the work list; --publish refuses.
        cli_out = tmp_root / "cli_open"
        dry = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake",
                "--upstream-dir",
                str(mis_dir),
                "--target-repo",
                "community/Mistral-Small",
                "--out-dir",
                str(cli_out),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        assert dry.returncode == 0, dry.stderr
        assert "status=open" in dry.stdout and f"worklist={qb.WORKLIST_NAME}" in dry.stdout
        pub = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake",
                "--upstream-dir",
                str(mis_dir),
                "--target-repo",
                "community/Mistral-Small",
                "--out-dir",
                str(tmp_root / "cli_publish"),
                "--publish",
            ],
            capture_output=True,
            text=True,
        )
        assert pub.returncode == 2, (pub.returncode, pub.stdout, pub.stderr)
        assert "Refusing --publish" in pub.stderr and qb.GATE_REPORT_NAME in pub.stderr
        checks += 1

        # 5) The deleted switch is a usage error that points at the document.
        nl = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake-template",
                "--input",
                str(mis_dir),
                "--in-place",
                "--no-leanify",
            ],
            capture_output=True,
            text=True,
        )
        assert nl.returncode == 2
        assert "FLEET-REFOCUS.md" in nl.stderr and "deleted" in nl.stderr
        checks += 1

        # 6) Row 3: a sidecar that the loader index does not map is a failed bake, not a pass.
        side_out = tmp_root / "out_sidecar"
        side_out.mkdir()
        base_names = ["model.embed_tokens.weight", "model.norm.weight", "lm_head.weight"]
        _write_safetensors(side_out / "model.safetensors", {n: b"\x00\x00\x80\x3f" * 4 for n in base_names})
        _write_index(side_out / qb.BASE_INDEX_NAME, base_names)
        (side_out / qb.CIRCUITS_SHARD_NAME).write_bytes(b"not-read-by-the-forward")
        (side_out / qb.CIRCUITS_INDEX_NAME).write_text(
            json.dumps({"weight_map": {"sha256.step0": qb.CIRCUITS_SHARD_NAME}}), encoding="utf-8"
        )
        (side_out / "config.json").write_text(
            json.dumps({"architectures": ["MistralForCausalLM"], "model_type": "mistral"}), encoding="utf-8"
        )
        fake_recipe = {
            "recipe_id": "synthetic-mistral",
            "stock_class": "MistralForCausalLM",
            "circuit_coverage": {
                "sha256": {"kind": "prefix", "prefixes": ["model.layers.0.circuit.sha256"]},
                "qwork": {"kind": "prefix", "prefixes": ["model.layers.0.circuit.qwork"]},
                "leanify": {"kind": "prefix", "prefixes": ["model.layers.0.circuit.leanify"]},
            },
        }
        qb._probe_stock_load = lambda *a, **k: {"status": "pass", "evidence": "stub stock load"}
        gate_side = qb.run_gate(
            staged_dir=side_out,
            upstream_dir=mis_dir,
            upstream_repo="community/Mistral-Small",
            upstream_sha="deadbeef",
            config=json.loads((side_out / "config.json").read_text(encoding="utf-8")),
            family=qb.detect_family({"architectures": ["MistralForCausalLM"], "model_type": "mistral"}),
            recipe=fake_recipe,
        )
        assert gate_side["publish_allowed"] is False
        row3 = next(r for r in gate_side["rows"] if r["id"] == "forward-reads-circuit")
        assert row3["status"] == "fail"
        assert "sidecar" in row3["evidence"].lower() or "no tensor was added" in row3["evidence"].lower()
        checks += 1

        # 7) Row 2 catches a retargeted base tensor even when shapes match.
        up2 = tmp_root / "byte_up"
        st2 = tmp_root / "byte_st"
        up2.mkdir()
        st2.mkdir()
        _write_safetensors(up2 / "model.safetensors", {"model.norm.weight": b"\x00\x00\x80\x3f" * 4})
        _write_safetensors(st2 / "model.safetensors", {"model.norm.weight": b"\x00\x00\x00\x40" * 4})
        _write_index(up2 / qb.BASE_INDEX_NAME, ["model.norm.weight"])
        _write_index(st2 / qb.BASE_INDEX_NAME, ["model.norm.weight"])
        cmp2 = qb.compare_base_tensors(up2, st2)
        assert cmp2["status"] == "fail" and cmp2["changed_count"] == 1
        checks += 1

        # 8) Green gate is reachable only with added tensors in the loader map AND all receipts.
        up3 = tmp_root / "green_up"
        st3 = tmp_root / "green_st"
        up3.mkdir()
        st3.mkdir()
        base = {"model.embed_tokens.weight": b"\x00\x00\x80\x3f" * 4, "model.norm.weight": b"\x00\x00\x80\x3f" * 4}
        circuit = {
            "model.layers.0.circuit.sha256.step0": b"\x00\x00\x80\x3f" * 4,
            "model.layers.0.circuit.qwork.mat0": b"\x00\x00\x80\x3f" * 4,
            "model.layers.0.circuit.leanify.step0": b"\x00\x00\x80\x3f" * 4,
        }
        _write_safetensors(up3 / "model.safetensors", base)
        _write_safetensors(st3 / "model.safetensors", {**base, **circuit})
        _write_index(up3 / qb.BASE_INDEX_NAME, list(base))
        _write_index(st3 / qb.BASE_INDEX_NAME, list(base) + list(circuit))
        (st3 / "config.json").write_text(json.dumps({"architectures": ["MistralForCausalLM"]}), encoding="utf-8")
        conf = _conformance_dir(tmp_root / "conf", st3)
        card = (
            "## Gate\n- upstream commit: deadbeef\n- bake commit: cafe\n"
            "| sha256-trace | leanify-trace | node-invariant |\n"
        )
        gate_green = qb.run_gate(
            staged_dir=st3,
            upstream_dir=up3,
            upstream_repo="community/Green",
            upstream_sha="deadbeef",
            config=json.loads((st3 / "config.json").read_text(encoding="utf-8")),
            family=qb.detect_family({"architectures": ["MistralForCausalLM"]}),
            recipe=fake_recipe,
            conformance_dir=conf,
            card_text=card,
        )
        assert gate_green["publish_allowed"] is True, gate_green["rows"]
        assert gate_green["status"] == "pass"
        checks += 1

        # 9) Removing one receipt re-opens the gate (fail closed, no environment variable).
        (conf / qb.LEANIFY_CONFORMANCE_NAME).unlink()
        gate_red = qb.run_gate(
            staged_dir=st3,
            upstream_dir=up3,
            upstream_repo="community/Green",
            upstream_sha="deadbeef",
            config=json.loads((st3 / "config.json").read_text(encoding="utf-8")),
            family=qb.detect_family({"architectures": ["MistralForCausalLM"]}),
            recipe=fake_recipe,
            conformance_dir=conf,
            card_text=card,
        )
        assert gate_red["publish_allowed"] is False
        assert "leanify-trace" in gate_red["failed"]
        checks += 1

        # 10) The Qwen3.5 recipe is the reference host, and its own notes admit the base rows are red.
        recipe = qb.match_recipe(qb.detect_family({"architectures": ["Qwen3_5ForCausalLM"]}), qb.load_recipes())
        assert recipe is not None and recipe["stock_class"] == "Qwen3_5ForCausalLM"
        assert recipe["circuit_coverage"]["sha256"] is None and recipe["circuit_coverage"]["qwork"] is None
        assert any("byte-identical" in note for note in recipe["notes"])
        checks += 1

        # 11) A builder that raises is written down as a work item, not a traceback.
        recipe_dir = tmp_root / "fail_recipes"
        recipe_dir.mkdir()
        (recipe_dir / "fail.json").write_text(
            json.dumps(
                {
                    "recipe_id": "failing-mistral",
                    "match": {"architectures": ["MistralForCausalLM"]},
                    "stock_class": "MistralForCausalLM",
                    "construction": "unit-fail",
                    "builder": "bake.leanify_bake:build_qwen35_rv1_merged",
                    "builder_requires": [],
                    "circuit_coverage": {"sha256": None, "qwork": None, "leanify": None},
                    "site": "test-only",
                }
            ),
            encoding="utf-8",
        )

        def _boom(*_a: Any, **_k: Any) -> dict[str, Any]:
            raise AssertionError("more value heads than the key head has")

        old_recipes, old_resolve = qb.RECIPES_DIR, qb._resolve_builder
        qb.RECIPES_DIR, qb._resolve_builder = recipe_dir, lambda _spec: _boom
        try:
            fail_out = tmp_root / "out_builder_fail"
            m_fail = qb.bake_repo(out_dir=fail_out, target_repo="community/fail", upstream_dir=mis_dir)
        finally:
            qb.RECIPES_DIR, qb._resolve_builder = old_recipes, old_resolve
        assert m_fail["status"] == "open"
        fail_wl = json.loads((fail_out / qb.WORKLIST_NAME).read_text(encoding="utf-8"))
        attempt = next(i for i in fail_wl["work_items"] if i["id"] == "construction-attempt")
        assert "more value heads" in attempt["evidence"]["error"]
        assert "failed on this host" in fail_wl["reason"]
        checks += 1

        # 12) Same failure through the standalone Leanify baker: metadata still staged, open bake.
        qb.RECIPES_DIR, qb._resolve_builder = recipe_dir, lambda _spec: _boom
        try:
            lfail_out = tmp_root / "out_lb_fail"
            m_lfail = lb.bake_repo(out_dir=lfail_out, target_repo="community/lfail", upstream_dir=mis_dir)
        finally:
            qb.RECIPES_DIR, qb._resolve_builder = old_recipes, old_resolve
        assert m_lfail["status"] == "open"
        assert (lfail_out / "config.json").is_file()
        assert m_lfail["template_baking"]["baked"] is True
        lfail_wl = json.loads((lfail_out / qb.WORKLIST_NAME).read_text(encoding="utf-8"))
        assert any(i["id"] == "construction-attempt" for i in lfail_wl["work_items"])
        checks += 1

    qb._probe_stock_load = original_probe
    return checks


def test_self_hygiene() -> int:
    failures_bake = qb.scan_dir_for_hygiene(HERE)
    assert not failures_bake, f"Hygiene failures inside bake/: {failures_bake}"
    bake_readme = (HERE / "README.md").read_text(encoding="utf-8")
    assert "FLEET-REFOCUS.md" in bake_readme
    assert "derivation" in bake_readme.lower() and "gate" in bake_readme.lower()
    assert "Bookend" not in bake_readme and "BOOKEND" not in bake_readme
    assert "zero local download" not in bake_readme.lower()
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

    c4 = test_fleet_contract(
        args.circuits_receipt if args.circuits_receipt.is_file() else None,
        args.leanify_receipt if args.leanify_receipt.is_file() else None,
    )
    print(f"[PASS] fleet_contract (open bake, work list, gate fail-closed, deleted flag): {c4} checks")
    total += c4

    c5 = test_self_hygiene()
    print(f"[PASS] self_hygiene: {c5} checks (0 secrets, 0 local paths)")
    total += c5

    summary = {
        "status": "PASSED",
        "total_checks": total,
        "jinja2_verified": HAS_JINJA2,
        "sections": {
            "tool_catalog": c1,
            "bake_shard": c2,
            "bake_template": c3,
            "bake_repo": c4,
            "self_hygiene": c5,
        },
    }
    if args.out_receipt is not None:
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"\nALL_UNIVERSAL_BAKER_TESTS_PASSED: {total} checks (jinja2_verified={HAS_JINJA2})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
