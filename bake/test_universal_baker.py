#!/usr/bin/env python3
"""Offline test suite for `universal-baker/qwencoin_bake.py`.

Tests:
  1. Canonical 32-tool Qwencoin catalog + optional `rails/tools.py` parity + `aichat.fyi` catalog merging.
  2. `bake-shard` validation & reuse against `model-qwencoin-circuits.safetensors` (64-byte alignment,
     236 tensors, exact `qwork.bin` byte-for-byte round-trip, tamper rejection).
  3. `bake-template` auto-detection, lossless baking, idempotency, strip round-trip, mid-thought
     directives, and (when Jinja2 is installed) full standard + HF `ImmutableSandboxedEnvironment`
     rendering across:
       - All 3 Amazon Ergo MoE upstream templates (`Ergo`, `Ergo-mxfp8`, `Ergo-bf16`)
       - Synthetic Qwen3.5 XML (`<tool_call><function=...><parameter=...>`)
       - Synthetic Qwen3 / Hermes JSON (`<tool_call>{"name":...}</tool_call>`, `.jinja` + `tokenizer_config.json`)
       - Synthetic Llama 3.1/3.3 (`<|start_header_id|>` + `<|python_tag|>` + `custom_tools`)
       - Synthetic Mistral Instruct (`[AVAILABLE_TOOLS]` + `[TOOL_CALLS]`)
       - Synthetic Generic OpenAI-tools Jinja (DeepSeek/Gemma/GLM style)
       - Synthetic Plain Jinja template with NO built-in `tools` block
     Proves explicit `tools=[]`, `tools=[custom]`, and `custom_tools=[custom]` match upstream
     CHARACTER-FOR-CHARACTER across every dialect!
  4. `bake-repo` offline manifest & dual-index generation against:
       - All 4 local `inspect/Amazon-FMR__Ergo*` metadata folders (`Ergo`, `Ergo-mxfp8`, `Ergo-bf16`, `Ergo-dspark`)
       - Synthetic Qwen3-32B (multi-shard, Apache-2.0, embedded `tokenizer_config.json`)
       - Synthetic Llama-3.3-70B (multi-shard, `LICENSE` + `USE_POLICY.md`, standalone `.jinja`)
       - Synthetic Mistral single-shard (real minimal binary `model.safetensors` -> auto strict base index)
  5. Subprocess CLI tests (`bake-shard`, `bake-template`, `bake-repo`, one-command `bake`) and hygiene scan.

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
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qwencoin_bake as qb  # noqa: E402

try:
    from jinja2 import Environment
    from jinja2.sandbox import ImmutableSandboxedEnvironment

    HAS_JINJA2 = True
except ImportError:
    HAS_JINJA2 = False


# ---------------------------------------------------------------------------
# Realistic Synthetic Templates for Frontier Open-Weights Ecosystems
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Test Suite Sections
# ---------------------------------------------------------------------------


def test_tool_catalog(
    rails_tools_path: Path | None,
    aichat_catalog_path: Path | None,
    birth_catalog_path: Path | None,
) -> int:
    checks = 0
    core_names = [t["function"]["name"] for t in qb.CORE_32_TOOLS]
    assert len(core_names) == 32 and len(set(core_names)) == 32
    aichat50_names = [t["function"]["name"] for t in qb.AICHAT_50_TOOLS]
    assert len(aichat50_names) == 50 and len(set(aichat50_names)) == 50
    names = [t["function"]["name"] for t in qb.ALL_QWENCOIN_TOOLS]
    assert len(names) == 60, f"Expected 60 Qwencoin Universe tools, got {len(names)}"
    assert len(set(names)) == 60, "Duplicate tool names in ALL_QWENCOIN_TOOLS"
    assert names[0] == "sha256" and names[1] == "qwork_eval"
    for req in (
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
    checks += 1

    # Verify optional rails/tools.py parity against CORE_32_TOOLS when provided
    if rails_tools_path is not None and rails_tools_path.is_file():
        loaded = qb.load_tools_from_rails_py(rails_tools_path)
        assert loaded == qb.CORE_32_TOOLS, "CORE_32_TOOLS diverged from rails/tools.py!"
        checks += 1

    # Verify exact 50/50 parity against live aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json when present
    if aichat_catalog_path is not None and aichat_catalog_path.is_file():
        raw_cat = json.loads(aichat_catalog_path.read_text(encoding="utf-8"))
        assert raw_cat["ergo_baked_template_tools"] == qb.AICHAT_50_TOOLS, (
            "AICHAT_50_TOOLS diverged from AICHAT-FYI-ACTION-CATALOG.json:ergo_baked_template_tools!"
        )
        assert raw_cat["mid_thought_preface"] == qb.AICHAT_MID_THOUGHT_PREFACE, (
            "AICHAT_MID_THOUGHT_PREFACE diverged from AICHAT-FYI-ACTION-CATALOG.json!"
        )
        atomic_loaded = qb.load_extra_tools_catalog(aichat_catalog_path, catalog_key="atomic_tools")
        assert len(atomic_loaded) == 145, f"Expected 145 atomic tools, got {len(atomic_loaded)}"
        checks += 1

    # Verify exact 10/10 parity against live birth-image/baker/BIRTH-IMAGE-ACTION-CATALOG.json when present
    if birth_catalog_path is not None and birth_catalog_path.is_file():
        raw_birth = json.loads(birth_catalog_path.read_text(encoding="utf-8"))
        assert raw_birth["birth_image_baked_tools"] == qb.BIRTH_IMAGE_EXTRA_TOOLS, (
            "BIRTH_IMAGE_EXTRA_TOOLS diverged from BIRTH-IMAGE-ACTION-CATALOG.json:birth_image_baked_tools!"
        )
        assert raw_birth["birth_image_mid_thought_preface"] == qb.BIRTH_IMAGE_MID_THOUGHT_PREFACE, (
            "BIRTH_IMAGE_MID_THOUGHT_PREFACE diverged from BIRTH-IMAGE-ACTION-CATALOG.json!"
        )
        birth_atomic = qb.load_extra_tools_catalog(birth_catalog_path, catalog_key="atomic_tools")
        assert len(birth_atomic) == 116, f"Expected 116 birth-image atomic tools, got {len(birth_atomic)}"
        checks += 1

    # Test extra catalog loading & deduplicating merge
    with tempfile.TemporaryDirectory() as td:
        cat_path = Path(td) / "CUSTOM-CATALOG.json"
        cat_path.write_text(
            json.dumps(
                {
                    "actions": [
                        {"name": "sha256", "description": "duplicate should be skipped"},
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
        assert len(merged) == 61, f"Expected 61 merged tools, got {len(merged)}"
        assert merged[0]["function"]["description"] == qb.SHA256_TOOL["function"]["description"]
        assert merged[-1]["function"]["name"] == "aichat_custom_probe"
        checks += 1

    return checks


def test_bake_shard(shard_path: Path | None, receipt_path: Path | None) -> int:
    checks = 0
    if shard_path is None or not shard_path.is_file():
        print("  [skip] bake-shard real-shard check (no local circuits shard found)")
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
    assert rec["qwork_numeric_bounds"]["max_abs_weight"] == 2096
    assert rec["qwork_numeric_bounds"]["max_abs_dot_bound"] == 302002
    assert rec["qwork_numeric_bounds"]["fp32_exact_matvec_safe"] is True
    checks += 1

    # Tamper rejection check (mismatched expected SHA must fail closed)
    try:
        qb.validate_circuits_shard(shard_path, expected_sha256="0" * 64)
        raise AssertionError("Expected SHA mismatch failure")
    except ValueError as e:
        assert "SHA-256 mismatch" in str(e)
        checks += 1

    # CLI `bake-shard --reuse-shard` test
    with tempfile.TemporaryDirectory() as td:
        rec_out = Path(td) / "receipt.json"
        cp = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake-shard",
                "--reuse-shard",
                str(shard_path),
                "--receipt",
                str(rec_out),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "VERIFIED_REUSED_SHARD" in cp.stdout
        loaded = json.loads(rec_out.read_text(encoding="utf-8"))
        assert loaded["shard_sha256"] == rec["shard_sha256"]
        checks += 1

    return checks


def test_templates_all_dialects(inspect_dir: Path) -> int:
    checks = 0
    ergo_tmpl_path = inspect_dir / "Amazon-FMR__Ergo" / "chat_template.jinja"
    assert ergo_tmpl_path.is_file(), f"Missing local Ergo template: {ergo_tmpl_path}"
    ergo_src = ergo_tmpl_path.read_text(encoding="utf-8")

    # Verify all 3 Ergo MoE templates detect as `ergo/amazon_ergo`
    for dirname in ("Amazon-FMR__Ergo", "Amazon-FMR__Ergo-mxfp8", "Amazon-FMR__Ergo-bf16"):
        p = inspect_dir / dirname / "chat_template.jinja"
        det = qb.detect_template_dialect(p.read_text(encoding="utf-8"))
        assert det["dialect"] == "ergo" and det["subdialect"] == "amazon_ergo", (dirname, det)
        checks += 1

    cases: list[tuple[str, str, str, str, bool]] = [
        ("ergo", ergo_src, "ergo", "amazon_ergo", True),
        ("qwen35_xml", SYNTHETIC_QWEN35_XML_TEMPLATE, "qwen_hermes", "qwen35_xml", True),
        ("qwen3_hermes_json", SYNTHETIC_QWEN3_HERMES_JSON_TEMPLATE, "qwen_hermes", "qwen_hermes_json", True),
        ("llama3", SYNTHETIC_LLAMA3_TEMPLATE, "llama_mistral", "llama3_tool_calls", True),
        ("mistral", SYNTHETIC_MISTRAL_TEMPLATE, "llama_mistral", "mistral_tool_calls", True),
        ("generic_openai_tools", SYNTHETIC_GENERIC_OPENAI_TOOLS_TEMPLATE, "generic_openai", "generic_openai_tools", True),
        ("glm_tools", SYNTHETIC_GLM_TOOLS_TEMPLATE, "generic_openai", "glm_tools", True),
        ("gemma_plain_no_tools", SYNTHETIC_GEMMA_NO_TOOLS_TEMPLATE, "generic_openai", "gemma_plain", False),
    ]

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

        baked, info = qb.bake_template(stock_lf)
        assert info["dialect"] == exp_dialect
        assert info["baked_tool_count"] == 60

        # Idempotency + lossless strip round-trip
        baked2, _ = qb.bake_template(baked)
        assert baked2 == baked, f"{label}: baking is NOT idempotent!"
        assert qb.strip_qwencoin_baking(baked) == stock_lf, f"{label}: strip did NOT recover stock verbatim!"
        assert qb.detect_template_dialect(baked)["already_baked"] is True

        # Mid-thought dialect framing mode check
        baked_mt, info_mt = qb.bake_template(stock_lf, include_mid_thought=True)
        assert info_mt["mid_thought_enabled"] is True
        assert qb.strip_qwencoin_baking(baked_mt) == stock_lf, f"{label}: strip(mid_thought) failed!"
        checks += 1

        # Full Jinja2 rendering tests across both Standard and HF ImmutableSandboxedEnvironment
        if HAS_JINJA2:
            for env_name, env in envs:
                common_ctx: dict[str, Any] = {
                    "messages": sample_messages,
                    "add_generation_prompt": True,
                    "bos_token": "<bos>",
                    "eos_token": "<eos>",
                }
                # 1) Default: tools omitted AND tools=None -> injects all 60 Qwencoin + aichat.fyi + birth-image tools + mid-thought prefaces
                r_omitted = env.from_string(baked).render(**common_ctx)
                r_none = env.from_string(baked).render(**common_ctx, tools=None)
                assert r_omitted == r_none, f"{label}/{env_name}: tools omitted != tools=None"
                assert qb.QWENCOIN_PREFACE in r_omitted, f"{label}/{env_name}: missing QWENCOIN_PREFACE"
                assert "MID-THOUGHT ACTIVE TOOL USE (MANDATORY)" in r_omitted
                assert "BIRTH-IMAGE RUNTIME & AGENT MID-THOUGHT DEFAULT (MANDATORY)" in r_omitted
                for tname in (
                    "sha256", "qwork_eval", "chain_status", "wallet_send", "graph_bond", "fun_launch",
                    "double_sha256", "verify_pow", "aichat_verify_encoding", "aichat_graph_read",
                    "aichat_ord_read", "aichat_fun_read", "aichat_exchange_market_read",
                    "aichat_markets_read", "aichat_transport_read",
                    "birth_pcr_extend", "birth_verify_attestation", "birth_runtime_read",
                    "birth_agent_read", "birth_brain_read", "birth_policy_read",
                    "birth_runtime_write", "birth_agent_ipc_write", "birth_brain_write", "birth_lifecycle_write",
                ):
                    assert tname in r_omitted, f"{label}/{env_name}: missing baked tool {tname}"

                # Dialect-specific mid-thought framing hint present in default mode
                r_mt = env.from_string(baked_mt).render(**common_ctx)
                assert "Mid-thought framing" in r_mt, f"{label}/{env_name}: missing mid-thought framing hint"

                # 2) Explicit tools=[] -> MUST match stock CHARACTER-FOR-CHARACTER!
                s_empty = env.from_string(stock_lf).render(**common_ctx, tools=[])
                b_empty = env.from_string(baked).render(**common_ctx, tools=[])
                assert b_empty == s_empty, (
                    f"{label}/{env_name}: tools=[] mismatch!\n--- STOCK ---\n{s_empty!r}\n--- BAKED ---\n{b_empty!r}"
                )

                # 3) Explicit custom tools=[...] -> MUST match stock CHARACTER-FOR-CHARACTER!
                s_custom = env.from_string(stock_lf).render(**common_ctx, tools=custom_tools)
                b_custom = env.from_string(baked).render(**common_ctx, tools=custom_tools)
                assert b_custom == s_custom, (
                    f"{label}/{env_name}: custom tools mismatch!\n--- STOCK ---\n{s_custom!r}\n--- BAKED ---\n{b_custom!r}"
                )
                assert "qwork_eval" not in b_custom and qb.QWENCOIN_PREFACE not in b_custom

                # 4) Mid-thought baked template with explicit tools=[] STILL matches stock CHARACTER-FOR-CHARACTER!
                b_mt_empty = env.from_string(baked_mt).render(**common_ctx, tools=[])
                assert b_mt_empty == s_empty, f"{label}/{env_name}: mid-thought leaked into tools=[]!"

                # 5) System message + custom tools parity
                sys_ctx = {**common_ctx, "messages": sample_messages_with_sys}
                assert env.from_string(baked).render(**sys_ctx, tools=custom_tools) == env.from_string(
                    stock_lf
                ).render(**sys_ctx, tools=custom_tools)

                # 6) Llama/Mistral custom_tools parameter parity
                if exp_dialect == "llama_mistral":
                    s_ct = env.from_string(stock_lf).render(**common_ctx, custom_tools=custom_tools)
                    b_ct = env.from_string(baked).render(**common_ctx, custom_tools=custom_tools)
                    assert b_ct == s_ct, f"{label}/{env_name}: custom_tools parity mismatch!"

                checks += 1

    # Also test multi-turn Ergo <ctrl3>{"name":"sha256",...}<ctrl4> + CodeExecutor response
    if HAS_JINJA2:
        ergo_baked, _ = qb.bake_template(ergo_src)
        multi_turn = [
            {"role": "user", "content": "Hash 616263."},
            {
                "role": "assistant",
                "reasoning_content": "Call weight-resident sha256.",
                "content": "",
                "tool_calls": [
                    {"id": "c1", "function": {"name": "sha256", "arguments": {"hex": "616263"}}}
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "c1",
                "content": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            },
        ]
        for _, env in envs:
            rendered = env.from_string(ergo_baked).render(messages=multi_turn, add_generation_prompt=True)
            assert '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>' in rendered
            assert "CodeExecutor<ctrl0>ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad<ctrl100>" in rendered
            checks += 1

    # Regression test (#245): guarantee ZERO llama.cpp `minja`-unsafe \uXXXX / \U / \x escapes
    # across ALL 8 dialects even when tool descriptions or preface contain non-ASCII Unicode
    # (en-dash `–`, em-dash `—`, `≤`, curly quotes, CJK) or ASCII control chars (`\x07`).
    assert qb.find_minja_unsafe_escapes('{%- set x = "2\\u201310" -%}') == ["\\u2013"]
    assert qb.find_minja_unsafe_escapes('{%- set x = "2\\\\u201310" -%}') == []
    unicode_tools = qb.ALL_QWENCOIN_TOOLS + [
        {
            "type": "function",
            "function": {
                "name": "unicode_minja_probe",
                "description": "A candidate ticker of 2\u201310 chars \u2014 verify \u2264 120 B & \u201cquoted\u201d \u4e2d\u6587\x07",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ticker": {"type": "string", "description": "Range 2\u201310 uppercase chars"}
                    },
                    "required": ["ticker"],
                },
            },
        }
    ]
    unicode_preface = qb.QWENCOIN_PREFACE + " Note: range 2\u201310 \u2014 verify \u2264 120 B.\x07"
    for label, stock_src, _, _, _ in cases:
        stock_lf = stock_src.replace("\r\n", "\n")
        baked_uni, info_uni = qb.bake_template(stock_lf, tools=unicode_tools, preface=unicode_preface)
        assert info_uni["minja_unsafe_escapes"] == [], f"{label}: minja unsafe escapes: {info_uni['minja_unsafe_escapes']}"
        assert qb.find_minja_unsafe_escapes(baked_uni) == [], f"{label}: found \\u escape in baked template!"
        assert "2\u201310" in baked_uni, f"{label}: expected literal UTF-8 en-dash in baked template"
        assert "\\u2013" not in baked_uni and "\\u0007" not in baked_uni, f"{label}: raw \\u escape leaked!"
        assert qb.strip_qwencoin_baking(baked_uni) == stock_lf, f"{label}: strip(unicode baked) failed!"
        if HAS_JINJA2:
            for env_name, env in envs:
                common_ctx = {
                    "messages": sample_messages,
                    "add_generation_prompt": True,
                    "bos_token": "<bos>",
                    "eos_token": "<eos>",
                }
                r_uni = env.from_string(baked_uni).render(**common_ctx)
                assert "2\u201310" in r_uni and "unicode_minja_probe" in r_uni, f"{label}/{env_name}: UTF-8 render failed"
                # Stock parity on explicit tools=[] still holds character-for-character
                assert env.from_string(baked_uni).render(**common_ctx, tools=[]) == env.from_string(stock_lf).render(
                    **common_ctx, tools=[]
                )
        checks += 1

    return checks


def test_bake_repo_all_ergo_and_synthetic(
    inspect_dir: Path,
    receipt_path: Path,
    dspark_header_path: Path | None,
    qual_receipt_path: Path | None,
) -> int:
    checks = 0
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    circ_count = int(receipt["tensor_count"])
    assert circ_count >= 236

    with tempfile.TemporaryDirectory() as td:
        tmp_root = Path(td)

        # A. Test all 4 local Amazon Ergo metadata folders
        ergo_cases = [
            ("Amazon-FMR__Ergo", "staccs/Ergo-Qwencoin", 65, 1275, True, None),
            ("Amazon-FMR__Ergo-mxfp8", "staccs/Ergo-mxfp8-Qwencoin", 65, 1275, True, None),
            ("Amazon-FMR__Ergo-bf16", "staccs/Ergo-bf16-Qwencoin", 65, 1149, True, None),
            ("Amazon-FMR__Ergo-dspark", "staccs/Ergo-dspark-Qwencoin", 1, 62, False, dspark_header_path),
        ]
        for dirname, target_repo, exp_shards, exp_base_tensors, exp_tmpl, hdr_path in ergo_cases:
            up_dir = inspect_dir / dirname
            assert up_dir.is_dir(), f"Missing {up_dir}"
            out_dir = tmp_root / dirname
            manifest = qb.bake_repo(
                out_dir=out_dir,
                target_repo=target_repo,
                upstream_dir=up_dir,
                circuits_receipt_path=receipt_path,
                single_shard_header_path=hdr_path,
                qualification_receipt_path=qual_receipt_path,
            )
            assert manifest["hygiene_failures"] == {}, f"{dirname}: hygiene failures {manifest['hygiene_failures']}"
            assert manifest["publish_executed"] is False
            assert manifest["template_baking"]["baked"] is exp_tmpl
            assert manifest["circuits_tensor_count"] == circ_count
            if hdr_path is None or hdr_path.is_file():
                assert manifest["base_shards_count"] == exp_shards, (dirname, manifest["base_shards_count"])
                assert manifest["base_tensors_count"] == exp_base_tensors, (dirname, manifest["base_tensors_count"])
                # Verify strict-loader safety: base index contains ZERO circuit tensors
                base_idx = json.loads((out_dir / qb.BASE_INDEX_NAME).read_text(encoding="utf-8"))
                assert not any(k.startswith(("sha256.", "qwork.v1.", "qwencoin.")) for k in base_idx["weight_map"])
                merged_idx = json.loads((out_dir / qb.MERGED_INDEX_NAME).read_text(encoding="utf-8"))
                assert len(merged_idx["weight_map"]) == exp_base_tensors + circ_count
                # Simulated vLLM filter MUST exclude model-qwencoin-circuits.safetensors!
                sim_shards = sorted(set(base_idx["weight_map"].values())) + [qb.CIRCUITS_SHARD_NAME]
                loaded_by_vllm = _simulate_vllm_safetensors_filter(out_dir, sim_shards)
                assert qb.CIRCUITS_SHARD_NAME not in loaded_by_vllm
                assert len(loaded_by_vllm) == exp_shards

            # Verify circuits index
            circ_idx = json.loads((out_dir / qb.CIRCUITS_INDEX_NAME).read_text(encoding="utf-8"))
            assert len(circ_idx["weight_map"]) == circ_count
            assert circ_idx["metadata"]["shard_sha256"] == receipt["shard_sha256"]

            # Verify config.json preserved EVERY upstream key verbatim + added qwencoin block
            up_cfg = json.loads((up_dir / "config.json").read_text(encoding="utf-8"))
            baked_cfg = json.loads((out_dir / "config.json").read_text(encoding="utf-8"))
            for k, v in up_cfg.items():
                assert baked_cfg[k] == v, f"{dirname}: config key {k} mutated!"
            assert baked_cfg["qwencoin"]["loader_mode"] == "dual-index-strict-safe"
            assert baked_cfg["qwencoin"]["circuits_shard_sha256"] == receipt["shard_sha256"]
            assert baked_cfg["qwencoin"]["chat_template_baked"] is exp_tmpl

            # Verify verbatim LICENSE.md preservation
            assert (out_dir / "LICENSE.md").read_bytes() == (up_dir / "LICENSE.md").read_bytes()

            # Verify README frontmatter preserves Amazon Ergo license + base_model + qwencoin tag
            fm = qb.parse_yaml_frontmatter((out_dir / "README.md").read_text(encoding="utf-8"))
            assert fm.get("license") == "other"
            assert fm.get("license_name") == "amazon-ergo-open-weight-license"
            assert fm.get("license_link") == "LICENSE.md"
            assert fm.get("base_model") == dirname.replace("__", "/")
            assert "qwencoin" in (fm.get("tags") or [])
            checks += 1

        # B. Synthetic Qwen3-32B (multi-shard, Apache-2.0, embedded tokenizer_config.json chat_template)
        qwen_dir = tmp_root / "Qwen__Qwen3-32B"
        qwen_dir.mkdir()
        (qwen_dir / "config.json").write_text(
            json.dumps(
                {
                    "architectures": ["Qwen3ForCausalLM"],
                    "model_type": "qwen3",
                    "hidden_size": 5120,
                    "num_hidden_layers": 64,
                    "vocab_size": 151936,
                    "torch_dtype": "bfloat16",
                }
            ),
            encoding="utf-8",
        )
        (qwen_dir / "tokenizer_config.json").write_text(
            json.dumps({"tokenizer_class": "Qwen2Tokenizer", "chat_template": SYNTHETIC_QWEN3_HERMES_JSON_TEMPLATE}),
            encoding="utf-8",
        )
        (qwen_dir / qb.BASE_INDEX_NAME).write_text(
            json.dumps(
                {
                    "metadata": {"total_size": 65_000_000_000},
                    "weight_map": {
                        "model.embed_tokens.weight": "model-00001-of-00002.safetensors",
                        "lm_head.weight": "model-00002-of-00002.safetensors",
                    },
                }
            ),
            encoding="utf-8",
        )
        (qwen_dir / "LICENSE").write_text("Apache License Version 2.0\n", encoding="utf-8")
        (qwen_dir / "README.md").write_text(
            "---\nlicense: apache-2.0\nlanguage:\n- en\npipeline_tag: text-generation\n---\n# Qwen3-32B\n",
            encoding="utf-8",
        )
        qwen_out = tmp_root / "out_qwen3"
        m_qwen = qb.bake_repo(
            out_dir=qwen_out,
            target_repo="community/Qwen3-32B-Qwencoin",
            upstream_dir=qwen_dir,
            circuits_receipt_path=receipt_path,
            include_mid_thought=True,
        )
        assert m_qwen["hygiene_failures"] == {}
        assert m_qwen["template_baking"]["baked"] is True
        assert m_qwen["template_baking"]["template_source"] == "tokenizer_config.json"
        assert m_qwen["template_baking"]["dialect_info"]["dialect"] == "qwen_hermes"
        assert m_qwen["template_baking"]["dialect_info"]["mid_thought_enabled"] is True
        assert (qwen_out / "LICENSE").read_bytes() == (qwen_dir / "LICENSE").read_bytes()
        qwen_fm = qb.parse_yaml_frontmatter((qwen_out / "README.md").read_text(encoding="utf-8"))
        assert qwen_fm.get("license") == "apache-2.0"
        assert qwen_fm.get("base_model") == "Qwen/Qwen3-32B"
        checks += 1

        # C. Synthetic Llama-3.3-70B (multi-shard, LICENSE + USE_POLICY.md, standalone chat_template.jinja)
        llama_dir = tmp_root / "meta-llama__Llama-3.3-70B-Instruct"
        llama_dir.mkdir()
        (llama_dir / "config.json").write_text(
            json.dumps(
                {
                    "architectures": ["LlamaForCausalLM"],
                    "model_type": "llama",
                    "hidden_size": 8192,
                    "num_hidden_layers": 80,
                    "vocab_size": 128256,
                    "torch_dtype": "bfloat16",
                }
            ),
            encoding="utf-8",
        )
        (llama_dir / "chat_template.jinja").write_text(SYNTHETIC_LLAMA3_TEMPLATE, encoding="utf-8")
        (llama_dir / qb.BASE_INDEX_NAME).write_text(
            json.dumps(
                {
                    "metadata": {"total_size": 140_000_000_000},
                    "weight_map": {"model.embed_tokens.weight": "model-00001-of-00001.safetensors"},
                }
            ),
            encoding="utf-8",
        )
        (llama_dir / "LICENSE").write_text("LLAMA 3.3 COMMUNITY LICENSE AGREEMENT\n", encoding="utf-8")
        (llama_dir / "USE_POLICY.md").write_text("Llama 3.3 Acceptable Use Policy\n", encoding="utf-8")
        (llama_dir / "README.md").write_text(
            "---\nlicense: llama3.3\n---\n# Llama 3.3\n",
            encoding="utf-8",
        )
        llama_out = tmp_root / "out_llama3"
        m_llama = qb.bake_repo(
            out_dir=llama_out,
            target_repo="community/Llama-3.3-70B-Qwencoin",
            upstream_dir=llama_dir,
            circuits_receipt_path=receipt_path,
        )
        assert m_llama["hygiene_failures"] == {}
        assert m_llama["template_baking"]["dialect_info"]["dialect"] == "llama_mistral"
        assert {x["filename"] for x in m_llama["preserved_licenses"]} == {"LICENSE", "USE_POLICY.md"}
        assert (llama_out / "LICENSE").read_bytes() == (llama_dir / "LICENSE").read_bytes()
        assert (llama_out / "USE_POLICY.md").read_bytes() == (llama_dir / "USE_POLICY.md").read_bytes()
        checks += 1

        # D. Synthetic Mistral Single-Shard (real minimal `model.safetensors`, NO upstream index)
        mistral_dir = tmp_root / "mistralai__Mistral-Small-SingleShard"
        mistral_dir.mkdir()
        (mistral_dir / "config.json").write_text(
            json.dumps({"architectures": ["MistralForCausalLM"], "model_type": "mistral", "hidden_size": 4096}),
            encoding="utf-8",
        )
        (mistral_dir / "chat_template.jinja").write_text(SYNTHETIC_MISTRAL_TEMPLATE, encoding="utf-8")
        (mistral_dir / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
        _write_minimal_safetensors(
            mistral_dir / "model.safetensors",
            ["model.embed_tokens.weight", "model.norm.weight", "lm_head.weight"],
        )
        mistral_out = tmp_root / "out_mistral_single"
        m_mis = qb.bake_repo(
            out_dir=mistral_out,
            target_repo="community/Mistral-Small-Qwencoin",
            upstream_dir=mistral_dir,
            circuits_receipt_path=receipt_path,
        )
        assert m_mis["base_index_source"] == "synthesized_from_local_model_safetensors"
        assert m_mis["base_shards_count"] == 1 and m_mis["base_tensors_count"] == 3
        assert m_mis["template_baking"]["dialect_info"]["subdialect"] == "mistral_tool_calls"
        loaded_by_vllm = _simulate_vllm_safetensors_filter(
            mistral_out, ["model.safetensors", qb.CIRCUITS_SHARD_NAME]
        )
        assert loaded_by_vllm == ["model.safetensors"], f"Strict filter failed: {loaded_by_vllm}"
        checks += 1

        # E. One-command CLI `bake --dry-run` + `bake-template --detect-only` subprocess check
        cli_out = tmp_root / "cli_ergo_mxfp8"
        cp_det = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake-template",
                "--input",
                str(inspect_dir / "Amazon-FMR__Ergo-mxfp8"),
                "--detect-only",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        det_json = json.loads(cp_det.stdout)
        assert det_json["dialect"] == "ergo"

        cp_bake = subprocess.run(
            [
                sys.executable,
                str(HERE / "qwencoin_bake.py"),
                "bake",
                "--upstream-dir",
                str(inspect_dir / "Amazon-FMR__Ergo-mxfp8"),
                "--target-repo",
                "staccs/Ergo-mxfp8-Qwencoin",
                "--circuits-receipt",
                str(receipt_path),
                "--out-dir",
                str(cli_out),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "BAKED_REPO: staccs/Ergo-mxfp8-Qwencoin" in cp_bake.stdout
        assert (cli_out / qb.BAKE_MANIFEST_NAME).is_file()
        assert (cli_out / qb.CIRCUITS_INDEX_NAME).is_file()
        assert (cli_out / qb.MERGED_INDEX_NAME).is_file()
        checks += 1

    return checks


def test_self_hygiene() -> int:
    failures = qb.scan_dir_for_hygiene(HERE)
    assert not failures, f"Hygiene failures inside universal-baker/: {failures}"
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline test suite for Universal Qwencoin Baker.")
    ap.add_argument("--inspect-dir", type=Path, default=WORK_ROOT / "inspect")
    ap.add_argument("--circuits-shard", type=Path, default=WORK_ROOT / "artifacts" / qb.CIRCUITS_SHARD_NAME)
    ap.add_argument("--circuits-receipt", type=Path, default=WORK_ROOT / "artifacts" / qb.CIRCUITS_RECEIPT_NAME)
    ap.add_argument("--dspark-header", type=Path, default=WORK_ROOT / "spec-exact" / "dspark_upstream_header.json")
    ap.add_argument("--qual-receipt", type=Path, default=WORK_ROOT / "artifacts" / "ERGO-QWENCOIN-QUALIFICATION-RECEIPT.json")
    ap.add_argument("--aichat-catalog", type=Path, default=WORK_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json")
    ap.add_argument("--birth-catalog", type=Path, default=WORK_ROOT / "birth-image" / "baker" / "BIRTH-IMAGE-ACTION-CATALOG.json")
    ap.add_argument("--rails-tools", type=Path, default=None, help="Optional path to qwencoin rails/tools.py")
    args = ap.parse_args()

    total = 0
    c1 = test_tool_catalog(
        args.rails_tools,
        args.aichat_catalog if args.aichat_catalog.is_file() else None,
        args.birth_catalog if args.birth_catalog.is_file() else None,
    )
    print(f"[PASS] tool_catalog: {c1} checks")
    total += c1

    c2 = test_bake_shard(args.circuits_shard, args.circuits_receipt)
    print(f"[PASS] bake_shard: {c2} checks")
    total += c2

    c3 = test_templates_all_dialects(args.inspect_dir)
    print(f"[PASS] bake_template (all dialects, jinja2={HAS_JINJA2}): {c3} checks")
    total += c3

    c4 = test_bake_repo_all_ergo_and_synthetic(
        args.inspect_dir,
        args.circuits_receipt,
        args.dspark_header if args.dspark_header.is_file() else None,
        args.qual_receipt if args.qual_receipt.is_file() else None,
    )
    print(f"[PASS] bake_repo (4 Ergo + 3 synthetic + CLI): {c4} checks")
    total += c4

    c5 = test_self_hygiene()
    print(f"[PASS] self_hygiene: {c5} checks (0 secrets, 0 local paths)")
    total += c5

    print(f"\nALL_UNIVERSAL_BAKER_TESTS_PASSED: {total} checks (jinja2_verified={HAS_JINJA2})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
