#!/usr/bin/env python3
"""Comprehensive verification suite for `vllm-ergo-plugin`.

Covers:
  1. Static AST & hygiene audit: zero `hashlib` imports/references, zero hardcoded
     local user paths, zero leaked tokens/secrets.
  2. Non-streaming Ergo control-token extraction (`<ctrl0>`, `<ctrl1>..<ctrl2>`,
     `<ctrl3>..<ctrl4>`, `<ctrl100>`, `<eos>`, implicit open reasoning, mid-thought
     tool calls, deeply nested JSON braces, multiple parallel calls).
  3. Chunk-by-chunk streaming equivalence (1-char, 2-char, 3-char, 5-char, 7-char,
     and 50 randomized chunk splits across vLLM `ErgoToolParser`, `ErgoReasoningParser`,
     `ErgoStreamParser`, and `ErgoSGLangToolDetector`).
  4. Malformed-JSON recovery (trailing commas, unescaped newlines/tabs, truncated JSON
     at `<ctrl4>` and EOF, code fences, single-quoted dicts, missing `<ctrl4>`, and
     unrecoverable garbage resilience).
  5. Live end-to-end weight-resident execution against `model-qwencoin-circuits.safetensors`
     (both direct executor + standalone fallback engine AND full HTTP proxy loops over
     real localhost sockets for non-streaming `/v1/chat/completions`, fragmented SSE
     streaming `/v1/chat/completions`, upstream-parsed `tool_calls`, mixed external+weight
     turns, and raw `/v1/completions` `CodeExecutor<ctrl0>...<ctrl100>` injection).
"""
from __future__ import annotations

import argparse
import ast
import http.client
import json
import random
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from ergo_tool_parser import (  # noqa: E402
    ERGO_CONTROL_TOKENS,
    ErgoReasoningParser,
    ErgoSGLangToolDetector,
    ErgoStreamParser,
    ErgoToolParser,
    format_ergo_inline_tool_response,
    format_ergo_tool_call,
    format_ergo_tool_response,
    parse_ergo_output,
)
from ergo_vllm_middleware import (  # noqa: E402
    ErgoVLLMProxyServer,
    ProxyConfig,
    WeightResidentToolExecutor,
    _StandaloneWeightEngine,
    discover_circuits_shard,
)

# Canonical NIST SHA-256 & Qwencoin QWork/1 golden vectors (offline self-verifying, zero hashlib)
SHA256_EMPTY_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA256_ABC_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
NIST_MULTIBLOCK_HEX = (
    "6162636462636465636465666465666765666768666768696768696a68696a6b"
    "696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071"
)
SHA256_NIST_MULTIBLOCK_HEX = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161,
        171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100, 108, 151, 137, 10,
        184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
        6, 0, 0, 0,
    ]
)
GENESIS_POWHASH = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
GENESIS_POWHASH_DISPLAY = "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"

RECEIPT_A1B2C3D4_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
RECEIPT_A1B2C3D4_POWHASH = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"


def _assert_no_control_tokens(text: str | None) -> None:
    if not text:
        return
    for tok in ERGO_CONTROL_TOKENS:
        assert tok not in text, f"Leaked Ergo control token {tok!r} in {text!r}"


def _reconstruct_stream(
    text: str,
    chunks: list[str],
    *,
    in_reasoning_at_start: bool = False,
    stream_tool_arguments: bool = True,
) -> tuple[str | None, str | None, list[dict[str, Any]], int]:
    """Feed `chunks` through `ErgoStreamParser` and reassemble deltas exactly like an OpenAI client."""
    parser = ErgoStreamParser(
        in_reasoning_at_start=in_reasoning_at_start,
        stream_tool_arguments=stream_tool_arguments,
        id_generator=lambda i: f"call_test_{i}",
    )
    content_parts: list[str] = []
    reasoning_parts: list[str] = []
    tc_map: dict[int, dict[str, Any]] = {}
    arg_delta_events = 0

    def consume(delta: Any) -> None:
        nonlocal arg_delta_events
        if delta is None:
            return
        if delta.content:
            _assert_no_control_tokens(delta.content)
            content_parts.append(delta.content)
        if delta.reasoning_content:
            _assert_no_control_tokens(delta.reasoning_content)
            reasoning_parts.append(delta.reasoning_content)
        for dtc in delta.tool_calls:
            entry = tc_map.setdefault(
                dtc.index,
                {"id": None, "type": None, "name": None, "arguments": []},
            )
            if dtc.id is not None:
                entry["id"] = dtc.id
            if dtc.type is not None:
                entry["type"] = dtc.type
            if dtc.function is not None:
                if dtc.function.name is not None:
                    entry["name"] = dtc.function.name
                if dtc.function.arguments is not None:
                    if dtc.function.arguments:
                        arg_delta_events += 1
                    entry["arguments"].append(dtc.function.arguments)

    for ch in chunks:
        consume(parser.feed(ch))
    consume(parser.finish())

    content = "".join(content_parts) or None
    reasoning = "".join(reasoning_parts) or None
    assembled_calls = []
    for idx in sorted(tc_map.keys()):
        e = tc_map[idx]
        assembled_calls.append(
            {
                "id": e["id"],
                "type": e["type"],
                "name": e["name"],
                "arguments": "".join(e["arguments"]),
            }
        )
    return content, reasoning, assembled_calls, arg_delta_events


# ---------------------------------------------------------------------------
# 1. Static Hygiene & Zero-Hashlib Audit
# ---------------------------------------------------------------------------
def test_static_hygiene_and_zero_hashlib() -> None:
    forbidden_mod = "hash" + "lib"
    for py_file in (HERE / "ergo_tool_parser.py", HERE / "ergo_vllm_middleware.py", HERE / "test_vllm_plugin.py"):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_file.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != forbidden_mod and not alias.name.startswith(f"{forbidden_mod}."), (
                        f"Forbidden import {alias.name} in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != forbidden_mod and not mod.startswith(f"{forbidden_mod}."), (
                    f"Forbidden import from {mod} in {py_file.name}"
                )
            elif isinstance(node, ast.Name):
                assert node.id != forbidden_mod, f"Forbidden identifier in {py_file.name}"

    # Check all release files in this directory for hardcoded local user paths or tokens
    local_user_pat = re.compile(r"[A-Za-z]:[/\\]Users[/\\]", re.IGNORECASE)
    token_pat = re.compile(r"\bhf_[A-Za-z0-9]{10,}\b|\bsk-[A-Za-z0-9]{20,}\b")
    for p in sorted(HERE.iterdir()):
        if not p.is_file() or p.suffix not in (".py", ".md", ".json"):
            continue
        text = p.read_text(encoding="utf-8")
        assert not local_user_pat.search(text), f"Hardcoded local user path found in {p.name}"
        assert not token_pat.search(text), f"Secret-like token found in {p.name}"
    print("[PASS] test_static_hygiene_and_zero_hashlib")


# ---------------------------------------------------------------------------
# 2. Non-Streaming Parsing Tests
# ---------------------------------------------------------------------------
def test_non_streaming_parsing() -> None:
    # A. Standard Ergo turn with anchor, reasoning, content, parallel tool calls, and <ctrl100> + trailing echo
    raw = (
        "Assistant<ctrl0>"
        "<ctrl1>Let me compute SHA-256 of abc and check nested metadata.<ctrl2>"
        "Working on it... "
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
        '<ctrl3>{"name":"complex_op","arguments":{"nested":{"a":{"b":"brace } inside \\"quote\\" { ok }"},"arr":[1,{"k":"v"}]}}}<ctrl4>'
        "Done queuing."
        "<ctrl100>\nUser<ctrl0>should be ignored<ctrl100>"
    )
    parsed = parse_ergo_output(raw, id_generator=lambda i: f"call_{i}")
    assert parsed.reasoning_content == "Let me compute SHA-256 of abc and check nested metadata."
    assert parsed.content == "Working on it... Done queuing."
    assert parsed.saw_turn_end is True
    assert parsed.finish_reason == "tool_calls"
    assert len(parsed.tool_calls) == 2
    assert parsed.tool_calls[0].id == "call_0"
    assert parsed.tool_calls[0].function.name == "sha256"
    assert json.loads(parsed.tool_calls[0].function.arguments) == {"hex": "616263"}
    assert parsed.tool_calls[1].function.name == "complex_op"
    assert json.loads(parsed.tool_calls[1].function.arguments) == {
        "nested": {"a": {"b": 'brace } inside "quote" { ok }'}, "arr": [1, {"k": "v"}]}
    }
    _assert_no_control_tokens(parsed.content)
    _assert_no_control_tokens(parsed.reasoning_content)

    # Check OpenAI ChatCompletion and vLLM ExtractedToolCallInformation shapes
    cmpl = parsed.to_chat_completion(model="staccs/Ergo-mxfp8-Qwencoin")
    assert cmpl["object"] == "chat.completion"
    assert cmpl["choices"][0]["finish_reason"] == "tool_calls"
    assert len(cmpl["choices"][0]["message"]["tool_calls"]) == 2
    assert cmpl["choices"][0]["message"]["reasoning_content"] == parsed.reasoning_content

    vllm_parser = ErgoToolParser(id_generator=lambda i: f"vllm_{i}")
    extracted = vllm_parser.extract_tool_calls(raw)
    assert extracted.tools_called is True
    assert extracted.content == "Working on it... Done queuing."
    assert len(extracted.tool_calls) == 2
    assert extracted.tool_calls[0].function.name == "sha256"

    # B. Empty reasoning block (<ctrl1><ctrl2>)
    empty_r = parse_ergo_output("<ctrl1><ctrl2>Plain reply<ctrl100>")
    assert empty_r.reasoning_content is None
    assert empty_r.content == "Plain reply"
    assert empty_r.tool_calls == []
    assert empty_r.finish_reason == "stop"

    # C. Implicit open reasoning (prompt already ended with Assistant<ctrl0><ctrl1>)
    implicit = "Step 1: check hash.<ctrl2>Answer is 42.<eos>"
    parsed_imp = parse_ergo_output(implicit)
    assert parsed_imp.reasoning_content == "Step 1: check hash."
    assert parsed_imp.content == "Answer is 42."
    assert parsed_imp.saw_turn_end is True

    # D. Mid-thought interleaved tool call + <ctrl5>..<ctrl6> inline response framing
    mid = (
        "<ctrl1>First thought. "
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
        '<ctrl5>{"digest":"' + SHA256_ABC_HEX + '","in_weights":true}<ctrl6>'
        "Continuing thought.<ctrl2>Final visible answer.<ctrl100>"
    )
    parsed_mid = parse_ergo_output(mid)
    assert parsed_mid.reasoning_content == "First thought. Continuing thought."
    assert parsed_mid.content == "Final visible answer."
    assert len(parsed_mid.tool_calls) == 1
    assert parsed_mid.tool_calls[0].function.name == "sha256"
    assert len(parsed_mid.inline_tool_results) == 1
    assert json.loads(parsed_mid.inline_tool_results[0])["digest"] == SHA256_ABC_HEX
    assert format_ergo_inline_tool_response({"ok": True}) == '<ctrl5>{"ok":true}<ctrl6>'

    # E. ErgoReasoningParser + ErgoSGLangToolDetector
    r_parser = ErgoReasoningParser()
    r_text, rest = r_parser.extract_reasoning_content(implicit)
    assert r_text == "Step 1: check hash."
    assert rest == "Answer is 42.<eos>"

    sg = ErgoSGLangToolDetector(id_generator=lambda i: f"sg_{i}")
    assert sg.has_tool_call(raw) is True
    sg_out = sg.detect_and_parse(raw)
    assert sg_out["reasoning_text"] == parsed.reasoning_content
    assert sg_out["normal_text"] == parsed.content
    assert len(sg_out["calls"]) == 2
    assert sg_out["calls"][0]["name"] == "sha256"

    # F. Formatting helpers match Ergo chat_template.jinja verbatim
    assert format_ergo_tool_call("sha256", {"hex": "616263"}) == '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
    assert format_ergo_tool_response({"ok": True}) == 'CodeExecutor<ctrl0>{"ok":true}<ctrl100>'
    print("[PASS] test_non_streaming_parsing")


# ---------------------------------------------------------------------------
# 3. Chunk-by-Chunk Streaming Equivalence Tests
# ---------------------------------------------------------------------------
def test_streaming_chunk_by_chunk() -> None:
    sample = (
        "Assistant<ctrl0>"
        "<ctrl1>Thinking about <svg> & a < b before calling 3 parallel tools.<ctrl2>"
        "Checking <tags> now:"
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
        '<ctrl3>{"name":"draw","arguments":{"svg":"<svg xmlns=\\"http://www.w3.org/2000/svg\\"><text>{braces}</text></svg>"}}<ctrl4>'
        '<ctrl3>{"arguments":{"header80_hex":"' + GENESIS_HDR80.hex() + '"},"name":"qwork_eval"}<ctrl4>'
        " All submitted!<ctrl100>ignored_after_turn_end"
    )
    baseline = parse_ergo_output(sample, id_generator=lambda i: f"call_test_{i}")
    assert len(baseline.tool_calls) == 3

    # Fixed chunk sizes including 1-char worst-case splitting every control token & escape!
    for step in (1, 2, 3, 5, 7, 13):
        chunks = [sample[i : i + step] for i in range(0, len(sample), step)]
        content, reasoning, calls, arg_events = _reconstruct_stream(sample, chunks)
        assert reasoning == baseline.reasoning_content, f"Reasoning mismatch at step={step}"
        assert content == baseline.content, f"Content mismatch at step={step}"
        assert len(calls) == 3, f"Call count mismatch at step={step}: {calls}"
        for got, exp in zip(calls, baseline.tool_calls):
            assert got["name"] == exp.function.name
            assert json.loads(got["arguments"]) == json.loads(exp.function.arguments)
        # At 1-char chunking, incremental argument streaming must emit multiple chunks for tool 0 & 1
        if step == 1:
            assert arg_events > 20, f"Expected incremental argument streaming, got {arg_events} events"

    # 50 seeded random chunking splits
    rng = random.Random(20261201)
    for trial in range(50):
        chunks = []
        pos = 0
        while pos < len(sample):
            sz = rng.randint(1, 11)
            chunks.append(sample[pos : pos + sz])
            pos += sz
        content, reasoning, calls, _ = _reconstruct_stream(sample, chunks)
        assert reasoning == baseline.reasoning_content, f"Random trial {trial} reasoning mismatch"
        assert content == baseline.content, f"Random trial {trial} content mismatch"
        assert len(calls) == 3
        for got, exp in zip(calls, baseline.tool_calls):
            assert got["name"] == exp.function.name
            assert json.loads(got["arguments"]) == json.loads(exp.function.arguments)

    # Test vLLM `ErgoToolParser.extract_tool_calls_streaming` + `ErgoReasoningParser` + `ErgoSGLangToolDetector`
    v_parser = ErgoToolParser(id_generator=lambda i: f"vs_{i}")
    sg_det = ErgoSGLangToolDetector(id_generator=lambda i: f"sgs_{i}")
    prev = ""
    v_content: list[str] = []
    v_reason: list[str] = []
    v_args: dict[int, list[str]] = {}
    v_names: dict[int, str] = {}
    sg_calls: dict[int, list[str]] = {}

    for i in range(0, len(sample), 2):
        delta_txt = sample[i : i + 2]
        curr = prev + delta_txt
        d = v_parser.extract_tool_calls_streaming(prev, curr, delta_txt)
        if d is not None:
            if d.content:
                v_content.append(d.content)
            if d.reasoning_content:
                v_reason.append(d.reasoning_content)
            for tc in d.tool_calls:
                if tc.function and tc.function.name:
                    v_names[tc.index] = tc.function.name
                if tc.function and tc.function.arguments:
                    v_args.setdefault(tc.index, []).append(tc.function.arguments)
        sg_d = sg_det.parse_streaming_increment(delta_txt)
        for c in sg_d["calls"]:
            sg_calls.setdefault(c["tool_index"], []).append(c["parameters"])
        prev = curr

    fin = v_parser.finish_streaming()
    if fin is not None:
        if fin.content:
            v_content.append(fin.content)
        for tc in fin.tool_calls:
            if tc.function and tc.function.name:
                v_names[tc.index] = tc.function.name
            if tc.function and tc.function.arguments:
                v_args.setdefault(tc.index, []).append(tc.function.arguments)
    sg_fin = sg_det.finish()
    for c in sg_fin["calls"]:
        sg_calls.setdefault(c["tool_index"], []).append(c["parameters"])

    assert "".join(v_reason) == baseline.reasoning_content
    assert "".join(v_content) == baseline.content
    assert [v_names[k] for k in sorted(v_names)] == ["sha256", "draw", "qwork_eval"]
    assert json.loads("".join(v_args[0])) == {"hex": "616263"}
    assert json.loads("".join(sg_calls[0])) == {"hex": "616263"}

    # Implicit open reasoning streaming (`in_reasoning_at_start=True`)
    imp_stream = "Pre-opened reasoning...<ctrl2>Visible text.<ctrl100>"
    imp_chunks = [imp_stream[i : i + 3] for i in range(0, len(imp_stream), 3)]
    c_out, r_out, tc_out, _ = _reconstruct_stream(imp_stream, imp_chunks, in_reasoning_at_start=True)
    assert r_out == "Pre-opened reasoning..."
    assert c_out == "Visible text."
    assert tc_out == []

    # Mid-thought tool call streaming at 1-char chunking
    mid_stream = (
        "<ctrl1>Thought A "
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
        " Thought B<ctrl2>Final answer!<ctrl100>"
    )
    mid_chunks = list(mid_stream)
    mc, mr, mtc, _ = _reconstruct_stream(mid_stream, mid_chunks)
    assert mr == "Thought A  Thought B"
    assert mc == "Final answer!"
    assert len(mtc) == 1 and mtc[0]["name"] == "sha256" and json.loads(mtc[0]["arguments"]) == {"hex": "616263"}

    # Chained vLLM ReasoningParser -> ToolParser pipeline (ensures <ctrl3>..<ctrl4> passes to ToolParser)
    class _MockTokenizer:
        def convert_tokens_to_ids(self, tok: str) -> int:
            return 250 if tok == "<ctrl2>" else -1

    rp = ErgoReasoningParser(tokenizer=_MockTokenizer(), in_reasoning_at_start=True)
    assert rp.is_reasoning_end([10, 20, 250, 30, 40]) is True
    assert rp.is_reasoning_end([10, 20, 30]) is False
    assert rp.extract_content_ids([10, 20, 250, 30, 40]) == [30, 40]

    tp = ErgoToolParser(id_generator=lambda i: f"pipe_{i}")
    pipe_raw = 'Reasoning step.<ctrl2>Running tool:<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4><ctrl100>'
    p_prev = ""
    t_prev = ""
    pipe_r: list[str] = []
    pipe_c: list[str] = []
    pipe_tc: dict[int, dict[str, Any]] = {}
    for idx in range(0, len(pipe_raw), 2):
        ch = pipe_raw[idx : idx + 2]
        p_curr = p_prev + ch
        rd = rp.extract_reasoning_content_streaming(p_prev, p_curr, ch)
        p_prev = p_curr
        if rd is not None:
            if rd.reasoning_content:
                pipe_r.append(rd.reasoning_content)
            if rd.content:
                t_curr = t_prev + rd.content
                td = tp.extract_tool_calls_streaming(t_prev, t_curr, rd.content)
                t_prev = t_curr
                if td is not None:
                    if td.content:
                        pipe_c.append(td.content)
                    for dtc in td.tool_calls:
                        slot = pipe_tc.setdefault(dtc.index, {"name": None, "args": []})
                        if dtc.function and dtc.function.name:
                            slot["name"] = dtc.function.name
                        if dtc.function and dtc.function.arguments:
                            slot["args"].append(dtc.function.arguments)
    rd_fin = rp.finish_streaming()
    if rd_fin and rd_fin.content:
        t_curr = t_prev + rd_fin.content
        td = tp.extract_tool_calls_streaming(t_prev, t_curr, rd_fin.content)
        if td and td.content:
            pipe_c.append(td.content)
    td_fin = tp.finish_streaming()
    if td_fin:
        if td_fin.content:
            pipe_c.append(td_fin.content)
        for dtc in td_fin.tool_calls:
            slot = pipe_tc.setdefault(dtc.index, {"name": None, "args": []})
            if dtc.function and dtc.function.name:
                slot["name"] = dtc.function.name
            if dtc.function and dtc.function.arguments:
                slot["args"].append(dtc.function.arguments)
    assert "".join(pipe_r) == "Reasoning step."
    assert "".join(pipe_c) == "Running tool:"
    assert pipe_tc[0]["name"] == "sha256"
    assert json.loads("".join(pipe_tc[0]["args"])) == {"hex": "616263"}
    print("[PASS] test_streaming_chunk_by_chunk (1..13 char + 50 random + mid-thought + vLLM/SGLang pipeline)")


# ---------------------------------------------------------------------------
# 4. Malformed-JSON Recovery Tests
# ---------------------------------------------------------------------------
def test_malformed_json_recovery() -> None:
    cases: list[tuple[str, str, str, dict[str, Any]]] = [
        (
            "trailing_commas",
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263",},}<ctrl4>',
            "sha256",
            {"hex": "616263"},
        ),
        (
            "unescaped_newline_tab",
            '<ctrl3>{"name":"graph_post","arguments":{"text":"line1\nline2\tok"}}<ctrl4>',
            "graph_post",
            {"text": "line1\nline2\tok"},
        ),
        (
            "truncated_before_ctrl4",
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"<ctrl4>',
            "sha256",
            {"hex": "616263"},
        ),
        (
            "truncated_at_eof",
            '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"',
            "sha256",
            {"hex": "616263"},
        ),
        (
            "markdown_fenced_json",
            '<ctrl3>```json\n{"name":"sha256","arguments":{"hex":"616263"}}\n```<ctrl4>',
            "sha256",
            {"hex": "616263"},
        ),
        (
            "single_quoted_dict",
            "<ctrl3>{'name': 'sha256', 'arguments': {'hex': '616263'}}<ctrl4>",
            "sha256",
            {"hex": "616263"},
        ),
        (
            "stringified_arguments",
            '<ctrl3>{"name":"sha256","arguments":"{\\"hex\\":\\"616263\\"}"}<ctrl4>',
            "sha256",
            {"hex": "616263"},
        ),
        (
            "missing_arguments_key",
            '<ctrl3>{"name":"chain_status"}<ctrl4>',
            "chain_status",
            {},
        ),
    ]

    for label, payload, want_name, want_args in cases:
        # Non-streaming
        res = parse_ergo_output(payload)
        assert len(res.tool_calls) == 1, f"{label}: expected 1 call, got {res.tool_calls} (errs={res.malformed_calls})"
        assert res.tool_calls[0].function.name == want_name, f"{label}: wrong name"
        assert json.loads(res.tool_calls[0].function.arguments) == want_args, f"{label}: wrong args"

        # Streaming (2-char chunks)
        chunks = [payload[i : i + 2] for i in range(0, len(payload), 2)]
        _, _, s_calls, _ = _reconstruct_stream(payload, chunks)
        assert len(s_calls) == 1, f"{label} (stream): expected 1 call, got {s_calls}"
        assert s_calls[0]["name"] == want_name
        assert json.loads(s_calls[0]["arguments"]) == want_args

    # Missing <ctrl4> between two adjacent <ctrl3> calls
    adj = '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl3>{"name":"chain_status","arguments":{}}<ctrl4>'
    res_adj = parse_ergo_output(adj)
    assert [tc.function.name for tc in res_adj.tool_calls] == ["sha256", "chain_status"]

    # Unrecoverable garbage followed by a valid tool call: never crashes, extracts valid call
    garbage_then_good = (
        'Hello <ctrl3>not-even-close-to-json!!!<ctrl4>'
        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4> bye<ctrl100>'
    )
    res_g = parse_ergo_output(garbage_then_good)
    assert len(res_g.malformed_calls) == 1
    assert len(res_g.tool_calls) == 1
    assert res_g.tool_calls[0].function.name == "sha256"
    assert res_g.content == "Hello  bye"
    print("[PASS] test_malformed_json_recovery (8 repair modes + garbage resilience)")


# ---------------------------------------------------------------------------
# 5. Live Weight-Resident Execution & Full End-to-End HTTP Proxy Tests
# ---------------------------------------------------------------------------
def _http_request(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(base_url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=30)
    try:
        headers = {"Connection": "close"}
        if extra_headers:
            headers.update(extra_headers)
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class _MockUpstreamVLLM(ThreadingHTTPServer):
    """Realistic local mock vLLM/SGLang server speaking Amazon Ergo raw & parsed protocols."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _MockUpstreamHandler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class _MockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, obj: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _send_sse_text(self, text: str, *, chunk_size: int = 3, model: str = "staccs/Ergo-mxfp8-Qwencoin") -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        for i in range(0, len(text), chunk_size):
            piece = text[i : i + chunk_size]
            evt = {
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "created": 1700000000,
                "model": model,
                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
            }
            self.wfile.write(f"data: {json.dumps(evt)}\n\n".encode("utf-8"))
            self.wfile.flush()
        end_evt = {
            "id": "chatcmpl-mock",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": model,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }
        self.wfile.write(f"data: {json.dumps(end_evt)}\n\ndata: [DONE]\n\n".encode("utf-8"))
        self.wfile.flush()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/models":
            self._send_json(
                {
                    "object": "list",
                    "data": [{"id": "staccs/Ergo-mxfp8-Qwencoin", "object": "model"}],
                }
            )
            return
        self._send_json({"error": "not_found"}, status=404)

    def do_POST(self) -> None:  # noqa: N802
        server: _MockUpstreamVLLM = self.server  # type: ignore[assignment]
        length = int(self.headers.get("Content-Length") or "0")
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        server.received_requests.append({"path": self.path, "body": req})

        if self.path == "/v1/completions":
            prompt = req.get("prompt", "")
            if "SCENARIO_INLINE_MID_THOUGHT" in prompt:
                if "<ctrl5>" not in prompt:
                    raw_out = (
                        "Checking genesis PoW mid-thought before answering..."
                        f'<ctrl3>{{"name":"verify_pow","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>'
                    )
                else:
                    m = re.search(r'"valid":(true|false)', prompt)
                    v = m.group(1) if m else "MISSING"
                    raw_out = f" PoW valid={v}!<ctrl2>Genesis PoW verified mid-thought: valid={v}<ctrl100>"
            elif "CodeExecutor<ctrl0>" not in prompt:
                raw_out = (
                    "Hashing abc in weights.<ctrl2>"
                    '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4><ctrl100>'
                )
            else:
                # Echo the digest observed from injected CodeExecutor turn
                m = re.search(r'"digest":"([0-9a-f]{64})"', prompt)
                dig = m.group(1) if m else "MISSING"
                raw_out = f"Verified!<ctrl2>Raw completion digest={dig}<ctrl100>"
            self._send_json(
                {
                    "id": "cmpl-mock",
                    "object": "text_completion",
                    "model": req.get("model", "staccs/Ergo-mxfp8-Qwencoin"),
                    "choices": [{"index": 0, "text": raw_out, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 12, "total_tokens": 22},
                }
            )
            return

        if self.path == "/v1/chat/completions":
            messages = req.get("messages") or []
            scenario = str(messages[0].get("content", "")) if messages else ""
            tool_msgs = [m for m in messages if m.get("role") == "tool"]
            is_stream = bool(req.get("stream", False))

            # Scenario A: Raw Ergo tokens issuing parallel sha256 + qwork_eval
            if "SCENARIO_PARALLEL_WEIGHTS" in scenario:
                if not tool_msgs:
                    raw = (
                        "<ctrl1>Running SHA-256 and QWork/1 strictly in weights.<ctrl2>"
                        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                        f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>'
                        "<ctrl100>"
                    )
                else:
                    r0 = json.loads(tool_msgs[0]["content"])
                    r1 = json.loads(tool_msgs[1]["content"])
                    raw = (
                        "<ctrl1>Both weight circuits returned exact results.<ctrl2>"
                        f"sha256={r0['digest']} powhash={r1['powhash']} display={r1['powhash_display']}"
                        "<ctrl100>"
                    )
                self._send_json(
                    {
                        "id": "chatcmpl-mock-a",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": req.get("model", "staccs/Ergo-mxfp8-Qwencoin"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": raw}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 15, "total_tokens": 35},
                    }
                )
                return

            # Scenario B: Fragmented SSE stream (2-char chunks) calling parallel sha256 + qwork_eval in-weights
            if "SCENARIO_STREAM_WEIGHTS" in scenario and is_stream:
                if not tool_msgs:
                    raw = (
                        "<ctrl1>Streaming thought: hashing abc + genesis PoW.<ctrl2>"
                        '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                        f'<ctrl3>{{"name":"qwork_eval","arguments":{{"header80_hex":"{GENESIS_HDR80.hex()}"}}}}<ctrl4>'
                        "<ctrl100>"
                    )
                else:
                    r0 = json.loads(tool_msgs[0]["content"])
                    r1 = json.loads(tool_msgs[1]["content"])
                    raw = (
                        f"<ctrl1>Got both weight digests.<ctrl2>"
                        f"Final SHA-256: {r0['digest']} POW: {r1['powhash']}<ctrl100>"
                    )
                self._send_sse_text(raw, chunk_size=2)
                return

            # Scenario B2: Upstream already streams structured delta.tool_calls (weight tool -> auto-resolved!)
            if "SCENARIO_STREAM_UPSTREAM_PARSED" in scenario and is_stream:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                if not tool_msgs:
                    events = [
                        {"choices": [{"index": 0, "delta": {"reasoning_content": "Parsed upstream."}, "finish_reason": None}]},
                        {
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "tool_calls": [
                                            {"index": 0, "id": "call_up_s0", "type": "function", "function": {"name": "sha256", "arguments": '{"hex":'}}
                                        ]
                                    },
                                    "finish_reason": None,
                                }
                            ]
                        },
                        {
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "tool_calls": [{"index": 0, "function": {"arguments": '"616263"}'}}]
                                    },
                                    "finish_reason": None,
                                }
                            ]
                        },
                        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
                    ]
                else:
                    r0 = json.loads(tool_msgs[0]["content"])
                    events = [
                        {"choices": [{"index": 0, "delta": {"content": f"stream_parsed={r0['digest']}"}, "finish_reason": None}]},
                        {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
                    ]
                for evt in events:
                    evt.setdefault("id", "chatcmpl-up-stream")
                    evt.setdefault("object", "chat.completion.chunk")
                    evt.setdefault("model", "staccs/Ergo-mxfp8-Qwencoin")
                    self.wfile.write(f"data: {json.dumps(evt)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            # Scenario D1-stream: Pure external tool streamed through SSE
            if "SCENARIO_EXTERNAL_ONLY" in scenario and is_stream:
                raw = '<ctrl1>Checking chain tip.<ctrl2><ctrl3>{"name":"chain_status","arguments":{}}<ctrl4><ctrl100>'
                self._send_sse_text(raw, chunk_size=3)
                return

            # Scenario C: Upstream already parsed OpenAI `tool_calls`
            if "SCENARIO_UPSTREAM_PARSED" in scenario:
                if not tool_msgs:
                    self._send_json(
                        {
                            "id": "chatcmpl-mock-c",
                            "object": "chat.completion",
                            "created": 1700000000,
                            "model": "staccs/Ergo-mxfp8-Qwencoin",
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": None,
                                        "reasoning_content": "Upstream already parsed call.",
                                        "tool_calls": [
                                            {
                                                "id": "call_upstream_0",
                                                "type": "function",
                                                "function": {
                                                    "name": "sha256",
                                                    "arguments": json.dumps({"hex": NIST_MULTIBLOCK_HEX}),
                                                },
                                            }
                                        ],
                                    },
                                    "finish_reason": "tool_calls",
                                }
                            ],
                        }
                    )
                else:
                    r0 = json.loads(tool_msgs[0]["content"])
                    self._send_json(
                        {
                            "id": "chatcmpl-mock-c2",
                            "object": "chat.completion",
                            "created": 1700000000,
                            "model": "staccs/Ergo-mxfp8-Qwencoin",
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": f"multiblock={r0['digest']}",
                                    },
                                    "finish_reason": "stop",
                                }
                            ],
                        }
                    )
                return

            # Scenario D1: Pure external tool passthrough
            if "SCENARIO_EXTERNAL_ONLY" in scenario:
                raw = '<ctrl1>Checking chain tip.<ctrl2><ctrl3>{"name":"chain_status","arguments":{}}<ctrl4><ctrl100>'
                self._send_json(
                    {
                        "id": "chatcmpl-mock-d1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": "staccs/Ergo-mxfp8-Qwencoin",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": raw}, "finish_reason": "stop"}],
                    }
                )
                return

            # Scenario D2: Mixed weight + external tool turn
            if "SCENARIO_MIXED_TURN" in scenario:
                raw = (
                    "<ctrl1>Need both hash and chain status.<ctrl2>"
                    '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>'
                    '<ctrl3>{"name":"chain_status","arguments":{}}<ctrl4><ctrl100>'
                )
                self._send_json(
                    {
                        "id": "chatcmpl-mock-d2",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": "staccs/Ergo-mxfp8-Qwencoin",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": raw}, "finish_reason": "stop"}],
                    }
                )
                return

        self._send_json({"error": "unexpected_request"}, status=400)


def test_live_weights_and_proxy_end_to_end(shard_path: Path) -> None:
    # 5A. Direct weight-resident executor tests (workspace runtime + standalone fallback parity)
    executor = WeightResidentToolExecutor(shard_path)
    standalone = _StandaloneWeightEngine(shard_path)
    try:
        r_empty = executor.execute_tool("sha256", {"hex": ""})
        assert r_empty["in_weights"] is True and r_empty["digest"] == SHA256_EMPTY_HEX
        assert standalone.sha256_hex(b"") == SHA256_EMPTY_HEX

        r_abc = executor.execute_tool("sha256", {"hex": "616263"})
        assert r_abc["digest"] == SHA256_ABC_HEX
        assert standalone.sha256_hex(b"abc") == SHA256_ABC_HEX

        r_multi = executor.execute_tool("sha256", {"hex": NIST_MULTIBLOCK_HEX})
        assert r_multi["digest"] == SHA256_NIST_MULTIBLOCK_HEX

        r_121 = executor.execute_tool("sha256", {"hex": "aa" * 121})
        assert "error" in r_121 and "unsupported_length" in r_121["error"]

        r_gen = executor.execute_tool("qwork_eval", {"header80_hex": GENESIS_HDR80.hex()})
        assert r_gen["in_weights"] is True
        assert r_gen["powhash"] == GENESIS_POWHASH
        assert r_gen["powhash_display"] == GENESIS_POWHASH_DISPLAY
        assert standalone.qwork_eval_header80(GENESIS_HDR80).hex() == GENESIS_POWHASH

        r_v2 = executor.execute_tool("qwork_eval", {"header80_hex": RECEIPT_A1B2C3D4_HDR80.hex()})
        assert r_v2["powhash"] == RECEIPT_A1B2C3D4_POWHASH

        r_bad_hdr = executor.execute_tool("qwork_eval", {"header80_hex": "00" * 10})
        assert "error" in r_bad_hdr

        # Extended core weight-resident circuits (double_sha256, verify_pow, block_header_hash, merkle_step)
        r_vpow = executor.execute_tool("verify_pow", {"header80_hex": GENESIS_HDR80.hex()})
        assert r_vpow["in_weights"] is True and r_vpow["valid"] is True and r_vpow["powhash"] == GENESIS_POWHASH

        r_dsha = executor.execute_tool("double_sha256", {"hex": "616263"})
        assert r_dsha["in_weights"] is True and len(r_dsha["digest"]) == 64

        r_bh = executor.execute_tool("block_header_hash", {"header80_hex": GENESIS_HDR80.hex()})
        assert r_bh["in_weights"] is True and len(r_bh["header_hash"]) == 64

        r_mk = executor.execute_tool("merkle_step", {"left_hex": "00" * 32, "right_hex": "00" * 32})
        assert r_mk["in_weights"] is True and len(r_mk["parent"]) == 64

        # Optional Tier-1 aichat.fyi baked weight table tools (auto-loaded when available)
        if executor.aichat_tables_source is not None:
            r_cat = executor.execute_tool("aichat_weight_catalog", {"query": "action_catalog"})
            assert r_cat["in_weights"] is True and r_cat["count"] >= 100
            r_amm = executor.execute_tool(
                "aichat_quote_math",
                {"kind": "amm_cp", "params_json": {"reserve_in": 1_000_000, "reserve_out": 2_000_000, "amount_in": 10_000}},
            )
            assert r_amm["in_weights"] is True and r_amm["k_non_decreasing"] is True and r_amm["amount_out"] > 0

        print(
            f"[PASS] test_direct_weight_execution (backend={executor.backend}, "
            f"tools={len(executor.weight_tools)}, aichat_tables={executor.aichat_tables_source}, standalone parity=100%)"
        )

        # 5B. Full live HTTP proxy integration over ephemeral localhost ports
        mock_vllm = _MockUpstreamVLLM()
        proxy_cfg = ProxyConfig(
            upstream_url=mock_vllm.url,
            host="127.0.0.1",
            port=0,
            max_tool_rounds=4,
            inline_mid_thought=True,
        )
        proxy = ErgoVLLMProxyServer(proxy_cfg, executor)

        t_up = threading.Thread(target=mock_vllm.serve_forever, daemon=True)
        t_px = threading.Thread(target=proxy.serve_forever, daemon=True)
        t_up.start()
        t_px.start()

        try:
            # Health & /v1/models passthrough
            st, _, body = _http_request(proxy.bound_url, "GET", "/health")
            assert st == 200
            health = json.loads(body.decode("utf-8"))
            assert health["status"] == "ok"
            assert health["shard"] == shard_path.name
            assert {"sha256", "qwork_eval", "double_sha256", "merkle_step", "block_header_hash", "verify_pow"}.issubset(
                set(health["weight_tools"])
            )

            st, _, body = _http_request(proxy.bound_url, "GET", "/v1/models")
            assert st == 200
            models = json.loads(body.decode("utf-8"))
            assert models["data"][0]["id"] == "staccs/Ergo-mxfp8-Qwencoin"

            # Scenario A: Parallel sha256 + qwork_eval intercepted strictly in-weights (non-streaming)
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "messages": [{"role": "user", "content": "SCENARIO_PARALLEL_WEIGHTS"}],
                },
                extra_headers={"X-Qwencoin-Include-Trace": "1"},
            )
            assert st == 200
            assert hdrs.get("x-qwencoin-weight-calls") == "2"
            assert hdrs.get("x-qwencoin-tool-rounds") == "1"
            resp_a = json.loads(body.decode("utf-8"))
            msg_a = resp_a["choices"][0]["message"]
            assert resp_a["choices"][0]["finish_reason"] == "stop"
            assert "tool_calls" not in msg_a
            assert msg_a["reasoning_content"] == "Both weight circuits returned exact results."
            assert f"sha256={SHA256_ABC_HEX}" in msg_a["content"]
            assert f"powhash={GENESIS_POWHASH}" in msg_a["content"]
            assert f"display={GENESIS_POWHASH_DISPLAY}" in msg_a["content"]
            assert resp_a["usage"] == {"prompt_tokens": 40, "completion_tokens": 30, "total_tokens": 70}
            assert len(resp_a["x_qwencoin_trace"]) == 2
            assert resp_a["x_qwencoin_trace"][0]["result"]["in_weights"] is True
            assert resp_a["x_qwencoin_trace"][1]["result"]["in_weights"] is True

            # Scenario B: Fragmented 3-char SSE stream with seamless mid-stream weight-resident tool loop
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "stream": True,
                    "messages": [{"role": "user", "content": "SCENARIO_STREAM_WEIGHTS"}],
                },
            )
            assert st == 200
            assert "text/event-stream" in hdrs.get("content-type", "")
            sse_lines = [ln.strip() for ln in body.decode("utf-8").splitlines() if ln.strip().startswith("data:")]
            assert sse_lines[-1] == "data: [DONE]"
            s_reasoning: list[str] = []
            s_content: list[str] = []
            s_tool_calls: list[Any] = []
            s_finish: str | None = None
            for ln in sse_lines[:-1]:
                evt = json.loads(ln[5:].strip())
                c0 = evt["choices"][0]
                d0 = c0["delta"]
                if d0.get("reasoning_content"):
                    _assert_no_control_tokens(d0["reasoning_content"])
                    s_reasoning.append(d0["reasoning_content"])
                if d0.get("content"):
                    _assert_no_control_tokens(d0["content"])
                    s_content.append(d0["content"])
                if d0.get("tool_calls"):
                    s_tool_calls.extend(d0["tool_calls"])
                if c0.get("finish_reason") is not None:
                    s_finish = c0["finish_reason"]
            assert s_tool_calls == [], f"Weight tool call should have been intercepted silently, got {s_tool_calls}"
            assert "Streaming thought: hashing abc + genesis PoW." in "".join(s_reasoning)
            assert "Got both weight digests." in "".join(s_reasoning)
            assert "".join(s_content) == f"Final SHA-256: {SHA256_ABC_HEX} POW: {GENESIS_POWHASH}"
            assert s_finish == "stop"

            # Scenario B2: Upstream already streams structured delta.tool_calls (weight tool resolved in-weights)
            st, _, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "stream": True,
                    "messages": [{"role": "user", "content": "SCENARIO_STREAM_UPSTREAM_PARSED"}],
                },
            )
            assert st == 200
            b2_lines = [ln.strip() for ln in body.decode("utf-8").splitlines() if ln.strip().startswith("data:")]
            assert b2_lines[-1] == "data: [DONE]"
            b2_content = "".join(
                json.loads(ln[5:].strip())["choices"][0]["delta"].get("content", "")
                for ln in b2_lines[:-1]
            )
            b2_tcs = [
                tc
                for ln in b2_lines[:-1]
                for tc in (json.loads(ln[5:].strip())["choices"][0]["delta"].get("tool_calls") or [])
            ]
            assert b2_tcs == []
            assert b2_content == f"stream_parsed={SHA256_ABC_HEX}"

            # Scenario D1-stream: External tool passes through live in SSE streaming mode
            st, _, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "stream": True,
                    "messages": [{"role": "user", "content": "SCENARIO_EXTERNAL_ONLY"}],
                },
            )
            assert st == 200
            ext_lines = [ln.strip() for ln in body.decode("utf-8").splitlines() if ln.strip().startswith("data:")]
            ext_tcs = [
                tc
                for ln in ext_lines[:-1]
                for tc in (json.loads(ln[5:].strip())["choices"][0]["delta"].get("tool_calls") or [])
            ]
            ext_finish = [
                json.loads(ln[5:].strip())["choices"][0].get("finish_reason")
                for ln in ext_lines[:-1]
                if json.loads(ln[5:].strip())["choices"][0].get("finish_reason") is not None
            ]
            assert any(tc.get("function", {}).get("name") == "chain_status" for tc in ext_tcs)
            assert ext_finish == ["tool_calls"]

            # Scenario C: Upstream already parsed OpenAI `tool_calls`
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "messages": [{"role": "user", "content": "SCENARIO_UPSTREAM_PARSED"}],
                },
            )
            assert st == 200
            assert hdrs.get("x-qwencoin-weight-calls") == "1"
            resp_c = json.loads(body.decode("utf-8"))
            assert resp_c["choices"][0]["message"]["content"] == f"multiblock={SHA256_NIST_MULTIBLOCK_HEX}"

            # Scenario D1: Pure external tool passes through cleanly parsed
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "messages": [{"role": "user", "content": "SCENARIO_EXTERNAL_ONLY"}],
                },
            )
            assert st == 200
            assert hdrs.get("x-qwencoin-weight-calls") == "0"
            resp_d1 = json.loads(body.decode("utf-8"))
            assert resp_d1["choices"][0]["finish_reason"] == "tool_calls"
            assert resp_d1["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "chain_status"

            # Scenario D2: Mixed turn preserves 1:1 tool_call_id protocol + precomputes weight result
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/chat/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "messages": [{"role": "user", "content": "SCENARIO_MIXED_TURN"}],
                },
            )
            assert st == 200
            resp_d2 = json.loads(body.decode("utf-8"))
            tcs_d2 = resp_d2["choices"][0]["message"]["tool_calls"]
            assert [tc["function"]["name"] for tc in tcs_d2] == ["sha256", "chain_status"]
            sha_id = tcs_d2[0]["id"]
            assert resp_d2["x_qwencoin_weight_results"][sha_id]["digest"] == SHA256_ABC_HEX

            # Scenario E: Raw /v1/completions CodeExecutor<ctrl0>...<ctrl100> injection loop
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "prompt": "User<ctrl0>Hash abc<ctrl100>\nAssistant<ctrl0><ctrl1>",
                },
            )
            assert st == 200
            assert hdrs.get("x-qwencoin-weight-calls") == "1"
            resp_e = json.loads(body.decode("utf-8"))
            assert f"Raw completion digest={SHA256_ABC_HEX}" in resp_e["choices"][0]["text"]

            # Scenario F: Raw /v1/completions inline mid-thought <ctrl5>...<ctrl6> verify_pow injection
            st, hdrs, body = _http_request(
                proxy.bound_url,
                "POST",
                "/v1/completions",
                payload={
                    "model": "staccs/Ergo-mxfp8-Qwencoin",
                    "prompt": "User<ctrl0>SCENARIO_INLINE_MID_THOUGHT<ctrl100>\nAssistant<ctrl0><ctrl1>",
                },
            )
            assert st == 200
            assert hdrs.get("x-qwencoin-weight-calls") == "1"
            resp_f = json.loads(body.decode("utf-8"))
            assert "Genesis PoW verified mid-thought: valid=true" in resp_f["choices"][0]["text"]

            print(
                "[PASS] test_live_proxy_end_to_end (sync + SSE stream + upstream-parsed + mixed "
                "+ /v1/completions + inline mid-thought)"
            )
        finally:
            proxy.shutdown()
            proxy.server_close()
            mock_vllm.shutdown()
            mock_vllm.server_close()
    finally:
        executor.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run vllm-ergo-plugin test suite.")
    parser.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Optional explicit path to model-qwencoin-circuits.safetensors",
    )
    args = parser.parse_args(argv)
    shard = discover_circuits_shard(args.shard)

    test_static_hygiene_and_zero_hashlib()
    test_non_streaming_parsing()
    test_streaming_chunk_by_chunk()
    test_malformed_json_recovery()
    test_live_weights_and_proxy_end_to_end(shard)

    print(f"ALL_VLLM_ERGO_PLUGIN_TESTS_PASS (shard={shard.name})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
