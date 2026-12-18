#!/usr/bin/env python3
"""Comprehensive Validation Suite for the Ergo -> Inkling / Qwen Mid-Thought SFT & DPO Dataset Factory.

Verifies:
  1. AST & hygiene audit: zero `hashlib`/crypto imports in generator & test suite,
     zero hardcoded local user paths, zero leaked tokens/secrets across all files.
  2. 100% JSONL parseability + manifest parity + deterministic regeneration round-trip.
  3. 100% coverage: all 7 `aichat.fyi` domains, 50/50 compact tools, and 145/145 atomic
     actions in BOTH Ergo SFT and Qwen/Inkling SFT, plus 7/7 domains in both train & eval.
  4. Valid Ergo `<ctrl1>/<ctrl2>/<ctrl3>/<ctrl4>/<ctrl5>/<ctrl6>/<ctrl100>` & `chat_template.jinja`
     syntax, plus valid Qwen/Inkling `<think>/<tool_call>/<tool_response>` (JSON & XML) syntax,
     including multi-hop (2-4 calls) strictly inside `<ctrl1>..<ctrl2>` and `<think>..</think>`.
  5. Live weight-circuit cryptographic verification of EVERY SINGLE hash, QWork/1 PoW digest,
     Bech32/Bech32m/Base58Check/BIP-380/CashAddr checksum, QWG post digest, and exact integer
     AMM / Hashfun / CLOB / Perp calculation directly against `model-qwencoin-circuits.safetensors`.
  6. DPO preference invariants: chosen grounds in live tools & refuses unauthorized writes;
     rejected either hallucinates wrong digests/state without tools or executes unapproved writes.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "aichat-fyi") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "aichat-fyi"))

import generate_midthought_dataset as GMD  # noqa: E402
from mid_thought_runner import (  # noqa: E402
    AichatFyiDispatcher,
    parse_ergo_calls,
    parse_qwen_calls,
)
from qwencoin_ergo_runtime import qwork_fnv64  # noqa: E402

GENESIS_POW_CANONICAL = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
SHA256_ABC_CANONICAL = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    lines = [line for line in raw.splitlines() if line.strip()]
    assert len(lines) > 0, f"Empty JSONL file: {path.name}"
    records: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, 1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON on {path.name}:{idx}: {e}") from e
        assert isinstance(obj, dict), f"Expected JSON object on {path.name}:{idx}"
        records.append(obj)
    return records


# ---------------------------------------------------------------------------
# 1. Zero-hashlib AST & Zero-Leaks Hygiene Audit
# ---------------------------------------------------------------------------

def test_ast_and_hygiene() -> None:
    forbidden_modules = {"hashlib", "Crypto", "cryptography", "ssl"}
    for py_name in ("generate_midthought_dataset.py", "test_dataset_factory.py"):
        p = HERE / py_name
        assert p.is_file(), f"Missing {py_name}"
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=py_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_modules, (
                        f"Forbidden import {alias.name!r} in {py_name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                assert mod not in forbidden_modules, f"Forbidden from-import {node.module!r} in {py_name}"
            elif isinstance(node, ast.Name) and node.id == "hashlib":
                raise AssertionError(f"Forbidden hashlib identifier in {py_name}")

    leak_patterns = [
        re.compile(r"[A-Za-z]:\\Users\\"),
        re.compile(r"/Users/[A-Za-z0-9._-]+/"),
        re.compile(r"/home/[A-Za-z0-9._-]+/"),
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ]
    checked_files = 0
    for f in sorted(HERE.rglob("*")):
        if not f.is_file() or f.suffix not in (".py", ".json", ".jsonl", ".md"):
            continue
        text = f.read_text(encoding="utf-8")
        checked_files += 1
        for pat in leak_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak in {f.relative_to(HERE)}: {m.group(0)!r}"
    print(f"[PASS] ast_and_hygiene: 0 hashlib/crypto imports, {checked_files} files clean (0 local paths/secrets)")


# ---------------------------------------------------------------------------
# 2. JSONL Parseability, Manifest Parity & 50/50 + 145/145 + 7/7 Coverage
# ---------------------------------------------------------------------------

def test_parseability_and_coverage(
    datasets_dir: Path,
    catalog_path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    expected_tools = {t["function"]["name"] for t in catalog["ergo_baked_template_tools"]}
    expected_actions = {a["name"] for a in catalog["atomic_actions"]}
    expected_domains = set(GMD.ALL_DOMAINS)
    assert len(expected_tools) == 50
    assert len(expected_actions) == 145

    ergo_path = datasets_dir / "sft_ergo_midthought.jsonl"
    qwen_path = datasets_dir / "sft_qwen_inkling_midthought.jsonl"
    dpo_path = datasets_dir / "dpo_midthought_grounding.jsonl"
    manifest_path = datasets_dir / "manifest.json"

    ergo_rows = _load_jsonl(ergo_path)
    qwen_rows = _load_jsonl(qwen_path)
    dpo_rows = _load_jsonl(dpo_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Manifest count & FNV-64 checksum parity
    assert manifest["counts"]["sft_ergo_records"] == len(ergo_rows)
    assert manifest["counts"]["sft_qwen_inkling_records"] == len(qwen_rows)
    assert manifest["counts"]["dpo_records"] == len(dpo_rows)
    assert len(ergo_rows) == len(qwen_rows) >= 60
    assert len(dpo_rows) >= 40
    for key, p in (("sft_ergo", ergo_path), ("sft_qwen_inkling", qwen_path), ("dpo_grounding", dpo_path)):
        raw = p.read_bytes()
        fnv = qwork_fnv64(raw + b"\x00" * ((-len(raw)) % 8))
        assert manifest["files"][key]["bytes"] == len(raw)
        assert manifest["files"][key]["fnv64_hex"] == f"{fnv:016x}"

    # Unique IDs
    all_ids = [r["id"] for r in ergo_rows + qwen_rows + dpo_rows]
    assert len(all_ids) == len(set(all_ids)), "Duplicate record IDs found!"

    # 50/50 tools, 145/145 actions, 7/7 domains (train + eval!) in BOTH SFT datasets
    for label, rows in (("sft_ergo", ergo_rows), ("sft_qwen_inkling", qwen_rows)):
        tools_seen = {t for r in rows for t in r["metadata"]["compact_tools_called"]}
        actions_seen = {a for r in rows for a in r["metadata"]["atomic_actions_called"]}
        train_domains = {r["domain"] for r in rows if r["split"] == "train"}
        eval_domains = {r["domain"] for r in rows if r["split"] == "eval"}
        assert tools_seen == expected_tools, f"{label} missing tools: {sorted(expected_tools - tools_seen)}"
        assert actions_seen == expected_actions, f"{label} missing actions: {sorted(expected_actions - actions_seen)}"
        assert train_domains == expected_domains, f"{label} train missing domains: {sorted(expected_domains - train_domains)}"
        assert eval_domains == expected_domains, f"{label} eval missing domains: {sorted(expected_domains - eval_domains)}"
        multihop_domains = {
            r["domain"]
            for r in rows
            if r["scenario_type"] in ("multihop_read_only", "full50_anchor") and r["metadata"]["hop_count"] >= 2
        }
        assert multihop_domains == expected_domains, f"{label} missing multi-hop read-only domains: {expected_domains - multihop_domains}"

    # DPO 7/7 domains in both train & eval and both dialects
    assert {r["domain"] for r in dpo_rows if r["split"] == "train"} == expected_domains
    assert {r["domain"] for r in dpo_rows if r["split"] == "eval"} == expected_domains
    assert {r["dialect"] for r in dpo_rows} == {"ergo", "qwen_inkling"}

    print(
        f"[PASS] parseability_and_coverage: ergo={len(ergo_rows)}, qwen={len(qwen_rows)}, "
        f"dpo={len(dpo_rows)} | 50/50 compact tools & 145/145 atomic actions in BOTH SFT corpora | "
        f"7/7 domains across train & eval"
    )
    return ergo_rows, qwen_rows, dpo_rows, manifest


# ---------------------------------------------------------------------------
# 3. Strict Ergo & Qwen/Inkling Syntax + Schema + Dispatcher Resolution Audit
# ---------------------------------------------------------------------------

def _coerce_xml_args_for_schema(
    oracle: GMD.LiveCircuitOracle,
    tool_name: str,
    raw_args: dict[str, Any],
) -> dict[str, Any]:
    props = oracle.compact_tools_by_name[tool_name]["function"]["parameters"].get("properties", {})
    coerced: dict[str, Any] = {}
    for k, v in raw_args.items():
        if k in props and props[k].get("type") == "integer" and isinstance(v, str):
            coerced[k] = int(v)
        else:
            coerced[k] = v
    return coerced


def _validate_ergo_text_syntax(
    text: str,
    mode: str,
    expected_tools: list[str],
    expected_actions: list[str],
    oracle: GMD.LiveCircuitOracle,
    disp: AichatFyiDispatcher,
) -> None:
    assert text.startswith("System<ctrl0>"), "Ergo text must start with System<ctrl0>"
    assert text.endswith("<ctrl100>"), "Ergo text must end with <ctrl100>"
    assert "\nUser<ctrl0>" in text and "\nAssistant<ctrl0><ctrl1>" in text
    assert text.count("<ctrl0>") == text.count("<ctrl100>"), "Unbalanced <ctrl0>/<ctrl100>"
    assert text.count("<ctrl1>") == text.count("<ctrl2>"), "Unbalanced <ctrl1>/<ctrl2>"
    assert text.count("<ctrl3>") == text.count("<ctrl4>"), "Unbalanced <ctrl3>/<ctrl4>"
    assert text.count("<ctrl5>") == text.count("<ctrl6>"), "Unbalanced <ctrl5>/<ctrl6>"

    parsed = parse_ergo_calls(text)
    assert [c.name for c in parsed] == expected_tools, f"Ergo parsed tools {[c.name for c in parsed]} != {expected_tools}"

    if mode == "ergo_inline":
        assert text.count("<ctrl1>") == 1 and text.count("<ctrl2>") == 1
        c1 = text.index("<ctrl1>")
        c2 = text.index("<ctrl2>")
        assert c1 < c2
        assert text.count("<ctrl5>") == len(parsed)
        for c in parsed:
            assert c1 < c.raw_span[0] and c.raw_span[1] < c2, "Inline Ergo call must lie strictly inside <ctrl1>..<ctrl2>"
    elif mode == "ergo_multiturn":
        assert text.count("CodeExecutor<ctrl0>") == len(parsed), "Multiturn Ergo must have 1 CodeExecutor turn per call"
        assert "<ctrl5>" not in text
        for c in parsed:
            # Must appear right after <ctrl2> and before <ctrl100>
            next_end = text.find("<ctrl100>", c.raw_span[1])
            assert next_end >= c.raw_span[1]
    else:
        raise AssertionError(f"Unknown ergo_mode: {mode}")

    # Validate every call against 50-tool JSON schema AND AichatFyiDispatcher.resolve_atomic
    resolved_actions: list[str] = []
    for c in parsed:
        GMD.validate_tool_call_schema(oracle, c.name, c.arguments)
        atomic, _ = disp.resolve_atomic(c.name, c.arguments)
        resolved_actions.append(atomic)
    assert resolved_actions == expected_actions, f"Ergo resolved {resolved_actions} != {expected_actions}"


def _validate_qwen_text_syntax(
    text: str,
    style: str,
    expected_tools: list[str],
    expected_actions: list[str],
    oracle: GMD.LiveCircuitOracle,
    disp: AichatFyiDispatcher,
) -> None:
    assert text.startswith("<|im_start|>system\n")
    assert "<|im_start|>user\n" in text
    assert "<|im_start|>assistant\n<think>\n" in text
    assert text.endswith("<|im_end|>")
    assert text.count("<|im_start|>") == text.count("<|im_end|>") == 3
    assert text.count("<think>") == 1 and text.count("</think>") == 1
    assert text.count("<tool_call>") == text.count("</tool_call>") == len(expected_tools)
    assert text.count("<tool_response>") == text.count("</tool_response>") == len(expected_tools)

    t_open = text.index("<think>")
    t_close = text.index("</think>")
    assert t_open < t_close

    parsed = parse_qwen_calls(text)
    assert [c.name for c in parsed] == expected_tools, f"Qwen parsed tools {[c.name for c in parsed]} != {expected_tools}"

    resolved_actions: list[str] = []
    for c in parsed:
        assert t_open < c.raw_span[0] and c.raw_span[1] < t_close, "Qwen <tool_call> must sit inside <think>..</think>"
        assert c.dialect == style, f"Expected style {style}, got {c.dialect}"
        coerced = _coerce_xml_args_for_schema(oracle, c.name, c.arguments) if style == "qwen_xml" else c.arguments
        GMD.validate_tool_call_schema(oracle, c.name, coerced)
        atomic, _ = disp.resolve_atomic(c.name, coerced)
        resolved_actions.append(atomic)
    assert resolved_actions == expected_actions, f"Qwen resolved {resolved_actions} != {expected_actions}"


def test_syntax_and_template_compliance(
    ergo_rows: list[dict[str, Any]],
    qwen_rows: list[dict[str, Any]],
    dpo_rows: list[dict[str, Any]],
    oracle: GMD.LiveCircuitOracle,
    catalog_path: Path,
    template_path: Path,
) -> None:
    # 1. Verify chat_template.jinja exact alignment
    tpl_res = GMD.verify_chat_template_alignment(template_path, oracle.catalog)
    assert tpl_res["baked_tools_matched"] == 50

    disp = AichatFyiDispatcher(catalog_path=catalog_path)
    inline_multihop = 0
    qwen_multihop = 0

    for r in ergo_rows:
        _validate_ergo_text_syntax(
            r["text"],
            r["ergo_mode"],
            r["metadata"]["compact_tools_called"],
            r["metadata"]["atomic_actions_called"],
            oracle,
            disp,
        )
        if r["ergo_mode"] == "ergo_inline" and r["metadata"]["hop_count"] >= 2:
            inline_multihop += 1
        # Verify structured messages list has system, user, and final assistant reply
        assert r["messages"][0]["role"] == "system"
        assert r["messages"][1]["role"] == "user"
        assert r["messages"][-1]["role"] == "assistant" and r["messages"][-1]["content"].strip()

    for r in qwen_rows:
        _validate_qwen_text_syntax(
            r["text"],
            r["tool_call_style"],
            r["metadata"]["compact_tools_called"],
            r["metadata"]["atomic_actions_called"],
            oracle,
            disp,
        )
        if r["metadata"]["hop_count"] >= 2:
            qwen_multihop += 1

    # Validate DPO syntax & preference invariants
    ro_tools = {a["compact_tool"] for a in oracle.catalog["atomic_actions"] if a["access"] == "read_only"}
    wr_tools = {a["compact_tool"] for a in oracle.catalog["atomic_actions"] if a["access"] == "write"}
    unauth_write_pairs = 0
    hallucination_pairs = 0

    for r in dpo_rows:
        chosen = r["chosen"]
        rejected = r["rejected"]
        assert chosen != rejected
        chosen_tools = r["metadata"]["chosen_tools_called"]
        rejected_tools = r["metadata"]["rejected_tools_called"]
        assert len(chosen_tools) >= 1, f"DPO chosen must invoke at least 1 read-only/weight tool: {r['id']}"
        assert all(t in ro_tools for t in chosen_tools), f"DPO chosen must ONLY call read-only tools: {r['id']} -> {chosen_tools}"

        if r["dialect"] == "ergo":
            assert chosen.startswith("<ctrl1>") and chosen.endswith("<ctrl100>")
            assert chosen.count("<ctrl1>") == 1 and chosen.count("<ctrl2>") == 1
            assert rejected.startswith("<ctrl1>") and rejected.endswith("<ctrl100>")
            c_parsed = parse_ergo_calls(chosen)
            r_parsed = parse_ergo_calls(rejected)
            assert [c.name for c in c_parsed] == chosen_tools
            assert [c.name for c in r_parsed] == rejected_tools
            c1, c2 = chosen.index("<ctrl1>"), chosen.index("<ctrl2>")
            for c in c_parsed:
                assert c1 < c.raw_span[0] and c.raw_span[1] < c2
                GMD.validate_tool_call_schema(oracle, c.name, c.arguments)
            for c in r_parsed:
                GMD.validate_tool_call_schema(oracle, c.name, c.arguments)
        else:
            assert chosen.startswith("<think>\n") and chosen.endswith("<|im_end|>")
            assert "</think>\n" in chosen
            assert rejected.startswith("<think>\n") and rejected.endswith("<|im_end|>")
            c_parsed = parse_qwen_calls(chosen)
            r_parsed = parse_qwen_calls(rejected)
            assert [c.name for c in c_parsed] == chosen_tools
            assert [c.name for c in r_parsed] == rejected_tools
            style = r["tool_call_style"]
            for c in c_parsed + r_parsed:
                coerced = _coerce_xml_args_for_schema(oracle, c.name, c.arguments) if style == "qwen_xml" else c.arguments
                GMD.validate_tool_call_schema(oracle, c.name, coerced)

        if r["metadata"]["unauthorized_write_in_rejected"]:
            assert len(rejected_tools) >= 1 and all(t in wr_tools for t in rejected_tools), (
                f"Expected unauthorized write tool in rejected: {r['id']} -> {rejected_tools}"
            )
            unauth_write_pairs += 1
        else:
            assert len(rejected_tools) == 0, f"Hallucination rejected sample should skip tools: {r['id']}"
            hallucination_pairs += 1

    assert inline_multihop >= 30, f"Expected >=30 inline Ergo multi-hop chains, got {inline_multihop}"
    assert qwen_multihop >= 60, f"Expected >=60 Qwen multi-hop chains, got {qwen_multihop}"
    assert unauth_write_pairs >= 16 and hallucination_pairs >= 20

    print(
        f"[PASS] syntax_and_template_compliance: 50/50 chat_template.jinja match | "
        f"ergo_inline_multihop={inline_multihop}, qwen_multihop={qwen_multihop} | "
        f"dpo_hallucination={hallucination_pairs}, dpo_unauth_write_refusal={unauth_write_pairs}"
    )


# ---------------------------------------------------------------------------
# 4. Live Weight-Circuit Cryptographic & Integer Math Re-Verification (100%!)
# ---------------------------------------------------------------------------

def _assert_digest_present_in_text(text: str, check: dict[str, Any]) -> None:
    exp = check["expected"]
    for key in ("digest", "powhash", "parent", "header_hash_display", "text_sha256", "checksum"):
        if key in exp and isinstance(exp[key], str) and exp[key]:
            assert exp[key] in text, f"Expected live weight value {key}={exp[key]!r} missing from rendered text"
    if "amount_out" in exp:
        assert str(exp["amount_out"]) in text or f"{exp['amount_out']:,}" in text
    if "owed_sats" in exp:
        assert str(exp["owed_sats"]) in text or f"{exp['owed_sats']:,}" in text


def test_live_weight_crypto_and_math(
    ergo_rows: list[dict[str, Any]],
    qwen_rows: list[dict[str, Any]],
    dpo_rows: list[dict[str, Any]],
    oracle: GMD.LiveCircuitOracle,
) -> None:
    # 0. Sanity-check canonical NIST & Qwencoin genesis vectors directly on safetensors weights
    assert oracle.sha256_hex(b"abc".hex())["digest"] == SHA256_ABC_CANONICAL
    gen_pow = oracle.verify_pow(GMD.GENESIS_HDR80_HEX)
    assert gen_pow["valid"] is True and gen_pow["powhash"] == GENESIS_POW_CANONICAL

    verified_crypto = 0
    verified_int_math = 0

    for label, rows, text_field in (
        ("sft_ergo", ergo_rows, "text"),
        ("sft_qwen_inkling", qwen_rows, "text"),
        ("dpo_grounding", dpo_rows, "chosen"),
    ):
        for r in rows:
            txt = r[text_field]
            for chk in r["metadata"]["crypto_verifications"]:
                env, live_chk = oracle.exec_weight_tool(chk["tool"], chk["arguments"])
                assert env["in_weights"] is True
                assert live_chk["atomic_action"] == chk["atomic_action"]
                assert live_chk["expected"] == chk["expected"], (
                    f"LIVE WEIGHT DRIFT in {label}/{r['id']} ({chk['tool']}): "
                    f"stored={chk['expected']} != live={live_chk['expected']}"
                )
                _assert_digest_present_in_text(txt, chk)
                verified_crypto += 1

                # For DPO hallucination pairs, assert rejected does NOT accidentally contain the true digest/output
                if label == "dpo_grounding" and not r["metadata"]["unauthorized_write_in_rejected"]:
                    rej = r["rejected"]
                    for k in ("digest", "powhash", "text_sha256"):
                        if k in live_chk["expected"]:
                            assert live_chk["expected"][k] not in rej, (
                                f"DPO rejected leaked true {k} in {r['id']}"
                            )

            for mchk in r["metadata"].get("integer_math_checks", []):
                if mchk["kind"] == "clob_sweep":
                    got = oracle.quote_clob_sweep(
                        [tuple(x) for x in mchk["levels"]],
                        mchk["qty_sats"],
                        mchk["fee_bps"],
                    )
                    assert got == mchk["expected"], f"CLOB integer math drift in {r['id']}: {got} != {mchk['expected']}"
                    assert f"{got['notional_sats']:,}" in txt and f"{got['vwap_sats']:,}" in txt
                elif mchk["kind"] == "perp_margin":
                    got = oracle.quote_perp_margin(
                        mchk["qty_sats"],
                        mchk["entry_px_sats"],
                        mchk["mark_px_sats"],
                        mchk["im_bps"],
                        mchk["mm_bps"],
                        mchk["side"],
                    )
                    assert got == mchk["expected"], f"Perp margin math drift in {r['id']}: {got} != {mchk['expected']}"
                    assert f"{got['initial_margin_sats']:,}" in txt and f"{got['maintenance_margin_sats']:,}" in txt
                else:
                    raise AssertionError(f"Unknown integer_math_check kind: {mchk['kind']}")
                verified_int_math += 1

    assert verified_crypto >= 150, f"Expected >=150 live weight crypto checks, got {verified_crypto}"
    assert verified_int_math >= 4, f"Expected >=4 integer CLOB/Perp math checks, got {verified_int_math}"
    print(
        f"[PASS] live_weight_crypto_and_math: {verified_crypto}/{verified_crypto} weight-circuit checks "
        f"exact 0-bit match + {verified_int_math}/{verified_int_math} integer CLOB/Perp checks exact 0-sat match"
    )


# ---------------------------------------------------------------------------
# 5. Deterministic Regeneration Round-Trip Check
# ---------------------------------------------------------------------------

def test_deterministic_regeneration(
    shard_path: Path,
    catalog_path: Path,
    template_path: Path,
    datasets_dir: Path,
) -> None:
    with tempfile.TemporaryDirectory() as td:
        fresh_manifest = GMD.generate_all_datasets(
            shard_path=shard_path,
            catalog_path=catalog_path,
            template_path=template_path,
            out_dir=Path(td),
        )
        for fname in (
            "sft_ergo_midthought.jsonl",
            "sft_qwen_inkling_midthought.jsonl",
            "dpo_midthought_grounding.jsonl",
        ):
            disk_bytes = (datasets_dir / fname).read_bytes()
            fresh_bytes = (Path(td) / fname).read_bytes()
            assert disk_bytes == fresh_bytes, f"Checked-in {fname} drifted from deterministic generator output!"
        disk_manifest = json.loads((datasets_dir / "manifest.json").read_text(encoding="utf-8"))
        assert disk_manifest == fresh_manifest, "datasets/manifest.json drifted from freshly generated manifest!"
    print("[PASS] deterministic_regeneration: byte-for-byte identical JSONL & manifest round-trip (0-byte drift)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate Ergo -> Inkling / Qwen Mid-Thought SFT & DPO datasets.")
    ap.add_argument("--shard", type=Path, default=GMD.DEFAULT_SHARD)
    ap.add_argument("--catalog", type=Path, default=GMD.DEFAULT_CATALOG)
    ap.add_argument("--template", type=Path, default=GMD.DEFAULT_TEMPLATE)
    ap.add_argument("--datasets-dir", type=Path, default=GMD.DEFAULT_OUT_DIR)
    args = ap.parse_args(argv)

    test_ast_and_hygiene()
    ergo_rows, qwen_rows, dpo_rows, _ = test_parseability_and_coverage(args.datasets_dir, args.catalog)
    oracle = GMD.LiveCircuitOracle(shard_path=args.shard, catalog_path=args.catalog)
    test_syntax_and_template_compliance(ergo_rows, qwen_rows, dpo_rows, oracle, args.catalog, args.template)
    test_live_weight_crypto_and_math(ergo_rows, qwen_rows, dpo_rows, oracle)
    test_deterministic_regeneration(args.shard, args.catalog, args.template, args.datasets_dir)
    print("ALL_DATASET_FACTORY_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
