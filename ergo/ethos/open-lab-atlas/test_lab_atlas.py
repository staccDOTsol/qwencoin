#!/usr/bin/env python3
"""Verification suite for the Unified Open-Source Post-Memecoin Lab Atlas.

Pure Python standard library (`python -B test_lab_atlas.py`).
Checks:
  1. Valid JSON & strict schema/receipt parity across all 4 pillars, 15 live
     models (6 AI labs), Lean 4 proofs, unmerged proposal labels, and non-claims.
  2. 2-sentence plain-English lead present on every pillar and major component.
  3. Balanced HTML5 tag nesting, zero external CDNs, zero unsafe DOM sinks
     (no innerHTML/outerHTML/document.write/eval), and exact embedded JSON parity.
  4. Inline JavaScript syntax check (`node --check` when available + delimiter balance).
  5. Anti-hype / financial-promotion scan & candor disclosure presence.
  6. Strict OPSEC, secret, and local-path leak scan across all files in directory.
  7. Markdown structural integrity (`OPEN-LAB-ATLAS.md` and `README.md`).
  8. Deterministic byte-for-byte regeneration proof (`generate_lab_atlas.py` x2 + `--check`).
  9. Clean `py_compile` (in temp dir) and zero `__pycache__` / `.pyc` artifacts.
"""
from __future__ import annotations

import json
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
GEN_SCRIPT = HERE / "generate_lab_atlas.py"
JSON_FILE = HERE / "open-lab-atlas.json"
MD_FILE = HERE / "OPEN-LAB-ATLAS.md"
HTML_FILE = HERE / "index.html"
README_FILE = HERE / "README.md"

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"

VOID_HTML_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

EXTERNAL_CDN_PATTERNS = [
    re.compile(r"<script[^>]+src\s*=\s*['\"]https?://", re.IGNORECASE),
    re.compile(r"<link[^>]+href\s*=\s*['\"]https?://", re.IGNORECASE),
    re.compile(r"@import\s+url\s*\(\s*['\"]?https?://", re.IGNORECASE),
    re.compile(r"cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com", re.IGNORECASE),
]

UNSAFE_DOM_PATTERNS = [
    re.compile(r"\b" + "inner" + "HTML\b"),
    re.compile(r"\b" + "outer" + "HTML\b"),
    re.compile(r"\b" + "insertAdjacent" + "HTML\b"),
    re.compile(r"\bdocument\." + r"write\s*\("),
    re.compile(r"\b" + r"eval\s*\("),
]


def _build_secret_and_path_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build local-path and secret regexes without embedding literal paths."""
    return [
        ("windows_user_path", re.compile(r"[A-Za-z]:\\" + "Users" + r"\\", re.IGNORECASE)),
        ("windows_fwd_user_path", re.compile(r"[A-Za-z]:/" + "Users" + r"/", re.IGNORECASE)),
        ("macos_user_path", re.compile(r"/" + "Users" + r"/[A-Za-z0-9._-]+/")),
        ("linux_home_path", re.compile(r"/" + "home" + r"/[A-Za-z0-9._-]+/")),
        ("hf_token", re.compile(r"\b" + "hf_" + r"[A-Za-z0-9]{20,}\b")),
        ("gh_token", re.compile(r"\b" + "ghp_" + r"[A-Za-z0-9]{20,}\b")),
        ("sk_token", re.compile(r"\b" + "sk-" + r"[A-Za-z0-9]{20,}\b")),
        ("aws_key", re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b")),
        ("private_key_pem", re.compile(r"BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY")),
    ]


def _build_hype_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Construct financial-promotion / hype detection patterns cleanly."""
    pairs = [
        ("floor_only_up", ("floor only", r"\s+goes\s+up")),
        ("up_only_slogan", ("up-", "only")),
        ("paying_holders", ("paying their", r"\s+holders")),
        ("guaranteed_return", ("guaranteed", r"\s+(?:return|returns|yield|profit|gains|apr|apy)")),
        ("apr_apy_promise", (r"\b\d+(?:\.\d+)?%\s*", "(?:apr|apy)")),
        ("buy_now_cta", (r"\b" + "buy", r"\s+now\b")),
        ("moon_hype", (r"\bto\s+the\s+", "moon\b")),
        ("anti_rug_guarantee", ("anti-rug", r"\s+guarantee")),
        ("number_go_up", ("number", r"\s+go\s+up")),
    ]
    return [(name, re.compile(a + b, re.IGNORECASE)) for name, (a, b) in pairs]


def _build_private_opsec_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Construct private-leak OPSEC detection patterns cleanly."""
    pairs = [
        ("opsec_p1", ("private", r"\s+call")),
        ("opsec_p2", ("film", "maker")),
        ("opsec_p3", ("docu", "mentary")),
        ("opsec_p4", (r"personal\s+legal", r"\s+filing")),
        ("opsec_p5", ("confidential", r"\s+regulator")),
        ("opsec_p6", ("private", r"\s+repo")),
        ("opsec_p7", ("sub", "poena")),
    ]
    return [(name, re.compile(a + b, re.IGNORECASE)) for name, (a, b) in pairs]


class StrictHtmlValidator(HTMLParser):
    """Validates strict HTML5 tag nesting and captures inline <script> blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int]] = []
        self.errors: list[str] = []
        self.ids: set[str] = set()
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self._in_script = False
        self._cur_attrs: dict[str, str | None] = {}
        self._cur_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = dict(attrs)
        if attr_map.get("id"):
            self.ids.add(str(attr_map["id"]))
        if t == "script":
            self._in_script = True
            self._cur_attrs = attr_map
            self._cur_buf = []
        if t not in VOID_HTML_TAGS:
            self.stack.append((t, self.getpos()[0]))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if attr_map.get("id"):
            self.ids.add(str(attr_map["id"]))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_script:
            self.scripts.append((self._cur_attrs, "".join(self._cur_buf)))
            self._in_script = False
            self._cur_attrs = {}
            self._cur_buf = []
        if t in VOID_HTML_TAGS:
            return
        if not self.stack:
            self.errors.append(f"Unexpected closing </{t}> at line {self.getpos()[0]}")
            return
        open_tag, open_line = self.stack.pop()
        if open_tag != t:
            self.errors.append(
                f"Mismatched </{t}> at line {self.getpos()[0]} "
                f"(expected </{open_tag}> opened at line {open_line})"
            )

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._cur_buf.append(data)


def count_sentences(text: str) -> int:
    """Count plain-English sentences without splitting on decimals or domains."""
    parts = [p.strip() for p in re.split(r"[.!?](?:\s+|$)", text.strip()) if p.strip()]
    return len(parts)


def check_js_delimiters(js_code: str) -> None:
    """Verify balanced {}, [], () outside string literals and comments."""
    stack: list[str] = []
    pairs = {"}": "{", "]": "[", ")": "("}
    i = 0
    n = len(js_code)
    in_str: str | None = None
    while i < n:
        ch = js_code[i]
        nxt = js_code[i + 1] if i + 1 < n else ""
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            nl = js_code.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = js_code.find("*/", i + 2)
            assert end != -1, "Unterminated JS block comment"
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch in "{[(":
            stack.append(ch)
        elif ch in "}])":
            assert stack and stack[-1] == pairs[ch], f"Unmatched JS delimiter '{ch}' at offset {i}"
            stack.pop()
        i += 1
    assert in_str is None, "Unterminated JS string literal"
    assert not stack, f"Unclosed JS delimiters remaining: {stack}"


def test_json_schema_and_receipts() -> dict[str, Any]:
    assert JSON_FILE.exists(), f"Missing {JSON_FILE.name}"
    data = json.loads(JSON_FILE.read_text(encoding="utf-8"))

    # Candor banner checks
    banner = data["candor_banner"]
    assert "NOT AN INVESTMENT" in banner["badge"].upper()
    assert "experimental" in banner["plain_english"].lower()
    assert "not an investment" in banner["plain_english"].lower()

    # Canonical receipts
    cr = data["canonical_receipts"]
    assert cr["circuits_shard_sha256"] == EXPECTED_SHARD_SHA256
    assert cr["circuits_shard_bytes"] == 529_619_912
    assert cr["qwork_bin_sha256"] == EXPECTED_QWORK_SHA256

    # 15 live models across 6 AI labs
    models = data["universal_models"]
    assert len(models) == 15, f"Expected 15 models, got {len(models)}"
    labs = {m["lab"] for m in models}
    assert labs == {"Amazon FMR", "Inkling", "Qwen", "DeepSeek", "GLM", "OpenAI"}, f"Unexpected labs: {labs}"
    for m in models:
        assert m["circuits_shard_sha256"] == EXPECTED_SHARD_SHA256
        assert m["url"].startswith("https://huggingface.co/staccs/")

    # 4 pillars + 2-sentence plain-English leads
    pillars = data["pillars"]
    assert len(pillars) == 4, f"Expected 4 pillars, got {len(pillars)}"
    pillar_ids = [p["id"] for p in pillars]
    assert pillar_ids == [
        "pillar-1-local-ai",
        "pillar-2-conservation-math",
        "pillar-3-forensics-bots",
        "pillar-4-sovereign-identity",
    ]
    valid_statuses = set(data["status_definitions"].keys())
    comp_map: dict[str, dict[str, Any]] = {}
    for p in pillars:
        sc = count_sentences(p["plain_english_summary"])
        assert sc == 2, f"Pillar {p['id']} plain_english_summary must be 2 sentences, got {sc}"
        for c in p["components"]:
            assert c["status"] in valid_statuses, f"Invalid status {c['status']} on {c['id']}"
            csc = count_sentences(c["plain_english"])
            assert csc == 2, f"Component {c['id']} plain_english must be 2 sentences, got {csc}"
            assert len(c["receipts"]) >= 2, f"Component {c['id']} missing receipts"
            comp_map[c["id"]] = c

    # Key Pillar 1-4 factual invariants
    raw_json = JSON_FILE.read_text(encoding="utf-8")
    for must_have in [
        "staccs/qwencoin-universal-models",
        "model-qwencoin-circuits.safetensors",
        "55.55x",
        "FULL_E2E_UAT_PASS",
        "145/145",
        "qwencoin-circuit-inspector",
        "qwencoin-aichat-midthought-sft-dpo",
        "gfx1151",
        "OpenZoo",
        "x402",
        "leCore",
        "3 merged upstream PRs",
        "ttfx-zoo",
        "30%-80%",
        "cascades-lean",
        "lean-guard-bridge",
        "92 audited headline theorems",
        "135 machine-checked",
        "0 sorrys",
        "0 custom axioms",
        "s = 1/2",
        "|u_a - u_b| > 8 * f",
        "the-book",
        "SlotReferenceFee",
        "EIP-8429",
        "stacc-ladder",
        "forensics-bot-shield",
        "ouija",
        "sovereign-id-collapse",
        "e2ee-mind-whisper",
        "thought-chain-auditor",
        "BIP-340",
        ".onion",
        "PoGT",
    ]:
        assert must_have in raw_json, f"Missing expected factual receipt token: {must_have}"

    # Strictly enforce unmerged proposal statuses (NEVER merged!)
    assert comp_map["slot-reference-fee"]["status"] in {"OPEN_PROPOSAL", "CLOSED_PROPOSAL"}
    assert comp_map["eip-8429-stacc-ladder"]["status"] in {"OPEN_PROPOSAL", "CLOSED_PROPOSAL"}
    assert comp_map["lecore-ttfx-openzoo"]["status"] == "MERGED_UPSTREAM"

    for row in data["status_ledger"]:
        assert row["status"] in valid_statuses
        if "SlotReferenceFee" in row["item"] or "EIP-8429" in row["item"]:
            assert row["status"] in {"OPEN_PROPOSAL", "CLOSED_PROPOSAL"}, (
                f"Proposal {row['item']} must NEVER be marked merged (got {row['status']})"
            )

    # Non-claims section
    non_claims = data["non_claims"]
    assert len(non_claims) >= 6
    nc_text = " ".join(nc["plain_english"] for nc in non_claims).lower()
    assert "financial advice" in nc_text
    assert "beta" in nc_text
    assert "real-world operator identity" in nc_text
    return data


def test_html_balance_dom_safety_and_js(atlas_data: dict[str, Any]) -> str:
    assert HTML_FILE.exists(), f"Missing {HTML_FILE.name}"
    raw_html = HTML_FILE.read_text(encoding="utf-8")
    assert raw_html.lstrip().startswith("<!DOCTYPE html>"), "Missing HTML5 DOCTYPE"

    # Zero external CDNs
    for pat in EXTERNAL_CDN_PATTERNS:
        m = pat.search(raw_html)
        assert m is None, f"External CDN reference forbidden in index.html: {m.group(0)}"

    # Zero unsafe DOM sinks
    for pat in UNSAFE_DOM_PATTERNS:
        m = pat.search(raw_html)
        assert m is None, f"Unsafe DOM sink forbidden in index.html: {m.group(0)}"

    # Strict HTML5 balance
    parser = StrictHtmlValidator()
    parser.feed(raw_html)
    parser.close()
    assert not parser.errors, f"HTML5 nesting errors: {parser.errors}"
    assert not parser.stack, f"Unclosed HTML5 tags: {parser.stack}"

    required_ids = {
        "candor-banner",
        "hero-title",
        "hero-subtitle",
        "metrics-grid",
        "tab-pillars",
        "tab-fleet",
        "tab-matrix",
        "tab-nonclaims",
        "tab-glossary",
        "pillar-search",
        "pillar-filter",
        "status-filter",
        "toggle-receipts-btn",
        "pillars-container",
        "fleet-lab-pills",
        "fleet-tbody",
        "arch-svg-wrap",
        "matrix-tbody",
        "status-key-grid",
        "ledger-tbody",
        "nonclaims-grid",
        "glossary-search",
        "glossary-grid",
        "atlas-data",
    }
    missing_ids = required_ids - parser.ids
    assert not missing_ids, f"Missing required DOM anchors in index.html: {sorted(missing_ids)}"

    # Embedded JSON script parity + JS script syntax check
    json_scripts = [buf for attrs, buf in parser.scripts if attrs.get("type") == "application/json"]
    js_scripts = [buf for attrs, buf in parser.scripts if attrs.get("type") != "application/json"]
    assert len(json_scripts) == 1, f"Expected 1 embedded JSON script block, found {len(json_scripts)}"
    assert len(js_scripts) == 1, f"Expected 1 inline JS script block, found {len(js_scripts)}"

    embedded = json.loads(json_scripts[0])
    assert embedded == atlas_data, "Embedded #atlas-data JSON differs from open-lab-atlas.json"

    js_code = js_scripts[0]
    assert "textContent" in js_code, "JS must use safe textContent rendering"
    check_js_delimiters(js_code)

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.TemporaryDirectory() as td:
            js_path = Path(td) / "atlas_inline.js"
            js_path.write_text(js_code, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, "--check", str(js_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"node --check failed:\n{proc.stderr}"
            ver = subprocess.run([node_bin, "--version"], capture_output=True, text=True, check=False).stdout.strip()
            return f"node --check PASS ({ver})"
    return "delimiter check PASS (node not installed)"


def test_opsec_anti_hype_and_hygiene() -> None:
    secret_pats = _build_secret_and_path_patterns()
    hype_pats = _build_hype_patterns()
    opsec_pats = _build_private_opsec_patterns()

    # Positive self-check that detectors catch synthetic violations
    synthetic_hype = "guaranteed " + "yield and 50% " + "APR"
    assert any(p.search(synthetic_hype) for _, p in hype_pats), "Anti-hype detector self-check failed"
    synthetic_path = "C:\\" + "Users" + "\\demo\\file.py"
    assert any(p.search(synthetic_path) for _, p in secret_pats), "Path detector self-check failed"

    # Scan ALL release artifacts and Python scripts in open-lab-atlas/
    all_files = sorted(
        p for p in HERE.iterdir()
        if p.is_file() and p.suffix in {".py", ".json", ".md", ".html"}
    )
    assert len(all_files) >= 5, f"Expected at least 5 files in {HERE.name}, found {len(all_files)}"

    for fpath in all_files:
        text = fpath.read_text(encoding="utf-8")
        for name, pat in secret_pats:
            m = pat.search(text)
            assert m is None, f"Secret/local-path leak ({name}) in {fpath.name}: {m.group(0)}"
        for name, pat in hype_pats:
            m = pat.search(text)
            assert m is None, f"Financial-promotion/hype hit ({name}) in {fpath.name}: {m.group(0)}"
        for name, pat in opsec_pats:
            m = pat.search(text)
            assert m is None, f"Private/OPSEC hit ({name}) in {fpath.name}: {m.group(0)}"


def test_markdown_integrity() -> None:
    assert MD_FILE.exists(), f"Missing {MD_FILE.name}"
    md_text = MD_FILE.read_text(encoding="utf-8")
    top_lines = "\n".join(md_text.splitlines()[:25])
    assert "EXPERIMENTAL RESEARCH" in top_lines, "Candor banner must appear upfront in OPEN-LAB-ATLAS.md"
    for section in [
        "## Pillar 1 — Weight-Resident Local AI & Universal Models",
        "## Pillar 2 — Machine-Checked Conservation Math (cascades-lean + lean-guard-bridge)",
        "## Pillar 3 — Anti-Extraction Forensics & Quadratic Bot Standards",
        "## Pillar 4 — Sovereign Key-Collapse & Mid-Thought Grounding",
        "## Universal Multi-Lab Model Fleet (15 Live Models Across 6 AI Labs)",
        "## Counter-Design Architecture Matrix",
        "## Verification Status Ledger (Merged vs Proposals vs Beta)",
        "## Explicit Non-Claims & Honest Scope",
        "## 10%-Ceiling Plain-English Glossary",
    ]:
        assert section in md_text, f"Missing Markdown section: {section}"

    # Verify every Markdown table has consistent unescaped column counts
    expected_cols: int | None = None
    for lineno, line in enumerate(md_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            unescaped_pipes = len(re.findall(r"(?<!\\)\|", stripped))
            cols = unescaped_pipes - 1
            if expected_cols is None:
                expected_cols = cols
            else:
                assert cols == expected_cols, (
                    f"Markdown table column mismatch at line {lineno}: expected {expected_cols}, got {cols}"
                )
        else:
            expected_cols = None

    assert README_FILE.exists(), f"Missing {README_FILE.name}"
    readme_text = README_FILE.read_text(encoding="utf-8")
    assert "experimental" in readme_text.lower()
    assert "generate_lab_atlas.py" in readme_text
    assert "test_lab_atlas.py" in readme_text


def test_deterministic_regeneration_and_clean_compile() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        out1 = tmp / "run1"
        out2 = tmp / "run2"
        for out_dir in (out1, out2):
            proc = subprocess.run(
                [sys.executable, "-B", str(GEN_SCRIPT), "--out-dir", str(out_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"Generator failed: {proc.stderr}"

        for fname in ("open-lab-atlas.json", "OPEN-LAB-ATLAS.md", "index.html"):
            b1 = (out1 / fname).read_bytes()
            b2 = (out2 / fname).read_bytes()
            live = (HERE / fname).read_bytes()
            assert b1 == b2, f"Non-deterministic output between runs for {fname}"
            assert b1 == live, f"Checked-in {fname} drifted from generate_lab_atlas.py output"

        # Verify --check mode exits 0
        chk = subprocess.run(
            [sys.executable, "-B", str(GEN_SCRIPT), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f"--check failed: {chk.stderr}"

        # Clean py_compile into temporary cfile (zero __pycache__ created in workspace)
        for py_file in (GEN_SCRIPT, Path(__file__).resolve()):
            py_compile.compile(str(py_file), cfile=str(tmp / f"{py_file.stem}.pyc"), doraise=True)

    pycache_hits = list(HERE.rglob("__pycache__")) + list(HERE.rglob("*.pyc"))
    assert not pycache_hits, f"Found unexpected bytecode artifacts: {pycache_hits}"


def main() -> int:
    atlas = test_json_schema_and_receipts()
    print("[PASS] 1/5 json_schema_and_receipts (4 pillars, 15 models / 6 labs, 2-sentence leads, unmerged proposal labels)")

    js_status = test_html_balance_dom_safety_and_js(atlas)
    print(f"[PASS] 2/5 html_balance_dom_safety_and_js (HTML5 balanced, 0 CDNs, 0 unsafe DOM sinks, {js_status})")

    test_opsec_anti_hype_and_hygiene()
    print("[PASS] 3/5 opsec_anti_hype_and_hygiene (0 hype strings, 0 private/legal leaks, 0 secrets/local paths)")

    test_markdown_integrity()
    print("[PASS] 4/5 markdown_integrity (OPEN-LAB-ATLAS.md + README.md)")

    test_deterministic_regeneration_and_clean_compile()
    print("[PASS] 5/5 deterministic_regeneration_and_clean_compile (2x byte-identical + --check + py_compile + 0 __pycache__)")

    print("OPEN_LAB_ATLAS_SUITE_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
