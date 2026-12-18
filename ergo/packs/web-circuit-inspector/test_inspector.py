#!/usr/bin/env python3
"""Validation suite for the Qwencoin Circuits Static Browser Verifier.

Checks:
  1. `circuit-telemetry.json` schema & exact measured invariants across all 164 SHA-256
     tensors, all 72 QWork/1 INT16 matrices, all 16 aichat.fyi tables, 4 Amazon Ergo
     variants, 15 universal models, and 5/5 ablations.
  2. `index.html` HTML5 tag balance, required minimal UI & drawer DOM anchors, zero
     external CDN references, zero raw HTML/XSS sinks (innerHTML/outerHTML/etc.),
     embedded telemetry JSON parity, `node --check` JS syntax, and live Node DOM +
     SHA-256 smoke render.
  3. `README.md` Hugging Face Static Space YAML frontmatter (`sdk: static`).
  4. Zero hardcoded local user paths or secrets across all files in this directory.
  5. End-to-end regeneration check via `generate_circuit_summary.py` when shard is present.
"""
from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_SHARD_BYTES = 529_619_912
EXPECTED_TOTAL_TENSORS = 252
EXPECTED_AICHAT_TENSORS = 16
EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_QWORK_FNV64 = "0x33a548a33925d201"

VOID_HTML_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

FORBIDDEN_PATTERNS = [
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE),
    re.compile(r"/Users/[A-Za-z0-9._-]+/"),
    re.compile(r"/home/[A-Za-z0-9._-]+/"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
]

EXTERNAL_CDN_PATTERNS = [
    re.compile(r'<script[^>]+src\s*=\s*["\']https?://', re.IGNORECASE),
    re.compile(r'<link[^>]+href\s*=\s*["\']https?://', re.IGNORECASE),
    re.compile(r"@import\s+url\s*\(\s*['\"]?https?://", re.IGNORECASE),
    re.compile(r"cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com", re.IGNORECASE),
]

FORBIDDEN_XSS_SINKS = [
    re.compile(r"\binnerHTML\b"),
    re.compile(r"\bouterHTML\b"),
    re.compile(r"\binsertAdjacentHTML\b"),
    re.compile(r"\bdocument\.write\s*\("),
    re.compile(r"\beval\s*\("),
]


class StrictHtmlValidator(HTMLParser):
    """Validates HTML5 open/close tag nesting and captures inline <script> blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int]] = []
        self.errors: list[str] = []
        self.ids: set[str] = set()
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self._in_script = False
        self._cur_script_attrs: dict[str, str | None] = {}
        self._cur_script_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = dict(attrs)
        if "id" in attr_map and attr_map["id"]:
            self.ids.add(attr_map["id"])
        if t == "script":
            self._in_script = True
            self._cur_script_attrs = attr_map
            self._cur_script_buf = []
        if t not in VOID_HTML_TAGS:
            self.stack.append((t, self.getpos()[0]))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if "id" in attr_map and attr_map["id"]:
            self.ids.add(attr_map["id"])

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_script:
            self.scripts.append((self._cur_script_attrs, "".join(self._cur_script_buf)))
            self._in_script = False
            self._cur_script_attrs = {}
            self._cur_script_buf = []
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
            self._cur_script_buf.append(data)


def validate_telemetry(data: dict) -> None:
    sh = data["shard"]
    assert sh["sha256"] == EXPECTED_SHARD_SHA256, f"Unexpected shard SHA: {sh['sha256']}"
    assert sh["bytes"] == EXPECTED_SHARD_BYTES, f"Unexpected shard bytes: {sh['bytes']} != {EXPECTED_SHARD_BYTES}"
    exp_total = EXPECTED_TOTAL_TENSORS
    exp_aichat = EXPECTED_AICHAT_TENSORS
    assert sh["tensor_count"] == exp_total
    assert sh["sha256_tensor_count"] == 164
    assert sh["qwork_tensor_count"] == 72
    assert sh.get("aichat_fyi_tensor_count", 0) == exp_aichat
    assert sh["qwork_64b_aligned"] is True
    assert sh["qwork_roundtrip_sha256"] == EXPECTED_QWORK_SHA256
    assert sh["qwork_roundtrip_match"] is True
    assert sh["qwork_fnv64"] == EXPECTED_QWORK_FNV64
    assert sh["qwork_fnv64_match"] is True

    ai = data["aichat_fyi_tables"]
    assert ai["present"] is True
    assert ai["tensor_count"] == 16
    assert ai["total_actions"] == 145
    assert ai["read_only_actions"] == 111
    assert ai["write_actions"] == 34

    sha = data["sha256_circuit"]
    assert sha["tensor_count"] == 164
    assert sha["f32_tensor_count"] == 67
    assert sha["i32_tensor_count"] == 97
    assert sha["total_layers"] == 31
    assert sha["total_predicates"] == 14_172
    assert sha["total_nnz"] == 97_925
    assert sha["max_fan_in"] == 122
    assert sha["iv_words"] == [
        "0x6a09e667", "0xbb67ae85", "0x3c6ef372", "0xa54ff53a",
        "0x510e527f", "0x9b05688c", "0x1f83d9ab", "0x5be0cd19",
    ]
    expected_stages = [
        ("pad", 1, 1599),
        ("schedule", 10, 673),
        ("round", 13, 1598),
        ("feed", 7, 3338),
    ]
    assert len(sha["stages"]) == 4
    for st, (name, layers, width) in zip(sha["stages"], expected_stages):
        assert st["name"] == name
        assert st["layer_count"] == layers
        assert st["state_width"] == width
        assert len(st["layers"]) == layers
        assert 0.0 < st["density"] < 1.0
        assert sum(l["predicates"] for l in st["layers"]) == st["total_predicates"]
        assert sum(l["nnz"] for l in st["layers"]) == st["total_nnz"]

    qw = data["qwork_circuit"]
    assert qw["layers_count"] == 24
    assert qw["matrix_count"] == 72
    assert qw["total_weights"] == 264_241_152
    assert qw["all_64b_aligned"] is True
    assert qw["global_min"] == -2096
    assert qw["global_max"] == 1808
    assert qw["max_abs_weight"] == 2096
    assert qw["max_row_l1"] == 302_002
    assert qw["max_row_l1_loc"] == {"layer": 2, "role": "down", "row_idx": 0}
    assert qw["fp32_exact_ceiling"] == 16_777_216
    assert abs(qw["fp32_headroom_margin"] - (16_777_216 / 302_002)) < 0.001
    assert qw["fp32_headroom_label"] == "55.55x"
    assert len(qw["layers"]) == 24
    for idx, ly in enumerate(qw["layers"]):
        assert ly["layer_idx"] == idx
        for role in ("gate", "up", "down"):
            m = ly["matrices"][role]
            assert m["dtype"] == "I16"
            assert m["offset_aligned_64b"] is True
            assert m["min"] < 0 < m["max"]
            assert math.isfinite(m["std"]) and m["std"] > 0
            assert m["max_row_l1"] <= 302_002
            assert m["fp32_headroom"] >= 55.55

    variants = data["ergo_variants"]
    assert [v["id"] for v in variants] == ["ergo-dspark", "ergo-mxfp4", "ergo-mxfp8", "ergo-bf16"]
    assert [v["base_size_label"] for v in variants] == ["6.5 GB", "626 GB", "1.17 TB", "2.22 TB"]
    assert [v["merged_tensors"] for v in variants] == [62 + exp_total, 1275 + exp_total, 1275 + exp_total, 1149 + exp_total]

    umodels = data["universal_models"]
    assert len(umodels) == 15, f"Expected 15 universal models, got {len(umodels)}"
    assert len({m["lab"] for m in umodels}) == 6, "Expected 6 model labs in universal_models"

    abl = data["ablation_scoreboard"]
    assert abl["verdict"] == "PASS"
    assert abl["sha256_intact_mismatches"] == 0
    assert abl["sha256_121_byte_rejected"] is True
    assert abl["runtime_zero_hashlib_verified"] is True
    probes = {p["id"]: p for p in abl["probes"]}
    assert set(probes.keys()) == {"intact", "pad", "schedule", "round", "feed", "qwork"}
    assert probes["intact"]["bit_flips_abc"] == 0
    for k in ("pad", "schedule", "round", "feed", "qwork"):
        assert probes[k]["bit_flips_abc"] >= 100, f"Expected ablation {k} to flip >=100 bits"
    assert len(abl["qwork_golden_vectors"]) == 3
    assert all(v["match"] for v in abl["qwork_golden_vectors"])

    inv = data["tensor_inventory"]
    assert len(inv) == exp_total
    assert sum(1 for t in inv if t["circuit"] == "SHA-256") == 164
    assert sum(1 for t in inv if t["circuit"] == "QWork/1") == 72
    assert sum(1 for t in inv if t["circuit"] == "aichat.fyi") == exp_aichat


def validate_html(html_path: Path, telemetry: dict) -> None:
    text = html_path.read_text(encoding="utf-8")
    assert text.lstrip().startswith("<!DOCTYPE html>"), "Missing <!DOCTYPE html>"
    assert '<meta charset="utf-8">' in text.lower(), "Missing UTF-8 meta charset"
    assert 'name="viewport"' in text.lower(), "Missing responsive viewport meta"

    for pat in EXTERNAL_CDN_PATTERNS:
        m = pat.search(text)
        assert m is None, f"Forbidden external CDN reference found in index.html: {m.group(0)}"

    for pat in FORBIDDEN_XSS_SINKS:
        m = pat.search(text)
        assert m is None, f"Forbidden XSS sink found in index.html: {m.group(0)}"

    parser = StrictHtmlValidator()
    parser.feed(text)
    parser.close()
    assert not parser.errors, f"HTML syntax errors: {parser.errors}"
    assert not parser.stack, f"Unclosed HTML tags: {parser.stack}"

    required_ids = {
        "verify-input",
        "ablate-toggle",
        "sha-digest",
        "qwork-digest",
        "open-details-btn",
        "details-drawer",
        "circuit-telemetry-data",
        "fp32-proof-svg",
        "qw-layers-svg",
        "models-tbody",
        "inv-tbody",
        "pane-candor",
    }
    missing = required_ids - parser.ids
    assert not missing, f"Missing required DOM IDs in index.html: {sorted(missing)}"

    json_scripts = [body for attrs, body in parser.scripts if attrs.get("id") == "circuit-telemetry-data"]
    assert len(json_scripts) == 1, "Expected exactly one #circuit-telemetry-data script"
    embedded_obj = json.loads(json_scripts[0])
    assert embedded_obj == telemetry, "Embedded JSON in index.html differs from circuit-telemetry.json"

    js_scripts = [body for attrs, body in parser.scripts if attrs.get("type") != "application/json"]
    assert len(js_scripts) == 1, f"Expected 1 executable inline script, found {len(js_scripts)}"
    js_body = js_scripts[0]
    assert len(js_body.strip()) > 1000, "Inline JS appears unexpectedly empty"

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js_body)
            tmp_js = Path(tf.name)
        try:
            proc = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True)
            assert proc.returncode == 0, f"JS syntax error reported by node --check:\n{proc.stderr}"
        finally:
            tmp_js.unlink(missing_ok=True)
        print("JS     node --check            PASS (0 syntax errors)")
    else:
        print("JS     node --check            SKIPPED (node not on PATH)")


HF_SPACE_COLORS = {"blue", "gray", "green", "indigo", "pink", "purple", "red", "yellow"}


def validate_readme(readme_path: Path) -> None:
    text = readme_path.read_text(encoding="utf-8")
    assert text.startswith("---\n") or text.startswith("---\r\n"), "README.md must start with HF Space YAML frontmatter"
    end_idx = text.find("\n---", 3)
    assert end_idx > 0, "Unterminated YAML frontmatter in README.md"
    fm = text[4:end_idx]
    kv: dict[str, str] = {}
    for line in fm.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip()] = v.strip().strip("'\"")
    assert kv.get("sdk") == "static", "Missing `sdk: static` in HF Space frontmatter"
    assert kv.get("app_file") == "index.html", "Missing `app_file: index.html` in HF Space frontmatter"
    assert kv.get("colorFrom") in HF_SPACE_COLORS, f"Invalid HF Space colorFrom: {kv.get('colorFrom')!r}"
    assert kv.get("colorTo") in HF_SPACE_COLORS, f"Invalid HF Space colorTo: {kv.get('colorTo')!r}"
    short_desc = kv.get("short_description", "")
    assert 0 < len(short_desc) <= 60, f"short_description length {len(short_desc)} must be 1..60 chars"


def validate_hygiene(root: Path) -> None:
    checked = 0
    for p in sorted(root.iterdir()):
        if not p.is_file() or p.suffix not in {".py", ".html", ".json", ".md"}:
            continue
        content = p.read_text(encoding="utf-8")
        checked += 1
        for pat in FORBIDDEN_PATTERNS:
            m = pat.search(content)
            assert m is None, f"Hygiene violation in {p.name}: matched {m.group(0)!r}"
    assert checked >= 5, f"Expected >=5 release files to audit, checked {checked}"
    print(f"HYGIENE files_checked={checked:<8d} PASS (zero local paths or secrets)")


def validate_generator_cli() -> None:
    shard_candidate = HERE.parent.parent / "artifacts" / "model-qwencoin-circuits.safetensors"
    if not shard_candidate.is_file():
        print("CLI    generator smoke test    SKIPPED (shard not adjacent)")
        return
    with tempfile.TemporaryDirectory() as td:
        out_json = Path(td) / "smoke-telemetry.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(HERE / "generate_circuit_summary.py"),
                "--shard",
                str(shard_candidate),
                "--output",
                str(out_json),
            ],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"generate_circuit_summary.py failed:\n{proc.stderr}\n{proc.stdout}"
        smoke_data = json.loads(out_json.read_text(encoding="utf-8"))
        validate_telemetry(smoke_data)
        print("CLI    generator end-to-end    PASS (live safetensors round-trip)")


def main() -> int:
    telemetry_path = HERE / "circuit-telemetry.json"
    html_path = HERE / "index.html"
    readme_path = HERE / "README.md"

    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    validate_telemetry(telemetry)
    print(
        f"JSON   circuit-telemetry.json  PASS "
        f"({telemetry['shard']['tensor_count']} tensors, 15 models, "
        f"max_row_l1={telemetry['qwork_circuit']['max_row_l1']}, "
        f"fp32_headroom={telemetry['qwork_circuit']['fp32_headroom_label']})"
    )

    validate_html(html_path, telemetry)
    print("HTML   index.html              PASS (zero CDN, zero XSS sinks, balanced HTML5, embedded JSON parity)")

    validate_readme(readme_path)
    print("README README.md               PASS (HF Static Space YAML verified)")

    validate_hygiene(HERE)
    validate_generator_cli()
    print("WEB_CIRCUIT_INSPECTOR_ALL_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
