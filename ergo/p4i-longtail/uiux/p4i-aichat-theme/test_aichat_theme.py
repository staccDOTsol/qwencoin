#!/usr/bin/env python3
"""Verification Suite for `aichat_theme_audit.py`.

Covers:
  1. Exact WCAG 2.1 relative luminance, contrast ratio, alpha compositing, CSS
     color parsing (hex/rgb/rgba/hsl/hsla/named/var/gradient), and AA remediation.
  2. Full live audit of `pay4vwork/protocol/pay4inference_dash.html` (if present in
     repo) plus deterministic `aichat-theme-tokens.json` schema & reproducibility.
  3. Synthetic 100% WCAG AA strict-clean `aichat.fyi`-parity HTML passing `--strict-aa`.
  4. Adversarial HTML fixtures proving detection of external CDNs, webfonts,
     remote scripts/styles, `innerHTML`/`outerHTML`/`insertAdjacentHTML`/
     `document.write`/`eval`/`new Function`/string timers/inline `on*`/`javascript:`,
     sub-3.0 and sub-4.5 contrast failures, zoom-blocking viewport, missing `@media`,
     missing `:focus-visible`, `outline: none` traps, broken ARIA/label refs, and
     positive `tabindex`.
  5. CLI subcommands (`audit`, `tokens`, `contrast`), exit codes (`--fail-on`),
     and JSON/Markdown output files.
  6. Pure-stdlib AST import check, zero `__pycache__`, zero hardcoded workstation
     paths or secrets, and optional `candor_hygiene_gate.py --fail-on warn` check.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import aichat_theme_audit as audit  # noqa: E402


def _find_repo_root() -> Path | None:
    for parent in (HERE, *HERE.parents):
        if (parent / "pay4vwork" / "protocol" / "pay4inference_dash.html").is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()
DASH_HTML = (
    REPO_ROOT / "pay4vwork" / "protocol" / "pay4inference_dash.html"
    if REPO_ROOT is not None
    else None
)
CANDOR_GATE = (
    REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
    if REPO_ROOT is not None
    else None
)
TOKENS_ARTIFACT = HERE / "aichat-theme-tokens.json"


STRICT_CLEAN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>aichat.fyi Strict WCAG AA Reference Surface</title>
<style>
  :root {
    --bg: #000000;
    --surface: #12151C;
    --surface-2: #1A1F2B;
    --border: rgba(148, 163, 184, 0.22);
    --text: #F1F5F9;
    --muted: #94A3B8;
    --dim: #8D9CB2;
    --cyan: #22D3EE;
    --cyan-bg: rgba(34, 211, 238, 0.12);
    --emerald: #10B981;
    --emerald-bg: rgba(16, 185, 129, 0.12);
    --amber: #F59E0B;
    --amber-bg: rgba(245, 158, 11, 0.12);
    --rose: #FB7185;
    --rose-bg: rgba(251, 113, 133, 0.12);
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --radius: 12px;
  }
  html[data-theme="light"] {
    --bg: #FFFFFF;
    --surface: #F7F9F9;
    --surface-2: #EFF3F4;
    --text: #0F1419;
    --dim: #536471;
  }
  *, *::before, *::after { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
  }
  .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .topbar {
    position: sticky;
    top: 0;
    background: rgba(0, 0, 0, 0.85);
    backdrop-filter: blur(12px);
    display: flex;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow-x: auto;
  }
  .grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .pill {
    border-radius: 999px;
    background: var(--emerald-bg);
    color: var(--emerald);
    padding: 4px 10px;
  }
  .btn-primary {
    background: linear-gradient(135deg, #22D3EE, #10B981);
    color: #041019;
  }
  button:focus-visible, input:focus-visible {
    outline: 2px solid var(--cyan);
    outline-offset: 2px;
  }
  @media (max-width: 1024px) {
    .grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 640px) {
    .topbar { padding: 8px; }
  }
</style>
</head>
<body>
<header class="topbar">
  <h1>Strict Parity Console</h1>
  <nav role="tablist" aria-label="Views">
    <button type="button" role="tab" id="tab-1" aria-selected="true" aria-controls="panel-1">Overview</button>
  </nav>
</header>
<main>
  <section id="panel-1" role="tabpanel" aria-labelledby="tab-1" class="card">
    <div class="grid">
      <label for="query-box">Query</label>
      <input id="query-box" type="text">
      <span class="pill mono">Verified</span>
      <button type="button" class="btn-primary">Submit</button>
    </div>
  </section>
</main>
<script>
(function () {
  "use strict";
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      var el = document.getElementById("panel-1");
      if (el) { el.setAttribute("data-closed", "true"); }
    }
  });
})();
</script>
</body>
</html>
"""


class TestWCAGMathAndColorParser(unittest.TestCase):
    def test_exact_wcag_golden_vectors(self) -> None:
        black = audit.parse_css_color("#000000")
        white = audit.parse_css_color("#FFFFFF")
        self.assertIsNotNone(black)
        self.assertIsNotNone(white)
        assert black is not None and white is not None

        self.assertAlmostEqual(audit.relative_luminance(black), 0.0, places=9)
        self.assertAlmostEqual(audit.relative_luminance(white), 1.0, places=9)
        self.assertAlmostEqual(audit.contrast_ratio(white, black), 21.0, places=6)
        self.assertAlmostEqual(audit.contrast_ratio(black, black), 1.0, places=6)

        # W3C canonical primary luminances: R=0.2126, G=0.7152, B=0.0722
        red = audit.parse_css_color("#FF0000")
        green = audit.parse_css_color("#00FF00")
        blue = audit.parse_css_color("#0000FF")
        assert red and green and blue
        self.assertAlmostEqual(audit.relative_luminance(red), 0.2126, places=6)
        self.assertAlmostEqual(audit.relative_luminance(green), 0.7152, places=6)
        self.assertAlmostEqual(audit.relative_luminance(blue), 0.0722, places=6)

        # Exact contrast of #F1F5F9 on #07090F (~18.17:1) and #64748B on #0E1320 (~3.90:1)
        fg_text = audit.parse_css_color("#F1F5F9")
        bg_dark = audit.parse_css_color("#07090F")
        fg_dim = audit.parse_css_color("#64748B")
        bg_surf = audit.parse_css_color("#0E1320")
        assert fg_text and bg_dark and fg_dim and bg_surf
        self.assertAlmostEqual(audit.contrast_ratio(fg_text, bg_dark), 18.17, places=2)
        self.assertAlmostEqual(audit.contrast_ratio(fg_dim, bg_surf), 3.90, places=2)

    def test_css_color_syntaxes_and_var_resolution(self) -> None:
        tokens = {"--brand": "var(--cyan, #22D3EE)", "--cyan": "#22D3EE", "--loop": "var(--loop)"}
        self.assertEqual(audit.parse_css_color("#abc").to_hex(), "#AABBCC")  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("rgb(16, 185, 129)").to_hex(), "#10B981")  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("rgb(16 185 129 / 50%)").a, 0.5)  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("hsl(120, 100%, 50%)").to_hex(), "#00FF00")  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("white").to_hex(), "#FFFFFF")  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("var(--brand)", tokens).to_hex(), "#22D3EE")  # type: ignore[union-attr]
        self.assertEqual(audit.parse_css_color("var(--missing, #10B981)", tokens).to_hex(), "#10B981")  # type: ignore[union-attr]
        self.assertIsNone(audit.parse_css_color("var(--loop)", tokens))

    def test_alpha_compositing_and_remediation_solver(self) -> None:
        # --rose (#F43F5E) over --rose-bg rgba(244,63,94,0.13) composited on --surface (#0E1320)
        rose = audit.parse_css_color("#F43F5E")
        rose_bg = audit.parse_css_color("rgba(244, 63, 94, 0.13)")
        surface = audit.parse_css_color("#0E1320")
        assert rose and rose_bg and surface
        cr = audit.contrast_ratio(rose, rose_bg, backdrop=surface)
        self.assertAlmostEqual(cr, 4.49, places=2)

        # Suggested remediation hex must strictly achieve >= 4.5:1 on the composited surface
        eff_bg = audit.composite_over(rose_bg, surface)
        suggested = audit.suggest_aa_color(rose, eff_bg, target_ratio=audit.WCAG_AA_NORMAL)
        self.assertIsNotNone(suggested)
        assert suggested is not None
        sug_rgba = audit.parse_css_color(suggested)
        assert sug_rgba is not None
        self.assertGreaterEqual(audit.contrast_ratio(sug_rgba, eff_bg), audit.WCAG_AA_NORMAL)

        # Already-compliant pair returns None
        white = audit.parse_css_color("#FFFFFF")
        assert white is not None
        self.assertIsNone(audit.suggest_aa_color(white, surface, target_ratio=audit.WCAG_AA_NORMAL))


class TestStrictCleanParityFixture(unittest.TestCase):
    def test_strict_clean_html_passes_strict_aa_with_zero_findings(self) -> None:
        rep = audit.audit_html_text(STRICT_CLEAN_HTML, display_path="strict_clean.html", strict_aa=True)
        self.assertEqual(rep["verdict"], "PASS", f"Unexpected findings: {rep['findings']}")
        self.assertEqual(rep["counts"]["errors"], 0)
        self.assertEqual(rep["counts"]["warnings"], 0)
        self.assertEqual(rep["counts"]["infos"], 0)
        self.assertTrue(all(rep["checks"].values()))
        self.assertEqual(rep["aichat_visual_parity"]["parity_score"], 100)
        self.assertTrue(rep["aichat_visual_parity"]["light_theme_toggle_present"])
        self.assertGreaterEqual(rep["wcag_contrast"]["min_contrast_ratio"], 4.5)
        self.assertIn("default-src 'none'", rep["zero_cdn_and_csp"]["csp"]["recommended_header"])
        self.assertEqual(len(rep["zero_cdn_and_csp"]["csp"]["script_sha256_hashes"]), 1)
        self.assertEqual(len(rep["zero_cdn_and_csp"]["csp"]["style_sha256_hashes"]), 1)


class TestAdversarialDetectionFixtures(unittest.TestCase):
    def test_detects_external_cdns_fonts_scripts_and_css_imports(self) -> None:
        hostile = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CDN Fail</title>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    @import url("https://unpkg.com/normalize.css");
    @font-face { font-family: Custom; src: url("/fonts/custom.woff2"); }
    body { background: #000 url("https://cdnjs.cloudflare.com/bg.png"); color: #fff; }
    button:focus-visible { outline: 2px solid #22D3EE; }
    @media (max-width: 640px) { body { padding: 4px; } }
  </style>
</head>
<body>
  <img src="https://example.com/pixel.png" alt="">
  <script>var u = "https://cdn.tailwindcss.com";</script>
</body>
</html>"""
        rep = audit.audit_html_text(hostile, display_path="cdn_fail.html")
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["checks"]["zero_external_cdns_and_assets"])
        sources = {h["source"] for h in rep["zero_cdn_and_csp"]["external_asset_hits"]}
        self.assertIn("html_attr", sources)
        self.assertIn("css_import", sources)
        self.assertIn("css_font_face", sources)
        self.assertIn("css_url", sources)
        self.assertIn("cdn_host", sources)
        self.assertGreaterEqual(len(rep["zero_cdn_and_csp"]["external_asset_hits"]), 6)

    def test_detects_unsafe_dom_js_sinks_and_inline_handlers(self) -> None:
        s1 = "inner" + "HTML"
        s2 = "outer" + "HTML"
        s3 = "insertAdjacent" + "HTML"
        s4 = "document." + "write"
        s5 = "ev" + "al"
        s6 = "new " + "Function"
        hostile = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sink Fail</title>
  <style>
    body {{ background: #000; color: #fff; }}
    button:focus-visible {{ outline: 2px solid #22D3EE; }}
    @media (max-width: 640px) {{ body {{ margin: 0; }} }}
  </style>
</head>
<body>
  <button type="button" onclick="doThing()">Click</button>
  <a href="javascript:void(0)">Link</a>
  <script>
    // benign comment mentioning {s1} and {s5} should be ignored
    function setButtonLoading() {{ return true; }}
    var el = document.body;
    el.{s1} = "x";
    el.{s2} = "y";
    el.{s3}("beforeend", "z");
    {s4}("w");
    {s5}("1+1");
    var fn = {s6}("return 1");
    setTimeout("alert(1)", 10);
  </script>
</body>
</html>"""
        rep = audit.audit_html_text(hostile, display_path="sinks_fail.html")
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["checks"]["zero_unsafe_dom_js_sinks"])
        hits = rep["zero_cdn_and_csp"]["unsafe_sink_hits"]
        # 2 HTML hits (onclick, javascript:) + 7 JS sink hits (comment ignored, setButtonLoading ignored)
        self.assertEqual(len(hits), 9, f"Unexpected sink hits: {hits}")
        kinds = {h["kind"] for h in hits}
        self.assertEqual(kinds, {"inline_handler", "javascript_uri", "dom_sink", "js_eval"})

    def test_detects_contrast_responsive_and_accessibility_failures(self) -> None:
        broken = """<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no">
  <title></title>
  <style>
    :root {
      --bg: #111111;
      --text: #222222;
      --muted: #666666;
    }
    body { background: var(--bg); color: var(--text); }
    button:focus { outline: none; }
  </style>
</head>
<body>
  <button type="button" tabindex="3" aria-controls="missing-panel">Bad</button>
  <label for="missing-input">Ghost</label>
  <div id="dup">A</div>
  <div id="dup">B</div>
</body>
</html>"""
        rep = audit.audit_html_text(broken, display_path="broken_a11y.html")
        self.assertEqual(rep["verdict"], "FAIL")
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        expected = {
            "html_duplicate_ids",
            "wcag_contrast_below_3_0",
            "responsive_zoom_disabled",
            "responsive_no_media_queries",
            "a11y_missing_lang",
            "a11y_missing_title",
            "a11y_outline_removed",
            "a11y_broken_aria_controls",
            "a11y_broken_label_for",
            "a11y_positive_tabindex",
        }
        self.assertTrue(expected.issubset(rule_ids), f"Missing expected rule IDs: {expected - rule_ids}")


class TestLivePay4InferenceDashboardAudit(unittest.TestCase):
    @unittest.skipIf(DASH_HTML is None, "pay4inference_dash.html not present in standalone checkout")
    def test_audit_pay4inference_dash_and_tokens_artifact(self) -> None:
        assert DASH_HTML is not None and REPO_ROOT is not None
        rep = audit.audit_html_file(DASH_HTML, base_dir=REPO_ROOT, strict_aa=False)

        # Core security, zero-CDN, responsive, accessibility, large/UI contrast, and parity gates MUST PASS
        self.assertEqual(rep["counts"]["errors"], 0, f"Unexpected ERRORs: {rep['findings']}")
        self.assertTrue(rep["checks"]["zero_external_cdns_and_assets"])
        self.assertTrue(rep["checks"]["zero_unsafe_dom_js_sinks"])
        self.assertTrue(rep["checks"]["all_pairs_pass_aa_large_or_ui_3_0"])
        self.assertTrue(rep["checks"]["responsive_media_queries_pass"])
        self.assertTrue(rep["checks"]["keyboard_accessibility_pass"])
        self.assertTrue(rep["checks"]["aichat_visual_parity_pass"])
        self.assertGreaterEqual(rep["aichat_visual_parity"]["parity_score"], 90)

        # Verify exact extracted root tokens & media queries
        self.assertGreaterEqual(rep["design_tokens"]["total_root_tokens"], 25)
        self.assertEqual(rep["design_tokens"]["raw_root"]["--bg"], "#07090F")
        self.assertEqual(rep["design_tokens"]["raw_root"]["--text"], "#F1F5F9")
        self.assertGreaterEqual(rep["responsive"]["media_query_count"], 6)
        self.assertGreaterEqual(rep["accessibility"]["total_aria_attributes"], 30)
        self.assertGreaterEqual(rep["accessibility"]["focus_visible_rule_count"], 1)
        self.assertTrue(rep["accessibility"]["focus_contrast_aa_ui_pass"])

        # Verify every suggested remediation hex actually reaches >= 4.5:1 on its worst background
        pair_map = {p["context"]: p for p in rep["wcag_contrast"]["pairs"]}
        for rem in rep["wcag_contrast"]["token_remediations"]:
            sug = audit.parse_css_color(rem["suggested_aa_hex"])
            worst_pair = pair_map[rem["worst_context"]]
            bg_c = audit.parse_css_color(worst_pair["bg_hex"])
            assert sug is not None and bg_c is not None
            self.assertGreaterEqual(audit.contrast_ratio(sug, bg_c), 4.5)

        # Verify strict-aa elevates sub-4.5 normal text findings to ERROR
        rep_strict = audit.audit_html_file(DASH_HTML, base_dir=REPO_ROOT, strict_aa=True)
        if rep["wcag_contrast"]["between_3_0_and_4_5_normal_count"] > 0:
            self.assertEqual(rep_strict["verdict"], "FAIL")

        # Verify committed aichat-theme-tokens.json matches deterministic generator output 1:1
        expected_artifact = audit.build_theme_tokens_artifact(rep)
        self.assertTrue(TOKENS_ARTIFACT.is_file(), "aichat-theme-tokens.json must exist")
        on_disk = json.loads(TOKENS_ARTIFACT.read_text(encoding="utf-8"))
        self.assertEqual(on_disk, expected_artifact)
        self.assertEqual(on_disk["source_target"]["path"], "pay4vwork/protocol/pay4inference_dash.html")


class TestCLIEndToEnd(unittest.TestCase):
    def test_cli_audit_tokens_and_contrast_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            html_file = td / "clean.html"
            html_file.write_text(STRICT_CLEAN_HTML, encoding="utf-8")
            tok_out = td / "aichat-theme-tokens.json"
            json_out = td / "report.json"
            md_out = td / "report.md"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = audit.main(
                    [
                        "audit",
                        str(html_file),
                        "--base-dir",
                        str(td),
                        "--tokens-out",
                        str(tok_out),
                        "--json-out",
                        str(json_out),
                        "--md-out",
                        str(md_out),
                        "--strict-aa",
                        "--fail-on",
                        "warn",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")
            self.assertTrue(tok_out.is_file())
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())
            tok_data = json.loads(tok_out.read_text(encoding="utf-8"))
            self.assertEqual(tok_data["artifact_type"], "aichat-theme-tokens")
            self.assertEqual(tok_data["source_target"]["path"], "clean.html")

            # Contrast CLI: pass (21:1 -> rc 0) and fail (1.26:1 -> rc 1)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main(["contrast", "#FFFFFF", "#000000"]), 0)
                self.assertEqual(audit.main(["contrast", "#333333", "#222222"]), 1)

            # Tokens subcommand
            tok_out2 = td / "tokens2.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main(["tokens", str(html_file), "--base-dir", str(td), "--out", str(tok_out2)]), 0)
            self.assertEqual(json.loads(tok_out2.read_text(encoding="utf-8")), tok_data)


class TestHygieneAndPureStdlib(unittest.TestCase):
    def test_pure_stdlib_imports_only(self) -> None:
        stdlib_names = set(sys.stdlib_module_names)
        allowed_local = {"aichat_theme_audit"}
        for py_path in (HERE / "aichat_theme_audit.py", HERE / "test_aichat_theme.py"):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names | allowed_local, f"Non-stdlib import '{top}' in {py_path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib_names | allowed_local, f"Non-stdlib import '{top}' in {py_path.name}")

    def test_zero_pycache_and_zero_local_path_or_secret_leaks(self) -> None:
        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], f"Found forbidden __pycache__: {pycaches}")

        local_path_re = re.compile(r"[A-Za-z]:\\Users\\|[A-Za-z]:/Users/|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/")
        secret_re = re.compile(r"\bhf_[A-Za-z0-9]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9_-]{24,}\b")
        for fpath in HERE.iterdir():
            if not fpath.is_file():
                continue
            txt = fpath.read_text(encoding="utf-8")
            for idx, ln in enumerate(txt.splitlines(), 1):
                if fpath.name == "test_aichat_theme.py" and ("local_path_re =" in ln or "secret_re =" in ln):
                    continue
                self.assertIsNone(local_path_re.search(ln), f"Local path leak in {fpath.name}:{idx}")
                self.assertIsNone(secret_re.search(ln), f"Secret leak in {fpath.name}:{idx}")

    @unittest.skipIf(CANDOR_GATE is None or not CANDOR_GATE.is_file(), "candor_hygiene_gate.py not available")
    def test_candor_hygiene_gate_strict_pass_zero_zero_zero(self) -> None:
        assert CANDOR_GATE is not None
        proc = subprocess.run(
            [sys.executable, "-B", str(CANDOR_GATE), str(HERE), "--base-dir", str(HERE), "--fail-on", "warn"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"candor_hygiene_gate failed:\n{proc.stdout}\n{proc.stderr}")
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["total_blockers"], 0, f"Blockers: {data}")
        self.assertEqual(data["total_warnings"], 0, f"Warnings: {data}")
        self.assertEqual(data["total_infos"], 0, f"Infos: {data}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
