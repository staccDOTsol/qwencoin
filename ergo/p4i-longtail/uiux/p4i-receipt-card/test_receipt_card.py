#!/usr/bin/env python3
"""Comprehensive Verification Suite for `p4i-receipt-card` (`receipt_card.py`).

Tests:
  1. Radical visual restraint: front face shows ONLY 3 crisp facts (Verdict, Model, Match);
     hashes & ledger sit inside closed `<details>` in HTML and minimal 2-line footer in SVG
  2. `p4i/v2` MODEL_SUBSTITUTION_SLASHED fraud proof (`Slashed · Refunded`, `t*`) rendering
  3. Legacy `p4i/v1` (`reexec_consensus`), live receipt wrappers, and minimal JSON inputs
  4. Exact-integer zero-sum satoshi conservation, supply-drift detection, and zero-float AST
  5. Self-verification (`B == A`) and verifier weights-mismatch invariant alerting
  6. Adversarial XSS & XML 1.0 injection payloads across every string field
  7. HTML5 well-formedness, unique IDs, zero external CDNs, zero unsafe DOM/JS sinks, `node --check`
  8. WCAG 2.1 AA contrast ratio verification across the entire obsidian theme palette
  9. CLI end-to-end execution (`--demo`, `--svg-out`, `--compact-svg-out`, `--html-out`)
 10. Strict hygiene (`candor_hygiene_gate.py --fail-on warn` = PASS 0/0/0, 0 `__pycache__`)
"""
from __future__ import annotations

import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
MODULE_PATH = HERE / "receipt_card.py"
TEST_PATH = Path(__file__).resolve()
README_PATH = HERE / "README.md"
CANDOR_GATE = REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import receipt_card as rc  # noqa: E402

VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _StrictHTMLAuditParser(HTMLParser):
    """Validates HTML5 tag balance, unique IDs, zero external CDNs, and zero inline event handlers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int]] = []
        self.balance_errors: list[str] = []
        self.ids: list[str] = []
        self.duplicate_ids: list[str] = []
        self._seen_ids: set[str] = set()
        self.external_attr_hits: list[tuple[str, str, str]] = []
        self.inline_handler_hits: list[tuple[str, str]] = []
        self.script_blocks: list[str] = []
        self.style_blocks: list[str] = []
        self.tag_counts: dict[str, int] = {}
        self._in_script = False
        self._in_style = False
        self._buf: list[str] = []

    def _audit_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for k, v in attrs:
            kl = k.lower()
            val = v or ""
            if kl == "id":
                self.ids.append(val)
                if val in self._seen_ids:
                    self.duplicate_ids.append(val)
                self._seen_ids.add(val)
            if kl.startswith("on"):
                self.inline_handler_hits.append((tag, kl))
            if kl in ("src", "href", "action", "poster", "data", "xlink:href"):
                if re.match(r"^\s*(?:https?:|javascript:|vbscript:|//)", val, re.IGNORECASE):
                    self.external_attr_hits.append((tag, kl, val))
                if tag == "script" and kl == "src":
                    self.external_attr_hits.append((tag, kl, val))
                if tag == "link" and kl == "href":
                    self.external_attr_hits.append((tag, kl, val))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        line, _ = self.getpos()
        if t not in VOID_HTML_TAGS:
            self.stack.append((t, line))
        if t == "script":
            self._in_script = True
            self._buf = []
        elif t == "style":
            self._in_style = True
            self._buf = []
        self._audit_attrs(t, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        self._audit_attrs(t, attrs)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_HTML_TAGS:
            return
        if t == "script" and self._in_script:
            self.script_blocks.append("".join(self._buf))
            self._in_script = False
            self._buf = []
        elif t == "style" and self._in_style:
            self.style_blocks.append("".join(self._buf))
            self._in_style = False
            self._buf = []
        if not self.stack:
            self.balance_errors.append(f"Unexpected closing </{t}> at line {self.getpos()[0]}")
            return
        top_tag, top_line = self.stack.pop()
        if top_tag != t:
            self.balance_errors.append(
                f"Mismatched closing </{t}> at line {self.getpos()[0]} (opened <{top_tag}> at line {top_line})"
            )

    def handle_data(self, data: str) -> None:
        if self._in_script or self._in_style:
            self._buf.append(data)


def _wcag_relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _wcag_contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted((_wcag_relative_luminance(fg), _wcag_relative_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


class TestP4IReceiptCard(unittest.TestCase):
    def test_01_settled_minimal_front_face_and_collapsible_details(self) -> None:
        receipt = rc.make_demo_receipt("settled")
        bundle = rc.render_both(receipt)
        norm: rc.NormalizedReceipt = bundle["normalized"]
        svg: str = bundle["svg"]
        compact_svg: str = bundle["compact_svg"]
        html_doc: str = bundle["html"]

        self.assertEqual(norm.protocol, "p4i/v2")
        self.assertEqual(norm.status_kind, "verified")
        self.assertEqual(norm.consensus_verdict, "MATCH")
        self.assertTrue(norm.accounting.zero_sum_conserved)
        self.assertEqual(norm.accounting.computed_supply_drift, 0)
        self.assertEqual(norm.invariant_warnings, ())

        # SVG parses cleanly, displays ONLY 3 front-face facts + minimal 2-line footer
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        text_nodes = [el for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "text"]
        self.assertEqual(len(text_nodes), 8, f"Expected crisp minimal 8 SVG text nodes (header+facts+2-line footer), got {len(text_nodes)}")
        for expected in (
            "Verified by peer",
            "Inkling-IQ4",
            "100% · 0-sum settled",
            "weights 140d1f59..d2a4da",
            "pogt a841a736..411762",
            "sig 2a826b53..8ba1bf",
            "MATCH",
            "supply_drift=0",
        ):
            self.assertIn(expected, svg, f"Missing expected content in minimal SVG: {expected}")

        ET.fromstring(compact_svg)
        self.assertIn("Verified by peer", compact_svg)
        self.assertIn("Inkling-IQ4", compact_svg)

        # HTML front face is radically uncluttered (zero 64-char hashes above <details>)
        m_front = re.search(r'<div class="p4i-rc-front">(.*?)</div>\s*<details class="p4i-rc-drawer">', html_doc, re.DOTALL)
        self.assertIsNotNone(m_front, "Front face container followed by closed details drawer not found")
        front_html = m_front.group(1)
        self.assertIn("Verified by peer", front_html)
        self.assertIn("Inkling-IQ4", front_html)
        self.assertIn("100% · 0-sum settled", front_html)
        self.assertNotIn(receipt["model_weights_sha256"], front_html)
        self.assertNotIn(receipt["pogt_commitment"]["merkle_root"], front_html)
        self.assertNotIn(receipt["worker_signature_hex"], front_html)
        self.assertNotIn('<details class="p4i-rc-drawer" open', html_doc)

        # All cryptographic hashes & satoshi ledger live cleanly inside <details>
        details_part = html_doc.split('<details class="p4i-rc-drawer">', 1)[1]
        for expected_detail in (
            "Proof details",
            "staccs/Inkling-2-Mini-QWork-IQ4",
            receipt["model_weights_sha256"],
            receipt["commit_reveal"]["worker_commit_sha256"],
            receipt["commit_reveal"]["verifier_commit_sha256"],
            receipt["pogt_commitment"]["merkle_root"],
            receipt["worker_signature_hex"],
            "PASS (Peer B != Peer A)",
            "PASS (Matches Advertised Pin)",
            "supply_drift=0",
            "1,250 sats",
            "1,000 sats",
            "250 sats",
        ):
            self.assertIn(expected_detail, details_part, f"Missing expected detail in HTML drawer: {expected_detail}")

    def test_02_model_substitution_slash_proof_svg_and_html(self) -> None:
        receipt = rc.make_demo_receipt("slash")
        bundle = rc.render_both(receipt)
        norm: rc.NormalizedReceipt = bundle["normalized"]
        svg: str = bundle["svg"]
        html_doc: str = bundle["html"]

        self.assertEqual(norm.status_kind, "slashed")
        self.assertEqual(norm.consensus_verdict, "MISMATCH")
        self.assertTrue(norm.dispute.present)
        self.assertEqual(norm.dispute.first_divergent_index, 14)
        self.assertEqual(len(norm.extra_verifiers), 1)
        self.assertTrue(norm.accounting.zero_sum_conserved)
        self.assertEqual(norm.accounting.total_in, 11250)
        self.assertEqual(norm.accounting.total_out, 11250)
        self.assertEqual(norm.accounting.computed_supply_drift, 0)

        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        for expected in (
            "Slashed · Refunded",
            "Inkling-IQ4",
            "Mismatch (t*=14) · 0-sum settled",
            "MISMATCH",
            "t*=14",
            "refund 1,250 sats",
            "supply_drift=0",
        ):
            self.assertIn(expected, svg, f"Missing expected slash proof field in SVG: {expected}")

        for expected_html in (
            "Slashed · Refunded",
            "Inkling-IQ4",
            "MODEL_SUBSTITUTION_DETECTED",
            "tiebreaker-inkling-iq4-peer-c",
            "Tie-Breaker Peer C",
            receipt["dispute_step"]["prefix_sha256"],
            "10,000 sats",
            "5,000 sats",
            "4.820 nats",
            "supply_drift=0",
        ):
            self.assertIn(expected_html, html_doc, f"Missing expected slash proof field in HTML: {expected_html}")

    def test_03_legacy_v1_wrapper_and_minimal_json(self) -> None:
        v1_receipt = {
            "verdict": "CONSENSUS_VERIFIED_SETTLED",
            "reexec_consensus": {
                "job_envelope": {
                    "v": "p4i/v1",
                    "op": "job",
                    "job_id": "job-v1-compat",
                    "advertised_model_id": "Qwen3-4B-QWork",
                    "model_weights_sha256": "aa" * 32,
                    "chat_template_sha256": "bb" * 32,
                    "context_sha256": "cc" * 32,
                },
                "claim_envelope": {
                    "v": "p4i/v1",
                    "op": "claim",
                    "job_id": "job-v1-compat",
                    "claim_id": "clm-v1",
                    "worker_id": "peer-a-v1",
                    "worker_pubkey": "11" * 32,
                    "model_weights_sha256": "aa" * 32,
                    "output_sha256": "dd" * 32,
                    "pogt_root": "ee" * 32,
                    "sig_bip340": "22" * 64,
                },
                "reexec_envelopes": [
                    {
                        "v": "p4i/v1",
                        "op": "reexec",
                        "verifier_id": "peer-b-v1",
                        "verifier_pubkey": "33" * 32,
                        "model_weights_sha256": "aa" * 32,
                        "verdict": "MATCH",
                        "match_mode": "greedy_replay",
                        "match_ratio_bps": 10000,
                        "verifier_output_sha256": "dd" * 32,
                        "sig_bip340": "44" * 64,
                    }
                ],
                "settle_envelope": {
                    "v": "p4i/v1",
                    "op": "settle",
                    "accounting": {
                        "rail": "x402-qwork",
                        "escrow_in": 0,
                        "worker_payout": 0,
                        "verifier_payout": 0,
                        "buyer_refund": 0,
                        "challenger_bounty": 0,
                        "slash_burn": 0,
                        "supply_drift": 0,
                    },
                },
            },
        }
        v1_norm = rc.normalize_receipt(json.dumps(v1_receipt))
        self.assertEqual(v1_norm.protocol, "p4i/v1")
        self.assertEqual(v1_norm.advertised_model_id, "Qwen3-4B-QWork")
        self.assertEqual(v1_norm.consensus_verdict, "MATCH")
        self.assertEqual(v1_norm.status_kind, "verified")
        ET.fromstring(rc.render_svg_badge(v1_norm))

        sparse_bundle = rc.render_both({"job_id": "job-minimal"})
        self.assertEqual(sparse_bundle["normalized"].status_kind, "pending")
        ET.fromstring(sparse_bundle["svg"])
        self.assertIn("Pending peer check", sparse_bundle["html"])
        self.assertIn("job-minimal", sparse_bundle["html"])

        frag = rc.render_html_card(v1_norm, standalone=False)
        self.assertTrue(frag.lstrip().startswith("<article "))
        self.assertNotIn("<!DOCTYPE html>", frag)

    def test_04_supply_drift_detection_and_zero_float_ast(self) -> None:
        tampered = rc.make_demo_receipt("settled")
        tampered["escrow_accounting"]["worker_payout"] = 1001
        tampered["escrow_accounting"]["supply_drift"] = 0
        norm = rc.normalize_receipt(tampered)
        self.assertFalse(norm.accounting.zero_sum_conserved)
        self.assertEqual(norm.accounting.computed_supply_drift, -1)
        self.assertEqual(norm.status_kind, "alert")
        self.assertTrue(any("SUPPLY_DRIFT_NONZERO" in w for w in norm.invariant_warnings))

        svg = rc.render_svg_badge(norm)
        html_doc = rc.render_html_card(norm)
        ET.fromstring(svg)
        self.assertIn("Integrity alert", svg)
        self.assertIn("Supply drift (-1)", svg)
        self.assertIn("DRIFT DETECTED", html_doc)

        float_bad = rc.make_demo_receipt("settled")
        float_bad["escrow_accounting"]["worker_payout"] = 999.5
        with self.assertRaises(ValueError):
            rc.normalize_receipt(float_bad)

        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
        float_nodes: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_nodes.append(f"line {node.lineno}: float literal {node.value!r}")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                float_nodes.append(f"line {node.lineno}: float() call")
        self.assertEqual(float_nodes, [], f"Float usage detected in receipt_card.py: {float_nodes}")

    def test_05_self_verification_and_weights_mismatch_alerts(self) -> None:
        self_ver = rc.make_demo_receipt("settled")
        self_ver["reexec_envelopes"][0]["verifier_pubkey"] = self_ver["worker"]["worker_pubkey"]
        norm_a = rc.normalize_receipt(self_ver)
        self.assertEqual(norm_a.verifier.distinct_from_worker, False)
        self.assertEqual(norm_a.status_kind, "alert")
        self.assertTrue(any("SELF_VERIFICATION_VIOLATION" in w for w in norm_a.invariant_warnings))
        svg_a = rc.render_svg_badge(norm_a)
        self.assertIn("Integrity alert", svg_a)
        self.assertIn("SELF_VERIFICATION_VIOLATION", svg_a)

        wrong_w = rc.make_demo_receipt("settled")
        wrong_w["reexec_envelopes"][0]["model_weights_sha256"] = "00" * 32
        norm_b = rc.normalize_receipt(wrong_w)
        self.assertEqual(norm_b.verifier.weights_match_advertised, False)
        self.assertEqual(norm_b.status_kind, "alert")
        self.assertTrue(any("VERIFIER_WEIGHTS_MISMATCH" in w for w in norm_b.invariant_warnings))
        svg_b = rc.render_svg_badge(norm_b)
        self.assertIn("Integrity alert", svg_b)
        self.assertIn("VERIFIER_WEIGHTS_MISMATCH", svg_b)

    def test_06_adversarial_xss_and_xml_injection_neutralization(self) -> None:
        xss_1 = 'Inkling"><script>alert(1)</script><svg onload=alert(2)>'
        xss_2 = "job-' onclick='alert(3)\x00\x07\x0b\x1f"
        xss_3 = '</text><foreignObject><iframe src="https://evil.invalid/x.js"></iframe></foreignObject>'
        xss_4 = ']]><!--<img src=x onerror=alert(4)>--> & "quotes" \'single\''
        xss_5 = "javascript:alert(5)"

        evil = rc.make_demo_receipt("slash")
        evil["job_id"] = xss_2
        evil["advertised_model_id"] = xss_1
        evil["worker"]["worker_id"] = xss_3
        evil["reexec_envelopes"][0]["verifier_id"] = xss_4
        evil["dispute_step"]["claimed_token"] = xss_1
        evil["dispute_step"]["true_top1_token"] = xss_3
        evil["dispute_step"]["reason"] = f"{xss_4} {xss_5}"
        evil["escrow_accounting"]["rail"] = xss_2
        evil["extra_untrusted_note"] = f"{xss_1} {xss_3} {xss_4}"

        bundle = rc.render_both(evil)
        svg = bundle["svg"]
        compact_svg = bundle["compact_svg"]
        html_doc = bundle["html"]

        for label, xml_str in (("svg", svg), ("compact_svg", compact_svg)):
            root = ET.fromstring(xml_str)
            forbidden_tags = {"script", "foreignobject", "iframe", "img", "object", "embed", "a"}
            for elem in root.iter():
                local_tag = elem.tag.rsplit("}", 1)[-1].lower()
                self.assertNotIn(local_tag, forbidden_tags, f"Injected tag <{local_tag}> escaped into {label}")
                for attr_k, attr_v in elem.attrib.items():
                    self.assertFalse(attr_k.lower().startswith("on"), f"Event handler {attr_k} in {label}")
                    self.assertNotIn("javascript:", attr_v.lower(), f"javascript: URI in {label}")
                    self.assertFalse(
                        re.match(r"^\s*(?:https?:)?//", attr_v, re.IGNORECASE),
                        f"External URL attribute {attr_k}={attr_v!r} in {label}",
                    )
            self.assertNotIn("<script>alert", xml_str)
            self.assertNotIn("<img ", xml_str)
            self.assertNotIn("<svg onload", xml_str)
            self.assertNotIn("<foreignObject>", xml_str)
            self.assertNotIn("\x00", xml_str)
            self.assertIn("&lt;script&gt;", xml_str)
            if label == "svg":
                self.assertIn("&lt;img src=x onerror=alert(4)&gt;", xml_str)

        parser = _StrictHTMLAuditParser()
        parser.feed(html_doc)
        parser.close()
        self.assertEqual(parser.balance_errors, [], f"HTML balance errors under XSS payload: {parser.balance_errors}")
        self.assertEqual(parser.stack, [], f"Unclosed tags under XSS payload: {parser.stack}")
        self.assertEqual(parser.inline_handler_hits, [], f"Injected inline handlers: {parser.inline_handler_hits}")
        self.assertEqual(parser.external_attr_hits, [], f"Injected external URLs: {parser.external_attr_hits}")
        self.assertEqual(parser.tag_counts.get("iframe", 0), 0)
        self.assertEqual(parser.tag_counts.get("img", 0), 0)
        self.assertEqual(parser.tag_counts.get("foreignobject", 0), 0)
        self.assertEqual(len(parser.script_blocks), 1)
        self.assertNotIn("alert(1)", parser.script_blocks[0])
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("&#x27;", html_doc)

    def test_07_zero_cdn_zero_dangerous_sinks_html5_and_node_check(self) -> None:
        html_doc = rc.render_html_card(rc.make_demo_receipt("settled"))
        parser = _StrictHTMLAuditParser()
        parser.feed(html_doc)
        parser.close()

        self.assertTrue(html_doc.lstrip().startswith("<!DOCTYPE html>"))
        self.assertEqual(parser.balance_errors, [])
        self.assertEqual(parser.stack, [])
        self.assertEqual(parser.duplicate_ids, [])
        self.assertEqual(parser.inline_handler_hits, [])
        self.assertEqual(parser.external_attr_hits, [])
        self.assertIn("Content-Security-Policy", html_doc)
        self.assertIn("default-src 'none'", html_doc)

        forbidden_sinks = (
            ("inner" + "HTML"),
            ("outer" + "HTML"),
            ("insertAdjacent" + "HTML"),
            ("document." + "write"),
            ("ev" + "al("),
            ("new " + "Function"),
        )
        src_text = MODULE_PATH.read_text(encoding="utf-8")
        for token in forbidden_sinks:
            self.assertNotIn(token, src_text, f"Forbidden sink token in receipt_card.py: {token}")
            self.assertNotIn(token, html_doc, f"Forbidden sink token in rendered HTML: {token}")

        style_text = "\n".join(parser.style_blocks)
        self.assertNotRegex(style_text, re.compile(r"@import\b", re.IGNORECASE))
        self.assertNotRegex(style_text, re.compile(r"url\s*\(\s*['\"]?\s*(?:https?:)?//", re.IGNORECASE))
        for cdn_host in (
            "fonts." + "googleapis.com",
            "fonts." + "gstatic.com",
            "cdn" + "js.cloudflare.com",
            "un" + "pkg.com",
            "jsde" + "livr.net",
        ):
            self.assertNotIn(cdn_host, html_doc.lower())

        node_bin = shutil.which("node")
        if node_bin is not None:
            with tempfile.TemporaryDirectory() as tmpdir:
                js_path = Path(tmpdir) / "card_copy.js"
                js_path.write_text("\n".join(parser.script_blocks), encoding="utf-8")
                proc = subprocess.run([str(node_bin), "--check", str(js_path)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"node --check failed:\n{proc.stderr}")

        no_js_html = rc.render_html_card(rc.make_demo_receipt("settled"), include_copy_script=False)
        p2 = _StrictHTMLAuditParser()
        p2.feed(no_js_html)
        p2.close()
        self.assertEqual(len(p2.script_blocks), 0)
        self.assertIn("script-src 'none'", no_js_html)

    def test_08_wcag_aa_contrast_ratio_audit(self) -> None:
        pal = rc.THEME_PALETTE
        text_pairs = (
            (pal["text"], pal["bg"]),
            (pal["text"], pal["surface"]),
            (pal["text"], pal["panel"]),
            (pal["text_2"], pal["surface"]),
            (pal["text_2"], pal["panel"]),
            (pal["muted"], pal["bg"]),
            (pal["muted"], pal["surface"]),
            (pal["muted"], pal["panel"]),
            (pal["emerald"], pal["emerald_bg"]),
            (pal["emerald"], pal["surface"]),
            (pal["emerald"], pal["panel"]),
            (pal["rose"], pal["rose_bg"]),
            (pal["rose"], pal["surface"]),
            (pal["rose"], pal["panel"]),
            (pal["amber"], pal["amber_bg"]),
            (pal["amber"], pal["surface"]),
            (pal["cyan"], pal["cyan_bg"]),
            (pal["cyan"], pal["panel"]),
        )
        for fg, bg in text_pairs:
            ratio = _wcag_contrast_ratio(fg, bg)
            self.assertGreaterEqual(ratio, 4.5, f"WCAG AA contrast failure: {fg} on {bg} = {ratio:.2f}:1 (< 4.5:1)")

    def test_09_cli_end_to_end_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            svg_a = tmp / "settled.svg"
            compact_a = tmp / "settled_compact.svg"
            html_a = tmp / "settled.html"
            proc_1 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(MODULE_PATH),
                    "--demo",
                    "settled",
                    "--svg-out",
                    str(svg_a),
                    "--compact-svg-out",
                    str(compact_a),
                    "--html-out",
                    str(html_a),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_1.returncode, 0, proc_1.stderr)
            summary = json.loads(proc_1.stdout)
            self.assertEqual(summary["verdict"], "CONSENSUS_VERIFIED_SETTLED")
            self.assertTrue(summary["zero_sum_conserved"])
            self.assertEqual(summary["supply_drift"], 0)
            ET.fromstring(svg_a.read_text(encoding="utf-8"))
            ET.fromstring(compact_a.read_text(encoding="utf-8"))

            in_json = tmp / "slash.json"
            in_json.write_text(json.dumps(rc.make_demo_receipt("slash")), encoding="utf-8")
            svg_b1, svg_b2 = tmp / "s1.svg", tmp / "s2.svg"
            html_b1, html_b2 = tmp / "h1.html", tmp / "h2.html"
            for s_out, h_out in ((svg_b1, html_b1), (svg_b2, html_b2)):
                p = subprocess.run(
                    [sys.executable, "-B", str(MODULE_PATH), str(in_json), "--svg-out", str(s_out), "--html-out", str(h_out)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(svg_b1.read_bytes(), svg_b2.read_bytes())
            self.assertEqual(html_b1.read_bytes(), html_b2.read_bytes())

    def test_10_candor_hygiene_gate_pass_zero_warn_and_clean_tree(self) -> None:
        self.assertTrue(CANDOR_GATE.is_file(), "candor_hygiene_gate.py not found")
        self.assertTrue(README_PATH.is_file(), "README.md not found")

        pycache_hits = list(HERE.rglob("__pycache__")) + list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_hits, [], f"Bytecode clutter found: {pycache_hits}")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            report_json = tmp / "candor.json"
            settled_html = tmp / "settled_receipt_card.html"
            slash_html = tmp / "slash_receipt_card.html"
            settled_html.write_text(rc.render_html_card(rc.make_demo_receipt("settled")), encoding="utf-8")
            slash_html.write_text(rc.render_html_card(rc.make_demo_receipt("slash")), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CANDOR_GATE),
                    str(HERE),
                    str(settled_html),
                    str(slash_html),
                    "--base-dir",
                    str(REPO_ROOT),
                    "--json-out",
                    str(report_json),
                    "--fail-on",
                    "warn",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"candor_hygiene_gate failed:\n{proc.stdout}\n{proc.stderr}")
            report = json.loads(report_json.read_text(encoding="utf-8"))
            self.assertEqual(report["total_blockers"], 0, f"Candor blockers: {report}")
            self.assertEqual(report["total_warnings"], 0, f"Candor warnings: {report}")
            self.assertEqual(report["total_infos"], 0, f"Candor infos: {report}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
