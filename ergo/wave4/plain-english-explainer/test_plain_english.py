#!/usr/bin/env python3
"""Unit and hygiene test suite for plain_english_explainer.py (pure stdlib)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import plain_english_explainer as pee


HERE = Path(__file__).resolve().parent
SCRIPT_PATH = HERE / "plain_english_explainer.py"
SAMPLE_REPORT_PATH = HERE / "SAMPLE-ERGO-PLAIN-ENGLISH.md"
README_PATH = HERE / "README.md"

SAMPLE_TECHNICAL_DOC = """---
title: Multi-Domain Architecture Note
---

# Consensus & Sparse Inference Architecture

This document specifies a sparse MoE architecture quantized to MXFP8 alongside an
unquantized weight-resident circuit for SHA-256 and QWork verification, served with a
speculative draft model, KV cache, and Jinja chat template, plus an ablation proof.

## Cryptography & Addressing

Transactions use BIP-340 Schnorr signatures under Taproot outputs, encoded with Bech32m
and verified against a Merkle root over a Tor v3 .onion transport endpoint.

## DeFi & Formal Verification

Liquidity routing combines a bonding curve, CLMM pools, LVR mitigation, and a TWAP oracle,
while prohibiting Block-0 bundling, revoking upgrade authority, calibrating SlotReferenceFee,
and checking conservation invariants with a Lean 4 formal proof plus custom AcmeCustomToken.
"""

SAMPLE_PLAIN_DOC = """# Simple Team Note

The small team built a clear guide for new readers. Every page uses short words and direct steps.
People can read the rules fast and check each step on their own computer without guesswork.
"""


class TestGlossaryCoverage(unittest.TestCase):
    """Verify glossary size, domain balance, mandated terms, and word-count bounds."""

    def test_minimum_term_count_and_uniqueness(self) -> None:
        glossary = pee.get_glossary()
        self.assertGreaterEqual(len(glossary), 80, "Glossary must contain at least 80 curated terms.")
        seen = set()
        for entry in glossary:
            key = entry.term.lower()
            self.assertNotIn(key, seen, f"Duplicate glossary term: {entry.term}")
            seen.add(key)

    def test_domain_balance(self) -> None:
        counts: dict[str, int] = {}
        for entry in pee.get_glossary():
            counts[entry.category] = counts.get(entry.category, 0) + 1
        self.assertEqual(set(counts.keys()), {"ai_llm", "cryptography", "defi_consensus"})
        for domain, count in counts.items():
            self.assertGreaterEqual(count, 25, f"Expected >= 25 terms in {domain}, got {count}")

    def test_required_prompt_terms_present(self) -> None:
        required_terms = (
            # AI / LLM weights
            "sparse MoE",
            "MXFP4",
            "MXFP8",
            "speculative draft model",
            "weight-resident circuit",
            "ablation proof",
            "Jinja chat template",
            "KV cache",
            # Cryptography
            "SHA-256",
            "QWork",
            "BIP-340 Schnorr",
            "Bech32m",
            "Taproot",
            "Merkle root",
            "Tor v3 .onion",
            ".onion",
            # DeFi / Consensus
            "bonding curve",
            "upgrade authority",
            "CLMM",
            "LVR",
            "TWAP",
            "Block-0 bundling",
            "Lean 4 formal proof",
            "SlotReferenceFee",
        )
        for term in required_terms:
            entry = pee.lookup_term(term)
            self.assertIsNotNone(entry, f"Required term missing from glossary: {term}")

    def test_five_to_twelve_word_plain_english_constraint(self) -> None:
        for entry in pee.get_glossary():
            ws_words = entry.plain_english.split()
            alnum_words = re.findall(r"[A-Za-z0-9]+", entry.plain_english)
            self.assertGreaterEqual(
                len(ws_words),
                5,
                f"Translation too short ({len(ws_words)} words) for {entry.term}: {entry.plain_english!r}",
            )
            self.assertLessEqual(
                len(ws_words),
                12,
                f"Translation too long ({len(ws_words)} words) for {entry.term}: {entry.plain_english!r}",
            )
            self.assertGreaterEqual(
                len(alnum_words),
                5,
                f"Alnum word count too short for {entry.term}: {entry.plain_english!r}",
            )
            self.assertLessEqual(
                len(alnum_words),
                12,
                f"Alnum word count too long ({len(alnum_words)}) for {entry.term}: {entry.plain_english!r}",
            )
            inline_words = entry.inline_plain.split()
            self.assertTrue(1 <= len(inline_words) <= 4, f"Inline plain out of 1-4 word range: {entry.term}")


class TestReadabilityAndJargonScoring(unittest.TestCase):
    """Verify exact Flesch-Kincaid math, deterministic scoring, and translation improvements."""

    def test_syllable_counter_benchmarks(self) -> None:
        expected = {
            "cat": 1,
            "plain": 1,
            "table": 2,
            "simple": 2,
            "algorithm": 4,
            "cryptography": 4,
            "verification": 5,
            "deterministic": 5,
            "autoregressive": 5,
            "CLMM": 4,
            "LVR": 3,
        }
        for word, syl in expected.items():
            self.assertEqual(pee.count_syllables(word), syl, f"Syllable mismatch for {word}")

    def test_exact_flesch_kincaid_formula(self) -> None:
        text = "The cat sat on the mat. The dog ran fast."
        metrics = pee.compute_readability(text)
        self.assertEqual(metrics.word_count, 10)
        self.assertEqual(metrics.sentence_count, 2)
        self.assertEqual(metrics.syllable_count, 10)
        expected_fk = round(max(0.0, 0.39 * (10 / 2) + 11.8 * (10 / 10) - 15.59), 2)
        self.assertEqual(metrics.flesch_kincaid_grade, expected_fk)

    def test_empty_input_safe(self) -> None:
        metrics = pee.compute_readability("   \n\t ")
        self.assertEqual(metrics.word_count, 0)
        self.assertEqual(metrics.flesch_kincaid_grade, 0.0)
        density, matched, unmapped = pee.score_jargon_density("")
        self.assertEqual(density, 0.0)
        self.assertEqual(matched, [])
        self.assertEqual(unmapped, [])

    def test_plain_text_passes_ceiling(self) -> None:
        report = pee.analyze_document(SAMPLE_PLAIN_DOC, source_label="plain.md")
        self.assertEqual(report.jargon_density_before_pct, 0.0)
        self.assertTrue(report.passes_ceiling_before)
        self.assertTrue(report.passes_ceiling_after)
        self.assertEqual(len(report.matched_terms), 0)

    def test_deterministic_scoring_and_grade_reduction(self) -> None:
        r1 = pee.analyze_document(SAMPLE_TECHNICAL_DOC, source_label="spec.md")
        r2 = pee.analyze_document(SAMPLE_TECHNICAL_DOC, source_label="spec.md")
        self.assertEqual(r1, r2, "Analysis must be strictly deterministic.")
        self.assertEqual(pee.render_markdown_report(r1), pee.render_markdown_report(r2))
        self.assertEqual(pee.render_json_report(r1), pee.render_json_report(r2))

        self.assertFalse(r1.passes_ceiling_before, "Dense technical doc should exceed 10% ceiling.")
        self.assertTrue(r1.passes_ceiling_after, "Translated doc should pass 10% ceiling.")
        self.assertGreater(r1.grade_reduction, 3.0, "Translation must significantly reduce FK grade level.")
        self.assertLess(r1.after_metrics.flesch_kincaid_grade, r1.before_metrics.flesch_kincaid_grade)
        self.assertLess(r1.jargon_density_after_pct, r1.jargon_density_before_pct)
        self.assertGreaterEqual(len(r1.matched_terms), 18)

        # Out-of-glossary CamelCase token should be caught as an untranslated trigger.
        unmapped_names = {t.token for t in r1.untranslated_triggers}
        self.assertIn("AcmeCustomToken", unmapped_names)


class TestSideBySideMarkdownAndLiveDemo(unittest.TestCase):
    """Verify rendered Markdown structure and live Ergo README demonstration output."""

    def test_markdown_report_contains_required_sections(self) -> None:
        report = pee.analyze_document(SAMPLE_TECHNICAL_DOC, source_label="spec.md")
        md = pee.render_markdown_report(report)
        required_headings = (
            "# Plain-English Translation Report: `spec.md`",
            "## Plain-English Executive Summary",
            "## Readability & 10%-Ceiling Jargon Scorecard",
            "## Technical ↔ Plain-English Translation Table (Matched Glossary Terms)",
            "## Side-by-Side Section Translation (Technical ↔ Plain English)",
            "## Top Untranslated Jargon Triggers",
            "## Plain-English Rewrite (Full Text)",
        )
        for heading in required_headings:
            self.assertIn(heading, md)
        self.assertIn("| `sparse MoE` | AI / LLM Weights |", md)
        self.assertIn("| `SlotReferenceFee` | DeFi / Consensus |", md)
        self.assertIn("| `BIP-340 Schnorr` | Cryptography |", md)

    def test_json_report_roundtrip(self) -> None:
        report = pee.analyze_document(SAMPLE_TECHNICAL_DOC, source_label="spec.md")
        payload = json.loads(pee.render_json_report(report))
        self.assertEqual(payload["source_label"], "spec.md")
        self.assertTrue(payload["passes_ceiling_after"])
        self.assertGreater(payload["grade_reduction"], 0.0)
        self.assertGreaterEqual(len(payload["matched_terms"]), 18)

    def test_live_sample_ergo_report_matches_source(self) -> None:
        self.assertTrue(SAMPLE_REPORT_PATH.is_file(), "SAMPLE-ERGO-PLAIN-ENGLISH.md must exist.")
        saved = SAMPLE_REPORT_PATH.read_text(encoding="utf-8")
        self.assertIn("## Plain-English Executive Summary", saved)
        self.assertIn("## Technical ↔ Plain-English Translation Table (Matched Glossary Terms)", saved)
        self.assertIn("PASS (<= 10.0%)", saved)

        source_readme = HERE.parents[1] / "artifacts" / "spec" / "Ergo-mxfp8-Qwencoin" / "README.md"
        if source_readme.is_file():
            live_report = pee.analyze_document(
                source_readme.read_text(encoding="utf-8"),
                source_label="artifacts/spec/Ergo-mxfp8-Qwencoin/README.md",
            )
            self.assertGreater(live_report.grade_reduction, 5.0)
            self.assertFalse(live_report.passes_ceiling_before)
            self.assertTrue(live_report.passes_ceiling_after)
            self.assertGreaterEqual(len(live_report.matched_terms), 30)
            self.assertEqual(
                pee.render_markdown_report(live_report).replace("\r\n", "\n"),
                saved.replace("\r\n", "\n"),
                "Saved SAMPLE-ERGO-PLAIN-ENGLISH.md must match live deterministic CLI output.",
            )


class TestCLIExecution(unittest.TestCase):
    """End-to-end subprocess checks invoking the CLI with `python -B`."""

    def _run_cli(self, *args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), *args],
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_cli_glossary_and_lookup(self) -> None:
        res_md = self._run_cli("--glossary")
        self.assertEqual(res_md.returncode, 0, res_md.stderr)
        self.assertIn("Technical-to-Plain-English Curated Glossary", res_md.stdout)

        res_json = self._run_cli("--glossary", "--format", "json")
        self.assertEqual(res_json.returncode, 0, res_json.stderr)
        entries = json.loads(res_json.stdout)
        self.assertGreaterEqual(len(entries), 80)

        res_lookup = self._run_cli("--lookup", "BIP-340 Schnorr")
        self.assertEqual(res_lookup.returncode, 0, res_lookup.stderr)
        self.assertIn("BIP-340 Schnorr", res_lookup.stdout)

        res_missing = self._run_cli("--lookup", "nonexistent_term_xyz")
        self.assertEqual(res_missing.returncode, 1)

    def test_cli_stdin_and_file_output_sanitizes_paths(self) -> None:
        res_score = self._run_cli("-", "--score-only", stdin_text=SAMPLE_TECHNICAL_DOC)
        self.assertEqual(res_score.returncode, 0, res_score.stderr)
        self.assertIn("Ceiling Status After Translation: PASS", res_score.stdout)

        with tempfile.TemporaryDirectory() as tmpdir:
            in_file = Path(tmpdir) / "input_spec.md"
            out_file = Path(tmpdir) / "report.md"
            in_file.write_text(SAMPLE_TECHNICAL_DOC, encoding="utf-8")

            res_file = self._run_cli(str(in_file), "-o", str(out_file))
            self.assertEqual(res_file.returncode, 0, res_file.stderr)
            content = out_file.read_text(encoding="utf-8")
            self.assertIn("# Plain-English Translation Report: `input_spec.md`", content)
            # Absolute temp directory path must never leak into the report header.
            self.assertNotIn(str(Path(tmpdir)), content)


class TestHygieneAndOpsec(unittest.TestCase):
    """Verify pure stdlib imports, zero cache dirs, zero local paths, and zero secrets."""

    def test_pure_stdlib_imports_only(self) -> None:
        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
        stdlib_names = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertIn(root, stdlib_names, f"Non-stdlib import detected: {root}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertIn(root, stdlib_names, f"Non-stdlib import detected: {root}")

    def test_zero_pycache_artifacts(self) -> None:
        pycache_dirs = list(HERE.rglob("__pycache__"))
        pyc_files = list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_dirs, [], f"Unexpected cache directories: {pycache_dirs}")
        self.assertEqual(pyc_files, [], f"Unexpected bytecode files: {pyc_files}")

    def test_zero_local_paths_secrets_or_private_references(self) -> None:
        files_to_scan = [p for p in HERE.iterdir() if p.is_file() and p.suffix in {".py", ".md", ".json", ".txt"}]
        self.assertGreaterEqual(len(files_to_scan), 3)

        # Build patterns dynamically to avoid embedding forbidden literals verbatim.
        local_path_patterns = (
            re.compile(r"[A-Za-z]:\\" + r"(?:Users|Windows|Program Files)\\"),
            re.compile(r"[A-Za-z]:/" + r"(?:Users|Windows|Program Files)/"),
            re.compile(r"(?:^|[\s`'\"(])/(?:Users|home|root)/[A-Za-z0-9._-]+"),
            re.compile(r"inkling-foundry" + r"-private"),
        )
        secret_patterns = (
            re.compile(r"sk" + r"-[A-Za-z0-9]{20,}"),
            re.compile(r"ghp" + r"_[A-Za-z0-9]{20,}"),
            re.compile(r"AKIA" + r"[0-9A-Z]{16}"),
            re.compile(r"-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----"),
            re.compile(r"xox[baprs]" + r"-[A-Za-z0-9-]{16,}"),
        )

        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            for pat in local_path_patterns:
                self.assertIsNone(pat.search(text), f"Hardcoded local path detected in {path.name}: {pat.pattern}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(text), f"Potential secret detected in {path.name}: {pat.pattern}")

        # Verify README exists and documents the tool cleanly.
        self.assertTrue(README_PATH.is_file(), "README.md must exist.")


if __name__ == "__main__":
    unittest.main(verbosity=2)
