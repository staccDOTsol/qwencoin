#!/usr/bin/env python3
"""Unit, integration, clean-pass, and self-hygiene tests for candor_hygiene_gate.py.

Run with:
    python -B test_candor_gate.py
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

GATE_DIR = Path(__file__).resolve().parent
if str(GATE_DIR) not in sys.path:
    sys.path.insert(0, str(GATE_DIR))

import candor_hygiene_gate as gate  # noqa: E402


class TestPositiveHypeAndOverclaims(unittest.TestCase):
    """Ensure 100% detection of synthetic financial-promotion, hype, and overclaim fixtures."""

    def test_all_hype_phrases_blocked(self) -> None:
        fixtures = [
            ("hype_up_only", "Our bonding curve floor only goes up forever!"),
            ("hype_up_only", "Tokenomics are strictly up-only with number go up math."),
            ("hype_paying_holders", "Memecoins mined on-chain, paying their holders in BTC."),
            ("hype_anti_rug_guarantee", "Protected by an anti-rug guarantee and rug-proof vault."),
            ("hype_apr_apy_promise", "Stake now to earn 140% APR or 250% APY passive income."),
            ("hype_apr_apy_promise", "Earn an annualized yield of 18.5% APY automatically."),
            ("hype_price_liquidity_guarantee", "Enjoy a price floor guarantee and guaranteed liquidity."),
            ("hype_price_liquidity_guarantee", "Risk-free return — you cannot lose money here."),
            ("hype_buy_now_slogan", "Buy now and ape in before the next 100x to the moon!"),
        ]
        for expected_rule, text in fixtures:
            with self.subTest(expected_rule=expected_rule, text=text):
                res = gate.scan_text(text, display_path="fixture.md", ext=".md")
                rule_ids = {f.rule_id for f in res.findings if f.severity == "BLOCKER"}
                self.assertIn(expected_rule, rule_ids, f"Missed {expected_rule} on: {text}")
                self.assertEqual(res.status, "FAIL")

    def test_all_overstated_crypto_and_decentralization_claims_blocked(self) -> None:
        fixtures = [
            (
                "overclaim_pow_proves_chat",
                "A valid QWork hash proves which GPU ran chat inference.",
            ),
            (
                "overclaim_pow_proves_chat",
                "This chain runs LLM inference in consensus on every block.",
            ),
            (
                "overclaim_pow_proves_chat",
                "Our protocol delivers cryptographic Proof of Thinking on mainnet.",
            ),
            (
                "overclaim_sig_proves_identity",
                "Valid signatures prove distinct human operators across the network.",
            ),
            (
                "overclaim_sig_proves_identity",
                "Public addresses prove real-world identity for each node.",
            ),
            (
                "overclaim_sybil_proof_absolute",
                "We built a sybil-proof social graph using on-chain covenants.",
            ),
            (
                "overclaim_unqualified_immutability_or_decentralization",
                "The network is fully decentralized with zero single points of failure.",
            ),
            (
                "overclaim_no_operator_off_switch",
                "There are no API keys. No operator-held off switch exists anywhere.",
            ),
            (
                "overclaim_unqualified_audit",
                "Our smart contracts are fully audited and 100% bug-free.",
            ),
        ]
        for expected_rule, text in fixtures:
            with self.subTest(expected_rule=expected_rule, text=text):
                res = gate.scan_text(text, display_path="fixture.md", ext=".md")
                rule_ids = {f.rule_id for f in res.findings if f.severity == "BLOCKER"}
                self.assertIn(expected_rule, rule_ids, f"Missed {expected_rule} on: {text}")
                self.assertEqual(res.status, "FAIL")

    def test_decentralized_claim_conflicts_with_beta_admin_keys(self) -> None:
        doc = (
            "# Protocol Overview\n\n"
            "Our ledger is decentralized and immutable.\n"
            "During launch, an admin key controls emergency pauses on the single seed.\n"
        )
        res = gate.scan_text(doc, display_path="PROTOCOL.md", ext=".md")
        rule_ids = {f.rule_id for f in res.findings if f.severity == "BLOCKER"}
        self.assertIn("overclaim_decentralized_with_beta_keys", rule_ids)


class TestSecretsAndLocalPaths(unittest.TestCase):
    """Ensure 100% detection of leaked secrets and workstation paths (with redaction)."""

    def test_secret_fixtures_detected_and_redacted(self) -> None:
        # Constructed dynamically so zero literal secrets exist in this test source file.
        fake_hf = "hf_" + ("A1b2C3d4E5" * 3)
        fake_ghp = "ghp_" + ("9z8Y7x6W5v" * 3)
        fake_gh_fine = "github_pat_" + ("1a2B3c4D5e6F7g8H9i0J" * 2)
        fake_sk = "sk-proj-" + ("AbCdEfGhIjKlMnOpQrStUvWxYz" * 1)
        fake_aws = "AKIA" + ("1234567890ABCDEF")
        fake_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        fake_url = "https://" + "alice" + ":" + "S3cr3tP4ss!" + "@rpc.example.internal:8332"

        cases = [
            ("secret_hf_token", f"token = '{fake_hf}'", fake_hf),
            ("secret_gh_pat", f"GH_TOKEN={fake_ghp}", fake_ghp),
            ("secret_gh_fine_pat", f"PAT={fake_gh_fine}", fake_gh_fine),
            ("secret_openai_key", f"OPENAI_API_KEY={fake_sk}", fake_sk),
            ("secret_aws_access_key", f"aws_access_key_id={fake_aws}", fake_aws),
            ("secret_private_key_pem", fake_pem, fake_pem),
            ("secret_credentialed_url", f"rpc_url = {fake_url}", fake_url),
        ]
        for expected_rule, line, raw_secret in cases:
            with self.subTest(expected_rule=expected_rule):
                res = gate.scan_text(line, display_path="config.txt", ext=".txt")
                matches = [f for f in res.findings if f.rule_id == expected_rule]
                self.assertTrue(matches, f"Expected {expected_rule} to trigger")
                self.assertEqual(matches[0].severity, "BLOCKER")
                self.assertNotIn(raw_secret, matches[0].excerpt, "Raw secret leaked in excerpt!")

    def test_local_workstation_paths_detected(self) -> None:
        # Constructed dynamically so zero literal workstation paths exist in test source.
        win_bs = "C:" + "\\Us" + "ers\\" + "alice\\workspace\\model.safetensors"
        win_fs = "D:" + "/Us" + "ers/" + "bob/repo/README.md"
        mac_p = "/Us" + "ers/" + "carol/projects/app.py"
        lin_p = "/ho" + "me/" + "dave/node/config.json"
        wsl_p = "/mn" + "t/c/Us" + "ers/" + "eve/scratch"

        cases = [
            ("local_path_windows_users", f"path = '{win_bs}'"),
            ("local_path_windows_users_fwd", f"model: {win_fs}"),
            ("local_path_macos_users", f"open('{mac_p}')"),
            ("local_path_linux_home", f"cd {lin_p}"),
            ("local_path_wsl_users", f"root = {wsl_p}"),
        ]
        for expected_rule, line in cases:
            with self.subTest(expected_rule=expected_rule):
                res = gate.scan_text(line, display_path="notes.md", ext=".md")
                rule_ids = {f.rule_id for f in res.findings if f.severity == "BLOCKER"}
                self.assertIn(expected_rule, rule_ids)

    def test_secrets_and_paths_detected_even_inside_fenced_code_blocks(self) -> None:
        fake_hf = "hf_" + ("Z9y8X7w6V5" * 3)
        win_bs = "C:" + "\\Us" + "ers\\" + "dev\\secret.bin"
        doc = f"```bash\nexport HF_TOKEN={fake_hf}\ncat {win_bs}\n```\n"
        res = gate.scan_text(doc, display_path="doc.md", ext=".md")
        rule_ids = {f.rule_id for f in res.findings if f.severity == "BLOCKER"}
        self.assertIn("secret_hf_token", rule_ids)
        self.assertIn("local_path_windows_users", rule_ids)


class TestDisclosuresAndJargonCeiling(unittest.TestCase):
    """Test missing disclosures, 10%-ceiling jargon density, and glossary suggestions."""

    def test_missing_disclosures_and_jargon_ceiling_flagged(self) -> None:
        dense_card = (
            "---\n"
            "base_model: org/example-moe\n"
            "license: apache-2.0\n"
            "---\n\n"
            "# Example Qwencoin Sparse MoE Card\n\n"
            "This sparse MoE uses MXFP8, MXFP4, BF16, safetensors, a weight-resident circuit, "
            "QWork/1, a bonding curve, CLOB perps, AMM liquidity pools, HTLC atomic swaps, "
            "Bech32m, BIP-340 Schnorr covenants, CTV, CSFS, OP_CAT, Lean 4 proofs, SFT, DPO, "
            "and dual-index CSR ablations on a live mainnet social graph.\n\n"
            "Operators run sparse MoE with MXFP8 QWork/1 bonding curve CLOB perps AMM "
            "weight-resident circuit Lean 4 proofs and safetensors dual-index verification.\n"
        )
        res = gate.scan_text(dense_card, display_path="README.md", ext=".md")
        self.assertEqual(res.blocker_count, 0)
        warn_ids = {f.rule_id for f in res.findings if f.severity == "WARN"}
        self.assertIn("missing_non_investment_disclosure", warn_ids)
        self.assertIn("missing_beta_scope_candor", warn_ids)
        self.assertIn("missing_explicit_non_claims", warn_ids)
        self.assertIn("jargon_above_10pct_ceiling", warn_ids)
        self.assertGreater(res.jargon.jargon_density_pct, 10.0)

        suggested_terms = {g.term: g.plain_english for g in res.jargon.glossary_suggestions}
        self.assertIn("bonding curve", suggested_terms)
        self.assertIn("vending machine", suggested_terms["bonding curve"])
        self.assertIn("sparse MoE", suggested_terms)
        self.assertIn("small fraction", suggested_terms["sparse MoE"])
        self.assertIn("weight-resident circuit", suggested_terms)
        self.assertIn("weight file", suggested_terms["weight-resident circuit"])
        self.assertIn("Lean 4", suggested_terms)
        self.assertIn("proof checker", suggested_terms["Lean 4"])

    def test_clean_candid_plain_english_card_passes_zero_blockers_zero_warns(self) -> None:
        clean_card = (
            "---\n"
            "base_model: org/example-open-model\n"
            "license: apache-2.0\n"
            "---\n\n"
            "# Example Open-Weight Research Model\n\n"
            "> **In Plain English:** This research checkpoint pairs a regular open-weight "
            "language model with a small verification table stored directly in its files so "
            "anyone can check hashes offline on their own computer.\n"
            ">\n"
            "> **Research & Candor Notice:** Experimental, unaudited open-source research "
            "software running on a small-scale beta network. This is not financial or "
            "investment advice, and there is no guarantee of price, liquidity, or return.\n\n"
            "## Verification Scope & Beta Candor\n\n"
            "- Verified locally in April 2025: deterministic hash checks guarantee bit-exact "
            "integer parity across reference vectors (example RPC placeholder: "
            "`http://user:pass@127.0.0.1:8332`).\n"
            "- Not LLM inference in consensus.\n"
            "- Explicit non-claims: a valid QWork hash proves the work-function output, not "
            "which GPU ran chat; valid signatures do not prove distinct human operators; "
            "public addresses do not prove real-world identity.\n\n"
            "## Usage\n\n"
            "Download the files, verify the SHA-256 checksums locally, and run the offline "
            "unit tests before connecting to any peer.\n"
        )
        res = gate.scan_text(clean_card, display_path="README.md", ext=".md")
        self.assertEqual(res.blocker_count, 0, f"Unexpected blockers: {res.findings}")
        self.assertEqual(res.warn_count, 0, f"Unexpected warnings: {res.findings}")
        self.assertEqual(res.status, "PASS")

    def test_drop_in_candor_block_clears_dense_card_warnings(self) -> None:
        dense_card = (
            "---\n"
            "base_model: org/example-moe\n"
            "license: apache-2.0\n"
            "---\n\n"
            "> **In Plain English:** This open-weight AI checkpoint bundles verification math "
            "directly inside its weight files (a *weight-resident circuit*) alongside a *sparse MoE* "
            "model (an AI that activates only a small fraction of specialists per word) so users can "
            "verify hashes and proof-of-work math locally without trusting a remote API.\n"
            ">\n"
            "> **Research & Candor Notice:** Experimental, unaudited open-source research software "
            "on a small-scale beta network — **not financial or investment advice**, and no promise "
            "of price, liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the "
            "work-function output, not which GPU ran chat; valid signatures do not prove distinct "
            "human operators; public addresses do not prove real-world identity.\n\n"
            "# Example Sparse MoE Card\n\n"
            "Uses MXFP8, MXFP4, BF16, safetensors, QWork/1, CLOB, AMM, and BIP-340 Schnorr on mainnet.\n"
        )
        res = gate.scan_text(dense_card, display_path="README.md", ext=".md")
        self.assertEqual(res.blocker_count, 0, f"Unexpected blockers: {res.findings}")
        self.assertEqual(res.warn_count, 0, f"Drop-in block left warnings: {res.findings}")
        self.assertEqual(res.status, "PASS")

    def test_html_and_json_scanning(self) -> None:
        html_doc = (
            "<html><head><style>.a{color:red}</style><script>const x=1;</script></head>"
            "<body><h1>Launch</h1><p>Buy now for 99% APY guaranteed profit!</p></body></html>"
        )
        res_html = gate.scan_text(html_doc, display_path="index.html", ext=".html")
        rule_ids = {f.rule_id for f in res_html.findings if f.severity == "BLOCKER"}
        self.assertIn("hype_buy_now_slogan", rule_ids)
        self.assertIn("hype_apr_apy_promise", rule_ids)

        json_doc = json.dumps({"tagline": "floor only goes up", "apr": "500% APR"})
        res_json = gate.scan_text(json_doc, display_path="meta.json", ext=".json")
        j_ids = {f.rule_id for f in res_json.findings if f.severity == "BLOCKER"}
        self.assertIn("hype_up_only", j_ids)
        self.assertIn("hype_apr_apy_promise", j_ids)


class TestCLIEndToEndAndSelfHygiene(unittest.TestCase):
    """Test CLI exit codes, report serialization, live reports, and self-hygiene."""

    def test_cli_exit_codes_and_report_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dirty = root / "dirty.md"
            dirty.write_text("# Promo\nBuy now! Floor only goes up!\n", encoding="utf-8")
            clean = root / "clean.md"
            clean.write_text("# Notes\nPlain engineering notes with zero hype.\n", encoding="utf-8")
            j_out = root / "out" / "report.json"
            m_out = root / "out" / "report.md"

            rc_dirty = gate.main(
                [str(dirty), "--base-dir", str(root), "--json-out", str(j_out), "--md-out", str(m_out)]
            )
            self.assertEqual(rc_dirty, 1)
            payload = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["verdict"], "BLOCKED")
            self.assertGreaterEqual(payload["total_blockers"], 2)
            self.assertEqual(payload["files"][0]["path"], "dirty.md")
            self.assertIn("BLOCKER Findings", m_out.read_text(encoding="utf-8"))

            rc_clean = gate.main([str(clean), "--base-dir", str(root)])
            self.assertEqual(rc_clean, 0)

    def test_pure_stdlib_imports_only(self) -> None:
        allowed_local = {"candor_hygiene_gate"}
        stdlib = set(sys.stdlib_module_names)
        for py_file in (GATE_DIR / "candor_hygiene_gate.py", GATE_DIR / "test_candor_gate.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib | allowed_local, f"Non-stdlib import {top} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib | allowed_local, f"Non-stdlib import {top} in {py_file.name}")

    def test_owned_directory_zero_secrets_zero_local_paths_zero_pycache(self) -> None:
        pycaches = list(GATE_DIR.rglob("__pycache__"))
        self.assertEqual(pycaches, [], f"Found __pycache__ directories: {pycaches}")

        for fpath in sorted(GATE_DIR.rglob("*")):
            if not fpath.is_file():
                continue
            rel = fpath.relative_to(GATE_DIR).as_posix()
            text = fpath.read_text(encoding="utf-8", errors="replace")
            # Check secrets & local paths strictly across EVERY file in our owned directory
            res = gate.scan_text(text, display_path=rel, ext=fpath.suffix.lower())
            leak_findings = [
                f for f in res.findings if f.category in ("secret", "local_path")
            ]
            self.assertEqual(leak_findings, [], f"Leak found in {rel}: {leak_findings}")

        # Verify README.md itself passes the full candor gate cleanly (0 blockers, 0 warnings)
        readme = GATE_DIR / "README.md"
        if readme.is_file():
            r_res = gate.scan_text(readme.read_text(encoding="utf-8"), display_path="README.md", ext=".md")
            self.assertEqual(r_res.blocker_count, 0, f"README blockers: {r_res.findings}")
            self.assertEqual(r_res.warn_count, 0, f"README warnings: {r_res.findings}")

    def test_live_audit_reports_valid_and_present(self) -> None:
        j_path = GATE_DIR / "CANDOR-AUDIT-REPORT.json"
        m_path = GATE_DIR / "CANDOR-AUDIT-REPORT.md"
        self.assertTrue(j_path.is_file(), "Missing CANDOR-AUDIT-REPORT.json")
        self.assertTrue(m_path.is_file(), "Missing CANDOR-AUDIT-REPORT.md")

        data = json.loads(j_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["files_scanned"], 40)
        self.assertGreaterEqual(data["virtual_cards_scanned"], 4)
        self.assertIn(data["verdict"], ("PASS", "PASS_WITH_WARNINGS", "BLOCKED"))
        # Confirm every file path in JSON is repo-relative (no drive letters or /Users/)
        for entry in data["files"]:
            p = entry["path"]
            self.assertNotIn(":\\", p)
            self.assertNotIn(":/", p)
            self.assertFalse(p.startswith("/Users/"))
            self.assertFalse(p.startswith("/home/"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
