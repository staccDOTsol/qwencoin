#!/usr/bin/env python3
"""Automated verification suite for `bookend_hf_cards.py`.

Validates:
1. Pure-stdlib zero-third-party-dep execution in local/staged mode.
2. Exact byte-for-byte YAML frontmatter preservation at line 1 (models, spaces, datasets).
3. Exact preservation of `license:` / `license_name:` / `license_link:` and all existing body text.
4. Exact idempotency (double-apply = 0-byte diff; re-apply after link update replaces ONLY markers).
5. Factual accuracy, marker uniqueness/placement, valid links, and `**You are here**` ladder rows.
6. Zero secrets, zero hardcoded local OS paths, and clean CLI `--dry-run`/`--apply`/`--verify`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bookend_hf_cards as b  # noqa: E402


SAMPLE_ERGO_MXFP8 = """---
library_name: transformers
base_model: Amazon-FMR/Ergo-mxfp8
license: other
license_name: amazon-ergo-open-weight-license
license_link: LICENSE.md
pipeline_tag: text-generation
tags:
- qwencoin
- mxfp8
---

# Amazon Ergo (MXFP8) x Qwencoin (`staccs/Ergo-mxfp8-Qwencoin`)

Technical body with `model-qwencoin-circuits.safetensors` and exact tables.

## License & Regulatory Notice

Verbatim Amazon Ergo Open-Weights License notice.
"""

SAMPLE_TRACKB_MIT = """---
library_name: transformers
base_model: deepseek-ai/DeepSeek-V3.2
license: mit
pipeline_tag: text-generation
tags:
- qwencoin
- sha256
- qwork
- aichat-fyi
---

# DeepSeek-V3.2 x Qwencoin (`staccs/DeepSeek-V3.2-Qwencoin`)

Paired with `model-qwencoin-circuits.safetensors` (`140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`, 252 tensors).
"""

SAMPLE_SPACE_WITH_FENCED_YAML = """---
title: Ergo x Qwencoin Circuit Inspector
emoji: ⚡
sdk: static
app_file: index.html
pinned: false
---

# Static Inspector

Example snippet containing fenced yaml that must NOT confuse frontmatter splitting:

```yaml
---
title: Example
sdk: static
---
```
"""

SAMPLE_DATASET = """---
license: apache-2.0
task_categories:
- text-generation
tags:
- qwencoin
- aichat-fyi
- sft
- dpo
---

# Qwencoin Mid-Thought SFT & DPO Dataset

216 verified records across 145 atomic actions.
"""

SAMPLE_OFFLINE_V2 = """---
license: apache-2.0
base_model: thinkingmachines/Inkling-2-Mini
tags:
  - onnx
  - qwork
---

# Inkling-2-Mini (IQ4_NL) — Self-Contained In-Weights QWork v2 ONNX Bundle

> Zero Network / Zero Chain / Zero Wallet Activity.
"""


class TestBookendHFCards(unittest.TestCase):
    def test_ergo_flagship_roundtrip_and_idempotency(self) -> None:
        out1 = b.apply_bookends(SAMPLE_ERGO_MXFP8, "staccs/Ergo-mxfp8-Qwencoin", "model")
        res = b.validate_bookended_card(
            out1,
            before=SAMPLE_ERGO_MXFP8,
            repo_id="staccs/Ergo-mxfp8-Qwencoin",
            repo_type="model",
        )
        self.assertTrue(res.ok, msg=f"Validation failed: {res.errors}")
        self.assertEqual(res.idempotent_diff_bytes, 0)
        self.assertTrue(out1.startswith("---\nlibrary_name: transformers\n"))
        self.assertIn("Amazon Ergo Open-Weights License", out1)
        self.assertIn("Flagship 1.1T MoE", out1)
        self.assertIn("**You are here**", out1)
        self.assertIn("**In Plain English:**", out1)
        self.assertIn("**Research & Candor Notice:**", out1)
        self.assertIn("not financial or investment advice", out1)
        self.assertIn("valid signatures do not prove distinct human operators", out1)

        # Double-apply = 0-byte diff
        out2 = b.apply_bookends(out1, "staccs/Ergo-mxfp8-Qwencoin", "model")
        self.assertEqual(out1, out2)

        # Strip restores exact original frontmatter + body
        stripped = b.strip_bookends(out1)
        self.assertEqual(stripped, b.normalize_lf(SAMPLE_ERGO_MXFP8))

    def test_trackb_mit_dynamic_ladder_and_license(self) -> None:
        out = b.apply_bookends(
            SAMPLE_TRACKB_MIT,
            "staccs/DeepSeek-V3.2-Qwencoin",
            "model",
            dataset_url="https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo",
        )
        res = b.validate_bookended_card(
            out,
            before=SAMPLE_TRACKB_MIT,
            repo_id="staccs/DeepSeek-V3.2-Qwencoin",
            repo_type="model",
            dataset_url="https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo",
        )
        self.assertTrue(res.ok, msg=f"Validation failed: {res.errors}")
        self.assertIn("MIT License", out)
        self.assertIn("`staccs/DeepSeek-V3.2-Qwencoin`", out)
        self.assertIn("https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo", out)
        self.assertIn("**You are here**", out)

    def test_space_fenced_yaml_not_corrupted(self) -> None:
        out = b.apply_bookends(
            SAMPLE_SPACE_WITH_FENCED_YAML,
            "staccs/qwencoin-circuit-inspector",
            "space",
        )
        res = b.validate_bookended_card(
            out,
            before=SAMPLE_SPACE_WITH_FENCED_YAML,
            repo_id="staccs/qwencoin-circuit-inspector",
            repo_type="space",
        )
        self.assertTrue(res.ok, msg=f"Validation failed: {res.errors}")
        self.assertIn("```yaml\n---\ntitle: Example\nsdk: static\n---\n```", out)

    def test_dataset_midthought_specialization(self) -> None:
        out = b.apply_bookends(
            SAMPLE_DATASET,
            "staccs/qwencoin-aichat-midthought-sft-dpo",
            "dataset",
        )
        res = b.validate_bookended_card(
            out,
            before=SAMPLE_DATASET,
            repo_id="staccs/qwencoin-aichat-midthought-sft-dpo",
            repo_type="dataset",
        )
        self.assertTrue(res.ok, msg=f"Validation failed: {res.errors}")
        self.assertIn("216", out)
        self.assertIn("172/172", out)
        self.assertIn("Apache-2.0", out)

    def test_offline_onnx_v2_honesty_preserved(self) -> None:
        out = b.apply_bookends(
            SAMPLE_OFFLINE_V2,
            "staccs/inkling-2-mini-iq4nl-qwork-v2",
            "model",
        )
        res = b.validate_bookended_card(
            out,
            before=SAMPLE_OFFLINE_V2,
            repo_id="staccs/inkling-2-mini-iq4nl-qwork-v2",
            repo_type="model",
        )
        self.assertTrue(res.ok, msg=f"Validation failed: {res.errors}")
        self.assertIn("zero network, zero chain, zero wallet activity", out)
        self.assertIn("Zero Network / Zero Chain / Zero Wallet Activity.", out)

    def test_reapply_updates_only_bookends_when_links_added(self) -> None:
        v1 = b.apply_bookends(SAMPLE_ERGO_MXFP8, "staccs/Ergo-mxfp8-Qwencoin", "model")
        v2 = b.apply_bookends(
            v1,
            "staccs/Ergo-mxfp8-Qwencoin",
            "model",
            extra_links=[("Live Explorer", "https://aichat.fyi/graph")],
        )
        self.assertNotEqual(v1, v2)
        self.assertEqual(b.strip_bookends(v1), b.strip_bookends(v2))
        self.assertEqual(v2.count(b.TOP_START), 1)
        self.assertEqual(v2.count(b.BOTTOM_END), 1)
        self.assertIn("https://aichat.fyi/graph", v2)

    def test_validator_rejects_corrupted_yaml_or_secret(self) -> None:
        good = b.apply_bookends(SAMPLE_ERGO_MXFP8, "staccs/Ergo-mxfp8-Qwencoin", "model")
        # Text inserted above ---
        bad_yaml = "oops\n" + good
        res_yaml = b.validate_bookended_card(
            bad_yaml, before=SAMPLE_ERGO_MXFP8, repo_id="staccs/Ergo-mxfp8-Qwencoin", repo_type="model"
        )
        self.assertFalse(res_yaml.ok)

        # Secret injected
        fake_tok = "hf_" + "A" * 28
        bad_secret = good.replace("Technical body", f"Technical body {fake_tok}")
        res_sec = b.validate_bookended_card(
            bad_secret, before=SAMPLE_ERGO_MXFP8, repo_id="staccs/Ergo-mxfp8-Qwencoin", repo_type="model"
        )
        self.assertFalse(res_sec.ok)
        self.assertFalse(res_sec.checks["zero_secrets_and_local_paths"])

    def test_cli_local_file_dry_run_apply_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            readme = Path(tmp) / "README.md"
            readme.write_text(SAMPLE_TRACKB_MIT, encoding="utf-8", newline="\n")
            script = str(HERE / "bookend_hf_cards.py")

            # dry-run leaves file untouched
            r_dry = subprocess.run(
                [sys.executable, "-B", script, "--file", str(readme), "--repo-id", "staccs/DeepSeek-V3.2-Qwencoin", "--dry-run"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dry.returncode, 0, msg=r_dry.stderr)
            self.assertEqual(readme.read_text(encoding="utf-8"), SAMPLE_TRACKB_MIT)

            # apply writes in-place cleanly
            r_app = subprocess.run(
                [sys.executable, "-B", script, "--file", str(readme), "--repo-id", "staccs/DeepSeek-V3.2-Qwencoin", "--apply"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_app.returncode, 0, msg=r_app.stderr)
            payload1 = json.loads(r_app.stdout)
            self.assertTrue(payload1["changed"])

            # second apply reports changed=False (0-byte diff)
            r_app2 = subprocess.run(
                [sys.executable, "-B", script, "--file", str(readme), "--repo-id", "staccs/DeepSeek-V3.2-Qwencoin", "--apply"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_app2.returncode, 0, msg=r_app2.stderr)
            payload2 = json.loads(r_app2.stdout)
            self.assertFalse(payload2["changed"])
            self.assertEqual(payload1["sha256"], payload2["sha256"])

            # verify passes
            r_ver = subprocess.run(
                [sys.executable, "-B", script, "--file", str(readme), "--repo-id", "staccs/DeepSeek-V3.2-Qwencoin", "--verify"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ver.returncode, 0, msg=r_ver.stderr)
            self.assertTrue(json.loads(r_ver.stdout)["ok"])

    def test_source_hygiene_zero_local_paths_or_secrets(self) -> None:
        forbidden = [
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"[A-Za-z]:/Users/"),
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"hugginface", re.IGNORECASE),
        ]
        for fname in ("bookend_hf_cards.py", "test_bookend_hf_cards.py", "README.md"):
            fpath = HERE / fname
            if not fpath.is_file():
                continue
            text = fpath.read_text(encoding="utf-8")
            for pat in forbidden:
                # Ignore the regex definitions themselves inside source files
                for lineno, line in enumerate(text.splitlines(), 1):
                    if "re.compile(" in line:
                        continue
                    self.assertIsNone(
                        pat.search(line),
                        msg=f"Hygiene pattern {pat.pattern} matched {fname}:L{lineno}: {line}",
                    )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestBookendHFCards)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if result.wasSuccessful():
        print("ALL_CARD_BOOKENDER_TESTS_PASS")
        raise SystemExit(0)
    raise SystemExit(1)
