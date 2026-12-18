#!/usr/bin/env python3
"""Comprehensive verification suite for ``space_mirror_packager.py`` (pure stdlib)."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent
if str(PACK_DIR) not in sys.path:
    sys.path.insert(0, str(PACK_DIR))

import space_mirror_packager as smp  # noqa: E402


CLEAN_SYNTHETIC_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Pay4Inference Synthetic Cockpit</title>
<style>
  body { background: #07090F; color: #F1F5F9; font-family: sans-serif; }
</style>
</head>
<body>
  <main id="app">
    <h1>Pay4Inference</h1>
    <p>Experimental, unaudited open-source research software.</p>
  </main>
  <script>
    (function () {
      var el = document.getElementById("app");
      if (el) {
        el.setAttribute("data-ready", "true");
      }
    })();
  </script>
</body>
</html>
"""

CLEAN_INLINE_STYLE_ATTR_HTML = (
    "<!DOCTYPE html>\r\n"
    "<html lang=\"en\">\r\n"
    "<head>\r\n"
    "<meta charset=\"utf-8\">\r\n"
    "<title>Pay4Inference Inline Style Test</title>\r\n"
    "<style>\r\nbody { color: #F1F5F9; }\r\n</style>\r\n"
    "</head>\r\n"
    "<body>\r\n"
    "<div style=\"padding: 8px\">Ready</div>\r\n"
    "<script>\r\nconst v = 42;\r\n</script>\r\n"
    "</body>\r\n"
    "</html>\r\n"
)


def _discover_live_dashboard() -> Path | None:
    anchor = PACK_DIR.resolve()
    for parent in (anchor, *anchor.parents):
        candidate = parent / "pay4vwork" / "protocol" / "pay4inference_dash.html"
        if candidate.is_file():
            return candidate
    return None


class SpaceMirrorPackagerTests(unittest.TestCase):
    def test_sri_and_ipfs_cid_v1_known_vectors(self) -> None:
        # Well-known IPFS raw sha2-256 CIDv1 of empty bytes b""
        empty_cid = smp.ipfs_cid_v1_raw(b"")
        self.assertEqual(
            empty_cid,
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        )
        self.assertEqual(smp.decode_ipfs_cid_v1_raw(empty_cid), hashlib.sha256(b"").digest())

        payload = b"pay4inference-sri-vector"
        for alg in ("sha256", "sha384", "sha512"):
            expected = f"{alg}-{base64.b64encode(hashlib.new(alg, payload).digest()).decode('ascii')}"
            self.assertEqual(smp.sri_digest(payload, alg), expected)

        cid = smp.ipfs_cid_v1_raw(payload)
        self.assertTrue(cid.startswith("bafkrei"))
        self.assertEqual(smp.decode_ipfs_cid_v1_raw(cid), hashlib.sha256(payload).digest())

        with self.assertRaises(ValueError):
            smp.decode_ipfs_cid_v1_raw("z" + cid[1:])
        with self.assertRaises(ValueError):
            smp.decode_ipfs_cid_v1_raw("baaa")

    def test_package_all_four_mirrors_zero_inline_style_attrs(self) -> None:
        html_bytes = CLEAN_SYNTHETIC_HTML.encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "deploy-pack"
            manifest = smp.package_mirrors(html_bytes, out_dir)
            self.assertEqual(
                sorted(manifest["mirrors"].keys()),
                [
                    "aichat_fyi_infer",
                    "github_pages",
                    "hf_space_pay4inference",
                    "ipfs_static_archive",
                ],
            )
            self.assertTrue(manifest["candor_hygiene"]["pass_strict"])
            self.assertEqual(manifest["candor_hygiene"]["total_blockers"], 0)
            self.assertEqual(manifest["candor_hygiene"]["total_warnings"], 0)

            # Byte-identical HTML across all 4 mirrors
            html_paths = [
                out_dir / "mirrors/aichat-fyi-infer/tools/pay4inference_dash.html",
                out_dir / "mirrors/hf-space-pay4inference/index.html",
                out_dir / "mirrors/github-pages/index.html",
                out_dir / "mirrors/ipfs-static-archive/index.html",
            ]
            for hp in html_paths:
                self.assertTrue(hp.is_file())
                self.assertEqual(hp.read_bytes(), html_bytes)

            # Zero 'unsafe-inline' anywhere when no inline style="..." attrs exist
            for mirror_key in ("aichat_fyi_infer", "hf_space_pay4inference", "github_pages", "ipfs_static_archive"):
                csp = manifest["mirrors"][mirror_key]["csp"]
                self.assertNotIn("'unsafe-inline'", csp)
                self.assertNotIn("'unsafe-eval'", csp)

            # HF Space allows Hugging Face iframe embedding; other 3 forbid framing
            self.assertIn(
                "frame-ancestors https://huggingface.co https://*.hf.space",
                manifest["mirrors"]["hf_space_pay4inference"]["csp"],
            )
            for mirror_key in ("aichat_fyi_infer", "github_pages", "ipfs_static_archive"):
                self.assertIn("frame-ancestors 'none'", manifest["mirrors"][mirror_key]["csp"])

            # Verify HF frontmatter
            hf_readme = (out_dir / "mirrors/hf-space-pay4inference/README.md").read_text(
                encoding="utf-8"
            )
            fm = smp.validate_hf_space_frontmatter(hf_readme)
            self.assertEqual(fm["sdk"], "static")
            self.assertEqual(fm["app_file"], "index.html")
            self.assertIs(fm["pinned"], False)

            # Verify GitHub Pages _headers + .nojekyll
            self.assertTrue((out_dir / "mirrors/github-pages/.nojekyll").is_file())
            headers_text = (out_dir / "mirrors/github-pages/_headers").read_text(encoding="utf-8")
            routes = smp.parse_and_validate_headers_file(headers_text)
            self.assertEqual(routes["/*"]["X-Content-Type-Options"], "nosniff")
            self.assertEqual(routes["/*"]["X-Frame-Options"], "DENY")

            # Verify IPFS archive manifest
            ipfs_manifest = json.loads(
                (out_dir / "mirrors/ipfs-static-archive/ipfs-archive-manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(ipfs_manifest["entrypoint_cid_v1_raw"], smp.ipfs_cid_v1_raw(html_bytes))
            self.assertTrue(ipfs_manifest["chunking"]["single_chunk_raw_cid_exact"])

            # Fail-closed verify_pack
            verified = smp.verify_pack(out_dir)
            self.assertEqual(verified["verdict"], "VERIFIED_PASS")
            self.assertEqual(verified["mirrors_verified"], 4)

    def test_inline_style_attrs_and_crlf_csp_hash_normalization(self) -> None:
        raw = CLEAN_INLINE_STYLE_ATTR_HTML.encode("utf-8")
        inspection = smp.inspect_html(raw)
        self.assertTrue(inspection.has_crlf)
        self.assertEqual(inspection.inline_style_attr_count, 1)
        self.assertEqual(len(inspection.inline_scripts), 1)
        # HTML5 spec normalizes CRLF -> LF before CSP hashing
        expected_script_sri = smp.sri_digest(b"\nconst v = 42;\n", "sha256")
        self.assertEqual(inspection.inline_scripts[0].sri_sha256, expected_script_sri)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "pack"
            manifest = smp.package_mirrors(raw, out_dir)
            gh_csp = manifest["mirrors"]["github_pages"]["csp"]
            self.assertIn(f"script-src 'self' '{expected_script_sri}'", gh_csp)
            self.assertIn("style-src-elem 'self' 'sha256-", gh_csp)
            self.assertIn("style-src-attr 'unsafe-inline'", gh_csp)
            self.assertEqual(smp.verify_pack(out_dir)["verdict"], "VERIFIED_PASS")

    def test_deterministic_bit_for_bit_reproducibility_and_idempotent_rebuild(self) -> None:
        html_bytes = CLEAN_SYNTHETIC_HTML.encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "run-a"
            dir_b = Path(tmp) / "run-b"
            m_a = smp.package_mirrors(html_bytes, dir_a)
            m_b = smp.package_mirrors(html_bytes, dir_b)
            self.assertEqual(m_a, m_b)

            files_a = sorted(p.relative_to(dir_a).as_posix() for p in dir_a.rglob("*") if p.is_file())
            files_b = sorted(p.relative_to(dir_b).as_posix() for p in dir_b.rglob("*") if p.is_file())
            self.assertEqual(files_a, files_b)
            for rel in files_a:
                self.assertEqual((dir_a / rel).read_bytes(), (dir_b / rel).read_bytes())

            # Plant a stale file inside a mirror dir and rebuild idempotently
            stale = dir_a / "mirrors/github-pages/stale.tmp"
            stale.write_text("stale", encoding="utf-8")
            m_a2 = smp.package_mirrors(html_bytes, dir_a)
            self.assertFalse(stale.exists())
            self.assertEqual(m_a2["pack_merkle_root"], m_b["pack_merkle_root"])
            self.assertEqual(smp.verify_pack(dir_a)["verdict"], "VERIFIED_PASS")

    def test_multi_chunk_ipfs_archive_over_256kib(self) -> None:
        padding = "<!-- " + ("a" * 300_000) + " -->"
        big_html = CLEAN_SYNTHETIC_HTML.replace("</body>", f"{padding}\n</body>").encode("utf-8")
        self.assertGreater(len(big_html), smp.IPFS_DEFAULT_CHUNK_BYTES)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "big-pack"
            smp.package_mirrors(big_html, out_dir)
            ipfs_doc = json.loads(
                (out_dir / "mirrors/ipfs-static-archive/ipfs-archive-manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(ipfs_doc["chunking"]["chunk_count"], 2)
            self.assertFalse(ipfs_doc["chunking"]["single_chunk_raw_cid_exact"])
            verify_md = (out_dir / "mirrors/ipfs-static-archive/VERIFY.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("Multi-chunk file", verify_md)
            self.assertEqual(smp.verify_pack(out_dir)["verdict"], "VERIFIED_PASS")

    def test_live_pay4inference_dash_html_if_available(self) -> None:
        dash_path = _discover_live_dashboard()
        if dash_path is None:
            self.skipTest("Live pay4inference_dash.html not present in standalone tree")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "live-pack"
            manifest = smp.package_mirrors(dash_path, out_dir)
            self.assertEqual(manifest["candor_hygiene"]["verdict"], "PASS")
            self.assertEqual(manifest["candor_hygiene"]["total_blockers"], 0)
            self.assertEqual(manifest["candor_hygiene"]["total_warnings"], 0)
            self.assertEqual(manifest["candor_hygiene"]["total_infos"], 0)
            verified = smp.verify_pack(out_dir)
            self.assertEqual(verified["verdict"], "VERIFIED_PASS")
            self.assertEqual(verified["canonical_html_sha256"], smp.sha256_hex(dash_path.read_bytes()))

    def test_fail_closed_html_safety_rejections(self) -> None:
        # Synthetic credential/path values assembled dynamically so zero forbidden literals appear
        fake_hf = "".join(["hf", "_", "A" * 24])
        fake_path = "".join(["Z", ":", "\\", "Users", "\\", "alice", "\\", "file.txt"])
        bad_cases = [
            "<html><head><script src='https://cdn.example.com/lib.js'></script></head></html>",
            "<html><head><link rel='stylesheet' href='https://fonts.example.com/a.css'></head></html>",
            "<html><head><style>@import url('https://cdn.example.com/x.css');</style></head></html>",
            "<html><body><script>document.body.innerHTML = 'x';</script></body></html>",
            "<html><body><script>eval('1+1');</script></body></html>",
            "<html><body><script>const f = new Function('return 1');</script></body></html>",
            "<html><body><button onclick='alert(1)'>Click</button></body></html>",
            f"<html><body><p>{fake_hf}</p></body></html>",
            f"<html><body><p>{fake_path}</p></body></html>",
        ]
        for idx, html_str in enumerate(bad_cases):
            with self.subTest(case=idx):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(smp.PackagingSafetyError):
                        smp.package_mirrors(html_str.encode("utf-8"), Path(tmp) / "out")

    def test_fail_closed_verify_pack_tamper_detection(self) -> None:
        html_bytes = CLEAN_SYNTHETIC_HTML.encode("utf-8")

        def _make_pack(base: Path) -> Path:
            out = base / "pack"
            smp.package_mirrors(html_bytes, out)
            return out

        # 1. Single-byte tamper in GitHub Pages index.html
        with tempfile.TemporaryDirectory() as tmp:
            out = _make_pack(Path(tmp))
            gh_html = out / "mirrors/github-pages/index.html"
            gh_html.write_bytes(gh_html.read_bytes() + b" ")
            with self.assertRaises(smp.VerificationError):
                smp.verify_pack(out)

        # 2. Tamper HF Space frontmatter sdk
        with tempfile.TemporaryDirectory() as tmp:
            out = _make_pack(Path(tmp))
            hf_md = out / "mirrors/hf-space-pay4inference/README.md"
            hf_md.write_text(
                hf_md.read_text(encoding="utf-8").replace("sdk: static", "sdk: gradio"),
                encoding="utf-8",
            )
            with self.assertRaises(smp.VerificationError):
                smp.verify_pack(out)

        # 3. Inject rogue unmanifested file
        with tempfile.TemporaryDirectory() as tmp:
            out = _make_pack(Path(tmp))
            (out / "mirrors/ipfs-static-archive/rogue.txt").write_text("bad", encoding="utf-8")
            with self.assertRaises(smp.VerificationError):
                smp.verify_pack(out)

        # 4. Delete .nojekyll
        with tempfile.TemporaryDirectory() as tmp:
            out = _make_pack(Path(tmp))
            (out / "mirrors/github-pages/.nojekyll").unlink()
            with self.assertRaises(smp.VerificationError):
                smp.verify_pack(out)

        # 5. Corrupt pack_merkle_root
        with tempfile.TemporaryDirectory() as tmp:
            out = _make_pack(Path(tmp))
            mp = out / "SPACE-MIRROR-MANIFEST.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["pack_merkle_root"] = "0" * 64
            mp.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(smp.VerificationError):
                smp.verify_pack(out)

        # 6. Weak CSP in _headers parser
        with self.assertRaises(smp.VerificationError):
            smp.parse_and_validate_headers_file(
                "/*\n"
                "  Content-Security-Policy: default-src 'none'; base-uri 'none'; object-src 'none'; script-src 'unsafe-inline'\n"
                "  X-Content-Type-Options: nosniff\n"
                "  X-Frame-Options: DENY\n"
                "  Referrer-Policy: no-referrer\n"
            )

    def test_hf_frontmatter_validator_rejections(self) -> None:
        bad_frontmatters = [
            "No frontmatter at all\n",
            "---\nsdk: static\napp_file: index.html\n",
            "---\ntitle: X\nsdk: gradio\napp_file: index.html\ncolorFrom: blue\ncolorTo: indigo\npinned: false\n---\n",
            "---\ntitle: X\nsdk: static\napp_file: app.py\ncolorFrom: blue\ncolorTo: indigo\npinned: false\n---\n",
            "---\ntitle: X\nsdk: static\napp_file: index.html\ncolorFrom: neon\ncolorTo: indigo\npinned: false\n---\n",
            "---\ntitle: X\nsdk: static\napp_file: index.html\ncolorFrom: blue\ncolorTo: indigo\npinned: false\nshort_description: "
            + ("x" * 65)
            + "\n---\n",
            "---\ntitle:\tTabbed\nsdk: static\napp_file: index.html\ncolorFrom: blue\ncolorTo: indigo\npinned: false\n---\n",
        ]
        for idx, text in enumerate(bad_frontmatters):
            with self.subTest(case=idx):
                with self.assertRaises(smp.VerificationError):
                    smp.validate_hf_space_frontmatter(text)

    def test_cli_inspect_package_verify_roundtrip(self) -> None:
        script = PACK_DIR / "space_mirror_packager.py"
        with tempfile.TemporaryDirectory() as tmp:
            html_file = Path(tmp) / "pay4inference_dash.html"
            html_file.write_bytes(CLEAN_SYNTHETIC_HTML.encode("utf-8"))
            out_dir = Path(tmp) / "cli-pack"

            r_ins = subprocess.run(
                [sys.executable, "-B", str(script), "inspect", "--html", str(html_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ins.returncode, 0, r_ins.stderr)
            ins_json = json.loads(r_ins.stdout)
            self.assertTrue(ins_json["is_safe"])

            r_pkg = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "package",
                    "--html",
                    str(html_file),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pkg.returncode, 0, r_pkg.stderr)
            pkg_json = json.loads(r_pkg.stdout)
            self.assertEqual(pkg_json["verdict"], "PACKAGED_PASS")

            r_ver = subprocess.run(
                [sys.executable, "-B", str(script), "verify", "--pack-dir", str(out_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            ver_json = json.loads(r_ver.stdout)
            self.assertEqual(ver_json["verdict"], "VERIFIED_PASS")

    def test_pure_stdlib_imports_zero_pycache_and_candor_gate_compliance(self) -> None:
        allowed_stdlib = set(sys.stdlib_module_names) | {"space_mirror_packager"}
        for py_file in (PACK_DIR / "space_mirror_packager.py", PACK_DIR / "test_space_mirror.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(top, allowed_stdlib, f"Non-stdlib import {top} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertIn(top, allowed_stdlib, f"Non-stdlib import {top} in {py_file.name}")

        # Zero __pycache__ or .pyc clutter
        self.assertEqual(list(PACK_DIR.rglob("__pycache__")), [])
        self.assertEqual(list(PACK_DIR.rglob("*.pyc")), [])

        # Run full candor_hygiene_gate across this pack directory when available
        candor = smp.run_candor_compliance_check([PACK_DIR], base_dir=PACK_DIR)
        self.assertEqual(candor["verdict"], "PASS", f"Candor failed: {candor}")
        self.assertEqual(candor["total_blockers"], 0)
        self.assertEqual(candor["total_warnings"], 0)
        self.assertEqual(candor["total_infos"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
