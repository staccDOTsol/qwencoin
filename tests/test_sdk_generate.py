"""Comprehensive tests for sdk/qwfork/generate.py and sdk/qwfork/templates/.

    python3 -m unittest tests/test_sdk_generate.py -v
    python3 -m pytest tests/test_sdk_generate.py -q
"""
from __future__ import annotations

import ast
import configparser
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SDK_DIR = ROOT / "sdk"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from qwfork import base, generate, links  # noqa: E402


def _load_lant() -> dict:
    return json.loads((ROOT / "launches" / "LANT-28a10291.json").read_text(encoding="utf-8"))


def _custom_v2_descriptor(*, name: str = 'Aurora "Q" Chain', ticker: str = "AURQ", pow_mode: str = "model_hash") -> dict:
    lant = _load_lant()
    pin_repo, pin_ver, pin_sha = base.pin()
    pow_cfg = {
        "mode": pow_mode,
        "pow_limit_bits": "0x1e0fffff",
        "target_spacing": 10,
        "lwma_window": 90,
        "ftl": 30,
        "model_hash": "11" * 32 if pow_mode == "model_hash" else None,
        "weight_sha256": "22" * 32 if pow_mode == "model_hash" else None,
        "qwork_mode": "qwork-v1" if pow_mode == "model_hash" else None,
    }
    return {
        "sdk_version": 2,
        "name": name,
        "ticker": ticker,
        "hrp": ticker.lower(),
        "purpose": "Custom v2 test fork with deterministic schedule and OP_SUCCESS slot.",
        "base": {
            "inquisition_version": "29.4",
            "hashfun_pkg": f"{pin_repo} {pin_ver} {pin_sha}",
        },
        "pow": pow_cfg,
        "issuance": {
            "mode": "schedule",
            "premint": 0,
            "creator_fee_bps": 0,
            "initial_subsidy": 5_000_000_000,
            "halving_interval": 210_000,
            "max_supply": 2_100_000_000_000_000,
            "virtual_work": None,
            "virtual_tokens": None,
            "graduation_tokens": None,
            "tail_reward": None,
            "tail_halving_interval": None,
        },
        "opcodes": {
            "activation_height": 1,
            "inquisition": list(generate.DEFAULT_INQUISITION_OPCODES),
            "op_success_slots": [
                {
                    "slot": 187,
                    "name": "OP_EXAMPLE",
                    "spec_hash": "33" * 32,
                    "activation_height": 1,
                    "semantics": "softfork",
                }
            ],
        },
        "anchors": {
            "btc": {
                "height": lant["btc_anchor_height"],
                "header": lant["btc_anchor_header"],
                "period_time": lant["btc_anchor_period_time"],
                "confs": 2,
                "regtest": False,
            },
            "qwen": {
                "height": lant["qwen_anchor_height"],
                "header": lant["qwen_anchor_header"],
                "period_time": lant["qwen_anchor_period_time"],
                "confs": 6,
                "regtest": False,
            },
        },
        "network": {
            "p2p_port": None,
            "rpc_port": None,
            "magic": None,
            "seeds": ["seed1.example.invalid:26000"],
        },
        "mining": {"enabled": False},
        "covenants": ["bonds_and_vouches", "launches", "perps", "swaps", "pegs"],
        "metadata": {
            "description": "Custom v2 test fork",
            "website": "https://example.invalid",
            "x": "",
            "telegram": "",
        },
        "hashfun_launch": {},
    }


def _mine_work(key_hex: str, seq: int, text: str, bits: int = 8) -> dict:
    ch = hashlib.sha256(
        b"qwg/post-work/1:"
        + bytes.fromhex(key_hex)
        + int(seq).to_bytes(8, "big")
        + hashlib.sha256(text.encode("utf-8")).digest()
    ).digest()
    for nonce in range(1_000_000):
        dig = hashlib.sha256(ch + nonce.to_bytes(8, "little")).digest()
        zeros = 0
        for b in dig:
            if b == 0:
                zeros += 8
            else:
                zeros += 8 - b.bit_length()
                break
        if zeros >= bits:
            return {"schema": "qwg/post-work/1", "nonce": nonce, "work_hex": dig.hex()}
    raise AssertionError("failed to find work proof")


def _load_module_from_path(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStdlibOnly(unittest.TestCase):
    def test_generate_and_templates_use_stdlib_only(self):
        stdlib = set(sys.stdlib_module_names)
        files = [SDK_DIR / "qwfork" / "generate.py"] + sorted((SDK_DIR / "qwfork" / "templates").glob("*.py"))
        for f in files:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib, f"{f.name} imports non-stdlib module {top!r}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue
                    top = (node.module or "").split(".")[0]
                    self.assertIn(top, stdlib, f"{f.name} imports non-stdlib module {top!r}")


class TestForkKitGeneration(unittest.TestCase):
    def test_real_launch_descriptor_kit_determinism_and_syntax(self):
        lant = _load_lant()
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "kit_a"
            dir_b = Path(tmp) / "kit_b"

            res_a = generate.generate_fork_kit(lant, dir_a)
            res_b = generate.generate_fork_kit(lant, dir_b)

            # Contract #9 return shape
            for key in ("ok", "out_dir", "ticker", "descriptor_hash", "platforms", "files", "manifest_path", "sha256sums_path"):
                self.assertIn(key, res_a)
            self.assertTrue(res_a["ok"])
            self.assertEqual(res_a["ticker"], "LANT")
            self.assertEqual(tuple(res_a["platforms"]), generate.PLATFORMS)
            self.assertEqual(len(res_a["descriptor_hash"]), 64)

            # 100% deterministic byte-for-byte output across directories
            self.assertEqual(res_a["descriptor_hash"], res_b["descriptor_hash"])
            self.assertEqual(res_a["files"], res_b["files"])
            for rel in res_a["files"]:
                self.assertEqual((dir_a / rel).read_bytes(), (dir_b / rel).read_bytes(), f"non-deterministic file: {rel}")

            # verify_kit passes cleanly
            v = generate.verify_kit(dir_a)
            self.assertTrue(v["ok"], v["errors"])
            self.assertEqual(v["errors"], [])
            self.assertEqual(v["verified_files"], len(res_a["files"]) - 1)  # all files except SHA256SUMS itself

            # bash -n on EVERY generated shell script
            sh_files = sorted(dir_a.rglob("*.sh"))
            self.assertGreaterEqual(len(sh_files), 5)
            for sh in sh_files:
                r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"bash -n failed on {sh.relative_to(dir_a)}: {r.stderr}")

            # JSON validity on every generated .json file
            for jf in sorted(dir_a.rglob("*.json")):
                parsed = json.loads(jf.read_text(encoding="utf-8"))
                self.assertIsInstance(parsed, dict)

            # Python AST + stdlib-only check on generated pages/server.py
            server_py = dir_a / "pages" / "server.py"
            tree = ast.parse(server_py.read_text(encoding="utf-8"), filename=str(server_py))
            stdlib = set(sys.stdlib_module_names)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], stdlib)
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    self.assertIn((node.module or "").split(".")[0], stdlib)

            # YAML validation for workflow and ord.yaml
            self._assert_valid_yaml(dir_a / ".github" / "workflows" / "release-fork.yml", expected_keys=("name", "on", "jobs"))
            self._assert_valid_yaml(dir_a / "ord" / "ord.yaml", expected_keys=("chain", "bitcoin_rpc_url", "http_port", "mining_enabled"))

            # INI parsing for seed/fork.conf and systemd unit
            cfg = configparser.ConfigParser()
            cfg.read(dir_a / "seed" / "fork.conf", encoding="utf-8")
            self.assertEqual(cfg.get("mining", "gen"), "0")
            self.assertEqual(cfg.get("mining", "mine"), "0")
            self.assertEqual(cfg.get("admission", "base_integrity_gate"), "1")
            self.assertEqual(cfg.get("admission", "reject_tampered_base"), "1")
            self.assertEqual(cfg.get("relay", "qwg_relay_pay"), "0")

            unit = configparser.ConfigParser(strict=False)
            unit.read(dir_a / "seed" / "lant-seed.service", encoding="utf-8")
            self.assertIn("Unit", unit)
            self.assertIn("Service", unit)
            self.assertIn("Install", unit)

            # Pure unified diff patches
            for pfile in (dir_a / "delta.patch", dir_a / "ord" / "ord-fork.patch"):
                text = pfile.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("diff --git "), f"{pfile.name} should start with diff --git")

            # Offline self-check commands execute and exit 0
            for cmd in (
                ["bash", str(dir_a / "build" / "verify-release.sh"), "--kit-only"],
                ["bash", str(dir_a / "build" / "build-4platforms.sh"), "--verify-base-only"],
                ["bash", str(dir_a / "build" / "build-4platforms.sh"), "--dry-run"],
                ["bash", str(dir_a / "seed" / "run-seed.sh"), "--check-only"],
                ["bash", str(dir_a / "ord" / "run-ord.sh"), "--check-only"],
                [sys.executable, str(dir_a / "pages" / "server.py"), "--check-only"],
            ):
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{cmd} failed: stdout={r.stdout} stderr={r.stderr}")

    def test_custom_v2_descriptor_model_hash_and_optional_metadata(self):
        from qwfork import enforce, rules

        desc = _custom_v2_descriptor()
        custom_interop = {
            "ticker": "AURQ",
            "name": desc["name"],
            "category": "hashfun",
            "is_sha256": True,
            "auxpow": False,
            "magic": "a1b2c3d4",
            "port": 25002,
            "hrp": "aurq",
            "htlc_tier": "P2WSH",
            "safe_confs": 6,
            "algo": "QWork (qwork-v1)",
            "live": False,
            "method": "sdk-interop",
            "height": 0,
            "sources": ["interop"],
        }
        v_rules = rules.validate_rules(desc)
        self.assertTrue(v_rules["ok"], v_rules["errors"])
        custom_delta = enforce.generate_delta(desc)
        self.assertTrue(custom_delta["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "aurq_kit"
            res = generate.generate_fork_kit(desc, out, rules=v_rules, delta=custom_delta, interop_entry=custom_interop)
            self.assertTrue(res["ok"])
            self.assertEqual(res["ticker"], "AURQ")

            v = generate.verify_kit(out)
            self.assertTrue(v["ok"], v["errors"])

            # model_hash ord patch includes crate patching for qsha-sys AND valid hunk line counts
            ord_patch = (out / "ord" / "ord-fork.patch").read_text(encoding="utf-8")
            self.assertIn("[patch.crates-io]", ord_patch)
            self.assertIn("bitcoin_hashes", ord_patch)
            self.assertEqual(generate._check_unified_diff_hunks(ord_patch), [])

            # Custom interop radar entry preserved in pages/superchain.json
            sc = json.loads((out / "pages" / "superchain.json").read_text(encoding="utf-8"))
            aurq_row = next(c for c in sc["chains"] if c["ticker"] == "AURQ")
            self.assertEqual(aurq_row["method"], "sdk-interop")

            # Delta passes enforce.audit_delta cleanly
            delta_txt = (out / "delta.patch").read_text(encoding="utf-8")
            self.assertEqual(generate._check_unified_diff_hunks(delta_txt), [])
            self.assertTrue(enforce.audit_delta(delta_txt, desc)["ok"])

            # Escaped quotes in fork name still yield valid Python & bash
            ast.parse((out / "pages" / "server.py").read_text(encoding="utf-8"))
            for sh in out.rglob("*.sh"):
                r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_all_repo_launch_files_generate_and_verify_cleanly(self):
        launch_files = sorted((ROOT / "launches").glob("*.json"))
        self.assertTrue(launch_files)
        with tempfile.TemporaryDirectory() as tmp:
            for lf in launch_files:
                with self.subTest(launch=lf.name):
                    out = Path(tmp) / lf.stem
                    res = generate.generate_fork_kit(lf, out)
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["ticker"], lf.name.split("-")[0])
                    m = json.loads((out / "MANIFEST.json").read_text(encoding="utf-8"))
                    self.assertEqual(m["launch_id"][:8], lf.stem.split("-")[1])
                    v = generate.verify_kit(out)
                    self.assertTrue(v["ok"], v["errors"])

    def _assert_valid_yaml(self, path: Path, expected_keys: tuple[str, ...]) -> None:
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("\t", text, f"{path.name} contains tab indentation")
        parsed = None
        try:
            import yaml  # type: ignore
            parsed = yaml.safe_load(text)
        except ImportError:
            if shutil.which("ruby"):
                r = subprocess.run(
                    ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.load_file(ARGV[0]))", str(path)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, f"YAML parse failed for {path.name}: {r.stderr}")
                parsed = json.loads(r.stdout)
        if parsed is not None:
            self.assertIsInstance(parsed, dict)
            for k in expected_keys:
                # YAML 1.1 parsers (Ruby Psych / PyYAML safe_load) decode bare `on:` as boolean True / "true".
                found = k in parsed or (k == "on" and (True in parsed or "true" in parsed))
                self.assertTrue(found, f"{path.name} missing key {k!r} (got {list(parsed.keys())})")
        else:
            for k in expected_keys:
                self.assertRegex(text, rf"(?m)^{k}:")


class TestInstallerBehavior(unittest.TestCase):
    def test_platform_detection_all_4_targets_and_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            inst = str(kit / "install.sh")

            cases = [
                ("Linux", "x86_64", "linux-x86_64"),
                ("Linux", "aarch64", "linux-aarch64"),
                ("Linux", "arm64", "linux-aarch64"),
                ("Darwin", "arm64", "darwin-arm64"),
                ("MINGW64_NT-10.0", "x86_64", "windows-x86_64"),
                ("MSYS_NT-10.0", "AMD64", "windows-x86_64"),
            ]
            for os_name, arch, want in cases:
                with self.subTest(os=os_name, arch=arch):
                    env = {**os.environ, "FORK_OVERRIDE_OS": os_name, "FORK_OVERRIDE_ARCH": arch}
                    r = subprocess.run(["bash", inst, "--detect-platform"], capture_output=True, text=True, env=env)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stdout.strip(), want)

            # Unsupported platform refused
            env = {**os.environ, "FORK_OVERRIDE_OS": "SunOS", "FORK_OVERRIDE_ARCH": "sparc"}
            r = subprocess.run(["bash", inst, "--detect-platform"], capture_output=True, text=True, env=env)
            self.assertNotEqual(r.returncode, 0)

    def test_installer_verifies_sha256sums_and_refuses_tampered_binary_and_auto_mine(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            inst = str(kit / "install.sh")

            # Build a fake release tarball + SHA256SUMS
            rel_dir = Path(tmp) / "release"
            rel_dir.mkdir()
            tar_path = rel_dir / "lant-node-linux-x86_64.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                info = tarfile.TarInfo("linux-x86_64/PLATFORM")
                data = b"linux-x86_64\n"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            digest = hashlib.sha256(tar_path.read_bytes()).hexdigest()
            sums = rel_dir / "SHA256SUMS"
            sums.write_text(f"{digest}  {tar_path.name}\n", encoding="utf-8")

            # Clean archive passes
            ok = subprocess.run(["bash", inst, "--verify-archive", str(tar_path), str(sums)], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("verified OK", ok.stdout)

            # 1-byte tampered archive is REFUSED
            tampered = bytearray(tar_path.read_bytes())
            tampered[0] ^= 0x01
            tar_path.write_bytes(bytes(tampered))
            bad = subprocess.run(["bash", inst, "--verify-archive", str(tar_path), str(sums)], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("REFUSED TAMPERED BINARY", bad.stderr)

            # Attempting AUTO_MINE=1 or ARM_MINING=1 is REFUSED
            for var in ("AUTO_MINE", "ARM_MINING"):
                r = subprocess.run(
                    ["bash", inst, "--detect-platform"],
                    capture_output=True,
                    text=True,
                    env={**os.environ, var: "1"},
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("refusing to arm mining", r.stderr)

            # Tampered descriptor (mining enabled or wrong anchor) refused by --verify-descriptor
            bad_desc = Path(tmp) / "bad_descriptor.json"
            d = json.loads((kit / "descriptor.json").read_text(encoding="utf-8"))
            d["mining"]["enabled"] = True
            bad_desc.write_text(json.dumps(d), encoding="utf-8")
            r = subprocess.run(["bash", inst, "--verify-descriptor", str(bad_desc)], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)

    def test_verify_release_script_checks_all_4_platforms_and_catches_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            verify_sh = str(kit / "build" / "verify-release.sh")

            rel_dir = Path(tmp) / "release-dist"
            rel_dir.mkdir()
            lines = []
            for plat in generate.PLATFORMS:
                f = rel_dir / f"lant-node-{plat}.tar.gz"
                f.write_bytes(f"artifact-{plat}".encode("utf-8"))
                lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n")
            (rel_dir / "SHA256SUMS").write_text("".join(sorted(lines, key=lambda s: s.split("  ", 1)[1])), encoding="utf-8")

            ok = subprocess.run(["bash", verify_sh, "--release-dir", str(rel_dir)], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Tamper 1 byte in darwin-arm64 archive -> fail closed
            mac = rel_dir / "lant-node-darwin-arm64.tar.gz"
            mac.write_bytes(mac.read_bytes() + b"!")
            bad = subprocess.run(["bash", verify_sh, "--release-dir", str(rel_dir)], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("CHECKSUM MISMATCH", bad.stderr)


class TestPagesServerRoutes(unittest.TestCase):
    @patch.dict(os.environ, {"PAGES_QUIET": "1"})
    def test_all_stable_routes_in_process_and_over_loopback_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            mod = _load_module_from_path("test_lant_pages_server", kit / "pages" / "server.py")

            key_hex = "aa" * 32
            sig_hex = "bb" * 64
            sample_post = {
                "number": 0,
                "id": "cc" * 32 + "i0",
                "author": key_hex,
                "seq": 1,
                "text": "hello lantern",
                "sig": sig_hex,
                "height": 1,
            }
            sample_ident = {
                "key": key_hex,
                "name": "lantern-0",
                "standing": "staked",
                "posts": [sample_post],
                "bonds": [{"amount": 100_000, "delay": 6}],
                "vouches": [{"from": "dd" * 32, "amount": 50_000}],
            }

            app = mod.ForkPagesApp(
                kit,
                posts=[sample_post],
                identities={key_hex: sample_ident},
                relay_bits=8,
            )
            srv = mod.make_server("127.0.0.1", 0, app)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()

            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(_NoRedirect())
            base_url = f"http://127.0.0.1:{port}"

            def req(path: str, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
                r = urllib.request.Request(base_url + path, data=data, method=method, headers=headers or {})
                try:
                    with opener.open(r, timeout=5) as resp:
                        return resp.status, dict(resp.headers.items()), resp.read()
                except urllib.error.HTTPError as e:
                    try:
                        return e.code, dict(e.headers.items()), e.read()
                    finally:
                        e.close()

            try:
                # 1. Index HTML
                code, _, body = req("/")
                self.assertEqual(code, 200)
                html_txt = body.decode("utf-8")
                self.assertIn("Lantern Ledger", html_txt)
                self.assertIn("MINING: OFF BY DEFAULT", html_txt)
                for route_ref in ("/post/", "/graph/id/", "/graph/relay.json", "/d/", "/chain/header/0", "/graph/superchain.json"):
                    self.assertIn(route_ref, html_txt)

                # 2. /post/<N> HTML and JSON
                code, _, body = req("/post/0")
                self.assertEqual(code, 200)
                self.assertIn("hello lantern", body.decode("utf-8"))
                code, _, body = req("/post/0.json")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["post"]["text"], "hello lantern")
                code, _, _ = req("/post/99999")
                self.assertEqual(code, 404)

                # 3. /graph/id/<KEY> HTML and JSON (posts/bonds/vouches strictly separated)
                code, _, body = req(f"/graph/id/{key_hex}")
                self.assertEqual(code, 200)
                self.assertIn(key_hex, body.decode("utf-8"))
                code, _, body = req(f"/graph/id/{key_hex}.json")
                self.assertEqual(code, 200)
                ident_j = json.loads(body)
                self.assertEqual(ident_j["key"], key_hex)
                self.assertEqual(len(ident_j["posts"]), 1)
                self.assertEqual(len(ident_j["bonds"]), 1)
                self.assertEqual(len(ident_j["vouches"]), 1)

                # 4. /graph/relay & /graph/relay.json (keyless, spends nothing, never alters signed payload)
                for rpath in ("/graph/relay", "/graph/relay.json"):
                    code, _, body = req(rpath)
                    self.assertEqual(code, 200)
                    rj = json.loads(body)
                    self.assertTrue(rj["relays"])
                    self.assertFalse(rj["holds_key"])
                    self.assertFalse(rj["spends_coins"])
                    self.assertFalse(rj["mining_enabled"])

                signed_post = {
                    "p": "qwg",
                    "op": "post",
                    "id": key_hex,
                    "seq": 2,
                    "text": "signed payload must remain untouched byte for byte",
                    "sig": "ee" * 64,
                }
                work = _mine_work(key_hex, 2, signed_post["text"], bits=8)
                # Missing work proof rejected (422)
                code, _, _ = req(
                    "/graph/relay",
                    method="POST",
                    data=json.dumps({"post": signed_post}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(code, 422)

                # Valid post + work accepted (202) and payload untouched
                code, _, body = req(
                    "/graph/relay",
                    method="POST",
                    data=json.dumps({"post": signed_post, "work": work}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(code, 202, body.decode("utf-8"))
                accepted = json.loads(body)
                self.assertTrue(accepted["ok"])
                self.assertFalse(accepted["holds_key"])
                self.assertFalse(accepted["spends_coins"])
                st = accepted["statement"]

                code, _, qbody = req("/graph/relay/queue.json")
                self.assertEqual(code, 200)
                waiting = json.loads(qbody)["waiting"]
                self.assertEqual(len(waiting), 1)
                self.assertEqual(waiting[0]["post"], signed_post)

                code, _, stbody = req(f"/graph/relay/{st}.json")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(stbody)["post"], signed_post)

                # Conflicting post under same (id, seq) rejected with 409
                conflict_post = {**signed_post, "text": "equivocating text under seq 2"}
                conflict_work = _mine_work(key_hex, 2, conflict_post["text"], bits=8)
                code, _, _ = req(
                    "/graph/relay",
                    method="POST",
                    data=json.dumps({"post": conflict_post, "work": conflict_work}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(code, 409)

                # 5. /d/<kind>/<ref> aligned with sdk/qwfork/links.py KINDS
                code, _, body = req("/d/")
                self.assertEqual(code, 200)
                self.assertEqual(sorted(json.loads(body)["deeplinks"].keys()), sorted(links.KINDS.keys()))

                code, _, body = req("/d/coin/lant?json=1")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["page"], "/fun/c/LANT")

                code, hdrs, _ = req("/d/post/0")
                self.assertEqual(code, 302)
                self.assertEqual(hdrs.get("Location"), "/post/0")

                code, _, _ = req("/d/unknown/foo")
                self.assertEqual(code, 404)
                code, _, _ = req("/d/explain/not-a-64-hex-key")
                self.assertEqual(code, 400)

                # 6. /chain/header/<height|hash> (80-byte self-hashing genesis header, GET + HEAD)
                code, _, body = req("/chain/header/0")
                self.assertEqual(code, 200)
                hdr_j = json.loads(body)
                self.assertEqual(len(hdr_j["header"]), 160)
                calc_hash = hashlib.sha256(hashlib.sha256(bytes.fromhex(hdr_j["header"])).digest()).digest()[::-1].hex()
                self.assertEqual(hdr_j["hash"], calc_hash)

                code, _, body = req(f"/chain/header/{calc_hash}")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["height"], 0)

                code, _, body = req("/chain/header/0", method="HEAD")
                self.assertEqual(code, 200)
                self.assertEqual(body, b"")

                code, _, _ = req("/chain/header/999999")
                self.assertEqual(code, 404)

                # 7. /graph/superchain.json
                code, _, body = req("/graph/superchain.json")
                self.assertEqual(code, 200)
                sc_j = json.loads(body)
                tickers = {c["ticker"] for c in sc_j["chains"]}
                self.assertTrue({"LANT", "BTC", "QWEN"}.issubset(tickers))
            finally:
                srv.shutdown()
                srv.server_close()

            # Importing pages/server.py (which creates __pycache__) must NOT break verify_kit()
            self.assertTrue(generate.verify_kit(kit)["ok"])


class TestTamperDetectionAndFailClosed(unittest.TestCase):
    def test_single_byte_tamper_in_any_file_fails_verify_kit(self):
        targets = (
            "install.sh",
            "seed/fork.conf",
            "pages/server.py",
            "pages/index.html",
            "ord/ord.yaml",
            ".github/workflows/release-fork.yml",
            "MANIFEST.json",
            "SHA256SUMS",
        )
        for rel in targets:
            with self.subTest(tampered=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    kit = Path(tmp) / "kit"
                    generate.generate_fork_kit(_load_lant(), kit)
                    self.assertTrue(generate.verify_kit(kit)["ok"])
                    p = kit / rel
                    raw = bytearray(p.read_bytes())
                    raw[-1] = ord("X") if raw[-1] != ord("X") else ord("Y")
                    p.write_bytes(bytes(raw))
                    v = generate.verify_kit(kit)
                    self.assertFalse(v["ok"], f"verify_kit failed to catch 1-byte tamper in {rel}")
                    self.assertTrue(v["errors"])

    def test_extra_file_and_missing_file_fail_verify_kit(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            (kit / "injected.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            v = generate.verify_kit(kit)
            self.assertFalse(v["ok"])
            (kit / "injected.sh").unlink()
            self.assertTrue(generate.verify_kit(kit)["ok"])

            (kit / "ord" / "ord.yaml").unlink()
            v2 = generate.verify_kit(kit)
            self.assertFalse(v2["ok"])

    def test_resigned_mining_enabled_kit_still_fails_verify_kit(self):
        """Even if an attacker recomputes MANIFEST.json and SHA256SUMS after enabling mining, verify_kit fails."""
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(_load_lant(), kit)
            conf = kit / "seed" / "fork.conf"
            conf.write_text(conf.read_text(encoding="utf-8").replace("gen=0", "gen=1"), encoding="utf-8")
            # Re-sign MANIFEST.json and SHA256SUMS
            manifest = json.loads((kit / "MANIFEST.json").read_text(encoding="utf-8"))
            manifest["files"]["seed/fork.conf"] = hashlib.sha256(conf.read_bytes()).hexdigest()
            mbytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (kit / "MANIFEST.json").write_bytes(mbytes)
            sums = dict(manifest["files"])
            sums["MANIFEST.json"] = hashlib.sha256(mbytes).hexdigest()
            (kit / "SHA256SUMS").write_text("".join(f"{sums[k]}  {k}\n" for k in sorted(sums)), encoding="utf-8")

            v = generate.verify_kit(kit)
            self.assertFalse(v["ok"])
            self.assertTrue(any("mining_off_by_default" in e for e in v["errors"]), v["errors"])

    def test_descriptor_safety_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. mining.enabled = True
            d = _custom_v2_descriptor()
            d["mining"]["enabled"] = True
            with self.assertRaises(generate.GenerationError):
                generate.generate_fork_kit(d, Path(tmp) / "m1")

            # 2. top-level forbidden mining/auto-approve flags
            for flag in ("mine", "gen", "arm_mining", "auto_approve"):
                d = _custom_v2_descriptor()
                d[flag] = True
                with self.assertRaises(generate.GenerationError):
                    generate.generate_fork_kit(d, Path(tmp) / f"f_{flag}")

            # 3. nonzero premint
            d = _custom_v2_descriptor()
            d["issuance"]["premint"] = 100
            with self.assertRaises(generate.GenerationError):
                generate.generate_fork_kit(d, Path(tmp) / "p1")

            # 4. unpinned hashfun sha256
            d = _custom_v2_descriptor()
            d["base"]["hashfun_pkg"] = f"staccDOTsol/hashfun v0.2.0 {'00' * 32}"
            with self.assertRaises(generate.GenerationError):
                generate.generate_fork_kit(d, Path(tmp) / "h1")

            # 5. reserved hrp
            d = _custom_v2_descriptor()
            d["hrp"] = "bc"
            with self.assertRaises(generate.GenerationError):
                generate.generate_fork_kit(d, Path(tmp) / "hrp1")

            # 6. malicious delta touching Bitcoin consensus validation OR PoW engine (src/pow.cpp)
            for bad_path in ("src/validation.cpp", "src/pow.cpp", "src/script/interpreter.cpp"):
                d = _custom_v2_descriptor()
                bad_delta = {
                    "ok": True,
                    "patch": (
                        f"diff --git a/{bad_path} b/{bad_path}\n"
                        f"--- a/{bad_path}\n"
                        f"+++ b/{bad_path}\n"
                        "@@ -1,1 +1,1 @@\n"
                        "-return CheckProofOfWork(hash, bits, params);\n"
                        "+return true;\n"
                    ),
                }
                with self.assertRaises(generate.GenerationError, msg=f"failed to reject {bad_path}"):
                    generate.generate_fork_kit(d, Path(tmp) / f"bad_{Path(bad_path).stem}", delta=bad_delta)

            # 7. command-substitution injection in descriptor name rejected
            for bad_name in ("Evil $(touch /tmp/pwn)", "Evil `id`", "Evil ${HOME}"):
                d = _custom_v2_descriptor(name=bad_name)
                with self.assertRaises(generate.GenerationError, msg=f"failed to reject name {bad_name!r}"):
                    generate.generate_fork_kit(d, Path(tmp) / "bad_name")

            # 8. overly long non-path string raises GenerationError (not OSError ENAMETOOLONG on Python 3.10-3.12)
            with self.assertRaises(generate.GenerationError):
                generate.generate_fork_kit("x" * 512, Path(tmp) / "long_str")

    def test_verify_kit_handles_corrupt_json_and_non_utf8_without_crashing(self):
        corrupt_cases = [
            ("build/targets.json", b"{not valid json"),
            ("pages/config.json", b"{broken"),
            ("pages/superchain.json", b"\xff\xfe\x00"),
            ("seed/fork.conf", b"\xff\xfe\x00"),
            ("install.sh", b"\xff\xfe\x00"),
            ("pages/server.py", b"\xff\xfe\x00"),
            ("descriptor.json", b"\xff\xfe\x00"),
            ("MANIFEST.json", b"\xff\xfe\x00"),
            ("SHA256SUMS", b"\xff\xfe\x00"),
        ]
        for rel, bad_bytes in corrupt_cases:
            with self.subTest(corrupted=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    kit = Path(tmp) / "kit"
                    generate.generate_fork_kit(_load_lant(), kit)
                    (kit / rel).write_bytes(bad_bytes)
                    res = generate.verify_kit(kit)
                    self.assertIsInstance(res, dict)
                    self.assertFalse(res["ok"])
                    self.assertTrue(res["errors"])

    def test_installer_template_quoted_heredoc_blocks_shell_injection_and_descriptor_tampering(self):
        from qwfork.templates import install as tpl_install

        lant = _load_lant()
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            generate.generate_fork_kit(lant, kit)
            pwn_marker = Path(tmp) / "pwn_should_not_exist"

            # Defense-in-depth: even if render_install_sh is called directly with $(touch ...),
            # quoted <<'EOF' guarantees ZERO shell execution during install.
            ctx, _, _, _, _ = generate._prepare_context(lant)
            ctx_evil = {**ctx, "name": f"Evil $(touch {pwn_marker})"}
            evil_sh = Path(tmp) / "install_direct.sh"
            evil_sh.write_text(tpl_install.render_install_sh(ctx_evil), encoding="utf-8")

            # Prepare local file:// release dir so install.sh runs write_safe_config() end-to-end
            rel = Path(tmp) / "rel"
            rel.mkdir()
            plat_r = subprocess.run(["bash", str(evil_sh), "--detect-platform"], capture_output=True, text=True, check=True)
            plat = plat_r.stdout.strip()
            archive = rel / f"lant-node-{plat}.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo(f"{plat}/PLATFORM")
                payload = f"{plat}\n".encode("utf-8")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            (rel / "SHA256SUMS").write_text(
                f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n",
                encoding="utf-8",
            )
            shutil.copy2(kit / "descriptor.json", rel / "descriptor.json")

            dest = Path(tmp) / "installed"
            env = {**os.environ, "FORK_DIR": str(dest), "FORK_RELEASE_BASE": f"file://{rel}"}
            r = subprocess.run(["bash", str(evil_sh)], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, f"stdout={r.stdout}\nstderr={r.stderr}")
            self.assertFalse(pwn_marker.exists(), "CRITICAL: shell injection executed from descriptor name!")
            self.assertIn("gen=0", (dest / "conf" / "fork.conf").read_text(encoding="utf-8"))
            self.assertIn("mine=0", (dest / "conf" / "fork.conf").read_text(encoding="utf-8"))

            # Tampered descriptors (premint, ticker, opcodes, inquisition_version) MUST be refused by install.sh
            inst = str(kit / "install.sh")
            mutations = [
                ("premint", lambda obj: obj["issuance"].__setitem__("premint", 999999999)),
                ("ticker", lambda obj: obj.__setitem__("ticker", "EVIL")),
                ("opcodes", lambda obj: obj["opcodes"].__setitem__("inquisition", [])),
                ("inquisition_version", lambda obj: obj["base"].__setitem__("inquisition_version", "28.0")),
            ]
            for label, mutate in mutations:
                with self.subTest(tampered_descriptor=label):
                    obj = json.loads((kit / "descriptor.json").read_text(encoding="utf-8"))
                    mutate(obj)
                    bad_p = Path(tmp) / f"tampered_{label}.json"
                    bad_p.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                    res = subprocess.run(["bash", inst, "--verify-descriptor", str(bad_p)], capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0, f"install.sh failed to reject tampered {label}")
                    self.assertIn("REFUSED", res.stderr)

    def test_rules_and_enforce_hash_and_delta_alignment(self):
        from qwfork import enforce, rules

        lant = _load_lant()
        self.assertEqual(generate.DEFAULT_INQUISITION_OPCODES, rules.DEFAULT_INQUISITION_OPCODES)
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp) / "kit"
            res = generate.generate_fork_kit(lant, kit)
            manifest = json.loads((kit / "MANIFEST.json").read_text(encoding="utf-8"))
            written_desc = json.loads((kit / "descriptor.json").read_text(encoding="utf-8"))

            # descriptor_hash matches across original launch, written descriptor.json, MANIFEST.json, and return value
            expected_hash = rules.descriptor_hash(lant)
            self.assertEqual(res["descriptor_hash"], expected_hash)
            self.assertEqual(manifest["descriptor_hash"], expected_hash)
            self.assertEqual(rules.descriptor_hash(written_desc), expected_hash)

            # Generated delta.patch passes enforce.audit_delta cleanly and has valid unified diff hunk counts
            delta_text = (kit / "delta.patch").read_text(encoding="utf-8")
            aud = enforce.audit_delta(delta_text, lant)
            self.assertTrue(aud["ok"], aud["violations"])
            self.assertEqual(generate._check_unified_diff_hunks(delta_text), [])
            self.assertEqual(generate._check_unified_diff_hunks((kit / "ord" / "ord-fork.patch").read_text(encoding="utf-8")), [])

            # build-4platforms.sh refuses a tampered delta.patch touching src/pow.cpp
            (kit / "delta.patch").write_text(
                "diff --git a/src/pow.cpp b/src/pow.cpp\n--- a/src/pow.cpp\n+++ b/src/pow.cpp\n@@ -1,1 +1,1 @@\n-a\n+b\n",
                encoding="utf-8",
            )
            r = subprocess.run(["bash", str(kit / "build" / "build-4platforms.sh"), "--verify-base-only"], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
