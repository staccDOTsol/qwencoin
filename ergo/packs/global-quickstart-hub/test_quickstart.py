#!/usr/bin/env python3
"""Self-test suite for Qwencoin Global Quickstart Hub (pure stdlib unittest).

Validates:
  - All 7 simulated hardware profiles (`laptop-16g`, `apu-128g-2tb`, `single-h100`,
    `8x-h200`, `8x-b200`, `16x-h100`, `8x-mi325x`)
  - Live current-host auto-detection (OS, CPU, RAM, disk, GPU probes)
  - Full-precision BF16 cluster promotion, CPU-only FP32-BLAS fallback, Apple Silicon
    macOS commands, and low-disk advisory detection
  - `--emit-env` generation, safe defaults, overwrite guard, and zero secrets
  - `--catalog` (all 6 HF models), `--list-profiles`, `--all-profiles`, `--json`
  - `quickstart.ps1` and `quickstart.sh` wrapper integrity & release hygiene
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent
SCRIPT_PATH = HUB_DIR / "qwencoin_quickstart.py"
PS1_PATH = HUB_DIR / "quickstart.ps1"
SH_PATH = HUB_DIR / "quickstart.sh"

sys.path.insert(0, str(HUB_DIR))
import qwencoin_quickstart as qs  # noqa: E402


EXPECTED_PROFILES = {
    "laptop-16g": {
        "primary_model": "staccs/Inkling-2-Mini-QWork-IQ4",
        "drafter": None,
        "backend": "WebGPU",
        "tp": 1,
        "pp": 1,
    },
    "apu-128g-2tb": {
        "primary_model": "staccs/Inkling-2-Mini-QWork-Q8",
        "drafter": None,
        "backend": "ROCm",
        "tp": 1,
        "pp": 1,
    },
    "single-h100": {
        "primary_model": "staccs/Ergo-dspark-Qwencoin",
        "drafter": None,
        "backend": "CUDA",
        "tp": 1,
        "pp": 1,
    },
    "8x-h200": {
        "primary_model": "staccs/Ergo-Qwencoin",
        "drafter": "staccs/Ergo-dspark-Qwencoin",
        "backend": "CUDA",
        "tp": 8,
        "pp": 1,
    },
    "8x-b200": {
        "primary_model": "staccs/Ergo-mxfp8-Qwencoin",
        "drafter": "staccs/Ergo-dspark-Qwencoin",
        "backend": "CUDA",
        "tp": 8,
        "pp": 1,
    },
    "16x-h100": {
        "primary_model": "staccs/Ergo-mxfp8-Qwencoin",
        "drafter": "staccs/Ergo-dspark-Qwencoin",
        "backend": "CUDA",
        "tp": 8,
        "pp": 2,
    },
    "8x-mi325x": {
        "primary_model": "staccs/Ergo-mxfp8-Qwencoin",
        "drafter": "staccs/Ergo-dspark-Qwencoin",
        "backend": "ROCm",
        "tp": 8,
        "pp": 1,
    },
}

EXPECTED_ALL_6_MODELS = {
    "staccs/Inkling-2-Mini-QWork-IQ4",
    "staccs/Inkling-2-Mini-QWork-Q8",
    "staccs/Ergo-dspark-Qwencoin",
    "staccs/Ergo-Qwencoin",
    "staccs/Ergo-mxfp8-Qwencoin",
    "staccs/Ergo-bf16-Qwencoin",
}

VALID_MINING_BACKENDS = {"ROCm", "CUDA", "WebGPU", "FP32-BLAS"}


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestModelCatalogAndProfiles(unittest.TestCase):
    def test_catalog_contains_all_six_qwencoin_models(self) -> None:
        self.assertEqual(set(qs.MODEL_CATALOG.keys()), EXPECTED_ALL_6_MODELS)
        self.assertEqual(qs.MAINNET_SEED, "157.157.221.30:21561")
        self.assertEqual(
            qs.CIRCUITS_SHARD_SHA256,
            "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da",
        )
        self.assertEqual(qs.CIRCUITS_SHARD_BYTES, 529_619_912)
        self.assertEqual(qs.CIRCUITS_SHARD_TENSORS, 252)
        self.assertEqual(qs.CIRCUITS_SHARD_FILENAME, "model-qwencoin-circuits.safetensors")

    def test_all_seven_simulated_profiles(self) -> None:
        self.assertEqual(set(qs.SIMULATED_PROFILES.keys()), set(EXPECTED_PROFILES.keys()))
        for profile_name, expected in EXPECTED_PROFILES.items():
            with self.subTest(profile=profile_name):
                hw = qs.SIMULATED_PROFILES[profile_name]
                rec = qs.recommend_for_hardware(hw)
                self.assertEqual(rec.primary_model, expected["primary_model"])
                self.assertEqual(rec.speculative_drafter, expected["drafter"])
                self.assertEqual(rec.mining_backend, expected["backend"])
                self.assertIn(rec.mining_backend, VALID_MINING_BACKENDS)
                self.assertEqual(rec.tensor_parallel_size, expected["tp"])
                self.assertEqual(rec.pipeline_parallel_size, expected["pp"])
                self.assertTrue(rec.disk_sufficient)
                self.assertTrue(len(rec.pull_commands) >= 1)
                self.assertTrue(len(rec.verify_commands) >= 1)
                self.assertTrue(len(rec.serve_commands) >= 1)
                self.assertTrue(len(rec.mainnet_commands) >= 1)

                # Every profile must include the live mainnet seed and circuits shard SHA-256
                verify_blob = "\n".join(rec.verify_commands)
                mainnet_blob = "\n".join(rec.mainnet_commands)
                self.assertIn(qs.CIRCUITS_SHARD_SHA256, verify_blob)
                self.assertIn(qs.MAINNET_SEED, mainnet_blob)

                # CLI JSON round-trip check
                proc = _run_cli("--simulate-profile", profile_name, "--json")
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["hardware"]["source"], f"simulated:{profile_name}")
                self.assertEqual(payload["recommendation"]["primary_model"], expected["primary_model"])
                self.assertEqual(payload["recommendation"]["mining_backend"], expected["backend"])

                # Human-readable text rendering check
                text_proc = _run_cli("--simulate-profile", profile_name, "--no-color")
                self.assertEqual(text_proc.returncode, 0, msg=text_proc.stderr)
                self.assertIn(expected["primary_model"], text_proc.stdout)
                self.assertIn(qs.MAINNET_SEED, text_proc.stdout)

    def test_bf16_multinode_promotion_threshold(self) -> None:
        hw_16x_b200 = qs.HardwareProfile(
            source="simulated:16x-b200-test",
            os_name="Linux",
            os_release="6.8",
            arch="x86_64",
            cpu_model="Dual-Node HGX B200",
            cpu_cores=256,
            ram_gb=4096.0,
            free_disk_gb=8192.0,
            gpus=tuple(
                qs.GPUDevice(
                    name="NVIDIA B200 SXM 180GB HBM3e",
                    vendor="nvidia",
                    vram_gb=180.0,
                    cuda_capable=True,
                )
                for _ in range(16)
            ),
            cuda_detected=True,
        )
        rec = qs.recommend_for_hardware(hw_16x_b200)
        self.assertEqual(rec.primary_model, "staccs/Ergo-bf16-Qwencoin")
        self.assertEqual(rec.speculative_drafter, "staccs/Ergo-dspark-Qwencoin")
        self.assertEqual(rec.mining_backend, "CUDA")
        self.assertEqual(rec.tensor_parallel_size, 8)
        self.assertEqual(rec.pipeline_parallel_size, 2)
        self.assertTrue(rec.disk_sufficient)

    def test_cpu_only_fp32_blas_fallback_and_low_disk_warning(self) -> None:
        hw_cpu = qs.HardwareProfile(
            source="simulated:cpu-only-lowdisk",
            os_name="Linux",
            os_release="6.6",
            arch="x86_64",
            cpu_model="Generic 4-Core Server CPU",
            cpu_cores=4,
            ram_gb=16.0,
            free_disk_gb=5.0,
            gpus=(),
        )
        rec = qs.recommend_for_hardware(hw_cpu)
        self.assertEqual(rec.primary_model, "staccs/Inkling-2-Mini-QWork-IQ4")
        self.assertEqual(rec.mining_backend, "FP32-BLAS")
        self.assertFalse(rec.disk_sufficient)
        self.assertTrue(any("Low free disk space" in w for w in rec.warnings))

    def test_macos_apple_silicon_recommendations(self) -> None:
        hw_mac = qs.HardwareProfile(
            source="simulated:mac-m3-36g",
            os_name="Darwin",
            os_release="26.2",
            arch="arm64",
            cpu_model="Apple M3 Pro",
            cpu_cores=12,
            ram_gb=36.0,
            free_disk_gb=500.0,
            gpus=(
                qs.GPUDevice(
                    name="Apple M3 Pro GPU",
                    vendor="apple",
                    vram_gb=0.0,
                    unified_memory=True,
                    webgpu_capable=True,
                    arch_hint="apple-metal",
                ),
            ),
        )
        rec = qs.recommend_for_hardware(hw_mac)
        self.assertEqual(rec.primary_model, "staccs/Inkling-2-Mini-QWork-IQ4")
        self.assertEqual(rec.mining_backend, "WebGPU")
        self.assertTrue(any("run_mac.sh" in c for c in rec.serve_commands))
        self.assertTrue(any("shasum -a 256" in c for c in rec.verify_commands))


class TestLiveHostDetection(unittest.TestCase):
    def test_live_host_probe_api_and_cli(self) -> None:
        hw = qs.detect_host_hardware(HUB_DIR)
        self.assertEqual(hw.source, "detected")
        self.assertTrue(bool(hw.os_name))
        self.assertGreaterEqual(hw.cpu_cores, 1)
        self.assertGreater(hw.ram_gb, 0.0)
        self.assertGreater(hw.free_disk_gb, 0.0)

        rec = qs.recommend_for_hardware(hw)
        self.assertIn(rec.primary_model, EXPECTED_ALL_6_MODELS)
        self.assertIn(rec.mining_backend, VALID_MINING_BACKENDS)
        self.assertTrue(any(qs.MAINNET_SEED in c for c in rec.mainnet_commands))

        proc = _run_cli("--target-dir", str(HUB_DIR), "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["hardware"]["source"], "detected")
        self.assertIn(payload["recommendation"]["primary_model"], EXPECTED_ALL_6_MODELS)
        self.assertIn(payload["recommendation"]["mining_backend"], VALID_MINING_BACKENDS)


class TestEmitEnvAndCLIMisc(unittest.TestCase):
    def test_emit_env_file_safe_defaults_and_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / "starter.env"
            proc = _run_cli("--simulate-profile", "8x-b200", "--emit-env", str(env_path), "--json")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(env_path.is_file())
            content = env_path.read_text(encoding="utf-8")

            self.assertIn("QWENCOIN_MAINNET_SEED=157.157.221.30:21561", content)
            self.assertIn("QWENCOIN_MODEL_REPO=staccs/Ergo-mxfp8-Qwencoin", content)
            self.assertIn("QWENCOIN_DRAFT_MODEL_REPO=staccs/Ergo-dspark-Qwencoin", content)
            self.assertIn("QWENCOIN_MINING_BACKEND=CUDA", content)
            self.assertIn(f"QWENCOIN_CIRCUITS_SHARD={qs.CIRCUITS_SHARD_FILENAME}", content)
            self.assertIn(f"QWENCOIN_CIRCUITS_SHARD_BYTES={qs.CIRCUITS_SHARD_BYTES}", content)
            self.assertIn(f"QWENCOIN_CIRCUITS_SHARD_TENSORS={qs.CIRCUITS_SHARD_TENSORS}", content)
            self.assertIn(f"QWENCOIN_CIRCUITS_SHARD_SHA256={qs.CIRCUITS_SHARD_SHA256}", content)
            self.assertIn("QWENCOIN_MINING_ENABLED=0", content)
            self.assertIn("QWENCOIN_ENABLE_WALLET=0", content)
            self.assertIn("QWENCOIN_DRY_RUN=1", content)
            self.assertIn("QWENCOIN_PAYOUT_ADDRESS=\n", content)
            self.assertIn("# HF_TOKEN=\n", content)

            # Second write without --force must refuse safely
            proc2 = _run_cli("--simulate-profile", "8x-h200", "--emit-env", str(env_path))
            self.assertEqual(proc2.returncode, 2)

            # With --force it overwrites cleanly
            proc3 = _run_cli(
                "--simulate-profile", "8x-h200", "--emit-env", str(env_path), "--force", "--no-color"
            )
            self.assertEqual(proc3.returncode, 0, msg=proc3.stderr)
            updated = env_path.read_text(encoding="utf-8")
            self.assertIn("QWENCOIN_MODEL_REPO=staccs/Ergo-Qwencoin", updated)

    def test_emit_env_stdout(self) -> None:
        proc = _run_cli("--simulate-profile", "apu-128g-2tb", "--emit-env", "-")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("QWENCOIN_MAINNET_SEED=157.157.221.30:21561", proc.stdout)
        self.assertIn("QWENCOIN_MINING_BACKEND=ROCm", proc.stdout)

    def test_catalog_list_and_all_profiles_flags(self) -> None:
        cat = _run_cli("--catalog", "--json")
        self.assertEqual(cat.returncode, 0, msg=cat.stderr)
        cat_data = json.loads(cat.stdout)
        self.assertEqual(set(cat_data["models"].keys()), EXPECTED_ALL_6_MODELS)

        lp = _run_cli("--list-profiles", "--json")
        self.assertEqual(lp.returncode, 0, msg=lp.stderr)
        self.assertEqual(set(json.loads(lp.stdout)["profiles"]), set(EXPECTED_PROFILES.keys()))

        ap = _run_cli("--all-profiles", "--json")
        self.assertEqual(ap.returncode, 0, msg=ap.stderr)
        self.assertEqual(set(json.loads(ap.stdout).keys()), set(EXPECTED_PROFILES.keys()))


class TestWrappersAndHygiene(unittest.TestCase):
    def test_wrapper_files_and_line_endings(self) -> None:
        self.assertTrue(PS1_PATH.is_file())
        self.assertTrue(SH_PATH.is_file())
        sh_raw = SH_PATH.read_bytes()
        self.assertTrue(sh_raw.startswith(b"#!/usr/bin/env sh\n"))
        self.assertNotIn(b"\r", sh_raw, "quickstart.sh must use LF line endings for Linux/macOS")

    def test_powershell_wrapper_execution_on_windows(self) -> None:
        if sys.platform != "win32":
            self.skipTest("PowerShell wrapper execution test runs on Windows")
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if not ps:
            self.skipTest("PowerShell not available")
        env = dict(os.environ)
        env["QWENCOIN_PYTHON"] = sys.executable
        proc = subprocess.run(
            [
                ps,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(PS1_PATH),
                "--simulate-profile",
                "8x-mi325x",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["recommendation"]["primary_model"], "staccs/Ergo-mxfp8-Qwencoin")
        self.assertEqual(payload["recommendation"]["mining_backend"], "ROCm")

    def test_posix_wrapper_syntax_if_sh_available(self) -> None:
        sh_bin = shutil.which("sh")
        if not sh_bin:
            self.skipTest("POSIX sh not on PATH")
        proc = subprocess.run(
            [sh_bin, "-n", str(SH_PATH)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_release_hygiene_zero_user_paths_or_secrets(self) -> None:
        # Build regex patterns dynamically so no forbidden literals appear in this test file
        win_user_re = re.compile(r"[A-Za-z]:\\" + "Users" + r"\\[^\\\s\"']+")
        posix_user_re = re.compile(r"[A-Za-z]:/" + "Users" + r"/[^/\s\"']+")
        wsl_user_re = re.compile(r"/mnt/[a-z]/" + "Users" + r"/[^/\s\"']+")
        token_res = [
            re.compile(r"\bhf" + r"_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gho|ghp|ghu|ghs|ghr)" + r"_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bgithub" + r"_pat_[A-Za-z0-9_]{20,}\b"),
        ]

        checked = 0
        for path in sorted(HUB_DIR.iterdir()):
            if not path.is_file() or path.suffix in (".pyc",):
                continue
            text = path.read_text(encoding="utf-8")
            checked += 1
            self.assertIsNone(win_user_re.search(text), f"Hardcoded Windows user path in {path.name}")
            self.assertIsNone(posix_user_re.search(text), f"Hardcoded POSIX user path in {path.name}")
            self.assertIsNone(wsl_user_re.search(text), f"Hardcoded WSL user path in {path.name}")
            for pat in token_res:
                self.assertIsNone(pat.search(text), f"Potential secret token in {path.name}")

        self.assertGreaterEqual(checked, 4)
        # Ensure qwencoin_quickstart.py stays zero-hashlib and pure stdlib
        qs_src = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("import " + "hashlib", qs_src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
