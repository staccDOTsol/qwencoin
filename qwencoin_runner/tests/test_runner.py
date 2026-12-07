#!/usr/bin/env python3
"""Comprehensive unit + integration tests for `qwencoin_runner` (hardware auto-sizer, preflight,
cross-platform keyring, pinned llama-server flags, supervisor, 10s doctor, HF verify, run.sh, pyproject.toml).

Zero disturbance to live :8089 / :8090 / :8099.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner.cli import main as cli_main  # noqa: E402
from qwencoin_runner.hardware import (  # noqa: E402
    HERO_TIERS,
    HardwareProfile,
    build_llama_server_cmd,
    preflight_check,
    select_model_for_hardware,
)
from qwencoin_runner.keyring import CrossPlatformKeyring  # noqa: E402
from qwencoin_runner.supervisor import (  # noqa: E402
    NIST_SHA256_ABC,
    QwencoinSupervisor,
    run_doctor,
    verify_repo_circuits,
)


def _make_hw(ram: float, *, unified: bool = True, vram: float = 0.0, free_disk: float = 120.0) -> HardwareProfile:
    return HardwareProfile(
        os_name="darwin" if unified else "linux",
        arch="arm64" if unified else "x86_64",
        cpu_count=12,
        total_ram_gib=ram,
        unified_memory=unified,
        vram_gib=vram if not unified else round(ram * 0.75, 2),
        gpu_name="Apple Silicon Metal" if unified else "NVIDIA GPU",
        free_disk_gib=free_disk,
        cache_dir="/tmp/qwencoin-test-cache",
    )


def test_hardware_autosize_and_preflight() -> None:
    # 1. 12 GB laptop -> Qwen3-4B tier
    s12 = select_model_for_hardware(_make_hw(12.0))
    assert s12.repo_id == "staccs/Qwen3-4B-Instruct-2507-Qwencoin"

    # 2. 24 GB M5 Pro -> locked to Qwen3.5-9B-Ablit-Qwencoin-GGUF IQ4_NL + MTP (no Qwen4 swap thrash!)
    hw24 = _make_hw(24.0, unified=True, free_disk=40.0)
    s24 = select_model_for_hardware(hw24)
    assert s24.repo_id == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
    assert s24.mtp_draft is True and s24.lazy_ple is False
    pf24 = preflight_check(hw24, s24)
    assert pf24["ok"] is True

    # 3. 36 GB M3 Max -> Qwen4-35B-A3B + MTP + -lzm on
    hw36 = _make_hw(36.0, unified=True, free_disk=80.0)
    s36 = select_model_for_hardware(hw36)
    assert s36.repo_id == "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"
    assert s36.mtp_draft is True and s36.lazy_ple is True
    cmd36 = build_llama_server_cmd(s36, port=18090)
    assert "--spec-type" in cmd36 and "draft-mtp" in cmd36
    assert "-lzm" in cmd36 and "on" in cmd36
    assert "-ctk" in cmd36 and "q8_0" in cmd36 and "-np" in cmd36 and "1" in cmd36

    # 4. 96 GB stays safely on Qwen4-35B; 128+ GB selects DeepSeek-V4.1 (92.31 GiB, quant="" matching live HF repo)
    s96 = select_model_for_hardware(_make_hw(96.0, unified=True, free_disk=250.0))
    assert s96.repo_id == "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"
    s128 = select_model_for_hardware(_make_hw(128.0, unified=True, free_disk=250.0))
    assert s128.tier_id == "tier_128gb_plus" and s128.quant == "" and s128.gguf_size_gib == 92.31 and s128.min_ram_gb == 128
    assert s128.filename == "DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-q4k-mtpnative.gguf"
    assert s128.hf_selector == "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF"
    pf128_low_disk = preflight_check(_make_hw(128.0, unified=True, free_disk=120.0), s128)
    assert pf128_low_disk["ok"] is False and pf128_low_disk["required_disk_gib"] >= 184.6

    # 5. Discrete GPU Linux (32 GB RAM + 24 GB VRAM) -> Qwen4-35B-A3B tier
    s_gpu = select_model_for_hardware(_make_hw(32.0, unified=False, vram=24.0, free_disk=100.0))
    assert s_gpu.repo_id == "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"

    # 6. Preflight rejects low disk (< 2x GGUF size) and low RAM (22.8 GiB Qwen4 on 24 GB Mac)
    low_disk_hw = _make_hw(24.0, free_disk=8.0)
    pf_disk = preflight_check(low_disk_hw, s24)
    assert pf_disk["ok"] is False and any("free disk" in e.lower() for e in pf_disk["errors"])
    pf_ram = preflight_check(hw24, s36)
    assert pf_ram["ok"] is False and any("swap thrash" in e.lower() for e in pf_ram["errors"])
    pf_forced = preflight_check(hw24, s36, force=True)
    assert pf_forced["ok"] is True and pf_forced["forced"] is True

    # 7. Leanify opt-in adds 2.34 GiB to preflight disk requirement
    pf_no_l = preflight_check(hw24, s24, include_leanify=False)
    pf_with_l = preflight_check(hw24, s24, include_leanify=True)
    assert round(pf_with_l["required_disk_gib"] - pf_no_l["required_disk_gib"], 2) == 2.34
    print("PASS 1: 4-tier hardware auto-sizing, pinned MTP/-lzm flags, and fail-closed disk/RAM preflight verified")


def test_cross_platform_keyring() -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake_mac(cmd, input=None, **kwargs):
        calls.append((list(cmd), input))
        if cmd[:2] == ["security", "-i"]:
            assert "my_secret_hex_123" not in " ".join(cmd), "secret leaked to argv!"
            assert "my_secret_hex_123" in (input or "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["security", "find-generic-password"]:
            return subprocess.CompletedProcess(cmd, 0, "my_secret_hex_123\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    kr_mac = CrossPlatformKeyring(platform_override="darwin", runner=fake_mac)
    assert kr_mac.backend_name == "macos_keychain"
    assert kr_mac.set_secret("my_secret_hex_123", "acct1") == "macos_keychain"
    kr_mac._mem.clear()
    assert kr_mac.get_secret("acct1") == "my_secret_hex_123"

    def fake_linux(cmd, input=None, **kwargs):
        if cmd[:2] == ["secret-tool", "store"]:
            assert "lin_secret_456" not in " ".join(cmd)
            assert input == "lin_secret_456"
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["secret-tool", "lookup"]:
            return subprocess.CompletedProcess(cmd, 0, "lin_secret_456\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    kr_lin = CrossPlatformKeyring(platform_override="linux", runner=fake_linux)
    assert kr_lin.backend_name == "linux_secret_service"
    assert kr_lin.set_secret("lin_secret_456", "acct2") == "linux_secret_service"
    kr_lin._mem.clear()
    assert kr_lin.get_secret("acct2") == "lin_secret_456"

    with tempfile.TemporaryDirectory() as td:
        def fake_win(cmd, input=None, **kwargs):
            if "ProtectedData]::Protect" in " ".join(cmd):
                assert "win_secret_789" not in " ".join(cmd)
                enc = base64.b64encode(b"DPAPI_ENC:" + (input or "").encode()).decode()
                return subprocess.CompletedProcess(cmd, 0, enc, "")
            if "ProtectedData]::Unprotect" in " ".join(cmd):
                raw = base64.b64decode((input or "").strip())
                assert raw.startswith(b"DPAPI_ENC:")
                return subprocess.CompletedProcess(cmd, 0, raw[10:].decode(), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        kr_win = CrossPlatformKeyring(platform_override="win32", runner=fake_win, dpapi_dir=Path(td))
        assert kr_win.backend_name == "windows_dpapi"
        assert kr_win.set_secret("win_secret_789", "acct3") == "windows_dpapi"
        # Ensure plaintext secret is NEVER written on disk
        dpapi_files = list(Path(td).glob("*.dpapi"))
        assert len(dpapi_files) == 1 and "win_secret_789" not in dpapi_files[0].read_text()
        kr_win._mem.clear()
        assert kr_win.get_secret("acct3") == "win_secret_789"

    kr_eph = CrossPlatformKeyring(ephemeral_only=True)
    assert kr_eph.backend_name == "ephemeral_memory"
    assert kr_eph.set_secret("eph_val", "acct4") == "ephemeral_memory"
    assert kr_eph.get_secret("acct4") == "eph_val"
    print("PASS 2: Cross-platform keyring (macOS Keychain, Linux Secret Service, Windows DPAPI, ephemeral) stdin-only verified")


def test_supervisor_doctor_and_verify() -> None:
    class MockLlamaAndHF(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, obj: object) -> None:
            b = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok"})
            elif self.path == "/v1/models":
                self._send(200, {"object": "list", "data": [{"id": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"}]})
            elif self.path == "/slots":
                self._send(200, [{"id": 0, "n_ctx": 65536, "speculative": True, "is_processing": False}])
            elif self.path.startswith("/api/models/staccs/"):
                self._send(
                    200,
                    {
                        "sha": "deadbeef1234",
                        "siblings": [
                            {"rfilename": "model-qwencoin-circuits.safetensors"},
                            {"rfilename": "ergo/circuits-shard-receipt.json"},
                            {"rfilename": "model-leanify-circuits.safetensors"},
                            {"rfilename": "leanify/receipts/bake/leanify-shard-receipt.json"},
                        ],
                    },
                )
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            clen = int(self.headers.get("Content-Length") or "0")
            if clen:
                self.rfile.read(clen)
            self._send(
                200,
                {
                    "id": "mock-doc-1",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                    "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 2, "total_tokens": 14},
                },
            )

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockLlamaAndHF)
    mock_port = mock_srv.server_address[1]
    threading.Thread(target=mock_srv.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory() as td:
            sup = QwencoinSupervisor(
                host="127.0.0.1",
                port=0,
                upstream_url=f"http://127.0.0.1:{mock_port}",
                ephemeral_test_key=True,
                hw_override=_make_hw(24.0, unified=True, free_disk=80.0),
                db_path=Path(td) / "runner.db",
            )
            plan = sup.start(background=True)
            try:
                assert plan["ok"] is True
                assert plan["selected_model"]["repo_id"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                doc = run_doctor(
                    base_url=f"http://127.0.0.1:{sup.port}",
                    repo_id=plan["selected_model"]["repo_id"],
                    upstream_url=f"http://127.0.0.1:{mock_port}",
                )
                assert doc["ok"] is True, f"Doctor failed: {doc}"
                assert doc["checks"]["health"]["ok"] is True
                assert doc["checks"]["models"]["ok"] is True
                assert doc["checks"]["sha256_circuit"]["ok"] is True
                assert doc["checks"]["sha256_circuit"]["digest"] == NIST_SHA256_ABC
                assert doc["checks"]["chat_completion_probe"]["ok"] is True
                assert doc["checks"]["upstream_slots"]["speculative"] is True
            finally:
                sup.stop()

        # Remote + offline verify_repo_circuits (zero multi-GB weight download!)
        v_rem = verify_repo_circuits(
            "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
            include_leanify=True,
            offline=False,
            hf_hub=f"http://127.0.0.1:{mock_port}",
        )
        assert v_rem["ok"] is True
        assert v_rem["checks"]["local_sha256_circuit"]["digest"] == NIST_SHA256_ABC
        assert v_rem["checks"]["hf_repo_metadata"]["has_qwencoin_circuits_shard"] is True
        assert v_rem["checks"]["hf_repo_metadata"]["has_leanify_shard"] is True

        v_off = verify_repo_circuits("staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", offline=True)
        assert v_off["ok"] is True and v_off["checks"]["remote_hf_receipts"]["skipped"] is True
        lsha = v_off["checks"]["local_sha256_circuit"]
        if not lsha.get("in_weights"):
            assert "--with numpy" in str(lsha.get("install_hint") or ""), f"Missing numpy hint: {lsha}"
            assert "ModuleNotFoundError" not in str(lsha.get("note") or ""), f"Raw ModuleNotFoundError in note: {lsha}"
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()
    print("PASS 3: Single-port QwencoinSupervisor, 10s doctor (health + models + in-weight SHA-256 + chat + slots), and verify verified")


def test_cli_run_sh_and_pyproject() -> None:
    # 1. pyproject.toml valid TOML & exports `qwencoin` console script
    pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["name"] == "qwencoin"
    assert pyproj["project"]["scripts"]["qwencoin"] == "qwencoin_runner.cli:main"

    # 2. run.sh POSIX sh syntax check + zero hardcoded private paths
    run_sh = ROOT / "run.sh"
    assert run_sh.is_file()
    txt = run_sh.read_text(encoding="utf-8")
    assert ("/Users/" + "stacc") not in txt and ("192.168." + "2.") not in txt
    subprocess.run(["sh", "-n", str(run_sh)], check=True)

    # 3. CLI dry-run + hardware JSON + --bench alias smoke test
    assert cli_main(["hardware", "--json"]) == 0
    assert cli_main(["hardware", "--bench", "--json"]) == 0
    assert cli_main(["run", "--dry-run", "--force", "--json"]) == 0
    assert len(HERO_TIERS) == 4
    print("PASS 4: pyproject.toml, POSIX run.sh (sh -n, zero private paths), and CLI smoke checks verified")


if __name__ == "__main__":
    test_hardware_autosize_and_preflight()
    test_cross_platform_keyring()
    test_supervisor_doctor_and_verify()
    test_cli_run_sh_and_pyproject()
    print("\nALL 4 QWENCOIN_RUNNER TEST SUITES PASSED (100%)")
