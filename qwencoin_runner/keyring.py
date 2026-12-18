"""Cross-platform OS keyring abstraction (macOS Keychain, Linux Secret Service, Windows DPAPI).

HARD SAFETY GUARANTEES:
- Secrets are passed exclusively over stdin to OS keyring helpers (never in CLI argv or logs).
- Never writes plaintext secret keys to disk; falls back to ephemeral in-memory storage when no
  OS keyring daemon is available (e.g., headless CI or container environments).
"""
from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable


class CrossPlatformKeyring:
    """Uniform get/set/delete interface across macOS Keychain, Linux Secret Service, and Windows DPAPI."""

    def __init__(
        self,
        service: str = "qwencoin.runner.identity",
        *,
        platform_override: str | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        dpapi_dir: Path | None = None,
        ephemeral_only: bool = False,
    ) -> None:
        self.service = service
        self.platform = platform_override or sys.platform
        self._run = runner or subprocess.run
        self._dpapi_dir = dpapi_dir or (Path.home() / ".local" / "share" / "qwencoin" / "dpapi")
        self._ephemeral_only = ephemeral_only
        self._lock = threading.Lock()
        self._mem: dict[str, str] = {}
        self.backend_name = self._detect_backend()

    def _detect_backend(self) -> str:
        if self._ephemeral_only:
            return "ephemeral_memory"
        if self.platform == "darwin":
            return "macos_keychain"
        if self.platform.startswith("linux"):
            if shutil.which("secret-tool") is not None or self._run is not subprocess.run:
                return "linux_secret_service"
            return "ephemeral_memory"
        if self.platform == "win32":
            return "windows_dpapi"
        return "ephemeral_memory"

    def _dpapi_path(self, account: str) -> Path:
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in f"{self.service}__{account}")
        return self._dpapi_dir / f"{safe}.dpapi"

    def get_secret(self, account: str = "default") -> str | None:
        with self._lock:
            if account in self._mem:
                return self._mem[account]
            if self.backend_name == "macos_keychain":
                try:
                    proc = self._run(
                        ["security", "find-generic-password", "-s", self.service, "-a", account, "-w"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        return proc.stdout.strip()
                except Exception:  # noqa: BLE001
                    return None
                return None

            if self.backend_name == "linux_secret_service":
                try:
                    proc = self._run(
                        ["secret-tool", "lookup", "service", self.service, "account", account],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        return proc.stdout.strip()
                except Exception:  # noqa: BLE001
                    return None
                return None

            if self.backend_name == "windows_dpapi":
                p = self._dpapi_path(account)
                if not p.is_file():
                    return None
                try:
                    blob_b64 = p.read_text(encoding="utf-8").strip()
                    ps_script = (
                        "Add-Type -AssemblyName System.Security; "
                        "$in = [Console]::In.ReadToEnd().Trim(); "
                        "$bytes = [Convert]::FromBase64String($in); "
                        "$plain = [System.Security.Cryptography.ProtectedData]::Unprotect("
                        "$bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                        "[Console]::Out.Write([Text.Encoding]::UTF8.GetString($plain))"
                    )
                    proc = self._run(
                        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                        input=blob_b64,
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        return proc.stdout.strip()
                except Exception:  # noqa: BLE001
                    return None
                return None

            return None

    def set_secret(self, secret_value: str, account: str = "default") -> str:
        """Store secret via OS keyring (stdin-only) or ephemeral memory. Returns backend used."""
        with self._lock:
            if self.backend_name == "macos_keychain":
                try:
                    # Pass secret on stdin to `security -i` so it never appears in process argv.
                    safe_val = secret_value.replace("\\", "\\\\").replace('"', '\\"')
                    cmd_line = f'add-generic-password -U -s "{self.service}" -a "{account}" -w "{safe_val}"\n'
                    proc = self._run(
                        ["security", "-i"],
                        input=cmd_line,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if proc.returncode == 0:
                        self._mem[account] = secret_value
                        return "macos_keychain"
                except Exception:  # noqa: BLE001
                    pass

            elif self.backend_name == "linux_secret_service":
                try:
                    proc = self._run(
                        [
                            "secret-tool",
                            "store",
                            f"--label={self.service}:{account}",
                            "service",
                            self.service,
                            "account",
                            account,
                        ],
                        input=secret_value,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if proc.returncode == 0:
                        self._mem[account] = secret_value
                        return "linux_secret_service"
                except Exception:  # noqa: BLE001
                    pass

            elif self.backend_name == "windows_dpapi":
                try:
                    ps_script = (
                        "Add-Type -AssemblyName System.Security; "
                        "$in = [Console]::In.ReadToEnd(); "
                        "$bytes = [Text.Encoding]::UTF8.GetBytes($in); "
                        "$enc = [System.Security.Cryptography.ProtectedData]::Protect("
                        "$bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                        "[Console]::Out.Write([Convert]::ToBase64String($enc))"
                    )
                    proc = self._run(
                        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                        input=secret_value,
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        # Validate base64 before writing DPAPI ciphertext blob (never plaintext)
                        base64.b64decode(proc.stdout.strip())
                        p = self._dpapi_path(account)
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_text(proc.stdout.strip() + "\n", encoding="utf-8")
                        self._mem[account] = secret_value
                        return "windows_dpapi"
                except Exception:  # noqa: BLE001
                    pass

            self._mem[account] = secret_value
            return "ephemeral_memory"

    def delete_secret(self, account: str = "default") -> bool:
        with self._lock:
            self._mem.pop(account, None)
            if self.backend_name == "macos_keychain":
                try:
                    proc = self._run(
                        ["security", "delete-generic-password", "-s", self.service, "-a", account],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    return proc.returncode == 0
                except Exception:  # noqa: BLE001
                    return False
            if self.backend_name == "linux_secret_service":
                try:
                    proc = self._run(
                        ["secret-tool", "clear", "service", self.service, "account", account],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    return proc.returncode == 0
                except Exception:  # noqa: BLE001
                    return False
            if self.backend_name == "windows_dpapi":
                p = self._dpapi_path(account)
                if p.is_file():
                    p.unlink()
                    return True
                return False
            return True
