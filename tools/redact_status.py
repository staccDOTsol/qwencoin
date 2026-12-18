"""Strip origin addresses out of the pod status files under QWEN_WEB_STATUS.

`/seed-start.sh` used to write the RunPod public IP, mapped port, and RUNPOD_*
variable names into `/status/address` every 15s, and `tools/web.py` served that
file at `/address`. This module rewrites the file in place so a leftover writer
cannot leave those fields on disk. It never prints the removed values.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_SENSITIVE_KEY = re.compile(r"(ip|port|addr|host|runpod|ssh|env)", re.I)
_KEEP = {"ok", "at", "note"}


def _sensitive_key(key: str) -> bool:
    if key in _KEEP:
        return False
    return bool(_SENSITIVE_KEY.search(key))


def redact_mapping(obj: dict) -> dict:
    """Return a public-safe status object. Drops addresses, ports, and env names."""
    at = obj.get("at")
    out: dict = {"ok": True, "note": "origin address is not published"}
    if isinstance(at, int) and not isinstance(at, bool):
        out["at"] = at
    return out


def redact_json_bytes(raw: bytes) -> bytes:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        obj = None
    if not isinstance(obj, dict):
        obj = {}
    return (json.dumps(redact_mapping(obj), separators=(",", ":")) + "\n").encode("utf-8")


def redact_log_bytes(raw: bytes) -> bytes:
    """Drop lines that name RunPod env vars and mask dotted addresses in the rest."""
    text = raw.decode("utf-8", "replace")
    kept: list[str] = []
    for line in text.splitlines(True):
        low = line.lower()
        if "runpod_" in low or "runpod_variables" in low or "public_ip" in low:
            continue
        kept.append(_IPV4.sub("[redacted]", line))
    return "".join(kept).encode("utf-8")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        os.write(fd, data)
        os.close(fd)
        fd = -1
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def redact_status_dir(status_dir: str | os.PathLike | None) -> bool:
    """Rewrite `/status/address` and `/status/node` if they still carry secrets.

    Returns True when a file was changed. Missing directories are ignored.
    """
    if not status_dir:
        return False
    root = Path(status_dir)
    if not root.is_dir():
        return False
    changed = False
    for name in ("address", "node"):
        path = root / name
        if not path.is_file():
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        red = redact_json_bytes(raw)
        if raw.rstrip(b"\n") == red.rstrip(b"\n"):
            continue
        try:
            _atomic_write(path, red)
        except OSError:
            continue
        changed = True
    return changed
