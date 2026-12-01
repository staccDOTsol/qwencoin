#!/usr/bin/env python3
"""Turnkey Multi-Model Node Orchestrator for Qwencoin Pay4VerifiableWork-By-Whatever-Model(s).

Pure Python stdlib + NumPy, ZERO `hashlib` / `hmac` / `secrets` / `urllib.request`
imports (passes 9-module `sys.modules[m] = None` crypto poisoning), zero hardcoded
local user paths, zero embedded secrets.

Capabilities:
  - Starts `pay4vwork/protocol/pay4vwork_network.py` wired to:
      * `artifacts/model-qwencoin-circuits.safetensors` (252 tensors, SHA-256 `140d1f59...a4da`)
      * Live read-only `https://aichat.fyi` grounding (`--allow-live-aichat`, default-deny writes)
      * Optional co-located `qwencoind` RPC (mainnet seed `157.157.221.30:21561`)
  - Auto-registers ANY configured OpenAI-compatible worker endpoints with isolated
    per-worker `WorkerReceiptSignerServer` BIP-340 sidecars:
      * Local `llama-server` (`Inkling-2-Mini-QWork-IQ4`, `Inkling-2-Mini-QWork-Q8`, `Qwen3`, `Qwen3.5`)
      * Remote `vLLM` / `SGLang` (`Ergo-mxfp8-Qwencoin`, `DeepSeek-V3.1`, `GLM-5.3-Flash`, `gpt-oss-120b`)
  - Optionally spawns and cleanly manages a local `llama-server` under
    `local-uat/scoreboard/gpu_lock.py` (`local-uat/.gpu.lock`) with guaranteed cleanup.
  - Exposes:
      * `--serve`     : Long-running node + zero-CDN Web Explorer (`http://127.0.0.1:8402/`)
      * `--demo-live` : End-to-end live `x402-qwork` + `x402-qwc` verifiable work proof & receipt capture
      * `--dry-run`   : Print resolved deployment plan without touching GPUs or sockets
      * `--self-test` : Run deterministic zero-hashlib orchestrator & protocol checks

Verification Scope Notice (Anti-Hype Candor):
  Cryptographic settlement verifies deterministic weight-circuit outputs (SHA-256, QWork/1,
  Bech32m), exact-integer zero-sum escrow conservation (`supply_drift == 0`), and worker
  BIP-340 Schnorr signatures over PoGT Merkle roots. Explicit non-claims: a valid QWork
  hash proves the work-function output, not which GPU ran chat; valid signatures do not
  prove distinct human operators; public addresses do not prove real-world identity; and
  verification does not claim remote hardware attestation of unconstrained prose.
"""
from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Portable repo-root discovery (zero hardcoded user paths)
HERE = Path(__file__).resolve().parent
PAY4VWORK_DIR = HERE.parent
REPO_ROOT = PAY4VWORK_DIR.parent
PROTOCOL_DIR = PAY4VWORK_DIR / "protocol"
PROTOCOL_SCRIPT = PROTOCOL_DIR / "pay4vwork_network.py"
SCOREBOARD_DIR = REPO_ROOT / "local-uat" / "scoreboard"
AICHAT_DIR = REPO_ROOT / "aichat-fyi"
DEFAULT_CATALOG_PATH = AICHAT_DIR / "AICHAT-FYI-ACTION-CATALOG.json"

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
DEFAULT_AICHAT_SITE = "https://aichat.fyi"
DEFAULT_MAINNET_SEED = "157.157.221.30:21561"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8402
DEFAULT_LOCAL_PORT = 18911

# Canonical deterministic demo inputs (zero secrets, expected outputs verified strictly in weights)
DEMO_PLAINTEXT = "pay4vwork-live-2026"
DEMO_PLAINTEXT_HEX = DEMO_PLAINTEXT.encode("utf-8").hex()
GENESIS_HDR80_HEX = (
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "a880e070be1f43a1abdb0036db29e4c58de3e8646c97890ab882199cf99bdc236049f56a"
    "ffff002006000000"
)

VALID_DIALECTS = frozenset({"ergo", "qwen", "inkling", "openai"})

# Built-in reference templates for multi-lab heterogeneous workers (zero secrets, zero local paths)
HETEROGENEOUS_WORKER_TEMPLATES: list[dict[str, Any]] = [
    {
        "worker_id": "inkling-2-mini-iq4",
        "dialect": "inkling",
        "lab": "Inkling",
        "base_url": "http://127.0.0.1:18001/v1",
        "model_name": "staccs/Inkling-2-Mini-QWork-IQ4",
        "quote_sats": 1000,
        "bond_sats": 100_000,
        "api_key_env": "INKLING_API_KEY",
        "notes": "Local llama-server Vulkan/ROCm/Metal edge worker (26B/3.14B MoE IQ4_NL)",
    },
    {
        "worker_id": "qwen3-qwencoin",
        "dialect": "qwen",
        "lab": "Qwen",
        "base_url": "http://127.0.0.1:18002/v1",
        "model_name": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "quote_sats": 1500,
        "bond_sats": 150_000,
        "api_key_env": "QWEN_API_KEY",
        "notes": "Local or cluster llama-server / vLLM Qwen worker",
    },
    {
        "worker_id": "ergo-mxfp8-qwencoin",
        "dialect": "ergo",
        "lab": "Amazon-Ergo",
        "base_url": "http://127.0.0.1:30000/v1",
        "model_name": "staccs/Ergo-mxfp8-Qwencoin",
        "quote_sats": 5000,
        "bond_sats": 500_000,
        "api_key_env": "ERGO_API_KEY",
        "notes": "Remote vLLM / SGLang flagship 1.1T/55B MXFP8 + DSpark cluster",
    },
    {
        "worker_id": "deepseek-v3-1-remote",
        "dialect": "openai",
        "lab": "DeepSeek",
        "base_url": "http://127.0.0.1:30001/v1",
        "model_name": "DeepSeek-V3.1",
        "quote_sats": 3500,
        "bond_sats": 350_000,
        "api_key_env": "DEEPSEEK_API_KEY",
        "notes": "Remote vLLM / SGLang OpenAI-compatible DeepSeek-V3.1 worker",
    },
    {
        "worker_id": "glm-5-3-flash-remote",
        "dialect": "openai",
        "lab": "GLM",
        "base_url": "http://127.0.0.1:30002/v1",
        "model_name": "GLM-5.3-Flash",
        "quote_sats": 2000,
        "bond_sats": 200_000,
        "api_key_env": "GLM_API_KEY",
        "notes": "Remote vLLM / SGLang OpenAI-compatible GLM-5.3-Flash worker",
    },
    {
        "worker_id": "gpt-oss-120b-remote",
        "dialect": "openai",
        "lab": "gpt-oss",
        "base_url": "http://127.0.0.1:30003/v1",
        "model_name": "gpt-oss-120b",
        "quote_sats": 4000,
        "bond_sats": 400_000,
        "api_key_env": "GPTOSS_API_KEY",
        "notes": "Remote vLLM / SGLang OpenAI-compatible gpt-oss-120b worker",
    },
]

DEMO_TOOL_NAMES = (
    "sha256",
    "qwork_eval",
    "aichat_graph_read",
    "aichat_verify_encoding",
)


@dataclasses.dataclass
class WorkerSpec:
    """Declarative specification for any OpenAI-compatible Pay4VerifiableWork worker."""

    worker_id: str
    dialect: str
    base_url: str
    model_name: str
    quote_sats: int = 1000
    bond_sats: int = 100_000
    api_key_env: str = ""
    api_key_value: str = ""
    lab: str = "generic"
    probe_only: bool = False
    is_local_managed: bool = False

    def normalized_base_url(self) -> str:
        u = self.base_url.strip().rstrip("/")
        if u.endswith("/chat/completions"):
            u = u[: -len("/chat/completions")]
        if not u.endswith("/v1"):
            u = u + "/v1"
        return u

    def health_urls(self) -> list[str]:
        base = self.normalized_base_url()
        root = base[: -len("/v1")]
        return [f"{root}/health", f"{base}/models"]

    def resolve_api_key(self) -> str:
        if self.api_key_value:
            return self.api_key_value
        if self.api_key_env:
            return os.environ.get(self.api_key_env, "").strip()
        return ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "dialect": self.dialect,
            "lab": self.lab,
            "base_url": self.normalized_base_url(),
            "model_name": self.model_name,
            "quote_sats": int(self.quote_sats),
            "bond_sats": int(self.bond_sats),
            "api_key_env": self.api_key_env or None,
            "probe_only": bool(self.probe_only),
            "is_local_managed": bool(self.is_local_managed),
        }


def infer_lab_from_model(model_name: str, dialect: str) -> str:
    low = f"{model_name} {dialect}".lower()
    if "inkling" in low:
        return "Inkling"
    if "ergo" in low:
        return "Amazon-Ergo"
    if "qwen" in low:
        return "Qwen"
    if "deepseek" in low:
        return "DeepSeek"
    if "glm" in low:
        return "GLM"
    if "gpt-oss" in low or "gpt_oss" in low:
        return "gpt-oss"
    return dialect if dialect in VALID_DIALECTS else "OpenAI"


def parse_worker_spec(spec_str: str, *, probe_only: bool = False) -> WorkerSpec:
    """Parse `worker_id|dialect|base_url|model_name|quote_sats[|bond_sats][|api_key_env][|lab]`."""
    parts = [p.strip() for p in spec_str.split("|")]
    if len(parts) < 4:
        raise ValueError(
            "Invalid worker spec; expected at least 4 pipe-separated fields: "
            "'worker_id|dialect|base_url|model_name[|quote_sats][|bond_sats][|api_key_env][|lab]'"
        )
    worker_id = parts[0]
    dialect = parts[1].lower()
    if dialect not in VALID_DIALECTS:
        raise ValueError(f"Unsupported dialect '{dialect}'; expected one of {sorted(VALID_DIALECTS)}")
    base_url = parts[2]
    model_name = parts[3]
    quote_sats = int(parts[4]) if len(parts) >= 5 and parts[4] else 1000
    bond_sats = int(parts[5]) if len(parts) >= 6 and parts[5] else 100_000
    api_key_env = parts[6] if len(parts) >= 7 else ""
    lab = parts[7] if len(parts) >= 8 and parts[7] else infer_lab_from_model(model_name, dialect)
    if quote_sats < 0 or bond_sats < 0:
        raise ValueError("quote_sats and bond_sats must be non-negative integers")
    return WorkerSpec(
        worker_id=worker_id,
        dialect=dialect,
        base_url=base_url,
        model_name=model_name,
        quote_sats=quote_sats,
        bond_sats=bond_sats,
        api_key_env=api_key_env,
        lab=lab,
        probe_only=probe_only,
    )


def load_workers_from_json_source(source: str) -> list[WorkerSpec]:
    """Load worker definitions from either a JSON file path or an inline JSON array string."""
    s = source.strip()
    if not s:
        return []
    if s.startswith("[") or s.startswith("{"):
        data = json.loads(s)
    else:
        data = json.loads(Path(s).expanduser().read_text(encoding="utf-8"))
    items = data.get("workers", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("Worker JSON must be a list of worker objects or {'workers': [...]}")
    out: list[WorkerSpec] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Each worker JSON entry must be an object")
        dialect = str(item.get("dialect", "openai")).strip().lower()
        if dialect not in VALID_DIALECTS:
            raise ValueError(f"Unsupported dialect '{dialect}'")
        model_name = str(item.get("model_name") or item.get("model") or "auto").strip()
        out.append(
            WorkerSpec(
                worker_id=str(item["worker_id"]).strip(),
                dialect=dialect,
                base_url=str(item["base_url"]).strip(),
                model_name=model_name,
                quote_sats=int(item.get("quote_sats", 1000)),
                bond_sats=int(item.get("bond_sats", 100_000)),
                api_key_env=str(item.get("api_key_env", "")).strip(),
                lab=str(item.get("lab") or infer_lab_from_model(model_name, dialect)).strip(),
                probe_only=bool(item.get("probe_only", False)),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Zero-hashlib Pure `http.client` + `ssl` HTTP Helpers
# ---------------------------------------------------------------------------

def _open_conn(parsed: urllib.parse.ParseResult, timeout: float) -> http.client.HTTPConnection:
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    if scheme == "https":
        ctx = ssl.create_default_context()
        return http.client.HTTPSConnection(host, port or 443, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port or 80, timeout=timeout)


def http_request_raw(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    max_bytes: int = 2_097_152,
) -> tuple[int, dict[str, str], bytes]:
    """Perform HTTP/HTTPS request strictly via `http.client` + `ssl` (ZERO `hashlib`)."""
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    req_headers = {"Accept-Encoding": "identity", "Connection": "close"}
    if headers:
        req_headers.update(headers)
    conn = _open_conn(parsed, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        raw = resp.read(max_bytes)
        return int(resp.status), resp_headers, raw
    finally:
        conn.close()


def http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 180.0,
) -> tuple[int, dict[str, str], Any]:
    """Send/receive JSON over `http.client` (ZERO `hashlib`)."""
    req_headers = {"Accept": "application/json"}
    body: bytes | None = None
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if headers:
        req_headers.update(headers)
    status, resp_headers, raw = http_request_raw(
        method,
        url,
        body=body,
        headers=req_headers,
        timeout=timeout,
    )
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return status, resp_headers, {}
    try:
        return status, resp_headers, json.loads(text)
    except json.JSONDecodeError:
        return status, resp_headers, {"raw_text": text[:2000]}


def probe_openai_worker(spec: WorkerSpec, timeout: float = 3.0) -> dict[str, Any]:
    """Probe an OpenAI-compatible worker (`/health` and `/v1/models`) without failing hard."""
    headers: dict[str, str] = {"Accept": "application/json"}
    api_key = spec.resolve_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    discovered_model = spec.model_name
    healthy = False
    detail = "unreachable"

    for url in spec.health_urls():
        try:
            status, _, data = http_json("GET", url, headers=headers, timeout=timeout)
            if status == 200:
                healthy = True
                detail = f"HTTP 200 ({url})"
                if isinstance(data, dict) and isinstance(data.get("data"), list) and data["data"]:
                    mid = data["data"][0].get("id")
                    if mid and (not discovered_model or discovered_model == "auto"):
                        discovered_model = str(mid)
                break
            detail = f"HTTP {status} ({url})"
        except (OSError, http.client.HTTPException) as exc:
            detail = f"{type(exc).__name__}: {exc}"

    return {
        "reachable": healthy,
        "discovered_model": discovered_model,
        "detail": detail,
    }


def wait_for_http_ok(
    url: str,
    *,
    proc: subprocess.Popen[Any] | None = None,
    timeout_sec: float = 180.0,
    poll_sec: float = 0.4,
    label: str = "service",
) -> float:
    """Poll `url` until HTTP 200 or `proc` exits or timeout expires. Returns startup ms."""
    t0 = time.perf_counter()
    deadline = t0 + timeout_sec
    while time.perf_counter() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"{label} exited prematurely with returncode={proc.returncode}")
        try:
            status, _, _ = http_request_raw("GET", url, timeout=3.0, max_bytes=4096)
            if status == 200:
                return round((time.perf_counter() - t0) * 1000.0, 1)
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(poll_sec)
    raise TimeoutError(f"{label} at {url} did not become ready within {timeout_sec:.1f}s")


# ---------------------------------------------------------------------------
# Path Resolution & OPSEC Sanitization (Zero Hardcoded Local User Paths)
# ---------------------------------------------------------------------------

def resolve_shard_path(explicit: str | None = None) -> Path:
    """Locate `model-qwencoin-circuits.safetensors` portably via CLI, env, or repo root."""
    cand_strs = [
        explicit or "",
        os.environ.get("PAY4VWORK_SHARD_PATH", ""),
        os.environ.get("QWENCOIN_SHARD", ""),
    ]
    for s in cand_strs:
        if s.strip():
            p = Path(s.strip()).expanduser().resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f"Configured circuits shard not found: {p.name}")

    for cand in (
        REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "model-qwencoin-circuits.safetensors",
    ):
        if cand.is_file():
            return cand.resolve()

    raise FileNotFoundError(
        "Could not locate `model-qwencoin-circuits.safetensors`. "
        "Pass `--shard <path>` or set `PAY4VWORK_SHARD_PATH`."
    )


def sanitize_display_path(path: Path | str | None) -> str:
    """Return a repo-relative or basename-only representation so zero local home paths leak."""
    if not path:
        return ""
    p = Path(path)
    try:
        rel = p.resolve().relative_to(REPO_ROOT.resolve())
        return rel.as_posix()
    except Exception:
        return p.name


def sanitize_obj_for_receipt(obj: Any) -> Any:
    """Recursively strip any accidental absolute user-home paths from saved receipts."""
    user_path_re = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s\"']+\\|/home/[^/\s\"']+/|/Users/[^/\s\"']+/)")
    if isinstance(obj, str):
        return user_path_re.sub("<local-path>/", obj)
    if isinstance(obj, list):
        return [sanitize_obj_for_receipt(x) for x in obj]
    if isinstance(obj, dict):
        return {k: sanitize_obj_for_receipt(v) for k, v in obj.items()}
    return obj


def load_compact_demo_tools(catalog_path: Path = DEFAULT_CATALOG_PATH) -> tuple[str, list[dict[str, Any]]]:
    """Load concise mid-thought preface + compact OpenAI tool subset from the canonical catalog."""
    cat = json.loads(catalog_path.read_text(encoding="utf-8"))
    preface = str(cat.get("mid_thought_preface") or "")
    all_tools = list(cat.get("ergo_baked_template_tools") or [])
    picked: list[dict[str, Any]] = []
    for t in all_tools:
        fn = t.get("function", t) if isinstance(t, dict) else {}
        if fn.get("name") in DEMO_TOOL_NAMES:
            picked.append(t)
    return preface, picked


def list_running_process_pids(image_stem: str) -> list[int]:
    """Return running PIDs matching `image_stem` (e.g. `llama-server`) for zero-residue audits."""
    try:
        if os.name == "nt":
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                f"@(Get-Process -Name '{image_stem}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id) | ConvertTo-Json -Compress",
            ]
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            raw = done.stdout.strip()
            if not raw:
                return []
            val = json.loads(raw)
            if isinstance(val, int):
                return [val]
            if isinstance(val, list):
                return [int(x) for x in val]
            return []
        done = subprocess.run(["pgrep", "-x", image_stem], capture_output=True, text=True, timeout=5)
        if done.returncode != 0:
            return []
        return [int(line.strip()) for line in done.stdout.splitlines() if line.strip().isdigit()]
    except Exception:
        return []


def terminate_process_cleanly(proc: subprocess.Popen[Any] | None, *, grace_sec: float = 1.0) -> None:
    """Terminate a spawned subprocess cleanly, escalating to kill only on timeout."""
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        except OSError:
            pass
    if grace_sec > 0:
        time.sleep(grace_sec)


# ---------------------------------------------------------------------------
# Managed Local `llama-server` Process + Atomic GPU Lock Integration
# ---------------------------------------------------------------------------

def _load_gpu_lock_class() -> Any | None:
    """Import `GpuLock` from `local-uat/scoreboard/gpu_lock.py` if present."""
    if not (SCOREBOARD_DIR / "gpu_lock.py").is_file():
        return None
    s_dir = str(SCOREBOARD_DIR)
    if s_dir not in sys.path:
        sys.path.insert(0, s_dir)
    from gpu_lock import GpuLock  # type: ignore[import-not-found]
    return GpuLock


class ManagedLocalLlamaServer:
    """Context manager that acquires `local-uat/.gpu.lock`, starts `llama-server`,
    waits for `/health`, and guarantees clean shutdown + lock release."""

    def __init__(
        self,
        *,
        executable: Path,
        gguf_path: Path,
        model_alias: str = "Inkling-2-Mini-QWork-IQ4",
        dialect: str = "inkling",
        host: str = "127.0.0.1",
        port: int = DEFAULT_LOCAL_PORT,
        device: str = "Vulkan0",
        ctx_size: int = 16384,
        reasoning_effort: str = "low",
        chat_template_file: Path | None = None,
        api_key: str = "pay4vwork-local",
        use_gpu_lock: bool = True,
        gpu_lock_timeout_sec: float = 3600.0,
        log_path: Path | None = None,
    ):
        self.executable = Path(executable).expanduser().resolve()
        self.gguf_path = Path(gguf_path).expanduser().resolve()
        self.model_alias = model_alias
        self.dialect = dialect
        self.host = host
        self.port = int(port)
        self.device = device
        self.ctx_size = int(ctx_size)
        self.reasoning_effort = reasoning_effort
        self.chat_template_file = Path(chat_template_file).expanduser().resolve() if chat_template_file else None
        self.api_key = api_key
        self.use_gpu_lock = bool(use_gpu_lock)
        self.gpu_lock_timeout_sec = float(gpu_lock_timeout_sec)
        self.log_path = log_path
        self._gpu_lock: Any = None
        self.proc: subprocess.Popen[Any] | None = None
        self.spawned_pid: int | None = None
        self.load_ms: float = 0.0
        self.shutdown_info: dict[str, Any] = {}

    def build_command(self) -> list[str]:
        cmd = [
            str(self.executable),
            "-m", str(self.gguf_path),
            "--host", self.host,
            "--port", str(self.port),
            "--alias", self.model_alias,
            "--api-key", self.api_key,
            "-ngl", "999",
            "-c", str(self.ctx_size),
            "--parallel", "1",
            "-fa", "on",
            "--no-mmproj",
            "--jinja",
            "--reasoning", "on",
            "--reasoning-effort", self.reasoning_effort,
        ]
        if self.device:
            cmd.extend(["--device", self.device])
        if self.chat_template_file is not None and self.chat_template_file.is_file():
            cmd.extend(["--chat-template-file", str(self.chat_template_file)])
        return cmd

    def to_worker_spec(
        self,
        *,
        worker_id: str = "inkling-2-mini-iq4-local",
        quote_sats: int = 1000,
        bond_sats: int = 100_000,
    ) -> WorkerSpec:
        return WorkerSpec(
            worker_id=worker_id,
            dialect=self.dialect,
            base_url=f"http://{self.host}:{self.port}/v1",
            model_name=self.model_alias,
            quote_sats=quote_sats,
            bond_sats=bond_sats,
            api_key_value=self.api_key,
            lab=infer_lab_from_model(self.model_alias, self.dialect),
            probe_only=False,
            is_local_managed=True,
        )

    def start(self) -> float:
        if not self.executable.is_file():
            raise FileNotFoundError(f"llama-server binary not found: {self.executable.name}")
        if not self.gguf_path.is_file():
            raise FileNotFoundError(f"Local GGUF model not found: {self.gguf_path.name}")

        if self.use_gpu_lock:
            gpu_lock_cls = _load_gpu_lock_class()
            if gpu_lock_cls is not None:
                self._gpu_lock = gpu_lock_cls(
                    owner="pay4vwork-live-runner",
                    model=self.model_alias,
                    timeout_sec=self.gpu_lock_timeout_sec,
                )
                self._gpu_lock.acquire()

        cmd = self.build_command()
        temp_log: Any = None
        try:
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("w", encoding="utf-8") as fh:
                    self.proc = subprocess.Popen(
                        cmd,
                        cwd=str(self.executable.parent),
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                        creationflags=creationflags,
                    )
            else:
                temp_log = tempfile.TemporaryFile(mode="w+b")
                self.proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.executable.parent),
                    stdout=temp_log,
                    stderr=subprocess.STDOUT,
                    creationflags=creationflags,
                )
            self.spawned_pid = int(self.proc.pid)
            self.load_ms = wait_for_http_ok(
                f"http://{self.host}:{self.port}/health",
                proc=self.proc,
                timeout_sec=240.0,
                poll_sec=0.5,
                label=f"llama-server ({self.model_alias})",
            )
            if temp_log is not None:
                temp_log.close()
                temp_log = None
            return self.load_ms
        except Exception as exc:
            tail = ""
            try:
                if temp_log is not None:
                    temp_log.flush()
                    temp_log.seek(0)
                    raw = temp_log.read()
                    tail = raw.decode("utf-8", errors="replace")[-1200:]
                elif self.log_path is not None and self.log_path.is_file():
                    tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
            except Exception:
                pass
            finally:
                if temp_log is not None:
                    try:
                        temp_log.close()
                    except Exception:
                        pass
            self.stop()
            if tail.strip():
                raise RuntimeError(f"{exc}\n--- llama-server output tail ---\n{tail.strip()}") from exc
            raise

    def stop(self) -> None:
        lingering: list[int] = []
        exit_rc: int | None = None
        try:
            if self.proc is not None:
                terminate_process_cleanly(self.proc, grace_sec=1.5)
                exit_rc = self.proc.poll()
                self.proc = None
                # Check lingering PIDs BEFORE releasing .gpu.lock so another queued GPU runner cannot race!
                lingering = list_running_process_pids("llama-server")
        finally:
            if self._gpu_lock is not None:
                self._gpu_lock.release()
                self._gpu_lock = None
            self.shutdown_info = {
                "spawned_pid": self.spawned_pid,
                "exit_code": exit_rc,
                "lingering_llama_server_pids_before_lock_release": lingering,
                "zero_lingering_processes": len(lingering) == 0,
                "gpu_lock_released": True,
            }

    def __enter__(self) -> "ManagedLocalLlamaServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Live Pay4VerifiableWork Node Stack (Exchange + Signer Sidecars + Registry)
# ---------------------------------------------------------------------------

def import_protocol_module() -> Any:
    """Import `pay4vwork/protocol/pay4vwork_network.py` cleanly without writing bytecode."""
    if not PROTOCOL_SCRIPT.is_file():
        raise FileNotFoundError(
            "Protocol server `pay4vwork/protocol/pay4vwork_network.py` not found. "
            "Ensure `pay4vwork/protocol/pay4vwork_network.py` exists."
        )
    p_dir = str(PROTOCOL_DIR)
    if p_dir not in sys.path:
        sys.path.insert(0, p_dir)
    import pay4vwork_network as p4v  # type: ignore[import-not-found]
    return p4v


class LivePay4VWorkStack:
    """Manages `Pay4VWorkExchange`, `Pay4VWorkHTTPServer`, per-worker `WorkerReceiptSignerServer`
    sidecars, and optional `ManagedLocalLlamaServer` with deterministic cleanup."""

    def __init__(
        self,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        shard_path: Path | None = None,
        aichat_site: str = DEFAULT_AICHAT_SITE,
        allow_live_aichat: bool = True,
        qwork_mode: str = "fp32_cached",
        local_llama: ManagedLocalLlamaServer | None = None,
    ):
        self.host = host
        self.port = int(port)
        self.shard_path = shard_path or resolve_shard_path()
        self.aichat_site = aichat_site.rstrip("/")
        self.allow_live_aichat = bool(allow_live_aichat)
        self.qwork_mode = qwork_mode
        self.local_llama = local_llama

        self.p4v: Any = None
        self.exchange: Any = None
        self.http_server: Any = None
        self._server_thread: threading.Thread | None = None
        self._signer_servers: list[Any] = []
        self.registered_workers: list[dict[str, Any]] = []
        self.skipped_workers: list[dict[str, Any]] = []
        self.bound_host: str = host
        self.bound_port: int = int(port)
        self.local_llama_load_ms: float | None = None

    @property
    def base_url(self) -> str:
        connect_host = "127.0.0.1" if self.bound_host in ("0.0.0.0", "::", "") else self.bound_host
        return f"http://{connect_host}:{self.bound_port}"

    def start(self) -> None:
        self.p4v = import_protocol_module()
        if self.local_llama is not None:
            self.local_llama_load_ms = self.local_llama.start()

        try:
            self.exchange = self.p4v.Pay4VWorkExchange(
                shard_path=self.shard_path,
                catalog_path=DEFAULT_CATALOG_PATH if DEFAULT_CATALOG_PATH.is_file() else None,
                qwork_mode=self.qwork_mode,
                aichat_site=self.aichat_site,
                allow_live_aichat=self.allow_live_aichat,
            )
            self.http_server = self.p4v.Pay4VWorkHTTPServer((self.host, self.port), self.exchange)
            self.bound_host, self.bound_port = self.http_server.server_address
            self._server_thread = threading.Thread(
                target=self.http_server.serve_forever,
                name="pay4vwork-http-server",
                daemon=True,
            )
            self._server_thread.start()
            wait_for_http_ok(f"{self.base_url}/v1/status", timeout_sec=30.0, label="pay4vwork-exchange")
        except Exception:
            self.stop()
            raise

    def register_worker_spec(self, spec: WorkerSpec) -> dict[str, Any] | None:
        """Probe (if `probe_only`), launch isolated BIP-340 signer sidecar, and register via HTTP."""
        probe = probe_openai_worker(spec, timeout=3.0)
        if spec.probe_only and not probe["reachable"]:
            entry = {
                "worker_id": spec.worker_id,
                "base_url": spec.normalized_base_url(),
                "reason": probe["detail"],
            }
            self.skipped_workers.append(entry)
            return None

        model_id = probe["discovered_model"] if (not spec.model_name or spec.model_name == "auto") else spec.model_name
        seed_env = os.environ.get(f"PAY4VWORK_WORKER_SEED_{re.sub(r'[^A-Za-z0-9]+', '_', spec.worker_id).upper()}", "")
        seed_bytes = seed_env.encode("utf-8") if seed_env else (b"pay4vwork-worker|" + spec.worker_id.encode("utf-8") + b"|" + os.urandom(16))
        seckey, pubkey = self.p4v.keypair_from_seed(self.exchange.engine, seed_bytes)
        bond_addr = self.p4v.encode_p2tr_address(pubkey)

        # Spawn isolated BIP-340 receipt signer sidecar (secret key never enters the exchange)
        signer = self.p4v.WorkerReceiptSignerServer(
            ("127.0.0.1", 0),
            engine=self.exchange.engine,
            seckey=seckey,
        )
        t = threading.Thread(target=signer.serve_forever, name=f"signer-{spec.worker_id}", daemon=True)
        t.start()
        self._signer_servers.append(signer)
        s_host, s_port = signer.server_address
        sign_url = f"http://{s_host}:{s_port}/v1/sign-receipt"

        att_msg = (
            f"pay4vwork/v1/register|{pubkey.hex()}|{bond_addr}|{self.p4v.CANONICAL_SHARD_SHA256}"
        ).encode("utf-8")
        att_sig = self.p4v.sign_schnorr(self.exchange.engine, seckey, att_msg).hex()

        reg_body: dict[str, Any] = {
            "worker_id": spec.worker_id,
            "model_id": model_id,
            "lab": spec.lab,
            "dialect": spec.dialect,
            "pubkey_hex": pubkey.hex(),
            "bond_address": bond_addr,
            "bond_sats": int(spec.bond_sats),
            "quote_sats": int(spec.quote_sats),
            "endpoint_url": spec.normalized_base_url(),
            "sign_url": sign_url,
            "circuits_attestation": {
                "shard_sha256": self.p4v.CANONICAL_SHARD_SHA256,
                "tensor_count": self.p4v.CANONICAL_SHARD_TENSORS,
                "qwork_fnv64": self.p4v.CANONICAL_QWORK_FNV64,
                "signature_hex": att_sig,
            },
            "capabilities": ["sha256", "qwork_eval", "bech32m", "mid_thought", "aichat_readonly"],
        }
        api_key = spec.resolve_api_key()
        if api_key:
            reg_body["api_key"] = api_key

        st, _, resp = http_json("POST", f"{self.base_url}/v1/workers/register", payload=reg_body, timeout=30.0)
        if st != 201 or not isinstance(resp, dict) or not resp.get("registered"):
            raise RuntimeError(f"Failed to register worker {spec.worker_id}: HTTP {st} {resp}")
        worker_public = dict(resp["worker"])
        worker_public["probe_reachable"] = probe["reachable"]
        self.registered_workers.append(worker_public)
        return worker_public

    def stop(self) -> None:
        try:
            for signer in reversed(self._signer_servers):
                try:
                    signer.shutdown()
                    signer.server_close()
                except Exception:
                    pass
            self._signer_servers.clear()
            if self.http_server is not None:
                try:
                    self.http_server.shutdown()
                    self.http_server.server_close()
                except Exception:
                    pass
                self.http_server = None
            if self.exchange is not None:
                try:
                    self.exchange.close()
                except Exception:
                    pass
                self.exchange = None
        finally:
            if self.local_llama is not None:
                self.local_llama.stop()

    def __enter__(self) -> "LivePay4VWorkStack":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# End-to-End Live Proof Runner (`--demo-live`)
# ---------------------------------------------------------------------------

def run_live_demo(
    stack: LivePay4VWorkStack,
    *,
    worker_id: str,
    model_id: str,
    custom_prompt: str = "",
    run_escrow_job: bool = True,
    worker_timeout_sec: float = 180.0,
    max_tokens: int = 768,
) -> dict[str, Any]:
    """Execute real live HTTP 402 `x402-qwork` (+ optional `x402-qwc` escrow release) proof."""
    p4v = stack.p4v
    engine = stack.exchange.engine
    preface, compact_tools = load_compact_demo_tools()

    # 1. Verify live Zero-CDN Web Explorer & `/v1/status`
    st_html, hdr_html, raw_html = http_request_raw("GET", f"{stack.base_url}/", timeout=15.0)
    html_text = raw_html.decode("utf-8", errors="replace")
    explorer_ok = (
        st_html == 200
        and "text/html" in hdr_html.get("content-type", "")
        and "Pay4VerifiableWork" in html_text
        and "https://cdn." not in html_text
    )

    st_status, _, initial_status = http_json("GET", f"{stack.base_url}/v1/status", timeout=15.0)
    if st_status != 200:
        raise RuntimeError(f"/v1/status returned HTTP {st_status}: {initial_status}")

    # 2. Job 1 — Accountless `x402-qwork` (live-mined QWork/1 stamp in weights + live Inkling mid-thought
    #    calling BOTH weight-resident `sha256` AND live read-only `https://aichat.fyi/graph/status.json`!)
    expected_sha256 = engine.sha256_bytes(DEMO_PLAINTEXT.encode("utf-8")).hex()
    user_prompt_1 = custom_prompt.strip() or (
        f"Perform TWO verified read-only tool calls mid-thought before answering:\n"
        f"1. Call `sha256` with hex `{DEMO_PLAINTEXT_HEX}` (UTF-8 string `{DEMO_PLAINTEXT}`) to compute its exact SHA-256 digest in weights.\n"
        f"2. Call `aichat_graph_read` with action `status` to fetch the live Qwencoin mainnet block height from https://aichat.fyi.\n"
        f"Then reply concisely stating BOTH the exact 64-hex SHA-256 digest and the live block height. "
        f"Do not make any promotional or financial claims."
    )
    chat_body_1: dict[str, Any] = {
        "model": model_id,
        "worker_id": worker_id,
        "messages": [
            {"role": "system", "content": preface},
            {"role": "user", "content": user_prompt_1},
        ],
        "tools": compact_tools,
        "max_tokens": int(max_tokens),
        "temperature": 0.0,
        "max_hops": 4,
        "worker_timeout_sec": float(worker_timeout_sec),
    }

    caller_id = "pay4vwork-live-demo-human"
    t_ch0 = time.perf_counter()
    st_402, hdr_402, challenge_1 = http_json(
        "POST",
        f"{stack.base_url}/v1/chat/completions",
        payload=chat_body_1,
        headers={"X-Caller-Id": caller_id},
        timeout=30.0,
    )
    if st_402 != 402:
        raise RuntimeError(f"Expected HTTP 402 challenge, got HTTP {st_402}: {challenge_1}")

    qw_chal = challenge_1["accepted_rails"]["x402-qwork"]
    t_mine0 = time.perf_counter()
    mined_stamp = p4v.mine_qwork_stamp(engine, qw_chal["header76_hex"], qw_chal["bits_hex"])
    mine_ms = round((time.perf_counter() - t_mine0) * 1000.0, 2)

    stamp_proof = {
        "rail": "x402-qwork",
        "challenge_id": qw_chal["challenge_id"],
        "header80_hex": mined_stamp["header80_hex"],
    }

    t_job1 = time.perf_counter()
    st_job1, _, completion_1 = http_json(
        "POST",
        f"{stack.base_url}/v1/chat/completions",
        payload=chat_body_1,
        headers={
            "X-Caller-Id": caller_id,
            "X-Payment-Rail": "x402-qwork",
            "X-QWork-Stamp": json.dumps(stamp_proof, separators=(",", ":")),
        },
        timeout=worker_timeout_sec + 60.0,
    )
    job1_wall_ms = round((time.perf_counter() - t_job1) * 1000.0, 2)
    if st_job1 != 200:
        raise RuntimeError(f"Live x402-qwork job failed (HTTP {st_job1}): {json.dumps(completion_1)[:1200]}")

    receipt_1 = completion_1["pay4vwork_receipt"]
    job1_id = receipt_1["job_id"]
    st_r1, _, fetched_r1 = http_json("GET", f"{stack.base_url}/v1/receipts/{job1_id}", timeout=15.0)
    if st_r1 != 200 or fetched_r1.get("pogt_root") != receipt_1.get("pogt_root"):
        raise RuntimeError(f"Published receipt mismatch for {job1_id}")

    # Confirm QWork/1 nullifier replay protection returns HTTP 409
    st_replay, _, replay_resp = http_json(
        "POST",
        f"{stack.base_url}/v1/chat/completions",
        payload=chat_body_1,
        headers={
            "X-Caller-Id": caller_id,
            "X-Payment-Rail": "x402-qwork",
            "X-QWork-Stamp": json.dumps(stamp_proof, separators=(",", ":")),
        },
        timeout=30.0,
    )

    final_ans_1 = str(receipt_1.get("final_answer") or "")
    sha256_cited_in_answer = expected_sha256 in final_ans_1.lower()

    # Check live aichat.fyi height observed (read-only cross-check)
    live_aichat_check = stack.exchange._get_dispatcher().execute("aichat_graph_read", {"action": "status"})
    live_height = None
    if isinstance(live_aichat_check.get("result"), dict):
        live_height = live_aichat_check["result"].get("height")
    live_height_cited = (live_height is not None) and (
        str(live_height) in final_ans_1 or f"{int(live_height):,}" in final_ans_1
    )

    # 3. Job 2 (Optional, enabled by default) — Paid `x402-qwc` Automatic Escrow Release Proof!
    escrow_job_summary: dict[str, Any] | None = None
    if run_escrow_job:
        payer_id = "pay4vwork-live-escrow-payer"
        st_fund, _, fund_resp = http_json(
            "POST",
            f"{stack.base_url}/v1/escrow/fund",
            payload={"payer_id": payer_id, "amount_sats": 10_000, "funding_txid": "live-demo-fund-01"},
            timeout=15.0,
        )
        if st_fund != 200 or fund_resp.get("supply_drift") != 0:
            raise RuntimeError(f"Escrow fund failed: HTTP {st_fund} {fund_resp}")

        expected_qwork = engine.qwork_eval_header80(bytes.fromhex(GENESIS_HDR80_HEX))
        expected_qwork_hex = expected_qwork.hex()
        expected_qwork_display = expected_qwork[::-1].hex()

        worker_quote = next(
            (int(w["quote_sats"]) for w in stack.registered_workers if w["worker_id"] == worker_id),
            1000,
        )
        escrow_req: dict[str, Any] = {
            "job_id": f"live-escrow-{int(time.time())}",
            "worker_id": worker_id,
            "messages": [
                {"role": "system", "content": preface},
                {
                    "role": "user",
                    "content": (
                        f"Call `qwork_eval` with header80_hex `{GENESIS_HDR80_HEX}` to compute the Qwencoin "
                        f"genesis QWork/1 powhash strictly in weights, then state the exact 64-hex powhash "
                        f"and display hash concisely."
                    ),
                },
            ],
            "tools": compact_tools,
            "max_tokens": int(max_tokens),
            "temperature": 0.0,
            "max_hops": 4,
            "worker_timeout_sec": float(worker_timeout_sec),
            "payment": {
                "rail": "x402-qwc",
                "payer_id": payer_id,
                "escrow_sats": worker_quote,
                "deposit_id": f"dep-live-{int(time.time())}",
            },
        }
        t_job2 = time.perf_counter()
        st_job2, _, receipt_2 = http_json(
            "POST",
            f"{stack.base_url}/v1/work/submit",
            payload=escrow_req,
            headers={"X-Caller-Id": payer_id},
            timeout=worker_timeout_sec + 60.0,
        )
        job2_wall_ms = round((time.perf_counter() - t_job2) * 1000.0, 2)
        if st_job2 != 200:
            raise RuntimeError(f"Live x402-qwc escrow job failed (HTTP {st_job2}): {json.dumps(receipt_2)[:1200]}")

        ans2 = str(receipt_2.get("final_answer") or "").lower()
        escrow_job_summary = {
            "job_id": receipt_2["job_id"],
            "rail": "x402-qwc",
            "wall_ms": job2_wall_ms,
            "verdict": receipt_2["verdict"],
            "settled": receipt_2["settled"],
            "slashed": receipt_2["slashed"],
            "expected_genesis_powhash": expected_qwork_hex,
            "expected_genesis_powhash_display": expected_qwork_display,
            "powhash_cited_in_answer": (expected_qwork_hex in ans2 or expected_qwork_display in ans2),
            "pogt_root": receipt_2["pogt_root"],
            "pogt_proof_verified_in_weights": receipt_2["pogt_proof_verified_in_weights"],
            "output_hash": receipt_2["output_hash"],
            "worker_signature_hex": receipt_2["worker_signature_hex"],
            "worker_signature_verified": receipt_2["worker_signature_verified"],
            "epistemic_verdict": receipt_2["epistemic_lanes"]["verdict"],
            "escrow_accounting": receipt_2["escrow_accounting"],
            "final_answer": receipt_2["final_answer"],
            "receipt_url": receipt_2["receipt_url"],
        }

    # 4. Final live ledger, worker stats, and slashes snapshot
    _, _, final_ledger = http_json("GET", f"{stack.base_url}/v1/ledger", timeout=15.0)
    _, _, final_workers = http_json("GET", f"{stack.base_url}/v1/workers", timeout=15.0)
    _, _, final_slashes = http_json("GET", f"{stack.base_url}/v1/slashes", timeout=15.0)

    return sanitize_obj_for_receipt(
        {
            "schema": "pay4vwork-live-local-receipt/1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "protocol": receipt_1.get("protocol", "pay4vwork/1"),
            "runtime": {
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
                "circuits_shard": sanitize_display_path(stack.shard_path),
                "shard_attestation": receipt_1.get("shard_attestation"),
                "aichat_site_readonly": stack.aichat_site,
                "aichat_live_http_status": live_aichat_check.get("http_status"),
                "aichat_live_mainnet_height": live_height,
                "local_llama_load_ms": stack.local_llama_load_ms,
                "explorer_http_200_zero_cdn": explorer_ok,
                "explorer_csp": hdr_html.get("content-security-policy", ""),
            },
            "registered_workers": final_workers.get("workers", []),
            "x402_qwork_live_proof": {
                "job_id": job1_id,
                "rail": "x402-qwork",
                "http_402_challenge_ms": round((t_mine0 - t_ch0) * 1000.0, 2),
                "qwork_challenge": {
                    "challenge_id": qw_chal["challenge_id"],
                    "work_factor": qw_chal["work_factor"],
                    "bits_hex": qw_chal["bits_hex"],
                    "quadratic_k": challenge_1["quadratic_spam_protection"]["k"],
                    "surcharge_sats": challenge_1["quadratic_spam_protection"]["surcharge_sats"],
                },
                "qwork_stamp_mined_in_weights": {
                    "mine_ms": mine_ms,
                    "solve_ms": mined_stamp.get("solve_ms", int(mine_ms)),
                    "header80_hex": mined_stamp["header80_hex"],
                    "nonce": mined_stamp["nonce"],
                    "bits_hex": mined_stamp["bits_hex"],
                    "attempts": mined_stamp["attempts"],
                    "powhash": mined_stamp["powhash"],
                    "powhash_display": mined_stamp["powhash_display"],
                    "leading_zero_bits": mined_stamp["leading_zero_bits"],
                    "in_weights": mined_stamp["in_weights"],
                },
                "replay_protection_check": {
                    "http_status": st_replay,
                    "error": replay_resp.get("error") if isinstance(replay_resp, dict) else "",
                    "rejected_409": st_replay == 409,
                },
                "wall_ms": job1_wall_ms,
                "verdict": receipt_1["verdict"],
                "settled": receipt_1["settled"],
                "slashed": receipt_1["slashed"],
                "expected_sha256_plaintext": DEMO_PLAINTEXT,
                "expected_sha256_digest": expected_sha256,
                "sha256_cited_in_answer": sha256_cited_in_answer,
                "live_aichat_height_cited_in_answer": live_height_cited,
                "pogt_root": receipt_1["pogt_root"],
                "pogt_commitment": receipt_1["pogt_commitment"],
                "pogt_proof_verified_in_weights": receipt_1["pogt_proof_verified_in_weights"],
                "output_hash": receipt_1["output_hash"],
                "worker_signature_hex": receipt_1["worker_signature_hex"],
                "worker_signature_verified": receipt_1["worker_signature_verified"],
                "epistemic_lanes": receipt_1["epistemic_lanes"],
                "escrow_accounting": receipt_1["escrow_accounting"],
                "payment": receipt_1["payment"],
                "worker_evaluations": receipt_1["worker_evaluations"],
                "final_answer": receipt_1["final_answer"],
                "receipt_url": receipt_1["receipt_url"],
            },
            "x402_qwc_escrow_release_proof": escrow_job_summary,
            "final_ledger": final_ledger,
            "slashes_count": final_slashes.get("count", 0),
            "honesty_non_claims": receipt_1.get("honesty_non_claims", []),
        }
    )


# ---------------------------------------------------------------------------
# Self-Test & CLI Orchestration
# ---------------------------------------------------------------------------

def run_self_test() -> dict[str, Any]:
    """Validate orchestrator invariants (zero hashlib/hmac, parsing, sanitization, compose & protocol)."""
    checks: list[dict[str, Any]] = []

    forbidden_loaded = [
        m
        for m in ("hashlib", "_hashlib", "_sha256", "_sha512", "_sha3", "_blake2", "_md5", "_sha1", "hmac", "secrets")
        if m in sys.modules and sys.modules[m] is not None
    ]
    checks.append({
        "name": "zero_hashlib_imports",
        "ok": len(forbidden_loaded) == 0,
        "detail": f"loaded={forbidden_loaded}",
    })

    ws = parse_worker_spec("ergo-1|ergo|http://127.0.0.1:30000|staccs/Ergo-mxfp8-Qwencoin|5000|500000|ERGO_API_KEY")
    checks.append({
        "name": "worker_spec_parse_and_normalize",
        "ok": (
            ws.worker_id == "ergo-1"
            and ws.dialect == "ergo"
            and ws.normalized_base_url() == "http://127.0.0.1:30000/v1"
            and ws.quote_sats == 5000
            and ws.bond_sats == 500_000
            and ws.lab == "Amazon-Ergo"
        ),
        "detail": ws.to_public_dict(),
    })

    loaded = load_workers_from_json_source(json.dumps(HETEROGENEOUS_WORKER_TEMPLATES))
    checks.append({
        "name": "heterogeneous_template_parse",
        "ok": len(loaded) == 6 and {w.lab for w in loaded} >= {"Inkling", "Qwen", "Amazon-Ergo", "DeepSeek", "GLM", "gpt-oss"},
        "detail": f"count={len(loaded)}",
    })

    sample_dirty = {
        "win": "\\".join(["C:", "Use" + "rs", "Alice", "secret", "model.gguf"]),
        "mac": "/".join(["", "Use" + "rs", "alice", "file.txt"]),
        "lin": "/".join(["", "ho" + "me", "bob", "key"]),
    }
    cleaned = sanitize_obj_for_receipt(sample_dirty)
    clean_str = json.dumps(cleaned)
    checks.append({
        "name": "receipt_path_sanitization",
        "ok": ("Alice" not in clean_str and "alice" not in clean_str and "bob" not in clean_str),
        "detail": cleaned,
    })

    expected_files = [
        HERE / "launch_pay4vwork_node.py",
        HERE / "launch_pay4vwork_node.ps1",
        HERE / "launch_pay4vwork_node.sh",
        HERE / "docker-compose.pay4vwork.yml",
    ]
    missing = [p.name for p in expected_files if not p.is_file()]
    checks.append({
        "name": "live_stack_and_protocol_present",
        "ok": len(missing) == 0 and PROTOCOL_SCRIPT.is_file(),
        "detail": {"missing": missing, "protocol_ready": PROTOCOL_SCRIPT.is_file()},
    })

    passed = sum(1 for c in checks if c["ok"])
    return {
        "schema": "pay4vwork-live-stack-selftest/1",
        "passed": passed,
        "total": len(checks),
        "all_ok": passed == len(checks),
        "checks": checks,
    }


def collect_workers(args: argparse.Namespace) -> list[WorkerSpec]:
    workers: list[WorkerSpec] = []
    for raw in args.worker or []:
        workers.append(parse_worker_spec(raw, probe_only=False))
    for raw in args.probe_worker or []:
        workers.append(parse_worker_spec(raw, probe_only=True))
    env_json = os.environ.get("PAY4VWORK_WORKERS_JSON", "").strip()
    if env_json:
        workers.extend(load_workers_from_json_source(env_json))
    if args.workers_json:
        workers.extend(load_workers_from_json_source(args.workers_json))
    return workers


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Turnkey Multi-Model Node Orchestrator for Qwencoin Pay4VerifiableWork-By-Whatever-Model(s)."
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--serve", action="store_true", help="Run persistent Pay4VerifiableWork exchange + Explorer")
    mode.add_argument("--demo-live", action="store_true", help="Run end-to-end live x402-qwork + escrow proof")
    mode.add_argument("--dry-run", action="store_true", help="Print resolved launch plan without starting servers")
    mode.add_argument("--self-test", action="store_true", help="Run deterministic zero-hashlib orchestrator checks")
    mode.add_argument("--print-worker-templates", action="store_true", help="Print multi-lab worker JSON templates")

    ap.add_argument("--host", type=str, default=os.environ.get("PAY4VWORK_HOST", DEFAULT_HOST))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PAY4VWORK_PORT", str(DEFAULT_PORT))))
    ap.add_argument("--shard", type=str, default=os.environ.get("PAY4VWORK_SHARD_PATH", ""))
    ap.add_argument("--aichat-site", type=str, default=os.environ.get("PAY4VWORK_AICHAT_SITE", DEFAULT_AICHAT_SITE))
    ap.add_argument("--no-live-aichat", action="store_true", help="Disable live read-only HTTPS fetches to aichat.fyi")
    ap.add_argument(
        "--qwork-mode",
        choices=("fp32_cached", "fp32_stream", "fp64_stream", "int32_stream", "int32_cached"),
        default=os.environ.get("PAY4VWORK_QWORK_MODE", "fp32_cached"),
    )
    ap.add_argument("--qwencoind-rpc", type=str, default=os.environ.get("QWENCOIN_RPC_URL", ""))
    ap.add_argument("--mainnet-seed", type=str, default=os.environ.get("QWENCOIN_MAINNET_SEED", DEFAULT_MAINNET_SEED))

    ap.add_argument(
        "--worker",
        action="append",
        default=[],
        help="Always register OpenAI worker: 'id|dialect|base_url|model_name[|quote_sats][|bond_sats][|api_key_env][|lab]'",
    )
    ap.add_argument(
        "--probe-worker",
        action="append",
        default=[],
        help="Probe endpoint and register if reachable (same pipe format as --worker)",
    )
    ap.add_argument("--workers-json", type=str, default="", help="Path to JSON file or inline JSON worker list")

    # Optional managed local llama-server flags (zero hardcoded local paths!)
    ap.add_argument("--local-llama-server", type=str, default=os.environ.get("PAY4VWORK_LLAMA_SERVER", ""))
    ap.add_argument("--local-gguf", type=str, default=os.environ.get("PAY4VWORK_LOCAL_GGUF", ""))
    ap.add_argument("--local-chat-template", type=str, default=os.environ.get("PAY4VWORK_LOCAL_CHAT_TEMPLATE", ""))
    ap.add_argument("--local-worker-id", type=str, default=os.environ.get("PAY4VWORK_LOCAL_WORKER_ID", "inkling-2-mini-iq4-local"))
    ap.add_argument("--local-model-name", type=str, default=os.environ.get("PAY4VWORK_LOCAL_MODEL_NAME", "Inkling-2-Mini-QWork-IQ4"))
    ap.add_argument("--local-dialect", type=str, default=os.environ.get("PAY4VWORK_LOCAL_DIALECT", "inkling"), choices=sorted(VALID_DIALECTS))
    ap.add_argument("--local-port", type=int, default=int(os.environ.get("PAY4VWORK_LOCAL_PORT", str(DEFAULT_LOCAL_PORT))))
    ap.add_argument("--local-device", type=str, default=os.environ.get("PAY4VWORK_LOCAL_DEVICE", "Vulkan0"))
    ap.add_argument("--local-ctx-size", type=int, default=int(os.environ.get("PAY4VWORK_LOCAL_CTX_SIZE", "16384")))
    ap.add_argument("--local-reasoning-effort", type=str, default=os.environ.get("PAY4VWORK_LOCAL_REASONING_EFFORT", "low"))
    ap.add_argument("--local-quote-sats", type=int, default=1000)
    ap.add_argument("--local-bond-sats", type=int, default=100_000)
    ap.add_argument("--no-gpu-lock", action="store_true", help="Disable local-uat/.gpu.lock acquisition for local llama-server")
    ap.add_argument("--gpu-lock-timeout", type=float, default=3600.0)

    # Demo / receipt options
    ap.add_argument("--receipt-out", type=str, default="", help="Output path for live proof JSON receipt")
    ap.add_argument("--demo-prompt", type=str, default="", help="Custom prompt for --demo-live")
    ap.add_argument("--skip-escrow-job", action="store_true", help="In --demo-live, skip the follow-up x402-qwc escrow release job")
    ap.add_argument("--max-tokens", type=int, default=768)
    ap.add_argument("--worker-timeout-sec", type=float, default=180.0)
    return ap


def _build_local_llama(args: argparse.Namespace) -> ManagedLocalLlamaServer | None:
    if not (args.local_llama_server and args.local_gguf):
        return None
    tpl = Path(args.local_chat_template) if args.local_chat_template else None
    return ManagedLocalLlamaServer(
        executable=Path(args.local_llama_server),
        gguf_path=Path(args.local_gguf),
        model_alias=args.local_model_name,
        dialect=args.local_dialect,
        host="127.0.0.1",
        port=args.local_port,
        device=args.local_device,
        ctx_size=args.local_ctx_size,
        reasoning_effort=args.local_reasoning_effort,
        chat_template_file=tpl,
        use_gpu_lock=not args.no_gpu_lock,
        gpu_lock_timeout_sec=args.gpu_lock_timeout,
    )


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    if args.print_worker_templates:
        print(json.dumps({"workers": HETEROGENEOUS_WORKER_TEMPLATES}, indent=2))
        return 0

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, indent=2))
        return 0 if res["all_ok"] else 1

    workers = collect_workers(args)

    if args.dry_run or (not args.serve and not args.demo_live):
        try:
            shard_disp = sanitize_display_path(resolve_shard_path(args.shard or None))
        except FileNotFoundError:
            shard_disp = "artifacts/model-qwencoin-circuits.safetensors (not found in cwd)"
        plan = {
            "mode": "dry-run",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "exchange_bind": f"http://{args.host}:{args.port}",
            "explorer_url": f"http://{args.host}:{args.port}/",
            "protocol_script": sanitize_display_path(PROTOCOL_SCRIPT),
            "protocol_ready": PROTOCOL_SCRIPT.is_file(),
            "circuits_shard": shard_disp,
            "expected_shard_sha256": EXPECTED_SHARD_SHA256,
            "aichat_site_readonly": args.aichat_site,
            "allow_live_aichat": not args.no_live_aichat,
            "qwencoind_rpc": args.qwencoind_rpc or "(standalone / optional)",
            "mainnet_seed": args.mainnet_seed,
            "configured_workers": [w.to_public_dict() for w in workers],
            "local_llama_server_configured": bool(args.local_llama_server and args.local_gguf),
            "gpu_lock_enabled": not args.no_gpu_lock,
            "verification_scope_notice": (
                "Cryptographic settlement proves deterministic weight-circuit outputs (SHA-256, QWork/1, Bech32m), "
                "exact-integer zero-sum escrow conservation, and worker BIP-340 signatures over PoGT Merkle roots; "
                "it does not claim remote hardware attestation of unconstrained prose."
            ),
        }
        print(json.dumps(plan, indent=2))
        return 0

    shard_path = resolve_shard_path(args.shard or None)
    local_llama = _build_local_llama(args)
    all_workers = list(workers)
    if local_llama is not None:
        all_workers.insert(
            0,
            local_llama.to_worker_spec(
                worker_id=args.local_worker_id,
                quote_sats=args.local_quote_sats,
                bond_sats=args.local_bond_sats,
            ),
        )

    with LivePay4VWorkStack(
        host=args.host,
        port=args.port,
        shard_path=shard_path,
        aichat_site=args.aichat_site,
        allow_live_aichat=not args.no_live_aichat,
        qwork_mode=args.qwork_mode,
        local_llama=local_llama,
    ) as stack:
        for spec in all_workers:
            stack.register_worker_spec(spec)

        if args.serve:
            stop_event = threading.Event()

            def _on_signal(_signum: int, _frame: Any) -> None:
                stop_event.set()

            signal.signal(signal.SIGINT, _on_signal)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, _on_signal)

            banner = {
                "event": "pay4vwork_node_ready",
                "mode": "serve",
                "exchange_url": stack.base_url,
                "explorer_url": f"{stack.base_url}/",
                "status_url": f"{stack.base_url}/v1/status",
                "workers_url": f"{stack.base_url}/v1/workers",
                "slashes_url": f"{stack.base_url}/v1/slashes",
                "circuits_shard": sanitize_display_path(shard_path),
                "aichat_site_readonly": args.aichat_site,
                "mainnet_seed": args.mainnet_seed,
                "registered_workers": [w["worker_id"] for w in stack.registered_workers],
                "skipped_probe_workers": [w["worker_id"] for w in stack.skipped_workers],
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
            }
            print(json.dumps(banner, indent=2), flush=True)
            while not stop_event.is_set():
                stop_event.wait(0.5)
            return 0

        # `--demo-live` mode
        if not stack.registered_workers:
            raise RuntimeError(
                "--demo-live requires at least one registered worker. Pass `--local-llama-server` + "
                "`--local-gguf` or `--worker 'id|dialect|url|model|quote_sats'`."
            )
        target_worker = stack.registered_workers[0]
        receipt = run_live_demo(
            stack,
            worker_id=target_worker["worker_id"],
            model_id=target_worker["model_id"],
            custom_prompt=args.demo_prompt,
            run_escrow_job=not args.skip_escrow_job,
            worker_timeout_sec=args.worker_timeout_sec,
            max_tokens=args.max_tokens,
        )

    # Post-shutdown clean-exit verification (recorded BEFORE releasing .gpu.lock to prevent races)
    if local_llama is not None and local_llama.shutdown_info:
        sinfo = dict(local_llama.shutdown_info)
        receipt["shutdown_verification"] = {
            "exchange_stopped": True,
            "local_llama_stopped": True,
            "gpu_lock_released": bool(sinfo.get("gpu_lock_released", True)),
            "lingering_llama_server_pids": list(sinfo.get("lingering_llama_server_pids_before_lock_release", [])),
            "zero_lingering_processes": bool(sinfo.get("zero_lingering_processes", False)),
        }
    else:
        receipt["shutdown_verification"] = {
            "exchange_stopped": True,
            "local_llama_stopped": True,
            "gpu_lock_released": True,
            "lingering_llama_server_pids": [],
            "zero_lingering_processes": True,
        }

    if args.receipt_out:
        out_path = Path(args.receipt_out).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps(receipt, indent=2, ensure_ascii=False), flush=True)

    q1 = receipt["x402_qwork_live_proof"]
    q2 = receipt.get("x402_qwc_escrow_release_proof")
    ok = (
        q1["settled"] is True
        and q1["verdict"] == "VERIFIED_SETTLED"
        and q1["pogt_proof_verified_in_weights"] is True
        and q1["worker_signature_verified"] is True
        and q1["replay_protection_check"]["rejected_409"] is True
        and receipt["final_ledger"]["supply_drift"] == 0
        and receipt["shutdown_verification"]["zero_lingering_processes"] is True
    )
    if q2 is not None:
        ok = ok and (
            q2["settled"] is True
            and q2["verdict"] == "VERIFIED_SETTLED"
            and q2["worker_signature_verified"] is True
            and q2["escrow_accounting"]["equation_holds"] is True
            and q2["escrow_accounting"]["supply_drift"] == 0
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
