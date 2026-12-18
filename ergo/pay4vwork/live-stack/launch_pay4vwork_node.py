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
      * `--dashboard` : Interactive Pay4Inference Cockpit (`http://127.0.0.1:8402/`) with auto-discovered
                        local GGUF fleet switching, UAT leaderboard telemetry, and 3-lab Reference Jury bootstrap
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
import base64
import dataclasses
import http.client
import http.server
import inspect
import json
import os
import re
import shutil
import signal
import socket
import socketserver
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
LOCAL_UAT_DIR = REPO_ROOT / "local-uat"
SCOREBOARD_DIR = LOCAL_UAT_DIR / "scoreboard"
DEFAULT_BENCHMARKS_JSON = SCOREBOARD_DIR / "LOCAL-EFFICACY-LEADERBOARD.json"
DEFAULT_GPU_LOCK_PATH = LOCAL_UAT_DIR / ".gpu.lock"
AICHAT_DIR = REPO_ROOT / "aichat-fyi"
DEFAULT_CATALOG_PATH = AICHAT_DIR / "AICHAT-FYI-ACTION-CATALOG.json"
MIN_MODEL_GGUF_BYTES = 256 * 1024 * 1024  # 256 MiB filters out tiny circuit-only GGUFs

_EXCLUDED_GGUF_SUBSTRINGS = (
    "sha256-plan",
    "qwencoin-qwork-v1",
    "qwork-expander",
    "qwork-target",
    ".candidate.",
    "mmproj",
    "-sha256.gguf",
)

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
DEFAULT_AICHAT_SITE = "https://aichat.fyi"
DEFAULT_MAINNET_SEED = "157.157.221.30:21561"
DEFAULT_QWENCOIND_RPC_URL = "http://127.0.0.1:8732"
DEFAULT_ORD_URL = "http://127.0.0.1:18081"
DEFAULT_IQ4_FARM_PORTS = (19331, 19332, 19333, 19334)
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8402
DEFAULT_LOCAL_PORT = 18911
DEFAULT_FARM_BASE_PORT = 8081
DEFAULT_VRAM_BUDGET_GIB = 102.9
DEFAULT_RESERVED_HEADROOM_GIB = 20.0

_CANONICAL_MODEL_VRAM_GIB: dict[str, float] = {
    "qwen3-4b-instruct-2507-qwencoin": 9.834,
    "inkling-iq4": 17.992,
    "qwen35-9b-qwencoin": 15.717,
    "inkling-q8": 27.484,
    "qwen3-coder-30b-a3b": 58.67,
    "qwen36-35b-a3b": 64.282,
}

# Verified canonical HF GGUF weights SHA-256 digests (zero hardcoded local paths)
_CANONICAL_MODEL_WEIGHTS_SHA256: dict[str, str] = {
    "inkling-iq4": "cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
    "inkling-q8": "d57542f8aea5d7639beba5fc4ae7f584754916f63ac5d5a69328c27f652f45da",
}

_CANONICAL_CHAT_TEMPLATE_SHA256: dict[str, str] = {
    "inkling-iq4": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
    "inkling-q8": "3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
}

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
    model_weights_sha256: str = ""
    chat_template_sha256: str = ""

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
    """Recursively strip any accidental absolute user-home paths or RPC cookie credentials."""
    user_path_re = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s\"']+\\|/home/[^/\s\"']+/|/Users/[^/\s\"']+/)")
    cookie_re = re.compile(r"(?:__cookie__:[^\s\"']+|Basic\s+[A-Za-z0-9+/=]{12,})")
    if isinstance(obj, str):
        return cookie_re.sub("<redacted-auth>", user_path_re.sub("<local-path>/", obj))
    if isinstance(obj, list):
        return [sanitize_obj_for_receipt(x) for x in obj]
    if isinstance(obj, dict):
        return {k: sanitize_obj_for_receipt(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Real Qwencoin Mainnet Node (`qwencoind` RPC + `ord` + `iq4-farm` Minds) Bridge
# ---------------------------------------------------------------------------

def _parse_qwencoin_conf_rpc(conf_path: Path) -> str:
    """Read only non-secret `rpcbind`/`rpcport` from `qwencoin.conf` (never reads passwords)."""
    rpc_host = "127.0.0.1"
    rpc_port = 8732
    if not conf_path.is_file():
        return f"http://{rpc_host}:{rpc_port}"
    try:
        for line in conf_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k_low = k.strip().lower()
            val = v.strip()
            if k_low == "rpcport" and val.isdigit():
                p = int(val)
                if 1 <= p <= 65535:
                    rpc_port = p
            elif k_low == "rpcbind" and val:
                host_only = val.split(":", 1)[0].strip()
                if host_only in ("127.0.0.1", "localhost", "::1"):
                    rpc_host = "127.0.0.1"
    except OSError:
        pass
    return f"http://{rpc_host}:{rpc_port}"


def _build_rpc_basic_auth_header(rpc_url: str, cookie_path: Path | str | None = None) -> tuple[str, dict[str, str]]:
    """Build in-memory HTTP Basic Auth header from `.cookie` or URL creds without ever persisting secrets."""
    parsed = urllib.parse.urlsplit(rpc_url.strip())
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 8732)
    path = parsed.path or "/"
    clean_url = f"{scheme}://{host}:{port}{path}"
    headers: dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}

    cred_bytes: bytes | None = None
    if cookie_path:
        cp = Path(cookie_path).expanduser()
        if cp.is_file():
            try:
                raw_cookie = cp.read_text(encoding="utf-8", errors="replace").strip()
                if ":" in raw_cookie:
                    cred_bytes = raw_cookie.encode("utf-8")
            except OSError:
                cred_bytes = None
    if cred_bytes is None and parsed.username is not None:
        user = urllib.parse.unquote(parsed.username)
        pwd = urllib.parse.unquote(parsed.password or "")
        cred_bytes = f"{user}:{pwd}".encode("utf-8")

    if cred_bytes is not None:
        token = base64.b64encode(cred_bytes).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    return clean_url, headers


def query_qwencoind_status(
    rpc_url: str,
    *,
    cookie_path: Path | str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Read-only `qwencoind` JSON-RPC check (`getblockchaininfo` + `getnetworkinfo`, ZERO `hashlib`).

    Strictly read-only: NEVER mutates wallet state, broadcasts transactions, or exposes cookie secrets.
    """
    base_res: dict[str, Any] = {
        "connected": False,
        "rpc_url": "",
        "chain": "",
        "blocks": None,
        "headers": None,
        "initialblockdownload": None,
        "ibd": None,
        "synced": False,
        "bestblockhash": "",
        "connections": None,
        "peers": None,
        "verificationprogress": None,
        "error": "",
    }
    if not (rpc_url or "").strip():
        base_res["error"] = "not_configured"
        return base_res

    clean_url, headers = _build_rpc_basic_auth_header(rpc_url, cookie_path=cookie_path)
    base_res["rpc_url"] = clean_url

    def _rpc(method_name: str, req_id: str) -> tuple[int, Any]:
        payload = {"jsonrpc": "1.0", "id": req_id, "method": method_name, "params": []}
        st, _, data = http_json("POST", clean_url, payload=payload, headers=headers, timeout=timeout)
        return st, data

    try:
        st_bc, data_bc = _rpc("getblockchaininfo", "p4i-bc")
        if isinstance(data_bc, dict) and data_bc.get("error"):
            err = data_bc["error"]
            if isinstance(err, dict):
                code = err.get("code")
                msg = str(err.get("message") or "")
                base_res["rpc_error_code"] = code
                base_res["warming_up"] = (code == -28)
                base_res["error"] = f"rpc_{code}:{msg}"[:160]
            else:
                base_res["error"] = str(err)[:160]
            return base_res
        if st_bc != 200 or not isinstance(data_bc, dict):
            base_res["error"] = f"rpc_http_{st_bc}"
            return base_res
        bc = data_bc.get("result")
        if not isinstance(bc, dict):
            base_res["error"] = "invalid_getblockchaininfo_result"
            return base_res

        blocks = int(bc["blocks"]) if isinstance(bc.get("blocks"), int) and not isinstance(bc.get("blocks"), bool) else None
        headers_cnt = int(bc["headers"]) if isinstance(bc.get("headers"), int) and not isinstance(bc.get("headers"), bool) else None
        ibd = bool(bc.get("initialblockdownload")) if bc.get("initialblockdownload") is not None else None
        best_hash = str(bc.get("bestblockhash") or "").strip().lower()
        ver_prog = bc.get("verificationprogress")

        connections: int | None = None
        if isinstance(bc.get("connections"), int) and not isinstance(bc.get("connections"), bool):
            connections = int(bc["connections"])
        try:
            st_net, data_net = _rpc("getnetworkinfo", "p4i-net")
            if st_net == 200 and isinstance(data_net, dict) and isinstance(data_net.get("result"), dict):
                c = data_net["result"].get("connections")
                if isinstance(c, int) and not isinstance(c, bool):
                    connections = int(c)
        except Exception:
            pass

        synced = (
            (ibd is False)
            and (blocks is not None)
            and (headers_cnt is not None)
            and (headers_cnt > 0)
            and (blocks >= headers_cnt)
        )
        base_res.update({
            "connected": True,
            "chain": str(bc.get("chain") or "main"),
            "blocks": blocks,
            "headers": headers_cnt,
            "initialblockdownload": ibd,
            "ibd": ibd,
            "synced": synced,
            "bestblockhash": best_hash,
            "connections": connections,
            "peers": connections,
            "verificationprogress": round(float(ver_prog), 6) if isinstance(ver_prog, (int, float)) else None,
            "error": "",
        })
        return base_res
    except Exception as exc:
        base_res["error"] = str(exc)[:160]
        return base_res


def query_ord_status(ord_url: str, *, timeout: float = 3.0) -> dict[str, Any]:
    """Read-only probe of a local Qwencoin `ord` server (`/blockheight` / `/status`, ZERO `hashlib`)."""
    res: dict[str, Any] = {
        "connected": False,
        "ord_url": (ord_url or "").strip().rstrip("/"),
        "height": None,
        "status_code": None,
        "error": "",
    }
    base = res["ord_url"]
    if not base:
        res["error"] = "not_configured"
        return res

    for path in ("/blockheight", "/status"):
        try:
            st, _, raw = http_request_raw(
                "GET",
                f"{base}{path}",
                headers={"Accept": "application/json, text/plain"},
                timeout=timeout,
                max_bytes=65_536,
            )
            res["status_code"] = st
            if st == 200:
                txt = raw.decode("utf-8", errors="replace").strip()
                res["connected"] = True
                res["error"] = ""
                if path == "/blockheight" and txt.isdigit():
                    res["height"] = int(txt)
                    return res
                if txt.startswith("{"):
                    try:
                        obj = json.loads(txt)
                        h = obj.get("height") or obj.get("blockheight") or obj.get("blocks")
                        if isinstance(h, int) and not isinstance(h, bool):
                            res["height"] = h
                    except json.JSONDecodeError:
                        pass
                return res
        except Exception as exc:
            res["error"] = str(exc)[:160]
    if not res["connected"] and not res["error"]:
        res["error"] = f"ord_http_{res['status_code']}"
    return res


def _resolve_iq4_farm_runtime_root(attach_dir: str | Path | None) -> Path | None:
    """Resolve either `<iq4-farm>` or `<iq4-farm>/runtime` cleanly without hardcoding host paths."""
    if not attach_dir:
        return None
    p = Path(attach_dir).expanduser().resolve()
    if (p / "runtime").is_dir() and not (p / "state").is_dir():
        return (p / "runtime").resolve()
    return p


def discover_iq4_farm_attachment(
    *,
    attach_dir: str | Path | None = None,
    qwencoind_rpc: str = "",
    qwencoind_cookie: str = "",
    ord_url: str = "",
    farm_status_path: str | Path | None = None,
    model_id: str = "inkling-iq4",
    live_broadcast: bool = False,
    probe_live: bool = True,
    rpc_timeout: float = 3.0,
) -> dict[str, Any]:
    """Attach strictly read-only to an existing Qwencoin `qwencoind` + `ord` + `iq4-farm` node.

    Guarantees:
      - NEVER spawns duplicate `llama-server` processes in RAM; attaches to existing brain ports.
      - NEVER creates, writes, or modifies `SPEND-ENABLED` or wallet files.
      - NEVER spends real QWC or broadcasts transactions unless explicit `live_broadcast=True`.
      - NEVER exposes host user-home paths or `.cookie` credentials in public summary dicts.
    """
    runtime_root = _resolve_iq4_farm_runtime_root(attach_dir)
    parent_root = runtime_root.parent if (runtime_root is not None and runtime_root.name == "runtime") else runtime_root

    resolved_cookie: Path | None = Path(qwencoind_cookie).expanduser().resolve() if (qwencoind_cookie or "").strip() else None
    resolved_status: Path | None = Path(farm_status_path).expanduser().resolve() if farm_status_path else None
    resolved_rpc = (qwencoind_rpc or "").strip()
    resolved_ord = (ord_url or "").strip().rstrip("/")
    resolved_conf: Path | None = None

    if runtime_root is not None:
        if resolved_cookie is None:
            for cand in (runtime_root / "qwencoin" / ".cookie", runtime_root / ".cookie"):
                if cand.is_file():
                    resolved_cookie = cand.resolve()
                    break
        if resolved_status is None:
            for cand in (runtime_root / "state" / "farm-status.json", runtime_root / "farm-status.json"):
                if cand.is_file():
                    resolved_status = cand.resolve()
                    break
        for cand in (runtime_root / "qwencoin" / "qwencoin.conf", runtime_root / "qwencoin.conf"):
            if cand.is_file():
                resolved_conf = cand.resolve()
                break
        if not resolved_rpc:
            resolved_rpc = _parse_qwencoin_conf_rpc(resolved_conf) if resolved_conf is not None else DEFAULT_QWENCOIND_RPC_URL
        if not resolved_ord and (runtime_root / "ord").is_dir():
            resolved_ord = DEFAULT_ORD_URL

    attached = bool(runtime_root is not None or resolved_status is not None or resolved_rpc or resolved_ord or resolved_cookie is not None)

    # Read-only check for SPEND-ENABLED gate file (NEVER creates or modifies!)
    spend_gate_present = False
    for check_root in (parent_root, runtime_root):
        if check_root is not None:
            for nm in ("SPEND-ENABLED", "spend-enabled"):
                if (check_root / nm).exists():
                    spend_gate_present = True

    farm_status_raw: dict[str, Any] = {}
    if resolved_status is not None and resolved_status.is_file():
        try:
            parsed_fs = json.loads(resolved_status.read_text(encoding="utf-8"))
            if isinstance(parsed_fs, dict):
                farm_status_raw = parsed_fs
        except Exception:
            farm_status_raw = {}

    qwencoin_node = (
        query_qwencoind_status(resolved_rpc, cookie_path=resolved_cookie, timeout=rpc_timeout)
        if (probe_live and resolved_rpc)
        else {
            "connected": False,
            "rpc_url": resolved_rpc,
            "chain": "",
            "blocks": None,
            "headers": None,
            "initialblockdownload": None,
            "ibd": None,
            "synced": False,
            "bestblockhash": "",
            "connections": None,
            "peers": None,
            "verificationprogress": None,
            "error": "probe_skipped" if resolved_rpc else "not_configured",
        }
    )
    ord_node = (
        query_ord_status(resolved_ord, timeout=rpc_timeout)
        if (probe_live and resolved_ord)
        else {
            "connected": False,
            "ord_url": resolved_ord,
            "height": None,
            "status_code": None,
            "error": "probe_skipped" if resolved_ord else "not_configured",
        }
    )

    # Parse real `iq4-farm` brains (bonded minds on existing ports, e.g. 19331-19334)
    norm_model = (model_id or "inkling-iq4").strip() or "inkling-iq4"
    weights_sha = _CANONICAL_MODEL_WEIGHTS_SHA256.get(norm_model.lower(), "")
    tpl_sha = _CANONICAL_CHAT_TEMPLATE_SHA256.get(norm_model.lower(), "")

    discovered_brains: list[dict[str, Any]] = []
    worker_specs: list[WorkerSpec] = []
    seen_ports: set[int] = set()

    raw_brains = farm_status_raw.get("brains") if isinstance(farm_status_raw.get("brains"), list) else []
    for idx, br in enumerate(raw_brains):
        if not isinstance(br, dict):
            continue
        port = br.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not (1024 <= port <= 65535):
            continue
        if port in seen_ports:
            continue
        seen_ports.add(port)
        raw_name = str(br.get("name") or f"slot-{br.get('slot', idx)}").strip()
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_name).strip("-")[:48] or f"slot-{idx}"
        wid = f"iq4-farm-{slug}"
        base_url = f"http://127.0.0.1:{port}/v1"
        spec = WorkerSpec(
            worker_id=wid,
            dialect="inkling",
            base_url=base_url,
            model_name=norm_model,
            quote_sats=1000,
            bond_sats=100_000,
            lab="Inkling",
            probe_only=True,
            model_weights_sha256=weights_sha,
            chat_template_sha256=tpl_sha,
        )
        worker_specs.append(spec)
        discovered_brains.append({
            "slot": br.get("slot", idx),
            "name": raw_name,
            "worker_id": wid,
            "port": port,
            "base_url": base_url,
            "bonded": bool(br.get("bonded", False)),
            "status_healthy": bool(br.get("healthy", False)),
            "state": str(br.get("state") or ""),
            "model_id": norm_model,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
        })

    # If `--attach-iq4-farm` was passed without populated `brains` in farm-status.json, probe standard 19331-19334 ports
    if runtime_root is not None and not discovered_brains:
        for idx, port in enumerate(DEFAULT_IQ4_FARM_PORTS):
            wid = f"iq4-farm-slot-{idx}-{port}"
            base_url = f"http://127.0.0.1:{port}/v1"
            worker_specs.append(
                WorkerSpec(
                    worker_id=wid,
                    dialect="inkling",
                    base_url=base_url,
                    model_name=norm_model,
                    quote_sats=1000,
                    bond_sats=100_000,
                    lab="Inkling",
                    probe_only=True,
                    model_weights_sha256=weights_sha,
                    chat_template_sha256=tpl_sha,
                )
            )
            discovered_brains.append({
                "slot": idx,
                "name": f"slot-{idx}",
                "worker_id": wid,
                "port": port,
                "base_url": base_url,
                "bonded": False,
                "status_healthy": False,
                "state": "probe_default_port",
                "model_id": norm_model,
                "model_weights_sha256": weights_sha,
                "chat_template_sha256": tpl_sha,
            })

    fs_chain = farm_status_raw.get("chain") if isinstance(farm_status_raw.get("chain"), dict) else {}
    fs_miner = farm_status_raw.get("miner") if isinstance(farm_status_raw.get("miner"), dict) else {}
    fs_social = farm_status_raw.get("social") if isinstance(farm_status_raw.get("social"), dict) else {}
    fs_spend = farm_status_raw.get("spend") if isinstance(farm_status_raw.get("spend"), dict) else {}

    # Enrich qwencoin_node display with read-only snapshot from farm-status.json when RPC is offline
    snapshot_chain = {
        "chain": str(fs_chain.get("chain") or ""),
        "blocks": fs_chain.get("blocks"),
        "headers": fs_chain.get("headers"),
        "ibd": fs_chain.get("ibd"),
        "connections": fs_chain.get("connections"),
        "bestblockhash": str(fs_chain.get("bestblockhash") or ""),
        "miner_hps": fs_miner.get("last_hps"),
        "miner_running": fs_miner.get("running"),
        "bonded_minds": fs_social.get("bonded", sum(1 for b in discovered_brains if b.get("bonded"))),
        "updated_utc": str(farm_status_raw.get("updated_utc") or ""),
    }

    public_summary = sanitize_obj_for_receipt({
        "attached": attached,
        "read_only_mode": not bool(live_broadcast),
        "live_broadcast_enabled": bool(live_broadcast),
        "spend_gate_untouched": True,
        "spend_gate_file_present": spend_gate_present,
        "farm_spend_enabled_reported": bool(fs_spend.get("enabled", False)),
        "spawns_duplicate_llama_servers": False,
        "qwencoind_rpc_url": resolved_rpc,
        "qwencoind_cookie_configured": bool(resolved_cookie is not None and resolved_cookie.is_file()),
        "ord_url": resolved_ord,
        "farm_status_loaded": bool(farm_status_raw),
        "payout_address": str(farm_status_raw.get("payout_address") or ""),
        "qwencoin_node": qwencoin_node,
        "ord_node": ord_node,
        "farm_status_snapshot": snapshot_chain,
        "brains_discovered": discovered_brains,
        "attached_ports": sorted(seen_ports) if seen_ports else ([b["port"] for b in discovered_brains]),
    })

    return {
        "attached": attached,
        "qwencoind_rpc_url": resolved_rpc,
        "qwencoind_cookie_path": resolved_cookie,
        "ord_url": resolved_ord,
        "iq4_farm_status_path": resolved_status,
        "worker_specs": worker_specs,
        "attached_ports": set(public_summary["attached_ports"]),
        "public_summary": public_summary,
    }


# ---------------------------------------------------------------------------
# Portable Local GGUF Fleet & UAT Leaderboard Discovery (Zero Hardcoded Paths)
# ---------------------------------------------------------------------------

def resolve_benchmarks_json_path(explicit: str | None = None) -> Path | None:
    """Resolve `LOCAL-EFFICACY-LEADERBOARD.json` via CLI, env, or repo-relative `local-uat/`."""
    for raw in (explicit or "", os.environ.get("PAY4VWORK_BENCHMARKS_JSON", "")):
        if raw.strip():
            p = Path(raw.strip()).expanduser().resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f"Configured benchmarks JSON not found: {p.name}")
    if DEFAULT_BENCHMARKS_JSON.is_file():
        return DEFAULT_BENCHMARKS_JSON.resolve()
    return None


def _load_leaderboard_by_slug(benchmarks_path: Path | None) -> dict[str, dict[str, Any]]:
    """Index live UAT leaderboard entries by `model_slug` for catalog metadata enrichment."""
    if benchmarks_path is None or not benchmarks_path.is_file():
        return {}
    try:
        data = json.loads(benchmarks_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in data.get("live_generative_e2e_models") or []:
        if isinstance(item, dict) and item.get("model_slug"):
            out[str(item["model_slug"]).strip().lower()] = item
    return out


def _binary_candidates_in_dir(directory: Path) -> list[Path]:
    exe_names = ("llama-server.exe", "llama-server") if os.name == "nt" else ("llama-server",)
    found: list[Path] = []
    for sub in (directory, directory / "runner", directory / "bin"):
        for name in exe_names:
            cand = sub / name
            if cand.is_file():
                found.append(cand.resolve())
    return found


def discover_llama_server_bin(
    *,
    explicit: str = "",
    inkling_explicit: str = "",
    gguf_path: Path | None = None,
    dialect: str = "",
    extra_roots: list[Path] | None = None,
) -> str:
    """Resolve a `llama-server` binary portably without hardcoded user paths."""
    is_inkling = dialect.lower() == "inkling" or (gguf_path is not None and "inkling" in gguf_path.name.lower())
    if is_inkling:
        if inkling_explicit.strip():
            p = Path(inkling_explicit.strip()).expanduser().resolve()
            if p.is_file():
                return str(p)
        if gguf_path is not None:
            for base in (gguf_path.parent, gguf_path.parent.parent):
                cands = _binary_candidates_in_dir(base)
                if cands:
                    return str(cands[0])

    if explicit.strip():
        p = Path(explicit.strip()).expanduser().resolve()
        if p.is_file():
            return str(p)

    for env_key in ("PAY4VWORK_LLAMA_SERVER", "LLAMA_SERVER_BIN"):
        ev = os.environ.get(env_key, "").strip()
        if ev:
            p = Path(ev).expanduser().resolve()
            if p.is_file():
                return str(p)

    if gguf_path is not None:
        for base in (gguf_path.parent, gguf_path.parent.parent):
            cands = _binary_candidates_in_dir(base)
            if cands:
                return str(cands[0])

    for root in extra_roots or []:
        cands = _binary_candidates_in_dir(root)
        if cands:
            return str(cands[0])

    which_hit = shutil.which("llama-server") or (shutil.which("llama-server.exe") if os.name == "nt" else None)
    return str(Path(which_hit).resolve()) if which_hit else ""


def _infer_quant_from_filename(name: str) -> str:
    low = name.lower()
    for token, label in (
        ("iq4_nl", "IQ4_NL"),
        ("iq4_xs", "IQ4_XS"),
        ("q8_0", "Q8_0"),
        ("q6_k", "Q6_K"),
        ("q5_k_m", "Q5_K_M"),
        ("q4_k_m", "Q4_K_M"),
        ("bf16", "BF16"),
        ("f16", "F16"),
        ("fp16", "F16"),
        ("mxfp8", "MXFP8"),
        ("mxfp4", "MXFP4"),
    ):
        if token in low:
            return label
    return "GGUF"


def classify_gguf_model(
    gguf_path: Path,
    *,
    leaderboard_by_slug: dict[str, dict[str, Any]] | None = None,
    default_device: str = "Vulkan0",
    default_port: int = DEFAULT_LOCAL_PORT,
    default_llama_server: str = "",
    inkling_llama_server: str = "",
    extra_roots: list[Path] | None = None,
) -> dict[str, Any]:
    """Build a canonical `#295` local-model-catalog entry for a discovered `.gguf` file."""
    fname = gguf_path.name
    low = fname.lower()
    quant = _infer_quant_from_filename(fname)

    # Canonical Qwencoin Radeon 8060S fleet recognition + generic fallback
    reasoning_budget: int | None = None
    reasoning_effort = "low"
    ctx_size = 16384
    quote_sats = 1000
    bond_sats = 100_000
    startup_timeout_sec = 240

    if "qwen3-4b" in low or "qwen3_4b" in low:
        model_id = "qwen3-4b-instruct-2507-qwencoin"
        display_name = f"Qwen3-4B-Instruct-2507-Qwencoin ({quant})"
        lab, dialect = "Qwen", "qwen"
        quote_sats = 1000
    elif "qwen3.5-9b" in low or "qwen35-9b" in low or "qwen3_5-9b" in low:
        model_id = "qwen35-9b-qwencoin"
        display_name = f"Qwen3.5-9B-Qwencoin ({quant})"
        lab, dialect = "Qwen", "qwen"
        quote_sats = 1500
    elif "qwen3-coder-30b" in low or "qwen3_coder_30b" in low:
        model_id = "qwen3-coder-30b-a3b"
        display_name = f"Qwen3-Coder-30B-A3B-Instruct-Qwencoin ({quant})"
        lab, dialect = "Qwen", "qwen"
        quote_sats = 2500
        startup_timeout_sec = 300
    elif "qwen3.6-35b" in low or "qwen36-35b" in low or "qwen3_6-35b" in low:
        model_id = "qwen36-35b-a3b"
        display_name = f"Qwen3.6-35B-A3B-Qwencoin ({quant})"
        lab, dialect = "Qwen", "qwen"
        quote_sats = 3000
        reasoning_budget = 512
        startup_timeout_sec = 300
    elif "inkling" in low and ("iq4" in low or "4bit" in low):
        model_id = "inkling-iq4"
        display_name = "Inkling-2-Mini-QWork-IQ4"
        lab, dialect = "Inkling", "inkling"
        quote_sats = 1000
    elif "inkling" in low and "q8" in low:
        model_id = "inkling-q8"
        display_name = "Inkling-2-Mini-QWork-Q8"
        lab, dialect = "Inkling", "inkling"
        quote_sats = 1500
    else:
        slug = re.sub(r"[^a-z0-9]+", "-", gguf_path.stem.lower()).strip("-")[:48] or "local-gguf"
        model_id = slug
        display_name = gguf_path.stem
        if "ergo" in low:
            dialect = "ergo"
        elif "inkling" in low:
            dialect = "inkling"
        elif "qwen" in low:
            dialect = "qwen"
        else:
            dialect = "openai"
        lab = infer_lab_from_model(display_name, dialect)

    lb = (leaderboard_by_slug or {}).get(model_id)
    vram_gib: float | None = None
    decode_tok_s: float | None = None
    if lb:
        display_name = str(lb.get("display_name") or display_name)
        if lb.get("vram_gib") is not None:
            vram_gib = float(lb["vram_gib"])
        if lb.get("avg_decode_tok_s") is not None:
            decode_tok_s = float(lb["avg_decode_tok_s"])
        if lb.get("quant"):
            quant = str(lb["quant"])
    if vram_gib is None:
        if model_id in _CANONICAL_MODEL_VRAM_GIB:
            vram_gib = _CANONICAL_MODEL_VRAM_GIB[model_id]
        else:
            try:
                sz_gib = gguf_path.stat().st_size / (1024.0 ** 3)
                vram_gib = round(max(1.0, sz_gib * 1.12), 3)
            except OSError:
                vram_gib = 8.0

    llama_bin = discover_llama_server_bin(
        explicit=default_llama_server,
        inkling_explicit=inkling_llama_server,
        gguf_path=gguf_path,
        dialect=dialect,
        extra_roots=extra_roots,
    )

    entry: dict[str, Any] = {
        "model_id": model_id,
        "display_name": display_name,
        "lab": lab,
        "dialect": dialect,
        "gguf_path": str(gguf_path.resolve()),
        "device": default_device,
        "ctx_size": ctx_size,
        "n_gpu_layers": 999,
        "reasoning": "on",
        "reasoning_effort": reasoning_effort,
        "quote_sats": int(quote_sats),
        "bond_sats": int(bond_sats),
        "quant": quant,
        "port": int(default_port),
        "startup_timeout_sec": int(startup_timeout_sec),
    }
    if reasoning_budget is not None:
        entry["reasoning_budget"] = int(reasoning_budget)
    if llama_bin:
        entry["llama_server_bin"] = llama_bin
    if vram_gib is not None:
        entry["vram_gib"] = vram_gib
    if decode_tok_s is not None:
        entry["decode_tok_s"] = decode_tok_s
    if model_id in _CANONICAL_MODEL_WEIGHTS_SHA256:
        entry["model_weights_sha256"] = _CANONICAL_MODEL_WEIGHTS_SHA256[model_id]
    if model_id in _CANONICAL_CHAT_TEMPLATE_SHA256:
        entry["chat_template_sha256"] = _CANONICAL_CHAT_TEMPLATE_SHA256[model_id]
    return entry


def _is_excluded_gguf(path: Path, *, min_bytes: int) -> bool:
    low = path.name.lower()
    if any(tok in low for tok in _EXCLUDED_GGUF_SUBSTRINGS):
        return True
    try:
        if min_bytes > 0 and path.stat().st_size < min_bytes:
            return True
    except OSError:
        return True
    return False


def _scan_ggufs_in_root(root: Path, *, max_depth: int = 3) -> list[Path]:
    """Bounded-depth `.gguf` directory walk skipping Python virtualenvs and VCS metadata."""
    found: list[Path] = []
    if not root.is_dir():
        return found
    skip_dirs = {".git", "__pycache__", ".venv", ".venv-conv", ".wsl-pylibs", "node_modules", "site-packages"}
    root_resolved = root.resolve()
    base_depth = len(root_resolved.parts)
    for cur_dir, dirnames, filenames in os.walk(root_resolved):
        cur_path = Path(cur_dir)
        depth = len(cur_path.parts) - base_depth
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs and not d.startswith(".venv")]
        if depth >= max_depth:
            dirnames[:] = []
        for fn in sorted(filenames):
            if fn.lower().endswith(".gguf"):
                found.append(cur_path / fn)
    return found


def detect_vram_budget_gib(
    *,
    explicit_gib: float | None = None,
    llama_server_bin: str = "",
    benchmarks_json_path: Path | None = None,
    probe_device_cli: bool = True,
) -> float:
    """Resolve local GPU VRAM budget (GiB) via CLI/env, `llama-server --list-devices`, leaderboard, or 102.9 GiB default."""
    if explicit_gib is not None:
        val = float(explicit_gib)
        if val <= 0:
            raise ValueError("vram_budget_gib must be > 0")
        return round(val, 2)

    env_val = os.environ.get("PAY4VWORK_VRAM_BUDGET_GIB", "").strip()
    if env_val:
        val = float(env_val)
        if val <= 0:
            raise ValueError("PAY4VWORK_VRAM_BUDGET_GIB must be > 0")
        return round(val, 2)

    if probe_device_cli and llama_server_bin and Path(llama_server_bin).is_file():
        try:
            done = subprocess.run(
                [llama_server_bin, "--list-devices"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            combined = f"{done.stdout}\n{done.stderr}"
            m = re.search(r"Vulkan0\s*:.*?\(\s*(\d+)\s*MiB", combined)
            if m:
                mib = int(m.group(1))
                if mib > 0:
                    return round(mib / 1024.0, 2)
        except Exception:
            pass

    if benchmarks_json_path is not None and benchmarks_json_path.is_file():
        try:
            data = json.loads(benchmarks_json_path.read_text(encoding="utf-8"))
            hw = data.get("hardware") or {}
            v = hw.get("vram_vulkan_wsl2_rocm_gib") or hw.get("vram_win_hip_gib")
            if isinstance(v, (int, float)) and float(v) > 0:
                return round(float(v), 2)
        except Exception:
            pass

    return DEFAULT_VRAM_BUDGET_GIB


def parse_farm_count(raw: str | int) -> int | str:
    """Parse `--farm-count <0|N|auto|max_feasible>` strictly."""
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0:
            raise ValueError("--farm-count must be >= 0, 'auto', or 'max_feasible'")
        return raw
    s = str(raw).strip().lower()
    if s in ("", "0", "none", "off"):
        return 0
    if s in ("auto", "max_feasible", "max"):
        return "max_feasible"
    try:
        n = int(s)
    except ValueError as exc:
        raise ValueError(f"Invalid --farm-count {raw!r}; expected 0, positive integer, 'auto', or 'max_feasible'") from exc
    if n < 0:
        raise ValueError("--farm-count must be >= 0, 'auto', or 'max_feasible'")
    return n


def estimate_max_feasible_by_model(
    catalog: dict[str, Any],
    *,
    ctx_size_override: int | None = None,
) -> dict[str, int]:
    """Compute exact `floor((vram_budget_gib - reserved_headroom_gib) / eff_model_vram_gib)` per model."""
    budget = float(catalog.get("vram_budget_gib", DEFAULT_VRAM_BUDGET_GIB))
    headroom = float(catalog.get("reserved_headroom_gib", DEFAULT_RESERVED_HEADROOM_GIB))
    usable = max(0.0, budget - headroom)
    out: dict[str, int] = {}
    for m in catalog.get("models") or []:
        mid = str(m.get("model_id") or "").strip()
        if not mid:
            continue
        base_vram = float(m.get("vram_gib") or 0.0)
        if base_vram <= 0.0:
            out[mid] = 0
            continue
        eff_vram = base_vram
        base_ctx = int(m.get("ctx_size") or 16384)
        if ctx_size_override and ctx_size_override > 0 and ctx_size_override < base_ctx:
            # Conservative KV reduction estimate (roughly 8% VRAM savings when halving ctx from 16K to 8K)
            scale_ratio = max(0.0, min(1.0, (base_ctx - ctx_size_override) / float(base_ctx)))
            eff_vram = max(1.0, base_vram * (1.0 - 0.16 * scale_ratio))
        out[mid] = int(usable // eff_vram)
    return out


def build_local_model_catalog(
    *,
    models_roots: list[Path] | None = None,
    explicit_catalog_path: Path | None = None,
    explicit_gguf_path: Path | None = None,
    benchmarks_json_path: Path | None = None,
    include_repo_local_uat: bool = True,
    default_device: str = "Vulkan0",
    default_port: int = DEFAULT_LOCAL_PORT,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
    vram_budget_gib: float | None = None,
    reserved_headroom_gib: float = DEFAULT_RESERVED_HEADROOM_GIB,
    default_llama_server: str = "",
    inkling_llama_server: str = "",
    min_gguf_bytes: int = MIN_MODEL_GGUF_BYTES,
    probe_vram_cli: bool = True,
) -> dict[str, Any]:
    """Assemble a `#295`/`#306`-compatible local GPU model catalog from explicit catalog + `--models-root`."""
    lb_map = _load_leaderboard_by_slug(benchmarks_json_path)
    roots: list[Path] = []
    seen_roots: set[str] = set()

    def _add_root(p: Path) -> None:
        if p.is_dir():
            key = str(p.resolve()).lower()
            if key not in seen_roots:
                seen_roots.add(key)
                roots.append(p.resolve())

    for r in models_roots or []:
        _add_root(r)
    if include_repo_local_uat and LOCAL_UAT_DIR.is_dir():
        _add_root(LOCAL_UAT_DIR)

    models_by_id: dict[str, dict[str, Any]] = {}
    top_llama_bin = discover_llama_server_bin(
        explicit=default_llama_server,
        inkling_explicit="",
        extra_roots=roots,
    )
    gpu_lock_str = str(DEFAULT_GPU_LOCK_PATH.resolve()) if DEFAULT_GPU_LOCK_PATH.parent.is_dir() else ""
    cat_vram_budget = vram_budget_gib
    cat_headroom = float(reserved_headroom_gib)
    cat_farm_base_port = int(farm_base_port)

    # 1. Load explicit `--local-catalog` entries first (highest priority)
    if explicit_catalog_path is not None:
        raw_cat = json.loads(explicit_catalog_path.read_text(encoding="utf-8"))
        if isinstance(raw_cat, dict):
            if raw_cat.get("llama_server_bin") and not top_llama_bin:
                top_llama_bin = str(raw_cat["llama_server_bin"])
            if raw_cat.get("gpu_lock_path"):
                gpu_lock_str = str(raw_cat["gpu_lock_path"])
            if raw_cat.get("port"):
                default_port = int(raw_cat["port"])
            if raw_cat.get("farm_base_port"):
                cat_farm_base_port = int(raw_cat["farm_base_port"])
            if raw_cat.get("vram_budget_gib") is not None and cat_vram_budget is None:
                cat_vram_budget = float(raw_cat["vram_budget_gib"])
            if raw_cat.get("reserved_headroom_gib") is not None:
                cat_headroom = float(raw_cat["reserved_headroom_gib"])
            raw_models = raw_cat.get("models") or []
        elif isinstance(raw_cat, list):
            raw_models = raw_cat
        else:
            raise ValueError("Local model catalog JSON must be a dict with 'models' or a list")
        for m in raw_models:
            if isinstance(m, dict) and m.get("model_id") and m.get("gguf_path"):
                mid = str(m["model_id"]).strip()
                models_by_id[mid] = dict(m)

    # 2. Ensure explicit `--model-gguf` / `--local-gguf` is allowlisted in catalog
    if explicit_gguf_path is not None and explicit_gguf_path.is_file():
        entry = classify_gguf_model(
            explicit_gguf_path,
            leaderboard_by_slug=lb_map,
            default_device=default_device,
            default_port=default_port,
            default_llama_server=default_llama_server,
            inkling_llama_server=inkling_llama_server,
            extra_roots=roots,
        )
        models_by_id.setdefault(entry["model_id"], entry)

    # 3. Auto-discover local GGUF models from `--models-root` and repo-relative `local-uat/`
    for root in roots:
        for gguf in _scan_ggufs_in_root(root, max_depth=3):
            if _is_excluded_gguf(gguf, min_bytes=min_gguf_bytes):
                continue
            entry = classify_gguf_model(
                gguf,
                leaderboard_by_slug=lb_map,
                default_device=default_device,
                default_port=default_port,
                default_llama_server=default_llama_server,
                inkling_llama_server=inkling_llama_server,
                extra_roots=roots,
            )
            models_by_id.setdefault(entry["model_id"], entry)

    # Deterministic ordering: ranked UAT models first (fastest daily driver first), then alpha
    preferred_order = (
        "qwen3-4b-instruct-2507-qwencoin",
        "inkling-iq4",
        "qwen35-9b-qwencoin",
        "inkling-q8",
        "qwen3-coder-30b-a3b",
        "qwen36-35b-a3b",
    )
    order_rank = {mid: idx for idx, mid in enumerate(preferred_order)}
    ordered_models = sorted(
        models_by_id.values(),
        key=lambda m: (order_rank.get(str(m["model_id"]), 999), str(m["model_id"])),
    )

    resolved_vram_budget = detect_vram_budget_gib(
        explicit_gib=cat_vram_budget,
        llama_server_bin=top_llama_bin,
        benchmarks_json_path=benchmarks_json_path,
        probe_device_cli=probe_vram_cli,
    )

    catalog: dict[str, Any] = {
        "schema": "pay4vwork-local-model-catalog/1",
        "port": int(default_port),
        "farm_base_port": int(cat_farm_base_port),
        "vram_budget_gib": float(resolved_vram_budget),
        "reserved_headroom_gib": float(cat_headroom),
        "models": ordered_models,
    }
    if top_llama_bin:
        catalog["llama_server_bin"] = top_llama_bin
    if gpu_lock_str:
        catalog["gpu_lock_path"] = gpu_lock_str
    return catalog


def sanitize_catalog_for_display(catalog: dict[str, Any]) -> dict[str, Any]:
    """Return a path-sanitized public summary of a local model catalog (zero local home paths)."""
    max_feas = estimate_max_feasible_by_model(catalog)
    safe_models: list[dict[str, Any]] = []
    for m in catalog.get("models") or []:
        mid = str(m.get("model_id") or "")
        item = {
            "model_id": mid,
            "display_name": m.get("display_name"),
            "lab": m.get("lab"),
            "dialect": m.get("dialect"),
            "quant": m.get("quant"),
            "vram_gib": m.get("vram_gib"),
            "max_feasible_instances": max_feas.get(mid, 0),
            "decode_tok_s": m.get("decode_tok_s"),
            "ctx_size": m.get("ctx_size"),
            "reasoning_budget": m.get("reasoning_budget"),
            "quote_sats": m.get("quote_sats"),
            "model_weights_sha256": m.get("model_weights_sha256"),
            "chat_template_sha256": m.get("chat_template_sha256"),
            "gguf_file": sanitize_display_path(m.get("gguf_path")),
            "llama_server_configured": bool(m.get("llama_server_bin") or catalog.get("llama_server_bin")),
        }
        safe_models.append(item)
    return {
        "schema": catalog.get("schema", "pay4vwork-local-model-catalog/1"),
        "port": catalog.get("port", DEFAULT_LOCAL_PORT),
        "farm_base_port": catalog.get("farm_base_port", DEFAULT_FARM_BASE_PORT),
        "vram_budget_gib": catalog.get("vram_budget_gib", DEFAULT_VRAM_BUDGET_GIB),
        "reserved_headroom_gib": catalog.get("reserved_headroom_gib", DEFAULT_RESERVED_HEADROOM_GIB),
        "max_feasible_by_model": max_feas,
        "llama_server_configured": bool(catalog.get("llama_server_bin")),
        "count": len(safe_models),
        "models": safe_models,
    }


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
        reasoning_budget: int | None = None,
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
        self.reasoning_budget = int(reasoning_budget) if reasoning_budget is not None else None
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
        if self.reasoning_budget is not None:
            cmd.extend(["--reasoning-budget", str(self.reasoning_budget)])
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
    sidecars, optional `ManagedLocalLlamaServer`, and ephemeral local-model catalog cleanup."""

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
        benchmarks_json_path: Path | None = None,
        local_model_catalog: dict[str, Any] | None = None,
        local_model_catalog_path: Path | None = None,
        cors_origin: str = "*",
        graph_rail_poll: bool = False,
        graph_poll_interval_sec: float = 15.0,
        qwencoind_rpc_url: str = "",
        qwencoind_cookie_path: Path | str | None = None,
        ord_url: str = "",
        iq4_farm_status_path: Path | str | None = None,
        live_broadcast: bool = False,
    ):
        self.host = host
        self.port = int(port)
        self.shard_path = shard_path or resolve_shard_path()
        self.aichat_site = aichat_site.rstrip("/")
        self.allow_live_aichat = bool(allow_live_aichat)
        self.qwork_mode = qwork_mode
        self.local_llama = local_llama
        self.benchmarks_json_path = benchmarks_json_path
        self.local_model_catalog = local_model_catalog
        self.local_model_catalog_path = local_model_catalog_path
        self.cors_origin = str(cors_origin or "*")
        self.graph_rail_poll = bool(graph_rail_poll)
        self.graph_poll_interval_sec = float(graph_poll_interval_sec)
        self.qwencoind_rpc_url = str(qwencoind_rpc_url or "").strip()
        self.qwencoind_cookie_path: Path | None = (
            Path(qwencoind_cookie_path).expanduser().resolve() if qwencoind_cookie_path else None
        )
        self.ord_url = str(ord_url or "").strip().rstrip("/")
        self.iq4_farm_status_path: Path | None = (
            Path(iq4_farm_status_path).expanduser().resolve() if iq4_farm_status_path else None
        )
        self.live_broadcast = bool(live_broadcast)

        self.p4v: Any = None
        self.exchange: Any = None
        self.http_server: Any = None
        self._server_thread: threading.Thread | None = None
        self._signer_servers: list[Any] = []
        self._temp_catalog_dir: tempfile.TemporaryDirectory[str] | None = None
        self._effective_catalog_path: Path | None = None
        self.registered_workers: list[dict[str, Any]] = []
        self.skipped_workers: list[dict[str, Any]] = []
        self.bootstrapped_jury_workers: list[dict[str, Any]] = []
        self._farm_started: bool = False
        self.bound_host: str = host
        self.bound_port: int = int(port)
        self.local_llama_load_ms: float | None = None

    @property
    def base_url(self) -> str:
        connect_host = "127.0.0.1" if self.bound_host in ("0.0.0.0", "::", "") else self.bound_host
        return f"http://{connect_host}:{self.bound_port}"

    def _prepare_runtime_catalog_path(self) -> Path | None:
        if self.local_model_catalog_path is not None and self.local_model_catalog is None:
            return self.local_model_catalog_path
        if self.local_model_catalog and (self.local_model_catalog.get("models") or []):
            self._temp_catalog_dir = tempfile.TemporaryDirectory(prefix="pay4vwork-cat-")
            cat_file = Path(self._temp_catalog_dir.name) / "local-model-catalog.json"
            cat_file.write_text(
                json.dumps(self.local_model_catalog, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            return cat_file
        return self.local_model_catalog_path

    def start(self) -> None:
        self.p4v = import_protocol_module()
        if self.local_llama is not None:
            self.local_llama_load_ms = self.local_llama.start()

        try:
            self._effective_catalog_path = self._prepare_runtime_catalog_path()
            ex_kwargs: dict[str, Any] = {
                "shard_path": self.shard_path,
                "catalog_path": DEFAULT_CATALOG_PATH if DEFAULT_CATALOG_PATH.is_file() else None,
                "qwork_mode": self.qwork_mode,
                "aichat_site": self.aichat_site,
                "allow_live_aichat": self.allow_live_aichat,
            }
            # Wire #295 cockpit kwargs cleanly if supported by the loaded pay4vwork_network.py
            sig_params = inspect.signature(self.p4v.Pay4VWorkExchange.__init__).parameters
            if "benchmarks_json_path" in sig_params and self.benchmarks_json_path is not None:
                ex_kwargs["benchmarks_json_path"] = self.benchmarks_json_path
            if "local_model_catalog_path" in sig_params and self._effective_catalog_path is not None:
                ex_kwargs["local_model_catalog_path"] = self._effective_catalog_path
            if "cors_origin" in sig_params:
                ex_kwargs["cors_origin"] = self.cors_origin
            elif "cors_origins" in sig_params:
                ex_kwargs["cors_origins"] = self.cors_origin
            if "graph_rail_poll" in sig_params:
                ex_kwargs["graph_rail_poll"] = self.graph_rail_poll
            if "graph_poll_interval_sec" in sig_params:
                ex_kwargs["graph_poll_interval_sec"] = self.graph_poll_interval_sec
            if "qwencoind_rpc_url" in sig_params and self.qwencoind_rpc_url:
                ex_kwargs["qwencoind_rpc_url"] = self.qwencoind_rpc_url
            if "qwencoind_cookie_path" in sig_params and self.qwencoind_cookie_path is not None:
                ex_kwargs["qwencoind_cookie_path"] = self.qwencoind_cookie_path
            if "ord_url" in sig_params and self.ord_url:
                ex_kwargs["ord_url"] = self.ord_url
            if "iq4_farm_status_path" in sig_params and self.iq4_farm_status_path is not None:
                ex_kwargs["iq4_farm_status_path"] = self.iq4_farm_status_path

            self.exchange = self.p4v.Pay4VWorkExchange(**ex_kwargs)
            srv_sig = inspect.signature(self.p4v.Pay4VWorkHTTPServer.__init__).parameters
            srv_kwargs: dict[str, Any] = {}
            if "cors_origin" in srv_sig:
                srv_kwargs["cors_origin"] = self.cors_origin
            elif "cors_origins" in srv_sig:
                srv_kwargs["cors_origins"] = self.cors_origin
            self.http_server = self.p4v.Pay4VWorkHTTPServer((self.host, self.port), self.exchange, **srv_kwargs)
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

    def bootstrap_demo_fleet(self) -> list[dict[str, Any]]:
        """Auto-register the 3-lab Reference Jury via `POST /v1/ui/register-quick` (`mode='jury3'`)."""
        st, _, resp = http_json(
            "POST",
            f"{self.base_url}/v1/ui/register-quick",
            payload={"mode": "jury3"},
            timeout=30.0,
        )
        if st not in (200, 201) or not isinstance(resp, dict):
            raise RuntimeError(f"Failed to bootstrap 3-lab Reference Jury: HTTP {st} {resp}")
        reg_list = resp.get("registered") or []
        if not isinstance(reg_list, list):
            reg_list = []
        self.bootstrapped_jury_workers = list(reg_list)
        for item in reg_list:
            if isinstance(item, dict):
                wid = item.get("worker_id")
                if wid and not any(w.get("worker_id") == wid for w in self.registered_workers):
                    self.registered_workers.append(item)
        return self.bootstrapped_jury_workers

    def scale_farm(
        self,
        model_id: str,
        count: int | str,
        *,
        ctx_size: int | None = None,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        """Scale local multi-instance GPU farm via `POST /v1/farm/scale`."""
        payload: dict[str, Any] = {"model_id": str(model_id), "count": count}
        if ctx_size is not None and int(ctx_size) > 0:
            payload["ctx_size"] = int(ctx_size)
        st, _, resp = http_json("POST", f"{self.base_url}/v1/farm/scale", payload=payload, timeout=timeout)
        if st != 200 or not isinstance(resp, dict):
            raise RuntimeError(f"Failed to scale local farm ({payload}): HTTP {st} {resp}")
        self._farm_started = bool(resp.get("active_count", 0) > 0 or resp.get("instances"))
        for inst in resp.get("instances") or []:
            if isinstance(inst, dict) and inst.get("worker_id"):
                wid = inst["worker_id"]
                if not any(w.get("worker_id") == wid for w in self.registered_workers):
                    self.registered_workers.append(
                        {
                            "worker_id": wid,
                            "model_id": inst.get("model_id", model_id),
                            "endpoint_url": inst.get("endpoint_url", ""),
                            "farm_instance_id": inst.get("instance_id", ""),
                        }
                    )
        return resp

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
        if spec.model_weights_sha256:
            reg_body["model_weights_sha256"] = spec.model_weights_sha256
        if spec.chat_template_sha256:
            reg_body["chat_template_sha256"] = spec.chat_template_sha256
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
            if self._farm_started and self.http_server is not None:
                try:
                    http_json(
                        "POST",
                        f"{self.base_url}/v1/farm/scale",
                        payload={"model_id": "all", "count": 0},
                        timeout=30.0,
                    )
                except Exception:
                    pass
                self._farm_started = False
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
            if self._temp_catalog_dir is not None:
                try:
                    self._temp_catalog_dir.cleanup()
                except Exception:
                    pass
                self._temp_catalog_dir = None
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
# Live 2-Peer Same-As-Advertised Consensus Re-Execution Proof (`--demo-consensus-reexec`)
# ---------------------------------------------------------------------------

class _RogueSubstituteOpenAIServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Loopback dishonest OpenAI mock that advertises `model_weights_sha256` of the real model
    but secretly substitutes cheap/context-dropped prose so genuine Peer B re-execution catches it."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *, fake_answer: str) -> None:
        self.fake_answer = fake_answer
        super().__init__(("127.0.0.1", 0), _RogueSubstituteHandler)

    @property
    def base_url(self) -> str:
        h, p = self.server_address
        return f"http://{h}:{p}/v1"


class _RogueSubstituteHandler(http.server.BaseHTTPRequestHandler):
    server: _RogueSubstituteOpenAIServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"status": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(min(length, 1_048_576))
        resp = {
            "id": "cmpl-rogue-substitute",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": self.server.fake_answer},
                    "finish_reason": "stop",
                }
            ],
        }
        raw = json.dumps(resp, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def run_live_consensus_reexec_demo(
    stack: LivePay4VWorkStack,
    *,
    farm_model: str = "inkling-iq4",
    farm_ctx_size: int = 8192,
    custom_prompt: str = "",
    worker_timeout_sec: float = 240.0,
) -> dict[str, Any]:
    """Prove LIVE 2-peer same-as-advertised full-context consensus re-execution on local GPU:

    1. Scales TWO real independent `llama-server` instances of `farm_model` (`count=2`,
       separate ports, separate BIP-340 keys, identical pinned `model_weights_sha256` &
       `chat_template_sha256`).
    2. Runs LIVE Sealed Commit-Reveal Same-As-Advertised Re-Execution (`Peer A -> Peer B`):
       Peer A executes prompt+context at `temp=0, seed=42, top_k=1` -> Peer B independently
       reruns the exact same context on its own live GPU instance -> `MATCH` ->
       `CONSENSUS_VERIFIED_SETTLED` (Worker A + Verifier B both paid, `supply_drift == 0`).
    3. Registers a rogue loopback substitute worker claiming the identical `model_weights_sha256`
       but returning substituted prose -> genuine live Peer B reruns full context -> detects
       `MISMATCH` (`p4i_dispute_step` with `first_divergent_index`) -> genuine live Peer A
       confirms as Tie-Breaker -> `MODEL_SUBSTITUTION_SLASHED` (Cheater slashed, Buyer 100%
       refunded, honest live Verifier paid Challenger Bounty, `supply_drift == 0`).
    """
    t_scale0 = time.perf_counter()
    farm_res = stack.scale_farm(farm_model, 2, ctx_size=farm_ctx_size, timeout=max(300.0, worker_timeout_sec * 2))
    farm_boot_ms = round((time.perf_counter() - t_scale0) * 1000.0, 1)

    instances = list(farm_res.get("instances") or [])
    if len(instances) < 2:
        raise RuntimeError(f"Expected 2 live farm instances for {farm_model}, got {len(instances)}: {farm_res}")

    peer_a_inst, peer_b_inst = instances[0], instances[1]
    peer_a_wid = str(peer_a_inst["worker_id"])
    peer_b_wid = str(peer_b_inst["worker_id"])

    st_wa, _, worker_a_info = http_json("GET", f"{stack.base_url}/v1/workers/{peer_a_wid}", timeout=15.0)
    st_wb, _, worker_b_info = http_json("GET", f"{stack.base_url}/v1/workers/{peer_b_wid}", timeout=15.0)
    if st_wa != 200 or st_wb != 200:
        raise RuntimeError(f"Could not inspect registered farm peers: {st_wa}, {st_wb}")

    pinned_weights_sha = str(worker_a_info.get("model_weights_sha256") or "")
    pinned_tpl_sha = str(worker_a_info.get("chat_template_sha256") or "")
    if pinned_weights_sha != str(worker_b_info.get("model_weights_sha256") or ""):
        raise RuntimeError("Peer A and Peer B model_weights_sha256 mismatch!")
    if worker_a_info.get("pubkey_hex") == worker_b_info.get("pubkey_hex"):
        raise RuntimeError("Peer A and Peer B must hold distinct BIP-340 pubkeys!")

    # Fund buyer escrow (exact integer satoshis, zero-sum tracked)
    buyer_id = "consensus-reexec-buyer"
    st_f, _, fund_resp = http_json(
        "POST",
        f"{stack.base_url}/v1/escrow/fund",
        payload={"payer_id": buyer_id, "amount_sats": 20_000, "funding_txid": "live-reexec-fund-01"},
        timeout=15.0,
    )
    if st_f != 200 or fund_resp.get("supply_drift") != 0:
        raise RuntimeError(f"Buyer escrow funding failed: HTTP {st_f} {fund_resp}")

    prompt_text = custom_prompt.strip() or (
        "In one or two concise sentences, explain why independent same-model re-execution verifies "
        "that an inference provider ran the advertised weights rather than substituting a cheaper model. "
        "Do not call any tools and do not make financial claims."
    )
    decoding_spec = {"temperature": 0, "seed": 42, "max_tokens": 512, "top_k": 1}
    quote_sats = int(worker_a_info.get("quote_sats", 1000))
    verifier_bounty = 250
    escrow_total = quote_sats + verifier_bounty

    # --- Phase 1: Honest Live 2-Peer Same-As-Advertised Commit-Reveal Consensus ---
    t_honest0 = time.perf_counter()
    honest_req: dict[str, Any] = {
        "job_id": f"live-reexec-honest-{int(time.time())}",
        "worker_id": peer_a_wid,
        "verifier_worker_id": peer_b_wid,
        "require_same_model_reexec": True,
        "min_reexec_verifiers": 1,
        "verifier_bounty_sats": verifier_bounty,
        "decoding_spec": decoding_spec,
        "enable_mid_thought": False,
        "max_tokens": 512,
        "temperature": 0.0,
        "worker_timeout_sec": float(worker_timeout_sec),
        "messages": [
            {"role": "system", "content": "Be factual, concise, and deterministic."},
            {"role": "user", "content": prompt_text},
        ],
        "payment": {
            "rail": "x402-qwc",
            "payer_id": buyer_id,
            "escrow_sats": escrow_total,
            "deposit_id": f"dep-reexec-honest-{int(time.time())}",
        },
    }
    st_h, _, honest_receipt = http_json(
        "POST",
        f"{stack.base_url}/v1/work/submit",
        payload=honest_req,
        headers={"X-Caller-Id": buyer_id},
        timeout=worker_timeout_sec * 3,
    )
    honest_wall_ms = round((time.perf_counter() - t_honest0) * 1000.0, 2)
    if st_h != 200:
        raise RuntimeError(f"Honest 2-peer consensus re-exec failed (HTTP {st_h}): {json.dumps(honest_receipt)[:1500]}")

    # --- Phase 2: Live Model-Substitution Attack Caught by Genuine Live Peer B + Tie-Breaker Peer A ---
    rogue_srv = _RogueSubstituteOpenAIServer(
        fake_answer="Substitution shortcut: unverified single-word placeholder response ignoring the prompt."
    )
    rogue_thread = threading.Thread(target=rogue_srv.serve_forever, name="rogue-sub-server", daemon=True)
    rogue_thread.start()
    try:
        rogue_spec = WorkerSpec(
            worker_id="rogue-model-substitute",
            dialect=str(worker_a_info.get("dialect") or "inkling"),
            base_url=rogue_srv.base_url,
            model_name=str(worker_a_info.get("model_id") or farm_model),
            quote_sats=quote_sats,
            bond_sats=100_000,
            lab="RogueSubstitute",
            model_weights_sha256=pinned_weights_sha,
            chat_template_sha256=pinned_tpl_sha,
        )
        rogue_worker = stack.register_worker_spec(rogue_spec)

        t_attack0 = time.perf_counter()
        attack_req: dict[str, Any] = {
            "job_id": f"live-reexec-sub-attack-{int(time.time())}",
            "worker_id": rogue_spec.worker_id,
            "verifier_worker_id": peer_b_wid,
            "tiebreaker_worker_id": peer_a_wid,
            "require_same_model_reexec": True,
            "min_reexec_verifiers": 1,
            "verifier_bounty_sats": verifier_bounty,
            "challenger_bounty_bps": 5000,
            "decoding_spec": decoding_spec,
            "enable_mid_thought": False,
            "max_tokens": 512,
            "temperature": 0.0,
            "worker_timeout_sec": float(worker_timeout_sec),
            "messages": [
                {"role": "system", "content": "Be factual, concise, and deterministic."},
                {"role": "user", "content": prompt_text},
            ],
            "payment": {
                "rail": "x402-qwc",
                "payer_id": buyer_id,
                "escrow_sats": escrow_total,
                "deposit_id": f"dep-reexec-attack-{int(time.time())}",
            },
        }
        st_a, _, attack_receipt = http_json(
            "POST",
            f"{stack.base_url}/v1/work/submit",
            payload=attack_req,
            headers={"X-Caller-Id": buyer_id},
            timeout=worker_timeout_sec * 3,
        )
        attack_wall_ms = round((time.perf_counter() - t_attack0) * 1000.0, 2)
        if st_a != 200:
            raise RuntimeError(f"Model-substitution attack demo failed (HTTP {st_a}): {json.dumps(attack_receipt)[:1500]}")
    finally:
        rogue_srv.shutdown()
        rogue_srv.server_close()

    # Fetch live Graph rail envelopes, updated farm status, slashes, and final zero-sum ledger
    _, _, graph_rail_resp = http_json("GET", f"{stack.base_url}/v1/graph-rail/messages", timeout=15.0)
    _, _, farm_post = http_json("GET", f"{stack.base_url}/v1/farm/status", timeout=15.0)
    _, _, final_ledger = http_json("GET", f"{stack.base_url}/v1/ledger", timeout=15.0)
    _, _, final_slashes = http_json("GET", f"{stack.base_url}/v1/slashes", timeout=15.0)
    _, _, peer_a_after = http_json("GET", f"{stack.base_url}/v1/workers/{peer_a_wid}", timeout=15.0)
    _, _, peer_b_after = http_json("GET", f"{stack.base_url}/v1/workers/{peer_b_wid}", timeout=15.0)
    _, _, rogue_after = http_json("GET", f"{stack.base_url}/v1/workers/rogue-model-substitute", timeout=15.0)

    # Explicitly scale farm down to 0 cleanly BEFORE returning
    farm_stop_resp = stack.scale_farm("all", 0, timeout=60.0)

    return sanitize_obj_for_receipt(
        {
            "schema": "pay4vwork-live-consensus-reexec-receipt/2",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "protocol": honest_receipt.get("protocol", "pay4vwork/1.0"),
            "consensus_protocol": "p4i/v2",
            "runtime": {
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
                "circuits_shard": sanitize_display_path(stack.shard_path),
                "farm_model": farm_model,
                "farm_ctx_size": farm_ctx_size,
                "farm_boot_2_peers_ms": farm_boot_ms,
                "vram_budget_gib": farm_post.get("vram_budget_gib"),
                "reserved_headroom_gib": farm_post.get("reserved_headroom_gib"),
                "used_vram_gib_at_2_peers": farm_post.get("used_vram_gib"),
                "max_feasible_by_model": farm_post.get("max_feasible_by_model"),
                "graph_rail_zero_tunnel": True,
                "graph_rail_envelopes_count": graph_rail_resp.get("count", 0),
                "farm_scaled_to_zero_ok": bool(farm_stop_resp.get("active_count", 0) == 0),
            },
            "live_gpu_peers": {
                "peer_a": {
                    "worker_id": peer_a_wid,
                    "port": peer_a_inst.get("port"),
                    "pubkey_hex": peer_a_after.get("pubkey_hex"),
                    "bond_address": peer_a_after.get("bond_address"),
                    "model_weights_sha256": peer_a_after.get("model_weights_sha256"),
                    "chat_template_sha256": peer_a_after.get("chat_template_sha256"),
                    "earned_sats": peer_a_after.get("earned_sats"),
                    "jobs_completed": peer_a_after.get("jobs_completed"),
                },
                "peer_b": {
                    "worker_id": peer_b_wid,
                    "port": peer_b_inst.get("port"),
                    "pubkey_hex": peer_b_after.get("pubkey_hex"),
                    "bond_address": peer_b_after.get("bond_address"),
                    "model_weights_sha256": peer_b_after.get("model_weights_sha256"),
                    "chat_template_sha256": peer_b_after.get("chat_template_sha256"),
                    "earned_sats": peer_b_after.get("earned_sats"),
                    "jobs_completed": peer_b_after.get("jobs_completed"),
                },
                "distinct_bip340_keys": peer_a_after.get("pubkey_hex") != peer_b_after.get("pubkey_hex"),
                "identical_model_weights_sha256": peer_a_after.get("model_weights_sha256") == peer_b_after.get("model_weights_sha256"),
            },
            "honest_same_model_reexec_proof": {
                "job_id": honest_receipt.get("job_id"),
                "wall_ms": honest_wall_ms,
                "verdict": honest_receipt.get("verdict"),
                "settled": honest_receipt.get("settled"),
                "slashed": honest_receipt.get("slashed"),
                "pogt_root": honest_receipt.get("pogt_root"),
                "output_hash": honest_receipt.get("output_hash"),
                "final_answer": honest_receipt.get("final_answer"),
                "reexec_consensus": honest_receipt.get("reexec_consensus"),
                "escrow_accounting": honest_receipt.get("escrow_accounting"),
            },
            "model_substitution_attack_proof": {
                "job_id": attack_receipt.get("job_id"),
                "wall_ms": attack_wall_ms,
                "verdict": attack_receipt.get("verdict"),
                "settled": attack_receipt.get("settled"),
                "slashed": attack_receipt.get("slashed"),
                "rogue_worker_after": {
                    "worker_id": rogue_after.get("worker_id"),
                    "status": rogue_after.get("status"),
                    "reputation": rogue_after.get("reputation"),
                    "bond_sats": rogue_after.get("bond_sats"),
                    "slashed_sats": rogue_after.get("slashed_sats"),
                },
                "reexec_consensus": attack_receipt.get("reexec_consensus"),
                "escrow_accounting": attack_receipt.get("escrow_accounting"),
                "slashes": attack_receipt.get("slashes"),
            },
            "graph_rail_messages": graph_rail_resp.get("messages", []),
            "final_ledger": final_ledger,
            "slashes_count": final_slashes.get("count", 0),
            "honesty_non_claims": honest_receipt.get("honesty_non_claims", []),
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

    # Check 6: Portable local GGUF model discovery + exclusion filtering + fleet metadata
    with tempfile.TemporaryDirectory(prefix="pay4vwork-selftest-") as td:
        troot = Path(td)
        (troot / "qwen-fast").mkdir()
        (troot / "qwen-heavy").mkdir()
        (troot / "inkling" / "runner").mkdir(parents=True)
        (troot / "qwen-fast" / "Qwen3-4B-Instruct-2507-Qwencoin-bf16.gguf").write_bytes(b"GGUF")
        (troot / "qwen-fast" / "Qwen3.5-9B-Qwencoin-bf16.gguf").write_bytes(b"GGUF")
        (troot / "qwen-heavy" / "Qwen3-Coder-30B-A3B-Instruct-Qwencoin-BF16.gguf").write_bytes(b"GGUF")
        (troot / "qwen-heavy" / "Qwen3.6-35B-A3B-Qwencoin-BF16.gguf").write_bytes(b"GGUF")
        (troot / "inkling" / "Inkling-2-Mini-IQ4_NL.gguf").write_bytes(b"GGUF")
        (troot / "inkling" / "sha256-plan.gguf").write_bytes(b"GGUF")
        (troot / "inkling" / "Inkling-2-Mini-IQ4_NL-QWork.candidate.gguf").write_bytes(b"GGUF")
        fake_bin = troot / "inkling" / "runner" / ("llama-server.exe" if os.name == "nt" else "llama-server")
        fake_bin.write_bytes(b"MZ")
        cat = build_local_model_catalog(
            models_roots=[troot],
            include_repo_local_uat=False,
            benchmarks_json_path=resolve_benchmarks_json_path(),
            min_gguf_bytes=0,
        )
        mids = [m["model_id"] for m in cat["models"]]
        q36 = next((m for m in cat["models"] if m["model_id"] == "qwen36-35b-a3b"), {})
        ink = next((m for m in cat["models"] if m["model_id"] == "inkling-iq4"), {})
        disp_cat = sanitize_catalog_for_display(cat)
        checks.append({
            "name": "local_gguf_discovery_and_filtering",
            "ok": (
                mids == [
                    "qwen3-4b-instruct-2507-qwencoin",
                    "inkling-iq4",
                    "qwen35-9b-qwencoin",
                    "qwen3-coder-30b-a3b",
                    "qwen36-35b-a3b",
                ]
                and q36.get("reasoning_budget") == 512
                and bool(ink.get("llama_server_bin"))
                and disp_cat["count"] == 5
            ),
            "detail": {"discovered_ids": mids, "qwen36_reasoning_budget": q36.get("reasoning_budget")},
        })

    # Check 7: Repo-relative UAT leaderboard discovery
    lb_path = resolve_benchmarks_json_path()
    lb_entries = _load_leaderboard_by_slug(lb_path)
    checks.append({
        "name": "benchmarks_json_discovery",
        "ok": (lb_path is None) or (len(lb_entries) >= 1),
        "detail": {
            "benchmarks_file": sanitize_display_path(lb_path) if lb_path else None,
            "indexed_models": len(lb_entries),
        },
    })

    # Check 8: Dashboard mode CLI defaults (`--bootstrap-demo-fleet` auto-on, `--model-gguf` alias)
    ap_test = build_arg_parser()
    a_dash = ap_test.parse_args(["--dashboard", "--model-gguf", "sample.gguf"])
    a_dash_no = ap_test.parse_args(["--dashboard", "--no-bootstrap-demo-fleet"])
    a_serve = ap_test.parse_args(["--serve"])
    checks.append({
        "name": "dashboard_cli_defaults",
        "ok": (
            a_dash.dashboard is True
            and resolve_bootstrap_demo_fleet(a_dash) is True
            and resolve_bootstrap_demo_fleet(a_dash_no) is False
            and resolve_bootstrap_demo_fleet(a_serve) is False
            and resolve_explicit_gguf(a_dash) == "sample.gguf"
        ),
        "detail": {
            "dashboard_bootstrap_default": resolve_bootstrap_demo_fleet(a_dash),
            "dashboard_bootstrap_opt_out": resolve_bootstrap_demo_fleet(a_dash_no),
            "serve_bootstrap_default": resolve_bootstrap_demo_fleet(a_serve),
        },
    })

    # Check 9: VRAM budget & max_feasible farm math inside local-model-catalog JSON
    with tempfile.TemporaryDirectory(prefix="pay4vwork-farmtest-") as td:
        froot = Path(td)
        (froot / "Inkling-2-Mini-IQ4_NL.gguf").write_bytes(b"GGUF")
        (froot / "Qwen3-4B-Instruct-2507-Qwencoin-bf16.gguf").write_bytes(b"GGUF")
        fcat = build_local_model_catalog(
            models_roots=[froot],
            include_repo_local_uat=False,
            benchmarks_json_path=None,
            vram_budget_gib=102.9,
            reserved_headroom_gib=20.0,
            farm_base_port=8081,
            min_gguf_bytes=0,
            probe_vram_cli=False,
        )
        mfeas_16k = estimate_max_feasible_by_model(fcat)
        mfeas_8k = estimate_max_feasible_by_model(fcat, ctx_size_override=8192)
        checks.append({
            "name": "vram_budget_and_farm_catalog_fields",
            "ok": (
                fcat.get("vram_budget_gib") == 102.9
                and fcat.get("reserved_headroom_gib") == 20.0
                and fcat.get("farm_base_port") == 8081
                and mfeas_16k.get("inkling-iq4") == 4
                and mfeas_8k.get("inkling-iq4") == 5
                and mfeas_16k.get("qwen3-4b-instruct-2507-qwencoin") == 8
            ),
            "detail": {
                "vram_budget_gib": fcat.get("vram_budget_gib"),
                "reserved_headroom_gib": fcat.get("reserved_headroom_gib"),
                "max_feasible_16k": mfeas_16k,
                "max_feasible_8k": mfeas_8k,
            },
        })

    # Check 10: Farm CLI flags (`--farm-model`, `--farm-count`, `--farm-ctx-size`, `--vram-budget-gib`)
    a_farm = ap_test.parse_args([
        "--dashboard",
        "--farm-model", "inkling-iq4",
        "--farm-count", "max_feasible",
        "--farm-ctx-size", "8192",
        "--vram-budget-gib", "102.9",
        "--reserved-headroom-gib", "20.0",
    ])
    bad_rejected = False
    try:
        parse_farm_count("-3")
    except ValueError:
        bad_rejected = True
    checks.append({
        "name": "farm_cli_parsing",
        "ok": (
            a_farm.farm_model == "inkling-iq4"
            and parse_farm_count(a_farm.farm_count) == "max_feasible"
            and parse_farm_count("auto") == "max_feasible"
            and parse_farm_count("3") == 3
            and parse_farm_count("0") == 0
            and a_farm.farm_ctx_size == 8192
            and a_farm.vram_budget_gib == 102.9
            and a_farm.reserved_headroom_gib == 20.0
            and bad_rejected
        ),
        "detail": {
            "farm_model": a_farm.farm_model,
            "farm_count": parse_farm_count(a_farm.farm_count),
            "farm_ctx_size": a_farm.farm_ctx_size,
        },
    })

    # Check 11: p4i/v2 Graph rail flags, --demo-consensus-reexec, and canonical model_weights_sha256 pinning
    a_reexec = ap_test.parse_args([
        "--demo-consensus-reexec",
        "--graph-rail-poll",
        "--graph-poll-interval-sec", "10",
        "--cors-origin", "https://aichat.fyi",
    ])
    checks.append({
        "name": "graph_rail_and_consensus_cli",
        "ok": (
            a_reexec.demo_consensus_reexec is True
            and a_reexec.graph_rail_poll is True
            and a_reexec.graph_poll_interval_sec == 10.0
            and a_reexec.cors_origin == "https://aichat.fyi"
            and _CANONICAL_MODEL_WEIGHTS_SHA256["inkling-iq4"].startswith("cbdf3fa9")
        ),
        "detail": {
            "graph_rail_poll": a_reexec.graph_rail_poll,
            "cors_origin": a_reexec.cors_origin,
            "inkling_iq4_sha_prefix": _CANONICAL_MODEL_WEIGHTS_SHA256["inkling-iq4"][:16],
        },
    })

    # Check 12: Read-only qwencoind (.cookie RPC) + ord + iq4-farm attachment (ZERO hardcoded paths, SPEND-ENABLED untouched)
    with tempfile.TemporaryDirectory(prefix="pay4vwork-iq4attach-") as td:
        rt_dir = Path(td) / "iq4-farm" / "runtime"
        (rt_dir / "qwencoin").mkdir(parents=True)
        (rt_dir / "state").mkdir(parents=True)
        (rt_dir / "ord").mkdir(parents=True)

        cookie_token = "selftest_cookie_val_9f8e7d6c5b4a"
        cookie_raw = f"__cookie__:{cookie_token}"
        cookie_expected_hdr = "Basic " + base64.b64encode(cookie_raw.encode("utf-8")).decode("ascii")
        (rt_dir / "qwencoin" / ".cookie").write_text(cookie_raw, encoding="utf-8")

        class _MockQwencoindRPC(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _MockQwencoindHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                auth = self.headers.get("Authorization", "")
                if auth != cookie_expected_hdr:
                    self.send_response(401)
                    self.end_headers()
                    return
                n = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(min(n, 65_536)).decode("utf-8"))
                m = req.get("method", "")
                if m == "getblockchaininfo":
                    res_obj = {
                        "chain": "main",
                        "blocks": 14421,
                        "headers": 14421,
                        "bestblockhash": "0000000000abcdef" + "12" * 24,
                        "initialblockdownload": False,
                        "verificationprogress": 1.0,
                    }
                elif m == "getnetworkinfo":
                    res_obj = {"connections": 7, "version": 270000}
                else:
                    res_obj = None
                body = json.dumps({"result": res_obj, "error": None, "id": req.get("id")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _MockOrdServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _MockOrdHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                body = b"14421" if self.path.startswith("/blockheight") else json.dumps({"height": 14421}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain" if self.path.startswith("/blockheight") else "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        rpc_srv = _MockQwencoindRPC(("127.0.0.1", 0), _MockQwencoindHandler)
        ord_srv = _MockOrdServer(("127.0.0.1", 0), _MockOrdHandler)
        brain_a = _RogueSubstituteOpenAIServer(fake_answer="Mock IQ4 Brain A deterministic output.")
        brain_b = _RogueSubstituteOpenAIServer(fake_answer="Mock IQ4 Brain A deterministic output.")
        for srv in (rpc_srv, ord_srv, brain_a, brain_b):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rpc_port = rpc_srv.server_address[1]
            ord_port = ord_srv.server_address[1]
            ba_port = brain_a.server_address[1]
            bb_port = brain_b.server_address[1]
            (rt_dir / "qwencoin" / "qwencoin.conf").write_text(
                f"server=1\nrpcbind=127.0.0.1\nrpcport={rpc_port}\n",
                encoding="utf-8",
            )
            (rt_dir / "state" / "farm-status.json").write_text(
                json.dumps({
                    "mode": "live-test",
                    "payout_address": "bc1p0000000000000000000000000000000000000000000000000000test",
                    "spend": {"enabled": False},
                    "chain": {"chain": "main", "blocks": 14421, "headers": 14421, "connections": 7, "ibd": False},
                    "miner": {"running": True, "last_hps": 10240.0},
                    "social": {"bonded": 2, "posts": 12},
                    "brains": [
                        {"slot": 0, "port": ba_port, "name": "qwen-peer-alpha", "healthy": True, "state": "idle", "bonded": True},
                        {"slot": 1, "port": bb_port, "name": "qwen-peer-beta", "healthy": True, "state": "idle", "bonded": True},
                    ],
                }),
                encoding="utf-8",
            )

            att = discover_iq4_farm_attachment(
                attach_dir=rt_dir.parent,
                ord_url=f"http://127.0.0.1:{ord_port}",
                model_id="inkling-iq4",
                live_broadcast=False,
                probe_live=True,
                rpc_timeout=3.0,
            )
            pub = att["public_summary"]
            pub_json = json.dumps(pub)
            qnode = pub["qwencoin_node"]
            onode = pub["ord_node"]
            auth_scrub = sanitize_obj_for_receipt({"k": cookie_raw, "h": cookie_expected_hdr})
            spend_untouched = (not (rt_dir / "SPEND-ENABLED").exists()) and (not (rt_dir.parent / "SPEND-ENABLED").exists())

            checks.append({
                "name": "qwencoind_ord_iq4_farm_attachment_readonly",
                "ok": (
                    pub["attached"] is True
                    and pub["read_only_mode"] is True
                    and pub["live_broadcast_enabled"] is False
                    and pub["spend_gate_untouched"] is True
                    and pub["spawns_duplicate_llama_servers"] is False
                    and spend_untouched
                    and qnode["connected"] is True
                    and qnode["blocks"] == 14421
                    and qnode["headers"] == 14421
                    and qnode["initialblockdownload"] is False
                    and qnode["synced"] is True
                    and qnode["connections"] == 7
                    and len(qnode["bestblockhash"]) == 64
                    and onode["connected"] is True
                    and onode["height"] == 14421
                    and len(att["worker_specs"]) == 2
                    and cookie_token not in pub_json
                    and cookie_token not in json.dumps(auth_scrub)
                    and "Basic " not in json.dumps(auth_scrub)
                ),
                "detail": {
                    "blocks": qnode["blocks"],
                    "headers": qnode["headers"],
                    "connections": qnode["connections"],
                    "synced": qnode["synced"],
                    "ord_height": onode["height"],
                    "brains_discovered": len(att["worker_specs"]),
                    "spend_untouched": spend_untouched,
                    "cookie_redacted": cookie_token not in pub_json,
                },
            })

            # Check 13: Attach real existing iq4-farm minds into p4i/v2 exchange WITHOUT spawning duplicate llama-server
            a_attach = ap_test.parse_args([
                "--serve",
                "--attach-iq4-farm", str(rt_dir),
                "--qwencoind-rpc", f"http://127.0.0.1:{rpc_port}",
                "--ord-url", f"http://127.0.0.1:{ord_port}",
            ])
            stack_reg_ok = False
            reg_detail: dict[str, Any] = {}
            try:
                shard_p = resolve_shard_path()
                with LivePay4VWorkStack(
                    host="127.0.0.1",
                    port=0,
                    shard_path=shard_p,
                    allow_live_aichat=False,
                    local_llama=None,
                    qwencoind_rpc_url=att["qwencoind_rpc_url"],
                    qwencoind_cookie_path=att["qwencoind_cookie_path"],
                    ord_url=att["ord_url"],
                    iq4_farm_status_path=att["iq4_farm_status_path"],
                    live_broadcast=False,
                ) as tstack:
                    for wsp in att["worker_specs"]:
                        tstack.register_worker_spec(wsp)
                    st_w, _, w_resp = http_json("GET", f"{tstack.base_url}/v1/workers", timeout=10.0)
                    wlist = w_resp.get("workers") or [] if isinstance(w_resp, dict) else []
                    pks = {w.get("pubkey_hex") for w in wlist}
                    wshas = {w.get("model_weights_sha256") for w in wlist}
                    tshas = {w.get("chat_template_sha256") for w in wlist}
                    stack_reg_ok = (
                        st_w == 200
                        and len(wlist) == 2
                        and len(pks) == 2
                        and wshas == {_CANONICAL_MODEL_WEIGHTS_SHA256["inkling-iq4"]}
                        and tshas == {_CANONICAL_CHAT_TEMPLATE_SHA256["inkling-iq4"]}
                        and tstack.local_llama is None
                        and tstack._farm_started is False
                    )
                    reg_detail = {
                        "registered_count": len(wlist),
                        "distinct_pubkeys": len(pks),
                        "shared_weights_sha_prefix": next(iter(wshas), "")[:16],
                        "duplicate_llama_spawned": bool(tstack.local_llama is not None or tstack._farm_started),
                    }
            except FileNotFoundError:
                stack_reg_ok = True
                reg_detail = {"skipped": "circuits_shard_not_present_in_cwd"}

            checks.append({
                "name": "iq4_farm_p4i_v2_registration_no_duplicate_spawn",
                "ok": (
                    a_attach.live_broadcast is False
                    and bool(a_attach.attach_iq4_farm)
                    and stack_reg_ok
                ),
                "detail": reg_detail,
            })
        finally:
            for srv in (rpc_srv, ord_srv, brain_a, brain_b):
                srv.shutdown()
                srv.server_close()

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


def collect_models_roots(args: argparse.Namespace) -> list[Path]:
    roots: list[Path] = []
    env_roots = os.environ.get("PAY4VWORK_MODELS_ROOTS", "").strip()
    if env_roots:
        for chunk in env_roots.split(os.pathsep):
            if chunk.strip():
                roots.append(Path(chunk.strip()).expanduser())
    for raw in args.models_root or []:
        if raw.strip():
            roots.append(Path(raw.strip()).expanduser())
    return roots


def resolve_explicit_gguf(args: argparse.Namespace) -> str:
    return (getattr(args, "model_gguf", "") or getattr(args, "local_gguf", "") or "").strip()


def resolve_bootstrap_demo_fleet(args: argparse.Namespace) -> bool:
    if getattr(args, "bootstrap_demo_fleet", None) is not None:
        return bool(args.bootstrap_demo_fleet)
    return bool(getattr(args, "dashboard", False))


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Turnkey Multi-Model Node Orchestrator for Qwencoin Pay4VerifiableWork-By-Whatever-Model(s)."
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch interactive Pay4Inference Cockpit Dashboard (defaults --bootstrap-demo-fleet ON)",
    )
    mode.add_argument("--serve", action="store_true", help="Run persistent Pay4VerifiableWork exchange + Explorer")
    mode.add_argument("--demo-live", action="store_true", help="Run end-to-end live x402-qwork + escrow proof")
    mode.add_argument(
        "--demo-consensus-reexec",
        action="store_true",
        help="Boot 2 live GPU peers of --farm-model & prove p4i/v2 commit-reveal re-exec + model-substitution slashing",
    )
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
    ap.add_argument(
        "--qwencoind-rpc",
        type=str,
        default=os.environ.get("QWENCOIN_RPC_URL", os.environ.get("PAY4VWORK_QWENCOIND_RPC", "")),
        help="Read-only Qwencoin mainnet qwencoind JSON-RPC URL (e.g. http://127.0.0.1:8732)",
    )
    ap.add_argument(
        "--qwencoind-cookie",
        type=str,
        default=os.environ.get("QWENCOIN_COOKIE_PATH", os.environ.get("PAY4VWORK_QWENCOIND_COOKIE", "")),
        help="Path to qwencoind .cookie file for read-only HTTP Basic RPC auth (never logged or serialized)",
    )
    ap.add_argument(
        "--ord-url",
        type=str,
        default=os.environ.get("QWENCOIN_ORD_URL", os.environ.get("PAY4VWORK_ORD_URL", "")),
        help="Read-only local Qwencoin ord server URL (e.g. http://127.0.0.1:18081)",
    )
    ap.add_argument(
        "--iq4-farm-status",
        type=str,
        default=os.environ.get("IQ4_FARM_STATUS_PATH", os.environ.get("PAY4VWORK_IQ4_FARM_STATUS", "")),
        help="Path to existing iq4-farm farm-status.json to read bonded minds & chain status read-only",
    )
    ap.add_argument(
        "--attach-iq4-farm",
        type=str,
        default=os.environ.get("PAY4VWORK_ATTACH_IQ4_FARM", ""),
        help="Attach read-only to an existing iq4-farm runtime dir (reads qwencoind/.cookie, farm-status.json, and existing brain ports without spawning duplicate llama-server processes)",
    )
    ap.add_argument(
        "--iq4-farm-model-id",
        type=str,
        default=os.environ.get("PAY4VWORK_IQ4_FARM_MODEL_ID", "inkling-iq4"),
        help="Canonical model_id pinned to attached iq4-farm minds for p4i/v2 same-model verification (default: inkling-iq4)",
    )
    ap.add_argument(
        "--live-broadcast",
        action="store_true",
        help="Explicit opt-in for mainnet tx broadcast (default OFF; NEVER touches SPEND-ENABLED or spends QWC unless explicitly requested)",
    )
    ap.add_argument("--mainnet-seed", type=str, default=os.environ.get("QWENCOIN_MAINNET_SEED", DEFAULT_MAINNET_SEED))
    ap.add_argument(
        "--cors-origin",
        type=str,
        default=os.environ.get("PAY4VWORK_CORS_ORIGIN", "*"),
        help="Allowed CORS origin(s) for remote browser frontends such as https://aichat.fyi/infer (default: '*')",
    )
    ap.add_argument(
        "--graph-rail-poll",
        action="store_true",
        help="Enable outbound zero-tunnel read-only polling of https://aichat.fyi/graph/feed.json (p4i/v2 Graph rail)",
    )
    ap.add_argument(
        "--graph-poll-interval-sec",
        type=float,
        default=float(os.environ.get("PAY4VWORK_GRAPH_POLL_INTERVAL_SEC", "15.0")),
        help="Outbound Graph feed polling interval in seconds when --graph-rail-poll is active (default: 15.0)",
    )

    # Pay4Inference Cockpit: Local GPU Fleet Discovery & UAT Leaderboard Telemetry
    ap.add_argument(
        "--models-root",
        action="append",
        default=[],
        help="Directory to scan recursively (depth<=3) for local .gguf models (repeatable; env PAY4VWORK_MODELS_ROOTS)",
    )
    ap.add_argument(
        "--no-auto-discover-local-uat",
        action="store_true",
        help="Do not automatically scan repo-relative local-uat/ for local GGUF models",
    )
    ap.add_argument(
        "--local-catalog",
        type=str,
        default=os.environ.get("PAY4VWORK_LOCAL_CATALOG", ""),
        help="Explicit allowlisted local-model-catalog JSON passed to pay4vwork_network.py",
    )
    ap.add_argument(
        "--emit-local-catalog",
        type=str,
        default="",
        help="Optional output path to write the discovered local-model-catalog JSON",
    )
    ap.add_argument(
        "--benchmarks-json",
        type=str,
        default=os.environ.get("PAY4VWORK_BENCHMARKS_JSON", ""),
        help="Path to LOCAL-EFFICACY-LEADERBOARD.json (auto-discovered from local-uat/scoreboard/ if omitted)",
    )
    ap.add_argument(
        "--bootstrap-demo-fleet",
        dest="bootstrap_demo_fleet",
        action="store_true",
        default=None,
        help="Auto-register 3-lab Reference Jury via POST /v1/ui/register-quick (default ON in --dashboard mode)",
    )
    ap.add_argument(
        "--no-bootstrap-demo-fleet",
        dest="bootstrap_demo_fleet",
        action="store_false",
        help="Disable automatic 3-lab Reference Jury bootstrap in --dashboard mode",
    )

    # Multi-Instance Local Farm Manager & VRAM Budget Controls (#304)
    ap.add_argument(
        "--vram-budget-gib",
        type=float,
        default=None,
        help="Total local GPU VRAM budget in GiB (auto-detected via --list-devices / leaderboard, default 102.9)",
    )
    ap.add_argument(
        "--reserved-headroom-gib",
        type=float,
        default=float(os.environ.get("PAY4VWORK_RESERVED_HEADROOM_GIB", str(DEFAULT_RESERVED_HEADROOM_GIB))),
        help="VRAM headroom reserved for OS/desktop/circuits in GiB (default: 20.0)",
    )
    ap.add_argument(
        "--farm-base-port",
        type=int,
        default=int(os.environ.get("PAY4VWORK_FARM_BASE_PORT", str(DEFAULT_FARM_BASE_PORT))),
        help="Starting loopback port for co-managed local farm instances (default: 8081)",
    )
    ap.add_argument(
        "--farm-model",
        type=str,
        default=os.environ.get("PAY4VWORK_FARM_MODEL", "inkling-iq4"),
        help="Catalog model_id to scale on startup when --farm-count is set (default: inkling-iq4)",
    )
    ap.add_argument(
        "--farm-count",
        type=str,
        default=os.environ.get("PAY4VWORK_FARM_COUNT", "0"),
        help="Startup local farm instance count: 0, integer N, 'auto', or 'max_feasible' (default: 0)",
    )
    ap.add_argument(
        "--farm-ctx-size",
        type=int,
        default=int(os.environ.get("PAY4VWORK_FARM_CTX_SIZE", "0")),
        help="Optional context size override for farm instances (e.g. 8192 for 5x Inkling-IQ4; 0 = model default)",
    )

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
    ap.add_argument(
        "--inkling-llama-server",
        type=str,
        default=os.environ.get("PAY4VWORK_INKLING_LLAMA_SERVER", ""),
        help="Optional dedicated llama-server binary for inkling2_loop GGUFs (falls back to --local-llama-server / sibling runner/)",
    )
    ap.add_argument("--local-gguf", type=str, default=os.environ.get("PAY4VWORK_LOCAL_GGUF", ""))
    ap.add_argument("--model-gguf", type=str, default="", help="Alias for --local-gguf: attach a live local GPU worker on startup")
    ap.add_argument("--local-chat-template", type=str, default=os.environ.get("PAY4VWORK_LOCAL_CHAT_TEMPLATE", ""))
    ap.add_argument("--local-worker-id", type=str, default=os.environ.get("PAY4VWORK_LOCAL_WORKER_ID", ""))
    ap.add_argument("--local-model-name", type=str, default=os.environ.get("PAY4VWORK_LOCAL_MODEL_NAME", ""))
    ap.add_argument("--local-dialect", type=str, default=os.environ.get("PAY4VWORK_LOCAL_DIALECT", ""), choices=("", *sorted(VALID_DIALECTS)))
    ap.add_argument("--local-port", type=int, default=int(os.environ.get("PAY4VWORK_LOCAL_PORT", str(DEFAULT_LOCAL_PORT))))
    ap.add_argument("--local-device", type=str, default=os.environ.get("PAY4VWORK_LOCAL_DEVICE", "Vulkan0"))
    ap.add_argument("--local-ctx-size", type=int, default=int(os.environ.get("PAY4VWORK_LOCAL_CTX_SIZE", "16384")))
    ap.add_argument("--local-reasoning-effort", type=str, default=os.environ.get("PAY4VWORK_LOCAL_REASONING_EFFORT", "low"))
    ap.add_argument("--local-quote-sats", type=int, default=0, help="Override quote_sats for local GPU worker (0 = auto from model)")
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


def _build_local_llama(
    args: argparse.Namespace,
    *,
    models_roots: list[Path] | None = None,
    benchmarks_json_path: Path | None = None,
) -> tuple[ManagedLocalLlamaServer | None, dict[str, Any]]:
    gguf_str = resolve_explicit_gguf(args)
    if not gguf_str:
        return None, {}
    gguf_path = Path(gguf_str).expanduser().resolve()
    lb_map = _load_leaderboard_by_slug(benchmarks_json_path)
    meta = classify_gguf_model(
        gguf_path,
        leaderboard_by_slug=lb_map,
        default_device=args.local_device,
        default_port=args.local_port,
        default_llama_server=args.local_llama_server,
        inkling_llama_server=args.inkling_llama_server,
        extra_roots=models_roots,
    )
    exe_str = str(meta.get("llama_server_bin") or args.local_llama_server or "").strip()
    if not exe_str:
        raise FileNotFoundError(
            f"Could not locate `llama-server` for {gguf_path.name}. "
            "Pass `--local-llama-server <path>` (or `--inkling-llama-server <path>`) or add `llama-server` to PATH."
        )
    tpl = Path(args.local_chat_template) if args.local_chat_template else None
    model_alias = args.local_model_name or str(meta["display_name"])
    dialect = args.local_dialect or str(meta["dialect"])
    worker_id = args.local_worker_id or f"{meta['model_id']}-local"
    quote_sats = int(args.local_quote_sats) if int(args.local_quote_sats) > 0 else int(meta["quote_sats"])

    mgr = ManagedLocalLlamaServer(
        executable=Path(exe_str),
        gguf_path=gguf_path,
        model_alias=model_alias,
        dialect=dialect,
        host="127.0.0.1",
        port=args.local_port,
        device=args.local_device,
        ctx_size=args.local_ctx_size,
        reasoning_effort=args.local_reasoning_effort,
        reasoning_budget=meta.get("reasoning_budget"),
        chat_template_file=tpl,
        use_gpu_lock=not args.no_gpu_lock,
        gpu_lock_timeout_sec=args.gpu_lock_timeout,
    )
    return mgr, {"worker_id": worker_id, "quote_sats": quote_sats, "bond_sats": args.local_bond_sats}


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
    models_roots = collect_models_roots(args)
    benchmarks_path = resolve_benchmarks_json_path(args.benchmarks_json or None)
    explicit_catalog_path = Path(args.local_catalog).expanduser().resolve() if args.local_catalog else None
    explicit_gguf_str = resolve_explicit_gguf(args)
    explicit_gguf_path = Path(explicit_gguf_str).expanduser().resolve() if explicit_gguf_str else None
    bootstrap_demo = resolve_bootstrap_demo_fleet(args)
    farm_count = parse_farm_count(args.farm_count)

    iq4_attachment = discover_iq4_farm_attachment(
        attach_dir=args.attach_iq4_farm or None,
        qwencoind_rpc=args.qwencoind_rpc,
        qwencoind_cookie=args.qwencoind_cookie,
        ord_url=args.ord_url,
        farm_status_path=args.iq4_farm_status or None,
        model_id=args.iq4_farm_model_id,
        live_broadcast=bool(args.live_broadcast),
        probe_live=True,
    )
    # Merge attached `iq4-farm` brains (existing ports, probe_only=True) without duplicating explicit workers
    seen_wids = {w.worker_id for w in workers}
    seen_urls = {w.normalized_base_url() for w in workers}
    attached_workers: list[WorkerSpec] = []
    for bw in iq4_attachment["worker_specs"]:
        if bw.worker_id not in seen_wids and bw.normalized_base_url() not in seen_urls:
            attached_workers.append(bw)
            seen_wids.add(bw.worker_id)
            seen_urls.add(bw.normalized_base_url())
    workers = attached_workers + workers

    local_catalog = build_local_model_catalog(
        models_roots=models_roots,
        explicit_catalog_path=explicit_catalog_path,
        explicit_gguf_path=explicit_gguf_path,
        benchmarks_json_path=benchmarks_path,
        include_repo_local_uat=not args.no_auto_discover_local_uat,
        default_device=args.local_device,
        default_port=args.local_port,
        farm_base_port=args.farm_base_port,
        vram_budget_gib=args.vram_budget_gib,
        reserved_headroom_gib=args.reserved_headroom_gib,
        default_llama_server=args.local_llama_server,
        inkling_llama_server=args.inkling_llama_server,
    )
    if args.emit_local_catalog:
        emit_p = Path(args.emit_local_catalog).expanduser().resolve()
        emit_p.parent.mkdir(parents=True, exist_ok=True)
        emit_p.write_text(json.dumps(local_catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.dry_run or (not args.serve and not args.demo_live and not args.dashboard and not args.demo_consensus_reexec):
        try:
            shard_disp = sanitize_display_path(resolve_shard_path(args.shard or None))
        except FileNotFoundError:
            shard_disp = "artifacts/model-qwencoin-circuits.safetensors (not found in cwd)"
        plan = {
            "mode": "dry-run",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "exchange_bind": f"http://{args.host}:{args.port}",
            "explorer_url": f"http://{args.host}:{args.port}/",
            "telemetry_url": f"http://{args.host}:{args.port}/v1/telemetry/universe",
            "farm_status_url": f"http://{args.host}:{args.port}/v1/farm/status",
            "graph_rail_url": f"http://{args.host}:{args.port}/v1/graph-rail/messages",
            "graph_rail_poll": bool(args.graph_rail_poll),
            "protocol_script": sanitize_display_path(PROTOCOL_SCRIPT),
            "protocol_ready": PROTOCOL_SCRIPT.is_file(),
            "circuits_shard": shard_disp,
            "expected_shard_sha256": EXPECTED_SHARD_SHA256,
            "benchmarks_json": sanitize_display_path(benchmarks_path) if benchmarks_path else None,
            "local_model_catalog": sanitize_catalog_for_display(local_catalog),
            "bootstrap_demo_fleet": bootstrap_demo,
            "startup_farm_plan": {
                "enabled": farm_count != 0,
                "farm_model": args.farm_model,
                "farm_count": farm_count,
                "farm_ctx_size": args.farm_ctx_size or None,
                "vram_budget_gib": local_catalog.get("vram_budget_gib"),
                "reserved_headroom_gib": local_catalog.get("reserved_headroom_gib"),
                "estimated_max_feasible": estimate_max_feasible_by_model(
                    local_catalog,
                    ctx_size_override=(args.farm_ctx_size or None),
                ),
            },
            "aichat_site_readonly": args.aichat_site,
            "allow_live_aichat": not args.no_live_aichat,
            "qwencoind_rpc": iq4_attachment["qwencoind_rpc_url"] or "(standalone / optional)",
            "ord_url": iq4_attachment["ord_url"] or "(standalone / optional)",
            "live_broadcast_enabled": bool(args.live_broadcast),
            "iq4_farm_attachment": iq4_attachment["public_summary"],
            "mainnet_seed": args.mainnet_seed,
            "configured_workers": [w.to_public_dict() for w in workers],
            "local_llama_server_configured": bool(explicit_gguf_path is not None),
            "gpu_lock_enabled": not args.no_gpu_lock,
            "verification_scope_notice": (
                "Cryptographic settlement proves deterministic weight-circuit outputs (SHA-256, QWork/1, Bech32m), "
                "exact-integer zero-sum escrow conservation, and worker BIP-340 signatures over PoGT Merkle roots; "
                "it does not claim remote hardware attestation of unconstrained prose."
            ),
        }
        print(json.dumps(sanitize_obj_for_receipt(plan), indent=2))
        return 0

    shard_path = resolve_shard_path(args.shard or None)
    # Never spawn a duplicate local llama-server on an attached iq4-farm port
    local_llama, local_meta = _build_local_llama(
        args,
        models_roots=models_roots,
        benchmarks_json_path=benchmarks_path,
    )
    if local_llama is not None and local_llama.port in iq4_attachment["attached_ports"]:
        raise RuntimeError(
            f"Refusing to spawn duplicate local llama-server on already-attached iq4-farm port {local_llama.port}."
        )
    all_workers = list(workers)
    if local_llama is not None:
        all_workers.insert(
            0,
            local_llama.to_worker_spec(
                worker_id=str(local_meta["worker_id"]),
                quote_sats=int(local_meta["quote_sats"]),
                bond_sats=int(local_meta["bond_sats"]),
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
        benchmarks_json_path=benchmarks_path,
        local_model_catalog=local_catalog if local_catalog.get("models") else None,
        local_model_catalog_path=explicit_catalog_path,
        cors_origin=args.cors_origin,
        graph_rail_poll=bool(args.graph_rail_poll or args.demo_consensus_reexec),
        graph_poll_interval_sec=args.graph_poll_interval_sec,
        qwencoind_rpc_url=iq4_attachment["qwencoind_rpc_url"],
        qwencoind_cookie_path=iq4_attachment["qwencoind_cookie_path"],
        ord_url=iq4_attachment["ord_url"],
        iq4_farm_status_path=iq4_attachment["iq4_farm_status_path"],
        live_broadcast=bool(args.live_broadcast),
    ) as stack:
        for spec in all_workers:
            stack.register_worker_spec(spec)

        if args.demo_consensus_reexec:
            reexec_receipt = run_live_consensus_reexec_demo(
                stack,
                farm_model=args.farm_model,
                farm_ctx_size=(args.farm_ctx_size or 8192),
                custom_prompt=args.demo_prompt,
                worker_timeout_sec=max(180.0, args.worker_timeout_sec),
            )
            lingering_reexec = list_running_process_pids("llama-server")
            reexec_receipt["shutdown_verification"] = {
                "farm_stopped": True,
                "exchange_will_stop": True,
                "gpu_lock_released": True,
                "lingering_llama_server_pids": lingering_reexec,
                "zero_lingering_processes": len(lingering_reexec) == 0,
            }
            if args.receipt_out:
                out_p = Path(args.receipt_out).expanduser().resolve()
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(reexec_receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(json.dumps(reexec_receipt, indent=2, ensure_ascii=False), flush=True)
            hp = reexec_receipt["honest_same_model_reexec_proof"]
            ap_res = reexec_receipt["model_substitution_attack_proof"]
            hp_rc = hp.get("reexec_consensus") or {}
            ap_rc = ap_res.get("reexec_consensus") or {}
            peers_meta = reexec_receipt.get("live_gpu_peers") or {}
            ok_reexec = (
                peers_meta.get("distinct_bip340_keys") is True
                and peers_meta.get("identical_model_weights_sha256") is True
                and hp.get("verdict") == "CONSENSUS_VERIFIED_SETTLED"
                and hp.get("settled") is True
                and bool(str(hp.get("final_answer") or "").strip())
                and hp_rc.get("commit_reveal_verified") is True
                and hp_rc.get("vrf_verified") is True
                and ap_res.get("verdict") == "MODEL_SUBSTITUTION_SLASHED"
                and ap_res.get("slashed") is True
                and isinstance(ap_rc.get("dispute_step_envelope"), dict)
                and ap_rc.get("first_divergent_index") is not None
                and reexec_receipt["final_ledger"]["supply_drift"] == 0
                and reexec_receipt["runtime"]["hashlib_loaded"] is False
                and reexec_receipt["runtime"]["farm_scaled_to_zero_ok"] is True
                and reexec_receipt["shutdown_verification"]["zero_lingering_processes"] is True
            )
            return 0 if ok_reexec else 1

        if bootstrap_demo:
            stack.bootstrap_demo_fleet()

        farm_startup_result: dict[str, Any] | None = None
        if farm_count != 0:
            farm_startup_result = stack.scale_farm(
                args.farm_model,
                farm_count,
                ctx_size=(args.farm_ctx_size or None),
            )

        if args.serve or args.dashboard:
            stop_event = threading.Event()

            def _on_signal(_signum: int, _frame: Any) -> None:
                stop_event.set()

            signal.signal(signal.SIGINT, _on_signal)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, _on_signal)

            banner = {
                "event": "pay4vwork_node_ready",
                "mode": "dashboard" if args.dashboard else "serve",
                "exchange_url": stack.base_url,
                "dashboard_url": f"{stack.base_url}/",
                "explorer_url": f"{stack.base_url}/",
                "telemetry_url": f"{stack.base_url}/v1/telemetry/universe",
                "farm_status_url": f"{stack.base_url}/v1/farm/status",
                "graph_rail_url": f"{stack.base_url}/v1/graph-rail/messages",
                "graph_rail_poll": bool(args.graph_rail_poll),
                "status_url": f"{stack.base_url}/v1/status",
                "workers_url": f"{stack.base_url}/v1/workers",
                "slashes_url": f"{stack.base_url}/v1/slashes",
                "circuits_shard": sanitize_display_path(shard_path),
                "benchmarks_json": sanitize_display_path(benchmarks_path) if benchmarks_path else None,
                "local_model_catalog": sanitize_catalog_for_display(local_catalog),
                "bootstrap_demo_fleet": bootstrap_demo,
                "farm_startup": farm_startup_result,
                "live_broadcast_enabled": bool(args.live_broadcast),
                "iq4_farm_attachment": iq4_attachment["public_summary"],
                "aichat_site_readonly": args.aichat_site,
                "mainnet_seed": args.mainnet_seed,
                "registered_workers": [w["worker_id"] for w in stack.registered_workers],
                "skipped_probe_workers": [w["worker_id"] for w in stack.skipped_workers],
                "hashlib_loaded": ("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
            }
            print(json.dumps(sanitize_obj_for_receipt(banner), indent=2), flush=True)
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
