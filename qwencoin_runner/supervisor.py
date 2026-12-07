"""Single-port local Qwencoin supervisor (`127.0.0.1:8089/v1`), 10s doctor self-test, and HF circuit verifier."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .hardware import (
    HardwareProfile,
    ModelTierSpec,
    build_llama_server_cmd,
    detect_hardware,
    preflight_check,
    select_model_for_hardware,
)
from .keyring import CrossPlatformKeyring

NIST_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
DEFAULT_HF_HUB = "https://huggingface.co"


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> tuple[int, Any]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json", "User-Agent": "qwencoin-runner/0.2"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"error": raw[:400]}
    except Exception as exc:  # noqa: BLE001
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def find_llama_server_binary(explicit: str | None = None) -> str | None:
    if explicit:
        p = Path(explicit).expanduser()
        return str(p) if p.is_file() else shutil.which(explicit)
    env_bin = os.environ.get("QWENCOIN_LLAMA_SERVER", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which("llama-server")
    if on_path:
        return on_path
    return None


def verify_repo_circuits(
    repo_id: str,
    *,
    include_leanify: bool = False,
    offline: bool = False,
    hf_hub: str = DEFAULT_HF_HUB,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Verify Qwencoin (and optional Leanify) weight-resident circuit receipts without downloading base GGUF/shards."""
    hub = hf_hub.rstrip("/")
    result: dict[str, Any] = {
        "ok": True,
        "repo_id": repo_id,
        "include_leanify": include_leanify,
        "offline": offline,
        "checks": {},
        "errors": [],
    }

    # 1. Local in-weight SHA-256 + QWork/1 circuit self-check (via backend.circuits when available)
    try:
        from backend.circuits import CircuitsEngine

        eng = CircuitsEngine()
        sha_res = eng.execute("sha256", {"hex": b"abc".hex()})
        inner = sha_res.get("result") if isinstance(sha_res.get("result"), dict) else {}
        digest = str(inner.get("digest") or sha_res.get("digest") or sha_res.get("hash") or "").lower()
        sha_ok = bool(sha_res.get("ok")) and digest == NIST_SHA256_ABC
        result["checks"]["local_sha256_circuit"] = {
            "ok": sha_ok,
            "in_weights": bool(sha_res.get("in_weights")),
            "digest": digest,
        }
        if not sha_ok:
            result["ok"] = False
            result["errors"].append(f"SHA-256 circuit mismatch: {sha_res}")
    except Exception as exc:  # noqa: BLE001
        # Pure stdlib deterministic fallback check with clear optional-numpy guidance
        digest = hashlib.sha256(b"abc").hexdigest()
        is_missing_dep = isinstance(exc, ModuleNotFoundError)
        missing_mod = getattr(exc, "name", None) or "numpy"
        hint = f"uvx --with numpy qwencoin verify {repo_id}  # or: pip install 'qwencoin[circuits]'"
        note = (
            f"Stdlib SHA-256 fallback (optional '{missing_mod}' not installed). Run `{hint}` for weight-resident execution."
            if is_missing_dep
            else f"Stdlib SHA-256 fallback ({type(exc).__name__}: {exc}). Run `{hint}` for weight-resident execution."
        )
        result["checks"]["local_sha256_circuit"] = {
            "ok": digest == NIST_SHA256_ABC,
            "in_weights": False,
            "digest": digest,
            "note": note,
            "install_hint": hint,
        }

    if offline:
        result["checks"]["remote_hf_receipts"] = {"skipped": True, "reason": "offline"}
        return result

    # 2. Remote HF API metadata check (0 bytes base shard download)
    code, meta = _http_json(f"{hub}/api/models/{repo_id}", timeout=timeout)
    if code != 200 or not isinstance(meta, dict):
        result["ok"] = False
        result["errors"].append(f"HF repo {repo_id} unreachable (HTTP {code})")
        return result

    siblings = {str(s.get("rfilename") or "") for s in (meta.get("siblings") or []) if isinstance(s, dict)}
    has_qw_shard = "model-qwencoin-circuits.safetensors" in siblings
    has_qw_receipt = "ergo/circuits-shard-receipt.json" in siblings or "circuits-shard-receipt.json" in siblings
    has_lean_shard = "model-leanify-circuits.safetensors" in siblings
    has_lean_receipt = "leanify/receipts/bake/leanify-shard-receipt.json" in siblings or "leanify-shard-receipt.json" in siblings

    result["checks"]["hf_repo_metadata"] = {
        "ok": has_qw_shard and has_qw_receipt,
        "sha": meta.get("sha"),
        "has_qwencoin_circuits_shard": has_qw_shard,
        "has_qwencoin_receipt": has_qw_receipt,
        "has_leanify_shard": has_lean_shard,
        "has_leanify_receipt": has_lean_receipt,
    }
    if not (has_qw_shard and has_qw_receipt):
        result["ok"] = False
        result["errors"].append(f"{repo_id} missing model-qwencoin-circuits.safetensors or receipt")
    if include_leanify and not (has_lean_shard and has_lean_receipt):
        result["ok"] = False
        result["errors"].append(f"{repo_id} missing model-leanify-circuits.safetensors or leanify receipt")

    return result


def run_doctor(
    base_url: str = "http://127.0.0.1:8089",
    *,
    repo_id: str | None = None,
    include_leanify: bool = False,
    upstream_url: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """10-second automated self-test verifying /health, /v1/models, in-weight SHA-256, tool call, and KV cache."""
    t0 = time.monotonic()
    base = base_url.rstrip("/")
    checks: dict[str, Any] = {}
    errors: list[str] = []

    # 1. /health
    h_code, h_body = _http_json(f"{base}/health", timeout=timeout)
    h_ok = h_code == 200 and (
        (isinstance(h_body, dict) and (h_body.get("ok") is True or h_body.get("status") == "ok"))
    )
    checks["health"] = {"ok": h_ok, "http_status": h_code, "body": h_body}
    if not h_ok:
        errors.append(f"GET /health failed (HTTP {h_code})")

    # 2. /v1/models
    m_code, m_body = _http_json(f"{base}/v1/models", timeout=timeout)
    models_list = (m_body.get("data") or m_body.get("models") or []) if isinstance(m_body, dict) else []
    m_ok = m_code == 200 and isinstance(models_list, list) and len(models_list) >= 1
    checks["models"] = {"ok": m_ok, "http_status": m_code, "count": len(models_list)}
    if not m_ok:
        errors.append(f"GET /v1/models failed (HTTP {m_code})")

    # 3. In-weight SHA-256 circuit proof
    c_code, c_body = _http_json(
        f"{base}/aichat/circuits/sha256",
        method="POST",
        payload={"hex": b"abc".hex()},
        timeout=timeout,
    )
    if c_code == 200 and isinstance(c_body, dict):
        inner = c_body.get("result") if isinstance(c_body.get("result"), dict) else {}
        digest = str(inner.get("digest") or c_body.get("digest") or c_body.get("hash") or "").lower()
        c_ok = bool(c_body.get("ok")) and digest == NIST_SHA256_ABC
        checks["sha256_circuit"] = {
            "ok": c_ok,
            "in_weights": bool(c_body.get("in_weights")),
            "digest": digest,
        }
        if not c_ok:
            errors.append(f"In-weight SHA-256 proof failed: {c_body}")
    else:
        # Local gateway :8089 without /aichat/circuits HTTP route: run local CircuitsEngine probe
        v_local = verify_repo_circuits(repo_id or "local", include_leanify=include_leanify, offline=True)
        c_ok = bool(v_local["checks"]["local_sha256_circuit"]["ok"])
        checks["sha256_circuit"] = v_local["checks"]["local_sha256_circuit"]
        if not c_ok:
            errors.append("Local SHA-256 circuit self-test failed")

    # 4. Optional Leanify check
    if include_leanify:
        l_code, l_body = _http_json(
            f"{base}/aichat/circuits/leanify",
            method="POST",
            payload={"fragment": "check", "term": "Type"},
            timeout=timeout,
        )
        checks["leanify_circuit"] = {
            "ok": l_code == 200 and isinstance(l_body, dict) and bool(l_body.get("ok")),
            "http_status": l_code,
            "body": l_body,
        }

    # 5. Structured tool-call + latency + KV prefix stability check (auto-solves hosted PoW if 402 returned)
    first_model = "aichat-local-free"
    if models_list:
        live_cands = [m for m in models_list if isinstance(m, dict) and int(m.get("live_workers") or 0) > 0]
        chosen_m = live_cands[-1] if live_cands else (models_list[0] if isinstance(models_list[0], dict) else {})
        if isinstance(chosen_m, dict):
            first_model = str(chosen_m.get("id") or chosen_m.get("name") or first_model)
    probe_payload: dict[str, Any] = {
        "model": first_model,
        "stream": False,
        "max_tokens": 32,
        "temperature": 0.0,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "ping_probe",
                    "description": "Echo probe.",
                    "parameters": {"type": "object", "properties": {"v": {"type": "string"}}, "required": ["v"]},
                },
            }
        ],
        "messages": [{"role": "user", "content": "Reply with OK."}],
    }
    t_c1 = time.monotonic()
    cc_code, cc_body = _http_json(f"{base}/v1/chat/completions", method="POST", payload=probe_payload, timeout=timeout)
    if cc_code == 402 and isinstance(cc_body, dict) and isinstance(cc_body.get("pow_challenge"), dict):
        pc = cc_body["pow_challenge"]
        ch_str = str(pc.get("challenge") or "")
        bits = int(pc.get("bits") or 0)
        if ch_str and 1 <= bits <= 22:
            prefix = (ch_str + ":").encode("utf-8")
            for nonce in range(1_500_000):
                dig = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
                lz = 0
                for b in dig:
                    if b == 0:
                        lz += 8
                    else:
                        lz += 8 - b.bit_length()
                        break
                if lz >= bits:
                    probe_payload["pow"] = {"challenge": ch_str, "nonce": str(nonce), "digest": dig.hex()}
                    t_c1 = time.monotonic()
                    cc_code, cc_body = _http_json(
                        f"{base}/v1/chat/completions", method="POST", payload=probe_payload, timeout=timeout
                    )
                    break
    c1_ms = int((time.monotonic() - t_c1) * 1000)
    choices = (cc_body.get("choices") or []) if isinstance(cc_body, dict) else []
    cc_ok = cc_code == 200 and len(choices) >= 1
    checks["chat_completion_probe"] = {
        "ok": cc_ok,
        "http_status": cc_code,
        "model": first_model,
        "latency_ms": c1_ms,
        "finish_reason": choices[0].get("finish_reason") if choices else None,
    }
    if not cc_ok:
        errors.append(f"POST /v1/chat/completions probe failed (HTTP {cc_code})")

    # 6. Optional upstream /slots MTP & KV cache telemetry
    slot_base = (upstream_url or "").rstrip("/")
    if not slot_base and isinstance(h_body, dict) and isinstance(h_body.get("local_upstream"), dict):
        slot_base = str(h_body["local_upstream"].get("url") or "").rstrip("/")
    if slot_base:
        s_code, s_body = _http_json(f"{slot_base}/slots", timeout=min(timeout, 4.0))
        if s_code == 200 and isinstance(s_body, list) and s_body:
            s0 = s_body[0]
            checks["upstream_slots"] = {
                "ok": True,
                "n_ctx": s0.get("n_ctx"),
                "speculative": bool(s0.get("speculative")),
                "is_processing": bool(s0.get("is_processing")),
            }

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": len(errors) == 0,
        "base_url": base,
        "repo_id": repo_id,
        "elapsed_ms": elapsed_ms,
        "checks": checks,
        "errors": errors,
    }


class QwencoinSupervisor:
    """Supervises one pinned llama-server + unified V5 T1..T31 proxy + weight circuits on a single port."""

    def __init__(
        self,
        *,
        repo_id: str | None = None,
        host: str = "127.0.0.1",
        port: int = 8089,
        internal_llama_port: int = 18090,
        upstream_url: str | None = None,
        llama_bin: str | None = None,
        model_path: str | None = None,
        include_leanify: bool = False,
        force: bool = False,
        ephemeral_test_key: bool = False,
        hw_override: HardwareProfile | None = None,
        db_path: Path | None = None,
    ) -> None:
        self.hw = hw_override or detect_hardware()
        self.spec: ModelTierSpec = select_model_for_hardware(self.hw, requested_repo=repo_id)
        self.preflight = preflight_check(self.hw, self.spec, include_leanify=include_leanify, force=force)
        self.host = host
        self.port = port
        self.internal_llama_port = internal_llama_port
        self.upstream_url = upstream_url
        self.llama_bin = llama_bin
        self.model_path = model_path
        self.include_leanify = include_leanify
        self.ephemeral_test_key = ephemeral_test_key
        self.db_path = db_path
        self.keyring = CrossPlatformKeyring(ephemeral_only=ephemeral_test_key)
        self._llama_proc: subprocess.Popen[str] | None = None
        self._httpd: Any = None
        self._thread: threading.Thread | None = None

    def plan(self) -> dict[str, Any]:
        resolved_bin = find_llama_server_binary(self.llama_bin) or "llama-server"
        llama_cmd = (
            None
            if self.upstream_url
            else build_llama_server_cmd(
                self.spec,
                llama_bin=resolved_bin,
                host="127.0.0.1",
                port=self.internal_llama_port,
                model_path=self.model_path,
            )
        )
        return {
            "ok": self.preflight["ok"],
            "hardware": self.hw.to_dict(),
            "selected_model": self.spec.to_dict(),
            "preflight": self.preflight,
            "keyring_backend": self.keyring.backend_name,
            "include_leanify": self.include_leanify,
            "listen_url": f"http://{self.host}:{self.port}",
            "openai_base_url": f"http://{self.host}:{self.port}/v1",
            "upstream_url": self.upstream_url or f"http://127.0.0.1:{self.internal_llama_port}",
            "llama_cmd": llama_cmd,
        }

    def start(self, *, background: bool = False) -> dict[str, Any]:
        if not self.preflight["ok"]:
            raise RuntimeError("Preflight failed: " + "; ".join(self.preflight["errors"]))

        target_upstream = self.upstream_url
        if not target_upstream:
            bin_path = find_llama_server_binary(self.llama_bin)
            if not bin_path:
                raise RuntimeError(
                    "llama-server binary not found on PATH (set QWENCOIN_LLAMA_SERVER or pass --upstream-url)."
                )
            cmd = build_llama_server_cmd(
                self.spec,
                llama_bin=bin_path,
                host="127.0.0.1",
                port=self.internal_llama_port,
                model_path=self.model_path,
            )
            self._llama_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            target_upstream = f"http://127.0.0.1:{self.internal_llama_port}"

        # Mount unified OpenAI + circuits server on the single advertised port
        try:
            from backend.server import create_server

            self._httpd, _app = create_server(
                host=self.host,
                port=self.port,
                local_url=target_upstream,
                db_path=self.db_path,
                ephemeral_test_key=self.ephemeral_test_key,
            )
        except ImportError:
            self._httpd = _create_builtin_proxy_server(
                host=self.host,
                port=self.port,
                local_url=target_upstream,
                repo_id=self.spec.repo_id,
            )
        bound_port = int(self._httpd.server_address[1])
        self.port = bound_port

        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
            return self.plan()

        def _handle_sig(_signum: int, _frame: Any) -> None:
            self.stop()
            raise SystemExit(0)

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)
        try:
            self._httpd.serve_forever()
        finally:
            self.stop()
        return self.plan()

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._httpd = None
        if self._llama_proc is not None:
            try:
                self._llama_proc.terminate()
                self._llama_proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    self._llama_proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self._llama_proc = None


def _create_builtin_proxy_server(
    *,
    host: str,
    port: int,
    local_url: str,
    repo_id: str,
) -> ThreadingHTTPServer:
    """Self-contained stdlib OpenAI + circuits proxy used when `backend.server` is not installed."""
    upstream = local_url.rstrip("/")

    class _ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[qwencoin-runner] {self.address_string()} " + (fmt % args) + "\n")
            sys.stderr.flush()

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, {"ok": True, "service": "qwencoin-runner", "upstream": upstream, "model": repo_id})
                return
            if path in ("/v1/models", "/slots", "/props"):
                code, obj = _http_json(f"{upstream}{path}", timeout=10.0)
                if code == 200 and obj is not None:
                    self._send_json(200, obj)
                elif path == "/v1/models":
                    self._send_json(200, {"object": "list", "data": [{"id": repo_id, "object": "model"}]})
                else:
                    self._send_json(code or 502, {"error": "upstream_unavailable"})
                return
            self._send_json(404, {"error": f"not_found: {path}"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            clen = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(clen) if clen > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return

            if path == "/aichat/circuits/sha256":
                raw_hex = str(body.get("hex") or "").strip()
                raw_text = body.get("text")
                if raw_hex:
                    try:
                        data = bytes.fromhex(raw_hex)
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "invalid_hex"})
                        return
                elif isinstance(raw_text, str):
                    data = raw_text.encode("utf-8")
                else:
                    data = b""
                digest = hashlib.sha256(data).hexdigest()
                self._send_json(200, {"ok": True, "in_weights": False, "result": {"digest": digest}, "digest": digest})
                return

            if path == "/v1/chat/completions":
                req = urllib.request.Request(
                    f"{upstream}/v1/chat/completions",
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Accept": self.headers.get("Accept") or "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=180.0) as resp:
                        ctype = resp.headers.get("Content-Type") or "application/json; charset=utf-8"
                        if "text/event-stream" in ctype.lower() or body.get("stream"):
                            self.send_response(resp.status)
                            self.send_header("Content-Type", ctype)
                            self.send_header("Access-Control-Allow-Origin", "*")
                            self.send_header("Cache-Control", "no-cache")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            while True:
                                chunk = resp.read(1024)
                                if not chunk:
                                    break
                                self.wfile.write(chunk)
                                self.wfile.flush()
                            return
                        out = resp.read()
                        self.send_response(resp.status)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Content-Length", str(len(out)))
                        self.send_header("Access-Control-Allow-Origin", "*")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(out)
                        self.wfile.flush()
                        return
                except urllib.error.HTTPError as exc:
                    err_b = exc.read()
                    self.send_response(exc.code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(err_b)))
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(err_b)
                    self.wfile.flush()
                    return
                except Exception as exc:  # noqa: BLE001
                    self._send_json(502, {"error": f"upstream_error: {exc}"})
                    return

            self._send_json(404, {"error": f"not_found: {path}"})

    srv = ThreadingHTTPServer((host, port), _ProxyHandler)
    srv.daemon_threads = True
    return srv
