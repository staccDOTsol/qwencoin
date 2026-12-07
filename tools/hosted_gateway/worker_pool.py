"""Outbound WebSocket worker pool (AMD Z13 / RunPod GPUs, strictly isolated from personal M5) + HTTP fallback."""
from __future__ import annotations

import http.client
import json
import queue
import secrets
import select
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterator

from .worker_auth import build_bip340_worker_headers
from .ws_proto import WSConnection, WebSocketClosed, connect_websocket_client


@dataclass
class ConnectedWorker:
    worker_id: str
    models: list[str]
    ws: WSConnection
    max_concurrent: int = 2
    active_jobs: int = 0
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)


class WorkerPool:
    """Manages outbound WebSocket inference workers and optional HTTP OpenAI worker URLs."""

    def __init__(self, *, http_upstreams: dict[str, str] | None = None) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._workers: dict[str, ConnectedWorker] = {}
        self._job_queues: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._job_worker: dict[str, ConnectedWorker] = {}
        self._http_upstreams: dict[str, str] = dict(http_upstreams or {})

    def set_http_upstream(self, model_id: str, base_url: str) -> None:
        with self._lock:
            self._http_upstreams[model_id] = base_url.rstrip("/")

    def stats(self) -> dict[str, Any]:
        with self._lock:
            workers = [
                {
                    "worker_id": w.worker_id,
                    "models": list(w.models),
                    "active_jobs": w.active_jobs,
                    "max_concurrent": w.max_concurrent,
                    "uptime_s": int(time.time() - w.connected_at),
                }
                for w in self._workers.values()
            ]
            return {
                "ws_workers": len(workers),
                "http_upstreams": len(self._http_upstreams),
                "workers": workers,
            }

    def live_worker_count_for(self, model_id: str) -> int:
        low = model_id.lower()
        with self._lock:
            cnt = sum(
                1
                for w in self._workers.values()
                if "*" in w.models or any(m.lower() == low for m in w.models)
            )
            if model_id in self._http_upstreams or "*" in self._http_upstreams:
                cnt += 1
            return cnt

    def idle_worker_count_for(self, model_id: str) -> int:
        low = model_id.lower()
        with self._lock:
            cnt = sum(
                1
                for w in self._workers.values()
                if w.active_jobs < w.max_concurrent
                and ("*" in w.models or any(m.lower() == low for m in w.models))
            )
            if model_id in self._http_upstreams or "*" in self._http_upstreams:
                cnt += 1
            return cnt

    def handle_worker_connection(self, ws: WSConnection) -> None:
        """Serve an outbound worker WebSocket session until disconnect."""
        worker_id = ""
        cw: ConnectedWorker | None = None
        try:
            reg = ws.recv_json()
            if not isinstance(reg, dict) or reg.get("type") != "register":
                ws.send_json({"type": "error", "error": "expected register message first"})
                ws.close(1002, "expected register")
                return
            worker_id = str(reg.get("worker_id") or f"worker_{secrets.token_hex(4)}")
            models = [str(m) for m in (reg.get("models") or ["*"]) if str(m).strip()]
            max_conc = max(1, int(reg.get("max_concurrent") or 2))
            cw = ConnectedWorker(
                worker_id=worker_id,
                models=models or ["*"],
                ws=ws,
                max_concurrent=max_conc,
                metadata=reg.get("meta") if isinstance(reg.get("meta"), dict) else {},
            )
            with self._cond:
                self._workers[worker_id] = cw
                self._cond.notify_all()
            try:
                ws.sock.settimeout(90.0)
            except OSError:
                pass
            ws.send_json({"type": "registered", "worker_id": worker_id, "models": cw.models})

            while True:
                msg = ws.recv_json()
                if not isinstance(msg, dict):
                    continue
                cw.last_seen = time.time()
                mtype = str(msg.get("type") or "")
                if mtype == "ping":
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                jid = str(msg.get("job_id") or "")
                if not jid:
                    continue
                with self._lock:
                    q = self._job_queues.get(jid)
                if q is not None:
                    q.put(msg)
        except (WebSocketClosed, OSError, json.JSONDecodeError):
            pass
        finally:
            if worker_id and cw is not None:
                with self._cond:
                    if self._workers.get(worker_id) is cw:
                        self._workers.pop(worker_id, None)
                    for jid, owner in list(self._job_worker.items()):
                        if owner is cw:
                            q = self._job_queues.get(jid)
                            if q is not None:
                                q.put({"type": "error", "job_id": jid, "error": "worker_disconnected"})
                    self._cond.notify_all()
            ws.close()

    def _pick_ws_worker(self, model_id: str, *, queue_wait_s: float = 25.0) -> ConnectedWorker | None:
        low = model_id.lower()
        deadline = time.monotonic() + max(0.0, float(queue_wait_s))
        with self._cond:
            while True:
                matching = [
                    w
                    for w in self._workers.values()
                    if "*" in w.models or any(m.lower() == low for m in w.models)
                ]
                if not matching:
                    return None
                cands = [w for w in matching if w.active_jobs < w.max_concurrent]
                if cands:
                    cands.sort(key=lambda w: (w.active_jobs, w.last_seen))
                    chosen = cands[0]
                    chosen.active_jobs += 1
                    return chosen
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise RuntimeError(f"worker_busy_timeout:{model_id}")
                self._cond.wait(timeout=min(1.0, rem))

    def stream_chat(
        self,
        *,
        model_id: str,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float | None = None,
        tools: list[dict[str, Any]] | None = None,
        timeout: float = 120.0,
    ) -> tuple[str, Iterator[dict[str, Any]]]:
        """Dispatch a chat job to a connected WS worker (preferred) or HTTP OpenAI upstream.

        Returns `(worker_id, event_iterator)` yielding dicts:
          - `{"type": "delta", "content": "..."}`
          - `{"type": "done", "finish_reason": "stop", "usage": {...}}`
          - `{"type": "error", "error": "..."}`
        """
        ws_worker = self._pick_ws_worker(model_id)
        if ws_worker is not None:
            job_id = f"job_{secrets.token_hex(8)}"
            q: queue.Queue[dict[str, Any]] = queue.Queue()
            with self._lock:
                self._job_queues[job_id] = q
                self._job_worker[job_id] = ws_worker

            def _iter_ws() -> Iterator[dict[str, Any]]:
                try:
                    ws_worker.ws.send_json(
                        {
                            "type": "infer",
                            "job_id": job_id,
                            "model": model_id,
                            "messages": messages,
                            "max_tokens": max_tokens,
                            "temperature": temperature,
                            "tools": tools,
                            "stream": True,
                        }
                    )
                    deadline = time.monotonic() + timeout
                    while True:
                        rem = max(0.1, deadline - time.monotonic())
                        try:
                            ev = q.get(timeout=min(1.0, rem))
                        except queue.Empty:
                            if time.monotonic() >= deadline:
                                yield {"type": "error", "error": "worker_timeout"}
                                return
                            continue
                        et = str(ev.get("type") or "")
                        yield ev
                        if et in ("done", "error"):
                            return
                except (WebSocketClosed, OSError) as exc:
                    yield {"type": "error", "error": f"worker_closed: {exc}"}
                finally:
                    with self._cond:
                        self._job_queues.pop(job_id, None)
                        self._job_worker.pop(job_id, None)
                        if ws_worker.active_jobs > 0:
                            ws_worker.active_jobs -= 1
                        self._cond.notify_all()

            return ws_worker.worker_id, _iter_ws()

        # Fallback: dedicated HTTP OpenAI upstream (e.g. RunPod/AMD static endpoint)
        with self._lock:
            http_url = self._http_upstreams.get(model_id) or self._http_upstreams.get("*")
        if http_url:
            return f"http:{http_url}", self._iter_http_upstream(
                http_url, model_id=model_id, messages=messages, max_tokens=max_tokens, temperature=temperature, tools=tools, timeout=timeout
            )

        raise RuntimeError(f"no_live_worker_for_model:{model_id}")

    def _iter_http_upstream(
        self,
        base_url: str,
        *,
        model_id: str,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float | None,
        tools: list[dict[str, Any]] | None,
        timeout: float,
    ) -> Iterator[dict[str, Any]]:
        parsed = urllib.parse.urlparse(base_url)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn = conn_cls(parsed.hostname or "127.0.0.1", port, timeout=timeout)
        payload: dict[str, Any] = {
            "model": model_id,
            "messages": messages,
            "max_tokens": max_tokens,
            "stream": True,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if tools:
            payload["tools"] = tools
        try:
            conn.request(
                "POST",
                (parsed.path.rstrip("/") + "/v1/chat/completions"),
                body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
            )
            resp = conn.getresponse()
            if resp.status != 200:
                err_txt = resp.read().decode("utf-8", errors="replace")[:300]
                yield {"type": "error", "error": f"upstream_http_{resp.status}: {err_txt}"}
                return
            usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            finish_reason = "stop"
            while True:
                raw = resp.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("data:"):
                    continue
                if line == "data: [DONE]":
                    break
                try:
                    chunk = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("usage"), dict):
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if choices:
                    ch0 = choices[0]
                    delta = ch0.get("delta") or {}
                    if delta.get("content"):
                        yield {"type": "delta", "content": str(delta["content"])}
                    if ch0.get("finish_reason"):
                        finish_reason = str(ch0["finish_reason"])
            yield {"type": "done", "finish_reason": finish_reason, "usage": usage}
        except Exception as exc:  # noqa: BLE001
            yield {"type": "error", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


class OutboundWorkerClient:
    """Connects outbound from an AMD Z13 / RunPod GPU node to `WS /v1/workers/connect`."""

    def __init__(
        self,
        gateway_ws_url: str,
        *,
        worker_id: str,
        models: list[str],
        infer_fn: Any,
        max_concurrent: int = 2,
        auth_token: str | None = None,
        bip340_seckey_hex: str | None = None,
        heartbeat_interval: float = 20.0,
        read_timeout: float = 65.0,
    ) -> None:
        self.gateway_ws_url = gateway_ws_url
        self.worker_id = worker_id
        self.models = models
        self.infer_fn = infer_fn
        self.max_concurrent = max_concurrent
        self.auth_token = (auth_token or "").strip() or None
        self.bip340_seckey_hex = (bip340_seckey_hex or "").strip() or None
        self.heartbeat_interval = max(5.0, float(heartbeat_interval))
        self.read_timeout = max(self.heartbeat_interval * 2.5, float(read_timeout))
        self._stop = threading.Event()
        self._ws: WSConnection | None = None

    def run_once(self) -> None:
        hdrs: dict[str, str] = {}
        if self.auth_token:
            hdrs["Authorization"] = f"Bearer {self.auth_token}"
        if self.bip340_seckey_hex:
            ws_path = urllib.parse.urlparse(self.gateway_ws_url).path or "/v1/workers/connect"
            hdrs.update(build_bip340_worker_headers(self.bip340_seckey_hex, path=ws_path))
        ws = connect_websocket_client(self.gateway_ws_url, headers=hdrs or None, timeout=10.0)
        self._ws = ws
        out_q: queue.Queue[dict[str, Any]] = queue.Queue()
        try:
            ws.send_json(
                {
                    "type": "register",
                    "worker_id": self.worker_id,
                    "models": self.models,
                    "max_concurrent": self.max_concurrent,
                }
            )
            ack = ws.recv_json()
            if not isinstance(ack, dict) or ack.get("type") != "registered":
                raise RuntimeError(f"Worker registration rejected: {ack}")
            try:
                ws.sock.settimeout(self.read_timeout)
            except OSError:
                pass

            last_rx = time.monotonic()
            last_ping = last_rx

            def _run_job(job_msg: dict[str, Any], job_id: str) -> None:
                try:
                    for ev in self.infer_fn(job_msg):
                        out = dict(ev)
                        out["job_id"] = job_id
                        out_q.put(out)
                except Exception as exc:  # noqa: BLE001
                    out_q.put({"type": "error", "job_id": job_id, "error": f"{type(exc).__name__}: {exc}"})

            # Single I/O thread owns all SSLSocket reads + writes (OpenSSL SSL* is not thread-safe for concurrent read/write)
            while not self._stop.is_set():
                # 1. Drain any outbound job deltas/errors queued by worker threads
                while True:
                    try:
                        item = out_q.get_nowait()
                    except queue.Empty:
                        break
                    ws.send_json(item)

                now = time.monotonic()
                if now - last_rx >= self.read_timeout:
                    raise TimeoutError(f"worker keepalive pong timeout ({int(now - last_rx)}s)")
                if now - last_ping >= self.heartbeat_interval:
                    ws.send_json({"type": "ping", "ts": int(time.time())})
                    last_ping = now

                pending_fn = getattr(ws.sock, "pending", None)
                has_buffered = bool(callable(pending_fn) and pending_fn() > 0)
                if not has_buffered:
                    rdy, _, _ = select.select([ws.sock], [], [], 0.05)
                    if not rdy:
                        continue

                msg = ws.recv_json()
                last_rx = time.monotonic()
                if not isinstance(msg, dict):
                    continue
                mtype = str(msg.get("type") or "")
                if mtype == "pong":
                    continue
                if mtype == "ping":
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                if mtype != "infer":
                    continue
                jid = str(msg.get("job_id") or "")
                threading.Thread(target=_run_job, args=(msg, jid), daemon=True).start()
        except (WebSocketClosed, OSError):
            pass
        finally:
            ws.close()
            self._ws = None

    def stop(self) -> None:
        self._stop.set()
        if self._ws is not None:
            self._ws.close()

    def serve_forever(self, *, reconnect_delay: float = 2.0, max_delay: float = 15.0) -> None:
        delay = max(0.5, float(reconnect_delay))
        while not self._stop.is_set():
            try:
                self.run_once()
                delay = max(0.5, float(reconnect_delay))
            except Exception as exc:  # noqa: BLE001
                if self._stop.is_set():
                    break
                sys.stderr.write(f"[qwencoin-worker] reconnect in {delay:.1f}s ({type(exc).__name__}: {exc})\n")
                sys.stderr.flush()
            if self._stop.wait(delay):
                break
            delay = min(max_delay, delay * 1.5)
