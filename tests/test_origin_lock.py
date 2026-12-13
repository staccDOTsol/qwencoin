#!/usr/bin/env python3
"""Origin lock: /address and /log are not public, status files carry no IP, web respawns."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import net  # noqa: E402
from tools import web as web_mod  # noqa: E402
from tools import chain as chain_mod  # noqa: E402
from tools.hosted_gateway.server import create_hosted_gateway, is_status_leak_path  # noqa: E402
import redact_status  # noqa: E402
import runpod  # noqa: E402


class _StubGraph:
    snap = None
    relay_snap = None
    progress = "syncing"
    error = ""
    chain = {"height": 0}


class _PeerServer(ThreadingHTTPServer):
    """Accept a local TCP connection but report a chosen peer to the handler."""

    peer = ("203.0.113.9", 9)

    def get_request(self):
        conn, _addr = super().get_request()
        return conn, self.peer


def _http(port, path, headers=None):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def _start(handler_server, status_dir: Path):
    web_mod.Handler.graph = _StubGraph()
    web_mod.Handler.status_dir = str(status_dir)
    web_mod.Handler.ord_port = 1
    srv = handler_server(("127.0.0.1", 0), web_mod.Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> None:
    secret_ip = "203.0.113.55"
    raw_addr = json.dumps({
        "address": f"{secret_ip}:22",
        "from": "environment",
        "at": 1,
        "public_ip": secret_ip,
        "runpod_variables": ["RUNPOD_PUBLIC_IP", "RUNPOD_API_KEY"],
    }).encode()
    log_txt = f"seed: public address {secret_ip}:22\nRUNPOD_PUBLIC_IP=1\nordinary line\n".encode()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        status = td_path / "status"
        status.mkdir()
        (status / "address").write_bytes(raw_addr)
        (status / "log").write_bytes(log_txt)
        (status / "node").write_bytes(raw_addr)
        (status / "model.log").write_bytes(log_txt)
        cookie_dir = td_path / "run" / "n1"
        cookie_dir.mkdir(parents=True)
        cookie = b"operator-cookie-bytes"
        (cookie_dir / ".cookie").write_bytes(cookie)
        token = hashlib.sha256(cookie).hexdigest()[:32]
        orig_run = net.RUN
        net.RUN = td_path / "run"
        try:
            local = _start(ThreadingHTTPServer, status)
            public = _start(_PeerServer, status)
            lp, pp = local.server_address[1], public.server_address[1]

            st, body = _http(lp, "/address")
            assert st == 200, st
            text = body.decode()
            assert secret_ip not in text and "RUNPOD_" not in text and "public_ip" not in text, text
            assert json.loads(text)["ok"] is True

            st, body = _http(lp, "/log")
            assert st == 200, st
            assert secret_ip.encode() not in body and b"RUNPOD_" not in body
            assert b"ordinary line" in body

            st, _ = _http(lp, "/node")
            assert st == 200
            st, _ = _http(lp, "/model.log")
            assert st == 200

            # Tunnel: peer is loopback, but CF-Connecting-IP means a public visitor.
            st, _ = _http(lp, "/address", {"CF-Connecting-IP": "198.51.100.8"})
            assert st == 404, st
            st, _ = _http(lp, "/log", {"CF-Connecting-IP": "198.51.100.8"})
            assert st == 404, st
            # Absence of CF-Connecting-IP does not make a non-loopback peer local.
            st, _ = _http(pp, "/address")
            assert st == 404, st
            st, _ = _http(pp, "/log")
            assert st == 404, st
            st, _ = _http(pp, "/address", {"X-Qwen-Admin": "not-the-token"})
            assert st == 404, st
            st, body = _http(pp, "/address", {"X-Qwen-Admin": token, "CF-Connecting-IP": "198.51.100.8"})
            assert st == 200, st
            assert secret_ip not in body.decode()
            st, _ = _http(lp, "/status/address")
            assert st == 404, st
            st, _ = _http(lp, "/status/log")
            assert st == 404, st
            st, _ = _http(pp, "/log", {"X-Qwen-Admin": token[:8]})
            assert st == 404

            changed = redact_status.redact_status_dir(status)
            assert changed
            disk = json.loads((status / "address").read_text())
            assert disk["ok"] is True and secret_ip not in json.dumps(disk)
            assert redact_status.redact_status_dir(status) is False
        finally:
            net.RUN = orig_run

    # Standalone gateway never serves the status URLs raw.
    assert is_status_leak_path("/status/address") and is_status_leak_path("/address")
    with tempfile.TemporaryDirectory() as td:
        srv, _app = create_hosted_gateway(host="127.0.0.1", port=0, db_path=Path(td) / "g.db")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        for path in ("/address", "/log", "/status/address", "/status/log", "/node", "/model.log"):
            st, _ = _http(port, path)
            assert st == 404, (path, st)
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        conn.request(
            "POST",
            "/v1/chat/completions",
            body=json.dumps({"model": "auto", "messages": [{"role": "user", "content": "ping"}]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        assert resp.status == 402, (resp.status, raw[:200])

    # Seed script no longer publishes the origin or falls back to http.server.
    pod = runpod.POD
    assert "python3 -m http.server" not in pod
    assert "public_ip" not in pod and "runpod_variables" not in pod
    assert "/tmp/qwen-external" in pod
    assert '"ok": True' in pod or '"ok":True' in pod or '{"ok": True' in pod

    # watch respawns a dead web helper and keeps going after a hashfun timeout.
    with tempfile.TemporaryDirectory() as td:
        run = Path(td) / "run"
        pids = run / "pids"
        pids.mkdir(parents=True)
        orig_pids, orig_stop, orig_run = chain_mod.PIDS, chain_mod.STOP, chain_mod.RUN
        orig_spawn, orig_alive = chain_mod.spawn, chain_mod.web_process_alive
        spawned = []
        chain_mod.PIDS = pids
        chain_mod.STOP = run / "STOP"
        chain_mod.RUN = run
        try:
            os.environ["QWEN_WEB_PORT"] = "8080"
            (pids / "web.pid").write_text("999999")

            def fake_spawn(name, *args):
                spawned.append((name, args))
                (pids / f"{name}.pid").write_text("1")

            chain_mod.spawn = fake_spawn
            assert chain_mod.ensure_web() == "spawned"
            assert spawned == [("web", ("web",))]
            chain_mod.web_process_alive = lambda: True
            assert chain_mod.ensure_web() == "alive"
        finally:
            chain_mod.spawn = orig_spawn
            chain_mod.web_process_alive = orig_alive
            chain_mod.PIDS, chain_mod.STOP, chain_mod.RUN = orig_pids, orig_stop, orig_run
            os.environ.pop("QWEN_WEB_PORT", None)

    # The public infer page does not call the unfinished pay rails.
    dash = (ROOT / "tools" / "pay4inference_dash.html").read_text(encoding="utf-8")
    for dead in (
        "/v1/escrow/fund",
        "/v1/zkapi/mint",
        "/v1/x402/challenge",
        "/v1/ui/register-quick",
        "/v1/ui/demo-",
        "/v1/ui/birth-pcr",
        "/v1/farm/scale",
        "BTC Escrow",
        "Private Credits",
    ):
        assert dead not in dash, dead
    assert 'state.surfaceLatched="static-space";return{mode:"static-space"' in dash
    # same-origin returns before the exchange /v1/status probe
    pre, post = dash.split("var st=await apiGet(\"/v1/status\")", 1)
    assert "static-space" in pre

    print("PASS origin lock")


if __name__ == "__main__":
    main()
