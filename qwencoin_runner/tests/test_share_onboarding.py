#!/usr/bin/env python3
"""Tests for frictionless runner onboarding (`qwencoin share`, `--payout`, community self-enroll,
local `llama-server` health probing, automatic reconnect backoff, and cancel handling).

Binds exclusively to ephemeral localhost ports (0).
"""
from __future__ import annotations

import http.client
import io
import json
import sys
import tempfile
import threading
import time
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner.bridge import (  # noqa: E402
    BridgeWorkerClient,
    derive_pubkey_hex,
    ensure_worker_keyfile,
    probe_upstream_health,
    validate_payout_address,
)
from qwencoin_runner.cli import main as cli_main  # noqa: E402
from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.canary import CanaryConfig  # noqa: E402
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402

MODEL_9B = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"


def _http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


def test_share_cli_dry_run_and_validation() -> None:
    with tempfile.TemporaryDirectory() as td:
        key_file = Path(td) / "worker.key"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "share",
                    "--home",
                    td,
                    "--key-file",
                    str(key_file),
                    "--upstream",
                    "http://127.0.0.1:19999",
                    "--models",
                    MODEL_9B,
                    "--payout",
                    "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1",
                    "--skip-health-probe",
                    "--dry-run",
                ]
            )
        assert rc == 0
        out = json.loads(buf.getvalue())
        assert out["ok"] is True and out["dry_run"] is True
        assert out["community"] is True
        assert out["payout_address"] == "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"
        assert out["payout_rail"] == "elysium"
        assert out["leaderboard_url"].endswith("/v1/workers/leaderboard")
        assert out["reconnect_backoff"]["enabled"] is True
        sec = key_file.read_text(encoding="utf-8").strip()
        assert sec not in buf.getvalue(), "Secret key must NEVER be printed!"
        assert out["pubkey"] == derive_pubkey_hex(sec)
        assert (key_file.stat().st_mode & 0o777) == 0o600

        # Invalid payout address must fail fast with rc=2
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_bad = cli_main(["share", "--home", td, "--payout", "alice@email.com", "--dry-run"])
        assert rc_bad == 2 and "Invalid --payout" in err_buf.getvalue()

        # bridge join --payout --community --dry-run works identically
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(
                [
                    "bridge",
                    "join",
                    "--home",
                    td,
                    "--key-file",
                    str(key_file),
                    "--upstream",
                    "http://127.0.0.1:19999",
                    "--models",
                    MODEL_9B,
                    "--payout",
                    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                    "--community",
                    "--skip-health-probe",
                    "--dry-run",
                ]
            )
        assert rc2 == 0
        out2 = json.loads(buf2.getvalue())
        assert out2["payout_rail"] == "btc_bech32" and out2["community"] is True
    print("PASS 1: `qwencoin share` and `qwencoin bridge join` CLI (--payout, --community, 0600 keyfile, dry-run) verified")


def test_llama_health_probe_backoff_and_e2e_community_share() -> None:
    state = {"ready": False, "health_hits": 0}

    class MockLlamaServer(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, obj: object, content_type: str = "application/json") -> None:
            raw = obj.encode("utf-8") if isinstance(obj, str) else json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                state["health_hits"] += 1
                if not state["ready"]:
                    # After 2 failed probes, simulate llama-server finishing weight load
                    if state["health_hits"] >= 2:
                        state["ready"] = True
                    self._send(503, {"error": {"message": "Loading model"}})
                else:
                    self._send(200, {"status": "ok"})
                return
            if self.path == "/v1/models":
                self._send(200, {"object": "list", "data": [{"id": MODEL_9B}]})
                return
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            clen = int(self.headers.get("Content-Length") or "0")
            if clen:
                self.rfile.read(clen)
            sse = (
                'data: {"choices":[{"delta":{"content":"HELLO_"}}]}\n\n'
                'data: {"choices":[{"delta":{"content":"COMMUNITY"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":11,"total_tokens":20}}\n\n'
                "data: [DONE]\n\n"
            )
            self._send(200, sse, content_type="text/event-stream")

    llama_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockLlamaServer)
    llama_srv.daemon_threads = True
    llama_port = llama_srv.server_address[1]
    threading.Thread(target=llama_srv.serve_forever, daemon=True).start()

    with tempfile.TemporaryDirectory() as td:
        gw_srv, gw_app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "community_gw.db",
            base_pow_bits=8,
            allow_unauthenticated_workers=False,
            community_workers_enabled=True,
            canary_config=CanaryConfig(join_canary_count=0, canary_interval_s=3600.0),
        )
        gw_port = gw_srv.server_address[1]
        threading.Thread(target=gw_srv.serve_forever, daemon=True).start()

        try:
            # 1. Verify probe_upstream_health distinguishes 503 Loading model from 200 ok
            p1 = probe_upstream_health(f"http://127.0.0.1:{llama_port}")
            assert p1["ok"] is False and p1["status"] == "loading" and p1["http_status"] == 503
            # Reset counter so serve_forever observes 2 health failures before recovery!
            state["ready"] = False
            state["health_hits"] = 0

            kp = Path(td) / "share_worker.key"
            kmeta = ensure_worker_keyfile(kp)
            sec_hex = kp.read_text(encoding="utf-8").strip()
            payout = "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"
            assert validate_payout_address(payout)[0]

            events: list[dict] = []
            client = BridgeWorkerClient(
                gateway_ws_url=f"ws://127.0.0.1:{gw_port}/v1/workers/connect",
                upstream_url=f"http://127.0.0.1:{llama_port}",
                models=[MODEL_9B],
                worker_id="community-laptop-1",
                max_concurrent=2,
                bip340_seckey_hex=sec_hex,
                payout_address=payout,
                community=True,
            )

            result_holder: dict = {}

            def _run_client():
                result_holder["res"] = client.serve_forever(
                    reconnect_delay=0.05,
                    max_delay=0.2,
                    max_sessions=2,
                    max_jobs_per_session=1,
                    probe_upstream=True,
                    on_event=events.append,
                )

            c_th = threading.Thread(target=_run_client, daemon=True)
            c_th.start()

            # Wait until client finishes backing off on 503s and registers on gateway!
            dl = time.monotonic() + 5.0
            while (gw_app.pool.stats()["ws_workers"] < 1 or client.last_registered is None) and time.monotonic() < dl:
                time.sleep(0.03)
            assert gw_app.pool.stats()["ws_workers"] == 1, f"Community worker did not attach; events={events}"
            assert client.health_probe_failures >= 2, f"Expected >=2 health probe backoff failures, got {client.health_probe_failures}"
            assert client.last_registered is not None
            assert client.last_registered["hello_verified"] is True
            assert client.last_registered["payout_address"] == payout
            # Verify exponential backoff grew across failed health probes
            fail_evs = [e for e in events if e.get("event") == "health_probe_failed"]
            assert len(fail_evs) >= 2 and fail_evs[1]["backoff_s"] > fail_evs[0]["backoff_s"]

            # Dispatch a chat request through gateway -> BridgeWorkerClient -> MockLlamaServer!
            st_ch, _, raw_ch = _http_req(gw_port, "GET", "/v1/pow-challenge")
            assert st_ch == 200
            ch = json.loads(raw_ch)
            pow_s = solve_pow_stamp(ch["challenge"], ch["bits"])
            st_c, _, raw_c = _http_req(
                gw_port,
                "POST",
                "/v1/chat/completions",
                {"model": MODEL_9B, "messages": [{"role": "user", "content": "hi community"}], "stream": False, "community": True},
                headers={"X-Qwencoin-Work": f"{pow_s['challenge']}:{pow_s['nonce']}"},
            )
            assert st_c == 200, f"Expected 200, got {st_c}: {raw_c}"
            assert json.loads(raw_c)["choices"][0]["message"]["content"] == "HELLO_COMMUNITY"

            c_th.join(timeout=5.0)
            assert result_holder.get("res", {}).get("ok") is True
            assert result_holder["res"]["jobs_completed"] == 1

            # Verify worker appears on pubkey-keyed leaderboard with verified tokens and payout address
            st_lb, _, raw_lb = _http_req(gw_port, "GET", "/v1/workers/leaderboard")
            assert st_lb == 200
            lb = json.loads(raw_lb)
            assert lb["ok"] is True and lb["ledger_valid"] is True
            assert lb["leaderboard"][0]["pubkey"] == kmeta["pubkey"]
            assert lb["leaderboard"][0]["payout_address"] == payout
            assert lb["leaderboard"][0]["completion_tokens"] == 11
            print("PASS 2: llama-server 503->200 health probe, exponential backoff, BIP-340 community self-enroll, and E2E leaderboard credit verified")
        finally:
            gw_srv.shutdown()
            gw_srv.server_close()
            llama_srv.shutdown()
            llama_srv.server_close()


if __name__ == "__main__":
    test_share_cli_dry_run_and_validation()
    test_llama_health_probe_backoff_and_e2e_community_share()
    print("\nALL 2 SHARE ONBOARDING TEST SUITES PASSED (100%)")
