#!/usr/bin/env python3
"""Integration tests for mounting `tools/hosted_gateway/` inside `tools/web.py` on a single HTTP/WS port.

Proves `/`, `/lab`, `/buzz`, `/run.sh`, `/v1/health`, `/v1/models`, `/v1/pow-challenge`,
`POST /v1/chat/completions` (JSON + SSE + 402 + paid), `WS /v1/stream`, `WS /v1/workers/connect`,
CORS preflight, `tools/chain.py` stale-helpers coverage, and preservation of existing `tools/web.py` routes.
"""
from __future__ import annotations

import http.client
import json
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import chain as chain_mod  # noqa: E402
from tools import web as web_mod  # noqa: E402
from tools.hosted_gateway.billing import FREE_TIER_MAX_TOKENS, solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.server import HostedGatewayApp  # noqa: E402
from tools.hosted_gateway.worker_auth import (  # noqa: E402
    _lift_x,
    build_bip340_worker_headers,
    derive_pubkey_hex,
    generate_seckey_hex,
    load_worker_pubkeys,
)
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402


class _StubGraph:
    """Minimal Graph stub with snap=None (proves hosted gateway never blocks on ord indexing)."""

    def __init__(self) -> None:
        self.snap = None
        self.relay_snap = None
        self.progress = "syncing ord"
        self.error = ""
        self.chain = {"height": 0}


def _http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    out_h = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, out_h, data


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        orig_graph = getattr(web_mod.Handler, "graph", None)
        orig_status = getattr(web_mod.Handler, "status_dir", None)
        orig_gw = web_mod.HOSTED_GATEWAY[0]
        orig_home = web_mod.home

        stub_graph = _StubGraph()
        web_mod.Handler.graph = stub_graph
        web_mod.Handler.status_dir = None
        pubkeys_json = Path(td) / "worker_pubkeys.json"
        web_mod.HOSTED_GATEWAY[0] = HostedGatewayApp(
            db_path=Path(td) / "web_hosted_gw.db",
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token="",
            worker_pubkeys_path=pubkeys_json,
            allow_unauthenticated_workers=False,
        )

        srv = ThreadingHTTPServer(("127.0.0.1", 0), web_mod.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # 0. Verify FAIL-CLOSED default BEFORE any token/pubkey is configured!
        st_h0, _, raw_h0 = _http_req(port, "GET", "/health")
        assert st_h0 == 200
        wa0 = json.loads(raw_h0)["worker_auth"]
        assert wa0["fail_closed"] is True and wa0["bearer_configured"] is False and wa0["bip340_pubkeys_count"] == 0, wa0
        assert wa0["community_lane"]["enabled"] is False, wa0
        st_p0, _, raw_p0 = _http_req(port, "GET", "/v1/peers")
        assert st_p0 == 200 and json.loads(raw_p0)["ok"] is True
        try:
            connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", timeout=3.0)
            raise AssertionError("Default fail-closed /v1/workers/connect MUST reject unauthenticated workers with 401")
        except RuntimeError as exc:
            assert "401" in str(exc), f"Expected 401, got {exc}"

        # Generate BIP-340 worker keypair via CLI `--keygen` (0600 file, NEVER prints secret key!)
        key_file = Path(td) / "worker.key"
        kg = subprocess.run(
            [sys.executable, "-m", "qwencoin_runner.cli", "worker", "--keygen", "--bip340-key-file", str(key_file), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        kg_obj = json.loads(kg.stdout)
        worker_sec_hex = key_file.read_text(encoding="utf-8").strip()
        assert worker_sec_hex not in kg.stdout and worker_sec_hex not in kg.stderr, "secret key must NEVER be printed!"
        assert kg_obj["ok"] is True and kg_obj["pubkey"] == derive_pubkey_hex(worker_sec_hex)
        assert (key_file.stat().st_mode & 0o777) == 0o600
        pubkeys_json.write_text(json.dumps({"pubkeys": [kg_obj["pubkey"]]}), encoding="utf-8")

        def mock_worker_infer(job_msg: dict):
            yield {"type": "delta", "content": "Hello "}
            yield {"type": "delta", "content": "via tools/web.py!"}
            yield {
                "type": "done",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 15},
            }

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="runpod-web-worker-1",
            models=["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"],
            infer_fn=mock_worker_infer,
            max_concurrent=4,
            bip340_seckey_hex=worker_sec_hex,
        )
        threading.Thread(target=worker.run_once, daemon=True).start()

        deadline = time.monotonic() + 5.0
        while web_mod.HOSTED_GATEWAY[0].pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert web_mod.HOSTED_GATEWAY[0].pool.stats()["ws_workers"] == 1, "BIP-340 worker failed to connect via tools/web.py WS"

        try:
            # 1. CORS OPTIONS preflight includes all hosted_gateway + Buzz headers
            st, hdrs, _ = _http_req(port, "OPTIONS", "/v1/chat/completions")
            assert st == 204
            allow_h = hdrs.get("access-control-allow-headers", "")
            for need in (
                "Authorization",
                "X-Qwencoin-Work",
                "X-Aichat-Preimage",
                "X-Payment-Token",
                "X-Aichat-Payment-Token",
                "X-Aichat-Mode",
                "X-Aichat-Max-Sats",
                "X-Aichat-Approval-Id",
            ):
                assert need in allow_h, f"Missing CORS header {need} in {allow_h}"
            print("PASS 1: tools/web.py OPTIONS CORS headers verified")

            # 2. Early GET/HEAD intercepts (NEVER block on g.snap is None!)
            st, hdrs, raw = _http_req(port, "GET", "/")
            assert st == 200 and "aichat.fyi" in raw.decode("utf-8") and "script-src" in hdrs.get("content-security-policy", "")
            st_h, _, raw_h = _http_req(port, "HEAD", "/")
            assert st_h == 200 and raw_h == b""

            st, _, raw = _http_req(port, "GET", "/buzz")
            assert st == 200 and "buzz://plugin-install?repository=https://github.com/staccDOTsol/qwencoin-buzz-plugin&ref=main" in raw.decode("utf-8")

            st, _, raw = _http_req(port, "GET", "/run.sh")
            run_sh_txt = raw.decode("utf-8")
            assert st == 200 and "uvx" in run_sh_txt and "staccDOTsol/qwencoin" in run_sh_txt
            sh_check = Path(td) / "served_run.sh"
            sh_check.write_text(run_sh_txt, encoding="utf-8")
            subprocess.run(["sh", "-n", str(sh_check)], check=True)

            # /lab when g.snap is None -> Protocol Lab HTML; when g.snap is set -> legacy explorer home()
            st, _, raw = _http_req(port, "GET", "/lab")
            assert st == 200 and "Protocol Lab" in raw.decode("utf-8")

            try:
                stub_graph.snap = {"status": {"height": 1}}
                web_mod.home = lambda g, sd, q=None: b"<html><body>LEGACY_EXPLORER_OK</body></html>"
                st, _, raw = _http_req(port, "GET", "/lab?tab=latest")
                assert st == 200 and b"LEGACY_EXPLORER_OK" in raw
            finally:
                stub_graph.snap = None
                web_mod.home = orig_home

            for hp in ("/health", "/v1/health"):
                st, _, raw = _http_req(port, "GET", hp)
                h_obj = json.loads(raw)
                assert st == 200 and h_obj["ok"] is True and h_obj["pool"]["ws_workers"] == 1

            st, _, raw = _http_req(port, "GET", "/v1/models")
            m_list = json.loads(raw)["data"]
            assert st == 200 and len(m_list) == 4
            m9 = {m["id"]: m for m in m_list}["staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"]
            assert m9["live_workers"] == 1

            st, _, raw = _http_req(port, "GET", "/v1/pow-challenge")
            ch = json.loads(raw)
            assert st == 200 and ch["bits"] == 8
            print("PASS 2: tools/web.py GET/HEAD (/, /buzz, /run.sh, /lab dual-mode, /v1/health, /v1/models, /v1/pow-challenge) verified")

            # 3. POST /v1/chat/completions (402 dual-door -> PoW JSON -> PoW SSE -> paid X-Payment-Token)
            st, _, raw = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert st == 402
            p402 = json.loads(raw)
            assert p402["bolt11"] == p402["invoice"]["bolt11"] and p402["local_hf"]["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"

            stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
            st, hdrs, raw = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 2048},
                headers={"X-Qwencoin-Work": json.dumps(stamp)},
            )
            assert st == 200 and hdrs.get("x-aichat-rail") == "x402_qwork_pow"
            assert json.loads(raw)["choices"][0]["message"]["content"] == "Hello via tools/web.py!"

            # SSE streaming POST
            _, _, raw_ch2 = _http_req(port, "GET", "/v1/pow-challenge")
            ch2 = json.loads(raw_ch2)
            st_s, hdrs_s, raw_s = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "sse"}], "stream": True},
                headers={"X-Qwencoin-Work": json.dumps(solve_pow_stamp(ch2["challenge"], ch2["bits"]))},
            )
            assert st_s == 200 and "text/event-stream" in hdrs_s.get("content-type", "")
            sse_txt = raw_s.decode("utf-8")
            assert "via tools/web.py!" in sse_txt and "data: [DONE]" in sse_txt

            # Paid POST via /v1/invoices + X-Payment-Token
            st_i, _, raw_i = _http_req(port, "POST", "/v1/invoices", {"amount_sats": 25})
            assert st_i == 200
            inv = json.loads(raw_i)["invoice"]
            st_set, _, raw_set = _http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv["payment_hash"]})
            assert st_set == 200
            settled = json.loads(raw_set)["settled"]
            st_p, hdrs_p, _ = _http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "paid"}]},
                headers={"X-Payment-Token": settled["preimage"]},
            )
            assert st_p == 200 and hdrs_p.get("x-aichat-rail") == "ln_l402"
            print("PASS 3: tools/web.py POST /v1/chat/completions (402, PoW JSON, PoW SSE, paid X-Payment-Token) verified")

            # 4. Native WS /v1/stream directly through tools/web.py
            ws = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws.send_json({"type": "chat", "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "messages": [{"role": "user", "content": "unpaid"}]})
                pr = ws.recv_json()
                assert pr["type"] == "payment_required" and pr["bolt11"] == pr["invoice"]["bolt11"]
                ws_pow = solve_pow_stamp(pr["pow_challenge"]["challenge"], pr["pow_challenge"]["bits"])
                ws.send_json(
                    {
                        "type": "chat",
                        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
                        "messages": [{"role": "user", "content": "ws ok"}],
                        "stream": True,
                        "pow": ws_pow,
                    }
                )
                meta = ws.recv_json()
                assert meta["type"] == "meta" and meta["worker_id"] == "runpod-web-worker-1" and meta["tier"] == "tier_16_24gb"
                parts = []
                while True:
                    ev = ws.recv_json()
                    if ev["type"] == "delta":
                        parts.append(ev["content"])
                    elif ev["type"] == "done":
                        assert ev["hf_repo"] == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
                        break
                    else:
                        raise AssertionError(f"Unexpected WS event: {ev}")
                assert "".join(parts) == "Hello via tools/web.py!"
                ws.send_json({"type": "cancel"})
                assert ws.recv_json() == {"type": "cancelled", "ok": True}
            finally:
                ws.close()
            # Non-WS GET on /v1/stream returns 426 Upgrade Required
            st_426, _, _ = _http_req(port, "GET", "/v1/stream")
            assert st_426 == 426

            # Worker auth enforcement on WS /v1/workers/connect: Bearer + BIP-340 (valid, replay, expired, unknown)
            orig_tok = web_mod.HOSTED_GATEWAY[0].worker_token
            try:
                web_mod.HOSTED_GATEWAY[0].worker_token = "test-secret-worker-token"
                # 4a. Unauthenticated -> 401
                try:
                    connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", timeout=3.0)
                    raise AssertionError("Unauthenticated worker connect must fail with 401")
                except RuntimeError as exc:
                    assert "401" in str(exc), f"Expected 401, got {exc}"
                # 4b. Wrong Bearer -> 401
                try:
                    connect_websocket_client(
                        f"ws://127.0.0.1:{port}/v1/workers/connect",
                        headers={"Authorization": "Bearer wrong-token"},
                        timeout=3.0,
                    )
                    raise AssertionError("Wrong worker token must fail with 401")
                except RuntimeError as exc:
                    assert "401" in str(exc), f"Expected 401, got {exc}"
                # 4c. Valid Bearer -> 101
                ws_ok = connect_websocket_client(
                    f"ws://127.0.0.1:{port}/v1/workers/connect",
                    headers={"Authorization": "Bearer test-secret-worker-token"},
                    timeout=3.0,
                )
                ws_ok.close()

                # 4d. Valid BIP-340 signed handshake -> 101; exact replay -> 401
                b_hdrs = build_bip340_worker_headers(worker_sec_hex, path="/v1/workers/connect")
                ws_b = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=b_hdrs, timeout=3.0)
                ws_b.close()
                try:
                    connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=b_hdrs, timeout=3.0)
                    raise AssertionError("Replayed BIP-340 nonce must fail with 401")
                except RuntimeError as exc:
                    assert "401" in str(exc), f"Expected 401 on replay, got {exc}"

                # 4e. Expired BIP-340 timestamp (>120s skew) -> 401
                exp_hdrs = build_bip340_worker_headers(worker_sec_hex, path="/v1/workers/connect", ts=int(time.time()) - 300)
                try:
                    connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=exp_hdrs, timeout=3.0)
                    raise AssertionError("Expired BIP-340 ts must fail with 401")
                except RuntimeError as exc:
                    assert "401" in str(exc), f"Expected 401 on expired ts, got {exc}"

                # 4f. Unknown / non-allowlisted BIP-340 pubkey -> 401
                unk_hdrs = build_bip340_worker_headers(generate_seckey_hex(), path="/v1/workers/connect")
                try:
                    connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=unk_hdrs, timeout=3.0)
                    raise AssertionError("Unknown BIP-340 pubkey must fail with 401")
                except RuntimeError as exc:
                    assert "401" in str(exc), f"Expected 401 on unknown pubkey, got {exc}"
            finally:
                web_mod.HOSTED_GATEWAY[0].worker_token = orig_tok
            print("PASS 4: tools/web.py WS /v1/stream + fail-closed worker auth (Bearer + BIP-340 + replay/expiry/unknown 401) verified")

            # 5. Preserved existing tools/web.py routes (untouched!)
            st_r, _, raw_r = _http_req(port, "GET", "/robots.txt")
            assert st_r == 200 and b"User-agent:" in raw_r
            st_a, _, raw_a = _http_req(port, "GET", "/graph/agents.txt")
            assert st_a == 200 and len(raw_a) > 20
            st_l, _, raw_l = _http_req(port, "GET", "/llms.txt")
            assert st_l == 200 and raw_l == raw_a
            st_g, _, raw_g = _http_req(port, "GET", "/graph")
            assert st_g == 200  # Waiting page when snap is None (ord guard preserved)
            st_ex, _, raw_ex = _http_req(port, "GET", "/graph/exchange.json")
            assert st_ex == 200 and "instruments" in json.loads(raw_ex)
            st_inf, _, _ = _http_req(port, "GET", "/infer/market.json")
            assert st_inf in (200, 503)  # Routed to p4i_web_index, never 404
            print("PASS 5: Existing tools/web.py routes (/robots.txt, /graph/agents.txt, /llms.txt, /graph, /graph/exchange.json, /infer/*) preserved")

            # 6. tools/chain.py stale-helpers watches tools/hosted_gateway/*.{py,json} + pinned AMD BIP-340 pubkey loads cleanly
            fp_web = chain_mod.tooling(web=True)
            fp_noweb = chain_mod.tooling(web=False)
            assert len(fp_web) == 8 and fp_web != fp_noweb
            chain_src = (ROOT / "tools" / "chain.py").read_text(encoding="utf-8")
            assert 'ROOT / "tools" / "hosted_gateway"' in chain_src
            assert '.glob("*.json")' in chain_src
            repo_pks = load_worker_pubkeys(env_val="")
            amd_pk = "1cba8d82d5dafdf9e0ed5702abc078e6493b19e9788c84188e5d354bdd5a871f"
            assert amd_pk in repo_pks and len(repo_pks) >= 1
            _lift_x(bytes.fromhex(amd_pk))  # Confirm valid secp256k1 x-only curve point
            print(f"PASS 6: tools/chain.py tooling(web=True)={fp_web} watches hosted_gateway/*.{{py,json}} + pinned AMD pubkey valid")

            print("\nALL 6 WEB HOSTED GATEWAY INTEGRATION SUITES PASSED (100%)")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()
            web_mod.Handler.graph = orig_graph
            web_mod.Handler.status_dir = orig_status
            web_mod.HOSTED_GATEWAY[0] = orig_gw
            web_mod.home = orig_home


if __name__ == "__main__":
    main()
