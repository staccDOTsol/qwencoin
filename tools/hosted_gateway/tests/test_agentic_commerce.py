#!/usr/bin/env python3
"""End-to-end tests for Feat 3 Approach B:
1. Agentic discovery (`GET /.well-known/agent-card.json` + standalone `GET /llms.txt`)
2. Zero-dependency MCP JSON-RPC 2.0 bridge (`POST /v1/mcp`: initialize, ping, tools/list, tools/call)
3. Cryptographically scoped budget delegation tokens (HMAC-SHA256 + BIP-340, L402/Elysium/admin funding,
   offline BIP-340 issuer minting, strict sub-delegation attenuation, revocation, concurrency budget cap)
4. Structured HTTP 402 & WS `payment_required` machine quotes (`x402`, `L402-Elysium`, `prepaid_fund_url`)

Zero disturbance to live ports (ephemeral localhost port 0 only).
"""
from __future__ import annotations

import base64
import http.client
import json
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools.hosted_gateway.billing import (  # noqa: E402
    DEFAULT_ELYSIUM_MIN_WEI,
    DEFAULT_ELYSIUM_PAY_TO,
    FREE_TIER_MAX_TOKENS,
    ElysiumPaidDoor,
    mint_bip340_delegation_token,
    solve_pow_stamp,
    verify_delegation_token_stateless,
)
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import derive_pubkey_hex, generate_seckey_hex  # noqa: E402
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402


def http_req(
    port: int,
    method: str,
    path: str,
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    hdrs = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, bytes):
        data = body
        hdrs.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


def mcp_rpc(
    port: int,
    method: str,
    params: dict | None = None,
    *,
    req_id: int | str | None = 1,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    payload: dict = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        payload["id"] = req_id
    if params is not None:
        payload["params"] = params
    st, _, raw = http_req(port, "POST", "/v1/mcp", payload, headers=headers)
    return st, (json.loads(raw) if raw.strip() else {})


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        worker_bearer = "agentic-e2e-worker-token"
        admin_bearer = "agentic-e2e-admin-secret"
        offline_issuer_sec = generate_seckey_hex()
        offline_issuer_pub = derive_pubkey_hex(offline_issuer_sec)
        unknown_issuer_sec = generate_seckey_hex()

        # Mock Elysium RPC for testing Elysium-funded delegation minting (0.0006 HYPE = 3x spot_sats = 75 sats)
        valid_ely_tx = "0x" + ("ab" * 32)

        def mock_ely_rpc(method: str, params: list):
            txh = str(params[0]).lower()
            if txh != valid_ely_tx:
                return None
            if method == "eth_getTransactionByHash":
                return {
                    "hash": valid_ely_tx,
                    "from": "0x1111111111111111111111111111111111111111",
                    "to": DEFAULT_ELYSIUM_PAY_TO,
                    "value": hex(DEFAULT_ELYSIUM_MIN_WEI * 3),
                    "input": "0x",
                }
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "blockNumber": "0x1234"}
            return None

        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "agentic_gw.db",
            public_base_url="https://aichat.fyi",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=worker_bearer,
            allow_unauthenticated_workers=False,
            admin_token=admin_bearer,
            delegation_pubkeys={offline_issuer_pub},
        )
        app.ledger.elysium_door = ElysiumPaidDoor(enabled=True, rpc_call=mock_ely_rpc)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        seen_jobs: list[dict] = []

        def mock_worker_infer(job_msg: dict):
            seen_jobs.append(job_msg)
            prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
            yield {"type": "delta", "content": f"Echo[{job_msg.get('model')}]: "}
            yield {"type": "delta", "content": prompt}
            yield {
                "type": "done",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
            }

        m_9b = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
        m_35b = "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"
        m_4b = "staccs/Qwen3-4B-Instruct-2507-Qwencoin"

        worker = OutboundWorkerClient(
            f"ws://127.0.0.1:{port}/v1/workers/connect",
            worker_id="agentic-worker-1",
            models=[m_9b, m_35b],
            infer_fn=mock_worker_infer,
            max_concurrent=8,
            auth_token=worker_bearer,
        )
        threading.Thread(target=worker.run_once, daemon=True).start()

        deadline = time.monotonic() + 5.0
        while app.pool.stats()["ws_workers"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert app.pool.stats()["ws_workers"] == 1

        try:
            # --- 1. GET /.well-known/agent-card.json + GET /llms.txt ---
            st, hdrs, raw = http_req(port, "GET", "/.well-known/agent-card.json")
            assert st == 200 and "application/json" in hdrs["content-type"]
            txt_card = raw.decode("utf-8")
            assert "\u2014" not in txt_card and "\u2013" not in txt_card
            card = json.loads(txt_card)
            assert card["schema"] == "a2a-agent-card/1.0"
            assert card["capabilities"]["mcp"] is True
            assert card["capabilities"]["budgetDelegation"] is True
            assert card["endpoints"]["mcp"] == "https://aichat.fyi/v1/mcp"
            assert card["endpoints"]["delegations_mint"] == "https://aichat.fyi/v1/delegations"
            assert card["live_workers_total"] == 2
            models_by_id = {m["id"]: m for m in card["models"]}
            assert models_by_id[m_9b]["live_workers"] == 1
            assert models_by_id[m_35b]["live_workers"] == 1
            assert models_by_id[m_4b]["live_workers"] == 0
            for rail_key in ("free_pow", "elysium_hype", "l402", "prepaid_bearer"):
                assert rail_key in card["rails"], f"missing rail {rail_key}"
            gw_bip340_pub = card["authentication"]["delegation_bip340_pubkey"]
            assert len(gw_bip340_pub) == 64 and gw_bip340_pub == app.ledger.delegation_pubkey_hex
            assert "OpenAI(" in card["snippets"]["openai_python_sdk"]
            assert "curl " in card["snippets"]["curl_mcp_tools_list"]

            st_llms, hdrs_llms, raw_llms = http_req(port, "GET", "/llms.txt")
            assert st_llms == 200 and "text/plain" in hdrs_llms["content-type"]
            llms_txt = raw_llms.decode("utf-8")
            assert "/.well-known/agent-card.json" in llms_txt
            assert "POST https://aichat.fyi/v1/mcp" in llms_txt
            assert "aichat_quote" in llms_txt and "prepaid_bearer" in llms_txt
            assert "\u2014" not in llms_txt and "\u2013" not in llms_txt
            print("PASS 1: /.well-known/agent-card.json + /llms.txt live models, rails, pubkey & SDK snippets verified")

            # --- 2. Structured HTTP 402 & WS payment_required machine quotes ---
            st402, hdrs402, raw402 = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "quote me"}]},
            )
            assert st402 == 402
            assert "x402" in hdrs402.get("x-payment-required", "")
            assert "www-authenticate" in hdrs402
            q402 = json.loads(raw402)
            assert q402["prepaid_fund_url"] == "https://aichat.fyi/v1/delegations"
            assert q402["L402-Elysium"]["scheme"] == "L402-Elysium"
            assert q402["L402-Elysium"]["chain_id"] == 99901
            assert q402["L402-Elysium"]["pay_to"] == DEFAULT_ELYSIUM_PAY_TO
            assert q402["L402-Elysium"]["challenge"].startswith("L402-Elysium macaroon=")
            x402 = q402["x402"]
            assert x402["x402Version"] == 1 and x402["spot_sats"] == 25
            assert x402["prepaid_fund_url"] == "https://aichat.fyi/v1/delegations"
            accept_rails = {a["rail"]: a for a in x402["accepts"]}
            assert set(accept_rails.keys()) == {"free_pow", "elysium_hype", "l402", "prepaid_bearer"}
            assert accept_rails["elysium_hype"]["network"] == "eip155:99901"
            assert accept_rails["prepaid_bearer"]["fundUrl"] == "https://aichat.fyi/v1/delegations"
            assert "prepaid_delegation" in q402["doors"]

            # WS payment_required carries the same structured quote fields
            ws = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws.send_json({"type": "chat", "model": m_9b, "messages": [{"role": "user", "content": "ws 402"}]})
                pr = ws.recv_json()
                assert pr["type"] == "payment_required"
                assert pr["x402"]["x402Version"] == 1
                assert pr["L402-Elysium"]["chain_id"] == 99901
                assert pr["prepaid_fund_url"] == "https://aichat.fyi/v1/delegations"
            finally:
                ws.close()
            print("PASS 2: Structured HTTP 402 & WS payment_required machine quotes (x402 + L402-Elysium + prepaid_fund_url) verified")

            # --- 3. Zero-dependency MCP JSON-RPC 2.0 bridge (POST /v1/mcp) ---
            st_mg, _, raw_mg = http_req(port, "GET", "/v1/mcp")
            assert st_mg == 200 and set(json.loads(raw_mg)["tools"]) == {
                "aichat_models", "aichat_quote", "aichat_chat", "aichat_health"
            }

            st_init, res_init = mcp_rpc(port, "initialize", {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}}, req_id=1)
            assert st_init == 200 and res_init["id"] == 1
            assert res_init["result"]["protocolVersion"] == "2025-03-26"
            assert res_init["result"]["serverInfo"]["name"] == "aichat-fyi-gateway"

            st_notif, res_notif = mcp_rpc(port, "notifications/initialized", {}, req_id=None)
            assert st_notif == 202 and res_notif == {}

            st_ping, res_ping = mcp_rpc(port, "ping", {}, req_id="p1")
            assert st_ping == 200 and res_ping["result"] == {}

            st_list, res_list = mcp_rpc(port, "tools/list", {}, req_id=2)
            assert st_list == 200
            tool_names = [t["name"] for t in res_list["result"]["tools"]]
            assert tool_names == ["aichat_models", "aichat_quote", "aichat_chat", "aichat_health"]

            # aichat_health
            st_h, res_h = mcp_rpc(port, "tools/call", {"name": "aichat_health", "arguments": {}}, req_id=3)
            assert st_h == 200 and res_h["result"]["isError"] is False
            assert res_h["result"]["structuredContent"]["delegation"]["bip340_pubkey"] == gw_bip340_pub

            # aichat_models (all vs live_only)
            _, res_m_all = mcp_rpc(port, "tools/call", {"name": "aichat_models", "arguments": {}}, req_id=4)
            assert res_m_all["result"]["structuredContent"]["count"] == 4
            _, res_m_live = mcp_rpc(port, "tools/call", {"name": "aichat_models", "arguments": {"live_only": True}}, req_id=5)
            assert res_m_live["result"]["structuredContent"]["count"] == 2

            # aichat_quote
            _, res_q = mcp_rpc(port, "tools/call", {"name": "aichat_quote", "arguments": {"model": m_9b}}, req_id=6)
            assert res_q["result"]["isError"] is False
            q_sc = res_q["result"]["structuredContent"]
            assert q_sc["model"] == m_9b and q_sc["live_workers"] == 1
            assert q_sc["x402"]["x402Version"] == 1
            assert q_sc["L402-Elysium"]["chain_id"] == 99901
            assert q_sc["prepaid_fund_url"] == "https://aichat.fyi/v1/delegations"

            # aichat_chat unpaid -> isError True, status 402
            _, res_c402 = mcp_rpc(port, "tools/call", {"name": "aichat_chat", "arguments": {"model": m_9b, "prompt": "unpaid"}}, req_id=7)
            assert res_c402["result"]["isError"] is True
            assert res_c402["result"]["structuredContent"]["status"] == 402
            assert res_c402["result"]["structuredContent"]["x402"]["x402Version"] == 1

            # aichat_chat 0-worker model -> isError True, status 503 (before 402)
            _, res_c503 = mcp_rpc(port, "tools/call", {"name": "aichat_chat", "arguments": {"model": m_4b, "prompt": "offline"}}, req_id=8)
            assert res_c503["result"]["isError"] is True
            assert res_c503["result"]["structuredContent"]["status"] == 503

            # aichat_chat with free PoW solved from quote -> succeeds & caps max_tokens <= 512
            pow_stamp = solve_pow_stamp(q_sc["pow_challenge"]["challenge"], q_sc["pow_challenge"]["bits"])
            seen_jobs.clear()
            _, res_cpow = mcp_rpc(
                port,
                "tools/call",
                {
                    "name": "aichat_chat",
                    "arguments": {
                        "model": m_9b,
                        "prompt": "hello mcp pow",
                        "max_tokens": 2048,
                        "pow": pow_stamp,
                    },
                },
                req_id=9,
            )
            assert res_cpow["result"]["isError"] is False
            sc_pow = res_cpow["result"]["structuredContent"]
            assert sc_pow["content"] == f"Echo[{m_9b}]: hello mcp pow"
            assert sc_pow["rail"] == "x402_qwork_pow" and sc_pow["cost_sats"] == 0
            assert seen_jobs[-1]["max_tokens"] == FREE_TIER_MAX_TOKENS

            # JSON-RPC error handling: invalid JSON (-32700), bad request (-32600), unknown method (-32601), unknown tool (-32602)
            _, _, raw_badjson = http_req(port, "POST", "/v1/mcp", b"{not-json")
            assert json.loads(raw_badjson)["error"]["code"] == -32700
            _, _, raw_badreq = http_req(port, "POST", "/v1/mcp", {"jsonrpc": "1.0", "id": 1, "method": "ping"})
            assert json.loads(raw_badreq)["error"]["code"] == -32600
            _, res_unk_m = mcp_rpc(port, "nonexistent/method", {}, req_id=10)
            assert res_unk_m["error"]["code"] == -32601
            _, res_unk_t = mcp_rpc(port, "tools/call", {"name": "no_such_tool", "arguments": {}}, req_id=11)
            assert res_unk_t["error"]["code"] == -32602
            print("PASS 3: MCP JSON-RPC 2.0 bridge (initialize, tools/list, aichat_models, aichat_quote, aichat_chat PoW, aichat_health, error codes) verified")

            # --- 4. Cryptographically Scoped Budget Delegation Tokens (HMAC-SHA256) ---
            # 4a. Unfunded POST /v1/delegations -> HTTP 402 structured quote
            st_du, _, raw_du = http_req(port, "POST", "/v1/delegations", {"max_sats": 50})
            assert st_du == 402 and json.loads(raw_du)["x402"]["resource"] == "/v1/delegations"

            # 4b. Fund via settled L402 invoice (100 sats) -> mint 50-sat model-scoped HMAC token
            _, _, raw_inv = http_req(port, "POST", "/v1/invoices", {"amount_sats": 100})
            inv = json.loads(raw_inv)["invoice"]
            _, _, raw_set = http_req(port, "POST", "/v1/invoices/settle", {"payment_hash": inv["payment_hash"]})
            settled = json.loads(raw_set)["settled"]
            l402_hdr = f"L402 {settled['macaroon']}:{settled['preimage']}"

            st_dm, _, raw_dm = http_req(
                port,
                "POST",
                "/v1/delegations",
                {
                    "max_sats": 50,
                    "allowed_models": [m_9b],
                    "max_tokens_per_call": 1024,
                    "ttl_secs": 1800,
                },
                headers={"Authorization": l402_hdr},
            )
            assert st_dm == 200, f"expected 200, got {st_dm}: {raw_dm}"
            dm = json.loads(raw_dm)
            assert dm["ok"] is True and dm["mode"] == "l402_funded" and dm["funded_sats"] == 100
            hmac_tok = dm["token"]
            assert hmac_tok.startswith("qwd1.")
            assert dm["claims"]["alg"] == "hmac-sha256" and dm["claims"]["max_sats"] == 50
            assert dm["claims"]["allowed_models"] == [m_9b]

            # Inspect before spend
            st_ins, _, raw_ins = http_req(port, "GET", "/v1/delegations/inspect", headers={"Authorization": f"Bearer {hmac_tok}"})
            assert st_ins == 200
            ins_obj = json.loads(raw_ins)["delegation"]
            assert ins_obj["remaining_sats"] == 50 and ins_obj["spent_sats"] == 0 and ins_obj["active"] is True

            # Spend #1 on allowed model via OpenAI Bearer auth (caps max_tokens to 1024)
            seen_jobs.clear()
            st_c1, hdrs_c1, raw_c1 = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "turn 1"}], "max_tokens": 4096},
                headers={"Authorization": f"Bearer {hmac_tok}"},
            )
            assert st_c1 == 200
            assert hdrs_c1["x-aichat-rail"] == "delegation_bearer"
            assert hdrs_c1["x-aichat-budget-remaining-sats"] == "25"
            assert hdrs_c1["x-aichat-delegation-id"] == dm["claims"]["token_id"]
            assert seen_jobs[-1]["max_tokens"] == 1024
            assert json.loads(raw_c1)["qwencoin"]["delegation"]["remaining_sats"] == 25

            # Disallowed model rejected (402) and does NOT consume budget
            st_dis, _, raw_dis = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_35b, "messages": [{"role": "user", "content": "wrong model"}]},
                headers={"Authorization": f"Bearer {hmac_tok}"},
            )
            assert st_dis == 402 and "delegation_model_not_allowed" in json.loads(raw_dis)["reason"]

            # Spend #2 via MCP aichat_chat using HTTP Authorization: Bearer qwd1.* header!
            _, res_mcp_del = mcp_rpc(
                port,
                "tools/call",
                {"name": "aichat_chat", "arguments": {"model": m_9b, "prompt": "mcp turn 2"}},
                req_id=12,
                headers={"Authorization": f"Bearer {hmac_tok}"},
            )
            assert res_mcp_del["result"]["isError"] is False
            sc_del = res_mcp_del["result"]["structuredContent"]
            assert sc_del["rail"] == "delegation_bearer"
            assert sc_del["delegation"]["remaining_sats"] == 0

            # Spend #3 fails with budget exhausted (50/50 spent)
            st_exh, _, raw_exh = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "over budget"}]},
                headers={"Authorization": f"Bearer {hmac_tok}"},
            )
            assert st_exh == 402 and "delegation_budget_exhausted" in json.loads(raw_exh)["reason"]

            # Tampered token payload rejected with delegation_invalid_signature
            p0, p1, p2 = hmac_tok.split(".")
            tampered_claims = json.loads(base64.urlsafe_b64decode(p1 + "=" * ((4 - len(p1) % 4) % 4)))
            tampered_claims["max_sats"] = 999999
            tampered_p1 = base64.urlsafe_b64encode(
                json.dumps(tampered_claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).rstrip(b"=").decode("ascii")
            tampered_tok = f"{p0}.{tampered_p1}.{p2}"
            st_tamp, _, raw_tamp = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "tamper"}]},
                headers={"Authorization": f"Bearer {tampered_tok}"},
            )
            assert st_tamp == 402 and json.loads(raw_tamp)["reason"] == "delegation_invalid_signature"
            print("PASS 4: HMAC-SHA256 delegation token (L402 funding, model scope, max_tokens cap, HTTP+MCP spend, exhaustion, tamper rejection) verified")

            # --- 5. BIP-340 Schnorr Delegation Tokens (Elysium-funded + Offline Issuer Minting) ---
            # 5a. Mint BIP-340 token funded via Elysium 99901 HYPE tx (0.0006 HYPE = 75 sats)
            st_eb, _, raw_eb = http_req(
                port,
                "POST",
                "/v1/delegations",
                {"alg": "bip340", "allowed_models": ["*"]},
                headers={"X-Aichat-Elysium-Tx": valid_ely_tx},
            )
            assert st_eb == 200, f"expected 200, got {st_eb}: {raw_eb}"
            eb = json.loads(raw_eb)
            assert eb["mode"] == "elysium_funded" and eb["funded_sats"] == 75
            bip_tok = eb["token"]
            assert eb["claims"]["alg"] == "bip340" and eb["claims"]["issuer"] == gw_bip340_pub
            # Verify offline using ONLY gateway's published BIP-340 pubkey from agent-card.json!
            ok_off, why_off, cl_off = verify_delegation_token_stateless(
                bip_tok, allowed_bip340_pubkeys={gw_bip340_pub}
            )
            assert ok_off and why_off == "ok" and cl_off["max_sats"] == 75

            # Use BIP-340 delegation token over WS /v1/stream!
            ws2 = connect_websocket_client(f"ws://127.0.0.1:{port}/v1/stream", timeout=5.0)
            try:
                ws2.send_json(
                    {
                        "type": "chat",
                        "model": m_35b,
                        "messages": [{"role": "user", "content": "bip340 ws"}],
                        "payment_token": bip_tok,
                    }
                )
                meta = ws2.recv_json()
                assert meta["type"] == "meta" and meta["rail"] == "delegation_bearer"
                assert meta["delegation"]["remaining_sats"] == 50
                while True:
                    ev = ws2.recv_json()
                    if ev["type"] == "done":
                        assert ev["receipt"]["rail"] == "delegation_bearer"
                        break
            finally:
                ws2.close()

            # 5b. Offline payer-minted BIP-340 token (allowlisted pubkey, zero gateway round-trip to mint!)
            offline_tok, _ = mint_bip340_delegation_token(
                offline_issuer_sec,
                max_sats=25,
                allowed_models=[m_9b],
                ttl_secs=600,
                funding_ref="offline_payer",
            )
            st_off, hdrs_off, _ = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "offline bip340"}]},
                headers={"Authorization": f"Bearer {offline_tok}"},
            )
            assert st_off == 200 and hdrs_off["x-aichat-rail"] == "delegation_bearer"
            assert hdrs_off["x-aichat-budget-remaining-sats"] == "0"

            # Unknown BIP-340 issuer rejected
            unk_tok, _ = mint_bip340_delegation_token(unknown_issuer_sec, max_sats=100, ttl_secs=600)
            st_unk, _, raw_unk = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "rogue"}]},
                headers={"Authorization": f"Bearer {unk_tok}"},
            )
            assert st_unk == 402 and json.loads(raw_unk)["reason"] == "delegation_unknown_issuer"

            # Expired BIP-340 token rejected
            now_i = int(time.time())
            exp_tok, _ = mint_bip340_delegation_token(
                offline_issuer_sec, max_sats=100, expires_at=now_i + 1, now=now_i - 10
            )
            ok_exp, why_exp, _ = verify_delegation_token_stateless(
                exp_tok, allowed_bip340_pubkeys={offline_issuer_pub}, now=now_i + 5
            )
            assert not ok_exp and why_exp == "delegation_expired"
            print("PASS 5: BIP-340 Schnorr delegation tokens (Elysium-funded, offline verify, WS stream, offline issuer, unknown/expired rejection) verified")

            # --- 6. Hierarchical Sub-Delegation (Strict Attenuation) + Revocation + Concurrency Cap ---
            # Mint parent via admin token (100 sats, [m_9b, m_35b], max_tokens=2048)
            st_p, _, raw_p = http_req(
                port,
                "POST",
                "/v1/delegations",
                {"max_sats": 100, "allowed_models": [m_9b, m_35b], "max_tokens_per_call": 2048, "ttl_secs": 1200},
                headers={"Authorization": f"Bearer {admin_bearer}"},
            )
            assert st_p == 200
            p_res = json.loads(raw_p)
            parent_tok = p_res["token"]
            parent_exp = p_res["claims"]["expires_at"]

            # Attenuation violation checks (403)
            for bad_body, expected_err in [
                ({"max_sats": 25, "allowed_models": ["*"]}, "child_models_exceed_parent_scope"),
                ({"max_sats": 25, "expires_at": parent_exp + 60}, "child_expires_after_parent"),
                ({"max_sats": 25, "max_tokens_per_call": 4096}, "child_max_tokens_exceeds_parent"),
                ({"max_sats": 150}, "parent_budget_insufficient"),
            ]:
                st_b, _, raw_b = http_req(
                    port,
                    "POST",
                    "/v1/delegations",
                    bad_body,
                    headers={"Authorization": f"Bearer {parent_tok}"},
                )
                assert st_b == 403 and expected_err in json.loads(raw_b)["error"], f"expected {expected_err}, got {st_b} {raw_b}"

            # Valid sub-delegation: carve 50 sats strictly scoped to m_9b & 512 tokens
            st_sub, _, raw_sub = http_req(
                port,
                "POST",
                "/v1/delegations",
                {"max_sats": 50, "allowed_models": [m_9b], "max_tokens_per_call": 512, "ttl_secs": 300},
                headers={"Authorization": f"Bearer {parent_tok}"},
            )
            assert st_sub == 200
            sub = json.loads(raw_sub)
            assert sub["mode"] == "sub_delegation" and sub["parent_remaining_sats"] == 50
            child_tok = sub["token"]

            # Confirm parent budget was atomically reduced to 50 sats
            _, _, raw_pins = http_req(port, "GET", "/v1/delegations/inspect", headers={"Authorization": f"Bearer {parent_tok}"})
            assert json.loads(raw_pins)["delegation"]["remaining_sats"] == 50

            # Self-revoke child token -> immediately blocked on chat & shown revoked on inspect
            st_rev, _, raw_rev = http_req(
                port,
                "POST",
                "/v1/delegations/revoke",
                {},
                headers={"Authorization": f"Bearer {child_tok}"},
            )
            assert st_rev == 200 and json.loads(raw_rev)["revoked"] is True
            st_after_rev, _, raw_ar = http_req(
                port,
                "POST",
                "/v1/chat/completions",
                {"model": m_9b, "messages": [{"role": "user", "content": "after revoke"}]},
                headers={"Authorization": f"Bearer {child_tok}"},
            )
            assert st_after_rev == 402 and json.loads(raw_ar)["reason"] == "delegation_revoked"
            _, _, raw_rins = http_req(port, "GET", f"/v1/delegations/inspect?token={child_tok}")
            assert json.loads(raw_rins)["delegation"]["revoked"] is True

            # Concurrent overspend protection: 6 parallel debits of 25 sats against a 50-sat token -> exactly 2 succeed
            conc_mint = app.ledger.mint_delegation_token(max_sats=50, allowed_models=[m_9b], ttl_secs=600)
            conc_tok = conc_mint["token"]

            def _try_debit(_i: int) -> bool:
                ok_d, _, _ = app.ledger.verify_and_debit_delegation(conc_tok, model_id=m_9b, cost_sats=25)
                return ok_d

            with ThreadPoolExecutor(max_workers=6) as ex:
                results = list(ex.map(_try_debit, range(6)))
            assert results.count(True) == 2 and results.count(False) == 4, f"expected 2 ok / 4 fail, got {results}"
            print("PASS 6: Sub-delegation strict attenuation, atomic parent debit, revocation, and concurrency overspend guard verified")

            print("\nALL 6 AGENTIC COMMERCE (APPROACH B) E2E TEST SUITES PASSED (100%)")
        finally:
            worker.stop()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
