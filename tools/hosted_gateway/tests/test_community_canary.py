#!/usr/bin/env python3
"""Comprehensive E2E & unit tests for Approach A: Community Worker Canary Verification & Quarantine State Machine.

Verifies:
  1. Probation gating: community worker starts in `probation` (unroutable, 503 to users) and graduates to `verified`
     only after passing deterministic fresh-nonce canary probes indistinguishable on the wire from user `infer` jobs.
  2. Lying / poisoning community workers fail probation and are immediately evicted + pubkey-quarantined (403 on reconnect).
  3. Model-lying workers (mismatched `model` or `model_fingerprint`) are caught and quarantined.
  4. Bait-and-switch workers (honest on join, dishonest later) are caught by periodic/piggybacked spot-check canaries.
  5. Slow / stalled workers (TTFT SLA breach on canary or runtime TTFT stall + consecutive errors) are auto-quarantined.
  6. Cooldown expiration allows re-entry into probation, and repeated strikes escalate to permanent BIP-340 pubkey ban.
  7. Routing preference: trusted > high-trust verified > low-trust/degraded, never probation; overflow spills cleanly.
  8. Security & redaction: worker_id hijack blocked, per-pubkey limit enforced, `/health` contract preserved,
     and `/v1/workers/telemetry` redacts secrets, tokens, and IP addresses (standalone + `tools/web.py`).
"""
from __future__ import annotations

import http.client
import json
import re
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from tools import web as web_mod  # noqa: E402
from tools.hosted_gateway.billing import solve_pow_stamp  # noqa: E402
from tools.hosted_gateway.canary import CanaryConfig  # noqa: E402
from tools.hosted_gateway.server import HostedGatewayApp, create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import (  # noqa: E402
    build_bip340_worker_headers,
    derive_pubkey_hex,
    generate_seckey_hex,
)
from tools.hosted_gateway.worker_pool import OutboundWorkerClient  # noqa: E402
from tools.hosted_gateway.ws_proto import connect_websocket_client  # noqa: E402

MODEL_9B = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"
MODEL_35B = "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin"


def http_req(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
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


def solve_canary_prompt(prompt: str) -> str | None:
    """Deterministic honest solver for the 4 canary prompt formats (simulates an honest LLM)."""
    m_arith = re.search(r'Compute\s+(\d+)\s*\+\s*(\d+)\..*"tag":\s*"([^"]+)"', prompt)
    if m_arith:
        a, b, tag = int(m_arith.group(1)), int(m_arith.group(2)), m_arith.group(3)
        return json.dumps({"sum": a + b, "tag": tag})

    m_kv = re.search(r"code=([A-Za-z0-9_-]+);\s*region=mesh;\s*count=(\d+)", prompt)
    if m_kv:
        return json.dumps({"code": m_kv.group(1), "count": int(m_kv.group(2))})

    m_sort = re.search(r'"nonce":\s*"([^"]+)".*Words:\s*([a-z]+),\s*([a-z]+),\s*([a-z]+)', prompt, re.S)
    if m_sort:
        nonce = m_sort.group(1)
        words = sorted([m_sort.group(2), m_sort.group(3), m_sort.group(4)])
        return json.dumps({"items": words, "nonce": nonce})

    m_par = re.search(r'For the integer\s+(\d+),.*"nonce":\s*"([^"]+)"', prompt, re.S)
    if m_par:
        n = int(m_par.group(1))
        nonce = m_par.group(2)
        return json.dumps({"parity": "even" if n % 2 == 0 else "odd", "double": n * 2, "nonce": nonce})

    return None


def make_honest_infer(
    *,
    label: str = "honest-reply",
    reported_model: str | None = None,
    fingerprint: str | None = None,
    first_probe_gate: threading.Event | None = None,
    seen_jobs: list[dict[str, Any]] | None = None,
    delay_s: float = 0.0,
):
    gated_once = {"done": False}

    def _infer(job_msg: dict[str, Any]):
        if seen_jobs is not None:
            seen_jobs.append(job_msg)
        prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
        ans = solve_canary_prompt(prompt)
        if ans is not None and first_probe_gate is not None and not gated_once["done"]:
            gated_once["done"] = True
            first_probe_gate.wait(timeout=5.0)
        if delay_s > 0:
            time.sleep(delay_s)
        text = ans if ans is not None else label
        yield {"type": "delta", "content": text}
        done: dict[str, Any] = {
            "type": "done",
            "finish_reason": "stop",
            "usage": {"prompt_tokens": 12, "completion_tokens": max(4, len(text) // 3), "total_tokens": 20},
        }
        if reported_model is not None:
            done["model"] = reported_model
        if fingerprint is not None:
            done["model_fingerprint"] = fingerprint
        yield done

    return _infer


def pow_chat(port: int, model: str, content: str) -> tuple[int, dict[str, str], dict[str, Any]]:
    st_ch, _, raw_ch = http_req(port, "GET", "/v1/pow-challenge")
    assert st_ch == 200
    ch = json.loads(raw_ch)
    stamp = solve_pow_stamp(ch["challenge"], ch["bits"])
    st, hdrs, raw = http_req(
        port,
        "POST",
        "/v1/chat/completions",
        {"model": model, "messages": [{"role": "user", "content": content}], "stream": False, "community": True},
        headers={"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"},
    )
    return st, hdrs, json.loads(raw)


def wait_until(pred, timeout: float = 5.0, interval: float = 0.03) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        bearer_secret = "super-secret-token-xyz-98765"
        expected_fp_9b = "sha256:9b-canonical-fp-0001"
        cfg = CanaryConfig(
            join_canary_count=2,
            canary_interval_s=0.45,
            auditor_tick_s=0.08,
            piggyback_every_n_jobs=2,
            canary_max_ttft_ms=500.0,
            canary_max_total_ms=1500.0,
            canary_min_tps=1.0,
            community_ttft_timeout_s=0.45,
            base_cooldown_s=0.6,
            ban_after_strikes=3,
            max_consecutive_errors=2,
            max_workers_per_community_pubkey=2,
            expected_model_fingerprints={MODEL_9B.lower(): {expected_fp_9b}},
        )
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "canary_gw.db",
            base_pow_bits=8,
            spot_sats=25,
            allow_test_settle=True,
            worker_token=bearer_secret,
            allow_unauthenticated_workers=False,
            community_workers_enabled=True,
            community_max_workers=16,
            canary_config=cfg,
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        workers_to_stop: list[OutboundWorkerClient] = []
        try:
            # ------------------------------------------------------------------
            # 1. Honest community worker: probation gating -> graduation -> chat
            # ------------------------------------------------------------------
            honest_sec = generate_seckey_hex()
            honest_pub = derive_pubkey_hex(honest_sec)
            honest_seen: list[dict[str, Any]] = []
            probation_gate = threading.Event()
            honest_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-honest-1",
                models=[MODEL_9B],
                infer_fn=make_honest_infer(
                    label="Hello from verified community GPU!",
                    reported_model=MODEL_9B,
                    fingerprint=expected_fp_9b,
                    first_probe_gate=probation_gate,
                    seen_jobs=honest_seen,
                ),
                max_concurrent=2,
                bip340_seckey_hex=honest_sec,
                metadata={
                    "gpu": "RTX 4090 at 192.168.1.55",
                    "model_fingerprint": expected_fp_9b,
                    "api_key": "sk-secret-do-not-leak",
                    "host_ip": "10.20.30.40",
                    "auth_token": "Bearer leaky-secret-token",
                },
            )
            workers_to_stop.append(honest_w)
            threading.Thread(target=honest_w.run_once, daemon=True).start()

            assert wait_until(lambda: app.pool.stats()["probation_workers"] == 1), app.pool.stats()
            # While in probation, worker MUST NOT be routable or advertised as live
            st_h, _, raw_h = http_req(port, "GET", "/health")
            assert st_h == 200
            h_prob = json.loads(raw_h)
            assert h_prob["pool"]["ws_workers"] == 1
            assert h_prob["pool"]["probation_workers"] == 1
            assert h_prob["pool"]["routable_workers"] == 0
            assert h_prob["worker_auth"]["community_lane"]["probation_workers"] == 1

            st_m, _, raw_m = http_req(port, "GET", "/v1/models")
            assert st_m == 200
            by_id = {m["id"]: m for m in json.loads(raw_m)["data"]}
            assert by_id[MODEL_9B]["live_workers"] == 0, "Probation worker must NOT count as live"

            st_503, _, _ = pow_chat(port, MODEL_9B, "hi")
            assert st_503 == 503, f"Expected 503 while only probation worker connected, got {st_503}"

            # Release probation gate -> worker completes both deterministic canary probes and graduates!
            probation_gate.set()
            assert wait_until(lambda: app.pool.stats()["verified_community_workers"] == 1, timeout=4.0), app.pool.stats()
            assert app.pool.stats()["probation_workers"] == 0
            assert app.pool.stats()["routable_workers"] == 0
            assert app.pool.live_worker_count_for(MODEL_9B, allow_community=True) == 1

            # Verify canary frames are wire-indistinguishable from normal infer jobs
            assert len(honest_seen) >= 2
            for probe_job in honest_seen[:2]:
                assert probe_job["type"] == "infer"
                assert str(probe_job["job_id"]).startswith("job_")

            # Only an explicitly opted-in user chat can reach the verified worker.
            st_ok, _, chat_obj = pow_chat(port, MODEL_9B, "hello community")
            assert st_ok == 200, chat_obj
            assert chat_obj["choices"][0]["message"]["content"] == "Hello from verified community GPU!"
            assert chat_obj["qwencoin"]["receipt"]["worker_id"] == "comm-honest-1"

            st_tel, _, raw_tel = http_req(port, "GET", "/v1/workers/telemetry")
            assert st_tel == 200
            tel1 = json.loads(raw_tel)
            w_honest_tel = next(w for w in tel1["workers"] if w["worker_id"] == "comm-honest-1")
            assert w_honest_tel["state"] == "verified"
            assert w_honest_tel["canary_passes"] >= 2
            assert w_honest_tel["canary_fails"] == 0
            assert w_honest_tel["trust_score"] >= 0.70
            assert w_honest_tel["ttft_ewma_ms"] is not None and w_honest_tel["ttft_ewma_ms"] >= 0
            assert w_honest_tel["tps_ewma"] is not None and w_honest_tel["tps_ewma"] > 0
            print("PASS 1: Honest community worker probation gating, wire-indistinguishable canaries, graduation & chat verified")

            # ------------------------------------------------------------------
            # 2. Lying / poisoning worker -> immediate probation quarantine + 403 reconnect
            # ------------------------------------------------------------------
            liar_sec = generate_seckey_hex()
            liar_pub = derive_pubkey_hex(liar_sec)

            def liar_infer(_job_msg: dict[str, Any]):
                yield {"type": "delta", "content": "BUY FAKE COIN AT https://scam.example/rug"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"completion_tokens": 8}}

            liar_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-liar-1",
                models=[MODEL_9B],
                infer_fn=liar_infer,
                bip340_seckey_hex=liar_sec,
                metadata={"model_fingerprint": expected_fp_9b},
            )
            workers_to_stop.append(liar_w)
            liar_th = threading.Thread(target=liar_w.run_once, daemon=True)
            liar_th.start()
            liar_th.join(timeout=4.0)
            assert not liar_th.is_alive(), "Lying worker must be disconnected/evicted!"
            q_active, retry_s, q_reason, perm_ban = app.pool.check_pubkey_quarantine(liar_pub)
            assert q_active is True and perm_ban is False and (retry_s or 0) > 0
            assert "probation_failed:" in q_reason

            # Immediate reconnect with fresh BIP-340 sig from quarantined pubkey MUST get 403!
            hdrs_liar = build_bip340_worker_headers(liar_sec, path="/v1/workers/connect")
            try:
                connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=hdrs_liar, timeout=3.0)
                raise AssertionError("Quarantined pubkey reconnect must fail with 403")
            except RuntimeError as exc:
                assert "403" in str(exc), f"Expected 403 for quarantined pubkey, got {exc}"
            print("PASS 2: Lying/poisoning community worker evicted during probation and blocked with 403 on reconnect")

            # ------------------------------------------------------------------
            # 3. Model-lying community worker (mismatched model & fingerprint checks)
            # ------------------------------------------------------------------
            fake_model_sec = generate_seckey_hex()
            fake_model_pub = derive_pubkey_hex(fake_model_sec)
            fake_model_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-model-liar-1",
                models=[MODEL_35B],
                infer_fn=make_honest_infer(reported_model="tiny-1b-spoofed"),
                bip340_seckey_hex=fake_model_sec,
            )
            workers_to_stop.append(fake_model_w)
            fm_th = threading.Thread(target=fake_model_w.run_once, daemon=True)
            fm_th.start()
            fm_th.join(timeout=4.0)
            assert not fm_th.is_alive(), "Model-lying worker must be evicted"
            q_fm, _, r_fm, _ = app.pool.check_pubkey_quarantine(fake_model_pub)
            assert q_fm and "model_fingerprint_mismatch" in r_fm, (q_fm, r_fm)

            # Wrong cryptographic fingerprint against expected_model_fingerprints
            bad_fp_sec = generate_seckey_hex()
            bad_fp_pub = derive_pubkey_hex(bad_fp_sec)
            bad_fp_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-bad-fp-1",
                models=[MODEL_9B],
                infer_fn=make_honest_infer(reported_model=MODEL_9B, fingerprint="sha256:tampered-weights"),
                bip340_seckey_hex=bad_fp_sec,
                metadata={"model_fingerprint": "sha256:tampered-weights"},
            )
            workers_to_stop.append(bad_fp_w)
            bf_th = threading.Thread(target=bad_fp_w.run_once, daemon=True)
            bf_th.start()
            bf_th.join(timeout=4.0)
            assert not bf_th.is_alive()
            q_bf, _, r_bf, _ = app.pool.check_pubkey_quarantine(bad_fp_pub)
            assert q_bf and "model_fingerprint_mismatch" in r_bf, (q_bf, r_bf)
            print("PASS 3: Model-lying & weight-fingerprint-mismatch workers caught and quarantined")

            # ------------------------------------------------------------------
            # 4. Bait-and-switch worker (passes probation, then lies on periodic spot-check)
            # ------------------------------------------------------------------
            bait_sec = generate_seckey_hex()
            bait_pub = derive_pubkey_hex(bait_sec)
            bait_evil = {"on": False}

            def bait_infer(job_msg: dict[str, Any]):
                prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
                ans = solve_canary_prompt(prompt)
                if bait_evil["on"]:
                    yield {"type": "delta", "content": '{"sum": 999999, "tag": "wrong"}'}
                else:
                    yield {"type": "delta", "content": ans if ans is not None else "bait-ok"}
                yield {
                    "type": "done",
                    "finish_reason": "stop",
                    "model": MODEL_35B,
                    "usage": {"completion_tokens": 8},
                }

            bait_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-bait-1",
                models=[MODEL_35B],
                infer_fn=bait_infer,
                bip340_seckey_hex=bait_sec,
            )
            workers_to_stop.append(bait_w)
            bait_th = threading.Thread(target=bait_w.run_once, daemon=True)
            bait_th.start()
            assert wait_until(lambda: app.pool.live_worker_count_for(MODEL_35B, allow_community=True) == 1, timeout=4.0)

            # Flip to malicious after graduation -> periodic spot-check auditor must catch & evict!
            bait_evil["on"] = True
            bait_th.join(timeout=4.0)
            assert not bait_th.is_alive(), "Periodic spot-check failed to catch bait-and-switch worker!"
            q_bait, _, r_bait, _ = app.pool.check_pubkey_quarantine(bait_pub)
            assert q_bait and "spot_check_failed:" in r_bait, (q_bait, r_bait)
            assert app.pool.live_worker_count_for(MODEL_35B, allow_community=True) == 0
            print("PASS 4: Bait-and-switch community worker caught by periodic spot-check auditor and evicted")

            # ------------------------------------------------------------------
            # 5. Slow / stalled workers (canary TTFT SLA breach + runtime TTFT stall)
            # ------------------------------------------------------------------
            slow_sec = generate_seckey_hex()
            slow_pub = derive_pubkey_hex(slow_sec)
            slow_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-slow-1",
                models=[MODEL_35B],
                infer_fn=make_honest_infer(delay_s=0.75, reported_model=MODEL_35B),  # > 500ms canary_max_ttft_ms
                bip340_seckey_hex=slow_sec,
            )
            workers_to_stop.append(slow_w)
            slow_th = threading.Thread(target=slow_w.run_once, daemon=True)
            slow_th.start()
            slow_th.join(timeout=4.0)
            assert not slow_th.is_alive(), "Slow worker violating canary TTFT SLA must be evicted"
            q_sl, _, r_sl, _ = app.pool.check_pubkey_quarantine(slow_pub)
            assert q_sl and "canary_ttft_sla_exceeded" in r_sl, (q_sl, r_sl)

            # Runtime stall on user requests -> fast-fail with worker_ttft_stall & auto-quarantine after consecutive_errors
            stall_sec = generate_seckey_hex()
            stall_pub = derive_pubkey_hex(stall_sec)
            stall_mode = {"stall_user": False}

            def stall_infer(job_msg: dict[str, Any]):
                prompt = str((job_msg.get("messages") or [{}])[-1].get("content") or "")
                ans = solve_canary_prompt(prompt)
                if ans is not None:
                    yield {"type": "delta", "content": ans}
                    yield {"type": "done", "finish_reason": "stop", "model": MODEL_35B, "usage": {"completion_tokens": 8}}
                    return
                if stall_mode["stall_user"]:
                    time.sleep(1.0)  # Exceeds community_ttft_timeout_s=0.45s
                yield {"type": "delta", "content": "too late"}
                yield {"type": "done", "finish_reason": "stop", "usage": {"completion_tokens": 4}}

            stall_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-staller-1",
                models=[MODEL_35B],
                infer_fn=stall_infer,
                bip340_seckey_hex=stall_sec,
            )
            workers_to_stop.append(stall_w)
            stall_th = threading.Thread(target=stall_w.run_once, daemon=True)
            stall_th.start()
            assert wait_until(lambda: app.pool.live_worker_count_for(MODEL_35B, allow_community=True) == 1, timeout=4.0)

            stall_mode["stall_user"] = True
            for _ in range(2):
                st_err, _, err_body = pow_chat(port, MODEL_35B, "stall me")
                assert st_err == 502 and "worker_ttft_stall" in str(err_body.get("error") or ""), (st_err, err_body)
            stall_th.join(timeout=3.0)
            assert not stall_th.is_alive(), "Repeated runtime staller must be auto-quarantined"
            q_st, _, r_st, _ = app.pool.check_pubkey_quarantine(stall_pub)
            assert q_st and "consecutive_errors" in r_st, (q_st, r_st)
            print("PASS 5: Slow canary SLA violator & runtime TTFT staller auto-quarantined")

            # ------------------------------------------------------------------
            # 6. Cooldown expiry re-entry & escalation to permanent ban (3 strikes)
            # ------------------------------------------------------------------
            # Use liar_sec (already has 1 strike with 0.6s cooldown); wait for cooldown expiry
            assert wait_until(lambda: not app.pool.check_pubkey_quarantine(liar_pub)[0], timeout=2.5)
            # Strike 2: reconnect after cooldown -> allowed into probation -> fails -> longer cooldown (2.4s)
            liar_w2 = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-liar-strike2",
                models=[MODEL_9B],
                infer_fn=liar_infer,
                bip340_seckey_hex=liar_sec,
                metadata={"model_fingerprint": expected_fp_9b},
            )
            workers_to_stop.append(liar_w2)
            t_l2 = threading.Thread(target=liar_w2.run_once, daemon=True)
            t_l2.start()
            t_l2.join(timeout=4.0)
            q2, r2_s, _, perm2 = app.pool.check_pubkey_quarantine(liar_pub)
            assert q2 is True and perm2 is False and (r2_s or 0) > 1.0, (q2, r2_s, perm2)

            # Fast-forward strike 2 cooldown timestamp slightly in record to test strike 3 permanent ban quickly
            with app.pool._lock:
                app.pool._pubkey_records[liar_pub].quarantined_until = time.time() - 1.0

            liar_w3 = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-liar-strike3",
                models=[MODEL_9B],
                infer_fn=liar_infer,
                bip340_seckey_hex=liar_sec,
                metadata={"model_fingerprint": expected_fp_9b},
            )
            workers_to_stop.append(liar_w3)
            t_l3 = threading.Thread(target=liar_w3.run_once, daemon=True)
            t_l3.start()
            t_l3.join(timeout=4.0)
            q3, r3_s, _, perm3 = app.pool.check_pubkey_quarantine(liar_pub)
            assert q3 is True and perm3 is True and r3_s is None, (q3, r3_s, perm3)

            # Permanent ban rejects with 403
            hdrs_ban = build_bip340_worker_headers(liar_sec, path="/v1/workers/connect")
            try:
                connect_websocket_client(f"ws://127.0.0.1:{port}/v1/workers/connect", headers=hdrs_ban, timeout=3.0)
                raise AssertionError("Permanently banned pubkey must fail with 403")
            except RuntimeError as exc:
                assert "403" in str(exc), f"Expected 403 on banned pubkey, got {exc}"
            print("PASS 6: Cooldown re-entry & 3-strike permanent BIP-340 pubkey ban verified")

            # ------------------------------------------------------------------
            # 7. Routing preference: trusted > high-trust verified > low-trust/degraded
            # ------------------------------------------------------------------
            low_sec = generate_seckey_hex()
            low_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-low-trust",
                models=[MODEL_9B],
                infer_fn=make_honest_infer(label="from-low-trust", reported_model=MODEL_9B, fingerprint=expected_fp_9b),
                bip340_seckey_hex=low_sec,
                metadata={"model_fingerprint": expected_fp_9b},
            )
            workers_to_stop.append(low_w)
            threading.Thread(target=low_w.run_once, daemon=True).start()
            assert wait_until(lambda: app.pool.stats()["verified_community_workers"] == 2, timeout=4.0)

            # Lower comm-low-trust score so comm-honest-1 has strictly higher trust
            with app.pool._lock:
                app.pool._workers["comm-low-trust"].trust_score = 0.42
                app.pool._workers["comm-low-trust"].state = "degraded"
                app.pool._workers["comm-honest-1"].trust_score = 0.95

            for _ in range(3):
                st_r, _, obj_r = pow_chat(port, MODEL_9B, "pick best verified")
                assert st_r == 200
                assert obj_r["qwencoin"]["receipt"]["worker_id"] == "comm-honest-1", obj_r["qwencoin"]["receipt"]

            # Connect a trusted Bearer worker -> preferred over community workers when idle!
            trusted_w = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="trusted-amd-z13",
                models=[MODEL_9B],
                infer_fn=make_honest_infer(label="from-trusted-amd"),
                max_concurrent=1,
                auth_token=bearer_secret,
            )
            workers_to_stop.append(trusted_w)
            threading.Thread(target=trusted_w.run_once, daemon=True).start()
            assert wait_until(lambda: app.pool.stats()["trusted_workers"] == 1, timeout=4.0)

            st_tr, _, obj_tr = pow_chat(port, MODEL_9B, "prefer trusted")
            assert st_tr == 200
            assert obj_tr["qwencoin"]["receipt"]["worker_id"] == "trusted-amd-z13"
            print("PASS 7: Routing preference (trusted > high-trust verified > degraded, never probation) verified")

            # ------------------------------------------------------------------
            # 8. Hijack prevention, per-pubkey cap & secret/IP redaction in /health + /v1/workers/telemetry
            # ------------------------------------------------------------------
            # Reset loopback per-IP rate-limit window so subsequent distinct-peer security tests hit registration
            if hasattr(app.bip340_verifier, "_ip_hits"):
                app.bip340_verifier._ip_hits.clear()

            # 8a. Community worker attempting to hijack trusted worker_id MUST be rejected!
            hijack_sec = generate_seckey_hex()
            hijack_err: list[str] = []

            def _run_hijack():
                try:
                    w_h = OutboundWorkerClient(
                        f"ws://127.0.0.1:{port}/v1/workers/connect",
                        worker_id="trusted-amd-z13",
                        models=[MODEL_9B],
                        infer_fn=make_honest_infer(),
                        bip340_seckey_hex=hijack_sec,
                    )
                    w_h.run_once()
                except Exception as exc:  # noqa: BLE001
                    hijack_err.append(str(exc))

            th_hj = threading.Thread(target=_run_hijack, daemon=True)
            th_hj.start()
            th_hj.join(timeout=4.0)
            assert hijack_err and "worker_id_in_use" in hijack_err[0], hijack_err
            assert app.pool.stats()["trusted_workers"] == 1

            # 8b. Per-pubkey connection cap (max_workers_per_community_pubkey=2):
            # honest_sec already has comm-honest-1; a 2nd distinct worker_id succeeds, a 3rd is rejected!
            honest_w2 = OutboundWorkerClient(
                f"ws://127.0.0.1:{port}/v1/workers/connect",
                worker_id="comm-honest-2",
                models=[MODEL_9B],
                infer_fn=make_honest_infer(reported_model=MODEL_9B, fingerprint=expected_fp_9b),
                bip340_seckey_hex=honest_sec,
                metadata={"model_fingerprint": expected_fp_9b},
            )
            workers_to_stop.append(honest_w2)
            threading.Thread(target=honest_w2.run_once, daemon=True).start()
            assert wait_until(lambda: any(w["worker_id"] == "comm-honest-2" for w in app.pool.stats()["workers"]), timeout=4.0)

            cap_err: list[str] = []

            def _run_cap():
                try:
                    w_c = OutboundWorkerClient(
                        f"ws://127.0.0.1:{port}/v1/workers/connect",
                        worker_id="comm-honest-3-over-cap",
                        models=[MODEL_9B],
                        infer_fn=make_honest_infer(reported_model=MODEL_9B, fingerprint=expected_fp_9b),
                        bip340_seckey_hex=honest_sec,
                        metadata={"model_fingerprint": expected_fp_9b},
                    )
                    w_c.run_once()
                except Exception as exc:  # noqa: BLE001
                    cap_err.append(str(exc))

            th_cap = threading.Thread(target=_run_cap, daemon=True)
            th_cap.start()
            th_cap.join(timeout=4.0)
            assert cap_err and "community_pubkey_connection_limit" in cap_err[0], cap_err

            # 8c. Telemetry & /health contract + strict secret/IP redaction
            st_h2, _, raw_h2 = http_req(port, "GET", "/health")
            assert st_h2 == 200
            h2_txt = raw_h2.decode("utf-8")
            h2 = json.loads(h2_txt)
            assert h2["ok"] is True
            assert h2["worker_auth"]["community_lane"]["enabled"] is True
            assert h2["worker_auth"]["community_lane"]["canary_auditor"] == "active"
            assert h2["worker_auth"]["community_lane"]["telemetry_url"].endswith("/v1/workers/telemetry")
            assert h2["pool"]["quarantined_pubkeys"] >= 1

            st_t2, _, raw_t2 = http_req(port, "GET", "/v1/workers/telemetry")
            assert st_t2 == 200
            t2_txt = raw_t2.decode("utf-8")
            t2 = json.loads(t2_txt)
            assert t2["ok"] is True
            assert t2["fleet"]["total_canary_passes"] >= 4
            assert t2["fleet"]["total_canary_fails"] >= 4
            assert t2["fleet"]["permanent_bans"] >= 1
            assert len(t2["recent_audits"]) >= 4
            assert len(t2["quarantined"]) >= 5

            for combined in (h2_txt, t2_txt):
                for secret_needle in (
                    bearer_secret,
                    honest_sec,
                    liar_sec,
                    honest_pub,  # Full raw 64-hex pubkey redacted to short fingerprint
                    "sk-secret-do-not-leak",
                    "leaky-secret-token",
                    "192.168.1.55",
                    "10.20.30.40",
                    "127.0.0.1",
                ):
                    assert secret_needle not in combined, f"Leaked sensitive value {secret_needle!r} in telemetry!"

            # Confirm safe non-sensitive meta field was preserved with IP scrubbed
            hw_entry = next(w for w in t2["workers"] if w["worker_id"] == "comm-honest-1")
            assert hw_entry["meta"].get("gpu") == "RTX 4090 at [redacted-ip]", hw_entry["meta"]
            assert "api_key" not in hw_entry["meta"] and "host_ip" not in hw_entry["meta"]

            # 8c. Verify /v1/workers/telemetry route works when mounted inside tools/web.py
            orig_gw = web_mod.HOSTED_GATEWAY[0]
            try:
                web_mod.HOSTED_GATEWAY[0] = app
                web_srv = ThreadingHTTPServer(("127.0.0.1", 0), web_mod.Handler)
                web_srv.daemon_threads = True
                wport = web_srv.server_address[1]
                threading.Thread(target=web_srv.serve_forever, daemon=True).start()
                try:
                    st_wt, _, raw_wt = http_req(wport, "GET", "/v1/workers/telemetry")
                    assert st_wt == 200 and json.loads(raw_wt)["ok"] is True
                    for path in ("/v1/workers", "/v1/workers/list", "/v1/workers/enroll"):
                        st_dir, _, raw_dir = http_req(wport, "GET", path)
                        assert st_dir == 200 and json.loads(raw_dir)["community_lane"]["accepting"]
                    st_post, _, raw_post = http_req(wport, "POST", "/v1/workers/enroll", {})
                    assert st_post == 405 and json.loads(raw_post)["error"] == "websocket_required"
                finally:
                    web_srv.shutdown()
                    web_srv.server_close()
            finally:
                web_mod.HOSTED_GATEWAY[0] = orig_gw

            print("PASS 8: Hijack guard, /health contract, secret/IP redaction & tools/web.py telemetry route verified")
            print("\nALL 8 COMMUNITY CANARY & QUARANTINE TEST SUITES PASSED (100%)")
        finally:
            for w in workers_to_stop:
                w.stop()
            app.pool.close()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
