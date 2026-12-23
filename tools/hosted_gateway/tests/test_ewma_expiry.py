"""Gateway speed freshness and dispatch using a fake clock and loopback workers."""
from __future__ import annotations

import http.client
import json
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from tools.hosted_gateway import worker_pool
from tools.hosted_gateway.billing import solve_pow_stamp
from tools.hosted_gateway.tests.gateway_fixture import gateway, worker
from tools.hosted_gateway.worker_pool import (
    DEFAULT_CANARY_MODEL_ID as MODEL,
    EWMA_TTL_S,
    ConnectedWorker,
    WorkerPool,
)


class SpeedExpiryTests(unittest.TestCase):
    def setUp(self):
        # Only advance the age of observations. Keep I/O deadlines on the real clock.
        self.now = 0
        clock = patch.object(worker_pool, "_metric_clock", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)

    def test_independent_samples_and_stale_reset_without_polling(self):
        pool = WorkerPool(ewma_alpha=0.25)
        worker = ConnectedWorker("mac", [MODEL], ws=None, pubkey="local")
        pool._workers[worker.worker_id] = worker
        self.assertIsNone(pool.stats()["workers"][0]["ttft_age_s"])
        pool._record_ttft(worker, 100)
        pool._record_ttft(worker, 300)
        pool._record_completion(worker, tps=5)
        pool._record_user_job_outcome(worker, ok=True)
        self.assertEqual(pool.stats()["workers"][0]["ttft_ewma_ms"], 150)

        self.now = EWMA_TTL_S - 1
        pool._record_completion(worker, tps=25)
        self.now += 1
        worker.last_seen = time.time()
        current = pool.stats()["workers"][0]
        self.assertEqual(current["tps_ewma"], 10)
        self.assertEqual(current["tps_age_s"], 1)
        self.assertIsNone(current["ttft_ewma_ms"])
        self.assertIsNone(worker.ewma_ttft_ms)
        self.assertIsNone(worker.ttft_ewma_ms)
        self.assertEqual(worker.ewma_tps, worker.tps_ewma)
        self.assertIsNone(pool.online_workers_by_pubkey()["local"]["ewma_ttft_ms"])
        self.assertEqual(current["score"], pool.default_ttft_ms + 6400)

        pool._record_ttft(worker, 44271.8)
        pool.record_job_metrics("mac", MODEL, ttft_ms=44271.8, tps=10)
        self.now += EWMA_TTL_S
        pool._record_ttft(worker, 120)
        pool.record_job_metrics("mac", MODEL, ttft_ms=120, tps=0)
        self.assertEqual(pool.stats()["workers"][0]["ttft_ewma_ms"], 120)
        self.assertEqual(pool.model_telemetry(MODEL)["avg_ttft_ms"], 120)
        self.assertIsNone(pool.model_telemetry(MODEL)["avg_tps"])
        self.assertIsNone(worker.avg_tps)
        self.assertEqual(worker.avg_ttft_ms, 120)
        pool._record_completion(worker, tps=50)
        self.assertEqual(pool.stats()["workers"][0]["tps_ewma"], 50)

    def test_hedge_penalty_expires_without_resetting_history(self):
        pool = WorkerPool()
        worker = ConnectedWorker("loser", [MODEL], ws=None)
        pool._workers[worker.worker_id] = worker
        pool._record_hedge_backup_win(
            winner=ConnectedWorker("winner", [MODEL], ws=None),
            loser=worker, loser_penalty_ttft_ms=44000,
        )
        self.now = EWMA_TTL_S
        telemetry = pool.telemetry()["workers"][0]
        self.assertIsNone(telemetry["ewma_ttft_ms"])
        self.assertEqual(telemetry["hedged_losses"], 1)
        self.assertEqual(telemetry["score"], 4133.33)  # priors + historic hedge loss

    def test_health_models_and_free_dispatch(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        app, port, token = stack.enter_context(gateway())

        def request(path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET" if body is None else "POST", path,
                             json.dumps(body) if body is not None else None, headers or {})
                response = conn.getresponse()
                self.assertEqual(response.status, 200, path)
                payload = response.read()
                if path != "/v1/chat/completions":
                    return json.loads(payload)
                if body.get("stream"):
                    frames = [line[6:] for line in payload.splitlines() if line.startswith(b"data: ")]
                    self.assertEqual(frames[-1], b"[DONE]")
                    chunks = [json.loads(frame) for frame in frames[:-1]]
                    result = chunks[-1]
                    text = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
                else:
                    result = json.loads(payload)
                    text = result["choices"][0]["message"]["content"]
                self.assertEqual(response.getheader("X-Aichat-Rail"), "x402_qwork_pow")
                self.assertEqual(response.getheader("X-Aichat-Cost-Sats"), "0")
                rid = response.getheader("X-Aichat-Receipt-Id")
                self.assertTrue(rid)
                self.assertEqual(rid, result["qwencoin"]["receipt"]["receipt_id"])
                return text
            finally:
                conn.close()

        def attach(name):
            return stack.enter_context(worker(
                app, port, token, name, [name], metadata={"ttft_ms": 44271, "tps": 1},
            ))

        mac = attach("mac")
        other = attach("other")
        app.pool._record_ttft(mac, 44271.8)
        app.pool._record_completion(mac, tps=1)
        app.pool.record_job_metrics("mac", MODEL, ttft_ms=44271.8, tps=1)
        self.now = EWMA_TTL_S - 1
        before = request("/health")["pool"]
        self.assertEqual(before["ewma_ttl_s"], EWMA_TTL_S)
        self.assertEqual(before["workers"][0]["ttft_ewma_ms"], 44271.8)
        self.assertGreater(before["workers"][0]["score"], before["workers"][1]["score"])

        self.now += 1
        for path in ("/health", "/v1/workers/telemetry"):
            payload = request(path)
            expired = payload.get("pool", payload)["workers"][0]
            self.assertTrue(expired["routable"])
            self.assertEqual(expired["ttft_age_s"], EWMA_TTL_S)
            self.assertEqual(expired["score"], 2633.33)
            for field in ("ttft_ewma_ms", "ewma_ttft_ms", "avg_ttft_ms", "tps_ewma", "ewma_tps", "avg_tps"):
                self.assertIsNone(expired[field], field)
        model = next(m for m in request("/v1/models")["data"] if m["id"] == MODEL)
        self.assertEqual(model["idle_workers"], 2)
        self.assertIsNone(model["avg_ttft_ms"])
        self.assertIsNone(model["avg_tps"])

        # An idle Mac with expired measurements should beat a freshly slow alternative.
        app.pool._record_ttft(other, 4000)
        for stream in (False, True):
            challenge = request("/v1/pow-challenge")
            stamp = solve_pow_stamp(challenge["challenge"], challenge["bits"])
            result = request(
                "/v1/chat/completions",
                {"model": MODEL, "messages": [{"role": "user", "content": "ping"}], "stream": stream},
                {"Content-Type": "application/json", "X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"},
            )
            self.assertEqual(result, "mac")
        fresh = request("/health")["pool"]["workers"][0]
        self.assertEqual(fresh["ttft_age_s"], 0)
        self.assertLess(fresh["ttft_ewma_ms"], 4000)
        self.assertEqual(fresh["completed_jobs"], 3)


if __name__ == "__main__":
    unittest.main()
