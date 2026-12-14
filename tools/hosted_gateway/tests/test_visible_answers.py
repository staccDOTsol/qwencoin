"""Synthetic inference workers, loopback requests and no model downloads."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from qwencoin_runner.bridge import iter_openai_chat_events
from tools.hosted_gateway.catalog import HERO_TIERS, QWEN_9B, thinking_preference
from tools.hosted_gateway.server import create_hosted_gateway
from tools.hosted_gateway.tests.test_community_canary import http_req
from tools.hosted_gateway.tests.test_hedged_routing_and_earnings import _solve_pow_header
from tools.hosted_gateway.worker_pool import ConnectedWorker, WorkerPool

OTHER = HERO_TIERS[2].repo_id
MESSAGES = [{"role": "user", "content": "hello"}]


class GatewayAnswers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        server, self.app = create_hosted_gateway(
            port=0, db_path=Path(tmp.name) / "fixture.db", worker_token="", worker_pubkeys=set(),
            base_pow_bits=8, start_peer_prober=False, community_workers_enabled=True, hedge_ttft_ms=20,
        )
        self.port = server.server_address[1]
        self.pool = self.app.pool
        self.addCleanup(self.app.close)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def register(self, name, model=QWEN_9B, **kwargs):
        worker = ConnectedWorker(worker_id=name, ws=Mock(), models=[model], **kwargs)
        self.pool._workers[name] = worker
        return worker

    def test_automatic_choice_and_catalog_use_routable_workers(self):
        self.register("community", lane="community", state="verified", authenticated=True, hello_verified=True)
        self.register("pending", lane="community", state="probation", authenticated=True, hello_verified=True)
        self.pool.record_job_metrics("community", QWEN_9B, ttft_ms=1, tps=700)
        listing = self.app.list_models_payload()
        row = next(m for m in listing if m["id"] == QWEN_9B)
        self.assertFalse(any(m["recommended"] for m in listing))
        self.assertEqual((row["live_workers"], row["live_workers_with_consent"]), (0, 1))
        self.assertTrue(row["requires_community_consent"])
        self.assertIsNone(row["avg_tps"])
        self.assertIsNone(row["fastest_worker_id"])
        self.assertFalse(row["enable_thinking_default"])
        health = self.app.health_payload()["pool"]
        self.assertEqual((health["ws_workers"], health["routable_workers"], health["routable_workers_with_consent"]), (2, 0, 1))
        self.register("trusted", model=OTHER, avg_tps=20, avg_ttft_ms=500)
        self.assertEqual(self.app.resolve_model("auto").repo_id, OTHER)
        self.assertEqual(self.app.resolve_model("auto", allow_community=True).repo_id, QWEN_9B)
        self.assertEqual(self.app.resolve_model("qwen3.5:9b").repo_id, QWEN_9B)

    def test_fast_visible_text_beats_delayed_throughput_for_auto_only(self):
        self.register("fast", avg_tps=25, avg_ttft_ms=250)
        self.register("slow", model=OTHER, avg_tps=200, avg_ttft_ms=41000)
        self.assertEqual(self.app.resolve_model("auto").repo_id, QWEN_9B)
        self.assertEqual(self.app.resolve_model(OTHER).repo_id, OTHER)
        with patch.object(self.app, "authorize_request") as auth:
            status, _, body = http_req(self.port, "POST", "/v1/chat/completions", {"model": "missing", "messages": MESSAGES})
            self.assertEqual(status, 404)
            self.assertEqual(json.loads(body)["error"], "model_not_found")
            auth.assert_not_called()

    def test_opt_in_does_not_persist_across_requests(self):
        seen = []
        def send(job):
            if job["type"] != "infer":
                return
            seen.append(job)
            queue = self.pool._job_queues[job["job_id"]]
            for data in ({"type": "delta", "content": "answer"}, {"type": "done", "finish_reason": "stop"}):
                queue.put({"job_id": job["job_id"], **data})
        self.register("local").ws.send_json.side_effect = send
        for extra, expected in [
            ({"enable_thinking": True}, True),
            ({"thinking": {"type": "enabled"}}, True),
            ({"chat_template_kwargs": {"enable_thinking": True, "other": "ignored"}}, True),
            ({"reasoning_effort": "high"}, True), ({"enable_thinking": "true"}, False), ({}, False),
        ]:
            status, _, body = http_req(
                self.port, "POST", "/v1/chat/completions",
                {"model": "auto", "messages": MESSAGES, "temperature": 0.25, **extra},
                _solve_pow_header(self.port),
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["choices"][0]["message"]["content"], "answer")
            self.assertIs(seen[-1]["enable_thinking"], expected)
            self.assertEqual((seen[-1]["temperature"], seen[-1]["model"]), (0.25, QWEN_9B))
            self.assertNotIn("chat_template_kwargs", seen[-1])

    def test_busy_socket_uses_configured_same_model_http_without_wait(self):
        self.register("busy", active_jobs=1, max_concurrent=1)
        self.pool.set_http_upstream(QWEN_9B, "http://127.0.0.1:1")
        with patch.object(self.pool._cond, "wait", side_effect=AssertionError("queued despite HTTP endpoint")):
            name, generator = self.pool.stream_chat(model_id=QWEN_9B, messages=MESSAGES, max_tokens=21)
        self.assertTrue(name.startswith("http:"))
        generator.close()

    def test_reasoning_only_does_not_cancel_visible_answer(self):
        def dispatch(job):
            if job["type"] != "infer":
                return
            self.pool._job_queues[job["job_id"]].put({
                "type": "delta", "job_id": job["job_id"], "reasoning_content": "private",
            })
        def reply(job):
            if job["type"] != "infer":
                return
            queue = self.pool._job_queues[job["job_id"]]
            queue.put({"type": "delta", "job_id": job["job_id"], "content": "answer"})
            queue.put({"type": "done", "job_id": job["job_id"]})
        self.register("thinking", last_seen=1).ws.send_json.side_effect = dispatch
        self.register("answer", last_seen=2).ws.send_json.side_effect = reply
        first, events = self.pool.stream_chat(model_id=QWEN_9B, messages=MESSAGES, max_tokens=5, timeout=1)
        self.assertEqual(first, "thinking")
        result = list(events)
        self.assertEqual(result[0]["content"], "answer")
        self.assertEqual(result[0]["worker_id"], "answer")
        self.assertNotIn("private", json.dumps(result))


class ProviderAnswers(unittest.TestCase):
    def test_share_and_dedicated_http_set_only_the_model_switch(self):
        self.assertIs(thinking_preference({"enable_thinking": False, "reasoning_effort": "high"}), False)
        pool = WorkerPool()
        self.addCleanup(pool.close)
        for infer in (iter_openai_chat_events, pool._iter_http_upstream):
            for model, thinking in [(QWEN_9B, None), (QWEN_9B, True), (QWEN_9B, False), (OTHER, None)]:
                with self.subTest(provider=infer.__name__, model=model, thinking=thinking):
                    with patch("http.client.HTTPConnection") as connection:
                        client = connection.return_value
                        response = client.getresponse.return_value
                        response.status = 200
                        response.getheader.return_value = "text/event-stream"
                        response.readline.side_effect = [
                            b'data: {"choices":[{"delta":{"content":"first"}}]}\n',
                            b'data: [DONE]\n',
                        ]
                        gen = infer("http://127.0.0.1:1/v1", model_id=model, messages=MESSAGES,
                                    temperature=0.7, tools=None, max_tokens=99, enable_thinking=thinking)
                        self.assertEqual(next(gen)["content"], "first")
                        self.assertEqual(response.readline.call_count, 1)
                        self.assertEqual(client.request.call_args.args[1], "/v1/chat/completions")
                        payload = json.loads(client.request.call_args.kwargs["body"])
                        self.assertEqual(payload["temperature"], 0.7)
                        self.assertEqual(payload["messages"], MESSAGES)
                        self.assertEqual(payload["model"], model)
                        self.assertEqual(payload["max_tokens"], 99)
                        self.assertTrue(payload["stream"])
                        if model == QWEN_9B:
                            self.assertEqual(payload["chat_template_kwargs"], {"enable_thinking": bool(thinking)})
                        else:
                            self.assertNotIn("chat_template_kwargs", payload)
                        gen.close()
