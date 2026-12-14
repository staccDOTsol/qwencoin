"""In-process origin checks for the model catalog and generation limit signals."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from tools.hosted_gateway.server import create_hosted_gateway
from tools.hosted_gateway.tests.test_community_canary import MODEL_9B, http_req
from tools.hosted_gateway.tests.test_hedged_routing_and_earnings import _solve_pow_header


class OriginTokenCapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        srv, self.app = create_hosted_gateway(
            port=0, db_path=Path(tmp.name) / "fixture.db", worker_token="", worker_pubkeys=set(),
            base_pow_bits=8, start_peer_prober=False,
        )
        self.port = srv.server_address[1]
        self.addCleanup(self.app.close)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    def test_catalog(self):
        status, _, body = http_req(self.port, "GET", "/v1/models")
        self.assertEqual(status, 200)
        models = json.loads(body)["data"]
        self.assertTrue(all((m["free_max_tokens"], m["paid_max_tokens"]) == (512, 4096) for m in models))
        deepseek = next(m for m in models if "DeepSeek" in m["id"])
        self.assertEqual(deepseek["quant"], "Q4_K")

    def test_json_and_stream_clamps(self):
        def simulate(*, max_tokens, **kwargs):
            generated = 3 if early else max_tokens
            return "fixture", iter((
                {"type": "delta", "content": "test"},
                {"type": "done", "finish_reason": "stop", "usage": {"prompt_tokens": 1, "completion_tokens": generated}},
            ))

        with (
            patch.object(self.app.pool, "live_worker_count_for", return_value=1),
            patch.object(self.app.pool, "stream_chat", side_effect=simulate) as worker,
            patch.object(self.app.ledger, "verify_and_consume_l402", return_value=(True, "fixture", 25)),
        ):
            for paid, cap in ((False, 512), (True, 4096)):
                for stream in (False, True):
                    for requested, early in ((cap + 1, False), (cap + 1, True), (cap - 1, True)):
                        with self.subTest(paid=paid, stream=stream, requested=requested, early=early):
                            auth = {"Authorization": "L402 fixture"} if paid else _solve_pow_header(self.port)
                            body = {
                                "messages": [{"role": "user", "content": "test"}],
                                "model": MODEL_9B, "stream": stream,
                                ("max_completion_tokens" if stream else "max_tokens"): requested,
                            }
                            status, headers, raw = http_req(self.port, "POST", "/v1/chat/completions", body, auth)
                            self.assertEqual(status, 200)
                            self.assertEqual(worker.call_args.kwargs["max_tokens"], min(cap, requested))
                            self.assertEqual(headers.get("x-aichat-token-cap"), str(cap) if requested > cap else None)
                            self.assertIn("X-Aichat-Token-Cap", headers["access-control-expose-headers"])
                            if stream:
                                events = [json.loads(row[6:]) for row in raw.splitlines() if row.startswith(b"data: {")]
                                result = events[-1]
                            else:
                                result = json.loads(raw)
                            self.assertEqual(result["choices"][0]["finish_reason"], "stop" if early else "length")


if __name__ == "__main__":
    unittest.main()
