"""Local-only integration checks for signed worker enrollment and prompt routing."""
import json
from pathlib import Path
import tempfile
import threading
import unittest

from qwencoin_runner.bridge import BridgeWorkerClient, WebSocketHandshakeError, connect_websocket
from tools.hosted_gateway.billing import solve_pow_stamp
from tools.hosted_gateway.canary import CanaryConfig
from tools.hosted_gateway.server import create_hosted_gateway
from tools.hosted_gateway.tests.test_community_canary import MODEL_9B, http_req, make_honest_infer, wait_until
from tools.hosted_gateway.worker_auth import generate_seckey_hex
from tools.hosted_gateway.worker_pool import OutboundWorkerClient
from tools.hosted_gateway.ws_proto import connect_websocket_client


class CommunityIsolationTests(unittest.TestCase):
    def gateway(self, *, enabled=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        server, self.app = create_hosted_gateway(
            host="127.0.0.1", port=0, db_path=Path(tmp.name) / "gateway.db",
            worker_token="private-fixture", worker_pubkeys=set(), base_pow_bits=8,
            start_peer_prober=False, community_workers_enabled=enabled, community_max_workers=1,
            # A conflicting dev setting must never admit an anonymous trusted worker.
            allow_unauthenticated_workers=enabled, hedge_ttft_ms=25,
            canary_config=CanaryConfig(join_canary_count=1, canary_interval_s=3600.0),
        )
        self.addCleanup(self.app.close)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.port = server.server_address[1]
        self.ws_url = f"ws://127.0.0.1:{self.port}/v1/workers/connect"

    def client(self, worker_id="synthetic-host", **kwargs):
        return BridgeWorkerClient(
            gateway_ws_url=self.ws_url, upstream_url="http://127.0.0.1:1",
            worker_id=worker_id, models=[MODEL_9B], community=True,
            bip340_seckey_hex=generate_seckey_hex(), **kwargs,
        )

    def directory(self, route="/v1/workers/enroll"):
        status, _, raw = http_req(self.port, "GET", route)
        self.assertEqual(status, 200)
        return json.loads(raw)

    def test_disabled_and_enrollment_protocol(self):
        self.gateway(enabled=False)
        listing = self.directory()
        self.assertFalse(self.directory("/v1/models?community=true")["community"])
        self.assertEqual(self.directory("/health")["worker_auth"]["community_lane"]["canary_auditor"], "disabled")
        self.assertEqual(listing["community_lane"]["state"], "disabled")
        self.assertIsNone(listing["enrollment"]["command"])
        self.assertEqual(listing["enrollment"]["connect"], "wss://aichat.fyi/v1/workers/connect")
        status, headers, raw = http_req(self.port, "POST", "/v1/workers/enroll", {})
        self.assertEqual(status, 405)
        self.assertIn("GET", headers["allow"])
        self.assertEqual(json.loads(raw)["error"], "websocket_required")
        with self.assertRaises(WebSocketHandshakeError) as err:
            connect_websocket(self.ws_url, headers=self.client().build_connect_headers())
        self.assertEqual(err.exception.status_code, 401)

    def test_signed_upgrade_and_registration_must_have_same_identity(self):
        self.gateway()
        self.assertTrue(self.directory()["community_lane"]["accepting"])
        with self.assertRaises(WebSocketHandshakeError) as err:
            connect_websocket(self.ws_url)
        self.assertEqual(err.exception.status_code, 401)
        client = self.client()
        unsigned = client.build_register_payload()
        for item in (unsigned, unsigned["meta"]):
            item.pop("hello_sig")
        for payload, expected in (
            (unsigned, "signed_worker_hello_required"),
            (self.client().build_register_payload(), "hello_pubkey_mismatch"),
        ):
            ws = connect_websocket(self.ws_url, headers=client.build_connect_headers())
            try:
                ws.send_json(payload)
                self.assertEqual(ws.recv_json()["error"], expected)
            finally:
                ws.close()
        self.assertEqual(self.directory()["count"], 0)

    def test_capacity_rechecked_after_signed_upgrade(self):
        self.gateway()
        clients = [self.client(f"worker-{i}") for i in range(2)]
        sockets = []
        for client in clients:
            ws = connect_websocket(self.ws_url, headers=client.build_connect_headers())
            self.addCleanup(ws.close)
            sockets.append(ws)
        sockets[0].send_json(clients[0].build_register_payload())
        self.assertEqual(sockets[0].recv_json()["type"], "registered")
        sockets[1].send_json(clients[1].build_register_payload())
        self.assertEqual(sockets[1].recv_json()["error"], "community_lane_full")
        self.assertEqual(self.directory()["count"], 1)

    def chat(self, content, **opts):
        status, _, raw = http_req(self.port, "GET", "/v1/pow-challenge")
        self.assertEqual(status, 200)
        challenge = json.loads(raw)
        stamp = solve_pow_stamp(challenge["challenge"], challenge["bits"])
        return http_req(
            self.port, "POST", "/v1/chat/completions",
            {"model": MODEL_9B, "messages": [{"role": "user", "content": content}], **opts},
            headers={"X-Qwencoin-Work": f"{stamp['challenge']}:{stamp['nonce']}"},
        )

    def test_explicit_opt_in_and_no_implicit_hedge(self):
        self.gateway()
        seen = []
        client = self.client(infer_fn=make_honest_infer(seen_jobs=seen, label="consented"))
        bridge = threading.Thread(
            target=client.serve_forever, kwargs={"probe_upstream": False, "max_sessions": 1}, daemon=True,
        )
        bridge.start()
        self.addCleanup(bridge.join, 2)
        self.addCleanup(client.stop)
        pool = self.app.pool
        self.assertTrue(wait_until(lambda: pool.live_worker_count_for(MODEL_9B, allow_community=True) == 1))
        self.assertEqual(pool.live_worker_count_for(MODEL_9B), 0)
        self.assertEqual(pool.model_telemetry(MODEL_9B)["live_workers"], 0)
        self.assertEqual(pool.model_telemetry(MODEL_9B, allow_community=True)["live_workers"], 1)
        for query, allowed in (("", False), ("?community=1", True), ("?community=true", True),
                               ("?community=true&community=0", False), ("?community=yes", False), ("", False)):
            catalog = self.directory("/v1/models" + query)
            self.assertIs(catalog["community"], allowed)
            row = next(m for m in catalog["data"] if m["id"] == MODEL_9B)
            self.assertEqual(row["live_workers"], int(allowed))
            self.assertEqual((row["trusted_workers"], row["community_workers"]), (0, 1))
            self.assertTrue(row["requires_community_consent"])
            self.assertIs(row["recommended"], allowed)
        health = self.directory("/health")
        self.assertTrue(health["worker_auth"]["fail_closed"])
        lane = health["worker_auth"]["community_lane"]
        self.assertEqual((lane["verified_workers"], lane["canary_auditor"]), (1, "active"))
        self.assertEqual(health["pool"]["routable_workers"], 0)
        self.assertEqual(health["pool"]["routable_workers_with_consent"], 1)
        listing = self.directory("/v1/workers")
        self.assertEqual(listing, self.directory("/v1/workers/list"))
        self.assertEqual(listing["community_lane"]["state"], "full")
        self.assertIsNone(listing["enrollment"]["command"])
        self.assertNotIn("synthetic-host", json.dumps(listing))
        for opts in ({}, {"community": "true"}, {"community": False}, {"community": 1}, {"stream": True}):
            self.assertEqual(self.chat("private-fixture-message", **opts)[0], 503)
        status, _, raw = self.chat("public-fixture-message", community=True)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["choices"][0]["message"]["content"], "consented")
        self.assertIn("public-fixture-message", json.dumps(seen))

        # Consent on a WebSocket is per turn. Query strings, truthy integers
        # and previous opted-in turns cannot authorize a new prompt.
        ws = connect_websocket_client(f"ws://127.0.0.1:{self.port}/v1/stream?community=1", timeout=3.0)
        self.addCleanup(ws.close)
        for options in ({"community": True}, {}, {"community": 1}, {"community": "true"}):
            ws.send_json({"type": "pow_challenge"})
            challenge = ws.recv_json()
            stamp = solve_pow_stamp(challenge["challenge"], challenge["bits"])
            allowed = options.get("community") is True
            content = "public-ws-turn" if allowed else "private-ws-turn"
            ws.send_json({"type": "chat", "model": "auto", "pow": stamp,
                          "messages": [{"role": "user", "content": content}], **options})
            while True:
                event = ws.recv_json()
                if event["type"] in ("done", "error"):
                    self.assertEqual(event["type"], "done" if allowed else "error", event)
                    break
        self.assertIn("public-ws-turn", json.dumps(seen))
        self.assertNotIn("private-ws-turn", json.dumps(seen))

        # A slow trusted worker must never cause a private request to be
        # hedged over to an idle, verified community worker.
        trusted = OutboundWorkerClient(
            self.ws_url, worker_id="trusted", models=[MODEL_9B], auth_token="private-fixture",
            infer_fn=make_honest_infer(label="trusted-only", delay_s=0.2),
        )
        self.addCleanup(trusted.stop)
        threading.Thread(target=trusted.run_once, daemon=True).start()
        self.assertTrue(wait_until(lambda: pool.live_worker_count_for(MODEL_9B) == 1))
        status, _, raw = self.chat("private-fixture-message")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["choices"][0]["message"]["content"], "trusted-only")
        self.assertNotIn("private-fixture-message", json.dumps(seen))


if __name__ == "__main__":
    unittest.main()
