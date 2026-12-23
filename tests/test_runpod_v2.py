"""Offline RunPod v2 wire format, bootstrap and recovery contracts."""
import base64
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.request
import urllib.response

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import runpod as rp

KEY = "fixture-key"
SEED = {"id": "seed-1", "name": "qwencoin-seed", "status": "RUNNING", "cost": 0.20}
TCP = {"private": 8733, "public": 43001, "type": "tcp", "ip": "8.8.8.8"}


def response(code, body):
    stream = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
    return urllib.response.addinfourl(stream, {}, "", code)


def bootstrap(body):
    return base64.b64decode(body["cmd"][0].split()[1]).decode()


class RunPodV2Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        contexts = contextlib.ExitStack()
        self.addCleanup(contexts.close)
        self.start = contexts.enter_context
        self.start(patch.dict(os.environ, {"HOME": str(self.root), "RUNPOD_API_KEY": KEY}, clear=True))
        self.start(patch.object(rp, "BOOK", self.root / "seed-pod.json"))
        self.start(patch.object(rp, "SEEN", {}))
        self.start(patch.object(rp, "VOLUME_MOUNT", "/workspace"))
        self.start(patch.object(rp, "NETWORK_VOLUME_ID", ""))
        self.start(patch.object(rp, "tunnel", return_value=("", "")))
        self.start(patch("socket.getaddrinfo", side_effect=AssertionError("No network")))
        self.start(patch("socket.socket.connect", side_effect=AssertionError("No network")))
        self.http = self.start(patch.object(urllib.request.OpenerDirector, "open",
                                            side_effect=AssertionError("Unexpected HTTP")))

    def test_storage_and_hardware(self):
        os.environ["SEED_KIND"] = "any"
        for params, expected in (
            ({}, {"persistent": {"size": 50, "path": "/workspace"}}),
            (dict(volume_gb=65, volume_mount="/data"), {"persistent": {"size": 65, "path": "/data"}}),
            (dict(network_volume_id="vol_test", volume_mount="/data"),
             {"network": [{"volumeId": "vol_test", "path": "/data"}]}),
            (dict(volume_gb=0), None),
        ):
            candidates = rp.asks("fixture/repo", "", **params)
            cpu_allowed = not expected or "persistent" not in expected
            self.assertEqual(len(candidates), len(rp.GPUS) + (len(rp.CPUS) if cpu_allowed else 0))
            for _, body in candidates:
                self.assertEqual(body.get("mounts"), expected)
                self.assertFalse({"networkVolumeId", "volumeInGb", "volumeMountPath"} & body.keys())
                self.assertEqual(body["ports"], ["8733/tcp", "8080/http"])
                self.assertEqual(body["cloud"], "SECURE")
                self.assertEqual(body["entrypoint"], ["bash", "-c"])
                self.assertNotEqual("gpu" in body, "cpu" in body)
                self.assertEqual(body["disk"], 30 if "gpu" in body else 10)
            command = bootstrap(candidates[0][1])
            data = params.get("volume_mount", "/workspace") + "/qwencoin-run" if expected else "/qwencoin/run"
            self.assertIn("DATA_DIR=" + data, command)
            self.assertNotIn("graphql", command)
            self.assertNotIn(KEY, command)
            subprocess.run(["bash", "-n"], input=command, text=True, check=True)

    def test_config_never_loses_storage_silently(self):
        for opts in (dict(volume_gb=50, network_volume_id="vol"), dict(volume_gb=-1),
                     dict(volume_gb=9), dict(volume_mount="/"), dict(volume_mount="data")):
            with self.assertRaises(ValueError):
                rp.asks("fixture/repo", "", **opts)
        for path in ("/qwencoin/run/child", "/qwencoin//run", "/qwencoin/./run", "/data/../run"):
            with patch.dict(os.environ, SEED_DATA_DIR=path), self.assertRaises(ValueError):
                rp.asks("fixture/repo", "", volume_gb=0)
        with patch.dict(os.environ, SEED_DATA_DIR="/elsewhere"), self.assertRaises(ValueError):
            rp.asks("fixture/repo", "")
        os.environ["SEED_KIND"] = "cpu"
        with self.assertRaisesRegex(ValueError, "CPU"):
            rp.asks("fixture/repo", "")
        os.environ["SEED_DATA_DIR"] = "/workspace/chain data"
        _, cpu = rp.asks("fixture/repo", "", network_volume_id="vol")[0]
        self.assertIn("DATA_DIR='/workspace/chain data'", bootstrap(cpu))
        self.assertIn("cpu", cpu)

    def test_v2_bootstrap_get_and_private_mapping(self):
        command = bootstrap(rp.asks("fixture/repo", "")[0][1])
        snippet = command.split("python3 - <<'PY' &\n", 1)[1].split("def write_private", 1)[0]
        namespace = {}
        exec(compile(snippet, "embedded.py", "exec"), namespace)
        conn = self.start(patch.object(http.client, "HTTPSConnection"))
        self.assertEqual(namespace["from_api"](), "")
        conn.assert_not_called()
        os.environ["RUNPOD_POD_ID"] = SEED["id"]
        for mapping, addr in (
            (TCP, "8.8.8.8:43001"), (dict(TCP, ip=None), None), (dict(TCP, public=None), None),
            (dict(TCP, ip="224.0.0.1"), None), (dict(TCP, ip="10.0.0.1"), None),
            (dict(TCP, private=8080), None), (dict(TCP, type="http"), None), (dict(TCP, public=65536), None)
        ):
            pod = dict(SEED, runtime={"ports": [mapping]})
            conn.return_value.getresponse.return_value = response(200, pod)
            self.assertEqual(namespace["from_api"]() or None, addr)
            self.assertEqual(rp.addr_of(pod), addr)
            conn.assert_called_with("api.runpod.io", timeout=20)
            conn.return_value.request.assert_called_with("GET", "/v2/pods/seed-1",
                                                        headers={"Authorization": "Bearer " + KEY})
        self.assertIsNone(rp.addr_of(dict(SEED, runtime=None)))
        self.assertIsNone(rp.addr_of(dict(SEED, status="EXITED", runtime={"ports": [TCP]})))

    def test_provision_wire_and_no_secret_in_book(self):
        _, body = rp.asks("fixture/repo", "")[0]
        self.http.side_effect = [response(201, dict(SEED, env={"PRIVATE": KEY}, args="sensitive"))]
        record, err = rp.create(KEY, "test", body, "fixture/repo")
        self.assertIsNone(err)
        self.assertEqual(record["id"], SEED["id"])
        req = self.http.call_args.args[0]
        self.assertEqual((req.get_method(), req.full_url), ("POST", "https://api.runpod.io/v2/pods"))
        self.assertEqual(req.get_header("Authorization"), "Bearer " + KEY)
        self.assertEqual(json.loads(req.data), body)
        self.assertNotIn(KEY, rp.BOOK.read_text())
        self.assertNotIn("sensitive", rp.BOOK.read_text())

    def test_no_replay_of_uncertain_or_queued_create(self):
        for answer in (OSError("unknown"), response(201, {}), response(202, {"id": "queued"}),
                       response(500, {"detail": KEY}), response(201, b"{"), response(422, {"errors": [KEY]})):
            self.http.reset_mock()
            self.http.side_effect = [answer]
            with self.assertRaises(SystemExit) as exc:
                rp.create(KEY, "test", {}, "fixture/repo")
            self.assertNotIn(KEY, str(exc.exception))
            self.http.assert_called_once()
            self.assertFalse(rp.BOOK.exists())

    def test_no_rental_after_inventory_failure(self):
        bad = ([], {}, {"pods": [], "pagination": {"hasNextPage": False}},
               {"pods": [{}], "pagination": {"hasNextPage": False, "nextCursor": None}},
               {"pods": [], "pagination": {"hasNextPage": False, "nextCursor": "stale"}})
        for answer in bad:
            self.http.side_effect = [response(200, answer)]
            with self.assertRaises(SystemExit):
                rp.seed()
        looping = {"pods": [], "pagination": {"hasNextPage": True, "nextCursor": "opaque"}}
        self.http.side_effect = [response(200, looping), response(200, looping)]
        with self.assertRaises(SystemExit):
            rp.seed()
        self.assertFalse(rp.BOOK.exists())
        self.assertTrue(all(c.args[0].get_method() == "GET" for c in self.http.call_args_list))

    def test_record_mismatch_and_recovery_timeout_preserve_pod(self):
        original = {"id": SEED["id"], "v": rp.VERSION}
        rp.save(original)
        for code, pod in ((404, {}), (200, dict(SEED, id="foreign")), (200, dict(SEED, name="other")),
                          (200, dict(SEED, status="TERMINATED")), (200, dict(SEED, status="EXITED"))):
            self.http.side_effect = [response(code, pod)]
            with self.assertRaises(SystemExit):
                rp.seed()
        self.http.side_effect = [response(200, SEED), response(200, b"")]
        with patch.object(rp, "wait_address", return_value=(None, "timeout")), self.assertRaises(SystemExit):
            rp.seed()
        self.assertEqual(json.loads(rp.BOOK.read_text()), original)
        self.assertTrue(all(c.args[0].get_method() == "GET" for c in self.http.call_args_list))

    def test_logs_keep_secrets_out_of_debug_and_console(self):
        rp.save({"id": SEED["id"], "v": rp.VERSION})
        lines = ["seed: up", KEY, "Authorization: Bearer fixture", "RUNPOD_API_KEY=foo", "rpa_example"]
        sse = "".join("data: " + json.dumps({"line": line}) + "\n\n" for line in lines)
        self.http.side_effect = [response(200, SEED), response(200, sse.encode())]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rp.logs_()
        rp.debug(self.root)
        content = out.getvalue() + (self.root / "seed-debug.json").read_text()
        self.assertIn("seed: up", content)
        for secret in lines[1:]:
            self.assertNotIn(secret, content)
        self.assertEqual(self.http.call_args.args[0].full_url,
                         "https://api.runpod.io/v2/pods/seed-1/logs?source=container&tail=200")

    def test_api_is_pinned_and_writes_do_not_follow_redirects(self):
        with self.assertRaises(ValueError):
            rp.call("GET", "https://invalid.example/pods", k=KEY)
        with self.assertRaises(SystemExit):
            rp.get_pod(KEY, "../other")
        self.http.assert_not_called()
        self.assertIsNone(rp._NoRedirect().redirect_request(None, None, 302, "", {}, "https://invalid.example"))
        rp.save({"id": SEED["id"], "v": rp.VERSION})
        self.http.side_effect = [response(200, SEED), response(409, {"detail": KEY})]
        with self.assertRaises(SystemExit):
            rp.down()
        self.assertEqual([c.args[0].get_method() for c in self.http.call_args_list], ["GET", "DELETE"])
        self.assertTrue(rp.BOOK.exists())


if __name__ == "__main__":
    unittest.main()
