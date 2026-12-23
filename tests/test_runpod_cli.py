"""Offline tests of the seed pipeline and its actual RunPod CLI."""
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request
import urllib.response


TOOLS = Path(__file__).resolve().parents[1] / "tools"
KEY = "fixture-api-key"
PRIVATE = "fixture-private-value"
CURSOR = "opaque +/&=?#"
POD = {
    "name": "qwencoin-seed", "id": "fixturepod", "status": "EXITED", "runtime": None,
    "env": {"SECRET": PRIVATE}, "cmd": [PRIVATE], "cost": 0.25, "disk": 30,
    "gpu": {"id": "NVIDIA L4", "count": 1}, "ports": ["8733/tcp", "8080/http"],
    "mounts": {"persistent": {"size": 50, "path": "/workspace"}},
}


def fixture_cli():
    """The pipeline's PY interpreter enters here before importing application code."""
    root = Path.cwd()
    if os.environ.get("RUNNING"):
        POD.update(status="RUNNING", runtime={"ports": [
            {"private": 8733, "public": 43001, "ip": "8.8.8.8", "type": "tcp"}]})
    stdlib = Path(os.__file__).resolve().parent

    def deny():
        # Record even a request whose exception is swallowed by the caller.
        print("blocked", file=events)
        raise AssertionError("Unexpected external I/O or mutation")

    def audit(event, args):
        if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.posix_spawn"):
            deny()
        if event in ("os.rename", "os.remove", "os.mkdir", "os.chmod", "os.rmdir"):
            for name in args[:2 if event == "os.rename" else 1]:
                if not Path(os.fsdecode(name)).resolve().is_relative_to(root):
                    deny()
        if event == "open" and not isinstance(args[0], int):
            path = Path(os.fsdecode(args[0])).resolve()
            if not path.is_relative_to(root) and (args[2] & os.O_ACCMODE or not path.is_relative_to(stdlib)):
                deny()

    def respond(opener, req, *args, **kwargs):
        url = urllib.parse.urlsplit(req.full_url)
        if (url.scheme != "https" or url.netloc != "api.runpod.io" or url.fragment
                or req.get_method() != "GET" or req.data is not None
                or req.get_header("Authorization") != "Bearer " + KEY):
            deny()
        if url.path == "/v2/pods/fixturepod" and not url.query:
            print("detail", file=events)
            data = POD
        elif url.path == "/v2/pods":
            query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
            if set(query) - {"limit", "cursor"}:
                deny()
            if "cursor" not in query:
                print("first", file=events)
                name = POD["name"] if os.environ.get("DUPLICATE") else "other"
                data = {"pods": [dict(POD, id="other", name=name)],
                        "pagination": {"hasNextPage": True, "nextCursor": CURSOR}}
            elif query["cursor"] == [CURSOR]:
                print("second", file=events)
                data = {"pods": [POD], "pagination": {"hasNextPage": False, "nextCursor": None}}
                if os.environ.get("EMPTY"):
                    data["pods"] = []
                if os.environ.get("BAD_PAGE"):
                    data = {"pods": [], "pagination": {"hasNextPage": True, "nextCursor": None}}
            else:
                deny()
        else:
            deny()
        return urllib.response.addinfourl(io.BytesIO(json.dumps(data).encode()), {}, req.full_url, 200)

    with (root / "requests").open("w", buffering=1) as events:
        sys.addaudithook(audit)
        urllib.request.OpenerDirector.open = respond
        sys.argv = sys.argv[1:]
        runpy.run_path(sys.argv[0], run_name="__main__")


class SeedCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        tools = self.root / "tools"
        tools.mkdir()
        for src in (TOOLS / "pipeline.sh", TOOLS / "net.py", *TOOLS.glob("runpod*.py")):
            shutil.copyfile(src, tools / src.name)
        shutil.copyfile(__file__, self.root / "fixture.py")
        shim = self.root / "python"
        shim.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -S -B fixture.py "$@"\n')
        shim.chmod(0o700)
        self.env = {"HOME": str(self.root), "PATH": os.defpath, "PY": str(shim),
                    "RUNPOD_API_KEY": KEY, "QWEN_REPO": "fixture/qwencoin"}
        self.book = self.root / "seed-pod.json"
        for name in ("SEEDS", "WEB", "ONION_SEEDS"):
            (self.root / name).write_text("unchanged\n")

    def pipeline(self, *args, **env):
        result = subprocess.run(["bash", "tools/pipeline.sh", "seed", *args], cwd=self.root,
                                env={**self.env, **env}, timeout=30, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertNotIn("Traceback", result.stdout, result.stdout)
        calls = (self.root / "requests").read_text().splitlines()
        self.assertNotIn("blocked", calls, result.stdout)
        for name in ("SEEDS", "WEB", "ONION_SEEDS"):
            self.assertEqual((self.root / name).read_text(), "unchanged\n")
        outputs = [result.stdout, *(p.read_text() for p in (self.root / "logs").glob("*") if p.is_file())]
        if self.book.exists():
            outputs.append(self.book.read_text())
        for output in outputs:
            self.assertNotIn(KEY, output)
            self.assertNotIn(PRIVATE, output)
        return result, calls

    def test_inventory_does_not_adopt_or_publish(self):
        result, calls = self.pipeline("inventory")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(calls, ["first", "second", "detail"])
        self.assertFalse(self.book.exists())
        self.assertNotIn(POD["id"], result.stdout)
        report, _ = json.JSONDecoder().raw_decode(result.stdout[result.stdout.index("{"):])
        self.assertEqual(report["running_targets"], 0)
        self.assertEqual(report["candidates"][0]["persistent_gb"], 50)
        self.assertEqual(report["candidates"][0]["ports"], sorted(POD["ports"]))

    def test_status_reads_stopped_pod_on_second_page(self):
        result, calls = self.pipeline("status")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("EXITED", result.stdout)
        self.assertEqual(calls[:3], ["first", "second", "detail"])

    def test_discovery_by_name_cannot_publish_or_destroy(self):
        result, calls = self.pipeline("status", RUNNING="1")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("RUNNING", result.stdout)
        self.assertIn("detail", calls)
        result, calls = self.pipeline("down", RUNNING="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, ["detail"])

    def test_follow_rental_guard_wins_over_local_env(self):
        (self.root / "local.env").write_text("SEED_RENT=1\n")
        (self.root / "tools/publish.py").write_text("def seeds(logs): pass\n")
        result, calls = self.pipeline(EMPTY="1", SEED_RENT="0")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("Skipping unattended rental", result.stdout)
        self.assertEqual(calls, ["first", "second"])
        self.assertFalse(self.book.exists())

    def test_recovered_pod_is_never_replaced(self):
        for options in ({}, {"SEED_RENT": "0"}):
            with self.subTest(options=options):
                self.book.unlink(missing_ok=True)
                result, calls = self.pipeline(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls[:2], ["first", "second"])
                self.assertEqual(json.loads(self.book.read_text())["id"], POD["id"])

    def test_stale_local_version_stays_intact(self):
        previous = {"id": POD["id"], "v": 1, "address": "192.0.2.1:50001"}
        self.book.write_text(json.dumps(previous))
        result, calls = self.pipeline()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("detail", calls)
        self.assertEqual(json.loads(self.book.read_text()), previous)

    def test_incomplete_or_ambiguous_inventory_cannot_authorize_rental(self):
        for options in ({"BAD_PAGE": "1"}, {"DUPLICATE": "1"}):
            with self.subTest(options=options):
                result, calls = self.pipeline(**options)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(calls, ["first", "second"])
                self.assertFalse(self.book.exists())

    def test_rejects_api_override_before_sending_key(self):
        result, calls = self.pipeline("status", RUNPOD_API="https://retired.invalid/v1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("RUNPOD_API", result.stdout)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    if Path(__file__).name == "fixture.py":
        if sys.argv[1:2] != ["tools/runpod.py"]:
            raise AssertionError("Unexpected pipeline command")
        fixture_cli()
    else:
        unittest.main()
