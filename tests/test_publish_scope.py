"""Exercise push scoping with real Git trees and a recording Hub API."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools import publish


class PublishScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.repo = self.base / "source"
        self.repo.mkdir()
        self.event = self.base / "event.json"
        self.ref = "refs/heads/main"
        self.api = Mock()
        for context in (
            patch.dict(os.environ, GITHUB_EVENT_NAME="push", GITHUB_REF=self.ref,
                       GITHUB_EVENT_PATH=str(self.event), GIT_CONFIG_GLOBAL=os.devnull),
            patch.object(publish, "api", return_value=(self.api, "test")),
            patch.object(publish, "ROOT", self.repo),
        ):
            context.start()
            self.addCleanup(context.stop)
        self.git("init", "-q", "-b", "main")
        self.before = self.commit("tools/hosted_gateway/worker_pool.py", "qwencoin_runner/cli.py")
        self.after = self.commit("tools/hosted_gateway/worker_pool.py", "tools/publish.py",
                                 "tests/test_publish_scope.py")
        self.push(self.before, self.after)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, *names):
        for name in names:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a") as f:
                f.write("change\n")
        self.git("add", "-A")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "test")
        return self.git("rev-parse", "HEAD")

    def push(self, before, after):
        os.environ["GITHUB_SHA"] = after
        self.event.write_text(json.dumps({"ref": self.ref, "before": before, "after": after}))

    def test_gateway_push_from_shallow_checkout(self):
        tip = self.commit("tools/hosted_gateway/tests/test_ewma_expiry.py")
        self.push(self.before, tip)
        shallow = self.base / "checkout"
        self.git("clone", "-q", "--depth=1", self.repo.as_uri(), str(shallow))
        with patch.object(publish, "ROOT", shallow):
            self.assertTrue(publish.code())
        upload = self.api.upload_folder
        upload.assert_called_once()
        self.assertEqual(upload.call_args.kwargs["allow_patterns"], ["tools/hosted_gateway/**"])
        self.assertIn("**/*.pyc", upload.call_args.kwargs["ignore_patterns"])

    def test_mixed_push_including_earlier_non_gateway_changes(self):
        self.commit("qwencoin_runner/cli.py")
        self.push(self.before, self.commit("tools/hosted_gateway/server.py"))
        self.assertEqual(publish.code_scope(), publish.CODE)

    def test_rename_into_gateway_is_mixed(self):
        self.git("mv", "qwencoin_runner/cli.py", "tools/hosted_gateway/cli.py")
        self.push(self.after, self.commit())
        self.assertEqual(publish.code_scope(), publish.CODE)

    def test_manual_and_other_events_keep_full_scope(self):
        for event, ref in (("workflow_dispatch", self.ref), ("", ""), ("push", "refs/heads/feature")):
            with patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF=ref):
                self.assertEqual(publish.code_scope(), publish.CODE)

    def test_unverified_push_never_uploads(self):
        for before, after in (("0" * 40, self.after), ("invalid", self.after), (self.after, self.before)):
            self.push(before, after)
            with self.assertRaises(ValueError):
                publish.code()
        self.event.unlink()
        with self.assertRaises(FileNotFoundError):
            publish.code()
        publish.api.assert_not_called()
