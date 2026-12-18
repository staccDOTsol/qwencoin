import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / "tools"))
from graph import index, relay
import web


class RelayGraphGate(unittest.TestCase):
    def setUp(self):
        self.g = web.Graph.__new__(web.Graph)
        self.g.snap = {"status": {"height": 14879}}
        self.g.relay_snap = None
        self.g.old = True
        self.g.error = None
        self.g.progress = "refreshing"
        self.responses = []
        self.h = SimpleNamespace(headers={"Content-Length": "2"}, graph=self.g,
                                 source=lambda: "fixture", send=lambda *r: self.responses.append(r))

    def run_post(self):
        self.h.rfile = io.BytesIO(b"{}")
        web.Handler.relay(self.h)
        return self.responses[-1]

    @patch.object(relay, "policy", return_value={"on": True})
    @patch.object(relay, "submit", return_value=(400, {"error": "missing signed post"}))
    def test_cached_and_partial_are_blocked_then_clean_pass_recovers(self, submit, _policy):
        self.assertEqual(self.run_post()[0], 503)
        clean = {"status": {"height": 14880}}
        self.g.publish_snapshot(clean, [])
        self.assertIs(self.g.relay_snap, clean)
        gap = {"status": {"height": 14881}}
        self.g.publish_snapshot(gap, ["stake: timed out"])
        self.assertIs(self.g.snap, gap)
        self.assertIsNone(self.g.relay_snap)
        code, body, *_ = self.run_post()
        self.assertEqual(code, 503)
        self.assertIn("timed out", json.loads(body)["last_try"])
        submit.assert_not_called()
        self.g.publish_snapshot(gap, [])
        self.assertEqual(self.run_post()[0], 400)
        submit.assert_called_once()


class BondStartupReads(unittest.TestCase):
    @patch.object(index.net, "ord_get", side_effect=TimeoutError("mocked ord"))
    def test_proven_unspent_birth_does_not_need_ord(self, ord_get):
        ix = index.Index(1)
        st = SimpleNamespace(at="", burned=False, born=True, inscription=("ab"*32)+"i0")
        with patch.object(ix, "_unspent", return_value=True) as check:
            self.assertTrue(ix._locate(st))
        check.assert_called_once_with(("ab"*32)+":0")
        ord_get.assert_not_called()
        self.assertEqual((st.at, st.stage, st.status), (("ab"*32)+":0", 1, "active"))

    @patch.object(index.net, "ord_get", side_effect=TimeoutError("mocked ord"))
    def test_spent_or_unproven_birth_still_requires_ord(self, ord_get):
        ix = index.Index(1)
        for proved in (False, True):
            with self.subTest(proved=proved):
                st = SimpleNamespace(at="", burned=False, born=proved, inscription=("ab"*32)+"i0")
                with patch.object(ix, "_unspent", return_value=False):
                    with self.assertRaises(TimeoutError):
                        ix._locate(st)
        self.assertEqual(ord_get.call_count, 2)


if __name__ == "__main__":
    unittest.main()
