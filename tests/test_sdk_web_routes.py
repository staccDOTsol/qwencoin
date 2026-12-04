"""The published server dispatches SDK routes before the explorer fallback."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import web


class SDKWebRoutes(unittest.TestCase):
    def handler(self, path, command="GET"):
        h = object.__new__(web.Handler)
        h.path, h.command, h.headers = path, command, {}
        h.send = Mock()
        h.graph = Mock()
        return h

    def test_deeplink_catalog_and_json_target(self):
        for path, key in [("/d/", "deeplinks"), ("/d/post/0?json=1", "page")]:
            with self.subTest(path=path):
                h = self.handler(path)
                h.do_GET()
                status, body, _ = h.send.call_args.args
                self.assertEqual(status, 200)
                self.assertIn(key, json.loads(body))

    def test_chain_header_head_dispatch(self):
        h = self.handler("/chain/header/0", "HEAD")
        with patch.object(web.net, "cli", side_effect=[
            "ab" * 32, {"height": 0, "hash": "ab" * 32, "time": 123},
            "ff" * 80, "ab" * 32, {"time": 123},
        ]):
            h.do_HEAD()
        status, body, _ = h.send.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["header"], "ff" * 80)

    def test_chain_header_busy_node_is_503_missing_block_is_404(self):
        cases = [
            ("/chain/header/" + "ab" * 32, RuntimeError("n1 ('getblockheader',): error: timeout on transient error: "
                                                        "Could not connect to the server 12"), 503),
            ("/chain/header/" + "ab" * 32, RuntimeError("n1 ('getblockheader',): error code: -5 Block not found"), 404),
            ("/chain/header/99999999", RuntimeError("n1 ('getblockhash', 99999999): Block height out of range"), 404),
        ]
        for path, err, want in cases:
            with self.subTest(path=path, want=want):
                h = self.handler(path)
                with patch.object(web.net, "cli", side_effect=err):
                    h.do_GET()
                self.assertEqual(h.send.call_args.args[0], want)
