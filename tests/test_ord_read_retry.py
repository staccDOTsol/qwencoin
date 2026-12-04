import io
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import net


class OrdReadRetry(unittest.TestCase):
    @patch("net.time.sleep")
    @patch("urllib.request.urlopen")
    def test_retries_same_get(self, get, _sleep):
        get.side_effect = [urllib.error.URLError(TimeoutError()), io.BytesIO(b'{"ids":["x"]}')]
        self.assertEqual(net.ord_get(1, "/inscriptions/42"), {"ids": ["x"]})
        self.assertEqual(get.call_count, 2)
        self.assertEqual(get.call_args_list[0].args, get.call_args_list[1].args)
        self.assertEqual([c.kwargs["timeout"] for c in get.call_args_list], [30, 60])

    @patch("net.time.sleep")
    @patch("urllib.request.urlopen", side_effect=TimeoutError())
    def test_no_false_empty_result(self, get, _sleep):
        with self.assertRaisesRegex(TimeoutError, "^ord inscriptions read timed out twice$"):
            net.ord_get(1, "/inscriptions/42?ignored")
        self.assertEqual(get.call_count, 2)

    @patch("urllib.request.urlopen", side_effect=urllib.error.URLError("not a timeout"))
    def test_other_errors_still_propagate(self, get):
        with self.assertRaises(urllib.error.URLError):
            net.ord_get(1, "/inscriptions/42")
        self.assertEqual(get.call_count, 1)
