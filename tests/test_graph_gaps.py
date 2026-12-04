"""A graph pass survives ord not answering (graph/index.py Index._ask).

    python3 -m pytest tests/test_graph_gaps.py -q

The pod's pass read all 11475 inscriptions, then a stake's `/inscription/<id>` read timed out
twice and the whole refresh was thrown away, so the pages stayed on the old snapshot and the
relay answered 503 forever. Now an unanswered read is a gap: noted, skipped for this pass, asked
again in the next. After three gaps ord is left alone for the rest of the pass.
"""
import sys
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from graph import index as I  # noqa: E402

net = I.net


def stake(n):
    return SimpleNamespace(born=True, sig=f"s{n}", number=n, inscription=f"{n:064x}i0",
                           stage=1, status="active", at="", burned=False)


class Gaps(unittest.TestCase):
    def setUp(self):
        self.ix = I.Index(1)
        self.ix._kept[0] = True  # nothing kept beside the node to take up
        self.ix._keep = lambda now=False: None
        self.ix.owns = lambda: {}
        self.p = [patch.object(net, "ord_wait", lambda *a, **k: None),
                  patch.object(net, "cli", lambda *a, **k: "tip")]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()

    def listing(self, ids):
        return lambda node, path: {"ids": ids, "more": False}

    def test_stake_timeout_is_a_gap(self):
        self.ix.stakes = {"a": stake(1), "b": stake(2)}
        asked = []

        def locate(st):
            asked.append(st.number)
            if st.number == 1:
                raise TimeoutError("ord inscription read timed out twice")
            return True

        self.ix._locate = locate
        with patch.object(net, "ord_get", self.listing([])):
            self.ix.refresh()  # used to raise and lose the whole pass
        self.assertEqual(asked, [1, 2])
        self.assertEqual(len(self.ix.gaps), 1)
        self.assertIn("timed out twice", self.ix.gaps[0])
        self.assertEqual(self.ix._settled, "")  # not settled: every stake is looked at again next pass
        self.assertEqual(self.ix.stakes["a"].status, "active")  # where it was last found stands
        self.assertTrue(self.ix._swept)  # the list itself was read whole

        self.ix._locate = lambda st: True  # ord answers again
        with patch.object(net, "ord_get", self.listing([])):
            self.ix.refresh()
        self.assertEqual(self.ix.gaps, [])
        self.assertEqual(self.ix._settled, "tip")

    def test_ingest_cut_reads_whole_list_next_pass(self):
        read = []

        def ingest(iid):
            if iid == "y":
                raise urllib.error.URLError(TimeoutError("timed out"))
            read.append(iid)

        self.ix._ingest = ingest
        with patch.object(net, "ord_get", self.listing(["x", "y", "z"])):
            self.ix.refresh()
        self.assertEqual(read, ["x"])  # cut at the unanswered one, what came before stands
        self.assertFalse(self.ix._swept)  # so the next pass reads the whole list again
        self.assertEqual(len(self.ix.gaps), 1)

    def test_three_gaps_then_ord_is_left_alone(self):
        self.ix.stakes = {k: stake(n) for n, k in enumerate("abcdef", 1)}
        asked = []

        def locate(st):
            asked.append(st.number)
            raise ConnectionResetError("reset")

        self.ix._locate = locate
        with patch.object(net, "ord_get", self.listing([])):
            self.ix.refresh()
        self.assertEqual(asked, [1, 2, 3])
        self.assertEqual(len(self.ix.gaps), 6)
        self.assertTrue(all("not asked" in g for g in self.ix.gaps[3:]))

    def test_a_bug_still_ends_the_pass(self):
        self.ix.stakes = {"a": stake(1)}
        self.ix._locate = lambda st: {}["missing"]
        with patch.object(net, "ord_get", self.listing([])):
            with self.assertRaises(KeyError):
                self.ix.refresh()

    def test_listing_unanswered(self):
        def down(node, path):
            raise TimeoutError("down")

        with patch.object(net, "ord_get", down):
            self.ix.refresh()
        self.assertFalse(self.ix._swept)
        self.assertEqual(len(self.ix.gaps), 1)


if __name__ == "__main__":
    unittest.main()
