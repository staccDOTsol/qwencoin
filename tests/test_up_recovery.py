"""A copy without leanify/ (a rented pod follows only tools/ graph/ rails/ hashformer/ tests/) still starts its node, and
an `up` that stopped half-way is started again by the pod's ten-minute look (on 6 Dec neither held: the pages stayed down).

    python -m pytest -q tests/test_up_recovery.py
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import chain  # noqa: E402
import net  # noqa: E402


class SeedPlanWithoutLeanify(unittest.TestCase):
    def test_plan_falls_back_when_the_tor_plan_cannot_be_built(self):
        broken = mock.Mock()
        broken.resolve_dial_plan.side_effect = ModuleNotFoundError("No module named 'leanify'")
        with mock.patch.object(net, "_tor_seed_mod", return_value=broken), \
                mock.patch.dict("os.environ", {"QWEN_SEEDS": "none"}):
            plan = net.seed_transport_plan()
        self.assertIsInstance(plan, dict)
        self.assertIn("effective_transport", plan)


class HalfWayUp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        run = Path(self.tmp.name)
        (run / "pids").mkdir()
        self.paths = {"PIDS": run / "pids", "STAMP": run / "tooling.stamp", "UP_DONE": run / "up.done", "STOP": run / "STOP"}
        self.patch = mock.patch.multiple(chain, **self.paths)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_nothing_running_after_a_failed_up_is_stale(self):
        self.paths["STAMP"].write_text(f"{chain.tooling(True)} web\n")  # `up` began (it writes the stamp) and never got to its end
        self.assertTrue(chain.stale())

    def test_a_finished_up_is_left_alone(self):
        self.paths["STAMP"].write_text(f"{chain.tooling(True)} web\n")
        self.paths["UP_DONE"].write_text("done\n")
        self.assertFalse(chain.stale())

    def test_down_is_left_alone(self):
        self.paths["STAMP"].write_text(f"{chain.tooling(True)} web\n")
        self.paths["STOP"].write_text("stop\n")
        self.assertFalse(chain.stale())

    def test_never_started_here_is_left_alone(self):
        self.assertFalse(chain.stale())


if __name__ == "__main__":
    unittest.main()
