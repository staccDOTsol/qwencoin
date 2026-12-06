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


class LowRamConfAndOomRetry(unittest.TestCase):
    def test_runpod_and_low_cgroup_ram_default_to_low_memory_conf(self):
        clean_env = {"QWEN_SEEDS": "none", "QWEN_TOR": "0"}
        with mock.patch.dict("os.environ", {**clean_env, "RUNPOD_POD_ID": "pod-test-1"}, clear=True), \
                mock.patch.object(net, "_container_mem_mb", return_value=32768):
            cfg_rp = net.conf(1, 1)
        self.assertIn("dbcache=64\n", cfg_rp)
        self.assertIn("maxmempool=48\n", cfg_rp)
        self.assertIn("maxconnections=32\n", cfg_rp)

        with mock.patch.dict("os.environ", clean_env, clear=True), \
                mock.patch.object(net, "_container_mem_mb", return_value=8192):
            cfg_cg = net.conf(1, 1)
        self.assertIn("dbcache=64\n", cfg_cg)
        self.assertIn("maxmempool=48\n", cfg_cg)
        self.assertIn("maxconnections=32\n", cfg_cg)

        with mock.patch.dict("os.environ", clean_env, clear=True), \
                mock.patch.object(net, "_container_mem_mb", return_value=32768):
            cfg_hi = net.conf(1, 1)
        self.assertIn("dbcache=256\n", cfg_hi)
        self.assertIn("maxmempool=128\n", cfg_hi)
        self.assertIn("maxconnections=64\n", cfg_hi)

        # Explicit QWEN_DBCACHE overrides low-RAM default
        with mock.patch.dict("os.environ", {**clean_env, "RUNPOD_POD_ID": "pod-test-1", "QWEN_DBCACHE": "96"}, clear=True):
            cfg_ovr = net.conf(1, 1)
        self.assertIn("dbcache=96\n", cfg_ovr)

    def test_up_detects_oom_death_and_retries_once_with_minimal_ram_flags(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            qwork_p = run_dir / "qwork.bin"
            qwork_p.write_bytes(b"0" * 16)
            launched_cmds = []

            def fake_run(cmd, **kwargs):
                launched_cmds.append(list(cmd))
                return mock.Mock(returncode=0)

            cli_calls = {"n": 0}

            def fake_cli(i, *args, **kwargs):
                cli_calls["n"] += 1
                # Answer ready only after emergency low-RAM retry launch
                return 42 if len(launched_cmds) >= 2 else ""

            with mock.patch.object(net, "RUN", run_dir), \
                    mock.patch.object(net, "QWORK", qwork_p), \
                    mock.patch.object(net, "cli", side_effect=fake_cli), \
                    mock.patch.object(net, "find_procs", return_value=[]), \
                    mock.patch.object(net.subprocess, "run", side_effect=fake_run), \
                    mock.patch.object(net.time, "sleep", return_value=None), \
                    mock.patch.dict("os.environ", {"QWEN_SEEDS": "none", "QWEN_TOR": "0", "QWEN_START_WAIT": "25", "QWEN_START_GRACE": "2"}):
                net.up(1)

            self.assertEqual(len(launched_cmds), 2)
            self.assertNotIn("-dbcache=32", launched_cmds[0])
            self.assertIn("-dbcache=32", launched_cmds[1])
            self.assertIn("-maxmempool=24", launched_cmds[1])
            self.assertIn("-maxconnections=16", launched_cmds[1])
            start_log = (run_dir / "n1" / "start.log").read_text(encoding="utf-8")
            self.assertIn("retrying once with -dbcache=32 -maxmempool=24 -maxconnections=16", start_log)


if __name__ == "__main__":
    unittest.main()
