"""Regression tests for deterministic Qwencoin node shutdown and anti-respawn killswitches.

Runs entirely inside isolated temporary RUN directories; never touches live nodes or daemons.

    python3 -B -m unittest tests/test_node_killswitch.py
"""
import io
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import chain  # noqa: E402
import fun  # noqa: E402
import net  # noqa: E402


def _wait_for_file(path: Path, timeout: float = 10.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            txt = path.read_text().strip()
            if txt:
                return txt
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {path}")


class NodeKillswitchTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="qwen-killswitch-")
        self.tmp_dir = Path(self._tmp.name)
        self.run_dir = self.tmp_dir / "run"
        self.pids_dir = self.run_dir / "pids"
        self.stop_file = self.run_dir / "STOP"
        self.fun_home = self.run_dir / "fun"
        self.pids_dir.mkdir(parents=True, exist_ok=True)
        self.fun_home.mkdir(parents=True, exist_ok=True)

        self._orig = {
            "net.RUN": net.RUN,
            "net.BIN": net.BIN,
            "net.cli": net.cli,
            "net.ord_up": net.ord_up,
            "chain.RUN": chain.RUN,
            "chain.PIDS": chain.PIDS,
            "chain.STOP": chain.STOP,
            "fun.HOME": fun.HOME,
        }
        net.RUN = self.run_dir
        chain.RUN = self.run_dir
        chain.PIDS = self.pids_dir
        chain.STOP = self.stop_file
        chain._STOP_EVENT.clear()
        fun.HOME = self.fun_home
        self._spawned = []

    def tearDown(self):
        for p in self._spawned:
            try:
                if p.poll() is None:
                    net.kill_pids([p.pid], grace=0.5, include_pgid=True)
                p.wait(timeout=2)
            except Exception:
                pass
        net.RUN = self._orig["net.RUN"]
        net.BIN = self._orig["net.BIN"]
        net.cli = self._orig["net.cli"]
        net.ord_up = self._orig["net.ord_up"]
        chain.RUN = self._orig["chain.RUN"]
        chain.PIDS = self._orig["chain.PIDS"]
        chain.STOP = self._orig["chain.STOP"]
        chain._STOP_EVENT.clear()
        fun.HOME = self._orig["fun.HOME"]
        self._tmp.cleanup()

    @unittest.skipUnless(os.name == "posix", "POSIX process group killswitch test")
    def test_down_kills_detached_session_grandchild_stubborn_and_straggler(self):
        # 1. Detached session leader that spawns a grandchild in the same process group
        gc_pid_file = self.run_dir / "grandchild.pid"
        leader_code = (
            "import subprocess, sys, time; "
            "from pathlib import Path; "
            "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); "
            f"Path({str(gc_pid_file)!r}).write_text(str(gc.pid)); "
            "time.sleep(120)"
        )
        leader = subprocess.Popen(
            [sys.executable, "-c", leader_code],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._spawned.append(leader)
        (self.pids_dir / "detached.pid").write_text(str(leader.pid))
        gc_pid = int(_wait_for_file(gc_pid_file))
        self.assertTrue(net.pid_alive(leader.pid))
        self.assertTrue(net.pid_alive(gc_pid))

        # 2. SIGTERM-ignoring stubborn dummy process (must be escalated to SIGKILL)
        stubborn_ready = self.run_dir / "stubborn.ready"
        stubborn_code = (
            "import signal, time; "
            "from pathlib import Path; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"Path({str(stubborn_ready)!r}).write_text('ready'); "
            "time.sleep(120)"
        )
        stubborn = subprocess.Popen(
            [sys.executable, "-c", stubborn_code],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._spawned.append(stubborn)
        (self.pids_dir / "stubborn.pid").write_text(str(stubborn.pid))
        _wait_for_file(stubborn_ready)
        self.assertTrue(net.pid_alive(stubborn.pid))

        # 3. Untracked scoped hashfund-like straggler (no .pid file; scoped via HASHFUN_HOME)
        straggler_env = dict(os.environ, HASHFUN_HOME=str(self.fun_home))
        straggler = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep(120) # hashfund {self.fun_home}"],
            start_new_session=True,
            env=straggler_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._spawned.append(straggler)
        time.sleep(0.2)
        self.assertTrue(net.pid_alive(straggler.pid))

        # Stub net.cli so net.down() doesn't call a missing binary
        net.cli = lambda *a, **k: ""

        buf = io.StringIO()
        with redirect_stdout(buf):
            remaining = chain.down()

        out = buf.getvalue()
        self.assertTrue(self.stop_file.exists(), "down() must create RUN/STOP")
        self.assertEqual(remaining, [], f"expected 0 survivors, got {remaining}")
        self.assertIn("0 remaining", out)
        self.assertEqual(list(self.pids_dir.glob("*.pid")), [], "pid files must be unlinked after termination")
        self.assertFalse(net.pid_alive(leader.pid), "detached leader survived down()")
        self.assertFalse(net.pid_alive(gc_pid), "detached grandchild survived down()")
        self.assertFalse(net.pid_alive(stubborn.pid), "SIGTERM-ignoring stubborn process survived down()")
        self.assertFalse(net.pid_alive(straggler.pid), "scoped hashfund straggler survived down()")

    def test_fun_helper_round_refuses_spawn_on_stop_and_qwencoind_down(self):
        spawned_calls = []
        follow_calls = []
        orig_follow = fun.follow
        fun.follow = lambda *a, **k: follow_calls.append(a) or []
        try:
            # Case A: STOP exists -> stops existing kids and spawns nothing
            h = fun.Helper(1)
            dummy_cpu = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                start_new_session=(os.name == "posix"),
            )
            self._spawned.append(dummy_cpu)
            dummy_pool = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                start_new_session=(os.name == "posix"),
            )
            self._spawned.append(dummy_pool)
            h.kids["cpu"] = dummy_cpu
            h.kids["pool-TEST"] = dummy_pool
            h.mining, h.duty = "TEST", 0.05

            self.stop_file.write_text("stop\n")
            net.cli = lambda *a, **k: 100
            h.round()
            self.assertEqual(follow_calls, [], "round() must not call follow() when STOP exists")
            self.assertIsNone(h.mining)
            self.assertEqual(h.kids, {}, "round() must stop cpu and pool kids when STOP exists")
            self.assertIsNotNone(dummy_cpu.poll())
            self.assertIsNotNone(dummy_pool.poll())

            # Helper.spawn() itself also refuses when STOP exists
            h.spawn("should-not-start", [sys.executable, "-c", "import time; time.sleep(30)"], dict(os.environ))
            self.assertNotIn("should-not-start", h.kids)

            # Case B: STOP absent, but local qwencoind is down (cli returns "")
            self.stop_file.unlink()
            dummy_cpu2 = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                start_new_session=(os.name == "posix"),
            )
            self._spawned.append(dummy_cpu2)
            h.kids["cpu"] = dummy_cpu2
            h.mining, h.duty = "TEST", 0.05
            h.spawn = lambda *a, **k: spawned_calls.append(a)
            net.cli = lambda *a, **k: ""
            h.round()
            self.assertEqual(follow_calls, [], "round() must not call follow() when qwencoind is down")
            self.assertEqual(spawned_calls, [], "round() must not spawn anything when qwencoind is down")
            self.assertIsNone(h.mining)
            self.assertIsNotNone(dummy_cpu2.poll(), "existing cpu kid must be terminated when qwencoind is down")
        finally:
            fun.follow = orig_follow

    def test_fun_cpu_exits_immediately_when_stop_exists(self):
        self.stop_file.write_text("stop\n")
        t0 = time.monotonic()
        fun.cpu("127.0.0.1", 19999, "bc1qdummy", 0.05)
        self.assertLess(time.monotonic() - t0, 1.0, "fun.cpu() should return immediately when STOP exists")

        # Also verify CLI invocation of `tools/fun.py cpu ...` exits 0 promptly when STOP exists
        env = dict(os.environ, QWEN_RUN=str(self.run_dir))
        r = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools" / "fun.py"), "cpu", "127.0.0.1", "19999", "bc1qdummy", "0.05"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_ord_rebuild_ensure_heal_refuse_spawn_on_stop_and_node_down(self):
        called = []
        net.ord_up = lambda i: called.append(i)
        net.cli = lambda *a, **k: 42

        # With STOP present
        self.stop_file.write_text("stop\n")
        self.assertFalse(net.ord_rebuild(1))
        net.ord_ensure(1, tries=2)
        self.assertFalse(net.ord_heal(1))
        self.assertEqual(called, [], "ord_up must never be called when STOP exists")

        # Without STOP, but qwencoind stopped (cli returns "")
        self.stop_file.unlink()
        net.cli = lambda *a, **k: ""
        self.assertFalse(net.ord_rebuild(1))
        self.assertEqual(called, [], "ord_rebuild must never spawn ord when qwencoind is stopped")

    @unittest.skipUnless(os.name == "posix", "POSIX subprocess burst stop test")
    def test_mine_burst_exits_promptly_on_stop(self):
        fake_bin = self.tmp_dir / "bin"
        fake_bin.mkdir()
        fake_cli = fake_bin / "qwencoin-cli"
        cli_pid_file = self.run_dir / "fake_cli.pid"
        fake_cli.write_text(
            f"#!/bin/sh\necho $$ > {cli_pid_file}\nexec sleep 60\n"
        )
        fake_cli.chmod(fake_cli.stat().st_mode | stat.S_IXUSR)
        net.BIN = fake_bin

        def trigger_stop():
            _wait_for_file(cli_pid_file, timeout=5.0)
            time.sleep(0.2)
            self.stop_file.write_text("stop\n")

        th = threading.Thread(target=trigger_stop, daemon=True)
        th.start()
        t0 = time.monotonic()
        chain._mine_burst(1, "bc1qdummy", 24, timeout=60.0)
        elapsed = time.monotonic() - t0
        th.join(timeout=5.0)
        self.assertLess(elapsed, 6.0, f"_mine_burst took {elapsed:.1f}s to stop")
        cli_pid = int(cli_pid_file.read_text().strip())
        self.assertFalse(net.pid_alive(cli_pid), "generatetoaddress CLI child survived STOP")

    def test_chain_cli_aliases_and_pipeline_syntax(self):
        env = dict(os.environ, QWEN_RUN=str(self.run_dir))
        for alias in ("down", "stop", "kill"):
            self.stop_file.unlink(missing_ok=True)
            r = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools" / "chain.py"), alias],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 0, f"chain.py {alias} failed: {r.stderr}")
            self.assertTrue(self.stop_file.exists(), f"chain.py {alias} did not create STOP")
            self.assertIn("0 remaining", r.stdout)

        pipeline = ROOT / "tools" / "pipeline.sh"
        raw = pipeline.read_bytes()
        self.assertNotIn(b"\r", raw, "tools/pipeline.sh must be LF-only")
        self.assertIn(b"down|stop|kill)", raw)
        r = subprocess.run(["bash", "-n", str(pipeline)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, f"bash -n tools/pipeline.sh failed: {r.stderr}")

        # Verify README killswitch commands use bracket-escaped regexes so `bash -c` never self-kills
        for doc in (ROOT / "README.md", ROOT / "ergo" / "README.md"):
            text = doc.read_text(encoding="utf-8")
            self.assertIn("[q]wencoind|[h]ashfund|[h]ashfun|/[o]rd ", text, f"missing escaped pkill in {doc.name}")
            self.assertIn("[q]wencoind|[t]ools/(chain|fun)\\.py|[h]ashfun|/[o]rd ", text, f"missing escaped pgrep in {doc.name}")
            self.assertNotIn("pkill -9 -f 'qwencoind", text, f"unescaped pkill in {doc.name}")
            self.assertNotIn("pgrep -af 'qwencoin", text, f"unescaped pgrep in {doc.name}")

    @unittest.skipUnless(os.name == "posix", "POSIX missing-binary net.down test")
    def test_net_cli_missing_binary_does_not_crash_down_or_ord_rebuild(self):
        (self.run_dir / "n1").mkdir(parents=True, exist_ok=True)
        net.BIN = self.tmp_dir / "missing-bin"

        self.assertEqual(net.cli(1, "stop", check=False, timeout=5), "")
        with self.assertRaises(RuntimeError):
            net.cli(1, "stop", check=True, timeout=5)
        self.assertFalse(net.ord_rebuild(1))

        # Spawn a dummy process whose cmdline matches qwencoind -datadir=<run_dir>/n1
        dummy_qwen = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep(60) # qwencoind -datadir={self.run_dir}/n1"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._spawned.append(dummy_qwen)
        time.sleep(0.2)
        self.assertTrue(net.pid_alive(dummy_qwen.pid))

        net.down(wait_sec=0.2)
        self.assertFalse(net.pid_alive(dummy_qwen.pid), "net.down() must kill qwencoind even when qwencoin-cli is missing")

    @unittest.skipUnless(os.name == "posix", "POSIX subreaper ppid-change test")
    def test_fun_cpu_exits_on_subreaper_parent_change(self):
        # Simulate Arch Linux systemd --user subreaper: ppid changes from 5000 -> 2000 (not 1!)
        pkg_dir = self.tmp_dir / "fake-hashfun"
        mod_dir = pkg_dir / "py" / "hashfun"
        mod_dir.mkdir(parents=True, exist_ok=True)
        (mod_dir / "__init__.py").write_text("")
        (mod_dir / "miner.py").write_text(
            "import asyncio\n"
            "class StratumMiner:\n"
            "    def __init__(self, *a, **k): pass\n"
            "    async def run(self): await asyncio.sleep(60)\n"
        )
        orig_pkg = fun.package
        orig_getppid = os.getppid
        orig_term = signal.getsignal(signal.SIGTERM)
        orig_int = signal.getsignal(signal.SIGINT)
        orig_sys_path = list(sys.path)
        t_start = time.monotonic()

        def fake_getppid():
            return 5000 if (time.monotonic() - t_start) < 0.35 else 2000

        try:
            fun.package = lambda *a, **k: pkg_dir
            os.getppid = fake_getppid
            fun.cpu("127.0.0.1", 19999, "bc1qdummy", 0.05)
            elapsed = time.monotonic() - t_start
            self.assertLess(elapsed, 3.0, f"fun.cpu() did not exit promptly after subreaper ppid change ({elapsed:.2f}s)")
        finally:
            fun.package = orig_pkg
            os.getppid = orig_getppid
            signal.signal(signal.SIGTERM, orig_term)
            signal.signal(signal.SIGINT, orig_int)
            sys.path[:] = orig_sys_path
            for m in list(sys.modules):
                if m == "hashfun" or m.startswith("hashfun."):
                    sys.modules.pop(m, None)

    def test_ord_wait_stop_race_on_unseen_node_raises_stopped_not_keyerror(self):
        unseen_node = 99
        net._fork.pop(unseen_node, None)
        orig_ord_height = net.ord_height
        try:
            def trigger_stop_mid_wait(_i):
                self.stop_file.write_text("stop\n")
                return 0

            net.ord_height = trigger_stop_mid_wait
            with self.assertRaisesRegex(RuntimeError, "stopped"):
                net.ord_wait(unseen_node, height=1, timeout=5)
        finally:
            net.ord_height = orig_ord_height
            net._fork.pop(unseen_node, None)


if __name__ == "__main__":
    unittest.main()
