"""[NEW DRAFT] Startup splash: headless/CI bypass, stage order, lifecycle on success and abort. No GUI is needed except one real
render check that runs only where tkinter and a display exist."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

import arti_runner as ar
import opsec_launcher as opsec

HERE = Path(__file__).resolve().parent
GUI = {"DISPLAY": ":0"}


class Pipe:
    def __init__(self):
        self.data, self.closed = [], False

    def write(self, b):
        if self.closed:
            raise ValueError("closed")
        self.data.append(b.decode())

    def flush(self):
        pass

    def close(self):
        self.closed = True


class FakeChild:
    def __init__(self):
        self.stdin, self.killed = Pipe(), False
        self.pid = 4242

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return 0


class Bypass(unittest.TestCase):
    def reason(self, **kw):
        kw.setdefault("environ", dict(GUI))
        kw.setdefault("platform", "linux")
        kw.setdefault("tk_available", True)
        return opsec.splash_skip_reason(**kw)

    def test_shown_only_when_nothing_forbids_it(self):
        self.assertIsNone(self.reason())
        self.assertIsNone(self.reason(environ={"WAYLAND_DISPLAY": "wayland-0"}))
        self.assertIsNone(self.reason(environ={}, platform="win32"))
        self.assertIsNone(self.reason(environ={"CI": "false", "FOXEDGE_NO_SPLASH": "0", **GUI}))

    def test_every_documented_bypass(self):
        self.assertEqual(self.reason(no_splash=True), "--no-splash")
        for value in ("true", "TRUE", "1"):
            self.assertEqual(self.reason(environ={"CI": value, **GUI}), "CI is set")
        self.assertEqual(self.reason(environ={"FOXEDGE_NO_SPLASH": "1", **GUI}), "FOXEDGE_NO_SPLASH is set")
        self.assertEqual(self.reason(environ={}), "no display")
        self.assertEqual(self.reason(tk_available=False), "tkinter is not available")

    def test_broken_tkinter_means_no_splash_not_a_crash(self):
        import builtins
        real = builtins.__import__

        def refuse(name, *a, **k):
            if name == "tkinter":
                raise ImportError("no _tkinter")
            return real(name, *a, **k)
        builtins.__import__ = refuse
        try:
            self.assertEqual(opsec.splash_skip_reason(environ=dict(GUI), platform="linux"), "tkinter is not available")
        finally:
            builtins.__import__ = real

    def test_make_splash_never_starts_a_process_when_skipped(self):
        started = []
        self.assertIsNone(opsec.make_splash(no_splash=True, environ=dict(GUI), popen=lambda *a, **k: started.append(a)))
        self.assertIsNone(opsec.make_splash(environ={"CI": "true", **GUI}, popen=lambda *a, **k: started.append(a)))
        self.assertEqual(started, [])

    def test_a_splash_that_cannot_start_is_none_and_never_raises(self):
        def boom(*a, **k):
            raise OSError("no")
        self.assertIsNone(opsec.make_splash(environ=dict(GUI), platform="linux", tk_available=True, popen=boom))

    def test_palette_and_stages_are_as_designed(self):
        self.assertEqual(opsec.SPLASH_BG, "#0B0E14")
        self.assertEqual(opsec.SPLASH_STAGES, ("Starting Arti\u2026", "Locking proxy\u2026", "Launching FoxEdge\u2026"))


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.child = FakeChild()
        self.splash = opsec.Splash(popen=lambda argv, **k: (setattr(self, "argv", (argv, k)), self.child)[1]).start()

    def test_child_is_a_list_argv_without_shell_and_reads_a_pipe(self):
        argv, kw = self.argv
        self.assertIsInstance(argv, list)
        self.assertEqual(argv[-1], "--splash-child")
        self.assertIs(kw["shell"], False)
        self.assertEqual(kw["stdin"], subprocess.PIPE)

    def test_status_lines_and_instant_close(self):
        self.splash.status("Locking proxy\u2026")
        self.assertEqual(self.child.stdin.data, ["Starting Arti\u2026\n", "Locking proxy\u2026\n"])
        self.splash.close()
        self.assertTrue(self.child.killed)
        self.splash.status("late")                    # after close: ignored, no error
        self.splash.close()

    def test_graceful_close_lets_it_cover_the_window_then_ends_by_itself(self):
        self.splash.close(grace=2.5)
        self.assertFalse(self.child.killed)
        self.assertTrue(self.child.stdin.closed)
        self.assertIn("\x00close 2.5\n", self.child.stdin.data)

    def test_broken_pipe_is_swallowed(self):
        self.child.stdin.closed = True
        self.splash.status("x")
        self.splash.close()


class Boot(unittest.TestCase):
    """launch() and arti_runner.run() drive a splash through the real stages and always close it."""
    def setUp(self):
        self._t = __import__("tempfile").TemporaryDirectory()
        self.root = Path(self._t.name)
        os.environ["TMPDIR"] = str(self.root)
        __import__("tempfile").tempdir = None
        self.addCleanup(self._t.cleanup)
        self.addCleanup(lambda: (os.environ.pop("TMPDIR", None), setattr(__import__("tempfile"), "tempdir", None)))
        self.events = []
        events = self.events

        class Spy:
            def status(self, text):
                events.append(("status", text))

            def close(self, grace=0.0):
                events.append(("close", grace))
        self.splash = Spy()

    def fake_popen(self, argv, **k):
        self.events.append(("firefox",))

        class P:
            pid = 77

            def wait(self):
                return 0

            def poll(self):
                return 0
        return P()

    def test_stages_in_order_then_hand_over_when_firefox_starts(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code = opsec.launch("/nonexistent/firefox", "tor", "127.0.0.1", 9050, popen=self.fake_popen, splash=self.splash)
        self.assertEqual(code, 0)
        kinds = [e for e in self.events if e[0] != "close" or e[1] != 0.0]
        self.assertEqual(kinds, [("status", "Locking proxy\u2026"), ("status", "Launching FoxEdge\u2026"), ("firefox",), ("close", 2.5)])
        self.assertEqual(self.events[-1], ("close", 0.0), "the final close is an idempotent safety net")

    def test_abort_before_the_browser_closes_the_splash_at_once(self):
        with self.assertRaises(ValueError):
            opsec.launch("/x/firefox", "tor", "127.0.0.1", "not-a-port", popen=self.fake_popen, splash=self.splash)
        self.assertEqual(self.events[-1], ("close", 0.0))
        self.assertNotIn(("firefox",), self.events)

    def test_arti_failure_closes_the_splash_and_never_starts_firefox(self):
        with self.assertRaises(ar.ArtiNotFound):
            ar.run("/x/firefox", arti="/no/such/arti", splash=self.splash)
        self.assertEqual(self.events, [("close", 0.0)])

    def test_arti_run_hands_the_splash_to_launch(self):
        seen = {}
        stub = type("A", (), {})

        class FakeArti:
            port, child, folder = 9050, None, self.root

            def __init__(s, *a):
                pass

            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def wait_ready(s, t):
                pass

            def has_exited(s):
                return False
        real = ar.Arti, ar.find_arti
        ar.Arti, ar.find_arti = FakeArti, lambda x=None: "arti"
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                code = ar.run("/x/firefox", launch=lambda *a, **k: seen.update(k) or 0, splash=self.splash)
        finally:
            ar.Arti, ar.find_arti = real
        self.assertEqual(code, 0)
        self.assertIs(seen["splash"], self.splash)
        self.assertEqual(self.events[-1], ("close", 0.0))

    def test_no_splash_means_launch_gets_no_splash_argument(self):
        seen = {}

        class FakeArti:
            port, child, folder = 9050, None, self.root

            def __init__(s, *a):
                pass

            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def wait_ready(s, t):
                pass

            def has_exited(s):
                return False
        real = ar.Arti, ar.find_arti
        ar.Arti, ar.find_arti = FakeArti, lambda x=None: "arti"
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                ar.run("/x/firefox", launch=lambda *a, **k: seen.update(k) or 0)
        finally:
            ar.Arti, ar.find_arti = real
        self.assertNotIn("splash", seen)


class Cli(unittest.TestCase):
    def test_no_splash_flag_is_accepted_by_both_entry_points(self):
        for module in ("opsec_launcher.py", "arti_runner.py"):
            out = subprocess.run([sys.executable, "-B", str(HERE / module), "--help"], capture_output=True, text=True).stdout
            self.assertIn("--no-splash", out)
            self.assertNotIn("--splash-child", out)


def _gui_possible():
    try:
        import tkinter
        root = tkinter.Tk()
        root.destroy()
        return True
    except Exception:
        return False


@unittest.skipUnless(_gui_possible(), "needs tkinter and a display")
class RealWindow(unittest.TestCase):
    def test_child_draws_and_exits_when_its_pipe_closes(self):
        splash = opsec.Splash().start()
        self.assertIsNotNone(splash.child)
        splash.status("Locking proxy\u2026")
        time.sleep(0.8)
        self.assertIsNone(splash.child.poll(), "still showing")
        child = splash.child
        child.stdin.close()
        self.assertEqual(child.wait(timeout=10), 0)


if __name__ == "__main__":
    unittest.main()
