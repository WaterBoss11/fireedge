"""[NEW DRAFT] Arti wrapper tests against a FAKE arti script. No Tor, no real network, loopback sockets only."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import arti_runner as ar
import opsec_launcher as opsec
from test_opsec_launcher import FAKE as FAKE_FIREFOX
import testutil as tu

HERE = Path(__file__).resolve().parent
FAKE_ARTI = '''#!{py}
import os, re, signal, socket, sys, time
me = os.environ.get("FAKE_SELF") or os.path.realpath(sys.argv[0])      # arti runs with a scrubbed env: settings travel in files next to the script
def knob(name, default):
    try:
        return open(me + "." + name).read().strip()
    except OSError:
        return default
mode = knob("mode", "ok")
args = sys.argv[1:]
cfg = open(args[args.index("-c") + 1]).read()
port = int(re.search(r"socks_listen = (\\d+)", cfg).group(1))
assert args[0] == "proxy" and "-p" not in args      # the port lives in the 0600 config only, never in world-readable argv
open(me + ".log", "w").write(repr({{"args": args, "home": os.environ.get("HOME"), "cfg": cfg}}))
if mode == "crash-early":
    print("boom: cannot bootstrap"); sys.exit(1)
if mode == "slow":
    time.sleep(60)
if mode == "ignore-term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0" if mode == "wildcard" else "127.0.0.1", port)); s.listen(8)
start = time.time()
while True:
    s.settimeout(0.2)
    try:
        c, _ = s.accept()
    except socket.timeout:
        if mode == "crash-late" and time.time() - start > float(knob("dieafter", "1.5")):
            sys.exit(9)
        continue
    c.recv(16)
    c.sendall(b"\\x05\\xff" if mode == "not-socks" else b"\\x05\\x00" if mode != "garbage" else b"HTTP")
    c.close()
'''


alive = tu.pid_alive


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "tmp"
        self.root.mkdir()
        self.arti = tu.install_fake(self.tmp / "arti", FAKE_ARTI.format(py=sys.executable))
        self.ff = tu.install_fake(self.tmp / "firefox", FAKE_FIREFOX.format(py=sys.executable))
        self.alog, self.flog = Path(str(self.arti) + ".log"), self.tmp / "ff.json"
        keys = ("TMPDIR", "FAKE_LOG", "FAKE_MODE")
        self._old = {k: os.environ.get(k) for k in keys}
        os.environ.update(TMPDIR=str(self.root), FAKE_LOG=str(self.flog))
        os.environ.pop("FAKE_MODE", None)
        tempfile.tempdir = None

    def tearDown(self):
        for key, value in self._old.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        tempfile.tempdir = None
        self._tmp.cleanup()

    def leftovers(self):
        return sorted(p.name for p in self.root.iterdir())

    def arti_mode(self, mode, dieafter=None):
        Path(str(self.arti) + ".mode").write_text(mode)
        if dieafter:
            Path(str(self.arti) + ".dieafter").write_text(str(dieafter))

    def go(self, **kw):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                return ar.run(str(self.ff), str(self.arti), timeout=kw.pop("timeout", 15), grace=2, **kw), err.getvalue()
            except ar.ArtiError as error:
                return error, err.getvalue()

    def pid_of_arti(self, seen):
        """Record arti's pid by wrapping popen."""
        def spy(argv, **kw):
            child = subprocess.Popen(argv, **kw)
            seen.append(child.pid)
            return child
        return spy


class Missing(Base):
    def test_missing_binary_hard_fails_without_starting_anything(self):
        old = os.environ["PATH"]
        os.environ["PATH"] = str(self.tmp / "empty")
        try:
            with self.assertRaises(ar.ArtiNotFound):
                ar.find_arti()
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = ar.main(["--firefox", str(self.ff), "--ready-timeout", "2"])
        finally:
            os.environ["PATH"] = old
        self.assertEqual(code, 2)
        self.assertIn("never downloads", err.getvalue())
        self.assertFalse(self.flog.exists(), "browser must not start")
        self.assertEqual(self.leftovers(), [])

    def test_not_an_executable_file_is_refused(self):
        (self.tmp / "plain").write_text("x")
        for bad in (str(self.tmp / "plain"), str(self.tmp / "nope"), str(self.tmp)):
            with self.assertRaises(ar.ArtiNotFound):
                ar.find_arti(bad)

    def test_source_never_downloads_or_uses_a_shell(self):
        source = (HERE / "arti_runner.py").read_text()
        code = re.sub(r'""".*?"""', "", source, flags=re.S)
        for needle in ("urllib", "http.client", "requests", "curl", "wget", "shell=True", "os.system", "os.popen", "| sh", "pip install"):
            self.assertNotIn(needle, code, needle)
        self.assertEqual(len(re.findall(r"shell=False", code)), 1)
        self.assertIn("-> str", code)


class Failures(Base):
    def test_crash_before_ready_hard_fails_and_never_starts_the_browser(self):
        self.arti_mode("crash-early")
        result, err = self.go()
        self.assertIsInstance(result, ar.ArtiFailed)
        self.assertIn("exited with code 1", str(result))
        self.assertIn("boom", str(result))
        self.assertFalse(self.flog.exists())
        self.assertEqual(self.leftovers(), [])

    def test_not_ready_in_time_hard_fails_and_kills_arti(self):
        self.arti_mode("slow")
        pids = []
        result, _ = self.go(popen=self.pid_of_arti(pids), timeout=1.5)
        self.assertIsInstance(result, ar.ArtiFailed)
        self.assertIn("not ready", str(result))
        time.sleep(0.2)
        self.assertFalse(alive(pids[0]))
        self.assertFalse(self.flog.exists())
        self.assertEqual(self.leftovers(), [])

    def test_something_that_is_not_socks5_is_not_ready(self):
        for mode in ("not-socks", "garbage"):
            self.arti_mode(mode)
            result, _ = self.go(timeout=1.5)
            self.assertIsInstance(result, ar.ArtiFailed, mode)
            self.assertFalse(self.flog.exists())
            self.assertEqual(self.leftovers(), [])

    def test_arti_crash_while_browser_runs_stops_the_browser(self):
        # The crash must land AFTER the runner's post-ready checks (listener owner lookup, exposure, liveness). On a loaded Windows runner those
        # take over a second, which turned this into a start-up failure (also fail closed, but not the case under test), so give them room there.
        self.arti_mode("crash-late", 6.0 if sys.platform == "win32" else 1.5)
        os.environ["FAKE_MODE"] = "hang"
        started = time.monotonic()
        code, err = self.go()
        self.assertEqual(code, ar.ARTI_LOST)
        self.assertLess(time.monotonic() - started, 20)
        self.assertIn("never falling back to a direct connection", err)
        self.assertEqual(self.leftovers(), [], "profile and arti dir must both be gone")

    def test_launch_is_never_called_when_arti_fails(self):
        self.arti_mode("crash-early")
        called = []
        result, _ = self.go(launch=lambda *a, **k: called.append(a) or 0)
        self.assertIsInstance(result, ar.ArtiFailed)
        self.assertEqual(called, [])


class Loopback(Base):
    def test_config_and_command_bind_loopback_only(self):
        code, _ = self.go()
        self.assertEqual(code, 0)
        data = eval(self.alog.read_text())
        self.assertNotIn("0.0.0.0", data["cfg"])
        self.assertNotIn("::", data["cfg"])
        self.assertRegex(data["cfg"], r"socks_listen = \d+\n")
        self.assertEqual(data["args"][0], "proxy")
        self.assertTrue(data["home"].startswith(str(self.root)), "HOME must be the temp dir")
        self.assertIn("cache_dir", data["cfg"])
        self.assertTrue(data["cfg"].count(json.dumps(str(self.root))[1:-1]) >= 2)      # paths are TOML strings: backslashes are escaped

    @staticmethod
    def lan_stand_in():
        """An address a 0.0.0.0 listener answers on but a 127.0.0.1 listener does not. Linux and Windows route all of 127/8, so
        127.0.0.2 works; macOS only has 127.0.0.1 on lo0, so use the machine's real non-loopback address there."""
        try:
            with socket.socket() as probe:
                probe.bind(("127.0.0.2", 0))
            return "127.0.0.2"
        except OSError:
            real = ar.non_loopback_addresses()
            return real[0] if real else None

    def test_wildcard_listener_is_refused(self):
        self.arti_mode("wildcard")
        stand_in = self.lan_stand_in()
        if stand_in is None:
            self.skipTest("no non-loopback IPv4 address on this machine to probe")
        result, _ = self.go(addresses=lambda: [stand_in])
        self.assertIsInstance(result, ar.ArtiFailed)
        self.assertIn("non-loopback", str(result))
        self.assertFalse(self.flog.exists())
        self.assertEqual(self.leftovers(), [])

    def test_loopback_listener_passes_the_same_probe(self):
        stand_in = self.lan_stand_in()
        if stand_in is None:
            self.skipTest("no non-loopback IPv4 address on this machine to probe")
        code, _ = self.go(addresses=lambda: [stand_in])
        self.assertEqual(code, 0)

    def test_browser_is_pointed_at_the_arti_port_and_nowhere_else(self):
        seen = {}

        def spy(firefox, kind, host, port, **kw):
            seen.update(kind=kind, host=host, port=port, watchdog=kw.get("watchdog"))
            return 0
        code, _ = self.go(launch=spy)
        self.assertEqual((code, seen["kind"], seen["host"]), (0, "tor", "127.0.0.1"))
        self.assertEqual(seen["port"], int(re.search(r"socks_listen = (\d+)", eval(self.alog.read_text())["cfg"]).group(1)))
        self.assertTrue(callable(seen["watchdog"]))

    def test_non_loopback_proxy_host_cannot_be_chosen(self):
        with self.assertRaises(ValueError):
            opsec.build_prefs("tor", "10.0.0.5", 9050)
        with self.assertRaises(ValueError):
            ar.Arti(str(self.arti), "99999")


class Teardown(Base):
    def test_clean_teardown_after_normal_exit(self):
        pids = []
        code, _ = self.go(popen=self.pid_of_arti(pids))
        self.assertEqual(code, 0)
        time.sleep(0.2)
        self.assertFalse(alive(pids[0]), "arti must be stopped when the browser exits")
        self.assertEqual(self.leftovers(), [])

    def test_clean_teardown_after_browser_error_exit(self):
        os.environ["FAKE_MODE"] = "fail"
        pids = []
        code, _ = self.go(popen=self.pid_of_arti(pids))
        self.assertEqual(code, 3)
        time.sleep(0.2)
        self.assertFalse(alive(pids[0]))
        self.assertEqual(self.leftovers(), [])

    # Windows has no catchable SIGTERM: terminate() is TerminateProcess, so a process cannot ignore it. The escalation is POSIX-only.
    @unittest.skipIf(os.name == "nt", "POSIX-only: Windows processes cannot ignore terminate()")
    def test_arti_that_ignores_sigterm_is_killed(self):
        self.arti_mode("ignore-term")
        pids = []
        code, _ = self.go(popen=self.pid_of_arti(pids))
        self.assertEqual(code, 0)
        time.sleep(0.2)
        self.assertFalse(alive(pids[0]))

    def test_popen_is_list_form_without_shell(self):
        calls = []

        def spy(argv, **kw):
            calls.append((argv, kw))
            return subprocess.Popen(argv, **kw)
        self.go(popen=spy)
        argv, kw = calls[0]
        self.assertIsInstance(argv, list)
        self.assertIs(kw["shell"], False)
        self.assertEqual(argv[0], str(self.arti.resolve()))

    @unittest.skipUnless(os.name == "posix", "POSIX signals")
    def test_signals_tear_everything_down_even_during_bootstrap(self):
        for mode, sig in (("slow", signal.SIGTERM), ("slow", signal.SIGINT), ("ok", signal.SIGTERM)):
            self.arti_mode(mode)
            os.environ["FAKE_MODE"] = "hang"
            proc = subprocess.Popen([sys.executable, "-B", str(HERE / "arti_runner.py"), "--firefox", str(self.ff),
                                     "--arti", str(self.arti), "--ready-timeout", "60"], env=dict(os.environ),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not (self.alog.exists() and (mode == "slow" or self.flog.exists())):
                time.sleep(0.05)
            time.sleep(0.4)
            self.assertTrue(any(p.name.startswith(opsec.PREFIX + "arti-") for p in self.root.iterdir()))
            proc.send_signal(sig)
            _, err = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 128 + sig, err.decode())
            self.assertEqual(self.leftovers(), [], f"{mode}/{sig.name}")
            for log in (self.alog, self.flog):
                log.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
