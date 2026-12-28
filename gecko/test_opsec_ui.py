"""[NEW DRAFT] Tests for gecko/opsec_ui.py: OPSEC chrome, Burn & Close teardown, native host, toolbar add-on. Offline, hermetic."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zipfile

import daily_profile
import opsec_launcher as opsec
import opsec_ui as ui
import prepare
import proxy
import testutil as tu

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


class Env(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = Path(self._t.name)
        self._old = os.environ.get("TMPDIR")
        os.environ["TMPDIR"] = str(self.tmp)
        tempfile.tempdir = None
        self.addCleanup(self._restore)

    def _restore(self):
        if self._old is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = self._old
        tempfile.tempdir = None
        self._t.cleanup()

    def profile(self, name="foxedge-opsec-abc"):
        path = self.tmp / name
        path.mkdir(mode=0o700)
        (path / ui.MARKER).write_text("x")
        return path


class Constants(unittest.TestCase):
    def test_match_the_launcher(self):
        self.assertEqual((ui.MARKER, ui.PREFIX), (opsec.MARKER, opsec.PREFIX))
        self.assertEqual(ui.BUTTON_ID, daily_profile.OPSEC_BUTTON)
        self.assertIn(ui.BUTTON_ID, opsec.BLOCKED_EXTENSION_IDS)
        self.assertLessEqual(set(daily_profile.EXTENSIONS), set(opsec.BLOCKED_EXTENSION_IDS))


class Chrome(Env):
    def test_overlay_is_unmistakable_and_fully_offline(self):
        css = ui.OPSEC_CHROME_CSS
        self.assertIn("OPSEC \u00b7 EPHEMERAL", css)
        self.assertIn(ui.AMBER, css)
        self.assertIn(ui.CRIMSON, css)
        self.assertIn("#navigator-toolbox::before", css)
        self.assertIn("forced-colors: active", css, "high-contrast users keep a visible frame")
        # the one URL is the XUL XML namespace identifier (not a request); everything else must be free of URLs
        body = css.replace('@namespace url("http://www.mozilla.org/keymaster/gatekeeper/there.is.only.xul");', "")
        self.assertNotRegex(body, r"url\(|@import|https?:|//[a-z0-9.-]+\.[a-z]{2,}")
        self.assertEqual(css.count("{"), css.count("}"))

    def test_written_into_the_opsec_profile_only(self):
        profile = opsec.make_profile(opsec.build_prefs("tor", "127.0.0.1", 9050))
        try:
            css = profile / "chrome" / "userChrome.css"
            self.assertEqual(css.read_text(encoding="utf-8"), ui.OPSEC_CHROME_CSS)
            tu.assert_private(self, css, exact=0o600)
            seen = {k: v for _, k, v in proxy.parse_assignments((profile / "user.js").read_text())}
            self.assertIs(seen["toolkit.legacyUserProfileCustomizations.stylesheets"], True)
        finally:
            opsec.wipe(profile)

    def test_daily_driver_never_gets_it(self):
        self.assertNotIn("toolkit.legacyUserProfileCustomizations.stylesheets", daily_profile.daily_prefs(True))
        self.assertNotIn("toolkit.legacyUserProfileCustomizations.stylesheets", opsec.daily_layer())
        daily = self.tmp / "daily"
        xpi = self.tmp / "u.xpi"
        with zipfile.ZipFile(xpi, "w") as z:
            z.writestr("manifest.json", json.dumps({"browser_specific_settings": {"gecko": {"id": daily_profile.UBO}}}))
            z.writestr("pad", "x" * 200)
            z.writestr("META-INF/mozilla.rsa", b"s")
            z.writestr("META-INF/mozilla.sf", b"s")
        daily_profile.provision(daily, {daily_profile.UBO: xpi})
        self.assertFalse((daily / "chrome").exists())

    def test_refuses_a_profile_without_the_marker(self):
        plain = self.tmp / "plain"
        plain.mkdir()
        with self.assertRaises(ValueError):
            ui.write_chrome(plain)
        self.assertFalse((plain / "chrome").exists())


class BurnAndClose(Env):
    def test_session_record_roundtrip_and_discovery(self):
        profile = self.profile()
        ui.record_session(profile, 4242, {"arti": 4343, "arti_dir": str(self.tmp / "arti")})
        doc = ui.read_session(profile)
        self.assertEqual((doc["firefox"]["pid"], doc["arti"]["pid"], doc["runner"]["pid"]), (4242, 4343, os.getpid()))
        self.assertEqual(ui.find_sessions(self.tmp), [profile])
        self.assertEqual(ui.find_sessions(self.tmp / "nope"), [])
        with self.assertRaises(ValueError):
            ui.record_session(self.tmp, 1)

    def test_burn_kills_firefox_and_arti_stops_runner_and_wipes_everything(self):
        profile = self.profile()
        arti_dir = self.tmp / "foxedge-opsec-arti-x"
        arti_dir.mkdir()
        (arti_dir / ui.MARKER).write_text("x")
        (profile / "start").mkdir()
        (profile / "start" / "secret.txt").write_text("session data")
        with unittest.mock.patch.object(ui, "proc_identity", lambda pid: "T%d" % pid):
            ui.record_session(profile, 9001, {"arti": 9002, "arti_dir": str(arti_dir)})
            doc = ui.read_session(profile)
            doc["runner"] = {"pid": 9003, "id": "T9003"}
            (profile / ui.SESSION).write_text(json.dumps(doc))
            sent = []
            report = ui.burn(profile, kill=lambda pid, sig: sent.append((pid, sig)), identity=lambda pid: "T%d" % pid, wait=0, sleep=lambda s: None)
        hard = ui.TREE if ui.is_windows() else getattr(signal, "SIGKILL", signal.SIGTERM)      # Windows ends whole process trees
        self.assertEqual(sent, [(9001, hard), (9002, hard), (9003, signal.SIGTERM)])
        self.assertEqual(report["killed"], ["firefox", "arti", "runner"])
        self.assertTrue(report["wiped"])
        self.assertFalse(profile.exists())
        self.assertFalse(arti_dir.exists(), "Arti state is wiped too")

    def test_recycled_pid_is_never_signalled(self):
        profile = self.profile()
        with unittest.mock.patch.object(ui, "proc_identity", lambda pid: "started-at-T1"):
            ui.record_session(profile, 9001)                       # recorded with a real-looking identity
        sent = []
        report = ui.burn(profile, kill=lambda p, s: sent.append(p), identity=lambda pid: "started-at-T2", wait=0, sleep=lambda s: None)
        self.assertEqual(sent, [], "the pid now belongs to a different process")
        self.assertIn("firefox", report["skipped"])
        sent.clear()
        ui.burn(self.profile("foxedge-opsec-nomatch"), kill=lambda p, s: sent.append(p), wait=0, sleep=lambda s: None)
        self.assertEqual(sent, [])
        self.assertTrue(report["wiped"], "the profile is still wiped")

    def test_never_signals_pid_1_or_itself_and_survives_garbage(self):
        profile = self.profile()
        (profile / ui.SESSION).write_text(json.dumps({"firefox": {"pid": 1, "id": "x"}, "arti": {"pid": os.getpid(), "id": "x"},
                                                      "runner": {"pid": "abc"}}))
        sent = []
        ui.burn(profile, kill=lambda p, s: sent.append(p), identity=lambda pid: "x", wait=0, sleep=lambda s: None)
        self.assertEqual(sent, [])
        (profile / "x").write_text("y") if profile.exists() else None
        ui.burn(self.tmp / "missing", kill=lambda *a: self.fail("nothing to kill"), wait=0, sleep=lambda s: None)

    def test_refuses_to_wipe_a_directory_that_is_not_ours(self):
        other = self.tmp / "foxedge-opsec-notours"
        other.mkdir()
        (other / "keep.txt").write_text("mine")
        report = ui.burn(other, kill=lambda *a: self.fail("no session"), wait=0, sleep=lambda s: None)
        self.assertFalse(report["wiped"])
        self.assertTrue((other / "keep.txt").exists())

    @unittest.skipIf(sys.platform == "win32", "posix signals")
    def test_real_processes_are_killed_and_the_profile_is_gone(self):
        """Integration: a real stand-in 'firefox' and 'arti' (sleepers) and a real stand-in launcher."""
        profile = self.profile()
        arti_dir = self.tmp / "foxedge-opsec-arti-y"
        arti_dir.mkdir()
        (arti_dir / ui.MARKER).write_text("x")
        sleeper = [sys.executable, "-c", "import time; time.sleep(60)"]
        firefox, arti, runner = (subprocess.Popen(sleeper) for _ in range(3))
        try:
            doc = {k: ui._entry(p.pid) for k, p in (("firefox", firefox), ("arti", arti), ("runner", runner))}
            doc["arti_dir"] = str(arti_dir)
            (profile / ui.SESSION).write_text(json.dumps(doc))
            if doc["firefox"]["id"] is None:
                self.skipTest("no process identity on this platform")
            report = ui.burn(profile, wait=3)
            for p in (firefox, arti, runner):
                p.wait(timeout=10)
            self.assertEqual(firefox.returncode, -getattr(signal, "SIGKILL", 9))
            self.assertEqual(arti.returncode, -getattr(signal, "SIGKILL", 9))
            self.assertEqual(runner.returncode, -signal.SIGTERM)
            self.assertTrue(report["wiped"])
            self.assertFalse(profile.exists() or arti_dir.exists())
        finally:
            for p in (firefox, arti, runner):
                if p.poll() is None:
                    p.kill()
                    p.wait()

    def test_cli_burn_with_nothing_running(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ui.main(["--burn"]), 0)
        self.assertIn("no running OPSEC session", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(opsec.main(["--burn"]), 0)

    def test_launcher_records_the_session_and_burn_window_is_wired(self):
        calls = []

        class Child:
            pid = 31337

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass
        profile = self.profile("foxedge-opsec-run")
        opsec.SESSION_EXTRAS.update(arti=777, arti_dir=str(self.tmp / "a"))
        try:
            opsec.run_firefox("/bin/firefox", profile, popen=lambda argv, **k: (calls.append(argv), Child())[1])
        finally:
            opsec.SESSION_EXTRAS.clear()
        doc = ui.read_session(profile)
        self.assertEqual((doc["firefox"]["pid"], doc["arti"]["pid"]), (31337, 777))
        wait = ["-wait-for-browser"] if ui.is_windows() else []
        self.assertEqual(calls[0][:4 + len(wait)], ["/bin/firefox", *wait, "-no-remote", "-profile", str(profile)])

    def test_burn_window_process_is_started_and_stopped_before_the_wipe(self):
        fake = tu.install_fake(self.tmp / "firefox", "#!{}\nimport sys\nsys.exit(0)\n".format(sys.executable))
        started = []

        class UI:
            def __init__(self, argv):
                started.append(argv)
                self.stopped = False
                self.profile_existed_at_stop = None

            def poll(self):
                return None if not self.stopped else 0

            pid = 4321                                  # Windows ends the window as a process tree, by pid

            def terminate(self):
                self.stopped = True
                self.profile_existed_at_stop = os.path.lexists(started[0][-1])

            def wait(self, timeout=None):
                return 0
        holder = []

        def ui_popen(argv, **k):
            holder.append(UI(argv))
            return holder[0]
        def tree_stop(pid, run=None):                   # the Windows path: `taskkill /T /F` instead of terminate(); same ordering rule
            holder[0].terminate()
            return True
        with contextlib.redirect_stderr(io.StringIO()), unittest.mock.patch.object(ui, "kill_tree", tree_stop):
            code = opsec.launch(str(fake), "tor", "127.0.0.1", 9050, burn_window=True, ui_popen=ui_popen)
        self.assertEqual(code, 0)
        self.assertEqual(started[0][1:3], [str(HERE / "opsec_ui.py"), "--burn-window"])
        self.assertTrue(holder[0].profile_existed_at_stop, "the window is stopped while the profile still exists, then it is wiped")
        self.assertFalse(os.path.lexists(started[0][-1]))

    def test_window_button_runs_burn_and_closes(self):
        events = []

        class Widget:
            def __init__(self, *a, **k):
                self.cmd = k.get("command")

            def pack(self, **k):
                return self

        class Root(Widget):
            def title(self, t): events.append(("title", t))
            def attributes(self, *a): events.append(("attr", a))
            def configure(self, **k): pass
            def after(self, ms, fn): events.append(("after", ms))
            def destroy(self): events.append(("destroy",))
            def mainloop(self): events.append(("loop",))

        buttons = []

        class Button(Widget):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                buttons.append(self)
        tk = type("tk", (), {"Tk": Root, "Label": Widget, "Button": Button})
        profile = self.profile()
        burned = []
        self.assertEqual(ui.burn_window(profile, tk=tk, burn_fn=burned.append), 0)
        self.assertIn(("title", "OPSEC \u00b7 EPHEMERAL"), events)
        self.assertIn(("attr", ("-topmost", True)), events)
        buttons[0].cmd()
        self.assertEqual(burned, [profile])
        self.assertIn(("destroy",), events)

    def test_without_tk_it_says_so(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, unittest.mock.patch.dict(sys.modules, {"tkinter": None}):
            self.assertEqual(ui.burn_window(self.tmp), 3)
        self.assertIn("--burn", err.getvalue())


class NativeHost(Env):
    def cfg(self, **kw):
        fake = self.tmp / "firefox"
        fake.write_text("#!/bin/sh\n")
        fake.chmod(0o755)
        return {"mode": "arti", "arti": "/opt/arti", "firefox": str(fake), **kw}

    def test_only_the_exact_launch_message_is_accepted(self):
        for bad in ({"cmd": "launch", "port": 1}, {"cmd": "launch", "args": ["--x"]}, {"cmd": "burn"}, {"cmd": "launch "}, {},
                    [], "launch", None, {"CMD": "launch"}, {"cmd": ["launch"]}):
            spawned = []
            reply = ui.handle_message(bad, self.cfg(), popen=lambda *a, **k: spawned.append(a), sessions=lambda: [])
            self.assertEqual(reply, {"ok": False, "error": "unsupported message"}, bad)
            self.assertEqual(spawned, [])

    def test_launch_is_a_separate_isolated_process_never_the_daily_profile(self):
        got = {}

        class Child:
            pid = 555

        def popen(argv, **k):
            got.update(argv=argv, **k)
            return Child()
        reply = ui.handle_message({"cmd": "launch"}, self.cfg(), popen=popen, sessions=lambda: [])
        self.assertEqual(reply, {"ok": True, "pid": 555})
        self.assertIs(got["shell"], False)
        if ui.is_windows():       # the Windows equivalent: detached, own process group, and out of the host's job object
            self.assertEqual(got["creationflags"], 0x01000208)
            self.assertNotIn("start_new_session", got)
        else:
            self.assertIs(got["start_new_session"], True)
        self.assertEqual(got["stdin"], subprocess.DEVNULL)
        argv = got["argv"]
        self.assertEqual(Path(argv[1]).name, "arti_runner.py")
        self.assertIn("--burn-window", argv)
        self.assertNotIn("-profile", argv)
        self.assertNotIn("user.js", " ".join(argv))
        socks = ui.launch_argv({"mode": "socks5", "port": 9050, "firefox": "/f"})
        self.assertEqual((Path(socks[1]).name, socks[socks.index("--kind") + 1], socks[socks.index("--port") + 1]), ("opsec_launcher.py", "socks5", "9050"))

    def test_second_click_while_running_is_refused(self):
        running = self.profile()
        ui.record_session(running, 123)                 # runner pid = this test process, identity readable
        if ui.read_session(running)["runner"]["id"] is None:
            self.skipTest("no process identity on this platform")
        # the runner is this very process, so _valid() refuses it as "ourselves"; use a real second process
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            doc = ui.read_session(running)
            doc["runner"] = ui._entry(sleeper.pid)
            (running / ui.SESSION).write_text(json.dumps(doc))
            reply = ui.handle_message({"cmd": "launch"}, self.cfg(), popen=lambda *a, **k: self.fail("must not spawn"),
                                      sessions=lambda: ui.find_sessions(self.tmp))
            self.assertFalse(reply["ok"])
            self.assertIn("already running", reply["error"])
        finally:
            sleeper.kill()
            sleeper.wait()

    def test_protocol_roundtrip_and_limits(self):
        cfgfile = self.tmp / "host.json"
        cfgfile.write_text(json.dumps(self.cfg()))
        data = json.dumps({"cmd": "launch"}).encode()
        out = io.BytesIO()
        spawned = []

        class Child:
            pid = 9
        ui.native_host(cfgfile, io.BytesIO(struct.pack("=I", len(data)) + data), out,
                       popen=lambda argv, **k: (spawned.append(argv), Child())[1])
        raw = out.getvalue()
        self.assertEqual(json.loads(raw[4:4 + struct.unpack("=I", raw[:4])[0]]), {"ok": True, "pid": 9})
        for stdin in (io.BytesIO(b""), io.BytesIO(struct.pack("=I", 10**6) + b"x"), io.BytesIO(struct.pack("=I", 3) + b"\xff\xfe\xfd"),
                      io.BytesIO(struct.pack("=I", 4) + b"nope")):
            out = io.BytesIO()
            ui.native_host(cfgfile, stdin, out, popen=lambda *a, **k: self.fail("must not spawn"))
            raw = out.getvalue()
            self.assertFalse(json.loads(raw[4:])["ok"])
        cfgfile.write_text(json.dumps({"mode": "arti", "firefox": "relative/firefox"}))
        out = io.BytesIO()
        ui.native_host(cfgfile, io.BytesIO(struct.pack("=I", len(data)) + data), out, popen=lambda *a, **k: self.fail("must not spawn"))
        self.assertFalse(json.loads(out.getvalue()[4:])["ok"], "a bad config is refused, not guessed")

    def test_emit_writes_only_into_the_new_folder_and_manifest_pins_the_extension(self):
        if sys.platform == "win32":
            self.skipTest("posix")
        folder = self.tmp / "host"
        cfg = self.cfg()
        paths = ui.emit_native_host(folder, cfg["firefox"], arti="/opt/arti")
        self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted(p.name for p in paths))
        manifest = json.loads((folder / "foxedge_opsec.json").read_text())
        self.assertEqual((manifest["name"], manifest["type"], manifest["allowed_extensions"]), ("foxedge_opsec", "stdio", [ui.BUTTON_ID]))
        self.assertTrue(os.access(manifest["path"], os.X_OK))
        self.assertIn("--native-host", Path(manifest["path"]).read_text())
        self.assertEqual(oct((folder / "foxedge-opsec-host.json").stat().st_mode & 0o777), "0o600")
        with self.assertRaises(FileExistsError):
            ui.emit_native_host(folder, cfg["firefox"], arti="/opt/arti")
        with self.assertRaises(ValueError):
            ui.emit_native_host(self.tmp / "bad", "relative/firefox", arti="/opt/arti")


class ToolbarAddon(Env):
    FILES = {n: (HERE / "opsec-button" / n).read_text() for n in ui.BUTTON_FILES}

    def test_manifest_is_minimal_and_pinned(self):
        m = json.loads(self.FILES["manifest.json"])
        self.assertEqual(m["browser_specific_settings"]["gecko"]["id"], ui.BUTTON_ID)
        self.assertEqual(m["permissions"], ["nativeMessaging"], "no host, tabs, storage or network permissions")
        self.assertNotIn("host_permissions", m)
        self.assertNotIn("content_scripts", m)
        self.assertEqual(m["incognito"], "not_allowed")
        csp = m["content_security_policy"]["extension_pages"]
        self.assertIn("connect-src 'none'", csp)
        self.assertNotRegex(csp, r"https?:|unsafe-")

    def test_script_sends_one_fixed_message_and_nothing_else(self):
        js = self.FILES["background.js"]
        self.assertEqual(re.findall(r"sendNativeMessage\(([^)]*)\)", js), ["HOST, { cmd: 'launch' }"])
        self.assertIn("const HOST = 'foxedge_opsec'", js)
        self.assertNotRegex(js, r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|eval|importScripts|tabs\.|storage\.|cookies\.)\b|new Function|https?:")
        self.assertNotRegex(self.FILES["opsec.svg"], r"https?://(?!www\.w3\.org/2000/svg)|<script|href=")

    def test_xpi_is_deterministic_unsigned_and_provisionable(self):
        a, b = ui.build_button_xpi(self.tmp / "a.xpi"), ui.build_button_xpi(self.tmp / "b.xpi")
        self.assertEqual(a.read_bytes(), b.read_bytes())
        with zipfile.ZipFile(a) as z:
            self.assertEqual(sorted(z.namelist()), sorted(ui.BUTTON_FILES))
        self.assertEqual(len(daily_profile.validate_xpi(a, daily_profile.OPSEC_BUTTON, False)), 64)
        with self.assertRaises(daily_profile.ProvisionError):
            daily_profile.validate_xpi(a, daily_profile.OPSEC_BUTTON, True)
        with self.assertRaisesRegex(daily_profile.ProvisionError, "unsigned"):
            daily_profile.provision(self.tmp / "d", {daily_profile.OPSEC_BUTTON: a})
        report = daily_profile.provision(self.tmp / "d", {daily_profile.OPSEC_BUTTON: a}, unsigned_wallet=True)
        self.assertEqual(report["unsigned_addons"], [daily_profile.OPSEC_BUTTON])

    def test_cli_opsec_button_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = daily_profile.main(["--profile", str(self.tmp / "d2"), "--opsec-button", "--dev-unsigned"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(set(json.loads(out.getvalue())["installed"]), {daily_profile.OPSEC_BUTTON})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(daily_profile.main(["--profile", str(self.tmp / "d3"), "--opsec-button"]), 2)


class NewTabQuickLinks(unittest.TestCase):
    def test_links_and_zero_external_requests(self):
        html = (ROOT / "newtab" / "index.html").read_text()
        links = re.findall(r'<a href="([^"]+)">', html)
        self.assertEqual(links, ["tools/metadata_scrubber.html", "tools/link_cleaner.html"])
        for page in ("metadata_scrubber.html", "link_cleaner.html"):
            text = (ROOT / "tools" / page).read_text()
            csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', text).group(1)
            self.assertIn("default-src 'none'", csp)
            self.assertIn("connect-src 'none'", csp)
            self.assertNotRegex(csp, r"https?:|unsafe-|\*")
            self.assertNotRegex(text, r"<script(?![^>]*\bsrc=)|\son[a-z]+\s*=|<style|\sstyle=")
            self.assertNotRegex(text, r'\b(?:src|href|action|data|poster)="(?:[a-z][a-z0-9+.-]*:|//)')   # only relative assets

    def test_addon_ships_the_tools_and_the_extension_csp_only_adds_blob_images(self):
        files = prepare.addon_files()
        for name in prepare.TOOL_ASSETS:
            self.assertEqual(files["tools/" + name], (ROOT / "tools" / name).read_bytes(), name)
        csp = json.loads(files["manifest.json"])["content_security_policy"]["extension_pages"]
        self.assertIn("img-src 'self' blob:", csp)
        self.assertIn("connect-src 'none'", csp)
        self.assertNotRegex(csp, r"https?:|unsafe-|\*")
        self.assertEqual(csp, json.loads((ROOT / "newtab" / "manifest.json").read_text())["content_security_policy"]["extension_pages"])

    def test_opsec_start_page_carries_the_tools(self):
        profile = opsec.make_profile(opsec.build_prefs("tor", "127.0.0.1", 9050))
        try:
            for name in opsec.TOOL_FILES:
                self.assertEqual((profile / "start" / "tools" / name).read_bytes(), (ROOT / "tools" / name).read_bytes())
        finally:
            opsec.wipe(profile)


class WindowsJobBreakaway(Env):
    """Firefox kills the native host's job (and every process in it) when the host exits; the OPSEC window must break away."""
    CFG = None

    def cfg(self):
        fake = self.tmp / "firefox.exe"
        fake.write_text("x")
        fake.chmod(0o755)
        return {"mode": "arti", "arti": None, "firefox": str(fake)}

    def test_constants_are_the_documented_win32_values(self):
        self.assertEqual((ui.DETACHED_PROCESS, ui.CREATE_NEW_PROCESS_GROUP, ui.CREATE_BREAKAWAY_FROM_JOB), (0x8, 0x200, 0x01000000))

    def test_windows_launch_passes_breakaway_alongside_detached_and_new_group(self):
        seen = []

        class Child:
            pid = 7
        with unittest.mock.patch.object(ui, "platform", lambda: "win32"):
            reply = ui.handle_message({"cmd": "launch"}, self.cfg(), popen=lambda argv, **k: (seen.append(k), Child())[1], sessions=lambda: [])
        flags = seen[0]["creationflags"]
        self.assertTrue(flags & 0x01000000, "CREATE_BREAKAWAY_FROM_JOB missing")
        self.assertTrue(flags & 0x00000008, "DETACHED_PROCESS missing")
        self.assertTrue(flags & 0x00000200, "CREATE_NEW_PROCESS_GROUP missing")
        self.assertEqual(flags, 0x01000208)
        self.assertIs(seen[0]["shell"], False)
        self.assertNotIn("start_new_session", seen[0])
        self.assertEqual(reply, {"ok": True, "pid": 7})

    def test_if_the_job_forbids_breakaway_it_retries_without_and_says_so(self):
        flags = []

        class Child:
            pid = 8

        def popen(argv, **k):
            flags.append(k["creationflags"])
            if k["creationflags"] & 0x01000000:
                raise PermissionError(5, "Access is denied")      # what CreateProcess reports for a job without BREAKAWAY_OK
            return Child()
        with unittest.mock.patch.object(ui, "platform", lambda: "win32"):
            reply = ui.handle_message({"cmd": "launch"}, self.cfg(), popen=popen, sessions=lambda: [])
        self.assertEqual(flags, [0x01000208, 0x00000208])
        self.assertTrue(reply["ok"])
        self.assertIn("job object", reply["warning"])

    def test_a_second_failure_is_an_error_not_a_loop(self):
        calls = []

        def popen(argv, **k):
            calls.append(k["creationflags"])
            raise PermissionError(5, "denied")
        with unittest.mock.patch.object(ui, "platform", lambda: "win32"), self.assertRaises(OSError):
            ui.handle_message({"cmd": "launch"}, self.cfg(), popen=popen, sessions=lambda: [])
        self.assertEqual(len(calls), 2)

    def test_posix_never_sees_windows_flags_and_does_not_retry(self):
        seen = []

        class Child:
            pid = 9
        with unittest.mock.patch.object(ui, "platform", lambda: "linux"):
            ui.handle_message({"cmd": "launch"}, self.cfg(), popen=lambda a, **k: (seen.append(k), Child())[1], sessions=lambda: [])
            self.assertEqual(ui.spawn_kwargs(), {"start_new_session": True})
        self.assertNotIn("creationflags", seen[0])
        calls = []

        def boom(a, **k):
            calls.append(1)
            raise OSError("no exec")
        with unittest.mock.patch.object(ui, "platform", lambda: "linux"), self.assertRaises(OSError):
            ui.handle_message({"cmd": "launch"}, self.cfg(), popen=boom, sessions=lambda: [])
        self.assertEqual(len(calls), 1)

    def test_native_host_protocol_returns_the_warning_to_the_extension(self):
        import struct
        cfgfile = self.tmp / "h.json"
        cfgfile.write_text(json.dumps(self.cfg()))
        data = json.dumps({"cmd": "launch"}).encode()
        out = io.BytesIO()

        class Child:
            pid = 3

        def popen(argv, **k):
            if k["creationflags"] & 0x01000000:
                raise PermissionError(5, "denied")
            return Child()
        with unittest.mock.patch.object(ui, "platform", lambda: "win32"):
            ui.native_host(cfgfile, io.BytesIO(struct.pack("=I", len(data)) + data), out, popen=popen)
        raw = out.getvalue()
        self.assertIn("warning", json.loads(raw[4:]))


import unittest.mock  # noqa: E402  (used above)

if __name__ == "__main__":
    unittest.main()
