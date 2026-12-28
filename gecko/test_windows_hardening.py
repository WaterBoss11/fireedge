"""[NEW DRAFT] Windows/Linux hardening parity: registry policy check, process-tree teardown, wipe retry, native-host
registration. Everything Windows-specific is exercised through injected fakes (a fake registry, a fake taskkill/reg runner,
a pretend platform), so these run on Linux CI. Real Windows behaviour is [NEEDS LOCAL RUN]."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock as mock

import arti_runner
import opsec_launcher as opsec
import opsec_ui as ui

HKLM = ("HKLM", r"SOFTWARE\Policies\Mozilla\Firefox")
HKCU = ("HKCU", r"SOFTWARE\Policies\Mozilla\Firefox")


class FakeRegistry:
    """Same interface as opsec.WinRegistry: read_tree(hive, subkey) -> nested dict, None when absent, OSError on failure."""
    def __init__(self, trees=None, fail=()):
        self.trees, self.fail, self.reads = trees or {}, set(fail), []

    def read_tree(self, hive, subkey):
        self.reads.append((hive, subkey))
        if (hive, subkey) in self.fail:
            raise PermissionError("access denied")
        return self.trees.get((hive, subkey))


UBO = "uBlock0@raymondhill.net"
FORCE = {"installation_mode": "force_installed", "install_url": "https://addons.mozilla.org/x.xpi"}


class RegistryPolicy(unittest.TestCase):
    def test_both_hives_are_inspected(self):
        reg = FakeRegistry()
        self.assertEqual(opsec.registry_findings(reg), [])
        self.assertEqual(reg.reads, [HKLM, HKCU])

    def test_clean_machine_and_harmless_policies_pass(self):
        reg = FakeRegistry({HKLM: {"DisableTelemetry": 1, "ExtensionSettings": {"*": {"installation_mode": "blocked"}}},
                            HKCU: {"DisableFirefoxStudies": 1}})
        self.assertEqual(opsec.registry_findings(reg), [])

    def test_forced_extension_as_subkey_tree_is_refused(self):
        for where in (HKLM, HKCU):
            found = opsec.registry_findings(FakeRegistry({where: {"ExtensionSettings": {UBO: FORCE}}}))
            self.assertEqual(len(found), 1, where)
            self.assertIn(where[0] + "\\SOFTWARE\\Policies\\Mozilla\\Firefox", found[0])
            self.assertIn(UBO, found[0])

    def test_forced_extension_as_json_string_value_is_refused(self):
        tree = {"ExtensionSettings": json.dumps({"someone@x": {"installation_mode": "normal_installed"}})}
        self.assertEqual(len(opsec.registry_findings(FakeRegistry({HKLM: tree}))), 1)

    def test_blocklisted_id_is_refused_even_without_an_install_url(self):
        found = opsec.registry_findings(FakeRegistry({HKCU: {"ExtensionSettings": {UBO: {"installation_mode": "allowed"}}}}))
        self.assertEqual(len(found), 1)

    def test_legacy_install_list_and_3rdparty(self):
        found = opsec.registry_findings(FakeRegistry({HKLM: {"Extensions": {"Install": {"1": "https://x/y.xpi"}},
                                                             "3rdparty": {"Extensions": {UBO: {"toOverwrite": 1}}}}}))
        self.assertEqual(len(found), 2)
        self.assertTrue(any("Extensions.Install" in f for f in found))
        self.assertTrue(any("3rdparty" in f for f in found))

    def test_unreadable_or_malformed_fails_closed(self):
        self.assertEqual(len(opsec.registry_findings(FakeRegistry(fail=[HKLM]))), 1)
        found = opsec.registry_findings(FakeRegistry({HKCU: {"ExtensionSettings": "{not json"}}))
        self.assertEqual(len(found), 1)
        self.assertIn("unreadable or malformed", found[0])
        self.assertEqual(len(opsec.registry_findings(FakeRegistry({HKLM: ["not", "a", "tree"]}))), 1)
        self.assertEqual(len(opsec.registry_findings(FakeRegistry({HKLM: {"ExtensionSettings": 5}}))), 1)

    def test_non_windows_without_a_registry_is_a_noop(self):
        with mock.patch.object(ui, "platform", lambda: "linux"):
            self.assertEqual(opsec.registry_findings(), [])

    def test_policy_findings_includes_the_registry_and_keeps_the_file_checks(self):
        with tempfile.TemporaryDirectory() as t:
            fx = Path(t) / "firefox"
            fx.write_text("#!/bin/sh\n")
            reg = FakeRegistry({HKLM: {"ExtensionSettings": {UBO: FORCE}}})
            found = opsec.policy_findings(str(fx), system_paths=[], registry=reg)
            self.assertEqual(len(found), 1)
            self.assertIn("HKLM", found[0])
            self.assertEqual(opsec.policy_findings(str(fx), system_paths=[], registry=FakeRegistry()), [])
            dist = Path(t) / "distribution"
            dist.mkdir()
            (dist / "policies.json").write_text(json.dumps({"policies": {"ExtensionSettings": {UBO: FORCE}}}))
            self.assertEqual(len(opsec.policy_findings(str(fx), system_paths=[], registry=FakeRegistry())), 1)

    def test_launch_is_refused_on_windows_when_the_registry_forces_extensions(self):
        with tempfile.TemporaryDirectory() as t:
            fx = Path(t) / "firefox"
            fx.write_text("#!/bin/sh\nexit 0\n")
            fx.chmod(0o755)
            started = []
            real = opsec.policy_findings
            with mock.patch.object(opsec, "policy_findings",
                                   lambda f, s=None: real(f, [], FakeRegistry({HKCU: {"ExtensionSettings": {UBO: FORCE}}}))):
                with self.assertRaises(ValueError) as caught:
                    opsec.launch(str(fx), "tor", "127.0.0.1", 9050, popen=lambda *a, **k: started.append(a))
            self.assertEqual(started, [], "Firefox must not be started")
            self.assertIn("HKCU", str(caught.exception))

    def test_real_reader_walks_values_and_subkeys_through_winreg(self):
        """WinRegistry against a stand-in winreg module (the real one exists only on Windows)."""
        tree = {"SOFTWARE\\Policies\\Mozilla\\Firefox": ({"DisableTelemetry": 1}, ["ExtensionSettings"]),
                "SOFTWARE\\Policies\\Mozilla\\Firefox\\ExtensionSettings": ({}, [UBO]),
                "SOFTWARE\\Policies\\Mozilla\\Firefox\\ExtensionSettings\\" + UBO: ({"installation_mode": "force_installed"}, [])}

        class Key:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        fake = types.SimpleNamespace(
            HKEY_LOCAL_MACHINE="LM", HKEY_CURRENT_USER="CU", KEY_READ=1, KEY_WOW64_64KEY=2,
            OpenKey=lambda root, path, _r, _a: Key(path) if root == "LM" and path in tree else (_ for _ in ()).throw(FileNotFoundError()),
            QueryInfoKey=lambda k: (len(tree[k.path][1]), len(tree[k.path][0]), 0),
            EnumValue=lambda k, i: (list(tree[k.path][0])[i], tree[k.path][0][list(tree[k.path][0])[i]], 1),
            EnumKey=lambda k, i: tree[k.path][1][i])
        with mock.patch.dict(sys.modules, {"winreg": fake}):
            got = opsec.WinRegistry().read_tree("HKLM", "SOFTWARE\\Policies\\Mozilla\\Firefox")
            self.assertEqual(got, {"DisableTelemetry": 1, "ExtensionSettings": {UBO: {"installation_mode": "force_installed"}}})
            self.assertIsNone(opsec.WinRegistry().read_tree("HKCU", "SOFTWARE\\Policies\\Mozilla\\Firefox"))
            self.assertEqual(len(opsec.registry_findings(opsec.WinRegistry())), 1)


class WipeRetry(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.folder = Path(self._t.name) / "foxedge-opsec-lock"
        self.folder.mkdir()
        (self.folder / opsec.MARKER).write_text("x")
        (self.folder / "places.sqlite").write_text("data")

    def locked(self, failures):
        """rmtree that fails (leaving the files) like an AV-held handle `failures` times, then really deletes."""
        calls = []

        def rmtree(path, onerror=None):
            calls.append(path)
            if len(calls) <= failures:
                return
            __import__("shutil").rmtree(path, onerror=onerror)
        return rmtree, calls

    def test_schedules_are_bounded_and_windows_backs_off(self):
        self.assertEqual(opsec.wipe_schedule(False), [0.3, 0.3, 0.3])
        win = opsec.wipe_schedule(True)
        self.assertEqual(len(win), 8)
        self.assertEqual(win[:4], [0.1, 0.2, 0.4, 0.8])
        self.assertTrue(all(b >= a for a, b in zip(win, win[1:])))
        self.assertLessEqual(max(win), 2.0)
        self.assertLess(sum(win), 15, "bounded: teardown must never hang")

    def test_transient_lock_is_retried_with_backoff_until_it_succeeds(self):
        rmtree, calls = self.locked(3)
        slept = []
        with mock.patch.object(ui, "platform", lambda: "win32"):
            self.assertTrue(opsec.wipe(self.folder, sleep=slept.append, rmtree=rmtree))
        self.assertEqual(len(calls), 4)
        self.assertEqual(slept, [0.1, 0.2, 0.4], "pauses are the Windows schedule")
        self.assertFalse(self.folder.exists())

    def test_permanent_lock_gives_up_after_the_bound_and_reports_failure(self):
        rmtree, calls = self.locked(10**6)
        slept = []
        with mock.patch.object(ui, "platform", lambda: "win32"):
            self.assertFalse(opsec.wipe(self.folder, sleep=slept.append, rmtree=rmtree))
        self.assertEqual(len(calls), 8)
        self.assertEqual(slept, opsec.wipe_schedule(True))
        self.assertTrue(self.folder.exists(), "reported as not wiped, never as success")

    def test_last_attempt_can_still_succeed(self):
        rmtree, calls = self.locked(7)
        with mock.patch.object(ui, "platform", lambda: "win32"):
            self.assertTrue(opsec.wipe(self.folder, sleep=lambda s: None, rmtree=rmtree))
        self.assertEqual(len(calls), 8)

    def test_posix_keeps_three_attempts(self):
        rmtree, calls = self.locked(10**6)
        with mock.patch.object(ui, "platform", lambda: "linux"):
            self.assertFalse(opsec.wipe(self.folder, sleep=lambda s: None, rmtree=rmtree))
        self.assertEqual(len(calls), 3)

    def test_still_refuses_what_is_not_ours(self):
        other = Path(self._t.name) / "plain"
        other.mkdir()
        (other / "keep").write_text("mine")
        rmtree, calls = self.locked(0)
        self.assertFalse(opsec.wipe(other, sleep=lambda s: None, rmtree=rmtree))
        self.assertEqual(calls, [])
        self.assertTrue((other / "keep").exists())

    def test_readonly_files_are_cleared_by_the_error_handler(self):
        ro = self.folder / "readonly.bin"
        ro.write_text("x")
        os.chmod(ro, 0o400)
        self.assertTrue(opsec.wipe(self.folder, sleep=lambda s: None))
        self.assertFalse(self.folder.exists())


class TaskkillTree(unittest.TestCase):
    class Run:
        def __init__(self, code=0):
            self.calls, self.code = [], code

        def __call__(self, argv, **kw):
            self.calls.append((argv, kw))
            return types.SimpleNamespace(returncode=self.code)

    def test_kill_tree_is_list_form_no_shell_whole_tree_forced(self):
        run = self.Run()
        self.assertTrue(ui.kill_tree(4321, run))
        argv, kw = run.calls[0]
        self.assertEqual(argv, [ui.system_tool("taskkill"), "/PID", "4321", "/T", "/F"])
        self.assertIs(kw["shell"], False)
        self.assertTrue(kw["timeout"] > 0)

    def test_already_gone_counts_as_success_and_other_failures_do_not(self):
        self.assertTrue(ui.kill_tree(4321, self.Run(128)))
        self.assertFalse(ui.kill_tree(4321, self.Run(5)))

    def test_refuses_nonsense_pids(self):
        for bad in (0, 1, -5, "12", None, True, 3.5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ui.kill_tree(bad, self.Run())

    def test_stop_on_windows_ends_the_tree_even_if_the_parent_already_exited(self):
        run, events = self.Run(), []

        class Child:
            pid = 777

            def poll(self):
                return 0                                # the parent is gone, its children may not be

            def terminate(self):
                events.append("terminate")
        with mock.patch.object(ui, "platform", lambda: "win32"):
            opsec._stop(Child(), run=run)
        self.assertEqual(run.calls[0][0], [ui.system_tool("taskkill"), "/PID", "777", "/T", "/F"])
        self.assertEqual(events, [], "Process.terminate() would orphan the children")

    def test_stop_on_windows_survives_a_failing_taskkill(self):
        def boom(*a, **k):
            raise OSError("no taskkill")

        class Child:
            pid = 778
            calls = []

            def poll(self):
                return None if not self.calls else 0

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("x", 1)

            def kill(self):
                self.calls.append("kill")
        child = Child()
        # wait() is used after the kill; make it succeed the second time
        waits = iter([subprocess.TimeoutExpired("x", 1), 0])

        def wait(timeout=None):
            item = next(waits)
            if isinstance(item, Exception):
                raise item
            return item
        child.wait = wait
        with mock.patch.object(ui, "platform", lambda: "win32"), contextlib.redirect_stderr(io.StringIO()) as err:
            opsec._stop(child, grace=0.01, run=boom)
        self.assertIn("taskkill failed", err.getvalue())
        self.assertEqual(Child.calls, ["kill"], "falls back to killing the direct child")

    def test_stop_on_posix_is_unchanged(self):
        events = []

        class Child:
            pid = 5

            def poll(self):
                return None

            def terminate(self):
                events.append("terminate")

            def wait(self, timeout=None):
                return 0
        with mock.patch.object(ui, "platform", lambda: "linux"):
            opsec._stop(Child(), run=lambda *a, **k: events.append("taskkill"))
        self.assertEqual(events, ["terminate"])

    def test_arti_close_ends_the_tree_on_windows_and_wipes_its_dir(self):
        run_calls = []

        class Child:
            pid = 901

            def poll(self):
                return None if not run_calls else 0

            def wait(self, timeout=None):
                return 0
        arti = arti_runner.Arti("/opt/arti.exe", 9150)
        arti.child = Child()
        arti.folder = None
        with mock.patch.object(ui, "platform", lambda: "win32"), \
                mock.patch.object(ui, "kill_tree", lambda pid, run=None: run_calls.append(pid) or True):
            arti.close()
        self.assertEqual(run_calls, [901])
        self.assertIsNone(arti.child)

    def test_burn_on_windows_trees_firefox_and_arti_but_not_the_runner_that_hosts_the_window(self):
        with tempfile.TemporaryDirectory() as t:
            profile = Path(t) / "foxedge-opsec-w"
            profile.mkdir(mode=0o700)
            (profile / ui.MARKER).write_text("x")
            with mock.patch.object(ui, "proc_identity", lambda pid: "T"):
                ui.record_session(profile, 9001, {"arti": 9002})
                doc = ui.read_session(profile)
                doc["runner"] = {"pid": 9003, "id": "T"}
                (profile / ui.SESSION).write_text(json.dumps(doc))
                trees, plain = [], []
                run = lambda argv, **k: (trees.append(argv), types.SimpleNamespace(returncode=0))[1]   # noqa: E731
                with mock.patch.object(ui, "platform", lambda: "win32"), \
                        mock.patch.object(os, "kill", lambda pid, sig: plain.append((pid, sig))):
                    report = ui.burn(profile, kill=os.kill, identity=lambda pid: "T", wait=0, sleep=lambda s: None, run=run)
            self.assertEqual([a[2] for a in trees], ["9001", "9002"])
            self.assertTrue(all(a[3:] == ["/T", "/F"] for a in trees))
            self.assertEqual(plain, [(9003, signal.SIGTERM)], "the runner is stopped alone; its child, the Burn window, must live to wipe")
            self.assertEqual(report["killed"], ["firefox", "arti", "runner"])
            self.assertTrue(report["wiped"])


class WindowsNativeHost(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.tmp = Path(self._t.name)
        self.fx = self.tmp / "firefox.exe"
        self.fx.write_text("x")
        self.fx.chmod(0o755)

    def test_emit_on_windows_writes_cmd_wrapper_and_manifest_pointing_at_it(self):
        with mock.patch.object(ui, "platform", lambda: "win32"):
            ui.emit_native_host(self.tmp / "h", str(self.fx), arti=None)
        manifest = json.loads((self.tmp / "h" / "foxedge_opsec.json").read_text())
        self.assertEqual(manifest["name"], "foxedge_opsec")
        self.assertEqual(manifest["type"], "stdio")
        self.assertEqual(manifest["allowed_extensions"], [ui.BUTTON_ID])
        self.assertEqual(Path(manifest["path"]).name, "foxedge-opsec-host.cmd")
        wrapper = (self.tmp / "h" / "foxedge-opsec-host.cmd").read_bytes().decode()
        self.assertTrue(wrapper.startswith("@echo off\r\n"))
        self.assertIn("--native-host --config", wrapper)
        self.assertIn("opsec_ui.py", wrapper)
        self.assertNotIn("#!/bin/sh", wrapper)

    def test_emit_on_posix_is_still_the_sh_wrapper(self):
        with mock.patch.object(ui, "platform", lambda: "linux"):
            ui.emit_native_host(self.tmp / "p", str(self.fx), arti=None)
        manifest = json.loads((self.tmp / "p" / "foxedge_opsec.json").read_text())
        self.assertEqual(Path(manifest["path"]).name, "foxedge-opsec-host")
        self.assertTrue((self.tmp / "p" / "foxedge-opsec-host").read_text().startswith("#!/bin/sh"))

    def run_recorder(self, code=0):
        calls = []

        def run(argv, **k):
            calls.append((argv, k))
            return types.SimpleNamespace(returncode=code)
        return run, calls

    def test_registration_is_a_list_form_reg_add_under_hkcu_only(self):
        with mock.patch.object(ui, "platform", lambda: "win32"):
            ui.emit_native_host(self.tmp / "h", str(self.fx), arti=None)
        manifest = self.tmp / "h" / "foxedge_opsec.json"
        run, calls = self.run_recorder()
        self.assertTrue(ui.register_native_host(manifest, run))
        argv, kw = calls[0]
        self.assertEqual(argv, [ui.system_tool("reg"), "add", r"HKCU\Software\Mozilla\NativeMessagingHosts\foxedge_opsec",
                                "/ve", "/t", "REG_SZ", "/d", str(manifest), "/f"])
        self.assertIs(kw["shell"], False)
        self.assertTrue(argv[2].startswith("HKCU\\"), "per user: no admin, no HKLM")
        self.assertFalse(ui.register_native_host(manifest, self.run_recorder(1)[0]))

    def test_registration_refuses_anything_but_an_emitted_manifest(self):
        run, calls = self.run_recorder()
        other = self.tmp / "evil.json"
        other.write_text("{}")
        bad_json = self.tmp / "foxedge_opsec.json"
        bad_json.write_text("{nope")
        for path in (other, self.tmp / "missing" / "foxedge_opsec.json", Path("foxedge_opsec.json"), bad_json):
            with self.assertRaises((ValueError, OSError), msg=str(path)):
                ui.register_native_host(path, run)
        self.assertEqual(calls, [])

    def test_unregistration_is_list_form_and_tolerates_missing_key(self):
        run, calls = self.run_recorder(1)
        self.assertTrue(ui.unregister_native_host(run))
        self.assertEqual(calls[0][0], [ui.system_tool("reg"), "delete", ui.WIN_HOST_KEY, "/f"])
        self.assertIs(calls[0][1]["shell"], False)
        self.assertFalse(ui.unregister_native_host(self.run_recorder(5)[0]))

    def test_cli_registration_is_windows_only(self):
        err = io.StringIO()
        with mock.patch.object(ui, "platform", lambda: "linux"), contextlib.redirect_stderr(err):
            self.assertEqual(ui.main(["--register-native-host", str(self.tmp / "foxedge_opsec.json")]), 2)
            self.assertEqual(ui.main(["--unregister-native-host"]), 2)
        self.assertIn("Windows", err.getvalue())

    def test_windows_spawn_is_detached_without_a_console_and_still_shell_free(self):
        got = {}

        class Child:
            pid = 12
        with mock.patch.object(ui, "platform", lambda: "win32"):
            kw = ui.spawn_kwargs()
            self.assertEqual(kw, {"creationflags": 0x01000208})
            ui.handle_message({"cmd": "launch"}, {"mode": "arti", "arti": None, "firefox": str(self.fx)},
                              popen=lambda argv, **k: (got.update(k), Child())[1], sessions=lambda: [])
        self.assertIs(got["shell"], False)
        self.assertNotIn("start_new_session", got, "start_new_session is POSIX-only and rejected on Windows")
        self.assertEqual(got["creationflags"], 0x01000208)
        with mock.patch.object(ui, "platform", lambda: "linux"):
            self.assertEqual(ui.spawn_kwargs(), {"start_new_session": True})

    def test_windows_identity_uses_list_form_powershell(self):
        seen = []

        def run(argv, **k):
            seen.append((argv, k))
            return types.SimpleNamespace(stdout="133500000000000000\n")
        with mock.patch.object(ui, "platform", lambda: "win32"), mock.patch.object(ui.subprocess, "run", run):
            self.assertEqual(ui.proc_identity(4242), "133500000000000000")
        argv, kw = seen[0]
        self.assertEqual(argv[0], ui.system_tool("powershell"))
        self.assertIs(kw["shell"], False)
        self.assertIn("Get-Process -Id 4242", argv[-1])

    def test_no_shell_true_and_no_os_system_anywhere_in_the_launch_path(self):
        import re
        for name in ("opsec_ui.py", "opsec_launcher.py", "arti_runner.py", "daily_profile.py"):
            text = (Path(__file__).parent / name).read_text()
            self.assertNotRegex(text, r"shell\s*=\s*True|os\.system|os\.popen|\bcommands\.getoutput", name)


if __name__ == "__main__":
    unittest.main()
