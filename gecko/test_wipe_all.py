"""[NEW DRAFT] Tier-2 wipe, GPO check and --burn extras. Local temp dirs and injected collaborators only; nothing real is touched."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import gpo_check  # noqa: E402
import opsec_launcher as opsec  # noqa: E402
import wipe_all as w  # noqa: E402


def tree(tmp):
    data = Path(tmp) / "FoxEdge"
    (data / "profiles" / "p1" / "data").mkdir(parents=True)
    (data / "profiles" / "p1" / "data" / opsec.PERSIST_MARKER).write_text("x")
    (data / "profiles" / "p1" / "profile.json").write_text("{}")
    (data / "sessions").mkdir()
    temp = Path(tmp) / "tmp"
    (temp / "foxedge-opsec-abc").mkdir(parents=True)
    (temp / "foxedge-opsec-arti-zzz").mkdir()
    (temp / "foxedge-preflight-q").mkdir()
    (temp / "other-app").mkdir()
    canary = Path(tmp) / "canary"
    canary.mkdir()
    (canary / "keep.txt").write_text("keep")
    return data, temp, canary


def junction(link: Path, target: Path):
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        os.symlink(target, link)


class WipeAll(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data, self.temp, self.canary = tree(self.tmp)

    def run_wipe(self, **kw):
        return w.wipe_all(self.data, True, temp_base=self.temp, burn=lambda: [], remove_clipboard=lambda: "skipped: test", **kw)

    def test_refuses_without_confirmation_and_deletes_nothing(self):
        with self.assertRaises(w.WipeRefused):
            w.wipe_all(self.data, False, temp_base=self.temp, burn=lambda: [])
        self.assertTrue((self.data / "profiles" / "p1").exists())
        r = subprocess.run([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--wipe-all", "--data-dir", str(self.data)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertTrue((self.data / "profiles" / "p1").exists())

    def test_deletes_foxedge_state_and_leaves_everything_else(self):
        report = self.run_wipe()
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["persistent_profiles"], 1)
        self.assertFalse((self.data / "profiles" / "p1").exists())
        for name in ("foxedge-opsec-abc", "foxedge-opsec-arti-zzz", "foxedge-preflight-q"):
            self.assertFalse((self.temp / name).exists(), name)
        self.assertTrue((self.temp / "other-app").exists(), "an unrelated temp folder survives")
        self.assertTrue(self.temp.exists() and self.data.exists(), "the roots themselves survive")
        self.assertGreater(report["bytes_freed"], 0)
        self.assertIn("best effort", report["zeroization"])

    def test_link_or_junction_to_an_external_canary_is_removed_but_the_target_survives(self):
        junction(self.data / "profiles" / "evil", self.canary)
        junction(self.temp / "foxedge-opsec-link", self.canary)
        report = self.run_wipe()
        self.assertTrue(report["ok"], report)
        self.assertEqual((self.canary / "keep.txt").read_text(), "keep")
        self.assertFalse(os.path.lexists(self.data / "profiles" / "evil"))
        self.assertFalse(os.path.lexists(self.temp / "foxedge-opsec-link"))

    def test_wrong_roots_are_refused(self):
        for bad in (Path(tempfile.gettempdir()), Path.home(), HERE.parent, Path(HERE.anchor or "/"), Path("relative"), self.data / ".." / "FoxEdge"):
            with self.assertRaises(w.WipeRefused, msg=str(bad)):
                w.check_data_root(bad)
        stranger = Path(self.tmp) / "stranger"
        (stranger / "documents").mkdir(parents=True)
        (stranger / "documents" / "a.txt").write_text("a")
        with self.assertRaises(w.WipeRefused):
            w.check_data_root(stranger)
        self.assertTrue((stranger / "documents" / "a.txt").exists())

    def test_remove_tree_refuses_a_path_outside_its_root(self):
        ok, why = w.remove_tree(self.canary, self.data)
        self.assertFalse(ok)
        self.assertIn("outside", why)
        self.assertTrue((self.canary / "keep.txt").exists())

    def test_a_locked_file_gives_a_partial_report_not_success(self):
        locked = self.data / "profiles" / "p1" / "profile.json"
        real_unlink = os.unlink
        same = lambda a, b: os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))      # Windows: 8.3 short names (RUNNER~1) vs long

        def unlink(path, *a, **k):
            if same(path, locked):
                raise PermissionError(13, "The process cannot access the file because it is being used by another process")
            return real_unlink(path, *a, **k)
        original = w.os.unlink
        w.os.unlink = unlink
        try:
            report = w.wipe_all(self.data, True, temp_base=self.temp, burn=lambda: [], remove_clipboard=lambda: "skipped", sleep=lambda _s: None, windows=False)
        finally:
            w.os.unlink = original
        self.assertFalse(report["ok"])
        self.assertTrue(any("p1" in f["path"] for f in report["failed"]), report["failed"])
        self.assertTrue(any("used by another process" in f["reason"] for f in report["failed"]))
        self.assertFalse((self.temp / "foxedge-opsec-abc").exists(), "the rest was still wiped")

    def test_cli_exit_code_is_70_on_a_partial_wipe(self):
        original = w.wipe_all
        w.wipe_all = lambda *a, **k: {"ok": False, "failed": [{"path": "x", "reason": "locked"}]}
        try:
            import io, contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(w.main(["--wipe-all", "--confirm-wipe", "--data-dir", str(self.data)]), w.EXIT_PARTIAL)
        finally:
            w.wipe_all = original

    def test_clipboard_report_is_honest_off_windows_or_headless(self):
        self.assertTrue(w.clear_clipboard(platform="linux").startswith("skipped"))


class Gpo(unittest.TestCase):
    def test_clean_machine_has_no_warning(self):
        self.assertEqual(gpo_check.findings(exists=lambda hive, path: False, platform="win32"), [])

    def test_either_hive_warns_and_names_it(self):
        both = gpo_check.findings(exists=lambda hive, path: True, platform="win32")
        self.assertEqual(len(both), 2)
        only_user = gpo_check.findings(exists=lambda hive, path: hive == "HKCU", platform="win32")
        self.assertEqual(len(only_user), 1)
        self.assertIn("HKCU", only_user[0])
        self.assertIn("overrides distribution", only_user[0])
        self.assertIn(r"SOFTWARE\Policies\Mozilla\Firefox", only_user[0])

    def test_not_windows_means_nothing_to_check(self):
        self.assertEqual(gpo_check.findings(exists=lambda h, p: True, platform="linux"), [])

    def test_launch_event_carries_the_warning(self):
        import io
        import json
        from launch_events import events
        buf = io.StringIO()
        events.enable(buf)
        try:
            events.warn("validate", "Windows Group Policy key HKLM exists")
        finally:
            events.disable()
        doc = json.loads(buf.getvalue())
        self.assertEqual((doc["state"], doc["level"], doc["step"]), ("info", "warn", "validate"))


if __name__ == "__main__":
    unittest.main()
