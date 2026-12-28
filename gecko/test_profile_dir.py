"""[NEW DRAFT] --profile-dir / --persist: persistent_opt_in keeps its data across clean exits, ephemeral is wiped, profiles never share storage. Fake browser; temp dirs only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import opsec_launcher as opsec  # noqa: E402
import profiles  # noqa: E402
from backends import plan as planner  # noqa: E402


PREFS = opsec.build_prefs("socks5", "127.0.0.1", 9)


class FakeChild:
    pid = 4242
    def wait(self, timeout=None): return 0
    def poll(self): return 0
    def terminate(self): pass
    def kill(self): pass


def launch_with(folder, persist, write=None, marker_name=None):
    """Run the real opsec.launch with a fake Firefox that optionally writes a marker file into the profile it was given."""
    def popen(argv, **kw):
        profile = Path(argv[argv.index("-profile") + 1])
        assert profile == Path(folder), argv
        if write:
            (profile / write[0]).write_text(write[1])
        return FakeChild()
    with mock.patch.object(opsec, "policy_findings", return_value=[]), mock.patch.object(opsec.opsec_ui, "record_session", return_value=None), \
            mock.patch.object(opsec, "scan_profile_extensions", return_value=[]):
        return opsec.launch("/fake/firefox", "socks5", "127.0.0.1", 9, popen=popen, profile_dir=str(folder), persist=persist)


class PersistVsEphemeral(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = profiles.ProfileStore(self.tmp / "data")

    def test_persistent_marker_survives_close_and_reopen(self):
        d = self.tmp / "p1" / "data"
        self.assertEqual(launch_with(d, True, ("cookies.sqlite", "SESSION-1")), 0)
        self.assertTrue(d.is_dir()); self.assertEqual((d / "cookies.sqlite").read_text(), "SESSION-1")
        self.assertTrue((d / opsec.PERSIST_MARKER).exists())
        self.assertEqual(launch_with(d, True), 0)                                                  # reopen: nothing wiped, launcher files rewritten
        self.assertEqual((d / "cookies.sqlite").read_text(), "SESSION-1")
        self.assertTrue((d / "user.js").exists())

    def test_ephemeral_profile_dir_is_wiped_on_exit(self):
        d = self.tmp / "e1" / "data"
        self.assertEqual(launch_with(d, False, ("cookies.sqlite", "X")), 0)
        self.assertFalse(d.exists())

    def test_two_profiles_never_share_storage(self):
        a, b = self.tmp / "a" / "data", self.tmp / "b" / "data"
        launch_with(a, True, ("cookies.sqlite", "A-ONLY")); launch_with(b, True, ("cookies.sqlite", "B-ONLY"))
        self.assertEqual((a / "cookies.sqlite").read_text(), "A-ONLY"); self.assertEqual((b / "cookies.sqlite").read_text(), "B-ONLY")
        self.assertNotIn("B-ONLY", "".join(p.read_text() for p in a.iterdir() if p.is_file() and p.name != "user.js" and p.stat().st_size < 10000))
        for root, other in ((a, b), (b, a)):
            self.assertFalse(other in root.parents or root in other.parents)

    def test_store_sessions_wire_through_plan(self):
        self.store.ensure_defaults()
        self.store.update("wallet-vault", mode="persistent_opt_in")
        s = self.store.acquire("wallet-vault")
        got = planner.plan(self.store.get("wallet-vault"), {"FOXEDGE_PROXY_URI": "socks5://h:1"}, profile_dir=s.data_dir)
        self.assertEqual(got["argv"][got["argv"].index("--profile-dir") + 1], str(s.data_dir)); self.assertIn("--persist", got["argv"])
        s.release()
        s2 = self.store.acquire("disposable-browsing")
        eph = planner.plan(self.store.get("disposable-browsing"), {"FOXEDGE_PROXY_URI": "socks5://h:1"}, profile_dir=s2.data_dir)
        self.assertNotIn("--persist", eph["argv"]); s2.release()
        self.assertTrue((self.store.profiles_dir / "wallet-vault" / "data").exists(), "persistent data dir survives release")

    def test_no_tz_is_announced_not_silent(self):
        got = planner.plan(profiles.default_profiles()[0], {"FOXEDGE_PROXY_URI": "socks5://h:1"})
        self.assertTrue(any("UTC (Atlantic/Reykjavik)" in n for n in got["notes"]))
        with_tz = planner.plan({**profiles.default_profiles()[0], "tz": "America/New_York"}, {"FOXEDGE_PROXY_URI": "socks5://h:1"})
        self.assertFalse(any("Reykjavik" in n for n in with_tz["notes"]))


class Safety(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_adopt_refuses_foreign_relative_link_and_mode_switch(self):
        foreign = self.tmp / "foreign"; foreign.mkdir(); (foreign / "precious.txt").write_text("x")
        with self.assertRaisesRegex(ValueError, "not a FoxEdge profile"):
            opsec.adopt_profile_dir(foreign, False)
        self.assertTrue((foreign / "precious.txt").exists())
        with self.assertRaisesRegex(ValueError, "absolute"):
            opsec.adopt_profile_dir("relative/dir", False)
        if hasattr(os, "symlink"):
            os.symlink(foreign, self.tmp / "ln")
            with self.assertRaisesRegex(ValueError, "links are refused"):
                opsec.adopt_profile_dir(self.tmp / "ln", True)
        p = self.tmp / "p"; opsec.make_profile(PREFS, p, True)
        with self.assertRaisesRegex(ValueError, "other mode"):
            opsec.adopt_profile_dir(p, False)
        e = self.tmp / "e"; opsec.make_profile(PREFS, e, False)
        with self.assertRaisesRegex(ValueError, "other mode"):
            opsec.adopt_profile_dir(e, True)

    def test_wipe_and_sweep_helpers_refuse_a_persistent_profile(self):
        p = self.tmp / "p"; opsec.make_profile(PREFS, p, True); (p / "cookies.sqlite").write_text("KEEP")
        self.assertFalse(opsec.wipe(p)); self.assertEqual((p / "cookies.sqlite").read_text(), "KEEP")

    def test_stale_launcher_files_are_replaced_not_followed(self):
        p = self.tmp / "p"; opsec.make_profile(PREFS, p, True)
        canary = self.tmp / "canary"; canary.write_text("keep")
        (p / "user.js").unlink()
        if hasattr(os, "symlink"):
            os.symlink(canary, p / "user.js")
        opsec.make_profile(PREFS, p, True)
        self.assertEqual(canary.read_text(), "keep"); self.assertFalse((p / "user.js").is_symlink())

    def run_cli(self, *argv):
        return subprocess.run([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--no-splash", *argv], capture_output=True, text=True, timeout=60)

    @unittest.skipUnless(os.name == "posix", "stand-in executable")
    def test_persist_is_refused_with_tor_and_without_a_dir(self):
        r = self.run_cli("--network", "arti", "--persist", "--profile-dir", str(self.tmp / "x"), "--firefox", "/bin/sh")
        self.assertEqual(r.returncode, 2); self.assertIn("always ephemeral", r.stderr); self.assertFalse((self.tmp / "x").exists())
        r = self.run_cli("--network", "vpn", "--no-vpn-check", "--persist", "--firefox", "/bin/sh")
        self.assertEqual(r.returncode, 2); self.assertIn("needs --profile-dir", r.stderr)


if __name__ == "__main__":
    unittest.main()
