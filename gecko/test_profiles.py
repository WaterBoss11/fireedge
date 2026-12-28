"""[NEW DRAFT] Named profiles: schema, atomic store, locks, isolation, sweep, delete, import/export. Temp directories only; no browser."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import profiles                       # noqa: E402
from profiles import proc, schema, store as store_mod, wipe  # noqa: E402


def good(**over):
    doc = store_mod.preset(id="p1", name="Profile One", backend="firefox-esr", network="custom-proxy", proxy_ref="env:FOXEDGE_PROXY_URI")
    doc.update(over)
    return doc


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = profiles.ProfileStore(self.tmp / "data")


class Schema(unittest.TestCase):
    def bad(self, **over):
        with self.assertRaises(profiles.ProfileError, msg=repr(over)):
            schema.validate(good(**over))

    def test_presets_are_valid(self):
        for doc in profiles.default_profiles():
            schema.validate(doc)

    def test_ids_cannot_traverse_or_collide_with_device_names(self):
        for bad in ("../x", "a/b", "a\\b", "..", ".", "", "A", "x" * 41, "-x", "con", "nul", "com1", "a..b", "a b", "x\x00", "é", "a:b", "C:", "/etc"):
            self.bad(id=bad)

    def test_names_are_printable_and_cannot_traverse(self):
        for bad in ("", " x", "x ", "a/b", "a\\b", "..", "a..b", ".hidden", "nul", "CON", "a\x00b", "a\nb", "a:b", "a*b", "x" * 41, "<b>", "a|b", 5, None):
            self.bad(name=bad)
        schema.validate(good(name="Mijn profiel (werk)"))

    def test_unknown_keys_and_secrets_are_refused(self):
        for key in ("cookies", "password", "proxy_password", "proxy_uri", "private_key", "mnemonic", "token", "storage_path"):
            with self.assertRaises(profiles.ProfileError):
                schema.validate({**good(), key: "x"})

    def test_proxy_ref_is_a_reference_never_a_secret(self):
        for bad in ("socks5://u:p@h:1", "h:1:u:p", "http://x", "env:lowercase", "env:", "keychain:", "user:pass@host", "env:A B", "secret", 5):
            self.bad(proxy_ref=bad)
        for ok in ("env:FOXEDGE_PROXY_URI", "keychain:Residential Proxy 1"):
            schema.validate(good(proxy_ref=ok))

    def test_field_types_and_enums(self):
        for key, value in (("mode", "forever"), ("backend", "safari"), ("network", "direct"), ("icon", "<script>"), ("accent_token", "#ff0000"),
                           ("ubo_enabled", "true"), ("ubo_enabled", 1), ("wallet_enabled", None), ("created_at", "yesterday"), ("last_launched_at", 5),
                           ("tz", "../../etc"), ("tz", "A" * 80), ("schema_version", 2), ("schema_version", True)):
            self.bad(**{key: value})
        for key in schema.FIELDS:
            doc = good()
            del doc[key]
            with self.assertRaises(profiles.ProfileError):
                schema.validate(doc)

    def test_cross_field_rules(self):
        self.bad(backend="tor-arti", network="custom-proxy")
        self.bad(backend="firefox-esr", network="tor-arti", proxy_ref=None)
        self.bad(backend="tor-arti", network="tor-arti", proxy_ref=None, ubo_enabled=True)
        self.bad(backend="tor-arti", network="tor-arti", proxy_ref=None, tz="America/New_York")
        self.bad(network="vpn", proxy_ref="env:X")
        self.bad(network="vpn", proxy_ref=None, tz="America/New_York")
        self.bad(proxy_ref=None)                                  # custom-proxy needs a reference
        self.bad(wallet_enabled=True, ubo_enabled=True)
        self.bad(wallet_enabled=True, backend="chrome")
        schema.validate(good(backend="tor-arti", network="tor-arti", proxy_ref=None))


class Crud(Base):
    def test_create_get_list_update_touch(self):
        self.store.create(good())
        self.assertEqual(self.store.get("p1")["name"], "Profile One")
        self.assertEqual([p["id"] for p in self.store.list()], ["p1"])
        self.assertEqual(self.store.update("p1", name="Renamed")["name"], "Renamed")
        self.assertIsNotNone(self.store.touch_launched("p1")["last_launched_at"])
        with self.assertRaises(profiles.StoreError):
            self.store.create(good())
        with self.assertRaises(profiles.StoreError):
            self.store.update("p1", id="p2")
        with self.assertRaises(profiles.ProfileError):
            self.store.update("p1", mode="nonsense")
        self.assertEqual(self.store.get("p1")["name"], "Renamed", "a refused update changes nothing")
        with self.assertRaises(profiles.StoreError):
            self.store.get("missing")

    def test_defaults_do_not_overwrite_user_edits(self):
        self.store.ensure_defaults()
        self.store.update("wallet-vault", name="My Vault")
        self.assertEqual(self.store.ensure_defaults(), [])
        self.assertEqual(self.store.get("wallet-vault")["name"], "My Vault")

    def test_three_presets_have_the_documented_shape(self):
        by = {p["id"]: p for p in profiles.default_profiles()}
        d, t, w = by["disposable-browsing"], by["tor-ephemeral"], by["wallet-vault"]
        self.assertEqual((d["mode"], d["network"], d["ubo_enabled"], d["wallet_enabled"], d["backend"]), ("ephemeral", "custom-proxy", True, False, "firefox-esr"))
        self.assertEqual((t["mode"], t["backend"], t["network"], t["ubo_enabled"], t["wallet_enabled"], t["tz"]), ("ephemeral", "tor-arti", "tor-arti", False, False, None))
        self.assertEqual((w["mode"], w["ubo_enabled"], w["wallet_enabled"], w["backend"]), ("ephemeral", False, True, "firefox-esr"))
        self.assertTrue(any("TESTNET ONLY" in text for _, text in profiles.badges(w)))
        persistent = dict(w, mode="persistent_opt_in")
        self.assertIn(("red", "WALLET DATA PERSISTS ON DISK"), profiles.badges(persistent))

    def test_atomic_write_survives_a_crash_and_leaves_no_temp_file(self):
        self.store.create(good())
        path = self.store.profiles_dir / "p1" / "profile.json"
        before = path.read_bytes()
        with mock.patch.object(store_mod.os, "replace", side_effect=OSError("disk gone")):
            with self.assertRaises(OSError):
                self.store.update("p1", name="New Name")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([p.name for p in path.parent.iterdir()], ["profile.json"])

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_files_are_private(self):
        self.store.create(good())
        self.assertEqual(stat.S_IMODE((self.store.profiles_dir / "p1" / "profile.json").stat().st_mode), 0o600)

    def test_corrupt_foreign_or_linked_metadata_is_refused(self):
        self.store.create(good())
        path = self.store.profiles_dir / "p1" / "profile.json"
        path.write_text("{broken")
        with self.assertRaises(profiles.StoreError):
            self.store.get("p1")
        path.write_text(json.dumps(good(id="other")))
        with self.assertRaises(profiles.StoreError):
            self.store.get("p1")
        path.write_text(json.dumps({**good(), "cookies": []}))
        with self.assertRaises(profiles.ProfileError):
            self.store.get("p1")
        if hasattr(os, "symlink"):
            real = self.tmp / "real.json"
            real.write_text(json.dumps(good()))
            path.unlink()
            os.symlink(real, path)
            with self.assertRaises(profiles.StoreError):
                self.store.get("p1")

    def test_metadata_never_lives_in_the_repository(self):
        with self.assertRaises(profiles.StoreError):
            profiles.ProfileStore(ROOT / "profiles-data")
        with self.assertRaises(profiles.StoreError):
            profiles.ProfileStore(ROOT)

    def test_app_data_locations(self):
        self.assertEqual(profiles.app_data_dir({"FOXEDGE_DATA_DIR": "/x"}, "linux"), Path("/x"))
        self.assertEqual(profiles.app_data_dir({"LOCALAPPDATA": "C:\\L"}, "win32"), Path("C:\\L") / "FoxEdge")
        self.assertEqual(profiles.app_data_dir({"XDG_DATA_HOME": "/d"}, "linux"), Path("/d") / "foxedge")
        self.assertTrue(profiles.app_data_dir({}, "darwin").as_posix().endswith("Application Support/FoxEdge"))


class Sessions(Base):
    def setUp(self):
        super().setUp()
        self.store.create(good(id="eph"))
        self.store.create(good(id="per", name="Persistent", mode="persistent_opt_in"))
        self.store.create(good(id="other", name="Other"))

    def test_ephemeral_session_is_wiped_and_never_reused(self):
        a = self.store.acquire("eph")
        (a.data_dir / "Cookies").write_text("session=1")
        first = a.data_dir
        a.release()
        self.assertFalse(first.exists())
        b = self.store.acquire("eph")
        self.assertNotEqual(b.data_dir, first)
        self.assertEqual(list(b.data_dir.iterdir()), [], "no state carries over")
        b.release()

    def test_same_profile_cannot_run_twice_but_two_profiles_are_isolated(self):
        a = self.store.acquire("eph")
        with self.assertRaises(profiles.ProfileBusy):
            self.store.acquire("eph")
        b = self.store.acquire("other")
        (a.data_dir / "cookies.sqlite").write_text("A-COOKIE")
        (a.data_dir / "localStorage").write_text("A-LS")
        self.assertNotEqual(a.data_dir, b.data_dir)
        self.assertEqual(list(b.data_dir.iterdir()), [])
        self.assertFalse(a.data_dir in b.data_dir.parents or b.data_dir in a.data_dir.parents)
        for s in (a, b):
            s.release()

    def test_persistent_data_survives_release_but_is_locked_while_running(self):
        s = self.store.acquire("per")
        (s.data_dir / "cookies.sqlite").write_text("KEEP")
        with self.assertRaises(profiles.ProfileBusy):
            self.store.acquire("per")
        s.release()
        again = self.store.acquire("per")
        self.assertEqual((again.data_dir / "cookies.sqlite").read_text(), "KEEP")
        again.release()

    def test_stale_and_recycled_pid_locks_are_replaced_live_ones_are_not(self):
        s = self.store.acquire("per")
        lock = s.lock_path
        lock.write_text(json.dumps({"pid": 2 ** 22 + 12345, "start": "1"}))          # a pid that does not exist
        self.store.acquire("per").release()
        s = self.store.acquire("per")
        doc = json.loads(lock.read_text())
        doc["start"] = "definitely-not-my-start-time"                                  # my pid, different start time = a recycled pid
        lock.write_text(json.dumps(doc))
        if proc.probe(os.getpid()) not in (None, proc.GONE):
            self.store.acquire("per").release()                                       # replaced: stale
        s.release()

    def test_sweep_removes_only_dead_old_sessions(self):
        live = self.store.acquire("eph")
        dead = self.store.sessions_dir / "other-aaaaaaaaaaaa"
        (dead / "data").mkdir(parents=True)
        (dead / "lock.json").write_text(json.dumps({"pid": 2 ** 22 + 999, "start": "1"}))
        (dead / "data" / "Cookies").write_text("x")
        young = self.store.sessions_dir / "other-bbbbbbbbbbbb"
        young.mkdir()
        (young / "lock.json").write_text(json.dumps({"pid": 2 ** 22 + 998, "start": "1"}))
        stray = self.store.sessions_dir / "not-ours"
        stray.mkdir()
        (stray / "keep.txt").write_text("keep")
        old = time.time() - 3600
        os.utime(dead, (old, old))
        os.utime(live.lock_path.parent, (old, old))
        report = self.store.sweep()
        self.assertIn("other-aaaaaaaaaaaa", report["removed"])
        self.assertFalse(dead.exists())
        self.assertIn(live.lock_path.parent.name, report["skipped_live"])
        self.assertTrue(live.data_dir.exists(), "a live session is never swept even when old")
        self.assertIn("other-bbbbbbbbbbbb", report["skipped_newborn"])
        self.assertTrue(young.exists())
        self.assertIn("not-ours", report["skipped_unrecognised"])
        self.assertTrue((stray / "keep.txt").exists())
        live.release()

    def test_sweep_never_touches_persistent_profiles(self):
        s = self.store.acquire("per")
        (s.data_dir / "cookies.sqlite").write_text("KEEP")
        s.release()
        old = time.time() - 10 ** 6
        os.utime(self.store.profiles_dir / "per", (old, old))
        report = self.store.sweep(now=time.time() + 10 ** 6)
        self.assertIn("per", report["skipped_persistent"])
        self.assertEqual((self.store.profiles_dir / "per" / "data" / "cookies.sqlite").read_text(), "KEEP")

    def test_delete_needs_confirm_and_a_stopped_profile(self):
        s = self.store.acquire("per")
        (s.data_dir / "cookies.sqlite").write_text("x")
        with self.assertRaises(profiles.StoreError):
            self.store.delete("per")
        with self.assertRaises(profiles.StoreError):
            self.store.delete("per", confirm="yes")
        with self.assertRaises(profiles.ProfileBusy):
            self.store.delete("per", confirm=True)
        s.release()
        self.store.delete("per", confirm=True)
        self.assertFalse((self.store.profiles_dir / "per").exists())

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks")
    def test_delete_and_sweep_do_not_follow_links_out_of_the_profile(self):
        canary = self.tmp / "canary"
        canary.mkdir()
        (canary / "KEEP.txt").write_text("keep")
        s = self.store.acquire("per")
        os.symlink(canary, s.data_dir / "escape")
        os.symlink(canary / "KEEP.txt", s.data_dir / "file-escape")
        s.release()
        self.store.delete("per", confirm=True)
        self.assertEqual((canary / "KEEP.txt").read_text(), "keep")
        e = self.store.acquire("eph")
        os.symlink(canary, e.data_dir / "escape")
        e.release()
        self.assertEqual((canary / "KEEP.txt").read_text(), "keep")
        dead = self.store.sessions_dir / "other-cccccccccccc"
        dead.mkdir(parents=True)
        (dead / "lock.json").write_text(json.dumps({"pid": 2 ** 22 + 7, "start": "1"}))
        os.symlink(canary, dead / "escape")
        os.utime(dead, (1, 1))
        self.store.sweep()
        self.assertFalse(dead.exists())
        self.assertEqual((canary / "KEEP.txt").read_text(), "keep")

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks")
    def test_a_symlinked_session_directory_is_not_swept(self):
        target = self.tmp / "victim"
        target.mkdir()
        (target / "lock.json").write_text(json.dumps({"pid": 2 ** 22 + 5, "start": "1"}))
        (target / "important").write_text("keep")
        self.store.sessions_dir.mkdir(parents=True, exist_ok=True)
        os.symlink(target, self.store.sessions_dir / "other-dddddddddddd")
        report = self.store.sweep()
        self.assertIn("other-dddddddddddd", report["skipped_unrecognised"])
        self.assertTrue((target / "important").exists())


class WipeHelper(unittest.TestCase):
    def test_read_only_files_links_and_missing_paths(self):
        tmp = Path(tempfile.mkdtemp())
        tree = tmp / "t"
        (tree / "a" / "b").mkdir(parents=True)
        f = tree / "a" / "b" / "ro.txt"
        f.write_text("x")
        os.chmod(f, 0o400)
        wipe.wipe(tree)
        self.assertFalse(tree.exists())
        wipe.wipe(tmp / "never-existed")
        if hasattr(os, "symlink"):
            canary = tmp / "c"
            canary.mkdir()
            (canary / "k").write_text("k")
            os.symlink(canary, tmp / "link")
            wipe.wipe(tmp / "link")
            self.assertTrue((canary / "k").exists())
            self.assertFalse(os.path.lexists(tmp / "link"))


class Transfer(Base):
    def test_export_is_metadata_only_and_import_round_trips(self):
        self.store.create(good())
        exported = self.store.export_profile("p1")
        text = json.dumps(exported)
        for secret in ("password", "cookie", "created_at", "last_launched_at"):
            self.assertNotIn(secret, text)
        self.assertEqual(exported["profile"]["proxy_ref"], "env:FOXEDGE_PROXY_URI")
        other = profiles.ProfileStore(self.tmp / "elsewhere")
        got = other.import_profile(exported)
        self.assertEqual(got["id"], "p1")
        self.assertIsNone(got["last_launched_at"])
        again = other.import_profile(exported, new_id="p1-copy")
        self.assertEqual(again["id"], "p1-copy")
        with self.assertRaises(profiles.StoreError):
            other.import_profile(exported)                      # id collision is refused, never overwritten

    def test_import_refuses_foreign_or_secret_carrying_files(self):
        base = {"magic": "foxedge-profile-export", "version": 1, "profile": {k: v for k, v in good().items() if k not in ("created_at", "last_launched_at")}}
        for bad in ({**base, "magic": "x"}, {**base, "version": 2}, {**base, "extra": 1}, {"profile": base["profile"]}, [], "x",
                    {**base, "profile": {**base["profile"], "cookies": []}},
                    {**base, "profile": {**base["profile"], "proxy_ref": "socks5://u:p@h:1"}},
                    {**base, "profile": {**base["profile"], "id": "../../evil"}},
                    {**base, "profile": "nope"}):
            with self.assertRaises((profiles.StoreError, profiles.ProfileError), msg=repr(bad)[:80]):
                self.store.import_profile(bad)
        self.assertEqual(self.store.list(), [])


class Cli(Base):
    def run_cli(self, *argv):
        import contextlib
        import io
        from profiles import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--data-dir", str(self.tmp / "d"), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_init_list_policy_gate_and_delete_gate(self):
        self.assertEqual(self.run_cli("init")[0], 0)
        code, out, _ = self.run_cli("list")
        self.assertIn("tor-ephemeral", out)
        code, _, err = self.run_cli("delete", "wallet-vault")
        self.assertEqual(code, 2)
        self.assertIn("confirm", err)
        code, _, err = self.run_cli("policy", "disposable-browsing")
        self.assertEqual(code, 2)
        self.assertIn("not a Chromium backend", err)


if __name__ == "__main__":
    unittest.main()
