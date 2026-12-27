"""[NEW DRAFT] Tests for gecko/daily_profile.py. Offline: XPIs are synthetic zips, the downloader gets a fake opener."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

import daily_profile as dp
import opsec_launcher as opsec
import proxy

HERE = Path(__file__).resolve().parent


def make_xpi(path, ext_id, signed=True, key="browser_specific_settings", extra=()):
    manifest = {"manifest_version": 3, "name": "x", "version": "1", key: {"gecko": {"id": ext_id}}}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("padding.txt", "x" * 200)
        if signed:
            z.writestr("META-INF/mozilla.rsa", b"sig")
            z.writestr("META-INF/mozilla.sf", b"sf")
        for name in extra:
            z.writestr(name, "x")
    return Path(path)


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = Path(self._t.name)
        self.ubo = make_xpi(self.tmp / "u.xpi", dp.UBO)
        self.sb = make_xpi(self.tmp / "s.xpi", dp.SPONSORBLOCK, key="applications")
        self.profile = self.tmp / "daily"

    def tearDown(self):
        self._t.cleanup()


class Provision(Base):
    def test_installs_into_the_profile_only(self):
        report = dp.provision(self.profile, {dp.UBO: self.ubo, dp.SPONSORBLOCK: self.sb})
        self.assertEqual(set(report["installed"]), {dp.UBO, dp.SPONSORBLOCK})
        for ext in (dp.UBO, dp.SPONSORBLOCK):
            self.assertTrue((self.profile / "extensions" / f"{ext}.xpi").is_file())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["daily", "s.xpi", "u.xpi"], "nothing outside the profile")
        self.assertEqual(stat.S_IMODE(self.profile.stat().st_mode) & 0o077, 0)
        lock = json.loads((self.profile / dp.LOCK).read_text())
        self.assertEqual(lock[dp.UBO], report["installed"][dp.UBO])

    def test_user_js_has_privacy_json_plus_extension_prefs_and_parses(self):
        dp.provision(self.profile, {dp.UBO: self.ubo})
        statements = proxy.parse_assignments((self.profile / "user.js").read_text())
        seen = {k: v for _, k, v in statements}
        for key, value in {**dp.load_privacy(), **dp.EXTENSION_PREFS}.items():
            self.assertEqual((seen[key], type(seen[key])), (value, type(value)), key)
        self.assertEqual(seen["extensions.autoDisableScopes"], 14, "only the profile scope is auto-enabled")
        self.assertNotIn("xpinstall.signatures.required", seen)
        self.assertFalse([k for k in seen if k.startswith("network.proxy.")], "Daily Driver sets no proxy")

    def test_user_lines_are_kept_and_block_is_replaced_not_duplicated(self):
        self.profile.mkdir()
        (self.profile / "user.js").write_text('user_pref("my.own", 1);\n')
        dp.provision(self.profile, {dp.UBO: self.ubo})
        dp.provision(self.profile, {dp.UBO: self.ubo})
        text = (self.profile / "user.js").read_text()
        self.assertEqual(text.count(dp.BEGIN), 1)
        self.assertEqual(text.count(dp.END), 1)
        self.assertTrue(text.startswith('user_pref("my.own", 1);'))

    def test_damaged_block_is_refused_and_nothing_changes(self):
        self.profile.mkdir()
        (self.profile / "user.js").write_text(dp.BEGIN + "\n")
        with self.assertRaises(dp.ProvisionError):
            dp.provision(self.profile, {dp.UBO: self.ubo})
        self.assertFalse((self.profile / "extensions").exists())

    def test_refuses_an_opsec_ephemeral_profile(self):
        self.profile.mkdir()
        (self.profile / dp.OPSEC_MARKER).write_text("x")
        with self.assertRaises(dp.ProvisionError):
            dp.provision(self.profile, {dp.UBO: self.ubo})
        self.assertFalse((self.profile / "user.js").exists())
        self.assertEqual(dp.OPSEC_MARKER, opsec.MARKER)

    def test_validation_rejects_bad_xpis_before_writing_anything(self):
        cases = {"wrong id": make_xpi(self.tmp / "w.xpi", "evil@x"),
                 "unsigned": make_xpi(self.tmp / "n.xpi", dp.UBO, signed=False),
                 "traversal": make_xpi(self.tmp / "t.xpi", dp.UBO, extra=("../escape.txt",)),
                 "absolute": make_xpi(self.tmp / "a.xpi", dp.UBO, extra=("/etc/x",))}
        (self.tmp / "g.xpi").write_bytes(b"not a zip" * 40)
        cases["not a zip"] = self.tmp / "g.xpi"
        for name, path in cases.items():
            with self.subTest(name):
                with self.assertRaises(dp.ProvisionError):
                    dp.provision(self.profile, {dp.UBO: path})
                self.assertFalse(self.profile.exists())
        with self.assertRaises(dp.ProvisionError):
            dp.provision(self.profile, {dp.UBO: self.ubo, "other@x": self.sb})
        self.assertFalse(self.profile.exists(), "a good XPI next to a bad one writes nothing")

    def test_changed_addon_needs_update(self):
        dp.provision(self.profile, {dp.UBO: self.ubo})
        newer = make_xpi(self.tmp / "u2.xpi", dp.UBO, extra=("new.txt",))
        with self.assertRaisesRegex(dp.ProvisionError, "changed"):
            dp.provision(self.profile, {dp.UBO: newer})
        dp.provision(self.profile, {dp.UBO: newer}, update=True)
        self.assertEqual(json.loads((self.profile / dp.LOCK).read_text())[dp.UBO], dp.validate_xpi(newer, dp.UBO, True))


class Wallet(Base):
    def setUp(self):
        super().setUp()
        self.wallet = HERE.parent / "dist" / "FireEdge-Wallet-Review.xpi"

    def test_unsigned_wallet_is_refused_by_default(self):
        with self.assertRaisesRegex(dp.ProvisionError, "unsigned"):
            dp.provision(self.profile, {dp.WALLET: self.wallet})
        self.assertFalse(self.profile.exists())

    def test_dev_flag_installs_it_and_loosens_signatures_in_that_profile_only(self):
        before = self.wallet.read_bytes()
        report = dp.provision(self.profile, {dp.WALLET: self.wallet, dp.UBO: self.ubo}, unsigned_wallet=True)
        self.assertTrue(report["unsigned_wallet"])
        seen = {k: v for _, k, v in proxy.parse_assignments((self.profile / "user.js").read_text())}
        self.assertIs(seen["xpinstall.signatures.required"], False)
        self.assertEqual(self.wallet.read_bytes(), before, "the review XPI is only read")
        self.assertEqual((self.profile / "extensions" / f"{dp.WALLET}.xpi").read_bytes(), before)

    def test_signature_pref_absent_without_the_wallet(self):
        self.assertNotIn("xpinstall.signatures.required", dp.daily_prefs(False))
        self.assertIs(dp.daily_prefs(True)["xpinstall.signatures.required"], False)


class Prefs(unittest.TestCase):
    def test_no_conflict_with_privacy_or_proxy_layers(self):
        merged = dp.daily_prefs(True)
        prefs = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        for key in set(merged) & set(prefs):
            self.assertEqual((merged[key], type(merged[key])), (prefs[key], type(prefs[key])), key)

    def test_conflicting_layer_is_an_error(self):
        saved = dict(dp.EXTENSION_PREFS)
        try:
            dp.EXTENSION_PREFS["beacon.enabled"] = True            # privacy.json says False
            with self.assertRaises(dp.ProvisionError):
                dp.daily_prefs()
        finally:
            dp.EXTENSION_PREFS.clear()
            dp.EXTENSION_PREFS.update(saved)


class Fetch(unittest.TestCase):
    class Resp(io.BytesIO):
        def __init__(self, data, url):
            super().__init__(data)
            self._url = url

        def geturl(self):
            return self._url

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def test_only_https_amo(self):
        for url in ("http://addons.mozilla.org/x.xpi", "https://evil.example/x.xpi", "https://addons.mozilla.org.evil.example/x",
                    "ftp://addons.mozilla.org/x", "file:///etc/passwd"):
            with self.assertRaises(dp.ProvisionError, msg=url):
                dp.fetch(url, opener=lambda *a, **k: self.fail("must not connect"))

    def test_final_url_and_size_are_checked(self):
        ok = "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"
        self.assertEqual(dp.fetch(ok, opener=lambda r, timeout: self.Resp(b"abc", "https://addons.cdn.mozilla.net/f.xpi")), b"abc")
        with self.assertRaises(dp.ProvisionError):
            dp.fetch(ok, opener=lambda r, timeout: self.Resp(b"abc", "https://evil.example/f.xpi"))
        with self.assertRaises(dp.ProvisionError):
            dp.fetch(ok, opener=lambda r, timeout: self.Resp(b"x" * (dp.MAX_XPI + 1), ok))

    def test_amo_urls_in_the_table_pass_the_guard(self):
        for ext in (dp.UBO, dp.SPONSORBLOCK):
            dp.fetch(dp.EXTENSIONS[ext]["amo"], opener=lambda r, timeout: self.Resp(b"x", r.full_url))


class ManagedStorageAndCli(Base):
    def test_managed_storage_file_shape(self):
        path = dp.emit_managed_storage(self.tmp / "out")
        doc = json.loads(path.read_text())
        self.assertEqual((path.name, doc["name"], doc["type"]), (f"{dp.UBO}.json", dp.UBO, "storage"))
        self.assertEqual(set(doc["data"]), {"toOverwrite", "userSettings"})
        with self.assertRaises(FileExistsError):
            dp.emit_managed_storage(self.tmp / "out")

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = dp.main(list(args))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_cli(self):
        code, out, _ = self.run_cli("--print-prefs")
        self.assertEqual(code, 0)
        self.assertIn(dp.BEGIN, out)
        self.assertFalse(self.profile.exists())
        code, out, err = self.run_cli("--profile", str(self.profile), "--ublock", str(self.ubo), "--sponsorblock", str(self.sb))
        self.assertEqual(code, 0, err)
        self.assertEqual(set(json.loads(out)["installed"]), {dp.UBO, dp.SPONSORBLOCK})
        self.assertEqual(self.run_cli("--profile", str(self.profile))[0], 2, "nothing to install")
        self.assertEqual(self.run_cli("--profile", str(self.profile), "--ublock", str(self.sb))[0], 2, "wrong id")

    def test_no_shell_and_no_network_outside_fetch(self):
        text = (HERE / "daily_profile.py").read_text()
        self.assertNotIn("shell=True", text)
        for word in ("import socket", "import requests", "http.client"):
            self.assertNotIn(word, text)
        self.assertEqual(text.count("urllib.request"), text.count("urllib.request"))
        self.assertEqual(len([ln for ln in text.splitlines() if ln.strip() == "import urllib.request"]), 1, "only inside fetch()")


if __name__ == "__main__":
    unittest.main()
