"""[NEW DRAFT] Pinned uBlock Origin: the exact policy shapes, the 3rdparty filter-list allowlist, the XPI verifier and the launcher wiring.
Synthetic XPIs and a throwaway pin only: no network, no real Firefox. The real pin's hash was checked against AMO and the real file by
scripts/ubo_live_check.py and scripts/fetch_pinned_ubo.py."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

import lockdown
import opsec_launcher as opsec
import ubo_pin

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import fetch_pinned_ubo  # noqa: E402

UBO = ubo_pin.UBO_ID
PERMS = ["<all_urls>", "alarms", "webRequest"]


def make_xpi(manifest_extra=None, sig=True, names=(), version="9.9.9", ext_id=UBO, perms=PERMS, min_version="128.0"):
    manifest = {"manifest_version": 2, "version": version, "permissions": list(perms),
                "browser_specific_settings": {"gecko": {"id": ext_id, "strict_min_version": min_version}}, **(manifest_extra or {})}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        if sig:
            z.writestr("META-INF/mozilla.rsa", b"sig")
        for name in names:
            z.writestr(name, b"x")
    return buffer.getvalue()


def pin_for(data, **over):
    pin = {"id": UBO, "version": "9.9.9", "amo_url": "https://addons.mozilla.org/x.xpi", "sha256": hashlib.sha256(data).hexdigest(),
           "size_bytes": len(data), "min_firefox_version": "128.0", "license": "GPL-3.0-only", "release_date": "2026-12-23",
           "manifest_version": 2, "expected_permissions": list(PERMS), "stage_name": UBO + ".xpi"}
    pin.update(over)
    return pin


def findings(doc, allow=True):
    return opsec._policy_doc_findings("t", doc, allow)


_DEFAULT = object()


def doc(entry=_DEFAULT, third=None, extra=None):
    settings = {"*": {"installation_mode": "blocked"}, UBO: dict(ubo_pin.UBO_ENTRY_STAGED) if entry is _DEFAULT else entry, **(extra or {})}
    out = {"ExtensionSettings": settings}
    if third is not None:
        out["3rdparty"] = third
    return out


def third(lists=None, **storage):
    body = dict(storage)
    if lists is not None:
        body["toOverwrite"] = {"filterLists": lists}
    return {"Extensions": {UBO: body}}


class RealPin(unittest.TestCase):
    def test_real_pin_is_populated_and_consistent(self):
        pin = ubo_pin.load_pin()
        self.assertEqual((pin["id"], pin["version"], pin["license"], pin["min_firefox_version"]), (UBO, "1.78.2", "GPL-3.0-only", "128.0"))
        self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(pin["amo_url"].startswith("https://addons.mozilla.org/"))
        self.assertEqual(pin["expected_permissions"], sorted(pin["expected_permissions"]))

    def test_unverified_or_malformed_hash_fails_closed(self):
        for bad in ("UNVERIFIED_OFFLINE", "", "abc", "G" * 64, "A" * 64, None, 5):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "p.json"
                path.write_text(json.dumps({"extensions": {UBO: pin_for(b"x", sha256=bad)}}))
                with self.assertRaises(ubo_pin.PinError, msg=repr(bad)):
                    ubo_pin.load_pin(path)

    def test_missing_unreadable_foreign_url_and_wrong_id_pins_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("missing.json", None), ("junk.json", "{not json"), ("empty.json", "{}"),
                               ("url.json", json.dumps({"extensions": {UBO: pin_for(b"x", amo_url="https://evil.example/x.xpi")}})),
                               ("id.json", json.dumps({"extensions": {UBO: pin_for(b"x", id="other@x")}})),
                               ("keys.json", json.dumps({"extensions": {UBO: {"id": UBO}}}))):
                path = Path(tmp) / name
                if body is not None:
                    path.write_text(body)
                with self.assertRaises(ubo_pin.PinError, msg=name):
                    ubo_pin.load_pin(path)


class Verifier(unittest.TestCase):
    def test_good_xpi_verifies(self):
        data = make_xpi()
        self.assertEqual(ubo_pin.verify_xpi_bytes(data, pin_for(data))["version"], "9.9.9")

    def bad(self, data, pin=None, text=None):
        with self.assertRaises(ubo_pin.PinError) as caught:
            ubo_pin.verify_xpi_bytes(data, pin or pin_for(data))
        if text:
            self.assertIn(text, str(caught.exception))

    def test_every_tamper_is_refused(self):
        good = make_xpi()
        self.bad(good + b"\0", pin_for(good), "sha256 mismatch")
        self.bad(make_xpi(), pin_for(good, size_bytes=1, sha256=hashlib.sha256(make_xpi()).hexdigest()), "size mismatch")
        self.bad(make_xpi(ext_id="evil@x.invalid"), text="manifest id")
        self.bad(make_xpi(version="9.9.8"), text="version")
        self.bad(make_xpi(perms=PERMS + ["nativeMessaging"]), text="permission delta")
        self.bad(make_xpi(perms=PERMS[:-1]), text="permission delta")
        self.bad(make_xpi(manifest_extra={"host_permissions": ["https://*/*"]}), text="permission delta")
        self.bad(make_xpi(manifest_extra={"optional_permissions": ["downloads"]}), text="permission delta")
        self.bad(make_xpi(manifest_extra={"manifest_version": 3}), text="manifest_version")
        self.bad(make_xpi(min_version="100.0"), text="strict_min_version")
        self.bad(make_xpi(sig=False), text="signature")
        self.bad(make_xpi(names=("../evil.js",)), text="escape")
        self.bad(make_xpi(names=("/abs.js",)), text="escape")
        self.bad(b"not a zip at all", pin_for(b"not a zip at all"), "not a readable XPI")


class PolicyGuard(unittest.TestCase):
    def test_wallet_only_default_refuses_ubo_in_any_shape(self):
        for entry in (ubo_pin.UBO_ENTRY_STAGED, ubo_pin.UBO_ENTRY_FORCED, {"installation_mode": "allowed"}):
            self.assertTrue(findings(doc(dict(entry)), allow=False), entry)

    def test_both_exact_shapes_pass_with_the_opt_in(self):
        self.assertEqual(findings(doc(dict(ubo_pin.UBO_ENTRY_STAGED))), [])
        self.assertEqual(findings(doc(dict(ubo_pin.UBO_ENTRY_FORCED))), [])

    def test_every_deviation_in_the_entry_is_refused(self):
        s, f = ubo_pin.UBO_ENTRY_STAGED, ubo_pin.UBO_ENTRY_FORCED
        for name, entry in {
            "extra install_url": {**s, "install_url": "https://addons.mozilla.org/x.xpi"},
            "force + install_url": {**f, "install_url": "https://evil.example/x.xpi"},
            "runtime_allowed_hosts": {**s, "runtime_allowed_hosts": ["*://*/*"]},
            "allowed_permissions": {**s, "allowed_permissions": ["nativeMessaging"]},
            "install_sources": {**s, "install_sources": ["*://*/*"]},
            "force without updates_disabled": {"installation_mode": "force_installed", "private_browsing": True},
            "updates_disabled as 1": {**f, "updates_disabled": 1},
            "updates_disabled false": {**f, "updates_disabled": False},
            "private_browsing as 1": {**s, "private_browsing": 1},
            "private_browsing missing": {"installation_mode": "allowed"},
            "normal_installed": {"installation_mode": "normal_installed", "private_browsing": True},
            "blocked": {"installation_mode": "blocked"},
            "empty": {}, "string": "allowed", "none": None, "list": [s],
        }.items():
            self.assertTrue(findings(doc(entry)), name)

    def test_other_third_party_ids_stay_refused_even_with_the_opt_in(self):
        for ext_id in ("sponsorBlocker@ajay.app", "evil@example.invalid", "{deadbeef-0000-0000-0000-000000000000}"):
            self.assertTrue(findings(doc(extra={ext_id: {"installation_mode": "force_installed", "install_url": "https://x/y.xpi"}})), ext_id)
        self.assertTrue(findings({"ExtensionSettings": {"*": {"installation_mode": "allowed"}, UBO: dict(ubo_pin.UBO_ENTRY_STAGED)}}))

    def test_3rdparty_is_refused_without_the_opt_in_and_with_other_shapes(self):
        stock = third(list(ubo_pin.STOCK_FILTER_LISTS))
        self.assertTrue(findings(doc(third=stock), allow=False))
        self.assertEqual(findings(doc(third=stock)), [])
        self.assertEqual(findings(doc(third=third(["easylist", "easyprivacy"]))), [])
        self.assertEqual(findings(doc(third={"Extensions": {UBO: dict(ubo_pin.UBO_MANAGED_STORAGE)}})), [], "the managed autoUpdate=\"false\" alone")
        self.assertEqual(findings(doc(third=third(["easylist"], userSettings=[["autoUpdate", "false"]]))), [])
        for name, bad in {
            "unknown token": third(["easylist", "my-custom-list"]),
            "url token": third(["https://evil.example/filters.txt"]),
            "duplicate token": third(["easylist", "easylist"]),
            "empty list": third([]),
            "not a list": {"Extensions": {UBO: {"toOverwrite": {"filterLists": "easylist"}}}},
            "non-string token": third(["easylist", 3]),
            "trustedSiteDirectives": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["easylist"], "trustedSiteDirectives": ["evil.example"]}}}},
            "custom filters": {"Extensions": {UBO: {"toOverwrite": {"filters": ["||x^$script"]}}}},
            "userSettings boolean": third(["easylist"], userSettings=[["autoUpdate", False]]),
            "userSettings true": third(["easylist"], userSettings=[["autoUpdate", "true"]]),
            "userSettings other key": third(["easylist"], userSettings=[["externalLists", "https://evil.example/l.txt"]]),
            "userSettings extra pair": third(["easylist"], userSettings=[["autoUpdate", "false"], ["suspendUntilListsAreLoaded", "false"]]),
            "userSettings dict": third(["easylist"], userSettings={"autoUpdate": "false"}),
            "advancedSettings": third(["easylist"], advancedSettings=[["x", 1]]),
            "externalLists": third(["easylist"], externalLists="https://evil.example/l.txt"),
            "second extension id": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["easylist"]}}, "evil@x.invalid": {"a": 1}}},
            "only another id": {"Extensions": {"evil@x.invalid": {"toOverwrite": {"filterLists": ["easylist"]}}}},
            "extra top-level key": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["easylist"]}}}, "Other": {}},
            "empty storage": {"Extensions": {UBO: {}}},
            "not a dict": {"Extensions": []},
        }.items():
            self.assertTrue(findings(doc(third=bad)), name)

    def test_3rdparty_without_uBO_in_the_policy_is_refused_even_when_opted_in(self):
        no_ubo = {"ExtensionSettings": {"*": {"installation_mode": "blocked"}}, "3rdparty": third(["easylist"])}
        self.assertTrue(findings(no_ubo))

    def test_the_default_blocked_entry_and_network_policies_are_still_enforced_with_the_opt_in(self):
        self.assertTrue(findings({"ExtensionSettings": {"*": {"installation_mode": "blocked", "x": 1}, UBO: dict(ubo_pin.UBO_ENTRY_STAGED)}}))
        self.assertTrue(findings({**doc(), "Proxy": {"Mode": "none"}}))
        self.assertTrue(findings({**doc(), "Preferences": {"network.proxy.type": {"Value": 0, "Status": "locked"}}}))


class StagedFolder(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.data = make_xpi()
        self.pin = pin_for(self.data)

    def test_the_exact_pinned_file_passes(self):
        (self.tmp / self.pin["stage_name"]).write_bytes(self.data)
        self.assertEqual(ubo_pin.staged_findings(self.tmp, self.pin), [])

    def test_wrong_name_extra_file_tampered_bytes_and_symlink_are_refused(self):
        (self.tmp / "other@x.xpi").write_bytes(self.data)
        self.assertTrue(ubo_pin.staged_findings(self.tmp, self.pin))
        (self.tmp / "other@x.xpi").unlink()
        (self.tmp / self.pin["stage_name"]).write_bytes(self.data + b"x")
        self.assertTrue(ubo_pin.staged_findings(self.tmp, self.pin))
        (self.tmp / self.pin["stage_name"]).unlink()
        if hasattr(os, "symlink"):
            real = self.tmp.parent / (self.tmp.name + "-real.xpi")
            real.write_bytes(self.data)
            os.symlink(real, self.tmp / self.pin["stage_name"])
            self.assertTrue(ubo_pin.staged_findings(self.tmp, self.pin))
            real.unlink()

    def test_install_check_allows_the_staged_file_only_with_the_opt_in(self):
        fake = self.tmp / "firefox"
        fake.write_text("#!/bin/sh\n")
        fake.chmod(0o755)
        folder = self.tmp / "distribution" / "extensions"
        folder.mkdir(parents=True)
        (folder / ubo_pin.load_pin()["stage_name"]).write_bytes(b"not the real xpi")
        without = opsec.policy_findings(str(fake), system_paths=())
        self.assertTrue(any("distribution add-ons present" in f for f in without), without)
        with_opt = opsec.policy_findings(str(fake), system_paths=(), allow_ubo=True)
        self.assertTrue(any("does not verify" in f for f in with_opt), with_opt)       # right name, wrong bytes: refused


class LauncherWiring(unittest.TestCase):
    def test_tor_refuses_with_ubo_and_default_prefs_keep_extensions_locked(self):
        with self.assertRaises(ValueError):
            opsec.build_prefs("tor", "127.0.0.1", 9150, with_ubo=True)
        plain = opsec.build_prefs("socks5", "127.0.0.1", 9)
        self.assertIs(plain["extensions.installDistroAddons"], False)
        self.assertEqual(plain["extensions.enabledScopes"], 0)
        self.assertIs(plain["privacy.resistFingerprinting"] is True or plain.get("privacy.fingerprintingProtection") is True, True)

    def test_with_ubo_changes_only_the_extension_prefs_and_keeps_every_leak_pin(self):
        for kind, host, port in (("socks5", "127.0.0.1", 9), ("vpn", "-", 0)):
            plain, withu = opsec.build_prefs(kind, host, port), opsec.build_prefs(kind, host, port, with_ubo=True)
            changed = {k for k in withu if withu[k] != plain.get(k)}
            self.assertEqual(changed, set(opsec.UBO_PREFS), kind)
            self.assertIs(withu["xpinstall.enabled"], False)
            self.assertIs(withu["extensions.update.enabled"], False)
            self.assertIs(withu["app.update.auto"] if "app.update.auto" in withu else False, False)

    def test_scan_allows_only_the_pinned_uBO_and_only_when_opted_in(self):
        profile = Path(tempfile.mkdtemp())
        (profile / "extensions").mkdir()
        (profile / "extensions" / (UBO + ".xpi")).write_bytes(b"x")
        (profile / "extensions.json").write_text(json.dumps({"addons": [{"id": UBO, "location": "app-profile"}]}))
        self.assertTrue(opsec.scan_profile_extensions(profile))
        self.assertEqual(opsec.scan_profile_extensions(profile, allow_ubo=True), [])
        (profile / "extensions.json").write_text(json.dumps({"addons": [{"id": UBO, "location": "app-profile"}, {"id": "evil@x", "location": "app-profile"}]}))
        self.assertTrue(opsec.scan_profile_extensions(profile, allow_ubo=True))
        (profile / "extensions" / "evil@x.xpi").write_bytes(b"x")
        self.assertTrue(opsec.scan_profile_extensions(profile, allow_ubo=True))

    def test_arti_mode_refuses_with_ubo_before_anything_starts(self):
        fake = Path(tempfile.mkdtemp()) / "firefox"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = opsec.main(["--network", "arti", "--with-ubo", "--no-splash", "--firefox", str(fake)])
        self.assertEqual(code, 2)
        self.assertIn("--with-ubo is not allowed with Tor/Arti", err.getvalue())

    def test_launch_without_the_staged_file_refuses(self):
        fake = Path(tempfile.mkdtemp()) / "firefox"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
        with self.assertRaises(ValueError) as caught:
            opsec.launch(str(fake), "socks5", "127.0.0.1", 9, with_ubo=True)
        self.assertIn("fetch_pinned_ubo.py", str(caught.exception))

    def test_installer_policy_with_ubo_passes_the_guard_only_with_the_opt_in(self):
        built = json.loads(lockdown.render(with_ubo=True))["policies"]
        self.assertEqual(built["ExtensionSettings"][UBO], ubo_pin.UBO_ENTRY_STAGED)
        self.assertEqual(built["3rdparty"], {"Extensions": {UBO: ubo_pin.UBO_MANAGED_STORAGE}})
        self.assertEqual(findings(built), [])
        self.assertTrue(findings(built, allow=False))
        self.assertNotIn(UBO, json.loads(lockdown.render())["policies"]["ExtensionSettings"])      # the default and Wallet Vault policy never carry uBO


class Stager(unittest.TestCase):
    def test_bad_file_writes_nothing_and_exits_1(self):
        tmp = Path(tempfile.mkdtemp())
        junk = tmp / "junk.xpi"
        junk.write_bytes(b"not an xpi")
        fake = tmp / "ff" / "firefox"
        fake.parent.mkdir()
        fake.write_text("x")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fetch_pinned_ubo.main(["--firefox", str(fake), "--xpi", str(junk), "--apply"]), 1)
        self.assertFalse((fake.parent / "distribution").exists())

    def test_downloads_only_from_amo_and_within_the_pinned_size(self):
        with self.assertRaises(ubo_pin.PinError):
            fetch_pinned_ubo.fetch("https://evil.example/x.xpi", 10)
        with self.assertRaises(ubo_pin.PinError):
            fetch_pinned_ubo.fetch("http://addons.mozilla.org/x.xpi", 10)

    def test_remove_is_the_kill_switch(self):
        tmp = Path(tempfile.mkdtemp())
        fake = tmp / "ff" / "firefox"
        fake.parent.mkdir()
        fake.write_text("x")
        staged = fake.parent / "distribution" / "extensions" / (UBO + ".xpi")
        staged.parent.mkdir(parents=True)
        staged.write_bytes(b"x")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fetch_pinned_ubo.main(["--firefox", str(fake), "--remove"]), 0)
        self.assertFalse(staged.exists())


if __name__ == "__main__":
    unittest.main()
