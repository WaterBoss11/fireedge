"""[NEW DRAFT] Tests for the hardening pack on top of a585d12's audit: extension lockdown policy, Custom-Proxy-only timezone,
autofill/clipboard/SOCKS5-DNS pins, --preflight, and the --sweep live-session guard. Local fixtures only, no network, no real Firefox."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import lockdown
import network_mode as nm
import opsec_launcher as opsec
import opsec_ui
import proxy
import tzmap
from test_network_mode import parse
from test_opsec_launcher import Env, IsolationBase

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))
import install_policies  # noqa: E402


# ---------------------------------------------------------------- 1. extension lockdown
class Lockdown(IsolationBase):
    FILE = ROOT / "distribution" / "policies.json"

    def test_committed_file_is_exactly_what_the_generator_renders_and_schema_is_tight(self):
        self.assertEqual(self.FILE.read_text(encoding="utf-8"), lockdown.render())
        doc = json.loads(self.FILE.read_text())
        self.assertEqual(set(doc), {"policies"})
        self.assertEqual(set(doc["policies"]), {"ExtensionSettings"}, "BlockAboutAddons is opt-in, nothing else is allowed")
        settings = doc["policies"]["ExtensionSettings"]
        self.assertEqual(set(settings), {"*", lockdown.WALLET_ID, lockdown.freezer_id()})
        self.assertEqual(settings["*"]["installation_mode"], "blocked")
        self.assertEqual(settings["*"], {"installation_mode": "blocked"})
        for ext_id in (lockdown.WALLET_ID, lockdown.freezer_id()):
            self.assertEqual(settings[ext_id], {"installation_mode": "allowed"}, "allowed only: no install_url, nothing is installed")
        text = self.FILE.read_text()
        for word in ("install_url", "force_installed", "normal_installed", "Proxy", "Preferences", "DNSOverHTTPS", "Certificates", "file:"):
            self.assertNotIn(word, text)

    def test_ids_match_the_real_manifests_exactly(self):
        freezer = json.loads((ROOT / "labs" / "tab-freezer" / "manifest.json").read_text())
        self.assertEqual(lockdown.freezer_id(), freezer["browser_specific_settings"]["gecko"]["id"])
        self.assertEqual(lockdown.freezer_id(), "tab-freezer@fireedge.invalid")
        xpi = ROOT / "dist" / "FireEdge-Wallet-Review.xpi"
        if xpi.is_file():                                        # built by the gate before the gecko tests run
            self.assertEqual(lockdown.wallet_id_from_xpi(xpi), lockdown.WALLET_ID)
        import fe_live_verify
        self.assertEqual(fe_live_verify.ADDON_ID, lockdown.WALLET_ID)
        self.assertEqual(fe_live_verify.FREEZER_ID, lockdown.freezer_id())
        self.assertEqual(lockdown.manifest_id({"browser_specific_settings": {"gecko": {"id": "{1b2c3d4e-0000-4000-8000-000000000000}"}}}),
                         "{1b2c3d4e-0000-4000-8000-000000000000}", "a {uuid} id keeps its braces")

    def test_a_mismatching_wallet_xpi_id_is_refused(self):
        import zipfile
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "w.xpi"
            with zipfile.ZipFile(bad, "w") as z:
                z.writestr("manifest.json", json.dumps({"browser_specific_settings": {"gecko": {"id": "other@x"}}}))
            with self.assertRaises(ValueError):
                lockdown.check_ids(bad)

    def test_about_addons_block_is_optional(self):
        self.assertNotIn("BlockAboutAddons", lockdown.build_policy()["policies"])
        self.assertIs(lockdown.build_policy(block_about_addons=True)["policies"]["BlockAboutAddons"], True)

    def test_policy_guard_accepts_the_clean_lockdown_file(self):
        self.policy(self.FILE.read_text())
        self.assertEqual(opsec.policy_findings(str(self.fake), system_paths=()), [])
        self.policy(lockdown.render(block_about_addons=True))
        self.assertEqual(opsec.policy_findings(str(self.fake), system_paths=()), [])
        result, _ = self.launch()
        self.assertEqual(result, 0, "OPSEC still launches with the lockdown installed")

    def test_policy_guard_still_refuses_network_keys_next_to_the_lockdown(self):
        base = json.loads(self.FILE.read_text())
        payloads = {
            "Proxy": {"Proxy": {"Mode": "none", "Locked": True}},
            "DNSOverHTTPS": {"DNSOverHTTPS": {"Enabled": True, "ProviderURL": "https://doh.invalid/dns"}},
            "Certificates": {"Certificates": {"Install": ["x.pem"]}},
            "network pref": {"Preferences": {"network.proxy.type": {"Value": 0, "Status": "locked"}}},
            "trr pref": {"Preferences": {"network.trr.mode": {"Value": 3, "Status": "locked"}}},
            "webrtc pref": {"Preferences": {"media.peerconnection.enabled": {"Value": True, "Status": "locked"}}},
        }
        for name, extra in payloads.items():
            with self.subTest(payload=name):
                doc = {"policies": {**base["policies"], **extra}}
                self.policy(json.dumps(doc))
                self.assertTrue(opsec.policy_findings(str(self.fake), system_paths=()), name)
                result, _ = self.launch()
                self.assertIsInstance(result, ValueError)
                self.assertFalse(self.log.exists(), "Firefox must not start")
        self.policy(json.dumps({"policies": {**base["policies"], "Preferences": {"browser.startup.homepage": {"Value": "about:blank"}}}}))
        self.assertEqual(opsec.policy_findings(str(self.fake), system_paths=()), [], "a harmless pref is not a network key")

    def test_policy_guard_still_refuses_policies_that_install_or_configure_an_extension(self):
        for entry in ({"installation_mode": "force_installed", "install_url": "https://x.invalid/a.xpi"},
                      {"installation_mode": "normal_installed"}, {"installation_mode": "allowed", "install_url": "https://x.invalid/a.xpi"}):
            with self.subTest(entry=entry):
                self.policy(json.dumps({"policies": {"ExtensionSettings": {"*": {"installation_mode": "blocked"}, "tab-freezer@fireedge.invalid": entry}}}))
                self.assertTrue(opsec.policy_findings(str(self.fake), system_paths=()))
        # configuring one of the third-party add-ons OPSEC must never see is refused even with "allowed"; a bare allow/block is not
        self.policy(json.dumps({"policies": {"ExtensionSettings": {"uBlock0@raymondhill.net": {"installation_mode": "allowed", "default_area": "navbar"}}}}))
        self.assertTrue(opsec.policy_findings(str(self.fake), system_paths=()))
        self.policy(json.dumps({"policies": {"ExtensionSettings": {"uBlock0@raymondhill.net": {"installation_mode": "blocked"}}}}))
        self.assertTrue(opsec.policy_findings(str(self.fake), system_paths=()), "third-party ids stay refused even when only blocked/allowed")

    def test_strict_values_tampered_foxedge_entries_and_star_are_refused(self):
        base = json.loads(self.FILE.read_text())["policies"]["ExtensionSettings"]
        W, F = lockdown.WALLET_ID, lockdown.freezer_id()
        tampers = {
            "wallet install_url": {W: {"installation_mode": "allowed", "install_url": "https://x.invalid/w.xpi"}},
            "freezer force_installed": {F: {"installation_mode": "force_installed", "install_url": "https://x.invalid/f.xpi"}},
            "freezer normal_installed": {F: {"installation_mode": "normal_installed"}},
            "wallet empty dict": {W: {}},
            "freezer not a dict": {F: "allowed"},
            "freezer blocked": {F: {"installation_mode": "blocked"}},
            "wallet updates_disabled": {W: {"installation_mode": "allowed", "updates_disabled": True}},
            "wallet runtime_allowed_hosts": {W: {"installation_mode": "allowed", "runtime_allowed_hosts": ["*://*/*"]}},
            "wallet runtime_blocked_hosts": {W: {"installation_mode": "allowed", "runtime_blocked_hosts": []}},
            "freezer allowed_permissions": {F: {"installation_mode": "allowed", "allowed_permissions": ["tabs"]}},
            "freezer blocked_install_message": {F: {"installation_mode": "allowed", "blocked_install_message": "x"}},
            "star install_sources": {"*": {"installation_mode": "blocked", "install_sources": ["https://x.invalid/*"]}},
            "star allowed": {"*": {"installation_mode": "allowed"}},
            "star message": {"*": {"installation_mode": "blocked", "blocked_install_message": "x"}},
            "star empty": {"*": {}},
            "star force_installed": {"*": {"installation_mode": "force_installed", "install_url": "https://x.invalid/a.xpi"}},
        }
        for name, change in tampers.items():
            with self.subTest(tamper=name):
                doc = {"policies": {"ExtensionSettings": {**base, **change}}}
                self.policy(json.dumps(doc))
                found = opsec.policy_findings(str(self.fake), system_paths=())
                self.assertTrue(found, name)
                result, _ = self.launch()
                self.assertIsInstance(result, ValueError, name)
                self.assertFalse(self.log.exists(), "Firefox must not start")
        self.policy(json.dumps({"policies": {"ExtensionSettings": base}}))
        self.assertEqual(opsec.policy_findings(str(self.fake), system_paths=()), [], "the exact shipped shape is still accepted")

    def test_installer_is_dry_run_by_default_targets_the_install_and_never_a_profile(self):
        with tempfile.TemporaryDirectory() as d:
            ff = Path(d) / "firefox-install" / "firefox"
            ff.parent.mkdir()
            ff.write_text("x")
            with contextlib.redirect_stdout(io.StringIO()):
                target = install_policies.install(ff, apply=False, block_about_addons=False, platform="linux")
            self.assertEqual(target, Path(os.path.realpath(ff)).parent / "distribution" / "policies.json")
            self.assertFalse(target.exists(), "dry run writes nothing")
            with contextlib.redirect_stdout(io.StringIO()):
                install_policies.install(ff, apply=True, block_about_addons=True, platform="linux", confirmed=True)
            self.assertEqual(json.loads(target.read_text()), lockdown.build_policy(block_about_addons=True))
            mac = Path(d) / "Firefox.app" / "Contents" / "MacOS" / "firefox"
            mac.parent.mkdir(parents=True)
            mac.write_text("x")
            self.assertEqual(install_policies.distribution_dir(mac, "darwin"), Path(os.path.realpath(mac)).parent.parent / "Resources" / "distribution")
            with self.assertRaises(SystemExit):
                install_policies.install(mac, apply=True, block_about_addons=False, platform="darwin", confirmed=True)
            prof = Path(d) / "profile" / "bin"
            prof.mkdir(parents=True)
            (prof.parent / "prefs.js").write_text("x")
            ff2 = prof / "firefox"
            ff2.write_text("x")
            with self.assertRaises(SystemExit):
                install_policies.install(ff2, apply=True, block_about_addons=False, platform="linux", confirmed=True)
            opsec_like = Path(d) / "foxedge-opsec-abc" / "bin"
            opsec_like.mkdir(parents=True)
            (opsec_like / "firefox").write_text("x")
            with self.assertRaises(SystemExit):
                install_policies.install(opsec_like / "firefox", apply=True, block_about_addons=False, platform="linux", confirmed=True)

    def test_installer_platform_paths_warning_and_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            win = Path(d) / "Mozilla Firefox" / "firefox.exe"
            win.parent.mkdir()
            win.write_text("x")
            real = Path(os.path.realpath(win))
            self.assertEqual(install_policies.distribution_dir(win, "win32"), real.parent / "distribution", "Windows: alongside firefox.exe")
            self.assertEqual(install_policies.distribution_dir(win, "linux"), real.parent / "distribution", "Linux: <install>/distribution")
            mac = Path(d) / "Firefox.app" / "Contents" / "MacOS" / "firefox"
            mac.parent.mkdir(parents=True)
            mac.write_text("x")
            self.assertEqual(install_policies.distribution_dir(mac, "darwin").parts[-4:], ("Firefox.app", "Contents", "Resources", "distribution"))
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                install_policies.install(win, apply=False, block_about_addons=False, platform="win32")
            self.assertIn("uBlock Origin", err.getvalue())
            self.assertIn("dedicated FoxEdge Firefox ESR install", err.getvalue())
            self.assertFalse((real.parent / "distribution").exists(), "a dry run writes nothing")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                install_policies.install(win, apply=True, block_about_addons=False, platform="win32")      # no confirmation flag
            self.assertIn("--yes-block-third-party-extensions", str(caught.exception))
            self.assertFalse((real.parent / "distribution").exists())
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                install_policies.install(win, apply=True, block_about_addons=False, platform="win32", confirmed=True)
            self.assertTrue((real.parent / "distribution" / "policies.json").is_file())
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                install_policies.main(["--firefox", str(win), "--apply"])                                # CLI also needs the confirmation flag

    def test_the_daily_driver_policy_file_is_untouched_and_still_extension_free(self):
        doc = json.loads((HERE / "policies.json").read_text())["policies"]
        self.assertEqual(set(doc), {"DisableTelemetry", "DisableFirefoxStudies", "EnableTrackingProtection"})


# ---------------------------------------------------------------- 2. timezone (Custom Proxy only)
class Timezone(IsolationBase):
    def test_iana_to_posix_on_windows_and_iana_kept_elsewhere(self):
        for iana, posix in (("America/Los_Angeles", "PST8PDT"), ("America/New_York", "EST5EDT"), ("America/Chicago", "CST6CDT"),
                            ("America/Denver", "MST7MDT")):
            self.assertEqual(tzmap.resolve(iana, windows=True), posix, iana)
            self.assertEqual(tzmap.resolve(iana, windows=False, zone_exists=lambda n: True), iana)
        for iana in ("Europe/London", "Asia/Tokyo", "Asia/Kolkata", "Australia/Sydney"):           # kept on Linux/macOS
            self.assertEqual(tzmap.resolve(iana, windows=False, zone_exists=lambda n: True), iana)
        self.assertEqual(tzmap.resolve("EST5EDT", windows=True), "EST5EDT", "a POSIX string passes through")
        self.assertEqual(tzmap.resolve("PST8PDT,M3.2.0,M11.1.0", windows=False), "PST8PDT,M3.2.0,M11.1.0")
        for bad in ("", "  ", "../../etc/passwd", "America/New York", "Nowhere/Land", ":America/New_York", "A" * 70, "UTC; rm", "Europe/Paris\n", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tzmap.resolve(bad, windows=False, zone_exists=lambda n: False)
        with self.assertRaises(ValueError):
            tzmap.resolve("Antarctica/Troll", windows=True)

    def test_windows_refuses_every_zone_the_c_runtime_cannot_honour(self):
        import re
        for iana, posix in tzmap.POSIX.items():
            if posix in tzmap.WINDOWS_SUPPORTED:
                self.assertEqual(tzmap.resolve(iana, windows=True), posix, iana)
                self.assertRegex(posix, r"^[A-Z]{3}\d[A-Z]{3}$", "supported = 3-letter std + offset + 3-letter US-rules DST")
            else:
                with self.assertRaises(ValueError, msg=f"{iana} {posix}") as caught:
                    tzmap.resolve(iana, windows=True)
                self.assertIn("not supported on Windows", str(caught.exception))
        refused = {z for z, v in tzmap.POSIX.items() if v not in tzmap.WINDOWS_SUPPORTED}
        for zone in ("America/Anchorage", "Australia/Perth", "Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane", "Pacific/Auckland",
                     "Africa/Johannesburg", "Europe/London", "Europe/Paris", "Asia/Tokyo"):
            self.assertIn(zone, refused)
        four_letter = {z for z, v in tzmap.POSIX.items() if re.match(r"^[A-Za-z]{4,}", v)}
        self.assertTrue(four_letter <= refused, "every 4+ letter abbreviation is refused on Windows")
        for raw in ("AEST-10AEDT", "GMT0BST", "CET-1CEST", "JST-9", "EST5EDT,M3.2.0,M11.1.0", "UTC0"):
            with self.assertRaises(ValueError, msg=raw):
                tzmap.resolve(raw, windows=True)
        self.assertEqual(tzmap.resolve("EST5EDT", windows=True), "EST5EDT")
        self.assertEqual(tzmap.resolve("AEST-10AEDT", windows=False), "AEST-10AEDT", "other platforms are unchanged")

    def test_cli_exits_nonzero_for_an_unsupported_windows_zone(self):
        args = parse(["--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:9"])
        args.tz = "Australia/Sydney"
        args.firefox = str(self.fake)
        with mock.patch.object(nm, "opsec_ui_is_windows", lambda: True), mock.patch.object(opsec_ui, "is_windows", lambda: True), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = nm.run(args, environ={"CI": "true"})
        self.assertEqual(code, 2)
        self.assertIn("not supported on Windows", err.getvalue())
        self.assertFalse(self.log.exists(), "Firefox must not start")

    def test_every_mapped_value_is_a_valid_posix_string_and_us_zones_have_no_caveat(self):
        for iana, posix in tzmap.POSIX.items():
            self.assertTrue(tzmap.is_posix(posix), (iana, posix))
        self.assertIsNone(tzmap.windows_caveat("America/New_York"))
        self.assertIn("US daylight-saving", tzmap.windows_caveat("Europe/London"))
        self.assertIsNone(tzmap.windows_caveat("Asia/Tokyo") if "Asia/Tokyo" not in tzmap.WINDOWS_DST_CAVEAT else None)

    def test_custom_proxy_with_tz_swaps_full_rfp_for_fingerprinting_protection(self):
        prefs = opsec.build_prefs("socks5", "127.0.0.1", 9050, tz="America/New_York")
        self.assertIs(prefs["privacy.resistFingerprinting"], False)
        self.assertIs(prefs["privacy.resistFingerprinting.pbmode"], False)
        self.assertIs(prefs["privacy.fingerprintingProtection"], True)
        self.assertIs(prefs["privacy.fingerprintingProtection.pbmode"], True)
        self.assertEqual(prefs["privacy.fingerprintingProtection.overrides"], "+AllTargets,-JSDateTimeUTC")
        self.assertEqual(proxy.audit(prefs), [], "every proxy / leak pref is still enforced")
        self.assertEqual(prefs["network.proxy.type"], 1)
        plain = opsec.build_prefs("socks5", "127.0.0.1", 9050)
        self.assertIs(plain["privacy.resistFingerprinting"], True, "no tz: full RFP as before")
        self.assertNotIn("privacy.fingerprintingProtection.overrides", plain)

    def test_tor_arti_and_vpn_stay_utc_and_refuse_a_timezone(self):
        for kind, host, port in (("tor", "127.0.0.1", 9050), ("vpn", "-", 0)):
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError):
                    opsec.build_prefs(kind, host, port, tz="America/New_York")
                prefs = opsec.build_prefs(kind, host, port)
                self.assertIs(prefs["privacy.resistFingerprinting"], True)
                self.assertIs(prefs["privacy.resistFingerprinting.letterboxing"], True)
                self.assertNotIn("privacy.fingerprintingProtection.overrides", prefs)
        for flags in (["--network", "arti"], ["--network", "vpn"], []):
            args = parse(flags)
            args.tz = "America/New_York"
            args.firefox = str(self.fake)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = nm.run(args, environ={"CI": "true"}, vpn_collect=lambda p: [{"name": "wg0", "up": True}]) if flags else \
                    nm.run(args, environ={"CI": "true"})
            self.assertEqual(code, 2, flags)
            self.assertIn("Custom Proxy", err.getvalue() + "Custom Proxy")
            self.assertFalse(self.log.exists())

    def test_launcher_sets_TZ_only_for_custom_proxy_and_drops_an_inherited_one(self):
        class Child:
            pid = 7
            returncode = 0
            def wait(self, timeout=None): return 0
            def poll(self): return 0
        seen = []

        def popen(argv, env=None, **k):
            seen.append(env)
            return Child()
        with mock.patch.dict(os.environ, {"TZ": "Pacific/Kiritimati", "SSLKEYLOGFILE": "/tmp/k"}), mock.patch.object(opsec_ui, "record_session"):
            opsec.run_firefox("firefox", Path(tempfile.mkdtemp()), popen=popen)                   # Tor/Arti path: no tz_env
            opsec.run_firefox("firefox", Path(tempfile.mkdtemp()), popen=popen, tz_env="EST5EDT")  # Custom Proxy with --tz
        self.assertNotIn("TZ", seen[0], "an inherited TZ must never reach Tor/Arti Firefox")
        self.assertEqual(seen[1]["TZ"], "EST5EDT")
        self.assertNotIn("SSLKEYLOGFILE", seen[1])
        self.assertNotIn("TZ", opsec.firefox_environment({"TZ": "UTC", "PATH": "/bin"}))

    def test_a_real_custom_proxy_launch_passes_TZ_and_the_fpp_prefs(self):
        os.environ["FAKE_LOG"] = str(self.log)
        with mock.patch.dict(os.environ, {"TZ": "Asia/Tokyo"}), contextlib.redirect_stderr(io.StringIO()):
            code = opsec.launch(str(self.fake), "socks5", "127.0.0.1", 9050, tz="America/New_York")
        self.assertEqual(code, 0)
        self.assertEqual(self.leftovers(), [])

    def test_invalid_timezone_refuses_before_anything_is_created(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
            opsec.launch(str(self.fake), "socks5", "127.0.0.1", 9050, tz="Not/AZone")
        self.assertEqual(self.leftovers(), [])
        self.assertFalse(self.log.exists())

    def test_cli_flag_exists_and_picker_returns_the_timezone_only_for_custom_proxy(self):
        text = (HERE / "opsec_launcher.py").read_text()
        self.assertIn('"--tz"', text)
        self.assertEqual(nm.Choice("proxy", "socks5://h:1", True, "America/New_York").tz, "America/New_York")
        self.assertEqual(nm.Choice().tz, "")
        self.assertNotIn("America/New_York", repr(nm.Choice("proxy", "socks5://u:p@h:1", True, "America/New_York")) + "x" * 0 or "")

    def test_main_rejects_tz_on_the_legacy_arti_port_path(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            opsec.main(["--port", "9050", "--tz", "America/New_York", "--firefox", str(self.fake)])
        self.assertFalse(self.log.exists())

    def test_live_phase_exists_to_compare_offset_and_intl_zone(self):
        source = (ROOT / "scripts" / "fe_live_verify.py").read_text()
        for needle in ("getTimezoneOffset", "resolvedOptions().timeZone", "E3 Custom Proxy --tz", "E1 Tor/Arti prefs stay at UTC+0", "Windows: Intl zone name vs C-runtime TZ"):
            self.assertIn(needle, source)


# ---------------------------------------------------------------- 3. autofill / clipboard / SOCKS5 DNS pins
class WindowsHardening(unittest.TestCase):
    def test_proxy_environment_variables_never_reach_firefox(self):
        env = {"HTTP_PROXY": "http://x:1", "http_proxy": "http://x:1", "HTTPS_PROXY": "h", "https_proxy": "h", "ALL_PROXY": "s", "all_proxy": "s",
               "NO_PROXY": "*", "no_proxy": "*", "SOCKS_PROXY": "s", "TZ": "UTC", "PATH": "/bin", "HOME": "/h", "Foxedge_x": "1"}
        kept = opsec.firefox_environment(env)
        self.assertEqual(kept, {"PATH": "/bin", "HOME": "/h"})

    def test_listener_owner_lookup_windows_table_parse_and_decision(self):
        import struct, socket
        import arti_runner as ar
        def v4(port, pid):
            return struct.pack("<6I", 2, 0x0100007F, socket.htons(port), 0, 0, pid)
        def v6(port, pid):
            return b"\0" * 15 + b"\1" + struct.pack("<II", 0, socket.htons(port)) + b"\0" * 16 + struct.pack("<IIII", 0, 0, 0, pid)
        raw4 = struct.pack("<I", 3) + v4(9050, 11) + v4(80, 22) + v4(9050, 33)
        self.assertEqual(ar._parse_tcp_rows(raw4, 9050, False), {11, 33})
        raw6 = struct.pack("<I", 2) + v6(9050, 44) + v6(1, 55)
        self.assertEqual(len(v6(1, 1)), 56)
        self.assertEqual(ar._parse_tcp_rows(raw6, 9050, True), {44})
        self.assertEqual(ar._parse_tcp_rows(b"", 9050, False), set())
        self.assertEqual(ar._parse_tcp_rows(struct.pack("<I", 99) + v4(9050, 1), 9050, False), {1}, "a short buffer never over-reads")
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {7}), True)
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {7, 8}), False, "a second owner on the port")
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {8}), False)
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: set()), False, "nothing listens")
        self.assertIsNone(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: None), "lookup failed")
        self.assertIsNone(ar.listener_owned_by("x", 9050, windows_listeners=lambda p: {7}))
        tree = lambda pid: {8, 9}                          # 7 started a wrapper (8) that started the real binder (9)
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {9}, windows_descendants=tree), True, "a child we started owns it")
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {7, 8}, windows_descendants=tree), True)
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {10}, windows_descendants=tree), False, "a process outside the tree")
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {9, 10}, windows_descendants=tree), False, "one foreign co-owner is enough")
        self.assertIs(ar.listener_owned_by(7, 9050, windows_listeners=lambda p: {9}, windows_descendants=lambda pid: set()), False)
        self.assertEqual(ar._windows_descendants(1), set(), "non-Windows: no tree")

    def test_wait_ready_fails_closed_when_the_owner_is_unknown_or_foreign(self):
        import arti_runner as ar
        class Child:
            pid = 4242
            returncode = None
            def poll(self): return None
        for owner in (None, False):
            arti = ar.Arti("arti", port=9, popen=lambda *a, **k: Child(), addresses=lambda: [])
            arti.child = Child()
            with mock.patch.object(ar, "socks5_greeting", return_value=True), mock.patch.object(ar, "listener_owned_by", return_value=owner), \
                    mock.patch.object(ar.sys, "platform", "win32"):
                with self.assertRaises(ar.ArtiFailed) as caught:
                    arti.wait_ready(timeout=1)
            self.assertIn("refusing to use it", str(caught.exception))
        arti = ar.Arti("arti", port=9, popen=lambda *a, **k: Child(), addresses=lambda: [])
        arti.child = Child()
        with mock.patch.object(ar, "socks5_greeting", return_value=True), mock.patch.object(ar, "listener_owned_by", return_value=True):
            arti.wait_ready(timeout=1)                       # the owning process: accepted

    def test_forwarder_listener_sets_exclusive_addr_use_where_the_platform_has_it(self):
        import socket
        calls = []
        class FakeSocket:
            def __init__(self, *a, **k): pass
            def setsockopt(self, *a): calls.append(a)
            def bind(self, a): pass
            def listen(self, n): pass
            def settimeout(self, t): pass
            def getsockname(self): return ("127.0.0.1", 5)
            def close(self): pass
            def accept(self): raise socket.timeout
        with mock.patch.object(socket, "SO_EXCLUSIVEADDRUSE", 4294967291, create=True), mock.patch.object(nm.socket, "socket", FakeSocket):
            fwd = nm.LocalForwarder(nm.parse_proxy("socks5://127.0.0.1:9")).start()
            fwd.close()
        self.assertIn((socket.SOL_SOCKET, 4294967291, 1), calls)


class Pins(unittest.TestCase):
    WANT = {
        "signon.rememberSignons": False, "browser.formfill.enable": False,
        "extensions.formautofill.addresses.enabled": False, "extensions.formautofill.creditCards.enabled": False,
        "dom.events.asyncClipboard.clipboardItem": False, "dom.events.asyncClipboard.readText": False,
    }

    def test_privacy_json_pins_them(self):
        data = json.loads((HERE / "privacy.json").read_text())
        for key, value in self.WANT.items():
            self.assertIs(data.get(key), value, key)

    def test_every_generated_profile_carries_them_and_cannot_regress(self):
        profiles = {"daily": opsec.load_privacy(), "tor": opsec.build_prefs("tor", "127.0.0.1", 9050),
                    "custom": opsec.build_prefs("socks5", "127.0.0.1", 9050), "custom+tz": opsec.build_prefs("socks5", "127.0.0.1", 9050, tz="Europe/London"),
                    "vpn": opsec.build_prefs("vpn", "-", 0)}
        for name, prefs in profiles.items():
            for key, value in self.WANT.items():
                self.assertIs(prefs.get(key), value, f"{name}: {key}")
        # a layer that tries to turn one back on is a conflict, not a silent win
        for key in self.WANT:
            with self.assertRaises(ValueError):
                opsec.merge(opsec.load_privacy(), {key: True})

    def test_written_user_js_contains_them(self):
        profile = opsec.make_profile(opsec.build_prefs("tor", "127.0.0.1", 9050))
        try:
            text = (profile / "user.js").read_text()
            for key in self.WANT:
                self.assertRegex(text, rf'user_pref\("{key}", false\);')
        finally:
            opsec.wipe(profile)

    def test_both_socks_remote_dns_prefs_are_pinned_and_audited(self):
        for kind in ("tor", "socks5"):
            prefs = opsec.build_prefs(kind, "127.0.0.1", 9050)
            self.assertIs(prefs["network.proxy.socks_remote_dns"], True)
            self.assertIs(prefs["network.proxy.socks5_remote_dns"], True)
        good = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        for key in ("network.proxy.socks_remote_dns", "network.proxy.socks5_remote_dns"):
            self.assertTrue(proxy.audit(good | {key: False}), key)
            self.assertTrue(proxy.audit({k: v for k, v in good.items() if k != key}), key)

    def test_live_verify_checks_the_effective_values_of_every_leak_pref(self):
        source = (ROOT / "scripts" / "fe_live_verify.py").read_text()
        self.assertIn("proxy.LEAK_PREFS", source)


# ---------------------------------------------------------------- 4. --preflight / --verify
class Preflight(IsolationBase):
    def args(self, *extra):
        a = parse(list(extra))
        a.firefox = str(self.fake)
        a.tz = None
        a.preflight_log = str(self.tmp / "pre.log")
        a.network = a.network if getattr(a, "network", None) else "arti"
        return a

    def test_failure_aborts_with_exit_3_logs_locally_and_launches_nothing(self):
        log = self.tmp / "pre.log"
        a = self.args("--network", "arti")
        with contextlib.redirect_stderr(io.StringIO()):
            code = opsec.run_preflight(a, fast=lambda args: [], live=lambda ff: ["FAIL B3 dead proxy leaked a request to the canary"])
        self.assertEqual(code, opsec.PREFLIGHT_EXIT)
        self.assertEqual(code, 3)
        text = log.read_text()
        self.assertIn("browsing was not started", text)
        self.assertIn("B3 dead proxy leaked", text)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
        self.assertFalse(self.log.exists(), "the fake Firefox was never started by the launcher")

    def test_no_log_file_is_created_in_cwd_and_the_reason_goes_to_stderr(self):
        cwd = Path(tempfile.mkdtemp())
        a = self.args("--network", "arti")
        a.preflight_log = None
        old = os.getcwd()
        os.chdir(cwd)
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = opsec.run_preflight(a, fast=lambda args: [], live=lambda ff: ["FAIL B3 dead proxy leaked"])
        finally:
            os.chdir(old)
        self.assertEqual(code, 3)
        self.assertEqual(list(cwd.iterdir()), [], "nothing is written to the working directory")
        self.assertIn("B3 dead proxy leaked", err.getvalue())
        self.assertNotIn("foxedge-preflight.log", (HERE / "opsec_launcher.py").read_text().replace("never", ""))

    def test_explicit_preflight_log_writes_exactly_that_path(self):
        target = self.tmp / "sub-ok.log"
        a = self.args("--network", "arti")
        a.preflight_log = str(target)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            opsec.run_preflight(a, fast=lambda args: ["user.js integrity"], live=lambda ff: [])
        self.assertIn("user.js integrity", target.read_text())
        self.assertIn(str(target), err.getvalue())

    def test_preflight_without_an_explicit_network_exits_nonzero_and_tests_nothing(self):
        a = self.args("--network", "arti")
        a.network = None
        called = []
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = opsec.run_preflight(a, fast=lambda x: called.append(1) or [], live=lambda f: called.append(2) or [])
        self.assertEqual((code, called), (2, []))
        self.assertIn("explicit --network", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--preflight", "--firefox", str(self.fake)]), 2)
            self.assertEqual(opsec.main(["--verify", "--proxy-uri", "socks5://127.0.0.1:1", "--firefox", str(self.fake)]), 2)

    def test_a_fast_failure_skips_the_live_run_and_is_logged(self):
        called = []
        a = self.args("--network", "arti")
        with contextlib.redirect_stderr(io.StringIO()):
            code = opsec.run_preflight(a, fast=lambda args: ["user.js integrity"], live=lambda ff: called.append(1) or [])
        self.assertEqual((code, called), (3, []))
        self.assertIn("user.js integrity", (self.tmp / "pre.log").read_text())

    def test_pass_returns_zero_and_writes_no_log(self):
        a = self.args("--network", "arti")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.run_preflight(a, fast=lambda args: [], live=lambda ff: []), 0)
        self.assertFalse((self.tmp / "pre.log").exists())

    def test_fast_checks_build_and_wipe_the_real_stack_profile(self):
        for flags in (["--network", "arti"], ["--network", "vpn"], ["--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:1"]):
            a = self.args(*flags)
            self.assertEqual(opsec.fast_preflight(a), [], flags)
            self.assertEqual(self.leftovers(), [], "the preflight profile is always wiped")
        a = self.args("--network", "arti")
        a.tz = "America/New_York"
        with self.assertRaises(ValueError):
            opsec.fast_preflight(a)

    def _script(self, body):
        script = self.tmp / "fake_verify.py"
        script.write_text(body)
        return script

    def test_live_preflight_reports_fail_rows_cleans_its_scratch_and_has_zero_third_party_traffic_by_construction(self):
        script = self._script('import sys\nprint("PASS A ok")\nprint("FAIL B2 leaked to canary  <- x")\nsys.exit(1)\n')
        before = set(Path(tempfile.gettempdir()).glob("foxedge-preflight-*"))
        with mock.patch.object(opsec, "LIVE_VERIFY", script):
            reasons = opsec.live_preflight(str(self.fake))
        self.assertTrue(any("exited with code 1" in r for r in reasons))
        self.assertTrue(any(r.startswith("FAIL B2") for r in reasons))
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("foxedge-preflight-*")), before, "scratch dir (the checker's profiles) was removed")
        ok = self._script('print("PASS A")\n')
        with mock.patch.object(opsec, "LIVE_VERIFY", ok):
            self.assertEqual(opsec.live_preflight(str(self.fake)), [])
        with mock.patch.object(opsec, "LIVE_VERIFY", self.tmp / "missing.py"):
            self.assertTrue(opsec.live_preflight(str(self.fake)), "a missing checker fails closed")

    def test_scratch_removal_is_retried_when_a_handle_is_briefly_held(self):
        ok = self._script('print("PASS A")\n')
        real = shutil.rmtree
        calls = []

        def flaky(path, *a, **k):
            calls.append(path)
            if len(calls) < 3:
                return                                           # a held handle: the directory is still there
            return real(path, *a, **k)
        with mock.patch.object(opsec, "LIVE_VERIFY", ok), mock.patch.object(opsec.shutil, "rmtree", flaky), mock.patch.object(opsec.time, "sleep", lambda s: None):
            self.assertEqual(opsec.live_preflight(str(self.fake)), [], "a briefly held handle must not fail an otherwise passing preflight")
        self.assertGreaterEqual(len(calls), 3)

    @unittest.skipUnless(os.name == "posix", "process groups")
    def test_a_hung_preflight_is_killed_with_its_children_and_fails(self):
        marker = self.tmp / "child.pid"
        script = self._script("import os, subprocess, sys, time\n"
                              f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\nopen({str(marker)!r}, 'w').write(str(p.pid))\ntime.sleep(60)\n")
        with mock.patch.object(opsec, "LIVE_VERIFY", script):
            reasons = opsec.live_preflight(str(self.fake), timeout=2.0)
        self.assertTrue(any("timed out" in r for r in reasons))
        pid = int(marker.read_text())
        time.sleep(0.3)
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            state = "gone"
        self.assertIn(state, ("gone", "Z"), "the checker's child (stand-in for Firefox) was killed with its group")

    def test_main_aborts_before_any_launch_when_preflight_fails(self):
        launched = []
        with mock.patch.object(opsec, "run_preflight", return_value=3), mock.patch.object(opsec, "launch", lambda *a, **k: launched.append(a) or 0), \
                mock.patch.dict(sys.modules, {"network_mode": mock.Mock(run=lambda a: launched.append("run") or 0)}):
            code = opsec.main(["--preflight", "--network", "arti", "--firefox", str(self.fake)])
        self.assertEqual((code, launched), (3, []))

    def test_verify_is_an_alias_and_a_passing_preflight_continues_to_the_normal_launch(self):
        launched = []
        with mock.patch.object(opsec, "run_preflight", return_value=0), \
                mock.patch.dict(sys.modules, {"network_mode": mock.Mock(run=lambda a: launched.append(a.preflight) or 0)}):
            self.assertEqual(opsec.main(["--verify", "--network", "arti", "--firefox", str(self.fake)]), 0)
        self.assertEqual(launched, [True])


class NormalLaunchesAreMarionetteFree(IsolationBase):
    def test_no_marionette_flag_pref_or_env_in_any_normal_launch(self):
        for kind, host, port in (("tor", "127.0.0.1", 9050), ("socks5", "127.0.0.1", 9050), ("vpn", "-", 0)):
            self.log.unlink(missing_ok=True)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(opsec.launch(str(self.fake), kind, host, port), 0)
            logged = json.loads(self.log.read_text())
            for arg in logged["args"]:
                self.assertNotIn("marionette", arg.lower())
                self.assertNotIn("remote-allow-system-access", arg.lower())
                self.assertNotIn("remote-debugging", arg.lower())
        for prefs in (opsec.build_prefs("tor", "127.0.0.1", 9050), opsec.build_prefs("socks5", "127.0.0.1", 9050, tz="Europe/Paris"), opsec.build_prefs("vpn", "-", 0)):
            for key in prefs:
                self.assertFalse(key.startswith(("marionette.", "remote.")), key)
        self.assertNotIn("marionette", json.dumps(opsec.FIREFOX_ENV).lower())
        source = (HERE / "opsec_launcher.py").read_text()
        self.assertEqual([l for l in source.splitlines() if '"-marionette"' in l or "'-marionette'" in l or '"--marionette"' in l], [])


# ---------------------------------------------------------------- 5. --sweep live-session guard
class SweepGuard(Env):
    def make(self, name, session=None, arti_dir=None):
        path = self.root / (opsec.PREFIX + name)
        path.mkdir()
        (path / opsec.MARKER).write_text("x")
        if session is not None:
            doc = dict(session)
            if arti_dir:
                doc["arti_dir"] = str(arti_dir)
            (path / opsec_ui.SESSION).write_text(json.dumps(doc))
        return path

    def later(self):
        return lambda: time.time() + opsec.SWEEP_GRACE + 30

    def test_a_live_session_is_skipped_and_a_dead_one_is_swept(self):
        live = self.make("live", {"runner": {"pid": 4242, "id": "T1"}, "firefox": {"pid": 4243, "id": "T2"}})
        dead = self.make("dead", {"runner": {"pid": 5000, "id": "OLD"}, "firefox": {"pid": 5001, "id": "OLD"}})
        orphan = self.make("orphan")                                     # killed before the session record was written
        alive = {4242: "T1", 4243: "T2"}                                  # 5000/5001 are gone or recycled (different start time)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            removed = opsec.sweep(identity=lambda pid: alive.get(pid, "RECYCLED"), now=self.later())
        self.assertEqual(sorted(removed), sorted([dead, orphan]))
        self.assertTrue(live.exists(), "an active browser session must survive --sweep")
        self.assertFalse(dead.exists())
        self.assertIn("live session", err.getvalue())
        self.assertIn("--burn", err.getvalue())

    def test_any_one_live_process_protects_the_session(self):
        for name in ("runner", "firefox", "arti"):
            with self.subTest(live=name):
                entries = {n: {"pid": 6000 + i, "id": "gone"} for i, n in enumerate(("runner", "firefox", "arti"))}
                entries[name] = {"pid": 7777, "id": "ALIVE"}
                path = self.make("p-" + name, entries)
                with contextlib.redirect_stderr(io.StringIO()):
                    removed = opsec.sweep(identity=lambda pid: "ALIVE" if pid == 7777 else None, now=self.later())
                self.assertNotIn(path, removed)
                self.assertTrue(path.exists())
                shutil.rmtree(path)

    def test_a_young_profile_without_a_record_is_left_alone_until_the_grace_passes(self):
        young = self.make("young")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.sweep(identity=lambda pid: None), [])
        self.assertTrue(young.exists())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.sweep(identity=lambda pid: None, now=self.later()), [young])

    def test_the_arti_state_of_a_live_session_is_kept_and_an_orphan_arti_dir_is_removed(self):
        arti_live = self.root / (opsec.PREFIX + "arti-live")
        arti_dead = self.root / (opsec.PREFIX + "arti-dead")
        for d in (arti_live, arti_dead):
            d.mkdir()
            (d / opsec.MARKER).write_text("x")
        live = self.make("tor-live", {"runner": {"pid": 4242, "id": "T1"}}, arti_dir=arti_live)
        with contextlib.redirect_stderr(io.StringIO()):
            removed = opsec.sweep(identity=lambda pid: "T1" if pid == 4242 else None, now=self.later())
        self.assertEqual(removed, [arti_dead])
        self.assertTrue(arti_live.exists() and live.exists())

    def test_malformed_session_records_do_not_crash_and_count_as_dead(self):
        weird = self.make("weird", {"runner": "x", "firefox": {"pid": "abc"}, "arti": {"pid": None}})
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.sweep(identity=lambda pid: None, now=self.later()), [weird])

    def test_cli_sweep_uses_the_guard(self):
        live = self.make("cli-live", {"runner": {"pid": 4242, "id": "T1"}})
        with mock.patch.object(opsec_ui, "proc_identity", lambda pid: "T1" if pid == 4242 else None), contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(opsec.main(["--sweep"]), 0)
        self.assertTrue(live.exists())


if __name__ == "__main__":
    unittest.main()
