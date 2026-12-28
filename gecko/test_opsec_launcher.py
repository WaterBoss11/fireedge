"""[NEW DRAFT] OPSEC launcher tests. A fake `firefox` script stands in for the browser: no real Firefox, no network."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import opsec_launcher as opsec
import opsec_ui
import proxy
import testutil as tu
import winacl

HERE = Path(__file__).resolve().parent
FAKE = '''#!{py}
import json, os, subprocess, sys, time
args = sys.argv[1:]
profile = args[args.index("-profile") + 1]
log = os.environ["FAKE_LOG"]
with open(log, "w") as f:
    json.dump({{"args": args, "profile": profile, "files": sorted(os.listdir(profile)),
               "env": {{k: os.environ.get(k) for k in ("MOZ_CRASHREPORTER_DISABLE", "MOZ_DISABLE_AUTO_SAFE_MODE")}},
               "mode": oct(os.stat(profile).st_mode & 0o777),
               "acl": subprocess.run(["icacls", profile], capture_output=True, text=True).stdout if os.name == "nt" else ""}}, f)
open(os.path.join(profile, "cache-like-file"), "w").write("x")   # Firefox writes into the profile
mode = os.environ.get("FAKE_MODE", "ok")
if mode == "plant":
    os.makedirs(os.path.join(profile, "extensions"))
    open(os.path.join(profile, "extensions", "sponsorBlocker@ajay.app.xpi"), "w").write("x")
    json.dump({{"addons": [{{"id": "sponsorBlocker@ajay.app", "location": "app-profile"}},
                           {{"id": "foxedge-newtab@fireedge.invalid", "location": "app-builtin-addons"}}]}},
              open(os.path.join(profile, "extensions.json"), "w"))
if mode == "builtin-only":
    json.dump({{"addons": [{{"id": "foxedge-newtab@fireedge.invalid", "location": "app-builtin-addons"}}]}},
              open(os.path.join(profile, "extensions.json"), "w"))
if mode == "fail":
    sys.exit(3)
if mode == "hang":
    print("READY", flush=True)
    time.sleep(60)
'''


class Env(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "tmp"                      # TMPDIR for the launcher: nothing else lives here
        self.root.mkdir()
        self.fake = tu.install_fake(self.tmp / "firefox", FAKE.format(py=sys.executable))
        self.log = self.tmp / "log.json"
        self._old = {k: os.environ.get(k) for k in ("TMPDIR", "FAKE_LOG", "FAKE_MODE")}
        os.environ.update(TMPDIR=str(self.root), FAKE_LOG=str(self.log))
        os.environ.pop("FAKE_MODE", None)
        tempfile.tempdir = None

    def tearDown(self):
        for key, value in self._old.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        tempfile.tempdir = None
        self._tmp.cleanup()

    def leftovers(self):
        return sorted(p.name for p in self.root.iterdir())


class Prefs(unittest.TestCase):
    PREFS = None

    @classmethod
    def setUpClass(cls):
        cls.PREFS = opsec.build_prefs("tor", "127.0.0.1", 9050)

    def test_required_opsec_prefs(self):
        want = {"browser.cache.disk.enable": False, "places.history.enabled": False, "browser.formfill.enable": False,
                "browser.sessionstore.max_tabs_undo": 0, "browser.sessionstore.max_windows_undo": 0,
                "browser.sessionstore.resume_from_crash": False, "browser.sessionstore.privacy_level": 2,
                "privacy.resistFingerprinting": True, "xpinstall.enabled": False, "signon.rememberSignons": False,
                "browser.privatebrowsing.autostart": True, "network.cookie.lifetimePolicy": 2}
        for key, value in want.items():
            self.assertEqual(self.PREFS[key], value, key)
            self.assertIs(type(self.PREFS[key]), type(value), key)

    def test_background_callouts_pinned_off(self):
        privacy = opsec.load_privacy()
        for key in ("app.normandy.enabled", "app.shield.optoutstudies.enabled",
                    "toolkit.telemetry.unified", "datareporting.healthreport.uploadEnabled", "network.http.altsvc.enabled",
                    "browser.ping-centre.telemetry"):
            self.assertIs(privacy[key], False, key)
            self.assertIs(self.PREFS[key], False, key)
        self.assertEqual(privacy["app.normandy.api_url"], "")
        self.assertTrue(privacy["services.settings.server"].startswith("data:"))
        self.assertTrue(privacy["toolkit.telemetry.server"].startswith("data:"))

    SAFE_BROWSING = ("malware.enabled", "phishing.enabled", "downloads.enabled", "downloads.remote.enabled", "blockedURIs.enabled")

    def test_safe_browsing_and_reputation_lookups_are_off_in_opsec_but_on_in_the_daily_driver(self):
        daily = opsec.load_privacy()
        for name in self.SAFE_BROWSING:
            key = "browser.safebrowsing." + name
            self.assertIs(daily[key], True, "Daily Driver keeps standard protection: " + key)
            self.assertIs(self.PREFS[key], False, "OPSEC makes no Safe Browsing request: " + key)
            self.assertIn(key, opsec.OPSEC_OVERRIDES)
        for key in ("browser.safebrowsing.provider.google.updateURL", "browser.safebrowsing.provider.google.gethashURL",
                    "browser.safebrowsing.provider.google4.updateURL", "browser.safebrowsing.provider.google4.gethashURL",
                    "browser.safebrowsing.downloads.remote.url"):
            self.assertEqual(self.PREFS[key], "", key)
        for key in ("network.captive-portal-service.enabled", "network.connectivity-service.enabled"):
            self.assertIs(self.PREFS[key], False, key)
        self.assertNotIn('safebrowsing.malware.enabled", true', opsec.user_js(self.PREFS))

    def test_overrides_are_exactly_the_intended_differences(self):
        daily = opsec.load_privacy()
        self.assertEqual(set(opsec.OPSEC_OVERRIDES), {"browser.safebrowsing." + n for n in self.SAFE_BROWSING}
                         | {"browser.sessionstore.max_tabs_undo"})
        differing = {k for k in set(daily) & set(self.PREFS) if (daily[k], type(daily[k])) != (self.PREFS[k], type(self.PREFS[k]))}
        self.assertEqual(differing, set(opsec.OPSEC_OVERRIDES), "OPSEC may differ from privacy.json only where declared")
        self.assertEqual(opsec.daily_layer().keys() & opsec.OPSEC_OVERRIDES.keys(), set())

    def test_stale_override_is_an_error(self):
        saved = dict(opsec.OPSEC_OVERRIDES)
        opsec.OPSEC_OVERRIDES["no.such.pref"] = False
        try:
            with self.assertRaisesRegex(ValueError, "not in privacy.json"):
                opsec.build_prefs("tor", "127.0.0.1", 9050)
        finally:
            opsec.OPSEC_OVERRIDES.clear()
            opsec.OPSEC_OVERRIDES.update(saved)

    def test_an_undeclared_difference_is_still_an_error(self):
        saved = dict(opsec.OPSEC_PREFS)
        opsec.OPSEC_PREFS["beacon.enabled"] = True                             # privacy.json says False, not declared
        try:
            with self.assertRaisesRegex(ValueError, "beacon.enabled"):
                opsec.build_prefs("tor", "127.0.0.1", 9050)
        finally:
            opsec.OPSEC_PREFS.clear()
            opsec.OPSEC_PREFS.update(saved)

    def test_zero_conflicts_with_proxy_and_privacy_layers(self):
        privacy, proxied = opsec.daily_layer(), proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        for a, b in ((privacy, opsec.OPSEC_PREFS), (privacy, proxied), (opsec.OPSEC_PREFS, proxied),
                     (opsec.OPSEC_OVERRIDES, proxied), (opsec.OPSEC_OVERRIDES, opsec.OPSEC_PREFS)):
            for key in set(a) & set(b):
                self.assertEqual((a[key], type(a[key])), (b[key], type(b[key])), key)
        for key, want in proxy.LEAK_PREFS.items():
            self.assertEqual(self.PREFS[key], want)
        self.assertEqual(proxy.audit(self.PREFS), [])

    def test_conflicting_layers_are_an_error_not_a_silent_win(self):
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            opsec.merge({"a": 1}, {"a": 2})
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            opsec.merge({"a": False}, {"a": 0})              # bool is not int here
        self.assertEqual(opsec.merge({"a": 1}, {"a": 1, "b": 2}), {"a": 1, "b": 2})

    def test_no_proxy_less_mode_and_bad_endpoints_refused(self):
        for host, port in (("127.0.0.1", 0), ("127.0.0.1", "x"), ('127.0.0.1"); user_pref("a", 1); //', 9050), ("", 9050)):
            with self.assertRaises(ValueError):
                opsec.build_prefs("tor", host, port)
        with self.assertRaises(ValueError):
            opsec.build_prefs("tor", "proxy.example", 9050)  # tor kind is loopback only
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            opsec.main(["--print-prefs"])                    # no --port

    def test_user_js_matches_proxy_audit_and_disclaimer(self):
        text = opsec.user_js(self.PREFS)
        self.assertIn(opsec.DISCLAIMER, text)
        self.assertEqual(opsec.DISCLAIMER, "FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed "
                         "proxy routing. Does NOT replace Tor Browser or Tails for nation-state threat models.")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "user.js"
            path.write_text(text, encoding="utf-8")
            self.assertEqual(proxy.audit_files([path]), [])
            seen = dict((k, v) for _, k, v in proxy.parse_assignments(text))
            self.assertEqual(seen, self.PREFS)

    def test_lock_cfg_is_emitted_not_installed(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out"
            files = opsec.emit_lock_cfg(target, "tor", "127.0.0.1", 9050)
            cfg = (target / "foxedge-opsec.cfg").read_text()
            self.assertTrue(cfg.startswith("//"))            # autoconfig ignores line 1
            self.assertIn('lockPref("network.proxy.failover_direct", false);', cfg)
            self.assertEqual(proxy.audit_files([target / "foxedge-opsec.cfg"]), [])
            self.assertEqual(sorted(p.name for p in files), ["autoconfig.js", "foxedge-opsec.cfg"])
            with self.assertRaises(OSError):
                opsec.emit_lock_cfg(target, "tor", "127.0.0.1", 9050)   # never overwrite


class Lifecycle(Env):
    def run_launch(self, **kw):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = opsec.launch(str(self.fake), "tor", "127.0.0.1", 9050, **kw)
        return code, err.getvalue()

    def test_profile_isolation_and_wipe_on_normal_exit(self):
        code, err = self.run_launch()
        info = json.loads(self.log.read_text())
        self.assertEqual(code, 0)
        self.assertIn(opsec.DISCLAIMER, err)
        wait = ["-wait-for-browser"] if opsec_ui.is_windows() else []          # Windows: firefox.exe must not be a detached launcher
        self.assertEqual(info["args"][:3 + len(wait)], wait + ["-no-remote", "-profile", info["profile"]])
        self.assertEqual(len(info["args"]), 3 + len(wait))                           # nothing else: no extension, no URL
        self.assertTrue(Path(info["profile"]).name.startswith(opsec.PREFIX))
        self.assertEqual(Path(info["profile"]).parent, self.root)       # inside TMPDIR only
        files = [f for f in info["files"] if f != opsec_ui.SESSION and not f.startswith(".s-")]     # the session record may or may not exist yet
        self.assertEqual(sorted(files), sorted([opsec.MARKER, "chrome", "start", "user.js"]))
        # fresh: no extensions/, no prefs.js, no state; "chrome" is only the OPSEC window frame
        if os.name == "nt":                                   # no POSIX modes on NTFS: the profile's ACL must name no broad group
            self.assertTrue(info["acl"].strip(), "icacls output missing")
            self.assertEqual(winacl.broad_in_text(info["acl"]), [])
        else:
            self.assertEqual(info["mode"], "0o700")
        self.assertEqual(info["env"], {"MOZ_CRASHREPORTER_DISABLE": "1", "MOZ_DISABLE_AUTO_SAFE_MODE": "1"})
        self.assertEqual(self.leftovers(), [], "profile must be wiped even though Firefox wrote files into it")

    def test_wipe_on_firefox_error_exit(self):
        os.environ["FAKE_MODE"] = "fail"
        code, _ = self.run_launch()
        self.assertEqual(code, 3)
        self.assertEqual(self.leftovers(), [])

    def test_wipe_when_starting_firefox_raises(self):
        def boom(*a, **k):
            raise OSError("cannot exec")
        with self.assertRaises(OSError):
            self.run_launch(popen=boom)
        self.assertEqual(self.leftovers(), [])

    def test_nothing_created_when_prefs_are_refused(self):
        with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
            opsec.launch(str(self.fake), "tor", "10.0.0.5", 9050)
        self.assertEqual(self.leftovers(), [])
        self.assertFalse(self.log.exists(), "Firefox must never start with refused prefs")

    def test_two_runs_do_not_share_a_profile(self):
        self.run_launch()
        first = json.loads(self.log.read_text())["profile"]
        self.run_launch()
        self.assertNotEqual(first, json.loads(self.log.read_text())["profile"])

    def test_popen_is_list_form_without_shell(self):
        seen = {}

        class Child:
            def poll(self): return 0
            def wait(self, timeout=None): return 0

        def spy(argv, **kw):
            seen.update(argv=argv, kw=kw)
            return Child()
        self.run_launch(popen=spy)
        self.assertIsInstance(seen["argv"], list)
        self.assertIs(seen["kw"]["shell"], False)

    def test_wipe_refuses_anything_it_did_not_make(self):
        for make in ("plain", "link"):
            target = self.tmp / ("victim-" + make)
            target.mkdir()
            (target / "keep.txt").write_text("keep")
            path = target if make == "plain" else self.root / (opsec.PREFIX + "link")
            if make == "link":
                path.symlink_to(target)
            self.assertFalse(opsec.wipe(path))
            self.assertTrue((target / "keep.txt").exists())
        self.assertEqual(opsec.sweep(), [])                # sweep skips unmarked dirs and links

    def test_sweep_removes_only_marked_stale_profiles(self):
        stale = self.root / (opsec.PREFIX + "stale")
        stale.mkdir()
        (stale / opsec.MARKER).write_text("x")
        (stale / "user.js").write_text("x")
        other = self.root / (opsec.PREFIX + "unmarked")
        other.mkdir()
        self.assertEqual(opsec.sweep(now=lambda: time.time() + opsec.SWEEP_GRACE + 5), [stale])      # a profile with no live process and no recent activity
        self.assertTrue(other.exists())
        self.assertFalse(stale.exists())

    @unittest.skipUnless(hasattr(signal, "SIGTERM") and os.name == "posix", "POSIX signals")
    def test_wipe_on_signals_while_firefox_runs(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            os.environ["FAKE_MODE"] = "hang"
            proc = subprocess.Popen([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--firefox", str(self.fake),
                                     "--port", "9050"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ))
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not (self.log.exists() and any(self.root.iterdir())):
                time.sleep(0.05)
            time.sleep(0.3)
            self.assertTrue(any(self.root.iterdir()), "profile should exist while Firefox runs")
            proc.send_signal(sig)
            out, err = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 128 + sig, err.decode())
            self.assertEqual(self.leftovers(), [], f"profile left behind after {sig.name}")
            self.log.unlink()


class StartPage(Env):
    def test_opsec_start_page_is_the_local_newtab_in_opsec_mode(self):
        prefs = opsec.build_prefs("tor", "127.0.0.1", 9050)
        profile = opsec.make_profile(prefs)
        try:
            start = profile / "start"
            self.assertEqual(sorted(p.name for p in start.iterdir()), sorted(opsec.START_FILES + ("tools",)))
            self.assertEqual(sorted(p.name for p in (start / "tools").iterdir()), sorted(opsec.TOOL_FILES))
            html = (start / "index.html").read_text()
            self.assertEqual(html.count('data-mode="opsec"'), 1)
            self.assertNotIn('data-mode="daily"', html)
            repo_html = (opsec.NEWTAB / "index.html").read_text()
            self.assertIn('id="wallet-link"', repo_html)
            self.assertNotIn("wallet", html.lower(), "OPSEC start page carries no wallet link or wallet files")
            self.assertEqual(html, re.sub(r'\s*<a id="wallet-link"[^>]*>[^<]*</a>', "",
                                          repo_html.replace('data-mode="daily"', 'data-mode="opsec"')))
            for name in opsec.START_FILES:
                if name != "index.html":
                    self.assertEqual((start / name).read_bytes(), (opsec.NEWTAB / name).read_bytes(), name)
            seen = {k: v for _, k, v in proxy.parse_assignments((profile / "user.js").read_text())}
            self.assertEqual(seen["browser.startup.homepage"], (start / "index.html").as_uri())
            self.assertEqual(seen["browser.startup.page"], 1)
            self.assertEqual(proxy.audit_files([profile / "user.js"]), [])
            self.assertEqual(sorted(p.name for p in profile.iterdir()), sorted([opsec.MARKER, "chrome", "start", "user.js"]))
        finally:
            self.assertTrue(opsec.wipe(profile))
        self.assertEqual(self.leftovers(), [])

    def test_start_page_never_leaves_the_machine(self):
        text = "".join((opsec.NEWTAB / n).read_text() for n in ("index.html", "style.css"))
        import re
        self.assertEqual(re.findall(r'(?:src|href|action)="(?:[a-z]+:)?//', text), [])
        self.assertNotIn("@import", text)

    def test_missing_mode_marker_is_an_error_and_leaves_nothing(self):
        real = opsec.NEWTAB
        opsec.NEWTAB = self.tmp / "fake-newtab"
        opsec.NEWTAB.mkdir()
        try:
            for name in opsec.START_FILES:
                (opsec.NEWTAB / name).write_bytes(b"<html>" if name == "index.html" else b"x")
            with self.assertRaisesRegex(ValueError, "data-mode"):
                opsec.make_profile(opsec.build_prefs("tor", "127.0.0.1", 9050))
        finally:
            opsec.NEWTAB = real
        self.assertEqual(self.leftovers(), [])


class IsolationBase(Env):
    def setUp(self):
        super().setUp()
        self._paths = opsec.SYSTEM_POLICY_PATHS
        opsec.SYSTEM_POLICY_PATHS = ()                      # hermetic: ignore this machine's /etc and /usr/lib

    def tearDown(self):
        opsec.SYSTEM_POLICY_PATHS = self._paths
        super().tearDown()

    def policy(self, text, where="distribution"):
        folder = self.fake.parent / where
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "policies.json").write_text(text, encoding="utf-8")

    def launch(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                return opsec.launch(str(self.fake), "tor", "127.0.0.1", 9050), err.getvalue()
            except ValueError as error:
                return error, err.getvalue()


# The old install-wide Daily Driver policy (extensions forced into every profile). It must keep blocking OPSEC launches.
LEGACY_POLICY = json.dumps({"policies": {"DisableTelemetry": True, "ExtensionSettings": {
    "uBlock0@raymondhill.net": {"installation_mode": "normal_installed", "install_url": "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"},
    "sponsorBlocker@ajay.app": {"installation_mode": "normal_installed", "install_url": "https://addons.mozilla.org/firefox/downloads/latest/sponsorblock/latest.xpi"}},
    "3rdparty": {"Extensions": {"uBlock0@raymondhill.net": {"userSettings": []}}}}})


class ExtensionIsolation(IsolationBase):
    """OPSEC Mode must never load SponsorBlock, uBlock Origin or anything that contacts sponsor.ajay.app or list servers."""
    def test_daily_driver_policy_in_the_install_blocks_the_launch(self):
        mac = self.tmp / "Firefox.app" / "Contents" / "MacOS"
        mac.mkdir(parents=True)
        mac_fake = mac / "firefox"
        mac_fake.write_text(self.fake.read_text())
        mac_fake.chmod(0o755)
        for binary, folder in ((self.fake, self.fake.parent / "distribution"),
                               (mac_fake, self.tmp / "Firefox.app" / "Contents" / "Resources" / "distribution")):
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "policies.json").write_text(LEGACY_POLICY)
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError) as caught:
                    opsec.launch(str(binary), "tor", "127.0.0.1", 9050)
            self.assertIn("sponsorBlocker@ajay.app", str(caught.exception))
            self.assertIn("uBlock0@raymondhill.net", str(caught.exception))
            self.assertFalse(self.log.exists(), "Firefox must not start")
            self.assertEqual(self.leftovers(), [])
            (folder / "policies.json").unlink()

    def test_each_injection_route_is_caught(self):
        cases = {
            "blocked id even without an url": {"policies": {"ExtensionSettings": {"sponsorBlocker@ajay.app": {"installation_mode": "blocked"}}}},
            "any installed extension": {"policies": {"ExtensionSettings": {"other@x": {"installation_mode": "force_installed", "install_url": "https://example.invalid/x.xpi"}}}},
            "legacy install": {"policies": {"Extensions": {"Install": ["https://example.invalid/x.xpi"]}}},
            "managed storage": {"policies": {"3rdparty": {"Extensions": {"x@y": {"a": 1}}}}},
        }
        for name, doc in cases.items():
            self.policy(json.dumps(doc))
            result, _ = self.launch()
            self.assertIsInstance(result, ValueError, name)
            self.assertFalse(self.log.exists(), name)
        self.policy("{not json")
        self.assertIsInstance(self.launch()[0], ValueError, "unreadable policy is not assumed harmless")
        self.policy(json.dumps({"policies": {"ExtensionSettings": 5}}))
        self.assertIsInstance(self.launch()[0], ValueError)
        distro = self.fake.parent / "distribution" / "extensions"
        self.policy(json.dumps({"policies": {}}))
        distro.mkdir()
        (distro / "x@y.xpi").write_text("x")
        self.assertIsInstance(self.launch()[0], ValueError, "distribution add-ons")
        self.assertEqual(self.leftovers(), [])

    def test_harmless_policies_do_not_block(self):
        self.policy(json.dumps({"policies": {"DisableTelemetry": True, "ExtensionSettings": {"*": {"installation_mode": "blocked"}}}}))
        result, _ = self.launch()
        self.assertEqual(result, 0)

    def test_extension_that_appears_in_the_profile_is_reported_and_wiped(self):
        os.environ["FAKE_MODE"] = "plant"
        code, err = self.launch()
        self.assertEqual(code, opsec.EXTENSION_LEAK)
        self.assertIn("ZERO-LEAK VIOLATION", err)
        self.assertIn("sponsorBlocker@ajay.app", err)
        self.assertEqual(self.leftovers(), [])

    def test_builtin_addons_are_not_a_violation(self):
        os.environ["FAKE_MODE"] = "builtin-only"
        code, err = self.launch()
        self.assertEqual(code, 0, err)

    def test_prefs_block_every_other_route(self):
        prefs = opsec.build_prefs("tor", "127.0.0.1", 9050)
        for key, value in {"xpinstall.enabled": False, "extensions.enabledScopes": 0, "extensions.autoDisableScopes": 15,
                           "extensions.installDistroAddons": False, "extensions.update.enabled": False,
                           "extensions.update.autoUpdateDefault": False}.items():
            self.assertEqual(prefs[key], value, key)
            self.assertIs(type(prefs[key]), type(value), key)
        for ext_id in ("sponsorBlocker@ajay.app", "uBlock0@raymondhill.net"):
            self.assertIn(ext_id, opsec.BLOCKED_EXTENSION_IDS)
        self.assertIn("sponsor.ajay.app", opsec.EXTENSION_EGRESS)

    def test_every_daily_driver_extension_is_on_the_block_list(self):
        import daily_profile
        self.assertLessEqual(set(daily_profile.EXTENSIONS), set(opsec.BLOCKED_EXTENSION_IDS))

    def test_shipped_policy_passes_under_the_per_profile_architecture(self):
        """The shipped gecko/policies.json sits in the install; OPSEC still launches, with ONE binary."""
        self.policy((HERE / "policies.json").read_text())
        mac = self.tmp / "Firefox.app" / "Contents" / "MacOS"
        mac.mkdir(parents=True)
        mac_fake = mac / "firefox"
        mac_fake.write_text(self.fake.read_text())
        mac_fake.chmod(0o755)
        res = self.tmp / "Firefox.app" / "Contents" / "Resources" / "distribution"
        res.mkdir(parents=True)
        (res / "policies.json").write_text((HERE / "policies.json").read_text())
        for binary in (self.fake, mac_fake):
            self.assertEqual(opsec.policy_findings(str(binary), ()), [], binary)
        result, err = self.launch()
        self.assertEqual(result, 0, err)

    def test_daily_profile_next_to_opsec_is_not_seen_by_opsec(self):
        """A provisioned Daily Driver profile (with extensions) does not make OPSEC refuse or load anything."""
        import daily_profile
        daily = self.tmp / "daily"
        (daily / "extensions").mkdir(parents=True)
        (daily / "extensions" / "uBlock0@raymondhill.net.xpi").write_bytes(b"x" * 200)
        (daily / "user.js").write_text(daily_profile._managed_block(daily_profile.daily_prefs()))
        result, err = self.launch()
        self.assertEqual(result, 0, err)
        self.assertTrue((daily / "extensions" / "uBlock0@raymondhill.net.xpi").exists(), "OPSEC never touches other profiles")
        self.assertEqual(self.leftovers(), [])


class ZeroLeakAudit(IsolationBase):
    def rows(self, **kw):
        return opsec.zero_leak_audit("tor", "127.0.0.1", 9050, system_paths=(), **kw)

    def test_clean_install_passes_every_row(self):
        rows = self.rows(firefox=str(self.fake))
        self.assertEqual([r for r in rows if r[0] == "FAIL"], [])
        self.assertTrue(any("Firefox install injects no extensions" in r[1] and r[0] == "PASS" for r in rows))
        self.assertTrue(any(r[0] == "INFO" and "sponsor.ajay.app" in r[2] for r in rows))

    def test_shipped_policy_install_passes_and_legacy_policy_fails(self):
        self.policy((HERE / "policies.json").read_text())
        self.assertEqual([r for r in self.rows(firefox=str(self.fake)) if r[0] == "FAIL"], [])
        self.policy(LEGACY_POLICY)
        fails = [r for r in self.rows(firefox=str(self.fake)) if r[0] == "FAIL"]
        self.assertEqual(len(fails), 1)
        self.assertIn("sponsorBlocker@ajay.app", fails[0][2])

    def test_a_contradiction_between_layers_is_a_failure(self):
        saved = dict(opsec.OPSEC_PREFS)
        try:
            opsec.OPSEC_PREFS["beacon.enabled"] = True            # privacy.json says False
            rows = self.rows()
        finally:
            opsec.OPSEC_PREFS.clear()
            opsec.OPSEC_PREFS.update(saved)
        self.assertEqual([r[0] for r in rows], ["FAIL"])
        self.assertIn("beacon.enabled", rows[0][2])

    def test_written_user_js_is_audited_against_all_layers(self):
        profile = opsec.make_profile(opsec.build_prefs("tor", "127.0.0.1", 9050))
        try:
            rows = self.rows(user_js_path=profile / "user.js")
            self.assertEqual([r for r in rows if r[0] == "FAIL"], [])
            text = (profile / "user.js").read_text()
            for weaken in ('user_pref("beacon.enabled", false);', 'user_pref("xpinstall.enabled", false);',
                           'user_pref("network.proxy.failover_direct", false);', 'user_pref("app.normandy.enabled", false);'):
                bad = profile / "weak.js"
                bad.write_text(text.replace(weaken, weaken.replace("false", "true")))
                fails = [r for r in self.rows(user_js_path=bad) if r[0] == "FAIL"]
                self.assertTrue(fails, weaken)
            gone = profile / "gone.js"
            gone.write_text("\n".join(l for l in text.splitlines() if "privacy.resistFingerprinting" not in l) + "\n")
            self.assertTrue([r for r in self.rows(user_js_path=gone) if r[0] == "FAIL"])
        finally:
            opsec.wipe(profile)

    def test_cli_exit_codes_and_table(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--zero-leak-audit", "--port", "9050", "--firefox", str(self.fake)]), 0)
        self.assertRegex(out.getvalue(), r"PASS\s+layers privacy\.json \+ OPSEC \+ overrides \+ proxy\.py merge")
        self.assertIn("0 FAIL", out.getvalue())
        bad = self.tmp / "bad.js"
        bad.write_text('user_pref("network.proxy.failover_direct", true);\n')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--zero-leak-audit", "--port", "9050", "--user-js", str(bad)]), 1)
        with contextlib.redirect_stdout(io.StringIO()) as out2, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--zero-leak-audit", "--port", "9050", "--user-js", str(self.tmp / "missing.js")]), 1)
        self.assertEqual(self.leftovers(), [], "audit creates no profile")


class Cli(Env):
    def test_missing_firefox_is_an_error_and_creates_nothing(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--firefox", str(self.tmp / "nope"), "--port", "9050"]), 2)
        self.assertEqual(self.leftovers(), [])

    def test_print_prefs_creates_nothing(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--port", "9050", "--print-prefs"]), 0)
        self.assertIn('user_pref("privacy.resistFingerprinting", true);', out.getvalue())
        self.assertEqual(self.leftovers(), [])


if __name__ == "__main__":
    unittest.main()
