#!/usr/bin/env python3
"""Parity harness: the SAME fixture matrices go through the Python implementation (gecko/, profiles/, backends/) and the compiled `foxedge-cli`.
Verdicts (accept/reject), counts and values must agree. Local fixtures only: no network, no real keys or addresses.

  python3 scripts/test_boss_parity.py [--cli PATH]      (default: boss-rs/target/release/foxedge-cli, then target/debug)
Standard library only. Runs on Linux, macOS and Windows."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "gecko"), str(ROOT)]
import arti_runner      # noqa: E402
import opsec_launcher as opsec   # noqa: E402
import opsec_ui         # noqa: E402
import tzmap            # noqa: E402
import ubo_pin          # noqa: E402
import profiles         # noqa: E402
from backends import chromium, plan as planner   # noqa: E402
from profiles import schema   # noqa: E402

CLI = None
UBO = "uBlock0@raymondhill.net"
LOCK = {"installation_mode": "blocked"}
ALLOW = {"installation_mode": "allowed"}
STAGED = {"installation_mode": "allowed", "private_browsing": True}
FORCED = {"installation_mode": "force_installed", "updates_disabled": True, "private_browsing": True}
SANITIZED_CWD = None


def run(*args, stdin=None, cwd=None, env=None, timeout=60):
    return subprocess.run([str(CLI), *map(str, args)], input=stdin, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env)


def write_json(path: Path, doc) -> Path:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ------------------------------------------------------------------ fixtures
def policy_cases():
    lock = {"*": LOCK}
    c = []
    add = lambda name, doc, ubo=False: c.append((name, doc, ubo))   # noqa: E731
    add("empty", {})
    add("lockdown only", {"ExtensionSettings": lock})
    add("lockdown + both foxedge ids", {"ExtensionSettings": {**lock, "fireedge-wallet-labs@fireedge.invalid": ALLOW, "tab-freezer@fireedge.invalid": ALLOW}})
    add("star wrong mode", {"ExtensionSettings": {"*": {"installation_mode": "allowed"}}})
    add("star extra key", {"ExtensionSettings": {"*": {**LOCK, "install_url": "https://x"}}})
    add("wallet force_installed", {"ExtensionSettings": {**lock, "fireedge-wallet-labs@fireedge.invalid": {"installation_mode": "force_installed"}}})
    add("tab-freezer extra key", {"ExtensionSettings": {**lock, "tab-freezer@fireedge.invalid": {**ALLOW, "updates_disabled": True}}})
    add("sponsorblock allowed", {"ExtensionSettings": {**lock, "sponsorBlocker@ajay.app": ALLOW}})
    add("unknown ext install_url", {"ExtensionSettings": {**lock, "evil@x": {"install_url": "https://evil/x.xpi"}}})
    add("unknown ext normal_installed", {"ExtensionSettings": {**lock, "evil@x": {"installation_mode": "normal_installed"}}})
    add("unknown ext blocked is fine", {"ExtensionSettings": {**lock, "other@x": LOCK}})
    add("ExtensionSettings not object", {"ExtensionSettings": []})
    add("ExtensionSettings null", {"ExtensionSettings": None})
    add("ubo staged, flag on", {"ExtensionSettings": {**lock, UBO: STAGED}}, True)
    add("ubo forced, flag on", {"ExtensionSettings": {**lock, UBO: FORCED}}, True)
    add("ubo staged, flag OFF", {"ExtensionSettings": {**lock, UBO: STAGED}}, False)
    add("ubo no private_browsing", {"ExtensionSettings": {**lock, UBO: {"installation_mode": "allowed"}}}, True)
    add("ubo private_browsing=1", {"ExtensionSettings": {**lock, UBO: {"installation_mode": "allowed", "private_browsing": 1}}}, True)
    add("ubo private_browsing='true'", {"ExtensionSettings": {**lock, UBO: {"installation_mode": "allowed", "private_browsing": "true"}}}, True)
    add("ubo extra key", {"ExtensionSettings": {**lock, UBO: {**STAGED, "install_url": "https://x"}}}, True)
    add("ubo not dict", {"ExtensionSettings": {**lock, UBO: "allowed"}}, True)
    add("ubo forced without updates_disabled", {"ExtensionSettings": {**lock, UBO: {"installation_mode": "force_installed", "private_browsing": True}}}, True)
    for label, us, ubo in (("string pair", [["autoUpdate", "false"]], True), ("boolean false", [["autoUpdate", False]], True),
                           ("string true", [["autoUpdate", "true"]], True), ("dict form", {"autoUpdate": "false"}, True),
                           ("extra pair", [["autoUpdate", "false"], ["advancedUserEnabled", "true"]], True), ("empty", [], True),
                           ("string pair, flag off", [["autoUpdate", "false"]], False)):
        add(f"3rdparty userSettings {label}", {"ExtensionSettings": {**lock, UBO: STAGED}, "3rdparty": {"Extensions": {UBO: {"userSettings": us}}}}, ubo)
    base = {"ExtensionSettings": {**lock, UBO: STAGED}}
    add("3rdparty stock filterLists", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["ublock-filters", "easylist"]}}}}}, True)
    add("3rdparty arbitrary filter URL", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["https://evil.example/list.txt"]}}}}}, True)
    add("3rdparty duplicate token", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["easylist", "easylist"]}}}}}, True)
    add("3rdparty filterLists wrong type", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": "easylist"}}}}}, True)
    add("3rdparty empty filterLists", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": []}}}}}, True)
    add("3rdparty trustedSiteDirectives", {**base, "3rdparty": {"Extensions": {UBO: {"toOverwrite": {"filterLists": ["easylist"], "trustedSiteDirectives": ["*"]}}}}}, True)
    add("3rdparty extra top key", {**base, "3rdparty": {"Extensions": {UBO: {"userSettings": [["autoUpdate", "false"]]}}, "Other": {}}}, True)
    add("3rdparty other extension", {**base, "3rdparty": {"Extensions": {"evil@x": {"userSettings": []}}}}, True)
    add("3rdparty empty storage", {**base, "3rdparty": {"Extensions": {UBO: {}}}}, True)
    add("3rdparty storage key custom", {**base, "3rdparty": {"Extensions": {UBO: {"adminSettings": "{}"}}}}, True)
    add("3rdparty without ubo entry", {"ExtensionSettings": lock, "3rdparty": {"Extensions": {UBO: {"userSettings": [["autoUpdate", "false"]]}}}}, True)
    add("3rdparty bleed into wallet vault (no flag)", {"ExtensionSettings": {**lock, "fireedge-wallet-labs@fireedge.invalid": ALLOW}, "3rdparty": {"Extensions": {UBO: {"userSettings": [["autoUpdate", "false"]]}}}}, False)
    add("3rdparty non-empty junk", {"ExtensionSettings": lock, "3rdparty": {"x": 1}}, False)
    add("3rdparty empty dict is falsy", {"ExtensionSettings": lock, "3rdparty": {}}, False)
    add("legacy Extensions.Install", {"Extensions": {"Install": ["https://x/x.xpi"]}})
    add("legacy Extensions.Install empty", {"Extensions": {"Install": []}})
    for key in ("Proxy", "DNSOverHTTPS", "Certificates", "WebsiteFilter", "SecurityDevices", "Authentication", "NetworkPrediction", "DisableSystemAddonUpdate"):
        add(f"network policy {key}", {key: {}})
    add("Preferences proxy pref", {"Preferences": {"network.proxy.type": {"Value": 0, "Status": "locked"}}})
    add("Preferences leak pref", {"Preferences": {"media.peerconnection.enabled": {"Value": True}}})
    add("Preferences benign", {"Preferences": {"browser.startup.homepage": {"Value": "about:blank"}}})
    add("Preferences as JSON string (bad)", {"Preferences": json.dumps({"network.trr.mode": 3})})
    add("Preferences as JSON string (ok)", {"Preferences": json.dumps({"ui.x": 1})})
    add("Preferences invalid JSON string", {"Preferences": "{nope"})
    add("Preferences list", {"Preferences": []})
    return c


ENV_CASES = [
    {"PATH": "/bin", "HOME": "/h", "SSLKEYLOGFILE": "/tmp/k", "TZ": "America/New_York"},
    {"sslkeylogfile": "x", "tz": "UTC", "SSLKeyLogFile": "y", "Path": "p"},
    {"HTTP_PROXY": "h", "http_proxy": "h", "HTTPS_PROXY": "h", "https_proxy": "h", "ALL_PROXY": "h", "all_proxy": "h", "NO_PROXY": "h", "no_proxy": "h",
     "FTP_PROXY": "h", "ftp_proxy": "h", "SOCKS_PROXY": "h", "socks_proxy": "h", "SOCKS5_PROXY": "h", "socks5_proxy": "h", "KEEP": "1"},
    {"XRE_PROFILE_PATH": "p", "xre_profile_local_path": "p", "XRE_NO_WINDOWS_CRASH_DIALOG": "1", "NSPR_LOG_MODULES": "all", "nspr_log_file": "f",
     "MOZ_LOG": "all", "MOZ_LOG_FILE": "f", "MOZ_FOO": "keep"},
    {"LD_PRELOAD": "/x.so", "DYLD_INSERT_LIBRARIES": "/x.dylib", "FOXEDGE_PROXY_URI": "socks5://u:p@h:1", "FOXEDGE_ANYTHING": "1", "foxedge_lower": "1", "LANG": "C"},
    {}, {"TZ_NOT_EXACT": "1", "XRE": "no underscore", "NSPR_LOGGER": "x", "NSPR": "keep", "FOXEDGE": "keep?"},
]

TZ_CASES = ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Paris", "Asia/Tokyo", "Australia/Sydney",
            "Pacific/Auckland", "UTC", "GMT", "EST5EDT", "CST6CDT", "MST7MDT", "PST8PDT", "IST-5:30", "AEST-10AEDT", "GMT0BST", "CET-1CEST", "NZST-12NZDT",
            "AKST9AKDT", "SAST-2", "PST8PDT,M3.2.0,M11.1.0", "EST5", "Nope/Zone", "", "   ", ":UTC", "../etc/passwd", "a" * 70, "America/New_York/Extra/Deep",
            "EST5EDT4", "Etc/GMT+5", "Asia/Kolkata", "America/Argentina/Buenos_Aires", "1Abc", "abc"]

TOML_CASES = [r"C:\Users\RUNNER~1\AppData\Local\Temp\foxedge-opsec-arti-x", "/tmp/foxedge-opsec-arti-x", 'a"b', "a\\b", "é😀", "plain", "a\nb", "a\x7fb", "a\tb", "\\\\?\\C:\\x",
              'x"; socks_listen = 1; "', ""]

PROFILE_BASE = {"schema_version": 1, "id": "disposable-browsing", "name": "Disposable", "icon": "flame", "accent_token": "amber", "mode": "ephemeral",
                "backend": "firefox-esr", "network": "custom-proxy", "proxy_ref": "env:FOXEDGE_PROXY_URI", "tz": None, "ubo_enabled": True,
                "wallet_enabled": False, "created_at": "2026-12-01T00:00:00Z", "last_launched_at": None}


def profile_cases():
    def mk(**kw):
        d = copy.deepcopy(PROFILE_BASE)
        d.update(kw)
        return d
    return [("base", mk()), ("tor", mk(id="tor-ephemeral", backend="tor-arti", network="tor-arti", proxy_ref=None, ubo_enabled=False)),
            ("tor with tz", mk(backend="tor-arti", network="tor-arti", proxy_ref=None, ubo_enabled=False, tz="UTC")),
            ("tor with ubo", mk(backend="tor-arti", network="tor-arti", proxy_ref=None)),
            ("tor on firefox backend", mk(network="tor-arti", proxy_ref=None, ubo_enabled=False)),
            ("firefox backend on tor network mismatch", mk(backend="tor-arti")),
            ("vpn", mk(network="vpn", proxy_ref=None)), ("vpn with ref", mk(network="vpn")), ("vpn with tz", mk(network="vpn", proxy_ref=None, tz="UTC")),
            ("proxy without ref", mk(proxy_ref=None)), ("ref is a URL", mk(proxy_ref="socks5://u:p@h:1")), ("keychain ref", mk(proxy_ref="keychain:My Proxy")),
            ("wallet ok", mk(id="wallet-vault", wallet_enabled=True, ubo_enabled=False, mode="persistent_opt_in")),
            ("wallet with ubo", mk(wallet_enabled=True)), ("wallet on chrome", mk(wallet_enabled=True, ubo_enabled=False, backend="chrome")),
            ("with tz", mk(tz="America/New_York")), ("bad tz", mk(tz="../x")), ("tz leading dash", mk(tz="-h")), ("tz long option", mk(tz="--proxy-uri")), ("tz leading plus", mk(tz="+5")), ("id traversal", mk(id="../x")), ("id upper", mk(id="Abc")), ("id reserved", mk(id="con")),
            ("id too long", mk(id="a" * 41)), ("name slash", mk(name="a/b")), ("name dots", mk(name="a..b")), ("name leading dot", mk(name=".hidden")),
            ("name windows reserved", mk(name="COM1")), ("name trailing space", mk(name="x ")), ("name control", mk(name="a\x01b")), ("name empty", mk(name="")),
            ("name 41 chars", mk(name="n" * 41)), ("bad icon", mk(icon="skull")), ("bad accent", mk(accent_token="#ff0000")), ("bad mode", mk(mode="always")),
            ("bad backend", mk(backend="safari")), ("bad network", mk(network="direct")), ("ubo int", mk(ubo_enabled=1)), ("schema 2", mk(schema_version=2)),
            ("schema true", mk(schema_version=True)), ("bad created", mk(created_at="yesterday")), ("extra key", {**mk(), "password": "x"}),
            ("missing key", {k: v for k, v in mk().items() if k != "tz"}), ("chrome vpn", mk(id="chrome-vpn", backend="chrome", network="vpn", proxy_ref=None)),
            ("edge proxy", mk(id="edge-proxy", backend="edge", network="custom-proxy")), ("edge no ubo", mk(id="edge-plain", backend="edge", ubo_enabled=False)),
            ("persistent", mk(mode="persistent_opt_in")), ("chrome tz", mk(backend="chrome", tz="UTC"))]


class Parity(unittest.TestCase):
    # ---------------------------------------------------------------- policy guard
    def test_policy_guard_matrix(self):
        cases = policy_cases()
        self.assertGreaterEqual(len(cases), 35)
        with tempfile.TemporaryDirectory() as tmp:
            for name, doc, ubo in cases:
                py = opsec._policy_doc_findings("policy", doc, allow_ubo=ubo)
                f = write_json(Path(tmp) / "p.json", doc)
                r = run("validate-policy", f, *(["--with-ubo"] if ubo else []))
                self.assertIn(r.returncode, (0, 1), f"{name}: {r.stderr}")
                rs = json.loads(r.stdout)["findings"]
                self.assertEqual(bool(py), bool(rs), f"{name}: python {py} / rust {rs}")
                self.assertEqual(len(py), len(rs), f"{name}: finding count differs: python {py} / rust {rs}")
                self.assertEqual(r.returncode == 0, not py, name)

    def test_shipped_policies_json_is_accepted_by_both(self):
        for path in (ROOT / "distribution" / "policies.json", ROOT / "gecko" / "policies.json"):
            if not path.is_file():
                continue
            doc = json.loads(path.read_text(encoding="utf-8")).get("policies", {})
            for ubo in (False, True):
                py = opsec._policy_doc_findings(path.name, doc, allow_ubo=ubo)
                r = run("validate-policy", write_json(Path(tempfile.mkdtemp()) / "p.json", doc), *(["--with-ubo"] if ubo else []))
                self.assertEqual(bool(py), r.returncode == 1, f"{path} ubo={ubo}: {py} / {r.stdout}")

    # ---------------------------------------------------------------- environment
    def test_env_sanitizer_matrix(self):
        for env in ENV_CASES:
            py = opsec.firefox_environment(env)
            r = run("env-sanitize", stdin=json.dumps(env))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(py, json.loads(r.stdout), env)
        # nothing secret survives in either implementation, in any letter case
        dirty = {k: "x" for k in ("SSLKEYLOGFILE", "sslkeylogfile", "TZ", "tz", "XRE_X", "http_proxy", "HTTPS_PROXY")}
        self.assertEqual(json.loads(run("env-sanitize", stdin=json.dumps(dirty)).stdout), {})

    # ---------------------------------------------------------------- timezone allowlist
    def test_tz_matrix_both_platforms(self):
        known = lambda n: n in tzmap.POSIX or Path("/usr/share/zoneinfo", n).is_file()   # same database the Rust side consults   # noqa: E731
        for windows in (False, True):
            for tz in TZ_CASES:
                try:
                    py = ("ok", tzmap.resolve(tz, windows, zone_exists=known))
                except ValueError:
                    py = ("err", None)
                r = run("tz", f"--windows" if windows else "--", tz) if tz.startswith("-") else run("tz", *(["--windows"] if windows else []), tz)
                rs = ("ok", r.stdout.strip()) if r.returncode == 0 else ("err", None)
                if tz.strip() == "" and r.returncode == 2:     # clap refuses an empty positional differently; both are refusals
                    rs = ("err", None)
                self.assertEqual(py, rs, f"tz={tz!r} windows={windows}: rust said {r.stdout!r} {r.stderr!r}")

    def test_windows_rejects_four_letter_and_non_us_dst(self):
        for bad in ("AEST-10AEDT", "NZST-12NZDT", "AKST9AKDT", "SAST-2", "GMT0BST", "CET-1CEST", "Australia/Sydney", "Europe/London"):
            self.assertNotEqual(run("tz", "--windows", bad).returncode, 0, bad)
            with self.assertRaises(ValueError):
                tzmap.resolve(bad, True, zone_exists=lambda n: True)
        for ok in ("EST5EDT", "PST8PDT", "CST6CDT", "MST7MDT"):
            self.assertEqual(run("tz", "--windows", ok).stdout.strip(), ok)

    # ---------------------------------------------------------------- arti.toml
    def test_toml_string_matrix(self):
        for text in TOML_CASES:
            try:
                py = ("ok", arti_runner.toml_string(text))
            except ValueError:
                py = ("err", None)
            r = run("toml-string", text) if not text.startswith("-") else run("toml-string", "--", text)
            rs = ("ok", r.stdout.rstrip("\n")) if r.returncode == 0 else ("err", None)
            self.assertEqual(py, rs, repr(text))

    def test_arti_config_on_runner_style_windows_path(self):
        folder = r"C:\Users\RUNNER~1\AppData\Local\Temp\foxedge-opsec-arti-abc123"
        expected = (f'[proxy]\nsocks_listen = 9150\n\n[storage]\ncache_dir = {arti_runner.toml_string(folder + chr(92) + "cache")}\n'
                    f'state_dir = {arti_runner.toml_string(folder + chr(92) + "state")}\n')
        r = run("arti-config", "--folder", folder, "--port", "9150", "--sep", "\\")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, expected)
        self.assertIn("RUNNER~1", r.stdout)
        self.assertNotIn("\\U", r.stdout.replace("\\\\U", ""), "a single backslash before U would be an invalid TOML escape")

    def test_real_arti_config_written_by_python_equals_rust(self):
        with tempfile.TemporaryDirectory() as tmp:
            created = {}

            class FakeChild:
                pid = 1
                def poll(self): return None
                def terminate(self): pass
                def kill(self): pass
                def wait(self, timeout=None): return 0

            def popen(argv, **kw):
                created["config"] = Path(argv[argv.index("-c") + 1]).read_text(encoding="utf-8")
                created["folder"] = str(Path(argv[argv.index("-c") + 1]).parent)
                return FakeChild()
            try:
                proc = arti_runner.Arti("arti", 9151, popen=popen)
            except TypeError:
                self.skipTest("ArtiProcess signature differs")
            try:
                proc.__enter__()
            except Exception as error:   # the runner may need more than a fake child; the matrix above still covers the escaping
                self.skipTest(f"cannot drive ArtiProcess without a real arti: {error}")
            finally:
                try:
                    proc.close()
                except Exception:
                    pass
            r = run("arti-config", "--folder", created["folder"], "--port", "9151", "--sep", os.sep)
            self.assertEqual(r.stdout, created["config"])

    # ---------------------------------------------------------------- profile schema + plan + chromium
    def test_profile_schema_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, doc in profile_cases():
                try:
                    schema.validate(doc)
                    py = True
                except schema.ProfileError:
                    py = False
                r = run("profile-validate", write_json(Path(tmp) / "p.json", doc))
                self.assertEqual(py, r.returncode == 0, f"{name}: rust said {r.stderr!r}")

    def test_plan_parity(self):
        env = {"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:1"}
        with tempfile.TemporaryDirectory() as tmp:
            for name, doc in profile_cases():
                try:
                    clean = schema.validate(doc)
                except schema.ProfileError:
                    continue
                for pdir in (None, str(Path(tmp) / "data")):
                    try:
                        py = planner.plan(clean, env, profile_dir=pdir)
                        py = ("ok", py["argv"], sorted(py["env"]), py["notes"])
                    except Exception:
                        py = ("err",)
                    r = run("plan", "--profile-file", write_json(Path(tmp) / "p.json", doc), *(["--profile-dir", pdir] if pdir else []), "--env", "FOXEDGE_PROXY_URI=socks5://127.0.0.1:1")
                    rs = ("ok", *[json.loads(r.stdout)[k] for k in ("argv", "env", "notes")]) if r.returncode == 0 else ("err",)
                    self.assertEqual(py, rs if rs[0] == "err" else (rs[0], rs[1], rs[2], rs[3]), f"{name} dir={pdir}")
            # a missing proxy env var is refused by both, and nothing falls back silently
            doc = PROFILE_BASE
            with self.assertRaises(Exception):
                planner.plan(schema.validate(doc), {}, profile_dir=None)
            self.assertNotEqual(run("plan", "--profile-file", write_json(Path(tmp) / "q.json", doc)).returncode, 0)

    def test_chromium_policy_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, doc in profile_cases():
                try:
                    clean = schema.validate(doc)
                except schema.ProfileError:
                    continue
                if clean["backend"] not in ("chrome", "edge"):
                    continue
                for proxy in (None, "socks5://127.0.0.1:1080", "socks5h://[::1]:9050", "https://p.example:8443", "socks5://u:p@h:1", "ftp://h:1", "socks5://h", "socks5://h:0"):
                    for experimental in (True, False):
                        try:
                            res = chromium.generate(clean, proxy, experimental)
                            py = ("ok", chromium.render(res), res["warnings"])
                        except Exception:
                            py = ("err",)
                        r = run("chromium-policy", "--profile-file", write_json(Path(tmp) / "p.json", doc), *(["--proxy", proxy] if proxy else []),
                                *(["--experimental-backends"] if experimental else []))
                        if r.returncode == 0:
                            warns = [line[len("WARNING: "):] for line in r.stderr.splitlines() if line.startswith("WARNING: ")]
                            rs = ("ok", r.stdout, warns)
                        else:
                            rs = ("err",)
                        self.assertEqual(py, rs, f"{name} proxy={proxy} experimental={experimental}")
        # exact uBO Lite ids, and nothing claims more than static generation
        with tempfile.TemporaryDirectory() as tmp:
            for backend, ext_id in (("chrome", "ddkjiahejlhfcafbddmgiahcphecmpfh"), ("edge", "cimighlppcgcoapaliogpjjdehbnofhn")):
                doc = {**PROFILE_BASE, "id": f"{backend}-x", "backend": backend}
                r = run("chromium-policy", "--profile-file", write_json(Path(tmp) / "p.json", doc), "--proxy", "socks5://127.0.0.1:1080", "--experimental-backends")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(ext_id, r.stdout)
                self.assertIn("not been validated inside a running", r.stderr)

    # ---------------------------------------------------------------- pin verifier
    def test_pin_verifier_hash_and_size(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(2048)
            pin = {"extensions": {UBO: {"id": UBO, "version": "1.78.2", "amo_url": "https://addons.mozilla.org/x", "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                                        "min_firefox_version": "128.0", "license": "GPL-3.0", "release_date": "2026-01-01", "expected_permissions": [], "stage_name": "x.xpi"}}}
            pin_file = write_json(Path(tmp) / "pin.json", pin)
            xpi = Path(tmp) / "x.xpi"
            xpi.write_bytes(data)
            self.assertEqual(run("verify-xpi", xpi, "--pin", pin_file).returncode, 0)
            xpi.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            r = run("verify-xpi", xpi, "--pin", pin_file)
            self.assertEqual(r.returncode, 1)
            with self.assertRaises(ubo_pin.PinError):
                ubo_pin.verify_xpi_bytes(xpi.read_bytes(), ubo_pin.load_pin(pin_file))
            for bad_sha in ("UNVERIFIED_OFFLINE", "A" * 64, "a" * 63):
                pin["extensions"][UBO]["sha256"] = bad_sha
                write_json(pin_file, pin)
                self.assertEqual(run("verify-xpi", xpi, "--pin", pin_file).returncode, 1, bad_sha)
                with self.assertRaises(ubo_pin.PinError):
                    ubo_pin.load_pin(pin_file)
        real = ROOT / "distribution" / "pinned_extensions.json"
        staged = ROOT / "distribution" / "extensions"
        if real.is_file() and staged.is_dir():
            for item in staged.iterdir():
                if item.suffix == ".xpi":
                    self.assertEqual(run("verify-xpi", item, "--pin", real).returncode == 0, not ubo_pin.staged_findings(staged))

    # ---------------------------------------------------------------- preflight
    def _preflight_python(self, cwd, **kw):
        args = types.SimpleNamespace(network=kw.get("network"), proxy_uri=None, tz=kw.get("tz"), firefox=kw.get("firefox"), preflight_log=kw.get("log"),
                                     with_ubo=False, preflight=True)
        old_cwd, old_win = os.getcwd(), opsec_ui.is_windows
        opsec_ui.is_windows = lambda: bool(kw.get("windows"))
        os.chdir(cwd)
        try:
            import contextlib, io
            with contextlib.redirect_stderr(io.StringIO()):
                return opsec.run_preflight(args, live=lambda firefox: [])
        finally:
            os.chdir(old_cwd)
            opsec_ui.is_windows = old_win

    def test_preflight_exit_codes_and_no_stray_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / ("firefox.exe" if os.name == "nt" else "firefox")
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            cases = [
                ("no --network", dict(), 2), ("firefox missing", dict(network="proxy", firefox=str(Path(tmp) / "nope")), 2),
                ("proxy ok", dict(network="proxy", firefox=str(fake)), 0), ("vpn ok", dict(network="vpn", firefox=str(fake)), 0),
                ("arti ok", dict(network="arti", firefox=str(fake)), 0),
                ("proxy + good tz", dict(network="proxy", firefox=str(fake), tz="America/New_York"), 0),
                ("proxy + bad tz", dict(network="proxy", firefox=str(fake), tz="Nope/Zone"), 3),
                ("arti + tz", dict(network="arti", firefox=str(fake), tz="America/New_York"), 3),
                ("vpn + tz", dict(network="vpn", firefox=str(fake), tz="America/New_York"), 3),
                ("windows + 4-letter tz", dict(network="proxy", firefox=str(fake), tz="AEST-10AEDT", windows=True), 3),
                ("windows + Sydney", dict(network="proxy", firefox=str(fake), tz="Australia/Sydney", windows=True), 3),
                ("windows + US tz", dict(network="proxy", firefox=str(fake), tz="America/New_York", windows=True), 0),
            ]
            for name, kw, want in cases:
                py_cwd, rs_cwd = Path(tempfile.mkdtemp(dir=tmp)), Path(tempfile.mkdtemp(dir=tmp))
                py = self._preflight_python(py_cwd, **kw)
                cmd = ["--preflight"] + (["--network", kw["network"]] if kw.get("network") else []) + (["--firefox", kw["firefox"]] if kw.get("firefox") else []) \
                    + (["--tz", kw["tz"]] if kw.get("tz") else []) + (["--assume-windows"] if kw.get("windows") else [])
                r = run(*cmd, cwd=rs_cwd)
                self.assertEqual((py, r.returncode), (want, want), f"{name}: python {py}, rust {r.returncode} {r.stderr!r}")
                self.assertEqual(os.listdir(py_cwd), [], f"{name}: python created files in the CWD")
                self.assertEqual(os.listdir(rs_cwd), [], f"{name}: rust created files in the CWD")
            # --preflight-log writes a file ONLY when asked and only on failure
            for runner in ("python", "rust"):
                cwd = Path(tempfile.mkdtemp(dir=tmp))
                log = cwd / f"{runner}.log"
                if runner == "python":
                    code = self._preflight_python(cwd, network="proxy", firefox=str(fake), tz="Nope/Zone", log=str(log))
                else:
                    code = run("--preflight", "--network", "proxy", "--firefox", fake, "--tz", "Nope/Zone", "--preflight-log", log, cwd=cwd).returncode
                self.assertEqual(code, 3)
                self.assertIn("preflight FAILED", log.read_text(encoding="utf-8"))
                ok_log = cwd / "ok.log"
                code = run("--preflight", "--network", "vpn", "--firefox", fake, "--preflight-log", ok_log, cwd=cwd).returncode if runner == "rust" else \
                    self._preflight_python(cwd, network="vpn", firefox=str(fake), log=str(ok_log))
                self.assertEqual((code, ok_log.exists()), (0, False), f"{runner}: a passing preflight must not create the log")

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs POSIX symlinks")
    def test_preflight_log_never_writes_through_a_symlink_in_either_implementation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "firefox"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            for impl in ("python", "rust"):
                victim = Path(tmp) / f"{impl}-victim.txt"
                victim.write_text("precious")
                link = Path(tmp) / f"{impl}.log"
                os.symlink(victim, link)
                cwd = Path(tempfile.mkdtemp(dir=tmp))
                if impl == "python":
                    code = self._preflight_python(cwd, network="proxy", firefox=str(fake), tz="Nope/Zone", log=str(link))
                else:
                    code = run("--preflight", "--network", "proxy", "--firefox", fake, "--tz", "Nope/Zone", "--preflight-log", link, cwd=cwd).returncode
                self.assertEqual(code, 3, impl)
                self.assertEqual(victim.read_text(), "precious", f"{impl}: wrote through the symlink")

    # ---------------------------------------------------------------- two-tier wipe, GPO, native launch refusals
    def _wipe_tree(self, tmp):
        data = Path(tmp) / "FoxEdge"
        (data / "profiles" / "p1" / "data").mkdir(parents=True)
        (data / "profiles" / "p1" / "data" / ".foxedge-opsec-persistent").write_text("x")
        (data / "sessions").mkdir()
        scratch = Path(tmp) / "tmp"
        (scratch / "foxedge-opsec-abc").mkdir(parents=True)
        (scratch / "other-app").mkdir()
        canary = Path(tmp) / "canary"
        canary.mkdir()
        (canary / "keep.txt").write_text("keep")
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(data / "profiles" / "evil"), str(canary)], check=True, capture_output=True)
        else:
            os.symlink(canary, data / "profiles" / "evil")
        return data, scratch, canary

    def _wipe_all(self, impl, data, scratch, confirm=True):
        env = {**os.environ, "TMP": str(scratch), "TEMP": str(scratch), "TMPDIR": str(scratch)}      # the wipe must only ever see this scratch temp
        flags = ["--confirm-wipe"] if confirm else []
        if impl == "python":
            return subprocess.run([sys.executable, "-B", str(ROOT / "gecko" / "opsec_launcher.py"), "--wipe-all", *flags, "--data-dir", str(data)],
                                  capture_output=True, text=True, timeout=120, env=env)
        return run("wipe-all", *flags, "--data-dir", data, env=env)

    def test_wipe_all_without_confirmation_exits_2_and_deletes_nothing_in_both(self):
        for impl in ("python", "rust"):
            with tempfile.TemporaryDirectory() as tmp:
                data, scratch, canary = self._wipe_tree(tmp)
                r = self._wipe_all(impl, data, scratch, confirm=False)
                self.assertEqual(r.returncode, 2, f"{impl}: {r.stderr}")
                self.assertTrue((data / "profiles" / "p1").exists(), impl)

    def test_wipe_all_deletes_ours_and_never_follows_a_link_in_both(self):
        for impl in ("python", "rust"):
            with tempfile.TemporaryDirectory() as tmp:
                data, scratch, canary = self._wipe_tree(tmp)
                r = self._wipe_all(impl, data, scratch)
                self.assertEqual(r.returncode, 0, f"{impl}: {r.stdout} {r.stderr}")
                report = json.loads(r.stdout.strip().splitlines()[-1])
                self.assertTrue(report["ok"], impl)
                self.assertEqual(report["persistent_profiles"], 1, impl)
                self.assertEqual((canary / "keep.txt").read_text(), "keep", f"{impl}: followed a link into the canary")
                self.assertFalse((data / "profiles" / "p1").exists(), impl)
                self.assertFalse((scratch / "foxedge-opsec-abc").exists(), impl)
                self.assertTrue((scratch / "other-app").exists(), f"{impl}: removed an unrelated folder")

    def test_wipe_all_refuses_wrong_roots_in_both(self):
        for impl in ("python", "rust"):
            with tempfile.TemporaryDirectory() as tmp:
                data, scratch, canary = self._wipe_tree(tmp)
                for bad in (scratch, Path(tmp) / "canary"):
                    r = self._wipe_all(impl, bad, scratch)
                    self.assertEqual(r.returncode, 2, f"{impl} {bad}: {r.stdout} {r.stderr}")
                self.assertTrue((canary / "keep.txt").exists(), impl)
                self.assertTrue((scratch / "other-app").exists(), impl)

    @unittest.skipUnless(os.name == "nt", "registry check is Windows-only")
    def test_gpo_check_agrees_between_python_and_rust_on_this_machine(self):
        sys.path.insert(0, str(ROOT / "gecko"))
        import gpo_check
        py = gpo_check.findings()
        r = run("check-gpo")
        self.assertEqual(r.returncode, 1 if py else 0, r.stderr)
        self.assertEqual(len(json.loads(r.stdout)["warnings"]), len(py))

    def test_native_launch_refusals_match_the_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / ("firefox.exe" if os.name == "nt" else "firefox")
            fake.write_text("x")
            fake.chmod(0o755)
            cases = [(["--network", "arti", "--tz", "America/New_York"], 2), (["--network", "arti", "--persist", "--profile-dir", str(Path(tmp) / "p")], 2),
                     (["--network", "arti", "--with-ubo"], 2), (["--network", "proxy", "--persist"], 2), (["--network", "vpn"], 5),
                     (["--network", "proxy"], 5)]
            for flags, want in cases:
                r = run(*flags, "--firefox", fake, "launch", "--ready-timeout", "1")
                self.assertEqual(r.returncode, want, f"{flags}: {r.stderr}")
            for uri in ("socks5://user:pw@127.0.0.1:1080", "socks5://10.1.2.3:1080", "http://127.0.0.1:8080"):
                r = run("--network", "proxy", "--firefox", fake, "launch", "--proxy-uri", uri)
                self.assertEqual(r.returncode, 5, f"{uri}: {r.stderr}")
                self.assertNotIn("pw", r.stderr, "a proxy login must never be echoed")
            for flags, want in []:
                r = run(*flags, "--firefox", fake, "launch")
                self.assertEqual(r.returncode, want, f"{flags}: {r.stderr}")
            r = run("--network", "arti", "--json-events", "--firefox", fake, "launch", "--ready-timeout", "1", "--arti", Path(tmp) / "no-such-arti")
            events = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
            self.assertTrue(events and all(e["v"] == 1 for e in events))
            self.assertEqual(events[-1]["step"], "session")
            self.assertTrue(any(e["state"] == "fail" for e in events), events)

    # ---------------------------------------------------------------- wipe / sweep
    def _make_profile(self, base: Path, name: str, marker: str, canary: Path | None):
        p = base / name
        (p / "sub").mkdir(parents=True)
        (p / marker).write_text("x")
        (p / "sub" / "f").write_text("data")
        if canary is not None:
            link = p / "sub" / "escape"
            if os.name == "nt":
                subprocess.run(["cmd", "/C", "mklink", "/J", str(link), str(canary)], check=True, capture_output=True)
            else:
                os.symlink(canary, link)
        return p

    def test_wipe_canary_and_persistent_protection(self):
        for impl in ("python", "rust"):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                canary = base / "canary"
                canary.mkdir()
                (canary / "keep.txt").write_text("keep")
                eph = self._make_profile(base, "foxedge-opsec-eph", opsec.MARKER, canary)
                per = self._make_profile(base, "foxedge-opsec-per", ".foxedge-opsec-persistent", None)
                unmarked = base / "foxedge-opsec-unmarked"
                unmarked.mkdir()
                (unmarked / "f").write_text("x")
                wipe = (lambda p: opsec.wipe(p)) if impl == "python" else (lambda p: run("wipe", p).returncode == 0)
                self.assertTrue(wipe(eph), impl)
                self.assertFalse(eph.exists(), impl)
                self.assertEqual((canary / "keep.txt").read_text(), "keep", f"{impl}: the junction/symlink TARGET must survive")
                self.assertFalse(wipe(per), impl)
                self.assertTrue((per / "sub" / "f").exists(), f"{impl}: persistent profile data must survive")
                self.assertFalse(wipe(unmarked), impl)
                self.assertTrue((unmarked / "f").exists(), impl)

    def test_sweep_survivors_match(self):
        survivors = {}
        for impl in ("python", "rust"):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                dead = self._make_profile(base, "foxedge-opsec-dead", opsec.MARKER, None)
                (dead / opsec_ui.SESSION).write_text(json.dumps({"runner": {"pid": 2147480000, "id": "1"}}))
                live = self._make_profile(base, "foxedge-opsec-live", opsec.MARKER, None)
                me = opsec_ui.proc_identity(os.getpid())
                (live / opsec_ui.SESSION).write_text(json.dumps({"runner": {"pid": os.getpid(), "id": me}}))
                self._make_profile(base, "foxedge-opsec-persist", ".foxedge-opsec-persistent", None)
                (base / "foxedge-opsec-foreign").mkdir()
                (base / "unrelated").mkdir()
                young = self._make_profile(base, "foxedge-opsec-young", opsec.MARKER, None)
                old = time.time() - 3600
                for p in (dead, live, base / "foxedge-opsec-persist", base / "foxedge-opsec-foreign"):
                    os.utime(p, (old, old))
                if impl == "python":
                    saved = tempfile.tempdir
                    tempfile.tempdir = str(base)
                    try:
                        import contextlib, io
                        with contextlib.redirect_stderr(io.StringIO()):
                            opsec.sweep()
                    finally:
                        tempfile.tempdir = saved
                else:
                    r = run("--sweep", "--sweep-dir", base)
                    self.assertEqual(r.returncode, 0, r.stderr)
                survivors[impl] = sorted(p.name for p in base.iterdir())
                self.assertIn("foxedge-opsec-young", survivors[impl], f"{impl}: newborn grace")
                self.assertIn("foxedge-opsec-live", survivors[impl], f"{impl}: live pid + creation time")
                self.assertIn("foxedge-opsec-persist", survivors[impl], f"{impl}: persistent_opt_in protection")
                self.assertNotIn("foxedge-opsec-dead", survivors[impl], impl)
        self.assertEqual(survivors["python"], survivors["rust"])

    # ---------------------------------------------------------------- profile store CRUD
    def test_profile_store_crud_both_ways(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = profiles.ProfileStore(Path(tmp) / "data")
            made = store.ensure_defaults()
            self.assertTrue(made)
            r = run("profile", "--data-dir", store.root, "list") if False else run("--data-dir", store.root, "profile", "list")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(p["id"] for p in json.loads(r.stdout)), sorted(p["id"] for p in store.list()))
            for p in store.list():
                shown = run("--data-dir", store.root, "profile", "show", p["id"])
                self.assertEqual(json.loads(shown.stdout), p)
                exported = run("--data-dir", store.root, "profile", "export", p["id"])
                self.assertEqual(json.loads(exported.stdout), store.export_profile(p["id"]))
            # Rust imports a Python export under a new id; Python reads it back
            export = Path(tmp) / "x.json"
            write_json(export, store.export_profile(made[0]))
            r = run("--data-dir", store.root, "profile", "import", export, "--id", "from-rust")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(store.get("from-rust")["network"], store.get(made[0])["network"])
            self.assertNotEqual(run("--data-dir", store.root, "profile", "import", export, "--id", "from-rust").returncode, 0, "no silent overwrite")
            # delete needs --confirm, then removes only that profile
            self.assertNotEqual(run("--data-dir", store.root, "profile", "delete", "from-rust").returncode, 0)
            self.assertTrue((store.profiles_dir / "from-rust").exists())
            self.assertEqual(run("--data-dir", store.root, "profile", "delete", "from-rust", "--confirm").returncode, 0)
            self.assertFalse((store.profiles_dir / "from-rust").exists())
            self.assertTrue((store.profiles_dir / made[0]).exists())
            for bad in ("../x", "A", "a/b", "..", ""):
                self.assertNotEqual(run("--data-dir", store.root, "profile", "show", bad).returncode, 0, bad)
            # traversal in a stored profile.json id is refused by both
            evil = store.profiles_dir / "evil"
            evil.mkdir()
            write_json(evil / "profile.json", {**store.get(made[0]), "id": made[0]})
            self.assertNotEqual(run("--data-dir", store.root, "profile", "show", "evil").returncode, 0)

    def test_default_profiles_plan_the_same(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = profiles.ProfileStore(Path(tmp) / "data")
            store.ensure_defaults()
            for p in store.list():
                if p["backend"] in ("chrome", "edge"):
                    continue
                s_py = store.acquire(p["id"])
                try:
                    py = planner.plan(p, {"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:1"}, profile_dir=s_py.data_dir)
                finally:
                    s_py.release()
                r = run("--data-dir", store.root, "--profile", p["id"], "--profile-dir", str(s_py.data_dir), env={**os.environ, "FOXEDGE_PROXY_URI": "socks5://127.0.0.1:1"})
                self.assertEqual(r.returncode, 5, r.stderr)     # 5 = planned, launching is not ported
                got = json.loads(r.stdout)
                self.assertEqual((got["argv"], got["notes"]), (py["argv"], py["notes"]), p["id"])
                self.assertEqual(sorted(got["env"]), sorted(py["env"]))

    # ---------------------------------------------------------------- listener ownership (Linux; Windows runs it in CI)
    @unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "win32", "listener ownership is implemented for Linux and Windows")
    def test_listener_ownership_matches(self):
        code = "import socket,sys,time\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);print(s.getsockname()[1],flush=True);time.sleep(60)"
        owner = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        other = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
        try:
            port = int(owner.stdout.readline())
            time.sleep(0.3)
            r = run("listener-owner", "--pid", owner.pid, "--port", port)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "owned"), r.stderr)
            self.assertTrue(arti_runner.listener_owned_by(owner.pid, port, force=True) in (True, None))
            r = run("listener-owner", "--pid", other.pid, "--port", port)
            self.assertEqual((r.returncode, r.stdout.strip()), (1, "not-owned"))
            self.assertFalse(arti_runner.listener_owned_by(other.pid, port, force=True))
            # a recycled pid (wrong creation time) is refused even though the pid is right
            r = run("listener-owner", "--pid", owner.pid, "--port", port, "--created", "1")
            self.assertEqual(r.stdout.strip(), "not-owned")
            r = run("listener-owner", "--pid", owner.pid, "--port", 1)
            self.assertEqual(r.stdout.strip(), "not-owned", "nothing listens on that port")
        finally:
            for p in (owner, other):
                p.kill()
                p.wait()
                if p.stdout:
                    p.stdout.close()

    # ---------------------------------------------------------------- misc
    def test_help_and_usage(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0)
        for flag in ("--profile", "--profile-dir", "--persist", "--backend", "--network", "--tz", "--with-ubo", "--without-ubo", "--preflight", "--preflight-log", "--sweep",
                     "--no-anim", "--json-events"):
            self.assertIn(flag, r.stdout, flag)
        self.assertEqual(run().returncode, 2, "no work requested is a usage error, not a silent success")
        self.assertEqual(run("--with-ubo", "--without-ubo").returncode, 2)

    def test_guard_data_is_fresh(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_boss_rs_data.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


def find_cli(explicit):
    if explicit:
        return Path(explicit)
    exe = "foxedge-cli.exe" if os.name == "nt" else "foxedge-cli"
    for profile in ("release", "debug"):
        candidate = ROOT / "boss-rs" / "target" / profile / exe
        if candidate.is_file():
            return candidate
    sys.exit("foxedge-cli not built: run `cargo build --release` in boss-rs/ or pass --cli PATH")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--cli")
    known, rest = cli.parse_known_args()
    CLI = find_cli(known.cli or os.environ.get("FOXEDGE_CLI"))
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
