"""[NEW DRAFT] Backend capability matrix, launch plans and the experimental Chrome/Edge policy generators. No browser is started."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import backends                                       # noqa: E402
from backends import chromium, plan as planner         # noqa: E402
from backends.capabilities import REGISTRY, check_profile   # noqa: E402
import profiles                                       # noqa: E402
from profiles.store import preset                     # noqa: E402


def prof(**over):
    doc = preset(id="p1", name="P", backend="firefox-esr", network="custom-proxy", proxy_ref="env:FOXEDGE_PROXY_URI")
    doc.update(over)
    return doc


class Matrix(unittest.TestCase):
    def test_truthful_capabilities(self):
        f, t, c, e = (REGISTRY[n] for n in ("firefox-esr", "tor-arti", "chrome", "edge"))
        self.assertTrue(f.supports_full_mv2_ubo and f.supports_wallet_xpi and f.supports_strict_dns_pin and f.supports_fpp and not f.supports_rfp)
        self.assertTrue(t.supports_rfp and not t.supports_full_mv2_ubo and not t.supports_wallet_xpi)
        for x in (c, e):
            self.assertFalse(any((x.supports_full_mv2_ubo, x.supports_rfp, x.supports_wallet_xpi, x.supports_strict_dns_pin, x.supports_fpp)))
            self.assertEqual((x.status_badge, x.production, x.ephemeral_wipe_grade), ("experimental", False, "none"))
        self.assertTrue(f.production and t.production)
        self.assertIn("Remote Settings", f.telemetry_floor)
        self.assertEqual(set(f.as_dict()), {"name", "supports_full_mv2_ubo", "supports_strict_dns_pin", "supports_rfp", "supports_fpp", "supports_wallet_xpi",
                                            "ephemeral_wipe_grade", "telemetry_floor", "status_badge", "production", "notes"})

    def test_unsupported_requests_fail_loudly_never_fall_back(self):
        for name in ("chrome", "edge"):
            with self.assertRaisesRegex(backends.CapabilityError, "full MV2 uBlock Origin"):
                check_profile(prof(backend=name), require_full_mv2_ubo=True)
            with self.assertRaisesRegex(backends.CapabilityError, "resistFingerprinting"):
                check_profile(prof(backend=name), require_rfp=True)
            with self.assertRaisesRegex(backends.CapabilityError, "wallet"):
                check_profile(prof(backend=name), require_wallet_xpi=True)
            with self.assertRaisesRegex(backends.CapabilityError, "wallet"):
                check_profile({**prof(backend=name), "wallet_enabled": True})
            with self.assertRaisesRegex(backends.CapabilityError, "DNS"):
                check_profile(prof(backend=name), require_strict_dns_pin=True)
            with self.assertRaisesRegex(backends.CapabilityError, "Tor/Arti networking"):
                check_profile({**prof(backend=name), "network": "tor-arti"})
        with self.assertRaisesRegex(backends.CapabilityError, "full MV2"):
            check_profile(prof(backend="tor-arti", network="tor-arti", proxy_ref=None), require_full_mv2_ubo=True)
        with self.assertRaises(backends.CapabilityError):
            check_profile({**prof(backend="tor-arti", network="tor-arti", proxy_ref=None), "ubo_enabled": True})
        with self.assertRaises(backends.CapabilityError):
            check_profile({**prof(backend="firefox-esr", network="tor-arti", proxy_ref=None)})
        with self.assertRaisesRegex(backends.CapabilityError, "unknown backend"):
            backends.capabilities("safari")

    def test_every_problem_is_listed_at_once(self):
        with self.assertRaises(backends.CapabilityError) as caught:
            check_profile({**prof(backend="chrome"), "wallet_enabled": True, "network": "tor-arti"}, require_full_mv2_ubo=True)
        text = str(caught.exception)
        for needle in ("full MV2", "resistFingerprinting", "wallet", "Tor/Arti"):
            self.assertIn(needle, text)

    def test_production_backends_accept_their_own_presets(self):
        for doc in profiles.default_profiles():
            check_profile(doc)


class Plans(unittest.TestCase):
    def test_firefox_custom_proxy_plan_keeps_the_login_out_of_argv(self):
        got = planner.plan(prof(ubo_enabled=True, tz="America/New_York"), {"FOXEDGE_PROXY_URI": "socks5://user:SECRET@h:1080"})
        self.assertEqual(got["argv"], ["--network", "proxy", "--tz", "America/New_York", "--with-ubo"])
        self.assertNotIn("SECRET", " ".join(got["argv"]))
        self.assertEqual(got["env"], {"FOXEDGE_PROXY_URI": "socks5://user:SECRET@h:1080"})

    def test_ubo_off_says_so_explicitly(self):
        self.assertIn("--without-ubo", planner.plan(prof(), {"FOXEDGE_PROXY_URI": "socks5://h:1"})["argv"])

    def test_tor_plan_has_no_tz_no_ubo_no_proxy(self):
        got = planner.plan(prof(backend="tor-arti", network="tor-arti", proxy_ref=None))
        self.assertEqual(got["argv"], ["--network", "arti", "--without-ubo"])
        self.assertEqual(got["env"], {})

    def test_vpn_plan(self):
        self.assertEqual(planner.plan(prof(network="vpn", proxy_ref=None))["argv"], ["--network", "vpn", "--without-ubo"])

    def test_missing_env_and_keychain_fail_loudly(self):
        with self.assertRaisesRegex(backends.CapabilityError, "not set"):
            planner.plan(prof(), {})
        with self.assertRaisesRegex(backends.CapabilityError, "keychain lookup is not implemented"):
            planner.plan(prof(proxy_ref="keychain:Home Proxy"), {})

    def test_chromium_profiles_cannot_be_launched(self):
        for name in ("chrome", "edge"):
            with self.assertRaisesRegex(backends.CapabilityError, "policy-only"):
                planner.plan(prof(backend=name), {"FOXEDGE_PROXY_URI": "socks5://h:1"})

    def test_wallet_plan_is_labelled_testnet(self):
        got = planner.plan(prof(wallet_enabled=True), {"FOXEDGE_PROXY_URI": "socks5://h:1"})
        self.assertTrue(any("testnet only" in n for n in got["notes"]))


class ChromiumPolicies(unittest.TestCase):
    PROXY = "socks5://127.0.0.1:9050"

    def test_needs_the_experimental_flag(self):
        for name in ("chrome", "edge"):
            with self.assertRaises(backends.ExperimentalBackendError):
                chromium.generate(prof(backend=name), self.PROXY)

    def test_chrome_policy_has_the_exact_ubo_lite_id_and_privacy_policies(self):
        out = chromium.generate(prof(backend="chrome", ubo_enabled=True), self.PROXY, experimental=True)
        p = out["policy"]
        self.assertEqual(p["ExtensionInstallForcelist"], ["ddkjiahejlhfcafbddmgiahcphecmpfh;https://clients2.google.com/service/update2/crx"])
        self.assertEqual(p["ProxySettings"], {"ProxyMode": "fixed_servers", "ProxyServer": "socks5://127.0.0.1:9050"})
        self.assertEqual(p["DnsOverHttpsMode"], "off")
        for key in ("SyncDisabled", "PasswordManagerEnabled", "MetricsReportingEnabled"):
            self.assertIn(key, p)
        self.assertIs(p["SyncDisabled"], True)
        self.assertIs(p["PasswordManagerEnabled"], False)
        json.dumps(p)

    def test_edge_policy_has_the_exact_ubo_lite_id_and_edge_extras(self):
        p = chromium.generate(prof(backend="edge", ubo_enabled=True), self.PROXY, experimental=True)["policy"]
        self.assertEqual(p["ExtensionInstallForcelist"], ["cimighlppcgcoapaliogpjjdehbnofhn;https://edge.microsoft.com/extensionwebstorebase/v1/crx"])
        self.assertEqual(p["DiagnosticData"], 0)
        self.assertIs(p["HubsSidebarEnabled"], False)

    def test_uBO_is_only_forced_when_the_profile_asks(self):
        for name in ("chrome", "edge"):
            self.assertNotIn("ExtensionInstallForcelist", chromium.generate(prof(backend=name), self.PROXY, experimental=True)["policy"])

    def test_warnings_are_honest_about_mv2_lite_and_experimental(self):
        for name, needle in (("chrome", "Chrome 138 (2025-07-24)"), ("edge", "MC1467356")):
            out = chromium.generate(prof(backend=name, ubo_enabled=True), self.PROXY, experimental=True)
            text = " ".join(out["warnings"])
            for must in (needle, "uBlock Origin Lite", "EXPERIMENTAL", "not re-verified", "not been validated inside a running"):
                self.assertIn(must, text)
            self.assertNotIn("anonymous", text.lower())
            self.assertNotIn("untraceable", text.lower())

    def test_credentials_in_the_proxy_are_refused(self):
        for bad in ("socks5://user:pw@h:1", "socks5://user@h:1", "h:1", "ftp://h:1", "socks5://h", "", "http://:80"):
            with self.assertRaises(backends.CapabilityError, msg=bad):
                chromium.generate(prof(backend="chrome"), bad, experimental=True)
        with self.assertRaises(backends.CapabilityError):
            chromium.generate(prof(backend="chrome"), None, experimental=True)

    def test_unsupported_requests_on_chromium_fail_loudly(self):
        for name in ("chrome", "edge"):
            with self.assertRaises(backends.CapabilityError):
                chromium.generate({**prof(backend=name), "wallet_enabled": True}, self.PROXY, experimental=True)
            with self.assertRaises(backends.CapabilityError):
                chromium.generate({**prof(backend=name), "network": "tor-arti"}, None, experimental=True)
        with self.assertRaises(backends.CapabilityError):
            chromium.generate(prof(), self.PROXY, experimental=True)

    def test_vpn_sets_no_proxy_and_warns(self):
        out = chromium.generate(prof(backend="chrome", network="vpn", proxy_ref=None), None, experimental=True)
        self.assertNotIn("ProxySettings", out["policy"])
        self.assertTrue(any("kill switch" in w for w in out["warnings"]))

    def test_ipv6_proxy_is_bracketed_and_output_is_valid_json(self):
        out = chromium.generate(prof(backend="chrome"), "socks5://[::1]:9050", experimental=True)
        self.assertEqual(out["policy"]["ProxySettings"]["ProxyServer"], "socks5://[::1]:9050")
        self.assertEqual(json.loads(chromium.render(out)), out["policy"])


if __name__ == "__main__":
    unittest.main()
