"""[NEW DRAFT] Offline checks for the daily-driver content-blocking policy. No network, nothing is downloaded."""
import json
from pathlib import Path
import unittest

import proxy

HERE = Path(__file__).resolve().parent
POLICY = json.loads((HERE / "policies.json").read_text())["policies"]
PRIVACY = json.loads((HERE / "privacy.json").read_text())
UBO, SB = "uBlock0@raymondhill.net", "sponsorBlocker@ajay.app"


UBO_FILE = json.loads((HERE / "ublock-managed-storage.json").read_text())


# Our own packages (built from this repo by scripts/bundle_*.py). Anything else with an .xpi name is third-party and refused.
FIRST_PARTY_XPI = ("fireedge-wallet-review.xpi", "fireedge-tab-freezer.xpi")


class PolicyHasNoExtensions(unittest.TestCase):
    """One signed binary serves Daily Driver and OPSEC: the install-wide policy may not install or configure add-ons."""
    def test_no_extension_keys(self):
        self.assertEqual(set(POLICY), {"DisableTelemetry", "DisableFirefoxStudies", "EnableTrackingProtection"})
        self.assertIs(POLICY["DisableTelemetry"], True)
        self.assertIs(POLICY["DisableFirefoxStudies"], True)
        text = (HERE / "policies.json").read_text()
        for word in ("ExtensionSettings", "3rdparty", "install_url", "addons.mozilla.org", "Extensions"):
            self.assertNotIn(word, text)

    def test_no_vendored_or_unsigned_third_party_code(self):
        root = HERE.parent
        names = [p.name.lower() for p in root.rglob("*") if ".git" not in p.parts and "node_modules" not in p.parts]
        self.assertEqual([n for n in names if n.endswith(".xpi") and n not in FIRST_PARTY_XPI], [])
        self.assertEqual([n for n in names if ("ublock" in n or "sponsorblock" in n) and n not in
                          ("sponsorblock-settings.json", "ublock-managed-storage.json")], [])
        self.assertNotIn("file:", (HERE / "policies.json").read_text())

    def test_daily_profile_provisions_the_extensions_instead(self):
        import daily_profile
        self.assertEqual(set(daily_profile.EXTENSIONS), {UBO, SB, daily_profile.WALLET, daily_profile.OPSEC_BUTTON})
        for ext_id in (UBO, SB):
            self.assertRegex(daily_profile.EXTENSIONS[ext_id]["amo"], r"^https://addons\.mozilla\.org/firefox/downloads/latest/[a-z0-9-]+/latest\.xpi$")
        self.assertIn("/ublock-origin/", daily_profile.EXTENSIONS[UBO]["amo"])
        self.assertIn("/sponsorblock/", daily_profile.EXTENSIONS[SB]["amo"])


class UblockManaged(unittest.TestCase):
    CFG = UBO_FILE["data"]

    def test_matches_upstream_managed_storage_schema(self):
        # Upstream platform/common/managed_storage.json: userSettings is [[name, value], ...] of STRINGS.
        self.assertEqual(set(self.CFG), {"toOverwrite", "userSettings"})
        for pair in self.CFG["userSettings"]:
            self.assertEqual(len(pair), 2)
            self.assertTrue(all(type(x) is str for x in pair), pair)
        self.assertEqual(set(self.CFG["toOverwrite"]), {"filterLists"})
        self.assertTrue(all(type(x) is str for x in self.CFG["toOverwrite"]["filterLists"]))

    def test_required_lists_and_cname_uncloaking(self):
        lists = set(self.CFG["toOverwrite"]["filterLists"])
        self.assertTrue({"easylist", "easyprivacy", "plowe-0", "ublock-filters", "ublock-badware", "ublock-privacy",
                         "ublock-quick-fixes", "ublock-unbreak"} <= lists, lists)
        settings = dict(self.CFG["userSettings"])
        self.assertEqual(settings["cnameUncloakEnabled"], "true")
        self.assertEqual(settings["hyperlinkAuditingDisabled"], "true")
        self.assertEqual(settings["prefetchingDisabled"], "true")

    def test_no_custom_list_urls(self):
        for entry in self.CFG["toOverwrite"]["filterLists"]:
            self.assertNotIn("/", entry, "only built-in list ids, never a URL")


class SponsorBlockSettings(unittest.TestCase):
    SB_CFG = json.loads((HERE / "sponsorblock-settings.json").read_text())

    def test_policy_does_not_pretend_to_configure_sponsorblock(self):
        # SponsorBlock's source has no chrome.storage.managed support: a 3rdparty block would be silently ignored.
        self.assertNotIn(SB, json.dumps(UBO_FILE), "no managed-storage file is written for SponsorBlock")

    def test_privacy_preserving_import_file(self):
        c = self.SB_CFG
        for key in ("trackViewCount", "trackViewCountInPrivate", "trackDownvotes", "trackDownvotesInPrivate",
                    "showDonationLink", "showUpsells", "showNewFeaturePopups", "allowExpirements",
                    "checkForUnlistedVideos", "testingServer"):
            self.assertIs(c[key], False, key)
        for forbidden in ("serverAddress", "userID", "invidiousInstances", "supportInvidious"):
            self.assertNotIn(forbidden, c, "the official server and no identity or mirrors")
        chosen = {s["name"]: s["option"] for s in c["categorySelections"]}
        for name in ("sponsor", "selfpromo", "interaction"):
            self.assertEqual(chosen[name], 2, "AutoSkip")        # CategorySkipOption: ShowOverlay 0, ManualSkip 1, AutoSkip 2
        self.assertEqual(len(chosen), len(c["categorySelections"]), "no duplicate categories")


class SafeBrowsingSplit(unittest.TestCase):
    """Safe Browsing is ON for the Daily Driver (privacy.json) and OFF in OPSEC (opsec_launcher), with zero conflicts."""
    KEYS = ["browser.safebrowsing." + n for n in ("malware.enabled", "phishing.enabled", "downloads.enabled",
                                                   "downloads.remote.enabled", "blockedURIs.enabled")]

    def test_enabled_in_the_daily_driver(self):
        for key in self.KEYS:
            self.assertIs(PRIVACY[key], True, key)
        import daily_profile
        prefs = daily_profile.daily_prefs(True)
        for key in self.KEYS:
            self.assertIs(prefs[key], True, key + " survives into the provisioned Daily Driver user.js")
        for url_key in [k for k in PRIVACY if k.startswith("browser.safebrowsing.provider.")]:
            self.fail("privacy.json must not redirect or blank the Safe Browsing providers: " + url_key)

    def test_disabled_in_opsec_and_declared_as_the_only_difference(self):
        import opsec_launcher as opsec
        final = opsec.build_prefs("tor", "127.0.0.1", 9050)
        for key in self.KEYS:
            self.assertIs(final[key], False, key)
        self.assertEqual(set(opsec.OPSEC_OVERRIDES), set(self.KEYS) | {"browser.sessionstore.max_tabs_undo"})
        rows = opsec.zero_leak_audit("tor", "127.0.0.1", 9050, system_paths=())
        self.assertEqual([r for r in rows if r[0] == "FAIL"], [])

    def test_does_not_touch_the_proxy_layer(self):
        prefs = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        self.assertFalse([k for k in prefs if "safebrowsing" in k])
        self.assertEqual(proxy.audit(PRIVACY | prefs), [], "Safe Browsing on does not trip the fail-closed proxy audit")
        self.assertEqual(proxy.audit(PRIVACY | prefs | {k: False for k in self.KEYS}), [])

    def test_install_policy_does_not_override_it(self):
        self.assertNotIn("SafeBrowsing", json.dumps(POLICY))
        self.assertNotIn("safebrowsing", (HERE / "policies.json").read_text().lower())


class NativeGeckoLayer(unittest.TestCase):
    def test_required_prefs(self):
        want = {"network.cookie.cookieBehavior": 5, "browser.contentblocking.category": "strict",
                "privacy.query_stripping.enabled": True, "privacy.query_stripping.enabled.pbmode": True,
                "privacy.bounceTrackingProtection.mode": 1, "privacy.globalprivacycontrol.enabled": True,
                "privacy.globalprivacycontrol.functionality.enabled": True, "beacon.enabled": False,
                "browser.send_pings": False, "network.prefetch-next": False, "network.dns.disablePrefetch": True,
                "network.http.speculative-parallel-limit": 0, "browser.urlbar.speculativeConnect.enabled": False,
                "network.predictor.enable-prefetch": False}
        for key, value in want.items():
            self.assertEqual(PRIVACY[key], value, key)
            self.assertIs(type(PRIVACY[key]), type(value), key)

    def test_no_conflict_with_proxy_layer(self):
        prefs = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        for key in set(PRIVACY) & set(prefs):
            self.assertEqual((PRIVACY[key], type(PRIVACY[key])), (prefs[key], type(prefs[key])), key)
        merged = PRIVACY | prefs
        self.assertEqual(proxy.audit(merged), [])
        self.assertFalse([k for k in PRIVACY if k.startswith("network.proxy.")], "privacy.json must not set a proxy")

    def test_no_pref_is_listed_twice_or_with_a_contradicting_policy(self):
        raw = (HERE / "privacy.json").read_text()
        pairs = json.loads(raw, object_pairs_hook=lambda p: p)
        self.assertEqual(len({k for k, _ in pairs}), len(pairs), "duplicate key in privacy.json")
        self.assertIs(POLICY["EnableTrackingProtection"]["Value"], True)
        self.assertIs(PRIVACY["privacy.trackingprotection.enabled"], True)
        self.assertIs(PRIVACY["datareporting.healthreport.uploadEnabled"], False)


if __name__ == "__main__":
    unittest.main()
