"""[NEW DRAFT] Offline checks for the daily-driver content-blocking policy. No network, nothing is downloaded."""
import json
from pathlib import Path
import unittest

import proxy

HERE = Path(__file__).resolve().parent
POLICY = json.loads((HERE / "policies.json").read_text())["policies"]
PRIVACY = json.loads((HERE / "privacy.json").read_text())
UBO, SB = "uBlock0@raymondhill.net", "sponsorBlocker@ajay.app"


class Extensions(unittest.TestCase):
    def test_only_the_two_extensions_from_official_amo(self):
        settings = POLICY["ExtensionSettings"]
        self.assertEqual(set(settings), {UBO, SB})
        for ext_id, entry in settings.items():
            self.assertIn(entry["installation_mode"], ("normal_installed", "force_installed"), ext_id)
            url = entry["install_url"]
            self.assertRegex(url, r"^https://addons\.mozilla\.org/firefox/downloads/latest/[a-z0-9-]+/latest\.xpi$", ext_id)
            self.assertEqual(set(entry) - {"installation_mode", "install_url", "private_browsing"}, set())
        self.assertIn("/ublock-origin/", settings[UBO]["install_url"])
        self.assertIn("/sponsorblock/", settings[SB]["install_url"])

    def test_no_vendored_or_unsigned_third_party_code(self):
        root = HERE.parent
        names = [p.name.lower() for p in root.rglob("*") if ".git" not in p.parts and "node_modules" not in p.parts]
        self.assertEqual([n for n in names if n.endswith(".xpi") and n != "fireedge-wallet-review.xpi"], [])
        self.assertEqual([n for n in names if ("ublock" in n or "sponsorblock" in n) and n != "sponsorblock-settings.json"], [])
        self.assertNotIn("file:", (HERE / "policies.json").read_text())

    def test_policy_has_no_unknown_top_level_keys(self):
        self.assertEqual(set(POLICY), {"DisableTelemetry", "DisableFirefoxStudies", "EnableTrackingProtection",
                                       "ExtensionSettings", "3rdparty"})
        self.assertIs(POLICY["DisableTelemetry"], True)
        self.assertIs(POLICY["DisableFirefoxStudies"], True)
        self.assertEqual(set(POLICY["3rdparty"]["Extensions"]), {UBO}, "only uBlock Origin reads managed storage")


class UblockManaged(unittest.TestCase):
    CFG = POLICY["3rdparty"]["Extensions"][UBO]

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
        self.assertNotIn(SB, POLICY["3rdparty"]["Extensions"])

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
