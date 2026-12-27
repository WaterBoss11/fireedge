import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import prepare


class PrepareTests(unittest.TestCase):
    def test_addon_is_local_and_minimal(self):
        files = prepare.addon_files()
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(set(files), set(prepare.ASSETS) | {"manifest.json"} | {"tools/" + n for n in prepare.TOOL_ASSETS})
        self.assertEqual(manifest["chrome_url_overrides"]["newtab"], "index.html")
        for forbidden in ["permissions", "host_permissions", "optional_permissions",
                          "optional_host_permissions", "content_scripts", "background",
                          "web_accessible_resources", "experiment_apis"]:
            self.assertNotIn(forbidden, manifest)
        self.assertIn("connect-src 'none'", manifest["content_security_policy"]["extension_pages"])
        self.assertNotIn("Ctrl+Shift+P", files["app.js"].decode())
        self.assertIn("Open official Tor Browser separately", files["app.js"].decode())
        with tempfile.TemporaryDirectory() as folder:
            xpi = Path(folder) / "test.xpi"
            prepare.make_xpi(xpi)
            with zipfile.ZipFile(xpi) as z:
                self.assertEqual(set(z.namelist()), set(files))
                for name, expected in files.items():
                    self.assertEqual(z.read(name), expected)

    def test_icon_contains_expected_sizes_and_bytes(self):
        icon = prepare.ico()
        self.assertEqual(struct.unpack_from("<HHH", icon), (0, 1, 5))
        for i, size in enumerate((16, 32, 48, 128, 256)):
            w, h, *_, length, offset = struct.unpack_from("<BBBBHHII", icon, 6+i*16)
            self.assertEqual((w, h), (size % 256, size % 256))
            self.assertEqual(icon[offset:offset+length],
                             (prepare.REPO / "newtab" / f"edge-{size}.png").read_bytes())

    def test_patch_cannot_silently_skip_or_repeat_context(self):
        self.assertEqual(prepare.replace_once("a b", "a", "x"), "x b")
        for text in ("b", "a a"):
            with self.assertRaises(ValueError):
                prepare.replace_once(text, "a", "x")

    def test_no_install_or_existing_profile_dependency(self):
        prefs = prepare.PREFS
        for pref in ("permissions.default.camera", "permissions.default.microphone",
                     "permissions.default.geo", "permissions.default.desktop-notification"):
            self.assertEqual(prefs[pref], 2)
        self.assertEqual(prefs["network.cookie.cookieBehavior"], 5)   # Total Cookie Protection
        self.assertTrue(prefs["dom.security.https_only_mode"])
        self.assertNotIn("security.sandbox.content.level", prefs)
        self.assertNotIn("xpinstall.signatures.required", prefs)


if __name__ == "__main__":
    unittest.main()
