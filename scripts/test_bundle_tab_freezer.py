"""[NEW DRAFT] bundle_tab_freezer: deterministic, separate from the wallet XPI, contents are the extension and nothing else."""
import hashlib
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bundle_tab_freezer as b


class Bundle(unittest.TestCase):
    def test_deterministic(self):
        self.assertEqual(b.build(), b.build())

    def test_contents(self):
        z = zipfile.ZipFile(io.BytesIO(b.build()))
        names = z.namelist()
        self.assertEqual(names, sorted(names))
        for need in ("manifest.json", "background.js", "freezer-core.js", "content.js", "frozen.html", "frozen.js", "frozen.css"):
            self.assertIn(need, names)
        self.assertNotIn("README.md", names)
        self.assertTrue(all("/" not in n for n in names))
        self.assertTrue(all(i.date_time == (2000, 1, 1, 0, 0, 0) for i in z.infolist()))
        manifest = json.loads(z.read("manifest.json"))
        self.assertEqual(manifest["browser_specific_settings"]["gecko"]["id"], "tab-freezer@fireedge.invalid")

    def test_separate_from_the_wallet_review_package(self):
        self.assertEqual(b.OUT.name, "FireEdge-Tab-Freezer.xpi")
        self.assertNotEqual(b.OUT.name, "FireEdge-Wallet-Review.xpi")
        src = Path(b.__file__).read_text()
        self.assertNotIn("SHA256SUMS\"", src.split('"""', 2)[2])


if __name__ == "__main__":
    unittest.main()
