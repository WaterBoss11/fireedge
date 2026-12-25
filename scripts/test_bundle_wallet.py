"""[NEW DRAFT] Run against staged files with the known development allowlist."""
from pathlib import Path
import unittest
from bundle_wallet import ROOT, archive, inspect, payload


class ReviewArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = payload(ROOT / 'dist' / 'wallet')

    def test_reorder_and_mutation(self):
        raw = archive(self.files)
        self.assertEqual(raw, archive(dict(reversed(list(self.files.items())))))
        self.assertEqual(len(inspect(raw, self.files)), 64)
        for change in [{'../other': b'x'}, {'mock.mjs': b'mock'}, {'popup.js': b'changed'}]:
            with self.assertRaises(ValueError):
                inspect(archive(self.files | change), self.files)
        with self.assertRaises(ValueError):
            inspect(raw + b'x', self.files)

    def test_fixture_in_allowlisted_file(self):
        for encoding in ('utf-8','utf-16-le','utf-16-be'):
            change = self.files | {'popup.js': 'private-demo-'.encode(encoding)}
            with self.assertRaisesRegex(ValueError,'Synthetic marker'):
                inspect(archive(change), change)


if __name__ == '__main__':
    unittest.main()
