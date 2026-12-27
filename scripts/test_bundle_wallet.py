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

    def test_private_window_opt_out(self):
        """[REFACTOR] F-4: the packaged manifest.json forbids private-window use."""
        import io, json, zipfile
        with zipfile.ZipFile(io.BytesIO(archive(self.files))) as z:
            self.assertEqual(json.loads(z.read('manifest.json'))['incognito'], 'not_allowed')

    def test_planted_output_symlink_is_not_followed(self):
        """[REFACTOR] P-2: write_file replaces a symlink at the output path and never writes through it."""
        import os, tempfile
        from bundle_wallet import write_file
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            victim, dangling = folder / 'victim.txt', folder / 'created-by-attack.txt'
            victim.write_text('VICTIM')
            out, sums = folder / 'out.xpi', folder / 'SHA256SUMS'
            try:
                out.symlink_to(victim)
                sums.symlink_to(dangling)
            except (OSError, NotImplementedError):
                self.skipTest('symlinks unavailable')
            write_file(out, b'NEW')
            write_file(sums, b'SUMS')
            self.assertEqual(victim.read_text(), 'VICTIM')
            self.assertFalse(dangling.exists())
            self.assertFalse(out.is_symlink() or sums.is_symlink())
            self.assertEqual((out.read_bytes(), sums.read_bytes()), (b'NEW', b'SUMS'))
            self.assertEqual(sorted(p.name for p in folder.iterdir()), ['SHA256SUMS', 'out.xpi', 'victim.txt'])

    def test_fixture_in_allowlisted_file(self):
        for encoding in ('utf-8','utf-16-le','utf-16-be'):
            change = self.files | {'popup.js': 'private-demo-'.encode(encoding)}
            with self.assertRaisesRegex(ValueError,'Synthetic marker'):
                inspect(archive(change), change)

    def test_native_mapping(self):
        """[NEW DRAFT] Only explicitly accounted-for packaging differences pass."""
        import json
        from compare_native_wallet import MANIFEST, REVIEW_ONLY, compare
        native = {name: data for name, data in self.files.items() if name not in REVIEW_ONLY}
        native['manifest.json'] = json.dumps(MANIFEST).encode()
        native['payment.mjs'] = native.pop('payment-original.mjs')
        native['payment-ui.js'] = native['payment-ui.js'].replace(
            b"from './guardedPayment.js'", b"from './payment.mjs'")
        compare(native, self.files)
        for name in [*native, 'extra.js']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                compare(native | {name: b'changed'}, self.files)

    def test_repro_diagnostics(self):
        """[NEW DRAFT] A file mismatch and a ZIP-only mismatch both fail."""
        from reproduce_wallet import compare
        raw = archive(self.files)
        with self.assertRaisesRegex(ValueError, 'popup.html'):
            compare(raw, archive(self.files | {'popup.html': b'changed'}))
        with self.assertRaisesRegex(ValueError, 'container only'):
            compare(raw, raw + b'changed')


if __name__ == '__main__':
    unittest.main()
