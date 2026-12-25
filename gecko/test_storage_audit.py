"""[NEW DRAFT] Synthetic filesystem fixtures. Never open a live profile."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from profile_check import scan, snapshot_lock


class StorageAudit(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='FoxEdge-Gecko-CI-')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.profile = self.root / 'profiles' / 'disposable'
        self.profile.mkdir(parents=True)
        (self.profile / 'prefs.js').write_bytes(b'fixture')
        self.marker = 'local-synthetic-only'
        self.lock = self.profile / 'lock'

    def audit(self, lock=None, expected=None):
        output = io.StringIO()
        with patch.dict(os.environ, GITHUB_ACTIONS='true', RUNNER_ENVIRONMENT='github-hosted'), \
                contextlib.redirect_stdout(output):
            if expected:
                with self.assertRaisesRegex(AssertionError, expected):
                    scan(self.profile, self.root, [self.marker], lock)
            else:
                scan(self.profile, self.root, [self.marker], lock)
        raw = output.getvalue()
        self.assertNotIn(self.marker, raw)
        self.assertNotIn(str(self.root), raw)
        result = json.loads(raw)
        self.assertEqual(result['status'], ('match' if expected == 'Plaintext' else 'incomplete') if expected else 'pass')
        return result

    def test_regular_lock_prefs_and_databases_are_scanned(self):
        for name in ['lock', '.parentlock', 'storage/cache.sqlite-wal', 'prefs.js']:
            path = self.profile / name
            path.parent.mkdir(exist_ok=True)
            for enc in ('utf-8', 'utf-16-le', 'utf-16-be'):
                path.write_bytes(b'0123456789' + self.marker.encode(enc))
                self.audit(expected='Plaintext')
            path.write_bytes(b'clean')
        self.assertEqual(self.audit()['files'], 4)

    def test_no_unhosted_or_arbitrary_fixture(self):
        with patch.dict(os.environ, GITHUB_ACTIONS='false'), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(AssertionError,'Invalid disposable'):
                scan(self.profile, self.root, [self.marker])
        (self.profile / 'prefs.js').unlink()
        self.audit(expected='preferences')

    @unittest.skipUnless(os.name == 'posix', 'Unix lock metadata')
    def test_only_unmodified_ephemeral_root_lock_may_be_skipped(self):
        self.lock.symlink_to('127.0.0.1:+42')
        info = snapshot_lock(self.profile, 42)
        self.assertEqual(self.audit(info)['skipped_lock_links'], 1)
        self.assertTrue(self.lock.is_symlink())
        self.audit(expected='Unexpected link')
        with self.assertRaisesRegex(AssertionError,'metadata'):
            snapshot_lock(self.profile, 43)
        self.marker = '127.0.0.1:+42'
        self.audit(info, 'Plaintext')
        self.marker = 'synthetic-example'
        self.lock.unlink()
        self.lock.symlink_to('127.0.0.2:+42')
        self.audit(info, 'Unexpected link')
        self.lock.unlink()
        self.assertEqual(self.audit(info)['skipped_lock_links'], 0)
        self.lock.write_text(self.marker)
        self.audit(info, 'Plaintext')

    @unittest.skipUnless(os.name == 'posix', 'Unix lock metadata')
    def test_other_links_never_followed(self):
        self.lock.symlink_to('../unrelated')
        with self.assertRaisesRegex(AssertionError,'metadata'):
            snapshot_lock(self.profile, 42)
        self.audit(expected='Unexpected link')
        self.lock.unlink()
        self.lock.symlink_to('127.0.0.1:42')
        info = snapshot_lock(self.profile, 42)
        (self.profile / 'storage').mkdir()
        (self.profile / 'storage' / 'lock').symlink_to('127.0.0.1:42')
        self.audit(info, 'Unexpected link')
