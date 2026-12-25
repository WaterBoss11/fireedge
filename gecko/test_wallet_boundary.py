"""Static privilege contract for the clean build, separate from UI probes."""
import unittest
from pathlib import Path
from unittest.mock import patch
import tempfile
import json

import wallet_test as wallet


class Boundary(unittest.TestCase):
    def test_clean_wallet_contract(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(wallet.subprocess, 'run'):
            root = Path(tmp)
            deps = root / 'wallet'
            deps.mkdir()
            for name in ('panel.js','receive.js','base.js','sha2.js','sha3.js','utils.js',
                         '_md.js','_u64.js','qr.js','BASE-LICENSE.txt','HASHES-LICENSE.txt','QR-LICENSE.txt'):
                (deps / name).touch()
            files = wallet.package(root)
        manifest = json.loads(files['manifest.json'])
        self.assertEqual(set(manifest), {'manifest_version','name','version','browser_specific_settings',
                                          'action','content_security_policy'})
        self.assertEqual(manifest['action']['default_popup'], 'popup.html')
        directives = set(s.strip() for s in manifest['content_security_policy']['extension_pages'].split(';'))
        for field in ('default-src', 'connect-src', 'object-src', 'form-action', 'base-uri'):
            self.assertIn(field + " 'none'", directives)
        self.assertIn("script-src 'self'", directives)
        self.assertTrue({'check.js','launch.js','decoder.js','test.mjs'}.isdisjoint(files))
        for name in ('payment-ui.js','payment.mjs','money.mjs'):
            self.assertIn(name, files)
            self.assertNotRegex(files[name].decode(),r'(?i)\b(clipboard|localStorage|sessionStorage|indexedDB|fetch|sendBeacon|XMLHttpRequest|WebSocket|execCommand|console|location)\b')
