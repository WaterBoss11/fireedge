"""Static privilege contract for the clean build, separate from UI probes."""
import unittest
from pathlib import Path
from unittest.mock import patch
import tempfile
import json

import wallet_test as wallet


class Boundary(unittest.TestCase):
    def test_qr_source_pin(self):
        import hashlib
        data = (wallet.SOURCE / 'qrcode.vendor.js').read_bytes().replace(b'\r', b'').rstrip() + b'\n'
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         '79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c')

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
                                          'action','content_security_policy','incognito'})
        self.assertEqual(manifest['incognito'], 'not_allowed')
        self.assertEqual(manifest['action']['default_popup'], 'popup.html')
        directives = set(s.strip() for s in manifest['content_security_policy']['extension_pages'].split(';'))
        for field in ('default-src', 'connect-src', 'object-src', 'form-action', 'base-uri'):
            self.assertIn(field + " 'none'", directives)
        self.assertIn("script-src 'self'", directives)
        self.assertTrue({'check.js','launch.js','decoder.js','test.mjs'}.isdisjoint(files))
        for name in ('payment-ui.js','payment.mjs','money.mjs'):
            self.assertIn(name, files)
            self.assertNotRegex(files[name].decode(),r'(?i)\b(clipboard|localStorage|sessionStorage|indexedDB|fetch|sendBeacon|XMLHttpRequest|WebSocket|execCommand|console|location)\b')


class ArchiveTests(unittest.TestCase):
    def test_native_archive_registration_and_content(self):
        from verify_wallet import check_archive
        from io import BytesIO

        class Archive(dict):
            @property
            def entries(self):
                return self

            def __getitem__(self, key):
                return BytesIO(super().__getitem__(key))

        prefix = 'chrome/browser/builtin-addons/fireedge-wallet-labs/'
        index = 'chrome/browser/content/browser/built_in_addons.json'
        files = {'manifest.json':json.dumps(wallet.MANIFEST).encode(), 'popup.js':b'fixture'}
        original = {prefix + name:content for name,content in files.items()}
        original[index] = json.dumps({'builtins':[{
            'addon_id':wallet.ID, 'addon_version':wallet.MANIFEST['version'],
            'res_url':'resource://builtin-addons/fireedge-wallet-labs/'}]}).encode()
        check_archive(Archive(original), files)
        for change in ({prefix+'popup.js':b'wrong'}, {prefix+'decoder.js':b'extra'},
                       {index:b'{"builtins":[]}'}, {prefix+'test.mjs':b'fixture'}):
            with self.assertRaises(ValueError):
                check_archive(Archive(original | change), files)
