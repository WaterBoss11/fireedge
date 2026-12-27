"""[NEW DRAFT] Deterministic, unsigned review-only add-on. No publish or key use."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'gecko'))
from wallet_test import MANIFEST

OUTPUT = ROOT / 'dist' / 'FireEdge-Wallet-Review.xpi'
SUMS = OUTPUT.with_name('SHA256SUMS')
NAMES = set("""
BASE-LICENSE.txt HASHES-LICENSE.txt QR-LICENSE.txt _md.js _u64.js base.js
adapters/ChainAdapter.js adapters/hardware.js guardedPayment.js ledger.mjs
money.mjs panel.js payment-original.mjs payment-ui.js popup.html popup.js qr.js
receive.js security/approvalGuard.js security/uriGuard.js sha2.js sha3.js utils.js wallet.css
""".split())


def require(ok, label):
    if not ok:
        raise ValueError(label)


def fixture_markers():
    tests = (ROOT / 'gecko' / 'wallet_test.py').read_text(encoding='utf-8')
    samples = re.findall(r'"(4[A-Za-z0-9]{94}|bc1[a-z0-9]{39})"', tests)
    require(len(set(samples)) == 2, 'Wallet examples changed. Review the scan list.')
    return [s.encode(enc) for s in samples + ['private-demo-', 'FIXTURE_PARTS', 'POLICY_ENDPOINT',
                                            'sample.csv', 'RESULT_ORIGIN', 'local-synthetic-only']
            for enc in ('utf-8', 'utf-16-le', 'utf-16-be')]


def payload(folder):
    paths = list(folder.rglob('*'))
    require(not folder.is_symlink() and not any(p.is_symlink() or
            getattr(p.lstat(), 'st_file_attributes', 0) & 0x400 for p in paths), 'Unexpected link')
    require({p.relative_to(folder).as_posix() for p in paths if p.is_dir()} ==
            {'security', 'adapters'}, 'Unexpected staged directories')
    names = {p.relative_to(folder).as_posix() for p in paths if not p.is_dir()}
    require(names == NAMES, 'Unexpected or missing files')
    files = {n: (folder / n).read_bytes() for n in names}
    files['LICENSE'] = (ROOT / 'LICENSE').read_bytes()
    files['manifest.json'] = json.dumps(dict(MANIFEST, version='0.3.0',
        name='FireEdge Wallet · Unsigned review'), sort_keys=True, separators=(',', ':')).encode()
    require(b"from './guardedPayment.js'" in files['payment-ui.js'], 'QR boundary absent')
    require(json.loads(files['manifest.json']).get('incognito') == 'not_allowed', 'Private-window opt-out absent')
    return files


def archive(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_STORED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, (2000, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, files[name])
    return buf.getvalue()


def inspect(raw, expected):
    require(set(expected) == NAMES | {'manifest.json', 'LICENSE'}, 'Unexpected source inventory')
    require(raw == archive(expected), 'Archive bytes or metadata differ')
    markers = fixture_markers()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(z.namelist() == sorted(expected), 'Archive inventory mismatch')
        for name in z.namelist():
            data = z.read(name)
            require(data and data == expected[name], 'Empty or changed entry')
            require(not any(pattern in data for pattern in markers), 'Synthetic marker in bundle')
    return hashlib.sha256(raw).hexdigest()


def rebuild():
    with tempfile.TemporaryDirectory(prefix='FireEdge-Rebuild-') as tmp:
        subprocess.run(['node', 'node_modules/typescript/bin/tsc', '--outDir', tmp], cwd=ROOT, check=True)
        subprocess.run(['node', 'scripts/stage-wallet.mjs', tmp], cwd=ROOT, check=True)
        return payload(Path(tmp))


def write_file(path, data):
    """Replace `path` itself. Never write through a symlink planted at the output path."""
    tmp = path.with_name(path.name + '.' + secrets.token_hex(8) + '.tmp')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    try:
        with os.fdopen(os.open(tmp, flags, 0o644), 'wb') as stream:
            stream.write(data)
        os.replace(tmp, path)   # a symlink at `path` is replaced, its target is untouched
    finally:
        tmp.unlink(missing_ok=True)


def sums(digest):
    return (digest + '  ' + OUTPUT.name + '\n').encode('ascii')


def verify():
    files = rebuild()
    raw = OUTPUT.read_bytes()
    digest = inspect(raw, files)
    require(SUMS.read_bytes() == sums(digest), 'Checksum manifest mismatch')
    return raw, files, digest


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--verify', action='store_true')
    options = args.parse_args()
    if not options.verify:
        original = payload(ROOT / 'dist' / 'wallet')
        raw = archive(original)
        digest = inspect(raw, rebuild())
        OUTPUT.parent.mkdir(exist_ok=True)
        write_file(OUTPUT, raw)
        write_file(SUMS, sums(digest))
    raw, files, digest = verify()
    baseline = os.environ.get('EXPECTED_WALLET_SHA256')
    if baseline is not None:
        require(baseline == digest, 'Cross-platform digest mismatch or missing reference')
    print(json.dumps({'status': 'unsigned-review', 'bytes': len(raw), 'entries': len(files),
                      'sha256': digest, 'cross_platform_reference': baseline is not None}))
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write('wallet_sha256=' + digest + '\n')


if __name__ == '__main__':
    main()
