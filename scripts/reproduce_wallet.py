"""[NEW DRAFT] Compare independent Git exports to the unsigned review XPI."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
XPI = Path('dist/FireEdge-Wallet-Review.xpi')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def build(folder, revision, zone, epoch):
    folder.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(git('archive', '--format=tar', revision))) as tree:
        if any(not (m.isfile() or m.isdir()) or 'node_modules' in Path(m.name).parts
               or m.name.startswith('dist/') for m in tree):
            raise ValueError('Unexpected source entry')
        tree.extractall(folder, filter='data')
    env = dict(os.environ, TZ=zone, SOURCE_DATE_EPOCH=epoch,
               npm_config_cache=str(folder.parent / 'npm-cache'))
    env.pop('GITHUB_OUTPUT', None)
    env.pop('GITHUB_ACTIONS', None)
    env.pop('NODE_PATH', None)

    def run(*args):
        subprocess.run(args, cwd=folder, env=env, check=True)

    print('[NEW DRAFT] build', folder, zone, epoch, flush=True)
    run(sys.executable, '-c', 'import time,sys; sys.exit(time.localtime(946684800).tm_gmtoff != int(sys.argv[1]))',
        '0' if zone == 'UTC' else '-28800')
    run('node', '-e', 'if(Intl.DateTimeFormat().resolvedOptions().timeZone!==process.env.TZ)process.exit(1)')
    for prefix in ('.', 'labs/wallet'):
        run(shutil.which('npm'), 'ci', '--prefix', prefix, '--ignore-scripts', '--no-audit', '--no-fund')
    run(shutil.which('npm'), 'run', 'build')
    run(sys.executable, 'scripts/bundle_wallet.py')
    return (folder / XPI).read_bytes()


def entries(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        result = {}
        for entry in archive.infolist():
            if (entry.filename in result or entry.date_time != (2000, 1, 1, 0, 0, 0)
                    or entry.create_system != 3 or entry.external_attr >> 16 != 0o100644):
                raise ValueError('Unexpected ZIP metadata: ' + entry.filename)
            result[entry.filename] = archive.read(entry)
        if list(result) != sorted(result):
            raise ValueError('Noncanonical order')
        return result


def compare(left, right):
    a, b = entries(left), entries(right)
    if left != right:
        names = sorted(n for n in a.keys() | b.keys() if a.get(n) != b.get(n))
        raise ValueError('FAIL: ' + (', '.join(names) or 'ZIP container only'))
    print('[NEW DRAFT] PASS', len(a), 'entries,', len(left), 'bytes, SHA-256',
          hashlib.sha256(left).hexdigest())


if __name__ == '__main__':
    head = git('rev-parse', 'HEAD').decode().strip()
    epoch = git('show', '-s', '--format=%ct', head).decode().strip()
    print('[NEW DRAFT] Revision', head, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        utc = build(Path(tmp) / 'a/src', head, 'UTC', epoch)
        pacific = build(Path(tmp) / 'other/longer/source', head, 'America/Los_Angeles', epoch)
        compare(utc, pacific)
        compare(utc, (ROOT / XPI).read_bytes())
