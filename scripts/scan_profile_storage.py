"""[REFACTOR] Literal markers in an offline CI fixture. No real-profile CLI."""
from io import BytesIO
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import stat


def contains_marker(stream, needles, size=512 * 1024):
    carry = b""
    overlap = max(map(len, needles)) - 1
    while block := stream.read(size):
        data = carry + block
        if any(n in data for n in needles):
            return True
        carry = data[-overlap:] if overlap else b""
    return False


def _link(meta):
    return stat.S_ISLNK(meta.st_mode) or bool(getattr(meta, "st_file_attributes", 0) & 0x400)


def snapshot_lock(profile, pid):
    """Capture Unix Gecko's ephemeral IPv4:[+]PID marker while the fixture is live."""
    path = profile / 'lock'
    if os.name != 'posix' or not path.is_symlink():
        return None
    target = os.readlink(path)
    host, _, owner = target.partition(':')
    try:
        valid = str(IPv4Address(host)) == host
    except ValueError:
        valid = False
    if (not valid or type(pid) is not int or pid <= 1 or owner not in (str(pid), '+' + str(pid))):
        raise AssertionError('Unrecognized lock metadata')
    info = path.lstat()
    return (pid, info.st_dev, info.st_ino, info.st_ctime_ns, target)


def _inspect(profile, markers, lock, report):
    if not markers or any(type(m) is not str or len(m) < 12 for m in markers):
        raise AssertionError('Invalid fixture markers')
    needles = [s.encode(enc) for s in markers for enc in ('utf-8', 'utf-16-le', 'utf-16-be')]

    def audit(stream):
        if contains_marker(stream, needles):
            raise AssertionError('Plaintext fixture match')

    stack = [profile]
    prefs = False
    while stack:
        folder = stack.pop()
        if _link(folder.lstat()):
            raise AssertionError('Unexpected profile directory link')
        for item in folder.iterdir():
            meta = item.lstat()
            audit(BytesIO(os.fsencode(item.name)))
            if _link(meta):
                # Never resolve, follow, remove, or open a symlink. A broken
                # root lock may outlive Firefox. A regular file named lock is data.
                if (not lock or item != profile / 'lock'
                        or snapshot_lock(profile, lock[0]) != lock):
                    raise AssertionError('Unexpected link in disposable fixture')
                audit(BytesIO(lock[-1].encode('ascii')))
                report['skipped_lock_links'] += 1
                continue
            if stat.S_ISDIR(meta.st_mode):
                stack.append(item)
                continue
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                raise AssertionError('Unexpected storage file type or hard link')
            flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
            with os.fdopen(os.open(item, flags), 'rb') as stream:
                before = os.fstat(stream.fileno())
                if not os.path.samestat(meta, before) or not stat.S_ISREG(before.st_mode):
                    raise AssertionError('Fixture changed during scan')
                audit(stream)
                after = os.fstat(stream.fileno())
                if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
                    raise AssertionError('Unstable file during scan')
            report['files'] += 1
            prefs |= item == profile / 'prefs.js'
    if not prefs:
        raise AssertionError('No Firefox preferences file')


def scan(profile: Path, fixture_root: Path, markers, lock=None):
    """Call after wait_for_exit. Only emit counts, result and coverage limits."""
    report = {'check': 'closed-profile-literals', 'status': 'incomplete', 'files': 0,
              'skipped_lock_links': 0, 'decompression': False}
    try:
        if (os.environ.get('GITHUB_ACTIONS') != 'true'
                or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
                or not fixture_root.name.startswith('FoxEdge-Gecko-CI-')
                or profile != fixture_root / 'profiles' / 'disposable'
                or any(_link(p.lstat()) for p in (fixture_root, profile.parent, profile))
                or profile.resolve(strict=True) != fixture_root.resolve(strict=True) / 'profiles' / 'disposable'):
            raise AssertionError('Invalid disposable fixture')
        _inspect(profile, markers, lock, report)
        report['status'] = 'pass'
        return report
    except OSError:
        raise AssertionError('Incomplete fixture scan') from None
    except AssertionError as exc:
        if str(exc) == 'Plaintext fixture match':
            report['status'] = 'match'
        raise
    finally:
        print(json.dumps(report, sort_keys=True))
