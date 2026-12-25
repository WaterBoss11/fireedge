"""Scan a closed disposable CI profile for literal synthetic values only."""
from pathlib import Path
import os
import stat


def contains_marker(stream, needles, size=1024*512):
    carry = b""
    overlap = max(map(len, needles))-1
    while block := stream.read(size):
        data = carry + block
        if any(n in data for n in needles):
            return True
        carry = data[-overlap:]
    return False


def scan(profile, fixture_root, markers):
    root = fixture_root.resolve(strict=True)
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or not root.name.startswith("FoxEdge-Gecko-CI-")
            or profile.resolve(strict=True) != root / 'profiles' / 'disposable'
            or not markers or any(len(m)<12 for m in markers)):
        raise AssertionError("Invalid disposable profile or markers")
    needles = [s.encode(enc) for s in markers for enc in ('utf-8','utf-16-le','utf-16-be')]
    visited = 0
    def fail(error):
        raise AssertionError("Incomplete fixture scan") from None
    for path, dirs, files in os.walk(profile, onerror=fail, followlinks=False):
        for name in dirs + files:
            item = Path(path, name)
            meta = item.lstat()
            if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & 0x400:
                raise AssertionError("Unexpected link in disposable fixture")
            if stat.S_ISDIR(meta.st_mode):
                continue
            if not stat.S_ISREG(meta.st_mode):
                raise AssertionError("Unexpected file type")
            with item.open("rb") as stream:
                if contains_marker(stream, needles):
                    raise AssertionError("Plaintext payment fixture found in disposable profile")
            visited += 1
    if not visited or not (profile / 'prefs.js').is_file():
        raise AssertionError("No closed Firefox profile available")
    print("PASS Closed test profile plaintext check across", visited, "files (no decompression)")
