"""Scan a closed disposable CI profile for literal synthetic values only."""
from pathlib import Path
import os
import stat
import subprocess
import time


def contains_marker(stream, needles, size=1024*512):
    carry = b""
    overlap = max(map(len, needles))-1
    while block := stream.read(size):
        data = carry + block
        if any(n in data for n in needles):
            return True
        carry = data[-overlap:]
    return False


def browser_alive(pid):
    if not isinstance(pid, int) or pid <= 1:
        raise AssertionError("Missing disposable browser PID")
    if os.name == "nt":
        # Query only the fixture process. Never terminate or modify any process.
        result = subprocess.run(["pwsh", "-NoProfile", "-Command",
                                 f"if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{exit 1}} else {{exit 0}}"],
                                capture_output=True, timeout=10)
        if result.returncode not in (0, 1):
            raise AssertionError("Cannot confirm browser exit")
        return result.returncode == 1
    try:
        os.kill(pid, 0)  # POSIX process-existence query, sends no signal.
        return True
    except ProcessLookupError:
        return False


def wait_for_exit(profile, pid):
    deadline = time.monotonic() + 20
    while browser_alive(pid):
        if time.monotonic() >= deadline:
            raise AssertionError("Browser shutdown unverified")
        time.sleep(.25)
    # Gecko on Unix can use a symlink as its active profile lock. Never
    # follow it or delete it. A remaining link still fails the scan.
    while (profile / 'lock').is_symlink() and time.monotonic() < deadline:
        time.sleep(.25)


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
                label = name if name in ('lock','parent.lock','.parentlock','extensions','gmp-gmpopenh264',
                                       'gmp-widevinecdm','pkcs11.txt','cert9.db','security_state','storage',
                                       'crashes','minidumps','compatibility.ini','chrome','startupCache') else 'other'
                raise AssertionError("Unexpected link in disposable fixture: " + label)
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
