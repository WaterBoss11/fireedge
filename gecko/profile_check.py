"""[REFACTOR] Wait for the disposable browser and scan its closed profile."""
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from scan_profile_storage import contains_marker, scan, snapshot_lock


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
    # follow or delete it. The scanner verifies any remaining lock metadata.
    while (profile / 'lock').is_symlink() and time.monotonic() < deadline:
        time.sleep(.25)
