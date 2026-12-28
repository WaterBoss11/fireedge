"""[NEW DRAFT] Process identity = pid + start time, so a recycled pid is not mistaken for a live profile owner. Standard library only."""
from __future__ import annotations

import os
import subprocess
import sys

GONE = "gone"


def probe(pid):
    """GONE if no such process; otherwise (start_time or None). None means the process exists but its start time could not be read."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return GONE
    try:
        if sys.platform.startswith("linux"):
            try:
                with open(f"/proc/{pid}/stat", "rb") as stream:
                    raw = stream.read().decode("utf-8", "replace")
            except FileNotFoundError:
                return GONE
            return raw[raw.rindex(")") + 2:].split()[19]               # field 22: starttime in clock ticks
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = wintypes.HANDLE
            handle = kernel32.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return GONE if ctypes.get_last_error() == 87 else None  # 87 = no such pid; anything else (access denied) = exists
            try:
                times = [wintypes.FILETIME() for _ in range(4)]
                if not kernel32.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]):
                    return None
                return str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)
            finally:
                kernel32.CloseHandle(handle)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return GONE
        except PermissionError:
            pass
        out = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, timeout=5, shell=False)
        return out.stdout.strip() or None
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def is_live(pid, recorded_start) -> bool:
    """True if `pid` runs with the recorded start time. Unknown start time on a process that exists counts as live: never delete what might be live."""
    now = probe(pid)
    if now == GONE:
        return False
    return recorded_start is None or now is None or now == recorded_start
