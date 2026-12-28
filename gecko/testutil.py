"""[NEW DRAFT] Test helpers shared by the gecko tests: runnable fake executables and a pid check that work on Windows too."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys

import winacl


def install_fake(path, source: str) -> Path:
    """Write a fake executable and return the path to run. POSIX: the script itself (needs its #! line), mode 0755. Windows cannot
    execute a #! script (WinError 193), so the body goes to <name>.fake.py and <name>.cmd starts it with this interpreter. The .cmd
    exports FAKE_SELF so the fake can find settings files that tests keep next to the path they were given."""
    path = Path(path)
    if os.name != "nt":
        path.write_text(source)
        path.chmod(0o755)
        return path
    body = source.split("\n", 1)[1] if source.startswith("#!") else source
    script = path.with_name(path.name + ".fake.py")
    script.write_text(body, encoding="utf-8")
    cmd = path.with_name(path.name + ".cmd")
    cmd.write_text(f'@echo off\r\nset "FAKE_SELF={cmd}"\r\n"{sys.executable}" "{script}" %*\r\n', encoding="ascii")
    return cmd


def pid_alive(pid: int) -> bool:
    """Is this process running. os.kill(pid, 0) is a harmless probe on POSIX but TERMINATES the process on Windows."""
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    handle = kernel.OpenProcess(0x1000, False, int(pid))      # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        return bool(kernel.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259   # STILL_ACTIVE
    finally:
        kernel.CloseHandle(handle)


def assert_private(test, path, exact: int | None = None) -> None:
    """POSIX: no group/other bits (or exactly `exact`). Windows: modes are meaningless, so check the ACL names no broad group."""
    if os.name != "nt":
        mode = stat.S_IMODE(os.stat(path).st_mode)
        test.assertEqual(mode, exact) if exact is not None else test.assertEqual(mode & 0o077, 0)
        return
    test.assertEqual(winacl.broad_principals(path), [], f"{Path(path).name} is readable by a broad group")
