"""[NEW DRAFT] Junction/symlink-safe recursive delete. Links are removed as links and NEVER followed; anything that is not a plain directory
or file is unlinked, not descended into. Used by every delete path (profile delete, sweep)."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import time

REPARSE = 0x400


def _is_link(path: Path, st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE)


def _unlink_link(path: Path) -> None:
    try:
        os.unlink(path)                      # symlink (file or dir) on POSIX; file symlink on Windows
    except (IsADirectoryError, PermissionError, OSError):
        os.rmdir(path)                       # Windows directory junction / dir symlink: removes the link itself


def _retry(action, path, attempts=6):
    for n in range(attempts):
        try:
            return action(path)
        except FileNotFoundError:
            return None
        except PermissionError:
            try:
                os.chmod(path, stat.S_IRWXU)
            except OSError:
                pass
            if n == attempts - 1:
                raise
            time.sleep(0.05 * (n + 1))      # AV scanners / helper processes hold handles briefly on Windows


def wipe(path) -> None:
    """Delete `path` and everything under it without ever following a link. A link at `path` itself is just unlinked."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if _is_link(path, st) or not stat.S_ISDIR(st.st_mode):
        _retry(_unlink_link if _is_link(path, st) else os.unlink, path)
        return
    with os.scandir(path) as entries:
        children = list(entries)
    for child in children:
        wipe(child.path)
    _retry(os.rmdir, path)
