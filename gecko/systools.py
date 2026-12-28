"""[NEW DRAFT] Safe lookup of programs on Windows. CPython's shutil.which() and CreateProcess both search the CURRENT DIRECTORY before
PATH, so a planted arti.exe, firefox.exe or taskkill.exe in the folder you launched from would run. This module never uses the current
directory: PATH is searched only through absolute entries, and Windows system tools are called by their absolute System32 path.
Standard library only. Off Windows these helpers are plain pass-throughs."""
from __future__ import annotations

import os
from pathlib import Path, PureWindowsPath
import shutil


def system_tool(name: str, windows: bool | None = None) -> str:
    """Absolute path of a Windows system tool (taskkill, icacls, whoami, reg, powershell); the bare name on other systems."""
    if not ((os.name == "nt") if windows is None else windows):
        return name
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    base = PureWindowsPath(root) / "System32"
    if name == "powershell":
        return str(base / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    return str(base / (name if name.lower().endswith(".exe") else name + ".exe"))


def which_safe(name: str, windows: bool | None = None, path_env: str | None = None, pathext: str | None = None,
               cwd: str | None = None, isfile=os.path.isfile) -> str | None:
    """Like shutil.which, but on Windows never the current directory, and never a relative PATH entry (including '' and '.')."""
    windows = (os.name == "nt") if windows is None else windows
    if not windows:
        return shutil.which(name) if path_env is None else shutil.which(name, path=path_env)
    here = os.path.normcase(os.path.abspath(cwd or os.getcwd()))
    exts = [e for e in (pathext if pathext is not None else os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")).split(";") if e]
    names = [name] if Path(name).suffix.lower() in {e.lower() for e in exts} else [name + e for e in exts]
    for entry in (path_env if path_env is not None else os.environ.get("PATH", "")).split(";"):
        entry = entry.strip().strip('"')
        if not entry or not os.path.isabs(entry) or os.path.normcase(os.path.abspath(entry)) == here:
            continue
        for candidate in names:
            full = os.path.join(entry, candidate)
            if isfile(full):
                return full
    return None
