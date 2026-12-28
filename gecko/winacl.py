"""[NEW DRAFT] Windows file permissions through icacls. POSIX modes (0600/0700) do not exist on NTFS: os.chmod only toggles the
read-only flag and os.stat() always reports 0o666 for files. A secret file therefore gets an explicit ACL: inheritance removed and
only the current user granted. Standard library only; never runs a shell; fails closed (raises) when icacls does not succeed."""
from __future__ import annotations

import csv
import io
import os
from pathlib import Path
import re
import subprocess

from systools import system_tool

# Principals that would let other local accounts read a file. SYSTEM and Administrators are not listed: they can read it anyway.
BROAD_PRINCIPALS = ("everyone", "builtin\\users", "authenticated users", "builtin\\guests", "nt authority\\interactive",
                    "nt authority\\network")


SID_RE = re.compile(r"^S-1-\d{1,3}(-\d{1,10}){1,15}$")


def current_sid(run=subprocess.run) -> str:
    """The literal SID of the user running this process, from `whoami /user /fo csv /nh` (no shell). A bare account name is never
    used for a grant: Windows can resolve it to a same-named computer or group and lock the user out of their own folder."""
    try:
        done = run([system_tool("whoami"), "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30, shell=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise OSError(f"could not read the current user SID: {type(error).__name__}") from error
    if done.returncode != 0:
        raise OSError(f"could not read the current user SID (exit {done.returncode})")
    try:
        row = next(csv.reader(io.StringIO(done.stdout.strip())))
        sid = row[1].strip()
    except (StopIteration, IndexError, csv.Error) as error:
        raise OSError("could not parse the current user SID") from error
    if not SID_RE.match(sid):
        raise OSError("the current user SID has an unexpected shape")
    return sid


def restrict_to_current_user(path, run=subprocess.run, sid: str | None = None) -> None:
    """Remove inherited permissions and grant full control to the current user's literal SID (`*S-1-5-...`) only.
    Directories pass the grant on to their children. Any failure raises OSError: never a silent, half-protected file."""
    path = Path(path)
    sid = sid or current_sid(run)
    if not SID_RE.match(sid):
        raise OSError("refusing to grant to something that is not a SID")
    grant = f"*{sid}:" + ("(OI)(CI)F" if path.is_dir() else "F")
    try:
        done = run([system_tool("icacls"), str(path), "/inheritance:r", "/grant:r", grant], capture_output=True, text=True, timeout=30, shell=False)
    except subprocess.SubprocessError as error:
        raise OSError(f"icacls failed for {path.name}: {type(error).__name__}") from error
    if done.returncode != 0:
        raise OSError(f"icacls could not restrict {path.name} (exit {done.returncode})")


def broad_in_text(icacls_output: str) -> list[str]:
    """Broad principals named in `icacls <path>` output (case-insensitive), in the order of BROAD_PRINCIPALS."""
    text = icacls_output.lower()
    return [name for name in BROAD_PRINCIPALS if name in text]


def broad_principals(path, run=subprocess.run) -> list[str]:
    done = run([system_tool("icacls"), str(path)], capture_output=True, text=True, timeout=30, shell=False)
    if done.returncode != 0:
        raise OSError(f"icacls could not read the ACL of {Path(path).name}")
    return broad_in_text(done.stdout)
