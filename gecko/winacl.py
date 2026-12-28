"""[NEW DRAFT] Windows file permissions through icacls. POSIX modes (0600/0700) do not exist on NTFS: os.chmod only toggles the
read-only flag and os.stat() always reports 0o666 for files. A secret file therefore gets an explicit ACL: inheritance removed and
only the current user granted. Standard library only; never runs a shell; fails closed (raises) when icacls does not succeed."""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import subprocess

# Principals that would let other local accounts read a file. SYSTEM and Administrators are not listed: they can read it anyway.
BROAD_PRINCIPALS = ("everyone", "builtin\\users", "authenticated users", "builtin\\guests", "nt authority\\interactive",
                    "nt authority\\network")


def current_account() -> str:
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{user}" if domain else user


def restrict_to_current_user(path, run=subprocess.run, account: str | None = None) -> None:
    """Remove inherited permissions and grant full control to the current user only. Directories pass on to their children."""
    path = Path(path)
    grant = f"{account or current_account()}:" + ("(OI)(CI)F" if path.is_dir() else "F")
    try:
        done = run(["icacls", str(path), "/inheritance:r", "/grant:r", grant], capture_output=True, text=True, timeout=30, shell=False)
    except subprocess.SubprocessError as error:
        raise OSError(f"icacls failed for {path.name}: {type(error).__name__}") from error
    if done.returncode != 0:
        raise OSError(f"icacls could not restrict {path.name} (exit {done.returncode})")


def broad_in_text(icacls_output: str) -> list[str]:
    """Broad principals named in `icacls <path>` output (case-insensitive), in the order of BROAD_PRINCIPALS."""
    text = icacls_output.lower()
    return [name for name in BROAD_PRINCIPALS if name in text]


def broad_principals(path, run=subprocess.run) -> list[str]:
    done = run(["icacls", str(path)], capture_output=True, text=True, timeout=30, shell=False)
    if done.returncode != 0:
        raise OSError(f"icacls could not read the ACL of {Path(path).name}")
    return broad_in_text(done.stdout)
