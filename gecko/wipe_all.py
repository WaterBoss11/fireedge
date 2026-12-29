"""[NEW DRAFT] Tier 2 wipe: "Wipe All FoxEdge Data" (`opsec_launcher.py --wipe-all --confirm-wipe`, UI button that needs the word WIPE).

Tier 1 is `--burn` (kill the running sessions, wipe their ephemeral profiles; persistent profiles and metadata survive). Tier 2 additionally removes
what FoxEdge itself keeps: persistent profile folders, profile metadata, session records, leftover ephemeral/Arti/preflight scratch folders in the
temp directory, and (best effort) the clipboard. It deletes ONLY inside FoxEdge's own roots, never follows a link or junction, retries locked files
for a bounded time, and reports every path it could not remove (the caller exits nonzero then: a partial wipe is never reported as success).

Honest limits (shown in the UI as well): this clears FoxEdge's own local files and state. On SSDs and copy-on-write filesystems deleted data may remain
until overwritten (use BitLocker for at-rest protection). It does not erase the Windows pagefile, hibernation file or shadow copies, and it cannot
touch logs held by a VPN, proxy or website. Zeroization of in-memory secrets is best effort in Python and JavaScript (no guaranteed memory wipe).
It never touches the Daily Driver Firefox, $HOME, %TEMP% itself, %APPDATA% itself, the repository, v1.4.2 or FireEdge-Wallet-Review.xpi."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import opsec_launcher as opsec  # noqa: E402
import opsec_ui  # noqa: E402

CONFIRM_FLAG = "--confirm-wipe"
EXIT_REFUSED, EXIT_PARTIAL = 2, 70
TEMP_PREFIXES = (opsec.PREFIX, "foxedge-preflight-")        # ephemeral sessions, Arti scratch ("foxedge-opsec-arti-..."), preflight scratch
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class WipeRefused(ValueError):
    pass


def is_link_like(path) -> bool:
    """Symlink, or a Windows junction / any reparse point. Never followed."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE)


def _forbidden_roots(environ=None) -> set[Path]:
    env = os.environ if environ is None else environ
    out = {Path(tempfile.gettempdir()), Path.home(), HERE.parent, Path(HERE.anchor or "/")}
    for name in ("APPDATA", "LOCALAPPDATA", "USERPROFILE", "ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "XDG_DATA_HOME", "HOME"):
        if env.get(name):
            out.add(Path(env[name]))
    resolved = set()
    for p in out:
        try:
            resolved.add(p.resolve())
        except OSError:
            pass
    return resolved


def check_data_root(data_dir, environ=None) -> Path:
    """The FoxEdge data folder must be a real directory (not a link), not one of the system/user roots, and must look like ours (profiles/ or sessions/)."""
    path = Path(data_dir)
    if not path.is_absolute() or ".." in path.parts:
        raise WipeRefused("the data folder must be an absolute path without '..'")
    if is_link_like(path):
        raise WipeRefused("the data folder is a link or junction; refusing")
    root = path.resolve()
    if root in _forbidden_roots(environ):
        raise WipeRefused(f"refusing to wipe {root}: it is a system or user root, not a FoxEdge folder")
    if root.exists() and not ((root / "profiles").is_dir() or (root / "sessions").is_dir() or not any(root.iterdir())):
        raise WipeRefused(f"{root} does not look like a FoxEdge data folder (no profiles/ or sessions/)")
    return root


def _size(path) -> int:
    total = 0
    try:
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or is_link_like(path):
            return st.st_size
        for entry in os.scandir(path):
            total += _size(entry.path)
    except OSError:
        pass
    return total


def remove_tree(path, root: Path, sleep=time.sleep, windows=None, rmdir=None, unlink=None) -> tuple[bool, str]:
    """Remove `path` (inside `root`) without following links. A link/junction is removed itself and its target is left alone. Locked files are
    retried with the launcher's bounded backoff. Returns (True, '') or (False, reason)."""
    windows = opsec_ui.is_windows() if windows is None else windows
    rmdir, unlink = rmdir or os.rmdir, unlink or os.unlink          # looked up at call time
    root = Path(root).resolve()
    parent = Path(os.path.abspath(path)).parent
    try:
        inside = parent.resolve() == root or root in parent.resolve().parents
    except OSError:
        inside = False
    if not inside:
        return False, "outside the FoxEdge root; refused"
    last = ""
    for delay in [0.0, *opsec.wipe_schedule(windows)]:
        if delay:
            sleep(delay)
        last = _remove_once(Path(path), rmdir, unlink)
        if not last:
            return True, ""
    return False, last


def _remove_once(path: Path, rmdir, unlink) -> str:
    """'' on success, else the reason. Walks with lstat/scandir only."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return ""
    except OSError as error:
        return str(error)
    problem = ""
    try:
        if is_link_like(path):
            try:
                unlink(path)                                    # symlink / file symlink
            except (IsADirectoryError, PermissionError):
                rmdir(path)                                     # directory junction or symlink: removes the link only
            return ""
        if not stat.S_ISDIR(st.st_mode):
            try:
                unlink(path)
            except PermissionError:
                os.chmod(path, stat.S_IRWXU)                    # read-only attribute
                unlink(path)
            return ""
        with os.scandir(path) as it:
            children = list(it)
        for child in children:
            sub = _remove_once(Path(child.path), rmdir, unlink)
            problem = problem or sub
        rmdir(path)
    except FileNotFoundError:
        return ""
    except OSError as error:
        return problem or f"{type(error).__name__}: {error}"
    return problem


def clear_clipboard(platform=None, ctypes_module=None) -> str:
    platform = sys.platform if platform is None else platform
    if platform != "win32":
        return "skipped: clipboard clearing is implemented for Windows only"
    try:
        import ctypes
        user32 = (ctypes_module or ctypes).windll.user32
        if not user32.OpenClipboard(None):
            return "skipped: clipboard not available (no interactive desktop, e.g. a CI session)"
        try:
            user32.EmptyClipboard()
        finally:
            user32.CloseClipboard()
        return "cleared"
    except (OSError, AttributeError) as error:
        return f"skipped: {error}"


def wipe_all(data_dir, confirm: bool, *, temp_base=None, burn=None, remove_clipboard=clear_clipboard, environ=None, sleep=time.sleep, windows=None) -> dict:
    """Run tier 2. Raises WipeRefused (exit 2) without confirm or for a wrong root. The report always lists failures."""
    if not confirm:
        raise WipeRefused(f"{CONFIRM_FLAG} is required: this deletes ALL FoxEdge data (persistent profiles, metadata, scratch folders)")
    root = check_data_root(data_dir, environ)
    base = Path(temp_base) if temp_base else Path(tempfile.gettempdir())
    report = {"deleted": [], "failed": [], "bytes_freed": 0, "processes_stopped": 0, "persistent_profiles": 0, "clipboard": "", "zeroization": "", "ok": False}
    sessions = (burn or opsec_ui.burn_all)()
    report["processes_stopped"] = len(sessions) if isinstance(sessions, list) else 0
    targets: list[tuple[Path, Path]] = []
    profiles_dir = root / "profiles"
    if profiles_dir.is_dir():
        for child in sorted(profiles_dir.iterdir()):
            if (child / "data" / opsec.PERSIST_MARKER).exists():
                report["persistent_profiles"] += 1
            targets.append((child, root))
    sessions_dir = root / "sessions"
    if sessions_dir.is_dir():
        targets += [(child, root) for child in sorted(sessions_dir.iterdir())]
    for name in ("preflight.log", "diagnostics.log", "ui-events.log"):          # managed logs only
        if os.path.lexists(root / name):
            targets.append((root / name, root))
    if base.is_dir():
        for child in sorted(base.iterdir()):
            if child.name.startswith(TEMP_PREFIXES):
                targets.append((child, base))
    for path, parent_root in targets:
        size = _size(path)
        ok, why = remove_tree(path, parent_root, sleep=sleep, windows=windows)
        if ok:
            report["deleted"].append(str(path))
            report["bytes_freed"] += size
        else:
            report["failed"].append({"path": str(path), "reason": why})
    report["clipboard"] = remove_clipboard()
    report["zeroization"] = "best effort: secrets are dropped and references released; Python and JavaScript give no guaranteed memory wipe"
    report["ok"] = not report["failed"]
    return report


def main(argv=None) -> int:
    import argparse
    import json
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("--wipe-all", action="store_true")
    cli.add_argument(CONFIRM_FLAG, action="store_true", dest="confirm")
    cli.add_argument("--data-dir", type=Path)
    args = cli.parse_args(argv)
    import profiles
    try:
        report = wipe_all(args.data_dir or profiles.app_data_dir(), args.confirm)
    except WipeRefused as error:
        print(f"Refused: {error}", file=sys.stderr)
        return EXIT_REFUSED
    print(json.dumps(report))
    return 0 if report["ok"] else EXIT_PARTIAL


if __name__ == "__main__":
    sys.exit(main())
