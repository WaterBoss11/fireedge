"""[NEW DRAFT] FoxEdge OPSEC Mode launcher: disposable Firefox profile + fail-closed proxy. Stdlib only.

FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed proxy routing.
Does NOT replace Tor Browser or Tails for nation-state threat models.

What it does
  1. Builds the prefs: privacy.json + OPSEC prefs + the proxy prefs from gecko/proxy.py. Two layers that
     disagree on any key are an error. The result must pass proxy.audit before anything is written.
  2. Creates a fresh 0700 temp profile holding only user.js (no extensions, no prior state).
  3. Starts Firefox (list-form argv, shell=False) on that profile only, waits for it, then ALWAYS wipes
     the profile: normal exit, error exit, exception, Ctrl-C, SIGTERM, SIGHUP.

What it cannot do
  * SIGKILL / power loss cannot be caught. A leftover profile is then removed with `--sweep`.
  * user.js is applied at every start, but a user can still change a pref in about:config during the
    session. True locking (`lockPref`) needs Firefox autoconfig, which lives in the Firefox INSTALL
    directory. This launcher never modifies an install; `--emit-lock-cfg DIR` writes the files for you
    to install yourself.
  * Fingerprint resistance (resistFingerprinting) is not Tor Browser's uniform fingerprint.
  * Disk-free is not forensics-free: RAM, swap, OS logs, the proxy, and your network still see things.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

import proxy

HERE = Path(__file__).resolve().parent
DISCLAIMER = ("FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed proxy routing. "
              "Does NOT replace Tor Browser or Tails for nation-state threat models.")
PREFIX = "foxedge-opsec-"
MARKER = ".foxedge-opsec-ephemeral"

# OPSEC-only prefs (the Daily Driver keeps its normal profile). One line per reason.
OPSEC_PREFS = {
    # nothing is written to disk that Firefox controls
    "browser.cache.disk.enable": False,
    "browser.cache.disk_cache_ssl": False,
    "browser.cache.offline.enable": False,
    "places.history.enabled": False,
    "browser.formfill.enable": False,
    "browser.sessionstore.max_tabs_undo": 0,
    "browser.sessionstore.max_windows_undo": 0,
    "browser.sessionstore.resume_from_crash": False,
    "browser.sessionstore.privacy_level": 2,
    "browser.privatebrowsing.autostart": True,
    "signon.rememberSignons": False,
    "signon.autofillForms": False,
    "browser.download.manager.addToRecentDocs": False,
    "network.cookie.lifetimePolicy": 2,
    "browser.urlbar.maxRichResults": 0,
    "browser.newtabpage.enabled": False,
    # fingerprint surface
    "privacy.resistFingerprinting": True,
    "privacy.resistFingerprinting.letterboxing": True,
    "webgl.disabled": True,
    "media.navigator.enabled": False,
    "media.peerconnection.ice.no_host": True,
    "network.dns.disableIPv6": True,
    "geo.enabled": False,
    # no extensions: a fresh profile has none, and nothing can be installed into it
    "xpinstall.enabled": False,
    "extensions.autoDisableScopes": 15,
    "extensions.enabledScopes": 0,
    # no crash report upload
    "browser.tabs.crashReporting.sendReport": False,
    "breakpad.reportURL": "",
}
# The static start page shown in OPSEC Mode: the shared newtab files, copied into the profile with data-mode="opsec".
NEWTAB = HERE.parent / "newtab"
START_FILES = ("index.html", "style.css", "app.js", "address.js", "manrope.woff2", "edge-256.png", "edge-32.png")
FIREFOX_ENV = {"MOZ_CRASHREPORTER_DISABLE": "1", "MOZ_DISABLE_AUTO_SAFE_MODE": "1"}


def load_privacy() -> dict:
    return json.loads((HERE / "privacy.json").read_text(encoding="utf-8"))


def merge(*layers: dict) -> dict:
    """Union of pref layers. The same key with a different value (or type) is an error, never a silent win."""
    out: dict = {}
    for layer in layers:
        for key, value in layer.items():
            if key in out and (out[key] != value or type(out[key]) is not type(value)):
                raise ValueError(f"Conflicting values for {key}: {out[key]!r} vs {value!r}")
            out[key] = value
    return out


def build_prefs(kind: str, host: str, port) -> dict:
    """Every OPSEC session has a proxy. There is no proxy-less mode."""
    prefs = merge(load_privacy(), OPSEC_PREFS, proxy.proxy_prefs(kind, host, port))
    problems = proxy.audit(prefs)
    if problems:
        raise ValueError("Refusing to start: " + "; ".join(problems))
    return prefs


def user_js(prefs: dict) -> str:
    return "// [NEW DRAFT] " + DISCLAIMER + "\n" + proxy.render(prefs, "user")


def _is_ours(path: Path) -> bool:
    """A directory this launcher made: real dir, owned by us, carrying the marker, not a link."""
    try:
        meta = path.lstat()
        marker = (path / MARKER).lstat()
    except OSError:
        return False
    return (stat.S_ISDIR(meta.st_mode) and stat.S_ISREG(marker.st_mode)
            and (not hasattr(os, "getuid") or meta.st_uid == os.getuid()))


def write_start_page(profile: Path) -> Path:
    """Copy the offline new-tab page into the profile as the OPSEC start page. Search and shortcuts are hidden by CSS."""
    start = profile / "start"
    start.mkdir(mode=0o700)
    for name in START_FILES:
        data = (NEWTAB / name).read_bytes()
        if name == "index.html":
            text = data.decode("utf-8")
            if text.count('data-mode="daily"') != 1:
                raise ValueError("newtab/index.html must contain exactly one data-mode=\"daily\"")
            data = text.replace('data-mode="daily"', 'data-mode="opsec"').encode("utf-8")
        fd = os.open(start / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    return start / "index.html"


def make_profile(prefs: dict) -> Path:
    folder = Path(tempfile.mkdtemp(prefix=PREFIX))      # 0700, unpredictable name, created atomically
    try:
        # The marker goes first: wipe() refuses any directory without it, so a failure below must still find it.
        fd = os.open(folder / MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("foxedge opsec ephemeral profile\n")
        page = write_start_page(folder)
        prefs = {**prefs, "browser.startup.homepage": page.as_uri(), "browser.startup.page": 1}
        fd = os.open(folder / "user.js", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(user_js(prefs))
        # Read it back the way Firefox will and audit it, so what runs is what was checked.
        leaks = proxy.audit_files([folder / "user.js"])
        if leaks:
            raise ValueError("Written profile fails audit: " + "; ".join(leaks))
    except BaseException:
        wipe(folder)
        raise
    return folder


def wipe(folder: Path) -> bool:
    """Delete an ephemeral profile. True when it is gone. Refuses anything that is not ours."""
    if not os.path.lexists(folder):
        return True
    if not _is_ours(folder):
        return False

    def fix(function, path, _info):
        try:
            os.chmod(path, stat.S_IRWXU)
            function(path)
        except OSError:
            pass
    for _ in range(3):                                  # Firefox may still be releasing files
        shutil.rmtree(folder, onerror=fix)
        if not os.path.lexists(folder):
            return True
        time.sleep(0.3)
    return False


def sweep() -> list[Path]:
    """Remove stale profiles from a SIGKILLed run. Only marked directories owned by this user."""
    removed = []
    for path in sorted(Path(tempfile.gettempdir()).glob(PREFIX + "*")):
        if _is_ours(path) and wipe(path):
            removed.append(path)
    return removed


class Terminated(BaseException):
    """Raised from a signal handler so that `finally` blocks run."""
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def _stop(child, grace: float = 10.0) -> None:
    if child is None or child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


PROXY_LOST = 71


def run_firefox(firefox: str, profile: Path, extra_args=(), popen=subprocess.Popen, watchdog=None) -> int:
    """Run Firefox to exit. `watchdog()` returning True (the proxy died) stops the browser at once."""
    argv = [firefox, "-no-remote", "-profile", str(profile), *extra_args]
    child = popen(argv, env={**os.environ, **FIREFOX_ENV}, shell=False)
    try:
        if watchdog is None:
            return child.wait()
        while True:
            code = child.poll()
            if code is not None:
                return code
            if watchdog():
                print("Proxy process exited: stopping the browser (never falling back to a direct connection).",
                      file=sys.stderr)
                return PROXY_LOST
            time.sleep(0.2)
    finally:
        _stop(child)


def launch(firefox: str, kind: str, host: str, port, extra_args=(), popen=subprocess.Popen, watchdog=None) -> int:
    """Build, run, and ALWAYS wipe. Returns Firefox's exit code, or 70 if the wipe failed."""
    prefs = build_prefs(kind, host, port)               # nothing exists on disk yet if this raises
    old = {}
    names = [getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, n)]

    def handler(signum, _frame):
        raise Terminated(signum)
    profile, code, gone = None, 1, True
    try:
        for number in names:
            old[number] = signal.signal(number, handler)
        profile = make_profile(prefs)
        print(DISCLAIMER, file=sys.stderr)
        print(f"Profile {profile} (wiped on exit). Proxy {kind} {host}:{port}, fail-closed.", file=sys.stderr)
        code = run_firefox(firefox, profile, extra_args, popen, watchdog)
    except Terminated as stop:
        print(f"Interrupted by signal {stop.signum}; wiping profile.", file=sys.stderr)
        code = 128 + stop.signum
    finally:
        for number in old:                              # a second signal must not interrupt the wipe
            signal.signal(number, signal.SIG_IGN)
        gone = True if profile is None else wipe(profile)
        for number, before in old.items():
            signal.signal(number, before)
        if not gone:
            print(f"WARNING: could not remove {profile}; run with --sweep.", file=sys.stderr)
    return code if gone else 70


def emit_lock_cfg(folder: Path, kind: str, host: str, port) -> list[Path]:
    """Write files for an Firefox autoconfig install. NEVER touches a Firefox install directory."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    prefs = build_prefs(kind, host, port)
    cfg, boot = folder / "foxedge-opsec.cfg", folder / "autoconfig.js"
    cfg.write_text(proxy.render(prefs, "lock"), encoding="utf-8")   # first line is a comment; autoconfig skips it
    boot.write_text('pref("general.config.filename", "foxedge-opsec.cfg");\npref("general.config.obscure_value", 0);\n',
                    encoding="utf-8")
    return [cfg, boot]


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=DISCLAIMER)
    cli.add_argument("--firefox", help="path to the Firefox binary (default: firefox on PATH)")
    cli.add_argument("--kind", choices=("tor", "socks5", "http"), default="tor")
    cli.add_argument("--host", default="127.0.0.1")
    cli.add_argument("--port", help="proxy port (required to launch)")
    cli.add_argument("--print-prefs", action="store_true", help="print user.js and exit; creates nothing")
    cli.add_argument("--emit-lock-cfg", type=Path, metavar="DIR", help="write autoconfig files to a NEW directory and exit")
    cli.add_argument("--sweep", action="store_true", help="remove stale ephemeral profiles from a killed run, then exit")
    args = cli.parse_args(argv)
    try:
        if args.sweep:
            for path in sweep():
                print("removed", path)
            return 0
        if args.port is None:
            cli.error("--port is required: OPSEC Mode never runs without a proxy")
        if args.print_prefs:
            print(DISCLAIMER, file=sys.stderr)
            sys.stdout.write(user_js(build_prefs(args.kind, args.host, args.port)))
            return 0
        if args.emit_lock_cfg:
            print(DISCLAIMER, file=sys.stderr)
            for path in emit_lock_cfg(args.emit_lock_cfg, args.kind, args.host, args.port):
                print("wrote", path)
            return 0
        firefox = args.firefox or shutil.which("firefox")
        if not firefox or not os.access(firefox, os.X_OK):
            print("Firefox binary not found or not executable; pass --firefox PATH.", file=sys.stderr)
            return 2
        return launch(firefox, args.kind, args.host, args.port)
    except (ValueError, OSError) as error:
        print(f"Refusing to start: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
