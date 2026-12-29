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
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

import daily_profile
import gpo_check
import opsec_ui
import proxy
from systools import which_safe
import tzmap
import ubo_pin
from launch_events import events

HERE = Path(__file__).resolve().parent
DISCLAIMER = ("FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed proxy routing. "
              "Does NOT replace Tor Browser or Tails for nation-state threat models.")
PREFIX = "foxedge-opsec-"
MARKER = ".foxedge-opsec-ephemeral"
PERSIST_MARKER = ".foxedge-opsec-persistent"      # a persistent_opt_in profile: wipe() refuses it, --sweep/--burn never remove it

# OPSEC-only prefs (the Daily Driver keeps its normal profile). One line per reason.
OPSEC_PREFS = {
    # nothing is written to disk that Firefox controls
    "browser.cache.disk.enable": False,
    "browser.cache.disk_cache_ssl": False,
    "browser.cache.offline.enable": False,
    "places.history.enabled": False,
    "browser.formfill.enable": False,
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
    # lets the ephemeral profile's userChrome.css draw the OPSEC frame (amber/crimson bar + badge); the Daily profile never sets it
    "toolkit.legacyUserProfileCustomizations.stylesheets": True,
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
    "extensions.installDistroAddons": False,            # nothing from <install>/distribution/extensions
    "extensions.update.enabled": False,
    "extensions.update.autoUpdateDefault": False,
    "extensions.getAddons.cache.enabled": False,
    # no Safe Browsing list updates or hash lookups: the provider URLs are blanked as well, so even a flipped pref has nowhere to go
    "browser.safebrowsing.provider.google.updateURL": "",
    "browser.safebrowsing.provider.google.gethashURL": "",
    "browser.safebrowsing.provider.google4.updateURL": "",
    "browser.safebrowsing.provider.google4.gethashURL": "",
    "browser.safebrowsing.downloads.remote.url": "",
    # no crash report upload
    "browser.tabs.crashReporting.sendReport": False,
    "breakpad.reportURL": "",
}
# Keys where OPSEC deliberately differs from the Daily Driver's privacy.json. Everything else must agree exactly.
# Safe Browsing is ON for the Daily Driver (spear-phishing and malware protection) and OFF here: every list update,
# URL hash lookup and download reputation check is a third-party request, and OPSEC Mode makes none.
# --with-ubo (browsing profiles only): let Firefox install the ONE pinned uBO XPI staged in <install>/distribution/extensions.
# Everything else about extensions stays locked (no AMO installs, no add-on updates, no webextension updates).
UBO_PREFS = {"extensions.installDistroAddons": True, "extensions.autoDisableScopes": 0, "extensions.enabledScopes": 5,
            "extensions.allowPrivateBrowsingByDefault": True}      # OPSEC windows are always private: without this uBO is installed but inert
OPSEC_OVERRIDES = {
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False,
    "browser.safebrowsing.downloads.remote.enabled": False,
    "browser.safebrowsing.blockedURIs.enabled": False,
    # low-RAM tuning keeps 3 closed tabs undoable for the Daily Driver; OPSEC remembers none
    "browser.sessionstore.max_tabs_undo": 0,
}
# The static start page shown in OPSEC Mode: the shared newtab files, copied into the profile with data-mode="opsec".
NEWTAB = HERE.parent / "newtab"
TOOLS = HERE.parent / "tools"          # the offline scrubber and link cleaner, copied next to the start page
TOOL_FILES = ("metadata_scrubber.html", "metadata_scrubber.css", "metadata_scrubber.js", "metadata_scrubber_ui.js",
              "link_cleaner.html", "link_cleaner.css", "link_cleaner.js", "link_cleaner_ui.js")
START_FILES = ("index.html", "style.css", "app.js", "address.js", "manrope.woff2", "edge-256.png", "edge-32.png")
# Add-ons that phone home to third parties. The Daily Driver provisions them into ITS OWN profile (gecko/daily_profile.py);
# OPSEC Mode must never see them, so any install-wide policy that would install one is a launch blocker.
# FoxEdge's own add-ons: a bare {"installation_mode": "allowed"|"blocked"} for these installs nothing and is what distribution/policies.json holds.
LOCKDOWN_DEFAULT = {"installation_mode": "blocked"}
LOCKDOWN_ALLOW = {"installation_mode": "allowed"}
FOXEDGE_EXTENSION_IDS = ("fireedge-wallet-labs@fireedge.invalid", "tab-freezer@fireedge.invalid")
BLOCKED_EXTENSION_IDS = ("sponsorBlocker@ajay.app", "sponsorBlockerBETA@ajay.app", "uBlock0@raymondhill.net",
                         "fireedge-wallet-labs@fireedge.invalid", "foxedge-opsec-button@fireedge.invalid")
EXTENSION_EGRESS = ("sponsor.ajay.app", "addons.mozilla.org", "easylist.to", "pgl.yoyo.org", "raw.githubusercontent.com")
SYSTEM_POLICY_PATHS = ("/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json",
                       "/usr/lib/firefox-esr/distribution/policies.json", "/usr/lib64/firefox/distribution/policies.json")
EXTENSION_LEAK = 72
PROFILE_EXTENSION_LOCATIONS = ("app-profile", "app-temporary", "app-global", "app-system-local", "app-system-share",
                               "app-system-user")
SESSION_EXTRAS: dict = {}          # arti_runner puts {"arti": pid, "arti_dir": path} here so Burn & Close can stop Arti too
# MOZ_REMOTE_SETTINGS_DEVTOOLS: since Firefox 153 a release build ignores a user.js `services.settings.server` override (it logs
# "Ignoring preference override of remote settings server") unless this variable is set. Without it Strict OPSEC still contacted
# firefox.settings.services.mozilla.com; with it the dummy server URL in privacy.json takes effect and no request is made.
FIREFOX_ENV = {"MOZ_CRASHREPORTER_DISABLE": "1", "MOZ_DISABLE_AUTO_SAFE_MODE": "1", "MOZ_REMOTE_SETTINGS_DEVTOOLS": "1"}


def load_privacy() -> dict:
    return json.loads((HERE / "privacy.json").read_text(encoding="utf-8"))


def daily_layer() -> dict:
    """privacy.json minus the keys OPSEC overrides on purpose. An override that names no privacy.json key is stale."""
    privacy = load_privacy()
    stale = sorted(set(OPSEC_OVERRIDES) - set(privacy))
    if stale:
        raise ValueError("OPSEC_OVERRIDES names keys that are not in privacy.json: " + ", ".join(stale))
    return {k: v for k, v in privacy.items() if k not in OPSEC_OVERRIDES}


def merge(*layers: dict) -> dict:
    """Union of pref layers. The same key with a different value (or type) is an error, never a silent win."""
    out: dict = {}
    for layer in layers:
        for key, value in layer.items():
            if key in out and (out[key] != value or type(out[key]) is not type(value)):
                raise ValueError(f"Conflicting values for {key}: {out[key]!r} vs {value!r}")
            out[key] = value
    return out


# System VPN mode: direct (type 0), explicitly not "use the system proxy": a corporate PAC/WPAD can never reroute the browser.
VPN_PREFS = proxy.direct_prefs()                       # type 0 plus every other leak pref (WebRTC, TRR, HTTP/3, probes, prefetch)


def build_prefs(kind: str, host: str, port, tz: str | None = None, with_ubo: bool = False) -> dict:
    """Every OPSEC session has a proxy. There is no proxy-less mode. `tz` (Custom Proxy = kind "socks5" only) swaps full
    resistFingerprinting for Fingerprinting Protection without the UTC override; Tor ("tor"), VPN and the rest refuse it."""
    prefs = _build_prefs(kind, host, port, tz)
    if with_ubo:
        if kind == "tor":
            raise ValueError("--with-ubo is refused in Tor/Arti mode: every Tor session must look identical (crowd uniformity)")
        prefs.update(UBO_PREFS)
    return prefs


def _build_prefs(kind: str, host: str, port, tz: str | None = None) -> dict:
    if tz is not None:
        if kind != "socks5":
            raise ValueError("a session timezone is only allowed in Custom Proxy mode; Tor/Arti stays UTC")
        prefs = merge(daily_layer(), OPSEC_PREFS, OPSEC_OVERRIDES, proxy.proxy_prefs(kind, host, port))
        prefs.update(TZ_PREFS)
        problems = proxy.audit(prefs)
        if problems:
            raise ValueError("Refusing to start: " + "; ".join(problems))
        return prefs
    if kind == "vpn":                       # System VPN mode: no browser-level proxy at all; the OS routes
        prefs = merge(daily_layer(), OPSEC_PREFS, OPSEC_OVERRIDES, VPN_PREFS)
        problems = proxy.audit_direct(prefs)
        if problems:
            raise ValueError("Refusing to start: " + "; ".join(problems))
        return prefs
    prefs = merge(daily_layer(), OPSEC_PREFS, OPSEC_OVERRIDES, proxy.proxy_prefs(kind, host, port))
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
            text = text.replace('data-mode="daily"', 'data-mode="opsec"')
            text, removed = re.subn(r'\s*<a id="wallet-link"[^>]*>[^<]*</a>', "", text)   # OPSEC: no wallet link at all
            if removed != 1:
                raise ValueError("newtab/index.html must contain exactly one #wallet-link")
            data = text.encode("utf-8")
        fd = os.open(start / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    tools = start / "tools"
    tools.mkdir(mode=0o700)
    for name in TOOL_FILES:
        fd = os.open(tools / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write((TOOLS / name).read_bytes())
    return start / "index.html"


def adopt_profile_dir(path, persist: bool) -> Path:
    """Use a caller-chosen profile folder (a profiles/ store data dir). It must be absolute, a real directory (never a link), ours, and either
    empty or already carrying one of our markers: an arbitrary existing directory is never adopted. Stale launcher-written files are cleared;
    everything else in it (cookies, storage: the persistent data) is left alone."""
    folder = Path(path)
    if not folder.is_absolute():
        raise ValueError("--profile-dir must be an absolute path")
    if ".." in folder.parts:
        raise ValueError("--profile-dir must not contain '..'")
    if os.path.lexists(folder):
        meta = folder.lstat()
        if not stat.S_ISDIR(meta.st_mode) or (hasattr(os, "getuid") and meta.st_uid != os.getuid()):
            raise ValueError("--profile-dir must be a real directory you own (links are refused)")
        names = os.listdir(folder)
        have = {MARKER, PERSIST_MARKER} & set(names)
        if names and not have:
            raise ValueError("--profile-dir is not empty and is not a FoxEdge profile; refusing to adopt it")
        if (persist and MARKER in have) or (not persist and PERSIST_MARKER in have):
            raise ValueError("--profile-dir was created in the other mode (persistent vs ephemeral); refusing to switch it")
    else:
        folder.mkdir(mode=0o700, parents=True)
    for name in ("start", "chrome", "user.js"):
        stale = folder / name
        if os.path.lexists(stale):
            if stale.is_symlink() or stale.is_file():
                stale.unlink()
            else:
                shutil.rmtree(stale)
    return folder


def make_profile(prefs: dict, folder: Path | None = None, persist: bool = False) -> Path:
    adopted = folder is not None
    folder = adopt_profile_dir(folder, persist) if adopted else Path(tempfile.mkdtemp(prefix=PREFIX))      # 0700, unpredictable name, created atomically
    marker = PERSIST_MARKER if persist else MARKER
    try:
        # The marker goes first: wipe() refuses any directory without it, so a failure below must still find it.
        if not os.path.lexists(folder / marker):
            fd = os.open(folder / marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write("foxedge opsec %s profile\n" % ("persistent" if persist else "ephemeral"))
        page = write_start_page(folder)
        opsec_ui.write_chrome(folder)                   # OPSEC window frame; only ever written into this ephemeral profile
        prefs = {**prefs, "browser.startup.homepage": page.as_uri(), "browser.startup.page": 1}
        fd = os.open(folder / "user.js", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(user_js(prefs))
        # Read it back the way Firefox will and audit it, so what runs is what was checked.
        leaks = proxy.audit_files([folder / "user.js"], direct=prefs.get("network.proxy.type") == 0)
        if leaks:
            raise ValueError("Written profile fails audit: " + "; ".join(leaks))
    except BaseException:
        if not persist:
            wipe(folder)
        raise
    return folder


def wipe(folder: Path, sleep=time.sleep, rmtree=shutil.rmtree) -> bool:
    """Delete an ephemeral profile. True when it is gone. Refuses anything that is not ours."""
    if not os.path.lexists(folder):
        return True
    if os.path.lexists(folder / PERSIST_MARKER):       # a persistent_opt_in profile is never wiped by the launcher; only profiles.delete(confirm=True) removes it
        return False
    if not _is_ours(folder):
        return False

    def fix(function, path, _info):
        try:
            if not os.path.islink(path):
                os.chmod(path, stat.S_IRWXU)          # also clears the read-only attribute on Windows; never through a link
            if function in (os.unlink, os.remove, os.rmdir):      # rmtree's os.open/os.scandir failures are retried by the schedule
                function(path)
        except Exception:                              # a failed fix must never abort the wipe: the next attempt retries
            pass
    for delay in wipe_schedule(opsec_ui.is_windows()):
        rmtree(folder, onerror=fix)
        if not os.path.lexists(folder):
            return True
        sleep(delay)                                    # Firefox / antivirus / indexers may still hold handles
    return not os.path.lexists(folder)


def wipe_schedule(windows: bool) -> list[float]:
    """Pauses between wipe attempts (bounded). POSIX: 3 tries over ~1 s. Windows: 8 tries with exponential backoff
    (0.1 s doubling, capped at 2 s, about 9 s in all), because antivirus scanners and the search indexer commonly
    keep a handle open for a moment after Firefox exits, and an open handle makes rmdir fail on Windows."""
    if not windows:
        return [0.3, 0.3, 0.3]
    return [min(0.1 * 2 ** n, 2.0) for n in range(8)]


SWEEP_GRACE = 60.0       # a profile this young may not have its session record yet (the launcher writes it right after Firefox starts)


def live_session(path: Path, identity=None, now=time.time) -> str | None:
    """Why `path` must NOT be swept (a still-running session), or None when it is dead/orphaned.
    A profile is live if any pid in its session record (runner, Firefox, Arti) is still the same process (start time matches),
    or if it has no session record yet and was created moments ago. An Arti state dir is live if a live profile points at it."""
    identity = identity or opsec_ui.proc_identity
    doc = opsec_ui.read_session(path)
    for name in ("runner", "firefox", "arti"):
        entry = doc.get(name)
        if isinstance(entry, dict):
            try:
                pid = int(entry["pid"])
            except (KeyError, TypeError, ValueError):
                continue
            if pid > 1 and entry.get("id") is not None and identity(pid) == entry["id"]:
                return f"{name} pid {pid} is still running"
            if pid > 1 and entry.get("id") is None and _pid_exists(pid):
                return f"{name} pid {pid} is still running (start time unknown)"
    if not doc:
        try:
            if now() - path.lstat().st_mtime < SWEEP_GRACE:
                return "created moments ago (no session record yet)"
        except OSError:
            pass
    return None


def _pid_exists(pid: int) -> bool:
    """Conservative liveness for an entry whose start time could not be read. Never sends a signal on Windows."""
    if opsec_ui.is_windows():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def sweep(identity=None, now=time.time, rm=None) -> list[Path]:
    """Remove stale profiles from a SIGKILLed run. Only marked directories owned by this user, and NEVER a session whose
    processes are still running (use --burn for those). Prints a note for each live session it leaves alone."""
    rm = rm or wipe
    removed, protected = [], set()
    candidates = [p for p in sorted(Path(tempfile.gettempdir()).glob(PREFIX + "*")) if _is_ours(p)]
    profiles = [p for p in candidates if not p.name.startswith(PREFIX + "arti-")]
    for path in profiles:
        reason = live_session(path, identity, now)
        if reason:
            print(f"skipped {path} (live session: {reason}); use --burn to end it", file=sys.stderr)
            doc = opsec_ui.read_session(path)
            if isinstance(doc.get("arti_dir"), str):
                protected.add(os.path.realpath(doc["arti_dir"]))
            continue
        if rm(path):
            removed.append(path)
    for path in candidates:
        if not path.name.startswith(PREFIX + "arti-"):
            continue
        if os.path.realpath(path) in protected:
            print(f"skipped {path} (used by a live session)", file=sys.stderr)
            continue
        try:
            if now() - path.lstat().st_mtime < SWEEP_GRACE or now() - (path / "arti.log").stat().st_mtime < SWEEP_GRACE:
                print(f"skipped {path} (arti state in use moments ago)", file=sys.stderr)
                continue
        except OSError:
            pass
        if rm(path):
            removed.append(path)
    return removed


class Terminated(BaseException):
    """Raised from a signal handler so that `finally` blocks run."""
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def _stop(child, grace: float = 10.0, run=subprocess.run) -> None:
    if child is None:
        return
    if opsec_ui.is_windows():
        # Process.terminate() on Windows ends only that one process; firefox.exe content processes and arti.exe would be
        # orphaned and keep the profile's files locked. End the whole tree, also when the parent already exited.
        pid = getattr(child, "pid", None)
        if isinstance(pid, int) and pid > 1:
            try:
                opsec_ui.kill_tree(pid, run)
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                print(f"WARNING: taskkill failed for pid {pid} ({type(error).__name__}).", file=sys.stderr)
        if child.poll() is None:
            try:
                child.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        return
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


PROXY_LOST = 71


# Custom Proxy mode with an explicit --tz: Firefox's Fingerprinting Protection replaces full resistFingerprinting so the timezone can follow
# the proxy's exit region ("-JSDateTimeUTC" leaves Date/Intl on the process TZ). Tor/Arti never gets these: it stays UTC + en-US + letterboxing.
TZ_PREFS = {
    "privacy.resistFingerprinting": False,
    "privacy.resistFingerprinting.pbmode": False,
    "privacy.fingerprintingProtection": True,
    "privacy.fingerprintingProtection.pbmode": True,
    "privacy.fingerprintingProtection.overrides": "+AllTargets,-JSDateTimeUTC",
}
# The *_PROXY variables are dropped too: Firefox's proxy comes from the pinned network.proxy.* prefs, never from the parent environment.
STRIP_ENV_EXACT = frozenset({"TZ", "SSLKEYLOGFILE", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "FOXEDGE_PROXY_URI", "MOZ_LOG", "MOZ_LOG_FILE",
                             "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY"})
STRIP_ENV_PREFIXES = ("XRE_", "NSPR_LOG", "FOXEDGE_")


def firefox_environment(environ) -> dict:
    """The parent's environment minus what would write secrets to disk or redirect the profile: TLS key logs, Gecko/NSPR logs,
    XRE_* profile overrides, preload hooks, and any FoxEdge variable (a proxy login must never reach Firefox)."""
    return {k: v for k, v in environ.items() if k.upper() not in STRIP_ENV_EXACT and not k.upper().startswith(STRIP_ENV_PREFIXES)}


def run_firefox(firefox: str, profile: Path, extra_args=(), popen=subprocess.Popen, watchdog=None, tz_env: str | None = None) -> int:
    """Run Firefox to exit. `watchdog()` returning True (the proxy died) stops the browser at once."""
    argv = [firefox, "-no-remote", "-profile", str(profile), *extra_args]
    if opsec_ui.is_windows():
        argv.insert(1, "-wait-for-browser")             # else firefox.exe may be only a launcher that exits while the browser runs on
    env = {**firefox_environment(os.environ), **FIREFOX_ENV}           # an inherited TZ is dropped: only the launcher may set one
    if tz_env:
        env["TZ"] = tz_env
    # With --json-events stdout belongs to the event stream: Firefox's own chatter must not share it.
    child = popen(argv, env=env, shell=False, stdout=subprocess.DEVNULL) if events.enabled else popen(argv, env=env, shell=False)
    try:
        try:
            opsec_ui.record_session(profile, child.pid, SESSION_EXTRAS)     # lets --burn / the Burn window find everything
        except (ValueError, OSError, TypeError, AttributeError) as error:
            print(f"WARNING: Burn & Close cannot find this session ({error}); Ctrl-C still wipes.", file=sys.stderr)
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


# ---------------------------------------------------------------- startup splash (stdlib tkinter, separate helper process)
SPLASH_BG, SPLASH_FG, SPLASH_MUTED, SPLASH_ACCENT = "#0B0E14", "#E6EAF2", "#7D8799", "#FF8A3D"
SPLASH_STAGES = ("Starting Arti\u2026", "Locking proxy\u2026", "Launching FoxEdge\u2026")
SPLASH_MAX_SECONDS = 180          # the helper closes itself even if the launcher dies without closing its pipe


def splash_skip_reason(no_splash: bool = False, environ=None, platform: str | None = None, tk_available=None) -> str | None:
    """Why the splash must not be shown, or None. Never raises: any doubt means no splash, so CI and xvfb-run never hang."""
    environ = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    if no_splash:
        return "--no-splash"
    if str(environ.get("CI", "")).strip().lower() in ("1", "true", "yes"):
        return "CI is set"
    if str(environ.get("FOXEDGE_NO_SPLASH", "")).strip() not in ("", "0"):
        return "FOXEDGE_NO_SPLASH is set"
    if platform.startswith("linux") and not (environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY")):
        return "no display"
    if tk_available is None:
        try:
            import tkinter  # noqa: F401
            tk_available = True
        except Exception:                                # ImportError, or a broken Tcl/Tk install
            tk_available = False
    if not tk_available:
        return "tkinter is not available"
    return None


class Splash:
    """A frameless dark card in its own process (tkinter must own its main thread). The launcher sends one status line at a time
    over a pipe; closing the pipe, or `close()`, ends it. Every failure is swallowed: a splash must never block or break a launch."""

    def __init__(self, popen=subprocess.Popen):
        self.popen, self.child = popen, None

    def start(self, text: str = SPLASH_STAGES[0]) -> "Splash":
        try:
            self.child = self.popen([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--splash-child"], shell=False,
                                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.status(text)
        except (OSError, ValueError):
            self.child = None
        return self

    def status(self, text: str) -> None:
        if self.child is None:
            return
        try:
            self.child.stdin.write((text.replace("\n", " ") + "\n").encode("utf-8"))
            self.child.stdin.flush()
        except (OSError, ValueError, AttributeError):
            self.child = None

    def close(self, grace: float = 0.0) -> None:
        """Ask the card to go away (after `grace` seconds, so it can cover the browser window appearing); never waits for it."""
        child, self.child = self.child, None
        if child is None:
            return
        try:
            if grace > 0:
                child.stdin.write(f"\x00close {grace}\n".encode("ascii"))
                child.stdin.close()
            else:
                child.stdin.close()
                child.kill()
        except (OSError, ValueError, AttributeError):
            pass
        if grace <= 0:
            try:
                child.wait(timeout=2)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass


def make_splash(no_splash: bool = False, environ=None, platform: str | None = None, tk_available=None, popen=subprocess.Popen,
                text: str = SPLASH_STAGES[0]):
    """A started Splash, or None when it must be skipped (see splash_skip_reason)."""
    if splash_skip_reason(no_splash, environ, platform, tk_available) is not None:
        return None
    splash = Splash(popen).start(text)
    return splash if splash.child is not None else None


def splash_child() -> int:
    """The helper process: draw the card, read status lines from stdin, exit on EOF, on a close request, or after SPLASH_MAX_SECONDS."""
    import queue
    import threading
    import tkinter
    lines: "queue.Queue[str | None]" = queue.Queue()

    def reader():
        for raw in sys.stdin.buffer:
            lines.put(raw.decode("utf-8", "replace").rstrip("\n"))
        lines.put(None)
    threading.Thread(target=reader, daemon=True).start()
    root = tkinter.Tk()
    root.withdraw()
    root.overrideredirect(True)
    root.configure(bg=SPLASH_BG)
    width, height = 440, 230
    root.geometry(f"{width}x{height}+{(root.winfo_screenwidth() - width) // 2}+{(root.winfo_screenheight() - height) // 2}")
    try:
        root.attributes("-topmost", True)
    except tkinter.TclError:
        pass
    tkinter.Label(root, text="FoxEdge", bg=SPLASH_BG, fg=SPLASH_FG, font=("Helvetica", 38, "bold")).pack(pady=(46, 4))
    tkinter.Label(root, text="Private by default", bg=SPLASH_BG, fg=SPLASH_MUTED, font=("Helvetica", 11)).pack()
    label = tkinter.Label(root, text=SPLASH_STAGES[0], bg=SPLASH_BG, fg=SPLASH_MUTED, font=("Helvetica", 11))
    label.pack(pady=(26, 8))
    bar = tkinter.Canvas(root, width=260, height=3, bg="#1B2130", highlightthickness=0)
    bar.pack()
    chunk = bar.create_rectangle(0, 0, 70, 3, fill=SPLASH_ACCENT, width=0)
    state = {"x": -70, "deadline": time.monotonic() + SPLASH_MAX_SECONDS, "close_at": None}

    def tick():
        now = time.monotonic()
        try:
            while True:
                line = lines.get_nowait()
                if line is None:
                    state["close_at"] = now
                elif line.startswith("\x00close "):
                    state["close_at"] = now + min(10.0, max(0.0, float(line.split()[1])))
                else:
                    label.config(text=line)
        except queue.Empty:
            pass
        if (state["close_at"] is not None and now >= state["close_at"]) or now >= state["deadline"]:
            root.destroy()
            return
        state["x"] = state["x"] + 6 if state["x"] < 260 else -70
        bar.coords(chunk, state["x"], 0, state["x"] + 70, 3)
        root.after(25, tick)
    root.deiconify()
    root.after(25, tick)
    root.mainloop()
    return 0


REGISTRY_POLICY_KEYS = (("HKLM", r"SOFTWARE\Policies\Mozilla\Firefox"), ("HKCU", r"SOFTWARE\Policies\Mozilla\Firefox"))


class WinRegistry:
    """Reads a registry key into nested dicts: {"name": value, "SubKey": {...}}. Windows only (imports winreg lazily).
    Tests substitute any object with the same `read_tree(hive, subkey)` method (see FakeRegistry in the tests)."""
    MAX_DEPTH, MAX_KEYS = 6, 2000

    def read_tree(self, hive: str, subkey: str):
        import winreg                                    # noqa: PLC0415  (Windows only)
        root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive]
        budget = [self.MAX_KEYS]

        def walk(path, depth):
            budget[0] -= 1
            if budget[0] < 0 or depth > self.MAX_DEPTH:
                raise OSError("registry policy tree too large or too deep to inspect")
            node = {}
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)) as key:
                subkeys, values, _ = winreg.QueryInfoKey(key)
                for index in range(values):
                    name, data, _kind = winreg.EnumValue(key, index)
                    node[name] = data
                for index in range(subkeys):
                    node[winreg.EnumKey(key, index)] = walk(path + "\\" + winreg.EnumKey(key, index), depth + 1)
            return node
        try:
            return walk(subkey, 0)
        except FileNotFoundError:
            return None                                  # key absent: no policy there


def registry_to_policies(tree: dict) -> dict:
    """Shape a registry policy tree like policies.json's "policies" object. Firefox's ADMX writes ExtensionSettings and
    3rdparty either as one JSON string value or as sub-keys; both become dicts here."""
    doc = dict(tree)
    for name in ("ExtensionSettings", "3rdparty", "Preferences"):
        if isinstance(doc.get(name), str):
            doc[name] = json.loads(doc[name])            # ValueError is reported by the caller as a finding
    return doc


def registry_findings(registry=None) -> list[str]:
    """Windows: install-wide extension policy set through the registry (what group policy / ADMX writes). Same rules as
    policies.json. A key that cannot be read is a finding; an absent key is fine. Pass any object with read_tree()."""
    if registry is None:
        if not opsec_ui.is_windows():
            return []
        registry = WinRegistry()
    found = []
    for hive, subkey in REGISTRY_POLICY_KEYS:
        label = f"{hive}\\{subkey}"
        try:
            tree = registry.read_tree(hive, subkey)
            if tree is None:
                continue
            if not isinstance(tree, dict):
                raise ValueError("registry policy key is not a tree")
            doc = registry_to_policies(tree)
        except (OSError, ValueError, KeyError, TypeError) as error:
            found.append(f"{label}: unreadable or malformed ({type(error).__name__}); cannot prove it installs nothing")
            continue
        found += _policy_doc_findings(label, doc)
    return found


NETWORK_POLICY_KEYS = ("Proxy", "DNSOverHTTPS", "Certificates", "WebsiteFilter", "SecurityDevices", "Authentication",
                       "NetworkPrediction", "DisableSystemAddonUpdate")
NETWORK_PREF_PREFIXES = ("network.proxy.", "network.trr.", "media.peerconnection.", "network.http.http3.", "network.dns.",
                         "network.predictor.", "network.prefetch", "network.captive-portal", "network.connectivity-service",
                         "network.security.", "security.", "general.config.")


def _preferences_findings(label: str, prefs) -> list[str]:
    """A policy that sets prefs can override user.js (a locked policy pref wins). Refuse any that touches the network path."""
    if isinstance(prefs, str):
        try:
            prefs = json.loads(prefs)
        except ValueError:
            return [f"{label}: Preferences policy is not valid JSON; cannot prove it leaves the network prefs alone"]
    if not isinstance(prefs, dict):
        return [f"{label}: Preferences policy is not an object"]
    return [f"{label}: policy sets pref {name}, which can override FoxEdge's proxy and leak settings"
            for name in prefs if name in proxy.LEAK_PREFS or name in proxy.ENDPOINT_PREFS or str(name).startswith(NETWORK_PREF_PREFIXES)]


def autoconfig_findings(firefox: str, extra_dirs=("/etc/firefox/defaults/pref", "/usr/lib/firefox/defaults/pref",
                                                  "/usr/lib/firefox-esr/defaults/pref")) -> list[str]:
    """Install-wide autoconfig (general.config.filename in defaults/pref/*.js) runs a .cfg that can lockPref the proxy to
    'none' no matter what user.js says. A stock Firefox has none; any is a finding."""
    binary = Path(os.path.realpath(firefox))
    folders = {binary.parent / "defaults" / "pref", binary.parent.parent / "Resources" / "defaults" / "pref",
               binary.parent / "browser" / "defaults" / "preferences", *(Path(d) for d in extra_dirs)}
    found = []
    for folder in sorted(folders):
        if not folder.is_dir():
            continue
        for js in sorted(folder.glob("*.js")):
            try:
                text = js.read_text(encoding="utf-8", errors="replace")
            except OSError:
                found.append(f"{js}: unreadable; cannot prove it is not an autoconfig loader")
                continue
            if "general.config" in text:
                found.append(f"{js}: autoconfig (general.config.*) can lock prefs over FoxEdge's proxy settings")
    return found


def _policy_doc_findings(label: str, doc: dict, allow_ubo: bool = False) -> list[str]:
    found = []
    for key in NETWORK_POLICY_KEYS:
        if key in doc:
            found.append(f"{label}: policy {key} can reroute or weaken network traffic")
    if "Preferences" in doc:
        found += _preferences_findings(label, doc["Preferences"])
    settings = doc.get("ExtensionSettings", {})
    if not isinstance(settings, dict):
        found.append(f"{label}: ExtensionSettings is not an object")
        settings = {}
    for ext_id, entry in settings.items():
        wants = isinstance(entry, dict) and (entry.get("install_url") or
                                             entry.get("installation_mode") in ("force_installed", "normal_installed"))
        # The extension lockdown in distribution/policies.json is accepted ONLY in exactly this shape: "*" is {"installation_mode": "blocked"}
        # and each FoxEdge id is {"installation_mode": "allowed"}. Any extra key (install_url, updates_disabled, install_sources,
        # runtime_allowed_hosts, allowed_permissions, ...), a force/normal install, an empty dict or a non-dict is refused.
        if ext_id == "*":
            if entry != LOCKDOWN_DEFAULT:
                found.append(f"{label}: ExtensionSettings \"*\" must be exactly {LOCKDOWN_DEFAULT}")
            continue
        if ext_id in FOXEDGE_EXTENSION_IDS:
            if entry != LOCKDOWN_ALLOW:
                found.append(f"{label}: policy entry for {ext_id} must be exactly {LOCKDOWN_ALLOW}")
            continue
        if ext_id == ubo_pin.UBO_ID and allow_ubo:         # only with --with-ubo, only the exact pinned shapes
            found += ubo_pin.ubo_policy_findings(label, entry, None)
            continue
        if wants or ext_id in BLOCKED_EXTENSION_IDS:
            found.append(f"{label}: policy installs or manages extension {ext_id}")
    if doc.get("Extensions", {}).get("Install") if isinstance(doc.get("Extensions"), dict) else False:
        found.append(f"{label}: legacy Extensions.Install policy")
    if doc.get("3rdparty"):
        if allow_ubo and ubo_pin.UBO_ID in settings:
            found += ubo_pin.filter_list_findings(label, doc["3rdparty"])
        else:
            found.append(f"{label}: 3rdparty managed storage is set for extensions")
    return found


def policy_findings(firefox: str, system_paths=None, registry=None, allow_ubo: bool = False) -> list[str]:
    """Reasons the Firefox INSTALL would inject extensions into any profile, OPSEC profiles included.
    Enterprise policies are install-wide: a policies.json that installs uBlock Origin or SponsorBlock would install
    them here too, and they would contact their update/list/segment servers. The shipped gecko/policies.json installs
    no extension (the Daily Driver gets its add-ons per profile) and passes; anything that does install one fails.
    Unreadable or malformed policy files are findings: if it cannot be read it cannot be proven harmless."""
    system_paths = SYSTEM_POLICY_PATHS if system_paths is None else system_paths
    binary = Path(os.path.realpath(firefox))
    folders = {binary.parent / "distribution", binary.parent.parent / "Resources" / "distribution",
               binary.parent.parent / "distribution"}
    files = sorted({f / "policies.json" for f in folders} | {Path(p) for p in system_paths})
    found = []
    for path in files:
        if not os.path.lexists(path):
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))["policies"]
            if not isinstance(doc, dict):
                raise ValueError("policies is not an object")
        except (OSError, ValueError, KeyError, UnicodeError) as error:
            found.append(f"{path}: unreadable or malformed ({type(error).__name__}); cannot prove it installs nothing")
            continue
        found += _policy_doc_findings(str(path), doc, allow_ubo)
    found += registry_findings(registry)                 # Windows: HKLM and HKCU policy keys (no-op elsewhere)
    found += autoconfig_findings(firefox)
    extras = binary.parent / "distribution" / "extensions", binary.parent.parent / "Resources" / "distribution" / "extensions"
    for d in extras:
        if d.is_dir() and any(d.iterdir()):
            found += ubo_pin.staged_findings(d) if allow_ubo else [f"{d}: distribution add-ons present"]
    return found


def scan_profile_extensions(profile: Path, allow_ubo: bool = False) -> list[str]:
    """Extensions that actually ended up in the profile (run after Firefox exits, before the wipe)."""
    found = []
    folder = profile / "extensions"
    allowed_files = {ubo_pin.UBO_ID + ".xpi"} if allow_ubo else set()
    if folder.is_dir() and any(p.name not in allowed_files for p in folder.iterdir()):
        found.append("profile extensions/ is not empty: " + ", ".join(sorted(p.name for p in folder.iterdir() if p.name not in allowed_files)))
    try:
        addons = json.loads((profile / "extensions.json").read_text(encoding="utf-8")).get("addons", [])
    except (OSError, ValueError, AttributeError):
        addons = []
    for addon in addons if isinstance(addons, list) else []:
        ext_id, where = str(addon.get("id")), str(addon.get("location"))
        if allow_ubo and ext_id == ubo_pin.UBO_ID:                  # the one pinned, verified add-on the user opted into
            continue
        if ext_id in BLOCKED_EXTENSION_IDS or where in PROFILE_EXTENSION_LOCATIONS:
            found.append(f"extension {ext_id} loaded from {where}")
    return found


def zero_leak_audit(kind: str, host: str, port, firefox: str | None = None, user_js_path: Path | None = None,
                    system_paths=None) -> list[tuple[str, str, str]]:
    """Rows of (PASS|FAIL|INFO, check, detail). Every leak-prevention layer must hold at the same time."""
    rows = []

    def row(ok, name, detail=""):
        rows.append(("PASS" if ok else "FAIL", name, detail))
    layers = {"privacy.json (minus OPSEC overrides)": daily_layer(), "OPSEC": OPSEC_PREFS, "OPSEC overrides": OPSEC_OVERRIDES}
    try:
        layers["proxy"] = proxy.proxy_prefs(kind, host, port)
        final = merge(*layers.values())
        row(True, "layers privacy.json + OPSEC + overrides + proxy.py merge with zero contradictions", f"{len(final)} prefs")
    except ValueError as error:
        row(False, "layers merge with zero contradictions", str(error))
        return rows
    problems = proxy.audit(final)
    row(not problems, "proxy.audit on the combined prefs", "; ".join(problems))
    for name, layer in layers.items():
        wrong = [k for k, v in layer.items() if k not in final or final[k] != v or type(final[k]) is not type(v)]
        row(not wrong, f"every {name} pref is active in the combined set", ", ".join(wrong))
    must = {"xpinstall.enabled": False, "extensions.enabledScopes": 0, "extensions.autoDisableScopes": 15,
            "extensions.installDistroAddons": False, "extensions.update.enabled": False,
            "privacy.resistFingerprinting": True, "browser.cache.disk.enable": False, "places.history.enabled": False,
            "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
            "browser.safebrowsing.downloads.remote.enabled": False, "browser.safebrowsing.provider.google4.updateURL": "",
            "browser.safebrowsing.provider.google4.gethashURL": "", "app.normandy.enabled": False,
            "toolkit.telemetry.unified": False, "beacon.enabled": False, "browser.send_pings": False}
    weak = [k for k, v in must.items() if final.get(k) != v or type(final.get(k)) is not type(v)]
    row(not weak, "no extension, Safe Browsing or reputation lookup can run through prefs", ", ".join(weak))
    shipped = json.loads((HERE / "policies.json").read_text(encoding="utf-8"))["policies"]
    pushed = sorted(set(shipped.get("ExtensionSettings", {})) | (set(shipped) & {"Extensions", "3rdparty"}))
    row(not pushed, "gecko/policies.json installs no extension install-wide", ", ".join(pushed))
    daily = set(daily_profile.EXTENSIONS)
    row(set(BLOCKED_EXTENSION_IDS) >= daily, "every Daily Driver per-profile extension is on the OPSEC block list",
        ", ".join(sorted(daily - set(BLOCKED_EXTENSION_IDS))))
    rows.append(("INFO", "hosts the blocked extensions contact", ", ".join(EXTENSION_EGRESS)))
    if firefox:
        findings = policy_findings(firefox, system_paths)
        row(not findings, "Firefox install injects no extensions (policies, distribution add-ons)", " | ".join(findings))
    else:
        rows.append(("INFO", "Firefox install policy check skipped", "pass --firefox PATH"))
    if user_js_path:
        try:
            statements = proxy.parse_assignments(Path(user_js_path).read_text(encoding="utf-8"))
            seen = {k: v for _, k, v in statements}
            missing = [k for k, v in final.items() if k not in seen or seen[k] != v or type(seen[k]) is not type(v)]
            row(not missing, f"{user_js_path} holds every combined pref with the exact value", ", ".join(missing[:8]))
            leaks = proxy.audit_files([Path(user_js_path)])
            row(not leaks, f"proxy.py audit of {user_js_path}", "; ".join(leaks))
        except (OSError, ValueError) as error:
            row(False, f"read {user_js_path}", str(error))
    return rows


def launch(firefox: str, kind: str, host: str, port, extra_args=(), popen=subprocess.Popen, watchdog=None,
           burn_window: bool = False, ui_popen=subprocess.Popen, splash=None, tz: str | None = None, with_ubo: bool = False,
           profile_dir=None, persist: bool = False) -> int:
    """Build, run, and ALWAYS wipe. Returns Firefox's exit code, or 70 if the wipe failed.
    burn_window=True also shows the always-on-top Burn & Close window (a separate process, stopped before the wipe)."""
    try:
        extra = {"profile_dir": profile_dir, "persist": persist} if (profile_dir or persist) else {}
        return _launch(firefox, kind, host, port, extra_args, popen, watchdog, burn_window, ui_popen, splash, tz, with_ubo, **extra)
    finally:
        if splash is not None:
            splash.close()                              # a no-op once it was handed over (browser started); instant on any abort


def _launch(firefox, kind, host, port, extra_args, popen, watchdog, burn_window, ui_popen, splash, tz=None, with_ubo=False, profile_dir=None, persist=False) -> int:
    if persist and not profile_dir:
        raise ValueError("--persist needs --profile-dir")
    if splash is not None:
        splash.status(SPLASH_STAGES[1])
    tz_env = tzmap.resolve(tz, opsec_ui.is_windows()) if tz is not None else None
    prefs = build_prefs(kind, host, port, tz, with_ubo)     # nothing exists on disk yet if this raises
    events.step("ubo", "start" if with_ubo else "skipped", "pinned uBlock Origin" if with_ubo else "not requested for this profile")
    if with_ubo:
        ubo_pin.load_pin()                                   # fail closed on an unpopulated/UNVERIFIED pin before anything starts
        if not (Path(os.path.realpath(firefox)).parent / "distribution" / "extensions" / ubo_pin.load_pin()["stage_name"]).is_file():
            raise ValueError("--with-ubo needs the pinned uBlock Origin staged next to this Firefox: run scripts/fetch_pinned_ubo.py --firefox PATH --apply first")
    if with_ubo:
        events.step("ubo", "ok", "pinned file present; policy shape verified next")
    injected = policy_findings(firefox, allow_ubo=True) if with_ubo else policy_findings(firefox)
    if injected:
        raise ValueError("this Firefox install would inject extensions into OPSEC Mode; remove the install-wide extension "
                         "policy (the Daily Driver gets its add-ons per profile via gecko/daily_profile.py). " + " | ".join(injected))
    for warning in gpo_check.findings():
        print("WARNING: " + warning, file=sys.stderr)
        events.warn("validate", warning)
    old = {}
    names = [getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, n)]

    def handler(signum, _frame):
        raise Terminated(signum)
    profile, code, gone, ui = None, 1, True, None
    try:
        for number in names:
            old[number] = signal.signal(number, handler)
        profile = make_profile(prefs, profile_dir, persist) if profile_dir else make_profile(prefs)
        print(DISCLAIMER, file=sys.stderr)
        print(f"Profile {profile} ({'PERSISTENT: kept on exit' if persist else 'wiped on exit'}). Proxy {kind} {host}:{port}, fail-closed.", file=sys.stderr)
        if burn_window:
            ui = ui_popen([sys.executable, str(HERE / "opsec_ui.py"), "--burn-window", str(profile)], shell=False,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if splash is not None:
            splash.status(SPLASH_STAGES[2])
            started = popen

            def popen(*a, **k):                         # hand the card over once the browser process exists
                child = started(*a, **k)
                splash.close(grace=2.5)
                return child
        events.step("launch", "start", "starting the isolated browser session")
        started_child = popen

        def popen(*a, **k):                             # the event fires when the browser process really exists
            child = started_child(*a, **k)
            events.step("launch", "ok", "browser process started; profile is wiped on exit")
            return child
        code = run_firefox(firefox, profile, extra_args, popen, watchdog, tz_env)
        loaded = scan_profile_extensions(profile, with_ubo)
        if loaded:
            print("ZERO-LEAK VIOLATION: " + "; ".join(loaded), file=sys.stderr)
            code = EXTENSION_LEAK
    except Terminated as stop:
        print(f"Interrupted by signal {stop.signum}; wiping profile.", file=sys.stderr)
        code = 128 + stop.signum
    finally:
        for number in old:                              # a second signal must not interrupt the wipe
            signal.signal(number, signal.SIG_IGN)
        _stop(ui, grace=2.0)
        gone = True if (profile is None or persist) else wipe(profile)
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


PREFLIGHT_EXIT = 3
PREFLIGHT_TIMEOUT = 900.0
LIVE_VERIFY = HERE.parent / "scripts" / "fe_live_verify.py"


def preflight_stack(args) -> tuple[str, str, int, str | None]:
    """(kind, host, port, tz) of the stack the flags configure. The port is a placeholder: only the written prefs are checked here."""
    network = args.network or ("proxy" if args.proxy_uri else "arti")
    if network == "vpn":
        if args.tz is not None:
            raise ValueError("--tz is only allowed with --network proxy")
        return "vpn", "-", 0, None
    if network == "proxy":
        return "socks5", "127.0.0.1", 9050, args.tz
    if args.tz is not None:
        raise ValueError("--tz is only allowed with --network proxy")
    return "tor", "127.0.0.1", 9050, None


def fast_preflight(args) -> list[str]:
    """Launcher-only checks, no browser: the prefs for the configured stack build and audit, and the user.js that would be written
    reads back clean (make_profile re-audits the file). The profile exists only inside this call and is always wiped."""
    kind, host, port, tz = preflight_stack(args)
    if tz is not None:
        tzmap.resolve(tz, opsec_ui.is_windows())
    prefs = build_prefs(kind, host, port, tz)
    profile = make_profile(prefs)
    try:
        return [] if (profile / "user.js").is_file() else ["user.js was not written"]
    finally:
        if not wipe(profile):
            return [f"could not wipe the preflight profile {profile}"]


def live_preflight(firefox: str, timeout: float = PREFLIGHT_TIMEOUT, popen=subprocess.Popen) -> list[str]:
    """Run scripts/fe_live_verify.py (leak phases: dead-proxy canaries + local self-check; loopback only) in a private temp dir that is
    removed afterwards. A missing script, a timeout or any FAIL row is a failure. The checker's Marionette lives ONLY in that run."""
    if not LIVE_VERIFY.is_file():
        return [f"{LIVE_VERIFY.name} not found; cannot run the leak preflight"]
    scratch = Path(tempfile.mkdtemp(prefix="foxedge-preflight-"))
    reasons: list[str] = []
    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith("FOXEDGE_")}
        env["TMPDIR"] = env["TEMP"] = env["TMP"] = str(scratch)
        env["PYTHONIOENCODING"] = "utf-8"                    # the checker prints non-ASCII; never depend on the Windows locale code page
        out = scratch / "out.txt"
        with open(out, "wb") as stream:
            posix = os.name == "posix"
            child = popen([sys.executable, "-B", str(LIVE_VERIFY), "--firefox", firefox, "--repo", str(HERE.parent), "--phase", "leak"],
                          env=env, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT, shell=False, start_new_session=posix)
            try:
                code = child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                code = None
                _kill_group(child)
        text = out.read_text(encoding="utf-8", errors="replace")
        if code is None:
            reasons.append(f"leak preflight timed out after {timeout:.0f}s")
        elif code != 0:
            reasons.append(f"leak preflight exited with code {code}")
        reasons += [line.strip()[:300] for line in text.splitlines() if line.startswith("FAIL")]
    except OSError as error:
        reasons.append(f"could not run the leak preflight: {error}")
    finally:
        # Every profile the checker made lives inside `scratch`. On Windows Firefox's helper processes, antivirus and the indexer can
        # keep a handle open for a moment after the checker exits, so retry with the same bounded backoff as wipe().
        def _fix(function, path, _info):
            try:
                os.chmod(path, stat.S_IRWXU)
                function(path)
            except OSError:
                pass
        for delay in wipe_schedule(opsec_ui.is_windows()):
            shutil.rmtree(scratch, onerror=_fix)
            if not os.path.lexists(scratch):
                break
            time.sleep(delay)
        if os.path.lexists(scratch):
            reasons.append(f"could not remove {scratch}")
    return reasons


def _kill_group(child) -> None:
    """Stop the checker AND the Firefox it started (only processes this call started)."""
    try:
        if opsec_ui.is_windows():
            opsec_ui.kill_tree(child.pid)
        else:
            os.killpg(child.pid, signal.SIGKILL)
    except (OSError, ValueError):
        pass
    try:
        child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        pass


def write_preflight_log(path, reasons: list[str]) -> None:
    """The failure reason goes to a local file only (0600). Nothing is sent anywhere."""
    lines = ["FoxEdge preflight FAILED: browsing was not started."] + [f"- {r}" for r in reasons]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def run_preflight(args, fast=None, live=None) -> int:
    """0 = every check passed (the caller then launches normally); PREFLIGHT_EXIT = aborted, nothing is left on disk, reason logged."""
    if not args.network:
        print("--preflight/--verify needs an explicit --network arti|proxy|vpn: it checks the stack you name and will not guess one.",
              file=sys.stderr)
        return 2
    firefox = args.firefox or which_safe("firefox")
    if not firefox or not os.access(firefox, os.X_OK):
        print("Firefox binary not found or not executable; pass --firefox PATH.", file=sys.stderr)
        return 2
    reasons: list[str] = []
    events.step("preflight", "start", "local leak checks, canaries only")
    try:
        reasons += (fast or fast_preflight)(args)
    except (ValueError, OSError) as error:
        reasons.append(str(error))
    if not reasons:
        reasons += (live or live_preflight)(firefox)
    if reasons:
        print("Preflight FAILED, browsing was not started:", file=sys.stderr)
        for reason in reasons:
            print(f"  - {reason}", file=sys.stderr)
        if args.preflight_log:
            try:
                write_preflight_log(args.preflight_log, reasons)
                print(f"(also written to {args.preflight_log})", file=sys.stderr)
            except OSError as error:
                print(f"WARNING: could not write {args.preflight_log}: {error}", file=sys.stderr)
        events.step("preflight", "fail", "; ".join(reasons), "Preflight FAILED: " + "; ".join(reasons))
        return PREFLIGHT_EXIT
    print("Preflight passed (loopback checks only; nothing left the machine).", file=sys.stderr)
    events.step("preflight", "ok", "loopback checks passed; nothing left the machine")
    return 0


class _QuietParser(argparse.ArgumentParser):
    def error(self, message):
        if "://" in message or "@" in message or message.count(":") >= 3:        # may echo a proxy login the user typed
            message = "invalid arguments (details hidden: they may contain a proxy login)"
        super().error(message)


def main(argv=None) -> int:
    cli = _QuietParser(description=DISCLAIMER)
    cli.add_argument("--firefox", help="path to the Firefox binary (default: firefox on PATH)")
    cli.add_argument("--kind", choices=("tor", "socks5", "http"), default="tor")
    cli.add_argument("--host", default="127.0.0.1")
    cli.add_argument("--port", help="proxy port (required to launch)")
    cli.add_argument("--print-prefs", action="store_true", help="print user.js and exit; creates nothing")
    cli.add_argument("--emit-lock-cfg", type=Path, metavar="DIR", help="write autoconfig files to a NEW directory and exit")
    cli.add_argument("--zero-leak-audit", action="store_true",
                     help="check privacy.json + OPSEC + proxy prefs hold together, and the install injects no extensions")
    cli.add_argument("--user-js", type=Path, help="with --zero-leak-audit: also audit this user.js against the combined prefs")
    cli.add_argument("--burn-window", action="store_true", help="show an always-on-top Burn & Close window while OPSEC runs")
    cli.add_argument("--no-splash", action="store_true", help="never show the startup splash (also: CI=true, FOXEDGE_NO_SPLASH=1)")
    cli.add_argument("--splash-child", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--network", choices=("arti", "proxy", "vpn"),
                     help="how FoxEdge reaches the internet: arti (Tor, default), proxy (custom proxy via a loopback forwarder), vpn (system VPN)")
    cli.add_argument("--proxy-uri", metavar="URI", help="socks5://[user:pass@]host:port, http(s)://..., or host:port:user:pass. "
                     "'-' reads it from stdin; FOXEDGE_PROXY_URI also works. Kept in memory only.")
    cli.add_argument("--no-vpn-check", action="store_true", help="with --network vpn: do not require an active VPN tunnel interface")
    cli.add_argument("--test-proxy", action="store_true", help="test --proxy-uri through the forwarder (success and latency), then exit")
    cli.add_argument("--arti", help="with --network arti: path to an arti binary you installed (default: arti on PATH)")
    cli.add_argument("--tz", metavar="ZONE", help="with --network proxy ONLY: session timezone, an IANA name (America/New_York) or a POSIX "
                     "TZ string (EST5EDT). Switches full resistFingerprinting to Fingerprinting Protection without the UTC override. "
                     "Tor/Arti and VPN modes refuse it and stay UTC.")
    cli.add_argument("--preflight", "--verify", dest="preflight", action="store_true",
                     help="before opening the browser, run the real-Firefox leak checks (scripts/fe_live_verify.py, local canaries only, no third-party "
                     "requests); on any failure wipe everything, log the reason locally and exit 3")
    cli.add_argument("--preflight-log", metavar="FILE", default=None,
                     help="also write the --preflight failure reason to FILE (mode 0600). Default: stderr only, no file is created")
    cli.add_argument("--with-ubo", dest="with_ubo", action="store_true", default=False,
                     help="browsing sessions only: also load the ONE pinned uBlock Origin staged in <install>/distribution/extensions (never Tor/Arti, never the wallet)")
    cli.add_argument("--without-ubo", dest="with_ubo", action="store_false", help="default; the emergency kill-switch for a pinned uBO (see docs/UBO_UPDATE_POLICY.md)")
    cli.add_argument("--profile-dir", metavar="DIR", help="use this folder (a FoxEdge profile data dir) instead of a temp profile; wiped on exit unless --persist")
    cli.add_argument("--persist", action="store_true", help="with --profile-dir and a custom-proxy/VPN network: keep the folder on exit (persistent_opt_in). Never with Tor/Arti.")
    cli.add_argument("--json-events", action="store_true", help="write launch progress as newline-delimited JSON on stdout (human text stays on stderr)")
    cli.add_argument("--burn", action="store_true", help="Burn & Close every running OPSEC session (kill Firefox and Arti, wipe), then exit")
    cli.add_argument("--wipe-all", action="store_true", help="Wipe All FoxEdge Data: stop sessions, delete persistent profiles, metadata and scratch (needs --confirm-wipe)")
    cli.add_argument("--confirm-wipe", action="store_true", help="required with --wipe-all")
    cli.add_argument("--remove-policies", action="store_true", help="with --wipe-all and --firefox: also delete that install's distribution/policies.json")
    cli.add_argument("--clear-clipboard", action="store_true", help="with --burn: also empty the clipboard (Windows)")
    cli.add_argument("--data-dir", type=Path, help="FoxEdge data folder for --wipe-all (default: the app-data folder)")
    cli.add_argument("--sweep", action="store_true", help="remove stale ephemeral profiles from a killed run, then exit")
    args = cli.parse_args(argv)
    if args.splash_child:
        return splash_child()
    if args.json_events:
        events.enable()
        return _main_with_events(cli, args)
    return _main(cli, args)


def _main_with_events(cli, args) -> int:
    from launch_events import StderrTee
    tee = StderrTee(sys.stderr)
    real_stderr, sys.stderr = sys.stderr, tee
    events.step("validate", "start", "checking the request, binaries and policy guard")
    if not args.preflight:
        events.step("preflight", "skipped", "not requested (--preflight)")
    code = 1
    try:
        code = _main(cli, args)
        return code
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else 2
        raise
    finally:
        sys.stderr = real_stderr
        if code not in (0, None):
            events.fail_current(tee.reason or f"launcher exited with code {code}")
        events.exit(code)


def _remove_policies(args) -> int:
    """--remove-policies (explicit only): delete this install's distribution/policies.json after a fully successful wipe. Nothing else in the install."""
    if not args.remove_policies:
        return 0
    if not args.firefox:
        print("--remove-policies needs --firefox PATH", file=sys.stderr)
        return 2
    target = Path(os.path.realpath(args.firefox)).parent / "distribution" / "policies.json"
    if target.is_file() and not target.is_symlink():
        target.unlink()
        print(f"removed {target}", file=sys.stderr)
    return 0


def _main(cli, args) -> int:
    try:
        if args.wipe_all:
            import wipe_all
            return wipe_all.main(["--wipe-all", *(["--confirm-wipe"] if args.confirm_wipe else []), *(["--data-dir", str(args.data_dir)] if args.data_dir else [])]
                                 ) or _remove_policies(args)
        if args.burn:
            code = opsec_ui.main(["--burn"])
            if args.clear_clipboard:
                import wipe_all
                print("clipboard: " + wipe_all.clear_clipboard(), file=sys.stderr)
            return code
        if args.sweep:
            for path in sweep():
                print("removed", path)
            return 0
        if args.preflight:
            code = run_preflight(args)
            if code:
                return code
        if args.zero_leak_audit:
            if args.port is None:
                cli.error("--port is required")
            rows = zero_leak_audit(args.kind, args.host, args.port, args.firefox, args.user_js)
            print(DISCLAIMER, file=sys.stderr)
            width = max(len(name) for _, name, _ in rows)
            for status, name, detail in rows:
                print(f"{status:<5} {name:<{width}}" + (f"  {detail}" if detail else ""))
            bad = sum(status == "FAIL" for status, _, _ in rows)
            print(f"\n{len(rows)} rows, {bad} FAIL")
            return 1 if bad else 0
        legacy = (args.port is not None or args.print_prefs or args.emit_lock_cfg) and not (args.network or args.proxy_uri or args.test_proxy)
        if legacy:
            os.environ.pop("FOXEDGE_PROXY_URI", None)   # the old --port path never uses it: helpers must not inherit a login
        if not legacy:                                  # no --port: pick the network (flags, picker, or Arti) and start
            import network_mode
            return network_mode.run(args)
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
        firefox = args.firefox or which_safe("firefox")
        if not firefox or not os.access(firefox, os.X_OK):
            print("Firefox binary not found or not executable; pass --firefox PATH.", file=sys.stderr)
            return 2
        if args.tz is not None:
            cli.error("--tz is only allowed with --network proxy")
        return launch(firefox, args.kind, args.host, args.port, burn_window=args.burn_window,
                      splash=make_splash(args.no_splash))
    except (ValueError, OSError) as error:
        print(f"Refusing to start: {error}", file=sys.stderr)
        events.fail_current(str(error))
        return 2


if __name__ == "__main__":
    sys.exit(main())
