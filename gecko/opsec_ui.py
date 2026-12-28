#!/usr/bin/env python3
"""[NEW DRAFT] FoxEdge OPSEC chrome, Burn & Close, and the Daily Driver's 1-click OPSEC launcher. Stdlib only.

Experimental, unaudited. Does NOT replace Tor Browser or Tails for nation-state threat models.

Three parts, all outside the Firefox install (it is never modified, so macOS code signing stays valid):

1. OPSEC chrome. `write_chrome(profile)` puts a userChrome.css in the EPHEMERAL OPSEC profile only: an amber-to-crimson bar
   across the top of the window with the badge `OPSEC · EPHEMERAL`, a crimson tab strip and toolbar. The Daily Driver
   profile never gets it, so the two windows cannot be mistaken for each other.
2. Burn & Close. The OPSEC window has no extensions, so the control lives outside the browser: a small always-on-top
   window (`--burn-window`, started by `opsec_launcher.py --burn-window`) and a command (`--burn`). Both SIGKILL Firefox
   and Arti, stop the launcher, and wipe the temp profile and Arti state. Pids are only signalled when their process start
   time still matches what was recorded, so a recycled pid is never killed.
3. Daily Driver toolbar button. A per-profile WebExtension (gecko/opsec-button) sends ONE fixed message, {"cmd":"launch"},
   to a per-user native-messaging host (`--native-host`). The host starts opsec_launcher / arti_runner as a separate
   process (new session, `-no-remote`, brand-new temp profile) and never reads or writes the running Daily profile.

  python3 gecko/opsec_ui.py --burn                          # burn every running OPSEC session now
  python3 gecko/opsec_ui.py --emit-native-host DIR --firefox PATH [--arti PATH | --socks-port N]
  python3 gecko/opsec_ui.py --build-button-xpi OUT.xpi      # the unsigned button add-on (daily_profile.py --opsec-button)

Windows: processes are stopped as a TREE (`taskkill /PID n /T /F`, list-form, no shell) so no firefox.exe content process or
arti.exe child is left behind; process identity (start time) comes from PowerShell; the native host is registered with
`reg add HKCU\\Software\\Mozilla\\NativeMessagingHosts\\foxedge_opsec` (`--register-native-host`, `--unregister-native-host`).

Limits: userChrome.css needs `toolkit.legacyUserProfileCustomizations.stylesheets` (set in the OPSEC profile's user.js).
The Burn window needs Tk (`tkinter`); without it use `--burn`. Disk-free is not forensics-free (RAM, swap, logs, network).
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shlex
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

from systools import system_tool

HERE = Path(__file__).resolve().parent
TREE = "tree"                  # sentinel "signal": end the whole process tree (Windows)
WIN_HOST_KEY = r"HKCU\Software\Mozilla\NativeMessagingHosts\foxedge_opsec"
MARKER = ".foxedge-opsec-ephemeral"      # equal to opsec_launcher.MARKER / PREFIX (tested)
PERSIST_MARKER = ".foxedge-opsec-persistent"      # equal to opsec_launcher.PERSIST_MARKER (tested)


def _marked(profile: Path) -> bool:
    """An OPSEC profile of either kind. Burn may close a persistent one; only profiles.delete(confirm=True) ever removes its data."""
    return (Path(profile) / MARKER).is_file() or (Path(profile) / PERSIST_MARKER).is_file()
PREFIX = "foxedge-opsec-"
SESSION = ".foxedge-opsec-session"
CHROME_PREFS = {"toolkit.legacyUserProfileCustomizations.stylesheets": True}
BADGE = "OPSEC \u00b7 EPHEMERAL"
BUTTON_ID = "foxedge-opsec-button@fireedge.invalid"
HOST_NAME = "foxedge_opsec"
BUTTON_DIR = HERE / "opsec-button"
BUTTON_FILES = ("manifest.json", "background.js", "opsec.svg")
MAX_MESSAGE = 4096
AMBER, CRIMSON = "#ffb000", "#d1001f"

OPSEC_CHROME_CSS = f"""/* [NEW DRAFT] FoxEdge Strict OPSEC window frame. Written into the ephemeral OPSEC profile ONLY. No images, no URLs. */
@namespace url("http://www.mozilla.org/keymaster/gatekeeper/there.is.only.xul");
#navigator-toolbox::before {{
  content: "{BADGE}";
  display: block;
  padding: 2px 12px;
  text-align: center;
  font: 800 12px/18px system-ui, sans-serif;
  letter-spacing: .18em;
  color: #000;
  background: linear-gradient(90deg, {AMBER}, {CRIMSON});
}}
#navigator-toolbox {{ border-bottom: 3px solid {CRIMSON} !important; }}
#TabsToolbar, #nav-bar, #PersonalToolbar {{ background-color: #2a070c !important; background-image: none !important; }}
.tabbrowser-tab[selected] .tab-background {{ background-color: #8a0014 !important; border-top: 3px solid {AMBER} !important; }}
#urlbar-background {{ border: 2px solid {AMBER} !important; }}
@media (forced-colors: active) {{
  #navigator-toolbox::before {{ background: Highlight; color: HighlightText; }}
}}
"""


def write_chrome(profile: Path) -> Path:
    """Write chrome/userChrome.css into an OPSEC ephemeral profile (marker required). Never the Daily profile."""
    profile = Path(profile)
    if not _marked(profile):
        raise ValueError("not an OPSEC ephemeral profile (marker missing); refusing to write chrome")
    folder = profile / "chrome"
    folder.mkdir(mode=0o700)
    target = folder / "userChrome.css"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(OPSEC_CHROME_CSS)
    return target


# ---------------------------------------------------------------- platform helpers
def platform() -> str:
    """sys.platform, behind a function so tests can pretend to be Windows without patching the interpreter."""
    return sys.platform


def is_windows() -> bool:
    return platform() == "win32"


def kill_tree(pid: int, run=subprocess.run) -> bool:
    """Windows: end a process AND all its children (`taskkill /T /F`; a plain TerminateProcess leaves firefox.exe content
    processes and arti.exe behind). List-form, no shell. True when taskkill reports success or the process is already gone."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        raise ValueError("refusing to kill pid %r" % (pid,))
    result = run([system_tool("taskkill"), "/PID", str(pid), "/T", "/F"], capture_output=True, shell=False, timeout=15)
    return result.returncode in (0, 128)            # 128: "process not found", i.e. already gone


# ---------------------------------------------------------------- sessions and Burn & Close
def proc_identity(pid: int) -> str | None:
    """A string that changes if the pid is recycled (process start time), or None where it cannot be read."""
    try:
        if platform().startswith("linux"):
            stat_line = Path(f"/proc/{int(pid)}/stat").read_text()
            return stat_line.rsplit(")", 1)[1].split()[19]
        if is_windows():
            out = subprocess.run([system_tool("powershell"), "-NoProfile", "-NonInteractive", "-Command",
                                  "(Get-Process -Id %d).StartTime.ToFileTimeUtc()" % int(pid)],
                                 capture_output=True, text=True, timeout=10, shell=False)
            return out.stdout.strip() or None
        out = subprocess.run(["ps", "-p", str(int(pid)), "-o", "lstart="], capture_output=True, text=True, timeout=3, shell=False)
        return out.stdout.strip() or None
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def _entry(pid: int) -> dict:
    return {"pid": int(pid), "id": proc_identity(pid)}


def record_session(profile: Path, firefox_pid: int, extras: dict | None = None) -> Path:
    """Remember who to stop. Written inside the ephemeral profile, so it disappears with it."""
    profile = Path(profile)
    if not _marked(profile):
        raise ValueError("not an OPSEC ephemeral profile")
    extras = extras or {}
    doc = {"runner": _entry(os.getpid()), "firefox": _entry(firefox_pid)}
    if extras.get("arti"):
        doc["arti"] = _entry(extras["arti"])
    if extras.get("arti_dir"):
        doc["arti_dir"] = str(extras["arti_dir"])
    target = profile / SESSION
    fd, tmp = tempfile.mkstemp(prefix=".s-", dir=profile)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(doc, stream)
    os.replace(tmp, target)
    return target


def read_session(profile: Path) -> dict:
    try:
        doc = json.loads((Path(profile) / SESSION).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def find_sessions(tmp: Path | None = None) -> list[Path]:
    """Ephemeral OPSEC profiles in the temp dir that carry a session record (and are ours)."""
    base = Path(tmp) if tmp else Path(tempfile.gettempdir())
    found = []
    for path in sorted(base.glob(PREFIX + "*")):
        try:
            owned = not hasattr(os, "getuid") or path.lstat().st_uid == os.getuid()
        except OSError:
            continue
        if owned and stat.S_ISDIR(path.lstat().st_mode) and _marked(path) and (path / SESSION).is_file():
            found.append(path)
    return found


def _valid(entry, identity=proc_identity) -> int | None:
    """The pid in `entry` if it is a sane, other-than-us pid whose start time still matches; else None."""
    try:
        pid = int(entry["pid"])
    except (KeyError, TypeError, ValueError):
        return None
    if pid <= 1 or pid == os.getpid() or entry.get("id") is None:
        return None
    return pid if identity(pid) == entry["id"] else None


def burn(profile: Path, kill=os.kill, identity=proc_identity, wait: float = 5.0, sleep=time.sleep, run=subprocess.run) -> dict:
    """Burn & Close: SIGKILL Firefox and Arti, stop the launcher, wipe the temp profile and Arti state. Idempotent.
    On Windows each pid is ended as a whole process tree (taskkill /T /F) so no child survives."""
    import opsec_launcher as opsec
    profile = Path(profile)
    hard = TREE if is_windows() else getattr(signal, "SIGKILL", signal.SIGTERM)
    if is_windows() and kill is os.kill:
        def kill(pid, sig, _run=run):                     # noqa: F811
            if sig == TREE:                               # firefox.exe / arti.exe and every child they started
                if not kill_tree(pid, _run):
                    raise OSError("taskkill failed for %d" % pid)
            else:                                         # the runner: NOT its tree, the Burn window is its child and is
                os.kill(pid, sig)                         # the process doing this work; it still has to wipe afterwards
    report = {"profile": str(profile), "killed": [], "skipped": [], "wiped": False}
    doc = read_session(profile) if _marked(profile) else {}
    for name in ("firefox", "arti"):
        if name not in doc:
            continue
        pid = _valid(doc[name], identity)
        if pid is None:
            report["skipped"].append(name)
            continue
        try:
            kill(pid, hard)
            report["killed"].append(name)
        except OSError:
            report["skipped"].append(name)
    runner = _valid(doc.get("runner", {}), identity)
    if runner is not None:
        try:
            kill(runner, signal.SIGTERM)                 # its handler wipes the profile and stops Arti; we verify below
            report["killed"].append("runner")
        except OSError:
            report["skipped"].append("runner")
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and os.path.lexists(profile):
        sleep(0.1)
    if os.path.lexists(profile):
        opsec.wipe(profile)
    arti_dir = doc.get("arti_dir")
    if isinstance(arti_dir, str) and arti_dir and os.path.lexists(arti_dir):      # a malformed session file must not stop the burn
        opsec.wipe(Path(arti_dir))
    report["wiped"] = not os.path.lexists(profile)
    return report


def burn_all(**kw) -> list[dict]:
    return [burn(p, **kw) for p in find_sessions()]


def burn_window(profile: Path, tk=None, poll_ms: int = 500, burn_fn=None) -> int:
    """A small always-on-top window with one big Burn & Close button. Closes by itself when the profile is gone."""
    burn_fn = burn_fn or burn
    if tk is None:
        try:
            import tkinter as tk                          # noqa: N813
        except ImportError:
            print("tkinter is not available; use: python3 gecko/opsec_ui.py --burn", file=sys.stderr)
            return 3
    root = tk.Tk()
    root.title(BADGE)
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass
    root.configure(bg=CRIMSON)
    tk.Label(root, text=BADGE, bg=AMBER, fg="#000000", font=("Helvetica", 12, "bold")).pack(fill="x")

    def do_burn():
        burn_fn(Path(profile))
        root.destroy()
    tk.Button(root, text="Burn & Close", command=do_burn, bg="#000000", fg=AMBER, font=("Helvetica", 16, "bold"),
              padx=20, pady=10).pack(padx=12, pady=12)

    def watch():
        if not os.path.lexists(profile):
            root.destroy()
        else:
            root.after(poll_ms, watch)
    root.after(poll_ms, watch)
    root.mainloop()
    return 0


# ---------------------------------------------------------------- Daily Driver toolbar action (native host)
def host_manifest(wrapper: Path) -> dict:
    return {"name": HOST_NAME, "description": "FoxEdge OPSEC launcher (opens a separate ephemeral window)",
            "path": str(wrapper), "type": "stdio", "allowed_extensions": [BUTTON_ID]}


def _load_config(path: Path) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    firefox = cfg.get("firefox")
    if not isinstance(firefox, str) or not os.path.isabs(firefox) or not os.access(firefox, os.X_OK):
        raise ValueError("config: firefox must be an absolute path to an executable")
    if cfg.get("mode") == "arti":
        if cfg.get("arti") is not None and (not isinstance(cfg["arti"], str) or not os.path.isabs(cfg["arti"])):
            raise ValueError("config: arti must be an absolute path")
    elif cfg.get("mode") == "socks5":
        port = cfg.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            raise ValueError("config: socks5 mode needs an integer port")
    else:
        raise ValueError("config: mode must be 'arti' or 'socks5'")
    return cfg


def launch_argv(cfg: dict, python: str | None = None) -> list[str]:
    python = python or sys.executable
    if cfg["mode"] == "arti":
        argv = [python, str(HERE / "arti_runner.py"), "--firefox", cfg["firefox"]]
        if cfg.get("arti"):
            argv += ["--arti", cfg["arti"]]
    else:
        argv = [python, str(HERE / "opsec_launcher.py"), "--firefox", cfg["firefox"], "--kind", "socks5", "--host", "127.0.0.1",
                "--port", str(cfg["port"])]
    return argv + ["--burn-window"]


DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def spawn_kwargs(breakaway: bool = True) -> dict:
    """Detach the launcher from this process: its own session (POSIX) or process group without a console (Windows).
    Windows: Firefox runs a native-messaging host inside a Job Object and kills the whole job when the host exits, which
    would close the OPSEC window the host just started. CREATE_BREAKAWAY_FROM_JOB takes the child out of that job. Windows
    honours it only if the job allows breakaway; otherwise CreateProcess fails and handle_message retries without it."""
    if is_windows():
        flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        return {"creationflags": flags | CREATE_BREAKAWAY_FROM_JOB if breakaway else flags}
    return {"start_new_session": True}


def handle_message(message, cfg: dict, popen=subprocess.Popen, sessions=find_sessions) -> dict:
    """Exactly {"cmd": "launch"} is accepted. Anything else is refused. One OPSEC session at a time."""
    if not (isinstance(message, dict) and message == {"cmd": "launch"}):
        return {"ok": False, "error": "unsupported message"}
    for path in sessions():
        runner = read_session(path).get("runner", {})
        if _valid(runner) is not None:
            return {"ok": False, "error": "an OPSEC window is already running; use Burn & Close first"}
    # A separate process in its own session: Firefox gets -no-remote and a brand-new temp profile from the launcher.
    common = dict(shell=False, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    survives = True
    try:
        child = popen(launch_argv(cfg), **common, **spawn_kwargs())
    except OSError:
        if not is_windows():
            raise
        # The job forbids breakaway (JOB_OBJECT_LIMIT_BREAKAWAY_OK unset): still start it, but say it may not outlive the host.
        child = popen(launch_argv(cfg), **common, **spawn_kwargs(breakaway=False))
        survives = False
    reply = {"ok": True, "pid": child.pid}
    if not survives:
        reply["warning"] = "could not leave the browser's job object; the OPSEC window may close when this host exits"
    return reply


def read_message(stream) -> object:
    header = stream.read(4)
    if len(header) != 4:
        raise ValueError("no message")
    (size,) = struct.unpack("=I", header)
    if size > MAX_MESSAGE:
        raise ValueError("message too large")
    return json.loads(stream.read(size).decode("utf-8"))


def write_message(stream, value: dict) -> None:
    data = json.dumps(value).encode("utf-8")
    stream.write(struct.pack("=I", len(data)) + data)
    stream.flush()


def native_host(config: Path, stdin=None, stdout=None, popen=subprocess.Popen) -> int:
    stdin, stdout = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    try:
        reply = handle_message(read_message(stdin), _load_config(config), popen)
    except (ValueError, OSError, UnicodeError) as error:
        reply = {"ok": False, "error": "refused: " + type(error).__name__}
    write_message(stdout, reply)
    return 0


def emit_native_host(folder: Path, firefox: str, arti: str | None = None, port: int | None = None) -> list[Path]:
    """Write the host config, a wrapper script and the native-messaging manifest into a NEW folder. Placing the manifest
    in your per-user NativeMessagingHosts folder (POSIX) or registering it (Windows: register_native_host) is yours to do;
    nothing is written outside `folder`."""
    cfg = {"mode": "socks5", "port": port, "firefox": firefox} if port else {"mode": "arti", "arti": arti, "firefox": firefox}
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    config = folder / "foxedge-opsec-host.json"
    config.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    config.chmod(0o600)
    _load_config(config)                                  # refuse to emit what the host would refuse to run
    if is_windows():
        for part in (sys.executable, str(HERE), str(config)):
            if any(c in part for c in '&|<>^%!"\r\n'):
                raise ValueError("a path with cmd.exe metacharacters (& | < > ^ % ! \") cannot go into a .cmd wrapper")
        wrapper = folder / "foxedge-opsec-host.cmd"      # Firefox starts the manifest "path"; a .cmd may launch python
        line = subprocess.list2cmdline([sys.executable, str(HERE / "opsec_ui.py"), "--native-host", "--config", str(config)])
        wrapper.write_text("@echo off\r\n%s\r\n" % line, encoding="utf-8", newline="")
    else:
        wrapper = folder / "foxedge-opsec-host"
        wrapper.write_text("#!/bin/sh\nexec %s %s --native-host --config %s\n" % (
            shlex.quote(sys.executable), shlex.quote(str(HERE / "opsec_ui.py")), shlex.quote(str(config))), encoding="utf-8")
        wrapper.chmod(0o755)
    manifest = folder / f"{HOST_NAME}.json"
    manifest.write_text(json.dumps(host_manifest(wrapper), indent=2) + "\n", encoding="utf-8")
    return [config, wrapper, manifest]


def register_native_host(manifest: Path, run=subprocess.run) -> bool:
    """Windows: point HKCU\\Software\\Mozilla\\NativeMessagingHosts\\foxedge_opsec at the manifest (per user, no admin)."""
    manifest = Path(manifest)
    if manifest.name != f"{HOST_NAME}.json" or not manifest.is_file() or not manifest.is_absolute():
        raise ValueError("register an absolute path to an emitted foxedge_opsec.json")
    json.loads(manifest.read_text(encoding="utf-8"))
    return run([system_tool("reg"), "add", WIN_HOST_KEY, "/ve", "/t", "REG_SZ", "/d", str(manifest), "/f"],
               capture_output=True, shell=False, timeout=15).returncode == 0


def unregister_native_host(run=subprocess.run) -> bool:
    return run([system_tool("reg"), "delete", WIN_HOST_KEY, "/f"], capture_output=True, shell=False, timeout=15).returncode in (0, 1)


HOST_DIR_HINT = {"darwin": "~/Library/Application Support/Mozilla/NativeMessagingHosts/", "linux": "~/.mozilla/native-messaging-hosts/"}


def build_button_xpi(path: Path) -> Path:
    """Deterministic, UNSIGNED XPI of gecko/opsec-button (install per profile with daily_profile.py --opsec-button)."""
    path = Path(path)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(BUTTON_FILES):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, (BUTTON_DIR / name).read_bytes())
    return path


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    cli.add_argument("--burn", action="store_true", help="Burn & Close every running OPSEC session")
    cli.add_argument("--burn-window", type=Path, metavar="PROFILE", help="show the Burn & Close window for this profile")
    cli.add_argument("--native-host", action="store_true", help="speak Firefox native messaging on stdio (used by the toolbar button)")
    cli.add_argument("--config", type=Path, help="with --native-host: the host config")
    cli.add_argument("--emit-native-host", type=Path, metavar="DIR")
    cli.add_argument("--firefox")
    cli.add_argument("--arti")
    cli.add_argument("--socks-port", type=int)
    cli.add_argument("--register-native-host", type=Path, metavar="MANIFEST", help="Windows: register an emitted manifest in HKCU")
    cli.add_argument("--unregister-native-host", action="store_true", help="Windows: remove the HKCU registration")
    cli.add_argument("--build-button-xpi", type=Path, metavar="OUT")
    args = cli.parse_args(argv)
    try:
        if args.burn:
            reports = burn_all()
            for r in reports:
                print(json.dumps(r))
            print(f"{len(reports)} OPSEC session(s) burned" if reports else "no running OPSEC session found")
            return 0 if all(r["wiped"] for r in reports) else 1
        if args.burn_window:
            return burn_window(args.burn_window)
        if args.native_host:
            if not args.config:
                cli.error("--config is required")
            return native_host(args.config)
        if args.emit_native_host:
            if not args.firefox:
                cli.error("--firefox is required")
            for path in emit_native_host(args.emit_native_host, args.firefox, args.arti, args.socks_port):
                print("wrote", path)
            if is_windows():
                print("then register it: python gecko\\opsec_ui.py --register-native-host <folder>\\%s.json" % HOST_NAME, file=sys.stderr)
            else:
                print("place %s.json in %s" % (HOST_NAME, HOST_DIR_HINT.get(sys.platform, HOST_DIR_HINT["linux"])), file=sys.stderr)
            return 0
        if args.register_native_host:
            if not is_windows():
                raise ValueError("registry registration is Windows only; on macOS/Linux copy the manifest (see --emit-native-host)")
            ok = register_native_host(args.register_native_host.resolve())
            print("registered" if ok else "reg add failed")
            return 0 if ok else 1
        if args.unregister_native_host:
            if not is_windows():
                raise ValueError("Windows only")
            return 0 if unregister_native_host() else 1
        if args.build_button_xpi:
            print("wrote", build_button_xpi(args.build_button_xpi))
            return 0
        cli.print_help()
        return 2
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
