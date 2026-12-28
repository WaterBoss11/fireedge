"""[NEW DRAFT] Optional Arti (Tor in Rust) subprocess wrapper for the FoxEdge OPSEC launcher. Stdlib only.

FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed proxy routing.
Does NOT replace Tor Browser or Tails for nation-state threat models.

Starts `arti proxy` bound to 127.0.0.1, waits until a SOCKS5 greeting succeeds, hands that endpoint to
opsec_launcher, and stops arti when the browser exits.

Fail-closed rules
  * Never downloads anything. No arti on PATH (or --arti) means: stop. Install it yourself, from a source you trust.
  * If arti cannot start, is not SOCKS5, listens beyond loopback, does not become ready in time, or exits while the
    browser is running, the browser is not started / is stopped. There is no direct-connection fallback.
  * All subprocess calls are list-form with shell=False.
  * Arti's cache and state live in a temp directory that is wiped on exit (HOME and XDG_* point there). That
    means a fresh Tor bootstrap on every launch: slower, but nothing persists.

Arti flags, config keys and readiness behaviour are written from documentation and are UNVERIFIED here: [NEEDS LOCAL RUN].
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import opsec_launcher as opsec
import proxy

ARTI_LOST = opsec.PROXY_LOST


class ArtiError(Exception):
    pass


class ArtiNotFound(ArtiError):
    pass


class ArtiFailed(ArtiError):
    pass


def find_arti(explicit: str | None = None) -> str:
    """An existing executable file, or ArtiNotFound. Never fetches or installs anything."""
    candidate = explicit or shutil.which("arti")
    if not candidate:
        raise ArtiNotFound("arti not found on PATH. Install it yourself (this tool never downloads binaries) or pass --arti PATH.")
    path = Path(candidate)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ArtiNotFound(f"arti is not an executable file: {candidate}")
    # Windows reports every readable file as executable; only the extensions Windows itself runs (PATHEXT) count.
    if os.name == "nt" and path.suffix.lower() not in {e.lower() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e}:
        raise ArtiNotFound(f"arti is not an executable file: {candidate}")
    return str(path.resolve())


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def non_loopback_addresses() -> list[str]:
    """This machine's non-loopback IPv4 addresses (best effort, no packets sent)."""
    found = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))           # TEST-NET-1: a UDP connect picks a route, sends nothing
            found.add(sock.getsockname()[0])
        except OSError:
            pass
    return sorted(a for a in found if not a.startswith("127.") and a != "0.0.0.0")


def socks5_greeting(port: int, timeout: float = 2.0) -> bool:
    """True if 127.0.0.1:port answers a SOCKS5 'no authentication' greeting."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            return sock.recv(2) == b"\x05\x00"
    except OSError:
        return False


def listens_beyond_loopback(port: int, addresses, timeout: float = 0.5) -> list[str]:
    exposed = []
    for address in addresses:
        try:
            with socket.create_connection((address, port), timeout=timeout):
                exposed.append(address)
        except OSError:
            pass
    return exposed


class Arti:
    """One arti process with a private temp dir. Use as a context manager."""

    def __init__(self, binary: str, port: int | None = None, popen=subprocess.Popen, grace: float = 10.0,
                 addresses=non_loopback_addresses):
        self.binary, self.popen, self.grace, self.addresses = binary, popen, grace, addresses
        self.port = proxy.validate_port(port) if port is not None else free_loopback_port()
        self.child = None
        self.folder: Path | None = None

    def __enter__(self):
        self.folder = Path(tempfile.mkdtemp(prefix=opsec.PREFIX + "arti-"))
        try:
            (self.folder / opsec.MARKER).write_text("foxedge opsec arti state\n")
            for name in ("cache", "state", "config", "data"):
                (self.folder / name).mkdir(mode=0o700)
            config = self.folder / "arti.toml"
            # An integer socks_listen is a loopback-only port in Arti's config; re-checked below by probing the machine's addresses.
            config.write_text(f'[proxy]\nsocks_listen = {self.port}\n\n[storage]\n'
                              f'cache_dir = "{self.folder / "cache"}"\nstate_dir = "{self.folder / "state"}"\n')
            env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LANG", "LC_ALL") if k in os.environ}
            env.update(HOME=str(self.folder), XDG_CACHE_HOME=str(self.folder / "cache"), XDG_DATA_HOME=str(self.folder / "data"),
                       XDG_CONFIG_HOME=str(self.folder / "config"), TMPDIR=str(self.folder))
            self.log = open(self.folder / "arti.log", "wb")
            self.child = self.popen([self.binary, "proxy", "-c", str(config), "-p", str(self.port)], env=env,
                                    stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, shell=False)
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc):
        self.close()

    def has_exited(self) -> bool:
        return self.child is not None and self.child.poll() is not None

    def log_tail(self) -> str:
        try:
            return (self.folder / "arti.log").read_text(errors="replace")[-600:]
        except OSError:
            return ""

    def wait_ready(self, timeout: float = 120.0, interval: float = 0.25) -> None:
        deadline = time.monotonic() + timeout
        while True:
            if self.has_exited():
                raise ArtiFailed(f"arti exited with code {self.child.returncode} before it was ready. {self.log_tail()}")
            if socks5_greeting(self.port):
                break
            if time.monotonic() > deadline:
                raise ArtiFailed(f"arti was not ready on 127.0.0.1:{self.port} within {timeout:.0f}s. {self.log_tail()}")
            time.sleep(interval)
        exposed = listens_beyond_loopback(self.port, self.addresses())
        if exposed:
            raise ArtiFailed(f"arti is reachable on non-loopback address(es) {exposed}; refusing to use it")
        if self.has_exited():
            raise ArtiFailed("arti exited right after becoming ready")

    def close(self) -> None:
        child, self.child = self.child, None
        try:
            if child is not None and opsec.opsec_ui.is_windows():
                opsec._stop(child, grace=self.grace)         # taskkill /T /F: arti.exe and any child, then wait
            elif child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=self.grace)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        finally:
            log = getattr(self, "log", None)
            if log:
                log.close()
            if self.folder is not None and not opsec.wipe(self.folder):
                print(f"WARNING: could not remove {self.folder}; run opsec_launcher.py --sweep.", file=sys.stderr)


def run(firefox: str, arti: str | None = None, port: int | None = None, timeout: float = 120.0,
        popen=subprocess.Popen, launch=opsec.launch, grace: float = 10.0, addresses=non_loopback_addresses,
        burn_window: bool = False, splash=None) -> int:
    """Start arti, wait for it, run the OPSEC browser on it, tear everything down. Never goes direct.
    `splash` (opsec.Splash or None) shows the boot stages; it is closed on every exit path."""
    try:
        return _run(firefox, arti, port, timeout, popen, launch, grace, addresses, burn_window, splash)
    finally:
        if splash is not None:
            splash.close()


def _run(firefox, arti, port, timeout, popen, launch, grace, addresses, burn_window, splash) -> int:
    binary = find_arti(arti)
    old = {}

    def handler(signum, _frame):
        raise opsec.Terminated(signum)
    try:
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            if hasattr(signal, name):
                old[getattr(signal, name)] = signal.signal(getattr(signal, name), handler)
        with Arti(binary, port, popen, grace, addresses) as proxy_process:
            proxy_process.wait_ready(timeout)
            print(f"arti ready on 127.0.0.1:{proxy_process.port}", file=sys.stderr)
            opsec.SESSION_EXTRAS.update(arti=getattr(proxy_process.child, "pid", None), arti_dir=str(proxy_process.folder))
            extra = {"burn_window": True} if burn_window else {}
            if splash is not None:
                extra["splash"] = splash
            code = launch(firefox, "tor", "127.0.0.1", proxy_process.port, watchdog=proxy_process.has_exited, **extra)
            if proxy_process.has_exited() and code == 0:
                code = ARTI_LOST
            return code
    except opsec.Terminated as stop:
        return 128 + stop.signum
    finally:
        opsec.SESSION_EXTRAS.clear()
        for number, before in old.items():
            signal.signal(number, before)


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=opsec.DISCLAIMER)
    cli.add_argument("--firefox", help="path to the Firefox binary (default: firefox on PATH)")
    cli.add_argument("--arti", help="path to an arti binary you installed (default: arti on PATH)")
    cli.add_argument("--socks-port", help="loopback SOCKS5 port for arti (default: a free ephemeral port)")
    cli.add_argument("--ready-timeout", type=float, default=120.0)
    cli.add_argument("--burn-window", action="store_true", help="show an always-on-top Burn & Close window")
    cli.add_argument("--no-splash", action="store_true", help="never show the startup splash (also: CI=true, FOXEDGE_NO_SPLASH=1)")
    args = cli.parse_args(argv)
    firefox = args.firefox or shutil.which("firefox")
    if not firefox or not os.access(firefox, os.X_OK):
        print("Firefox binary not found or not executable; pass --firefox PATH.", file=sys.stderr)
        return 2
    try:
        return run(firefox, args.arti, args.socks_port, args.ready_timeout, burn_window=args.burn_window,
                   splash=opsec.make_splash(args.no_splash))
    except ArtiError as error:
        print(f"Not starting the browser: {error}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as error:
        print(f"Refusing to start: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
