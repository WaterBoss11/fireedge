"""[NEW DRAFT] FoxEdge network modes: Tor/Arti (default), a custom proxy behind a local loopback forwarder, or the system VPN.

Custom proxy: Firefox is locked to a SOCKS5 listener on 127.0.0.1:<ephemeral port> that THIS process runs. The forwarder does the
upstream authentication (RFC 1929 for SOCKS5, Proxy-Authorization for HTTP CONNECT), so Firefox never shows an auth popup and never
holds a credential. Credentials live only in this process's memory: not in user.js, argv of any child, logs, or on disk. Names are
sent to the upstream proxy unresolved (remote DNS). If the forwarder dies the port refuses connections and the watchdog stops
Firefox: nothing falls back to a direct connection. Note: like any local SOCKS proxy (Tor's included) the listener answers to every
process on this machine for the length of the session.

System VPN: no browser-level proxy; the OS routes. The optional tunnel check proves an interface is UP, not that your default route
uses it, and Firefox itself is NOT fail-closed if the VPN drops (use the VPN client's kill switch)."""
from __future__ import annotations

import base64
import csv
import io
import ipaddress
import os
from launch_events import events
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

import proxy
from systools import system_tool, which_safe

MODES = ("arti", "proxy", "vpn")
ENV_URI = "FOXEDGE_PROXY_URI"
TEST_TARGET = ("example.com", 443)          # IANA-reserved demo host: the test only opens a tunnel to it and sends nothing
SCHEMES = {"socks5": "socks5", "socks5h": "socks5", "http": "http", "https": "https"}
DEFAULT_PORTS = {}                          # no guessing: a proxy string must name its port
_CTRL = re.compile(r"[\x00-\x20\x7f]")
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


class ProxySpec:
    """One upstream proxy. repr/str never show the credentials."""
    __slots__ = ("scheme", "host", "port", "username", "password")

    def __init__(self, scheme, host, port, username=None, password=None):
        self.scheme, self.host, self.port, self.username, self.password = scheme, host, port, username, password

    @property
    def has_credentials(self) -> bool:
        return self.username is not None

    def __repr__(self):
        return f"ProxySpec({self.scheme}://{self.host}:{self.port}{' +credentials' if self.has_credentials else ''})"
    __str__ = __repr__


def _credentials(user, password):
    if user is None:
        return None, None
    if not user or _CTRL.search(user) or _CTRL.search(password or ""):
        raise ValueError("proxy credentials are not valid")
    try:
        too_long = len(user.encode()) > 255 or len((password or "").encode()) > 255
    except UnicodeEncodeError:                          # e.g. a lone surrogate: never let the error text show the character
        raise ValueError("proxy credentials are not valid") from None
    if too_long:
        raise ValueError("proxy credentials are too long (SOCKS5 allows 255 bytes each)")
    return user, password or ""


def _host_port(host_text: str, port_text: str):
    try:
        return proxy.validate_host(host_text), proxy.validate_port(port_text)
    except ValueError:
        raise ValueError("proxy host or port is not valid") from None      # never echo the input: it may hold a password


def parse_proxy(text, default_scheme: str = "socks5") -> ProxySpec:
    """socks5://[user:pass@]host:port, http://..., https://..., host:port, user:pass@host:port, or host:port:user:pass.
    Raises ValueError with a message that never contains the input."""
    if not isinstance(text, str) or not text.strip() or len(text) > 1024 or "\n" in text.strip() or "\r" in text.strip():
        raise ValueError("proxy string is empty or malformed")
    text = text.strip()
    if default_scheme not in SCHEMES:
        raise ValueError("unsupported proxy scheme")
    if "://" not in text:
        if "@" in text and re.match(r"[^:@/]+:[0-9]+:", text):
            raise ValueError("ambiguous proxy string; write it as scheme://user:pass@host:port")
        if "@" not in text and re.fullmatch(r"[^:\[\]]+:[0-9]+:[^:].*", text):                      # host:port:user:pass
            host, port, rest = text.split(":", 2)
            user, _, password = rest.partition(":")
            if not password:
                raise ValueError("proxy string is empty or malformed")
            host, port = _host_port(host, port)
            if "." not in host and ":" not in host and host != "localhost":    # user:1234:real.example:8080 would make "user" the host
                raise ValueError("ambiguous proxy string; write it as scheme://user:pass@host:port")
            return ProxySpec(SCHEMES[default_scheme], host, port, *_credentials(user, password))
        text = f"{default_scheme}://{text}"
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        raise ValueError("proxy string is empty or malformed") from None
    scheme = SCHEMES.get(parts.scheme.lower())
    if scheme is None:
        raise ValueError("unsupported proxy scheme (use socks5://, http:// or https://)")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("a proxy string has no path, query or fragment")
    netloc = parts.netloc
    userinfo, _, hostport = netloc.rpartition("@")
    user = password = None
    if "@" in netloc:
        name, sep, secret = userinfo.partition(":")
        user, password = urllib.parse.unquote(name), urllib.parse.unquote(secret)
        if not sep:
            raise ValueError("proxy credentials need a username and a password")
    try:
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("proxy host or port is not valid") from None
    if not host or port is None:
        raise ValueError("a proxy string must name a host and a port")
    host, port = _host_port(host, str(port))
    return ProxySpec(scheme, host, port, *_credentials(user, password))


# ---------------------------------------------------------------- the local loopback forwarder
class _Reject(Exception):
    def __init__(self, code: int, why: str):
        super().__init__(why)
        self.code, self.why = code, why


def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def _address_bytes(host: str) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        raw = host.encode("ascii")
        if not _NAME.fullmatch(host) or len(raw) > 255:
            raise _Reject(0x08, "address type not supported") from None
        return b"\x03" + bytes([len(raw)]) + raw


class LocalForwarder:
    MAX_CLIENTS = 128

    def __init__(self, spec: ProxySpec, connect=socket.create_connection, tls_context=None, timeout: float = 20.0):
        self._spec, self._connect, self._tls, self.timeout = spec, connect, tls_context, timeout
        self.port = None
        self.last_error = ""                    # short fixed phrases only, never credentials or addresses
        self._server = None
        self._thread = None
        self._stop = threading.Event()
        self._open: set = set()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(self.MAX_CLIENTS)

    def __repr__(self):
        return f"LocalForwarder(127.0.0.1:{self.port} -> {self._spec!r})"

    def start(self) -> "LocalForwarder":
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):          # Windows: no other process may share this port, even with SO_REUSEADDR
            server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.bind(("127.0.0.1", 0))               # loopback only, ephemeral port
        server.listen(64)
        server.settimeout(0.2)              # accept() wakes often: closing a listener another thread is blocked in does not free the port
        self._server, self.port = server, server.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name="foxedge-forwarder", daemon=True)
        self._thread.start()
        return self

    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def has_exited(self) -> bool:
        return not self.alive()

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            sockets, self._open = list(self._open), set()
        for sock in sockets:
            _close(sock)
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=3)        # the accept loop closes the listener itself as it ends
        server, self._server = self._server, None
        if server is not None:
            _close(server)

    def _track(self, sock):
        with self._lock:
            if self._stop.is_set():
                _close(sock)
                raise ConnectionError("closed")
            self._open.add(sock)
        return sock

    def _accept_loop(self):
        try:
            while not self._stop.is_set():
                try:
                    client, peer = self._server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    server = self._server
                    if self._stop.is_set() or server is None or server.fileno() == -1:
                        break
                    time.sleep(0.05)
                    continue
                if peer[0] != "127.0.0.1" or not self._slots.acquire(blocking=False):
                    _close(client)
                    continue
                threading.Thread(target=self._serve, args=(client,), daemon=True).start()
        finally:
            self._stop.set()                        # a dead accept loop means a closed port: Firefox cannot go direct
            server, self._server = self._server, None
            if server is not None:
                _close(server)

    # ------------------------------------------------------------ one client
    def _serve(self, client):
        upstream = None
        try:
            self._track(client)
            client.settimeout(self.timeout)
            host, port = self._client_handshake(client)
            try:
                upstream = self._open_upstream(host, port)
            except _Reject as rejected:
                self.last_error = rejected.why
                client.sendall(bytes([5, rejected.code, 0, 1, 0, 0, 0, 0, 0, 0]))
                return
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            client.settimeout(None)
            upstream.settimeout(None)
            self._pipe(client, upstream)
        except (OSError, ConnectionError, ssl.SSLError, ValueError):
            pass
        finally:
            _close(client)
            _close(upstream)
            with self._lock:
                self._open.discard(client)
                self._open.discard(upstream)
            self._slots.release()

    def _client_handshake(self, client):
        ver, count = _recv_exact(client, 2)
        methods = _recv_exact(client, count)
        if ver != 5 or 0 not in methods:
            client.sendall(b"\x05\xff")
            raise ConnectionError("no acceptable method")
        client.sendall(b"\x05\x00")
        ver, command, _, atyp = _recv_exact(client, 4)
        if ver != 5:
            raise ConnectionError("bad version")
        if atyp == 1:
            host = str(ipaddress.IPv4Address(_recv_exact(client, 4)))
        elif atyp == 4:
            host = str(ipaddress.IPv6Address(_recv_exact(client, 16)))
        elif atyp == 3:
            raw = _recv_exact(client, _recv_exact(client, 1)[0])
            host = raw.decode("ascii", "strict")
            if not _NAME.fullmatch(host):
                client.sendall(bytes([5, 8, 0, 1, 0, 0, 0, 0, 0, 0]))
                raise ConnectionError("bad name")
        else:
            client.sendall(bytes([5, 8, 0, 1, 0, 0, 0, 0, 0, 0]))
            raise ConnectionError("bad address type")
        (port,) = struct.unpack(">H", _recv_exact(client, 2))
        if command != 1:                                        # CONNECT only: no BIND, no UDP ASSOCIATE
            client.sendall(bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
            raise ConnectionError("command not supported")
        return host, port

    def _open_upstream(self, host: str, port: int):
        spec = self._spec
        try:
            sock = self._track(self._connect((spec.host, spec.port), self.timeout))
        except socket.timeout:
            raise _Reject(0x04, "the proxy did not answer in time") from None
        except OSError:
            raise _Reject(0x05, "could not reach the proxy") from None
        try:
            sock.settimeout(self.timeout)
            if spec.scheme == "https":
                context = self._tls or ssl.create_default_context()
                sock = self._track(context.wrap_socket(sock, server_hostname=spec.host))
            if spec.scheme == "http" or spec.scheme == "https":
                self._http_connect(sock, host, port)
            else:
                self._socks_connect(sock, host, port)
            return sock
        except _Reject:
            _close(sock)
            raise
        except socket.timeout:
            _close(sock)
            raise _Reject(0x04, "the proxy did not answer in time") from None
        except (OSError, ConnectionError, ssl.SSLError):
            _close(sock)
            raise _Reject(0x01, "the proxy connection failed") from None

    def _socks_connect(self, sock, host, port):
        spec = self._spec
        sock.sendall(b"\x05\x01\x02" if spec.has_credentials else b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise _Reject(0x02, "the proxy accepts none of the offered login methods")
        if method == 2:
            if not spec.has_credentials:
                raise _Reject(0x02, "the proxy wants a login")
            user, secret = spec.username.encode(), spec.password.encode()
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
            ver, status = _recv_exact(sock, 2)
            if status != 0:
                raise _Reject(0x02, "the proxy rejected the credentials")
        elif method != 0:
            raise _Reject(0x02, "the proxy chose an unsupported login method")
        sock.sendall(b"\x05\x01\x00" + _address_bytes(host) + struct.pack(">H", port))
        ver, rep, _, atyp = _recv_exact(sock, 4)
        _recv_exact(sock, {1: 4, 4: 16}.get(atyp, 0) + (_recv_exact(sock, 1)[0] if atyp == 3 else 0) + 2)
        if rep != 0:
            raise _Reject(rep if rep in range(1, 9) else 1, "the proxy refused the connection")

    def _http_connect(self, sock, host, port):
        spec = self._spec
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}", "Proxy-Connection: keep-alive"]
        if spec.has_credentials:
            token = base64.b64encode(f"{spec.username}:{spec.password}".encode()).decode()
            lines.append("Proxy-Authorization: Basic " + token)
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += _recv_exact(sock, 1)
            if len(head) > 16384:
                raise _Reject(0x01, "the proxy answered with an oversized header")
        match = re.match(rb"HTTP/1\.[01] ([0-9]{3})", head)
        status = int(match.group(1)) if match else 0
        if status == 407:
            raise _Reject(0x02, "the proxy rejected the credentials")
        if not 200 <= status < 300:
            raise _Reject(0x05 if status in (403, 502, 503) else 0x01, "the proxy refused the connection")

    @staticmethod
    def _pipe(a, b):
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        worker = threading.Thread(target=pump, args=(b, a), daemon=True)
        worker.start()
        pump(a, b)
        worker.join(timeout=30)


def _close(sock):
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)     # close() alone does not cut a connection another thread is blocked reading: the tunnel would outlive us
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def check_proxy(spec: ProxySpec, target=TEST_TARGET, connect=socket.create_connection, tls_context=None, timeout: float = 10.0) -> dict:
    """The Test Proxy button: through a temporary forwarder, open (and immediately close) a tunnel to `target`.
    Returns {"ok", "ms", "message"}; the message never contains credentials."""
    forwarder = LocalForwarder(spec, connect, tls_context, timeout).start()
    began = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", forwarder.port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            _recv_exact(sock, 2)
            host = target[0].encode("ascii")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", target[1]))
            reply = _recv_exact(sock, 10)
        ms = round((time.monotonic() - began) * 1000)
        if reply[1] == 0:
            return {"ok": True, "ms": ms, "message": f"Proxy works ({ms} ms)"}
        return {"ok": False, "ms": ms, "message": forwarder.last_error or "the proxy refused the test connection"}
    except (OSError, ConnectionError):
        return {"ok": False, "ms": round((time.monotonic() - began) * 1000), "message": forwarder.last_error or "the proxy test failed"}
    finally:
        forwarder.close()


# ---------------------------------------------------------------- system VPN detection
VPN_NAME = re.compile(r"^(tun|tap|wg|utun|ppp|nordlynx|proton|mullvad)|wireguard|mullvad|proton|nordlynx|openvpn", re.I)
VPN_DESCRIPTION = re.compile(r"TAP-Windows|TAP-|Wintun|WireGuard|OpenVPN|Mullvad|Proton|NordLynx|\bVPN\b|Tunnel", re.I)
LINUX_TUNNEL = re.compile(r"^(tun|tap|wg|nordlynx|proton|mullvad)|-mullvad$|wireguard", re.I)


def linux_interfaces(sysfs: str = "/sys/class/net") -> list[dict]:
    rows = []
    try:
        names = sorted(os.listdir(sysfs))
    except OSError:
        return rows
    for name in names:
        try:
            flags = int(Path(sysfs, name, "flags").read_text().strip(), 16)
        except (OSError, ValueError):
            continue
        rows.append({"name": name, "description": "", "up": bool(flags & 0x1)})          # IFF_UP
    return rows


def parse_ifconfig(text: str) -> list[dict]:
    """macOS `ifconfig`: an interface counts only if it is UP and has a routable IPv4 (system utun devices carry just fe80::)."""
    rows, current = [], None
    for line in text.splitlines():
        head = re.match(r"^([A-Za-z0-9_.-]+): flags=[0-9a-fx]+<([^>]*)>", line)
        if head:
            current = {"name": head.group(1), "description": "", "up": "UP" in head.group(2).split(","), "ipv4": False}
            rows.append(current)
            continue
        match = re.match(r"^\s+inet (\d+\.\d+\.\d+\.\d+)", line)
        if match and current is not None and not match.group(1).startswith(("127.", "169.254.")):
            current["ipv4"] = True
    return rows


def parse_netadapter_csv(text: str) -> list[dict]:
    """Windows `Get-NetAdapter | ConvertTo-Csv`: columns Name, InterfaceDescription, Status."""
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        rows.append({"name": row.get("Name") or "", "description": row.get("InterfaceDescription") or "",
                     "up": (row.get("Status") or "").strip().lower() == "up"})
    return rows


def tunnels(platform: str, interfaces: list[dict]) -> list[str]:
    """Names of interfaces that are up and look like a VPN tunnel for this platform."""
    found = []
    for row in interfaces:
        name, description = row.get("name", ""), row.get("description", "")
        if not row.get("up"):
            continue
        if platform.startswith("win"):
            hit = bool(VPN_DESCRIPTION.search(description) or re.search(r"wireguard|mullvad|proton|openvpn|\btap\b", name, re.I))
        elif platform == "darwin":
            hit = bool(re.match(r"^utun\d+$", name)) and row.get("ipv4", False)
        else:
            hit = bool(LINUX_TUNNEL.search(name))
        if hit:
            found.append(name)
    return found


def collect_interfaces(platform: str, run=subprocess.run) -> list[dict]:
    if platform.startswith("win"):
        done = run([system_tool("powershell"), "-NoProfile", "-NonInteractive", "-Command",
                    "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status | ConvertTo-Csv -NoTypeInformation"],
                   capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, shell=False)
        return parse_netadapter_csv(done.stdout) if done.returncode == 0 else []
    if platform == "darwin":
        done = run(["ifconfig"], capture_output=True, text=True, timeout=15, shell=False)
        return parse_ifconfig(done.stdout) if done.returncode == 0 else []
    return linux_interfaces()


def require_vpn(platform: str | None = None, collect=collect_interfaces) -> list[str]:
    """Names of the active tunnel interfaces, or ValueError (fail closed) with a clear message."""
    platform = sys.platform if platform is None else platform
    try:
        found = tunnels(platform, collect(platform))
    except (OSError, subprocess.SubprocessError):
        found = []
    if not found:
        raise ValueError("No active VPN tunnel interface found (tun, wg, utun, or a Windows TAP/WireGuard adapter). Connect your VPN "
                         "first, or pass --no-vpn-check to launch without this check.")
    return found


# ---------------------------------------------------------------- the picker (tkinter, dark card)
def opsec_ui_is_windows() -> bool:
    import opsec_ui
    return opsec_ui.is_windows()


class Choice:
    __slots__ = ("mode", "proxy_text", "vpn_check", "tz")

    def __init__(self, mode="arti", proxy_text="", vpn_check=True, tz=""):
        self.mode, self.proxy_text, self.vpn_check, self.tz = mode, proxy_text, vpn_check, tz

    def __repr__(self):
        return f"Choice({self.mode}, vpn_check={self.vpn_check})"       # the proxy text may hold credentials: never shown


class PickerApp:
    """Builds the picker into a Tk root. `tester(text) -> {"ok","ms","message"}` powers the Test Proxy button."""
    BG, FG, MUTED, ACCENT, FIELD = "#0B0E14", "#E6EAF2", "#7D8799", "#FF8A3D", "#161B26"

    def __init__(self, root, tester=None, defaults: Choice | None = None):
        import tkinter
        self.tk, self.root, self.tester, self.result = tkinter, root, tester, None
        defaults = defaults or Choice()
        root.title("FoxEdge: network")
        root.configure(bg=self.BG)
        self.mode = tkinter.StringVar(master=root, value=defaults.mode)
        self.proxy = tkinter.StringVar(master=root, value=defaults.proxy_text)
        self.vpn_check = tkinter.BooleanVar(master=root, value=defaults.vpn_check)
        self.show = tkinter.BooleanVar(master=root, value=False)
        label = self._label
        label("FoxEdge", 26, self.FG, bold=True).pack(pady=(22, 0))
        label("How should FoxEdge reach the internet?", 11, self.MUTED).pack(pady=(0, 12))
        for value, text in (("arti", "Tor / Arti  (built-in OPSEC, default)"), ("proxy", "Custom / residential proxy"),
                            ("vpn", "System VPN")):
            tkinter.Radiobutton(root, text=text, value=value, variable=self.mode, command=self._refresh, bg=self.BG, fg=self.FG,
                                selectcolor=self.FIELD, activebackground=self.BG, activeforeground=self.FG, highlightthickness=0,
                                anchor="w").pack(fill="x", padx=36, pady=2)
        self.proxy_box = tkinter.Frame(root, bg=self.BG)
        label("socks5://user:pass@host:port, http://host:port, or host:port:user:pass", 9, self.MUTED, self.proxy_box).pack(anchor="w")
        self.entry = tkinter.Entry(self.proxy_box, textvariable=self.proxy, show="\u2022", bg=self.FIELD, fg=self.FG,
                                   insertbackground=self.FG, relief="flat", width=46)
        self.entry.pack(fill="x", pady=3, ipady=4)
        row = tkinter.Frame(self.proxy_box, bg=self.BG)
        row.pack(fill="x")
        tkinter.Checkbutton(row, text="show", variable=self.show, command=self._refresh, bg=self.BG, fg=self.MUTED, selectcolor=self.FIELD,
                            activebackground=self.BG, highlightthickness=0).pack(side="left")
        self.test_button = tkinter.Button(row, text="Test proxy", command=self.test, bg=self.FIELD, fg=self.FG, relief="flat")
        self.test_button.pack(side="right")
        self.test_result = label("", 9, self.MUTED, self.proxy_box)
        self.test_result.pack(anchor="w")
        self.tz = tkinter.StringVar(master=root, value=defaults.tz)
        label("Timezone for this session (optional, e.g. America/New_York; blank = UTC, full fingerprint resistance):", 9, self.MUTED,
              self.proxy_box).pack(anchor="w", pady=(6, 0))
        self.tz_entry = tkinter.Entry(self.proxy_box, textvariable=self.tz, bg=self.FIELD, fg=self.FG, insertbackground=self.FG,
                                      relief="flat", width=46)
        self.tz_entry.pack(fill="x", pady=3, ipady=3)
        self.vpn_box = tkinter.Frame(root, bg=self.BG)
        tkinter.Checkbutton(self.vpn_box, text="Require an active VPN tunnel", variable=self.vpn_check, bg=self.BG, fg=self.FG,
                            selectcolor=self.FIELD, activebackground=self.BG, highlightthickness=0).pack(anchor="w")
        label("Firefox itself is not fail-closed if the VPN drops: use the VPN's kill switch.", 9, self.MUTED, self.vpn_box).pack(anchor="w")
        buttons = tkinter.Frame(root, bg=self.BG)
        buttons.pack(side="bottom", fill="x", padx=36, pady=18)
        tkinter.Button(buttons, text="Launch FoxEdge", command=self.launch, bg=self.ACCENT, fg="#0B0E14", relief="flat",
                       font=("Helvetica", 11, "bold")).pack(side="right", ipadx=10, ipady=3)
        tkinter.Button(buttons, text="Cancel", command=self.cancel, bg=self.BG, fg=self.MUTED, relief="flat").pack(side="right", padx=8)
        self._refresh()

    def _label(self, text, size, color, parent=None, bold=False):
        return self.tk.Label(parent or self.root, text=text, bg=self.BG, fg=color, font=("Helvetica", size, "bold" if bold else "normal"))

    def _refresh(self):
        mode = self.mode.get()
        self.proxy_box.pack_forget()
        self.vpn_box.pack_forget()
        if mode == "proxy":
            self.proxy_box.pack(fill="x", padx=36, pady=8)
        elif mode == "vpn":
            self.vpn_box.pack(fill="x", padx=36, pady=8)
        self.entry.config(show="" if self.show.get() else "\u2022")

    def test(self):
        if self.tester is None:
            return
        text = self.proxy.get()
        self.test_result.config(text="Testing\u2026", fg=self.MUTED)
        outcome = {}

        def work():
            outcome["r"] = self.tester(text)
        worker = threading.Thread(target=work, daemon=True)
        worker.start()

        def poll():
            if worker.is_alive():
                self.root.after(100, poll)
                return
            r = outcome.get("r") or {"ok": False, "message": "the test failed"}
            self.test_result.config(text=r["message"], fg="#4ADE80" if r["ok"] else "#F87171")
        self.root.after(100, poll)

    def launch(self):
        proxied = self.mode.get() == "proxy"
        self.result = Choice(self.mode.get(), self.proxy.get() if proxied else "", self.vpn_check.get(), self.tz.get().strip() if proxied else "")
        self.root.destroy()

    def cancel(self):
        self.result = None
        self.root.destroy()


def show_picker(tester=None, defaults: Choice | None = None):
    """Run the picker modally in this process (credentials typed here never leave its memory). None means cancelled."""
    import tkinter
    root = tkinter.Tk()
    width, height = 500, 540
    root.geometry(f"{width}x{height}+{(root.winfo_screenwidth() - width) // 2}+{(root.winfo_screenheight() - height) // 3}")
    app = PickerApp(root, tester, defaults)
    root.protocol("WM_DELETE_WINDOW", app.cancel)
    root.mainloop()
    return app.result


# ---------------------------------------------------------------- orchestration (CLI and picker end here)
def tester_for(text: str) -> dict:
    try:
        return check_proxy(parse_proxy(text))
    except ValueError as error:
        return {"ok": False, "ms": 0, "message": str(error)}


def run(args, environ=None, stdin=None, picker=None, vpn_collect=collect_interfaces, firefox_resolver=None) -> int:
    """Choose the network (flags, else the picker when interactive, else Arti), then start FoxEdge on it. Exit codes as opsec_launcher."""
    import shutil
    import arti_runner
    import opsec_launcher as opsec
    real_environ = environ is None
    environ = os.environ if real_environ else environ
    stdin = sys.stdin if stdin is None else stdin
    uri = args.proxy_uri
    from_env = environ.pop(ENV_URI, None)               # always removed: Firefox must never inherit a proxy login
    if uri == "-":
        uri = stdin.readline().strip()
    elif uri is None:
        uri = from_env
    elif "@" in uri or uri.count(":") >= 3:
        print("NOTE: a proxy string on the command line is visible to other local users. Prefer --proxy-uri - (read from stdin) "
              f"or the {ENV_URI} variable.", file=sys.stderr)
    if args.proxy_uri is not None and not (uri or "").strip():
        print("--proxy-uri was given but is empty; not starting (an empty proxy string never falls back to another mode).", file=sys.stderr)
        return 2
    mode = args.network or ("proxy" if uri else None)
    tz = getattr(args, "tz", None)
    if tz is not None and mode not in (None, "proxy"):
        print("--tz is only allowed in Custom Proxy mode; Tor/Arti and VPN modes stay UTC.", file=sys.stderr)
        return 2
    vpn_check = not args.no_vpn_check
    if args.test_proxy:
        if not uri:
            print("--test-proxy needs --proxy-uri (or " + ENV_URI + ").", file=sys.stderr)
            return 2
        outcome = tester_for(uri)
        print(("OK: " if outcome["ok"] else "FAIL: ") + outcome["message"])
        return 0 if outcome["ok"] else 1
    firefox = args.firefox or (firefox_resolver or which_safe)("firefox")
    if not firefox or not os.access(firefox, os.X_OK):
        print("Firefox binary not found or not executable; pass --firefox PATH.", file=sys.stderr)
        return 2
    if mode is None:
        if opsec.splash_skip_reason(args.no_splash, environ) is None:       # interactive: ask. CI, --no-splash, no display: Arti.
            choice = (picker or show_picker)(tester_for, Choice("arti", "", vpn_check))
            if choice is None:
                print("Cancelled.", file=sys.stderr)
                return 1
            mode, uri, vpn_check = choice.mode, choice.proxy_text, choice.vpn_check and vpn_check
            tz = choice.tz if choice.mode == "proxy" and choice.tz else tz
        else:
            mode = "arti"
    if getattr(args, "with_ubo", False) and mode == "arti":
        print("Refusing to start: --with-ubo is not allowed with Tor/Arti (every Tor session must look identical; uBO also adds third-party "
              "list updates). Use --network proxy or vpn for a uBO browsing profile.", file=sys.stderr)
        return 2
    profile_dir, persist = getattr(args, "profile_dir", None), getattr(args, "persist", False)
    if persist and not profile_dir:
        print("--persist needs --profile-dir.", file=sys.stderr)
        return 2
    if mode == "arti" and (profile_dir or persist):
        print("Refusing to start: Tor/Arti sessions are always ephemeral; --profile-dir/--persist are not allowed with Tor/Arti.", file=sys.stderr)
        return 2
    if mode == "proxy" and not uri:
        print("Custom proxy mode needs a proxy string (--proxy-uri, " + ENV_URI + ", or the picker).", file=sys.stderr)
        return 2
    tz_note = ""
    if mode == "proxy" and tz is None:
        tz_note = "; no time zone selected: the session clock is UTC (Atlantic/Reykjavik) via resistFingerprinting until you pick one with --tz"
        print("NOTE: no --tz selected: this session reports UTC (Atlantic/Reykjavik). Pick a zone with --tz to match your proxy's region.", file=sys.stderr)
    events.step("validate", "ok", f"network mode {mode}; Firefox found; request accepted{tz_note}")
    splash = opsec.make_splash(args.no_splash, text={"arti": opsec.SPLASH_STAGES[0], "proxy": "Starting proxy\u2026",
                                                     "vpn": "Checking network\u2026"}[mode])
    try:
        if mode == "arti":
            try:
                return arti_runner.run(firefox, getattr(args, "arti", None), None, 120.0, burn_window=args.burn_window, splash=splash)
            except arti_runner.ArtiError as error:
                print(f"Not starting the browser: {error}", file=sys.stderr)
                return 2
        if mode == "proxy":
            spec = parse_proxy(uri)
            if tz is not None:
                import tzmap
                try:
                    zone = tzmap.resolve(tz, opsec_ui_is_windows())
                except ValueError as error:                              # bad zone, or one Windows cannot honour: nothing is started
                    print(f"Refusing to start: {error}", file=sys.stderr)
                    return 2
                note = tzmap.windows_caveat(tz) if opsec_ui_is_windows() else None
                print(f"Session timezone {tz} (TZ={zone}); Fingerprinting Protection replaces full resistFingerprinting for this session.",
                      file=sys.stderr)
                if note:
                    print("WARNING: " + note, file=sys.stderr)
            if spec.has_credentials and spec.scheme != "https" and spec.host not in ("127.0.0.1", "::1", "localhost"):
                print("WARNING: this proxy login crosses the network unencrypted (only an https:// proxy is encrypted to the proxy).",
                      file=sys.stderr)
            events.step("listener", "start", "binding the loopback forwarder")
            forwarder = LocalForwarder(spec).start()
            events.step("listener", "ok", f"exclusive loopback forwarder on 127.0.0.1:{forwarder.port}; we own it")
            events.step("bootstrap", "skipped", "Tor bootstrap only applies to Tor/Arti profiles")
            try:
                print(f"Custom proxy {spec!r} behind a loopback forwarder on 127.0.0.1:{forwarder.port} (fail-closed).", file=sys.stderr)
                return opsec.launch(firefox, "socks5", "127.0.0.1", forwarder.port, watchdog=forwarder.has_exited,
                                    burn_window=args.burn_window, splash=splash, tz=tz,
                                    with_ubo=getattr(args, "with_ubo", False), profile_dir=profile_dir, persist=persist)
            finally:
                forwarder.close()
        if uri:
            print("--proxy-uri cannot be combined with --network vpn (the proxy would be ignored).", file=sys.stderr)
            return 2
        if vpn_check:
            print("VPN tunnel detected: " + ", ".join(require_vpn(collect=vpn_collect)), file=sys.stderr)
        print("System VPN mode: FoxEdge sets no proxy. If the VPN drops, Firefox is NOT stopped; enable the VPN's kill switch.",
              file=sys.stderr)
        return opsec.launch(firefox, "vpn", "-", 0, burn_window=args.burn_window, splash=splash, with_ubo=getattr(args, "with_ubo", False),
                           profile_dir=profile_dir, persist=persist)
    finally:
        if splash is not None:
            splash.close()
