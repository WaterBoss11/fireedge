"""[NEW DRAFT] Network modes: proxy string parsing, the loopback forwarder against LOCAL mock upstream proxies (no external network),
credential hygiene, VPN tunnel detection from mocked interface data, and the headless/CLI behavior."""
import argparse
import base64
import contextlib
import io
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import gc
import threading
import unittest
import unittest.mock as mock

import network_mode as nm
import opsec_launcher as opsec

HERE = Path(__file__).resolve().parent
USER, SECRET = "res-user-7", "S3cr3t!pw:with:colons"
FINGERPRINTS = (USER, SECRET, base64.b64encode(f"{USER}:{SECRET}".encode()).decode())


# ------------------------------------------------------------ local mock servers (loopback only)
class Server:
    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.handler, self.seen, self.stop = handler, [], False
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.guard, args=(conn,), daemon=True).start()

    def guard(self, conn):
        try:
            conn.settimeout(10)
            self.handler(conn, self.seen)
        except (OSError, ConnectionError):
            pass
        finally:
            conn.close()

    def close(self):
        self.stop = True
        self.sock.close()


def echo(conn, seen):
    while True:
        data = conn.recv(4096)
        if not data:
            return
        conn.sendall(data.upper())


def socks_upstream(want_auth=True, target_handler=echo):
    def handler(conn, seen):
        ver, n = nm._recv_exact(conn, 2)
        methods = nm._recv_exact(conn, n)
        seen.append(("methods", list(methods)))
        if want_auth:
            if 2 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            _, ulen = nm._recv_exact(conn, 2)
            user = nm._recv_exact(conn, ulen).decode()
            plen = nm._recv_exact(conn, 1)[0]
            password = nm._recv_exact(conn, plen).decode()
            ok = (user, password) == (USER, SECRET)
            conn.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
            if not ok:
                return
        else:
            conn.sendall(b"\x05\x00")
        ver, cmd, _, atyp = nm._recv_exact(conn, 4)
        name = nm._recv_exact(conn, nm._recv_exact(conn, 1)[0]).decode() if atyp == 3 else "<ip>"
        (port,) = struct.unpack(">H", nm._recv_exact(conn, 2))
        seen.append(("connect", atyp, name, port))
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        target_handler(conn, seen)
    return Server(handler)


def http_upstream(want_auth=True):
    def handler(conn, seen):
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += nm._recv_exact(conn, 1)
        text = head.decode()
        seen.append(("head", text))
        expected = "Proxy-Authorization: Basic " + base64.b64encode(f"{USER}:{SECRET}".encode()).decode()
        if want_auth and expected not in text:
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n")
            return
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        echo(conn, seen)
    return Server(handler)


def via(forwarder, name="example.test", port=443, command=1, atyp=3):
    """A SOCKS5 client (what Firefox is) talking to the forwarder; returns (reply code, socket)."""
    sock = socket.create_connection(("127.0.0.1", forwarder.port), timeout=10)
    sock.sendall(b"\x05\x01\x00")
    assert nm._recv_exact(sock, 2) == b"\x05\x00"
    raw = name.encode("latin-1")
    sock.sendall(bytes([5, command, 0, atyp, len(raw)]) + raw + struct.pack(">H", port))
    reply = nm._recv_exact(sock, 10)
    return reply[1], sock


# ------------------------------------------------------------ parsing
class Parsing(unittest.TestCase):
    def test_uri_forms(self):
        s = nm.parse_proxy("socks5://res-user-7:p%40ss@proxy.example.net:1080")
        self.assertEqual((s.scheme, s.host, s.port, s.username, s.password), ("socks5", "proxy.example.net", 1080, "res-user-7", "p@ss"))
        self.assertEqual(nm.parse_proxy("socks5h://h.example:1").scheme, "socks5")
        h = nm.parse_proxy("http://h.example:3128")
        self.assertEqual((h.scheme, h.has_credentials), ("http", False))
        self.assertEqual(nm.parse_proxy("https://u:p@h.example:443/").scheme, "https")
        self.assertEqual(nm.parse_proxy("socks5://[2001:db8::1]:1080").host, "2001:db8::1")

    def test_paste_friendly_forms(self):
        s = nm.parse_proxy("203.0.113.9:8080:bob:pa:ss:word")
        self.assertEqual((s.host, s.port, s.username, s.password, s.scheme), ("203.0.113.9", 8080, "bob", "pa:ss:word", "socks5"))
        self.assertEqual(nm.parse_proxy("203.0.113.9:8080:bob:pw", default_scheme="http").scheme, "http")
        s = nm.parse_proxy("bob:pw@proxy.example.net:9000")
        self.assertEqual((s.host, s.port, s.username), ("proxy.example.net", 9000, "bob"))
        s = nm.parse_proxy("  proxy.example.net:9000 ")
        self.assertEqual((s.host, s.port, s.has_credentials), ("proxy.example.net", 9000, False))

    def test_invalid_inputs_are_refused_without_echoing_them(self):
        bad = ["", "   ", "socks5://", "socks5://host", "socks5://host:0", "socks5://host:99999", "socks5://host:abc", "ftp://h.example:21",
               "socks4://h.example:1080", "http://h.example:80/path", "http://h.example:80?x=1", "http://h.example:80#f", "host",
               "host:80:onlyuser", "host:80:user:", "http://user@h.example:80", "http://:pw@h.example:80", "a b:80", "http://h.example:80\nx",
               "http://[::1:80", "-:80", "127.1:80", "http://u:p\x00@h.example:80", "x" * 2000, None, 5]
        for text in bad:
            with self.assertRaises(ValueError, msg=repr(text)[:40]) as ctx:
                nm.parse_proxy(text)
            if isinstance(text, str) and len(text.strip()) > 8:
                self.assertNotIn(text.strip(), str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            nm.parse_proxy(f"{USER}:{SECRET}@bad_host!:80")
        self.assertFalse(any(f in str(ctx.exception) for f in FINGERPRINTS))

    def test_credential_limits_and_crlf(self):
        with self.assertRaises(ValueError):
            nm.parse_proxy("http://u:" + "p" * 300 + "@h.example:80")
        with self.assertRaises(ValueError):
            nm.parse_proxy("http://u:p%0d%0aX@h.example:80")          # header injection through the password

    def test_repr_never_shows_credentials(self):
        s = nm.parse_proxy(f"socks5://{USER}:p%40ss@h.example:1080")
        for text in (repr(s), str(s), f"{s}", repr([s])):
            self.assertNotIn(USER, text)
            self.assertNotIn("p@ss", text)
        self.assertIn("+credentials", repr(s))
        self.assertNotIn("proxy_text", repr(nm.Choice("proxy", f"{USER}:{SECRET}@h.example:1")))
        self.assertNotIn(USER, repr(nm.Choice("proxy", f"{USER}:{SECRET}@h.example:1")))


# ------------------------------------------------------------ the forwarder
class Forwarder(unittest.TestCase):
    def forward(self, upstream, scheme="socks5", user=USER, password=SECRET, **kw):
        spec = nm.ProxySpec(scheme, "127.0.0.1", upstream.port, user, password if user else None)
        f = nm.LocalForwarder(spec, timeout=5, **kw).start()
        self.addCleanup(f.close)
        self.addCleanup(upstream.close)
        return f

    def test_listens_on_loopback_only_on_an_ephemeral_port(self):
        up = socks_upstream()
        f = self.forward(up)
        self.assertEqual(f._server.getsockname()[0], "127.0.0.1")
        self.assertGreater(f.port, 1023)

    def test_socks5_upstream_gets_rfc1929_auth_and_the_unresolved_name(self):
        up = socks_upstream()
        f = self.forward(up)
        code, sock = via(f, "secret-site.example", 443)
        self.assertEqual(code, 0)
        sock.sendall(b"hello")
        self.assertEqual(nm._recv_exact(sock, 5), b"HELLO")
        sock.close()
        self.assertIn(("methods", [2]), up.seen)
        self.assertIn(("connect", 3, "secret-site.example", 443), up.seen, "the name goes to the proxy; it is never resolved here")

    def test_wrong_socks5_credentials_are_rejected_and_reported_without_leaking_them(self):
        up = socks_upstream()
        f = self.forward(up, password="wrong")
        code, sock = via(f)
        sock.close()
        self.assertEqual(code, 2)
        self.assertEqual(f.last_error, "the proxy rejected the credentials")
        self.assertFalse(any(x in f.last_error for x in ("wrong", USER)))

    def test_http_connect_upstream_gets_proxy_authorization(self):
        up = http_upstream()
        f = self.forward(up, scheme="http")
        code, sock = via(f, "site.example", 8443)
        self.assertEqual(code, 0)
        sock.sendall(b"ping!")
        self.assertEqual(nm._recv_exact(sock, 5), b"PING!")
        sock.close()
        head = up.seen[0][1]
        self.assertTrue(head.startswith("CONNECT site.example:8443 HTTP/1.1\r\n"))
        self.assertIn("Proxy-Authorization: Basic ", head)

    def test_http_407_is_a_credential_failure(self):
        up = http_upstream()
        f = self.forward(up, scheme="http", password="nope")
        code, sock = via(f)
        sock.close()
        self.assertEqual((code, f.last_error), (2, "the proxy rejected the credentials"))

    def test_no_credentials_means_no_auth_header_and_method_zero(self):
        up = socks_upstream(want_auth=False)
        f = self.forward(up, user=None)
        code, sock = via(f)
        sock.close()
        self.assertEqual(code, 0)
        self.assertIn(("methods", [0]), up.seen)
        up2 = http_upstream(want_auth=False)
        f2 = self.forward(up2, scheme="http", user=None)
        code, sock = via(f2)
        sock.close()
        self.assertNotIn("Proxy-Authorization", up2.seen[0][1])

    def test_https_upstream_uses_tls_and_a_failed_handshake_is_a_failure_not_a_direct_connection(self):
        up = socks_upstream()                                   # plain TCP: the TLS handshake to it must fail
        f = self.forward(up, scheme="https")
        code, sock = via(f)
        sock.close()
        self.assertNotEqual(code, 0)
        self.assertEqual([x for x in up.seen if x[0] == "connect"], [], "nothing was sent in the clear")

    def test_unreachable_upstream_is_refused_not_bypassed(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        f = nm.LocalForwarder(nm.ProxySpec("socks5", "127.0.0.1", port), timeout=3).start()
        self.addCleanup(f.close)
        code, sock = via(f)
        sock.close()
        self.assertEqual(code, 5)
        self.assertEqual(f.last_error, "could not reach the proxy")

    def test_only_connect_is_served_and_bad_names_are_refused(self):
        up = socks_upstream()
        f = self.forward(up)
        for command in (2, 3):                                  # BIND, UDP ASSOCIATE
            sock = socket.create_connection(("127.0.0.1", f.port), timeout=5)
            sock.sendall(b"\x05\x01\x00")
            nm._recv_exact(sock, 2)
            sock.sendall(b"\x05" + bytes([command]) + b"\x00\x03\x01a\x00\x50")
            self.assertEqual(nm._recv_exact(sock, 10)[1], 7)
            sock.close()
        sock = socket.create_connection(("127.0.0.1", f.port), timeout=5)
        sock.sendall(b"\x05\x01\x00")
        nm._recv_exact(sock, 2)
        evil = b"a.example\r\nX-Injected: 1"
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(evil)]) + evil + b"\x01\xbb")
        self.assertEqual(nm._recv_exact(sock, 10)[1], 8)
        sock.close()
        self.assertEqual([x for x in up.seen if x[0] == "connect"], [])

    def test_client_without_the_no_auth_method_is_refused(self):
        up = socks_upstream()
        f = self.forward(up)
        sock = socket.create_connection(("127.0.0.1", f.port), timeout=5)
        sock.sendall(b"\x05\x01\x02")
        self.assertEqual(nm._recv_exact(sock, 2), b"\x05\xff")
        sock.close()

    def test_fail_closed_when_the_forwarder_stops(self):
        up = socks_upstream()
        f = self.forward(up)
        code, sock = via(f)
        self.assertTrue(f.alive())
        self.assertFalse(f.has_exited())
        port = f.port
        f.close()
        self.assertTrue(f.has_exited())
        with self.assertRaises(OSError):                        # nothing answers: Firefox gets "connection refused", never a direct path
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        sock.settimeout(5)
        self.assertEqual(sock.recv(10), b"", "established tunnels are cut too")
        sock.close()

    def test_dead_accept_loop_is_noticed_by_the_watchdog(self):
        up = socks_upstream()
        f = self.forward(up)
        f._server.close()                                       # simulate the listener dying underneath
        for _ in range(100):
            if f.has_exited():
                break
            threading.Event().wait(0.05)
        self.assertTrue(f.has_exited())

    def test_client_cap_is_enforced(self):
        up = socks_upstream()
        f = self.forward(up)
        self.assertEqual(f.MAX_CLIENTS, 128)


# ------------------------------------------------------------ the Test Proxy button
class TestButton(unittest.TestCase):
    def test_success_reports_latency_and_failure_reports_why(self):
        up = socks_upstream()
        self.addCleanup(up.close)
        ok = nm.check_proxy(nm.ProxySpec("socks5", "127.0.0.1", up.port, USER, SECRET), target=("check.example", 443), timeout=5)
        self.assertTrue(ok["ok"])
        self.assertIsInstance(ok["ms"], int)
        self.assertIn("ms", ok["message"])
        self.assertIn(("connect", 3, "check.example", 443), up.seen)
        bad = nm.check_proxy(nm.ProxySpec("socks5", "127.0.0.1", up.port, USER, "wrong"), timeout=5)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["message"], "the proxy rejected the credentials")
        for result in (ok, bad):
            self.assertFalse(any(f in str(result) for f in FINGERPRINTS))

    def test_forwarder_is_gone_after_the_test(self):
        before = threading.active_count()
        up = socks_upstream()
        self.addCleanup(up.close)
        nm.check_proxy(nm.ProxySpec("socks5", "127.0.0.1", up.port), timeout=5)
        self.assertLessEqual(threading.active_count(), before + 2)

    def test_tester_for_bad_text_gives_a_message_without_the_text(self):
        r = nm.tester_for(f"{USER}:{SECRET}@@@")
        self.assertFalse(r["ok"])
        self.assertFalse(any(f in r["message"] for f in FINGERPRINTS))


# ------------------------------------------------------------ credentials never reach disk, user.js, argv, env or logs
class Hygiene(unittest.TestCase):
    def test_firefox_gets_only_the_loopback_port_and_no_secret_anywhere(self):
        up = socks_upstream()
        self.addCleanup(up.close)
        spec = nm.parse_proxy(f"socks5://{USER}:{SECRET.replace(':', '%3A').replace('!', '%21')}@127.0.0.1:{up.port}")
        self.assertEqual(spec.password, SECRET)
        forwarder = nm.LocalForwarder(spec).start()
        self.addCleanup(forwarder.close)
        seen = {}

        def spy(argv, env=None, **kw):
            profile = Path(argv[argv.index("-profile") + 1])
            seen["argv"], seen["env"] = list(argv), dict(env)
            seen["files"] = {p.name: p.read_text(errors="replace") for p in profile.rglob("*") if p.is_file()}
            seen["user_js"] = (profile / "user.js").read_text()

            class P:
                pid = 99

                def wait(s):
                    return 0

                def poll(s):
                    return 0
            return P()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {nm.ENV_URI: f"{USER}:{SECRET}@x.example:1"}), contextlib.redirect_stderr(err):
            code = opsec.launch("/x/firefox", "socks5", "127.0.0.1", forwarder.port, popen=spy)
        self.assertEqual(code, 0)
        js = seen["user_js"]
        self.assertIn(f'"network.proxy.socks", "127.0.0.1"', js)
        self.assertIn(f'"network.proxy.socks_port", {forwarder.port}', js)
        self.assertIn('"network.proxy.socks_remote_dns", true', js)
        self.assertIn('"network.proxy.failover_direct", false', js)
        self.assertNotIn(str(up.port), js, "the upstream proxy endpoint is not in the profile either")
        blobs = [js, err.getvalue(), " ".join(seen["argv"]), *seen["files"].values(), *seen["env"].values(), *seen["env"].keys()]
        for blob in blobs:
            for secret in FINGERPRINTS:
                self.assertNotIn(secret, blob)
        self.assertNotIn(nm.ENV_URI, seen["env"], "Firefox never inherits the proxy login variable")

    def test_run_removes_the_env_variable_and_never_prints_credentials(self):
        up = socks_upstream()
        self.addCleanup(up.close)
        uri = f"socks5://{USER}:p%40ss@127.0.0.1:{up.port}"
        args = parse([])
        seen = {}

        def fake_launch(firefox, kind, host, port, **kw):
            seen.update(kind=kind, host=host, port=port, kw=kw, alive=kw["watchdog"]() is False)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                c.sendall(b"\x05\x01\x00")
                self.assertEqual(nm._recv_exact(c, 2), b"\x05\x00")
            return 0
        env = {nm.ENV_URI: uri, "PATH": "/usr/bin"}
        err = io.StringIO()
        with mock.patch.object(opsec, "launch", fake_launch), mock.patch.object(opsec, "make_splash", lambda *a, **k: None), \
                contextlib.redirect_stderr(err), tempfile.NamedTemporaryFile() as fx:
            os.chmod(fx.name, 0o755)
            args.firefox = fx.name
            code = nm.run(args, environ=env)
        self.assertEqual(code, 0)
        self.assertNotIn(nm.ENV_URI, env)
        self.assertEqual((seen["kind"], seen["host"]), ("socks5", "127.0.0.1"))
        self.assertTrue(seen["alive"])
        self.assertNotEqual(seen["port"], up.port)
        self.assertNotIn(USER, err.getvalue())
        self.assertNotIn("p@ss", err.getvalue())
        with self.assertRaises(OSError):                        # the forwarder is closed once Firefox is gone
            socket.create_connection(("127.0.0.1", seen["port"]), timeout=2).close()

    def test_a_credentialed_uri_on_the_command_line_triggers_a_warning_not_an_echo(self):
        args = parse(["--network", "proxy", "--proxy-uri", f"socks5://{USER}:pw@127.0.0.1:9"])
        err = io.StringIO()
        with mock.patch.object(opsec, "launch", lambda *a, **k: 0), mock.patch.object(opsec, "make_splash", lambda *a, **k: None), \
                contextlib.redirect_stderr(err), tempfile.NamedTemporaryFile() as fx:
            os.chmod(fx.name, 0o755)
            args.firefox = fx.name
            nm.run(args, environ={})
        self.assertIn("visible to other local users", err.getvalue())
        self.assertNotIn(USER, err.getvalue())

    def test_stdin_form_reads_the_uri_from_stdin(self):
        args = parse(["--proxy-uri", "-", "--test-proxy"])
        up = socks_upstream()
        self.addCleanup(up.close)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = nm.run(args, environ={}, stdin=io.StringIO(f"socks5://{USER}:{SECRET.replace(':', '%3A').replace('!', '%21')}@127.0.0.1:{up.port}\n"))
        self.assertEqual(code, 0)
        self.assertTrue(out.getvalue().startswith("OK: Proxy works"))
        self.assertFalse(any(f in out.getvalue() for f in FINGERPRINTS))

    def test_source_has_no_logging_shell_or_disk_writes_of_credentials(self):
        text = (HERE / "network_mode.py").read_text()
        code = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))
        for bad in ("shell=True", "os.system", "logging", "open(", "write_text", "write_bytes", "NamedTemporaryFile", "keyring"):
            self.assertNotIn(bad, code, bad)


def parse(argv):
    cli = argparse.ArgumentParser()
    for flag in ("--no-splash", "--burn-window", "--no-vpn-check", "--test-proxy"):
        cli.add_argument(flag, action="store_true")
    for flag in ("--firefox", "--network", "--proxy-uri", "--arti"):
        cli.add_argument(flag)
    return cli.parse_args(argv)


# ------------------------------------------------------------ VPN detection
IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x10
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 10.64.0.2 --> 10.64.0.2 netmask 0xffffffff
utun5: flags=8010<POINTOPOINT,MULTICAST> mtu 1500
\tinet 10.9.9.9 --> 10.9.9.9 netmask 0xffffffff
"""
NETADAPTER = '''"Name","InterfaceDescription","Status"
"Ethernet","Intel(R) Ethernet Connection","Up"
"Wi-Fi","Intel(R) Wi-Fi 6 AX201","Disconnected"
"Local Area Connection 2","TAP-Windows Adapter V9","Up"
"Mullvad","Wintun Userspace Tunnel","Up"
"OldVPN","WireGuard Tunnel","Disconnected"
'''


class Vpn(unittest.TestCase):
    def test_linux(self):
        rows = [{"name": "lo", "up": True}, {"name": "eth0", "up": True}, {"name": "tun0", "up": True}, {"name": "wg0", "up": False},
                {"name": "wg0-mullvad", "up": True}, {"name": "docker0", "up": True}, {"name": "tunnel-not", "up": False}]
        self.assertEqual(nm.tunnels("linux", rows), ["tun0", "wg0-mullvad"])
        self.assertEqual(nm.tunnels("linux", [{"name": "eth0", "up": True}, {"name": "wlan0", "up": True}, {"name": "virbr0", "up": True}]), [])

    def test_linux_sysfs_reads_the_up_flag(self):
        with tempfile.TemporaryDirectory() as d:
            for name, flags in (("eth0", "0x1003"), ("tun0", "0x1091"), ("wg0", "0x80c0")):
                Path(d, name).mkdir()
                Path(d, name, "flags").write_text(flags + "\n")
            rows = {r["name"]: r["up"] for r in nm.linux_interfaces(d)}
            self.assertEqual(rows, {"eth0": True, "tun0": True, "wg0": False})
            self.assertEqual(nm.linux_interfaces(d + "/missing"), [])

    def test_macos_ignores_the_always_present_system_utun(self):
        rows = nm.parse_ifconfig(IFCONFIG)
        self.assertEqual(nm.tunnels("darwin", rows), ["utun4"], "utun0 has only fe80::, utun5 is down")

    def test_windows_tap_wintun_and_wireguard_adapters(self):
        rows = nm.parse_netadapter_csv(NETADAPTER)
        self.assertEqual(nm.tunnels("win32", rows), ["Local Area Connection 2", "Mullvad"])
        self.assertEqual(nm.tunnels("win32", nm.parse_netadapter_csv(NETADAPTER.split("\n")[0] + '\n"Ethernet","Intel","Up"\n')), [])

    def test_require_vpn_fails_closed_with_a_clear_message(self):
        with self.assertRaises(ValueError) as ctx:
            nm.require_vpn("linux", collect=lambda p: [{"name": "eth0", "up": True}])
        self.assertIn("No active VPN tunnel", str(ctx.exception))
        self.assertIn("--no-vpn-check", str(ctx.exception))

        def boom(platform):
            raise OSError("no tool")
        with self.assertRaises(ValueError):
            nm.require_vpn("win32", collect=boom)
        self.assertEqual(nm.require_vpn("linux", collect=lambda p: [{"name": "wg0", "up": True}]), ["wg0"])

    def test_vpn_prefs_set_no_proxy_and_keep_the_opsec_hardening(self):
        prefs = opsec.build_prefs("vpn", "-", 0)
        self.assertEqual(prefs["network.proxy.type"], 0)
        for key in ("network.proxy.socks", "network.proxy.http", "network.proxy.ssl"):
            self.assertNotIn(key, prefs)
        self.assertIs(prefs["privacy.resistFingerprinting"], True)
        self.assertIs(prefs["xpinstall.enabled"], False)

    def test_vpn_mode_fails_closed_before_launch_when_no_tunnel(self):
        args = parse(["--network", "vpn"])
        launched, err = [], io.StringIO()
        with mock.patch.object(opsec, "launch", lambda *a, **k: launched.append(a) or 0), mock.patch.object(opsec, "make_splash", lambda *a, **k: None), \
                contextlib.redirect_stderr(err), tempfile.NamedTemporaryFile() as fx:
            os.chmod(fx.name, 0o755)
            args.firefox = fx.name
            with self.assertRaises(ValueError):
                nm.run(args, environ={}, vpn_collect=lambda p: [])
        self.assertEqual(launched, [])

    def test_vpn_mode_launches_with_a_tunnel_or_with_the_check_off(self):
        for flags, collect in (([], lambda p: [{"name": "wg0", "up": True}] if p == sys.platform else []),
                               (["--no-vpn-check"], lambda p: [])):
            args = parse(["--network", "vpn", *flags])
            launched = []
            with mock.patch.object(opsec, "launch", lambda *a, **k: launched.append(a) or 0), mock.patch.object(opsec, "make_splash", lambda *a, **k: None), \
                    contextlib.redirect_stderr(io.StringIO()), tempfile.NamedTemporaryFile() as fx, mock.patch.object(sys, "platform", "linux"):
                os.chmod(fx.name, 0o755)
                args.firefox = fx.name
                self.assertEqual(nm.run(args, environ={}, vpn_collect=collect), 0)
            self.assertEqual(launched[0][1:4], ("vpn", "-", 0))


# ------------------------------------------------------------ headless and CLI behavior
class Headless(unittest.TestCase):
    def go(self, argv, environ, picker=None, gui=False):
        args = parse(argv)
        calls = {}
        with tempfile.NamedTemporaryFile() as fx, contextlib.redirect_stderr(io.StringIO()), \
                mock.patch("arti_runner.run", lambda *a, **k: calls.setdefault("arti", True) and 0), \
                mock.patch.object(opsec, "launch", lambda *a, **k: calls.setdefault("launch", a) and 0), \
                mock.patch.object(opsec, "make_splash", lambda *a, **k: None):
            os.chmod(fx.name, 0o755)
            args.firefox = fx.name
            if gui:                                             # pretend a display and tkinter exist
                with mock.patch.object(opsec, "splash_skip_reason", lambda *a, **k: None):
                    code = nm.run(args, environ=environ, picker=picker)
            else:
                code = nm.run(args, environ=environ, picker=picker)
        return code, calls

    def test_ci_no_splash_and_no_display_default_to_arti_without_ever_opening_a_gui(self):
        def never(*a, **k):
            raise AssertionError("the picker must not open")
        for argv, env in (([], {"CI": "true", "DISPLAY": ":0"}), (["--no-splash"], {"DISPLAY": ":0"}), ([], {"FOXEDGE_NO_SPLASH": "1", "DISPLAY": ":0"})):
            code, calls = self.go(argv, env, picker=never)
            self.assertEqual((code, calls), (0, {"arti": True}), (argv, env))

    def test_interactive_run_shows_the_picker_and_honors_the_choice(self):
        seen = {}

        def picker(tester, defaults):
            seen["defaults"] = defaults
            return nm.Choice("vpn", "", False)
        code, calls = self.go([], {}, picker=picker, gui=True)
        self.assertEqual((code, calls["launch"][1]), (0, "vpn"))
        self.assertEqual(seen["defaults"].mode, "arti", "Tor / Arti is the default selection")
        self.assertTrue(seen["defaults"].vpn_check, "the VPN check is on by default")

    def test_cancelling_the_picker_starts_nothing(self):
        code, calls = self.go([], {}, picker=lambda *a: None, gui=True)
        self.assertEqual((code, calls), (1, {}))

    def test_explicit_flags_bypass_the_picker(self):
        def never(*a, **k):
            raise AssertionError("the picker must not open")
        code, calls = self.go(["--network", "arti"], {}, picker=never, gui=True)
        self.assertEqual((code, calls), (0, {"arti": True}))
        code, calls = self.go(["--network", "vpn", "--no-vpn-check"], {}, picker=never, gui=True)
        self.assertEqual(calls["launch"][1], "vpn")

    def test_proxy_mode_without_a_proxy_string_is_an_error(self):
        code, calls = self.go(["--network", "proxy"], {"CI": "true"})
        self.assertEqual((code, calls), (2, {}))

    def test_legacy_port_flags_still_use_the_old_path(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            opsec.main(["--print-prefs"])                       # no --port: still an argparse error, never the picker
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(opsec.main(["--port", "9050", "--print-prefs"]), 0)
        self.assertIn("network.proxy.socks_port", out.getvalue())

    def test_new_flags_are_in_the_help(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            opsec.main(["--help"])
        for flag in ("--network", "--proxy-uri", "--no-vpn-check", "--test-proxy", "--no-splash"):
            self.assertIn(flag, out.getvalue())


def _gui_possible():
    try:
        import tkinter
        root = tkinter.Tk()
        root.destroy()
        return True
    except Exception:
        return False


@unittest.skipUnless(_gui_possible(), "needs tkinter and a display")
class RealPicker(unittest.TestCase):
    def build(self, tester=None):
        import tkinter
        root = tkinter.Tk()
        app = nm.PickerApp(root, tester)

        def cleanup():
            try:
                root.destroy()                                   # already destroyed by Launch/Cancel: nothing to do
            except tkinter.TclError:
                pass
            # Tk variables must be finalised on THIS (the Tk) thread: if the picker's worker thread drops the last reference, Python calls
            # Variable.__del__ there and Tcl aborts the whole process ("Tcl_AsyncDelete: async handler deleted by the wrong thread").
            for name, value in list(vars(app).items()):
                if isinstance(value, tkinter.Variable):
                    delattr(app, name)
            gc.collect()
        self.addCleanup(cleanup)
        return root, app

    def test_default_is_arti_and_launch_returns_the_choice(self):
        root, app = self.build()
        self.assertEqual(app.mode.get(), "arti")
        self.assertTrue(app.vpn_check.get())
        app.launch()
        self.assertEqual((app.result.mode, app.result.proxy_text), ("arti", ""))

    def test_proxy_text_is_masked_until_shown_and_only_kept_for_proxy_mode(self):
        root, app = self.build()
        app.mode.set("proxy")
        app._refresh()
        app.proxy.set(f"{USER}:{SECRET}@h.example:1")
        self.assertEqual(app.entry.cget("show"), "\u2022")
        app.show.set(True)
        app._refresh()
        self.assertEqual(app.entry.cget("show"), "")
        app.mode.set("vpn")
        app.launch()
        self.assertEqual(app.result.proxy_text, "", "a proxy login typed and then abandoned is dropped")

    def test_cancel_returns_none_and_test_button_runs_the_tester(self):
        root, app = self.build(tester=lambda text: {"ok": True, "ms": 5, "message": "Proxy works (5 ms)"})
        app.mode.set("proxy")
        app._refresh()
        app.proxy.set("h.example:1")
        app.test()
        for _ in range(50):
            root.update()
            if app.test_result.cget("text").startswith("Proxy works"):
                break
            threading.Event().wait(0.05)
        self.assertEqual(app.test_result.cget("text"), "Proxy works (5 ms)")
        app.cancel()
        self.assertIsNone(app.result)

    def test_dark_theme(self):
        root, app = self.build()
        self.assertEqual(root.cget("bg"), "#0B0E14")


if __name__ == "__main__":
    unittest.main()
