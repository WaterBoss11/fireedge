"""[NEW DRAFT] Offline configuration tests for the optional proxy/Tor transport. No sockets are opened."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import prepare
import proxy

PINNED = {
    "network.proxy.type": 1,
    "network.proxy.failover_direct": False,
    "network.proxy.allow_bypass": False,
    "network.proxy.no_proxies_on": "",
    "network.proxy.allow_hijacking_localhost": True,
    "network.proxy.autoconfig_url": "",
    "network.proxy.socks_remote_dns": True,
    "network.proxy.socks5_remote_dns": True,
    "network.trr.mode": 5,
    "media.peerconnection.enabled": False,
    "network.http.http3.enable": False,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "network.predictor.enabled": False,
    "network.dns.disablePrefetch": True,
    "network.prefetch-next": False,
    "network.http.speculative-parallel-limit": 0,
    "network.proxy.socks_version": 5,
}
SOCKS = {"network.proxy.socks": "127.0.0.1", "network.proxy.socks_port": 9050, "network.proxy.http": "",
         "network.proxy.http_port": 0, "network.proxy.ssl": "", "network.proxy.ssl_port": 0}
HTTP = {"network.proxy.socks": "", "network.proxy.socks_port": 0, "network.proxy.http": "proxy.example.net",
        "network.proxy.http_port": 3128, "network.proxy.ssl": "proxy.example.net", "network.proxy.ssl_port": 3128}


class Enforced(unittest.TestCase):
    def test_exact_prefs_for_every_kind(self):
        self.assertEqual(proxy.proxy_prefs("tor", "127.0.0.1", 9050), PINNED | SOCKS)
        self.assertEqual(proxy.proxy_prefs("tor", "::1", "9150"),
                         PINNED | SOCKS | {"network.proxy.socks": "::1", "network.proxy.socks_port": 9150})
        self.assertEqual(proxy.proxy_prefs("socks5", "127.0.0.1", 9050), PINNED | SOCKS)
        self.assertEqual(proxy.proxy_prefs("http", "proxy.example.net", 3128), PINNED | HTTP)

    def test_every_leak_pref_is_present_with_its_exact_type(self):
        for kind, host, port in (("tor", "127.0.0.1", 9050), ("socks5", "10.0.0.2", 1080), ("http", "10.0.0.2", 8080)):
            prefs = proxy.proxy_prefs(kind, host, port)
            self.assertEqual(proxy.audit(prefs), [])
            for name, want in proxy.LEAK_PREFS.items():
                self.assertEqual(prefs[name], want, name)
                self.assertIs(type(prefs[name]), type(want), name)

    def test_required_prefs_named_by_the_spec(self):
        p = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        self.assertIs(p["network.proxy.socks_remote_dns"], True)
        self.assertEqual(p["network.trr.mode"], 5)
        self.assertIs(p["network.proxy.failover_direct"], False)
        self.assertEqual(p["network.proxy.no_proxies_on"], "")
        self.assertIs(p["media.peerconnection.enabled"], False)
        self.assertIs(p["network.http.http3.enable"], False)

    def test_builder_cannot_be_given_extra_prefs(self):
        with self.assertRaises(TypeError):
            proxy.proxy_prefs("tor", "127.0.0.1", 9050, {"network.proxy.failover_direct": True})
        with self.assertRaises(TypeError):
            proxy.proxy_prefs("tor", "127.0.0.1", 9050, failover_direct=True)

    def test_proxy_is_off_by_default_and_privacy_defaults_do_not_conflict(self):
        for name in prepare.PREFS:
            self.assertFalse(name.startswith("network.proxy."), name)
        for name, value in proxy.proxy_prefs("tor", "127.0.0.1", 9050).items():
            if name in prepare.PREFS:
                self.assertEqual(prepare.PREFS[name], value, name)

    def test_disclaimer_is_exact_and_in_every_output(self):
        text = ("Optional proxy/Tor transport (experimental). "
                "IP routing only\u2014does NOT provide Tor Browser fingerprint anonymity.")
        self.assertEqual(proxy.DISCLAIMER, text)
        prefs = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        for fmt in ("user", "lock"):
            self.assertIn(text, proxy.render(prefs, fmt))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            proxy.main(["generate", "--kind", "tor", "--host", "127.0.0.1", "--port", "9050"])
        self.assertIn(text, out.getvalue())
        self.assertIn(text, err.getvalue())


class FailClosed(unittest.TestCase):
    def setUp(self):
        self.good = proxy.proxy_prefs("tor", "127.0.0.1", 9050)

    def test_each_single_tamper_is_detected(self):
        tampers = {
            "network.proxy.type": [0, 2, 4, 5, True, "1"],
            "network.proxy.failover_direct": [True, 1, "false"],
            "network.proxy.allow_bypass": [True, 1, "false"],
            "network.proxy.no_proxies_on": ["localhost, 127.0.0.1", "*.local", ".onion", " "],
            "network.proxy.allow_hijacking_localhost": [False, 0],
            "network.proxy.autoconfig_url": ["http://pac.example/proxy.pac", "file:///etc/pac"],
            "network.proxy.socks_remote_dns": [False, 0, "true"],
            "network.proxy.socks5_remote_dns": [False, 0, "true"],
            "network.trr.mode": [0, 2, 3, 4, "5"],
            "media.peerconnection.enabled": [True, 1],
            "network.http.http3.enable": [True, 1],
            "network.captive-portal-service.enabled": [True],
            "network.connectivity-service.enabled": [True],
            "network.predictor.enabled": [True],
            "network.dns.disablePrefetch": [False, 0, "true"],
            "network.prefetch-next": [True, 1],
            "network.http.speculative-parallel-limit": [1, 6, 10, True, False, "0"],
        }
        self.assertEqual(set(tampers), set(proxy.LEAK_PREFS), "every enforced pref needs a tamper case")
        for name, values in tampers.items():
            for value in values:
                with self.subTest(pref=name, value=value):
                    self.assertTrue(proxy.audit(self.good | {name: value}), "tamper not detected")
        for name in proxy.LEAK_PREFS:
            with self.subTest(missing=name):
                missing = {k: v for k, v in self.good.items() if k != name}
                self.assertTrue(proxy.audit(missing), "missing pref not detected")

    def test_direct_fallback_and_bypass_paths_are_refused(self):
        # An unreachable proxy must fail. Only failover_direct, no_proxies_on, loopback and PAC/system
        # modes could let Gecko connect directly, and each is pinned and audited.
        for change in ({"network.proxy.failover_direct": True}, {"network.proxy.no_proxies_on": "example.com"},
                       {"network.proxy.type": 5}, {"network.proxy.type": 4}, {"network.proxy.type": 2},
                       {"network.proxy.type": 0}, {"network.proxy.allow_hijacking_localhost": False}):
            self.assertTrue(proxy.audit(self.good | change), change)
        self.assertEqual(proxy.audit({}), ["network.proxy.type is not 1 (manual): proxy is not enabled or can be bypassed"])
        self.assertEqual(proxy.audit({}, require_proxy=False), [])

    def test_endpoint_tampering_is_detected(self):
        for change in ({"network.proxy.socks": ""}, {"network.proxy.socks": "bad host"}, {"network.proxy.socks_port": 0},
                       {"network.proxy.socks_port": 70000}, {"network.proxy.socks_version": 4},
                       {"network.proxy.http": "other.example", "network.proxy.http_port": 80}):
            self.assertTrue(proxy.audit(self.good | change), change)
        http = proxy.proxy_prefs("http", "proxy.example.net", 3128)
        self.assertTrue(proxy.audit(http | {"network.proxy.ssl": "elsewhere.example"}))
        self.assertTrue(proxy.audit(http | {"network.proxy.ssl_port": 8080}))

    def test_rendered_files_round_trip_and_audit_clean(self):
        with tempfile.TemporaryDirectory() as folder:
            for kind, host, port in (("tor", "127.0.0.1", 9050), ("socks5", "192.0.2.7", 1080), ("http", "proxy.example.net", 3128)):
                prefs = proxy.proxy_prefs(kind, host, port)
                for fmt in ("user", "lock"):
                    path = Path(folder) / f"{kind}.{fmt}"
                    path.write_text(proxy.render(prefs, fmt), encoding="utf-8")
                    self.assertEqual(proxy.read_prefs(path), prefs)
                    self.assertEqual(proxy.audit(proxy.read_prefs(path)), [])
            # prefs.js written back by a browser: a later line wins, so a tampered one is caught.
            path = Path(folder) / "prefs.js"
            path.write_text(proxy.render(proxy.proxy_prefs("tor", "127.0.0.1", 9050))
                            + 'user_pref("network.proxy.failover_direct", true);\n', encoding="utf-8")
            self.assertTrue(proxy.audit(proxy.read_prefs(path)))

    def test_cli_exit_codes(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(proxy.main(["generate", "--kind", "tor", "--host", "example.com", "--port", "9050"]), 2)
            self.assertEqual(proxy.main(["generate", "--kind", "http", "--host", "x y", "--port", "80"]), 2)
            self.assertEqual(proxy.main(["generate", "--kind", "socks5", "--host", "127.0.0.1", "--port", "99999"]), 2)
            self.assertEqual(proxy.main(["audit", "/nonexistent/prefs.js"]), 2)
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "prefs.js"
                path.write_text('user_pref("network.proxy.type", 0);\n', encoding="utf-8")
                self.assertEqual(proxy.main(["audit", str(path)]), 1)
                path.write_text(proxy.render(proxy.proxy_prefs("tor", "127.0.0.1", 9050)), encoding="utf-8")
                self.assertEqual(proxy.main(["audit", str(path)]), 0)
        self.assertEqual(out.getvalue().count("REFUSED"), 0)
        self.assertEqual(err.getvalue().count("REFUSED"), 4)


class Inputs(unittest.TestCase):
    def test_valid_hosts_and_ports(self):
        for host in ("127.0.0.1", "10.1.2.3", "::1", "2001:db8::1", "proxy.example.net", "a", "a-b.c-d.example", "localhost"):
            proxy.validate_host(host)
        for port in (1, 80, 9050, 9150, 65535, "1", "9050"):
            self.assertIsInstance(proxy.validate_port(port), int)

    def test_malformed_hosts_are_rejected(self):
        bad = ["", " ", None, 5, b"127.0.0.1", ["127.0.0.1"], " 127.0.0.1", "127.0.0.1 ", "127.0.0.1\n", "127.0.0.1\x00",
               "127.0.0.1:9050", "[::1]", "[::1]:9050", "socks5://127.0.0.1", "http://proxy.example", "user:pw@127.0.0.1",
               "user@proxy.example", "proxy.example/path", "proxy.example?x=1", "proxy.example#f", "proxy example",
               "*.example.com", "-bad.example", "bad-.example", "bad..example", ".example", "example.", "a" * 64 + ".example",
               "a." * 130 + "com", "fe80::1%eth0", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
               "127.1", "0x7f.0.0.1", "0x7f000001", "2130706433", "1.2.3", "010.0.0.1", "999.1.1.1", "1.2.3.4.5",
               "prox\u0443.example", "\uff11\uff12\uff17.0.0.1", "proxy\u202e.example", "proxy\u200b.example", "caf\u00e9.example",
               "exa_mple.com", "exa%6dple.com", "exa\\mple.com"]
        for host in bad:
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    proxy.validate_host(host)
                with self.assertRaises(ValueError):
                    proxy.proxy_prefs("socks5", host, 1080)

    def test_malformed_ports_are_rejected(self):
        bad = [0, -1, 65536, 99999, 10**9, True, False, None, 9050.0, 9050.5, float("nan"), b"9050", [9050],
               "", " ", "0", "00", "09050", "+9050", "-1", " 9050", "9050 ", "9050\n", "9,050", "9050.0", "0x2352",
               "1e3", "65536", "\uff19\uff10\uff15\uff10", "\u0669\u0660\u0665\u0660", "9050:1", "abc", "None"]
        for port in bad:
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    proxy.validate_port(port)
                with self.assertRaises(ValueError):
                    proxy.proxy_prefs("socks5", "127.0.0.1", port)

    def test_kind_and_tor_loopback_rules(self):
        for kind in ("", "SOCKS5", "socks4", "https", "tor ", None, 5, "direct", "system"):
            with self.assertRaises(ValueError):
                proxy.proxy_prefs(kind, "127.0.0.1", 9050)
        for host in ("10.0.0.5", "192.0.2.7", "proxy.example.net", "localhost", "2001:db8::1", "0.0.0.0"):
            with self.assertRaises(ValueError):
                proxy.proxy_prefs("tor", host, 9050)
        for host in ("127.0.0.1", "127.0.0.2", "::1"):
            self.assertEqual(proxy.proxy_prefs("tor", host, 9050)["network.proxy.socks"], host)


class AuditCannotBeFooled(unittest.TestCase):
    """[NEW DRAFT] P-1: the audit must read prefs the way Gecko does, and refuse what it cannot read."""
    GOOD = proxy.render(proxy.proxy_prefs("tor", "127.0.0.1", 9050))
    SAFE = 'user_pref("network.proxy.failover_direct", false);'
    WEAK = 'user_pref("network.proxy.failover_direct", true);'

    def rc(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "prefs.js"
            path.write_text(text, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return proxy.main(["audit", str(path)])

    def test_weak_assignment_hidden_by_syntax_still_fails(self):
        base = self.GOOD
        for text in (base + self.WEAK + " // temporary\n", base + self.WEAK + " /* x */\n",
                     base + 'user_pref("network.proxy.failover_direct",\n true);\n',
                     base + "user_pref('network.proxy.failover_direct', true);\n",
                     base + 'user_pref("network.proxy.failover\\u005fdirect", true);\n',
                     base + 'user_pref("x", "a\u2028b"); ' + self.WEAK + "\n",
                     base + self.WEAK + "\ndefaultPref(\"network.proxy.failover_direct\", false);\n",
                     base + self.WEAK + '\npref("network.proxy.failover_direct", false);\n',
                     base + 'lockPref("network.proxy.failover_direct", false);\n' + self.WEAK + "\n",
                     base + self.SAFE + " " + self.WEAK + "\n",
                     "\ufeff" + base + self.WEAK + "\n", (base + self.WEAK + "\n").replace("\n", "\r")):
            self.assertEqual(self.rc(text), 1, text[-90:])

    def test_unreadable_or_foreign_content_is_refused_not_ignored(self):
        for text in (self.GOOD + "garbage here\n", self.GOOD + 'user_pref("a", 0x1);\n',
                     self.GOOD + 'user_pref("a", 1.5);\n', self.GOOD + 'user_pref("a", "x\n");\n',
                     self.GOOD + 'user_pref("a", true)\n', self.GOOD + "/* open\n",
                     self.GOOD + 'clearPref("network.proxy.failover_direct");\n',
                     self.GOOD + 'user_pref("a", "\\q");\n', self.GOOD + 'lockPref("a", getPref("b"));\n'):
            self.assertEqual(self.rc(text), 2, text[-60:])

    def test_harmless_syntax_still_passes(self):
        lines = self.GOOD.split("\n")
        for text in ("\ufeff" + self.GOOD, self.GOOD.replace("\n", "\r\n"), "/* c */\n" + self.GOOD + "# end\n",
                     self.GOOD + 'user_pref("some.other.pref", "a\\u2028b");\n',
                     "\n".join(l + "  // note" for l in lines)):
            self.assertEqual(self.rc(text), 0, text[:60])
        self.assertEqual(self.rc(self.GOOD + "/*\n" + self.WEAK + "\n*/\n"), 0)   # commented out: inactive in Gecko

    def test_ports_must_be_strict_integers(self):
        """[REFACTOR] P-3: string and boolean ports are rejected by audit (Gecko needs an int pref)."""
        good = proxy.proxy_prefs("tor", "127.0.0.1", 9050)
        self.assertEqual(proxy.audit(good), [])
        for bad in ("9050", True, 9050.0, -1, 65536, None, [9050]):
            self.assertTrue(proxy.audit(good | {"network.proxy.socks_port": bad}), repr(bad))
        web = proxy.proxy_prefs("http", "proxy.example", 8080)
        self.assertEqual(proxy.audit(web), [])
        for name in ("network.proxy.http_port", "network.proxy.ssl_port"):
            for bad in ("8080", True):
                self.assertTrue(proxy.audit(web | {name: bad}), (name, bad))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "prefs.js"
            path.write_text(proxy.render(good).replace('"network.proxy.socks_port", 9050', '"network.proxy.socks_port", "9050"'), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(proxy.main(["audit", str(path)]), 1)

    def test_every_file_is_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            good, weak = Path(folder) / "prefs.js", Path(folder) / "user.js"
            good.write_text(self.GOOD, encoding="utf-8")
            weak.write_text(self.WEAK + "\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(proxy.main(["audit", str(good)]), 0)
                self.assertEqual(proxy.main(["audit", str(good), str(weak)]), 1)


if __name__ == "__main__":
    unittest.main()
