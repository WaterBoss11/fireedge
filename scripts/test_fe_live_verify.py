"""[NEW DRAFT] Tests for scripts/fe_live_verify.py Phase C. A FAKE Marionette Firefox plays the browser: it does not run
JavaScript, it just sends canned reports to the local test server (through the canary SOCKS proxy in OPSEC mode).
This exercises the harness (server, canary, evaluation, summary). It proves nothing about real Firefox."""
import argparse
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import unittest
import unittest.mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import fe_live_verify as fe

FAKE = r'''#!{py}
import json, os, re, socket, sys
args = sys.argv[1:]
prefs = {{m[1]: json.loads(m[2]) for m in re.finditer(r'user_pref\("([^"]+)", (.+)\);', open(os.path.join(args[args.index("-profile") + 1], "user.js")).read())}}
opsec = "network.proxy.type" in prefs
leaky = os.environ.get("FAKE_LEAKY") == "1"
report = json.loads(os.environ["FAKE_REPORT_OPSEC" if opsec else "FAKE_REPORT_DAILY"])
srv = socket.socket(); srv.bind(("127.0.0.1", prefs["marionette.port"])); srv.listen(1)
c, _ = srv.accept()
def send(o):
    b = json.dumps(o).encode(); c.sendall(str(len(b)).encode() + b":" + b)
def recv():
    d = b""
    while True:
        x = c.recv(1)
        if x == b":": break
        if not x: return None
        d += x
    n = int(d); buf = b""
    while len(buf) < n: buf += c.recv(n - len(buf))
    return json.loads(buf)
def conn(host, port):
    if not opsec:
        return socket.create_connection((host, port), timeout=10)
    s = socket.create_connection(("127.0.0.1", prefs["network.proxy.socks_port"]), timeout=10)
    s.sendall(b"\x05\x01\x00"); s.recv(2)
    if host[0].isdigit():
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    else:
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + port.to_bytes(2, "big"))
    if s.recv(10)[1] != 0:
        raise OSError("proxy refused")
    return s
def http(port, method, path, body=b""):
    s = conn("127.0.0.1", port)
    s.sendall(f"{{method}} {{path}} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: {{len(body)}}\r\n\r\n".encode() + body)
    while s.recv(65536): pass
    s.close()
send({{"applicationType": "gecko", "marionetteProtocol": 3}})
while True:
    m = recv()
    if m is None: break
    _, i, name, p = m
    ok = lambda r: send([1, i, None, r])
    if name == "Marionette:Quit":
        ok({{}}); break
    if name == "WebDriver:Navigate":
        port = int(re.search(r":(\d+)/", p["url"]).group(1)); path = "/" + p["url"].split("/", 3)[3]
        http(port, "GET", path)
        if path == "/":
            if leaky and opsec:
                try: conn("tracker.invalid", 443)
                except OSError: pass
            if leaky: http(port, "POST", "/beacon", b"x")
            http(port, "POST", "/report", json.dumps(report).encode())
        if path == "/ping-page":
            http(port, "GET", "/landing")
            if leaky: http(port, "POST", "/audit-ping", b"")
        ok({{}})
    elif name in ("WebDriver:ExecuteScript", "WebDriver:ExecuteAsyncScript") and "getPrefType" in p["script"]:
        eff = {{k: prefs.get(k) for k in p["args"][0]}}
        if leaky: eff["privacy.globalprivacycontrol.enabled"] = False
        ok({{"value": eff}})
    else:
        ok({{}})
'''

HARDENED = {
    "rtc": {"rtc": "undefined", "webkit": "undefined", "dataChannel": "undefined"}, "ice": {"available": False, "candidates": []},
    "signals": {"gpc": True, "dnt": None, "beaconApi": "undefined"},
    "fp": {"tz": "UTC", "offset": 0, "lang": "en-US", "langs": ["en-US", "en"], "platform": "Win32", "ua": "Mozilla/5.0 (fake)",
           "screen": [1000, 900, 1000, 900], "dpr": 1, "timerMs": 100.0,
           "canvas": {"exact": False, "blank": True, "stable": True, "urlStable": True}},
    "hw": {"cores": 4, "memory": None, "webgl": {"available": False}, "devices": {"available": False}},
}
DAILY = copy.deepcopy(HARDENED)
DAILY.update(rtc={"rtc": "function", "webkit": "undefined", "dataChannel": "function"},
             ice={"available": True, "candidates": [{"type": "host", "kind": "mdns"}]})
DAILY["fp"].update(tz="Europe/Berlin", offset=-60, canvas={"exact": True, "blank": False, "stable": True, "urlStable": True})
DAILY["hw"] = {"cores": 12, "memory": None, "webgl": {"available": True, "renderer": "ANGLE (fake)", "vendor": "Fake"},
               "devices": {"available": True, "count": 3, "kinds": {"audioinput": 1}, "labels": False}}
HITS_OK = [("GET", "/"), ("POST", "/report"), ("GET", "/ping-page"), ("GET", "/landing")]
EFFECTIVE = {"privacy.resistFingerprinting": True, "beacon.enabled": False, "browser.send_pings": False,
             "privacy.globalprivacycontrol.enabled": True, "media.peerconnection.enabled": False}
SOCKS_OK = {"allowed": 3, "denied": []}


def fails(rows):
    return [(n, d) for s, n, d in rows if s == "FAIL"]


class Evaluate(unittest.TestCase):
    def test_hardened_opsec_report_passes_every_assertion(self):
        rows = fe.evaluate_c("opsec", HARDENED, HITS_OK, EFFECTIVE, SOCKS_OK)
        self.assertEqual(fails(rows), [])
        self.assertGreaterEqual(sum(s == "PASS" for s, _, _ in rows), 14)
        self.assertTrue(any(s == "INFO" for s, _, _ in rows))

    def test_each_opsec_leak_is_caught(self):
        def mutate(**path):
            r = copy.deepcopy(HARDENED)
            for dotted, value in path.items():
                node = r
                keys = dotted.split("__")
                for k in keys[:-1]:
                    node = node[k]
                node[keys[-1]] = value
            return r
        cases = {
            "RTCPeerConnection is undefined": mutate(rtc__rtc="function"),
            "zero ICE candidates": mutate(ice={"available": True, "candidates": [{"type": "host", "kind": "private-ip"}]}),
            "globalPrivacyControl": mutate(signals__gpc=False),
            "UTC timezone": mutate(fp__tz="Europe/Berlin", fp__offset=-60),
            "en-US locale": mutate(fp__lang="de-DE"),
            "canvas readout": mutate(fp__canvas={"exact": True, "blank": False, "stable": True}),
            "hardwareConcurrency": mutate(hw__cores=12),
            "deviceMemory": mutate(hw__memory=8),
            "WebGL": mutate(hw__webgl={"available": True, "renderer": "NVIDIA", "vendor": "x"}),
            "enumerateDevices": mutate(hw__devices={"available": True, "count": 2, "labels": True}),
            "sendBeacon": mutate(signals__beaconApi="function"),
        }
        for needle, report in cases.items():
            hits = HITS_OK + ([("POST", "/beacon")] if needle == "sendBeacon" else [])
            bad = fails(fe.evaluate_c("opsec", report, hits, EFFECTIVE, SOCKS_OK))
            self.assertTrue(any(needle in name for name, _ in bad), (needle, bad))

    def test_network_and_effective_pref_failures(self):
        bad = fails(fe.evaluate_c("opsec", HARDENED, HITS_OK, EFFECTIVE, {"allowed": 2, "denied": ["tracker.invalid:443"]}))
        self.assertEqual(len(bad), 1)
        self.assertIn("tracker.invalid:443", bad[0][1])
        self.assertTrue(fails(fe.evaluate_c("opsec", HARDENED, HITS_OK, EFFECTIVE, {"allowed": 0, "denied": []})), "proxy never used")
        weak = dict(EFFECTIVE, **{"privacy.resistFingerprinting": False})
        self.assertTrue(any("effective prefs" in n for n, _ in fails(fe.evaluate_c("opsec", HARDENED, HITS_OK, weak, SOCKS_OK))))
        hits = HITS_OK + [("POST", "/audit-ping"), ("POST", "/beacon")]
        names = " ".join(n for n, _ in fails(fe.evaluate_c("opsec", HARDENED, hits, EFFECTIVE, SOCKS_OK)))
        self.assertIn("hyperlink auditing", names)

    def test_no_report_is_a_failure_not_a_pass(self):
        for report in (None, {}, {"error": "x"}, "text"):
            rows = fe.evaluate_c("opsec", report, [], {}, SOCKS_OK)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "FAIL")

    def test_daily_driver_reports_hardware_but_rejects_raw_ip_candidates(self):
        rows = fe.evaluate_c("daily", DAILY, HITS_OK, EFFECTIVE, None)
        self.assertEqual(fails(rows), [])
        info = " ".join(f"{n} {d}" for s, n, d in rows if s == "INFO")
        for needle in ("hardwareConcurrency", "12", "ANGLE (fake)", "enumerateDevices", "Europe/Berlin", "canvas readout"):
            self.assertIn(needle, info)
        leaked = copy.deepcopy(DAILY)
        leaked["ice"]["candidates"].append({"type": "srflx", "kind": "public-ip"})
        self.assertTrue(any("ICE" in n for n, _ in fails(fe.evaluate_c("daily", leaked, HITS_OK, EFFECTIVE, None))))
        self.assertTrue(fails(fe.evaluate_c("daily", dict(DAILY, signals={"gpc": False, "beaconApi": "undefined"}), HITS_OK, EFFECTIVE, None)))

    def test_inconclusive_ping_test_is_info_not_pass(self):
        rows = fe.evaluate_c("opsec", HARDENED, [("GET", "/")], EFFECTIVE, SOCKS_OK)
        self.assertTrue(any(s == "INFO" and "inconclusive" in n for s, n, _ in rows))
        self.assertFalse(any("hyperlink auditing" in n and s == "PASS" for s, n, _ in rows))


class Harness(unittest.TestCase):
    def test_page_makes_no_remote_requests(self):
        self.assertNotRegex(fe.PAGE_C, r"https?://|//[a-z0-9.-]+\.[a-z]{2,}")
        self.assertNotRegex(fe.PAGE_C, r"<(?:link|img|iframe|script)[^>]+(?:src|href)=")
        self.assertNotIn("stun:", fe.PAGE_C)
        self.assertIn("iceServers: []", fe.PAGE_C, "no STUN server is ever contacted")

    def test_server_and_canary_bind_loopback_only(self):
        server = fe.SelfCheckServer()
        socks = fe.CanarySocks(server.port)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertEqual(socks.sock.getsockname()[0], "127.0.0.1")
        finally:
            socks.close()
            server.shutdown()
            server.server_close()

    def test_canary_refuses_everything_but_the_test_server(self):
        server = fe.SelfCheckServer()
        socks = fe.CanarySocks(server.port)
        try:
            def ask(host_bytes, atyp, port):
                s = socket.create_connection(("127.0.0.1", socks.port), timeout=5)
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\x00")
                s.sendall(b"\x05\x01\x00" + bytes([atyp]) + host_bytes + port.to_bytes(2, "big"))
                reply = s.recv(10)
                s.close()
                return reply[1]
            self.assertNotEqual(ask(b"\x0bexample.com", 3, 443), 0)
            self.assertNotEqual(ask(socket.inet_aton("8.8.8.8"), 1, 53), 0)
            self.assertNotEqual(ask(socket.inet_aton("127.0.0.1"), 1, server.port + 1), 0, "other loopback ports too")
            self.assertEqual(ask(socket.inet_aton("127.0.0.1"), 1, server.port), 0)
            self.assertEqual(socks.denied, ["example.com:443", "8.8.8.8:53", f"127.0.0.1:{server.port + 1}"])
            self.assertEqual(socks.allowed, 1)
        finally:
            socks.close()
            server.shutdown()
            server.server_close()


class WithFakeFirefox(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.ff = self.tmp / "firefox"
        self.ff.write_text(FAKE.format(py=sys.executable))
        self.ff.chmod(0o755)
        self._env = {k: os.environ.get(k) for k in ("FAKE_LEAKY", "FAKE_REPORT_OPSEC", "FAKE_REPORT_DAILY")}
        os.environ["FAKE_REPORT_OPSEC"], os.environ["FAKE_REPORT_DAILY"] = json.dumps(HARDENED), json.dumps(DAILY)
        os.environ.pop("FAKE_LEAKY", None)
        fe.RESULTS.clear()

    def tearDown(self):
        for k, v in self._env.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self._tmp.cleanup()
        fe.RESULTS.clear()

    def run_c(self):
        root = self.tmp / "root"
        root.mkdir(exist_ok=True)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fe.phase_c(argparse.Namespace(firefox=str(self.ff)), root, REPO)
        return out.getvalue()

    def test_clean_run_in_both_modes(self):
        out = self.run_c()
        self.assertEqual([r for r in fe.RESULTS if r[0] == "FAIL"], [])
        names = [n for _, n, _ in fe.RESULTS]
        self.assertTrue(any(n.startswith("[daily]") for n in names) and any(n.startswith("[opsec]") for n in names))
        proxied = [d for s, n, d in fe.RESULTS if "page traffic went through the proxy" in n]
        self.assertEqual(len(proxied), 1)
        self.assertRegex(proxied[0], r"[1-9]\d* proxied")
        self.assertIn("PASS", out)

    def test_leaky_browser_fails_loudly(self):
        os.environ["FAKE_LEAKY"] = "1"
        self.run_c()
        bad = " | ".join(n for s, n, _ in fe.RESULTS if s == "FAIL")
        for needle in ("[opsec] zero connections attempted anywhere except the local test server",
                       "[opsec] navigator.sendBeacon", "[daily] navigator.sendBeacon", "[opsec] hyperlink auditing", "[daily] hyperlink auditing",
                       "[opsec] effective prefs", "[daily] effective prefs"):
            self.assertIn(needle, bad)
        denied = [d for s, n, d in fe.RESULTS if "zero connections attempted" in n]
        self.assertIn("tracker.invalid:443", denied[0])

    def test_summary_table_is_clean(self):
        self.run_c()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fe.print_summary()
        text = out.getvalue()
        self.assertRegex(text, r"STATUS\s+CHECK\s+DETAIL")
        self.assertRegex(text, r"PASS \d+\s+FAIL 0\s+INFO \d+\s+SKIP 0")
        self.assertEqual(len(re.findall(r"^(?:PASS|FAIL|INFO|SKIP) {2,}", text, re.M)), len(fe.RESULTS))

    def test_unreachable_page_is_a_failure(self):
        os.environ["FAKE_REPORT_OPSEC"] = json.dumps({"error": "blocked"})
        self.run_c()
        self.assertTrue(any(s == "FAIL" and "produced a report" in n for s, n, _ in fe.RESULTS))


if __name__ == "__main__":
    unittest.main()


class ExitCode(unittest.TestCase):
    def test_any_fail_a_crash_or_an_empty_run_is_nonzero(self):
        self.assertEqual(fe.exit_code([("PASS", "a", ""), ("INFO", "b", "")]), 0)
        self.assertEqual(fe.exit_code([("PASS", "a", ""), ("FAIL", "b", "")]), 1)
        self.assertEqual(fe.exit_code([("SKIP", "a", ""), ("INFO", "b", "")]), 1, "a run that verified nothing is not green")
        self.assertEqual(fe.exit_code([]), 1)

    def test_main_exits_nonzero_when_a_phase_crashes(self):
        def boom(*a):
            raise RuntimeError("phase blew up")
        saved = list(fe.RESULTS)
        fe.RESULTS.clear()
        old = fe.phase_b
        fe.phase_b = boom
        try:
            ff = Path(sys.executable)
            with unittest.mock.patch.object(sys, "argv", ["fe", "--firefox", str(ff), "--repo", str(REPO), "--phase", "b"]), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as caught:
                fe.main()
            self.assertEqual(caught.exception.code, 1)
            self.assertTrue(any(s == "FAIL" and "crashed" in n for s, n, _ in fe.RESULTS))
        finally:
            fe.phase_b = old
            fe.RESULTS[:] = saved

    def test_new_phases_are_wired_and_xpi_is_only_needed_for_phase_a(self):
        source = (HERE / "fe_live_verify.py").read_text()
        for needle in ("def phase_d", "def phase_e", '"leak"', 'needs_xpi = args.phase in ("a", "both", "all")'):
            self.assertIn(needle, source)
        self.assertIn("D5 clicking the frozen tab wakes it back", source)
        self.assertIn("D3 frozen page shows the snapshot", source)
