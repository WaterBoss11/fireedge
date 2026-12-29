"""[NEW DRAFT] UI server security and flow tests. Loopback only, temp dirs, synthetic data. The stub launcher is a TEST DOUBLE that speaks the same NDJSON event schema."""
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import textwrap
import threading
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server as ui  # noqa: E402
import profiles  # noqa: E402

STUB = textwrap.dedent('''
    import json, sys, time, signal
    def ev(**d):
        d.update(v=1, seq=ev.n, t=0); ev.n += 1
        print(json.dumps(d, separators=(",", ":")), flush=True)
    ev.n = 1
    signal.signal(signal.SIGTERM, lambda *a: (ev(step="session", state="exit", code=143), sys.exit(143)))
    ev(step="validate", state="start", detail="stub"); ev(step="validate", state="ok", detail="stub")
    if "--hold" in sys.argv or True:
        ev(step="launch", state="ok", detail="stub browser")
        for _ in range(100):
            time.sleep(0.1)
    ev(step="session", state="exit", code=0)
''')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = profiles.ProfileStore(self.tmp / "d")
        self.store.ensure_defaults()
        self.stub = self.tmp / "stub_launcher.py"
        self.stub.write_text(STUB)
        self.fx = self.tmp / "fakefirefox"
        self.fx.write_text("#!/bin/sh\n"); os.chmod(self.fx, 0o755)
        self.srv = ui.make_server(self.store, 0, firefox=str(self.fx), launcher=str(self.stub), environ={"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:9"})
        self.port = self.srv.server_address[1]
        self.token = self.srv.token
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        for run in list(self.srv.app.runs.values()):
            run.cancel()
        self.srv.shutdown(); self.srv.server_close()

    def req(self, method, path, body=None, headers=None, host=None, auth=True, origin=True, ctype=True):
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if auth is True:
            h["Authorization"] = "Bearer " + self.token
        elif auth:
            h["Authorization"] = auth
        if method == "POST":
            if origin is True:
                h["Origin"] = f"http://127.0.0.1:{self.port}"
            elif origin:
                h["Origin"] = origin
            if ctype is True:
                h["Content-Type"] = "application/json"
            elif ctype:
                h["Content-Type"] = ctype
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            c.putheader(k, v)
        data = json.dumps(body).encode() if body is not None else b""
        if method == "POST":
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = None
        return r.status, doc, r


class Auth(Base):
    def test_binds_loopback_only_with_a_256_bit_token(self):
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")
        self.assertGreaterEqual(len(self.token), 43)                     # token_urlsafe(32)
        self.assertNotEqual(ui.make_server(self.store).token, ui.make_server(self.store).token)

    def test_api_without_a_valid_token_is_401(self):
        for auth in (False, "Bearer ", "Bearer wrong", "Basic " + self.token, self.token, "Bearer " + self.token + "x", "bearer " + self.token):
            code, _, _ = self.req("GET", "/api/state", auth=auth)
            self.assertEqual(code, 401, auth)
        for path in ("/api/state", "/api/events/0123456789abcdef"):
            self.assertEqual(self.req("GET", path, auth=False)[0], 401)
        for path in ("/api/launch", "/api/cancel", "/api/sweep", "/api/profiles", "/api/profiles/delete"):
            self.assertEqual(self.req("POST", path, {}, auth=False)[0], 401, path)

    def test_token_in_the_url_is_not_accepted(self):
        self.assertEqual(self.req("GET", "/api/state?token=" + self.token, auth=False)[0], 401)
        self.assertEqual(self.req("GET", "/api/state?t=" + self.token, auth=False)[0], 401)

    def test_bad_host_is_403_even_with_a_valid_token(self):                  # DNS-rebinding defence
        for host in ("evil.test", f"evil.test:{self.port}", f"localhost:{self.port}", f"127.0.0.1:{self.port + 1}", "127.0.0.1", f"[::1]:{self.port}"):
            self.assertEqual(self.req("GET", "/api/state", host=host)[0], 403, host)
            self.assertEqual(self.req("GET", "/", host=host)[0], 403, host)
            self.assertEqual(self.req("POST", "/api/sweep", {}, host=host)[0], 403, host)

    def test_bad_origin_is_403_on_post_and_on_get_when_present(self):
        for origin in ("http://evil.test", "null", f"http://localhost:{self.port}", f"https://127.0.0.1:{self.port}", f"http://127.0.0.1:{self.port}.evil.test", "", None):
            self.assertEqual(self.req("POST", "/api/sweep", {}, origin=origin)[0], 403, origin)
        self.assertEqual(self.req("GET", "/api/state", headers={"Origin": "http://evil.test"})[0], 403)
        self.assertEqual(self.req("GET", "/api/state", headers={"Origin": f"http://127.0.0.1:{self.port}"})[0], 200)

    def test_post_needs_json_content_type(self):
        for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", None, "application/jsonp"):
            self.assertEqual(self.req("POST", "/api/sweep", {}, ctype=ctype)[0], 415, ctype)
        self.assertEqual(self.req("POST", "/api/sweep", {}, ctype="application/json; charset=utf-8")[0], 200)

    def test_body_limits_and_malformed_input(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.request("POST", "/api/sweep", body=b"x" * 20000, headers={"Host": f"127.0.0.1:{self.port}", "Authorization": "Bearer " + self.token, "Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json"})
        self.assertEqual(c.getresponse().status, 413)
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.request("POST", "/api/sweep", body=b"{not json", headers={"Host": f"127.0.0.1:{self.port}", "Authorization": "Bearer " + self.token, "Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json"})
        self.assertEqual(c.getresponse().status, 400)
        self.assertEqual(self.req("POST", "/api/launch", {"profile_id": 5})[0], 400)

    def test_no_cors_headers_and_security_headers_everywhere(self):
        for method, path, body in (("GET", "/", None), ("GET", "/app.js", None), ("GET", "/api/state", None), ("POST", "/api/sweep", {}), ("GET", "/api/state", None)):
            code, _, r = self.req(method, path, body)
            self.assertEqual(code, 200)
            self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
            self.assertIn("default-src 'self'", r.getheader("Content-Security-Policy"))
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff"); self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")
            self.assertEqual(r.getheader("Cache-Control"), "no-store"); self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        code, _, r = self.req("OPTIONS", "/api/state", auth=False)
        self.assertNotEqual(code, 200); self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    def test_static_is_an_allow_list_and_traversal_is_404(self):
        for path in ("/../server.py", "/..%2fserver.py", "/app/../server.py", "/server.py", "/app.js/../../server.py", "/tokens.json", "/%2e%2e/server.py", "//etc/passwd", "/app/app.js"):
            self.assertEqual(self.req("GET", path)[0], 404, path)
        for path in ("/", "/app.css", "/app.js", "/tokens.css", "/favicon.svg"):
            self.assertEqual(self.req("GET", path, auth=False)[0], 200, path)

    def test_served_assets_have_no_external_references_or_inline_script(self):
        for name in ("app/index.html", "app/app.css", "app/app.js", "tokens/tokens.css"):
            text = (HERE / name).read_text()
            for bad in ("http://", "https://", "//cdn", "@import", "<script>", " style=\"", "onclick=", "eval(", "innerHTML", "document.write", "XMLHttpRequest"):
                if name.endswith("tokens.css") or name.endswith("app.css"):
                    if bad in ("http://", "https://", "@import"):
                        self.assertNotIn(bad, text, f"{name}: {bad}")
                else:
                    if name.endswith("index.html") and bad in ("http://", "https://"):
                        continue
                    if bad == "http://" and name.endswith("app.js"):
                        continue                                          # the SVG namespace URI is an identifier, not a request
                    self.assertNotIn(bad, text, f"{name}: {bad}")
        html = (HERE / "app/index.html").read_text()
        import re
        self.assertEqual([m for m in re.findall(r'(?:src|href)="([^"#][^"]*)"', html) if not m.startswith("/")], [])

    def test_proxy_login_never_appears_in_any_api_response(self):
        os.environ["FOXEDGE_PROXY_URI"] = "socks5://user:S3CRETPASS@127.0.0.1:1"
        try:
            srv = ui.make_server(self.store, 0, firefox=str(self.fx), launcher=str(self.stub))
            self.assertNotIn("S3CRETPASS", json.dumps(srv.app.state()))
            srv.server_close()
        finally:
            os.environ.pop("FOXEDGE_PROXY_URI", None)


class Flow(Base):
    def test_state_contains_profiles_backends_zones_and_wallet_honesty(self):
        code, doc, _ = self.req("GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual({p["id"] for p in doc["profiles"]}, {"disposable-browsing", "tor-ephemeral", "wallet-vault"})
        self.assertEqual({b["name"] for b in doc["backends"]}, {"firefox-esr", "tor-arti", "chrome", "edge"})
        self.assertIs(doc["wallet"]["mainnet_broadcast"], False); self.assertIs(doc["wallet"]["signing"], False)
        tiers = {c["id"]: c["tier"] for c in doc["wallet"]["chains"]}
        self.assertEqual(tiers["btc"], 1); self.assertEqual(tiers["ltc"], 2)
        self.assertTrue(all(c["capabilities"] == {} for c in doc["wallet"]["chains"] if c["tier"] == 2))
        self.assertTrue(all(z["enabled"] for z in doc["network"]["zones"]) or os.name == "nt")

    def test_launch_streams_the_launchers_own_events_and_locks_the_profile(self):
        code, doc, _ = self.req("POST", "/api/launch", {"profile_id": "disposable-browsing"})
        self.assertEqual(code, 200, doc)
        run = self.srv.app.runs[doc["run"]]
        deadline = time.time() + 15
        while time.time() < deadline and not any('"launch"' in l for l in run.lines):
            time.sleep(0.05)
        self.assertTrue(any('"step":"launch"' in l for l in run.lines))
        self.assertIn("--json-events", run.child.args); self.assertNotIn("S3CRET", " ".join(run.child.args))
        code, doc2, _ = self.req("POST", "/api/launch", {"profile_id": "disposable-browsing"})
        self.assertEqual(code, 409); self.assertIn("already running", doc2["error"])
        code, _, _ = self.req("POST", "/api/cancel", {"run": doc["run"]}); self.assertEqual(code, 200)
        run.child.wait(10)
        deadline = time.time() + 10
        while time.time() < deadline and not run.done:
            time.sleep(0.05)
        self.assertTrue(run.done)
        self.assertEqual(json.loads(run.lines[-1])["state"], "exit")
        self.assertEqual(self.req("POST", "/api/launch", {"profile_id": "disposable-browsing"})[0], 200)       # lock released after exit

    def test_events_endpoint_streams_ndjson_and_rejects_bad_ids(self):
        code, doc, _ = self.req("POST", "/api/launch", {"profile_id": "wallet-vault"})
        self.assertEqual(code, 200)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.request("GET", "/api/events/" + doc["run"], headers={"Host": f"127.0.0.1:{self.port}", "Authorization": "Bearer " + self.token})
        r = c.getresponse()
        self.assertEqual(r.getheader("Content-Type"), "application/x-ndjson")
        first = json.loads(r.readline())
        self.assertEqual(first["v"], 1); self.assertIn(first["step"], ("validate", "launch"))
        self.srv.app.runs[doc["run"]].cancel(); c.close()
        for bad in ("../x", "zzzzzzzzzzzzzzzz", "0123", "0123456789abcdeg", "0123456789abcdef"):
            self.assertEqual(self.req("GET", "/api/events/" + bad)[0], 404, bad)

    def test_sweep_and_profile_crud_over_the_api(self):
        self.assertEqual(self.req("POST", "/api/sweep", {})[1]["removed"], 0)
        code, doc, _ = self.req("POST", "/api/profiles", {"preset": "tor-ephemeral", "id": "my-tor", "name": "My Tor"})
        self.assertEqual(code, 200); self.assertEqual(doc["profile"]["id"], "my-tor")
        self.assertEqual(self.req("POST", "/api/profiles", {"preset": "tor-ephemeral", "id": "../evil", "name": "x"})[0], 400)
        self.assertEqual(self.req("POST", "/api/profiles", {"preset": "nope", "id": "a", "name": "x"})[0], 400)
        self.assertEqual(self.req("POST", "/api/profiles/delete", {"id": "my-tor"})[0], 400)                   # no confirm
        self.assertEqual(self.req("POST", "/api/profiles/delete", {"id": "my-tor", "confirm": "true"})[0], 400)  # truthy string is not confirmation
        self.assertEqual(self.req("POST", "/api/profiles/delete", {"id": "my-tor", "confirm": True})[0], 200)

    def test_missing_firefox_gives_an_exact_remediation(self):
        srv = ui.make_server(self.store, 0, firefox=None, launcher=str(self.stub))
        code, doc = srv.app.launch("disposable-browsing")
        self.assertEqual(code, 409); self.assertIn("--firefox", doc["remediation"]); srv.server_close()

    def test_unsupported_backend_is_refused_not_downgraded_and_unknown_profile_is_an_error(self):
        doc = {**self.store.get("disposable-browsing"), "id": "chrome-one", "name": "Chrome one", "backend": "chrome", "ubo_enabled": False}
        self.store.create(doc)
        code, out = self.srv.app.launch("chrome-one")
        self.assertEqual(code, 409); self.assertIn("policy-only", out["error"]); self.assertTrue(out["remediation"])
        self.assertEqual(self.req("POST", "/api/launch", {"profile_id": "does-not-exist"})[0], 400)
        self.assertFalse(self.srv.app.runs, "nothing may have been spawned")


class RealLauncher(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX stand-in executable")
    def test_real_launcher_refusal_is_streamed_with_remediation(self):
        tmp = Path(tempfile.mkdtemp()); store = profiles.ProfileStore(tmp / "d"); store.ensure_defaults()
        srv = ui.make_server(store, 0, firefox="/bin/sh", environ={"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:9"})
        code, doc = srv.app.launch("disposable-browsing")          # uBO on, but /bin/sh has no staged uBO: the REAL guard must refuse
        self.assertEqual(code, 200, doc)
        run = srv.app.runs[doc["run"]]
        run.child.wait(60)
        deadline = time.time() + 10
        while time.time() < deadline and not run.done:
            time.sleep(0.05)
        events = [json.loads(l) for l in run.lines]
        fail = [e for e in events if e.get("state") == "fail"]
        self.assertEqual(len(fail), 1, events)
        self.assertIn("uBlock", fail[0]["remediation"] + fail[0]["error"])
        self.assertEqual(events[-1]["state"], "exit"); self.assertNotEqual(events[-1]["code"], 0)
        srv.server_close()


class WipeAllRoute(Base):
    """Tier-2 wipe through the UI: needs the exact word WIPE, and the bearer token is dead right after."""
    def setUp(self):
        super().setUp()
        self._scratch = tempfile.mkdtemp()
        self._saved = tempfile.tempdir
        tempfile.tempdir = self._scratch                    # the wipe must only ever see this scratch temp, never the real one

    def tearDown(self):
        tempfile.tempdir = self._saved
        super().tearDown()

    def test_wrong_confirmation_does_nothing(self):
        for body in ({}, {"confirm": "wipe"}, {"confirm": "WIPE "}, {"confirm": True}):
            status, doc = self.req("POST", "/api/wipe-all", body)[:2]
            self.assertEqual(status, 400, body)
        self.assertTrue((self.store.profiles_dir).exists())
        self.assertEqual(self.req("GET", "/api/state")[0], 200)

    def test_wipe_report_then_the_old_token_is_rejected(self):
        (Path(self._scratch) / "foxedge-opsec-leftover").mkdir()
        status, doc = self.req("POST", "/api/wipe-all", {"confirm": "WIPE"})[:2]
        self.assertEqual(status, 200, doc)
        self.assertTrue(doc["ok"] and doc["token_invalidated"])
        self.assertFalse((Path(self._scratch) / "foxedge-opsec-leftover").exists())
        self.assertEqual(self.req("GET", "/api/state")[0], 401, "the old token must be dead")
        self.assertEqual(self.req("POST", "/api/launch", {"profile_id": "x"})[0], 401)

    def test_wipe_requires_auth_origin_and_json_like_every_other_post(self):
        self.assertEqual(self.req("POST", "/api/wipe-all", {"confirm": "WIPE"}, auth=False)[0], 401)
        self.assertEqual(self.req("POST", "/api/wipe-all", {"confirm": "WIPE"}, origin=False)[0], 403)
        self.assertTrue(self.store.profiles_dir.exists())

    def test_state_carries_the_honesty_note_and_gpo_list(self):
        d = json.loads(self.req("GET", "/api/state")[1])["diagnostics"] if isinstance(self.req("GET", "/api/state")[1], (bytes, str)) else self.req("GET", "/api/state")[1]["diagnostics"]
        self.assertIn("BitLocker", d["wipe_note"])
        self.assertIn("pagefile", d["wipe_note"])
        self.assertIsInstance(d["gpo_warnings"], list)


if __name__ == "__main__":
    unittest.main()
