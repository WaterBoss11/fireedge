"""[REFACTOR] Disposable desktop CI only: run FoxEdge's shared start page in real Gecko."""
from __future__ import annotations
import http.server
import json
import mimetypes
import os
import sys
import shutil
import secrets
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.error
import zipfile

from prepare import ADDON_ID, PREFS, make_xpi, addon_files, manifest


def check(condition, label):
    if not condition:
        raise AssertionError(label)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == self.server.sentinel:
            self.server.hits += 1
        if self.path.startswith(self.server.result_path):
            result = self.path[len(self.server.result_path):]
            if result in ("pass", "identity", "initial", "search", "shortcut", "reload", "pool", "receiveQR", "payment", "XMR", "BTC", "lifecycle", "render", "decode", "edit", "selection", "policy", "fixture"):
                self.server.result = result
                self.server.done.set()
        if self.path.startswith("/foxedge/"):
            asset = self.path.removeprefix("/foxedge/")
            if asset not in self.server.assets:
                self.send_error(404)
                return
            payload = self.server.assets[asset]
            content_type = mimetypes.guess_type(asset)[0] or "application/octet-stream"
        else:
            payload = b"<!doctype html><title>Local Gecko fixture</title><h1>Local</h1>"
            content_type = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Security-Policy", manifest()["content_security_policy"]["extension_pages"])
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *_):
        pass

def start_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.assets = addon_files()
    server.hits = 0
    server.sentinel = "/policy-" + secrets.token_hex(16)
    server.done = threading.Event()
    server.result_path = "/" + secrets.token_hex(16) + "/"
    server.result = "timeout"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

class Driver:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.session = None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            timeout = 110 if method == "DELETE" and path == f"/session/{self.session}" else 45
            with self.opener.open(req, timeout=timeout) as response:
                value = json.load(response)["value"]
        except urllib.error.HTTPError as error:
            # The profile and all addresses are disposable, synthetic fixtures.
            detail = json.loads(error.read()).get("value", {})
            raise RuntimeError("Gecko command " + path.rsplit("/", 1)[-1] + ": " +
                               str(detail.get("error")) + ": " +
                               str(detail.get("message"))) from None
        if isinstance(value, dict) and value.get("error"):
            raise RuntimeError("Gecko WebDriver command failed: " + value["error"])
        return value
    def call(self, method, path, body=None):
        return self.request(method, f"/session/{self.session}" + path, body)
    def script(self, source, *args):
        return self.call("POST", "/execute/sync", {"script": source, "args": list(args)})
    def load(self, url):
        self.call("POST", "/url", {"url": url})
    def wait(self, source, timeout=10):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            result = self.script(source)
            if result:
                return result
            time.sleep(.2)
        raise AssertionError("Expected Gecko document condition")

def main():
    check(os.environ.get("GITHUB_ACTIONS") == "true" and
          os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Hosted CI only")
    if sys.platform == "win32":
        firefox = Path(os.environ["ProgramFiles"]) / "Mozilla Firefox" / "firefox.exe"
    elif sys.platform == "darwin":
        firefox = Path("/Applications/Firefox.app/Contents/MacOS/firefox")
    else:
        firefox = Path(shutil.which("firefox") or "/missing")
    driver_exe = Path(shutil.which("geckodriver") or "/missing")
    print("Runtime found", firefox.is_file(), "driver found", driver_exe.is_file())
    check(firefox.is_file() and driver_exe.is_file(), "Preinstalled Gecko runtime unavailable")
    first, second = start_server(), start_server()
    try:
        with tempfile.TemporaryDirectory(prefix="FoxEdge-Gecko-CI-") as tmp:
            folder = Path(tmp)
            xpi = folder / "newtab.xpi"
            make_xpi(xpi)
            # Keep the production archive byte-for-byte intact. Add a single
            # deferred script to a separate test copy with unchanged CSP.
            probe = folder / "instrumented.xpi"
            endpoint = f"http://127.0.0.1:{second.server_port}{second.result_path}"
            script = Path(__file__).with_name("native-check.js").read_text(encoding="utf-8")
            with zipfile.ZipFile(xpi) as clean, zipfile.ZipFile(probe, "w") as test:
                for name in clean.namelist():
                    data = clean.read(name)
                    if name == "index.html":
                        check(data.count(b"</head>") == 1, "Unexpected page structure")
                        data = data.replace(b"</head>", b'<script defer src="native-check.js"></script></head>')
                    test.writestr(name, data)
                test.writestr("native-check.js", script.replace("RESULT_ORIGIN", endpoint))
            profiles = folder / "profiles"
            profiles.mkdir()
            disposable = profiles / "disposable"
            disposable.mkdir()
            port = free_port()
            marionette_port = free_port()
            while marionette_port == port:
                marionette_port = free_port()
            driver = Driver(port)
            proc = subprocess.Popen([str(driver_exe), "--host", "127.0.0.1", "--port", str(port),
                                     "--profile-root", str(profiles),
                                     "--marionette-port", str(marionette_port)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        if driver.request("GET", "/status")["ready"]:
                            break
                    except OSError:
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError("Gecko driver was not ready")
                prefs = dict(PREFS)
                session = driver.request("POST", "/session", {"capabilities": {"alwaysMatch": {
                    "browserName": "firefox",
                    "moz:firefoxOptions": {"binary": str(firefox),
                        "args": ["-headless", "-no-remote", "--profile", str(disposable)], "prefs": prefs}
                }}})
                driver.session = session["sessionId"]
                caps = session["capabilities"]
                check(caps["browserName"] == "firefox" and caps.get("moz:geckodriverVersion"),
                      "Expected genuine Gecko WebDriver")
                check(Path(caps["moz:profile"]).resolve().is_relative_to(profiles.resolve()),
                      "Unexpected browser profile")
                check(Path(caps["moz:profile"]).resolve() == disposable.resolve(), "Unexpected fixture path")
                print("PASS Gecko runtime", caps["browserVersion"], "with disposable profile")
                origin1 = f"http://127.0.0.1:{first.server_port}/"
                origin2 = f"http://127.0.0.1:{second.server_port}/"
                driver.load(origin1)
                driver.script("localStorage.setItem('fixture','local-only')")
                for name in ("camera", "microphone", "geolocation", "notifications"):
                    state = driver.call("POST", "/execute/async", {"script":
                        "const done=arguments[arguments.length-1]; navigator.permissions.query({name:arguments[0]}).then(p=>done(p.state),()=>done('error'))",
                        "args": [name]})
                    check(state == "denied", name + " did not start denied")
                driver.load(origin2)
                check(driver.script("return localStorage.getItem('fixture') === null"), "Origins shared storage")
                driver.load(origin1)
                check(driver.script("return localStorage.getItem('fixture') === 'local-only'"), "Site data did not persist")
                print("PASS Gecko permission denial and normal origin storage isolation")
                # Separate ordinary-content test of the exact packaged HTML,
                # JS, CSS and images, served only by the loopback fixture with
                # the same CSP. This is NOT proof of native extension routing.
                driver.load(origin1 + "foxedge/index.html")
                driver.wait("return document.title === 'FoxEdge' && document.querySelectorAll('#links .tile').length === 5")
                check(driver.script("return navigator.userAgent.includes('Gecko/') && !navigator.userAgent.includes('Chrome/')"),
                      "Wrong rendering engine")
                check(driver.script("return document.querySelector('h1').innerText.replace(/\\s/g,'') === 'FoxEdge'"),
                      "FoxEdge branding missing")
                check(driver.script("return (window.wrappedJSObject || window).destination('normal search') === 'https://www.google.com/search?q=normal%20search'"),
                      "Search URL changed")
                check(driver.script("return (window.wrappedJSObject || window).destination('example.onion') === null"), "Onion text must not go to search")
                driver.script("""document.querySelector('.tile.add').click();
                    document.querySelector('#name').value='Local fixture';
                    document.querySelector('#url').value=arguments[0];
                    document.querySelector('#edit').requestSubmit();""",
                    "https://example.invalid/")
                driver.wait("return [...document.querySelectorAll('#links a')].some(a => a.textContent.includes('Local fixture'))")
                driver.call("POST", "/refresh", {})
                driver.wait("return [...document.querySelectorAll('#links a')].some(a => a.textContent.includes('Local fixture'))")
                print("PASS Gecko ordinary-content FoxEdge UI, search destination, onion rejection and shortcut reload")
                installed = driver.call("POST", "/moz/addon/install", {"path": str(xpi), "temporary": True})
                check(installed == ADDON_ID, "Unexpected temporary extension ID")
                driver.call("POST", "/moz/addon/uninstall", {"id": ADDON_ID})
                check(driver.call("POST", "/moz/addon/install",
                                  {"path": str(probe), "temporary": True}) == ADDON_ID,
                      "Test copy failed to install")
                # Use a separate test-only, zero-permission helper extension to
                # perform the ordinary tabs.create action. Do not navigate directly
                # to a restricted internal URL, change privileged driver settings,
                # or modify the program's XPI.
                helper = folder / "open-native-tab.xpi"
                helper_id = "foxedge-ci-native-tab@fireedge.invalid"
                with zipfile.ZipFile(helper, "w") as archive:
                    archive.writestr("manifest.json", json.dumps({
                        "manifest_version": 3, "name": "FoxEdge CI native tab fixture",
                        "version": "1.0", "browser_specific_settings": {"gecko": {
                            "id": helper_id,
                            "data_collection_permissions": {"required": ["none"]}}},
                        "background": {"scripts": ["open.js"]},
                    }))
                    archive.writestr("open.js", """
                        browser.runtime.onInstalled.addListener(() => {
                            browser.tabs.create({active: true});
                        });
                    """)
                prior = set(driver.call("GET", "/window/handles"))
                check(driver.call("POST", "/moz/addon/install",
                                  {"path": str(helper), "temporary": True}) == helper_id,
                      "Native tab fixture failed to install")
                until = time.monotonic() + 20
                while time.monotonic() < until:
                    new_handles = set(driver.call("GET", "/window/handles")) - prior
                    if new_handles:
                        break
                    time.sleep(.2)
                check(len(new_handles) == 1, "Expected one native new tab")
                second.done.wait(20)
                check(second.result == "pass", "Native tab self-test: " + second.result)
                driver.call("POST", "/window", {"handle": new_handles.pop()})
                driver.wait("return location.href === " + json.dumps(endpoint + "pass"))
                print("PASS Gecko extension page, Google destination, onion rejection and shortcut reload")
                print("PASS Native Gecko new-tab routing to the FoxEdge page")
                from wallet_test import exercise
                from profile_check import scan, snapshot_lock, wait_for_exit
                lock = snapshot_lock(disposable, caps["moz:processID"])
                markers = exercise(driver, folder, first)
                driver.call("DELETE", "")
                driver.session = None
                wait_for_exit(disposable, caps["moz:processID"])
                scan(disposable, folder, markers, lock)
            finally:
                if driver.session:
                    try:
                        driver.call("DELETE", "")
                    except Exception:
                        pass
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    finally:
        for server in (first, second):
            server.shutdown()
            server.server_close()

if __name__ == "__main__":
    main()
