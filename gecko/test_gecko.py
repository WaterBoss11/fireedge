"""Disposable Windows CI only: run FoxEdge's shared start page in real Gecko."""
from __future__ import annotations
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from uuid import UUID

from prepare import ADDON_ID, PREFS, make_xpi

UUID_TEST = str(UUID("9ac9d703-999e-4677-9a7e-2abd5da8d0e5"))
ROOT = f"moz-extension://{UUID_TEST}/index.html"

def check(condition, label):
    if not condition:
        raise AssertionError(label)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = b"<!doctype html><title>Local Gecko fixture</title><h1>Local</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *_):
        pass

def start_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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
        with self.opener.open(req, timeout=45) as response:
            value = json.load(response)["value"]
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
    check(os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true" and
          os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Hosted Windows only")
    firefox = Path(os.environ["ProgramFiles"]) / "Mozilla Firefox" / "firefox.exe"
    driver_exe = Path(os.environ["GECKOWEBDRIVER"]) / "geckodriver.exe"
    check(firefox.is_file() and driver_exe.is_file(), "Preinstalled Gecko runtime unavailable")
    first, second = start_server(), start_server()
    try:
        with tempfile.TemporaryDirectory(prefix="FoxEdge-Gecko-CI-") as tmp:
            folder = Path(tmp)
            xpi = folder / "newtab.xpi"
            make_xpi(xpi)
            profiles = folder / "profiles"
            profiles.mkdir()
            port = free_port()
            driver = Driver(port)
            proc = subprocess.Popen([str(driver_exe), "--host", "127.0.0.1", "--port", str(port),
                                     "--profile-root", str(profiles)],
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
                prefs["extensions.webextensions.uuids"] = json.dumps({ADDON_ID: UUID_TEST})
                session = driver.request("POST", "/session", {"capabilities": {"alwaysMatch": {
                    "browserName": "firefox",
                    "moz:firefoxOptions": {"binary": str(firefox),
                        "args": ["-headless", "-no-remote"], "prefs": prefs}
                }}})
                driver.session = session["sessionId"]
                caps = session["capabilities"]
                check(caps["browserName"] == "firefox" and caps.get("moz:geckodriverVersion"),
                      "Expected genuine Gecko WebDriver")
                check(Path(caps["moz:profile"]).resolve().is_relative_to(profiles.resolve()),
                      "Unexpected browser profile")
                print("PASS Gecko runtime", caps["browserVersion"], "with disposable profile")
                driver.call("POST", "/moz/addon/install", {"path": str(xpi), "temporary": True})
                # Gecko loads the actual packaged extension page, not a simulation.
                driver.load(ROOT)
                driver.wait("return document.title === 'FoxEdge' && document.querySelectorAll('#links .tile').length === 5")
                check(driver.script("return navigator.userAgent.includes('Gecko/') && !navigator.userAgent.includes('Chrome/')"),
                      "Wrong rendering engine")
                check(driver.script("return document.querySelector('h1').innerText.replace(/\\s/g,'') === 'FoxEdge'"),
                      "FoxEdge branding missing")
                check(driver.script("return destination('normal search') === 'https://www.google.com/search?q=normal%20search'"),
                      "Search URL changed")
                check(driver.script("return destination('example.onion') === null"), "Onion text must not go to search")
                driver.script("""document.querySelector('.tile.add').click();
                    document.querySelector('#name').value='Local fixture';
                    document.querySelector('#url').value=arguments[0];
                    document.querySelector('#edit').requestSubmit();""",
                    "https://example.invalid/")
                driver.wait("return [...document.querySelectorAll('#links a')].some(a => a.textContent.includes('Local fixture'))")
                driver.call("POST", "/refresh", {})
                driver.wait("return [...document.querySelectorAll('#links a')].some(a => a.textContent.includes('Local fixture'))")
                print("PASS Real Gecko FoxEdge page, Google destination, onion rejection and shortcut reload")
                # Use Gecko's actual WebExtension tab API, available without tab
                # data permission. Omit URL so the native new-tab override is used.
                previous_handles = driver.call("GET", "/window/handles")
                created = driver.call("POST", "/execute/async", {"script":
                    "const done=arguments[arguments.length-1]; window.browser.tabs.create({active:true}).then(()=>done(true),()=>done(false));",
                    "args": []})
                check(created is True, "Gecko failed to open a native new tab")
                handles = driver.call("GET", "/window/handles")
                new_handles = set(handles) - set(previous_handles)
                check(len(new_handles) == 1, "Expected one new Gecko tab")
                driver.call("POST", "/window", {"handle": new_handles.pop()})
                driver.wait("return document.title === 'FoxEdge' && !!document.querySelector('#search')")
                print("PASS Native Gecko new-tab routing to the FoxEdge page")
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
