#!/usr/bin/env python3
"""[NEW DRAFT] Live proof for the pinned uBlock Origin on a REAL Firefox ESR. Loopback only: a fake SOCKS5 proxy answers every host name
(fixture.test, control.test, an ad-network name) from a local fixture, so nothing leaves the machine and the proxy log shows exactly what
Firefox asked for.
Checks: (1) the policy guard accepts the staged install with --with-ubo and refuses it without; (2) Services.policies is ACTIVE with
no errors and lists uBO; (3) uBO 1.78.2 is installed, active and came from the local distribution file; (4) zero requests to
addons.mozilla.org; (5) the ad-network request is BLOCKED with uBO and DOES reach the proxy with uBO off (the control).
Usage: ubo_live_check.py --firefox PATH --xpi PINNED.xpi   (the install dir of --firefox is modified: use a disposable ESR copy/CI install)."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "gecko"), str(ROOT / "scripts")]
import fe_live_verify as fv          # noqa: E402
import opsec_launcher as opsec       # noqa: E402
import ubo_pin                       # noqa: E402

AD_HOST, CONTROL_HOST, PAGE_HOST = "securepubads.g.doubleclick.net", "control.test", "fixture.test"
AD_HOSTS = (AD_HOST, "pagead2.googlesyndication.com", "googleads.g.doubleclick.net")
rows: list[tuple[str, str, str]] = []


def row(ok, name, detail=""):
    rows.append(("PASS" if ok else "FAIL", name, str(detail)[:600]))
    print(f"{rows[-1][0]:<5} {name}" + (f"  <- {rows[-1][2]}" if rows[-1][2] and not ok else ""), flush=True)


class Fixture(ThreadingHTTPServer):
    daemon_threads = True


def make_fixture(hits):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            hits.append((host, self.path))
            if self.path.startswith("/page"):
                body = (f'<!doctype html><title>ubo fixture</title><script src="http://{AD_HOST}/tag/js/gpt.js"></script><script src="http://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"></script><img id="ad" src="http://googleads.g.doubleclick.net/pagead/ads?client=x" width=10 height=10>'
                        f'<img id="ctl" src="http://{CONTROL_HOST}/pixel.png" width=10 height=10>').encode()
                ctype = "text/html"
            elif self.path.endswith(".js"):
                body, ctype = b"window.__ad_script_ran=(window.__ad_script_ran||0)+1;", "application/javascript"
            else:
                body, ctype = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;", "image/gif"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    server = Fixture(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Proxy(threading.Thread):
    """SOCKS5 (no auth) that records every requested host and routes the three fixture names to the local fixture; all else is refused."""
    def __init__(self, fixture_port):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port, self.fixture, self.stop, self.seen = self.sock.getsockname()[1], fixture_port, False, []

    def run(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        try:
            c.settimeout(10)
            c.recv(262)
            c.sendall(b"\x05\x00")
            head = c.recv(4)
            if head[3] == 3:
                host = c.recv(c.recv(1)[0]).decode()
            elif head[3] == 1:
                host = socket.inet_ntoa(c.recv(4))
            else:
                host = "?"
            c.recv(2)
            self.seen.append(host)
            if host not in (*AD_HOSTS, CONTROL_HOST, PAGE_HOST):
                c.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)          # connection refused: nothing leaves the machine
                c.close()
                return
            up = socket.create_connection(("127.0.0.1", self.fixture), timeout=5)
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            for a, b in ((c, up), (up, c)):
                threading.Thread(target=self.pipe, args=(a, b), daemon=True).start()
        except OSError:
            c.close()

    @staticmethod
    def pipe(a, b):
        try:
            while (data := a.recv(65536)):
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass


def run_session(firefox, proxy_port, with_ubo, wait):
    prefs = opsec.build_prefs("socks5", "127.0.0.1", proxy_port, with_ubo=with_ubo)
    port, profile = fv.free_port(), Path(tempfile.mkdtemp(prefix="foxedge-ubo-"))
    prefs = {**prefs, "marionette.port": port, "browser.shell.checkDefaultBrowser": False, "network.proxy.allow_hijacking_localhost": True,
             # test scaffolding only: the loopback fixture speaks plain HTTP
             "dom.security.https_only_mode": False, "dom.security.https_first": False}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
    b, info = None, {}
    try:
        b = fv.Browser(str(firefox), profile, port, extra_env=dict(opsec.FIREFOX_ENV))
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        info = b.m.script("""const done=arguments[arguments.length-1];
          (async()=>{const {AddonManager}=ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');
            const wanted='uBlock0@raymondhill.net';let a=null;
            for(let i=0;i<40&&!a;i++){a=await AddonManager.getAddonByID(wanted);if(!a)await new Promise(r=>setTimeout(r,500));}
            const p=Services.policies;
            done({status:p.status,active:Object.keys(p.getActivePolicies()||{}),ext:(p.getActivePolicies()||{}).ExtensionSettings||null,
                  addon:a?{id:a.id,version:a.version,active:a.isActive,scope:a.scope,sourceURI:String(a.sourceURI&&a.sourceURI.spec||'')}:null,
                  installDistro:Services.prefs.getBoolPref('extensions.installDistroAddons',null),
                  policy:(()=>{const w=WebExtensionPolicy.getByID(wanted);return w?{active:w.active,perms:w.permissions,origins:String(w.allowedOrigins).slice(0,120),privateAllowed:w.privateBrowsingAllowed}:null;})()});})().catch(e=>done({error:String(e)}));""", is_async=True)
        if with_ubo and info.get("addon"):
            time.sleep(wait)                                    # let uBO load its bundled filter lists before the page is requested
        b.m.call("Marionette:SetContext", {"value": "content"})
        try:
            b.m.call("WebDriver:Navigate", {"url": f"http://{PAGE_HOST}/page"})
        except (OSError, TimeoutError) as e:
            # With no blocker the page keeps loading ad resources and a slow runner can outlast Marionette's wait. The rows below judge the requests the
            # proxy and fixture actually saw, not whether the load event fired, so a stalled navigation is recorded and the observation window still runs.
            info["navigate_error"] = f"{type(e).__name__}: {e}"
        time.sleep(4)
    finally:
        if b:
            b.quit()
        shutil.rmtree(profile, ignore_errors=True)
    return info


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--firefox", required=True)
    cli.add_argument("--xpi", required=True, help="the pinned uBO XPI (verified against distribution/pinned_extensions.json before use)")
    cli.add_argument("--wait", type=float, default=6.0)
    cli.add_argument("--no-managed-settings", action="store_true", help="experiment: omit the managed autoUpdate=false (shows the ~8 first-start CDN requests)")
    args = cli.parse_args()
    firefox = Path(args.firefox).resolve()
    pin = ubo_pin.load_pin()
    data = Path(args.xpi).read_bytes()
    ubo_pin.verify_xpi_bytes(data, pin)                          # raises (exit nonzero) on any mismatch
    dist = firefox.parent / "distribution"
    ext_dir = dist / "extensions"
    shutil.rmtree(ext_dir, ignore_errors=True)
    ext_dir.mkdir(parents=True)
    (ext_dir / pin["stage_name"]).write_bytes(data)
    policy = {"policies": {"ExtensionSettings": {"*": {"installation_mode": "blocked"}, ubo_pin.UBO_ID: dict(ubo_pin.UBO_ENTRY_STAGED)}}}
    if not args.no_managed_settings:
        policy["policies"]["3rdparty"] = {"Extensions": {ubo_pin.UBO_ID: dict(ubo_pin.UBO_MANAGED_STORAGE)}}
    (dist / "policies.json").write_text(json.dumps(policy), encoding="utf-8")
    row(opsec.policy_findings(str(firefox), system_paths=(), allow_ubo=True) == [], "guard accepts the staged pinned uBO with --with-ubo",
        opsec.policy_findings(str(firefox), system_paths=(), allow_ubo=True))
    refused = opsec.policy_findings(str(firefox), system_paths=())
    row(len(refused) >= 1, "guard REFUSES the same install without --with-ubo (wallet / Tor sessions never carry uBO)", refused)

    hits = []
    fixture = make_fixture(hits)
    results = {}
    for label, with_ubo in (("uBO on", True), ("uBO off (control)", False)):
        proxy = Proxy(fixture.server_address[1])
        proxy.start()
        hits.clear()
        # with uBO off the staged file must not install either: the pref set (not the file) decides, which is the Wallet Vault case
        info = run_session(firefox, proxy.port, with_ubo, args.wait)
        if info.get("navigate_error"):
            print(f"INFO  {label}: navigation did not finish ({info['navigate_error']}); judging by the observed requests", flush=True)
        proxy.stop = True
        results[label] = {"info": info, "seen": list(proxy.seen), "hits": list(hits), "http": sorted({h for h, _ in hits})}
        print(f"INFO  {label}: proxy saw {sorted(set(proxy.seen))}; policies={info.get('status')} addon={info.get('addon')} webext={info.get('policy')}", flush=True)
    on, off = results["uBO on"], results["uBO off (control)"]
    row(on["info"].get("status") == 1 and "ExtensionSettings" in on["info"].get("active", []) and not on["info"].get("error"),
        "Services.policies status is ACTIVE=1, not FAILED=2 (about:policies clean) and lists ExtensionSettings", on["info"])
    addon = on["info"].get("addon") or {}
    row(addon.get("id") == ubo_pin.UBO_ID and addon.get("version") == pin["version"] and addon.get("active") is True,
        f"uBO {pin['version']} is installed and active from the local distribution file", addon)
    row(not any("addons.mozilla.org" in h or h.endswith("mozilla.net") for h in on["seen"]), "zero requests to addons.mozilla.org during the uBO session", sorted(set(on["seen"])))
    lists = sorted(h for h in set(on["seen"]) if h in ubo_pin.UBO_LIST_HOSTS)
    print(f"INFO  all hosts the proxy was asked for during the uBO session: {sorted(set(on['seen']))}", flush=True)
    row(args.no_managed_settings or not lists, "uBO's own list updater is silent: 0 filter-list / public-suffix hosts contacted at first start (managed autoUpdate=\"false\")", lists)
    row(CONTROL_HOST in on["http"] and not set(AD_HOSTS) & set(on["http"]), "with uBO: no HTTP request reaches the ad-network hosts (blocked in the browser), the control host loads",
        {"http_hosts": on["http"], "socks_hosts": sorted(set(on["seen"]))})
    row(set(AD_HOSTS) & set(off["http"]) and not (off["info"].get("addon")), "control: with uBO off the SAME page DOES request the ad hosts (so the block above is uBO's)",
        {"http_hosts": off["http"]})
    bad = sum(r[0] == "FAIL" for r in rows)
    print(f"\n{len(rows)} rows, {bad} FAIL")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
