#!/usr/bin/env python3
"""[NEW DRAFT] FireEdge live Firefox + proxy leak verification. Not committed. Stdlib only. Python 3.10+.

Phase A  loads the review XPI as a temporary add-on in a DISPOSABLE profile: real-Firefox CSP enforcement,
         incognito opt-out, a wallet smoke flow with the public fixture address, then a closed-profile scan.
Phase B  generates the dead-port Tor proxy prefs with gecko/proxy.py, starts a second DISPOSABLE profile, reads the
         EFFECTIVE prefs back from Firefox, proves HTTP/HTTPS/DNS/loopback/LAN requests hard-fail with no direct
         fallback (canary servers must see 0 hits), then runs `proxy.py audit` on the closed profile.

Touches only: temp dirs it creates (fe-live-*), the Firefox processes it starts, and localhost canary sockets.
Never reads or writes a real profile. Sends nothing to the internet on purpose. Use fixture addresses only.

  python3 fe_live_verify.py --firefox "/Applications/Firefox.app/Contents/MacOS/firefox" \
      --repo /path/to/fireedge   # or run from the repo root --expect-sha256 255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d
"""
import argparse, hashlib, importlib.util, json, os, pathlib, shutil, socket, subprocess, sys, tempfile, threading, time
import uuid, zipfile
import http.server

ADDON_ID = "fireedge-wallet-labs@fireedge.invalid"
FIXED_UUID = "5d1f3a52-8f9e-4c1b-9a53-0c6f0e4b7a11"
XMR = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
RESULTS = []


def record(status, name, detail=""):
    RESULTS.append((status, name))
    print(f"{status:<5} {name}" + (f"  <- {detail}" if detail else ""), flush=True)


def check(ok, name, detail=""):
    record("PASS" if ok else "FAIL", name, detail)
    return ok


class MarionetteError(Exception):
    pass


class Marionette:
    """Minimal Marionette protocol-3 client: frames are `<byte length>:<json>`."""
    def __init__(self, port, wait=90, sock=None):
        self.id = 0
        if sock is None:
            deadline = time.monotonic() + wait
            while True:
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                    sock.settimeout(120)
                    self.sock = sock
                    self.hello = self._recv_frame()
                    break
                except (OSError, ValueError):
                    if time.monotonic() > deadline:
                        raise MarionetteError("Firefox did not open its Marionette port")
                    time.sleep(0.5)
        else:
            self.sock = sock
            self.hello = self._recv_frame()

    def _read(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ValueError("connection closed")
            data += chunk
        return data

    def _recv_frame(self):
        digits = b""
        while True:
            c = self._read(1)
            if c == b":":
                break
            if not c.isdigit() or len(digits) > 9:
                raise ValueError("bad frame header")
            digits += c
        return json.loads(self._read(int(digits)).decode("utf-8"))

    def call(self, name, params=None):
        self.id += 1
        body = json.dumps([0, self.id, name, params or {}]).encode("utf-8")
        self.sock.sendall(str(len(body)).encode() + b":" + body)
        while True:
            msg = self._recv_frame()
            if isinstance(msg, list) and len(msg) == 4 and msg[0] == 1 and msg[1] == self.id:
                if msg[2]:
                    raise MarionetteError(f"{msg[2].get('error')}: {msg[2].get('message')}")
                return msg[3]

    def script(self, source, args=None, is_async=False):
        reply = self.call("WebDriver:ExecuteAsyncScript" if is_async else "WebDriver:ExecuteScript",
                          {"script": source, "args": args or []})
        return reply.get("value") if isinstance(reply, dict) else reply

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def neterror(message):
    """'Reached error page: about:neterror?e=proxyConnectFailure&u=...' -> 'proxyConnectFailure'."""
    marker = "about:neterror?e="
    if marker not in message:
        return None
    return message.split(marker, 1)[1].split("&", 1)[0]


class Browser:
    def __init__(self, firefox, profile, port, extra_args=()):
        env = dict(os.environ, MOZ_CRASHREPORTER_DISABLE="1", MOZ_DISABLE_AUTO_SAFE_MODE="1")
        self.proc = subprocess.Popen([firefox, "-no-remote", "-profile", str(profile), "-marionette",
                                      "-remote-allow-system-access", "-headless", *extra_args, "about:blank"],
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.m = Marionette(port)
        self.m.call("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {}}})

    def quit(self):
        try:
            self.m.call("Marionette:Quit", {"flags": ["eForceQuit"]})
        except (MarionetteError, ValueError, OSError):
            pass
        self.m.close()
        try:
            self.proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            self.proc.terminate()                  # only the process this script started
            self.proc.wait(timeout=15)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def scan_profile(profile, markers):
    needles = [m[:24].encode(e) for m in markers for e in ("utf-8", "utf-16-le", "utf-16-be")]
    try:
        import lz4.block as lz4
    except ImportError:
        lz4 = None
    hits, seen, undecoded = [], 0, []
    for dirpath, _, names in os.walk(profile):
        for name in names:
            path = pathlib.Path(dirpath, name)
            if path.is_symlink():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            seen += 1
            if data[:8] == b"mozLz40\0":
                if lz4 is None:
                    undecoded.append(str(path.relative_to(profile)))
                    continue
                data = lz4.decompress(data[12:], uncompressed_size=int.from_bytes(data[8:12], "little"))
            if any(n in data for n in needles):
                hits.append(str(path.relative_to(profile)))
    return seen, hits, undecoded


def load_proxy(repo):
    spec = importlib.util.spec_from_file_location("fe_proxy", repo / "gecko" / "proxy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------------ Phase A
def phase_a(args, root, repo, xpi):
    profile = root / "profile-a"
    profile.mkdir()
    port = free_port()
    prefs = {"marionette.port": port, "extensions.webextensions.uuids": json.dumps({ADDON_ID: FIXED_UUID}),
             "datareporting.healthreport.uploadEnabled": False, "app.update.auto": False, "app.normandy.enabled": False,
             "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
             "network.captive-portal-service.enabled": False, "browser.shell.checkDefaultBrowser": False,
             "toolkit.telemetry.reportingpolicy.firstRun": False, "browser.aboutwelcome.enabled": False}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    b = Browser(args.firefox, profile, port)
    try:
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        added = b.m.call("Addon:Install", {"path": str(xpi), "temporary": True})
        check(added.get("value") == ADDON_ID if isinstance(added, dict) else False, "A1 temporary install of the review XPI", str(added))
        info = b.m.script("""const cb=arguments[arguments.length-1];
          const {AddonManager}=ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
          AddonManager.getAddonByID(arguments[0]).then(a=>cb(a?{v:a.version,pb:a.privateBrowsingAllowed,inc:a.incognito??null,perm:a.permissions}:null));""",
                          [ADDON_ID], is_async=True)
        check(bool(info) and info["pb"] is False, 'A2 incognito "not_allowed": Firefox reports private browsing NOT allowed', json.dumps(info))
        b.m.call("Marionette:SetContext", {"value": "content"})
        b.m.call("WebDriver:Navigate", {"url": f"moz-extension://{FIXED_UUID}/popup.html"})
        probe = b.m.script("""const cb=arguments[arguments.length-1];const w=window.wrappedJSObject;const seen=[];
          document.addEventListener('securitypolicyviolation',e=>seen.push(e.violatedDirective));
          let ev='allowed';try{w.eval('1')}catch(e){ev='blocked'}
          const s=document.createElement('script');s.textContent='window.__fe_inline=1';document.body.appendChild(s);
          try{w.fetch('http://127.0.0.1:1/x').catch(()=>{})}catch(e){}
          setTimeout(()=>cb({eval:ev,inline:w.__fe_inline===1?'allowed':'blocked',violations:seen,title:document.title}),800);""", is_async=True)
        check(probe["title"] == "FireEdge Wallet", "A3 popup.html loads from the extension origin", json.dumps(probe))
        check(probe["eval"] == "blocked" and probe["inline"] == "blocked", "A4 real Firefox CSP blocks eval() and inline script", json.dumps(probe))
        check(any(v.startswith("connect-src") for v in probe["violations"]), "A5 real Firefox CSP blocks fetch (connect-src 'none')", json.dumps(probe["violations"]))
        smoke = b.m.script("""const cb=arguments[arguments.length-1];const q=i=>document.getElementById(i);
          q('chain').value='XMR';q('publicAddress').value=arguments[0];q('walletCheck').click();q('compared').click();
          const shown=q('walletCode').width>0&&!q('walletCode').hidden;
          document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}));
          setTimeout(()=>cb({shown,wipedWidth:q('walletCode').width,text:q('walletText').value,addr:q('publicAddress').value}),300);""",
                           [XMR], is_async=True)
        check(smoke["shown"] and smoke["wipedWidth"] == 0 and not smoke["text"] and not smoke["addr"],
              "A6 wallet smoke: QR renders for the fixture address; Escape wipes QR, text and field", json.dumps(smoke))
    finally:
        b.quit()
    seen, hits, undecoded = scan_profile(profile, [XMR, BTC])
    check(not hits, f"A7 closed-profile scan: {seen} files, fixture address not found in any", ", ".join(hits))
    ext = sorted(p.name for p in profile.glob("storage/default/moz-extension*"))
    print(f"INFO  extension storage dirs: {ext or 'none'}   sessionstore-backups: {sorted(p.name for p in (profile/'sessionstore-backups').glob('*')) or 'none'}")
    if undecoded:
        record("SKIP", "A7b mozlz4 session-store files not decoded (pip3 install lz4 to include)", ", ".join(undecoded))
    manifest = json.loads(zipfile.ZipFile(xpi).read("manifest.json"))
    check(manifest.get("incognito") == "not_allowed", 'A8 packaged manifest.json has "incognito": "not_allowed"')


# ------------------------------------------------------------------ Phase B
class Canary(http.server.ThreadingHTTPServer):
    hits = 0


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"CANARY")

    do_POST = do_HEAD = do_CONNECT = do_GET

    def log_message(self, *_):
        pass


def start_canary(host):
    server = Canary((host, 0), CanaryHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def lan_address():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))              # TEST-NET-1. A UDP connect sends no packet.
            ip = s.getsockname()[0]
        except OSError:
            return None
    return None if ip.startswith("127.") else ip


def phase_b(args, root, repo):
    proxy = load_proxy(repo)
    dead = 19999
    with socket.socket() as s:
        s.settimeout(1)
        if s.connect_ex(("127.0.0.1", dead)) == 0:
            record("FAIL", f"B0 port {dead} must be dead but something is listening; stop it and rerun")
            return
    profile = root / "profile-b"
    profile.mkdir()
    port = free_port()
    generated = subprocess.run([sys.executable, str(repo / "gecko" / "proxy.py"), "generate", "--kind", "tor",
                                "--host", "127.0.0.1", "--port", str(dead)], capture_output=True, text=True, check=True).stdout
    (profile / "user.js").write_text(generated + f'user_pref("marionette.port", {port});\n'
                                     'user_pref("browser.shell.checkDefaultBrowser", false);\n')
    canaries = {"loopback": start_canary("127.0.0.1")}
    lan = lan_address() if args.lan_canary else None
    if lan:
        canaries["lan"] = start_canary(lan)
    b = Browser(args.firefox, profile, port)
    try:
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        keys = sorted(set(proxy.LEAK_PREFS) | set(proxy.ENDPOINT_PREFS))
        effective = b.m.script("""const P=Services.prefs,o={};for(const k of arguments[0]){const t=P.getPrefType(k);
          o[k]=t===P.PREF_BOOL?P.getBoolPref(k):t===P.PREF_INT?P.getIntPref(k):t===P.PREF_STRING?P.getStringPref(k):null}return o;""", [keys])
        expected = proxy.proxy_prefs("tor", "127.0.0.1", dead)
        wrong = {k: (effective.get(k), v) for k, v in expected.items() if effective.get(k) != v}
        check(not wrong, f"B1 all {len(expected)} leak-prevention prefs are EFFECTIVE in the running browser", json.dumps(wrong))
        b.m.call("Marionette:SetContext", {"value": "content"})
        b.m.call("WebDriver:SetTimeouts", {"pageLoad": 40000})
        rnd = uuid.uuid4().hex[:12]
        targets = [("B2 HTTP to a nonexistent name (proxy dead; local DNS must NOT be tried)", f"http://fe-leak-{rnd}.invalid/"),
                   ("B3 HTTPS to a nonexistent name", f"https://fe-leak-{rnd}.invalid/"),
                   ("B4 HTTP to the loopback canary (loopback must also go via the proxy)", f"http://127.0.0.1:{canaries['loopback'].server_address[1]}/"),
                   ("B5 HTTP to localhost canary", f"http://localhost:{canaries['loopback'].server_address[1]}/")]
        if lan:
            targets.append(("B6 HTTP to the LAN canary", f"http://{lan}:{canaries['lan'].server_address[1]}/"))
        else:
            record("SKIP", "B6 LAN canary (add --lan-canary to bind a canary on your LAN address for a few seconds)")
        for name, url in targets:
            try:
                b.m.call("WebDriver:Navigate", {"url": url})
                check(False, name, "navigation SUCCEEDED, so a connection was made")
            except MarionetteError as error:
                code = neterror(str(error))
                check(code == "proxyConnectFailure", name, f"error page = {code or str(error)[:90]}"
                      + ("  (dnsNotFound would mean a LOCAL DNS lookup)" if code == "dnsNotFound" else ""))
        time.sleep(1)
        for name, server in canaries.items():
            check(server.hits == 0, f"B7 {name} canary saw 0 direct connections", f"hits={server.hits}")
        b.m.call("WebDriver:Navigate", {"url": "about:blank"})
        rtc = b.m.script("return typeof window.wrappedJSObject.RTCPeerConnection")
        check(rtc == "undefined", "B8 WebRTC interface absent (media.peerconnection.enabled=false)", str(rtc))
    finally:
        b.quit()
        for server in canaries.values():
            server.shutdown()
    for name in ("prefs.js", "user.js"):
        done = subprocess.run([sys.executable, str(repo / "gecko" / "proxy.py"), "audit", str(profile / name)], capture_output=True, text=True)
        check(done.returncode == 0, f"B9 proxy.py audit {name} of the closed profile (exit 0)", (done.stdout + done.stderr).strip().splitlines()[0] if done.returncode else "")
    print("INFO  Not covered: QUIC/HTTP-3 on the wire, OCSP, Safe Browsing, Remote Settings, update pings (inspect with a packet capture).")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--firefox", required=True, help="path to the Firefox binary")
    cli.add_argument("--repo", type=pathlib.Path, default=pathlib.Path.cwd(), help="fireedge checkout")
    cli.add_argument("--xpi", type=pathlib.Path)
    cli.add_argument("--expect-sha256")
    cli.add_argument("--lan-canary", action="store_true")
    cli.add_argument("--phase", choices=("a", "b", "both"), default="both")
    cli.add_argument("--keep", action="store_true", help="keep the temp profiles for inspection")
    args = cli.parse_args()
    repo = args.repo.resolve()
    xpi = (args.xpi or repo / "dist" / "FireEdge-Wallet-Review.xpi").resolve()
    if not pathlib.Path(args.firefox).exists() or not xpi.is_file() or not (repo / "gecko" / "proxy.py").is_file():
        sys.exit("Missing Firefox binary, XPI or gecko/proxy.py")
    digest = hashlib.sha256(xpi.read_bytes()).hexdigest()
    print(f"XPI {xpi.name} sha256={digest}")
    if args.expect_sha256 and args.expect_sha256 != digest:
        sys.exit("XPI SHA-256 mismatch, refusing to continue")
    root = pathlib.Path(tempfile.mkdtemp(prefix="fe-live-"))
    try:
        if args.phase in ("a", "both"):
            phase_a(args, root, repo, xpi)
        if args.phase in ("b", "both"):
            phase_b(args, root, repo)
    finally:
        if args.keep:
            print("kept", root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    bad = [n for s, n in RESULTS if s == "FAIL"]
    print(f"\n{len(RESULTS)} checks, {len(bad)} FAIL, {sum(s == 'SKIP' for s, _ in RESULTS)} SKIP")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
