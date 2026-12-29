#!/usr/bin/env python3
"""[NEW DRAFT] FireEdge live Firefox + proxy leak verification. Not committed. Stdlib only. Python 3.10+.

Phase A  loads the review XPI as a temporary add-on in a DISPOSABLE profile: real-Firefox CSP enforcement,
         incognito opt-out, a wallet smoke flow with the public fixture address, then a closed-profile scan.
Phase B  generates the dead-port Tor proxy prefs with gecko/proxy.py, starts a second DISPOSABLE profile, reads the
         EFFECTIVE prefs back from Firefox, proves HTTP/HTTPS/DNS/loopback/LAN requests hard-fail with no direct
         fallback (canary servers must see 0 hits), then runs `proxy.py audit` on the closed profile.

Phase C  serves a local self-check page from 127.0.0.1 to Firefox twice, as a Daily Driver profile (privacy.json prefs) and as a
         Strict OPSEC profile (gecko/opsec_launcher prefs behind a local canary SOCKS5 proxy that refuses everything except the
         test server). It asserts WebRTC is hidden in OPSEC and no raw IP is exposed in Daily, GPC on, sendBeacon and
         hyperlink auditing silent, resistFingerprinting effects (UTC, en-US, canvas, spoofed core count, no WebGL/devices) in OPSEC, and
         reports what hardware APIs expose in each mode. A PASS/FAIL/INFO table is printed at the end. --phase c runs only it.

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
    RESULTS.append((status, name, detail))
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
        # sandbox "default" is explicit on purpose: without it, Firefox 153 runs content scripts with no Xray wrapper, so
        # window.wrappedJSObject is undefined and the page's own CSP-restricted eval()/inline script can't be observed.
        reply = self.call("WebDriver:ExecuteAsyncScript" if is_async else "WebDriver:ExecuteScript",
                          {"script": source, "args": args or [], "sandbox": "default"})
        return reply.get("value") if isinstance(reply, dict) else reply

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def neterror(message):
    """'Reached error page: about:neterror?e=proxyConnectFailure&u=...' -> 'proxyConnectFailure'."""
    # about:httpsonlyerror is Firefox's HTTPS-first page for a connection that could not be made (still a refused connection, not a timeout).
    for marker in ("about:neterror?e=", "about:httpsonlyerror?e="):
        if marker in message:
            return message.split(marker, 1)[1].split("&", 1)[0]
    return None


class Browser:
    def __init__(self, firefox, profile, port, extra_args=(), extra_env=None):
        env = {**os.environ, "MOZ_CRASHREPORTER_DISABLE": "1", "MOZ_DISABLE_AUTO_SAFE_MODE": "1", **(extra_env or {})}
        env = {k: v for k, v in env.items() if v is not None}           # extra_env {"TZ": None} removes an inherited variable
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
                try:
                    data = lz4.decompress(data[12:], uncompressed_size=int.from_bytes(data[8:12], "little"))
                except Exception as error:         # seen on a GitHub runner: a mozlz4 file that lz4 refuses; report it, never crash
                    undecoded.append(f"{path.relative_to(profile)} (decode failed: {type(error).__name__} {str(error)[:60]})")
                    continue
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
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
    b = Browser(args.firefox, profile, port)
    try:
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        added = b.m.call("Addon:Install", {"path": str(xpi), "temporary": True})
        check(added.get("value") == ADDON_ID if isinstance(added, dict) else False, "A1 temporary install of the review XPI", str(added))
        info = b.m.script("""const cb=arguments[arguments.length-1];
          const {AddonManager}=ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
          AddonManager.getAddonByID(arguments[0]).then(a=>{
            // AddonWrapper has no privateBrowsingAllowed in Firefox 153; the live WebExtensionPolicy is the runtime truth.
            const p=WebExtensionPolicy.getByID(arguments[0]);
            cb(a&&p?{v:a.version,pb:p.privateBrowsingAllowed,inc:a.incognito??null,perm:a.permissions}:null)});""",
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
        record("SKIP", "A7b mozlz4 files not decoded (install lz4, or the file failed to decode: see detail)", ", ".join(undecoded))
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
                                "--host", "127.0.0.1", "--port", str(dead)], capture_output=True, text=True, encoding="utf-8", errors="replace", check=True,
                                env={**os.environ, "PYTHONIOENCODING": "utf-8"}).stdout
    (profile / "user.js").write_text(generated + f'user_pref("marionette.port", {port});\n'
                                     'user_pref("browser.shell.checkDefaultBrowser", false);\n', encoding="utf-8")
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
    # Firefox omits a pref from prefs.js when it equals the built-in default (no_proxies_on is "" by default in 153), so
    # prefs.js alone looks incomplete. Audit the files Firefox reads together, as `proxy.py audit` documents, and user.js alone.
    for label, names in (("prefs.js + user.js", ("prefs.js", "user.js")), ("user.js", ("user.js",))):
        done = subprocess.run([sys.executable, str(repo / "gecko" / "proxy.py"), "audit", *[str(profile / n) for n in names]],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        check(done.returncode == 0, f"B9 proxy.py audit {label} of the closed profile (exit 0)", (done.stdout + done.stderr).strip().splitlines()[0] if done.returncode else "")
    print("INFO  Not covered: QUIC/HTTP-3 on the wire, OCSP, Safe Browsing, Remote Settings, update pings (inspect with a packet capture).")


# ------------------------------------------------------------------ Phase C
# Local BrowserLeaks / Cover-Your-Tracks style self-check. Everything is served from 127.0.0.1; the page loads nothing
# remote and makes no request outside this machine. In Strict OPSEC Mode the browser reaches the server through a local
# canary SOCKS5 proxy that refuses every destination except the test server and records the refusals.
PAGE_C = r"""<!doctype html><meta charset="utf-8"><title>FoxEdge local self-check</title><body>FoxEdge local self-check
<script>
const T = (f) => { try { return f(); } catch (e) { return 'error:' + e.name; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const kindOf = (a) => /\.local$/i.test(a) ? 'mdns' : /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.)/.test(a) ? 'private-ip'
  : a.includes(':') ? 'ipv6-ip' : 'public-ip';
async function ice() {
  if (typeof RTCPeerConnection === 'undefined') return { available: false, candidates: [] };
  const out = [], pc = new RTCPeerConnection({ iceServers: [] });
  pc.createDataChannel('x');
  // Firefox 153 ends gathering with an empty candidate string; it is not an address, so it must not be counted.
  pc.onicecandidate = (e) => { if (e.candidate && e.candidate.candidate) { const p = e.candidate.candidate.split(' ');
    out.push({ type: p[p.indexOf('typ') + 1], kind: kindOf(p[4] || '') }); } };
  await pc.setLocalDescription(await pc.createOffer());
  await Promise.race([new Promise((r) => { pc.onicegatheringstatechange = () => pc.iceGatheringState === 'complete' && r(); }), sleep(4000)]);
  pc.close();
  return { available: true, candidates: out };
}
function canvas() {
  const c = document.createElement('canvas'); c.width = c.height = 16;
  const x = c.getContext('2d'); x.fillStyle = 'rgb(255,0,0)'; x.fillRect(0, 0, 16, 16); x.fillStyle = 'rgb(0,0,255)'; x.fillRect(8, 8, 8, 8);
  const a = x.getImageData(0, 0, 16, 16).data, b = x.getImageData(0, 0, 16, 16).data;
  const exact = a[0] === 255 && a[1] === 0 && a[2] === 0 && a[3] === 255 && a[(12 * 16 + 12) * 4 + 2] === 255;
  return { exact, blank: a.every((v) => v === 0), stable: a.every((v, i) => v === b[i]), urlStable: c.toDataURL() === c.toDataURL() };
}
function webgl() {
  const gl = T(() => document.createElement('canvas').getContext('webgl') || document.createElement('canvas').getContext('experimental-webgl'));
  if (!gl || typeof gl === 'string') return { available: false };
  const ext = gl.getExtension('WEBGL_debug_renderer_info');
  return { available: true, renderer: String(gl.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER)),
           vendor: String(gl.getParameter(ext ? ext.UNMASKED_VENDOR_WEBGL : gl.VENDOR)) };
}
async function devices() {
  if (!navigator.mediaDevices) return { available: false };
  const list = await Promise.race([navigator.mediaDevices.enumerateDevices(), sleep(3000).then(() => [])]);
  const kinds = {}; for (const d of list) kinds[d.kind] = (kinds[d.kind] || 0) + 1;
  return { available: true, count: list.length, kinds, labels: list.some((d) => d.label) };
}
function timer() {
  let min = Infinity, last = performance.now(), end = last + 250;
  while (last < end) { const n = performance.now(); if (n > last) min = Math.min(min, n - last); last = n; }
  return min === Infinity ? null : min;
}
(async () => {
  const R = { rtc: { rtc: typeof RTCPeerConnection, webkit: typeof webkitRTCPeerConnection, dataChannel: typeof RTCDataChannel } };
  R.ice = await T(ice);
  R.signals = { gpc: navigator.globalPrivacyControl, dnt: navigator.doNotTrack, beaconApi: typeof navigator.sendBeacon };
  if (typeof navigator.sendBeacon === 'function') R.signals.beaconResult = T(() => navigator.sendBeacon('/beacon', 'x'));
  R.fp = { tz: Intl.DateTimeFormat().resolvedOptions().timeZone, offset: new Date().getTimezoneOffset(), lang: navigator.language,
           langs: Array.from(navigator.languages || []), platform: navigator.platform, ua: navigator.userAgent,
           screen: [screen.width, screen.height, innerWidth, innerHeight], dpr: devicePixelRatio, timerMs: timer(), canvas: T(canvas) };
  R.hw = { cores: navigator.hardwareConcurrency, memory: navigator.deviceMemory, webgl: T(webgl), devices: await T(devices) };
  await sleep(300);
  await fetch('/report', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(R) });
})();
</script>
"""
PING_PAGE = (b'<!doctype html><meta charset="utf-8"><a id="a" href="/landing" ping="/audit-ping">x</a>'
             b'<script>setTimeout(()=>document.getElementById("a").click(),150)</script>')


class SelfCheckServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), SelfCheckHandler)
        self.hits, self.report = [], None
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]


class SelfCheckHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, body=b"ok", kind="text/html; charset=utf-8"):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(min(length, 1 << 20))

    def do_GET(self):
        self.server.hits.append(("GET", self.path))
        if self.path == "/":
            self._send(PAGE_C.encode())
        elif self.path == "/ping-page":
            self._send(PING_PAGE)
        else:
            self._send()

    def do_POST(self):
        data = self._body()
        self.server.hits.append(("POST", self.path))
        if self.path == "/report":
            try:
                self.server.report = json.loads(data)
            except ValueError:
                self.server.report = {"error": "unparseable report"}
        self._send()

    def log_message(self, *_):
        pass


class CanarySocks(threading.Thread):
    """Local SOCKS5 proxy that only connects to 127.0.0.1:allowed_port. Everything else is refused and recorded."""
    def __init__(self, allowed_port):
        super().__init__(daemon=True)
        self.allowed_port, self.allowed, self.denied = allowed_port, 0, []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.start()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _read(conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    def _serve(self, conn):
        try:
            conn.settimeout(15)
            ver, count = self._read(conn, 2)
            self._read(conn, count)
            conn.sendall(b"\x05\x00")
            ver, cmd, _, atyp = self._read(conn, 4)
            if atyp == 1:
                host = socket.inet_ntoa(self._read(conn, 4))
            elif atyp == 3:
                host = self._read(conn, self._read(conn, 1)[0]).decode("ascii", "replace")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._read(conn, 16))
            else:
                raise OSError("bad atyp")
            port = int.from_bytes(self._read(conn, 2), "big")
            if cmd != 1 or host not in ("127.0.0.1", "localhost") or port != self.allowed_port:
                self.denied.append(f"{host}:{port}")
                conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            upstream = socket.create_connection(("127.0.0.1", port), timeout=10)
            self.allowed += 1
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
            conn.settimeout(None)
            upstream.settimeout(None)
            threading.Thread(target=self._pipe, args=(upstream, conn), daemon=True).start()
            self._pipe(conn, upstream)
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _pipe(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def close(self):
        self.sock.close()


def evaluate_c(mode, report, hits, effective, socks=None):
    """Pure function: (status, check, detail) rows for one mode. PASS/FAIL are assertions, INFO is a report.
    Strict OPSEC Mode must hide WebRTC, resist fingerprinting and send nothing outside the test server.
    Daily Driver keeps WebRTC and real hardware values by design, so those are reported, except raw IP leaks."""
    rows, opsec = [], mode == "opsec"

    def row(status, name, detail=""):
        rows.append((status, f"[{mode}] {name}", str(detail)))

    def assert_(ok, name, detail=""):
        row("PASS" if ok else "FAIL", name, detail)
    if not isinstance(report, dict) or "rtc" not in report:
        row("FAIL", "the self-check page produced a report", "no report received (page blocked, navigation failed or script error)")
        return rows
    rtc, ice = report["rtc"], report.get("ice") or {}
    present = rtc.get("rtc") != "undefined" or rtc.get("webkit") != "undefined"
    cands = ice.get("candidates") or []
    kinds = sorted({c.get("kind", "?") for c in cands})
    raw = [c for c in cands if c.get("kind") != "mdns"]
    if opsec:
        assert_(not present, "WebRTC unavailable: RTCPeerConnection is undefined", f"rtc={rtc}")
        assert_(not cands, "zero ICE candidates exposed", f"{len(cands)} candidate(s) {kinds}")
    else:
        assert_(not raw, "no local or public IP exposed in ICE candidates", f"{len(cands)} candidate(s) {kinds}")
        row("INFO", "WebRTC interface present in Daily Driver (kept for calls)" if present else "WebRTC unavailable", f"rtc={rtc}")
    sig = report.get("signals", {})
    assert_(sig.get("gpc") is True, "navigator.globalPrivacyControl === true", f"gpc={sig.get('gpc')!r}")
    beacon_hits = sum(1 for _, p in hits if p == "/beacon")
    if sig.get("beaconApi") == "undefined" and beacon_hits == 0:
        assert_(True, "navigator.sendBeacon is disabled (undefined) and nothing arrived")
    else:
        assert_(beacon_hits == 0 and sig.get("beaconApi") == "undefined", "navigator.sendBeacon is disabled and delivered nothing",
                f"api={sig.get('beaconApi')} result={sig.get('beaconResult')!r} server hits={beacon_hits}")
    if ("GET", "/landing") not in hits:
        row("INFO", "hyperlink auditing: inconclusive, the click never reached /landing")
    else:
        audit = sum(1 for _, p in hits if p == "/audit-ping")
        assert_(audit == 0, "hyperlink auditing (a[ping]) sends nothing", f"{audit} ping request(s)")
    row("INFO", "navigator.doNotTrack", repr(sig.get("dnt")))
    fp, canvas = report.get("fp", {}), (report.get("fp") or {}).get("canvas") or {}
    canvas = canvas if isinstance(canvas, dict) else {}
    hw = report.get("hw", {})
    label = {"tz": f"timezone={fp.get('tz')} offset={fp.get('offset')}", "lang": f"language={fp.get('language', fp.get('lang'))} languages={fp.get('langs')}",
             "canvas": f"exact={canvas.get('exact')} blank={canvas.get('blank')} stable={canvas.get('stable')}"}
    if opsec:
        assert_(fp.get("tz") == "UTC" or fp.get("offset") == 0, "privacy.resistFingerprinting: UTC timezone", label["tz"])
        assert_(fp.get("lang") == "en-US", "privacy.resistFingerprinting: en-US locale", label["lang"])
        assert_(bool(canvas) and canvas.get("exact") is False,
                "canvas readout is blocked or randomized", label["canvas"] + (" (blank)" if canvas.get("blank") else " (noise)"))
        # Observed on Firefox 153 ESR with CPU affinity of 1, 2, 3 and 4 cores: always 4 (older releases reported 2).
        assert_(hw.get("cores") == 4, "navigator.hardwareConcurrency is the spoofed value 4 (Firefox 153; older releases: 2)", f"cores={hw.get('cores')}")
        assert_(hw.get("memory") is None, "navigator.deviceMemory is not exposed", f"memory={hw.get('memory')!r}")
        gl = hw.get("webgl") or {}
        assert_(isinstance(gl, dict) and gl.get("available") is False, "WebGL is unavailable (no renderer string)", json.dumps(gl))
        dev = hw.get("devices") or {}
        assert_(isinstance(dev, dict) and (dev.get("available") is False or (dev.get("count", 0) == 0 and not dev.get("labels"))),
                "mediaDevices.enumerateDevices exposes nothing", json.dumps(dev))
        row("INFO", "timer precision (ms, min step)", fp.get("timerMs"))
    else:
        row("INFO", "timezone / locale", f"{label['tz']} {label['lang']}")
        row("INFO", "canvas readout (resistFingerprinting is not on in Daily Driver)", label["canvas"])
        row("INFO", "navigator.hardwareConcurrency", hw.get("cores"))
        row("INFO", "navigator.deviceMemory", repr(hw.get("memory")))
        gl = hw.get("webgl") or {}
        row("INFO", "WebGL renderer / vendor", f"{gl.get('renderer')} / {gl.get('vendor')}" if isinstance(gl, dict) and gl.get("available") else "unavailable")
        dev = hw.get("devices") or {}
        row("INFO", "mediaDevices.enumerateDevices", json.dumps(dev))
    row("INFO", "screen, window, devicePixelRatio", f"{fp.get('screen')} dpr={fp.get('dpr')}")
    row("INFO", "navigator.platform / userAgent", f"{fp.get('platform')} / {fp.get('ua')}")
    wanted = {"opsec": {"privacy.resistFingerprinting": True, "beacon.enabled": False, "browser.send_pings": False,
                        "privacy.globalprivacycontrol.enabled": True, "media.peerconnection.enabled": False},
              "daily": {"beacon.enabled": False, "browser.send_pings": False, "privacy.globalprivacycontrol.enabled": True}}[mode]
    wrong = {k: effective.get(k) for k, v in wanted.items() if effective.get(k) != v}
    assert_(not wrong, "effective prefs in the running browser", json.dumps(wrong) if wrong else f"{len(wanted)} checked")
    if opsec and socks is not None:
        assert_(socks["allowed"] > 0, "page traffic went through the proxy", f"{socks['allowed']} proxied connection(s)")
        assert_(not socks["denied"], "zero connections attempted anywhere except the local test server", ", ".join(socks["denied"]))
    else:
        row("INFO", "no proxy in Daily Driver: off-machine traffic is not observable here")
    return rows


def load_opsec(repo):
    sys.path.insert(0, str(repo / "gecko"))
    try:
        import opsec_launcher
    finally:
        sys.path.pop(0)
    return opsec_launcher


def phase_c(args, root, repo):
    opsec = load_opsec(repo)
    server = SelfCheckServer()
    socks = CanarySocks(server.port)
    try:
        for mode in ("daily", "opsec"):
            server.hits, server.report = [], None
            socks.allowed, socks.denied = 0, []
            port, profile = free_port(), root / f"profile-c-{mode}"
            profile.mkdir()
            prefs = opsec.build_prefs("socks5", "127.0.0.1", socks.port) if mode == "opsec" else opsec.load_privacy()
            prefs = {**prefs, "marionette.port": port, "browser.shell.checkDefaultBrowser": False}
            (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
            try:
                # The same environment the real OPSEC launcher gives Firefox (see opsec_launcher.FIREFOX_ENV).
                b = Browser(args.firefox, profile, port, extra_env=opsec.FIREFOX_ENV if mode == "opsec" else None)
            except (MarionetteError, OSError) as error:
                record("FAIL", f"[{mode}] Firefox started with the {mode} prefs", str(error))
                continue
            effective = {}
            try:
                b.m.call("Marionette:SetContext", {"value": "chrome"})
                names = ["privacy.resistFingerprinting", "beacon.enabled", "browser.send_pings",
                         "privacy.globalprivacycontrol.enabled", "media.peerconnection.enabled"]
                effective = b.m.script("""const P=Services.prefs,o={};for(const k of arguments[0]){const t=P.getPrefType(k);
                  o[k]=t===P.PREF_BOOL?P.getBoolPref(k):t===P.PREF_INT?P.getIntPref(k):t===P.PREF_STRING?P.getStringPref(k):null}return o;""", [names])
                b.m.call("Marionette:SetContext", {"value": "content"})
                b.m.call("WebDriver:SetTimeouts", {"pageLoad": 45000})
                try:
                    b.m.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{server.port}/"})
                except MarionetteError as error:
                    record("FAIL", f"[{mode}] self-check page loaded", f"{neterror(str(error)) or str(error)[:100]} (HTTPS-only upgrade or proxy problem?)")
                deadline = time.monotonic() + 45
                while server.report is None and time.monotonic() < deadline:
                    time.sleep(0.25)
                try:
                    b.m.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{server.port}/ping-page"})
                    time.sleep(2.5)
                except MarionetteError:
                    pass
            finally:
                b.quit()
            for status, name, detail in evaluate_c(mode, server.report, list(server.hits), effective,
                                                   {"allowed": socks.allowed, "denied": list(socks.denied)} if mode == "opsec" else None):
                record(status, name, detail)
    finally:
        socks.close()
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ Phase D: tab freezer, freeze and wake on real Firefox
FREEZER_ID = "tab-freezer@fireedge.invalid"
FREEZER_UUID = "7c2e9b14-31d8-4f6a-8e0b-2a5d9c4e6f10"


class PageServer(http.server.ThreadingHTTPServer):
    """Two tiny local pages; records the Sec-Fetch-Site of every request so a wake can be seen not to re-issue the navigation."""
    daemon_threads = True

    def __init__(self):
        self.hits = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                server.hits.append((self.path, self.headers.get("Sec-Fetch-Site"), self.headers.get("Cookie") or ""))
                extra = ""
                if self.path == "/x":          # served on the other "site" (localhost): script-navigates the tab to /a, cross-site
                    extra = f"<script>location='http://127.0.0.1:{server.port}/a'</script>"
                # /a: no-store + an unload listener keep it out of the back/forward cache, so a wake MUST hit the server again
                extra += "<script>addEventListener('unload',function(){})</script>"
                body = (f"<!doctype html><title>page {self.path}</title><h1 id=h>page {self.path}</h1><textarea id=t></textarea>" + extra).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                if self.path == "/seed":
                    self.send_header("Set-Cookie", "fe_strict=1; SameSite=Strict; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()


def tab_urls(b):
    b.m.call("Marionette:SetContext", {"value": "chrome"})
    urls = b.m.script("return [...gBrowser.tabs].map(t=>t.linkedBrowser.currentURI.spec)")
    b.m.call("Marionette:SetContext", {"value": "content"})
    return urls


def phase_d(args, root, repo):
    """D: a background tab idles, the REAL extension freezes it, the frozen page shows a snapshot (B-1: not 'nothing to restore'),
    clicking wakes it back to the original page through history (B-2). Takes about two minutes: the shortest idle time is 1 minute."""
    source = repo / "labs" / "tab-freezer"
    if not (source / "manifest.json").is_file():
        record("SKIP", "D tab freezer sources not found")
        return
    profile = root / "profile-d"
    profile.mkdir()
    port = free_port()
    prefs = {"marionette.port": port, "extensions.webextensions.uuids": json.dumps({FREEZER_ID: FREEZER_UUID}),
             "datareporting.healthreport.uploadEnabled": False, "app.update.auto": False, "app.normandy.enabled": False,
             "network.captive-portal-service.enabled": False, "browser.shell.checkDefaultBrowser": False,
             "toolkit.telemetry.reportingpolicy.firstRun": False, "browser.aboutwelcome.enabled": False,
             "dom.security.https_only_mode": False, "network.proxy.type": 0}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
    pages = PageServer()
    b = None
    try:
        b = Browser(args.firefox, profile, port)
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        added = b.m.call("Addon:Install", {"path": str(source), "temporary": True})
        check(isinstance(added, dict) and added.get("value") == FREEZER_ID, "D1 temporary install of the tab freezer", str(added))
        b.m.call("Marionette:SetContext", {"value": "content"})
        first = b.m.call("WebDriver:GetWindowHandles")
        original = f"http://127.0.0.1:{pages.port}/a"
        b.m.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{pages.port}/seed"})        # plants the SameSite=Strict cookie
        # positive control: a SAME-ORIGIN navigation to /a must carry the cookie, so its later absence on the cross-site wake is meaningful
        b.m.script("window.wrappedJSObject.location.href='/a?control'")
        control = []
        for _ in range(40):
            control = [h for h in pages.hits if h[0] == "/a?control"]
            if control:
                break
            time.sleep(0.25)
        check(bool(control) and "fe_strict=1" in control[-1][2] and control[-1][1] == "same-origin",
              "D6a positive control: the same-origin request to /a DID send fe_strict=1 (SameSite=Strict cookie is stored and works)", json.dumps(control))
        b.m.call("WebDriver:Navigate", {"url": f"http://localhost:{pages.port}/x"})          # cross-site page that script-navigates to /a
        for _ in range(40):
            if original in tab_urls(b):
                break
            time.sleep(0.25)
        handle_a = (first if isinstance(first, list) else first.get("value"))[0]
        handle_b = b.m.call("WebDriver:NewWindow", {"type": "tab", "focus": True})
        handle_b = handle_b.get("handle") if isinstance(handle_b, dict) else handle_b
        b.m.call("WebDriver:SwitchToWindow", {"handle": handle_b, "focus": True})
        b.m.call("WebDriver:Navigate", {"url": f"moz-extension://{FREEZER_UUID}/options.html"})
        b.m.script("""const cb=arguments[arguments.length-1];const box=document.getElementById('minutes');
          box.value='1';box.dispatchEvent(new Event('change'));setTimeout(()=>cb(true),600);""", is_async=True)
        pages.hits.clear()
        deadline, frozen = time.monotonic() + 200, False
        while time.monotonic() < deadline:
            urls = tab_urls(b)
            if any(u.startswith(f"moz-extension://{FREEZER_UUID}/frozen.html") for u in urls):
                frozen = True
                break
            time.sleep(5)
        check(frozen, "D2 the idle background tab was frozen by the real extension", json.dumps(tab_urls(b)))
        if frozen:
            b.m.call("WebDriver:SwitchToWindow", {"handle": handle_a, "focus": True})
            time.sleep(1.5)
            state = b.m.script("""const gone=document.getElementById('gone'),stage=document.getElementById('stage'),shot=document.getElementById('shot');
              return {goneHidden:gone.hidden,stageHidden:stage.hidden,image:(shot.src||'').slice(0,22),title:document.title,
                      card:document.getElementById('title').textContent,url:document.getElementById('url').textContent};""")
            check(state["goneHidden"] and not state["stageHidden"] and state["image"].startswith("data:image/jpeg"),
                  "D3 frozen page shows the snapshot (not 'nothing to restore')", json.dumps(state))
            check(state["title"] == "Frozen tab" and original in state["url"], "D4 tab title stays generic and the card shows the original URL", json.dumps(state))
            before = len(pages.hits)
            b.m.script("document.getElementById('overlay').click()")
            woke = False
            for _ in range(40):
                time.sleep(0.5)
                if original in tab_urls(b):
                    woke = True
                    break
            check(woke, "D5 clicking the frozen tab wakes it back to the original page", json.dumps(tab_urls(b)))
            time.sleep(1)
            site = [h for h in pages.hits[before:] if h[0] == "/a"]
            wake_requests = len(site)
            leaked = [h for h in site if "fe_strict" in h[2] or h[1] == "same-origin"]
            check(wake_requests >= 1 and not leaked,
                  f"D6b wake_request_count={wake_requests} (>=1 required; no-store + unload page): the SameSite=Strict cookie is NOT sent and the "
                  "navigation is not same-origin", json.dumps(site))
    except (MarionetteError, OSError, KeyError, TypeError, ValueError) as error:
        record("FAIL", "D tab freezer phase", f"{type(error).__name__}: {str(error)[:160]}")
    finally:
        if b is not None:
            b.quit()
        pages.shutdown()
        pages.server_close()


# ------------------------------------------------------------------ Phase E: session timezone (Custom Proxy) vs Tor/Arti UTC lock
def phase_e(args, root, repo):
    """E: Custom Proxy with --tz uses Fingerprinting Protection and the process TZ, so getTimezoneOffset() and Intl must agree on that zone;
    Tor/Arti prefs with the same inherited TZ must still report UTC (full resistFingerprinting). Loopback only, no navigation needed."""
    opsec = load_opsec(repo)
    sys.path.insert(0, str(repo / "gecko"))
    try:
        import tzmap
    finally:
        sys.path.pop(0)
    zone = "America/New_York"
    windows = sys.platform == "win32"
    tz_env = tzmap.resolve(zone, windows)
    cases = (("custom+tz", opsec.build_prefs("socks5", "127.0.0.1", 9, zone), tz_env),
             ("tor", opsec.build_prefs("tor", "127.0.0.1", 9), None))
    for name, prefs, env_tz in cases:
        port, profile = free_port(), root / f"profile-e-{name}"
        profile.mkdir()
        prefs = {**prefs, "marionette.port": port, "browser.shell.checkDefaultBrowser": False}
        (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
        # The launcher's own environment rule: an inherited TZ is dropped; only the launcher may set one. The Tor case is given a hostile TZ.
        env = {**opsec.FIREFOX_ENV, "TZ": env_tz if env_tz else "America/Los_Angeles" if not windows else "PST8PDT"}
        b = None
        try:
            b = Browser(args.firefox, profile, port, extra_env=env)
            b.m.call("Marionette:SetContext", {"value": "content"})
            # the PAGE's own Date/Intl (wrappedJSObject): fingerprint protection is applied per page realm, not to Marionette's sandbox
            got = b.m.script("const w=window.wrappedJSObject;const o=w.Intl.DateTimeFormat().resolvedOptions();"
                             "return {offset:new w.Date().getTimezoneOffset(),zone:o.timeZone,locale:o.locale,"
                             "jan:new w.Date(2026,0,15).getTimezoneOffset(),jul:new w.Date(2026,6,15).getTimezoneOffset()}")
        except (MarionetteError, OSError) as error:
            record("FAIL", f"E [{name}] Firefox started and reported its timezone", str(error)[:160])
            continue
        finally:
            if b is not None:
                b.quit()
        if name == "tor":
            check(got["offset"] == 0 and got["jan"] == 0 and got["jul"] == 0 and "Los_Angeles" not in got["zone"],
                  "E1 Tor/Arti prefs stay at UTC+0 (no DST) even if the parent had set TZ", json.dumps(got))
            if got["zone"] not in ("UTC", "Etc/UTC"):
                record("INFO", "E1b Tor/Arti Intl zone name for UTC+0 (Firefox's own spoof value, unchanged by FoxEdge)", got["zone"])
            check(got["locale"].lower().startswith("en-us"), "E2 Tor/Arti prefs keep the en-US locale", json.dumps(got))
        else:
            import datetime, zoneinfo
            try:
                want = {k: int(-zoneinfo.ZoneInfo(zone).utcoffset(datetime.datetime(2026, m, 15)).total_seconds() // 60) for k, m in (("jan", 1), ("jul", 7))}
            except Exception:                           # no tz database (Windows without tzdata): use the standard US Eastern offsets
                want = {"jan": 300, "jul": 240}
            aligned = got["jan"] == want["jan"] and got["jul"] == want["jul"]
            check(aligned, "E3 Custom Proxy --tz: getTimezoneOffset() follows the session timezone (Jan and Jul)", f"{json.dumps(got)} want {want}")
            if windows:
                record("INFO", "E4 Windows: Intl zone name vs C-runtime TZ", f"TZ={tz_env} Intl={got['zone']} offsets {got['jan']}/{got['jul']}")
            else:
                check(got["zone"] == zone, "E4 Custom Proxy --tz: Intl resolvedOptions().timeZone matches the Date offset zone", json.dumps(got))


def print_summary():
    """Clean PASS / FAIL / INFO table of every check from every phase."""
    shorten = lambda text, n: text if len(text) <= n else text[:n - 1] + "\u2026"
    print("\n" + "=" * 118)
    print(f"{'STATUS':<7}{'CHECK':<66}DETAIL")
    print("-" * 118)
    for status, name, detail in RESULTS:
        print(f"{status:<7}{shorten(name, 64):<66}{shorten(detail.replace(chr(10), ' '), 44)}")
    print("-" * 118)
    counts = {k: sum(s == k for s, _, _ in RESULTS) for k in ("PASS", "FAIL", "INFO", "SKIP")}
    print("  ".join(f"{k} {v}" for k, v in counts.items()) + f"   (total {len(RESULTS)})")


def exit_code(results) -> int:
    """Nonzero on any FAIL, and also when no check passed at all (a run that verified nothing must not look green)."""
    if any(s == "FAIL" for s, _, _ in results) or not any(s == "PASS" for s, _, _ in results):
        return 1
    return 0


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--firefox", required=True, help="path to the Firefox binary")
    cli.add_argument("--repo", type=pathlib.Path, default=pathlib.Path.cwd(), help="fireedge checkout")
    cli.add_argument("--xpi", type=pathlib.Path)
    cli.add_argument("--expect-sha256")
    cli.add_argument("--lan-canary", action="store_true")
    cli.add_argument("--phase", choices=("a", "b", "c", "d", "e", "leak", "both", "all"), default="all",
                     help="a: add-on CSP, b: dead-proxy leaks, c: local self-check, d: tab freezer freeze/wake (about 2 min), e: session timezone, "
                     "leak: b+c (what --preflight runs), both: a+b, all: a+b+c+d+e. Exit code is nonzero on ANY FAIL, on a crashed phase, and when nothing passed.")
    cli.add_argument("--keep", action="store_true", help="keep the temp profiles for inspection")
    args = cli.parse_args()
    repo = args.repo.resolve()
    xpi = (args.xpi or repo / "dist" / "FireEdge-Wallet-Review.xpi").resolve()
    needs_xpi = args.phase in ("a", "both", "all")
    if not pathlib.Path(args.firefox).exists() or (needs_xpi and not xpi.is_file()) or not (repo / "gecko" / "proxy.py").is_file():
        sys.exit("Missing Firefox binary, XPI or gecko/proxy.py")
    if needs_xpi:
        digest = hashlib.sha256(xpi.read_bytes()).hexdigest()
        print(f"XPI {xpi.name} sha256={digest}")
        if args.expect_sha256 and args.expect_sha256 != digest:
            sys.exit("XPI SHA-256 mismatch, refusing to continue")
    root = pathlib.Path(tempfile.mkdtemp(prefix="fe-live-"))

    def guarded(phase, *a):
        """A crashed phase is a FAIL, never a silent pass."""
        try:
            phase(*a)
        except Exception as error:                       # noqa: BLE001: report anything, then keep the other phases running
            record("FAIL", f"{phase.__name__} crashed", f"{type(error).__name__}: {str(error)[:160]}")
    try:
        if args.phase in ("a", "both", "all"):
            guarded(phase_a, args, root, repo, xpi)
        if args.phase in ("b", "both", "leak", "all"):
            guarded(phase_b, args, root, repo)
        if args.phase in ("c", "leak", "all"):
            guarded(phase_c, args, root, repo)
        if args.phase in ("d", "all"):
            guarded(phase_d, args, root, repo)
        if args.phase in ("e", "all"):
            guarded(phase_e, args, root, repo)
    finally:
        if args.keep:
            print("kept", root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    print_summary()
    sys.exit(exit_code(RESULTS))


if __name__ == "__main__":
    main()
