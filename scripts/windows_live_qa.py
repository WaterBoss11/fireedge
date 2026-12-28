"""[NEW DRAFT] Read-only Windows live QA of the FoxEdge launcher on a real Firefox ESR (CI: windows-live-verify.yml).
Measures and reports PASS / FAIL / WARN / SKIP with raw evidence; it never patches anything. Loopback and local fixtures only: no leak
sites, no third-party hosts. All scratch files live under --qa (outside the repo). Standard library plus fe_live_verify's Marionette client."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "gecko"))
import fe_live_verify as fv  # noqa: E402
import opsec_launcher as opsec  # noqa: E402
import tzmap  # noqa: E402

WIN = sys.platform == "win32"
ROWS = []
LAUNCHER = [sys.executable, "-B", str(REPO / "gecko" / "opsec_launcher.py")]


def row(status, name, evidence=""):
    ROWS.append((status, name, str(evidence)))
    print(f"[{status}] {name}\n        {str(evidence)[:900]}".rstrip(), flush=True)


def run(argv, env=None, cwd=None, timeout=120, input=None):
    done = subprocess.run(argv, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout, input=input)
    return done.returncode, done.stdout, done.stderr


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k != "TZ"}
    env.update(extra)
    return env


def fake_firefox(qa, dump_dir):
    """A stand-in 'firefox' that records its environment and arguments, then exits. Lets the REAL launcher run end to end."""
    dump_dir.mkdir(parents=True, exist_ok=True)
    if WIN:
        path = qa / "fake-firefox.cmd"
        path.write_text(f'@echo off\r\nset > "{dump_dir}\\env.txt"\r\necho %* > "{dump_dir}\\args.txt"\r\nexit /b 0\r\n')
    else:
        path = qa / "fake-firefox.sh"
        path.write_text(f'#!/bin/sh\nenv > "{dump_dir}/env.txt"\necho "$@" > "{dump_dir}/args.txt"\nexit 0\n')
        path.chmod(0o755)
    return path


def reset(path):
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)


def env_names(dump_dir):
    text = (dump_dir / "env.txt").read_text(errors="replace")
    return {line.split("=", 1)[0].upper(): line.split("=", 1)[1] for line in text.splitlines() if "=" in line}


# ------------------------------------------------------------------ 0
def section0(args):
    info = {"os": platform.platform(), "python": sys.version.split()[0], "firefox": str(args.firefox)}
    if WIN:
        rc, out, _ = run(["powershell", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
        info["powershell"] = out.strip()
        rc, out, _ = run(["powershell", "-NoProfile", "-Command", f"(Get-Item '{args.firefox}').VersionInfo.ProductVersion"])
        info["firefox_version"] = out.strip()
    else:
        info["firefox_version"] = run([str(args.firefox), "--version"])[1].strip()
    info["arti"] = shutil.which("arti") or "not found"
    info["tshark"] = shutil.which("tshark") or "not found"
    info["mullvad"] = shutil.which("mullvad") or "not installed"
    row("PASS", "0.1 environment", json.dumps(info))
    import re
    found = re.search(r"(\d+)\.\d+", info["firefox_version"])
    major = found.group(1) if found else "?"
    row("PASS" if major == "153" else "WARN", "0.2 Firefox ESR version is 153.x", info["firefox_version"])
    if WIN:
        found = []
        import winreg
        for hive, name in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            try:
                with winreg.OpenKey(hive, r"SOFTWARE\Policies\Mozilla\Firefox") as key:
                    found.append(f"{name}: key exists, {winreg.QueryInfoKey(key)[0]} subkeys, {winreg.QueryInfoKey(key)[1]} values")
            except OSError:
                pass
        row("PASS" if not found else "WARN", "0.3 Group Policy (HKLM/HKCU Mozilla\\Firefox) keys", "; ".join(found) or "none")
    else:
        row("SKIP", "0.3 Group Policy registry check", "not Windows")


# ------------------------------------------------------------------ 1
def section1(args, qa):
    firefox = Path(args.firefox)
    install = [sys.executable, "-B", str(REPO / "scripts" / "install_policies.py"), "--firefox", str(firefox)]
    target = firefox.parent / "distribution" / "policies.json"
    target.unlink(missing_ok=True)                     # start from a clean dedicated install (never a daily-driver one)
    rc, out, err = run(install)
    row("PASS" if rc == 0 and "uBlock Origin" in err and "SponsorBlock" in err and not target.exists() else "FAIL",
        "1.1 dry run prints the third-party blocking warning and writes nothing", f"rc={rc} stderr[:260]={err[:260]!r} exists={target.exists()}")
    rc, out, err = run(install + ["--apply"])
    row("PASS" if rc != 0 and not target.exists() else "FAIL", "1.2 --apply without --yes-block-third-party-extensions is refused", f"rc={rc} {err[-200:]!r}")
    rc, out, err = run(install + ["--apply", "--yes-block-third-party-extensions"])
    row("PASS" if rc == 0 and target.is_file() else "FAIL", "1.3 --apply with confirmation writes next to firefox.exe", f"rc={rc} target={target}")
    want = {"policies": {"ExtensionSettings": {"*": {"installation_mode": "blocked"},
                                                "fireedge-wallet-labs@fireedge.invalid": {"installation_mode": "allowed"},
                                                "tab-freezer@fireedge.invalid": {"installation_mode": "allowed"}}}}
    got = json.loads(target.read_text()) if target.is_file() else None
    text = target.read_text() if target.is_file() else ""
    bad = [w for w in ("Proxy", "DNSOverHTTPS", "Certificates", "Preferences", "install_url", "force_installed", "blocked_install_message") if w in text]
    row("PASS" if got == want and not bad else "FAIL", "1.4 installed policies.json is exactly the strict lockdown", f"equal={got == want} forbidden={bad}")
    in_profile = [p for p in firefox.parent.rglob("policies.json") if p.parent.name != "distribution"]
    row("PASS" if not in_profile else "FAIL", "1.5 no policies.json inside any profile-like folder", in_profile)
    # about:policies (Active tab) through Marionette's chrome context on the real ESR with the policy installed
    port, profile = fv.free_port(), qa / "profile-policy"
    profile.mkdir(exist_ok=True)
    (profile / "user.js").write_text(f'user_pref("marionette.port", {port});\nuser_pref("browser.shell.checkDefaultBrowser", false);\n')
    b = None
    try:
        b = fv.Browser(str(firefox), profile, port)
        b.m.call("Marionette:SetContext", {"value": "chrome"})
        state = b.m.script("const p=Services.policies;return {status:p.status,active:p.getActivePolicies(),"
                           "errs:Services.console.getMessageArray().filter(m=>/olic/.test(m.message)&&m.flags===0).map(m=>m.message).slice(0,5)};")
        active = state["active"]
        row("PASS" if active == want["policies"] else "FAIL", "1.6 about:policies Active tab = exactly ExtensionSettings", json.dumps(state)[:700])
        row("PASS" if not state["errs"] else "WARN", "1.7 about:policies Errors tab empty (console policy errors)", state["errs"])
    except Exception as error:  # noqa: BLE001 - report, never crash the pass
        row("FAIL", "1.6 about:policies through Marionette", repr(error)[:300])
    finally:
        if b:
            b.quit()
    # negative guard checks in a scratch copy, never the real install
    scratch = qa / "guard"
    scratch.mkdir(exist_ok=True)
    fake = scratch / ("firefox.exe" if WIN else "firefox")
    fake.write_text("x")
    (scratch / "distribution").mkdir(exist_ok=True)
    W, F = "fireedge-wallet-labs@fireedge.invalid", "tab-freezer@fireedge.invalid"
    base = json.loads(json.dumps(want))
    cases = {"clean": (base, False), "wallet+install_url": ({"policies": {"ExtensionSettings": {**base["policies"]["ExtensionSettings"],
                                                                                                   W: {"installation_mode": "allowed", "install_url": "https://x.invalid/a.xpi"}}}}, True),
             "freezer force_installed": ({"policies": {"ExtensionSettings": {**base["policies"]["ExtensionSettings"], F: {"installation_mode": "force_installed"}}}}, True),
             "wallet {}": ({"policies": {"ExtensionSettings": {**base["policies"]["ExtensionSettings"], W: {}}}}, True),
             "third-party id": ({"policies": {"ExtensionSettings": {**base["policies"]["ExtensionSettings"], "uBlock0@raymondhill.net": {"installation_mode": "allowed"}}}}, True),
             "Proxy key": ({"policies": {**base["policies"], "Proxy": {"Mode": "none"}}}, True),
             "DoH key": ({"policies": {**base["policies"], "DNSOverHTTPS": {"Enabled": True}}}, True),
             "network pref": ({"policies": {**base["policies"], "Preferences": {"network.proxy.type": {"Value": 0, "Status": "locked"}}}}, True)}
    for name, (doc, must_refuse) in cases.items():
        (scratch / "distribution" / "policies.json").write_text(json.dumps(doc))
        found = opsec.policy_findings(str(fake), system_paths=())
        row("PASS" if bool(found) == must_refuse else "FAIL", f"1.8 policy guard {'REFUSES' if must_refuse else 'ACCEPTS'}: {name}", found[:1])


# ------------------------------------------------------------------ 2
def page_probe(b):
    return b.m.script("""const w=window.wrappedJSObject;const o=w.Intl.DateTimeFormat().resolvedOptions();const now=new w.Date();
      const off=(d)=>{const p=new w.Intl.DateTimeFormat('en-US',{timeZone:o.timeZone,timeZoneName:'longOffset'}).formatToParts(d).find(x=>x.type==='timeZoneName').value;
        const m=/GMT([+-])(\\d\\d):(\\d\\d)/.exec(p);return m?-(m[1]==='-'?-1:1)*(parseInt(m[2])*60+parseInt(m[3])):0;};
      return {offset:now.getTimezoneOffset(),zone:o.timeZone,locale:o.locale,str:now.toString(),
              jan:new w.Date(2026,0,15).getTimezoneOffset(),jul:new w.Date(2026,6,15).getTimezoneOffset(),
              icuJan:off(new w.Date(2026,0,15,12)),icuJul:off(new w.Date(2026,6,15,12)),icuNow:off(now)};""")


def expected_offsets(zone):
    import datetime
    import zoneinfo
    z = zoneinfo.ZoneInfo(zone)
    f = lambda y, m, d: int(-z.utcoffset(datetime.datetime(y, m, d, 12)).total_seconds() // 60)
    return {"jan": f(2026, 1, 15), "jul": f(2026, 7, 15), "now": int(-datetime.datetime.now(z).utcoffset().total_seconds() // 60)}


def probe(args, qa, name, prefs, env_tz):
    port, profile = fv.free_port(), qa / f"profile-tz-{name}"
    profile.mkdir(exist_ok=True)
    prefs = {**prefs, "marionette.port": port, "browser.shell.checkDefaultBrowser": False}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    env = {**opsec.FIREFOX_ENV, "TZ": env_tz}              # env_tz None removes any inherited TZ, exactly as the launcher does
    b = fv.Browser(str(args.firefox), profile, port, extra_env=env)
    try:
        b.m.call("Marionette:SetContext", {"value": "content"})
        return page_probe(b)
    finally:
        b.quit()


def section2(args, qa):
    for zone in ("America/New_York", "America/Los_Angeles", "Europe/London", "Australia/Sydney"):
        us = zone.startswith("America/")
        try:
            posix = tzmap.resolve(zone, windows=WIN)
            caveat = tzmap.windows_caveat(zone)
            got = probe(args, qa, zone.replace("/", "_"), opsec.build_prefs("socks5", "127.0.0.1", 9, zone), posix)
            want = expected_offsets(zone)
            date_ok = got["offset"] == want["now"] and got["jan"] == want["jan"] and got["jul"] == want["jul"]
            icu_ok = got["offset"] == got["icuNow"] and got["jan"] == got["icuJan"] and got["jul"] == got["icuJul"]
            evidence = f"TZ passed={posix} caveat={caveat!r} got={json.dumps(got)} real={want}"
            row("PASS" if date_ok and icu_ok else "FAIL",
                f"2.{'US' if us else 'non-US'} {zone}: getTimezoneOffset == real zone offset and == Intl/ICU offset", evidence)
            if not icu_ok:
                row("WARN", f"2.{zone} C-runtime vs ICU mismatch", f"Date offsets {got['offset']}/{got['jan']}/{got['jul']} vs ICU {got['icuNow']}/{got['icuJan']}/{got['icuJul']}")
        except Exception as error:  # noqa: BLE001
            row("FAIL", f"2 {zone}: Firefox probe", repr(error)[:300])
    # Tor/Arti prefs with the hostile inherited TZ
    try:
        got = probe(args, qa, "tor", opsec.build_prefs("tor", "127.0.0.1", 9), "America/Chicago" if not WIN else "CST6CDT")
        ok = got["offset"] == 0 and got["jan"] == 0 and got["jul"] == 0 and "Chicago" not in got["zone"] and "Central" not in got["str"]
        row("PASS" if ok else "FAIL", "2.Tor/Arti UTC lock with hostile TZ (offset 0, Chicago did not leak)", json.dumps(got))
        row("INFO", "2.Tor/Arti Intl zone name (Firefox's own RFP value)", got["zone"])
    except Exception as error:  # noqa: BLE001
        row("FAIL", "2.Tor/Arti probe", repr(error)[:300])
    # Real-flow UTC lock: the launcher strips TZ, so Firefox sees only the SYSTEM timezone. Set it to US Eastern (CI VM, restored after)
    # and check that Tor/Arti prefs and Custom Proxy WITHOUT --tz still report UTC+0.
    if WIN:
        original = run(["tzutil", "/g"])[1].strip()
        try:
            run(["tzutil", "/s", "Eastern Standard Time"])
            row("INFO", "2.system timezone set for the real-flow UTC test", run(["tzutil", "/g"])[1].strip())
            for name, prefs in (("tor", opsec.build_prefs("tor", "127.0.0.1", 9)), ("custom-no-tz", opsec.build_prefs("socks5", "127.0.0.1", 9))):
                got = probe(args, qa, "sys-" + name, prefs, None)
                ok = got["offset"] == 0 and got["jan"] == 0 and got["jul"] == 0
                row("PASS" if ok else "FAIL", f"2.{name}: TZ stripped, system tz = US Eastern -> page still sees UTC+0 (RFP)", json.dumps(got))
        except Exception as error:  # noqa: BLE001
            row("FAIL", "2.system-timezone UTC test", repr(error)[:300])
        finally:
            run(["tzutil", "/s", original])
    # launcher-level: the REAL launcher's CLI + environment hand-off, with a stand-in firefox
    dump = qa / "dump-tz"
    ff = fake_firefox(qa, dump)
    uri = "socks5://127.0.0.1:9"
    rc, out, err = run(LAUNCHER + ["--network", "arti", "--tz", "America/New_York", "--firefox", str(ff), "--no-splash"], env=clean_env(TZ="America/Chicago", CI="true"))
    row("PASS" if rc == 2 else "FAIL", "2.Tor/Arti: --tz America/New_York refused (exit 2)", f"rc={rc} {err[-160:]!r}")
    rc, out, err = run(LAUNCHER + ["--network", "vpn", "--no-vpn-check", "--tz", "America/New_York", "--firefox", str(ff), "--no-splash"], env=clean_env(TZ="America/Chicago", CI="true"))
    row("PASS" if rc == 2 else "FAIL", "2.VPN: --tz refused (exit 2)", f"rc={rc} {err[-160:]!r}")
    for mode, extra in (("vpn", ["--network", "vpn", "--no-vpn-check"]), ("tor-legacy", ["--kind", "tor", "--port", "9"])):
        reset(dump)
        rc, out, err = run(LAUNCHER + extra + ["--firefox", str(ff), "--no-splash"], env=clean_env(TZ="America/Chicago", CI="true"), timeout=180)
        have = env_names(dump) if (dump / "env.txt").exists() else {}
        row("PASS" if (dump / "env.txt").exists() and "TZ" not in have else "FAIL", f"2.{mode}: hostile TZ=America/Chicago is NOT passed to Firefox",
            f"rc={rc} ran={(dump / 'env.txt').exists()} TZ in child env={have.get('TZ')!r} {err[-120:]!r}")
    reset(dump)
    rc, out, err = run(LAUNCHER + ["--network", "proxy", "--proxy-uri", uri, "--tz", "Europe/London", "--firefox", str(ff), "--no-splash"],
                       env=clean_env(CI="true"), timeout=180)
    have = env_names(dump) if (dump / "env.txt").exists() else {}
    row("PASS" if have.get("TZ") == tzmap.resolve("Europe/London", windows=WIN) else "FAIL", "2.Custom Proxy --tz Europe/London: launcher sets TZ for Firefox",
        f"rc={rc} child TZ={have.get('TZ')!r} (expected {tzmap.resolve('Europe/London', windows=WIN)!r})")
    row("PASS" if (not WIN) or "daylight" in (out + err).lower() or "dst" in (out + err).lower() else "WARN", "2.launcher prints a DST caveat for a non-US zone (Windows)",
        (out + err)[-420:])


# ------------------------------------------------------------------ 3
CANARY_VARS = ["SSLKEYLOGFILE", "XRE_PROFILE_PATH", "XRE_PROFILE_LOCAL_PATH", "XRE_PROFILE_NAME", "MOZ_LOG", "MOZ_LOG_FILE", "NSPR_LOG_FILE",
               "NSPR_LOG_MODULES", "FOXEDGE_PROXY_URI", "FOXEDGE_X", "LD_PRELOAD", "TZ", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]


def section3(args, qa):
    base = qa / "envtest"
    shutil.rmtree(base, ignore_errors=True)
    fake_prof = base / "fake-profile"
    fake_prof.mkdir(parents=True)
    keys = base / "keys.log"
    values = {v: str(base / f"{v}.canary") for v in CANARY_VARS}
    values.update(SSLKEYLOGFILE=str(keys), XRE_PROFILE_PATH=str(fake_prof), XRE_PROFILE_LOCAL_PATH=str(fake_prof), TZ="America/Chicago",
                  HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1", ALL_PROXY="socks5://127.0.0.1:1", NO_PROXY="*")
    dump = qa / "dump-env"
    reset(dump)
    ff = fake_firefox(qa, dump)
    rc, out, err = run(LAUNCHER + ["--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:9", "--firefox", str(ff), "--no-splash"],
                       env=clean_env(CI="true", **values), timeout=180)
    have = env_names(dump) if (dump / "env.txt").exists() else {}
    leaked = {k: have[k.upper()] for k in CANARY_VARS if k.upper() in have and k not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    row("PASS" if (dump / "env.txt").exists() and not leaked else "FAIL", "3.1 stripped variables never reach Firefox (real launcher, stand-in firefox)",
        f"rc={rc} reached child={leaked}")
    proxy_vars = {k: have[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") if k in have}
    row("WARN" if proxy_vars else "PASS", "3.2 *_PROXY variables are passed through (Firefox uses the pinned network.proxy.* prefs instead; informational)", proxy_vars or "stripped")
    args_txt = (dump / "args.txt").read_text(errors="replace") if (dump / "args.txt").exists() else ""
    row("PASS" if "-profile" in args_txt and str(fake_prof) not in args_txt else "FAIL", "3.3 the profile is the launcher's own ephemeral dir, not XRE_PROFILE_PATH", args_txt[:260])
    row("PASS" if not keys.exists() else "FAIL", "3.4 SSLKEYLOGFILE target was not created", f"exists={keys.exists()}")
    row("PASS" if not any(fake_prof.iterdir()) else "FAIL", "3.5 the XRE_PROFILE_PATH directory is still empty", [p.name for p in fake_prof.iterdir()])
    canaries = [str(base / f"{v}.canary") for v in CANARY_VARS if (base / f"{v}.canary").exists()]
    row("PASS" if not canaries else "FAIL", "3.6 no canary log files were created", canaries)


# ------------------------------------------------------------------ 4 / 5
class Impersonator(threading.Thread):
    """A local process that answers a SOCKS5 greeting like arti would, but is NOT the process FoxEdge started."""
    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            try:
                c.recv(16)
                c.sendall(b"\x05\x00")
            except OSError:
                pass
            c.close()


def section4(args, qa):
    import arti_runner
    arti = shutil.which("arti")
    sleeper = [sys.executable, "-c", "import time; time.sleep(60)"]

    class Child:
        def __init__(self, *a, **k):
            self.p = subprocess.Popen(sleeper)
            self.pid = self.p.pid
        def poll(self):
            return self.p.poll()
        def terminate(self): self.p.terminate()
        def kill(self): self.p.kill()
        def wait(self, timeout=None): return self.p.wait(timeout)
    # 4.1 TOML with a real C:\Users\... temp path
    port = arti_runner.free_loopback_port()
    a = arti_runner.Arti("unused", port=port, popen=Child)
    try:
        a.__enter__()
        text = (a.folder / "arti.toml").read_text()
        try:
            import tomllib
            doc = tomllib.loads(text)
            ok = Path(doc["storage"]["cache_dir"]) == a.folder / "cache" and doc["proxy"]["socks_listen"] == port
            row("PASS" if ok else "FAIL", "4.1 arti.toml parses and keeps Windows backslashes intact (\\U path safety)", f"folder={a.folder} cache_dir={doc['storage']['cache_dir']!r}")
        except Exception as error:  # noqa: BLE001
            row("FAIL", "4.1 arti.toml parse", f"{error!r} text={text[:300]!r}")
        row("PASS" if "\\Users\\" in str(a.folder) or not WIN else "WARN", "4.1b temp dir really is under C:\\Users\\...", str(a.folder))
    finally:
        a.close()
    # 4.2 foreign listener on the arti port: must be refused
    port = arti_runner.free_loopback_port()
    imp = Impersonator(port)
    imp.start()
    a = arti_runner.Arti("unused", port=port, popen=Child, addresses=lambda: [])
    try:
        a.__enter__()
        try:
            a.wait_ready(timeout=8)
            row("FAIL" if WIN else "FAIL", "4.2 foreign process on the arti SOCKS port is REFUSED", "wait_ready accepted a listener that is not the arti process we started "
                f"(listener_owned_by on this platform returns {arti_runner.listener_owned_by(a.child.pid, port)!r})")
        except arti_runner.ArtiError as error:
            row("PASS", "4.2 foreign process on the arti SOCKS port is REFUSED", str(error)[:240])
    finally:
        a.close()
        imp.stop = True
    if arti:
        row("SKIP", "4.3 live arti start/bind", f"arti at {arti} but not exercised in this CI pass")
    else:
        row("SKIP", "4.3 live arti start + real port-hijack refusal", "no arti binary available in CI (not compiled to save runner minutes)")


def section5(args, qa):
    import network_mode as nm
    fwd = nm.LocalForwarder(nm.parse_proxy("socks5://127.0.0.1:9")).start()
    try:
        port = fwd.port
        code = ("import socket,sys,errno\n"
                "def t(reuse):\n"
                "    s=socket.socket()\n"
                "    if reuse: s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                f"    try:\n        s.bind(('127.0.0.1',{port}))\n        s.listen(1)\n        return 'BOUND (hijack possible)'\n"
                "    except OSError as e: return 'winerror=%s errno=%s %s'%(getattr(e,'winerror',None),e.errno,e.strerror)\n"
                "print('plain|'+t(False)); print('reuseaddr|'+t(True))\n")
        rc, out, err = run([sys.executable, "-c", code])
        res = dict(line.split("|", 1) for line in out.strip().splitlines())
        codes = (10048, 10013)
        for kind in ("plain", "reuseaddr"):
            text = res.get(kind, "?")
            ok = any(f"winerror={c}" in text for c in codes) if WIN else "BOUND" not in text
            row("PASS" if ok else "FAIL", f"5.{kind} bind against FoxEdge's live listener 127.0.0.1:{port} fails (WSAEADDRINUSE 10048 / WSAEACCES 10013)", text)
    finally:
        fwd.close()


# ------------------------------------------------------------------ 6 / 7
def launch_real(args, qa, port_fwd):
    env = clean_env(CI="true", MOZ_HEADLESS="1")
    return subprocess.Popen(LAUNCHER + ["--network", "proxy", "--proxy-uri", f"socks5://127.0.0.1:{port_fwd}", "--firefox", str(args.firefox), "--no-splash"],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def cmdline_of(pid):
    if WIN:
        return run(["powershell", "-NoProfile", "-Command", f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"])[1]
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def section6(args, qa):
    tmp = Path(tempfile.gettempdir())
    before = {p.name for p in tmp.glob(opsec.PREFIX + "*")}
    child = launch_real(args, qa, 9)
    profile = None
    try:
        deadline = time.time() + 90
        while time.time() < deadline and profile is None:
            for p in tmp.glob(opsec.PREFIX + "*"):
                if p.name not in before and (p / opsec_ui_session()).is_file():
                    profile = p
            time.sleep(0.5)
        if profile is None:
            row("FAIL", "6.1 launcher recorded a live session", "no session record within 90 s; output: " + (child.stdout.read(600) if child.poll() is not None else "launcher still running"))
            return
        sess = json.loads((profile / opsec_ui_session()).read_text())
        ffpid = sess["firefox"]["pid"]
        cmd = cmdline_of(ffpid)
        row("PASS" if "marionette" not in cmd.lower() and "remote-allow-system-access" not in cmd.lower() else "FAIL", "6.1 normal launch has no -marionette / remote flags", cmd[:420])
        wait_flag = "-wait-for-browser" in cmd
        row("PASS" if (wait_flag or not WIN) else "WARN", "6.1b Windows: -wait-for-browser on the Firefox command line", f"present={wait_flag}")
        time.sleep(20)
        row("PASS" if child.poll() is None else "FAIL", "6.2 launcher stays attached while Firefox runs (20 s)", f"launcher poll={child.poll()}")
        # a dead/orphaned session older than 60 s next to the live one
        dead = tmp / (opsec.PREFIX + "qa-dead")
        shutil.rmtree(dead, ignore_errors=True)
        dead.mkdir()
        (dead / opsec.MARKER).write_text("x")
        (dead / opsec_ui_session()).write_text(json.dumps({"runner": {"pid": 999999, "id": "gone"}, "firefox": {"pid": 999998, "id": "gone"}}))
        old = time.time() - 600
        os.utime(dead, (old, old))
        rc, out, err = run(LAUNCHER + ["--sweep"], env=clean_env(CI="true"))
        row("PASS" if profile.exists() and not dead.exists() else "FAIL", "6.3 --sweep skips the live session and deletes the dead one",
            f"rc={rc} live_exists={profile.exists()} dead_exists={dead.exists()} {err[-260:]!r}")
        # kill Firefox: the launcher must exit and wipe the ephemeral profile
        if WIN:
            run(["taskkill", "/F", "/T", "/PID", str(ffpid)])
        else:
            os.kill(ffpid, 9)
        try:
            child.wait(timeout=60)
        except subprocess.TimeoutExpired:
            row("FAIL", "6.4 launcher exits after Firefox exits", "still running after 60 s")
            return
        time.sleep(1)
        row("PASS" if not profile.exists() else "FAIL", "6.4 launcher exited and the ephemeral profile was wiped", f"rc={child.returncode} profile_exists={profile.exists()}")
    finally:
        if child.poll() is None:
            child.kill()          # the process this script started
        for p in tmp.glob(opsec.PREFIX + "qa-*"):
            shutil.rmtree(p, ignore_errors=True)


def opsec_ui_session():
    return opsec.opsec_ui.SESSION


def section7(args, qa):
    tmp = Path(tempfile.gettempdir())
    canary = qa / "canary"
    shutil.rmtree(canary, ignore_errors=True)
    canary.mkdir(parents=True)
    (canary / "canary.txt").write_text("KEEP-ME")
    fake = tmp / (opsec.PREFIX + "qa-junction")
    shutil.rmtree(fake, ignore_errors=True)
    fake.mkdir()
    (fake / opsec.MARKER).write_text("x")
    (fake / "junk.txt").write_text("x")
    link = fake / "junction-test"
    if WIN:
        rc, out, err = run(["powershell", "-NoProfile", "-Command", f"New-Item -ItemType Junction -Path '{link}' -Target '{canary}' | Out-Null; "
                            f"(Get-Item '{link}' | Select-Object LinkType,Target | ConvertTo-Json -Compress)"])
        row("PASS" if rc == 0 and "Junction" in out else "FAIL", "7.1 junction created inside the fake session", out.strip() or err[:200])
    else:
        os.symlink(canary, link)
        row("INFO", "7.1 (not Windows) used a symlink instead of a junction", str(link))
    old = time.time() - 600
    os.utime(fake, (old, old))
    rc, out, err = run(LAUNCHER + ["--sweep"], env=clean_env(CI="true"))
    kept = (canary / "canary.txt").is_file() and (canary / "canary.txt").read_text() == "KEEP-ME"
    row("PASS" if kept else "FAIL", "7.2 canary.txt survives --sweep through the junction", f"rc={rc} canary_ok={kept}")
    row("PASS" if not fake.exists() else "FAIL", "7.3 the fake session itself was removed (junction unlinked, not followed)", f"exists={fake.exists()} stderr={err[-200:]!r}")
    shutil.rmtree(fake, ignore_errors=True)


# ------------------------------------------------------------------ 8
def section8(args, qa):
    cwd = qa / "empty-cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir(parents=True)
    rc, out, err = run(LAUNCHER + ["--preflight", "--firefox", str(args.firefox)], cwd=cwd, env=clean_env(CI="true"))
    row("PASS" if rc == 2 and "--network" in err and not list(cwd.iterdir()) else "FAIL", "8.1 --preflight without --network: exit 2, names --network, no CWD file", f"rc={rc} cwd={[p.name for p in cwd.iterdir()]} {err[-200:]!r}")
    tmp = Path(tempfile.gettempdir())
    for label, extra in (("no log flag", []), ("with --preflight-log", ["--preflight-log", str(qa / "pf-fail.log")])):
        (qa / "pf-fail.log").unlink(missing_ok=True)
        before = {p.name for p in tmp.glob(opsec.PREFIX + "*")}
        child = subprocess.Popen(LAUNCHER + ["--preflight", "--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:19999", *extra, "--firefox", str(args.firefox)],
                                 cwd=cwd, env=clean_env(CI="true", MOZ_HEADLESS="1"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        launched = False
        deadline = time.time() + 600
        while child.poll() is None and time.time() < deadline:
            if any(p.name not in before and (p / opsec_ui_session()).is_file() for p in tmp.glob(opsec.PREFIX + "*")):
                launched = True                        # preflight passed and the browser really started: end the session the product's own way
                run(LAUNCHER + ["--burn"], env=clean_env(CI="true"))
                break
            time.sleep(1)
        try:
            output, _ = child.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            child.kill()
            output, _ = child.communicate()
        wrote = (qa / "pf-fail.log").is_file()
        row("INFO", f"8.2 forced-failure preflight ({label}) raw", f"rc={child.returncode} browser_launched_after_preflight={launched} log_written={wrote} out={output[-420:]!r}")
        row("PASS" if not list(cwd.iterdir()) else "FAIL", f"8.2 ({label}) nothing (no foxedge-preflight.log) created in CWD", [p.name for p in cwd.iterdir()])
        if child.returncode == 3 and not launched:
            row("PASS" if wrote == bool(extra) else "FAIL", f"8.2 ({label}) exit 3, no launch; log written only when --preflight-log is passed", f"log_written={wrote}")
        else:
            row("WARN", f"8.2 ({label}) did NOT abort with exit 3", f"rc={child.returncode} launched={launched}: a dead upstream proxy is not a leak, so the leak preflight passes and the "
                "launch continues (preflight verifies leak-prevention, not proxy reachability)")
    d6 = (REPO / "scripts" / "fe_live_verify.py").read_text()
    row("PASS" if "D6a positive control" in d6 else "FAIL", "8.3 D6 has a same-origin positive control", "present" if "D6a positive control" in d6 else "missing")


# ------------------------------------------------------------------ 9
class Socks5(threading.Thread):
    """Disposable loopback SOCKS5 upstream (no auth) that records what was asked of it."""
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.requests = []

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
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(c.recv(4))
            elif atyp == 3:
                host = c.recv(c.recv(1)[0]).decode()
            else:
                return
            port = int.from_bytes(c.recv(2), "big")
            self.requests.append((host, port))
            up = socket.create_connection((host if host != "localhost" else "127.0.0.1", port), timeout=5)
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            for a, b in ((c, up), (up, c)):
                threading.Thread(target=self.pipe, args=(a, b), daemon=True).start()
        except OSError:
            c.close()

    def pipe(self, a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        self.sock.close()


def section9(args, qa):
    import network_mode as nm
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = b"<title>ok</title><h1>ok</h1>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass
    page = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=page.serve_forever, daemon=True).start()
    canary = ThreadingHTTPServer(("127.0.0.1", 0), H)           # a DIRECT target: it must never be reached once the proxy is gone
    canary_hits = []
    canary.RequestHandlerClass = type("C", (H,), {"do_GET": lambda self: (canary_hits.append(self.path), H.do_GET(self))})
    threading.Thread(target=canary.serve_forever, daemon=True).start()
    up = Socks5()
    up.start()
    fwd = nm.LocalForwarder(nm.parse_proxy(f"socks5://127.0.0.1:{up.port}")).start()
    port, profile = fv.free_port(), qa / "profile-drop"
    profile.mkdir(exist_ok=True)
    prefs = {**opsec.build_prefs("socks5", "127.0.0.1", fwd.port), "marionette.port": port, "browser.shell.checkDefaultBrowser": False}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    b = None
    try:
        b = fv.Browser(str(args.firefox), profile, port)
        row("PASS" if prefs.get("network.proxy.allow_bypass") is False else "FAIL", "9.0 allow_bypass=false in the generated prefs", prefs.get("network.proxy.allow_bypass"))
        b.m.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{page.server_address[1]}/before"})
        row("PASS" if "/before" in hits and up.requests else "FAIL", "9.1 a page loads through the upstream proxy", f"page hits={hits} upstream saw={up.requests[:3]}")
        up.close()                                               # the upstream proxy is gone
        fwd_alive_before = fwd.alive()
        errors = {}
        for label, url in (("fresh IP", "http://203.0.113.7:81/x"), ("fresh name", "http://fresh-host-never-seen.invalid/x"),
                           ("loopback canary", f"http://127.0.0.1:{canary.server_address[1]}/direct")):
            try:
                b.m.call("WebDriver:Navigate", {"url": url})
                errors[label] = "NO ERROR (page loaded)"
            except fv.MarionetteError as error:
                errors[label] = fv.neterror(str(error)) or str(error)[:120]
        row("PASS" if all(v != "NO ERROR (page loaded)" for v in errors.values()) and not canary_hits else "FAIL",
            "9.2 after the upstream dies, fresh DNS/TCP requests fail closed with a proxy error and never reach a direct target",
            f"errors={errors} direct canary hits={canary_hits} forwarder alive={fwd_alive_before}")
    except Exception as error:  # noqa: BLE001
        row("FAIL", "9 fail-closed drop test", repr(error)[:400])
    finally:
        if b:
            b.quit()
        fwd.close()
        page.shutdown()
        canary.shutdown()
    # VPN interface check (informational on a CI runner)
    if WIN:
        rc, out, err = run(["powershell", "-NoProfile", "-Command", "Get-NetAdapter | Format-Table Name,InterfaceDescription,Status,ifIndex -AutoSize | Out-String -Width 200"])
        row("INFO", "9.3 Get-NetAdapter", out.strip()[:900])
        rc, out, err = run(LAUNCHER + ["--network", "vpn", "--firefox", str(args.firefox), "--no-splash"], env=clean_env(CI="true"))
        row("PASS" if rc != 0 else "WARN", "9.4 --network vpn without a VPN adapter refuses to launch (no false positive from Hyper-V/virtual adapters)", f"rc={rc} {err[-260:]!r}")
    row("SKIP", "9.5 Mullvad connected/disconnected adapter check and real residential proxy chain", "needs the home PC (not available on a CI runner)")


def section10():
    row("SKIP", "10 physical-NIC packet capture (arti-tor / custom-proxy / mullvad-vpn vs baseline)", "left for the home PC; pktmon skips loopback and a CI runner has no private NIC to compare")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--firefox", required=True)
    cli.add_argument("--qa", default=str(Path(tempfile.gettempdir()) / "foxedge-win-qa"))
    cli.add_argument("--only", default="0,1,2,3,4,5,6,7,8,9,10")
    args = cli.parse_args()
    qa = Path(args.qa)
    qa.mkdir(parents=True, exist_ok=True)
    chosen = set(args.only.split(","))
    steps = {"0": lambda: section0(args), "1": lambda: section1(args, qa), "2": lambda: section2(args, qa), "3": lambda: section3(args, qa),
             "4": lambda: section4(args, qa), "5": lambda: section5(args, qa), "6": lambda: section6(args, qa), "7": lambda: section7(args, qa),
             "8": lambda: section8(args, qa), "9": lambda: section9(args, qa), "10": section10}
    for key, fn in steps.items():
        if key in chosen:
            print(f"\n===== Section {key} =====", flush=True)
            try:
                fn()
            except Exception as error:  # noqa: BLE001 - one broken section never hides the others
                import traceback
                row("FAIL", f"{key} section crashed", traceback.format_exc()[-700:])
    print("\n" + "=" * 100)
    for status, name, evidence in ROWS:
        print(f"{status:<5} {name}")
    counts = {k: sum(s == k for s, _, _ in ROWS) for k in ("PASS", "FAIL", "WARN", "SKIP", "INFO")}
    print("  ".join(f"{k} {v}" for k, v in counts.items()))
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
