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


for _stream in (sys.stdout, sys.stderr):                 # evidence may contain any character; never die on the Windows code page
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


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
      const win=new w.Date('2026-12-28T12:00:00Z'),sum=new w.Date('2026-07-01T12:00:00Z');
      return {offset:now.getTimezoneOffset(),zone:o.timeZone,locale:o.locale,str:now.toString(),
              winter:win.getTimezoneOffset(),summer:sum.getTimezoneOffset(),icuWinter:off(win),icuSummer:off(sum),
              jan:new w.Date(2026,0,15).getTimezoneOffset(),jul:new w.Date(2026,6,15).getTimezoneOffset()};""")


def expected_offsets(zone):
    import datetime
    import zoneinfo
    z = zoneinfo.ZoneInfo(zone)
    at = lambda iso: int(-datetime.datetime.fromisoformat(iso).replace(tzinfo=datetime.timezone.utc).astimezone(z).utcoffset().total_seconds() // 60)
    return {"winter": at("2026-12-28T12:00:00"), "summer": at("2026-07-01T12:00:00")}


def probe(args, qa, name, prefs, env_tz):
    port, profile = fv.free_port(), qa / f"profile-tz-{name}"
    profile.mkdir(exist_ok=True)
    prefs = {**prefs, "marionette.port": port, "browser.shell.checkDefaultBrowser": False}
    (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
    env = {**opsec.FIREFOX_ENV, "TZ": env_tz}              # env_tz None removes any inherited TZ, exactly as the launcher does
    b = fv.Browser(str(args.firefox), profile, port, extra_env=env)
    try:
        b.m.call("Marionette:SetContext", {"value": "content"})
        return page_probe(b)
    finally:
        b.quit()


SUPPORTED_ZONES = ("America/New_York", "America/Los_Angeles", "America/Chicago", "America/Denver")
REFUSED_ZONES = ("Europe/London", "Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane", "Australia/Perth", "America/Anchorage",
                 "Pacific/Auckland", "Africa/Johannesburg", "Europe/Paris", "Asia/Tokyo")
CANDIDATES = (("MST7", "America/Phoenix"), ("JST-9", "Asia/Tokyo"), ("IST-5:30", "Asia/Kolkata"), ("HST10", "Pacific/Honolulu"), ("UTC0", "UTC"),
              ("GMT0BST", "Europe/London"), ("CET-1CEST", "Europe/Paris"), ("AEST-10AEDT", "Australia/Sydney"), ("AKST9AKDT", "America/Anchorage"))


class _Fixture:
    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        outer = self
        self.hits = 0

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits += 1
                body = b"<!doctype html><meta charset=utf-8><title>rfp</title><h1>rfp</h1>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _loopback_fixture():
    return _Fixture()


def hostile_diagnosis(args, qa, repeats=5):
    """Tor/Arti prefs with a hostile TZ forced into Firefox's environment (the launcher never does this; it strips TZ). Repeated, and
    measured on BOTH the initial about:blank document and a freshly navigated page, with the live RFP pref printed each time."""
    hostile = "CST6CDT" if WIN else "America/Chicago"
    results = []
    fixture = _loopback_fixture()           # a tiny local HTTP page: replaces the `data:` navigation that hung Marionette for 121 s on windows-latest
    for i in range(repeats):
        port, profile = fv.free_port(), qa / f"profile-hostile-{i}"
        shutil.rmtree(profile, ignore_errors=True)
        profile.mkdir()
        prefs = {**opsec.build_prefs("tor", "127.0.0.1", 9), "marionette.port": port, "browser.shell.checkDefaultBrowser": False,
                 # TEST-ONLY: the real profile sends even loopback through the proxy (no_proxies_on "", hijacking allowed), which is why the page
                 # fixture was unreachable. Exempt ONLY this fixture's 127.0.0.1 so a navigation can happen; RFP/FPP/TZ prefs are untouched.
                 "network.proxy.no_proxies_on": "127.0.0.1", "network.proxy.allow_hijacking_localhost": False}
        (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()), encoding="utf-8")
        b = None
        step, started = "start Firefox", time.time()
        try:
            b = fv.Browser(str(args.firefox), profile, port, extra_env={**opsec.FIREFOX_ENV, "TZ": hostile})
            step = "read prefs (chrome)"
            b.m.call("Marionette:SetContext", {"value": "chrome"})
            pref = b.m.script("return {rfp:Services.prefs.getBoolPref('privacy.resistFingerprinting'),fpp:Services.prefs.getBoolPref('privacy.fingerprintingProtection'),"
                              "tz:Services.appinfo.OS+' '+(Services.env.get('TZ')||'')};")
            step = "probe about:blank"
            b.m.call("Marionette:SetContext", {"value": "content"})
            blank = page_probe(b)
            step = "navigate to the loopback fixture page"
            b.m.call("Marionette:SetContext", {"value": "content"})
            b.m.call("WebDriver:SetTimeouts", {"pageLoad": 20000, "script": 20000})            # short and explicit: a hang fails in 20 s, not 121 s
            try:
                b.m.call("WebDriver:Navigate", {"url": fixture.url})
            except fv.MarionetteError as error:
                # Marionette sometimes never reports `load` on windows-latest even though the page was served. Accept ONLY if the fixture really
                # served it AND the browser is on that URL; the probe below then measures the navigated document exactly as before.
                where = b.m.script("return location.href + ' ' + document.readyState;")
                if not (fixture.hits >= 1 and str(where).startswith(fixture.url)):
                    raise
                row("INFO", f"2.hostile TZ run {i + 1}: Marionette load event timed out but the fixture page is displayed", f"{where}; {str(error)[:80]}")
            step = "probe navigated page"
            navigated = page_probe(b)
        except Exception as error:  # noqa: BLE001
            row("FAIL", f"2.hostile TZ run {i + 1}: Firefox probe failed at step '{step}' after {time.time() - started:.0f}s", repr(error)[:300])
            if b is not None:
                try:
                    code = b.proc.poll()
                    print(f"      firefox exit code: {code}; fixture served {fixture.hits} request(s); profile {profile}", flush=True)
                except Exception:  # noqa: BLE001
                    pass
            continue
        finally:
            if b:
                b.quit()
        leak = lambda r: r["offset"] != 0 or "Chicago" in r["zone"] or "Central" in r["str"]
        results.append((leak(blank), leak(navigated)))
        row("INFO", f"2.hostile TZ run {i + 1}: pref={json.dumps(pref)}",
            f"about:blank -> offset {blank['offset']} zone {blank['zone']} '{blank['str']}' | navigated page -> offset {navigated['offset']} zone {navigated['zone']} '{navigated['str']}'")
    fixture.close()
    blank_leaks = sum(a for a, _ in results)
    nav_leaks = sum(b for _, b in results)
    if not results:
        row("FAIL", "2.hostile TZ diagnosis produced no data", "")
    elif nav_leaks:
        row("FAIL", f"2.Tor/Arti hostile TZ: a NAVIGATED page leaked the hostile zone in {nav_leaks}/{len(results)} runs", f"about:blank leaks {blank_leaks}/{len(results)}")
    elif blank_leaks:
        row("WARN", f"2.Tor/Arti hostile TZ: only the initial about:blank document leaked ({blank_leaks}/{len(results)} runs); navigated pages were UTC in all runs",
            "real flow is unaffected: the launcher strips TZ, and the start page is a real file: document")
    else:
        row("PASS", f"2.Tor/Arti hostile TZ: UTC+0 on about:blank and on a navigated page in all {len(results)} runs", "")


def section2(args, qa):
    fpp = opsec.build_prefs("socks5", "127.0.0.1", 9, "America/New_York")
    for zone in SUPPORTED_ZONES:
        try:
            posix = tzmap.resolve(zone, windows=WIN)
            got = probe(args, qa, zone.replace("/", "_"), fpp, posix)
            want = expected_offsets(zone)
            ok = got["winter"] == want["winter"] and got["summer"] == want["summer"] and got["winter"] == got["icuWinter"] and got["summer"] == got["icuSummer"]
            row("PASS" if ok else "FAIL", f"2.supported {zone} (TZ={posix}): offsets at 2026-12-28 and 2026-07-01 == real zone and == Intl/ICU",
                f"got={json.dumps(got)} want={want}")
        except Exception as error:  # noqa: BLE001
            row("FAIL", f"2.supported {zone}: Firefox probe", repr(error)[:300])
    dump = qa / "dump-refuse"
    ff = fake_firefox(qa, dump)
    for zone in REFUSED_ZONES:
        reset(dump)
        rc, out, err = run(LAUNCHER + ["--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:9", "--tz", zone, "--firefox", str(ff), "--no-splash"],
                           env=clean_env(CI="true"), timeout=180)
        if WIN:
            ok = rc != 0 and "not supported on Windows" in err and not (dump / "env.txt").exists()
            row("PASS" if ok else "FAIL", f"2.refused {zone}: nonzero exit, names the Windows limitation, Firefox never started", f"rc={rc} started={(dump / 'env.txt').exists()} {err[-230:]!r}")
        else:
            row("INFO", f"2.(not Windows) {zone} is accepted on this platform", f"rc={rc}")
    for raw, zone in CANDIDATES:                     # evidence only: which other strings the C runtime honours (for a future allowlist)
        try:
            got = probe(args, qa, "cand-" + raw.replace(":", "_").replace("-", "m"), fpp, raw)
            want = expected_offsets(zone)
            ok = got["winter"] == want["winter"] and got["summer"] == want["summer"]
            row("INFO", f"2.candidate TZ={raw} ({zone}) honoured in both seasons: {ok}", f"got winter/summer {got['winter']}/{got['summer']} want {want['winter']}/{want['summer']} zone={got['zone']}")
        except Exception as error:  # noqa: BLE001
            row("INFO", f"2.candidate TZ={raw}", repr(error)[:200])
    hostile_diagnosis(args, qa)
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
    rc, out, err = run(LAUNCHER + ["--network", "proxy", "--proxy-uri", uri, "--tz", "America/New_York", "--firefox", str(ff), "--no-splash"],
                       env=clean_env(CI="true"), timeout=180)
    have = env_names(dump) if (dump / "env.txt").exists() else {}
    want = tzmap.resolve("America/New_York", windows=WIN)
    row("PASS" if have.get("TZ") == want else "FAIL", "2.Custom Proxy --tz America/New_York: the launcher sets TZ for Firefox", f"rc={rc} child TZ={have.get('TZ')!r} (expected {want!r})")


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
                  HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1", ALL_PROXY="socks5://127.0.0.1:1", NO_PROXY="*",
                  http_proxy="http://127.0.0.1:2", https_proxy="http://127.0.0.1:2", all_proxy="socks5://127.0.0.1:2", no_proxy="*")
    dump = qa / "dump-env"
    reset(dump)
    ff = fake_firefox(qa, dump)
    rc, out, err = run(LAUNCHER + ["--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:9", "--firefox", str(ff), "--no-splash"],
                       env=clean_env(CI="true", **values), timeout=180)
    have = env_names(dump) if (dump / "env.txt").exists() else {}
    leaked = {k: have[k.upper()] for k in CANARY_VARS if k.upper() in have}
    row("PASS" if (dump / "env.txt").exists() and not leaked else "FAIL", "3.1 stripped variables never reach Firefox (real launcher, stand-in firefox)",
        f"rc={rc} reached child={leaked}")
    proxy_vars = {k: have[k] for k in have if k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY")}
    row("PASS" if (dump / "env.txt").exists() and not proxy_vars else "FAIL", "3.2 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY (any case) never reach Firefox", proxy_vars or "all stripped")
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
    # 4.2b: the REAL owner is accepted. A stand-in "arti" child binds the port itself and answers the SOCKS5 greeting.
    listener_code = ("import socket,sys,time\nfam=socket.AF_INET6 if sys.argv[1]=='::1' else socket.AF_INET\ns=socket.socket(fam)\n"
                     "s.bind((sys.argv[1],int(sys.argv[2])));s.listen(8)\nprint('ready',flush=True)\n"
                     "while True:\n    c,_=s.accept();c.recv(16);c.sendall(b'\\x05\\x00');c.close()\n")

    def start_listener(host, port):
        proc = subprocess.Popen([sys.executable, "-c", listener_code, host, str(port)], stdout=subprocess.PIPE, text=True)
        proc.stdout.readline()
        return proc
    port = arti_runner.free_loopback_port()
    owner = start_listener("127.0.0.1", port)
    try:
        class Owned:
            pid = owner.pid
            def poll(self): return owner.poll()
            def terminate(self): pass
            def kill(self): pass
            def wait(self, timeout=None): return 0
        a = arti_runner.Arti("unused", port=port, popen=lambda *x, **k: Owned(), addresses=lambda: [])
        try:
            a.__enter__()
            a.wait_ready(timeout=10)
            row("PASS", "4.2b the process that really owns the port is accepted (positive control)", f"pid={owner.pid} lookup={arti_runner.listener_owned_by(owner.pid, port)!r}")
        except arti_runner.ArtiError as error:
            row("FAIL", "4.2b the real owner was refused", str(error)[:300])
        finally:
            a.close()
    finally:
        owner.kill()
        owner.wait()
    # 4.4: the iphlpapi owner-pid table against netstat -ano for IPv4 loopback, IPv4 wildcard and IPv6 loopback listeners
    if WIN:
        for host, family_flag in (("127.0.0.1", "tcp"), ("0.0.0.0", "tcp"), ("::1", "tcpv6")):
            port = arti_runner.free_loopback_port()
            try:
                proc = start_listener(host, port)
            except Exception as error:  # noqa: BLE001
                row("INFO", f"4.4 listener on {host}", repr(error)[:160])
                continue
            try:
                time.sleep(0.5)
                table = arti_runner._windows_listener_pids(port)
                net = run(["netstat", "-ano", "-p", family_flag])[1]
                from_netstat = {int(line.split()[-1]) for line in net.splitlines() if "LISTENING" in line and line.split()[1].endswith(f":{port}")}
                ok = table == {proc.pid} and from_netstat == {proc.pid}
                row("PASS" if ok else "FAIL", f"4.4 owner-pid table == netstat -ano == the listener pid for {host}:{port}", f"iphlpapi={table} netstat={from_netstat} expected={{{proc.pid}}}")
            finally:
                proc.kill()
                proc.wait()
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
        if WIN:
            import socket as _s
            value = fwd._server.getsockopt(_s.SOL_SOCKET, _s.SO_EXCLUSIVEADDRUSE)
            row("PASS" if value else "FAIL", "5.0 FoxEdge's listener has SO_EXCLUSIVEADDRUSE set explicitly", f"getsockopt={value}")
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
def install_leak_esr(args, qa):
    """A SECOND, disposable Firefox ESR whose install policy locks network.proxy.socks_remote_dns=false: a real, effective-pref leak
    that the leak preflight must catch. Never the dedicated install, never a profile."""
    setup = getattr(args, "esr_setup", None)
    if not setup or not Path(setup).is_file():
        return None
    target = qa / "esr-leak"
    shutil.rmtree(target, ignore_errors=True)
    done = subprocess.run([str(setup), "/S", f"/InstallDirectoryPath={target}", "/DesktopShortcut=false", "/StartMenuShortcut=false",
                           "/TaskbarShortcut=false", "/MaintenanceService=false"], timeout=600)
    exe = target / "firefox.exe"
    if not exe.is_file():
        return None
    (target / "distribution").mkdir(exist_ok=True)
    (target / "distribution" / "policies.json").write_text(json.dumps({"policies": {"Preferences": {"network.proxy.socks_remote_dns": {"Value": False, "Status": "locked"}}}}), encoding="utf-8")
    return exe


def preflight_cli(args, qa, cwd, firefox, extra, label):
    tmp = Path(tempfile.gettempdir())
    before = {p.name for p in tmp.glob(opsec.PREFIX + "*")}
    child = subprocess.Popen(LAUNCHER + ["--preflight", "--network", "proxy", "--proxy-uri", "socks5://127.0.0.1:19999", *extra, "--firefox", str(firefox)],
                             cwd=cwd, env=clean_env(CI="true", MOZ_HEADLESS="1"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    launched = False
    deadline = time.time() + 900
    while child.poll() is None and time.time() < deadline:
        if any(p.name not in before and (p / opsec_ui_session()).is_file() for p in tmp.glob(opsec.PREFIX + "*")):
            launched = True                                # the preflight passed and the browser really started: end it the product's own way
            run(LAUNCHER + ["--burn"], env=clean_env(CI="true"))
            break
        time.sleep(1)
    try:
        output, _ = child.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        child.kill()
        output, _ = child.communicate()
    leftovers = [p.name for p in tmp.glob("foxedge-preflight-*")] + [p.name for p in tmp.glob(opsec.PREFIX + "*") if p.name not in before]
    row("INFO", f"8.x preflight ({label}) raw", f"rc={child.returncode} browser_launched={launched} cwd={[p.name for p in cwd.iterdir()]} leftovers={leftovers} out={output[-600:]!r}")
    return child.returncode, launched, output, leftovers


def section8(args, qa):
    cwd = qa / "empty-cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir(parents=True)
    rc, out, err = run(LAUNCHER + ["--preflight", "--firefox", str(args.firefox)], cwd=cwd, env=clean_env(CI="true"))
    row("PASS" if rc == 2 and "--network" in err and not list(cwd.iterdir()) else "FAIL", "8.1 --preflight without --network: exit 2, names --network, no CWD file",
        f"rc={rc} cwd={[p.name for p in cwd.iterdir()]} {err[-200:]!r}")
    # 8.2 a REAL passing preflight (leak checks on the real ESR) returns exit 0 in-process; nothing is written anywhere
    import argparse as ap
    ns = ap.Namespace(network="proxy", proxy_uri="socks5://127.0.0.1:19999", firefox=str(args.firefox), tz=None, preflight_log=None)
    before = {p.name for p in Path(tempfile.gettempdir()).glob("foxedge-preflight-*")}
    old = os.getcwd()
    os.chdir(cwd)
    try:
        code = opsec.run_preflight(ns)
    finally:
        os.chdir(old)
    after = {p.name for p in Path(tempfile.gettempdir()).glob("foxedge-preflight-*")}
    row("PASS" if code == 0 and not list(cwd.iterdir()) and after <= before else "FAIL", "8.2 real passing preflight returns exit 0 (no CWD file, scratch removed)",
        f"code={code} cwd={[p.name for p in cwd.iterdir()]} scratch_left={sorted(after - before)}")
    rc, launched, output, left = preflight_cli(args, qa, cwd, args.firefox, [], "passing, CLI")
    row("PASS" if launched and not list(cwd.iterdir()) else "FAIL", "8.2b CLI passing preflight continues to the normal launch (then ended with --burn)", f"launched={launched} rc={rc}")
    # 8.3 a real FORCED LEAK: the policy of a disposable ESR locks socks_remote_dns=false, so the effective pref differs from the pin
    leak_exe = install_leak_esr(args, qa)
    if leak_exe is None:
        row("SKIP", "8.3 forced-leak preflight", "no installer path given (--esr-setup) or the disposable ESR did not install")
    else:
        for label, extra in (("no log flag", []), ("with --preflight-log", ["--preflight-log", str(qa / "pf-fail.log")])):
            (qa / "pf-fail.log").unlink(missing_ok=True)
            rc, launched, output, left = preflight_cli(args, qa, cwd, leak_exe, extra, f"forced leak, {label}")
            wrote = (qa / "pf-fail.log").is_file()
            ok = rc == 3 and not launched and not list(cwd.iterdir()) and wrote == bool(extra) and not left and "B1" in output
            row("PASS" if ok else "FAIL", f"8.3 forced leak ({label}): exit 3, browser never started, no CWD log, --preflight-log written only when passed, temp dirs wiped",
                f"rc={rc} launched={launched} cwd={[p.name for p in cwd.iterdir()]} log_written={wrote} leftovers={left} mentions_B1={'B1' in output}")
    d6 = (REPO / "scripts" / "fe_live_verify.py").read_text(encoding="utf-8")
    row("PASS" if "D6a positive control" in d6 else "FAIL", "8.4 D6 has a same-origin positive control", "present" if "D6a positive control" in d6 else "missing")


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
    step = "start Firefox"
    try:
        b = fv.Browser(str(args.firefox), profile, port)
        b.m.call("WebDriver:SetTimeouts", {"pageLoad": 30000, "script": 30000})      # a hang fails in 30 s with a named step, not as a bare 120 s socket timeout
        step = "navigate to the page through the upstream proxy"
        row("PASS" if prefs.get("network.proxy.allow_bypass") is False else "FAIL", "9.0 allow_bypass=false in the generated prefs", prefs.get("network.proxy.allow_bypass"))
        b.m.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{page.server_address[1]}/before"})
        row("PASS" if "/before" in hits and up.requests else "FAIL", "9.1 a page loads through the upstream proxy", f"page hits={hits} upstream saw={up.requests[:3]}")
        up.close()                                               # the upstream proxy is gone
        fwd_alive_before = fwd.alive()
        errors = {}
        for label, url in (("fresh IP", "http://203.0.113.7:81/x"), ("fresh name", "http://fresh-host-never-seen.invalid/x"),
                           ("loopback canary", f"http://127.0.0.1:{canary.server_address[1]}/direct")):
            step = f"navigate to {label}"
            try:
                b.m.call("WebDriver:Navigate", {"url": url})
                errors[label] = "NO ERROR (page loaded)"
            except fv.MarionetteError as error:
                # A page-load TIMEOUT is not evidence of a proxy refusal: keep it distinguishable so it can never count as "failed closed".
                errors[label] = fv.neterror(str(error)) or ("NO PROXY ERROR (inconclusive): " + str(error)[:100])
        row("PASS" if all(not v.startswith("NO ") for v in errors.values()) and not canary_hits else "FAIL",
            "9.2 after the upstream dies, fresh DNS/TCP requests fail closed with a proxy error and never reach a direct target",
            f"errors={errors} direct canary hits={canary_hits} forwarder alive={fwd_alive_before}")
    except Exception as error:  # noqa: BLE001
        row("FAIL", f"9 fail-closed drop test (step: {step})", repr(error)[:400])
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
    cli.add_argument("--esr-setup", help="path of the Firefox ESR installer (used to make a disposable second install for the forced-leak preflight)")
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
