#!/usr/bin/env python3
"""[NEW DRAFT] Windows-only: native `foxedge-cli.exe launch` against a REAL Firefox ESR, and Job Object containment.
Rows: (A) graceful run: Firefox starts under the launcher, a file: page loads in a (sandboxed) content process, Firefox quits, the launcher exits 0 and the
profile is wiped, NDJSON events are valid; (B) force-kill: `taskkill /F` on the LAUNCHER ONLY (no /T) must tear down every Firefox process it started
and release the profile (it must be deletable afterwards). Loopback/local files only. Usage: windows_job_verify.py --cli PATH --firefox PATH"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fe_live_verify as fv  # noqa: E402

rows = []


def row(ok, name, detail=""):
    rows.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  <- {detail}" if (detail and not ok) else (f"  [{detail}]" if detail else "")), flush=True)


def firefox_processes(install_dir: str):
    """[(pid, commandline)] of firefox.exe processes from THIS install directory (never the user's other Firefox)."""
    script = "Get-CimInstance Win32_Process -Filter \"Name='firefox.exe'\" | Select-Object ProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress"
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=60).stdout.strip()
    if not out:
        return []
    docs = json.loads(out)
    docs = docs if isinstance(docs, list) else [docs]
    return [(d["ProcessId"], d.get("CommandLine") or "") for d in docs if (d.get("ExecutablePath") or "").lower().startswith(install_dir.lower())]


def find_profile(since: float, timeout=60):
    deadline = time.time() + timeout
    base = Path(tempfile.gettempdir())
    while time.time() < deadline:
        for p in base.glob("foxedge-opsec-*"):
            if (p / ".foxedge-opsec-session").is_file() and p.stat().st_mtime >= since - 5:
                return p
        time.sleep(0.5)
    return None


def start(cli, firefox, events=False, wait_marionette=True):
    # The workflow stages pinned uBO into this ESR first, so the policy guard (correctly) refuses a launch that did not opt in: use --with-ubo.
    args = [str(cli), "--network", "proxy", "--with-ubo", "--firefox", str(firefox)] + (["--json-events"] if events else [])
    args += ["launch", "--proxy-uri", "socks5://127.0.0.1:9", "--", "-marionette", "-headless", "-remote-allow-system-access", "about:blank"]
    t0 = time.time()
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True)
    profile = find_profile(t0, timeout=45 if proc.poll() is None else 1)
    marionette = None
    if profile is None:
        if proc.poll() is None:
            proc.kill()
        out, err = proc.communicate(timeout=30)
        print(f"INFO  launcher gave no profile; exit {proc.returncode}\n--- stdout ---\n{out[-1500:]}\n--- stderr ---\n{err[-1500:]}", flush=True)
        return proc, None, None, t0
    if wait_marionette and profile is not None:
        marionette = fv.Marionette(2828, wait=90)
        marionette.call("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {}}})
    return proc, profile, marionette, t0


def load_local_page(m, scratch: Path) -> str:
    page = scratch / "page.html"
    page.write_text("<!doctype html><title>foxedge-job-ok</title><p>hello</p>", encoding="utf-8")
    m.call("Marionette:SetContext", {"value": "content"})
    m.call("WebDriver:Navigate", {"url": page.as_uri()})
    return m.script("return document.title;")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--cli", required=True)
    cli.add_argument("--firefox", required=True)
    args = cli.parse_args()
    install = str(Path(args.firefox).resolve().parent)
    scratch = Path(tempfile.mkdtemp(prefix="foxedge-jobtest-"))
    try:
        gpo = subprocess.run([args.cli, "check-gpo"], capture_output=True, text=True)
        row(gpo.returncode in (0, 1), "check-gpo runs and reports 0 (clean) or 1 (warning)", f"exit {gpo.returncode}: {gpo.stdout.strip()[:120]}")

        # ---- A: graceful
        proc, profile, m, _ = start(args.cli, args.firefox, events=True)
        row(profile is not None, "A: the launcher created a FoxEdge profile and session record")
        if m is None:
            row(False, "A: Marionette session (cannot continue)")
            return 1
        title = load_local_page(m, scratch) if m else None
        row(title == "foxedge-job-ok", "A: Firefox ESR under the Job Object loads a local page in a content process", repr(title))
        m.call("Marionette:SetContext", {"value": "chrome"})
        prefs = m.script("return Services.prefs.getBoolPref('privacy.resistFingerprinting') + ',' + Services.prefs.getIntPref('network.proxy.type');")
        row(prefs == "true,1", "A: the launcher's prefs are live in the running browser (RFP on, manual proxy)", repr(prefs))
        try:
            m.call("Marionette:Quit", {"flags": ["eForceQuit"]})
        except (fv.MarionetteError, OSError, ValueError):
            pass
        try:
            out, err = proc.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        row(proc.returncode == 0, "A: launcher exits 0 after Firefox quits", f"exit {proc.returncode}; stderr tail {err[-300:]!r}")
        row("Job Object containment active" in err, "A: launcher reports Job Object containment", err[-200:])
        events = [json.loads(line) for line in out.splitlines() if line.strip().startswith("{")]
        row(bool(events) and all(e.get("v") == 1 for e in events) and events[-1].get("step") == "session" and events[-1].get("code") == 0,
            "A: --json-events NDJSON is valid and ends with session exit 0", json.dumps(events[-2:]))
        row(any(e.get("step") == "launch" and e.get("state") == "ok" for e in events), "A: launch ok event emitted")
        row(profile is not None and not profile.exists(), "A: the ephemeral profile was wiped on exit", str(profile))
        row(not firefox_processes(install), "A: no firefox.exe from this install is left", str(firefox_processes(install)))

        # ---- B: force-kill the launcher only
        proc, profile, m, _ = start(args.cli, args.firefox)
        if m is None:
            row(False, "B: Marionette session (cannot continue)")
            return 1
        title = load_local_page(m, scratch) if m else None
        row(title == "foxedge-job-ok", "B: second session loads a local page")
        before = firefox_processes(install)
        row(len(before) >= 2, "B: Firefox has a process tree before the kill (not a vacuous test)", f"{len(before)} processes")
        subprocess.run(["taskkill", "/F", "/PID", str(proc.pid)], capture_output=True, text=True)       # launcher ONLY: no /T
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pass
        deadline = time.time() + 30
        after = firefox_processes(install)
        while after and time.time() < deadline:
            time.sleep(0.5)
            after = firefox_processes(install)
        row(not after, "B: killing ONLY the launcher tore down every Firefox process (kill-on-job-close)", f"left over: {after}")
        freed = False
        for _ in range(20):
            shutil.rmtree(profile, ignore_errors=True)
            if not profile.exists():
                freed = True
                break
            time.sleep(0.5)
        row(freed, "B: the profile lock is released (the folder can be deleted)", str(profile))
    finally:
        for p in firefox_processes(install):
            subprocess.run(["taskkill", "/F", "/PID", str(p[0])], capture_output=True)          # safety net for a failed run only
        shutil.rmtree(scratch, ignore_errors=True)
    print(f"\n{len(rows)} rows, {rows.count(False)} FAIL")
    return 1 if False in rows else 0


if __name__ == "__main__":
    sys.exit(main())
