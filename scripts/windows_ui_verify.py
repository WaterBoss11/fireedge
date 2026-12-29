#!/usr/bin/env python3
"""UI-server platform checks for Windows CI (also runs on Linux/macOS). Loopback only, temp dirs, a stub launcher; no browser, no network.
PASS/FAIL rows, exit 1 on any FAIL:
  1. SO_EXCLUSIVEADDRUSE: a second socket cannot bind the UI server's port, even with SO_REUSEADDR.
  2. Token / Host / Origin / Content-Type rejection holds on this platform.
  3. Ctrl+Break (Windows) or SIGTERM (POSIX) cancels the launcher child GRACEFULLY: the child runs its own cleanup and reports exit 0 (not a hard kill)."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import textwrap
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "ui"), str(ROOT)]
import server as ui          # noqa: E402
import profiles              # noqa: E402

rows = []


def row(ok, name, detail=""):
    rows.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  <- {detail}" if detail and not ok else ""), flush=True)


STUB = textwrap.dedent('''
    import json, os, signal, sys, time
    def ev(**d):
        d.update(v=1, seq=ev.n, t=0); ev.n += 1
        print(json.dumps(d, separators=(",", ":")), flush=True)
    ev.n = 1
    def graceful(*a):
        ev(step="session", state="exit", code=0); sys.exit(0)
    signal.signal(getattr(signal, "SIGBREAK", signal.SIGTERM), graceful)
    signal.signal(signal.SIGTERM, graceful)
    ev(step="validate", state="ok", detail="stub"); ev(step="launch", state="ok", detail="stub browser")
    for _ in range(300):
        time.sleep(0.1)
    ev(step="session", state="exit", code=0)
''')


def request(port, token, method, path, body=None, host=None, origin=None, ctype="application/json", auth=True):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    c.putheader("Host", host or f"127.0.0.1:{port}")
    if auth:
        c.putheader("Authorization", "Bearer " + (token if auth is True else auth))
    data = json.dumps(body).encode() if body is not None else b""
    if method == "POST":
        c.putheader("Origin", origin or f"http://127.0.0.1:{port}")
        if ctype:
            c.putheader("Content-Type", ctype)
        c.putheader("Content-Length", str(len(data)))
    c.endheaders(data)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        return r.status, json.loads(raw)
    except ValueError:
        return r.status, None


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="foxedge-ui-verify-"))
    store = profiles.ProfileStore(tmp / "d")
    store.ensure_defaults()
    stub = tmp / "stub_launcher.py"
    stub.write_text(STUB)
    fx = tmp / ("firefox.exe" if os.name == "nt" else "firefox")
    fx.write_text("#!/bin/sh\n")
    fx.chmod(0o755)
    srv = ui.make_server(store, 0, firefox=str(fx), launcher=str(stub), environ={"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:9"})
    port, token = srv.server_address[1], srv.token
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        print(f"INFO  platform={sys.platform} os.name={os.name} python={sys.version.split()[0]} port={port}")
        # 1. exclusive bind
        stolen = False
        for reuse in (False, True):
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if reuse:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1", port))
                probe.listen(1)
                stolen = True
            except OSError as error:
                print(f"INFO  second bind (SO_REUSEADDR={reuse}) refused: {error}")
            finally:
                probe.close()
        row(not stolen, "a second process cannot share the UI port (SO_EXCLUSIVEADDRUSE on Windows)")
        row(hasattr(socket, "SO_EXCLUSIVEADDRUSE") == (os.name == "nt") or os.name != "nt", "SO_EXCLUSIVEADDRUSE is available where it must be")
        # 2. auth surface
        row(request(port, token, "GET", "/api/state", auth=False)[0] == 401, "no token -> 401")
        row(request(port, token, "GET", "/api/state", auth="wrong")[0] == 401, "wrong token -> 401")
        row(request(port, token, "GET", "/api/state?token=" + token, auth=False)[0] == 401, "token in the query string is not accepted")
        row(request(port, token, "GET", "/api/state")[0] == 200, "correct token -> 200")
        for host in ("evil.test", "127.0.0.1.evil.test", "localhost:1", f"127.0.0.1:{port + 1}"):
            row(request(port, token, "GET", "/api/state", host=host)[0] == 403, f"foreign Host {host} -> 403 (DNS rebinding)")
        for origin in ("http://evil.test", "null", f"http://localhost:{port}"):
            row(request(port, token, "POST", "/api/sweep", {}, origin=origin)[0] == 403, f"foreign Origin {origin} -> 403 (CSRF)")
        for ctype in ("text/plain", "application/x-www-form-urlencoded", None):
            row(request(port, token, "POST", "/api/sweep", {}, ctype=ctype)[0] == 415, f"POST content-type {ctype} -> 415")
        # 3. graceful cancel
        code, doc = request(port, token, "POST", "/api/launch", {"profile_id": "disposable-browsing"})
        row(code == 200 and doc and doc.get("run"), "launch through the stub launcher", (code, doc))
        run_id = (doc or {}).get("run")
        time.sleep(1.5)
        code, _ = request(port, token, "POST", "/api/cancel", {"run": run_id})
        row(code == 200, "cancel accepted", code)
        run = srv.app.runs.get(run_id)
        deadline = time.time() + 20
        while run is not None and not run.done and time.time() < deadline:
            time.sleep(0.2)
        events = [json.loads(line) for line in (run.lines if run else [])]
        last = events[-1] if events else {}
        row(run is not None and run.done, "the launcher child ended after cancel")
        row(last.get("step") == "session" and last.get("state") == "exit" and last.get("code") == 0,
            "cancel was GRACEFUL: the child ran its handler and reported exit 0 (Ctrl+Break on Windows, SIGTERM elsewhere)", last)
        code2, _ = request(port, token, "POST", "/api/launch", {"profile_id": "disposable-browsing"})
        row(code2 == 200, "the profile lock was released, so it can launch again")
        for r in list(srv.app.runs.values()):
            r.cancel()
        time.sleep(1.0)
        # Wipe All: wrong confirmation is refused, the exact word wipes, and the old bearer token is dead afterwards.
        scratch_tmp = tmp / "scratch-temp"
        scratch_tmp.mkdir()
        tempfile.tempdir = str(scratch_tmp)                                   # the wipe only ever sees this scratch temp, never the runner's
        try:
            row(request(port, token, "POST", "/api/wipe-all", {"confirm": "wipe"})[0] in (400, 422), "Wipe All with a wrong confirmation is refused")
            row((tmp / "d" / "profiles").exists(), "...and deleted nothing")
            code_w, doc_w = request(port, token, "POST", "/api/wipe-all", {"confirm": "WIPE"})
            row(code_w in (200, 207) and isinstance(doc_w, dict), "Wipe All with the exact word WIPE is accepted", (code_w, str(doc_w)[:160]))
            row(not (tmp / "d" / "profiles").exists() or not any((tmp / "d" / "profiles").iterdir()), "...FoxEdge profiles are gone")
            new_token = srv.token
            row(new_token != token, "the UI bearer token was rotated")
            row(request(port, token, "GET", "/api/state")[0] in (401, 403), "the OLD token is rejected after the wipe (401/403)")
            row(request(port, new_token, "GET", "/api/state")[0] == 200, "the new token works")
        finally:
            tempfile.tempdir = None
    finally:
        srv.shutdown()
        srv.server_close()
    bad = rows.count(False)
    print(f"\n{len(rows)} rows, {bad} FAIL")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
