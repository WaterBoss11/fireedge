#!/usr/bin/env python3
"""[NEW DRAFT] FoxEdge control surface: a strict loopback HTTP server (stdlib only; no Electron/Tauri/WebView).

  * Binds 127.0.0.1 only, ephemeral port by default; SO_EXCLUSIVEADDRUSE on Windows so no other process can share the port.
  * A fresh 256-bit bearer token per launch. It is printed in the URL FRAGMENT (never sent to a server, never in a Referer or a log).
  * Every /api request needs: exact Host header, `Authorization: Bearer <token>` (constant-time compare). POST also needs
    Origin == this server, and Content-Type: application/json (so a cross-site form cannot make a valid request).
  * Static files are an allow-list of fixed names. CSP `default-src 'self'`, no inline script or style, no external request ever.
  * The server never returns a proxy login. A profile's proxy_ref is resolved from its environment variable here, in this process.
Launching runs gecko/opsec_launcher.py with --json-events and streams ITS events; nothing here invents progress.
"""
from __future__ import annotations
import argparse
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT), str(ROOT / "gecko")]
import profiles                                     # noqa: E402
from backends import REGISTRY, CapabilityError, check_profile       # noqa: E402
from backends import plan as planner                # noqa: E402
import tzmap                                        # noqa: E402
import gpo_check                                    # noqa: E402
import wipe_all                                     # noqa: E402

WIPE_NOTE = ("Wipe clears FoxEdge's own local files and state. It is best effort on SSDs and copy-on-write filesystems (use BitLocker for at-rest protection) "
             "and does not erase the Windows pagefile, hibernation file or shadow copies, or logs held by a VPN, proxy or website.")

STATIC = {
    "/": ("app/index.html", "text/html; charset=utf-8"),
    "/app.css": ("app/app.css", "text/css; charset=utf-8"),
    "/app.js": ("app/app.js", "text/javascript; charset=utf-8"),
    "/tokens.css": ("tokens/tokens.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("app/favicon.svg", "image/svg+xml"),
}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_BODY = 16 * 1024
RUN_ID_CHARS = set("0123456789abcdef")


class Run:
    """One launcher child. Events are the child's own stdout lines, kept for replay."""

    def __init__(self, run_id, profile_id, argv, env, session):
        self.id, self.profile_id, self.session = run_id, profile_id, session
        self.lines: list[str] = []
        self.done = False
        self.cond = threading.Condition()
        flags = {}
        if os.name == "nt":
            flags["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        self.child = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **flags)
        self.stderr_tail: list[str] = []
        threading.Thread(target=self._pump, daemon=True).start()
        threading.Thread(target=self._pump_err, daemon=True).start()

    def _pump(self):
        for line in self.child.stdout:
            line = line.strip()
            if line.startswith("{"):
                try:
                    json.loads(line)
                except ValueError:
                    continue
                with self.cond:
                    self.lines.append(line)
                    self.cond.notify_all()
        code = self.child.wait()
        try:
            self.child.stdout.close()
        except OSError:
            pass
        with self.cond:
            if not any('"state":"exit"' in l for l in self.lines):          # the child died before it could say so
                self.lines.append(json.dumps({"v": 1, "seq": len(self.lines) + 1, "t": 0, "step": "session", "state": "exit", "code": code}, separators=(",", ":")))
            self.done = True
            self.cond.notify_all()
        try:
            self.session.release()
        finally:
            pass

    def _pump_err(self):
        for line in self.child.stderr:
            self.stderr_tail = (self.stderr_tail + [line.rstrip()])[-60:]
        self.child.stderr.close()

    def cancel(self):
        if self.child.poll() is not None:
            return False
        try:
            if os.name == "nt":
                import signal
                self.child.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.child.terminate()
        except OSError:
            return False
        return True


class App:
    def __init__(self, store, firefox=None, extra_env=None, launcher=None, environ=None):
        self.store = store
        self.firefox = firefox
        self.extra_env = extra_env or {}
        self.launcher = launcher or str(ROOT / "gecko" / "opsec_launcher.py")
        self.environ = environ if environ is not None else os.environ
        self.runs: dict[str, Run] = {}
        self.lock = threading.Lock()

    # ---- state -------------------------------------------------------------------------------------------------------------------
    def state(self):
        pin = {}
        try:
            pin = json.loads((ROOT / "distribution" / "pinned_extensions.json").read_text())
            ubo = next(iter(pin.get("extensions", {}).values()), pin) if "extensions" in pin else pin
        except (OSError, ValueError):
            ubo = {}
        chains = json.loads((ROOT / "wallet-v2" / "chains.json").read_text()) if (ROOT / "wallet-v2" / "chains.json").exists() else {"chains": []}
        windows = os.name == "nt"
        zones = []
        for zone in sorted(tzmap.POSIX):
            note = tzmap.windows_caveat(zone) if windows else None
            ok = (not windows) or zone in tzmap.WINDOWS_SUPPORTED or zone not in tzmap.WINDOWS_DST_CAVEAT
            zones.append({"zone": zone, "enabled": bool(ok), "reason": None if ok else (note or "Windows cannot honour this zone's daylight-saving rule")})
        return {
            "profiles": [self._profile_view(p) for p in self.store.list()],
            "backends": [b.as_dict() for b in REGISTRY.values()],
            "privacy": {"ubo": {"name": ubo.get("name", "uBlock Origin"), "version": ubo.get("version"), "sha256": ubo.get("sha256"),
                                "auto_update": "off (managed autoUpdate=false); updates ship as a reviewed pin bump"},
                        "remote_settings": "Firefox Remote Settings stays ON and goes through your proxy. It is Mozilla's blocklist/certificate/security feed, not telemetry.",
                        "telemetry": "off", "geo_ip_lookup": "never", "external_fonts_scripts_analytics": "none"},
            "network": {"platform": "windows" if windows else sys.platform, "zones": zones,
                        "windows_note": "Windows' C runtime only knows US daylight-saving rules. Other zones are disabled here because the session clock could be an hour wrong." if windows else None},
            "diagnostics": {"firefox": self.firefox or None, "firefox_ok": bool(self.firefox and os.access(self.firefox, os.X_OK)),
                            "data_dir": str(self.store.root), "sweepable": self._sweepable(),
                            "gpo_warnings": gpo_check.findings(), "persistent_profiles": self._persistent_count(),
                            "wallet_vault_in_memory": False,
                            "wipe_note": WIPE_NOTE},
            "wallet": {"mainnet_broadcast": False, "signing": False, "badges": ["TESTNET ONLY", "BROADCAST DISABLED", "SIMULATED"],
                       "chains": [{k: c.get(k) for k in ("id", "name", "tier", "status", "networks", "capabilities")} for c in chains["chains"]]},
        }

    def _persistent_count(self):
        try:
            return sum(1 for p in self.store.profiles_dir.iterdir() if (p / "data" / ".foxedge-opsec-persistent").exists())
        except OSError:
            return 0

    def wipe_all(self, server, body):
        """Tier-2 wipe. Needs the exact word WIPE. Cancels every run, wipes, then ROTATES the bearer token: the old one is dead from the next request on."""
        if body.get("confirm") != "WIPE":
            return 400, {"error": "type WIPE to confirm"}
        for run in list(self.runs.values()):
            run.cancel()
        try:
            report = wipe_all.wipe_all(self.store.root, True)
        except wipe_all.WipeRefused as error:
            return 409, {"error": str(error)}
        with self.lock:
            self.runs.clear()                               # event buffers are dropped with the runs
        server.token = secrets.token_urlsafe(32)            # never shown to anyone: the page must be reopened from a new launch
        report["token_invalidated"] = True
        return (200 if report["ok"] else 207), report

    def _sweepable(self):
        try:
            return len([p for p in self.store.sessions_dir.iterdir() if p.is_dir()]) if self.store.sessions_dir.exists() else 0
        except OSError:
            return 0

    def _profile_view(self, p):
        caps = REGISTRY.get(p["backend"])
        running = any(r.profile_id == p["id"] and not r.done for r in self.runs.values())
        tz_note = None
        if p["network"] == "custom-proxy" and not p["tz"]:
            tz_note = "No time zone selected: the session clock is UTC (Atlantic/Reykjavik) via resistFingerprinting until you pick one."
        return {**p, "tz_note": tz_note, "badges": [{"tone": c, "text": t} for c, t in profiles.badges(p)], "running": running,
                "capabilities": caps.as_dict() if caps else None}

    # ---- actions -----------------------------------------------------------------------------------------------------------------
    def launch(self, profile_id):
        profile = self.store.get(profile_id)
        if not self.firefox or not os.access(self.firefox, os.X_OK):
            return 409, {"error": "Firefox binary not set", "remediation": "Start the UI with --firefox PATH (a Firefox ESR you installed)."}
        try:
            check_profile(profile)
        except (CapabilityError, profiles.ProfileError) as error:
            return 409, {"error": str(error), "remediation": "This profile asks for something its backend does not support. Edit the profile or pick another backend."}
        try:
            session = self.store.acquire(profile_id)
        except profiles.ProfileBusy:
            return 409, {"error": "This profile is already running", "remediation": "Close its window or press Cancel on the running session."}
        try:
            built = planner.plan(profile, self.environ, profile_dir=session.data_dir if profile["network"] != "tor-arti" else None)
        except (CapabilityError, profiles.ProfileError) as error:
            session.release()
            return 409, {"error": str(error), "remediation": "This profile asks for something its backend does not support. Edit the profile or pick another backend."}
        run_id = secrets.token_hex(8)
        env = {**os.environ, **built["env"], **self.extra_env, "FOXEDGE_NO_SPLASH": "1"}
        argv = [sys.executable, "-B", self.launcher, "--json-events", "--no-splash", "--firefox", self.firefox, *built["argv"]]
        try:
            run = Run(run_id, profile_id, argv, env, session)
        except OSError as error:
            session.release()
            return 500, {"error": f"could not start the launcher: {error}"}
        with self.lock:
            self.runs[run_id] = run
        try:
            self.store.touch_launched(profile_id)
        except Exception:                                   # bookkeeping must never block or fail a launch
            pass
        return 200, {"run": run_id, "notes": built["notes"]}

    def sweep(self):
        report = self.store.sweep()
        return 200, {"removed": len(report["removed"]), "skipped_live": len(report["skipped_live"]), "skipped_persistent": len(report["skipped_persistent"]),
                     "skipped_newborn": len(report["skipped_newborn"]), "skipped_unrecognised": len(report["skipped_unrecognised"])}


class Handler(BaseHTTPRequestHandler):
    server_version = "FoxEdgeUI"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):                              # no access log: URLs and timings are not recorded
        pass

    # ---- security gates ----------------------------------------------------------------------------------------------------------
    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                     "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin", "X-Frame-Options": "DENY",
                     "Permissions-Policy": "geolocation=(), camera=(), microphone=(), usb=(), serial=(), hid=()", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _host_ok(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_address[1]}"

    def _auth(self):
        if not self._host_ok():
            self._send(403, {"error": "bad Host"}); return False
        header = self.headers.get("Authorization", "")
        scheme, _, supplied = header.partition(" ")
        if scheme != "Bearer" or not hmac.compare_digest(supplied.encode(), self.server.token.encode()):
            self._send(401, {"error": "missing or wrong token"}, extra={"WWW-Authenticate": "Bearer"}); return False
        if self.command == "POST":
            if self.headers.get("Origin") != f"http://127.0.0.1:{self.server.server_address[1]}":
                self._send(403, {"error": "bad Origin"}); return False
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                self._send(415, {"error": "application/json required"}); return False
        elif (origin := self.headers.get("Origin")) is not None and origin != f"http://127.0.0.1:{self.server.server_address[1]}":
            self._send(403, {"error": "bad Origin"}); return False
        return True

    def _json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._send(413, {"error": "body too large"}); return None
        try:
            doc = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400, {"error": "invalid JSON"}); return None
        if not isinstance(doc, dict):
            self._send(400, {"error": "object expected"}); return None
        return doc

    # ---- routes ------------------------------------------------------------------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in STATIC:
            if not self._host_ok():
                return self._send(403, {"error": "bad Host"})
            name, ctype = STATIC[path]
            return self._send(200, (HERE / name).read_bytes(), ctype)
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        if not self._auth():
            return
        app = self.server.app
        if path == "/api/state":
            return self._send(200, app.state())
        if path.startswith("/api/events/"):
            return self._events(path.rsplit("/", 1)[1])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        if not self._auth():
            return
        body = self._json_body()
        if body is None:
            return
        app = self.server.app
        try:
            if path == "/api/launch":
                pid = body.get("profile_id")
                if not isinstance(pid, str):
                    return self._send(400, {"error": "profile_id required"})
                code, doc = app.launch(pid)
                return self._send(code, doc)
            if path == "/api/cancel":
                run = app.runs.get(str(body.get("run")))
                return self._send(200 if run else 404, {"cancelled": bool(run and run.cancel())})
            if path == "/api/wipe-all":
                code, doc = app.wipe_all(self.server, body)
                return self._send(code, doc)
            if path == "/api/sweep":
                code, doc = app.sweep()
                return self._send(code, doc)
            if path == "/api/profiles":                 # new profile = a validated copy of a preset under a new id/name
                src = next((x for x in profiles.default_profiles() if x["id"] == body.get("preset")), None)
                if src is None:
                    return self._send(400, {"error": "unknown preset"})
                doc = dict(src, id=str(body.get("id", "")), name=str(body.get("name", "")), created_at=profiles.store.now_iso(), last_launched_at=None)
                return self._send(200, {"profile": app.store.create(doc)})
            if path == "/api/profiles/delete":
                app.store.delete(str(body.get("id", "")), confirm=body.get("confirm") is True)
                return self._send(200, {"deleted": True})
        except profiles.ProfileBusy as error:
            return self._send(409, {"error": str(error), "remediation": "Stop the running session first."})
        except (profiles.StoreError, profiles.ProfileError, CapabilityError) as error:
            return self._send(400, {"error": str(error)})
        return self._send(404, {"error": "not found"})

    def _events(self, run_id):
        run = self.server.app.runs.get(run_id) if set(run_id) <= RUN_ID_CHARS and len(run_id) == 16 else None
        if run is None:
            return self._send(404, {"error": "no such run"})
        self.send_response(200)
        for k, v in {"Content-Type": "application/x-ndjson", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": CSP,
                     "Transfer-Encoding": "chunked"}.items():
            self.send_header(k, v)
        self.end_headers()
        sent = 0
        try:
            while True:
                with run.cond:
                    while sent >= len(run.lines) and not run.done:
                        run.cond.wait(timeout=15)
                        if sent >= len(run.lines) and not run.done:
                            break
                    chunk, sent_to, done = run.lines[sent:], len(run.lines), run.done
                for line in chunk:
                    data = (line + "\n").encode()
                    self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()
                sent = sent_to
                if done and sent >= len(run.lines):
                    break
                if not chunk:
                    self.wfile.write(b"1\r\n\n\r\n"); self.wfile.flush()         # keep-alive blank line
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.close_connection = True


class LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, port, app, token):
        self.app, self.token = app, token
        super().__init__(("127.0.0.1", port), Handler)

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)     # nobody else may bind this port, even with SO_REUSEADDR
        super().server_bind()


def make_server(store, port=0, firefox=None, token=None, **kw):
    token = token or secrets.token_urlsafe(32)          # 256 bits
    return LoopbackServer(port, App(store, firefox=firefox, **kw), token)


def main(argv=None):
    cli = argparse.ArgumentParser(description="FoxEdge control surface (loopback only)")
    cli.add_argument("--port", type=int, default=0, help="default: an ephemeral port")
    cli.add_argument("--firefox", default=os.environ.get("FOXEDGE_FIREFOX"), help="Firefox ESR binary the launcher should use")
    cli.add_argument("--data-dir", type=Path)
    cli.add_argument("--open", action="store_true", help="open the URL in your default browser")
    args = cli.parse_args(argv)
    store = profiles.ProfileStore(args.data_dir or profiles.app_data_dir())
    store.ensure_defaults()
    server = make_server(store, args.port, args.firefox)
    url = f"http://127.0.0.1:{server.server_address[1]}/#t={server.token}"
    print("FoxEdge UI (loopback only). Open this URL; the token after # never leaves your browser:\n" + url, flush=True)
    if args.open:
        import webbrowser
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for run in list(server.app.runs.values()):
            run.cancel()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
