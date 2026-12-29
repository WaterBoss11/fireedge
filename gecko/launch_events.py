"""[NEW DRAFT] Launch progress as newline-delimited JSON, emitted by the REAL launcher code paths (no timers, no pretend progress).

Enabled only by `--json-events`; otherwise every call is a no-op. Events go to STDOUT (all human text stays on stderr), one JSON object per line:
  {"v":1,"seq":N,"t":ms_since_start,"step":STEP,"state":"start|ok|fail|skipped|info","detail":"...", "remediation":"..."}   (remediation only on fail)
  {"v":1,"seq":N,"t":ms,"step":"session","state":"exit","code":INT}
STEPS (the six the UI shows): validate, listener, preflight, bootstrap, ubo, launch.
Secrets never appear: details are sanitised (proxy logins stripped) and callers pass only fixed phrases and port numbers.
"""
from __future__ import annotations
import json
import re
import sys
import time

STEPS = ("validate", "listener", "preflight", "bootstrap", "ubo", "launch")
STATES = ("start", "ok", "fail", "skipped", "info")
_CRED = re.compile(r"([a-z][a-z0-9+.-]*://)[^/@\s]*@", re.I)
_PAIR = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}:[^\s:]+:[^\s]+")          # host:port:user:pass

# (substring of the refusal text, what to do about it). First match wins; the generic line is the last resort.
REMEDIATIONS = (
    ("Interrupted by signal", "Cancelled. Nothing was left on disk."),
    ("cannot prove that the arti process", "Another program may be listening on the local Tor port. Close other Tor/Arti apps and try again; FoxEdge will not use a port it cannot prove it owns."),
    ("arti was not ready", "Tor could not bootstrap in time. Check your internet connection or whether your network blocks Tor, then retry."),
    ("arti exited", "The Tor client stopped. Re-run, and see the technical trace for the last log lines."),
    ("arti binary", "Install arti and pass --arti PATH (or put it on PATH)."),
    ("would inject extensions", "Remove the install-wide extension policy from this Firefox, or use a separate Firefox copy for FoxEdge."),
    ("--with-ubo needs the pinned", "Stage the pinned uBlock Origin first: python scripts/fetch_pinned_ubo.py --firefox PATH --apply"),
    ("pinned uBlock", "The uBlock Origin pin is missing or unverified. Re-run scripts/fetch_pinned_ubo.py; it will refuse anything that does not match the pin."),
    ("not allowed with Tor", "uBlock Origin is not available with Tor/Arti by design. Choose a custom-proxy or VPN profile, or turn uBO off."),
    ("Firefox binary not found", "Pass --firefox PATH to a Firefox ESR you installed."),
    ("proxy string", "Provide the proxy through the FOXEDGE_PROXY_URI environment variable or --proxy-uri - (stdin)."),
    ("--tz", "Pick a time zone from the list; zones Windows cannot honour are disabled and explained."),
    ("Preflight FAILED", "A leak check failed, so nothing was opened. Open the technical trace for the failing row."),
    ("ZERO-LEAK", "An extension was found that should not be there. The profile was wiped; check the install for injected add-ons."),
)
GENERIC = "Nothing was started and nothing was left on disk. Open the technical trace for the exact reason."


def sanitize(text) -> str:
    out = _PAIR.sub("[proxy-login]", _CRED.sub(r"\1[redacted]@", str(text)))
    return out[:400]


def remediation_for(message: str) -> str:
    for needle, advice in REMEDIATIONS:
        if needle.lower() in message.lower():
            return advice
    return GENERIC


class _Emitter:
    def __init__(self):
        self.stream = None
        self.t0 = 0.0
        self.seq = 0
        self.current = None
        self.open_step = None
        self.failed = False

    def enable(self, stream=None):
        self.stream = stream or sys.stdout
        self.t0 = time.monotonic()
        self.seq = 0
        self.current = None
        self.open_step = None
        self.failed = False

    def disable(self):
        self.stream = None

    @property
    def enabled(self) -> bool:
        return self.stream is not None

    def _write(self, doc: dict) -> None:
        if self.stream is None:
            return
        self.seq += 1
        doc = {"v": 1, "seq": self.seq, "t": int((time.monotonic() - self.t0) * 1000), **doc}
        try:
            self.stream.write(json.dumps(doc, separators=(",", ":")) + "\n")
            self.stream.flush()
        except (OSError, ValueError):
            self.stream = None                  # a closed pipe (UI went away) must never crash or alter the launch

    def step(self, step: str, state: str, detail: str = "", message: str | None = None) -> None:
        if self.stream is None:
            return
        if step not in STEPS or state not in STATES:
            raise ValueError(f"unknown event {step}/{state}")
        if state == "start":
            self.current = self.open_step = step
        elif step == self.open_step:
            self.open_step = None
        if state == "fail":
            self.failed = True
        doc = {"step": step, "state": state, "detail": sanitize(detail)}
        if state == "fail":
            doc["remediation"] = remediation_for(message or detail)
            doc["error"] = sanitize(message or detail)
        self._write(doc)

    def warn(self, step: str, detail: str) -> None:
        """An amber warning that does not fail anything: state "info" with level "warn"."""
        if self.stream is not None:
            self._write({"step": step, "state": "info", "level": "warn", "detail": sanitize(detail)})

    def fail_current(self, message: str) -> None:
        """Called once from the top-level handler: the step that was still running is the one that failed."""
        if self.stream is not None and not self.failed:
            if self.open_step is not None:
                self.step(self.open_step, "fail", message, message)

    def exit(self, code: int) -> None:
        self._write({"step": "session", "state": "exit", "code": int(code)})


events = _Emitter()


class StderrTee:
    """Keeps the last refusal-like line the launcher printed so a failure event can carry the exact reason (stderr itself is unchanged)."""
    HINT = re.compile(r"refus|not starting|cannot|failed|not found|needs|not allowed|violation|only allowed|must|error", re.I)

    def __init__(self, inner):
        self.inner = inner
        self.last = ""
        self.hint = ""

    def write(self, text):
        for line in str(text).splitlines():
            if line.strip():
                self.last = line.strip()
                if self.HINT.search(line):
                    self.hint = line.strip()
        return self.inner.write(text)

    def flush(self):
        return self.inner.flush()

    def __getattr__(self, name):
        return getattr(self.inner, name)

    @property
    def reason(self) -> str:
        return self.hint or self.last
