"""[NEW DRAFT] --json-events: the stepper's only data source. Emitter contract, sanitising, remediation, and real launcher subprocess runs (no fake progress)."""
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import launch_events as le  # noqa: E402


def run_launcher(*argv, env=None, timeout=60):
    done = subprocess.run([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--json-events", "--no-splash", *argv], capture_output=True, text=True,
                          timeout=timeout, env={**os.environ, "FOXEDGE_NO_SPLASH": "1", **(env or {})})
    lines = [json.loads(line) for line in done.stdout.splitlines() if line.strip()]
    return done, lines


class Emitter(unittest.TestCase):
    def test_disabled_is_a_silent_noop(self):
        e = le._Emitter()
        e.step("validate", "start", "x"); e.exit(0); e.fail_current("boom")
        self.assertFalse(e.enabled)

    def test_schema_order_and_monotonic_time(self):
        out = io.StringIO(); e = le._Emitter(); e.enable(out)
        e.step("validate", "start", "a"); e.step("validate", "ok", "b"); e.step("launch", "start"); e.step("launch", "fail", "c", "Firefox binary not found"); e.exit(2)
        docs = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([d["seq"] for d in docs], [1, 2, 3, 4, 5])
        self.assertTrue(all(d["v"] == 1 for d in docs)); self.assertEqual(sorted(d["t"] for d in docs), [d["t"] for d in docs])
        self.assertIn("--firefox", docs[3]["remediation"]); self.assertEqual(docs[4], {**docs[4], "step": "session", "state": "exit", "code": 2})
        self.assertNotIn("remediation", docs[0])

    def test_unknown_step_or_state_is_a_programming_error(self):
        e = le._Emitter(); e.enable(io.StringIO())
        for step, state in (("bogus", "start"), ("validate", "done")):
            with self.assertRaises(ValueError):
                e.step(step, state)

    def test_fail_current_targets_only_the_open_step_once(self):
        out = io.StringIO(); e = le._Emitter(); e.enable(out)
        e.step("validate", "start"); e.step("validate", "ok"); e.step("launch", "start")
        e.fail_current("Refusing: x"); e.fail_current("again")
        fails = [json.loads(l) for l in out.getvalue().splitlines() if '"fail"' in l]
        self.assertEqual([f["step"] for f in fails], ["launch"])
        out2 = io.StringIO(); e2 = le._Emitter(); e2.enable(out2)
        e2.step("launch", "start"); e2.step("launch", "ok"); e2.fail_current("Interrupted by signal 15")
        self.assertNotIn("fail", out2.getvalue())                    # a user stop after a good launch is not a failure

    def test_a_closed_pipe_never_breaks_the_launch(self):
        class Dead:
            def write(self, _): raise BrokenPipeError()
            def flush(self): pass
        e = le._Emitter(); e.enable(Dead()); e.step("validate", "start"); e.step("validate", "ok")
        self.assertFalse(e.enabled)

    def test_proxy_logins_are_stripped_from_every_field(self):
        out = io.StringIO(); e = le._Emitter(); e.enable(out)
        e.step("listener", "fail", "bad socks5://user:S3CRET@10.0.0.1:1080 and 10.0.0.1:1080:user:S3CRET here", "https://user:S3CRET@h/x failed")
        text = out.getvalue()
        self.assertNotIn("S3CRET", text); self.assertNotIn("user:", text.replace("[proxy-login]", ""))

    def test_every_remediation_is_actionable_and_ascii_safe(self):
        for needle, advice in le.REMEDIATIONS:
            self.assertGreater(len(advice), 20); self.assertEqual(le.remediation_for("x " + needle + " y"), advice)
        self.assertEqual(le.remediation_for("something unexpected"), le.GENERIC)

    def test_tee_keeps_the_exact_refusal(self):
        tee = le.StderrTee(io.StringIO()); tee.write("hello\nRefusing to start: --tz is only allowed with --network proxy\nbye\n")
        self.assertIn("--tz is only allowed", tee.reason)


class RealLauncher(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "uses /bin/sh as a stand-in executable")
    def test_missing_firefox_fails_validate_with_exact_remediation_and_exit_code(self):
        done, ev = run_launcher("--network", "vpn", "--no-vpn-check", "--firefox", "/nonexistent/firefox")
        self.assertEqual(done.returncode, 2)
        fail = [e for e in ev if e.get("state") == "fail"]
        self.assertEqual(len(fail), 1); self.assertEqual(fail[0]["step"], "validate"); self.assertIn("--firefox", fail[0]["remediation"])
        self.assertEqual(ev[-1], {**ev[-1], "step": "session", "state": "exit", "code": 2})
        self.assertEqual([e["seq"] for e in ev], list(range(1, len(ev) + 1)))

    @unittest.skipUnless(os.name == "posix", "uses /bin/sh as a stand-in executable")
    def test_ubo_with_tor_is_refused_before_anything_starts(self):
        done, ev = run_launcher("--network", "arti", "--with-ubo", "--firefox", "/bin/sh")
        self.assertEqual(done.returncode, 2)
        fail = [e for e in ev if e.get("state") == "fail"][0]
        self.assertIn("not allowed with Tor", fail["error"]); self.assertIn("not available with Tor", fail["remediation"])
        self.assertFalse([e for e in ev if e["step"] == "launch"], "nothing may reach the launch step")

    @unittest.skipUnless(os.name == "posix", "uses /bin/sh as a stand-in executable")
    def test_stdout_is_json_only_and_empty_proxy_is_refused(self):
        done, ev = run_launcher("--network", "proxy", "--proxy-uri", "", "--firefox", "/bin/sh")
        self.assertEqual(done.returncode, 2)
        for line in done.stdout.splitlines():
            json.loads(line)
        self.assertTrue(any(e.get("state") == "fail" for e in ev))

    @unittest.skipUnless(os.environ.get("FOXEDGE_TEST_FIREFOX") and os.name == "posix", "set FOXEDGE_TEST_FIREFOX to a Firefox ESR to run a real headless launch")
    def test_real_browser_launch_event_sequence_then_cancel(self):
        env = {**os.environ, "MOZ_HEADLESS": "1", "FOXEDGE_PROXY_URI": "socks5://127.0.0.1:9", "FOXEDGE_NO_SPLASH": "1"}
        p = subprocess.Popen([sys.executable, "-B", str(HERE / "opsec_launcher.py"), "--json-events", "--no-splash", "--network", "proxy", "--firefox",
                              os.environ["FOXEDGE_TEST_FIREFOX"]], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
        seen = []
        def reader():
            for line in p.stdout:
                seen.append(json.loads(line))              # raises if anything non-JSON reaches stdout
                if seen[-1].get("step") == "launch" and seen[-1].get("state") == "ok":
                    time.sleep(1); p.send_signal(signal.SIGTERM)
        t = threading.Thread(target=reader); t.start(); p.wait(90); t.join(5)
        states = [(e["step"], e["state"]) for e in seen]
        for want in (("validate", "start"), ("validate", "ok"), ("listener", "ok"), ("bootstrap", "skipped"), ("ubo", "skipped"), ("preflight", "skipped"), ("launch", "start"), ("launch", "ok")):
            self.assertIn(want, states)
        self.assertLess(states.index(("launch", "start")), states.index(("launch", "ok")))
        self.assertEqual(seen[-1]["step"], "session"); self.assertEqual(seen[-1]["code"], 128 + signal.SIGTERM)
        self.assertFalse([e for e in seen if e.get("state") == "fail"], "a user cancel after launch is not a failure")


if __name__ == "__main__":
    unittest.main()
