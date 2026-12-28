"""[NEW DRAFT] winacl: argument shape and fail-closed behavior with a fake icacls (any OS), and the real ACL on Windows."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import testutil as tu
import winacl
from systools import system_tool


HERE = Path(__file__).resolve().parent


class Done:
    def __init__(self, code=0, out=""):
        self.returncode, self.stdout = code, out


SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
WHOAMI = '"HOST\\me","' + SID + '"\r\n'


class Fake(unittest.TestCase):
    def test_file_grant_uses_the_literal_sid_with_a_star_and_inheritance_removed(self):
        calls = []

        def run(argv, **k):
            calls.append((argv, k))
            return Done(0, WHOAMI) if argv[0] == system_tool("whoami") else Done()
        with tempfile.NamedTemporaryFile() as f:
            winacl.restrict_to_current_user(f.name, run=run)
        self.assertEqual(calls[0][0], [system_tool("whoami"), "/user", "/fo", "csv", "/nh"])
        argv, kw = calls[1]
        self.assertEqual(argv[0], system_tool("icacls"))
        self.assertEqual(argv[2:], ["/inheritance:r", "/grant:r", "*" + SID + ":F"])
        self.assertNotIn("me", argv[-1].replace("*", ""), "no bare account name in the grant")
        self.assertIs(kw["shell"], False)
        self.assertIs(calls[0][1]["shell"], False)

    def test_directory_grant_passes_to_children(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            winacl.restrict_to_current_user(d, run=lambda argv, **k: (calls.append(argv), Done())[1], sid=SID)
        self.assertEqual(calls[0][-1], "*" + SID + ":(OI)(CI)F")

    def test_sid_is_parsed_from_whoami_and_validated(self):
        self.assertEqual(winacl.current_sid(lambda *a, **k: Done(0, WHOAMI)), SID)
        for bad in ("", "garbage", '"HOST\\me","not-a-sid"', '"HOST\\me","S-1-5-21-1;calc"', '"HOST\\me"'):
            with self.assertRaises(OSError, msg=bad):
                winacl.current_sid(lambda *a, **k: Done(0, bad))
        with self.assertRaises(OSError):
            winacl.current_sid(lambda *a, **k: Done(1, WHOAMI))

    def test_a_bare_name_is_refused_as_a_grant_target(self):
        with tempfile.NamedTemporaryFile() as f:
            for bad in ("me", "HOST\\me", "*S-1-5-21-1", "S-1-5-21-1:F /grant Everyone:F"):
                with self.assertRaises(OSError, msg=bad):
                    winacl.restrict_to_current_user(f.name, run=lambda *a, **k: Done(), sid=bad)

    def test_failure_raises_and_never_passes_silently(self):
        with tempfile.NamedTemporaryFile() as f:
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=lambda *a, **k: Done(5), sid=SID)

            def timeout(*a, **k):
                raise subprocess.TimeoutExpired("x", 30)
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=timeout, sid=SID)
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=timeout)             # whoami itself timing out also fails closed
            calls = []
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=lambda a, **k: (calls.append(a[0]), Done(1))[1])
            self.assertEqual(calls, [system_tool("whoami")], "icacls is never run without a SID")

    def test_broad_principals_are_detected_case_insensitively(self):
        text = "x.txt NT AUTHORITY\\SYSTEM:(F)\n       BUILTIN\\Users:(RX)\n       Everyone:(R)\n"
        self.assertEqual(winacl.broad_in_text(text), ["everyone", "builtin\\users"])
        self.assertEqual(winacl.broad_in_text("x.txt HOST\\me:(F)\n BUILTIN\\Administrators:(F)\n"), [])
        self.assertEqual(winacl.broad_in_text("NT AUTHORITY\\Authenticated Users:(M)"), ["authenticated users"])

    def test_source_never_uses_a_username(self):
        code = (HERE / "winacl.py").read_text()
        for word in ("getpass", "USERNAME", "USERDOMAIN", "getlogin"):
            self.assertNotIn(word, code)


@unittest.skipUnless(os.name == "nt", "needs real icacls")
class RealWindows(unittest.TestCase):
    def test_restricted_file_and_directory_name_no_broad_group(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "private"
            folder.mkdir()
            winacl.restrict_to_current_user(folder)
            secret = folder / "txset.hex"
            secret.write_text("x")                     # inherits from the restricted folder
            self.assertEqual(winacl.broad_principals(folder), [])
            self.assertEqual(winacl.broad_principals(secret), [])
            single = Path(d) / "single.txt"
            single.write_text("x")
            winacl.restrict_to_current_user(single)
            self.assertEqual(winacl.broad_principals(single), [])
            self.assertEqual(single.read_text(), "x", "the owner can still read it")


class Helpers(unittest.TestCase):
    def test_install_fake_runs_and_pid_probe_is_harmless(self):
        with tempfile.TemporaryDirectory() as d:
            import sys
            exe = tu.install_fake(Path(d) / "tool", "#!%s\nimport sys\nsys.exit(7)\n" % sys.executable)
            self.assertEqual(subprocess.run([str(exe)]).returncode, 7)
            self.assertFalse(tu.pid_alive(2 ** 22 - 3))
            self.assertTrue(tu.pid_alive(os.getpid()), "probing ourselves must not end us")


if __name__ == "__main__":
    unittest.main()
