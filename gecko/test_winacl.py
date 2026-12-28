"""[NEW DRAFT] winacl: argument shape and fail-closed behavior with a fake icacls (any OS), and the real ACL on Windows."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import testutil as tu
import winacl


class Done:
    def __init__(self, code=0, out=""):
        self.returncode, self.stdout = code, out


class Fake(unittest.TestCase):
    def test_file_grant_is_current_user_only_with_inheritance_removed(self):
        calls = []
        with tempfile.NamedTemporaryFile() as f:
            winacl.restrict_to_current_user(f.name, run=lambda argv, **k: (calls.append((argv, k)), Done())[1], account="HOST\\me")
        argv, kw = calls[0]
        self.assertEqual(argv[0], "icacls")
        self.assertEqual(argv[2:], ["/inheritance:r", "/grant:r", "HOST\\me:F"])
        self.assertIs(kw["shell"], False)

    def test_directory_grant_passes_to_children(self):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            winacl.restrict_to_current_user(d, run=lambda argv, **k: (calls.append(argv), Done())[1], account="me")
        self.assertEqual(calls[0][-1], "me:(OI)(CI)F")

    def test_failure_raises_and_never_passes_silently(self):
        with tempfile.NamedTemporaryFile() as f:
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=lambda *a, **k: Done(5), account="me")

            def timeout(*a, **k):
                raise subprocess.TimeoutExpired("icacls", 30)
            with self.assertRaises(OSError):
                winacl.restrict_to_current_user(f.name, run=timeout, account="me")

    def test_broad_principals_are_detected_case_insensitively(self):
        text = "x.txt NT AUTHORITY\\SYSTEM:(F)\n       BUILTIN\\Users:(RX)\n       Everyone:(R)\n"
        self.assertEqual(winacl.broad_in_text(text), ["everyone", "builtin\\users"])
        self.assertEqual(winacl.broad_in_text("x.txt HOST\\me:(F)\n BUILTIN\\Administrators:(F)\n"), [])
        self.assertEqual(winacl.broad_in_text("NT AUTHORITY\\Authenticated Users:(M)"), ["authenticated users"])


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
