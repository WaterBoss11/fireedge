import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import vpn_launch as vpn

SERVICE = "38e56413-83b2-408f-b858-193a4adfecae"


class VPNTests(unittest.TestCase):
    def test_linux(self):
        for line in (SERVICE + ":vpn:activated", SERVICE + ":vpn:activating",
                     SERVICE + ":ethernet:activated", "other:vpn:activated", ""):
            runner = Mock(return_value=Mock(stdout=line))
            self.assertEqual(vpn.active(SERVICE, "linux", runner), line == SERVICE + ":vpn:activated")

    def test_mac(self):
        for line in ("Connected", "Connecting", "Disconnected", "", "Invalid\nConnected"):
            runner = Mock(return_value=Mock(stdout=line))
            self.assertEqual(vpn.active(SERVICE, "darwin", runner), line == "Connected")
            self.assertEqual(runner.call_args.args[0][-1], SERVICE.upper())

    def test_unknown_or_timeout(self):
        for exc in (OSError(), subprocess.TimeoutExpired("status", 5), subprocess.CalledProcessError(1, "status")):
            self.assertFalse(vpn.active(SERVICE, "linux", Mock(side_effect=exc)))
        runner = Mock()
        self.assertFalse(vpn.active("--help", "darwin", runner))
        self.assertFalse(vpn.active(SERVICE, "unknown", runner))
        runner.assert_not_called()

    def test_block_before_execution(self):
        with tempfile.TemporaryDirectory() as root, patch.object(vpn.os, "execv") as execute:
            binary = Path(root) / "foxedgegeckolabs"
            binary.touch()
            with patch.object(vpn, "active", return_value=False), self.assertRaises(SystemExit):
                vpn.launch(binary, SERVICE)
            execute.assert_not_called()
            with patch.object(vpn, "active", return_value=True):
                vpn.launch(binary, SERVICE)
            execute.assert_called_once_with(str(binary.resolve()), [str(binary.resolve()), "-no-remote"])


if __name__ == "__main__":
    unittest.main()
