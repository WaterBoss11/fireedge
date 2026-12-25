import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
import unittest
import build_desktop as desktop


class DesktopTests(unittest.TestCase):
    def test_native_commands_and_missing_package(self):
        for system, suffix in (("darwin", ".dmg"), ("linux", ".tar.xz")):
            with tempfile.TemporaryDirectory() as root, patch.object(desktop.sys, "platform", system), \
                    patch.object(desktop, "prepare") as prepare, patch.object(desktop, "git") as git, \
                    patch.object(desktop.platform, "machine", return_value="arm64"), \
                    patch.object(desktop.shutil, "disk_usage", return_value=Mock(free=50 * 1024**3)), \
                    patch.object(desktop.subprocess, "run") as run:
                path = Path(root).resolve()
                (path / "mach").touch()
                git.side_effect = [desktop.UPSTREAM["revision"], str(path), "false"] * 2
                with self.assertRaisesRegex(ValueError, "No desktop package"):
                    desktop.build(path)
                prepare.assert_called_once_with(path)
                self.assertEqual([c.args[0][-1] for c in run.call_args_list], ["build", "package"])
                self.assertTrue(all(c.kwargs["check"] for c in run.call_args_list))
                def generate(cmd, **kwargs):
                    if cmd[-1] == "package":
                        dist = path / "obj-foxedge-gecko" / "dist"
                        dist.mkdir(parents=True)
                        (dist / ("fixture" + suffix)).write_bytes(b"fixture")
                run.side_effect = generate
                desktop.build(path)
                path = path / "wallet_build"
                path.mkdir()
                (path / "mach").touch()
                git.side_effect = [desktop.UPSTREAM["revision"], str(path), "false"]
                with patch("wallet_test.stage") as stage:
                    desktop.build(path, wallet_lab=True)
                    stage.assert_called_once_with(path)
                self.assertEqual(run.call_args.args[0][1], "python")
                self.assertTrue(run.call_args.args[0][-1].endswith("verify_wallet.py"))
                self.assertTrue(run.call_args.kwargs["check"])
