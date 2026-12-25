"""Opt-in preflight for a local developer build. Does not establish a tunnel."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID


def active(service, platform, run=subprocess.run):
    try:
        service = str(UUID(service))
        if platform == "linux":
            command = ["/usr/bin/nmcli", "-t", "-f", "UUID,TYPE,STATE",
                       "connection", "show", "--active"]
        elif platform == "darwin":
            command = ["/usr/sbin/scutil", "--nc", "status", service.upper()]
        else:
            return False
        result = run(command, env={"LC_ALL": "C", "PATH": "/usr/bin:/usr/sbin:/bin"},
                     stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                     text=True, check=True)
        lines = result.stdout.splitlines()
        if platform == "darwin":
            return bool(lines) and lines[0] == "Connected"
        return f"{service}:vpn:activated" in lines
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def launch(binary, service):
    binary = binary.resolve(strict=True)
    if binary.name.lower() != "foxedgegeckolabs" or not binary.is_file():
        raise SystemExit("Choose the FoxEdge Gecko Labs executable.")
    if not active(service, sys.platform):
        raise SystemExit("VPN service unavailable or disconnected. Launch cancelled.")
    print("VPN service connected at startup only. Routing and kill switch unverified.", flush=True)
    os.execv(str(binary), [str(binary), "-no-remote"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--service", required=True, help="System VPN service UUID")
    args = parser.parse_args()
    launch(args.binary, args.service)
