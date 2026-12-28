#!/usr/bin/env python3
"""[NEW DRAFT] Explicit-run stager for the pinned uBlock Origin. NEVER called by a launcher: nothing downloads at launch.
  fetch_pinned_ubo.py --firefox PATH                 dry run: download to memory, verify, print what would be staged
  fetch_pinned_ubo.py --firefox PATH --apply         write <install>/distribution/extensions/uBlock0@raymondhill.net.xpi
  fetch_pinned_ubo.py --xpi FILE --firefox PATH ...  use a file you already downloaded (offline)
  fetch_pinned_ubo.py --firefox PATH --remove        delete the staged file (kill-switch, with --without-ubo)
The bytes are checked against distribution/pinned_extensions.json (sha256, size, signature entry, manifest id/version, permission set)
BEFORE anything is written; a mismatch or an unpopulated pin writes nothing. Only the dedicated Disposable-Browsing ESR install is meant
to hold uBO; keep the Wallet Vault on a SEPARATE install directory that never has this file."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gecko"))
import ubo_pin  # noqa: E402


def fetch(url: str, limit: int) -> bytes:
    if not url.startswith("https://addons.mozilla.org/"):
        raise ubo_pin.PinError("refusing to download from anywhere but https://addons.mozilla.org/")
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "foxedge-pin-fetch"}), timeout=60) as reply:
        data = reply.read(limit + 1)
    if len(data) > limit:
        raise ubo_pin.PinError(f"download larger than the pinned size ({limit} bytes); refusing")
    return data


def target_dir(firefox: Path) -> Path:
    return Path(os.path.realpath(firefox)).parent / "distribution" / "extensions"


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--firefox", required=True, type=Path, help="the Firefox binary of the DEDICATED browsing install")
    cli.add_argument("--xpi", type=Path, help="verify and stage this local file instead of downloading")
    cli.add_argument("--apply", action="store_true")
    cli.add_argument("--remove", action="store_true")
    args = cli.parse_args(argv)
    try:
        pin = ubo_pin.load_pin()
        folder = target_dir(args.firefox)
        target = folder / pin["stage_name"]
        if args.remove:
            if target.is_file() and not target.is_symlink():
                target.unlink()
                print(f"removed {target}")
            else:
                print(f"nothing staged at {target}")
            return 0
        data = args.xpi.read_bytes() if args.xpi else fetch(pin["amo_url"], pin["size_bytes"])
        ubo_pin.verify_xpi_bytes(data, pin)
    except (ubo_pin.PinError, OSError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 1
    print(f"verified uBlock Origin {pin['version']} sha256 {pin['sha256']} ({len(data)} bytes, {pin['license']})")
    if not args.apply:
        print(f"dry run: would stage {target}")
        return 0
    if (folder / "..").resolve().name != "distribution" or os.path.lexists(folder) and (folder.is_symlink() or not folder.is_dir()):
        print(f"REFUSED: {folder} is not a plain distribution/extensions folder", file=sys.stderr)
        return 1
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / (pin["stage_name"] + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    print(f"staged {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
