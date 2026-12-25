"""Build an unsigned developer package in a fresh Linux or macOS checkout."""
from pathlib import Path
import argparse
import os
import platform
import shutil
import subprocess
import sys
from prepare import prepare, require, UPSTREAM, git


def build(source, *, wallet_lab=False):
    source = source.resolve(strict=True)
    require(sys.platform in ("linux", "darwin"), "Use Linux or macOS")
    require(platform.machine().lower() in ("aarch64", "arm64", "x86_64"), "Unsupported CPU")
    require(git(source, "rev-parse", "HEAD") == UPSTREAM["revision"], "Wrong engine commit")
    require(git(source, "rev-parse", "--show-toplevel") == str(source), "Expected checkout root")
    require(git(source, "config", "--get", "--default=false", "core.sparseCheckout") == "false",
            "Full checkout required")
    require((source / "mach").is_file(), "mach missing")
    require(not (source / "obj-foxedge-gecko").exists(), "Use a fresh object directory")
    require(shutil.disk_usage(source).free >= 30 * 1024**3, "Need at least 30 GiB free")
    prepare(source)
    if wallet_lab:
        from wallet_test import stage
        stage(source)
    env = dict(os.environ, MOZCONFIG=str(source / "mozconfig.foxedge"))
    for command in ("build", "package"):
        subprocess.run([str(source / "mach"), command], cwd=source, env=env, check=True)
    dist = source / "obj-foxedge-gecko" / "dist"
    suffix = "*.dmg" if sys.platform == "darwin" else "*.tar.*"
    packages = [p for p in dist.glob(suffix) if p.is_file() and p.stat().st_size > 0]
    require(bool(packages), "No desktop package produced")
    if wallet_lab:
        verifier = Path(__file__).resolve().with_name('verify_wallet.py')
        subprocess.run([str(source / "mach"), "python", str(verifier)], cwd=source, env=env, check=True)
    for package in packages:
        print("Unverified developer package", package)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("--wallet-lab", action="store_true", help="Include and verify the offline payment action")
    args = cli.parse_args()
    build(args.source, wallet_lab=args.wallet_lab)
