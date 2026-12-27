#!/usr/bin/env python3
"""[NEW DRAFT] Deterministic SHA256SUMS for a release directory. Stdlib only.

    make_release_manifest.py --dir release --out release/SHA256SUMS --require FoxEdge-Setup.exe
    make_release_manifest.py --dir release --check release/SHA256SUMS

Same files in, same bytes out: names sorted bytewise, "<sha256>  <name>" lines, LF endings, no timestamps. The manifest
covers dist/FireEdge-Wallet-Review.xpi (added unless --no-xpi), and any file named like it must match the hash
recorded in dist/SHA256SUMS. Names must be plain (no spaces, control characters, slashes or a leading '-' or '*') so that
`sha256sum -c` and `Get-FileHash` comparisons are unambiguous. Symlinks and non-regular files are refused.
The manifest never lists itself or its signature.
"""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
XPI_NAME = "FireEdge-Wallet-Review.xpi"
SAFE_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+~-]{0,199}\Z")
NEVER_LISTED = ("SHA256SUMS", "SHA256SUMS.asc", "SHA256SUMS.sig", "SHA256SUMS.txt", "fireedge-release.pub")


class ManifestError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _plain_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ManifestError(f"{path.name}: not a regular file (links and directories are refused)")
    return path


def recorded_xpi_hash(sums: Path) -> str:
    """The hash the repository records for the review add-on (dist/SHA256SUMS)."""
    for line in sums.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  " + re.escape(XPI_NAME), line)
        if m:
            return m.group(1)
    raise ManifestError(f"{sums} has no entry for {XPI_NAME}")


def collect(directory: Path | None, xpi: Path | None, require: list[str], sums: Path = ROOT / "dist" / "SHA256SUMS") -> dict[str, Path]:
    found: dict[str, Path] = {}

    def add(path: Path) -> None:
        name = path.name
        if not SAFE_NAME.fullmatch(name):
            raise ManifestError(f"{name!r}: unsafe file name")
        if name in NEVER_LISTED:
            return
        if name == XPI_NAME and sha256_file(_plain_file(path)) != recorded_xpi_hash(sums):
            raise ManifestError(f"{XPI_NAME} does not match dist/SHA256SUMS; refusing to publish a different add-on")
        if name in found and found[name].resolve() != path.resolve():
            raise ManifestError(f"{name}: two different files share this name")
        found[name] = _plain_file(path)
    if directory is not None:
        if not directory.is_dir():
            raise ManifestError(f"{directory}: not a directory")
        for entry in sorted(directory.iterdir(), key=lambda p: os.fsencode(p.name)):
            if entry.is_dir() and not entry.is_symlink():
                raise ManifestError(f"{entry.name}: sub-directories are not allowed; flatten the release first")
            add(entry)
    if xpi is not None:
        add(_plain_file(xpi))
    for name in require:
        if name not in found:
            raise ManifestError(f"required file missing: {name}")
    if not found:
        raise ManifestError("nothing to list")
    return found


def render(files: dict[str, Path]) -> str:
    return "".join(f"{sha256_file(files[name])}  {name}\n" for name in sorted(files, key=os.fsencode))


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for number, line in enumerate(text.split("\n")[:-1] if text.endswith("\n") else [None], 1):
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line or "")
        if not m or not SAFE_NAME.fullmatch(m.group(2)) or m.group(2) in out:
            raise ManifestError(f"manifest line {number} is malformed or repeated")
        out[m.group(2)] = m.group(1)
    if not out or "\r" in text:
        raise ManifestError("manifest is empty or has CRLF endings")
    return out


def check(manifest: Path, directory: Path) -> list[str]:
    """Problems (empty list = OK). Extra files in the directory are reported too: a manifest must cover everything."""
    try:
        wanted = parse(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as error:
        return [f"cannot read manifest: {error}"]
    problems = []
    for name, expected in wanted.items():
        path = directory / name
        try:
            _plain_file(path)
            if sha256_file(path) != expected:
                problems.append(f"{name}: hash mismatch")
        except (ManifestError, OSError):
            problems.append(f"{name}: missing or not a regular file")
    listed = set(wanted)
    for entry in directory.iterdir():
        if entry.name not in listed and entry.name not in NEVER_LISTED:
            problems.append(f"{entry.name}: present but not in the manifest")
    return problems


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    cli.add_argument("--dir", type=Path, help="flat directory of release files (Windows and Linux builds)")
    cli.add_argument("--xpi", type=Path, default=ROOT / "dist" / XPI_NAME, help="the review add-on (default: dist/)")
    cli.add_argument("--no-xpi", action="store_true", help="do not add the add-on (tests only)")
    cli.add_argument("--require", action="append", default=[], help="a file name that must be present (repeatable)")
    cli.add_argument("--out", type=Path, help="write the manifest here (never overwrites)")
    cli.add_argument("--check", type=Path, help="verify this manifest against --dir instead of writing one")
    args = cli.parse_args(argv)
    try:
        if args.check:
            if not args.dir:
                raise ManifestError("--check needs --dir")
            problems = check(args.check, args.dir)
            for p in problems:
                print("FAIL", p, file=sys.stderr)
            print("OK" if not problems else f"{len(problems)} problem(s)")
            return 1 if problems else 0
        if not args.out:
            raise ManifestError("--out is required")
        files = collect(args.dir, None if args.no_xpi else args.xpi, args.require)
        text = render(files)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        sys.stdout.write(text)
        return 0
    except (ManifestError, OSError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
