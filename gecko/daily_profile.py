#!/usr/bin/env python3
"""[NEW DRAFT] FoxEdge Daily Driver profile provisioning: per-profile extensions, no install-wide policy. Stdlib only.

Why this exists: an enterprise `policies.json` that installs add-ons applies to EVERY profile of the Firefox install, so
Strict OPSEC Mode could not share a binary with the Daily Driver, and writing into `Firefox.app/Contents/Resources/
distribution` breaks the macOS code signature. Here the extensions live in ONE profile directory instead:

  <profile>/extensions/<id>.xpi   sideloaded add-ons (Firefox verifies their Mozilla signature when it loads them)
  <profile>/user.js               privacy.json + a managed block of extension prefs (your own lines outside it are kept)
  <profile>/foxedge-daily.lock.json   sha256 of each add-on; a changed file is refused unless --update

OPSEC Mode starts a different, ephemeral profile with -no-remote, so none of this loads there. One signed binary serves both.

Network: only with --fetch, and only https to addons.mozilla.org / addons.cdn.mozilla.net (official signed releases).
Without --fetch you pass XPIs you already downloaded. Nothing is vendored in this repository.

  python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --fetch
  python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --ublock u.xpi --sponsorblock s.xpi
  python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --print-prefs        # creates nothing
  python3 gecko/daily_profile.py --emit-managed-storage DIR                    # uBlock Origin settings JSON, to place yourself

FireEdge Wallet: the repo's review build is UNSIGNED, so it is skipped by default. --dev-unsigned-wallet installs it into
this profile only and turns `xpinstall.signatures.required` off IN THAT PROFILE (all of its add-ons lose signature checks).

Limits: a sideloaded add-on is not allowed in private windows until you tick "Run in Private Windows" once in about:addons.
Signature validity is checked by Firefox, not here (this script only checks that signature files are present).
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

import proxy

HERE = Path(__file__).resolve().parent
OPSEC_MARKER = ".foxedge-opsec-ephemeral"            # must equal opsec_launcher.MARKER (tested)
UBO, SPONSORBLOCK, WALLET = "uBlock0@raymondhill.net", "sponsorBlocker@ajay.app", "fireedge-wallet-labs@fireedge.invalid"
OPSEC_BUTTON = "foxedge-opsec-button@fireedge.invalid"          # our own toolbar add-on (gecko/opsec-button), unsigned
EXTENSIONS = {
    UBO: {"name": "uBlock Origin", "amo": "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi", "signed": True},
    SPONSORBLOCK: {"name": "SponsorBlock", "amo": "https://addons.mozilla.org/firefox/downloads/latest/sponsorblock/latest.xpi", "signed": True},
    WALLET: {"name": "FireEdge Wallet", "amo": None, "signed": False},
    OPSEC_BUTTON: {"name": "FoxEdge OPSEC button", "amo": None, "signed": False},
}
FETCH_HOSTS = ("addons.mozilla.org", "addons.cdn.mozilla.net")
MAX_XPI = 64 * 1024 * 1024
LOCK = "foxedge-daily.lock.json"
BEGIN, END = "// >>> foxedge-daily (managed block, do not edit) >>>", "// <<< foxedge-daily <<<"
# Daily Driver extension prefs. 14 = auto-enable ONLY add-ons in the profile folder; user/app/system scopes stay disabled.
EXTENSION_PREFS = {"extensions.autoDisableScopes": 14, "xpinstall.enabled": True}
UNSIGNED_PREFS = {"xpinstall.signatures.required": False}


class ProvisionError(Exception):
    pass


def load_privacy() -> dict:
    return json.loads((HERE / "privacy.json").read_text(encoding="utf-8"))


def daily_prefs(unsigned_wallet: bool = False) -> dict:
    """privacy.json + extension prefs. Any disagreement between the layers is an error."""
    out = dict(load_privacy())
    for layer in (EXTENSION_PREFS, UNSIGNED_PREFS if unsigned_wallet else {}):
        for key, value in layer.items():
            if key in out and (out[key] != value or type(out[key]) is not type(value)):
                raise ProvisionError(f"privacy.json and the extension prefs disagree on {key}")
            out[key] = value
    return out


def validate_xpi(path: Path, ext_id: str, require_signature: bool) -> str:
    """Return the sha256 of a well-formed XPI for `ext_id`, or raise. Does not verify the signature itself."""
    try:
        size = path.stat().st_size
    except OSError as error:
        raise ProvisionError(f"{path}: {error}")
    if size > MAX_XPI or size < 100:
        raise ProvisionError(f"{path}: implausible size {size}")
    data = path.read_bytes()
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            bad = [n for n in names if n.startswith(("/", "\\")) or ".." in Path(n).parts or "\\" in n]
            if bad:
                raise ProvisionError(f"{path}: unsafe entry names {bad[:3]}")
            manifest = json.loads(z.read("manifest.json").decode("utf-8-sig"))
    except (zipfile.BadZipFile, KeyError, ValueError, UnicodeError) as error:
        raise ProvisionError(f"{path}: not a valid WebExtension XPI ({type(error).__name__})")
    gecko = (manifest.get("browser_specific_settings") or manifest.get("applications") or {}).get("gecko") or {}
    if gecko.get("id") != ext_id:
        raise ProvisionError(f"{path}: add-on id is {gecko.get('id')!r}, expected {ext_id!r}")
    if require_signature and not {"META-INF/mozilla.rsa", "META-INF/mozilla.sf"} <= set(names):
        raise ProvisionError(f"{path}: no Mozilla signature files; refusing an unsigned build of {ext_id}")
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, opener=None) -> bytes:
    """Download an official AMO release. https and the AMO hosts only, on every redirect hop too."""
    import urllib.request
    from urllib.parse import urlsplit

    def check(u):
        parts = urlsplit(u)
        if parts.scheme != "https" or parts.hostname not in FETCH_HOSTS:
            raise ProvisionError(f"refusing to fetch {u!r}: only https from {', '.join(FETCH_HOSTS)}")

    class Guard(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            check(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    check(url)
    open_ = opener or urllib.request.build_opener(Guard).open
    with open_(urllib.request.Request(url, headers={"User-Agent": "foxedge-daily-profile"}), timeout=60) as response:
        check(response.geturl())
        data = response.read(MAX_XPI + 1)
    if len(data) > MAX_XPI:
        raise ProvisionError(f"{url}: download is larger than {MAX_XPI} bytes")
    return data


def _managed_block(prefs: dict) -> str:
    return BEGIN + "\n" + proxy.render(prefs, "user") + END + "\n"


def merge_user_js(existing: str, prefs: dict) -> str:
    """Replace our managed block, keep every other line. Two blocks or a half block are an error."""
    if existing.count(BEGIN) != existing.count(END) or existing.count(BEGIN) > 1:
        raise ProvisionError("user.js has a damaged or duplicated foxedge-daily block; fix it by hand")
    block = _managed_block(prefs)
    if BEGIN in existing:
        head, rest = existing.split(BEGIN, 1)
        tail = rest.split(END, 1)[1].lstrip("\n")
        return head + block + tail
    return existing + ("" if not existing or existing.endswith("\n") else "\n") + block


def _atomic_write(path: Path, data: bytes, mode=0o600) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".fe-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def provision(profile: Path, xpis: dict, unsigned_wallet: bool = False, update: bool = False) -> dict:
    """Install `xpis` ({ext_id: Path}) into `profile`. Returns a report. Nothing is written until everything validated."""
    profile = Path(profile)
    if (profile / OPSEC_MARKER).exists():
        raise ProvisionError("this is an OPSEC ephemeral profile; the Daily Driver is provisioned into its own profile only")
    unknown = set(xpis) - set(EXTENSIONS)
    if unknown:
        raise ProvisionError(f"unknown extension ids {sorted(unknown)}")
    unsigned = sorted(e for e in xpis if not EXTENSIONS[e]["signed"])
    if unsigned and not unsigned_wallet:
        raise ProvisionError(f"{unsigned} are unsigned builds; pass --dev-unsigned to accept the trade-off "
                             "(signature checks are then off in this profile)")
    hashes = {ext: validate_xpi(Path(path), ext, EXTENSIONS[ext]["signed"]) for ext, path in xpis.items()}
    prefs = daily_prefs(bool(unsigned))
    lock_path = profile / LOCK
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.exists() else {}
    except (OSError, ValueError):
        raise ProvisionError(f"{lock_path} is unreadable")
    changed = [e for e, h in hashes.items() if lock.get(e) not in (None, h)]
    if changed and not update:
        raise ProvisionError(f"add-on file changed since the last run for {changed}; re-run with --update after you checked it")
    user_js = profile / "user.js"
    merged = merge_user_js(user_js.read_text(encoding="utf-8") if user_js.exists() else "", prefs)   # may raise: before any write
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    (profile / "extensions").mkdir(mode=0o700, exist_ok=True)
    for ext, path in xpis.items():
        _atomic_write(profile / "extensions" / f"{ext}.xpi", Path(path).read_bytes())
    _atomic_write(user_js, merged.encode("utf-8"))
    _atomic_write(lock_path, (json.dumps({**lock, **hashes}, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return {"profile": str(profile), "installed": hashes, "unsigned_wallet": WALLET in xpis and bool(unsigned),
            "unsigned_addons": unsigned}


def managed_storage_document() -> dict:
    data = json.loads((HERE / "ublock-managed-storage.json").read_text(encoding="utf-8"))["data"]
    return {"name": UBO, "description": "FoxEdge Daily Driver uBlock Origin settings", "type": "storage", "data": data}


def emit_managed_storage(folder: Path) -> Path:
    """Write uBlock Origin's managed-storage JSON to a NEW folder. Placing it (per user, not per install) is yours to do."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    path = folder / f"{UBO}.json"
    path.write_text(json.dumps(managed_storage_document(), indent=2) + "\n", encoding="utf-8")
    return path


MANAGED_STORAGE_HINT = {"darwin": "~/Library/Application Support/Mozilla/ManagedStorage/",
                        "linux": "~/.mozilla/managed-storage/", "win32": "registry key (see Mozilla docs); not automated"}


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    cli.add_argument("--profile", type=Path, help="Daily Driver profile directory (created if missing)")
    cli.add_argument("--fetch", action="store_true", help="download uBlock Origin and SponsorBlock from addons.mozilla.org")
    cli.add_argument("--ublock", type=Path, metavar="XPI")
    cli.add_argument("--sponsorblock", type=Path, metavar="XPI")
    cli.add_argument("--wallet", type=Path, metavar="XPI", help="default with --dev-unsigned-wallet: dist/FireEdge-Wallet-Review.xpi")
    cli.add_argument("--opsec-button", action="store_true", help="also install the 1-click OPSEC toolbar button (unsigned, needs --dev-unsigned)")
    cli.add_argument("--dev-unsigned", "--dev-unsigned-wallet", dest="dev_unsigned_wallet", action="store_true",
                     help="accept unsigned add-ons (wallet review build, OPSEC button): signature checks go OFF in this profile")
    cli.add_argument("--update", action="store_true", help="accept changed add-on files (new versions)")
    cli.add_argument("--print-prefs", action="store_true", help="print the user.js block and exit; creates nothing")
    cli.add_argument("--emit-managed-storage", type=Path, metavar="DIR")
    cli.add_argument("--launch", metavar="FIREFOX", help="after provisioning, start this Firefox on the profile (-no-remote)")
    args = cli.parse_args(argv)
    try:
        if args.print_prefs:
            sys.stdout.write(_managed_block(daily_prefs(args.dev_unsigned_wallet)))
            return 0
        if args.emit_managed_storage:
            print("wrote", emit_managed_storage(args.emit_managed_storage))
            print("place it per user, e.g. " + MANAGED_STORAGE_HINT.get(sys.platform, MANAGED_STORAGE_HINT["linux"]), file=sys.stderr)
            return 0
        if not args.profile:
            cli.error("--profile is required")
        xpis, tmp = {}, None
        try:
            if args.fetch:
                tmp = Path(tempfile.mkdtemp(prefix="foxedge-fetch-"))
                for ext in (UBO, SPONSORBLOCK):
                    target = tmp / f"{ext}.xpi"
                    target.write_bytes(fetch(EXTENSIONS[ext]["amo"]))
                    xpis[ext] = target
            for ext, path in ((UBO, args.ublock), (SPONSORBLOCK, args.sponsorblock)):
                if path:
                    xpis[ext] = path
            if args.wallet or (args.dev_unsigned_wallet and not args.opsec_button):
                xpis[WALLET] = args.wallet or HERE.parent / "dist" / "FireEdge-Wallet-Review.xpi"
            if args.opsec_button:
                import opsec_ui
                tmp = tmp or Path(tempfile.mkdtemp(prefix="foxedge-fetch-"))
                xpis[OPSEC_BUTTON] = opsec_ui.build_button_xpi(tmp / "opsec-button.xpi")
            if any(not EXTENSIONS[e]["signed"] for e in xpis):
                print("WARNING: signature checks are OFF for every add-on in this profile.", file=sys.stderr)
            if not xpis:
                cli.error("nothing to install: pass --fetch, --ublock/--sponsorblock, or --dev-unsigned-wallet")
            report = provision(args.profile, xpis, args.dev_unsigned_wallet, args.update)
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        print(json.dumps(report, indent=2))
        print("Private windows: tick 'Run in Private Windows' for each add-on once in about:addons.", file=sys.stderr)
        if args.launch:
            return subprocess.call([args.launch, "-no-remote", "-profile", str(args.profile)], shell=False)
        print(f"Start it with: firefox -no-remote -profile {args.profile}", file=sys.stderr)
        return 0
    except (ProvisionError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
