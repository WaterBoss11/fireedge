"""[NEW DRAFT] Install the extension-lockdown policy (distribution/policies.json) into a Firefox INSTALL directory.
Dry run by default: prints where the file would go. `--apply` writes it. Never writes into a profile.
WARNING: install-wide. It blocks every add-on except the FoxEdge wallet and tab freezer, which also blocks the Daily Driver's
per-profile uBlock Origin / SponsorBlock. On macOS, writing into Firefox.app breaks its code signature, so it is refused there
unless you pass --force-macos."""
import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gecko"))
import lockdown  # noqa: E402

PROFILE_MARKERS = ("prefs.js", "user.js", "places.sqlite", "extensions.json")


def distribution_dir(firefox: Path, platform: str = sys.platform) -> Path:
    """Mozilla's install-wide policy folder: Windows `<install dir>\\distribution` (next to firefox.exe), Linux `<install>/distribution`
    (next to the firefox binary), macOS `Firefox.app/Contents/Resources/distribution` (the binary is Contents/MacOS/firefox)."""
    binary = Path(os.path.realpath(firefox))
    if platform == "darwin":
        return binary.parent.parent / "Resources" / "distribution"
    return binary.parent / "distribution"


def refuse_profile(folder: Path) -> None:
    """Never into a profile: refuse a target whose folder (or parent) looks like one or sits inside an ephemeral OPSEC profile."""
    for path in (folder, *list(folder.parents)[:3]):
        if any((path / m).exists() for m in PROFILE_MARKERS) or path.name.startswith("foxedge-opsec-") or "Profiles" in path.parts:
            raise SystemExit(f"{path} looks like a Firefox profile; this policy belongs in the install's distribution/ folder only")


WARNING = """\
================================================================================================
WARNING: this policy is INSTALL-WIDE. It BLOCKS every browser extension except the FoxEdge
wallet and tab freezer, including uBlock Origin and SponsorBlock (and the OPSEC button).
Install it ONLY into a dedicated FoxEdge Firefox ESR install, never into a Firefox you use
with the Daily Driver add-ons or for anything else.
================================================================================================"""


def install(firefox: Path, apply: bool, block_about_addons: bool, platform: str = sys.platform, force_macos: bool = False,
            confirmed: bool = False, with_ubo: bool = False) -> Path:
    print(WARNING, file=sys.stderr)
    if apply and not confirmed:
        raise SystemExit("refusing to write: add --yes-block-third-party-extensions to confirm this is a dedicated FoxEdge ESR install")
    if not Path(firefox).is_file():
        raise SystemExit(f"Firefox binary not found: {firefox}")
    if platform == "darwin" and apply and not force_macos:
        raise SystemExit("refusing to modify Firefox.app (breaks its code signature); use --force-macos if you accept that")
    folder = distribution_dir(firefox, platform)
    refuse_profile(folder)
    text = lockdown.render(block_about_addons, with_ubo=with_ubo)
    target = folder / "policies.json"
    if not apply:
        print(f"dry run: would write {target}\n{text}")
        return target
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / "policies.json.tmp"
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, target)
    print(f"wrote {target}")
    return target


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--firefox", required=True, type=Path, help="path to the Firefox binary of the install")
    cli.add_argument("--apply", action="store_true", help="write the file (default is a dry run)")
    cli.add_argument("--block-about-addons", action="store_true", help="also set BlockAboutAddons (off by default so local ESR debugging works)")
    cli.add_argument("--with-ubo", dest="with_ubo", action="store_true", default=False,
                     help="ALSO allow the pinned uBlock Origin (stage it with scripts/fetch_pinned_ubo.py). Only for the dedicated Disposable-Browsing install, never the Wallet Vault install")
    cli.add_argument("--without-ubo", dest="with_ubo", action="store_false", help="default; rewrite the policy without uBO (kill-switch)")
    cli.add_argument("--yes-block-third-party-extensions", action="store_true",
                     help="required with --apply: confirms this is a dedicated FoxEdge ESR install (uBlock Origin / SponsorBlock will be blocked)")
    cli.add_argument("--force-macos", action="store_true")
    args = cli.parse_args(argv)
    install(args.firefox, args.apply, args.block_about_addons, force_macos=args.force_macos, confirmed=args.yes_block_third_party_extensions, with_ubo=args.with_ubo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
