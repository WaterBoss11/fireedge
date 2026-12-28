"""[NEW DRAFT] Extension lockdown policy for a Firefox INSTALL (`<install>/distribution/policies.json`), never a profile.
Blocks every extension except the two FoxEdge ones, whose ids are read from their manifests (never typed twice).
It sets only ExtensionSettings (+ optional BlockAboutAddons): no Proxy, Preferences, DNS-over-HTTPS or Certificates key, so the
OPSEC launcher's policy guard (opsec_launcher.policy_findings) accepts it and still refuses anything that could weaken the network path.
WARNING: install-wide. The Daily Driver provisions uBlock Origin / SponsorBlock per profile; this policy would block them (and the guard
refuses those ids in any policy), so install it only on a Firefox used for the wallet, the freezer and OPSEC Mode. Standard library only."""
from __future__ import annotations

import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent.parent
FREEZER_MANIFEST = ROOT / "labs" / "tab-freezer" / "manifest.json"
WALLET_XPI = ROOT / "dist" / "FireEdge-Wallet-Review.xpi"
WALLET_ID = "fireedge-wallet-labs@fireedge.invalid"        # checked against the XPI's manifest.json by the tests and by `check_ids`


def manifest_id(manifest: dict) -> str:
    """browser_specific_settings.gecko.id (or the legacy `applications`), exactly as written (a {uuid} keeps its braces)."""
    for key in ("browser_specific_settings", "applications"):
        ext_id = (manifest.get(key) or {}).get("gecko", {}).get("id")
        if isinstance(ext_id, str) and ext_id:
            return ext_id
    raise ValueError("manifest has no gecko id")


def wallet_id_from_xpi(path: Path = WALLET_XPI) -> str | None:
    if not Path(path).is_file():
        return None
    with zipfile.ZipFile(path) as z:
        return manifest_id(json.loads(z.read("manifest.json")))


def freezer_id() -> str:
    return manifest_id(json.loads(FREEZER_MANIFEST.read_text(encoding="utf-8")))


def check_ids(xpi: Path = WALLET_XPI) -> tuple[str, str]:
    """(wallet id, freezer id). If the wallet XPI is built, its manifest id must equal WALLET_ID or this raises."""
    found = wallet_id_from_xpi(xpi)
    if found is not None and found != WALLET_ID:
        raise ValueError(f"wallet XPI id {found!r} does not match {WALLET_ID!r}")
    return WALLET_ID, freezer_id()


def build_policy(block_about_addons: bool = False, xpi: Path = WALLET_XPI, with_ubo: bool = False) -> dict:
    wallet, freezer = check_ids(xpi)
    settings = {"*": {"installation_mode": "blocked"},
                wallet: {"installation_mode": "allowed"},
                freezer: {"installation_mode": "allowed"}}
    if with_ubo:                                   # the dedicated Disposable-Browsing install only; never the Wallet Vault install
        import ubo_pin
        ubo_pin.load_pin()                          # fail closed on an unpopulated pin
        settings[ubo_pin.UBO_ID] = dict(ubo_pin.UBO_ENTRY_STAGED)
    policies: dict = {"ExtensionSettings": settings}
    if with_ubo:                                    # silences uBO's own list updater (0 third-party hosts at start; measured)
        policies["3rdparty"] = {"Extensions": {ubo_pin.UBO_ID: dict(ubo_pin.UBO_MANAGED_STORAGE)}}
    if block_about_addons:
        policies["BlockAboutAddons"] = True            # optional: leave off while debugging an ESR build locally
    return {"policies": policies}


def render(block_about_addons: bool = False, xpi: Path = WALLET_XPI, with_ubo: bool = False) -> str:
    return json.dumps(build_policy(block_about_addons, xpi, with_ubo), indent=2) + "\n"
