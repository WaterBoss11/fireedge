"""[NEW DRAFT] Pinned uBlock Origin: the declarative pin, the XPI verifier and the exact policy shapes the guard accepts.
Standard library only. Nothing here touches the network; scripts/fetch_pinned_ubo.py is the only downloader and is never run at launch.
Fail closed: an unreadable pin, a sha256 that is not 64 hex digits (UNVERIFIED_OFFLINE), a hash or manifest mismatch, an unexpected
permission, or any policy shape other than the ones below is refused."""
from __future__ import annotations

import hashlib
import io
import json
import re
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = ROOT / "distribution" / "pinned_extensions.json"
UBO_ID = "uBlock0@raymondhill.net"
# Stock default uBO filter lists only: a custom set would make every FoxEdge user's blocking identical and unique among uBO users.
STOCK_FILTER_LISTS = ("user-filters", "ublock-filters", "ublock-badware", "ublock-privacy", "ublock-abuse", "ublock-unbreak",
                      "easylist", "easyprivacy", "urlhaus-1", "plowe-0")
# Exactly these ExtensionSettings entries are accepted for uBO, and only when the caller opted in (--with-ubo).
UBO_ENTRY_STAGED = {"installation_mode": "allowed", "private_browsing": True}
UBO_ENTRY_FORCED = {"installation_mode": "force_installed", "updates_disabled": True, "private_browsing": True}
UBO_ENTRIES = (UBO_ENTRY_STAGED, UBO_ENTRY_FORCED)
_HEX64 = re.compile(r"[0-9a-f]{64}")


class PinError(ValueError):
    pass


def load_pin(path: Path = PIN_FILE, ext_id: str = UBO_ID) -> dict:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        pin = doc["extensions"][ext_id]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise PinError(f"pinned extension file unreadable ({type(error).__name__}); refusing") from error
    need = ("id", "version", "amo_url", "sha256", "size_bytes", "min_firefox_version", "license", "release_date", "expected_permissions", "stage_name")
    missing = [k for k in need if k not in pin]
    if missing or pin["id"] != ext_id:
        raise PinError(f"pin for {ext_id} is incomplete or names another id: missing {missing}")
    if not isinstance(pin["sha256"], str) or not _HEX64.fullmatch(pin["sha256"]):
        raise PinError(f"pin for {ext_id} has no verified sha256 ({pin['sha256']!r}); refusing until it is populated")
    if not str(pin["amo_url"]).startswith("https://addons.mozilla.org/"):
        raise PinError("pin amo_url must be an https://addons.mozilla.org/ URL")
    return pin


def verify_xpi_bytes(data: bytes, pin: dict) -> dict:
    """Hash first, then the manifest. Returns the parsed manifest. Raises PinError on any difference."""
    digest = hashlib.sha256(data).hexdigest()
    if digest != pin["sha256"]:
        raise PinError(f"sha256 mismatch: got {digest}, pinned {pin['sha256']}")
    if len(data) != pin["size_bytes"]:
        raise PinError(f"size mismatch: got {len(data)}, pinned {pin['size_bytes']}")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            bad = [n for n in z.namelist() if n.startswith(("/", "\\")) or ".." in Path(n.replace("\\", "/")).parts or ":" in n.split("/")[0]]
            if bad:
                raise PinError(f"archive entries escape the extension folder: {bad[:3]}")
            if not any(n.startswith("META-INF/") and n.endswith(".rsa") for n in z.namelist()):
                raise PinError("archive carries no Mozilla signature (META-INF/*.rsa)")
            manifest = json.loads(z.read("manifest.json"))
    except PinError:
        raise
    except (zipfile.BadZipFile, KeyError, ValueError) as error:
        raise PinError(f"not a readable XPI ({type(error).__name__})") from error
    gecko = (manifest.get("browser_specific_settings") or manifest.get("applications") or {}).get("gecko", {})
    if gecko.get("id") != pin["id"]:
        raise PinError(f"manifest id {gecko.get('id')!r} is not {pin['id']!r}")
    if manifest.get("version") != pin["version"]:
        raise PinError(f"manifest version {manifest.get('version')!r} is not {pin['version']!r}")
    if manifest.get("manifest_version") != pin.get("manifest_version", 2):
        raise PinError("manifest_version changed")
    if gecko.get("strict_min_version") != pin["min_firefox_version"]:
        raise PinError(f"strict_min_version {gecko.get('strict_min_version')!r} differs from the pin")
    perms = sorted(manifest.get("permissions", []))
    extra = sorted(set(perms) - set(pin["expected_permissions"]))
    if extra or perms != sorted(pin["expected_permissions"]) or manifest.get("host_permissions") or manifest.get("optional_permissions"):
        raise PinError(f"permission delta against the pin: extra={extra} missing={sorted(set(pin['expected_permissions']) - set(perms))}")
    return manifest


# uBO's own updater (filter lists + public-suffix list) contacts ~8 third-party hosts a few seconds after every first start. Measured with
# scripts/ubo_live_check.py: the managed setting below stops ALL of them (0 hosts) while blocking keeps working. It must be the exact STRING pair
# ["autoUpdate", "false"]; the boolean form is not what uBO's managed-storage reader expects, and nothing else is accepted in userSettings.
# Trade-off: the lists stay at the bundled copy of the pinned version (stale between re-pins); see docs/UBO_UPDATE_POLICY.md.
UBO_USER_SETTINGS = [["autoUpdate", "false"]]
UBO_MANAGED_STORAGE = {"userSettings": UBO_USER_SETTINGS}
UBO_LIST_HOSTS = ("ublockorigin.github.io", "ublockorigin.pages.dev", "cdn.jsdelivr.net", "raw.githubusercontent.com", "malware-filter.gitlab.io",
                  "curbengh.github.io", "pgl.yoyo.org", "publicsuffix.org", "easylist.to")


def filter_list_findings(label: str, third_party) -> list[str]:
    """3rdparty is accepted ONLY as {"Extensions": {UBO_ID: {"userSettings": [["autoUpdate","false"]]?, "toOverwrite": {"filterLists": [stock tokens]}?}}}."""
    if not isinstance(third_party, dict) or set(third_party) != {"Extensions"}:
        return [f"{label}: 3rdparty must contain only Extensions"]
    exts = third_party["Extensions"]
    if not isinstance(exts, dict) or set(exts) != {UBO_ID}:
        return [f"{label}: 3rdparty.Extensions may only configure {UBO_ID}"]
    storage = exts[UBO_ID]
    if not isinstance(storage, dict) or not storage or not set(storage) <= {"toOverwrite", "userSettings"}:
        return [f"{label}: uBO managed storage may only set userSettings autoUpdate=\"false\" and toOverwrite.filterLists"]
    found = []
    if "userSettings" in storage and _canon(storage["userSettings"]) != _canon(UBO_USER_SETTINGS):
        found.append(f"{label}: userSettings must be exactly {UBO_USER_SETTINGS}")
    if "toOverwrite" in storage:
        over = storage["toOverwrite"]
        if not isinstance(over, dict) or set(over) != {"filterLists"}:
            return found + [f"{label}: toOverwrite may only set filterLists (no trustedSiteDirectives, scriptlets or custom filters)"]
        lists = over["filterLists"]
        if not isinstance(lists, list) or not lists or any(not isinstance(t, str) for t in lists):
            return found + [f"{label}: filterLists must be a non-empty list of stock tokens"]
        unknown = [t for t in lists if t not in STOCK_FILTER_LISTS]
        if unknown or len(set(lists)) != len(lists):
            found.append(f"{label}: filterLists holds non-stock or repeated tokens {unknown[:3]}; only {list(STOCK_FILTER_LISTS)} are accepted")
    return found


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True)               # 1 != true here, unlike Python's 1 == True


def ubo_policy_findings(label: str, entry, third_party=None) -> list[str]:
    """Findings for the uBO ExtensionSettings entry (and optional 3rdparty) when the caller opted in with --with-ubo."""
    found = []
    if not isinstance(entry, dict) or _canon(entry) not in {_canon(e) for e in UBO_ENTRIES}:
        found.append(f"{label}: policy entry for {UBO_ID} must be exactly {UBO_ENTRY_STAGED} or {UBO_ENTRY_FORCED}")
    if third_party:
        found += filter_list_findings(label, third_party)
    return found


def staged_findings(folder: Path, pin: dict | None = None) -> list[str]:
    """`<install>/distribution/extensions` may hold exactly the verified pinned uBO XPI and nothing else."""
    folder = Path(folder)
    try:
        pin = pin or load_pin()
    except PinError as error:
        return [f"{folder}: {error}"]
    found = []
    for item in sorted(folder.iterdir()):
        if item.name != pin["stage_name"] or not item.is_file() or item.is_symlink():
            found.append(f"{item}: only the pinned {pin['stage_name']} may be staged here")
            continue
        try:
            verify_xpi_bytes(item.read_bytes(), pin)
        except (PinError, OSError) as error:
            found.append(f"{item}: staged uBO does not verify ({error})")
    return found
