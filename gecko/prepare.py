"""Prepare the reviewed, pinned Firefox source fork. Never modifies an installed browser."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
UPSTREAM = json.loads((HERE / "upstream.json").read_text())
PREFS = json.loads((HERE / "privacy.json").read_text())
ADDON_ID = "foxedge-newtab@fireedge.invalid"
SOURCE_FILES = (
    "browser/moz.configure", "browser/extensions/moz.build",
    "browser/themes/shared/browser-shared.css",
    "browser/config/version_display.txt",
    "browser/branding/unofficial/configure.sh",
    "browser/branding/unofficial/locales/en-US/brand.ftl",
    "browser/branding/unofficial/locales/en-US/brand.properties",
    "browser/branding/unofficial/pref/firefox-branding.js",
)
# Offline tools, shipped inside the new-tab add-on under tools/ (their own CSP is the add-on's CSP; no network).
TOOL_ASSETS = (
    "metadata_scrubber.html", "metadata_scrubber.css", "metadata_scrubber.js", "metadata_scrubber_ui.js",
    "link_cleaner.html", "link_cleaner.css", "link_cleaner.js", "link_cleaner_ui.js",
    # Daily Driver only: the new-tab link carries class mode-daily, and the OPSEC start page ships neither link nor files.
    "wallet-bridge.html", "wallet_bridge.css", "wallet_bridge.js", "wallet_bridge_ui.js",
)
ASSETS = (
    "index.html", "address.js", "app.js", "style.css", "manrope.woff2",
    "OFL.txt", "edge-16.png", "edge-32.png", "edge-48.png",
    "edge-128.png", "edge-256.png",
)

def require(condition: bool, detail: str):
    if not condition:
        raise ValueError(detail)

def replace_once(text: str, old: str, new: str) -> str:
    require(text.count(old) == 1, "Upstream patch context did not match: " + old)
    return text.replace(old, new, 1)

def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")

def write(path: Path, data: str):
    path.write_text(data, encoding="utf-8", newline="\n")

def manifest() -> dict:
    # No sites, history, credentials, native messaging or clipboard permissions.
    return {
        "manifest_version": 3, "name": "FoxEdge New Tab", "version": "2.0.0",
        "description": "Local FoxEdge start page and shortcuts.",
        "browser_specific_settings": {"gecko": {
            "id": ADDON_ID, "strict_min_version": "153.0",
            "data_collection_permissions": {"required": ["none"]},
        }},
        "icons": {"16": "edge-16.png", "32": "edge-32.png", "48": "edge-48.png",
                  "128": "edge-128.png"},
        "chrome_url_overrides": {"newtab": "index.html"},
        "content_security_policy": {"extension_pages":
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; "
            "font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; "
            "form-action 'none'"},
    }

def addon_files(repo: Path = REPO) -> dict[str, bytes]:
    files = {name: (repo / "newtab" / name).read_bytes() for name in ASSETS}
    files.update({"tools/" + name: (repo / "tools" / name).read_bytes() for name in TOOL_ASSETS})
    js = files["app.js"].decode("utf-8")
    js = replace_once(js, "Use Tor Browser for .onion sites. In FoxEdge, press Ctrl+Shift+P.",
                      "Open official Tor Browser separately for .onion sites.")
    files["app.js"] = js.encode("utf-8")
    files["manifest.json"] = (json.dumps(manifest(), indent=2) + "\n").encode()
    return files

def make_xpi(path: Path, repo: Path = REPO):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in sorted(addon_files(repo).items()):
            archive.writestr(name, content)

def ico(repo: Path = REPO) -> bytes:
    # Windows supports PNG-encoded ICO entries. Use the project's own supplied artwork.
    images = []
    for size in (16, 32, 48, 128, 256):
        image = (repo / "newtab" / f"edge-{size}.png").read_bytes()
        require(image[:8] == b"\x89PNG\r\n\x1a\n", "Invalid icon asset")
        require(struct.unpack(">II", image[16:24]) == (size, size), "Incorrect icon size")
        images.append((size, image))
    offset = 6 + 16 * len(images)
    entries, data = [], []
    for size, image in images:
        entries.append(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0,
                                   1, 32, len(image), offset))
        offset += len(image)
        data.append(image)
    return struct.pack("<HHH", 0, 1, len(images)) + b"".join(entries + data)

def git(source: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(source), *args],
                                   text=True, encoding="utf-8").strip()

def prepare(source: Path, repo: Path = REPO):
    source = source.resolve()
    require(source != repo.resolve() and source not in repo.resolve().parents,
            "Use a separate upstream source checkout")
    require(git(source, "rev-parse", "HEAD") == UPSTREAM["revision"],
            "Wrong upstream revision")
    require(git(source, "status", "--porcelain", "--untracked-files=all") == "",
            "Upstream checkout must be clean")
    require(read(source / "browser/config/version_display.txt").strip() == UPSTREAM["version"],
            "Wrong Firefox ESR version")
    # Validate all patch contexts and assets before changing anything.
    orig = {p: read(source / p) for p in SOURCE_FILES}
    target = source / "browser/branding/foxedge"
    ext = source / "browser/extensions/foxedge-newtab"
    config = source / "mozconfig.foxedge"
    require(not any(p.exists() for p in (target, ext, config)), "Overlay already exists")
    patch = replace_once(orig["browser/moz.configure"],
                         'imply_option("MOZ_APP_VENDOR", "Mozilla")',
                         'imply_option("MOZ_APP_VENDOR", "FoxEdge")')
    patch = replace_once(patch, '{ec8030f7-c20a-464f-9b0e-13a3a9e97384}',
                         '{e11cbb1e-0c77-416d-adf6-a3c47b9c027b}')
    ext_build = replace_once(orig["browser/extensions/moz.build"], '    "newtab",',
                             '    "newtab",\n    "foxedge-newtab",')
    brand = replace_once(orig["browser/branding/unofficial/configure.sh"],
                         "MOZ_APP_DISPLAYNAME=Nightly", 'MOZ_APP_DISPLAYNAME="FoxEdge Gecko Labs"')
    brand_ftl = orig["browser/branding/unofficial/locales/en-US/brand.ftl"]
    for key in ("-brand-shorter-name", "-brand-short-name", "-brand-shortcut-name", "-brand-full-name"):
        brand_ftl = replace_once(brand_ftl, key + " = Nightly", key + " = FoxEdge")
    brand_ftl = replace_once(brand_ftl, "-brand-product-name = Firefox", "-brand-product-name = FoxEdge")
    brand_ftl = replace_once(brand_ftl, "-vendor-short-name = Mozilla", "-vendor-short-name = FoxEdge")
    brand_props = orig["browser/branding/unofficial/locales/en-US/brand.properties"]
    for key in ("brandShorterName", "brandShortName", "brandFullName"):
        brand_props = replace_once(brand_props, key + "=Nightly", key + "=FoxEdge")
    newtab = addon_files(repo)
    icon = ico(repo)
    prefs = "\n".join("pref(" + json.dumps(k) + ", " + json.dumps(v) + ");" for k, v in PREFS.items())
    # Clone unofficial (not Mozilla's official trademarked channel) branding.
    # Additional branding assets need review before redistribution.
    shutil.copytree(source / "browser/branding/unofficial", target)
    write(target / "configure.sh", brand)
    write(target / "locales/en-US/brand.ftl", brand_ftl)
    write(target / "locales/en-US/brand.properties", brand_props)
    write(target / "pref/firefox-branding.js",
          orig["browser/branding/unofficial/pref/firefox-branding.js"] +
          "\n// FoxEdge Gecko Labs defaults.\n" + prefs + "\n")
    (target / "firefox.ico").write_bytes(icon)
    (target / "firefox64.ico").write_bytes(icon)
    for size in (16, 32, 48, 128, 256):
        shutil.copyfile(repo / "newtab" / f"edge-{size}.png", target / f"default{size}.png")
    write(source / "browser/moz.configure", patch)
    write(source / "browser/extensions/moz.build", ext_build)
    ext.mkdir()
    (ext / "extension").mkdir()
    for name, content in newtab.items():
        target_file = ext / "extension" / name
        target_file.parent.mkdir(parents=True, exist_ok=True)          # names like tools/metadata_scrubber.html live in a subfolder
        target_file.write_bytes(content)
    write(ext / "moz.build", 'JAR_MANIFESTS += ["jar.mn"]\n')
    write(ext / "jar.mn", "browser.jar:\n    builtin-addons/foxedge-newtab/ (extension/**)\n")
    write(source / "browser/themes/shared/browser-shared.css",
          orig["browser/themes/shared/browser-shared.css"] + "\n" + read(HERE / "toolbar.css"))
    write(config, read(HERE / "mozconfig"))
    print("PASS Prepared FoxEdge source overlay at pinned Firefox ESR " + UPSTREAM["version"])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--source", type=Path)
    p.add_argument("--xpi", type=Path)
    a = p.parse_args()
    if bool(a.source) == bool(a.xpi):
        p.error("Choose exactly one of --source or --xpi")
    if a.source:
        prepare(a.source)
    else:
        make_xpi(a.xpi)
