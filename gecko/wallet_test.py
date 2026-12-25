"""Build and exercise a separate, permission-free Gecko wallet action in hosted CI."""
import json
import os
from pathlib import Path
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "labs" / "wallet"
ID = "fireedge-wallet-labs@fireedge.invalid"
MANIFEST = {
    "manifest_version": 3, "name": "FireEdge Wallet · Offline test", "version": "0.1.0",
    "browser_specific_settings": {"gecko": {"id": ID, "strict_min_version": "153.0",
        "data_collection_permissions": {"required": ["none"]}}},
    "action": {"default_title": "FireEdge Wallet · Offline test", "default_popup": "popup.html"},
    "content_security_policy": {"extension_pages": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"}
}


def package(folder):
    subprocess.run(["pwsh", "-NoProfile", "-File", str(SOURCE / "build.ps1"), str(folder)], check=True)
    src = folder / "wallet"
    files = {name: (src / name).read_bytes() for name in (
        "panel.js", "receive.js", "base.js", "sha2.js", "sha3.js", "utils.js",
        "_md.js", "_u64.js", "qr.js", "BASE-LICENSE.txt", "HASHES-LICENSE.txt", "QR-LICENSE.txt")}
    for name in ("popup.html", "popup.js", "wallet.css", "ledger.mjs"):
        files[name] = (HERE / "wallet" / name).read_bytes()
    files["manifest.json"] = json.dumps(MANIFEST).encode()
    return files


def exercise(driver, folder, server):
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Hosted fixture only")
    files = package(folder)

    def install(name):
        path = folder / name
        with zipfile.ZipFile(path, "w") as archive:
            for key, content in files.items():
                archive.writestr(key, content)
        if driver.call("POST", "/moz/addon/install", {"path": str(path), "temporary": True}) != ID:
            raise AssertionError("Unexpected wallet identity")

    install("clean-wallet.xpi")
    driver.call("POST", "/moz/addon/uninstall", {"id": ID})
    # Only this second test archive opens its own popup document in a tab.
    server.done.clear()
    server.result = "timeout"
    endpoint = f"http://127.0.0.1:{server.server_port}{server.result_path}"
    files["manifest.json"] = json.dumps(dict(MANIFEST, background={"scripts":["launch.js"]})).encode()
    files["launch.js"] = b'browser.runtime.onInstalled.addListener(()=>browser.tabs.create({url:browser.runtime.getURL("popup.html")}));'
    files["popup.html"] += b'<script type="module" src="check.js"></script>'
    files["check.js"] = (HERE / "wallet-check.js").read_text().replace("RESULT_ORIGIN", endpoint).encode()
    install("probe-wallet.xpi")
    if not server.done.wait(25) or server.result != "pass":
        raise AssertionError("Wallet self-test failed: " + server.result)
    print("PASS Gecko wallet extension page: validation, gated QR, send review, cancellation, simulated debit and reset")
