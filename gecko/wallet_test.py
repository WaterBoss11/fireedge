"""[REFACTOR] Build and exercise a separate, permission-free Gecko wallet action in hosted CI."""
import json
import os
import shutil
import secrets
import urllib.request
from pathlib import Path
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "labs" / "wallet"
ID = "fireedge-wallet-labs@fireedge.invalid"
MANIFEST = {
    "manifest_version": 3, "name": "FireEdge Wallet · Labs", "version": "0.2.0", "incognito": "not_allowed",
    "browser_specific_settings": {"gecko": {"id": ID, "strict_min_version": "153.0",
        "data_collection_permissions": {"required": ["none"]}}},
    "action": {"default_title": "FireEdge Wallet · Labs", "default_popup": "popup.html"},
    "content_security_policy": {"extension_pages": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"}
}


def package(folder):
    subprocess.run(["pwsh", "-NoProfile", "-File", str(SOURCE / "build.ps1"), str(folder)], check=True)
    src = folder / "wallet"
    files = {name: (src / name).read_bytes() for name in (
        "panel.js", "receive.js", "base.js", "sha2.js", "sha3.js", "utils.js",
        "_md.js", "_u64.js", "qr.js", "BASE-LICENSE.txt", "HASHES-LICENSE.txt", "QR-LICENSE.txt")}
    for name in ("popup.html", "popup.js", "wallet.css", "ledger.mjs", "payment-ui.js", "payment.mjs", "money.mjs"):
        files[name] = (HERE / "wallet" / name).read_bytes()
    files["manifest.json"] = json.dumps(MANIFEST).encode()
    return files


def exercise(driver, folder, server):
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Hosted fixture only")
    clean = None
    if os.environ.get("FIREEDGE_REVIEW_XPI") == "1":
        import sys
        sys.path.insert(0, str(HERE.parent / 'scripts'))
        from bundle_wallet import verify
        clean, files, digest = verify()
        print("[NEW DRAFT] Checked clean review XPI before temporary install", digest)
    else:
        files = package(folder)

    def install(name, raw=None):
        path = folder / name
        if raw is not None:
            path.write_bytes(raw)
            if path.read_bytes() != raw:
                raise AssertionError("Review package changed before install")
        else:
            with zipfile.ZipFile(path, "w") as archive:
                for key, content in files.items():
                    archive.writestr(key, content)
        if driver.call("POST", "/moz/addon/install", {"path": str(path), "temporary": True}) != ID:
            raise AssertionError("Unexpected wallet identity")

    install("clean-wallet.xpi", clean)
    driver.call("POST", "/moz/addon/uninstall", {"id": ID})
    # Only this second test archive opens its own popup document in a tab.
    server.done.clear()
    server.result = "timeout"
    endpoint = f"http://127.0.0.1:{server.server_port}{server.result_path}"
    files["manifest.json"] = json.dumps(dict(json.loads(files["manifest.json"]), background={"scripts":["launch.js"]})).encode()
    files["launch.js"] = b'browser.runtime.onInstalled.addListener(()=>browser.tabs.create({url:browser.runtime.getURL("popup.html")}));'
    # Test-only decoder. Resolve the pinned package separately from production.
    decoder = folder / "decoder"
    shutil.copytree(HERE / "qr-check", decoder, ignore=shutil.ignore_patterns("node_modules"))
    subprocess.run(["npm.cmd" if os.name=="nt" else "npm", "ci", "--ignore-scripts", "--no-fund", "--no-audit"],
                   cwd=decoder, check=True)
    files["decoder.js"] = (decoder / "node_modules/jsqr/dist/jsQR.js").read_bytes()
    files["popup.html"] = files["popup.html"].replace(b"</head>", b'<script src="decoder.js"></script></head>')
    files["popup.html"] += b'<script type="module" src="check.js"></script>'
    # Positive control: the listener must work, then observe no additional hits.
    sentinel = f"http://127.0.0.1:{server.server_port}{server.sentinel}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(sentinel, timeout=5) as reply:
        if reply.status != 200 or server.hits != 1:
            raise AssertionError("Loopback control failed")
    # Synthetic decimal amount assembled only at runtime, absent from test source.
    amount = "0." + str(10000000000 + secrets.randbelow(90000000000)) + "7"
    script = (HERE / "wallet-check.js").read_text(encoding="utf-8")
    script = script.replace("RESULT_ORIGIN", endpoint).replace("POLICY_ENDPOINT", sentinel)
    script = script.replace("FIXTURE_PARTS", json.dumps([amount[:7],amount[7:]]))
    files["check.js"] = script.encode()
    install("probe-wallet.xpi")
    if not server.done.wait(25) or server.result != "pass":
        raise AssertionError("Wallet self-test failed: " + server.result)
    if server.hits != 1:
        raise AssertionError("Unexpected wallet request to loopback")
    print("[REFACTOR] PASS visible non-dismissible scope warning at startup, after clearing and on all four panels")
    print("[NEW DRAFT] PASS hidden pool controls, 2890 Unicode UI rejections, 2 long destination layouts and QR decodes, 8 unsupported metadata inputs")
    print("PASS Wallet connect-src denial and loopback positive control")
    print("PASS Gecko wallet extension page: validation, gated QR, send review, cancellation, simulated debit, fictional pool, BTC/XMR QR decode, invalidation and reset")
    return [amount, "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]


def stage(source):
    """Add the offline action only to a prepared, disposable Gecko source tree."""
    import tempfile
    from prepare import git, require, UPSTREAM
    source = source.resolve()
    require(git(source, "rev-parse", "HEAD") == UPSTREAM["revision"], "Wrong source")
    parent = source / "browser/extensions"
    build = parent / "moz.build"
    original = build.read_text(encoding="utf-8")
    marker = '    "foxedge-newtab",'
    target = parent / "fireedge-wallet-labs"
    require(original.count(marker) == 1 and not target.exists(), "Expected prepared source")
    with tempfile.TemporaryDirectory() as tmp:
        files = package(Path(tmp))
    ext = target / "extension"
    ext.mkdir(parents=True)
    for name, content in files.items():
        (ext / name).write_bytes(content)
    (target / "moz.build").write_text('JAR_MANIFESTS += ["jar.mn"]\n', encoding="utf-8")
    (target / "jar.mn").write_text("browser.jar:\n    builtin-addons/fireedge-wallet-labs/ (extension/**)\n", encoding="utf-8")
    build.write_text(original.replace(marker, marker+'\n    "fireedge-wallet-labs",'), encoding="utf-8", newline="\n")
    require(set(p.name for p in ext.iterdir()) == set(files), "Wallet inventory mismatch")
    require(not any(name in files for name in ["check.js", "launch.js", "test.mjs", "decoder.js"]), "Test files staged")
    print("PASS Gecko source integration of offline wallet action without test harness")


if __name__ == "__main__":
    import sys
    stage(Path(sys.argv[1]))
