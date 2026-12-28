"""[NEW DRAFT] Deterministic, UNSIGNED package of labs/tab-freezer as dist/FireEdge-Tab-Freezer.xpi. Separate from the wallet review
XPI: it never reads, writes or lists that file or dist/SHA256SUMS. No network, no signing keys."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "labs" / "tab-freezer"
OUT = ROOT / "dist" / "FireEdge-Tab-Freezer.xpi"
SUM = ROOT / "dist" / "FireEdge-Tab-Freezer.xpi.sha256"
SHIPPED = (".js", ".html", ".css", ".json")           # README.md and anything else stay out of the package


def files():
    found = sorted(p.name for p in SRC.iterdir() if p.is_file() and p.suffix in SHIPPED)
    if "manifest.json" not in found:
        raise SystemExit("labs/tab-freezer/manifest.json is missing")
    manifest = json.loads((SRC / "manifest.json").read_text(encoding="utf-8"))
    if not manifest.get("browser_specific_settings", {}).get("gecko", {}).get("id"):
        raise SystemExit("manifest.json needs browser_specific_settings.gecko.id (a stable id is required for a permanent install)")
    return found


def build() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
        for name in files():
            info = zipfile.ZipInfo(name, (2000, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100644 << 16
            z.writestr(info, (SRC / name).read_bytes())
    return buf.getvalue()


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true", help="rebuild twice, compare with each other and with dist/ if present; write nothing")
    args = cli.parse_args(argv)
    raw = build()
    digest = hashlib.sha256(raw).hexdigest()
    if args.verify:
        if build() != raw:
            print("FAIL: two builds differ")
            return 1
        if OUT.exists() and OUT.read_bytes() != raw:
            print("FAIL: dist/FireEdge-Tab-Freezer.xpi differs from a fresh build")
            return 1
        print(json.dumps({"status": "unsigned-tab-freezer", "bytes": len(raw), "entries": len(files()), "sha256": digest}))
        return 0
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_bytes(raw)
    SUM.write_text(f"{digest}  {OUT.name}\n", encoding="utf-8")
    print(json.dumps({"status": "unsigned-tab-freezer", "path": str(OUT.relative_to(ROOT)), "bytes": len(raw), "sha256": digest}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
