#!/usr/bin/env python3
"""[NEW DRAFT] Profile and backend command line. Metadata only; nothing here launches a browser.
  profiles/cli.py list | init | show ID | export ID | import FILE [--id NEW] | plan ID | sweep | delete ID --confirm
  profiles/cli.py policy ID --experimental-backends --proxy socks5://host:port     (Chrome/Edge enterprise policy JSON)"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import backends                                                  # noqa: E402
from backends import chromium, plan as planner                    # noqa: E402
import profiles                                                  # noqa: E402


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--data-dir", type=Path, help="override the OS app-data directory")
    sub = cli.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("init")
    sub.add_parser("sweep")
    for name in ("show", "export", "plan"):
        sub.add_parser(name).add_argument("id")
    imp = sub.add_parser("import")
    imp.add_argument("file", type=Path)
    imp.add_argument("--id")
    dele = sub.add_parser("delete")
    dele.add_argument("id")
    dele.add_argument("--confirm", action="store_true")
    pol = sub.add_parser("policy")
    pol.add_argument("id")
    pol.add_argument("--experimental-backends", action="store_true")
    pol.add_argument("--proxy")
    args = cli.parse_args(argv)
    try:
        store = profiles.ProfileStore(args.data_dir)
        if args.cmd == "init":
            print("created:", ", ".join(store.ensure_defaults()) or "(nothing; presets already exist)")
        elif args.cmd == "list":
            for p in store.list():
                print(f"{p['id']:<22} {p['backend']:<12} {p['network']:<13} " + "; ".join(f"[{c}] {t}" for c, t in profiles.badges(p)))
        elif args.cmd == "show":
            print(json.dumps(store.get(args.id), indent=2, sort_keys=True))
        elif args.cmd == "export":
            print(json.dumps(store.export_profile(args.id), indent=2, sort_keys=True))
        elif args.cmd == "import":
            print("imported", store.import_profile(json.loads(args.file.read_text(encoding="utf-8")), args.id)["id"])
        elif args.cmd == "plan":
            print(json.dumps({k: (v if k != "env" else sorted(v)) for k, v in planner.plan(store.get(args.id), os.environ).items()}, indent=2))
        elif args.cmd == "sweep":
            print(json.dumps(store.sweep(), indent=2))
        elif args.cmd == "delete":
            store.delete(args.id, confirm=args.confirm)
            print("deleted", args.id)
        elif args.cmd == "policy":
            result = chromium.generate(store.get(args.id), args.proxy, args.experimental_backends)
            for w in result["warnings"]:
                print("WARNING:", w, file=sys.stderr)
            sys.stdout.write(chromium.render(result))
        return 0
    except (profiles.ProfileError, profiles.StoreError, backends.CapabilityError, backends.ExperimentalBackendError, OSError, ValueError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
