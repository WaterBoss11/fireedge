"""Test helper for xss_probe.cjs: the REAL UI server with a hostile stub launcher (events, remediation and stderr full of markup) and a profile whose
name uses every character the schema still allows. Loopback only, temp data dir."""
import os
from pathlib import Path
import sys
import tempfile
import textwrap

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(ROOT / "ui"), str(ROOT)]
import profiles  # noqa: E402
import server as ui  # noqa: E402

STUB = textwrap.dedent(r'''
    import json, sys
    H = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>"><svg onload=window.__pwned=3>'
    def ev(**d):
        d.update(v=1, seq=ev.n, t=0); ev.n += 1
        print(json.dumps(d, separators=(",", ":")), flush=True)
    ev.n = 1
    ev(step="validate", state="start", detail=H)
    ev(step="validate", state="fail", detail=H, remediation=H, error=H)
    print(H, file=sys.stderr); print("javascript:window.__pwned=4", file=sys.stderr, flush=True)
    ev(step="session", state="exit", code=2)
    sys.exit(2)
''')

tmp = Path(tempfile.mkdtemp(prefix="fe-xss-"))
store = profiles.ProfileStore(tmp / "d")
store.ensure_defaults()
stub = tmp / "hostile_launcher.py"
stub.write_text(STUB)
fx = tmp / "firefox"
fx.write_text("#!/bin/sh\n")
fx.chmod(0o755)
srv = ui.make_server(store, 0, firefox=str(fx), launcher=str(stub), environ={"FOXEDGE_PROXY_URI": "socks5://127.0.0.1:9"})
print(f"http://127.0.0.1:{srv.server_address[1]}/#t={srv.token}", flush=True)
try:
    srv.serve_forever()
except KeyboardInterrupt:
    pass
