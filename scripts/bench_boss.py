#!/usr/bin/env python3
"""Honest start-up benchmark: Python launcher/CLI vs the Rust release binary. Wall-clock time of a whole process (spawn to exit), measured with
time.perf_counter around subprocess.run, output discarded. Nothing is estimated: every number printed was measured on this machine just now.

  bench_boss.py [--warm N] [--cold K] [--cli PATH] [--json FILE] [--markdown FILE]

cold = the FIRST run after a fresh state: Python with every __pycache__ removed (it compiles the sources and writes bytecode, as on a first install);
       Rust with a brand-new copy of the binary. The OS file cache is NOT dropped (that needs root), so "cold" here means "no bytecode / no warm
       process state", not "cold disk". K samples, each on a fresh state.
warm = N back-to-back runs with the normal bytecode cache in place (Python is NOT run with -B: that would recompile every time and flatter Rust).
Standard library only."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent


def timed(argv, cwd=None, env=None) -> float:
    t = time.perf_counter()
    subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=cwd, env=env, check=False)   # NO timeout=: Popen.wait(timeout) polls with doubling sleeps up to 32 ms and would quantise every sample
    return (time.perf_counter() - t) * 1000


def stats(samples):
    s = sorted(samples)
    p95 = s[min(len(s) - 1, max(0, int(round(0.95 * len(s))) - 1))]
    return {"n": len(s), "min": s[0], "median": statistics.median(s), "p95": p95}


def clear_pycache():
    for sub in ("gecko", "profiles", "backends"):
        for d in (ROOT / sub).rglob("__pycache__"):
            shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    cli = argparse.ArgumentParser()
    cli.add_argument("--warm", type=int, default=100)
    cli.add_argument("--cold", type=int, default=15)
    cli.add_argument("--cli")
    cli.add_argument("--json")
    cli.add_argument("--markdown")
    args = cli.parse_args()
    exe = "foxedge-cli.exe" if os.name == "nt" else "foxedge-cli"
    rust = Path(args.cli) if args.cli else ROOT / "boss-rs" / "target" / "release" / exe
    if not rust.is_file():
        sys.exit(f"{rust} not found: cargo build --release in boss-rs/ first")
    tmp = Path(tempfile.mkdtemp(prefix="foxedge-bench-"))
    sys.path[:0] = [str(ROOT / "gecko"), str(ROOT)]
    import profiles
    store = profiles.ProfileStore(tmp / "data")
    store.ensure_defaults()
    policy = tmp / "policy.json"
    policy.write_text(json.dumps({"ExtensionSettings": {"*": {"installation_mode": "blocked"}}}))
    py = sys.executable
    env = {**os.environ, "FOXEDGE_PROXY_URI": "socks5://127.0.0.1:1"}
    snippet = ("import sys,json;sys.path[:0]=[%r,%r];import opsec_launcher as o;d=json.load(open(%r));sys.exit(1 if o._policy_doc_findings('p',d) else 0)"
               % (str(ROOT / "gecko"), str(ROOT), str(policy)))
    jobs = {
        "--help": (lambda: [py, str(ROOT / "gecko" / "opsec_launcher.py"), "--help"], lambda r: [str(r), "--help"]),
        "validate policy (1 document)": (lambda: [py, "-c", snippet], lambda r: [str(r), "validate-policy", str(policy)]),
        "dry-run profile plan": (lambda: [py, str(ROOT / "profiles" / "cli.py"), "--data-dir", str(store.root), "plan", "disposable-browsing"],
                                 lambda r: [str(r), "--data-dir", str(store.root), "--profile", "disposable-browsing"]),
    }
    result = {"machine": {"os": platform.platform(), "cpu": platform.processor() or platform.machine(), "python": platform.python_version(),
                          "cores": os.cpu_count()}, "rust_bytes": rust.stat().st_size, "jobs": {}}
    try:
        result["machine"]["rustc"] = subprocess.run(["rustc", "--version"], capture_output=True, text=True, cwd=ROOT / "boss-rs").stdout.strip()
    except OSError:
        pass
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                result["machine"]["cpu"] = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    for name, (py_cmd, rs_cmd) in jobs.items():
        row = {}
        cold_py, cold_rs = [], []
        for _ in range(args.cold):
            clear_pycache()
            cold_py.append(timed(py_cmd(), env=env))
            copy = tmp / f"cli-{time.monotonic_ns()}{rust.suffix}"
            shutil.copy2(rust, copy)
            cold_rs.append(timed(rs_cmd(copy), env=env))
            copy.unlink()
        timed(py_cmd(), env=env)
        timed(rs_cmd(rust), env=env)
        warm_py = [timed(py_cmd(), env=env) for _ in range(args.warm)]
        warm_rs = [timed(rs_cmd(rust), env=env) for _ in range(args.warm)]
        row = {"python_cold": stats(cold_py), "rust_cold": stats(cold_rs), "python_warm": stats(warm_py), "rust_warm": stats(warm_rs)}
        result["jobs"][name] = row
    py_src = sum(f.stat().st_size for d in ("gecko", "profiles", "backends") for f in (ROOT / d).rglob("*.py") if not f.name.startswith("test_"))
    result["python_source_bytes"] = py_src
    lines = [f"Machine: {result['machine']['os']}, {result['machine']['cpu']}, {result['machine']['cores']} logical cores; Python {result['machine']['python']}; {result['machine'].get('rustc', 'rustc ?')}",
             f"cold = {args.cold} samples, each on fresh state (Python: bytecode cache cleared; Rust: fresh copy of the binary; OS file cache NOT dropped). warm = {args.warm} back-to-back runs.", "",
             "| command | stage | Python min / median / p95 (ms) | Rust min / median / p95 (ms) | median speed-up |", "|---|---|---|---|---|"]
    for name, row in result["jobs"].items():
        for stage in ("cold", "warm"):
            p, r = row[f"python_{stage}"], row[f"rust_{stage}"]
            lines.append(f"| `{name}` | {stage} | {p['min']:.1f} / {p['median']:.1f} / {p['p95']:.1f} | {r['min']:.1f} / {r['median']:.1f} / {r['p95']:.1f} | {p['median'] / r['median']:.1f}x |")
    lines += ["", f"Rust release binary (foxedge-cli, stripped, LTO thin): {result['rust_bytes'] / 1024 / 1024:.2f} MiB. Python launcher source (non-test .py in gecko/, profiles/, backends/): "
              f"{py_src / 1024:.0f} KiB plus a Python interpreter ({sys.executable})."]
    text = "\n".join(lines)
    print(text)
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1))
    if args.markdown:
        Path(args.markdown).write_text(text + "\n")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
