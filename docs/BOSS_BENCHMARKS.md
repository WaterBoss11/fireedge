# FoxEdge Boss: Python vs Rust start-up benchmarks

Measured, not estimated. Every number below was produced by `scripts/bench_boss.py` on the machine described, in this session. Re-run it yourself; CI also runs it on
Linux, Windows and macOS (`boss-rs CI`, step "Benchmarks", shown in each job's summary) so the other operating systems get their own real numbers rather than
extrapolations from this one.

## What is measured

Wall-clock time of a whole process, spawn to exit (`time.perf_counter` around `subprocess.run`, output discarded).

| row | Python | Rust |
|---|---|---|
| `--help` | `python gecko/opsec_launcher.py --help` | `foxedge-cli --help` |
| `validate policy (1 document)` | `python -c "import opsec_launcher; _policy_doc_findings(...)"` (interpreter + import + one check; the launcher has no policy-only CLI) | `foxedge-cli validate-policy FILE` |
| `dry-run profile plan` | `python profiles/cli.py --data-dir D plan disposable-browsing` | `foxedge-cli --data-dir D --profile disposable-browsing` |

* **cold**: the first run after a fresh state. Python: every `__pycache__` removed (it compiles and writes bytecode, like a first start after install). Rust: a brand-new
  copy of the binary. The **OS file cache is not dropped** (that needs root), so "cold" means "no bytecode, no warm process state", not "cold disk". 15 samples.
* **warm**: 100 back-to-back runs with the normal bytecode cache in place. Python is deliberately **not** run with `-B`.

## Results (this container)

Machine: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39, Intel(R) Xeon(R) Processor, 4 logical cores; Python 3.13.18; rustc 1.101.0 (4fe83d837 2026-12-22)
cold = 15 samples, each on fresh state (Python: bytecode cache cleared; Rust: fresh copy of the binary; OS file cache NOT dropped). warm = 100 back-to-back runs.

| command | stage | Python min / median / p95 (ms) | Rust min / median / p95 (ms) | median speed-up |
|---|---|---|---|---|
| `--help` | cold | 62.2 / 65.2 / 93.3 | 1.8 / 2.1 / 2.4 | 31.3x |
| `--help` | warm | 48.2 / 51.3 / 70.7 | 1.3 / 1.5 / 1.6 | 34.9x |
| `validate policy (1 document)` | cold | 60.1 / 61.5 / 64.5 | 1.7 / 1.8 / 2.2 | 33.5x |
| `validate policy (1 document)` | warm | 37.7 / 39.1 / 41.0 | 1.2 / 1.3 / 1.5 | 29.4x |
| `dry-run profile plan` | cold | 56.1 / 57.5 / 58.0 | 2.0 / 2.2 / 2.3 | 26.3x |
| `dry-run profile plan` | warm | 48.9 / 50.8 / 53.7 | 1.5 / 1.6 / 1.7 | 31.6x |

Rust release binary (foxedge-cli, stripped, LTO thin): 2.49 MiB. Python launcher source (non-test .py in gecko/, profiles/, backends/): 329 KiB plus a Python interpreter (/usr/local/bin/python3).

The speed-up is the ratio of medians. Absolute numbers on a shared VM move by tens of percent between runs; the ratio staying in the tens is the stable part.

## What this does and does not show

* Start-up cost only. It says nothing about the time to launch Firefox, bring up Arti or finish a preflight; those are dominated by the browser and the network, not by the launcher.
* The Rust CLI does not launch a browser (see `docs/BOSS_RUST_PARITY.md`), so these rows compare the work both sides actually do: argument parsing, a policy check, reading and planning one profile.
* Binary size: the Rust release binary is the figure above (stripped, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`). Python's figure is the launcher source plus an interpreter you must
  already have; they are not equivalent deliverables.

## A measurement mistake caught while writing this

The first version of the script passed `timeout=` to `subprocess.run`. Python's `Popen.wait(timeout=...)` polls with doubling sleeps (0.5, 1, 2 ... 32 ms), so a 49 ms process
was only noticed at 63.5 ms and every Python sample read 64.0 ms regardless of the command. The tell was three different commands with identical min / median / p95. The `timeout` was removed
and the table above is from the corrected script. A first draft also ran Python with `-B`, which recompiles all sources on every run and flatters Rust; that was removed too.
