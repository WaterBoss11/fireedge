# boss-rs: the Rust workspace (parity first)

Rust **1.101.0** (pinned in `boss-rs/rust-toolchain.toml`), edition 2024. The Python implementation stays the reference and the only launcher; `boss-rs` re-implements the **guards**
and proves, with one shared fixture matrix, that both agree. Release profile: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `trim-paths = "object"`, `panic = "abort"`.

| crate | what it holds | `unsafe` |
|---|---|---|
| `foxedge-core` | profile schema (incl. `--profile-dir` / `persistent_opt_in` planning), strict `policies.json` + uBO 1.78.2 validator (`private_browsing: true`, exact string pair `[["autoUpdate","false"]]`, stock filter lists only), Windows-safe `--tz` allowlist, environment sanitiser, SHA-256 pin verifier, Chrome/Edge policy generator | forbidden |
| `foxedge-net` | `listener_owned_by` (descendant-aware, validates process creation time as well as pid, fails closed), exclusive loopback bind (`SO_EXCLUSIVEADDRUSE` on Windows), `arti.toml` generator for Arti 2.9.0 | only `src/windows.rs` (iphlpapi, ToolHelp32, `GetProcessTimes`), every block with `// SAFETY:` |
| `foxedge-sweep` | link/junction-safe wipe, live-pid + creation-time guard, 60 s newborn grace, `persistent_opt_in` protection | forbidden |
| `foxedge-cli` | `clap` front end mirroring the launcher flags; guard/plan/profile subcommands | none |
| `foxedge-gui` | optional (`--features gui`, egui 0.38.1, native, no WebView/Tauri/Electron); reads design tokens, starts nothing | none |

Arti **2.9.0** is the version `arti.toml` is generated for; TROVE-2026-078 is stated as fixed in 2.9.0 (owner-supplied; not independently verified from this session).

## What the Rust CLI does NOT do

* It **does not start Firefox or Arti.** Run without a command and with `--profile`, it prints the plan and exits **5** ("planned; launching is not ported"). Launching stays in `gecko/opsec_launcher.py`.
* `--preflight` runs the **launcher-side** checks only (usage, Firefox present, `--tz` rules, `--persist` rules, the install's `policies.json`). The Python preflight also builds and audits prefs and, by default, runs a live
  browser leak check; neither is ported. Exit codes agree: 0 passed, 2 usage, 3 failed. No file is created unless `--preflight-log` is given (and then only on failure).
* The pin verifier checks SHA-256 and size. The manifest / permission / signature-entry checks of `gecko/ubo_pin.py` are **not** ported; Python stays authoritative for those.
* macOS has no listener-ownership implementation: `listener_owned_by` returns `Unknown` there and callers must treat that as a refusal.

## Parity harness

`python3 scripts/test_boss_parity.py` runs identical fixtures through the Python modules and the compiled `foxedge-cli`:

* 60 policy documents (uBO shapes, `private_browsing` as `1` / `"true"`, `autoUpdate` string vs boolean, `3rdparty` tampering, network policies, Preferences, legacy installs): verdict **and finding count** must match
* environment stripping in both letter cases; `--tz` matrix on Linux rules and Windows rules (4-letter names, non-US DST, POSIX rules); `toml_string` and a real `arti.toml` written by Python vs Rust, plus a `C:\Users\RUNNER~1\...` path
* 45 profile documents for the schema, plan parity for every valid one with and without `--profile-dir`, Chrome/Edge policy parity (policy JSON byte-for-byte, warnings, exact uBO Lite ids)
* `--preflight` exit codes 0/2/3 for both implementations and zero files created in the working directory
* wipe with a symlink/junction canary, `persistent_opt_in` refusal, sweep survivors (dead, live pid + creation time, newborn, persistent), profile CRUD both ways, listener ownership (owner / stranger / recycled pid / nothing listening)
* `scripts/gen_boss_rs_data.py --check`: the data tables Rust embeds are exported from Python, so they cannot drift

`--cli PATH` or `FOXEDGE_CLI` picks the binary; otherwise `boss-rs/target/release/foxedge-cli`, then `debug`.

## Verified here vs only in CI

Verified in this session on Linux: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, release build, binary path-leak scan, parity harness.
Windows: the whole workspace was **cross-checked with `cargo clippy --target x86_64-pc-windows-gnu`** (it compiles and lints clean, including the FFI), but nothing Windows-specific has been *run* here. The Windows and macOS runs are the CI job
`boss-rs CI`; until it is green on `windows-latest` and `macos-15` those are unverified.
