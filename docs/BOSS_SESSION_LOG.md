# FoxEdge Boss session log

One entry per phase: commit, files, exact commands with pass counts, open risks, next-phase entry state.

## Phase 0: baseline, worktree, ledger

- Branch `labs/foxedge-boss` (worktree `../foxedge-boss`), created from `labs/gecko-rebuild` @ `ea08f34`. `labs/gecko-rebuild` is not touched.
- `7d60504` is pushed and an ancestor of the base. Every item the Boss brief lists as Phase 0b is already on the base (`8297aaf`, `ea08f34`), so no 0b commit is needed:

| Item | Where | Evidence |
|---|---|---|
| Windows `--tz` allowlist (3-letter US-DST only), both seasons | `gecko/tzmap.py` | Windows CI run 5: 4 supported zones PASS in Dec and Jul, 10 refused zones exit 2 |
| Fail-closed `listener_owned_by` (`GetExtendedTcpTable`, IPv4+IPv6) | `gecko/arti_runner.py` | CI: foreign listener refused, real owner accepted, table == `netstat -ano` for 127.0.0.1, 0.0.0.0, ::1 |
| Explicit UTF-8 | `scripts/fe_live_verify.py`, `gecko/proxy.py`, `gecko/opsec_launcher.py` | CI: passing `--preflight` exit 0; forced leak exit 3, no CWD log, `--preflight-log` only when passed |
| `SO_EXCLUSIVEADDRUSE` | `gecko/network_mode.py` | CI: `getsockopt == 1` on the live listener |
| `*_PROXY` stripping (any case) | `gecko/opsec_launcher.py` | CI 3.2 PASS |
| Hostile-`TZ` vs RFP | `scripts/windows_live_qa.py` | 5 of 5 runs UTC+0 `Atlantic/Reykjavik` (about:blank and navigated page), `privacy.resistFingerprinting=true` |

- Hostile-`TZ` diagnosis: the earlier 1-of-2 leak came from the first harness forcing `TZ` into Firefox before the prefs were applied. With RFP active, 5/5 runs give UTC+0 on both about:blank and a navigated page. The launcher strips `TZ` anyway. The earlier timeout rows were the Windows harness crashing on a handle held by a helper process (fixed in `ea08f34` by retrying scratch cleanup).
- Remote CI on `ea08f34`: windows-live-verify PASS 74 / FAIL 0 / WARN 0 / SKIP 3 / INFO 19; linux-live-verify PASS 48 / FAIL 0 / SKIP 2 / INFO 16; Gecko migration (test only) failed (the known flaky Windows `Forwarder` test; not touched here); ci-release was still queued.

### Baseline gates (worktree, local)

| Command | Result |
|---|---|
| `npm run check` | 22 pass, 0 fail |
| `python3 -B -m unittest discover -s gecko` | 400 tests OK (7 skipped) |
| `python3 -B scripts/test_fe_live_verify.py` | 13 OK |
| `python3 -B scripts/test_make_release_manifest.py` | OK |
| `python3 scripts/bundle_wallet.py --verify` | OK, 263,490 B, 26 entries |

Frozen artifacts: `v1.4.2` = `fe435489269ab33720156106cb71c0cbba77ad3f`; `dist/FireEdge-Wallet-Review.xpi` sha256 = `255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d`.
`dist/` is gitignored, so a fresh worktree has no XPI. It was copied byte-for-byte from the main checkout and re-verified.

### Open risks / blockers

- `addons.mozilla.org` and the `gorhill/uBlock` GitHub API are not reachable from this session, so the uBO 1.78.2 SHA-256, release date and advisory ids cannot be verified here. Phase 1 must ship the `UNVERIFIED_OFFLINE` fail-closed guard and must not invent a hash.
- Windows, Mullvad and packet-capture checks stay unexecuted unless run in CI or on real hardware.

### Next-phase entry state

Phase 1 starts from this commit with a clean tree.

## Phase 1: pinned uBlock Origin 1.78.2, strict policy guard

- Files: `distribution/pinned_extensions.json`, `gecko/ubo_pin.py` (pin loader, XPI verifier, 3rdparty allowlist), `gecko/opsec_launcher.py` (`allow_ubo` guard, `UBO_PREFS`, `--with-ubo/--without-ubo`, scan allowance),
  `gecko/network_mode.py` (pass-through, Tor/Arti refusal), `gecko/lockdown.py` + `scripts/install_policies.py` (`--with-ubo/--without-ubo`), `scripts/fetch_pinned_ubo.py`, `scripts/ubo_live_check.py`,
  `gecko/test_ubo_pin.py` (24 tests, 60+ negative cases), `docs/UBO_UPDATE_POLICY.md`, `.github/workflows/check-ubo-version.yml`, a new step in `linux-live-verify.yml`.
- The pin is real: AMO API reported `1.78.2`, sha256 `8e2ab7a5…8d10fe`, 4,650,809 B, GPL-3.0-only, Firefox 128.0+, created 2026-12-23; the downloaded file hashed to the same value; the manifest permission set was recorded.
  (`addons.mozilla.org` had to be added to the session's allowed hosts first.)
- Live findings on real ESR 153 (local, loopback proxy): the distribution XPI installs and runs; Services.policies status ACTIVE (1) with no failure; zero `addons.mozilla.org` requests; an ad-network host is blocked with uBO
  and requested without it (control). Three things only a live run exposed:
  1. OPSEC windows are always private, so uBO was installed but inert until the policy entry carried `private_browsing: true` (the pref `extensions.allowPrivateBrowsingByDefault` did NOT grant it).
     The approved entry shapes therefore include that key (a deliberate, documented deviation from the brief's two-key shape).
  2. `browser.privatebrowsing.autostart` was the pref that stopped the background page (bisected).
  3. uBO itself contacts ~8 list/PSL hosts at first start (through the proxy). Managed `userSettings autoUpdate=false` did not stop it, so it is NOT accepted by the guard. Open risk, documented.
- Tests: `python3 -B -m unittest discover -s gecko` -> 424 tests OK (7 skipped); `python3 -B scripts/test_fe_live_verify.py` OK; `npm run check` 22 pass / 0 fail; `scripts/test_make_release_manifest.py` OK; `bundle_wallet.py --verify` OK.
- The GHSA/Tails advisory details are not verified here (repository API unreachable); `docs/UBO_UPDATE_POLICY.md` says so.
- CI proof (linux-live-verify on `labs/foxedge-boss`, run 52327175113, success): real Firefox ESR PASS 48 / FAIL 0 / SKIP 2 / INFO 16 in `fe_live_verify.py`, plus `ubo_live_check.py` 7 rows, 0 FAIL
  (guard accepts/refuses, policies ACTIVE, uBO 1.78.2 active from the local file, zero AMO requests, ad hosts blocked with uBO and loaded without). The first CI attempt failed on a wrong binary name in the workflow step (fixed in the next commit).
- Not done: the Windows workflow does not run the uBO live check yet; `check-ubo-version.yml` can only be dispatched by hand once it exists on the default branch (schedule too).
- Next-phase entry state: clean tree at this commit; Phase 2 (profiles/ and backends/ packages) starts from here.

## Phase 1b: polish, ea08f34 check, uBO managed autoUpdate

- `ci-release.yml` on `ea08f34` (labs/gecko-rebuild): **failed**. linux job success; windows-2022 job FAILED (8 `test_arti_runner` tests); macos-15 cancelled; verify-provenance skipped.
  Cause: my fail-closed Windows `listener_owned_by` required the listener to be the very pid we spawned, but the unit-test stand-in arti (and any shim/wrapper) binds from a CHILD process.
  Fixed here (not on labs/gecko-rebuild, which the brief says to leave untouched): the owner may be the spawned process or any of its descendants (ToolHelp32 snapshot); a process outside the tree is still refused.
  Needs confirmation on Windows CI. `windows-live-verify` and `linux-live-verify` were green on `ea08f34`; "Gecko migration (test only)" failed again (the known flaky Windows `Forwarder` test).
- `userSettings: [["autoUpdate", "false"]]` live test: with it, first-start requests to uBO's list/PSL hosts dropped from 8 to **0** (2/2 local runs); ad fixture still blocked; no-uBO control unchanged; Services.policies ACTIVE.
  Adopted: the guard accepts exactly that string pair (the boolean form is refused), `lockdown.render(with_ubo=True)` emits it, `ubo_live_check.py` now FAILS if any list host is contacted. Stale-list trade-off documented.
- `docs/UBO_UPDATE_POLICY.md`: GHSA facts recorded as supplied by the owner (not independently reachable from this session); `check-ubo-version.yml` note says scheduling starts only once it is on the default branch.

## Phase 2: profiles engine and backend abstraction

- Files: `profiles/{schema,store,proc,wipe,cli,__init__}.py`, `backends/{capabilities,plan,chromium,__init__}.py`, `gecko/test_profiles.py` (28), `gecko/test_backends.py` (20).
- Metadata lives in the OS app-data dir (`%LOCALAPPDATA%\FoxEdge`, `~/Library/Application Support/FoxEdge`, `$XDG_DATA_HOME/foxedge`; `FOXEDGE_DATA_DIR` overrides); a store rooted inside the repository is refused.
- Schema: unknown keys refused (cookies/passwords/keys cannot be stored), ids `[a-z0-9-]{1,40}` and names reject traversal, separators, `..`, control characters and Windows device names;
  `proxy_ref` is only `env:NAME` or `keychain:LABEL`; cross-field rules (Tor => no tz/uBO; wallet => firefox-esr, uBO off).
- Store: temp + fsync + rename (+ directory fsync), 0600; pid + start-time locks (a recycled pid is not "live"; unknown start time counts as live); ephemeral sessions are per-launch dirs wiped on release;
  `sweep` removes only dead, >60 s old, recognised session dirs and never a persistent_opt_in profile; `delete` needs `confirm=True` and a stopped profile; every delete goes through a link-safe wipe (symlink/junction canary tests).
- Presets: Disposable Browsing, Tor Ephemeral, Wallet Vault. `tz` is left null in Disposable Browsing on purpose (a default zone would be a guess; set it to your proxy's exit zone). The Wallet Vault preset carries TESTNET ONLY / BROADCAST DISABLED badges.
- Backends: production `firefox-esr` and `tor-arti` (launch plans built as `opsec_launcher` arguments; the proxy login stays in the environment, never argv); `chrome`/`edge` are policy-JSON generators only,
  gated behind `--experimental-backends` (`profiles/cli.py policy`), with uBO Lite ids `ddkjiahejlhfcafbddmgiahcphecmpfh` / `cimighlppcgcoapaliogpjjdehbnofhn` and MV2 notes marked "supplied, not re-verified".
  Chrome/Edge policy names were not validated against a running browser; the output says so.
- Not done: the Python profile engine is not yet wired into `opsec_launcher.py` (`--profile ID`); the launcher still takes flags. Windows `proc.probe` (GetProcessTimes) and the Windows junction path of `wipe` are untested on Windows (CI only runs the POSIX paths).
- Gates: `python3 -B -m unittest discover -s gecko` -> 472 tests OK (7 skipped).

## Phase 3: Wallet v2 (testnet architecture)

- Files: `wallet-v2/` (`chains.json`, `packages/core/src/{constants,redact,chains,vault,intent,bridge,index}.mjs`, `adapters/{btc,evm,sol,xmr,util}.mjs`, `packages/signer/src/index.mjs`, 35 tests), `docs/WALLET_SECURITY_ROADMAP.md` (gap matrix first), `.github/workflows/wallet-v2-ci.yml`.
- Dependencies (exact pins, lockfile, `--ignore-scripts`): `@noble/hashes 2.5.1`, `@noble/curves 2.5.2`, `@scure/base 2.5.1`, `@scure/bip39 2.5.0`, `@scure/bip32 2.5.0`. No other runtime dependency. Vault KDF is Argon2id (noble, pure JS).
- Verified vectors: BIP-84 testnet `tb1q6rz28mc…` and BIP-44 ETH `0x9858EfFD…` and SLIP-0010 SOL `HAgk14Jp…` for the standard all-"abandon" test phrase (public test vector, not a wallet); EIP-55 vectors; BIP-173/350 testnet addresses; SLIP-0010 test vector 1; RLP vectors. Monero stagenet addresses in tests are synthetic (valid checksum, no real keys).
- Locks: `MAINNET_BROADCAST_ENABLED`, `BROADCAST_ENABLED`, `SIGNING_ENABLED` all false; the signer re-asserts at load; tests prove assignment throws, bridge messages (incl. `__proto__`) cannot change them, no mainnet network is registered, and a source scan bans storage/network/eval/console/`.sign(`.
- Not done (honest): no UI yet (built with the Phase 4 tokens), vault not wired to disk or any UI, no Solana/XMR builders, no signing/broadcast, no hardware transport, no audit.
- Gates: `npm test` in `wallet-v2` 35/35; root `npm run check` unchanged; XPI sha256 `255b3e90…60e1d`; `v1.4.2` = `fe435489…`.

## Phase 4: design system, UI, launch stepper

- Files: `ui/tokens/{tokens.json,build_tokens.py,tokens.css}`, `ui/app/{index.html,app.css,app.js,favicon.svg}`, `ui/server.py`, `ui/test_ui_server.py` (18), `ui/verify/verify.cjs` (29 checks), `gecko/launch_events.py`, `gecko/test_launch_events.py` (12), `--json-events` wiring in `opsec_launcher.py`/`network_mode.py`/`arti_runner.py`, `docs/ADR_UI_ARCHITECTURE.md`, `docs/ui-screenshots/` (17 PNG + `verification.json`).
- Real event source: `--json-events` makes the launcher itself emit NDJSON on stdout (stderr unchanged; Firefox stdout redirected away from the stream). A real headless Firefox ESR launch was run end to end: validate -> listener -> bootstrap/ubo skipped -> launch ok -> exit 143 on cancel. A real failure (uBO not staged) produced the exact remediation card. Two defects found and fixed by those real runs: Firefox stdout polluting the stream; a user cancel after a good launch being reported as a step failure.
- UI: 5 views, WCAG AA tokens (dark default + light parity, generated and checked), stepper with live elapsed timer, collapsible trace, Cancel, error cards, reduced-motion/`?noanim`, Windows US-DST zone selector with disabled-zone reasons, Remote-Settings-via-proxy note, Sweep button, wallet panel (Tier 1 TESTNET, Tier 2 PLANNED, no send/balance controls).
- Verification: unit tests for 401 (missing/wrong token, token in URL), 403 (bad Host, bad Origin), 415, 413, no CORS, static allow-list/traversal, no secret in responses; headless sweep 29/29 (dark/light/narrow 390 & 320, zero console messages, zero external requests of 74+, tab order, focus rings, reduced motion, contrast).
- Not done / open: Windows run of the UI server and the Windows launch events (CI only on Linux so far); no profile edit form; the profiles engine's per-profile data dirs are not yet passed to the launcher (launcher still makes its own temp profile; the UI only holds the profile lock); `check_profile` capability gating for a launch is covered but the policy-only Chrome/Edge path has no UI.
- Gates: `unittest discover -s gecko` 484 OK (8 skipped); `unittest discover -s ui` 18 OK; `npm run check` 22 pass; `wallet-v2 npm test` 35 pass; manifest/live-verify/bundle verify OK; XPI `255b3e90…60e1d`; `v1.4.2` = `fe435489…`.

## Phase 4b: close the Wave A wiring gaps (commits `481044a`, `8a80f07`)

- Files: `gecko/opsec_launcher.py` (`--profile-dir`, `--persist`, `adopt_profile_dir`, `PERSIST_MARKER`), `gecko/network_mode.py`, `gecko/opsec_ui.py` (accepts either marker), `backends/plan.py` (`profile_dir=`), `ui/server.py` (passes the store's session data dir; acquires the lock before planning), `ui/app/app.js`, `gecko/test_profile_dir.py` (9 new tests), `gecko/test_backends.py`, `backends/chromium.py`, `docs/BACKENDS_CHROMIUM_NOTES.md`, `docs/UBO_UPDATE_POLICY.md`, `.github/workflows/ci-release.yml` (`workflow_dispatch`).
- Persistence is real now: `persistent_opt_in` => `--profile-dir <profiles/ID/data> --persist`; the folder carries `.foxedge-opsec-persistent`, is never wiped on exit, and `wipe()` refuses it outright (only `profiles.delete(confirm=True)` removes it). `ephemeral` => the store's per-session dir with the normal marker, wiped on exit. A directory that is not ours (non-empty without a marker, a link, wrong owner, relative) is refused; switching a folder between persistent and ephemeral is refused; stale `start/`, `chrome/`, `user.js` are replaced, never followed. Tor/Arti refuses both flags (exit 2).
- `tz: null` on custom-proxy is no longer silent: the launcher prints a NOTE, the validate event detail says so, the plan notes say so and the UI profile card shows "UTC (Atlantic/Reykjavik), none selected" plus a sentence.
- Citations: Chrome MV2 dates re-checked against `developer.chrome.com/docs/extensions/develop/migrate/mv2-deprecation-timeline` (page "last updated 2026-09-09"): MV2 disabled everywhere in Chrome 138 (2025-07-24), enterprise policy removed in 139, all MV2 items removed from the Web Store 2026-08-31 -> **verified**. Chrome 151 flag removal, Edge `MC1467356`, `GHSA-cmqw-9r2w-6wv2`, Tails 7.17.1 -> **owner-supplied, not verified** (the advisory host was refused: the session is bound to this repository). Chrome/Edge policy JSON is static and was not validated inside a running browser; both notes say so.
- Gates: `unittest discover -s gecko` 493 OK (8 skipped) after the whole of Wave B so far; new tests prove persistent marker survives close/reopen, ephemeral dir is wiped, two profiles never share storage, `wipe()` refuses a persistent profile, links are replaced not followed, Tor refuses persist.
- Open: the Windows launcher path of `--profile-dir` is exercised only through the same code as Linux (CI Windows run pending); `windows-live-verify.yml` has no profile-dir step.

## Phase 5: boss-rs Rust workspace (parity first)

- Files: `boss-rs/` (5 crates, `rust-toolchain.toml` 1.101.0, release profile with `trim-paths = "object"`), `scripts/test_boss_parity.py` (20 tests), `scripts/gen_boss_rs_data.py`, `scripts/bench_boss.py`, `scripts/windows_ui_verify.py`, `.github/workflows/boss-rs-ci.yml`, `.github/workflows/windows-live-verify.yml` (+uBO live step, +UI server step), `docs/BOSS_RUST_PARITY.md`, `docs/BOSS_BENCHMARKS.md`.
- Gates (Linux, this session): `cargo fmt --all --check` OK; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace` 26 passed; `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` clean (compile + lint of the Windows FFI only; NOT run); `cargo check -p foxedge-gui --features gui` OK; release build 2.49 MiB, 0 build-path strings in the binary; `python3 scripts/test_boss_parity.py` 20/20 (60 policy docs, 45 profile docs, tz both platforms, env both cases, preflight 0/2/3 + zero stray files, wipe/sweep canaries, CRUD both ways, listener ownership); `gecko` 493 OK; XPI `255b3e90…60e1d`; `v1.4.2` = `fe435489…`.
- A real bug found by cross-compiling: `socket2` names the Windows option `set_exclusive_address`, not `set_exclusive_addr_use`; Linux would never have shown it.
- Not done (honest): the Rust CLI does not launch anything (exit 5 after printing the plan); `--preflight` is launcher-side checks only; manifest/permission checks of the pin stay in Python; macOS listener ownership returns `Unknown`; nothing Windows/macOS has *run* yet: `boss-rs CI` and the extended `windows-live-verify.yml` are written but not dispatched (that is Phase 7).
- Benchmarks: two harness mistakes were caught and fixed before publishing (timeout polling quantised samples to 64.0 ms; `-B` recompiled Python on every run). Final numbers in `docs/BOSS_BENCHMARKS.md`.

## Phase 6: adversarial pentest v2

- Files: `docs/PENTEST_V2_BOSS.md`, `gecko/arti_runner.py` (`descendants_from_table`, `_windows_creation_time`), `gecko/test_pentest_v2.py` (12), `profiles/schema.py`, `backends/plan.py`, `gecko/opsec_launcher.py` (`..` refusal), `boss-rs/crates/foxedge-cli` (`rustix` NOFOLLOW, `create_new`), `foxedge-core` (`profile.rs`, `plan.rs`), `scripts/test_boss_parity.py` (21), `wallet-v2/packages/core/{src/vault.mjs,test/security.test.mjs}`, `ui/verify/{xss_probe.cjs,xss_server.py}`.
- Fixed: P1 Windows PID-reuse ordering (Medium), P5 hard-coded O_NOFOLLOW (Medium), P3 tz argument injection and `--opt=value` plan form (Low/Medium), P4 `..` in `--profile-dir` (Low), P5-1 vault document validation (Low/Medium). Each has a named regression test (see the report).
- Gates: gecko 505 OK (8 skipped); ui 18 OK; parity 21 OK; xss probe 12/12; wallet-v2 36 pass; `cargo fmt/clippy -D warnings/test` clean; windows-gnu clippy clean (compile only); `cargo audit` 0 vulnerabilities; `npm audit --omit=dev` 0. XPI sha256 `255b3e90...60e1d`; `v1.4.2` = `fe435489...`.
- Open: see "Low / Accepted / Human-gated" in the report. Next: Phase 7 (signing pack, README, final gate, CI).

## Phase 7: signing readiness pack, quickstart, final gate

- Files: `docs/SIGNING_GUIDE.md`, `docs/signing-templates/{windows-sign-template,macos-sign-template,release-gpg-checksums}.yml` (all disabled: outside `.github/workflows/`, jobs `if: false`, no secrets or identities invented), `docs/AMO_REVIEW_CHECKLIST.md`, `docs/FOXEDGE_BOSS_README.md`.
- Gates (local, Linux): gecko 505 OK (8 skipped); ui 18 OK; parity script 21 OK (it must be run as a script, `unittest discover` cannot find the CLI path); script tests (manifest, live-verify, bundle x2) OK; root `npm run check` 22 pass; `wallet-v2` 36 pass; `bundle_wallet.py --verify` unsigned-review, 263,490 B, 26 entries; `cargo fmt --check` OK; clippy `-D warnings` clean; `cargo test --workspace` 28 pass; XPI sha256 `255b3e90...60e1d`; `v1.4.2` = `fe435489...`; `dist/` ignored.
- Open: all signing, the external wallet audit, and the home-PC Mullvad/residential-proxy/physical-NIC capture are human steps. CI results are recorded in the final handback.

## Phase 8: Windows-only polish (wipe tiers, GPO warning, native launcher, Job Object, docs)

- Commits: `c2dceb7` (Python two-tier wipe, GPO warning, UI Wipe All), `0f73513` (Rust native launch, Job Object, wipe-all/burn, check-gpo, parity tests), then the loopback hostile-TZ fixture, Job Object CI script, docs commit.
- Files: `gecko/{wipe_all,gpo_check}.py`, `boss-rs/crates/foxedge-cli/src/{launch,wipe_all}.rs`, `boss-rs/crates/foxedge-net/src/{job,gpo}.rs`, `scripts/windows_job_verify.py`, `scripts/windows_live_qa.py` (hostile-TZ rows now navigate a 127.0.0.1 HTTP fixture with a 20 s page-load timeout; assertions unchanged), `scripts/windows_ui_verify.py` (WIPE + token rotation rows), `docs/signing-templates/certum-sign-template.yml` (disabled), README/SIGNING_GUIDE (v2 deferrals, wipe honesty).
- Local gates (Linux): gecko 517 OK (8 skipped); ui 22 OK; parity script 26 OK (1 skipped, Windows-only GPO); `gen_boss_rs_data.py --check` fresh; `cargo fmt --check`, `clippy -D warnings` (host and x86_64-pc-windows-gnu) clean; `cargo test --workspace` 39 passed; wallet-v2 36 pass; `windows_ui_verify.py` 28 rows 0 FAIL (Linux run).
- Found by review: the Rust default data dir used `APPDATA` while Python uses `LOCALAPPDATA`/`FOXEDGE_DATA_DIR`; fixed.
- Not done / honest: `--wipe-arti` not implemented (Arti state is per-session temp, always removed); native launch covers Arti and loopback socks5 only (forwarder and VPN stay Python, exit 5); Rust wipe does not clear the clipboard; Job Object behaviour against real Firefox ESR is known only from the Windows CI run recorded in the handback.
