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
