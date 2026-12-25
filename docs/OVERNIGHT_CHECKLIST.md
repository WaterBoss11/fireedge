# [NEW DRAFT] FireEdge Wallet verification and launch gates

Baseline [bdc4694](https://github.com/WaterBoss11/fireedge/commit/bdc46946be8392e24286276044c8ff2658535fb6).
Use the exact successor commit and its Actions logs for results. An unchecked
item remains open even when neighboring tests pass. Record the reviewer,
revision, OS, tool versions, test ID, outcome and evidence for each gate.
No signed release, independent audit or real-device test is asserted here.

## File and test labels

| Label | Scope |
| --- | --- |
| [NEW DRAFT] | Root package.json, generated package-lock.json, tsconfig.json, src/**, tests/wallet/**, wallet lint, staging, check and bundle scripts, bundle test, gecko/test_storage_audit.py, SECURITY.md, this checklist and ci-release.yml. Every new test in those files inherits this label. |
| [REFACTOR] | README.md, gecko/profile_check.py, gecko/test_gecko.py, gecko/wallet_test.py and scripts/scan_profile_storage.py. Existing UI and profile checks retain their assertions. |
| [NEEDS LOCAL RUN] | Physical hardware, native toolbar lifecycle, device pairing, release signature and attestation verification, live-chain behavior and all unchecked launch criteria. |

## Reproduce the review build

Use a clean throwaway checkout of the reviewed commit with Git, Node 24.24.0,
npm and Python 3.11 or newer. The command installs locked packages in the root
and labs/wallet with lifecycle scripts disabled. It recreates those two
node_modules directories. Dependency installation needs npm registry access.
The wallet tests use no wallet service. No browser is launched locally.

Linux and macOS, from the repository root:

```sh
node --version
python3 scripts/check_wallet.py
python3 scripts/bundle_wallet.py --verify
```

Windows PowerShell, from the repository root:

```powershell
node --version
py -3 scripts/check_wallet.py
if ($LASTEXITCODE) { throw 'Wallet gate failed' }
py -3 scripts/bundle_wallet.py --verify
if ($LASTEXITCODE) { throw 'Rebuild mismatch' }
```

The gate runs a focused TypeScript capability lint, strict compilation, unit
tests, a deterministic QR mutation sweep, the existing Labs format tests,
the Gecko and new tab suites, and archive rejection tests. It stages only the
development package in dist/wallet and produces dist/FireEdge-Wallet-Review.xpi
and dist/SHA256SUMS. Independent output directories share the same toolchain
and locked dependencies. Reproducibility is scoped to the XPI, not the browser.

The review workflow runs only on relevant pushes to labs/gecko-rebuild. It
compares Windows and macOS digests to Ubuntu. Check each job and SHA manually.
Only GitHub-hosted disposable profiles run the UI checks. They install the
verified clean package temporarily, then use a separate instrumented copy to
exercise the popup document and decode QR pixels. The standard Gecko workflow
exercises the older source overlay separately.
[REFACTOR] After the Linux checks, only the verified unsigned review XPI is
retained as `unsigned-ci-review-only-<short-sha>` for seven days. Compare the
extracted XPI digest, not the enclosing Actions ZIP. No release is published.

On Linux with Python 3.12+, run `python3 scripts/reproduce_wallet.py` after
the local gate from a clean checkout. It exports HEAD twice and uses separate
installs and caches, UTC and America/Los_Angeles, and the commit epoch. It
compares both results with the local XPI. Native Linux checks the tarball
against staging, then compares staging with a same-revision review build.
The review build adds the guard, adapters, security modules and license.
It renames the payment source and changes one import and the manifest name
and version.

The JSON storage report includes status, file count and skipped lock links.
Only the unchanged POSIX root lock captured from the live fixture PID may
be skipped after shutdown. Its metadata is checked without following the link.
Changed, unknown or nested links, unreadable files, missing preferences and
unexpected file types fail the check. Regular lock files are scanned. No
scan result means unverified. Only literal UTF-8 and UTF-16 LE/BE markers are
covered. Use the gated CI harness, never a customer directory.

The disabled verification job documents the detached signature and GitHub
provenance checks. It has no keyring, trusted artifact handoff, signing
identity or token permissions for issuance. Before enabling it, independently
approve the signer, provision the trusted public verification material and
candidate through a protected workflow, and bind provenance to that actual
workflow and commit. Require a separate Mozilla package signing decision.
Never treat a skipped job as a passed control.

## [REFACTOR] Launch priorities

### 1. [NEEDS LOCAL RUN] Signed releases and update verification

- [ ] Verify detached signatures, signer identity, build provenance, installer
  and update integrity, downgrade prevention and rollback on every supported OS.
- [ ] Verify the candidate and updater reject unsigned, tampered and wrong-signer
  packages. Record the commit, digest, trusted publisher and test results.
  Keep unsigned builds internal. Never distribute them to external testers.
  A checksum or successful CI job alone cannot satisfy this gate.

### 2. [NEEDS LOCAL RUN] Devnet transaction testing

Complete the signing and update gate before starting devnet transactions.
Keep device signing, broadcast and live pooling disabled.

## [NEEDS LOCAL RUN] Before devnet

- [ ] All three OS gates pass at one revision. Preserve only sanitized counts,
  job URLs, commit and digest. Verify the release workflow stays read-only.
- [ ] Split test and mainnet chain identifiers and formats. Require a visible
  test-only network. Reject production endpoints, addresses and mismatched
  chain IDs. Current parser accepts mainnet formats, so do not connect it.
- [ ] Compare QR pixels against a separate decoder after edits and restart.
  Substitute a second valid synthetic address to verify independent comparison,
  review cancellation, clipboard replacement and rejection of stale prompts.
- [ ] Exercise malformed requests, Unicode, approval scopes, missing hardware,
  timeouts, disconnects and replay. Confirm no fallback signer or pool access.
- [ ] Establish a private reporting channel and two-person branch review.

## [NEEDS LOCAL RUN] Before testnet

- [ ] Use an isolated local chain with fictional balances and deterministic
  state. Simulate stale RPC replies, outages, wrong chain, conflicting heads,
  rate limits and failover. Require explicit provider consent and bounded retries.
- [ ] Prove reorg handling with orphaned receipts, rollback, replacement and
  restored balances. Never rebroadcast automatically or mark pending as final.
- [ ] Confirm ERC-20 revoke-to-zero and subsequent state read, Permit2 spender
  and token-layer revocation, expiration and nonce invalidation. Refuse unknown
  calls, unlimited grants, batch, operator and unsupported signatures.
- [ ] Verify the signed device application and supported firmware matrix.
  Pair a dedicated test device through an approved transport, verify ownership
  and full trusted display, reject blind prompts, test refusal and disconnect.
  Use no device with funded accounts. Keep backups out of the browser.
- [ ] Independently decode unsigned bytes and bind them to all displayed
  outputs, change, fees, token contract and chain. Match returned signed bytes.
  No transport implementation currently meets this gate.

## [NEEDS LOCAL RUN] Before independent audit

- [ ] Freeze a commit and reproducible manifest. Supply locked dependencies,
  device and protocol versions, trust boundaries, diagrams, test matrix,
  sanitized failure logs, release policy and known limitations.
- [ ] Review the exact XPI, native package and signed updater independently.
  Verify no privilege expansion, test files, fixture data or unchecked updates.
- [ ] Document every provider's retention and failure behavior. Inspect
  external-wallet metadata and OS persistence on supported platforms using
  approved synthetic fixtures. Test the actual toolbar and cold restart.
- [ ] Prepare a separate, authorized valueless testnet plan. Record unsupported
  device and network combinations. No real funds or user data.

## [NEEDS LOCAL RUN] Before mainnet

- [ ] Independent reviewers assess the final source and distributed bytes,
  signer integration, transaction binding, supply chain, privacy disclosures,
  device lifecycle, rollback, recovery and incident response.
- [ ] Close all critical and high findings with regression tests and an
  independent retest. Document acceptance or remediation of lower-risk items.
- [ ] Confirm current hardware support, verified backups on the test device,
  recovery rehearsal, approved operational policies and maintained security updates.
- [ ] Obtain separate written release approval. Until then keep signing,
  broadcasting, real mixing and mainnet operations disabled.

## Independent audit handoff

Review the exact diff from bdc4694, the complete staged add-on including
third-party code, gecko/wallet/**, labs/wallet/**, src/**, packaging and CI,
and the instrumented vs clean package boundary. Trace untrusted URI and QR
input through normalization, validation, amount and fee arithmetic, approval
policy and hardware handoff. Check cancellation, stale state, changed outputs,
confused networks, duplicate requests, permissions, data retention, clipboard
and provider disclosures. Distinguish conditional architecture review from
evidence for a working signer. Return a versioned findings register with
impact, affected component, reproduction using synthetic fixtures, recommended
fix, regression ID, retest result and residual risk. Exclude real profiles,
funded devices, public-network probing and any disclosure of private material.
