# AMO review checklist (wallet extension)

Context (owner-supplied, not independently verified here): AMO reviewers have heightened scrutiny of wallet and crypto add-ons after the August and October 2026 fake-wallet takedown waves. Expect a manual review and possible questions. Plan for that, do not try to avoid it.

Current state: `dist/FireEdge-Wallet-Review.xpi` is an unsigned review build, byte-identical at SHA-256 `255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d` (263,490 B, 26 entries). It must not be modified. The v2 wallet is an in-memory testnet engine, vault persistence not wired yet, signing and broadcast disabled.

## Before submitting

- [ ] Name, icon and description cannot be confused with an existing wallet. No claim of custody, security audit or "safe". Say "testnet", "signing disabled".
- [ ] Permissions are the minimum; each is justified in the listing notes. No remote code, no `eval`, no external scripts, fonts or analytics (the repo's lint enforces this: `npm run check`).
- [ ] Privacy policy states: no telemetry, no network calls by the extension, no data leaves the device.
- [ ] Reviewer notes say plainly that mainnet is disabled, with the constants and the tests that prove it (`wallet-v2` `security.test.mjs`, lock tests).
- [ ] Provide test seed/addresses as public test vectors only. Never real addresses or keys.

## Source-submission packaging (required because the code is bundled)

- [ ] `python3 scripts/bundle_wallet.py --verify` passes.
- [ ] Source zip contains every input file, lockfiles, exact Node/npm versions, and `README` build steps that reproduce the XPI byte for byte: `scripts/reproduce_wallet.py` is the check; run it and attach its output.
- [ ] No minified or generated file without its source in the zip.
- [ ] `git rev-parse HEAD` of the submitted tree is recorded in the reviewer notes.

## Reproducible build

- [ ] Fresh checkout, `npm ci`, build, compare SHA-256 with the submitted XPI. A mismatch blocks submission.

## After

- [ ] Respond to reviewer questions the same day; do not re-upload a changed binary without updating the source zip.
- [ ] Do not describe the add-on as audited. An external wallet audit is required before any mainnet switch.
