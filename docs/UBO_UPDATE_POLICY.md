# uBlock Origin: pin, update policy and kill-switch

## What ships

- Pin: `distribution/pinned_extensions.json` -> `uBlock0@raymondhill.net` **1.78.2**, `GPL-3.0-only`, Firefox 128+, 4,650,809 bytes, released 2026-12-23.
  The sha256 (`8e2ab7a5…8d10fe`) was taken from addons.mozilla.org's API and re-computed on the downloaded file by `scripts/fetch_pinned_ubo.py`; both matched.
  A pin whose sha256 is not 64 hex digits (for example `UNVERIFIED_OFFLINE`) makes every consumer refuse.
- Nothing downloads at launch. `scripts/fetch_pinned_ubo.py --firefox PATH --apply` is the only downloader: it checks sha256, size, the Mozilla signature entry,
  the manifest id/version/min Firefox and the exact permission set **before writing**, then stages
  `<install>/distribution/extensions/uBlock0@raymondhill.net.xpi`.
- The launcher loads it only with `--with-ubo` (Custom Proxy or system VPN). `--with-ubo` is refused in Tor/Arti (crowd uniformity) and is never used for the wallet.
- Policy (`scripts/install_policies.py --with-ubo`) allows exactly `{"installation_mode": "allowed", "private_browsing": true}` (or the forced
  variant with `updates_disabled: true`). `private_browsing: true` is needed because every FoxEdge window is a private window and an extension that is not
  allowed there is installed but inert (found by `scripts/ubo_live_check.py`: no blocking until it was set). Any other key, `install_url`, `runtime_allowed_hosts`,
  or any other third-party id is refused by `opsec_launcher._policy_doc_findings`.
- Optional `3rdparty.Extensions["uBlock0@raymondhill.net"].toOverwrite.filterLists` accepts only the stock default tokens
  (`user-filters, ublock-filters, ublock-badware, ublock-privacy, ublock-abuse, ublock-unbreak, easylist, easyprivacy, urlhaus-1, plowe-0`), so FoxEdge never builds a unique filter set.
  Unknown tokens, URLs, `trustedSiteDirectives`, custom filters and any `userSettings` other than the exact `autoUpdate` string pair below are refused.

## Separate install directories (why Wallet Vault never has uBO)

Policies and `distribution/extensions` belong to an **install directory**, not a profile. Keep two ESR installs:

| Install | uBO | Used by |
|---|---|---|
| Disposable-Browsing ESR | staged, `--with-ubo` | `Disposable Browsing` profiles |
| Wallet Vault ESR | never staged; policy has no uBO entry | `Wallet Vault`, Tor/Arti sessions |

uBO is a high-privilege MV2 extension (`<all_urls>`, `webRequest`, `webRequestBlocking`, `privacy`, `dns`). Keeping it out of the install that touches the wallet removes it from that attack surface.

## First-start egress and the stale-list trade-off

Measured on real Firefox ESR 153 (`scripts/ubo_live_check.py`, loopback proxy): zero requests to `addons.mozilla.org`. Without further configuration a fresh uBO 1.78.2
contacts about 8 hosts a few seconds after first start (`ublockorigin.github.io`, `ublockorigin.pages.dev`, `cdn.jsdelivr.net`, `raw.githubusercontent.com`,
`malware-filter.gitlab.io`, `curbengh.github.io`, `pgl.yoyo.org`, `publicsuffix.org`): its own filter-list and public-suffix updater.

`--with-ubo` therefore ships `3rdparty.Extensions["uBlock0@raymondhill.net"].userSettings = [["autoUpdate", "false"]]` (string pair, exactly). With it the same run asked the
proxy for **0** of those hosts, in 2 of 2 local runs and in CI, while the ad fixture stayed blocked and the no-uBO control still loaded it. The guard accepts only this exact pair.
(The boolean form `["autoUpdate", false]` did not work and is refused.)

Trade-off: with auto-update off the lists stay at the copy bundled in the pinned 1.78.2 file. They go stale between re-pins, so blocking quality decays until the pin is bumped
(see the SLA below). That is the price of "no silent third-party contact at startup".

## Patch SLA and GHSA-cmqw-9r2w-6wv2

Source and verification status: the facts below were supplied by the project owner. This session tried to read the advisory (`https://github.com/gorhill/uBlock/security/advisories/GHSA-cmqw-9r2w-6wv2`) and was refused (the session is bound to this repository), so **they are NOT independently verified**. Before relying on them, open the advisory and the Tails 7.17.1 release notes and compare:

- Published 2026-11-15, severity High, no CVE; affects uBlock Origin **1.75.2 and lower** (a one-click UXSS).
- First fix **1.75.4** (2026-11-03, a secret-token gate). Hardening in **1.76.0** (2026-11-08, filter validation) and **1.76.4** (2026-11-15, removed the unused `warOrigin`/`warSecret`).
- Tails **7.17.1** (2026-11-17) temporarily removed uBO in an emergency update. uBO Lite older than `2026.1110.1816` had a milder related flaw.
- The pinned 1.78.2 is newer than every fixed version above.

`distribution/extensions` installs are never updated by Firefox, so **FoxEdge owns the patch SLA**:

1. `.github/workflows/check-ubo-version.yml` warns when AMO serves a newer version than the pin. It runs weekly and by hand **once the file is on the repository's default branch**; until then GitHub does not schedule it.
2. On any uBO security advisory: read it, update `distribution/pinned_extensions.json` (new `sha256`, `size_bytes`, reviewed `expected_permissions`), run `scripts/fetch_pinned_ubo.py` and `scripts/ubo_live_check.py`, commit.
3. Target: pin a fixed version within 72 hours of an advisory that affects the pinned version. This is a target, not a measured record.

## Emergency kill-switch

1. `python3 scripts/fetch_pinned_ubo.py --firefox PATH --remove` (deletes the staged XPI).
2. `python3 scripts/install_policies.py --firefox PATH --without-ubo --apply --yes-block-third-party-extensions` (rewrites the policy without uBO).
3. Launch with `--without-ubo` (the default). A profile that still carries the file is refused by the launcher guard unless `--with-ubo` is given.
