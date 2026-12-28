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
  Unknown tokens, URLs, `trustedSiteDirectives`, custom filters and `userSettings` are refused.

## Separate install directories (why Wallet Vault never has uBO)

Policies and `distribution/extensions` belong to an **install directory**, not a profile. Keep two ESR installs:

| Install | uBO | Used by |
|---|---|---|
| Disposable-Browsing ESR | staged, `--with-ubo` | `Disposable Browsing` profiles |
| Wallet Vault ESR | never staged; policy has no uBO entry | `Wallet Vault`, Tor/Arti sessions |

uBO is a high-privilege MV2 extension (`<all_urls>`, `webRequest`, `webRequestBlocking`, `privacy`, `dns`). Keeping it out of the install that touches the wallet removes it from that attack surface.

## Honest egress note

Measured on real Firefox ESR 153 (`scripts/ubo_live_check.py`, loopback proxy): zero requests to `addons.mozilla.org`, but a fresh uBO 1.78.2 contacts its own
list/PSL hosts a few seconds after first start: `ublockorigin.github.io`, `ublockorigin.pages.dev`, `cdn.jsdelivr.net`, `raw.githubusercontent.com`,
`malware-filter.gitlab.io`, `curbengh.github.io`, `pgl.yoyo.org`, `publicsuffix.org`. In FoxEdge these go **through the configured proxy** (never direct), but they are
third-party contact at startup. A managed `userSettings` `autoUpdate=false` did **not** stop it, so the guard does not accept that key. If that is unacceptable for a profile, run it with `--without-ubo`.

## Patch SLA and the November 2026 advisory

`updates_disabled`/`installDistroAddons` means Firefox never updates uBO: **FoxEdge owns the patch SLA**. The Boss brief cites a one-click UXSS advisory
(`GHSA-cmqw-9r2w-6wv2`; Tails 7.17.1 emergency removal on 2026-11-17; fixed in uBO 1.76.2/1.76.4). This session could not reach the advisory or the uBO repository to verify those details
(`api.github.com` for that repository was not reachable), so treat them as reported, not verified, and read the advisory before relying on this text. What follows does not depend on it:

1. `.github/workflows/check-ubo-version.yml` runs weekly and warns when AMO serves a newer version than the pin.
2. On any uBO security advisory: read it, run `scripts/fetch_pinned_ubo.py` against the fixed version after updating `distribution/pinned_extensions.json` (new `sha256`, `size_bytes`, `expected_permissions` reviewed line by line), run `scripts/ubo_live_check.py`, commit.
3. Target: pin the fixed version within 72 hours of an advisory that affects the pinned version. This is a target, not a measured record.

## Emergency kill-switch

1. `python3 scripts/fetch_pinned_ubo.py --firefox PATH --remove` (deletes the staged XPI).
2. `python3 scripts/install_policies.py --firefox PATH --without-ubo --apply --yes-block-third-party-extensions` (rewrites the policy without uBO).
3. Launch with `--without-ubo` (the default). A profile that still carries the file is refused by the launcher guard unless `--with-ubo` is given.
