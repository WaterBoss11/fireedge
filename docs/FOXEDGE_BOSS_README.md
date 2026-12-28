# FoxEdge Boss

A hardened-Firefox launcher with three purpose-built profiles, a local control UI and an in-memory testnet wallet engine. It is **experimental and unaudited**. It does not replace Tor Browser or Tails for a nation-state threat model.

## Where it sits

| | FoxEdge Boss | Mullvad Browser | Tor Browser | Stock Firefox |
|---|---|---|---|---|
| Base | Native Firefox ESR 153.9.0, launched with generated prefs | Tor Browser patches, no Tor | Tor Browser patches over ESR | Mozilla build |
| Anonymity set | **Small** (a custom configuration is its own fingerprint) | Large (everyone uses the same build) | Largest | None |
| Network | Arti (Tor) listener, custom proxy, or system VPN, fail-closed | Your VPN (made for Mullvad VPN) | Tor | Direct |
| Fingerprint defence | Tor/Arti: full RFP, UTC (`Atlantic/Reykjavik`). Custom proxy: Fingerprinting Protection, optional `--tz` | RFP, uniform | RFP, uniform | Off by default |
| Ephemeral by default | Yes, wiped on exit | Optional | Optional | No |
| Ad blocking | Optional pinned uBlock Origin 1.78.2, off by default | uBlock Origin included | NoScript, no ad blocker | Add-ons |
| Signed installers | **Not yet** | Yes | Yes | Yes |
| Independently audited | **No** | Yes (by others) | Yes (by others) | Yes |

Read it plainly: if you need the best anonymity, use Tor Browser. FoxEdge Boss is for people who want ephemeral, proxy-routed sessions with a control UI and fewer moving parts to configure.

## Three profiles

- **Disposable Browsing:** ephemeral, wiped when the window closes. Optional uBO (see below).
- **Tor Ephemeral:** routes through an Arti listener you installed; full RFP and UTC. Persistent flags are refused here (exit 2).
- **Wallet Vault:** separate install and profile for wallet work. Never shares storage with the others.

## Quick start (Linux, macOS, Windows)

```
python3 ui/server.py --open                        # local control UI, loopback only, one-time token in the URL fragment
python3 gecko/opsec_launcher.py --network arti --arti /path/to/arti --firefox /path/to/firefox
python3 gecko/opsec_launcher.py --network proxy --proxy-uri socks5://127.0.0.1:1080 --tz America/New_York --firefox /path/to/firefox
python3 gecko/opsec_launcher.py --network arti --preflight --firefox /path/to/firefox   # leak checks, exit 0/2/3, opens nothing
python3 gecko/opsec_launcher.py --sweep                                                 # remove leftovers of dead sessions
```

Custom proxy without `--tz` gives UTC (`Atlantic/Reykjavik`); the CLI, events and UI say so. Persistent profiles use `--profile-dir DIR --persist` (not allowed with Arti).

## uBlock Origin and the kill switch

uBO is staged only by an explicit command, never at launch, and only into the dedicated Disposable-Browsing install:

```
python3 scripts/fetch_pinned_ubo.py --firefox /path/to/firefox --apply     # verified against the pin first, nothing written on mismatch
python3 gecko/opsec_launcher.py --with-ubo ...                              # opt in per launch
python3 gecko/opsec_launcher.py --without-ubo ...                           # default, and the emergency kill switch
python3 scripts/fetch_pinned_ubo.py --firefox /path/to/firefox --remove     # delete the staged file
```

Version 1.78.2 is pinned with auto-update off. See `docs/UBO_UPDATE_POLICY.md`. Never put it in the Wallet Vault install.

## What it does not do

- **Signing:** nothing is signed yet, so Windows SmartScreen and macOS Gatekeeper will warn. See `docs/SIGNING_GUIDE.md`.
- **Wallet v2** is an in-memory testnet engine, vault persistence not wired yet. Signing and broadcast are disabled, `MAINNET_BROADCAST_ENABLED = false` and immutable. No external audit has been done; one is required before any mainnet switch.
- **Firefox Remote Settings** stays enabled and goes through the configured proxy, so Mozilla's certificate and blocklist updates keep working.
- No telemetry, no automatic geo-IP lookup, no external fonts/scripts/analytics, no add-on downloads at launch.
- Windows, Mullvad and packet-capture checks count only when run in CI or on real hardware; see `docs/BOSS_SESSION_LOG.md` for what ran.
- Chrome and Edge are experimental policy generators, not runtime-verified.
- The Rust CLI (`boss-rs`) mirrors validation, planning, wipe and ownership checks but does not launch Firefox yet.

More: `docs/PENTEST_V2_BOSS.md`, `docs/BOSS_RUST_PARITY.md`, `docs/BOSS_BENCHMARKS.md`, `docs/AMO_REVIEW_CHECKLIST.md`.
