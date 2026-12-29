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

## Platforms

**v1 is Windows-only** (Windows 10/11 x64, Firefox ESR 153.9.0). **Linux, macOS, Chrome and Edge: Deferred to v2, not actively built in v1.** The Unix/macOS source paths stay in the tree and still compile, but no CI runs them and nothing for them is released or claimed.

## Quick start (Windows; the Python launcher also runs elsewhere but is not verified there in v1)

```
python3 ui/server.py --open                        # local control UI, loopback only, one-time token in the URL fragment
python3 gecko/opsec_launcher.py --network arti --arti /path/to/arti --firefox /path/to/firefox
python3 gecko/opsec_launcher.py --network proxy --proxy-uri socks5://127.0.0.1:1080 --tz America/New_York --firefox /path/to/firefox
python3 gecko/opsec_launcher.py --network arti --preflight --firefox /path/to/firefox   # leak checks, exit 0/2/3, opens nothing
python3 gecko/opsec_launcher.py --sweep                                                 # remove leftovers of dead sessions
python3 gecko/opsec_launcher.py --burn [--clear-clipboard]                              # tier 1: stop this tool's sessions, wipe their ephemeral profiles
python3 gecko/opsec_launcher.py --wipe-all --confirm-wipe                               # tier 2: delete ALL FoxEdge data (exit 2 without --confirm-wipe)
foxedge-cli.exe --network arti --arti C:\path\arti.exe --firefox C:\FoxEdge\FirefoxESR\firefox.exe launch   # native launcher in a kill-on-close Job Object
foxedge-cli.exe check-gpo                                                               # amber warning if HKLM/HKCU Mozilla Firefox policies exist
```

The UI Diagnostics page has the red **Wipe All FoxEdge Data** button (you must type `WIPE`; it rotates the UI token). Burn leaves persistent profiles alone; Wipe All does not. Neither touches your daily-driver Firefox, `$HOME`, the temp or AppData root, or `distribution/policies.json` (unless `--remove-policies`).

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
- Chrome and Edge: Deferred to v2, not actively built in v1. Any Chrome dates (for example when the hidden MV2 flag disappears, "Chrome 151") are community-reported and unverified.
- The Rust CLI launches natively only Tor/Arti and a loopback `socks5://127.0.0.1:PORT` proxy. A remote or credentialed proxy (needs the loopback forwarder) and system-VPN mode stay in the Python launcher; the CLI exits 5 with a message. `--wipe-arti` does not exist: Arti state lives in a per-session temp folder that every burn and wipe already removes.
- **Wiping is best effort.** Deleting files on an SSD or copy-on-write filesystem does not guarantee the bytes are gone; BitLocker (full-disk encryption) is your real protection. FoxEdge does not erase the pagefile, hibernation file or volume shadow copies, and cannot erase logs held by an external proxy, VPN or server. Python/JavaScript memory is cleared only as far as the garbage collector allows.

More: `docs/PENTEST_V2_BOSS.md`, `docs/BOSS_RUST_PARITY.md`, `docs/BOSS_BENCHMARKS.md`, `docs/AMO_REVIEW_CHECKLIST.md`.
