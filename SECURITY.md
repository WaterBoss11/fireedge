# [NEW DRAFT] FoxEdge security, threat model and verification

**FoxEdge is experimental and unaudited.** No independent security review has
been done. A passing test run, a checksum or a signature is not an audit. The
Gecko development branch, the older Chromium Labs app, the stable Windows
releases and the unsigned review extension are distinct products. No wallet
build is approved for real funds.

## Life-or-death warning

If your threat model includes a nation-state, a hostile employer or family, a
journalist's source, a dissident, or anyone who could be harmed if you are
identified, **do not rely on FoxEdge.** Use the official **Tor Browser on Tails
OS**, or **Qubes OS with Whonix**. FoxEdge Strict OPSEC Mode is not Tor Browser:
it uses an ordinary Firefox build, does not provide Tor Browser's
fingerprint uniformity, and its Arti routing is optional, new and unreviewed by
us.

**No browser on Windows can erase what Windows itself keeps.** Telemetry, crash
reports, the search index, Recall-style snapshots, Prefetch, jump lists,
shellbags, the pagefile and hibernation file, the USN journal, antivirus
scanning, and SSD wear levelling can all retain traces outside any browser
profile. Deleting a temporary profile (including "Burn & Close") removes
that directory. It does not reach RAM, swap, those logs or flash storage.
macOS and Linux have equivalents. Your network, your ISP and the sites you
visit are also unaffected by anything on your device.

## What FoxEdge tries to protect against

| Feature | Aim | Does not cover |
| --- | --- | --- |
| **Daily Driver** (`gecko/privacy.json`, per-profile uBlock Origin and SponsorBlock) | Fewer trackers, ads, telemetry and studies in everyday browsing | Anonymity: sites and your network still see your IP. Safe Browsing is on in this mode, so Firefox sends list updates, partial URL hashes and download hashes to Google. |
| **Strict OPSEC Mode** (`gecko/opsec_launcher.py`) | A fresh 0700 temp profile per run, no extensions, no Safe Browsing, wiped on exit | A hostile OS, malware, RAM and disk forensics, browser fingerprinting, anything you log into |
| **Fail-closed Arti/Tor routing** (`gecko/arti_runner.py`, `gecko/proxy.py`) | Firefox is stopped if the proxy dies, and a non-loopback Arti listener is refused. It never falls back to a direct connection. | A weakness in Arti, traffic correlation, or a bug in our checks |
| **Image metadata scrubber** (`tools/metadata_scrubber.*`) | Offline, lossless removal of EXIF, GPS, XMP and similar from JPEG, PNG and WebP, then a re-parse to check | Metadata hidden in pixels, invisible watermarks, sensor noise, file names and file-system times, other formats |
| **Link sanitizer** (`tools/link_cleaner.*`) | Offline removal of known tracking parameters before you share a link | Short links and per-share path IDs (it warns), trackers it does not know |
| **Monero view-only / cold-signed workflow** (`gecko/monero_rpc.py`) | A loopback-only client for a view-only `monero-wallet-rpc`. It prepares an *unsigned* transaction set; you sign it on a separate offline wallet. | It cannot prove the wallet is view-only, and it does not protect a compromised machine from showing you the wrong thing |

### Mozilla Remote Settings: Strict OPSEC versus Daily Driver

Firefox 153 contacts Mozilla's Remote Settings service (`firefox.settings.services.mozilla.com`) on its own for blocklists,
certificate data and similar content. It **ignores** a `services.settings.server` override in `user.js` on release builds
unless the environment variable `MOZ_REMOTE_SETTINGS_DEVTOOLS=1` is set. So the two modes differ:

| | Strict OPSEC | Daily Driver |
| --- | --- | --- |
| How Firefox is started | by `gecko/opsec_launcher.py` or `arti_runner.py`, which set `MOZ_REMOTE_SETTINGS_DEVTOOLS=1` | by you, from your own shortcut and profile; FoxEdge has no launcher in this path |
| `services.settings.server` | honored (a dummy URL), so no Remote Settings request is made | **ignored: Firefox still contacts Mozilla Remote Settings** |
| Checked how | local SOCKS canary in `scripts/fe_live_verify.py` against Firefox ESR 153.9.0 saw zero connections outside the test server | not blocked; do not expect it to be |

If you must stop Remote Settings in Daily Driver, start Firefox yourself with `MOZ_REMOTE_SETTINGS_DEVTOOLS=1` set, or use
Mozilla's enterprise policy `DisableRemoteSettingsAndAcceptSecurityConsequences` (it needs a `policies.json` in the Firefox
install, which FoxEdge never writes). Both trade away security updates to blocklists and certificate data; read Mozilla's
policy text first. The same live run also showed Firefox contacting the OpenH264 and Widevine download servers; `privacy.json`
now turns those components off in **both** modes, which also means DRM-protected video will not play.

The wallet bridge page and the review add-on never ask for, store or transmit
a seed phrase or private key, and nothing in this repository signs or
broadcasts a transaction. If a page ever asks you for one, close it.

## Verify before you run anything

A checksum from the same place as the download proves only that the download
was not corrupted. It does not prove who built it. A signature or a build
attestation can. **At the time of writing, no release has been signed with a
published key**, and unsigned development builds say so in their CI log
(`[UNSIGNED DEV BUILD]`). Treat any download as untrusted until you have done
the checks below, and ask the maintainer to confirm a key fingerprint through
a second channel before you trust a signature.

### Windows (PowerShell)

```powershell
# 1. Hash the file and compare it with the SHA256SUMS line for that exact name
Get-FileHash -Algorithm SHA256 .\FoxEdge-Setup.exe
Select-String -Path .\SHA256SUMS -Pattern 'FoxEdge-Setup.exe'

# 2. Check the Authenticode signature (a signed build shows Valid and a publisher you recognise)
Get-AuthenticodeSignature .\FoxEdge-Setup.exe | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate

# 3. The unsigned review add-on
Get-FileHash -Algorithm SHA256 .\FireEdge-Wallet-Review.xpi
# must print exactly: 255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d
```

`NotSigned` is expected for development builds. Windows SmartScreen will warn
for them. Do not disable SmartScreen to get past it.

### Linux

```sh
# 1. Check every file listed in the manifest
sha256sum -c SHA256SUMS

# 2. Check the detached signature on the manifest, after importing the public
#    key you obtained and confirmed independently
gpg --import fireedge-release.pub
gpg --fingerprint            # compare with the fingerprint the maintainer gave you elsewhere
gpg --verify SHA256SUMS.asc SHA256SUMS

# 3. The unsigned review add-on
sha256sum FireEdge-Wallet-Review.xpi
# must print: 255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d
```

`gpg --verify` printing "Good signature" for a key you have not confirmed
proves nothing. A tampered manifest with a matching signature from an
attacker's key also says "Good signature".

### Source-bound build provenance (GitHub CLI)

```sh
gh attestation verify FoxEdge-Setup.exe --repo WaterBoss11/fireedge
```

### Rebuild the review add-on yourself

```sh
python3 scripts/bundle_wallet.py --verify    # checks size, entry count and the SHA-256 above
python3 scripts/reproduce_wallet.py          # independent rebuilds must match
```

The review add-on is **unsigned and for review only**, and its hash is the same
in every build by design. Matching it tells you the file is the reviewed file.
It does not tell you the file is safe for funds.

## Monero: cold-signing warning

`gecko/monero_rpc.py prepare` writes an `unsigned_txset` file. Handle it like
payment paperwork that an attacker can change:

- Keep it only in a directory only your account can read (mode 0700; the
  tool writes the file 0600 and never overwrites). Do not put it in a synced
  folder, a chat, an email or a shared drive. It reveals your destination,
  amount and outputs.
- Carry it to the offline signer on a clean removable drive, and erase it from
  both places afterwards. Deleting a file does not securely erase it.
- **Verify on the offline signer's own screen**: the full destination address,
  the amount and the fee. Never trust what the online machine displays. If the
  machine that prepared the transaction is compromised, it can swap the
  destination inside the file.
- Run `monero-wallet-rpc` only with a **view-only** wallet, bound to
  `127.0.0.1`. Spend keys and seeds must never be on the online machine. The
  client discards any reply that carries signed data, but it cannot prove the
  wallet is view-only.

---


## FireEdge Wallet review add-on: what the pieces can do

| Component | Allowed behavior | Trust boundary |
| --- | --- | --- |
| Receive helper | Validate public format and checksum, display an address or QR, copy when requested | Cannot prove control, network membership of an EVM account, or receipt. Clipboard history and synchronization can outlive the popup. |
| BTC and XMR payment helper | Encode one address and exact amount for an external wallet | A scan can prompt a real payment elsewhere. The extension has no signing, broadcast, balance or confirmation service. |
| Practice ledger and Pool demo | Mutate fictional balances in memory, cancel and reset | No signer, real pool, deposits, fees, relays or anonymity service. Keep these components independent. |
| Review add-on | Validate a serialized URI again before QR display | Only the separately staged XPI uses the TypeScript guard. The native source package still uses its existing serializer. |
| Adapter library | Review a decoded native transfer and project an allowance from supplied state | No raw transaction decoder, EVM execution, nonce lookup, ownership check or network truth. External input must be inert data. Never expose this API to pages. |
| Hardware hook | Model a separate device decision on a frozen snapshot | Default transport always refuses. Even a positive mock result is unsigned. No device or account pairing is present. |

## Authorization rules

The review build never accepts recovery material or signing keys. Never request it
in a ticket, screenshot, QR, device log, test fixture or support chat. Do not
add software signing as a fallback. No arbitrary messages, raw hashes or blind
signing. No pool-to-signer path.

A future backend needs an independent review of network-specific transaction
decoding, account binding, trusted display, change and every output, total
fees, device identity and returned transaction verification. Bind the user's
approval and the device confirmation to the same exact unsigned transaction.
Discard state after edits, hide, lock, navigation, disconnect, expiry or
cancellation. A mock receipt cannot authorize a spend. Hardware signing
requires a separate reviewed change and physical-device tests.

The decoded QR parser accepts a narrow subset of
[BIP 321](https://bips.dev/321/),
[Monero URI](https://github.com/monero-project/monero/blob/master/docs/URI_SCHEME.md)
and [ERC-681](https://eips.ethereum.org/EIPS/eip-681). It accepts only one
positive amount and one recipient. BTC and XMR use decimal coin units. ETH
requires explicit chain 1 and integer wei. It rejects extra fields, aliases,
escapes, Unicode, indirect requests and contract calls. This is a mainnet
format check using synthetic data. There is no testnet mode.

The approval projection covers direct ERC-20 approval and Permit2 AllowanceTransfer
single grants only. Require an independently selected owner, token, chain,
spender, domain, nonce, current state and cap. Reject nonzero replacements,
unlimited grants, stale or long-lived permits and unsupported types. A zero
projection models revocation only. Check mined state, token-level Permit2
approval, spender allowances and unexpired signed permissions separately.
Disconnecting a website does not revoke approvals. SignatureTransfer, NFT
operators and batch permits are unsupported. See the
[Permit2 interfaces](https://github.com/Uniswap/permit2/tree/main/src/interfaces).

## Privacy, devices and failure boundaries

- The clean extension has no host permissions, background task, remote code,
  storage permission or native messaging. Its extension CSP denies connection
  APIs. A single blocked loopback fetch is evidence for that path only.
- Wallet RPC endpoints, relay providers, analytics and retention periods are
  absent from this design. Nothing establishes what an external scanner,
  device companion, node, browser, exchange or OS retains. They may observe
  IP addresses, identifiers, amounts, destinations and timestamps. A public
  ledger and identity records can correlate activity. No anonymity guarantee.
- Before adding any provider, document ownership, endpoints, data fields,
  logging, region, retention, deletion, backups, failover and consent. A
  provider outage must not silently enable another provider or direct route.
- A malicious OS, another extension with page access, a clipboard utility,
  screenshots or a compromised build can substitute a valid address. Use
  a clean profile. Verify the entire destination against an independent
  source on a trusted device. Never approve unreadable prompts.
- CI uses public and synthetic examples. It checks closed disposable profiles
  for selected literals and archive contents for fixture markers. It cannot
  exclude compressed content, encrypted stores, device logs, swap, crash dumps,
  external files or all network activity. [REFACTOR] The Linux wallet job retains only the
  verified unsigned review XPI for seven days as a GitHub Actions artifact.
  Anyone with artifact access can download it for comparison. Never distribute
  it as an installer. No fixtures, profiles or instrumented copies are uploaded.

## Reporting a security issue

Use the repository's [private security reporting page](https://github.com/WaterBoss11/fireedge/security/advisories/new)
if enabled. If unavailable, ask the maintainer for a private channel with a
non-sensitive contact request only. Do not post reproduction details publicly.
Include the commit, OS, browser version, expected and observed behavior, and
a minimal synthetic example. Omit personal data, addresses, wallet exports,
device identifiers, credentials and transaction records. Stop testing if it
would involve a live account or third party.

Maintainers should acknowledge privately, assign a reviewer, isolate the
affected version, add a regression test and require a second reviewer to
confirm remediation. Publish an advisory after coordinated remediation.
An unsigned test run or a checksum is not an independent audit.
