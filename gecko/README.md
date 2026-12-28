# FoxEdge Gecko Labs

This is the separate source-fork migration, not the Electron or Edge browser.
It preserves the existing Labs branch, stable releases and user profiles. No
Chromium runtime, WebView2 control or Electron shell is part of this target.

## Status and implementation

- Upstream source: Firefox ESR 153.9.0, pinned to the release commit in
  `upstream.json`. This is a development baseline, not a permanently safe engine.
- Native build: separate application basename, vendor, remoting name and ID;
  source-level branding from upstream's unofficial branding, FoxEdge's icon,
  dark toolbar styling, and the existing local FoxEdge new-tab UI. The add-on
  is included by Gecko's own built-in add-on packager, without host access or
  native messaging. The original new-tab assets remain shared with Labs.
- Native Gecko address bar, navigation, downloads, history, bookmarks, permission
  controls and password manager replace the Electron implementations. Existing
  user data is not automatically migrated.
- Strict tracking protection, third-party cookie blocking and HTTPS-only
  defaults; deny camera, microphone, location and notifications initially,
  allow users to change them through the native site permission controls.
  Search suggestions, speculative connections and telemetry upload are off.
  Upstream sandboxing, certificate verification, Safe Browsing (Daily Driver) and remote
  security settings are not disabled.
- The official Tor Browser remains a separate application. Do not treat
  ordinary Gecko tabs as Tor or add FoxEdge extensions to Tor Browser. The
  existing Labs launcher remains intact; its new-fork integration is pending.

The desktop test workflow validates source overlay preparation and exercises
the shared start page in the official preinstalled Firefox runtime, using a
disposable profile and a temporary add-on. It does not build or publish a
FoxEdge executable. No real profiles, credentials, wallet addresses or web
accounts are used. The native build, its exact startup behavior, chrome
appearance, installer, signed updater, password-library migration, YouTube
resume and offline payment action must be tested before distribution.

## Full source build (Windows developer workstation)

Use the official [Windows build setup](https://source.firefox.dev/docs/setup/windows_build.html)
with a dedicated checkout, adequate disk space and the supported toolchain.
Do not change antivirus settings. From the MozillaBuild shell, clone the
upstream repository at the exact reviewed release commit:

```sh
git clone --branch FIREFOX_153_9_0esr_RELEASE --depth 1 https://github.com/mozilla-firefox/firefox.git fx-gecko-dev
cd fx-gecko-dev
git rev-parse HEAD
# Prepare using the separate FoxEdge repo checkout:
python /path/to/fireedge/gecko/prepare.py --source .
export MOZCONFIG="$PWD/mozconfig.foxedge"
# After installing the supported tools, bootstrap dependencies:
./mach bootstrap --application-choice browser --no-system-changes
./mach build
```

The prepare script rejects the wrong source revision, a modified checkout and
unexpected patch contexts. It does not install or launch a browser. Do not use
artifact mode for the fully rebranded binary: native application identity
changes require a full build. Hosted Windows CI has not attempted
that full build. Linux and macOS native CI attempts are separate from the runtime tests.

The updater is intentionally absent from this unpublished developer config;
never use it for sensitive browsing or distribute it until a maintained signed
engine-update channel and patch turnaround are demonstrated. Keep the upstream
security list current. A release candidate needs a full native build, clean
install and upgrade, stable/Gecko/Tor profile separation tests, signature
verification and a redistribution/branding review. Respect MPL 2.0 and other
upstream licenses, preserve the upstream notices and make corresponding source
available. The current logo/remaining unofficial graphics and installer
branding require review before redistribution. This project is independent and
not endorsed by Mozilla or the Tor Project.

## Evidence

- [Source build docs](https://source.firefox.dev/docs/setup/windows_build.html)
- [Branding docs](https://firefox-source-docs.mozilla.org/browser/branding/docs/index.html)
- [Firefox ESR advisories](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox-esr/)
- [Mozilla distribution policy](https://www.mozilla.org/en-US/foundation/trademarks/distribution-policy/)

## Linux and macOS development

Use a dedicated 64-bit Linux or macOS build host. Follow Mozilla's
[Linux](https://source.firefox.dev/docs/setup/linux_build.html) or
[macOS](https://source.firefox.dev/docs/setup/macos_build.html) setup first.
Use the release clone command above with a fresh full checkout and install
the native browser toolchain before running this from the FoxEdge repository.

```sh
python3 gecko/build_desktop.py /absolute/path/to/fx-gecko-dev
```

This invokes mach build and package locally. Nothing is installed or uploaded.
CPU and disk checks are prerequisites only. The CI matrix runs on stock
Firefox with synthetic fixtures. It installs the clean temporary XPI, then
checks native routing with a second copy that includes a local self-test.
Only the latter loads native-tab assertions. The test script is excluded
from the source overlay. The Linux and Mac packages, platform branding,
updates, keychain integration and default-browser behavior need native QA.

## [REFACTOR] VPN quarantine

The optional launcher and its tests are archived as disabled source in
`quarantine/vpn/`, outside the Gecko overlay, test discovery and both packages.
No network protection is provided by this code. Removing that directory and
this section fully removes the helper.

## FireEdge Wallet in Labs

The developer workflow opts into the wallet with
`python3 gecko/build_desktop.py --wallet-lab /path/to/fx-gecko-dev`.
For manual Windows builds run `python gecko/wallet_test.py PATH_TO_PREPARED_SOURCE`
after preparation, before mach build. Requires PowerShell 7, Node 22 and npm.
The normal build flag remains off. Native builds are never uploaded. Wallet CI retains one unsigned review XPI for seven days.

**Pay** creates a mainnet request with a recipient and amount for an external
wallet. The QR can cause a real payment if approved elsewhere. Use public
test examples only during development. No secret, login or external service
is needed. **Receive** shows the address from a separate wallet after a
checksum and manual comparison. **Practice** and **Pool demo** use
fictional amounts only. The browser has no account balance, signing,
broadcast or settlement verification. No pooling service is connected.

Read the [wallet privacy review](WALLET-PRIVACY.md) for the trust boundaries,
verification plan and outstanding release blockers.

## [NEW DRAFT] Optional proxy / Tor transport (configuration only)

> Optional proxy/Tor transport (experimental). IP routing only—does NOT provide Tor Browser fingerprint anonymity.

Off by default: `privacy.json` contains no proxy pref and the FireEdge Wallet extension keeps zero network access.
`gecko/proxy.py` only generates and audits prefs. It opens no socket and resolves no name.

```bash
python3 gecko/proxy.py generate --kind tor --host 127.0.0.1 --port 9050 > user.js   # copy into a disposable profile
python3 gecko/proxy.py generate --kind socks5 --host 192.0.2.7 --port 1080 --format lock   # autoconfig .cfg (lockPref)
python3 gecko/proxy.py audit /path/to/closed-profile/prefs.js                        # exit 0 only if fail-closed
```

Kinds: `tor` (loopback SOCKS5 only), `socks5`, `http`. Host is an ASCII DNS name or IP literal; port is 1-65535.
Anything else is refused, including schemes, credentials, zones, wildcards and ambiguous IPv4 spellings.
When enabled it pins: `network.proxy.type=1`, `failover_direct=false`, `no_proxies_on=""`,
`allow_hijacking_localhost=true`, `autoconfig_url=""`, `socks_remote_dns=true`, `network.trr.mode=5`,
`media.peerconnection.enabled=false`, `network.http.http3.enable=false`, captive-portal and connectivity
probes off, `network.predictor.enabled=false`, `network.dns.disablePrefetch=true`, `network.prefetch-next=false`,
`network.http.speculative-parallel-limit=0`. An unreachable proxy fails the request. It never goes direct.
`user.js` is reapplied at each start. Use the `lock` format to stop in-session changes in about:config.
Loopback goes through the proxy too, so local development servers are unreachable in this mode.

Not covered: Tor Browser's fingerprint resistance, circuit isolation and uniform builds, so this is not Tor Browser.
Live behavior (proxy down, DNS, WebRTC, QUIC) is `[NEEDS LOCAL RUN]` in a real Firefox profile.

## [NEW DRAFT] Strict OPSEC Mode launcher (experimental, unaudited)

`python3 gecko/opsec_launcher.py --firefox /path/to/firefox --kind tor --host 127.0.0.1 --port 9050`

FoxEdge OPSEC Mode (experimental, unaudited). Ephemeral profile + fail-closed proxy routing. Does NOT replace Tor Browser or Tails for nation-state threat models.

- Fresh 0700 temp profile holding only `user.js`; no extensions, no disk cache, history, form history or session restore, `privacy.resistFingerprinting` on. Wiped on normal exit, error, exception, Ctrl-C, SIGTERM and SIGHUP. SIGKILL cannot be caught: run `--sweep` afterwards.
- A proxy is mandatory; the proxy prefs come from `gecko/proxy.py` and the combined prefs must pass `proxy.audit` before anything is written. Layers that disagree on a pref are an error.
- `user.js` is reapplied every start but is not a lock. `--emit-lock-cfg DIR` writes `lockPref` autoconfig files for you to install into Firefox yourself. The launcher never edits a Firefox install. **[NEEDS LOCAL RUN]**: confirm autoconfig placement for your Firefox build.
- `privacy.json` pins Normandy, studies, Remote Settings, telemetry endpoints and alt-svc off. **Safe Browsing is ON in the Daily Driver** (phishing, malware, download protection, including Google's download reputation lookup, i.e. Firefox's standard setting) so everyday users and likely spear-phishing targets keep their warnings; it is **OFF in Strict OPSEC Mode** (`OPSEC_OVERRIDES` in `opsec_launcher.py`, with the provider update/hash URLs blanked as well). That list of five prefs is the only place OPSEC may differ from `privacy.json`; any other difference is a merge error. Trade-off: Safe Browsing makes requests to Google (list updates, partial URL-hash lookups, download hashes); turn the five prefs off in your Daily `user.js` if you do not accept that. OCSP is left at Firefox defaults on purpose. **[NEEDS LOCAL RUN]**: confirm in `about:url-classifier` that the lists update in Daily and that OPSEC shows none.
- Pref names and their effect on Firefox ESR 153 are unverified without a Firefox run: `scripts/fe_live_verify.py`.

## [NEW DRAFT] Optional Arti wrapper for OPSEC Mode

`python3 gecko/arti_runner.py --firefox /path/to/firefox [--arti /path/to/arti] [--socks-port N]`

Starts `arti proxy` on 127.0.0.1 with its cache and state in a wiped temp dir (fresh Tor bootstrap every launch), waits for a SOCKS5 greeting, probes that nothing answers on the machine's non-loopback addresses, then runs `opsec_launcher.launch` on that port.

- Never downloads anything. Missing/non-executable `arti`, a crash, a non-SOCKS5 listener, a non-loopback listener or a readiness timeout stops the launch. If arti dies while the browser runs, the browser is stopped (exit 71). There is no direct fallback.
- All subprocess calls are list-form with `shell=False`. arti runs with a scrubbed environment (HOME/XDG point at the temp dir).
- **[NEEDS LOCAL RUN]**: the arti flags (`proxy -c -p`), config keys (`proxy.socks_listen`, `storage.cache_dir/state_dir`) and readiness behaviour are from documentation and were only exercised against a fake arti. Try it with your real arti and `scripts/fe_live_verify.py`.

## [NEW DRAFT] New-tab status and startup animation

- The new-tab page (`newtab/`) shows **Daily Driver Mode** by default. It loads nothing remote (tested): the only absolute URLs are shortcuts and the search URL you click. A 0.45 s CSS/SVG reveal plays once per page load, is off under `prefers-reduced-motion`, and has a "Startup animation" switch in Customize.
- In OPSEC Mode the launcher copies those same files into the temp profile as the start page with `data-mode="opsec"`: it shows **Strict OPSEC Mode** and hides search, shortcuts and customize. The page carries a meta CSP identical to the extension CSP.
- **[NEEDS LOCAL RUN]**: that the OPSEC start page opens as a `file://` homepage, that the meta CSP's `'self'` still allows its own script and styles from `file://`, and that the indicator renders in your Firefox. Without the script the label is still correct (it is CSS-only), only the animation toggle depends on it.

## [NEW DRAFT] Daily Driver content blocking (uBlock Origin + SponsorBlock + native Gecko)

**One signed binary, two modes.** Add-ons are provisioned **per profile**, not install-wide, so the same unmodified `Firefox.app` runs Daily Driver Mode (with extensions) and Strict OPSEC Mode (zero extensions) side by side, and macOS code signing is never broken by editing `Contents/Resources/distribution`.

```
python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --fetch        # official signed AMO releases, https + addons.mozilla.org only
python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --ublock u.xpi --sponsorblock s.xpi   # or XPIs you already downloaded
firefox -no-remote -profile ~/FoxEdgeDaily                              # Daily Driver
python3 gecko/opsec_launcher.py --port 9050 --firefox ...               # OPSEC: fresh ephemeral profile, -no-remote
```

`daily_profile.py` copies the XPIs into `<profile>/extensions/`, writes a managed block into that profile's `user.js` (privacy.json + `extensions.autoDisableScopes=14`, so only the profile folder is auto-enabled; your own `user.js` lines are kept), and records each add-on's SHA-256 in `foxedge-daily.lock.json` (a changed file is refused without `--update`). It checks the add-on id and that Mozilla signature files exist; Firefox itself verifies the signature. It refuses an OPSEC ephemeral profile. Nothing is vendored here. uBlock Origin, SponsorBlock: official signed AMO releases. **FireEdge Wallet** is an unsigned review build, so it is skipped unless you pass `--dev-unsigned-wallet`, which turns signature checks off in that one profile only.

`gecko/policies.json` is now **optional** and holds no extension keys (telemetry/studies off, tracking protection on); the same settings are in `privacy.json`, so you can skip it. If you do install it, it applies to both modes and OPSEC still launches.

- **uBlock Origin** managed storage (`gecko/ublock-managed-storage.json`, emitted with `daily_profile.py --emit-managed-storage DIR`, placed per user by you, e.g. `~/Library/Application Support/Mozilla/ManagedStorage/`) follows upstream's `managed_storage.json` schema: built-in lists uBlock filters (+ badware, privacy, quick fixes, unbreak), EasyList, EasyPrivacy, URLhaus and Peter Lowe's list, with CNAME uncloaking, hyperlink-auditing and prefetch blocking.
- **SponsorBlock does not read managed storage** (its source has no `storage.managed` use), so a `3rdparty` block would be silently ignored and none is shipped. Import `gecko/sponsorblock-settings.json` through SponsorBlock's options page (Import Options) instead: no view/downvote tracking, no donation or upsell popups, auto-skip for sponsor, self-promotion and interaction reminders. Segment lookups send only a 5-character SHA-256 prefix of the video id (upstream behaviour; not a setting). Auto-skip still contacts `sponsor.ajay.app` while you watch YouTube.
- The native layer is in `privacy.json`: Total Cookie Protection (`cookieBehavior` 5), strict tracking protection, query stripping, bounce-tracking protection, GPC, no beacons or ping auditing, no speculative connections.
- **Strict OPSEC Mode never uses these**; see the launcher.

Attribution: uBlock Origin is by Raymond Hill (GPL-3.0). SponsorBlock is by Ajay Ramachandran and contributors (GPL-3.0-or-later per its README; its segment database has a separate licence, see the upstream wiki "Database and API License"). Neither is copied into this repository.

**[NEEDS LOCAL RUN]** on Firefox ESR 153: that sideloaded `extensions/<id>.xpi` add-ons load with `autoDisableScopes=14`, that you must tick "Run in Private Windows" yourself (no policy sets it now), that the managed-storage JSON is picked up from the per-user folder, that uBlock Origin reports its settings as managed (`filterLists` ids such as `user-filters` and `plowe-0` taken from memory of uBO's asset list), that `private_browsing` is honoured, and that `cookieBehavior` 5 plus `browser.contentblocking.category` "strict" do not fight (Firefox may rewrite the category's own prefs). Expect some site breakage from `beacon.enabled=false` and strict blocking.

### OPSEC Mode and extensions (zero-leak isolation)

OPSEC Mode never installs or loads uBlock Origin, SponsorBlock or any other add-on (SponsorBlock contacts `sponsor.ajay.app`; uBlock Origin fetches filter lists). Enforced in four layers:

1. Prefs: `xpinstall.enabled=false`, `extensions.enabledScopes=0`, no distro add-ons, no add-on updates.
2. The launcher **refuses to start** if the Firefox install itself would inject extensions: a `distribution/policies.json` (next to the binary, in `Contents/Resources/distribution` on macOS, or in the usual Linux system paths) that installs extensions, sets `3rdparty` managed storage, or is unreadable, or add-ons in `distribution/extensions`. Policies are install-wide, which is exactly why the Daily Driver's add-ons are **not** installed by policy any more (see above): one binary serves both modes. Only an install that someone has given an extension-installing `policies.json` is refused. Not covered: macOS managed preferences (`/Library/Managed Preferences`) and the Windows registry. **[NEEDS LOCAL RUN]**
3. After Firefox exits, before the wipe, the profile is scanned; any add-on from a non-built-in location, any blocked id or a non-empty `extensions/` makes the launcher exit 72 with `ZERO-LEAK VIOLATION`.
4. `python3 gecko/opsec_launcher.py --zero-leak-audit --port 9050 [--firefox PATH] [--user-js FILE]` prints a PASS/FAIL/INFO table: privacy.json + OPSEC + proxy.py merge with zero contradictions, every layer's prefs are active together, `proxy.audit` is clean, the install injects nothing, and an optional written `user.js` holds every combined pref.

## [NEW DRAFT] 1-click OPSEC, distinct OPSEC window, Burn & Close, offline tools

Experimental, unaudited; does not replace Tor Browser or Tails. Nothing here edits the Firefox install (macOS code signing stays valid); everything lives in profiles and per-user files. Code: `gecko/opsec_ui.py`, `gecko/opsec-button/`.

- **OPSEC window frame.** The ephemeral OPSEC profile gets `chrome/userChrome.css`: an amber-to-crimson bar across the window with the badge `OPSEC · EPHEMERAL`, a crimson tab strip and toolbar (high-contrast mode keeps a visible bar). The Daily Driver profile never gets it or its pref (`toolkit.legacyUserProfileCustomizations.stylesheets`). **[NEEDS LOCAL RUN]**: that `#navigator-toolbox::before` text and the selectors render in Firefox ESR 153 on macOS.
- **Burn & Close.** `python3 gecko/opsec_launcher.py --port N --burn-window` (or `arti_runner.py --burn-window`) also opens a small always-on-top window with a **Burn & Close** button (needs `tkinter`). The same action is `python3 gecko/opsec_ui.py --burn` (put it behind a Dock item, Shortcut or hotkey). It SIGKILLs Firefox and Arti, stops the launcher, wipes the temp profile and Arti state. A pid is signalled only if its process start time still matches what was recorded, so a recycled pid is never killed. It cannot reach RAM, swap or OS logs.
- **1-click OPSEC from the Daily Driver.** A per-profile toolbar add-on sends one fixed message (`{"cmd":"launch"}`) to a per-user native-messaging host, which starts `arti_runner.py` (or `opsec_launcher.py` with your SOCKS port) as a separate process: new session, `-no-remote`, brand-new temp profile; the running Daily profile is never read or changed. A second click while an OPSEC window is open is refused. Set-up, all in your own account:
  ```
  python3 gecko/opsec_ui.py --emit-native-host ~/foxedge-host --firefox /Applications/Firefox.app/Contents/MacOS/firefox --arti /path/to/arti
  cp ~/foxedge-host/foxedge_opsec.json "$HOME/Library/Application Support/Mozilla/NativeMessagingHosts/"
  python3 gecko/daily_profile.py --profile ~/FoxEdgeDaily --opsec-button --dev-unsigned
  ```
  The button add-on is **unsigned**, so `--dev-unsigned` turns signature checks off in that Daily profile (same trade-off as the wallet review build). **[NEEDS LOCAL RUN]**: native messaging on macOS, that the button appears and the badge updates, that the toolbar action pins itself.
- **Offline tools on the new tab.** Two quick links, "Image metadata scrubber" and "Link share sanitizer", open `tools/*.html` shipped inside the new-tab add-on and copied next to the OPSEC start page. Strict CSP, no network, no storage. The extension CSP gains one token, `blob:` in `img-src`, for the scrubber's local preview.

## [NEW DRAFT] Windows hardening parity

Windows code paths are unit-tested through injected fakes (registry, `taskkill`/`reg` runner, pretend platform) so they run on Linux CI; none of it has run on a real Windows machine yet. Linux/macOS behaviour is unchanged.

- **Registry policy check.** On Windows the launcher also reads `HKLM\SOFTWARE\Policies\Mozilla\Firefox` and `HKCU\SOFTWARE\Policies\Mozilla\Firefox` (64-bit view, read-only) and refuses to start if `ExtensionSettings` installs or manages an extension (as a JSON string value or as sub-keys), `Extensions\Install` is set, or `3rdparty` is set. A key that cannot be read or parsed also refuses. An absent key is fine. It reuses the policies.json rules, so the result is the same either way.
- **Process-tree teardown.** Watchdog, Ctrl-C, Arti close and Burn & Close end Firefox and Arti with `taskkill /PID n /T /F` (list-form, `shell=False`), because `Process.terminate()` leaves `firefox.exe` content processes behind. Burn stops the launcher *without* its tree: the Burn window is the launcher's child and has to survive to wipe.
- **Wipe retry.** Windows retries the profile delete 8 times with 0.1 s doubling backoff capped at 2 s (about 9 s in all, then reports failure; `--sweep` cleans up later) so a brief antivirus or indexer handle does not leave files behind. POSIX keeps 3 tries.
- **Native-messaging host.** `opsec_ui.py --emit-native-host DIR --firefox C:\...\firefox.exe` writes a `.cmd` wrapper and `foxedge_opsec.json`; `--register-native-host DIR\foxedge_opsec.json` runs `reg add HKCU\Software\Mozilla\NativeMessagingHosts\foxedge_opsec` (per user, no admin); `--unregister-native-host` removes it. The launcher is started detached (`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`).
- **[NEEDS LOCAL RUN] on Windows:** real `winreg` reads (HKLM with a group-policy ADMX value), `taskkill /T` removing every `firefox.exe`/`arti.exe`, the wipe under real antivirus, PowerShell start-time identity, `.cmd` host launching from Firefox, the Tk Burn window, and Python on `PATH` for the wrapper. Linux: nothing new beyond the earlier items (it shares the POSIX paths).

## [NEW DRAFT] Wallet bridge (offline, non-custodial)

`tools/wallet-bridge.html` (+ `wallet_bridge.js`, `wallet_bridge_ui.js`, `wallet_bridge.css`), linked as "Wallet bridge" on the **Daily Driver** new tab only. The OPSEC start page has neither the link nor the files.

- **Zero custody.** It checks a *public receiving address* (Solana, Bitcoin, Ethereum/EVM, Monero standard/sub/integrated), builds a checklist and a `solana:` / `bitcoin:` / `ethereum:` / `monero:` link, and you review and sign inside Phantom, Exodus or another wallet. It cannot sign, broadcast, hold or sweep. It never opens the link by itself: the "Open in my wallet app" link appears only after you tick that you compared the address.
- **Anti-drainer guard.** Every field is screened on every keystroke and paste. Recovery phrases (many short lowercase words, 12 to 25), WIF, 64/128-hex keys (Bitcoin, Ethereum, Monero spend/view), Solana keypairs (base58 and JSON), `xprv`-style keys and keystore JSON are refused, the field is cleared at once, and the warning never repeats any part of the input. The check is shape-based and fails closed, so an unusually word-heavy note may be refused too. **Limit:** a Solana 32-byte secret seed looks exactly like an address and cannot be detected. Never paste one.
- **What "valid" means.** Base58Check (BTC legacy), bech32/bech32m (segwit, taproot), EIP-55 (mixed case must match; all-lower is accepted with a warning and shown checksummed) and the Monero Keccak checksum are verified; Solana has no checksum and says so. It cannot know an address is yours or that the clipboard was not tampered with, which is why the page makes you compare group by group and send a small test first. Testnet addresses are refused.
- **Honest scope.** Daily Driver supports standard external-wallet handoffs; Strict OPSEC runs with zero extensions, so the page is not offered there. Hashing (SHA-256, Keccak-256) is pure JS in the page; no `crypto.subtle`, no network, no storage, strict CSP (`default-src 'none'`).
- **[NEEDS LOCAL RUN]:** that your installed Phantom/Exodus registers the `solana:`/`bitcoin:`/`ethereum:`/`monero:` handlers on macOS, Windows and Linux (many do not; copy the address instead), and how they treat amount/label parameters.

**Windows job object.** Firefox runs a native-messaging host inside a Job Object and ends the whole job when the host exits, which would close the OPSEC window the host just opened. The launcher is therefore spawned with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB` (`0x01000208`). Windows only honours breakaway if the job allows it; if it does not, the host retries without the flag and the reply carries a `warning`. **[NEEDS LOCAL RUN]** on Windows: that the window survives host exit with a real Firefox job.

## [NEW DRAFT] Monero watch-only client (`monero_rpc.py`)

A strictly non-custodial, loopback-only client for the official `monero-wallet-rpc`, for a **view-only** wallet. Spend keys and seeds stay offline; nothing is signed or broadcast here.

```
# on the machine that watches: a view-only wallet (created offline from address + view key)
monero-wallet-rpc --wallet-file watch --rpc-bind-ip 127.0.0.1 --rpc-bind-port 18083 --rpc-login USER:PASS --daemon-address <your node>
export FOXEDGE_XMR_RPC_LOGIN='USER:PASS'
python3 gecko/monero_rpc.py --url http://127.0.0.1:18083/json_rpc balance
python3 gecko/monero_rpc.py --url http://127.0.0.1:18083/json_rpc incoming
python3 gecko/monero_rpc.py --url http://127.0.0.1:18083/json_rpc new-address --label order-17
python3 gecko/monero_rpc.py --url http://127.0.0.1:18083/json_rpc prepare --to <addr> --amount 0.25 --out txset.hex
```

- **Loopback only.** The URL must be `http://127.0.0.1:PORT/json_rpc` or `http://[::1]:PORT/json_rpc` (literals; no `localhost`, no other hosts or loopback addresses, no credentials in the URL, no redirects). Anything else is refused before a connection exists.
- **Login.** `--rpc-login` credentials come from `FOXEDGE_XMR_RPC_LOGIN`, are used only after the server sends a Digest challenge (so the password is never sent in the clear and never to a server that offers Basic), and never appear in output or errors.
- **Allowlist.** Only `get_version`, `get_height`, `get_address`, `get_balance`, `get_transfers`, `create_address` and `transfer` with their listed parameters. Signing, key export and wallet-management methods (`sign_transfer`, `query_key` for any key type, `get_mnemonic`, `submit_transfer`, `relay_tx`, sweeps ...) are refused before any I/O.
- **Unsigned only.** `transfer` always sends `do_not_relay=true`. Carry `txset.hex` to your offline wallet, review the destination and amount there, and sign there. If the wallet answers with signed data instead of an `unsigned_txset`, it is not view-only: the reply is discarded and the call fails. This client cannot prove the wallet is view-only; start it with a view-only wallet.
- **Fresh subaddresses.** Each `new-address` is checked (valid mainnet subaddress, non-zero index) and a repeat is an error.
- **[NEEDS LOCAL RUN]:** against a real `monero-wallet-rpc` (the tests use a mock): Digest handshake details, the shape of `unsigned_txset` replies from a real view-only wallet, `get_transfers` fields, and IPv6 `::1` (skipped in CI where there is no IPv6 loopback).

## Network modes (`opsec_launcher.py`)

`python3 gecko/opsec_launcher.py` picks how FoxEdge reaches the internet: a dark picker when run interactively (tkinter and a display),
otherwise Tor/Arti. Flags skip the picker: `--network arti|proxy|vpn`, `--proxy-uri URI`, `--no-vpn-check`, `--test-proxy`, `--no-splash`.
`CI=true` and `FOXEDGE_NO_SPLASH=1` also mean "no GUI, Arti". The old `--port ... --kind ...` form is unchanged.

- **arti** (default): the existing Arti flow and exit-71 watchdog.
- **proxy**: `socks5://`, `http://` or `https://` (also `host:port` and `host:port:user:pass`). FoxEdge runs a forwarder bound to
  `127.0.0.1:<random port>` that logs in to the upstream proxy; Firefox only ever sees that loopback port (no auth popups, remote DNS,
  fail-closed). The login lives in memory only. Prefer `--proxy-uri -` (stdin) or `FOXEDGE_PROXY_URI` over a command-line argument,
  which other local users can see. `--test-proxy` checks the proxy and reports latency. While FoxEdge runs, any local process can use
  that loopback port (as with Tor's own SOCKS port).
- **vpn**: no browser proxy; the OS routes. By default FoxEdge refuses to start unless a tunnel interface (`tun`, `wg`, `utun`, or a
  Windows TAP/WireGuard adapter) is up. That proves an interface exists, not that your traffic uses it, and Firefox is not stopped if
  the VPN drops: turn on the VPN's kill switch.

## Hardening pack (extension lockdown, session timezone, preflight, sweep guard)

- **Extension lockdown (opt-in, install-wide).** `distribution/policies.json` blocks every add-on except the wallet (`fireedge-wallet-labs@fireedge.invalid`) and the tab freezer (`tab-freezer@fireedge.invalid`); ids are read from the manifests (`gecko/lockdown.py`). It has `ExtensionSettings` only, so the OPSEC policy guard accepts it, and the guard still refuses any policy with Proxy, DNS-over-HTTPS, Certificates or network-related Preferences. Install it with `python3 scripts/install_policies.py --firefox PATH` (dry run) and `--apply`; `--block-about-addons` is optional. **It also blocks the Daily Driver's per-profile uBlock Origin and SponsorBlock**, so use it only on an install used for the wallet, the freezer and OPSEC Mode. On macOS writing into Firefox.app breaks its signature (`--force-macos`).
- **Session timezone, Custom Proxy only.** `--network proxy --proxy-uri ... --tz America/New_York` (or the picker's timezone field) swaps full `resistFingerprinting` for Fingerprinting Protection without `JSDateTimeUTC`, and starts Firefox with `TZ` set by the launcher. Tor/Arti and VPN refuse `--tz`; an inherited `TZ` is always dropped, so they stay UTC + en-US + letterboxing. On Windows only the US zones that the Microsoft C runtime honours (`America/New_York`, `Chicago`, `Denver`, `Los_Angeles` and their aliases, i.e. `EST5EDT`, `CST6CDT`, `MST7MDT`, `PST8PDT`) are accepted; every other zone is refused with exit 2 instead of silently falling back to UTC (`gecko/tzmap.py`). There is no automatic timezone lookup.
- **Pins.** `privacy.json` pins password saving, form fill, Form Autofill (addresses, cards) and async clipboard read off; `network.proxy.socks_remote_dns` and `network.proxy.socks5_remote_dns` are both enforced and audited.
- **`--preflight` / `--verify`.** Runs the local leak checks of `scripts/fe_live_verify.py` (dead-proxy canaries and the loopback self-check) in a private temp dir before the browser opens; any failure exits 3, wipes everything and writes the reason to `./foxedge-preflight.log` (0600). Normal launches never use Marionette. Pass `--network` explicitly: the check covers the stack the flags name (Arti by default).
- **`--sweep`** never removes a session whose processes are still running (use `--burn` for those).
