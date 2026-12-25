# FoxEdge Labs for Windows

This is an early, separate build of FoxEdge with its own Chromium runtime. The stable download is still [FoxEdge 1.4.2](https://github.com/WaterBoss11/fireedge/releases/tag/v1.4.2).

## Try it

[Downloads](../docs/DOWNLOADS.md) · [Code signing policy](../docs/CODE_SIGNING.md) · [Privacy policy](../docs/PRIVACY.md)

The public alpha installer runs on 64-bit Windows with .NET Framework 4.8. It predates the work on this branch. The branch builds test candidates only. Keep Windows protections on if a download is blocked.

Labs leaves the stable installation in place. It uses a separate profile in `%LOCALAPPDATA%\FoxEdge Labs`. It checks whether the old profile directory exists to choose the greeting. It never reads that profile's contents. You can close Labs and go back to stable at any time.

## First visit

Choose the items you want, select an export for each and check the counts. Use **Back** to change your selection. Nothing is added to the library until you click **Import**. **Skip for now** opens a clean tab. Press **Ctrl+Shift+I** to reopen the wizard later.

- **Bookmarks** accepts Netscape bookmark HTML from Chrome, Firefox or Edge.
- **Passwords** accepts a CSV with URL, username and password columns. Use a private folder. A CSV is readable by anyone who can open it. After you verify the import, delete the CSV and empty it from the Recycle Bin. Use sample accounts when testing.
- **History** accepts an extracted Chrome Takeout JSON file containing a Browser History list.

Imports are local snapshots. Labs stores them using Windows DPAPI for the current user. Anyone using that unlocked account can view saved logins. There is no account sync, automatic password fill or cookie transfer. Sign back into sites in Labs. Site cookies can persist across launches according to the site's expiry rules.

## Web links from other apps

The installer built from this branch registers FoxEdge Labs as a choice for HTTP and HTTPS. It leaves your current defaults alone. In a disposable Windows test account, open **Settings → Open Windows default apps** and choose FoxEdge Labs for the two link types. If Windows opens the full list, search for FoxEdge Labs. Choose your previous browser there again before removing Labs.

The first link opens after you finish or skip setup. Later links open in new tabs in the same window. Labs declines local files, addresses with embedded logins and .onion links. Keep your everyday browser for sensitive accounts while this preview lacks automatic engine updates.

## Choosing a connection

### Start with Tor Browser only

In the standalone Windows test build, choose **Settings → On startup → Start with Tor Browser only**. Save your work before confirming. Labs closes and remembers the choice. The next launch opens the separate Tor Browser dialog before loading any regular tabs. Links sent by other apps are discarded. A canceled or failed launch never opens the destination in a regular tab.

Select **Install & open** on the first launch. This download uses your ordinary connection. Wait for Tor Browser to connect before entering a destination there. For the most restrictive browsing settings choose **Safest** in Tor Browser itself. Some sites will break. The launcher leaves Tor Browser's settings and update controls alone.

To switch back, choose **Restore regular startup** in the native dialog, confirm and start Labs again. Your original profile and any previously saved tabs stay on disk. This preference applies to this Labs installation only. Other browsers, earlier releases, an already running application and Windows itself keep their own connections.

### Regular browsing

**Outside Tor** in the toolbar means that the current window uses your usual network. It stays that way even when Tor Browser is open. Select the label or press **Ctrl+Shift+P** to open the separate launcher. You must enter your destination in Tor Browser after it connects. No FoxEdge address is handed off. Closing the launcher leaves the regular tab alone.

For a separate start, close Labs and choose **FoxEdge Labs - Open Tor Browser** in Windows Start. This opens the native dialog without starting Chromium or offering to restore normal tabs. It does not close other running apps. The first install contacts the Tor Project directly, checks the release URL and version against the reviewed build, then verifies the downloaded file's SHA-256 before setup. That check is distinct from verifying the project's detached signature. If the version has moved on, the launcher refuses to install it. For an existing installation follow Tor Browser's own update prompts.

Regular browsing can use **Settings → Connections → Require HTTPS for new web requests**. This is opt-in for compatibility. HTTP GET and HEAD requests are upgraded. Plain HTTP submissions and unencrypted WebSockets are blocked. Failed upgrades have no automatic HTTP fallback. Existing connections stay open. HTTPS protects transport and leaves the site's view of your public IP unchanged.

### What stays separate

| Protection | FoxEdge Labs tabs | Tor Browser window |
| --- | --- | --- |
| Network | Normal system connection, including searches | Tor circuits after connecting |
| Identity | Persistent site profile, optional tab recovery, local logins | Separate Tor Browser profile and New Identity controls |
| Fingerprinting | No promise of a uniform browser fingerprint | Tor Browser's own protections including letterboxing |
| Permissions | Camera and microphone start blocked. HTTPS-only is optional | Tor Browser's own settings and security levels |
| Updates | Signed updater locked on unsigned builds | Update inside Tor Browser |

Do not sign in to an identifying account if you want to keep that identity separate. Do not add FoxEdge extensions to Tor Browser. The launcher does not protect the rest of Windows. The Tor profile may remain after uninstall.

The Labs checks cover local routing decisions, the separate dialog and cancellation. On a reviewed push to the test branch only, a `[tor-live]` commit marker also selects a disposable installation and the Tor Project's own connection check and onion homepage in the Windows install job. The test compares public addresses in memory, checks the final onion host, tests WebRTC availability locally and samples established TCP connections and the Windows DNS cache. No profile or IP address is uploaded in the test artifacts. A passing sample cannot establish that all network activity is private or certify anonymity on a different machine.

Read the Tor Project's guidance on [using other browsers](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/), [fingerprinting](https://support.torproject.org/tor-browser/features/fingerprinting-protections/), [identities](https://support.torproject.org/tor-browser/features/managing-identities/), [security levels](https://support.torproject.org/tor-browser/features/security-levels/) and [updates](https://support.torproject.org/tor-browser/getting-started/updating/).

## Useful keys

| Action | Keys |
| --- | --- |
| Add this page to the new tab | Ctrl+D |
| New tab or close tab | Ctrl+T or Ctrl+W |
| Restore a closed site | Ctrl+Shift+T |
| Next or previous tab | Ctrl+Tab or Ctrl+Shift+Tab |
| Address bar | Ctrl+L |
| Recent addresses | Ctrl+H |
| Imported items, including history | Ctrl+Shift+O |
| Downloads this session | Ctrl+J |
| Settings | Ctrl+, |
| YouTube resume | Ctrl+Shift+Y |
| Separate Tor Browser window | Ctrl+Shift+P |

Right-click any tile to edit or remove it. Settings lets you pause or clear the last 2,000 distinct addresses and clear Labs cookies. Recent addresses omit the query and fragment. Pausing history also clears the list of recently closed tabs and stops adding to it. Existing tabs can still go back and forward. Website data and the imported library are separate. Clearing cookies may sign you out. Only the separate Tor Browser window uses Tor.

## Test limits

Labs is a test build. No stable updater, automatic engine patching or verified FoxEdge Windows publisher is included. Site permissions start blocked. Location, notifications and screen sharing remain blocked. Some sites restrict embedded Chromium. Use the stable app for daily browsing. Do not rely on this preview for sensitive accounts.

To build from a clean Windows checkout, install Node 24 and use PowerShell 7 to run `./labs/build.ps1` at the repository root. The script checks the Windows Electron ZIP against a pinned SHA-256 before extraction. The hosted Windows job makes a clean copy first, then tests a disposable copy with synthetic export files and a local test site.

## FireEdge Wallet

This branch includes an offline, receive-only panel for **test addresses**. Select the wallet icon in the toolbar, choose a network, paste a public address and select **Check address**. Compare every character and the network with your external wallet. Check the confirmation box to display the QR and enable copying. The panel clears after two minutes of inactivity. The QR contains just the address. Ownership, funds and network availability are never verified. The panel cannot sign, send, generate keys, check balances or confirm receipts.

- Monero mainnet accepts standard, subaddress and integrated formats. Prefer a fresh subaddress.
- Bitcoin accepts Base58Check, SegWit v0 and Taproot. Litecoin accepts L, M and ltc1q. Dogecoin accepts Base58Check. Ethereum requires EIP-55. EVM addresses can be identical on different networks.
- The app never needs a private key or recovery phrase. Closing the panel clears the input and QR. Clipboard history, screenshots and memory can retain data. Do not use this test build with real funds.

The build uses locked @scure/base and @noble/hashes packages with install scripts disabled. The QR encoder comes from a pinned revision of Kazuhiko Arase's qrcode-generator and is checked against a fixed digest. MIT notices ship with the modules. The runtime loads these modules only when the panel opens.

## Daily browsing tests

Open Settings with **Ctrl+,**. To use a camera or microphone, visit an HTTPS site, open Settings and allow the device for the current page. A dot on the tab indicates permission, even if the device is idle. Sites cannot grant themselves access. Switch back to Settings and choose **Stop access and reload** to end both grants. Reloading or navigating away ends access. Other tabs and embedded frames do not inherit permission.

Turn on **Offer to restore open tabs** to recover after a restart or unexpected exit. This uses Windows data protection and requires history. A maximum of 32 web tabs are saved, including the selected web tab. Only the selected one opens immediately. Paths are kept, queries and fragments are dropped. Links that depend on them may reopen on a different page. Forms and page state are not restored. Disabling history turns recovery off and clears the snapshot.

## Update verification

The desktop updater is locked in unsigned builds. Enabling it requires a reviewed signing change with a pinned publisher fingerprint and version-matched signed Library helper and installer. It accepts only newer 2.x alpha releases from this project's GitHub repository. The complete app update includes the pinned Chromium runtime. Automatic checks and downloads default on in publisher-enabled builds. Installation requires an explicit restart. Keep the signing and release workflows separate from these tests. Never enable the updater based on an unsigned checksum alone.
