# FoxEdge for Windows

## [REFACTOR] Browser and wallet status on this development branch

**FoxEdge** is the browser. **FireEdge Wallet** is its experimental offline panel.
The Windows download below is the stable browser. It does not contain this
development build. Never put funds or private material into a test build.

| Part | What it does today |
| --- | --- |
| Gecko Labs panel | Checks receive address formats and displays BTC/XMR payment requests. A QR can instruct a separate wallet to make a real mainnet payment. Use synthetic examples only. |
| Practice and Pool demo | Fictional balances in memory. No funds, account, privacy service or network. |
| [NEW DRAFT] Review XPI | Adds strict QR revalidation and an offline adapter for testing. ETH request parsing and ERC-20/Permit2 projections are library tests. They have no transaction UI. |
| [NEEDS LOCAL RUN] Hardware | Physical transport, recovery and on-device verification are unimplemented. The default adapter refuses signing. The test double can only return an unsigned simulation. |

See the [wallet security boundaries](SECURITY.md) and
[rebuild instructions and launch criteria](docs/OVERNIGHT_CHECKLIST.md).
The review XPI is unsigned and separate from the native Gecko build. No release
or independent wallet audit is claimed.

## Stable Windows browser

A black new tab with your shortcuts, YouTube playback recovery and a separate Tor Browser window when you need one.

**[Download FoxEdge for Windows x64](https://github.com/WaterBoss11/fireedge/releases/latest/download/FoxEdge-Setup.exe)** · [Checksums](https://github.com/WaterBoss11/fireedge/releases/latest/download/SHA256SUMS.txt) · [Release notes](https://github.com/WaterBoss11/fireedge/releases/latest) · [Wallpaper](docs/foxedge.png)

[All downloads, including the 2.0 Labs test](docs/DOWNLOADS.md) · [Code signing policy](docs/CODE_SIGNING.md) · [Privacy policy](docs/PRIVACY.md) · [MIT license](LICENSE)

Close FoxEdge and run **FoxEdge-Setup.exe**. Setup opens FoxEdge and adds **FoxEdge Desktop** to Start. Windows may warn about the unsigned installer. No admin access or Developer mode needed.

**Upgrading from 1.4.0 or earlier?** Run setup once. There's no need to uninstall first. Setup replaces the stable app in place and keeps your profile, saved logins, shortcuts and video positions. FoxEdge Preview stays separate.

Setup waits for the new window to initialize before removing recognized old program backups. If the new app exits before it finishes starting, setup restores the previous version. Modified backups stay on disk. If setup detects unexpected files in the app folder, it stops to protect them.

## Updates

New installations check GitHub at startup and every 30 minutes while FoxEdge is open. To turn checks off, open **Settings → Updates** and clear the checkbox. **Check now** still works. Closing FoxEdge stops the checks.

If you enabled checks in 1.4.0, they stay on. That version stored no preference when checks were off, so FoxEdge asks once before checking an existing profile with no saved choice.

When an update is available, click the orange toolbar icon or open **Settings → Updates**. Save your work and finish downloads. **Update & restart** closes your FoxEdge tabs. FoxEdge fetches the installer in the app and checks the GitHub release SHA-256, product name and version. It passes the download to Windows Attachment Services and checks it again before launching setup. Windows may ask for approval. The installer remains unsigned. The checksum verifies the file against GitHub’s release metadata, which is not an independent publisher signature.

Checks use a normal HTTPS connection to GitHub, even with a Tor window open. GitHub sees the requesting IP address. The checker sends no unique ID, login, history or privacy report. The Update button is required for installation. There is no remote access or background service.

## Using onion sites

Press **Ctrl+Shift+P** or use **Settings → New Tor window**. Choose **Install & open** on first use. This contacts the Tor Project through your regular connection for the release metadata and the official Windows portable installer (about 127 MB). It checks the exact version and SHA-256 before installing the unmodified package. If the current version has changed, FoxEdge stops the new installation. Use an updated build or [download Tor Browser directly](https://www.torproject.org/download/).

Wait for Tor Browser to connect. Choose **Connect** if prompted, then type your address in that window. FoxEdge passes no URL, saved login, cookies or browsing history. Normal FoxEdge tabs stay on WebView2. The address bar and new tab reject .onion input without submitting it to search. Only the Tor Browser window uses Tor. This does not provide a system VPN.

Keep Tor Browser up to date with its own update prompts. Read the [security levels guide](https://support.torproject.org/tor-browser/features/security-levels/) before selecting Safest. Some sites need features that Safest disables. FoxEdge is independent of the Tor Project.

![FoxEdge new tab with Google search and four shortcuts on a black background](docs/new-tab.png)

## First run

FoxEdge uses its own WebView2 profile. It leaves your regular Edge install alone. Your Edge sign-ins, bookmarks, extensions and saved video positions stay there. Some sites restrict sign-in or playback in embedded browsers. FoxEdge doesn't bundle an ad blocker or SponsorBlock.

You'll need 64-bit Windows 10 or 11, .NET Framework 4.8 and the [Microsoft WebView2 Evergreen Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/#download). Setup is unsigned, so Windows may show a publisher warning.

| Action | Shortcut |
| --- | --- |
| New or close tab | Ctrl+T or Ctrl+W |
| Switch tabs | Ctrl+Tab |
| Search Google or open a URL | Ctrl+L |
| Import from Chrome or find a saved item | Ctrl+Shift+I |
| Downloads | Ctrl+J |
| Settings | Ctrl+, |
| Tor Browser window | Ctrl+Shift+P |
| Last unfinished video | Ctrl+Shift+Y |
| Return home | Alt+Home |

The window controls sit beside the tabs. Drag the empty space to move the window, or double-click it to maximize or restore. Back and Forward are white when available and light gray otherwise.

### Boss AI Check

Open **Settings** with the gear or **Ctrl+,**. Turn on **Boss AI Check**, then click **Run Privacy Check**. Review the five lines in the box. **Copy results** puts that exact text on your clipboard so you can paste it into a message yourself.

The check starts off. It reads four FoxEdge settings on demand, covering strict tracking prevention, site reputation checks, password autosave and form autofill. It uses local rules. No AI service, PC scan, activation tracking or automatic sharing is involved. Only the on/off preference is saved. Turning it off clears the preview. Anything already copied may remain in your clipboard history.

The report contains no IP, device ID, browsing history, passwords or URLs. FoxEdge does not hide your public IP. This check cannot verify your VPN or tell you what a website collected.

### Installation folders

FoxEdge lives under `%LOCALAPPDATA%\FoxEdge`. The application, the ordinary profile and the Tor Browser component are in separate subfolders called **Desktop**, **DesktopProfile** and **Tor Browser**.

To uninstall, close FoxEdge and Tor Browser. Remove the **FoxEdge Desktop** Start menu shortcut and the app folder. Keep **DesktopProfile** and **Tor Browser** if you want to preserve their data. Deleting either folder erases that profile.

<details>
<summary>Prefer the original extension inside regular Microsoft Edge?</summary>

These instructions apply only to the [1.1 extension release](https://github.com/WaterBoss11/fireedge/releases/tag/v1.1.0). That version still needs Developer mode. The desktop app above runs independently.

1. Run **FoxEdge-Setup.exe** and click **Copy path & open Edge**. This puts the new tab and Resume in one folder under `%LOCALAPPDATA%\FoxEdge\Combined` and copies its path.
2. In `edge://extensions`, turn on **Developer mode** and click **Load unpacked**. Paste the path into the Folder box and choose **Select Folder**.
3. Open a new tab. If Edge asks about the change, choose to keep FoxEdge.

If you'd prefer to skip the old EXE, extract the [extension ZIP](https://github.com/WaterBoss11/fireedge/releases/download/v1.1.0/FoxEdge.zip) somewhere permanent and select its `FoxEdge` folder in step 2. Edge reads the files from there. [Microsoft's guide](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/getting-started/extension-sideloading) shows the controls.

Already using the separate extensions? Keep your existing folders to preserve your settings and playback history. Copy the updated files from [newtab](newtab) or [resume](resume) into their matching folders and click **Reload** on each updated card. Avoid running two copies. To install only one component, grab the [source ZIP](https://github.com/WaterBoss11/fireedge/archive/refs/heads/main.zip) and load just that folder.

### The rest of my setup

I use vertical tabs, keep Downloads on the toolbar and set Google as the address bar search engine. I also use Strict tracking prevention and block third-party cookies, which can break some sites. You can find these options in Edge Settings. Setup leaves your browser preferences alone.

The optional buttons open the Edge Add-ons listings for [uBlock Origin Lite](https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/cimighlppcgcoapaliogpjjdehbnofhn) and [SponsorBlock](https://microsoftedge.microsoft.com/addons/detail/sponsorblock-for-youtube-/mbmgnelfcpoecdepckhlhegpcehmpmji). Each has its own permissions.

To uninstall the extension, remove FoxEdge from `edge://extensions` before deleting the extension folder. Removing the extension clears its local data.

</details>

## Bring your Chrome data over

Click the folder next to the orange play button, or press **Ctrl+Shift+I**. Select **Choose file**, pick one export and review the counts. Click **Yes** to save. Repeat for each file.

| What to bring | Where to find it |
| --- | --- |
| Websites, usernames, passwords and notes | [Google Password Manager](https://support.google.com/chrome/answer/13068232) → Settings → Export passwords. Choose the CSV. |
| Bookmarks with folder names | [Chrome Bookmark Manager](https://support.google.com/chrome/answer/96816) → menu → Export bookmarks. Choose the HTML file. |
| Browsing history | [Google Takeout](https://takeout.google.com/) → Chrome → History. Unzip the archive and select the JSON file with a `Browser History` list. |

**A password CSV is plaintext.** Keep it in a private local folder, away from cloud sync. Never send it to anyone. Once you've checked your logins in FoxEdge, delete the CSV and remove its copy from the Recycle Bin.

Open the same panel to search, open a site or remove an entry. Select **View login** to reveal one password and its notes for 20 seconds. **Copy for 20 seconds** closes the panel so you can paste. FoxEdge requests exclusion from Windows clipboard history and cloud sync, then tries to clear that copy after 20 seconds. Other apps can still read the clipboard, and a crash can leave the password there. FoxEdge never fills a page automatically. It keeps existing entries when you repeat an import. For a changed password, remove the old entry and import the updated export again.

FoxEdge reads only the files you choose. It accepts HTTP and HTTPS sites, skips unsupported rows and keeps the first login per site and username. Limits are 16 MB per CSV, 64 MB per HTML or JSON file and 100,000 items total. Cookies, active sessions, passkeys, cards, address autofill and extensions stay in Chrome. You'll need to sign in again.

The saved library is in `%LOCALAPPDATA%\FoxEdge\DesktopProfile\ChromeImports.dpapi`. FoxEdge uses [Windows data protection](https://learn.microsoft.com/en-us/dotnet/standard/security/how-to-use-data-protection) for your current account. Anyone using your unlocked account can view your logins. Encryption on disk cannot protect against malware running as you. The importer never uploads your files.

## New tab

Type a web address to go straight there, or press Enter on a search to send it to Google. Right-click a shortcut to edit or remove it. The sliders in the bottom right let you change the font, switch off the glow, reorder your shortcuts or hide the whole row.

The page loads its font and icons from disk. It makes no requests while you type. Your shortcuts and settings stay in this browser profile.

## Resume

If a tab reloads 23 minutes into a video, FoxEdge picks up from the last save. A playing video tries to start again when the tab is visible. A paused video stays paused. If autoplay is blocked, press Play once.

FoxEdge opens a fresh tab on startup. To find your last unfinished video, click the orange play button next to Downloads. In the original Edge extension, open **Extensions → FoxEdge → Resume**.

- Watch videos inside FoxEdge for Resume to work there.
- Playback saves about every two seconds, so you might hear the last few words twice.
- A fresh link with a timestamp starts where the link says. Finishing a video clears its saved time.
- Regular YouTube watch pages only. Shorts, live streams and embedded players are skipped.

Resume runs on `www.youtube.com`. It stores the video ID, playback position, pause state and save time locally. Anyone with access to your browser profile could see that history. Cleanup keeps the latest 100 videos and drops entries after 30 days. To erase them sooner, pause playback and choose **Clear progress** in the popup, then confirm.

## Privacy checks in the test build

The [Windows privacy test](https://github.com/WaterBoss11/fireedge/actions/runs/51568378245) exercised the Tor Browser component on a disposable runner. It compared the runner’s public IP with the one reported through Tor, checked the final onion hostname, tested WebRTC API availability and sampled TCP connections and the Windows DNS cache. It cannot verify your own network. The test script is excluded from the installer.

## Build verification

[Check the GitHub build record and Windows publisher status](desktop/SIGNING.md). The [1.4.2 build record](https://github.com/WaterBoss11/fireedge/attestations/86337714) covers the exact installer on the release page. Windows publisher signing requires a trusted certificate.

## Working on it

The [desktop app](desktop) uses the same [new tab](newtab) and [playback code](resume) as the original extensions. To build on Windows x64 with Node.js 24, run `node desktop/build.cjs --smoke`. It downloads a pinned WebView2 SDK from NuGet, checks its SHA-256 digest and compiles with the .NET Framework compiler. The installer and checksum land in `dist/standalone`.

The smoke test uses a temporary profile and a local media fixture. It exercises setup, shortcuts, tabs, navigation, Downloads, local privacy checks and video recovery across two app launches. Set the environment variable `FOXEDGE_COMPONENT_TEST=1` to also download the Tor Browser package, test the install, open its window and close it without visiting an onion site. Use `FOXEDGE_UPDATE_TEST=1` for a live read of the public GitHub release feed. Add `--upgrade-from path/to/FoxEdge-Setup.exe` for a checked upgrade from 1.2.0, 1.2.1, 1.3.0, 1.3.1, 1.4.0 or a recognized 1.4.1 test build. A regular build skips the browser test if you omit `--smoke`.

Run the offline tests with Node.js 24 from the repository root.

```sh
node --test tests/newtab.test.cjs tests/resume.test.cjs
```

The tests simulate player events, including a tab disappearing without warning. They don’t touch your YouTube account.

For the original Edge extension only, run `node installer/build.cjs`. Its files land directly in `dist`.

<details>
<summary>Original FoxEdge wallpaper</summary>

[![FoxEdge sunset logo on black](docs/foxedge.png)](docs/foxedge.png)

</details>

[Manrope](newtab/OFL.txt) is bundled under the SIL Open Font License. The app includes the WebView2 SDK license and notices. FoxEdge is an independent project.

## License

FoxEdge source and documentation are available under the [MIT license](LICENSE). Third-party software, fonts, logos and trademarks remain subject to their respective licenses and rights.
