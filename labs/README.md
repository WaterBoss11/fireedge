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

Labs is a test build. No stable updater, automatic engine patching or verified FoxEdge Windows publisher is included. Site permission requests are denied, so features such as camera, microphone and location can fail. Some sites restrict embedded Chromium. Use the stable app for daily browsing. Do not rely on this preview for sensitive accounts.

To build from a clean Windows checkout, install Node 24 and use PowerShell 7 to run `./labs/build.ps1` at the repository root. The script checks the Windows Electron ZIP against a pinned SHA-256 before extraction. The hosted Windows job makes a clean copy first, then tests a disposable copy with synthetic export files and a local test site.
