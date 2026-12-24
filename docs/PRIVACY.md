# FoxEdge privacy policy

December 24, 2026 · FoxEdge for Windows 1.4.2 and FoxEdge Labs 2.0 desktop alpha

FoxEdge has no publisher account system, remote control service or analytics endpoint. The maintainer does not receive a copy of your browsing history, imports or passwords.

## Network connections

- Ordinary tabs connect directly using your system network. Sites and embedded providers can receive your connection IP, browser characteristics, cookies and requests. Your network provider may see connection information. Submitted searches go to [Google](https://policies.google.com/privacy). Website privacy policies apply.
- The stable app uses [Microsoft WebView2](https://privacy.microsoft.com/privacystatement). New installations check [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) for stable updates at startup and every 30 minutes while open. Turn off automatic checks in Settings → Updates. GitHub sees the connection IP. Installation requires your action. Labs uses its own Electron runtime and does not check for stable releases.
- Choosing to install the separate Tor Browser contacts the [Tor Project](https://www.torproject.org/privacy-policy/) directly for version information and the installer. FoxEdge passes no address, history or login to that window. Only Tor Browser uses Tor. Its connection does not cover FoxEdge tabs, update checks or downloads.
- YouTube playback recovery reads video IDs and player state on supported pages. Positions and pause state stay local. YouTube receives ordinary page and playback requests under Google's policy.

## Local data and controls

Each edition has a separate Windows profile. Website data can include cookies, cache and local storage. Labs Settings can clear cookies, which may sign you out but leaves other site storage in place. Shortcuts and preferences stay in the profile. Playback recovery retains up to 100 recent videos and prunes entries older than 30 days. Downloaded files remain where you save them.

Labs keeps up to 2,000 recent addresses with times using Electron safeStorage on Windows. It removes queries and fragments. Paths may still contain personal information. Settings lets you pause or clear this list. Closed tabs can retain full addresses in memory. Clearing recent visits leaves imports, downloads and site data in place.

Optional imports read the export files you choose. The local library can include bookmarks, history, usernames, passwords and notes. It uses Windows Data Protection for the current account. Someone with access to your unlocked account may view the data. The importer does not transfer session cookies. Remove imported entries from the library. Password exports remain readable on disk until you remove them and any copies. Other apps and clipboard history may retain copied passwords.

The stable app's optional Boss AI Check evaluates settings locally. Copying a result puts it on the clipboard. Sharing is up to you. Uninstalling can leave profiles on disk.

## Contact

Use [GitHub issues](https://github.com/WaterBoss11/fireedge/issues) for general questions. Reports are public. Keep credentials, browsing records and personal information out of issues. See the [code signing policy](CODE_SIGNING.md) for release verification.

## FireEdge Wallet test branch

The receive-only panel checks a public address and generates a QR code locally. It does not store the address in profile settings or contact a blockchain provider. Leaving the panel clears the visible data. Copying an address exposes it to the Windows clipboard and potentially clipboard history. Use public test data only.
