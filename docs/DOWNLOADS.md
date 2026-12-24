# FoxEdge for Windows

[Code signing policy](CODE_SIGNING.md) · [Privacy policy](PRIVACY.md) · [MIT license](../LICENSE)

## FoxEdge Labs 2.0 · Test release

[Windows x64 installer and checksums for alpha 1](https://github.com/WaterBoss11/fireedge/releases/tag/v2.0.0-alpha.1)

Labs is a Windows browser built with Electron and Chromium. It has its own tabs, shortcuts, browsing history, cookie controls and YouTube playback recovery. It can import selected bookmarks, passwords and history from local exports. The optional Tor feature opens Tor Browser in its own window. Ordinary tabs use your normal connection.

Setup installs for the current Windows account under Local AppData, creates a Start shortcut and launches the browser. It keeps a separate profile and leaves the stable app in place. Use sample accounts. This alpha does not receive automatic engine updates. Remove **FoxEdge Labs** using Windows Settings → Apps → Installed apps. Removing the app leaves your Labs profile on disk.

This installer is unsigned. We are seeking free signing through [SignPath Foundation](https://signpath.org/) for future Labs builds. No approval or signature is implied. Keep Windows security protections enabled.

## FoxEdge 1.4.2 · Stable

[Windows x64 installer and checksums for 1.4.2](https://github.com/WaterBoss11/fireedge/releases/tag/v1.4.2)

The stable browser uses WebView2. It remains the default download and has a separate update channel. Its installer is also unsigned. See [build verification](../desktop/SIGNING.md) for details.
