# FoxEdge Tab Freezer [NEW DRAFT]

A separate, tiny WebExtension. It is **not** part of `dist/FireEdge-Wallet-Review.xpi` and never ships inside it.

- After a background tab has been idle (default 3 minutes, 1–240 in the options page) it captures a compressed JPEG with
  `tabs.captureTab()` and navigates that tab to the extension's own `frozen.html`, which shows the picture, the page title, URL and
  favicon and a "Click anywhere to wake" overlay. Clicking restores the original URL.
- Never frozen: the active tab, pinned tabs, tabs that played audio or media, anything that is not `http:`/`https:` (`about:`,
  `moz-extension:`, `file:`, ...), private windows, and tabs where the user typed into a form control (a content script reports one
  fixed message, no field contents; the flag clears when the tab navigates).
- **RAM only.** Snapshots live in one `Map` in the background page. They are deleted when the tab wakes, closes or navigates away, and
  vanish when the browser exits. No `localStorage`, `IndexedDB`, `storage.*` or disk. Only the idle-minutes number is stored.
- **Zero network.** No `fetch`/XHR/WebSocket code; the page CSP allows only `'self'` scripts and `data:` images. Favicons are shown
  only when they are `data:` URLs (a remote favicon URL would be a request).
- Limits: a frozen tab is a fresh navigation on wake, so the page reloads (scroll position and JS state are not kept), and a tab
  that was never audible but is playing muted video is not detected as media.

## Install

Build the unsigned package (deterministic, separate from the wallet review XPI): `python3 scripts/bundle_tab_freezer.py` writes
`dist/FireEdge-Tab-Freezer.xpi` and its `.sha256`. The add-on id is `tab-freezer@fireedge.invalid`; keep it, because a changed id is a
different add-on.

**1. Recommended (signature enforcement stays on).** Sign once through Mozilla's unlisted channel (the add-on is not published or
listed), then install the signed file:

```
npx web-ext sign --channel unlisted --source-dir labs/tab-freezer --api-key <key> --api-secret <secret>
```

(use your own AMO credentials from the environment, never commit them), then copy the signed `.xpi` to
`<profile>/extensions/tab-freezer@fireedge.invalid.xpi` with Firefox closed. On ESR, if it stays disabled, set
`extensions.autoDisableScopes` to `0` in that profile once so a profile-folder add-on is enabled.

**2. Local unsigned ESR option (weaker).** In the profile's `user.js` set `xpinstall.signatures.required` to `false`, then copy
`dist/FireEdge-Tab-Freezer.xpi` to `<profile>/extensions/tab-freezer@fireedge.invalid.xpi`. Trade-off: this turns off signature
checks for EVERY add-on in that profile, so a tampered add-on would load silently. Use it only in a profile you control; prefer
option 1. Release/Beta Firefox ignores this pref; ESR and Developer Edition honor it. Not for OPSEC Mode, which installs no add-ons.

For a quick look without installing: `about:debugging` > This Firefox > Load Temporary Add-on > `labs/tab-freezer/manifest.json`
(removed on restart).
