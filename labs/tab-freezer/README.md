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

Load it: `about:debugging` > This Firefox > Load Temporary Add-on > `labs/tab-freezer/manifest.json`, or install a self-signed/dev
build in a profile that allows unsigned add-ons. It is unsigned, so the Daily Driver provisioner does not install it.
