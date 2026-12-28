# ADR: UI architecture (Phase 4, Phase-5-ready)

Status: accepted for the Boss branch. Date: 2026-12-28.

## Decision
A **strict loopback web UI** served by `ui/server.py` (Python stdlib), opened in the user's own browser, plus a **native theme spec** (`ui/tokens/tokens.json`) that a future egui/Slint shell can read unchanged. No Electron, Tauri or WebView.

## Why this and not the alternatives
| Option | Verdict |
|---|---|
| Electron / Tauri / WebView shell | Rejected: tens to hundreds of MB, a second browser engine to patch, a large new attack surface for a privacy tool. |
| Native toolkit now (egui/Slint) | Deferred to Phase 5 (`boss-rs`). The tokens JSON and the NDJSON event contract are the only things a native shell needs, so nothing here is thrown away. |
| Loopback server + the user's browser | Chosen: zero new runtime dependencies, leanest, testable headless, and the same server becomes the IPC surface a Rust launcher can replace. |

## Security model
- Binds `127.0.0.1` only (ephemeral port). `SO_EXCLUSIVEADDRUSE` on Windows so no other process can share the port; on POSIX `SO_REUSEADDR` is off.
- 256-bit per-launch bearer token (`secrets.token_urlsafe(32)`), compared in constant time. It is printed in the **URL fragment**, so it is never sent to a server, a Referer or a log; the page removes it from the address bar.
- Every `/api` request: exact `Host` match (DNS-rebinding defence) + token. Every POST also: `Origin` equal to this server and `Content-Type: application/json` (a cross-site form cannot satisfy it). No CORS headers are ever sent.
- Static files are a fixed allow-list. CSP `default-src 'self'`, no inline script or style, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`.
- The server never returns a proxy login; `proxy_ref` (`env:NAME`) is resolved inside the server process and passed to the launcher via its environment, never argv.
- Launch runs `gecko/opsec_launcher.py --json-events`. The UI shows **only** what that process reports; nothing is animated on a timer except the elapsed clock.

## Event contract (shared with Phase 5)
Newline-delimited JSON on the launcher's stdout, human text on stderr: `{"v":1,"seq","t","step","state","detail"[,"remediation","error"]}`; steps `validate|listener|preflight|bootstrap|ubo|launch`, states `start|ok|fail|skipped|info`, terminal `{"step":"session","state":"exit","code"}`. A Rust launcher must emit the same stream.

## Accessibility and visual bar
Dark default with full light parity (`prefers-color-scheme` plus a manual override); WCAG AA enforced by `ui/tokens/build_tokens.py --check` (text 4.5:1, UI 3:1, both themes). Status colour is never the only cue (each pill carries an icon and a word). `prefers-reduced-motion` and `?noanim=1` stop the spinner. Local system font stack, tabular numerals, inline 1.5px SVG icons.

## Verification
`python3 -B -m unittest discover -s ui` (auth rejection, flow, asset hygiene) and `node ui/verify/verify.cjs` (screenshots, console, network, keyboard, motion, narrow viewports, contrast) with a real headless Firefox.

## Known limits
Windows behaviour (exclusive bind, CTRL_BREAK cancel, job-object teardown) is implemented but not yet run on Windows CI. The UI has no profile editing beyond create-from-preset and delete. A local malicious process running as the same user can read the token from the process list or the terminal; the model protects against web pages and other users, not against code already running as you.
