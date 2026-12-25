# FireEdge Wallet privacy review

## What crosses the boundary

The toolbar opens a separate extension origin. The clean package requests
no site, account, clipboard, storage or native messaging permissions. It
has no content scripts, background script, remotely hosted code or web
resources exposed to pages. Its CSP restricts scripts and styles to local
files and blocks connection APIs, forms and objects. This limits the current
UI. CSP alone cannot prevent every form of navigation by compromised code.

| Step | Visible information | Behavior |
| --- | --- | --- |
| Receive | Public address, network, QR | Validate locally. Compare before showing the QR or enabling manual address copy. No proof of ownership or receipt. |
| Pay | Recipient and exact amount | Local review and single-use QR reveal. No payment URI in history, automatic clipboard write, external protocol launch, analytics or callback. |
| External wallet | Scanned instructions, local account, fee, connection metadata | Outside FoxEdge. Verify the complete recipient, amount, asset and fee on a trustworthy device before authorizing. Scanning alone gives FoxEdge no settlement information. |
| Practice and pool | Temporary fictional amounts | No connection to a ledger, pool service or payment request. |

A QR is readable by anyone viewing it. A screen capture, clip manager, keyboard,
compromised OS, or malicious browser build can expose or change the contents.
A valid checksum cannot detect a substituted **valid** address. Compare against
a trusted original independent of the QR. Avoid copying addresses on shared
devices. The application does not clear the system clipboard or its history.

The app drops the pending quote on edits, network changes, navigation within
the panel, cancellation or expiry. Hiding or closing the page clears form and
canvas contents and resets the simulation. A two-minute timer expires displayed
payment data. Timers can be delayed during OS sleep. The reveal action separately
checks quote age and revalidates the inputs. Clearing the UI does not guarantee
physical erasure from memory, swap, crash dumps or screenshots.

## Protocol decisions

- [Monero URI specification](https://github.com/monero-project/monero/blob/master/docs/URI_SCHEME.md).
  One checksum-checked mainnet address and a positive amount expressed in
  decimal XMR, at most twelve places, bounded by unsigned 64-bit atomic units.
  No extra payment ID, note, name or alias. An integrated address contains
  an embedded identifier. A checksum does not verify underlying public keys.
- [Bitcoin BIP 321](https://bips.dev/321/). One on-chain destination and a
  decimal BTC amount, at most eight places, bounded by 21 million BTC. No
  labels, lightning fallback, proof callback or remote request. Small amounts
  can be unspendable because of fees and relay policy. No fee estimates.
- Only raw addresses are accepted, with case preserved. Decimal conversion
  uses integers. The format check does not establish whether a wallet accepts a
  particular request or address type. ETH, LTC and DOGE retain address checks
  and fictional practice only. An EVM address cannot prove its network.
- The custom New Tab field rejects recognized wallet schemes and common
  address forms before search or shortcut creation. The native address bar,
  websites, other search boxes and arbitrary encoded text are outside this guard.
  This heuristic can also block unrelated strings resembling addresses.

## Why this cannot guarantee anonymity

[Bitcoin transactions are public](https://bitcoin.org/en/protect-your-privacy).
[Monero remote nodes](https://docs.getmonero.org/interacting/remote-nodes/)
can learn network and submission metadata. A recipient, merchant account
or wallet provider can associate activity with a person. The browser cannot
control how a separate signer connects or logs activity. No VPN or Tor status
is inferred. The simulation provides no financial or privacy service.

## Checks and open work

Local checks run with `python3 -m unittest discover -s gecko`,
`node --test tests/newtab.test.cjs`, `node gecko/test-payment.mjs` and
`node gecko/test-ledger.mjs`. CI uses disposable profiles on stock Firefox.
The clean action is installed temporarily. A separate instrumented copy opens
its popup document in a tab and reports only a fixed outcome code on loopback.
The independent jsQR decoder is pinned and included only in this test copy.
The build uses the vendored MIT-licensed QR generator verified against the
existing SHA-256 pin, plus lockfile-verified dependencies with scripts disabled.

The native build checks wallet registration, file inventory and bytes in
the Linux tarball or staged Mac app. A successful build alone does not
verify the actual toolbar lifecycle. The Mac disk image is not mounted.
Before any release, independently test the native toolbar and actual supported
wallet scanners offline with public fixtures, review external-wallet behavior,
verify signed updates, and audit network traffic, crash reporting and
persistence on each supported OS. No real fund transfers are part of these checks.

The policy regression first verifies that a disposable loopback listener is
reachable. The instrumented page then tries a metadata-free local fetch. The
test requires an enforced connect-src violation, a rejected fetch and no
additional hit on that endpoint. This covers that API and destination only.
After browser shutdown a temporary CI profile is checked for the literal
public example addresses and a generated amount in UTF-8 and UTF-16. This
cannot detect compressed records, encrypted data or files outside the fixture.
The profile and decoder stay in the temporary directory and are never uploaded.
