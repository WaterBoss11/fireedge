# [NEW DRAFT] FoxEdge security and FireEdge Wallet

This policy describes the Gecko development branch. Stable Windows releases,
the older Chromium Labs app and the unsigned review extension are distinct
products for testing purposes. No wallet build is approved for real funds.

## What the pieces can do

| Component | Allowed behavior | Trust boundary |
| --- | --- | --- |
| Receive helper | Validate public format and checksum, display an address or QR, copy when requested | Cannot prove control, network membership of an EVM account, or receipt. Clipboard history and synchronization can outlive the popup. |
| BTC and XMR payment helper | Encode one address and exact amount for an external wallet | A scan can prompt a real payment elsewhere. The extension has no signing, broadcast, balance or confirmation service. |
| Practice ledger and Pool demo | Mutate fictional balances in memory, cancel and reset | No signer, real pool, deposits, fees, relays or anonymity service. Keep these components independent. |
| Review add-on | Validate a serialized URI again before QR display | Only the separately staged XPI uses the TypeScript guard. The native source package still uses its existing serializer. |
| Adapter library | Review a decoded native transfer and project an allowance from supplied state | No raw transaction decoder, EVM execution, nonce lookup, ownership check or network truth. External input must be inert data. Never expose this API to pages. |
| Hardware hook | Model a separate device decision on a frozen snapshot | Default transport always refuses. Even a positive mock result is unsigned. No device or account pairing is present. |

## Authorization rules

The review build never accepts recovery material or signing keys. Never request it
in a ticket, screenshot, QR, device log, test fixture or support chat. Do not
add software signing as a fallback. No arbitrary messages, raw hashes or blind
signing. No pool-to-signer path.

A future backend needs an independent review of network-specific transaction
decoding, account binding, trusted display, change and every output, total
fees, device identity and returned transaction verification. Bind the user's
approval and the device confirmation to the same exact unsigned transaction.
Discard state after edits, hide, lock, navigation, disconnect, expiry or
cancellation. A mock receipt cannot authorize a spend. Hardware signing
requires a separate reviewed change and physical-device tests.

The decoded QR parser accepts a narrow subset of
[BIP 321](https://bips.dev/321/),
[Monero URI](https://github.com/monero-project/monero/blob/master/docs/URI_SCHEME.md)
and [ERC-681](https://eips.ethereum.org/EIPS/eip-681). It accepts only one
positive amount and one recipient. BTC and XMR use decimal coin units. ETH
requires explicit chain 1 and integer wei. It rejects extra fields, aliases,
escapes, Unicode, indirect requests and contract calls. This is a mainnet
format check using synthetic data. There is no testnet mode.

The approval projection covers direct ERC-20 approval and Permit2 AllowanceTransfer
single grants only. Require an independently selected owner, token, chain,
spender, domain, nonce, current state and cap. Reject nonzero replacements,
unlimited grants, stale or long-lived permits and unsupported types. A zero
projection models revocation only. Check mined state, token-level Permit2
approval, spender allowances and unexpired signed permissions separately.
Disconnecting a website does not revoke approvals. SignatureTransfer, NFT
operators and batch permits are unsupported. See the
[Permit2 interfaces](https://github.com/Uniswap/permit2/tree/main/src/interfaces).

## Privacy, devices and failure boundaries

- The clean extension has no host permissions, background task, remote code,
  storage permission or native messaging. Its extension CSP denies connection
  APIs. A single blocked loopback fetch is evidence for that path only.
- Wallet RPC endpoints, relay providers, analytics and retention periods are
  absent from this design. Nothing establishes what an external scanner,
  device companion, node, browser, exchange or OS retains. They may observe
  IP addresses, identifiers, amounts, destinations and timestamps. A public
  ledger and identity records can correlate activity. No anonymity guarantee.
- Before adding any provider, document ownership, endpoints, data fields,
  logging, region, retention, deletion, backups, failover and consent. A
  provider outage must not silently enable another provider or direct route.
- A malicious OS, another extension with page access, a clipboard utility,
  screenshots or a compromised build can substitute a valid address. Use
  a clean profile. Verify the entire destination against an independent
  source on a trusted device. Never approve unreadable prompts.
- CI uses public and synthetic examples. It checks closed disposable profiles
  for selected literals and archive contents for fixture markers. It cannot
  exclude compressed content, encrypted stores, device logs, swap, crash dumps,
  external files or all network activity. [REFACTOR] The Linux wallet job retains only the
  verified unsigned review XPI for seven days as a GitHub Actions artifact.
  Anyone with artifact access can download it for comparison. Never distribute
  it as an installer. No fixtures, profiles or instrumented copies are uploaded.

## Reporting a security issue

Use the repository's [private security reporting page](https://github.com/WaterBoss11/fireedge/security/advisories/new)
if enabled. If unavailable, ask the maintainer for a private channel with a
non-sensitive contact request only. Do not post reproduction details publicly.
Include the commit, OS, browser version, expected and observed behavior, and
a minimal synthetic example. Omit personal data, addresses, wallet exports,
device identifiers, credentials and transaction records. Stop testing if it
would involve a live account or third party.

Maintainers should acknowledge privately, assign a reviewer, isolate the
affected version, add a regression test and require a second reviewer to
confirm remediation. Publish an advisory after coordinated remediation.
An unsigned test run or a checksum is not an independent audit.
