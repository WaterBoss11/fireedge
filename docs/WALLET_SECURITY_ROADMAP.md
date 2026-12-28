# FoxEdge wallet: gap matrix and security roadmap

Status words: **Implemented** = real code with tests that does what it says. **Partial** = real but narrower than the name suggests.
**Stubbed** = interface only, refuses at run time. **Simulated** = looks like a feature, moves no funds, by design. **Missing** = does not exist.

> The review wallet (`dist/FireEdge-Wallet-Review.xpi`, frozen at SHA-256 `255b3e90…60e1d`) and Wallet v2 (`wallet-v2/`) are **not** an audited, production wallet.
> Neither signs or broadcasts anything. No independent audit has taken place and none is claimed here.

## 1. Gap matrix (audit of the code in this repository, not of intentions)

| Capability | Review wallet (`src/`, `gecko/wallet/`, `labs/wallet/`) | Wallet v2 (`wallet-v2/`) |
|---|---|---|
| Address validation BTC / ETH / XMR | Implemented (mainnet formats, `labs/wallet/receive.js`) | Implemented, **testnet only**: BTC testnet4+signet (bech32/bech32m/base58check), EVM EIP-55, Solana base58-32, XMR stagenet prefixes + Keccak checksum. Mainnet addresses are refused. |
| Payment-URI parsing | Implemented (strict BIP-321 / Monero / ERC-681 subset, `src/security/uriGuard.ts`) | Missing (not needed until a send flow exists) |
| Approval / permit risk simulation | Implemented for ERC-20 `approve` and Permit2, simulation only (`approvalGuard.ts`) | Implemented in the intent decoder: unlimited approval, approval-for-all, unknown calls, zero address, Solana delegate / close / burn → BLOCKED |
| Human-readable transaction intent | Partial (a `Display` of asset, recipient, amount, fee, total) | Implemented for BTC, EVM, Solana; XMR is spec only |
| Review state machine (freshness, cancel, one review at a time) | Implemented (`ChainAdapter.ts`, 120 s lifetime) | Missing |
| Hardware wallet transport | Stubbed (`DisabledHardware` always throws; the fixture mode is for tests) | Missing |
| Seed / key generation, import | Missing, deliberately (the bridge scrubs anything that looks like a secret) | Partial: BIP-39 → BIP-84 / BIP-44 / SLIP-0010 derivation, testnet, in memory only, from a vault record |
| Encrypted at-rest storage | Missing | Implemented as a library: Argon2id (≥19 MiB, t≥2; default 64 MiB, t=3) + AES-256-GCM, per-record random nonce, AAD binds vault id + record id, idle auto-lock, zeroisation helper. **Not wired to a UI or to disk.** |
| Transaction building | Missing | Partial: unsigned BTC PSBT (v0, witness-UTXO, RBF, fee/dust caps), unsigned EIP-1559 envelope with EIP-155 chain-id guard. Solana: message *parsing* only, no builder. |
| Signing | Missing | Stubbed: `SIGNING_ENABLED = false`; `signer.sign()` always refuses |
| Broadcast | Missing | Stubbed: `MAINNET_BROADCAST_ENABLED = false` and `BROADCAST_ENABLED = false` |
| Mixing / "pool" | **Simulated** (`gecko/wallet/ledger.mjs`, popup labelled "Simulated balance") | Missing, on purpose |
| Monero | Partial: `gecko/monero_rpc.py`, loopback-only, view-only wallet, can ask the wallet to *prepare* an unsigned txset (`do_not_relay`) | Partial: address validation + a stricter RPC contract (read-only methods only; `transfer` is locked) |
| dApp bridge | `tools/wallet_bridge*.js`: handoff instructions to an external wallet; never signs | `bridge.mjs`: origin allow-list, per-origin permissions, three methods, no reference to vault or signer |
| Tier-2 chains (LTC, DOGE, XRP, ADA, TRX, TON) | Missing | Metadata only, `PLANNED`, no networks and no capabilities, so the UI has nothing to render a send or balance control from |
| Mainnet | Address validation only | **Not registered anywhere.** `getNetwork` throws for every unregistered or non-testnet network. |
| External audit | None | None |

Honest reading: the review wallet is a set of *refusal guards and a simulator*. Wallet v2 adds the missing foundation (vault, derivation, unsigned builders, decoder) but is a **testnet architecture**, not a product.

## 2. Wallet v2 invariants (each is a test)

1. `MAINNET_BROADCAST_ENABLED`, `BROADCAST_ENABLED`, `SIGNING_ENABLED` are module constants, exported as immutable ES bindings, re-asserted by the signer at load. Nothing read from a message, file or storage can change them.
2. The bridge cannot reach the vault or signer; unknown methods (including every signing/broadcast/config name, `__proto__`, `constructor`) return an error; origin and permission are checked first.
3. Secrets never appear in logs, errors or JSON: `Secret` wrapper, `redact()` (mnemonics, 32-byte hex, WIF, xprv), `SafeError`.
4. A source-scan test fails the build if `packages/` ever uses storage APIs, network APIs, `eval`, `console.*`, `.sign(` or raw-transaction send methods.
5. Unknown calls and unknown Solana programs are *blocked*, not warned: blind signing is not supported.

## 3. Roadmap

**Before any signing code is merged**
- Independent security review of: the vault format and KDF parameters, the intent decoder (what it fails to decode is the risk), the bridge boundary, the build/supply chain for `@noble/*` and `@scure/*` (pinned exact versions, lockfile, `--ignore-scripts`).
- Decide key custody: software key in a vault vs. hardware only. Recommendation: **hardware-first**; a software hot key only for testnet.

**External audit scope (to commission, not yet done)**: key derivation and storage; vault encryption and lock behaviour; unsigned-transaction builders against published test vectors; the decoder against a corpus of real hostile transactions (approval phishing, permit signatures, Solana account-close and authority changes); the extension messaging boundary; the update/signing pipeline for the XPI.

**Hardware-wallet path**: implement a real `HardwareTransport` (WebHID/WebUSB) that independently decodes the exact unsigned bytes on the device screen. Never substitute a web prompt, a raw hash or an arbitrary message sign (`personal_sign` / `eth_signTypedData` need their own decoder first).

**Monero**: keep keys in the official wallet; consider view-only wallet + offline signing; document remote-node and view-key exposure in the UI (already in `xmr.TRUST_NOTES`).

**Store review (AMO)**: assume heightened scrutiny of wallet/crypto add-ons from October 2026 onward in light of crypto-scam add-ons. Ship nothing that sounds like a custodial or "earn" feature; keep the permission list minimal; keep the source readable and reproducible; state testnet-only and no-signing plainly in the listing; do not claim an audit.

## 4. Not claimed
No mainnet support. No signing. No broadcasting. No real mixing. No independent audit. No guarantee that the decoder catches every malicious transaction: "no risks found" is not a safety statement.
