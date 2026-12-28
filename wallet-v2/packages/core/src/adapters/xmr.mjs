// [NEW DRAFT] Monero Stagenet. Address validation (base58-monero + Keccak checksum) and the wallet-RPC contract. No key handling at all.
//
// TRUST NOTES (shown in the UI, not hidden):
//  - A VIEW KEY reveals every incoming payment and the amounts to whoever holds it. Giving it to a remote node or a hosted service gives them that history.
//  - A REMOTE NODE learns your IP (unless you reach it over Tor), which transactions you query, and can lie about chain state or deliver you a malicious decoy set.
//  - Keys stay in a Monero wallet you run (monero-wallet-rpc or the official GUI/CLI). FoxEdge never derives, stores or sees Monero spend or view keys.
import { base58xmr } from '@scure/base';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { getNetwork } from '../chains.mjs';

export const TRUST_NOTES = Object.freeze([
  'A view key reveals all incoming payments and amounts to whoever holds it.',
  'A remote node learns your IP address (unless reached over Tor) and which outputs you query; it can also lie about chain state.',
  'Keys stay in a Monero wallet you control. FoxEdge never derives, stores or sees Monero keys.',
]);

const KIND = Object.freeze({ standard: 'standardPrefix', integrated: 'integratedPrefix', subaddress: 'subaddressPrefix' });

/** Monero base58 is block-based (8 bytes -> 11 chars); @scure/base base58xmr implements that. */
export function decodeAddress(networkId, address) {
  const { net } = getNetwork('xmr', networkId);
  if (typeof address !== 'string' || address.length < 95 || address.length > 106 || /\s/.test(address)) throw new Error('invalid address');
  let raw;
  try { raw = base58xmr.decode(address); } catch { throw new Error('invalid address'); }
  const body = raw.slice(0, -4), sum = raw.slice(-4);
  const want = keccak_256(body).slice(0, 4);
  if (!sum.every((b, i) => b === want[i])) throw new Error('invalid address: checksum');
  const prefix = body[0];
  const kind = Object.keys(KIND).find((k) => net[KIND[k]] === prefix);
  if (!kind) throw new Error('refused: not a Stagenet address (mainnet and testnet prefixes are never accepted)');
  const expected = kind === 'integrated' ? 1 + 64 + 8 : 1 + 64;
  if (body.length !== expected) throw new Error('invalid address: length');
  return { kind, publicSpendKey: body.slice(1, 33), publicViewKey: body.slice(33, 65), paymentId: kind === 'integrated' ? body.slice(65) : null };
}
export function validateAddress(networkId, address) { getNetwork('xmr', networkId); try { decodeAddress(networkId, address); return true; } catch { return false; } }

/** The JSON-RPC methods the (future) client may call on a wallet YOU run. Read-only methods first; `transfer` is declared but locked. */
export const WALLET_RPC_CONTRACT = Object.freeze({
  transport: 'JSON-RPC 2.0 over HTTP to 127.0.0.1 only (monero-wallet-rpc with --rpc-login), reached through the loopback gate; never a remote wallet-rpc',
  readOnly: Object.freeze(['get_version', 'get_height', 'get_balance', 'get_address', 'get_transfers', 'validate_address']),
  locked: Object.freeze(['transfer', 'transfer_split', 'sweep_all', 'sweep_single', 'relay_tx', 'submit_transfer', 'sign_transfer', 'export_key', 'query_key', 'make_integrated_address']),
  note: 'Locked methods are never called by this build. They are listed so a reviewer can grep for them.',
});

export function assertAllowedRpc(method) {
  if (WALLET_RPC_CONTRACT.locked.includes(method)) throw new Error(`refused: wallet RPC ${method} is locked in this build`);
  if (!WALLET_RPC_CONTRACT.readOnly.includes(method)) throw new Error(`refused: wallet RPC ${method} is not in the contract`);
  return true;
}
