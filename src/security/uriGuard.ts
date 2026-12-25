// [NEW DRAFT] Restrictive subset of BIP 321, Monero URI and ERC-681.
// No URL normalization. Reject escapes, extra fields, aliases and contract calls.
import { check } from '../receive.js';

export type Asset = 'BTC' | 'XMR' | 'ETH';
export type Payment = Readonly<{
  asset: Asset;
  recipient: string;
  atomic: bigint;
  network: 'bitcoin-mainnet' | 'monero-mainnet' | 'eip155:1';
}>;

const networks = {BTC: 'bitcoin-mainnet', XMR: 'monero-mainnet', ETH: 'eip155:1'} as const;
const limits = {BTC: 2100000000000000n, XMR: (1n << 64n) - 1n, ETH: (1n << 256n) - 1n};
export function validAddress(asset: Asset, text: unknown): text is string {
  return typeof text === 'string' && typeof asset === 'string'
    && Object.hasOwn(networks, asset) && check(asset, text) !== null;
}

function amount(text: string, places: number): bigint {
  if (!/^(0|[1-9][0-9]*)(\.[0-9]+)?$/.test(text)) throw Error('Invalid amount');
  const [whole, fraction = ''] = text.split('.');
  if (!whole || fraction.length > places) throw Error('Invalid precision');
  return BigInt(whole + fraction.padEnd(places, '0'));
}

// Input is the exact string obtained from a QR decoder or manual URI entry.
export function parsePayment(raw: unknown, expected: Asset): Payment {
  if (typeof raw !== 'string' || raw.length > 240 || /[^A-Za-z0-9_:?.=@]/.test(raw)) {
    throw Error('Invalid payment encoding');
  }
  const match = /^(bitcoin|monero|ethereum):([A-Za-z0-9]{1,106})(@1)?\?(amount|tx_amount|value)=([0-9.]{1,78})$/.exec(raw);
  if (!match) throw Error('Unsupported payment');
  const [, scheme, recipient, chain, field, value] = match;
  const asset = scheme === 'bitcoin' ? 'BTC' : scheme === 'monero' ? 'XMR' : 'ETH';
  const param = {BTC: 'amount', XMR: 'tx_amount', ETH: 'value'}[asset];
  if (expected !== asset || !value || field !== param || (asset === 'ETH') !== (chain === '@1')
      || !validAddress(asset, recipient)) throw Error('Invalid destination or network');
  const atomic = amount(value, {BTC: 8, XMR: 12, ETH: 0}[asset]);
  if (atomic <= 0n || atomic > limits[asset]) throw Error('Amount outside supported range');
  return Object.freeze({asset, network: networks[asset], recipient, atomic});
}
