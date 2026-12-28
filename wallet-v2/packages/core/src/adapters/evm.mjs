// [NEW DRAFT] EVM testnets (Sepolia, Base Sepolia). EIP-55 validation, EIP-155 replay guard, EIP-1559 envelope (unsigned), ERC-20 calldata decoder.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { getNetwork } from '../chains.mjs';
import { concat, hex, uint, formatUnits } from './util.mjs';

const enc = new TextEncoder();
export function toChecksumAddress(addr) {
  const lower = String(addr).replace(/^0x/, '').toLowerCase();
  const h = hex.fromBytes(keccak_256(enc.encode(lower)));
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/** All-lowercase / all-uppercase hex is accepted as unchecksummed; mixed case must match EIP-55. */
export function validateAddress(address) {
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) return false;
  const body = address.slice(2);
  if (body === body.toLowerCase() || body === body.toUpperCase()) return true;
  return toChecksumAddress(address) === address;
}

export const MAX_PRIORITY_FEE_GWEI = 500n;
export const MAX_FEE_PER_GAS_GWEI = 2000n;
export const MAX_GAS_LIMIT = 30_000_000n;
const GWEI = 1_000_000_000n;
const MAX_UINT256 = (1n << 256n) - 1n;

/**
 * The only transaction shape built here is EIP-1559 (type 0x02). `chainId` in the request must equal the selected network's id (EIP-155 replay guard):
 * a mismatch means the same signed bytes could be replayed on another chain, so it is refused, not "corrected".
 */
export function buildUnsignedEip1559(networkId, tx) {
  const { net } = getNetwork('evm', networkId);
  const chainId = tx.chainId;
  if (typeof chainId !== 'bigint' || chainId !== BigInt(net.chainId)) throw new Error(`chainId mismatch: request ${String(chainId)} vs ${net.label} ${net.chainId} (EIP-155 replay protection)`);
  if (!validateAddress(tx.to)) throw new Error('invalid recipient address');
  const nonce = uint(tx.nonce, 64, 'nonce');
  const value = uint(tx.value, 256, 'value');
  const gasLimit = uint(tx.gasLimit, 64, 'gasLimit');
  const maxFee = uint(tx.maxFeePerGas, 256, 'maxFeePerGas');
  const maxPriority = uint(tx.maxPriorityFeePerGas, 256, 'maxPriorityFeePerGas');
  const data = tx.data === undefined || tx.data === '0x' ? new Uint8Array() : hex.toBytes(String(tx.data).replace(/^0x/, ''));
  if (gasLimit < 21000n || gasLimit > MAX_GAS_LIMIT) throw new Error('gasLimit outside 21000..30,000,000');
  if (maxPriority > maxFee) throw new Error('maxPriorityFeePerGas exceeds maxFeePerGas');
  if (maxFee > MAX_FEE_PER_GAS_GWEI * GWEI) throw new Error('maxFeePerGas above the 2000 gwei sanity cap');
  if (maxPriority > MAX_PRIORITY_FEE_GWEI * GWEI) throw new Error('maxPriorityFeePerGas above the 500 gwei sanity cap');
  const maxCost = gasLimit * maxFee;
  const list = [chainId, nonce, maxPriority, maxFee, gasLimit, hex.toBytes(tx.to.slice(2)), value, data, []];
  const payload = concat(Uint8Array.of(0x02), rlp(list));
  return Object.freeze({
    type: '0x02', chainId, to: toChecksumAddress(tx.to), value, nonce, gasLimit, maxFeePerGas: maxFee, maxPriorityFeePerGas: maxPriority,
    data: '0x' + hex.fromBytes(data), maxFeeWei: maxCost, totalMaxWei: maxCost + value, unsignedHex: '0x' + hex.fromBytes(payload), signed: false, broadcast: false,
  });
}

function rlpLen(len, offset) {
  if (len < 56) return Uint8Array.of(offset + len);
  const bytes = []; let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Uint8Array.of(offset + 55 + bytes.length, ...bytes);
}
export function rlp(item) {
  if (item instanceof Uint8Array) {
    if (item.length === 1 && item[0] < 0x80) return item;
    return concat(rlpLen(item.length, 0x80), item);
  }
  if (typeof item === 'bigint') {
    if (item === 0n) return Uint8Array.of(0x80);
    let h = item.toString(16); if (h.length % 2) h = '0' + h;
    return rlp(hex.toBytes(h));
  }
  if (Array.isArray(item)) { const body = concat(...item.map(rlp)); return concat(rlpLen(body.length, 0xc0), body); }
  throw new Error('rlp: unsupported item');
}

const SELECTORS = Object.freeze({
  a9059cbb: { name: 'transfer', args: ['address', 'uint256'] },
  '095ea7b3': { name: 'approve', args: ['address', 'uint256'] },
  '23b872dd': { name: 'transferFrom', args: ['address', 'address', 'uint256'] },
  '39509351': { name: 'increaseAllowance', args: ['address', 'uint256'] },
  a22cb465: { name: 'setApprovalForAll', args: ['address', 'bool'] },
});

/** Decode ERC-20-style calldata. Unknown selectors are reported as UNKNOWN CALL, never guessed. */
export function decodeCalldata(data) {
  const raw = typeof data === 'string' ? data.replace(/^0x/, '') : '';
  if (!raw) return { kind: 'native-transfer' };
  if (/[^0-9a-fA-F]/.test(raw) || raw.length % 2) throw new Error('calldata is not valid hex');
  const sel = raw.slice(0, 8).toLowerCase();
  const spec = SELECTORS[sel];
  if (!spec) return { kind: 'unknown-call', selector: '0x' + sel, bytes: raw.length / 2 };
  const body = raw.slice(8);
  if (body.length !== spec.args.length * 64) throw new Error(`${spec.name}: malformed calldata length`);
  const args = spec.args.map((type, i) => {
    const word = body.slice(i * 64, i * 64 + 64);
    if (type === 'address') {
      if (!/^0{24}/.test(word)) throw new Error(`${spec.name}: address argument has dirty high bits`);
      return toChecksumAddress('0x' + word.slice(24));
    }
    if (type === 'bool') { if (word !== '0'.repeat(63) + '0' && word !== '0'.repeat(63) + '1') throw new Error('bool argument invalid'); return word.endsWith('1'); }
    return BigInt('0x' + word);
  });
  return { kind: spec.name, args, unlimited: spec.name !== 'transfer' && typeof args.at(-1) === 'bigint' && args.at(-1) === MAX_UINT256 };
}

export { formatUnits };
