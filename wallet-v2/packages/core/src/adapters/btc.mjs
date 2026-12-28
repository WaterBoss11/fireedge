// [NEW DRAFT] Bitcoin Testnet4 / Signet. Address validation, BIP-84 derivation helpers and an UNSIGNED PSBT builder. No signing, no broadcast.
// Mainnet addresses (bc1..., 1..., 3...) are refused outright.
import { bech32, bech32m, base58check } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { getNetwork } from '../chains.mjs';
import { concat, compactSize, hex, leBytes, uint } from './util.mjs';

const b58c = base58check(sha256);
export const MIN_FEE_RATE = 1n;          // sat/vB
export const MAX_FEE_RATE = 500n;        // sat/vB: anything higher on a testnet is a typo or an attack
export const MAX_FEE_SATS = 100000n;
export const DUST_SATS = 294n;           // P2WPKH dust limit

export const hash160 = (bytes) => ripemd160(sha256(bytes));

/** Returns {type, program|hash, scriptPubKey} or throws. type: p2wpkh | p2wsh | p2tr | p2pkh | p2sh. */
export function decodeAddress(networkId, address) {
  const { net } = getNetwork('btc', networkId);
  if (typeof address !== 'string' || address.length < 14 || address.length > 100 || /\s/.test(address)) throw new Error('invalid address');
  const lower = address.toLowerCase();
  if (lower.startsWith('bc1') || lower.startsWith('bcrt1')) throw new Error('refused: mainnet or regtest address');
  if (lower.startsWith(net.bech32Hrp + '1')) {
    if (address !== lower && address !== address.toUpperCase()) throw new Error('invalid address: mixed case');
    const version = bech32.decodeUnsafe(lower, 90)?.words?.[0] ?? bech32m.decodeUnsafe(lower, 90)?.words?.[0];
    const isM = version !== 0;
    const decoded = (isM ? bech32m : bech32).decodeUnsafe(lower, 90);
    if (!decoded || decoded.prefix !== net.bech32Hrp) throw new Error('invalid address: checksum');
    const [v, ...rest] = decoded.words;
    if ((v === 0) !== !isM) throw new Error('invalid address: wrong checksum variant for the witness version');
    const program = bech32.fromWords(rest);
    if (program.length < 2 || program.length > 40 || v > 16) throw new Error('invalid address: program');
    let type;
    if (v === 0 && program.length === 20) type = 'p2wpkh';
    else if (v === 0 && program.length === 32) type = 'p2wsh';
    else if (v === 1 && program.length === 32) type = 'p2tr';
    else throw new Error('invalid address: unsupported witness program');
    const op = v === 0 ? 0x00 : 0x50 + v;
    return { type, program: Uint8Array.from(program), scriptPubKey: concat(Uint8Array.of(op, program.length), Uint8Array.from(program)) };
  }
  let payload;
  try { payload = b58c.decode(address); } catch { throw new Error('invalid address'); }
  if (payload.length !== 21) throw new Error('invalid address');
  const [version, ...body] = payload;
  const hashBytes = Uint8Array.from(body);
  if (version === net.p2pkhVersion) return { type: 'p2pkh', hash: hashBytes, scriptPubKey: concat(Uint8Array.of(0x76, 0xa9, 0x14), hashBytes, Uint8Array.of(0x88, 0xac)) };
  if (version === net.p2shVersion) return { type: 'p2sh', hash: hashBytes, scriptPubKey: concat(Uint8Array.of(0xa9, 0x14), hashBytes, Uint8Array.of(0x87)) };
  throw new Error('refused: not a testnet address version (mainnet addresses are never accepted)');
}

export function validateAddress(networkId, address) {
  getNetwork('btc', networkId);                 // an unknown network is a caller bug and must not read as "invalid address"
  try { decodeAddress(networkId, address); return true; } catch { return false; }
}

export function p2wpkhAddress(networkId, publicKey33) {
  const { net } = getNetwork('btc', networkId);
  if (!(publicKey33 instanceof Uint8Array) || publicKey33.length !== 33 || (publicKey33[0] !== 2 && publicKey33[0] !== 3)) throw new Error('compressed public key required');
  return bech32.encode(net.bech32Hrp, [0, ...bech32.toWords(hash160(publicKey33))]);
}

export function derivationPath(account = 0, change = 0, index = 0) {
  for (const [k, v] of Object.entries({ account, change, index })) if (!Number.isSafeInteger(v) || v < 0 || v >= 2 ** 31) throw new Error(`${k} out of range`);
  if (change > 1) throw new Error('change must be 0 or 1');
  return `m/84'/1'/${account}'/${change}/${index}`;          // coin type 1' = all testnets (SLIP-44)
}

const RBF_SEQUENCE = 0xfffffffd;
const FINAL_SEQUENCE = 0xffffffff;

/** Unsigned PSBT (BIP-174 v0) with witness_utxo per input. inputs: {txid (display hex), vout, valueSats, scriptPubKey hex}. outputs: {address, valueSats}. */
export function buildUnsignedPsbt(networkId, { inputs, outputs, rbf = true, maxFeeSats = MAX_FEE_SATS }) {
  getNetwork('btc', networkId);
  if (!Array.isArray(inputs) || !inputs.length || inputs.length > 50) throw new Error('1-50 inputs required');
  if (!Array.isArray(outputs) || !outputs.length || outputs.length > 50) throw new Error('1-50 outputs required');
  let inSum = 0n, outSum = 0n;
  const txIns = [], maps = [];
  for (const i of inputs) {
    if (!/^[0-9a-f]{64}$/i.test(i.txid)) throw new Error('txid must be 32 bytes of hex');
    if (!Number.isSafeInteger(i.vout) || i.vout < 0) throw new Error('vout');
    uint(i.valueSats, 63, 'input value');
    const spk = hex.toBytes(i.scriptPubKey);
    inSum += i.valueSats;
    txIns.push(concat(hex.toBytes(i.txid).reverse(), leBytes(i.vout, 4), Uint8Array.of(0), leBytes(rbf ? RBF_SEQUENCE : FINAL_SEQUENCE, 4)));
    maps.push({ value: concat(leBytes(i.valueSats, 8), compactSize(spk.length), spk) });
  }
  const txOuts = [];
  for (const o of outputs) {
    uint(o.valueSats, 63, 'output value');
    if (o.valueSats < DUST_SATS) throw new Error(`output below the dust limit (${DUST_SATS} sat)`);
    const { scriptPubKey } = decodeAddress(networkId, o.address);
    outSum += o.valueSats;
    txOuts.push(concat(leBytes(o.valueSats, 8), compactSize(scriptPubKey.length), scriptPubKey));
  }
  if (outSum > inSum) throw new Error('outputs exceed inputs');
  const fee = inSum - outSum;
  const vsize = BigInt(Math.ceil(10.5 + 68 * inputs.length + 31 * outputs.length));          // P2WPKH-in / P2WPKH-out estimate
  const rate = fee / vsize;
  if (fee > maxFeeSats) throw new Error(`fee ${fee} sat exceeds the cap ${maxFeeSats} sat`);
  if (rate < MIN_FEE_RATE) throw new Error(`fee rate ${rate} sat/vB is below the minimum ${MIN_FEE_RATE}`);
  if (rate > MAX_FEE_RATE) throw new Error(`fee rate ${rate} sat/vB is above the maximum ${MAX_FEE_RATE}`);
  const tx = concat(leBytes(2, 4), compactSize(inputs.length), ...txIns, compactSize(outputs.length), ...txOuts, leBytes(0, 4));
  const kv = (key, value) => concat(compactSize(key.length), key, compactSize(value.length), value);
  const parts = [Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff), kv(Uint8Array.of(0x00), tx), Uint8Array.of(0x00)];
  for (const m of maps) parts.push(kv(Uint8Array.of(0x01), m.value), Uint8Array.of(0x00));
  for (let n = 0; n < outputs.length; n++) parts.push(Uint8Array.of(0x00));
  const psbt = concat(...parts);
  return Object.freeze({ psbtBase64: Buffer.from(psbt).toString('base64'), feeSats: fee, vsizeEstimate: vsize, feeRate: rate, rbf, inputSats: inSum, outputSats: outSum, signed: false, broadcast: false });
}
