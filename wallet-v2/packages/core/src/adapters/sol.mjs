// [NEW DRAFT] Solana Devnet. Ed25519 address validation, SLIP-0010 derivation, legacy-message parsing for the intent decoder, blockhash-expiry guard.
import { base58 } from '@scure/base';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { getNetwork } from '../chains.mjs';
import { hex } from './util.mjs';

export const SYSTEM_PROGRAM = '11111111111111111111111111111111';
export const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const BLOCKHASH_MAX_AGE_SLOTS = 150;        // a blockhash is valid for ~150 slots (~60-90 s)

/** A valid address is 32 bytes of base58. On-curve is NOT required (PDAs are legitimate recipients), so it is reported, not enforced. */
export function validateAddress(address) {
  if (typeof address !== 'string' || address.length < 32 || address.length > 44) return false;
  try { return base58.decode(address).length === 32; } catch { return false; }
}
export function isOnCurve(address) {
  try { ed25519.Point.fromBytes(base58.decode(address)); return true; } catch { return false; }
}

/** SLIP-0010 ed25519: hardened indices only. */
export function deriveEd25519(seed, path = "m/44'/501'/0'/0'") {
  if (!/^m(\/\d+')+$/.test(path)) throw new Error('ed25519 derivation allows hardened indices only');
  let I = hmac(sha512, new TextEncoder().encode('ed25519 seed'), seed);
  let key = I.slice(0, 32), chain = I.slice(32);
  for (const part of path.split('/').slice(1)) {
    const index = (parseInt(part, 10) | 0x80000000) >>> 0;
    const data = new Uint8Array(37);
    data.set(key, 1);
    new DataView(data.buffer).setUint32(33, index, false);
    I = hmac(sha512, chain, data);
    key = I.slice(0, 32); chain = I.slice(32);
  }
  return { secretKey: key, publicKey: ed25519.getPublicKey(key), address: base58.encode(ed25519.getPublicKey(key)) };
}

function shortvec(bytes, at) {
  let len = 0, shift = 0, i = at;
  for (;;) {
    if (i >= bytes.length) throw new Error('truncated message');
    const b = bytes[i++];
    len |= (b & 0x7f) << shift;
    if (!(b & 0x80)) break;
    shift += 7;
    if (shift > 14) throw new Error('bad length');
  }
  return [len, i];
}
const u64 = (b, o) => new DataView(b.buffer, b.byteOffset).getBigUint64(o, true);

/**
 * Parse a LEGACY message (no 0x80 version prefix). Versioned messages are refused: the decoder must not "see through" what it cannot parse.
 * Recognises System transfers and SPL Token transfer / transferChecked / approve. Everything else is reported as an unknown instruction.
 */
export function parseLegacyMessage(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 35 || bytes.length > 1232) throw new Error('message size outside 35..1232 bytes');
  if (bytes[0] & 0x80) throw new Error('versioned messages are not supported by this decoder; refused');
  const [required, readonlySigned, readonlyUnsigned] = [bytes[0], bytes[1], bytes[2]];
  if (required < 1 || readonlySigned >= required) throw new Error('bad header');
  let [nKeys, i] = shortvec(bytes, 3);
  if (nKeys < 1 || nKeys > 64 || i + nKeys * 32 + 32 > bytes.length) throw new Error('bad account list');
  const keys = [];
  for (let k = 0; k < nKeys; k++) { keys.push(base58.encode(bytes.slice(i, i + 32))); i += 32; }
  if (required + readonlyUnsigned > nKeys) throw new Error('bad header');
  const blockhash = base58.encode(bytes.slice(i, i + 32)); i += 32;
  let nIx; [nIx, i] = shortvec(bytes, i);
  if (nIx > 32) throw new Error('too many instructions');
  const instructions = [];
  for (let n = 0; n < nIx; n++) {
    const program = bytes[i++];
    let nAcc; [nAcc, i] = shortvec(bytes, i);
    const accounts = Array.from(bytes.slice(i, i + nAcc)); i += nAcc;
    let nData; [nData, i] = shortvec(bytes, i);
    const data = bytes.slice(i, i + nData); i += nData;
    if (i > bytes.length || program >= nKeys || accounts.some((a) => a >= nKeys)) throw new Error('instruction out of range');
    instructions.push(decodeInstruction(keys[program], accounts.map((a) => keys[a]), data));
  }
  if (i !== bytes.length) throw new Error('trailing bytes after the last instruction');
  return Object.freeze({ feePayer: keys[0], recentBlockhash: blockhash, instructions: Object.freeze(instructions), signed: false });
}

function decodeInstruction(program, accounts, data) {
  if (program === SYSTEM_PROGRAM && data.length === 12 && new DataView(data.buffer, data.byteOffset).getUint32(0, true) === 2 && accounts.length === 2) {
    return { kind: 'sol-transfer', from: accounts[0], to: accounts[1], lamports: u64(data, 4) };
  }
  if (program === TOKEN_PROGRAM && data[0] === 3 && data.length === 9 && accounts.length >= 3) {
    return { kind: 'spl-transfer', source: accounts[0], destination: accounts[1], authority: accounts[2], amount: u64(data, 1) };
  }
  if (program === TOKEN_PROGRAM && data[0] === 12 && data.length === 10 && accounts.length >= 4) {
    return { kind: 'spl-transfer-checked', source: accounts[0], mint: accounts[1], destination: accounts[2], authority: accounts[3], amount: u64(data, 1), decimals: data[9] };
  }
  if (program === TOKEN_PROGRAM && data[0] === 4 && data.length === 9 && accounts.length >= 3) {
    return { kind: 'spl-approve', source: accounts[0], delegate: accounts[1], owner: accounts[2], amount: u64(data, 1) };
  }
  if (program === TOKEN_PROGRAM && (data[0] === 6 || data[0] === 8 || data[0] === 9)) {
    return { kind: 'spl-dangerous', op: { 6: 'set-authority', 8: 'burn', 9: 'close-account' }[data[0]], program };
  }
  return { kind: 'unknown-instruction', program, dataBytes: data.length };
}

/** Blockhash freshness: the caller supplies the slot the blockhash was fetched at and the current slot. No network here. */
export function blockhashFresh(fetchedAtSlot, currentSlot, maxAge = BLOCKHASH_MAX_AGE_SLOTS) {
  if (!Number.isSafeInteger(fetchedAtSlot) || !Number.isSafeInteger(currentSlot) || currentSlot < fetchedAtSlot) return false;
  return currentSlot - fetchedAtSlot < maxAge;
}

export function requireDevnet(networkId) { return getNetwork('sol', networkId); }
export { hex };
