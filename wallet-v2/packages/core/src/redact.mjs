// [NEW DRAFT] Nothing secret may reach a log, an error message or a serialised object. Redaction is a safety net; the design is that secrets never get here.
import { wordlist } from '@scure/bip39/wordlists/english.js';

const WORDS = new Set(wordlist);
const REDACTED = '[REDACTED]';

export function looksLikeMnemonic(text) {
  const words = String(text).toLowerCase().split(/[^a-z]+/).filter(Boolean);
  for (const size of [24, 21, 18, 15, 12]) {
    for (let i = 0; i + size <= words.length; i++) if (words.slice(i, i + size).every((w) => WORDS.has(w))) return true;
  }
  return false;
}

export function redact(value) {
  let text = typeof value === 'string' ? value : (() => { try { return JSON.stringify(value); } catch { return String(value); } })();
  if (text === undefined) return '';
  text = text.replace(/\b(?:xprv|yprv|zprv|tprv|uprv|vprv)[1-9A-HJ-NP-Za-km-z]{100,112}\b/g, REDACTED);          // extended private keys
  text = text.replace(/\b(?:0x)?[0-9a-fA-F]{64}\b/g, REDACTED);                                                      // raw 32-byte keys and 32-byte hashes alike
  text = text.replace(/\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g, REDACTED);                                             // WIF
  text = text.replace(/\b[1-9A-HJ-NP-Za-km-z]{86,88}\b/g, REDACTED);                                                  // 64-byte Solana secret key in base58
  let joined = text;
  if (looksLikeMnemonic(joined)) {
    joined = joined.replace(/(?:\b[a-z]{3,8}\b[\s,]+){11,23}\b[a-z]{3,8}\b/gi, (run) => (looksLikeMnemonic(run) ? REDACTED : run));
  }
  return joined;
}

// Wrap anything secret: it prints, serialises and inspects as [REDACTED]. The value is reachable only through reveal(), inside the signer package.
const store = new WeakMap();
export class Secret {
  constructor(value) { store.set(this, value); Object.freeze(this); }
  toString() { return REDACTED; }
  toJSON() { return REDACTED; }
  [Symbol.for('nodejs.util.inspect.custom')]() { return REDACTED; }
  static reveal(secret) { if (!store.has(secret)) throw new TypeError('not a Secret'); return store.get(secret); }
}

export class SafeError extends Error {
  constructor(message) { super(redact(message)); this.name = 'SafeError'; }
}

export function zeroize(...buffers) {
  for (const b of buffers) if (b && typeof b.fill === 'function' && !Object.isFrozen(b)) b.fill(0);
}
