// [NEW DRAFT] Encrypted vault: Argon2id (noble, pure JS) -> AES-256-GCM (WebCrypto), random 96-bit nonce per record, record id + vault id bound as AAD.
// Nothing here ever writes plaintext anywhere. The caller persists only the object returned by seal()/toJSON().
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { Secret, zeroize } from './redact.mjs';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder(), dec = new TextDecoder();
export const KDF_FLOOR = Object.freeze({ m: 19456, t: 2, p: 1 });          // OWASP minimum for Argon2id (19 MiB, 2 iterations); the default is higher
export const KDF_DEFAULT = Object.freeze({ m: 65536, t: 3, p: 1 });
export const MAX_RECORDS = 64, MAX_RECORD_BYTES = 16 * 1024;

const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => { if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new VaultError('malformed vault'); return new Uint8Array(Buffer.from(s, 'base64')); };

export class VaultError extends Error { constructor(m) { super(m); this.name = 'VaultError'; } }
const WRONG = 'wrong password or corrupted vault';           // one message on purpose: no oracle between "bad password" and "tampered"

async function deriveKey(password, salt, kdf) {
  const pw = enc.encode(password.normalize('NFKC'));
  try {
    const raw = await argon2idAsync(pw, salt, { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
    try { return await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); } finally { zeroize(raw); }
  } finally { zeroize(pw); }
}
function checkKdf(kdf) {
  if (!kdf || kdf.name !== 'argon2id' || !Number.isInteger(kdf.m) || !Number.isInteger(kdf.t) || !Number.isInteger(kdf.p)) throw new VaultError('malformed vault');
  if (kdf.m < KDF_FLOOR.m || kdf.t < KDF_FLOOR.t || kdf.p < KDF_FLOOR.p) throw new VaultError('KDF parameters below the minimum floor; refused');
  if (kdf.m > 1048576 || kdf.t > 20 || kdf.p > 16) throw new VaultError('KDF parameters unreasonably large; refused');
}
const aad = (vaultId, recordId) => enc.encode(`foxedge-vault/1|${vaultId}|${recordId}`);

export async function createVault(password, { kdf = KDF_DEFAULT } = {}) {
  if (typeof password !== 'string' || password.length < 12) throw new VaultError('password must be at least 12 characters');
  const params = { name: 'argon2id', m: kdf.m, t: kdf.t, p: kdf.p };
  checkKdf(params);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const vaultId = b64(crypto.getRandomValues(new Uint8Array(9)));
  return new Vault({ v: 1, id: vaultId, kdf: params, salt: b64(salt), records: {} }, await deriveKey(password, salt, params));
}

export async function openVault(serialised, password) {
  let doc;
  try { doc = typeof serialised === 'string' ? JSON.parse(serialised) : serialised; } catch { throw new VaultError('malformed vault'); }
  const plain = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
  if (!plain(doc) || doc.v !== 1 || typeof doc.id !== 'string' || !plain(doc.records) || (doc.canary !== undefined && !plain(doc.canary))) throw new VaultError('malformed vault');
  checkKdf(doc.kdf);
  const salt = unb64(doc.salt);
  if (salt.length !== 16) throw new VaultError('malformed vault');
  return Vault.open(structuredClone(doc), await deriveKey(String(password ?? ''), salt, doc.kdf));
}

export class Vault {
  #doc; #key; #locked = false; #timer = null; #idleMs = 0; #onLock = null;
  constructor(doc, key) { this.#doc = doc; this.#key = key; }

  async #encryptRecord(recordId, bytes) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad(this.#doc.id, recordId) }, this.#key, bytes));
    return { nonce: b64(nonce), ct: b64(ct) };
  }
  async #decryptRecord(recordId, rec) {
    if (this.#locked) throw new VaultError('vault is locked');
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.nonce), additionalData: aad(this.#doc.id, recordId) }, this.#key, unb64(rec.ct)));
    } catch { throw new VaultError(WRONG); }
  }

  /** Value is stored as UTF-8. Pass strings only; the return of get() is a Secret wrapper so it cannot be logged by accident. */
  async put(recordId, value) {
    this.#assertOpen();
    if (!/^[a-z0-9._-]{1,48}$/.test(recordId) || recordId === '__canary__') throw new VaultError('bad record id');
    if (typeof value !== 'string') throw new VaultError('value must be a string');
    const bytes = enc.encode(value);
    if (bytes.length > MAX_RECORD_BYTES) throw new VaultError('record too large');
    if (!(recordId in this.#doc.records) && Object.keys(this.#doc.records).length >= MAX_RECORDS) throw new VaultError('too many records');
    if (!this.#doc.canary) this.#doc.canary = await this.#encryptRecord('__canary__', enc.encode('foxedge'));
    this.#doc.records[recordId] = await this.#encryptRecord(recordId, bytes);
    zeroize(bytes);
    this.#touch();
  }
  async get(recordId) {
    this.#assertOpen();
    const rec = this.#doc.records[recordId];
    if (!rec) throw new VaultError('no such record');
    const bytes = await this.#decryptRecord(recordId, rec);
    try { this.#touch(); return new Secret(dec.decode(bytes)); } finally { zeroize(bytes); }
  }
  static async open(doc, key) {
    const vault = new Vault(doc, key);
    await vault.#verify();            // prove the password now rather than on first read
    return vault;
  }
  async #verify() {
    if (!this.#doc.canary) { if (Object.keys(this.#doc.records).length) throw new VaultError(WRONG); return; }
    await this.#decryptRecord('__canary__', this.#doc.canary);
  }
  ids() { return Object.keys(this.#doc.records); }
  toJSON() { return structuredClone(this.#doc); }                 // ciphertext only
  get locked() { return this.#locked; }

  /** Idle auto-lock. `setTimer`/`clearTimer` are injectable so tests need no real waiting. */
  enableIdleLock(ms, { setTimer = setTimeout, clearTimer = clearTimeout, onLock } = {}) {
    if (!Number.isInteger(ms) || ms < 1000 || ms > 3_600_000) throw new VaultError('idle timeout must be 1 s .. 1 h');
    this.#idleMs = ms; this.#onLock = onLock ?? null; this._set = setTimer; this._clear = clearTimer; this.#touch();
  }
  #touch() {
    if (!this.#idleMs) return;
    if (this.#timer !== null) this._clear(this.#timer);
    this.#timer = this._set(() => this.lock(), this.#idleMs);
    this.#timer?.unref?.();
  }
  #assertOpen() { if (this.#locked) throw new VaultError('vault is locked'); }
  lock() {
    this.#locked = true; this.#key = null;
    if (this.#timer !== null) { this._clear?.(this.#timer); this.#timer = null; }
    this.#onLock?.();
  }
}
