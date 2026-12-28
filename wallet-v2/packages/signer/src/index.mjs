// [NEW DRAFT] The signer holds key material in memory and is the ONLY package allowed to reveal a Secret. It imports nothing from the bridge.
// SIGNING_ENABLED is false in this build, so sign() always refuses. Address derivation (public data) works so the UI can show receive addresses.
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { Secret, zeroize } from '../../core/src/redact.mjs';
import { MAINNET_BROADCAST_ENABLED, SIGNING_ENABLED, assertBroadcastDisabled } from '../../core/src/constants.mjs';
import { decodeIntent } from '../../core/src/intent.mjs';
import * as btc from '../../core/src/adapters/btc.mjs';
import * as evm from '../../core/src/adapters/evm.mjs';
import * as sol from '../../core/src/adapters/sol.mjs';

// Re-declared lock: the signer does not trust core's export alone. Both must be false for the module to load at all.
export const SIGNER_MAINNET_BROADCAST_ENABLED = false;
if (MAINNET_BROADCAST_ENABLED !== false || SIGNER_MAINNET_BROADCAST_ENABLED !== false || SIGNING_ENABLED !== false) throw new Error('signer lock violated');

export class SignerError extends Error { constructor(m) { super(m); this.name = 'SignerError'; } }

export function createSigner({ vault, recordId = 'mnemonic' } = {}) {
  assertBroadcastDisabled();
  let seed = null;
  const need = () => { if (!seed) throw new SignerError('signer is locked'); return seed; };
  return Object.freeze({
    get unlocked() { return seed !== null; },
    async unlock() {
      const phrase = Secret.reveal(await vault.get(recordId));
      if (!validateMnemonic(phrase, wordlist)) throw new SignerError('stored phrase is invalid');
      seed = mnemonicToSeedSync(phrase);
    },
    lock() { if (seed) zeroize(seed); seed = null; },
    address(chain, network, index = 0) {
      const root = HDKey.fromMasterSeed(need());
      if (chain === 'btc') return btc.p2wpkhAddress(network, root.derive(btc.derivationPath(0, 0, index)).publicKey);
      if (chain === 'evm') {
        const k = root.derive(`m/44'/60'/0'/0/${index}`);
        return evm.toChecksumAddress('0x' + Buffer.from(keccakAddress(k.publicKey)).toString('hex'));
      }
      if (chain === 'sol') return sol.deriveEd25519(need(), `m/44'/501'/${index}'/0'`).address;
      throw new SignerError(`${chain}: no key derivation in this build`);
    },
    /** Takes a DECODED INTENT produced by core, never raw bytes from a page. Always refuses: signing is disabled. */
    async sign(intent) {
      need();
      if (!intent || intent.signable !== false || !Array.isArray(intent.risks)) throw new SignerError('a decoded intent is required');
      throw new SignerError('signing is disabled in this build');
    },
    async broadcast() { throw new SignerError('broadcast is disabled in this build'); },
    decode: decodeIntent,
  });
}

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
function keccakAddress(compressedPub) { return keccak_256(secp256k1.Point.fromBytes(compressedPub).toBytes(false).slice(1)).slice(-20); }
