// [NEW DRAFT] The UNTRUSTED dApp bridge. It is a pure function from (message, origin) to a reply. It has no reference to the vault or the signer;
// the only thing that leaves it is a validated request object handed to a callback the host supplies.
import { assertBroadcastDisabled, MAINNET_BROADCAST_ENABLED } from './constants.mjs';
import { redact } from './redact.mjs';

const METHODS = Object.freeze({
  'wallet_getChains': { perm: 'read' },
  'wallet_getAddress': { perm: 'read' },
  'wallet_requestIntent': { perm: 'request' },          // asks the HOST to show the decoder UI; never signs
});
const MAX_MESSAGE_BYTES = 32 * 1024;

export function createBridge({ permissions = new Map(), onIntent, isPlainOriginAllowed = (o) => /^https:\/\/[a-z0-9.-]+$/.test(o) } = {}) {
  assertBroadcastDisabled();
  function reply(id, ok, payload) { return Object.freeze({ id: typeof id === 'string' || typeof id === 'number' ? id : null, ok, ...(ok ? { result: payload } : { error: redact(payload) }) }); }
  return Object.freeze({
    /** @param {unknown} message  untrusted   @param {string} origin  supplied by the browser's message event, never by the page body */
    handle(message, origin) {
      try {
        if (typeof origin !== 'string' || !isPlainOriginAllowed(origin)) return reply(null, false, 'origin not allowed');
        if (!message || typeof message !== 'object' || Array.isArray(message) || Object.getPrototypeOf(message) !== Object.prototype) return reply(null, false, 'malformed message');
        if (JSON.stringify(message).length > MAX_MESSAGE_BYTES) return reply(message.id, false, 'message too large');
        const spec = Object.hasOwn(METHODS, message.method) ? METHODS[message.method] : null;
        if (!spec) {
          // Includes every attempt to reach signing, broadcasting or configuration: they are simply not methods.
          return reply(message.id, false, 'unknown or forbidden method');
        }
        const granted = permissions.get(origin);
        if (!granted || !granted.has(spec.perm)) return reply(message.id, false, `origin has no "${spec.perm}" permission`);
        if (message.method === 'wallet_getChains') return reply(message.id, true, { broadcast: MAINNET_BROADCAST_ENABLED, note: 'testnet only; signing disabled' });
        if (message.method === 'wallet_getAddress') return reply(message.id, true, { available: false, note: 'addresses are shown to the user in the wallet UI, not to pages' });
        if (message.method === 'wallet_requestIntent') {
          const p = message.params;
          if (!p || typeof p !== 'object' || typeof p.chain !== 'string' || typeof p.network !== 'string') return reply(message.id, false, 'bad params');
          onIntent?.({ origin, chain: p.chain, network: p.network, request: p.request });          // the host decides what to show; nothing is signed
          return reply(message.id, true, { queued: true, signed: false, broadcast: false });
        }
      } catch (e) { return reply(null, false, 'internal error'); }
      return reply(null, false, 'unreachable');
    },
  });
}
