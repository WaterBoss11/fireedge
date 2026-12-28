// [NEW DRAFT] Hard locks. These are module-level constants, not settings: nothing read from a message, a file or storage can change them.
// There is no code path in this build that signs or broadcasts. The locks exist so that adding one later is a visible, reviewed change.
export const MAINNET_BROADCAST_ENABLED = false;
export const BROADCAST_ENABLED = false;      // testnet broadcast is off too in this foundation build
export const SIGNING_ENABLED = false;
export const BADGES = Object.freeze(['TESTNET ONLY', 'BROADCAST DISABLED', 'SIMULATED']);

export function assertBroadcastDisabled(config) {
  // A caller (or an attacker's message) may pass anything; only the constants above count.
  if (MAINNET_BROADCAST_ENABLED !== false || BROADCAST_ENABLED !== false || SIGNING_ENABLED !== false) throw new Error('wallet lock violated');
  if (config && typeof config === 'object') {
    for (const key of ['mainnetBroadcast', 'MAINNET_BROADCAST_ENABLED', 'broadcast', 'signing', 'enableSigning']) {
      if (Object.hasOwn(config, key) && config[key] !== false) throw new Error(`refused: ${key} cannot be enabled`);
    }
  }
  return true;
}
