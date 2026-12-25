// [NEW DRAFT] Test-only adapter. No keys, browser APIs, device I/O or signatures.
import {createAdapter} from '../../dist/wallet/adapters/ChainAdapter.js';
export function mockAdapter(asset, overrides = {}) {
  const calls = [];
  const clock = {time: 5_000};
  const device = {
    mode: 'fixture', clearSign: true,
    async requestClearSign(displayed) {
      calls.push(displayed);
      return {decision:'confirm', displayed};
    }, ...overrides
  };
  return {adapter:createAdapter(asset, device, () => clock.time), clock, calls};
}
