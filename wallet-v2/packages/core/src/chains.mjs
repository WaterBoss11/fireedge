// [NEW DRAFT] The honest chain registry. Mainnets are not registered; a request for one is refused here, before any adapter runs.
import { readFileSync } from 'node:fs';
import { assertBroadcastDisabled } from './constants.mjs';

const doc = JSON.parse(readFileSync(new URL('../../../chains.json', import.meta.url), 'utf8'));
assertBroadcastDisabled();
export const CHAINS = Object.freeze(doc.chains.map((c) => Object.freeze({ ...c })));

export function getChain(id) {
  const chain = CHAINS.find((c) => c.id === id);
  if (!chain) throw new Error(`unknown chain ${JSON.stringify(String(id)).slice(0, 40)}`);
  return chain;
}

export function getNetwork(chainId, networkId) {
  const chain = getChain(chainId);
  if (chain.tier !== 1) throw new Error(`${chain.name} is PLANNED: no network is available`);
  const net = chain.networks.find((n) => n.id === networkId);
  if (!net) throw new Error(`${chain.name}: network ${JSON.stringify(String(networkId)).slice(0, 40)} is not registered (mainnets are never registered)`);
  if (net.testnet !== true) throw new Error('refused: mainnet');
  return { chain, net };
}

export function plannedChains() { return CHAINS.filter((c) => c.tier === 2); }
export function tierOne() { return CHAINS.filter((c) => c.tier === 1); }
