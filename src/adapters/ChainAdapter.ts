// [REFACTOR] Input is a decoded single native transfer, never a raw transaction.
// Only a mock may reach the device prompt. All outcomes are unsigned.
import { parsePayment, validAddress } from '../security/uriGuard.js';
import type { Asset, Payment } from '../security/uriGuard.js';
import { exact, simulateApproval, snapshot, uint } from '../security/approvalGuard.js';
import { DisabledHardware } from './hardware.js';
import type { Display, HardwareTransport, ReviewResult } from './hardware.js';

// Browser timers only. Keep the review module free of DOM/device capabilities.
declare function setTimeout(callback: () => void, delay: number): number;
declare function clearTimeout(handle: number): void;
const lifetime = 120000;

export type DecodedTransfer = Payment & Readonly<{fee: bigint; kind: 'native'; data: '0x'}>;
export interface ChainAdapter {
  validateAddress(text: unknown): boolean;
  parseQR(text: unknown): Payment;
  simulate(tx: DecodedTransfer, balance: bigint, feeLimit: bigint): Display;
  simulateApproval: typeof simulateApproval;
  review(uri: string, tx: DecodedTransfer, balance: bigint, feeLimit: bigint): Display;
  cancel(): void;
  requestSignature(review: Display, confirmed: boolean): Promise<ReviewResult>;
}

function same(a: Display, rawB: Display): boolean {
  exact(rawB, ['asset','network','recipient','atomic','fee','total']);
  const b = snapshot(rawB); // rejects a Proxy and fixes one set of values for every read below
  return a.asset === b.asset && a.network === b.network && a.recipient === b.recipient
    && a.atomic === b.atomic && a.fee === b.fee && a.total === b.total;
}

export function createAdapter(asset: Asset, device: HardwareTransport = new DisabledHardware(),
                              now: () => number = Date.now): ChainAdapter {
  if (asset !== 'BTC' && asset !== 'XMR' && asset !== 'ETH') throw Error('Unsupported asset');
  let epoch = 0;
  let pending: {display: Display; start: number} | undefined;
  let stopWaiting: (() => void) | undefined;
  let timer: number | undefined;
  function clear() {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
    pending = undefined;
    stopWaiting = undefined;
  }
  function cancel() {
    const stop = stopWaiting;
    ++epoch;
    clear();
    stop?.();
  }
  function simulate(rawTx: DecodedTransfer, balance: bigint, feeLimit: bigint): Display {
    exact(rawTx, ['asset','network','recipient','atomic','fee','kind','data']);
    const tx = snapshot(rawTx);
    const unitBits = asset === 'ETH' ? 256 : 64;
    uint(tx.atomic, unitBits);
    uint(tx.fee, unitBits);
    uint(balance, unitBits);
    uint(feeLimit, unitBits);
    const network = {BTC:'bitcoin-mainnet',XMR:'monero-mainnet',ETH:'eip155:1'}[asset];
    if (tx.asset !== asset || tx.network !== network || tx.kind !== 'native' || tx.data !== '0x'
        || !validAddress(asset, tx.recipient) || tx.atomic === 0n || tx.fee > feeLimit
        || (asset === 'BTC' && balance > 2100000000000000n)
        || tx.atomic + tx.fee > balance) throw Error('Unsupported transfer, fee or balance');
    return Object.freeze({asset, network:tx.network, recipient:tx.recipient, atomic:tx.atomic,
      fee:tx.fee, total:tx.atomic + tx.fee});
  }
  function fresh(start: number): boolean {
    const time = now();
    return Number.isSafeInteger(time) && time >= start && time - start < lifetime;
  }
  return Object.freeze({
    validateAddress: (text: unknown) => validAddress(asset, text),
    parseQR: (text: unknown) => parsePayment(text, asset),
    simulate,
    simulateApproval: (grant, policy) => {
      if (asset !== 'ETH') throw Error('Wrong adapter');
      return simulateApproval(grant, policy);
    },
    cancel,
    review(uri, tx, balance, feeLimit) {
      const busy = !!stopWaiting;
      cancel();
      if (busy) throw Error('Review already active');
      const parsed = parsePayment(uri, asset);
      const display = simulate(tx, balance, feeLimit);
      if (parsed.recipient !== display.recipient || parsed.atomic !== display.atomic) throw Error('Payment mismatch');
      const start = now();
      if (!Number.isSafeInteger(start) || start < 0) throw Error('Clock unavailable');
      const token = epoch;
      // One deadline covers both review and the subsequent device wait.
      timer = setTimeout(() => { if (token === epoch) cancel(); }, lifetime);
      pending = {display, start};
      return display;
    },
    async requestSignature(review, confirmed): Promise<ReviewResult> {
      const request = pending;
      pending = undefined;
      if (!request) throw Error('Missing review');
      const version = epoch;
      try {
        if (request.display !== review || confirmed !== true || !fresh(request.start))
          throw Error('Stale or unconfirmed review');
        if (device.mode !== 'fixture' || device.clearSign !== true) throw Error('Hardware unavailable or blind signing');
        const stopped = new Promise<never>((_, reject) => {
          stopWaiting = () => reject(Error('Review ended'));
        });
        const response = await Promise.race([stopped, device.requestClearSign(review)]);
        exact(response, ['decision','displayed']);
        const reply = snapshot(response); // a device reply is untrusted input: one snapshot, no Proxy
        if (reply.decision !== 'confirm' || !same(request.display, reply.displayed)
            || version !== epoch || !fresh(request.start)) throw Error('Cancelled or device mismatch');
        return Object.freeze({status:'simulation-only', signed:false});
      } finally {
        // A late callback must never clear a newer review.
        if (version === epoch) clear();
      }
    }
  } satisfies ChainAdapter);
}
