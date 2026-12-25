// [NEW DRAFT] No device implementation is trusted in this build.
import type { Payment } from '../security/uriGuard.js';

export type Display = Payment & Readonly<{fee: bigint; total: bigint}>;
export type ReviewResult = Readonly<{status: 'simulation-only'; signed: false}>;
export interface HardwareTransport {
  readonly mode: 'unavailable' | 'fixture';
  readonly clearSign: boolean;
  // Future device integration must independently decode the exact unsigned bytes.
  // Never substitute a web prompt, software key, raw hash or arbitrary message.
  requestClearSign(review: Display): Promise<Readonly<{decision: 'confirm' | 'reject'; displayed: Display}>>;
}

export class DisabledHardware implements HardwareTransport {
  readonly mode = 'unavailable';
  readonly clearSign = false;
  async requestClearSign(_review: Display): Promise<never> {
    throw Error('No reviewed hardware backend');
  }
}
