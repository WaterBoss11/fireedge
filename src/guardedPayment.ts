// [NEW DRAFT] Second validation at the QR boundary of the review-only XPI.
import { paymentReview as original } from './payment-original.mjs';
import { createAdapter } from './adapters/ChainAdapter.js';

export function paymentReview(...options: Parameters<typeof original>) {
  const draft = original(...options);
  return Object.freeze({
    discard: draft.discard,
    review: draft.review,
    reveal(asset: string, address: string, amount: string) {
      const uri = draft.reveal(asset, address, amount);
      if (!uri || (asset !== 'BTC' && asset !== 'XMR')) return null;
      try {
        const parsed = createAdapter(asset).parseQR(uri);
        const [whole, fraction = ''] = amount.split('.');
        if (!whole || fraction.length > (asset === 'BTC' ? 8 : 12)) return null;
        const expected = BigInt(whole + fraction.padEnd(asset === 'BTC' ? 8 : 12, '0'));
        return parsed.recipient === address && parsed.atomic === expected ? uri : null;
      } catch { return null; }
    }
  });
}
