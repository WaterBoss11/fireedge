// One local request, no keys, callbacks, labels or payee names.
// Amounts use atomic units until the final URI serialization.
import {units,format} from './money.mjs';

const specs = new Map([
  ['XMR', {scheme:'monero', parameter:'tx_amount', max:(1n<<64n)-1n}],
  ['BTC', {scheme:'bitcoin', parameter:'amount', max:21000000n*100000000n}],
]);

export function paymentReview(validate, now = Date.now) {
  let pending;
  const discard = () => { pending = undefined; };
  function parse(network, address, raw) {
    const spec = specs.get(network);
    const atomic = units(network, raw);
    if (!spec || !atomic || atomic > spec.max || typeof address !== 'string' ||
        !address || address.length > 106 || /[^A-Za-z0-9]/.test(address)) return null;
    const kind = validate(network, address);
    if (!kind) return null;
    return Object.freeze({network, address, amount:format(network,atomic), kind});
  }
  return {
    discard,
    review(network,address,raw) {
      discard();
      const quote = parse(network,address,raw);
      if (quote) pending = {quote, raw, start:now()};
      return quote;
    },
    reveal(network,address,raw) {
      const saved = pending;
      discard();
      if (!saved) return null;
      const elapsed = now()-saved.start;
      if (!Number.isFinite(elapsed) || elapsed < 0 || elapsed >= 120000 ||
          saved.quote.network !== network || saved.quote.address !== address ||
          saved.raw !== raw) return null;
      const quote = parse(network,address,raw);
      if (!quote || quote.amount !== saved.quote.amount || quote.kind !== saved.quote.kind) return null;
      const spec = specs.get(network);
      return spec.scheme+':'+address+'?'+spec.parameter+'='+quote.amount;
    }
  };
}
