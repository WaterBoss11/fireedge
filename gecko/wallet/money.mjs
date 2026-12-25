const digits = new Map([['XMR',12],['BTC',8],['ETH',18],['DOGE',8],['LTC',8]]);
export function units(chain, value) {
  const places = digits.get(chain);
  if (!places || typeof value !== 'string' || value.length > 25 ||
      /[^0-9.]/.test(value) || !/^(0|[1-9][0-9]*)(\.[0-9]+)?$/.test(value)) return null;
  const [integer, fraction=''] = value.split('.');
  if (fraction.length > places) return null;
  const amount = BigInt(integer + fraction.padEnd(places,'0'));
  return amount > 0n ? amount : null;
}
export function format(chain, amount) {
  const places = digits.get(chain);
  const raw = String(amount).padStart(places+1,'0');
  return raw.slice(0,-places) + ('.'+raw.slice(-places)).replace(/0+$/,'').replace(/\.$/,'');
}
export const currencies = Object.freeze([...digits.keys()]);
