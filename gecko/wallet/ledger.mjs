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
export function simulation(validate) {
  const balances = new Map([...digits.keys()].map(c=>[c,units(c,'10')]));
  let draft;
  return {
    balance: c=>format(c,balances.get(c)),
    cancel() { draft = null; },
    review(c,address,value) {
      draft = null;
      const amount = units(c,value);
      if (!amount || amount > balances.get(c) || !validate(c,address)) return false;
      draft = {c,address,value,amount};
      return true;
    },
    confirm(c,address,value) {
      const saved = draft;
      draft = null;
      if (!saved || saved.c !== c || saved.address !== address || saved.value !== value ||
          !validate(c,address) || saved.amount > balances.get(c)) return false;
      balances.set(c, balances.get(c)-saved.amount);
      return true;
    }
  };
}
