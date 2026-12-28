// [NEW DRAFT] Small shared helpers: hex, integer parsing, unit formatting. No chain logic here.
export const hex = {
  toBytes(text) {
    if (typeof text !== 'string' || text.length % 2 || /[^0-9a-fA-F]/.test(text)) throw new Error('invalid hex');
    const out = new Uint8Array(text.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
    return out;
  },
  fromBytes(bytes) { return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''); },
};

export function uint(value, bits, label = 'value') {
  if (typeof value !== 'bigint' || value < 0n || value >= (1n << BigInt(bits))) throw new Error(`${label} must be an unsigned ${bits}-bit integer (bigint)`);
  return value;
}

export function formatUnits(atomic, decimals) {
  const negative = atomic < 0n;
  const digits = (negative ? -atomic : atomic).toString().padStart(decimals + 1, '0');
  const whole = digits.slice(0, digits.length - decimals);
  const fraction = digits.slice(digits.length - decimals).replace(/0+$/, '');
  return (negative ? '-' : '') + whole + (fraction ? '.' + fraction : '');
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export function leBytes(value, size) {
  let v = BigInt(value);
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v !== 0n) throw new Error('integer too large');
  return out;
}

export function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return concat(Uint8Array.of(0xfd), leBytes(n, 2));
  return concat(Uint8Array.of(0xfe), leBytes(n, 4));
}
