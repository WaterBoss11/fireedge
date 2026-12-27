// [NEW DRAFT] Wallet bridge tests. Synthetic fixtures only: every address and secret below is generated here from fixed
// strings (no real wallet, no real key). Encoders in this file are independent of tools/wallet_bridge.js (node:crypto SHA-256,
// own base58/bech32/Monero-base58); the only shared piece is Keccak-256, which is checked against published known answers and
// against Node's SHA3-256 through the same permutation.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const root = path.join(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(root, 'tools', f), 'utf8');
const ctx = vm.createContext({});
vm.runInContext(read('wallet_bridge.js'), ctx);
const W = ctx.WalletBridge;
const I = W._internals;
const j = (x) => JSON.parse(JSON.stringify(x));               // vm-realm results -> plain objects
const validate = (a) => j(W.validateAddress(a));
const build = (o) => j(W.buildHandoff(o));

/* ---- independent encoders ---- */
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const seed = (name, n) => { let out = Buffer.alloc(0), i = 0; while (out.length < n) out = Buffer.concat([out, sha(`${name}:${i++}`)]); return out.subarray(0, n); };
const ALPHA = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58(buf) {
  let n = BigInt('0x' + (buf.toString('hex') || '0')), s = '';
  while (n > 0n) { s = ALPHA[Number(n % 58n)] + s; n /= 58n; }
  for (const b of buf) { if (b === 0) s = '1' + s; else break; }
  return s;
}
const b58check = (payload) => b58(Buffer.concat([payload, sha(sha(payload)).subarray(0, 4)]));
const CH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech(hrp, version, program, m) {
  const polymod = (v) => { let c = 1; for (const x of v) { const t = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((t >>> i) & 1) c ^= g; }); } return c >>> 0; };
  let acc = 0, bits = 0; const d = [version];
  for (const b of program) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; d.push((acc >> bits) & 31); } acc &= (1 << bits) - 1; }
  if (bits) d.push((acc << (5 - bits)) & 31);
  const h = [...hrp].map((c) => c.charCodeAt(0));
  const mod = polymod([...h.map((x) => x >> 5), 0, ...h.map((x) => x & 31), ...d, 0, 0, 0, 0, 0, 0]) ^ (m === 'bech32m' ? 0x2bc830a3 : 1);
  return hrp + '1' + [...d, ...[0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31)].map((x) => CH[x]).join('');
}
const BLOCK = [0, 2, 3, 5, 6, 7, 9, 10, 11];
function xmr58(buf) {
  let out = '';
  for (let i = 0; i < buf.length; i += 8) {
    const chunk = buf.subarray(i, i + 8);
    let n = BigInt('0x' + chunk.toString('hex')), s = '';
    for (let k = 0; k < BLOCK[chunk.length]; k++) { s = ALPHA[Number(n % 58n)] + s; n /= 58n; }
    out += s;
  }
  return out;
}
const xmrAddr = (netbyte, extra = 64, tag = 'x') => {
  const body = Buffer.concat([Buffer.from([netbyte]), seed('xmr' + tag, extra)]);
  return xmr58(Buffer.concat([body, Buffer.from(I.keccak256(body)).subarray(0, 4)]));
};

/* ---- synthetic fixtures ---- */
const SOL = b58(seed('sol-1', 32));
const BTC1 = b58check(Buffer.concat([Buffer.from([0x00]), seed('btc-p2pkh', 20)]));
const BTC3 = b58check(Buffer.concat([Buffer.from([0x05]), seed('btc-p2sh', 20)]));
const BC_WPKH = bech('bc', 0, seed('btc-wpkh', 20), 'bech32');
const BC_WSH = bech('bc', 0, seed('btc-wsh', 32), 'bech32');
const BC_TR = bech('bc', 1, seed('btc-tr', 32), 'bech32m');
const ETH_RAW = '0x' + seed('eth', 20).toString('hex');
const ETH_SPEC = ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
  '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb'];   // EIP-55 specification vectors
const XMR = xmrAddr(18), XMR_SUB = xmrAddr(42, 64, 's'), XMR_INT = xmrAddr(19, 72, 'i');
const SECRETS = {
  mnemonic12: 'ocean lumber seven pilot garden anchor velvet quiz tower mirror candle dwarf',
  mnemonic15: 'ocean lumber seven pilot garden anchor velvet quiz tower mirror candle dwarf badge cloud trim',
  mnemonic18: 'ocean lumber seven pilot garden anchor velvet quiz tower mirror candle dwarf badge cloud trim ankle pear rural',
  mnemonic24: 'ocean lumber seven pilot garden anchor velvet quiz tower mirror candle dwarf badge cloud trim ankle pear rural oven sketch truly urge vague winter',
  mnemonicNumbered: '1. ocean 2. lumber 3. seven 4. pilot 5. garden 6. anchor 7. velvet 8. quiz 9. tower 10. mirror 11. candle 12. dwarf',
  mnemonicMultiline: 'ocean lumber seven pilot\ngarden anchor velvet quiz\ntower mirror candle dwarf',
  mnemonicCommas: 'Ocean, Lumber, Seven, Pilot, Garden, Anchor, Velvet, Quiz, Tower, Mirror, Candle, Dwarf',
  mnemonicUpper: 'OCEAN LUMBER SEVEN PILOT GARDEN ANCHOR VELVET QUIZ TOWER MIRROR CANDLE DWARF',
  moneroSeed25: 'ocean lumber seven pilot garden anchor velvet quiz tower mirror candle dwarf badge cloud trim ankle pear rural oven sketch truly urge vague winter ocean',
  wifUncompressed: b58check(Buffer.concat([Buffer.from([0x80]), seed('wif', 32)])),
  wifCompressed: b58check(Buffer.concat([Buffer.from([0x80]), seed('wif', 32), Buffer.from([1])])),
  wifBadChecksum: b58check(Buffer.concat([Buffer.from([0x80]), seed('wif', 32), Buffer.from([1])])).slice(0, -1) + '2',
  hex64: seed('hexkey', 32).toString('hex'),
  hex64Prefixed: '0x' + seed('hexkey', 32).toString('hex'),
  hex64Upper: seed('hexkey', 32).toString('hex').toUpperCase(),
  hex128: seed('hexkey', 64).toString('hex'),
  moneroSpendKey: seed('xmr-spend', 32).toString('hex'),
  solanaKeypairBase58: b58(seed('sol-keypair', 64)),
  solanaKeypairJson: '[' + [...seed('sol-keypair', 64)].join(',') + ']',
  extendedPrivate: 'xprv' + b58(seed('xprv', 78)).padEnd(107, 'A').slice(0, 107),
  keystore: '{"version":3,"crypto":{"cipher":"aes-128-ctr","ciphertext":"' + seed('ks', 32).toString('hex') + '","kdf":"scrypt"}}',
  labelled: 'my private key is below please import it ' + seed('lab', 6).toString('hex'),
};

test('hash primitives: known answers, and agreement with Node on boundaries', () => {
  const h = (b) => I.toHex(b);
  assert.equal(h(I.keccak256(new Uint8Array(0))), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(h(I.keccak256(I.ascii('abc'))), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  assert.equal(h(I.sha256(I.ascii('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 135, 136, 137, 271, 272, 273, 500]) {
    const d = crypto.randomBytes(n);
    assert.equal(h(I.sha256(d)), crypto.createHash('sha256').update(d).digest('hex'), 'sha256 ' + n);
    assert.equal(h(I.sponge256(d, 0x06)), crypto.createHash('sha3-256').update(d).digest('hex'), 'permutation ' + n);   // same sponge, SHA-3 padding
  }
});

test('valid addresses: every supported kind is recognised on the right chain, unchanged or normalised', () => {
  const cases = [
    [SOL, 'solana', 'solana-address'], [BTC1, 'bitcoin', 'p2pkh'], [BTC3, 'bitcoin', 'p2sh'], [BC_WPKH, 'bitcoin', 'p2wpkh'],
    [BC_WSH, 'bitcoin', 'p2wsh'], [BC_TR, 'bitcoin', 'p2tr'], [XMR, 'monero', 'standard-address'], [XMR_SUB, 'monero', 'subaddress-address'],
    [XMR_INT, 'monero', 'integrated-address'], [ETH_RAW, 'ethereum', 'evm-address'],
    ...ETH_SPEC.map((a) => [a, 'ethereum', 'evm-address']),
  ];
  for (const [address, chain, kind] of cases) {
    const r = validate(address);
    assert.equal(r.ok, true, address + ' ' + r.error);
    assert.deepEqual([r.chain, r.kind], [chain, kind], address);
    assert.equal(validate('  ' + address + '\n').address, r.address, 'surrounding whitespace is trimmed');
  }
  assert.equal(XMR.length, 95); assert.equal(XMR_SUB.length, 95); assert.equal(XMR_INT.length, 106);
  assert.ok(XMR.startsWith('4') && XMR_SUB.startsWith('8'));
  assert.equal(validate(BC_WPKH.toUpperCase()).address, BC_WPKH, 'upper-case bech32 is normalised');
  for (const a of ETH_SPEC) assert.equal(validate(a).address, a);
  assert.equal(validate(ETH_SPEC[0].toLowerCase()).address, ETH_SPEC[0], 'lower-case input is shown with its EIP-55 checksum');
  assert.ok(validate(ETH_SPEC[0].toLowerCase()).warnings.some((w) => /no checksum/.test(w)));
  assert.equal(validate(ETH_SPEC[0]).warnings.some((w) => /no checksum/.test(w)), false);
  assert.ok(validate(SOL).warnings.some((w) => /no checksum/.test(w)), 'Solana is honest about having no checksum');
});

test('published segwit vectors (BIP-173 / BIP-350 examples) agree with the independent encoder', () => {
  assert.equal(CH.length, 32);
  assert.equal(validate('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4').kind, 'p2wpkh');
  assert.equal(validate('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').address, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  assert.equal(validate('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0').kind, 'p2tr');
  for (const invalid of ['tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5',
    'BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2', 'bc1rw5uspcuh', 'bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90']) {
    assert.equal(validate(invalid).ok, false, invalid);
  }
  assert.equal(I.segwitDecode(bech('bc', 0, seed('v', 20), 'bech32')).program.length, 20);
});

test('typos are caught where a checksum exists', () => {
  const swap = (s, i) => s.slice(0, i) + (s[i] === 'q' ? 'p' : 'q') + s.slice(i + 1);
  for (const [name, addr] of [['p2pkh', BTC1], ['p2sh', BTC3], ['wpkh', BC_WPKH], ['tr', BC_TR], ['xmr', XMR], ['xmr-sub', XMR_SUB]]) {
    for (const i of [1, 5, Math.floor(addr.length / 2), addr.length - 2]) {
      const mutated = swap(addr, i);
      if (mutated === addr) continue;
      const r = validate(mutated);
      assert.equal(r.ok, false, `${name} mutated at ${i} must be rejected`);
    }
  }
  const e = ETH_SPEC[1];
  for (let i = 2; i < 42; i++) {
    if (!/[a-fA-F]/.test(e[i])) continue;
    const flipped = e.slice(0, i) + (e[i] === e[i].toUpperCase() ? e[i].toLowerCase() : e[i].toUpperCase()) + e.slice(i + 1);
    assert.equal(validate(flipped).ok, false, 'one flipped case at ' + i + ' breaks the EIP-55 checksum');
  }
  assert.equal(validate(ETH_SPEC[2].replace('dbF0', 'dbF1')).ok, false);
});

test('invalid or out-of-scope addresses are refused with a reason, never accepted', () => {
  const bad = {
    empty: '', blank: '   ', short: SOL.slice(0, 20), solZero: '1'.repeat(32), notBase58: SOL.slice(0, -1) + '0',
    ethShort: ETH_RAW.slice(0, 41), ethLong: ETH_RAW + 'a', ethUpperPrefix: '0X' + ETH_RAW.slice(2), ethNoPrefix: ETH_RAW.slice(2),
    btcTestP2pkh: b58check(Buffer.concat([Buffer.from([0x6f]), seed('t', 20)])), btcTestBech: bech('tb', 0, seed('t', 20), 'bech32'),
    btcV0Bech32m: bech('bc', 0, seed('t', 20), 'bech32m'), btcV1Bech32: bech('bc', 1, seed('t', 32), 'bech32'),
    btcMixedCase: BC_WPKH.slice(0, 10).toUpperCase() + BC_WPKH.slice(10), btcV0BadLen: bech('bc', 0, seed('t', 21), 'bech32'),
    xmrTestnet: xmrAddr(53), xmrStagenet: xmrAddr(24), xmrWrongLength: XMR.slice(0, 94),
    zeroWidth: BTC1.slice(0, 10) + '\u200b' + BTC1.slice(10), cyrillic: SOL.slice(0, 5) + '\u0430' + SOL.slice(6), inner: SOL.slice(0, 10) + ' ' + SOL.slice(10),
    uri: 'solana:' + SOL, link: 'https://example.invalid/' + SOL, js: 'javascript:alert(1)', xpub: 'xpub' + b58(seed('xpub', 78)),
    garbage: 'hello', mnemonicLike: 'abc def',
  };
  for (const [name, input] of Object.entries(bad)) {
    const r = validate(input);
    assert.equal(r.ok, false, name);
    assert.equal(typeof r.error, 'string', name);
    assert.ok(r.error.length > 10, name);
    assert.notEqual(r.secret, true, name + ' is not a secret');
  }
  assert.equal(validate(undefined).ok, false);
  assert.equal(validate(null).ok, false);
  assert.equal(validate(12345).ok, false);
  assert.equal(validate({}).ok, false);
});

test('anti-drainer guard: every secret shape is rejected, flagged secret, and never echoed', () => {
  for (const [name, secret] of Object.entries(SECRETS)) {
    const s = j(W.screenSecret(secret));
    assert.equal(s.secret, true, name + ' not caught by screenSecret');
    for (const result of [validate(secret), build({ address: secret }), build({ address: SOL, label: secret }), build({ address: SOL, message: secret }), build({ address: SOL, amount: secret })]) {
      assert.equal(result.ok, false, name);
      assert.equal(result.secret, true, name);
      const dump = JSON.stringify(result);
      const frag = secret.replace(/\s+/g, '').slice(8, 24);
      assert.equal(dump.includes(frag), false, name + ': result must not contain any piece of the secret');
      assert.match(result.error, /never accepts seed phrases or private keys/);
      assert.equal(result.uri, undefined);
      assert.equal(result.address, undefined);
    }
  }
  assert.equal(j(W.screenSecret(SECRETS.mnemonic12)).kind, 'mnemonic');
  assert.equal(j(W.screenSecret(SECRETS.wifCompressed)).kind, 'wif');
  assert.equal(j(W.screenSecret(SECRETS.hex64)).kind, 'hex-key');
  assert.equal(j(W.screenSecret(SECRETS.moneroSpendKey)).kind, 'hex-key');
  assert.equal(j(W.screenSecret(SECRETS.solanaKeypairJson)).kind, 'solana-keypair');
  assert.equal(j(W.screenSecret('x'.repeat(W.MAX_TEXT + 1))).secret, true, 'oversized pastes are refused outright');
});

test('anti-drainer guard: real destinations and ordinary notes are not flagged', () => {
  for (const a of [SOL, BTC1, BTC3, BC_WPKH, BC_WSH, BC_TR, XMR, XMR_SUB, XMR_INT, ETH_RAW, ...ETH_SPEC]) {
    assert.equal(j(W.screenSecret(a)).secret, false, a);
  }
  for (const note of ['Rent for March', 'payment for the old laptop', 'please send this to my new hardware wallet before the end of the month thanks',
    'Invoice 2024-117, thanks!', '', '1.5', '0.00100000']) {
    assert.equal(j(W.screenSecret(note)).secret, false, note);
  }
});

test('handoff URIs: scheme per chain, amounts exact, text encoded so it cannot add parameters', () => {
  let r = build({ address: SOL, amount: '1.50', label: 'Savings', message: 'Move 1 of 2' });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.uri, `solana:${SOL}?amount=1.5&label=Savings&message=Move%201%20of%202`);
  r = build({ address: BC_WPKH.toUpperCase(), amount: '0.00100000' });
  assert.equal(r.uri, `bitcoin:${BC_WPKH}?amount=0.001`);
  r = build({ address: ETH_SPEC[0], amount: '1.5' });
  assert.equal(r.uri, `ethereum:${ETH_SPEC[0]}?value=1500000000000000000`);
  r = build({ address: ETH_SPEC[0].toLowerCase(), amount: '0.000000000000000001' });
  assert.equal(r.uri, `ethereum:${ETH_SPEC[0]}?value=1`);
  r = build({ address: XMR, amount: '2.000000000001', label: 'Me', message: 'x' });
  assert.equal(r.uri, `monero:${XMR}?tx_amount=2.000000000001&recipient_name=Me&tx_description=x`);
  r = build({ address: XMR_SUB });
  assert.equal(r.uri, `monero:${XMR_SUB}`);
  assert.equal(build({ address: SOL }).uri, `solana:${SOL}`);
  assert.ok(build({ address: ETH_SPEC[0], label: 'a' }).warnings.some((w) => /left out/.test(w)));
  // injection attempts stay inside one encoded value
  const evil = build({ address: SOL, label: 'x&amount=999&label=y#frag', message: 'a=b?c' });
  const q = new URL(evil.uri.replace('solana:', 'https://h.invalid/')).searchParams;
  assert.deepEqual([...q.keys()], ['label', 'message']);
  assert.equal(q.get('label'), 'x&amount=999&label=y#frag');
  assert.match(evil.uri, /^solana:[1-9A-HJ-NP-Za-km-z]+\?label=[A-Za-z0-9%._~-]+&message=[A-Za-z0-9%._~-]+$/);
  // text hygiene
  assert.equal(build({ address: SOL, label: 'a\u202eb\nc\u0000d' }).uri.includes('%'), true);
  assert.doesNotMatch(build({ address: SOL, label: 'a\u202eb\nc' }).uri, /%E2%80%AE|%0A/);
  for (const [field, value, rx] of [['label', 'x'.repeat(81), /80/], ['message', 'x'.repeat(201), /200/]]) {
    const bad = build({ address: SOL, [field]: value });
    assert.equal(bad.ok, false); assert.match(bad.error, rx); assert.equal(bad.field, field);
  }
});

test('amounts: plain positive decimals within the asset precision, nothing else', () => {
  for (const [a, ok] of [['1', true], ['0.5', true], ['0.000000001', true], ['0.0000000001', false], ['1e5', false], ['-1', false], ['+1', false],
    ['1,5', false], ['0', false], ['0.0', false], ['abc', false], ['1.', false], ['.5', false], ['0x10', false], ['1_000', false],
    ['１', false], ['99999999999999999999', false]]) {
    assert.equal(build({ address: SOL, amount: a }).ok, ok, 'SOL ' + a);
  }
  assert.equal(build({ address: BC_WPKH, amount: '0.123456789' }).ok, false, 'BTC has 8 decimals');
  assert.equal(build({ address: BC_WPKH, amount: '0.12345678' }).ok, true);
  assert.equal(build({ address: XMR, amount: '0.0000000000001' }).ok, false, 'XMR has 12 decimals');
  assert.equal(build({ address: SOL, amount: '007.500' }).uri, `solana:${SOL}?amount=7.5`);
  assert.equal(build({ address: SOL, amount: '' }).ok, true);
});

test('checklist and honest notes', () => {
  for (const [address, chain] of [[SOL, 'solana'], [BTC1, 'bitcoin'], [ETH_SPEC[0], 'ethereum'], [XMR, 'monero']]) {
    const r = build({ address, wallet: 'phantom' });
    assert.equal(r.chain, chain);
    const text = r.checklist.join('\n');
    assert.match(text, /small test amount first/);
    assert.match(text, /Never type a seed phrase or private key/);
    assert.match(text, /FoxEdge cannot see, sign or broadcast/);
    assert.match(text, /compare it character by character/i);
    assert.ok(r.checklist.length >= 7);
    assert.match(r.mode, /Daily Driver mode supports standard external wallet handoffs/);
    assert.match(r.mode, /Strict OPSEC mode runs with zero extensions/);
    assert.deepEqual([r.first.length, r.last.length], [6, 6]);
    assert.equal(r.groups.join(''), r.address);
  }
  assert.match(build({ address: ETH_SPEC[0] }).checklist.join('\n'), /network/i);
  assert.equal(build({ address: SOL, wallet: 'bogus' }).wallet, 'other');
  assert.equal(build({ address: SOL, wallet: 'Exodus' }).wallet, 'exodus');
});

/* ---- UI script against a tiny fake DOM ---- */
function makeDom() {
  const ids = {}, listeners = {};
  const el = (id) => ({
    id, value: '', textContent: '', className: '', hidden: false, checked: false, attrs: {}, children: [],
    addEventListener(type, fn) { (listeners[id + ':' + type] = listeners[id + ':' + type] || []).push(fn); },
    append(...n) { this.children.push(...n); }, replaceChildren(...n) { this.children = [...n]; },
    setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; }, select() {},
  });
  const names = ['form', 'address', 'amount', 'label', 'message', 'wallet', 'alert', 'status', 'result', 'chain', 'kind', 'groups', 'first', 'last',
    'warnings', 'checklist', 'uri', 'mode', 'verified', 'open', 'copy-address', 'copy-uri'];
  for (const n of names) ids[n] = el(n);
  ids.wallet.value = 'phantom'; ids.alert.hidden = true; ids.result.hidden = true; ids.open.hidden = true;
  const timers = [];
  const sandbox = {
    WalletBridge: W,
    document: { getElementById: (id) => ids[id], createElement: () => el('new') },
    navigator: { clipboard: { writeText: async (t) => { sandbox.copied = t; } } },
    setTimeout: (fn) => timers.push(fn),
  };
  sandbox.globalThis = sandbox;
  const context = vm.createContext(sandbox);
  vm.runInContext(read('wallet_bridge_ui.js'), context);
  const fire = (id, type, extra) => (listeners[id + ':' + type] || []).forEach((fn) => fn(extra || { preventDefault() {} }));
  const flush = () => { while (timers.length) timers.shift()(); };
  return { ids, fire, flush, sandbox };
}
const text = (e) => [e.textContent, ...e.children.map(text)].join('|');

test('UI: a pasted secret is cleared from every field at once, the warning shows, and nothing is rendered', () => {
  for (const field of ['address', 'label', 'message', 'amount']) {
    const d = makeDom();
    d.ids.address.value = field === 'address' ? '' : SOL;
    d.ids.address.value && d.fire('address', 'input');
    d.ids[field].value = SECRETS.mnemonic12;
    d.fire(field, 'paste'); d.flush();
    assert.equal(d.ids[field].value, '', field + ' must be cleared');
    assert.equal(d.ids.alert.hidden, false);
    assert.match(d.ids.alert.textContent, /never accepts seed phrases or private keys/);
    assert.equal(d.ids.result.hidden, true);
    assert.equal(d.ids.open.hidden, true);
    assert.equal(d.ids.uri.value, '');
    const everything = Object.values(d.ids).map((e) => text(e) + e.value + JSON.stringify(e.attrs)).join('');
    assert.equal(everything.includes('lumber'), false, 'no fragment of the phrase survives anywhere in the page');
  }
  const d = makeDom();
  d.ids.address.value = SECRETS.hex64; d.fire('address', 'input');
  assert.equal(d.ids.address.value, '');
  d.ids.address.value = SECRETS.wifCompressed; d.fire('address', 'input');
  assert.equal(d.ids.address.value, '');
});

test('UI: a valid address renders the checklist; the wallet link stays hidden until the user confirms, and only carries an allowed scheme', () => {
  const d = makeDom();
  d.ids.address.value = XMR; d.ids.amount.value = '1.25'; d.fire('address', 'input');
  assert.equal(d.ids.result.hidden, false);
  assert.match(d.ids.status.textContent, /Valid Monero address/);
  assert.equal(d.ids.uri.value, `monero:${XMR}?tx_amount=1.25`);
  assert.ok(d.ids.checklist.children.length >= 7);
  assert.equal(d.ids.groups.children.map((c) => c.textContent).join(''), XMR);
  assert.equal(d.ids.open.hidden, true);
  assert.equal(d.ids.open.attrs.href, undefined);
  d.ids.verified.checked = true; d.fire('verified', 'change');
  assert.equal(d.ids.open.hidden, false);
  assert.equal(d.ids.open.attrs.href, `monero:${XMR}?tx_amount=1.25`);
  d.ids.verified.checked = false; d.fire('verified', 'change');
  assert.equal(d.ids.open.hidden, true);
  assert.equal(d.ids.open.attrs.href, undefined);
  d.ids.address.value = SOL.slice(0, -1) + '0'; d.fire('address', 'input');
  assert.equal(d.ids.result.hidden, true, 'an invalid edit hides the previous result');
  assert.equal(d.ids.open.attrs.href, undefined);
  assert.match(d.ids.status.textContent, /not a recognized|not valid|Not a recognized/i);
});

/* ---- static properties: CSP, zero network, no storage ---- */
const FILES = ['wallet-bridge.html', 'wallet_bridge.css', 'wallet_bridge.js', 'wallet_bridge_ui.js'];

test('static: strict CSP, local assets only, no inline code', () => {
  const html = read('wallet-bridge.html');
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
  const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(d['default-src'], ["'none'"]);
  assert.deepEqual(d['script-src'], ["'self'"]);
  assert.deepEqual(d['style-src'], ["'self'"]);
  assert.deepEqual(d['connect-src'], ["'none'"]);
  assert.deepEqual(d['img-src'], ["'self'"]);
  assert.deepEqual(d['form-action'], ["'none'"]);
  assert.deepEqual(d['base-uri'], ["'none'"]);
  assert.deepEqual(d['object-src'], ["'none'"]);
  assert.ok(!/unsafe-|https?:|\*|data:|blob:/.test(csp), csp);
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html) && !/\son[a-z]+\s*=/i.test(html) && !/<style|\sstyle=/i.test(html));
  assert.ok(!/<(?:iframe|frame|embed|object|img|link\s+rel="(?:preload|prefetch|dns-prefetch|preconnect|icon))/i.test(html));
  for (const m of html.matchAll(/(?:src|href|action)="([^"]+)"/g)) assert.match(m[1], /^wallet_bridge(?:_ui)?\.(?:js|css)$/, m[1]);
  assert.match(html, /name="referrer" content="no-referrer"/);
  assert.match(html, /FoxEdge never asks for a seed phrase or a private key/);
  assert.match(html, /autocomplete="off"/);
  assert.match(html, /id="address"[^>]*spellcheck="false"/);
});

test('static: no network, storage, console, dynamic code or external URL in any wallet-bridge file', () => {
  for (const f of FILES) {
    const t = read(f);
    assert.ok(!/(?:https?|wss?|ftp):\/\//i.test(t.replace(/xmlns="http:\/\/www\.w3\.org\/[^"]*"/g, '')), f + ' mentions an external URL');
    if (f.endsWith('.js')) {
      assert.ok(!/\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|localStorage|sessionStorage|indexedDB|caches|serviceWorker|postMessage|BroadcastChannel|Worker|SharedWorker|WebAssembly|eval|innerHTML|outerHTML|insertAdjacentHTML|document\.write|document\.cookie|console)\b|new Function|import\s*\(|window\.open|location\s*[.=]/.test(t), f);
    }
  }
  // the page is a leaf: nothing in it navigates anywhere except the validated wallet link the user clicks
  assert.equal((read('wallet_bridge_ui.js').match(/setAttribute\('href'/g) || []).length, 1);
  assert.match(read('wallet_bridge_ui.js'), /ALLOWED_SCHEME = \/\^\(\?:solana\|bitcoin\|ethereum\|monero\):/);
});

test('new tab: the Wallet bridge link exists, is Daily-Driver-only, and the OPSEC start page cannot carry it', () => {
  const html = fs.readFileSync(path.join(root, 'newtab', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(root, 'newtab', 'style.css'), 'utf8');
  const m = /<a id="wallet-link" class="mode-daily" href="(tools\/wallet-bridge\.html)">Wallet bridge<\/a>/.exec(html);
  assert.ok(m, 'link missing or not marked mode-daily');
  assert.match(css, /html\[data-mode='opsec'\] \.mode-daily\s*\{\s*display:\s*none;/);
  assert.equal((html.match(/id="wallet-link"/g) || []).length, 1, 'exactly one, so the launcher can strip it');
  const manifest = require('../newtab/manifest.json');
  assert.ok(!/https?:|unsafe-|\*/.test(manifest.content_security_policy.extension_pages));
});
