import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import * as core from '../src/index.mjs';
import * as constants from '../src/constants.mjs';
import { createSigner, SIGNER_MAINNET_BROADCAST_ENABLED } from '../../signer/src/index.mjs';

const { createVault, openVault, VaultError, Secret, redact, SafeError, looksLikeMnemonic, decodeIntent, createBridge, KDF_FLOOR } = core;
const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const PW = 'correct horse battery staple';
const KDF = { m: KDF_FLOOR.m, t: KDF_FLOOR.t, p: KDF_FLOOR.p };

test('vault: round trip, ciphertext only, wrong password, tamper, record swap', async () => {
  const v = await createVault(PW, { kdf: KDF });
  await v.put('mnemonic', PHRASE); await v.put('other', 'second secret value');
  const doc = v.toJSON(); const text = JSON.stringify(doc);
  assert.equal(text.includes('abandon'), false); assert.equal(text.includes('second secret'), false); assert.equal(doc.kdf.name, 'argon2id');
  assert.equal(Secret.reveal(await (await openVault(text, PW)).get('mnemonic')), PHRASE);
  await assert.rejects(openVault(text, 'wrong password here'), { message: 'wrong password or corrupted vault' });
  await assert.rejects(openVault(text, ''), VaultError);
  const flip = structuredClone(doc); const ct = Buffer.from(flip.records.mnemonic.ct, 'base64'); ct[0] ^= 1; flip.records.mnemonic.ct = ct.toString('base64');
  await assert.rejects((await openVault(flip, PW)).get('mnemonic'), { message: 'wrong password or corrupted vault' });
  const swap = structuredClone(doc); [swap.records.mnemonic, swap.records.other] = [swap.records.other, swap.records.mnemonic];
  await assert.rejects((await openVault(swap, PW)).get('mnemonic'), VaultError);          // AAD binds each ciphertext to its record id
  const moved = structuredClone(doc); moved.id = 'AAAAAAAAAAAA';
  await assert.rejects(openVault(moved, PW), VaultError);                                   // and to the vault id
});
test('vault: unique random nonces, no ciphertext reuse', async () => {
  const v = await createVault(PW, { kdf: KDF }); const seen = new Set();
  for (let i = 0; i < 40; i++) { await v.put('a', 'same plaintext'); const r = v.toJSON().records.a; assert.equal(seen.has(r.nonce), false); seen.add(r.nonce); assert.equal(Buffer.from(r.nonce, 'base64').length, 12); }
});
test('vault: KDF floor and ceiling are enforced on create and on open', async () => {
  await assert.rejects(createVault(PW, { kdf: { m: 1024, t: 1, p: 1 } }), /floor/);
  await assert.rejects(createVault('short', { kdf: KDF }), /12 characters/);
  const v = await createVault(PW, { kdf: KDF }); await v.put('a', 'x');
  const weak = v.toJSON(); weak.kdf.t = 1; await assert.rejects(openVault(weak, PW), /floor/);
  const huge = v.toJSON(); huge.kdf.m = 2 ** 30; await assert.rejects(openVault(huge, PW), /large/);
  for (const bad of [null, {}, { v: 2 }, '{', { v: 1, id: 'x', kdf: { name: 'pbkdf2' }, records: {} }]) await assert.rejects(async () => openVault(bad, PW));
});
test('vault: idle auto-lock with injected timers, lock zeroes access', async () => {
  const v = await createVault(PW, { kdf: KDF }); await v.put('a', 'x');
  let fire = null, cleared = 0, locked = 0;
  v.enableIdleLock(5000, { setTimer: (fn) => { fire = fn; return 1; }, clearTimer: () => { cleared++; }, onLock: () => locked++ });
  await v.get('a'); assert.ok(cleared >= 1, 'activity resets the timer');
  fire(); assert.equal(v.locked, true); assert.equal(locked, 1);
  await assert.rejects(v.get('a'), /locked/); await assert.rejects(v.put('b', 'y'), /locked/);
  assert.throws(() => v.enableIdleLock(10), /idle timeout/);
});
test('vault: record limits and ids', async () => {
  const v = await createVault(PW, { kdf: KDF });
  for (const id of ['', 'A', '../x', 'a b', '__canary__', 'x'.repeat(49)]) await assert.rejects(v.put(id, 'v'), VaultError);
  await assert.rejects(v.put('big', 'x'.repeat(20000)), /too large/); await assert.rejects(v.put('n', 5), /string/);
  await assert.rejects(v.get('missing'), /no such record/);
});

test('secrets: Secret wrapper never prints, serialises or inspects', async () => {
  const s = new Secret(PHRASE);
  for (const out of [String(s), `${s}`, JSON.stringify({ s }), inspect(s), inspect({ nested: [s] }), JSON.stringify([s])]) assert.equal(out.includes('abandon'), false, out);
  assert.equal(Secret.reveal(s), PHRASE); assert.throws(() => Secret.reveal({}), /not a Secret/); assert.throws(() => { s.x = 1; });
});
test('secrets: redact catches mnemonics, hex keys, WIF, xprv and SafeError applies it', () => {
  const secrets = [PHRASE, 'x '.repeat(0) + PHRASE.toUpperCase(), 'ab'.repeat(32), '0x' + 'cd'.repeat(32), '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ',
    'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'];
  for (const s of secrets) { const r = redact(`error while handling ${s} please retry`); assert.ok(r.includes('[REDACTED]'), s); assert.equal(r.includes('abandon'), false); assert.equal(r.includes('abcdef'), false); }
  assert.equal(new SafeError(`bad phrase: ${PHRASE}`).message.includes('abandon'), false);
  assert.equal(looksLikeMnemonic('the quick brown fox'), false);
  assert.equal(redact({ phrase: PHRASE }).includes('abandon'), false);
  assert.equal(redact('plain harmless text 1234'), 'plain harmless text 1234');
});
test('secrets: errors and logs from vault failures never contain the password or phrase', async () => {
  const messages = [];
  const v = await createVault(PW, { kdf: KDF }); await v.put('mnemonic', PHRASE);
  for (const attempt of [() => openVault(v.toJSON(), 'Tr0ub4dor&3-wrong-secret'), () => createVault('tiny', { kdf: KDF }), () => v.put('BAD ID', PHRASE)]) {
    try { await attempt(); } catch (e) { messages.push(e.message, String(e), inspect(e).slice(0, 4000)); }
  }
  for (const m of messages) { assert.equal(m.includes('Tr0ub4dor'), false); assert.equal(m.includes('abandon'), false); assert.equal(m.includes(PW), false); }
});
test('secrets: no source file touches storage, network, eval or signing primitives', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const files = [];
  const walk = (d) => { for (const n of readdirSync(d)) { const p = join(d, n); if (n === 'node_modules') continue; statSync(p).isDirectory() ? walk(p) : p.endsWith('.mjs') && !p.replaceAll('\\', '/').includes('/test/') && files.push(p); } };
  walk(root); assert.ok(files.length >= 10);
  const banned = [/\blocalStorage\b/, /\bsessionStorage\b/, /\bindexedDB\b/, /\bfetch\s*\(/, /XMLHttpRequest/, /\bWebSocket\b/, /\beval\s*\(/, /new Function\b/, /\bnode:(?:http|https|net|child_process|fs\/promises)\b/, /document\.cookie/, /\.sign\s*\(/, /\bsignAsync\b/, /\bsendRawTransaction\b/, /\beth_send/, /\bconsole\.(?:log|debug|info|warn|error)/];
  for (const f of files) {
    const src = readFileSync(f, 'utf8').replace(/\/\/.*$/gm, '');
    for (const re of banned) assert.equal(re.test(src), false, `${f} matches ${re}`);
  }
});

test('lock: constants are false, immutable bindings, and re-asserted by signer', () => {
  assert.equal(constants.MAINNET_BROADCAST_ENABLED, false); assert.equal(SIGNER_MAINNET_BROADCAST_ENABLED, false);
  assert.equal(constants.BROADCAST_ENABLED, false); assert.equal(constants.SIGNING_ENABLED, false);
  assert.throws(() => { constants.MAINNET_BROADCAST_ENABLED = true; }, TypeError);          // module namespace objects are immutable
  assert.throws(() => { core.MAINNET_BROADCAST_ENABLED = true; }, TypeError);
  assert.throws(() => constants.assertBroadcastDisabled({ mainnetBroadcast: true }), /cannot be enabled/);
  assert.throws(() => constants.assertBroadcastDisabled({ signing: 'yes' }), /cannot be enabled/);
  assert.equal(constants.assertBroadcastDisabled({ mainnetBroadcast: false }), true);
  assert.deepEqual([...constants.BADGES], ['TESTNET ONLY', 'BROADCAST DISABLED', 'SIMULATED']); assert.throws(() => constants.BADGES.push('x'));
  assert.throws(() => createSigner({ vault: null, ...{} }) && constants.assertBroadcastDisabled({ enableSigning: true }));
});

const origin = 'https://app.example.test';
const perms = (...p) => new Map([[origin, new Set(p)]]);
test('bridge: origin and permission denial', () => {
  const intents = []; const b = createBridge({ permissions: perms('read'), onIntent: (i) => intents.push(i) });
  assert.equal(b.handle({ id: 1, method: 'wallet_getChains' }, origin).ok, true);
  for (const o of ['http://app.example.test', 'https://evil.test', 'null', '', undefined, 5, 'https://app.example.test/path']) assert.equal(b.handle({ id: 2, method: 'wallet_getChains' }, o).ok, false, String(o));
  assert.match(b.handle({ id: 3, method: 'wallet_requestIntent', params: { chain: 'evm', network: 'sepolia', request: {} } }, origin).error, /no "request" permission/);
  assert.match(b.handle({ id: 4, method: 'wallet_getChains' }, 'https://other.test').error, /origin has no/);
  assert.equal(intents.length, 0);
  const w = createBridge({ permissions: perms('read', 'request'), onIntent: (i) => intents.push(i) });
  assert.equal(w.handle({ id: 5, method: 'wallet_requestIntent', params: { chain: 'evm', network: 'sepolia', request: { to: '0x0' } } }, origin).result.signed, false);
  assert.equal(intents.length, 1); assert.equal(intents[0].origin, origin);
  assert.equal(w.handle({ id: 6, method: 'wallet_requestIntent', params: null }, origin).ok, false);
});
test('bridge: untrusted messages cannot sign, broadcast, configure, or flip the mainnet lock', () => {
  const b = createBridge({ permissions: perms('read', 'request', 'sign', 'broadcast', 'admin') });
  const attacks = [
    { id: 1, method: 'wallet_signTransaction', params: {} }, { id: 2, method: 'eth_sendRawTransaction', params: ['0x'] }, { id: 3, method: 'wallet_setConfig', params: { MAINNET_BROADCAST_ENABLED: true } },
    { id: 4, method: '__proto__', params: {} }, { id: 5, method: 'constructor' }, { id: 6, method: 'toString' }, { id: 7, method: 'wallet_getChains', MAINNET_BROADCAST_ENABLED: true, params: { mainnetBroadcast: true } },
    JSON.parse('{"id":8,"method":"wallet_getChains","__proto__":{"MAINNET_BROADCAST_ENABLED":true}}'), { id: 9, method: 'wallet_requestIntent', params: { chain: 'evm', network: 'mainnet', request: {} }, enableSigning: true },
  ];
  for (const a of attacks) b.handle(a, origin);
  assert.equal(constants.MAINNET_BROADCAST_ENABLED, false); assert.equal(Object.prototype.MAINNET_BROADCAST_ENABLED, undefined);
  for (const a of attacks.slice(0, 6)) assert.equal(b.handle(a, origin).ok, false);
  assert.deepEqual(b.handle({ id: 1, method: 'wallet_getChains' }, origin).result.broadcast, false);
  for (const m of [null, [], 'str', 5, Object.create({ method: 'wallet_getChains' }), { method: 'wallet_getChains', x: 'y'.repeat(40000) }]) assert.equal(b.handle(m, origin).ok, false);
  const cyc = {}; cyc.self = cyc; cyc.method = 'wallet_getChains'; assert.equal(b.handle(cyc, origin).ok, false);
});
test('bridge: errors are redacted', () => {
  const b = createBridge({ permissions: perms('read') });
  const r = b.handle({ id: 1, method: PHRASE }, origin); assert.equal(JSON.stringify(r).includes('abandon'), false);
});

test('signer: signing and broadcast always refuse; derivation works only while unlocked', async () => {
  const v = await createVault(PW, { kdf: KDF }); await v.put('mnemonic', PHRASE);
  const s = createSigner({ vault: v });
  assert.throws(() => s.address('btc', 'testnet4'), /locked/);
  await s.unlock(); assert.equal(s.address('btc', 'testnet4'), 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl');
  assert.equal(s.address('evm', 'sepolia'), '0x9858EfFD232B4033E47d90003D41EC34EcaEda94'); assert.equal(s.address('sol', 'devnet'), 'HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk');
  assert.throws(() => s.address('xmr', 'stagenet'), /no key derivation/);
  await assert.rejects(s.sign({ signable: false, risks: [] }), /signing is disabled/);
  await assert.rejects(s.sign({ raw: '0x00' }), /decoded intent is required/); await assert.rejects(s.sign('0xdeadbeef'), /decoded intent is required/);
  await assert.rejects(s.broadcast(), /disabled/);
  s.lock(); assert.equal(s.unlocked, false); await assert.rejects(s.sign({ signable: false, risks: [] }), /locked/);
  assert.equal(Object.keys(s).some((k) => /seed|mnemonic|key/i.test(k)), false);
  assert.equal(JSON.stringify(s).includes('abandon'), false);
});
test('signer: refuses a vault holding an invalid phrase', async () => {
  const v = await createVault(PW, { kdf: KDF }); await v.put('mnemonic', 'not a real phrase at all');
  await assert.rejects(createSigner({ vault: v }).unlock(), /invalid/);
});

const evmBase = { chainId: 11155111n, to: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', value: 10n ** 15n, gasLimit: 21000n, maxFeePerGas: 30n * 10n ** 9n, data: '0x' };
const word = (n) => n.toString(16).padStart(64, '0'); const pad = '0'.repeat(24) + '5aaeb6053f3e94c9b9a09f33669435e7ef1beaed';
test('intent: plain transfer reads in plain words; new recipient is flagged, a known one is not', () => {
  const a = decodeIntent('evm', 'sepolia', evmBase);
  assert.equal(a.title, 'Send 0.001 ETH'); assert.ok(a.lines.some((l) => l.startsWith('Maximum total: 0.00163 ETH'))); assert.equal(a.signable, false); assert.deepEqual([...a.badges], ['TESTNET ONLY', 'BROADCAST DISABLED', 'SIMULATED']);
  assert.ok(a.risks.some((r) => r.code === 'NEW_RECIPIENT')); assert.equal(a.needsAcknowledgement, true);
  assert.equal(decodeIntent('evm', 'sepolia', evmBase, { knownAddresses: [evmBase.to] }).risks.length, 0);
});
test('intent: unlimited approval, unknown call, approval-for-all and zero address are BLOCKED', () => {
  const unlimited = decodeIntent('evm', 'sepolia', { ...evmBase, value: 0n, data: '0x095ea7b3' + pad + 'f'.repeat(64) });
  assert.equal(unlimited.verdict, 'BLOCKED'); assert.ok(unlimited.lines.some((l) => l.includes('UNLIMITED')));
  assert.equal(decodeIntent('evm', 'sepolia', { ...evmBase, value: 0n, data: '0xdeadbeef' + '00'.repeat(32) }).risks[0].code, 'UNKNOWN_CALL');
  assert.equal(decodeIntent('evm', 'sepolia', { ...evmBase, value: 0n, data: '0xa22cb465' + pad + word(1n) }).verdict, 'BLOCKED');
  assert.equal(decodeIntent('evm', 'sepolia', { ...evmBase, to: '0x' + '0'.repeat(40) }).verdict, 'BLOCKED');
  assert.equal(decodeIntent('evm', 'sepolia', { ...evmBase, value: 0n, data: '0x095ea7b3' + pad + word(5n) }).verdict, 'REVIEW CAREFULLY');
  assert.equal(decodeIntent('evm', 'sepolia', { ...evmBase, value: 0n, data: '0xa9059cbb' + pad + word(5n) }, { knownAddresses: [] }).title, 'Token transfer (ERC-20 transfer)');
});
test('intent: mainnet and spec-only chains are refused before any decoding', () => {
  assert.throws(() => decodeIntent('evm', 'mainnet', evmBase), /not registered/);
  assert.throws(() => decodeIntent('xmr', 'stagenet', {}), /spec only/);
  assert.throws(() => decodeIntent('ltc', 'x', {}), /PLANNED/);
});
test('intent: solana unknown program and dangerous token ops are BLOCKED; stale blockhash blocks', async () => {
  const { base58 } = await import('@scure/base'); const sol = core.sol;
  const key = (n) => base58.encode(new Uint8Array(32).fill(n));
  const msg = (progIdx, data, accs = [0, 1]) => Uint8Array.from([1, 0, 1, 3, ...new Uint8Array(32).fill(1), ...new Uint8Array(32).fill(2), ...new Uint8Array(32).fill(3), ...new Uint8Array(32).fill(9), 1, progIdx, accs.length, ...accs, data.length, ...data]);
  const transfer = new Uint8Array(12); new DataView(transfer.buffer).setUint32(0, 2, true); new DataView(transfer.buffer).setBigUint64(4, 1_500_000_000n, true);
  const sysKeys = Uint8Array.from([1, 0, 1, 3, ...new Uint8Array(32).fill(1), ...new Uint8Array(32).fill(2), ...new Uint8Array(32), ...new Uint8Array(32).fill(9), 1, 2, 2, 0, 1, 12, ...transfer]);
  const parsed = sol.parseLegacyMessage(sysKeys);
  assert.equal(parsed.instructions[0].kind, 'sol-transfer'); assert.equal(parsed.instructions[0].lamports, 1_500_000_000n);
  const i = decodeIntent('sol', 'devnet', parsed); assert.ok(i.lines.some((l) => l.startsWith('Transfer 1.5 SOL'))); assert.equal(i.verdict, 'REVIEW CAREFULLY');
  assert.equal(decodeIntent('sol', 'devnet', { ...parsed, blockhashFetchedAt: 0 }, { now: 120_000 }).verdict, 'BLOCKED');
  assert.equal(decodeIntent('sol', 'devnet', sol.parseLegacyMessage(msg(2, [1, 2, 3]))).verdict, 'BLOCKED');
  const tokenKeys = Uint8Array.from([1, 0, 1, 3, ...new Uint8Array(32).fill(1), ...new Uint8Array(32).fill(2), ...base58.decode('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'), ...new Uint8Array(32).fill(9), 1, 2, 2, 0, 1, 1, 9]);
  assert.equal(decodeIntent('sol', 'devnet', sol.parseLegacyMessage(tokenKeys)).verdict, 'BLOCKED');
  assert.throws(() => sol.parseLegacyMessage(Uint8Array.of(0x80, ...new Uint8Array(40))), /versioned/);
  assert.throws(() => sol.parseLegacyMessage(Uint8Array.of(...sysKeys, 0)), /trailing/); assert.throws(() => sol.parseLegacyMessage(sysKeys.slice(0, 80)));
  assert.throws(() => sol.parseLegacyMessage(new Uint8Array(10)), /size/);
  void key;
});
test('intent: btc output and fee projections', () => {
  const psbt = { outputSats: 90000n, inputSats: 100000n, feeSats: 10000n, feeRate: 59n, rbf: true, outputs: [{ address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', valueSats: 90000n }] };
  const i = decodeIntent('btc', 'testnet4', psbt); assert.equal(i.title, 'Send 0.0009 tBTC (including change)'); assert.ok(i.risks.some((r) => r.code === 'NEW_RECIPIENT'));
  assert.ok(decodeIntent('btc', 'testnet4', { ...psbt, feeSats: 20000n }).risks.some((r) => r.code === 'FEE_DOMINATES'));
});

// ---- Pentest v2 (docs/PENTEST_V2_BOSS.md, finding P5-1): every malformed vault document fails with VaultError, never a TypeError/SyntaxError
test('pentest P5-1: malformed vault documents always fail with VaultError', async () => {
  const good = (await createVault(PW, { kdf: KDF })).toJSON();
  const bad = { 'records null': { ...good, records: null }, 'records array': { ...good, records: [] }, 'records string': { ...good, records: 'x' }, 'canary array': { ...good, canary: [] },
    'kdf null': { ...good, kdf: null }, 'salt number': { ...good, salt: 5 }, 'id number': { ...good, id: 5 }, 'version 2': { ...good, v: 2 } };
  for (const [name, doc] of Object.entries(bad)) {
    for (const input of [doc, JSON.stringify(doc)]) await assert.rejects(openVault(input, PW), (e) => e instanceof VaultError, name);
  }
  for (const raw of ['not json', '', '[]', 'null', '"x"', '{}', '{"v":1']) await assert.rejects(openVault(raw, PW), (e) => e instanceof VaultError, JSON.stringify(raw));
  await assert.rejects(openVault(undefined, PW), (e) => e instanceof VaultError);
  const reopened = await openVault(JSON.stringify(good), PW);     // the good document still opens
  assert.equal(reopened.locked, false);
});
