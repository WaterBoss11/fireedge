import test from 'node:test';
import assert from 'node:assert/strict';
import { base58xmr } from '@scure/base';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { btc, evm, sol, xmr, getNetwork, tierOne, plannedChains } from '../src/index.mjs';

const xmrAddr = (prefix, extra = 0) => {           // synthetic: never a real wallet
  const b = new Uint8Array(65 + extra); b[0] = prefix; for (let i = 1; i < b.length; i++) b[i] = (i * 37 + prefix) & 255;
  const o = new Uint8Array(b.length + 4); o.set(b); o.set(keccak_256(b).slice(0, 4), b.length); return base58xmr.encode(o);
};

test('btc: valid testnet vectors (BIP-173/350, base58)', () => {
  for (const a of ['tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl', 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c',
    'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', '2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc', 'TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX']) {
    for (const n of ['testnet4', 'signet']) assert.equal(btc.validateAddress(n, a), true, a);
  }
});
test('btc: invalid and mainnet addresses are refused', () => {
  for (const a of ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy', 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsX', 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0d',
    'tb1Qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', 'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfm', '', 'tb1', ' tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 5, null, {}]) {
    assert.equal(btc.validateAddress('testnet4', a), false, String(a));
  }
  assert.throws(() => btc.validateAddress('mainnet', 'x'), /not registered/);
  assert.throws(() => btc.decodeAddress('testnet4', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), /mainnet/);
});
test('btc: bech32 vs bech32m is enforced by witness version', () => {
  const v1_with_bech32 = 'tb1pw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';          // v1 program checksummed as bech32 (wrong variant) must fail
  assert.equal(btc.validateAddress('testnet4', v1_with_bech32), false);
});
test('btc: BIP-84 testnet derivation matches the standard vector', async () => {
  const { mnemonicToSeedSync } = await import('@scure/bip39'); const { HDKey } = await import('@scure/bip32');
  const k = HDKey.fromMasterSeed(mnemonicToSeedSync('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).derive(btc.derivationPath(0, 0, 0));
  assert.equal(btc.p2wpkhAddress('testnet4', k.publicKey), 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl');
  assert.throws(() => btc.derivationPath(0, 2, 0)); assert.throws(() => btc.derivationPath(-1)); assert.throws(() => btc.derivationPath(0, 0, 2 ** 31));
});
test('btc: unsigned PSBT builder enforces fee, dust and funds rules', () => {
  const spk = '0014' + '11'.repeat(20), to = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';
  const input = { txid: 'aa'.repeat(32), vout: 0, valueSats: 100000n, scriptPubKey: spk };
  const ok = btc.buildUnsignedPsbt('testnet4', { inputs: [input], outputs: [{ address: to, valueSats: 90000n }] });
  assert.equal(ok.signed, false); assert.equal(ok.broadcast, false); assert.equal(ok.feeSats, 10000n);
  assert.equal(Buffer.from(ok.psbtBase64, 'base64').subarray(0, 5).toString('hex'), '70736274ff');
  const bad = (o, re) => assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [input], outputs: [{ address: to, valueSats: 1n }], ...o }), re);
  bad({}, /dust/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [input], outputs: [{ address: to, valueSats: 200000n }] }), /exceed/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [input], outputs: [{ address: to, valueSats: 99999n }] }), /fee rate/);        // 1 sat fee < 1 sat/vB
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [{ ...input, valueSats: 5_000_000n }], outputs: [{ address: to, valueSats: 1000n }] }), /cap/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [input], outputs: [{ address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', valueSats: 90000n }] }), /mainnet/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [{ ...input, txid: 'zz' }], outputs: [{ address: to, valueSats: 90000n }] }), /txid/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [{ ...input, valueSats: 5 }], outputs: [{ address: to, valueSats: 90000n }] }), /unsigned/);
  assert.throws(() => btc.buildUnsignedPsbt('testnet4', { inputs: [], outputs: [] }));
});

test('evm: EIP-55 vectors and tampering', () => {
  for (const a of ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
    '0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed']) assert.equal(evm.validateAddress(a), true, a);
  for (const a of ['0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe', '5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0x' + 'g'.repeat(40), '', null, 5, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed ']) assert.equal(evm.validateAddress(a), false, String(a));
});
const base = { chainId: 11155111n, to: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', value: 10n ** 15n, nonce: 1n, gasLimit: 21000n, maxFeePerGas: 30_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n, data: '0x' };
test('evm: EIP-155 replay guard rejects a mismatched chainId', () => {
  assert.equal(evm.buildUnsignedEip1559('sepolia', base).unsignedHex.slice(0, 4), '0x02');
  assert.throws(() => evm.buildUnsignedEip1559('base-sepolia', base), /chainId mismatch/);
  assert.throws(() => evm.buildUnsignedEip1559('sepolia', { ...base, chainId: 1n }), /chainId mismatch/);
  assert.throws(() => evm.buildUnsignedEip1559('sepolia', { ...base, chainId: 11155111 }), /chainId mismatch/);          // number, not bigint
  assert.throws(() => evm.buildUnsignedEip1559('sepolia', { ...base, chainId: undefined }), /chainId mismatch/);
  assert.equal(evm.buildUnsignedEip1559('base-sepolia', { ...base, chainId: 84532n }).chainId, 84532n);
  assert.throws(() => evm.buildUnsignedEip1559('mainnet', { ...base, chainId: 1n }), /not registered/);
});
test('evm: envelope sanity limits', () => {
  for (const patch of [{ gasLimit: 20999n }, { gasLimit: 31_000_000n }, { maxPriorityFeePerGas: 31_000_000_000n }, { maxFeePerGas: 3000n * 10n ** 9n }, { to: '0x123' }, { value: -1n }, { nonce: 1 }, { data: '0xzz' }])
    assert.throws(() => evm.buildUnsignedEip1559('sepolia', { ...base, ...patch }), undefined, JSON.stringify(patch, (_, v) => typeof v === 'bigint' ? String(v) : v));
});
test('evm: RLP known vectors', () => {
  const h = (x) => Buffer.from(evm.rlp(x)).toString('hex');
  assert.equal(h(0n), '80'); assert.equal(h(1024n), '820400'); assert.equal(h([]), 'c0'); assert.equal(h(new Uint8Array(0)), '80'); assert.equal(h(Uint8Array.of(0x7f)), '7f');
  assert.equal(h([new TextEncoder().encode('cat'), new TextEncoder().encode('dog')]), 'c88363617483646f67');
});
test('evm: ERC-20 decoder', () => {
  const w = (n) => n.toString(16).padStart(64, '0'); const addr = '5aaeb6053f3e94c9b9a09f33669435e7ef1beaed';
  assert.deepEqual(evm.decodeCalldata('0x'), { kind: 'native-transfer' });
  const t = evm.decodeCalldata('0xa9059cbb' + '0'.repeat(24) + addr + w(500n));
  assert.equal(t.kind, 'transfer'); assert.equal(t.args[1], 500n); assert.equal(t.args[0], '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed');
  assert.equal(evm.decodeCalldata('0x095ea7b3' + '0'.repeat(24) + addr + 'f'.repeat(64)).unlimited, true);
  assert.equal(evm.decodeCalldata('0x095ea7b3' + '0'.repeat(24) + addr + w(5n)).unlimited, false);
  assert.equal(evm.decodeCalldata('0xdeadbeef00').kind, 'unknown-call');
  assert.throws(() => evm.decodeCalldata('0xa9059cbb' + '1'.repeat(24) + addr + w(1n)), /dirty/);
  assert.throws(() => evm.decodeCalldata('0xa9059cbb' + '0'.repeat(24) + addr), /length/);
  assert.throws(() => evm.decodeCalldata('0xa9059cbbzz'), /hex/);
});

test('sol: address validation and SLIP-0010 vector', () => {
  assert.equal(sol.validateAddress('11111111111111111111111111111111'), true);
  assert.equal(sol.validateAddress('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'), true);
  for (const a of ['0OIl', '', 'abc', '1'.repeat(45), 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5D', 5, null]) assert.equal(sol.validateAddress(a), false, String(a));
  const seed = new Uint8Array(Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex'));         // SLIP-0010 test vector 1, chain m/0'
  assert.equal(Buffer.from(sol.deriveEd25519(seed, "m/0'").publicKey).toString('hex'), '8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c');
  assert.throws(() => sol.deriveEd25519(seed, 'm/0/1'), /hardened/);
});
test('sol: blockhash expiry guard', () => {
  assert.equal(sol.blockhashFresh(1000, 1100), true); assert.equal(sol.blockhashFresh(1000, 1150), false);
  assert.equal(sol.blockhashFresh(1000, 999), false); assert.equal(sol.blockhashFresh('a', 5), false);
});

test('xmr: stagenet address kinds, checksum and prefix refusal', () => {
  const std = xmrAddr(24), integ = xmrAddr(25, 8), sub = xmrAddr(36);
  assert.equal(xmr.decodeAddress('stagenet', std).kind, 'standard'); assert.equal(xmr.decodeAddress('stagenet', integ).kind, 'integrated'); assert.equal(xmr.decodeAddress('stagenet', sub).kind, 'subaddress');
  assert.equal(xmr.validateAddress('stagenet', xmrAddr(18)), false);          // mainnet standard prefix
  assert.equal(xmr.validateAddress('stagenet', xmrAddr(53)), false);          // testnet prefix
  assert.equal(xmr.validateAddress('stagenet', std.slice(0, -1) + (std.endsWith('1') ? '2' : '1')), false);
  assert.equal(xmr.validateAddress('stagenet', std.slice(0, 20)), false);
  for (const a of ['', null, 5, ' ' + std]) assert.equal(xmr.validateAddress('stagenet', a), false);
  assert.throws(() => xmr.decodeAddress('mainnet', std), /not registered/);
});
test('xmr: wallet RPC contract locks spend methods and unknown methods', () => {
  for (const m of xmr.WALLET_RPC_CONTRACT.readOnly) assert.equal(xmr.assertAllowedRpc(m), true);
  for (const m of ['transfer', 'sweep_all', 'relay_tx', 'export_key', 'query_key', 'sign_transfer', 'made_up']) assert.throws(() => xmr.assertAllowedRpc(m), /refused/);
  assert.ok(xmr.TRUST_NOTES.some((n) => /view key/i.test(n)) && xmr.TRUST_NOTES.some((n) => /remote node/i.test(n)));
});

test('registry: tier 1 / tier 2 honesty and no mainnet', () => {
  assert.deepEqual(tierOne().map((c) => c.id), ['btc', 'evm', 'sol', 'xmr']);
  for (const c of plannedChains()) { assert.equal(c.status, 'PLANNED'); assert.deepEqual(c.networks, []); assert.deepEqual(c.capabilities, {}); assert.throws(() => getNetwork(c.id, 'x'), /PLANNED/); }
  for (const c of tierOne()) { for (const n of c.networks) assert.equal(n.testnet, true); assert.equal(c.capabilities.sign, false); assert.equal(c.capabilities.broadcast, false); }
  assert.equal(tierOne().find((c) => c.id === 'xmr').capabilities.derive, false);
  assert.throws(() => getNetwork('btc', 'mainnet'), /not registered/); assert.throws(() => getNetwork('nope', 'x'), /unknown chain/);
});
