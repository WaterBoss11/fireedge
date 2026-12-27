/* [NEW DRAFT] FoxEdge wallet bridge: offline, non-custodial migration helper. Zero dependencies, zero network, classic script.
 *
 * What it does: checks a PUBLIC destination address (Solana, Bitcoin, Ethereum/EVM, Monero), refuses secrets, and prepares a
 * checklist plus a payment URI (solana: bitcoin: ethereum: monero:) that you open in your OWN wallet (Phantom, Exodus ...),
 * where you review and sign. FoxEdge never signs, never broadcasts, never holds keys, never sweeps.
 *
 * What it does not do: it cannot tell that an address belongs to you, that the network is the one you intend, or that a
 * clipboard was not tampered with. It checks format and checksum only. Solana's 32-byte secret seed is indistinguishable
 * from an address, so that one case cannot be detected; the page tells users never to paste secrets at all.
 *
 * Secret handling: every input passes screenSecret() first. A hit returns only a category name, never any part of the text,
 * and the UI clears the field at once. Nothing is stored, logged or sent anywhere.
 */
(function (root) {
  'use strict';

  const MAX_TEXT = 2000;
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const WARNING = 'FoxEdge never accepts seed phrases or private keys. That input was cleared. If you pasted a real one, treat it as exposed: move your funds to a new wallet.';

  /* ---------------------------------------------------------------- hashes (sync, pure JS; tests check known answers) */
  const K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];

  function sha256(bytes) {
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const len = bytes.length;
    const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[len] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor((len * 8) / 0x100000000));
    view.setUint32(padded.length - 4, (len * 8) >>> 0);
    const w = new Array(64);
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    h.forEach((x, i) => ov.setUint32(i * 4, x >>> 0));
    return out;
  }

  const M64 = (1n << 64n) - 1n;
  const rotl64 = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64);
  function keccakF(s) {
    let R = 1;
    for (let round = 0; round < 24; round++) {
      const C = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      for (let x = 0; x < 5; x++) {
        const D = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        for (let y = 0; y < 5; y++) s[x + 5 * y] ^= D;
      }
      let x = 1, y = 0, cur = s[1];
      for (let t = 0; t < 24; t++) {
        [x, y] = [y, (2 * x + 3 * y) % 5];
        const tmp = s[x + 5 * y];
        s[x + 5 * y] = rotl64(cur, (((t + 1) * (t + 2)) / 2) % 64);
        cur = tmp;
      }
      for (let yy = 0; yy < 5; yy++) {
        const row = s.slice(5 * yy, 5 * yy + 5);
        for (let xx = 0; xx < 5; xx++) s[xx + 5 * yy] = row[xx] ^ (~row[(xx + 1) % 5] & M64 & row[(xx + 2) % 5]);
      }
      for (let j = 0; j < 7; j++) {
        R = ((R << 1) ^ ((R >> 7) * 0x71)) % 256;
        if (R & 2) s[0] ^= 1n << ((1n << BigInt(j)) - 1n);
      }
    }
  }
  /** Sponge with rate 136 and a selectable domain byte: 0x01 = Keccak-256 (Ethereum, Monero), 0x06 = SHA3-256 (tests only). */
  function sponge256(bytes, domain) {
    const rate = 136;
    const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate);
    padded.set(bytes);
    padded[bytes.length] ^= domain;
    padded[padded.length - 1] ^= 0x80;
    const s = new Array(25).fill(0n);
    for (let off = 0; off < padded.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) {
        let lane = 0n;
        for (let b = 7; b >= 0; b--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + b]);
        s[i] ^= lane;
      }
      keccakF(s);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) for (let b = 0; b < 8; b++) out[i * 8 + b] = Number((s[i] >> BigInt(8 * b)) & 0xffn);
    return out;
  }
  const keccak256 = (bytes) => sponge256(bytes, 0x01);

  /* ---------------------------------------------------------------- encodings */
  const ascii = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0));
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  function b58decode(text) {
    let n = 0n;
    for (const ch of text) {
      const v = B58.indexOf(ch);
      if (v < 0) return null;
      n = n * 58n + BigInt(v);
    }
    const body = [];
    while (n > 0n) { body.push(Number(n & 0xffn)); n >>= 8n; }
    let zeros = 0;
    while (zeros < text.length && text[zeros] === '1') zeros++;
    return Uint8Array.from([...new Array(zeros).fill(0), ...body.reverse()]);
  }
  function b58encode(bytes) {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    let out = '';
    while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    return '1'.repeat(zeros) + out;
  }
  /** Base58Check: payload with a 4-byte double-SHA-256 checksum. Returns the payload (version byte included) or null. */
  function b58check(text) {
    const raw = b58decode(text);
    if (!raw || raw.length < 5) return null;
    const body = raw.slice(0, -4);
    return sameBytes(sha256(sha256(body)).slice(0, 4), raw.slice(-4)) ? body : null;
  }

  const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  function bech32Polymod(values) {
    const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
    }
    return chk >>> 0;
  }
  /** BIP-173 / BIP-350 segwit address. Returns {hrp, version, program, encoding} or null. */
  function segwitDecode(text) {
    if (text.length < 14 || text.length > 90 || text !== text.toLowerCase() && text !== text.toUpperCase()) return null;
    const s = text.toLowerCase();
    const sep = s.lastIndexOf('1');
    if (sep < 1 || sep + 7 > s.length) return null;
    const hrp = s.slice(0, sep);
    const data = [];
    for (const ch of s.slice(sep + 1)) { const v = BECH.indexOf(ch); if (v < 0) return null; data.push(v); }
    const expanded = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
    const check = bech32Polymod([...expanded, ...data]);
    const encoding = check === 1 ? 'bech32' : check === 0x2bc830a3 ? 'bech32m' : null;
    if (!encoding) return null;
    const version = data[0];
    if (version > 16) return null;
    let acc = 0, bits = 0;
    const program = [];
    for (const v of data.slice(1, -6)) {
      acc = (acc << 5) | v; bits += 5;
      while (bits >= 8) { bits -= 8; program.push((acc >> bits) & 255); }
      acc &= (1 << bits) - 1;
    }
    if (bits >= 5 || acc !== 0) return null;                    // non-zero or over-long padding
    return { hrp, version, program: Uint8Array.from(program), encoding };
  }

  const XMR_BLOCK = [0, 2, 3, 5, 6, 7, 9, 10, 11];
  /** Monero's block-wise base58 (8 bytes -> 11 characters). Returns bytes or null. */
  function xmrDecode(text) {
    const full = Math.floor(text.length / 11), rest = text.length % 11;
    const lastBytes = XMR_BLOCK.indexOf(rest);
    if (lastBytes < 0) return null;
    const out = [];
    const block = (chunk, size) => {
      let n = 0n;
      for (const ch of chunk) { const v = B58.indexOf(ch); if (v < 0) return false; n = n * 58n + BigInt(v); }
      if (n >= 1n << BigInt(8 * size)) return false;
      for (let i = size - 1; i >= 0; i--) out.push(Number((n >> BigInt(8 * i)) & 0xffn));
      return true;
    };
    for (let i = 0; i < full; i++) if (!block(text.slice(i * 11, i * 11 + 11), 8)) return null;
    if (rest && !block(text.slice(full * 11), lastBytes)) return null;
    return Uint8Array.from(out);
  }
  function xmrEncode(bytes) {
    let out = '';
    const enc = (chunk) => {
      let n = 0n;
      for (const b of chunk) n = (n << 8n) | BigInt(b);
      let s = '';
      for (let i = 0; i < XMR_BLOCK[chunk.length]; i++) { s = B58[Number(n % 58n)] + s; n /= 58n; }
      return s;
    };
    for (let i = 0; i < bytes.length; i += 8) out += enc(bytes.slice(i, i + 8));
    return out;
  }

  /* ---------------------------------------------------------------- secret screening (anti-drainer guard) */
  function screenSecret(raw) {
    const text = typeof raw === 'string' ? raw : '';
    if (text.length > MAX_TEXT) return { secret: true, kind: 'oversized' };
    const t = text.trim();
    if (!t) return { secret: false };
    const compact = t.replace(/[\s\u200b-\u200d\ufeff]/g, '');
    // 1. recovery phrase: many short lowercase words (BIP-39 12/15/18/24, Monero/Electrum 12-25). Shape based, fail-closed.
    const tokens = t.toLowerCase().split(/[\s,;|/\\-]+/).map((x) => x.replace(/^\d+[.):]*$/, '').replace(/^[^a-z]+|[^a-z]+$/g, '')).filter(Boolean);
    if (tokens.length >= 11) {
      const shaped = tokens.filter((w) => /^[a-z]{3,10}$/.test(w)).length;
      if (shaped / tokens.length >= 0.9) return { secret: true, kind: 'mnemonic' };
    }
    // 2. extended private keys and keystore files
    if (/^[xyzt]prv[1-9A-HJ-NP-Za-km-z]{100,115}$/.test(compact) || /^[xyzt]prv/i.test(compact) && compact.length >= 100) return { secret: true, kind: 'extended-private' };
    if (/"(?:ciphertext|kdf|crypto|cipherparams)"/i.test(t)) return { secret: true, kind: 'keystore' };
    // 3. Solana keypair file ([12,34,...] 64 numbers) or a long numeric array
    if (/^\[\s*(?:\d{1,3}\s*,\s*){31,}\d{1,3}\s*\]$/.test(t)) return { secret: true, kind: 'solana-keypair' };
    // 4. hex keys: Bitcoin/Ethereum/Monero (spend, view or any 32-byte secret) and 64-byte Solana keypairs
    if (/^(?:0x)?[0-9a-f]{64}$/i.test(compact) || /^(?:0x)?[0-9a-f]{128}$/i.test(compact) || /^(?:0x)?[0-9a-f]{66}$/i.test(compact) && /^(?:0x)?(?:00|01)/i.test(compact)) return { secret: true, kind: 'hex-key' };
    // 5. WIF (shape first, so a typo does not slip through), then checksum-verified WIF
    if (/^[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(compact)) return { secret: true, kind: 'wif' };
    const chk = /^[1-9A-HJ-NP-Za-km-z]{40,60}$/.test(compact) ? b58check(compact) : null;
    if (chk && (chk[0] === 0x80 || chk[0] === 0xef) && (chk.length === 33 || (chk.length === 34 && chk[33] === 1))) return { secret: true, kind: 'wif' };
    // 6. Solana secret key: base58 of 64 bytes (87-88 characters)
    if (/^[1-9A-HJ-NP-Za-km-z]{86,90}$/.test(compact)) {
      const raw64 = b58decode(compact);
      if (raw64 && raw64.length === 64) return { secret: true, kind: 'solana-keypair' };
    }
    // 7. things that announce themselves
    if (/\b(?:seed phrase|recovery phrase|secret recovery|mnemonic|private key|secret key|spend key|view key)\b/i.test(t) && tokens.length > 4) return { secret: true, kind: 'labelled-secret' };
    return { secret: false };
  }

  /* ---------------------------------------------------------------- chains */
  const CHAINS = {
    solana: { name: 'Solana', ticker: 'SOL', decimals: 9, scheme: 'solana', wallets: 'Phantom' },
    bitcoin: { name: 'Bitcoin', ticker: 'BTC', decimals: 8, scheme: 'bitcoin', wallets: 'Exodus' },
    ethereum: { name: 'Ethereum (and EVM networks)', ticker: 'ETH', decimals: 18, scheme: 'ethereum', wallets: 'Phantom, Exodus' },
    monero: { name: 'Monero', ticker: 'XMR', decimals: 12, scheme: 'monero', wallets: 'Exodus' },
  };
  const bad = (error, extra) => Object.assign({ ok: false, error }, extra || {});

  function eip55(hexLower) {
    const hash = toHex(keccak256(ascii(hexLower)));
    let out = '0x';
    for (let i = 0; i < 40; i++) out += parseInt(hash[i], 16) >= 8 ? hexLower[i].toUpperCase() : hexLower[i];
    return out;
  }

  function checkSolana(a) {
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) return null;
    const bytes = b58decode(a);
    if (!bytes || bytes.length !== 32) return null;
    const warnings = [];
    if (bytes.every((b) => b === 0)) return bad('That is the all-zero Solana system address, not a wallet. Funds sent there are lost.');
    warnings.push('Solana addresses have no checksum: a single wrong character that still decodes to 32 bytes would be accepted. Compare the whole address.');
    return { ok: true, chain: 'solana', kind: 'solana-address', address: a, warnings };
  }
  function checkBitcoin(a) {
    const warnings = [];
    if (/^[13][1-9A-HJ-NP-Za-km-z]{24,34}$/.test(a)) {
      const body = b58check(a);
      if (!body || body.length !== 21) return bad('Bitcoin address checksum does not match: a character is wrong or missing.', { chain: 'bitcoin' });
      if (body[0] === 0x00) return { ok: true, chain: 'bitcoin', kind: 'p2pkh', address: a, warnings };
      if (body[0] === 0x05) return { ok: true, chain: 'bitcoin', kind: 'p2sh', address: a, warnings };
      return bad('That looks like a Bitcoin address for another network (not mainnet).', { chain: 'bitcoin' });
    }
    if (/^(?:bc1|tb1|bcrt1)/i.test(a)) {
      const seg = segwitDecode(a);
      if (!seg) return bad('Bitcoin bech32 address is invalid (checksum, case or length).', { chain: 'bitcoin' });
      if (seg.hrp !== 'bc') return bad('That is a Bitcoin test-network address, not mainnet.', { chain: 'bitcoin' });
      const v = seg.version, n = seg.program.length;
      if (v === 0 && seg.encoding === 'bech32' && (n === 20 || n === 32)) return { ok: true, chain: 'bitcoin', kind: n === 20 ? 'p2wpkh' : 'p2wsh', address: a.toLowerCase(), warnings };
      if (v === 1 && seg.encoding === 'bech32m' && n === 32) return { ok: true, chain: 'bitcoin', kind: 'p2tr', address: a.toLowerCase(), warnings };
      return bad('Unsupported Bitcoin witness version or program for a destination address.', { chain: 'bitcoin' });
    }
    return null;
  }
  function checkEthereum(a) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(a)) return /^0[xX]/.test(a) ? bad('Ethereum addresses are 0x followed by exactly 40 hex characters.', { chain: 'ethereum' }) : null;
    if (a.slice(0, 2) !== '0x') return bad('Write the prefix as lowercase 0x.', { chain: 'ethereum' });
    const body = a.slice(2), lower = body.toLowerCase();
    const warnings = [];
    if (body !== lower && body !== body.toUpperCase()) {
      if (eip55(lower) !== '0x' + body) return bad('Ethereum checksum (upper/lower case pattern) does not match: a character is wrong. Copy it again from your wallet.', { chain: 'ethereum' });
    } else {
      warnings.push('This address has no checksum casing, so typos cannot be detected. The checksummed form is shown below; compare it with your wallet.');
    }
    warnings.push('The same address works on every EVM network. Pick the network deliberately in your wallet: funds sent on the wrong network may be unrecoverable.');
    return { ok: true, chain: 'ethereum', kind: 'evm-address', address: eip55(lower), warnings };
  }
  function checkMonero(a) {
    if (!/^[1-9A-HJ-NP-Za-km-z]{95}$/.test(a) && !/^[1-9A-HJ-NP-Za-km-z]{106}$/.test(a)) return null;
    if (!/^[48]/.test(a) && !/^[1-9A-HJ-NP-Za-km-z]/.test(a)) return null;
    const bytes = xmrDecode(a);
    if (!bytes || (bytes.length !== 69 && bytes.length !== 77)) return null;
    if (!sameBytes(keccak256(bytes.slice(0, -4)).slice(0, 4), bytes.slice(-4))) return bad('Monero address checksum does not match: a character is wrong or missing.', { chain: 'monero' });
    const kinds = { 18: 'standard', 42: 'subaddress', 19: 'integrated' };
    const kind = kinds[bytes[0]];
    if (!kind || (kind === 'integrated') !== (bytes.length === 77)) return bad('That is a Monero address for another network (testnet/stagenet) or an unsupported type.', { chain: 'monero' });
    const warnings = ['Monero transactions take about 20 minutes (10 confirmations) to unlock. Send a small test amount first.'];
    if (kind === 'integrated') warnings.push('Integrated addresses embed a payment id; use them only when the receiver asked for one.');
    return { ok: true, chain: 'monero', kind: kind + '-address', address: a, warnings };
  }

  /** Validate a public destination address. Never echoes a secret; never throws. */
  function validateAddress(raw) {
    const screen = screenSecret(raw);
    if (screen.secret) return bad(WARNING, { secret: true, kind: screen.kind });
    const a = String(raw == null ? '' : raw).trim();
    if (!a) return bad('Paste a public receiving address.');
    if (!/^[\x21-\x7e]+$/.test(a)) return bad('The address contains spaces or characters that are not valid in an address (hidden or look-alike characters are refused).');
    if (/^(?:solana|bitcoin|ethereum|monero|https?|javascript|data):/i.test(a)) return bad('Paste the bare address, not a link or a payment URI.');
    if (/^[xyz]pub/i.test(a)) return bad('Extended public keys are not supported. Paste one receiving address.');
    for (const check of [checkEthereum, checkBitcoin, checkMonero, checkSolana]) {
      const r = check(a);
      if (r) return r;
    }
    return bad('Not a recognized Solana, Bitcoin, Ethereum or Monero address (standard, subaddress or integrated).');
  }

  /* ---------------------------------------------------------------- amounts and URIs */
  /** Decimal amount string -> {ok, text, units(BigInt)} with at most `decimals` fractional digits. Plain decimals only. */
  function parseAmount(raw, decimals) {
    const t = String(raw == null ? '' : raw).trim();
    if (!t) return { ok: true, empty: true };
    if (!/^\d{1,15}(?:\.\d{1,18})?$/.test(t)) return { ok: false, error: 'Amount must be a plain decimal number such as 1.25 (no commas, signs or exponents).' };
    const [whole, frac = ''] = t.split('.');
    if (frac.length > decimals) return { ok: false, error: 'Too many decimal places for this asset (maximum ' + decimals + ').' };
    const units = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, '0') || '0');
    if (units <= 0n) return { ok: false, error: 'Amount must be greater than zero.' };
    const text = whole.replace(/^0+(?=\d)/, '') + (frac.replace(/0+$/, '') ? '.' + frac.replace(/0+$/, '') : '');
    return { ok: true, text, units };
  }
  const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  function cleanText(raw, max, what) {
    const t = String(raw == null ? '' : raw).replace(/[\u0000-\u001f\u007f\u200b-\u200d\ufeff\u202a-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim();
    if (t.length > max) return { ok: false, error: what + ' is limited to ' + max + ' characters.' };
    return { ok: true, text: t };
  }

  const STEPS = {
    common: [
      'Open your wallet app yourself (Phantom, Exodus or another). Do not follow a link or message that asks you to connect, sync or "verify" a wallet.',
      'Choose Send. Paste or scan the destination address and compare it character by character with the grouped address on this page, especially the first and last six characters. Clipboard-swapping malware changes the middle.',
      'Check the asset and the network are the ones you intend before you confirm.',
      'Send a small test amount first. Once it arrives in the destination wallet, send the rest.',
      'Review the fee and the final amount in your wallet, then approve inside the wallet. FoxEdge cannot see, sign or broadcast anything.',
      'Never type a seed phrase or private key into any website, including this one, and never into a "support" chat.',
    ],
    solana: ['In Phantom or Exodus select SOL (not a token) unless you mean to send a token. Keep a little SOL in the source wallet for fees.'],
    bitcoin: ['Bitcoin transfers are final and confirmations take time. Some wallets let you choose the fee: a low fee can leave the transfer pending for hours.'],
    ethereum: ['Select the network in your wallet (Ethereum mainnet, Base, Polygon ...). The same 0x address exists on all of them, but the funds only exist on the network you sent on.'],
    monero: ['Make sure the source wallet can send Monero at all. If it cannot, do not use a swap or bridge you do not understand; those are a common scam route.'],
  };
  const MODE_NOTE = 'Daily Driver mode supports standard external wallet handoffs: your wallet extension or desktop app does the signing. Strict OPSEC mode runs with zero extensions, so this page is not offered there; use a hardware or desktop wallet outside the browser.';

  /** Build the checklist and handoff URI for a validated destination. */
  function buildHandoff(input) {
    const o = input || {};
    const v = validateAddress(o.address);
    if (!v.ok) return v;
    const chain = CHAINS[v.chain];
    for (const [field, text] of [['amount', o.amount], ['label', o.label], ['message', o.message]]) {
      const s = screenSecret(String(text == null ? '' : text));
      if (s.secret) return bad(WARNING, { secret: true, kind: s.kind, field });
    }
    const amount = parseAmount(o.amount, chain.decimals);
    if (!amount.ok) return bad(amount.error, { field: 'amount' });
    const label = cleanText(o.label, 80, 'Label');
    if (!label.ok) return bad(label.error, { field: 'label' });
    const message = cleanText(o.message, 200, 'Message');
    if (!message.ok) return bad(message.error, { field: 'message' });
    const query = [];
    const add = (k, val) => query.push(k + '=' + val);
    if (v.chain === 'solana') {
      if (!amount.empty) add('amount', amount.text);
      if (label.text) add('label', enc(label.text));
      if (message.text) add('message', enc(message.text));
    } else if (v.chain === 'bitcoin') {
      if (!amount.empty) add('amount', amount.text);
      if (label.text) add('label', enc(label.text));
      if (message.text) add('message', enc(message.text));
    } else if (v.chain === 'ethereum') {
      if (!amount.empty) add('value', amount.units.toString());
    } else {
      if (!amount.empty) add('tx_amount', amount.text);
      if (label.text) add('recipient_name', enc(label.text));
      if (message.text) add('tx_description', enc(message.text));
    }
    const uri = chain.scheme + ':' + v.address + (query.length ? '?' + query.join('&') : '');
    const warnings = v.warnings.slice();
    if (v.chain === 'ethereum' && (label.text || message.text)) warnings.push('Ethereum payment links carry no label or message; they were left out of the link.');
    const wallet = ['phantom', 'exodus'].includes(String(o.wallet).toLowerCase()) ? String(o.wallet).toLowerCase() : 'other';
    return {
      ok: true, chain: v.chain, chainName: chain.name, ticker: chain.ticker, kind: v.kind, address: v.address,
      groups: groups(v.address), first: v.address.slice(0, 6), last: v.address.slice(-6),
      uri, wallet, warnings, mode: MODE_NOTE,
      checklist: STEPS.common.concat(STEPS[v.chain]),
    };
  }
  function groups(address) {
    const out = [];
    for (let i = 0; i < address.length; i += 4) out.push(address.slice(i, i + 4));
    return out;
  }

  const api = {
    screenSecret, validateAddress, buildHandoff, parseAmount, CHAINS, WARNING, MODE_NOTE, MAX_TEXT,
    _internals: { sha256, keccak256, sponge256, b58decode, b58encode, b58check, segwitDecode, xmrDecode, xmrEncode, eip55, toHex, ascii },
  };
  root.WalletBridge = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
