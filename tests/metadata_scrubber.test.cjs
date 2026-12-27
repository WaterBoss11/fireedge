// [NEW DRAFT] Metadata scrubber tests. Synthetic fixtures only: fake GPS/EXIF/XMP/text payloads added to tiny real images.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const root = path.join(__dirname, '..');
const ctx = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(root, 'tools', 'metadata_scrubber.js'), 'utf8'), ctx);
const S = ctx.MetadataScrubber;
const img = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'images.json'), 'utf8'));
const b64 = (k) => new Uint8Array(Buffer.from(img[k], 'base64'));
const cat = (...p) => new Uint8Array(Buffer.concat(p.map((x) => Buffer.from(x))));
const text = (s) => new Uint8Array(Buffer.from(s, 'latin1'));
const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
const u32be = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const u32le = (n) => new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
const SECRETS = ['GPSLAT48.8584', 'JohnDoeSECRET', 'XMPSECRET', 'IPTCSECRET', 'C2PASECRET', 'COMSECRET', 'TRAILSECRET', 'TEXTSECRET', 'EXIFSECRET'];
const hasSecret = (bytes) => SECRETS.filter((s) => Buffer.from(bytes).includes(Buffer.from(s)));

// Little-endian TIFF with Make, GPS IFD pointer and a GPS IFD holding a fake latitude string.
function tiff() {
  const make = text('EXIFSECRET-Cam\0');                       // 15 bytes
  const ifd0Off = 8, ifd0Len = 2 + 3 * 12 + 4;
  const makeOff = ifd0Off + ifd0Len, gpsOff = makeOff + make.length + (make.length & 1);
  const latText = text('GPSLAT48.8584N\0');                    // 15 bytes
  const gpsIfdLen = 2 + 1 * 12 + 4, latOff = gpsOff + gpsIfdLen;
  return cat(text('II'), u16LE(42), u32le(8),
    u16LE(3), entry(0x010f, 2, make.length, makeOff), entry(0x0132, 2, 4, 0x30323032), entry(0x8825, 4, 1, gpsOff), u32le(0),
    make, make.length & 1 ? [0] : [], u16LE(1), entry(0x0002, 2, latText.length, latOff), u32le(0), latText);
}
function u16LE(n) { return new Uint8Array([n & 255, n >> 8]); }
function entry(tag, type, count, value) { return cat(u16LE(tag), u16LE(type), u32le(count), u32le(value)); }

function seg(marker, payload) { return cat([0xff, marker], u16(payload.length + 2), payload); }
const EXIF_SEG = () => seg(0xe1, cat(text('Exif\0\0'), tiff()));
const XMP_SEG = () => seg(0xe1, cat(text('http://ns.adobe.com/xap/1.0/\0'), text('<x:xmpmeta><exif:GPSLatitude>XMPSECRET</exif:GPSLatitude></x:xmpmeta>')));
const IPTC_SEG = () => seg(0xed, cat(text('Photoshop 3.0\0'), text('8BIM IPTCSECRET')));
const C2PA_SEG = () => seg(0xeb, cat(text('JP\0\0\0\0\0\0jumb'), text('C2PASECRET')));
const COM_SEG = () => seg(0xfe, text('COMSECRET'));
const ICC_SEG = () => seg(0xe2, cat(text('ICC_PROFILE\0'), [1, 1], text('fake-icc-bytes')));
const ADOBE_SEG = () => seg(0xee, cat(text('Adobe'), [0, 100, 0, 0, 0, 0, 1]));
const MPF_SEG = () => seg(0xe2, cat(text('MPF\0'), text('JohnDoeSECRET')));

// Independent test-side surgery: the fixture without any APP1-APP15 / COM segment (Chromium writes an ICC profile).
function dropMeta(bytes) {
  const out = [bytes.subarray(0, 2)]; let i = 2;
  for (;;) {
    const m = bytes[i + 1];
    if (m === 0xda || m === 0xd9) { out.push(bytes.subarray(i)); break; }
    const len = (bytes[i + 2] << 8) | bytes[i + 3];
    if (!((m >= 0xe1 && m <= 0xef) || m === 0xfe)) out.push(bytes.subarray(i, i + 2 + len));
    i += 2 + len;
  }
  return cat(...out);
}
const CLEAN_JPEG = () => dropMeta(b64('jpeg'));
function jpegWith(extra, { thumb = false, trail = true } = {}) {
  const base = b64('jpeg');
  assert.deepEqual([...base.subarray(0, 4)], [0xff, 0xd8, 0xff, 0xe0], 'fixture starts with JFIF');
  const app0End = 4 + ((base[4] << 8) | base[5]);
  let app0 = base.slice(2, app0End);
  if (thumb) { app0 = cat(app0.slice(0, 16), [2, 2], app0.slice(18), text('TRAILSECRETthum')); app0[3] = app0.length - 2; app0[2] = 0; }
  return cat(base.subarray(0, 2), app0, ...extra, base.subarray(app0End), trail ? text('TRAILSECRET') : []);
}

test('JPEG: EXIF/GPS, XMP, IPTC, C2PA, MPF, comments, trailing bytes are removed; output equals the clean original', () => {
  const dirty = jpegWith([EXIF_SEG(), XMP_SEG(), IPTC_SEG(), C2PA_SEG(), COM_SEG(), ICC_SEG(), MPF_SEG(), seg(0xe5, text('JohnDoeSECRET'))]);
  assert.ok(hasSecret(dirty).length >= 6, 'fixture really contains the payloads');
  const r = S.scrub(dirty);
  assert.equal(r.format, 'jpeg');
  assert.deepEqual(hasSecret(r.output), []);
  assert.deepEqual([...r.output], [...CLEAN_JPEG()], 'lossless: byte-identical to the metadata-free original');
  assert.equal(r.trailing, 'TRAILSECRET'.length);
  assert.equal(r.verification.ok, true);
  assert.equal(r.verification.leftovers.length, 0);
  const names = r.removed.map((x) => x.name).join(' | ');
  for (const n of ['EXIF', 'XMP', 'IPTC', 'C2PA', 'COM', 'ICC', 'MPF']) assert.match(names, new RegExp(n));
  const exif = r.removed.find((x) => x.kind === 'exif');
  for (const h of ['GPS location', 'camera make/model', 'timestamp']) assert.ok(exif.hints.includes(h), h);
  assert.ok(r.removed.find((x) => x.kind === 'xmp').hints.includes('GPS location'));
});

test('JPEG: JFIF thumbnail is cut, Adobe colour flag and (on request) ICC profile are kept', () => {
  const t = S.scrub(jpegWith([], { thumb: true }));
  assert.deepEqual([...t.output], [...CLEAN_JPEG()]);
  assert.ok(t.removed.some((x) => x.kind === 'thumbnail'));
  const adobe = S.scrub(jpegWith([ADOBE_SEG(), EXIF_SEG()]));
  assert.ok(adobe.kept.includes('APP14 Adobe colour flag'));
  assert.deepEqual(hasSecret(adobe.output), []);
  const icc = S.scrub(jpegWith([ICC_SEG(), EXIF_SEG()]), { keepIcc: true });
  assert.ok(icc.kept.includes('APP2 ICC colour profile'));
  assert.ok(Buffer.from(icc.output).includes(Buffer.from('fake-icc-bytes')));
  assert.equal(S.verify(icc.output, 'jpeg', { keepIcc: true }).ok, true);
  assert.equal(S.verify(icc.output, 'jpeg').ok, false, 'default verification does not tolerate an ICC profile');
});

function pngChunk(type, data) {
  const body = cat(text(type), data);
  return cat(u32be(data.length), body, u32be(S.crc32(body, 0, body.length)));
}
function makePng(extra) {
  const rows = []; for (let y = 0; y < 3; y++) rows.push(cat([0], [0, 1, 2, 3].map((v) => v + y)));   // filter byte + 4 indexed pixels
  const raw = cat(...rows);
  const idat = zlib.deflateSync(raw);
  const ihdr = cat(u32be(4), u32be(3), [8, 3, 0, 0, 0]);
  const chunks = [pngChunk('IHDR', ihdr), ...extra.pre, pngChunk('PLTE', [255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9]), pngChunk('tRNS', [255, 128]),
    ...extra.mid, pngChunk('IDAT', idat.subarray(0, 10)), ...extra.between, pngChunk('IDAT', idat.subarray(10)), ...extra.post, pngChunk('IEND', [])];
  return { bytes: cat([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], ...chunks), raw };
}
const PNG_META = () => ({
  pre: [pngChunk('gAMA', u32be(45455)), pngChunk('iCCP', cat(text('JohnDoeSECRET\0'), [0], zlib.deflateSync(text('icc')))), pngChunk('pHYs', cat(u32be(2835), u32be(2835), [1]))],
  mid: [pngChunk('bKGD', [1]), pngChunk('eXIf', tiff()), pngChunk('tEXt', text('Comment\0TEXTSECRET')), pngChunk('tIME', [7, 232, 1, 2, 3, 4, 5]),
    pngChunk('iTXt', cat(text('XML:com.adobe.xmp\0\0\0\0\0'), text('<exif:GPSLatitude>XMPSECRET</exif:GPSLatitude>'))), pngChunk('zTXt', cat(text('Author\0\0'), zlib.deflateSync(text('JohnDoeSECRET'))))],
  between: [pngChunk('tEXt', text('Software\0TEXTSECRET'))],
  post: [pngChunk('acTL', [0, 0, 0, 1, 0, 0, 0, 0])],
});

test('PNG: only IHDR, PLTE, tRNS, IDAT, IEND survive; pixel data is untouched', () => {
  const clean = makePng({ pre: [], mid: [], between: [], post: [] });
  const dirty = makePng(PNG_META());
  dirty.bytes = cat(dirty.bytes, text('TRAILSECRET'));
  assert.ok(hasSecret(dirty.bytes).length >= 4);
  const r = S.scrub(dirty.bytes);
  assert.equal(r.format, 'png');
  assert.deepEqual(hasSecret(r.output), []);
  assert.deepEqual([...r.output], [...clean.bytes], 'byte-identical to the same image without metadata');
  const types = [];
  for (let i = 8; i < r.output.length;) { const len = Buffer.from(r.output).readUInt32BE(i); types.push(Buffer.from(r.output.subarray(i + 4, i + 8)).toString('latin1')); i += 12 + len; }
  assert.deepEqual(types, ['IHDR', 'PLTE', 'tRNS', 'IDAT', 'IDAT', 'IEND']);
  assert.deepEqual([...zlib.inflateSync(idatOf(r.output))], [...clean.raw], 'IDAT inflates to the original pixels');
  const names = r.removed.map((x) => x.name).join(' | ');
  for (const n of ['eXIf', 'tEXt', 'iTXt', 'zTXt', 'tIME', 'iCCP', 'pHYs', 'gAMA', 'bKGD', 'acTL']) assert.match(names, new RegExp(n));
  assert.ok(r.removed.find((x) => x.name.startsWith('eXIf')).hints.includes('GPS location'));
  assert.equal(r.trailing, 'TRAILSECRET'.length);
  const color = S.scrub(dirty.bytes, { keepIcc: true });
  assert.ok(['iCCP', 'gAMA'].every((t) => color.kept.includes(t)));
});
function idatOf(png) {
  const b = Buffer.from(png), parts = [];
  for (let i = 8; i < b.length;) { const len = b.readUInt32BE(i); if (b.toString('latin1', i + 4, i + 8) === 'IDAT') parts.push(b.subarray(i + 8, i + 8 + len)); i += 12 + len; }
  return Buffer.concat(parts);
}

function riff(chunks, extraTrail = []) {
  const body = cat(text('WEBP'), ...chunks);
  return cat(text('RIFF'), u32le(body.length), body, extraTrail);
}
function chunkOf(type, data) { return cat(text(type), u32le(data.length), data, data.length & 1 ? [0] : []); }
function webpParts(bytes) {
  const out = []; const b = Buffer.from(bytes);
  for (let i = 12; i < 8 + b.readUInt32LE(4);) { const size = b.readUInt32LE(i + 4); out.push({ type: b.toString('latin1', i, i + 4), data: b.subarray(i + 8, i + 8 + size) }); i += 8 + size + (size & 1); }
  return out;
}
for (const kind of ['webp_lossy', 'webp_lossless']) {
  test(`WebP (${kind}): EXIF, XMP, C2PA chunks removed, VP8X flags cleared, RIFF size rewritten`, () => {
    const orig = b64(kind);
    const parts = webpParts(orig);
    assert.equal(parts[0].type, 'VP8X');
    const flags = parts[0].data.slice(); flags[0] |= 0x0c;
    const rebuilt = parts.map((p, i) => chunkOf(p.type, i === 0 ? flags : p.data));
    const dirty = riff([...rebuilt.slice(0, 1), chunkOf('EXIF', cat(text('Exif\0\0'), tiff())), ...rebuilt.slice(1),
      chunkOf('XMP ', text('<exif:GPSLatitude>XMPSECRET</exif:GPSLatitude>x')), chunkOf('C2PA', text('C2PASECRET'))], text('TRAILSECRET'));
    assert.ok(hasSecret(dirty).length >= 4);
    const r = S.scrub(dirty);
    assert.equal(r.format, 'webp');
    assert.deepEqual(hasSecret(r.output), []);
    assert.deepEqual([...r.output], [...orig], 'byte-identical to the metadata-free original');
    assert.ok(r.removed.some((x) => x.kind === 'exif' && x.hints.includes('GPS location')));
    assert.ok(r.removed.some((x) => x.kind === 'xmp') && r.removed.some((x) => x.kind === 'c2pa'));
    assert.equal(Buffer.from(r.output).readUInt32LE(4), r.output.length - 8);
    assert.equal(r.trailing, 'TRAILSECRET'.length);
    assert.equal(S.verify(r.output, 'webp').ok, true);
  });
}
test('WebP: odd-sized chunks keep their pad byte and a file without VP8X works', () => {
  const vp8 = webpParts(b64('webp_lossy')).find((p) => p.type === 'VP8 ');
  if (!vp8) return;   // Chromium emitted VP8L here; the lossless case above covers it
  const dirty = riff([chunkOf('EXIF', text('Exif\0\0EXIFSECRET1')), chunkOf('VP8 ', vp8.data), chunkOf('XMP ', text('XMPSECRET'))]);
  const r = S.scrub(dirty);
  assert.deepEqual([...r.output], [...riff([chunkOf('VP8 ', vp8.data)])]);
});

test('verification really re-parses: leftover metadata is reported, never assumed away', () => {
  const dirtyJ = jpegWith([EXIF_SEG()], { trail: false });
  const v = S.verify(dirtyJ, 'jpeg');
  assert.equal(v.ok, false);
  assert.match(v.leftovers.join(), /FFE1/);
  assert.equal(S.verify(makePng(PNG_META()).bytes, 'png').ok, false);
  const w = webpParts(b64('webp_lossless'));
  const dirtyW = riff([chunkOf('VP8X', cat([0x0c], w[0].data.slice(1))), chunkOf('EXIF', text('EXIFSECRET')), ...w.slice(1).map((p) => chunkOf(p.type, p.data))]);
  assert.equal(S.verify(dirtyW, 'webp').ok, false);
  assert.equal(S.verify(text('nope'), 'jpeg').ok, false);
  assert.equal(S.verify(CLEAN_JPEG(), 'png').ok, false);
  assert.equal(S.verify(CLEAN_JPEG(), 'jpeg').ok, true);
  assert.equal(S.verify(b64('jpeg'), 'jpeg').ok, false, 'the Chromium fixture carries an ICC profile');
});

test('bad input is rejected with an error and produces nothing', () => {
  const good = jpegWith([EXIF_SEG()], { trail: false });
  const bad = [new Uint8Array(0), text('hello world'), text('GIF89a....'), good.subarray(0, good.length - 2), good.subarray(0, 30),
    cat(good.subarray(0, 2), [0xff, 0xe1, 0xff, 0xff], good.subarray(6)), cat([0xff, 0xd8, 0xff, 0xd9]),
    makePng({ pre: [], mid: [], between: [], post: [] }).bytes.subarray(0, 60), cat(text('RIFF'), u32le(2), text('WEBP')),
    cat(text('RIFF'), u32le(4000), text('WEBPVP8 '), u32le(10), new Uint8Array(10))];
  const crcBad = makePng({ pre: [], mid: [], between: [], post: [] }).bytes.slice(); crcBad[crcBad.length - 20] ^= 1; bad.push(crcBad);
  for (const input of bad) assert.throws(() => S.scrub(input), (e) => typeof e.message === 'string' && e.message.length > 0, 'must reject ' + Buffer.from(input.subarray(0, 12)).toString('hex'));
  assert.throws(() => S.scrub(text('GIF89a')), /Unsupported/);
});

test('fuzz: damaged inputs never hang or crash, and anything accepted verifies clean', () => {
  const seeds = [jpegWith([EXIF_SEG(), XMP_SEG(), COM_SEG()]), makePng(PNG_META()).bytes, b64('webp_lossy'), b64('webp_lossless')];
  let state = 12345; const rnd = () => (state = (state * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  let accepted = 0;
  for (let n = 0; n < 4000; n++) {
    const base = seeds[n % seeds.length].slice();
    const kind = n % 3;
    const input = kind === 0 ? base.subarray(0, Math.floor(rnd() * base.length)) : base;
    if (kind === 1) for (let k = 0; k < 1 + Math.floor(rnd() * 4); k++) input[Math.floor(rnd() * input.length)] = Math.floor(rnd() * 256);
    if (kind === 2) input[Math.floor(rnd() * Math.min(input.length, 64))] ^= 1 << Math.floor(rnd() * 8);
    try {
      const r = S.scrub(input);
      accepted++;
      assert.equal(S.verify(r.output, r.format).ok, true);
      assert.ok(r.output.length <= input.length);
    } catch (e) { assert.equal(typeof e.message, 'string'); assert.doesNotMatch(String(e.message), /undefined|Cannot read/); }
  }
  assert.ok(accepted > 100, 'some mutations are still valid files');
});

test('UI page contract: strict CSP, no inline code, no external URLs, no network or storage APIs', () => {
  const dir = path.join(root, 'tools');
  const html = fs.readFileSync(path.join(dir, 'metadata_scrubber.html'), 'utf8');
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
  const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(d['default-src'], ["'none'"]);
  assert.deepEqual(d['script-src'], ["'self'"]);
  assert.deepEqual(d['connect-src'], ["'none'"]);
  assert.deepEqual(d['form-action'], ["'none'"]);
  assert.deepEqual(d['object-src'], ["'none'"]);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:|\*/.test(csp), csp);
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'no inline <script>');
  assert.ok(!/\son[a-z]+\s*=/i.test(html), 'no inline event handlers');
  assert.ok(!/<style/i.test(html) && !/\sstyle=/i.test(html), 'no inline styles');
  for (const f of ['metadata_scrubber.html', 'metadata_scrubber.css', 'metadata_scrubber.js', 'metadata_scrubber_ui.js']) {
    const text = fs.readFileSync(path.join(dir, f), 'utf8');
    assert.ok(!/(?:https?|wss?|ftp):\/\/(?!ns\.adobe\.com)/.test(text), f + ' mentions an external URL');
    if (f.endsWith('.js')) assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|innerHTML|eval|importScripts)\b|new Function/.test(text), f + ' uses a forbidden API');
  }
  for (const m of html.matchAll(/(?:src|href)="([^"]+)"/g)) assert.match(m[1], /^metadata_scrubber[\w.]*\.(?:js|css)$/, 'only local assets: ' + m[1]);
});
