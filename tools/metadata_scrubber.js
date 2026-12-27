/* [NEW DRAFT] Offline image metadata scrubber. Zero dependencies, zero network, classic script (browser or Node vm).
 *
 * Lossless: pixel data is never decoded or re-encoded. Only container segments are dropped, then the output is
 * re-parsed and must contain no metadata.
 *   JPEG  keeps SOI, JFIF APP0 (thumbnail removed), tables, frame/scan data, EOI, and the 12-byte Adobe APP14 colour flag.
 *         drops APP1-APP15 and COM (EXIF, GPS, XMP, IPTC/Photoshop, ICC, MPF, C2PA/JUMBF ...), JFXX, bytes after EOI.
 *   PNG   keeps IHDR, PLTE, IDAT, IEND, tRNS. drops everything else (eXIf, tEXt, iTXt, zTXt, tIME, pHYs, iCCP, gAMA,
 *         acTL/fcTL/fdAT: an animated PNG becomes its still default image) and bytes after IEND.
 *   WebP  drops EXIF, XMP and C2PA chunks, clears their VP8X flag bits, rewrites the RIFF size. Keeps ICCP and animation.
 * Option keepIcc keeps the colour profile (JPEG APP2 ICC_PROFILE; PNG iCCP, sRGB, gAMA, cHRM). Default: stripped.
 *
 * Not covered: metadata hidden inside pixels (steganography), invisible watermarks, camera sensor noise patterns,
 * file names and file-system timestamps, or anything a format stores outside these containers.
 */
(function (root) {
  'use strict';
  const ascii = (b, o, n) => { let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(b[o + i]); return s; };
  const u32be = (b, o) => b[o] * 16777216 + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
  const u32le = (b, o) => b[o] + (b[o + 1] << 8) + (b[o + 2] << 16) + b[o + 3] * 16777216;
  const fail = (m) => { throw new Error(m); };
  const concat = (parts) => {
    let n = 0; for (const p of parts) n += p.length;
    const out = new Uint8Array(n); let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  const crc32 = (b, s, e) => { let c = 0xffffffff; for (let i = s; i < e; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

  function detect(b) {
    if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
    if (b.length >= 8 && ascii(b, 0, 8) === '\x89PNG\r\n\x1a\n') return 'png';
    if (b.length >= 12 && ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return 'webp';
    return null;
  }

  // What does an EXIF/TIFF block reveal? Best effort and bounds-checked; never throws.
  function exifHints(b, s, e) {
    const out = [];
    try {
      if (ascii(b, s, 6) === 'Exif\0\0') s += 6;
      const le = ascii(b, s, 2) === 'II';
      if (!le && ascii(b, s, 2) !== 'MM') return out;
      const r16 = (o) => (le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1]);
      const r32 = (o) => (le ? u32le(b, o) : u32be(b, o));
      const seen = new Set();
      const walk = (ifd, depth) => {
        if (depth > 3 || seen.has(ifd) || ifd + 2 > e - s) return;
        seen.add(ifd);
        const n = r16(s + ifd);
        for (let i = 0; i < Math.min(n, 200); i++) {
          const o = s + ifd + 2 + i * 12; if (o + 12 > e) break;
          const tag = r16(o);
          if (tag === 0x8825) out.push('GPS location');
          else if (tag === 0x010f || tag === 0x0110) out.push('camera make/model');
          else if (tag === 0x0132 || tag === 0x9003) out.push('timestamp');
          else if (tag === 0x013b || tag === 0x8298 || tag === 0xa430) out.push('author/copyright');
          else if (tag === 0x0131) out.push('software');
          else if (tag === 0xa431 || tag === 0xa435) out.push('serial number');
          else if (tag === 0x8769) walk(r32(o + 8), depth + 1);
        }
      };
      walk(r32(s + 4), 0);
    } catch (e2) { /* hints are advisory */ }
    return Array.from(new Set(out));
  }
  function xmpHints(b, s, e) {
    const text = ascii(b, s, Math.min(e - s, 65536));
    const out = [];
    if (/GPSLatitude|exif:GPS/.test(text)) out.push('GPS location');
    if (/photoshop:|xmp:CreatorTool|tiff:Make|tiff:Model/.test(text)) out.push('editing/camera info');
    if (/dc:creator|xmpRights|Iptc4xmp/.test(text)) out.push('author/rights');
    return out;
  }

  // ---------------------------------------------------------------- JPEG
  function jpegParse(b) {
    if (!(b.length >= 4 && b[0] === 0xff && b[1] === 0xd8)) fail('Not a JPEG: missing SOI');
    const segs = [{ marker: 0xd8, start: 0, end: 2 }];
    let i = 2, sof = false, sos = false;
    for (;;) {
      if (i + 1 >= b.length) fail('JPEG truncated: no EOI');
      if (b[i] !== 0xff) fail('JPEG corrupt: expected a marker at byte ' + i);
      while (i + 1 < b.length && b[i + 1] === 0xff) i++;
      if (i + 1 >= b.length) fail('JPEG truncated: no EOI');
      const m = b[i + 1];
      if (m === 0xd9) { segs.push({ marker: m, start: i, end: i + 2 }); i += 2; break; }
      if (m === 0x00 || m === 0x01 || (m >= 0xd0 && m <= 0xd8)) fail('JPEG corrupt: unexpected marker FF' + m.toString(16) + ' at byte ' + i);
      if (i + 4 > b.length) fail('JPEG truncated inside a segment header');
      const len = (b[i + 2] << 8) | b[i + 3];
      if (len < 2 || i + 2 + len > b.length) fail('JPEG segment length is invalid at byte ' + i);
      const seg = { marker: m, start: i, end: i + 2 + len, dataStart: i + 4 };
      if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) sof = true;
      if (m === 0xda) {
        let j = seg.end;
        for (; j + 1 < b.length; j++) {
          if (b[j] !== 0xff) continue;
          const n = b[j + 1];
          if (n === 0x00 || (n >= 0xd0 && n <= 0xd7)) { j++; continue; }
          if (n === 0xff) continue;
          break;
        }
        if (j + 1 >= b.length) fail('JPEG truncated inside scan data');
        seg.end = j; sos = true;
      }
      segs.push(seg); i = seg.end;
    }
    if (!sof || !sos) fail('JPEG has no image data');
    return { segs, end: i };
  }
  const APP_NAMES = { 0xe1: 'APP1', 0xe2: 'APP2', 0xe3: 'APP3', 0xe4: 'APP4', 0xe5: 'APP5', 0xe6: 'APP6', 0xe7: 'APP7', 0xe8: 'APP8',
    0xe9: 'APP9', 0xea: 'APP10', 0xeb: 'APP11', 0xec: 'APP12', 0xed: 'APP13', 0xee: 'APP14', 0xef: 'APP15' };
  function jpegLabel(b, seg) {
    const id = ascii(b, seg.dataStart, Math.min(32, seg.end - seg.dataStart));
    const base = seg.marker === 0xfe ? 'COM' : APP_NAMES[seg.marker];
    if (seg.marker === 0xfe) return { name: 'COM (comment)', kind: 'comment', hints: [] };
    if (id.startsWith('Exif\0')) return { name: base + ' EXIF', kind: 'exif', hints: exifHints(b, seg.dataStart, seg.end) };
    if (id.startsWith('http://ns.adobe.com/xap/')) return { name: base + ' XMP', kind: 'xmp', hints: xmpHints(b, seg.dataStart, seg.end) };
    if (id.startsWith('http://ns.adobe.com/xmp/extension')) return { name: base + ' XMP extension', kind: 'xmp', hints: [] };
    if (id.startsWith('Photoshop 3.0')) return { name: base + ' IPTC/Photoshop', kind: 'iptc', hints: ['author/caption/location text'] };
    if (id.startsWith('ICC_PROFILE')) return { name: base + ' ICC colour profile', kind: 'icc', hints: [] };
    if (id.startsWith('MPF\0')) return { name: base + ' multi-picture (MPF)', kind: 'mpf', hints: ['embedded extra images'] };
    if (seg.marker === 0xeb && id.startsWith('JP')) return { name: base + ' JUMBF/C2PA', kind: 'c2pa', hints: ['content credentials'] };
    if (id.startsWith('FPXR')) return { name: base + ' FlashPix', kind: 'other', hints: [] };
    return { name: base + ' (' + (id.replace(/[^\x20-\x7e]/g, '').slice(0, 12) || 'unknown') + ')', kind: 'app', hints: [] };
  }
  const isAdobe = (b, seg) => seg.marker === 0xee && seg.end - seg.dataStart <= 14 && ascii(b, seg.dataStart, 5) === 'Adobe';
  const isIcc = (b, seg) => seg.marker === 0xe2 && ascii(b, seg.dataStart, 11) === 'ICC_PROFILE';
  const jpegMetaMarker = (m) => m === 0xfe || (m >= 0xe1 && m <= 0xef);

  function jpegStrip(b, opts) {
    const { segs, end } = jpegParse(b);
    const out = [], removed = [], kept = [];
    for (const seg of segs) {
      const len = seg.end - seg.start;
      if (seg.marker === 0xe0) {
        const id = ascii(b, seg.dataStart, Math.min(5, seg.end - seg.dataStart));
        if (id === 'JFIF\0') {
          const payload = seg.end - seg.dataStart;
          if (payload > 14 && (b[seg.dataStart + 12] || b[seg.dataStart + 13])) {
            const head = b.slice(seg.start, seg.dataStart + 14);
            head[2] = 0; head[3] = 16; head[head.length - 2] = 0; head[head.length - 1] = 0;
            out.push(head);
            removed.push({ kind: 'thumbnail', name: 'APP0 JFIF embedded thumbnail', bytes: len - head.length, hints: ['small copy of the image'] });
            kept.push('APP0 JFIF');
            continue;
          }
          kept.push('APP0 JFIF'); out.push(b.subarray(seg.start, seg.end)); continue;
        }
        if (id === 'JFXX\0') { removed.push({ kind: 'thumbnail', name: 'APP0 JFXX thumbnail', bytes: len, hints: ['small copy of the image'] }); continue; }
        removed.push({ kind: 'app', name: 'APP0 (' + id.replace(/[^\x20-\x7e]/g, '') + ')', bytes: len, hints: [] }); continue;
      }
      if (jpegMetaMarker(seg.marker)) {
        if (isAdobe(b, seg)) { kept.push('APP14 Adobe colour flag'); out.push(b.subarray(seg.start, seg.end)); continue; }
        if (opts.keepIcc && isIcc(b, seg)) { kept.push('APP2 ICC colour profile'); out.push(b.subarray(seg.start, seg.end)); continue; }
        const label = jpegLabel(b, seg);
        removed.push({ kind: label.kind, name: label.name, bytes: len, hints: label.hints });
        continue;
      }
      out.push(b.subarray(seg.start, seg.end));
    }
    return { output: concat(out), removed, kept, trailing: b.length - end };
  }
  function jpegVerify(b, opts) {
    const left = [];
    let parsed;
    try { parsed = jpegParse(b); } catch (e) { return ['output does not parse: ' + e.message]; }
    for (const seg of parsed.segs) {
      if (jpegMetaMarker(seg.marker) && !isAdobe(b, seg) && !(opts.keepIcc && isIcc(b, seg))) left.push('segment FF' + seg.marker.toString(16).toUpperCase() + ' at ' + seg.start);
      if (seg.marker === 0xe0) {
        const id = ascii(b, seg.dataStart, Math.min(5, seg.end - seg.dataStart));
        if (id === 'JFXX\0') left.push('JFXX thumbnail at ' + seg.start);
        if (id === 'JFIF\0' && (seg.end - seg.dataStart > 14 || b[seg.dataStart + 12] || b[seg.dataStart + 13])) left.push('JFIF thumbnail at ' + seg.start);
      }
    }
    if (parsed.end !== b.length) left.push((b.length - parsed.end) + ' trailing byte(s) after EOI');
    return left;
  }

  // ---------------------------------------------------------------- PNG
  const PNG_KEEP = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS']);
  const PNG_COLOR = new Set(['iCCP', 'sRGB', 'gAMA', 'cHRM']);
  function pngParse(b) {
    if (detect(b) !== 'png') fail('Not a PNG');
    const chunks = []; let i = 8;
    while (i < b.length) {
      if (i + 12 > b.length) fail('PNG truncated inside a chunk header');
      const len = u32be(b, i);
      if (len > 0x7fffffff || i + 12 + len > b.length) fail('PNG chunk length is invalid at byte ' + i);
      const type = ascii(b, i + 4, 4);
      if (!/^[A-Za-z]{4}$/.test(type)) fail('PNG chunk type is invalid at byte ' + i);
      if (crc32(b, i + 4, i + 8 + len) !== u32be(b, i + 8 + len)) fail('PNG chunk ' + type + ' has a bad CRC');
      chunks.push({ type, start: i, dataStart: i + 8, len, end: i + 12 + len });
      i += 12 + len;
      if (type === 'IEND') break;
    }
    if (!chunks.length || chunks[0].type !== 'IHDR') fail('PNG does not start with IHDR');
    if (chunks[chunks.length - 1].type !== 'IEND') fail('PNG has no IEND');
    if (!chunks.some((c) => c.type === 'IDAT')) fail('PNG has no image data');
    return { chunks, end: i };
  }
  function pngLabel(b, c) {
    const text = (c.type === 'tEXt' || c.type === 'iTXt' || c.type === 'zTXt') ? ascii(b, c.dataStart, Math.min(c.len, 80)).split('\0')[0] : '';
    const hints = c.type === 'eXIf' ? exifHints(b, c.dataStart, c.dataStart + c.len) : /XML:com\.adobe\.xmp/.test(text) ? xmpHints(b, c.dataStart, c.dataStart + c.len) : [];
    return { name: c.type + (text ? ' "' + text.replace(/[^\x20-\x7e]/g, '').slice(0, 24) + '"' : ''), kind: { eXIf: 'exif', tEXt: 'text', iTXt: 'text', zTXt: 'text', tIME: 'time', iCCP: 'icc' }[c.type] || 'other', hints };
  }
  function pngStrip(b, opts) {
    const { chunks, end } = pngParse(b);
    const out = [b.subarray(0, 8)], removed = [], kept = [];
    for (const c of chunks) {
      if (PNG_KEEP.has(c.type) || (opts.keepIcc && PNG_COLOR.has(c.type))) { out.push(b.subarray(c.start, c.end)); if (!kept.includes(c.type)) kept.push(c.type); continue; }
      const l = pngLabel(b, c);
      removed.push({ kind: l.kind, name: l.name, bytes: c.end - c.start, hints: l.hints });
    }
    return { output: concat(out), removed, kept, trailing: b.length - end };
  }
  function pngVerify(b, opts) {
    let parsed;
    try { parsed = pngParse(b); } catch (e) { return ['output does not parse: ' + e.message]; }
    const left = parsed.chunks.filter((c) => !PNG_KEEP.has(c.type) && !(opts.keepIcc && PNG_COLOR.has(c.type))).map((c) => 'chunk ' + c.type + ' at ' + c.start);
    if (parsed.end !== b.length) left.push((b.length - parsed.end) + ' trailing byte(s) after IEND');
    return left;
  }

  // ---------------------------------------------------------------- WebP
  const WEBP_DROP = { 'exif': 'exif', 'xmp ': 'xmp', 'c2pa': 'c2pa' };
  function webpParse(b) {
    if (detect(b) !== 'webp') fail('Not a WebP');
    const end = 8 + u32le(b, 4);
    if (end > b.length || end < 12) fail('WebP RIFF size is invalid');
    const chunks = []; let i = 12;
    while (i < end) {
      if (i + 8 > end) fail('WebP truncated inside a chunk header');
      const size = u32le(b, i + 4), dataEnd = i + 8 + size;
      if (dataEnd > end) fail('WebP chunk size is invalid at byte ' + i);
      const next = Math.min(dataEnd + (size & 1), end);
      chunks.push({ type: ascii(b, i, 4), start: i, dataStart: i + 8, size, dataEnd, end: next, padded: dataEnd + (size & 1) <= end });
      i = dataEnd + (size & 1);
    }
    if (!chunks.some((c) => ['VP8 ', 'VP8L', 'ANMF', 'ALPH'].includes(c.type))) fail('WebP has no image data');
    return { chunks, end };
  }
  function webpStrip(b) {
    const { chunks, end } = webpParse(b);
    const parts = [], removed = [], kept = [];
    for (const c of chunks) {
      const drop = WEBP_DROP[c.type.toLowerCase()];
      if (drop) {
        removed.push({ kind: drop, name: c.type.trim() + ' chunk', bytes: c.end - c.start,
          hints: drop === 'exif' ? exifHints(b, c.dataStart, c.dataEnd) : drop === 'xmp' ? xmpHints(b, c.dataStart, c.dataEnd) : ['content credentials'] });
        continue;
      }
      let body = b.slice(c.start, c.dataEnd);
      if (c.type === 'VP8X' && c.size >= 10) body[8] &= ~0x0c;            // clear EXIF (0x08) and XMP (0x04) flags
      parts.push(body);
      if (c.size & 1) parts.push(new Uint8Array(1));                       // RIFF pad byte, always present in output
      kept.push(c.type.trim());
    }
    const body = concat(parts), head = new Uint8Array(12);
    head.set([0x52, 0x49, 0x46, 0x46], 0); head.set([0x57, 0x45, 0x42, 0x50], 8);
    const size = 4 + body.length;
    head[4] = size & 255; head[5] = (size >>> 8) & 255; head[6] = (size >>> 16) & 255; head[7] = (size >>> 24) & 255;
    return { output: concat([head, body]), removed, kept, trailing: b.length - end };
  }
  function webpVerify(b) {
    let parsed;
    try { parsed = webpParse(b); } catch (e) { return ['output does not parse: ' + e.message]; }
    const left = [];
    for (const c of parsed.chunks) {
      if (WEBP_DROP[c.type.toLowerCase()]) left.push('chunk ' + c.type.trim() + ' at ' + c.start);
      if (c.type === 'VP8X' && c.size >= 10 && (b[c.dataStart] & 0x0c)) left.push('VP8X still advertises EXIF/XMP');
    }
    if (parsed.end !== b.length) left.push((b.length - parsed.end) + ' trailing byte(s) after the RIFF data');
    return left;
  }

  const FORMATS = { jpeg: [jpegStrip, jpegVerify], png: [pngStrip, pngVerify], webp: [webpStrip, webpVerify] };
  function strip(bytes, options) {
    const opts = Object.assign({ keepIcc: false }, options);
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const format = detect(b);
    if (!format) fail('Unsupported file: only JPEG, PNG and WebP are handled');
    const r = FORMATS[format][0](b, opts);
    return Object.assign({ format, inputBytes: b.length, outputBytes: r.output.length }, r);
  }
  function verify(bytes, format, options) {
    const opts = Object.assign({ keepIcc: false }, options);
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (!FORMATS[format] || detect(b) !== format) return { ok: false, leftovers: ['output is not a valid ' + format + ' file'] };
    const leftovers = FORMATS[format][1](b, opts);
    return { ok: leftovers.length === 0, leftovers };
  }
  /** strip + verify. Throws unless the re-parsed output has zero metadata. */
  function scrub(bytes, options) {
    const r = strip(bytes, options);
    r.verification = verify(r.output, r.format, options);
    if (!r.verification.ok) fail('Verification failed, nothing was produced: ' + r.verification.leftovers.join('; '));
    return r;
  }
  root.MetadataScrubber = { detect, strip, verify, scrub, crc32 };
})(typeof globalThis !== 'undefined' ? globalThis : this);
