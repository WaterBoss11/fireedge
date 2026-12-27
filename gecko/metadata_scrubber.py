#!/usr/bin/env python3
"""[NEW DRAFT] Offline image metadata scrubber (JPEG / PNG / WebP). Standard library only, no network.

Python twin of tools/metadata_scrubber.js: same rules, byte-identical output (tested against the JS version).
Lossless: pixel data is never decoded or re-encoded; metadata containers are dropped and the output is re-parsed.

  JPEG  drops APP1-APP15 and COM (EXIF, GPS, XMP, IPTC, ICC, MPF, C2PA/JUMBF), JFIF/JFXX thumbnails, bytes after EOI.
        keeps the 12-byte Adobe APP14 colour flag (without it CMYK/YCCK decode wrongly).
  PNG   keeps IHDR, PLTE, IDAT, IEND, tRNS only (so gAMA/iCCP/pHYs, tIME, text, eXIf and APNG chunks go).
  WebP  drops EXIF, XMP and C2PA chunks, clears the VP8X flags, rewrites the RIFF size.
--keep-icc keeps the colour profile (JPEG ICC APP2; PNG iCCP, sRGB, gAMA, cHRM).

Not covered: data hidden inside pixels (watermarks, steganography), sensor noise patterns, file names, file-system dates.

  python3 gecko/metadata_scrubber.py photo.jpg                 # writes photo-clean.jpg, prints what was removed
  python3 gecko/metadata_scrubber.py --check photo.jpg         # report only, writes nothing; exit 1 if metadata present
  python3 gecko/metadata_scrubber.py -o out.png in.png --json
Exit: 0 ok (clean/cleaned), 1 metadata found with --check, 2 bad input or verification failure.
"""
import argparse
import json
import os
import struct
import sys
import tempfile
import zlib

MAX_BYTES = 100 * 1024 * 1024


class ScrubError(Exception):
    pass


def _fail(msg):
    raise ScrubError(msg)


def detect(b):
    if len(b) >= 3 and b[0] == 0xFF and b[1] == 0xD8 and b[2] == 0xFF:
        return "jpeg"
    if b[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "webp"
    return None


# ------------------------------------------------------------------ hints (advisory, never raise)
def _exif_hints(b, s, e):
    out = []
    try:
        if b[s:s + 6] == b"Exif\0\0":
            s += 6
        order = b[s:s + 2]
        if order not in (b"II", b"MM"):
            return out
        le = order == b"II"
        r16 = lambda o: struct.unpack_from("<H" if le else ">H", b, o)[0]
        r32 = lambda o: struct.unpack_from("<I" if le else ">I", b, o)[0]
        seen = set()

        def walk(ifd, depth):
            if depth > 3 or ifd in seen or ifd + 2 > e - s:
                return
            seen.add(ifd)
            n = r16(s + ifd)
            for i in range(min(n, 200)):
                o = s + ifd + 2 + i * 12
                if o + 12 > e:
                    break
                tag = r16(o)
                if tag == 0x8825:
                    out.append("GPS location")
                elif tag in (0x010F, 0x0110):
                    out.append("camera make/model")
                elif tag in (0x0132, 0x9003):
                    out.append("timestamp")
                elif tag in (0x013B, 0x8298, 0xA430):
                    out.append("author/copyright")
                elif tag == 0x0131:
                    out.append("software")
                elif tag in (0xA431, 0xA435):
                    out.append("serial number")
                elif tag == 0x8769:
                    walk(r32(o + 8), depth + 1)

        walk(r32(s + 4), 0)
    except Exception:
        pass
    seen_h, uniq = set(), []
    for h in out:
        if h not in seen_h:
            seen_h.add(h)
            uniq.append(h)
    return uniq


def _xmp_hints(b, s, e):
    import re
    text = b[s:min(e, s + 65536)].decode("latin-1")
    out = []
    if re.search(r"GPSLatitude|exif:GPS", text):
        out.append("GPS location")
    if re.search(r"photoshop:|xmp:CreatorTool|tiff:Make|tiff:Model", text):
        out.append("editing/camera info")
    if re.search(r"dc:creator|xmpRights|Iptc4xmp", text):
        out.append("author/rights")
    return out


def _item(kind, name, nbytes, hints):
    return {"kind": kind, "name": name, "bytes": nbytes, "hints": hints}


# ------------------------------------------------------------------ JPEG
def _jpeg_parse(b):
    if not (len(b) >= 4 and b[0] == 0xFF and b[1] == 0xD8):
        _fail("Not a JPEG: missing SOI")
    segs = [{"marker": 0xD8, "start": 0, "end": 2}]
    i = 2
    sof = sos = False
    while True:
        if i + 1 >= len(b):
            _fail("JPEG truncated: no EOI")
        if b[i] != 0xFF:
            _fail("JPEG corrupt: expected a marker at byte %d" % i)
        while i + 1 < len(b) and b[i + 1] == 0xFF:
            i += 1
        if i + 1 >= len(b):
            _fail("JPEG truncated: no EOI")
        m = b[i + 1]
        if m == 0xD9:
            segs.append({"marker": m, "start": i, "end": i + 2})
            i += 2
            break
        if m in (0x00, 0x01) or 0xD0 <= m <= 0xD8:
            _fail("JPEG corrupt: unexpected marker FF%x at byte %d" % (m, i))
        if i + 4 > len(b):
            _fail("JPEG truncated inside a segment header")
        ln = (b[i + 2] << 8) | b[i + 3]
        if ln < 2 or i + 2 + ln > len(b):
            _fail("JPEG segment length is invalid at byte %d" % i)
        seg = {"marker": m, "start": i, "end": i + 2 + ln, "ds": i + 4}
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            sof = True
        if m == 0xDA:
            j = seg["end"]
            while j + 1 < len(b):
                if b[j] != 0xFF:
                    j += 1
                    continue
                n = b[j + 1]
                if n == 0x00 or 0xD0 <= n <= 0xD7:
                    j += 2
                    continue
                if n == 0xFF:
                    j += 1
                    continue
                break
            if j + 1 >= len(b):
                _fail("JPEG truncated inside scan data")
            seg["end"] = j
            sos = True
        segs.append(seg)
        i = seg["end"]
    if not sof or not sos:
        _fail("JPEG has no image data")
    return segs, i


def _printable(b):
    return "".join(chr(c) for c in b if 0x20 <= c <= 0x7E)


def _jpeg_meta_marker(m):
    return m == 0xFE or 0xE1 <= m <= 0xEF


def _is_adobe(b, seg):
    return seg["marker"] == 0xEE and seg["end"] - seg["ds"] <= 14 and b[seg["ds"]:seg["ds"] + 5] == b"Adobe"


def _is_icc(b, seg):
    return seg["marker"] == 0xE2 and b[seg["ds"]:seg["ds"] + 11] == b"ICC_PROFILE"


def _jpeg_label(b, seg):
    ident = b[seg["ds"]:min(seg["ds"] + 32, seg["end"])]
    m = seg["marker"]
    if m == 0xFE:
        return ("comment", "COM (comment)", [])
    base = "APP%d" % (m - 0xE0)
    if ident.startswith(b"Exif\0"):
        return ("exif", base + " EXIF", _exif_hints(b, seg["ds"], seg["end"]))
    if ident.startswith(b"http://ns.adobe.com/xap/"):
        return ("xmp", base + " XMP", _xmp_hints(b, seg["ds"], seg["end"]))
    if ident.startswith(b"http://ns.adobe.com/xmp/extension"):
        return ("xmp", base + " XMP extension", [])
    if ident.startswith(b"Photoshop 3.0"):
        return ("iptc", base + " IPTC/Photoshop", ["author/caption/location text"])
    if ident.startswith(b"ICC_PROFILE"):
        return ("icc", base + " ICC colour profile", [])
    if ident.startswith(b"MPF\0"):
        return ("mpf", base + " multi-picture (MPF)", ["embedded extra images"])
    if m == 0xEB and ident.startswith(b"JP"):
        return ("c2pa", base + " JUMBF/C2PA", ["content credentials"])
    if ident.startswith(b"FPXR"):
        return ("other", base + " FlashPix", [])
    return ("app", base + " (" + (_printable(ident)[:12] or "unknown") + ")", [])


def _jpeg_strip(b, keep_icc):
    segs, end = _jpeg_parse(b)
    out, removed, kept = [], [], []
    for seg in segs:
        ln = seg["end"] - seg["start"]
        m = seg["marker"]
        if m == 0xE0:
            ident = b[seg["ds"]:min(seg["ds"] + 5, seg["end"])]
            if ident == b"JFIF\0":
                payload = seg["end"] - seg["ds"]
                if payload > 14 and (b[seg["ds"] + 12] or b[seg["ds"] + 13]):
                    head = bytearray(b[seg["start"]:seg["ds"] + 14])
                    head[2], head[3] = 0, 16
                    head[-2], head[-1] = 0, 0
                    out.append(bytes(head))
                    removed.append(_item("thumbnail", "APP0 JFIF embedded thumbnail", ln - len(head), ["small copy of the image"]))
                else:
                    out.append(b[seg["start"]:seg["end"]])
                kept.append("APP0 JFIF")
                continue
            if ident == b"JFXX\0":
                removed.append(_item("thumbnail", "APP0 JFXX thumbnail", ln, ["small copy of the image"]))
                continue
            removed.append(_item("app", "APP0 (" + _printable(ident) + ")", ln, []))
            continue
        if _jpeg_meta_marker(m):
            if _is_adobe(b, seg):
                kept.append("APP14 Adobe colour flag")
                out.append(b[seg["start"]:seg["end"]])
                continue
            if keep_icc and _is_icc(b, seg):
                kept.append("APP2 ICC colour profile")
                out.append(b[seg["start"]:seg["end"]])
                continue
            kind, name, hints = _jpeg_label(b, seg)
            removed.append(_item(kind, name, ln, hints))
            continue
        out.append(b[seg["start"]:seg["end"]])
    return b"".join(out), removed, kept, len(b) - end


def _jpeg_verify(b, keep_icc):
    try:
        segs, end = _jpeg_parse(b)
    except ScrubError as e:
        return ["output does not parse: %s" % e]
    left = []
    for seg in segs:
        m = seg["marker"]
        if _jpeg_meta_marker(m) and not _is_adobe(b, seg) and not (keep_icc and _is_icc(b, seg)):
            left.append("segment FF%02X at %d" % (m, seg["start"]))
        if m == 0xE0:
            ident = b[seg["ds"]:min(seg["ds"] + 5, seg["end"])]
            if ident == b"JFXX\0":
                left.append("JFXX thumbnail at %d" % seg["start"])
            if ident == b"JFIF\0" and (seg["end"] - seg["ds"] > 14 or b[seg["ds"] + 12] or b[seg["ds"] + 13]):
                left.append("JFIF thumbnail at %d" % seg["start"])
    if end != len(b):
        left.append("%d trailing byte(s) after EOI" % (len(b) - end))
    return left


# ------------------------------------------------------------------ PNG
PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS"}
PNG_COLOR = {b"iCCP", b"sRGB", b"gAMA", b"cHRM"}


def _png_parse(b):
    if detect(b) != "png":
        _fail("Not a PNG")
    chunks, i = [], 8
    while i < len(b):
        if i + 12 > len(b):
            _fail("PNG truncated inside a chunk header")
        ln = struct.unpack_from(">I", b, i)[0]
        if ln > 0x7FFFFFFF or i + 12 + ln > len(b):
            _fail("PNG chunk length is invalid at byte %d" % i)
        typ = b[i + 4:i + 8]
        if not all(65 <= c <= 90 or 97 <= c <= 122 for c in typ):
            _fail("PNG chunk type is invalid at byte %d" % i)
        if zlib.crc32(b[i + 4:i + 8 + ln]) & 0xFFFFFFFF != struct.unpack_from(">I", b, i + 8 + ln)[0]:
            _fail("PNG chunk %s has a bad CRC" % typ.decode("latin-1"))
        chunks.append({"type": typ, "start": i, "ds": i + 8, "len": ln, "end": i + 12 + ln})
        i += 12 + ln
        if typ == b"IEND":
            break
    if not chunks or chunks[0]["type"] != b"IHDR":
        _fail("PNG does not start with IHDR")
    if chunks[-1]["type"] != b"IEND":
        _fail("PNG has no IEND")
    if not any(c["type"] == b"IDAT" for c in chunks):
        _fail("PNG has no image data")
    return chunks, i


def _png_strip(b, keep_icc):
    chunks, end = _png_parse(b)
    out, removed, kept = [b[:8]], [], []
    for c in chunks:
        t = c["type"]
        if t in PNG_KEEP or (keep_icc and t in PNG_COLOR):
            out.append(b[c["start"]:c["end"]])
            name = t.decode("latin-1")
            if name not in kept:
                kept.append(name)
            continue
        name = t.decode("latin-1")
        text = ""
        if t in (b"tEXt", b"iTXt", b"zTXt"):
            text = b[c["ds"]:c["ds"] + min(c["len"], 80)].split(b"\0")[0].decode("latin-1")
        if t == b"eXIf":
            hints = _exif_hints(b, c["ds"], c["ds"] + c["len"])
        elif "XML:com.adobe.xmp" in text:
            hints = _xmp_hints(b, c["ds"], c["ds"] + c["len"])
        else:
            hints = []
        kind = {b"eXIf": "exif", b"tEXt": "text", b"iTXt": "text", b"zTXt": "text", b"tIME": "time", b"iCCP": "icc"}.get(t, "other")
        label = name + (' "%s"' % _printable(text.encode("latin-1"))[:24] if text else "")
        removed.append(_item(kind, label, c["end"] - c["start"], hints))
    return b"".join(out), removed, kept, len(b) - end


def _png_verify(b, keep_icc):
    try:
        chunks, end = _png_parse(b)
    except ScrubError as e:
        return ["output does not parse: %s" % e]
    left = ["chunk %s at %d" % (c["type"].decode("latin-1"), c["start"]) for c in chunks
            if c["type"] not in PNG_KEEP and not (keep_icc and c["type"] in PNG_COLOR)]
    if end != len(b):
        left.append("%d trailing byte(s) after IEND" % (len(b) - end))
    return left


# ------------------------------------------------------------------ WebP
WEBP_DROP = {b"exif": "exif", b"xmp ": "xmp", b"c2pa": "c2pa"}


def _webp_parse(b):
    if detect(b) != "webp":
        _fail("Not a WebP")
    end = 8 + struct.unpack_from("<I", b, 4)[0]
    if end > len(b) or end < 12:
        _fail("WebP RIFF size is invalid")
    chunks, i = [], 12
    while i < end:
        if i + 8 > end:
            _fail("WebP truncated inside a chunk header")
        size = struct.unpack_from("<I", b, i + 4)[0]
        data_end = i + 8 + size
        if data_end > end:
            _fail("WebP chunk size is invalid at byte %d" % i)
        chunks.append({"type": b[i:i + 4], "start": i, "ds": i + 8, "size": size, "de": data_end,
                       "end": min(data_end + (size & 1), end)})
        i = data_end + (size & 1)
    if not any(c["type"] in (b"VP8 ", b"VP8L", b"ANMF", b"ALPH") for c in chunks):
        _fail("WebP has no image data")
    return chunks, end


def _webp_strip(b, keep_icc):
    chunks, end = _webp_parse(b)
    parts, removed, kept = [], [], []
    for c in chunks:
        drop = WEBP_DROP.get(c["type"].lower())
        if drop:
            hints = _exif_hints(b, c["ds"], c["de"]) if drop == "exif" else _xmp_hints(b, c["ds"], c["de"]) if drop == "xmp" else ["content credentials"]
            removed.append(_item(drop, c["type"].decode("latin-1").strip() + " chunk", c["end"] - c["start"], hints))
            continue
        body = bytearray(b[c["start"]:c["de"]])
        if c["type"] == b"VP8X" and c["size"] >= 10:
            body[8] &= ~0x0C & 0xFF
        parts.append(bytes(body))
        if c["size"] & 1:
            parts.append(b"\0")
        kept.append(c["type"].decode("latin-1").strip())
    body = b"".join(parts)
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body, removed, kept, len(b) - end


def _webp_verify(b, keep_icc):
    try:
        chunks, end = _webp_parse(b)
    except ScrubError as e:
        return ["output does not parse: %s" % e]
    left = []
    for c in chunks:
        if c["type"].lower() in WEBP_DROP:
            left.append("chunk %s at %d" % (c["type"].decode("latin-1").strip(), c["start"]))
        if c["type"] == b"VP8X" and c["size"] >= 10 and b[c["ds"]] & 0x0C:
            left.append("VP8X still advertises EXIF/XMP")
    if end != len(b):
        left.append("%d trailing byte(s) after the RIFF data" % (len(b) - end))
    return left


_FORMATS = {"jpeg": (_jpeg_strip, _jpeg_verify), "png": (_png_strip, _png_verify), "webp": (_webp_strip, _webp_verify)}


def strip(data, keep_icc=False):
    b = bytes(data)
    fmt = detect(b)
    if not fmt:
        _fail("Unsupported file: only JPEG, PNG and WebP are handled")
    output, removed, kept, trailing = _FORMATS[fmt][0](b, keep_icc)
    return {"format": fmt, "inputBytes": len(b), "outputBytes": len(output), "output": output,
            "removed": removed, "kept": kept, "trailing": trailing}


def verify(data, fmt, keep_icc=False):
    b = bytes(data)
    if fmt not in _FORMATS or detect(b) != fmt:
        return {"ok": False, "leftovers": ["output is not a valid %s file" % fmt]}
    left = _FORMATS[fmt][1](b, keep_icc)
    return {"ok": not left, "leftovers": left}


def scrub(data, keep_icc=False):
    """strip + verify; raises ScrubError unless the re-parsed output has zero metadata."""
    r = strip(data, keep_icc)
    r["verification"] = verify(r["output"], r["format"], keep_icc)
    if not r["verification"]["ok"]:
        _fail("Verification failed, nothing was produced: " + "; ".join(r["verification"]["leftovers"]))
    return r


# ------------------------------------------------------------------ CLI
def _default_out(path, fmt):
    base, ext = os.path.splitext(path)
    return base + "-clean" + (ext or "." + ("jpg" if fmt == "jpeg" else fmt))


def _write_atomic(path, data):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".scrub-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline lossless image metadata scrubber (JPEG/PNG/WebP).")
    ap.add_argument("input")
    ap.add_argument("-o", "--output", help="output path (default: <name>-clean.<ext>)")
    ap.add_argument("--check", action="store_true", help="report only; exit 1 if metadata is present")
    ap.add_argument("--keep-icc", action="store_true", help="keep the colour profile")
    ap.add_argument("--json", action="store_true", help="machine-readable report")
    args = ap.parse_args(argv)
    try:
        if os.path.getsize(args.input) > MAX_BYTES:
            raise ScrubError("File is larger than 100 MB")
        with open(args.input, "rb") as f:
            data = f.read()
        r = scrub(data, args.keep_icc)
    except (OSError, ScrubError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    found = bool(r["removed"] or r["trailing"])
    report = {k: r[k] for k in ("format", "inputBytes", "outputBytes", "removed", "kept", "trailing")}
    report["verified"] = True
    if not args.check:
        out = args.output or _default_out(args.input, r["format"])
        if os.path.abspath(out) == os.path.abspath(args.input):
            print("error: refusing to overwrite the input; choose another -o", file=sys.stderr)
            return 2
        try:
            _write_atomic(out, r["output"])
        except OSError as e:
            print("error: %s" % e, file=sys.stderr)
            return 2
        report["output"] = out
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("%s: %s" % (args.input, r["format"].upper()))
        for it in r["removed"]:
            print("  removed %-34s %7d B  %s" % (it["name"], it["bytes"], ", ".join(it["hints"])))
        if r["trailing"]:
            print("  removed trailing data                %7d B" % r["trailing"])
        if not found:
            print("  no metadata found")
        print("  kept: %s" % (", ".join(r["kept"]) or "image data only"))
        print("  verified: re-parsed output has no metadata (%d -> %d bytes)" % (r["inputBytes"], r["outputBytes"]))
        if not args.check:
            print("  wrote %s" % report["output"])
    return 1 if (args.check and found) else 0


if __name__ == "__main__":
    sys.exit(main())
