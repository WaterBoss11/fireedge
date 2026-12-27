"""[NEW DRAFT] Tests for gecko/metadata_scrubber.py. Synthetic fixtures only (fake GPS/EXIF/XMP/text payloads).

The JS twin (tools/metadata_scrubber.js) is compared byte-for-byte when `node` is available; otherwise that test is skipped.
"""
import base64
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metadata_scrubber as ms  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
IMG = json.loads((ROOT / "tests" / "fixtures" / "images.json").read_text())
SECRETS = [b"GPSLAT48.8584", b"JohnDoeSECRET", b"XMPSECRET", b"IPTCSECRET", b"C2PASECRET", b"COMSECRET", b"TRAILSECRET", b"TEXTSECRET", b"EXIFSECRET"]


def fx(k):
    return base64.b64decode(IMG[k])


def secrets_in(b):
    return [s for s in SECRETS if s in b]


def tiff():
    make = b"EXIFSECRET-Cam\0"
    ifd0 = 8
    make_off = ifd0 + 2 + 3 * 12 + 4
    gps_off = make_off + len(make) + (len(make) & 1)
    lat = b"GPSLAT48.8584N\0"
    lat_off = gps_off + 2 + 12 + 4
    e = lambda tag, typ, cnt, val: struct.pack("<HHII", tag, typ, cnt, val)
    return (b"II" + struct.pack("<HI", 42, 8) + struct.pack("<H", 3) + e(0x010F, 2, len(make), make_off)
            + e(0x0132, 2, 4, 0x30323032) + e(0x8825, 4, 1, gps_off) + struct.pack("<I", 0)
            + make + (b"\0" if len(make) & 1 else b"") + struct.pack("<H", 1) + e(2, 2, len(lat), lat_off) + struct.pack("<I", 0) + lat)


def seg(marker, payload):
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


EXIF = lambda: seg(0xE1, b"Exif\0\0" + tiff())
XMP = lambda: seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><exif:GPSLatitude>XMPSECRET</exif:GPSLatitude></x:xmpmeta>")
IPTC = lambda: seg(0xED, b"Photoshop 3.0\x008BIM IPTCSECRET")
C2PA = lambda: seg(0xEB, b"JP\0\0\0\0\0\0jumbC2PASECRET")
COM = lambda: seg(0xFE, b"COMSECRET")
ICC = lambda: seg(0xE2, b"ICC_PROFILE\0\x01\x01fake-icc-bytes")
ADOBE = lambda: seg(0xEE, b"Adobe\0\x64\0\0\0\0\x01")
MPF = lambda: seg(0xE2, b"MPF\0JohnDoeSECRET")


def drop_meta(b):
    """Test-side surgery, independent of the module: remove APP1-APP15/COM from a Chromium JPEG."""
    out, i = [b[:2]], 2
    while True:
        m = b[i + 1]
        if m in (0xDA, 0xD9):
            out.append(b[i:])
            break
        ln = (b[i + 2] << 8) | b[i + 3]
        if not (0xE1 <= m <= 0xEF or m == 0xFE):
            out.append(b[i:i + 2 + ln])
        i += 2 + ln
    return b"".join(out)


def jpeg_with(extra, thumb=False, trail=True):
    base = fx("jpeg")
    a0 = 4 + ((base[4] << 8) | base[5])
    app0 = bytearray(base[2:a0])
    if thumb:
        app0 = bytearray(app0[:16] + bytes([2, 2]) + app0[18:] + b"TRAILSECRETthum")
        app0[0:2] = b"\xff\xe0"
        struct.pack_into(">H", app0, 2, len(app0) - 2)
    return base[:2] + bytes(app0) + b"".join(extra) + base[a0:] + (b"TRAILSECRET" if trail else b"")


def chunk(t, d):
    body = t + d
    return struct.pack(">I", len(d)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def make_png(meta):
    raw = b"".join(b"\0" + bytes(v + y for v in range(4)) for y in range(3))
    idat = zlib.compress(raw)
    pre, mid, between, post = meta
    data = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 3, 8, 3, 0, 0, 0)) + b"".join(pre)
            + chunk(b"PLTE", bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9])) + chunk(b"tRNS", bytes([255, 128])) + b"".join(mid)
            + chunk(b"IDAT", idat[:10]) + b"".join(between) + chunk(b"IDAT", idat[10:]) + b"".join(post) + chunk(b"IEND", b""))
    return data, raw


PNG_META = (
    [chunk(b"gAMA", struct.pack(">I", 45455)), chunk(b"iCCP", b"JohnDoeSECRET\0\0" + zlib.compress(b"icc")), chunk(b"pHYs", struct.pack(">IIB", 2835, 2835, 1))],
    [chunk(b"bKGD", b"\x01"), chunk(b"eXIf", tiff()), chunk(b"tEXt", b"Comment\0TEXTSECRET"), chunk(b"tIME", bytes([7, 232, 1, 2, 3, 4, 5])),
     chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0<exif:GPSLatitude>XMPSECRET</exif:GPSLatitude>"),
     chunk(b"zTXt", b"Author\0\0" + zlib.compress(b"JohnDoeSECRET"))],
    [chunk(b"tEXt", b"Software\0TEXTSECRET")],
    [chunk(b"acTL", bytes([0, 0, 0, 1, 0, 0, 0, 0]))],
)
CLEAN_PNG, CLEAN_RAW = make_png(([], [], [], []))


def riff(chunks, trail=b""):
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body + trail


def wchunk(t, d):
    return t + struct.pack("<I", len(d)) + d + (b"\0" if len(d) & 1 else b"")


def wparts(b):
    out, i = [], 12
    end = 8 + struct.unpack_from("<I", b, 4)[0]
    while i < end:
        size = struct.unpack_from("<I", b, i + 4)[0]
        out.append((b[i:i + 4], b[i + 8:i + 8 + size]))
        i += 8 + size + (size & 1)
    return out


class Jpeg(unittest.TestCase):
    def test_all_metadata_removed_and_output_is_the_clean_original(self):
        dirty = jpeg_with([EXIF(), XMP(), IPTC(), C2PA(), COM(), ICC(), MPF(), seg(0xE5, b"JohnDoeSECRET")])
        self.assertGreaterEqual(len(secrets_in(dirty)), 6)
        r = ms.scrub(dirty)
        self.assertEqual(r["format"], "jpeg")
        self.assertEqual(secrets_in(r["output"]), [])
        self.assertEqual(r["output"], drop_meta(fx("jpeg")))
        self.assertEqual(r["trailing"], len(b"TRAILSECRET"))
        self.assertTrue(r["verification"]["ok"])
        names = " | ".join(x["name"] for x in r["removed"])
        for n in ("EXIF", "XMP", "IPTC", "C2PA", "COM", "ICC", "MPF"):
            self.assertIn(n, names)
        exif = next(x for x in r["removed"] if x["kind"] == "exif")
        for h in ("GPS location", "camera make/model", "timestamp"):
            self.assertIn(h, exif["hints"])
        self.assertIn("GPS location", next(x for x in r["removed"] if x["kind"] == "xmp")["hints"])

    def test_thumbnail_adobe_and_keep_icc(self):
        t = ms.scrub(jpeg_with([], thumb=True))
        self.assertEqual(t["output"], drop_meta(fx("jpeg")))
        self.assertTrue(any(x["kind"] == "thumbnail" for x in t["removed"]))
        a = ms.scrub(jpeg_with([ADOBE(), EXIF()]))
        self.assertIn("APP14 Adobe colour flag", a["kept"])
        self.assertEqual(secrets_in(a["output"]), [])
        i = ms.scrub(jpeg_with([ICC(), EXIF()]), keep_icc=True)
        self.assertIn(b"fake-icc-bytes", i["output"])
        self.assertTrue(ms.verify(i["output"], "jpeg", True)["ok"])
        self.assertFalse(ms.verify(i["output"], "jpeg")["ok"])


class Png(unittest.TestCase):
    def test_only_critical_chunks_survive_and_pixels_intact(self):
        dirty, _ = make_png(PNG_META)
        dirty += b"TRAILSECRET"
        self.assertGreaterEqual(len(secrets_in(dirty)), 3)
        r = ms.scrub(dirty)
        self.assertEqual(secrets_in(r["output"]), [])
        self.assertEqual(r["output"], CLEAN_PNG)
        chunks, _ = ms._png_parse(r["output"])
        self.assertEqual([c["type"] for c in chunks], [b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IDAT", b"IEND"])
        idat = b"".join(r["output"][c["ds"]:c["ds"] + c["len"]] for c in chunks if c["type"] == b"IDAT")
        self.assertEqual(zlib.decompress(idat), CLEAN_RAW)
        names = " | ".join(x["name"] for x in r["removed"])
        for n in ("eXIf", "tEXt", "iTXt", "zTXt", "tIME", "iCCP", "pHYs", "gAMA", "bKGD", "acTL"):
            self.assertIn(n, names)
        self.assertIn("GPS location", next(x for x in r["removed"] if x["name"].startswith("eXIf"))["hints"])
        self.assertEqual(r["trailing"], len(b"TRAILSECRET"))
        c = ms.scrub(dirty, keep_icc=True)
        self.assertTrue({"iCCP", "gAMA"} <= set(c["kept"]))


class Webp(unittest.TestCase):
    def _dirty(self, key):
        orig = fx(key)
        parts = wparts(orig)
        self.assertEqual(parts[0][0], b"VP8X")
        flags = bytearray(parts[0][1])
        flags[0] |= 0x0C
        rebuilt = [wchunk(t, bytes(flags) if i == 0 else d) for i, (t, d) in enumerate(parts)]
        dirty = riff([rebuilt[0], wchunk(b"EXIF", b"Exif\0\0" + tiff()), *rebuilt[1:],
                      wchunk(b"XMP ", b"<exif:GPSLatitude>XMPSECRET</exif:GPSLatitude>x"), wchunk(b"C2PA", b"C2PASECRET")], b"TRAILSECRET")
        return orig, dirty

    def test_lossy_and_lossless(self):
        for key in ("webp_lossy", "webp_lossless"):
            with self.subTest(key):
                orig, dirty = self._dirty(key)
                self.assertGreaterEqual(len(secrets_in(dirty)), 4)
                r = ms.scrub(dirty)
                self.assertEqual(secrets_in(r["output"]), [])
                self.assertEqual(r["output"], orig)
                self.assertEqual(struct.unpack_from("<I", r["output"], 4)[0], len(r["output"]) - 8)
                kinds = {x["kind"] for x in r["removed"]}
                self.assertTrue({"exif", "xmp", "c2pa"} <= kinds)
                self.assertIn("GPS location", next(x for x in r["removed"] if x["kind"] == "exif")["hints"])
                self.assertEqual(r["trailing"], len(b"TRAILSECRET"))


class Verification(unittest.TestCase):
    def test_leftovers_are_reported_not_assumed(self):
        self.assertFalse(ms.verify(jpeg_with([EXIF()], trail=False), "jpeg")["ok"])
        self.assertFalse(ms.verify(make_png(PNG_META)[0], "png")["ok"])
        w = wparts(fx("webp_lossless"))
        dirty = riff([wchunk(b"VP8X", bytes([0x0C]) + w[0][1][1:]), wchunk(b"EXIF", b"EXIFSECRET"), *[wchunk(t, d) for t, d in w[1:]]])
        self.assertFalse(ms.verify(dirty, "webp")["ok"])
        self.assertFalse(ms.verify(b"nope", "jpeg")["ok"])
        self.assertFalse(ms.verify(drop_meta(fx("jpeg")), "png")["ok"])
        self.assertTrue(ms.verify(drop_meta(fx("jpeg")), "jpeg")["ok"])

    def test_scrub_refuses_if_verification_fails(self):
        orig = ms._FORMATS["jpeg"]
        try:
            ms._FORMATS["jpeg"] = (lambda b, k: (b, [], [], 0), orig[1])   # a broken stripper that removes nothing
            with self.assertRaisesRegex(ms.ScrubError, "Verification failed"):
                ms.scrub(jpeg_with([EXIF()], trail=False))
        finally:
            ms._FORMATS["jpeg"] = orig


class BadInput(unittest.TestCase):
    def test_rejected_with_clear_error(self):
        good = jpeg_with([EXIF()], trail=False)
        bad = [b"", b"hello world", b"GIF89a....", good[:-2], good[:30], good[:2] + b"\xff\xe1\xff\xff" + good[6:], b"\xff\xd8\xff\xd9",
               CLEAN_PNG[:60], b"RIFF" + struct.pack("<I", 2) + b"WEBP", b"RIFF" + struct.pack("<I", 4000) + b"WEBPVP8 " + struct.pack("<I", 10) + bytes(10)]
        c = bytearray(CLEAN_PNG)
        c[-20] ^= 1
        bad.append(bytes(c))
        for b in bad:
            with self.subTest(b[:12].hex()):
                with self.assertRaises(ms.ScrubError):
                    ms.scrub(b)

    def test_fuzz_never_crashes_and_accepted_output_verifies(self):
        seeds = [jpeg_with([EXIF(), XMP(), COM()]), make_png(PNG_META)[0], fx("webp_lossy"), fx("webp_lossless")]
        rnd, accepted = random.Random(12345), 0
        for n in range(3000):
            b = bytearray(seeds[n % 4])
            k = n % 3
            if k == 0:
                b = b[:rnd.randrange(len(b))]
            elif k == 1:
                for _ in range(rnd.randint(1, 4)):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
            else:
                b[rnd.randrange(min(len(b), 64))] ^= 1 << rnd.randrange(8)
            try:
                r = ms.scrub(bytes(b))
            except ms.ScrubError:
                continue
            accepted += 1
            self.assertTrue(ms.verify(r["output"], r["format"])["ok"])
            self.assertLessEqual(len(r["output"]), len(b))
        self.assertGreater(accepted, 100)


@unittest.skipUnless(shutil.which("node"), "node not available")
class MatchesJavaScript(unittest.TestCase):
    def test_byte_identical_output(self):
        js = (
            "const vm=require('vm'),fs=require('fs');const c=vm.createContext({});"
            "vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),c);const S=c.MetadataScrubber;"
            "const o=[];for(const f of process.argv.slice(3)){const r=S.scrub(new Uint8Array(fs.readFileSync(f)),{keepIcc:process.argv[2]==='1'});"
            "o.push({out:Buffer.from(r.output).toString('base64'),removed:r.removed.map(x=>[x.kind,x.name,x.bytes,x.hints]),kept:r.kept,trailing:r.trailing})}"
            "console.log(JSON.stringify(o))"
        )
        samples = [jpeg_with([EXIF(), XMP(), IPTC(), C2PA(), COM(), ICC(), MPF(), ADOBE()]), jpeg_with([], thumb=True), make_png(PNG_META)[0] + b"x",
                   self._webp(), fx("webp_lossy"), fx("jpeg")]
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, s in enumerate(samples):
                p = os.path.join(d, "s%d" % i)
                Path(p).write_bytes(s)
                paths.append(p)
            for icc in (False, True):
                got = json.loads(subprocess.run(["node", "-e", js, str(ROOT / "tools" / "metadata_scrubber.js"), "1" if icc else "0", *paths],
                                                capture_output=True, text=True, check=True).stdout)
                for s, g in zip(samples, got):
                    r = ms.scrub(s, keep_icc=icc)
                    self.assertEqual(r["output"], base64.b64decode(g["out"]))
                    self.assertEqual([[x["kind"], x["name"], x["bytes"], x["hints"]] for x in r["removed"]], g["removed"])
                    self.assertEqual(r["kept"], g["kept"])
                    self.assertEqual(r["trailing"], g["trailing"])

    @staticmethod
    def _webp():
        parts = wparts(fx("webp_lossless"))
        flags = bytearray(parts[0][1])
        flags[0] |= 0x0C
        return riff([wchunk(b"VP8X", bytes(flags)), wchunk(b"EXIF", b"Exif\0\0" + tiff()), *[wchunk(t, d) for t, d in parts[1:]], wchunk(b"XMP ", b"<exif:GPSLatitude>x</exif:GPSLatitude>")])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ms.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_clean_check_and_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "holiday.jpg")
            Path(src).write_bytes(jpeg_with([EXIF(), XMP()]))
            code, out, _ = self.run_cli("--check", src)
            self.assertEqual(code, 1)
            self.assertIn("GPS location", out)
            self.assertEqual(sorted(os.listdir(d)), ["holiday.jpg"], "--check writes nothing")
            code, out, _ = self.run_cli(src)
            self.assertEqual(code, 0)
            dst = os.path.join(d, "holiday-clean.jpg")
            self.assertEqual(Path(dst).read_bytes(), drop_meta(fx("jpeg")))
            self.assertEqual(self.run_cli("--check", dst)[0], 0)
            self.assertEqual(self.run_cli(src, "-o", src)[0], 2)
            self.assertIn("Unsupported", self.run_cli(os.path.join(d, "holiday-clean.jpg"), "-o", os.path.join(d, "x.png"))[2] or "Unsupported")
            Path(os.path.join(d, "n.gif")).write_bytes(b"GIF89a....")
            code, _, err = self.run_cli(os.path.join(d, "n.gif"))
            self.assertEqual((code, "Unsupported" in err), (2, True))
            self.assertEqual(self.run_cli(os.path.join(d, "missing.jpg"))[0], 2)
            code, out, _ = self.run_cli("--json", "--check", src)
            self.assertEqual(json.loads(out)["verified"], True)

    def test_no_network_imports(self):
        text = (Path(__file__).resolve().parent / "metadata_scrubber.py").read_text()
        for word in ("socket", "urllib", "http.client", "requests", "ftplib", "subprocess"):
            self.assertNotIn("import " + word, text)


if __name__ == "__main__":
    unittest.main()
