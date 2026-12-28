"""[NEW DRAFT] Tests for gecko/link_cleaner.py. Shared corpus with the JS tests: tests/fixtures/link_cases.json.

Also proves the two implementations carry identical rules and give identical results (JS compared when `node` exists).
"""
import io
import json
import re
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import link_cleaner as lc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CORPUS = json.loads((ROOT / "tests" / "fixtures" / "link_cases.json").read_text())
JS_SRC = (ROOT / "tools" / "link_cleaner.js").read_text()


class Corpus(unittest.TestCase):
    def test_accepted_links(self):
        for c in CORPUS["ok"]:
            with self.subTest(c["name"]):
                r = lc.clean(c["input"])
                self.assertTrue(r["ok"], r.get("error"))
                self.assertEqual(r["output"], c["output"])
                self.assertEqual(sorted(w["code"] for w in r["warnings"]), sorted(c["warnings"]))
                if "removed" in c:
                    self.assertEqual([x["name"] for x in r["removed"]], c["removed"])
                elif not r["unwrapped"]:
                    self.assertEqual(r["removed"], [])
                self.assertEqual(len(r["unwrapped"]), c.get("unwrapped", 0))
                if "pathRemoved" in c:
                    self.assertEqual(r["pathRemoved"], c["pathRemoved"])
                self.assertEqual(r["changed"], r["output"] != c["input"].strip())
                again = lc.clean(r["output"])
                self.assertEqual(again["output"], r["output"])
                self.assertFalse(again["changed"])

    def test_rejected_links(self):
        for c in CORPUS["bad"]:
            with self.subTest(c["name"]):
                r = lc.clean(c["input"])
                self.assertFalse(r["ok"])
                self.assertIn(c["error"], r["error"])
                self.assertNotIn("output", r)

    def test_non_text_and_overlong(self):
        for v in (None, 123, {}, ["https://a.example"], b"https://a.example"):
            self.assertFalse(lc.clean(v)["ok"])
        self.assertIn("longer than", lc.clean("https://example.com/" + "a" * 9000)["error"])
        self.assertTrue(lc.clean("https://example.com/" + "a" * 8000)["ok"])

    def test_wrapper_depth_limit(self):
        from urllib.parse import quote
        url = "https://example.com/final?utm_source=x"
        for _ in range(6):
            url = "https://www.google.com/url?q=" + quote(url, safe="")
        r = lc.clean(url)
        self.assertTrue(r["ok"])
        self.assertLessEqual(len(r["unwrapped"]), 3)
        self.assertTrue(any(w["code"] == "wrapper-target-invalid" for w in r["warnings"]))

    def test_functional_params_never_removed(self):
        for u in ("https://www.youtube.com/watch?v=abc&t=1m30s&list=PL1&index=2&start=5&end=9",
                  "https://example.com/search?q=a+b&page=2&per_page=50&sort=asc&lang=en&id=7&token=abc&session=1&code=xyz&state=s",
                  "https://maps.google.com/?q=48.85,2.35&z=12&hl=en",
                  "https://www.google.com/search?q=cats&num=20&start=40&tbm=isch",
                  "https://github.com/o/r/blob/main/a.js?plain=1#L10-L20",
                  "https://example.com/#:~:text=hello%20world"):
            r = lc.clean(u)
            self.assertEqual(r["output"], u)
            self.assertEqual(r["removed"], [])

    def test_scoping(self):
        for n in ("si", "feature", "s", "t", "ref", "tag", "source", "sp", "ved", "trk"):
            u = "https://unrelated.example/p?%s=1" % n
            self.assertEqual(lc.clean(u)["output"], u, n)
        self.assertEqual(lc.clean("https://www.youtube.com/watch?v=a&t=5")["output"], "https://www.youtube.com/watch?v=a&t=5")
        self.assertEqual(lc.clean("https://x.com/a/status/1?t=5")["output"], "https://x.com/a/status/1")


class Parity(unittest.TestCase):
    def test_embedded_rules_are_identical(self):
        m = re.search(r"/\*RULES-BEGIN\*/(.*?)/\*RULES-END\*/", JS_SRC, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(json.loads(m.group(1)), lc.RULES)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_same_results_as_javascript(self):
        inputs = [c["input"] for c in CORPUS["ok"]] + [c["input"] for c in CORPUS["bad"]] + [
            "https://example.com/?a=1;utm_source=x", "https://www.amazon.com/dp/B0/ref=a/ref=b?tag=1", "https://example.com/ref=x?utm_source=1",
            "https://www.amazon.com/ref=sr_1?x=1", "https://EXAMPLE.com:443/a?FBCLID=1#f", "http://a.b/?%75tm_source=1&k=%41", "https://a.b/?q=%ff&utm_x=%ff",
            "https://x.com/?t", "https://a.example/?=1&utm_source", "https://bit.ly/a?x=1#y", "https://\U0001f600.example/?fbclid=1",
            "https://www.google.co.uk/url?q=https://example.com/a?fbclid=1&sa=U", "https://google.com.au/search?q=a&ved=1"]
        js = ("const vm=require('vm'),fs=require('fs');const c=vm.createContext({});vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),c);"
              "const inp=JSON.parse(fs.readFileSync(0,'utf8'));console.log(JSON.stringify(inp.map(u=>c.LinkCleaner.clean(u))))")
        out = subprocess.run(["node", "-e", js, str(ROOT / "tools" / "link_cleaner.js")], input=json.dumps(inputs), capture_output=True, text=True, encoding="utf-8", check=True).stdout
        for u, theirs in zip(inputs, json.loads(out)):
            with self.subTest(u[:60]):
                ours = lc.clean(u)
                self.assertEqual(ours["ok"], theirs["ok"])
                if ours["ok"]:
                    for k in ("output", "changed", "removed", "pathRemoved", "kept", "warnings", "unwrapped"):
                        self.assertEqual(ours[k], theirs[k], k)
                else:
                    self.assertEqual(ours["error"], theirs["error"])


class Cli(unittest.TestCase):
    def run_cli(self, args, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        old = sys.stdin
        sys.stdin = io.StringIO(stdin)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = lc.main(args)
        finally:
            sys.stdin = old
        return code, out.getvalue(), err.getvalue()

    def test_args_stdin_json_and_exit_codes(self):
        code, out, err = self.run_cli(["https://youtu.be/a?si=1&t=9"])
        self.assertEqual((code, out, err), (0, "https://youtu.be/a?t=9\n", ""))
        code, out, _ = self.run_cli([], "https://example.com/?utm_source=a\n\nhttps://example.com/?q=1\n")
        self.assertEqual((code, out), (0, "https://example.com/\nhttps://example.com/?q=1\n"))
        code, out, err = self.run_cli(["https://bit.ly/abc"])
        self.assertEqual((code, out), (0, "https://bit.ly/abc\n"))
        self.assertIn("warning:", err)
        self.assertEqual(self.run_cli(["--fail-on-warn", "https://bit.ly/abc"])[0], 1)
        code, out, err = self.run_cli(["javascript:alert(1)", "https://example.com/?fbclid=1"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "https://example.com/\n")
        self.assertIn("error:", err)
        data = json.loads(self.run_cli(["--json", "https://example.com/?fbclid=1"])[1])
        self.assertEqual(data[0]["removed"][0]["name"], "fbclid")

    def test_no_network_imports(self):
        text = (Path(__file__).resolve().parent / "link_cleaner.py").read_text()
        for word in ("socket", "urllib.request", "http.client", "requests", "ftplib", "subprocess"):
            self.assertNotIn("import " + word, text)


if __name__ == "__main__":
    unittest.main()
