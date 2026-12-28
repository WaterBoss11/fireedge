#!/usr/bin/env python3
"""[NEW DRAFT] Local tests for the release manifest, the GPG signing script and the secret-gated signing step.
Synthetic files only. PowerShell and GPG tests run only if those tools exist (skipped otherwise, never faked)."""
import hashlib, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_release_manifest as m

ROOT = Path(__file__).resolve().parent.parent
XPI_HASH = "255b3e9080a4bfac9629bb22ac3322e6620fe68777b234ba2db04d24fcc60e1d"
CLEAN = {"PATH": os.environ.get("PATH", "")}


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name) / "release"
        self.d.mkdir()
        (self.d / "FoxEdge-Setup.exe").write_bytes(b"win")
        (self.d / "foxedgegeckolabs-1.tar.xz").write_bytes(b"linux")

    def tearDown(self):
        self._t.cleanup()

    def run_cli(self, *args, **kw):
        return subprocess.run([sys.executable, "-B", str(ROOT / "scripts/make_release_manifest.py"), *args],
                              capture_output=True, text=True, **kw)


class ManifestTests(Base):
    def test_deterministic_sorted_lf(self):
        out1, out2 = self.d.parent / "a", self.d.parent / "b"
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out1)).returncode, 0)
        os.utime(self.d / "FoxEdge-Setup.exe", (1, 1))      # timestamps must not matter
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out2)).returncode, 0)
        self.assertEqual(out1.read_bytes(), out2.read_bytes())
        lines = out1.read_text().splitlines()
        self.assertEqual([l[66:] for l in lines], ["FoxEdge-Setup.exe", "foxedgegeckolabs-1.tar.xz"])
        self.assertEqual(lines[0][:64], hashlib.sha256(b"win").hexdigest())
        self.assertNotIn(b"\r", out1.read_bytes())

    def test_includes_real_xpi_with_pinned_hash(self):
        out = self.d.parent / "a"
        r = self.run_cli("--dir", str(self.d), "--require", "FireEdge-Wallet-Review.xpi", "--out", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{XPI_HASH}  FireEdge-Wallet-Review.xpi\n", out.read_text())

    def test_tampered_xpi_refused(self):
        sums = self.d.parent / "SHA256SUMS.dist"
        sums.write_text(f"{'0' * 64}  FireEdge-Wallet-Review.xpi\n")
        with self.assertRaises(m.ManifestError):
            m.collect(self.d, ROOT / "dist/FireEdge-Wallet-Review.xpi", [], sums=sums)
        (self.d / "FireEdge-Wallet-Review.xpi").write_bytes(b"swapped")     # a copy in the directory is checked too
        with self.assertRaises(m.ManifestError):
            m.collect(self.d, None, [])

    def test_required_missing_and_empty(self):
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--require", "nope.exe", "--out", str(self.d.parent / "x")).returncode, 2)
        empty = self.d.parent / "empty"; empty.mkdir()
        self.assertEqual(self.run_cli("--dir", str(empty), "--no-xpi", "--out", str(self.d.parent / "y")).returncode, 2)

    def test_unsafe_names_links_and_subdirs_refused(self):
        for bad in ("has space.exe", "-rf.exe", "*star.exe", "tab\tname.exe"):
            p = self.d / bad; p.write_bytes(b"x")
            with self.assertRaises(m.ManifestError, msg=bad):
                m.collect(self.d, None, [])
            p.unlink()
        (self.d / "link.exe").symlink_to(self.d / "FoxEdge-Setup.exe")
        with self.assertRaises(m.ManifestError):
            m.collect(self.d, None, [])
        (self.d / "link.exe").unlink()
        (self.d / "sub").mkdir()
        with self.assertRaises(m.ManifestError):
            m.collect(self.d, None, [])

    def test_never_overwrites_and_skips_own_files(self):
        out = self.d / "SHA256SUMS"
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out)).returncode, 0)
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out)).returncode, 2)
        self.assertNotIn("SHA256SUMS\n", out.read_text())
        (self.d / "SHA256SUMS.asc").write_text("sig")
        self.assertEqual(self.run_cli("--dir", str(self.d), "--no-xpi", "--check", str(out)).returncode, 0)

    def test_check_detects_tamper_missing_and_extra(self):
        out = self.d / "SHA256SUMS"
        self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out))
        (self.d / "FoxEdge-Setup.exe").write_bytes(b"evil")
        r = self.run_cli("--dir", str(self.d), "--no-xpi", "--check", str(out))
        self.assertEqual(r.returncode, 1); self.assertIn("hash mismatch", r.stderr)
        (self.d / "FoxEdge-Setup.exe").write_bytes(b"win"); (self.d / "extra.zip").write_bytes(b"x")
        self.assertIn("not in the manifest", self.run_cli("--dir", str(self.d), "--no-xpi", "--check", str(out)).stderr)
        (self.d / "extra.zip").unlink(); (self.d / "foxedgegeckolabs-1.tar.xz").unlink()
        self.assertIn("missing", self.run_cli("--dir", str(self.d), "--no-xpi", "--check", str(out)).stderr)

    def test_parse_rejects_crlf_duplicates_and_garbage(self):
        h = "a" * 64
        for bad in (f"{h}  a.exe\r\n", f"{h}  a.exe\n{h}  a.exe\n", f"{h} a.exe\n", "junk\n", "", f"{h}  a.exe"):
            with self.assertRaises(m.ManifestError, msg=repr(bad)):
                m.parse(bad)


@unittest.skipUnless(shutil.which("gpg") and shutil.which("bash"), "gpg not installed")
class GpgTests(Base):
    script = str(ROOT / "scripts/sign_manifest.sh")

    def manifest(self):
        out = self.d / "SHA256SUMS"
        self.run_cli("--dir", str(self.d), "--no-xpi", "--out", str(out))
        return out

    def test_skips_without_secrets(self):
        out = self.manifest()
        r = subprocess.run(["bash", self.script, str(out)], env={**CLEAN, "GPG_PRIVATE_KEY": "x"}, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0); self.assertIn("[UNSIGNED MANIFEST]", r.stdout)
        self.assertFalse((self.d / "SHA256SUMS.asc").exists())

    def test_signs_with_throwaway_key_and_detects_tamper(self):
        home = Path(self._t.name) / "gen"; home.mkdir(mode=0o700)
        env = {**CLEAN, "GNUPGHOME": str(home)}
        gen = subprocess.run(["gpg", "--batch", "--passphrase", "pw", "--pinentry-mode", "loopback", "--quick-generate-key",
                              "Synthetic Test <test@example.invalid>", "ed25519", "sign", "1d"], env=env, capture_output=True, text=True)
        self.assertEqual(gen.returncode, 0, gen.stderr)
        secret = subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "pw", "--armor", "--export-secret-keys"],
                                env=env, capture_output=True, text=True).stdout
        out = self.manifest()
        r = subprocess.run(["bash", self.script, str(out)], env={**CLEAN, "GPG_PRIVATE_KEY": secret, "GPG_PASSPHRASE": "pw"}, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.d / "SHA256SUMS.asc").is_file() and (self.d / "fireedge-release.pub").is_file())
        self.assertNotIn("PRIVATE", (self.d / "fireedge-release.pub").read_text())
        ver = Path(self._t.name) / "ver"; ver.mkdir(mode=0o700)
        venv = {**CLEAN, "GNUPGHOME": str(ver)}
        subprocess.run(["gpg", "--batch", "--quiet", "--import", str(self.d / "fireedge-release.pub")], env=venv, check=True)
        good = subprocess.run(["gpg", "--batch", "--verify", str(self.d / "SHA256SUMS.asc"), str(out)], env=venv, capture_output=True)
        self.assertEqual(good.returncode, 0)
        out.write_text(out.read_text() + "\n")
        bad = subprocess.run(["gpg", "--batch", "--verify", str(self.d / "SHA256SUMS.asc"), str(out)], env=venv, capture_output=True)
        self.assertNotEqual(bad.returncode, 0)

    def test_bad_key_with_secrets_present_fails_loudly(self):
        out = self.manifest()
        r = subprocess.run(["bash", self.script, str(out)], env={**CLEAN, "GPG_PRIVATE_KEY": "not a key", "GPG_PASSPHRASE": "pw"}, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / "SHA256SUMS.asc").exists())


PWSH = os.environ.get("FOXEDGE_PWSH") or shutil.which("pwsh")


@unittest.skipUnless(PWSH, "pwsh not installed (set FOXEDGE_PWSH to a PowerShell 7 binary to run these)")
class SigningSkipTests(Base):
    script = str(ROOT / "desktop/Sign-ArtifactSigning.ps1")
    FULL = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
            "ARTIFACT_SIGNING_ENDPOINT": "https://eus.codesigning.azure.net", "ARTIFACT_SIGNING_ACCOUNT": "a", "ARTIFACT_SIGNING_PROFILE": "p"}

    def run_ps(self, env, exe="FoxEdge-Setup.exe"):
        sums = self.d / "SHA256SUMS.txt"
        sums.write_text(f"{hashlib.sha256(b'win').hexdigest()}  FoxEdge-Setup.exe\n")
        out = self.d.parent / "gh_out"; out.write_text("")
        before = (self.d / "FoxEdge-Setup.exe").read_bytes(), sums.read_bytes()
        r = subprocess.run([PWSH, "-NoProfile", "-File", self.script, "-File", str(self.d / exe), "-SumsFile", str(sums)],
                           env={**CLEAN, "HOME": self.d.parent.as_posix(), "GITHUB_OUTPUT": str(out), **env}, capture_output=True, text=True)
        return r, out.read_text(), before == ((self.d / "FoxEdge-Setup.exe").read_bytes(), sums.read_bytes())

    def test_no_secrets_skips_cleanly(self):
        r, out, unchanged = self.run_ps({})
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("[UNSIGNED DEV BUILD]", r.stdout)
        self.assertIn("signed=false", out); self.assertTrue(unchanged)

    def test_partial_secrets_skip(self):
        r, out, unchanged = self.run_ps({"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c"})
        self.assertEqual(r.returncode, 0); self.assertIn("AZURE_CLIENT_SECRET", r.stdout); self.assertTrue(unchanged)

    def test_pull_request_never_signs_even_with_all_secrets(self):
        r, out, unchanged = self.run_ps({**self.FULL, "GITHUB_EVENT_NAME": "pull_request"})
        self.assertEqual(r.returncode, 0); self.assertIn("pull requests never sign", r.stdout); self.assertTrue(unchanged)

    def test_inner_exe_skips_without_secrets_and_needs_no_sums_file(self):
        (self.d / "FoxEdge.exe").write_bytes(b"inner")
        before = (self.d / "FoxEdge.exe").read_bytes()
        r = subprocess.run([PWSH, "-NoProfile", "-File", self.script, "-File", str(self.d / "FoxEdge.exe")],
                           env={**CLEAN, "HOME": self.d.parent.as_posix()}, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("[UNSIGNED DEV BUILD]", r.stdout)
        self.assertEqual((self.d / "FoxEdge.exe").read_bytes(), before)
        pr = subprocess.run([PWSH, "-NoProfile", "-File", self.script, "-File", str(self.d / "FoxEdge.exe")],
                            env={**CLEAN, **self.FULL, "GITHUB_EVENT_NAME": "pull_request"}, capture_output=True, text=True)
        self.assertEqual(pr.returncode, 0); self.assertIn("pull requests never sign", pr.stdout)

    def test_inner_exe_and_installer_argument_rules(self):
        (self.d / "FoxEdge.exe").write_bytes(b"inner")
        sums = self.d / "SHA256SUMS.txt"; sums.write_text("x\n")
        for args in (["-File", str(self.d / "FoxEdge.exe"), "-SumsFile", str(sums)], ["-File", str(self.d / "FoxEdge-Setup.exe")]):
            r = subprocess.run([PWSH, "-NoProfile", "-File", self.script, *args], env={**CLEAN}, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("-SumsFile", r.stdout + r.stderr)

    def test_unknown_file_name_refused(self):
        (self.d / "other.exe").write_bytes(b"x")
        r, _, _ = self.run_ps({}, exe="other.exe")
        self.assertNotEqual(r.returncode, 0)

    def test_secrets_present_but_bad_endpoint_or_stale_sums_fail(self):
        r, _, unchanged = self.run_ps({**self.FULL, "ARTIFACT_SIGNING_ENDPOINT": "http://evil.example"})
        self.assertNotEqual(r.returncode, 0); self.assertIn("ARTIFACT_SIGNING_ENDPOINT", r.stdout + r.stderr); self.assertTrue(unchanged)
        (self.d / "SHA256SUMS.txt").write_text(f"{'0' * 64}  FoxEdge-Setup.exe\n")
        r = subprocess.run([PWSH, "-NoProfile", "-File", self.script, "-File", str(self.d / "FoxEdge-Setup.exe"), "-SumsFile", str(self.d / "SHA256SUMS.txt")],
                           env={**CLEAN, **self.FULL}, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0); self.assertIn("changed after it was tested", r.stdout + r.stderr)


class WorkflowShapeTests(unittest.TestCase):
    """Static checks only. They cannot prove a workflow runs; that needs GitHub."""
    def test_signing_is_secret_gated_and_after_the_unsigned_checks(self):
        import yaml
        w = yaml.safe_load((ROOT / ".github/workflows/windows.yml").read_text())["jobs"]["windows"]
        names = [s.get("name", "") for s in w["steps"]]
        sign = next(i for i, n in enumerate(names) if n.startswith("Sign the installer"))
        self.assertGreater(sign, next(i for i, n in enumerate(names) if n.startswith("Confirm missing credentials")))
        self.assertGreater(next(i for i, n in enumerate(names) if n.startswith("Record the installer SHA-256")), sign)
        self.assertEqual(w["outputs"]["digest"], "${{ steps.final.outputs.digest }}")
        self.assertTrue(all("secrets." in v for k, v in w["steps"][sign]["env"].items()))

    def test_inner_exe_is_signed_by_the_build_before_embedding_and_secrets_are_scrubbed(self):
        import yaml
        w = yaml.safe_load((ROOT / ".github/workflows/windows.yml").read_text())["jobs"]["windows"]["steps"]
        build = next(s for s in w if "signs the inner FoxEdge.exe" in s.get("name", ""))
        self.assertEqual(build["env"]["FOXEDGE_AZURE_SIGN"], "1")
        self.assertTrue(all("secrets." in v for k, v in build["env"].items() if k.startswith(("AZURE_", "ARTIFACT_SIGNING_"))))
        js = (ROOT / "desktop/build.cjs").read_text()
        self.assertLess(js.index("delete process.env[k]"), js.index("compile(payload + '/FoxEdge.exe'"))
        self.assertLess(js.index("signInnerWithAzure(payload + '/FoxEdge.exe');"), js.index("const names = fs"))

    def test_manifest_workflow_has_no_oidc_and_gpg_only_on_tags(self):
        import yaml
        text = (ROOT / ".github/workflows/release-manifest.yml").read_text()
        d = yaml.safe_load(text)
        self.assertEqual(d["permissions"], {"contents": "read", "actions": "read"})
        self.assertNotIn("id-token", text)
        gpg = next(s for s in d["jobs"]["manifest"]["steps"] if "GPG" in s.get("name", ""))
        self.assertIn("refs/tags/v", gpg["if"])

    def test_no_secret_value_or_key_material_in_repo_files(self):
        for f in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("BEGIN PGP PRIVATE", f.read_text())


if __name__ == "__main__":
    unittest.main()
