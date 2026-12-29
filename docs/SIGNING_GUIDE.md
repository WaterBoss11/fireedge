# Signing guide (readiness pack)

**Nothing is signed today.** `dist/FireEdge-Wallet-Review.xpi` is an unsigned review build, the Windows/macOS binaries are unsigned CI builds, and no signing account, certificate or key exists in this project. The templates in `docs/signing-templates/` are disabled (they live outside `.github/workflows/` and every job has `if: false`). No secret, tenant id or key is included or invented; you create those.

Prices and terms below were supplied by the project owner and change often. Re-check them on the vendor pages before you pay.

## Which option for which platform

| Platform | Option | Cost (owner-supplied) | What users see | Needs from you |
|---|---|---|---|---|
| Windows | Azure Artifact Signing, "Basic" tier | $9.99 / month, 5,000 signatures / month, $0.005 per extra signature | Signed binary; SmartScreen reputation builds with downloads | Azure subscription, identity validation: individual validation is limited to the US and Canada (government ID); everyone else needs an organization with verifiable history |
| Windows | SignPath Foundation | free for qualifying open-source projects | Signed binary | Application and review by SignPath; their terms and the project's license/visibility must qualify |
| Windows | Certum Open Source Code Signing (disabled template) | not supplied by the owner: check Certum's price list | Signed binary; SmartScreen warnings continue until reputation builds | Certum validation for an open-source project; the key lives on a Certum smart card or SimplySign cloud token, so CI signing needs their client and a human-held login. Read their terms first |
| macOS (Deferred to v2) | Apple Developer Program, Developer ID | $99 / year | Gatekeeper accepts a signed, notarized, stapled app | Apple ID, enrollment, a Developer ID Application certificate, an app-specific password |
| Linux / any (Deferred to v2) | SHA-256 manifest + detached GPG signature | free | Nothing automatic; users verify with `gpg --verify` and `sha256sum -c` | A dedicated release GPG key, published fingerprint |
| Firefox add-on | AMO signing (see `docs/AMO_REVIEW_CHECKLIST.md`) | free | Installable in release Firefox | AMO developer account |

Linux, macOS, Chrome and Edge: **Deferred to v2, not actively built in v1.** Their rows and templates are kept only so v2 does not start from zero. Everything marked "community-reported" or without a vendor link is unverified.

## Trade-offs

| | SmartScreen / Gatekeeper | Trust model | Failure mode |
|---|---|---|---|
| Unsigned | Warnings or blocks, users must click through | none | Users learn to ignore warnings |
| GPG + checksums | no integration, no warning removed | You must distribute the key fingerprint out of band | Few users verify |
| Azure / SignPath / Certum (Windows) | Removes "unknown publisher"; SmartScreen reputation still has to build | Certificate chain to the vendor; identity validated | Account compromise signs malware: use OIDC, protected environment with reviewers |
| Developer ID + notarization (macOS) | Gatekeeper opens it normally | Apple notarization (malware scan, not a code review) | Revocation affects all releases |

## Steps (human only)

1. Windows: choose Azure, SignPath Foundation or Certum Open Source (`certum-sign-template.yml`), complete identity validation, create the signing account/profile, create OIDC federation for this repository's `release-signing` environment, then copy `windows-sign-template.yml` into `.github/workflows/` and remove `if: false`. Keep timestamping on: signatures must outlive the short-lived certificates.
2. macOS: enroll, create the Developer ID certificate, store the secrets named in the template as environment secrets, enable the template.
3. Linux: generate a release key on an offline machine, publish the fingerprint in the README and release notes, store only a subkey if you can, enable `release-gpg-checksums.yml`.
4. Put all signing jobs behind a GitHub environment with required reviewers, and run them only from tagged, reviewed commits.
5. Verify every signed artifact in CI (the Windows template fails the job on any non-`Valid` signature), then download one and verify it by hand.

## What this pack does not do

It does not sign anything, does not prove the project is safe, and is not an audit. The wallet extension remains testnet-only regardless of signing.
