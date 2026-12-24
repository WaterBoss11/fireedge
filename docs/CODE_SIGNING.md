# Code signing policy

**Current status** — FoxEdge 1.4.2 and FoxEdge Labs 2.0 alpha 1 are unsigned Windows releases. Their GitHub attestations establish build provenance. Neither release has been signed by SignPath Foundation. If Windows blocks a download, leave its protections enabled.

## Scope and responsibilities

The proposed signing program covers the FoxEdge Labs Windows installer and its own native helper, built from the public [fireedge repository](https://github.com/WaterBoss11/fireedge). It does not cover the stable 1.x installer or separately downloaded software.

- Author and committer — [WaterBoss11](https://github.com/WaterBoss11)
- Reviewer for outside contributions — [WaterBoss11](https://github.com/WaterBoss11)
- Manual release approver — [WaterBoss11](https://github.com/WaterBoss11)

This is a single-maintainer project. All team members must use MFA on GitHub and SignPath. Outside changes require maintainer review, including workflows, build scripts and dependency updates. Reported incidents must be investigated with the signing provider. Suspend signing if repository integrity, account access or artifact provenance is in doubt.

## Signing and verification

FoxEdge is seeking sponsorship. The following credit applies only to future builds accepted and signed under the Foundation program.

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/)

1. Build a reviewed source revision on GitHub-hosted Windows runners. Check pinned dependencies and test the browser with synthetic data in a disposable profile.
2. Limit signing requests to the project's own outputs. Require matching product and version metadata. Keep upstream binaries such as Electron intact. Never sign a third party's binary as FoxEdge.
3. Require manual review of the repository, commit, test results and artifact identity for each signing request. Use a narrowly scoped submitter and separate approval. Signing is disabled until the project is accepted and its policies are configured.
4. Verify the signature, timestamp and publisher of the returned helper before packaging, then the final installer. Test installation, launch, upgrade and removal. Regenerate checksums and provenance for the final bytes. State the signing status in release notes. Never replace the bytes of an existing release.

See the [privacy policy](PRIVACY.md), [download page](DOWNLOADS.md) and [SignPath conditions](https://signpath.org/terms).
