# Verifying FoxEdge builds

## Check where the installer came from

Download **FoxEdge-Setup.exe** from the [latest release](https://github.com/WaterBoss11/fireedge/releases/latest). Open PowerShell in the download folder and run this command with GitHub CLI.

```powershell
gh attestation verify FoxEdge-Setup.exe --repo WaterBoss11/fireedge --signer-workflow WaterBoss11/fireedge/.github/workflows/windows.yml --deny-self-hosted-runners
```

For [1.4.2](https://github.com/WaterBoss11/fireedge/releases/tag/v1.4.2), add `--source-digest fe435489269ab33720156106cb71c0cbba77ad3f` to require the [tested commit](https://github.com/WaterBoss11/fireedge/actions/runs/51580160453). You can also download **FoxEdge-Setup.exe.sigstore.jsonl** from the same release and add `--bundle FoxEdge-Setup.exe.sigstore.jsonl` to check the bundled attestation. The release workflow verifies both copies before publishing.

This check links the exact installer to its source and build workflow. It does not establish a Windows publisher identity or evaluate the safety of the program.

## Sign both Windows executables

Run the release build from a trusted Windows machine. Use a publicly trusted code signing certificate or an [Azure Artifact Signing Public Trust profile](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart). The publisher's verified identity will be visible in the signatures. Keep keys, credentials and signing metadata outside this repository.

Set these environment variables in the signing session.

| Variable | Value |
| --- | --- |
| FOXEDGE_SIGNTOOL | Full path to the Windows SDK x64 signtool.exe |
| FOXEDGE_PUBLISHER | Exact expected certificate Subject as Windows formats it, including the issuer-validated publisher name |

Choose one method.

- **Microsoft Azure** — Install the [signing client and create its metadata file](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-signing-integrations). Authenticate with the authorized account. Set `FOXEDGE_AZURE_DLIB` and `FOXEDGE_AZURE_METADATA` to the local x64 client DLL and metadata file paths.
- **Windows certificate store** — Set `FOXEDGE_CERT_THUMBPRINT` to the code-signing certificate's 40-character thumbprint from CurrentUser\\My. The authorized signing device or provider must be available.

Run `node desktop/build.cjs --smoke --sign` in a clean checkout. Check its exit code before using any outputs. The build signs FoxEdge.exe before embedding it, signs FoxEdge-Setup.exe after packaging, and verifies the timestamp and publisher of both the extracted app and setup. A failed signing step stops the build. The ordinary test workflow has no access to a publisher's credentials and produces unsigned Windows candidates.

Verify the exact signed files before distribution. Signing changes the file hash, so make new checksums and provenance for the signed bytes. Never reuse an unsigned build's verification bundle for a signed installer. Windows SmartScreen may still warn about new applications.
