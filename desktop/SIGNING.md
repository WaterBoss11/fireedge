# Verifying FoxEdge builds

## Check where the installer came from

Use the version of GitHub CLI that includes `gh attestation verify`. From the extracted Windows candidate folder, run this command with the commit from the trusted build run.

```powershell
gh attestation verify FoxEdge-Setup.exe --repo WaterBoss11/fireedge --signer-workflow WaterBoss11/fireedge/.github/workflows/windows.yml --source-digest <commit-sha> --deny-self-hosted-runners
```

Replace `<commit-sha>` with the full Git commit ID. The **FoxEdge-1.4.1-with-provenance** artifact includes the matching verification bundle. To use that copy, add `--bundle FoxEdge-Setup.exe.sigstore.jsonl`. The workflow verifies both the bundle and the attestation on GitHub before packaging them.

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
