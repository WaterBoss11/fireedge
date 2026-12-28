# [NEW DRAFT] Optional, secret-gated Azure Artifact Signing for the Windows installer in CI. No key material belongs in the repository.
#
# With all six values present (and not on a pull request) it signs the installer with Microsoft's Sign CLI, checks the
# result, and rewrites the SHA-256 line so the later digest handoff covers the SIGNED file. With any value missing it prints
# an [UNSIGNED DEV BUILD] notice and exits 0, so CI never breaks for lack of secrets. If secrets ARE present and anything
# fails, it throws: a release meant to be signed must not quietly ship unsigned.
#
# Environment (from GitHub secrets, mapped on the signing step only):
#   AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET      read by the Azure SDK's EnvironmentCredential
#   ARTIFACT_SIGNING_ENDPOINT, ARTIFACT_SIGNING_ACCOUNT, ARTIFACT_SIGNING_PROFILE
#   FOXEDGE_PUBLISHER (optional)  exact expected certificate subject; when set, a different signer fails the build
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$File,
    [string]$SumsFile,                                       # installers: contains exactly "<sha256>  <file name>"; omit for the inner FoxEdge.exe
    # Microsoft's tool is only the 0.9.1-beta series on NuGet ("sign" 1.x belongs to an unrelated project), so the version
    # AND the package bytes are pinned. 26475.3 targets .NET 8 and has the artifact-signing command.
    [string]$SignToolVersion = '0.9.1-beta.26475.3',
    [string]$SignToolSha256 = 'b30a2e7d8816d11746475ef281df75f7a6f0c505e99c8146ef0f379e9da149f0'
)
$ErrorActionPreference = 'Stop'
$name = Split-Path -Leaf $File
# FoxEdge.exe is the inner application binary, signed by desktop/build.cjs BEFORE it is embedded in the installer. It has no
# checksum file yet (the installer's SHA256SUMS.txt is written after the installer is built), so it takes no -SumsFile.
if ($name -notin @('FoxEdge-Setup.exe', 'FoxEdge-Labs-Setup.exe', 'FoxEdge.exe')) { throw 'Only the FoxEdge installers and FoxEdge.exe can be signed here.' }
if (($name -eq 'FoxEdge.exe') -eq [bool]$SumsFile) { throw 'Installers need -SumsFile; the inner FoxEdge.exe must not have one.' }
$target = (Resolve-Path -LiteralPath $File).Path
$sums = if ($SumsFile) { (Resolve-Path -LiteralPath $SumsFile).Path } else { $null }

function Set-Output([string]$Value) { if ($env:GITHUB_OUTPUT) { "signed=$Value" >> $env:GITHUB_OUTPUT } }
function Add-Summary([string]$Text) { if ($env:GITHUB_STEP_SUMMARY) { $Text >> $env:GITHUB_STEP_SUMMARY } }

$required = @('AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET',
    'ARTIFACT_SIGNING_ENDPOINT', 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE')
$missing = @($required | Where-Object { [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($_)) })
$skip = $null
if ($env:GITHUB_EVENT_NAME -in @('pull_request', 'pull_request_target')) { $skip = 'pull requests never sign' }
elseif ($missing.Count) { $skip = "signing secrets are not configured (missing: $($missing -join ', '))" }
if ($skip) {
    Write-Host "::notice title=[UNSIGNED DEV BUILD]::$name is NOT Authenticode-signed: $skip. Windows SmartScreen will warn. Verify the SHA-256 and the build attestation before running it."
    Add-Summary "### [UNSIGNED DEV BUILD]`n$name is not Authenticode-signed ($skip)."
    Set-Output 'false'
    return
}

# Secrets are present: from here on every problem is fatal.
if ($env:ARTIFACT_SIGNING_ENDPOINT -notmatch '\Ahttps://[a-z0-9-]+\.codesigning\.azure\.net/?\z') { throw 'ARTIFACT_SIGNING_ENDPOINT must be an https://<region>.codesigning.azure.net URL.' }
foreach ($v in 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE') {
    if ([Environment]::GetEnvironmentVariable($v) -notmatch '\A[A-Za-z0-9._-]{1,100}\z') { throw "$v has unexpected characters." }
}
$before = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
if ($sums -and (Get-Content -LiteralPath $sums -Raw).Trim() -ne "$before  $name") { throw 'The installer changed after it was tested; refusing to sign it.' }

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$work = Join-Path $temp ('foxedge-sign-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $source = New-Item -ItemType Directory -Path (Join-Path $work 'source')
    $tools = Join-Path $work 'tool'
    $package = Join-Path $source.FullName "sign.$SignToolVersion.nupkg"
    Invoke-WebRequest -UseBasicParsing -Uri "https://api.nuget.org/v3-flatcontainer/sign/$SignToolVersion/sign.$SignToolVersion.nupkg" -OutFile $package
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $package).Hash.ToLowerInvariant() -ne $SignToolSha256) { throw 'Unexpected Sign CLI package.' }
    # --source limits the install to the verified local copy.
    & dotnet tool install sign --tool-path $tools --source $source.FullName --version $SignToolVersion
    if ($LASTEXITCODE) { throw 'Could not install the Sign CLI.' }
    $cli = @(Get-ChildItem -LiteralPath $tools -File | Where-Object { $_.Name -in @('sign.exe', 'sign') })[0]
    if (!$cli) { throw 'The Sign CLI was not installed.' }

    Push-Location (Split-Path -Parent $target)
    try {
        & $cli.FullName code artifact-signing $name `
            --artifact-signing-endpoint $env:ARTIFACT_SIGNING_ENDPOINT `
            --artifact-signing-account $env:ARTIFACT_SIGNING_ACCOUNT `
            --artifact-signing-certificate-profile $env:ARTIFACT_SIGNING_PROFILE `
            --file-digest SHA256 --timestamp-url http://timestamp.acs.microsoft.com --timestamp-digest SHA256 `
            --description FoxEdge --description-url https://github.com/WaterBoss11/fireedge
        if ($LASTEXITCODE) { throw 'Artifact Signing failed.' }
    } finally { Pop-Location }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$sig = Get-AuthenticodeSignature -LiteralPath $target
if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or !$sig.SignerCertificate) { throw "The signed installer does not verify (status $($sig.Status))." }
if ($sig.SignerCertificate.Subject -eq $sig.SignerCertificate.Issuer) { throw 'A self-signed certificate cannot be used for a release.' }
if ($env:FOXEDGE_PUBLISHER -and $sig.SignerCertificate.Subject -ne $env:FOXEDGE_PUBLISHER) { throw 'Unexpected publisher identity.' }

$after = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
if ($after -eq $before) { throw 'Signing left the file unchanged.' }
if ($sums) { [IO.File]::WriteAllText($sums, "$after  $name`n") }   # the digest handoff now covers the signed bytes
Write-Host "Signed $name. Publisher: $($sig.SignerCertificate.Subject). SHA-256 $after"
Add-Summary "### Signed`n$name signed by $($sig.SignerCertificate.Subject).`nSHA-256 ``$after``"
Set-Output 'true'
