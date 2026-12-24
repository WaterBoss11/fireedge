# Local release builds only. No key material belongs in the repository.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$File,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$target = (Resolve-Path -LiteralPath $File).Path
if ([IO.Path]::GetFileName($target) -notin @('FoxEdge.exe','FoxEdge-Setup.exe')) {
    throw 'Only the FoxEdge application and installer can be signed.'
}
function Assert-Publisher([string]$Binary) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Binary
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
        !$signature.TimeStamperCertificate -or !$signature.SignerCertificate) {
        throw "Missing, untrusted or untimestamped Authenticode signature for $([IO.Path]::GetFileName($Binary))."
    }
    if ($signature.SignerCertificate.Subject -eq $signature.SignerCertificate.Issuer) {
        throw 'Self-signed certificates cannot be used for a FoxEdge release.'
    }
    if (!$env:FOXEDGE_PUBLISHER -or $signature.SignerCertificate.Subject -ne $env:FOXEDGE_PUBLISHER) {
        throw 'Unexpected publisher identity.'
    }
    if ($env:FOXEDGE_CERT_THUMBPRINT -and $signature.SignerCertificate.Thumbprint -ne $env:FOXEDGE_CERT_THUMBPRINT) {
        throw 'Unexpected signing certificate.'
    }
}
if ($VerifyOnly) { Assert-Publisher $target; return }
if (!$env:FOXEDGE_PUBLISHER -or !$env:FOXEDGE_SIGNTOOL) {
    throw 'Specify the expected publisher subject and the Windows SDK SignTool path.'
}
$tool = (Resolve-Path -LiteralPath $env:FOXEDGE_SIGNTOOL).Path
function Assert-MicrosoftTool([string]$Path) {
    $status = Get-AuthenticodeSignature -LiteralPath $Path
    if ($status.Status -ne 'Valid' -or $status.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        throw 'Expected a trusted Microsoft signing tool.'
    }
}
Assert-MicrosoftTool $tool
$sign = @('sign','/fd','SHA256')
if ($env:FOXEDGE_CERT_THUMBPRINT) {
    if ($env:FOXEDGE_AZURE_DLIB -or $env:FOXEDGE_AZURE_METADATA -or $env:FOXEDGE_CERT_THUMBPRINT -notmatch '\A[a-f0-9]{40}\z') {
        throw 'Select just one provider and use the exact certificate thumbprint.'
    }
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$env:FOXEDGE_CERT_THUMBPRINT"
    if (!$cert.HasPrivateKey -or !$cert.Verify() -or $cert.Subject -ne $env:FOXEDGE_PUBLISHER -or $cert.Subject -eq $cert.Issuer) {
        throw 'The selected certificate must match the publisher and have a trusted chain and accessible signing key.'
    }
    # /sha1 selects the certificate in the Windows store. File and timestamp digests use SHA-256.
    $sign += @('/tr','http://timestamp.digicert.com','/td','SHA256','/sha1',$cert.Thumbprint)
} elseif ($env:FOXEDGE_AZURE_DLIB -and $env:FOXEDGE_AZURE_METADATA) {
    $dlib = (Resolve-Path -LiteralPath $env:FOXEDGE_AZURE_DLIB).Path
    $metadata = (Resolve-Path -LiteralPath $env:FOXEDGE_AZURE_METADATA).Path
    Assert-MicrosoftTool $dlib
    $sign += @('/tr','http://timestamp.acs.microsoft.com','/td','SHA256','/dlib',$dlib,'/dmdf',$metadata)
} else {
    throw 'A certificate or an Azure Artifact Signing public-trust profile is required.'
}
& $tool @sign $target
if ($LASTEXITCODE -ne 0) {throw 'Code signing or timestamping failed.'}
& $tool verify /pa /tw $target
if ($LASTEXITCODE -ne 0) {throw 'Windows signature verification failed.'}
Assert-Publisher $target
