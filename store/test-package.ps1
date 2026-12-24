# Windows PowerShell 5.1, disposable CI VM only. Never distribute this test signature.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true'){throw 'Hosted Windows runner only'}
$kit=Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
  Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
$name='FoxEdgeLabs.PackageCheck'
if(Get-AppxPackage -Name $name){throw 'Expected a clean account'}
$test="$PWD\dist\LocalOnly.msix"
Copy-Item dist\ValidationOnly.msix $test
$cert=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=FoxEdgeLabsPackageCheck' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
$trusted="Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
try{
  & $kit.FullName sign /sha1 $cert.Thumbprint /fd SHA256 $test
  if($LASTEXITCODE){throw 'Local package signing test failed'}
  Export-Certificate -Cert $cert -FilePath "$PWD\dist\validation.cer" | Out-Null
  Import-Certificate -FilePath "$PWD\dist\validation.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
  & $kit.FullName verify /pa $test
  if($LASTEXITCODE){throw 'Local package signature verification failed'}
  Write-Host 'PASS MSIX signature and package integrity on isolated runner'
  Add-AppxPackage -Path $test
  $package=Get-AppxPackage -Name $name
  if(!$package -or $package.Version -ne '2.0.1.0'){throw 'Registration failed'}
  $id=$package.PackageFamilyName+'!FoxEdgeLabs'
  Start-Process explorer.exe -ArgumentList "shell:AppsFolder\$id"
  $exe=Join-Path $package.InstallLocation 'App\FoxEdge Labs.exe'
  $window=$null
  for($i=0;$i -lt 80;$i++){
    $window=Get-Process -Name 'FoxEdge Labs' -ErrorAction SilentlyContinue |
      Where-Object {$_.Path -eq $exe -and $_.MainWindowHandle -ne 0 -and $_.Responding -and $_.MainWindowTitle -like 'FoxEdge Labs*'} | Select-Object -First 1
    if($window){break}
    Start-Sleep -Milliseconds 300
  }
  if(!$window){throw 'Package did not display a browser window'}
  if(!$window.CloseMainWindow() -or !$window.WaitForExit(15000)){throw 'Browser did not close'}
  Write-Host 'PASS Windows MSIX registration, packaged launch and normal close'
}finally{
  try { Get-AppxPackage -Name $name | Remove-AppxPackage } finally {
    if(Test-Path $trusted){Remove-Item $trusted}
    Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    Remove-Item $test,"$PWD\dist\validation.cer" -ErrorAction SilentlyContinue
  }
}
