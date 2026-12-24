# Run in PowerShell 7 from the repository root, after labs/build.ps1 -Store.
[CmdletBinding(DefaultParameterSetName='Submission')]
param(
  [Parameter(ParameterSetName='Validation',Mandatory)][switch]$TestIdentity,
  [Parameter(ParameterSetName='Submission',Mandatory)][ValidatePattern('^[A-Za-z0-9.-]{3,50}$')][string]$PackageName,
  [Parameter(ParameterSetName='Submission',Mandatory)][ValidatePattern('^CN=.+')][string]$Publisher,
  [Parameter(ParameterSetName='Submission',Mandatory)][ValidateNotNullOrEmpty()][string]$PublisherDisplayName,
  [Parameter(ParameterSetName='Submission',Mandatory)][ValidateNotNullOrEmpty()][string]$ReservedName
)
$ErrorActionPreference='Stop'
$stage=Join-Path $PWD 'dist\StoreRoot'
$src=Join-Path $PWD 'dist\FoxEdge-Labs'
$kit=Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
  Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if(!$kit){throw 'Windows SDK is required'}
if((Test-Path $stage) -or (Test-Path dist\unpacked)){throw 'Use clean build output'}
if(!(Test-Path "$src\resources\app\store-build.json")){throw 'Run labs/build.ps1 -Store first'}
if((Get-Content "$src\resources\app\main.cjs" -Raw).Contains('LABS_LOG')){throw 'Test fixture detected'}
New-Item "$stage\Assets" -ItemType Directory|Out-Null
Copy-Item $src "$stage\App" -Recurse
[xml]$manifest=Get-Content store\AppxManifest.xml -Raw
if($PSCmdlet.ParameterSetName -eq 'Submission'){
  if($Publisher -eq $manifest.Package.Identity.Publisher -or $PackageName -eq $manifest.Package.Identity.Name){throw 'Use assigned Store identity'}
  $manifest.Package.Identity.SetAttribute('Name',$PackageName)
  $manifest.Package.Identity.SetAttribute('Publisher',$Publisher)
  $manifest.Package.Properties.PublisherDisplayName=$PublisherDisplayName
  $manifest.Package.Properties.DisplayName=$ReservedName
  $manifest.Package.Applications.Application.VisualElements.SetAttribute('DisplayName',$ReservedName)
  $name='FoxEdge-Labs-Store.msix'
}else{
  if(!$TestIdentity){throw 'Explicit validation flag required'}
  $name='ValidationOnly.msix'
}
$manifest.Save("$stage\AppxManifest.xml")
Add-Type -AssemblyName System.Drawing
$icon=[Drawing.Image]::FromFile("$PWD\newtab\edge-256.png")
try{
  foreach($asset in @(@('StoreLogo',50),@('Small',44),@('Medium',150),@('Listing',300))){
    $n=[int]$asset[1]
    $bitmap=[Drawing.Bitmap]::new($n,$n)
    $g=[Drawing.Graphics]::FromImage($bitmap)
    try{
      $g.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
      $g.DrawImage($icon,0,0,$n,$n)
      $out=if($asset[0] -eq 'Listing'){"$PWD\dist\StoreIcon.png"}else{"$stage\Assets\$($asset[0]).png"}
      $bitmap.Save($out,[Drawing.Imaging.ImageFormat]::Png)
    }finally{$g.Dispose();$bitmap.Dispose()}
  }
}finally{$icon.Dispose()}
$target="$PWD\dist\$name"
& $kit.FullName pack /d $stage /p $target /o | Select-Object -Last 8
if($LASTEXITCODE){throw 'MSIX validation failed'}
& $kit.FullName unpack /p $target /d "$PWD\dist\unpacked" /o | Select-Object -Last 4
if($LASTEXITCODE){throw 'MSIX unpack failed'}
$files=Get-ChildItem -File -Recurse $stage
foreach($file in $files){
  $relative=$file.FullName.Substring($stage.Length+1)
  if((Get-FileHash "$PWD\dist\unpacked\$relative").Hash -ne (Get-FileHash $file.FullName).Hash){throw "Changed file $relative"}
}
Write-Host "PASS MSIX $name, manifest and $($files.Count) files matched after unpacking"
