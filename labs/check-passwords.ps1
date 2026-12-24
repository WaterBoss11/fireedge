# Only for a fresh GitHub-hosted Windows account after the two-launch fixture.
param([string]$AppDir,[string]$LabProfile)
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or !(Test-Path dist\Picker.cs)){
  throw 'Requires the disposable Labs fixture'
}
Add-Type -AssemblyName System.Windows.Forms
$vault=Join-Path $LabProfile 'Library.dpapi'
$original=(Get-FileHash $vault).Hash
function Start-FixtureWindow([string]$Mode) {
  $info=[Diagnostics.ProcessStartInfo]::new()
  $info.FileName=Join-Path $AppDir 'Library.exe'
  $info.Arguments=$Mode
  $info.UseShellExecute=$false
  $info.RedirectStandardOutput=$true
  $info.RedirectStandardInput=$true
  return [Diagnostics.Process]::Start($info)
}
function Read-FixtureLine($Child) {
  $read=$Child.StandardOutput.ReadLineAsync()
  if(!$read.Wait(10000)){throw 'Native window timed out'}
  return $read.Result
}
# Closing a preview must leave the encrypted file byte-for-byte unchanged.
$p=Start-FixtureWindow 'wizard'
try {
  $p.StandardInput.WriteLine('pick Passwords')
  if((Read-FixtureLine $p) -ne '0 1 0 0'){throw 'Reopened sample was not recognized as a duplicate'}
  $p.StandardInput.Close()
  if(!$p.WaitForExit(5000) -or $p.ExitCode -or (Get-FileHash $vault).Hash -ne $original){throw 'Preview changed the stored library'}
} finally {if(!$p.HasExited){$p.Kill()};$p.Dispose()}
Write-Host 'PASS DPAPI reopen, duplicate detection and canceled preview'
foreach($replace in @($false,$true)){
  $p=Start-FixtureWindow 'library'
  try {
    if((Read-FixtureLine $p) -ne 'clipboard-pending'){throw 'Masked login or copy action failed'}
    if(![Windows.Forms.Clipboard]::ContainsData('ExcludeClipboardContentFromMonitorProcessing')){throw 'Expected clipboard exclusion'}
    if(![Windows.Forms.Clipboard]::ContainsText()){throw 'Expected the synthetic copy to be available'}
    if($replace){
      [Windows.Forms.Clipboard]::SetText('later test copy')
      if(!$p.WaitForExit(5000) -or $p.ExitCode -or [Windows.Forms.Clipboard]::GetText() -ne 'later test copy'){throw 'Newer copy should survive'}
      [Windows.Forms.Clipboard]::Clear()
    }else{
      if($p.WaitForExit(17000) -or ![Windows.Forms.Clipboard]::ContainsText()){throw 'Clipboard timeout was too early'}
      if(!$p.WaitForExit(12000) -or $p.ExitCode -or [Windows.Forms.Clipboard]::ContainsText()){throw 'Expected clipboard cleanup after the login window closed'}
    }
  }finally{if(!$p.HasExited){$p.Kill()};$p.Dispose()}
}
Write-Host 'PASS Login masking, explicit reveal, copy exclusion, timed cleanup after dialog exit and newer clipboard preservation'
if((Get-FileHash $vault).Hash -ne $original){throw 'Read-only test changed the library'}
node labs/check-fixtures.cjs $LabProfile
if($LASTEXITCODE){throw 'Synthetic data checks failed'}
