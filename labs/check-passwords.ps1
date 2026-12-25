# Only for a fresh GitHub-hosted Windows account after the browser fixture.
param([string]$AppDir,[string]$LabProfile)
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or !(Test-Path dist\Picker.cs)){
  throw 'Requires the disposable Labs fixture'
}
Add-Type -AssemblyName System.Windows.Forms
$vault=Join-Path $LabProfile 'Library.dpapi'
$original=(Get-FileHash $vault).Hash
function Start-FixtureWindow([string]$Mode,[bool]$TestDisplay=$false) {
  $info=[Diagnostics.ProcessStartInfo]::new()
  $info.FileName=Join-Path $AppDir 'Library.exe'
  $info.Arguments=$Mode
  $info.UseShellExecute=$false
  $info.RedirectStandardOutput=$true
  $info.RedirectStandardInput=$true
  if($TestDisplay){$info.EnvironmentVariables['LABS_TEST_DISPLAY']='1'}
  return [Diagnostics.Process]::Start($info)
}
function Read-FixtureLine($Child,[int]$WaitMs=10000) {
  $read=$Child.StandardOutput.ReadLineAsync()
  if(!$read.Wait($WaitMs)){throw 'Native window timed out'}
  if($null -eq $read.Result -and $Child.WaitForExit(2000)){throw "Native fixture stopped with code $($Child.ExitCode)"}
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
# A duplicate has nothing to save. Stage a different username with the same
# synthetic password and cancel while a real addition is pending.
$source=Get-Content -LiteralPath sample.csv -Raw
try {
  Set-Content -LiteralPath sample.csv -NoNewline -Value ($source.Replace(',person,',',pending,'))
  $p=Start-FixtureWindow 'wizard'
  try {
    $p.StandardInput.WriteLine('pick Passwords')
    if((Read-FixtureLine $p) -ne '1 0 0 0'){throw 'Expected a new login in the preview'}
    if((Get-FileHash $vault).Hash -ne $original){throw 'Preview wrote a pending login'}
    $p.StandardInput.Close()
    if(!$p.WaitForExit(5000) -or $p.ExitCode -or (Get-FileHash $vault).Hash -ne $original){throw 'Cancel saved a pending login'}
  } finally {if(!$p.HasExited){$p.Kill()};$p.Dispose()}
} finally {Set-Content -LiteralPath sample.csv -NoNewline -Value $source}
Write-Host 'PASS Preview and cancellation of a new login preserved the encrypted library'
foreach($replace in @('none','different','same')){
  $p=Start-FixtureWindow 'library' ($replace -eq 'none')
  try {
    if((Read-FixtureLine $p) -ne 'reopened-masked'){throw 'Expected masked login on repeat view'}
    Write-Host 'PASS Closing a revealed login and reopening left it masked and the fixture clipboard unchanged'
    if($replace -eq 'none'){
      if((Read-FixtureLine $p 32000) -ne 'timer-masked'){throw 'Login display timeout failed'}
      Write-Host 'PASS Native login masked after 20 seconds without copying'
      if((Read-FixtureLine $p) -ne 'switch-masked'){throw 'Login window switch failed'}
      Write-Host 'PASS Native login masked on window switch and remained masked on return'
    }
    $stamp=[regex]::Match((Read-FixtureLine $p),'^copy-start ([0-9]+)$')
    if(!$stamp.Success){throw 'Missing native copy timestamp'}
    $copyStart=[long]$stamp.Groups[1].Value
    if((Read-FixtureLine $p) -ne 'clipboard-pending'){throw 'Masked login or copy action failed'}
    if(![Windows.Forms.Clipboard]::ContainsData('ExcludeClipboardContentFromMonitorProcessing')){throw 'Expected clipboard exclusion'}
    if(![Windows.Forms.Clipboard]::ContainsText()){throw 'Expected the synthetic copy to be available'}
    if([Windows.Forms.Clipboard]::GetText() -cne ((Get-Content sample.csv -Tail 1) -split ',')[2]){throw 'Unexpected synthetic copy'}
    if($replace -ne 'none'){
      # A new clipboard write must survive even if its text is identical.
      # Only the generated sample is ever used by this hosted fixture.
      $replacement=if($replace -eq 'same'){((Get-Content sample.csv -Tail 1) -split ',')[2]}else{'later test copy'}
      [Windows.Forms.Clipboard]::SetText($replacement)
      if(!$p.WaitForExit(5000) -or $p.ExitCode -or [Windows.Forms.Clipboard]::GetText() -cne $replacement){throw 'Newer copy should survive'}
      if([Windows.Forms.Clipboard]::ContainsData('ExcludeClipboardContentFromMonitorProcessing')){throw 'New clipboard data was not preserved'}
      [Windows.Forms.Clipboard]::Clear()
      Write-Host "PASS Newer $replace text clipboard write preserved"
    }else{
      # Measure from the native Copy click, including time in the checks above.
      # Windows Stopwatch uses the same monotonic clock in both processes.
      $expected=((Get-Content sample.csv -Tail 1) -split ',')[2]
      do {
        $elapsed=[Diagnostics.Stopwatch]::GetElapsedTime($copyStart).TotalMilliseconds
        if($elapsed -gt 29000){throw 'Missed clipboard expiry observation window'}
        if($p.HasExited -or [Windows.Forms.Clipboard]::GetText() -cne $expected){throw "Synthetic copy unavailable at $elapsed ms"}
        if($elapsed -ge 17000){break}
        Start-Sleep -Milliseconds 200
      } while($true)
      $remaining=[int][math]::Floor(29000-$elapsed)
      if(!$p.WaitForExit($remaining) -or $p.ExitCode -or [Windows.Forms.Clipboard]::ContainsText()){throw 'Expected clipboard cleanup after the login window closed'}
      $finished=[Diagnostics.Stopwatch]::GetElapsedTime($copyStart).TotalMilliseconds
      if($finished -lt 19800 -or $finished -gt 29000){throw "Unexpected copy timer duration $finished ms"}
      Write-Host "PASS Synthetic copy available at $([int]$elapsed) ms and cleared by $([int]$finished) ms"
    }
  }finally{if(!$p.HasExited){$p.Kill()};$p.Dispose()}
}
Write-Host 'PASS Login masking, explicit reveal, copy exclusion, timed cleanup after dialog exit and newer clipboard preservation'
if((Get-FileHash $vault).Hash -ne $original){throw 'Read-only test changed the library'}
node labs/check-fixtures.cjs $LabProfile
if($LASTEXITCODE){throw 'Synthetic data checks failed'}
