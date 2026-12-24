# Runs only on an empty GitHub-hosted Windows machine, never against a user's profile.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {throw 'Hosted Windows CI only'}
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'FoxEdge'
if ((Test-Path $root) -or (Get-Process FoxEdge -ErrorAction SilentlyContinue)) {throw 'Expected a clean Windows user'}
$exe = Join-Path $root 'Desktop\App\FoxEdge.exe'
$prior = (Resolve-Path .\prior.exe).Path
$next = (Resolve-Path .\dist\standalone\FoxEdge-Setup.exe).Path
if ((Get-FileHash $prior).Hash -ne 'aa3308ebf6b024462c0c59085721aa5b169dbc472c38d4f8df3564eb86b54cb7') {throw 'Unexpected prior build'}
if ((Get-Item $next).VersionInfo.FileVersion -ne '1.4.2.0') {throw 'Incorrect candidate'}
function Wait-FoxEdgeWindow([int]$Previous) {
    for($i=0;$i -lt 150;$i++){
        $found = Get-Process -Name FoxEdge -ErrorAction SilentlyContinue |
            Where-Object {$_.Path -eq $exe -and $_.Id -ne $Previous -and $_.MainWindowHandle -ne 0 -and $_.Responding} |
            Select-Object -First 1
        if($found){return $found}
        Start-Sleep -Milliseconds 250
    }
    throw 'FoxEdge did not open a responsive window'
}
$first = Start-Process -FilePath $prior -PassThru
if (!$first.WaitForExit(35000) -or $first.ExitCode -ne 0) {throw 'Initial setup failed'}
$before = Wait-FoxEdgeWindow 0
if ((Get-Item $exe).VersionInfo.FileVersion -ne '1.4.0.0') {throw 'Wrong original version'}
$profile = Join-Path $root 'DesktopProfile'
for($i=0;$i -lt 60 -and !(Test-Path $profile);$i++){Start-Sleep -Milliseconds 250}
if (!(Test-Path $profile)) {throw 'Profile was not created'}
$marker = Join-Path $profile 'check-github-updates.disabled'
New-Item -ItemType File -Path $marker | Out-Null
Start-Sleep -Seconds 2
# Exercise the real setup wait path. This installer was built locally in this CI job.
$setup = Start-Process -FilePath $next -ArgumentList '--update' -PassThru
Start-Sleep -Seconds 2
if($setup.HasExited -or $before.HasExited -or (Get-Item $exe).VersionInfo.FileVersion -ne '1.4.0.0') {throw 'Setup did not wait'}
if(!$before.CloseMainWindow() -or !$before.WaitForExit(15000)) {throw 'Old window did not close normally'}
if(!$setup.WaitForExit(40000) -or $setup.ExitCode -ne 0) {throw 'Update handoff failed'}
$after = Wait-FoxEdgeWindow $before.Id
if((Get-Item $exe).VersionInfo.FileVersion -ne '1.4.2.0' -or !(Test-Path $marker)) {throw 'Wrong version or preference lost'}
if(Test-Path (Join-Path $root 'Desktop\backup-*')) {throw 'A stale backup remains'}
$lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'FoxEdge Desktop.lnk'
if((New-Object -ComObject WScript.Shell).CreateShortcut($lnk).TargetPath -ne $exe){throw 'Start shortcut points to wrong version'}
Start-Sleep -Seconds 3
if(!$after.CloseMainWindow() -or !$after.WaitForExit(15000)) {throw 'Updated window did not close normally'}
Write-Output 'Update restart passed: 1.4.0 open, setup wait, normal close, cleanup, Start shortcut, 1.4.2 window and preserved preference.'
