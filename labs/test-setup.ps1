# Test only in the disposable account on a fresh GitHub-hosted Windows runner.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true'){throw 'Hosted CI only'}
node labs/check-fixtures.cjs --downloaded
if($LASTEXITCODE){throw 'Downloaded artifact check failed'}
$install="$env:LOCALAPPDATA\Programs\FoxEdge Labs"
$profile="$env:LOCALAPPDATA\FoxEdge Labs"
$stable="$env:LOCALAPPDATA\FoxEdge"
$programs=[Environment]::GetFolderPath('Programs')
$link="$programs\FoxEdge Labs.lnk"
$torLink="$programs\FoxEdge Labs - Open Tor Browser.lnk"
$helper="$install\resources\app\Library.exe"
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FoxEdgeLabsAlpha1'
$exe="$install\FoxEdge Labs.exe"
$setup=(Resolve-Path dist\FoxEdge-Labs-Setup.exe).Path
node labs/daily.test.cjs "$setup"
if($LASTEXITCODE){throw "Daily browser checks failed"}
$client='Software\Clients\StartMenuInternet\FoxEdgeLabs'
$handler='HKCU:\Software\Classes\FoxEdgeLabs.URL'
$registered='HKCU:\Software\RegisteredApplications'
function Read-WebDefaults {
    foreach($scheme in 'http','https'){
        $choice="HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$scheme\UserChoice"
        "$scheme=" + (Get-ItemProperty -Path $choice -ErrorAction SilentlyContinue).ProgId
    }
}
$before=(Read-WebDefaults) -join '|'
foreach($p in @($install,$stable,$profile,$link,$torLink,$key,$handler,"HKCU:\$client")){if(Test-Path $p){throw "Expected clean account at $p"}}
New-Item "$stable\DesktopProfile" -ItemType Directory|Out-Null
Set-Content "$stable\DesktopProfile\sentinel" 'stable'
function Invoke-LabsSetup {
    # No installer flags. A prompt would time out this test.
    $setupProcess=Start-Process $setup -PassThru
    if(!$setupProcess.WaitForExit(90000) -or $setupProcess.ExitCode -ne 0){throw 'Setup did not complete automatically'}
    $browser=$null
    for($i=0;$i -lt 100;$i++){
        $browser=Get-Process -Name 'FoxEdge Labs' -ErrorAction SilentlyContinue |
          Where-Object {$_.Path -eq $exe -and $_.MainWindowHandle -ne 0 -and $_.Responding -and $_.MainWindowTitle -like 'FoxEdge Labs*'} |
          Select-Object -First 1
        if($browser){break}
        Start-Sleep -Milliseconds 250
    }
    if(!$browser){throw 'Labs did not start a responsive window'}
    if((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -ne $exe){throw 'Start link failed'}
    if(!(Test-Path -LiteralPath $torLink)){throw 'Missing separate launcher'}
    $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($torLink)
    if($shortcut.TargetPath -ne $helper -or $shortcut.Arguments -cne 'tor'){throw 'Unexpected Tor launcher or arguments'}
    if((Get-ItemProperty $key).InstallLocation -ne $install){throw 'Uninstall entry missing'}
    if(!(Test-Path "$profile\Profile")){throw 'Expected separate Labs profile'}
    if((Get-ItemPropertyValue $registered 'FoxEdge Labs') -cne "$client\Capabilities"){throw 'Missing Windows app registration'}
    foreach($scheme in 'http','https'){
        if((Get-ItemPropertyValue "HKCU:\$client\Capabilities\URLAssociations" $scheme) -cne 'FoxEdgeLabs.URL'){throw 'Missing protocol registration'}
    }
    if((Get-Item "$handler\shell\open\command").GetValue('') -cne ('"'+$exe+'" --foxedge-link -- "%1"')){throw 'Incorrect web link command'}
    if(((Read-WebDefaults) -join '|') -cne $before){throw 'Setup changed existing defaults'}
    Write-Host 'PASS Per-user HTTP and HTTPS registration without changing Windows choices'
    if(!$browser.CloseMainWindow() -or !$browser.WaitForExit(15000)){throw 'Close failed'}
    Start-Sleep -Seconds 2
}
Invoke-LabsSetup
$source=(Resolve-Path dist\payload).Path
$files=Get-ChildItem -LiteralPath $source -Recurse -File -Force
function Assert-InstalledInventory([bool]$Repeat=$false){
    # Check extracted installer output, not just the uncompressed artifact.
    # The installer generates these two files; the repeat test adds one sentinel.
    $extra=@('labs.ico','Uninstall.exe')
    if($Repeat){$extra+='extra-user-file.txt'}
    $expected=@(Get-ChildItem -LiteralPath $source -Force -Recurse | ForEach-Object {
        $_.FullName.Substring($source.Length+1)
    })+$extra
    $actual=@(Get-ChildItem -LiteralPath $install -Force -Recurse | ForEach-Object {
        if($_.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected linked installed entry'}
        $_.FullName.Substring($install.Length+1)
    })
    if(Compare-Object -ReferenceObject $expected -DifferenceObject $actual -CaseSensitive){throw 'Unexpected or missing installed entry'}
    foreach($file in $files){
        $rel=$file.FullName.Substring($source.Length+1)
        if((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath "$install\$rel").Hash){throw "Payload mismatch $rel"}
    }
    Write-Host "PASS Exact installed inventory and $($files.Count) payload hashes (repeat=$Repeat)"
}
Assert-InstalledInventory
Write-Host 'PASS Normal setup, auto launch, shortcut and uninstall entry'
Set-Content "$profile\Profile\sentinel" 'labs'
Set-Content "$install\extra-user-file.txt" 'keep'
Invoke-LabsSetup
Assert-InstalledInventory $true
Write-Host 'PASS Repeat setup and launch'
# Open the actual Start shortcut. Dismiss the initial dialog without downloading
# a component or initiating a Tor connection. No clipboard or keystrokes needed.
function Get-LabsSnapshot {
    @(Get-ChildItem -LiteralPath $profile -File -Force -Recurse | Sort-Object FullName |
      ForEach-Object { $_.FullName + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join '|'
}
function Assert-NoBrowser {
    if(Get-Process -Name 'FoxEdge Labs' -ErrorAction SilentlyContinue | Where-Object Path -eq $exe){throw 'Normal browser opened during Tor launch'}
    if(Test-Path "$profile\Tor Browser"){throw 'Unexpected component installation'}
}
Assert-NoBrowser
$snapshot=Get-LabsSnapshot
$bad=Start-Process -FilePath $helper -ArgumentList 'tor','https://example.invalid/' -PassThru
if(!$bad.WaitForExit(10000) -or $bad.ExitCode -ne 2){throw 'Launcher must reject extra arguments'}
Start-Process -FilePath $torLink
$dialog=$null
for($i=0;$i -lt 80;$i++){
    Assert-NoBrowser
    $dialog=Get-Process -Name Library -ErrorAction SilentlyContinue |
      Where-Object { $_.Path -eq $helper -and $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -like 'FoxEdge*Tor Browser' } |
      Select-Object -First 1
    if($dialog){break}
    Start-Sleep -Milliseconds 200
}
if(!$dialog){throw 'Tor launcher did not open a separate native dialog'}
# The shortcut ran through Explorer. Acquire the process handle before asking
# the window to close so its exit status remains observable after termination.
try {
    if($dialog.SafeHandle.IsInvalid){throw 'Missing launcher process handle'}
    if(!$dialog.WaitForInputIdle(10000)){throw 'Tor dialog did not become idle'}
    if(!$dialog.CloseMainWindow()){throw 'Tor launcher rejected window close'}
    if(!$dialog.WaitForExit(10000)){throw 'Tor launcher did not exit after cancel'}
    if($null -eq $dialog.ExitCode){throw 'Missing Tor launcher exit code'}
    if($dialog.ExitCode -ne 0){throw "Tor launcher returned $($dialog.ExitCode)"}
} finally {$dialog.Dispose()}
Assert-NoBrowser
if((Get-LabsSnapshot) -cne $snapshot){throw 'Normal profile changed during Tor launcher check'}
Write-Host 'PASS Separate Tor launcher, extra argument rejection, cancel without normal browser or profile changes'
& powershell.exe -NoProfile -NonInteractive -STA -File ./labs/test-tor-start.ps1
if($LASTEXITCODE){throw 'Tor startup check failed'}
$uninstall=Start-Process "$install\Uninstall.exe" -ArgumentList '/S' -PassThru
if(!$uninstall.WaitForExit(15000)){throw 'Uninstaller did not start'}
for($i=0;$i -lt 120 -and ((Test-Path $key) -or (Test-Path "$install\Uninstall.exe"));$i++){Start-Sleep -Milliseconds 250}
foreach($p in @($exe,$link,$torLink,$key,"$install\Uninstall.exe","$install\resources\app\Library.exe")){if(Test-Path $p){throw "Leftover file or registration $p"}}
if((Test-Path $handler) -or (Test-Path "HKCU:\$client") -or (Get-ItemProperty $registered -ErrorAction SilentlyContinue).'FoxEdge Labs'){throw 'Web link registration left behind'}
if(((Read-WebDefaults) -join '|') -cne $before){throw 'Removal changed existing defaults'}
Write-Host 'PASS Removal cleaned up web link registration and preserved Windows choices'
if((Get-Content "$profile\Profile\sentinel") -ne 'labs' -or (Get-Content "$install\extra-user-file.txt") -ne 'keep'){throw 'User files changed'}
if((Get-Content "$stable\DesktopProfile\sentinel") -ne 'stable' -or (Get-ChildItem $stable -Recurse -Force).Count -ne 2){throw 'Stable data changed'}
Write-Host 'PASS Uninstall preserved Labs data, unrelated file and stable profile'
