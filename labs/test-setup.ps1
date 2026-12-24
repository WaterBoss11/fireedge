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
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FoxEdgeLabsAlpha1'
$exe="$install\FoxEdge Labs.exe"
$setup=(Resolve-Path dist\FoxEdge-Labs-Setup.exe).Path
foreach($p in @($install,$stable,$profile,$link,$key)){if(Test-Path $p){throw "Expected clean account at $p"}}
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
    if((Get-ItemProperty $key).InstallLocation -ne $install){throw 'Uninstall entry missing'}
    if(!(Test-Path "$profile\Profile")){throw 'Expected separate Labs profile'}
    if(!$browser.CloseMainWindow() -or !$browser.WaitForExit(15000)){throw 'Close failed'}
    Start-Sleep -Seconds 2
}
Invoke-LabsSetup
$source=(Resolve-Path dist\payload).Path
$files=Get-ChildItem $source -Recurse -File -Force
foreach($file in $files){
    $rel=$file.FullName.Substring($source.Length+1)
    if((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath "$install\$rel").Hash){throw "Payload mismatch $rel"}
}
Write-Host "PASS Normal setup, auto launch, shortcut, uninstall entry, $($files.Count) file hashes"
Set-Content "$profile\Profile\sentinel" 'labs'
Set-Content "$install\extra-user-file.txt" 'keep'
Invoke-LabsSetup
Write-Host 'PASS Repeat setup and launch'
$uninstall=Start-Process "$install\Uninstall.exe" -ArgumentList '/S' -PassThru
if(!$uninstall.WaitForExit(15000)){throw 'Uninstaller did not start'}
for($i=0;$i -lt 120 -and ((Test-Path $key) -or (Test-Path "$install\Uninstall.exe"));$i++){Start-Sleep -Milliseconds 250}
foreach($p in @($exe,$link,$key,"$install\Uninstall.exe","$install\resources\app\Library.exe")){if(Test-Path $p){throw "Leftover file or registration $p"}}
if((Get-Content "$profile\Profile\sentinel") -ne 'labs' -or (Get-Content "$install\extra-user-file.txt") -ne 'keep'){throw 'User files changed'}
if((Get-Content "$stable\DesktopProfile\sentinel") -ne 'stable' -or (Get-ChildItem $stable -Recurse -Force).Count -ne 2){throw 'Stable data changed'}
Write-Host 'PASS Uninstall preserved Labs data, unrelated file and stable profile'
