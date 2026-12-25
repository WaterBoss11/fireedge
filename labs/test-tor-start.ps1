# The install job runs after the artifact check on a fresh hosted VM. Nothing
# from this VM is uploaded. External browsing is a separate explicit opt-in.
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
   $env:GITHUB_REPOSITORY -ne 'WaterBoss11/fireedge' -or $env:GITHUB_REF -ne 'refs/heads/labs/signing-review' -or
   $env:GITHUB_JOB -ne 'install' -or $env:GITHUB_EVENT_NAME -ne 'push'){throw 'Expected Labs hosted installer fixture'}
$root="$env:LOCALAPPDATA\FoxEdge Labs"
$install="$env:LOCALAPPDATA\Programs\FoxEdge Labs"
$exe="$install\FoxEdge Labs.exe"
$helper="$install\resources\app\Library.exe"
$flag="$root\tor-start.on"
$component="$root\Tor Browser"
$browser="$component\Browser\firefox.exe"
if((Get-Content "$root\Profile\sentinel") -ne 'labs' -or (Test-Path $flag) -or (Test-Path $component)){
    throw 'Expected fresh installer fixture before startup tests'
}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Windows.Forms
function Assert-LabsClosed {
    if(Get-Process -Name 'FoxEdge Labs' -ErrorAction SilentlyContinue){throw 'Normal Labs process remained open'}
}
function Get-RegularSnapshot {
    @(Get-ChildItem "$root\Profile" -File -Recurse -Force | Sort-Object FullName |
      ForEach-Object { $_.FullName + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join '|'
}
function Open-Startup([switch]$External) {
    $opts=@{FilePath=$exe;PassThru=$true}
    if($External){$opts.ArgumentList='--foxedge-link -- "http://127.0.0.1:27197/ignored"'}
    $proc=Start-Process @opts
    if(!$proc.WaitForExit(15000) -or $proc.ExitCode -ne 0){throw 'Expected an immediate handoff without normal browser startup'}
    for($i=0;$i -lt 80;$i++){
        $launcher=Get-Process -Name Library -ErrorAction SilentlyContinue |
          Where-Object { $_.Path -eq $helper -and $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -eq 'FoxEdge Labs / Tor Browser only' } |
          Select-Object -First 1
        if($launcher){
            if($launcher.SafeHandle.IsInvalid -or !$launcher.WaitForInputIdle(10000)){throw 'Invalid launcher'}
            Assert-LabsClosed
            return $launcher
        }
        Start-Sleep -Milliseconds 200
    }
    throw 'No native Tor-only dialog'
}
function Get-LauncherButton($proc,[string]$pattern){
    for($attempt=0;$attempt -lt 30;$attempt++){
        $proc.Refresh()
        $window=[Windows.Automation.AutomationElement]::FromHandle($proc.MainWindowHandle)
        $controls=$window.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
        foreach($button in $controls){
            $info=$button.Current
            if($info.ProcessId -eq $proc.Id -and $info.ControlType -eq [Windows.Automation.ControlType]::Button -and
               $info.Name -like $pattern -and $info.IsEnabled -and !$info.IsOffscreen){
                $null=$button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
                return $button
            }
        }
        Start-Sleep -Milliseconds 200
    }
    foreach($control in $controls){
        $info=$control.Current
        Write-Host "Native control $($info.ControlType.ProgrammaticName) ID=$($info.AutomationId) enabled=$($info.IsEnabled) visible=$(!$info.IsOffscreen) nameMatch=$($info.Name -like $pattern)"
    }
    throw "Missing expected startup control $pattern"
}
Assert-LabsClosed
$snapshot=Get-RegularSnapshot
[IO.File]::WriteAllText($flag,'1')
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,27197)
$listener.Start()
try{
    foreach($external in @($false,$true)){
        $launcher=Open-Startup -External:$external
        $null=Get-LauncherButton $launcher 'Restore regular startup*'
        $cancelButton=Get-LauncherButton $launcher 'Cancel'
        $cancelButton.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
        if(!$launcher.WaitForExit(10000) -or $launcher.ExitCode -ne 0){throw 'Cancel failed'}
        Assert-LabsClosed
        if($listener.Pending() -or (Test-Path $component) -or !(Test-Path $flag) -or (Get-RegularSnapshot) -cne $snapshot){
            throw 'External link, component, preference or profile changed on cancellation'
        }
    }
}finally{$listener.Stop()}
Write-Host 'PASS Protected cold start and external launch, no loopback connection, profile change or ordinary fallback on cancel'

$event=Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw | ConvertFrom-Json
if($event.head_commit.message -notmatch '\[tor-live\]'){Write-Host 'Live Tor check not selected';exit 0}
if($event.after -ne $env:GITHUB_SHA -or $event.head_commit.id -ne $env:GITHUB_SHA){throw 'Unexpected source revision'}
$launcher=Open-Startup
$button=Get-LauncherButton $launcher 'Install*open'
$button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
if(!$launcher.WaitForExit(235000) -or $launcher.ExitCode -ne 0){throw 'Official installer or launch did not finish'}
$torWindow=$null
for($i=0;$i -lt 120;$i++){
    $torWindow=Get-Process -Name firefox -ErrorAction SilentlyContinue |
        Where-Object {$_.Path -eq $browser -and $_.MainWindowTitle -match 'Tor Browser' -and $_.MainWindowHandle -ne 0} |
        Select-Object -First 1
    if($torWindow){break}
    Start-Sleep -Milliseconds 500
}
if(!$torWindow){throw 'No matching installed Tor Browser window'}
Assert-LabsClosed
Write-Host 'PASS Installed and opened the official package from the Tor-only dialog'
try{
    $env:FOXEDGE_LIVE_TEST='1'
    & "$PSScriptRoot\..\tests\tor-window.ps1" -WindowProcess $torWindow.Id -Labs
}finally{
    Remove-Item Env:FOXEDGE_LIVE_TEST -ErrorAction SilentlyContinue
    if(!$torWindow.HasExited){
        if(!$torWindow.CloseMainWindow() -or !$torWindow.WaitForExit(30000)){throw 'Tor Browser did not close normally'}
    }
}
Assert-LabsClosed
if((Get-RegularSnapshot) -cne $snapshot){throw 'Regular profile changed during Tor Browser use'}
Write-Host 'PASS Regular Labs profile unchanged after Tor Browser use'
