# Disposable Windows CI only. No credentials, custom Tor configuration or browser automation ports.
param([Parameter(Mandatory)][int]$WindowProcess)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:FOXEDGE_LIVE_TEST -ne '1') { throw 'Hosted test runner only' }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Windows.Forms
Add-Type 'using System; using System.Runtime.InteropServices; public class TestFocus {
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr w);
}'
$app = Get-Process -Id $WindowProcess
$exe = $app.Path
$tree = Join-Path (Resolve-Path .\dist).Path 'desktop-*\Preview Test\Tor Browser\Browser\firefox.exe'
if ($exe -notlike $tree -or $app.MainWindowTitle -notmatch 'Tor Browser') { throw 'Unexpected test window' }
$handle = $app.MainWindowHandle
$window = [Windows.Automation.AutomationElement]::FromHandle($handle)
$script:samples = 0
$script:local = 0
$script:external = 0
$script:relay = 0
$script:dns = 0
$site = '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion'
$torExe = Join-Path (Split-Path $exe) 'TorBrowser\Tor\tor.exe'
function Measure-WindowTraffic {
    # Count only sockets of this disposable installation. Never print remote endpoints.
    $b = @(Get-Process -Name firefox -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | Select-Object -ExpandProperty Id)
    $t = @(Get-Process -Name tor -ErrorAction SilentlyContinue | Where-Object Path -eq $torExe | Select-Object -ExpandProperty Id)
    if ($b.Count -eq 0) { throw 'Browser closed during check' }
    $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
    foreach($c in $connections) {
        if ($b -contains $c.OwningProcess) {
            if ([Net.IPAddress]::IsLoopback([ipaddress]$c.RemoteAddress)) { $script:local++ } else { $script:external++ }
        }
        if ($t -contains $c.OwningProcess -and ![Net.IPAddress]::IsLoopback([ipaddress]$c.RemoteAddress)) { $script:relay++ }
    }
    if (Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -eq $site }) { $script:dns++ }
    $script:samples++
}
function Get-ConnectButton {
    $buttons = $window.FindAll([Windows.Automation.TreeScope]::Descendants,
        [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ControlTypeProperty,[Windows.Automation.ControlType]::Button))
    foreach ($button in $buttons) {
        if ($button.Current.Name -in @('Connect','Connect to Tor') -and $button.Current.IsEnabled) { return $button }
    }
}
function Send-TestKey([string]$Key) {
    if ([TestFocus]::GetForegroundWindow() -ne $handle) {throw 'Test window does not have focus'}
    [Windows.Forms.SendKeys]::SendWait($Key)
    Start-Sleep -Milliseconds 500
}
function Open-TestPage([string]$Url) {
    [void][TestFocus]::SetForegroundWindow($handle)
    Start-Sleep -Milliseconds 500
    Send-TestKey '^l'
    [Windows.Forms.Clipboard]::SetText($Url)
    Send-TestKey '^v'
    Send-TestKey '{ENTER}'
    [Windows.Forms.Clipboard]::Clear()
}
function Wait-TestPage([string]$Title, [int]$Limit) {
    $until = (Get-Date).AddSeconds($Limit)
    do {
        Measure-WindowTraffic
        $app.Refresh()
        $heading = $app.MainWindowTitle
        if ($heading -match $Title) {return $true}
        if ($heading -match 'not using Tor|Sorry\.') {throw 'Official Tor check returned a negative result'}
        Start-Sleep -Milliseconds 900
    } while((Get-Date) -lt $until)
    return $false
}
try {
    Measure-WindowTraffic
    $button=Get-ConnectButton
    if ($null -eq $button) { Start-Sleep -Seconds 3; $button=Get-ConnectButton }
    if ($null -eq $button) {throw 'Connect control not available in the official browser'}
    $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
    Write-Output 'Selected Connect in the verified Tor Browser window.'
    Start-Sleep -Seconds 9
    Open-TestPage 'https://check.torproject.org/'
    $check=Wait-TestPage 'Congratulations.*(use Tor|using Tor|configured)' 90
    Write-Output "Tor Project positive check page: $check"
    Open-TestPage "http://$site/"
    $onion=Wait-TestPage 'Tor Project\s*(\||-|—)|The Tor Project|Tor Project.*(privacy|online)' 65
    Write-Output "Official Tor Project onion homepage loaded: $onion"
    if (!$check -or !$onion) {throw 'Could not verify both page titles'}
    if (!$local -or !$relay -or $external -or $dns) {throw 'Unexpected socket or DNS result'}
} finally {
    Write-Output "Samples=$samples browserLoopbackObservations=$local browserExternalObservations=$external torExternalObservations=$relay onionCacheHits=$dns"
}
