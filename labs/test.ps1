$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Use a disposable hosted Windows runner'}
$folder="$dest\resources\app"
if(!$Store){
  node labs/daily.test.cjs "$folder\Library.exe"
  if($LASTEXITCODE){throw 'Daily browser or unsigned helper rejection checks failed'}
}
$lab=if($Store){"$env:LOCALAPPDATA\FoxEdge Labs Store"}else{"$env:LOCALAPPDATA\FoxEdge Labs"}
if(Test-Path $lab){throw 'Test requires a clean Windows account'}
$env:LABS_LOG="$PWD\dist\run.log"
$stable="$env:LOCALAPPDATA\FoxEdge\DesktopProfile"
New-Item $stable -ItemType Directory | Out-Null
Set-Content "$stable\sentinel.txt" 'stable'
# No test hooks are shipped. Compile the fixture picker in a disposable copy.
$fixture=Get-Content labs\Library.cs -Raw
$fixture=$fixture.Replace('if(choose.ShowDialog()!=DialogResult.OK)','choose.FileName=Path.Combine(Environment.GetEnvironmentVariable("LABS_FIXTURES"),k==Kind.Passwords?"sample.csv":k==Kind.History?"sample.json":"sample.html");if(String.IsNullOrEmpty(choose.FileName))')
$env:LABS_FIXTURES=$PWD.Path
$fixture=$fixture.Replace('catch(Exception){Console.WriteLine("error");}', 'catch(Exception ex){File.AppendAllText(Environment.GetEnvironmentVariable("LABS_LOG"),ex.ToString());Console.WriteLine("error");}')
$fixture=$fixture.Replace('if(view.ShowDialog()==DialogResult.OK)', 'PasswordFixture.Drive(view);if(view.ShowDialog()==DialogResult.OK)')
Set-Content dist\Picker.cs $fixture
Set-Content sample.json '{"Browser History":[{"url":"https://example.com/","title":"Site","time_usec":1700000000000000}]}'
try {
  Set-Content sample.csv "url,username,password`nhttps://example.org,person,private-demo-$([guid]::NewGuid().ToString('N'))"
  Set-Content sample.html "<!DOCTYPE NETSCAPE-Bookmark-file-1>`n<DT><A HREF=`"https://example.org/`">Example</A>"
  & $compiler /target:winexe "/out:$folder\Library.exe" @common dist\Picker.cs labs\PasswordFixture.cs
  if($LASTEXITCODE){throw 'Fixture compile failed'}
  (Get-Content "$folder\main.cjs" -Raw).Replace("then(boot).catch(()=>{dialog.showErrorBox","then(boot).catch(e=>{log(e.stack);dialog.showErrorBox") | Set-Content "$folder\main.cjs"
  (Get-Content "$folder\import.cjs" -Raw).Replace("const done=()=>{", "const done=code=>{require('node:fs').appendFileSync(process.env.LABS_LOG,'native closed '+code+'\n');") | Set-Content "$folder\import.cjs"
  Add-Content "$folder\main.cjs" ("`n"+(Get-Content labs\test.cjs -Raw))
  function Show-CheckedLog {
    if(Test-Path $env:LABS_LOG){
      $lines=Get-Content -LiteralPath $env:LABS_LOG
      $address=[regex]::Match((Get-Content labs/wallet/test.mjs -Raw), "const example='([^']+)'").Groups[1].Value
      if(!$address){throw 'Missing public test marker. Output withheld.'}
      if(($lines -match 'private-demo-') -or ($lines -cmatch ([regex]::Escape($address)))){throw 'Synthetic fixture marker in browser log. Output withheld.'}
      $lines
    }
  }
  $passes=@('1','2','3')
  if(!$Store){$passes+=@('4','5','6','7')}
  foreach($pass in $passes){
    $env:LABS_PASS=$pass
    $before=if(Test-Path $env:LABS_LOG){(Get-Item $env:LABS_LOG).Length}else{0}
    $launch=@{}
    if($pass -eq '4'){$launch.ArgumentList='--foxedge-link -- "http://127.0.0.1:27189/from-app?test=1#section"'}
    $proc=Start-Process "$dest\FoxEdge Labs.exe" -WorkingDirectory $PWD -PassThru @launch
    if(!$proc.WaitForExit(50000)){
      Show-CheckedLog
      throw 'Timed out waiting for Labs'
    }
    if($proc.ExitCode -or (Get-Item $env:LABS_LOG).Length -le $before -or (Get-Content $env:LABS_LOG -Tail 1) -ne 'PASS'){
      Show-CheckedLog
      throw 'Browser fixture failed'
    }
  }
  Show-CheckedLog
  if(!$Store -and !(Test-Path "$lab\tor-start.on")){throw 'Expected Tor-only setting after exit'}
  if((Get-Content "$stable\sentinel.txt") -ne 'stable' -or (Get-ChildItem $stable).Count -ne 1){throw 'Stable profile changed'}
  Write-Host 'Stable profile untouched'

  & ./labs/check-passwords.ps1 -AppDir $folder -LabProfile $lab
}finally{
  Remove-Item -LiteralPath sample.csv -Force
}
