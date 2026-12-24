# From the repository root on a fresh Windows x64 checkout.
param([switch]$Store)
$ErrorActionPreference='Stop'
$version='45.8.2'
$hash='995589212d0daceb6e37e828dcc565765c343aba9bf2b7acbc4f912c8b1be3b3'
$dest=Join-Path $PWD 'dist\FoxEdge-Labs'
if(Test-Path $dest){throw 'Use a clean output directory'}
New-Item dist -ItemType Directory -Force | Out-Null
curl.exe -fLsS --retry 3 "https://github.com/electron/electron/releases/download/v$version/electron-v$version-win32-x64.zip" -o dist\engine.zip
if($LASTEXITCODE -or (Get-FileHash dist\engine.zip).Hash -ne $hash){throw 'Unexpected Electron runtime'}
Expand-Archive dist\engine.zip $dest
Rename-Item "$dest\electron.exe" 'FoxEdge Labs.exe'
Remove-Item "$dest\resources\default_app.asar"
$folder="$dest\resources\app"
New-Item $folder -ItemType Directory | Out-Null
& "$PWD\labs\wallet\build.ps1" -OutputFolder $folder
Copy-Item LICENSE "$folder\LICENSE.txt"
Copy-Item docs\CODE_SIGNING.md,docs\PRIVACY.md $folder
Copy-Item labs\main.cjs,labs\daily.cjs,labs\updates.cjs,labs\import.cjs,labs\preload.cjs,labs\ui.js,labs\ui.css,labs\index.html,labs\package.json $folder
Copy-Item welcome,newtab,resume $folder -Recurse
Copy-Item newtab\edge-*.png "$folder\resume"
Add-Content "$folder\newtab\address.js" -Value 'if(typeof module!=="undefined")module.exports={destination,webAddress,onionInput};'
Add-Content "$folder\newtab\app.js" -Value ("`n"+(Get-Content labs\home.js -Raw))
node -e "require('./desktop/icon.cjs')('dist/labs.ico')"
if($LASTEXITCODE){throw 'Icon failed'}
$compiler="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$common=@('/nologo','/platform:x64','/codepage:65001','/optimize+','/win32icon:dist\labs.ico',
  '/reference:System.Drawing.dll','/reference:System.Windows.Forms.dll','/reference:System.Net.Http.dll',
  '/reference:System.Runtime.Serialization.dll','/reference:System.Security.dll',
  'desktop\ChromeImport.cs','desktop\ImportWindow.cs','desktop\TorWindow.cs')
if($Store){
  $common=@($common | Where-Object {$_ -ne 'desktop\TorWindow.cs'})+@('/define:STORE')
  Copy-Item store\PRIVACY.md "$folder\PRIVACY.md"
  Set-Content "$folder\store-build.json" '{"store":true}'
}
& $compiler /target:winexe "/out:$folder\Library.exe" @common labs\Library.cs
if($LASTEXITCODE){throw 'Library compilation failed'}
if(Get-ChildItem $dest -Recurse -Filter '*WebView2*'){throw 'Unexpected WebView2 file'}
Write-Host "Built FoxEdge Labs with Electron $version. No WebView2 dependencies."
