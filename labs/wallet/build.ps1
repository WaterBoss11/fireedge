param([Parameter(Mandatory)][string]$OutputFolder)
$ErrorActionPreference='Stop'
$wallet=Join-Path $OutputFolder wallet
New-Item $wallet -ItemType Directory | Out-Null
Push-Location $PSScriptRoot
try {
  npm ci --ignore-scripts --no-audit --no-fund
  if($LASTEXITCODE){throw 'Wallet package verification failed'}
  Copy-Item receive.js,panel.js,QR-LICENSE.txt $wallet
  Copy-Item node_modules\@scure\base\index.js "$wallet\base.js"
  Copy-Item node_modules\@scure\base\LICENSE* "$wallet\BASE-LICENSE.txt"
  Copy-Item node_modules\@noble\hashes\LICENSE* "$wallet\HASHES-LICENSE.txt"
  foreach($name in @('sha2','sha3','utils','_md','_u64')){
    if(Test-Path "node_modules\@noble\hashes\$name.js"){Copy-Item "node_modules\@noble\hashes\$name.js" $wallet}
  }
  $source='https://raw.githubusercontent.com/kazuhikoarase/qrcode-generator/83b7e8fe3fddd3b0368dbafd6ce56995bd25e3c8/js/dist/qrcode.js'
  $p=Join-Path $wallet 'qr.js'
  $curl=if($IsWindows -or $env:OS -eq 'Windows_NT'){'curl.exe'}else{'curl'}
  & $curl -fsSL --retry 2 $source -o $p
  if($LASTEXITCODE){throw 'QR download failed'}
  $clean=[IO.File]::ReadAllText($p).Replace([string][char]13,'').TrimEnd()+[char]10
  [IO.File]::WriteAllText($p,$clean)
  if((Get-FileHash $p).Hash -ne '79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c'){throw 'QR checksum mismatch'}
  Add-Content $p 'export default qrcode;'
  [IO.File]::WriteAllText((Join-Path $wallet 'package.json'),'{"type":"module"}')
  node test.mjs "$wallet"
  if($LASTEXITCODE){throw 'Wallet checks failed'}
} finally {Pop-Location}
