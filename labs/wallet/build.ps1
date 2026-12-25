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
  # MIT, QR-LICENSE.txt. Preserve the existing hash after CRLF normalization.
  # https://github.com/kazuhikoarase/qrcode-generator/blob/83b7e8fe3fddd3b0368dbafd6ce56995bd25e3c8/js/dist/qrcode.js
  $p=Join-Path $wallet 'qr.js'
  $vendor=Join-Path $PSScriptRoot 'qrcode.vendor.js'
  $clean=[IO.File]::ReadAllText($vendor).Replace([string][char]13,'').TrimEnd()+[char]10
  [IO.File]::WriteAllText($p,$clean)
  if((Get-FileHash $p).Hash -ne '79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c'){throw 'QR checksum mismatch'}
  Add-Content $p 'export default qrcode;'
  [IO.File]::WriteAllText((Join-Path $wallet 'package.json'),'{"type":"module"}')
  node test.mjs "$wallet"
  if($LASTEXITCODE){throw 'Wallet checks failed'}
} finally {Pop-Location}
