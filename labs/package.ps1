# Run from the repo root with a clean dist/payload containing the tested Labs app.
$ErrorActionPreference='Stop'
$payload=(Resolve-Path dist\payload).Path
$items=Get-ChildItem -LiteralPath $payload -Force -Recurse
$paths=@()
$checks=@()
$remove=@()
$dirs=@()
foreach($entry in $items){
    $name=$entry.FullName.Substring($payload.Length+1)
    if($name -notmatch '^[a-zA-Z0-9_. +()\\-]+$' -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Unexpected package path $name"}
    $checks+='!insertmacro RejectLink "$INSTDIR\'+$name+'"'
    if($entry.PSIsContainer){$dirs+=$name;continue}
    $paths+=$name
    if($name -ne 'FoxEdge Labs.exe'){$remove+='Delete "$INSTDIR\'+$name+'"'}
}
foreach($name in @('FoxEdge Labs.exe','resources\app\Library.exe','resources\app\main.cjs','resources\app\welcome\index.html')){
    if($name -notin $paths){throw "Missing file $name"}
}
if($paths -match '(^|\\)(test[.]cjs|sample[.](html|csv|json)|uninstall[.]exe|labs[.]ico)$'){throw 'Unexpected file in Labs'}
foreach($name in ($dirs|Sort-Object Length -Descending)){$remove+='RMDir "$INSTDIR\'+$name+'"'}
$checks|Set-Content dist\checks.nsh -Encoding ascii
$remove|Set-Content dist\remove.nsh -Encoding ascii
node -e "require('./desktop/icon.cjs')('dist/labs.ico')"
if($LASTEXITCODE){throw 'Failed to prepare the icon'}
$compiler=Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'
& $compiler /V2 labs\setup.nsi
if($LASTEXITCODE){throw 'NSIS compilation failed'}
$hash=(Get-FileHash dist\FoxEdge-Labs-Setup.exe).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$PWD\dist\SHA256SUMS.txt","$hash  FoxEdge-Labs-Setup.exe`n",[Text.Encoding]::ASCII)
Write-Host "Installer SHA256 $hash"
