// Node 24, Windows x64, .NET Framework 4.8. No npm dependencies.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const run = (cmd, args) => execFileSync(cmd, args, { stdio: 'inherit', windowsHide: true });
const digest = (file) => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
process.chdir(path.resolve(__dirname, '..'));
const version = '1.0.4402.50';
const sdkHash = 'ce932a5fc2e49a050839434eec3d31f8ff0b7cb8e2ffcc79cb541b256f4b1f2b';
const sdk = 'dist/webview2-' + version + '.zip';
fs.mkdirSync('dist', { recursive: true });
if (!fs.existsSync(sdk)) {
  run('curl.exe', [
    '--fail',
    '--silent',
    '--show-error',
    '--output',
    sdk,
    'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/' +
      version +
      '/microsoft.web.webview2.' +
      version +
      '.nupkg',
  ]);
}
assert.equal(digest(sdk), sdkHash, 'Unexpected WebView2 SDK package');
const dir = fs.mkdtempSync('dist/desktop-');
const payload = dir + '/app';
const ext = payload + '/Pages';
fs.mkdirSync(ext, { recursive: true });
const ps = path.join(
  process.env.SystemRoot,
  'System32',
  'WindowsPowerShell',
  'v1.0',
  'powershell.exe',
);
run(ps, [
  '-NoProfile',
  '-NonInteractive',
  '-Command',
  "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('" +
    sdk +
    "','" +
    dir +
    "/sdk')",
]);
const refs = ['Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll'];
for (const library of refs)
  fs.copyFileSync(dir + '/sdk/lib/net462/' + library, payload + '/' + library);
fs.copyFileSync(
  dir + '/sdk/runtimes/win-x64/native/WebView2Loader.dll',
  payload + '/WebView2Loader.dll',
);
for (const doc of ['LICENSE.txt', 'NOTICE.txt'])
  fs.copyFileSync(dir + '/sdk/' + doc, payload + '/WebView2-' + doc);
const home = require('../newtab/manifest.json');
const resume = require('../resume/manifest.json');
for (const name of [
  ...Object.values(home.icons),
  'edge-256.png',
  'app.js',
  'index.html',
  'style.css',
  'address.js',
  'manrope.woff2',
  'OFL.txt',
])
  fs.copyFileSync('newtab/' + name, ext + '/' + name);
for (const name of ['resume.js', 'storage.js', 'popup.css', 'popup.js', 'popup.html'])
  fs.copyFileSync('resume/' + name, ext + '/' + name);
const manifest = {
  ...resume,
  name: 'FoxEdge Desktop',
  version: '1.2.0',
  content_security_policy: home.content_security_policy,
};
delete manifest.action;
fs.writeFileSync(ext + '/manifest.json', JSON.stringify(manifest, null, 2) + '\n');
fs.appendFileSync(
  ext + '/popup.css',
  '\nbody{margin:12vh auto;border:1px solid #38343c;border-radius:18px;background:#19181c} @media(max-width:330px){body{width:auto}}\n',
);
const icon = dir + '/FoxEdge.ico';
require('./icon.cjs')(icon);
const csc = path.join(
  process.env.SystemRoot,
  'Microsoft.NET',
  'Framework64',
  'v4.0.30319',
  'csc.exe',
);
const win = (s) => path.normalize(s);
function compile(name, sources, extra) {
  run(csc, [
    '/nologo',
    '/platform:x64',
    '/target:winexe',
    '/codepage:65001',
    '/optimize+',
    '/win32icon:' + win(icon),
    '/out:' + win(name),
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll',
    ...extra,
    ...sources.map(win),
  ]);
}
const appRefs = refs.map((f) => '/reference:' + win(payload + '/' + f));
compile(payload + '/FoxEdge.exe', ['desktop/Browser.cs'], appRefs);
const names = fs
  .readdirSync(payload)
  .filter((n) => n !== 'Pages')
  .concat(fs.readdirSync(ext).map((f) => 'Pages/' + f))
  .sort();
const exe = dir + '/FoxEdge-Setup.exe';
compile(
  exe,
  ['desktop/Install.cs'],
  names.map((n) => '/resource:' + win(payload + '/' + n) + ',file.' + n.replace('/', '!')),
);
const test = dir + '/verify';
const setup = () => run(path.resolve(exe), ['--extract', path.resolve(test)]);
setup();
setup();
for (const n of names) assert.equal(digest(payload + '/' + n), digest(test + '/' + n));
const edited = test + '/Pages/app.js';
fs.writeFileSync(edited, 'local change');
assert.throws(setup, (e) => e.status === 1);
assert.equal(fs.readFileSync(edited, 'utf8'), 'local change');
console.log('Verified embedded files, repeat setup and overwrite protection.');
if (process.argv.includes('--smoke')) {
  const shortcutTest = dir + '/ShortcutTest.exe';
  compile(
    shortcutTest,
    ['desktop/Install.cs'],
    [
      '/define:VERIFY',
      ...names.map((n) => '/resource:' + win(payload + '/' + n) + ',file.' + n.replace('/', '!')),
    ],
  );
  run(path.resolve(shortcutTest), [path.resolve(dir, 'shortcut-check')]);
  console.log('Verified Windows shortcut target in test directory.');
  compile(
    payload + '/Smoke.exe',
    ['desktop/Browser.cs', 'desktop/Smoke.cs'],
    [...appRefs, '/define:SMOKE'],
  );
  for (const name of ['smoke.txt', 'reopen.txt']) {
    const log = path.resolve(dir, name);
    try {
      execFileSync(path.resolve(payload, 'Smoke.exe'), [log], {
        windowsHide: true,
        timeout: 45000,
      });
    } finally {
      if (fs.existsSync(log)) console.log(fs.readFileSync(log, 'utf8'));
    }
    assert.match(fs.readFileSync(log, 'utf8'), /PASS/);
  }
}
const filename = path.basename(exe);
fs.mkdirSync('dist/standalone', { recursive: true });
fs.copyFileSync(exe, 'dist/standalone/' + filename);
fs.writeFileSync('dist/standalone/SHA256SUMS.txt', digest(exe) + '  ' + filename + '\n');
console.log(dir, filename, digest(exe));
