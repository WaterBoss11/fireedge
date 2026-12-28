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
  version: '1.4.2',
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
const signRelease = process.argv.includes('--sign');
function signWindows(file, verifyOnly = false) {
  if (!signRelease) return;
  run(ps, [
    '-NoProfile', '-NonInteractive', '-File', path.resolve('desktop/Sign-Windows.ps1'),
    '-File', path.resolve(file), ...(verifyOnly ? ['-VerifyOnly'] : []),
  ]);
}
// [NEW DRAFT] Optional Azure Artifact Signing of the inner FoxEdge.exe, only when the workflow sets FOXEDGE_AZURE_SIGN=1. The
// script skips with an [UNSIGNED DEV BUILD] notice when secrets are absent or on pull requests. The Azure secrets are taken out
// of process.env right away, so csc, the smoke tests and every installer this script starts never inherit them.
const AZURE_SECRET_NAMES = ['AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET', 'ARTIFACT_SIGNING_ENDPOINT',
  'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE', 'FOXEDGE_PUBLISHER'];
const azureSecrets = {};
for (const k of AZURE_SECRET_NAMES) {
  if (process.env[k]) azureSecrets[k] = process.env[k];
  delete process.env[k];
}
function signInnerWithAzure(file) {
  if (process.env.FOXEDGE_AZURE_SIGN !== '1') return;
  const { spawnSync } = require('child_process');
  const done = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-File', path.resolve('desktop/Sign-ArtifactSigning.ps1'),
    '-File', path.resolve(file)], { stdio: 'inherit', env: { ...process.env, ...azureSecrets } });
  if (done.status !== 0) throw new Error('Signing the inner FoxEdge.exe failed');
}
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
appRefs.push('/reference:System.Net.Http.dll', '/reference:System.Security.dll', '/reference:System.Runtime.Serialization.dll');
const sources = ['desktop/Browser.cs', 'desktop/ChromeImport.cs', 'desktop/ImportWindow.cs', 'desktop/PrivacySettings.cs', 'desktop/TorWindow.cs', 'desktop/Updates.cs', 'desktop/UpdatePackage.cs'];
compile(payload + '/FoxEdge.exe', sources, appRefs);
// Sign before embedding, then sign the completed installer.
signWindows(payload + '/FoxEdge.exe');
signInnerWithAzure(payload + '/FoxEdge.exe');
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
signWindows(exe);
const test = dir + '/verify';
const setup = () => run(path.resolve(exe), ['--extract', path.resolve(test)]);
setup();
setup();
for (const n of names) assert.equal(digest(payload + '/' + n), digest(test + '/' + n));
signWindows(test + '/FoxEdge.exe', true);
signWindows(exe, true);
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
    [...sources, 'desktop/Smoke.cs', 'desktop/ImportTests.cs'],
    [...appRefs, '/define:SMOKE'],
  );
  function smoke(app, folder, name) {
    const log = path.resolve(folder, name);
    try {
      execFileSync(path.resolve(app, 'Smoke.exe'), [log], {
        windowsHide: true,
        timeout: process.env.FOXEDGE_COMPONENT_TEST === '1' ? 390000 : 45000,
      });
    } finally {
      if (fs.existsSync(log)) console.log(fs.readFileSync(log, 'utf8'));
    }
    assert.match(fs.readFileSync(log, 'utf8'), /PASS/);
  }
  for (const name of ['smoke.txt', 'reopen.txt']) smoke(payload, dir, name);
  if (process.argv.includes('--upgrade-from')) {
    const old = path.resolve(process.argv[process.argv.indexOf('--upgrade-from') + 1]);
    const recent = digest(old) === 'da58cac8a8e4367b591030d5f38c69614cedde4225a0f11768d4d00bfc5e2d86' ||
      digest(old) === '784062d067d45d8bafc6b93cc8160fc7a363ca89d9d868e694cddc1712a0b326' ||
      digest(old) === '3e9f8150ec91af85224ff60a3b9cdf9ec601fbad03bfaa9a1c3af8ef52727b73' ||
      digest(old) === 'aa3308ebf6b024462c0c59085721aa5b169dbc472c38d4f8df3564eb86b54cb7' ||
      digest(old) === '4b596adf27969a80594eb7bc6083d01e22bb7e22873182a6ea9a36a81590d25e' ||
      digest(old) === 'a955ddb80a63b77371bf2c95c8dd26ad8f02b57273e1488ef7bedd0f698370c7' ||
      digest(old) === '1a49d685d0e6d0bd4adebee1f44ccd7c21b0b633e849d38c3923fc6767476759';
    if (!recent) assert.equal(digest(old), '69f87cb7f599b52ff22630db1c99662196767f1ae931633828f409cfc6dad8df');
    const root = path.resolve(dir, 'upgrade-check');
    const app = path.join(root, 'Local', recent ? 'App' : '1.2.0');
    run(old, ['--extract', app]);
    // The optional Tor component was tested on the fresh profile above.
    delete process.env.FOXEDGE_COMPONENT_TEST;
    const probe = path.join(app, 'Smoke.exe');
    fs.copyFileSync(payload + '/Smoke.exe', probe);
    smoke(app, root, 'smoke.txt');
    fs.unlinkSync(probe);
    const upgrade = () => run(path.resolve(shortcutTest), [root]);
    const custom = path.join(app, 'Pages', 'resume.js');
    const original = fs.readFileSync(custom);
    fs.appendFileSync(custom, '\n// local customization');
    assert.throws(upgrade, (e) => e.status === 1);
    assert.match(fs.readFileSync(custom, 'utf8'), /local customization$/);
    fs.writeFileSync(custom, original);
    const local = path.dirname(app);
    const previous = names.map(n => digest(path.join(app, n)));
    // Fail before first startup. Setup should restore the old app at its original path.
    assert.throws(() => run(path.resolve(shortcutTest), [root, '--fail-before-ready']), e => e.status === 4);
    assert.deepEqual(names.map(n => digest(path.join(app, n))), previous);
    const clean = path.join(local, 'backup-' + 'a'.repeat(32));
    const legacy = path.join(local, 'backup-1.2-' + 'b'.repeat(32));
    const edited = path.join(local, 'backup-' + 'c'.repeat(32));
    const foreign = path.join(local, 'backup-personal');
    const preview = path.join(local, 'Preview');
    for (const copy of [clean, legacy, edited, foreign, preview]) fs.cpSync(app, copy, { recursive: true });
    fs.appendFileSync(path.join(edited, 'Pages', 'app.js'), '\n// customized');
    upgrade();
    upgrade();
    for (const n of names) assert.equal(digest(path.join(app, n)), digest(payload + '/' + n));
    assert.deepEqual(fs.readdirSync(local).filter(n => n.startsWith('backup-')).sort(),
      [path.basename(edited), path.basename(foreign)].sort());
    assert.match(fs.readFileSync(path.join(edited, 'Pages', 'app.js'), 'utf8'), /customized$/);
    for (const copy of [preview, foreign]) assert.deepEqual(names.map(n => digest(path.join(copy, n))), previous);
    assert.equal(fs.readdirSync(root).filter(n => n.endsWith('.lnk')).length, 1);
    fs.copyFileSync(payload + '/Smoke.exe', probe);
    smoke(app, root, 'reopen.txt');
    console.log('Verified rollback, stable cleanup, repeat install, Preview isolation, modified-file protection and playback recovery.');
  }
}
const filename = path.basename(exe);
fs.mkdirSync('dist/standalone', { recursive: true });
fs.copyFileSync(exe, 'dist/standalone/' + filename);
fs.writeFileSync('dist/standalone/SHA256SUMS.txt', digest(exe) + '  ' + filename + '\n');
console.log(dir, filename, digest(exe));
