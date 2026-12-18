// Run with Node 24 on Windows. All resources come from the source tree.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const assert = require('node:assert/strict');
const home = require('../newtab/manifest.json');
const resume = require('../resume/manifest.json');
const root = path.resolve(__dirname, '..');
process.chdir(root);
const dist = path.join(root, 'dist');
fs.mkdirSync(dist, { recursive: true });
const stage = fs.mkdtempSync(path.join(dist, 'build-'));
const bundle = path.join(stage, 'FoxEdge');
fs.mkdirSync(bundle);
const manifest = {
  ...home,
  version: resume.version,
  description: 'A black new tab with Google search, custom shortcuts and automatic YouTube resume.',
  permissions: resume.permissions,
  action: resume.action,
  content_scripts: resume.content_scripts,
};
const files = {
  newtab: [
    'index.html',
    'app.js',
    'address.js',
    'style.css',
    'manrope.woff2',
    'OFL.txt',
    'edge-256.png',
    ...Object.values(home.icons),
  ],
  resume: ['storage.js', 'resume.js', 'popup.js', 'popup.css', 'popup.html'],
};
for (const [dir, names] of Object.entries(files)) {
  for (const file of names)
    fs.copyFileSync(path.join(dir, file), path.join(bundle, file), fs.constants.COPYFILE_EXCL);
}
fs.writeFileSync(path.join(bundle, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
const resources = fs.readdirSync(bundle).sort();
const run = (cmd, args) => execFileSync(cmd, args, { stdio: 'inherit', windowsHide: true });
const win = process.env.SystemRoot;
const csc = path.join(win, 'Microsoft.NET', 'Framework', 'v4.0.30319', 'csc.exe');
// Windows ICO containing the same PNGs used by Edge.
const icons = [16, 32, 48, 256].map((n) =>
  fs.readFileSync(path.join(bundle, 'edge-' + n + '.png')),
);
const header = Buffer.alloc(6 + 16 * icons.length);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(icons.length, 4);
let offset = header.length;
icons.forEach((bytes, i) => {
  const at = 6 + 16 * i;
  header[at] = header[at + 1] = bytes.readUInt32BE(16) % 256;
  header.writeUInt16LE(1, at + 4);
  header.writeUInt16LE(32, at + 6);
  header.writeUInt32LE(bytes.length, at + 8);
  header.writeUInt32LE(offset, at + 12);
  offset += bytes.length;
});
const icon = path.join(stage, 'FoxEdge.ico');
fs.writeFileSync(icon, Buffer.concat([header, ...icons]));
const exe = path.join(stage, 'FoxEdge-Setup.exe');
const zip = path.join(stage, 'FoxEdge.zip');
run(csc, [
  '/nologo',
  '/target:winexe',
  '/platform:anycpu',
  '/optimize+',
  '/codepage:65001',
  '/win32icon:' + icon,
  '/out:' + exe,
  '/reference:System.Windows.Forms.dll',
  '/reference:System.Drawing.dll',
  ...resources.map(
    (f) => '/resource:' + path.relative(root, path.join(bundle, f)) + ',payload.' + f,
  ),
  path.join('installer', 'Setup.cs'),
]);
const ps = path.join(win, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const quote = (s) => "'" + s.replaceAll("'", "''") + "'";
run(ps, [
  '-NoProfile',
  '-NonInteractive',
  '-Command',
  'Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory(' +
    quote(bundle) +
    ',' +
    quote(zip) +
    ',[System.IO.Compression.CompressionLevel]::Optimal,$true)',
]);
// Exercise the same install routine in an isolated folder without opening Edge.
const scratch = path.join(stage, 'check');
const extract = () => run(exe, ['--extract', scratch]);
extract();
extract();
assert.deepEqual(fs.readdirSync(scratch).sort(), resources);
for (const file of resources)
  assert.deepEqual(
    fs.readFileSync(path.join(bundle, file)),
    fs.readFileSync(path.join(scratch, file)),
  );
const sentinel = path.join(scratch, 'app.js');
fs.writeFileSync(sentinel, 'user edit');
assert.throws(extract, (e) => e.status === 1);
assert.equal(fs.readFileSync(sentinel, 'utf8'), 'user edit');
let hashes = '';
for (const src of [exe, zip]) {
  const file = path.basename(src);
  fs.copyFileSync(src, path.join(dist, file));
  hashes += createHash('sha256').update(fs.readFileSync(src)).digest('hex') + '  ' + file + '\n';
}
fs.writeFileSync(path.join(dist, 'SHA256SUMS.txt'), hashes);
console.log(
  'Verified installation, reinstall, edit protection and all ' + resources.length + ' files.',
);
console.log(hashes);
