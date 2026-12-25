// [NEW DRAFT] Reuse the existing pinned implementation, without fetching at runtime.
import {copyFileSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const dest = (process.argv[2] ?? 'dist/wallet')+'/';
const base = 'labs/wallet/';
const deps = base+'node_modules/';
mkdirSync(dest, {recursive:true});
const copy = (file, name) => copyFileSync(file, dest+name);
for (const file of ['panel.js','receive.js','QR-LICENSE.txt']) copy(base+file,file);
copy(deps+'@scure/base/index.js','base.js');
copy(deps+'@scure/base/LICENSE','BASE-LICENSE.txt');
copy(deps+'@noble/hashes/LICENSE','HASHES-LICENSE.txt');
for (const name of ['sha2','sha3','utils','_md','_u64']) copy(deps+'@noble/hashes/'+name+'.js', name+'.js');
const qr = readFileSync(base+'qrcode.vendor.js','utf8').replaceAll('\r','').trimEnd()+'\n';
if (createHash('sha256').update(qr).digest('hex') !== '79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c')
  throw Error('QR source drift');
writeFileSync(dest+'qr.js',qr+'export default qrcode;\n');
for (const name of ['popup.js','popup.html','wallet.css','ledger.mjs','money.mjs']) copy('gecko/wallet/'+name, name);
copy('gecko/wallet/payment.mjs', 'payment-original.mjs');
const ui = readFileSync('gecko/wallet/payment-ui.js','utf8');
if (ui.split("from './payment.mjs'").length !== 2) throw Error('Payment entry mismatch');
writeFileSync(dest+'payment-ui.js',ui.replace("from './payment.mjs'", "from './guardedPayment.js'"));
