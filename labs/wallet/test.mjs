import {strict as assert} from 'node:assert';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
const load=file=>import(pathToFileURL(join(process.argv[2],file)).href);
const {check}=await load('receive.js');
const {base58xmr,createBase58check,bech32,bech32m}=await load('base.js');
const {sha256}=await load('sha2.js');
const {keccak_256}=await load('sha3.js');
const {default:qr}=await load('qr.js');
// Public example from Monero Docs. Never transfer funds to test vectors.
const example='4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge';
function xmr(type){
  const b=new Uint8Array(type===19?77:69);
  b.set(base58xmr.decode(example).slice(0,65));
  b[0]=type;b.set(keccak_256(b.slice(0,-4)).slice(0,4),b.length-4);
  return base58xmr.encode(b);
}
const b58=v=>createBase58check(sha256).encode(Uint8Array.from([v,...new Array(20).fill(1)]));
const witness=(hrp,v,n)=> (v?bech32m:bech32).encode(hrp,[v,...bech32.toWords(new Uint8Array(n).fill(1))]);
const good=[['XMR',example],['XMR',xmr(42)],['XMR',xmr(19)],['BTC',b58(0)],['BTC',b58(5)],['BTC',witness('bc',0,20)],['BTC',witness('bc',1,32)],['LTC',witness('ltc',0,32)],['LTC',b58(48)],['LTC',b58(50)],['DOGE',b58(30)],['DOGE',b58(22)],['ETH','0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed']];
for(const [net,s] of good){
  assert.ok(check(net,s),net+' valid address');
  assert.equal(check(net,s.slice(0,-1)+(s.endsWith('0')?'1':'0')),null);
  for(const other of ['XMR','BTC','ETH','LTC','DOGE','unknown']){
    if(other!==net)assert.equal(check(other,s),null);
  }
  const code=qr(0,'M');code.addData(s,'Byte');code.make();
  assert.ok(code.getModuleCount()>=21);
}
for(const a of [xmr(53),xmr(24),xmr(63),example+' ',example+'\n','monero:'+example,example.repeat(2),'','seed words',null])assert.equal(check('XMR',a),null);
assert.equal(check('ETH','0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed'),null);
assert.equal(check('BTC',witness('bc',1,20)),null);
assert.equal(check('BTC',witness('tb',0,20)),null);
assert.equal(check('LTC',b58(5)),null);
console.log('PASS Wallet formats, network separation, checksum rejection, test networks and QR generation');

// Check the inactivity timer in the actual panel module without sleeping in CI.
// Neither OS clipboard nor a real profile is attached to this fixture.
const controls=new Map(),clock=new Map();
let nextTimer=0;
function element(id){
  if(!controls.has(id))controls.set(id,{value:'',focus(){},select(){}});
  return controls.get(id);
}
globalThis.document={getElementById:element,execCommand(){throw Error('Unexpected clipboard access')}};
globalThis.window={addEventListener(){}};
element('chain').value='XMR';
element('chain').selectedOptions=[{textContent:'Monero'}];
element('walletCode').getContext=()=>({fillRect(){}});
const realSet=globalThis.setTimeout,realClear=globalThis.clearTimeout;
await load('panel.js');
try{
  globalThis.setTimeout=(callback,ms)=>{clock.set(++nextTimer,{callback,ms});return nextTimer};
  globalThis.clearTimeout=id=>clock.delete(id);
  element('publicAddress').value=example;
  element('publicAddress').oninput();
  element('walletCheck').onclick();
  assert.equal(element('walletCode').hidden,true);
  const confirm=element('compared');
  confirm.checked=true;confirm.onchange({target:confirm});
  assert.equal(element('walletCode').hidden,false);
  assert.equal(element('walletCopy').disabled,false);
  assert.equal(clock.size,1);
  const task=[...clock.values()][0];
  assert.equal(task.ms,120000);
  task.callback();
  assert.equal(element('walletCode').width,0);
  assert.equal(element('walletCode').hidden,true);
  assert.equal(element('walletCopy').disabled,true);
  assert.equal(confirm.checked,false);
  assert.equal(element('publicAddress').value,'');
  assert.equal(element('walletText').value,'');
  assert.equal(clock.size,0);
  console.log('PASS Wallet QR confirmation, timer reset and two-minute expiry with simulated clock');
}finally{
  globalThis.setTimeout=realSet;
  globalThis.clearTimeout=realClear;
  delete globalThis.document;
  delete globalThis.window;
}
