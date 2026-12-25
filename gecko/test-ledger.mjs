import {strict as assert} from 'node:assert';
import {simulation,units} from './wallet/ledger.mjs';
const s=simulation((c,a)=>a==='fixture');
for(const v of ['','0','-1','0.0','11','01','1.','1e1','1\n','0.0000000000001'])
  assert.equal(s.review('XMR','fixture',v),false);
assert.equal(units('ETH','0.000000000000000001'),1n);
assert.equal(units('BTC','0.000000001'),null);
const args=['XMR','fixture','0.000000000001'];
for(const changed of [['BTC',args[1],args[2]],['XMR','wrong',args[2]],['XMR','fixture','2']]){
  assert(s.review(...args));assert(!s.confirm(...changed));assert(!s.confirm(...args));
}
assert(s.review(...args));s.cancel();assert(!s.confirm(...args));
assert(s.review(...args));assert(s.confirm(...args));assert(!s.confirm(...args));
assert.equal(s.balance('XMR'),'9.999999999999');assert.equal(s.balance('BTC'),'10');
assert(!s.review('XMR','fixture','10'));
assert.equal(simulation(()=>true).balance('XMR'),'10');
console.log('PASS Exact amounts, invalidation, cancellation, replay, overdraft and reset');
import {examplePool} from './wallet/ledger.mjs';
const pool=examplePool();
assert.deepEqual(pool.balances,[2,5,0,0,0]);
pool.advance();assert.deepEqual(pool.balances,[0,0,7,0,0]);
pool.reset();assert.deepEqual(pool.balances,[2,5,0,0,0]);
pool.advance();pool.advance();pool.advance();
assert.deepEqual(pool.balances,[1,3,0,1,2]);
assert.equal(pool.balances.reduce((a,b)=>a+b),7);
assert.equal(s.balance('XMR'),'9.999999999999');
console.log('PASS Fictional pool cancellation, conservation, payout and isolation');
