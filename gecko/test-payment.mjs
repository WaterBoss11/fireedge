import {strict as assert} from 'node:assert';
import {paymentReview} from './wallet/payment.mjs';

// This suite isolates the serializer and review state. Gecko tests use actual checksums.
let now = 0;
const request = paymentReview((c,a)=>a==='fixture' ? 'fixture' : null, ()=>now);
for(const [chain,amount,uri] of [
  ['BTC','0.00000001','bitcoin:fixture?amount=0.00000001'],
  ['BTC','21000000','bitcoin:fixture?amount=21000000'],
  ['XMR','0.000000000001','monero:fixture?tx_amount=0.000000000001'],
  ['XMR','1.230000000000','monero:fixture?tx_amount=1.23'],
  ['XMR','18446744.073709551615','monero:fixture?tx_amount=18446744.073709551615']
]){
  const args = [chain,'fixture',amount];
  assert(request.review(...args));
  assert.equal(request.reveal(...args),uri);
  assert.equal(request.reveal(...args),null);
}
for(const [chain,amount] of [['XMR','18446744.073709551616'],['BTC','21000000.00000001'],
  ['BTC','0.000000001'],['XMR','0.0000000000001'],['DOGE','1'],['ETH','1'],['LTC','1']])
  assert.equal(request.review(chain,'fixture',amount),null);
const args = ['XMR','fixture','1'];
for(const value of ['0','0.0','+1','1,2','-1','1e-4','01','1\n',' 1','1&label=x',null,1,Infinity])
  assert.equal(request.review('XMR','fixture',value),null);
for(const address of ['monero:fixture','fixture?tx_amount=5','fixture\n','fixture&alias=abc','wrong'])
  assert.equal(request.review('XMR',address,'1'),null);
for(const change of [['BTC','fixture','1'],['XMR','other','1'],['XMR','fixture','1.0']]){
  assert(request.review(...args));assert.equal(request.reveal(...change),null);
  assert.equal(request.reveal(...args),null);
}
request.review(...args);request.discard();assert.equal(request.reveal(...args),null);
request.review(...args);now+=120000;assert.equal(request.reveal(...args),null);
request.review(...args);now-=1;assert.equal(request.reveal(...args),null);
request.review(...args);request.review('XMR','bad','1');assert.equal(request.reveal(...args),null);
console.log('PASS Minimal payment URIs, limits, exact units, revalidation, single-use and expiry');
