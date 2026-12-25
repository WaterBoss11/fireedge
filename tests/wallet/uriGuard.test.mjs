// [NEW DRAFT] All fixtures are offline. Never display the input in a failed assertion.
import test from 'node:test';
import assert from 'node:assert/strict';
import {parsePayment} from '../../dist/wallet/security/uriGuard.js';
import {paymentReview} from '../../dist/wallet/guardedPayment.js';
import {check} from '../../dist/wallet/receive.js';
import {btc,xmr,eth,intent,vectors} from './fixtures.mjs';
const reject = (s, asset='BTC') => assert.throws(()=>parsePayment(s,asset));
test('[NEW DRAFT] exact amounts and guarded QR serializer',()=>{
  for(const [uri,asset,address,atomic] of vectors){
    const result = parsePayment(uri,asset);
    assert.ok(Object.isFrozen(result) && result.recipient === address && result.atomic === atomic);
    for(const other of ['BTC','XMR','ETH']) if(other!==asset) reject(uri,other);
    if(asset==='ETH') continue;
    const draft = paymentReview(check);
    const args = [asset,address,uri.split('=')[1]];
    assert.ok(draft.review(...args));
    assert.ok(draft.reveal(...args)===uri);
    assert.equal(draft.reveal(...args),null);
  }
});
test('[NEW DRAFT] refuse injection, ambiguous requests and unsupported networks',()=>{
  for (const [uri,asset,address] of vectors) {
    const bad = address.slice(0,-1)+(address.endsWith('1')?'2':'1');
    for(const v of [uri.replace(address,bad),uri+'#fragment', uri+'&'+uri.split('?')[1],
      uri+'&req-test=1',uri.replace(':','://'),uri.replace('?','%3F'),uri+'?r=1',uri+'%',
      uri+'\0',uri+'\r\n',uri+' ',uri+'\u202e',uri.replace(':','：'),uri.replace(/[aeio]/,'о'),
      uri.replace('=', '=+'),uri.replace('=', '=0'),uri.replace('=', '=1e'),
      uri.split('=')[0]+'=0',uri.split('?')[0],uri.repeat(100),null,{},['']]) reject(v,asset);
  }
  for(const a of ['21000000.00000001','0.000000001','.2','1.','1,20','01.0','-1','NaN'])
    reject('bitcoin:'+btc+'?amount='+a);
  reject('bitcoin:'+btc+'@1?amount=1');
  reject('monero:'+xmr+'?tx_amount=18446744.073709551616','XMR');
  reject('monero:'+xmr+'?tx_amount=0.0000000000001','XMR');
  for(const suffix of ['?value=1','@10?value=1','@1?value=1.1','@1?value=1e8',
    '@1/approve?value=1','@1?amount=1','@1?value='+(1n<<256n)])
    reject('ethereum:'+eth+suffix,'ETH');
  reject(intent.replace('o','о'));
  reject(intent.replace('amount','am_ount'));
  reject('monero:'+xmr+'?tx__amount=1','XMR');
});
test('[NEW DRAFT] deterministic QR mutation sweep',()=>{
  let count = 0;
  for(const [uri,asset] of vectors) {
    for(let i=0;i<=uri.length;i++) {
      for(const char of ['\n','\x00','\u200B','\u00A0','\u202E','%','&','/',';', '#','о','１']){
        reject(uri.slice(0,i)+char+uri.slice(i),asset);
        count++;
      }
    }
  }
  assert.ok(count>2500);
});
