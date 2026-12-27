// [NEW DRAFT] Device and chain are both simulated. No live transport.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createAdapter} from '../../dist/wallet/adapters/ChainAdapter.js';
import {mockAdapter} from './mock.mjs';
import {vectors, intent, eth} from './fixtures.mjs';
const candidate = (uri,asset)=>({...createAdapter(asset).parseQR(uri),fee:2n,kind:'native',data:'0x'});
const tx = candidate(intent,'BTC');
const start = a=>a.review(intent,tx,20n,2n);
test('[NEW DRAFT] decoded native transfer, explicit confirmations, single use',async()=>{
  for(const [uri,asset,address,amount] of vectors){
    const {adapter,calls} = mockAdapter(asset);
    assert.ok(adapter.validateAddress(address));
    const review = adapter.review(uri,candidate(uri,asset),amount+2n,2n);
    assert.ok(Object.isFrozen(review) && review.total===amount+2n);
    assert.deepEqual(await adapter.requestSignature(review,true),{status:'simulation-only',signed:false});
    await assert.rejects(adapter.requestSignature(review,true));
    assert.equal(calls.length,1);
  }
});
test('[NEW DRAFT] missing hardware and blind devices never receive a request',async()=>{
  const disabled = createAdapter('BTC');
  await assert.rejects(disabled.requestSignature(start(disabled),true),/unavailable/);
  const {adapter,calls} = mockAdapter('BTC',{clearSign:false});
  await assert.rejects(adapter.requestSignature(start(adapter),true),/blind/);
  assert.equal(calls.length,0);
});
test('[NEW DRAFT] amounts, fees and transaction shapes must match before review',()=>{
  const a = createAdapter('BTC');
  for(const edit of [{atomic:3n},{fee:3n},{kind:'approve'},{data:'0x12'},{network:'eip155:1'},
    {recipient:eth},{outputs:[]},{fee:-1n},{atomic:1}]) assert.throws(()=>a.review(intent,{...tx,...edit},20n,2n));
  assert.throws(()=>a.review(intent,tx,2n,2n));
  assert.throws(()=>a.simulateApproval({},{}),/Wrong adapter/);
});
test('[NEW DRAFT] failed refresh, replay, wrong review, timeout, rollback, cancellation',async()=>{
  const {adapter:a,calls,clock}=mockAdapter('BTC');
  for(const action of ['cancel','replace','timeout','rollback','refresh','unconfirmed','copy']){
    const r=start(a);
    if(action==='cancel') a.cancel();
    if(action==='replace') start(a);
    if(action==='timeout') clock.time+=120000;
    if(action==='rollback') clock.time--;
    if(action==='refresh') assert.throws(()=>a.review('',tx,20n,2n));
    await assert.rejects(a.requestSignature(action==='copy'?{...r}:r,action!=='unconfirmed'));
    await assert.rejects(a.requestSignature(r,true));
  }
  assert.equal(calls.length,0);
});
test('[NEW DRAFT] changed device display, refusal, late confirmation and disconnect',async()=>{
  for(const action of ['fee','recipient','refuse','cancel','late','disconnect','replay']){
    const {adapter:a,clock} = mockAdapter('BTC',{async requestClearSign(review){
      if(action==='cancel') a.cancel();
      if(action==='late') clock.time+=120001;
      if(action==='disconnect') throw Error('disconnected');
      if(action==='replay') assert.throws(()=>start(a),/active/);
      const displayed={...review};
      if(action==='fee') displayed.fee++;
      if(action==='recipient') displayed.recipient=eth;
      return {decision:action==='refuse'?'reject':'confirm',displayed};
    }});
    const r = start(a);
    await assert.rejects(a.requestSignature(r,true));
    await assert.rejects(a.requestSignature(r,true));
  }
});
test('[NEW DRAFT] reject unsupported runtime identifiers',()=>{
  for(const id of [null,'DOGE','BTC ','EVM','__proto__',{}]) assert.throws(()=>createAdapter(id),/Unsupported asset/);
});
test('[REFACTOR] F-5b: a Proxy transfer, device reply or displayed record is rejected, and values cannot change between reads',async()=>{
  const wrap=(value,handler={})=>new Proxy(value,handler);
  for(const [uri,asset,,amount] of vectors){
    const decoded={...createAdapter(asset).parseQR(uri),fee:1n,kind:'native',data:'0x'};
    const {adapter}=mockAdapter(asset);
    assert.ok(adapter.simulate(decoded,amount+1n,1n));
    assert.throws(()=>adapter.simulate(wrap({...decoded}),amount+1n,1n));
    assert.throws(()=>adapter.review(uri,wrap({...decoded}),amount+1n,1n));
    let reads=0;
    const flip=wrap({...decoded},{get(t,k,r){reads++;return k==='atomic'&&reads>6?amount+1n:Reflect.get(t,k,r)}});
    assert.throws(()=>adapter.simulate(flip,amount+1n,1n));
    // Device reply: Proxy envelope, and Proxy `displayed`.
    for(const reply of [d=>wrap({decision:'confirm',displayed:d}),d=>({decision:'confirm',displayed:wrap({...d})})]){
      const {adapter:a}=mockAdapter(asset,{async requestClearSign(d){return reply(d)}});
      const review=a.review(uri,decoded,amount+1n,1n);
      await assert.rejects(a.requestSignature(review,true));
    }
    // A plain reply still succeeds (control).
    const ok=mockAdapter(asset);const r=ok.adapter.review(uri,decoded,amount+1n,1n);
    assert.deepEqual(await ok.adapter.requestSignature(r,true),{status:'simulation-only',signed:false});
  }
});
