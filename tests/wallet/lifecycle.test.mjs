// [NEW DRAFT] Offline decisions only. The simulated transport may never reply.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mockAdapter} from './mock.mjs';
import {vectors} from './fixtures.mjs';

for (const reason of ['cancel','timeout','disconnect']) {
  test('[NEW DRAFT] discard stalled review on '+reason+' and reject its late result', async t => {
    t.mock.timers.enable({apis:['setTimeout']});
    for (const [uri,asset,,amount] of vectors) {
      const prompts=[];
      const {adapter,clock}=mockAdapter(asset,{
        requestClearSign(displayed){
          return new Promise((resolve,reject)=>prompts.push({
            confirm:()=>resolve({decision:'confirm',displayed}),
            disconnect:()=>reject(Error('Disconnected'))
          }));
        }
      });
      const tx={...adapter.parseQR(uri),kind:'native',data:'0x',fee:1n};
      const start=()=>adapter.review(uri,tx,amount+1n,1n);
      const stale=start();
      clock.time+=30000;
      t.mock.timers.tick(30000);
      const result=adapter.requestSignature(stale,true);
      const rejected=result.then(()=>false,()=>true);
      assert.equal(prompts.length,1);
      if(reason==='cancel') adapter.cancel();
      if(reason==='disconnect') prompts[0].disconnect();
      if(reason==='timeout'){
        clock.time+=90000;
        t.mock.timers.tick(90000);
      }
      const settled=await Promise.race([rejected,new Promise(resolve=>setImmediate(()=>resolve(false)))]);
      assert.equal(settled,true,'old prompt must reject without waiting for another device reply');
      await assert.rejects(adapter.requestSignature(stale,true));
      const current=start();
      const next=adapter.requestSignature(current,true);
      prompts[0].confirm();
      await new Promise(resolve=>setImmediate(resolve));
      assert.equal(prompts.length,2);
      prompts[1].confirm();
      assert.deepEqual(await next,{status:'simulation-only',signed:false});
      await assert.rejects(adapter.requestSignature(stale,true));
      await assert.rejects(adapter.requestSignature(current,true));
      assert.equal(prompts.length,2);
    }
  });
}

test('[NEW DRAFT] a dormant review expires even if the wall clock stalls',async t=>{
  t.mock.timers.enable({apis:['setTimeout']});
  for (const [uri,asset,,amount] of vectors) {
    const {adapter,calls}=mockAdapter(asset);
    const tx={...adapter.parseQR(uri),kind:'native',data:'0x',fee:1n};
    const pending=adapter.review(uri,tx,amount+1n,1n);
    t.mock.timers.tick(120000);
    await assert.rejects(adapter.requestSignature(pending,true));
    assert.equal(calls.length,0);
  }
});
