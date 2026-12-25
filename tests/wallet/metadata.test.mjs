// [NEW DRAFT] Invalid shapes only. No secret material or persistent values.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createAdapter} from '../../dist/wallet/adapters/ChainAdapter.js';
import {vectors} from './fixtures.mjs';

test('[NEW DRAFT] reject unsupported metadata without echoing its value',t=>{
  const outputs=[];
  for(const name of ['log','info','error','warn','debug','trace'])
    t.mock.method(console,name,()=>outputs.push(name));
  const invalid=['0'.repeat(64),'xprv'+'0'.repeat(107),
    Array(12).fill('invalid0').join(' '),Array(24).fill('invalid0').join(' ')];
  function rejects(call,marker) {
    let error;
    try {call()} catch(e){error=e}
    assert.ok(error instanceof Error && !String(error.stack).includes(marker) &&
      !String(error.message).includes(marker) && !JSON.stringify(error).includes(marker));
  }
  for(const [uri,asset, ,atomic] of vectors){
    const adapter=createAdapter(asset);
    const decoded={...adapter.parseQR(uri),kind:'native',fee:1n,data:'0x'};
    for(const value of invalid) for(const name of ['memo','label']){
      rejects(()=>adapter.parseQR(uri+'&'+name+'='+value),value);
      rejects(()=>adapter.parseQR(uri+'&'+name+'='+encodeURIComponent(value)),value);
      rejects(()=>adapter.simulate({...decoded,[name]:value},atomic+1n,1n),value);
    }
  }
  assert.equal(outputs.length,0);
});
