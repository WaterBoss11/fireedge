// [NEW DRAFT] Public EIP-55 test vector plus synthetic numeric addresses.
import test from 'node:test';
import assert from 'node:assert/strict';
import {simulateApproval as project} from '../../dist/wallet/security/approvalGuard.js';
import {eth} from './fixtures.mjs';
const addr = d=>'0x'+d.repeat(40);
const scope = {chainId:1n, owner:eth, token:addr('1'), spender:addr('2')};
const base = {...scope,current:0n, limit:60n, now:100n};
const grant = {...scope,kind:'approve',amount:40n};
const permit = {...grant,kind:'permit2',nonce:7n,expiration:140n,sigDeadline:110n,verifyingContract:addr('3')};
const policy = {...base,permit2:{contract:addr('3'),nonce:7n,tokenAllowance:60n}};
test('[NEW DRAFT] bounded ERC-20 grant, revoke and rejection of unsafe transitions',()=>{
  assert.equal(project(grant,base).after,40n);
  const active = {...base,current:50n};
  assert.equal(project({...grant,amount:0n},active).action,'revoke');
  assert.throws(()=>project(grant,active));
  for(const amount of [-1n,61n,2,NaN,'10',1n<<256n]) assert.throws(()=>project({...grant,amount},base));
  const unlimited = (1n<<256n)-1n;
  assert.throws(()=>project({...grant,amount:unlimited},{...base,limit:unlimited}));
  for(const change of [{kind:'setApprovalForAll'}, {owner:addr('5')},{token:addr('6')},{spender:addr('9')},
      {chainId:2n},{data:'0x'},{kind:'permit2'},{spender:undefined}]) assert.throws(()=>project({...grant,...change},base));
  const trap = {...grant};
  let invoked = false;
  Object.defineProperty(trap,'amount',{get(){invoked=true;return 2n}});
  assert.throws(()=>project(trap,base));
  assert.equal(invoked,false);
});
test('[NEW DRAFT] Permit2 domain, underlying allowance, nonce widths and expiry',()=>{
  const result = project(Object.freeze(permit),Object.freeze(policy));
  assert.ok(result.effective===40n && result.signable===false && Object.isFrozen(result));
  for (const change of [{nonce:6n},{nonce:1n<<48n},{expiration:1n<<48n},{expiration:3701n},
    {expiration:100n},{sigDeadline:100n},{sigDeadline:141n},{sigDeadline:-1n},
    {verifyingContract:addr('6')},{kind:'signatureTransfer'},{spender:addr('5')},{token:eth},{chainId:5n}])
    assert.throws(()=>project({...permit,...change},policy));
  for (const amount of [(1n<<160n)-1n,1n<<160n])
    assert.throws(()=>project({...permit,amount},{...policy,limit:amount,permit2:{...policy.permit2,tokenAllowance:amount}}));
  assert.throws(()=>project(permit,base));
  assert.throws(()=>project(permit,{...policy,permit2:{...policy.permit2,tokenAllowance:39n}}));
  assert.equal(policy.current,0n);
});
test('[NEW DRAFT] Permit2 display scope and simulated revoke with no base allowance',()=>{
  const result = project(permit,policy);
  for(const k of ['verifyingContract','expiration','sigDeadline','nonce']) assert.equal(result[k],permit[k]);
  assert.equal(result.tokenAllowance,policy.permit2.tokenAllowance);
  const existing = {...policy,current:40n,permit2:{...policy.permit2,tokenAllowance:0n}};
  assert.throws(()=>project(permit,{...policy,current:40n}),/Revoke/);
  const revoke = project({...permit,amount:0n},existing);
  assert.ok(revoke.action==='revoke' && revoke.effective===0n && revoke.before===40n && revoke.after===0n);
});
test('[REFACTOR] F-5: a Proxy is rejected, even a transparent one, and later reads cannot change',()=>{
  const wrap = (value,handler={}) => new Proxy(value,handler);
  for (const [g,p] of [[grant,base],[permit,policy]]) {
    assert.ok(project(g,p));
    assert.throws(()=>project(wrap({...g}),p));
    assert.throws(()=>project(g,wrap({...p})));
    let reads = 0;
    const flip = wrap({...g},{get(target,key,receiver){reads++;return key==='amount'&&reads>8?2n:Reflect.get(target,key,receiver)}});
    assert.throws(()=>project(flip,p));
  }
  assert.throws(()=>project(permit,{...policy,permit2:wrap({...policy.permit2})}));
  assert.throws(()=>project(Object.assign(Object.create(null),grant),base));
  assert.throws(()=>project(null,base));
});
