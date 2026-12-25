// [REFACTOR] Instrumented extension only. No fixture in the shipped wallet.
import {base58xmr,bech32m} from './base.js';
import {keccak_256} from './sha3.js';
import './popup.js';
const id = key => document.getElementById(key);
const assert = value => {if (!value) throw Error()};
// [REFACTOR] Verify the rendered notice outside every switchable panel.
function checkScope(){
  const note=id('scopeWarning');
  assert(document.querySelectorAll('#scopeWarning').length===1 &&
    note.parentElement===document.body && note.childElementCount===0 &&
    note.getAttribute('role')==='note' && !note.hasAttribute('aria-hidden') &&
    note.checkVisibility({opacityProperty:true,visibilityProperty:true}) &&
    note.offsetWidth>0 && note.offsetHeight>0 &&
    note.scrollWidth<=note.clientWidth && note.scrollHeight<=note.clientHeight);
  assert(note.innerText==='Unaudited · Non-custodial (no software private keys) · Simulated mixer only · QR generation does not sign or anonymize.');
}
const fill = (key,value) => {
  id(key).value = value;
  id(key).dispatchEvent(new Event(key==='chain'?'change':'input'));
};
const sample='4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge';
const decode = canvas => {
  const {width,height} = canvas;
  const pixels = canvas.getContext('2d').getImageData(0,0,width,height);
  return window.jsQR(pixels.data,width,height)?.data;
};
let stage='identity';
try {
  assert(browser.runtime.id==='fireedge-wallet-labs@fireedge.invalid' && localStorage.length===0);
  checkScope();
  stage='policy';
  const denied = new Promise(resolve => {
    const timeout = setTimeout(()=>resolve(false),4000);
    document.addEventListener('securitypolicyviolation', event => {
      if (event.effectiveDirective === 'connect-src' && event.disposition === 'enforce') {
        clearTimeout(timeout);
        resolve(true);
      }
    });
  });
  // No wallet data is placed in this request. This code is absent from the clean build.
  const blocked = await fetch('POLICY_ENDPOINT',{mode:'no-cors',credentials:'omit',referrerPolicy:'no-referrer'})
    .then(()=>false,()=>true);
  assert(blocked && await denied);
  stage='initial';
  fill('publicAddress',sample);id('walletCheck').click();
  assert(id('walletText').value===sample && id('walletCopy').disabled && id('walletCode').hidden);
  id('compared').click();
  assert(!id('walletCopy').disabled && !id('walletCode').hidden && id('walletCode').width>0);
  stage='receiveQR';
  assert(decode(id('walletCode'))===sample);
  fill('chain','BTC');
  assert(id('walletCopy').disabled && id('walletCode').width===0 && !id('compared').checked && !id('publicAddress').value);
  fill('publicAddress',sample);id('walletCheck').click();assert(id('walletResult').hidden);
  stage='shortcut';
  fill('chain','XMR');id('send').click();
  fill('recipient',sample);fill('amount','1.25');id('review').click();
  assert(!id('confirm').disabled);fill('amount','2');assert(id('confirm').disabled);
  id('review').click();id('walletClear').click();
  checkScope();
  assert(id('confirm').disabled && !id('details').textContent && !id('recipient').value);
  fill('recipient',sample);fill('amount','1.25');id('review').click();id('confirm').click();
  assert(id('balance').textContent.endsWith('8.75 XMR') && id('confirm').disabled);
  stage='pool';
  for(const control of ['pay','receive','send']){
    id(control).click();
    checkScope();
    assert(id('pool').hidden && id('held').textContent==='0 BTC');
    id('advance').click();
    assert(id('held').textContent==='0 BTC');
  }
  id('mixer').click();assert(!id('pool').hidden && id('networkLabel').hidden);
  checkScope();
  id('advance').click();assert(id('held').textContent==='7 BTC');
  id('restart').click();assert(id('alice').textContent==='2 BTC');
  id('advance').click();id('advance').click();
  assert(id('bob').textContent==='1 BTC' && id('david').textContent==='2 BTC');
  assert(id('carlos').textContent==='3 BTC' && id('alice').textContent==='1 BTC');
  id('send').click();assert(id('balance').textContent.endsWith('8.75 XMR'));
  stage='payment';
  id('pay').click();
  assert(!id('payment').hidden && id('pool').hidden && id('outbox').hidden);
  const btc='bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  const prepare = (network,address,value) => {
    fill('payChain',network);fill('payAddress',address);fill('payAmount',value);
    id('payCheck').click();
  };
  const cleared = () => id('paymentCode').hidden && id('paymentCode').width===0 &&
    !id('payMatch').checked && id('payReveal').disabled && !id('paySummary').textContent;
  prepare('BTC',sample,'1');assert(cleared());
  prepare('XMR',sample.slice(0,-1)+'a','1');assert(cleared());
  prepare('XMR',sample,'1.0');id('payMatch').click();
  id('payAmount').value='2';id('payReveal').click();assert(cleared());
  for (const [c,a,v,uri] of [
    ['XMR',sample,'0.000000000010','monero:'+sample+'?tx_amount=0.00000000001'],
    ['BTC',btc,'0.00000001','bitcoin:'+btc+'?amount=0.00000001']
  ]) {
    stage=c;
    prepare(c,a,v);
    assert(id('paySummary').textContent.includes(a) && id('payReveal').disabled && id('paymentCode').hidden);
    stage='render';
    id('payMatch').click();id('payReveal').click();
    assert(!id('paymentCode').hidden);
    stage='decode';
    assert(!id('paymentCode').hidden && decode(id('paymentCode'))===uri);
    stage='edit';
    fill('payAmount','3');assert(cleared());
    prepare(c,a,v);id('payMatch').click();id('payReveal').click();
    stage='selection';
    fill('payChain',c==='XMR'?'BTC':'XMR');assert(cleared() && !id('payAddress').value);
    prepare(c,a,v);id('payMatch').click();id('payReveal').click();
    assert(!id('paymentCode').hidden);
    id('payChain').value=c==='XMR'?'BTC':'XMR';
    id('payChain').dispatchEvent(new Event('change'));
    assert(cleared() && !id('payAddress').value);
  }
  // [NEW DRAFT] Real extension DOM in a disposable Firefox tab. These are
  // synthetic address-shaped bytes, never keys or wallet destinations.
  stage='render';
  const synthetic = new Uint8Array(77).fill(2);
  synthetic[0]=19;
  synthetic.set(keccak_256(synthetic.subarray(0,73)).slice(0,4),73);
  const longXmr=base58xmr.encode(synthetic);
  const longBtc=bech32m.encode('bc',[1,...bech32m.toWords(new Uint8Array(32).fill(1))]);
  assert(longXmr.length===106 && longBtc.length===62);
  const controls=[0x061c,0x200b,0x200c,0x200d,0x200e,0x200f,0x202a,0x202b,0x202c,
    0x202d,0x202e,0x2060,0x2066,0x2067,0x2068,0x2069,0xfeff];
  let rejected=0;
  for(const [asset,dest,prefix] of [['BTC',longBtc,'bitcoin:'],['XMR',longXmr,'monero:']]){
    stage='render';
    prepare(asset,dest,'1');
    const summary=id('paySummary'),panel=id('payment');
    summary.scrollIntoView({block:'center',behavior:'instant'});
    assert(!id('payReview').hidden && id('payReveal').disabled && id('paymentCode').hidden);
    assert(summary.innerText.split('\n').at(-1)===dest && summary.childNodes.length===1);
    assert(getComputedStyle(summary).direction==='ltr' && getComputedStyle(summary).textOverflow!=='ellipsis');
    assert(summary.scrollWidth<=summary.clientWidth && summary.scrollHeight<=summary.clientHeight);
    const box=summary.getBoundingClientRect(),view=panel.getBoundingClientRect();
    const first=summary.textContent.length-dest.length;
    for(let i=0;i<dest.length;i++){
      const range=document.createRange();
      range.setStart(summary.firstChild,first+i);
      range.setEnd(summary.firstChild,first+i+1);
      const r=range.getBoundingClientRect();
      assert(r.width>0 && r.height>0 && r.left>=Math.max(box.left,view.left) &&
        r.right<=Math.min(box.right,view.right) && r.top>=Math.max(box.top,view.top) &&
        r.bottom<=Math.min(box.bottom,view.bottom));
    }
    stage='decode';
    id('payMatch').click();id('payReveal').click();
    assert(decode(id('paymentCode'))===prefix+dest+(asset==='BTC'?'?amount=1':'?tx_amount=1'));
    stage='payment';
    for(const cp of controls)for(let i=0;i<=dest.length;i++){
      fill('payAddress',dest.slice(0,i)+String.fromCodePoint(cp)+dest.slice(i));
      fill('payAmount','1');id('payCheck').click();
      assert(cleared() && id('payReview').hidden && !id('payAddress').value &&
        !id('payStatus').textContent.includes(String.fromCodePoint(cp)));
      rejected++;
    }
  }
  assert(rejected===2890);
  // Unsupported metadata never has its own input. Test rejected request text
  // at the destination boundary with impossible, synthetic secret shapes.
  for(const value of ['0'.repeat(64),'xprv'+'0'.repeat(107),
    Array(12).fill('invalid0').join(' '),Array(24).fill('invalid0').join(' ')]){
    for(const key of ['memo','label']){
      prepare('BTC','bitcoin:'+longBtc+'?amount=1&'+key+'='+value,'1');
      assert(cleared() && !id('payAddress').value && !id('payAmount').value &&
        !document.body.textContent.includes(value) && !localStorage.length && !sessionStorage.length);
    }
  }
  stage='lifecycle';
  prepare('XMR',sample,'1');id('payMatch').click();id('payReveal').click();
  id('receive').click();assert(cleared() && !id('payAddress').value);
  id('pay').click();prepare('XMR',sample,'1');id('payMatch').click();id('payReveal').click();
  assert(!id('paymentCode').hidden && !localStorage.length && !sessionStorage.length);
  stage='fixture';
  const amount=FIXTURE_PARTS.join('');
  prepare('XMR',sample,amount);id('payMatch').click();id('payReveal').click();
  assert(!id('paymentCode').hidden && id('paySummary').textContent.includes(amount));
  stage='reload';
  window.dispatchEvent(new Event('pagehide'));
  assert(cleared() && !id('payAddress').value && !id('payAmount').value);
  assert(id('balance').textContent.endsWith('10 XMR') && !id('recipient').value && !localStorage.length);
  stage='pass';
} catch {}
location.replace('RESULT_ORIGIN'+stage);
