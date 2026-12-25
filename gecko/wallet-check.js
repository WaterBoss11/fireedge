import './popup.js';
const id = key => document.getElementById(key);
const assert = value => {if (!value) throw Error()};
const fill = (key,value) => {
  id(key).value = value;
  id(key).dispatchEvent(new Event(key==='chain'?'change':'input'));
};
const sample='4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge';
let stage='identity';
try {
  assert(browser.runtime.id==='fireedge-wallet-labs@fireedge.invalid' && localStorage.length===0);
  stage='initial';
  fill('publicAddress',sample);id('walletCheck').click();
  assert(id('walletText').value===sample && id('walletCopy').disabled && id('walletCode').hidden);
  id('compared').click();
  assert(!id('walletCopy').disabled && !id('walletCode').hidden && id('walletCode').width>0);
  fill('chain','BTC');
  assert(id('walletCopy').disabled && id('walletCode').width===0 && !id('compared').checked && !id('publicAddress').value);
  fill('publicAddress',sample);id('walletCheck').click();assert(id('walletResult').hidden);
  stage='shortcut';
  fill('chain','XMR');id('send').click();
  fill('recipient',sample);fill('amount','1.25');id('review').click();
  assert(!id('confirm').disabled);fill('amount','2');assert(id('confirm').disabled);
  id('review').click();id('walletClear').click();
  assert(id('confirm').disabled && !id('details').textContent && !id('recipient').value);
  fill('recipient',sample);fill('amount','1.25');id('review').click();id('confirm').click();
  assert(id('balance').textContent.endsWith('8.75 XMR') && id('confirm').disabled);
  stage='reload';
  window.dispatchEvent(new Event('pagehide'));
  assert(id('balance').textContent.endsWith('10 XMR') && !id('recipient').value && !localStorage.length);
  stage='pass';
} catch {}
location.replace('RESULT_ORIGIN'+stage);
