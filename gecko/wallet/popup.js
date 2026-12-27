// [REFACTOR] Keep the fictional pool inactive outside its own panel.
import './panel.js';
import {clearPayment} from './payment-ui.js';
import {check} from './receive.js';
import {simulation,examplePool} from './ledger.mjs';
const el = id => document.getElementById(id);
const chain = () => el('chain').value;
const inputs = () => [chain(),el('recipient').value,el('amount').value];
let ledger = simulation(check), timer;
function invalidate(){
  ledger.cancel();
  el('confirm').disabled = true;
  el('summary').hidden = true;
  el('details').textContent = el('notice').textContent = '';
}
const pool = examplePool();
function paint(){
  const phase=pool.phase;
  ['alice','carlos','held','bob','david'].forEach((name,i)=>{
    el(name).textContent=pool.balances[i]+' BTC';
  });
  el('explain').textContent={
    ready:'Alice wants to pay Bob 1 BTC. Carlos wants to pay David 2 BTC.',
    pooled:'7 BTC pooled. Review the split. Bob gets 1, David gets 2, Alice gets 1 back and Carlos gets 3 back.',
    settled:'Bob received 1 BTC and David received 2 BTC. The remaining 4 BTC returned to Alice and Carlos.'
  }[phase];
  el('advance').hidden=phase==='settled';
  el('advance').textContent=phase==='ready'?'Simulate deposit':'Simulate payout';
  el('restart').textContent=phase==='pooled'?'Cancel simulation':'Reset example';
}
function poolSelected(){
  return !el('pool').hidden && el('mixer').getAttribute('aria-pressed')==='true' &&
    ['payment','inbox','outbox'].every(id=>el(id).hidden);
}
el('advance').onclick=()=>{if(poolSelected()){pool.advance();paint()}};
el('restart').onclick=()=>{if(poolSelected()){pool.reset();paint()}};
function reset(){
  clearPayment();
  pool.reset();paint();
  clearTimeout(timer);
  invalidate();
  el('recipient').value = el('amount').value = '';
  window.dispatchEvent(new Event('wallet-reset'));
  el('balance').textContent = 'Simulated balance · '+ledger.balance(chain())+' '+chain();
}
function expire(){
  clearTimeout(timer);
  timer = setTimeout(reset,120000);
}
for (const id of ['pay','receive','send','mixer']) el(id).onclick = () => {
  reset();
  el('pool').hidden = id !== 'mixer';
  el('payment').hidden = id !== 'pay';
  el('networkLabel').hidden = id === 'mixer' || id === 'pay';
  el('walletClear').hidden = id === 'mixer';
  el('inbox').hidden = id !== 'receive';
  el('outbox').hidden = id !== 'send';
  for (const item of ['pay','receive','send','mixer']) el(item).setAttribute('aria-pressed',String(item===id));
};
for (const id of ['recipient','amount']) {
  el(id).oninput = () => {invalidate();expire()};
  el(id).ondrop = e => e.preventDefault();
}
el('review').onclick = () => {
  invalidate();
  if(el('outbox').hidden || !ledger.review(...inputs())){
    el('notice').textContent = 'Check the address, network, precision and available test balance.';
    return;
  }
  const [c,address,value] = inputs();
  el('details').textContent = value+' '+c+' →\n'+address+'\nSimulation only. No payment will be sent.';
  el('summary').hidden = el('confirm').disabled = false;
  expire();
};
el('confirm').onclick = () => {
  const ok = !el('outbox').hidden && !el('confirm').disabled && ledger.confirm(...inputs());
  reset();
  el('notice').textContent = ok ? 'Simulation complete. No funds moved.' : 'Review again.';
};
el('chain').addEventListener('change',reset);
el('walletClear').addEventListener('click',reset);
function closeSession(){
  ledger=simulation(check);
  reset();
}
window.addEventListener('pagehide',closeSession);
document.addEventListener('visibilitychange',()=>{ if(document.hidden) closeSession(); });
document.addEventListener('keydown',event=>{if(event.key==='Escape') closeSession();});
reset();
