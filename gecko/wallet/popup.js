import './panel.js';
import {check} from './receive.js';
import {simulation} from './ledger.mjs';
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
function reset(){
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
for (const id of ['receive','send']) el(id).onclick = () => {
  reset();
  el('inbox').hidden = id !== 'receive';
  el('outbox').hidden = id !== 'send';
  for (const item of ['receive','send']) el(item).setAttribute('aria-pressed',String(item===id));
};
for (const id of ['recipient','amount']) el(id).oninput = () => {invalidate();expire()};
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
window.addEventListener('pagehide',()=>{ledger=simulation(check);reset()});
reset();
