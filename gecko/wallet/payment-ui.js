import qr from './qr.js';
import {check} from './receive.js';
import {paymentReview} from './payment.mjs';

const el = id => document.getElementById(id);
const draft = paymentReview(check);
const canvas = el('paymentCode');
const inputs = () => [el('payChain').value, el('payAddress').value, el('payAmount').value];
let timer;
function arm() {
  clearTimeout(timer);
  timer = setTimeout(clearPayment,120000);
}
function invalidate() {
  draft.discard();
  clearTimeout(timer);
  el('payReview').hidden = true;
  el('payMatch').checked = false;
  el('payReveal').disabled = true;
  el('payReveal').hidden = false;
  el('payVerify').hidden = false;
  el('paySummary').textContent = el('payStatus').textContent = '';
  canvas.hidden = true;
  canvas.width = canvas.height = 0;
}
export function clearPayment() {
  invalidate();
  el('payAddress').value = el('payAmount').value = '';
}
function render(code) {
  const matrix = qr(0,'M');
  matrix.addData(code,'Byte');
  matrix.make();
  const size = matrix.getModuleCount();
  const scale = Math.floor(300/(size+8));
  if (scale < 3) throw Error('Request too long');
  canvas.width = canvas.height = (size+8)*scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = '#000';
  for(let y=0;y<size;y++) for(let x=0;x<size;x++){
    if(matrix.isDark(y,x)) ctx.fillRect((x+4)*scale,(y+4)*scale,scale,scale);
  }
}
for (const key of ['payAddress','payAmount']) {
  const field = el(key);
  field.oninput = () => {invalidate();arm()};
  field.ondrop = e => e.preventDefault();
  field.onpaste = e => {
    const value = e.clipboardData?.getData('text/plain');
    if(!value || (key==='payAddress' ? /[^a-zA-Z0-9]/.test(value) || value.length>106 :
                                        /[^0-9.]/.test(value) || value.length>25)){
      e.preventDefault();
      clearPayment();
      el('payStatus').textContent = 'Paste only a public address or a decimal amount. Never paste recovery words.';
    }
  };
}
// Clear at both selection time and commit, including keyboard navigation.
el('payChain').oninput = el('payChain').onchange = clearPayment;
el('payCheck').onclick = () => {
  invalidate();
  if(el('payment').hidden) return;
  const quote = draft.review(...inputs());
  if(!quote) {
    clearPayment();
    el('payStatus').textContent = 'Check the mainnet address, checksum and positive amount. Use up to 12 decimals for XMR or 8 for BTC.';
    return;
  }
  el('paySummary').textContent = quote.amount+' '+quote.network+' · Mainnet\n'+quote.kind+'\n'+quote.address;
  el('payReview').hidden = false;
  arm();
};
el('payMatch').onchange = () => {
  el('payReveal').disabled = !el('payMatch').checked;
};
el('payReveal').onclick = () => {
  const code = !el('payment').hidden && !el('payReview').hidden && el('payMatch').checked &&
    !el('payReveal').disabled && draft.reveal(...inputs());
  if (!code) {
    clearPayment();
    el('payStatus').textContent = 'Request changed or expired. Review it again.';
    return;
  }
  try {
    render(code);
    el('payVerify').hidden = el('payReveal').hidden = el('payReveal').disabled = true;
    canvas.hidden = false;
    el('payStatus').textContent = 'Nothing sent. Verify the full address, network, amount and fee in the signing wallet. Anyone who sees this QR can read the address and amount.';
    arm();
    canvas.scrollIntoView({block:'nearest'});
  } catch {
    clearPayment();
    el('payStatus').textContent = 'Could not create the QR. No payment was made.';
  }
};
