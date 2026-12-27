import {check} from './receive.js';
import qr from './qr.js';

const id=name=>document.getElementById(name);
const network=id('chain'), field=id('publicAddress'), status=id('walletStatus');
const output=id('walletResult'), canvas=id('walletCode'), text=id('walletText');
let checkedNetwork='',expiry;
function clear(){
  clearTimeout(expiry);
  checkedNetwork='';
  canvas.hidden=true;
  output.hidden=true;
  id('walletCopy').disabled=true;
  id('compared').checked=false;
  text.value='';
  canvas.width=canvas.height=0;
  status.textContent='';
}
function reset(){
  clear();field.value='';
  id('walletHint').textContent=({
    XMR:'Use a fresh Monero subaddress when possible. Standard and integrated addresses also work.',
    BTC:'Bitcoin mainnet only. Legacy, SegWit v0 and Taproot are supported.',
    ETH:'Ethereum mainnet only. Use an EIP-55 checksummed address. The address alone cannot confirm an EVM network.',
    LTC:'Litecoin mainnet only. Use an L, M or ltc1q address.',
    DOGE:'Dogecoin mainnet only. Use a Base58Check address.'
  })[network.value];
}
network.onchange=reset;
function limitExposure(){
  clearTimeout(expiry);
  if(field.value)expiry=setTimeout(()=>{
    reset();
    status.textContent='Address cleared after two minutes. Check it again to share.';
  },120000);
}
field.oninput=()=>{clear();limitExposure()};
field.ondrop=e=>e.preventDefault();
field.onpaste=e=>{
  const pasted=e.clipboardData?.getData('text/plain');
  if(!pasted||pasted.length>106||/[^A-Za-z0-9]/.test(pasted)){
    e.preventDefault();reset();status.textContent='Paste only a public address, without spaces or a payment link.';
  }
};
id('walletCheck').onclick=()=>{
  clear();
  const data=field.value, kind=check(network.value,data);
  if(!kind){field.value='';status.textContent='Check the network, address format and checksum in your wallet.';return}
  const code=qr(0,'M');code.addData(data,'Byte');code.make();
  const n=code.getModuleCount(),scale=4;
  canvas.width=canvas.height=(n+8)*scale;
  const context=canvas.getContext('2d');
  context.fillStyle='white';context.fillRect(0,0,canvas.width,canvas.height);
  context.fillStyle='black';
  for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(code.isDark(y,x))context.fillRect((x+4)*scale,(y+4)*scale,scale,scale);
  text.value=data;
  checkedNetwork=network.value;
  output.hidden=false;
  limitExposure();
  status.textContent=network.selectedOptions[0].textContent+' · '+kind+' · Checksum passed';
};
function current(){
  return !output.hidden&&checkedNetwork===network.value&&text.value===field.value&&!!check(network.value,text.value);
}
id('compared').onchange=e=>{
  if(!current()){reset();return}
  // No limitExposure() here: toggling must never extend the two-minute window set by Check.
  canvas.hidden=id('walletCopy').disabled=!e.target.checked;
};
id('walletCopy').onclick=()=>{
  if(!id('compared').checked||canvas.hidden||!current()){reset();return}
  text.focus();text.select();
  let ok=false;try{ok=document.execCommand('copy')}catch{}
  status.textContent=ok?'Copied. Verify the complete address again after pasting.':'Press Ctrl+C to copy the selected address.';
};
id('walletClear').onclick=()=>{reset();field.focus()};
window.addEventListener('wallet-reset',reset);
reset();
id('walletCheck').disabled=false;
