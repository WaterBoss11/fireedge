// Public address formats only. No key management, transaction signing or network access.
import {base58xmr,bech32,bech32m,createBase58check,hex} from './base.js';
import {sha256} from './sha2.js';
import {keccak_256} from './sha3.js';

const versions={BTC:[0,5],LTC:[48,50],DOGE:[30,22]};
const checked=createBase58check(sha256);
function monero(address){
  if(![95,106].includes(address.length))return null;
  const raw=base58xmr.decode(address);
  if(base58xmr.encode(raw)!==address)return null;
  const kind=({18:'Standard address',42:'Subaddress',19:'Integrated address'})[raw[0]];
  if(!kind||raw.length!==(raw[0]===19?77:69))return null;
  if(!raw.slice(1,33).some(Boolean)||!raw.slice(33,65).some(Boolean))return null;
  const hash=keccak_256(raw.slice(0,-4));
  return raw.slice(-4).every((v,i)=>hash[i]===v)?kind:null;
}
function ethereum(address){
  if(!/^0x[a-fA-F0-9]{40}$/.test(address)||/^0x0{40}$/.test(address))return null;
  const body=address.slice(2),lower=body.toLowerCase();
  const hash=hex.encode(keccak_256(new TextEncoder().encode(lower)));
  const expected=[...lower].map((c,i)=>parseInt(hash[i],16)>=8?c.toUpperCase():c).join('');
  return body===expected?'EIP-55 address':null;
}
function bitcoinLike(network,address){
  if(!Object.hasOwn(versions,network))return null;
  if(/^(bc|ltc)1/i.test(address)){
    const hrp=({BTC:'bc',LTC:'ltc'})[network];
    if(!hrp)return null;
    for(const [codec,version] of [[bech32,0],[bech32m,1]]){
      const data=codec.decodeUnsafe(address);
      if(!data||data.prefix!==hrp||data.words[0]!==version)continue;
      const n=codec.fromWords(data.words.slice(1)).length;
      if(version===0&&[20,32].includes(n))return 'SegWit v0';
      if(version===1&&n===32&&network==='BTC')return 'Taproot';
    }
    return null;
  }
  if(address.length<26||address.length>35)return null;
  const body=checked.decode(address);
  return body.length===21&&versions[network].includes(body[0])&&checked.encode(body)===address?'Base58Check address':null;
}
export function check(network,address){
  if(typeof network!=='string'||typeof address!=='string'||!address||address.length>106||/[^A-Za-z0-9]/.test(address))return null;
  try{
    if(network==='XMR')return monero(address);
    if(network==='ETH')return ethereum(address);
    return bitcoinLike(network,address);
  }catch{return null}
}
