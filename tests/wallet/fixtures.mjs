// [NEW DRAFT] Derived synthetic bytes and public checksum examples only.
import {base58xmr,createBase58check} from '../../dist/wallet/base.js';
import {sha256} from '../../dist/wallet/sha2.js';
import {keccak_256} from '../../dist/wallet/sha3.js';
export const btc = createBase58check(sha256).encode(Uint8Array.from([0,...Array(20).fill(1)]));
const data = new Uint8Array(69).fill(2);
data[0] = 18;
data.set(keccak_256(data.slice(0,65)).slice(0,4),65);
export const xmr = base58xmr.encode(data);
export const eth = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
export const intent = 'bitcoin:'+btc+'?amount=0.00000001';
export const vectors = [
  [intent,'BTC',btc,1n],
  ['monero:'+xmr+'?tx_amount=1.000000000001','XMR',xmr,1000000000001n],
  ['ethereum:'+eth+'@1?value=9007199254740993','ETH',eth,9007199254740993n],
];
