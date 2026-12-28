// [NEW DRAFT] Human-readable Tx Intent Decoder and Risk Guard. Input is a DECODED, UNSIGNED request; output is plain text plus ranked risk flags.
// Risk levels: block (refuse; no confirm button), warn (needs an extra explicit acknowledgement), info.
import { formatUnits } from './adapters/util.mjs';
import { decodeCalldata, toChecksumAddress } from './adapters/evm.mjs';
import { getNetwork } from './chains.mjs';
import { BADGES } from './constants.mjs';

const ZERO = '0x0000000000000000000000000000000000000000';
const flag = (level, code, text) => ({ level, code, text });
const unit = (chainId) => ({ btc: ['tBTC', 8], evm: ['ETH', 18], sol: ['SOL', 9] })[chainId];

export function decodeIntent(chainId, networkId, request, { knownAddresses = [], now = Date.now() } = {}) {
  const { chain, net } = getNetwork(chainId, networkId);
  if (!['btc', 'evm', 'sol'].includes(chainId)) throw new Error(`${chain.name}: no transaction decoder (spec only)`);
  const known = new Set(knownAddresses.map((a) => String(a).toLowerCase()));
  const out = { chain: chain.id, network: net.label, badges: BADGES, title: '', lines: [], risks: [], signable: false };
  const risks = out.risks;
  if (chainId === 'evm') evmIntent(out, net, request, risks, known);
  else if (chainId === 'btc') btcIntent(out, request, risks, known);
  else solIntent(out, request, risks, known, now);
  const rank = { block: 0, warn: 1, info: 2 };
  risks.sort((a, b) => rank[a.level] - rank[b.level]);
  out.verdict = risks.some((r) => r.level === 'block') ? 'BLOCKED' : risks.some((r) => r.level === 'warn') ? 'REVIEW CAREFULLY' : 'NO RISKS FOUND (not a guarantee)';
  out.needsAcknowledgement = risks.some((r) => r.level === 'warn');
  // signable is permanently false in this build; the field exists so the UI cannot render a Sign button by accident.
  return Object.freeze(out);
}

function evmIntent(out, net, tx, risks, known) {
  const [sym, dec] = unit('evm');
  const call = decodeCalldata(tx.data);
  out.lines.push(`Network: ${net.label} (chain ${net.chainId})`);
  if (tx.to?.toLowerCase() === ZERO) risks.push(flag('block', 'ZERO_ADDRESS', 'Recipient is the zero address: funds sent there are burned.'));
  if (call.kind === 'native-transfer') {
    out.title = `Send ${formatUnits(tx.value, dec)} ${sym}`;
    out.lines.push(`To: ${toChecksumAddress(tx.to)}`);
  } else if (call.kind === 'transfer') {
    out.title = 'Token transfer (ERC-20 transfer)';
    out.lines.push(`Token contract: ${toChecksumAddress(tx.to)}`, `Recipient: ${call.args[0]}`, `Amount: ${call.args[1]} base units (token decimals are NOT known to this decoder)`);
    if (call.args[0].toLowerCase() === ZERO) risks.push(flag('block', 'ZERO_ADDRESS', 'Token recipient is the zero address.'));
    if (tx.value > 0n) risks.push(flag('warn', 'VALUE_WITH_TOKEN_CALL', 'This token call also sends native ETH.'));
  } else if (call.kind === 'approve' || call.kind === 'increaseAllowance') {
    out.title = 'Token spending approval';
    out.lines.push(`Token contract: ${toChecksumAddress(tx.to)}`, `Spender: ${call.args[0]}`, `Allowance: ${call.unlimited ? 'UNLIMITED' : call.args[1] + ' base units'}`);
    if (call.unlimited) risks.push(flag('block', 'UNLIMITED_APPROVAL', 'Unlimited token approval lets the spender take everything you hold of this token, now and later.'));
    else risks.push(flag('warn', 'APPROVAL', 'You are granting a spender the right to move your tokens.'));
    if (call.args[0].toLowerCase() === ZERO) risks.push(flag('info', 'REVOKE', 'Approval of 0 to the zero address changes nothing.'));
  } else if (call.kind === 'setApprovalForAll') {
    out.title = 'Approve an operator for ALL tokens in a collection';
    out.lines.push(`Collection: ${toChecksumAddress(tx.to)}`, `Operator: ${call.args[0]}`, `Enabled: ${call.args[1]}`);
    risks.push(flag(call.args[1] ? 'block' : 'info', 'APPROVAL_FOR_ALL', call.args[1] ? 'setApprovalForAll(true) gives the operator control of every item in the collection.' : 'This revokes operator access.'));
  } else if (call.kind === 'transferFrom') {
    out.title = 'Token transferFrom';
    out.lines.push(`Token contract: ${toChecksumAddress(tx.to)}`, `From: ${call.args[0]}`, `To: ${call.args[1]}`, `Amount: ${call.args[2]} base units`);
    risks.push(flag('warn', 'TRANSFER_FROM', 'transferFrom moves tokens from a third party using an allowance.'));
  } else {
    out.title = 'UNKNOWN CONTRACT CALL';
    out.lines.push(`Contract: ${toChecksumAddress(tx.to)}`, `Selector: ${call.selector}`, `Calldata: ${call.bytes} bytes (not decoded)`);
    risks.push(flag('block', 'UNKNOWN_CALL', 'This decoder cannot say what this call does. Blind signing is not supported.'));
  }
  const first = tx.to && !known.has(String(tx.to).toLowerCase());
  if (first && call.kind === 'native-transfer') risks.push(flag('warn', 'NEW_RECIPIENT', 'First time sending to this address from this wallet.'));
  out.lines.push(`Maximum network fee: ${formatUnits(tx.gasLimit * tx.maxFeePerGas, dec)} ${sym}`, `Maximum total: ${formatUnits(tx.gasLimit * tx.maxFeePerGas + tx.value, dec)} ${sym}`);
  if (tx.value > 0n && tx.gasLimit * tx.maxFeePerGas > tx.value * 10n) risks.push(flag('warn', 'FEE_DOMINATES', 'The maximum fee is more than ten times the amount sent.'));
}

function btcIntent(out, psbt, risks, known) {
  const [sym, dec] = unit('btc');
  out.title = `Send ${formatUnits(psbt.outputSats, dec)} ${sym} (including change)`;
  for (const o of psbt.outputs ?? []) out.lines.push(`Output: ${o.address} ← ${formatUnits(o.valueSats, dec)} ${sym}${o.change ? ' (change)' : ''}`);
  out.lines.push(`Fee: ${formatUnits(psbt.feeSats, dec)} ${sym} (${psbt.feeRate} sat/vB)`, `Replace-by-fee: ${psbt.rbf ? 'yes' : 'no'}`);
  for (const o of psbt.outputs ?? []) if (!o.change && !known.has(String(o.address).toLowerCase())) risks.push(flag('warn', 'NEW_RECIPIENT', `First time sending to ${o.address}.`));
  if (psbt.feeSats * 10n > psbt.inputSats) risks.push(flag('warn', 'FEE_DOMINATES', 'The fee is more than 10% of the amount spent.'));
  if (!(psbt.outputs ?? []).some((o) => o.change) && (psbt.outputs ?? []).length === 1 && psbt.feeSats * 100n > psbt.inputSats * 2n) risks.push(flag('info', 'NO_CHANGE', 'No change output: the remainder above the recipient amount goes to fees.'));
}

function solIntent(out, msg, risks, known, now) {
  const [sym, dec] = unit('sol');
  out.title = 'Solana transaction';
  out.lines.push(`Fee payer: ${msg.feePayer}`);
  let known_ = 0;
  for (const ix of msg.instructions) {
    if (ix.kind === 'sol-transfer') { out.lines.push(`Transfer ${formatUnits(ix.lamports, dec)} ${sym} → ${ix.to}`); known_++; if (!known.has(ix.to.toLowerCase())) risks.push(flag('warn', 'NEW_RECIPIENT', `First time sending to ${ix.to}.`)); }
    else if (ix.kind === 'spl-transfer' || ix.kind === 'spl-transfer-checked') { out.lines.push(`Token transfer ${ix.amount} base units${ix.mint ? ` of mint ${ix.mint}` : ''} → token account ${ix.destination}`); known_++; if (ix.kind === 'spl-transfer') risks.push(flag('info', 'UNCHECKED_TOKEN', 'Unchecked token transfer: the mint and decimals are not verified by the program. Prefer transferChecked.')); }
    else if (ix.kind === 'spl-approve') { out.lines.push(`Token delegate approval: ${ix.delegate} may spend ${ix.amount} base units`); risks.push(flag('warn', 'APPROVAL', 'You are granting a delegate the right to move your tokens.')); known_++; }
    else if (ix.kind === 'spl-dangerous') { out.lines.push(`Token program: ${ix.op}`); risks.push(flag('block', 'DANGEROUS_TOKEN_OP', `Token operation "${ix.op}" can permanently remove control or value.`)); }
    else { out.lines.push(`Unknown instruction to program ${ix.program} (${ix.dataBytes} data bytes)`); risks.push(flag('block', 'UNKNOWN_INSTRUCTION', `Program ${ix.program} is not decoded by this wallet. Blind signing is not supported.`)); }
  }
  if (!known_ && !risks.length) risks.push(flag('info', 'NOTHING_DECODED', 'No recognised instruction.'));
  if (typeof msg.blockhashFetchedAt === 'number' && now - msg.blockhashFetchedAt > 60_000) risks.push(flag('block', 'BLOCKHASH_EXPIRED', 'The recent blockhash is older than 60 seconds; the transaction would be rejected or must be rebuilt.'));
  out.lines.push(`Recent blockhash: ${msg.recentBlockhash}`);
}
