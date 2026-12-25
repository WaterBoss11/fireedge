// [NEW DRAFT] Pure projections over decoded, caller-supplied state.
// No RPC, signing or authority to spend. Units are integer token base units.
import { validAddress } from './uriGuard.js';

export function exact(value: unknown, keys: string[]): void {
  if (!value || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype
      || Reflect.ownKeys(value).length !== keys.length
      || !keys.every(k => {
        const d = Object.getOwnPropertyDescriptor(value, k);
        return d?.enumerable && Object.hasOwn(d, 'value');
      })) throw Error('Unknown or incomplete fields');
}

export function uint(n: unknown, bits = 256): asserts n is bigint {
  if (typeof n !== 'bigint' || n < 0n || n >= (1n << BigInt(bits))) throw Error('Invalid unsigned integer');
}

type Scope = Readonly<{chainId: bigint; owner: string; token: string; spender: string}>;
type Grant = Scope & Readonly<{amount: bigint}>;
export type Approval = Grant & (
  | {kind: 'approve'}
  | {kind: 'permit2'; verifyingContract: string; nonce: bigint; expiration: bigint; sigDeadline: bigint}
);
export type Policy = Scope & Readonly<{
  current: bigint; limit: bigint; now: bigint;
  permit2?: Readonly<{contract: string; tokenAllowance: bigint; nonce: bigint}>;
}>;

const scope = ['chainId', 'owner', 'token', 'spender'];
const max256 = (1n << 256n) - 1n;
const max160 = (1n << 160n) - 1n;

export function simulateApproval(grant: Approval, policy: Policy) {
  const permit = Object.getOwnPropertyDescriptor(grant, 'kind')?.value === 'permit2';
  exact(grant, [...scope, 'kind', 'amount', ...(permit ? ['verifyingContract', 'nonce', 'expiration', 'sigDeadline'] : [])]);
  exact(policy, [...scope, 'current', 'limit', 'now', ...(permit ? ['permit2'] : [])]);
  if (grant.chainId !== 1n || grant.chainId !== policy.chainId) throw Error('Wrong chain');
  for (const k of ['owner','spender','token'] as const) {
    if (grant[k] !== policy[k] || !validAddress('ETH', grant[k])) throw Error('Scope mismatch');
  }
  uint(grant.amount, permit ? 160 : 256);
  uint(policy.current, permit ? 160 : 256);
  uint(policy.limit);
  uint(policy.now, 48);
  if (grant.amount > policy.limit || grant.amount === (permit ? max160 : max256)) throw Error('Excessive approval');
  if (policy.current !== 0n && grant.amount !== 0n) throw Error('Revoke existing allowance first');
  let effective = grant.amount;
  let details: Partial<Pick<Extract<Approval, {kind:'permit2'}>, 'verifyingContract' | 'expiration' | 'sigDeadline' | 'nonce'> & {tokenAllowance: bigint}> = {};
  if (grant.kind === 'permit2') {
    const p = policy.permit2;
    exact(p, ['contract', 'nonce', 'tokenAllowance']);
    if (!p || p.contract !== grant.verifyingContract || !validAddress('ETH', p.contract)) throw Error('Wrong Permit2 domain');
    uint(grant.nonce, 48);
    uint(p.nonce, 48);
    uint(grant.expiration, 48);
    uint(grant.sigDeadline);
    uint(p.tokenAllowance);
    if (grant.nonce !== p.nonce || grant.expiration <= policy.now || grant.sigDeadline <= policy.now
        || grant.sigDeadline > grant.expiration || grant.expiration > policy.now + 3600n) throw Error('Stale or long-lived permit');
    details = {verifyingContract:p.contract, expiration:grant.expiration, sigDeadline:grant.sigDeadline,
      nonce:grant.nonce, tokenAllowance:p.tokenAllowance};
    effective = p.tokenAllowance < grant.amount ? p.tokenAllowance : grant.amount;
    if (grant.amount !== 0n && effective !== grant.amount) throw Error('Insufficient underlying allowance');
  } else if (grant.kind !== 'approve') {
    throw Error('Unsupported approval');
  }
  return Object.freeze({...details, kind: grant.kind, chainId: grant.chainId, owner: grant.owner, token: grant.token,
    spender: grant.spender, before: policy.current, after: grant.amount, effective,
    action: grant.amount === 0n ? 'revoke' : 'grant', signable: false as const});
}
