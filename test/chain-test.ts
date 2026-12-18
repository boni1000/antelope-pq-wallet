// What pqauth accepts on a dev chain, without a browser: each scheme's signed text carries its own digest.
// ML-DSA-65 (scheme 3) must sign the SHA-512 text and ML-DSA-44 (scheme 1) the SHA-256 text; the other text is
// refused by the contract. Then the optional K1 hybrid: with it on, exec needs both signatures, and turning it off
// needs both too. Needs the dev chain, relayer and faucet behind example/serve.mjs at BASE.
import { ABI, Name, PrivateKey, Serializer } from '@wharfkit/antelope'
import { bytesToHex } from '@noble/hashes/utils.js'

import { hybridKeyFromSeed, keysFromSeed, payloadSigningText, schemeOfLevel, signHybrid, signText, type AccountKeys, type ActionJson, type MlDsaLevel, type PqPayload } from '../src/core/index.js'

declare const process: { env: Record<string, string | undefined>; exit(code: number): never }
const BASE = process.env.BASE || 'http://localhost:28952'

let failed = 0
function check(name: string, ok: boolean, extra = '') {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(`${BASE}${path}`, { method: 'POST', body: JSON.stringify(body) })
  return (await r.json()) as T
}

async function newAccount(level: MlDsaLevel): Promise<{ account: string; keys: AccountKeys }> {
  const keys = keysFromSeed(crypto.getRandomValues(new Uint8Array(32)), level)
  const { account, error } = await post<{ account?: string; error?: string }>('/faucet/enroll', { scheme: schemeOfLevel(level), pubkey: bytesToHex(keys.publicKey) })
  if (!account) throw new Error(`faucet: ${error}`)
  return { account, keys }
}

async function nonce(account: string): Promise<number> {
  const r = await post<{ rows: { nonce: number | string }[] }>('/v1/chain/get_table_rows', {
    code: 'pqauth', scope: 'pqauth', table: 'keys', lower_bound: account, upper_bound: account, limit: 1, json: true,
  })
  return Number(r.rows[0].nonce)
}

const info = await (await fetch(`${BASE}/v1/chain/get_info`)).json() as { chain_id: string }

/** Actions signed over the text of `textScheme` (and by `k1` if given); the relayer pushes them. Returns the error, or ''. */
async function exec(account: string, keys: AccountKeys, textScheme: number, actions: ActionJson[], k1?: PrivateKey): Promise<string> {
  const payload: PqPayload = {
    chainId: info.chain_id, contract: 'pqauth', account, nonce: await nonce(account),
    expiration: new Date(Date.now() + 120_000).toISOString().slice(0, 19), actions,
  }
  const text = payloadSigningText(payload, textScheme)
  const r = await post<{ error?: string; cpu_us?: number; net_bytes?: number }>('/relay/exec', {
    account, nonce: payload.nonce, expiration: payload.expiration, actions, sig: bytesToHex(signText(keys, text)),
    ...(k1 ? { hybrid_sig: String(signHybrid(k1, text)) } : {}),
  })
  last = r.error ? '' : `${r.cpu_us} µs CPU, ${r.net_bytes} B NET`
  return r.error ?? ''
}
let last = ''

function hello(account: string, keys: AccountKeys, textScheme: number, memo: string, k1?: PrivateKey): Promise<string> {
  const data = bytesToHex(new Uint8Array([...Serializer.encode({ object: Name.from(account) }).array, ...Serializer.encode({ object: memo, type: 'string' }).array]))
  return exec(account, keys, textScheme, [{ account: 'pqecho', name: 'hello', authorization: [{ actor: account, permission: 'pq' }], data }], k1)
}

const pqabi = ABI.from((await post<{ abi: unknown }>('/v1/chain/get_abi', { account_name: 'pqauth' })).abi as never)
/** pqauth::regkey keeping the ML-DSA key and setting the hybrid key (a K1 public key, or null to turn it off). */
function setHybrid(account: string, keys: AccountKeys, hybridKey: string | null, k1?: PrivateKey): Promise<string> {
  const scheme = schemeOfLevel(keys.level)
  const data = Serializer.encode({ object: { account, scheme, pubkey: bytesToHex(keys.publicKey), hybrid_key: hybridKey }, type: 'regkey', abi: pqabi }).hexString
  return exec(account, keys, scheme, [{ account: 'pqauth', name: 'regkey', authorization: [{ actor: account, permission: 'pq' }], data }], k1)
}

const refused = (e: string) => e.includes('post-quantum signature check failed')

const a65 = await newAccount(65)
const e1 = await hello(a65.account, a65.keys, 1, 'ML-DSA-65 over the SHA-256 text')
check('ML-DSA-65 over the SHA-256 text is refused', refused(e1), e1.slice(0, 80))
const e2 = await hello(a65.account, a65.keys, 3, 'ML-DSA-65 over the SHA-512 text')
check('ML-DSA-65 over the SHA-512 text goes through', e2 === '', e2.slice(0, 80) || last)

const a44 = await newAccount(44)
const e3 = await hello(a44.account, a44.keys, 3, 'ML-DSA-44 over the SHA-512 text')
check('ML-DSA-44 over the SHA-512 text is refused', refused(e3), e3.slice(0, 80))
const e4 = await hello(a44.account, a44.keys, 1, 'ML-DSA-44 over the SHA-256 text')
check('ML-DSA-44 over the SHA-256 text goes through (unchanged)', e4 === '', e4.slice(0, 80))

// optional K1 hybrid on the ML-DSA-65 account
const k1 = hybridKeyFromSeed(crypto.getRandomValues(new Uint8Array(32)))
const otherK1 = hybridKeyFromSeed(crypto.getRandomValues(new Uint8Array(32)))
const h1 = await setHybrid(a65.account, a65.keys, String(k1.toPublic()))
check('hybrid turned on with the ML-DSA signature', h1 === '', h1.slice(0, 80))
const h2 = await hello(a65.account, a65.keys, 3, 'hybrid, no K1 signature')
check('hybrid: ML-DSA alone is refused', h2.includes('also needs its classical (K1) signature'), h2.slice(0, 80))
const h3 = await hello(a65.account, a65.keys, 3, 'hybrid, another K1 key', otherK1)
check('hybrid: a K1 signature by another key is refused', h3 !== '', h3.slice(0, 80))
const h4 = await hello(a65.account, a65.keys, 3, 'hybrid, both signatures', k1)
check('hybrid: ML-DSA + the right K1 signature goes through', h4 === '', h4.slice(0, 80) || last)
const h5 = await hello(a65.account, keysFromSeed(crypto.getRandomValues(new Uint8Array(32)), 65), 3, 'hybrid, K1 alone', k1)
check('hybrid: the K1 signature alone (another ML-DSA key) is refused', h5.includes('post-quantum signature check failed'), h5.slice(0, 80))
const h6 = await setHybrid(a65.account, a65.keys, null)
check('hybrid: turning it off needs the K1 signature too', h6.includes('also needs its classical (K1) signature'), h6.slice(0, 80))
const h7 = await setHybrid(a65.account, a65.keys, null, k1)
const h8 = await hello(a65.account, a65.keys, 3, 'hybrid off again')
check('hybrid turned off with both signatures; ML-DSA alone works again', h7 === '' && h8 === '', (h7 || h8).slice(0, 80))

// rightly signed, but the transfer is more than the account has: the relayer's trial run stops it, so the node never
// counts it as a failed transaction of the relayer's account (it blocks an account after a few of those)
const tokenAbi = ABI.from((await post<{ abi: unknown }>('/v1/chain/get_abi', { account_name: 'eosio.token' })).abi as never)
const pay = (quantity: string) =>
  exec(a65.account, a65.keys, 3, [{ account: 'eosio.token', name: 'transfer', authorization: [{ actor: a65.account, permission: 'pq' }],
    data: Serializer.encode({ object: { from: a65.account, to: 'eosio', quantity, memo: '' }, type: 'transfer', abi: tokenAbi }).hexString }])
const poor: string[] = []
for (let i = 0; i < 8; i++) poor.push(await pay('5000.0000 PQT'))
check('eight transfers of more than the balance are refused with the contract’s reason', poor.every((e) => e.includes('overdrawn balance')), poor[0].slice(0, 80))
const p9 = await pay('1.0000 PQT')
check('and the next good one goes through at once', p9 === '', p9.slice(0, 80) || last)

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
