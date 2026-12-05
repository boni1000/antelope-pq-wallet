// What pqauth accepts on a dev chain, without a browser: each scheme's signed text carries its own digest.
// ML-DSA-65 (scheme 3) must sign the SHA-512 text and ML-DSA-44 (scheme 1) the SHA-256 text; the other text is
// refused by the contract. Needs the dev chain, relayer and faucet behind example/serve.mjs at BASE.
import { Name, Serializer } from '@wharfkit/antelope'
import { bytesToHex } from '@noble/hashes/utils.js'

import { keysFromSeed, payloadSigningText, schemeOfLevel, signText, type AccountKeys, type MlDsaLevel, type PqPayload } from '../src/core/index.js'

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

/** One pqecho::hello signed over the text of `textScheme`; the relayer pushes it. Returns the error, or '' if it went through. */
async function hello(account: string, keys: AccountKeys, textScheme: number, memo: string): Promise<string> {
  const data = bytesToHex(new Uint8Array([...Serializer.encode({ object: Name.from(account) }).array, ...Serializer.encode({ object: memo, type: 'string' }).array]))
  const payload: PqPayload = {
    chainId: info.chain_id, contract: 'pqauth', account, nonce: await nonce(account),
    expiration: new Date(Date.now() + 120_000).toISOString().slice(0, 19),
    actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: account, permission: 'pq' }], data }],
  }
  const sig = signText(keys, payloadSigningText(payload, textScheme))
  const r = await post<{ error?: string }>('/relay/exec', { account, nonce: payload.nonce, expiration: payload.expiration, actions: payload.actions, sig: bytesToHex(sig) })
  return r.error ?? ''
}

const refused = (e: string) => e.includes('post-quantum signature check failed')

const a65 = await newAccount(65)
const e1 = await hello(a65.account, a65.keys, 1, 'ML-DSA-65 over the SHA-256 text')
check('ML-DSA-65 over the SHA-256 text is refused', refused(e1), e1.slice(0, 80))
const e2 = await hello(a65.account, a65.keys, 3, 'ML-DSA-65 over the SHA-512 text')
check('ML-DSA-65 over the SHA-512 text goes through', e2 === '', e2.slice(0, 80))

const a44 = await newAccount(44)
const e3 = await hello(a44.account, a44.keys, 3, 'ML-DSA-44 over the SHA-512 text')
check('ML-DSA-44 over the SHA-512 text is refused', refused(e3), e3.slice(0, 80))
const e4 = await hello(a44.account, a44.keys, 1, 'ML-DSA-44 over the SHA-256 text')
check('ML-DSA-44 over the SHA-256 text goes through (unchanged)', e4 === '', e4.slice(0, 80))

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
