// Example dApp: post-quantum Antelope accounts with WharfKit. Served by serve.mjs, which puts the chain API (/v1),
// the relayer (/relay) and the dev faucet (/faucet) on this page's origin.
//   #exttest=<memo>  logs in with the extension and sends one hello without other clicks (used by test/e2e.mjs)
//   #browsertest=<memo>  the same with the key in this browser; makes its account at the dev faucet if it has none
//   #browsertest44=<memo>  a new browser key whose only account is ML-DSA-44, as before ML-DSA-65: login must use it
//   #browserhybrid=<memo>  the browser key's account turns on the K1 hybrid, sends a hello with both signatures, turns it off
import { SessionKit, type Session } from '@wharfkit/session'
import { WebRenderer } from '@wharfkit/web-renderer'
import { bytesToHex } from '@noble/hashes/utils.js'

import { keysFromSeed, levelOfPublicKey, schemeOfLevel } from '../src/core/keys.js'
import { MemoryKeyStore, WalletPluginPqBrowser, WalletPluginPqExtension, WalletPluginPqQrl } from '../src/plugin/index.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const origin = location.origin
const relayer = `${origin}/relay`
const browserKey = new WalletPluginPqBrowser({ relayer })
const plugins = [new WalletPluginPqExtension({ relayer }), browserKey, new WalletPluginPqQrl({ relayer })]
let session: Session | undefined
let kit: SessionKit

const show = (text: string) => ($('log').textContent = text)

async function said(user: string): Promise<string> {
  const res = await fetch(`${origin}/v1/chain/get_table_rows`, {
    method: 'POST',
    body: JSON.stringify({ code: 'pqecho', scope: 'pqecho', table: 'said', lower_bound: user, upper_bound: user, limit: 1, json: true }),
  })
  const row = ((await res.json()) as { rows: { count: number; last: string }[] }).rows[0]
  return row ? `${row.count} hello(s), last: "${row.last}"` : 'no hello yet'
}

function setSession(next: Session | undefined) {
  session = next
  for (const id of ['hello', 'logout']) $<HTMLButtonElement>(id).disabled = !session
  $('who').textContent = session ? `${session.permissionLevel} via ${session.walletPlugin.metadata.name}` : 'not logged in'
}

async function hello(memo: string) {
  if (!session) throw new Error('log in first')
  const result = await session.transact({
    action: { account: 'pqecho', name: 'hello', authorization: [session.permissionLevel], data: { user: session.actor, memo } },
  })
  const receipt = result.response?.processed?.receipt
  return [
    `Sent ${result.response?.transaction_id}`,
    `as pqauth::exec, paid by the relayer: ${receipt?.cpu_usage_us} µs CPU, ${(receipt?.net_usage_words ?? 0) * 8} B NET`,
    `pqecho now shows ${await said(String(session.actor))}`,
  ].join('\n')
}

async function run(label: string, fn: () => Promise<string>) {
  show(`${label}…`)
  try {
    show(await fn())
  } catch (error) {
    show(`${label} failed: ${(error as Error).message}`)
  }
}

$('login').onclick = () => run('Logging in', async () => {
  setSession((await kit.login()).session)
  return `Logged in as ${session!.permissionLevel}`
})
$('hello').onclick = () => run('Signing', () => hello($<HTMLInputElement>('memo').value.trim() || 'hello'))
$('logout').onclick = () => run('Logging out', async () => {
  await kit.logout()
  setSession(undefined)
  return 'Logged out'
})

const info = (await (await fetch(`${origin}/v1/chain/get_info`)).json()) as { chain_id: string; head_block_num: number }
kit = new SessionKit({ appName: 'pqdemo', chains: [{ id: info.chain_id, url: origin }], ui: new WebRenderer(), walletPlugins: plugins })
$('chain').textContent = `chain ${info.chain_id.slice(0, 12)}…, block ${info.head_block_num}`
setSession(await kit.restore())
show('Ready')

const m = location.hash.match(/^#exttest=(.*)$/)
if (m) {
  try {
    const { session: s } = await kit.login({ chain: info.chain_id, walletPlugin: 'antelope-pq-extension' })
    setSession(s)
    show(`EXTTEST OK\nlogin ${s.permissionLevel}\n${await hello(decodeURIComponent(m[1]))}`)
  } catch (e) {
    show(`EXTTEST FAIL: ${(e as Error).message}`)
  }
}

async function enroll(scheme: number, publicKey: Uint8Array): Promise<string> {
  const r = await fetch(`${origin}/faucet/enroll`, { method: 'POST', body: JSON.stringify({ scheme, pubkey: bytesToHex(publicKey) }) })
  const j = (await r.json()) as { account?: string; error?: string }
  if (!j.account) throw new Error(j.error ?? `faucet answered ${r.status}`)
  return j.account
}

const bh = location.hash.match(/^#browserhybrid=(.*)$/)
if (bh) {
  try {
    const s = (await kit.login({ chain: info.chain_id, walletPlugin: 'alcor-pq-browser' })).session
    setSession(s)
    const publicKey = await browserKey.publicKey()
    const regkey = (hybrid_key: string | null) =>
      s.transact({ action: { account: 'pqauth', name: 'regkey', authorization: [s.permissionLevel], data: { account: s.actor, scheme: schemeOfLevel(levelOfPublicKey(publicKey)!), pubkey: bytesToHex(publicKey), hybrid_key } } })
    await regkey(String(await browserKey.hybridPublicKey()))
    const onRow = await (await fetch(`${origin}/v1/chain/get_table_rows`, { method: 'POST', body: JSON.stringify({ code: 'pqauth', scope: 'pqauth', table: 'hybrid', lower_bound: String(s.actor), upper_bound: String(s.actor), json: true }) })).json() as { rows: unknown[] }
    const sent = await hello(decodeURIComponent(bh[1]))
    await regkey(null)
    show(`BROWSERHYBRID OK\nhybrid rows while on: ${onRow.rows.length}\n${sent}`)
  } catch (e) {
    show(`BROWSERHYBRID FAIL: ${(e as Error).message}`)
  }
}

const bt = location.hash.match(/^#browsertest(44)?=(.*)$/)
if (bt) {
  try {
    let k = kit
    if (bt[1]) {
      const store = new MemoryKeyStore()
      const seed = crypto.getRandomValues(new Uint8Array(32))
      await store.save(seed)
      await enroll(1, keysFromSeed(seed, 44).publicKey)
      k = new SessionKit({ appName: 'pqdemo44', chains: [{ id: info.chain_id, url: origin }], ui: new WebRenderer(), walletPlugins: [new WalletPluginPqBrowser({ relayer, keyStore: store })] })
    }
    const login = async () => (await k.login({ chain: info.chain_id, walletPlugin: 'alcor-pq-browser' })).session
    let s: Session
    try {
      s = await login()
    } catch (e) {
      // Session Kit passes the plugin's NoPqAccount on as a plain Error with its message
      if (!String((e as Error).message).includes('NoPqAccount')) throw e
      const publicKey = await browserKey.publicKey()
      await enroll(schemeOfLevel(levelOfPublicKey(publicKey)!), publicKey)
      s = await login()
    }
    setSession(s)
    const level = (s.walletPlugin.data as { level?: number }).level
    show(`BROWSERTEST OK\nlogin ${s.permissionLevel} ML-DSA-${level}\n${await hello(decodeURIComponent(bt[2]))}`)
  } catch (e) {
    show(`BROWSERTEST FAIL: ${(e as Error).message}`)
  }
}
