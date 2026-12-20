// Token transfers from a post-quantum account on the Alcor testnet or SCPDx. The Antelope PQ Wallet extension signs
// eosio.token::transfer as account@pq with ML-DSA; the network's relayer wraps it in pqauth::exec (tvpqauth1111) and
// pays CPU and NET. One Session Kit per chain, because each chain has its own relayer.
// SCPDx's API goes through serve.mjs (/scpdx), whose own CORS header is the only one the browser sees.
// The relayers listen on localhost (forward them first: ssh -N -L 28960:127.0.0.1:28960 -L 28961:127.0.0.1:28961 host).
import { BrowserLocalStorage, SessionKit, type Session } from '@wharfkit/session'
import { WebRenderer } from '@wharfkit/web-renderer'

import { WalletPluginPqExtension } from '../src/plugin/index.js'

interface ChainConfig {
  id: string
  name: string
  api: string
  relayer: string
  contract: string
  symbol: string
}

const CHAINS: ChainConfig[] = [
  { id: 'alcor-testnet', name: 'Alcor testnet', api: 'https://api.acc.alcor.exchange', relayer: 'http://localhost:28960', contract: 'tvpqauth1111', symbol: 'HORN' },
  { id: 'scpdx', name: 'SCPDx', api: `${location.origin}/scpdx`, relayer: 'http://localhost:28961', contract: 'tvpqauth1111', symbol: 'SYS' },
]

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const show = (text: string) => ($('log').textContent = text)

// Plain POSTs without a content-type header: no CORS preflight against the chain APIs
async function rpc<T>(c: ChainConfig, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${c.api}/v1/chain/${path}`, body === undefined ? undefined : { method: 'POST', body: JSON.stringify(body) })
  if (!r.ok) throw new Error(`${c.name} API answered ${r.status}`)
  return (await r.json()) as T
}

interface Ready {
  chain: ChainConfig
  chainId: string
  kit: SessionKit
  session?: Session
}
const ready = new Map<string, Ready>()
let current: Ready | undefined

async function setUp(c: ChainConfig): Promise<Ready> {
  if (ready.has(c.id)) return ready.get(c.id)!
  const info = await rpc<{ chain_id: string }>(c, 'get_info')
  const kit = new SessionKit({
    appName: `pqtransfer-${c.id}`,
    chains: [{ id: info.chain_id, url: c.api }],
    ui: new WebRenderer(),
    walletPlugins: [new WalletPluginPqExtension({ relayer: c.relayer, contract: c.contract, classic: true })],
  }, {
    // each chain's own saved session: with one shared store, the SCPDx kit tried to restore the Alcor session and failed
    storage: new BrowserLocalStorage(`pqtransfer-${c.id}`),
  })
  const r: Ready = { chain: c, chainId: info.chain_id, kit, session: await kit.restore().catch(() => undefined) }
  ready.set(c.id, r)
  return r
}

async function balanceOf(c: ChainConfig, account: string): Promise<string> {
  const b = await rpc<string[]>(c, 'get_currency_balance', { code: 'eosio.token', account, symbol: c.symbol })
  return b[0] ?? `0.0000 ${c.symbol}`
}

async function nonceOf(c: ChainConfig, account: string): Promise<string> {
  const r = await rpc<{ rows: { account: string; nonce: number }[] }>(c, 'get_table_rows', {
    code: c.contract, scope: c.contract, table: 'keys', lower_bound: account, upper_bound: account, limit: 1, json: true,
  })
  return r.rows[0] ? String(r.rows[0].nonce) : '–'
}

async function refresh() {
  const s = current?.session
  for (const id of ['send', 'logout']) $<HTMLButtonElement>(id).disabled = !s
  $<HTMLButtonElement>('login').disabled = !!s
  $('symbol').textContent = current?.chain.symbol ?? ''
  if (!current || !s) {
    $('who').textContent = 'not logged in'
    $('balance').textContent = '–'
    $('nonce').textContent = '–'
    return
  }
  $('who').textContent = `${s.permissionLevel}`
  $('balance').textContent = await balanceOf(current.chain, String(s.actor))
  $('nonce').textContent = await nonceOf(current.chain, String(s.actor))
}

async function run(label: string, fn: () => Promise<string>) {
  show(`${label}…`)
  try {
    show(await fn())
  } catch (error) {
    show(`${label} failed: ${(error as Error).message}`)
  }
  await refresh().catch(() => undefined)
}

async function selectChain(id: string) {
  const c = CHAINS.find((x) => x.id === id)!
  $('chain-info').textContent = 'connecting…'
  try {
    current = await setUp(c)
  } catch (e) {
    // keep the list showing the chain the page still works on, never another one
    if (current) $<HTMLSelectElement>('chain').value = current.chain.id
    $('chain-info').textContent = current ? `still on ${current.chain.name}` : 'not connected'
    throw e
  }
  $('chain-info').textContent = `chain ${current.chainId.slice(0, 12)}…, pqauth ${c.contract}, relayer ${c.relayer}`
  await refresh()
}

/** The chain the list shows, connected: a reload can restore the list's choice without a change event. */
async function chainShown(): Promise<Ready> {
  const id = $<HTMLSelectElement>('chain').value
  if (current?.chain.id !== id) await selectChain(id)
  return current!
}

function quantity(amount: string, symbol: string): string {
  if (!/^\d+(\.\d{1,4})?$/.test(amount)) throw new Error('amount: a number with up to 4 decimals')
  const [whole, frac = ''] = amount.split('.')
  return `${whole}.${frac.padEnd(4, '0')} ${symbol}`
}

$('login').onclick = () => run('Logging in', async () => {
  const r = await chainShown()
  r.session = (await r.kit.login({ chain: r.chainId, walletPlugin: 'antelope-pq-extension' })).session
  return `Logged in on ${r.chain.name} as ${r.session.permissionLevel}`
})

$('logout').onclick = () => run('Logging out', async () => {
  await current!.kit.logout()
  current!.session = undefined
  return 'Logged out'
})

$('send').onclick = () => run('Signing', async () => {
  const r = await chainShown()
  const s = r.session
  if (!s) throw new Error(`log in on ${r.chain.name} first`)
  const to = $<HTMLInputElement>('to').value.trim()
  if (!/^[a-z1-5.]{1,12}$/.test(to)) throw new Error('recipient: an account name (a–z, 1–5, dot; up to 12)')
  // before the wallet signs anything: the same name may exist on one chain and not on the other
  const known = await fetch(`${r.chain.api}/v1/chain/get_account`, { method: 'POST', body: JSON.stringify({ account_name: to }) })
  if (!known.ok) throw new Error(`${to} does not exist on ${r.chain.name}`)
  const qty = quantity($<HTMLInputElement>('amount').value.trim(), r.chain.symbol)
  const result = await s.transact({
    action: { account: 'eosio.token', name: 'transfer', authorization: [s.permissionLevel],
              data: { from: s.actor, to, quantity: qty, memo: $<HTMLInputElement>('memo').value } },
  })
  const receipt = result.response?.processed?.receipt
  return [
    `Sent ${qty} from ${s.actor} to ${to} on ${r.chain.name}`,
    `transaction ${result.response?.transaction_id}`,
    `as ${r.chain.contract}::exec, paid by the relayer: ${receipt?.cpu_usage_us} µs CPU, ${(receipt?.net_usage_words ?? 0) * 8} B NET`,
  ].join('\n')
})

const sel = $<HTMLSelectElement>('chain')
for (const c of CHAINS) sel.add(new Option(c.name, c.id))
sel.onchange = () => run('Switching chain', async () => {
  await selectChain(sel.value)
  return `${CHAINS.find((x) => x.id === sel.value)!.name} ready`
})
await run('Connecting', async () => {
  await selectChain(sel.value)
  return 'Ready'
})
