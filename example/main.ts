// Example dApp: post-quantum Antelope accounts with WharfKit. Served by serve.mjs, which puts the chain API (/v1),
// the relayer (/relay) and the dev faucet (/faucet) on this page's origin.
//   #exttest=<memo>  logs in with the extension and sends one hello without other clicks (used by test/e2e.mjs)
import { SessionKit, type Session } from '@wharfkit/session'
import { WebRenderer } from '@wharfkit/web-renderer'

import { WalletPluginPqBrowser, WalletPluginPqExtension, WalletPluginPqQrl } from '../src/plugin/index.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const origin = location.origin
const relayer = `${origin}/relay`
const plugins = [new WalletPluginPqExtension({ relayer }), new WalletPluginPqBrowser({ relayer }), new WalletPluginPqQrl({ relayer })]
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
