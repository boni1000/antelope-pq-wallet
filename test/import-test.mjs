// End-to-end test of importing and exporting accounts: the built extension in Chromium (Playwright) against a dev chain
// (as test/e2e.mjs). Every kind of key acts on a real node: K1, R1, EM and ED sign transactions, post-quantum keys go
// through pqauth. Run `npm run build` first.
// Needs NEWACCOUNT: a command that makes an ordinary account on the dev chain with some tokens, called as
//   $NEWACCOUNT <name> <active public key> [owner public key]
process.env.PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS = '1'
const { chromium } = await import('playwright')
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build } from 'esbuild'

const ROOT = new URL('..', import.meta.url).pathname
const EXT = join(ROOT, 'dist/extension')
const BASE = process.env.BASE || 'http://localhost:28952'
const NEWACCOUNT = (process.env.NEWACCOUNT || '').split(' ').filter(Boolean)
const PW = 'test-password-1', PW2 = 'another-password'
const RDNS = 'io.github.boni1000.antelope-pq-wallet'
if (!NEWACCOUNT.length) throw new Error('set NEWACCOUNT, see the top of this file')

let failed = 0
const check = (name, ok, extra = '') => {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}
const tmp = mkdtempSync(join(tmpdir(), 'pqw-import-'))
const bundle = { bundle: true, logLevel: 'warning', absWorkingDir: ROOT }
await build({ ...bundle, entryPoints: [join(ROOT, 'src/core/index.ts')], outfile: join(tmp, 'core.mjs'), platform: 'node', format: 'esm', banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" } })
const core = await import(join(tmp, 'core.mjs'))
// a dApp: Session Kit with the extension plugin, accounts with ordinary keys allowed
await build({
  ...bundle, outfile: join(tmp, 'dapp.js'), platform: 'browser', format: 'iife',
  stdin: {
    resolveDir: ROOT, loader: 'ts', contents: `
      import { SessionKit } from '@wharfkit/session'
      import { WalletPluginPqExtension } from './src/plugin/extension.js'
      const ui: any = { login: async (c: any) => ({ chainId: c.chain?.id ?? c.chains[0].id, walletPluginIndex: 0 }), onError: async () => {}, onLogin: async () => {}, onLoginComplete: async () => {}, onTransact: async () => {},
        onTransactComplete: async () => {}, onSign: async () => {}, onSignComplete: async () => {}, onBroadcast: async () => {}, onBroadcastComplete: async () => {}, prompt: () => { throw new Error('no prompts') }, status: () => {}, translate: (k: string, o: any) => o?.default ?? k, getTranslate: () => (k: string, o: any) => o?.default ?? k, addTranslations: () => {} }
      ;(window as any).dapp = async (classic: boolean, to: string, quantity: string) => {
        const { chain_id } = await (await fetch('${BASE}/v1/chain/get_info')).json()
        const kit = new SessionKit({ appName: 'import-test', chains: [{ id: chain_id, url: '${BASE}' }], ui, walletPlugins: [new WalletPluginPqExtension({ relayer: '${BASE}/relay', classic })] }, { storage: { read: async () => null, write: async () => {}, remove: async () => {} } as any })
        const { session } = await kit.login()
        const r = await session.transact({ action: { account: 'eosio.token', name: 'transfer', authorization: [session.permissionLevel], data: { from: session.actor, to, quantity, memo: 'from a site' } } })
        return { who: String(session.permissionLevel), id: String(r.resolved?.transaction.id) }
      }`,
  },
})
const site = createServer((q, res) => {
  if (q.url === '/dapp.js') return res.writeHead(200, { 'content-type': 'text/javascript' }).end(readFileSync(join(tmp, 'dapp.js')))
  res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><meta charset="utf-8"><title>dapp</title><script src="/dapp.js"></script>')
})
await new Promise((ok) => site.listen(0, '127.0.0.1', ok))
const SITE = `http://127.0.0.1:${site.address().port}/`

const rpc = async (path, body) => (await fetch(`${BASE}/v1/chain/${path}`, { method: 'POST', body: JSON.stringify(body) })).json()
const balance = async (account) => Number((await rpc('get_currency_balance', { code: 'eosio.token', account, symbol: 'PQT' }))[0]?.split(' ')[0] ?? 0)
const letters = (n) => Array.from({ length: n }, () => 'abcdefghijklmnopqrstuvwxyz12345'[Math.floor(Math.random() * 31)]).join('')
const name = (tag) => `im${tag}${letters(10 - tag.length)}`
const newAccount = (...args) => execFileSync(NEWACCOUNT[0], [...NEWACCOUNT.slice(1), ...args], { encoding: 'utf8' })
/** Waits until the node lists all these accounts for the key: a new account counts from its block on. */
async function listed(publicKey, names) {
  for (let i = 0; i < 100; i++) {
    const { accounts = [] } = await rpc('get_accounts_by_authorizers', { accounts: [], keys: [publicKey] })
    if (names.every((x) => accounts.some((y) => y.account_name === x))) return
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error(`the node does not list ${names.join(', ')}`)
}
const randomHex = (n) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('hex')

async function launch() {
  const dir = mkdtempSync(join(tmpdir(), 'pqw-import-p-'))
  const ctx = await chromium.launchPersistentContext(dir, {
    channel: 'chromium', headless: !process.env.HEADED, acceptDownloads: true, args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  })
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'])
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker'))
  const pages = []
  ctx.on('page', (p) => pages.push(p))
  const popup = await ctx.newPage()
  await popup.goto(`chrome-extension://${new URL(sw.url()).host}/popup.html`)
  const answer = async (approve = true, password) => {
    let p
    for (let i = 0; i < 300 && !p; i++) {
      p = pages.find((x) => !x.seen && x.url().includes('/approve.html'))
      if (!p) await new Promise((r) => setTimeout(r, 100))
    }
    if (!p) throw new Error('no approval window appeared')
    p.seen = true
    await p.waitForFunction(() => document.getElementById('title')?.textContent !== 'Request' || document.getElementById('error')?.textContent)
    const view = { title: await p.textContent('#title'), body: await p.textContent('#body') }
    if (process.env.SHOT && view.title.includes('transaction')) await p.screenshot({ path: process.env.SHOT.replace(/\.png$/, '-approve.png'), fullPage: true })
    if (password) await p.fill('#pw', password)
    await p.click(approve ? '#btn-approve' : '#btn-reject')
    return view
  }
  return { dir, ctx, popup, answer }
}
const msg = (page, m) => page.evaluate((m) => new Promise((ok) => chrome.runtime.sendMessage(m, ok)), m)
const t = (p, id) => p.textContent(`#${id}`)
const settled = (p) => p.waitForFunction(() => document.getElementById('chain-account').textContent !== '…', null, { timeout: 30000 })
const shot = async (p, tag) => process.env.SHOT && p.screenshot({ path: process.env.SHOT.replace(/\.png$/, `-${tag}.png`), fullPage: true })
async function create(p) {
  await p.click('#btn-create')
  await p.check('#saved')
  await p.fill('#pw1', PW)
  await p.fill('#pw2', PW)
  await p.click('#btn-create-confirm')
  await p.waitForSelector('#view-main:not(.hidden)', { timeout: 60000 })
  await p.selectOption('#network', 'dev')
  await settled(p)
}
/** Imports through the popup; gives the error line, or '' when the account is shown. */
async function importKey(p, key, { type = '', label = '' } = {}) {
  await p.click('#btn-accounts')
  await p.click('#btn-import-open')
  await p.fill('#import-key', key)
  await p.selectOption('#import-type', type)
  await p.fill('#import-name', label)
  await p.click('#btn-import')
  await p.waitForFunction(() => document.getElementById('error').textContent || !document.getElementById('view-main').classList.contains('hidden'), null, { timeout: 60000 })
  const error = await t(p, 'error')
  if (error) {
    await p.click('#view-import [data-back]')
    return error
  }
  await settled(p)
  return ''
}
async function send(p, to, amount) {
  await p.click('#btn-send')
  await p.fill('#send-to', to)
  await p.fill('#send-amount', amount)
  await p.click('#btn-send-review')
  const how = await t(p, 'review-how')
  await p.click('#btn-send-confirm')
  await p.waitForFunction(() => /^Sent/.test(document.getElementById('send-result').textContent) || document.getElementById('error').textContent, null, { timeout: 30000 })
  const r = { how, result: await t(p, 'send-result'), error: await t(p, 'error') }
  await p.click('#view-send [data-back]')
  return r
}
async function exportKeys(p, password = PW) {
  await p.click('#btn-account-details')
  await p.fill('#export-pw', password)
  await p.click('#btn-export')
  await p.waitForFunction(() => document.getElementById('error').textContent || !document.getElementById('export-shown').classList.contains('hidden'), null, { timeout: 30000 })
  const error = await t(p, 'error')
  if (error) return { error }
  const values = await p.locator('#export-keys pre').allTextContents()
  await p.click('#btn-export-copy')
  await p.waitForFunction(() => document.getElementById('export-copied').textContent === 'copied')
  return { values, copied: await p.evaluate(() => navigator.clipboard.readText()) }
}
const back = (p) => p.click('#view-account [data-back]')

const A = await launch(), B = await launch()
const a = A.popup, b = B.popup
check('a wallet is needed first, and the page says so', (await t(a, 'view-new')).includes('create or restore a wallet first'))
await Promise.all([create(a), create(b)])

// ---------- 1. ordinary keys of every type ----------
const to = name('to')
const keys = {
  K1: core.parsePrivateKey(randomHex(32), 'K1').imported.key,
  R1: core.parsePrivateKey(randomHex(32), 'R1').imported.key,
  EM: core.parsePrivateKey(randomHex(32), 'EM').imported.key,
  ED: core.parsePrivateKey(randomHex(32), 'ED').imported.key,
}
newAccount(to, core.classicPublicKey(keys.K1).replace(/.*/, core.classicPublicKey(core.parsePrivateKey(randomHex(32), 'K1').imported.key)))
const account = {}
for (const type of ['K1', 'R1', 'EM', 'ED']) {
  account[type] = name(type.toLowerCase())
  newAccount(account[type], core.classicPublicKey(keys[type]))
  await listed(core.classicPublicKey(keys[type]), [account[type]])
  const other = core.classicOtherForm(keys[type])?.value ?? keys[type]
  const error = await importKey(a, other, { type: type === 'EM' ? 'EM' : '', label: `My ${type}` }) // as the other wallet exports it
  check(`${type}: imported, finds its account and its balance`, !error && (await t(a, 'account-name')) === `My ${type}` && (await t(a, 'chain-account')) === account[type] && (await t(a, 'balance-amount')) === '100.0000', error || `${await t(a, 'chain-account')} ${await t(a, 'balance-amount')}`)
  if (type === 'K1') {
    check('a key that is active and owner of one account: active is used, owner can be chosen', (await a.isVisible('#authority')) && (await a.inputValue('#authority')) === `${account.K1}@active` && (await a.locator('#authority option').allTextContents()).join() === `${account.K1}@active,${account.K1}@owner`)
    await shot(a, 'k1')
  }
  const before = await balance(to)
  const r = await send(a, to, '1.5')
  check(`${type}: Send signs a transaction the node accepts`, r.result.startsWith('Sent 1.5000 PQT') && r.how.includes('own key') && (await balance(to)) === before + 1.5 && (await balance(account[type])) === 98.5, r.error || r.result)
  const out = await exportKeys(a)
  check(`${type}: exports the same key; Copy gives one key`, out.values?.[0] === keys[type] && out.copied === keys[type] && (type === 'R1' || out.values[1] === other), out.error)
  check(`${type}: no hybrid, no key type change, not in the phrase`, (await a.isHidden('#hybrid-card')) && (await a.isHidden('#keytype-card')) && (await t(a, 'key-origin')).startsWith('Imported'))
  if (type === 'K1') await shot(a, 'export')
  await back(a)
  check(`${type}: the key is off the page after leaving`, !(await a.content()).includes(keys[type]) && (await a.locator('#export-keys pre').count()) === 0)
}
check('the same key a second time is refused by name', (await importKey(a, keys.K1)).includes('already in the wallet: My K1'))
check('a key with a typing error, bare hex without a type, a public key: refused', (await importKey(a, keys.K1.slice(0, -2) + 'zz')) !== '' && (await importKey(a, randomHex(32))).includes('choose the key type') && (await importKey(a, core.classicPublicKey(keys.K1))).includes('public key'))
check('export needs the right password', (await exportKeys(a, 'wrong-password')).error === 'Wrong password')
await back(a)

// a key that controls two accounts: the user chooses
const twoKey = core.parsePrivateKey(randomHex(32), 'K1').imported.key, two = [name('2a'), name('2b')].sort()
for (const x of two) newAccount(x, core.classicPublicKey(twoKey))
await listed(core.classicPublicKey(twoKey), two)
await importKey(a, twoKey, { label: 'Two' })
const options = await a.locator('#authority option').allTextContents()
check('a key with two accounts: shows both, uses none until one is chosen', options.slice(1).join() === [...two.map((x) => `${x}@active`), ...two.map((x) => `${x}@owner`)].join() && (await t(a, 'chain-account')) === 'choose one' && (await a.isHidden('#actions')), options.join(' '))
await shot(a, 'choose')
await a.selectOption('#authority', `${two[1]}@active`)
await a.waitForFunction((x) => document.getElementById('chain-account').textContent === x, two[1], { timeout: 30000 }).catch(() => undefined)
await a.reload()
await a.waitForSelector('#view-main:not(.hidden)')
await settled(a)
check('the chosen account stays chosen', (await t(a, 'chain-account')) === two[1])
// a stranger makes an account with the user's public key, with a name that sorts first
const strangerName = `a${letters(11)}`
newAccount(strangerName, core.classicPublicKey(twoKey), core.classicPublicKey(core.parsePrivateKey(randomHex(32), 'K1').imported.key))
await listed(core.classicPublicKey(twoKey), [strangerName])
await a.click('#btn-refresh')
await settled(a)
check('a stranger’s account with the same key does not take its place', (await t(a, 'chain-account')) === two[1] && (await a.locator('#authority option').allTextContents())[0] === `${strangerName}@active`)
const r2 = await send(a, to, '2')
check('and it is the one that sends', r2.result.startsWith('Sent') && (await balance(two[1])) === 98 && (await balance(two[0])) === 100, r2.error)

// a node that cannot look up accounts by key (Rust nodes answer 404)
let lookup = true
await A.ctx.route(`${BASE}/v1/chain/get_accounts_by_authorizers`, (route) =>
  lookup ? route.continue() : route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ code: 404, message: 'Not Found', error: { code: 3200006, name: 'invalid_http_request', what: 'invalid http request', details: [{ message: 'unknown API route' }] } }) }))
lookup = false
const nlKey = core.parsePrivateKey(randomHex(32), 'K1').imported.key, nl = name('nl')
newAccount(nl, core.classicPublicKey(nlKey))
await importKey(a, nlKey, { label: 'By name' })
check('a node without key lookup: asks for the account name', (await t(a, 'chain-account')) === 'not known yet' && (await a.isVisible('#classic-account')) && (await t(a, 'no-classic-note')).includes('cannot look up accounts by their key'), await t(a, 'no-classic-note'))
await shot(a, 'nolookup')
const useName = async (x) => {
  await a.fill('#classic-account', x)
  await a.click('#btn-classic-account')
  await a.waitForFunction(() => document.getElementById('error').textContent || !['…', 'not known yet'].includes(document.getElementById('chain-account').textContent), null, { timeout: 30000 })
  return t(a, 'error')
}
check('somebody else’s account and a missing one are refused', (await useName(to)).includes('cannot act for') && (await useName('nosuchacc111')).includes('There is no account'))
check('its own account is taken', (await useName(nl)) === '' && (await t(a, 'chain-account')) === nl)
const r3 = await send(a, to, '3')
check('and sends without key lookup', r3.result.startsWith('Sent') && (await balance(nl)) === 97, r3.error)
lookup = true

// ---------- 2. post-quantum keys: from wallet A to wallet B ----------
await a.click('#btn-accounts')
await a.click('#account-list-none button.pick, #accounts-none summary')
await a.click('#account-list-none button.pick:has-text("Account 1")')
await settled(a)
await a.click('#btn-faucet')
await a.waitForFunction(() => /^pq/.test(document.getElementById('chain-account').textContent), null, { timeout: 30000 })
const pqAccount = await t(a, 'chain-account')
await a.waitForSelector('#actions:not(.hidden)')
const turnHybrid = async (p, want) => {
  await p.click('#btn-account-details')
  await p.waitForSelector('#btn-hybrid:not([disabled])')
  await p.click('#btn-hybrid')
  await p.waitForFunction((w) => document.getElementById('hybrid-status').textContent.startsWith(w) || document.getElementById('error').textContent, want, { timeout: 30000 })
  const e = await t(p, 'error')
  await back(p)
  return e
}
await turnHybrid(a, 'on')
const out = await exportKeys(a)
await back(a)
check('a post-quantum account exports two lines: its key and its K1 key', out.values?.length === 2 && out.copied === out.values.join('\n') && out.values[0].startsWith('pqkey:ml-dsa-65:') && out.values[1].startsWith('PVT_K1_'))
// only the first line: the account needs K1 as well, and the wallet says what is missing
check('B takes the post-quantum key', (await importKey(b, out.values[0], { label: 'Half' })) === '' && (await t(b, 'chain-account')) === pqAccount, await t(b, 'chain-account'))
const half = await send(b, to, '1')
check('without its K1 key a hybrid account cannot send, and the reason is given', half.result === '' && half.error.includes('import the account again, with both of its keys'), half.error)
const remove = async (p) => {
  await p.click('#btn-account-details')
  const note = await t(p, 'remove-note')
  await p.click('#btn-remove-account')
  const ask = await t(p, 'btn-remove-account')
  await p.click('#btn-remove-account')
  await p.waitForSelector('#view-main:not(.hidden)')
  return note + ask
}
const removed = await remove(b)
check('removing an imported account warns that its key is deleted', removed.includes('do not bring it back') && removed.includes('Delete the key of Half'))
check('B takes both lines as one account', (await importKey(b, out.copied, { label: 'From A' })) === '' && (await t(b, 'chain-account')) === pqAccount)
const before = await balance(to)
const r4 = await send(b, to, '4')
check('and sends through pqauth with both keys', r4.result.startsWith('Sent 4.0000') && r4.how.includes('post-quantum') && (await balance(to)) === before + 4, r4.error)
const again = await exportKeys(b)
await b.click('#btn-account-details').catch(() => undefined)
check('B exports the same two lines; the key type stays', again.copied === out.copied && (await b.isHidden('#keytype-card')) && (await b.isVisible('#hybrid-card')))
await back(b)
check('the hybrid can be switched off in B', (await turnHybrid(b, 'off')) === '')

// every other post-quantum type, as a seed file of the command-line tools
for (const [type, scheme, size] of [['44', 1, 32], ['512', 4, 48], ['1024', 5, 48]]) {
  const seed = randomHex(size)
  const pub = Buffer.from(core.keysFromMaterial(Buffer.from(seed, 'hex'), Number(type)).publicKey).toString('hex')
  const { account: acc } = await (await fetch(`${BASE}/faucet/enroll`, { method: 'POST', body: JSON.stringify({ scheme, pubkey: pub }) })).json()
  const e = await importKey(b, JSON.stringify({ seed }), { type })
  const was = await balance(to)
  const r = e ? { error: e, result: '' } : await send(b, to, '1')
  check(`${core.keyName(Number(type))}: a seed file imports and sends`, r.result.startsWith('Sent') && (await t(b, 'chain-account')) === acc && (await balance(to)) === was + 1, r.error)
}

// ---------- 3. sites ----------
const dapp = await A.ctx.newPage()
await dapp.goto(SITE)
const run = (classic, quantity) => dapp.evaluate(([c, x, q]) => window.dapp(c, x, q).then((r) => r, (e) => ({ error: String(e.message) })), [classic, to, quantity])
const provide = (method, params) => dapp.evaluate(async ([rdns, method, params]) => {
  const provider = await new Promise((resolve) => {
    window.addEventListener('eip6963:announceProvider', (e) => e.detail?.info?.rdns === rdns && resolve(e.detail.provider))
    window.dispatchEvent(new Event('eip6963:requestProvider'))
  })
  return provider.request({ method, params }).then((result) => ({ result }), (e) => ({ error: e.message }))
}, [RDNS, method, params])
const pick = async (label) => {
  const s = (await msg(a, { kind: 'state' })).result
  await msg(a, { kind: 'selectAccount', index: s.accounts.find((x) => x.name === label).index })
}
await pick('My K1')
const oldSite = await run(false, '1.0000 PQT')
check('a site made for post-quantum accounts only gets a clear refusal for a K1 account', oldSite.error?.includes('takes only accounts with a post-quantum key'), oldSite.error)
check('and learns nothing about it', JSON.stringify(await provide('pq_accounts')) === '{"result":[]}')
for (const type of ['K1', 'R1']) {
  await pick(`My ${type}`)
  const job = run(true, '1.0000 PQT')
  const connect = await A.answer(), sign = await A.answer()
  const r = await job
  check(`${type}: logs in to a site with WharfKit and signs there`, r.who === `${account[type]}@active` && (await balance(account[type])) === 97.5, r.error ?? `${r.who} ${r.id?.slice(0, 8)}`)
  check(`${type}: the windows name the account and show the decoded transfer`, connect.body.includes(`My ${type}`) && sign.title === 'Sign this transaction?' && sign.body.includes('eosio.token :: transfer') && sign.body.includes(`as ${account[type]}@active`) && sign.body.includes('1.0000 PQT') && sign.body.includes(`Signed by My ${type}`))
}
// another permission of the same account: the site and the wallet's own transfers use it
{
  await pick('My K1')
  const use = async (permission) => {
    await a.reload()
    await a.waitForSelector('#view-main:not(.hidden)')
    await settled(a)
    await a.selectOption('#authority', `${account.K1}@${permission}`)
    await a.waitForFunction(() => document.getElementById('chain-account').textContent !== '…')
    for (let i = 0; i < 50 && (await msg(a, { kind: 'chainAccount', network: 'dev' })).result?.permission !== permission; i++) await new Promise((r) => setTimeout(r, 100))
  }
  await use('owner')
  const job = run(true, '1.0000 PQT'), sign = await A.answer(), r = await job
  check('with owner chosen, a site gets a session as @owner and the node takes it', r.who === `${account.K1}@owner` && sign.body.includes(`as ${account.K1}@owner`) && (await balance(account.K1)) === 96.5, r.error ?? r.who)
  await settled(a)
  const s = await send(a, to, '1')
  check('and so does Send', s.result.startsWith('Sent') && (await balance(account.K1)) === 95.5, s.error)
  await use('active')
  check('and back to active', (await t(a, 'chain-account')) === account.K1 && (await a.inputValue('#authority')) === `${account.K1}@active`)
  await pick('My R1')
}
const no = run(true, '1.0000 PQT')
await A.answer(false)
check('rejected in the window: nothing is signed', (await no).error?.includes('Rejected') && (await balance(account.R1)) === 97.5)
await pick('My ED')
const edSite = run(true, '1.0000 PQT')
await A.answer()
const edr = await edSite
check('an ED account on a WharfKit site: says that apps cannot use it yet', edr.error?.includes('Web apps cannot use a key of type ED'), edr.error)
const { chain_id } = await rpc('get_info', {})
// what the window cannot show is not signed
{
  const { Transaction, Action, Serializer, APIClient, Name, Asset } = await import('@wharfkit/antelope')
  const api = new APIClient({ url: BASE })
  const info = await api.v1.chain.get_info(), { abi } = await api.v1.chain.get_abi('eosio.token')
  const transfer = Action.from({ account: 'eosio.token', name: 'transfer', authorization: [{ actor: account.K1, permission: 'active' }], data: { from: account.K1, to, quantity: '1.0000 PQT', memo: '' } }, abi)
  const ask = (tx) => provide('antelope_signTransaction', [{ chainId: String(info.chain_id), transaction: Serializer.encode({ object: Transaction.from({ ...info.getTransactionHeader(60), actions: [transfer], ...tx }) }).hexString, publicKey: core.classicPublicKey(keys.K1) }])
  check('a delayed transaction and one with extensions are refused', (await ask({ delay_sec: 3888000 })).error?.includes('delayed') && (await ask({ transaction_extensions: [{ type: 1, data: '00' }] })).error?.includes('extensions'))
  const job = ask({ actions: [Action.from({ ...JSON.parse(JSON.stringify(transfer)), data: transfer.data.hexString + 'deadbeef' })] })
  const view = await A.answer(false)
  await job
  check('extra bytes in an action are shown with a warning', view.body.includes('The data holds more than') && view.body.includes('deadbeef') && view.body.includes('1.0000 PQT'))
}
const list = (await provide('antelope_accounts', [{ chainId: chain_id }])).result
check('a site sees keys and chain accounts, not names, numbers or that a key was imported', list.length === 3 && list.every((x) => x.type === 'classic' && x.authority?.permission === 'active' && !('name' in x) && !('index' in x) && !('imported' in x)) && !JSON.stringify(list).includes('PVT_'), list.map((x) => x.authority?.account).join())
const twoPub = core.classicPublicKey(twoKey)
check('a key the site is not connected to, broken bytes and another chain are refused without a window',
  (await provide('antelope_signTransaction', [{ chainId: chain_id, transaction: '00'.repeat(20), publicKey: twoPub }])).error && (await provide('antelope_signTransaction', [{ chainId: chain_id, transaction: 'abcd', publicKey: twoPub }])).error === 'This is not a packed transaction' &&
  (await provide('antelope_signTransaction', [{ chainId: 'ab'.repeat(32), transaction: 'abcd', publicKey: twoPub }])).error?.includes('does not know that chain'))
const inside = await provide('exportAccount', [{ index: 1000, password: PW }])
check('a site cannot ask for an export', inside.error?.includes('Unknown method'), inside.error)

// ---------- 4. a backup of the whole wallet ----------
await a.reload()
await a.waitForSelector('#view-main:not(.hidden)')
await settled(a)
await a.click('#btn-settings')
check('the phrase card names the accounts the words do not restore', (await t(a, 'phrase-imported')).includes('My K1, My R1, My EM, My ED, Two, By name'), await t(a, 'phrase-imported'))
await a.fill('#backup-make-pw', 'wrong-password')
await a.click('#btn-backup')
await a.waitForFunction(() => document.getElementById('error').textContent)
check('a backup needs the right password', (await t(a, 'error')) === 'Wrong password' && (await a.isHidden('#backup-shown')))
await a.fill('#backup-make-pw', PW)
await a.click('#btn-backup')
await a.waitForSelector('#backup-shown:not(.hidden)')
await shot(a, 'settings')
const [download] = await Promise.all([a.waitForEvent('download'), a.click('#btn-backup-save')])
const file = join(tmp, download.suggestedFilename())
await download.saveAs(file)
const backup = readFileSync(file, 'utf8')
check('the file is the text shown, and holds no key in the clear', backup === (await a.inputValue('#backup-out')) && !backup.includes('PVT_') && !Object.values(keys).some((k) => backup.includes(k.slice(8))), download.suggestedFilename())
const was = (await msg(a, { kind: 'state' })).result
const C = await launch(), c = C.popup
await c.click('#btn-restore-backup')
writeFileSync(join(tmp, 'other.json'), '{"a":1}')
await c.setInputFiles('#backup-file', join(tmp, 'other.json'))
await c.waitForFunction(() => document.getElementById('backup-text').value === '{"a":1}')
await c.fill('#backup-pw', PW)
await c.click('#btn-backup-confirm')
await c.waitForFunction(() => document.getElementById('error').textContent)
check('another file is refused', (await t(c, 'error')).includes('not a backup of this wallet'))
await c.setInputFiles('#backup-file', file)
await c.waitForFunction((n) => document.getElementById('backup-text').value.length === n, backup.length)
await c.fill('#backup-pw', PW2)
await c.click('#btn-backup-confirm')
await c.waitForFunction(() => document.getElementById('error').textContent === 'Wrong password', null, { timeout: 30000 }).catch(() => undefined)
check('a wrong password is refused and leaves no wallet', (await t(c, 'error')) === 'Wrong password' && !(await msg(c, { kind: 'state' })).result.hasVault)
await c.fill('#backup-pw', PW)
await c.click('#btn-backup-confirm')
await c.waitForSelector('#view-main:not(.hidden)', { timeout: 60000 })
const now = (await msg(c, { kind: 'state' })).result
check('the backup brings every account back, with names, keys and the chosen chain account', JSON.stringify(now.accounts) === JSON.stringify(was.accounts) && now.accounts.length === 7, now.accounts.map((x) => x.name).join(', '))
await msg(c, { kind: 'selectAccount', index: now.accounts.find((x) => x.name === 'Two').index })
await c.reload()
await c.waitForSelector('#view-main:not(.hidden)')
await c.selectOption('#network', 'dev')
await c.waitForFunction((x) => document.getElementById('chain-account').textContent === x, two[1], { timeout: 30000 }).catch(() => undefined)
const r5 = await send(c, to, '1')
check('and an imported account works there', r5.result.startsWith('Sent') && (await balance(two[1])) === 97, r5.error)

// ---------- 5. lists and locking ----------
// "Remove" clicked on one account and then on another: asks again
{
  const count = async () => (await msg(c, { kind: 'state' })).result.accounts.length
  const n = await count()
  await c.click('#btn-account-details')
  await c.click('#btn-remove-account')
  await c.click('#view-account [data-back]')
  await c.click('#btn-accounts')
  await c.click('#account-list li:has-text("My K1") button.small, #account-list-none li:has-text("My K1") button.small')
  await c.waitForFunction(() => document.getElementById('account-rename').value === 'My K1')
  await c.click('#btn-remove-account')
  check('one click on each of two accounts removes neither', (await count()) === n && (await t(c, 'btn-remove-account')).includes('Delete the key of My K1'))
  await c.click('#view-account [data-back]')
}
await c.click('#btn-accounts')
await c.click('#btn-find-accounts')
await c.waitForFunction(() => /added|Nothing|updated/.test(document.getElementById('find-result').textContent), null, { timeout: 60000 })
check('"Look for accounts" leaves imported accounts alone', JSON.stringify((await msg(c, { kind: 'state' })).result.accounts.map((x) => x.publicKey)) === JSON.stringify(now.accounts.map((x) => x.publicKey)), await t(c, 'find-result'))
const next = (await msg(c, { kind: 'addAccount' })).result
check('Add account still takes the next key of the phrase', next.index === 1 && next.imported === false)
await msg(c, { kind: 'lock' })
const locked = [await msg(c, { kind: 'exportAccount', index: 1000, password: PW }), await msg(c, { kind: 'importAccount', key: randomHex(32), type: 'K1' })]
check('locked: no import, no export', locked.every((x) => x.error === 'Locked'))

site.close()
for (const w of [A, B, C]) {
  await w.ctx.close()
  rmSync(w.dir, { recursive: true, force: true })
}
rmSync(tmp, { recursive: true, force: true })
console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
