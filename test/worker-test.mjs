// The background worker alone, in Node, with a made-up browser: what a real one does only by accident. Overlapping
// changes of the account list, a worker restarted in the middle, a lock during a lookup, Safari's second copy of the
// vault, a node whose answer gets lost. No chain needed: node test/worker-test.mjs
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runInThisContext } from 'node:vm'
import { build } from 'esbuild'

const ROOT = new URL('..', import.meta.url).pathname
const tmp = mkdtempSync(join(tmpdir(), 'pqw-worker-'))
const banner = { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" }
await build({ entryPoints: [join(ROOT, 'src/core/index.ts')], outfile: join(tmp, 'core.mjs'), bundle: true, platform: 'node', format: 'esm', banner, logLevel: 'warning' })
const core = await import(join(tmp, 'core.mjs'))
const worker = join(tmp, 'background.js')
await build({ entryPoints: [join(ROOT, 'src/extension/background.ts')], outfile: worker, bundle: true, platform: 'browser', format: 'iife', logLevel: 'warning' })
const code = readFileSync(worker, 'utf8')

let failed = 0
const check = (name, ok, extra = '') => {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}
const PW = 'test-password-1'
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const copyOf = (x) => (x === undefined ? undefined : JSON.parse(JSON.stringify(x)))
const key = () => core.parsePrivateKey(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('hex'), 'K1').imported.key

// ---------- the made-up browser ----------
function storage(delay = 0) {
  const data = {}
  return {
    data,
    async get(k) { await sleep(delay); const ks = [k].flat(); return Object.fromEntries(ks.filter((x) => x in data).map((x) => [x, copyOf(data[x])])) },
    async set(o) { await sleep(delay); Object.assign(data, copyOf(o)) },
    async remove(k) { await sleep(delay); for (const x of [k].flat()) delete data[x] },
  }
}
/** `native`: the Safari app's side, { vault, load: bool, save: bool } (does it answer), or nothing in other browsers. */
function browser({ native, delay = 1 } = {}) {
  const local = storage(delay), session = storage(delay)
  const b = { local, session, native, listener: undefined }
  const event = { addListener() {} }
  b.chrome = {
    storage: { local, session }, windows: { onRemoved: event, create: async () => ({ id: 1 }), remove: async () => {} }, tabs: { onRemoved: event, query: async () => [], sendMessage: async () => {} },
    runtime: {
      getURL: (p) => `chrome-extension://x/${p}`, onMessage: { addListener: (f) => (b.listener = f) },
      ...(native ? { sendNativeMessage: async (_app, m) => {
        await sleep(delay)
        if (m.cmd === 'load') return native.load ? { vault: copyOf(native.vault ?? null) } : { error: 'no answer' }
        if (m.cmd === 'save') { if (!native.save) return { error: 'no answer' }; native.vault = copyOf(m.vault); return { ok: true } }
        return { available: false, on: false }
      } } : {}),
    },
  }
  /** Starts the worker, also again: its memory is new, the storage is what it was. */
  b.start = () => { globalThis.chrome = b.chrome; runInThisContext(code) }
  b.ask = (m) => new Promise((ok, no) => b.listener(m, { url: 'chrome-extension://x/popup.html' }, (r) => (r.error ? no(new Error(r.error)) : ok(copyOf(r.result)))))
  b.vault = async () => core.accountsOf(await core.openVault(b.local.data.vault, PW))
  b.start()
  return b
}
// the nodes: by path; `slow` ms per answer
const nodes = { slow: 0, answer: {} }
globalThis.fetch = async (url, o) => {
  await sleep(nodes.slow)
  const path = new URL(url).pathname.replace(/^.*\/v1\/chain\//, '')
  const r = (nodes.answer[path] ?? (() => [200, path === 'get_table_rows' ? { rows: [], more: false, next_key: '' } : {}]))(JSON.parse(o?.body || '{}'), String(url))
  if (r === 'lost') throw new TypeError('network connection was lost')
  return new Response(JSON.stringify(r[1]), { status: r[0], headers: { 'content-type': 'application/json' } })
}
const none = () => [200, { accounts: [] }]
nodes.answer.get_accounts_by_authorizers = none
const words = core.newMnemonic()
const fresh = (b) => b.ask({ kind: 'create', mnemonic: words, password: PW, fresh: true })
const refused = (p) => p.then(() => '', (e) => e.message)

// ---------- 1. changes that overlap ----------
{
  const b = browser()
  await fresh(b)
  // the phrase's second key has an account on a network: the search finds one more, as many as are imported meanwhile
  const second = Buffer.from(core.accountKeys(core.seedFromMnemonic(words), 1, 65).publicKey).toString('hex')
  const { createHash } = await import('node:crypto')
  const hash = createHash('sha256').update(Buffer.from(second, 'hex')).digest('hex')
  nodes.answer.get_table_rows = (q) => [200, { rows: String(q.lower_bound) === hash ? [{ account: 'secondacc111', scheme: 3, pubkey: second, nonce: 0 }] : [], more: false, next_key: '' }]
  nodes.slow = 60
  const k = key()
  const search = b.ask({ kind: 'findAccounts' })
  await sleep(20)
  await b.ask({ kind: 'importAccount', key: k })
  const found = await search
  const v = await b.vault()
  check('a key imported while the wallet looks for accounts stays, and the found account is added', found.added === 1 && v.some((a) => a.imported?.key === k) && v.some((a) => a.index === 1), v.map((a) => a.index).join())
  nodes.slow = 0
  nodes.answer.get_table_rows = undefined
  const ks = [key(), key(), key()]
  await Promise.all([...ks.map((x) => b.ask({ kind: 'importAccount', key: x })), b.ask({ kind: 'selectAccount', index: 0 }), b.ask({ kind: 'renameAccount', index: 0, name: 'Main' })])
  const w = await b.vault()
  check('three imports, a selection and a rename at once: everything is in the vault', ks.every((x) => w.some((a) => a.imported?.key === x)) && w[0].name === 'Main' && new Set(w.map((a) => a.index)).size === w.length, w.map((a) => `${a.index} ${a.name}`).join(', '))
  // a restarted worker, woken by two messages at once
  b.start()
  const late = key()
  await Promise.all([b.ask({ kind: 'state' }), b.ask({ kind: 'importAccount', key: late }), b.ask({ kind: 'state' })])
  await b.ask({ kind: 'renameAccount', index: 0, name: 'Main 2' })
  check('a restarted worker loses nothing either', (await b.vault()).some((a) => a.imported?.key === late) && (await b.ask({ kind: 'state' })).accounts.length === w.length + 1)
  // numbers are not used again
  const last = Math.max(...(await b.vault()).map((a) => a.index))
  await b.ask({ kind: 'removeAccount', index: last })
  const { account } = await b.ask({ kind: 'importAccount', key: key() })
  check('the number of a removed account is not given again', account.index === last + 1, `${last} -> ${account.index}`)
}

// ---------- 2. a lock is final ----------
{
  const b = browser()
  await fresh(b)
  await b.ask({ kind: 'importAccount', key: key() })
  nodes.slow = 80
  const lookups = [b.ask({ kind: 'chainAccounts', network: 'dev' }), b.ask({ kind: 'chainAccount', network: 'dev' })].map(refused)
  const adding = refused(b.ask({ kind: 'addAccount' }))
  await sleep(20)
  await b.ask({ kind: 'lock' })
  await Promise.all(lookups)
  const e = await adding
  nodes.slow = 0
  check('work that was running when the wallet was locked does not unlock it', !(await b.ask({ kind: 'state' })).unlocked && !b.session.data.unlocked && e === 'Locked', e)
  b.start()
  check('nor after the worker restarts', !(await b.ask({ kind: 'state' })).unlocked)
}

// ---------- 3. Safari: two copies of the vault ----------
{
  const native = { vault: null, load: true, save: true }
  const b = browser({ native })
  await fresh(b)
  native.save = false
  const k = key()
  await b.ask({ kind: 'importAccount', key: k })
  check('the app did not save its copy: the popup is told', (await b.ask({ kind: 'state' })).copyProblem?.includes('did not save its copy'))
  native.save = true
  b.start()
  check('when the app answers again it gets the newer vault', !(await b.ask({ kind: 'state' })).copyProblem && native.vault.ct === b.local.data.vault.ct)
  // Safari clears the browser's storage at a restart
  const wipe = () => { for (const s of [b.local, b.session]) for (const x of Object.keys(s.data)) delete s.data[x] }
  const older = copyOf(b.local.data.vault)
  await b.ask({ kind: 'unlock', password: PW })
  const k2 = key()
  await b.ask({ kind: 'importAccount', key: k2 })
  wipe()
  b.start()
  await b.ask({ kind: 'unlock', password: PW })
  check('after Safari cleared its storage the app’s copy brings every imported key back', (await b.vault()).filter((a) => [k, k2].includes(a.imported?.key)).length === 2)
  // an older copy in the browser never replaces a newer one in the app
  b.local.data.vault = older
  delete b.session.data.unlocked
  b.start()
  await b.ask({ kind: 'unlock', password: PW })
  check('the newer copy counts, whichever side has it', (await b.vault()).some((a) => a.imported?.key === k2))
  // the app does not answer and the browser has nothing: no new wallet over a vault that may be there
  wipe()
  native.load = false
  b.start()
  const state = await b.ask({ kind: 'state' })
  const create = await refused(fresh(b)), restore = await refused(b.ask({ kind: 'restoreBackup', backup: core.backupText(older), password: PW }))
  check('no answer from the app: the wallet says so, and makes no new wallet over the old one', !state.hasVault && [state.copyProblem, create, restore].every((x) => x?.includes('does not answer')) && !!native.vault)
  native.load = true
  check('and finds the wallet when the app answers', (await b.ask({ kind: 'state' })).hasVault)
}

// ---------- 4. which account an ordinary key uses ----------
{
  const b = browser()
  await fresh(b)
  const k = key(), pub = core.classicPublicKey(k)
  const auth = (account_name, permission_name = 'active') => ({ account_name, permission_name, authorizing_key: pub, weight: 1, threshold: 1 })
  const perms = (name) => [200, { account_name: name, permissions: [{ perm_name: 'active', parent: 'owner', required_auth: { threshold: 1, keys: [{ key: pub, weight: 1 }], accounts: [], waits: [] } }] }]
  let list = [auth('victim111111')]
  nodes.answer.get_accounts_by_authorizers = () => [200, { accounts: list }]
  nodes.answer.get_account = (q) => perms(q.account_name)
  nodes.answer.get_currency_balance = () => [200, ['5.0000 PQT']]
  const { index } = (await b.ask({ kind: 'importAccount', key: k })).account
  const shown = () => b.ask({ kind: 'chainAccount', network: 'dev', index })
  check('the only account of a key is taken', (await shown()).account === 'victim111111')
  list = [auth('attacker1111'), auth('victim111111')]
  check('a stranger’s account with the same key changes nothing', (await shown()).account === 'victim111111' && (await shown()).authorities.length === 2)
  list = [auth('attacker1111')]
  check('not even when the node leaves the real one out', (await shown()).account === 'victim111111')
  nodes.answer.get_account = (q) => (q.account_name === 'victim111111' ? [200, { account_name: q.account_name, permissions: [] }] : perms(q.account_name))
  const gone = await shown()
  check('an account that no longer takes the key: the wallet asks, it does not switch', gone.account === null && gone.lost?.account === 'victim111111', JSON.stringify(gone.lost))
  list = [auth('attacker1111'), auth('victim111111')]
  const k2 = (await b.ask({ kind: 'importAccount', key: key() })).account.index
  const two = await b.ask({ kind: 'chainAccount', network: 'dev', index: k2 })
  check('a new key in several accounts: none is taken until the user chooses', two.account === null && two.authorities.length === 2)
  // what was reviewed is what is sent
  nodes.answer.get_account = (q) => perms(q.account_name)
  const send = (x) => refused(b.ask({ kind: 'send', network: 'dev', index, from: 'victim111111', permission: 'active', to: 'bob', quantity: '1.0000 PQT', memo: '', ...x }))
  check('a transfer from another account than the reviewed one is refused', (await send({ from: 'attacker1111' })).includes('check it again') && (await send({ permission: 'owner' })).includes('check it again') && (await send({ index: k2 })).includes('not chosen'))
  // an answer that never comes is not a refusal
  const id = 'bdac3848f293a9e8d278d1a85abcf65320cd4910ef893c33703add1dbf00ff18'
  nodes.answer.get_info = () => [200, { server_version: 'x', chain_id: id, head_block_num: 9, last_irreversible_block_num: 8, last_irreversible_block_id: '00000008'.padEnd(64, 'a'), head_block_id: '00000009'.padEnd(64, 'a'), head_block_time: '2026-12-20T12:00:00.000', head_block_producer: 'eosio', virtual_block_cpu_limit: 1, virtual_block_net_limit: 1, block_cpu_limit: 1, block_net_limit: 1 }]
  nodes.answer.get_abi = (q) => [200, { account_name: q.account_name, abi: { version: 'eosio::abi/1.1', types: [], structs: [{ name: 'transfer', base: '', fields: [{ name: 'from', type: 'name' }, { name: 'to', type: 'name' }, { name: 'quantity', type: 'asset' }, { name: 'memo', type: 'string' }] }], actions: [{ name: 'transfer', type: 'transfer', ricardian_contract: '' }], tables: [], ricardian_clauses: [], error_messages: [], abi_extensions: [] } }]
  nodes.answer.push_transaction = () => 'lost'
  const lost = await send({})
  nodes.answer.push_transaction = () => [500, { code: 500, message: 'Internal Service Error', error: { code: 3050003, name: 'eosio_assert_message_exception', what: 'eosio_assert_message assertion failure', details: [{ message: 'assertion failure with message: overdrawn balance', file: '', line_number: 0, method: '' }] } }]
  const no = await send({})
  check('a lost answer: "may have gone through", with the transaction; a refusal: the node’s reason', /may have gone through.*Transaction [0-9a-f]{64}/.test(lost) && no.includes('refused the transaction') && no.includes('overdrawn balance'), no)
  // EM keys where the node cannot look up keys, and on a chain without such keys
  const em = core.parsePrivateKey('ab'.repeat(32), 'EM').imported.key, emPub = core.classicPublicKey(em)
  nodes.answer.get_accounts_by_authorizers = () => [403, { message: 'forbidden' }]
  nodes.answer.get_account = (q) => [200, { account_name: q.account_name, permissions: [{ perm_name: 'active', parent: 'owner', required_auth: { threshold: 1, keys: [{ key: emPub, weight: 1 }], accounts: [], waits: [] } }] }]
  const e = (await b.ask({ kind: 'importAccount', key: em })).account.index
  const ask = await b.ask({ kind: 'chainAccount', network: 'dev', index: e })
  await b.ask({ kind: 'setChainAccount', network: 'dev', index: e, account: 'myethacc1111' })
  check('an EM key on a node that refuses the lookup: the name the user enters is used', ask.noLookup && (await b.ask({ kind: 'chainAccount', network: 'dev', index: e })).account === 'myethacc1111')
  const scpdx = await b.ask({ kind: 'chainAccount', network: 'scpdx', index: e })
  check('on a chain without EM keys it simply has no account', scpdx.account === null && !scpdx.noLookup)
}

// ---------- 5. many large keys ----------
{
  const b = browser()
  await fresh(b)
  const seed = core.seedFromMnemonic(core.newMnemonic())
  for (let i = 0; i < 20; i++) await b.ask({ kind: 'importAccount', key: Buffer.from(core.accountKeys(seed, i, 65).secretKey).toString('hex') })
  check('twenty whole ML-DSA-65 secret keys fit in the vault', (await b.vault()).length === 21, `${b.local.data.vault.ct.length} characters`)
}

rmSync(tmp, { recursive: true, force: true })
console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
