// The relayer (dist/tools/relayer.mjs) against a small stand-in for nodeos: what it refuses before signing anything,
// invite codes, limits per caller, and the accounts it makes. No chain needed. NODE=/path/to/node tests another Node.
import { ABI, Serializer, Transaction } from '@wharfkit/antelope'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
// @ts-expect-error: Node modules, no types in this project
import { execFileSync, spawn } from 'node:child_process'
// @ts-expect-error
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
// @ts-expect-error
import http from 'node:http'
// @ts-expect-error
import { tmpdir } from 'node:os'
// @ts-expect-error
import { join } from 'node:path'
// @ts-expect-error
import { inflateSync } from 'node:zlib'

import { accountHybridKey, accountKeys, newMnemonic, payloadSigningText, schemeOfLevel, seedFromMnemonic, signHybrid, signText, type KeyLevel, type PqPayload } from '../src/core/index.js'

declare const process: { exit(code: number): never; env: Record<string, string | undefined>; execPath: string }
const NODE = process.env.NODE || process.execPath
const root = new URL('../../', import.meta.url).pathname // from test/dist
const RELAYER = join(root, 'dist/tools/relayer.mjs')
const INVITES = join(root, 'dist/tools/invites.mjs')

let failed = 0
const check = (name: string, ok: boolean, extra = '') => {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}

// ---------- the stand-in chain ----------
const CHAIN = 'ab'.repeat(32)
const CONTRACT = 'tvpqauth1111'
const st = (name: string, fields: [string, string][]) => ({ name, base: '', fields: fields.map(([n, type]) => ({ name: n, type })) })
const act = (name: string) => ({ name, type: name, ricardian_contract: '' })
const eosioAbi = {
  version: 'eosio::abi/1.1', types: [], tables: [],
  structs: [
    st('key_weight', [['key', 'public_key'], ['weight', 'uint16']]), st('permission_level', [['actor', 'name'], ['permission', 'name']]),
    st('permission_level_weight', [['permission', 'permission_level'], ['weight', 'uint16']]), st('wait_weight', [['wait_sec', 'uint32'], ['weight', 'uint16']]),
    st('authority', [['threshold', 'uint32'], ['keys', 'key_weight[]'], ['accounts', 'permission_level_weight[]'], ['waits', 'wait_weight[]']]),
    st('newaccount', [['creator', 'name'], ['name', 'name'], ['owner', 'authority'], ['active', 'authority']]),
    st('updateauth', [['account', 'name'], ['permission', 'name'], ['parent', 'name'], ['auth', 'authority']]),
    st('linkauth', [['account', 'name'], ['code', 'name'], ['type', 'name'], ['requirement', 'name']]),
    st('buyrambytes', [['payer', 'name'], ['receiver', 'name'], ['bytes', 'uint32']]),
    st('delegatebw', [['from', 'name'], ['receiver', 'name'], ['stake_net_quantity', 'asset'], ['stake_cpu_quantity', 'asset'], ['transfer', 'bool']]),
    st('undelegatebw', [['from', 'name'], ['receiver', 'name'], ['unstake_net_quantity', 'asset'], ['unstake_cpu_quantity', 'asset']]),
    st('refund', [['owner', 'name']]),
  ],
  actions: ['newaccount', 'updateauth', 'linkauth', 'buyrambytes', 'delegatebw', 'undelegatebw', 'refund'].map(act),
}
const tokenAbi = { version: 'eosio::abi/1.1', types: [], tables: [], structs: [st('transfer', [['from', 'name'], ['to', 'name'], ['quantity', 'asset'], ['memo', 'string']])], actions: [act('transfer')] }
const ABIS: Record<string, unknown> = { eosio: eosioAbi, 'eosio.token': tokenAbi, [CONTRACT]: JSON.parse(readFileSync(join(root, 'contracts/pqauth/pqauth.abi'), 'utf8')) }

interface Pushed { account: string; name: string; auth: string; data: any }
const pushed: Pushed[][] = []
const accounts = new Set(['relayer11111', 'takenname111'])
const keys: { account: string; scheme: number; pubkey: string; nonce: number; keyhash?: string }[] = []
const hybrids: { account: string; key: string }[] = []
let failPush = ''
/** Trial runs (compute_transaction) that fail from now on: how many, and why */
let failRuns = 0
let runs = 0
/** The next pushes that are carried out but never answered; setup transactions that are refused */
let dropAnswers = 0
let failSetups = 0
const now = () => new Date().toISOString().slice(0, 23)
const limit = { used: 0, available: 1000000, max: 1000000 }
function answer(path: string, b: any): unknown {
  switch (path) {
    case 'get_info':
      return { server_version: 'x', chain_id: CHAIN, head_block_num: 100, last_irreversible_block_num: 98, last_irreversible_block_id: '00'.repeat(32), head_block_id: '00000064' + '11'.repeat(28), head_block_time: now(), head_block_producer: 'eosio', virtual_block_cpu_limit: 1, virtual_block_net_limit: 1, block_cpu_limit: 1, block_net_limit: 1 }
    case 'get_abi':
      return { account_name: b.account_name, abi: ABIS[b.account_name] }
    case 'get_account':
      if (!accounts.has(b.account_name)) throw new Error('unknown key')
      return { account_name: b.account_name, head_block_num: 100, head_block_time: now(), privileged: false, last_code_update: now(), created: now(), core_liquid_balance: '50.0000 SYS', ram_quota: 1, net_weight: 1, cpu_weight: 1, net_limit: limit, cpu_limit: limit, ram_usage: 1, permissions: [], total_resources: null, self_delegated_bandwidth: null, refund_request: null, voter_info: null, rex_info: null }
    case 'get_table_rows': {
      const rows =
        b.table === 'keys' && b.index_position ? keys.filter((k) => bytesToHex(sha256(hexToBytes(k.pubkey))) === b.lower_bound)
        : b.table === 'keys' ? keys.filter((k) => k.account === b.lower_bound)
        : b.table === 'hybrid' ? hybrids.filter((k) => k.account === b.lower_bound)
        : b.table === 'rammarket' ? [{ supply: '1.0000 RAMCORE', base: { balance: '68719476736 RAM', weight: '0.5' }, quote: { balance: '1000000.0000 SYS', weight: '0.5' } }]
        : []
      return { rows, more: false, next_key: '' }
    }
    case 'compute_transaction':
      runs++
      return { transaction_id: '00'.repeat(32), processed: { id: '00'.repeat(32), block_num: 101, block_time: now(), receipt: null, elapsed: 1, net_usage: 1, scheduled: false, action_traces: [], account_ram_delta: null, except: failRuns-- > 0 ? { code: 3050003, name: 'eosio_assert_message_exception', message: 'eosio_assert_message assertion failure', stack: [{ context: {}, format: 'assertion failure with message: ${s}', data: { s: 'overdrawn balance' } }] } : null } }
    case 'push_transaction': {
      if (failPush) throw new Error(failPush)
      const raw = hexToBytes(b.packed_trx)
      const tx = Serializer.decode({ data: b.compression ? new Uint8Array(inflateSync(raw)) : raw, type: Transaction })
      const actions = tx.actions.map((a) => ({
        account: String(a.account), name: String(a.name), auth: a.authorization.map(String).join(),
        data: Serializer.objectify(a.decodeData(ABI.from(ABIS[String(a.account)] as never))),
      }))
      if (failSetups > 0 && actions.some((a) => a.name === 'regkey')) {
        failSetups--
        throw new Error('setup refused')
      }
      pushed.push(actions)
      for (const a of actions) {
        if (a.name === 'newaccount') accounts.add(a.data.name)
        if (a.name === 'regkey') keys.push({ account: a.data.account, scheme: a.data.scheme, pubkey: a.data.pubkey, nonce: 0 })
      }
      return { transaction_id: String(tx.id), processed: { id: String(tx.id), block_num: 101, block_time: now(), receipt: { status: 'executed', cpu_usage_us: 100, net_usage_words: 10 }, elapsed: 1, net_usage: 1, scheduled: false, action_traces: [], account_ram_delta: null } }
    }
  }
  throw new Error(`no ${path}`)
}
const chain = http.createServer(async (req: any, res: any) => {
  let body = ''
  for await (const c of req) body += c
  try {
    const path = req.url.split('/').pop()
    const out = answer(path, body ? JSON.parse(body) : {})
    if (path === 'push_transaction' && dropAnswers > 0) {
      dropAnswers--
      return req.socket.destroy()
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out))
  } catch (e) {
    const message = (e as Error).message
    res.writeHead(500, { 'content-type': 'application/json' }).end(JSON.stringify({ code: 500, message: 'Internal Service Error', error: { code: 1, name: 'x', what: message, details: [{ message, file: '', line_number: 0, method: '' }] } }))
  }
})
await new Promise<void>((ok) => chain.listen(0, '127.0.0.1', ok))

// ---------- the relayer ----------
const dir = mkdtempSync(join(tmpdir(), 'pqw-relayer-'))
const invites = join(dir, 'invites.json')
const relayerKey = accountHybridKey(seedFromMnemonic(newMnemonic()), 0)
writeFileSync(join(dir, 'key.txt'), `Private key: ${relayerKey}\nPublic key: ${relayerKey.toPublic()}\n`)
const tool = (...a: string[]) => String(execFileSync(NODE, [INVITES, invites, ...a]))
const children: any[] = []
async function start(env: Record<string, string>): Promise<string> {
  const port = await new Promise<number>((ok) => { const s = http.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => ok(p)) }) })
  const child = spawn(NODE, [RELAYER], { env: { PATH: process.env.PATH, API: `http://127.0.0.1:${chain.address().port}`, RELAYER: 'relayer11111', CONTRACT, KEYFILE: join(dir, 'key.txt'), PORT: String(port), ENROLL: '1', STAKE_CPU: '0.5000 SYS', STAKE_NET: '0.1000 SYS', GIFT: '0.1000 SYS', ...env } })
  children.push(child)
  let out = ''
  await new Promise<void>((ok, no) => {
    child.stdout.on('data', (d: unknown) => (out += d).includes('pqauth relayer on') && ok())
    child.stderr.on('data', (d: unknown) => (out += d))
    child.on('exit', () => no(new Error(`the relayer stopped: ${out}`)))
  })
  return `http://127.0.0.1:${port}`
}
async function post(base: string, path: string, body: unknown, headers: Record<string, string> = {}) {
  const r = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })
  return { status: r.status, ...((await r.json()) as { error?: string; transaction_id?: string; account?: string; packed_trx?: string }) }
}

const words = newMnemonic(), seed = seedFromMnemonic(words)
function user(account: string, index: number, level: KeyLevel, nonce: number) {
  const k = accountKeys(seed, index, level)
  accounts.add(account)
  keys.push({ account, scheme: schemeOfLevel(level), pubkey: bytesToHex(k.publicKey), nonce })
  return (over: Partial<PqPayload> = {}, hybrid?: number) => {
    const p: PqPayload = { chainId: CHAIN, contract: CONTRACT, account, nonce, expiration: new Date(Date.now() + 120000).toISOString().slice(0, 19), actions: [{ account: 'eosio.token', name: 'transfer', authorization: [{ actor: account, permission: 'pq' }], data: '00' }], ...over }
    const text = payloadSigningText(p, schemeOfLevel(level))
    return { account, nonce: p.nonce, expiration: p.expiration, actions: p.actions, sig: bytesToHex(signText(k, text)), ...(hybrid === undefined ? {} : { hybrid_sig: String(signHybrid(accountHybridKey(seed, hybrid), text)) }) }
  }
}

try {
  const code = tool('add', '1', 'ana').trim()
  tool('add', '1', 'spare')
  const base = await start({ INVITES: invites, TRUST_PROXY: '1', OWNER: 'eosio@active', LINKS: 'eosio.token::transfer' })
  const info = (await (await fetch(`${base}/info`)).json()) as Record<string, unknown>
  check('info says what the service does', info.chain_id === CHAIN && info.invite === true && info.owner === 'eosio@active', JSON.stringify(info))

  // payloads
  const ana = user('ana111111111', 0, 65, 4), fal = user('falcon111111', 1, 1024, 0), hyb = user('hybrid111111', 2, 65, 0)
  hybrids.push({ account: 'hybrid111111', key: String(accountHybridKey(seed, 2).toPublic()) })
  const ok = await post(base, '/exec', ana())
  check('a good ML-DSA-65 payload is sent as pqauth::exec', !!ok.transaction_id && pushed.length === 1 && pushed[0][0].name === 'exec' && pushed[0][0].auth === 'relayer11111@active' && pushed[0][0].data.account === 'ana111111111', ok.error)
  check('a good Falcon-1024 payload too', !!(await post(base, '/exec', fal())).transaction_id && pushed.length === 2)
  const n = pushed.length
  const good = ana()
  const refused: [string, unknown, string][] = [
    ['a changed action', { ...good, actions: [{ ...good.actions[0], data: '01' }] }, 'signature check failed'],
    ['another account’s signature', { ...good, sig: fal().sig }, 'signature check failed'],
    ['an old nonce, rightly signed', ana({ nonce: 3 }), 'wrong nonce'],
    ['an account without a key', { ...good, account: 'takenname111' }, 'no post-quantum key'],
    ['a signature made for another chain', ana({ chainId: 'cd'.repeat(32) }), 'signature check failed'],
    ['a payload without actions', { ...good, actions: [] }, '1 to 8 actions'],
    ['a hybrid account without the K1 signature', hyb(), 'classical (K1) signature'],
    ['a hybrid account with another K1 key', hyb({}, 0), 'K1 signature check failed'],
  ]
  for (const [what, body, why] of refused) {
    for (const path of ['/exec', '/cosign']) {
      const r = await post(base, path, body)
      check(`${path} refuses ${what}`, r.status === 400 && !!r.error?.includes(why) && !r.packed_trx, r.error)
    }
  }
  check('none of them reached the chain, not even for a trial run', pushed.length === n && runs === 2, `${runs} runs`)
  failRuns = 2
  const poor = await post(base, '/exec', good)
  check('a payload that is signed but fails on chain is not sent', !!poor.error?.includes('overdrawn balance') && pushed.length === n, poor.error)
  failRuns = 2
  check('nor handed back signed by /cosign', !(await post(base, '/cosign', good)).packed_trx)
  failRuns = 1
  check('a trial run that fails only once does not stop it', !!(await post(base, '/exec', good)).transaction_id && pushed.length === n + 1)
  failRuns = 0
  accounts.add('lmsuser11111')
  keys.push({ account: 'lmsuser11111', scheme: 6, pubkey: 'ab'.repeat(60), nonce: 0 })
  const lms = { ...good, account: 'lmsuser11111', nonce: 0, sig: 'cd' }
  check('a scheme the relayer cannot check (HSS / LMS) is left to the trial run: passes', !!(await post(base, '/exec', lms)).transaction_id)
  failRuns = 2
  check('... and is refused there', !!(await post(base, '/exec', lms)).error?.includes('overdrawn') && pushed.length === n + 2)
  failRuns = 0
  check('a hybrid account with both signatures is sent', !!(await post(base, '/exec', hyb({}, 2))).transaction_id)

  // accounts
  const key = (i: number) => ({ scheme: 3, pubkey: bytesToHex(accountKeys(seed, i, 65).publicKey) })
  const before = pushed.length
  const web = await post(base, '/enroll', { ...key(10), name: 'newuser11111', invite: code }, { origin: 'https://evil.example' })
  check('a web page cannot order an account, even with a code', web.status === 403)
  check('nor can a sandboxed frame (origin "null")', (await post(base, '/enroll', { ...key(10), name: 'newuser11111', invite: code }, { origin: 'null' })).status === 403)
  check('no code: refused', !!(await post(base, '/enroll', key(10))).error?.includes('an invite code is needed'))
  check('a made-up code: refused', !!(await post(base, '/enroll', { ...key(10), invite: 'aaaa-bbbb-cccc-dddd' })).error?.includes('not valid or was used'))
  check('a taken name does not use the code up', !!(await post(base, '/enroll', { ...key(10), name: 'takenname111', invite: code })).error?.includes('is taken') && tool('list').includes('1 left  ana'))
  failPush = 'the chain said no'
  const no = await post(base, '/enroll', { ...key(10), name: 'newuser11111', invite: code })
  check('nor does a failure of the first transaction', !!no.error?.includes('the chain said no') && tool('list').includes('1 left  ana'), no.error)
  failPush = ''
  check('nothing was sent so far', pushed.length === before)
  // the code as a person may type it
  const made = await post(base, '/enroll', { ...key(10), name: 'newuser11111', invite: ` ${code.toUpperCase().replace(/-/g, ' ')} ` }, { origin: 'chrome-extension://abcdefgh' })
  const all = pushed.slice(before).flat()
  const auth = (perm: string) => JSON.stringify(all.filter((a) => a.name === 'updateauth' && a.data.permission === perm).at(-1)?.data.auth.accounts.map((x: any) => `${x.permission.actor}@${x.permission.permission}`))
  check('the wallet with the code gets its account', made.account === 'newuser11111', made.error)
  check('owner goes to OWNER, active and pq to the contract, no key left', auth('owner') === '["eosio@active"]' && auth('active') === `["${CONTRACT}@eosio.code"]` && auth('pq') === `["${CONTRACT}@eosio.code"]` && all.filter((a) => a.name === 'updateauth').every((a) => a.data.auth.keys.length === 0))
  check('pq is linked to regkey and the LINKS', JSON.stringify(all.filter((a) => a.name === 'linkauth').map((a) => `${a.data.code}::${a.data.type}`)) === `["${CONTRACT}::regkey","eosio.token::transfer"]`)
  check('the code is used up', tool('list').includes('0 left  ana') && !!(await post(base, '/enroll', { ...key(11), invite: code })).error?.includes('was used already'))
  check('the file does not hold the code itself', !readFileSync(invites, 'utf8').includes(code.replace(/-/g, '')) && !readFileSync(invites, 'utf8').includes(code))
  // trouble on the way
  const two = tool('add', '1', 'bob').trim(), three = tool('add', '1', 'cy').trim()
  failSetups = 2
  const late = await post(base, '/enroll', { ...key(14), name: 'secondtry111', invite: two })
  check('a setup that fails twice is tried again, and the account is finished', late.account === 'secondtry111' && tool('list').includes('0 left  bob'), late.error)
  failSetups = 3
  const broken = await post(base, '/enroll', { ...key(15), name: 'neverdone111', invite: three })
  check('a setup that keeps failing gives the code back', !!broken.error?.includes('could not be finished') && tool('list').includes('1 left  cy'), broken.error)
  dropAnswers = 1
  const silent = await post(base, '/enroll', { ...key(16), name: 'noanswer1111', invite: three })
  check('no answer to the first transaction, but the account is there: finished, the code used once', silent.account === 'noanswer1111' && tool('list').includes('0 left  cy'), silent.error)
  check('drop removes the codes of a note', tool('drop', 'spare').includes('1 codes removed'))

  // limits per caller
  const lim = await start({ INVITES: invites, TRUST_PROXY: '1', RATE_EXEC: '3', RATE_ENROLL: '2' })
  const from = (ip: string) => ({ 'x-real-ip': ip })
  const codes = []
  for (let i = 0; i < 4; i++) codes.push((await post(lim, '/cosign', good, from('1.1.1.1'))).status)
  check('the fourth request in a minute from one address is refused', codes.join() === '200,200,200,429', codes.join())
  check('another address is not affected', (await post(lim, '/cosign', good, from('2.2.2.2'))).status === 200)
  const tries = []
  for (let i = 0; i < 3; i++) tries.push((await post(lim, '/enroll', { ...key(12), invite: 'guess' + i }, from('3.3.3.3'))).status)
  check('guessing codes is limited too', tries.join() === '400,400,429', tries.join())
  const direct = await start({ INVITES: invites, RATE_EXEC: '1' })
  await post(direct, '/cosign', good, from('1.1.1.1'))
  check('without TRUST_PROXY a caller cannot pretend another address', (await post(direct, '/cosign', good, from('9.9.9.9'))).status === 429)

  // the daily limit, also over a restart
  const madeFile = join(dir, 'made.json')
  const daily = { INVITES: invites, MADE: madeFile, ENROLL_MAX_PER_DAY: '2' }
  const c5 = tool('add', '5', 'daily').trim().split('\n')
  const d1 = await start(daily)
  const first = [await post(d1, '/enroll', { ...key(20), invite: c5[0] }), await post(d1, '/enroll', { ...key(21), invite: c5[1] }), await post(d1, '/enroll', { ...key(22), invite: c5[2] })]
  check('two accounts a day: the third is refused and keeps its code', !!first[0].account && !!first[1].account && !!first[2].error?.includes('2 accounts a day') && tool('list').split('\n').filter((l) => l.includes('1 left  daily')).length === 3, first[2].error)
  check('... but a wrong code is called wrong, also on a full day', !!(await post(d1, '/enroll', { ...key(22), invite: 'aaaa-bbbb-cccc-dddd' })).error?.includes('not valid or was used'))
  children.pop().kill()
  const d2 = await start(daily)
  check('a restart does not reset the limit', !!(await post(d2, '/enroll', { ...key(22), invite: c5[2] })).error?.includes('2 accounts a day'))
  children.pop().kill()
  writeFileSync(madeFile, JSON.stringify([Date.now() - 25 * 3600e3, Date.now() - 3600e3]))
  const d3 = await start(daily)
  check('an account made more than 24 hours ago no longer counts', !!(await post(d3, '/enroll', { ...key(22), invite: c5[2] })).account)

  check('a mistyped limit stops the start, instead of meaning no limit', await start({ RATE_EXEC: '30/m' }).then(() => false, (e) => (e as Error).message.includes('RATE_EXEC must be a whole number')))

  // as it runs today on gpuvm: no invites, no owner
  const plain = await start({})
  const p0 = pushed.length
  const free = await post(plain, '/enroll', { ...key(13), name: 'plainuser111' })
  const own = pushed.slice(p0).flat().filter((a) => a.name === 'updateauth' && a.data.permission === 'owner').at(-1)?.data.auth.accounts[0].permission
  check('without the new settings nothing changes: no code, owner to the contract', free.account === 'plainuser111' && own?.actor === CONTRACT && own?.permission === 'eosio.code', free.error)
} catch (e) {
  failed++
  console.log('FAIL  stopped early:', (e as Error).stack)
} finally {
  for (const c of children) c.kill()
  chain.close()
  rmSync(dir, { recursive: true, force: true })
}
console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
