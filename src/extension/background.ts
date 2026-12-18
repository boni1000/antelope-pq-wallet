// Background worker: the only place the unlocked key exists. Pages reach it through the content script; the
// popup and the approval window talk to it directly. It signs only after the user approves in its own window,
// and it builds the signed text itself from the payload (never from text a page supplies).
import { ABI, APIClient, Checksum256, FetchProvider, PublicKey, Serializer } from '@wharfkit/antelope'
import { sha256 } from '@noble/hashes/sha2.js'

import {
  accountHybridKey,
  accountKeys,
  accountsOf,
  checkPayload,
  cleanAccountName,
  DEFAULT_LEVEL,
  defaultAccountName,
  isKeyLevel,
  isValidMnemonic,
  KEY_LEVELS,
  keyFingerprint,
  keyName,
  MAX_ACCOUNTS,
  newMnemonic,
  normalizeMnemonic,
  openVault,
  openVaultWithKey,
  payloadSigningText,
  reopenVault,
  resealVault,
  schemeOfLevel,
  sealVaultWithKey,
  seedFromMnemonic,
  selectedOf,
  signHybrid,
  signText,
  withAccounts,
  type AccountKeys,
  type ActionJson,
  type KeyLevel,
  type PqPayload,
  type SealedVault,
  type VaultAccount,
  type VaultKey,
} from '../core/index.js'
import {
  ACCOUNTS_CHANGED, NETWORKS, ext, hex, unhex,
  type AccountView, type ActivityItem, type ApprovalView, type BioStatus, type ChainAccountView, type Network, type SiteView, type WalletAccount, type WalletState,
} from './shared.js'
import type { BioRecord } from './webauthn.js'

const AUTO_LOCK_MS = 15 * 60 * 1000
/** A restored phrase is searched for accounts with these many indexes at most. */
const DISCOVER_MAX = 10
const LOOKUP_TIMEOUT_MS = 5000
const ACTIVITY_MAX = 30

// ---------- unlocked state: memory only (storage.session is never written to disk) ----------
interface Unlocked {
  seed: string // BIP-39 seed, hex
  /** The vault's key: seals the vault again when the account list changes, without the password */
  key: VaultKey
  /** The wallet's accounts, in the order of the list */
  accounts: VaultAccount[]
  /** Index of the account the wallet shows */
  selected: number
  /** Public keys derived so far, hex, by "<index>|<level>": Falcon key generation takes 0.1 to 0.4 s */
  pubs: Record<string, string>
  at: number
}
let mem: Unlocked | null = null

async function getUnlocked(): Promise<Unlocked | null> {
  let s = mem
  if (!s && ext.storage.session) s = ((await ext.storage.session.get('unlocked')).unlocked as Unlocked) ?? null
  // a state kept by a build with one account has no account list: unlock again
  if (s && (!Array.isArray(s.accounts) || !s.accounts.length || !s.key)) s = null
  if (s && Date.now() - s.at > AUTO_LOCK_MS) {
    await lock()
    return null
  }
  if (s) {
    s.at = Date.now()
    await setUnlocked(s)
  }
  return s
}
async function setUnlocked(s: Unlocked) {
  mem = s
  if (ext.storage.session) await ext.storage.session.set({ unlocked: s })
}
async function lock() {
  // unlocked until now, also when a restarted worker has the state only in storage.session
  const was = !!mem || !!(ext.storage.session && (await ext.storage.session.get('unlocked')).unlocked)
  mem = null
  keyCache.clear()
  if (ext.storage.session) await ext.storage.session.remove('unlocked')
  if (was) accountsChanged()
}
async function mustBeUnlocked(): Promise<Unlocked> {
  const s = await getUnlocked()
  if (!s) throw new Error('Locked')
  return s
}

type KeyRef = Pick<VaultAccount, 'index' | 'level'>
const seedOf = (s: Unlocked) => unhex(s.seed)
function selectedAccount(s: Unlocked): VaultAccount {
  return s.accounts.find((a) => a.index === s.selected) ?? s.accounts[0]
}
function accountAt(s: Unlocked, index: unknown): VaultAccount {
  const a = index === undefined || index === null ? selectedAccount(s) : s.accounts.find((x) => x.index === Number(index))
  if (!a) throw new Error('No such account in this wallet')
  return a
}

// Derived keys, while unlocked. Memory only, cleared on lock; a restarted worker derives a key again when it signs.
const keyCache = new Map<string, AccountKeys>()
function keysOf(s: Unlocked, a: KeyRef): AccountKeys {
  const id = `${a.index}|${a.level}`
  let k = keyCache.get(`${s.seed}|${id}`)
  if (!k) {
    keyCache.set(`${s.seed}|${id}`, (k = accountKeys(seedOf(s), a.index, a.level)))
    if (!s.pubs[id]) s.pubs[id] = hex(k.publicKey) // kept with the unlocked state at its next write
  }
  return k
}
/** The account's public key, hex: from the unlocked state when it was derived before. */
function publicKeyOf(s: Unlocked, a: KeyRef): string {
  return s.pubs[`${a.index}|${a.level}`] ?? hex(keysOf(s, a).publicKey)
}
/** The account's K1 key for the optional hybrid, from the same recovery phrase. */
function hybridOf(s: Unlocked, a: KeyRef) {
  return accountHybridKey(seedOf(s), a.index)
}
function accountView(s: Unlocked, a: VaultAccount): AccountView {
  const publicKey = publicKeyOf(s, a)
  return {
    publicKey, scheme: schemeOfLevel(a.level) as WalletAccount['scheme'], level: a.level, keyName: keyName(a.level),
    fingerprint: keyFingerprint(unhex(publicKey)), hybridKey: String(hybridOf(s, a).toPublic()), index: a.index, name: a.name,
  }
}
/** What a site sees of an account: its keys, not its name or its place in the wallet. */
function walletAccount(s: Unlocked, a: VaultAccount): WalletAccount {
  const { index: _index, name: _name, ...rest } = accountView(s, a)
  return rest
}

// ---------- vault, with a native copy in Safari ----------
// Safari can clear an unsigned extension's storage.local when the extension is turned off and on (after every Safari
// restart). The Safari app keeps a copy of the sealed vault in its own container (safari-native/); the wallet reads
// it back when storage.local is empty. Other browsers have no native side, and these calls do nothing there.
type NativeSend = (application: string, message: object) => Promise<Record<string, unknown>>
const nativeSend = (ext.runtime as unknown as { sendNativeMessage?: NativeSend }).sendNativeMessage
async function native(message: object): Promise<Record<string, unknown> | undefined> {
  if (!nativeSend) return undefined
  try {
    const r = await Promise.race([
      nativeSend.call(ext.runtime, 'io.github.boni1000.antelope-pq-wallet', message),
      new Promise<undefined>((ok) => setTimeout(() => ok(undefined), 3000)),
    ])
    return r && !r.error ? r : undefined
  } catch {
    return undefined // no native side
  }
}
let nativeChecked = false

async function getVault(): Promise<SealedVault | undefined> {
  let v = (await ext.storage.local.get('vault')).vault as SealedVault | undefined
  if (nativeChecked) return v
  const r = await native({ cmd: 'load' })
  const saved = r?.vault as SealedVault | null | undefined
  if (!v && saved) {
    v = saved
    await ext.storage.local.set({ vault: v })
  } else if (v && saved === null) {
    await native({ cmd: 'save', vault: v }) // wallet made before the native copy existed
  }
  nativeChecked = !nativeSend || !!r // ask again later if the native side did not answer
  return v
}
async function saveVault(v: SealedVault) {
  await ext.storage.local.set({ vault: v })
  await native({ cmd: 'save', vault: v })
}
// ---------- Touch ID ----------
// Safari: the app's native side keeps the password in the keychain behind a fingerprint. Other browsers (Chrome, Edge):
// a passkey with the WebAuthn PRF extension, used by the extension's pages (webauthn.ts); the worker keeps only the
// password encrypted with the passkey's secret ("bioWeb" in storage.local).
async function bioStatus(): Promise<BioStatus> {
  if (nativeSend) {
    const r = await native({ cmd: 'bioStatus' })
    return { method: 'native', available: !!r?.available, on: !!r?.on }
  }
  return { method: 'web', available: true, on: !!(await bioWeb()) }
}
async function bioWeb(): Promise<BioRecord | null> {
  return ((await ext.storage.local.get('bioWeb')).bioWeb as BioRecord | undefined) ?? null
}
function checkBioRecord(r: unknown): BioRecord {
  const x = r as BioRecord
  const isHex = (s: unknown, n?: number) => typeof s === 'string' && /^([0-9a-f]{2})+$/.test(s) && (n === undefined || s.length === 2 * n)
  if (!x || x.v !== 1 || !isHex(x.credentialId) || !isHex(x.salt, 32) || !isHex(x.iv, 12) || !isHex(x.ct)) throw new Error('Not a Touch ID record')
  return { v: 1, credentialId: x.credentialId, salt: x.salt, iv: x.iv, ct: x.ct }
}
/** Native call that reports its error instead of hiding it (Touch ID cancelled, fingerprints changed, ...). */
async function nativeOrThrow(message: object, ms = 60_000): Promise<Record<string, unknown>> {
  if (!nativeSend) throw new Error('Touch ID needs the Safari app')
  const r = await Promise.race([
    nativeSend.call(ext.runtime, 'io.github.boni1000.antelope-pq-wallet', message),
    new Promise<undefined>((ok) => setTimeout(() => ok(undefined), ms)),
  ])
  if (!r) throw new Error('Touch ID did not answer')
  if (r.error) throw new Error(String(r.error))
  return r
}
async function bioUnlock() {
  const { password } = await nativeOrThrow({ cmd: 'bioUnlock' })
  await unlock(String(password))
}

// ---------- sites ----------
// storage.local "connected": site origin -> indexes of the wallet accounts the site may see and ask to sign with.
// A wallet with one account kept `true` there: that was account 0.
async function sites(): Promise<Record<string, number[]>> {
  const raw = ((await ext.storage.local.get('connected')).connected as Record<string, true | number[]>) ?? {}
  return Object.fromEntries(Object.entries(raw).map(([origin, v]) => [origin, v === true ? [0] : Array.isArray(v) ? v.filter(Number.isInteger) : []]))
}
async function saveSites(m: Record<string, number[]>) {
  await ext.storage.local.set({ connected: Object.fromEntries(Object.entries(m).filter(([, v]) => v.length)) })
}
/** The site's accounts that are still in the wallet, the selected one first: what pq_accounts answers. */
function permitted(s: Unlocked, list: number[] | undefined): VaultAccount[] {
  const mine = s.accounts.filter((a) => list?.includes(a.index))
  return [...mine.filter((a) => a.index === s.selected), ...mine.filter((a) => a.index !== s.selected)]
}
/** Tells every page that pq_accounts may answer something else now; the page script asks again (inpage.ts). */
function accountsChanged() {
  try {
    ext.tabs
      .query({})
      .then((tabs) => {
        for (const t of tabs) if (t.id !== undefined) ext.tabs.sendMessage(t.id, { kind: ACCOUNTS_CHANGED }).catch(() => undefined)
      })
      .catch(() => undefined)
  } catch {
    // no tabs API here: pages find out at their next request
  }
}

// ---------- unlocking, and the account list ----------
async function unlock(password: string) {
  const v = await getVault()
  if (!v) throw new Error('No wallet yet')
  const { contents, key } = await openVaultWithKey(v, password)
  await setUnlocked({ seed: hex(seedFromMnemonic(contents.mnemonic)), key, accounts: accountsOf(contents), selected: selectedOf(contents), pubs: {}, at: Date.now() })
  accountsChanged()
}

/**
 * Makes `accounts` the wallet's account list: seals the vault again (no password: the unlocked wallet keeps the vault's
 * key), and only then changes the unlocked state. A list that could not be saved is not shown either.
 */
async function saveAccounts(s: Unlocked, accounts: VaultAccount[], selected: number) {
  const v = await getVault()
  if (!v) throw new Error('No wallet yet')
  const contents = await reopenVault(v, s.key)
  await saveVault(await resealVault(withAccounts(contents, accounts, selected), s.key))
  s.accounts = accounts
  s.selected = accounts.some((a) => a.index === selected) ? selected : accounts[0].index
  await setUnlocked(s)
}

/** A lookup that says "did not answer" (undefined) apart from "no account" (null). */
const within = <T>(p: Promise<T>, ms = LOOKUP_TIMEOUT_MS): Promise<T | undefined> =>
  Promise.race([p.catch(() => undefined), new Promise<undefined>((ok) => setTimeout(() => ok(undefined), ms))])
/** A network on this machine (the dev chain) is often just not running: not worth telling the user about. */
const isLocal = (n: Network) => /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(n.api)

/**
 * The key type whose key of account `index` already has a chain account on a network the wallet can reach: the first
 * in the order ML-DSA-65, ML-DSA-44, Falcon-512, Falcon-1024; undefined if none has one. Networks that did not answer
 * are added to `unanswered`: for them "none" is not known.
 */
async function levelWithAccount(seed: Uint8Array, index: number, unanswered: Set<string>): Promise<KeyLevel | undefined> {
  const found = await Promise.all(
    KEY_LEVELS.map(async (level) => {
      const pub = hex(accountKeys(seed, index, level).publicKey)
      const answers = await Promise.all(NETWORKS.map((n) => within(accountForKey(n, pub).then((x) => x ?? null))))
      answers.forEach((x, i) => x === undefined && !isLocal(NETWORKS[i]) && unanswered.add(NETWORKS[i].name))
      return answers.some(Boolean)
    })
  )
  return KEY_LEVELS.find((_, i) => found[i])
}

interface Found {
  accounts: VaultAccount[]
  /** Networks that did not answer every lookup: accounts there may have been missed */
  unanswered: string[]
}

/**
 * The accounts of a phrase, as other wallets find them: every account in `listed` (a restored phrase: none), then each
 * next free index while its key (of any type) has a chain account. An index without one ends the search; "Add account"
 * brings later ones back one by one. A listed account whose key has no chain account, while its key of another type
 * has one, takes that type (an account switched to another key type before the phrase was restored).
 */
async function discover(seed: Uint8Array, listed: VaultAccount[] = []): Promise<Found> {
  const unanswered = new Set<string>()
  const accounts: VaultAccount[] = []
  for (const a of listed) {
    const pub = hex(accountKeys(seed, a.index, a.level).publicKey)
    const has = (await Promise.all(NETWORKS.map((n) => within(accountForKey(n, pub).then((x) => x ?? null))))).some(Boolean)
    accounts.push(has ? a : { ...a, level: (await levelWithAccount(seed, a.index, unanswered)) ?? a.level })
  }
  for (let index = 0, searched = 0; searched < DISCOVER_MAX && accounts.length < MAX_ACCOUNTS; index++) {
    if (accounts.some((a) => a.index === index)) continue
    searched++
    const level = await levelWithAccount(seed, index, unanswered)
    if (!level && accounts.length) break
    accounts.push({ index, name: freeName(accounts), level: level ?? DEFAULT_LEVEL })
  }
  return { accounts, unanswered: [...unanswered] }
}

/** "Account n" with the first n no account of the list is called yet. */
function freeName(accounts: VaultAccount[]): string {
  let n = 1
  while (accounts.some((a) => a.name === defaultAccountName(n - 1))) n++
  return defaultAccountName(n - 1)
}

/** The next account of the phrase that is not in the list (the lowest free index), selected. */
async function addAccount(name: unknown): Promise<AccountView> {
  const s = await mustBeUnlocked()
  if (s.accounts.length >= MAX_ACCOUNTS) throw new Error(`A wallet can have ${MAX_ACCOUNTS} accounts at most`)
  let index = 0
  while (s.accounts.some((a) => a.index === index)) index++
  const label = typeof name === 'string' && name.trim() ? cleanAccountName(name) : freeName(s.accounts)
  if (s.accounts.some((a) => a.name === label)) throw new Error(`There is already an account named ${label}`)
  // a phrase used before: this index may have an account with a key of another type
  const account: VaultAccount = { index, name: label, level: (await levelWithAccount(seedOf(s), index, new Set())) ?? DEFAULT_LEVEL }
  await saveAccounts(s, [...s.accounts, account], index)
  accountsChanged()
  return accountView(s, account)
}

/** Looks for the phrase's accounts again (after a restore that a network did not answer, or accounts made elsewhere). */
async function findAccounts(): Promise<{ added: number; changed: number; unanswered: string[] }> {
  const s = await mustBeUnlocked()
  const found = await discover(seedOf(s), s.accounts)
  const added = found.accounts.length - s.accounts.length
  const changed = s.accounts.filter((a, i) => found.accounts[i].level !== a.level).length
  if (added || changed) {
    await saveAccounts(s, found.accounts, s.selected)
    accountsChanged()
  }
  return { added, changed, unanswered: found.unanswered }
}

async function selectAccount(index: unknown) {
  const s = await mustBeUnlocked()
  await saveAccounts(s, s.accounts, accountAt(s, index).index)
  accountsChanged()
}

async function renameAccount(index: unknown, name: unknown) {
  const s = await mustBeUnlocked()
  const a = accountAt(s, index)
  const label = cleanAccountName(String(name ?? ''))
  if (s.accounts.some((x) => x !== a && x.name === label)) throw new Error(`There is already an account named ${label}`)
  await saveAccounts(s, s.accounts.map((x) => (x === a ? { ...x, name: label } : x)), s.selected)
}

/** Takes the account off the list. Its keys stay in the recovery phrase: "Add account" brings it back. */
async function removeAccount(index: unknown) {
  const s = await mustBeUnlocked()
  const a = accountAt(s, index)
  if (s.accounts.length < 2) throw new Error('A wallet has at least one account')
  await saveAccounts(s, s.accounts.filter((x) => x !== a), s.selected)
  const m = await sites()
  for (const origin of Object.keys(m)) m[origin] = m[origin].filter((i) => i !== a.index)
  await saveSites(m)
  accountsChanged()
}

// ---------- networks ----------
const chainIds = new Map<string, string>() // network id -> chain id
const clients = new Map<string, APIClient>()
// A service worker has no window: hand WharfKit the worker's own fetch
const client = (n: Network) =>
  clients.get(n.id) ?? clients.set(n.id, new APIClient({ provider: new FetchProvider(n.api, { fetch: globalThis.fetch.bind(globalThis) }) })).get(n.id)!

const networkOf = (id: unknown): Network => NETWORKS.find((x) => x.id === id) ?? NETWORKS[0]
async function chainIdOf(n: Network): Promise<string> {
  if (!chainIds.has(n.id)) chainIds.set(n.id, String((await client(n).v1.chain.get_info()).chain_id))
  return chainIds.get(n.id)!
}

async function networkForChain(chainId: string): Promise<Network> {
  for (const n of NETWORKS) {
    if (!chainIds.has(n.id)) {
      try {
        chainIds.set(n.id, String((await client(n).v1.chain.get_info()).chain_id))
      } catch {
        continue
      }
    }
    if (chainIds.get(n.id) === chainId) return n
  }
  throw new Error('This wallet does not know that chain')
}

const abiCache = new Map<string, ABI>()
async function abiOf(n: Network, account: string): Promise<ABI> {
  const key = `${n.id}:${account}`
  if (!abiCache.has(key)) {
    const { abi } = await client(n).v1.chain.get_abi(account)
    if (!abi) throw new Error(`${account} has no ABI`)
    abiCache.set(key, ABI.from(abi))
  }
  return abiCache.get(key)!
}

interface KeyRow { account: string; scheme: number; pubkey: string; nonce: number | string }
async function keyRow(n: Network, account: string): Promise<KeyRow | undefined> {
  const r = await client(n).v1.chain.get_table_rows({ code: n.contract, scope: n.contract, table: 'keys', lower_bound: account as never, upper_bound: account as never, limit: 1 })
  return r.rows[0] as KeyRow | undefined
}
/** The classical key the account registered for the hybrid, if any. */
async function hybridRow(n: Network, account: string): Promise<PublicKey | undefined> {
  const r = await client(n).v1.chain.get_table_rows({ code: n.contract, scope: n.contract, table: 'hybrid', lower_bound: account as never, upper_bound: account as never, limit: 1 })
  const row = r.rows[0] as { account: string; key: string } | undefined
  return row && String(row.account) === account ? PublicKey.from(row.key) : undefined
}

/** The core token of a chain with the system contract, as "0.0000 HORN" (from the RAM market's quote balance). */
const coreCache = new Map<string, string | null>()
async function coreZero(n: Network): Promise<string | undefined> {
  if (!coreCache.has(n.id)) {
    try {
      const r = await client(n).v1.chain.get_table_rows({ code: 'eosio', scope: 'eosio', table: 'rammarket', limit: 1 })
      const quote = String((r.rows[0] as { quote?: { balance?: string } } | undefined)?.quote?.balance ?? '')
      const m = /^-?\d+(?:\.(\d+))? ([A-Z]{1,7})$/.exec(quote)
      coreCache.set(n.id, m ? `${m[1] ? `0.${'0'.repeat(m[1].length)}` : '0'} ${m[2]}` : null)
    } catch {
      return undefined // try again next time
    }
  }
  return coreCache.get(n.id) ?? undefined
}

/** The account's eosio.token balances, as the chain writes them ("9.3000 HORN"). */
async function balancesOf(n: Network, account: string): Promise<string[]> {
  return (await client(n).v1.chain.get_currency_balance('eosio.token', account)).map(String)
}

async function accountForKey(n: Network, publicKey: string): Promise<string | undefined> {
  const h = Checksum256.from(sha256(Uint8Array.from(publicKey.match(/../g)!, (x) => parseInt(x, 16))))
  const r = await client(n).v1.chain.get_table_rows({
    code: n.contract, scope: n.contract, table: 'keys', index_position: 'secondary', key_type: 'sha256', lower_bound: h, upper_bound: h, limit: 1,
  })
  const row = r.rows[0] as KeyRow | undefined
  return row && row.pubkey.toLowerCase() === publicKey ? String(row.account) : undefined
}

// ---------- approval windows ----------
interface Pending {
  view: ApprovalView
  resolve: () => void
  reject: (e: Error) => void
  windowId?: number
  tabId?: number
}
const pending = new Map<string, Pending>()

function askUser(view: ApprovalView): Promise<void> {
  return new Promise((resolve, reject) => {
    const p: Pending = { view, resolve, reject }
    pending.set(view.id, p)
    const url = ext.runtime.getURL(`approve.html#${view.id}`)
    ext.windows
      .create({ url, type: 'popup', width: 440, height: 680 })
      .then((w) => (p.windowId = w?.id))
      .catch(() => ext.tabs.create({ url }).then((t) => (p.tabId = t.id))) // no popup windows (Safari on iOS)
  })
}
function settle(id: string, approve: boolean) {
  const p = pending.get(id)
  if (!p) return
  pending.delete(id)
  if (approve) p.resolve()
  else p.reject(new Error('Rejected in the wallet'))
  if (p.windowId !== undefined) ext.windows.remove(p.windowId).catch(() => undefined)
  else if (p.tabId !== undefined) ext.tabs.remove(p.tabId).catch(() => undefined)
}
ext.windows?.onRemoved.addListener((wid) => {
  for (const [id, p] of pending) if (p.windowId === wid) settle(id, false)
})
ext.tabs?.onRemoved.addListener((tid) => {
  for (const [id, p] of pending) if (p.tabId === tid) settle(id, false)
})

// ---------- page requests ----------
async function rpc(origin: string, method: string, params: unknown[]): Promise<unknown> {
  if (!/^https?:\/\//.test(origin)) throw new Error('Only web pages can ask')
  const list = (await sites())[origin]
  if (method === 'pq_accounts') {
    const s = await getUnlocked()
    return s ? permitted(s, list).map((a) => walletAccount(s, a)) : []
  }
  if (method === 'pq_requestAccounts') {
    let s = await getUnlocked()
    // asks when the wallet is locked, and when the account the wallet shows is not one this site has
    if (!s || !list?.includes(s.selected)) {
      if (!(await getVault())) throw new Error('Create a wallet in the extension first')
      const shown = s ? selectedAccount(s) : undefined
      await askUser({
        id: crypto.randomUUID(), kind: 'connect', origin, locked: !s,
        walletAccount: shown?.name, fingerprint: s && shown ? accountView(s, shown).fingerprint : undefined,
        alsoConnected: s ? permitted(s, list).map((x) => x.name) : undefined,
      })
      s = await getUnlocked()
      if (!s) throw new Error('The wallet is locked')
      // the account the window named, whatever the wallet shows by now; asked while locked: the one shown after unlocking
      const index = shown ? shown.index : s.selected
      if (!s.accounts.some((x) => x.index === index)) throw new Error('That account is no longer in the wallet')
      const m = await sites()
      m[origin] = [...new Set([...(m[origin] ?? []), index])]
      await saveSites(m)
      const unlocked = s
      return permitted(unlocked, m[origin]).map((x) => walletAccount(unlocked, x))
    }
    const unlocked = s
    return permitted(unlocked, list).map((x) => walletAccount(unlocked, x))
  }
  if (method === 'pq_signActions') {
    if (!list?.length) throw new Error('Not connected: call pq_requestAccounts first')
    const payload = params[0] as PqPayload
    checkPayload(payload)
    const n = await networkForChain(payload.chainId)
    if (payload.contract !== n.contract) throw new Error(`This wallet signs only for ${n.contract} on ${n.name}`)
    for (const a of payload.actions) {
      if (a.authorization.length !== 1 || a.authorization[0].actor !== payload.account || a.authorization[0].permission !== n.permission) {
        throw new Error(`Every action must be authorized by ${payload.account}@${n.permission} only`)
      }
    }
    const actions = await Promise.all(
      payload.actions.map(async (a) => {
        const base = { contract: a.account, action: a.name, authorization: `${a.authorization[0].actor}@${a.authorization[0].permission}` }
        try {
          const abi = await abiOf(n, a.account)
          const type = abi.actions.find((x) => String(x.name) === a.name)?.type
          if (!type) throw new Error('action not in the ABI')
          return { ...base, decoded: Serializer.objectify(Serializer.decode({ data: a.data, type, abi })) }
        } catch (e) {
          return { ...base, raw: a.data, error: `Could not decode: ${(e as Error).message}` }
        }
      })
    )
    // The text carries the digest of the account's registered scheme (SHA-512 for ML-DSA-65)
    const registered = await keyRow(n, payload.account)
    if (!registered) throw new Error(`${payload.account} has no post-quantum key on ${n.name}`)
    const text = payloadSigningText(payload, Number(registered.scheme))
    const hybridKey = await hybridRow(n, payload.account)
    /**
     * The wallet account whose key the chain account is registered with, among the accounts this site has. One answer
     * for "not a key of this wallet" and "an account of this wallet the site does not have": a site must not learn
     * which chain accounts belong to the wallet's other accounts, or what those are called.
     */
    const signerOf = (s: Unlocked, row: KeyRow, allowed: number[]): VaultAccount => {
      const a = s.accounts.find((x) => allowed.includes(x.index) && Number(row.scheme) === schemeOfLevel(x.level) && row.pubkey.toLowerCase() === publicKeyOf(s, x))
      if (!a) throw new Error(`${payload.account} is not registered with the key of an account connected to this site (${n.name})`)
      return a
    }
    // unlocked: refused here, before the user is asked. Locked: the keys are not known until the user unlocks.
    const s0 = await getUnlocked()
    const a0 = s0 ? signerOf(s0, registered, list) : undefined
    await askUser({
      id: crypto.randomUUID(), kind: 'sign', origin, locked: !s0, network: n.name, account: `${payload.account}@${n.permission}`,
      nonce: payload.nonce, expiration: payload.expiration, actions, text, hybrid: !!hybridKey,
      walletAccount: a0?.name, fingerprint: s0 && a0 ? accountView(s0, a0).fingerprint : undefined,
    })
    const s = await getUnlocked()
    if (!s) throw new Error('The wallet is locked')
    const row = await keyRow(n, payload.account)
    if (!row || Number(row.scheme) !== Number(registered.scheme) || row.pubkey !== registered.pubkey) {
      throw new Error(`${payload.account} changed its key on ${n.name} while you were asked: try again`)
    }
    // the site's accounts as they are now: it may have been disconnected while the window was open
    const signer = signerOf(s, row, (await sites())[origin] ?? [])
    if (a0 && signer.index !== a0.index) throw new Error('The wallet changed while you were asked: try again')
    const keys = keysOf(s, signer)
    let hybridSignature: string | undefined
    if (hybridKey) {
      const k1 = hybridOf(s, signer)
      if (!k1.toPublic().equals(hybridKey)) throw new Error(`${payload.account} uses another K1 key for the hybrid than this wallet's`)
      hybridSignature = String(signHybrid(k1, text))
    }
    await setUnlocked(s) // keeps a public key derived just now
    return { signature: hex(signText(keys, text)), publicKey: hex(keys.publicKey), ...(hybridSignature ? { hybridSignature } : {}) }
  }
  throw new Error(`Unknown method ${method}`)
}

// ---------- actions the wallet sends itself, through pqauth::exec and the network's relayer ----------
interface Registered {
  account: string
  row: KeyRow
  /** The classical key the account requires as well, if it uses the hybrid */
  hybrid?: PublicKey
}

/** The chain account of a wallet key on a network, with its key row; refuses another K1 key than this wallet's. */
async function registeredOf(n: Network, s: Unlocked, a: KeyRef, account?: string): Promise<Registered> {
  const pub = publicKeyOf(s, a)
  account ??= await accountForKey(n, pub)
  if (!account) throw new Error(`This key has no account on ${n.name} yet`)
  const row = await keyRow(n, account)
  if (!row || row.pubkey.toLowerCase() !== pub) throw new Error(`${account} is not registered with this wallet's key`)
  const hybrid = await hybridRow(n, account)
  if (hybrid && !hybrid.equals(hybridOf(s, a).toPublic())) throw new Error(`${account} uses another K1 key for the hybrid than this wallet's`)
  return { account, row, hybrid }
}

/** Signs the actions (the account's key, and the K1 key while the hybrid is on) and hands them to the relayer. */
async function relay(n: Network, s: Unlocked, a: KeyRef, reg: Registered, actions: Pick<ActionJson, 'account' | 'name' | 'data'>[]): Promise<string> {
  const payload: PqPayload = {
    chainId: await chainIdOf(n), contract: n.contract, account: reg.account, nonce: Number(reg.row.nonce),
    expiration: new Date(Date.now() + 120_000).toISOString().slice(0, 19),
    actions: actions.map((x) => ({ ...x, authorization: [{ actor: reg.account, permission: n.permission }] })),
  }
  const text = payloadSigningText(payload, Number(reg.row.scheme))
  const r = await fetch(`${n.relayer.replace(/\/$/, '')}/exec`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      account: reg.account, nonce: payload.nonce, expiration: payload.expiration, actions: payload.actions, sig: hex(signText(keysOf(s, a), text)),
      ...(reg.hybrid ? { hybrid_sig: String(signHybrid(hybridOf(s, a), text)) } : {}),
    }),
  }).catch((e) => {
    throw new Error(`The relayer of ${n.name} did not answer (${(e as Error).message})`)
  })
  const j = (await r.json().catch(() => ({}))) as { transaction_id?: string; error?: string }
  if (!j.transaction_id) throw new Error(`Relayer: ${j.error ?? r.status}`)
  return j.transaction_id
}

async function encode(n: Network, contract: string, action: string, object: Record<string, unknown>): Promise<string> {
  return Serializer.encode({ object, type: action, abi: await abiOf(n, contract) }).hexString
}

// ---------- the optional K1 hybrid, switched from the popup ----------
// pqauth::regkey with the same post-quantum key and hybrid_key = this account's K1 key (on) or null (off).
async function setHybrid(networkId: unknown, on: boolean): Promise<boolean> {
  const s = await mustBeUnlocked()
  const n = networkOf(networkId)
  const a = selectedAccount(s)
  const reg = await registeredOf(n, s, a)
  const k1 = hybridOf(s, a).toPublic()
  if (on === !!reg.hybrid) return on
  await relay(n, s, a, reg, [{
    account: n.contract, name: 'regkey',
    data: await encode(n, n.contract, 'regkey', { account: reg.account, scheme: reg.row.scheme, pubkey: reg.row.pubkey, hybrid_key: on ? String(k1) : null }),
  }])
  return on
}

// ---------- switching an account's key type (ML-DSA-44 / 65, Falcon-512 / 1024) ----------
// On every network where one of the account's keys has a chain account: pqauth::regkey(account, new scheme, new key),
// signed with the key registered now (and the K1 key while the hybrid is on). hybrid_key repeats the account's current
// setting: WharfKit writes a left-out binary extension as null, which pqauth reads as "hybrid off". Then the vault
// remembers the account's new type. A network that fails can be switched later by running the same switch again.
async function rotateKey(n: Network, s: Unlocked, from: KeyRef, to: KeyRef, account: string): Promise<void> {
  const reg = await registeredOf(n, s, from, account)
  const pub = publicKeyOf(s, to)
  await relay(n, s, from, reg, [{
    account: n.contract, name: 'regkey',
    data: await encode(n, n.contract, 'regkey', { account, scheme: schemeOfLevel(to.level), pubkey: pub, hybrid_key: reg.hybrid ? String(reg.hybrid) : null }),
  }])
  // the relayer's node answers before the block: wait until the chain shows the new key
  for (let i = 0; i < 20; i++) {
    const now = await keyRow(n, account).catch(() => undefined)
    if (now && now.pubkey.toLowerCase() === pub) return
    await new Promise((ok) => setTimeout(ok, 750))
  }
  throw new Error('sent, but the new key is not on chain yet; look again in a minute')
}

async function switchKey(level: KeyLevel, password: string): Promise<{ switched: string[]; failed: string[] }> {
  const s = await mustBeUnlocked()
  if (!isKeyLevel(level)) throw new Error('Unknown key type')
  const v = await getVault()
  if (!v) throw new Error('No wallet yet')
  await openVault(v, password) // the password, checked before anything goes on chain
  const a = selectedAccount(s)
  const to: KeyRef = { index: a.index, level }
  const switched: string[] = [], failed: string[] = []
  for (const n of NETWORKS) {
    try {
      if (await accountForKey(n, publicKeyOf(s, to))) {
        switched.push(`${n.name}: already ${keyName(level)}`)
        continue
      }
      for (const from of KEY_LEVELS.filter((l) => l !== level).map((l): KeyRef => ({ index: a.index, level: l }))) {
        const account = await accountForKey(n, publicKeyOf(s, from))
        if (!account) continue
        try {
          await rotateKey(n, s, from, to, account)
          switched.push(`${n.name}: ${account} ${keyName(from.level)} → ${keyName(level)}`)
        } catch (e) {
          failed.push(`${n.name}: ${account}: ${(e as Error).message}`)
        }
        break
      }
    } catch {
      // network unreachable: nothing to switch there
    }
  }
  if (!switched.length && failed.length) throw new Error(failed.join('; '))
  await saveAccounts(s, s.accounts.map((x) => (x.index === a.index ? { ...x, level } : x)), s.selected)
  accountsChanged()
  return { switched, failed }
}

// ---------- sending tokens from the popup ----------
const isName = (x: string) => /^[a-z1-5.]{1,12}$/.test(x) && !x.endsWith('.')
async function activity(): Promise<ActivityItem[]> {
  return ((await ext.storage.local.get('activity')).activity as ActivityItem[] | undefined) ?? []
}

/** eosio.token::transfer from the selected account, as account@pq. `quantity` as the chain writes it: "1.0000 HORN". */
async function send(networkId: unknown, to: string, quantity: string, memo: string): Promise<ActivityItem> {
  const s = await mustBeUnlocked()
  const n = networkOf(networkId)
  const a = selectedAccount(s)
  if (!isName(to)) throw new Error('The recipient is not an account name (1 to 12 characters: a–z, 1–5, dots)')
  const m = /^(\d{1,15})(?:\.(\d{1,18}))? ([A-Z]{1,7})$/.exec(quantity)
  if (!m || !/[1-9]/.test(m[1] + (m[2] ?? ''))) throw new Error('The amount must be a number above zero')
  if (new TextEncoder().encode(memo).length > 256) throw new Error('The memo can have 256 bytes at most')
  const reg = await registeredOf(n, s, a)
  if (to === reg.account) throw new Error('That is this account itself')
  await client(n).v1.chain.get_account(to).catch(() => {
    throw new Error(`There is no account ${to} on ${n.name}`)
  })
  const transactionId = await relay(n, s, a, reg, [{
    account: 'eosio.token', name: 'transfer', data: await encode(n, 'eosio.token', 'transfer', { from: reg.account, to, quantity, memo }),
  }])
  const item: ActivityItem = { time: Date.now(), network: n.id, from: reg.account, to, quantity, memo, transactionId }
  await ext.storage.local.set({ activity: [item, ...(await activity())].slice(0, ACTIVITY_MAX) })
  await setUnlocked(s)
  return item
}

// ---------- popup and approval window ----------
async function control(msg: Record<string, unknown>): Promise<unknown> {
  switch (msg.kind) {
    case 'state': {
      const s = await getUnlocked()
      const accounts = s ? s.accounts.map((a) => accountView(s, a)) : []
      if (s) await setUnlocked(s) // keeps the public keys derived for the list
      const state: WalletState = {
        hasVault: !!(await getVault()), unlocked: !!s, accounts, account: s ? accounts.find((a) => a.index === selectedAccount(s).index) : undefined,
        sites: Object.entries(await sites()).map(([origin, list]): SiteView => ({ origin, accounts: list })),
        networks: NETWORKS, touchId: await bioStatus(),
      }
      return state
    }
    case 'newMnemonic':
      return { mnemonic: newMnemonic() }
    case 'create': {
      const mnemonic = normalizeMnemonic(String(msg.mnemonic))
      if (!isValidMnemonic(mnemonic)) throw new Error('Not a valid 24-word recovery phrase')
      if (await getVault()) throw new Error('A wallet already exists')
      // a phrase the wallet has just made has no accounts anywhere; a restored one is searched for them
      const found: Found = msg.fresh
        ? { accounts: [{ index: 0, name: defaultAccountName(0), level: DEFAULT_LEVEL }], unanswered: [] }
        : await discover(seedFromMnemonic(mnemonic))
      await ext.storage.local.remove(['bioWeb', 'connected', 'activity']) // left from an earlier wallet: another password, other accounts
      const { vault } = await sealVaultWithKey(withAccounts({ mnemonic, accounts: [] }, found.accounts, found.accounts[0].index), String(msg.password))
      await saveVault(vault)
      await unlock(String(msg.password))
      return { unanswered: found.unanswered }
    }
    case 'unlock':
      await unlock(String(msg.password))
      return {}
    case 'lock':
      await lock()
      return {}
    case 'addAccount':
      return addAccount(msg.name)
    case 'findAccounts':
      return findAccounts()
    case 'selectAccount':
      await selectAccount(msg.index)
      return {}
    case 'renameAccount':
      await renameAccount(msg.index, msg.name)
      return {}
    case 'removeAccount':
      await removeAccount(msg.index)
      return {}
    case 'revealPhrase': {
      const v = await getVault()
      if (!v) throw new Error('No wallet yet')
      return { mnemonic: (await openVault(v, String(msg.password))).mnemonic }
    }
    case 'switchKey':
      return switchKey(Number(msg.level) as KeyLevel, String(msg.password))
    case 'touchIdUnlock':
      await bioUnlock()
      return {}
    case 'touchIdOn': {
      // Safari app; other browsers turn it on in bio.html (bioWebSave)
      // the password must open the vault before it is kept
      const v = await getVault()
      if (!v) throw new Error('No wallet yet')
      await openVault(v, String(msg.password))
      await nativeOrThrow({ cmd: 'bioSave', password: String(msg.password) })
      return {}
    }
    case 'touchIdOff':
      if (nativeSend) await nativeOrThrow({ cmd: 'bioDelete' })
      else await ext.storage.local.remove('bioWeb')
      return {}
    case 'checkPassword': {
      const v = await getVault()
      if (!v) throw new Error('No wallet yet')
      await openVault(v, String(msg.password))
      return {}
    }
    case 'bioWebGet':
      return await bioWeb()
    case 'bioWebSave': {
      // the encrypted password is kept only if the password itself opens the vault
      const v = await getVault()
      if (!v) throw new Error('No wallet yet')
      await openVault(v, String(msg.password))
      await ext.storage.local.set({ bioWeb: checkBioRecord(msg.record) })
      return {}
    }
    case 'disconnect': {
      // the whole site, or one account of it
      const m = await sites()
      const origin = String(msg.origin)
      m[origin] = msg.index === undefined ? [] : (m[origin] ?? []).filter((i) => i !== Number(msg.index))
      await saveSites(m)
      accountsChanged()
      return {}
    }
    case 'chainAccount': {
      const s = await mustBeUnlocked()
      const n = networkOf(msg.network)
      const a = accountAt(s, msg.index)
      const account = (await accountForKey(n, publicKeyOf(s, a))) ?? null
      const view: ChainAccountView = { account, network: n.name, hybrid: false, balances: [], core: await coreZero(n) }
      if (account) {
        const [hybrid, balances] = await Promise.allSettled([hybridRow(n, account), balancesOf(n, account)])
        view.hybrid = hybrid.status === 'fulfilled' && !!hybrid.value
        if (balances.status === 'fulfilled') view.balances = balances.value
        else view.balanceError = String((balances.reason as Error)?.message ?? balances.reason)
      }
      return view
    }
    case 'chainAccounts': {
      // for the account list: each account's chain account on one network (null: none; undefined: not read)
      const s = await mustBeUnlocked()
      const n = networkOf(msg.network)
      const names = await Promise.all(s.accounts.map((a) => within(accountForKey(n, publicKeyOf(s, a)).then((x) => x ?? null))))
      await setUnlocked(s)
      return s.accounts.map((a, i) => ({ index: a.index, account: names[i] }))
    }
    case 'hybrid':
      return { hybrid: await setHybrid(msg.network, !!msg.on) }
    case 'send':
      return send(msg.network, String(msg.to ?? '').trim(), String(msg.quantity ?? '').trim(), String(msg.memo ?? ''))
    case 'activity':
      return activity()
    case 'faucet': {
      // a chain account for the selected wallet account, made by the network's account service (the dev chain's
      // faucet, or the relayer on a chain with the system contract); `name`: the name wanted, if any
      const s = await mustBeUnlocked()
      const n = networkOf(msg.network)
      if (!n.faucet) throw new Error(`${n.name} has no account service`)
      const name = String(msg.name ?? '').trim()
      if (name && !/^[a-z1-5]{12}$/.test(name)) throw new Error('An account name has 12 characters: a–z and 1–5')
      if (n.invite && !String(msg.invite ?? '').trim()) throw new Error('Enter the invite code you were given')
      const me = accountView(s, selectedAccount(s))
      const r = await fetch(`${n.faucet.replace(/\/$/, '')}/enroll`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ scheme: me.scheme, pubkey: me.publicKey, ...(name ? { name } : {}), ...(n.invite ? { invite: String(msg.invite ?? '').trim() } : {}) }),
      }).catch((e) => {
        throw new Error(`The account service of ${n.name} did not answer (${(e as Error).message})`)
      })
      const j = (await r.json().catch(() => ({}))) as { account?: string; error?: string }
      if (!j.account) throw new Error(`Account service: ${j.error ?? r.status}`)
      return { account: j.account }
    }
    case 'getApproval': {
      const p = pending.get(String(msg.id))
      if (!p) throw new Error('This request is no longer waiting')
      const bio = await bioStatus()
      return { ...p.view, locked: !(await getUnlocked()), touchId: bio.on, touchIdWeb: bio.on && bio.method === 'web' }
    }
    case 'resolveApproval': {
      if (msg.approve && msg.password) await unlock(String(msg.password))
      else if (msg.approve && msg.touchId && !(await getUnlocked())) await bioUnlock()
      if (msg.approve && !(await getUnlocked())) throw new Error('Unlock first')
      settle(String(msg.id), !!msg.approve)
      return {}
    }
    case 'ping':
      return {}
  }
  throw new Error('Unknown request')
}

ext.runtime.onMessage.addListener((msg: Record<string, unknown>, sender, sendResponse) => {
  const fromExtension = !!sender.url && sender.url.startsWith(ext.runtime.getURL(''))
  const job =
    msg?.kind === 'rpc' && !fromExtension && sender.url
      ? rpc(new URL(sender.url).origin, String(msg.method), Array.isArray(msg.params) ? msg.params : [])
      : fromExtension
        ? control(msg)
        : Promise.reject(new Error('Not allowed'))
  job.then(
    (result) => sendResponse({ result }),
    (e) => sendResponse({ error: String((e as Error)?.message ?? e) })
  )
  return true // answer asynchronously
})
