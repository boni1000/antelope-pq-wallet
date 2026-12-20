// Background worker: the only place the unlocked key exists. Pages reach it through the content script; the
// popup and the approval window talk to it directly. It signs only after the user approves in its own window,
// and it builds the signed text itself from the payload (never from text a page supplies).
import { ABI, Action, APIClient, Checksum256, FetchProvider, PrivateKey, PublicKey, Serializer, Transaction } from '@wharfkit/antelope'
import { sha256 } from '@noble/hashes/sha2.js'

import {
  accountHybridKey,
  accountKeys,
  accountSeed,
  accountsOf,
  backupText,
  checkPayload,
  classicName,
  classicOtherForm,
  classicPublicKey,
  classicSign,
  cleanAccountName,
  DEFAULT_LEVEL,
  defaultAccountName,
  hybridKeyFromSeed,
  isClassicType,
  isKeyLevel,
  isValidMnemonic,
  KEY_LEVELS,
  keyFingerprint,
  keyName,
  keysFromMaterial,
  legacyPublicKey,
  MAX_ACCOUNTS,
  newMnemonic,
  nextImportedOf,
  normalizeMnemonic,
  openVault,
  openVaultWithKey,
  parsePrivateKey,
  payloadSigningText,
  pqKeyText,
  readBackup,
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
  type KeyTypeId,
  type PqPayload,
  type SealedVault,
  type VaultAccount,
  type VaultKey,
} from '../core/index.js'
import {
  ACCOUNTS_CHANGED, NETWORKS, ext, hex, unhex,
  type AccountView, type ActivityItem, type ApprovalView, type Authority, type BioStatus, type ChainAccountView, type ExportedKey, type Network, type SiteAccount, type SiteView,
  type WalletAccount, type WalletState,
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
// One object is the unlocked wallet: everything that works with it holds a reference to the same one. After a lock (or
// another unlock) that object is no longer `mem`, and work that was still running can neither save it nor bring it back.
let mem: Unlocked | null = null
let loaded: Promise<void> | undefined
/** A restarted worker takes the state from storage.session: once, whatever number of messages woke it. */
function load(): Promise<void> {
  return (loaded ??= (async () => {
    const s = ext.storage.session ? (((await ext.storage.session.get('unlocked')).unlocked as Unlocked) ?? null) : null
    // a state kept by a build with one account has no account list: unlock again
    if (!mem && s && Array.isArray(s.accounts) && s.accounts.length && s.key) mem = s
  })())
}

async function getUnlocked(): Promise<Unlocked | null> {
  await load()
  const s = mem
  if (s && Date.now() - s.at > AUTO_LOCK_MS) {
    await lock()
    return null
  }
  if (s) {
    s.at = Date.now()
    await keep(s)
  }
  return s
}
/** Writes the unlocked state for a restarted worker, if it still is the unlocked state. */
async function keep(s: Unlocked) {
  if (mem === s && ext.storage.session) await ext.storage.session.set({ unlocked: s })
}
async function lock() {
  await load()
  const was = !!mem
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

/** A post-quantum key of the wallet: from the recovery phrase, or imported. */
interface KeyRef {
  index: number
  level: KeyLevel
  imported?: VaultAccount['imported']
}
type PqAccount = VaultAccount & { level: KeyLevel }
type ClassicAccount = VaultAccount & { imported: { type: 'classic' } }
const isPq = (a: VaultAccount): a is PqAccount => isKeyLevel(a.level)
const isClassic = (a: VaultAccount): a is ClassicAccount => a.imported?.type === 'classic'

const seedOf = (s: Unlocked) => unhex(s.seed)
function selectedAccount(s: Unlocked): VaultAccount {
  return s.accounts.find((a) => a.index === s.selected) ?? s.accounts[0]
}
function accountAt(s: Unlocked, index: unknown): VaultAccount {
  const a = index === undefined || index === null ? selectedAccount(s) : s.accounts.find((x) => x.index === Number(index))
  if (!a) throw new Error('No such account in this wallet')
  return a
}
/** The selected account, for what only a post-quantum key can do. */
function selectedPq(s: Unlocked): PqAccount {
  const a = selectedAccount(s)
  if (!isPq(a)) throw new Error(`${a.name} has an ordinary key (${a.level}): this needs a post-quantum account`)
  return a
}

// Derived keys, while unlocked. Memory only, cleared on lock; a restarted worker derives a key again when it signs.
const keyCache = new Map<string, AccountKeys>()
function keysOf(s: Unlocked, a: KeyRef): AccountKeys {
  const id = `${a.index}|${a.level}`
  let k = keyCache.get(`${s.seed}|${id}`)
  if (!k) {
    k = a.imported ? keysFromMaterial(unhex(a.imported.key), a.level) : accountKeys(seedOf(s), a.index, a.level)
    keyCache.set(`${s.seed}|${id}`, k)
    if (!s.pubs[id]) s.pubs[id] = hex(k.publicKey) // kept with the unlocked state at its next write
  }
  return k
}
/** Nothing derived from a removed key stays in memory. */
function forgetKeys(s: Unlocked, index: number) {
  for (const id of Object.keys(s.pubs)) if (id.startsWith(`${index}|`)) delete s.pubs[id]
  for (const id of [...keyCache.keys()]) if (id.startsWith(`${s.seed}|${index}|`)) keyCache.delete(id)
}
/** The account's public key: hex, or PUB_… of a classic key. From the unlocked state when it was derived before. */
function publicKeyOf(s: Unlocked, a: KeyRef | VaultAccount): string {
  const id = `${a.index}|${a.level}`
  if (a.imported?.type === 'classic') return (s.pubs[id] ??= classicPublicKey(a.imported.key))
  return s.pubs[id] ?? hex(keysOf(s, a as KeyRef).publicKey)
}
/**
 * The account's K1 key for the optional hybrid: from the recovery phrase, or the one imported with the account. An
 * account imported without one gets it from its own key, as the key kept in a page does (hybridKeyFromSeed).
 */
function hybridOf(s: Unlocked, a: KeyRef): PrivateKey {
  if (a.imported?.type === 'pq') return a.imported.k1 ? PrivateKey.from(a.imported.k1) : hybridKeyFromSeed(unhex(a.imported.key))
  return accountHybridKey(seedOf(s), a.index)
}
function accountView(s: Unlocked, a: VaultAccount): AccountView {
  const publicKey = publicKeyOf(s, a)
  const common = { publicKey, index: a.index, name: a.name, imported: !!a.imported }
  if (!isPq(a)) {
    const level = a.level as Exclude<VaultAccount['level'], KeyLevel>
    return { ...common, type: 'classic', scheme: 0, level, keyName: classicName(level), fingerprint: keyFingerprint(new TextEncoder().encode(publicKey)), hybridKey: '', legacyKey: legacyPublicKey(publicKey) }
  }
  return {
    ...common, type: 'pq', scheme: schemeOfLevel(a.level) as WalletAccount['scheme'], level: a.level, keyName: keyName(a.level),
    fingerprint: keyFingerprint(unhex(publicKey)), hybridKey: String(hybridOf(s, a).toPublic()),
  }
}
/** What a site sees of an account: its keys, not its name, its place in the wallet or where it came from. */
function walletAccount(s: Unlocked, a: VaultAccount): WalletAccount {
  const { index: _index, name: _name, imported: _imported, legacyKey: _legacy, ...rest } = accountView(s, a)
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
/** The app's copy has been compared with the browser's since the last change of either. */
let nativeChecked = false
const NO_APP = 'The Safari app of the wallet does not answer, so the wallet cannot tell whether it keeps a vault. Open the app once, then try again'

/**
 * The vault. In Safari there are two copies; the newer one counts (`rev`) and replaces the other. Without this a save
 * that the app missed would come back as an old vault, without the accounts imported since.
 */
async function getVault(): Promise<SealedVault | undefined> {
  const v = (await ext.storage.local.get('vault')).vault as SealedVault | undefined
  if (nativeChecked) return v
  const r = await native({ cmd: 'load' })
  if (nativeSend && !r) return v // ask again next time
  nativeChecked = true
  const saved = r?.vault as SealedVault | null | undefined
  if (saved && (!v || (saved.rev ?? 0) > (v.rev ?? 0))) {
    await ext.storage.local.set({ vault: saved })
    return saved
  }
  if (v && saved !== undefined && saved?.ct !== v.ct) nativeChecked = !!(await native({ cmd: 'save', vault: v }))
  return v
}
/** For making a new wallet: there must be no vault, and the app must have said so too. */
async function mustHaveNoVault() {
  if (await getVault()) throw new Error('A wallet already exists')
  if (!nativeChecked) throw new Error(NO_APP)
}
async function saveVault(sealed: SealedVault) {
  const before = (await ext.storage.local.get('vault')).vault as SealedVault | undefined
  const v = { ...sealed, rev: Math.max(Date.now(), (before?.rev ?? 0) + 1) }
  await ext.storage.local.set({ vault: v })
  nativeChecked = !nativeSend || !!(await native({ cmd: 'save', vault: v }))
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

// ---------- one change at a time ----------
// Reading something stored, changing it and writing it back must not overlap with another such change: the later write
// would undo the earlier one, and with it an imported key.
let queue: Promise<unknown> = Promise.resolve()
function exclusive<T>(job: () => Promise<T>): Promise<T> {
  const run = queue.then(job, job)
  queue = run.catch(() => undefined)
  return run
}

// ---------- sites ----------
// storage.local "connected": site origin -> indexes of the wallet accounts the site may see and ask to sign with.
// A wallet with one account kept `true` there: that was account 0.
async function sites(): Promise<Record<string, number[]>> {
  const raw = ((await ext.storage.local.get('connected')).connected as Record<string, true | number[]>) ?? {}
  return Object.fromEntries(Object.entries(raw).map(([origin, v]) => [origin, v === true ? [0] : Array.isArray(v) ? v.filter(Number.isInteger) : []]))
}
function changeSites(change: (m: Record<string, number[]>) => void): Promise<Record<string, number[]>> {
  return exclusive(async () => {
    const m = await sites()
    change(m)
    await ext.storage.local.set({ connected: Object.fromEntries(Object.entries(m).filter(([, v]) => v.length)) })
    return m
  })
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
  const { contents, key } = await openVaultWithKey(await mustHaveVault(), password)
  await load()
  mem = { seed: hex(seedFromMnemonic(contents.mnemonic)), key, accounts: accountsOf(contents), selected: selectedOf(contents), pubs: {}, at: Date.now() }
  await keep(mem)
  accountsChanged()
}
async function mustHaveVault(): Promise<SealedVault> {
  const v = await getVault()
  if (!v) throw new Error(nativeChecked ? 'No wallet yet' : NO_APP)
  return v
}

interface AccountList {
  accounts: VaultAccount[]
  /** Index of the account to show; the one shown now when missing */
  selected?: number
}
/**
 * Changes the wallet's account list: `change` gets the list as the vault has it at that moment, never an older one.
 * The vault is sealed again first (no password: the unlocked wallet keeps its key), then the unlocked state follows. A
 * list that could not be saved is not shown either.
 */
function changeAccounts(s: Unlocked, change: (accounts: VaultAccount[], nextImported: number) => AccountList): Promise<void> {
  return exclusive(async () => {
    if (mem !== s) throw new Error('Locked')
    const contents = await reopenVault(await mustHaveVault(), s.key)
    const { accounts, selected } = change(accountsOf(contents), nextImportedOf(contents))
    const next = withAccounts(contents, accounts, selected ?? selectedOf(contents))
    await saveVault(await resealVault(next, s.key))
    s.accounts = accountsOf(next)
    s.selected = selectedOf(next)
    await keep(s)
  })
}
/** The account of a list with this number; the list may have changed since the caller looked. */
function inList(accounts: VaultAccount[], index: number): VaultAccount {
  const a = accounts.find((x) => x.index === index)
  if (!a) throw new Error('That account is no longer in the wallet')
  return a
}
function nameIsFree(accounts: VaultAccount[], name: string) {
  if (accounts.some((a) => a.name === name)) throw new Error(`There is already an account named ${name}`)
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
    if (a.imported || !isPq(a)) {
      accounts.push(a) // not from the phrase
      continue
    }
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
  let index = 0
  while (s.accounts.some((a) => a.index === index)) index++
  const asked = typeof name === 'string' && name.trim() ? cleanAccountName(name) : undefined
  if (asked) nameIsFree(s.accounts, asked)
  // a phrase used before: this index may have an account with a key of another type
  const level = (await levelWithAccount(seedOf(s), index, new Set())) ?? DEFAULT_LEVEL
  await changeAccounts(s, (accounts) => {
    if (accounts.some((a) => a.index === index)) throw new Error('The account list has just changed: try again')
    if (asked) nameIsFree(accounts, asked)
    return { accounts: [...accounts, { index, name: asked ?? freeName(accounts), level }], selected: index }
  })
  accountsChanged()
  return accountView(s, inList(s.accounts, index))
}

/** Looks for the phrase's accounts again (after a restore that a network did not answer, or accounts made elsewhere). */
async function findAccounts(): Promise<{ added: number; changed: number; unanswered: string[] }> {
  const s = await mustBeUnlocked()
  const before = s.accounts
  const found = await discover(seedOf(s), before)
  const extra = found.accounts.filter((a) => !before.some((x) => x.index === a.index))
  const other = new Map(found.accounts.filter((a) => before.some((x) => x.index === a.index && x.level !== a.level)).map((a) => [a.index, a.level]))
  let added = 0, changed = 0
  if (extra.length || other.size) {
    // the search took seconds: what it found is merged into the list as it is now
    await changeAccounts(s, (now) => {
      const accounts = now.map((a) => {
        const level = a.imported ? undefined : other.get(a.index)
        if (level === undefined || level === a.level || a.level !== before.find((x) => x.index === a.index)?.level) return a
        changed++
        return { ...a, level }
      })
      for (const a of extra) {
        if (accounts.length >= MAX_ACCOUNTS || accounts.some((x) => x.index === a.index)) continue
        accounts.push({ ...a, name: freeName(accounts) })
        added++
      }
      return { accounts }
    })
    accountsChanged()
  }
  return { added, changed, unanswered: found.unanswered }
}

async function selectAccount(index: unknown) {
  const s = await mustBeUnlocked()
  const selected = accountAt(s, index).index
  await changeAccounts(s, (accounts) => ({ accounts, selected: inList(accounts, selected).index }))
  accountsChanged()
}

async function renameAccount(index: unknown, name: unknown) {
  const s = await mustBeUnlocked()
  const at = accountAt(s, index).index
  const label = cleanAccountName(String(name ?? ''))
  await changeAccounts(s, (accounts) => {
    inList(accounts, at)
    nameIsFree(accounts.filter((x) => x.index !== at), label)
    return { accounts: accounts.map((x) => (x.index === at ? { ...x, name: label } : x)) }
  })
}

/**
 * Takes the account off the list. The keys of an account from the recovery phrase stay in it: "Add account" brings it
 * back. The private key of an imported account is deleted with it.
 */
async function removeAccount(index: unknown) {
  const s = await mustBeUnlocked()
  const at = accountAt(s, index).index
  await changeAccounts(s, (accounts) => {
    inList(accounts, at)
    if (accounts.length < 2) throw new Error('A wallet has at least one account')
    return { accounts: accounts.filter((x) => x.index !== at) }
  })
  forgetKeys(s, at)
  await keep(s)
  await changeSites((m) => {
    for (const origin of Object.keys(m)) m[origin] = m[origin].filter((i) => i !== at)
  })
  accountsChanged()
}

// ---------- import and export ----------
/**
 * Adds an account with a private key of its own (any type the wallet knows), selected. `found`: the chain accounts the
 * key has on the networks that answered.
 */
async function importAccount(text: unknown, type: unknown, name: unknown): Promise<{ account: AccountView; found: { network: string; account: string }[] }> {
  const s = await mustBeUnlocked()
  if (s.accounts.length >= MAX_ACCOUNTS) throw new Error(`A wallet can have ${MAX_ACCOUNTS} accounts at most`)
  const chosen: KeyTypeId | undefined = isClassicType(type) ? type : isKeyLevel(Number(type)) ? (Number(type) as KeyLevel) : undefined
  const { level, imported } = parsePrivateKey(String(text ?? ''), chosen)
  const asked = typeof name === 'string' && name.trim() ? cleanAccountName(name) : undefined
  let index = -1
  await changeAccounts(s, (accounts, nextImported) => {
    const pub = imported.type === 'classic' ? classicPublicKey(imported.key) : hex(keysFromMaterial(unhex(imported.key), level as KeyLevel).publicKey)
    const same = accounts.find((a) => publicKeyOf(s, a) === pub)
    if (same) throw new Error(`This key is already in the wallet: ${same.name}`)
    if (asked) nameIsFree(accounts, asked)
    let label = asked
    for (let n = 1; !label || (!asked && accounts.some((a) => a.name === label)); n++) label = `Imported ${n}`
    index = nextImported
    return { accounts: [...accounts, { index, name: label, level, imported }], selected: index }
  })
  accountsChanged()
  const account = inList(s.accounts, index)
  const found: { network: string; account: string }[] = []
  await Promise.all(
    NETWORKS.map(async (n) => {
      if (!isClassic(account)) {
        const x = await within(chainAccountName(n, s, account))
        if (x) found.push({ network: n.id, account: x })
        return
      }
      const on = await within(classicOn(n, s, account))
      if (on?.use) await within(pinAccount(s, n, index, on.use))
      if (on?.authorities.length) found.push({ network: n.id, account: on.authorities[0].account })
    })
  )
  found.sort((a, b) => NETWORKS.findIndex((n) => n.id === a.network) - NETWORKS.findIndex((n) => n.id === b.network))
  return { account: accountView(s, inList(s.accounts, index)), found }
}

/** An account's private key, after the wallet password. */
async function exportAccount(index: unknown, password: string): Promise<ExportedKey[]> {
  const s = await mustBeUnlocked()
  await openVault(await mustHaveVault(), password)
  const a = accountAt(s, index)
  if (isClassic(a)) {
    const other = classicOtherForm(a.imported.key)
    return [{ label: `Private key (${classicName(a.level as 'K1')})`, value: a.imported.key, main: true }, ...(other ? [{ ...other, main: false }] : [])]
  }
  if (!isPq(a)) throw new Error('Unknown key type')
  return [
    { label: `Private key (${keyName(a.level)})`, value: pqKeyText(a.level, a.imported ? a.imported.key : hex(accountSeed(seedOf(s), a.index, a.level))), main: true },
    { label: 'Its K1 key, needed while the hybrid is on', value: String(hybridOf(s, a)), main: true },
  ]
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

// ---------- accounts with an ordinary key ----------
// The key stands in the account's own permissions. Nodes with account queries find them by key; others (Rust nodes
// today) cannot, and then the user names the account, which is checked against its permissions.
class NoLookup extends Error {}

const byUse = (p: string) => (p === 'active' ? 0 : p === 'owner' ? 1 : 2)
const sorted = (list: Authority[]) =>
  list.sort((a, b) => byUse(a.permission) - byUse(b.permission) || a.account.localeCompare(b.account) || a.permission.localeCompare(b.permission))

const statusOf = (e: unknown) => (e as { response?: { status?: number } }).response?.status

/** Every permission the key can act for alone, as the network's node finds them. */
async function authoritiesByKey(n: Network, publicKey: string): Promise<Authority[]> {
  let r: { accounts?: { account_name: string; permission_name: string; weight: number; threshold: number }[] }
  try {
    r = await client(n).call({ path: '/v1/chain/get_accounts_by_authorizers', params: { accounts: [], keys: [publicKey] } })
  } catch (e) {
    if (statusOf(e) !== undefined) throw new NoLookup() // the node answers, but not this
    throw e
  }
  if (!Array.isArray(r?.accounts)) throw new NoLookup()
  return sorted(r.accounts.filter((x) => x.weight >= x.threshold).map((x) => ({ account: String(x.account_name), permission: String(x.permission_name) })))
}

/** The permissions of one account that the key can act for alone. */
async function authoritiesIn(n: Network, account: string, publicKey: string): Promise<Authority[]> {
  // read as plain JSON: WharfKit cannot read an account that has an EM or ED key
  const r = await client(n).call<{ permissions?: { perm_name: string; required_auth: { threshold: number; keys: { key: string; weight: number }[] } }[] }>({
    path: '/v1/chain/get_account', params: { account_name: account },
  })
  const legacy = publicKey.startsWith('PUB_K1_') ? PublicKey.from(publicKey).toLegacyString('EOS') : publicKey
  const mine = (k: { key: string; weight: number }) => k.key === publicKey || k.key === legacy
  return sorted((r.permissions ?? []).filter((p) => p.required_auth.keys.some((k) => mine(k) && k.weight >= p.required_auth.threshold)).map((p) => ({ account, permission: p.perm_name })))
}

interface ClassicOn {
  authorities: Authority[]
  /** The account and permission the wallet uses; none until the user has chosen one of several accounts */
  use?: Authority
  noLookup?: boolean
  /** The one chosen before, which the key can no longer act for */
  lost?: Authority
}
const sameAuthority = (a: Authority, b: Authority) => a.account === b.account && a.permission === b.permission

/**
 * What a classic key controls on a network, and what the wallet uses there. Anyone can make an account with somebody
 * else's public key in it, and keep its owner permission. So the wallet takes an account by itself only while the key
 * is in no other one; after that it stays with the account it has, and asks when that one no longer takes the key.
 */
async function classicOn(n: Network, s: Unlocked, a: ClassicAccount): Promise<ClassicOn> {
  if (!n.emEd && (a.level === 'EM' || a.level === 'ED')) return { authorities: [] } // this chain has no such keys
  const pub = publicKeyOf(s, a)
  const chosen = a.imported.chain?.[n.id]
  let authorities: Authority[] = [], noLookup = false
  try {
    authorities = await authoritiesByKey(n, pub)
  } catch (e) {
    if (!(e instanceof NoLookup)) throw e
    noLookup = true
  }
  if (chosen) {
    if (!authorities.some((x) => sameAuthority(x, chosen))) {
      // the node's list may be empty or behind: the account itself says
      const own = await authoritiesIn(n, chosen.account, pub).catch((e) => {
        if (statusOf(e) === undefined) throw e
        return []
      })
      authorities = sorted([...authorities.filter((x) => x.account !== chosen.account), ...own])
    }
    return authorities.some((x) => sameAuthority(x, chosen)) ? { authorities, use: chosen, noLookup } : { authorities, noLookup, lost: chosen }
  }
  return { authorities, use: new Set(authorities.map((x) => x.account)).size === 1 ? authorities[0] : undefined, noLookup }
}

/** Keeps the account a classic key acts for on a network. `replace`: the user chose it; otherwise only a first one. */
function pinAccount(s: Unlocked, n: Network, index: number, use: Authority, replace = false): Promise<void> {
  return changeAccounts(s, (accounts) => {
    const a = inList(accounts, index)
    if (!isClassic(a)) throw new Error('The chain account of a post-quantum key is the one that registered it')
    if (a.imported.chain?.[n.id] && !replace) return { accounts }
    const imported = { ...a.imported, chain: { ...a.imported.chain, [n.id]: { account: use.account, permission: use.permission } } }
    return { accounts: accounts.map((x) => (x.index === index ? { ...x, imported } : x)) }
  })
}

/** The user's choice of the account (and permission) a classic key acts for on a network. */
async function setChainAccount(networkId: unknown, index: unknown, account: string, permission: unknown) {
  const s = await mustBeUnlocked()
  const n = networkOf(networkId)
  const a = accountAt(s, index)
  if (!isClassic(a)) throw new Error('The chain account of a post-quantum key is the one that registered it')
  if (!isName(account)) throw new Error('That is not an account name (1 to 12 characters: a–z, 1–5, dots)')
  const list = await authoritiesIn(n, account, publicKeyOf(s, a)).catch((e) => {
    if (statusOf(e) !== undefined) throw new Error(`There is no account ${account} on ${n.name}`)
    throw e
  })
  const use = permission ? list.find((x) => x.permission === permission) : list[0]
  if (!use) throw new Error(`This key cannot act for ${account}${permission ? `@${permission}` : ''} on ${n.name}`)
  await pinAccount(s, n, a.index, use, true)
  accountsChanged()
}

/** The wallet account's chain account on a network, or null; throws if the network does not say. */
async function chainAccountName(n: Network, s: Unlocked, a: VaultAccount): Promise<string | null> {
  if (isClassic(a)) return (await classicOn(n, s, a)).use?.account ?? null
  return (await accountForKey(n, publicKeyOf(s, a))) ?? null
}

/** Builds a transaction from the actions, signs it with a classic key and sends it. The account pays CPU and NET. */
async function transact(n: Network, a: ClassicAccount, as: Authority, actions: Pick<ActionJson, 'account' | 'name' | 'data'>[]): Promise<string> {
  const info = await client(n).v1.chain.get_info()
  const tx = Transaction.from({
    ...info.getTransactionHeader(120),
    actions: actions.map((x) => Action.from({ ...x, authorization: [{ actor: as.account, permission: as.permission }] })),
  })
  const signature = classicSign(a.imported.key, tx.signingDigest(info.chain_id).array)
  const id = String(tx.id)
  // plain JSON: WharfKit has no signature type for EM and ED
  const r = await client(n).call<{ transaction_id?: string }>({
    path: '/v1/chain/push_transaction',
    params: { signatures: [signature], compression: 'none', packed_context_free_data: '', packed_trx: Serializer.encode({ object: tx }).hexString },
  }).catch((e) => {
    const { details, response } = e as { details?: { message: string }[]; response?: { json?: { error?: unknown } } }
    if (response?.json?.error) throw new Error(`${n.name} refused the transaction: ${details?.[0]?.message || (e as Error).message}`)
    return undefined
  })
  // no word from the node is not a refusal: sending again could pay twice
  if (!r?.transaction_id) throw new Error(`${n.name} did not say whether it took the transaction. It may have gone through: check the balance before you send again. Transaction ${id}`)
  return id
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
  // pq_*: what sites made before classic keys expect, post-quantum accounts only. antelope_*: both kinds.
  const both = method.startsWith('antelope_')
  const mine = (s: Unlocked, l: number[] | undefined) => permitted(s, l).filter((a) => both || isPq(a))
  const answer = async (s: Unlocked, l: number[] | undefined): Promise<WalletAccount[] | SiteAccount[]> => {
    const accounts = mine(s, l)
    if (!both) return accounts.map((a) => walletAccount(s, a))
    const chainId = (params[0] as { chainId?: unknown } | undefined)?.chainId
    const n = chainId === undefined ? undefined : await networkForChain(String(chainId))
    return Promise.all(
      accounts.map(async (a): Promise<SiteAccount> => ({ ...walletAccount(s, a), authority: n && isClassic(a) ? (await within(classicOn(n, s, a)))?.use : undefined }))
    )
  }
  if (method === 'pq_accounts' || method === 'antelope_accounts') {
    const s = await getUnlocked()
    return s ? answer(s, list) : []
  }
  if (method === 'pq_requestAccounts' || method === 'antelope_requestAccounts') {
    let s = await getUnlocked()
    /** The wallet shows an account this site cannot use: the ones it has already, or a refusal that names nothing. */
    const unusable = (u: Unlocked) => {
      if (mine(u, list).length) return answer(u, list)
      throw new Error('This site takes only accounts with a post-quantum key: select one in the wallet and try again')
    }
    if (s && !both && !isPq(selectedAccount(s))) return unusable(s)
    // asks when the wallet is locked, and when the account the wallet shows is not one this site has
    if (!s || !list?.includes(s.selected)) {
      if (!(await getVault())) throw new Error('Create a wallet in the extension first')
      const shown = s ? selectedAccount(s) : undefined
      await askUser({
        id: crypto.randomUUID(), kind: 'connect', origin, locked: !s,
        walletAccount: shown?.name, fingerprint: s && shown ? accountView(s, shown).fingerprint : undefined,
        alsoConnected: s ? permitted(s, list).map((x) => x.name) : undefined,
      })
      const shownKey = s && shown ? publicKeyOf(s, shown) : undefined
      s = await getUnlocked()
      if (!s) throw new Error('The wallet is locked')
      // the account the window named, whatever the wallet shows by now; asked while locked: the one shown after unlocking
      const index = shown ? shown.index : s.selected
      const chosen = s.accounts.find((x) => x.index === index)
      if (!chosen || (shownKey && publicKeyOf(s, chosen) !== shownKey)) throw new Error('That account is no longer in the wallet, or its key has changed: try again')
      if (!both && !isPq(chosen)) return unusable(s)
      const m = await changeSites((x) => (x[origin] = [...new Set([...(x[origin] ?? []), index])]))
      return answer(s, m[origin])
    }
    return answer(s, list)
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
    const actions = await decodeActions(n, payload.actions)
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
    const signerOf = (s: Unlocked, row: KeyRow, allowed: number[]): PqAccount => {
      const a = s.accounts.filter(isPq).find((x) => allowed.includes(x.index) && Number(row.scheme) === schemeOfLevel(x.level) && row.pubkey.toLowerCase() === publicKeyOf(s, x))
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
    await keep(s) // keeps a public key derived just now
    return { signature: hex(signText(keys, text)), publicKey: hex(keys.publicKey), ...(hybridSignature ? { hybridSignature } : {}) }
  }
  if (method === 'antelope_signTransaction') {
    if (!list?.length) throw new Error('Not connected: call antelope_requestAccounts first')
    const p = params[0] as { chainId?: unknown; transaction?: unknown; publicKey?: unknown } | undefined
    if (typeof p?.chainId !== 'string' || !/^[0-9a-f]{64}$/.test(p.chainId)) throw new Error('bad chain id')
    if (typeof p.transaction !== 'string' || !/^([0-9a-f]{2})+$/.test(p.transaction) || p.transaction.length > 1 << 20) throw new Error('The transaction must be its packed bytes in hex')
    if (typeof p.publicKey !== 'string') throw new Error('publicKey: which account signs')
    const n = await networkForChain(p.chainId)
    let tx: Transaction
    try {
      tx = Serializer.decode({ data: p.transaction, type: Transaction })
    } catch {
      throw new Error('This is not a packed transaction')
    }
    // signed is what the window shows: bytes that decode to something else when written again are refused
    if (Serializer.encode({ object: tx }).hexString !== p.transaction) throw new Error('This is not a packed transaction')
    if (!tx.actions.length) throw new Error('The transaction has no actions')
    if (tx.context_free_actions.length) throw new Error('This wallet does not sign context-free actions')
    // the window does not show these, and no ordinary app uses them
    if (tx.delay_sec.toNumber() !== 0) throw new Error('This wallet does not sign delayed transactions')
    if (tx.transaction_extensions.length) throw new Error('This wallet does not sign transactions with extensions')
    const signerOf = (s: Unlocked, allowed: number[]): ClassicAccount => {
      const a = s.accounts.filter(isClassic).find((x) => allowed.includes(x.index) && publicKeyOf(s, x) === p.publicKey)
      if (!a) throw new Error('That key is not the key of an account connected to this site')
      return a
    }
    const s0 = await getUnlocked()
    const a0 = s0 ? signerOf(s0, list) : undefined
    const actions = await decodeActions(n, tx.actions.map((a) => ({
      account: String(a.account), name: String(a.name), data: a.data.hexString,
      authorization: a.authorization.map((l) => ({ actor: String(l.actor), permission: String(l.permission) })),
    })))
    const digest = tx.signingDigest(p.chainId).array
    await askUser({
      id: crypto.randomUUID(), kind: 'sign', transaction: true, origin, locked: !s0, network: n.name, expiration: String(tx.expiration), actions, text: hex(digest),
      walletAccount: a0?.name, fingerprint: s0 && a0 ? accountView(s0, a0).fingerprint : undefined,
    })
    const s = await getUnlocked()
    if (!s) throw new Error('The wallet is locked')
    const signer = signerOf(s, (await sites())[origin] ?? [])
    return { signature: classicSign(signer.imported.key, digest), publicKey: publicKeyOf(s, signer) }
  }
  throw new Error(`Unknown method ${method}`)
}

/** The actions as the approval window shows them, decoded with ABIs the wallet fetches itself. */
function decodeActions(n: Network, actions: ActionJson[]): Promise<NonNullable<ApprovalView['actions']>> {
  return Promise.all(
    actions.map(async (a) => {
      const base = { contract: a.account, action: a.name, authorization: a.authorization.map((l) => `${l.actor}@${l.permission}`).join(', ') || 'nobody' }
      try {
        const abi = await abiOf(n, a.account)
        const type = abi.actions.find((x) => String(x.name) === a.name)?.type
        if (!type) throw new Error('action not in the ABI')
        const decoded = Serializer.objectify(Serializer.decode({ data: a.data, type, abi }))
        // bytes the ABI does not account for (extra ones at the end, say) would be signed unseen
        const same = Serializer.encode({ object: decoded, type, abi }).hexString === a.data
        return same ? { ...base, decoded } : { ...base, decoded, raw: a.data, error: 'The data holds more than, or something else than, what is shown here. All of its bytes:' }
      } catch (e) {
        return { ...base, raw: a.data, error: `Could not decode: ${(e as Error).message}` }
      }
    })
  )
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
  if (hybrid && !hybrid.equals(hybridOf(s, a).toPublic())) throw new Error(`${account} uses another K1 key for the hybrid than this wallet's${a.imported ? ': import the account again, with both of its keys' : ''}`)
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
    throw new Error(`The relayer of ${n.name} did not answer (${(e as Error).message}). If the request reached it, it may still go through: look before you try again`)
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
  const a = selectedPq(s)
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
  await openVault(await mustHaveVault(), password) // the password, checked before anything goes on chain
  const a = selectedPq(s)
  // the new key comes from the recovery phrase, and an imported account is not in it
  if (a.imported) throw new Error('An imported account keeps its key type')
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
  await changeAccounts(s, (accounts) => ({ accounts: accounts.map((x) => (x.index === a.index ? { ...x, level } : x)) }))
  accountsChanged()
  return { switched, failed }
}

// ---------- sending tokens from the popup ----------
const isName = (x: string) => /^[a-z1-5.]{1,12}$/.test(x) && !x.endsWith('.')
async function activity(): Promise<ActivityItem[]> {
  return ((await ext.storage.local.get('activity')).activity as ActivityItem[] | undefined) ?? []
}

/** eosio.token::transfer from the selected account, as account@pq. `quantity` as the chain writes it: "1.0000 HORN". */
async function send(networkId: unknown, reviewed: { index: unknown; from: unknown; permission?: unknown }, to: string, quantity: string, memo: string): Promise<ActivityItem> {
  const s = await mustBeUnlocked()
  const n = networkOf(networkId)
  const a = accountAt(s, reviewed.index)
  if (!isName(to)) throw new Error('The recipient is not an account name (1 to 12 characters: a–z, 1–5, dots)')
  const m = /^(\d{1,15})(?:\.(\d{1,18}))? ([A-Z]{1,7})$/.exec(quantity)
  if (!m || !/[1-9]/.test(m[1] + (m[2] ?? ''))) throw new Error('The amount must be a number above zero')
  if (new TextEncoder().encode(memo).length > 256) throw new Error('The memo can have 256 bytes at most')
  const classic = isClassic(a) ? (await classicOn(n, s, a)).use : undefined
  const reg = isPq(a) ? await registeredOf(n, s, a) : undefined
  const from = reg?.account ?? classic?.account
  if (!from) throw new Error(`This key has no account on ${n.name}, or you have not chosen one yet`)
  // sent is what the user reviewed, or nothing
  if (from !== reviewed.from || (classic && classic.permission !== reviewed.permission)) throw new Error('The account has changed since you looked at the transfer: go back and check it again')
  if (to === from) throw new Error('That is this account itself')
  await client(n).call({ path: '/v1/chain/get_account', params: { account_name: to } }).catch(() => {
    throw new Error(`There is no account ${to} on ${n.name}`)
  })
  const actions = [{ account: 'eosio.token', name: 'transfer', data: await encode(n, 'eosio.token', 'transfer', { from, to, quantity, memo }) }]
  const transactionId = isClassic(a) ? await transact(n, a, classic!, actions) : await relay(n, s, a as PqAccount, reg!, actions)
  const item: ActivityItem = { time: Date.now(), network: n.id, from, to, quantity, memo, transactionId }
  await exclusive(async () => ext.storage.local.set({ activity: [item, ...(await activity())].slice(0, ACTIVITY_MAX) }))
  await keep(s)
  return item
}

/** Saves the vault of a new or restored wallet, unless there is one. */
function firstVault(v: SealedVault): Promise<void> {
  return exclusive(async () => {
    await mustHaveNoVault()
    await ext.storage.local.remove(['bioWeb', 'connected', 'activity']) // left from an earlier wallet: another password, other accounts
    await saveVault(v)
  })
}

// ---------- popup and approval window ----------
async function control(msg: Record<string, unknown>): Promise<unknown> {
  switch (msg.kind) {
    case 'state': {
      const s = await getUnlocked()
      const accounts = s ? s.accounts.map((a) => accountView(s, a)) : []
      if (s) await keep(s) // keeps the public keys derived for the list
      const hasVault = !!(await getVault())
      const state: WalletState = {
        hasVault, unlocked: !!s, accounts, account: s ? accounts.find((a) => a.index === selectedAccount(s).index) : undefined,
        sites: Object.entries(await sites()).map(([origin, list]): SiteView => ({ origin, accounts: list })),
        networks: NETWORKS, touchId: await bioStatus(),
        copyProblem: nativeChecked ? undefined : hasVault ? 'The Safari app of the wallet did not save its copy of the last change. Safari can lose the wallet when it restarts: open the app once, then this window again' : NO_APP,
      }
      return state
    }
    case 'newMnemonic':
      return { mnemonic: newMnemonic() }
    case 'create': {
      const mnemonic = normalizeMnemonic(String(msg.mnemonic))
      if (!isValidMnemonic(mnemonic)) throw new Error('Not a valid 24-word recovery phrase')
      await mustHaveNoVault()
      // a phrase the wallet has just made has no accounts anywhere; a restored one is searched for them
      const found: Found = msg.fresh
        ? { accounts: [{ index: 0, name: defaultAccountName(0), level: DEFAULT_LEVEL }], unanswered: [] }
        : await discover(seedFromMnemonic(mnemonic))
      const { vault } = await sealVaultWithKey(withAccounts({ mnemonic, accounts: [] }, found.accounts, found.accounts[0].index), String(msg.password))
      await firstVault(vault)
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
      return { mnemonic: (await openVault(await mustHaveVault(), String(msg.password))).mnemonic }
    }
    case 'importAccount':
      return importAccount(msg.key, msg.type, msg.name)
    case 'exportAccount':
      return exportAccount(msg.index, String(msg.password))
    case 'setChainAccount':
      await setChainAccount(msg.network, msg.index, String(msg.account ?? '').trim().toLowerCase(), msg.permission)
      return {}
    case 'backup': {
      // the password only proves that the user still knows it: without it the backup would be of no use
      await openVault(await mustHaveVault(), String(msg.password))
      return { backup: backupText(await mustHaveVault()) }
    }
    case 'restoreBackup': {
      const v = readBackup(String(msg.backup ?? '').trim())
      const contents = await openVault(v, String(msg.password))
      if (!isValidMnemonic(String(contents?.mnemonic))) throw new Error('This backup holds no wallet')
      await firstVault(v)
      await unlock(String(msg.password))
      return {}
    }
    case 'switchKey':
      return switchKey(Number(msg.level) as KeyLevel, String(msg.password))
    case 'touchIdUnlock':
      await bioUnlock()
      return {}
    case 'touchIdOn': {
      // Safari app; other browsers turn it on in bio.html (bioWebSave)
      // the password must open the vault before it is kept
      await openVault(await mustHaveVault(), String(msg.password))
      await nativeOrThrow({ cmd: 'bioSave', password: String(msg.password) })
      return {}
    }
    case 'touchIdOff':
      if (nativeSend) await nativeOrThrow({ cmd: 'bioDelete' })
      else await ext.storage.local.remove('bioWeb')
      return {}
    case 'checkPassword': {
      await openVault(await mustHaveVault(), String(msg.password))
      return {}
    }
    case 'bioWebGet':
      return await bioWeb()
    case 'bioWebSave': {
      // the encrypted password is kept only if the password itself opens the vault
      await openVault(await mustHaveVault(), String(msg.password))
      await ext.storage.local.set({ bioWeb: checkBioRecord(msg.record) })
      return {}
    }
    case 'disconnect': {
      // the whole site, or one account of it
      const origin = String(msg.origin)
      await changeSites((m) => (m[origin] = msg.index === undefined ? [] : (m[origin] ?? []).filter((i) => i !== Number(msg.index))))
      accountsChanged()
      return {}
    }
    case 'chainAccount': {
      const s = await mustBeUnlocked()
      const n = networkOf(msg.network)
      const a = accountAt(s, msg.index)
      const classic = isClassic(a) ? await classicOn(n, s, a) : undefined
      if (classic?.use && isClassic(a) && !a.imported.chain?.[n.id]) await pinAccount(s, n, a.index, classic.use)
      const account = classic ? (classic.use?.account ?? null) : await chainAccountName(n, s, a)
      const view: ChainAccountView = {
        account, network: n.name, hybrid: false, balances: [], core: await coreZero(n),
        ...(classic ? { permission: classic.use?.permission, authorities: classic.authorities, noLookup: classic.noLookup, lost: classic.lost } : {}),
      }
      if (account) {
        const [hybrid, balances] = await Promise.allSettled([classic ? undefined : hybridRow(n, account), balancesOf(n, account)])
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
      const names = await Promise.all(s.accounts.map((a) => within(chainAccountName(n, s, a))))
      await keep(s)
      return s.accounts.map((a, i) => ({ index: a.index, account: names[i] }))
    }
    case 'hybrid':
      return { hybrid: await setHybrid(msg.network, !!msg.on) }
    case 'send':
      return send(msg.network, { index: msg.index, from: msg.from, permission: msg.permission }, String(msg.to ?? '').trim(), String(msg.quantity ?? '').trim(), String(msg.memo ?? ''))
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
      const me = accountView(s, selectedPq(s))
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
