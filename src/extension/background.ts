// Background worker: the only place the unlocked key exists. Pages reach it through the content script; the
// popup and the approval window talk to it directly. It signs only after the user approves in its own window,
// and it builds the signed text itself from the payload (never from text a page supplies).
import { ABI, APIClient, Checksum256, FetchProvider, PublicKey, Serializer } from '@wharfkit/antelope'
import { sha256 } from '@noble/hashes/sha2.js'

import {
  accountHybridKey,
  accountKeys,
  checkPayload,
  DEFAULT_LEVEL,
  isKeyLevel,
  isValidMnemonic,
  KEY_LEVELS,
  keyFingerprint,
  keyName,
  newMnemonic,
  normalizeMnemonic,
  openVault,
  payloadSigningText,
  schemeOfLevel,
  sealVault,
  seedFromMnemonic,
  signHybrid,
  signText,
  type AccountKeys,
  type KeyLevel,
  type PqPayload,
  type SealedVault,
} from '../core/index.js'
import { NETWORKS, ext, hex, type ApprovalView, type BioStatus, type ChainAccountView, type Network, type WalletAccount } from './shared.js'
import type { BioRecord } from './webauthn.js'

const AUTO_LOCK_MS = 15 * 60 * 1000

// ---------- unlocked state: memory only (storage.session is never written to disk) ----------
interface Unlocked {
  seed: string // BIP-39 seed, hex
  account: number
  /** Key type of the vault's keys: 44 / 65 (ML-DSA), 512 / 1024 (Falcon) */
  level: KeyLevel
  at: number
}
let mem: Unlocked | null = null

async function getUnlocked(): Promise<Unlocked | null> {
  let s = mem
  if (!s && ext.storage.session) s = ((await ext.storage.session.get('unlocked')).unlocked as Unlocked) ?? null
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
  mem = null
  keyCache.clear()
  if (ext.storage.session) await ext.storage.session.remove('unlocked')
}

// Derived keys, while unlocked: Falcon key generation takes ~0.1 s (512) to ~0.4 s (1024), and the popup asks for the
// key on every refresh. Memory only, cleared on lock; a restarted worker derives them again.
const keyCache = new Map<string, AccountKeys>()
function keysOf(s: Unlocked, level: KeyLevel = s.level ?? 44): AccountKeys {
  const id = `${s.seed}|${s.account}|${level}`
  let k = keyCache.get(id)
  if (!k) {
    const seed = Uint8Array.from(s.seed.match(/../g)!, (h) => parseInt(h, 16))
    keyCache.set(id, (k = accountKeys(seed, s.account, level)))
  }
  return k
}
/** The account's K1 key for the optional hybrid, from the same recovery phrase. */
function hybridOf(s: Unlocked) {
  return accountHybridKey(Uint8Array.from(s.seed.match(/../g)!, (h) => parseInt(h, 16)), s.account)
}
function walletAccount(s: Unlocked): WalletAccount {
  const { publicKey, level } = keysOf(s)
  return {
    publicKey: hex(publicKey), scheme: schemeOfLevel(level) as WalletAccount['scheme'], level, keyName: keyName(level), fingerprint: keyFingerprint(publicKey),
    hybridKey: String(hybridOf(s).toPublic()),
  }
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

async function connected(): Promise<Record<string, true>> {
  return ((await ext.storage.local.get('connected')).connected as Record<string, true>) ?? {}
}

async function unlock(password: string) {
  const v = await getVault()
  if (!v) throw new Error('No wallet yet')
  const c = await openVault(v, password)
  await setUnlocked({ seed: hex(seedFromMnemonic(c.mnemonic)), account: c.accounts[0] ?? 0, level: c.level ?? 44, at: Date.now() })
}

/**
 * The key type for a new or restored wallet: the first type (ML-DSA-65, ML-DSA-44, Falcon-512, Falcon-1024) whose key
 * from this phrase already has an account on a network the wallet can reach, so restoring a phrase finds its account
 * whatever type it was switched to; ML-DSA-65 if none has one.
 */
async function levelForPhrase(mnemonic: string): Promise<KeyLevel> {
  const seed = seedFromMnemonic(mnemonic)
  for (const level of KEY_LEVELS) {
    const pub = hex(accountKeys(seed, 0, level).publicKey)
    for (const n of NETWORKS) {
      try {
        if (await accountForKey(n, pub)) return level
      } catch {
        // network unreachable: nothing found there
      }
    }
  }
  return DEFAULT_LEVEL
}

// ---------- networks ----------
const chainIds = new Map<string, string>() // network id -> chain id
const clients = new Map<string, APIClient>()
// A service worker has no window: hand WharfKit the worker's own fetch
const client = (n: Network) =>
  clients.get(n.id) ?? clients.set(n.id, new APIClient({ provider: new FetchProvider(n.api, { fetch: globalThis.fetch.bind(globalThis) }) })).get(n.id)!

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
  const conn = await connected()
  if (method === 'pq_accounts') {
    const s = await getUnlocked()
    return conn[origin] && s ? [walletAccount(s)] : []
  }
  if (method === 'pq_requestAccounts') {
    let s = await getUnlocked()
    if (!conn[origin] || !s) {
      const v = await getVault()
      if (!v) throw new Error('Create a wallet in the extension first')
      await askUser({ id: crypto.randomUUID(), kind: 'connect', origin, locked: !s, fingerprint: s ? walletAccount(s).fingerprint : undefined })
      await ext.storage.local.set({ connected: { ...(await connected()), [origin]: true } })
      s = await getUnlocked()
      if (!s) throw new Error('The wallet is locked')
    }
    return [walletAccount(s)]
  }
  if (method === 'pq_signActions') {
    if (!conn[origin]) throw new Error('Not connected: call pq_requestAccounts first')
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
    const s0 = await getUnlocked()
    await askUser({
      id: crypto.randomUUID(), kind: 'sign', origin, locked: !s0, network: n.name, account: `${payload.account}@${n.permission}`,
      nonce: payload.nonce, expiration: payload.expiration, actions, text, hybrid: !!hybridKey,
    })
    const s = await getUnlocked()
    if (!s) throw new Error('The wallet is locked')
    const keys = keysOf(s)
    const row = await keyRow(n, payload.account)
    if (!row || Number(row.scheme) !== Number(registered.scheme) || row.scheme !== schemeOfLevel(keys.level) || row.pubkey.toLowerCase() !== hex(keys.publicKey)) {
      throw new Error(`${payload.account} is not registered with this wallet's key on ${n.name}`)
    }
    let hybridSignature: string | undefined
    if (hybridKey) {
      const k1 = hybridOf(s)
      if (!k1.toPublic().equals(hybridKey)) throw new Error(`${payload.account} uses another K1 key for the hybrid than this wallet's`)
      hybridSignature = String(signHybrid(k1, text))
    }
    return { signature: hex(signText(keys, text)), publicKey: hex(keys.publicKey), ...(hybridSignature ? { hybridSignature } : {}) }
  }
  throw new Error(`Unknown method ${method}`)
}

// ---------- the optional K1 hybrid, switched from the popup ----------
// pqauth::regkey with the same ML-DSA key and hybrid_key = this wallet's K1 key (on) or null (off), sent through
// pqauth::exec and the network's relayer. Signed with the ML-DSA key, and with the K1 key while the hybrid is on.
async function setHybrid(networkId: string, on: boolean): Promise<boolean> {
  const s = await getUnlocked()
  if (!s) throw new Error('Locked')
  const n = NETWORKS.find((x) => x.id === networkId) ?? NETWORKS[0]
  const me = walletAccount(s)
  const account = await accountForKey(n, me.publicKey)
  if (!account) throw new Error(`This key has no account on ${n.name} yet`)
  const row = (await keyRow(n, account))!
  const current = await hybridRow(n, account)
  const k1 = hybridOf(s)
  if (on ? current?.equals(k1.toPublic()) : !current) return on
  if (current && !current.equals(k1.toPublic())) throw new Error(`${account} uses another K1 key for the hybrid than this wallet's`)
  const abi = await abiOf(n, n.contract)
  const data = Serializer.encode({ object: { account, scheme: row.scheme, pubkey: row.pubkey, hybrid_key: on ? String(k1.toPublic()) : null }, type: 'regkey', abi }).hexString
  const chainId = String((await client(n).v1.chain.get_info()).chain_id)
  const payload: PqPayload = {
    chainId, contract: n.contract, account, nonce: Number(row.nonce),
    expiration: new Date(Date.now() + 120_000).toISOString().slice(0, 19),
    actions: [{ account: n.contract, name: 'regkey', authorization: [{ actor: account, permission: n.permission }], data }],
  }
  const text = payloadSigningText(payload, Number(row.scheme))
  const r = await fetch(`${n.relayer.replace(/\/$/, '')}/exec`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      account, nonce: payload.nonce, expiration: payload.expiration, actions: payload.actions, sig: hex(signText(keysOf(s), text)),
      ...(current ? { hybrid_sig: String(signHybrid(k1, text)) } : {}),
    }),
  })
  const j = (await r.json().catch(() => ({}))) as { transaction_id?: string; error?: string }
  if (!j.transaction_id) throw new Error(`Relayer: ${j.error ?? r.status}`)
  return on
}

// ---------- switching the key type (ML-DSA-44 / 65, Falcon-512 / 1024) ----------
// On every network where one of this phrase's keys has an account: pqauth::regkey(account, new scheme, new key), sent
// through pqauth::exec and the network's relayer, signed with the key registered now (and the K1 key while the hybrid
// is on). hybrid_key repeats the account's current setting: WharfKit writes a left-out binary extension as null, which
// pqauth reads as "hybrid off". Then the vault remembers the new type, so the password
// is needed to re-seal it. A network that fails can be switched later by running the same switch again.
async function rotateKey(n: Network, s: Unlocked, account: string, from: AccountKeys, to: AccountKeys): Promise<void> {
  const row = await keyRow(n, account)
  if (!row || row.pubkey.toLowerCase() !== hex(from.publicKey)) throw new Error(`${account} is not registered with this wallet's key`)
  const current = await hybridRow(n, account)
  const k1 = hybridOf(s)
  if (current && !current.equals(k1.toPublic())) throw new Error(`${account} uses another K1 key for the hybrid than this wallet's`)
  const abi = await abiOf(n, n.contract)
  const data = Serializer.encode({
    object: { account, scheme: schemeOfLevel(to.level), pubkey: hex(to.publicKey), hybrid_key: current ? String(current) : null },
    type: 'regkey', abi,
  }).hexString
  const chainId = String((await client(n).v1.chain.get_info()).chain_id)
  const payload: PqPayload = {
    chainId, contract: n.contract, account, nonce: Number(row.nonce),
    expiration: new Date(Date.now() + 120_000).toISOString().slice(0, 19),
    actions: [{ account: n.contract, name: 'regkey', authorization: [{ actor: account, permission: n.permission }], data }],
  }
  const text = payloadSigningText(payload, Number(row.scheme))
  const r = await fetch(`${n.relayer.replace(/\/$/, '')}/exec`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      account, nonce: payload.nonce, expiration: payload.expiration, actions: payload.actions, sig: hex(signText(from, text)),
      ...(current ? { hybrid_sig: String(signHybrid(k1, text)) } : {}),
    }),
  })
  const j = (await r.json().catch(() => ({}))) as { transaction_id?: string; error?: string }
  if (!j.transaction_id) throw new Error(`relayer: ${j.error ?? r.status}`)
  // the relayer's node answers before the block: wait until the chain shows the new key
  for (let i = 0; i < 20; i++) {
    const now = await keyRow(n, account).catch(() => undefined)
    if (now && now.pubkey.toLowerCase() === hex(to.publicKey)) return
    await new Promise((ok) => setTimeout(ok, 750))
  }
  throw new Error('sent, but the new key is not on chain yet; look again in a minute')
}

async function switchKey(level: KeyLevel, password: string): Promise<{ switched: string[]; failed: string[] }> {
  const s = await getUnlocked()
  if (!s) throw new Error('Locked')
  if (!isKeyLevel(level)) throw new Error('Unknown key type')
  const v = await getVault()
  if (!v) throw new Error('No wallet yet')
  const contents = await openVault(v, password) // the password, checked before anything goes on chain
  const to = keysOf(s, level)
  const switched: string[] = [], failed: string[] = []
  for (const n of NETWORKS) {
    try {
      if (await accountForKey(n, hex(to.publicKey))) {
        switched.push(`${n.name}: already ${keyName(level)}`)
        continue
      }
      for (const from of KEY_LEVELS.filter((l) => l !== level).map((l) => keysOf(s, l))) {
        const account = await accountForKey(n, hex(from.publicKey))
        if (!account) continue
        try {
          await rotateKey(n, s, account, from, to)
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
  await saveVault(await sealVault({ ...contents, level }, password))
  await setUnlocked({ ...s, level, at: Date.now() })
  return { switched, failed }
}

// ---------- popup and approval window ----------
async function control(msg: Record<string, unknown>): Promise<unknown> {
  switch (msg.kind) {
    case 'state': {
      const s = await getUnlocked()
      return {
        hasVault: !!(await getVault()), unlocked: !!s, account: s ? walletAccount(s) : undefined,
        connected: Object.keys(await connected()), networks: NETWORKS, touchId: await bioStatus(),
      }
    }
    case 'newMnemonic':
      return { mnemonic: newMnemonic() }
    case 'create': {
      const mnemonic = normalizeMnemonic(String(msg.mnemonic))
      if (!isValidMnemonic(mnemonic)) throw new Error('Not a valid 24-word recovery phrase')
      if (await getVault()) throw new Error('A wallet already exists')
      const level = await levelForPhrase(mnemonic)
      await ext.storage.local.remove('bioWeb') // a Touch ID record left from an earlier wallet holds another password
      await saveVault(await sealVault({ mnemonic, accounts: [0], level }, String(msg.password)))
      await unlock(String(msg.password))
      return {}
    }
    case 'unlock':
      await unlock(String(msg.password))
      return {}
    case 'lock':
      await lock()
      return {}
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
      const c = await connected()
      delete c[String(msg.origin)]
      await ext.storage.local.set({ connected: c })
      return {}
    }
    case 'chainAccount': {
      const s = await getUnlocked()
      if (!s) throw new Error('Locked')
      const n = NETWORKS.find((x) => x.id === msg.network) ?? NETWORKS[0]
      const account = (await accountForKey(n, walletAccount(s).publicKey)) ?? null
      const view: ChainAccountView = { account, network: n.name, hybrid: false, balances: [], core: await coreZero(n) }
      if (account) {
        const [hybrid, balances] = await Promise.allSettled([hybridRow(n, account), balancesOf(n, account)])
        view.hybrid = hybrid.status === 'fulfilled' && !!hybrid.value
        if (balances.status === 'fulfilled') view.balances = balances.value
        else view.balanceError = String((balances.reason as Error)?.message ?? balances.reason)
      }
      return view
    }
    case 'hybrid':
      return { hybrid: await setHybrid(String(msg.network), !!msg.on) }
    case 'faucet': {
      const s = await getUnlocked()
      if (!s) throw new Error('Locked')
      const n = NETWORKS.find((x) => x.id === msg.network) ?? NETWORKS[0]
      if (!n.faucet) throw new Error(`${n.name} has no faucet`)
      const r = await fetch(`${n.faucet}/enroll`, { method: 'POST', body: JSON.stringify({ scheme: walletAccount(s).scheme, pubkey: walletAccount(s).publicKey }) })
      const j = (await r.json()) as { account?: string; error?: string }
      if (!j.account) throw new Error(j.error ?? `faucet answered ${r.status}`)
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
