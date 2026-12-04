import { WalletPluginMetadata, type LoginContext, type WalletPluginLoginResponse } from '@wharfkit/session'
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

import { PqWalletPlugin, type PqPluginOptions } from './common.js'

/** Where the browser key's 32-byte seed lives. The ML-DSA-44 key is rebuilt from it exactly. */
export interface PqKeyStore {
  load(): Promise<Uint8Array | null>
  save(seed: Uint8Array): Promise<void>
  clear(): Promise<void>
}

/** For tests and server-side use: the seed lives only in memory. */
export class MemoryKeyStore implements PqKeyStore {
  private seed: Uint8Array | null = null
  async load() {
    return this.seed
  }
  async save(seed: Uint8Array) {
    this.seed = seed.slice()
  }
  async clear() {
    this.seed = null
  }
}

/**
 * The seed in IndexedDB, encrypted with AES-GCM under a non-extractable WebCrypto key kept beside it: the stored
 * bytes alone do not reveal the seed, and scripts can use the wrapping key but not read it. A script running in the
 * same page can still ask for signatures, as with any browser wallet. Clearing site data deletes the key.
 */
export class IndexedDbKeyStore implements PqKeyStore {
  constructor(private readonly dbName = 'alcor-pq-wallet') {}

  private open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1)
      req.onupgradeneeded = () => req.result.createObjectStore('kv')
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => reject(req.error)
    })
  }

  private async run<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
    const db = await this.open()
    try {
      return await new Promise<T | undefined>((resolve, reject) => {
        const tx = db.transaction('kv', mode)
        const req = fn(tx.objectStore('kv'))
        tx.oncomplete = () => resolve(req ? req.result : undefined)
        tx.onerror = () => reject(tx.error)
      })
    } finally {
      db.close()
    }
  }

  async load(): Promise<Uint8Array | null> {
    const wrap = await this.run<CryptoKey>('readonly', (s) => s.get('wrap'))
    const box = await this.run<{ iv: Uint8Array; ct: ArrayBuffer }>('readonly', (s) => s.get('seed'))
    if (!wrap || !box) return null
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(box.iv) }, wrap, box.ct))
  }

  async save(seed: Uint8Array): Promise<void> {
    const wrap = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrap, new Uint8Array(seed))
    await this.run('readwrite', (s) => {
      s.put(wrap, 'wrap')
      s.put({ iv, ct }, 'seed')
    })
  }

  async clear(): Promise<void> {
    await this.run('readwrite', (s) => s.clear())
  }
}

export interface WalletPluginPqBrowserOptions extends PqPluginOptions {
  /** Where the seed is kept. Default: IndexedDbKeyStore. */
  keyStore?: PqKeyStore
}

interface BrowserSessionData {
  publicKey: string
}

/** An ML-DSA-44 key kept in this browser (pqauth scheme 1). Nothing to install. */
export class WalletPluginPqBrowser extends PqWalletPlugin {
  readonly metadata = WalletPluginMetadata.from({
    name: 'Post-quantum key in this browser',
    description: 'An ML-DSA-44 key kept in this browser; actions go through pqauth and a relayer',
  })

  private readonly store: PqKeyStore

  constructor(options: WalletPluginPqBrowserOptions) {
    super(options)
    this.store = options.keyStore ?? new IndexedDbKeyStore()
  }

  get id() {
    return 'alcor-pq-browser'
  }

  /** This browser's ML-DSA-44 public key (1,312 bytes). Makes the key on first use. */
  async publicKey(): Promise<Uint8Array> {
    let seed = await this.store.load()
    if (!seed) {
      seed = crypto.getRandomValues(new Uint8Array(32))
      await this.store.save(seed)
    }
    return ml_dsa44.keygen(seed).publicKey
  }

  async login(context: LoginContext): Promise<WalletPluginLoginResponse> {
    const publicKey = await this.publicKey()
    const response = await this.loginWithKey(context, publicKey)
    const data: BrowserSessionData = { publicKey: bytesToHex(publicKey) }
    this.data = { ...data }
    return response
  }

  protected async signText(text: string): Promise<Uint8Array> {
    const { publicKey } = this.data as Partial<BrowserSessionData>
    const seed = await this.store.load()
    if (!seed || typeof publicKey !== 'string') throw new Error('This browser has no post-quantum key for this session. Log in again')
    const keys = ml_dsa44.keygen(seed)
    if (bytesToHex(keys.publicKey) !== publicKey) throw new Error("This browser's key is not the one this session logged in with")
    return ml_dsa44.sign(utf8ToBytes(text), keys.secretKey)
  }
}
