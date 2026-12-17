// The recovery phrase at rest: encrypted with a key derived from the user's password.
// scrypt (N = 2^15, r = 8, p = 1) -> 32-byte key -> AES-256-GCM with a random 12-byte nonce. Only this sealed
// object is ever written to the extension's storage.
//
// The vault also holds the list of the wallet's accounts (index, name, key type). Adding or renaming an account seals
// the vault again; so that this needs no password, an unlocked wallet keeps the vault's key (VaultKey) next to the seed
// and seals with the same key and salt and a new nonce (resealVault).
import { scrypt } from '@noble/hashes/scrypt.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

export interface SealedVault {
  version: 1
  kdf: { name: 'scrypt'; N: number; r: number; p: number; salt: string }
  cipher: { name: 'AES-GCM'; iv: string }
  ct: string
}

type Level = 44 | 65 | 512 | 1024

export interface VaultContents {
  mnemonic: string
  /** Accounts the user has added, by index, in the order the wallet lists them. */
  accounts: number[]
  /**
   * Key type of an account that has no entry in `levels`: 44 / 65 (ML-DSA), 512 / 1024 (Falcon). Missing in vaults
   * made before ML-DSA-65: those keep ML-DSA-44.
   */
  level?: Level
  /** Key type by account index, since the wallet has several accounts. */
  levels?: Record<string, Level>
  /** Account names by account index; "Account <index + 1>" when missing. */
  names?: Record<string, string>
  /** Index of the account the wallet shows; the first one when missing. */
  selected?: number
}

/** One account of the wallet: its place in the recovery phrase's key sequence, its name and its key type. */
export interface VaultAccount {
  index: number
  name: string
  level: Level
}

/** The vault's AES key with the scrypt parameters it came from: what an unlocked wallet keeps to seal the vault again. */
export interface VaultKey {
  /** 32 bytes, hex */
  raw: string
  kdf: SealedVault['kdf']
}

export const MAX_ACCOUNTS = 50
export const MAX_NAME_LENGTH = 32

export function defaultAccountName(index: number): string {
  return `Account ${index + 1}`
}

/** A name as the wallet keeps it: trimmed, inner spaces single, 1 to 32 characters. */
export function cleanAccountName(name: string): string {
  const n = String(name ?? '').replace(/\s+/g, ' ').trim()
  if (!n) throw new Error('Give the account a name')
  if ([...n].length > MAX_NAME_LENGTH) throw new Error(`An account name can have ${MAX_NAME_LENGTH} characters at most`)
  return n
}

/** The accounts of a vault, also of one made when the wallet had a single account. */
export function accountsOf(c: VaultContents): VaultAccount[] {
  const seen = new Set<number>()
  const indexes = (Array.isArray(c.accounts) && c.accounts.length ? c.accounts : [0]).filter(
    (i) => Number.isInteger(i) && i >= 0 && i <= 999 && !seen.has(i) && !!seen.add(i)
  )
  return (indexes.length ? indexes : [0]).map((index) => ({
    index,
    name: c.names?.[index] ?? defaultAccountName(index),
    level: c.levels?.[index] ?? c.level ?? 44,
  }))
}

/** The index of the account the wallet shows: `selected` if that account is still there, else the first. */
export function selectedOf(c: VaultContents): number {
  const accounts = accountsOf(c)
  return accounts.some((a) => a.index === c.selected) ? (c.selected as number) : accounts[0].index
}

/** Vault contents with this account list. `level` keeps the first account's type, for a build without `levels`. */
export function withAccounts(c: VaultContents, accounts: VaultAccount[], selected: number): VaultContents {
  if (!accounts.length) throw new Error('A wallet has at least one account')
  if (accounts.length > MAX_ACCOUNTS) throw new Error(`A wallet can have ${MAX_ACCOUNTS} accounts at most`)
  return {
    mnemonic: c.mnemonic,
    accounts: accounts.map((a) => a.index),
    level: accounts[0].level,
    levels: Object.fromEntries(accounts.map((a) => [a.index, a.level])),
    names: Object.fromEntries(accounts.map((a) => [a.index, a.name])),
    selected: accounts.some((a) => a.index === selected) ? selected : accounts[0].index,
  }
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b))
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

function deriveRaw(password: string, salt: Uint8Array, N: number, r: number, p: number): Uint8Array {
  if (password.length < 8) throw new Error('Use a password of at least 8 characters')
  return scrypt(utf8ToBytes(password.normalize('NFKC')), salt, { N, r, p, dkLen: 32 })
}

function importKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', new Uint8Array(raw), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}

async function sealWith(contents: VaultContents, raw: Uint8Array, kdf: SealedVault['kdf']): Promise<SealedVault> {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await importKey(raw), utf8ToBytes(JSON.stringify(contents))))
  return { version: 1, kdf, cipher: { name: 'AES-GCM', iv: b64(iv) }, ct: b64(ct) }
}

function checkFormat(v: SealedVault) {
  if (v?.version !== 1 || v.kdf?.name !== 'scrypt' || v.cipher?.name !== 'AES-GCM') throw new Error('Unknown vault format')
}

/** Seals with a new salt, and gives the key too, for sealing again while the wallet stays unlocked. */
export async function sealVaultWithKey(contents: VaultContents, password: string): Promise<{ vault: SealedVault; key: VaultKey }> {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const kdf: SealedVault['kdf'] = { name: 'scrypt', N: 1 << 15, r: 8, p: 1, salt: b64(salt) }
  const raw = deriveRaw(password, salt, kdf.N, kdf.r, kdf.p)
  return { vault: await sealWith(contents, raw, kdf), key: { raw: bytesToHex(raw), kdf } }
}

export async function sealVault(contents: VaultContents, password: string): Promise<SealedVault> {
  return (await sealVaultWithKey(contents, password)).vault
}

/** Seals again with the key an unlocked wallet kept: same password, same salt, a new nonce. */
export async function resealVault(contents: VaultContents, key: VaultKey): Promise<SealedVault> {
  if (key?.kdf?.name !== 'scrypt' || !/^[0-9a-f]{64}$/.test(key.raw ?? '')) throw new Error('No vault key')
  return sealWith(contents, hexToBytes(key.raw), key.kdf)
}

export async function openVaultWithKey(v: SealedVault, password: string): Promise<{ contents: VaultContents; key: VaultKey }> {
  checkFormat(v)
  const raw = deriveRaw(password, unb64(v.kdf.salt), v.kdf.N, v.kdf.r, v.kdf.p)
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.cipher.iv) }, await importKey(raw), unb64(v.ct))
  } catch {
    throw new Error('Wrong password')
  }
  return { contents: JSON.parse(new TextDecoder().decode(plain)) as VaultContents, key: { raw: bytesToHex(raw), kdf: v.kdf } }
}

/** Opens with the key an unlocked wallet kept (the vault must be the one that key came from). */
export async function reopenVault(v: SealedVault, key: VaultKey): Promise<VaultContents> {
  checkFormat(v)
  if (key?.kdf?.name !== 'scrypt' || !/^[0-9a-f]{64}$/.test(key.raw ?? '') || key.kdf.salt !== v.kdf.salt) throw new Error('Unlock the wallet again')
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.cipher.iv) }, await importKey(hexToBytes(key.raw)), unb64(v.ct))
    return JSON.parse(new TextDecoder().decode(plain)) as VaultContents
  } catch {
    throw new Error('Unlock the wallet again')
  }
}

export async function openVault(v: SealedVault, password: string): Promise<VaultContents> {
  return (await openVaultWithKey(v, password)).contents
}
