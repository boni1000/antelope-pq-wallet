// The recovery phrase at rest: encrypted with a key derived from the user's password.
// scrypt (N = 2^15, r = 8, p = 1) -> 32-byte key -> AES-256-GCM with a random 12-byte nonce. Only this sealed
// object is ever written to the extension's storage.
//
// The vault also holds the list of the wallet's accounts (index, name, key type). Adding or renaming an account seals
// the vault again; so that this needs no password, an unlocked wallet keeps the vault's key (VaultKey) next to the seed
// and seals with the same key and salt and a new nonce (resealVault).
import { scrypt } from '@noble/hashes/scrypt.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

import { classicTypeOf, type ClassicType } from './classic.js'
import type { ImportedKey } from './private-keys.js'

export interface SealedVault {
  version: 1
  /** When it was saved (ms), always higher than the one before: tells which of two copies is newer */
  rev?: number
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
  /** Private keys of imported accounts, by index (from IMPORTED_FROM): the recovery phrase does not give them. */
  imported?: Record<string, ImportedKey>
  /** The number the next imported account gets. Never given twice, so nothing kept by number can meet another key. */
  nextImported?: number
}

/**
 * One account of the wallet: its number, its name and its key type. Numbers below IMPORTED_FROM are places in the
 * recovery phrase's key sequence; an imported account has a number from there on, and carries its own private key.
 */
export interface VaultAccount {
  index: number
  name: string
  level: Level | ClassicType
  imported?: ImportedKey
}

/** The vault's AES key with the scrypt parameters it came from: what an unlocked wallet keeps to seal the vault again. */
export interface VaultKey {
  /** 32 bytes, hex */
  raw: string
  kdf: SealedVault['kdf']
}

export const MAX_ACCOUNTS = 50
/** The first number of imported accounts. */
export const IMPORTED_FROM = 1000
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
    (i) => Number.isInteger(i) && i >= 0 && (i < IMPORTED_FROM || !!c.imported?.[i]) && !seen.has(i) && !!seen.add(i)
  )
  return (indexes.length ? indexes : [0]).map((index) => {
    const imported = index < IMPORTED_FROM ? undefined : c.imported![index]
    return {
      index,
      name: c.names?.[index] ?? defaultAccountName(index),
      level: imported?.type === 'classic' ? classicTypeOf(imported.key) : (c.levels?.[index] ?? c.level ?? 44),
      ...(imported ? { imported } : {}),
    }
  })
}

/** The index of the account the wallet shows: `selected` if that account is still there, else the first. */
export function selectedOf(c: VaultContents): number {
  const accounts = accountsOf(c)
  return accounts.some((a) => a.index === c.selected) ? (c.selected as number) : accounts[0].index
}

/** The number the next imported account gets. */
export function nextImportedOf(c: VaultContents): number {
  return Math.max(IMPORTED_FROM, Number.isInteger(c.nextImported) ? (c.nextImported as number) : 0, ...(c.accounts ?? []).map((i) => i + 1))
}

/** Vault contents with this account list. `level` keeps the first account's type, for a build without `levels`. */
export function withAccounts(c: VaultContents, accounts: VaultAccount[], selected: number): VaultContents {
  if (!accounts.length) throw new Error('A wallet has at least one account')
  if (accounts.length > MAX_ACCOUNTS) throw new Error(`A wallet can have ${MAX_ACCOUNTS} accounts at most`)
  const levels = accounts.filter((a): a is VaultAccount & { level: Level } => typeof a.level === 'number')
  const imported = accounts.filter((a) => a.imported)
  const next = Math.max(nextImportedOf(c), ...imported.map((a) => a.index + 1))
  return {
    mnemonic: c.mnemonic,
    accounts: accounts.map((a) => a.index),
    level: levels.find((a) => !a.imported)?.level ?? 65,
    levels: Object.fromEntries(levels.map((a) => [a.index, a.level])),
    names: Object.fromEntries(accounts.map((a) => [a.index, a.name])),
    selected: accounts.some((a) => a.index === selected) ? selected : accounts[0].index,
    ...(next > IMPORTED_FROM ? { nextImported: next } : {}),
    ...(imported.length ? { imported: Object.fromEntries(imported.map((a) => [a.index, a.imported!])) } : {}),
  }
}

// in pieces: a vault with many whole secret keys has more bytes than a function call takes arguments
const b64 = (b: Uint8Array) => {
  let s = ''
  for (let i = 0; i < b.length; i += 4096) s += String.fromCharCode(...b.subarray(i, i + 4096))
  return btoa(s)
}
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

// ---------- backup of the whole wallet ----------
// The sealed vault in a small envelope: every account with its name, imported keys included, still encrypted with the
// wallet password. The recovery phrase alone does not bring imported accounts back; this does.
export interface WalletBackup {
  app: 'antelope-pq-wallet'
  backup: 1
  /** ISO date, for the reader only */
  made: string
  vault: SealedVault
}

export function backupText(vault: SealedVault, made = new Date()): string {
  const { rev: _rev, ...sealed } = vault
  const b: WalletBackup = { app: 'antelope-pq-wallet', backup: 1, made: made.toISOString(), vault: sealed }
  return JSON.stringify(b)
}

/** Reads a backup and checks its shape; the password is checked by opening the vault. */
export function readBackup(text: string): SealedVault {
  let b: WalletBackup
  try {
    b = JSON.parse(text) as WalletBackup
  } catch {
    throw new Error('This is not a backup of this wallet, or it is not complete')
  }
  const v = b?.vault
  if (b?.app !== 'antelope-pq-wallet' || b.backup !== 1 || !v) throw new Error('This is not a backup of this wallet')
  checkFormat(v)
  const { N, r, p, salt } = v.kdf
  // the parameters come from a file: only ones this wallet could have written, so that opening it costs no more memory
  if (![1 << 15, 1 << 16, 1 << 17].includes(N) || r !== 8 || p !== 1 || [salt, v.cipher.iv, v.ct].some((x) => typeof x !== 'string')) throw new Error('Unknown vault format')
  return { version: 1, kdf: { name: 'scrypt', N, r, p, salt }, cipher: { name: 'AES-GCM', iv: v.cipher.iv }, ct: v.ct }
}
