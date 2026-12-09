// The recovery phrase at rest: encrypted with a key derived from the user's password.
// scrypt (N = 2^15, r = 8, p = 1) -> 32-byte key -> AES-256-GCM with a random 12-byte nonce. Only this sealed
// object is ever written to the extension's storage.
import { scrypt } from '@noble/hashes/scrypt.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'

export interface SealedVault {
  version: 1
  kdf: { name: 'scrypt'; N: number; r: number; p: number; salt: string }
  cipher: { name: 'AES-GCM'; iv: string }
  ct: string
}

export interface VaultContents {
  mnemonic: string
  /** Accounts the user has added, by index. */
  accounts: number[]
  /** Key type: 44 / 65 (ML-DSA), 512 / 1024 (Falcon). Missing in vaults made before ML-DSA-65: those keep ML-DSA-44. */
  level?: 44 | 65 | 512 | 1024
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b))
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

async function aesKey(password: string, salt: Uint8Array, N: number, r: number, p: number): Promise<CryptoKey> {
  if (password.length < 8) throw new Error('Use a password of at least 8 characters')
  const raw = scrypt(utf8ToBytes(password.normalize('NFKC')), salt, { N, r, p, dkLen: 32 })
  return crypto.subtle.importKey('raw', new Uint8Array(raw), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}

export async function sealVault(contents: VaultContents, password: string): Promise<SealedVault> {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const N = 1 << 15, r = 8, p = 1
  const key = await aesKey(password, salt, N, r, p)
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8ToBytes(JSON.stringify(contents))))
  return { version: 1, kdf: { name: 'scrypt', N, r, p, salt: b64(salt) }, cipher: { name: 'AES-GCM', iv: b64(iv) }, ct: b64(ct) }
}

export async function openVault(v: SealedVault, password: string): Promise<VaultContents> {
  if (v?.version !== 1 || v.kdf?.name !== 'scrypt' || v.cipher?.name !== 'AES-GCM') throw new Error('Unknown vault format')
  const key = await aesKey(password, unb64(v.kdf.salt), v.kdf.N, v.kdf.r, v.kdf.p)
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.cipher.iv) }, key, unb64(v.ct))
  } catch {
    throw new Error('Wrong password')
  }
  return JSON.parse(new TextDecoder().decode(plain)) as VaultContents
}
