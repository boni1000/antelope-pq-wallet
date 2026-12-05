// Recovery phrase -> post-quantum account keys.
// A 24-word BIP-39 phrase (256 bits) gives the 64-byte BIP-39 seed; account i's 32-byte ML-DSA seed is
// HKDF-SHA256(ikm = BIP-39 seed, salt = "antelope-pq-wallet", info = "ml-dsa-<level>/<i>"). ML-DSA key generation from
// a 32-byte seed is deterministic (FIPS 204), so the phrase alone restores every account. New keys are ML-DSA-65
// (NIST category 3); ML-DSA-44 (category 2) stays for wallets made before, so their accounts keep working.
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

import { SCHEME_MLDSA44, SCHEME_MLDSA65 } from './signing.js'

/** The ML-DSA parameter sets the wallet makes keys with. */
export type MlDsaLevel = 44 | 65
/** The level of new keys. */
export const DEFAULT_LEVEL: MlDsaLevel = 65

const ALG = { 44: ml_dsa44, 65: ml_dsa65 } as const
const PUBLIC_KEY_SIZE = { 44: 1312, 65: 1952 } as const

/** The level of a public key, from its size; undefined for any other size. */
export function levelOfPublicKey(publicKey: Uint8Array): MlDsaLevel | undefined {
  return publicKey.length === PUBLIC_KEY_SIZE[65] ? 65 : publicKey.length === PUBLIC_KEY_SIZE[44] ? 44 : undefined
}

/** The pqauth scheme of a level: 1 for ML-DSA-44, 3 for ML-DSA-65. */
export function schemeOfLevel(level: MlDsaLevel): number {
  return level === 65 ? SCHEME_MLDSA65 : SCHEME_MLDSA44
}

/** The ML-DSA key from a 32-byte seed. */
export function keysFromSeed(seed: Uint8Array, level: MlDsaLevel = DEFAULT_LEVEL): AccountKeys {
  const { publicKey, secretKey } = ALG[level].keygen(seed)
  return { level, publicKey, secretKey }
}

export function newMnemonic(): string {
  return generateMnemonic(wordlist, 256)
}

export function normalizeMnemonic(words: string): string {
  return words.trim().toLowerCase().split(/\s+/).join(' ')
}

export function isValidMnemonic(words: string): boolean {
  const m = normalizeMnemonic(words)
  return m.split(' ').length === 24 && validateMnemonic(m, wordlist)
}

/** The 64-byte BIP-39 seed (no passphrase). */
export function seedFromMnemonic(words: string): Uint8Array {
  const m = normalizeMnemonic(words)
  if (!isValidMnemonic(m)) throw new Error('Not a valid 24-word recovery phrase')
  return mnemonicToSeedSync(m)
}

/** The 32-byte ML-DSA seed of account `index`. */
export function accountSeed(bip39Seed: Uint8Array, index: number, level: MlDsaLevel = DEFAULT_LEVEL): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index > 999) throw new Error('bad account index')
  if (level !== 44 && level !== 65) throw new Error('bad ML-DSA level')
  return hkdf(sha256, bip39Seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes(`ml-dsa-${level}/${index}`), 32)
}

export interface AccountKeys {
  level: MlDsaLevel
  publicKey: Uint8Array
  secretKey: Uint8Array
}

export function accountKeys(bip39Seed: Uint8Array, index: number, level: MlDsaLevel = DEFAULT_LEVEL): AccountKeys {
  return keysFromSeed(accountSeed(bip39Seed, index, level), level)
}

/** Pure ML-DSA, empty context, hedged (fresh randomness in every signature), as pqauth checks it. */
export function signText(keys: AccountKeys, text: string): Uint8Array {
  return ALG[keys.level].sign(utf8ToBytes(text), keys.secretKey)
}

/** Checks with the level the public key's size says. */
export function verifyText(publicKey: Uint8Array, text: string, signature: Uint8Array): boolean {
  const level = levelOfPublicKey(publicKey)
  if (!level) return false
  try {
    return ALG[level].verify(signature, utf8ToBytes(text), publicKey)
  } catch {
    return false
  }
}
