// Recovery phrase -> post-quantum account keys.
// A 24-word BIP-39 phrase (256 bits) gives the 64-byte BIP-39 seed; account i's key seed is
// HKDF-SHA256(ikm = BIP-39 seed, salt = "antelope-pq-wallet", info = "<type>/<i>"): 32 bytes for "ml-dsa-44" and
// "ml-dsa-65", 48 bytes for "falcon-512" and "falcon-1024". Key generation from the seed is deterministic, so the phrase
// alone restores every account in every key type. New keys are ML-DSA-65 (NIST category 3); ML-DSA-44 (category 2)
// stays for wallets made before. Falcon-512 (category 1) and Falcon-1024 (category 5) are Falcon Round 3 with padded
// signatures, as pqauth schemes 4 and 5 check them: for testing, since FN-DSA (FIPS 206) is not final.
// The type is called the key's "level" below: the parameter-set number in its name (44, 65, 512, 1024).
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { falcon512padded, falcon1024padded } from '@noble/post-quantum/falcon.js'

import { SCHEME_FALCON1024, SCHEME_FALCON512, SCHEME_MLDSA44, SCHEME_MLDSA65 } from './signing.js'

/** The key types the wallet makes keys with, by the number in their name. */
export type KeyLevel = 44 | 65 | 512 | 1024
/** The ML-DSA ones (the browser key plugin uses only these). */
export type MlDsaLevel = 44 | 65
/** The level of new keys. */
export const DEFAULT_LEVEL: KeyLevel = 65
/** Every key type, in the order the wallet offers them. */
export const KEY_LEVELS: readonly KeyLevel[] = [65, 44, 512, 1024]

const ALG = { 44: ml_dsa44, 65: ml_dsa65, 512: falcon512padded, 1024: falcon1024padded } as const
const PUBLIC_KEY_SIZE = { 44: 1312, 65: 1952, 512: 897, 1024: 1793 } as const
export const SEED_SIZE = { 44: 32, 65: 32, 512: 48, 1024: 48 } as const
export const SECRET_KEY_SIZE = { 44: 2560, 65: 4032, 512: 1281, 1024: 2305 } as const
const SCHEME = { 44: SCHEME_MLDSA44, 65: SCHEME_MLDSA65, 512: SCHEME_FALCON512, 1024: SCHEME_FALCON1024 } as const
const NAME = { 44: 'ML-DSA-44', 65: 'ML-DSA-65', 512: 'Falcon-512', 1024: 'Falcon-1024' } as const
const NIST_CATEGORY = { 44: 2, 65: 3, 512: 1, 1024: 5 } as const

export function isKeyLevel(x: unknown): x is KeyLevel {
  return x === 44 || x === 65 || x === 512 || x === 1024
}

/** "ML-DSA-65", "Falcon-512", … */
export function keyName(level: KeyLevel): string {
  return NAME[level]
}

/** The NIST security category of a key type (1 lowest, 5 highest). */
export function nistCategory(level: KeyLevel): number {
  return NIST_CATEGORY[level]
}

/** The level of a public key, from its size; undefined for any other size. */
export function levelOfPublicKey(publicKey: Uint8Array): KeyLevel | undefined {
  return KEY_LEVELS.find((l) => PUBLIC_KEY_SIZE[l] === publicKey.length)
}

/** The pqauth scheme of a level: 1 ML-DSA-44, 3 ML-DSA-65, 4 Falcon-512, 5 Falcon-1024. */
export function schemeOfLevel(level: KeyLevel): number {
  return SCHEME[level]
}

/** The key from its seed (32 bytes for ML-DSA, 48 for Falcon). */
export function keysFromSeed(seed: Uint8Array, level: KeyLevel = DEFAULT_LEVEL): AccountKeys {
  const { publicKey, secretKey } = ALG[level].keygen(seed)
  return { level, publicKey, secretKey }
}

/** The key from what an imported account has: its seed, or the whole secret key. Throws for any other length. */
export function keysFromMaterial(material: Uint8Array, level: KeyLevel): AccountKeys {
  if (material.length === SEED_SIZE[level]) return keysFromSeed(material, level)
  if (material.length !== SECRET_KEY_SIZE[level]) throw new Error(`Not a ${NAME[level]} private key`)
  return { level, publicKey: ALG[level].getPublicKey(material), secretKey: material }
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

/** The key seed of account `index`: 32 bytes for ML-DSA, 48 for Falcon. */
export function accountSeed(bip39Seed: Uint8Array, index: number, level: KeyLevel = DEFAULT_LEVEL): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index > 999) throw new Error('bad account index')
  if (!isKeyLevel(level)) throw new Error('bad key type')
  const label = level === 44 || level === 65 ? `ml-dsa-${level}` : `falcon-${level}`
  return hkdf(sha256, bip39Seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes(`${label}/${index}`), SEED_SIZE[level])
}

export interface AccountKeys {
  level: KeyLevel
  publicKey: Uint8Array
  secretKey: Uint8Array
}

export function accountKeys(bip39Seed: Uint8Array, index: number, level: KeyLevel = DEFAULT_LEVEL): AccountKeys {
  return keysFromSeed(accountSeed(bip39Seed, index, level), level)
}

/** Pure ML-DSA (empty context, hedged) or Falcon (padded, randomized), over the text itself, as pqauth checks it. */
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
