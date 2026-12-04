// Recovery phrase -> post-quantum account keys.
// A 24-word BIP-39 phrase (256 bits) gives the 64-byte BIP-39 seed; account i's 32-byte ML-DSA seed is
// HKDF-SHA256(ikm = BIP-39 seed, salt = "antelope-pq-wallet", info = "ml-dsa-44/<i>"). ML-DSA key generation from a
// 32-byte seed is deterministic (FIPS 204), so the phrase alone restores every account.
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'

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

/** The 32-byte ML-DSA-44 seed of account `index`. */
export function accountSeed(bip39Seed: Uint8Array, index: number): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index > 999) throw new Error('bad account index')
  return hkdf(sha256, bip39Seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes(`ml-dsa-44/${index}`), 32)
}

export interface AccountKeys {
  publicKey: Uint8Array
  secretKey: Uint8Array
}

export function accountKeys(bip39Seed: Uint8Array, index: number): AccountKeys {
  return ml_dsa44.keygen(accountSeed(bip39Seed, index))
}

export function signText(keys: AccountKeys, text: string): Uint8Array {
  return ml_dsa44.sign(utf8ToBytes(text), keys.secretKey)
}

export function verifyText(publicKey: Uint8Array, text: string, signature: Uint8Array): boolean {
  try {
    return ml_dsa44.verify(signature, utf8ToBytes(text), publicKey)
  } catch {
    return false
  }
}
