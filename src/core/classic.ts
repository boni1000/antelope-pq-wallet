// Ordinary Antelope keys, for accounts that were not made by this wallet: K1 and R1 on every chain, and the Alcor
// chain's own EM (an Ethereum wallet's key, as MetaMask exports it) and ED (ed25519, as Phantom exports it).
// Such a key stands in the account's own permissions and signs the transaction itself; pqauth has no part in it.
//
// WharfKit knows K1 and R1. EM and ED are written here as the Alcor chain's fc::em and fc::ed do it: they do not sign
// the transaction's digest but a readable text with the digest in it, the way those wallets sign messages.
import { Base58, Bytes, Checksum256, KeyType, PrivateKey, PublicKey, Signature } from '@wharfkit/antelope'
import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

export type ClassicType = 'K1' | 'R1' | 'EM' | 'ED'
export const CLASSIC_TYPES: readonly ClassicType[] = ['K1', 'R1', 'EM', 'ED']
const NAME = { K1: 'K1', R1: 'R1', EM: 'EM (Ethereum)', ED: 'ED (ed25519)' } as const

/** First lines of the text an EM or ED key signs for a transaction (the chain's transaction_signing_prefix). */
export const TX_SIGNING_PREFIX = 'Alcor Chain transaction\nSign only in an app you trust\n'

export function isClassicType(x: unknown): x is ClassicType {
  return x === 'K1' || x === 'R1' || x === 'EM' || x === 'ED'
}
export function classicName(type: ClassicType): string {
  return NAME[type]
}

/** The type of a private key as the wallet keeps it (PVT_<type>_…). */
export function classicTypeOf(key: string): ClassicType {
  const type = /^PVT_([A-Z0-9]{2})_/.exec(key)?.[1]
  if (!isClassicType(type)) throw new Error('Not an Antelope private key')
  return type
}

const base58 = (b: Uint8Array) => Base58.encode(b)
const unbase58 = (s: string) => Base58.decode(s).array

/** A private key from its 32 raw bytes, as PVT_<type>_…; refuses bytes that are no key of that type. */
export function classicKeyFromBytes(type: ClassicType, secret: Uint8Array): string {
  if (secret.length !== 32) throw new Error('A key of this type has 32 bytes')
  if (type === 'ED') return `PVT_ED_${base58(concatBytes(secret, ed25519.getPublicKey(secret)))}`
  if (!(type === 'R1' ? p256 : secp256k1).utils.isValidSecretKey(secret)) throw new Error('Not a valid private key')
  if (type === 'EM') return `PVT_EM_0x${bytesToHex(secret)}`
  return String(new PrivateKey(type === 'K1' ? KeyType.K1 : KeyType.R1, Bytes.from(secret)))
}

/** The 64 bytes Solana wallets export: the seed, then its public key. Undefined if the halves do not belong together. */
export function edKeyFromPair(pair: Uint8Array): string | undefined {
  if (pair.length !== 64) return undefined
  const seed = pair.slice(0, 32)
  return bytesToHex(ed25519.getPublicKey(seed)) === bytesToHex(pair.slice(32)) ? classicKeyFromBytes('ED', seed) : undefined
}

/** The 32 secret bytes of a key the wallet keeps. */
function secretOf(key: string): Uint8Array {
  const type = classicTypeOf(key)
  if (type === 'EM') return hexToBytes(key.slice('PVT_EM_0x'.length))
  if (type === 'ED') return unbase58(key.slice('PVT_ED_'.length)).slice(0, 32)
  return PrivateKey.from(key).data.array
}

/**
 * Reads PVT_K1_…, PVT_R1_…, PVT_EM_…, PVT_ED_… and the old form of K1 keys (5…), and gives it back in one form.
 * K1 and R1 carry a checksum; an ED key is checked by its public half; an EM key has nothing to check it by.
 */
export function readClassicKey(text: string): string {
  if (text.startsWith('PVT_EM_')) {
    const hex = text.slice(7).replace(/^0x/i, '')
    if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error('An EM private key has 64 hex digits')
    return classicKeyFromBytes('EM', hexToBytes(hex.toLowerCase()))
  }
  if (text.startsWith('PVT_ED_')) {
    const key = edKeyFromPair(unbase58(text.slice(7)))
    if (!key) throw new Error('This ED private key has a typing error: its two halves do not belong together')
    return key
  }
  const k = PrivateKey.from(text)
  if (k.type !== KeyType.K1 && k.type !== KeyType.R1) throw new Error('Not a K1 or R1 private key')
  return classicKeyFromBytes(k.type, k.data.array)
}

/** PUB_K1_…, PUB_R1_…, PUB_EM_<hex> or PUB_ED_<base58>, as the chain writes it. */
export function classicPublicKey(key: string): string {
  const type = classicTypeOf(key)
  if (type === 'EM') return `PUB_EM_${bytesToHex(secp256k1.getPublicKey(secretOf(key), false))}`
  if (type === 'ED') return `PUB_ED_${base58(ed25519.getPublicKey(secretOf(key)))}`
  return String(PrivateKey.from(key).toPublic())
}

/** A K1 public key in the older form, EOS…, which cleos and most explorers show. The other types have only one form. */
export function legacyPublicKey(publicKey: string): string | undefined {
  return publicKey.startsWith('PUB_K1_') ? PublicKey.from(publicKey).toLegacyString('EOS') : undefined
}

/** What an EM or ED key signs for a transaction digest. */
export function transactionSigningText(digest: Uint8Array): string {
  return TX_SIGNING_PREFIX + bytesToHex(digest)
}
const personalHash = (text: string) => {
  const message = utf8ToBytes(text)
  return keccak_256(concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${message.length}`), message))
}

/** Signs a transaction's 32-byte signing digest: SIG_K1_…, SIG_R1_…, SIG_EM_0x… or SIG_ED_…. */
export function classicSign(key: string, digest: Uint8Array): string {
  if (digest.length !== 32) throw new Error('bad digest')
  const type = classicTypeOf(key)
  if (type === 'EM') {
    const s = secp256k1.sign(personalHash(transactionSigningText(digest)), secretOf(key), { prehash: false, format: 'recovered' })
    // noble: recovery id first; the chain: r, s, then 27 + recovery id
    return `SIG_EM_0x${bytesToHex(s.slice(1))}${(27 + s[0]).toString(16)}`
  }
  if (type === 'ED') {
    const secret = secretOf(key)
    return `SIG_ED_${base58(concatBytes(ed25519.getPublicKey(secret), ed25519.sign(utf8ToBytes(transactionSigningText(digest)), secret)))}`
  }
  return String(PrivateKey.from(key).signDigest(Checksum256.from(digest)))
}

/** Checks a signature as the chain does: the key it belongs to must be `publicKey`. */
export function classicVerify(publicKey: string, digest: Uint8Array, signature: string): boolean {
  try {
    if (signature.startsWith('SIG_EM_')) {
      const b = hexToBytes(signature.slice(7).replace(/^0x/, ''))
      const recovered = concatBytes(Uint8Array.of(b[64] - 27), b.slice(0, 64))
      const point = secp256k1.Signature.fromBytes(recovered, 'recovered').recoverPublicKey(personalHash(transactionSigningText(digest)))
      return `PUB_EM_${bytesToHex(point.toBytes(false))}` === publicKey
    }
    if (signature.startsWith('SIG_ED_')) {
      const b = unbase58(signature.slice(7))
      return `PUB_ED_${base58(b.slice(0, 32))}` === publicKey && ed25519.verify(b.slice(32), utf8ToBytes(transactionSigningText(digest)), b.slice(0, 32))
    }
    return String(Signature.from(signature).recoverDigest(Checksum256.from(digest))) === publicKey
  } catch {
    return false
  }
}

/** The same key as other wallets write it, when that differs: K1 as cleos writes it (5…), EM and ED without a prefix. */
export function classicOtherForm(key: string): { label: string; value: string } | undefined {
  const type = classicTypeOf(key)
  if (type === 'K1') return { label: 'The same key in the older form (cleos, older wallets)', value: PrivateKey.from(key).toWif() }
  if (type === 'EM') return { label: 'The same key as MetaMask imports it', value: key.slice('PVT_EM_0x'.length) }
  if (type === 'ED') return { label: 'The same key as Phantom imports it', value: key.slice('PVT_ED_'.length) }
  return undefined
}
