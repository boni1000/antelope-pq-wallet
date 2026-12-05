// Optional hybrid: a classical K1 key next to the ML-DSA key. An account that registers it in pqauth needs both
// signatures, so its actions stay safe while either ML-DSA or K1 holds: K1 against a flaw in ML-DSA or its code
// today, ML-DSA against a quantum computer later. The K1 key comes from the same recovery phrase (or the same
// browser seed), so there is still one thing to back up. It signs sha256 of the same text the ML-DSA key signs.
import { Bytes, Checksum256, KeyType, PrivateKey, PublicKey, Signature, type PublicKeyType, type SignatureType } from '@wharfkit/antelope'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

/** Order of the secp256k1 group: a private key must be in [1, N). */
const N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141')

function k1(secret: Uint8Array): PrivateKey {
  const v = BigInt('0x' + bytesToHex(secret))
  // A uniform 32-byte value is out of range with probability below 2^-127
  if (v === 0n || v >= N) throw new Error('derived K1 key out of range')
  return new PrivateKey(KeyType.K1, Bytes.from(secret))
}

/** Account `index`'s K1 key: HKDF-SHA256(BIP-39 seed, "antelope-pq-wallet", "k1/<i>"). */
export function accountHybridKey(bip39Seed: Uint8Array, index: number): PrivateKey {
  if (!Number.isInteger(index) || index < 0 || index > 999) throw new Error('bad account index')
  return k1(hkdf(sha256, bip39Seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes(`k1/${index}`), 32))
}

/** The K1 key of a 32-byte browser-key seed: HKDF-SHA256(seed, "antelope-pq-wallet", "k1"). */
export function hybridKeyFromSeed(seed: Uint8Array): PrivateKey {
  return k1(hkdf(sha256, seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes('k1'), 32))
}

/** What the K1 key signs: sha256 of the signed text, as pqauth checks it. */
export function hybridDigest(text: string): Checksum256 {
  return Checksum256.from(sha256(utf8ToBytes(text)))
}

export function signHybrid(key: PrivateKey, text: string): Signature {
  return key.signDigest(hybridDigest(text))
}

export function verifyHybrid(signature: SignatureType, text: string, publicKey: PublicKeyType): boolean {
  try {
    return Signature.from(signature).verifyDigest(hybridDigest(text), PublicKey.from(publicKey))
  } catch {
    return false
  }
}
