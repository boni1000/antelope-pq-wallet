// Private keys as text: what Export shows and Import reads.
//
// There is no common text form for post-quantum private keys on Antelope, so the wallet writes its own:
//   pqkey:<type>:<hex>:<check>     type ml-dsa-44, ml-dsa-65, falcon-512 or falcon-1024
// <hex> is the key's seed (32 bytes for ML-DSA as in FIPS 204, 48 for Falcon), or the whole secret key if the account
// was imported as one. <check> is the first 4 bytes of sha256 of everything before it: a mistyped key is refused, where
// bare hex would quietly give another key. Bare hex is read too; a seed then needs its type named.
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

import { classicKeyFromBytes, classicName, classicTypeOf, edKeyFromPair, isClassicType, readClassicKey, type ClassicType } from './classic.js'
import { Base58 } from '@wharfkit/antelope'
import { isKeyLevel, keyName, keysFromMaterial, KEY_LEVELS, SECRET_KEY_SIZE, SEED_SIZE, signText, verifyText, type KeyLevel } from './keys.js'

/** A key as the vault keeps it. */
export type ImportedKey =
  | {
      type: 'pq'
      /** Seed or whole secret key, hex */
      key: string
      /** PVT_K1_…: the K1 key of the hybrid, when it was imported with the post-quantum key */
      k1?: string
    }
  | {
      type: 'classic'
      /** PVT_K1_…, PVT_R1_…, PVT_EM_… or PVT_ED_… */
      key: string
      /** By network id: the chain account the user chose for this key there (a key can control several) */
      chain?: Record<string, { account: string; permission: string }>
    }

export type KeyTypeId = KeyLevel | ClassicType
export interface ParsedKey {
  level: KeyTypeId
  imported: ImportedKey
}

const PREFIX = 'pqkey'
const label = (level: KeyLevel) => keyName(level).toLowerCase()
const checkOf = (body: string) => bytesToHex(sha256(utf8ToBytes(body)).slice(0, 4))
const typeName = (t: KeyTypeId) => (isClassicType(t) ? classicName(t) : keyName(t))

/** A post-quantum private key as text. */
export function pqKeyText(level: KeyLevel, key: string): string {
  const body = `${PREFIX}:${label(level)}:${key}`
  return `${body}:${checkOf(body)}`
}

/** Makes the key and lets it sign once: bytes that are no working key are refused here, not at the first transfer. */
function working(level: KeyLevel, hex: string): string {
  try {
    const keys = keysFromMaterial(hexToBytes(hex), level)
    if (verifyText(keys.publicKey, 'test', signText(keys, 'test'))) return hex
  } catch {
    // not a key
  }
  throw new Error(`This is not a working ${keyName(level)} private key`)
}

function readPqText(token: string): { level: KeyLevel; key: string } {
  const parts = token.toLowerCase().split(':')
  const level = KEY_LEVELS.find((l) => label(l) === parts[1])
  if (parts.length !== 4 || !level || !/^([0-9a-f]{2})+$/.test(parts[2])) throw new Error('This post-quantum key is not complete: copy the whole line')
  if (checkOf(parts.slice(0, 3).join(':')) !== parts[3]) throw new Error('This post-quantum key has a typing error or is not complete')
  return { level, key: working(level, parts[2]) }
}

/** Bare hex. The length says what a whole secret key is; a seed could be of several types, so `type` must name it. */
function readHex(token: string, type?: KeyTypeId): ParsedKey {
  const hex = token.replace(/^0x/i, '').toLowerCase()
  const size = hex.length / 2
  const whole = KEY_LEVELS.find((l) => SECRET_KEY_SIZE[l] === size)
  if (whole) return { level: whole, imported: { type: 'pq', key: working(whole, hex) } }
  if (size !== 32 && size !== 48) throw new Error(`A private key in hex has 64 or 96 digits (a seed), or it is a whole post-quantum secret key; this has ${hex.length}`)
  if (type === undefined) {
    throw new Error(size === 48 ? '96 hex digits are a Falcon seed: choose Falcon-512 or Falcon-1024 as the key type' : '64 hex digits can be a key of several types: choose the key type')
  }
  if (isKeyLevel(type)) {
    if (SEED_SIZE[type] !== size) throw new Error(`The seed of a ${keyName(type)} key has ${SEED_SIZE[type] * 2} hex digits; this has ${hex.length}`)
    return { level: type, imported: { type: 'pq', key: working(type, hex) } }
  }
  if (size !== 32) throw new Error(`A ${classicName(type)} key has 64 hex digits; this has ${hex.length}`)
  return { level: type, imported: { type: 'classic', key: classicKeyFromBytes(type, hexToBytes(hex)) } }
}

function readToken(token: string, type?: KeyTypeId): ParsedKey {
  if (token.toLowerCase().startsWith(`${PREFIX}:`)) {
    const { level, key } = readPqText(token)
    return { level, imported: { type: 'pq', key } }
  }
  if (/^(0x)?([0-9a-f]{2}){32,}$/i.test(token)) return readHex(token, type)
  if (/^(EOS|PUB_|SIG_)/.test(token)) throw new Error('This is a public key or a signature, not a private key')
  if (token.startsWith('PVT_') || /^5[1-9A-HJ-NP-Za-km-z]{50}$/.test(token)) {
    const key = readClassicKey(token)
    return { level: classicTypeOf(key), imported: { type: 'classic', key } }
  }
  // Phantom: 64 bytes in base58, without a prefix
  if (/^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(token)) {
    const key = edKeyFromPair(Base58.decode(token).array)
    if (key) return { level: 'ED', imported: { type: 'classic', key } }
  }
  throw new Error('This is not a private key the wallet knows')
}

/**
 * Reads what a user pasted: one private key, or a post-quantum key with the K1 key of its hybrid (Export shows both).
 * Also takes the output of `cleos create key` and {"seed": "<hex>"}. `type`: the key type the user chose, if any.
 */
export function parsePrivateKey(text: string, type?: KeyTypeId): ParsedKey {
  let t = String(text ?? '').trim()
  if (t.length > 20_000) throw new Error('This is too long for a private key')
  const seed = /^\{[^]*"seed"\s*:\s*"([0-9a-fA-F]+)"[^]*\}$/.exec(t)?.[1]
  if (seed) t = seed
  const tokens = t.replace(/^\s*public key:.*$/gim, '').replace(/private key:/gi, ' ').split(/[\s,;]+/).filter(Boolean)
  if (!tokens.length) throw new Error('Paste a private key')
  if (tokens.length > 11 && tokens.every((w) => /^[a-z]+$/i.test(w))) throw new Error('This looks like a recovery phrase. Import takes one private key; a phrase belongs in "Restore from phrase" of a new wallet')
  // Once the key is known to be post-quantum, a second token is the K1 key of its hybrid, whatever type was chosen
  const found = tokens.map((x) => readToken(x, type))
  const pq = found.filter((x) => x.imported.type === 'pq')
  const classic = found.filter((x) => x.imported.type === 'classic')
  if (pq.length === 1 && classic.length === 1 && classic[0].level === 'K1') {
    found.splice(0, 2, { level: pq[0].level, imported: { type: 'pq', key: pq[0].imported.key, k1: classic[0].imported.key } })
  }
  if (found.length !== 1) throw new Error('Import one account at a time: one private key, or a post-quantum key together with its K1 key')
  const [one] = found
  if (type !== undefined && one.level !== type) throw new Error(`This is a ${typeName(one.level)} key, not ${typeName(type)}`)
  return one
}
