// What a post-quantum signature covers, exactly as the pqauth contract rebuilds it.
import { Action, Checksum256, Name, Serializer, TimePointSec, UInt64, type ActionType, type Checksum256Type, type NameType } from '@wharfkit/antelope'
import { sha256, sha512 } from '@noble/hashes/sha2.js'
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js'

/** First lines of the signed text. */
export const PQ_SIGNING_PREFIX = 'Alcor Chain post-quantum actions\nSign only in an app you trust\n'
/** pqauth key schemes. */
export const SCHEME_MLDSA44 = 1
export const SCHEME_QRL_MLDSA87 = 2
export const SCHEME_MLDSA65 = 3
/** Falcon Round 3 with padded signatures (666 / 1,280 bytes); not FN-DSA, which is not final. */
export const SCHEME_FALCON512 = 4
export const SCHEME_FALCON1024 = 5

/** An action as it travels between page, extension and relayer: data already encoded, as hex. */
export interface ActionJson {
  account: string
  name: string
  authorization: { actor: string; permission: string }[]
  data: string
}

/** Everything a post-quantum signature covers, before it is turned into text. */
export interface PqPayload {
  chainId: string
  contract: string
  account: string
  nonce: number
  /** Antelope time_point_sec, e.g. 2026-12-04T10:00:00 */
  expiration: string
  actions: ActionJson[]
}

/**
 * The digest in a scheme's text. SHA-512 for ML-DSA-65 (scheme 3, category 3) and Falcon-1024 (scheme 5, category 5):
 * a SHA-256 digest would cap any signature over it at NIST category 2 (SHA-256 collisions). SHA-256 for ML-DSA-44
 * (category 2) and Falcon-512 (category 1), and for the QRL scheme, whose keccak-256 of the text caps it at category 2
 * whatever digest the text carries.
 */
export function digestOfScheme(scheme: number): 'sha256' | 'sha512' {
  return scheme === SCHEME_MLDSA65 || scheme === SCHEME_FALCON1024 ? 'sha512' : 'sha256'
}

/**
 * prefix + hex(digest(chain id ‖ contract ‖ account ‖ nonce ‖ expiration ‖ actions)), Antelope binary encoding.
 * The digest is the one the account's registered scheme uses (digestOfScheme).
 */
export function pqSigningText(
  chainId: Checksum256Type,
  contract: NameType,
  account: NameType,
  nonce: number | UInt64,
  expiration: TimePointSec | string,
  actions: (Action | ActionType)[],
  scheme: number
): string {
  if (actions.length < 1 || actions.length > 8) throw new Error('pqauth takes 1 to 8 actions')
  if (![SCHEME_MLDSA44, SCHEME_QRL_MLDSA87, SCHEME_MLDSA65, SCHEME_FALCON512, SCHEME_FALCON1024].includes(scheme)) {
    throw new Error('unknown pqauth scheme')
  }
  const acts = actions.map((a) => Action.from(a))
  const digest = (digestOfScheme(scheme) === 'sha512' ? sha512 : sha256)(
    concatBytes(
      Checksum256.from(chainId).array,
      Serializer.encode({ object: Name.from(contract) }).array,
      Serializer.encode({ object: Name.from(account) }).array,
      Serializer.encode({ object: UInt64.from(nonce) }).array,
      Serializer.encode({ object: TimePointSec.from(expiration) }).array,
      Uint8Array.of(acts.length), // varuint32 count, one byte below 128
      ...acts.map((a) => Serializer.encode({ object: a }).array)
    )
  )
  return PQ_SIGNING_PREFIX + bytesToHex(digest)
}

/** The same text from a payload, after checking its shape. `scheme`: the account's registered pqauth scheme. */
export function payloadSigningText(p: PqPayload, scheme: number): string {
  checkPayload(p)
  return pqSigningText(p.chainId, p.contract, p.account, p.nonce, p.expiration, p.actions, scheme)
}

export function checkPayload(p: PqPayload): void {
  const isName = (s: unknown) => typeof s === 'string' && /^[a-z1-5.]{1,12}$/.test(s)
  if (!p || typeof p !== 'object') throw new Error('no payload')
  if (typeof p.chainId !== 'string' || !/^[0-9a-f]{64}$/.test(p.chainId)) throw new Error('bad chain id')
  if (!isName(p.contract) || !isName(p.account)) throw new Error('bad contract or account name')
  if (!Number.isSafeInteger(p.nonce) || p.nonce < 0) throw new Error('bad nonce')
  if (typeof p.expiration !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?$/.test(p.expiration)) throw new Error('bad expiration')
  if (!Array.isArray(p.actions) || p.actions.length < 1 || p.actions.length > 8) throw new Error('1 to 8 actions')
  for (const a of p.actions) {
    if (!isName(a.account) || !isName(a.name)) throw new Error('bad action name')
    if (typeof a.data !== 'string' || !/^([0-9a-f]{2})*$/.test(a.data)) throw new Error('action data must be hex')
    if (!Array.isArray(a.authorization)) throw new Error('bad authorization')
    for (const l of a.authorization) if (!isName(l.actor) || !isName(l.permission)) throw new Error('bad authorization')
  }
}

/** Short, readable id of a post-quantum public key: the first 8 bytes of its sha256, in groups of 4. */
export function keyFingerprint(publicKey: Uint8Array): string {
  return bytesToHex(sha256(publicKey).slice(0, 8)).replace(/(.{4})(?!$)/g, '$1-')
}
