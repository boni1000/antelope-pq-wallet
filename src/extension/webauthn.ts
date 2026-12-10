// Touch ID in browsers without the Safari app (Chrome, Edge): a passkey of this extension with the WebAuthn PRF
// extension. After the fingerprint, the authenticator returns a 32-byte secret for the passkey and a stored salt; the
// wallet derives an AES-GCM key from it and keeps only the password encrypted with that key. Without the fingerprint,
// the stored record opens nothing. Runs in extension pages only: the background worker has no window for the prompt.
import { hex, unhex } from './shared.js'

/** What storage.local keeps: the passkey's id, the PRF salt and the encrypted password. */
export interface BioRecord {
  v: 1
  credentialId: string // hex
  salt: string // hex, 32 bytes
  iv: string // hex, 12 bytes
  ct: string // hex, AES-256-GCM of the password, credential id as associated data
}

/** "Touch ID" on a Mac, "Windows Hello" on Windows, otherwise a generic name. */
export function bioLabel(): string {
  const p = `${(navigator as unknown as { userAgentData?: { platform?: string } }).userAgentData?.platform ?? ''} ${navigator.platform} ${navigator.userAgent}`
  if (/mac/i.test(p)) return 'Touch ID'
  if (/win/i.test(p)) return 'Windows Hello'
  return 'device unlock'
}

/** A fingerprint (or face, or device PIN) authenticator is built into this device. */
export async function platformAvailable(): Promise<boolean> {
  try {
    return typeof PublicKeyCredential !== 'undefined' && (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())
  } catch {
    return false
  }
}

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n))
/** A copy on a plain ArrayBuffer, as WebCrypto and WebAuthn take it. */
const bytes = (b: Uint8Array) => new Uint8Array(b)
const INFO = new TextEncoder().encode('antelope-pq-wallet touch-id v1')

interface PrfResults {
  prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } }
}

async function aesKey(secret: ArrayBuffer): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: INFO }, base, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ])
}

function explain(e: unknown): Error {
  const name = (e as DOMException)?.name
  if (name === 'NotAllowedError') return new Error(`${bioLabel()} was cancelled or timed out`)
  if (name === 'SecurityError') return new Error(`This browser does not allow passkeys for extensions (${(e as Error).message})`)
  return e instanceof Error ? e : new Error(String(e))
}

/** Ask the passkey for its PRF secret on `salt` (one fingerprint). */
async function secretOf(credentialId: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer> {
  let a: PublicKeyCredential | null
  try {
    a = (await navigator.credentials.get({
      publicKey: {
        challenge: random(32),
        allowCredentials: [{ type: 'public-key', id: credentialId }],
        userVerification: 'required',
        timeout: 60_000,
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null
  } catch (e) {
    throw explain(e)
  }
  const first = (a?.getClientExtensionResults() as PrfResults | undefined)?.prf?.results?.first
  if (!first) throw new Error(`${bioLabel()} gave no secret: this browser or device has no WebAuthn PRF`)
  return first
}

/**
 * Make the passkey and seal `password` with its secret. The password must already be checked. One fingerprint, or two
 * where the authenticator gives the secret only on use (not at creation).
 */
export async function enroll(password: string): Promise<BioRecord> {
  const salt = random(32)
  let cred: PublicKeyCredential | null
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        rp: { name: 'Antelope PQ Wallet' }, // id: this extension's origin
        user: { id: random(16), name: 'Antelope PQ Wallet', displayName: 'Antelope PQ Wallet unlock' },
        challenge: random(32),
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        timeout: 60_000,
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null
  } catch (e) {
    throw explain(e)
  }
  if (!cred) throw new Error('No passkey was made')
  const ext = cred.getClientExtensionResults() as PrfResults
  if (!ext.prf?.enabled && !ext.prf?.results?.first) {
    throw new Error(`${bioLabel()} here cannot keep a secret (no WebAuthn PRF); the password stays the only way in`)
  }
  const id = new Uint8Array(cred.rawId)
  const secret = ext.prf.results?.first ?? (await secretOf(id, salt))
  const iv = random(12)
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: id }, await aesKey(secret), new TextEncoder().encode(password))
  return { v: 1, credentialId: hex(id), salt: hex(salt), iv: hex(iv), ct: hex(new Uint8Array(ct)) }
}

/** The password, after one fingerprint. */
export async function recoverPassword(r: BioRecord): Promise<string> {
  const id = bytes(unhex(r.credentialId))
  const secret = await secretOf(id, bytes(unhex(r.salt)))
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(unhex(r.iv)), additionalData: id }, await aesKey(secret), bytes(unhex(r.ct)))
    return new TextDecoder().decode(pt)
  } catch {
    throw new Error(`The ${bioLabel()} secret does not open the saved password: turn ${bioLabel()} off and on again`)
  }
}
