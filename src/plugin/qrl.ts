import { WalletPluginMetadata, type LoginContext, type WalletPluginLoginResponse } from '@wharfkit/session'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'

import { PqWalletPlugin, type PqPluginOptions } from './common.js'

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>
}

/** EIP-6963 id the QRL Web3 Wallet announces. */
export const QRL_RDNS = 'theqrl.org'
const QRL_CONTEXT = utf8ToBytes('ZOND')

/** What the QRL Web3 Wallet's personal_sign signs: keccak256("\x19QRL Signed Message:\n" + length + message). */
export function qrlMessageHash(text: string): Uint8Array {
  const message = utf8ToBytes(text)
  return keccak_256(concatBytes(utf8ToBytes(`\x19QRL Signed Message:\n${message.length}`), message))
}

/** ML-DSA-87 with context "ZOND" over qrlMessageHash: the check pqauth makes for scheme 2. */
export function verifyQrlSignature(text: string, signature: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ml_dsa87.verify(signature, qrlMessageHash(text), publicKey, { context: QRL_CONTEXT })
  } catch {
    return false
  }
}

/** Find the QRL Web3 Wallet among the wallets that announce themselves (EIP-6963). */
export function discoverQrlWallet(ms = 300): Promise<Eip1193Provider | undefined> {
  if (typeof window === 'undefined') return Promise.resolve(undefined)
  return new Promise((resolve) => {
    let found: Eip1193Provider | undefined
    const onAnnounce = (event: Event) => {
      const detail = (event as CustomEvent).detail as { info?: { rdns?: string }; provider?: Eip1193Provider } | undefined
      if (detail?.info?.rdns === QRL_RDNS && detail.provider) found = detail.provider
    }
    window.addEventListener('eip6963:announceProvider', onAnnounce)
    window.dispatchEvent(new Event('eip6963:requestProvider'))
    setTimeout(() => {
      window.removeEventListener('eip6963:announceProvider', onAnnounce)
      resolve(found)
    }, ms)
  })
}

const unhex = (s: unknown, what: string): Uint8Array => {
  if (typeof s !== 'string' || !/^(0x)?[0-9a-fA-F]+$/.test(s)) throw new Error(`The QRL wallet returned no ${what}`)
  return hexToBytes(s.replace(/^0x/, ''))
}

export interface WalletPluginPqQrlOptions extends PqPluginOptions {
  /** Use this EIP-1193 provider instead of looking for the QRL Web3 Wallet in the page. */
  provider?: Eip1193Provider
  /** How long to wait for wallets to announce themselves, in ms. Default 300. */
  discoveryMs?: number
}

interface QrlSessionData {
  address: string
  publicKey: string
}

/**
 * The QRL Web3 Wallet's ML-DSA-87 key (pqauth scheme 2), through its ordinary personal_sign, which returns the
 * signature and the public key. Every answer is checked here before it is used.
 */
export class WalletPluginPqQrl extends PqWalletPlugin {
  readonly metadata = WalletPluginMetadata.from({
    name: 'QRL Web3 Wallet',
    description: 'The ML-DSA-87 key in the QRL browser extension; actions go through pqauth and a relayer',
  })

  private readonly options: WalletPluginPqQrlOptions

  constructor(options: WalletPluginPqQrlOptions) {
    super(options)
    this.options = options
  }

  get id() {
    return 'alcor-pq-qrl'
  }

  /** Connect, sign a login text, and return the wallet's address and ML-DSA-87 public key (2,592 bytes). */
  async connect(): Promise<{ address: string; publicKey: Uint8Array }> {
    const provider = await this.provider()
    const accounts = await provider.request({ method: 'qrl_requestAccounts' })
    const address = Array.isArray(accounts) ? accounts[0] : undefined
    if (typeof address !== 'string') throw new Error('The QRL wallet connected no account')
    const origin = typeof location !== 'undefined' ? location.origin : 'app'
    const text = `Alcor Chain post-quantum login\n${origin}\n${address}\n${new Date().toISOString()}`
    const { signature, publicKey } = await this.personalSign(provider, text, address)
    if (!verifyQrlSignature(text, signature, publicKey)) throw new Error("The QRL wallet's login signature does not verify")
    return { address, publicKey }
  }

  async login(context: LoginContext): Promise<WalletPluginLoginResponse> {
    const { address, publicKey } = await this.connect()
    const response = await this.loginWithKey(context, publicKey)
    const data: QrlSessionData = { address, publicKey: bytesToHex(publicKey) }
    this.data = { ...data }
    return response
  }

  protected async signText(text: string): Promise<Uint8Array> {
    const { address, publicKey } = this.data as Partial<QrlSessionData>
    if (typeof address !== 'string' || typeof publicKey !== 'string') throw new Error('Log in with the QRL wallet again')
    const answer = await this.personalSign(await this.provider(), text, address)
    if (bytesToHex(answer.publicKey) !== publicKey) throw new Error('The QRL wallet signed with another key than this session')
    if (!verifyQrlSignature(text, answer.signature, answer.publicKey)) throw new Error("The QRL wallet's signature does not verify")
    return answer.signature
  }

  private async provider(): Promise<Eip1193Provider> {
    const provider = this.options.provider ?? (await discoverQrlWallet(this.options.discoveryMs ?? 300))
    if (!provider) throw new Error('No QRL Web3 Wallet in this browser')
    return provider
  }

  private async personalSign(provider: Eip1193Provider, text: string, address: string) {
    const answer = (await provider.request({
      method: 'personal_sign',
      params: ['0x' + bytesToHex(utf8ToBytes(text)), address],
    })) as { signature?: unknown; publicKey?: unknown } | null
    return { signature: unhex(answer?.signature, 'signature'), publicKey: unhex(answer?.publicKey, 'public key') }
  }
}
