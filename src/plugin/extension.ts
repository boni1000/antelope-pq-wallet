// WharfKit plugin for the Antelope PQ Wallet browser extension. The extension holds the ML-DSA key, decodes the
// actions itself and asks the user; this plugin only finds it (EIP-6963), sends the payload and checks the answer.
import { Signature, WalletPluginMetadata, type LoginContext, type PublicKey, type WalletPluginLoginResponse } from '@wharfkit/session'
import { hexToBytes } from '@noble/hashes/utils.js'

import { levelOfPublicKey, verifyText } from '../core/keys.js'
import { type PqPayload } from '../core/signing.js'
import { WALLET_INFO } from '../extension/shared.js'
import { PqWalletPlugin, type PqPluginOptions } from './common.js'

export interface Eip1193Like {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>
}

/** Find the extension among the wallets that announce themselves (EIP-6963). */
export function discoverPqExtension(ms = 300): Promise<Eip1193Like | undefined> {
  if (typeof window === 'undefined') return Promise.resolve(undefined)
  return new Promise((resolve) => {
    let found: Eip1193Like | undefined
    const on = (event: Event) => {
      const d = (event as CustomEvent).detail as { info?: { rdns?: string }; provider?: Eip1193Like } | undefined
      if (d?.info?.rdns === WALLET_INFO.rdns && d.provider) found = d.provider
    }
    window.addEventListener('eip6963:announceProvider', on)
    window.dispatchEvent(new Event('eip6963:requestProvider'))
    setTimeout(() => {
      window.removeEventListener('eip6963:announceProvider', on)
      resolve(found)
    }, ms)
  })
}

export interface WalletPluginPqExtensionOptions extends PqPluginOptions {
  provider?: Eip1193Like
  discoveryMs?: number
}

const unhex = (s: unknown, what: string) => {
  if (typeof s !== 'string' || !/^([0-9a-f]{2})+$/i.test(s)) throw new Error(`The wallet returned no ${what}`)
  return hexToBytes(s.toLowerCase())
}

export class WalletPluginPqExtension extends PqWalletPlugin {
  readonly metadata = WalletPluginMetadata.from({
    name: 'Antelope PQ Wallet',
    description: 'Post-quantum keys in the Antelope PQ Wallet browser extension',
    logo: WALLET_INFO.icon,
    homepage: 'https://github.com/boni1000/antelope-pq-wallet',
    download: 'https://github.com/boni1000/antelope-pq-wallet/releases/latest',
  })

  private readonly options: WalletPluginPqExtensionOptions

  constructor(options: WalletPluginPqExtensionOptions) {
    super(options)
    this.options = options
  }

  get id() {
    return 'antelope-pq-extension'
  }

  async login(context: LoginContext): Promise<WalletPluginLoginResponse> {
    const accounts = (await (await this.provider()).request({ method: 'pq_requestAccounts' })) as { publicKey?: string }[]
    const publicKey = unhex(accounts?.[0]?.publicKey, 'public key')
    const response = await this.loginWithKey(context, publicKey)
    this.data = { publicKey: accounts[0].publicKey!.toLowerCase() }
    return response
  }

  protected signText(): Promise<Uint8Array> {
    throw new Error('The extension signs payloads, not text')
  }

  /**
   * The extension builds the text itself, and adds the K1 signature if the account uses the hybrid (it reads that from
   * the chain on its own). Here the answer is checked against the text built in the page.
   */
  protected async signPayload(payload: PqPayload, text: string, hybridKey?: PublicKey): Promise<{ signature: Uint8Array; hybrid?: Signature }> {
    const { publicKey } = this.data as { publicKey?: string }
    if (typeof publicKey !== 'string') throw new Error('Log in with the wallet again')
    const answer = (await (await this.provider()).request({ method: 'pq_signActions', params: [payload] })) as { signature?: string; publicKey?: string; hybridSignature?: string }
    const signature = unhex(answer?.signature, 'signature')
    if (!levelOfPublicKey(unhex(answer?.publicKey, 'public key')) || answer.publicKey!.toLowerCase() !== publicKey) {
      throw new Error('The wallet signed with another key than this session')
    }
    if (!verifyText(hexToBytes(publicKey), text, signature)) throw new Error("The wallet's signature does not verify")
    if (hybridKey && typeof answer.hybridSignature !== 'string') throw new Error('The wallet did not add the K1 signature this account needs (hybrid)')
    return { signature, hybrid: hybridKey ? Signature.from(answer.hybridSignature!) : undefined }
  }

  private async provider(): Promise<Eip1193Like> {
    const p = this.options.provider ?? (await discoverPqExtension(this.options.discoveryMs ?? 300))
    if (!p) throw new Error('The Antelope PQ Wallet extension is not in this browser, or not allowed on this site. Download: https://github.com/boni1000/antelope-pq-wallet/releases/latest')
    return p
  }
}
