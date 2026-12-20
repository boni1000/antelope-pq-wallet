// WharfKit plugin for the Antelope PQ Wallet browser extension. The extension holds the ML-DSA key, decodes the
// actions itself and asks the user; this plugin only finds it (EIP-6963), sends the payload and checks the answer.
import {
  PermissionLevel, PublicKey, Serializer, Signature, Transaction, WalletPluginMetadata,
  type LoginContext, type ResolvedSigningRequest, type TransactContext, type WalletPluginLoginResponse, type WalletPluginSignResponse,
} from '@wharfkit/session'
import { hexToBytes } from '@noble/hashes/utils.js'

import { levelOfPublicKey, verifyText } from '../core/keys.js'
import { type PqPayload } from '../core/signing.js'
import { WALLET_INFO, type SiteAccount } from '../extension/shared.js'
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
  /**
   * Also accept accounts with an ordinary K1 or R1 key that the user imported into the wallet. They log in as
   * account@active (or the permission the key has) and sign the transaction itself, without pqauth and the relayer.
   * Off by default: the app must then work with sessions that are not account@pq.
   */
  classic?: boolean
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
    const provider = await this.provider()
    const postQuantum = () => provider.request({ method: 'pq_requestAccounts' })
    const accounts = (await (this.options.classic
      ? provider.request({ method: 'antelope_requestAccounts', params: [{ chainId: String(context.chain?.id ?? '') || undefined }] }).catch((e) => {
          // a wallet from before 0.3.0 knows only the post-quantum method
          if (String((e as Error)?.message).includes('Unknown method')) return postQuantum()
          throw e
        })
      : postQuantum())) as SiteAccount[]
    if (accounts?.[0]?.type === 'classic') return this.loginClassic(context, accounts[0])
    const publicKey = unhex(accounts?.[0]?.publicKey, 'public key')
    const response = await this.loginWithKey(context, publicKey)
    this.data = { publicKey: accounts[0].publicKey!.toLowerCase() }
    return response
  }

  private loginClassic(context: LoginContext, a: SiteAccount): WalletPluginLoginResponse {
    if (!context.chain) throw new Error('Choose a chain first')
    if (!/^PUB_(K1|R1)_/.test(a.publicKey)) throw new Error(`Web apps cannot use a key of type ${a.keyName} yet: it can send tokens from the wallet itself`)
    if (!a.authority) throw new Error('This key has no account on this chain. Choose its account in the wallet first')
    this.data = { publicKey: a.publicKey, classic: true }
    return { chain: context.chain.id, permissionLevel: PermissionLevel.from({ actor: a.authority.account, permission: a.authority.permission }) }
  }

  async sign(resolved: ResolvedSigningRequest, context: TransactContext): Promise<WalletPluginSignResponse> {
    const { publicKey, classic } = this.data as { publicKey?: string; classic?: boolean }
    if (!classic) return super.sign(resolved, context)
    const transaction = Transaction.from(resolved.transaction)
    const answer = (await (await this.provider()).request({
      method: 'antelope_signTransaction',
      params: [{ chainId: String(context.chain.id), transaction: Serializer.encode({ object: transaction }).hexString, publicKey }],
    })) as { signature?: string }
    if (typeof answer?.signature !== 'string') throw new Error('The wallet returned no signature')
    const signature = Signature.from(answer.signature)
    if (!signature.recoverDigest(transaction.signingDigest(context.chain.id)).equals(PublicKey.from(publicKey!))) {
      throw new Error("The wallet's signature does not match this session's key")
    }
    return { signatures: [signature] }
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
