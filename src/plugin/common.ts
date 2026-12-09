// Shared by the post-quantum WharfKit wallet plugins. The session signs as account@pq; `sign` turns the dApp's
// transaction into pqauth::exec: the user signs the actions with ML-DSA, the relayer wraps and signs exec with its
// own key, and the plugin returns that transaction for Session Kit to broadcast (allowModify, on by default).
import {
  AbstractWalletPlugin,
  Action,
  APIClient,
  Checksum256,
  Name,
  PermissionLevel,
  PublicKey,
  Serializer,
  Signature,
  Transaction,
  type LoginContext,
  type NameType,
  type ResolvedSigningRequest,
  type TransactContext,
  type WalletPlugin,
  type WalletPluginConfig,
  type WalletPluginLoginResponse,
  type WalletPluginSignResponse,
} from '@wharfkit/session'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

import { verifyHybrid } from '../core/hybrid.js'
import { levelOfPublicKey, schemeOfLevel } from '../core/keys.js'
import { keyFingerprint, payloadSigningText, SCHEME_MLDSA44, SCHEME_QRL_MLDSA87, type ActionJson, type PqPayload } from '../core/signing.js'

export interface PqPluginOptions {
  /** Relayer base URL; the plugin posts to `${relayer}/cosign`. */
  relayer: string
  /** The pqauth contract account. Default `pqauth`. */
  contract?: string
  /** The permission the account gave to pqauth@eosio.code. Default `pq`. */
  permission?: string
}

/** No account has registered this key in pqauth yet. `scheme` is the one to register it with (pqauth::regkey). */
export class NoPqAccount extends Error {
  readonly scheme: number
  constructor(readonly publicKey: Uint8Array) {
    super(`No account uses this post-quantum key yet (key ${keyFingerprint(publicKey)}). Create one first`)
    this.name = 'NoPqAccount'
    const level = levelOfPublicKey(publicKey)
    this.scheme = publicKey.length === 2592 ? SCHEME_QRL_MLDSA87 : level ? schemeOfLevel(level) : SCHEME_MLDSA44
  }
}

interface KeyRow {
  account: string
  scheme: number
  pubkey: string
  nonce: number | string
}

/** The account that registered this public key in pqauth (secondary index bykey = sha256 of the key). */
export async function findAccount(client: APIClient, contract: NameType, publicKey: Uint8Array): Promise<Name | undefined> {
  const hash = Checksum256.from(sha256(publicKey))
  const res = await client.v1.chain.get_table_rows({
    code: contract, scope: contract, table: 'keys', index_position: 'secondary', key_type: 'sha256', lower_bound: hash, upper_bound: hash, limit: 1,
  })
  const row = res.rows[0] as KeyRow | undefined
  return row && row.pubkey.toLowerCase() === bytesToHex(publicKey) ? Name.from(row.account) : undefined
}

/** The account's key in pqauth: its scheme and the next nonce pqauth expects; undefined if it has no key. */
export async function keyOf(client: APIClient, contract: NameType, account: NameType): Promise<{ scheme: number; nonce: number } | undefined> {
  const name = Name.from(account)
  const res = await client.v1.chain.get_table_rows({ code: contract, scope: contract, table: 'keys', lower_bound: name, upper_bound: name, limit: 1 })
  const row = res.rows[0] as KeyRow | undefined
  return row && String(row.account) === String(name) ? { scheme: Number(row.scheme), nonce: Number(row.nonce) } : undefined
}

/** The classical key an account registered for the hybrid, or undefined if it does not use the hybrid. */
export async function hybridKeyOf(client: APIClient, contract: NameType, account: NameType): Promise<PublicKey | undefined> {
  const name = Name.from(account)
  const res = await client.v1.chain.get_table_rows({ code: contract, scope: contract, table: 'hybrid', lower_bound: name, upper_bound: name, limit: 1 })
  const row = res.rows[0] as { account: string; key: string } | undefined
  return row && String(row.account) === String(name) ? PublicKey.from(row.key) : undefined
}

/** The next nonce pqauth expects from the account, or undefined if it has no key. */
export async function nonceOf(client: APIClient, contract: NameType, account: NameType): Promise<number | undefined> {
  return (await keyOf(client, contract, account))?.nonce
}

export function actionJson(a: Action): ActionJson {
  return {
    account: String(a.account),
    name: String(a.name),
    authorization: a.authorization.map((p) => ({ actor: String(p.actor), permission: String(p.permission) })),
    data: a.data.hexString,
  }
}

interface CosignResponse {
  packed_trx: string
  signature: string
  error?: string
}

async function cosign(relayer: string, payload: unknown): Promise<CosignResponse> {
  const res = await fetch(`${relayer.replace(/\/$/, '')}/cosign`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) })
  const json = (await res.json().catch(() => ({ error: `relayer answered ${res.status}` }))) as CosignResponse
  if (!res.ok || json.error) throw new Error(`Relayer: ${json.error ?? res.status}`)
  return json
}

export abstract class PqWalletPlugin extends AbstractWalletPlugin implements WalletPlugin {
  readonly config: WalletPluginConfig = { requiresChainSelect: true, requiresPermissionSelect: false }

  protected readonly pq: Required<PqPluginOptions>

  constructor(options: PqPluginOptions) {
    super()
    this.pq = { contract: 'pqauth', permission: 'pq', ...options }
  }

  /** Sign the text with the post-quantum key; the subclass checks the key is the session's. */
  protected abstract signText(text: string): Promise<Uint8Array>

  /**
   * The K1 signature over sha256(text) for an account that uses the hybrid, by the key registered as `hybridKey`.
   * Wallets without a K1 key of their own (the QRL wallet) cannot act for such an account.
   */
  protected signHybridText(_text: string, _hybridKey: PublicKey): Promise<Signature> {
    throw new Error('This account also needs a K1 signature (hybrid), which this wallet cannot make')
  }

  /**
   * Sign a payload: the ML-DSA signature, and the K1 signature if the account uses the hybrid. By default the text is
   * built here and signed; a wallet that builds the text itself overrides this.
   */
  protected async signPayload(_payload: PqPayload, text: string, hybridKey?: PublicKey): Promise<{ signature: Uint8Array; hybrid?: Signature }> {
    const signature = await this.signText(text)
    return { signature, hybrid: hybridKey ? await this.signHybridText(text, hybridKey) : undefined }
  }

  protected async loginWithKey(context: LoginContext, publicKey: Uint8Array): Promise<WalletPluginLoginResponse> {
    if (!context.chain) throw new Error('Choose a chain first')
    const account = await findAccount(context.getClient(context.chain), this.pq.contract, publicKey)
    if (!account) throw new NoPqAccount(publicKey)
    return { chain: context.chain.id, permissionLevel: PermissionLevel.from({ actor: account, permission: this.pq.permission }) }
  }

  async sign(resolved: ResolvedSigningRequest, context: TransactContext): Promise<WalletPluginSignResponse> {
    const tx = resolved.transaction
    const account = context.permissionLevel.actor
    const level = PermissionLevel.from({ actor: account, permission: this.pq.permission })
    if (tx.context_free_actions.length > 0) throw new Error('pqauth does not run context-free actions')
    for (const a of tx.actions) {
      if (a.authorization.length !== 1 || !a.authorization[0].equals(level)) {
        throw new Error(`pqauth runs only actions authorized as ${level}; ${a.account}::${a.name} asks for ${a.authorization.join(', ')}`)
      }
    }
    const key = await keyOf(context.client, this.pq.contract, account)
    if (!key) throw new Error(`${account} has no post-quantum key in ${this.pq.contract}`)
    const nonce = key.nonce

    const payload: PqPayload = {
      chainId: String(context.chain.id),
      contract: this.pq.contract,
      account: String(account),
      nonce,
      expiration: String(tx.expiration),
      actions: tx.actions.map(actionJson),
    }
    const text = payloadSigningText(payload, key.scheme)
    const hybridKey = await hybridKeyOf(context.client, this.pq.contract, account)
    const { signature, hybrid } = await this.signPayload(payload, text, hybridKey)
    if (hybridKey && (!hybrid || !verifyHybrid(hybrid, text, hybridKey))) throw new Error("The wallet's K1 signature does not match the account's hybrid key")
    const out = await cosign(this.pq.relayer, {
      account: payload.account, nonce, expiration: payload.expiration, actions: payload.actions, sig: bytesToHex(signature),
      ...(hybrid ? { hybrid_sig: String(hybrid) } : {}),
    })

    // The relayer's transaction replaces the dApp's: resolve it as a full transaction (its header is kept)
    const relayed = Serializer.decode({ data: out.packed_trx, type: Transaction })
    const request = await context.createRequest({ transaction: relayed })
    const next = await context.resolve(request)
    if (!next.transaction.id.equals(relayed.id)) throw new Error('The relayer transaction changed while resolving it')
    return { resolved: next, signatures: [Signature.from(out.signature)] }
  }
}
