// Shared by the extension's background worker, content script, page script and pages.

/** EIP-6963 identity of the wallet; dApps (the WharfKit plugin) find it by rdns. */
export const WALLET_INFO = {
  name: 'Antelope PQ Wallet',
  rdns: 'io.github.boni1000.antelope-pq-wallet',
  icon:
    'data:image/svg+xml;base64,' +
    btoa(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#1f3f8f"/>' +
        '<circle cx="24" cy="32" r="11" fill="none" stroke="#fff" stroke-width="6"/><path d="M35 32h20M47 32v9M53 32v6" stroke="#fff" stroke-width="6" stroke-linecap="round"/></svg>'
    ),
}

/** Messages between the page script and the content script travel by window.postMessage with these tags. */
export const FROM_PAGE = 'antelope-pq-wallet:page'
export const FROM_CONTENT = 'antelope-pq-wallet:content'

export interface Network {
  id: string
  name: string
  /** Chain API (nodeos) base URL. */
  api: string
  /** Relayer base URL (POST /cosign). Not used by the wallet itself, shown for reference. */
  relayer: string
  /** Faucet base URL (POST /enroll), if this network has one. */
  faucet?: string
  /** pqauth contract and the permission it is given. */
  contract: string
  permission: string
}

/**
 * Built-in networks. The dev chain is reached through one local port (example/serve.mjs). The relayers of the Alcor
 * testnet and SCPDx listen on 127.0.0.1 of their host; forward them to this machine first, e.g.
 *   ssh -N -L 28960:127.0.0.1:28960 -L 28961:127.0.0.1:28961 relayhost
 */
export const NETWORKS: Network[] = [
  {
    id: 'dev',
    name: 'Dev chain (localhost:28952)',
    api: 'http://localhost:28952',
    relayer: 'http://localhost:28952/relay',
    faucet: 'http://localhost:28952/faucet',
    contract: 'pqauth',
    permission: 'pq',
  },
  {
    id: 'alcor-testnet',
    name: 'Alcor testnet',
    api: 'https://api.acc.alcor.exchange',
    relayer: 'http://localhost:28960',
    contract: 'tvpqauth1111',
    permission: 'pq',
  },
  {
    id: 'scpdx',
    name: 'SCPDx',
    api: 'https://scpdx.blockchain2.uni-plovdiv.net',
    relayer: 'http://localhost:28961',
    contract: 'tvpqauth1111',
    permission: 'pq',
  },
]

/** Methods a page may call: provider.request({ method, params }). */
export type RpcMethod = 'pq_requestAccounts' | 'pq_accounts' | 'pq_signActions'

export interface WalletAccount {
  /** Hex of the public key: 1,952 bytes for ML-DSA-65, 1,312 for ML-DSA-44, 897 for Falcon-512, 1,793 for Falcon-1024. */
  publicKey: string
  /** pqauth scheme: 1 ML-DSA-44, 3 ML-DSA-65, 4 Falcon-512, 5 Falcon-1024 */
  scheme: 1 | 3 | 4 | 5
  /** Key type, by the number in its name */
  level: 44 | 65 | 512 | 1024
  /** "ML-DSA-65", "Falcon-512", … */
  keyName: string
  /** The K1 public key for the optional hybrid (PUB_K1_…), from the same recovery phrase */
  hybridKey: string
  fingerprint: string
}

/** What the approval window is asked to show. */
export interface ApprovalView {
  id: string
  kind: 'connect' | 'sign'
  origin: string
  locked: boolean
  fingerprint?: string
  network?: string
  account?: string
  nonce?: number
  expiration?: string
  actions?: { contract: string; action: string; authorization: string; decoded?: unknown; raw?: string; error?: string }[]
  text?: string
  /** The account uses the hybrid: the K1 key signs as well */
  hybrid?: boolean
  /** Touch ID can unlock the wallet */
  touchId?: boolean
  /** ... through a passkey in this page (Chrome, Edge), not through the Safari app */
  touchIdWeb?: boolean
}

/** Touch ID state: the Safari app's keychain ("native"), or a passkey with WebAuthn PRF ("web", other browsers). */
export interface BioStatus {
  method: 'native' | 'web'
  /** native: the Mac has Touch ID and the app answers. web: always true here, the page checks the device. */
  available: boolean
  on: boolean
}

/** What the popup shows for the account on one network. */
export interface ChainAccountView {
  account: string | null
  network: string
  hybrid: boolean
  /** eosio.token balances of the account, e.g. ["9.3000 HORN"]; empty when it holds none */
  balances: string[]
  /** The chain's core token with its precision, e.g. "0.0000 HORN", when the chain has the system contract */
  core?: string
  /** Why the balances could not be read, if they could not */
  balanceError?: string
}

export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
export const unhex = (s: string) => {
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error('not hex')
  return Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16))
}

/** chrome.* in Chrome and Edge, browser.* in Firefox and Safari: the APIs used here are the same. */
export const ext: typeof chrome = (globalThis as unknown as { browser?: typeof chrome }).browser ?? chrome
