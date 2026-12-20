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
  /** Base URL of the service that makes accounts for the wallet (POST /enroll), if this network has one. */
  faucet?: string
  /** The account service asks for an invite code */
  invite?: boolean
  /** Who can change an account the service made, for the popup; nobody when missing */
  owner?: string
  /** pqauth contract and the permission it is given. */
  contract: string
  permission: string
  /** The chain has the key types EM (Ethereum) and ED (ed25519) */
  emEd?: boolean
}

/**
 * Built-in networks. The dev chain is reached through one local port (example/serve.mjs). The relayers of the Alcor
 * testnet and SCPDx listen on 127.0.0.1 of their host; forward them to this machine first, e.g.
 *   ssh -N -L 28960:127.0.0.1:28960 -L 28961:127.0.0.1:28961 relayhost
 * There the relayer also makes the accounts (tools/relayer.mjs with ENROLL=1), paid by the relayer's account.
 */
const LOCAL_NETWORKS: Network[] = [
  {
    id: 'dev',
    name: 'Dev chain (localhost:28952)',
    api: 'http://localhost:28952',
    relayer: 'http://localhost:28952/relay',
    faucet: 'http://localhost:28952/faucet',
    contract: 'pqauth',
    permission: 'pq',
    emEd: true,
  },
  {
    id: 'alcor-testnet',
    name: 'Alcor testnet',
    api: 'https://api.acc.alcor.exchange',
    relayer: 'http://localhost:28960',
    faucet: 'http://localhost:28960',
    contract: 'tvpqauth1111',
    permission: 'pq',
    emEd: true,
  },
  {
    id: 'scpdx',
    name: 'SCPDx',
    api: 'https://scpdx.blockchain2.uni-plovdiv.net',
    relayer: 'http://localhost:28961',
    faucet: 'http://localhost:28961',
    contract: 'tvpqauth1111',
    permission: 'pq',
  },
]

/** The same chains for a release build (scripts/release.mjs): everything over public HTTPS, nothing on this machine. */
const PUBLIC_NETWORKS: Network[] = [
  {
    id: 'scpdx',
    name: 'SCPDx',
    api: 'https://scpdx.blockchain2.uni-plovdiv.net',
    relayer: 'https://scpdx.blockchain2.uni-plovdiv.net/pq',
    faucet: 'https://scpdx.blockchain2.uni-plovdiv.net/pq',
    invite: true,
    owner: 'the chain’s producers (eosio)',
    contract: 'tvpqauth1111',
    permission: 'pq',
  },
  {
    // its relayer runs on the SCPDx server too, under a path of its own
    id: 'alcor-testnet',
    name: 'Alcor testnet',
    api: 'https://api.acc.alcor.exchange',
    relayer: 'https://scpdx.blockchain2.uni-plovdiv.net/pq-alcor',
    faucet: 'https://scpdx.blockchain2.uni-plovdiv.net/pq-alcor',
    invite: true,
    contract: 'tvpqauth1111',
    permission: 'pq',
    emEd: true,
  },
]

/** Set by scripts/release.mjs: true, and the network ids of the release; neither is defined in the ordinary build. */
declare const __RELEASE__: boolean | undefined
declare const __RELEASE_NETWORKS__: string[]
export const NETWORKS: Network[] =
  typeof __RELEASE__ !== 'undefined' && __RELEASE__ ? PUBLIC_NETWORKS.filter((n) => __RELEASE_NETWORKS__.includes(n.id)) : LOCAL_NETWORKS

/** Methods a page may call: provider.request({ method, params }). */
export type RpcMethod = 'pq_requestAccounts' | 'pq_accounts' | 'pq_signActions' | 'antelope_requestAccounts' | 'antelope_accounts' | 'antelope_signTransaction'

/** Told to every page when the answer of pq_accounts may have changed; the page script asks again and tells the dApp. */
export const ACCOUNTS_CHANGED = 'accountsChanged'

export interface WalletAccount {
  /** pq: acts through pqauth. classic: an ordinary key in the account's own permissions, imported. */
  type: 'pq' | 'classic'
  /**
   * pq: hex, 1,952 bytes for ML-DSA-65, 1,312 for ML-DSA-44, 897 for Falcon-512, 1,793 for Falcon-1024.
   * classic: as the chain writes it, PUB_K1_…
   */
  publicKey: string
  /** pqauth scheme: 1 ML-DSA-44, 3 ML-DSA-65, 4 Falcon-512, 5 Falcon-1024; 0 for a classic key */
  scheme: 0 | 1 | 3 | 4 | 5
  /** Key type: the number in its name, or the Antelope type of a classic key */
  level: 44 | 65 | 512 | 1024 | 'K1' | 'R1' | 'EM' | 'ED'
  /** "ML-DSA-65", "Falcon-512", "K1", … */
  keyName: string
  /** The K1 public key for the optional hybrid (PUB_K1_…); empty for a classic key */
  hybridKey: string
  fingerprint: string
}

/** An account's permission that a key can act for alone. */
export interface Authority {
  account: string
  permission: string
}

/** What antelope_requestAccounts and antelope_accounts answer: also which account a classic key acts for there. */
export interface SiteAccount extends WalletAccount {
  authority?: Authority
}

/** A wallet account as the wallet's own pages see it: also its place in the recovery phrase and its name. */
export interface AccountView extends WalletAccount {
  /** Account number in the recovery phrase's key sequence, from 0; from 1000 for imported accounts */
  index: number
  name: string
  /** A K1 public key in the older form, EOS… */
  legacyKey?: string
  /** Has its own private key, which the recovery phrase does not give */
  imported: boolean
}

/** What Export shows for one account. */
export interface ExportedKey {
  label: string
  value: string
  /** Part of what Import takes back; the others are the same key in another form */
  main: boolean
}

/** A site and the wallet accounts (by index) it may see and ask to sign with. */
export interface SiteView {
  origin: string
  accounts: number[]
}

/** What the wallet's pages get for { kind: 'state' }. */
export interface WalletState {
  hasVault: boolean
  unlocked: boolean
  /** The selected account (unlocked only) */
  account?: AccountView
  /** Every account of the wallet, in the order of the list (unlocked only) */
  accounts: AccountView[]
  sites: SiteView[]
  networks: Network[]
  touchId: BioStatus
  /** Safari: what is wrong with the app's copy of the vault, if anything */
  copyProblem?: string
}

/** A transfer the wallet sent itself, kept for the popup's activity list. */
export interface ActivityItem {
  /** ms since 1970 */
  time: number
  network: string
  from: string
  to: string
  quantity: string
  memo: string
  transactionId: string
}

/** What the approval window is asked to show. */
export interface ApprovalView {
  id: string
  kind: 'connect' | 'sign'
  origin: string
  locked: boolean
  fingerprint?: string
  /** Name of the wallet account that would connect or sign, when the wallet is unlocked */
  walletAccount?: string
  /** connect: the site already sees other accounts of this wallet */
  alsoConnected?: string[]
  network?: string
  account?: string
  nonce?: number
  expiration?: string
  actions?: { contract: string; action: string; authorization: string; decoded?: unknown; raw?: string; error?: string }[]
  text?: string
  /** The account uses the hybrid: the K1 key signs as well */
  hybrid?: boolean
  /** sign: an ordinary transaction, signed with a classic key */
  transaction?: boolean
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
  /** Classic key: the permission it acts with, and every permission it controls alone on this network */
  permission?: string
  authorities?: Authority[]
  /** Classic key: this network cannot find accounts by key, so the user has to name the account */
  noLookup?: boolean
  /** Classic key: the account chosen before, which no longer has this key in that permission */
  lost?: Authority
}

export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
export const unhex = (s: string) => {
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error('not hex')
  return Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16))
}

/** chrome.* in Chrome and Edge, browser.* in Firefox and Safari: the APIs used here are the same. */
export const ext: typeof chrome = (globalThis as unknown as { browser?: typeof chrome }).browser ?? chrome
