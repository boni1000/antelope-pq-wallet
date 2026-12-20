// Page script: the wallet's provider, announced with EIP-6963 so dApps can find it next to other wallets.
//   provider.request({ method: 'pq_requestAccounts' })            -> [{ publicKey, scheme, level, keyName, fingerprint, hybridKey }, …]
//   provider.request({ method: 'pq_accounts' })                   -> same, or [] if not connected or locked
//   provider.request({ method: 'pq_signActions', params: [payload] }) -> { signature, publicKey } (hex)
//   provider.on('accountsChanged', (accounts) => …)                -> what pq_accounts answers now; removeListener to stop
//   provider.request({ method: 'antelope_requestAccounts', params: [{ chainId }] }) and 'antelope_accounts': the same, with
//     accounts that have an ordinary key as well (type 'classic', publicKey 'PUB_K1_…', authority { account, permission })
//   provider.request({ method: 'antelope_signTransaction', params: [{ chainId, transaction, publicKey }] })
//     -> { signature, publicKey }: an ordinary transaction (packed, hex) signed with a classic key
// A wallet has several accounts; a site gets the ones the user connected to it, the one the wallet shows first.
// The payload is what pqauth signs over: chain id, contract, account, nonce, expiration, actions (data as hex).
import { ACCOUNTS_CHANGED, FROM_CONTENT, FROM_PAGE, WALLET_INFO } from './shared.js'

/** crypto.randomUUID exists only on HTTPS pages and localhost; some sites the wallet serves are plain HTTP. */
const uuid = () =>
  crypto.randomUUID?.() ??
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (b, i) => (i === 6 ? (b & 15) | 64 : i === 8 ? (b & 63) | 128 : b).toString(16).padStart(2, '0'))
    .join('')
    .replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-')

const waiting = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void; method: string }>()

type Listener = (accounts: unknown) => void
const listeners = new Set<Listener>()
let lastAccounts: string | undefined
/** How this page asks for its accounts: pq_accounts, or antelope_accounts with its parameters. */
let ask: { method: string; params?: unknown[] } = { method: 'pq_accounts' }

/** Asks for the accounts again and tells the listeners, if the answer is another one than they were told last. */
async function tellAccounts() {
  if (!listeners.size) return
  try {
    const before = lastAccounts
    const accounts = await provider.request(ask) // its answer becomes lastAccounts (below)
    if (JSON.stringify(accounts) === before) return
    for (const l of [...listeners]) {
      try {
        l(accounts)
      } catch {
        // a listener's own error
      }
    }
  } catch {
    // the wallet did not answer: nothing to tell
  }
}

window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== location.origin) return
  const msg = event.data as { source?: string; id?: string; result?: unknown; error?: string; event?: string }
  if (msg?.source === FROM_CONTENT && msg.event === ACCOUNTS_CHANGED) return void tellAccounts()
  if (msg?.source !== FROM_CONTENT || typeof msg.id !== 'string') return
  const w = waiting.get(msg.id)
  if (!w) return
  waiting.delete(msg.id)
  if (msg.error) return w.reject(new Error(msg.error))
  // what the page was told last, so that an event is passed on only when the accounts really changed
  if (/_(accounts|requestAccounts)$/.test(w.method)) lastAccounts = JSON.stringify(msg.result)
  w.resolve(msg.result)
})

const provider = Object.freeze({
  isAntelopePqWallet: true,
  on(event: string, listener: Listener) {
    if (event === ACCOUNTS_CHANGED && typeof listener === 'function') listeners.add(listener)
    return provider
  },
  removeListener(event: string, listener: Listener) {
    if (event === ACCOUNTS_CHANGED) listeners.delete(listener)
    return provider
  },
  request({ method, params }: { method: string; params?: unknown[] }): Promise<unknown> {
    if (/_(accounts|requestAccounts)$/.test(method)) ask = { method: method.replace('requestAccounts', 'accounts'), params }
    return new Promise((resolve, reject) => {
      const id = uuid()
      waiting.set(id, { resolve, reject, method })
      window.postMessage({ source: FROM_PAGE, id, method, params: params ?? [] }, location.origin)
    })
  },
})

const info = Object.freeze({ uuid: uuid(), ...WALLET_INFO })
const announce = () => window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }))
window.addEventListener('eip6963:requestProvider', announce)
announce()
