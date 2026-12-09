// Page script: the wallet's provider, announced with EIP-6963 so dApps can find it next to other wallets.
//   provider.request({ method: 'pq_requestAccounts' })            -> [{ publicKey, scheme, level, keyName, fingerprint, hybridKey }]
//   provider.request({ method: 'pq_accounts' })                   -> same, or [] if not connected
//   provider.request({ method: 'pq_signActions', params: [payload] }) -> { signature, publicKey } (hex)
// The payload is what pqauth signs over: chain id, contract, account, nonce, expiration, actions (data as hex).
import { FROM_CONTENT, FROM_PAGE, WALLET_INFO } from './shared.js'

const waiting = new Map<string, { resolve: (v: unknown) => void; reject: (e: Error) => void }>()

window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== location.origin) return
  const msg = event.data as { source?: string; id?: string; result?: unknown; error?: string }
  if (msg?.source !== FROM_CONTENT || typeof msg.id !== 'string') return
  const w = waiting.get(msg.id)
  if (!w) return
  waiting.delete(msg.id)
  if (msg.error) w.reject(new Error(msg.error))
  else w.resolve(msg.result)
})

const provider = Object.freeze({
  isAntelopePqWallet: true,
  request({ method, params }: { method: string; params?: unknown[] }): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID()
      waiting.set(id, { resolve, reject })
      window.postMessage({ source: FROM_PAGE, id, method, params: params ?? [] }, location.origin)
    })
  },
})

const info = Object.freeze({ uuid: crypto.randomUUID(), ...WALLET_INFO })
const announce = () => window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }))
window.addEventListener('eip6963:requestProvider', announce)
announce()
