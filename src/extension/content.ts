// Content script: puts the page script into the page, then relays its requests to the background worker.
// The background worker takes the page's origin from the browser (sender.url), not from the message.
import { ACCOUNTS_CHANGED, FROM_CONTENT, FROM_PAGE, ext } from './shared.js'

const script = document.createElement('script')
script.src = ext.runtime.getURL('inpage.js')
script.onload = () => script.remove()
;(document.head || document.documentElement).appendChild(script)

window.addEventListener('message', (event) => {
  if (event.source !== window || event.origin !== location.origin) return
  const msg = event.data as { source?: string; id?: string; method?: string; params?: unknown[] }
  if (msg?.source !== FROM_PAGE || typeof msg.id !== 'string' || typeof msg.method !== 'string') return
  const reply = (body: { result?: unknown; error?: string }) => window.postMessage({ source: FROM_CONTENT, id: msg.id, ...body }, location.origin)
  try {
    ext.runtime.sendMessage({ kind: 'rpc', method: msg.method, params: msg.params ?? [] }, (answer) => {
      const lastError = ext.runtime.lastError
      if (lastError) reply({ error: lastError.message ?? 'The wallet did not answer' })
      else reply(answer ?? { error: 'The wallet did not answer' })
    })
  } catch (e) {
    reply({ error: `The wallet is not available: ${(e as Error).message}` })
  }
})

// The wallet says its accounts for pages may have changed (another account selected, locked, a site disconnected):
// passed on without details; the page script asks pq_accounts again, which answers for this page's origin.
ext.runtime.onMessage.addListener((msg: { kind?: string } | undefined) => {
  if (msg?.kind === ACCOUNTS_CHANGED) window.postMessage({ source: FROM_CONTENT, event: ACCOUNTS_CHANGED }, location.origin)
  return undefined
})
