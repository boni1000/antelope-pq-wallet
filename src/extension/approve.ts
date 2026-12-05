// Approval window: shows what a page asks for, decoded by the wallet itself, and returns the user's answer.
import { ext, type ApprovalView } from './shared.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const id = location.hash.slice(1)

function call<T>(msg: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    ext.runtime.sendMessage(msg, (answer: { result?: T; error?: string } | undefined) => {
      const le = ext.runtime.lastError
      if (le) reject(new Error(le.message))
      else if (!answer) reject(new Error('The wallet did not answer'))
      else if (answer.error) reject(new Error(answer.error))
      else resolve(answer.result as T)
    })
  })
}

function el(tag: string, text?: string, cls?: string) {
  const e = document.createElement(tag)
  if (text !== undefined) e.textContent = text
  if (cls) e.className = cls
  return e
}

async function load() {
  const v = await call<ApprovalView>({ kind: 'getApproval', id })
  $('origin').textContent = v.origin
  $('pw-wrap').classList.toggle('hidden', !v.locked)
  const body = $('body')
  if (v.kind === 'connect') {
    $('title').textContent = 'Connect to this site?'
    body.append(el('p', 'The site will see this wallet’s public key and can ask it to sign. Every signature needs your approval here.'))
    if (v.fingerprint) body.append(el('p', `Key ${v.fingerprint}`, 'mono'))
    $('btn-approve').textContent = 'Connect'
  } else {
    $('title').textContent = 'Sign these actions?'
    const head = el('div', undefined, 'card')
    head.append(el('p', `Account ${v.account}`, 'mono'), el('p', `${v.network} · nonce ${v.nonce} · valid until ${v.expiration} UTC`, 'muted'))
    body.append(head)
    for (const a of v.actions ?? []) {
      const card = el('div', undefined, 'card')
      card.append(el('p', `${a.contract} :: ${a.action}`, 'action-title'), el('p', `as ${a.authorization}`, 'muted'))
      if (a.error) card.append(el('p', a.error, 'warn'), el('pre', a.raw))
      else card.append(el('pre', JSON.stringify(a.decoded, null, 2)))
      body.append(card)
    }
    if (v.hybrid) body.append(el('p', 'Hybrid: signed with your ML-DSA key and your K1 key', 'muted'))
    const t = el('details')
    t.append(el('summary', 'Exact text that will be signed'), el('pre', v.text))
    body.append(t)
    $('btn-approve').textContent = 'Sign'
  }
}

async function answer(approve: boolean) {
  try {
    $<HTMLButtonElement>('btn-approve').disabled = $<HTMLButtonElement>('btn-reject').disabled = true
    await call({ kind: 'resolveApproval', id, approve, password: approve ? $<HTMLInputElement>('pw').value || undefined : undefined })
    window.close()
  } catch (e) {
    $<HTMLButtonElement>('btn-approve').disabled = $<HTMLButtonElement>('btn-reject').disabled = false
    $('error').textContent = String((e as Error).message)
  }
}

$('btn-approve').onclick = () => answer(true)
$('btn-reject').onclick = () => answer(false)
// keep the background worker awake while the user reads
setInterval(() => call({ kind: 'ping' }).catch(() => undefined), 15_000)
load().catch((e) => {
  $('error').textContent = String((e as Error).message)
  $<HTMLButtonElement>('btn-approve').disabled = true
})
