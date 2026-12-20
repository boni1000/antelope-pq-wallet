// Approval window: shows what a page asks for, decoded by the wallet itself, and returns the user's answer.
import { ext, type ApprovalView } from './shared.js'
import { bioLabel, recoverPassword, type BioRecord } from './webauthn.js'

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

let touchIdWeb = false
async function load() {
  const v = await call<ApprovalView>({ kind: 'getApproval', id })
  touchIdWeb = !!v.touchIdWeb
  const bio = touchIdWeb ? bioLabel() : 'Touch ID'
  $('origin').textContent = v.origin
  $('pw-wrap').classList.toggle('hidden', !v.locked)
  $('btn-approve-touchid').classList.toggle('hidden', !(v.locked && v.touchId))
  const body = $('body')
  if (v.kind === 'connect') {
    $('title').textContent = 'Connect to this site?'
    body.append(el('p', 'The site will see this account’s public key and can ask it to sign. Every signature needs your approval here.'))
    if (v.walletAccount) {
      const card = el('div', undefined, 'card')
      card.append(el('p', v.walletAccount, 'action-title'))
      if (v.fingerprint) card.append(el('p', `Key ${v.fingerprint}`, 'mono'))
      body.append(card)
    } else {
      body.append(el('p', 'The account the wallet shows after you unlock it will be connected.', 'muted'))
    }
    if (v.alsoConnected?.length) body.append(el('p', `Already connected to this site: ${v.alsoConnected.join(', ')}`, 'muted'))
    $('btn-approve').textContent = 'Connect'
    $('btn-approve-touchid').textContent = `Connect with ${bio}`
  } else {
    $('title').textContent = v.transaction ? 'Sign this transaction?' : 'Sign these actions?'
    const head = el('div', undefined, 'card')
    if (v.transaction) head.append(el('p', `${v.network} · valid until ${v.expiration} UTC`, 'muted'))
    else head.append(el('p', `Account ${v.account}`, 'mono'), el('p', `${v.network} · nonce ${v.nonce} · valid until ${v.expiration} UTC`, 'muted'))
    if (v.walletAccount) head.append(el('p', `Signed by ${v.walletAccount}${v.fingerprint ? ` · key ${v.fingerprint}` : ''}`, 'muted'))
    body.append(head)
    for (const a of v.actions ?? []) {
      const card = el('div', undefined, 'card')
      card.append(el('p', `${a.contract} :: ${a.action}`, 'action-title'), el('p', `as ${a.authorization}`, 'muted'))
      if (a.error) card.append(el('p', a.error, 'warn'))
      if (a.decoded !== undefined) card.append(el('pre', JSON.stringify(a.decoded, null, 2)))
      if (a.raw !== undefined) card.append(el('pre', a.raw))
      body.append(card)
    }
    if (v.hybrid) body.append(el('p', 'Hybrid: signed with your post-quantum key and your K1 key', 'muted'))
    const t = el('details')
    t.append(el('summary', v.transaction ? 'Transaction digest that will be signed' : 'Exact text that will be signed'), el('pre', v.text))
    body.append(t)
    $('btn-approve').textContent = 'Sign'
    $('btn-approve-touchid').textContent = `Sign with ${bio}`
  }
}

const buttons = () => ['btn-approve', 'btn-approve-touchid', 'btn-reject'].map((b) => $<HTMLButtonElement>(b))
async function answer(approve: boolean, touchId = false) {
  try {
    for (const b of buttons()) b.disabled = true
    let password = approve && !touchId ? $<HTMLInputElement>('pw').value || undefined : undefined
    if (approve && touchId && touchIdWeb) {
      // passkey in this window (Chrome, Edge): the fingerprint releases the password, which unlocks as if typed
      const record = await call<BioRecord | null>({ kind: 'bioWebGet' })
      if (!record) throw new Error(`${bioLabel()} is not on for this wallet`)
      password = await recoverPassword(record)
      touchId = false
    }
    await call({ kind: 'resolveApproval', id, approve, password, touchId: approve && touchId })
    window.close()
  } catch (e) {
    for (const b of buttons()) b.disabled = false
    $('error').textContent = String((e as Error).message)
  }
}

$('btn-approve').onclick = () => answer(true)
$('btn-approve-touchid').onclick = () => answer(true, true)
$('btn-reject').onclick = () => answer(false)
// keep the background worker awake while the user reads
setInterval(() => call({ kind: 'ping' }).catch(() => undefined), 15_000)
load().catch((e) => {
  $('error').textContent = String((e as Error).message)
  $<HTMLButtonElement>('btn-approve').disabled = true
})
