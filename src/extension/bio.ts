// Touch ID window for browsers without the Safari app: turns it on (#enroll) or unlocks with it (#unlock). A window of
// its own, because the toolbar popup can close when the system's fingerprint prompt takes the focus.
import { ext } from './shared.js'
import { bioLabel, enroll, recoverPassword, type BioRecord } from './webauthn.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const mode = location.hash.slice(1) === 'enroll' ? 'enroll' : 'unlock'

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

function show(view: string) {
  for (const v of ['view-enroll', 'view-unlock', 'view-done']) $(v).classList.toggle('hidden', v !== view)
}

/** Done: say so, give the toolbar popup back where the browser allows it, close this window. */
async function finish(text: string) {
  show('view-done')
  $('done-text').textContent = text
  $('error').textContent = ''
  try {
    const w = await ext.windows.getLastFocused({ windowTypes: ['normal'] })
    await (ext.action as unknown as { openPopup?: (o: { windowId?: number }) => Promise<void> }).openPopup?.({ windowId: w.id })
  } catch {
    // not supported here: the user opens the popup again
  }
  setTimeout(() => window.close(), 900)
}

function busy(on: boolean) {
  for (const b of Array.from(document.querySelectorAll('button'))) b.disabled = on
}

async function turnOn() {
  try {
    busy(true)
    $('error').textContent = ''
    const password = $<HTMLInputElement>('pw').value
    await call({ kind: 'checkPassword', password }) // before a passkey is made for nothing
    const record = await enroll(password)
    await call({ kind: 'bioWebSave', password, record })
    $<HTMLInputElement>('pw').value = ''
    await finish(`${bioLabel()} is on. Next time, unlock with ${bioLabel()}.`)
  } catch (e) {
    $('error').textContent = String((e as Error).message)
  } finally {
    busy(false)
  }
}

async function unlock() {
  try {
    busy(true)
    $('error').textContent = ''
    const record = await call<BioRecord | null>({ kind: 'bioWebGet' })
    if (!record) throw new Error(`${bioLabel()} is not on for this wallet`)
    await call({ kind: 'unlock', password: await recoverPassword(record) })
    await finish('Unlocked.')
  } catch (e) {
    $('error').textContent = String((e as Error).message)
  } finally {
    busy(false)
  }
}

for (const s of Array.from(document.querySelectorAll('.bio-name'))) s.textContent = bioLabel()
$('title').textContent = `${bioLabel()} – Antelope PQ Wallet`
document.title = $('title').textContent
$('btn-enroll').onclick = turnOn
$('pw').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') turnOn()
})
$('btn-unlock').onclick = unlock
$('btn-cancel').onclick = $('btn-cancel2').onclick = () => window.close()
show(mode === 'enroll' ? 'view-enroll' : 'view-unlock')
if (mode === 'unlock') unlock() // the window has the focus: start right away; the button is there if this one fails
