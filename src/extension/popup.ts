// Popup: create or restore the wallet, unlock, see the key and its account, make a test account, manage sites.
import { ext, type Network, type WalletAccount } from './shared.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const views = ['view-new', 'view-create', 'view-restore', 'view-locked', 'view-main']
function show(view: string) {
  for (const v of views) $(v).classList.toggle('hidden', v !== view)
  $('error').textContent = ''
}
function fail(e: unknown) {
  $('error').textContent = String((e as Error)?.message ?? e)
}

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

interface State {
  hasVault: boolean
  unlocked: boolean
  account?: WalletAccount
  connected: string[]
  networks: Network[]
  touchId: { available: boolean; on: boolean }
}
let state: State

async function refresh() {
  state = await call<State>({ kind: 'state' })
  if (!state.hasVault) return show('view-new')
  if (!state.unlocked) {
    $('btn-touchid-unlock').classList.toggle('hidden', !state.touchId.on)
    return show('view-locked')
  }
  show('view-main')
  showTouchId()
  $('fingerprint').textContent = state.account!.fingerprint
  $('keyname').textContent = state.account!.keyName
  showKeyTypes()
  const sel = $<HTMLSelectElement>('network')
  if (!sel.options.length) for (const n of state.networks) sel.add(new Option(n.name, n.id))
  const ul = $('sites')
  ul.replaceChildren()
  if (!state.connected.length) {
    const li = document.createElement('li')
    li.className = 'muted'
    li.textContent = 'none'
    ul.append(li)
  }
  for (const origin of state.connected) {
    const li = document.createElement('li')
    const span = document.createElement('span')
    span.className = 'mono'
    span.textContent = origin
    const b = document.createElement('button')
    b.className = 'alt'
    b.textContent = 'Disconnect'
    b.onclick = () => call({ kind: 'disconnect', origin }).then(refresh, fail)
    li.append(span, b)
    ul.append(li)
  }
  await showChainAccount()
}

async function showChainAccount() {
  $('chain-account').textContent = '…'
  // Only networks with a faucet can create an account from here
  const net = state.networks.find((n) => n.id === $<HTMLSelectElement>('network').value)
  $('btn-faucet').classList.toggle('hidden', !net?.faucet)
  try {
    const r = await call<{ account: string | null; hybrid: boolean }>({ kind: 'chainAccount', network: $<HTMLSelectElement>('network').value })
    $('chain-account').textContent = r.account ?? 'none yet'
    $<HTMLButtonElement>('btn-faucet').disabled = !!r.account
    showHybrid(r.account ? r.hybrid : undefined)
  } catch (e) {
    $('chain-account').textContent = `unreachable (${(e as Error).message})`
  }
}

let hybridOn = false
function showHybrid(on: boolean | undefined) {
  hybridOn = !!on
  $('hybrid-status').textContent = on === undefined ? 'needs an account' : on ? `on (${state.account!.keyName} + K1)` : `off (${state.account!.keyName} only)`
  $('btn-hybrid').textContent = on ? 'Turn off' : 'Turn on'
  $<HTMLButtonElement>('btn-hybrid').disabled = on === undefined
}

const KEY_TYPES: [WalletAccount['level'], string][] = [
  [65, 'ML-DSA-65 (NIST level 3)'],
  [44, 'ML-DSA-44 (level 2)'],
  [512, 'Falcon-512 (level 1)'],
  [1024, 'Falcon-1024 (level 5)'],
]
function showKeyTypes() {
  const sel = $<HTMLSelectElement>('keytype')
  sel.replaceChildren(...KEY_TYPES.filter(([l]) => l !== state.account!.level).map(([l, label]) => new Option(label, String(l))))
}

function showTouchId() {
  const t = state.touchId
  $('touchid-card').classList.toggle('hidden', !t.available && !t.on)
  $('touchid-status').textContent = t.on ? 'on' : 'off'
  $('touchid-pw-wrap').classList.toggle('hidden', t.on)
  $('btn-touchid').textContent = t.on ? 'Turn off' : 'Turn on'
}

function checkPasswords(a: string, b: string) {
  if (a.length < 8) throw new Error('Use a password of at least 8 characters')
  if (a !== b) throw new Error('The passwords differ')
}

$('btn-create').onclick = async () => {
  try {
    const { mnemonic } = await call<{ mnemonic: string }>({ kind: 'newMnemonic' })
    const box = $('mnemonic')
    box.replaceChildren(
      ...mnemonic.split(' ').map((w, i) => {
        const s = document.createElement('span')
        s.dataset.n = String(i + 1)
        s.textContent = w
        return s
      })
    )
    box.dataset.mnemonic = mnemonic
    show('view-create')
  } catch (e) {
    fail(e)
  }
}
$('btn-create-confirm').onclick = async () => {
  try {
    if (!$<HTMLInputElement>('saved').checked) throw new Error('Confirm that you have written the phrase down')
    const pw = $<HTMLInputElement>('pw1').value
    checkPasswords(pw, $<HTMLInputElement>('pw2').value)
    await call({ kind: 'create', mnemonic: $('mnemonic').dataset.mnemonic, password: pw })
    $('mnemonic').replaceChildren()
    delete $('mnemonic').dataset.mnemonic
    await refresh()
  } catch (e) {
    fail(e)
  }
}
$('btn-restore').onclick = () => show('view-restore')
$('btn-create-back').onclick = $('btn-restore-back').onclick = () => show('view-new')
$('btn-restore-confirm').onclick = async () => {
  try {
    const pw = $<HTMLInputElement>('rpw1').value
    checkPasswords(pw, $<HTMLInputElement>('rpw2').value)
    await call({ kind: 'create', mnemonic: $<HTMLTextAreaElement>('restore-words').value, password: pw })
    $<HTMLTextAreaElement>('restore-words').value = ''
    await refresh()
  } catch (e) {
    fail(e)
  }
}
$('btn-unlock').onclick = async () => {
  try {
    await call({ kind: 'unlock', password: $<HTMLInputElement>('unlock-pw').value })
    $<HTMLInputElement>('unlock-pw').value = ''
    await refresh()
  } catch (e) {
    fail(e)
  }
}
$('unlock-pw').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btn-unlock').click()
})
$('btn-touchid-unlock').onclick = async () => {
  try {
    await call({ kind: 'touchIdUnlock' })
    await refresh()
  } catch (e) {
    fail(e)
  }
}
$('btn-touchid').onclick = async () => {
  try {
    $<HTMLButtonElement>('btn-touchid').disabled = true
    if (state.touchId.on) await call({ kind: 'touchIdOff' })
    else {
      await call({ kind: 'touchIdOn', password: $<HTMLInputElement>('touchid-pw').value })
      $<HTMLInputElement>('touchid-pw').value = ''
    }
    await refresh()
  } catch (e) {
    fail(e)
  } finally {
    $<HTMLButtonElement>('btn-touchid').disabled = false
  }
}
$('btn-keytype').onclick = async () => {
  const btn = $<HTMLButtonElement>('btn-keytype')
  try {
    btn.disabled = true
    $('keytype-result').textContent = 'Switching… (signing, sending, waiting for the chain)'
    const r = await call<{ switched: string[]; failed: string[] }>({
      kind: 'switchKey', level: Number($<HTMLSelectElement>('keytype').value), password: $<HTMLInputElement>('keytype-pw').value,
    })
    $<HTMLInputElement>('keytype-pw').value = ''
    await refresh()
    $('keytype-result').textContent =
      [...r.switched, ...r.failed.map((f) => `not switched: ${f}`)].join(' · ') || 'Switched (no account on any network yet)'
  } catch (e) {
    // right under the button: the popup's own error line is at the bottom, out of sight in a long popup
    $('keytype-result').textContent = `Not switched: ${String((e as Error)?.message ?? e)}`
    fail(e)
  } finally {
    btn.disabled = false
  }
}
$('btn-lock').onclick = () => call({ kind: 'lock' }).then(refresh, fail)
$('btn-copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(state.account!.publicKey)
    $('copied').textContent = 'copied'
  } catch (e) {
    fail(e)
  }
}
$('network').onchange = () => showChainAccount()
$('btn-faucet').onclick = async () => {
  try {
    $<HTMLButtonElement>('btn-faucet').disabled = true
    const r = await call<{ account: string }>({ kind: 'faucet', network: $<HTMLSelectElement>('network').value })
    $('chain-account').textContent = r.account
  } catch (e) {
    $<HTMLButtonElement>('btn-faucet').disabled = false
    fail(e)
  }
}

$('btn-hybrid').onclick = async () => {
  try {
    $<HTMLButtonElement>('btn-hybrid').disabled = true
    $('hybrid-status').textContent = '…'
    const r = await call<{ hybrid: boolean }>({ kind: 'hybrid', network: $<HTMLSelectElement>('network').value, on: !hybridOn })
    showHybrid(r.hybrid)
  } catch (e) {
    showHybrid(hybridOn)
    fail(e)
  }
}

refresh().catch(fail)
