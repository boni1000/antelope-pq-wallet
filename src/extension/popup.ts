// Popup: create or restore the wallet, unlock, see the account and its balance, the key, make a test account, manage
// sites.
import { ext, type BioStatus, type ChainAccountView, type Network, type WalletAccount } from './shared.js'
import { bioLabel, platformAvailable } from './webauthn.js'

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
  touchId: BioStatus
}
let state: State

async function refresh() {
  state = await call<State>({ kind: 'state' })
  if (!state.hasVault) return show('view-new')
  if (!state.unlocked) {
    $('btn-touchid-unlock').textContent = `Unlock with ${state.touchId.method === 'native' ? 'Touch ID' : bioLabel()}`
    $('btn-touchid-unlock').classList.toggle('hidden', !state.touchId.on)
    return show('view-locked')
  }
  show('view-main')
  await showTouchId()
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

/** "1010609.3315 HORN" -> ["1,010,609.3315", "HORN"] */
function splitAsset(a: string): [string, string] {
  const [amount = '', symbol = ''] = a.trim().split(/\s+/)
  const [int, frac] = amount.split('.')
  const grouped = int.replace(/\B(?=(\d{3})+(?!\d))/g, ',')
  return [frac === undefined ? grouped : `${grouped}.${frac}`, symbol]
}

let accountSeq = 0
async function showChainAccount() {
  const seq = ++accountSeq // a slower answer for a network switched away from is dropped
  const network = $<HTMLSelectElement>('network').value
  $('chain-account').textContent = '…'
  $('balance-note').textContent = ''
  // Only networks with a faucet can create an account from here
  const net = state.networks.find((n) => n.id === network)
  $('btn-faucet').classList.toggle('hidden', !net?.faucet)
  $('faucet-note').classList.toggle('hidden', !net?.faucet)
  try {
    const r = await call<ChainAccountView>({ kind: 'chainAccount', network })
    if (seq !== accountSeq) return
    $('chain-account').textContent = r.account ?? 'none yet'
    $<HTMLButtonElement>('btn-faucet').disabled = !!r.account
    showHybrid(r.account ? r.hybrid : undefined)
    showBalances(r)
  } catch (e) {
    if (seq !== accountSeq) return
    $('chain-account').textContent = `unreachable (${(e as Error).message})`
    $('balance-wrap').classList.add('hidden')
  }
}

/** MetaMask style: the core token big, the account's other eosio.token tokens under it. */
function showBalances(r: ChainAccountView) {
  const wrap = $('balance-wrap')
  if (!r.account) {
    wrap.classList.add('hidden')
    $('balance-note').textContent = `No account for this key on ${r.network} yet.`
    return
  }
  if (r.balanceError) {
    wrap.classList.add('hidden')
    $('balance-note').textContent = `Balance not read: ${r.balanceError}`
    return
  }
  const coreSymbol = r.core?.split(' ')[1]
  // the core token, even at zero; on a chain without the system contract, the first token it has
  const main = r.balances.find((b) => b.endsWith(` ${coreSymbol}`)) ?? (coreSymbol ? r.core : r.balances[0]) ?? '0'
  const [amount, symbol] = splitAsset(main)
  $('balance-amount').textContent = amount
  $('balance-symbol').textContent = symbol
  const ul = $('tokens')
  ul.replaceChildren(
    ...r.balances
      .filter((b) => b !== main)
      .map((b) => {
        const [a, s] = splitAsset(b)
        const li = document.createElement('li')
        const x = document.createElement('span')
        x.textContent = a
        const y = document.createElement('span')
        y.textContent = s
        li.append(x, y)
        return li
      })
  )
  wrap.classList.remove('hidden')
  $('balance-note').textContent = `eosio.token · read ${new Date().toLocaleTimeString()}`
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

async function showTouchId() {
  const t = state.touchId
  const web = t.method === 'web'
  const name = web ? bioLabel() : 'Touch ID'
  const available = web ? await platformAvailable() : t.available
  $('touchid-card').classList.toggle('hidden', !available && !t.on)
  $('touchid-title').textContent = name
  $('touchid-status').textContent = t.on ? 'on' : 'off'
  // web: the password is typed in the Touch ID window, which makes the passkey
  $('touchid-pw-wrap').classList.toggle('hidden', t.on || web)
  $('btn-touchid').textContent = t.on ? 'Turn off' : 'Turn on'
  $('touchid-note').textContent = web
    ? `Unlock with ${name} instead of the password. Your browser keeps a passkey for this wallet; its secret, released only after ${name}, encrypts the password stored here. Turning it off deletes the encrypted password; the passkey itself stays in your browser's password manager until you delete it there.`
    : 'Unlock with a fingerprint instead of the password. The password stays in the macOS keychain and is released only after Touch ID. Adding or removing a fingerprint turns this off.'
}

/** Touch ID through a passkey runs in a window of its own: the toolbar popup can close when the prompt takes focus. */
function openBioWindow(mode: 'enroll' | 'unlock') {
  const url = ext.runtime.getURL(`bio.html#${mode}`)
  ext.windows.create({ url, type: 'popup', width: 420, height: 380 }).catch(() => ext.tabs.create({ url }))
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
  if (state.touchId.method === 'web') return openBioWindow('unlock')
  try {
    await call({ kind: 'touchIdUnlock' })
    await refresh()
  } catch (e) {
    fail(e)
  }
}
$('btn-touchid').onclick = async () => {
  if (state.touchId.method === 'web' && !state.touchId.on) return openBioWindow('enroll')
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
$('btn-refresh').onclick = () => showChainAccount()
$('btn-faucet').onclick = async () => {
  try {
    $<HTMLButtonElement>('btn-faucet').disabled = true
    const r = await call<{ account: string }>({ kind: 'faucet', network: $<HTMLSelectElement>('network').value })
    $('chain-account').textContent = r.account
    setTimeout(() => showChainAccount().catch(fail), 1500) // balance, once the new account is in a block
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
