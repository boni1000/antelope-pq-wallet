// Popup: create or restore the wallet and unlock it; then, like other wallets: the network and the account at the top,
// the account's balance, Send and Receive; behind them the account list (add, rename, remove), one account's details
// (key, K1 hybrid, key type) and the wallet's settings (Touch ID, connected sites, recovery phrase).
import { ext, type AccountView, type ActivityItem, type ChainAccountView, type Network, type WalletState } from './shared.js'
import { bioLabel, platformAvailable } from './webauthn.js'

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const input = (id: string) => $<HTMLInputElement>(id)
const views = ['view-new', 'view-create', 'view-restore', 'view-locked', 'view-main', 'view-accounts', 'view-account', 'view-send', 'view-receive', 'view-settings']
/** The views behind the wallet view: they have a Back button, and a locked wallet leaves them. */
const subviews = ['view-accounts', 'view-account', 'view-send', 'view-receive', 'view-settings']
let view = ''
function show(v: string) {
  view = v
  for (const x of views) $(x).classList.toggle('hidden', x !== v)
  $('brand').classList.toggle('hidden', v === 'view-main' || subviews.includes(v))
  $('error').textContent = ''
  if (v !== 'view-settings') hidePhrase()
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

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag)
  if (text !== undefined) e.textContent = text
  if (cls) e.className = cls
  return e
}

let state: WalletState
/** The selected account on the selected network, as last read. */
let chain: ChainAccountView | undefined

const NETWORK_KEY = 'pqw-network'
/** By network id: the index of the account last shown there that has a chain account on it. */
const LAST_KEY = 'pqw-last-account'
function lastAccounts(): Record<string, number> {
  try {
    return (JSON.parse(localStorage.getItem(LAST_KEY) ?? '{}') as Record<string, number>) ?? {}
  } catch {
    return {}
  }
}
const networkId = () => $<HTMLSelectElement>('network').value
const network = () => state.networks.find((n) => n.id === networkId()) ?? state.networks[0]

/** A colour disc from the key's fingerprint: the same account looks the same everywhere in the wallet. */
function paintAvatar(e: HTMLElement, a: AccountView) {
  const n = parseInt(a.fingerprint.replace(/-/g, '').slice(0, 8), 16)
  const h1 = n % 360, h2 = (h1 + 40 + ((n >>> 9) % 140)) % 360
  e.style.background = `linear-gradient(135deg, hsl(${h1} 70% 55%), hsl(${h2} 75% 42%))`
}

async function refresh() {
  state = await call<WalletState>({ kind: 'state' })
  if (!state.hasVault) return show('view-new')
  if (!state.unlocked) {
    $('btn-touchid-unlock').textContent = `Unlock with ${state.touchId.method === 'native' ? 'Touch ID' : bioLabel()}`
    $('btn-touchid-unlock').classList.toggle('hidden', !state.touchId.on)
    return show('view-locked')
  }
  if (!subviews.includes(view)) show('view-main')
  const sel = $<HTMLSelectElement>('network')
  if (!sel.options.length) {
    for (const n of state.networks) sel.add(new Option(n.name, n.id))
    const last = localStorage.getItem(NETWORK_KEY)
    if (last && state.networks.some((n) => n.id === last)) sel.value = last
  }
  const me = state.account!
  if (shownAccount !== me.publicKey) clearChain() // another account (or its key type changed): nothing of the last one stays
  shownAccount = me.publicKey
  $('account-name').textContent = me.name
  paintAvatar($('avatar'), me)
  showAccountDetails()
  await showTouchId()
  showSites()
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
let shownAccount = ''
/** Takes the chain account off the view at once, when the account or the network is switched. */
function clearChain() {
  accountSeq++
  chain = undefined
  $('chain-account').textContent = '…'
  $('balance-note').textContent = ''
  for (const id of ['balance-wrap', 'btn-copy-account', 'actions', 'no-account', 'activity-card']) $(id).classList.add('hidden')
}
async function showChainAccount() {
  const seq = ++accountSeq // a slower answer for a network or an account switched away from is dropped
  const net = network()
  chain = undefined
  $('chain-account').textContent = '…'
  $('balance-note').textContent = ''
  $('btn-copy-account').classList.add('hidden')
  $('actions').classList.add('hidden')
  $('no-account').classList.add('hidden')
  $('activity-card').classList.add('hidden')
  $('hybrid-network').textContent = net.name
  showHybrid(undefined)
  try {
    const r = await call<ChainAccountView>({ kind: 'chainAccount', network: net.id })
    if (seq !== accountSeq) return
    chain = r
    $('chain-account').textContent = r.account ?? 'none yet'
    $('btn-copy-account').classList.toggle('hidden', !r.account)
    $('actions').classList.toggle('hidden', !r.account)
    $('no-account').classList.toggle('hidden', !!r.account)
    $('faucet-wrap').classList.toggle('hidden', !net.faucet)
    $('invite-wrap').classList.toggle('hidden', !net.invite)
    $('faucet-owner').textContent = net.owner
      ? `Its owner permission is held by ${net.owner}: they can link it to more apps, or give it a new key if you lose your recovery phrase.`
      : 'Its permissions cannot be changed later.'
    $('no-faucet-note').classList.toggle('hidden', !!net.faucet)
    $('no-faucet-note').textContent = `${net.name} has no account service. Somebody with an account there creates one for you, gives its ${net.permission} permission to ${net.contract}@eosio.code and registers this account's public key (Details → Copy public key) with ${net.contract}::regkey.`
    $<HTMLButtonElement>('btn-faucet').disabled = false
    showHybrid(r.account ? r.hybrid : undefined)
    showBalances(r)
    knownNames(net.id).set(state.account!.publicKey, r.account)
    if (r.account) {
      localStorage.setItem(LAST_KEY, JSON.stringify({ ...lastAccounts(), [net.id]: state.account!.index }))
      await showActivity(net.id, r.account, seq)
    }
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
  $('tokens').replaceChildren(
    ...r.balances
      .filter((b) => b !== main)
      .map((b) => {
        const [a, s] = splitAsset(b)
        const li = el('li')
        li.append(el('span', a), el('span', s))
        return li
      })
  )
  wrap.classList.remove('hidden')
  $('balance-note').textContent = `eosio.token · read ${new Date().toLocaleTimeString()}`
}

/** What this wallet sent from the account on this network (kept in this browser only). */
async function showActivity(net: string, account: string, seq: number) {
  const items = (await call<ActivityItem[]>({ kind: 'activity' })).filter((x) => x.network === net && x.from === account)
  if (seq !== accountSeq) return
  $('activity').replaceChildren(
    ...items.slice(0, 5).map((x) => {
      const li = el('li')
      li.append(
        el('span', `${splitAsset(x.quantity).join(' ')} → ${x.to}`),
        el('span', `${new Date(x.time).toLocaleString()} · ${x.transactionId.slice(0, 8)}…${x.memo ? ` · ${x.memo}` : ''}`)
      )
      li.title = x.transactionId
      return li
    })
  )
  $('activity-card').classList.toggle('hidden', !items.length)
}

// ---------- the account list ----------
// An account of the wallet is a key, the same on every network; on each network it has a chain account or none. The list
// shows the accounts that are on the network shown, and the others in a group of their own below.
/** Chain accounts read so far, by network and public key: a name, or null for none. A network's silence is not kept. */
const chainNames = new Map<string, Map<string, string | null>>()
const knownNames = (net: string) => chainNames.get(net) ?? chainNames.set(net, new Map()).get(net)!
async function readChainNames(net: string): Promise<void> {
  const accounts = state.accounts
  const names = await call<{ index: number; account: string | null | undefined }[]>({ kind: 'chainAccounts', network: net })
  const known = knownNames(net)
  for (const x of names) {
    const a = accounts.find((y) => y.index === x.index)
    if (!a) continue
    // undefined does not survive the message in every browser: anything but a name or null means "did not answer"
    if (typeof x.account === 'string' || x.account === null) known.set(a.publicKey, x.account)
    else known.delete(a.publicKey)
  }
}

function accountRow(a: AccountView, sub: string): HTMLLIElement {
  const current = a.index === state.account!.index
  const li = el('li')
  const pick = el('button', undefined, 'pick')
  if (current) pick.setAttribute('aria-current', 'true')
  const avatar = el('span', undefined, 'avatar')
  paintAvatar(avatar, a)
  const who = el('span', undefined, 'who')
  who.append(el('strong', a.name), el('span', `${a.keyName} · ${sub}`, 'mono'))
  pick.append(avatar, who)
  if (current) pick.append(el('span', '✓', 'tick'))
  pick.onclick = () => selectAccount(a.index, 'view-main')
  const details = el('button', 'Details', 'alt small')
  details.onclick = () => selectAccount(a.index, 'view-account')
  li.append(pick, details)
  return li
}

/** Fills the list from what is known; `asked`: the network has been asked, so what is not known did not answer. */
function fillAccounts(net: Network, asked: boolean) {
  const known = knownNames(net.id)
  const none = state.accounts.filter((a) => known.get(a.publicKey) === null)
  const here = state.accounts.filter((a) => !none.includes(a))
  $('account-list').replaceChildren(...here.map((a) => accountRow(a, known.get(a.publicKey) ?? (asked ? `${net.name} did not answer` : '…'))))
  $('account-list-none').replaceChildren(...none.map((a) => accountRow(a, 'not on this network')))
  $('accounts-none-title').textContent = `Not on ${net.name} yet (${none.length})`
  const group = $<HTMLDetailsElement>('accounts-none')
  group.classList.toggle('hidden', !none.length)
  // open when the account shown is one of them, or when there is nothing else to show
  if (!here.length || none.some((a) => a.index === state.account!.index)) group.open = true
}

async function showAccounts() {
  show('view-accounts')
  $('find-result').textContent = ''
  const net = network()
  $('accounts-title').textContent = `Accounts on ${net.name}`
  $<HTMLDetailsElement>('accounts-none').open = false
  let n = 1
  while (state.accounts.some((a) => a.name === `Account ${n}`)) n++
  input('new-account-name').placeholder = `Account ${n}`
  fillAccounts(net, false)
  try {
    await readChainNames(net.id)
  } catch (e) {
    fail(e)
  }
  if (networkId() === net.id) fillAccounts(net, true)
}

/**
 * After the network is switched: when the account shown is not on the new network but others are, shows the one last
 * used there, or the first. Picking an account that is not there yet, to create it, stays possible in the list.
 */
async function followNetwork() {
  const net = network()
  clearChain()
  try {
    await readChainNames(net.id)
    if (networkId() !== net.id || view !== 'view-main') return
    const known = knownNames(net.id)
    if (known.get(state.account!.publicKey) === null) {
      const there = state.accounts.filter((a) => known.get(a.publicKey))
      const next = there.find((a) => a.index === lastAccounts()[net.id]) ?? there[0]
      if (next) return await selectAccount(next.index, 'view-main')
    }
  } catch {
    // the network did not answer: showChainAccount says so
  }
  if (networkId() === net.id) await showChainAccount()
}

async function selectAccount(index: number, then: string) {
  try {
    if (index !== state.account!.index) await call({ kind: 'selectAccount', index })
    show(then)
    await refresh()
  } catch (e) {
    fail(e)
  }
}

// ---------- one account ----------
let hybridOn = false
function showHybrid(on: boolean | undefined) {
  hybridOn = !!on
  const key = state.account!.keyName
  $('hybrid-status').textContent = on === undefined ? 'needs an account' : on ? `on (${key} + K1)` : `off (${key} only)`
  $('btn-hybrid').textContent = on ? 'Turn off' : 'Turn on'
  $<HTMLButtonElement>('btn-hybrid').disabled = on === undefined
}

const KEY_TYPES: [AccountView['level'], string][] = [
  [65, 'ML-DSA-65 (NIST level 3)'],
  [44, 'ML-DSA-44 (level 2)'],
  [512, 'Falcon-512 (level 1)'],
  [1024, 'Falcon-1024 (level 5)'],
]
function showAccountDetails() {
  const me = state.account!
  if (document.activeElement !== $('account-rename')) input('account-rename').value = me.name
  $('fingerprint').textContent = me.fingerprint
  $('keyname').textContent = me.keyName
  $('key-index').textContent = String(me.index + 1)
  $<HTMLSelectElement>('keytype').replaceChildren(...KEY_TYPES.filter(([l]) => l !== me.level).map(([l, label]) => new Option(label, String(l))))
  $<HTMLButtonElement>('btn-remove-account').disabled = state.accounts.length < 2
}

// ---------- settings ----------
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

function showSites() {
  const ul = $('sites')
  ul.replaceChildren()
  if (!state.sites.length) ul.append(el('li', 'none', 'muted'))
  for (const site of state.sites) {
    const li = el('li')
    const text = el('span', undefined, 'site')
    const names = site.accounts.map((i) => state.accounts.find((a) => a.index === i)?.name).filter(Boolean)
    text.append(el('span', site.origin, 'mono'), el('span', names.length ? names.join(', ') : 'no account of this list'))
    const b = el('button', 'Disconnect', 'alt')
    b.onclick = () => call({ kind: 'disconnect', origin: site.origin }).then(refresh, fail)
    li.append(text, b)
    ul.append(li)
  }
}

function hidePhrase() {
  $('phrase-words').replaceChildren()
  $('phrase-shown').classList.add('hidden')
  $('phrase-ask').classList.remove('hidden')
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

function words(box: HTMLElement, mnemonic: string) {
  box.replaceChildren(
    ...mnemonic.split(' ').map((w, i) => {
      const s = el('span', w)
      s.dataset.n = String(i + 1)
      return s
    })
  )
}

async function copy(text: string, done: HTMLElement) {
  try {
    await navigator.clipboard.writeText(text)
    done.textContent = 'copied'
    setTimeout(() => (done.textContent = ''), 2000)
  } catch (e) {
    fail(e)
  }
}

/** Runs a button's job with the button off, and shows what went wrong. */
function press(id: string, job: () => Promise<void>) {
  const b = $<HTMLButtonElement>(id)
  b.onclick = async () => {
    try {
      b.disabled = true
      $('error').textContent = ''
      await job()
    } catch (e) {
      fail(e)
    } finally {
      b.disabled = false
    }
  }
}

// ---------- create, restore, unlock ----------
press('btn-create', async () => {
  const { mnemonic } = await call<{ mnemonic: string }>({ kind: 'newMnemonic' })
  words($('mnemonic'), mnemonic)
  $('mnemonic').dataset.mnemonic = mnemonic
  show('view-create')
})
press('btn-create-confirm', async () => {
  if (!input('saved').checked) throw new Error('Confirm that you have written the phrase down')
  const pw = input('pw1').value
  checkPasswords(pw, input('pw2').value)
  await call({ kind: 'create', mnemonic: $('mnemonic').dataset.mnemonic, password: pw, fresh: true })
  $('mnemonic').replaceChildren()
  delete $('mnemonic').dataset.mnemonic
  input('pw1').value = input('pw2').value = ''
  await refresh()
})
$('btn-restore').onclick = () => show('view-restore')
$('btn-create-back').onclick = $('btn-restore-back').onclick = () => show('view-new')
press('btn-restore-confirm', async () => {
  const pw = input('rpw1').value
  checkPasswords(pw, input('rpw2').value)
  const r = await call<{ unanswered: string[] }>({ kind: 'create', mnemonic: $<HTMLTextAreaElement>('restore-words').value, password: pw })
  $<HTMLTextAreaElement>('restore-words').value = ''
  input('rpw1').value = input('rpw2').value = ''
  await refresh()
  if (r.unanswered.length) fail(notAnswered(r.unanswered))
})
press('btn-unlock', async () => {
  await call({ kind: 'unlock', password: input('unlock-pw').value })
  input('unlock-pw').value = ''
  await refresh()
})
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

// ---------- the wallet view ----------
$('network').onchange = () => {
  localStorage.setItem(NETWORK_KEY, networkId())
  followNetwork().catch(fail)
}
$('btn-refresh').onclick = () => showChainAccount().catch(fail)
$('btn-lock').onclick = () => {
  view = ''
  call({ kind: 'lock' }).then(refresh, fail)
}
$('btn-accounts').onclick = () => showAccounts().catch(fail)
$('btn-account-details').onclick = () => show('view-account')
$('btn-settings').onclick = () => show('view-settings')
for (const b of Array.from(document.querySelectorAll<HTMLElement>('[data-back]'))) b.onclick = () => show('view-main')
$('btn-copy-account').onclick = () => chain?.account && copy(chain.account, $('balance-note'))

press('btn-faucet', async () => {
  $('balance-note').textContent = 'Creating the account…'
  const r = await call<{ account: string }>({ kind: 'faucet', network: networkId(), name: input('faucet-name').value.trim().toLowerCase(), invite: input('faucet-invite').value.trim() }).catch((e) => {
    $('balance-note').textContent = `No account for this key on ${network().name} yet.`
    throw e
  })
  input('faucet-name').value = input('faucet-invite').value = ''
  $('chain-account').textContent = r.account
  $('no-account').classList.add('hidden')
  // the service's node has the account in a block; the network's public API can be a moment behind it
  for (let i = 0; i < 6; i++) {
    await new Promise((ok) => setTimeout(ok, 1500))
    await showChainAccount()
    if (chain?.account) break
  }
})

// ---------- the account list ----------
const notAnswered = (networks: string[]) =>
  `${networks.join(' and ')} did not answer while the wallet looked for this phrase's accounts. If an account or its key type is missing, try "Look for accounts" in the account list later.`
press('btn-find-accounts', async () => {
  $('find-result').textContent = 'Looking…'
  try {
    const r = await call<{ added: number; changed: number; unanswered: string[] }>({ kind: 'findAccounts' })
    await refresh()
    await showAccounts()
    $('find-result').textContent =
      [r.added ? `${r.added} account${r.added > 1 ? 's' : ''} added` : '', r.changed ? `${r.changed} key type${r.changed > 1 ? 's' : ''} updated` : ''].filter(Boolean).join(', ') || 'Nothing new found'
    if (r.unanswered.length) fail(notAnswered(r.unanswered))
  } catch (e) {
    $('find-result').textContent = ''
    throw e
  }
})
press('btn-add-account', async () => {
  await call<AccountView>({ kind: 'addAccount', name: input('new-account-name').value })
  input('new-account-name').value = ''
  show('view-main')
  await refresh()
})
$('new-account-name').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btn-add-account').click()
})

// ---------- one account ----------
press('btn-rename', async () => {
  await call({ kind: 'renameAccount', index: state.account!.index, name: input('account-rename').value })
  input('account-rename').blur()
  await refresh()
  $('renamed').textContent = 'saved'
  setTimeout(() => ($('renamed').textContent = ''), 2000)
})
$('account-rename').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btn-rename').click()
})
$('btn-copy').onclick = () => copy(state.account!.publicKey, $('copied'))
$('btn-hybrid').onclick = async () => {
  try {
    $<HTMLButtonElement>('btn-hybrid').disabled = true
    $('hybrid-status').textContent = '…'
    const r = await call<{ hybrid: boolean }>({ kind: 'hybrid', network: networkId(), on: !hybridOn })
    if (chain) chain.hybrid = r.hybrid
    showHybrid(r.hybrid)
  } catch (e) {
    showHybrid(hybridOn)
    fail(e)
  }
}
$('btn-keytype').onclick = async () => {
  const btn = $<HTMLButtonElement>('btn-keytype')
  try {
    btn.disabled = true
    $('keytype-result').textContent = 'Switching… (signing, sending, waiting for the chain)'
    const r = await call<{ switched: string[]; failed: string[] }>({
      kind: 'switchKey', level: Number($<HTMLSelectElement>('keytype').value), password: input('keytype-pw').value,
    })
    input('keytype-pw').value = ''
    await refresh()
    $('keytype-result').textContent =
      [...r.switched, ...r.failed.map((f) => `not switched: ${f}`)].join(' · ') || 'Switched (no account on any network yet)'
  } catch (e) {
    // right under the button: the popup's own error line is at the bottom, out of sight in a long view
    $('keytype-result').textContent = `Not switched: ${String((e as Error)?.message ?? e)}`
    fail(e)
  } finally {
    btn.disabled = false
  }
}
let removeAsked = 0
$('btn-remove-account').onclick = async () => {
  const b = $<HTMLButtonElement>('btn-remove-account')
  // two clicks within a few seconds: the first one asks
  if (Date.now() - removeAsked > 5000) {
    removeAsked = Date.now()
    b.textContent = `Remove ${state.account!.name}? Click again`
    setTimeout(() => (b.textContent = 'Remove this account'), 5000)
    return
  }
  try {
    removeAsked = 0
    b.textContent = 'Remove this account'
    await call({ kind: 'removeAccount', index: state.account!.index })
    show('view-main')
    await refresh()
  } catch (e) {
    fail(e)
  }
}

// ---------- send ----------
/** The amount as the chain writes it for this token ("1.5" of "9.3000 HORN" -> "1.5000 HORN"). */
function quantityOf(amount: string, balance: string): string {
  const [have, symbol] = balance.split(' ')
  const precision = have.split('.')[1]?.length ?? 0
  const m = /^(\d+)(?:[.,](\d*))?$/.exec(amount.trim())
  if (!m) throw new Error('The amount is not a number')
  const frac = m[2] ?? ''
  if (frac.length > precision) throw new Error(`${symbol} has ${precision} decimal places`)
  const text = `${m[1].replace(/^0+(?=\d)/, '')}${precision ? `.${frac.padEnd(precision, '0')}` : ''}`
  const units = (x: string) => BigInt(x.replace('.', ''))
  if (units(text) <= 0n) throw new Error('The amount must be above zero')
  if (units(text) > units(have)) throw new Error(`The account has ${have} ${symbol}`)
  return `${text} ${symbol}`
}
const sendBalance = () => chain?.balances.find((b) => b.endsWith(` ${$<HTMLSelectElement>('send-token').value}`))
function showSendToken() {
  const b = sendBalance()
  $('send-available').textContent = b ? `${splitAsset(b).join(' ')} available` : ''
}
$('btn-send').onclick = () => {
  if (!chain?.account) return
  show('view-send')
  $('send-form').classList.remove('hidden')
  $('send-review').classList.add('hidden')
  $('send-result').textContent = ''
  $('send-from').textContent = `${chain.account} (${state.account!.name})`
  $('send-network').textContent = chain.network
  const core = chain.core?.split(' ')[1]
  const tokens = chain.balances.map((b) => b.split(' ')[1])
  $<HTMLSelectElement>('send-token').replaceChildren(...tokens.map((t) => new Option(t, t)))
  if (core && tokens.includes(core)) $<HTMLSelectElement>('send-token').value = core
  $<HTMLButtonElement>('btn-send-review').disabled = !tokens.length
  if (!tokens.length) $('send-result').textContent = 'This account holds no tokens to send.'
  showSendToken()
}
$('send-token').onchange = showSendToken
$('btn-send-max').onclick = () => {
  const b = sendBalance()
  if (b) input('send-amount').value = b.split(' ')[0]
}
let sending: { to: string; quantity: string; memo: string } | undefined
$('btn-send-review').onclick = () => {
  try {
    $('error').textContent = ''
    const b = sendBalance()
    if (!b || !chain?.account) throw new Error('This account holds no tokens to send')
    const to = input('send-to').value.trim().toLowerCase()
    if (!/^[a-z1-5.]{1,12}$/.test(to) || to.endsWith('.')) throw new Error('The recipient is not an account name (1 to 12 characters: a–z, 1–5, dots)')
    if (to === chain.account) throw new Error('That is this account itself')
    sending = { to, quantity: quantityOf(input('send-amount').value, b), memo: input('send-memo').value }
    const [amount, symbol] = splitAsset(sending.quantity)
    $('review-amount').textContent = amount
    $('review-symbol').textContent = symbol
    $('review-to').textContent = to
    $('review-from').textContent = `${chain.account} (${state.account!.name})`
    $('review-network').textContent = chain.network
    $('review-memo').textContent = sending.memo ? `Memo: ${sending.memo}` : 'No memo'
    $('send-form').classList.add('hidden')
    $('send-review').classList.remove('hidden')
  } catch (e) {
    fail(e)
  }
}
$('btn-send-edit').onclick = () => {
  $('send-review').classList.add('hidden')
  $('send-form').classList.remove('hidden')
}
press('btn-send-confirm', async () => {
  if (!sending) return
  $('send-result').textContent = 'Signing and sending…'
  try {
    const r = await call<ActivityItem>({ kind: 'send', network: networkId(), ...sending })
    sending = undefined
    input('send-to').value = input('send-amount').value = input('send-memo').value = ''
    $('send-review').classList.add('hidden')
    $('send-result').textContent = `Sent ${splitAsset(r.quantity).join(' ')} to ${r.to}. Transaction ${r.transactionId}`
    await new Promise((ok) => setTimeout(ok, 1500)) // the transfer is in a block by then
    await showChainAccount()
  } catch (e) {
    $('send-result').textContent = ''
    throw e
  }
})

// ---------- receive ----------
$('btn-receive').onclick = () => {
  if (!chain?.account) return
  show('view-receive')
  $('receive-network').textContent = chain.network
  $('receive-account').textContent = chain.account
}
$('btn-copy-receive').onclick = () => chain?.account && copy(chain.account, $('receive-copied'))

// ---------- settings ----------
$('btn-touchid').onclick = async () => {
  if (state.touchId.method === 'web' && !state.touchId.on) return openBioWindow('enroll')
  try {
    $<HTMLButtonElement>('btn-touchid').disabled = true
    if (state.touchId.on) await call({ kind: 'touchIdOff' })
    else {
      await call({ kind: 'touchIdOn', password: input('touchid-pw').value })
      input('touchid-pw').value = ''
    }
    await refresh()
  } catch (e) {
    fail(e)
  } finally {
    $<HTMLButtonElement>('btn-touchid').disabled = false
  }
}
press('btn-phrase', async () => {
  const { mnemonic } = await call<{ mnemonic: string }>({ kind: 'revealPhrase', password: input('phrase-pw').value })
  input('phrase-pw').value = ''
  words($('phrase-words'), mnemonic)
  $('phrase-ask').classList.add('hidden')
  $('phrase-shown').classList.remove('hidden')
})
$('phrase-pw').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btn-phrase').click()
})
$('btn-phrase-hide').onclick = hidePhrase

refresh().catch(fail)
