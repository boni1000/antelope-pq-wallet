// End-to-end test: the built extension in Chromium (Playwright) against a dev chain with pqauth, relayer and faucet,
// reached through example/serve.mjs at BASE (default http://localhost:28952). Run `npm run build` first.
import { chromium } from 'playwright'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateMnemonic, mnemonicToSeedSync } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'

const EXT = new URL('../dist/extension', import.meta.url).pathname
const BASE = process.env.BASE || 'http://localhost:28952'
const OTHER = BASE.replace('localhost', '127.0.0.1') // another origin, never connected
const PW = 'test-password-1'
const RDNS = 'io.github.boni1000.antelope-pq-wallet'

let failed = 0
const check = (name, ok, extra = '') => {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}

async function launch() {
  const dir = mkdtempSync(join(tmpdir(), 'pqw-e2e-'))
  const ctx = await chromium.launchPersistentContext(dir, {
    channel: 'chromium',
    headless: process.env.HEADED ? false : true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  })
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker'))
  const id = new URL(sw.url()).host
  const pages = []
  ctx.on('page', (p) => pages.push(p))
  async function nextApproval(timeout = 30000) {
    const t0 = Date.now()
    while (Date.now() - t0 < timeout) {
      for (const p of pages) if (!p.seen && p.url().includes('/approve.html')) { p.seen = true; return p }
      await new Promise((r) => setTimeout(r, 100))
    }
    throw new Error('no approval window appeared')
  }
  async function answer(approve, password) {
    const p = await nextApproval()
    await p.waitForFunction(() => document.getElementById('title')?.textContent !== 'Request' || document.getElementById('error')?.textContent)
    const view = { title: await p.textContent('#title'), body: await p.textContent('#body'), pwShown: await p.isVisible('#pw') }
    if (password) await p.fill('#pw', password)
    await p.click(approve ? '#btn-approve' : '#btn-reject')
    return view
  }
  return { ctx, id, dir, answer, nextApproval }
}

async function popupOf(w) {
  const p = await w.ctx.newPage()
  await p.goto(`chrome-extension://${w.id}/popup.html`)
  return p
}
const msg = (page, m) => page.evaluate((m) => new Promise((ok) => chrome.runtime.sendMessage(m, ok)), m)
const stateOf = async (p) => (await msg(p, { kind: 'state' })).result
const chainRead = (p) => p.waitForFunction(() => document.getElementById('chain-account').textContent !== '…')
const text = (p, id) => p.textContent(`#${id}`)
/** Picks an account in the popup's account list and waits for its chain account. */
async function pickAccount(p, name) {
  await p.click('#btn-accounts')
  await p.click(`#account-list button.pick:has-text("${name}")`)
  await p.waitForSelector('#view-main:not(.hidden)')
  await p.waitForFunction((n) => document.getElementById('account-name').textContent === n, name)
  await chainRead(p)
}
const randomName = () => 'pq' + Array.from({ length: 10 }, () => 'abcdefghijklmnopqrstuvwxyz12345'[Math.floor(Math.random() * 31)]).join('')

async function exttest(w, page, url) {
  await page.goto(url)
  await page.waitForFunction(() => /EXTTEST (OK|FAIL)/.test(document.getElementById('log')?.textContent ?? ''), null, { timeout: 60000 })
  return page.textContent('#log')
}

// direct provider calls from a page, as a dApp without WharfKit would make them
function callProvider(page, method, params) {
  return page.evaluate(
    async ({ method, params, rdns }) => {
      const provider = await new Promise((resolve, reject) => {
        const on = (e) => e.detail?.info?.rdns === rdns && resolve(e.detail.provider)
        window.addEventListener('eip6963:announceProvider', on)
        window.dispatchEvent(new Event('eip6963:requestProvider'))
        setTimeout(() => reject(new Error('no provider')), 2000)
      })
      try {
        return { result: await provider.request({ method, params }) }
      } catch (e) {
        return { error: String(e.message) }
      }
    },
    { method, params, rdns: RDNS }
  )
}

// ---------------- run ----------------
const A = await launch()
check('extension loaded', !!A.id, A.id)

// 1. create a wallet in the popup
const popup = await popupOf(A)
await popup.click('#btn-create')
const words = await popup.getAttribute('#mnemonic', 'data-mnemonic')
check('a 24-word phrase is shown', words?.split(' ').length === 24)
await popup.click('#btn-create-confirm')
check('creating needs the "written down" box', (await popup.textContent('#error')).includes('written'))
await popup.check('#saved')
await popup.fill('#pw1', PW)
await popup.fill('#pw2', PW)
await popup.click('#btn-create-confirm')
await popup.waitForSelector('#view-main:not(.hidden)')
const fingerprint = await popup.textContent('#fingerprint')
check('wallet created and unlocked', /^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/.test(fingerprint), fingerprint)
check('a new wallet has an ML-DSA-65 key', (await popup.textContent('#keyname')) === 'ML-DSA-65')

// 2. a test account from the faucet
await popup.waitForFunction(() => document.getElementById('chain-account').textContent !== '…')
const before = await popup.textContent('#chain-account')
check('no account yet', before === 'none yet', before)
await popup.click('#btn-faucet')
await popup.waitForFunction(() => /^pq[a-z1-5]{8}$/.test(document.getElementById('chain-account').textContent))
const account = await popup.textContent('#chain-account')
check('faucet made an account for the key', true, account)

// 3. connect and sign from the example dApp (WharfKit + the extension plugin)
const page = await A.ctx.newPage()
const run1 = exttest(A, page, `${BASE}/?r=1#exttest=${encodeURIComponent('hello from the extension')}`)
const connect = await A.answer(true)
check('connect window asks first', connect.title === 'Connect to this site?' && connect.body.includes(fingerprint))
const sign1 = await A.answer(true).catch(async (e) => { console.log('page log:', await page.textContent('#log')); throw e })
check('sign window shows the decoded action', sign1.title === 'Sign these actions?' && sign1.body.includes('pqecho :: hello') && sign1.body.includes('hello from the extension') && sign1.body.includes(`${account}@pq`))
check('ML-DSA-65 signs the text with the SHA-512 digest (128 hex)', /\n[0-9a-f]{128}(?![0-9a-f])/.test(sign1.body))
const log1 = await run1
check('hello went through pqauth', log1.includes('EXTTEST OK') && log1.includes('1 hello(s)'), log1.split('\n')[1])

// 4. reject
const run2 = exttest(A, page, `${BASE}/?r=2#exttest=rejected`)
const sign2 = await A.answer(false)
const log2 = await run2
check('rejecting stops the transaction', sign2.title === 'Sign these actions?' && log2.includes('EXTTEST FAIL') && log2.includes('Rejected in the wallet'))

// 5. locked wallet: the approval window asks for the password
await popup.click('#btn-lock')
await popup.waitForSelector('#view-locked:not(.hidden)')
const run3 = exttest(A, page, `${BASE}/?r=3#exttest=${encodeURIComponent('after unlock')}`)
const c3 = await A.answer(true, PW)
check('locked: connect window asks for the password', c3.pwShown)
await A.answer(true)
const log3 = await run3
check('signed after unlocking', log3.includes('EXTTEST OK') && log3.includes('2 hello(s)'))

// 6. a site that never connected
const other = await A.ctx.newPage()
await other.goto(`${OTHER}/?r=4`)
await other.waitForFunction(() => document.getElementById('log')?.textContent === 'Ready')
const info = await (await fetch(`${BASE}/v1/chain/get_info`)).json()
const payload = (over = {}) => ({
  chainId: info.chain_id, contract: 'pqauth', account, nonce: 0,
  expiration: new Date(Date.now() + 120000).toISOString().slice(0, 19),
  actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: account, permission: 'pq' }], data: '00' }],
  ...over,
})
const r6 = await callProvider(other, 'pq_signActions', [payload()])
check('a site that never connected is refused', r6.error?.includes('Not connected'), r6.error)

// 7. what the wallet must refuse before asking
const r7a = await callProvider(page, 'pq_signActions', [payload({ contract: 'eosio' })])
check('another contract is refused', r7a.error?.includes('signs only for pqauth'), r7a.error)
const r7b = await callProvider(page, 'pq_signActions', [payload({ actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: account, permission: 'active' }], data: '00' }] })])
check('an @active action is refused', r7b.error?.includes('authorized by'), r7b.error)
const r7cv = await callProvider(page, 'pq_signActions', [payload({ account: 'alice', actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: 'alice', permission: 'pq' }], data: '0000000000855c3400' }] })])
check("an account registered to another key is refused, without asking", r7cv.error?.includes('not registered with the key of an account connected to this site'), r7cv.error)

// 7b. the optional K1 hybrid, switched in the popup: the next hello needs both signatures
await popup.reload()
await popup.waitForFunction(() => /^(on|off)/.test(document.getElementById('hybrid-status')?.textContent ?? ''))
check('hybrid is off at first', (await popup.textContent('#hybrid-status')).startsWith('off'))
await popup.click('#btn-account-details')
await popup.click('#btn-hybrid')
await popup.waitForFunction(() => /^(on|off)/.test(document.getElementById('hybrid-status')?.textContent ?? '') || document.getElementById('error')?.textContent, null, { timeout: 30000 })
check('hybrid turned on from the popup', (await popup.textContent('#hybrid-status')).startsWith('on'), (await popup.textContent('#error')) || '')
const runH = exttest(A, page, `${BASE}/?r=h#exttest=${encodeURIComponent('hybrid hello')}`)
const signH = await A.answer(true)
const logH = await runH
check('sign window says the K1 key signs too', signH.body.includes('Hybrid: signed with your post-quantum key and your K1 key'))
check('hello with ML-DSA + K1 went through pqauth', logH.includes('EXTTEST OK') && logH.includes('3 hello(s)'), logH.split('\n')[1])
await popup.click('#btn-hybrid')
await popup.waitForFunction(() => /^off/.test(document.getElementById('hybrid-status')?.textContent ?? '') || document.getElementById('error')?.textContent, null, { timeout: 30000 })
check('hybrid turned off again (both signatures)', (await popup.textContent('#hybrid-status')).startsWith('off'), (await popup.textContent('#error')) || '')

// ---------------- several accounts ----------------
// 11. a second account: the next key of the same phrase, with a name; a chain account with a name of the user's choice
await popup.reload()
await popup.waitForSelector('#view-main:not(.hidden)')
check('the first account is called Account 1', (await text(popup, 'account-name')) === 'Account 1')
const first = (await stateOf(popup)).account
await popup.click('#btn-accounts')
await popup.waitForFunction((a) => document.querySelector('#account-list .who span')?.textContent.includes(a), account)
check('account list shows the account with its chain account', (await popup.locator('#account-list li').count()) === 1, await popup.textContent('#account-list .who'))
await popup.fill('#new-account-name', 'Savings')
await popup.click('#btn-add-account')
await popup.waitForFunction(() => document.getElementById('account-name').textContent === 'Savings')
await chainRead(popup)
const second = (await stateOf(popup)).account
check('Add account: selected, another key, no chain account yet', second.index === 1 && second.name === 'Savings' && second.publicKey !== first.publicKey && second.fingerprint === (await text(popup, 'fingerprint')) && (await text(popup, 'chain-account')) === 'none yet')
await popup.fill('#faucet-name', 'TooShort')
await popup.click('#btn-faucet')
await popup.waitForFunction(() => document.getElementById('error').textContent)
check('a bad account name is refused', (await text(popup, 'error')).includes('12 characters'), await text(popup, 'error'))
const account2 = randomName()
await popup.fill('#faucet-name', account2)
await popup.click('#btn-faucet')
await popup.waitForSelector('#balance-wrap:not(.hidden)', { timeout: 30000 })
check('chain account created with the name asked for', (await text(popup, 'chain-account')) === account2, account2)
check('and its balance is shown', (await text(popup, 'balance-amount')) === '100.0000' && (await text(popup, 'balance-symbol')) === 'PQT', `${await text(popup, 'balance-amount')} ${await text(popup, 'balance-symbol')}`)
await popup.click('#btn-accounts')
await popup.fill('#new-account-name', 'Savings')
await popup.click('#btn-add-account')
await popup.waitForFunction(() => document.getElementById('error').textContent)
check('two accounts cannot have the same name', (await text(popup, 'error')).includes('already an account named Savings') && (await stateOf(popup)).accounts.length === 2)
await popup.click('#view-accounts [data-back]')

// 12. a site sees only the accounts connected to it
const seen = await callProvider(page, 'pq_accounts')
check('the first site still sees only Account 1', seen.result?.length === 1 && seen.result[0].publicKey === first.publicKey && !('name' in seen.result[0]) && !('index' in seen.result[0]))
await pickAccount(popup, 'Account 1')
await other.evaluate(async (rdns) => {
  const provider = await new Promise((resolve, reject) => {
    window.addEventListener('eip6963:announceProvider', (e) => e.detail?.info?.rdns === rdns && resolve(e.detail.provider))
    window.dispatchEvent(new Event('eip6963:requestProvider'))
    setTimeout(() => reject(new Error('no provider')), 2000)
  })
  window.__changes = []
  provider.on('accountsChanged', (a) => window.__changes.push(a.map((x) => x.publicKey)))
}, RDNS)
const changes = () => other.evaluate(() => window.__changes)
const o1 = callProvider(other, 'pq_requestAccounts')
const oc1 = await A.answer(true)
const o1v = await o1
check('second site: connect window names the account', oc1.body.includes('Account 1') && oc1.body.includes(first.fingerprint) && o1v.result?.length === 1 && o1v.result[0].publicKey === first.publicKey)
const info2 = (over = {}) => payload({ account: account2, actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: account2, permission: 'pq' }], data: '00' }], ...over })
const o2 = await callProvider(other, 'pq_signActions', [info2()])
check('a site cannot ask an account that is not connected to it to sign, and is told nothing about it', o2.error === r7cv.error.replace('alice', account2) && !o2.error.includes('Savings'), o2.error)
await pickAccount(popup, 'Savings')
await new Promise((r) => setTimeout(r, 500))
check('selecting an account the site does not have tells the site nothing', (await changes()).length === 0, JSON.stringify(await changes()))
const o3 = callProvider(other, 'pq_requestAccounts')
const oc3 = await A.answer(true)
const o3v = await o3
check('connecting the selected account asks again, and says what the site has already', oc3.title === 'Connect to this site?' && oc3.body.includes('Savings') && oc3.body.includes('Already connected to this site: Account 1'))
check('the site now has both, the selected one first', o3v.result?.map((x) => x.publicKey).join() === [second.publicKey, first.publicKey].join(), o3v.error ?? '')
await pickAccount(popup, 'Account 1')
await other.waitForFunction(() => window.__changes.length > 0, null, { timeout: 5000 }).catch(() => undefined)
check('accountsChanged when the selected account changes', JSON.stringify((await changes()).at(-1)) === JSON.stringify([first.publicKey, second.publicKey]), `${(await changes()).length} event(s)`)

// 13. signing with the account the chain account belongs to, whichever one the wallet shows
const o4 = callProvider(other, 'pq_signActions', [info2()])
const os4 = await A.answer(true)
const o4v = await o4
check('sign window says which wallet account signs', os4.body.includes(`${account2}@pq`) && os4.body.includes('Signed by Savings') && os4.body.includes(second.fingerprint))
check('signed with that account’s key, not the selected one', o4v.result?.publicKey === second.publicKey && o4v.result.signature.length === 2 * 3309, o4v.error ?? '')
await pickAccount(popup, 'Savings')
const runS = exttest(A, page, `${BASE}/?r=s#exttest=${encodeURIComponent('from the second account')}`)
const cS = await A.answer(true) // this site had Account 1 only
const sS = await A.answer(true)
const logS = await runS
check('a dApp login takes the account the wallet shows', cS.title === 'Connect to this site?' && cS.body.includes('Savings') && sS.body.includes(`${account2}@pq`) && logS.includes('EXTTEST OK') && logS.includes(`login ${account2}@pq`) && logS.includes('1 hello(s)'), logS.split('\n').slice(0, 3).join(' | '))

// 14. send from the popup, and what it leaves in the list
await popup.reload()
await popup.waitForSelector('#actions:not(.hidden)')
await popup.click('#btn-send')
check('send: from the selected account, the token it holds', (await text(popup, 'send-from')).startsWith(account2) && (await popup.inputValue('#send-token')) === 'PQT' && (await text(popup, 'send-available')).startsWith('100.0000 PQT'))
await popup.fill('#send-to', account)
await popup.fill('#send-amount', '1000')
await popup.click('#btn-send-review')
check('send: more than the balance is refused', (await text(popup, 'error')).includes('The account has 100.0000 PQT'), await text(popup, 'error'))
await popup.fill('#send-amount', '1.23456')
await popup.click('#btn-send-review')
check('send: too many decimal places are refused', (await text(popup, 'error')).includes('4 decimal places'), await text(popup, 'error'))
await popup.fill('#send-to', 'nosuchacct11')
await popup.fill('#send-amount', '1.5')
await popup.click('#btn-send-review')
await popup.click('#btn-send-confirm')
await popup.waitForFunction(() => document.getElementById('error').textContent)
check('send: an account that does not exist is refused before anything is signed', (await text(popup, 'error')).includes('There is no account nosuchacct11'), await text(popup, 'error'))
await popup.click('#btn-send-edit')
await popup.fill('#send-to', account)
await popup.fill('#send-memo', 'e2e memo')
await popup.click('#btn-send-review')
check('send: review shows amount, recipient and memo', (await text(popup, 'review-amount')) === '1.5000' && (await text(popup, 'review-symbol')) === 'PQT' && (await text(popup, 'review-to')) === account && (await text(popup, 'review-memo')) === 'Memo: e2e memo')
await popup.click('#btn-send-confirm')
await popup.waitForFunction(() => /^Sent/.test(document.getElementById('send-result').textContent) || document.getElementById('error').textContent, null, { timeout: 30000 })
check('send: sent through the relayer', /^Sent 1\.5000 PQT to .* Transaction [0-9a-f]{64}$/.test(await text(popup, 'send-result')), (await text(popup, 'error')) || (await text(popup, 'send-result')).slice(0, 60))
await popup.waitForFunction(() => document.getElementById('balance-amount').textContent === '98.5000', null, { timeout: 15000 }).catch(() => undefined)
check('send: the balance went down', (await text(popup, 'balance-amount')) === '98.5000', await text(popup, 'balance-amount'))
await popup.click('#view-send [data-back]')
check('send: listed under "Sent from here"', (await popup.isVisible('#activity-card')) && (await text(popup, 'activity')).includes(`1.5000 PQT → ${account}`) && (await text(popup, 'activity')).includes('e2e memo'), await text(popup, 'activity'))
await pickAccount(popup, 'Account 1')
await popup.waitForSelector('#balance-wrap:not(.hidden)')
check('the other account received it, and lists nothing sent', (await text(popup, 'balance-amount')) === '101.5000' && (await popup.isHidden('#activity-card')), await text(popup, 'balance-amount'))
await popup.click('#btn-receive')
check('receive shows the account name', (await text(popup, 'receive-account')) === account && (await text(popup, 'receive-network')).startsWith('Dev chain'))
await popup.click('#view-receive [data-back]')

// 15. rename; the recovery phrase behind the password; lock tells the sites
await popup.click('#btn-account-details')
await popup.fill('#account-rename', '  Daily   spending ')
await popup.click('#btn-rename')
await popup.waitForFunction(() => document.getElementById('account-name').textContent === 'Daily spending')
check('renamed (spaces tidied)', (await stateOf(popup)).accounts.map((a) => a.name).join() === 'Daily spending,Savings')
await popup.click('#view-account [data-back]')
await popup.click('#btn-settings')
check('settings list each site with its accounts', (await text(popup, 'sites')).includes('Savings, Daily spending') || (await text(popup, 'sites')).includes('Daily spending, Savings'), await text(popup, 'sites'))
await popup.fill('#phrase-pw', 'wrong-password')
await popup.click('#btn-phrase')
await popup.waitForFunction(() => document.getElementById('error').textContent)
check('recovery phrase: a wrong password shows nothing', (await text(popup, 'error')).includes('Wrong password') && (await popup.isHidden('#phrase-shown')))
await popup.fill('#phrase-pw', PW)
await popup.click('#btn-phrase')
await popup.waitForSelector('#phrase-shown:not(.hidden)')
const shownWords = await popup.locator('#phrase-words span').allTextContents()
check('recovery phrase shown after the password', shownWords.join(' ') === words)
await popup.click('#view-settings [data-back]')
check('and gone when the view is left', (await popup.locator('#phrase-words span').count()) === 0)
const before15 = (await changes()).length
await popup.click('#btn-lock')
await popup.waitForSelector('#view-locked:not(.hidden)')
await other.waitForFunction((n) => window.__changes.length > n, before15, { timeout: 5000 }).catch(() => undefined)
check('accountsChanged with no accounts when the wallet locks', JSON.stringify((await changes()).at(-1)) === '[]', JSON.stringify((await changes()).at(-1))?.slice(0, 40))
await popup.fill('#unlock-pw', PW)
await popup.click('#btn-unlock')
await popup.waitForSelector('#view-main:not(.hidden)')
check('after unlocking: the same accounts, the same one selected', (await stateOf(popup)).accounts.length === 2 && (await text(popup, 'account-name')) === 'Daily spending')

// 16. what changes while an approval window is open
// a site disconnected in the meantime gets no signature
const o5 = callProvider(other, 'pq_signActions', [info2()])
const w5 = await A.nextApproval()
await w5.waitForFunction(() => document.getElementById('title')?.textContent !== 'Request')
await msg(popup, { kind: 'disconnect', origin: new URL(OTHER).origin })
await w5.click('#btn-approve')
const o5v = await o5
check('a site disconnected while its sign window was open gets nothing', !o5v.result && o5v.error?.includes('not registered with the key of an account connected to this site'), o5v.error)
// the connect window connects the account it names, also if another one is selected before the click
const third = (await msg(popup, { kind: 'addAccount', name: 'Third' })).result
const o6 = callProvider(other, 'pq_requestAccounts')
const w6 = await A.nextApproval()
await w6.waitForFunction(() => document.getElementById('title')?.textContent !== 'Request')
const body6 = await w6.textContent('#body')
await msg(popup, { kind: 'selectAccount', index: 0 })
await w6.click('#btn-approve')
const o6v = await o6
const site6 = (await stateOf(popup)).sites.find((x) => x.origin === new URL(OTHER).origin)
check('the connect window connects the account it named', body6.includes('Third') && JSON.stringify(site6?.accounts) === `[${third.index}]` && o6v.result?.length === 1 && o6v.result[0].publicKey === third.publicKey, JSON.stringify(site6))
// an empty name takes the first "Account n" that is free
const fourth = (await msg(popup, { kind: 'addAccount' })).result
check('an account added without a name is called by the first free number', fourth.name === 'Account 1' && fourth.index === 3, `${fourth.name}, index ${fourth.index}`)

// 8. restore the phrase in a fresh browser profile: same key
const B = await launch()
const pb = await popupOf(B)
await pb.click('#btn-restore')
await pb.fill('#restore-words', ' ' + words.toUpperCase() + ' ')
await pb.fill('#rpw1', 'another-password')
await pb.fill('#rpw2', 'another-password')
await pb.click('#btn-restore-confirm')
await pb.waitForSelector('#view-main:not(.hidden)')
check('restore gives the same key', (await pb.textContent('#fingerprint')) === fingerprint)
await pb.waitForFunction(() => document.getElementById('chain-account').textContent !== '…')
check('and finds the same account', (await pb.textContent('#chain-account')) === account)
const restored = (await stateOf(pb)).accounts
check('restore finds both accounts of the phrase (names are not on chain)', restored.length === 2 && restored[1].publicKey === second.publicKey && restored.map((a) => a.name).join() === 'Account 1,Account 2', restored.map((a) => a.name).join())
await pickAccount(pb, 'Account 2')
check('the second one has its chain account', (await text(pb, 'chain-account')) === account2)
// remove it from the list, then add an account: the same key comes back
await pb.click('#btn-account-details')
await pb.click('#btn-remove-account')
check('remove asks first', (await text(pb, 'btn-remove-account')).includes('Click again') && (await stateOf(pb)).accounts.length === 2)
await pb.click('#btn-remove-account')
await pb.waitForSelector('#view-main:not(.hidden)')
check('removed from the list: the first account is shown', (await stateOf(pb)).accounts.length === 1 && (await text(pb, 'account-name')) === 'Account 1')
await pb.click('#btn-account-details')
check('the last account cannot be removed', await pb.isDisabled('#btn-remove-account'))
await pb.click('#view-account [data-back]')
await pb.click('#btn-accounts')
await pb.click('#btn-find-accounts')
await pb.waitForFunction(() => /added|Nothing/.test(document.getElementById('find-result').textContent), null, { timeout: 60000 })
check('"Look for accounts" finds the one taken off the list', (await text(pb, 'find-result')) === '1 account added' && (await stateOf(pb)).accounts.map((a) => a.publicKey).join() === [first.publicKey, second.publicKey].join(), await text(pb, 'find-result'))
await pb.click('#btn-find-accounts')
await pb.waitForFunction(() => /Nothing/.test(document.getElementById('find-result').textContent), null, { timeout: 60000 })
check('and nothing more the second time', (await stateOf(pb)).accounts.length === 2)
await pb.click('#view-accounts [data-back]')
await pickAccount(pb, 'Account 2')
await pb.click('#btn-account-details')
await pb.click('#btn-remove-account')
await pb.click('#btn-remove-account')
await pb.waitForSelector('#view-main:not(.hidden)')
await pb.click('#btn-accounts')
await pb.click('#btn-add-account')
await pb.waitForFunction(() => document.getElementById('account-name').textContent === 'Account 2')
await chainRead(pb)
check('Add account brings a removed one back too, with its chain account', (await stateOf(pb)).account.publicKey === second.publicKey && (await text(pb, 'chain-account')) === account2)

// 9. a phrase from before ML-DSA-65, whose ML-DSA-44 key has an account: restoring keeps ML-DSA-44 and can sign
const oldWords = generateMnemonic(wordlist, 256)
const old44 = ml_dsa44.keygen(hkdf(sha256, mnemonicToSeedSync(oldWords), utf8ToBytes('antelope-pq-wallet'), utf8ToBytes('ml-dsa-44/0'), 32))
const enrolled = await (await fetch(`${BASE}/faucet/enroll`, { method: 'POST', body: JSON.stringify({ scheme: 1, pubkey: bytesToHex(old44.publicKey) }) })).json()
const C = await launch()
const pc = await popupOf(C)
await pc.click('#btn-restore')
await pc.fill('#restore-words', oldWords)
await pc.fill('#rpw1', 'third-password')
await pc.fill('#rpw2', 'third-password')
await pc.click('#btn-restore-confirm')
await pc.waitForSelector('#view-main:not(.hidden)')
check('an older phrase restores its ML-DSA-44 key', (await pc.textContent('#keyname')) === 'ML-DSA-44')
await pc.waitForFunction(() => document.getElementById('chain-account').textContent !== '…')
check('and finds its account', !!enrolled.account && (await pc.textContent('#chain-account')) === enrolled.account, enrolled.account)
const pageC = await C.ctx.newPage()
const run9 = exttest(C, pageC, `${BASE}/?r=9#exttest=${encodeURIComponent('from an ML-DSA-44 key')}`)
await C.answer(true)
const sign9 = await C.answer(true)
const log9 = await run9
check('ML-DSA-44 signs the text with the SHA-256 digest (64 hex)', /\n[0-9a-f]{64}(?![0-9a-f])/.test(sign9.body))
check('ML-DSA-44 key still signs through pqauth (scheme 1)', log9.includes('EXTTEST OK') && log9.includes('1 hello(s)'), log9.split('\n')[1])

// 10. the key kept in the browser, without the extension: ML-DSA-65 for a new key, ML-DSA-44 for an older account
async function browsertest(hash) {
  const p = await C.ctx.newPage()
  await p.goto(`${BASE}/?r=${Math.random()}#${hash}`)
  await p.waitForFunction(() => /BROWSERTEST (OK|FAIL)/.test(document.getElementById('log')?.textContent ?? ''), null, { timeout: 90000 })
  return p.textContent('#log')
}
const b65 = await browsertest(`browsertest=${encodeURIComponent('browser key')}`)
check('browser key: new account with ML-DSA-65, signs', b65.includes('BROWSERTEST OK') && b65.includes('ML-DSA-65') && b65.includes('1 hello(s)'), b65.split('\n')[1])
const b44 = await browsertest(`browsertest44=${encodeURIComponent('older browser key')}`)
const bh = await (async () => {
  const p = await C.ctx.newPage()
  await p.goto(`${BASE}/?r=${Math.random()}#browserhybrid=${encodeURIComponent('browser key, hybrid')}`)
  await p.waitForFunction(() => /BROWSERHYBRID (OK|FAIL)/.test(document.getElementById('log')?.textContent ?? ''), null, { timeout: 90000 })
  return p.textContent('#log')
})()
check('browser key: hybrid on, hello with ML-DSA + K1, hybrid off', bh.includes('BROWSERHYBRID OK') && bh.includes('hybrid rows while on: 1') && bh.includes('2 hello(s)'), bh.split('\n').slice(0, 2).join(' | '))
check('browser key: an ML-DSA-44 account still logs in and signs', b44.includes('BROWSERTEST OK') && b44.includes('ML-DSA-44') && b44.includes('1 hello(s)'), b44.split('\n')[1])

for (const w of [A, B, C]) {
  await w.ctx.close()
  rmSync(w.dir, { recursive: true, force: true })
}
console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
