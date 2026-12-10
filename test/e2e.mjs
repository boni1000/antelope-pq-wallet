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
  return { ctx, id, dir, answer }
}

async function popupOf(w) {
  const p = await w.ctx.newPage()
  await p.goto(`chrome-extension://${w.id}/popup.html`)
  return p
}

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
const r7c = callProvider(page, 'pq_signActions', [payload({ account: 'alice', actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: 'alice', permission: 'pq' }], data: '0000000000855c3400' }] })])
await A.answer(true)
const r7cv = await r7c
check("an account registered to another key is refused", r7cv.error?.includes("not registered with this wallet's key"), r7cv.error)

// 7b. the optional K1 hybrid, switched in the popup: the next hello needs both signatures
await popup.reload()
await popup.waitForFunction(() => /^(on|off)/.test(document.getElementById('hybrid-status')?.textContent ?? ''))
check('hybrid is off at first', (await popup.textContent('#hybrid-status')).startsWith('off'))
await popup.click('#btn-hybrid')
await popup.waitForFunction(() => /^(on|off)/.test(document.getElementById('hybrid-status')?.textContent ?? '') || document.getElementById('error')?.textContent, null, { timeout: 30000 })
check('hybrid turned on from the popup', (await popup.textContent('#hybrid-status')).startsWith('on'), (await popup.textContent('#error')) || '')
const runH = exttest(A, page, `${BASE}/?r=h#exttest=${encodeURIComponent('hybrid hello')}`)
const signH = await A.answer(true)
const logH = await runH
check('sign window says the K1 key signs too', signH.body.includes('Hybrid: signed with your ML-DSA key and your K1 key'))
check('hello with ML-DSA + K1 went through pqauth', logH.includes('EXTTEST OK') && logH.includes('3 hello(s)'), logH.split('\n')[1])
await popup.click('#btn-hybrid')
await popup.waitForFunction(() => /^off/.test(document.getElementById('hybrid-status')?.textContent ?? '') || document.getElementById('error')?.textContent, null, { timeout: 30000 })
check('hybrid turned off again (both signatures)', (await popup.textContent('#hybrid-status')).startsWith('off'), (await popup.textContent('#error')) || '')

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
