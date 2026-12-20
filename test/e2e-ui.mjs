// End-to-end test of the popup's balance and of Touch ID through a passkey (Chrome, Edge), in Chromium (Playwright).
// Needs no dev chain: the balance is read from the public Alcor testnet API, and Touch ID uses Chromium's virtual
// authenticator (CDP WebAuthn, with PRF). Run `npm run build` first.
//
// The wallet's new key has no account on Alcor, so the one request that finds the account for a key (pqauth's keys
// table by key hash) is answered with an existing account (scpdx); every other request (balances, core token, hybrid) goes to the
// real chain. That needs Playwright to see the service worker's requests: PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS.
process.env.PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS = '1'
const { chromium } = await import('playwright')
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const EXT = new URL('../dist/extension', import.meta.url).pathname
const PW = 'test-password-1'
const RDNS = 'io.github.boni1000.antelope-pq-wallet'
const ALCOR = 'https://api.acc.alcor.exchange'
const ACCOUNT = process.env.ACCOUNT || 'scpdx' // any Alcor account with HORN

let failed = 0
const check = (name, ok, extra = '') => {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}

const dir = mkdtempSync(join(tmpdir(), 'pqw-ui-'))
const ctx = await chromium.launchPersistentContext(dir, {
  channel: 'chromium',
  headless: process.env.HEADED ? false : true,
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
})
const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker'))
const id = new URL(sw.url()).host
const pages = []
ctx.on('page', (p) => pages.push(p))
const ext = (path) => `chrome-extension://${id}/${path}`
const msg = (page, m) => page.evaluate((m) => new Promise((ok) => chrome.runtime.sendMessage(m, ok)), m)

/** A page with a virtual platform authenticator (Touch ID stand-in) that has PRF. */
async function withAuthenticator(page) {
  const cdp = await ctx.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true },
  })
  return { cdp, authenticatorId }
}

// ---------- 1. a new wallet ----------
const popup = await ctx.newPage()
await withAuthenticator(popup) // so the popup sees a platform authenticator, as on a Mac with Touch ID
await popup.goto(ext('popup.html'))
await popup.click('#btn-create')
await popup.check('#saved')
await popup.fill('#pw1', PW)
await popup.fill('#pw2', PW)
await popup.click('#btn-create-confirm')
await popup.waitForSelector('#view-main:not(.hidden)', { timeout: 60000 })
const state = (await msg(popup, { kind: 'state' })).result
check('wallet created', !!state.account?.publicKey, state.account?.keyName)

// ---------- 2. balance, MetaMask style ----------
await popup.selectOption('#network', 'alcor-testnet')
await popup.waitForFunction(() => !['…', ''].includes(document.getElementById('chain-account').textContent), null, { timeout: 30000 })
check('no account: says so, no balance shown', (await popup.textContent('#chain-account')) === 'none yet' && (await popup.isHidden('#balance-wrap')) && (await popup.textContent('#balance-note')).includes('No account for this key'))

// the keys-by-hash lookup answers ACCOUNT for this key; the rest is the real chain
await ctx.route(`${ALCOR}/v1/chain/get_table_rows`, async (route) => {
  const body = JSON.parse(route.request().postData() || '{}')
  if (body.table === 'keys' && String(body.index_position) === 'secondary') {
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ rows: [{ account: ACCOUNT, scheme: 3, pubkey: state.account.publicKey, nonce: 0 }], more: false, next_key: '' }) })
  }
  return route.continue()
})
const real = await (await fetch(`${ALCOR}/v1/chain/get_currency_balance`, { method: 'POST', body: JSON.stringify({ code: 'eosio.token', account: ACCOUNT }) })).json()
await popup.click('#btn-refresh')
await popup.waitForFunction((a) => document.getElementById('chain-account').textContent === a, ACCOUNT, { timeout: 30000 }).catch(() => undefined)
await popup.waitForSelector('#balance-wrap:not(.hidden)', { timeout: 30000 }).catch(() => undefined)
const shown = `${await popup.textContent('#balance-amount')} ${await popup.textContent('#balance-symbol')}`
const expected = real.find((b) => b.endsWith(' HORN')) ?? '0.0000 HORN'
const group = (a) => a.replace(/^(\d+)/, (i) => i.replace(/\B(?=(\d{3})+(?!\d))/g, ','))
check('balance shows the account’s HORN as the chain has it', shown === group(expected), `${shown} (chain: ${real.join(', ') || 'none'})`)
check('balance note names the source', (await popup.textContent('#balance-note')).startsWith('eosio.token · read'))
if (process.env.SHOT) await popup.screenshot({ path: process.env.SHOT, clip: { x: 0, y: 0, width: 392, height: 560 } })
await ctx.unroute(`${ALCOR}/v1/chain/get_table_rows`)

// ---------- 2b. an imported K1 key is shown as EOS… and PUB_K1_… ----------
{
  const { index } = state.account
  const r = await msg(popup, { kind: 'importAccount', key: '5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3' }) // the public development key
  await popup.reload()
  await popup.waitForSelector('#view-main:not(.hidden)')
  await popup.click('#btn-account-details')
  check('a K1 public key is shown as EOS… first, and in the newer form', (await popup.textContent('#key-text')) === 'EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV' && (await popup.textContent('#key-text-new')) === 'PUB_K1_6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5BoDq63', r.error ?? '')
  await msg(popup, { kind: 'removeAccount', index: r.result.account.index })
  await msg(popup, { kind: 'selectAccount', index })
  await popup.reload()
  await popup.waitForSelector('#view-main:not(.hidden)')
  await popup.click('#btn-account-details')
  check('a post-quantum account shows no key text', await popup.isHidden('#key-texts'))
}

// ---------- 3. Touch ID through a passkey ----------
await popup.reload()
await popup.waitForSelector('#view-main:not(.hidden)')
await popup.waitForFunction(() => document.getElementById('touchid-status').textContent !== '…')
await popup.click('#btn-settings')
check('Touch ID card shown, off, no password field in the popup (the window asks)', (await popup.isVisible('#touchid-card')) && (await popup.textContent('#touchid-status')) === 'off' && (await popup.isHidden('#touchid-pw-wrap')))
check('it is called Touch ID on a Mac', process.platform !== 'darwin' || (await popup.textContent('#touchid-title')) === 'Touch ID', await popup.textContent('#touchid-title'))

// the popup's button opens the Touch ID window
const before = pages.length
await popup.click('#btn-touchid')
const t0 = Date.now()
while (pages.length === before && Date.now() - t0 < 10000) await new Promise((r) => setTimeout(r, 100))
const opened = pages.slice(before).find((p) => p.url().includes('/bio.html'))
check('Turn on opens the Touch ID window', !!opened && opened.url().endsWith('#enroll'), opened?.url())
await opened?.close()

// enroll in a tab that has the authenticator (a new window would get its own, empty one)
const bio = await ctx.newPage()
const auth = await withAuthenticator(bio)
await bio.goto(ext('bio.html#enroll'))
await bio.fill('#pw', 'wrong-password')
await bio.click('#btn-enroll')
await bio.waitForFunction(() => document.getElementById('error').textContent)
const creds0 = (await auth.cdp.send('WebAuthn.getCredentials', { authenticatorId: auth.authenticatorId })).credentials
check('a wrong password is refused before a passkey is made', creds0.length === 0, await bio.textContent('#error'))
await bio.fill('#pw', PW)
await bio.click('#btn-enroll')
await bio.waitForFunction(() => !document.getElementById('view-done').classList.contains('hidden') || document.getElementById('error').textContent, null, { timeout: 30000 })
check('Touch ID turned on', (await bio.textContent('#done-text')).includes('is on'), (await bio.textContent('#error')) || (await bio.textContent('#done-text')))
const stored = await bio.evaluate(() => chrome.storage.local.get('bioWeb'))
check('only the encrypted password is stored, not the password', !!stored.bioWeb?.ct && !JSON.stringify(stored).includes(PW), Object.keys(stored.bioWeb ?? {}).join(','))

// lock, then the popup offers Touch ID; unlock with it
await msg(popup, { kind: 'lock' })
await popup.reload()
await popup.waitForSelector('#view-locked:not(.hidden)')
check('locked popup offers Unlock with Touch ID', await popup.isVisible('#btn-touchid-unlock'), await popup.textContent('#btn-touchid-unlock'))
await bio.goto(ext('bio.html?again#unlock')) // a new document (a hash change alone does not reload); starts on load
await bio.waitForFunction(() => !document.getElementById('view-done').classList.contains('hidden') || document.getElementById('error').textContent, null, { timeout: 30000 })
check('Touch ID unlocks the wallet', (await msg(popup, { kind: 'state' })).result.unlocked, (await bio.textContent('#error')) || (await bio.textContent('#done-text')))

// a locked wallet asked by a site: the approval window's Touch ID button
await msg(popup, { kind: 'lock' })
const site = createServer((_, res) => res.end('<!doctype html><title>dapp</title><p id="log">ready</p>'))
await new Promise((ok) => site.listen(0, '127.0.0.1', ok))
const dapp = await ctx.newPage()
await dapp.goto(`http://127.0.0.1:${site.address().port}/`)
const asked = dapp.evaluate(async (rdns) => {
  const provider = await new Promise((resolve, reject) => {
    window.addEventListener('eip6963:announceProvider', (e) => e.detail?.info?.rdns === rdns && resolve(e.detail.provider))
    window.dispatchEvent(new Event('eip6963:requestProvider'))
    setTimeout(() => reject(new Error('no provider')), 3000)
  })
  try {
    return { result: await provider.request({ method: 'pq_requestAccounts', params: [] }) }
  } catch (e) {
    return { error: String(e.message) }
  }
}, RDNS)
let approval
for (let i = 0; i < 100 && !approval; i++) {
  approval = pages.find((p) => p.url().includes('/approve.html'))
  if (!approval) await new Promise((r) => setTimeout(r, 100))
}
// the same approval in the tab with the authenticator
await bio.goto(approval.url())
await bio.waitForSelector('#btn-approve-touchid:not(.hidden)', { timeout: 10000 }).catch(() => undefined)
check('approval window offers Connect with Touch ID', (await bio.textContent('#btn-approve-touchid')).startsWith('Connect with'), await bio.textContent('#btn-approve-touchid'))
await bio.click('#btn-approve-touchid')
const got = await asked
check('connected after Touch ID in the approval window', got.result?.[0]?.publicKey === state.account.publicKey, got.error ?? '')
site.close()

// turn it off from the popup
await popup.reload()
await popup.waitForSelector('#view-main:not(.hidden)')
await popup.waitForFunction(() => document.getElementById('touchid-status').textContent === 'on')
await popup.click('#btn-settings')
await popup.click('#btn-touchid')
await popup.waitForFunction(() => document.getElementById('touchid-status').textContent === 'off', null, { timeout: 10000 }).catch(() => undefined)
const after = await popup.evaluate(() => chrome.storage.local.get('bioWeb'))
check('Turn off deletes the encrypted password', !after.bioWeb && (await popup.textContent('#touchid-status')) === 'off')

await ctx.close()
rmSync(dir, { recursive: true, force: true })

// ---------- 4. a wallet made before the wallet had several accounts ----------
// Its vault holds { mnemonic, accounts: [0], level } and its sites are kept as `true`. The wallet's own core code,
// bundled for Node, makes such a vault and reads what the extension writes back.
{
  const { build } = await import('esbuild')
  const dir2 = mkdtempSync(join(tmpdir(), 'pqw-ui-old-'))
  await build({
    entryPoints: [new URL('../src/core/index.ts', import.meta.url).pathname], outfile: join(dir2, 'core.mjs'), bundle: true, platform: 'node', format: 'esm',
    banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" }, logLevel: 'warning',
  })
  const core = await import(join(dir2, 'core.mjs'))
  const oldWords = core.newMnemonic()
  const hexOf = (b) => Buffer.from(b).toString('hex')
  const key512 = hexOf(core.accountKeys(core.seedFromMnemonic(oldWords), 0, 512).publicKey)
  const ctx2 = await chromium.launchPersistentContext(join(dir2, 'profile'), {
    channel: 'chromium', headless: process.env.HEADED ? false : true, args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  })
  const sw2 = ctx2.serviceWorkers()[0] ?? (await ctx2.waitForEvent('serviceworker'))
  const p2 = await ctx2.newPage()
  await p2.goto(`chrome-extension://${new URL(sw2.url()).host}/popup.html`)
  await p2.evaluate((v) => chrome.storage.local.set(v), { vault: await core.sealVault({ mnemonic: oldWords, accounts: [0], level: 512 }, PW), connected: { 'https://example.org': true } })
  await p2.reload()
  await p2.waitForSelector('#view-locked:not(.hidden)')
  await p2.fill('#unlock-pw', PW)
  await p2.click('#btn-unlock')
  await p2.waitForSelector('#view-main:not(.hidden)')
  const old = (await msg(p2, { kind: 'state' })).result
  check('older wallet: opens as one account with its key type', old.accounts.length === 1 && old.account.name === 'Account 1' && old.account.level === 512 && old.account.publicKey === key512, `${old.account?.name}, ${old.account?.keyName}`)
  check('older wallet: its connected site keeps that account', JSON.stringify(old.sites) === JSON.stringify([{ origin: 'https://example.org', accounts: [0] }]), JSON.stringify(old.sites))
  await p2.click('#btn-accounts')
  await p2.click('#btn-add-account')
  await p2.waitForFunction(() => document.getElementById('account-name').textContent === 'Account 2', null, { timeout: 30000 })
  const now = await core.openVault((await p2.evaluate(() => chrome.storage.local.get('vault'))).vault, PW)
  check('older wallet: after adding an account the vault lists both, same phrase, same password',
    now.mnemonic === oldWords && now.accounts.join() === '0,1' && now.level === 512 && now.levels[0] === 512 && now.levels[1] === 65 && now.selected === 1, JSON.stringify({ ...now, mnemonic: '…' }))
  // the wallet's worker restarted (as browsers do): the unlocked wallet still has its accounts and can change them
  await p2.evaluate(() => chrome.runtime.sendMessage({ kind: 'renameAccount', index: 1, name: 'Second' }))
  await p2.reload()
  await p2.waitForSelector('#view-main:not(.hidden)')
  check('older wallet: a rename is kept', (await p2.textContent('#account-name')) === 'Second' && (await core.openVault((await p2.evaluate(() => chrome.storage.local.get('vault'))).vault, PW)).names[1] === 'Second')
  await ctx2.close()
  rmSync(dir2, { recursive: true, force: true })
}

// ---------- 5. the account list follows the network ----------
// Two wallet accounts, both with a chain account on Alcor, only the first one on SCPDx. The keys-by-hash lookups are
// answered here (by existing accounts); everything else goes to the real chains.
{
  const SCPDX = 'https://scpdx.blockchain2.uni-plovdiv.net'
  const { createHash } = await import('node:crypto')
  const dir3 = mkdtempSync(join(tmpdir(), 'pqw-ui-net-'))
  const ctx3 = await chromium.launchPersistentContext(dir3, {
    channel: 'chromium', headless: process.env.HEADED ? false : true, args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  })
  const sw3 = ctx3.serviceWorkers()[0] ?? (await ctx3.waitForEvent('serviceworker'))
  const p3 = await ctx3.newPage()
  const onChain = { [ALCOR]: {}, [SCPDX]: {} } // sha256 of the public key -> { account, pubkey }
  let silent = ''
  for (const api of [ALCOR, SCPDX]) {
    await ctx3.route(`${api}/v1/chain/get_table_rows`, async (route) => {
      const body = JSON.parse(route.request().postData() || '{}')
      if (body.table !== 'keys' || String(body.index_position) !== 'secondary') return route.continue()
      if (silent === api) return route.abort()
      const hit = onChain[api][String(body.lower_bound)]
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ rows: hit ? [{ ...hit, scheme: 3, nonce: 0 }] : [], more: false, next_key: '' }) })
    })
  }
  const t3 = (i) => p3.textContent(`#${i}`)
  const settled = () => p3.waitForFunction(() => document.getElementById('chain-account').textContent !== '…', null, { timeout: 30000 })
  const here = () => p3.locator('#account-list strong').allTextContents()
  const elsewhere = () => p3.locator('#account-list-none strong').allTextContents()
  const openList = async () => {
    await p3.click('#btn-accounts')
    await p3.waitForFunction(() => ![...document.querySelectorAll('#account-list .who span')].some((x) => x.textContent.endsWith('…')), null, { timeout: 30000 })
  }
  await p3.goto(`chrome-extension://${new URL(sw3.url()).host}/popup.html`)
  await p3.click('#btn-create')
  await p3.check('#saved')
  await p3.fill('#pw1', PW)
  await p3.fill('#pw2', PW)
  await p3.click('#btn-create-confirm')
  await p3.waitForSelector('#view-main:not(.hidden)', { timeout: 60000 })
  await msg(p3, { kind: 'addAccount', name: 'Second' })
  const [one, two] = (await msg(p3, { kind: 'state' })).result.accounts
  const sha = (h) => createHash('sha256').update(Buffer.from(h, 'hex')).digest('hex')
  onChain[ALCOR][sha(one.publicKey)] = onChain[SCPDX][sha(one.publicKey)] = { account: 'scpdx', pubkey: one.publicKey }
  onChain[ALCOR][sha(two.publicKey)] = { account: 'pqbonitest11', pubkey: two.publicKey }
  await p3.reload()
  await p3.waitForSelector('#view-main:not(.hidden)')
  await p3.selectOption('#network', 'alcor-testnet')
  await p3.waitForFunction(() => document.getElementById('chain-account').textContent === 'pqbonitest11', null, { timeout: 30000 }).catch(() => undefined)
  await openList()
  check('network list: both accounts on Alcor', (await t3('accounts-title')) === 'Accounts on Alcor testnet' && (await here()).join() === 'Account 1,Second' && (await p3.isHidden('#accounts-none')), (await here()).join())
  await p3.click('#view-accounts [data-back]')

  await p3.selectOption('#network', 'scpdx')
  await p3.waitForFunction(() => document.getElementById('account-name').textContent === 'Account 1', null, { timeout: 30000 }).catch(() => undefined)
  await settled()
  check('switching to SCPDx shows the account that is there', (await t3('account-name')) === 'Account 1' && (await t3('chain-account')) === 'scpdx', `${await t3('account-name')}: ${await t3('chain-account')}`)
  await openList()
  check('its list has only that account; the other one is in a closed group', (await here()).join() === 'Account 1' && (await elsewhere()).join() === 'Second' && (await t3('accounts-none-title')) === 'Not on SCPDx yet (1)' && (await p3.isHidden('#account-list-none button.pick')), `${(await here()).join()} | ${await t3('accounts-none-title')}`)
  if (process.env.SHOT) await p3.screenshot({ path: process.env.SHOT.replace(/\.png$/, '-list.png') })
  await p3.click('#accounts-none-title')
  await p3.click('#account-list-none button.pick:has-text("Second")')
  await p3.waitForFunction(() => document.getElementById('account-name').textContent === 'Second')
  await settled()
  check('picking it there offers to create it, and does not switch back', (await t3('account-name')) === 'Second' && (await t3('chain-account')) === 'none yet' && (await p3.isVisible('#btn-faucet')))
  await openList()
  check('the group is open while its account is the one shown', await p3.isVisible('#account-list-none button.pick[aria-current="true"]'))
  await p3.click('#view-accounts [data-back]')
  await p3.selectOption('#network', 'alcor-testnet')
  await p3.waitForFunction(() => document.getElementById('chain-account').textContent === 'pqbonitest11', null, { timeout: 30000 }).catch(() => undefined)
  check('back on Alcor the account shown stays, since it is there', (await t3('account-name')) === 'Second' && (await t3('chain-account')) === 'pqbonitest11')
  silent = SCPDX
  await p3.selectOption('#network', 'scpdx')
  await settled()
  await openList()
  check('a network that does not answer hides no account', (await here()).join() === 'Account 1,Second' && (await t3('account-list')).includes('SCPDx did not answer') && (await p3.isHidden('#accounts-none')), await t3('account-list'))
  await ctx3.close()
  rmSync(dir3, { recursive: true, force: true })
}

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
