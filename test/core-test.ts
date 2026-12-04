// Core checks without a browser or a chain: recovery phrase -> keys, vault, signing text, payload checks.
import {
  accountKeys,
  checkPayload,
  isValidMnemonic,
  keyFingerprint,
  newMnemonic,
  openVault,
  payloadSigningText,
  sealVault,
  seedFromMnemonic,
  signText,
  verifyText,
  PQ_SIGNING_PREFIX,
  type PqPayload,
} from '../src/core/index.js'

declare const process: { exit(code: number): never }
let failed = 0
function check(name: string, ok: boolean, extra = '') {
  if (!ok) failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`)
}
async function throws(fn: () => unknown | Promise<unknown>, text: string) {
  try {
    await fn()
    return false
  } catch (e) {
    return String((e as Error).message).includes(text)
  }
}

// recovery phrase and keys
const m = newMnemonic()
check('new phrase has 24 valid words', m.split(' ').length === 24 && isValidMnemonic(m))
check('known valid phrase accepted, bad checksum refused', isValidMnemonic('abandon '.repeat(23) + 'art') && !isValidMnemonic('abandon '.repeat(23) + 'abandon'))
const seed = seedFromMnemonic(m)
const k0 = accountKeys(seed, 0), k0b = accountKeys(seedFromMnemonic('  ' + m.toUpperCase().replace(/ /g, '   ') + ' '), 0), k1 = accountKeys(seed, 1)
check('same phrase gives the same key (case and spaces ignored)', keyFingerprint(k0.publicKey) === keyFingerprint(k0b.publicKey), keyFingerprint(k0.publicKey))
check('account 1 has another key', keyFingerprint(k0.publicKey) !== keyFingerprint(k1.publicKey))
check('ML-DSA-44 key sizes', k0.publicKey.length === 1312 && k0.secretKey.length === 2560)

// vault
const sealed = await sealVault({ mnemonic: m, accounts: [0] }, 'correct horse 1')
const json = JSON.stringify(sealed)
check('sealed vault does not contain the phrase', !m.split(' ').some((w) => w.length > 4 && json.includes(w)))
check('vault opens with the password', (await openVault(sealed, 'correct horse 1')).mnemonic === m)
check('wrong password is refused', await throws(() => openVault(sealed, 'correct horse 2'), 'Wrong password'))
check('short password is refused', await throws(() => sealVault({ mnemonic: m, accounts: [0] }, 'short'), 'at least 8'))
check('tampered vault is refused', await throws(() => openVault({ ...sealed, ct: sealed.ct.slice(0, -4) + 'AAAA' }, 'correct horse 1'), 'Wrong password'))

// signing text and signatures
const payload: PqPayload = {
  chainId: 'bdac3848f293a9e8d278d1a85abcf65320cd4910ef893c33703add1dbf00ff18',
  contract: 'pqauth',
  account: 'pqabcdefgh',
  nonce: 3,
  expiration: '2026-12-04T12:00:00',
  actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: 'pqabcdefgh', permission: 'pq' }], data: '00' }],
}
const text = payloadSigningText(payload)
check('signing text = prefix + 64 hex', text.startsWith(PQ_SIGNING_PREFIX) && /^[0-9a-f]{64}$/.test(text.slice(PQ_SIGNING_PREFIX.length)))
check('another nonce gives another text', payloadSigningText({ ...payload, nonce: 4 }) !== text)
check('another chain gives another text', payloadSigningText({ ...payload, chainId: 'a'.repeat(64) }) !== text)
const sig = signText(k0, text)
check('signature verifies with the key', verifyText(k0.publicKey, text, sig))
check('signature does not verify with another key', !verifyText(k1.publicKey, text, sig))
check('signature does not verify on another text', !verifyText(k0.publicKey, payloadSigningText({ ...payload, nonce: 4 }), sig))

// payload checks
check('bad chain id refused', await throws(() => checkPayload({ ...payload, chainId: 'xyz' }), 'bad chain id'))
check('bad account name refused', await throws(() => checkPayload({ ...payload, account: 'Bad.Name' }), 'bad contract or account'))
check('non-hex action data refused', await throws(() => checkPayload({ ...payload, actions: [{ ...payload.actions[0], data: 'zz' }] }), 'hex'))
check('nine actions refused', await throws(() => checkPayload({ ...payload, actions: Array(9).fill(payload.actions[0]) }), '1 to 8'))

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
