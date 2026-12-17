// Core checks without a browser or a chain: recovery phrase -> keys, vault, signing text, payload checks.
import {
  accountHybridKey,
  accountKeys,
  accountSeed,
  accountsOf,
  checkPayload,
  cleanAccountName,
  digestOfScheme,
  hybridKeyFromSeed,
  keysFromSeed,
  levelOfPublicKey,
  schemeOfLevel,
  isValidMnemonic,
  keyFingerprint,
  newMnemonic,
  openVault,
  openVaultWithKey,
  payloadSigningText,
  reopenVault,
  resealVault,
  sealVault,
  sealVaultWithKey,
  selectedOf,
  withAccounts,
  seedFromMnemonic,
  signHybrid,
  signText,
  verifyHybrid,
  verifyText,
  PQ_SIGNING_PREFIX,
  type PqPayload,
} from '../src/core/index.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'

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
check('new keys are ML-DSA-65 (key sizes, scheme 3)', k0.level === 65 && k0.publicKey.length === 1952 && k0.secretKey.length === 4032 && schemeOfLevel(k0.level) === 3)
const old0 = accountKeys(seed, 0, 44)
check('ML-DSA-44 key of the same phrase still there (key sizes, scheme 1)', old0.level === 44 && old0.publicKey.length === 1312 && old0.secretKey.length === 2560 && schemeOfLevel(44) === 1)
const before65 = ml_dsa44.keygen(hkdf(sha256, seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes('ml-dsa-44/0'), 32))
check('ML-DSA-44 key unchanged from the first version', keyFingerprint(before65.publicKey) === keyFingerprint(old0.publicKey))
check('the two levels have different seeds', keyFingerprint(accountSeed(seed, 0, 44)) !== keyFingerprint(accountSeed(seed, 0, 65)))
check('level from public key size', levelOfPublicKey(k0.publicKey) === 65 && levelOfPublicKey(old0.publicKey) === 44 && levelOfPublicKey(new Uint8Array(2592)) === undefined)
check('one 32-byte seed, two unrelated keys', keyFingerprint(keysFromSeed(new Uint8Array(32), 65).publicKey) !== keyFingerprint(keysFromSeed(new Uint8Array(32), 44).publicKey))

// vault
const sealed = await sealVault({ mnemonic: m, accounts: [0] }, 'correct horse 1')
// only the variable parts: the field names are fixed, and "version" is itself a BIP-39 word
const stored = sealed.ct + sealed.kdf.salt + sealed.cipher.iv
check('sealed vault does not contain the phrase', !m.split(' ').some((w) => w.length > 4 && stored.includes(w)))
check('vault opens with the password', (await openVault(sealed, 'correct horse 1')).mnemonic === m)
check('wrong password is refused', await throws(() => openVault(sealed, 'correct horse 2'), 'Wrong password'))
check('short password is refused', await throws(() => sealVault({ mnemonic: m, accounts: [0] }, 'short'), 'at least 8'))
check('tampered vault is refused', await throws(() => openVault({ ...sealed, ct: sealed.ct.slice(0, -4) + 'AAAA' }, 'correct horse 1'), 'Wrong password'))

// several accounts in the vault
const one = await openVault(sealed, 'correct horse 1')
check('a vault from before several accounts: one account, ML-DSA-44, "Account 1"', JSON.stringify(accountsOf(one)) === JSON.stringify([{ index: 0, name: 'Account 1', level: 44 }]) && selectedOf(one) === 0)
check('… and its `level` is the type of that account', accountsOf({ mnemonic: m, accounts: [0], level: 1024 })[0].level === 1024)
const three = withAccounts(one, [{ index: 0, name: 'Main', level: 65 }, { index: 2, name: 'Savings', level: 512 }, { index: 1, name: 'Account 2', level: 1024 }], 2)
check('account list kept in the vault: order, names, key types, the selected one',
  JSON.stringify(accountsOf(three)) === JSON.stringify([{ index: 0, name: 'Main', level: 65 }, { index: 2, name: 'Savings', level: 512 }, { index: 1, name: 'Account 2', level: 1024 }]) &&
  selectedOf(three) === 2 && three.mnemonic === m && three.level === 65)
check('a selected account that is gone falls back to the first', selectedOf({ ...three, selected: 7 }) === 0)
check('an empty or broken account list still gives account 0', accountsOf({ mnemonic: m, accounts: [] })[0].index === 0 && accountsOf({ mnemonic: m, accounts: [3, 3, -1, 1.5 as number] }).map((a) => a.index).join() === '3')
check('a wallet keeps at least one account, 50 at most', await throws(() => withAccounts(one, [], 0), 'at least one') &&
  await throws(() => withAccounts(one, Array.from({ length: 51 }, (_, index) => ({ index, name: `A${index}`, level: 65 as const })), 0), '50 accounts'))
check('account names: trimmed, 1 to 32 characters', cleanAccountName('  My   savings ') === 'My savings' && await throws(() => cleanAccountName('   '), 'name') && await throws(() => cleanAccountName('x'.repeat(33)), '32'))
const made = await sealVaultWithKey(three, 'correct horse 1')
const opened = await openVaultWithKey(made.vault, 'correct horse 1')
check('opening gives the same vault key as sealing', opened.key.raw === made.key.raw && /^[0-9a-f]{64}$/.test(made.key.raw) && opened.key.kdf.salt === made.vault.kdf.salt)
const again = await resealVault(withAccounts(opened.contents, [...accountsOf(opened.contents), { index: 3, name: 'Account 4', level: 65 }], 3), opened.key)
check('sealed again without the password: new nonce, same salt, still opens with the password',
  again.cipher.iv !== made.vault.cipher.iv && again.kdf.salt === made.vault.kdf.salt && accountsOf(await openVault(again, 'correct horse 1')).length === 4 &&
  selectedOf(await openVault(again, 'correct horse 1')) === 3 && (await reopenVault(again, opened.key)).mnemonic === m)
const otherKey = (await sealVaultWithKey(one, 'correct horse 1')).key
check('the key of another vault does not open or seal this one', await throws(() => reopenVault(again, otherKey), 'Unlock the wallet again') &&
  await throws(() => reopenVault(again, { ...opened.key, raw: 'ab'.repeat(32) }), 'Unlock the wallet again') && await throws(() => resealVault(three, { ...opened.key, raw: 'xyz' }), 'No vault key'))
const k2 = accountKeys(seed, 2, 512), k2b = accountKeys(seedFromMnemonic(m), 2, 512)
check('every account has its own keys, the same again from the phrase',
  keyFingerprint(k2.publicKey) === keyFingerprint(k2b.publicKey) && keyFingerprint(k2.publicKey) !== keyFingerprint(accountKeys(seed, 0, 512).publicKey) &&
  String(accountHybridKey(seed, 2).toPublic()) !== String(accountHybridKey(seed, 0).toPublic()))

// signing text and signatures
const payload: PqPayload = {
  chainId: 'bdac3848f293a9e8d278d1a85abcf65320cd4910ef893c33703add1dbf00ff18',
  contract: 'pqauth',
  account: 'pqabcdefgh',
  nonce: 3,
  expiration: '2026-12-04T12:00:00',
  actions: [{ account: 'pqecho', name: 'hello', authorization: [{ actor: 'pqabcdefgh', permission: 'pq' }], data: '00' }],
}
const text = payloadSigningText(payload, 3) // ML-DSA-65: SHA-512 digest
const text44 = payloadSigningText(payload, 1) // ML-DSA-44: SHA-256 digest
check('ML-DSA-65 text = prefix + 128 hex (SHA-512)', digestOfScheme(3) === 'sha512' && text.startsWith(PQ_SIGNING_PREFIX) && /^[0-9a-f]{128}$/.test(text.slice(PQ_SIGNING_PREFIX.length)))
check('ML-DSA-44 and QRL texts = prefix + 64 hex (SHA-256, unchanged)', digestOfScheme(1) === 'sha256' && digestOfScheme(2) === 'sha256' && /^[0-9a-f]{64}$/.test(text44.slice(PQ_SIGNING_PREFIX.length)) && payloadSigningText(payload, 2) === text44)
check('an unknown scheme is refused', await throws(() => payloadSigningText(payload, 6), 'unknown pqauth scheme'))
check('another nonce gives another text', payloadSigningText({ ...payload, nonce: 4 }, 3) !== text && payloadSigningText({ ...payload, nonce: 4 }, 1) !== text44)
check('another chain gives another text', payloadSigningText({ ...payload, chainId: 'a'.repeat(64) }, 3) !== text)
const sig = signText(k0, text)
check('signature verifies with the key', verifyText(k0.publicKey, text, sig))
check('signature does not verify with another key', !verifyText(k1.publicKey, text, sig))
check('signature does not verify on another text', !verifyText(k0.publicKey, payloadSigningText({ ...payload, nonce: 4 }, 3), sig))
check('ML-DSA-65 signature is 3,309 bytes', sig.length === 3309)
check('an ML-DSA-65 signature over the SHA-256 text does not pass for the SHA-512 one', !verifyText(k0.publicKey, text, signText(k0, text44)))
const sig44 = signText(old0, text44)
check('ML-DSA-44 signature (2,420 bytes) verifies with its key', sig44.length === 2420 && verifyText(old0.publicKey, text44, sig44))
check('a signature of one level does not pass as the other', !verifyText(old0.publicKey, text44, signText(k0, text44)) && !verifyText(k0.publicKey, text44, sig44))
check('signing is hedged (two signatures differ)', keyFingerprint(signText(k0, text)) !== keyFingerprint(sig))

// Falcon (pqauth schemes 4 and 5)
const f512 = accountKeys(seed, 0, 512), f1024 = accountKeys(seed, 0, 1024)
check('ML-DSA-65 seed unchanged by the Falcon change (HKDF "ml-dsa-65/0", 32 bytes)',
  keyFingerprint(accountSeed(seed, 0, 65)) === keyFingerprint(hkdf(sha256, seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes('ml-dsa-65/0'), 32)))
check('Falcon seeds: HKDF "falcon-512/0" and "falcon-1024/0", 48 bytes',
  keyFingerprint(accountSeed(seed, 0, 512)) === keyFingerprint(hkdf(sha256, seed, utf8ToBytes('antelope-pq-wallet'), utf8ToBytes('falcon-512/0'), 48)) &&
  accountSeed(seed, 0, 1024).length === 48 && keyFingerprint(accountSeed(seed, 0, 1024)) !== keyFingerprint(accountSeed(seed, 0, 512)))
check('Falcon-512 key: 897 / 1,281 bytes, scheme 4', f512.level === 512 && f512.publicKey.length === 897 && f512.secretKey.length === 1281 && schemeOfLevel(512) === 4)
check('Falcon-1024 key: 1,793 / 2,305 bytes, scheme 5', f1024.level === 1024 && f1024.publicKey.length === 1793 && f1024.secretKey.length === 2305 && schemeOfLevel(1024) === 5)
check('Falcon keys come back the same from the phrase', keyFingerprint(accountKeys(seedFromMnemonic(m), 0, 512).publicKey) === keyFingerprint(f512.publicKey))
check('level from public key size, Falcon too', levelOfPublicKey(f512.publicKey) === 512 && levelOfPublicKey(f1024.publicKey) === 1024)
const text512 = payloadSigningText(payload, 4), text1024 = payloadSigningText(payload, 5)
check('Falcon-512 text uses SHA-256, Falcon-1024 text SHA-512', digestOfScheme(4) === 'sha256' && digestOfScheme(5) === 'sha512' &&
  text512 === text44 && text1024 === text)
const fs512 = signText(f512, text512), fs1024 = signText(f1024, text1024)
check('Falcon-512 signature: 666 bytes, header 0x39, verifies', fs512.length === 666 && fs512[0] === 0x39 && verifyText(f512.publicKey, text512, fs512))
check('Falcon-1024 signature: 1,280 bytes, header 0x3a, verifies', fs1024.length === 1280 && fs1024[0] === 0x3a && verifyText(f1024.publicKey, text1024, fs1024))
check('a Falcon signature does not verify with another key or text', !verifyText(f1024.publicKey, text512, fs512) && !verifyText(f512.publicKey, text, fs512) && !verifyText(k0.publicKey, text, fs1024))
check('Falcon signing is randomized (two signatures differ)', keyFingerprint(signText(f512, text512)) !== keyFingerprint(fs512))

// optional K1 hybrid
const h0 = accountHybridKey(seed, 0)
check('hybrid K1 key: same phrase gives the same key', String(h0.toPublic()) === String(accountHybridKey(seedFromMnemonic(m), 0).toPublic()) && String(h0.toPublic()).startsWith('PUB_K1_'), String(h0.toPublic()).slice(0, 20))
check('hybrid K1 key: account 1 has another key', String(h0.toPublic()) !== String(accountHybridKey(seed, 1).toPublic()))
check('hybrid K1 key of a browser seed differs from its account keys', String(hybridKeyFromSeed(new Uint8Array(32)).toPublic()) !== String(hybridKeyFromSeed(new Uint8Array(32).fill(1)).toPublic()))
const hs = signHybrid(h0, text)
check('hybrid K1 signature verifies over the same text', verifyHybrid(hs, text, h0.toPublic()))
check('hybrid K1 signature does not verify on another text or key', !verifyHybrid(hs, text44, h0.toPublic()) && !verifyHybrid(hs, text, accountHybridKey(seed, 1).toPublic()))

// payload checks
check('bad chain id refused', await throws(() => checkPayload({ ...payload, chainId: 'xyz' }), 'bad chain id'))
check('bad account name refused', await throws(() => checkPayload({ ...payload, account: 'Bad.Name' }), 'bad contract or account'))
check('non-hex action data refused', await throws(() => checkPayload({ ...payload, actions: [{ ...payload.actions[0], data: 'zz' }] }), 'hex'))
check('nine actions refused', await throws(() => checkPayload({ ...payload, actions: Array(9).fill(payload.actions[0]) }), '1 to 8'))

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
