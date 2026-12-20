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
  backupText,
  classicKeyFromBytes,
  classicOtherForm,
  classicPublicKey,
  classicSign,
  classicVerify,
  IMPORTED_FROM,
  KEY_LEVELS,
  keyName,
  keysFromMaterial,
  parsePrivateKey,
  pqKeyText,
  readBackup,
  type ImportedKey,
  type KeyLevel,
  type KeyTypeId,
  type PqPayload,
  type VaultAccount,
} from '../src/core/index.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'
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

// ---------- private keys of other accounts: import and export ----------
{
  const digest = sha256(utf8ToBytes('a transaction'))
  const wif = '5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3' // the well-known development key of every Antelope chain
  const devPub = 'PUB_K1_6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5BoDq63'
  const refused = async (text: string, want: string, type?: KeyTypeId) => throws(() => parsePrivateKey(text, type), want)
  const keyText = (p: { level: KeyTypeId; imported: ImportedKey }) => (p.imported.type === 'pq' ? pqKeyText(p.level as KeyLevel, p.imported.key) : p.imported.key)

  const k1a = parsePrivateKey(wif)
  check('import: the old form of a K1 key (5…) gives its public key', k1a.level === 'K1' && k1a.imported.type === 'classic' && classicPublicKey(k1a.imported.key) === devPub, classicPublicKey(k1a.imported.key))
  check('import: cleos output and the new form give the same key', [`Private key: ${wif}\nPublic key: EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV\n`, k1a.imported.key, `  ${k1a.imported.key}\n`].every((t) => parsePrivateKey(t).imported.key === k1a.imported.key))
  check('export: a K1 key also in the old form', classicOtherForm(k1a.imported.key)?.value === wif)
  check('import: a K1 key with a typing error is refused', await refused(wif.replace('5KQ', '5KR'), '') && await refused(k1a.imported.key.slice(0, -1) + (k1a.imported.key.endsWith('1') ? '2' : '1'), ''))

  // MetaMask's test vector: hardhat's first account
  const hh = 'ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
  const em = parsePrivateKey(hh, 'EM')
  check('import: an Ethereum key gives its known public key', classicPublicKey(em.imported.key) === 'PUB_EM_048318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed753547f11ca8696646f2f3acb08e31016afac23e630c5d11f59f61fef57b0d2aa5', classicPublicKey(em.imported.key).slice(0, 20))
  // RFC 8032, test 1
  const ed = parsePrivateKey('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'ED')
  check('import: an ed25519 seed gives its known public key (RFC 8032)', classicPublicKey(ed.imported.key) === 'PUB_ED_FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z', classicPublicKey(ed.imported.key))
  const phantom = ed.imported.key.slice('PVT_ED_'.length)
  check('import: an ED key as Phantom exports it is recognised, one with a typing error is not', parsePrivateKey(phantom).imported.key === ed.imported.key && await refused((phantom[0] === '2' ? '3' : '2') + phantom.slice(1), ''))
  const r1 = parsePrivateKey('11'.repeat(32), 'R1')
  for (const [name, p] of [['K1', k1a], ['R1', r1], ['EM', em], ['ED', ed]] as const) {
    const pub = classicPublicKey(p.imported.key), sig = classicSign(p.imported.key, digest)
    check(`${name}: exported and imported again; its signature verifies, not on another digest or key`,
      p.level === name && keyText(parsePrivateKey(keyText(p))) === keyText(p) && sig.startsWith(`SIG_${name}_`) && classicVerify(pub, digest, sig) &&
      !classicVerify(pub, sha256(digest), sig) && !classicVerify(classicPublicKey(classicKeyFromBytes(name, new Uint8Array(32).fill(7))), digest, sig), sig.slice(0, 16))
  }

  // post-quantum keys: from the phrase to text and back, by seed and by whole secret key
  for (const level of KEY_LEVELS) {
    const own = accountKeys(seed, 1, level)
    const line = pqKeyText(level, bytesToHex(accountSeed(seed, 1, level)))
    const back = parsePrivateKey(line)
    const same = (p: { level: KeyTypeId; imported: ImportedKey }) => p.level === level && keyFingerprint(keysFromMaterial(hexToBytes(p.imported.key), level).publicKey) === keyFingerprint(own.publicKey)
    const whole = parsePrivateKey(bytesToHex(own.secretKey))
    const broken = own.secretKey.slice()
    broken[200] ^= 1
    check(`${keyName(level)}: an exported account key imports as the same key; its secret key too`, same(back) && same(whole) && same(parsePrivateKey(pqKeyText(level, whole.imported.key))) &&
      same(parsePrivateKey(JSON.stringify({ seed: bytesToHex(accountSeed(seed, 1, level)) }), level)), line.slice(0, 20))
    check(`${keyName(level)}: one wrong digit, a cut line and a broken secret key are refused`,
      await refused(line.replace(/:([0-9a-f])(?=[0-9a-f]{20})/, (_, c) => ':' + (c === '0' ? '1' : '0')), 'typing error') && await refused(line.slice(0, -12), 'not complete') && await refused(bytesToHex(broken), 'not a working'))
  }
  const pqLine = pqKeyText(65, bytesToHex(accountSeed(seed, 1, 65))), k1Line = String(accountHybridKey(seed, 1))
  const pair = parsePrivateKey(`${pqLine}\n${k1Line}\n`), turned = parsePrivateKey(`${k1Line} ${pqLine}`)
  check('a post-quantum key with its K1 key is one account with the hybrid key, in either order', [pair, turned].every((p) => p.level === 65 && p.imported.type === 'pq' && p.imported.k1 === k1Line))
  check('hex that could be several key types needs the type', await refused('11'.repeat(32), 'choose the key type') && await refused('11'.repeat(48), 'Falcon-512 or Falcon-1024') && await refused('11'.repeat(48), '64 hex digits', 65))
  check('another type than the one chosen is refused', await refused(wif, 'This is a K1 key, not ML-DSA-65', 65) && await refused(pqLine, 'not K1', 'K1'))
  check('no key, a public key, a phrase, two keys: refused with a reason', await refused('  ', 'Paste') && await refused(devPub, 'public key') && await refused(m, 'recovery phrase') && await refused(`${wif} ${ed.imported.key}`, 'one account at a time') && await refused('hello', 'not a private key'))

  // the vault
  const list: VaultAccount[] = [...accountsOf(three), { index: IMPORTED_FROM, name: 'Old K1', ...k1a }, { index: IMPORTED_FROM + 1, name: 'Falcon', ...parsePrivateKey(pqKeyText(512, bytesToHex(accountSeed(seed, 5, 512)))) }]
  const contents = withAccounts(three, list, IMPORTED_FROM)
  const sealed = await sealVault(contents, 'correct horse 1')
  const read = await openVault(sealed, 'correct horse 1')
  check('vault: imported accounts come back with their keys, types and names', JSON.stringify(accountsOf(read)) === JSON.stringify(list) && selectedOf(read) === IMPORTED_FROM)
  check('vault: the sealed bytes show no key', !JSON.stringify(sealed).includes(k1a.imported.key.slice(7)))
  check('vault: an imported number without its key is left out', accountsOf({ ...read, imported: {} }).length === accountsOf(three).length)
  const b = backupText(sealed)
  check('backup: opens with the password and holds every account', JSON.stringify(accountsOf(await openVault(readBackup(b), 'correct horse 1'))) === JSON.stringify(list) && await throws(() => openVault(readBackup(b), 'wrong password'), 'Wrong password'))
  check('backup: other files and unknown parameters are refused', await throws(() => readBackup('{"a":1}'), 'not a backup') && await throws(() => readBackup(b.slice(0, -9)), 'not complete') &&
    await throws(() => readBackup(b.replace('"N":32768', '"N":1073741824')), 'Unknown vault format'))
}

// payload checks
check('bad chain id refused', await throws(() => checkPayload({ ...payload, chainId: 'xyz' }), 'bad chain id'))
check('bad account name refused', await throws(() => checkPayload({ ...payload, account: 'Bad.Name' }), 'bad contract or account'))
check('non-hex action data refused', await throws(() => checkPayload({ ...payload, actions: [{ ...payload.actions[0], data: 'zz' }] }), 'hex'))
check('nine actions refused', await throws(() => checkPayload({ ...payload, actions: Array(9).fill(payload.actions[0]) }), '1 to 8'))

console.log(failed ? `${failed} failed` : 'all passed')
process.exit(failed ? 1 : 0)
