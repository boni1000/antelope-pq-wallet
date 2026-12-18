// pqauth relayer: takes {account, nonce, expiration, actions, sig, hybrid_sig?} from a post-quantum wallet, wraps it in
// pqauth::exec, signs that transaction with its own K1 key and pushes it. It pays CPU and NET; it cannot change what
// the user signed (the contract checks the ML-DSA signature over chain, contract, account, nonce, expiry, actions).
// Env: API (http://127.0.0.1:28888), RELAYER (pqrelay), CONTRACT (pqauth), KEYFILE (cleos key file), PORT (28950)
//
// With ENROLL=1 it also makes accounts for the wallet, on a chain with the system contract, paid by the relayer account:
//   POST /enroll {scheme: 1..5, pubkey: hex, name?: 12 characters a-z 1-5}  ->  {account}
//   1. eosio::newaccount (owner and active first held by the relayer's key), buyrambytes, delegatebw (not transferred);
//   2. as the new account: permission pq under active, held by CONTRACT@eosio.code; pq linked to CONTRACT::regkey and
//      to the actions in LINKS; CONTRACT::regkey with the wallet's key; active and owner handed to CONTRACT@eosio.code;
//   3. GIFT tokens to the new account, if set; the stake of step 1 is taken back (the account pays no CPU or NET for
//      what it does through pqauth: the relayer does).
// The account ends with no classical key: only the wallet's post-quantum key can act for it, and only for the linked
// actions. OWNER decides who can change that later (link another app, register a new key after a lost phrase):
//   not set:              nobody. Owner goes to CONTRACT@eosio.code too, and exec runs only account@pq actions, so the
//                         permissions are fixed for good: choose LINKS with care.
//   "actor@permission":   that authority, e.g. eosio@active on a private chain, where the producers can do this anyway.
// Web pages cannot call /enroll: it answers only a browser extension's origin, or none (curl).
// Env: ENROLL (off), RAM_BYTES (16384), STAKE_CPU and STAKE_NET (e.g. "0.5000 HORN", "0.1000 HORN"; required),
//      GIFT (e.g. "0.1000 HORN"; none), LINKS ("eosio.token::transfer"; comma separated code::action), OWNER (none),
//      PERMISSION (pq), ENROLL_MAX_PER_DAY (10), ENROLL_DRY (1: check and build everything, send nothing)
//
// For users outside this machine, behind an HTTPS proxy on the same host (it always listens on 127.0.0.1):
//   INVITES      file of invite codes made with tools/invites.mjs; /enroll then needs {invite} with one that has uses left
//   MADE         file with the times of the accounts made, so that a restart does not reset ENROLL_MAX_PER_DAY
//   TRUST_PROXY  1: take the caller's address from X-Real-IP, which the proxy must set itself
//   RATE_EXEC    requests to /exec and /cosign per address and minute (0: no limit)
//   RATE_ENROLL  requests to /enroll per address and hour (0: no limit)
// nodeos blocks an account for a while after a few failed transactions, so nothing that fails may reach it in the
// relayer's name. Every payload is checked here first (key, nonce, post-quantum and K1 signature), and then the node
// runs the transaction without keeping it (compute_transaction); only one that succeeds is sent or handed back.
//
// Run the built file, dist/tools/relayer.mjs (npm run build): one file, needs only Node 18 or later.
import http from 'node:http';
import { createHash, randomInt } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { APIClient, PrivateKey, Action, Transaction, SignedTransaction, Serializer, Checksum256, Asset } from '@wharfkit/antelope';
import { checkPayload, payloadSigningText, verifyHybrid, verifyText } from '../src/core/index.ts';

const API = process.env.API || 'http://127.0.0.1:28888';
const RELAYER = process.env.RELAYER || 'pqrelay';
const CONTRACT = process.env.CONTRACT || 'pqauth';
const PORT = Number(process.env.PORT || 28950);
const key = PrivateKey.from(readFileSync(process.env.KEYFILE, 'utf8').match(/Private key: (\S+)/)[1]);

const api = new APIClient({ url: API });
// The node may still be starting (both start with the machine): keep asking
const { abi } = await (async () => {
   for (;;) {
      try { return await api.v1.chain.get_abi(CONTRACT); }
      catch (e) { console.log(new Date().toISOString(), `waiting for ${API}:`, e.message); await new Promise((ok) => setTimeout(ok, 5000)); }
   }
})();
const chainId = String((await api.v1.chain.get_info()).chain_id);

/** The schemes whose signatures can be checked here; for the others (QRL's ML-DSA-87, HSS / LMS) the node's run decides. */
const CHECKED_SCHEMES = [1, 3, 4, 5];
/** Cheap checks before the node is asked: no key, an old nonce, a signature that does not verify. */
async function checkSigned(p) {
   const payload = { chainId, contract: CONTRACT, account: p.account, nonce: p.nonce, expiration: p.expiration, actions: p.actions };
   checkPayload(payload);
   if (typeof p.sig !== 'string' || !/^([0-9a-f]{2})+$/i.test(p.sig)) throw new Error('sig must be hex');
   const row = await keyRowOf(p.account);
   if (!row || String(row.account) !== p.account) throw new Error(`${p.account} has no post-quantum key`);
   // a higher nonce can be right: an earlier transaction of the account may not be in a block yet
   if (p.nonce < Number(row.nonce)) throw new Error('wrong nonce');
   if (!CHECKED_SCHEMES.includes(Number(row.scheme))) return;
   const text = payloadSigningText(payload, Number(row.scheme));
   if (!verifyText(Buffer.from(String(row.pubkey), 'hex'), text, Buffer.from(p.sig, 'hex'))) throw new Error('post-quantum signature check failed');
   const hybrid = (await api.v1.chain.get_table_rows({ code: CONTRACT, scope: CONTRACT, table: 'hybrid', lower_bound: p.account, upper_bound: p.account, limit: 1 })).rows[0];
   if (hybrid && String(hybrid.account) === p.account) {
      if (!p.hybrid_sig) throw new Error('this account also needs its classical (K1) signature: hybrid');
      if (!verifyHybrid(p.hybrid_sig, text, String(hybrid.key))) throw new Error('K1 signature check failed');
   }
}

// The relayer's transaction: pqauth::exec carrying the user's signed payload, signed by the relayer's key.
async function cosign(p) {
   if (typeof p.account !== 'string' || !Array.isArray(p.actions) || p.actions.length < 1 || p.actions.length > 8) throw new Error('bad request');
   const action = Action.from({
      account: CONTRACT, name: 'exec', authorization: [{ actor: RELAYER, permission: 'active' }],
      data: { account: p.account, nonce: p.nonce, expiration: p.expiration, actions: p.actions, sig: p.sig,
              ...(p.hybrid_sig ? { hybrid_sig: p.hybrid_sig } : {}) },
   }, abi);
   const info = await api.v1.chain.get_info();
   const tx = Transaction.from({ ...info.getTransactionHeader(60), actions: [action] });
   return { tx, signed: SignedTransaction.from({ ...tx, signatures: [key.signDigest(tx.signingDigest(info.chain_id))] }), chain_id: String(info.chain_id) };
}

const messageOf = (e) => e.error?.details?.map((d) => d.message).join('; ') || e.message || String(e);
/**
 * Has the node run the transaction without keeping it, and throws what would make it fail. Such a run is not held
 * against the signer. A failure is tried once more: the first run of a contract can hit a time limit while it compiles.
 */
async function wouldFail(signed) {
   for (let last = false; ; last = true) {
      const why = await api.v1.chain.compute_transaction(signed).then(
         (r) => {
            const x = r.processed?.except;
            return x ? x.stack?.map((s) => s.format?.replace(/\$\{(\w+)\}/g, (_, k) => String(s.data?.[k] ?? ''))).filter(Boolean).join('; ') || x.message || 'the transaction would fail' : undefined;
         },
         (e) => messageOf(e)
      );
      if (!why) return;
      if (last) throw new Error(why);
   }
}

// POST /exec: sign and push. POST /cosign: sign only and hand the transaction back, for a WharfKit session to
// broadcast (the wallet plugin returns it to Session Kit as the transaction to send).
async function handle(path, p) {
   await checkSigned(p);
   const { tx, signed, chain_id } = await cosign(p);
   await wouldFail(signed);
   if (path === '/cosign') {
      return { packed_trx: Serializer.encode({ object: tx }).hexString, signature: String(signed.signatures[0]),
               transaction_id: String(tx.id), chain_id };
   }
   const r = await api.v1.chain.push_transaction(signed);
   return { transaction_id: String(r.transaction_id), cpu_us: r.processed.receipt.cpu_usage_us,
            net_bytes: r.processed.receipt.net_usage_words * 8, block: r.processed.block_num };
}

// ---------- accounts for the wallet (ENROLL=1) ----------
const ENROLL = process.env.ENROLL === '1';
const DRY = process.env.ENROLL_DRY === '1';
const RAM_BYTES = Number(process.env.RAM_BYTES || 16384);
const STAKE_CPU = process.env.STAKE_CPU || '';
const STAKE_NET = process.env.STAKE_NET || '';
const GIFT = process.env.GIFT || '';
const PERMISSION = process.env.PERMISSION || 'pq';
/** A whole number of 0 or more from the environment; a typing error must not turn a limit off. */
const count = (name, fallback) => {
   const v = process.env[name] || String(fallback);
   if (!/^\d+$/.test(v)) throw new Error(`${name} must be a whole number, not "${v}"`);
   return Number(v);
};
const MAX_PER_DAY = count('ENROLL_MAX_PER_DAY', 10);
const INVITES = process.env.INVITES || '';
const MADE = process.env.MADE || '';
const OWNER = process.env.OWNER || '';
const ownerLevel = /^([a-z1-5.]{1,12})@([a-z1-5.]{1,12})$/.exec(OWNER);
if (OWNER && !ownerLevel) throw new Error(`OWNER: "${OWNER}" is not actor@permission`);
const LINKS = (process.env.LINKS ?? 'eosio.token::transfer').split(',').map((x) => x.trim()).filter(Boolean).map((x) => {
   const m = /^([a-z1-5.]{1,12})::([a-z1-5.]{1,12})$/.exec(x);
   if (!m) throw new Error(`LINKS: "${x}" is not code::action`);
   return { code: m[1], type: m[2] };
});
// public key bytes by pqauth scheme: ML-DSA-44, QRL ML-DSA-87, ML-DSA-65, Falcon-512, Falcon-1024
const KEY_SIZE = { 1: 1312, 2: 2592, 3: 1952, 4: 897, 5: 1793 };
const pub = String(key.toPublic());
const abis = { [CONTRACT]: abi };
const abiOf = async (c) => (abis[c] ??= (await api.v1.chain.get_abi(c)).abi);
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const log = (...a) => console.log(new Date().toISOString(), ...a);
if (ENROLL) {
   if (!Number.isInteger(RAM_BYTES) || RAM_BYTES < 8192) throw new Error('RAM_BYTES: at least 8192');
   for (const [k, v] of [['STAKE_CPU', STAKE_CPU], ['STAKE_NET', STAKE_NET]]) if (!(Asset.from(v).value > 0)) throw new Error(`${k} must be above zero`);
   if (GIFT) Asset.from(GIFT);
}

async function push(actions, authorization, seconds = 90) {
   const acts = await Promise.all(actions.map(async (a) => Action.from({ authorization, ...a }, await abiOf(a.account))));
   const info = await api.v1.chain.get_info();
   const tx = Transaction.from({ ...info.getTransactionHeader(seconds), actions: acts });
   const signed = SignedTransaction.from({ ...tx, signatures: [key.signDigest(tx.signingDigest(info.chain_id))] });
   if (DRY) return { transaction_id: String(tx.id), signed };
   const r = await api.v1.chain.push_transaction(signed);
   return { transaction_id: String(r.transaction_id) };
}

/** Waits until the node's head state shows what `seen` looks for: the transaction is in a block, not only accepted. */
async function inBlock(what, seen, tries = 40) {
   for (let i = 0; i < tries; i++) {
      if (await seen().catch(() => false)) return;
      await sleep(500);
   }
   throw new Error(`${what} did not get into a block in ${tries / 2} s`);
}

async function accountOfKey(pubkey) {
   const h = Checksum256.from(createHash('sha256').update(Buffer.from(pubkey, 'hex')).digest());
   const r = await api.v1.chain.get_table_rows({ code: CONTRACT, scope: CONTRACT, table: 'keys', index_position: 'secondary', key_type: 'sha256', lower_bound: h, upper_bound: h, limit: 1 });
   return r.rows[0] && String(r.rows[0].pubkey).toLowerCase() === pubkey ? String(r.rows[0].account) : undefined;
}
const keyRowOf = async (account) =>
   (await api.v1.chain.get_table_rows({ code: CONTRACT, scope: CONTRACT, table: 'keys', lower_bound: account, upper_bound: account, limit: 1 })).rows[0];
const exists = (account) => api.v1.chain.get_account(account).then(() => true, () => false);

/** What an account costs the relayer now: RAM at the market's price (with 2 % room), the stake, the gift. */
async function cost() {
   const m = (await api.v1.chain.get_table_rows({ code: 'eosio', scope: 'eosio', table: 'rammarket', limit: 1 })).rows[0];
   const ram = RAM_BYTES * Asset.from(m.quote.balance).value / Asset.from(m.base.balance).value * 1.02;
   return ram + Asset.from(STAKE_CPU).value + Asset.from(STAKE_NET).value + (GIFT ? Asset.from(GIFT).value : 0);
}

/** Stake given to accounts made earlier comes back three days after it was taken back: claim what is due. */
async function claimRefund() {
   const row = (await api.v1.chain.get_table_rows({ code: 'eosio', scope: RELAYER, table: 'refunds', limit: 1 })).rows[0];
   if (!row || Date.now() - Date.parse(`${row.request_time}Z`) < 3 * 86400e3 + 60e3) return;
   await push([{ account: 'eosio', name: 'refund', data: { owner: RELAYER } }], [{ actor: RELAYER, permission: 'active' }]);
   log('refund claimed');
}

// ---------- invite codes ----------
// The file holds only hashes of the codes: [{ hash, uses, note }]. It is read again for every request, so codes made
// while the relayer runs work at once. Accounts are made one at a time, so a code cannot be used twice at once.
const inviteHash = (code) => createHash('sha256').update(String(code).toLowerCase().replace(/[^a-z0-9]/g, '')).digest('hex');
/** Throws unless the code has a use left; takes nothing. */
function checkInvite(code) {
   if (typeof code !== 'string' || !code.trim()) throw new Error('an invite code is needed: ask the operator for one');
   const row = JSON.parse(readFileSync(INVITES, 'utf8')).find((x) => x.hash === inviteHash(code));
   if (!row || row.uses < 1) throw new Error('this invite code is not valid or was used already');
}
/** Takes one use off the code, or throws; returns a function that gives the use back. */
function takeInvite(code) {
   const change = (by) => {
      const list = JSON.parse(readFileSync(INVITES, 'utf8'));
      const row = list.find((x) => x.hash === hash);
      if (!row || row.uses + by < 0) return undefined;
      row.uses += by;
      writeFileSync(`${INVITES}.tmp`, JSON.stringify(list, null, 1), { mode: 0o600 });
      renameSync(`${INVITES}.tmp`, INVITES);
      return row;
   };
   checkInvite(code);
   const hash = inviteHash(code);
   const row = change(-1);
   return { note: row.note ?? '', giveBack: () => change(1) };
}

/** Times of the accounts made in the last 24 hours, for the daily limit; kept in MADE if set. */
const made = MADE && existsSync(MADE) ? JSON.parse(readFileSync(MADE, 'utf8')).filter((t) => Number.isFinite(t)) : [];
function countMade() {
   made.push(Date.now());
   if (!MADE) return;
   writeFileSync(`${MADE}.tmp`, JSON.stringify(made), { mode: 0o600 });
   renameSync(`${MADE}.tmp`, MADE);
}
let queue = Promise.resolve(); // one account at a time
const enroll = (p) => (queue = queue.catch(() => undefined).then(() => enrollOne(p)));

async function enrollOne({ scheme, pubkey, name, invite }) {
   if (!KEY_SIZE[scheme] || typeof pubkey !== 'string' || !/^[0-9a-f]+$/i.test(pubkey) || pubkey.length !== 2 * KEY_SIZE[scheme]) {
      throw new Error('scheme 1 to 5 and its public key in hex');
   }
   if (name !== undefined && (typeof name !== 'string' || !/^[a-z1-5]{12}$/.test(name))) throw new Error('an account name has 12 characters: a-z and 1-5');
   pubkey = pubkey.toLowerCase();
   if (INVITES) checkInvite(invite); // first: guessing codes costs the node nothing
   while (made.length && Date.now() - made[0] > 86400e3) made.shift();
   if (made.length >= MAX_PER_DAY) throw new Error(`this service makes ${MAX_PER_DAY} accounts a day at most: try again tomorrow${INVITES ? ' (your invite code stays valid)' : ''}`);
   const has = await accountOfKey(pubkey);
   if (has) throw new Error(`this key already has the account ${has}`);
   const chars = 'abcdefghijklmnopqrstuvwxyz12345';
   const account = name ?? 'pq' + Array.from({ length: 10 }, () => chars[randomInt(chars.length)]).join('');
   if (await exists(account)) throw new Error(`the name ${account} is taken`);
   for (const l of LINKS) await abiOf(l.code); // a contract that is not there: refused before anything is paid
   await claimRefund().catch((e) => log('refund not claimed:', e.message));
   const [need, me] = [await cost(), await api.v1.chain.get_account(RELAYER)];
   const liquid = me.core_liquid_balance?.value ?? 0;
   if (liquid < need) throw new Error(`the account service is out of funds (${RELAYER} has ${liquid}, an account needs ${need.toFixed(4)}): tell its operator`);

   // everything that can be checked is: the code is used only for an account that gets made
   const ticket = INVITES ? takeInvite(invite) : undefined;
   if (DRY) ticket?.giveBack();

   const relayer = [{ actor: RELAYER, permission: 'active' }];
   const as = (perm) => [{ actor: account, permission: perm }];
   const keyAuth = { threshold: 1, keys: [{ key: pub, weight: 1 }], accounts: [], waits: [] };
   const codeAuth = { threshold: 1, keys: [], accounts: [{ permission: { actor: CONTRACT, permission: 'eosio.code' }, weight: 1 }], waits: [] };
   const ownerAuth = ownerLevel ? { threshold: 1, keys: [], accounts: [{ permission: { actor: ownerLevel[1], permission: ownerLevel[2] }, weight: 1 }], waits: [] } : codeAuth;
   // 1. the account, at first with the relayer's key (authorizations are checked before a transaction runs)
   const create = [
      { account: 'eosio', name: 'newaccount', data: { creator: RELAYER, name: account, owner: keyAuth, active: keyAuth } },
      { account: 'eosio', name: 'buyrambytes', data: { payer: RELAYER, receiver: account, bytes: RAM_BYTES } },
      { account: 'eosio', name: 'delegatebw', data: { from: RELAYER, receiver: account, stake_net_quantity: STAKE_NET, stake_cpu_quantity: STAKE_CPU, transfer: false } },
   ];
   // 2. pq permission, links, key, then active to CONTRACT@eosio.code and owner there too, or to OWNER
   const setup = [
      { account: 'eosio', name: 'updateauth', authorization: as('active'), data: { account, permission: PERMISSION, parent: 'active', auth: codeAuth } },
      { account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: CONTRACT, type: 'regkey', requirement: PERMISSION } },
      ...LINKS.map((l) => ({ account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: l.code, type: l.type, requirement: PERMISSION } })),
      { account: CONTRACT, name: 'regkey', authorization: as('active'), data: { account, scheme, pubkey } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'active', parent: 'owner', auth: codeAuth } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'owner', parent: '', auth: ownerAuth } },
   ];
   if (DRY) {
      // the node runs step 1 without keeping it; step 2 is only built (its account does not exist)
      const { signed } = await push(create, relayer);
      const r = await api.v1.chain.compute_transaction(signed);
      if (r.processed?.except) throw new Error(`step 1 would fail: ${r.processed.except.message ?? JSON.stringify(r.processed.except).slice(0, 300)}`);
      await push(setup);
      return { dry: true, account, needs: need.toFixed(4), has: liquid, step1_cpu_us: r.processed?.receipt?.cpu_usage_us ?? null };
   }
   const t1 = await push(create, relayer, 30).catch(async (e) => {
      // The chain's own "no" means nothing was made. Without an answer the node may have taken the transaction all the
      // same: wait until it has expired, and give the code back only if the account is not there then.
      let there = e.error ? false : undefined;
      for (const end = Date.now() + 35e3; there !== true && there !== false && Date.now() < end + 10e3; await sleep(500)) {
         const now = await api.v1.chain.get_account(account).then(() => true, (x) => (x.error ? false : undefined));
         if (now === true || (now === false && Date.now() > end)) there = now;
      }
      if (there) return { transaction_id: '(no answer, but the account is there)' };
      if (there === false) ticket?.giveBack();
      log('enroll', account, 'NOT CREATED:', messageOf(e), there === undefined ? '(unknown: the node does not answer; the code stays used)' : '');
      throw e;
   });
   countMade();
   log('enroll', account, 'scheme', scheme, 'created', t1.transaction_id, ticket?.note ? `invite: ${ticket.note}` : '');
   const isSetUp = async () => String((await keyRowOf(account))?.account) === account;
   for (let attempt = 1; ; attempt++) {
      try {
         await inBlock('the new account', () => exists(account));
         const t2 = await push(setup, undefined, 30);
         await inBlock('the account setup', isSetUp);
         log('enroll', account, 'set up', t2.transaction_id);
         break;
      } catch (e) {
         if (await isSetUp().catch(() => false)) break; // an earlier attempt went through after all
         if (attempt < 3) {
            await sleep(1000);
            continue;
         }
         // paid for, not usable: its owner and active are still the relayer's key, so the operator can finish or reuse it
         ticket?.giveBack();
         log('enroll', account, 'SETUP FAILED:', messageOf(e));
         throw new Error(`the account ${account} could not be finished: try again with another name (${messageOf(e)})`);
      }
   }
   if (GIFT) {
      await push([{ account: 'eosio.token', name: 'transfer', data: { from: RELAYER, to: account, quantity: GIFT, memo: 'welcome' } }], relayer)
         .catch((e) => log('enroll', account, 'gift not sent:', messageOf(e)));
   }
   // the account never pays CPU or NET again: take the stake back (it returns to the relayer after three days)
   push([{ account: 'eosio', name: 'undelegatebw', data: { from: RELAYER, receiver: account, unstake_net_quantity: STAKE_NET, unstake_cpu_quantity: STAKE_CPU } }], relayer)
      .then((r) => log('enroll', account, 'stake taken back', r.transaction_id), (e) => log('enroll', account, 'stake not taken back:', messageOf(e)));
   return { account };
}

/** Every request of a web page carries an origin ("null" from a sandboxed frame); an extension's has its own scheme. */
const fromWebPage = (req) => req.headers.origin !== undefined && !/^(chrome|moz|safari-web)-extension:\/\//i.test(req.headers.origin);

// ---------- limits per caller ----------
const RATE_EXEC = count('RATE_EXEC', 0);
const RATE_ENROLL = count('RATE_ENROLL', 0);
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const calls = new Map(); // "<kind> <address>" -> times of the calls inside the window
function tooMany(kind, address, limit, windowMs) {
   if (!limit) return false;
   const now = Date.now();
   if (calls.size > 10000) for (const [k, t] of calls) if (now - t[t.length - 1] > 3600e3) calls.delete(k);
   const key = `${kind} ${address}`;
   const times = (calls.get(key) ?? []).filter((t) => now - t < windowMs);
   if (times.length >= limit) return true;
   calls.set(key, [...times, now]);
   return false;
}
const addressOf = (req) => (TRUST_PROXY && req.headers['x-real-ip']) || req.socket.remoteAddress;

// CORS: dApp pages post to /cosign from their own origin. Any origin may ask; the relayer only wraps payloads the
// account's key has signed, so the origin is not what protects it.
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type' };

http.createServer(async (req, res) => {
   const reply = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json', ...CORS }); res.end(JSON.stringify(obj)); };
   if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
   if (req.method === 'GET' && req.url === '/info') {
      return reply(200, { chain_id: chainId, relayer: RELAYER, contract: CONTRACT, accounts: ENROLL, invite: !!INVITES,
                          links: ENROLL ? LINKS.map((l) => `${l.code}::${l.type}`) : [], owner: OWNER || null });
   }
   const paths = ['/exec', '/cosign', ...(ENROLL ? ['/enroll'] : [])];
   if (req.method !== 'POST' || !paths.includes(req.url)) return reply(404, { error: `POST ${paths.join(', ')}` });
   // an account costs the relayer tokens: no web page may order one behind the user's back
   if (req.url === '/enroll' && fromWebPage(req)) return reply(403, { error: 'accounts are made for the wallet extension only, not for web pages' });
   const enrolling = req.url === '/enroll';
   if (enrolling ? tooMany('enroll', addressOf(req), RATE_ENROLL, 3600e3) : tooMany('exec', addressOf(req), RATE_EXEC, 60e3)) {
      return reply(429, { error: `too many requests: try again in ${enrolling ? 'an hour' : 'a minute'}` });
   }
   let body = '';
   for await (const c of req) { body += c; if (body.length > 65536) return reply(413, { error: 'too large' }); }
   try { reply(200, enrolling ? await enroll(JSON.parse(body)) : await handle(req.url, JSON.parse(body))); }
   catch (e) {   // the chain's own message (e.g. the contract's assertion) is in the API error details
      const error = messageOf(e).slice(0, 500);
      log(req.url, addressOf(req), 'refused:', error.slice(0, 160));
      reply(400, { error });
   }
}).listen(PORT, '127.0.0.1', () => console.log(`pqauth relayer on 127.0.0.1:${PORT}, pays as ${RELAYER}${ENROLL ? `; makes accounts (${RAM_BYTES} bytes RAM, ${MAX_PER_DAY} a day${INVITES ? ', with invite codes' : ''}${OWNER ? `, owner ${OWNER}` : ''}${DRY ? ', DRY' : ''})` : ''}; limits per address: ${RATE_EXEC || 'no'} requests a minute, ${RATE_ENROLL || 'no'} accounts an hour`));
