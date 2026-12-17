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
// actions. Its permissions cannot be changed afterwards (nothing can be linked to eosio::updateauth), so choose LINKS
// with care. Web pages cannot call /enroll: it answers only requests without a web origin (the wallet extension, curl).
// Env: ENROLL (off), RAM_BYTES (16384), STAKE_CPU and STAKE_NET (e.g. "0.5000 HORN", "0.1000 HORN"; required),
//      GIFT (e.g. "0.1000 HORN"; none), LINKS ("eosio.token::transfer"; comma separated code::action),
//      PERMISSION (pq), ENROLL_MAX_PER_DAY (10), ENROLL_DRY (1: check and build everything, send nothing)
import http from 'node:http';
import { createHash, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';


const { APIClient, PrivateKey, Action, Transaction, SignedTransaction, Serializer, Checksum256, Asset } =createRequire(import.meta.url)('@wharfkit/antelope');

const API = process.env.API || 'http://127.0.0.1:28888';
const RELAYER = process.env.RELAYER || 'pqrelay';
const CONTRACT = process.env.CONTRACT || 'pqauth';
const PORT = Number(process.env.PORT || 28950);
const key = PrivateKey.from(readFileSync(process.env.KEYFILE, 'utf8').match(/Private key: (\S+)/)[1]);

const api = new APIClient({ url: API });
const { abi } = await api.v1.chain.get_abi(CONTRACT);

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

// POST /exec: sign and push. POST /cosign: sign only and hand the transaction back, for a WharfKit session to
// broadcast (the wallet plugin returns it to Session Kit as the transaction to send).
async function handle(path, p) {
   const { tx, signed, chain_id } = await cosign(p);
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
const MAX_PER_DAY = Number(process.env.ENROLL_MAX_PER_DAY || 10);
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

async function push(actions, authorization) {
   const acts = await Promise.all(actions.map(async (a) => Action.from({ authorization, ...a }, await abiOf(a.account))));
   const info = await api.v1.chain.get_info();
   const tx = Transaction.from({ ...info.getTransactionHeader(90), actions: acts });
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

const made = []; // times of the accounts made, for the daily limit (since this process started)
let queue = Promise.resolve(); // one account at a time
const enroll = (p) => (queue = queue.catch(() => undefined).then(() => enrollOne(p)));

async function enrollOne({ scheme, pubkey, name }) {
   if (!KEY_SIZE[scheme] || typeof pubkey !== 'string' || !/^[0-9a-f]+$/i.test(pubkey) || pubkey.length !== 2 * KEY_SIZE[scheme]) {
      throw new Error('scheme 1 to 5 and its public key in hex');
   }
   if (name !== undefined && (typeof name !== 'string' || !/^[a-z1-5]{12}$/.test(name))) throw new Error('an account name has 12 characters: a-z and 1-5');
   pubkey = pubkey.toLowerCase();
   while (made.length && Date.now() - made[0] > 86400e3) made.shift();
   if (made.length >= MAX_PER_DAY) throw new Error(`this service makes ${MAX_PER_DAY} accounts a day at most: try again tomorrow`);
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

   const relayer = [{ actor: RELAYER, permission: 'active' }];
   const as = (perm) => [{ actor: account, permission: perm }];
   const keyAuth = { threshold: 1, keys: [{ key: pub, weight: 1 }], accounts: [], waits: [] };
   const codeAuth = { threshold: 1, keys: [], accounts: [{ permission: { actor: CONTRACT, permission: 'eosio.code' }, weight: 1 }], waits: [] };
   // 1. the account, at first with the relayer's key (authorizations are checked before a transaction runs)
   const create = [
      { account: 'eosio', name: 'newaccount', data: { creator: RELAYER, name: account, owner: keyAuth, active: keyAuth } },
      { account: 'eosio', name: 'buyrambytes', data: { payer: RELAYER, receiver: account, bytes: RAM_BYTES } },
      { account: 'eosio', name: 'delegatebw', data: { from: RELAYER, receiver: account, stake_net_quantity: STAKE_NET, stake_cpu_quantity: STAKE_CPU, transfer: false } },
   ];
   // 2. pq permission, links, key, then active and owner to CONTRACT@eosio.code
   const setup = [
      { account: 'eosio', name: 'updateauth', authorization: as('active'), data: { account, permission: PERMISSION, parent: 'active', auth: codeAuth } },
      { account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: CONTRACT, type: 'regkey', requirement: PERMISSION } },
      ...LINKS.map((l) => ({ account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: l.code, type: l.type, requirement: PERMISSION } })),
      { account: CONTRACT, name: 'regkey', authorization: as('active'), data: { account, scheme, pubkey } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'active', parent: 'owner', auth: codeAuth } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'owner', parent: '', auth: codeAuth } },
   ];
   if (DRY) {
      // the node runs step 1 without keeping it; step 2 is only built (its account does not exist)
      const { signed } = await push(create, relayer);
      const r = await api.v1.chain.compute_transaction(signed);
      if (r.processed?.except) throw new Error(`step 1 would fail: ${r.processed.except.message ?? JSON.stringify(r.processed.except).slice(0, 300)}`);
      await push(setup);
      return { dry: true, account, needs: need.toFixed(4), has: liquid, step1_cpu_us: r.processed?.receipt?.cpu_usage_us ?? null };
   }
   const t1 = await push(create, relayer);
   made.push(Date.now());
   log('enroll', account, 'scheme', scheme, 'created', t1.transaction_id);
   try {
      await inBlock('the new account', () => exists(account));
      const t2 = await push(setup);
      await inBlock('the account setup', async () => String((await keyRowOf(account))?.account) === account);
      log('enroll', account, 'set up', t2.transaction_id);
   } catch (e) {
      // paid for, not usable: its owner and active are still the relayer's key, so the operator can finish or reuse it
      log('enroll', account, 'SETUP FAILED:', e.error?.details?.map((d) => d.message).join('; ') || e.message);
      throw e;
   }
   if (GIFT) {
      await push([{ account: 'eosio.token', name: 'transfer', data: { from: RELAYER, to: account, quantity: GIFT, memo: 'welcome' } }], relayer)
         .catch((e) => log('enroll', account, 'gift not sent:', e.error?.details?.map((d) => d.message).join('; ') || e.message));
   }
   // the account never pays CPU or NET again: take the stake back (it returns to the relayer after three days)
   push([{ account: 'eosio', name: 'undelegatebw', data: { from: RELAYER, receiver: account, unstake_net_quantity: STAKE_NET, unstake_cpu_quantity: STAKE_CPU } }], relayer)
      .then((r) => log('enroll', account, 'stake taken back', r.transaction_id), (e) => log('enroll', account, 'stake not taken back:', e.error?.details?.map((d) => d.message).join('; ') || e.message));
   return { account };
}

/** A request from a web page carries the page's origin; the wallet extension's has its own scheme, curl has none. */
const fromWebPage = (req) => /^https?:/i.test(req.headers.origin ?? '');

// CORS: dApp pages post to /cosign from their own origin. Any origin may ask; the relayer only wraps payloads the
// account's key has signed, so the origin is not what protects it.
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type' };

http.createServer(async (req, res) => {
   const reply = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json', ...CORS }); res.end(JSON.stringify(obj)); };
   if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
   const paths = ['/exec', '/cosign', ...(ENROLL ? ['/enroll'] : [])];
   if (req.method !== 'POST' || !paths.includes(req.url)) return reply(404, { error: `POST ${paths.join(', ')}` });
   // an account costs the relayer tokens: no web page may order one behind the user's back
   if (req.url === '/enroll' && fromWebPage(req)) return reply(403, { error: 'accounts are made for the wallet extension only, not for web pages' });
   let body = '';
   for await (const c of req) { body += c; if (body.length > 65536) return reply(413, { error: 'too large' }); }
   try { reply(200, req.url === '/enroll' ? await enroll(JSON.parse(body)) : await handle(req.url, JSON.parse(body))); }
   catch (e) {   // the chain's own message (e.g. the contract's assertion) is in the API error details
      const details = e.error?.details?.map((d) => d.message).join('; ');
      reply(400, { error: String(details || e.message || e).slice(0, 500) });
   }
}).listen(PORT, '127.0.0.1', () => console.log(`pqauth relayer on 127.0.0.1:${PORT}, pays as ${RELAYER}${ENROLL ? `; makes accounts (${RAM_BYTES} bytes RAM, ${MAX_PER_DAY} a day${DRY ? ', DRY' : ''})` : ''}`));
