// Dev-chain faucet for post-quantum accounts (like the Alcor testnet faucet makes accounts for MetaMask / Phantom keys).
// POST /enroll {scheme: 1|2|3, pubkey: hex}  ->  {account}
// Creates pq + 8 random characters, then, signed with the dev key:
//   permission pq under active, held by pqauth@eosio.code; pq linked to pqecho::hello and pqauth::regkey;
//   pqauth::regkey with the given key; finally active and owner handed to pqauth@eosio.code.
// The result has no classical key at all: only ML-DSA signatures through pqauth can act for it.
// DEV ONLY: the dev key creates the account. Env: API, KEYFILE (dev key, also eosio's), PORT (28951)
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { randomInt } from 'node:crypto';


const { APIClient, PrivateKey, Action, Transaction, SignedTransaction } = createRequire(import.meta.url)('@wharfkit/antelope');

const API = process.env.API || 'http://127.0.0.1:28888';
const PORT = Number(process.env.PORT || 28951);
const key = PrivateKey.from(readFileSync(process.env.KEYFILE, 'utf8').match(/Private key: (\S+)/)[1]);
const pub = String(key.toPublic());
const api = new APIClient({ url: API });
const abis = {};
const abiOf = async (c) => (abis[c] ??= (await api.v1.chain.get_abi(c)).abi);

// eosio has no system contract on the dev chain: newaccount / updateauth / linkauth are native, with this ABI
const NATIVE = {
   version: 'eosio::abi/1.1',
   types: [],
   structs: [
      { name: 'key_weight', base: '', fields: [{ name: 'key', type: 'public_key' }, { name: 'weight', type: 'uint16' }] },
      { name: 'permission_level', base: '', fields: [{ name: 'actor', type: 'name' }, { name: 'permission', type: 'name' }] },
      { name: 'permission_level_weight', base: '', fields: [{ name: 'permission', type: 'permission_level' }, { name: 'weight', type: 'uint16' }] },
      { name: 'wait_weight', base: '', fields: [{ name: 'wait_sec', type: 'uint32' }, { name: 'weight', type: 'uint16' }] },
      { name: 'authority', base: '', fields: [{ name: 'threshold', type: 'uint32' }, { name: 'keys', type: 'key_weight[]' },
         { name: 'accounts', type: 'permission_level_weight[]' }, { name: 'waits', type: 'wait_weight[]' }] },
      { name: 'newaccount', base: '', fields: [{ name: 'creator', type: 'name' }, { name: 'name', type: 'name' },
         { name: 'owner', type: 'authority' }, { name: 'active', type: 'authority' }] },
      { name: 'updateauth', base: '', fields: [{ name: 'account', type: 'name' }, { name: 'permission', type: 'name' },
         { name: 'parent', type: 'name' }, { name: 'auth', type: 'authority' }] },
      { name: 'linkauth', base: '', fields: [{ name: 'account', type: 'name' }, { name: 'code', type: 'name' },
         { name: 'type', type: 'name' }, { name: 'requirement', type: 'name' }] },
   ],
   actions: [{ name: 'newaccount', type: 'newaccount', ricardian_contract: '' }, { name: 'updateauth', type: 'updateauth', ricardian_contract: '' },
             { name: 'linkauth', type: 'linkauth', ricardian_contract: '' }],
   tables: [],
};

async function push(actions) {
   const acts = await Promise.all(actions.map(async (a) => Action.from(a, a.account === 'eosio' ? NATIVE : await abiOf(a.account))));
   const info = await api.v1.chain.get_info();
   const tx = Transaction.from({ ...info.getTransactionHeader(60), actions: acts });
   return api.v1.chain.push_transaction(SignedTransaction.from({ ...tx, signatures: [key.signDigest(tx.signingDigest(info.chain_id))] }));
}

const keyAuth = { threshold: 1, keys: [{ key: pub, weight: 1 }], accounts: [], waits: [] };
const codeAuth = { threshold: 1, keys: [], accounts: [{ permission: { actor: 'pqauth', permission: 'eosio.code' }, weight: 1 }], waits: [] };

async function enroll({ scheme, pubkey }) {
   if (![1, 2, 3].includes(scheme) || typeof pubkey !== 'string' || !/^[0-9a-f]+$/i.test(pubkey)) throw new Error('scheme 1, 2 or 3 and a hex public key');
   const chars = 'abcdefghijklmnopqrstuvwxyz12345';
   const account = 'pq' + Array.from({ length: 8 }, () => chars[randomInt(chars.length)]).join('');
   const as = (perm) => [{ actor: account, permission: perm }];
   // 1. the account, at first with the dev key (authorizations are checked before a transaction runs)
   await push([{ account: 'eosio', name: 'newaccount', authorization: [{ actor: 'eosio', permission: 'active' }],
                 data: { creator: 'eosio', name: account, owner: keyAuth, active: keyAuth } }]);
   // 2. pq permission, links, key, then hand active and owner to pqauth@eosio.code
   await push([
      { account: 'eosio', name: 'updateauth', authorization: as('active'), data: { account, permission: 'pq', parent: 'active', auth: codeAuth } },
      { account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: 'pqecho', type: 'hello', requirement: 'pq' } },
      { account: 'eosio', name: 'linkauth', authorization: as('active'), data: { account, code: 'pqauth', type: 'regkey', requirement: 'pq' } },
      { account: 'pqauth', name: 'regkey', authorization: as('active'), data: { account, scheme, pubkey } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'active', parent: 'owner', auth: codeAuth } },
      { account: 'eosio', name: 'updateauth', authorization: as('owner'), data: { account, permission: 'owner', parent: '', auth: codeAuth } },
   ]);
   return { account };
}

http.createServer(async (req, res) => {
   const reply = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
   if (req.method !== 'POST' || req.url !== '/enroll') return reply(404, { error: 'POST /enroll' });
   let body = '';
   for await (const c of req) { body += c; if (body.length > 16384) return reply(413, { error: 'too large' }); }
   try { reply(200, await enroll(JSON.parse(body))); }
   catch (e) { reply(400, { error: String(e.error?.details?.map((d) => d.message).join('; ') || e.message || e).slice(0, 500) }); }
}).listen(PORT, '127.0.0.1', () => console.log(`dev faucet on 127.0.0.1:${PORT}`));
