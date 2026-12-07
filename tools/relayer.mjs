// pqauth relayer: takes {account, nonce, expiration, actions, sig, hybrid_sig?} from a post-quantum wallet, wraps it in
// pqauth::exec, signs that transaction with its own K1 key and pushes it. It pays CPU and NET; it cannot change what
// the user signed (the contract checks the ML-DSA signature over chain, contract, account, nonce, expiry, actions).
// Env: API (http://127.0.0.1:28888), RELAYER (pqrelay), CONTRACT (pqauth), KEYFILE (cleos key file), PORT (28950)
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';


const { APIClient, PrivateKey, Action, Transaction, SignedTransaction, Serializer } =createRequire(import.meta.url)('@wharfkit/antelope');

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

// CORS: dApp pages post to /cosign from their own origin. Any origin may ask; the relayer only wraps payloads the
// account's key has signed, so the origin is not what protects it.
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type' };

http.createServer(async (req, res) => {
   const reply = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json', ...CORS }); res.end(JSON.stringify(obj)); };
   if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
   if (req.method !== 'POST' || !['/exec', '/cosign'].includes(req.url)) return reply(404, { error: 'POST /exec or /cosign' });
   let body = '';
   for await (const c of req) { body += c; if (body.length > 65536) return reply(413, { error: 'too large' }); }
   try { reply(200, await handle(req.url, JSON.parse(body))); }
   catch (e) {   // the chain's own message (e.g. the contract's assertion) is in the API error details
      const details = e.error?.details?.map((d) => d.message).join('; ');
      reply(400, { error: String(details || e.message || e).slice(0, 500) });
   }
}).listen(PORT, '127.0.0.1', () => console.log(`pqauth relayer on 127.0.0.1:${PORT}, pays as ${RELAYER}`));
