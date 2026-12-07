// Serves the example page and puts the dev services on its origin (one port for the page, the wallet and tests):
//   /v1/*      -> nodeos   (CHAIN,  default http://127.0.0.1:28888)
//   /relay/*   -> relayer  (RELAY,  default http://127.0.0.1:28950)
//   /faucet/*  -> faucet   (FAUCET, default http://127.0.0.1:28951)
//   /scpdx/v1/* -> SCPDx chain API (SCPDX, default https://scpdx.blockchain2.uni-plovdiv.net), for transfer.html:
//                  that endpoint sends Access-Control-Allow-Origin twice, which browsers refuse, so pages go through here
// Listens on 127.0.0.1:28952 (PORT). With the dev chain on another machine, forward its ports first, e.g.
//   ssh -N -L 28888:127.0.0.1:28888 -L 28950:127.0.0.1:28950 -L 28951:127.0.0.1:28951 devhost
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const ROOT = new URL('./', import.meta.url).pathname;
const PORT = Number(process.env.PORT || 28952);
const ROUTES = [
   ['/v1/', (process.env.CHAIN || 'http://127.0.0.1:28888') + '/v1/'],
   ['/relay/', (process.env.RELAY || 'http://127.0.0.1:28950') + '/'],
   ['/faucet/', (process.env.FAUCET || 'http://127.0.0.1:28951') + '/'],
   ['/scpdx/v1/', (process.env.SCPDX || 'https://scpdx.blockchain2.uni-plovdiv.net') + '/v1/'],
];
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.map': 'application/json', '.css': 'text/css' };

http.createServer(async (req, res) => {
   try {
      const url = new URL(req.url, 'http://x');
      const route = ROUTES.find(([prefix]) => url.pathname.startsWith(prefix));
      if (route) {
         const chunks = [];
         for await (const c of req) { chunks.push(c); if (chunks.reduce((n, b) => n + b.length, 0) > 1 << 20) throw new Error('too large'); }
         const r = await fetch(route[1] + url.pathname.slice(route[0].length) + url.search, {
            method: req.method, headers: { 'content-type': 'application/json' },
            body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks),
         });
         res.writeHead(r.status, { 'content-type': r.headers.get('content-type') || 'application/json', 'access-control-allow-origin': '*' });
         return res.end(Buffer.from(await r.arrayBuffer()));
      }
      const path = normalize(join(ROOT, url.pathname === '/' ? 'index.html' : url.pathname));
      if (!path.startsWith(ROOT) || path.endsWith('.mjs')) { res.writeHead(404); return res.end(); }
      const body = await readFile(path);
      res.writeHead(200, { 'content-type': TYPES[extname(path)] || 'application/octet-stream' });
      res.end(body);
   } catch (e) {
      res.writeHead(e.code === 'ENOENT' ? 404 : 502, { 'content-type': 'text/plain' });
      res.end(String(e.message || e));
   }
}).listen(PORT, '127.0.0.1', () => console.log(`example on http://127.0.0.1:${PORT}`));
