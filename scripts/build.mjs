// Build the extension (dist/extension, load it unpacked), the example page and the Node tests.
import { build } from 'esbuild'
import { cpSync } from 'node:fs'

import { buildExtension } from './extension.mjs'

const r = (p) => new URL(`../${p}`, import.meta.url).pathname
const browser = { bundle: true, platform: 'browser', logLevel: 'warning', legalComments: 'none' }
await buildExtension(r('dist/extension'))
await build({ ...browser, entryPoints: [r('example/main.ts')], outfile: r('example/dist/main.js'), format: 'esm', target: 'es2022', sourcemap: true })
await build({ ...browser, entryPoints: [r('example/transfer.ts')], outfile: r('example/dist/transfer.js'), format: 'esm', target: 'es2022', sourcemap: true })
await build({
  entryPoints: { 'core-test': r('test/core-test.ts'), 'chain-test': r('test/chain-test.ts'), 'relayer-test': r('test/relayer-test.ts') },
  outdir: r('test/dist'),
  outExtension: { '.js': '.mjs' },
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
  logLevel: 'warning',
})
// The relayer as one file for a server: no node_modules there, Node 18 or later
await build({
  entryPoints: [r('tools/relayer.mjs')],
  outfile: r('dist/tools/relayer.mjs'),
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  banner: {
    js: "import { createRequire } from 'node:module'; import { webcrypto } from 'node:crypto'; const require = createRequire(import.meta.url); globalThis.crypto ??= webcrypto;",
  },
  logLevel: 'warning',
})
cpSync(r('tools/invites.mjs'), r('dist/tools/invites.mjs'))
console.log('built dist/tools/relayer.mjs, dist/extension, example/dist/main.js, example/dist/transfer.js, test/dist/core-test.mjs, test/dist/chain-test.mjs')
