// The WharfKit plugin for the extension as one file, to copy into a web app that has no build step for TypeScript
// packages (Create React App): node scripts/plugin.mjs [target file ...]. Result: dist/plugin/walletPluginPq.js.
// It imports only @wharfkit/session, which the app has anyway; the post-quantum checks are inside.
import { build } from 'esbuild'
import { copyFileSync, readFileSync } from 'node:fs'

const r = (p) => new URL(`../${p}`, import.meta.url).pathname
const version = JSON.parse(readFileSync(r('package.json'))).version
const out = r('dist/plugin/walletPluginPq.js')
await build({
  entryPoints: [r('src/plugin/extension.ts')],
  outfile: out,
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2020',
  legalComments: 'none',
  logLevel: 'warning',
  // one copy of the Antelope types: the session package exports them all
  alias: { '@wharfkit/antelope': '@wharfkit/session' },
  external: ['@wharfkit/session'],
  banner: {
    js: `/* eslint-disable */\n// Generated: WharfKit plugin of the Antelope PQ Wallet ${version}. Do not edit here.\n// Source: https://github.com/boni1000/antelope-pq-wallet (npm run plugin). MIT License.`,
  },
})
for (const target of process.argv.slice(2)) copyFileSync(out, target)
console.log(`dist/plugin/walletPluginPq.js ${version}, ${Math.round(readFileSync(out).length / 1024)} KB`, ...process.argv.slice(2))
