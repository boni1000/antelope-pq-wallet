// Build the extension (dist/extension, load it unpacked), the example page and the Node tests.
import { build } from 'esbuild'
import { cpSync, mkdirSync, rmSync } from 'node:fs'

const r = (p) => new URL(`../${p}`, import.meta.url).pathname
const out = r('dist/extension')
rmSync(out, { recursive: true, force: true })
mkdirSync(out, { recursive: true })
cpSync(r('static'), out, { recursive: true })

const browser = { bundle: true, platform: 'browser', logLevel: 'warning', legalComments: 'none' }
await build({
  ...browser,
  entryPoints: {
    background: r('src/extension/background.ts'),
    content: r('src/extension/content.ts'),
    inpage: r('src/extension/inpage.ts'),
    popup: r('src/extension/popup.ts'),
    approve: r('src/extension/approve.ts'),
    bio: r('src/extension/bio.ts'),
  },
  outdir: out,
  format: 'iife',
  target: ['chrome110', 'safari16.4', 'firefox115'],
})
await build({ ...browser, entryPoints: [r('example/main.ts')], outfile: r('example/dist/main.js'), format: 'esm', target: 'es2022', sourcemap: true })
await build({ ...browser, entryPoints: [r('example/transfer.ts')], outfile: r('example/dist/transfer.js'), format: 'esm', target: 'es2022', sourcemap: true })
await build({
  entryPoints: { 'core-test': r('test/core-test.ts'), 'chain-test': r('test/chain-test.ts') },
  outdir: r('test/dist'),
  outExtension: { '.js': '.mjs' },
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
  logLevel: 'warning',
})
console.log('built dist/extension, example/dist/main.js, example/dist/transfer.js, test/dist/core-test.mjs, test/dist/chain-test.mjs')
