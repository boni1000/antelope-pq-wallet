// Builds the extension into a folder. `releaseNetworks`: ids of the public networks for a release build; without it, the
// ordinary build with the networks on this machine.
import { build } from 'esbuild'
import { cpSync, mkdirSync, rmSync } from 'node:fs'

const r = (p) => new URL(`../${p}`, import.meta.url).pathname

export async function buildExtension(out, { releaseNetworks } = {}) {
  rmSync(out, { recursive: true, force: true })
  mkdirSync(out, { recursive: true })
  cpSync(r('static'), out, { recursive: true })
  await build({
    entryPoints: {
      background: r('src/extension/background.ts'),
      content: r('src/extension/content.ts'),
      inpage: r('src/extension/inpage.ts'),
      popup: r('src/extension/popup.ts'),
      approve: r('src/extension/approve.ts'),
      bio: r('src/extension/bio.ts'),
    },
    outdir: out,
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: ['chrome110', 'safari16.4', 'firefox115'],
    logLevel: 'warning',
    legalComments: 'none',
    // minifySyntax drops the branch with this machine's networks, so a release holds none of them
    ...(releaseNetworks ? { minifySyntax: true, define: { __RELEASE__: 'true', __RELEASE_NETWORKS__: JSON.stringify(releaseNetworks) } } : {}),
  })
}
