// Zips of the extension for users outside this machine (Chrome, Edge, Brave): node scripts/release.mjs [network ...]
// One zip per network, all of them by default, over public HTTPS and only for the sites listed here: the browser then
// does not warn about access to all websites. Result: dist/antelope-pq-wallet-<network>-<version>.zip and its sha256.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs'

import { buildExtension } from './extension.mjs'

const r = (p) => new URL(`../${p}`, import.meta.url).pathname

// `key`: Chrome makes an unpacked extension's id from it, not from the folder, so a user can move the folder or unpack a
// new version elsewhere without losing the wallet. Each network has its own, so both can be installed side by side. The
// private halves were never kept: nothing is signed with them. The Chrome Web Store gives its own key: take the line
// `m.key = …` out for an upload there.
const RELEASES = {
  scpdx: {
    name: 'SCPDx',
    token: 'SYS',
    hosts: ['https://scpdx.blockchain2.uni-plovdiv.net/*'],
    // the last one: SCPDx apps served by address over plain HTTP (a match pattern has no port, so all ports)
    sites: ['https://*.scpdx.net/*', 'https://*.uni-plovdiv.net/*', 'http://195.230.127.227/*'],
    key: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyIbUrnpn/IftC698fp9nli/QzS97uSQQdBkMVHe0efLvui1gUhTgs1heItV7Egk3nOSUSp+LZAX7CtHY9UJ5KSWRr54FIf9XTCg90JSr59m4LBzzIsItz11FZBeSAPvX9fJX0UP+cpwxVWpfULzfqxZ6syWatTUZVuCJsQw83hDeUYX9DDf1Ep3359m/ZgZuHCqkLiXa12oQN8qvbeOoNawoitYON4TyvJyMJWJNcxjhujFiqFDnxl9ilN3X37BMB0CmSGLNLnsMJ3O15h/lM6wSxIj6o6CiPjPhut7hDfbNNlRteTnJfPZULBjEiVieRhlrDg7Qc74/AM1Wgn2faQIDAQAB',
  },
  'alcor-testnet': {
    name: 'Alcor testnet',
    token: 'HORN',
    hosts: ['https://api.acc.alcor.exchange/*', 'https://scpdx.blockchain2.uni-plovdiv.net/*'],
    sites: ['https://*.alcor.exchange/*'],
    key: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAszekyrPQMMEpY39LnUOUfL0uyZypAXbdnrbLndK1Czh17VPMara9ZZS0imGVpwrEkmHM///hLl9GXykIAqr5CNTsfCTE8UkxW2pFrgKU9rHQvAIMPqz8f2y+IYrmKA8Q1s7ty2cu0LYT1y35j5oPq9/hyNqh8TuHSxLCNxUcOtoKbFu1DYXU+CYmb8aNAIr5WO3+ITcCb1lfIRfAzpB8Ke5+71NbVFHe8CIVpo5F/PjhKZfbN7OBwWyXmxYAGwV8uwnIA587djUdur+DIWonmBXH10djPzyeUBTn+qLpWT67h5ezHcpwIYzS4J209zyRH8do7lf0LYr6tNbSE5dlCQIDAQAB',
  },
}

const version = JSON.parse(readFileSync(r('package.json'))).version
const wanted = process.argv.slice(2)
for (const id of wanted.length ? wanted : Object.keys(RELEASES)) {
  const x = RELEASES[id]
  if (!x) throw new Error(`no release is set up for ${id}`)
  const name = `antelope-pq-wallet-${id}-${version}`
  const out = r(`dist/${name}`)
  await buildExtension(out, { releaseNetworks: [id] })
  const m = JSON.parse(readFileSync(`${out}/manifest.json`))
  m.key = x.key
  m.version = version
  m.name = m.action.default_title = `Antelope PQ Wallet (${x.name})`
  m.description = `Post-quantum keys for ${x.name} accounts. For testing: not reviewed, do not use it for anything of value.`
  m.host_permissions = x.hosts
  m.content_scripts[0].matches = m.web_accessible_resources[0].matches = x.sites
  writeFileSync(`${out}/manifest.json`, JSON.stringify(m, null, 2) + '\n')
  writeFileSync(`${out}/INSTALL.txt`, readFileSync(r('docs/INSTALL-chrome.md'), 'utf8').replaceAll('{{NETWORK}}', x.name).replaceAll('{{TOKEN}}', x.token))
  cpSync(r('LICENSE'), `${out}/LICENSE.txt`)
  rmSync(`${out}.zip`, { force: true })
  execFileSync('zip', ['-qrX', `${name}.zip`, name], { cwd: r('dist') })
  const sum = createHash('sha256').update(readFileSync(`${out}.zip`)).digest('hex')
  writeFileSync(`${out}.zip.sha256`, `${sum}  ${name}.zip\n`)
  console.log(`dist/${name}.zip  sha256 ${sum}`)
}
