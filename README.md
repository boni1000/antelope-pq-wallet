# Antelope PQ Wallet

A browser extension wallet with **post-quantum keys (ML-DSA-65, FIPS 204)** for Antelope chains.

> **Status: testnet only, not reviewed.** Do not use it for anything of value. The extension, the `pqauth` contract and the relayer have had no independent security review. See [SECURITY.md](SECURITY.md).

## Why

Every Antelope key type today (K1, R1, WebAuthn, ed25519) is broken by a large quantum computer running Shor's algorithm. Chains can add a post-quantum key type later, but accounts and wallets can start now. This project uses the `pqauth` contract to give an ordinary account a post-quantum key **without any chain change**:

- The account registers an ML-DSA public key in `pqauth`. It also gives a permission named `pq` to `pqauth@eosio.code`, linked only to the actions it allows.
- The wallet signs the actions with ML-DSA. A relayer wraps them in `pqauth::exec` and pays the CPU and NET.
- `pqauth` checks the signature, the nonce and the expiry, then runs the actions as `account@pq`.

When a chain adds ML-DSA as a native key type, the same keys can sign transactions directly; the wallet is built to switch.

## What is in the repository

| Folder | What |
|---|---|
| `src/core` | Recovery phrase → keys, the password-encrypted vault, the text `pqauth` checks |
| `src/extension` | The extension: background worker (holds the unlocked key), page provider (EIP-6963), popup, approval window, Touch ID window and passkey code (`bio.ts`, `webauthn.ts`) |
| `src/plugin` | WharfKit Session Kit wallet plugins: this extension, a key kept in the page, the QRL Web3 Wallet |
| `contracts/pqauth` | The `pqauth` contract (ML-DSA-44, ML-DSA-65, ML-DSA-87, Falcon-512 and Falcon-1024 verification in WebAssembly; HSS / LMS hash-based keys through the chain's SHA-256) and `pqecho`, a test target |
| `tools` | Relayer and dev-chain faucet |
| `example` | A dApp page with WharfKit, and a small server that puts chain API, relayer and faucet on one origin |
| `test` | Core test (Node) and end-to-end test (Playwright, extension loaded in Chromium) |

## How the wallet works

- **Keys.** A 24-word BIP-39 recovery phrase is turned into account keys: account *i* gets an ML-DSA-65 key from the 32-byte seed HKDF-SHA256(BIP-39 seed, "antelope-pq-wallet", "ml-dsa-65/*i*"). The phrase alone restores every account made from it (not imported ones, see below).
- **Several accounts.** One wallet holds many accounts, as MetaMask does. The popup's account button opens the list:
  - **Add account** takes the next key of the phrase (the lowest account number not in the list) and selects it. It needs no password.
  - Each account has a name, which you can change under **Details**, and its own key type and K1 hybrid setting.
  - **Remove this account** only takes it off the list. Its keys are still in the phrase, and **Add account** brings it back.
  - An account of the wallet is a key. Its *chain account* is the account that registered that key in `pqauth`, found on each network by the key's hash; it can have another name on another network, or none yet.
  - The account list follows the network: it shows the accounts that have a chain account on the network you selected, and the others in a group below ("Not on SCPDx yet"), where you can pick one to create it there. A network that does not answer hides none.
  - Switching to a network where the account shown has no chain account, while another one has, shows that other one (the one last used there, or the first). Sites connected to both are told that the selected account changed.
  - Restoring a phrase looks for its accounts: account 0, then each next number while its key has a chain account on a network the wallet reaches. Names are kept only in the wallet, so restored accounts are called "Account 1", "Account 2".
  - **Look for accounts** in the account list runs that search again: for accounts made in another browser, and after a restore during which a network did not answer (the wallet says so when that happens).
  - The list (numbers, names, key types, the selected one) is inside the encrypted vault. While the wallet is unlocked it keeps the vault's AES key in memory next to the seed, so that it can seal the vault again when the list changes.
- **Importing an account.** Account list → **Import a private key** adds an account you already have. It gets a key of its own in the encrypted vault; **the 24 words do not restore it**, so keep its key or make a backup. Version 0.2.1 and older drop imported accounts from the vault, so do not go back to one.
  - *Ordinary keys* sign the transaction themselves; the account pays its own CPU and NET, and `pqauth` and the relayer have no part in it. K1 (`5…` or `PVT_K1_…`) and R1 work on every Antelope chain; EM (an Ethereum key, as MetaMask exports it) and ED (ed25519, as Phantom exports it) only on chains that have those key types, as the Alcor testnet does.
  - *Post-quantum keys* (ML-DSA-44, ML-DSA-65, Falcon-512, Falcon-1024) act through `pqauth` like the wallet's own. For an account with the K1 hybrid, paste both lines that Export shows. An imported account keeps its key type. Stateful HSS / LMS keys and the QRL wallet's ML-DSA-87 keys cannot be imported.
  - Bare hex works too: a whole post-quantum secret key is recognised by its length; for a 32- or 48-byte seed, choose the key type.
  - The wallet finds the account of an ordinary key with the node's `get_accounts_by_authorizers`, and asks you to choose if the key is in several. If the key stands in several permissions of an account, the wallet uses `active`; another one, such as `owner`, can be chosen under the balance. It then stays with that account and never changes it by itself: anyone can create an account with your public key in it and keep the owner permission. A node without it (antelope-rust has none today) makes the wallet ask for the account name, which it checks against the account's permissions.
- **Exporting.** **Details → Export the private key** shows one account's key after the wallet password. Antelope has no text form for post-quantum private keys, so the wallet writes `pqkey:<type>:<hex>:<check>`: the hex is the key's seed (as in FIPS 204 for ML-DSA, 48 bytes for Falcon), the check is the first 4 bytes of SHA-256 of everything before it. The second line is the account's K1 key, needed while the hybrid is on.
- **Backup.** **Settings → Backup of the whole wallet** gives the sealed vault as a file or text: every account with its name, imported ones too, still encrypted with the wallet password. **Restore from a backup** reads it in a browser that has no wallet yet.
- **Creating a chain account.** An account without a chain account shows **Create the account**, with a name of your choice (12 characters, a–z and 1–5) or a random one. The network's account service makes it and pays for it: the faucet on the dev chain, the relayer on the Alcor testnet and SCPDx (see Networks). The new account has no classical key: its owner, active and `pq` permissions are all held by `pqauth@eosio.code`, so only the wallet's post-quantum key can act for it, and only for the actions the service linked. Its permissions cannot be changed later.
- **Send and Receive.** **Send** makes an `eosio.token::transfer` from the selected account: recipient, token, amount and memo, then a review step. The wallet signs it with the account's key (and K1 while the hybrid is on) and hands it to the network's relayer; the account's `pq` permission must be linked to `eosio.token::transfer`. What the wallet sent is listed under **Sent from here** (kept in this browser only). **Receive** shows the chain account's name to copy.
- **Sites.** A site is connected to accounts, not to the whole wallet:
  - `pq_requestAccounts` connects the account the wallet shows, after you approve it in the wallet's window, which names the account. A site that already has that account is not asked about again.
  - `pq_accounts` answers with the site's accounts, the selected one first. A site never sees an account's name or number.
  - `pq_signActions` is signed by the wallet account whose key the chain account registered, whichever account the wallet shows. That account must be connected to the site, and the approval window says which one signs. For an account the site does not have, the site gets the same refusal as for a key that is not the wallet's at all.
  - `antelope_requestAccounts` and `antelope_accounts` (parameter `{ chainId }`) answer the same with imported ordinary accounts included: `type: 'classic'`, the public key and the `authority` it acts with on that chain. `antelope_signTransaction` (`{ chainId, transaction, publicKey }`, the transaction packed as hex) signs one, after the wallet has decoded and shown its actions. The `pq_*` methods never show such accounts, so sites made for post-quantum accounts are not surprised by one.
  - `provider.on('accountsChanged', listener)` tells a page when that answer changes: another account selected, the wallet locked or unlocked, the site disconnected.
  - **Settings → Connected sites** lists each site with its accounts.
- **Key types.** The same phrase also gives ML-DSA-44 ("ml-dsa-44/*i*", 32 bytes), Falcon-512 ("falcon-512/*i*") and Falcon-1024 ("falcon-1024/*i*"; 48-byte seeds). The **Key type** card under an account's **Details** switches that account between them: it asks for the wallet password, registers the new key with `pqauth::regkey` on every network where the account has a chain account (signed with the key registered now, and with K1 while the hybrid is on; the hybrid stays as it is), then remembers the new type. Restoring from the phrase finds the account whatever type it was switched to. Falcon key generation takes about 0.1 s (512) and 0.3 s (1024) in the browser, so the wallet keeps derived keys in memory while unlocked.
- **Why ML-DSA-65.** It is NIST category 3, the lowest level that Germany's BSI (TR-02102-1) recommends; ANSSI also prefers level 3 or 5. A key is 1,952 bytes and a signature 3,309 bytes (ML-DSA-44: 1,312 and 2,420).
- **Keys from the first version.** Wallets made before ML-DSA-65 used ML-DSA-44 ("ml-dsa-44/*i*"), and they keep it. Restoring a phrase looks for an account with its ML-DSA-44 key first and keeps ML-DSA-44 if it finds one. The key kept in the page (browser plugin) also logs in with its ML-DSA-44 key if only that key has an account.
- **pqauth schemes.** 1 = ML-DSA-44, 3 = ML-DSA-65 (both pure ML-DSA, empty context, over the signed text); 2 = ML-DSA-87 as the QRL Web3 Wallet signs; 4 = Falcon-512 and 5 = Falcon-1024 (Falcon Round 3 with padded signatures, 666 and 1,280 bytes, over the signed text). Falcon here is Round 3, not FN-DSA: FIPS 206 is not final and will probably not be compatible, so treat Falcon keys as a test. 6 = HSS / LMS (RFC 8554, NIST SP 800-208; SHA-256, one or two levels; 60-byte key): a stateful hash-based key, experimental and contract-only for now (the wallet does not make these keys). Each one-time key may sign once: the contract keeps every key's next unused index in the table `lmsstate`, never resets it (not even when the key is registered again, deleted or moved to another account), refuses lower indexes, and lets the key's last index sign only a key rotation. The contract cannot stop two copies of a wallet from signing the same unused index, so a wallet with such a key must save its counter before every signature and never run in two places at once.
- **What is signed.** A readable text: "Alcor Chain post-quantum actions", "Sign only in an app you trust", then the hex digest of chain id, contract, account, nonce, expiry and actions. ML-DSA-65 and Falcon-1024 keys sign a SHA-512 digest; ML-DSA-44, Falcon-512 and QRL keys a SHA-256 digest. A signature over a digest is only as strong as the digest's collision resistance, and SHA-256 gives NIST category 2: enough for ML-DSA-44, but it would hold ML-DSA-65 below its category 3. (The QRL wallet hashes the text again with keccak-256, which caps it at category 2 whatever digest the text carries.) Wallet and contract both take the digest from the scheme the account registered.
- **Optional K1 hybrid.** An account can also require a classical K1 signature, switched on and off under the account's **Details**. The K1 key comes from the same phrase (HKDF-SHA256(BIP-39 seed, "antelope-pq-wallet", "k1/*i*")) and signs sha256 of the same text. With it on, `pqauth::exec` needs both signatures, so the account stays safe while either ML-DSA or K1 holds (BSI recommends post-quantum signatures only in such a hybrid for now); changing or removing it needs both as well. In `pqauth` it is an optional last field of `regkey` (`hybrid_key`) and of `exec` (`hybrid_sig`), so callers that leave them out are unaffected. On the dev chain it adds about 150 µs of CPU and 64 B of NET per transaction. The key kept in the page has the same option; the QRL wallet has no K1 key, so it cannot use it.
- **Balance.** The popup opens on the account card, as MetaMask does. It shows:
  - the network (the wallet remembers the last one) and the selected account;
  - the chain account this account's key has there;
  - its core token in large type (HORN on the Alcor testnet, SYS on SCPDx);
  - its other `eosio.token` tokens below that.

  The wallet reads `get_currency_balance` from the network's API each time the popup opens, the network changes, or you press ↻. It finds the core token's symbol and precision from the system contract's RAM market, so an empty account shows `0.0000 HORN`.
- **Touch ID.** Instead of the password, the wallet can unlock with Touch ID in both browsers:
  - **Safari:** the app keeps the password in the macOS keychain (see Safari below).
  - **Chrome, Edge and Brave:** a passkey of the extension with the WebAuthn PRF extension (`src/extension/webauthn.ts`).
    - After the fingerprint, the passkey gives a 32-byte secret for a stored salt. HKDF-SHA256 turns it into an AES-256-GCM key.
    - Only the password encrypted with that key is stored, with the passkey's id as associated data. Without the fingerprint it opens nothing.
- **At rest.** The phrase is encrypted with your password: scrypt (N = 2¹⁵, r = 8, p = 1) gives an AES-256-GCM key. Only the sealed vault is written to storage.
- **Unlocked.** The unlocked seed, the vault's key and the account list live only in the background worker's memory (`storage.session`, never written to disk). It locks after 15 idle minutes.
- **Signing.** A page sends the whole payload: chain, account, nonce, expiry and actions. The wallet then:
  1. checks the payload's shape, that the chain is known, that the contract is that network's `pqauth`, and that every action is authorized only as `account@pq`;
  2. decodes the actions with ABIs it fetches itself and shows them in its own window;
  3. after you approve, checks that the account's registered key is the key of one of this wallet's accounts that the site is connected to, builds the signed text itself and signs it with that account's key.

  A page never supplies the text that is signed.
- **Recovery phrase.** **Settings → Recovery phrase** shows the 24 words again after the wallet password.

## Build and try

```bash
npm install
npm run build          # dist/extension: load it unpacked in Chrome, Edge or Brave (Developer mode)
npm run test:core      # Node, no chain needed
npm run test:worker    # Node: the background worker in a made-up browser (overlapping changes, locks, Safari's copy)
npm run test:ui        # Playwright: the popup's balance (public Alcor API) and Touch ID through a passkey
                       # (Chromium's virtual authenticator); no dev chain needed
```

The end-to-end test and the example need a dev chain with `pqauth`, `pqecho`, the relayer and the faucet. The repository has their code (`contracts/`, `tools/`). Point `example/serve.mjs` at them (`CHAIN`, `RELAY`, `FAUCET`), then:

```bash
node example/serve.mjs   # http://localhost:28952
npm run test:e2e         # Playwright opens Chromium with the extension
npm run test:chain       # Node: each key level only with its own digest; the K1 hybrid
npm run test:import      # Playwright: import, export and backup with every key type (needs NEWACCOUNT, see the file)
```

## Networks

| Network | Chain API | Relayer and account service | pqauth contract |
|---|---|---|---|
| Dev chain | `http://localhost:28952` (`example/serve.mjs`) | `localhost:28952/relay`, faucet `localhost:28952/faucet` | `pqauth` |
| Alcor testnet | `https://api.acc.alcor.exchange` | `localhost:28960` | `tvpqauth1111` |
| SCPDx | `https://scpdx.blockchain2.uni-plovdiv.net` | `localhost:28961` | `tvpqauth1111` |

The relayers of the Alcor testnet and SCPDx are expected on this machine: `npm run build`, then run `dist/tools/relayer.mjs`, one file that needs only Node 18 or later (`API`, `RELAYER`, `CONTRACT=tvpqauth1111`, `KEYFILE`, `PORT`), or forward the operator's with `ssh -N -L 28960:127.0.0.1:28960 -L 28961:127.0.0.1:28961 <host>`.

**Accounts.** On the dev chain `tools/devfaucet.mjs` makes them: it takes the account name asked for, links `pq` to `eosio.token::transfer` when the chain has `eosio.token`, and with `TOKEN="100.0000 PQT"` gives each new account tokens to try **Send** with. On a chain with the system contract the relayer makes them, with `ENROLL=1`:

- `POST /enroll {scheme, pubkey, name?}` creates the account (`newaccount`, `buyrambytes`, `delegatebw`), gives it the `pq` permission held by the contract, links `pq` to `regkey` and to the actions in `LINKS` (default `eosio.token::transfer`), registers the key, and hands owner and active to the contract. `GIFT` sends the new account some tokens.
- The relayer's account pays: `RAM_BYTES` of RAM (16 KB, about 0.25 HORN or SYS today) and the gift. The stake (`STAKE_CPU`, `STAKE_NET`) is needed only for the setup transaction; the relayer takes it back right after, and the chain returns it three days later.
- Before it pays, it refuses a name that is taken, a key that already has an account, and a request when its account has too little. `ENROLL_MAX_PER_DAY` (10) bounds what it spends.
- Web pages cannot call `/enroll`: only a browser extension's `Origin` is answered, or none (command-line tools), so a site cannot order accounts behind your back.
- `OWNER=actor@permission` gives the owner permission of new accounts to that authority instead of the contract. Without it an account's permissions are fixed for good; with it, that authority can link the account to more apps or register a new key after a lost phrase. On a private chain `eosio@active` (the producers) gives nobody a new power.
- `ENROLL_DRY=1` checks a configuration without spending: it builds every transaction and lets the node run the first one without keeping it.
- An account that already exists can still be joined by hand: give its `pq` permission to `tvpqauth1111@eosio.code` and register the wallet account's public key (**Details → Copy public key**) with `regkey`.

**For users on other computers.** The release build and the relayer's settings for this:

- `npm run release` makes one zip per network (SCPDx, Alcor testnet), `dist/antelope-pq-wallet-<network>-<version>.zip`, for Chrome, Edge and Brave, with its sha256 and an install guide ([docs/INSTALL-chrome.md](docs/INSTALL-chrome.md)). Each zip has only its network, over public HTTPS, and works only on the sites listed in [scripts/release.mjs](scripts/release.mjs), so the browser does not warn about access to every website. Its extension id is fixed, so a new version in another folder keeps the wallet.
- The relayer stays on `127.0.0.1`; an HTTPS proxy on the same host passes a path such as `/pq/` to it and sets `X-Real-IP`. Then set `TRUST_PROXY=1`, `RATE_EXEC` (requests per address and minute) and `RATE_ENROLL` (accounts per address and hour).
- `INVITES=<file>` makes every new account need an invite code. `node dist/tools/invites.mjs <file> add 10 "note"` prints ten codes, each for one account; the file keeps only their hashes. `list` shows what is left, `drop "note"` removes codes. `MADE=<file>` keeps the count for `ENROLL_MAX_PER_DAY` over a restart.
- The relayer checks every payload's nonce and signatures itself, then has the node run the transaction without keeping it, and sends only what succeeds. nodeos blocks an account for a while after a few failed transactions, so otherwise one user could stop the relayer for all.
- `GET /info` says what a relayer does. `npm run test:relayer` tests all of this without a chain.

**Login in a web app.** `npm run plugin` makes the WharfKit plugin as one file, `dist/plugin/walletPluginPq.js`, for apps without a build step for TypeScript (Create React App). Copy it into the app and add it next to the other wallets:

```js
new SessionKit({ …, walletPlugins: [new WalletPluginAnchor(), new WalletPluginPqExtension({ relayer: 'https://scpdx.blockchain2.uni-plovdiv.net/pq', contract: 'tvpqauth1111' })] })
```

The session signs as `account@pq`, so every action the app uses must be linked to the account's `pq` permission (`LINKS` of the relayer for new accounts). A contract that also wants something from the account's *active* permission cannot get it from these accounts.

With `classic: true` the plugin also accepts imported K1 and R1 accounts. They log in as `account@active` and sign ordinary transactions, so the app must not expect every session to be `account@pq`. WharfKit has no EM and ED signatures: those accounts can send from the wallet only.

`example/transfer.html` sends tokens from such an account on either chain: run `node example/serve.mjs` and open `http://localhost:28952/transfer.html`. The SCPDx API goes through `serve.mjs`, because that endpoint sends its CORS header twice and browsers refuse it.

## Browsers

- Chrome, Edge and Brave (Manifest V3).
- Safari (macOS and iOS) through Apple's `safari-web-extension-converter`; the code uses only standard extension APIs for that reason.
- Firefox is planned.

### Touch ID in Chrome, Edge and Brave

Turn it on in the **Touch ID** card of the popup's **Settings** (**Windows Hello** on Windows).

- **Turning it on.** A small window opens and asks for the wallet password. The browser makes a passkey for the extension, with one or two fingerprints, and the wallet stores the password encrypted with the passkey's secret.
- **Using it.** The locked popup's **Unlock with Touch ID** opens the same window, which unlocks after a fingerprint. The approval window's **Connect / Sign with Touch ID** works in place.
- **Why a separate window.** The toolbar popup may close when the system's fingerprint prompt takes the focus.
- **Turning it off** deletes the encrypted password. The passkey stays in the browser's password manager (or iCloud Keychain) until you delete it there.
- **Needs WebAuthn PRF.** Chrome's own passkeys (Google Password Manager) and iCloud Keychain passkeys on current macOS have it. If the device or browser hasn't, turning it on says so and nothing is stored.
- **Unlike Safari,** adding a fingerprint doesn't turn it off.
- **The password keeps working.**

### Safari on macOS

The Safari build is a small Mac app that carries the extension. It is signed only for this Mac, so Safari must be told to accept unsigned extensions.

1. Build it (needs Xcode): `npm run build && scripts/safari.sh`. The app is `safari/build/Build/Products/Debug/Antelope PQ Wallet.app`.
2. In Safari: **Settings → Advanced**, tick **Show features for web developers**.
3. **Settings → Developer**, tick **Allow unsigned extensions** and enter your Mac password. Safari clears this every time it quits, so repeat this step after each restart.
4. Open the app once (double-click it, or `open "safari/build/Build/Products/Debug/Antelope PQ Wallet.app"`) and choose **Quit and Open Safari Settings**.
5. **Settings → Extensions**: tick **Antelope PQ Wallet**. Under **Edit Websites…** allow it on the sites you use, or set **Other websites** to **Allow**.
6. The wallet's icon is next to the address bar. If it is not, use **View → Customize Toolbar**.

After every rebuild, repeat step 4 if Safari no longer lists the extension.

Safari may clear an unsigned extension's storage when it turns the extension off and on again, so the app keeps a copy of the encrypted wallet in its own container (`~/Library/Containers/io.github.boni1000.antelope-pq-wallet.Extension/Data/Library/Application Support/AntelopePQWallet/`). After a restart the wallet reads it back and asks only for the password, not the recovery phrase. The copy is the same password-encrypted vault the extension stores; the native code is in [safari-native/](safari-native/).

In Safari the wallet can also unlock with Touch ID: turn it on in the **Touch ID** card of the popup's **Settings** with the wallet password. The app keeps the password in the login keychain and gives it back only after a fingerprint check; adding or removing a fingerprint in System Settings turns it off. The popup and the approval window then show a Touch ID button; the password keeps working.

## License

MIT, see [LICENSE](LICENSE). ML-DSA verification in the contract uses [mldsa-native](https://github.com/pq-code-package/mldsa-native) (Apache-2.0 OR ISC OR MIT), Falcon verification the verify-only files of [PQClean](https://github.com/PQClean/PQClean)'s falcon-padded-512/1024 clean code (MIT, `contracts/pqauth/falcon512`, `falcon1024`); in JavaScript, [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (MIT).
