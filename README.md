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

- **Keys.** A 24-word BIP-39 recovery phrase is turned into account keys: account *i* gets an ML-DSA-65 key from the 32-byte seed HKDF-SHA256(BIP-39 seed, "antelope-pq-wallet", "ml-dsa-65/*i*"). The phrase alone restores every account.
- **Key types.** The same phrase also gives ML-DSA-44 ("ml-dsa-44/*i*", 32 bytes), Falcon-512 ("falcon-512/*i*") and Falcon-1024 ("falcon-1024/*i*"; 48-byte seeds). The popup's **Key type** card switches between them: it asks for the wallet password, registers the new key with `pqauth::regkey` on every network where the wallet has an account (signed with the key registered now, and with K1 while the hybrid is on; the hybrid stays as it is), then remembers the new type. Restoring from the phrase finds the account whatever type it was switched to. Falcon key generation takes about 0.1 s (512) and 0.3 s (1024) in the browser, so the wallet keeps derived keys in memory while unlocked.
- **Why ML-DSA-65.** It is NIST category 3, the lowest level that Germany's BSI (TR-02102-1) recommends; ANSSI also prefers level 3 or 5. A key is 1,952 bytes and a signature 3,309 bytes (ML-DSA-44: 1,312 and 2,420).
- **Keys from the first version.** Wallets made before ML-DSA-65 used ML-DSA-44 ("ml-dsa-44/*i*"), and they keep it. Restoring a phrase looks for an account with its ML-DSA-44 key first and keeps ML-DSA-44 if it finds one. The key kept in the page (browser plugin) also logs in with its ML-DSA-44 key if only that key has an account.
- **pqauth schemes.** 1 = ML-DSA-44, 3 = ML-DSA-65 (both pure ML-DSA, empty context, over the signed text); 2 = ML-DSA-87 as the QRL Web3 Wallet signs; 4 = Falcon-512 and 5 = Falcon-1024 (Falcon Round 3 with padded signatures, 666 and 1,280 bytes, over the signed text). Falcon here is Round 3, not FN-DSA: FIPS 206 is not final and will probably not be compatible, so treat Falcon keys as a test. 6 = HSS / LMS (RFC 8554, NIST SP 800-208; SHA-256, one or two levels; 60-byte key): a stateful hash-based key, experimental and contract-only for now (the wallet does not make these keys). Each one-time key may sign once: the contract keeps every key's next unused index in the table `lmsstate`, never resets it (not even when the key is registered again, deleted or moved to another account), refuses lower indexes, and lets the key's last index sign only a key rotation. The contract cannot stop two copies of a wallet from signing the same unused index, so a wallet with such a key must save its counter before every signature and never run in two places at once.
- **What is signed.** A readable text: "Alcor Chain post-quantum actions", "Sign only in an app you trust", then the hex digest of chain id, contract, account, nonce, expiry and actions. ML-DSA-65 and Falcon-1024 keys sign a SHA-512 digest; ML-DSA-44, Falcon-512 and QRL keys a SHA-256 digest. A signature over a digest is only as strong as the digest's collision resistance, and SHA-256 gives NIST category 2: enough for ML-DSA-44, but it would hold ML-DSA-65 below its category 3. (The QRL wallet hashes the text again with keccak-256, which caps it at category 2 whatever digest the text carries.) Wallet and contract both take the digest from the scheme the account registered.
- **Optional K1 hybrid.** An account can also require a classical K1 signature, switched on and off in the popup. The K1 key comes from the same phrase (HKDF-SHA256(BIP-39 seed, "antelope-pq-wallet", "k1/*i*")) and signs sha256 of the same text. With it on, `pqauth::exec` needs both signatures, so the account stays safe while either ML-DSA or K1 holds (BSI recommends post-quantum signatures only in such a hybrid for now); changing or removing it needs both as well. In `pqauth` it is an optional last field of `regkey` (`hybrid_key`) and of `exec` (`hybrid_sig`), so callers that leave them out are unaffected. On the dev chain it adds about 150 µs of CPU and 64 B of NET per transaction. The key kept in the page has the same option; the QRL wallet has no K1 key, so it cannot use it.
- **Balance.** The popup opens on the account card, as MetaMask does. It shows:
  - the network;
  - the account this key has there;
  - its core token in large type (HORN on the Alcor testnet, SYS on SCPDx);
  - its other `eosio.token` tokens below that.

  The wallet reads `get_currency_balance` from the network's API each time the popup opens, the network changes, or you press ↻. It finds the core token's symbol and precision from the system contract's RAM market, so an empty account shows `0.0000 HORN`.
- **Touch ID.** Instead of the password, the wallet can unlock with Touch ID in both browsers:
  - **Safari:** the app keeps the password in the macOS keychain (see Safari below).
  - **Chrome, Edge and Brave:** a passkey of the extension with the WebAuthn PRF extension (`src/extension/webauthn.ts`).
    - After the fingerprint, the passkey gives a 32-byte secret for a stored salt. HKDF-SHA256 turns it into an AES-256-GCM key.
    - Only the password encrypted with that key is stored, with the passkey's id as associated data. Without the fingerprint it opens nothing.
- **At rest.** The phrase is encrypted with your password: scrypt (N = 2¹⁵, r = 8, p = 1) gives an AES-256-GCM key. Only the sealed vault is written to storage.
- **Unlocked.** The unlocked seed lives only in the background worker's memory (`storage.session`, never written to disk). It locks after 15 idle minutes.
- **Signing.** A page sends the whole payload: chain, account, nonce, expiry and actions. The wallet then:
  1. checks the payload's shape, that the chain is known, that the contract is that network's `pqauth`, and that every action is authorized only as `account@pq`;
  2. decodes the actions with ABIs it fetches itself and shows them in its own window;
  3. after you approve, checks that the account's registered key is this wallet's key, builds the signed text itself and signs it.

  A page never supplies the text that is signed.

## Build and try

```bash
npm install
npm run build          # dist/extension: load it unpacked in Chrome, Edge or Brave (Developer mode)
npm run test:core      # Node, no chain needed
npm run test:ui        # Playwright: the popup's balance (public Alcor API) and Touch ID through a passkey
                       # (Chromium's virtual authenticator); no dev chain needed
```

The end-to-end test and the example need a dev chain with `pqauth`, `pqecho`, the relayer and the faucet. The repository has their code (`contracts/`, `tools/`). Point `example/serve.mjs` at them (`CHAIN`, `RELAY`, `FAUCET`), then:

```bash
node example/serve.mjs   # http://localhost:28952
npm run test:e2e         # Playwright opens Chromium with the extension
npm run test:chain       # Node: each key level only with its own digest; the K1 hybrid
```

## Networks

| Network | Chain API | Relayer | pqauth contract |
|---|---|---|---|
| Dev chain | `http://localhost:28952` (`example/serve.mjs`) | `localhost:28952/relay` | `pqauth` |
| Alcor testnet | `https://api.acc.alcor.exchange` | `localhost:28960` | `tvpqauth1111` |
| SCPDx | `https://scpdx.blockchain2.uni-plovdiv.net` | `localhost:28961` | `tvpqauth1111` |

Only the dev chain has a faucet. On the other two, an account needs its `pq` permission given to `tvpqauth1111@eosio.code` and the wallet's public key registered with `regkey`. The relayers there are expected on this machine: run `tools/relayer.mjs` (`API`, `RELAYER`, `CONTRACT=tvpqauth1111`, `KEYFILE`, `PORT`), or forward the operator's with `ssh -N -L 28960:127.0.0.1:28960 -L 28961:127.0.0.1:28961 <host>`.

`example/transfer.html` sends tokens from such an account on either chain: run `node example/serve.mjs` and open `http://localhost:28952/transfer.html`. The SCPDx API goes through `serve.mjs`, because that endpoint sends its CORS header twice and browsers refuse it.

## Browsers

- Chrome, Edge and Brave (Manifest V3).
- Safari (macOS and iOS) through Apple's `safari-web-extension-converter`; the code uses only standard extension APIs for that reason.
- Firefox is planned.

### Touch ID in Chrome, Edge and Brave

Turn it on in the popup's **Touch ID** card (**Windows Hello** on Windows).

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

In Safari the wallet can also unlock with Touch ID: turn it on in the popup's **Touch ID** card with the wallet password. The app keeps the password in the login keychain and gives it back only after a fingerprint check; adding or removing a fingerprint in System Settings turns it off. The popup and the approval window then show a Touch ID button; the password keeps working.

## License

MIT, see [LICENSE](LICENSE). ML-DSA verification in the contract uses [mldsa-native](https://github.com/pq-code-package/mldsa-native) (Apache-2.0 OR ISC OR MIT), Falcon verification the verify-only files of [PQClean](https://github.com/PQClean/PQClean)'s falcon-padded-512/1024 clean code (MIT, `contracts/pqauth/falcon512`, `falcon1024`); in JavaScript, [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (MIT).
