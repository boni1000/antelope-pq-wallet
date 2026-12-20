# Security

**This project is for test networks only.** It has had no independent security review. Known limits:

- **Libraries.** `@noble/post-quantum` (ML-DSA in JavaScript) has had only its author's own audit. mldsa-native, used in the contract, is partly formally verified, but our build of it for WebAssembly is not reviewed.
- **The `pqauth` contract** is new code. A bug in it could let someone act for every account that uses it.
- **The relayer** cannot change what you signed, but it can refuse to send it. Real use needs more than one relayer.
- **Browser.** A compromised browser or extension store build can take the key, as with any extension wallet. The unlocked seed and the vault's key are kept in the background worker's memory, never in a web page.
- **Several accounts, one phrase.** Every account of a wallet comes from the same recovery phrase and is unlocked by the same password: whoever has either has all of them. A site sees only the accounts connected to it, but the accounts of one wallet are not hidden from each other in any other way.
- **Imported accounts** are not part of the recovery phrase: removing one deletes its key. An imported ordinary key (K1, R1, EM, ED) has no post-quantum protection, and neither has an account whose owner or active permission still holds such a key, whatever its `pq` permission uses.
- **Who owns an imported account.** A public key can stand in an account that somebody else made and controls through its owner permission. If your key is in several accounts, the wallet asks which one is yours; if it finds only one, check the name before you send anything to it.
- **Exported keys and backups.** An exported key is shown in the clear and, if copied, stays in the clipboard until something else is copied. A backup is encrypted with the wallet password only: whoever has the file can try passwords on it without limit.
- **Accounts the wallet creates** (dev faucet, or the relayer's account service) have no classical key: owner and active are held by `pqauth@eosio.code`. If `pqauth` has a bug, such an account cannot be recovered with a classical key. Its permissions can never be changed either, so it can only ever do the actions the service linked (token transfers and changing its own key).
- **The account service** spends the relayer account's tokens. It refuses web pages and has a daily limit, but anything else that can reach its port can order accounts: keep it on `127.0.0.1`, or behind an HTTPS proxy with invite codes (`INVITES`) and limits per address.
- **`OWNER`**, if the relayer sets it, can change every account it made, also take it over. The wallet's popup says who that is.

Please report problems through GitHub issues. Do not put anything of value behind these keys.
