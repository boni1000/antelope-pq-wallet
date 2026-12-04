# Security

**This project is for test networks only.** It has had no independent security review. Known limits:

- **Libraries.** `@noble/post-quantum` (ML-DSA in JavaScript) has had only its author's own audit. mldsa-native, used in the contract, is partly formally verified, but our build of it for WebAssembly is not reviewed.
- **The `pqauth` contract** is new code. A bug in it could let someone act for every account that uses it.
- **The relayer** cannot change what you signed, but it can refuse to send it. Real use needs more than one relayer.
- **Browser.** A compromised browser or extension store build can take the key, as with any extension wallet. The unlocked seed is kept in the background worker's memory, never in a web page.
- **Accounts from the dev faucet** have no classical key: owner and active are held by `pqauth@eosio.code`. If `pqauth` has a bug, such an account cannot be recovered with a classical key.

Please report problems through GitHub issues. Do not put anything of value behind these keys.
