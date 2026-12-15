// pqauth: post-quantum signatures for Alcor accounts without a chain change (route A, step 2).
//
// An account registers an ML-DSA public key here and gives a permission named `pq` to pqauth@eosio.code, linked to
// the actions it wants to allow. Anyone (a relayer) can then submit `exec` with actions authorized by account@pq
// and the account's ML-DSA signature over them; pqauth checks it and sends the actions inline. The relayer pays
// CPU and NET; the account's own keys never sign.
//
// What is signed: a readable text, in the style of the Alcor Chain transaction text,
//    "Alcor Chain post-quantum actions\nSign only in an app you trust\n" + hex(digest)
// digest = sha256(pack(chain_id, contract, account, nonce, expiration, actions)), or sha512 of the same for schemes 3, 5:
// the digest's collision resistance caps the signature's level, and SHA-256 gives only NIST category 2.
// Schemes:
//    1  ML-DSA-44 (FIPS 204), empty context, over the text itself (a browser key, e.g. @noble/post-quantum); SHA-256
//    3  ML-DSA-65, the same way, with the SHA-512 digest (the wallet's default key; category 3 end to end)
//    2  ML-DSA-87 as the QRL Web3 Wallet's personal_sign: context "ZOND", over
//       keccak256("\x19QRL Signed Message:\n" + decimal length + text)
//    4  Falcon-512 (Round 3, padded 666-byte signatures; not FN-DSA, which is not final), over the text itself,
//       SHA-256 digest (Falcon-512 is NIST category 1, like ML-DSA-44). Key 897 bytes.
//    5  Falcon-1024 (Round 3, padded 1280-byte signatures), over the text itself, SHA-512 digest (category 5).
//       Key 1793 bytes.
//    6  HSS / LMS (RFC 8554, NIST SP 800-208), SHA-256, n = 32, L = 1 or 2 levels, over the text itself, SHA-256
//       digest. A stateful hash-based key: each leaf (one-time key) may sign once. The contract keeps, per key, the
//       next unused leaf index (table lmsstate, keyed by the key's hash, never reset or erased, so registering the
//       same key again does not reset it) and refuses any lower index; the key's last leaf may only sign a key
//       rotation (a single pqauth::regkey for the account). Key 60 bytes; hss_verify.hpp. Experimental.
//
// Optional hybrid: an account can also register a classical key (K1 from the wallet). Then exec needs a second
// signature, by that key over sha256(text), so the actions stay safe while either ML-DSA or K1 holds. Once the
// hybrid key is set, changing or removing it goes through exec too, and so needs both signatures.
#include <eosio/action.hpp>
#include <eosio/binary_extension.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>

#include "hss_verify.hpp"

#include <string>
#include <tuple>
#include <vector>

extern "C" {
int PQCP_MLDSA_NATIVE_MLDSA44_verify(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx,
                                     size_t ctxlen, const uint8_t* pk);
int PQCP_MLDSA_NATIVE_MLDSA65_verify(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx,
                                     size_t ctxlen, const uint8_t* pk);
int PQCP_MLDSA_NATIVE_MLDSA87_verify(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx,
                                     size_t ctxlen, const uint8_t* pk);
void pq_keccak256(const uint8_t* in, size_t len, uint8_t out[32]);
int pq_falcon512_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
int pq_falcon1024_verify(const uint8_t* sig, size_t siglen, const uint8_t* m, size_t mlen, const uint8_t* pk);
}

using namespace eosio;
using bytes = std::vector<char>;

static const uint8_t* u8(const void* p) { return reinterpret_cast<const uint8_t*>(p); }

class [[eosio::contract("pqauth")]] pqauth : public contract {
 public:
   using contract::contract;

   static constexpr uint8_t MLDSA44 = 1;
   static constexpr uint8_t QRL_MLDSA87 = 2;
   static constexpr uint8_t MLDSA65 = 3;
   static constexpr uint8_t FALCON512 = 4;
   static constexpr uint8_t FALCON1024 = 5;
   static constexpr uint8_t HSS_LMS = 6;
   static constexpr uint32_t MAX_LIFETIME = 3600;   // seconds, as the chain's max_transaction_lifetime
   static constexpr size_t MAX_ACTIONS = 8;

   struct [[eosio::table]] config {
      checksum256 chain_id;
   };
   using config_t = singleton<"config"_n, config>;

   struct [[eosio::table]] pqkey {
      name     account;
      uint8_t  scheme;
      bytes    pubkey;
      uint64_t nonce;   // next nonce to sign; never reset, so old signatures stay dead after a key change
      checksum256 keyhash;   // sha256(pubkey): wallets find their account by key (secondary index bykey)
      uint64_t primary_key() const { return account.value; }
      checksum256 by_key() const { return keyhash; }
   };
   using keys_t = multi_index<"keys"_n, pqkey,
                              indexed_by<"bykey"_n, const_mem_fun<pqkey, checksum256, &pqkey::by_key>>>;

   // The classical key of an account that uses the hybrid: exec then needs its signature as well.
   struct [[eosio::table]] hybridkey {
      name       account;
      public_key key;
      uint64_t primary_key() const { return account.value; }
   };
   using hybrid_t = multi_index<"hybrid"_n, hybridkey>;

   // Scheme 6 (HSS / LMS): the next unused leaf of a key. id = the first 8 bytes of keyhash; the row is created when the
   // key is first registered (the account pays, about 0.2 KB) and is never erased.
   struct [[eosio::table]] lmsstate {
      uint64_t    id;
      checksum256 keyhash;
      uint64_t    next;
      uint64_t primary_key() const { return id; }
   };
   using lms_t = multi_index<"lmsstate"_n, lmsstate>;
   static uint64_t lms_id(const checksum256& h) {
      const auto b = h.extract_as_byte_array();
      uint64_t v = 0;
      for (int i = 0; i < 8; i++) v = (v << 8) | b[i];
      return v;
   }

   // Set once by the contract account: signatures name the chain, so they cannot be replayed on another chain.
   // A second call is refused: another chain id would make the signatures of every registered key fail.
   [[eosio::action]] void init(const checksum256& chain_id) {
      require_auth(get_self());
      config_t cfg(get_self(), get_self().value);
      check(!cfg.exists(), "the chain id is already set");
      cfg.set(config{chain_id}, get_self());
   }

   // Register or replace the account's key. The account pays the RAM (about 1.5 / 2.1 / 2.8 KB for ML-DSA-44 / 65 / 87,
   // about 1.1 / 2.0 KB for Falcon-512 / 1024).
   // An exec-ed action authorized by account@pq also satisfies require_auth, so the key can be rotated post-quantum.
   // hybrid_key (optional, may be left out): a classical key to require as well, or null to stop requiring one;
   // left out, the hybrid setting stays as it is.
   [[eosio::action]] void regkey(name account, uint8_t scheme, const bytes& pubkey,
                                 const binary_extension<std::optional<public_key>>& hybrid_key) {
      require_auth(account);
      check((scheme == MLDSA44 && pubkey.size() == 1312) || (scheme == QRL_MLDSA87 && pubkey.size() == 2592) ||
               (scheme == MLDSA65 && pubkey.size() == 1952) || (scheme == FALCON512 && pubkey.size() == 897) ||
               (scheme == FALCON1024 && pubkey.size() == 1793) ||
               (scheme == HSS_LMS && hss::pub_ok(u8(pubkey.data()), pubkey.size())),
            "unknown scheme or wrong public key size");
      keys_t keys(get_self(), get_self().value);
      const checksum256 h = sha256(pubkey.data(), pubkey.size());
      auto byk = keys.get_index<"bykey"_n>();
      auto other = byk.find(h);
      check(other == byk.end() || other->account == account, "this key is already registered to another account");
      auto it = keys.find(account.value);
      if (it == keys.end())
         keys.emplace(account, [&](auto& k) { k.account = account; k.scheme = scheme; k.pubkey = pubkey; k.nonce = 0; k.keyhash = h; });
      else
         keys.modify(it, account, [&](auto& k) { k.scheme = scheme; k.pubkey = pubkey; k.keyhash = h; });
      if (scheme == HSS_LMS) {   // first registration of this key: its counter starts at 0; later ones keep it
         lms_t st(get_self(), get_self().value);
         auto sit = st.find(lms_id(h));
         if (sit == st.end()) st.emplace(account, [&](auto& r) { r.id = lms_id(h); r.keyhash = h; r.next = 0; });
         else check(sit->keyhash == h, "LMS key id collision");
      }

      if (hybrid_key.has_value()) {
         hybrid_t hy(get_self(), get_self().value);
         auto hit = hy.find(account.value);
         const auto& want = hybrid_key.value();
         if (!want) {
            if (hit != hy.end()) hy.erase(hit);
         } else if (hit == hy.end()) {
            hy.emplace(account, [&](auto& r) { r.account = account; r.key = *want; });
         } else {
            hy.modify(hit, account, [&](auto& r) { r.key = *want; });
         }
      }
   }

   [[eosio::action]] void delkey(name account) {
      require_auth(account);
      keys_t keys(get_self(), get_self().value);
      keys.erase(keys.require_find(account.value, "no post-quantum key for this account"));
      hybrid_t hy(get_self(), get_self().value);
      if (auto hit = hy.find(account.value); hit != hy.end()) hy.erase(hit);
   }

   // hybrid_sig (optional): the classical key's signature over sha256(text), needed if the account uses the hybrid.
   [[eosio::action]] void exec(name account, uint64_t nonce, time_point_sec expiration, const std::vector<action>& actions,
                               const bytes& sig, const binary_extension<signature>& hybrid_sig) {
      keys_t keys(get_self(), get_self().value);
      const auto& k = keys.get(account.value, "no post-quantum key for this account");
      check(nonce == k.nonce, "wrong nonce");
      const uint32_t now = current_time_point().sec_since_epoch();
      check(expiration.utc_seconds > now, "signature expired");
      check(expiration.utc_seconds <= now + MAX_LIFETIME, "expiration too far in the future");
      check(!actions.empty() && actions.size() <= MAX_ACTIONS, "1 to 8 actions");
      for (const auto& a : actions)
         check(a.authorization.size() == 1 && a.authorization[0].actor == account &&
                  a.authorization[0].permission == "pq"_n,
               "every action must be authorized by account@pq only");

      config_t cfg(get_self(), get_self().value);
      check(cfg.exists(), "contract not initialised");
      const auto packed = pack(std::make_tuple(cfg.get().chain_id, get_self(), account, nonce, expiration, actions));
      static const char hexd[] = "0123456789abcdef";
      std::string text = "Alcor Chain post-quantum actions\nSign only in an app you trust\n";
      const auto add_hex = [&](const auto& digest) {
         for (uint8_t b : digest) { text += hexd[b >> 4]; text += hexd[b & 15]; }
      };
      if (k.scheme == MLDSA65 || k.scheme == FALCON1024) add_hex(sha512(packed.data(), packed.size()).extract_as_byte_array());
      else add_hex(sha256(packed.data(), packed.size()).extract_as_byte_array());

      int r = -1;
      uint64_t lms_index = 0;
      if (k.scheme == MLDSA44) {
         check(sig.size() == 2420, "ML-DSA-44 signature must be 2420 bytes");
         r = PQCP_MLDSA_NATIVE_MLDSA44_verify(u8(sig.data()), u8(text.data()), text.size(), nullptr, 0, u8(k.pubkey.data()));
      } else if (k.scheme == MLDSA65) {
         check(sig.size() == 3309, "ML-DSA-65 signature must be 3309 bytes");
         r = PQCP_MLDSA_NATIVE_MLDSA65_verify(u8(sig.data()), u8(text.data()), text.size(), nullptr, 0, u8(k.pubkey.data()));
      } else if (k.scheme == FALCON512) {
         check(sig.size() == 666, "Falcon-512 signature must be 666 bytes");
         r = pq_falcon512_verify(u8(sig.data()), sig.size(), u8(text.data()), text.size(), u8(k.pubkey.data()));
      } else if (k.scheme == FALCON1024) {
         check(sig.size() == 1280, "Falcon-1024 signature must be 1280 bytes");
         r = pq_falcon1024_verify(u8(sig.data()), sig.size(), u8(text.data()), text.size(), u8(k.pubkey.data()));
      } else if (k.scheme == QRL_MLDSA87) {
         check(sig.size() == 4627, "ML-DSA-87 signature must be 4627 bytes");
         std::string m = "\x19QRL Signed Message:\n" + std::to_string(text.size()) + text;
         uint8_t h[32];
         pq_keccak256(u8(m.data()), m.size(), h);
         static const uint8_t ctx[4] = {'Z', 'O', 'N', 'D'};
         r = PQCP_MLDSA_NATIVE_MLDSA87_verify(u8(sig.data()), h, sizeof h, ctx, sizeof ctx, u8(k.pubkey.data()));
      } else if (k.scheme == HSS_LMS) {
         uint64_t capacity = 0;
         check(hss::shape(u8(k.pubkey.data()), k.pubkey.size(), u8(sig.data()), sig.size(), lms_index, capacity),
               "LMS signature malformed or not for this key's types");
         lms_t st(get_self(), get_self().value);
         const auto& s = st.get(lms_id(k.keyhash), "no LMS state for this key");
         check(s.keyhash == k.keyhash, "LMS key id collision");
         check(s.next < capacity, "LMS key exhausted: register a new key");
         check(lms_index >= s.next, "LMS one-time key already used (index below the next unused one)");
         check(lms_index + 1 < capacity || is_own_regkey(account, actions),
               "the last LMS one-time key may only sign a key rotation (pqauth::regkey)");
         uint64_t idx2 = 0, cap2 = 0;
         r = hss::verify(u8(k.pubkey.data()), k.pubkey.size(), u8(text.data()), text.size(), u8(sig.data()), sig.size(),
                         idx2, cap2) ? 0 : -1;
      }
      check(r == 0, "post-quantum signature check failed");

      hybrid_t hy(get_self(), get_self().value);
      if (auto hit = hy.find(account.value); hit != hy.end()) {
         check(hybrid_sig.has_value(), "this account also needs its classical (K1) signature: hybrid");
         assert_recover_key(sha256(text.data(), text.size()), hybrid_sig.value(), hit->key);
      }

      if (k.scheme == HSS_LMS) {   // this leaf and every lower one are used up
         lms_t st(get_self(), get_self().value);
         st.modify(st.find(lms_id(k.keyhash)), same_payer, [&](auto& s) { s.next = lms_index + 1; });
      }
      keys.modify(k, same_payer, [&](auto& row) { row.nonce++; });
      for (const auto& a : actions) a.send();
   }

 private:
   // exactly one action: this contract's regkey for this account
   bool is_own_regkey(name account, const std::vector<action>& actions) const {
      if (actions.size() != 1 || actions[0].account != get_self() || actions[0].name != "regkey"_n || actions[0].data.size() < 8)
         return false;
      uint64_t v = 0;
      memcpy(&v, actions[0].data.data(), 8);   // the first field, name account, little-endian like the chain
      return v == account.value;
   }
};
