// Test target for pqauth: hello is linked to the user's pq permission, admin is not (must be refused).
#include <eosio/eosio.hpp>

#include <string>

using namespace eosio;

class [[eosio::contract("pqecho")]] pqecho : public contract {
 public:
   using contract::contract;

   struct [[eosio::table]] said {
      name        user;
      uint64_t    count;
      std::string last;
      uint64_t    primary_key() const { return user.value; }
   };
   using said_t = multi_index<"said"_n, said>;

   [[eosio::action]] void hello(name user, const std::string& memo) {
      require_auth(user);
      check(memo.size() <= 256, "memo too long");
      said_t t(get_self(), get_self().value);
      auto it = t.find(user.value);
      if (it == t.end()) t.emplace(get_self(), [&](auto& s) { s.user = user; s.count = 1; s.last = memo; });
      else t.modify(it, same_payer, [&](auto& s) { s.count++; s.last = memo; });
   }

   [[eosio::action]] void admin(name user) { require_auth(user); }
};
