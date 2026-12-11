// HSS / LMS signature verification, RFC 8554 (also NIST SP 800-208), SHA-256 with n = m = 32, for Antelope contracts.
// Every hash goes through the chain's sha256 host function, so the cost depends little on the node's WebAssembly
// runtime. Supports L = 1 or 2 levels, LMS types LMS_SHA256_M32_H5 … H25 (5–9) and LM-OTS types
// LMOTS_SHA256_N32_W1 … W8 (1–4). Checked against the RFC 8554 appendix F test cases (P17 experiment 4.1).
//
// Public key (60 bytes): u32str(L) ‖ u32str(LMS type) ‖ u32str(LM-OTS type) ‖ I (16) ‖ T[1] (32).
// Signature: u32str(L-1) ‖ (LMS signature ‖ next level's 56-byte LMS public key)* ‖ LMS signature, where an
// LMS signature is u32str(q) ‖ LM-OTS signature (u32str(type) ‖ C ‖ y[p]) ‖ u32str(LMS type) ‖ path[h].
// index: the leaf used, counted over all levels (q_upper * 2^h_lower + q_lower); capacity: number of leaves.
#pragma once
#include <eosio/crypto.hpp>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace hss {

struct ots_t { uint32_t w, p, ls; };
inline bool ots_params(uint32_t type, ots_t& t) {
   switch (type) {
      case 1: t = {1, 265, 7}; return true;   // LMOTS_SHA256_N32_W1
      case 2: t = {2, 133, 6}; return true;   // W2
      case 3: t = {4, 67, 4}; return true;    // W4
      case 4: t = {8, 34, 0}; return true;    // W8
   }
   return false;
}
inline uint32_t lms_height(uint32_t type) {   // LMS_SHA256_M32_H5 … H25
   switch (type) { case 5: return 5; case 6: return 10; case 7: return 15; case 8: return 20; case 9: return 25; }
   return 0;
}
inline uint32_t be32(const uint8_t* b) { return (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3]; }
inline void put32(uint8_t* b, uint32_t v) { b[0] = uint8_t(v >> 24); b[1] = uint8_t(v >> 16); b[2] = uint8_t(v >> 8); b[3] = uint8_t(v); }
inline void H(const uint8_t* d, size_t n, uint8_t out[32]) {
   const auto h = eosio::sha256(reinterpret_cast<const char*>(d), n).extract_as_byte_array();
   memcpy(out, h.data(), 32);
}
inline size_t ots_sig_size(const ots_t& t) { return 4 + 32 + 32 * size_t(t.p); }
inline size_t lms_sig_size(uint32_t h, const ots_t& t) { return 4 + ots_sig_size(t) + 4 + 32 * size_t(h); }
inline uint32_t coef(const uint8_t* S, uint32_t i, uint32_t w) {
   return ((1u << w) - 1) & (S[(i * w) / 8] >> (8 - (w * (i % (8 / w)) + w)));
}

// The types of a 56-byte LMS public key; false if not supported.
inline bool lms_pub_types(const uint8_t* pub, uint32_t& h, ots_t& t, uint32_t& lt, uint32_t& ot) {
   lt = be32(pub); ot = be32(pub + 4); h = lms_height(lt);
   return h != 0 && ots_params(ot, t);
}

// Is a 60-byte HSS public key well formed (L = 1 or 2, supported types)?
inline bool pub_ok(const uint8_t* pub, size_t len) {
   if (len != 60) return false;
   const uint32_t L = be32(pub);
   uint32_t h, lt, ot; ots_t t;
   return (L == 1 || L == 2) && lms_pub_types(pub + 4, h, t, lt, ot);
}

// The leaf index and the key's capacity, from the signature's structure alone (no hashing). False if malformed.
inline bool shape(const uint8_t* pub, size_t pub_len, const uint8_t* sig, size_t sig_len, uint64_t& index, uint64_t& capacity) {
   if (!pub_ok(pub, pub_len) || sig_len < 4) return false;
   const uint32_t L = be32(pub);
   if (be32(sig) != L - 1) return false;
   const uint8_t* key = pub + 4;
   size_t off = 4;
   index = 0; capacity = 1;
   for (uint32_t lvl = 0; lvl < L; lvl++) {
      uint32_t h, lt, ot; ots_t t;
      if (!lms_pub_types(key, h, t, lt, ot)) return false;
      const size_t len = lms_sig_size(h, t);
      if (sig_len < off + len) return false;
      const uint32_t q = be32(sig + off);
      if (q >= (uint32_t(1) << h) || be32(sig + off + 4) != ot || be32(sig + off + 4 + ots_sig_size(t)) != lt) return false;
      index = (index << h) + q; capacity <<= h;
      off += len;
      if (lvl + 1 < L) {
         if (sig_len < off + 56) return false;
         key = sig + off; off += 56;
      }
   }
   return off == sig_len;
}

// LM-OTS candidate public key (RFC 8554 algorithm 4b) for (I, q, msg); sig points at u32str(type) ‖ C ‖ y[p].
inline void ots_candidate(const uint8_t* I, uint32_t q, const uint8_t* msg, size_t msg_len, const uint8_t* sig,
                          const ots_t& t, uint8_t out[32]) {
   // Q = H(I ‖ u32str(q) ‖ u16str(D_MESG) ‖ C ‖ message); the digits are Q ‖ Cksm(Q)
   uint8_t S[34];
   {
      const size_t n = 16 + 4 + 2 + 32 + msg_len;
      uint8_t* in = static_cast<uint8_t*>(malloc(n));
      memcpy(in, I, 16); put32(in + 16, q); in[20] = 0x81; in[21] = 0x81;
      memcpy(in + 22, sig + 4, 32); memcpy(in + 54, msg, msg_len);
      H(in, n, S);
      free(in);
   }
   uint32_t sum = 0;
   for (uint32_t i = 0; i < 256 / t.w; i++) sum += ((1u << t.w) - 1) - coef(S, i, t.w);
   sum <<= t.ls;
   S[32] = uint8_t(sum >> 8); S[33] = uint8_t(sum);
   // z_i = chain from y_i at digit a_i to 2^w - 1: tmp = H(I ‖ u32str(q) ‖ u16str(i) ‖ u8str(j) ‖ tmp)
   const size_t pn = 16 + 4 + 2 + 32 * size_t(t.p);
   uint8_t* pubin = static_cast<uint8_t*>(malloc(pn));
   memcpy(pubin, I, 16); put32(pubin + 16, q); pubin[20] = 0x80; pubin[21] = 0x80;
   uint8_t step[16 + 4 + 2 + 1 + 32];
   memcpy(step, I, 16); put32(step + 16, q);
   for (uint32_t i = 0; i < t.p; i++) {
      const uint32_t a = coef(S, i, t.w);
      memcpy(step + 23, sig + 36 + 32 * i, 32);
      step[20] = uint8_t(i >> 8); step[21] = uint8_t(i);
      for (uint32_t j = a; j < (1u << t.w) - 1; j++) {
         step[22] = uint8_t(j);
         H(step, sizeof step, step + 23);
      }
      memcpy(pubin + 22 + 32 * i, step + 23, 32);
   }
   H(pubin, pn, out);   // K = H(I ‖ u32str(q) ‖ u16str(D_PBLC) ‖ z_0 … z_{p-1})
   free(pubin);
}

// One LMS signature at sig (already shape-checked) over msg against a 56-byte LMS public key.
inline bool lms_verify(const uint8_t* pub, const uint8_t* msg, size_t msg_len, const uint8_t* sig) {
   uint32_t h, lt, ot; ots_t t;
   if (!lms_pub_types(pub, h, t, lt, ot)) return false;
   const uint8_t* I = pub + 8;
   const uint32_t q = be32(sig);
   uint8_t K[32];
   ots_candidate(I, q, msg, msg_len, sig + 4, t, K);
   // leaf, then up the path: H(I ‖ u32str(r) ‖ u16str(D_LEAF) ‖ K), H(I ‖ u32str(r/2) ‖ u16str(D_INTR) ‖ left ‖ right)
   const uint8_t* path = sig + 4 + ots_sig_size(t) + 4;
   uint32_t r = (uint32_t(1) << h) + q;
   uint8_t buf[16 + 4 + 2 + 64];
   memcpy(buf, I, 16);
   put32(buf + 16, r); buf[20] = 0x82; buf[21] = 0x82; memcpy(buf + 22, K, 32);
   uint8_t tmp[32];
   H(buf, 16 + 4 + 2 + 32, tmp);
   buf[20] = 0x83; buf[21] = 0x83;
   for (uint32_t i = 0; i < h; i++, r >>= 1) {
      put32(buf + 16, r >> 1);
      if (r & 1) { memcpy(buf + 22, path + 32 * i, 32); memcpy(buf + 54, tmp, 32); }
      else { memcpy(buf + 22, tmp, 32); memcpy(buf + 54, path + 32 * i, 32); }
      H(buf, sizeof buf, tmp);
   }
   return memcmp(tmp, pub + 24, 32) == 0;
}

// Full HSS verification (RFC 8554 section 6.3). index and capacity as in shape().
inline bool verify(const uint8_t* pub, size_t pub_len, const uint8_t* msg, size_t msg_len, const uint8_t* sig, size_t sig_len,
                   uint64_t& index, uint64_t& capacity) {
   if (!shape(pub, pub_len, sig, sig_len, index, capacity)) return false;
   const uint32_t L = be32(pub);
   const uint8_t* key = pub + 4;
   size_t off = 4;
   for (uint32_t lvl = 0; lvl < L; lvl++) {
      uint32_t h, lt, ot; ots_t t;
      lms_pub_types(key, h, t, lt, ot);
      const size_t len = lms_sig_size(h, t);
      const bool last = lvl + 1 == L;
      const uint8_t* signed_msg = last ? msg : sig + off + len;   // the upper levels sign the next level's key
      const size_t signed_len = last ? msg_len : 56;
      if (!lms_verify(key, signed_msg, signed_len, sig + off)) return false;
      off += len;
      if (!last) { key = sig + off; off += 56; }
   }
   return true;
}

}   // namespace hss
