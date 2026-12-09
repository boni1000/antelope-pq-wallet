/* keccak256 (Ethereum / QRL style: Keccak-f[1600], rate 136, padding 0x01 ... 0x80), for the QRL Web3 Wallet's
 * personal_sign format. Plain C so it runs in a contract without the chain's crypto-primitives protocol feature.
 * Little-endian lane order, which WebAssembly and x86 share. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint64_t RC[24] = {
   0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
   0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
   0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
   0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
   0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
   0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static uint64_t rotl(uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }

static void keccakf(uint64_t st[25]) {
   uint64_t bc[5], t;
   for (int r = 0; r < 24; r++) {
      for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      for (int i = 0; i < 5; i++) {
         t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
         for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      t = st[1];
      for (int i = 0; i < 24; i++) {
         int j = PILN[i];
         bc[0] = st[j];
         st[j] = rotl(t, ROTC[i]);
         t = bc[0];
      }
      for (int j = 0; j < 25; j += 5) {
         for (int i = 0; i < 5; i++) bc[i] = st[j + i];
         for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
      st[0] ^= RC[r];
   }
}

/* The permutation alone, for SHAKE256 in falcon/fips202.h. */
void pq_keccakf(uint64_t st[25]) { keccakf(st); }

void pq_keccak256(const uint8_t *in, size_t len, uint8_t out[32]) {
   uint64_t st[25];
   uint8_t *s = (uint8_t *)st;
   const size_t rate = 136;
   memset(st, 0, sizeof st);
   while (len >= rate) {
      for (size_t i = 0; i < rate; i++) s[i] ^= in[i];
      keccakf(st);
      in += rate;
      len -= rate;
   }
   for (size_t i = 0; i < len; i++) s[i] ^= in[i];
   s[len] ^= 0x01;
   s[rate - 1] ^= 0x80;
   keccakf(st);
   memcpy(out, s, 32);
}
