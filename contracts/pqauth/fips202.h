/* SHAKE256, incremental, with the names PQClean's Falcon inner.h expects (shared by falcon512/ and falcon1024/,
 * found through -I .). Keccak-f[1600] comes from keccak.c.
 * Little-endian lane order, which WebAssembly and x86 share (as in keccak.c). */
#ifndef PQAUTH_FIPS202_H
#define PQAUTH_FIPS202_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void pq_keccakf(uint64_t st[25]);

#define PQ_SHAKE256_RATE 136
typedef struct {
   uint64_t st[25];
   size_t pos;
} shake256incctx;

static inline void shake256_inc_init(shake256incctx *c) { memset(c, 0, sizeof *c); }

static inline void shake256_inc_absorb(shake256incctx *c, const uint8_t *in, size_t len) {
   uint8_t *s = (uint8_t *)c->st;
   for (size_t i = 0; i < len; i++) {
      s[c->pos++] ^= in[i];
      if (c->pos == PQ_SHAKE256_RATE) { pq_keccakf(c->st); c->pos = 0; }
   }
}

static inline void shake256_inc_finalize(shake256incctx *c) {
   uint8_t *s = (uint8_t *)c->st;
   s[c->pos] ^= 0x1F;
   s[PQ_SHAKE256_RATE - 1] ^= 0x80;
   pq_keccakf(c->st);
   c->pos = 0;
}

static inline void shake256_inc_squeeze(uint8_t *out, size_t len, shake256incctx *c) {
   const uint8_t *s = (const uint8_t *)c->st;
   for (size_t i = 0; i < len; i++) {
      if (c->pos == PQ_SHAKE256_RATE) { pq_keccakf(c->st); c->pos = 0; }
      out[i] = s[c->pos++];
   }
}

static inline void shake256_inc_ctx_release(shake256incctx *c) { (void)c; }
#endif
