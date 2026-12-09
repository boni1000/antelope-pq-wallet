/* Falcon-1024 verification only (Falcon Round 3, padded 1280-byte signatures; not FN-DSA, which is not final), from
 * PQClean falcon-padded-1024/clean (MIT, see falcon1024/LICENSE), for an Antelope contract (CDT 4.1.1, WebAssembly).
 * Integer arithmetic only: Falcon needs floating point to sign, not to verify. Buffers go to the contract heap. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "falcon1024/codec.c"
#include "falcon1024/common.c"
#include "falcon1024/vrfy.c"

#define PQ_FALCON1024_PK 1793
#define PQ_FALCON1024_SIG 1280
#define PQ_FALCON_NONCE 40

/* 0 if sig (1280 bytes: header 0x3a, 40-byte nonce, compressed s2 padded with zeros) is valid for m under pk
 * (1793 bytes: header 0x0a, h mod q); -1 otherwise. */
int pq_falcon1024_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
   if (siglen != PQ_FALCON1024_SIG || sig[0] != 0x30 + 10 || pk[0] != 0x00 + 10) return -1;
   struct work {
      uint16_t h[1024], hm[1024];
      int16_t s2[1024];
      union { uint8_t b[2 * 1024]; uint64_t align; } tmp;
   } *w = (struct work *)malloc(sizeof *w);
   if (!w) return -1;
   int r = -1;
   inner_shake256_context sc;
   const uint8_t *nonce = sig + 1, *buf = sig + 1 + PQ_FALCON_NONCE;
   const size_t buflen = siglen - 1 - PQ_FALCON_NONCE;
   size_t v;

   if (PQCLEAN_FALCONPADDED1024_CLEAN_modq_decode(w->h, 10, pk + 1, PQ_FALCON1024_PK - 1) != PQ_FALCON1024_PK - 1) goto out;
   PQCLEAN_FALCONPADDED1024_CLEAN_to_ntt_monty(w->h, 10);
   v = PQCLEAN_FALCONPADDED1024_CLEAN_comp_decode(w->s2, 10, buf, buflen);
   if (v == 0) goto out;
   while (v < buflen)
      if (buf[v++] != 0) goto out;   /* the padding must be zeros */

   inner_shake256_init(&sc);
   inner_shake256_inject(&sc, nonce, PQ_FALCON_NONCE);
   inner_shake256_inject(&sc, m, mlen);
   inner_shake256_flip(&sc);
   PQCLEAN_FALCONPADDED1024_CLEAN_hash_to_point_vartime(&sc, w->hm, 10);   /* message and key are public */
   if (PQCLEAN_FALCONPADDED1024_CLEAN_verify_raw(w->hm, w->s2, w->h, 10, w->tmp.b)) r = 0;
out:
   free(w);
   return r;
}
