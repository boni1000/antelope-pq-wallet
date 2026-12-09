/* Falcon-512 verification only (Falcon Round 3, padded 666-byte signatures; not FN-DSA, which is not final), from
 * PQClean falcon-padded-512/clean (MIT, see falcon512/LICENSE), for an Antelope contract (CDT 4.1.1, WebAssembly).
 * Integer arithmetic only: Falcon needs floating point to sign, not to verify. Buffers go to the contract heap. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "falcon512/codec.c"
#include "falcon512/common.c"
#include "falcon512/vrfy.c"

#define PQ_FALCON512_PK 897
#define PQ_FALCON512_SIG 666
#define PQ_FALCON_NONCE 40

/* 0 if sig (666 bytes: header 0x39, 40-byte nonce, compressed s2 padded with zeros) is valid for m under pk
 * (897 bytes: header 0x09, h mod q); -1 otherwise. */
int pq_falcon512_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
   if (siglen != PQ_FALCON512_SIG || sig[0] != 0x30 + 9 || pk[0] != 0x00 + 9) return -1;
   struct work {
      uint16_t h[512], hm[512];
      int16_t s2[512];
      union { uint8_t b[2 * 512]; uint64_t align; } tmp;
   } *w = (struct work *)malloc(sizeof *w);
   if (!w) return -1;
   int r = -1;
   inner_shake256_context sc;
   const uint8_t *nonce = sig + 1, *buf = sig + 1 + PQ_FALCON_NONCE;
   const size_t buflen = siglen - 1 - PQ_FALCON_NONCE;
   size_t v;

   if (PQCLEAN_FALCONPADDED512_CLEAN_modq_decode(w->h, 9, pk + 1, PQ_FALCON512_PK - 1) != PQ_FALCON512_PK - 1) goto out;
   PQCLEAN_FALCONPADDED512_CLEAN_to_ntt_monty(w->h, 9);
   v = PQCLEAN_FALCONPADDED512_CLEAN_comp_decode(w->s2, 9, buf, buflen);
   if (v == 0) goto out;
   while (v < buflen)
      if (buf[v++] != 0) goto out;   /* the padding must be zeros */

   inner_shake256_init(&sc);
   inner_shake256_inject(&sc, nonce, PQ_FALCON_NONCE);
   inner_shake256_inject(&sc, m, mlen);
   inner_shake256_flip(&sc);
   PQCLEAN_FALCONPADDED512_CLEAN_hash_to_point_vartime(&sc, w->hm, 9);   /* message and key are public */
   if (PQCLEAN_FALCONPADDED512_CLEAN_verify_raw(w->hm, w->s2, w->h, 9, w->tmp.b)) r = 0;
out:
   free(w);
   return r;
}
