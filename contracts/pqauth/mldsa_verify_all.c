/* ML-DSA-44, ML-DSA-65 and ML-DSA-87 verification only, from mldsa-native v2.0.0 (Apache-2.0 OR ISC OR MIT), for an
 * Antelope contract (CDT 4.1.1, WebAssembly). No assembly, no randomness, no signing or key generation.
 * Large buffers go to the contract heap: an Antelope contract keeps a small stack (initialised data must sit in the
 * first 64 KiB of linear memory, and CDT puts the stack below it). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Verification touches only public data (key, signature, message), so a plain memset is enough here;
 * WebAssembly has no inline-asm compiler barrier for mldsa-native's own zeroize. */
#define MLD_CONFIG_CUSTOM_ZEROIZE
static inline void mld_zeroize(void *ptr, size_t len) { memset(ptr, 0, len); }

#define MLD_CONFIG_NO_ASM
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)malloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) free(v)

#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
