#!/bin/bash
# Build pqauth (and the pqecho test contract) with CDT 4.1.1.
# Needs mldsa-native v2.0.0 (Apache-2.0 OR ISC OR MIT) for ML-DSA verification:
#   curl -sSLf https://github.com/pq-code-package/mldsa-native/archive/refs/tags/v2.0.0.tar.gz | tar xz -C /tmp
# Falcon verification: falcon512/ and falcon1024/ hold PQClean falcon-padded-{512,1024}/clean's codec.c, common.c,
# vrfy.c, inner.h, fpr.h (MIT, see their LICENSE); fips202.h (SHAKE256) is shared.
# Usage: MLDSA=/tmp/mldsa-native-2.0.0 ./build.sh     (cdt-cc, cdt-cpp, cdt-ld on PATH)
set -euo pipefail
cd "$(dirname "$0")"
MLDSA=${MLDSA:?set MLDSA to the mldsa-native-2.0.0 folder}
cdt-cc -O3 -c -I "$MLDSA/mldsa" mldsa_verify_all.c -o mldsa.o
cdt-cc -O3 -c keccak.c -o keccak.o
cdt-cc -O3 -I . -c falcon512_verify.c -o falcon512.o
cdt-cc -O3 -I . -c falcon1024_verify.c -o falcon1024.o
cdt-cpp -O3 -abigen -abigen_output=pqauth.abi -contract pqauth -c pqauth.cpp -o pqauth.o
cdt-ld pqauth.o mldsa.o keccak.o falcon512.o falcon1024.o -o pqauth.wasm
cdt-cpp -O3 -abigen -contract pqecho pqecho.cpp -o pqecho.wasm
ls -la pqauth.wasm pqauth.abi pqecho.wasm pqecho.abi
