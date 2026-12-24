#!/bin/bash
# OpenSSL FIPS + ASan build; PoC against three rand_lib.c variants with a POC_WINDOW delay
# between the provider-pointer copy and the call (test-only, -DPOC_WINDOW).
set -u
cd "$(dirname "$0")" || exit 1
mkdir -p log
cd src || exit 1
./Configure linux-x86_64 enable-fips no-asm -DPURIFY -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -DPOC_WINDOW -g -O0 -fno-omit-frame-pointer -fsanitize=address > ../log/configure.log 2>&1 || { echo "configure failed"; exit 1; }
make clean > /dev/null 2>&1
make -j"$(nproc)" > ../log/build-full.log 2>&1 || { tail -30 ../log/build-full.log; echo "full build failed"; exit 1; }
./apps/openssl fipsinstall -out fipsmodule.cnf -module providers/fips.so > ../log/fipsinstall.log 2>&1 || { echo "fipsinstall failed"; exit 1; }
cp ../openssl-fips.cnf .
gcc -O0 -g -fsanitize=address -fno-omit-frame-pointer -I include ../poc_random_provider_race.c -L . -lcrypto -lpthread -ldl -o ../poc > ../log/poc-build.log 2>&1 || { echo "poc build failed"; exit 1; }
for V in cand a b; do
  cp ../variants/$V.c crypto/rand/rand_lib.c
  make -j"$(nproc)" > ../log/build-$V.log 2>&1 || { echo "build $V failed"; continue; }
  for rep in 1 2; do
    LD_LIBRARY_PATH=. OPENSSL_MODULES=providers ASAN_OPTIONS=detect_leaks=0 ../poc 4 openssl-fips.cnf > ../log/poc-$V-$rep.log 2>&1
    rc=$?
    echo "variant=$V rep=$rep exit=$rc asan_errors=$(grep -c 'ERROR: AddressSanitizer' ../log/poc-$V-$rep.log) heap_uaf=$(grep -c 'heap-use-after-free' ../log/poc-$V-$rep.log)"
  done
done
echo "done"
