#!/bin/bash
# OpenSSL FIPS + ASan build; PoC against three rand_lib.c variants with a POC_WINDOW delay
# between the provider-pointer copy and the call (test-only, -DPOC_WINDOW).
set -u
D=$(cd "$(dirname "$0")" && pwd)
R=$(cd "$D/.." && pwd)
mkdir -p "$D/log"
cd "$R" || exit 1
./Configure linux-x86_64 enable-fips no-asm -DPURIFY -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -DPOC_WINDOW -g -O0 -fno-omit-frame-pointer -fsanitize=address > $D/log/configure.log 2>&1 || { echo "configure failed"; exit 1; }
make clean > /dev/null 2>&1
make -j"$(nproc)" > $D/log/build-full.log 2>&1 || { tail -30 $D/log/build-full.log; echo "full build failed"; exit 1; }
ls -la "$R"/*.so* "$R"/*.a > $D/log/libs-after-build.txt 2>&1
make -j"$(nproc)" build_libs > $D/log/build-libs.log 2>&1 || { echo "build_libs failed"; tail -30 $D/log/build-libs.log; exit 1; }
ls -la "$R"/*.so* >> $D/log/libs-after-build.txt 2>&1
LD_LIBRARY_PATH="$R" "$R/apps/openssl" fipsinstall -out fipsmodule.cnf -module providers/fips.so > $D/log/fipsinstall.log 2>&1 || { echo "fipsinstall failed"; cat $D/log/fipsinstall.log; cat $D/log/libs-after-build.txt; ls -la providers/ | head -30; exit 1; }
cp $D/openssl-fips.cnf .
gcc -O0 -g -fsanitize=address -fno-omit-frame-pointer -I include $D/poc_random_provider_race.c -L . -lcrypto -lpthread -ldl -o $D/poc > $D/log/poc-build.log 2>&1 || { echo "poc build failed"; exit 1; }
for V in cand a b; do
  cp $D/variants/$V.c crypto/rand/rand_lib.c
  make -j"$(nproc)" > $D/log/build-$V.log 2>&1 || { echo "build $V failed"; continue; }
  for rep in 1 2; do
    LD_LIBRARY_PATH=. OPENSSL_MODULES=providers ASAN_OPTIONS=detect_leaks=0 $D/poc 4 openssl-fips.cnf > $D/log/poc-$V-$rep.log 2>&1
    rc=$?
    echo "variant=$V rep=$rep exit=$rc asan_errors=$(grep -c 'ERROR: AddressSanitizer' $D/log/poc-$V-$rep.log) heap_uaf=$(grep -c 'heap-use-after-free' $D/log/poc-$V-$rep.log)"
  done
done
echo "done"
