set -u
ROOT=$PWD
./Configure linux-x86_64 enable-fips no-asm -fsanitize=thread -g -O1 > cfg.log 2>&1 && make -j4 > build.log 2>&1 || { tail -30 build.log; cat cfg.log | tail -10; exit 1; }
cd uaf31699m
LD_LIBRARY_PATH=$ROOT OPENSSL_MODULES=$ROOT/providers $ROOT/apps/openssl fipsinstall -out fipsmodule.cnf -module $ROOT/providers/fips.so > fi.log 2>&1 || { cat fi.log; exit 1; }
gcc -g -O1 -fsanitize=thread -I $ROOT/include -I $ROOT poc.c -L $ROOT -lcrypto -lpthread -ldl -o poc > pc.log 2>&1 || { cat pc.log; exit 1; }
for rep in 1 2; do
  LD_LIBRARY_PATH=$ROOT OPENSSL_MODULES=$ROOT/providers ./poc 4 openssl-fips.cnf > run$rep.log 2>&1; rc=$?
  echo "rep=$rep exit=$rc tsan_warnings=$(grep -c 'WARNING: ThreadSanitizer' run$rep.log) rand_lib_refs=$(grep -c 'rand_lib.c' run$rep.log)"
done
grep -m3 -A4 'WARNING: ThreadSanitizer' run1.log || true
cd $ROOT && make test TESTS='test_rand* test_drbg*' > test.log 2>&1; echo "make_test_exit=$?"; grep -E "^Result|Failed|PASS|FAIL" test.log | tail -8
