/*
 * poc_random_provider_race.c
 *
 * Proof of concept for the data race on
 *   RAND_GLOBAL.random_provider   (crypto/rand/rand_lib.c)
 * reported in https://github.com/openssl/openssl/issues/31699
 *
 * Background
 * ----------
 * RAND_bytes_ex() / RAND_priv_bytes_ex() take a lock-free fast path:
 *
 *     if (dgbl->random_provider != NULL)
 *         return ossl_provider_random_bytes(dgbl->random_provider, ...);
 *
 * dgbl->random_provider is a borrowed OSSL_PROVIDER* for which the RAND layer
 * deliberately holds no provider reference. It is written, also lock-free, from
 * the provider (de)activation path
 * (provider_core.c provider_activate/provider_deactivate, which call the rand
 * hooks *before* taking the provider store lock):
 *
 *     ossl_rand_check_random_provider_on_load()   -> dgbl->random_provider = prov
 *     ossl_rand_check_random_provider_on_unload() -> dgbl->random_provider = NULL
 *
 * Only providers that export random_bytes take those hooks. Among the in-tree
 * providers used by this reproducer, that is the FIPS provider (fipsprov.c).
 * Because the rand layer holds no reference on the provider (see the comment at
 * rand_lib.c:974..984), provider lifetime is also a concern, but this harness
 * demonstrates the data race and NULL-deref crash rather than a UAF.
 *
 * This PoC loads the FIPS provider (auto-installing the pointer) and then has a
 * "churn" thread repeatedly load+unload FIPS while "reader" threads call
 * RAND_bytes_ex().
 *
 * Build OpenSSL with a sanitizer, then this program against it.  From a clean
 * source tree:
 *
 *   # one-time FIPS self-test config (regenerate after every rebuild)
 *   ./Configure linux-x86_64 enable-fips no-asm -DPURIFY \
 *       -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -g -fno-omit-frame-pointer \
 *       -fsanitize=thread -O1 && make -j$(nproc)
 *   LD_LIBRARY_PATH=. ./apps/openssl fipsinstall -out fipsmodule.cnf \
 *       -module providers/fips.so
 *
 *   # data race (definitive).  setarch -R works around the gcc libtsan
 *   # "unexpected memory mapping" issue on kernel 6.x / Ubuntu 24.04:
 *   gcc -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
 *       poc_random_provider_race.c -I include -L . -lcrypto -lpthread -ldl -o poc
 *   setarch x86_64 -R env LD_LIBRARY_PATH=. OPENSSL_MODULES=providers \
 *       TSAN_OPTIONS=halt_on_error=0 ./poc 4 openssl-fips.cnf
 *     -> "data race" Read rand_lib.c:429 (RAND_bytes_ex)
 *                 vs Write rand_lib.c:1103 (ossl_rand_check_random_provider_on_unload)
 *
 *   # NULL-deref crash via the double-read (read field at 429, unload NULLs it,
 *   # re-read NULL at 430, ossl_provider_random_bytes(NULL)).  Needs -O0 so the
 *   # compiler does NOT coalesce the two loads into one:
 *   (rebuild OpenSSL with ... -fsanitize=address -O0 ...)
 *   gcc -O0 -g -fsanitize=address -fno-omit-frame-pointer \
 *       poc_random_provider_race.c -I include -L . -lcrypto -lpthread -ldl -o poc
 *   LD_LIBRARY_PATH=. OPENSSL_MODULES=providers ASAN_OPTIONS=detect_leaks=0 \
 *       ./poc 12 openssl-fips.cnf
 *     -> SEGV in ossl_provider_random_bytes (provider_core.c:1904)
 *        <- RAND_bytes_ex (rand_lib.c:430); faulting address 0x98 = &prov->random_bytes
 *
 * Notes
 * -----
 *  - Only the FIPS provider exports random_bytes (fipsprov.c), so it is the only
 *    in-tree provider whose load/unload takes the rand (de)activation hooks;
 *    the "default" provider does NOT exercise this path.
 *  - This harness keeps FIPS resident via the config so the churn can toggle the
 *    pointer; it therefore demonstrates the data race and the NULL-deref crash,
 *    NOT the use-after-free.  A freed-provider dereference remains a plausible
 *    lifetime concern, but it needs a harness that drops the last reference or
 *    a more detailed provider lifetime audit. That is not provided here.
 *
 * Usage: ./poc [seconds] [openssl-fips.cnf]   (defaults: 5, openssl-fips.cnf)
 */
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/conf.h>
#include <openssl/err.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static OSSL_LIB_CTX *g_ctx;
static const char   *g_prov = "fips";
static atomic_int    g_stop = 0;
static atomic_long   g_reads = 0;

static void msleep(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static void *reader_main(void *arg)
{
    (void)arg;
    unsigned char buf[64];

    while (!atomic_load(&g_stop)) {
        /* Lock-free read(s) of dgbl->random_provider on the RNG fast path. */
        (void)RAND_bytes_ex(g_ctx, buf, sizeof(buf), 0);
        atomic_fetch_add(&g_reads, 1);
    }
    return NULL;
}

static void *churn_main(void *arg)
{
    (void)arg;
    while (!atomic_load(&g_stop)) {
        OSSL_PROVIDER *p = OSSL_PROVIDER_load(g_ctx, g_prov);
        if (p != NULL) {
            /* load  -> ossl_rand_check_random_provider_on_load()  sets the ptr
             * unload -> ossl_rand_check_random_provider_on_unload() clears it,
             *           and may free the provider under a concurrent reader.
             * A brief spin keeps dgbl->random_provider non-NULL long enough for
             * reader threads to hit the fast path and race the unload. */
            for (volatile int j = 0; j < 200; j++)
                ;
            OSSL_PROVIDER_unload(p);
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int secs = (argc > 1) ? atoi(argv[1]) : 5;
    const char *cfg = (argc > 2) ? argv[2] : "openssl-fips.cnf";
    int nread = 6, nchurn = 1, i;
    pthread_t rt[64], ct[64];

    g_ctx = OSSL_LIB_CTX_new();
    if (g_ctx == NULL) {
        fprintf(stderr, "OSSL_LIB_CTX_new failed\n");
        return 2;
    }

    /* Load FIPS (+base) via config.  A fresh libctx defaults
     * RAND_GLOBAL.random_provider_name to "fips" (ossl_rand_ctx_new), so
     * activating the FIPS provider runs ossl_rand_check_random_provider_on_load()
     * and auto-installs dgbl->random_provider = fips. */
    if (OSSL_LIB_CTX_load_config(g_ctx, cfg) != 1) {
        fprintf(stderr, "OSSL_LIB_CTX_load_config(%s) failed:\n", cfg);
        ERR_print_errors_fp(stderr);
        return 2;
    }

    fprintf(stderr, "FIPS wired as randomness source; churning for %d s "
                    "(%d readers, %d churners)...\n", secs, nread, nchurn);

    for (i = 0; i < nchurn; i++)
        pthread_create(&ct[i], NULL, churn_main, NULL);
    for (i = 0; i < nread; i++)
        pthread_create(&rt[i], NULL, reader_main, NULL);

    for (i = 0; i < secs * 10 && !atomic_load(&g_stop); i++)
        msleep(100);
    atomic_store(&g_stop, 1);

    for (i = 0; i < nchurn; i++)
        pthread_join(ct[i], NULL);
    for (i = 0; i < nread; i++)
        pthread_join(rt[i], NULL);

    OSSL_LIB_CTX_free(g_ctx);
    fprintf(stderr, "done. ~%ld RAND_bytes_ex() calls.\n",
            atomic_load(&g_reads));
    return 0;
}
