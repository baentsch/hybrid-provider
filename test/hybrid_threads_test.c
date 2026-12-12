/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Concurrency, fork and teardown stress test (issue #43).
 *
 * The provider is designed to keep no shared mutable runtime state: the
 * cede-to-default tables are per-instance and immutable after init, and
 * component sizes are compile-time constants. This test is the regression guard
 * for that — under TSan it must stay race-free:
 *
 *   1. independent   — N threads each run keygen+encaps+decaps and
 *                      keygen+sign+verify with their OWN keys on ONE shared
 *                      libctx, stressing the shared component-fetch/query paths.
 *   2. shared key    — many threads run operations concurrently against the SAME
 *                      key object, stressing concurrent reads of one key.
 *   3. load/unload   — N threads each load the provider into their OWN libctx,
 *                      operate, and unload, stressing concurrent init/teardown
 *                      of the per-instance cede state.
 *   4. fork+operate  — fork() with the provider loaded, then operate in the
 *                      child, proving post-fork state is usable.
 *
 * The signature work runs only where SIG_ALG is served (not below OpenSSL 3.2,
 * where the provider serves the hybrid KEMs only); the test says so when it is not.
 *
 * Meant to be run under AddressSanitizer (the sanitize CI leg) and
 * ThreadSanitizer (the tsan CI leg). Uses only the public EVP/provider API.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "prov_util.h"     /* hybrid_test_peers (parsing only; no tracked loads here) */
#include "avail_util.h"    /* hybrid_test_unavailable */

/* Algorithms exercised. The PQ halves come from the default provider where it
 * has native ML-KEM/ML-DSA (OpenSSL >= 3.5) and from the peer providers
 * (HYBRID_TEST_EXP_PEERS) below that. */
#define KEM_ALG "X25519MLKEM768"
#define SIG_ALG "p256_mldsa44"

#define N_THREADS 8
#define N_ITERS   24

static const char *module_path;   /* OPENSSL_MODULES, for per-thread libctxs */
/* SIG_ALG, or NULL where it is not served (below OpenSSL 3.2 the provider
 * serves no hybrid signature): then every phase runs its KEM work only. */
static const char *sig_alg;

/* The providers load_providers() loaded into one libctx. */
typedef struct {
    OSSL_PROVIDER *hybrid;      /* the provider under test */
    OSSL_PROVIDER *comp[1 + HYBRID_TEST_LIST_MAX]; /* default, [peers] */
    int n;                      /* entries used in comp[] */
} PROVS;

#if OPENSSL_VERSION_NUMBER < 0x30500000L
/*
 * Below 3.5 every libctx here also holds the peer providers, whose instances
 * may share process-wide state that each one's init and teardown modify. This test guards
 * THIS provider; concurrent init/teardown of a component provider is outside
 * its scope, so below 3.5 the component loads and the component unloads +
 * libctx free run under comp_lock. The hybrid provider's own load and unload
 * stay outside it, concurrent. From 3.5 on (no peers) the lock is a
 * no-op and everything runs concurrently.
 */
static pthread_mutex_t comp_lock = PTHREAD_MUTEX_INITIALIZER;
# define COMP_LOCK()    pthread_mutex_lock(&comp_lock)
# define COMP_UNLOCK()  pthread_mutex_unlock(&comp_lock)
#else
# define COMP_LOCK()    ((void)0)
# define COMP_UNLOCK()  ((void)0)
#endif

/* Unload pv's providers (hybrid first), then free libctx. Unloading drops the
 * load references, so the teardowns run here. NULL-safe. */
static void release_providers(OSSL_LIB_CTX *libctx, PROVS *pv)
{
    OSSL_PROVIDER_unload(pv->hybrid);
    pv->hybrid = NULL;
    COMP_LOCK();
    while (pv->n > 0)
        OSSL_PROVIDER_unload(pv->comp[--pv->n]);
    OSSL_LIB_CTX_free(libctx);
    COMP_UNLOCK();
}

/*
 * Load the providers a worker needs into `libctx`: the hybrid provider under
 * test, the default provider for the classical halves, and — on OpenSSL < 3.5,
 * where the default provider has no native ML-KEM/ML-DSA — the peer providers
 * for the PQ halves. Returns 1 iff default + hybrid load.
 *
 * The peers are loaded only where needed, by design: this is a regression guard
 * for THIS provider's thread/fork/teardown safety. Native ML-KEM/ML-DSA landed in
 * the default provider in 3.5, so on >= 3.5 the PQ halves come from it and
 * no peer is loaded — the guard then exercises just the default and
 * hybrid providers, keeping it focused on the code under test.
 *
 * Every handle goes to `pv`, for release_providers() to unload before it frees
 * the libctx. OpenSSL defers a provider's teardown while a load-reference is
 * held, so unloading is what makes the teardowns actually run at libctx free —
 * concurrently in the load/unload leg (test 3), which is the coverage that leg
 * exists for — and what leaves nothing for LeakSanitizer to report. A thread
 * only ever releases its own libctx. (Not prov_util.h: its tracker is
 * single-threaded, and test 3 loads from worker threads.)
 */
static int load_providers(OSSL_LIB_CTX *libctx, PROVS *pv)
{
    int ok;

    pv->hybrid = NULL;
    pv->n = 0;
    if (module_path != NULL)
        OSSL_PROVIDER_set_default_search_path(libctx, module_path);
    COMP_LOCK();
    ok = (pv->comp[pv->n] = OSSL_PROVIDER_load(libctx, HYBRID_TEST_PLATFORM))
         != NULL;
    if (ok)
        pv->n++;
#if OPENSSL_VERSION_NUMBER < 0x30500000L
    {
        HYBRID_TEST_LIST l;
        size_t i;

        hybrid_test_roles_list(HYBRID_TEST_EXP, &l);                      /* PQ halves; native >= 3.5 */
        for (i = 0; ok && i < l.n; i++)
            if ((pv->comp[pv->n] = OSSL_PROVIDER_load(libctx, l.name[i]))
                    != NULL)
                pv->n++;
    }
#endif
    COMP_UNLOCK();
    ERR_clear_error();
    return ok
        && (pv->hybrid = OSSL_PROVIDER_load(libctx, HYBRID_TEST_PROV)) != NULL;
}

static int sig_sign_verify(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                           const unsigned char *msg, size_t msglen);
static int kem_encap_decap(OSSL_LIB_CTX *libctx, EVP_PKEY *key);

/* keygen -> encaps -> decaps on `alg`; shared secrets must match. */
static int do_kem(OSSL_LIB_CTX *libctx, const char *alg)
{
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ct = NULL, *ss1 = NULL, *ss2 = NULL;
    size_t ctlen = 0, ss1len = 0, ss2len = 0;
    int ret = 0;

    if ((gctx = EVP_PKEY_CTX_new_from_name(libctx, alg,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_keygen_init(gctx) <= 0
            || EVP_PKEY_keygen(gctx, &key) <= 0)
        goto err;

    if ((ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
            || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss1len) <= 0)
        goto err;
    if ((ct = OPENSSL_malloc(ctlen)) == NULL
            || (ss1 = OPENSSL_malloc(ss1len)) == NULL
            || EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss1, &ss1len) <= 0)
        goto err;

    if ((dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
            || EVP_PKEY_decapsulate(dctx, NULL, &ss2len, ct, ctlen) <= 0)
        goto err;
    if ((ss2 = OPENSSL_malloc(ss2len)) == NULL
            || EVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen) <= 0)
        goto err;

    ret = (ss1len == ss2len && memcmp(ss1, ss2, ss1len) == 0);

err:
    OPENSSL_free(ct);
    OPENSSL_free(ss1);
    OPENSSL_free(ss2);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    return ret;
}

/* Encapsulate to a pre-existing public key, then decapsulate with it. */
static int kem_encap_decap(OSSL_LIB_CTX *libctx, EVP_PKEY *key)
{
    EVP_PKEY_CTX *ectx = NULL, *dctx = NULL;
    unsigned char *ct = NULL, *ss1 = NULL, *ss2 = NULL;
    size_t ctlen = 0, ss1len = 0, ss2len = 0;
    int ret = 0;

    if ((ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
            || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss1len) <= 0)
        goto err;
    if ((ct = OPENSSL_malloc(ctlen)) == NULL
            || (ss1 = OPENSSL_malloc(ss1len)) == NULL
            || EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss1, &ss1len) <= 0)
        goto err;
    if ((dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
            || (ss2 = OPENSSL_malloc(ss1len)) == NULL
            || (ss2len = ss1len,
                EVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen) <= 0))
        goto err;
    ret = (ss1len == ss2len && memcmp(ss1, ss2, ss1len) == 0);

err:
    OPENSSL_free(ct);
    OPENSSL_free(ss1);
    OPENSSL_free(ss2);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    return ret;
}

/* keygen -> sign -> verify on `alg`. */
static int do_sig(OSSL_LIB_CTX *libctx, const char *alg)
{
    static const unsigned char msg[] = "hybrid-provider concurrency test";
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    int ret = 0;

    if (alg == NULL)
        return 1;                       /* no signature served here */
    if ((gctx = EVP_PKEY_CTX_new_from_name(libctx, alg,
                                           HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_keygen_init(gctx) <= 0
            || EVP_PKEY_keygen(gctx, &key) <= 0)
        goto err;
    ret = sig_sign_verify(libctx, key, msg, sizeof(msg) - 1);

err:
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(gctx);
    return ret;
}

/* Sign then verify `msg` with an existing key. */
static int sig_sign_verify(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                           const unsigned char *msg, size_t msglen)
{
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ret = 0;

    if ((sctx = EVP_MD_CTX_new()) == NULL
            || EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx, NULL, key,
                                     NULL) <= 0
            || EVP_DigestSign(sctx, NULL, &siglen, msg, msglen) <= 0
            || (sig = OPENSSL_malloc(siglen)) == NULL
            || EVP_DigestSign(sctx, sig, &siglen, msg, msglen) <= 0)
        goto err;

    if ((vctx = EVP_MD_CTX_new()) == NULL
            || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx, NULL, key,
                                       NULL) <= 0
            || EVP_DigestVerify(vctx, sig, siglen, msg, msglen) <= 0)
        goto err;
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    return ret;
}

/* ---------------------------------------------------------------- test 1 --- */

struct shared_arg {
    OSSL_LIB_CTX *libctx;
    atomic_int failures;
};

static void *independent_worker(void *v)
{
    struct shared_arg *a = v;
    int i;

    for (i = 0; i < N_ITERS; i++) {
        if (!do_kem(a->libctx, KEM_ALG) || !do_sig(a->libctx, sig_alg)) {
            atomic_fetch_add(&a->failures, 1);
            return NULL;
        }
    }
    return NULL;
}

static int test_independent(OSSL_LIB_CTX *libctx)
{
    pthread_t t[N_THREADS];
    struct shared_arg a = { libctx, 0 };
    int i, ok = 1;

    for (i = 0; i < N_THREADS; i++)
        if (pthread_create(&t[i], NULL, independent_worker, &a) != 0)
            ok = 0;
    for (i = 0; i < N_THREADS; i++)
        pthread_join(t[i], NULL);
    return ok && a.failures == 0;
}

/* ---------------------------------------------------------------- test 2 --- */

struct sharedkey_arg {
    OSSL_LIB_CTX *libctx;
    EVP_PKEY *kem_key;      /* one object, used by every thread */
    EVP_PKEY *sig_key;
    const unsigned char *msg;
    size_t msglen;
    atomic_int failures;
};

static void *sharedkey_worker(void *v)
{
    struct sharedkey_arg *a = v;
    int i;

    /* All threads hit the same key objects concurrently, reading the same
     * immutable component EVP_PKEYs and constant sizes. */
    for (i = 0; i < N_ITERS; i++) {
        if (!kem_encap_decap(a->libctx, a->kem_key)
                || (a->sig_key != NULL
                    && !sig_sign_verify(a->libctx, a->sig_key, a->msg,
                                        a->msglen))) {
            atomic_fetch_add(&a->failures, 1);
            return NULL;
        }
    }
    return NULL;
}

static int test_shared_key(OSSL_LIB_CTX *libctx)
{
    static const unsigned char msg[] = "shared-key concurrency";
    pthread_t t[N_THREADS];
    struct sharedkey_arg a;
    EVP_PKEY_CTX *gk = NULL, *gs = NULL;
    int i, ok = 0;

    memset(&a, 0, sizeof(a));
    a.libctx = libctx;
    a.msg = msg;
    a.msglen = sizeof(msg) - 1;

    /* Generate the shared keys, then hand the same objects to every thread. */
    if ((gk = EVP_PKEY_CTX_new_from_name(libctx, KEM_ALG,
                                         HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_keygen_init(gk) <= 0
            || EVP_PKEY_keygen(gk, &a.kem_key) <= 0)
        goto err;
    if (sig_alg != NULL
            && ((gs = EVP_PKEY_CTX_new_from_name(libctx, sig_alg,
                                                 HYBRID_TEST_PROPQ)) == NULL
                || EVP_PKEY_keygen_init(gs) <= 0
                || EVP_PKEY_keygen(gs, &a.sig_key) <= 0))
        goto err;

    ok = 1;
    for (i = 0; i < N_THREADS; i++)
        if (pthread_create(&t[i], NULL, sharedkey_worker, &a) != 0)
            ok = 0;
    for (i = 0; i < N_THREADS; i++)
        pthread_join(t[i], NULL);
    ok = ok && a.failures == 0;

err:
    EVP_PKEY_free(a.kem_key);
    EVP_PKEY_free(a.sig_key);
    EVP_PKEY_CTX_free(gk);
    EVP_PKEY_CTX_free(gs);
    return ok;
}

/* ---------------------------------------------------------------- test 3 --- */

static void *loadunload_worker(void *v)
{
    atomic_int *failures = v;
    int i;

    for (i = 0; i < 6; i++) {
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        PROVS pv = { NULL, { NULL }, 0 };
        int ok = 0;

        if (libctx != NULL && load_providers(libctx, &pv))
            ok = do_kem(libctx, KEM_ALG);
        release_providers(libctx, &pv);   /* teardowns run here */
        if (!ok)
            atomic_fetch_add(failures, 1);
    }
    return NULL;
}

static int test_load_unload(void)
{
    pthread_t t[N_THREADS];
    atomic_int failures = 0;
    int i, ok = 1;

    for (i = 0; i < N_THREADS; i++)
        if (pthread_create(&t[i], NULL, loadunload_worker, &failures) != 0)
            ok = 0;
    for (i = 0; i < N_THREADS; i++)
        pthread_join(t[i], NULL);
    return ok && failures == 0;
}

/* ---------------------------------------------------------------- test 4 --- */

/* Fork with the provider loaded, then operate in the child. Proves the shared
 * state inherited across fork() is usable (no lock left held, no stale cache).
 * The child uses its OWN libctx to avoid touching the parent's providers. */
static int test_fork(void)
{
    pid_t pid = fork();

    if (pid < 0)
        return 0;                       /* fork failed: cannot run this leg */

    if (pid == 0) {
        /* Child: independent libctx, do real work, exit 0 on success. */
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        PROVS pv = { NULL, { NULL }, 0 };
        int ok = 0;

        if (libctx != NULL) {
            if (load_providers(libctx, &pv))
                ok = do_kem(libctx, KEM_ALG) && do_sig(libctx, sig_alg);
            release_providers(libctx, &pv);
        }
        _exit(ok ? 0 : 1);
    }

    {   /* Parent: reap and report the child's verdict. */
        int status = 0;

        if (waitpid(pid, &status, 0) != pid)
            return 0;
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
}

/* --------------------------------------------------------------- harness --- */

static int run(const char *name, int result, int *fails)
{
    printf("  %-28s ... %s\n", name, result ? "PASS" : "FAIL");
    if (!result) {
        (*fails)++;
        ERR_print_errors_fp(stderr);
    }
    return result;
}

int main(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    PROVS pv = { NULL, { NULL }, 0 };
    int fails = 0;

    module_path = getenv("OPENSSL_MODULES");

    printf("hybrid-provider thread/fork/teardown stress test\n");
    printf("================================================\n");

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL || !load_providers(libctx, &pv)) {
        fprintf(stderr, "provider load failed\n");
        ERR_print_errors_fp(stderr);
        fails = 1;
        goto done;
    }
    {
        const char *why = hybrid_test_unavailable(libctx, libctx, SIG_ALG);

        sig_alg = why == NULL ? SIG_ALG : NULL;
        if (why != NULL)
            printf("  NOTE: %s %s: KEM work only\n", SIG_ALG, why);
        ERR_clear_error();
    }

    run("independent threads", test_independent(libctx), &fails);
    run("shared-key threads", test_shared_key(libctx), &fails);
    run("concurrent load/unload", test_load_unload(), &fails);
    run("fork then operate", test_fork(), &fails);

done:
    release_providers(libctx, &pv);   /* teardowns run here */

    printf("================================================\n");
    printf("%s\n", fails == 0 ? "ALL PASS" : "FAILURES");
    return fails == 0 ? 0 : 1;
}
