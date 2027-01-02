/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * When a cnf-declared hybrid KEM ("define-kem", issue #112) learns the sizes
 * of its components, and from which provider:
 *
 *   - loading the provider generates no key. A component's key generation may
 *     need a random generator that is not up while the config is still loading,
 *     and liboqs ends the process when it has none;
 *   - the first key made or imported finds the sizes, once, whatever number of
 *     threads get there first; a failure is reported and can be retried;
 *   - a declaration's own algN-propquery decides where its components come
 *     from, for the sizes and for the keys;
 *   - a declaration is refused when no "default" provider is there to check its
 *     name against, or when a component has no KEM though it is declared one;
 *   - it is refused, too, when a component is the same algorithm as a declared
 *     name: its lookup could then come back to this provider, during a first
 *     use and for ever.
 *
 * The components come from two stub providers built into this test. They count
 * the keys they generate and serve one algorithm name with different sizes, so
 * nothing here depends on an installed provider but OpenSSL's own.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "hybrid_prov.h"
#include "prov_util.h"
#include "key_util.h"
#include "log_util.h"

static int passed, failed;

static void check(int ok, const char *what)
{
    printf("  %s ... %s\n", what, ok ? "PASS" : "FAIL");
    if (ok) {
        passed++;
    } else {
        failed++;
        ERR_print_errors_fp(stdout);
    }
    ERR_clear_error();
}

/* --- the stub component providers ----------------------------------------- */

#define STUB_SMALL      "stub-small"
#define STUB_LARGE      "stub-large"
/* Both serve these: KEYMGMT and KEM. */
#define STUB_KEM_NAME   "STUB-KEM"
#define STUB_ALIAS      "STUB-ALIAS"    /* another name of STUB_KEM_NAME */
#define STUB_KEM2       "STUB-KEM-2"
#define STUB_KEY_ONLY   "STUB-KEY-ONLY" /* KEYMGMT, but no KEM */
#define STUB_SMALL_PUB  40
#define STUB_LARGE_PUB  72
#define STUB_CT         24
#define STUB_SS         16
#define STUB_SS_BYTE    0x5a
#define STUB_SECURITY_BITS 128          /* any, but one must be reported */
#define X25519_LEN      32              /* RFC 7748: public key and secret */
/* How long a stub key generation takes: threads released together then all
 * arrive while the first one is still finding the sizes. */
#define STUB_GEN_USEC   20000

static atomic_int stub_gens;            /* keys generated so far */
static atomic_int stub_gen_fails;       /* 1: key generation fails */
/* How many more times the stubs say what they serve, as a provider whose token
 * is pulled out. STUB_STEADY: always, and OpenSSL may remember the answer. */
#define STUB_STEADY     (-1)
static atomic_int stub_answers = STUB_STEADY;

typedef struct {
    size_t publen;
    int keeps_private;          /* never hands the private key out, as a token */
} STUB_KEY;

static const STUB_KEY stub_small = { STUB_SMALL_PUB, 0 };
static const STUB_KEY stub_large = { STUB_LARGE_PUB, 1 };

/* A key is only its description: a copy of the provider context, which is
 * also what the generation context is. */
static void *stub_key_new(void *provctx)
{
    return OPENSSL_memdup(provctx, sizeof(STUB_KEY));
}

static void *stub_gen_init(void *provctx, int selection,
                           const OSSL_PARAM params[])
{
    return stub_key_new(provctx);
}

static void *stub_gen(void *gctx, OSSL_CALLBACK *cb, void *cbarg)
{
    atomic_fetch_add(&stub_gens, 1);
    usleep(STUB_GEN_USEC);
    return atomic_load(&stub_gen_fails) ? NULL : stub_key_new(gctx);
}

static void stub_free(void *p)
{
    OPENSSL_free(p);
}

static int stub_key_has(const void *key, int selection)
{
    return 1;
}

static int stub_key_get(void *key, OSSL_PARAM params[])
{
    static const unsigned char zero[STUB_LARGE_PUB];
    static const char *const names[] = {
        OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY
    };
    const STUB_KEY *k = key;
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    size_t i;

    if (p != NULL && !OSSL_PARAM_set_int(p, (int)(8 * k->publen)))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, STUB_SECURITY_BITS))
        return 0;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        p = OSSL_PARAM_locate(params, names[i]);
        if (p == NULL)
            continue;
        if (k->keeps_private && strcmp(names[i], OSSL_PKEY_PARAM_PRIV_KEY) == 0) {
            ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
            return 0;
        }
        if (!OSSL_PARAM_set_octet_string(p, zero, k->publen))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *stub_key_gettable(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_END
    };
    return list;
}

static const OSSL_DISPATCH stub_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))stub_key_new },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))stub_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))stub_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))stub_free },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))stub_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))stub_key_has },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))stub_key_get },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))stub_key_gettable },
    { 0, NULL }
};

static int stub_kem_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return 1;
}

static int stub_encaps(void *ctx, unsigned char *ct, size_t *ctlen,
                       unsigned char *ss, size_t *sslen)
{
    if (ctlen != NULL)
        *ctlen = STUB_CT;
    if (sslen != NULL)
        *sslen = STUB_SS;
    if (ct != NULL) {
        memset(ct, 0, STUB_CT);
        memset(ss, STUB_SS_BYTE, STUB_SS);
    }
    return 1;
}

static int stub_decaps(void *ctx, unsigned char *ss, size_t *sslen,
                       const unsigned char *ct, size_t ctlen)
{
    *sslen = STUB_SS;
    if (ss != NULL)
        memset(ss, STUB_SS_BYTE, STUB_SS);
    return ctlen == STUB_CT;
}

static const OSSL_DISPATCH stub_kem[] = {
    { OSSL_FUNC_KEM_NEWCTX, (void (*)(void))stub_key_new },
    { OSSL_FUNC_KEM_FREECTX, (void (*)(void))stub_free },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))stub_kem_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))stub_encaps },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))stub_kem_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))stub_decaps },
    { 0, NULL }
};

#define STUB_TABLES(id, prov)                                                 \
    static const OSSL_ALGORITHM id##_keymgmts[] = {                           \
        { STUB_KEM_NAME ":" STUB_ALIAS, "provider=" prov, stub_keymgmt,       \
          NULL },                                                             \
        { STUB_KEM2, "provider=" prov, stub_keymgmt, NULL },                  \
        { STUB_KEY_ONLY, "provider=" prov, stub_keymgmt, NULL },              \
        { NULL, NULL, NULL, NULL }                                            \
    };                                                                        \
    static const OSSL_ALGORITHM id##_kems[] = {                               \
        { STUB_KEM_NAME ":" STUB_ALIAS, "provider=" prov, stub_kem, NULL },   \
        { STUB_KEM2, "provider=" prov, stub_kem, NULL },                      \
        { NULL, NULL, NULL, NULL }                                            \
    }
STUB_TABLES(small, STUB_SMALL);
STUB_TABLES(large, STUB_LARGE);

static const OSSL_ALGORITHM *stub_query(void *provctx, int op, int *no_cache)
{
    int big = provctx == &stub_large;

    *no_cache = atomic_load(&stub_answers) != STUB_STEADY;
    if (*no_cache && atomic_fetch_sub(&stub_answers, 1) <= 0) {
        atomic_store(&stub_answers, 0);
        return NULL;
    }
    if (op == OSSL_OP_KEYMGMT)
        return big ? large_keymgmts : small_keymgmts;
    return op != OSSL_OP_KEM ? NULL : big ? large_kems : small_kems;
}

static const OSSL_DISPATCH stub_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))stub_query },
    { 0, NULL }
};

static int stub_small_init(const OSSL_CORE_HANDLE *handle,
                           const OSSL_DISPATCH *in, const OSSL_DISPATCH **out,
                           void **provctx)
{
    *provctx = (void *)&stub_small;
    *out = stub_dispatch;
    return 1;
}

static int stub_large_init(const OSSL_CORE_HANDLE *handle,
                           const OSSL_DISPATCH *in, const OSSL_DISPATCH **out,
                           void **provctx)
{
    *provctx = (void *)&stub_large;
    *out = stub_dispatch;
    return 1;
}

/* --- the contexts tested -------------------------------------------------- */

#define EXP "exp-first-use"
#define DECLARE(name, comp1, more)                                            \
    name ".alg1 = " comp1 "\n" name ".alg1-is-kem = 1\n"                      \
    name ".alg2 = X25519\n" name ".alg2-is-kem = 0\n"                         \
    name ".combiner = concat\n" more

/*
 * A library context with both stubs, the default provider if `with_default`,
 * and this provider with `conf` in its config section. Resets the stub
 * counters before this provider loads. NULL, and a failed check, if any step
 * fails.
 */
static OSSL_LIB_CTX *stub_ctx(const char *conf, int with_default)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    FILE *f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_first_use");
    int ok = 0;

    if (f != NULL) {
        fprintf(f, "openssl_conf = c\n[c]\nproviders = p\n[p]\n"
                HYBRID_TEST_PROV " = h\n[h]\nmodule = %s/hybrid.so\n%s",
                hybrid_test_modules_dir(), conf);
        ok = fclose(f) == 0 && ctx != NULL
            && OSSL_PROVIDER_add_builtin(ctx, STUB_SMALL, stub_small_init)
            && OSSL_PROVIDER_add_builtin(ctx, STUB_LARGE, stub_large_init)
            && hybrid_test_load(ctx, STUB_SMALL) != NULL
            && hybrid_test_load(ctx, STUB_LARGE) != NULL
            && (!with_default || hybrid_test_load_platform(ctx) != NULL)
            && OSSL_LIB_CTX_load_config(ctx, cnf);
        atomic_store(&stub_gen_fails, 0);
        atomic_store(&stub_gens, 0);
        ok = ok && hybrid_test_load(ctx, HYBRID_TEST_PROV) != NULL;
        remove(cnf);
    }
    if (ok)
        return ctx;
    check(0, "setup: load the stubs and this provider");
    hybrid_test_libctx_free(ctx);
    return NULL;
}

static int served(OSSL_LIB_CTX *ctx, const char *alg)
{
    return hybrid_test_offers(ctx, alg, HYBRID_TEST_PROPQ);
}

/* The length of `k`'s raw public key, 0 if it cannot be read out. */
static size_t pub_len(EVP_PKEY *k)
{
    unsigned char buf[STUB_LARGE_PUB + X25519_LEN];
    size_t n = 0;

    return k != NULL
        && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, buf,
                                           sizeof(buf), &n) > 0 ? n : 0;
}

static int error_says(const char *text)
{
    const char *data;
    int flags, found = 0;

    while (ERR_get_error_all(NULL, NULL, NULL, &data, &flags) != 0)
        found |= (flags & ERR_TXT_STRING) != 0 && strstr(data, text) != NULL;
    return found;
}

/* --- tests ---------------------------------------------------------------- */

static void test_first_use(void)
{
    OSSL_LIB_CTX *ctx = stub_ctx("define-kem = " EXP "\n"
        DECLARE(EXP, STUB_KEM_NAME, EXP ".alg1-propquery = provider="
                STUB_SMALL "\n"), 1);
    EVP_PKEY *k;

    if (ctx == NULL)
        return;
    check(served(ctx, EXP), "the declared KEM is served after load");
    check(atomic_load(&stub_gens) == 0, "load generates no component key");

    atomic_store(&stub_gen_fails, 1);
    k = hybrid_test_keygen(ctx, EXP);
    check(k == NULL && error_says(STUB_KEM_NAME),
          "first use fails and names the component that cannot generate a key");
    EVP_PKEY_free(k);

    atomic_store(&stub_gen_fails, 0);
    atomic_store(&stub_gens, 0);
    k = hybrid_test_keygen(ctx, EXP);
    check(pub_len(k) == STUB_SMALL_PUB + X25519_LEN,
          "a failed first use can be retried: the key has both components");
    check(atomic_load(&stub_gens) == 2,
          "first use: one key for the sizes, one for the caller");
    check(k != NULL && hybrid_test_kem_agree(ctx, k, HYBRID_TEST_PROPQ, k,
                                             HYBRID_TEST_PROPQ),
          "encapsulate and decapsulate agree");
    EVP_PKEY_free(k);

    k = hybrid_test_keygen(ctx, EXP);
    check(k != NULL && atomic_load(&stub_gens) == 3,
          "the next key reuses the sizes");
    EVP_PKEY_free(k);
    hybrid_test_libctx_free(ctx);
}

/*
 * A component that does not hand out its private key, as one on a token: the
 * query for its size fails. Neither that error nor the clearing of it may show
 * in the queue of an application whose first use succeeds. (Not
 * hybrid_test_keygen: it clears the queue itself.)
 */
static void test_error_queue(void)
{
    static const char *const unrelated = "the application's own error";
    OSSL_LIB_CTX *ctx = stub_ctx("define-kem = " EXP "\n"
        DECLARE(EXP, STUB_KEM_NAME, EXP ".alg1-propquery = provider="
                STUB_LARGE "\n"), 1);
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *k = NULL;
    unsigned long err;
    int ok;

    if (ctx == NULL)
        return;
    ERR_raise_data(ERR_LIB_USER, ERR_R_INTERNAL_ERROR, "%s", unrelated);
    err = ERR_peek_last_error();
    ok = (g = EVP_PKEY_CTX_new_from_name(ctx, EXP, HYBRID_TEST_PROPQ)) != NULL
        && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_keygen(g, &k) > 0;
    check(ok && ERR_peek_last_error() == err && error_says(unrelated),
          "a first use that succeeds leaves the error queue as it was");
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(g);
    hybrid_test_libctx_free(ctx);
}

/* Each declaration takes its own propquery, else the provider-wide one. */
static void test_propquery(void)
{
    OSSL_LIB_CTX *ctx = stub_ctx(
        "alg1-propquery = provider=" STUB_SMALL "\n"
        "define-kem = " EXP "-own " EXP "-wide\n"
        DECLARE(EXP "-own", STUB_KEM_NAME, EXP "-own.alg1-propquery = provider="
                STUB_LARGE "\n")
        DECLARE(EXP "-wide", STUB_KEM_NAME, ""), 1);
    EVP_PKEY *k;

    if (ctx == NULL)
        return;
    k = hybrid_test_keygen(ctx, EXP "-own");
    check(pub_len(k) == STUB_LARGE_PUB + X25519_LEN,
          "own alg1-propquery decides over the provider-wide one");
    EVP_PKEY_free(k);
    k = hybrid_test_keygen(ctx, EXP "-wide");
    check(pub_len(k) == STUB_SMALL_PUB + X25519_LEN,
          "without one, the provider-wide alg1-propquery decides");
    EVP_PKEY_free(k);
    hybrid_test_libctx_free(ctx);
}

/* Threads that arrive here wait until all have. (A pthread_barrier, which not
 * every POSIX system has.) */
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t all_here;
    size_t missing;             /* threads still to come */
} START;

static void start_together(START *s)
{
    pthread_mutex_lock(&s->lock);
    if (--s->missing == 0)
        pthread_cond_broadcast(&s->all_here);
    while (s->missing > 0)
        pthread_cond_wait(&s->all_here, &s->lock);
    pthread_mutex_unlock(&s->lock);
}

/* A thread that makes one key. */
typedef struct {
    START *start;
    OSSL_LIB_CTX *ctx;
    const char *alg, *propq;
    size_t publen;              /* of the key it got, 0 if none */
} RACER;

static void *race_worker(void *arg)
{
    RACER *r = arg;
    EVP_PKEY *k;

    start_together(r->start);
    k = hybrid_test_keygen_from(r->ctx, r->alg, r->propq);
    r->publen = pub_len(k);
    EVP_PKEY_free(k);
    OPENSSL_thread_stop_ex(r->ctx);
    return NULL;
}

#define N_THREADS 8

/* Run r[n] together, n at most N_THREADS, and wait for them all. */
static void race(RACER *r, size_t n)
{
    START start = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, n };
    pthread_t t[N_THREADS];
    size_t i;

    for (i = 0; i < n; i++) {
        r[i].start = &start;
        if (pthread_create(&t[i], NULL, race_worker, &r[i]) != 0) {
            /* The others would wait for it for ever. */
            printf("FAIL: setup: cannot create %zu threads\n", n);
            exit(EXIT_FAILURE);
        }
    }
    for (i = 0; i < n; i++)
        pthread_join(t[i], NULL);
}

static void test_threads(void)
{
    RACER r[N_THREADS];
    OSSL_LIB_CTX *ctx = stub_ctx("define-kem = " EXP "\n"
        DECLARE(EXP, STUB_KEM_NAME, EXP ".alg1-propquery = provider="
                STUB_SMALL "\n"), 1);
    int i, good = 0;

    if (ctx == NULL)
        return;
    for (i = 0; i < N_THREADS; i++)
        r[i] = (RACER){ NULL, ctx, EXP, HYBRID_TEST_PROPQ, 0 };
    race(r, N_THREADS);
    for (i = 0; i < N_THREADS; i++)
        good += r[i].publen == STUB_SMALL_PUB + X25519_LEN;
    check(good == N_THREADS,
          "threads in a first use together all get complete keys");
    check(atomic_load(&stub_gens) == N_THREADS + 1,
          "and the sizes are found once");
    hybrid_test_libctx_free(ctx);
}

/* Prefer this provider for every fetch in a context, as an application that
 * lists it in default_properties does. */
#define PREFER_HYBRID "?" HYBRID_TEST_PROPQ

/* Two declarations, each a component of the other. */
#define MUTUAL DECLARE(STUB_KEM_NAME, STUB_KEM2, "")                          \
    STUB_KEM2 ".alg1 = X25519\n" STUB_KEM2 ".alg1-is-kem = 0\n"               \
    STUB_KEM2 ".alg2 = " STUB_KEM_NAME "\n" STUB_KEM2 ".alg2-is-kem = 1\n"    \
    STUB_KEM2 ".combiner = concat\n"
/* EXP has the component STUB_KEM_NAME, which is a declaration without fault. */
#define CHAIN DECLARE(EXP, STUB_KEM_NAME, "")                                 \
    DECLARE(STUB_KEM_NAME, STUB_KEM2,                                         \
            STUB_KEM_NAME ".alg1-propquery = provider=" STUB_LARGE "\n")

/* What the log says of a component that has a declared name. */
#define SAME_ALG "is the same algorithm as the declared name"

/*
 * A component that is the same algorithm as a declared name is refused, since
 * its lookup could come back to this provider: under any of its names, in any
 * case, and whatever the order of the list.
 */
static void test_declared_component(void)
{
    static const struct {
        const char *what, *conf, *dropped[2], *kept;
    } t[] = {
        { "its own name",
          "define-kem = " STUB_KEM_NAME "\n"
          DECLARE(STUB_KEM_NAME, STUB_KEM_NAME, ""), { STUB_KEM_NAME }, NULL },
        { "its own name in another case",
          "define-kem = stub-kem\n" DECLARE("stub-kem", STUB_KEM_NAME, ""),
          { "stub-kem" }, NULL },
        { "another name of the same algorithm",
          "define-kem = " STUB_ALIAS "\n"
          DECLARE(STUB_ALIAS, STUB_KEM_NAME, ""),
          { STUB_ALIAS }, NULL },
        { "each other's names",
          "define-kem = " STUB_KEM_NAME " " STUB_KEM2 "\n" MUTUAL,
          { STUB_KEM_NAME, STUB_KEM2 }, NULL },
        { "each other's names, listed the other way",
          "define-kem = " STUB_KEM2 " " STUB_KEM_NAME "\n" MUTUAL,
          { STUB_KEM_NAME, STUB_KEM2 }, NULL },
        { "the name declared after it",
          "define-kem = " EXP " " STUB_KEM_NAME "\n" CHAIN,
          { EXP }, STUB_KEM_NAME },
        { "the name declared before it",
          "define-kem = " STUB_KEM_NAME " " EXP "\n" CHAIN,
          { EXP }, STUB_KEM_NAME },
    };
    char cap[4096], conf[1024], want[256], what[256];
    size_t i, j;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        HYBRID_TEST_LOG log;
        OSSL_LIB_CTX *ctx = NULL;
        int ok;

        /* Without ceding: its many failed lookups would push an error left
         * behind by the drop out of the queue, and hide it. */
        snprintf(conf, sizeof(conf), "cede-to-default = no\n%s", t[i].conf);
        ok = hybrid_test_log_start(&log) && (ctx = stub_ctx(conf, 1)) != NULL;
        ok = hybrid_test_log_stop(&log, cap, sizeof(cap)) && ok;
        snprintf(what, sizeof(what), "component with %s: the provider loads, "
                 "with no error left behind", t[i].what);
        check(ok && ERR_peek_error() == 0 && served(ctx, "X25519MLKEM768"),
              what);
        for (j = 0; j < 2 && t[i].dropped[j] != NULL; j++) {
            snprintf(want, sizeof(want), "define-kem: dropping \"%s\": %s.alg",
                     t[i].dropped[j], t[i].dropped[j]);
            snprintf(what, sizeof(what), "component with %s: %s is dropped and "
                     "the log says why", t[i].what, t[i].dropped[j]);
            ok = ctx != NULL && !served(ctx, t[i].dropped[j])
                && strstr(cap, want) != NULL
                && strstr(cap, SAME_ALG) != NULL;
            check(ok, what);
            if (!ok)
                printf("    log: %s\n", cap);
        }
        if (t[i].kept != NULL && ctx != NULL) {
            EVP_PKEY *k = NULL;

            snprintf(what, sizeof(what), "component with %s: %s is kept and "
                     "has its own components", t[i].what, t[i].kept);
            ok = EVP_set_default_properties(ctx, PREFER_HYBRID)
                && (k = hybrid_test_keygen(ctx, t[i].kept)) != NULL
                && pub_len(k) == STUB_LARGE_PUB + X25519_LEN
                && hybrid_test_kem_agree(ctx, k, HYBRID_TEST_PROPQ, k,
                                         HYBRID_TEST_PROPQ);
            check(ok, what);
            EVP_PKEY_free(k);
        }
        hybrid_test_libctx_free(ctx);
    }
}

/* The first keys of two declarations that have each other as a component, in
 * two threads, in a context that prefers this provider. 1 if both threads get
 * a key: both declarations are dropped, so the keys are the stubs' own. */
static int mutual_first_use(void)
{
    OSSL_LIB_CTX *ctx = stub_ctx("define-kem = " STUB_KEM_NAME " " STUB_KEM2
                                 "\n" MUTUAL, 1);
    RACER r[] = {
        { NULL, ctx, STUB_KEM_NAME, NULL, 0 },
        { NULL, ctx, STUB_KEM2, NULL, 0 },
    };
    int ok = ctx != NULL && EVP_set_default_properties(ctx, PREFER_HYBRID);

    if (ok) {
        race(r, 2);
        ok = r[0].publen > 0 && r[1].publen > 0;
    }
    hybrid_test_libctx_free(ctx);
    return ok;
}

/* Far more than two stub keys take, sanitizers included. */
#define CHILD_SECONDS 30

/* If each of the two threads waited for the other, they would do so for ever.
 * They run in a child process with a time limit, so that this is a failure. */
static void test_mutual_first_use(void)
{
    int status = -1;
    pid_t pid;

    fflush(stdout);
    if ((pid = fork()) == 0) {
        int ok;

        alarm(CHILD_SECONDS);   /* its default action ends the process */
        ok = mutual_first_use();
        fflush(stdout);
        _exit(ok ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status)
          && WEXITSTATUS(status) == EXIT_SUCCESS,
          "components with each other's names, this provider preferred: two "
          "threads finish and get keys");
}

static void test_refused(void)
{
    /* No X25519 here: without the default provider it would not resolve, and
     * the declaration would be refused for that instead. */
    static const char both_stub[] =
        "define-kem = " EXP "\n"
        EXP ".alg1 = " STUB_KEM_NAME "\n" EXP ".alg1-is-kem = 1\n"
        EXP ".alg2 = " STUB_KEM_NAME "\n" EXP ".alg2-is-kem = 1\n"
        EXP ".combiner = concat\n";
    OSSL_LIB_CTX *ctx = stub_ctx(both_stub, 1);

    check(ctx != NULL && served(ctx, EXP),
          "components that resolve, default provider loaded: served");
    hybrid_test_libctx_free(ctx);

    ctx = stub_ctx(both_stub, 0);
    check(ctx != NULL && !served(ctx, EXP),
          "the same without the default provider: refused");
    hybrid_test_libctx_free(ctx);

    ctx = stub_ctx("define-kem = " EXP "\n" DECLARE(EXP, STUB_KEY_ONLY, ""), 1);
    check(ctx != NULL && !served(ctx, EXP),
          "a component declared a KEM that no provider has as one: refused");
    hybrid_test_libctx_free(ctx);
}

/* More answers than one load asks the stubs for. */
#define MAX_ANSWERS 500

/*
 * A component provider that stops answering at any point of the load. The
 * declaration is either served, or dropped because the component was not found;
 * one that was found is not looked up again, since a failure then would be
 * logged without saying which setting it is about.
 */
static void test_vanishing_component(void)
{
    static const char conf[] = "cede-to-default = no\ndefine-kem = " EXP "\n"
                               DECLARE(EXP, STUB_KEM_NAME, "");
    char cap[4096];
    int n, kept = 0, dropped = 0, bad = 0;

    for (n = 0; n < MAX_ANSWERS && kept == 0; n++) {
        HYBRID_TEST_LOG log;
        OSSL_LIB_CTX *ctx = NULL;
        int ok, is_served;

        ok = hybrid_test_log_start(&log);
        atomic_store(&stub_answers, n);
        ok = ok && (ctx = stub_ctx(conf, 1)) != NULL;
        is_served = atomic_load(&stub_answers) > 0;     /* some left over */
        atomic_store(&stub_answers, STUB_STEADY);
        ok = hybrid_test_log_stop(&log, cap, sizeof(cap)) && ok;
        if (ok && served(ctx, EXP)) {
            kept += is_served;
        } else {
            dropped++;
            if (!ok || strstr(cap, "no provider has \"" STUB_KEM_NAME "\"")
                           == NULL) {
                bad++;
                printf("    after %d answers: %s\n", n, cap);
            }
        }
        ERR_clear_error();
        hybrid_test_libctx_free(ctx);
    }
    check(kept > 0 && dropped > 0 && bad == 0,
          "component provider that stops answering during the load: dropped only "
          "if the component was not found, and the log says so");
}

int main(void)
{
    /* Would win over the config this test writes. */
    unsetenv(HYBRID_ENV_CEDE_TO_DEFAULT);

    printf("define-kem: component sizes and first use\n");
    test_first_use();
    test_error_queue();
    test_propquery();
    test_threads();
    test_refused();
    test_declared_component();
    test_mutual_first_use();
    test_vanishing_component();
    printf("Results: %d/%d passed, %d failed\n", passed, passed + failed,
           failed);
    return hybrid_test_exit(passed, failed, 0);
}
