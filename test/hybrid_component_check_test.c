/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two problems with component providers, and what our provider must do.
 *
 * 1. A component's public or private key does not have the size in our tables:
 *    - key generation works;
 *    - exporting a hybrid signature's public key works, because it is stored
 *      with a length;
 *    - every other export, and saving a private key, fails if it includes that
 *      key: it stores no lengths, so it could not be read back. Nothing is
 *      written.
 * 2. No component provider can import a seed, which some hybrid KEMs need: key
 *    generation fails.
 *
 * Every failure must give its reason in the error queue.
 *
 * The component provider is a stub built into this test: it generates keys of
 * any length under the real algorithm names, so nothing here depends on an
 * installed one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "../hybrid_prov.h"
#include "prov_util.h"
#include "key_util.h"
#ifdef HYBRID_COMPOSITE
# include "../composite_kem_prov.h"
# include "../composite_sig_prov.h"
#endif

#define STUB_PROV     "stub"

static int passed, failed, skipped;

static void report(const char *alg, const char *what, int ok)
{
    printf("  %s: %s ... %s\n", alg, what, ok ? "PASS" : "FAIL");
    if (ok)
        passed++;
    else
        failed++;
}

/* --- the algorithms tested ------------------------------------------------ */

/* A hybrid or composite algorithm to test. */
typedef struct {
    const char *alg;
    const char *comp;       /* its PQ component */
    size_t pub, prv;        /* the PQ component's key sizes in our tables */
    int key_file;           /* 1: save the private key as PKCS#8; 0: export it */
    int pub_has_length;     /* the public key is stored with a length, so a
                             * component of any size can be exported */
} COMPONENT_CASE;

/* One algorithm of each kind; filled by find_cases(). */
#define MAX_CASES 5
static COMPONENT_CASE cases[MAX_CASES];
static size_t n_cases;

/* --- the stub component provider ------------------------------------------ */

static size_t stub_pub, stub_prv;       /* key lengths it generates */

typedef struct {
    size_t publen, prvlen;
    unsigned char *pub, *prv;
} STUB_KEY;

static void stub_free(void *vk)
{
    STUB_KEY *k = vk;

    if (k == NULL)
        return;
    OPENSSL_free(k->pub);
    OPENSSL_free(k->prv);
    OPENSSL_free(k);
}

static void *stub_new(void *provctx)
{
    return OPENSSL_zalloc(sizeof(STUB_KEY));
}

static int stub_has(const void *vk, int selection)
{
    return vk != NULL;
}

static void *stub_gen_init(void *provctx, int selection,
                           const OSSL_PARAM params[])
{
    return OPENSSL_zalloc(1);           /* no state, but NULL means failure */
}

static void stub_gen_cleanup(void *g)
{
    OPENSSL_free(g);
}

static void *stub_gen(void *g, OSSL_CALLBACK *cb, void *cbarg)
{
    STUB_KEY *k = stub_new(NULL);

    if (k == NULL)
        return NULL;
    k->publen = stub_pub;
    k->prvlen = stub_prv;
    if ((k->pub = OPENSSL_zalloc(k->publen)) == NULL
            || (k->prv = OPENSSL_zalloc(k->prvlen)) == NULL) {
        stub_free(k);
        return NULL;
    }
    return k;
}

static const OSSL_PARAM *stub_key_params(void *provctx)
{
    static const OSSL_PARAM tbl[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return tbl;
}

static int stub_get_params(void *vk, OSSL_PARAM params[])
{
    STUB_KEY *k = vk;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
            && !OSSL_PARAM_set_octet_string(p, k->pub, k->publen))
        return 0;
    return (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) == NULL
        || OSSL_PARAM_set_octet_string(p, k->prv, k->prvlen);
}

static const OSSL_PARAM *stub_key_types(int selection)
{
    return stub_key_params(NULL);
}

static int stub_export(void *vk, int selection, OSSL_CALLBACK *cb, void *cbarg)
{
    STUB_KEY *k = vk;
    OSSL_PARAM p[3];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, k->pub,
                                             k->publen);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, k->prv,
                                             k->prvlen);
    p[2] = OSSL_PARAM_construct_end();
    return cb(p, cbarg);
}

static const OSSL_DISPATCH stub_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))stub_new },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))stub_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))stub_has },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))stub_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))stub_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))stub_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))stub_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))stub_key_params },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))stub_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))stub_key_types },
    { 0, NULL }
};

/* The PQ components of cases[]; filled by stub_init(). */
static OSSL_ALGORITHM stub_algs[MAX_CASES + 1];

static const OSSL_ALGORITHM *stub_query(void *provctx, int op, int *no_cache)
{
    *no_cache = 0;
    return op == OSSL_OP_KEYMGMT ? stub_algs : NULL;
}

static const OSSL_DISPATCH stub_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))stub_query },
    { 0, NULL }
};

static int stub_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                     const OSSL_DISPATCH **out, void **provctx)
{
    size_t i, k, n = 0;

    for (i = 0; i < n_cases; i++) {
        for (k = 0; k < n; k++)
            if (strcmp(stub_algs[k].algorithm_names, cases[i].comp) == 0)
                break;
        if (k < n)
            continue;                   /* another case has the same component */
        stub_algs[n].algorithm_names = cases[i].comp;
        stub_algs[n].property_definition = "provider=" STUB_PROV;
        stub_algs[n++].implementation = stub_keymgmt;
    }
    *provctx = (void *)handle;
    *out = stub_dispatch;
    return 1;
}

/* End the test if a step of its setup failed, naming the step. */
static void need(int ok, const char *step)
{
    if (ok)
        return;
    printf("FAIL: setup: cannot %s\n", step);
    ERR_print_errors_fp(stdout);
    exit(EXIT_FAILURE);
}

/* A new library context with OpenSSL's own provider loaded. */
static OSSL_LIB_CTX *platform_ctx(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();

    need(ctx != NULL, "create a library context");
    need(hybrid_test_load_platform(ctx) != NULL,
         "load provider " HYBRID_TEST_PLATFORM);
    return ctx;
}

/* A new library context with OpenSSL's own, the stub and the hybrid provider. */
static OSSL_LIB_CTX *stub_ctx(void)
{
    OSSL_LIB_CTX *ctx = platform_ctx();

    need(OSSL_PROVIDER_add_builtin(ctx, STUB_PROV, stub_init),
         "register the stub component provider");
    need(hybrid_test_load(ctx, STUB_PROV) != NULL,
         "load the stub component provider");
    need(hybrid_test_load(ctx, HYBRID_TEST_PROV) != NULL,
         "load provider " HYBRID_TEST_PROV);
    return ctx;
}

/* --- choosing the algorithms ---------------------------------------------- */

/* Whether `comp` is a PQ algorithm that OpenSSL's own provider does not have, so
 * that the hybrid provider gets it from the stub. */
static int stub_only(OSSL_LIB_CTX *platform, const char *comp, const char *group)
{
    return !hybrid_component_is_classical(comp, group)
        && !hybrid_test_offers(platform, comp, NULL);
}

static void add_case(const char *kind, const COMPONENT_CASE *c)
{
    if (c->alg == NULL)
        report(kind, "has an algorithm to test", 0);
    else
        cases[n_cases++] = *c;
}

/* Add the first hybrid KEM made of a classical component and a PQ one from the
 * stub. If `key_file`, it must have an OID, which key files need. */
static void find_kem(OSSL_LIB_CTX *platform, int key_file)
{
    COMPONENT_CASE c = { 0 };
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT && c.alg == NULL; i++) {
        const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];
        const HYBRID_COMP_SIZES *sz = &hybrid_kem_sizes[i].comp[HYBRID_COMP_ALG2];

        if (info->n_comp != 2 || HYBRID_KEM_ROW_SEEDED(i)
                || (key_file && info->oid == NULL)
                || stub_only(platform, info->component[HYBRID_COMP_ALG1].name,
                             info->component[HYBRID_COMP_ALG1].group)
                || !stub_only(platform, info->component[HYBRID_COMP_ALG2].name,
                              info->component[HYBRID_COMP_ALG2].group))
            continue;
        c = (COMPONENT_CASE){ info->hybrid_name,
                              info->component[HYBRID_COMP_ALG2].name,
                              sz->pub, sz->prv, key_file, 0 };
    }
    add_case(key_file ? "hybrid KEM with key files" : "hybrid KEM", &c);
}

#ifdef HYBRID_HAVE_TLS_SIGALG
static void find_sig(OSSL_LIB_CTX *platform)
{
    COMPONENT_CASE c = { 0 };
    size_t i;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT && c.alg == NULL; i++) {
        const HYBRID_SIG_INFO *info = &hybrid_sig_table[i];
        const HYBRID_COMP_SIZES *sz = &hybrid_sig_sizes[i].comp[HYBRID_COMP_ALG2];

        if (info->oid == NULL
                || stub_only(platform, info->alg1_name, info->alg1_group)
                || !stub_only(platform, info->alg2_name, info->alg2_group))
            continue;
        c = (COMPONENT_CASE){ info->hybrid_name, info->alg2_name,
                              sz->pub, sz->prv, 1, 1 };
    }
    add_case("hybrid signature", &c);
}
#endif

#ifdef HYBRID_COMPOSITE
/* Add the first composite whose private key also contains the PQ public key (the
 * experimental tier), so that a wrong size of either one matters for it. */
static void find_composite(OSSL_LIB_CTX *platform, const char *kind,
                           const COMPOSITE_INFO *table, size_t n)
{
    COMPONENT_CASE c = { 0 };
    size_t i;

    for (i = 0; i < n && c.alg == NULL; i++)
        if (COMPOSITE_PQ_CARRIES_PUB(&table[i])
                && stub_only(platform, table[i].pq_alg, NULL))
            c = (COMPONENT_CASE){ table[i].name, table[i].pq_alg,
                                  table[i].sizes->pq_pub,
                                  table[i].sizes->pq_priv, 1, 0 };
    add_case(kind, &c);
}
#endif

static void find_cases(void)
{
    OSSL_LIB_CTX *platform = platform_ctx();

    find_kem(platform, 0);
#ifdef HYBRID_KEM_ENCODERS
    find_kem(platform, 1);
#endif
#ifdef HYBRID_HAVE_TLS_SIGALG
    find_sig(platform);
#endif
#ifdef HYBRID_COMPOSITE
    find_composite(platform, "composite signature", composite_sig_table,
                   COMPOSITE_SIG_ALG_COUNT);
    find_composite(platform, "composite KEM", composite_kem_table,
                   COMPOSITE_KEM_ALG_COUNT);
#endif
    hybrid_test_libctx_free(platform);
}

/* --- key sizes ------------------------------------------------------------ */

/* Whether one error in the queue contains both texts. Empties the queue. */
static int queue_says(const char *a, const char *b)
{
    const char *data;
    int flags, found = 0;

    while (ERR_get_error_all(NULL, NULL, NULL, &data, &flags) != 0)
        if ((flags & ERR_TXT_STRING) != 0 && strstr(data, a) != NULL
                && strstr(data, b) != NULL)
            found = 1;
    return found;
}

static int export_raw(EVP_PKEY *k, int selection)
{
    OSSL_PARAM *params = NULL;
    int ok = EVP_PKEY_todata(k, selection, &params) > 0;

    OSSL_PARAM_free(params);
    return ok;
}

static int encode_p8(EVP_PKEY *k)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(k, EVP_PKEY_KEYPAIR,
                              "DER", "PrivateKeyInfo", HYBRID_TEST_PROPQ);
    BIO *mem = BIO_new(BIO_s_mem());
    int ok = e != NULL && mem != NULL && OSSL_ENCODER_to_bio(e, mem);

    if (!ok && mem != NULL && BIO_pending(mem) != 0)
        report("PKCS#8", "a refused encoding writes nothing", 0);
    BIO_free(mem);
    OSSL_ENCODER_CTX_free(e);
    return ok;
}

static int save_private(const COMPONENT_CASE *c, EVP_PKEY *k)
{
    return c->key_file ? encode_p8(k) : export_raw(k, EVP_PKEY_KEYPAIR);
}

/* Make the PQ component's `which` ("public key" or "private key") `delta` bytes
 * longer than in our tables (shorter if negative). Check key generation, public
 * key export and saving the private key: each must work, or fail with the reason
 * (see top of file). */
static void size_test(OSSL_LIB_CTX *ctx, const COMPONENT_CASE *c,
                      const char *which, int delta)
{
    int pub_off = delta != 0 && strcmp(which, "public key") == 0;
    int pub_works = !pub_off || c->pub_has_length, ok;
    char what[96];
    EVP_PKEY *k;

    stub_pub = c->pub + (size_t)(pub_off ? delta : 0);
    stub_prv = c->prv + (size_t)(pub_off ? 0 : delta);
    k = hybrid_test_keygen(ctx, c->alg);
    snprintf(what, sizeof(what), "%s %+d bytes: keygen works", which, delta);
    report(c->alg, what, k != NULL);
    if (k == NULL) {
        ERR_print_errors_fp(stdout);
        return;
    }

    ERR_clear_error();
    ok = export_raw(k, EVP_PKEY_PUBLIC_KEY);
    snprintf(what, sizeof(what), "%s %+d bytes: public key export %s", which,
             delta, pub_works ? "works" : "refused, says why");
    report(c->alg, what, pub_works ? ok : !ok && queue_says(which, c->comp));

    ERR_clear_error();
    ok = save_private(c, k);
    snprintf(what, sizeof(what), "%s %+d bytes: private key save %s", which,
             delta, delta == 0 ? "works" : "refused, says why");
    report(c->alg, what, delta == 0 ? ok : !ok && queue_says(which, c->comp));
    ERR_clear_error();
    EVP_PKEY_free(k);
}

/* --- no component provider that imports a seed ---------------------------- */

#if OPENSSL_SEED_API_AVAILABLE
# define NO_PROVIDER "provider=none"    /* a property no provider has */

static void seed_tests(void)
{
    OSSL_LIB_CTX *ctx =
        hybrid_test_cnf_ctx(HYBRID_CONF_ALG2_PROPQUERY " = " NO_PROVIDER "\n");
    size_t i;

    if (ctx == NULL) {
        report("seeded KEMs", "context", 0);
        return;
    }
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const char *alg = hybrid_kem_table[i].hybrid_name;
        EVP_PKEY *k;

        if (!HYBRID_KEM_ROW_SEEDED(i))
            continue;
        k = hybrid_test_keygen(ctx, alg);
        report(alg, "no component provider that imports a seed: "
                    "keygen says why",
               k == NULL && queue_says(alg, "imports a seed"));
        EVP_PKEY_free(k);
    }
    hybrid_test_libctx_free(ctx);
}
#endif

#if !OPENSSL_SEED_API_AVAILABLE || !defined(HYBRID_HAVE_TLS_SIGALG)           \
    || !defined(HYBRID_COMPOSITE) || !defined(HYBRID_KEM_ENCODERS)
static void skip(const char *what, const char *why)
{
    printf("  %s ... SKIP: %s\n", what, why);
    skipped++;
}
#endif

int main(void)
{
    OSSL_LIB_CTX *ctx;
    size_t i;

    printf("component provider checks\n=========================\n");
    find_cases();
    ctx = stub_ctx();
    for (i = 0; i < n_cases; i++) {
        size_test(ctx, &cases[i], "public key", 0);
        /* One byte too short and one too long. */
        size_test(ctx, &cases[i], "public key", -1);
        size_test(ctx, &cases[i], "public key", 1);
        size_test(ctx, &cases[i], "private key", -1);
        size_test(ctx, &cases[i], "private key", 1);
    }
    hybrid_test_libctx_free(ctx);

    /* All probes below are compile-time: OpenSSL version and build options. */
#if OPENSSL_SEED_API_AVAILABLE
    seed_tests();
#else
    skip("seeded KEMs", "not served below OpenSSL 3.5");
#endif
#ifndef HYBRID_HAVE_TLS_SIGALG
    skip("hybrid signatures", "not served below OpenSSL 3.2");
#endif
#ifndef HYBRID_COMPOSITE
    skip("composites", "built without HYBRID_COMPOSITE");
#endif
#ifndef HYBRID_KEM_ENCODERS
    skip("hybrid KEM key files", "built without HYBRID_KEM_ENCODERS");
#endif

    printf("Results: %d passed, %d failed, %d skipped\n", passed, failed,
           skipped);
    return hybrid_test_exit(passed, failed, skipped);
}
