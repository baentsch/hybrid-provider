/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Three problems with component providers, and what our provider must do.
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
 * 3. During a KEM operation a component returns a ciphertext, shared secret or
 *    public key of another length than in our tables: the hybrid or composite
 *    KEM must fail. Otherwise it would report success with a ciphertext or
 *    secret that the peer does not have.
 *
 * Every failure must give its reason in the error queue.
 *
 * The component provider is a stub built into this test: it generates keys and
 * returns KEM and key-exchange results of any length under the real algorithm
 * names, so nothing here depends on an installed one.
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
#define STUB_KEX      "X25519"  /* the classical component the stub has */
#define STUB_KEX_LEN  32        /* its keys and secret (RFC 7748 sec. 5) */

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

/* A hybrid or composite KEM whose two components both come from the stub: a PQ
 * KEM and STUB_KEX. */
typedef struct {
    const char *alg;
    const char *comp;       /* its PQ component, and that one's sizes: */
    size_t pub, prv, ct, ss;
    int decaps_reads_pub;   /* decapsulation needs the own classical public key */
} KEM_CASE;

/* One hybrid and one composite KEM; filled by find_cases(). */
#define MAX_KEM_CASES 2
static KEM_CASE kem_cases[MAX_KEM_CASES];
static size_t n_kem_cases;

/* --- the stub component provider ------------------------------------------ */

static size_t stub_pub, stub_prv;       /* PQ key lengths it generates */
static size_t stub_ct, stub_ss;         /* PQ ciphertext and secret lengths */

/* The results of a component operation whose length can be wrong. */
enum { RES_KEM_CT, RES_KEM_SS, RES_KEX_SS, RES_KEX_PUB, RES_COUNT };
static int wrong_res;                   /* the one that is wrong, */
static int wrong_by;                    /* by this many bytes (0: none) */
static int returned[RES_COUNT];         /* how often each was returned */

/* The length to report for result `res`, of `len` bytes. */
static size_t stub_len(int res, size_t len)
{
    returned[res]++;
    return res == wrong_res ? len + (size_t)wrong_by : len;
}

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

static STUB_KEY *stub_key(size_t publen, size_t prvlen)
{
    STUB_KEY *k = stub_new(NULL);

    if (k == NULL)
        return NULL;
    k->publen = publen;
    k->prvlen = prvlen;
    if ((k->pub = OPENSSL_zalloc(k->publen)) == NULL
            || (k->prv = OPENSSL_zalloc(k->prvlen)) == NULL) {
        stub_free(k);
        return NULL;
    }
    return k;
}

static void *stub_gen(void *g, OSSL_CALLBACK *cb, void *cbarg)
{
    return stub_key(stub_pub, stub_prv);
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

/* The key-exchange component: keys all zero, and so is every secret. */

static void *kex_gen(void *g, OSSL_CALLBACK *cb, void *cbarg)
{
    return stub_key(STUB_KEX_LEN, STUB_KEX_LEN);
}

/* EVP_PKEY_Q_keygen() sets parameters, if only an empty list. */
static int kex_gen_set_params(void *g, const OSSL_PARAM params[])
{
    return 1;
}

static const OSSL_PARAM *kex_gen_params(void *g, void *provctx)
{
    static const OSSL_PARAM none[] = { OSSL_PARAM_END };
    return none;
}

static void *kex_dup(const void *vk, int selection)
{
    return stub_key(STUB_KEX_LEN, STUB_KEX_LEN);
}

static const OSSL_PARAM *kex_key_params(void *provctx)
{
    static const OSSL_PARAM tbl[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return tbl;
}

static int kex_get_params(void *vk, OSSL_PARAM params[])
{
    STUB_KEY *k = vk;
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);

    if (p == NULL)
        return 1;
    if (!OSSL_PARAM_set_octet_string(p, k->pub, k->publen))
        return 0;
    if (p->data != NULL)                /* not a query for the length */
        p->return_size = stub_len(RES_KEX_PUB, k->publen);
    return 1;
}

static int kex_set_params(void *vk, const OSSL_PARAM params[])
{
    return 1;                           /* a peer's key: all zero as well */
}

static const OSSL_DISPATCH kex_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))stub_new },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))stub_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))stub_has },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))kex_dup },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))stub_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))kex_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))kex_gen_params },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))kex_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))stub_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))kex_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))kex_key_params },
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))kex_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (void (*)(void))kex_key_params },
    { 0, NULL }
};

static void *stub_op_new(void *provctx)
{
    return OPENSSL_zalloc(1);           /* no state, but NULL means failure */
}

static void stub_op_free(void *ctx)
{
    OPENSSL_free(ctx);
}

static int stub_op_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return 1;
}

/* Write a result of `len` zero bytes to `out` and report its length, or, for
 * out == NULL, only report the length. */
static int stub_result(int res, size_t len, unsigned char *out, size_t *outlen)
{
    if (out == NULL) {
        *outlen = len;
        return 1;
    }
    if (*outlen < len)
        return 0;
    memset(out, 0, len);
    *outlen = stub_len(res, len);
    return 1;
}

static int kex_set_peer(void *ctx, void *key)
{
    return 1;
}

static int kex_derive(void *ctx, unsigned char *ss, size_t *sslen, size_t max)
{
    *sslen = max;
    return stub_result(RES_KEX_SS, STUB_KEX_LEN, ss, sslen);
}

static int kem_encaps(void *ctx, unsigned char *ct, size_t *ctlen,
                      unsigned char *ss, size_t *sslen)
{
    return stub_result(RES_KEM_CT, stub_ct, ct, ctlen)
        && stub_result(RES_KEM_SS, stub_ss, ss, sslen);
}

static int kem_decaps(void *ctx, unsigned char *ss, size_t *sslen,
                      const unsigned char *ct, size_t ctlen)
{
    return stub_result(RES_KEM_SS, stub_ss, ss, sslen);
}

static const OSSL_DISPATCH stub_kex[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))stub_op_new },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))stub_op_free },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))stub_op_init },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))kex_set_peer },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))kex_derive },
    { 0, NULL }
};

static const OSSL_DISPATCH stub_kem[] = {
    { OSSL_FUNC_KEM_NEWCTX, (void (*)(void))stub_op_new },
    { OSSL_FUNC_KEM_FREECTX, (void (*)(void))stub_op_free },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))stub_op_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))kem_encaps },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))stub_op_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))kem_decaps },
    { 0, NULL }
};

#define STUB_PROPS    "provider=" STUB_PROV

/* The key types: the PQ components of cases[] and kem_cases[] (added by
 * stub_serve()), after STUB_KEX. */
static OSSL_ALGORITHM stub_algs[1 + MAX_CASES + MAX_KEM_CASES + 1] = {
    { STUB_KEX, STUB_PROPS, kex_keymgmt, NULL }
};
static const OSSL_ALGORITHM stub_kexs[] = {
    { STUB_KEX, STUB_PROPS, stub_kex, NULL },
    { NULL, NULL, NULL, NULL }
};
/* The PQ components of kem_cases[]; filled by add_kem_case(). */
static OSSL_ALGORITHM stub_kems[MAX_KEM_CASES + 1];

/* Add `comp`, implemented by `impl`, to the list `algs`, if not yet there. */
static void stub_serve(OSSL_ALGORITHM *algs, const char *comp,
                       const OSSL_DISPATCH *impl)
{
    for (; algs->algorithm_names != NULL; algs++)
        if (strcmp(algs->algorithm_names, comp) == 0)
            return;
    algs->algorithm_names = comp;
    algs->property_definition = STUB_PROPS;
    algs->implementation = impl;
}

static const OSSL_ALGORITHM *stub_query(void *provctx, int op, int *no_cache)
{
    *no_cache = 0;
    switch (op) {
    case OSSL_OP_KEYMGMT:
        return stub_algs;
    case OSSL_OP_KEYEXCH:
        return stub_kexs;
    case OSSL_OP_KEM:
        return stub_kems;
    default:
        return NULL;
    }
}

static const OSSL_DISPATCH stub_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))stub_query },
    { 0, NULL }
};

static int stub_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                     const OSSL_DISPATCH **out, void **provctx)
{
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

static void load_stub(OSSL_LIB_CTX *ctx)
{
    need(OSSL_PROVIDER_add_builtin(ctx, STUB_PROV, stub_init),
         "register the stub component provider");
    need(hybrid_test_load(ctx, STUB_PROV) != NULL,
         "load the stub component provider");
}

/* A new library context with OpenSSL's own, the stub and the hybrid provider.
 * Classical components come from OpenSSL's own. */
static OSSL_LIB_CTX *stub_ctx(void)
{
    OSSL_LIB_CTX *ctx = platform_ctx();

    load_stub(ctx);
    need(hybrid_test_load(ctx, HYBRID_TEST_PROV) != NULL,
         "load provider " HYBRID_TEST_PROV);
    return ctx;
}

/* The same, but classical components come from the stub too. */
static OSSL_LIB_CTX *stub_kem_ctx(void)
{
    OSSL_LIB_CTX *ctx =
        hybrid_test_cnf_ctx(HYBRID_CONF_ALG1_PROPQUERY " = " STUB_PROPS "\n");

    need(ctx != NULL, "load the providers from a configuration file");
    load_stub(ctx);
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
    if (c->alg == NULL) {
        report(kind, "has an algorithm to test", 0);
        return;
    }
    cases[n_cases++] = *c;
    stub_serve(stub_algs, c->comp, stub_keymgmt);
}

static void add_kem_case(const char *kind, const KEM_CASE *c)
{
    if (c->alg == NULL) {
        report(kind, "has an algorithm for the KEM operations", 0);
        return;
    }
    kem_cases[n_kem_cases++] = *c;
    stub_serve(stub_algs, c->comp, stub_keymgmt);
    stub_serve(stub_kems, c->comp, stub_kem);
}

/* The first row of hybrid_kem_table made of a classical component, `kex` if not
 * NULL, and a PQ one from the stub; HYBRID_KEM_ALG_COUNT if there is none. If
 * `key_file`, it must have an OID, which key files need. */
static size_t find_kem_row(OSSL_LIB_CTX *platform, const char *kex, int key_file)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];
        const char *alg1 = info->component[HYBRID_COMP_ALG1].name;

        if (info->n_comp == 2 && !HYBRID_KEM_ROW_SEEDED(i)
                && (!key_file || info->oid != NULL)
                && (kex == NULL || strcmp(alg1, kex) == 0)
                && !stub_only(platform, alg1,
                              info->component[HYBRID_COMP_ALG1].group)
                && stub_only(platform, info->component[HYBRID_COMP_ALG2].name,
                             info->component[HYBRID_COMP_ALG2].group))
            break;
    }
    return i;
}

static void find_kem(OSSL_LIB_CTX *platform, int key_file)
{
    size_t i = find_kem_row(platform, NULL, key_file);
    COMPONENT_CASE c = { 0 };

    if (i < HYBRID_KEM_ALG_COUNT)
        c = (COMPONENT_CASE){ hybrid_kem_table[i].hybrid_name,
                              hybrid_kem_table[i].component[HYBRID_COMP_ALG2].name,
                              hybrid_kem_sizes[i].comp[HYBRID_COMP_ALG2].pub,
                              hybrid_kem_sizes[i].comp[HYBRID_COMP_ALG2].prv,
                              key_file, 0 };
    add_case(key_file ? "hybrid KEM with key files" : "hybrid KEM", &c);
}

/* Add the first hybrid KEM made of STUB_KEX and a PQ KEM from the stub. */
static void find_kem_ops(OSSL_LIB_CTX *platform)
{
    size_t i = find_kem_row(platform, STUB_KEX, 0);
    KEM_CASE c = { 0 };

    if (i < HYBRID_KEM_ALG_COUNT) {
        const HYBRID_COMP_SIZES *sz = &hybrid_kem_sizes[i].comp[HYBRID_COMP_ALG2];

        c = (KEM_CASE){ hybrid_kem_table[i].hybrid_name,
                        hybrid_kem_table[i].component[HYBRID_COMP_ALG2].name,
                        sz->pub, sz->prv, sz->ct, sz->ss, 0 };
    }
    add_kem_case("hybrid KEM", &c);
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

/* find_kem_ops() for the composite KEMs. Their combiner takes a PQ secret of any
 * length and hashes the recipient's classical public key. The standardized ones
 * are left out: they are not served below OpenSSL 3.5 and use seeds. */
static void find_composite_kem_ops(OSSL_LIB_CTX *platform)
{
    KEM_CASE c = { 0 };
    size_t i;

    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT && c.alg == NULL; i++) {
        const COMPOSITE_INFO *info = &composite_kem_table[i];

        if (info->tier != COMPOSITE_TIER_STANDARD
                && strcmp(info->trad_alg, STUB_KEX) == 0
                && stub_only(platform, info->pq_alg, NULL))
            c = (KEM_CASE){ info->name, info->pq_alg, info->sizes->pq_pub,
                            info->sizes->pq_priv, info->sizes->pq_ct,
                            COMPOSITE_KEM_SS_BYTES, 1 };
    }
    add_kem_case("composite KEM", &c);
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
    find_composite_kem_ops(platform);
#endif
    find_kem_ops(platform);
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

/* --- lengths returned by KEM operations ----------------------------------- */

/* Encapsulate to `k`, or decapsulate `ct` with it, into *ss (and *ct). */
static int kem_op(OSSL_LIB_CTX *ctx, EVP_PKEY *k, int decaps,
                  unsigned char **ct, size_t *ctlen,
                  unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, k, HYBRID_TEST_PROPQ);
    int ok;

    *ss = NULL;
    if (decaps)
        ok = c != NULL && EVP_PKEY_decapsulate_init(c, NULL) > 0
            && EVP_PKEY_decapsulate(c, NULL, sslen, *ct, *ctlen) > 0
            && (*ss = OPENSSL_malloc(*sslen)) != NULL
            && EVP_PKEY_decapsulate(c, *ss, sslen, *ct, *ctlen) > 0;
    else
        ok = c != NULL && EVP_PKEY_encapsulate_init(c, NULL) > 0
            && EVP_PKEY_encapsulate(c, NULL, ctlen, NULL, sslen) > 0
            && (*ct = OPENSSL_malloc(*ctlen)) != NULL
            && (*ss = OPENSSL_malloc(*sslen)) != NULL
            && EVP_PKEY_encapsulate(c, *ct, ctlen, *ss, sslen) > 0;
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* Every result a component returns in one operation, one byte too short, then
 * one too long: the operation must fail and name the component and the result. */
static void wrong_result_tests(OSSL_LIB_CTX *ctx, const KEM_CASE *c, EVP_PKEY *k,
                               int decaps, unsigned char *ct, size_t ctlen)
{
    const struct {
        const char *comp, *what;
        int used;               /* the operation gets this result */
    } res[RES_COUNT] = {
        [RES_KEM_CT] = { c->comp, "ciphertext", !decaps },
        [RES_KEM_SS] = { c->comp, "shared secret", 1 },
        [RES_KEX_SS] = { STUB_KEX, "shared secret", 1 },
        [RES_KEX_PUB] = { STUB_KEX, "public key",
                          !decaps || c->decaps_reads_pub },
    };
    static const int by[] = { -1, 1 };
    size_t b;
    int r;

    for (r = 0; r < RES_COUNT; r++) {
        for (b = 0; res[r].used && b < sizeof(by) / sizeof(by[0]); b++) {
            unsigned char *ct2 = decaps ? ct : NULL, *ss = NULL;
            size_t ct2len = ctlen, sslen = 0;
            char who[96], what[128];
            int ok;

            snprintf(who, sizeof(who), "component %s from provider " STUB_PROV,
                     res[r].comp);
            snprintf(what, sizeof(what), "%s, %s %s %+d byte: refused, says why",
                     decaps ? "decapsulation" : "encapsulation", res[r].comp,
                     res[r].what, by[b]);
            memset(returned, 0, sizeof(returned));
            wrong_res = r;
            wrong_by = by[b];
            ERR_clear_error();
            ok = kem_op(ctx, k, decaps, &ct2, &ct2len, &ss, &sslen);
            wrong_by = 0;
            report(c->alg, what,
                   !ok && returned[r] > 0 && queue_says(who, res[r].what));
            if (!decaps)
                OPENSSL_free(ct2);
            OPENSSL_free(ss);
        }
    }
}

static void kem_test(OSSL_LIB_CTX *ctx, const KEM_CASE *c)
{
    unsigned char *ct = NULL, *ss1 = NULL, *ss2 = NULL;
    size_t ctlen = 0, ss1len = 0, ss2len = 0;
    EVP_PKEY *k;
    int ok;

    stub_pub = c->pub;
    stub_prv = c->prv;
    stub_ct = c->ct;
    stub_ss = c->ss;
    k = hybrid_test_keygen(ctx, c->alg);
    /* With correct lengths both work, so a refusal below is due to the length. */
    ok = k != NULL && kem_op(ctx, k, 0, &ct, &ctlen, &ss1, &ss1len)
        && kem_op(ctx, k, 1, &ct, &ctlen, &ss2, &ss2len)
        && ss1len == ss2len && memcmp(ss1, ss2, ss1len) == 0;
    report(c->alg, "correct component lengths: encapsulation and decapsulation "
                   "work", ok);
    if (ok) {
        wrong_result_tests(ctx, c, k, 0, NULL, 0);
        wrong_result_tests(ctx, c, k, 1, ct, ctlen);
    } else {
        ERR_print_errors_fp(stdout);
    }
    OPENSSL_free(ct);
    OPENSSL_free(ss1);
    OPENSSL_free(ss2);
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

    ctx = stub_kem_ctx();
    for (i = 0; i < n_kem_cases; i++)
        kem_test(ctx, &kem_cases[i]);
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
