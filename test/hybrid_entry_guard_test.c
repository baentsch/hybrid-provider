/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Entry-point guard sweep: every dispatch function the provider registers is
 * called directly with hostile arguments, bypassing libcrypto, so nothing
 * relies on libcrypto's calling conventions. The tables come from the loaded
 * provider itself (OSSL_PROVIDER_query_operation) for every keymgmt, KEM,
 * signature, encoder and decoder algorithm it serves, so a new algorithm or
 * entry point is covered without touching this file.
 *
 * Every call must return cleanly (no crash: run under ASan in CI) and fail
 * closed where it cannot do its job:
 *   - NULL contexts, keys, callbacks, BIOs and length pointers;
 *   - a NULL buffer with a non-zero length;
 *   - an operation on a context that no init succeeded on, or that was
 *     initialized for another operation (encapsulate vs decapsulate, sign vs
 *     verify), and a failed re-init leaving the previous key bound;
 *   - keys of the wrong kind: empty (keymgmt new, never filled) and
 *     public-only where a private key is needed;
 *   - wrongly typed, truncated and oversized params, and import into a key
 *     that already holds material.
 * One full keypair per distinct KEM / signature implementation additionally
 * drives the "initialized" paths (size queries, short buffers, wrong-length
 * inputs) and the keymgmt paths that need key material.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "hybrid_prov.h" /* HYBRID_CONF_DEFINE_KEM */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

#define BUF_BYTES   (64 * 1024)    /* above every served ct / sig / ss */
#define BIG_PARAM   (64 * 1024)    /* oversized import / set_params blob */
#define MAX_IMPLS   16             /* distinct op implementation tables */

static int checks, fails;
static const char *cur = "";       /* algorithm under test */

#define CHECK(c, what)                                                       \
    do {                                                                     \
        checks++;                                                            \
        if (!(c)) {                                                          \
            fails++;                                                         \
            printf("  FAIL %s: %s\n", cur, what);                            \
        }                                                                    \
    } while (0)

#define FN(d, id, type) ((type *)dispatch_fn((d), (id)))

static void (*dispatch_fn(const OSSL_DISPATCH *d, int id))(void)
{
    for (; d != NULL && d->function_id != 0; d++)
        if (d->function_id == id)
            return d->function;
    return NULL;
}

/* First name of a "name1:name2:..." algorithm list, into buf. */
static const char *first_name(const char *names, char *buf, size_t n)
{
    size_t i = strcspn(names, ":");

    if (i >= n)
        i = n - 1;
    memcpy(buf, names, i);
    buf[i] = '\0';
    return buf;
}

/* The keymgmt serving the first name of `names`, or NULL. */
static const OSSL_DISPATCH *keymgmt_for(OSSL_PROVIDER *prov, const char *names)
{
    char want[128], got[128];
    const OSSL_ALGORITHM *a;
    int nc = 0;

    first_name(names, want, sizeof(want));
    for (a = OSSL_PROVIDER_query_operation(prov, OSSL_OP_KEYMGMT, &nc);
         a != NULL && a->algorithm_names != NULL; a++)
        if (strcmp(first_name(a->algorithm_names, got, sizeof(got)), want) == 0)
            return a->implementation;
    return NULL;
}

/* --- keys ---------------------------------------------------------------- */

typedef struct {
    const OSSL_DISPATCH *km;
    void *full, *pub, *empty;
} KEYS;

typedef struct {
    OSSL_FUNC_keymgmt_import_fn *import;
    void *key;
} IMPORT_ARG;

static int import_pub_cb(const OSSL_PARAM params[], void *arg)
{
    IMPORT_ARG *ia = arg;

    return ia->import(ia->key, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, params);
}

static int count_cb(const OSSL_PARAM params[], void *arg)
{
    (void)params;
    (*(int *)arg)++;
    return 1;
}

/* An empty key always; with `full`, a generated keypair and its public half. */
static void keys_make(void *pc, const OSSL_DISPATCH *km, KEYS *k, int full)
{
    OSSL_FUNC_keymgmt_new_fn *knew = FN(km, OSSL_FUNC_KEYMGMT_NEW,
                                        OSSL_FUNC_keymgmt_new_fn);
    OSSL_FUNC_keymgmt_gen_init_fn *gi = FN(km, OSSL_FUNC_KEYMGMT_GEN_INIT,
                                           OSSL_FUNC_keymgmt_gen_init_fn);
    OSSL_FUNC_keymgmt_gen_fn *gen = FN(km, OSSL_FUNC_KEYMGMT_GEN,
                                       OSSL_FUNC_keymgmt_gen_fn);
    OSSL_FUNC_keymgmt_gen_cleanup_fn *gc =
        FN(km, OSSL_FUNC_KEYMGMT_GEN_CLEANUP, OSSL_FUNC_keymgmt_gen_cleanup_fn);
    OSSL_FUNC_keymgmt_export_fn *exp = FN(km, OSSL_FUNC_KEYMGMT_EXPORT,
                                          OSSL_FUNC_keymgmt_export_fn);
    OSSL_FUNC_keymgmt_import_fn *imp = FN(km, OSSL_FUNC_KEYMGMT_IMPORT,
                                          OSSL_FUNC_keymgmt_import_fn);
    OSSL_FUNC_keymgmt_free_fn *kfree = FN(km, OSSL_FUNC_KEYMGMT_FREE,
                                          OSSL_FUNC_keymgmt_free_fn);
    void *g;

    memset(k, 0, sizeof(*k));
    k->km = km;
    if (knew == NULL)
        return;
    k->empty = knew(pc);
    if (!full || gi == NULL || gen == NULL || gc == NULL)
        return;
    if ((g = gi(pc, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL)) != NULL) {
        k->full = gen(g, NULL, NULL);
        gc(g);
    }
    if (k->full != NULL && exp != NULL && imp != NULL
            && (k->pub = knew(pc)) != NULL) {
        IMPORT_ARG ia = { imp, k->pub };

        if (!exp(k->full, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, import_pub_cb, &ia)) {
            kfree(k->pub);
            k->pub = NULL;
        }
    }
    ERR_clear_error();          /* a component may be unavailable here */
}

static void keys_free(KEYS *k)
{
    OSSL_FUNC_keymgmt_free_fn *kfree = FN(k->km, OSSL_FUNC_KEYMGMT_FREE,
                                          OSSL_FUNC_keymgmt_free_fn);

    if (kfree != NULL) {
        kfree(k->full);
        kfree(k->pub);
        kfree(k->empty);
    }
}

/* --- keymgmt --------------------------------------------------------------- */

static void check_keymgmt(void *pc, const OSSL_DISPATCH *km)
{
    OSSL_FUNC_keymgmt_new_fn *knew = FN(km, OSSL_FUNC_KEYMGMT_NEW,
                                        OSSL_FUNC_keymgmt_new_fn);
    OSSL_FUNC_keymgmt_free_fn *kfree = FN(km, OSSL_FUNC_KEYMGMT_FREE,
                                          OSSL_FUNC_keymgmt_free_fn);
    OSSL_FUNC_keymgmt_has_fn *has = FN(km, OSSL_FUNC_KEYMGMT_HAS,
                                       OSSL_FUNC_keymgmt_has_fn);
    OSSL_FUNC_keymgmt_match_fn *match = FN(km, OSSL_FUNC_KEYMGMT_MATCH,
                                           OSSL_FUNC_keymgmt_match_fn);
    OSSL_FUNC_keymgmt_dup_fn *dup = FN(km, OSSL_FUNC_KEYMGMT_DUP,
                                       OSSL_FUNC_keymgmt_dup_fn);
    OSSL_FUNC_keymgmt_import_fn *imp = FN(km, OSSL_FUNC_KEYMGMT_IMPORT,
                                          OSSL_FUNC_keymgmt_import_fn);
    OSSL_FUNC_keymgmt_export_fn *exp = FN(km, OSSL_FUNC_KEYMGMT_EXPORT,
                                          OSSL_FUNC_keymgmt_export_fn);
    OSSL_FUNC_keymgmt_get_params_fn *getp =
        FN(km, OSSL_FUNC_KEYMGMT_GET_PARAMS, OSSL_FUNC_keymgmt_get_params_fn);
    OSSL_FUNC_keymgmt_set_params_fn *setp =
        FN(km, OSSL_FUNC_KEYMGMT_SET_PARAMS, OSSL_FUNC_keymgmt_set_params_fn);
    OSSL_FUNC_keymgmt_gen_init_fn *gi = FN(km, OSSL_FUNC_KEYMGMT_GEN_INIT,
                                           OSSL_FUNC_keymgmt_gen_init_fn);
    OSSL_FUNC_keymgmt_gen_set_params_fn *gsp =
        FN(km, OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
           OSSL_FUNC_keymgmt_gen_set_params_fn);
    OSSL_FUNC_keymgmt_gen_fn *gen = FN(km, OSSL_FUNC_KEYMGMT_GEN,
                                       OSSL_FUNC_keymgmt_gen_fn);
    OSSL_FUNC_keymgmt_gen_cleanup_fn *gc =
        FN(km, OSSL_FUNC_KEYMGMT_GEN_CLEANUP, OSSL_FUNC_keymgmt_gen_cleanup_fn);
    OSSL_FUNC_keymgmt_load_fn *load = FN(km, OSSL_FUNC_KEYMGMT_LOAD,
                                         OSSL_FUNC_keymgmt_load_fn);
    OSSL_FUNC_keymgmt_import_types_fn *ityp =
        FN(km, OSSL_FUNC_KEYMGMT_IMPORT_TYPES, OSSL_FUNC_keymgmt_import_types_fn);
    OSSL_FUNC_keymgmt_export_types_fn *etyp =
        FN(km, OSSL_FUNC_KEYMGMT_EXPORT_TYPES, OSSL_FUNC_keymgmt_export_types_fn);
    unsigned char *big = OPENSSL_zalloc(BIG_PARAM);
    const char *field[] = { OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY };
    size_t lens[] = { 0, 1, BIG_PARAM };
    int ival = 7, n = 0;
    size_t i, j;
    void *e, *x, *ref = NULL;
    OSSL_PARAM p[2], q[4];

    if (knew == NULL || kfree == NULL || big == NULL) {
        CHECK(0, "keymgmt new/free present");
        OPENSSL_free(big);
        return;
    }
    if ((x = knew(NULL)) != NULL)
        kfree(x);
    e = knew(pc);
    CHECK(e != NULL, "keymgmt new");
    kfree(NULL);
    if (has != NULL) {
        CHECK(!has(NULL, OSSL_KEYMGMT_SELECT_KEYPAIR), "has(NULL)");
        CHECK(!has(e, OSSL_KEYMGMT_SELECT_PUBLIC_KEY), "has(empty key)");
    }
    if (match != NULL) {
        CHECK(!match(NULL, NULL, OSSL_KEYMGMT_SELECT_KEYPAIR), "match(NULL, NULL)");
        CHECK(!match(e, NULL, OSSL_KEYMGMT_SELECT_KEYPAIR), "match(key, NULL)");
        CHECK(!match(NULL, e, OSSL_KEYMGMT_SELECT_KEYPAIR), "match(NULL, key)");
    }
    if (dup != NULL) {
        CHECK(dup(NULL, OSSL_KEYMGMT_SELECT_ALL) == NULL, "dup(NULL)");
        kfree(dup(e, OSSL_KEYMGMT_SELECT_ALL));
    }
    if (imp != NULL) {
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, big, 1);
        p[1] = OSSL_PARAM_construct_end();
        CHECK(!imp(NULL, OSSL_KEYMGMT_SELECT_KEYPAIR, p), "import(NULL key)");
        CHECK(!imp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL), "import(NULL params)");
        p[0] = OSSL_PARAM_construct_end();
        CHECK(!imp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, p), "import(no params)");
        for (i = 0; i < 2; i++) {
            p[0] = OSSL_PARAM_construct_int(field[i], &ival);
            p[1] = OSSL_PARAM_construct_end();
            CHECK(!imp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, p),
                  "import(key field as an int)");
            for (j = 0; j < sizeof(lens) / sizeof(lens[0]); j++) {
                p[0] = OSSL_PARAM_construct_octet_string(field[i], big, lens[j]);
                CHECK(!imp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, p),
                      "import(empty / 1-byte / oversized key)");
            }
        }
        if (has != NULL)
            CHECK(!has(e, OSSL_KEYMGMT_SELECT_PUBLIC_KEY),
                  "failed import left material in the key");
    }
    if (exp != NULL) {
        CHECK(!exp(NULL, OSSL_KEYMGMT_SELECT_KEYPAIR, count_cb, &n),
              "export(NULL key)");
        CHECK(!exp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, count_cb, &n),
              "export(empty key)");
        CHECK(!exp(e, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL, NULL),
              "export(NULL callback)");
        CHECK(n == 0, "export called back for an empty key");
    }
    if (getp != NULL) {
        int bits = 0, sec = 0, mx = 0;

        q[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_BITS, &bits);
        q[1] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_SECURITY_BITS, &sec);
        q[2] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_MAX_SIZE, &mx);
        q[3] = OSSL_PARAM_construct_end();
        CHECK(!getp(NULL, q), "get_params(NULL key)");
        CHECK(getp(e, NULL), "get_params(NULL params)");
        (void)getp(e, q);       /* empty key: any answer, no crash */
    }
    if (setp != NULL) {
        p[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, &ival);
        p[1] = OSSL_PARAM_construct_end();
        CHECK(!setp(NULL, p), "set_params(NULL key)");
        CHECK(setp(e, NULL), "set_params(NULL params)");
        CHECK(!setp(e, p), "set_params(encoded public key as an int)");
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                 big, 3);
        CHECK(!setp(e, p), "set_params(truncated encoded public key)");
    }
    if (gi != NULL && gc != NULL) {
        void *g;

        if ((g = gi(NULL, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL)) != NULL)
            gc(g);
        if ((g = gi(pc, 0, NULL)) != NULL)
            gc(g);
        if (gsp != NULL) {
            CHECK(!gsp(NULL, NULL), "gen_set_params(NULL ctx)");
            if ((g = gi(pc, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL)) != NULL) {
                p[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_PROPERTIES, &ival);
                p[1] = OSSL_PARAM_construct_end();
                CHECK(gsp(g, NULL), "gen_set_params(NULL params)");
                (void)gsp(g, p);    /* typed wrongly: refuse or ignore */
                gc(g);
            }
        }
        gc(NULL);
    }
    if (gen != NULL)
        CHECK(gen(NULL, NULL, NULL) == NULL, "gen(NULL ctx)");
    if (load != NULL) {
        CHECK(load(NULL, sizeof(void *)) == NULL, "load(NULL reference)");
        CHECK(load(&ref, 3) == NULL, "load(wrong reference size)");
        CHECK(load(&ref, sizeof(ref)) == NULL, "load(reference to NULL)");
    }
    if (ityp != NULL)
        (void)ityp(OSSL_KEYMGMT_SELECT_KEYPAIR);
    if (etyp != NULL)
        (void)etyp(OSSL_KEYMGMT_SELECT_KEYPAIR);
    kfree(e);
    OPENSSL_free(big);
    ERR_clear_error();
}

/* Keymgmt paths that need key material. */
static void check_keymgmt_full(const KEYS *k)
{
    OSSL_FUNC_keymgmt_has_fn *has = FN(k->km, OSSL_FUNC_KEYMGMT_HAS,
                                       OSSL_FUNC_keymgmt_has_fn);
    OSSL_FUNC_keymgmt_match_fn *match = FN(k->km, OSSL_FUNC_KEYMGMT_MATCH,
                                           OSSL_FUNC_keymgmt_match_fn);
    OSSL_FUNC_keymgmt_import_fn *imp = FN(k->km, OSSL_FUNC_KEYMGMT_IMPORT,
                                          OSSL_FUNC_keymgmt_import_fn);
    OSSL_FUNC_keymgmt_export_fn *exp = FN(k->km, OSSL_FUNC_KEYMGMT_EXPORT,
                                          OSSL_FUNC_keymgmt_export_fn);
    OSSL_FUNC_keymgmt_get_params_fn *getp =
        FN(k->km, OSSL_FUNC_KEYMGMT_GET_PARAMS, OSSL_FUNC_keymgmt_get_params_fn);
    unsigned char one = 0;
    OSSL_PARAM p[2];

    if (match != NULL) {
        CHECK(!match(k->full, NULL, OSSL_KEYMGMT_SELECT_KEYPAIR),
              "match(full key, NULL)");
        CHECK(!match(NULL, k->full, OSSL_KEYMGMT_SELECT_KEYPAIR),
              "match(NULL, full key)");
    }
    if (exp != NULL)
        CHECK(!exp(k->full, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL, NULL),
              "export(full key, NULL callback)");
    if (getp != NULL)
        CHECK(getp(k->full, NULL), "get_params(full key, NULL params)");
    if (imp != NULL && has != NULL) {
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, &one, 1);
        p[1] = OSSL_PARAM_construct_end();
        CHECK(!imp(k->full, OSSL_KEYMGMT_SELECT_KEYPAIR, p),
              "import into a key that already holds material");
        CHECK(has(k->full, OSSL_KEYMGMT_SELECT_PRIVATE_KEY),
              "refused import damaged the key");
    }
    ERR_clear_error();
}

/* --- KEM ------------------------------------------------------------------ */

static void check_kem(void *pc, const OSSL_DISPATCH *d, const KEYS *k)
{
    OSSL_FUNC_kem_newctx_fn *newctx = FN(d, OSSL_FUNC_KEM_NEWCTX,
                                         OSSL_FUNC_kem_newctx_fn);
    OSSL_FUNC_kem_freectx_fn *freectx = FN(d, OSSL_FUNC_KEM_FREECTX,
                                           OSSL_FUNC_kem_freectx_fn);
    OSSL_FUNC_kem_dupctx_fn *dupctx = FN(d, OSSL_FUNC_KEM_DUPCTX,
                                         OSSL_FUNC_kem_dupctx_fn);
    OSSL_FUNC_kem_encapsulate_init_fn *ei =
        FN(d, OSSL_FUNC_KEM_ENCAPSULATE_INIT, OSSL_FUNC_kem_encapsulate_init_fn);
    OSSL_FUNC_kem_encapsulate_fn *en = FN(d, OSSL_FUNC_KEM_ENCAPSULATE,
                                          OSSL_FUNC_kem_encapsulate_fn);
    OSSL_FUNC_kem_decapsulate_init_fn *di =
        FN(d, OSSL_FUNC_KEM_DECAPSULATE_INIT, OSSL_FUNC_kem_decapsulate_init_fn);
    OSSL_FUNC_kem_decapsulate_fn *de = FN(d, OSSL_FUNC_KEM_DECAPSULATE,
                                          OSSL_FUNC_kem_decapsulate_fn);
    OSSL_FUNC_kem_set_ctx_params_fn *setp =
        FN(d, OSSL_FUNC_KEM_SET_CTX_PARAMS, OSSL_FUNC_kem_set_ctx_params_fn);
    OSSL_FUNC_kem_settable_ctx_params_fn *settable =
        FN(d, OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS,
           OSSL_FUNC_kem_settable_ctx_params_fn);
    unsigned char *ct = OPENSSL_zalloc(BUF_BYTES), *ss = OPENSSL_zalloc(BUF_BYTES);
    size_t cl = BUF_BYTES, sl = BUF_BYTES, cl2, sl2, x;
    void *c = NULL, *c2;

    if (newctx == NULL || freectx == NULL || ei == NULL || en == NULL
            || di == NULL || de == NULL || ct == NULL || ss == NULL) {
        CHECK(0, "KEM dispatch entries");
        goto end;
    }
    freectx(NULL);
    if (dupctx != NULL)
        CHECK(dupctx(NULL) == NULL, "KEM dupctx(NULL)");
    c = newctx(pc);
    CHECK(c != NULL, "KEM newctx");
    CHECK(!ei(NULL, k->empty, NULL), "encapsulate_init(NULL ctx)");
    CHECK(!ei(c, NULL, NULL), "encapsulate_init(NULL key)");
    CHECK(!ei(c, k->empty, NULL), "encapsulate_init(empty key)");
    CHECK(!di(NULL, k->empty, NULL), "decapsulate_init(NULL ctx)");
    CHECK(!di(c, NULL, NULL), "decapsulate_init(NULL key)");
    CHECK(!di(c, k->empty, NULL), "decapsulate_init(empty key)");
    CHECK(!en(NULL, ct, &cl, ss, &sl), "encapsulate(NULL ctx)");
    CHECK(!en(c, NULL, &cl, NULL, &sl), "encapsulate size query, no init");
    CHECK(!en(c, ct, &cl, ss, &sl), "encapsulate, no init");
    CHECK(!de(NULL, ss, &sl, ct, 32), "decapsulate(NULL ctx)");
    CHECK(!de(c, NULL, &sl, ct, 32), "decapsulate size query, no init");
    CHECK(!de(c, ss, &sl, ct, 32), "decapsulate, no init");
    if (setp != NULL) {
        CHECK(!setp(NULL, NULL), "KEM set_ctx_params(NULL ctx)");
        CHECK(setp(c, NULL), "KEM set_ctx_params(NULL params)");
    }
    if (settable != NULL)
        CHECK(settable(NULL, NULL) != NULL, "KEM settable_ctx_params(NULL)");
    if (k->full == NULL)
        goto end;

    if (k->pub != NULL)
        CHECK(!di(c, k->pub, NULL), "decapsulate_init(public-only key)");
    CHECK(ei(c, k->pub != NULL ? k->pub : k->full, NULL), "encapsulate_init");
    CHECK(!de(c, ss, &sl, ct, 32), "decapsulate on an encapsulate context");
    (void)en(c, NULL, NULL, NULL, NULL);
    cl = sl = 0;
    CHECK(en(c, NULL, &cl, NULL, &sl) && cl > 0 && sl > 0
          && cl <= BUF_BYTES && sl <= BUF_BYTES, "encapsulate size query");
    if (cl == 0 || sl == 0 || cl > BUF_BYTES || sl > BUF_BYTES)
        goto end;
    sl2 = sl;
    CHECK(!en(c, ct, NULL, ss, &sl2), "encapsulate(NULL ctlen)");
    cl2 = cl;
    CHECK(!en(c, ct, &cl2, NULL, &sl2), "encapsulate(NULL secret)");
    CHECK(!en(c, ct, &cl2, ss, NULL), "encapsulate(NULL secretlen)");
    cl2 = cl - 1; sl2 = sl;
    CHECK(!en(c, ct, &cl2, ss, &sl2), "encapsulate(short ciphertext buffer)");
    cl2 = cl; sl2 = sl - 1;
    CHECK(!en(c, ct, &cl2, ss, &sl2), "encapsulate(short secret buffer)");
    cl2 = cl; sl2 = sl;
    CHECK(en(c, ct, &cl2, ss, &sl2), "encapsulate");
    if (dupctx != NULL && (c2 = dupctx(c)) != NULL)
        freectx(c2);
    CHECK(!ei(c, k->empty, NULL), "encapsulate_init(empty key) after success");
    x = BUF_BYTES; sl = BUF_BYTES;
    CHECK(!en(c, ct + cl, &x, ss, &sl), "failed re-init kept the old key bound");

    CHECK(di(c, k->full, NULL), "decapsulate_init");
    x = BUF_BYTES; sl = BUF_BYTES;
    CHECK(!en(c, ct + cl, &x, ss, &sl), "encapsulate on a decapsulate context");
    sl = 0;
    CHECK(de(c, NULL, &sl, ct, cl2) && sl > 0, "decapsulate size query");
    sl = BUF_BYTES;
    CHECK(!de(c, ss, NULL, ct, cl2), "decapsulate(NULL secretlen)");
    CHECK(!de(c, ss, &sl, NULL, cl2), "decapsulate(NULL ciphertext, length)");
    CHECK(!de(c, ss, &sl, NULL, 0), "decapsulate(NULL ciphertext, 0)");
    CHECK(!de(c, ss, &sl, ct, 0), "decapsulate(empty ciphertext)");
    CHECK(!de(c, ss, &sl, ct, cl2 - 1), "decapsulate(truncated ciphertext)");
    CHECK(!de(c, ss, &sl, ct, cl2 + 1), "decapsulate(overlong ciphertext)");
    sl = 1;
    CHECK(!de(c, ss, &sl, ct, cl2), "decapsulate(short secret buffer)");
    sl = BUF_BYTES;
    CHECK(de(c, ss, &sl, ct, cl2), "decapsulate");
end:
    if (c != NULL)
        freectx(c);
    OPENSSL_free(ct);
    OPENSSL_free(ss);
    ERR_clear_error();
}

/* --- signature -------------------------------------------------------------- */

typedef int sig_init_fn(void *, void *, const OSSL_PARAM[]);

static void check_sig(void *pc, const OSSL_DISPATCH *d, const KEYS *k)
{
    OSSL_FUNC_signature_newctx_fn *newctx =
        FN(d, OSSL_FUNC_SIGNATURE_NEWCTX, OSSL_FUNC_signature_newctx_fn);
    OSSL_FUNC_signature_freectx_fn *freectx =
        FN(d, OSSL_FUNC_SIGNATURE_FREECTX, OSSL_FUNC_signature_freectx_fn);
    OSSL_FUNC_signature_dupctx_fn *dupctx =
        FN(d, OSSL_FUNC_SIGNATURE_DUPCTX, OSSL_FUNC_signature_dupctx_fn);
    OSSL_FUNC_signature_sign_fn *sign =
        FN(d, OSSL_FUNC_SIGNATURE_SIGN, OSSL_FUNC_signature_sign_fn);
    OSSL_FUNC_signature_verify_fn *verify =
        FN(d, OSSL_FUNC_SIGNATURE_VERIFY, OSSL_FUNC_signature_verify_fn);
    OSSL_FUNC_signature_digest_sign_init_fn *dsi =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
           OSSL_FUNC_signature_digest_sign_init_fn);
    OSSL_FUNC_signature_digest_verify_init_fn *dvi =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
           OSSL_FUNC_signature_digest_verify_init_fn);
    OSSL_FUNC_signature_digest_sign_fn *ds =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_SIGN, OSSL_FUNC_signature_digest_sign_fn);
    OSSL_FUNC_signature_digest_verify_fn *dv =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
           OSSL_FUNC_signature_digest_verify_fn);
    OSSL_FUNC_signature_digest_sign_update_fn *dsu =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
           OSSL_FUNC_signature_digest_sign_update_fn);
    OSSL_FUNC_signature_digest_sign_final_fn *dsf =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
           OSSL_FUNC_signature_digest_sign_final_fn);
    OSSL_FUNC_signature_digest_verify_update_fn *dvu =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
           OSSL_FUNC_signature_digest_verify_update_fn);
    OSSL_FUNC_signature_digest_verify_final_fn *dvf =
        FN(d, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
           OSSL_FUNC_signature_digest_verify_final_fn);
    OSSL_FUNC_signature_set_ctx_params_fn *setp =
        FN(d, OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
           OSSL_FUNC_signature_set_ctx_params_fn);
    OSSL_FUNC_signature_get_ctx_params_fn *getp =
        FN(d, OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
           OSSL_FUNC_signature_get_ctx_params_fn);
    OSSL_FUNC_signature_settable_ctx_params_fn *settable =
        FN(d, OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
           OSSL_FUNC_signature_settable_ctx_params_fn);
    OSSL_FUNC_signature_gettable_ctx_params_fn *gettable =
        FN(d, OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
           OSSL_FUNC_signature_gettable_ctx_params_fn);
    /* The non-digest inits share one shape: (ctx, key, params). */
    struct { int id; int sign; } inits[] = {
        { OSSL_FUNC_SIGNATURE_SIGN_INIT, 1 },
        { OSSL_FUNC_SIGNATURE_VERIFY_INIT, 0 },
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, 1 },
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, 0 },
#endif
    };
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
    sig_init_fn *smi = FN(d, OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, sig_init_fn);
    sig_init_fn *vmi = FN(d, OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, sig_init_fn);
    OSSL_FUNC_signature_sign_message_update_fn *smu =
        FN(d, OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE,
           OSSL_FUNC_signature_sign_message_update_fn);
    OSSL_FUNC_signature_sign_message_final_fn *smf =
        FN(d, OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL,
           OSSL_FUNC_signature_sign_message_final_fn);
    OSSL_FUNC_signature_verify_message_update_fn *vmu =
        FN(d, OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE,
           OSSL_FUNC_signature_verify_message_update_fn);
    OSSL_FUNC_signature_verify_message_final_fn *vmf =
        FN(d, OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL,
           OSSL_FUNC_signature_verify_message_final_fn);
#endif
    static const unsigned char msg[] = "entry-point guard sweep";
    unsigned char *sig = OPENSSL_zalloc(BUF_BYTES), *ctxbig = OPENSSL_zalloc(300);
    size_t n = sizeof(msg) - 1, l = BUF_BYTES, max = 0, i;
    int ival = 7;
    void *c = NULL, *c2;
    OSSL_PARAM p[2];

    if (newctx == NULL || freectx == NULL || dsi == NULL || dvi == NULL
            || ds == NULL || dv == NULL || sig == NULL || ctxbig == NULL) {
        CHECK(0, "signature dispatch entries");
        goto end;
    }
    freectx(NULL);
    if (dupctx != NULL)
        CHECK(dupctx(NULL) == NULL, "signature dupctx(NULL)");
    c = newctx(pc, NULL);
    CHECK(c != NULL, "signature newctx");

    /* Every init: NULL ctx, NULL key, empty key, public-only for signing. */
    for (i = 0; i < sizeof(inits) / sizeof(inits[0]); i++) {
        sig_init_fn *f = FN(d, inits[i].id, sig_init_fn);

        if (f == NULL)
            continue;
        CHECK(!f(NULL, k->empty, NULL), "init(NULL ctx)");
        CHECK(!f(c, NULL, NULL), "init(NULL key)");
        CHECK(!f(c, k->empty, NULL), "init(empty key)");
        if (inits[i].sign && k->pub != NULL)
            CHECK(!f(c, k->pub, NULL), "sign init(public-only key)");
    }
    CHECK(!dsi(NULL, NULL, k->empty, NULL), "digest_sign_init(NULL ctx)");
    CHECK(!dsi(c, NULL, NULL, NULL), "digest_sign_init(NULL key)");
    CHECK(!dsi(c, NULL, k->empty, NULL), "digest_sign_init(empty key)");
    CHECK(!dvi(NULL, NULL, k->empty, NULL), "digest_verify_init(NULL ctx)");
    CHECK(!dvi(c, NULL, NULL, NULL), "digest_verify_init(NULL key)");
    CHECK(!dvi(c, NULL, k->empty, NULL), "digest_verify_init(empty key)");

    /* Every operation on a NULL and on a never-initialized context. */
    for (i = 0; i < 2; i++) {
        void *cc = i == 0 ? NULL : c;

        l = BUF_BYTES;
        if (sign != NULL) {
            CHECK(!sign(cc, NULL, &l, 0, msg, n), "sign size query, no init");
            CHECK(!sign(cc, sig, &l, BUF_BYTES, msg, n), "sign, no init");
        }
        if (verify != NULL)
            CHECK(!verify(cc, sig, 10, msg, n), "verify, no init");
        CHECK(!ds(cc, NULL, &l, 0, msg, n), "digest_sign size query, no init");
        CHECK(!ds(cc, sig, &l, BUF_BYTES, msg, n), "digest_sign, no init");
        CHECK(!dv(cc, sig, 10, msg, n), "digest_verify, no init");
        if (dsu != NULL)
            CHECK(!dsu(cc, msg, n), "digest_sign_update, no init");
        if (dsf != NULL)
            CHECK(!dsf(cc, NULL, &l, 0), "digest_sign_final, no init");
        if (dvu != NULL)
            CHECK(!dvu(cc, msg, n), "digest_verify_update, no init");
        if (dvf != NULL)
            CHECK(!dvf(cc, sig, 10), "digest_verify_final, no init");
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
        if (smu != NULL)
            CHECK(!smu(cc, msg, n), "sign_message_update, no init");
        if (smf != NULL)
            CHECK(!smf(cc, NULL, &l, 0), "sign_message_final, no init");
        if (vmu != NULL)
            CHECK(!vmu(cc, msg, n), "verify_message_update, no init");
        if (vmf != NULL)
            CHECK(!vmf(cc), "verify_message_final, no init");
#endif
    }
    if (setp != NULL) {
        CHECK(!setp(NULL, NULL), "signature set_ctx_params(NULL ctx)");
        CHECK(setp(c, NULL), "signature set_ctx_params(NULL params)");
    }
    if (getp != NULL) {
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID,
                                                 sig, BUF_BYTES);
        p[1] = OSSL_PARAM_construct_end();
        CHECK(!getp(NULL, p), "signature get_ctx_params(NULL ctx)");
        CHECK(getp(c, NULL), "signature get_ctx_params(NULL params)");
        CHECK(!getp(c, p), "algorithm-id before init");
    }
    if (settable != NULL)
        (void)settable(NULL, NULL);
    if (gettable != NULL)
        (void)gettable(NULL, NULL);
    if (k->full == NULL)
        goto end;

    /* Sign side. */
    CHECK(dsi(c, NULL, k->full, NULL), "digest_sign_init");
    CHECK(!ds(c, NULL, NULL, 0, msg, n), "digest_sign size query, NULL siglen");
    CHECK(ds(c, NULL, &max, 0, msg, n) && max > 0 && max <= BUF_BYTES,
          "digest_sign size query");
    if (max == 0 || max > BUF_BYTES)
        goto end;
    l = max;
    CHECK(!ds(c, sig, &l, max, NULL, n), "digest_sign(NULL message, length)");
    CHECK(!ds(c, sig, &l, 0, msg, n), "digest_sign(no room)");
    CHECK(!dv(c, sig, 10, msg, n), "verify on a sign context");
    if (dsu != NULL)
        CHECK(!dsu(c, NULL, 5), "digest_sign_update(NULL data, length)");
    if (dsf != NULL)
        CHECK(!dsf(c, sig, NULL, max), "digest_sign_final(NULL siglen)");
    if (setp != NULL) {
        p[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DIGEST, &ival);
        p[1] = OSSL_PARAM_construct_end();
        CHECK(!setp(c, p), "digest param as an int");
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
        p[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, &ival);
        CHECK(!setp(c, p), "context string as an int");
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                 ctxbig, 300);
        CHECK(!setp(c, p), "context string over 255 bytes");
#endif
    }
    CHECK(dsi(c, NULL, k->full, NULL), "digest_sign_init (fresh)");
    l = max;
    CHECK(ds(c, sig, &l, max, msg, n), "digest_sign");
    if (dupctx != NULL && (c2 = dupctx(c)) != NULL)
        freectx(c2);
    CHECK(!dsi(c, NULL, k->empty, NULL), "digest_sign_init(empty) after success");
    max = BUF_BYTES;
    CHECK(!ds(c, sig + l, &max, BUF_BYTES - l, msg, n),
          "failed re-init kept the old key bound");

    /* Verify side. */
    CHECK(dvi(c, NULL, k->pub != NULL ? k->pub : k->full, NULL),
          "digest_verify_init");
    max = BUF_BYTES;
    CHECK(!ds(c, NULL, &max, 0, msg, n), "sign on a verify context");
    CHECK(!dv(c, NULL, l, msg, n), "digest_verify(NULL signature, length)");
    CHECK(!dv(c, NULL, 0, msg, n), "digest_verify(NULL signature, 0)");
    CHECK(!dv(c, sig, 0, msg, n), "digest_verify(empty signature)");
    CHECK(!dv(c, sig, 3, msg, n), "digest_verify(3-byte signature)");
    CHECK(!dv(c, sig, l, NULL, n), "digest_verify(NULL message, length)");
    if (dvf != NULL)
        CHECK(!dvf(c, NULL, 10), "digest_verify_final(NULL signature)");
    CHECK(dvi(c, NULL, k->pub != NULL ? k->pub : k->full, NULL),
          "digest_verify_init (fresh)");
    CHECK(dv(c, sig, l, msg, n), "digest_verify");

#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
    if (smi != NULL && smu != NULL && smf != NULL) {
        CHECK(smi(c, k->full, NULL), "sign_message_init");
        CHECK(!smu(c, NULL, 5), "sign_message_update(NULL data, length)");
        CHECK(!smf(c, NULL, NULL, 0), "sign_message_final(NULL siglen)");
        if (vmf != NULL)
            CHECK(!vmf(c), "verify_message_final on a sign context");
    }
    if (vmi != NULL && vmf != NULL) {
        CHECK(vmi(c, k->pub != NULL ? k->pub : k->full, NULL),
              "verify_message_init");
        CHECK(!vmf(c), "verify_message_final without a signature");
    }
#endif
end:
    if (c != NULL)
        freectx(c);
    OPENSSL_free(sig);
    OPENSSL_free(ctxbig);
    ERR_clear_error();
}

/* --- encoders / decoders ---------------------------------------------------- */

static int decoded_cb(const OSSL_PARAM params[], void *arg)
{
    (void)params;
    (void)arg;
    return 1;
}

static void check_encoder(OSSL_PROVIDER *prov, void *pc, const OSSL_ALGORITHM *a)
{
    const OSSL_DISPATCH *d = a->implementation;
    OSSL_FUNC_encoder_newctx_fn *newctx = FN(d, OSSL_FUNC_ENCODER_NEWCTX,
                                             OSSL_FUNC_encoder_newctx_fn);
    OSSL_FUNC_encoder_freectx_fn *freectx = FN(d, OSSL_FUNC_ENCODER_FREECTX,
                                               OSSL_FUNC_encoder_freectx_fn);
    OSSL_FUNC_encoder_encode_fn *encode = FN(d, OSSL_FUNC_ENCODER_ENCODE,
                                             OSSL_FUNC_encoder_encode_fn);
    OSSL_FUNC_encoder_does_selection_fn *does =
        FN(d, OSSL_FUNC_ENCODER_DOES_SELECTION, OSSL_FUNC_encoder_does_selection_fn);
    const OSSL_DISPATCH *km = keymgmt_for(prov, a->algorithm_names);
    OSSL_PARAM abstract[1] = { OSSL_PARAM_END };
    const int sel = OSSL_KEYMGMT_SELECT_ALL;
    KEYS k;
    void *c, *x;

    if (newctx == NULL || freectx == NULL || encode == NULL) {
        CHECK(0, "encoder dispatch entries");
        return;
    }
    keys_make(pc, km, &k, 0);
    if ((x = newctx(NULL)) != NULL)
        freectx(x);
    freectx(NULL);
    c = newctx(pc);
    CHECK(c != NULL, "encoder newctx");
    CHECK(!encode(NULL, NULL, k.empty, NULL, sel, NULL, NULL), "encode(NULL ctx)");
    CHECK(!encode(c, NULL, NULL, NULL, sel, NULL, NULL), "encode(NULL key)");
    CHECK(!encode(c, NULL, NULL, abstract, sel, NULL, NULL),
          "encode(abstract object only)");
    if (k.empty != NULL)
        CHECK(!encode(c, NULL, k.empty, NULL, sel, NULL, NULL),
              "encode(empty key, NULL BIO)");
    if (does != NULL)
        (void)does(NULL, sel);
    if (c != NULL)
        freectx(c);
    keys_free(&k);
    ERR_clear_error();
}

static void check_decoder(void *pc, const OSSL_DISPATCH *d)
{
    OSSL_FUNC_decoder_newctx_fn *newctx = FN(d, OSSL_FUNC_DECODER_NEWCTX,
                                             OSSL_FUNC_decoder_newctx_fn);
    OSSL_FUNC_decoder_freectx_fn *freectx = FN(d, OSSL_FUNC_DECODER_FREECTX,
                                               OSSL_FUNC_decoder_freectx_fn);
    OSSL_FUNC_decoder_decode_fn *decode = FN(d, OSSL_FUNC_DECODER_DECODE,
                                             OSSL_FUNC_decoder_decode_fn);
    OSSL_FUNC_decoder_does_selection_fn *does =
        FN(d, OSSL_FUNC_DECODER_DOES_SELECTION, OSSL_FUNC_decoder_does_selection_fn);
    void *c, *x;

    if (newctx == NULL || freectx == NULL || decode == NULL) {
        CHECK(0, "decoder dispatch entries");
        return;
    }
    if ((x = newctx(NULL)) != NULL)
        freectx(x);
    freectx(NULL);
    c = newctx(pc);
    CHECK(c != NULL, "decoder newctx");
    CHECK(!decode(NULL, NULL, 0, decoded_cb, NULL, NULL, NULL), "decode(NULL ctx)");
    CHECK(!decode(c, NULL, 0, decoded_cb, NULL, NULL, NULL), "decode(NULL BIO)");
    CHECK(!decode(c, NULL, 0, NULL, NULL, NULL, NULL), "decode(NULL callback)");
    if (does != NULL)
        (void)does(NULL, 0);
    if (c != NULL)
        freectx(c);
    ERR_clear_error();
}

/* --- driver ----------------------------------------------------------------- */

/* Full-key checks run once per distinct implementation table. */
static int first_of_impl(const void *impls[], size_t *nimpl, const void *d)
{
    size_t i;

    for (i = 0; i < *nimpl; i++)
        if (impls[i] == d)
            return 0;
    return 1;
}

static void mark_impl(const void *impls[], size_t *nimpl, const void *d)
{
    if (*nimpl < MAX_IMPLS)
        impls[(*nimpl)++] = d;
}

static void sweep_op(OSSL_PROVIDER *prov, void *pc, int op, const char *label)
{
    const OSSL_ALGORITHM *a;
    const void *done[MAX_IMPLS];
    size_t ndone = 0, nalg = 0, nfull = 0;
    char name[128];
    int nc = 0;

    for (a = OSSL_PROVIDER_query_operation(prov, op, &nc);
         a != NULL && a->algorithm_names != NULL; a++, nalg++) {
        const OSSL_DISPATCH *km;
        KEYS k;
        int want_full;

        cur = first_name(a->algorithm_names, name, sizeof(name));
        switch (op) {
        case OSSL_OP_KEYMGMT:
            check_keymgmt(pc, a->implementation);
            break;
        case OSSL_OP_ENCODER:
            check_encoder(prov, pc, a);
            break;
        case OSSL_OP_DECODER:
            check_decoder(pc, a->implementation);
            break;
        default:                /* KEM / signature: need keys */
            if ((km = keymgmt_for(prov, a->algorithm_names)) == NULL) {
                CHECK(0, "no keymgmt for this algorithm");
                break;
            }
            want_full = first_of_impl(done, &ndone, a->implementation);
            keys_make(pc, km, &k, want_full);
            if (k.full != NULL) {
                mark_impl(done, &ndone, a->implementation);
                check_keymgmt_full(&k);
                nfull++;
            }
            if (op == OSSL_OP_KEM)
                check_kem(pc, a->implementation, &k);
            else
                check_sig(pc, a->implementation, &k);
            keys_free(&k);
            break;
        }
    }
    printf("  %-10s %3zu algorithms", label, nalg);
    if (op == OSSL_OP_KEM || op == OSSL_OP_SIGNATURE)
        printf(", %zu implementation(s) driven with a full key", nfull);
    printf("\n");
    if ((op == OSSL_OP_KEM || op == OSSL_OP_SIGNATURE) && nalg > 0) {
        cur = label;
        CHECK(nfull > 0, "no implementation could generate a key");
    }
}

#define DECLARED "exp-guard"

/* Declare a hybrid KEM, so that the functions of declared ones are swept too.
 * 1 on success; takes effect when this provider loads. */
static int declare_kem(OSSL_LIB_CTX *ctx)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    FILE *f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_entry_guard");
    int ok;

    if (f == NULL)
        return 0;
    fprintf(f, "openssl_conf = c\n[c]\nproviders = p\n[p]\n"
            HYBRID_TEST_PROV " = h\n[h]\nmodule = %s/hybrid.so\n"
            HYBRID_CONF_DEFINE_KEM " = " DECLARED "\n"
            DECLARED ".alg1 = X25519\n" DECLARED ".alg1-is-kem = 0\n"
            DECLARED ".alg2 = X448\n" DECLARED ".alg2-is-kem = 0\n"
            DECLARED ".combiner = concat\n", hybrid_test_modules_dir());
    ok = fclose(f) == 0 && OSSL_LIB_CTX_load_config(ctx, cnf);
    remove(cnf);
    return ok;
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    OSSL_PROVIDER *hyb;
    void *pc;
    int nc = 0;

    if (ctx == NULL)
        return 1;
    setvbuf(stdout, NULL, _IONBF, 0);   /* a crash still shows the last line */
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL || !declare_kem(ctx)
            || (hyb = hybrid_test_load(ctx, HYBRID_TEST_PROV)) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);
    ERR_clear_error();
    pc = OSSL_PROVIDER_get0_provider_ctx(hyb);

    printf("entry-point guard sweep (direct dispatch, hostile arguments)\n");
    printf("============================================================\n");
    sweep_op(hyb, pc, OSSL_OP_KEYMGMT, "keymgmt");
    sweep_op(hyb, pc, OSSL_OP_KEM, "kem");
    sweep_op(hyb, pc, OSSL_OP_SIGNATURE, "signature");
    sweep_op(hyb, pc, OSSL_OP_ENCODER, "encoder");
    sweep_op(hyb, pc, OSSL_OP_DECODER, "decoder");

    cur = "provider";
    CHECK(hybrid_test_offers(ctx, DECLARED, HYBRID_TEST_PROPQ),
          "the declared KEM is among the swept algorithms");
    CHECK(OSSL_PROVIDER_query_operation(hyb, 9999, &nc) == NULL,
          "query_operation(unknown operation)");
    (void)OSSL_PROVIDER_get_params(hyb, NULL);
    CHECK(!OSSL_PROVIDER_get_capabilities(hyb, "TLS-GROUP", NULL, NULL),
          "get_capabilities(TLS-GROUP, NULL callback)");
    CHECK(!OSSL_PROVIDER_get_capabilities(hyb, "TLS-SIGALG", NULL, NULL),
          "get_capabilities(TLS-SIGALG, NULL callback)");
    ERR_clear_error();

    printf("%d checks, %d failures\n", checks, fails);
    hybrid_test_libctx_free(ctx);
    return fails == 0 ? 0 : 1;
}
