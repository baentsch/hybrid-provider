/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * EVP_PKEY parameter round-trip / gettable-param parity (analog of oqsprovider's
 * oqs_test_evp_pkey_params, hybrid slice).
 *
 * Exercises the keymgmt export/import + get_params surface directly, without
 * going through DER encoders (that path is covered by hybrid_encode_test): for
 * each hybrid KEM and signature it
 *   - queries the standard descriptor params (bits, security-bits, max-size) and
 *     asserts they are populated and sane;
 *   - for KEMs, reads ENCODED_PUBLIC_KEY and checks its length equals the sum of
 *     the component public-key lengths (raw-concat wire form);
 *   - exports the public key with EVP_PKEY_todata(), re-imports it with
 *     EVP_PKEY_fromdata(), and requires EVP_PKEY_eq() == 1; for KEMs the key
 *     pair too, and for a KEM with a component whose private key imports as an
 *     integer (EC, curveSM2) the layout of that component's private key
 *     (check_kem_integer_private, #162);
 *   - for signatures, additionally signs with the original key and verifies with
 *     the param-reimported public key, and signs with the param-reimported
 *     keypair and verifies with the original, proving both reimports are
 *     functional and not merely byte-equal.
 *
 * Drives the full master tables. Algorithms whose components are unavailable
 * (e.g. Frodo/BIKE/HQC without oqsprovider, or any PQ on 3.4) self-skip.
 */
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/core_dispatch.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/bn.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"    /* hybrid_test_keygen, _reimport */

/* The OSSL_DISPATCH terminator is spelled out as { 0, NULL } rather than via the
 * OSSL_DISPATCH_END convenience macro, which only exists from OpenSSL 3.2 — this
 * in-test deterministic-RAND provider must also build on the 3.0/3.1 floor. */

static int tests, passed, failed, skipped;
#define FAIL(...) do { failed++; printf("FAIL: "); printf(__VA_ARGS__); \
    printf("\n"); ERR_print_errors_fp(stdout); } while (0)

/* Common descriptor-param + public-key todata/fromdata/eq round-trip.
 * Returns 1 on success, 0 on hard failure. */
static int common_params(OSSL_LIB_CTX *ctx, EVP_PKEY *k, const char *alg)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY *copy = NULL;
    EVP_PKEY_CTX *fc = NULL;
    int bits = 0, sec = 0, size = 0, ok = 0;

    if (EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_BITS, &bits) <= 0 || bits <= 0)
        { FAIL("%s: BITS not reported", alg); goto end; }
    if (EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_SECURITY_BITS, &sec) <= 0
            || sec <= 0)
        { FAIL("%s: SECURITY_BITS not reported", alg); goto end; }
    if (EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_MAX_SIZE, &size) <= 0
            || size <= 0)
        { FAIL("%s: MAX_SIZE not reported", alg); goto end; }

    /* Export public key to OSSL_PARAMs, re-import, compare. */
    if (EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) <= 0 || params == NULL)
        { FAIL("%s: todata(PUBLIC) failed", alg); goto end; }
    fc = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    if (fc == NULL || EVP_PKEY_fromdata_init(fc) <= 0
            || EVP_PKEY_fromdata(fc, &copy, EVP_PKEY_PUBLIC_KEY, params) <= 0
            || copy == NULL)
        { FAIL("%s: fromdata(PUBLIC) failed", alg); goto end; }
    if (EVP_PKEY_eq(k, copy) != 1)
        { FAIL("%s: EVP_PKEY_eq after param round-trip != 1", alg); goto end; }
    ok = 1;
end:
    OSSL_PARAM_free(params);
    EVP_PKEY_free(copy);
    EVP_PKEY_CTX_free(fc);
    return ok;
}

/*
 * ---------------------------------------------------------------------------
 * DRBG threading (issue #44): the probabilistic component operations — keygen,
 * encapsulate, sign — must draw randomness from the DRBG of the provider's OWN
 * library context, not the global default. We prove it with a tiny deterministic
 * RAND provider installed as the DRBG of a private libctx: if a component op
 * genuinely observes that DRBG, the same op run in two independent libctxs that
 * both carry the same deterministic DRBG yields byte-identical output, while the
 * same op under the real (entropic) DRBG yields something different (confirming
 * the op is truly randomized, so the match is not a keygen artefact).
 *
 * The RAND below is a self-contained builtin provider using only public API
 * (mirrors OpenSSL's test/testutil/fake_random.c, minus the internal-header
 * callback hook): a per-instance counter emitted as a deterministic byte stream.
 * ---------------------------------------------------------------------------
 */
typedef struct { int state; unsigned char ctr; } DET_RAND;

static void *det_rand_newctx(void *provctx, void *parent,
                             const OSSL_DISPATCH *parent_disp)
{
    DET_RAND *r = OPENSSL_zalloc(sizeof(*r));

    if (r != NULL)
        r->state = EVP_RAND_STATE_UNINITIALISED;
    return r;
}

static void det_rand_freectx(void *vr) { OPENSSL_free(vr); }

static int det_rand_instantiate(void *vr, unsigned int strength, int pr,
                                const unsigned char *pstr, size_t pstr_len,
                                const OSSL_PARAM params[])
{
    DET_RAND *r = vr;

    r->state = EVP_RAND_STATE_READY;
    r->ctr = 0;                     /* fresh, repeatable stream per instance */
    return 1;
}

static int det_rand_uninstantiate(void *vr)
{
    ((DET_RAND *)vr)->state = EVP_RAND_STATE_UNINITIALISED;
    return 1;
}

static int det_rand_generate(void *vr, unsigned char *out, size_t outlen,
                             unsigned int strength, int pr,
                             const unsigned char *adin, size_t adinlen)
{
    DET_RAND *r = vr;

    while (outlen-- > 0)
        *out++ = r->ctr++;
    return 1;
}

static int det_rand_enable_locking(void *vr) { return 1; }

static int det_rand_get_ctx_params(void *vr, OSSL_PARAM params[])
{
    DET_RAND *r = vr;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STATE)) != NULL
            && !OSSL_PARAM_set_int(p, r->state))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STRENGTH)) != NULL
            && !OSSL_PARAM_set_int(p, 256))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_MAX_REQUEST)) != NULL
            && !OSSL_PARAM_set_size_t(p, INT_MAX))
        return 0;
    return 1;
}

static const OSSL_PARAM *det_rand_gettable_ctx_params(void *vr, void *provctx)
{
    static const OSSL_PARAM t[] = {
        OSSL_PARAM_int(OSSL_RAND_PARAM_STATE, NULL),
        OSSL_PARAM_uint(OSSL_RAND_PARAM_STRENGTH, NULL),
        OSSL_PARAM_size_t(OSSL_RAND_PARAM_MAX_REQUEST, NULL),
        OSSL_PARAM_END
    };
    return t;
}

static const OSSL_DISPATCH det_rand_functions[] = {
    { OSSL_FUNC_RAND_NEWCTX, (void (*)(void))det_rand_newctx },
    { OSSL_FUNC_RAND_FREECTX, (void (*)(void))det_rand_freectx },
    { OSSL_FUNC_RAND_INSTANTIATE, (void (*)(void))det_rand_instantiate },
    { OSSL_FUNC_RAND_UNINSTANTIATE, (void (*)(void))det_rand_uninstantiate },
    { OSSL_FUNC_RAND_GENERATE, (void (*)(void))det_rand_generate },
    { OSSL_FUNC_RAND_ENABLE_LOCKING, (void (*)(void))det_rand_enable_locking },
    { OSSL_FUNC_RAND_GETTABLE_CTX_PARAMS,
        (void (*)(void))det_rand_gettable_ctx_params },
    { OSSL_FUNC_RAND_GET_CTX_PARAMS, (void (*)(void))det_rand_get_ctx_params },
    { 0, NULL }
};

static const OSSL_ALGORITHM det_rand_algs[] = {
    { "DET", "provider=det-rand", det_rand_functions },
    { NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *det_rand_query(void *provctx, int op, int *no_cache)
{
    *no_cache = 0;
    return op == OSSL_OP_RAND ? det_rand_algs : NULL;
}

static const OSSL_DISPATCH det_rand_method[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))OSSL_LIB_CTX_free },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))det_rand_query },
    { 0, NULL }
};

static int det_rand_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                         const OSSL_DISPATCH **out, void **provctx)
{
    if ((*provctx = OSSL_LIB_CTX_new()) == NULL)
        return 0;
    *out = det_rand_method;
    return 1;
}

/*
 * A private libctx with default + hybrid loaded. If det != 0 the deterministic
 * RAND above is installed as the DRBG; otherwise the real DRBG is used. The
 * provider handles are retained so they can be unloaded before the libctx is
 * freed — required for a leak-clean teardown under LeakSanitizer (same pattern
 * as hybrid_compctx_test). `ctx == NULL` means setup failed.
 */
typedef struct {
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *provs[3];    /* [det-rand], default, hybrid */
    int n;
} DRBG_ENV;

static DRBG_ENV drbg_env(int det)
{
    DRBG_ENV e;
    const char *mods = getenv("OPENSSL_MODULES");

    memset(&e, 0, sizeof(e));
    if ((e.ctx = OSSL_LIB_CTX_new()) == NULL)
        return e;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(e.ctx, mods);
    if (det) {
        if (!OSSL_PROVIDER_add_builtin(e.ctx, "det-rand", det_rand_init)
                || !RAND_set_DRBG_type(e.ctx, "DET", NULL, NULL, NULL)
                || (e.provs[e.n] = OSSL_PROVIDER_load(e.ctx, "det-rand"))
                       == NULL)
            goto err;
        e.n++;
    }
    if ((e.provs[e.n] = OSSL_PROVIDER_load(e.ctx, HYBRID_TEST_PLATFORM))
            == NULL)
        goto err;
    e.n++;
    if ((e.provs[e.n] = OSSL_PROVIDER_load(e.ctx, HYBRID_TEST_PROV)) == NULL)
        goto err;
    e.n++;
    return e;
err:
    while (e.n-- > 0)
        OSSL_PROVIDER_unload(e.provs[e.n]);
    OSSL_LIB_CTX_free(e.ctx);
    e.ctx = NULL;
    return e;
}

static void drbg_env_free(DRBG_ENV *e)
{
    while (e->n-- > 0)
        OSSL_PROVIDER_unload(e->provs[e->n]);
    OSSL_LIB_CTX_free(e->ctx);
}

/* The hybrid's concatenated PUBLIC-key octet, via todata (or NULL). It is a
 * deterministic function of the private key, so it fingerprints a keygen for
 * BOTH families (unlike the private octet, which the keymgmt only exports for
 * raw-key classical components, not EC/RSA). */
static unsigned char *key_pub_bytes(EVP_PKEY *k, size_t *len)
{
    OSSL_PARAM *params = NULL, *p;
    unsigned char *out = NULL;

    if (EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) > 0
            && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        out = OPENSSL_memdup(p->data, p->data_size);
        *len = p->data_size;
    }
    OSSL_PARAM_free(params);
    return out;
}

/* keygen -> the hybrid public-key octet (or NULL if components unavailable). */
static unsigned char *op_keygen(OSSL_LIB_CTX *ctx, const char *alg, size_t *len)
{
    EVP_PKEY *k = hybrid_test_keygen(ctx, alg);
    unsigned char *b = (k != NULL) ? key_pub_bytes(k, len) : NULL;

    EVP_PKEY_free(k);
    return b;
}

/* encapsulate to a fixed public key (its encoded bytes, imported into `ctx` so
 * only the encapsulation randomness varies) -> ciphertext (or NULL). */
static unsigned char *op_encaps(OSSL_LIB_CTX *ctx, const char *alg,
                                const unsigned char *pub, size_t publen,
                                size_t *len)
{
    EVP_PKEY_CTX *fc = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *kc = NULL;
    unsigned char *ct = NULL, *ss = NULL;
    size_t ctlen = 0, sslen = 0;
    OSSL_PARAM pp[2];

    pp[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                              (void *)pub, publen);
    pp[1] = OSSL_PARAM_construct_end();
    if (fc == NULL || EVP_PKEY_fromdata_init(fc) <= 0
            || EVP_PKEY_fromdata(fc, &pk, EVP_PKEY_PUBLIC_KEY, pp) <= 0)
        goto end;
    kc = EVP_PKEY_CTX_new_from_pkey(ctx, pk, HYBRID_TEST_PROPQ);
    if (kc == NULL || EVP_PKEY_encapsulate_init(kc, NULL) <= 0
            || EVP_PKEY_encapsulate(kc, NULL, &ctlen, NULL, &sslen) <= 0
            || (ct = OPENSSL_malloc(ctlen)) == NULL
            || (ss = OPENSSL_malloc(sslen)) == NULL
            || EVP_PKEY_encapsulate(kc, ct, &ctlen, ss, &sslen) <= 0) {
        OPENSSL_free(ct);
        ct = NULL;
    } else {
        *len = ctlen;
    }
end:
    OPENSSL_free(ss);
    EVP_PKEY_CTX_free(fc);
    EVP_PKEY_CTX_free(kc);
    EVP_PKEY_free(pk);
    return ct;
}

/* keygen + sign one fixed message under `ctx` -> signature (or NULL). Both the
 * keygen and the signing draw from ctx's DRBG, so a deterministic DRBG makes the
 * whole chain reproducible; if EITHER op ignored the libctx DRBG, two runs under
 * the same deterministic DRBG would diverge. (Transporting one fixed key instead
 * is not possible here: the keymgmt does not export an EC private octet — see
 * key_pub_bytes.) */
static unsigned char *op_keygen_sign(OSSL_LIB_CTX *ctx, const char *alg,
                                     const unsigned char *msg, size_t msglen,
                                     size_t *len)
{
    EVP_PKEY *pk = hybrid_test_keygen(ctx, alg);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    size_t n = 0;

    if (pk == NULL || m == NULL
            || EVP_DigestSignInit_ex(m, NULL, NULL, ctx, HYBRID_TEST_PROPQ,
                                     pk, NULL) <= 0
            || EVP_DigestSign(m, NULL, &n, msg, msglen) <= 0
            || (sig = OPENSSL_malloc(n)) == NULL
            || EVP_DigestSign(m, sig, &n, msg, msglen) <= 0) {
        OPENSSL_free(sig);
        sig = NULL;
    } else {
        *len = n;
    }
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pk);
    return sig;
}

/* Verdict for one probabilistic op run under: det DRBG (a), the same det DRBG in
 * a second libctx (b), and the live DRBG (live). Same det DRBG must reproduce
 * byte-for-byte (the op observed that libctx's DRBG); the live DRBG must differ
 * (the op is genuinely randomized, so the match is not an artefact). */
static void drbg_verdict(const char *alg, const char *what,
                         const unsigned char *a, size_t la,
                         const unsigned char *b, size_t lb,
                         const unsigned char *live, size_t ll)
{
    if (a == NULL || b == NULL || live == NULL)
        FAIL("%s: %s: op failed under a configured DRBG", alg, what);
    else if (la != lb || memcmp(a, b, la) != 0)
        FAIL("%s: %s: same deterministic DRBG gave different output -> op did "
             "not observe the libctx DRBG", alg, what);
    else if (la == ll && memcmp(a, live, la) == 0)
        FAIL("%s: %s: deterministic and live DRBG matched -> op not actually "
             "randomized", alg, what);
    else {
        printf("PASS (det reproduces, live differs)\n");
        passed++;
    }
}

/* First hybrid alg (KEM if is_kem, else SIG) that keygens under default+hybrid;
 * NULL if none (e.g. no PQ components in this build). Returned name is a
 * static-lifetime table pointer. Chooses generically rather than hardcoding, and
 * naturally skips any alg the cede-to-default lever withdraws. */
static const char *first_alg(int is_kem)
{
    DRBG_ENV e = drbg_env(0);
    const char *name = NULL;
    size_t i, n = is_kem ? HYBRID_KEM_ALG_COUNT : HYBRID_SIG_ALG_COUNT;

    for (i = 0; i < n && name == NULL; i++) {
        const char *a = is_kem ? hybrid_kem_table[i].hybrid_name
                               : hybrid_sig_table[i].hybrid_name;
        EVP_PKEY *k = hybrid_test_keygen(e.ctx, a);

        if (k != NULL)
            name = a;
        EVP_PKEY_free(k);
        ERR_clear_error();
    }
    drbg_env_free(&e);
    return name;
}

/* keygen (KEM or SIG): identical deterministic DRBG in two independent libctxs
 * must give identical private keys; the live DRBG must give a different one. */
static void check_drbg_keygen(const char *alg)
{
    DRBG_ENV d1 = drbg_env(1), d2 = drbg_env(1), r = drbg_env(0);
    unsigned char *a = NULL, *b = NULL, *live = NULL;
    size_t la = 0, lb = 0, ll = 0;

    printf("  %-24s DRBG keygen ... ", alg);
    fflush(stdout);
    tests++;
    if (d1.ctx == NULL || d2.ctx == NULL || r.ctx == NULL) {
        FAIL("%s: libctx setup failed", alg);
        goto end;
    }
    a = op_keygen(d1.ctx, alg, &la);
    b = op_keygen(d2.ctx, alg, &lb);
    live = op_keygen(r.ctx, alg, &ll);
    drbg_verdict(alg, "keygen", a, la, b, lb, live, ll);
end:
    OPENSSL_free(a); OPENSSL_free(b); OPENSSL_free(live);
    drbg_env_free(&d1); drbg_env_free(&d2); drbg_env_free(&r);
}

/* encapsulate: one fixed public key, encapsulated under each libctx. Same
 * deterministic DRBG -> identical ciphertext; live DRBG -> different. */
static void check_drbg_encaps(const char *alg)
{
    DRBG_ENV gen = drbg_env(0);
    DRBG_ENV d1 = drbg_env(1), d2 = drbg_env(1), r = drbg_env(0);
    EVP_PKEY *base = NULL;
    unsigned char *pub = NULL, *a = NULL, *b = NULL, *live = NULL;
    size_t publen = 0, la = 0, lb = 0, ll = 0;

    printf("  %-24s DRBG encaps ... ", alg);
    fflush(stdout);
    tests++;
    if (gen.ctx == NULL || d1.ctx == NULL || d2.ctx == NULL || r.ctx == NULL) {
        FAIL("%s: libctx setup failed", alg);
        goto end;
    }
    if ((base = hybrid_test_keygen(gen.ctx, alg)) == NULL
            || (publen = EVP_PKEY_get1_encoded_public_key(base, &pub)) == 0) {
        FAIL("%s: base key/public export failed", alg);
        goto end;
    }
    a = op_encaps(d1.ctx, alg, pub, publen, &la);
    b = op_encaps(d2.ctx, alg, pub, publen, &lb);
    live = op_encaps(r.ctx, alg, pub, publen, &ll);
    drbg_verdict(alg, "encaps", a, la, b, lb, live, ll);
end:
    OPENSSL_free(pub); OPENSSL_free(a); OPENSSL_free(b); OPENSSL_free(live);
    EVP_PKEY_free(base);
    drbg_env_free(&gen);
    drbg_env_free(&d1); drbg_env_free(&d2); drbg_env_free(&r);
}

/* sign: keygen+sign one fixed message under each libctx. Same deterministic
 * DRBG -> identical signature; live DRBG -> different (ECDSA and ML-DSA both
 * draw per-signature randomness). */
static void check_drbg_sign(const char *alg)
{
    static const unsigned char msg[] = "issue-44 DRBG threading probe";
    DRBG_ENV d1 = drbg_env(1), d2 = drbg_env(1), r = drbg_env(0);
    unsigned char *a = NULL, *b = NULL, *live = NULL;
    size_t la = 0, lb = 0, ll = 0;

    printf("  %-24s DRBG sign ... ", alg);
    fflush(stdout);
    tests++;
    if (d1.ctx == NULL || d2.ctx == NULL || r.ctx == NULL) {
        FAIL("%s: libctx setup failed", alg);
        goto end;
    }
    a = op_keygen_sign(d1.ctx, alg, msg, sizeof(msg), &la);
    b = op_keygen_sign(d2.ctx, alg, msg, sizeof(msg), &lb);
    live = op_keygen_sign(r.ctx, alg, msg, sizeof(msg), &ll);
    drbg_verdict(alg, "sign", a, la, b, lb, live, ll);
end:
    OPENSSL_free(a); OPENSSL_free(b); OPENSSL_free(live);
    drbg_env_free(&d1); drbg_env_free(&d2); drbg_env_free(&r);
}

/*
 * The key pair of KEM `k` exported, imported again and exported once more
 * (#240: the import kept only the private half, so components that cannot
 * re-derive their public key could not be exported; #162: an EC component's
 * private key, an integer, had no raw form). NULL if it round-trips, else why
 * not.
 */
static const char *kem_pair_roundtrip(OSSL_LIB_CTX *ctx,
                                      const HYBRID_KEM_INFO *info,
                                      EVP_PKEY *k)
{
    OSSL_PARAM *params = NULL, *again = NULL;
    EVP_PKEY *copy = NULL;
    const char *why = NULL;

    if (EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) <= 0) {
        why = "todata(KEYPAIR) failed";
        goto end;
    }
    if ((copy = hybrid_test_reimport(ctx, info->hybrid_name, k,
                                     EVP_PKEY_KEYPAIR)) == NULL)
        why = "fromdata(KEYPAIR) failed";
    else if (EVP_PKEY_todata(copy, EVP_PKEY_KEYPAIR, &again) <= 0)
        why = "todata(KEYPAIR) of the imported key failed";
    else if (EVP_PKEY_eq(k, copy) != 1)
        why = "imported key pair differs";
end:
    OSSL_PARAM_free(params);
    OSSL_PARAM_free(again);
    EVP_PKEY_free(copy);
    ERR_clear_error();
    return why;
}

static void check_kem(OSSL_LIB_CTX *ctx, const HYBRID_KEM_INFO *info)
{
    const char *why;
    const char *alg = info->hybrid_name;
    EVP_PKEY *k = NULL;
    unsigned char *enc = NULL;
    size_t enclen, want, a1 = 0, a2 = 0;

    printf("  %-24s KEM params ... ", alg);
    fflush(stdout);
    tests++;
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("SKIP (components unavailable)\n");
        skipped++; tests--; ERR_clear_error();
        return;
    }
    if (!common_params(ctx, k, alg))
        goto end;
    if ((why = kem_pair_roundtrip(ctx, info, k)) != NULL) {
        FAIL("%s: %s", alg, why);
        goto end;
    }

    /* ENCODED_PUBLIC_KEY length must equal the concatenated component pubkeys. */
    enclen = EVP_PKEY_get1_encoded_public_key(k, &enc);
    /* component pub sizes via throwaway single-component keys */
    {
        EVP_PKEY *c1 = EVP_PKEY_Q_keygen(ctx, HYBRID_TEST_PROPQ,
                                         info->component[0].group ? "EC"
                                             : info->component[0].name,
                                         info->component[0].group);
        EVP_PKEY *c2 = EVP_PKEY_Q_keygen(ctx, NULL, info->component[1].name);
        unsigned char *b1 = NULL, *b2 = NULL;

        if (c1 != NULL)
            a1 = EVP_PKEY_get1_encoded_public_key(c1, &b1);
        if (c2 != NULL)
            EVP_PKEY_get_octet_string_param(c2, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0,
                                            &a2);
        OPENSSL_free(b1); OPENSSL_free(b2);
        EVP_PKEY_free(c1); EVP_PKEY_free(c2);
        ERR_clear_error();
    }
    want = a1 + a2;
    if (enclen == 0)
        FAIL("%s: ENCODED_PUBLIC_KEY empty", alg);
    else if (a1 && a2 && enclen != want)
        FAIL("%s: ENCODED_PUBLIC_KEY %zu != component sum %zu", alg, enclen, want);
    else {
        printf("PASS (bits/sec/size ok, enc=%zu)\n", enclen);
        passed++;
    }
end:
    OPENSSL_free(enc);
    EVP_PKEY_free(k);
}

/* Sign with signer, verify with verifier (both hybrid provider). */
static int sig_ok(OSSL_LIB_CTX *ctx, EVP_PKEY *signer, EVP_PKEY *verifier)
{
    const unsigned char msg[] = "param-reimport functional check";
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ok = 0;

    if (m == NULL
            || EVP_DigestSignInit_ex(m, NULL, NULL, ctx, HYBRID_TEST_PROPQ,
                                     signer, NULL) <= 0
            || EVP_DigestSign(m, NULL, &siglen, msg, sizeof(msg)) <= 0
            || (sig = OPENSSL_malloc(siglen)) == NULL
            || EVP_DigestSign(m, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto end;
    EVP_MD_CTX_free(m);
    m = EVP_MD_CTX_new();
    ok = m != NULL
        && EVP_DigestVerifyInit_ex(m, NULL, NULL, ctx, HYBRID_TEST_PROPQ,
                                   verifier, NULL) > 0
        && EVP_DigestVerify(m, sig, siglen, msg, sizeof(msg)) == 1;
end:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(m);
    return ok;
}

static void check_sig(OSSL_LIB_CTX *ctx, const HYBRID_SIG_INFO *info)
{
    const char *alg = info->hybrid_name;
    EVP_PKEY *k = NULL, *copy = NULL;
    EVP_PKEY_CTX *fc = NULL;
    OSSL_PARAM *params = NULL;

    printf("  %-24s SIG params ... ", alg);
    fflush(stdout);
    tests++;
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("SKIP (components unavailable)\n");
        skipped++; tests--; ERR_clear_error();
        return;
    }
    if (!common_params(ctx, k, alg))
        goto end;

    /* Functional: reimport the public key via params and verify a real sig. */
    if (EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) <= 0
            || (fc = EVP_PKEY_CTX_new_from_name(ctx, alg,
                                                HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_fromdata_init(fc) <= 0
            || EVP_PKEY_fromdata(fc, &copy, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        FAIL("%s: public reimport failed", alg);
        goto end;
    }
    if (!sig_ok(ctx, k, copy)) {
        FAIL("%s: sign(orig)/verify(param-reimported pub) failed", alg);
        goto end;
    }
    /* The keypair too: a signature by the reimported private key verifies
     * under the original (every component kind: EC/RSA private keys travel
     * as DER inside the blob, not as their components' own params). */
    OSSL_PARAM_free(params);
    params = NULL;
    EVP_PKEY_free(copy);
    copy = NULL;
    if (EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) <= 0
            || EVP_PKEY_fromdata_init(fc) <= 0
            || EVP_PKEY_fromdata(fc, &copy, EVP_PKEY_KEYPAIR, params) <= 0) {
        FAIL("%s: keypair reimport failed", alg);
        goto end;
    }
    if (!sig_ok(ctx, copy, k)) {
        FAIL("%s: sign(param-reimported keypair)/verify(orig) failed", alg);
        goto end;
    }
    printf("PASS (bits/sec/size ok, reimports sign and verify)\n");
    passed++;
end:
    if (params != NULL) {
        OSSL_PARAM *pp = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);

        if (pp != NULL && pp->data != NULL)
            OPENSSL_cleanse(pp->data, pp->data_size);
    }
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(fc);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(k);
}

/*
 * OSSL_FUNC_KEYMGMT_MATCH / EVP_PKEY_eq must be commutative and must
 * compare a PUBLIC-only key against the PRIVATE key of the same pair (libssl
 * validates a cert's public key against a loaded private key this way). The
 * existing round-trip (common_params) compares a keypair against its full copy;
 * this adds the public-vs-private and both-directions checks, plus a distinct-key
 * negative so a trivially-always-equal match would be caught.
 */
static void check_match(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY *priv = NULL, *pub = NULL, *other = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *fc = NULL;

    printf("  %-24s match commutativity ... ", alg);
    fflush(stdout);
    tests++;
    if ((priv = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("SKIP (components unavailable)\n");
        skipped++; tests--; ERR_clear_error();
        return;
    }

    /* A PUBLIC-only key rebuilt from priv's exported public material. */
    if (EVP_PKEY_todata(priv, EVP_PKEY_PUBLIC_KEY, &params) <= 0
            || (fc = EVP_PKEY_CTX_new_from_name(ctx, alg,
                                                HYBRID_TEST_PROPQ)) == NULL
            || EVP_PKEY_fromdata_init(fc) <= 0
            || EVP_PKEY_fromdata(fc, &pub, EVP_PKEY_PUBLIC_KEY, params) <= 0
            || pub == NULL) {
        FAIL("%s: public-only import failed", alg);
        goto end;
    }
    /* An independent keypair for the negative (must-differ) case. */
    if ((other = hybrid_test_keygen(ctx, alg)) == NULL) {
        FAIL("%s: second keygen failed", alg);
        goto end;
    }

    /* Public-only vs private of the SAME pair: equal, in both directions. */
    if (EVP_PKEY_eq(priv, pub) != 1 || EVP_PKEY_eq(pub, priv) != 1) {
        FAIL("%s: pub-only vs priv not equal (or not commutative)", alg);
        goto end;
    }
    /* Distinct pairs: not equal, in both directions. */
    if (EVP_PKEY_eq(priv, other) == 1 || EVP_PKEY_eq(other, priv) == 1) {
        FAIL("%s: distinct keys reported equal", alg);
        goto end;
    }
    printf("PASS (pub==priv both ways, distinct differ)\n");
    passed++;
end:
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(fc);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(other);
}

/*
 * EVP_PKEY_fromdata must reject an empty or invalid selection rather
 * than fabricate a usable key (a built-but-empty key with no material). The
 * existing import tests are all positive-path; this is the negative guard.
 */
static void check_neg_import(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *fc = NULL;
    EVP_PKEY *out = NULL;
    OSSL_PARAM empty[1];
    int bad = 0;

    printf("  %-24s negative import ... ", alg);
    fflush(stdout);
    tests++;
    empty[0] = OSSL_PARAM_construct_end();

    fc = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    if (fc == NULL || EVP_PKEY_fromdata_init(fc) <= 0) {
        printf("SKIP (fromdata unavailable)\n");
        skipped++; tests--; ERR_clear_error();
        goto end;
    }

    /* (a) KEYPAIR selection with NO params supplied -> must fail. */
    if (EVP_PKEY_fromdata(fc, &out, EVP_PKEY_KEYPAIR, empty) > 0 && out != NULL)
        bad = 1;
    EVP_PKEY_free(out); out = NULL;
    ERR_clear_error();

    /* (b) empty selection (0) -> must fail. */
    if (EVP_PKEY_fromdata(fc, &out, 0, empty) > 0 && out != NULL)
        bad = 1;
    EVP_PKEY_free(out); out = NULL;
    ERR_clear_error();

    if (bad)
        FAIL("%s: fromdata accepted an empty/invalid selection", alg);
    else {
        printf("PASS (empty/invalid selection rejected)\n");
        passed++;
    }
end:
    EVP_PKEY_CTX_free(fc);
}

/* fromdata of alg from a raw PUB_KEY and/or PRIV_KEY (NULL: absent). */
static EVP_PKEY *fromdata_raw(OSSL_LIB_CTX *ctx, const char *alg,
                              const unsigned char *pub, size_t publen,
                              const unsigned char *prv, size_t prvlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[3];
    size_t n = 0;

    if (pub != NULL)
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                   (void *)pub, publen);
    if (prv != NULL)
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                   (void *)prv, prvlen);
    p[n] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &k, prv != NULL ? EVP_PKEY_KEYPAIR
                                                    : EVP_PKEY_PUBLIC_KEY, p) <= 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return k;
}

/* Which of a KEM's raw keys an offset is into. */
enum { RAW_PRIVATE_KEY, RAW_PUBLIC_KEY };

/* Offset of logical component `ci` in KEM row `row`'s raw key `which`
 * (RAW_*): the components' sizes summed in wire order. */
static size_t kem_slot_off(size_t row, unsigned ci, int which)
{
    const HYBRID_KEM_INFO *in = &hybrid_kem_table[row];
    size_t off = 0;
    unsigned w;

    for (w = 0; w < in->n_comp && in->wire[w] != ci; w++)
        off += which == RAW_PUBLIC_KEY
            ? hybrid_kem_sizes[row].comp[in->wire[w]].pub
            : hybrid_kem_sizes[row].comp[in->wire[w]].prv;
    return off;
}

/* 1 iff component `name` takes its PRIV_KEY as an integer (EC, SM2), read
 * from its own import types as the provider does, not assumed from its key
 * type. */
static int comp_priv_is_integer(OSSL_LIB_CTX *ctx, const char *name)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, NULL);
    const OSSL_PARAM *settable = c == NULL ? NULL
        : EVP_PKEY_fromdata_settable(c, EVP_PKEY_KEYPAIR);
    const OSSL_PARAM *p = settable == NULL ? NULL
        : OSSL_PARAM_locate_const(settable, OSSL_PKEY_PARAM_PRIV_KEY);
    int r = p != NULL && p->data_type == OSSL_PARAM_UNSIGNED_INTEGER;

    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* Standalone component `name` (on `group`, or NULL) from `raw`, its slot of a
 * hybrid's raw private key, and, if `pub` is not NULL, its public key; NULL if
 * refused. An integer private key's slot is read as big-endian. */
static EVP_PKEY *comp_from_raw_priv(OSSL_LIB_CTX *ctx, const char *name,
                                    const char *group,
                                    const unsigned char *raw, size_t len,
                                    const unsigned char *pub, size_t publen)
{
    int integer = comp_priv_is_integer(ctx, name);
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM *p = NULL;
    BIGNUM *bn = integer ? BN_bin2bn(raw, (int)len, NULL) : NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, NULL);
    EVP_PKEY *k = NULL;

    if (b == NULL || c == NULL || (integer && bn == NULL)
            || (group != NULL
                && !OSSL_PARAM_BLD_push_utf8_string(b,
                                                    OSSL_PKEY_PARAM_GROUP_NAME,
                                                    group, 0))
            || !(integer
                 ? OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, bn)
                 : OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PRIV_KEY,
                                                    raw, len))
            || (pub != NULL
                && !OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY,
                                                     pub, publen))
            || (p = OSSL_PARAM_BLD_to_param(b)) == NULL
            || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) <= 0)
        k = NULL;
    OSSL_PARAM_free(p);
    OSSL_PARAM_BLD_free(b);
    BN_clear_free(bn);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return k;
}

/* 1 iff component `name` (on `group`, or NULL) derives its public key from its
 * private key alone, probed with `raw`, its slot of a hybrid's raw private
 * key: OpenSSL's EC does from 4.0; research KEMs do not (#240). */
static int comp_derives_pub(OSSL_LIB_CTX *ctx, const char *name,
                            const char *group, const unsigned char *raw,
                            size_t len)
{
    EVP_PKEY *k = comp_from_raw_priv(ctx, name, group, raw, len, NULL, 0);
    size_t n = 0;
    int r = k != NULL
            && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                               NULL, 0, &n) > 0 && n > 0;

    EVP_PKEY_free(k);
    ERR_clear_error();
    return r;
}

/* The raw PUB_KEY and PRIV_KEY of `k` (todata KEYPAIR), copied out. */
static int raw_pair(EVP_PKEY *k, unsigned char **pub, size_t *publen,
                    unsigned char **prv, size_t *prvlen)
{
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM *p;
    const void *d;
    int ok = EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) > 0
        && (p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
        && OSSL_PARAM_get_octet_string_ptr(p, &d, publen) == 1
        && (*pub = OPENSSL_memdup(d, *publen)) != NULL
        && (p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
        && OSSL_PARAM_get_octet_string_ptr(p, &d, prvlen) == 1
        && (*prv = OPENSSL_memdup(d, *prvlen)) != NULL;

    OSSL_PARAM_free(params);
    return ok;
}

/*
 * Issue #162: a hybrid KEM with a component whose private key imports as an
 * integer (comp_priv_is_integer: EC, curveSM2) exports and imports its raw key
 * pair. That component's PRIV_KEY slot is the integer, big-endian at the
 * slot's fixed width: imported standalone with the slot of the raw public key,
 * it passes the pairwise check. A key pair whose public key for that component
 * belongs to another key is refused. A private key alone imports where
 * every component derives its public key from its private key (probed:
 * OpenSSL's EC does from 4.0, the research KEMs never) and is refused, not
 * left without one, where one does not.
 */
static void check_kem_integer_private(OSSL_LIB_CTX *ctx, size_t row)
{
    const HYBRID_KEM_INFO *in = &hybrid_kem_table[row];
    const char *alg = in->hybrid_name;
    EVP_PKEY *k = NULL, *k2 = NULL, *comp = NULL, *got = NULL;
    EVP_PKEY_CTX *chk = NULL;
    unsigned char *pub = NULL, *prv = NULL, *pub2 = NULL, *prv2 = NULL;
    size_t publen = 0, prvlen = 0, publen2 = 0, prvlen2 = 0, poff, soff;
    size_t plen, slen;
    const char *nopub = NULL;           /* a component that derives none */
    unsigned ci, j;

    for (ci = 0; ci < in->n_comp
                 && !comp_priv_is_integer(ctx, in->component[ci].name); ci++)
        ;
    if (ci == in->n_comp)
        return;                    /* no component takes an integer PRIV_KEY */
    printf("  %-24s %s private slot ... ", alg, in->component[ci].name);
    fflush(stdout);
    tests++;
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL
            || (k2 = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("SKIP (components unavailable)\n");
        skipped++; tests--; ERR_clear_error();
        goto end;
    }
    if (!raw_pair(k, &pub, &publen, &prv, &prvlen)
            || !raw_pair(k2, &pub2, &publen2, &prv2, &prvlen2)) {
        FAIL("%s: todata(KEYPAIR)", alg);
        goto end;
    }
    poff = kem_slot_off(row, ci, RAW_PUBLIC_KEY);
    soff = kem_slot_off(row, ci, RAW_PRIVATE_KEY);
    plen = hybrid_kem_sizes[row].comp[ci].pub;
    slen = hybrid_kem_sizes[row].comp[ci].prv;
    if ((comp = comp_from_raw_priv(ctx, in->component[ci].name,
                                   in->component[ci].group, prv + soff, slen,
                                   pub + poff, plen)) == NULL
            || (chk = EVP_PKEY_CTX_new_from_pkey(ctx, comp, NULL)) == NULL
            || EVP_PKEY_pairwise_check(chk) != 1) {
        FAIL("%s: the %s slot is not the big-endian integer of its public key",
             alg, in->component[ci].name);
        goto end;
    }
    /* Another key's public key for that component beside this private key. */
    memcpy(pub + poff, pub2 + poff, plen);
    if ((got = fromdata_raw(ctx, alg, pub, publen, prv, prvlen)) != NULL) {
        FAIL("%s: key pair with another key's %s public key imported", alg,
             in->component[ci].name);
        goto end;
    }
    for (j = 0; j < in->n_comp && nopub == NULL; j++)
        if (!comp_derives_pub(ctx, in->component[j].name, in->component[j].group,
                              prv + kem_slot_off(row, j, RAW_PRIVATE_KEY),
                              hybrid_kem_sizes[row].comp[j].prv))
            nopub = in->component[j].name;
    got = fromdata_raw(ctx, alg, NULL, 0, prv, prvlen);
    if (nopub == NULL ? got == NULL || EVP_PKEY_eq(k, got) != 1 : got != NULL) {
        FAIL("%s: private key alone %s", alg,
             nopub == NULL ? "does not import as the key"
                           : "imported without a component public key");
        goto end;
    }
    printf("PASS (private key alone %s%s)\n",
           nopub == NULL ? "imports" : "refused: no public key derived by ",
           nopub == NULL ? "" : nopub);
    passed++;
end:
    EVP_PKEY_free(got);
    EVP_PKEY_CTX_free(chk);
    EVP_PKEY_free(comp);
    EVP_PKEY_free(k);
    EVP_PKEY_free(k2);
    OPENSSL_free(pub);
    OPENSSL_free(pub2);
    OPENSSL_clear_free(prv, prvlen);
    OPENSSL_clear_free(prv2, prvlen2);
}

/* 1 iff KEM `name`, fetched unpinned as the hybrid fetches its components,
 * refuses an all-0xFF public key of its own length. */
static int component_refuses_ff(OSSL_LIB_CTX *ctx, const char *name)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, name, NULL), *f = NULL;
    EVP_PKEY *k = NULL, *got = NULL;
    unsigned char *ff = NULL;
    size_t len = 0;
    OSSL_PARAM p[2];
    int refused = 0;

    if (g != NULL && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_keygen(g, &k) > 0
            && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                               NULL, 0, &len)
            && (ff = OPENSSL_malloc(len)) != NULL
            && (f = EVP_PKEY_CTX_new_from_name(ctx, name, NULL)) != NULL
            && EVP_PKEY_fromdata_init(f) > 0) {
        memset(ff, 0xFF, len);
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, ff, len);
        p[1] = OSSL_PARAM_construct_end();
        refused = EVP_PKEY_fromdata(f, &got, EVP_PKEY_PUBLIC_KEY, p) <= 0;
    }
    EVP_PKEY_free(got);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(f);
    EVP_PKEY_CTX_free(g);
    OPENSSL_free(ff);
    ERR_clear_error();
    return refused;
}

/*
 * A KEM raw public key whose first component loads and whose second does not
 * is refused (load_concat_kem_keys' error path). X25519MLKEM768: X25519
 * (component 1) takes any 32 bytes; ML-KEM (component 2) refuses an
 * out-of-range key (FIPS 203 section 7.2 modulus check), so an all-0xFF key of
 * the right length fails at component 2. A PQ provider that skips that check
 * accepts it: SKIP then, as the refusal is the component's to make.
 */
static void check_kem_raw_neg(OSSL_LIB_CTX *ctx)
{
    static const char alg[] = "X25519MLKEM768";
    const char *comp2 = NULL;
    EVP_PKEY *k = NULL, *got = NULL;
    unsigned char *pub = NULL, *bad = NULL;
    size_t publen = 0, i;

    printf("  %-24s raw import, bad component 2 ... ", alg);
    fflush(stdout);
    tests++;
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (strcmp(hybrid_kem_table[i].hybrid_name, alg) == 0)
            comp2 = hybrid_kem_table[i].component[HYBRID_COMP_ALG2].name;
    if (comp2 == NULL || (k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("SKIP (not served here)\n");
        skipped++; tests--; ERR_clear_error();
        return;
    }
    if (!component_refuses_ff(ctx, comp2)) {
        printf("SKIP (the %s component accepts an out-of-range key)\n", comp2);
        skipped++; tests--;
        goto end;
    }
    if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0,
                                         &publen)
            || (pub = OPENSSL_malloc(publen)) == NULL
            || !EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pub,
                                                publen, &publen)
            || (bad = OPENSSL_malloc(publen)) == NULL) {
        FAIL("%s: setup (raw public export)", alg);
        goto end;
    }
    if ((got = fromdata_raw(ctx, alg, pub, publen, NULL, 0)) == NULL) {
        FAIL("%s: control: the genuine public key does not import", alg);
        goto end;
    }
    EVP_PKEY_free(got);
    memset(bad, 0xFF, publen);
    if ((got = fromdata_raw(ctx, alg, bad, publen, NULL, 0)) != NULL) {
        FAIL("%s: imported although its %s component refuses the key", alg,
             comp2);
    } else {
        printf("PASS (refused)\n");
        passed++;
    }
end:
    EVP_PKEY_free(got);
    EVP_PKEY_free(k);
    OPENSSL_free(pub);
    OPENSSL_free(bad);
}

static void put_u32(unsigned char *b, size_t v)
{
    b[0] = (unsigned char)(v >> 24);
    b[1] = (unsigned char)(v >> 16);
    b[2] = (unsigned char)(v >> 8);
    b[3] = (unsigned char)v;
}

/*
 * A signature key's raw blobs (UINT32(len1) || slot1 || slot2) damaged in each
 * way the import must refuse: slot-1 length past the end, a PQ private key cut
 * short, a corrupted classical DER, a malformed public blob next to a valid
 * private one, a PQ public key of the wrong length, a truncated public-only
 * import, and a malformed blob set as the encoded public key of an empty key.
 * The genuine blobs import (control), so each refusal is the damage's doing.
 */
static void check_sig_blob_neg(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY *k = NULL, *got = NULL, *empty = NULL;
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM *params = NULL, *pp;
    unsigned char *pub = NULL, *prv = NULL, *bad = NULL;
    size_t publen = 0, prvlen = 0, l1;
    const char *what = NULL;

    printf("  %-24s raw blob negatives ... ", alg);
    fflush(stdout);
    tests++;
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL
            || EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) <= 0
            || (pp = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) == NULL
            || !OSSL_PARAM_get_octet_string(pp, (void **)&pub, 0, &publen)
            || (pp = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) == NULL
            || !OSSL_PARAM_get_octet_string(pp, (void **)&prv, 0, &prvlen)
            || prvlen < 8 || publen < 8
            || (bad = OPENSSL_malloc(prvlen > publen ? prvlen : publen)) == NULL) {
        FAIL("%s: setup (keygen / raw export)", alg);
        goto end;
    }
    l1 = ((size_t)prv[0] << 24) | ((size_t)prv[1] << 16)
       | ((size_t)prv[2] << 8) | prv[3];
#define REFUSE(desc, expr) do { \
        if (what == NULL && (got = (expr)) != NULL) what = (desc); \
        EVP_PKEY_free(got); got = NULL; } while (0)
    if ((got = fromdata_raw(ctx, alg, pub, publen, prv, prvlen)) == NULL
            || (EVP_PKEY_free(got), got = fromdata_raw(ctx, alg, pub, publen,
                                                       NULL, 0)) == NULL) {
        FAIL("%s: control: the genuine blobs do not import", alg);
        goto end;
    }
    EVP_PKEY_free(got);
    got = NULL;

    memcpy(bad, prv, prvlen);
    put_u32(bad, prvlen - 3);                         /* past the end */
    REFUSE("slot-1 length past the end",
           fromdata_raw(ctx, alg, pub, publen, bad, prvlen));
    REFUSE("PQ private key cut short",                /* slot 2 too short */
           fromdata_raw(ctx, alg, pub, publen, prv, 4 + l1 + 1));
    memcpy(bad, prv, prvlen);
    memset(bad + 4, 0xA5, l1);                        /* classical DER garbage */
    REFUSE("corrupted slot 1",
           fromdata_raw(ctx, alg, pub, publen, bad, prvlen));
    memcpy(bad, pub, publen);
    put_u32(bad, publen);                             /* > publen - 4 */
    REFUSE("malformed public blob beside a valid private one",
           fromdata_raw(ctx, alg, bad, publen, prv, prvlen));
    REFUSE("PQ public key one byte short",
           fromdata_raw(ctx, alg, pub, publen - 1, prv, prvlen));
    REFUSE("truncated public-only import",
           fromdata_raw(ctx, alg, pub, publen - 1, NULL, 0));
    if (what == NULL) {
        if ((pc = EVP_PKEY_CTX_new_from_name(ctx, alg,
                                             HYBRID_TEST_PROPQ)) == NULL
                || EVP_PKEY_paramgen_init(pc) <= 0
                || EVP_PKEY_paramgen(pc, &empty) <= 0) {
            FAIL("%s: setup (empty key for set1_encoded_public_key)", alg);
            goto end;
        }
        if (EVP_PKEY_set1_encoded_public_key(empty, bad, publen) > 0)
            what = "malformed encoded public key on an empty key";
    }
#undef REFUSE
    ERR_clear_error();
    if (what != NULL) {
        FAIL("%s: accepted: %s", alg, what);
    } else {
        printf("PASS (7 malformed blobs refused)\n");
        passed++;
    }
end:
    if (params != NULL && (pp = OSSL_PARAM_locate(params,
                                OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
            && pp->data != NULL)
        OPENSSL_cleanse(pp->data, pp->data_size);
    OSSL_PARAM_free(params);
    OPENSSL_clear_free(prv, prvlen);
    OPENSSL_clear_free(bad, prvlen > publen ? prvlen : publen);
    OPENSSL_free(pub);
    EVP_PKEY_CTX_free(pc);
    EVP_PKEY_free(empty);
    EVP_PKEY_free(k);
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    size_t i;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Optional: enables Frodo/BIKE/HQC and the oqs-only sig bases. */
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);
    ERR_clear_error();

    printf("hybrid EVP_PKEY parameter round-trip (full inventory)\n");
    printf("=====================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_kem(ctx, &hybrid_kem_table[i]);
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        check_sig(ctx, &hybrid_sig_table[i]);

    printf("\nmatch()/EVP_PKEY_eq commutativity + public-vs-private\n");
    printf("==============================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_match(ctx, hybrid_kem_table[i].hybrid_name);
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        check_match(ctx, hybrid_sig_table[i].hybrid_name);

    printf("\nKEM components with an integer private key, as raw parameters"
           " (#162)\n");
    printf("==============================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_kem_integer_private(ctx, i);

    printf("\nnegative import: empty/invalid selection is rejected\n");
    printf("==============================================================\n");
    {
        const char *kem = first_alg(1), *sig = first_alg(0);

        if (kem != NULL)
            check_neg_import(ctx, kem);
        check_kem_raw_neg(ctx);
        if (sig != NULL) {
            check_neg_import(ctx, sig);
            check_sig_blob_neg(ctx, sig);
        }
        if (kem == NULL && sig == NULL)
            printf("  (no hybrid components available -> skipped)\n");
    }

    /*
     * Issue #44: the probabilistic component operations (keygen/encaps/sign)
     * must draw randomness from the DRBG of the provider's OWN library context,
     * not the global default. Exercised on the first available KEM and signature
     * (chosen generically; skipped if this build has no PQ components).
     */
    {
        const char *kem = first_alg(1), *sig = first_alg(0);

        printf("\nDRBG threading (component ops observe the libctx DRBG)\n");
        printf("=====================================================\n");
        if (kem != NULL) {
            check_drbg_keygen(kem);
            check_drbg_encaps(kem);
        } else {
            printf("  (no hybrid KEM available -> keygen/encaps skipped)\n");
        }
        if (sig != NULL) {
            check_drbg_keygen(sig);
            check_drbg_sign(sig);
        } else {
            printf("  (no hybrid signature available -> sign skipped)\n");
        }
    }

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
