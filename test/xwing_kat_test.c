/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * X-Wing KEM KAT interop test (issue #110) — the real cross-implementation
 * check for the provider's first non-concatenation combiner. It DECAPSULATES
 * the reference ciphertexts from draft-connolly-cfrg-xwing-kem under the draft's
 * own decapsulation keys and asserts the 32-byte shared secret equals the
 * draft's — proving our strongly-binding combiner is byte-compatible with the
 * reference across the whole construction (ML-KEM-768 decapsulation, the X25519
 * shared secret, the slot split of the concatenated ciphertext, and the SHA3-256
 * combiner input order ss_M || ss_X || ct_X || pk_X || XWingLabel), since
 * decapsulation recomputes the secret from ciphertext bytes we did not produce.
 * Self-consistent encap/decap within one provider cannot establish that.
 *
 * The vectors are the draft's, verbatim (sk pk ct ss seed eseed, every field
 * the draft publishes) in test/xwing_kat.txt, distilled by
 * test/regen_xwing_kat.py and guarded buildlessly by
 * scripts/check-xwing-kat-drift.sh.
 *
 * X-Wing's key is its 32-byte seed, so the provider serves it only from OpenSSL
 * 3.5 (OPENSSL_SEED_API_AVAILABLE), where the default provider's ML-KEM imports a
 * seed; below that the test SKIPs. It runs against the default provider only.
 * Each vector's sk imports as the provider's seed parameter and must derive the
 * vector's pk and decapsulate its ct to ss; check_seed / check_seed_handling test
 * that parameter's import, export, derandomized keygen and refusals,
 * check_seed_only that the expanded key never crosses the API, and check_eseed
 * the derandomized encapsulation against each vector's eseed.
 *
 * Scope: this file is ONLY the draft KAT — the published vectors and X-Wing's
 * seed form.
 * That is X-Wing-specific by nature (vectors exist only for the one standardized
 * X25519+ML-KEM-768 instantiation), so its constants hardcode those components;
 * see the note at the #defines. The generic property that every served KEM —
 * incl. the experimental X-Wing-style component pairs — simply round-trips in
 * this provider is already covered, table-driven, by hybrid_leakcheck_test
 * (keygen/encaps/decaps with shared-secret match over the whole inventory); it is
 * not duplicated here.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include "hybrid_prov.h"   /* HYBRID_XWING_SS_LEN + hybrid_kem_sizes[] cross-check */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

/*
 * The constants below hardcode X-Wing's exact components (ML-KEM-768 + X25519).
 * That is deliberate and confined to the KAT path: the reference vectors exist
 * ONLY for the draft's one standardized instantiation, and the key/ciphertext
 * byte layout is inherently component-specific. There is nothing to generalize
 * here: no other component pair has published vectors. The *component-agnostic*
 * side of X-Wing is tested separately by hybrid_leakcheck_test, which drives
 * every X-Wing-combiner row (incl. the experimental non-draft pairs) purely
 * through provider-reported sizes and hardcodes none of this.
 *
 * X-Wing component sizes (draft §4): ML-KEM-768 dk + X25519 scalar, the length
 * of the expanded private key the provider must refuse (check_seed_only).
 */
#define MLKEM768_PRV   2400
#define X25519_PRV       32
#define XWING_PRV_BLOB (MLKEM768_PRV + X25519_PRV)
#define MLKEM768_CT    1088
/* X-Wing shared-secret length: HYBRID_XWING_SS_LEN from hybrid_prov.h (shared
 * with the combiner implementation), not re-defined here. */

static int tests, passed, failed, skipped;

static unsigned char *hexdec(const char *h, size_t *outlen)
{
    size_t L = strlen(h), i;
    unsigned char *b;

    if (L % 2 != 0 || (b = OPENSSL_malloc(L / 2)) == NULL)
        return NULL;
    for (i = 0; i < L / 2; i++) {
        unsigned v;

        if (sscanf(h + 2 * i, "%2x", &v) != 1) {
            OPENSSL_free(b);
            return NULL;
        }
        b[i] = (unsigned char)v;
    }
    *outlen = L / 2;
    return b;
}

#define ALG   "X-Wing"
#define PROPQ "provider=hybrid"

/* An X-Wing key from params (fromdata, KEYPAIR selection), or NULL. */
static EVP_PKEY *from_params(OSSL_LIB_CTX *ctx, const char *alg,
                             OSSL_PARAM *params)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, PROPQ);
    EVP_PKEY *key = NULL;

    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

/* An X-Wing key from one octet-string param `name`, or NULL. */
static EVP_PKEY *from_octets(OSSL_LIB_CTX *ctx, const char *name,
                             const unsigned char *v, size_t vlen)
{
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(name, (void *)v, vlen);
    p[1] = OSSL_PARAM_construct_end();
    return from_params(ctx, ALG, p);
}

/* 1 iff decapsulating ct under key (init params `init`, may be NULL) gives
 * exactly ss. */
static int decaps_is(OSSL_LIB_CTX *ctx, EVP_PKEY *key, const OSSL_PARAM *init,
                     const unsigned char *ct, size_t ctlen,
                     const unsigned char *ss, size_t sslen)
{
    EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(ctx, key, PROPQ);
    unsigned char out[HYBRID_XWING_SS_LEN];
    size_t outlen = sizeof(out);
    int ok = dc != NULL
        && EVP_PKEY_decapsulate_init(dc, init) > 0
        && EVP_PKEY_decapsulate(dc, out, &outlen, ct, ctlen) > 0
        && outlen == sslen && memcmp(out, ss, sslen) == 0;

    OPENSSL_cleanse(out, sizeof(out));
    EVP_PKEY_CTX_free(dc);
    return ok;
}

/* Free an exported param array, wiping every payload first (it holds the seed
 * and the private key; OSSL_PARAM_clear_free is not in 3.5). */
static void params_free_wiped(OSSL_PARAM *params)
{
    OSSL_PARAM *p;

    for (p = params; p != NULL && p->key != NULL; p++)
        if (p->data != NULL)
            OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
}

/* 1 iff the key's export (EVP_PKEY_todata) carries `name` = want exactly. */
static int exports(const EVP_PKEY *key, const char *name,
                   const unsigned char *want, size_t wantlen)
{
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM *p;
    const void *v = NULL;
    size_t vlen = 0;
    int ok = EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) > 0
        && (p = OSSL_PARAM_locate_const(params, name)) != NULL
        && OSSL_PARAM_get_octet_string_ptr(p, &v, &vlen) > 0
        && vlen == wantlen && memcmp(v, want, wantlen) == 0;

    params_free_wiped(params);
    return ok;
}

/* 1 iff get_params reports the key's seed as exactly want. */
static int reports_seed(const EVP_PKEY *key, const unsigned char *want)
{
    unsigned char got[HYBRID_XWING_SEED_LEN];
    size_t len = 0;
    int ok = EVP_PKEY_get_octet_string_param(key, HYBRID_PKEY_PARAM_SEED, got,
                                             sizeof(got), &len) > 0
        && len == sizeof(got) && memcmp(got, want, sizeof(got)) == 0;

    OPENSSL_cleanse(got, sizeof(got));
    return ok;
}

/* An X-Wing-family key generated with the seed param (derandomized keygen), or
 * NULL when generation or the param is refused. */
static EVP_PKEY *keygen_seeded(OSSL_LIB_CTX *ctx, const char *alg,
                               const unsigned char *seed, size_t seedlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, PROPQ);
    EVP_PKEY *key = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)seed, seedlen);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_CTX_set_params(c, p) <= 0
            || EVP_PKEY_generate(c, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

/* 1 iff the key's export (EVP_PKEY_todata) carries no param `name`. */
static int exports_no(const EVP_PKEY *key, const char *name)
{
    OSSL_PARAM *params = NULL;
    int ok = EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) > 0
        && OSSL_PARAM_locate_const(params, name) == NULL;

    params_free_wiped(params);
    return ok;
}

/*
 * X-Wing's private key is its seed alone (draft-connolly-cfrg-xwing-kem-11,
 * "Keeping expanded decapsulation key around": the expanded key MUST NOT be
 * transmitted). Refused: a priv param at import, alone or beside the seed, and
 * extracting any private component; the public components stay extractable.
 * Returns NULL on success, else what failed.
 */
static const char *check_seed_only(OSSL_LIB_CTX *ctx, const EVP_PKEY *key,
                                   const unsigned char *sk, size_t sklen)
{
    static const char *const comp_priv[] = {
        HYBRID_PKEY_PARAM_CLASSIC_PRIV, HYBRID_PKEY_PARAM_PQ_PRIV,
        HYBRID_PKEY_PARAM_COMP0_PRIV, HYBRID_PKEY_PARAM_COMP1_PRIV
    };
    unsigned char prv[XWING_PRV_BLOB];
    EVP_PKEY *k = NULL, *mk = NULL, *xk = NULL;
    char pq[HYBRID_TEST_PROPQ_MAX], cl[HYBRID_TEST_PROPQ_MAX];
    OSSL_PARAM p[3];
    size_t i, len = 0;
    const char *bad = NULL;

    /* A genuine expanded key (ML-KEM-768 dk || X25519 scalar, the provider's
     * concatenated layout) from standalone component keys, so that only the
     * seed-only refusal, not a malformed-key check, can reject it. */
    mk = EVP_PKEY_Q_keygen(ctx, hybrid_test_roles_propq(pq, HYBRID_TEST_STD), "ML-KEM-768");
    xk = EVP_PKEY_Q_keygen(ctx, hybrid_test_roles_propq(cl, HYBRID_TEST_TRAD), "X25519");
    if (mk == NULL || xk == NULL
            || EVP_PKEY_get_octet_string_param(mk, OSSL_PKEY_PARAM_PRIV_KEY,
                                               prv, MLKEM768_PRV, &len) <= 0
            || len != MLKEM768_PRV
            || EVP_PKEY_get_raw_private_key(xk, prv + MLKEM768_PRV, &len) <= 0
            || len != X25519_PRV) {
        bad = "setup: component keys";
        goto end;
    }
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, prv,
                                             sizeof(prv));
    p[1] = OSSL_PARAM_construct_end();
    if ((k = from_params(ctx, ALG, p)) != NULL) {
        bad = "expanded private key imported";
        goto end;
    }
    p[1] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)sk, sklen);
    p[2] = OSSL_PARAM_construct_end();
    if ((k = from_params(ctx, ALG, p)) != NULL) {
        bad = "expanded private key imported beside the seed";
        goto end;
    }
    for (i = 0; i < sizeof(comp_priv) / sizeof(comp_priv[0]); i++)
        if (EVP_PKEY_get_octet_string_param(key, comp_priv[i], NULL, 0,
                                            &len) > 0) {
            bad = "a private component was extracted";
            goto end;
        }
    if (EVP_PKEY_get_octet_string_param(key, HYBRID_PKEY_PARAM_PQ_PUB, NULL, 0,
                                        &len) <= 0 || len == 0)
        bad = "the public PQ component is not extractable";
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    OPENSSL_cleanse(prv, sizeof(prv));
    EVP_PKEY_free(xk);
    EVP_PKEY_free(mk);
    EVP_PKEY_free(k);
    return bad;
}

/*
 * The draft's own decapsulation key, used as the draft defines it (3.5+, where
 * the ML-KEM component imports a seed):
 *   S1. sk imports as the seed; the derived encapsulation key is the vector's
 *       pk byte for byte (so both halves of the SHAKE-256 expansion are right),
 *       export and get_params return sk and no expanded key, and c
 *       decapsulates to ss.
 *   S2. keygen from the vector's seed (GenerateKeyPairDerand) gives its sk and
 *       pk.
 *   S3. sk with its pk imports; with pk altered in its last byte, refused.
 *   S4. seed only: check_seed_only.
 * Returns NULL on success, else what failed.
 */
static const char *check_seed(OSSL_LIB_CTX *ctx,
                              const unsigned char *seed, size_t seedlen,
                              const unsigned char *sk, size_t sklen,
                              const unsigned char *pk, size_t pklen,
                              const unsigned char *ct, size_t ctlen,
                              const unsigned char *ss, size_t sslen)
{
    EVP_PKEY *key = NULL, *gen = NULL, *k3 = NULL;
    unsigned char *pkx = NULL;
    OSSL_PARAM p[3];
    const char *bad = NULL;

    key = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, sk, sklen);
    if (key == NULL)
        bad = "S1: import sk as the seed";
    else if (!exports(key, OSSL_PKEY_PARAM_PUB_KEY, pk, pklen))
        bad = "S1: pk derived from sk differs from the vector";
    else if (!exports(key, HYBRID_PKEY_PARAM_SEED, sk, sklen))
        bad = "S1: export does not return sk";
    else if (!exports_no(key, OSSL_PKEY_PARAM_PRIV_KEY))
        bad = "S1: export carries the expanded private key";
    else if (!reports_seed(key, sk))
        bad = "S1: get_params does not return sk";
    else if (!decaps_is(ctx, key, NULL, ct, ctlen, ss, sslen))
        bad = "S1: decapsulating c under sk does not give ss";
    else if ((gen = keygen_seeded(ctx, ALG, seed, seedlen)) == NULL
             || !exports(gen, OSSL_PKEY_PARAM_PUB_KEY, pk, pklen)
             || !exports(gen, HYBRID_PKEY_PARAM_SEED, sk, sklen))
        bad = "S2: keygen from seed does not give (sk, pk)";
    if (bad != NULL)
        goto end;

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)sk, sklen);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)pk, pklen);
    p[2] = OSSL_PARAM_construct_end();
    if ((k3 = from_params(ctx, ALG, p)) == NULL || EVP_PKEY_eq(k3, key) != 1) {
        bad = "S3: sk with its own pk";
        goto end;
    }
    EVP_PKEY_free(k3);
    if ((pkx = OPENSSL_memdup(pk, pklen)) == NULL) {
        bad = "S3: setup";
        goto end;
    }
    pkx[pklen - 1] ^= 1;
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             pkx, pklen);
    if ((k3 = from_params(ctx, ALG, p)) != NULL) {
        bad = "S3: sk with another public key was accepted";
        goto end;
    }
    if ((bad = check_seed_only(ctx, key, sk, sklen)) != NULL)
        goto end;
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    OPENSSL_free(pkx);
    EVP_PKEY_free(k3);
    EVP_PKEY_free(gen);
    EVP_PKEY_free(key);
    return bad;
}

/*
 * The draft's derandomized encapsulation (EncapsulateDerand, 3.5+, where the
 * ML-KEM component takes its encapsulation randomness as ikme):
 *   E1. encapsulating to pk with eseed as OSSL_KEM_PARAM_IKME gives the
 *       vector's c and ss byte for byte;
 *   E2. the eseed serves that one encapsulation: the next one on the same
 *       context is random again;
 *   E3. an eseed of 63 bytes is refused.
 * Returns NULL on success, else what failed.
 */
static const char *check_eseed(OSSL_LIB_CTX *ctx,
                               const unsigned char *pk, size_t pklen,
                               const unsigned char *eseed, size_t eseedlen,
                               const unsigned char *ct, size_t ctlen,
                               const unsigned char *ss, size_t sslen)
{
    EVP_PKEY *pub = from_octets(ctx, OSSL_PKEY_PARAM_PUB_KEY, pk, pklen);
    EVP_PKEY_CTX *ec = NULL;
    unsigned char gct[MLKEM768_CT + X25519_PRV], gss[HYBRID_XWING_SS_LEN];
    size_t gctlen = sizeof(gct), gsslen = sizeof(gss);
    OSSL_PARAM p[2];
    const char *bad = NULL;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                             (void *)eseed, eseedlen);
    p[1] = OSSL_PARAM_construct_end();
    if (pub == NULL || (ec = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ)) == NULL
            || EVP_PKEY_encapsulate_init(ec, p) <= 0
            || EVP_PKEY_encapsulate(ec, gct, &gctlen, gss, &gsslen) <= 0
            || gctlen != ctlen || memcmp(gct, ct, ctlen) != 0
            || gsslen != sslen || memcmp(gss, ss, sslen) != 0) {
        bad = "E1: encapsulating to pk with eseed does not give (c, ss)";
        goto end;
    }
    gctlen = sizeof(gct);
    gsslen = sizeof(gss);
    if (EVP_PKEY_encapsulate(ec, gct, &gctlen, gss, &gsslen) <= 0
            || gctlen != ctlen || memcmp(gct, ct, ctlen) == 0) {
        bad = "E2: the eseed served a second encapsulation";
        goto end;
    }
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                             (void *)eseed, eseedlen - 1);
    if (EVP_PKEY_CTX_set_params(ec, p) > 0)
        bad = "E3: an eseed of the wrong length was accepted";
end:
    ERR_clear_error();          /* the refusal above raises, by design */
    OPENSSL_cleanse(gss, sizeof(gss));
    EVP_PKEY_CTX_free(ec);
    EVP_PKEY_free(pub);
    return bad;
}

static void check(OSSL_LIB_CTX *ctx, const char *skh, const char *pkh,
                  const char *cth, const char *ssh, const char *seedh,
                  const char *eseedh)
{
    unsigned char *sk = NULL, *pk = NULL, *ct = NULL, *ss = NULL;
    unsigned char *seed = NULL, *eseed = NULL;
    size_t sklen = 0, pklen = 0, ctlen = 0, sslen = 0;
    size_t seedlen = 0, eseedlen = 0;
    const char *bad;

    tests++;
    printf("X-Wing vector ... ");

    sk = hexdec(skh, &sklen);
    pk = hexdec(pkh, &pklen);
    ct = hexdec(cth, &ctlen);
    ss = hexdec(ssh, &sslen);
    seed = hexdec(seedh, &seedlen);
    eseed = hexdec(eseedh, &eseedlen);
    if (sk == NULL || pk == NULL || ct == NULL || ss == NULL
            || seed == NULL || eseed == NULL
            || seedlen != HYBRID_XWING_SEED_LEN
            || eseedlen != HYBRID_XWING_ESEED_LEN
            || sklen != HYBRID_XWING_SEED_LEN || sslen != HYBRID_XWING_SS_LEN
            || ctlen != MLKEM768_CT + X25519_PRV) {
        printf("FAIL (bad vector)\n");
        failed++;
        goto done;
    }

    if ((bad = check_seed(ctx, seed, seedlen, sk, sklen, pk, pklen,
                          ct, ctlen, ss, sslen)) != NULL
            || (bad = check_eseed(ctx, pk, pklen, eseed, eseedlen,
                                  ct, ctlen, ss, sslen)) != NULL) {
        printf("FAIL (%s)\n", bad);
        failed++;
        goto done;
    }

    /*
     * Also import the reference public (encapsulation) key and confirm the
     * combiner-aware size query: X-Wing reports a 32-byte shared secret (not the
     * 64-byte component concatenation) and the 1120-byte ciphertext. This
     * exercises the public-key import path and the reported sizes using bytes
     * from the draft, not ones we produced.
     */
    {
        EVP_PKEY_CTX *pfc = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
        EVP_PKEY *pub = NULL;
        EVP_PKEY_CTX *ec = NULL;
        OSSL_PARAM pp[2];
        size_t qct = 0, qss = 0;
        int ok;

        pp[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  pk, pklen);
        pp[1] = OSSL_PARAM_construct_end();
        ok = pfc != NULL
             && EVP_PKEY_fromdata_init(pfc) > 0
             && EVP_PKEY_fromdata(pfc, &pub, EVP_PKEY_PUBLIC_KEY, pp) > 0
             && (ec = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ)) != NULL
             && EVP_PKEY_encapsulate_init(ec, NULL) > 0
             && EVP_PKEY_encapsulate(ec, NULL, &qct, NULL, &qss) > 0
             && qct == ctlen && qss == HYBRID_XWING_SS_LEN;
        EVP_PKEY_CTX_free(ec);
        EVP_PKEY_free(pub);
        EVP_PKEY_CTX_free(pfc);
        if (!ok) {
            printf("FAIL (public-key import / size query)\n");
            ERR_print_errors_fp(stdout);
            failed++;
            goto done;
        }
    }

    printf("PASS\n");
    passed++;

done:
    OPENSSL_free(sk);
    OPENSSL_free(pk);
    OPENSSL_free(ct);
    OPENSSL_free(ss);
    OPENSSL_free(seed);
    OPENSSL_free(eseed);
}

/*
 * Seed handling beyond the vectors (once, 3.5+):
 *   N1. a seed of 31 or 33 bytes is refused, at import and at keygen;
 *   N2. a seed is refused by an X-Wing-style row (same combiner, no seed form),
 *       at import and at keygen;
 *   N3. a random keygen is seed-based (GenerateKeyPair): the key reports its
 *       seed, and that seed re-imports to an equal key;
 *   N4. the exported seed and keys re-import to an equal key;
 *   N5. an eseed is refused by an X-Wing-style row (no derandomized form);
 *   N6. a seed param that is not an octet string is refused, at import and at
 *       keygen;
 *   N7. reading the seed into a buffer one byte short fails.
 */
static void check_seed_handling(OSSL_LIB_CTX *ctx)
{
    static const char *const unseeded = "xwing_x25519_mlkem1024";
    unsigned char seed[HYBRID_XWING_SEED_LEN + 1] = { 0 }, got[sizeof(seed)];
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *k = NULL, *k2 = NULL;
    OSSL_PARAM *params = NULL;
    size_t len = 0;
    const char *bad = NULL;

    tests++;
    printf("X-Wing seed handling ... ");
    if ((k = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, seed,
                         HYBRID_XWING_SEED_LEN - 1)) != NULL
            || (k = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, seed,
                                HYBRID_XWING_SEED_LEN + 1)) != NULL
            || (k = keygen_seeded(ctx, ALG, seed,
                                  HYBRID_XWING_SEED_LEN - 1)) != NULL
            || (k = keygen_seeded(ctx, ALG, seed,
                                  HYBRID_XWING_SEED_LEN + 1)) != NULL) {
        bad = "N1: a seed of the wrong length was accepted";
        goto end;
    }
    {
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED, seed,
                                                 HYBRID_XWING_SEED_LEN);
        p[1] = OSSL_PARAM_construct_end();
        if ((k = from_params(ctx, unseeded, p)) != NULL
                || (k = keygen_seeded(ctx, unseeded, seed,
                                      HYBRID_XWING_SEED_LEN)) != NULL) {
            bad = "N2: a row without a seed form accepted a seed";
            goto end;
        }
    }

    c = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_generate(c, &k) <= 0
            || EVP_PKEY_get_octet_string_param(k, HYBRID_PKEY_PARAM_SEED, got,
                                               sizeof(got), &len) <= 0
            || len != HYBRID_XWING_SEED_LEN
            || (k2 = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, got, len)) == NULL
            || EVP_PKEY_eq(k, k2) != 1) {
        bad = "N3: a generated key is not its seed's key";
        goto end;
    }
    EVP_PKEY_free(k2);
    k2 = NULL;
    if (EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) <= 0
            || (k2 = from_params(ctx, ALG, params)) == NULL
            || EVP_PKEY_eq(k, k2) != 1) {
        bad = "N4: export does not re-import";
        goto end;
    }
    {
        char text[HYBRID_XWING_SEED_LEN + 1];
        OSSL_PARAM p[2];
        EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
        int taken;

        memset(text, 'a', HYBRID_XWING_SEED_LEN);
        text[HYBRID_XWING_SEED_LEN] = '\0';
        p[0] = OSSL_PARAM_construct_utf8_string(HYBRID_PKEY_PARAM_SEED, text, 0);
        p[1] = OSSL_PARAM_construct_end();
        EVP_PKEY_free(k2);
        k2 = from_params(ctx, ALG, p);
        taken = k2 != NULL || g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_CTX_set_params(g, p) > 0;
        EVP_PKEY_CTX_free(g);
        if (taken) {
            bad = "N6: a seed that is not an octet string was accepted";
            goto end;
        }
    }
    if (EVP_PKEY_get_octet_string_param(k, HYBRID_PKEY_PARAM_SEED, got,
                                        HYBRID_XWING_SEED_LEN - 1, &len) > 0) {
        bad = "N7: the seed was written to a buffer too small for it";
        goto end;
    }
    {
        unsigned char eseed[HYBRID_XWING_ESEED_LEN] = { 0 };
        EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, unseeded, PROPQ);
        EVP_PKEY *u = NULL;
        EVP_PKEY_CTX *ec = NULL;
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, eseed,
                                                 sizeof(eseed));
        p[1] = OSSL_PARAM_construct_end();
        if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
                || EVP_PKEY_generate(g, &u) <= 0
                || (ec = EVP_PKEY_CTX_new_from_pkey(ctx, u, PROPQ)) == NULL
                || EVP_PKEY_encapsulate_init(ec, p) > 0)
            bad = "N5: a row without derandomized encapsulation took an eseed";
        EVP_PKEY_CTX_free(ec);
        EVP_PKEY_free(u);
        EVP_PKEY_CTX_free(g);
    }
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    OPENSSL_cleanse(got, sizeof(got));
    params_free_wiped(params);
    EVP_PKEY_free(k2);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        failed++;
    }
}

/*
 * A copy (EVP_PKEY_dup) of an X-Wing private key keeps its seed and decapsulates
 * what the original's public key encapsulates; an eseed given to decapsulation
 * is ignored, as OpenSSL's ML-KEM ignores it. The copy dups each component, so
 * it SKIPs where the default provider's ML-KEM cannot copy a key pair
 * (OpenSSL 3.5.x).
 */
static void check_dup(OSSL_LIB_CTX *ctx)
{
    unsigned char seed[HYBRID_XWING_SEED_LEN], ss[HYBRID_XWING_SS_LEN];
    unsigned char ct[MLKEM768_CT + X25519_PRV];
    unsigned char eseed[HYBRID_XWING_ESEED_LEN] = { 0 };
    size_t len = 0, ctlen = sizeof(ct), sslen = sizeof(ss);
    char pq[HYBRID_TEST_PROPQ_MAX];
    EVP_PKEY *m = EVP_PKEY_Q_keygen(ctx, hybrid_test_roles_propq(pq, HYBRID_TEST_STD),
                                    "ML-KEM-768");
    EVP_PKEY *md = m == NULL ? NULL : EVP_PKEY_dup(m);
    EVP_PKEY *k = NULL, *d = NULL;
    EVP_PKEY_CTX *g = NULL, *ec = NULL;
    OSSL_PARAM p[2];
    int ok;

    tests++;
    printf("X-Wing key copy ... ");
    if (md == NULL) {
        printf("SKIP (the default provider's ML-KEM cannot copy a key pair)\n");
        skipped++;
        goto end;
    }
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, eseed,
                                             sizeof(eseed));
    p[1] = OSSL_PARAM_construct_end();
    ok = (g = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ)) != NULL
        && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_generate(g, &k) > 0
        && EVP_PKEY_get_octet_string_param(k, HYBRID_PKEY_PARAM_SEED, seed,
                                           sizeof(seed), &len) > 0
        && (d = EVP_PKEY_dup(k)) != NULL && reports_seed(d, seed)
        && (ec = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ)) != NULL
        && EVP_PKEY_encapsulate_init(ec, NULL) > 0
        && EVP_PKEY_encapsulate(ec, ct, &ctlen, ss, &sslen) > 0
        && decaps_is(ctx, d, p, ct, ctlen, ss, sslen);
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (a copied key lost its seed or does not decapsulate)\n");
        ERR_print_errors_fp(stdout);
        failed++;
    }
end:
    ERR_clear_error();
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(ss, sizeof(ss));
    EVP_PKEY_CTX_free(ec);
    EVP_PKEY_CTX_free(g);
    EVP_PKEY_free(d);
    EVP_PKEY_free(k);
    EVP_PKEY_free(md);
    EVP_PKEY_free(m);
}

/* The DER of the n-th PEM block of a file (0-based), or NULL. */
static unsigned char *pem_block(const char *path, int n, long *len)
{
    BIO *b = BIO_new_file(path, "r");
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    int i;

    for (i = 0; b != NULL && i <= n; i++) {
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        name = header = NULL;
        data = NULL;
        if (PEM_read_bio(b, &name, &header, &data, len) != 1)
            break;
    }
    OPENSSL_free(name);
    OPENSSL_free(header);
    BIO_free(b);
    ERR_clear_error();
    return i > n ? data : (OPENSSL_free(data), NULL);
}

/* A key decoded from DER of `structure` by our decoders only, or NULL. */
static EVP_PKEY *decode_der(OSSL_LIB_CTX *ctx, const unsigned char *der,
                            long len, const char *structure, int selection)
{
    EVP_PKEY *k = NULL;
    OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(&k, "DER", structure,
                                                        ALG, selection, ctx,
                                                        PROPQ);
    const unsigned char *p = der;
    size_t l = (size_t)len;

    if (d == NULL || OSSL_DECODER_from_data(d, &p, &l) <= 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    OSSL_DECODER_CTX_free(d);
    return k;
}

/* 1 iff our encoder writes `key` as DER of `structure` equal to want. */
static int encodes_to(EVP_PKEY *key, int selection, const char *structure,
                      const unsigned char *want, long wantlen)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(key, selection, "DER",
                                                        structure, PROPQ);
    unsigned char *der = NULL;
    size_t derlen = 0;
    int ok = e != NULL && OSSL_ENCODER_CTX_get_num_encoders(e) > 0
        && OSSL_ENCODER_to_data(e, &der, &derlen) > 0
        && derlen == (size_t)wantlen && memcmp(der, want, derlen) == 0;

    OPENSSL_clear_free(der, derlen);
    OSSL_ENCODER_CTX_free(e);
    return ok;
}

/* DER of an SPKI (pub) or PKCS#8 (!pub) for id-XWing with NULL parameters
 * instead of absent ones, around key bytes v, or NULL. */
static unsigned char *with_null_params(int pub, const unsigned char *v,
                                       int vlen, int *outlen)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(HYBRID_XWING_OID, 1);
    unsigned char *copy = OPENSSL_memdup(v, (size_t)vlen), *out = NULL;
    X509_PUBKEY *xpk = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;

    *outlen = -1;
    if (oid != NULL && copy != NULL && pub
            && (xpk = X509_PUBKEY_new()) != NULL
            && X509_PUBKEY_set0_param(xpk, oid, V_ASN1_NULL, NULL, copy, vlen)) {
        oid = NULL;
        copy = NULL;
        *outlen = i2d_X509_PUBKEY(xpk, &out);
    } else if (oid != NULL && copy != NULL && !pub
               && (p8 = PKCS8_PRIV_KEY_INFO_new()) != NULL
               && PKCS8_pkey_set0(p8, oid, 0, V_ASN1_NULL, NULL, copy, vlen)) {
        oid = NULL;
        copy = NULL;
        *outlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &out);
    }
    ASN1_OBJECT_free(oid);
    OPENSSL_free(copy);
    X509_PUBKEY_free(xpk);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return *outlen > 0 ? out : (OPENSSL_free(out), NULL);
}

/*
 * The draft's X.509 encoding (§5.8) against its own example (appendix "Example
 * of use in X.509", vendored verbatim in xwing_x509.pem):
 *   X1. the draft's SPKI decodes, and re-encodes to the same DER;
 *   X2. an SPKI with NULL parameters ("MUST be absent") or a key one byte
 *       short is refused;
 *   X3. the draft's PKCS#8 decodes to the key of seed 00 01 .. 1f, whose public
 *       key is the SPKI's, and it re-encodes to the same PKCS#8 and SPKI DER;
 *   X4. a PKCS#8 with NULL parameters or a 31-byte key is refused.
 */
static void check_x509(OSSL_LIB_CTX *ctx, const char *path)
{
    long privlen = 0, publen = 0;
    unsigned char *priv = pem_block(path, 0, &privlen);
    unsigned char *pub = pem_block(path, 1, &publen);
    unsigned char *bad_der = NULL;
    int bad_len = 0;
    EVP_PKEY *pk = NULL, *sk = NULL, *k = NULL;
    const unsigned char *rawpub = NULL;
    X509_PUBKEY *xpk = NULL;
    const unsigned char *p;
    int rawlen = 0;
    const char *bad = NULL;

    tests++;
    printf("X-Wing X.509 example keys ... ");
    p = pub;
    if (priv == NULL || pub == NULL
            || (xpk = d2i_X509_PUBKEY(NULL, &p, publen)) == NULL
            || !X509_PUBKEY_get0_param(NULL, &rawpub, &rawlen, NULL, xpk)) {
        bad = "reading xwing_x509.pem";
        goto end;
    }
    if ((pk = decode_der(ctx, pub, publen, "SubjectPublicKeyInfo",
                         EVP_PKEY_PUBLIC_KEY)) == NULL
            || !encodes_to(pk, EVP_PKEY_PUBLIC_KEY, "SubjectPublicKeyInfo",
                           pub, publen)) {
        bad = "X1: the draft's SPKI does not decode and re-encode";
        goto end;
    }
    if ((bad_der = with_null_params(1, rawpub, rawlen, &bad_len)) == NULL
            || (k = decode_der(ctx, bad_der, bad_len, "SubjectPublicKeyInfo",
                               EVP_PKEY_PUBLIC_KEY)) != NULL) {
        bad = "X2: an SPKI with NULL parameters was accepted";
        goto end;
    }
    OPENSSL_free(bad_der);
    if ((bad_der = with_null_params(1, rawpub, rawlen - 1, &bad_len)) == NULL
            || (k = decode_der(ctx, bad_der, bad_len, "SubjectPublicKeyInfo",
                               EVP_PKEY_PUBLIC_KEY)) != NULL) {
        bad = "X2: a short SPKI key was accepted";
        goto end;
    }
    OPENSSL_free(bad_der);
    bad_der = NULL;

    sk = decode_der(ctx, priv, privlen, "PrivateKeyInfo", EVP_PKEY_KEYPAIR);
    {
        unsigned char seed[HYBRID_XWING_SEED_LEN];
        const unsigned char *raw = NULL;
        const ASN1_OBJECT *o = NULL;
        PKCS8_PRIV_KEY_INFO *p8;
        int i, rl = 0;

        for (i = 0; i < (int)sizeof(seed); i++)
            seed[i] = (unsigned char)i;
        if (sk == NULL || !reports_seed(sk, seed) || EVP_PKEY_eq(sk, pk) != 1
                || !encodes_to(sk, EVP_PKEY_KEYPAIR, "PrivateKeyInfo",
                               priv, privlen)
                || !encodes_to(sk, EVP_PKEY_PUBLIC_KEY, "SubjectPublicKeyInfo",
                               pub, publen)) {
            bad = "X3: the draft's PKCS#8 is not the key of seed 00..1f, "
                  "or does not re-encode";
            goto end;
        }
        p = priv;
        if ((p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, privlen)) == NULL
                || !PKCS8_pkey_get0(&o, &raw, &rl, NULL, p8)
                || (bad_der = with_null_params(0, raw, rl, &bad_len)) == NULL
                || (k = decode_der(ctx, bad_der, bad_len, "PrivateKeyInfo",
                                   EVP_PKEY_KEYPAIR)) != NULL) {
            PKCS8_PRIV_KEY_INFO_free(p8);
            bad = "X4: a PKCS#8 with NULL parameters was accepted";
            goto end;
        }
        PKCS8_PRIV_KEY_INFO_free(p8);
        OPENSSL_free(bad_der);
        bad_der = NULL;
        {
            /* the same PKCS#8 with absent parameters, key one byte short */
            ASN1_OBJECT *oid = OBJ_txt2obj(HYBRID_XWING_OID, 1);
            unsigned char *c = OPENSSL_memdup(seed, sizeof(seed) - 1);
            PKCS8_PRIV_KEY_INFO *s8 = PKCS8_PRIV_KEY_INFO_new();

            if (oid != NULL && c != NULL && s8 != NULL
                    && PKCS8_pkey_set0(s8, oid, 0, V_ASN1_UNDEF, NULL, c,
                                       (int)sizeof(seed) - 1)) {
                oid = NULL;
                c = NULL;
                bad_len = i2d_PKCS8_PRIV_KEY_INFO(s8, &bad_der);
            }
            ASN1_OBJECT_free(oid);
            OPENSSL_free(c);
            PKCS8_PRIV_KEY_INFO_free(s8);
            if (bad_der == NULL || bad_len <= 0
                    || (k = decode_der(ctx, bad_der, bad_len, "PrivateKeyInfo",
                                       EVP_PKEY_KEYPAIR)) != NULL) {
                bad = "X4: a 31-byte PKCS#8 key was accepted";
                goto end;
            }
        }
    }
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        failed++;
    }
    OPENSSL_free(bad_der);
    X509_PUBKEY_free(xpk);
    EVP_PKEY_free(k);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(pk);
    OPENSSL_free(priv);
    OPENSSL_free(pub);
}

/* Is X-Wing served here? Probe with a keygen through the hybrid provider. */
static int xwing_available(OSSL_LIB_CTX *ctx)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
    EVP_PKEY *k = NULL;
    int ok = c != NULL
             && EVP_PKEY_keygen_init(c) > 0
             && EVP_PKEY_generate(c, &k) > 0;

    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *katfile = argc > 1 ? argv[1] : "xwing_kat.txt";
    const char *x509file = argc > 2 ? argv[2] : "xwing_x509.pem";
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load(ctx, "default") == NULL
            || hybrid_test_load(ctx, "hybrid") == NULL
            || hybrid_test_roles_require(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD,
                                         "xwing_kat_test", NULL) == 0) {
        fprintf(stderr, "failed to load default/hybrid/role providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("X-Wing KAT interop vs draft-connolly-cfrg-xwing-kem-11 reference vectors\n");
    printf("======================================================================\n");

    /* Below 3.5 X-Wing is not served (no ML-KEM seed import): skip. From 3.5
     * the default provider serves it, so its absence is a failure. */
    if (!xwing_available(ctx)) {
        printf(OPENSSL_SEED_API_AVAILABLE ? "FAIL (X-Wing not served)\n"
                                     : "SKIP (X-Wing needs OpenSSL 3.5+)\n");
        hybrid_test_libctx_free(ctx);
        return OPENSSL_SEED_API_AVAILABLE ? 1 : 0;
    }

    /* The reconstruction #defines above must be compile-time constants, so they
     * can't be read from the central size table directly — but they must not
     * silently diverge from it. Tie them together: the authoritative X-Wing
     * component sizes are hybrid_kem_sizes[xwing], which hybrid_sizes_test
     * re-derives from live keygens. If they disagree, one side changed without
     * the other. */
    {
        const HYBRID_SIZES *xw = &hybrid_kem_sizes[HYBRID_KEM_IDX_xwing];

        if (MLKEM768_PRV != xw->comp[1].prv || MLKEM768_CT != xw->comp[1].ct
                || X25519_PRV != xw->comp[0].prv) {
            fprintf(stderr, "KAT size constants disagree with "
                            "hybrid_kem_sizes[xwing] — update them together\n");
            hybrid_test_libctx_free(ctx);
            return 1;
        }
    }

    if ((f = fopen(katfile, "r")) == NULL) {
        fprintf(stderr, "cannot open KAT file: %s\n", katfile);
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    while ((n = getline(&line, &cap, f)) > 0) {
        char *save, *skh, *pkh, *cth, *ssh, *seedh, *eseedh;

        if (line[0] == '#' || line[0] == '\n')
            continue;
        skh = strtok_r(line, " \t\r\n", &save);
        pkh = strtok_r(NULL, " \t\r\n", &save);
        cth = strtok_r(NULL, " \t\r\n", &save);
        ssh = strtok_r(NULL, " \t\r\n", &save);
        seedh = strtok_r(NULL, " \t\r\n", &save);
        eseedh = strtok_r(NULL, " \t\r\n", &save);
        if (skh == NULL || pkh == NULL || cth == NULL || ssh == NULL
                || seedh == NULL || eseedh == NULL) {
            /* every vendored field is tested; a short row is a broken file */
            tests++;
            failed++;
            printf("FAIL (xwing_kat.txt row lacks a field — regenerate it)\n");
            continue;
        }
        check(ctx, skh, pkh, cth, ssh, seedh, eseedh);
    }
    free(line);
    fclose(f);
    check_seed_handling(ctx);
    check_dup(ctx);
    check_x509(ctx, x509file);

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return failed == 0 ? 0 : 1;
}
