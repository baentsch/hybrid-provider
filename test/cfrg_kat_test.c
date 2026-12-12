/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * CFRG concrete hybrid KEM KAT (#211): the three instances of
 * draft-irtf-cfrg-concrete-hybrid-kems (§4: MLKEM768-P256, MLKEM768-X25519 =
 * X-Wing, MLKEM1024-P384) against the draft's Appendix B vectors, vendored in
 * test/cfrg_kat.txt by test/regen_cfrg_kat.py. Per vector:
 *   V1  the key imported from the seed has the vector's encapsulation key and
 *       reports the seed as its decapsulation key;
 *   V2  the seed expands (SHAKE-256, then RandomScalar) to the vector's
 *       decapsulation_key_pq and decapsulation_key_t, computed here as a
 *       reference, with the group order from OpenSSL's EC_GROUP, not from the
 *       provider;
 *   V3  encapsulation with the vector's randomness (the ikme parameter) gives
 *       its ciphertext and shared secret;
 *   V4  decapsulating the ciphertext gives the shared secret.
 * Then, per P-256/P-384 instance, RandomScalar's rejection sampling (§3.1.1)
 * through the ephemeral seed in the randomness, the one place its candidates
 * can be chosen: a first candidate of zero or of the group order is skipped,
 * so the next one gives the vector's own ciphertext; a seed with no valid
 * candidate is refused.
 *
 * The instances are seed-keyed, so they are served from OpenSSL 3.5 (ML-KEM
 * seed import); below that the test SKIPs. It runs against the default
 * provider.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include "hybrid_prov.h"   /* HYBRID_XWING_NAME, HYBRID_PKEY_PARAM_SEED, sizes */
#include "prov_util.h"     /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"      /* hybrid_test_decaps */

static int tests, passed, failed, skipped;

/* The draft's instance names (Appendix B) and this provider's algorithm for
 * each; ec_nid names the P-256/P-384 group (NID_undef: X25519). */
typedef struct {
    const char *instance;
    const char *alg;
    int ec_nid;
} INSTANCE;

static const INSTANCE instances[] = {
    { "mlkem768_p256",   "MLKEM768-P256",   NID_X9_62_prime256v1 },
    { "mlkem768_x25519", HYBRID_XWING_NAME, NID_undef },
    { "mlkem1024_p384",  "MLKEM1024-P384",  NID_secp384r1 },
};
#define N_INSTANCES (sizeof(instances) / sizeof(instances[0]))

/* The vendored fields, in file order (test/regen_cfrg_kat.py FIELDS). */
enum { F_SEED, F_RAND, F_EK, F_DK, F_DK_PQ, F_DK_T, F_CT, F_SS, N_FIELDS };

static const INSTANCE *instance_of(const char *name)
{
    size_t i;

    for (i = 0; i < N_INSTANCES; i++)
        if (strcmp(instances[i].instance, name) == 0)
            return &instances[i];
    return NULL;
}

/* A key of `alg` imported from its 32-byte seed, or NULL. */
static EVP_PKEY *from_seed(OSSL_LIB_CTX *ctx, const char *alg,
                           const unsigned char *seed, size_t seedlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)seed, seedlen);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) <= 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

/* 1 iff key's octet-string param `name` is exactly want[0..len). */
static int param_is(const EVP_PKEY *key, const char *name,
                    const unsigned char *want, size_t len)
{
    unsigned char *got = OPENSSL_malloc(len + 1);
    size_t gotlen = 0;
    int ok = got != NULL
        && EVP_PKEY_get_octet_string_param(key, name, got, len + 1,
                                           &gotlen) > 0
        && gotlen == len && memcmp(got, want, len) == 0;

    OPENSSL_clear_free(got, len + 1);
    return ok;
}

/* Encapsulate to key with eseed as the ikme parameter. 1 iff it succeeds
 * with exactly ct and ss when they are given, or at all when ct is NULL. */
static int encaps_is(OSSL_LIB_CTX *ctx, EVP_PKEY *key,
                     const unsigned char *eseed, size_t elen,
                     const unsigned char *ct, size_t ctlen,
                     const unsigned char *ss, size_t sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, key, HYBRID_TEST_PROPQ);
    unsigned char *gotct = NULL, gotss[HYBRID_CFRG_SS_LEN];
    size_t gctl = 0, gssl = sizeof(gotss);
    OSSL_PARAM p[2];
    int ok;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                             (void *)eseed, elen);
    p[1] = OSSL_PARAM_construct_end();
    ok = c != NULL && EVP_PKEY_encapsulate_init(c, p) > 0
        && EVP_PKEY_encapsulate(c, NULL, &gctl, NULL, &gssl) > 0
        && (gotct = OPENSSL_malloc(gctl)) != NULL
        && EVP_PKEY_encapsulate(c, gotct, &gctl, gotss, &gssl) > 0
        && (ct == NULL
            || (gctl == ctlen && memcmp(gotct, ct, ctlen) == 0
                && gssl == sslen && memcmp(gotss, ss, sslen) == 0));
    OPENSSL_free(gotct);
    OPENSSL_cleanse(gotss, sizeof(gotss));
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

/* The group order of `nid`, big-endian, in a buffer of the order's length
 * (*len), from OpenSSL's EC_GROUP: independent of the provider's table. */
static unsigned char *group_order(OSSL_LIB_CTX *ctx, int nid, size_t *len)
{
    EC_GROUP *g = EC_GROUP_new_by_curve_name_ex(ctx, NULL, nid);
    const BIGNUM *order = g != NULL ? EC_GROUP_get0_order(g) : NULL;
    unsigned char *out = NULL;

    if (order != NULL && (*len = (size_t)BN_num_bytes(order)) > 0
            && (out = OPENSSL_malloc(*len)) != NULL
            && BN_bn2binpad(order, out, (int)*len) < 0) {
        OPENSSL_free(out);
        out = NULL;
    }
    EC_GROUP_free(g);
    return out;
}

/* Reference RandomScalar (concrete §3.1): the identity for X25519, else the
 * first order-length big-endian candidate in [1, order). 1 iff it equals
 * want[0..wantlen). */
static int random_scalar_is(OSSL_LIB_CTX *ctx, int nid,
                            const unsigned char *seed, size_t nseed,
                            const unsigned char *want, size_t wantlen)
{
    unsigned char *order, *zero;
    size_t olen = 0, off;
    int ok = 0;

    if (nid == NID_undef)
        return nseed == wantlen && memcmp(seed, want, wantlen) == 0;
    if ((order = group_order(ctx, nid, &olen)) == NULL
            || (zero = OPENSSL_zalloc(olen)) == NULL) {
        OPENSSL_free(order);
        return 0;
    }
    for (off = 0; off + olen <= nseed; off += olen)
        if (memcmp(seed + off, zero, olen) != 0
                && memcmp(seed + off, order, olen) < 0) {
            ok = olen == wantlen && memcmp(seed + off, want, wantlen) == 0;
            break;
        }
    OPENSSL_free(zero);
    OPENSSL_free(order);
    return ok;
}

/* V2: SHAKE-256(seed) splits into dk_pq and the group's Nseed bytes, whose
 * RandomScalar is dk_t. The group's Nseed is what the randomness carries
 * after ML-KEM's 32 bytes (the eseed has the same layout). */
static int expands_to(OSSL_LIB_CTX *ctx, const INSTANCE *in,
                      unsigned char *const v[], const size_t vl[])
{
    size_t nseed_t = vl[F_RAND] - HYBRID_MLKEM_ENC_RAND_LEN;
    size_t xlen = HYBRID_MLKEM_SEED_LEN + nseed_t;
    unsigned char *x = OPENSSL_malloc(xlen);
    EVP_MD *shake = EVP_MD_fetch(ctx, "SHAKE256", NULL);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = x != NULL && shake != NULL && m != NULL
        && vl[F_RAND] > HYBRID_MLKEM_ENC_RAND_LEN
        && EVP_DigestInit_ex(m, shake, NULL) > 0
        && EVP_DigestUpdate(m, v[F_SEED], vl[F_SEED]) > 0
        && EVP_DigestFinalXOF(m, x, xlen) > 0
        && vl[F_DK_PQ] == HYBRID_MLKEM_SEED_LEN
        && memcmp(x, v[F_DK_PQ], HYBRID_MLKEM_SEED_LEN) == 0
        && random_scalar_is(ctx, in->ec_nid, x + HYBRID_MLKEM_SEED_LEN,
                            nseed_t, v[F_DK_T], vl[F_DK_T]);

    OPENSSL_clear_free(x, xlen);
    EVP_MD_CTX_free(m);
    EVP_MD_free(shake);
    return ok;
}

static void check_vector(OSSL_LIB_CTX *ctx, const INSTANCE *in, int n,
                         unsigned char *const v[], const size_t vl[])
{
    EVP_PKEY *k = from_seed(ctx, in->alg, v[F_SEED], vl[F_SEED]);
    unsigned char ss[HYBRID_CFRG_SS_LEN];
    size_t sslen = sizeof(ss);
    const char *bad = NULL;

    tests++;
    printf("  %-16s vector %d ... ", in->alg, n);
    if (k == NULL)
        bad = "V1: key from seed";
    else if (!param_is(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, v[F_EK],
                       vl[F_EK]))
        bad = "V1: encapsulation key";
    else if (!param_is(k, HYBRID_PKEY_PARAM_SEED, v[F_DK], vl[F_DK]))
        bad = "V1: decapsulation key (seed)";
    else if (!expands_to(ctx, in, v, vl))
        bad = "V2: seed expansion (decapsulation_key_pq / _t)";
    else if (!encaps_is(ctx, k, v[F_RAND], vl[F_RAND], v[F_CT], vl[F_CT],
                        v[F_SS], vl[F_SS]))
        bad = "V3: derandomized encapsulation";
    else if (!hybrid_test_decaps(ctx, k, v[F_CT], vl[F_CT], ss, &sslen)
             || sslen != vl[F_SS] || memcmp(ss, v[F_SS], sslen) != 0)
        bad = "V4: decapsulation";
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        ERR_print_errors_fp(stdout);
        failed++;
    }
    OPENSSL_cleanse(ss, sizeof(ss));
    EVP_PKEY_free(k);
}

/*
 * Rejection sampling (§3.1.1), on a P-256/P-384 vector. The eseed's group part
 * holds the ephemeral RandomScalar's candidates. Prefixing the vector's first
 * candidate with an invalid one (zero, then the order) must still give the
 * vector's ciphertext, provided the group's Nseed has room for a second
 * candidate (P-256: four; P-384: one). A group part with no valid candidate
 * must be refused.
 */
static void check_rejection(OSSL_LIB_CTX *ctx, const INSTANCE *in,
                            unsigned char *const v[], const size_t vl[])
{
    size_t nseed_t = vl[F_RAND] - HYBRID_MLKEM_ENC_RAND_LEN, olen = 0, off;
    unsigned char *order = group_order(ctx, in->ec_nid, &olen);
    unsigned char *e = OPENSSL_malloc(vl[F_RAND]);
    unsigned char *t;
    EVP_PKEY *k = from_seed(ctx, in->alg, v[F_SEED], vl[F_SEED]);
    const char *bad = NULL;
    int inv;

    tests++;
    printf("  %-16s RandomScalar rejection sampling ... ", in->alg);
    if (order == NULL || e == NULL || k == NULL || olen == 0
            || nseed_t % olen != 0) {
        bad = "setup";
        goto end;
    }
    t = e + HYBRID_MLKEM_ENC_RAND_LEN;
    for (inv = 0; inv < 2 && bad == NULL; inv++) {
        memcpy(e, v[F_RAND], vl[F_RAND]);
        if (inv == 0)
            memset(t, 0, olen);
        else
            memcpy(t, order, olen);
        if (nseed_t >= 2 * olen) {
            /* the invalid candidate, then the vector's own first one */
            memcpy(t + olen, v[F_RAND] + HYBRID_MLKEM_ENC_RAND_LEN,
                   nseed_t - olen);
            if (!encaps_is(ctx, k, e, vl[F_RAND], v[F_CT], vl[F_CT], v[F_SS],
                           vl[F_SS]))
                bad = inv == 0 ? "a zero candidate was not skipped"
                               : "a candidate equal to the order was not "
                                 "skipped";
        }
        /* no valid candidate at all: every one invalid */
        for (off = 0; off < nseed_t; off += olen) {
            if (inv == 0)
                memset(t + off, 0, olen);
            else
                memcpy(t + off, order, olen);
        }
        if (bad == NULL && encaps_is(ctx, k, e, vl[F_RAND], NULL, 0, NULL, 0))
            bad = "a seed with no valid candidate was accepted";
    }
end:
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        ERR_print_errors_fp(stdout);
        failed++;
    }
    OPENSSL_clear_free(e, vl[F_RAND]);
    OPENSSL_free(order);
    EVP_PKEY_free(k);
}

/* Is `alg` served here? A keygen through this provider. */
static int served(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY *k = hybrid_test_keygen(ctx, alg);
    int ok = k != NULL;

    EVP_PKEY_free(k);
    ERR_clear_error();
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *katfile = argc > 1 ? argv[1] : "cfrg_kat.txt";
    int nvec[N_INSTANCES] = { 0 }, rejected[N_INSTANCES] = { 0 };
    FILE *f = NULL;
    char *line = NULL;
    size_t cap = 0, i;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL
            || hybrid_test_roles_require(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD,
                                         "cfrg_kat_test", NULL) == 0) {
        fprintf(stderr, "failed to load default/hybrid/role providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    printf("CFRG concrete hybrid KEM KAT (draft-irtf-cfrg-concrete-hybrid-kems)\n");
    printf("===================================================================\n");

    /* Seed-keyed instances: served from 3.5, where their absence is a
     * failure; below it the whole test skips. */
    for (i = 0; i < N_INSTANCES; i++)
        if (!served(ctx, instances[i].alg)) {
            printf(OPENSSL_SEED_API_AVAILABLE ? "FAIL (%s not served)\n"
                                              : "SKIP (%s needs OpenSSL 3.5+)\n",
                   instances[i].alg);
            hybrid_test_libctx_free(ctx);
            return OPENSSL_SEED_API_AVAILABLE ? 1 : HYBRID_TEST_SKIP;
        }

    if ((f = fopen(katfile, "r")) == NULL) {
        fprintf(stderr, "cannot open KAT file: %s\n", katfile);
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    while (getline(&line, &cap, f) > 0) {
        unsigned char *v[N_FIELDS] = { NULL };
        size_t vl[N_FIELDS] = { 0 };
        char *save = NULL, *tok = strtok_r(line, " \t\r\n", &save);
        const INSTANCE *in;
        int j, ok = 1;

        if (tok == NULL || tok[0] == '#')
            continue;
        if ((in = instance_of(tok)) == NULL) {
            tests++;
            failed++;
            printf("FAIL (unknown instance %s — update the test)\n", tok);
            continue;
        }
        for (j = 0; j < N_FIELDS && ok; j++) {
            long len = 0;

            tok = strtok_r(NULL, " \t\r\n", &save);
            ok = tok != NULL
                && (v[j] = OPENSSL_hexstr2buf(tok, &len)) != NULL;
            vl[j] = (size_t)len;
        }
        if (!ok) {
            /* every vendored field is tested; a short row is a broken file */
            tests++;
            failed++;
            printf("FAIL (%s row lacks a field — regenerate it)\n",
                   in->instance);
        } else {
            i = (size_t)(in - instances);
            check_vector(ctx, in, nvec[i]++, v, vl);
            if (in->ec_nid != NID_undef && !rejected[i]++)
                check_rejection(ctx, in, v, vl);
        }
        for (j = 0; j < N_FIELDS; j++)
            OPENSSL_free(v[j]);
    }
    free(line);
    fclose(f);
    /* Every instance must have vectors: a file without them tests nothing. */
    for (i = 0; i < N_INSTANCES; i++)
        if (nvec[i] == 0) {
            tests++;
            failed++;
            printf("FAIL (no vectors for %s)\n", instances[i].instance);
        }

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
