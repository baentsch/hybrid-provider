/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Component-size table verifier / generator.
 *
 * The provider carries the per-component sizes of every hybrid as compile-time
 * constants (hybrid_kem_sizes[] / hybrid_sig_sizes[] in hybrid_prov.h, and with
 * -DHYBRID_COMPOSITE composite_sig_sizes[] / composite_kem_sizes[] in the
 * composite headers), copied or pointed to by each key — so there is no runtime discovery, no size
 * cache and no lock (see the concurrency-model comment in hybrid_prov.c). Those
 * constants must stay in lock-step with what the live component algorithms
 * actually produce. This test is the tripwire:
 *
 *   verify (default): for every hybrid whose components resolve in this build's
 *     providers, re-derive the sizes from live keygens (exactly as the provider
 *     once did) and assert they equal the committed constants. Rows whose
 *     components are unavailable (e.g. the oqsprovider-only families when
 *     oqsprovider is not loaded) are skipped, not failed.
 *
 *   emit  (argv[1] == "emit"): print the constant tables as C initializers, for
 *     regenerating hybrid_prov.h after adding a hybrid.
 *
 * Uses only the public EVP API and the same discovery logic the provider used,
 * so a genuine size change (new parameter set, changed private-key encoding)
 * fails CI here instead of silently corrupting a key blob.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#ifdef HYBRID_COMPOSITE
# include <openssl/rsa.h>
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

/* The hybrid sigs' only RSA component is RSA-3072 (see hybrid_keymgmt.c). */
#define HYBRID_SIG_RSA_BITS 3072

/* --- discovery (mirrors the pre-constants hybrid_keymgmt.c logic) --------- */

static EVP_PKEY *ckeygen(OSSL_LIB_CTX *lc, const char *alg, const char *grp,
                         size_t rsa_bits)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(lc, alg, NULL);
    EVP_PKEY *pkey = NULL;

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
        goto err;
    if (grp != NULL) {
        OSSL_PARAM p[2];
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                (char *)grp, 0);
        p[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, p) <= 0)
            goto err;
    } else if (strcmp(alg, "RSA") == 0) {
        OSSL_PARAM p[2];
        p[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &rsa_bits);
        p[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, p) <= 0)
            goto err;
    }
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
err:
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int disc_kem(OSSL_LIB_CTX *lc, const char *alg, const char *grp,
                    int is_kem, size_t *pub, size_t *prv, size_t *ss, size_t *ct)
{
    EVP_PKEY *tmp = ckeygen(lc, alg, grp, HYBRID_SIG_RSA_BITS), *eph = NULL;
    EVP_PKEY_CTX *c = NULL;
    int ret = 0;

    *pub = *prv = *ss = *ct = 0;
    if (tmp == NULL)
        return 0;
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, pub) <= 0)
        goto end;
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, prv) <= 0) {
        int bits = EVP_PKEY_get_bits(tmp);
        ERR_clear_error();
        if (bits <= 0)
            goto end;
        *prv = (size_t)(bits + 7) / 8;
    }
    if (is_kem) {
        c = EVP_PKEY_CTX_new_from_pkey(lc, tmp, NULL);
        if (c == NULL || EVP_PKEY_encapsulate_init(c, NULL) <= 0
            || EVP_PKEY_encapsulate(c, NULL, ct, NULL, ss) <= 0)
            goto end;
    } else {
        *ct = *pub;
        c = EVP_PKEY_CTX_new_from_pkey(lc, tmp, NULL);
        if (c == NULL || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &eph) <= 0)
            goto end;
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_pkey(lc, eph, NULL);
        if (c == NULL || EVP_PKEY_derive_init(c) <= 0
            || EVP_PKEY_derive_set_peer(c, tmp) <= 0
            || EVP_PKEY_derive(c, NULL, ss) <= 0)
            goto end;
    }
    ret = 1;
end:
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(tmp);
    return ret;
}

static int disc_sig(OSSL_LIB_CTX *lc, const char *alg, const char *grp,
                    size_t *pub, size_t *prv, size_t *sig)
{
    EVP_PKEY *tmp = ckeygen(lc, alg, grp, HYBRID_SIG_RSA_BITS);
    int n;

    *pub = *prv = *sig = 0;
    if (tmp == NULL)
        return 0;
    n = EVP_PKEY_get_size(tmp);
    *sig = n > 0 ? (size_t)n : 0;
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, pub) <= 0) {
        int dlen = i2d_PublicKey(tmp, NULL);
        *pub = dlen > 0 ? (size_t)dlen : 0;
        ERR_clear_error();
    }
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, prv) <= 0) {
        int bits = EVP_PKEY_get_bits(tmp);
        *prv = bits > 0 ? (size_t)(bits + 7) / 8 : 0;
        ERR_clear_error();
    }
    EVP_PKEY_free(tmp);
    return *sig != 0;
}

/* --- driver --------------------------------------------------------------- */

static int fails, checked, skipped;

static void cmp(const char *name, const char *field, size_t want, size_t got)
{
    if (want != got) {
        fails++;
        printf("  FAIL %s.%s: table=%zu live=%zu\n", name, field, want, got);
    }
}

#ifdef HYBRID_COMPOSITE
/* --- composite families --------------------------------------------------- */

/* Where a PQ private key embeds its own public key: the offset of the one
 * copy of pub[0..publen) inside prv[0..prvlen) (FrodoKEM: s || pk || ...).
 * 0 when there is no copy, or more than one, so the table's pq_pub_at must
 * then be 0 too. */
static size_t pub_offset_in_priv(const unsigned char *prv, size_t prvlen,
                                 const unsigned char *pub, size_t publen)
{
    size_t i, at = 0, n = 0;

    for (i = 0; publen != 0 && i + publen <= prvlen; i++)
        if (memcmp(prv + i, pub, publen) == 0) {
            at = i;
            n++;
        }
    return n == 1 ? at : 0;
}

/* PQ public, private (the row's pq_priv_param) and, for a KEM, ciphertext
 * length of a fresh component key: what the provider splits blobs at. With
 * pub_at, also where the public key sits inside the private key (0: it does
 * not, exactly once). */
static int disc_composite_pq(OSSL_LIB_CTX *lc, const char *alg,
                             const char *priv_param, int is_kem,
                             size_t *pub, size_t *prv, size_t *ct,
                             size_t *pub_at)
{
    EVP_PKEY *k = ckeygen(lc, alg, NULL, 0);
    EVP_PKEY_CTX *c = NULL;
    unsigned char *pb = NULL, *pv = NULL;
    size_t ss = 0;
    int ret = 0;

    *pub = *prv = *ct = 0;
    if (k == NULL
            || EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                               NULL, 0, pub) <= 0
            || EVP_PKEY_get_octet_string_param(k, priv_param, NULL, 0, prv) <= 0)
        goto end;
    if (is_kem
            && ((c = EVP_PKEY_CTX_new_from_pkey(lc, k, NULL)) == NULL
                || EVP_PKEY_encapsulate_init(c, NULL) <= 0
                || EVP_PKEY_encapsulate(c, NULL, ct, NULL, &ss) <= 0))
        goto end;
    if (pub_at != NULL) {
        if ((pb = OPENSSL_malloc(*pub)) == NULL
                || (pv = OPENSSL_malloc(*prv)) == NULL
                || EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                                   pb, *pub, NULL) <= 0
                || EVP_PKEY_get_octet_string_param(k, priv_param, pv, *prv,
                                                   NULL) <= 0)
            goto end;
        *pub_at = pub_offset_in_priv(pv, *prv, pb, *pub);
    }
    ret = 1;
end:
    OPENSSL_free(pb);
    OPENSSL_clear_free(pv, *prv);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return ret;
}

/* Traditional ciphertext length: a real RSA-OAEP encryption of a 32-byte
 * secret, or the encoded ephemeral public key for ECDH / X25519 / X448. */
static int disc_composite_trad_ct(OSSL_LIB_CTX *lc, const COMPOSITE_INFO *r,
                                  size_t *ct)
{
    int is_rsa = strcmp(r->trad_alg, "RSA-OAEP") == 0;
    EVP_PKEY *k = ckeygen(lc, is_rsa ? "RSA" : r->trad_alg, r->trad_group,
                          (size_t)r->trad_rsa_bits);
    EVP_PKEY_CTX *c = NULL;
    unsigned char in[COMPOSITE_KEM_SS_BYTES] = { 0 }, *out = NULL;
    int ret = 0;

    *ct = 0;
    if (k == NULL)
        return 0;
    if (!is_rsa) {
        ret = EVP_PKEY_get_octet_string_param(k,
                  OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, ct) > 0;
        goto end;
    }
    if ((c = EVP_PKEY_CTX_new_from_pkey(lc, k, NULL)) == NULL
            || EVP_PKEY_encrypt_init(c) <= 0
            || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) <= 0
            || EVP_PKEY_encrypt(c, NULL, ct, in, sizeof(in)) <= 0
            || (out = OPENSSL_malloc(*ct)) == NULL
            || EVP_PKEY_encrypt(c, out, ct, in, sizeof(in)) <= 0)
        goto end;
    ret = 1;
end:
    OPENSSL_free(out);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return ret;
}

/* The list's C identifiers, for emitting designated initializers. */
#define COMPOSITE_CF_NAME(cf, ...) #cf,
static const char *const composite_sig_cf[] = {
    COMPOSITE_SIG_LIST(COMPOSITE_CF_NAME)
};
static const char *const composite_kem_cf[] = {
    COMPOSITE_KEM_LIST(COMPOSITE_CF_NAME)
};
#undef COMPOSITE_CF_NAME

/* One composite row: live lengths into out[] ({pq_pub, pq_priv[, pq_ct,
 * trad_ct]}); 0 when a component is unavailable in this build. */
static int disc_composite_sig(OSSL_LIB_CTX *lc, size_t i, size_t out[2])
{
    const COMPOSITE_INFO *r = &composite_sig_table[i];
    size_t ct;

    return disc_composite_pq(lc, r->pq_alg, r->pq_priv_param, 0,
                             &out[0], &out[1], &ct, NULL);
}

/* out[]: {pq_pub, pq_priv, pq_ct, trad_ct, pq_pub_at}; pq_pub_at only for a
 * row whose private key holds its public key (COMPOSITE_PQ_PUB_IN_PRIV). */
static int disc_composite_kem(OSSL_LIB_CTX *lc, size_t i, size_t out[5])
{
    const COMPOSITE_INFO *r = &composite_kem_table[i];

    out[4] = 0;
    return disc_composite_pq(lc, r->pq_alg, r->pq_priv_param, 1,
                             &out[0], &out[1], &out[2],
                             COMPOSITE_PQ_PUB_IN_PRIV(r) ? &out[4] : NULL)
        && disc_composite_trad_ct(lc, r, &out[3]);
}

static void verify_composite(OSSL_LIB_CTX *lc)
{
    size_t i, live[5];

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *r = &composite_sig_table[i];
        const COMPOSITE_SIZES *t = r->sizes;

        /* A missing row is all-zero: fail it whatever this build can resolve. */
        if (t->pq_pub == 0 || t->pq_priv == 0) {
            fails++;
            printf("  FAIL %s: no composite_sig_sizes[] row\n", r->name);
            continue;
        }
        if (!disc_composite_sig(lc, i, live)) {
            skipped++;
            ERR_clear_error();
            continue;
        }
        checked++;
        cmp(r->name, "pq_pub", t->pq_pub, live[0]);
        cmp(r->name, "pq_priv", t->pq_priv, live[1]);
    }
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        const COMPOSITE_INFO *r = &composite_kem_table[i];
        const COMPOSITE_SIZES *t = r->sizes;

        if (t->pq_pub == 0 || t->pq_priv == 0 || t->pq_ct == 0
                || t->trad_ct == 0
                || (COMPOSITE_PQ_PUB_IN_PRIV(r) != 0) != (t->pq_pub_at != 0)) {
            fails++;
            printf("  FAIL %s: no complete composite_kem_sizes[] row\n", r->name);
            continue;
        }
        if (!disc_composite_kem(lc, i, live)) {
            skipped++;
            ERR_clear_error();
            continue;
        }
        checked++;
        cmp(r->name, "pq_pub", t->pq_pub, live[0]);
        cmp(r->name, "pq_priv", t->pq_priv, live[1]);
        cmp(r->name, "pq_ct", t->pq_ct, live[2]);
        cmp(r->name, "trad_ct", t->trad_ct, live[3]);
        cmp(r->name, "pq_pub_at", t->pq_pub_at, live[4]);
    }
}

static void emit_composite(OSSL_LIB_CTX *lc)
{
    size_t i, live[5];

    printf("\n/* composite_sig_prov.h */\n");
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        if (!disc_composite_sig(lc, i, live)) {
            printf("    /* %s UNRESOLVED */\n", composite_sig_cf[i]);
            ERR_clear_error();
            continue;
        }
        printf("    [COMPOSITE_SIG_IDX_%s] = { %zu, %zu },\n",
               composite_sig_cf[i], live[0], live[1]);
    }
    printf("\n/* composite_kem_prov.h */\n");
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        if (!disc_composite_kem(lc, i, live)) {
            printf("    /* %s UNRESOLVED */\n", composite_kem_cf[i]);
            ERR_clear_error();
            continue;
        }
        printf("    [COMPOSITE_KEM_IDX_%s] = { %zu, %zu, %zu, %zu",
               composite_kem_cf[i], live[0], live[1], live[2], live[3]);
        if (COMPOSITE_PQ_PUB_IN_PRIV(&composite_kem_table[i]))
            printf(", %zu", live[4]);
        printf(" },\n");
    }
}
#endif /* HYBRID_COMPOSITE */

static void verify(OSSL_LIB_CTX *lc)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *r = &hybrid_kem_table[i];
        const HYBRID_SIZES *t = &hybrid_kem_sizes[i];
        size_t pub[HYBRID_MAX_COMP], prv[HYBRID_MAX_COMP],
               ss[HYBRID_MAX_COMP], ct[HYBRID_MAX_COMP];
        unsigned j;
        int ok = 1;

        /* Discover all n_comp components first; skip the whole row if any is
         * unavailable (e.g. oqsprovider absent for the HQC share). */
        for (j = 0; j < r->n_comp; j++)
            if (!disc_kem(lc, r->component[j].name, r->component[j].group,
                          r->component[j].is_kem,
                          &pub[j], &prv[j], &ss[j], &ct[j])) {
                ok = 0;
                break;
            }
        if (!ok) {
            skipped++;
            ERR_clear_error();
            continue;
        }
        checked++;
        for (j = 0; j < r->n_comp; j++) {
            char f[16];

            snprintf(f, sizeof(f), "comp%u.pub", j);
            cmp(r->hybrid_name, f, t->comp[j].pub, pub[j]);
            snprintf(f, sizeof(f), "comp%u.prv", j);
            cmp(r->hybrid_name, f, t->comp[j].prv, prv[j]);
            snprintf(f, sizeof(f), "comp%u.ss", j);
            cmp(r->hybrid_name, f, t->comp[j].ss, ss[j]);
            snprintf(f, sizeof(f), "comp%u.ct", j);
            cmp(r->hybrid_name, f, t->comp[j].ct, ct[j]);
        }
    }

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];
        const HYBRID_SIZES *t = &hybrid_sig_sizes[i];
        size_t a1p, a1v, a1g, a2p, a2v, a2g;

        if (!disc_sig(lc, r->alg1_name, r->alg1_group, &a1p, &a1v, &a1g)
                || !disc_sig(lc, r->alg2_name, r->alg2_group, &a2p, &a2v, &a2g)) {
            skipped++;
            ERR_clear_error();
            continue;
        }
        checked++;
        cmp(r->hybrid_name, "comp0.pub", t->comp[0].pub, a1p);
        cmp(r->hybrid_name, "comp0.prv", t->comp[0].prv, a1v);
        cmp(r->hybrid_name, "comp1.pub", t->comp[1].pub, a2p);
        cmp(r->hybrid_name, "comp1.prv", t->comp[1].prv, a2v);
        cmp(r->hybrid_name, "comp0.sig", t->comp[0].sig, a1g);
        cmp(r->hybrid_name, "comp1.sig", t->comp[1].sig, a2g);
    }
}

static void emit(OSSL_LIB_CTX *lc)
{
    size_t i;

    printf("static const HYBRID_SIZES hybrid_kem_sizes[HYBRID_KEM_ALG_COUNT] = {\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *r = &hybrid_kem_table[i];
        size_t pub[HYBRID_MAX_COMP], prv[HYBRID_MAX_COMP],
               ss[HYBRID_MAX_COMP], ct[HYBRID_MAX_COMP];
        unsigned j;
        int ok = 1;

        for (j = 0; j < r->n_comp; j++)
            if (!disc_kem(lc, r->component[j].name, r->component[j].group,
                          r->component[j].is_kem,
                          &pub[j], &prv[j], &ss[j], &ct[j])) {
                ok = 0;
                break;
            }
        if (!ok) {
            printf("    { 0 },  /* %-22s UNRESOLVED */\n", r->hybrid_name);
            continue;
        }
        printf("    { {");
        for (j = 0; j < r->n_comp; j++)
            printf(" {%zu,%zu,%zu,%zu,0}%s", pub[j], prv[j], ss[j], ct[j],
                   j + 1 < r->n_comp ? "," : "");
        printf(" } },  /* %s */\n", r->hybrid_name);
    }
    printf("};\n\nstatic const HYBRID_SIZES hybrid_sig_sizes[HYBRID_SIG_ALG_COUNT] = {\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];
        size_t a1p, a1v, a1g, a2p, a2v, a2g;

        if (!disc_sig(lc, r->alg1_name, r->alg1_group, &a1p, &a1v, &a1g)
                || !disc_sig(lc, r->alg2_name, r->alg2_group, &a2p, &a2v, &a2g)) {
            printf("    { 0 },  /* %-22s UNRESOLVED */\n", r->hybrid_name);
            continue;
        }
        printf("    { { {%zu,%zu,0,0,%zu}, {%zu,%zu,0,0,%zu} } },  /* %s */\n",
               a1p, a1v, a1g, a2p, a2v, a2g, r->hybrid_name);
    }
    printf("};\n");
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *lc = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");

    if (lc == NULL)
        return 1;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(lc, mods);
    hybrid_test_load_platform(lc);
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(lc, HYBRID_TEST_ALL);
    ERR_clear_error();

    if (argc > 1 && strcmp(argv[1], "emit") == 0) {
        emit(lc);
#ifdef HYBRID_COMPOSITE
        emit_composite(lc);
#endif
        hybrid_test_libctx_free(lc);
        return 0;
    }

    printf("component-size table verification\n");
    printf("=================================\n");
    verify(lc);
#ifdef HYBRID_COMPOSITE
    verify_composite(lc);
#endif
    printf("checked %d hybrids, skipped %d (components unavailable), %d mismatches\n",
           checked, skipped, fails);
    hybrid_test_libctx_free(lc);
    return hybrid_test_exit(checked, fails, skipped);
}
