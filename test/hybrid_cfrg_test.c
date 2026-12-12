/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * CFRG hybrid KEM framework instances (draft-irtf-cfrg-hybrid-kems-12, CG
 * framework §5.5) against a reference built here from the draft's pseudocode
 * and standalone components from the role providers (prov_util.h): the PQ half
 * from the first standardized-PQ provider that offers it, the group from the
 * first classical one. The reference needs the ML-KEM seed import and the
 * derandomized (IKME) encapsulation of that provider. For every seeded row
 * of hybrid_kem_cfrg[] whose group takes raw keys (X25519, X448):
 *   F1. DeriveKeyPair: the key generated from a seed has the encapsulation key
 *       ek_PQ || ek_T of expandDecapsKeyG(seed) (§5.1.1): SHAKE-256 split into
 *       the ML-KEM seed d || z and the group's RandomScalar input, which is the
 *       private key itself for X25519 and X448;
 *   F2. Encaps with an eseed (the ML-KEM randomness, then the group's ephemeral
 *       scalar) gives ct_PQ || ct_T and the C2PRI combiner's
 *       SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label), with the row's label;
 *   F3. Decaps of that ciphertext under the seeded key gives the same secret.
 * Across rows: no instance's label is a suffix of another's, nor of a label
 * the concrete draft registers, and the reverse (§7: the label set MUST be
 * suffix-free; §6.5.1); suffix-free implies distinct. A label this provider
 * chose carries the "hybrid-provider/" prefix, so it cannot collide with a
 * registered one (the registry, §7, has no private range).
 *
 * X-Wing (MLKEM768-X25519) is one of the rows, and xwing_kat_test checks it
 * against the draft's vectors; that ties this reference to the specification
 * for the instances no draft gives vectors for. The P-256/P-384 instances
 * (MLKEM768-P256, MLKEM1024-P384) are the concrete draft's own, checked
 * against its vectors by cfrg_kat_test, so F1-F3 leave them out (their
 * RandomScalar is rejection sampling, which that test covers too). The seed
 * form needs OpenSSL 3.5+ (OPENSSL_SEED_API_AVAILABLE); the test SKIPs below.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "avail_util.h"  /* hybrid_test_is_classical */

#define HYB HYBRID_TEST_PROPQ
#define LABEL_PREFIX "hybrid-provider/"

/* The labels draft-irtf-cfrg-concrete-hybrid-kems-04 §6 registers (frozen
 * values: a label of ours must not be one of them unless it is that instance). */
static const char *const registered[] = {
    "MLKEM768-P256", "\\.//^\\", "MLKEM1024-P384"
};

static int tests, passed, failed, skipped;

/* SHAKE-256(in) to outlen bytes. */
static int shake256(OSSL_LIB_CTX *ctx, const unsigned char *in, size_t inlen,
                    unsigned char *out, size_t outlen)
{
    EVP_MD *md = EVP_MD_fetch(ctx, "SHAKE256", NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = md != NULL && c != NULL
        && EVP_DigestInit_ex(c, md, NULL) > 0
        && EVP_DigestUpdate(c, in, inlen) > 0
        && EVP_DigestFinalXOF(c, out, outlen) > 0;

    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return ok;
}

/* The octet-string param `name` of key into a new buffer of exactly len bytes. */
static unsigned char *octets(const EVP_PKEY *key, const char *name, size_t len)
{
    unsigned char *buf = OPENSSL_malloc(len);
    size_t got = 0;

    if (buf != NULL
            && (EVP_PKEY_get_octet_string_param(key, name, buf, len, &got) <= 0
                || got != len)) {
        OPENSSL_free(buf);
        buf = NULL;
    }
    return buf;
}

/* A hybrid key generated from seed (the seed keygen param), or NULL. */
static EVP_PKEY *keygen_from_seed(OSSL_LIB_CTX *ctx, const char *alg,
                                  const unsigned char *seed)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, HYB);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)seed, HYBRID_CFRG_SEED_LEN);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_CTX_set_params(c, p) <= 0
            || EVP_PKEY_generate(c, &k) <= 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

/* Encapsulate to key (propq prop), with ikme when given; ct and ss of exactly
 * ctlen and sslen bytes. */
static int encaps(OSSL_LIB_CTX *ctx, EVP_PKEY *key, const char *prop,
                  const unsigned char *ikme, size_t ikmelen,
                  unsigned char *ct, size_t ctlen,
                  unsigned char *ss, size_t sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, key, prop);
    OSSL_PARAM p[2];
    size_t cl = ctlen, sl = sslen;
    int ok;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                             (void *)ikme, ikmelen);
    p[1] = OSSL_PARAM_construct_end();
    ok = c != NULL && EVP_PKEY_encapsulate_init(c, ikme != NULL ? p : NULL) > 0
        && EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl) > 0
        && cl == ctlen && sl == sslen;
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* ss_T: Diffie-Hellman of the ephemeral key with the recipient's group key. */
static int group_dh(OSSL_LIB_CTX *ctx, EVP_PKEY *eph, EVP_PKEY *peer,
                    const char *tprop, unsigned char *ss, size_t sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, eph, tprop);
    size_t got = sslen;
    int ok = c != NULL && EVP_PKEY_derive_init(c) > 0
        && EVP_PKEY_derive_set_peer(c, peer) > 0
        && EVP_PKEY_derive(c, ss, &got) > 0 && got == sslen;

    EVP_PKEY_CTX_free(c);
    return ok;
}

/* The C2PRI combiner (§5.1.3), written out from the draft. */
static int c2pri(OSSL_LIB_CTX *ctx, const HYBRID_CFRG *cf,
                 const unsigned char *ss_pq, size_t ss_pq_len,
                 const unsigned char *ss_t, size_t ss_t_len,
                 const unsigned char *ct_t, size_t ct_t_len,
                 const unsigned char *ek_t, size_t ek_t_len,
                 unsigned char out[HYBRID_CFRG_SS_LEN])
{
    EVP_MD *md = EVP_MD_fetch(ctx, "SHA3-256", NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int len = 0;
    int ok = md != NULL && c != NULL
        && EVP_DigestInit_ex(c, md, NULL) > 0
        && EVP_DigestUpdate(c, ss_pq, ss_pq_len) > 0
        && EVP_DigestUpdate(c, ss_t, ss_t_len) > 0
        && EVP_DigestUpdate(c, ct_t, ct_t_len) > 0
        && EVP_DigestUpdate(c, ek_t, ek_t_len) > 0
        && EVP_DigestUpdate(c, cf->label, cf->label_len) > 0
        && EVP_DigestFinal_ex(c, out, &len) > 0 && len == HYBRID_CFRG_SS_LEN;

    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return ok;
}

/* F1-F3 for KEM row i, the reference's PQ half from the provider `pqprop`
 * selects, its group from `tprop`'s. Returns NULL on success, else what
 * failed. */
static const char *check_row(OSSL_LIB_CTX *ctx, unsigned i, const char *pqprop,
                             const char *tprop)
{
    const HYBRID_KEM_INFO *row = &hybrid_kem_table[i];
    const HYBRID_CFRG *cf = &hybrid_kem_cfrg[i];
    const HYBRID_SIZES *sz = &hybrid_kem_sizes[i];
    const char *pqname = row->component[HYBRID_COMP_ALG2].name;
    const char *tname = row->component[HYBRID_COMP_ALG1].name;
    size_t pq_pub = sz->comp[HYBRID_COMP_ALG2].pub, t_pub = sz->comp[HYBRID_COMP_ALG1].pub;
    size_t pq_ct = sz->comp[HYBRID_COMP_ALG2].ct, t_ct = sz->comp[HYBRID_COMP_ALG1].ct;
    size_t pq_ss = sz->comp[HYBRID_COMP_ALG2].ss, t_ss = sz->comp[HYBRID_COMP_ALG1].ss;
    size_t eseedlen = HYBRID_CFRG_ESEED_LEN(cf->t_nseed), j;
    unsigned char seed[HYBRID_CFRG_SEED_LEN], eseed[HYBRID_CFRG_MAX_ESEED_LEN];
    unsigned char x[HYBRID_MLKEM_SEED_LEN + HYBRID_CFRG_MAX_NSEED];
    unsigned char ss[HYBRID_CFRG_SS_LEN], ss_ref[HYBRID_CFRG_SS_LEN];
    unsigned char ss_dec[HYBRID_CFRG_SS_LEN];
    unsigned char *ek = NULL, *ek_pq = NULL, *ek_t = NULL, *ct = NULL;
    unsigned char *ct_ref = NULL, *ss_pq = NULL, *ss_t = NULL;
    EVP_PKEY *hk = NULL, *pq = NULL, *t = NULL, *eph = NULL;
    EVP_PKEY_CTX *pc = NULL, *dc = NULL;
    OSSL_PARAM p[2];
    size_t len = 0, tlen;
    const char *bad = NULL;

    if (cf->t_nseed > HYBRID_CFRG_MAX_NSEED)
        return "setup: group Nseed above HYBRID_CFRG_MAX_NSEED";
    for (j = 0; j < sizeof(seed); j++)
        seed[j] = (unsigned char)(i + j);
    for (j = 0; j < eseedlen; j++)
        eseed[j] = (unsigned char)(0x80 + i + j);

    /* The reference key pair: expandDecapsKeyG(seed). */
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, x,
                                             HYBRID_MLKEM_SEED_LEN);
    p[1] = OSSL_PARAM_construct_end();
    if (!shake256(ctx, seed, sizeof(seed), x, HYBRID_MLKEM_SEED_LEN + cf->t_nseed)
            || (pc = EVP_PKEY_CTX_new_from_name(ctx, pqname, pqprop)) == NULL
            || EVP_PKEY_fromdata_init(pc) <= 0
            || EVP_PKEY_fromdata(pc, &pq, EVP_PKEY_KEYPAIR, p) <= 0
            || (t = EVP_PKEY_new_raw_private_key_ex(ctx, tname, tprop,
                                                    x + HYBRID_MLKEM_SEED_LEN,
                                                    cf->t_nseed)) == NULL
            || (ek_pq = octets(pq, OSSL_PKEY_PARAM_PUB_KEY, pq_pub)) == NULL
            || (ek_t = octets(t, OSSL_PKEY_PARAM_PUB_KEY, t_pub)) == NULL
            || (ek = OPENSSL_malloc(pq_pub + t_pub)) == NULL) {
        bad = "setup: the reference key pair";
        goto end;
    }
    memcpy(ek, ek_pq, pq_pub);
    memcpy(ek + pq_pub, ek_t, t_pub);

    /* F1 */
    hk = keygen_from_seed(ctx, row->hybrid_name, seed);
    if (hk == NULL) {
        bad = "F1: no key from the seed";
        goto end;
    }
    OPENSSL_free(ek_pq);
    if ((ek_pq = octets(hk, OSSL_PKEY_PARAM_PUB_KEY, pq_pub + t_pub)) == NULL
            || memcmp(ek_pq, ek, pq_pub + t_pub) != 0) {
        bad = "F1: the encapsulation key is not ek_PQ || ek_T";
        goto end;
    }

    /* F2: the hybrid's derandomized encapsulation ... */
    if ((ct = OPENSSL_malloc(pq_ct + t_ct)) == NULL
            || (ct_ref = OPENSSL_malloc(pq_ct + t_ct)) == NULL
            || (ss_pq = OPENSSL_malloc(pq_ss)) == NULL
            || (ss_t = OPENSSL_malloc(t_ss)) == NULL) {
        bad = "setup: buffers";
        goto end;
    }
    if (!encaps(ctx, hk, HYB, eseed, eseedlen, ct, pq_ct + t_ct, ss, sizeof(ss))) {
        bad = "F2: no derandomized encapsulation";
        goto end;
    }
    /* ... and prepareEncapsG + C2PRICombiner with the same randomness. */
    tlen = t_ct;
    if (!encaps(ctx, pq, pqprop, eseed, HYBRID_MLKEM_ENC_RAND_LEN, ct_ref, pq_ct,
                ss_pq, pq_ss)
            || (eph = EVP_PKEY_new_raw_private_key_ex(ctx, tname, tprop,
                          eseed + HYBRID_MLKEM_ENC_RAND_LEN,
                          cf->t_nseed)) == NULL
            || EVP_PKEY_get_raw_public_key(eph, ct_ref + pq_ct, &tlen) <= 0
            || tlen != t_ct
            || !group_dh(ctx, eph, t, tprop, ss_t, t_ss)
            || !c2pri(ctx, cf, ss_pq, pq_ss, ss_t, t_ss, ct_ref + pq_ct, t_ct,
                      ek_t, t_pub, ss_ref)) {
        bad = "setup: the reference encapsulation";
        goto end;
    }
    if (memcmp(ct, ct_ref, pq_ct + t_ct) != 0) {
        bad = "F2: the ciphertext is not ct_PQ || ct_T";
        goto end;
    }
    if (memcmp(ss, ss_ref, sizeof(ss)) != 0) {
        bad = "F2: the shared secret is not the C2PRI combiner's";
        goto end;
    }

    /* F3 */
    len = sizeof(ss_dec);
    if ((dc = EVP_PKEY_CTX_new_from_pkey(ctx, hk, HYB)) == NULL
            || EVP_PKEY_decapsulate_init(dc, NULL) <= 0
            || EVP_PKEY_decapsulate(dc, ss_dec, &len, ct, pq_ct + t_ct) <= 0
            || len != sizeof(ss_dec) || memcmp(ss_dec, ss_ref, len) != 0)
        bad = "F3: decapsulation does not give the secret";
end:
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(ss_ref, sizeof(ss_ref));
    OPENSSL_cleanse(ss_dec, sizeof(ss_dec));
    OPENSSL_clear_free(ss_pq, pq_ss);
    OPENSSL_clear_free(ss_t, t_ss);
    OPENSSL_free(ct);
    OPENSSL_free(ct_ref);
    OPENSSL_free(ek);
    OPENSSL_free(ek_pq);
    OPENSSL_free(ek_t);
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_CTX_free(pc);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(t);
    EVP_PKEY_free(pq);
    EVP_PKEY_free(hk);
    return bad;
}

/* 1 iff label (len bytes) equals the C string s. */
static int label_is(const HYBRID_CFRG *cf, const char *s)
{
    return cf->label_len == strlen(s) && memcmp(cf->label, s, cf->label_len) == 0;
}

/* 1 iff a (alen bytes) is a suffix of b (blen bytes); equal counts. */
static int is_suffix(const char *a, size_t alen, const char *b, size_t blen)
{
    return alen <= blen && memcmp(b + (blen - alen), a, alen) == 0;
}

/* 1 iff either label is a suffix of the other (so also if they are equal). */
static int suffix_related(const char *a, size_t alen, const char *b, size_t blen)
{
    return is_suffix(a, alen, b, blen) || is_suffix(b, blen, a, alen);
}

/* Labels: suffix-free across instances and against the registered ones (an
 * instance may carry a registered label only as that instance); ours
 * prefixed. NULL on success. */
static const char *check_labels(void)
{
    unsigned i, k;
    size_t r, pl = strlen(LABEL_PREFIX);

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_CFRG *cf = &hybrid_kem_cfrg[i];
        int reg = 0;

        if (!HYBRID_KEM_ROW_SEEDED(i))
            continue;
        if (cf->label == NULL || cf->label_len == 0)
            return "an instance has no label";
        for (r = 0; r < sizeof(registered) / sizeof(registered[0]); r++) {
            if (label_is(cf, registered[r]))
                reg = 1;
            else if (suffix_related(cf->label, cf->label_len, registered[r],
                                    strlen(registered[r])))
                return "a label and a registered one: one is a suffix of the other";
        }
        if (!reg && (cf->label_len <= pl || memcmp(cf->label, LABEL_PREFIX, pl) != 0))
            return "a label of ours lacks the \"" LABEL_PREFIX "\" prefix";
        for (k = i + 1; k < HYBRID_KEM_ALG_COUNT; k++)
            if (HYBRID_KEM_ROW_SEEDED(k)
                    && suffix_related(cf->label, cf->label_len,
                                      hybrid_kem_cfrg[k].label,
                                      hybrid_kem_cfrg[k].label_len))
                return "two instances' labels: one is a suffix of the other";
    }
    return NULL;
}

/* The first component of `row` no role provider offers (the PQ half from a
 * standardized-PQ provider, the group from a classical one), or NULL with both
 * propqueries filled in. */
static const char *missing_component(OSSL_LIB_CTX *ctx,
                                     const HYBRID_KEM_INFO *row,
                                     char *pqprop, char *tprop)
{
    const char *pq = row->component[HYBRID_COMP_ALG2].name;
    const char *t = row->component[HYBRID_COMP_ALG1].name;

    if (hybrid_test_roles_find(ctx, HYBRID_TEST_STD, pq, pqprop) == NULL)
        return pq;
    if (hybrid_test_roles_find(ctx, HYBRID_TEST_TRAD, t, tprop) == NULL)
        return t;
    return NULL;
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *bad;
    unsigned i;

    printf("CFRG hybrid KEM framework instances vs a reference from "
           "draft-irtf-cfrg-hybrid-kems-12\n");
    printf("===================================================================="
           "==========\n");
    if (!OPENSSL_SEED_API_AVAILABLE) {
        printf("SKIP (the seed form needs OpenSSL 3.5+)\n");
        OSSL_LIB_CTX_free(ctx);
        return HYBRID_TEST_SKIP;
    }
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* The reference's component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD);

    tests++;
    printf("  labels (suffix-free, ours prefixed) ... ");
    if ((bad = check_labels()) == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        failed++;
    }
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *row = &hybrid_kem_table[i];
        char pqprop[HYBRID_TEST_PROPQ_MAX], tprop[HYBRID_TEST_PROPQ_MAX];

        if (!HYBRID_KEM_ROW_SEEDED(i))
            continue;
        printf("  %-24s F1-F3 ... ", row->hybrid_name);
        if (row->component[HYBRID_COMP_ALG1].group != NULL) {
            /* not counted: a group with no raw keys, see the file header */
            printf("not here: an EC group, vectors in cfrg_kat_test\n");
            continue;
        }
        if ((bad = missing_component(ctx, row, pqprop, tprop)) != NULL) {
            /* Only a version-dependent component is a reason to skip; the
             * classical provider must serve the group (avail_util.h). */
            if (hybrid_test_is_classical(bad)) {
                tests++;
                printf("FAIL (no classical provider offers %s)\n", bad);
                failed++;
            } else {
                printf("SKIP (no standardized-PQ provider offers %s)\n", bad);
                skipped++;
            }
            continue;
        }
        tests++;
        if ((bad = check_row(ctx, i, pqprop, tprop)) == NULL) {
            printf("PASS\n");
            passed++;
        } else {
            printf("FAIL (%s)\n", bad);
            ERR_print_errors_fp(stdout);
            failed++;
        }
        ERR_clear_error();
    }

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
