/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) ML-KEM combiner test — drives composite_kem.c directly with
 * EVP-generated component keys, independent of the provider plumbing (the KEM
 * analogue of composite_sig_test.c). Three checks:
 *
 *   1. Combiner KAT: every worked example the draft includes (its appendix
 *      "Combiner Function Examples": X25519, P-256 and P-384), vendored as the
 *      "combiner" rows of test/composite_kem_kat.txt, and the combiner inputs
 *      of each composite FrodoKEM vector (test/composite_frodokem_kat.txt; the
 *      same combiner over frodoSS) — each KAT file an argument — fixed inputs
 *      -> fixed ss, and the draft's label equals our table's for that combo. This
 *      proves byte-exactness of the SHA3-256 combiner against the draft with no
 *      provider and no ML-KEM (SHA3-256 alone suffices), so it runs anywhere.
 *
 *   2. Encaps/decaps self-consistency: for every table combo whose components are
 *      available, generate the PQ + a classical keypair via EVP, encapsulate and
 *      decapsulate, and assert the 32-byte shared secrets match. The PQ half comes
 *      from the default provider for the standardized tier (ML-KEM, 3.5+) and from
 *      oqsprovider for the experimental tier (Frodo/BIKE/HQC) — mirroring
 *      composite_sig_test's tier split; each combo self-skips when its PQ provider
 *      is absent (oqsprovider optional, loaded best-effort in main()).
 *
 *   3. Component lengths: for each combo of check 2, every length a component
 *      returns (public key, ciphertext, shared secret) is made one byte too
 *      short, then one too long, one at a time. Encapsulation or decapsulation
 *      must fail with an error that names the component.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include "composite_kem_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed, skipped;

/* --- wrong component lengths (check 3) ------------------------------------ */

/* composite_kem.c is included below with these EVP calls replaced, so that one
 * returned length at a time can be changed. */
static int len_delta;           /* added to the chosen length; 0: change none */
static int len_target;          /* which length to change, counted from 0 */
static int len_seen;            /* lengths returned so far */
static char len_comp[64];       /* component whose length was changed */

static void returned_len(EVP_PKEY *comp, size_t *len)
{
    if (len_seen++ != len_target || len_delta == 0)
        return;
    *len += (size_t)len_delta;
    snprintf(len_comp, sizeof(len_comp), "component %s ",
             EVP_PKEY_get0_type_name(comp));
}

static int test_get_octets(EVP_PKEY *k, const char *name, unsigned char *buf,
                           size_t max, size_t *len)
{
    int ok = EVP_PKEY_get_octet_string_param(k, name, buf, max, len);

    if (ok > 0 && buf != NULL)
        returned_len(k, len);
    return ok;
}

static int test_derive(EVP_PKEY_CTX *c, unsigned char *ss, size_t *sslen)
{
    int ok = EVP_PKEY_derive(c, ss, sslen);

    if (ok > 0 && ss != NULL)
        returned_len(EVP_PKEY_CTX_get0_pkey(c), sslen);
    return ok;
}

static int test_encapsulate(EVP_PKEY_CTX *c, unsigned char *ct, size_t *ctlen,
                            unsigned char *ss, size_t *sslen)
{
    int ok = EVP_PKEY_encapsulate(c, ct, ctlen, ss, sslen);

    if (ok > 0 && ct != NULL) {
        returned_len(EVP_PKEY_CTX_get0_pkey(c), ctlen);
        returned_len(EVP_PKEY_CTX_get0_pkey(c), sslen);
    }
    return ok;
}

static int test_decapsulate(EVP_PKEY_CTX *c, unsigned char *ss, size_t *sslen,
                            const unsigned char *ct, size_t ctlen)
{
    int ok = EVP_PKEY_decapsulate(c, ss, sslen, ct, ctlen);

    if (ok > 0 && ss != NULL)
        returned_len(EVP_PKEY_CTX_get0_pkey(c), sslen);
    return ok;
}

static int test_encrypt(EVP_PKEY_CTX *c, unsigned char *ct, size_t *ctlen,
                        const unsigned char *in, size_t inlen)
{
    int ok = EVP_PKEY_encrypt(c, ct, ctlen, in, inlen);

    if (ok > 0 && ct != NULL)
        returned_len(EVP_PKEY_CTX_get0_pkey(c), ctlen);
    return ok;
}

#define EVP_PKEY_get_octet_string_param test_get_octets
#define EVP_PKEY_derive test_derive
#define EVP_PKEY_encapsulate test_encapsulate
#define EVP_PKEY_decapsulate test_decapsulate
#define EVP_PKEY_encrypt test_encrypt
#include "../composite_kem.c"
#undef EVP_PKEY_get_octet_string_param
#undef EVP_PKEY_derive
#undef EVP_PKEY_encapsulate
#undef EVP_PKEY_decapsulate
#undef EVP_PKEY_encrypt

/* Lengths that components return per operation. Encapsulation: PQ ciphertext and
 * secret; with RSA also its ciphertext; with a key-exchange half also the
 * ephemeral key, its secret and the recipient's key. Decapsulation: PQ secret;
 * with a key-exchange half also its secret and the own public key. (The RSA
 * secret has its own check, oaep_wrong_len_refused.) */
enum { ENCAPS_LENS_RSA = 3, ENCAPS_LENS_KEX = 5,
       DECAPS_LENS_RSA = 1, DECAPS_LENS_KEX = 3 };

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

/*
 * Column offsets of a "combiner" row of composite_kem_kat.txt: the row tag, the
 * combo name, then the COMBINER fields of regen_composite_kem_kat.py in order.
 * The file's "#! combiner:" header names them (without the tag), and
 * combiner_kats() refuses a file whose header differs.
 */
enum {
    CMB_TAG, CMB_NAME, CMB_MLKEM_SS, CMB_TRAD_SS, CMB_TRAD_CT, CMB_TRAD_PK,
    CMB_LABEL, CMB_SS, CMB_COLS
};
static const char *const cmb_col_name[CMB_COLS] = {
    "combiner", "name", "mlkemSS", "tradSS", "tradCT", "tradPK", "Label", "ss"
};
/* The first secret's column as a file for another PQ KEM names it. */
#define CMB_PQ_SS_ALT "pqSS"
#define CMB_HEADER "#! combiner:"

static const COMPOSITE_INFO *find_info(const char *name)
{
    size_t i;

    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (strcmp(composite_kem_table[i].name, name) == 0)
            return &composite_kem_table[i];
    return NULL;
}

/* One worked combiner example: tok[] holds the row's CMB_COLS hex fields. */
static void combiner_kat(OSSL_LIB_CTX *ctx, char *const tok[CMB_COLS])
{
    const COMPOSITE_INFO *info = find_info(tok[CMB_NAME]);
    unsigned char *v[CMB_COLS] = { NULL };
    size_t len[CMB_COLS] = { 0 }, c;
    unsigned char got[COMPOSITE_KEM_SS_BYTES];

    tests++;
    printf("  %-22s draft combiner example ... ", tok[CMB_NAME]);
    fflush(stdout);

    for (c = CMB_MLKEM_SS; c < CMB_COLS; c++)
        if ((v[c] = hexdec(tok[c], &len[c])) == NULL)
            break;
    if (c != CMB_COLS) {
        printf("FAIL (hex)\n"); failed++; goto done;
    }
    /* The draft's label for this combo is the one our table carries. */
    if (info == NULL || strlen(info->label) != len[CMB_LABEL]
            || memcmp(info->label, v[CMB_LABEL], len[CMB_LABEL]) != 0) {
        printf("FAIL (draft label != our table's label)\n"); failed++;
        goto done;
    }
    if (composite_kem_combine(ctx, v[CMB_MLKEM_SS], len[CMB_MLKEM_SS],
                              v[CMB_TRAD_SS], len[CMB_TRAD_SS],
                              v[CMB_TRAD_CT], len[CMB_TRAD_CT],
                              v[CMB_TRAD_PK], len[CMB_TRAD_PK],
                              v[CMB_LABEL], len[CMB_LABEL], got)
            && len[CMB_SS] == sizeof(got)
            && memcmp(got, v[CMB_SS], sizeof(got)) == 0) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL (combiner output != draft ss)\n"); failed++;
    }
done:
    for (c = CMB_MLKEM_SS; c < CMB_COLS; c++)
        OPENSSL_free(v[c]);
}

/*
 * Check 1 — every worked combiner example of the draft, vendored as the
 * "combiner" rows of composite_kem_kat.txt. A malformed file, or one without
 * a single example, is a failure: the check must not pass vacuously.
 */
static void combiner_kats(OSSL_LIB_CTX *ctx, const char *katfile)
{
    FILE *f = fopen(katfile, "r");
    char *line = NULL;
    size_t cap = 0;
    const char *bad = NULL;
    int have_header = 0, rows = 0;

    if (f == NULL) {
        bad = "cannot open";
        goto end;
    }
    while (getline(&line, &cap, f) > 0) {
        char *save, *t, *tok[CMB_COLS + 1] = { NULL };
        size_t nt = 0;

        if (strncmp(line, CMB_HEADER, strlen(CMB_HEADER)) == 0) {
            /* The header names the columns after the row tag. */
            nt = CMB_NAME;
            for (t = strtok_r(line + strlen(CMB_HEADER), " \t\r\n", &save);
                 t != NULL && nt < CMB_COLS;
                 t = strtok_r(NULL, " \t\r\n", &save))
                if (strcmp(t, cmb_col_name[nt++]) != 0
                        && !(nt - 1 == CMB_MLKEM_SS
                             && strcmp(t, CMB_PQ_SS_ALT) == 0))
                    break;
            if (nt != CMB_COLS || t != NULL) {
                bad = "combiner header differs from this test's layout";
                break;
            }
            have_header = 1;
            continue;
        }
        if (strncmp(line, cmb_col_name[CMB_TAG], strlen(cmb_col_name[CMB_TAG]))
                != 0)
            continue;
        for (t = strtok_r(line, " \t\r\n", &save);
             t != NULL && nt <= CMB_COLS;
             t = strtok_r(NULL, " \t\r\n", &save))
            tok[nt++] = t;
        if (strcmp(tok[CMB_TAG], cmb_col_name[CMB_TAG]) != 0)
            continue;
        if (!have_header || nt != CMB_COLS) {
            bad = "malformed combiner row, or header missing before it";
            break;
        }
        combiner_kat(ctx, tok);
        rows++;
    }
    if (bad == NULL && rows == 0)
        bad = "no combiner examples";
end:
    if (bad != NULL) {
        printf("  FAIL: %s: %s\n", katfile, bad);
        failed++;
        tests++;
    }
    free(line);
    if (f != NULL)
        fclose(f);
}

static int have_alg(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, propq);
    int ok = c != NULL && EVP_PKEY_keygen_init(c) > 0;

    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

/* The classical provider of the current pass (HYBRID_TEST_CLASSIC_PROVIDERS,
 * prov_util.h): "provider=<name>" and the name, set by main(). Mirrors the real
 * provider's config-driven alg1-propquery, which is not hard-wired to the
 * default provider either. */
static char tradprop[HYBRID_TEST_PROPQ_MAX];
static const char *trad_src = "";

static EVP_PKEY *gen_trad(OSSL_LIB_CTX *ctx, const COMPOSITE_INFO *info)
{
    const char *propq = tradprop;

    if (strcmp(info->trad_alg, "EC") == 0)
        return EVP_PKEY_Q_keygen(ctx, propq, "EC", info->trad_group);
    if (strcmp(info->trad_alg, "X25519") == 0
            || strcmp(info->trad_alg, "X448") == 0)
        return EVP_PKEY_Q_keygen(ctx, propq, info->trad_alg);
    return EVP_PKEY_Q_keygen(ctx, propq, "RSA", (size_t)info->trad_rsa_bits);
}

/* RSA-OAEP rows: a tradCT that OAEP-decrypts to a tradSS of the wrong length
 * (one byte short or long) must be refused, not hashed into the combiner.
 * ct is a genuine ciphertext; its tradCT is replaced. Returns 1 iff both are
 * refused. */
static int oaep_wrong_len_refused(OSSL_LIB_CTX *ctx, const COMPOSITE_INFO *info,
                                  EVP_PKEY *pq, EVP_PKEY *trad,
                                  const char *pqprop, const unsigned char *ct,
                                  size_t ctlen)
{
    static const size_t lens[] = { COMPOSITE_KEM_SS_BYTES - 1,
                                   COMPOSITE_KEM_SS_BYTES + 1 };
    const size_t pqlen = info->sizes->pq_ct;
    unsigned char pt[COMPOSITE_KEM_SS_BYTES + 1] = { 0 };
    unsigned char *bad = NULL, *ss = NULL;
    size_t i, tlen, sslen = 0;
    int ok = 0;

    if (ctlen <= pqlen || (bad = OPENSSL_malloc(ctlen)) == NULL)
        return 0;
    for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, trad, tradprop);
        int made;

        tlen = ctlen - pqlen;
        memcpy(bad, ct, pqlen);
        made = c != NULL && EVP_PKEY_encrypt_init(c) > 0
            && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) > 0
            && EVP_PKEY_CTX_set_rsa_oaep_md_name(c, COMPOSITE_KEM_RSA_OAEP_MD,
                                                 NULL) > 0
            && EVP_PKEY_CTX_set_rsa_mgf1_md_name(c, COMPOSITE_KEM_RSA_OAEP_MD,
                                                 NULL) > 0
            && EVP_PKEY_encrypt(c, bad + pqlen, &tlen, pt, lens[i]) > 0
            && tlen == ctlen - pqlen;
        EVP_PKEY_CTX_free(c);
        if (!made)
            goto end;
        if (composite_kem_decaps(info, pq, trad, ctx, pqprop, tradprop, bad,
                                 ctlen, &ss, &sslen, NULL)) {
            OPENSSL_clear_free(ss, sslen);
            goto end;
        }
        ERR_clear_error();
    }
    ok = 1;
end:
    OPENSSL_free(bad);
    return ok;
}

/* Whether an error in the queue contains the text. Empties the queue. */
static int queue_says(const char *text)
{
    const char *data;
    int flags, found = 0;

    while (ERR_get_error_all(NULL, NULL, NULL, &data, &flags) != 0)
        if ((flags & ERR_TXT_STRING) != 0 && strstr(data, text) != NULL)
            found = 1;
    return found;
}

/* Check 3 for one combo. ct is a genuine ciphertext for the keys. */
static void wrong_lengths(OSSL_LIB_CTX *ctx, const COMPOSITE_INFO *info,
                          EVP_PKEY *pq, EVP_PKEY *trad, const char *pqprop,
                          const unsigned char *ct, size_t ctlen)
{
    static const int deltas[] = { -1, 1 };
    const int rsa = strcmp(info->trad_alg, "RSA-OAEP") == 0;
    const int n_encaps = rsa ? ENCAPS_LENS_RSA : ENCAPS_LENS_KEX;
    const int n_decaps = rsa ? DECAPS_LENS_RSA : DECAPS_LENS_KEX;
    int decaps, t, bad = 0;
    size_t d;

    tests++;
    printf("  %-22s component lengths off by one refused ... ", info->name);
    for (decaps = 0; decaps <= 1; decaps++)
        for (d = 0; d < sizeof(deltas) / sizeof(deltas[0]); d++)
            for (t = 0; t <= (decaps ? n_decaps : n_encaps); t++) {
                const int last = t == (decaps ? n_decaps : n_encaps);
                unsigned char *c2 = NULL, *ss = NULL;
                size_t c2len = 0, sslen = 0;
                int ok;

                len_delta = deltas[d];
                len_target = t;
                len_seen = 0;
                len_comp[0] = '\0';
                ERR_clear_error();
                ok = decaps
                    ? composite_kem_decaps(info, pq, trad, ctx, pqprop, tradprop,
                                           ct, ctlen, &ss, &sslen, NULL)
                    : composite_kem_encaps(info, pq, trad, ctx, pqprop, tradprop,
                                           &c2, &c2len, &ss, &sslen, NULL);
                len_delta = 0;
                OPENSSL_free(c2);
                OPENSSL_clear_free(ss, sslen);
                /* Past the last length nothing is changed: it must work, and
                 * so show that the loop reached every length. */
                if (last ? ok && len_seen == t
                         : !ok && len_comp[0] != '\0' && queue_says(len_comp))
                    continue;
                printf("%s%s, length %d, %+d byte: %s", bad++ ? "; " : "FAIL (",
                       decaps ? "decaps" : "encaps", t, deltas[d],
                       last ? "expected no further length"
                            : ok ? "accepted" : "no error naming the component");
            }
    printf("%s\n", bad ? ")" : "PASS");
    if (bad)
        failed++;
    else
        passed++;
}

/* Check 2 — encaps/decaps self-consistency for one combo, its PQ half from
 * the provider `src` (pqprop selects it). Run for every source that serves the
 * PQ algorithm, standardized (ML-KEM) or experimental (Frodo/BIKE/HQC), so the
 * combiner is exercised over every combo with every PQ implementation. */
static void roundtrip(OSSL_LIB_CTX *ctx, const COMPOSITE_INFO *info,
                      const char *pqprop, const char *src)
{
    EVP_PKEY *pq = NULL, *trad = NULL;
    unsigned char *ct = NULL, *ss1 = NULL, *ss2 = NULL;
    size_t ctlen = 0, ss1len = 0, ss2len = 0;

    tests++;
    printf("  %-22s encaps/decaps, PQ from %s, classical from %s ... ",
           info->name, src, trad_src);
    fflush(stdout);

    if (!have_alg(ctx, info->pq_alg, pqprop)) {
        printf("SKIP (%s unavailable)\n", info->pq_alg);
        skipped++; tests--;
        return;
    }
    /* The PQ half is offered (probed above) and the classical provider must
     * serve the classical half: a keygen failure is a FAIL. */
    pq = EVP_PKEY_Q_keygen(ctx, pqprop, info->pq_alg);
    trad = gen_trad(ctx, info);
    if (pq == NULL || trad == NULL) {
        printf("FAIL (%s keygen)\n", pq == NULL ? info->pq_alg : info->trad_alg);
        failed++;
        goto done;
    }
    if (!composite_kem_encaps(info, pq, trad, ctx, pqprop,
                              tradprop, &ct, &ctlen, &ss1, &ss1len, NULL)) {
        printf("FAIL (encaps)\n"); failed++; goto done;
    }
    if (!composite_kem_decaps(info, pq, trad, ctx, pqprop,
                              tradprop, ct, ctlen, &ss2, &ss2len, NULL)) {
        printf("FAIL (decaps)\n"); failed++; goto done;
    }
    if (ss1len == COMPOSITE_KEM_SS_BYTES && ss1len == ss2len
            && memcmp(ss1, ss2, ss1len) == 0) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL (shared secrets differ)\n"); failed++;
        goto done;
    }
    wrong_lengths(ctx, info, pq, trad, pqprop, ct, ctlen);
    if (strcmp(info->trad_alg, "RSA-OAEP") == 0) {
        tests++;
        printf("  %-22s RSA-OAEP tradSS of %d +/- 1 bytes refused ... ",
               info->name, COMPOSITE_KEM_SS_BYTES);
        if (oaep_wrong_len_refused(ctx, info, pq, trad, pqprop, ct, ctlen)) {
            printf("PASS\n"); passed++;
        } else {
            printf("FAIL\n"); failed++;
        }
    }
done:
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss1, ss1len);
    OPENSSL_clear_free(ss2, ss2len);
    EVP_PKEY_free(pq);
    EVP_PKEY_free(trad);
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_LIST src, classic;
    size_t i, k, c;
    int a;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL) {
        fprintf(stderr, "failed to load default provider\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);
    ERR_clear_error();
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD,
                                  "composite_kem_test", NULL) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("composite KEM combiner tests\n");
    printf("============================\n");
    if (argc < 2)
        combiner_kats(ctx, "composite_kem_kat.txt");
    for (a = 1; a < argc; a++)
        combiner_kats(ctx, argv[a]);
    hybrid_test_roles_list(HYBRID_TEST_STD | HYBRID_TEST_EXP, &src);
    hybrid_test_roles_list(HYBRID_TEST_TRAD, &classic);
    for (c = 0; c < classic.n; c++) {
        trad_src = classic.name[c];
        hybrid_test_propq(tradprop, trad_src, 0);
        for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
            const COMPOSITE_INFO *info = &composite_kem_table[i];
            int any = 0;

            for (k = 0; k < src.n; k++) {
                char prop[HYBRID_TEST_PROPQ_MAX];

                if (!hybrid_test_offers(ctx, info->pq_alg,
                                        hybrid_test_propq(prop, src.name[k], 0)))
                    continue;
                roundtrip(ctx, info, prop, src.name[k]);
                any = 1;
            }
            if (!any) {
                printf("  %-22s SKIP (no provider serves %s)\n", info->name,
                       info->pq_alg);
                skipped++;
            }
        }
    }

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
