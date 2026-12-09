/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) combiner self-consistency test (issue #6, first slice).
 *
 * Exercises composite_sig_combiner_sign()/composite_sig_combiner_verify()
 * directly with EVP-generated component keys — no provider registration yet. For each combo in the master
 * table it generates the PQ + classical components (from the default provider,
 * or oqsprovider for the experimental tier), signs a message, verifies it (must
 * pass), then tampers a byte and verifies again (must fail). A signature made
 * under a context string verifies only under that same context string (it is
 * bound into M'), and an over-long one is refused. M' itself is checked
 * byte-for-byte against RFC 10073's two worked examples (with and without ctx).
 * Combos whose
 * components are unavailable (e.g. ML-DSA on 3.4, or mayo2 without oqsprovider)
 * self-skip.
 *
 * This proves the combiner plumbing + component delegation; it does NOT prove
 * wire-format interop (that needs Bouncy Castle / OpenSSL-native as a peer).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "composite_sig_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed, skipped;

static EVP_PKEY *keygen_pq(OSSL_LIB_CTX *ctx, const COMPOSITE_SIG_INFO *info,
                           const char *propq)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, info->pq_alg, propq);
    EVP_PKEY *k = NULL;

    if (c != NULL && EVP_PKEY_keygen_init(c) > 0)
        EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

/* The classical provider of the current pass (HYBRID_TEST_CLASSIC_PROVIDERS):
 * "provider=<name>" and the name, set by main(). */
static char tradprop[HYBRID_TEST_PROPQ_MAX];
static const char *trad_src = "";

static EVP_PKEY *keygen_trad(OSSL_LIB_CTX *ctx, const COMPOSITE_SIG_INFO *info)
{
    const char *p = tradprop;

    if (strcmp(info->trad_alg, "EC") == 0)
        return EVP_PKEY_Q_keygen(ctx, p, "EC", info->trad_group);
    if (strcmp(info->trad_alg, "ED25519") == 0
            || strcmp(info->trad_alg, "ED448") == 0)
        return EVP_PKEY_Q_keygen(ctx, p, info->trad_alg);
    /* RSA / RSA-PSS: a plain RSA key, PSS applied at signing time. */
    return EVP_PKEY_Q_keygen(ctx, p, "RSA", (size_t)COMPOSITE_SIG_RSA_TRAD_BITS);
}

/* One combo with its PQ half from the provider `src` (pqprop selects it): run
 * for every source that serves the PQ algorithm, standardized or not. */
static void check(OSSL_LIB_CTX *ctx, const COMPOSITE_SIG_INFO *info,
                  const char *pqprop, const char *src)
{
    const unsigned char msg[] = "composite LAMPS combiner self-consistency";
    /* The signing context, and near misses that must not verify: another
     * case, one byte short, one byte longer, one byte changed, a single byte,
     * empty, and none. */
    static const unsigned char ctxa[] = "Context-A";
    static const struct {
        const char *what;
        const unsigned char *v;
        size_t len;
    } wrong[] = {
        { "lowercased", (const unsigned char *)"context-a", sizeof(ctxa) - 1 },
        { "truncated", ctxa, sizeof(ctxa) - 2 },
        { "extended", ctxa, sizeof(ctxa) },              /* + its NUL byte */
        { "last byte changed", (const unsigned char *)"Context-B",
          sizeof(ctxa) - 1 },
        { "one byte", ctxa, 1 },
        { "empty", ctxa, 0 },
        { "none", NULL, 0 },
    };
    unsigned char longctx[COMPOSITE_SIG_CTX_MAX + 1] = { 0 };
    size_t w;
    EVP_PKEY *pq = NULL, *trad = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;

    tests++;
    printf("  %-22s %s PQ from %s, classical from %s ... ", info->name,
           info->tier == COMPOSITE_SIG_TIER_EXPERIMENTAL ? "(exp)" : "(std)", src,
           trad_src);
    fflush(stdout);

    /* main() runs this only for a PQ source that offers pq_alg, and the
     * classical provider must serve the classical half: a keygen failure is a
     * FAIL. */
    if ((pq = keygen_pq(ctx, info, pqprop)) == NULL
            || (trad = keygen_trad(ctx, info)) == NULL) {
        printf("FAIL (%s keygen)\n", pq == NULL ? info->pq_alg : info->trad_alg);
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    if (!composite_sig_combiner_sign(info, pq, trad, ctx, pqprop, tradprop, msg,
                                     sizeof(msg) - 1, NULL, 0, &sig, &siglen)) {
        printf("FAIL (sign)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    if (!composite_sig_combiner_verify(info, pq, trad, ctx, pqprop, tradprop,
                                       msg, sizeof(msg) - 1, NULL, 0, sig,
                                       siglen)) {
        printf("FAIL (verify good)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    /* Tamper the last byte (in the traditional component) — must reject. */
    sig[siglen - 1] ^= 0x01;
    if (composite_sig_combiner_verify(info, pq, trad, ctx, pqprop, tradprop,
                                      msg, sizeof(msg) - 1, NULL, 0, sig,
                                      siglen)) {
        printf("FAIL (tampered signature verified)\n");
        failed++;
        goto done;
    }
    ERR_clear_error();

    /* Context string: bound into M', so only the same one verifies. */
    OPENSSL_free(sig);
    sig = NULL;
    if (!composite_sig_combiner_sign(info, pq, trad, ctx, pqprop, tradprop, msg,
                                     sizeof(msg) - 1, ctxa, sizeof(ctxa) - 1,
                                     &sig, &siglen)) {
        printf("FAIL (sign under a context string)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    if (!composite_sig_combiner_verify(info, pq, trad, ctx, pqprop, tradprop,
                                       msg, sizeof(msg) - 1, ctxa,
                                       sizeof(ctxa) - 1, sig, siglen)) {
        printf("FAIL (verify under the signing context string)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    for (w = 0; w < sizeof(wrong) / sizeof(wrong[0]); w++) {
        if (composite_sig_combiner_verify(info, pq, trad, ctx, pqprop, tradprop,
                                          msg, sizeof(msg) - 1, wrong[w].v,
                                          wrong[w].len, sig, siglen)) {
            printf("FAIL (verified under a %s context string)\n",
                   wrong[w].what);
            failed++;
            goto done;
        }
        ERR_clear_error();
    }
    OPENSSL_free(sig);
    sig = NULL;
    if (composite_sig_combiner_sign(info, pq, trad, ctx, pqprop, tradprop, msg,
                                    sizeof(msg) - 1, longctx, sizeof(longctx),
                                    &sig, &siglen)) {
        printf("FAIL (over-long context string accepted)\n");
        failed++;
        goto done;
    }
    ERR_clear_error();
    printf("PASS (sig=%zu)\n", siglen);
    passed++;
done:
    OPENSSL_free(sig);
    EVP_PKEY_free(pq);
    EVP_PKEY_free(trad);
}

/*
 * The worked M' examples, verbatim (RFC 10073 Appendix D, byte-identical to
 * draft-19's src/messageFormatSample_noctx.md and _ctx.md):
 * id-MLDSA65-ECDSA-P256-SHA512, M = 00..09.
 */
#define MPRIME_SAMPLE_ALG "mldsa65_ecdsa_p256"
#define MPRIME_PH "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f" \
    "9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
#define MPRIME_HEAD "436f6d706f73697465416c676f726974686d5369676e61747572" \
    "657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d" \
    "534841353132"
static const struct {
    const char *what, *ctx_hex, *mprime_hex;
} mprime_samples[] = {
    { "no ctx", "", MPRIME_HEAD "00" MPRIME_PH },
    { "ctx", "0813061205162623",
      MPRIME_HEAD "08" "0813061205162623" MPRIME_PH },
};

static void check_mprime_samples(OSSL_LIB_CTX *ctx)
{
    static const unsigned char m[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    const COMPOSITE_SIG_INFO *info = NULL;
    size_t i;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (strcmp(composite_sig_table[i].name, MPRIME_SAMPLE_ALG) == 0)
            info = &composite_sig_table[i];
    if (info == NULL) {         /* the RFC's sample combo left our table */
        tests++;
        failed++;
        printf("  %-22s draft M' samples ... FAIL (not in "
               "composite_sig_table)\n", MPRIME_SAMPLE_ALG);
        return;
    }
    for (i = 0; i < sizeof(mprime_samples) / sizeof(mprime_samples[0]); i++) {
        unsigned char *cs = NULL, *mp = NULL, *want = NULL;
        long cslen = 0, wantlen = 0;
        size_t mplen = 0;
        int ok;

        tests++;
        printf("  %-22s draft M' sample (%s) ... ", MPRIME_SAMPLE_ALG,
               mprime_samples[i].what);
        if (mprime_samples[i].ctx_hex[0] != '\0')
            cs = OPENSSL_hexstr2buf(mprime_samples[i].ctx_hex, &cslen);
        want = OPENSSL_hexstr2buf(mprime_samples[i].mprime_hex, &wantlen);
        ok = want != NULL
            && (cs != NULL || cslen == 0)
            && composite_sig_build_mprime(info, ctx, m, sizeof(m), cs,
                                          (size_t)cslen, &mp, &mplen)
            && mplen == (size_t)wantlen && memcmp(mp, want, mplen) == 0;
        printf(ok ? "PASS\n" : "FAIL (M' differs from the RFC 10073 example)\n");
        if (ok)
            passed++;
        else
            failed++;
        ERR_clear_error();
        OPENSSL_free(cs);
        OPENSSL_free(mp);
        OPENSSL_free(want);
    }
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_LIST src, classic;
    size_t i, k, c;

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
                                  "composite_sig_test", NULL) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("composite (LAMPS) combiner self-consistency\n");
    printf("===========================================\n");
    check_mprime_samples(ctx);
    /* Every combo against every provider serving its PQ half (the
     * standardized-PQ providers, then the experimental peers), for every
     * classical provider (prov_util.h roles). */
    hybrid_test_roles_list(HYBRID_TEST_STD | HYBRID_TEST_EXP, &src);
    hybrid_test_roles_list(HYBRID_TEST_TRAD, &classic);
    for (c = 0; c < classic.n; c++) {
        trad_src = classic.name[c];
        hybrid_test_propq(tradprop, trad_src, 0);
        for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
            const COMPOSITE_SIG_INFO *info = &composite_sig_table[i];
            int any = 0;

            for (k = 0; k < src.n; k++) {
                char prop[HYBRID_TEST_PROPQ_MAX];

                if (!hybrid_test_offers(ctx, info->pq_alg,
                                        hybrid_test_propq(prop, src.name[k], 0)))
                    continue;
                check(ctx, info, prop, src.name[k]);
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
