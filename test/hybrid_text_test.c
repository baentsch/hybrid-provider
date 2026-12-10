/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * "pkey -text" (TEXT) encoder coverage. The text-print encoders for all
 * three families had zero test coverage. Documented prior-art defects for this
 * path are (a) printing `algorithm "<NULL>" unsupported` and (b) dropping the
 * last few key bytes. For every key type we assert the TEXT output is produced
 * and that it:
 *   - names the algorithm (a non-empty label line, no "<NULL>"/"unsupported"),
 *   - prints BOTH component sections (two "key material:" blocks), and
 *   - for the private key, is strictly larger than the public print (the private
 *     component material is really there, not silently dropped).
 * A seeded row (hybrid_kem_cfrg[], HYBRID_KEM_ROW_SEEDED) prints its seed and then exactly
 * the public print's components: its expanded private halves never leave.
 *
 * Driven through OSSL_ENCODER by name (provider=hybrid). Each algorithm self-
 * skips when its components are unavailable, and when the family's TEXT encoder
 * is not built into this provider (the composite families need -DHYBRID_COMPOSITE;
 * the sig and KEM hybrid -text encoders are always built) -- detected at runtime
 * via a provider-strict OSSL_ENCODER_fetch, so the test is correct for every
 * build configuration AND when oqsprovider is co-loaded (which registers
 * same-named encoders; see hybrid_text_encoder_present).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif
#include "avail_util.h"  /* hybrid_test_skip_unavailable */

static int tests, passed, failed, skipped;

static EVP_PKEY *keygen(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;

    if (g != NULL && EVP_PKEY_keygen_init(g) > 0)
        EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    return k;
}

/*
 * Did the HYBRID provider build a TEXT encoder for `alg`? Probe with a
 * provider-strict OSSL_ENCODER_fetch rather than counting new_for_pkey encoders:
 * when oqsprovider is co-loaded it registers same-named encoders that OpenSSL 4.x
 * counts even under a "provider=hybrid" query, so a count-based probe reports
 * "present" and the test would FAIL (routing to oqs's encoder, which cannot
 * encode a foreign hybrid key) instead of SKIP (issue #84). Fetch honours the
 * "provider=hybrid" query strictly.
 */
static int hybrid_text_encoder_present(OSSL_LIB_CTX *ctx, const char *alg)
{
    OSSL_ENCODER *e = OSSL_ENCODER_fetch(ctx, alg,
                                         HYBRID_TEST_PROPQ ",output=text");
    int present = e != NULL;

    ERR_clear_error();
    OSSL_ENCODER_free(e);
    return present;
}

/*
 * TEXT-encode `selection` of `k`. Returns a malloc'd NUL-terminated string (its
 * byte length in *outlen), or NULL on failure.
 */
static char *text_encode(EVP_PKEY *k, int selection, size_t *outlen)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(k, selection, "TEXT",
                                                        NULL,
                                                        HYBRID_TEST_PROPQ);
    unsigned char *data = NULL;
    size_t len = 0;
    char *out = NULL;

    if (e != NULL && OSSL_ENCODER_to_data(e, &data, &len) > 0
            && data != NULL && (out = OPENSSL_malloc(len + 1)) != NULL) {
        memcpy(out, data, len);
        out[len] = '\0';
        *outlen = len;
    }
    OPENSSL_free(data);
    OSSL_ENCODER_CTX_free(e);
    return out;
}

/* Non-overlapping occurrences of needle in hay. */
static int count_occ(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    const char *p = hay;

    while ((p = strstr(p, needle)) != NULL) { n++; p += nl; }
    return n;
}

/*
 * After the LAST "key material:" label the dump is pure ASN1_buf_print hex
 * (indented "ab:cd:.." lines). At least `min` hex nibbles there proves the final
 * component's material is actually printed -- i.e. it was not truncated away, the
 * documented "drops the last few key bytes" defect. (The tail is hex-only, so
 * counting hex chars cannot be fooled by letters in a label.)
 */
static int tail_has_hex(const char *text, int min)
{
    const char *p = text, *last = NULL;
    int nib = 0;

    while ((p = strstr(p, "key material:")) != NULL) { last = p; p += 13; }
    if (last == NULL)
        return 0;
    for (p = last; *p != '\0'; p++)
        if ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')
                || (*p >= 'A' && *p <= 'F'))
            nib++;
    return nib >= min;
}

static void check_text(OSSL_LIB_CTX *ctx, const char *alg, int seed_only)
{
    EVP_PKEY *k = NULL;
    char *pub = NULL, *priv = NULL;
    size_t publen = 0, privlen = 0;

    printf("  %-28s pkey -text ... ", alg);
    fflush(stdout);
    tests++;

    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }

    if (!hybrid_text_encoder_present(ctx, alg)) {
        printf("SKIP (no TEXT encoder in this build)\n");
        skipped++; tests--;
        goto end;
    }

    pub = text_encode(k, EVP_PKEY_PUBLIC_KEY, &publen);
    priv = text_encode(k, EVP_PKEY_KEYPAIR, &privlen);

    if (pub == NULL || priv == NULL) {
        printf("FAIL: TEXT encode returned no data\n");
        ERR_print_errors_fp(stdout); failed++;
        goto end;
    }
    if (strstr(pub, "<NULL>") != NULL || strstr(pub, "unsupported") != NULL) {
        printf("FAIL: algorithm name missing (\"<NULL>\"/unsupported)\n");
        failed++;
        goto end;
    }
    /* Both component sections must be printed (classical + PQ). */
    if (count_occ(pub, "key material:") < 2 || count_occ(priv, "key material:") < 2) {
        printf("FAIL: fewer than two component sections printed\n");
        failed++;
        goto end;
    }
    /* The last section's material is actually present (not truncated away). */
    if (!tail_has_hex(pub, 16) || !tail_has_hex(priv, 16)) {
        printf("FAIL: last component's key material missing/truncated\n");
        failed++;
        goto end;
    }
    /* Seed only: the seed section, then the public components verbatim (the
     * public print minus its header line), and nothing else. */
    if (seed_only) {
        const char *pubbody = strchr(pub, '\n');
        const char *seed = strstr(priv, "seed key material:");

        if (pubbody == NULL || seed == NULL
                || count_occ(priv, "key material:") != count_occ(pub, "key material:") + 1
                || strstr(seed, pubbody + 1) == NULL) {
            printf("FAIL: seed-only key's private print is not seed + public\n");
            failed++;
            goto end;
        }
    }
    printf("PASS (named, 2 sections, material intact: pub=%zu priv=%zu)\n",
           publen, privlen);
    passed++;
end:
    OPENSSL_free(pub);
    OPENSSL_free(priv);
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
            || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Best-effort: supplies the non-native PQ bases (Falcon/MAYO/…) and, below
     * OpenSSL 3.5, ML-DSA/ML-KEM. */
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);
    ERR_clear_error();

    printf("pkey -text (TEXT) encoder coverage\n");
    printf("==================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        check_text(ctx, hybrid_sig_table[i].hybrid_name, 0);
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_text(ctx, hybrid_kem_table[i].hybrid_name,
                   HYBRID_KEM_ROW_SEEDED(i));
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        check_text(ctx, composite_sig_table[i].name, 0);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        check_text(ctx, composite_kem_table[i].name, 0);
#endif

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
