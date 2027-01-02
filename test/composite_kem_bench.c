/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite KEM benchmark — the KEM analogue of composite_bench (which benchmarks
 * composite signatures over X.509 certificates).
 *
 * For every composite ML-KEM in composite_kem_table (standardized ML-KEM combos
 * AND the experimental Frodo/BIKE/HQC combos AND the prototype composite
 * FrodoKEM combos) plus a few pure-KEM reference rows,
 * this measures the quantities that matter for a KEM deployment:
 *
 *   - keygen  : keypair generation time
 *   - encaps  : encapsulation time
 *   - decaps  : decapsulation time
 *   - pk      : SubjectPublicKeyInfo DER length (the public key on the wire)
 *   - ct      : composite ciphertext length (travels every handshake)
 *   - sk      : PKCS8 PrivateKeyInfo DER length (stored key material)
 *
 * Rows are grouped by NIST security level so the standardized ML-KEM composites
 * sit side-by-side with the experimental ones. Combos whose components are
 * unavailable on the running provider mix are skipped, not failed (the
 * experimental tier needs oqsprovider). Per-op wall-clock budget via argv[1].
 */
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include "../composite_kem_prov.h"
#include "bench_util.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

#define KEYGEN_MIN_ITERS 2
#define KEYGEN_MAX_ITERS 50
#define OP_MIN_ITERS     5
#define OP_MAX_ITERS     500

/* Combiner glue is small (~1.0x, up to ~1.25x for the fastest KEMs). Ceiling is
 * 1.4x for headroom: a few composites sit at ~1.3x on >=3.5 and the short ctest
 * smoke budget adds jitter to sub-0.1ms ops. See bench_util.h. */
#define COMPOSITE_OVERHEAD_CEIL 1.4

/* Per-op wall-clock budget; shared with the guard timers via bench_set_budget_ms(). */
static double g_budget_ms = 1000.0;

/* DER length of the key's SPKI (public) or PKCS8 (private) encoding, or 0. */
static size_t der_len(EVP_PKEY *key, int selection, const char *structure,
                      const char *propq)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(key, selection, "DER",
                                                        structure, propq);
    unsigned char *out = NULL;
    size_t len = 0;

    if (e != NULL)
        OSSL_ENCODER_to_data(e, &out, &len);
    OSSL_ENCODER_CTX_free(e);
    OPENSSL_free(out);
    return len;
}

/*
 * Benchmark one algorithm. Returns 1 on success, -1 if unavailable (skipped).
 */
static int bench_one(OSSL_LIB_CTX *ctx, const char *name, const char *tier,
                     const char *propq)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ec = NULL, *dc = NULL;
    unsigned char *ct = NULL, *ss = NULL;
    size_t ctlen = 0, sslen = 0, pklen, sklen;
    double t0, keygen_ms, encaps_ms, decaps_ms;
    int n, ret = 0;

    if ((key = bench_gen_key(ctx, name, propq)) == NULL) {
        printf("  %-30s %-4s  SKIPPED (component unavailable)\n", name, tier);
        return -1;
    }

    /* keygen */
    t0 = bench_now_ms();
    for (n = 0; n < KEYGEN_MAX_ITERS; n++) {
        EVP_PKEY_free(key);
        if ((key = bench_gen_key(ctx, name, propq)) == NULL)
            goto err;
        if (n + 1 >= KEYGEN_MIN_ITERS && bench_now_ms() - t0 >= g_budget_ms) {
            n++;
            break;
        }
    }
    keygen_ms = (bench_now_ms() - t0) / n;

    pklen = der_len(key, EVP_PKEY_PUBLIC_KEY, "SubjectPublicKeyInfo", propq);
    sklen = der_len(key, EVP_PKEY_KEYPAIR, "PrivateKeyInfo", propq);

    /* size query once to learn ct/ss lengths + allocate reusable buffers */
    if ((ec = EVP_PKEY_CTX_new_from_pkey(ctx, key, propq)) == NULL
            || EVP_PKEY_encapsulate_init(ec, NULL) <= 0
            || EVP_PKEY_encapsulate(ec, NULL, &ctlen, NULL, &sslen) <= 0
            || (ct = OPENSSL_malloc(ctlen)) == NULL
            || (ss = OPENSSL_malloc(sslen)) == NULL)
        goto err;

    /* encaps */
    t0 = bench_now_ms();
    for (n = 0; n < OP_MAX_ITERS; n++) {
        size_t cl = ctlen, sl = sslen;

        if (EVP_PKEY_encapsulate(ec, ct, &cl, ss, &sl) <= 0)
            goto err;
        if (n + 1 >= OP_MIN_ITERS && bench_now_ms() - t0 >= g_budget_ms) {
            n++;
            break;
        }
    }
    encaps_ms = (bench_now_ms() - t0) / n;

    /* decaps (of the last ct) */
    if ((dc = EVP_PKEY_CTX_new_from_pkey(ctx, key, propq)) == NULL
            || EVP_PKEY_decapsulate_init(dc, NULL) <= 0)
        goto err;
    t0 = bench_now_ms();
    for (n = 0; n < OP_MAX_ITERS; n++) {
        size_t sl = sslen;

        if (EVP_PKEY_decapsulate(dc, ss, &sl, ct, ctlen) <= 0)
            goto err;
        if (n + 1 >= OP_MIN_ITERS && bench_now_ms() - t0 >= g_budget_ms) {
            n++;
            break;
        }
    }
    decaps_ms = (bench_now_ms() - t0) / n;

    printf("  %-30s %-4s  %9.3f %9.3f %9.3f   %7zu %7zu %7zu\n",
           name, tier, keygen_ms, encaps_ms, decaps_ms, pklen, ctlen, sklen);
    ret = 1;
err:
    if (ret == 0)
        printf("  %-30s %-4s  ERROR\n", name, tier);
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, sslen);
    EVP_PKEY_CTX_free(ec);
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(key);
    return ret;
}

/* Single-algorithm KEM references (pure ML-KEM from the default provider). */
static const struct { const char *name; } refs[] = {
    { "ML-KEM-768" }, { "ML-KEM-1024" },
};

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    int guard_failures = 0;
    size_t i;

    if (argc > 1) {
        double b = atof(argv[1]);

        if (b > 0.0)
            g_budget_ms = b;
    }
    bench_set_budget_ms(g_budget_ms);       /* shared with the guard timers */
    if (ctx == NULL
            || hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "provider load failed\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);

    /*
     * Part 1 (informational, not asserted): the per-algorithm timing + size
     * report over the whole composite-KEM inventory plus references -- the bulk of
     * this bench's wall-clock. The ctest smoke run sets HYBRID_BENCH_GUARD_ONLY to
     * skip it and run only the asserted guard below.
     */
    if (bench_guard_only()) {
        printf("composite KEM benchmark — report skipped "
               "(HYBRID_BENCH_GUARD_ONLY)\n");
    } else {
        printf("composite KEM benchmark — keygen / encaps / decaps + sizes\n");
        printf("  %-30s %-4s  %9s %9s %9s   %7s %7s %7s\n",
               "algorithm", "tier", "keygen", "encaps", "decaps", "pk", "ct", "sk");
        printf("  %-30s %-4s  %9s %9s %9s   %7s %7s %7s\n",
               "", "", "(ms)", "(ms)", "(ms)", "(bytes)", "(bytes)", "(bytes)");

        static const struct { int nist; const char *title; } levels[] = {
            { 1, "experimental only" },
            { 3, "ML-KEM-768 vs the others" },
            { 5, "ML-KEM-1024 vs the others" },
        };
        /* The "tier" column, indexed by COMPOSITE_TIER_*. */
        static const char *const tier_tag[] = { "std", "exp", "pro" };
        size_t lv;
        int tier;

        for (lv = 0; lv < sizeof(levels) / sizeof(levels[0]); lv++) {
            int secbits = hybrid_nist_secbits(levels[lv].nist);

            printf("  --- NIST level %d (%d-bit): %s ---\n", levels[lv].nist,
                   secbits, levels[lv].title);
            for (tier = COMPOSITE_TIER_STANDARD;
                 tier <= COMPOSITE_TIER_PROTOTYPE; tier++) {
                for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
                    const COMPOSITE_INFO *info = &composite_kem_table[i];

                    if (info->security_bits != secbits || info->tier != tier)
                        continue;
                    bench_one(ctx, info->name, tier_tag[tier],
                              HYBRID_TEST_PROPQ);
                }
            }
        }

        printf("  --- reference (single algorithm, first role provider "
               "serving it) ---\n");
        for (i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
            char prop[HYBRID_TEST_PROPQ_MAX];

            if (hybrid_test_roles_find(ctx, HYBRID_TEST_ALL, refs[i].name,
                                       prop) != NULL)
                bench_one(ctx, refs[i].name, "ref", prop);
            else
                printf("  %-30s %-4s  SKIPPED (no role provider serves it)\n",
                       refs[i].name, "ref");
        }
    }

    /*
     * Composition-overhead guard: composite encaps/decaps vs the sum of its two
     * standalone components (see bench_guard_kem). Available combos only.
     */
    if (bench_timing_unreliable()) {
        printf("\ncomposition-overhead guard — SKIPPED "
               "(timing unreliable under a sanitizer)\n");
    } else {
        printf("\ncomposition-overhead guard — composite vs sum-of-components "
               "(ceiling %.1fx, keygen excluded)\n", COMPOSITE_OVERHEAD_CEIL);
        for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
            const COMPOSITE_INFO *info = &composite_kem_table[i];
            /* A composite KEM is exactly one classical + one PQ component. */
            const char *names[2]  = { info->trad_alg, info->pq_alg };
            const char *groups[2] = { info->trad_group, NULL };
            const int is_kem[2]   = { 0, 1 };
            const int rsa_bits[2] = { info->trad_rsa_bits, 0 };

            bench_guard_kem(ctx, info->name, HYBRID_TEST_PROPQ, 2,
                            names, groups, is_kem, rsa_bits,
                            COMPOSITE_OVERHEAD_CEIL, &guard_failures);
        }
        if (guard_failures == 0)
            printf("  guard: PASS (all measured composites within ceiling)\n");
        else
            printf("  guard: FAIL (%d operation(s) over ceiling)\n",
                   guard_failures);
    }

    hybrid_test_libctx_free(ctx);
    return guard_failures == 0 ? 0 : 1;
}
