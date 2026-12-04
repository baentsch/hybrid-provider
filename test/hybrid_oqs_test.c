/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * M3 acceptance test: cross-provider KEM interop between the hybrid provider
 * and every peer provider (HYBRID_TEST_PEERS, prov_util.h; e.g. oqsprovider)
 * that serves the OQS-legacy ML-KEM hybrids.
 *
 * These algorithms have no default-provider equivalent, so the peers are the
 * interop peers. Keys are exchanged via the TLS-share ENCODED_PUBLIC_KEY form
 * (raw concatenation, identical in both providers). For each algorithm and each
 * direction we generate a keypair in provider A, hand its encoded public key to
 * provider B, encapsulate in B, decapsulate in A, and require equal secrets.
 *
 * Fails when a configured peer is not on the module path
 * (hybrid_test_require_peers).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "hybrid_prov.h"   /* HYBRID_KEM_* table + origin side-table (issue #78) */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests = 0, passed = 0, failed = 0, skipped = 0;

/*
 * Import an encoded (raw-concat) public key into `prop`'s provider.
 *
 * The hybrid provider accepts fromdata(ENCODED_PUBLIC_KEY) directly. A peer may
 * not (oqsprovider only accepts its prefixed PUB_KEY via fromdata), so for a
 * peer we fall back to the
 * canonical TLS-keyshare path: generate a throwaway key of the algorithm and
 * overwrite its public part via EVP_PKEY_set1_encoded_public_key (encaps uses
 * only the public component).
 */
static EVP_PKEY *import_encoded_pub(OSSL_LIB_CTX *ctx, const char *alg,
                                    const char *prop,
                                    const unsigned char *enc, size_t enclen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
    EVP_PKEY *pk = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, (void *)enc, enclen);
    p[1] = OSSL_PARAM_construct_end();

    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0
        && EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY, p) > 0) {
        EVP_PKEY_CTX_free(c);
        return pk;
    }
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    pk = NULL;

    /* Fallback: temp keygen + set1_encoded_public_key. */
    c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
        || EVP_PKEY_keygen(c, &pk) <= 0) {
        EVP_PKEY_CTX_free(c);
        return NULL;
    }
    EVP_PKEY_CTX_free(c);
    if (EVP_PKEY_set1_encoded_public_key(pk, enc, enclen) <= 0) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/* Generate in provider A, encapsulate in provider B, decapsulate in A. */
static void cross(OSSL_LIB_CTX *ctx, const char *alg,
                  const char *propA, const char *propB, const char *label)
{
    EVP_PKEY_CTX *g = NULL, *e = NULL, *d = NULL;
    EVP_PKEY *kA = NULL, *pubB = NULL;
    unsigned char *enc = NULL, *ct = NULL, *ssB = NULL, *ssA = NULL;
    size_t enclen = 0, ctlen = 0, ssB_len = 0, ssA_len = 0;

    tests++;
    printf("  %-16s %s ... ", alg, label);
    fflush(stdout);

    g = EVP_PKEY_CTX_new_from_name(ctx, alg, propA);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
        || EVP_PKEY_keygen(g, &kA) <= 0)
        goto fail;

    enclen = EVP_PKEY_get1_encoded_public_key(kA, &enc);
    if (enclen == 0)
        goto fail;

    pubB = import_encoded_pub(ctx, alg, propB, enc, enclen);
    if (pubB == NULL)
        goto fail;

    /* Encapsulate in provider B */
    e = EVP_PKEY_CTX_new_from_pkey(ctx, pubB, propB);
    if (e == NULL || EVP_PKEY_encapsulate_init(e, NULL) <= 0
        || EVP_PKEY_encapsulate(e, NULL, &ctlen, NULL, &ssB_len) <= 0)
        goto fail;
    ct = OPENSSL_malloc(ctlen);
    ssB = OPENSSL_malloc(ssB_len);
    if (ct == NULL || ssB == NULL
        || EVP_PKEY_encapsulate(e, ct, &ctlen, ssB, &ssB_len) <= 0)
        goto fail;

    /* Decapsulate in provider A */
    d = EVP_PKEY_CTX_new_from_pkey(ctx, kA, propA);
    if (d == NULL || EVP_PKEY_decapsulate_init(d, NULL) <= 0
        || EVP_PKEY_decapsulate(d, NULL, &ssA_len, ct, ctlen) <= 0)
        goto fail;
    ssA = OPENSSL_malloc(ssA_len);
    if (ssA == NULL
        || EVP_PKEY_decapsulate(d, ssA, &ssA_len, ct, ctlen) <= 0)
        goto fail;

    if (ssA_len != ssB_len || memcmp(ssA, ssB, ssA_len) != 0) {
        printf("FAIL (shared-secret mismatch, %zu vs %zu)\n", ssA_len, ssB_len);
        failed++;
        goto done;
    }
    printf("PASS\n");
    passed++;
    goto done;

fail:
    printf("FAIL (op error)\n");
    ERR_print_errors_fp(stdout);
    failed++;
done:
    OPENSSL_free(enc);
    OPENSSL_free(ct);
    OPENSSL_free(ssA);
    OPENSSL_free(ssB);
    EVP_PKEY_free(kA);
    EVP_PKEY_free(pubB);
    EVP_PKEY_CTX_free(g);
    EVP_PKEY_CTX_free(e);
    EVP_PKEY_CTX_free(d);
}

/*
 * Hybrid sigs whose PQ base exists only in a peer provider are the
 * origin==OQS_ONLY
 * rows of the master sig table (every family but ML-DSA) — derived, not relisted
 * (issue #78).
 */

/*
 * Sign/verify self-consistency for a hybrid signature composed by the hybrid
 * provider (PQ base sourced from a peer provider in the same libctx). Also checks a
 * tampered message is rejected.
 */
static void sig_selfcheck(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, "provider=hybrid");
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *md = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "hybrid signature interop message";
    unsigned char bad[sizeof(msg)];

    tests++;
    printf("  %-24s sign/verify (base from a peer) ... ", alg);
    fflush(stdout);

    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
        || EVP_PKEY_keygen(g, &pkey) <= 0)
        goto fail;

    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestSignInit_ex(md, NULL, NULL, ctx, "provider=hybrid",
                                 pkey, NULL) <= 0
        || EVP_DigestSign(md, NULL, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL || EVP_DigestSign(md, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;

    EVP_MD_CTX_free(md);
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, "provider=hybrid",
                                   pkey, NULL) <= 0
        || EVP_DigestVerify(md, sig, siglen, msg, sizeof(msg)) != 1)
        goto fail;

    /* tampered message must NOT verify */
    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 0x01;
    EVP_MD_CTX_free(md);
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, "provider=hybrid",
                                   pkey, NULL) <= 0
        || EVP_DigestVerify(md, sig, siglen, bad, sizeof(bad)) == 1)
        goto fail;

#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
    /* Context-string round-trip (issues #114, #178). A context string is
     * forwarded to every md-less component, and one that cannot honour it
     * refuses, failing the hybrid closed (e.g. a Falcon or MAYO half). So a
     * pairing either refuses to sign under it, or signs and then verifies under
     * the SAME context. That the context is actually bound (never verifies
     * under another) is asserted for every row in hybrid_op_neg_test S4. */
    {
        unsigned char cs[] = "hybrid-sig ctx";
        OSSL_PARAM cp[] = {
            OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                    cs, sizeof(cs) - 1),
            OSSL_PARAM_END
        };
        unsigned char *csig = NULL;
        size_t cslen = 0;
        int cok, signed_ok;

        EVP_MD_CTX_free(md);
        md = EVP_MD_CTX_new();
        cok = md != NULL
            && EVP_DigestSignInit_ex(md, NULL, NULL, ctx, "provider=hybrid",
                                     pkey, cp) > 0
            && EVP_DigestSign(md, NULL, &cslen, msg, sizeof(msg)) > 0
            && (csig = OPENSSL_malloc(cslen)) != NULL
            && EVP_DigestSign(md, csig, &cslen, msg, sizeof(msg)) > 0;
        signed_ok = cok;
        if (cok) {
            EVP_MD_CTX_free(md);
            md = EVP_MD_CTX_new();
            cok = md != NULL
                && EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, "provider=hybrid",
                                           pkey, cp) > 0
                && EVP_DigestVerify(md, csig, cslen, msg, sizeof(msg)) == 1;
        }
        OPENSSL_free(csig);
        /* A refusal to sign is fail-closed, as required; only a signature
         * that then fails to verify under its own context is an error. */
        if (signed_ok && !cok)
            goto fail;
        ERR_clear_error();
    }
#endif

    printf("PASS\n");
    passed++;
    goto done;
fail:
    printf("FAIL\n");
    ERR_print_errors_fp(stdout);
    failed++;
done:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(g);
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_PEER_LIST peers;
    size_t i, k;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);

    if (hybrid_test_load(ctx, "default") == NULL
        || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    if (hybrid_test_require_peers(ctx, "hybrid_oqs_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("hybrid <-> peer KEM interop (OQS-legacy hybrids)\n");
    printf("================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const char *alg = hybrid_kem_table[i].hybrid_name;

        int any = 0;

        /* Peer hybrids: raw-concat (not the non-concat X-Wing rows) and not a
         * default-provider built-in (issue #78). */
        if (hybrid_kem_combiner[i] != HYBRID_COMBINER_CONCAT
                || hybrid_kem_is_default_builtin(alg))
            continue;
        for (k = 0; k < peers.n; k++) {
            char prop[HYBRID_TEST_PROPQ_MAX], ab[HYBRID_TEST_LABEL_MAX];
            char ba[HYBRID_TEST_LABEL_MAX];

            hybrid_test_propq(prop, peers.name[k], 0);
            if (!hybrid_test_offers(ctx, alg, prop))
                continue;
            any = 1;
            snprintf(ab, sizeof(ab), "hybrid-gen / %s-encaps", peers.name[k]);
            snprintf(ba, sizeof(ba), "%s-gen / hybrid-encaps", peers.name[k]);
            cross(ctx, alg, "provider=hybrid", prop, ab);
            cross(ctx, alg, prop, "provider=hybrid", ba);
        }
        if (!any) {
            printf("  %-16s SKIPPED (no peer serves it here)\n", alg);
            skipped += 2;    /* both directions */
        }
    }
    printf("\nhybrid signatures with a peer PQ base (self-consistency)\n");
    printf("========================================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (!hybrid_sig_pq_is_default_builtin(i))   /* PQ base only a peer has */
            sig_selfcheck(ctx, hybrid_sig_table[i].hybrid_name);

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return failed == 0 ? 0 : 1;
}
