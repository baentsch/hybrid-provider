/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Full-matrix cross-version interop sweep vs the peer providers (M8 drop-in
 * proof).
 *
 * The other interop tests exercise a representative subset; this one is driven
 * directly by the master tables (HYBRID_KEM_LIST / HYBRID_SIG_LIST), so EVERY
 * hybrid KEM and signature is checked against every peer that serves it
 * (HYBRID_TEST_PEERS, prov_util.h) and nothing can be
 * silently omitted. It is the machine-checkable form of issue #3 work item 2
 * ("cross-check the full hybrid matrix — names, OIDs, code points, wire formats").
 *
 *   KEM: generate in A, encapsulate in B, decapsulate in A, both directions;
 *        shared secrets must match. The peers B are every provider that also
 *        implements the name: the peer providers for the non-standardized
 *        hybrids, the default provider for the standardized MLX groups, so every
 *        KEM name is crossed against each real second peer.
 *   SIG: for each hybrid signature, hybrid signs + encodes its SPKI, the peer
 *        decodes the SPKI and verifies (proving SPKI + signature wire formats),
 *        and the reverse direction, for every peer provider that serves it. The
 *        default provider has no hybrid signatures.
 *
 * Fails when a configured peer cannot load (hybrid_test_require_peers). Per
 * algorithm, a name no second peer offers self-skips; one a peer offers must
 * cross (hybrid_test_offers).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed, skipped;

/* Import a raw-concat encoded public key into `prop`'s provider (see
 * hybrid_oqs_test for the peer-import fallback rationale). */
static EVP_PKEY *import_encoded_pub(OSSL_LIB_CTX *ctx, const char *alg,
                                    const char *prop,
                                    const unsigned char *enc, size_t enclen)
{
    /* The raw-concat public key imports under different param names depending on
     * the peer: oqsprovider's hybrids take "encoded-pub-key", the default
     * provider's MLX KEM takes "pub" (and rejects mutating a generated key). Try
     * both fromdata forms, then fall back to set1_encoded_public_key. */
    static const char *pnames[] = {
        OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY,
    };
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c;
    size_t i;

    for (i = 0; i < sizeof(pnames) / sizeof(pnames[0]); i++) {
        OSSL_PARAM p[2];

        c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
        p[0] = OSSL_PARAM_construct_octet_string(pnames[i],
                                                 (void *)enc, enclen);
        p[1] = OSSL_PARAM_construct_end();
        if (c != NULL && EVP_PKEY_fromdata_init(c) > 0
                && EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY
                                     | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                     p) > 0) {
            EVP_PKEY_CTX_free(c);
            return pk;
        }
        EVP_PKEY_CTX_free(c);
        ERR_clear_error();
        pk = NULL;
    }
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

/* One KEM cross: gen in A, encaps in B, decaps in A; secrets must match. */
static int kem_cross(OSSL_LIB_CTX *ctx, const char *alg,
                     const char *propA, const char *propB)
{
    EVP_PKEY_CTX *g = NULL, *e = NULL, *d = NULL;
    EVP_PKEY *kA = NULL, *pubB = NULL;
    unsigned char *enc = NULL, *ct = NULL, *ssB = NULL, *ssA = NULL;
    size_t enclen = 0, ctlen = 0, ssBl = 0, ssAl = 0;
    int ok = 0;

    g = EVP_PKEY_CTX_new_from_name(ctx, alg, propA);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0 || EVP_PKEY_keygen(g, &kA) <= 0)
        goto end;
    if ((enclen = EVP_PKEY_get1_encoded_public_key(kA, &enc)) == 0
            || (pubB = import_encoded_pub(ctx, alg, propB, enc, enclen)) == NULL)
        goto end;
    e = EVP_PKEY_CTX_new_from_pkey(ctx, pubB, propB);
    if (e == NULL || EVP_PKEY_encapsulate_init(e, NULL) <= 0
            || EVP_PKEY_encapsulate(e, NULL, &ctlen, NULL, &ssBl) <= 0
            || (ct = OPENSSL_malloc(ctlen)) == NULL
            || (ssB = OPENSSL_malloc(ssBl)) == NULL
            || EVP_PKEY_encapsulate(e, ct, &ctlen, ssB, &ssBl) <= 0)
        goto end;
    d = EVP_PKEY_CTX_new_from_pkey(ctx, kA, propA);
    if (d == NULL || EVP_PKEY_decapsulate_init(d, NULL) <= 0
            || EVP_PKEY_decapsulate(d, NULL, &ssAl, ct, ctlen) <= 0
            || (ssA = OPENSSL_malloc(ssAl)) == NULL
            || EVP_PKEY_decapsulate(d, ssA, &ssAl, ct, ctlen) <= 0)
        goto end;
    ok = (ssAl == ssBl && memcmp(ssA, ssB, ssAl) == 0);
end:
    OPENSSL_free(enc); OPENSSL_free(ct); OPENSSL_free(ssA); OPENSSL_free(ssB);
    EVP_PKEY_free(kA); EVP_PKEY_free(pubB);
    EVP_PKEY_CTX_free(g); EVP_PKEY_CTX_free(e); EVP_PKEY_CTX_free(d);
    return ok;
}

static HYBRID_TEST_PEER_LIST peers;

/* Cross one KEM against one peer provider, both directions. */
static void kem_with(OSSL_LIB_CTX *ctx, const char *alg, const char *peer)
{
    char peerprop[HYBRID_TEST_PROPQ_MAX];

    tests++;
    printf("  %-24s KEM hybrid<->%-11s (both dirs) ... ", alg, peer);
    fflush(stdout);
    hybrid_test_propq(peerprop, peer, 0);
    if (kem_cross(ctx, alg, "provider=hybrid", peerprop)
            && kem_cross(ctx, alg, peerprop, "provider=hybrid")) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL\n");
        ERR_print_errors_fp(stdout);
        failed++;
    }
}

static void check_kem(OSSL_LIB_CTX *ctx, const char *alg)
{
    /* Cross against every provider that also implements this name: the peer
     * providers for the non-standardized hybrids, the default provider for the
     * standardized MLX groups. */
    size_t k;
    int any = 0;

    for (k = 0; k < peers.n; k++) {
        char prop[HYBRID_TEST_PROPQ_MAX];

        hybrid_test_propq(prop, peers.name[k], 0);
        if (hybrid_test_offers(ctx, alg, prop)) {
            kem_with(ctx, alg, peers.name[k]);
            any = 1;
        }
    }
    if (hybrid_test_offers(ctx, alg, "provider=default")) {
        kem_with(ctx, alg, "default");
        any = 1;
    }
    if (!any) {
        printf("  %-24s KEM hybrid<->(none)       (both dirs) ... "
               "SKIP (no peer provider)\n", alg);
        skipped++;
    }
}

/* Encode signer's SPKI via sprop, decode via vprop, verify signer's signature. */
static int sig_cross(OSSL_LIB_CTX *ctx, const char *alg,
                     const char *sprop, const char *vprop)
{
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *sk = NULL, *vk = NULL;
    EVP_MD_CTX *m = NULL;
    OSSL_ENCODER_CTX *ec = NULL;
    OSSL_DECODER_CTX *dc = NULL;
    unsigned char *sig = NULL, *spki = NULL;
    size_t siglen = 0, spkilen = 0;
    const unsigned char msg[] = "full-matrix cross-version sig interop";
    const unsigned char *p;
    int ok = 0;

    g = EVP_PKEY_CTX_new_from_name(ctx, alg, sprop);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0 || EVP_PKEY_keygen(g, &sk) <= 0)
        goto end;
    m = EVP_MD_CTX_new();
    if (m == NULL
            || EVP_DigestSignInit_ex(m, NULL, NULL, ctx, sprop, sk, NULL) <= 0
            || EVP_DigestSign(m, NULL, &siglen, msg, sizeof(msg)) <= 0
            || (sig = OPENSSL_malloc(siglen)) == NULL
            || EVP_DigestSign(m, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto end;
    ec = OSSL_ENCODER_CTX_new_for_pkey(sk, EVP_PKEY_PUBLIC_KEY, "DER",
                                       "SubjectPublicKeyInfo", sprop);
    if (ec == NULL || OSSL_ENCODER_to_data(ec, &spki, &spkilen) <= 0)
        goto end;
    dc = OSSL_DECODER_CTX_new_for_pkey(&vk, "DER", "SubjectPublicKeyInfo", NULL,
                                       EVP_PKEY_PUBLIC_KEY, ctx, vprop);
    p = spki;
    if (dc == NULL || OSSL_DECODER_from_data(dc, &p, &spkilen) <= 0 || vk == NULL)
        goto end;
    EVP_MD_CTX_free(m);
    m = EVP_MD_CTX_new();
    ok = m != NULL
        && EVP_DigestVerifyInit_ex(m, NULL, NULL, ctx, vprop, vk, NULL) > 0
        && EVP_DigestVerify(m, sig, siglen, msg, sizeof(msg)) == 1;
end:
    OPENSSL_free(sig); OPENSSL_free(spki);
    OSSL_ENCODER_CTX_free(ec); OSSL_DECODER_CTX_free(dc);
    EVP_MD_CTX_free(m); EVP_PKEY_free(sk); EVP_PKEY_free(vk);
    EVP_PKEY_CTX_free(g);
    return ok;
}

static void check_sig(OSSL_LIB_CTX *ctx, const char *alg)
{
    size_t k;
    int any = 0;

    /* Provider-private rows (§3.4 PQ/PQ, EC-in-slot-2) have no peer, even now
     * that they carry a private-use OID + code point. Probe whether each peer
     * serves the name, not by OID. */
    for (k = 0; k < peers.n; k++) {
        char prop[HYBRID_TEST_PROPQ_MAX];

        hybrid_test_propq(prop, peers.name[k], 0);
        if (!hybrid_test_offers(ctx, alg, prop))
            continue;
        any = 1;
        tests++;
        printf("  %-24s SIG hybrid<->%s (SPKI+sig) ... ", alg, peers.name[k]);
        fflush(stdout);
        if (sig_cross(ctx, alg, "provider=hybrid", prop)
                && sig_cross(ctx, alg, prop, "provider=hybrid")) {
            printf("PASS\n");
            passed++;
        } else {
            printf("FAIL\n");
            ERR_print_errors_fp(stdout);
            failed++;
        }
    }
    if (!any) {
        printf("  %-24s SIG hybrid<->peer (SPKI+sig) ... SKIP (no peer)\n", alg);
        skipped++;
    }
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    size_t i;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load(ctx, "default") == NULL
            || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    if (hybrid_test_require_peers(ctx, "hybrid_matrix_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("full hybrid matrix vs peers (%zu KEMs, %zu SIGs)\n",
           (size_t)HYBRID_KEM_ALG_COUNT, (size_t)HYBRID_SIG_ALG_COUNT);
    printf("======================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_kem(ctx, hybrid_kem_table[i].hybrid_name);
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        check_sig(ctx, hybrid_sig_table[i].hybrid_name);

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return failed == 0 ? 0 : 1;
}
