/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * KEM key-file interop test (gated by HYBRID_KEM_ENCODERS, mirroring
 * oqsprovider's OQS_KEM_ENCODERS). For each hybrid KEM that has an assigned OID,
 * round-trips SPKI (public) and PKCS8 (private) key files and proves the
 * reconstructed key works by completing an encapsulate/decapsulate whose shared
 * secrets must match. Rows that a peer provider (HYBRID_TEST_EXP_PEERS, prov_util.h)
 * also owns are round-tripped BOTH ways between the hybrid provider and every
 * such peer; rows no peer owns (e.g. experimental private-arc rows) are
 * round-tripped hybrid->hybrid (self).
 *
 * The interop section needs KEM encoders on both sides, an opt-in build option
 * (HYBRID_KEM_ENCODERS here, OQS_KEM_ENCODERS in oqsprovider). The default build
 * skips it, saying so; the encoders build (CMake passes HYBRID_KEM_ENCODERS to
 * this test, ctest label "kem-encoders") requires them: a missing encoder in
 * this provider, or in a peer that offers the row, is a FAIL.
 *
 * The peer-shared encodable KEMs (with oqsprovider) cover both component orderings and
 * classical key encodings: SecP256r1MLKEM512 (EC, forward), SecP384r1MLKEM1024
 * (EC, forward), x25519_mlkem512 (X25519 raw, reverse-share). The self round-trip
 * additionally covers the experimental standalone-key hybrids (private OID arc),
 * whose keytype-agnostic (OID-driven) SPKI decode had no coverage before and is
 * what cert/CMS file workflows (`cms -encrypt -recip <hybrid-cert>`) depend on.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include "hybrid_prov.h"   /* HYBRID_KEM_* master table (issue #78) */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#ifdef HYBRID_COMPOSITE
# include "composite_kem_prov.h"   /* composite KEM master table (names + pq_alg) */
#endif

static int tests, passed, failed, skipped;

/*
 * The key-file-encodable hybrid KEMs are exactly the rows carrying an assigned
 * OID (hybrid_kem_table[i].oid != NULL) — derived from the master table rather
 * than re-listed here (issue #78). Their interop peers are the peer providers:
 * the default provider implements the MLX KEMs as TLS groups only and has NO
 * key-file encoders for them. E.g. SecP384r1MLKEM1024 is owned+encoded by
 * oqsprovider on OpenSSL < 3.5 but ceded to default (which can't encode it) on
 * >= 3.5; on >= 3.5 the per-alg peer check below then finds no peer and falls
 * back to a
 * hybrid->hybrid self round-trip rather than skipping. A row the provider does
 * not serve here (HYBRID_KEM_ROW_SERVABLE: X-Wing below 3.5) is left out.
 */
#define KEM_IS_ENCODABLE(i) \
    (hybrid_kem_table[(i)].oid != NULL && HYBRID_KEM_ROW_SERVABLE(i))

/* Encode key to DER of `structure` ("SubjectPublicKeyInfo"/"PrivateKeyInfo"). */
static int encode(EVP_PKEY *pk, int sel, const char *structure, const char *prop,
                  unsigned char **der, size_t *derlen)
{
    OSSL_ENCODER_CTX *e =
        OSSL_ENCODER_CTX_new_for_pkey(pk, sel, "DER", structure, prop);
    int ok = e != NULL && OSSL_ENCODER_CTX_get_num_encoders(e) > 0
             && OSSL_ENCODER_to_data(e, der, derlen) > 0;

    OSSL_ENCODER_CTX_free(e);
    return ok;
}

static EVP_PKEY *decode(OSSL_LIB_CTX *ctx, const char *structure, int sel,
                        const char *prop, const unsigned char *der, size_t derlen)
{
    EVP_PKEY *pk = NULL;
    OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(
        &pk, "DER", structure, NULL, sel, ctx, prop);
    const unsigned char *p = der;

    if (d == NULL || OSSL_DECODER_from_data(d, &p, &derlen) <= 0)
        pk = NULL;
    OSSL_DECODER_CTX_free(d);
    return pk;
}

static int kem_encaps(OSSL_LIB_CTX *ctx, EVP_PKEY *pub, const char *prop,
                      unsigned char **ct, size_t *ctlen,
                      unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, pub, prop);
    int ok = 0;

    if (c == NULL || EVP_PKEY_encapsulate_init(c, NULL) <= 0
        || EVP_PKEY_encapsulate(c, NULL, ctlen, NULL, sslen) <= 0)
        goto end;
    *ct = OPENSSL_malloc(*ctlen);
    *ss = OPENSSL_malloc(*sslen);
    if (*ct == NULL || *ss == NULL
        || EVP_PKEY_encapsulate(c, *ct, ctlen, *ss, sslen) <= 0)
        goto end;
    ok = 1;
end:
    EVP_PKEY_CTX_free(c);
    return ok;
}

static int kem_decaps(OSSL_LIB_CTX *ctx, EVP_PKEY *priv, const char *prop,
                      const unsigned char *ct, size_t ctlen,
                      unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, priv, prop);
    int ok = 0;

    if (c == NULL || EVP_PKEY_decapsulate_init(c, NULL) <= 0
        || EVP_PKEY_decapsulate(c, NULL, sslen, ct, ctlen) <= 0)
        goto end;
    *ss = OPENSSL_malloc(*sslen);
    if (*ss == NULL || EVP_PKEY_decapsulate(c, *ss, sslen, ct, ctlen) <= 0)
        goto end;
    ok = 1;
end:
    EVP_PKEY_CTX_free(c);
    return ok;
}

/*
 * Property query pinning an operation to a key's ACTUAL owning provider. When
 * two co-loaded providers register the same keytype name+OID (hybrid and
 * oqsprovider both serve the MLX/mlkem512 rows below 3.5), OSSL_DECODER cannot be
 * steered to one of them: the "provider=" query on OSSL_DECODER_CTX_new_for_pkey
 * is only honoured from OpenSSL 3.5 (verified: on 3.4 the query — even a bogus
 * one — is ignored and the decoded key's owner is fixed by decoder-chain order,
 * SPKI->oqs / PKCS8->hybrid). So the key a decode hands back may be owned by
 * either provider regardless of the requested dstprop. Operating it under a
 * mismatched provider= then fails evp_kem_init ("operation not supported for this
 * keytype"). Deriving the op property from the key's real provider makes the KEM
 * fetch match the keymgmt on every OpenSSL version; the round-trip still proves
 * the serialized key is consumable and its shared secret matches the original.
 */
static const char *key_prop(EVP_PKEY *k, char *buf, size_t n)
{
    const OSSL_PROVIDER *p = k != NULL ? EVP_PKEY_get0_provider(k) : NULL;
    const char *name = p != NULL ? OSSL_PROVIDER_get0_name(p) : NULL;

    if (name == NULL)
        return NULL;
    snprintf(buf, n, "provider=%s", name);
    return buf;
}

/*
 * Encapsulate to `encaps_key` (via encaps_prop) and decapsulate with
 * `decaps_key` (via decaps_prop); the shared secrets must match. Used to prove a
 * key survived a key-file round-trip across the two providers.
 */
static int ss_match(OSSL_LIB_CTX *ctx, EVP_PKEY *encaps_key, const char *ep,
                    EVP_PKEY *decaps_key, const char *dp)
{
    unsigned char *ct = NULL, *ssa = NULL, *ssb = NULL;
    size_t ctlen = 0, ssalen = 0, ssblen = 0;
    int ok = 0;

    if (!kem_encaps(ctx, encaps_key, ep, &ct, &ctlen, &ssa, &ssalen)
        || !kem_decaps(ctx, decaps_key, dp, ct, ctlen, &ssb, &ssblen))
        goto end;
    ok = ssalen == ssblen && ssalen > 0 && memcmp(ssa, ssb, ssalen) == 0;
end:
    OPENSSL_free(ct);
    OPENSSL_free(ssa);
    OPENSSL_free(ssb);
    return ok;
}

/* One direction: keygen with `src`, encode via `src`, decode via `dst`. */
static void one_dir(OSSL_LIB_CTX *ctx, const char *alg, const char *label,
                    const char *srcprop, const char *dstprop)
{
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *a = NULL, *pub_b = NULL, *prv_b = NULL;
    unsigned char *spki = NULL, *p8 = NULL;
    size_t spkilen = 0, p8len = 0;
    char bprop[64];

    /* --- SPKI (public) round-trip --- */
    tests++;
    printf("  %-22s %s SPKI ... ", alg, label);
    fflush(stdout);
    g = EVP_PKEY_CTX_new_from_name(ctx, alg, srcprop);
    if (g != NULL && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_keygen(g, &a) > 0
        && encode(a, EVP_PKEY_PUBLIC_KEY, "SubjectPublicKeyInfo", srcprop,
                  &spki, &spkilen)
        && (pub_b = decode(ctx, "SubjectPublicKeyInfo", EVP_PKEY_PUBLIC_KEY,
                           dstprop, spki, spkilen)) != NULL
        /* encaps to the decoded pub (its real owner, see key_prop), decaps with
         * the original priv (src) */
        && ss_match(ctx, pub_b, key_prop(pub_b, bprop, sizeof(bprop)),
                    a, srcprop)) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL\n"); ERR_print_errors_fp(stdout); failed++;
    }

    /* --- PKCS8 (private) round-trip --- */
    tests++;
    printf("  %-22s %s PKCS8 ... ", alg, label);
    fflush(stdout);
    if (a != NULL
        && encode(a, EVP_PKEY_KEYPAIR, "PrivateKeyInfo", srcprop, &p8, &p8len)
        && (prv_b = decode(ctx, "PrivateKeyInfo", EVP_PKEY_KEYPAIR, dstprop,
                           p8, p8len)) != NULL
        /* encaps to the original pub (src), decaps with the decoded priv (its
         * real owner, see key_prop) */
        && ss_match(ctx, a, srcprop, prv_b,
                    key_prop(prv_b, bprop, sizeof(bprop)))) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL\n"); ERR_print_errors_fp(stdout); failed++;
    }

    OPENSSL_free(spki);
    OPENSSL_clear_free(p8, p8len);
    EVP_PKEY_free(a);
    EVP_PKEY_free(pub_b);
    EVP_PKEY_free(prv_b);
    EVP_PKEY_CTX_free(g);
}

#ifdef HYBRID_COMPOSITE
/*
 * A composite KEM combo is key-file-testable here when its PQ component resolves
 * (from ANY provider: ML-KEM from the default provider on 3.5+, Frodo/BIKE/HQC
 * from a peer) and the composite itself is registered in the hybrid provider
 * (keygen). A combo that is not built on this version (standardized ML-KEM tier
 * below 3.5) or whose PQ half is absent self-skips rather than failing.
 */
static int composite_available(OSSL_LIB_CTX *ctx, const COMPOSITE_INFO *info)
{
    EVP_PKEY_CTX *c;
    EVP_PKEY *k = NULL;
    int ok;

    c = EVP_PKEY_CTX_new_from_name(ctx, info->pq_alg, NULL);
    ok = c != NULL && EVP_PKEY_keygen_init(c) > 0;
    EVP_PKEY_CTX_free(c);
    if (!ok) {
        ERR_clear_error();
        return 0;
    }
    c = EVP_PKEY_CTX_new_from_name(ctx, info->name, HYBRID_TEST_PROPQ);
    ok = c != NULL && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, &k) > 0;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    if (!ok)
        ERR_clear_error();
    return ok;
}
#endif /* HYBRID_COMPOSITE */

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *sample = NULL;
    HYBRID_TEST_LIST peers;
    size_t i;
    int have_encoders;

    /* First encodable row — representative for the HYBRID_KEM_ENCODERS probe. */
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (KEM_IS_ENCODABLE(i)) {
            sample = hybrid_kem_table[i].hybrid_name;
            break;
        }

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
        || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* The peer providers (HYBRID_TEST_EXP_PEERS) are the peers of the interop
     * section AND the source of the experimental composite tier's PQ half:
     * required, so a missing one fails the test rather than skipping. */
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_EXP, "hybrid_kem_encode_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    /*
     * Section 1: hybrid<->peer KEM key-file interop. Needs this
     * provider's HYBRID_KEM_ENCODERS (a build option): skipped without them,
     * a FAIL when this test was built for them.
     */
    have_encoders = sample != NULL
                    && hybrid_test_spki_encoder(ctx, sample, HYBRID_TEST_PROV);
#ifdef HYBRID_KEM_ENCODERS
    if (!have_encoders) {
        printf("FAIL: built with HYBRID_KEM_ENCODERS, but the hybrid provider "
               "has no KEM key-file encoder (%s)\n",
               sample != NULL ? sample : "no encodable row");
        failed++;
    }
#else
    if (!have_encoders) {
        /* build option, not a failure: KEM encoders are opt-in */
        printf("hybrid <-> peer KEM key-file interop -- SKIPPING "
               "(built without HYBRID_KEM_ENCODERS)\n");
        skipped++;
    }
#endif
    if (have_encoders) {
        printf("hybrid <-> peer KEM key-file interop\n");
        printf("===================================\n");
        for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
            const char *alg = hybrid_kem_table[i].hybrid_name;

            if (!KEM_IS_ENCODABLE(i))
                continue;
            size_t k;
            int peered = 0;

            for (k = 0; k < peers.n; k++) {
                char prop[HYBRID_TEST_PROPQ_MAX], to[HYBRID_TEST_LABEL_MAX];
                char from[HYBRID_TEST_LABEL_MAX];

                hybrid_test_propq(prop, peers.name[k], 0);
                if (!hybrid_test_offers(ctx, alg, prop))
                    continue;
                if (!hybrid_test_spki_encoder(ctx, alg, peers.name[k])) {
                    tests++;
                    printf("  %-22s FAIL: %s offers it but has no KEM key-file "
                           "encoder (build it with KEM encoders, e.g. "
                           "OQS_KEM_ENCODERS=ON)\n", alg, peers.name[k]);
                    failed++;
                    peered = 1;
                    continue;
                }
                snprintf(to, sizeof(to), "hybrid->%s", peers.name[k]);
                snprintf(from, sizeof(from), "%s->hybrid", peers.name[k]);
                one_dir(ctx, alg, to, HYBRID_TEST_PROPQ, prop);
                one_dir(ctx, alg, from, prop, HYBRID_TEST_PROPQ);
                peered = 1;
            }
            if (!peered) {
                /*
                 * No peer offers it: an experimental private-arc hybrid that only
                 * this provider owns (e.g. exphyb_p256_frodo640aes, OID 1.3.9999.99.x).
                 * Exercise our OWN encode + decode with a hybrid->hybrid self round-
                 * trip. decode() uses a keytype-agnostic OSSL_DECODER (keytype NULL),
                 * so this drives the OID-driven generic SPKI decode -- the path that
                 * `cms -encrypt -recip <hybrid-cert-file>` relies on and that had NO
                 * coverage before (the cross-provider peer check skipped these rows,
                 * which is exactly how the decode gap went unnoticed). It works only
                 * because the provider registers the hybrid KEM OID<->name mapping
                 * (hybrid_prov.c), so OpenSSL resolves the SPKI OID to our keytype. */
                one_dir(ctx, alg, "hybrid->hybrid self", HYBRID_TEST_PROPQ,
                        HYBRID_TEST_PROPQ);
            }
        }
    }

#ifdef HYBRID_COMPOSITE
    /*
     * Section 2: composite (LAMPS) KEM key-file round-trips. Composite encoders
     * ride with HYBRID_COMPOSITE, independent of HYBRID_KEM_ENCODERS, and the
     * default provider owns no composite KEM, so every combo is a hybrid->hybrid
     * self round-trip (same OID-driven decode path as the experimental hybrids).
     * Formerly composite_kem_prov_test steps 3-4; moved here so all KEM key-file
     * serialization lives in one place. Unavailable combos self-skip.
     */
    printf("\ncomposite (LAMPS) KEM key-file round-trips\n");
    printf("=========================================\n");
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        const COMPOSITE_INFO *info = &composite_kem_table[i];

        if (composite_available(ctx, info))
            one_dir(ctx, info->name, "composite self", HYBRID_TEST_PROPQ,
                    HYBRID_TEST_PROPQ);
    }
#endif /* HYBRID_COMPOSITE */

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n", passed, tests,
           failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
