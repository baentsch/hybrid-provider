/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * M2 encoder test: cross-provider public-key (SPKI) + signature interop.
 *
 * For each hybrid signature algorithm: generate a key and sign a message with
 * the hybrid provider, encode the public key as SubjectPublicKeyInfo (DER) via
 * the hybrid provider's encoder, then decode that SPKI with a peer provider and
 * use the resulting peer key to verify the hybrid provider's signature, for
 * every peer in HYBRID_TEST_EXP_PEERS (prov_util.h) that serves the algorithm.
 *
 * Success proves the SPKI byte format AND the signature wire format both match
 * the peer's. Private keys are crossed both ways as PKCS#8, and as raw keymgmt
 * PUB_KEY / PRIV_KEY blobs, which must be byte-identical to the peer's
 * (check_raw). Fails when a configured peer cannot load.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include "hybrid_prov.h"   /* HYBRID_SIG_* master table (issue #78) */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed, skipped;

/* The peer provider currently crossed against (HYBRID_TEST_EXP_PEERS, prov_util.h):
 * its name for messages and "provider=<name>" for fetches. Set per peer by
 * main(). */
static const char *peer = "";
static char peerprop[HYBRID_TEST_PROPQ_MAX];

static void check(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *hkey = NULL, *pkey = NULL;
    EVP_MD_CTX *md = NULL;
    OSSL_ENCODER_CTX *ectx = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    unsigned char *sig = NULL, *spki = NULL;
    size_t siglen = 0, spkilen = 0;
    const unsigned char *p;
    const unsigned char msg[] = "cross-provider SPKI + signature interop";
    const char *stage = "keygen";

    tests++;
    printf("  %-26s hybrid SPKI+sig -> %s verify ... ", alg, peer);
    fflush(stdout);

    /* keygen + sign with the hybrid provider */
    g = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
        || EVP_PKEY_keygen(g, &hkey) <= 0)
        goto fail;
    stage = "sign";
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestSignInit_ex(md, NULL, NULL, ctx, HYBRID_TEST_PROPQ,
                                 hkey, NULL) <= 0
        || EVP_DigestSign(md, NULL, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL || EVP_DigestSign(md, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;

    /* encode the public key as SPKI DER via the hybrid provider */
    stage = "encoder-ctx";
    ectx = OSSL_ENCODER_CTX_new_for_pkey(hkey, EVP_PKEY_PUBLIC_KEY, "DER",
                                         "SubjectPublicKeyInfo",
                                         HYBRID_TEST_PROPQ);
    if (ectx == NULL || OSSL_ENCODER_CTX_get_num_encoders(ectx) == 0)
        goto fail;
    stage = "encode";
    if (OSSL_ENCODER_to_data(ectx, &spki, &spkilen) <= 0)
        goto fail;

    /* decode that SPKI with the peer */
    stage = "decode";
    dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", "SubjectPublicKeyInfo",
                                         NULL, EVP_PKEY_PUBLIC_KEY, ctx,
                                         peerprop);
    p = spki;
    if (dctx == NULL || OSSL_DECODER_from_data(dctx, &p, &spkilen) <= 0
        || pkey == NULL)
        goto fail;

    /* verify the hybrid provider's signature with the peer's key */
    stage = "verify";
    EVP_MD_CTX_free(md);
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, peerprop,
                                   pkey, NULL) <= 0
        || EVP_DigestVerify(md, sig, siglen, msg, sizeof(msg)) != 1)
        goto fail;

    printf("PASS\n");
    passed++;
    goto done;
fail:
    printf("FAIL (stage=%s)\n", stage);
    ERR_print_errors_fp(stdout);
    failed++;
done:
    OPENSSL_free(sig);
    OPENSSL_free(spki);
    OSSL_ENCODER_CTX_free(ectx);
    OSSL_DECODER_CTX_free(dctx);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(hkey);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(g);
}

/* Reverse: the peer signs + writes SPKI; hybrid decodes it and verifies. */
static void check_decode(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *pkey = NULL, *hkey = NULL;
    EVP_MD_CTX *md = NULL;
    OSSL_ENCODER_CTX *ectx = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    unsigned char *sig = NULL, *spki = NULL;
    size_t siglen = 0, spkilen = 0;
    const unsigned char *p;
    const unsigned char msg[] = "reverse: peer SPKI decoded by hybrid";
    const char *stage = "keygen";

    tests++;
    printf("  %-26s %s SPKI+sig -> hybrid verify ... ", alg, peer);
    fflush(stdout);

    g = EVP_PKEY_CTX_new_from_name(ctx, alg, peerprop);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
        || EVP_PKEY_keygen(g, &pkey) <= 0)
        goto fail;
    stage = "sign";
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestSignInit_ex(md, NULL, NULL, ctx, peerprop,
                                 pkey, NULL) <= 0
        || EVP_DigestSign(md, NULL, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL || EVP_DigestSign(md, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto fail;

    stage = "encode(peer)";
    ectx = OSSL_ENCODER_CTX_new_for_pkey(pkey, EVP_PKEY_PUBLIC_KEY, "DER",
                                         "SubjectPublicKeyInfo",
                                         peerprop);
    if (ectx == NULL || OSSL_ENCODER_to_data(ectx, &spki, &spkilen) <= 0)
        goto fail;

    stage = "decode(hybrid)";
    dctx = OSSL_DECODER_CTX_new_for_pkey(&hkey, "DER", "SubjectPublicKeyInfo",
                                         NULL, EVP_PKEY_PUBLIC_KEY, ctx,
                                         HYBRID_TEST_PROPQ);
    p = spki;
    if (dctx == NULL || OSSL_DECODER_from_data(dctx, &p, &spkilen) <= 0
        || hkey == NULL)
        goto fail;

    stage = "verify(hybrid)";
    EVP_MD_CTX_free(md);
    md = EVP_MD_CTX_new();
    if (md == NULL
        || EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, HYBRID_TEST_PROPQ,
                                   hkey, NULL) <= 0
        || EVP_DigestVerify(md, sig, siglen, msg, sizeof(msg)) != 1)
        goto fail;

    printf("PASS\n");
    passed++;
    goto done;
fail:
    printf("FAIL (stage=%s)\n", stage);
    ERR_print_errors_fp(stdout);
    failed++;
done:
    OPENSSL_free(sig);
    OPENSSL_free(spki);
    OSSL_ENCODER_CTX_free(ectx);
    OSSL_DECODER_CTX_free(dctx);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(hkey);
    EVP_PKEY_CTX_free(g);
}

/* Encode key's PKCS8 (PrivateKeyInfo, DER) via provider `prop`. */
static int enc_p8(OSSL_LIB_CTX *ctx, EVP_PKEY *pk, const char *prop,
                  unsigned char **der, size_t *derlen)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(
        pk, EVP_PKEY_KEYPAIR, "DER", "PrivateKeyInfo", prop);
    int ok = e != NULL && OSSL_ENCODER_to_data(e, der, derlen) > 0;

    OSSL_ENCODER_CTX_free(e);
    return ok;
}

/* Decode a PKCS8 (PrivateKeyInfo, DER) into an EVP_PKEY via provider `prop`. */
static EVP_PKEY *dec_p8(OSSL_LIB_CTX *ctx, const char *alg, const char *prop,
                        const unsigned char *der, size_t derlen)
{
    EVP_PKEY *pk = NULL;
    OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(
        &pk, "DER", "PrivateKeyInfo", NULL, EVP_PKEY_KEYPAIR, ctx, prop);
    const unsigned char *p = der;

    if (d == NULL || OSSL_DECODER_from_data(d, &p, &derlen) <= 0)
        pk = NULL;
    OSSL_DECODER_CTX_free(d);
    return pk;
}

/* Sign msg with signer (provider sprop), verify with verifier (vprop). */
static int sign_verify(OSSL_LIB_CTX *ctx, EVP_PKEY *signer, const char *sprop,
                       EVP_PKEY *verifier, const char *vprop)
{
    const unsigned char msg[] = "private-key round-trip";
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ok = 0;

    if (md == NULL
        || EVP_DigestSignInit_ex(md, NULL, NULL, ctx, sprop, signer, NULL) <= 0
        || EVP_DigestSign(md, NULL, &siglen, msg, sizeof(msg)) <= 0
        || (sig = OPENSSL_malloc(siglen)) == NULL
        || EVP_DigestSign(md, sig, &siglen, msg, sizeof(msg)) <= 0)
        goto end;
    EVP_MD_CTX_free(md);
    md = EVP_MD_CTX_new();
    ok = md != NULL
        && EVP_DigestVerifyInit_ex(md, NULL, NULL, ctx, vprop, verifier,
                                   NULL) > 0
        && EVP_DigestVerify(md, sig, siglen, msg, sizeof(msg)) == 1;
end:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(md);
    return ok;
}

/* Private-key PKCS8 round-trip, both directions. */
static void check_priv(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = NULL;
    EVP_PKEY *a = NULL, *b = NULL;
    unsigned char *der = NULL;
    size_t derlen = 0;

    /* Direction A: hybrid private -> peer (peer signs, hybrid verifies). */
    tests++;
    printf("  %-26s priv hybrid->%s (PKCS8) ... ", alg, peer);
    fflush(stdout);
    g = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    if (g != NULL && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_keygen(g, &a) > 0
        && enc_p8(ctx, a, HYBRID_TEST_PROPQ, &der, &derlen)
        && (b = dec_p8(ctx, alg, peerprop, der, derlen)) != NULL
        && sign_verify(ctx, b, peerprop, a, HYBRID_TEST_PROPQ)) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL\n"); ERR_print_errors_fp(stdout); failed++;
    }
    OPENSSL_free(der); der = NULL; derlen = 0;
    EVP_PKEY_free(a); a = NULL;
    EVP_PKEY_free(b); b = NULL;
    EVP_PKEY_CTX_free(g); g = NULL;

    /* Direction B: peer private -> hybrid (hybrid signs, peer verifies). */
    tests++;
    printf("  %-26s priv %s->hybrid (PKCS8) ... ", alg, peer);
    fflush(stdout);
    g = EVP_PKEY_CTX_new_from_name(ctx, alg, peerprop);
    if (g != NULL && EVP_PKEY_keygen_init(g) > 0 && EVP_PKEY_keygen(g, &a) > 0
        && enc_p8(ctx, a, peerprop, &der, &derlen)
        && (b = dec_p8(ctx, alg, HYBRID_TEST_PROPQ, der, derlen)) != NULL
        && sign_verify(ctx, b, HYBRID_TEST_PROPQ, a, peerprop)) {
        printf("PASS\n"); passed++;
    } else {
        printf("FAIL\n"); ERR_print_errors_fp(stdout); failed++;
    }
    OPENSSL_free(der);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    EVP_PKEY_CTX_free(g);
}

/* One raw key part of pk via keymgmt export (EVP_PKEY_todata KEYPAIR). */
static unsigned char *raw_part(EVP_PKEY *pk, const char *name, size_t *len)
{
    OSSL_PARAM *params = NULL, *p;
    unsigned char *out = NULL;

    *len = 0;
    if (EVP_PKEY_todata(pk, EVP_PKEY_KEYPAIR, &params) <= 0
            || (p = OSSL_PARAM_locate(params, name)) == NULL
            || !OSSL_PARAM_get_octet_string(p, (void **)&out, 0, len)) {
        OPENSSL_free(out);
        out = NULL;
    }
    if (params != NULL && (p = OSSL_PARAM_locate(params,
                                OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
            && p->data != NULL)
        OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
    return out;
}

/* pk's raw keypair (keymgmt export) imported as alg into provider `prop`. */
static EVP_PKEY *raw_transfer(OSSL_LIB_CTX *ctx, EVP_PKEY *pk, const char *alg,
                              const char *prop)
{
    OSSL_PARAM *params = NULL, *p;
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *out = NULL;

    if (EVP_PKEY_todata(pk, EVP_PKEY_KEYPAIR, &params) > 0
            && (c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop)) != NULL
            && EVP_PKEY_fromdata_init(c) > 0
            && EVP_PKEY_fromdata(c, &out, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(out);
        out = NULL;
    }
    if (params != NULL && (p = OSSL_PARAM_locate(params,
                                OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
            && p->data != NULL)
        OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(c);
    return out;
}

static int same_part(EVP_PKEY *a, EVP_PKEY *b, const char *name)
{
    size_t al, bl;
    unsigned char *x = raw_part(a, name, &al), *y = raw_part(b, name, &bl);
    int ok = x != NULL && y != NULL && al == bl && memcmp(x, y, al) == 0;

    OPENSSL_clear_free(x, al);
    OPENSSL_clear_free(y, bl);
    return ok;
}

/* EVP_PKEY_Q_keygen takes only built-in key types before OpenSSL 3.5. */
static EVP_PKEY *keygen(OSSL_LIB_CTX *ctx, const char *alg, const char *propq)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, propq);
    EVP_PKEY *k = NULL;

    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0 || EVP_PKEY_keygen(g, &k) <= 0)
        k = NULL;
    EVP_PKEY_CTX_free(g);
    return k;
}

/* Raw key material (keymgmt export/import, the OSSL_PARAM PUB_KEY / PRIV_KEY
 * blobs) matches the peer's, both ways. This is also what libcrypto does
 * when a key of one provider is used with the other's operation, e.g. an
 * unpinned fetch that resolves to the other provider. */
static void check_raw(OSSL_LIB_CTX *ctx, const char *alg)
{
    const char *const prov[2] = { peerprop, HYBRID_TEST_PROPQ };
    static const char *const dir[2] = { "peer->hybrid", "hybrid->peer" };
    int i;

    for (i = 0; i < 2; i++) {
        const char *from = prov[i], *to = prov[1 - i];
        EVP_PKEY *a = NULL, *b = NULL;
        const char *stage = "keygen";
        int ok;

        tests++;
        printf("  %-26s raw keypair %s (%s) ... ", alg, dir[i], peer);
        fflush(stdout);
        ok = (a = keygen(ctx, alg, from)) != NULL
            && (stage = "export/import",
                (b = raw_transfer(ctx, a, alg, to)) != NULL)
            /* the receiving provider signs with the transferred key */
            && (stage = "sign there, verify here",
                sign_verify(ctx, b, to, a, from))
            && (stage = "PUB_KEY bytes", same_part(a, b, OSSL_PKEY_PARAM_PUB_KEY))
            && (stage = "PRIV_KEY bytes", same_part(a, b, OSSL_PKEY_PARAM_PRIV_KEY))
            /* libcrypto moves the key: other provider's operation, this key */
            && (stage = "key used by the other provider's operation",
                sign_verify(ctx, a, to, a, from));
        if (ok) {
            printf("PASS\n");
            passed++;
        } else {
            printf("FAIL (%s)\n", stage);
            ERR_print_errors_fp(stdout);
            failed++;
        }
        ERR_clear_error();
        EVP_PKEY_free(a);
        EVP_PKEY_free(b);
    }
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_LIST peers;
    size_t i, k;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
        || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_EXP, "hybrid_encode_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("hybrid SPKI encode -> peer decode + verify\n");
    printf("==========================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const char *alg = hybrid_sig_table[i].hybrid_name;
        int any = 0;

        for (k = 0; k < peers.n; k++) {
            peer = peers.name[k];
            hybrid_test_propq(peerprop, peer, 0);
            if (!hybrid_test_offers(ctx, alg, peerprop))
                continue;
            any = 1;
            check(ctx, alg);
            check_decode(ctx, alg);
            check_priv(ctx, alg);
            check_raw(ctx, alg);
        }
        if (!any) {
            /* No peer (e.g. the §3.4 provider-private rows): their SPKI/PKCS8
             * round-trip is proven self-consistently by hybrid_leakcheck_test
             * (encode -> decode -> EVP_PKEY_eq), so there is nothing to cross
             * here. */
            printf("  %-28s SKIPPED (no peer serves it here)\n", alg);
            skipped++;
        }
    }
    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
