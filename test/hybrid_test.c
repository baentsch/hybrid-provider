/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Interoperability tests for the hybrid provider against the same-name hybrid
 * KEMs of the standardized-PQ peers (HYBRID_TEST_STD_PQ_PEERS, prov_util.h; by
 * default the OpenSSL default provider's built-in MLX groups).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include "prov_util.h"     /* hybrid_test_peers */
#include "hybrid_prov.h"   /* HYBRID_KEM/SIG tables + origin side-tables (#78) */
#ifdef HYBRID_COMPOSITE
# include "composite_kem_prov.h"   /* composite KEM master table (names + pq_alg),
                                    * rolled into this generic KEM suite */
#endif

/* OSSL_SIGNATURE_PARAM_CONTEXT_STRING landed in core_names.h in OpenSSL 3.2. The
 * context-string test below exercises an operable hybrid signature, which needs
 * a 3.2+ component provider anyway, so it is compiled out where the param name is
 * absent (3.0/3.1, KEM-only) — guarding on the define, not assuming the name. */
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
# define HYBRID_HAVE_CTX_STR 1
#endif

static int test_count = 0;
static int pass_count = 0;
static int fail_count = 0;

#define TEST_START(name) do { \
    test_count++; \
    printf("  TEST %d: %s ... ", test_count, name); \
    fflush(stdout); \
} while (0)

#define TEST_PASS() do { \
    pass_count++; \
    printf("PASS\n"); \
} while (0)

#define TEST_FAIL(msg) do { \
    fail_count++; \
    printf("FAIL: %s\n", msg); \
    ERR_print_errors_fp(stderr); \
} while (0)

/* Does the named provider (matched by property) expose ML-KEM-768? */
static int provider_has_mlkem(OSSL_LIB_CTX *libctx, const char *provprop)
{
    char propq[HYBRID_TEST_PROPQ_MAX];
    EVP_KEM *kem;
    int ok;

    hybrid_test_propq(propq, provprop, 0);
    kem = EVP_KEM_fetch(libctx, "MLKEM768", propq);
    ok = (kem != NULL);
    EVP_KEM_free(kem);
    ERR_clear_error();
    return ok;
}

/*
 * Set the property query the hybrid provider uses to resolve its component
 * sub-algorithms, so we can steer the ML-KEM component to a specific provider
 * (e.g. "?provider=<peer>"). Returns 1 on success, 0 on failure.
 */
static int set_component_propq(EVP_PKEY_CTX *gctx, const char *comp_propq)
{
    OSSL_PARAM gp[2];

    if (comp_propq == NULL)
        return 1;
    gp[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
                                             (char *)comp_propq, 0);
    gp[1] = OSSL_PARAM_construct_end();
    return EVP_PKEY_CTX_set_params(gctx, gp) > 0;
}

/*
 * Test 1: Self-consistency — generate, encapsulate, decapsulate within
 * the hybrid provider. Shared secrets must match. When comp_propq is non-NULL
 * the component sub-algorithms are resolved with that property query.
 */
static int test_self_consistency(OSSL_LIB_CTX *libctx, const char *algname,
                                 const char *comp_propq)
{
    char label[160];
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    if (comp_propq != NULL)
        snprintf(label, sizeof(label), "self-consistency %s (components %s)",
                 algname, comp_propq);
    else
        snprintf(label, sizeof(label), "self-consistency %s", algname);
    TEST_START(label);

    /* Generate keypair using hybrid provider */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0) {
        TEST_FAIL("keygen init failed");
        goto err;
    }
    if (!set_component_propq(gctx, comp_propq)) {
        TEST_FAIL("set component properties failed");
        goto err;
    }
    if (EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Encapsulate */
    ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (ectx == NULL || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0)  {
        TEST_FAIL("encapsulate_init failed");
        goto err;
    }

    /* Query sizes */
    if (EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        TEST_FAIL("encapsulate size query failed");
        goto err;
    }

    ctext = OPENSSL_malloc(ctlen);
    ss_enc = OPENSSL_malloc(ss_enc_len);
    if (ctext == NULL || ss_enc == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }

    if (EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        TEST_FAIL("encapsulate failed");
        goto err;
    }

    /* Decapsulate */
    dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (dctx == NULL || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) {
        TEST_FAIL("decapsulate_init failed");
        goto err;
    }

    /* Query size */
    if (EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("decapsulate size query failed");
        goto err;
    }

    ss_dec = OPENSSL_malloc(ss_dec_len);
    if (ss_dec == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }

    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("decapsulate failed");
        goto err;
    }

    /* Compare shared secrets */
    if (ss_enc_len != ss_dec_len
        || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) {
        TEST_FAIL("shared secrets do not match");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Helper: export raw key bytes from an EVP_PKEY via get_params.
 * Returns allocated buffer, caller must free.
 */
static unsigned char *
export_pubkey(EVP_PKEY *pkey, size_t *outlen)
{
    if (EVP_PKEY_get_octet_string_param(pkey,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, outlen) <= 0)
        return NULL;

    unsigned char *buf = OPENSSL_malloc(*outlen);
    if (buf == NULL)
        return NULL;

    if (EVP_PKEY_get_octet_string_param(pkey,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf, *outlen, outlen) <= 0) {
        OPENSSL_free(buf);
        return NULL;
    }
    return buf;
}

/* The standardized-PQ peer of the current pass (HYBRID_TEST_STD_PQ_PEERS,
 * prov_util.h; the default provider by default): its name and "provider=<name>",
 * set by main() for the cross-provider tests below. */
static const char *std_peer = "";
static char std_prop[HYBRID_TEST_PROPQ_MAX];

/* The name under which the peer selected by `prop` serves our `alg`: `alg`
 * itself, else its older name (hybrid_test_renamed[], prov_util.h), else
 * NULL. */
static const char *peer_alg_name(OSSL_LIB_CTX *libctx, const char *alg,
                                 const char *prop)
{
    const char *old = hybrid_test_old_name(alg);

    if (hybrid_test_offers(libctx, alg, prop))
        return alg;
    if (old != NULL && hybrid_test_offers(libctx, old, prop))
        return old;
    return NULL;
}

/* `alg` for a test label, or "`alg` (as `peer_alg`)" if the peer names it
 * differently. Sized for two algorithm names, so the label it goes into has
 * room for the rest. */
#define SHOWN_NAME_MAX (2 * HYBRID_ALG_NAME_MAX + sizeof(" (as )"))
static const char *shown_name(char *buf, size_t n, const char *alg,
                              const char *peer_alg)
{
    if (peer_alg == alg)
        return alg;
    snprintf(buf, n, "%s (as %s)", alg, peer_alg);
    return buf;
}

/*
 * Test 2: Cross-provider encapsulate/decapsulate.
 *
 * Generate keypair with hybrid provider, export public key,
 * import into the standardized-PQ peer, encapsulate there,
 * decapsulate with hybrid. Compare shared secrets.
 */
static int test_cross_encap_default_encaps(OSSL_LIB_CTX *libctx,
                                            const char *algname,
                                            const char *peer_alg,
                                            const char *comp_propq)
{
    char label[HYBRID_TEST_LABEL_MAX], shown[SHOWN_NAME_MAX];
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY_CTX *import_ctx = NULL;
    EVP_PKEY *hybrid_key = NULL, *default_key = NULL;
    unsigned char *pubraw = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t publen = 0, ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    if (comp_propq != NULL)
        snprintf(label, sizeof(label),
                 "cross-encap (%s encaps) %s (components %s)", std_peer,
                 shown_name(shown, sizeof(shown), algname, peer_alg),
                 comp_propq);
    else
        snprintf(label, sizeof(label), "cross-encap (%s encaps) %s", std_peer,
                 shown_name(shown, sizeof(shown), algname, peer_alg));
    TEST_START(label);

    /* Generate keypair with hybrid provider */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0) {
        TEST_FAIL("hybrid keygen init failed");
        goto err;
    }
    if (!set_component_propq(gctx, comp_propq)) {
        TEST_FAIL("set component properties failed");
        goto err;
    }
    if (EVP_PKEY_keygen(gctx, &hybrid_key) <= 0) {
        TEST_FAIL("hybrid keygen failed");
        goto err;
    }
    EVP_PKEY_CTX_free(gctx);
    gctx = NULL;

    /* Export public key from hybrid */
    pubraw = export_pubkey(hybrid_key, &publen);
    if (pubraw == NULL) {
        TEST_FAIL("export pubkey from hybrid failed");
        goto err;
    }

    /* Import public key into the standardized-PQ peer */
    default_key = hybrid_test_import_encoded_pub(libctx, peer_alg, std_prop,
                                                 pubraw, publen);
    if (default_key == NULL) {
        TEST_FAIL("import into the standardized-PQ peer failed");
        goto err;
    }

    /* Encapsulate with the peer */
    ectx = EVP_PKEY_CTX_new_from_pkey(libctx, default_key, std_prop);
    if (ectx == NULL || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) {
        TEST_FAIL("std-PQ peer encapsulate_init failed");
        goto err;
    }
    if (EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        TEST_FAIL("std-PQ peer encapsulate size query failed");
        goto err;
    }
    ctext = OPENSSL_malloc(ctlen);
    ss_enc = OPENSSL_malloc(ss_enc_len);
    if (EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        TEST_FAIL("std-PQ peer encapsulate failed");
        goto err;
    }

    /* Decapsulate with hybrid provider */
    dctx = EVP_PKEY_CTX_new_from_pkey(libctx, hybrid_key, HYBRID_TEST_PROPQ);
    if (dctx == NULL || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) {
        TEST_FAIL("hybrid decapsulate_init failed");
        goto err;
    }
    if (EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("hybrid decapsulate size query failed");
        goto err;
    }
    ss_dec = OPENSSL_malloc(ss_dec_len);
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("hybrid decapsulate failed");
        goto err;
    }

    /* Compare */
    if (ss_enc_len != ss_dec_len
        || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) {
        TEST_FAIL("shared secrets do not match");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(pubraw);
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(import_ctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(hybrid_key);
    EVP_PKEY_free(default_key);
    return ret;
}

/*
 * Test 3: Cross-provider — default generates, hybrid encapsulates,
 * default decapsulates.
 */
static int test_cross_encap_hybrid_encaps(OSSL_LIB_CTX *libctx,
                                           const char *algname,
                                           const char *peer_alg)
{
    char label[HYBRID_TEST_LABEL_MAX], shown[SHOWN_NAME_MAX];
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY_CTX *import_ctx = NULL;
    EVP_PKEY *default_key = NULL, *hybrid_pub = NULL;
    unsigned char *pubraw = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t publen = 0, ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    snprintf(label, sizeof(label), "cross-encap (hybrid encaps, %s decaps) %s",
             std_peer, shown_name(shown, sizeof(shown), algname, peer_alg));
    TEST_START(label);

    /* Generate keypair with the standardized-PQ peer */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, peer_alg, std_prop);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &default_key) <= 0) {
        TEST_FAIL("std-PQ peer keygen failed");
        goto err;
    }
    EVP_PKEY_CTX_free(gctx);
    gctx = NULL;

    /* Export public key from the peer */
    pubraw = export_pubkey(default_key, &publen);
    if (pubraw == NULL) {
        TEST_FAIL("export pubkey from std-PQ peer failed");
        goto err;
    }

    /* Import public key into hybrid provider */
    import_ctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (import_ctx == NULL) {
        TEST_FAIL("hybrid provider CTX creation failed");
        goto err;
    }
    {
        OSSL_PARAM iparams[2];
        iparams[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, pubraw, publen);
        iparams[1] = OSSL_PARAM_construct_end();

        if (EVP_PKEY_fromdata_init(import_ctx) <= 0
            || EVP_PKEY_fromdata(import_ctx, &hybrid_pub,
                                 OSSL_KEYMGMT_SELECT_PUBLIC_KEY
                                 | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                 iparams) <= 0) {
            TEST_FAIL("import into hybrid provider failed");
            goto err;
        }
    }

    /* Encapsulate with hybrid provider */
    ectx = EVP_PKEY_CTX_new_from_pkey(libctx, hybrid_pub, HYBRID_TEST_PROPQ);
    if (ectx == NULL || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) {
        TEST_FAIL("hybrid encapsulate_init failed");
        goto err;
    }
    if (EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        TEST_FAIL("hybrid encapsulate size query failed");
        goto err;
    }
    ctext = OPENSSL_malloc(ctlen);
    ss_enc = OPENSSL_malloc(ss_enc_len);
    if (EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        TEST_FAIL("hybrid encapsulate failed");
        goto err;
    }

    /* Decapsulate with the peer */
    dctx = EVP_PKEY_CTX_new_from_pkey(libctx, default_key, std_prop);
    if (dctx == NULL || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) {
        TEST_FAIL("std-PQ peer decapsulate_init failed");
        goto err;
    }
    if (EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("std-PQ peer decapsulate size query failed");
        goto err;
    }
    ss_dec = OPENSSL_malloc(ss_dec_len);
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("std-PQ peer decapsulate failed");
        goto err;
    }

    /* Compare */
    if (ss_enc_len != ss_dec_len
        || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) {
        TEST_FAIL("shared secrets do not match");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(pubraw);
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(import_ctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(default_key);
    EVP_PKEY_free(hybrid_pub);
    return ret;
}

/*
 * Test 4: Key export/import round-trip.
 * Generate with hybrid, export, import back, compare public keys.
 */
static int test_key_roundtrip(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[128];
    EVP_PKEY_CTX *gctx = NULL, *ictx = NULL;
    EVP_PKEY *key1 = NULL, *key2 = NULL;
    unsigned char *pub1 = NULL, *pub2 = NULL;
    size_t pub1len = 0, pub2len = 0;
    int ret = 0;

    snprintf(label, sizeof(label), "key roundtrip %s", algname);
    TEST_START(label);

    /* Generate */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &key1) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Export public key */
    pub1 = export_pubkey(key1, &pub1len);
    if (pub1 == NULL) {
        TEST_FAIL("export failed");
        goto err;
    }

    /* Import back */
    ictx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (ictx == NULL) {
        TEST_FAIL("import CTX creation failed");
        goto err;
    }
    {
        OSSL_PARAM iparams[2];
        iparams[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub1, pub1len);
        iparams[1] = OSSL_PARAM_construct_end();

        if (EVP_PKEY_fromdata_init(ictx) <= 0
            || EVP_PKEY_fromdata(ictx, &key2,
                                 OSSL_KEYMGMT_SELECT_PUBLIC_KEY
                                 | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                 iparams) <= 0) {
            TEST_FAIL("import failed");
            goto err;
        }
    }

    /* Re-export and compare */
    pub2 = export_pubkey(key2, &pub2len);
    if (pub2 == NULL) {
        TEST_FAIL("re-export failed");
        goto err;
    }

    if (pub1len != pub2len || memcmp(pub1, pub2, pub1len) != 0) {
        TEST_FAIL("public keys do not match after roundtrip");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(pub1);
    OPENSSL_free(pub2);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ictx);
    EVP_PKEY_free(key1);
    EVP_PKEY_free(key2);
    return ret;
}

/*
 * Test 5: Negative KEM paths — malformed ciphertext (issue #46) and undersized
 * output buffers (EVP capacity contract).
 *
 * A truncated, oversized or otherwise wrong-length ciphertext must make
 * decapsulate fail cleanly (return <= 0, no crash/hang, no shared secret), and a
 * corrupted-but-correct-length ciphertext must never yield the encapsulator's
 * shared secret (no implicit success). Encapsulate must also reject an output
 * buffer whose caller-supplied capacity (in *ctlen / *secretlen) is smaller than
 * the required length, rather than overwriting the capacity and writing past the
 * buffer. All error paths are expected, so the error queue is cleared after each.
 */
static int test_kem_negative(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[128];
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    snprintf(label, sizeof(label), "kem negative paths %s", algname);
    TEST_START(label);

    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Produce a valid ciphertext + shared secret to work from. */
    ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (ectx == NULL || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
        || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        TEST_FAIL("encapsulate size query failed");
        goto err;
    }
    ctext = OPENSSL_malloc(ctlen + 1);   /* +1 so we can test oversized input */
    ss_enc = OPENSSL_malloc(ss_enc_len);
    if (ctext == NULL || ss_enc == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }
    if (EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        TEST_FAIL("encapsulate failed");
        goto err;
    }

    /*
     * Undersized output buffers must be rejected before any write: per the EVP
     * contract *ctlen / *secretlen carry the caller's capacity in, so a capacity
     * one byte short of the required length must fail rather than overwrite the
     * length and write past the buffer. The buffers themselves stay full-sized, so
     * a capacity-ignoring regression trips ASan on the out-of-bounds write as well
     * as this return-value check. ctext/ss_enc are left intact for the reuse below
     * because our encaps bails before writing.
     */
    {
        size_t cap_ctlen = ctlen - 1, cap_sslen = ss_enc_len;

        if (EVP_PKEY_encapsulate(ectx, ctext, &cap_ctlen, ss_enc,
                                 &cap_sslen) > 0) {
            TEST_FAIL("encapsulate accepted undersized ciphertext buffer");
            goto err;
        }
        ERR_clear_error();
        cap_ctlen = ctlen;
        cap_sslen = ss_enc_len - 1;
        if (EVP_PKEY_encapsulate(ectx, ctext, &cap_ctlen, ss_enc,
                                 &cap_sslen) > 0) {
            TEST_FAIL("encapsulate accepted undersized secret buffer");
            goto err;
        }
        ERR_clear_error();
    }

    dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (dctx == NULL || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
        || EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        TEST_FAIL("decapsulate size query failed");
        goto err;
    }
    ss_dec = OPENSSL_malloc(ss_dec_len);
    if (ss_dec == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }

    /* Truncated (one byte short) must fail. */
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen - 1) > 0) {
        TEST_FAIL("truncated ciphertext accepted");
        goto err;
    }
    ERR_clear_error();

    /* Oversized (one byte long) must fail. */
    ctext[ctlen] = 0x00;
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen + 1) > 0) {
        TEST_FAIL("oversized ciphertext accepted");
        goto err;
    }
    ERR_clear_error();

    /* Grossly wrong length (halved) must fail. */
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen / 2) > 0) {
        TEST_FAIL("wrong-length ciphertext accepted");
        goto err;
    }
    ERR_clear_error();

    /*
     * Corrupted but correct-length: decapsulate may still return success (ML-KEM
     * implicit rejection deliberately yields a pseudo-random secret rather than
     * failing), but the result must never equal the encapsulator's secret.
     */
    ss_dec_len = ss_enc_len;
    ctext[0] ^= 0xFF;
    ctext[ctlen - 1] ^= 0xFF;
    if (EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) > 0
        && ss_dec_len == ss_enc_len
        && memcmp(ss_dec, ss_enc, ss_enc_len) == 0) {
        TEST_FAIL("corrupted ciphertext reproduced the shared secret");
        goto err;
    }
    ERR_clear_error();

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(key);
    return ret;
}

#ifdef HYBRID_COMPOSITE
/*
 * Composite KEMs self-skip when their components are unavailable: the ML-KEM half
 * needs a standardized-PQ provider's ML-KEM (the default provider's from 3.5;
 * the standardized tier is not registered below 3.5), and the experimental
 * tier's PQ half (Frodo/BIKE/HQC) needs an experimental peer. Resolve the PQ component from ANY loaded provider and confirm
 * the composite itself is registered (keygen) before running the shared KEM tests,
 * so an unbuilt combo prints SKIP rather than FAIL. Mirrors the self-skip the
 * former composite_kem_prov_test did per combo.
 */
static int composite_kem_available(OSSL_LIB_CTX *libctx,
                                   const COMPOSITE_INFO *info)
{
    EVP_PKEY_CTX *c;
    EVP_PKEY *k = NULL;
    int ok;

    c = EVP_PKEY_CTX_new_from_name(libctx, info->pq_alg, NULL);
    ok = c != NULL && EVP_PKEY_keygen_init(c) > 0;
    EVP_PKEY_CTX_free(c);
    if (!ok) {
        printf("  [%s] SKIP (%s unavailable)\n", info->name, info->pq_alg);
        ERR_clear_error();
        return 0;
    }
    c = EVP_PKEY_CTX_new_from_name(libctx, info->name, HYBRID_TEST_PROPQ);
    ok = c != NULL && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, &k) > 0;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    if (!ok) {
        printf("  [%s] SKIP (not registered here)\n", info->name);
        ERR_clear_error();
        return 0;
    }
    return 1;
}
#endif /* HYBRID_COMPOSITE */

/*
 * Signature test: self-consistency — keygen, sign, verify.
 */
static int test_sig_self_consistency(OSSL_LIB_CTX *libctx, const char *algname,
                                     const char *comp_propq)
{
    char label[160];
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "hybrid signature test message";
    size_t msglen = sizeof(msg) - 1;
    int ret = 0;

    if (comp_propq != NULL)
        snprintf(label, sizeof(label), "sig self-consistency %s (components %s)",
                 algname, comp_propq);
    else
        snprintf(label, sizeof(label), "sig self-consistency %s", algname);
    TEST_START(label);

    /* Generate keypair */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0) {
        TEST_FAIL("keygen init failed");
        goto err;
    }
    if (!set_component_propq(gctx, comp_propq)) {
        TEST_FAIL("set component properties failed");
        goto err;
    }
    if (EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Sign */
    sctx = EVP_MD_CTX_new();
    if (sctx == NULL) {
        TEST_FAIL("EVP_MD_CTX_new failed");
        goto err;
    }
    if (EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx,
                               HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestSignInit failed");
        goto err;
    }
    /* Query size */
    if (EVP_DigestSign(sctx, NULL, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestSign size query failed");
        goto err;
    }
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, sig, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestSign failed");
        goto err;
    }

    /* Verify */
    vctx = EVP_MD_CTX_new();
    if (vctx == NULL) {
        TEST_FAIL("EVP_MD_CTX_new failed");
        goto err;
    }
    if (EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                 HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestVerifyInit failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestVerify failed");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Signature test: raw one-shot path (issue #79). Exercises the non-digest
 * EVP_PKEY_sign_init/EVP_PKEY_sign and EVP_PKEY_verify_init/EVP_PKEY_verify
 * interface — distinct from the EVP_DigestSign/Verify message path above.
 * Also confirms a context reused across two EVP_PKEY_sign calls keeps working,
 * matching the reused-context benchmark pattern that surfaced the bug.
 */
static int test_sig_raw_signverify(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[160];
    EVP_PKEY_CTX *gctx = NULL, *sctx = NULL, *vctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "hybrid raw sign/verify test message";
    size_t msglen = sizeof(msg) - 1;
    int ret = 0;

    snprintf(label, sizeof(label), "sig raw sign/verify %s", algname);
    TEST_START(label);

    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
            || EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Raw sign via EVP_PKEY_sign_init/EVP_PKEY_sign. */
    sctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (sctx == NULL || EVP_PKEY_sign_init(sctx) <= 0) {
        TEST_FAIL("EVP_PKEY_sign_init failed");
        goto err;
    }
    if (EVP_PKEY_sign(sctx, NULL, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("EVP_PKEY_sign size query failed");
        goto err;
    }
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }
    if (EVP_PKEY_sign(sctx, sig, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("EVP_PKEY_sign failed");
        goto err;
    }

    /* Raw verify via EVP_PKEY_verify_init/EVP_PKEY_verify. */
    vctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, HYBRID_TEST_PROPQ);
    if (vctx == NULL || EVP_PKEY_verify_init(vctx) <= 0) {
        TEST_FAIL("EVP_PKEY_verify_init failed");
        goto err;
    }
    if (EVP_PKEY_verify(vctx, sig, siglen, msg, msglen) <= 0) {
        TEST_FAIL("EVP_PKEY_verify failed");
        goto err;
    }

    /* Reuse the same signing context for a second signature (bench pattern). */
    siglen = 0;
    if (EVP_PKEY_sign(sctx, NULL, &siglen, msg, msglen) <= 0
            || EVP_PKEY_sign(sctx, sig, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("reused-context EVP_PKEY_sign failed");
        goto err;
    }
    if (EVP_PKEY_verify(vctx, sig, siglen, msg, msglen) <= 0) {
        TEST_FAIL("reused-context EVP_PKEY_verify failed");
        goto err;
    }

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Signature test: wrong message — sign, corrupt message, verify should fail.
 */
static int test_sig_wrong_message(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[128];
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "hybrid signature test message";
    const unsigned char bad[] = "hybrid signature WRONG message";
    size_t msglen = sizeof(msg) - 1;
    size_t badlen = sizeof(bad) - 1;
    int ret = 0;

    snprintf(label, sizeof(label), "sig wrong-message %s", algname);
    TEST_START(label);

    /* Generate keypair */
    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    /* Sign */
    sctx = EVP_MD_CTX_new();
    if (sctx == NULL) {
        TEST_FAIL("EVP_MD_CTX_new failed");
        goto err;
    }
    if (EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx,
                               HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestSignInit failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, NULL, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestSign size query failed");
        goto err;
    }
    sig = OPENSSL_malloc(siglen);
    if (sig == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, sig, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestSign failed");
        goto err;
    }

    /* Verify with wrong message — must fail */
    vctx = EVP_MD_CTX_new();
    if (vctx == NULL) {
        TEST_FAIL("EVP_MD_CTX_new failed");
        goto err;
    }
    if (EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                 HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestVerifyInit failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, bad, badlen) > 0) {
        TEST_FAIL("DigestVerify should have failed with wrong message");
        goto err;
    }

    /* Clear expected errors */
    ERR_clear_error();

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Signature test: empty message and "no default digest" (issue #46).
 *
 * A one-shot (pure) hybrid signature must sign and verify a zero-length message
 * with no digest selected (mdname == NULL, which is the only correct mode for a
 * non-prehash algorithm), and a signature over the empty message must not verify
 * against a non-empty message.
 */
static int test_sig_empty_message(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[128];
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char empty[1] = { 0 };   /* valid pointer, zero length */
    const unsigned char nonempty[] = "x";
    int ret = 0;

    snprintf(label, sizeof(label), "sig empty-message %s", algname);
    TEST_START(label);

    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    sctx = EVP_MD_CTX_new();
    if (sctx == NULL
        || EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx,
                                 HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestSignInit failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, NULL, &siglen, empty, 0) <= 0) {
        TEST_FAIL("DigestSign size query failed");
        goto err;
    }
    if ((sig = OPENSSL_malloc(siglen)) == NULL) {
        TEST_FAIL("malloc failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, sig, &siglen, empty, 0) <= 0) {
        TEST_FAIL("DigestSign over empty message failed");
        goto err;
    }

    vctx = EVP_MD_CTX_new();
    if (vctx == NULL
        || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                   HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestVerifyInit failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, empty, 0) <= 0) {
        TEST_FAIL("DigestVerify over empty message failed");
        goto err;
    }

    /* The empty-message signature must not verify a non-empty message. */
    EVP_MD_CTX_free(vctx);
    vctx = EVP_MD_CTX_new();
    if (vctx == NULL
        || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                   HYBRID_TEST_PROPQ, key, NULL) <= 0) {
        TEST_FAIL("DigestVerifyInit (2) failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, nonempty, sizeof(nonempty) - 1) > 0) {
        TEST_FAIL("empty-message signature verified a non-empty message");
        goto err;
    }
    ERR_clear_error();

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_free(key);
    return ret;
}

#ifdef HYBRID_HAVE_CTX_STR
/*
 * Signature test: per-operation context string (issue #46).
 *
 * A context string set on the hybrid signature must be forwarded to the PQ
 * component (which supports it) and NOT to the classical component (which does
 * not — forwarding it there would force a spurious failure). We prove both ends:
 * signing and verifying with the SAME context must succeed (so the classical
 * component clearly ran without the string, else init/sign would have failed),
 * and verifying with a DIFFERENT context must fail (so the string genuinely
 * reached the PQ component and changed its result).
 */
static int test_sig_context_string(OSSL_LIB_CTX *libctx, const char *algname)
{
    char label[128];
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "hybrid context-string test message";
    size_t msglen = sizeof(msg) - 1;
    OSSL_PARAM sp[2], vp[2];
    int ret = 0;

    snprintf(label, sizeof(label), "sig context-string %s", algname);
    TEST_START(label);

    sp[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)"ctx-A", 5);
    sp[1] = OSSL_PARAM_construct_end();
    vp[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)"ctx-B", 5);
    vp[1] = OSSL_PARAM_construct_end();

    gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, HYBRID_TEST_PROPQ);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0
        || EVP_PKEY_keygen(gctx, &key) <= 0) {
        TEST_FAIL("keygen failed");
        goto err;
    }

    sctx = EVP_MD_CTX_new();
    if (sctx == NULL
        || EVP_DigestSignInit_ex(sctx, NULL, NULL, libctx,
                                 HYBRID_TEST_PROPQ, key, sp) <= 0) {
        TEST_FAIL("DigestSignInit with context string failed");
        goto err;
    }
    if (EVP_DigestSign(sctx, NULL, &siglen, msg, msglen) <= 0
        || (sig = OPENSSL_malloc(siglen)) == NULL
        || EVP_DigestSign(sctx, sig, &siglen, msg, msglen) <= 0) {
        TEST_FAIL("DigestSign with context string failed");
        goto err;
    }

    /* Same context string -> verify succeeds. */
    vctx = EVP_MD_CTX_new();
    if (vctx == NULL
        || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                   HYBRID_TEST_PROPQ, key, sp) <= 0) {
        TEST_FAIL("DigestVerifyInit with matching context failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, msg, msglen) <= 0) {
        TEST_FAIL("verify with matching context string failed");
        goto err;
    }

    /* Different context string -> verify must fail (string reached the PQ half). */
    EVP_MD_CTX_free(vctx);
    vctx = EVP_MD_CTX_new();
    if (vctx == NULL
        || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, libctx,
                                   HYBRID_TEST_PROPQ, key, vp) <= 0) {
        TEST_FAIL("DigestVerifyInit with mismatched context failed");
        goto err;
    }
    if (EVP_DigestVerify(vctx, sig, siglen, msg, msglen) > 0) {
        TEST_FAIL("verify accepted a mismatched context string");
        goto err;
    }
    ERR_clear_error();

    TEST_PASS();
    ret = 1;

err:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_free(key);
    return ret;
}
#endif /* HYBRID_HAVE_CTX_STR */

/*
 * Cross `alg` against every standardized-PQ peer that serves it by name (or by
 * its older name, hybrid_test_renamed[]): the
 * peer encapsulates to the hybrid provider's key (components resolved with
 * comp_propq, NULL: unpinned) and, if `both`, the hybrid provider
 * encapsulates to the peer's. Sets std_peer / std_prop per peer. Returns how
 * many peers were crossed (0: none serves `alg`).
 */
static int cross_std_peers(OSSL_LIB_CTX *libctx, const HYBRID_TEST_LIST *peers,
                           const char *alg, const char *comp_propq, int both)
{
    int n = 0;

    for (size_t k = 0; k < peers->n; k++) {
        const char *peer_alg;

        std_peer = peers->name[k];
        peer_alg = peer_alg_name(libctx, alg,
                                 hybrid_test_propq(std_prop, std_peer, 0));
        if (peer_alg == NULL)
            continue;
        test_cross_encap_default_encaps(libctx, alg, peer_alg, comp_propq);
        if (both)
            test_cross_encap_hybrid_encaps(libctx, alg, peer_alg);
        n++;
    }
    return n;
}

int main(int argc, char **argv)
{
    HYBRID_TEST_LIST std_peers;
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *hybrid_prov = NULL, *dflt_prov = NULL;
    const char *modulepath;
    int exit_code = 1;

    /* The hybrid KEMs a standardized-PQ peer also serves by name (the default
     * provider's MLX groups on 3.5+, or e.g. oqsprovider's below), collected
     * from the master table at run time, once the role providers are loaded
     * (issue #78, #221). */
    const char *algorithms[HYBRID_KEM_ALG_COUNT];
    size_t nalgs = 0;

    /* Use OPENSSL_MODULES env or build dir */
    modulepath = getenv("OPENSSL_MODULES");

    printf("hybrid-provider interoperability tests\n");
    printf("======================================\n");

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        fprintf(stderr, "Failed to create library context\n");
        goto done;
    }

    /* Load default provider first */
    dflt_prov = OSSL_PROVIDER_load(libctx, HYBRID_TEST_PLATFORM);
    if (dflt_prov == NULL) {
        fprintf(stderr, "Failed to load default provider\n");
        ERR_print_errors_fp(stderr);
        goto done;
    }

    /* Set search path for hybrid provider if given */
    if (modulepath != NULL)
        OSSL_PROVIDER_set_default_search_path(libctx, modulepath);

    hybrid_prov = OSSL_PROVIDER_load(libctx, HYBRID_TEST_PROV);
    if (hybrid_prov == NULL) {
        fprintf(stderr, "Failed to load hybrid provider from %s\n",
                modulepath ? modulepath : "(default path)");
        ERR_print_errors_fp(stderr);
        goto done;
    }

    /* The standardized-PQ peers (the default provider by default) the MLX
     * groups are crossed against: required. */
    if (hybrid_test_roles_require(libctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD,
                                  "hybrid_interop_test", NULL) == 0) {
        ERR_print_errors_fp(stderr);
        goto done;
    }
    hybrid_test_roles_list(HYBRID_TEST_STD, &std_peers);
    for (size_t ti = 0; ti < HYBRID_KEM_ALG_COUNT; ti++) {
        const char *nm = hybrid_kem_table[ti].hybrid_name;

        if (!HYBRID_KEM_ROW_SERVABLE(ti) || HYBRID_KEM_ROW_C2PRI(ti))
            continue;               /* only raw-concat rows have a same-name peer */
        for (size_t k = 0; k < std_peers.n; k++) {
            char prop[HYBRID_TEST_PROPQ_MAX];

            if (peer_alg_name(libctx, nm,
                              hybrid_test_propq(prop, std_peers.name[k], 0))
                    != NULL) {
                algorithms[nalgs++] = nm;
                break;
            }
        }
    }

    printf("Providers loaded successfully.\n\n");

    /*
     * The CLAUDE.md baseline: when the default provider is a standardized-PQ
     * peer, every hybrid KEM it ships on this OpenSSL
     * (hybrid_default_builtin_kems[], version-gated; empty below 3.5) must be
     * among the rows crossed above. A peer that stops serving one, or a probe
     * that stops finding it, fails here instead of silently shrinking the run.
     */
    for (size_t k = 0; k < std_peers.n; k++) {
        if (strcmp(std_peers.name[k], HYBRID_TEST_PLATFORM) != 0)
            continue;
        for (size_t bi = 0; hybrid_default_builtin_kems[bi] != NULL; bi++) {
            const char *nm = hybrid_default_builtin_kems[bi];
            char label[HYBRID_TEST_LABEL_MAX];
            size_t i;

            snprintf(label, sizeof(label), "baseline row %s crossed", nm);
            TEST_START(label);
            for (i = 0; i < nalgs && strcmp(algorithms[i], nm) != 0; i++)
                ;
            if (i < nalgs)
                TEST_PASS();
            else
                TEST_FAIL("the default provider ships it, but no "
                          "standardized-PQ peer was found serving it");
        }
    }
    printf("\n");

    for (size_t i = 0; i < nalgs; i++) {
        const char *alg = algorithms[i];

        printf("[%s]\n", alg);
        test_self_consistency(libctx, alg, NULL);
        test_key_roundtrip(libctx, alg);
        if (cross_std_peers(libctx, &std_peers, alg, NULL, 1) == 0)
            printf("  cross-encap %s: SKIP (no standardized-PQ peer serves it)\n",
                   alg);
        test_kem_negative(libctx, alg);
        printf("\n");
    }

    /*
     * Optional: compose the ML-KEM component from each PQ source
     * (standardized-PQ providers and experimental peers, prov_util.h) that
     * ships its own ML-KEM, pinned by name. This exercises cross-provider
     * composition and proves that each source's ML-KEM interoperates with
     * every standardized-PQ peer's same-name hybrid. Skipped
     * (not failed) for a source that is absent or has no ML-KEM.
     */
    {
        HYBRID_TEST_LIST peers;

        hybrid_test_roles_list(HYBRID_TEST_STD | HYBRID_TEST_EXP, &peers);
        for (size_t p = 0; p < peers.n; p++) {
            OSSL_PROVIDER *prov = OSSL_PROVIDER_load(libctx, peers.name[p]);
            char comp_propq[HYBRID_TEST_PROPQ_MAX];

            hybrid_test_propq(comp_propq, peers.name[p], 1);
            if (prov != NULL && provider_has_mlkem(libctx, peers.name[p])) {
                printf("[%s ML-KEM composition]\n", peers.name[p]);
                for (size_t i = 0; i < nalgs; i++) {
                    test_self_consistency(libctx, algorithms[i], comp_propq);
                    cross_std_peers(libctx, &std_peers, algorithms[i],
                                    comp_propq, 0);
                }
                printf("\n");
            } else {
                printf("[%s ML-KEM composition] SKIPPED (no ML-KEM there)\n\n",
                       peers.name[p]);
                ERR_clear_error();
            }
            if (prov != NULL)
                OSSL_PROVIDER_unload(prov);
        }
    }

#ifdef HYBRID_COMPOSITE
    /*
     * Composite (LAMPS) ML-KEM family — the same generic KEM encaps/decaps tests
     * as the MLX builtins above, driven from the composite master table. Rolled in
     * here rather than kept in a bespoke composite_kem_prov_test.c; the key-file
     * (SPKI/PKCS8) round-trip that test also did lives with the other KEM
     * serialization coverage in hybrid_kem_encode_test. The experimental tier's PQ
     * half comes from the peer providers, loaded optionally; unavailable combos
     * self-skip.
     */
    {
        HYBRID_TEST_LIST peers;
        OSSL_PROVIDER *pp[HYBRID_TEST_LIST_MAX] = { NULL };
        size_t np;

        hybrid_test_roles_list(HYBRID_TEST_EXP, &peers);
        for (np = 0; np < peers.n; np++)
            pp[np] = OSSL_PROVIDER_load(libctx, peers.name[np]);
        ERR_clear_error();
        printf("[composite (LAMPS) ML-KEM]\n");
        for (size_t i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
            const COMPOSITE_INFO *info = &composite_kem_table[i];

            if (!composite_kem_available(libctx, info))
                continue;
            test_self_consistency(libctx, info->name, NULL);
            test_kem_negative(libctx, info->name);
        }
        while (np > 0)
            OSSL_PROVIDER_unload(pp[--np]);          /* NULL-safe */
        printf("\n");
    }
#endif

    /* --- Signature tests --- */
    {
        /* Hybrids over a standardized PQ base (ML-DSA, built into the default
         * provider on 3.5+), so these run without an experimental peer — collected from the master
         * sig table rather than relisted here (issue #78). */
        const char *sig_algorithms[HYBRID_SIG_ALG_COUNT];
        size_t nsigs = 0;

        for (size_t ti = 0; ti < HYBRID_SIG_ALG_COUNT; ti++)
            if (hybrid_sig_pq_is_default_builtin(ti))
                sig_algorithms[nsigs++] = hybrid_sig_table[ti].hybrid_name;

        for (size_t i = 0; i < nsigs; i++) {
            const char *alg = sig_algorithms[i];

            printf("[%s]\n", alg);
            test_sig_self_consistency(libctx, alg, NULL);
            test_sig_raw_signverify(libctx, alg);
            test_sig_wrong_message(libctx, alg);
            test_sig_empty_message(libctx, alg);
#ifdef HYBRID_HAVE_CTX_STR
            test_sig_context_string(libctx, alg);
#endif
            printf("\n");
        }

        /*
         * Optional: compose the ML-DSA component from each PQ source
         * (standardized-PQ providers and experimental peers, prov_util.h),
         * pinned by name. No standardized provider has hybrid signatures, so
         * there is no cross-provider interop to test (as there is for KEMs);
         * instead we verify that each source's ML-DSA composes and round-trips
         * (sign/verify) correctly. Skipped (not failed) for a source that is
         * absent or has no ML-DSA.
         */
        {
            HYBRID_TEST_LIST peers;

            hybrid_test_roles_list(HYBRID_TEST_STD | HYBRID_TEST_EXP, &peers);
            for (size_t p = 0; p < peers.n; p++) {
                OSSL_PROVIDER *prov = OSSL_PROVIDER_load(libctx, peers.name[p]);
                char comp_propq[HYBRID_TEST_PROPQ_MAX];
                EVP_SIGNATURE *probe;

                hybrid_test_propq(comp_propq, peers.name[p], 1);
                probe = (prov != NULL)
                    ? EVP_SIGNATURE_fetch(libctx, "MLDSA65", comp_propq + 1)
                    : NULL;

                if (probe != NULL) {
                    printf("[%s ML-DSA composition]\n", peers.name[p]);
                    for (size_t i = 0; i < nsigs; i++)
                        test_sig_self_consistency(libctx, sig_algorithms[i],
                                                  comp_propq);
                    printf("\n");
                } else {
                    printf("[%s ML-DSA composition] SKIPPED (unavailable)\n\n",
                           peers.name[p]);
                    ERR_clear_error();
                }
                EVP_SIGNATURE_free(probe);
                if (prov != NULL)
                    OSSL_PROVIDER_unload(prov);
            }
        }
    }

    printf("======================================\n");
    printf("Results: %d/%d passed, %d failed\n",
           pass_count, test_count, fail_count);

    exit_code = (fail_count == 0) ? 0 : 1;

done:
    OSSL_PROVIDER_unload(hybrid_prov);
    OSSL_PROVIDER_unload(dflt_prov);
    OSSL_LIB_CTX_free(libctx);
    return exit_code;
}
