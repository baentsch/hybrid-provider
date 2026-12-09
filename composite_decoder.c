/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) key decoders, both families (issue #6): DER
 * SubjectPublicKeyInfo / PKCS#8 -> composite key, the inverse of
 * composite_encoder.c. Reads the structure, finds the row whose OID matches
 * the AlgorithmIdentifier (composite_info_for_oid), and rebuilds both
 * components from the raw concatenation, which the keymgmt splits at the
 * row's constant sizes. Lets us consume composite keys we (or a real peer)
 * wrote. The decoder context, selection predicates and hand-back are the
 * hybrid decoders' (hybrid_prov.h).
 *
 * Uses only OpenSSL's public ASN.1/X.509 API. The SPKI is parsed by the shared
 * hybrid_spki_parse() (a non-eager SubjectPublicKeyInfo parser) rather than
 * d2i_X509_PUBKEY(), whose eager key decode would recurse into this decoder and
 * crash on the certificate-write round-trip — no internal headers, same rule as
 * the hybrid family.
 */
#include "composite_common.h"
#include "hybrid_prov.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/err.h>

/* Hand the decoded key back as an object reference (keymgmt LOAD takes it;
 * the caller frees it if not). */
static int handback(COMPOSITE_KEY **key, OSSL_CALLBACK *data_cb, void *cbarg)
{
    return hybrid_dec_handback(key, sizeof(*key), (*key)->info->name,
                               data_cb, cbarg);
}

/* The row carrying |oid|, unless this instance has withdrawn it
 * (hybrid_is_ceded): see hybrid_decoder.c variant_for_oid. */
static const COMPOSITE_INFO *served_info_for_oid(void *provctx,
                                                 const char *oid)
{
    const COMPOSITE_INFO *info = composite_info_for_oid(oid);

    return info == NULL || hybrid_is_ceded(provctx, info->name) ? NULL : info;
}

/* --- SubjectPublicKeyInfo decoder --- */

static int decode_spki(void *vctx, OSSL_CORE_BIO *cin, int selection,
                       OSSL_CALLBACK *data_cb, void *data_cbarg,
                       OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    HYBRID_DEC_CTX *ctx = vctx;
    unsigned char *der = NULL;
    const unsigned char *pk = NULL;
    size_t derlen = 0;
    void *spki = NULL;
    const ASN1_OBJECT *alg_oid = NULL;
    const COMPOSITE_INFO *info;
    int pklen = 0, ret = 1;                /* default: not ours, continue chain */
    char oidbuf[HYBRID_OID_TXT_MAX];
    COMPOSITE_KEY *key = NULL;

    if (!HYBRID_ARG(ctx) || !HYBRID_ARG(cin) || !HYBRID_ARG(data_cb))
        return 0;
    if (!hybrid_dec_read_all(ctx->bio_read_ex, cin, &der, &derlen)
        || derlen == 0)
        goto end;
    if ((spki = hybrid_spki_parse(der, derlen, &alg_oid, &pk, &pklen)) == NULL)
        goto end;
    if (alg_oid == NULL
            || OBJ_obj2txt(oidbuf, sizeof(oidbuf), alg_oid, 1) <= 0)
        goto end;
    if ((info = served_info_for_oid(ctx->provctx, oidbuf)) == NULL)
        goto end;                          /* OID not ours; continue chain */

    /* From here the OID is a composite one we own, so a failure is a real error
     * for this key (not a "let another decoder try" decline): raise a message so
     * the user learns why an otherwise-recognized composite key did not load. */
    if ((key = composite_key_new(ctx->provctx, info)) == NULL) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "composite decode: cannot instantiate %s", oidbuf);
        ret = 0;
        goto end;
    }
    if (pklen <= 0
            || !composite_key_load_pub_blob(key, pk, (size_t)pklen)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "composite decode: malformed %s public key", oidbuf);
        ret = 0;
        goto end;
    }
    ret = handback(&key, data_cb, data_cbarg);
end:
    composite_key_free(key);
    hybrid_spki_free(spki);
    OPENSSL_clear_free(der, derlen);
    return ret;
}

/* --- PKCS#8 (PrivateKeyInfo) decoder --- */

static int decode_p8(void *vctx, OSSL_CORE_BIO *cin, int selection,
                     OSSL_CALLBACK *data_cb, void *data_cbarg,
                     OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    HYBRID_DEC_CTX *ctx = vctx;
    unsigned char *der = NULL;
    const unsigned char *p, *priv = NULL;
    size_t derlen = 0;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    const ASN1_OBJECT *alg_oid = NULL;
    const COMPOSITE_INFO *info;
    int privlen = 0, ret = 1;
    char oidbuf[HYBRID_OID_TXT_MAX];
    COMPOSITE_KEY *key = NULL;

    if (!HYBRID_ARG(ctx) || !HYBRID_ARG(cin) || !HYBRID_ARG(data_cb))
        return 0;
    if (!hybrid_dec_read_all(ctx->bio_read_ex, cin, &der, &derlen)
        || derlen == 0)
        goto end;
    p = der;
    if ((p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)derlen)) == NULL) {
        ERR_clear_error();
        goto end;
    }
    /* privateKey OCTET STRING content = the raw composite blob (single-wrap). */
    if (!PKCS8_pkey_get0(&alg_oid, &priv, &privlen, NULL, p8)
            || OBJ_obj2txt(oidbuf, sizeof(oidbuf), alg_oid, 1) <= 0)
        goto end;
    if ((info = served_info_for_oid(ctx->provctx, oidbuf)) == NULL)
        goto end;

    if ((key = composite_key_new(ctx->provctx, info)) == NULL
            || privlen <= 0
            || !composite_key_load_prv_blob(key, priv, (size_t)privlen)) {
        ret = 0;
        goto end;
    }
    ret = handback(&key, data_cb, data_cbarg);
end:
    composite_key_free(key);
    PKCS8_PRIV_KEY_INFO_free(p8);
    OPENSSL_clear_free(der, derlen);
    return ret;
}

const OSSL_DISPATCH composite_spki_der_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))hybrid_dec_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))hybrid_dec_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION,
      (void (*)(void))hybrid_dec_does_selection_pub },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))decode_spki },
    { 0, NULL }
};

const OSSL_DISPATCH composite_pkcs8_der_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))hybrid_dec_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))hybrid_dec_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION,
      (void (*)(void))hybrid_dec_does_selection_priv },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))decode_p8 },
    { 0, NULL }
};
