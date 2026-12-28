/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) key encoders, one core for both families: composite
 * ML-DSA (RFC 10073) and composite ML-KEM (draft-ietf-lamps-pq-composite-kem-24).
 * Both use the same layout (no length prefix: component sizes are fixed per
 * OID), under the single composite OID:
 *   SPKI  = SEQUENCE { AlgorithmIdentifier{ compositeOID },
 *                      BIT STRING(pqPub || tradPub) }
 *   PKCS8 = pqPriv || tradPriv carried DIRECTLY as the privateKey OCTET STRING
 *           content (LAMPS single wrap; unlike the hybrid family's oqsprovider
 *           double OCTET STRING form). pqPriv is the row's pq_priv_param (the
 *           ML-DSA / ML-KEM seed for standardized rows). Our experimental
 *           tier, which no spec covers, inserts the PQ public key after it:
 *           pqPriv || pqPub || tradPriv.
 * Both families register the same dispatch tables (composite_common.h); the
 * key's row (COMPOSITE_INFO) carries everything the encoding needs.
 */
#include "composite_common.h"
#include "hybrid_prov.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <limits.h>
#include <string.h>

/* The [1] of ECPrivateKey's optional publicKey field (RFC 5915 sec. 3). */
#define ECPRIVKEY_PUB_TAG 1

/* The PQ component's raw public key. Fails if its length is not the size table's:
 * a composite key stores no lengths, so the decoders split at the table's sizes
 * and could not read it back. */
static int component_pq_pub(const COMPOSITE_KEY *key, unsigned char **buf,
                            size_t *len)
{
    if (!hybrid_component_raw_pub(key->pq_key, buf, len))
        return 0;
    if (hybrid_component_len_ok(key->info->name, key->pq_key, "public key",
                                *len, key->info->sizes->pq_pub))
        return 1;
    OPENSSL_free(*buf);
    *buf = NULL;
    return 0;
}

int composite_encode_pub_blob(const COMPOSITE_KEY *key, unsigned char **out,
                              size_t *outlen)
{
    unsigned char *pqbuf = NULL, *trbuf = NULL, *buf = NULL;
    size_t pqlen = 0, trlen = 0;
    int ret = 0;

    if (key->state < COMPOSITE_HAVE_PUBKEY)
        return 0;
    if (!component_pq_pub(key, &pqbuf, &pqlen)
            || !hybrid_component_raw_pub(key->trad_key, &trbuf, &trlen))
        goto end;
    if ((buf = OPENSSL_malloc(pqlen + trlen)) == NULL)
        goto end;
    memcpy(buf, pqbuf, pqlen);              /* PQ first, then classical */
    memcpy(buf + pqlen, trbuf, trlen);
    *out = buf;
    *outlen = pqlen + trlen;
    buf = NULL;
    ret = 1;
end:
    OPENSSL_free(pqbuf);
    OPENSSL_free(trbuf);
    OPENSSL_free(buf);
    return ret;
}

/* X509_PUBKEY = AlgorithmIdentifier(compositeOID) + BIT STRING(pub blob). */
static X509_PUBKEY *key_to_x509_pubkey(const COMPOSITE_KEY *key)
{
    X509_PUBKEY *xpk = NULL;
    ASN1_OBJECT *oid = NULL;
    unsigned char *blob = NULL;
    size_t bloblen = 0;

    if (key->info->oid == NULL
            || (oid = OBJ_txt2obj(key->info->oid, 1)) == NULL
            || !composite_encode_pub_blob(key, &blob, &bloblen)
            || (xpk = X509_PUBKEY_new()) == NULL)
        goto err;
    if (!X509_PUBKEY_set0_param(xpk, oid, V_ASN1_UNDEF, NULL, blob,
                                (int)bloblen))
        goto err;
    return xpk;                            /* oid + blob owned by xpk */
err:
    ASN1_OBJECT_free(oid);
    OPENSSL_free(blob);
    X509_PUBKEY_free(xpk);
    return NULL;
}

/* 1 if `der`, an ECPrivateKey (RFC 5915), has no publicKey field; 0 if it has one
 * or is malformed. */
static int ec_priv_omits_pub(const unsigned char *der, size_t len)
{
    const unsigned char *p = der, *end;
    long n;
    int tag, cls;

    if (len > LONG_MAX
            || ASN1_get_object(&p, &n, &tag, &cls, (long)len) != V_ASN1_CONSTRUCTED
            || cls != V_ASN1_UNIVERSAL || tag != V_ASN1_SEQUENCE)
        return 0;
    for (end = p + n; p < end; p += n)
        if ((ASN1_get_object(&p, &n, &tag, &cls, end - p) & 0x81) != 0
                || (cls == V_ASN1_CONTEXT_SPECIFIC && tag == ECPRIVKEY_PUB_TAG))
            return 0;                       /* 0x80: error, 0x01: no length */
    return p == end;
}

/*
 * The classical component's private key as the composite stores it: raw or DER,
 * as hybrid_component_priv() decides. An EC key must not contain the public key:
 * the composite specs define a single encoding, "ECPrivateKey ... but without
 * the 'publicKey' field" (RFC 10073 sec. 4;
 * draft-ietf-lamps-pq-composite-kem-24, "Serialization", ECDH). OpenSSL writes
 * the field by default for a generated key, so it is switched off on a
 * duplicate, leaving the component key itself unchanged. A provider that has no
 * such switch, or ignores it, may still write the field: then this fails.
 */
static int trad_priv(const COMPOSITE_KEY *key, unsigned char **buf, size_t *len)
{
    const char *alg = composite_trad_keytype(key->info);
    EVP_PKEY *nopub = NULL;
    int ok;

    if (strcmp(alg, "EC") != 0)
        return hybrid_component_priv(key->trad_key, alg, buf, len);
    if (OSSL_PARAM_locate_const(EVP_PKEY_settable_params(key->trad_key),
                                OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC) != NULL
            && ((nopub = EVP_PKEY_dup(key->trad_key)) == NULL
                || !EVP_PKEY_set_int_param(nopub,
                                           OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
                                           0))) {
        EVP_PKEY_free(nopub);
        return hybrid_component_priv_failed(key->trad_key,
                                            "cannot leave out its public key");
    }
    ok = hybrid_component_priv(nopub != NULL ? nopub : key->trad_key, alg, buf,
                               len);
    EVP_PKEY_free(nopub);
    if (ok && !ec_priv_omits_pub(*buf, *len)) {
        OPENSSL_clear_free(*buf, *len);
        *buf = NULL;
        return hybrid_component_priv_failed(key->trad_key,
                                            "its encoding contains the public "
                                            "key, which composites must not");
    }
    return ok;
}

/* PQ private material: the param named by the row (the ML-DSA / ML-KEM seed
 * for standardized combos, the raw private key for experimental). No ML-DSA
 * or ML-KEM assumption. */
static int component_pq_priv(EVP_PKEY *pq, const char *param,
                             unsigned char **buf, size_t *len)
{
    size_t n = 0;

    if (EVP_PKEY_get_octet_string_param(pq, param, NULL, 0, &n) <= 0 || n == 0) {
        /* e.g. a standardized combo whose ML-DSA / ML-KEM comes from a
         * provider that keeps no seed: pin a seed-capable one (#225). */
        ERR_raise_data(ERR_LIB_PROV, PROV_R_MISSING_KEY,
                       "composite: the PQ component's provider exports no "
                       "\"%s\"", param);
        return 0;
    }
    if ((*buf = OPENSSL_malloc(n)) == NULL
            || EVP_PKEY_get_octet_string_param(pq, param, *buf, n, len) <= 0) {
        OPENSSL_clear_free(*buf, n);
        *buf = NULL;
        return 0;
    }
    return 1;
}

int composite_encode_priv_blob(const COMPOSITE_KEY *key, unsigned char **out,
                               size_t *outlen)
{
    unsigned char *pqbuf = NULL, *pqpub = NULL, *trbuf = NULL, *buf = NULL;
    size_t pqlen = 0, pqpublen = 0, trlen = 0, total = 0;
    int ret = 0;

    if (key->state < COMPOSITE_HAVE_PRVKEY)
        return 0;
    /* The private key's length must be the table's too: see component_pq_pub. */
    if (!component_pq_priv(key->pq_key, key->info->pq_priv_param, &pqbuf, &pqlen)
            || !hybrid_component_len_ok(key->info->name, key->pq_key,
                                        "private key", pqlen,
                                        key->info->sizes->pq_priv)
            || !trad_priv(key, &trbuf, &trlen))
        goto end;
    /* The experimental tier appends the PQ raw public key:
     * pqPriv || pqPub || tradPriv; the decoders split symmetrically. */
    if (COMPOSITE_PQ_CARRIES_PUB(key->info)
            && !component_pq_pub(key, &pqpub, &pqpublen))
        goto end;
    total = pqlen + pqpublen + trlen;
    if ((buf = OPENSSL_malloc(total)) == NULL)
        goto end;
    memcpy(buf, pqbuf, pqlen);
    if (pqpublen != 0)                       /* NULL when the tier omits pqPub */
        memcpy(buf + pqlen, pqpub, pqpublen);
    memcpy(buf + pqlen + pqpublen, trbuf, trlen);
    *out = buf;
    *outlen = total;
    buf = NULL;
    ret = 1;
end:
    OPENSSL_clear_free(pqbuf, pqlen);
    OPENSSL_free(pqpub);                    /* public: no secret to cleanse */
    OPENSSL_clear_free(trbuf, trlen);
    OPENSSL_clear_free(buf, total);
    return ret;
}

static PKCS8_PRIV_KEY_INFO *key_to_p8info(const COMPOSITE_KEY *key)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    ASN1_OBJECT *oid = NULL;
    unsigned char *blob = NULL;
    size_t bloblen = 0;

    if (key->info->oid == NULL
            || (oid = OBJ_txt2obj(key->info->oid, 1)) == NULL
            || !composite_encode_priv_blob(key, &blob, &bloblen)
            || (p8 = PKCS8_PRIV_KEY_INFO_new()) == NULL)
        goto err;
    /* Transfers ownership of oid and blob to p8. */
    if (!PKCS8_pkey_set0(p8, oid, 0, V_ASN1_UNDEF, NULL, blob, (int)bloblen))
        goto err;
    return p8;
err:
    ASN1_OBJECT_free(oid);
    OPENSSL_clear_free(blob, bloblen);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return NULL;
}

/* --- Encoders (context and plumbing: hybrid_encoder.c) --- */

/* The argument checks every encode entry point makes; 0: nothing written. */
static int enc_args(const HYBRID_ENC_CTX *ctx, OSSL_CORE_BIO *cout,
                    const COMPOSITE_KEY *key)
{
    return HYBRID_ARG(ctx) && HYBRID_ARG(key) && HYBRID_ARG(cout);
}

static int encode_spki(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                       int selection, int pem)
{
    HYBRID_ENC_CTX *ctx = vctx;
    const COMPOSITE_KEY *key = vkey;
    X509_PUBKEY *xpk = NULL;
    BIO *mem = NULL;
    int ret = 0;

    if (!enc_args(ctx, cout, key))
        return 0;
    if (key->state < COMPOSITE_HAVE_PUBKEY) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "encoder: key has no public key");
        return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0
            || ctx->bio_write_ex == NULL)
        return 0;
    if ((mem = BIO_new(BIO_s_mem())) == NULL
            || (xpk = key_to_x509_pubkey(key)) == NULL)
        goto end;
    if ((pem ? PEM_write_bio_X509_PUBKEY(mem, xpk)
             : i2d_X509_PUBKEY_bio(mem, xpk)) <= 0)
        goto end;
    ret = hybrid_enc_write_out(ctx, cout, mem);
end:
    X509_PUBKEY_free(xpk);
    BIO_free(mem);
    return ret;
}

static int encode_pkcs8(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                        int selection, int pem)
{
    HYBRID_ENC_CTX *ctx = vctx;
    const COMPOSITE_KEY *key = vkey;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    BIO *mem = NULL;
    int ret = 0;

    if (!enc_args(ctx, cout, key))
        return 0;
    if (key->state < COMPOSITE_HAVE_PRVKEY) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "encoder: key has no private key");
        return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0
            || ctx->bio_write_ex == NULL)
        return 0;
    if ((mem = BIO_new(BIO_s_mem())) == NULL
            || (p8 = key_to_p8info(key)) == NULL)
        goto end;
    if ((pem ? PEM_write_bio_PKCS8_PRIV_KEY_INFO(mem, p8)
             : i2d_PKCS8_PRIV_KEY_INFO_bio(mem, p8)) <= 0)
        goto end;
    ret = hybrid_enc_write_out(ctx, cout, mem);
end:
    PKCS8_PRIV_KEY_INFO_free(p8);
    BIO_free(mem);
    return ret;
}

static int enc_spki_der(void *vctx, OSSL_CORE_BIO *cout, const void *key,
                           const OSSL_PARAM key_abstract[], int selection,
                           OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    return encode_spki(vctx, cout, key, selection, 0);
}

static int enc_spki_pem(void *vctx, OSSL_CORE_BIO *cout, const void *key,
                           const OSSL_PARAM key_abstract[], int selection,
                           OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    return encode_spki(vctx, cout, key, selection, 1);
}

static int enc_pkcs8_der(void *vctx, OSSL_CORE_BIO *cout, const void *key,
                            const OSSL_PARAM key_abstract[], int selection,
                            OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    return encode_pkcs8(vctx, cout, key, selection, 0);
}

static int enc_pkcs8_pem(void *vctx, OSSL_CORE_BIO *cout, const void *key,
                            const OSSL_PARAM key_abstract[], int selection,
                            OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    return encode_pkcs8(vctx, cout, key, selection, 1);
}

/* --- Human-readable text encoder (openssl pkey -text) --- */

static int enc_text(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                       const OSSL_PARAM key_abstract[], int selection,
                       OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    HYBRID_ENC_CTX *ctx = vctx;
    const COMPOSITE_KEY *key = vkey;
    const COMPOSITE_INFO *info;
    BIO *mem = NULL;
    unsigned char *pqbuf = NULL, *trbuf = NULL;
    size_t pqlen = 0, trlen = 0;
    int priv, ret = 0;

    if (!enc_args(ctx, cout, key) || ctx->bio_write_ex == NULL)
        return 0;
    info = key->info;
    priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
           && key->state >= COMPOSITE_HAVE_PRVKEY;

    /* Component material, PQ then classical (the composite concatenation
     * order). A KEM's PQ private half shows as its PKCS#8 material (the
     * seed), a signature's as the PQ component's raw private key: each
     * family's form before the encoders were shared. */
    if (priv) {
        if (!component_pq_priv(key->pq_key,
                               info->family == COMPOSITE_FAMILY_KEM
                                   ? info->pq_priv_param
                                   : OSSL_PKEY_PARAM_PRIV_KEY, &pqbuf, &pqlen)
            || !trad_priv(key, &trbuf, &trlen))
            goto end;
    } else if (key->state < COMPOSITE_HAVE_PUBKEY
            || !hybrid_component_raw_pub(key->pq_key, &pqbuf, &pqlen)
            || !hybrid_component_raw_pub(key->trad_key, &trbuf, &trlen)) {
        goto end;
    }

    if ((mem = BIO_new(BIO_s_mem())) == NULL
        || BIO_printf(mem, "%s composite %s key:\n", info->name,
                      priv ? "private" : "public") <= 0
        || !hybrid_enc_text_block(mem, info->pq_alg, pqbuf, pqlen)
        || !hybrid_enc_text_block(mem, info->trad_group != NULL
                                       ? info->trad_group : info->trad_alg,
                                  trbuf, trlen))
        goto end;
    ret = hybrid_enc_write_out(ctx, cout, mem);
end:
    OPENSSL_clear_free(pqbuf, pqlen);
    OPENSSL_clear_free(trbuf, trlen);
    BIO_free(mem);
    return ret;
}

/* --- Dispatch tables, one set for both families --- */

HYBRID_ENCODER_TABLE(composite_spki_der, enc_spki_der, pub);
HYBRID_ENCODER_TABLE(composite_spki_pem, enc_spki_pem, pub);
HYBRID_ENCODER_TABLE(composite_pkcs8_der, enc_pkcs8_der, priv);
HYBRID_ENCODER_TABLE(composite_pkcs8_pem, enc_pkcs8_pem, priv);
HYBRID_ENCODER_TABLE(composite_text, enc_text, text);
