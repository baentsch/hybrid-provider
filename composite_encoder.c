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
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <string.h>

int composite_encode_pub_blob(const COMPOSITE_KEY *key, unsigned char **out,
                              size_t *outlen)
{
    unsigned char *pqbuf = NULL, *trbuf = NULL, *buf = NULL;
    size_t pqlen = 0, trlen = 0;
    int ret = 0;

    if (key->state < COMPOSITE_HAVE_PUBKEY)
        return 0;
    if (!hybrid_component_raw_pub(key->pq_key, &pqbuf, &pqlen)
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

/* One classical private component: raw for raw-key types (Ed, X), else i2d DER. */
static int component_priv(EVP_PKEY *pkey, unsigned char **buf, size_t *len)
{
    size_t n = 0;
    unsigned char *der = NULL;
    int dlen;

    if (EVP_PKEY_get_raw_private_key(pkey, NULL, &n) > 0 && n > 0) {
        if ((*buf = OPENSSL_malloc(n)) == NULL
                || EVP_PKEY_get_raw_private_key(pkey, *buf, &n) <= 0) {
            OPENSSL_clear_free(*buf, n);
            *buf = NULL;
            return 0;
        }
        *len = n;
        return 1;
    }
    ERR_clear_error();
    if ((dlen = i2d_PrivateKey(pkey, &der)) <= 0)
        return 0;
    *buf = der;
    *len = (size_t)dlen;
    return 1;
}

/* PQ private material: the param named by the row (the ML-DSA / ML-KEM seed
 * for standardized combos, the raw private key for experimental). No ML-DSA
 * or ML-KEM assumption. */
static int component_pq_priv(EVP_PKEY *pq, const char *param,
                             unsigned char **buf, size_t *len)
{
    size_t n = 0;

    if (EVP_PKEY_get_octet_string_param(pq, param, NULL, 0, &n) <= 0 || n == 0)
        return 0;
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
    if (!component_pq_priv(key->pq_key, key->info->pq_priv_param, &pqbuf, &pqlen)
            || !component_priv(key->trad_key, &trbuf, &trlen))
        goto end;
    /* The experimental tier appends the PQ raw public key:
     * pqPriv || pqPub || tradPriv; the decoders split symmetrically. */
    if (COMPOSITE_PQ_CARRIES_PUB(key->info)
            && !hybrid_component_raw_pub(key->pq_key, &pqpub, &pqpublen))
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

/* --- Encoder context --- */

typedef struct {
    OSSL_LIB_CTX *libctx;
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex;
} COMPOSITE_ENC_CTX;

static void *enc_newctx(void *provctx)
{
    HYBRID_PROV_CTX *pctx = provctx;
    COMPOSITE_ENC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx != NULL && pctx != NULL) {
        ctx->libctx = pctx->libctx;
        ctx->bio_write_ex = pctx->bio_write_ex;
    }
    return ctx;
}

static void enc_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static int enc_does_selection_pub(void *provctx, int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
}

static int enc_does_selection_priv(void *provctx, int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
}

static int enc_does_selection_text(void *provctx, int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0;
}

/* Copy |mem|'s contents to the core BIO; 1 iff all of it was written. */
static int write_out(const COMPOSITE_ENC_CTX *ctx, OSSL_CORE_BIO *cout,
                     BIO *mem)
{
    char *data = NULL;
    long datalen = BIO_get_mem_data(mem, &data);
    size_t written = 0;

    return datalen > 0
           && ctx->bio_write_ex(cout, data, (size_t)datalen, &written)
           && written == (size_t)datalen;
}

/* The argument checks every encode entry point makes; 0: nothing written. */
static int enc_args(const COMPOSITE_ENC_CTX *ctx, OSSL_CORE_BIO *cout,
                    const COMPOSITE_KEY *key)
{
    return HYBRID_ARG(ctx) && HYBRID_ARG(key) && HYBRID_ARG(cout);
}

static int encode_spki(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                       int selection, int pem)
{
    COMPOSITE_ENC_CTX *ctx = vctx;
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
    ret = write_out(ctx, cout, mem);
end:
    X509_PUBKEY_free(xpk);
    BIO_free(mem);
    return ret;
}

static int encode_pkcs8(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                        int selection, int pem)
{
    COMPOSITE_ENC_CTX *ctx = vctx;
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
    ret = write_out(ctx, cout, mem);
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

static int text_block(BIO *mem, const char *label, const unsigned char *buf,
                      size_t len)
{
    return BIO_printf(mem, "%s key material:\n", label) > 0
           && ASN1_buf_print(mem, buf, len, 4) > 0;
}

static int enc_text(void *vctx, OSSL_CORE_BIO *cout, const void *vkey,
                       const OSSL_PARAM key_abstract[], int selection,
                       OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    COMPOSITE_ENC_CTX *ctx = vctx;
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
        if (!(info->family == COMPOSITE_FAMILY_KEM
                  ? component_pq_priv(key->pq_key, info->pq_priv_param,
                                      &pqbuf, &pqlen)
                  : component_priv(key->pq_key, &pqbuf, &pqlen))
            || !component_priv(key->trad_key, &trbuf, &trlen))
            goto end;
    } else if (key->state < COMPOSITE_HAVE_PUBKEY
            || !hybrid_component_raw_pub(key->pq_key, &pqbuf, &pqlen)
            || !hybrid_component_raw_pub(key->trad_key, &trbuf, &trlen)) {
        goto end;
    }

    if ((mem = BIO_new(BIO_s_mem())) == NULL
        || BIO_printf(mem, "%s composite %s key:\n", info->name,
                      priv ? "private" : "public") <= 0
        || !text_block(mem, info->pq_alg, pqbuf, pqlen)
        || !text_block(mem, info->trad_group != NULL ? info->trad_group
                                                     : info->trad_alg,
                       trbuf, trlen))
        goto end;
    ret = write_out(ctx, cout, mem);
end:
    OPENSSL_clear_free(pqbuf, pqlen);
    OPENSSL_clear_free(trbuf, trlen);
    BIO_free(mem);
    return ret;
}

/* --- Dispatch tables, one set for both families --- */

#define COMPOSITE_ENCODER_TABLE(kind, sel)                                    \
    const OSSL_DISPATCH composite_##kind##_encoder_functions[] = {           \
        { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))enc_newctx },             \
        { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))enc_freectx },           \
        { OSSL_FUNC_ENCODER_DOES_SELECTION,                                   \
          (void (*)(void))enc_does_selection_##sel },                         \
        { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))enc_##kind },             \
        { 0, NULL }                                                           \
    };
COMPOSITE_ENCODER_TABLE(spki_der, pub)
COMPOSITE_ENCODER_TABLE(spki_pem, pub)
COMPOSITE_ENCODER_TABLE(pkcs8_der, priv)
COMPOSITE_ENCODER_TABLE(pkcs8_pem, priv)
COMPOSITE_ENCODER_TABLE(text, text)
#undef COMPOSITE_ENCODER_TABLE
