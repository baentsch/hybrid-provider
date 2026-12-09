/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Helpers shared by the two composite families (signatures,
 * composite_sig_prov.h; KEMs, composite_kem_prov.h). Built only with -DHYBRID_COMPOSITE: the hybrid
 * families do not use them.
 */
#ifndef HYBRID_COMPOSITE_COMMON_H
#define HYBRID_COMPOSITE_COMMON_H

#include <stddef.h>
#include <openssl/types.h>
#include <openssl/core_dispatch.h>

/*
 * An EC public key on |group| from its raw point, which must be uncompressed
 * (0x04 || X || Y): the encoding RFC 10073 (composite ML-DSA) and
 * draft-ietf-lamps-pq-composite-kem both require (sec. 4, Serialization).
 * Return NULL (error raised) for any other form or an invalid point.
 * Defined in composite_sig_keymgmt.c.
 */
EVP_PKEY *composite_component_ec_pub(OSSL_LIB_CTX *libctx, const char *propq,
                                     const char *group,
                                     const unsigned char *pub, size_t len);

/*
 * Key encoders shared by both families (composite_encoder.c). Both specs
 * serialize the PQ half first (RFC 10073 §4,
 * draft-ietf-lamps-pq-composite-kem-24 §4; carried in X.509/PKIX per §5):
 * the SPKI BIT STRING is pqPub || tradPub and the PKCS#8 privateKey OCTET
 * STRING is pqPriv || tradPriv (pqPriv = the ML-DSA / ML-KEM seed), under
 * the composite OID. Our experimental tier, which no spec covers, also
 * carries the PQ public key: pqPriv || pqPub || tradPriv. A family supplies
 * a view of its key and declares its dispatch tables with
 * COMPOSITE_ENCODER_TABLES.
 */
typedef struct {
    const char *name;           /* registered algorithm name               */
    const char *oid;            /* composite OID; NULL = no standalone form */
    const char *pq_alg;         /* PQ component name, for the text form     */
    const char *trad_name;      /* EC group, else the classical algorithm   */
    const char *pq_priv_param;  /* param holding the PQ private material    */
    EVP_PKEY *pq, *trad;
    int has_pub, has_priv;      /* public / private material present        */
    int pq_carries_pub;         /* PKCS#8 holds pqPriv || pqPub (exp. tier) */
} COMPOSITE_KEY_VIEW;

typedef struct {
    /* Fill |v| from one of the family's keys; 0 if |key| is not usable. */
    int (*view)(const void *key, COMPOSITE_KEY_VIEW *v);
    /* Text form's PQ private material: the row's pq_priv_param (the seed)
     * when 1, the PQ component's raw private key when 0. */
    int text_pq_priv_param;
} COMPOSITE_ENC_FAMILY;

int composite_encode_pub_blob(const COMPOSITE_KEY_VIEW *v, unsigned char **out,
                              size_t *outlen);
int composite_encode_priv_blob(const COMPOSITE_KEY_VIEW *v, unsigned char **out,
                               size_t *outlen);

void *composite_enc_newctx(void *provctx, const COMPOSITE_ENC_FAMILY *fam);
OSSL_FUNC_encoder_freectx_fn composite_enc_freectx;
OSSL_FUNC_encoder_does_selection_fn composite_enc_does_selection_pub;
OSSL_FUNC_encoder_does_selection_fn composite_enc_does_selection_priv;
OSSL_FUNC_encoder_does_selection_fn composite_enc_does_selection_text;
OSSL_FUNC_encoder_encode_fn composite_enc_spki_der;
OSSL_FUNC_encoder_encode_fn composite_enc_spki_pem;
OSSL_FUNC_encoder_encode_fn composite_enc_pkcs8_der;
OSSL_FUNC_encoder_encode_fn composite_enc_pkcs8_pem;
OSSL_FUNC_encoder_encode_fn composite_enc_text;

/* One family's SPKI/PKCS#8 (DER, PEM) and text encoder dispatch tables,
 * <fam>_{spki,pkcs8}_{der,pem}_encoder_functions and
 * <fam>_text_encoder_functions, bound to its COMPOSITE_ENC_FAMILY. */
#define COMPOSITE_ENCODER_TABLE(fam, kind, sel)                               \
    const OSSL_DISPATCH fam##_##kind##_encoder_functions[] = {               \
        { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))fam##_enc_newctx },      \
        { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))composite_enc_freectx }, \
        { OSSL_FUNC_ENCODER_DOES_SELECTION,                                   \
          (void (*)(void))composite_enc_does_selection_##sel },               \
        { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))composite_enc_##kind },   \
        { 0, NULL }                                                           \
    };
#define COMPOSITE_ENCODER_TABLES(fam, family)                                 \
    static void *fam##_enc_newctx(void *provctx)                             \
    {                                                                         \
        return composite_enc_newctx(provctx, &(family));                     \
    }                                                                         \
    COMPOSITE_ENCODER_TABLE(fam, spki_der, pub)                               \
    COMPOSITE_ENCODER_TABLE(fam, spki_pem, pub)                               \
    COMPOSITE_ENCODER_TABLE(fam, pkcs8_der, priv)                             \
    COMPOSITE_ENCODER_TABLE(fam, pkcs8_pem, priv)                             \
    COMPOSITE_ENCODER_TABLE(fam, text, text)

#endif /* HYBRID_COMPOSITE_COMMON_H */
