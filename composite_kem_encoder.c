/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite ML-KEM (draft-ietf-lamps-pq-composite-kem-24) key encoders: SPKI and PKCS#8 (DER, PEM) and text. The
 * encoding itself is shared with the other composite family
 * (composite_encoder.c); this file gives that core its view of a
 * COMPOSITE_KEM_KEY and declares the dispatch tables.
 */
#include "composite_kem_prov.h"

static int composite_kem_view(const void *vkey, COMPOSITE_KEY_VIEW *v)
{
    const COMPOSITE_KEM_KEY *key = vkey;
    const COMPOSITE_KEM_INFO *info = key->info;

    v->name = info->name;
    v->oid = info->oid;
    v->pq_alg = info->pq_alg;
    v->trad_name = info->trad_group != NULL ? info->trad_group
                                            : info->trad_alg;
    v->pq_priv_param = info->pq_priv_param;
    v->pq = key->pq_key;
    v->trad = key->trad_key;
    v->has_pub = key->state >= COMPOSITE_KEM_HAVE_PUBKEY;
    v->has_priv = key->state >= COMPOSITE_KEM_HAVE_PRVKEY;
    v->pq_carries_pub = COMPOSITE_KEM_PQ_CARRIES_PUB(info);
    return 1;
}

/* Text form: the PQ private material the PKCS#8 form carries (the seed). */
static const COMPOSITE_ENC_FAMILY composite_kem_enc_family = { composite_kem_view, 1 };

int composite_kem_encode_pub_blob(COMPOSITE_KEM_KEY *key, unsigned char **out, size_t *outlen)
{
    COMPOSITE_KEY_VIEW v = { 0 };

    return composite_kem_view(key, &v) && composite_encode_pub_blob(&v, out, outlen);
}

int composite_kem_encode_priv_blob(COMPOSITE_KEM_KEY *key, unsigned char **out, size_t *outlen)
{
    COMPOSITE_KEY_VIEW v = { 0 };

    return composite_kem_view(key, &v) && composite_encode_priv_blob(&v, out, outlen);
}

COMPOSITE_ENCODER_TABLES(composite_kem, composite_kem_enc_family)
