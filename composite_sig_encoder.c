/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite ML-DSA (RFC 10073) key encoders: SPKI and PKCS#8 (DER, PEM) and text. The
 * encoding itself is shared with the other composite family
 * (composite_encoder.c); this file gives that core its view of a
 * COMPOSITE_SIG_KEY and declares the dispatch tables.
 */
#include "composite_sig_prov.h"

static int composite_sig_view(const void *vkey, COMPOSITE_KEY_VIEW *v)
{
    const COMPOSITE_SIG_KEY *key = vkey;
    const COMPOSITE_SIG_INFO *info = key->info;

    v->name = info->name;
    v->oid = info->oid;
    v->pq_alg = info->pq_alg;
    v->trad_name = info->trad_group != NULL ? info->trad_group
                                            : info->trad_alg;
    v->pq_priv_param = info->pq_priv_param;
    v->pq = key->pq_key;
    v->trad = key->trad_key;
    v->has_pub = key->state >= COMPOSITE_SIG_HAVE_PUBKEY;
    v->has_priv = key->state >= COMPOSITE_SIG_HAVE_PRVKEY;
    v->pq_carries_pub = COMPOSITE_SIG_PQ_CARRIES_PUB(info);
    return 1;
}

/* Text form: the PQ component's raw private key. */
static const COMPOSITE_ENC_FAMILY composite_sig_enc_family = { composite_sig_view, 0 };

int composite_sig_encode_pub_blob(COMPOSITE_SIG_KEY *key, unsigned char **out, size_t *outlen)
{
    COMPOSITE_KEY_VIEW v = { 0 };

    return composite_sig_view(key, &v) && composite_encode_pub_blob(&v, out, outlen);
}

int composite_sig_encode_priv_blob(COMPOSITE_SIG_KEY *key, unsigned char **out, size_t *outlen)
{
    COMPOSITE_KEY_VIEW v = { 0 };

    return composite_sig_view(key, &v) && composite_encode_priv_blob(&v, out, outlen);
}

COMPOSITE_ENCODER_TABLES(composite_sig, composite_sig_enc_family)
