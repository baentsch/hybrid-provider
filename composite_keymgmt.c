/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) key management, both families. Each composite key holds a
 * PQ component + a classical component as EVP_PKEYs; keygen generates both via
 * the public EVP API, each half sourced from whichever provider the config
 * selects (see composite_key_new). A key's row (COMPOSITE_INFO) says how to
 * build and split it; the few signature-only parameters are keyed on its
 * family. The classical component is EC (uncompressed point), Ed25519/Ed448 or
 * X25519/X448 (raw octets), or RSA (DER).
 */
#include "composite_sig_prov.h"
#include "composite_kem_prov.h"
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>          /* POINT_CONVERSION_UNCOMPRESSED */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <string.h>

/* Classical algorithms whose keys travel as raw octets (RFC 8410 / RFC 7748
 * forms) rather than DER. */
static int trad_is_raw(const COMPOSITE_INFO *info)
{
    static const char *const raw[] = { "ED25519", "ED448", "X25519", "X448" };
    size_t i;

    for (i = 0; i < sizeof(raw) / sizeof(raw[0]); i++)
        if (strcmp(info->trad_alg, raw[i]) == 0)
            return 1;
    return 0;
}

/* --- lifecycle --- */

COMPOSITE_KEY *composite_key_new(void *provctx, const COMPOSITE_INFO *info)
{
    HYBRID_PROV_CTX *pc = provctx;
    COMPOSITE_KEY *k = OPENSSL_zalloc(sizeof(*k));

    if (k == NULL)
        return NULL;
    k->libctx = pc != NULL ? HYBRID_COMPONENT_LIBCTX(pc) : NULL;
    k->info = info;
    /*
     * Component sourcing is config-driven: the provider's alg2-propquery /
     * alg1-propquery keys (HYBRID_PROV_CTX, shared with the hybrid family)
     * select which provider supplies each half — no algorithm origin is
     * hardcoded. Absent config, either half comes from whichever loaded
     * provider serves it. The standardized tier keeps the ML-DSA / ML-KEM
     * private key as its seed, so a provider that cannot import seeds fails
     * there; pin the half to one that can (#225).
     */
    k->alg2_propq = composite_comp_propq(pc, HYBRID_COMP_ALG2);
    k->trad_propq = composite_comp_propq(pc, HYBRID_COMP_ALG1);
    k->state = COMPOSITE_HAVE_NOKEYS;
    return k;
}

void composite_key_free(void *vkey)
{
    COMPOSITE_KEY *k = vkey;

    if (k == NULL)
        return;
    EVP_PKEY_free(k->pq_key);
    EVP_PKEY_free(k->trad_key);
    OPENSSL_free(k);
}

static int key_has(const void *vkey, int selection)
{
    const COMPOSITE_KEY *k = vkey;

    if (k == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        return k->state >= COMPOSITE_HAVE_PRVKEY;
    if ((selection & (OSSL_KEYMGMT_SELECT_PUBLIC_KEY
                      | OSSL_KEYMGMT_SELECT_KEYPAIR)) != 0)
        return k->state >= COMPOSITE_HAVE_PUBKEY;
    return 1;
}

/* --- get_params / gettable_params --- */

#define COMPOSITE_COMMON_GETTABLE                               \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),                 \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),        \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL)

static const OSSL_PARAM *sig_gettable_params(void *provctx)
{
    static const OSSL_PARAM tbl[] = {
        COMPOSITE_COMMON_GETTABLE,
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        /* Component extraction: each component's standalone SPKI
         * (public) and PKCS#8 (private) DER. */
        OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_CLASSIC_PUB, NULL, 0),
        OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_PQ_PUB, NULL, 0),
        OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_CLASSIC_PRIV, NULL, 0),
        OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_PQ_PRIV, NULL, 0),
        OSSL_PARAM_END
    };
    return tbl;
}

static const OSSL_PARAM *kem_gettable_params(void *provctx)
{
    static const OSSL_PARAM tbl[] = {
        COMPOSITE_COMMON_GETTABLE,
        OSSL_PARAM_END
    };
    return tbl;
}

/* The parameters only signature keys serve (sig_gettable_params). */
static int sig_get_params(const COMPOSITE_KEY *k, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    /* Mandatory digest = PH: CMS then puts it in digestAlgorithm and passes
     * it to the signature (RFC 10082 sec. 3.4, Table 1), which
     * accepts only PH. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p != NULL && !OSSL_PARAM_set_utf8_string(p, k->info->prehash))
        return 0;
    /* Component extraction: each component's standalone SPKI (public)
     * and PKCS#8 (private) DER. trad_key = classical, pq_key = PQ. */
    if (k->state >= COMPOSITE_HAVE_PUBKEY) {
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_CLASSIC_PUB);
        if (p != NULL && !hybrid_component_spki_param(p, k->trad_key))
            return 0;
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_PQ_PUB);
        if (p != NULL && !hybrid_component_spki_param(p, k->pq_key))
            return 0;
    }
    if (k->state >= COMPOSITE_HAVE_PRVKEY) {
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_CLASSIC_PRIV);
        if (p != NULL && !hybrid_component_pkcs8_param(p, k->trad_key))
            return 0;
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_PQ_PRIV);
        if (p != NULL && !hybrid_component_pkcs8_param(p, k->pq_key))
            return 0;
    }
    return 1;
}

static int key_get_params(void *vkey, OSSL_PARAM params[])
{
    COMPOSITE_KEY *k = vkey;
    OSSL_PARAM *p;

    if (!HYBRID_ARG(k))
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != NULL) {
        int mx = 0;

        if (k->pq_key != NULL)
            mx += EVP_PKEY_get_size(k->pq_key);
        if (k->trad_key != NULL)
            mx += EVP_PKEY_get_size(k->trad_key);
        if (!OSSL_PARAM_set_int(p, mx))
            return 0;
    }
    /* Report the PQ component's key size; composite "bits" is otherwise ill-
     * defined and the PQ half dominates. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL) {
        int bits = k->pq_key != NULL ? EVP_PKEY_get_bits(k->pq_key) : 0;

        if (!OSSL_PARAM_set_int(p, bits))
            return 0;
    }
    /* Composite security is bounded by the weaker component — derive it, don't
     * hardcode (it differs per combo: ML-DSA-44/65/87 -> ~128/192/256). */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL) {
        int spq = k->pq_key != NULL ? EVP_PKEY_get_security_bits(k->pq_key) : 0;
        int str = k->trad_key != NULL
                      ? EVP_PKEY_get_security_bits(k->trad_key) : 0;
        int sec = spq == 0 ? str : (str == 0 ? spq : (spq < str ? spq : str));

        if (!OSSL_PARAM_set_int(p, sec))
            return 0;
    }
    return k->info->family != COMPOSITE_FAMILY_SIG || sig_get_params(k, params);
}

/* --- keygen --- */

typedef struct {
    void *provctx;
    const COMPOSITE_INFO *info;
} COMPOSITE_GEN_CTX;

static EVP_PKEY *gen_trad(OSSL_LIB_CTX *libctx, const COMPOSITE_INFO *info,
                          const char *p)
{
    if (strcmp(info->trad_alg, "EC") == 0)
        return EVP_PKEY_Q_keygen(libctx, p, "EC", info->trad_group);
    if (trad_is_raw(info))
        return EVP_PKEY_Q_keygen(libctx, p, info->trad_alg);
    /* RSA: a plain RSA key of the combo's modulus size; the padding
     * (PKCS#1 v1.5, PSS or OAEP) is chosen at use (composite_sig.c trad_op,
     * composite_kem.c rsa_oaep_ctx). */
    return EVP_PKEY_Q_keygen(libctx, p, "RSA", (size_t)info->trad_rsa_bits);
}

static void *gen_init_info(void *provctx, const COMPOSITE_INFO *info)
{
    COMPOSITE_GEN_CTX *g = OPENSSL_zalloc(sizeof(*g));

    if (g != NULL) {
        g->provctx = provctx;
        g->info = info;
    }
    return g;
}

static void *gen(void *vgctx, OSSL_CALLBACK *cb, void *cbarg)
{
    COMPOSITE_GEN_CTX *g = vgctx;
    COMPOSITE_KEY *k;
    EVP_PKEY_CTX *pctx = NULL;

    if (!HYBRID_ARG(g) || (k = composite_key_new(g->provctx, g->info)) == NULL)
        return NULL;
    pctx = EVP_PKEY_CTX_new_from_name(k->libctx, g->info->pq_alg, k->alg2_propq);
    if (pctx == NULL || EVP_PKEY_keygen_init(pctx) <= 0
            || EVP_PKEY_keygen(pctx, &k->pq_key) <= 0)
        goto err;
    EVP_PKEY_CTX_free(pctx);
    if ((k->trad_key = gen_trad(k->libctx, g->info, k->trad_propq)) == NULL)
        goto err2;
    k->state = COMPOSITE_HAVE_PRVKEY;
    if ((composite_log_mask(g->provctx) & HYBRID_LOG_OPS) != 0) {
        const OSSL_PROVIDER *prov[2];

        prov[HYBRID_COMP_ALG1] = EVP_PKEY_get0_provider(k->trad_key);
        prov[HYBRID_COMP_ALG2] = EVP_PKEY_get0_provider(k->pq_key);
        composite_log_op(composite_log_mask(g->provctx), k, "keygen", prov);
    }
    return k;
err:
    EVP_PKEY_CTX_free(pctx);
err2:
    composite_key_free(k);
    return NULL;
}

static void gen_cleanup(void *vgctx)
{
    OPENSSL_free(vgctx);
}

static int gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
    return HYBRID_ARG(vgctx);   /* nothing settable */
}

static const OSSL_PARAM *gen_settable_params(void *vgctx, void *provctx)
{
    static const OSSL_PARAM tbl[] = { OSSL_PARAM_END };
    return tbl;
}

/* --- decoder support: load from a reference, rebuild components --- */

/* The decoders take their rows from here: the info tables are per-file statics
 * (composite_{sig,kem}_prov.h) and key_match compares row pointers. */
const COMPOSITE_INFO *composite_info_for_oid(const char *oid)
{
    size_t i;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (composite_sig_table[i].oid != NULL
                && strcmp(composite_sig_table[i].oid, oid) == 0)
            return &composite_sig_table[i];
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (composite_kem_table[i].oid != NULL
                && strcmp(composite_kem_table[i].oid, oid) == 0)
            return &composite_kem_table[i];
    return NULL;
}

/* KEYMGMT_LOAD: materialize the key the decoder built and referenced. */
static void *key_load(const void *reference, size_t reference_sz)
{
    COMPOSITE_KEY *key = NULL;

    if (!HYBRID_ARG(reference))
        return NULL;
    if (reference_sz == sizeof(key)) {
        key = *(COMPOSITE_KEY **)reference;
        *(COMPOSITE_KEY **)reference = NULL;   /* ownership transfers */
    }
    return key;
}

/*
 * An EC public key on |group| from its raw point, which must be uncompressed
 * (0x04 || X || Y): the encoding RFC 10073 (composite ML-DSA) and
 * draft-ietf-lamps-pq-composite-kem both require (sec. 4, Serialization).
 * EC import would take any SEC 1 form (compressed 0x02/0x03, hybrid
 * 0x06/0x07). Return NULL (error raised) for any other form or an invalid
 * point.
 */
static EVP_PKEY *load_ec_pub(OSSL_LIB_CTX *libctx, const char *propq,
                             const char *group,
                             const unsigned char *pub, size_t len)
{
    EVP_PKEY_CTX *c;
    EVP_PKEY *pk = NULL;
    OSSL_PARAM p[3];

    if (len == 0 || pub[0] != POINT_CONVERSION_UNCOMPRESSED) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component %s public key is not an uncompressed point",
                       group);
        return NULL;
    }
    c = EVP_PKEY_CTX_new_from_name(libctx, "EC", propq);
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                            (char *)group, 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)pub, len);
    p[2] = OSSL_PARAM_construct_end();
    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0)
        EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY, p);
    EVP_PKEY_CTX_free(c);
    return pk;
}

/* Rebuild one classical public component from its raw bytes. */
static EVP_PKEY *load_trad_pub(OSSL_LIB_CTX *libctx, const char *propq,
                               const COMPOSITE_INFO *info,
                               const unsigned char *pub, size_t len)
{
    if (strcmp(info->trad_alg, "EC") == 0)
        return load_ec_pub(libctx, propq, info->trad_group, pub, len);
    if (trad_is_raw(info))
        return EVP_PKEY_new_raw_public_key_ex(libctx, info->trad_alg,
                                              propq, pub, len);
    /* RSA (any padding): raw form is i2d_PublicKey (RSAPublicKey) DER. */
    return hybrid_component_d2i_rsa_pub(libctx, propq, pub, len,
                                        info->trad_rsa_bits);
}

/* Rebuild both public components from their raw split (pqPub then tradPub). */
static int load_pub(COMPOSITE_KEY *key,
                    const unsigned char *pqpub, size_t pqlen,
                    const unsigned char *tradpub, size_t tradlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(key->libctx, key->info->pq_alg,
                                                 key->alg2_propq);
    OSSL_PARAM p[2];
    int ok = 0;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)pqpub, pqlen);
    p[1] = OSSL_PARAM_construct_end();
    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0
            && EVP_PKEY_fromdata(c, &key->pq_key, EVP_PKEY_PUBLIC_KEY, p) > 0
            && (key->trad_key = load_trad_pub(key->libctx, key->trad_propq,
                                              key->info, tradpub,
                                              tradlen)) != NULL) {
        key->state = COMPOSITE_HAVE_PUBKEY;
        ok = 1;
    }
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* Rebuild one classical private component: raw for Ed/X, DER (i2d_PrivateKey)
 * for EC/RSA — symmetric with composite_encoder.c's component_priv(). */
static EVP_PKEY *load_trad_priv(OSSL_LIB_CTX *libctx, const char *propq,
                                const COMPOSITE_INFO *info,
                                const unsigned char *priv, size_t len)
{
    if (trad_is_raw(info))
        return EVP_PKEY_new_raw_private_key_ex(libctx, info->trad_alg,
                                               propq, priv, len);
    /* EC or RSA (any padding): pin the DER's key type to the row. */
    return hybrid_component_d2i_priv(libctx, propq, priv, len,
                                     info->trad_rsa_bits != 0 ? "RSA"
                                                              : info->trad_alg,
                                     info->trad_group, info->trad_rsa_bits);
}

/* Rebuild both private components from their raw split (pqPriv then
 * tradPriv). */
static int load_prv(COMPOSITE_KEY *key,
                    const unsigned char *pqpriv, size_t pqlen,
                    const unsigned char *tradpriv, size_t tradlen)
{
    int pqok;

    /*
     * Reconstruct the PQ component from the row's serialized private material.
     * Experimental tier: pqpriv is pqPriv||pqPub (COMPOSITE_PQ_CARRIES_PUB) —
     * split off the raw private at its table length and hand the provider both
     * via the shared hybrid_component_load_privpub, since the research
     * algorithm cannot re-derive the public from the private. Prototype tier:
     * pqpriv is the full private key, which holds the public key at the row's
     * pq_pub_at (COMPOSITE_PQ_PUB_IN_PRIV); hand the provider both the same
     * way. Standardized tier: pqpriv is the ML-DSA / ML-KEM seed
     * (pq_priv_param), from which the provider re-derives the public itself.
     */
    if (COMPOSITE_PQ_PUB_IN_PRIV(key->info)) {
        const COMPOSITE_SIZES *sz = key->info->sizes;

        pqok = pqlen == sz->pq_priv && sz->pq_pub != 0
            && sz->pq_pub_at != 0 && sz->pq_pub_at < pqlen
            && sz->pq_pub <= pqlen - sz->pq_pub_at
            && hybrid_component_load_privpub(key->libctx, key->alg2_propq,
                                             key->info->pq_alg, pqpriv, pqlen,
                                             pqpriv + sz->pq_pub_at,
                                             sz->pq_pub, &key->pq_key);
    } else if (COMPOSITE_PQ_CARRIES_PUB(key->info)) {
        size_t privlen = key->info->sizes->pq_priv;

        pqok = privlen != 0 && privlen < pqlen
            && hybrid_component_load_privpub(key->libctx, key->alg2_propq,
                                             key->info->pq_alg, pqpriv, privlen,
                                             pqpriv + privlen, pqlen - privlen,
                                             &key->pq_key);
    } else {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(key->libctx,
                                                     key->info->pq_alg,
                                                     key->alg2_propq);
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_octet_string(key->info->pq_priv_param,
                                                 (void *)pqpriv, pqlen);
        p[1] = OSSL_PARAM_construct_end();
        pqok = c != NULL && EVP_PKEY_fromdata_init(c) > 0
            && EVP_PKEY_fromdata(c, &key->pq_key, EVP_PKEY_KEYPAIR, p) > 0;
        EVP_PKEY_CTX_free(c);
    }
    /* Partial-assignment invariant (audit #42): if the PQ half succeeds but the
     * trad half fails, key->pq_key is left populated and we return 0 without
     * freeing it here. The callers clean up: import empties the key again and
     * refuses a key that already holds material; the decoders free it. */
    if (!pqok
            || (key->trad_key = load_trad_priv(key->libctx, key->trad_propq,
                                               key->info, tradpriv,
                                               tradlen)) == NULL)
        return 0;
    key->state = COMPOSITE_HAVE_PRVKEY;
    return 1;
}

/* --- match + import/export (todata/fromdata, cross-provider param transfer) --- */

static int key_match(const void *va, const void *vb, int selection)
{
    const COMPOSITE_KEY *a = va, *b = vb;

    if (!HYBRID_ARG(a) || !HYBRID_ARG(b))
        return 0;
    if (a->info != b->info)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if ((a->pq_key == NULL) != (b->pq_key == NULL))
        return 0;
    if (a->pq_key == NULL)
        return 1;
    return EVP_PKEY_eq(a->pq_key, b->pq_key) == 1
        && EVP_PKEY_eq(a->trad_key, b->trad_key) == 1;
}

/* The PQ split lengths are the row's constants (component sizes are fixed per OID). */
int composite_key_load_pub_blob(COMPOSITE_KEY *key, const unsigned char *blob,
                                size_t len)
{
    size_t pqn = key->info->sizes->pq_pub;

    return pqn != 0 && pqn < len
        && load_pub(key, blob, pqn, blob + pqn, len - pqn);
}

int composite_key_load_prv_blob(COMPOSITE_KEY *key, const unsigned char *blob,
                                size_t len)
{
    size_t pqn = key->info->sizes->pq_priv;

    /* The experimental tier inserts the PQ raw public after the private (see
     * COMPOSITE_PQ_CARRIES_PUB); the pq segment then spans priv + pub. */
    if (pqn != 0 && COMPOSITE_PQ_CARRIES_PUB(key->info))
        pqn += key->info->sizes->pq_pub;
    return pqn != 0 && pqn < len
        && load_prv(key, blob, pqn, blob + pqn, len - pqn);
}

static const OSSL_PARAM imexport_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *imexport_types_fn(int selection)
{
    return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0
        ? imexport_types : NULL;
}

static int key_import(void *vkey, int selection, const OSSL_PARAM params[])
{
    COMPOSITE_KEY *key = vkey;
    const OSSL_PARAM *p;
    const void *data;
    size_t len;
    int ok = 0;

    if (!HYBRID_ARG(key) || !HYBRID_ARG(params)
            || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    /* Import fills an empty key; it never replaces (and leaks) material. */
    if (key->state != COMPOSITE_HAVE_NOKEYS || key->pq_key != NULL
            || key->trad_key != NULL) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "%s import into a key that already holds material",
                       key->info->name);
        return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
            && (p = OSSL_PARAM_locate_const(params,
                                            OSSL_PKEY_PARAM_PRIV_KEY)) != NULL) {
        if (OSSL_PARAM_get_octet_string_ptr(p, &data, &len) != 1)
            return 0;
        ok = composite_key_load_prv_blob(key, data, len);
    } else if ((p = OSSL_PARAM_locate_const(params,
                                            OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        if (OSSL_PARAM_get_octet_string_ptr(p, &data, &len) != 1)
            return 0;
        ok = composite_key_load_pub_blob(key, data, len);
    }
    if (!ok) {
        /* A half-loaded key (PQ in, traditional rejected) goes back to empty. */
        EVP_PKEY_free(key->pq_key);
        EVP_PKEY_free(key->trad_key);
        key->pq_key = key->trad_key = NULL;
        key->state = COMPOSITE_HAVE_NOKEYS;
    }
    return ok;
}

static int key_export(void *vkey, int selection, OSSL_CALLBACK *cb,
                      void *cbarg)
{
    COMPOSITE_KEY *key = vkey;
    OSSL_PARAM_BLD *bld;
    OSSL_PARAM *params = NULL;
    unsigned char *pub = NULL, *prv = NULL;
    size_t publen = 0, prvlen = 0;
    int ret = 0;

    if (!HYBRID_ARG(key) || !HYBRID_ARG(cb)
            || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0
            || key->state < COMPOSITE_HAVE_PUBKEY)
        return 0;
    if ((bld = OSSL_PARAM_BLD_new()) == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (!composite_encode_pub_blob(key, &pub, &publen)
                || !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                                     pub, publen))
            goto err;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
            && key->state >= COMPOSITE_HAVE_PRVKEY) {
        if (!composite_encode_priv_blob(key, &prv, &prvlen)
                || !OSSL_PARAM_BLD_push_octet_string(bld,
                                                     OSSL_PKEY_PARAM_PRIV_KEY,
                                                     prv, prvlen))
            goto err;
    }
    if ((params = OSSL_PARAM_BLD_to_param(bld)) == NULL)
        goto err;
    ret = cb(params, cbarg);
err:
    if (params != NULL) {
        OSSL_PARAM *pp = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);

        if (pp != NULL && pp->data != NULL)
            OPENSSL_cleanse(pp->data, pp->data_size);
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    OPENSSL_clear_free(prv, prvlen);
    OPENSSL_free(pub);
    return ret;
}

/*
 * Per-algorithm keymgmt instances — generated from each family's master list,
 * each binding its NEW/GEN_INIT to the matching info-table row (the hybrid
 * family's pattern). Only GETTABLE_PARAMS differs between the families: it has
 * no key to read the family from.
 */
#define DECLARE_COMPOSITE_KMGMT(fam, cf, row)                                  \
    static void *composite_##cf##_##fam##_new(void *provctx)                  \
    {                                                                          \
        return composite_key_new(provctx, row);                               \
    }                                                                          \
    static void *composite_##cf##_##fam##_gen_init(void *provctx,             \
                                                   int selection,             \
                                                   const OSSL_PARAM params[]) \
    {                                                                          \
        return gen_init_info(provctx, row);                                   \
    }                                                                          \
    const OSSL_DISPATCH composite_##cf##_##fam##_kmgmt_functions[] = {         \
        { OSSL_FUNC_KEYMGMT_NEW,                                               \
          (void (*)(void))composite_##cf##_##fam##_new },                     \
        { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))key_load },                  \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))composite_key_free },        \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))key_has },                    \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))key_match },                \
        { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))key_import },              \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))imexport_types_fn }, \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))key_export },              \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))imexport_types_fn }, \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))key_get_params },      \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                   \
          (void (*)(void))fam##_gettable_params },                            \
        { OSSL_FUNC_KEYMGMT_GEN_INIT,                                          \
          (void (*)(void))composite_##cf##_##fam##_gen_init },                \
        { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))gen },                        \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))gen_cleanup },        \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))gen_set_params },  \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                               \
          (void (*)(void))gen_settable_params },                              \
        { 0, NULL }                                                            \
    }

#define COMPOSITE_SIG_KMGMT_ROW(cf, ...) \
    DECLARE_COMPOSITE_KMGMT(sig, cf, &composite_sig_table[COMPOSITE_SIG_IDX_##cf]);
COMPOSITE_SIG_LIST(COMPOSITE_SIG_KMGMT_ROW)
#undef COMPOSITE_SIG_KMGMT_ROW

#define COMPOSITE_KEM_KMGMT_ROW(cf, ...) \
    DECLARE_COMPOSITE_KMGMT(kem, cf, &composite_kem_table[COMPOSITE_KEM_IDX_##cf]);
COMPOSITE_KEM_LIST(COMPOSITE_KEM_KMGMT_ROW)
#undef COMPOSITE_KEM_KMGMT_ROW
