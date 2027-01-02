/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "hybrid_prov.h"
#include <openssl/x509.h>
#include <openssl/bn.h>
#include <assert.h>

/* --- Key lifecycle --- */

static void hybrid_key_free(void *vkey)
{
    HYBRID_KEY *key = vkey;
    unsigned i;

    if (key == NULL)
        return;
    OPENSSL_free(key->propq);
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++)
        EVP_PKEY_free(HYBRID_KEY_COMP(key, i));
    OPENSSL_clear_free(key, sizeof(*key));   /* the seed, if any */
}

/*
 * Materialize a key from a decoder-provided reference (the decoder hands back a
 * pointer to a HYBRID_KEY it built; ownership transfers to the EVP_PKEY).
 */
static void *hybrid_key_load(const void *reference, size_t reference_sz)
{
    HYBRID_KEY *key = NULL;

    if (!HYBRID_ARG(reference))
        return NULL;
    if (reference_sz == sizeof(key)) {
        key = *(HYBRID_KEY **)reference;
        *(HYBRID_KEY **)reference = NULL;   /* avoid a double free */
        return key;
    }
    ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                   "hybrid load: unexpected key-reference size %zu (expected %zu)",
                   reference_sz, sizeof(key));
    return NULL;
}

static void *
hybrid_key_new(int is_kem, unsigned int variant,
               OSSL_LIB_CTX *libctx, char *propq)
{
    HYBRID_KEY *key;

    if (is_kem && variant >= HYBRID_KEM_ALG_COUNT)
        return NULL;
    if (!is_kem && variant >= HYBRID_SIG_ALG_COUNT)
        return NULL;
    if ((key = OPENSSL_zalloc(sizeof(*key))) == NULL) {
        OPENSSL_free(propq);
        return NULL;
    }
    key->libctx = libctx;
    key->is_kem = is_kem;
    key->info = is_kem ? (const void *)&hybrid_kem_table[variant]
                       : (const void *)&hybrid_sig_table[variant];
    /* Point at this variant's row in the constant size table — no per-key copy,
     * no runtime discovery, no cache, no lock. The table is static-lifetime. */
    key->sizes = is_kem ? &hybrid_kem_sizes[variant] : &hybrid_sig_sizes[variant];
    /* Combiner and seed form are per-variant KEM properties (concat, or a row
     * of hybrid_kem_cfrg[]); signatures have none. Kept on the key so the KEM op
     * need not re-derive the variant index from the info pointer. */
    key->cfrg = is_kem && hybrid_kem_cfrg[variant].label != NULL
                ? &hybrid_kem_cfrg[variant] : NULL;
    /* Component handles are already NULL (OPENSSL_zalloc above). The count is
     * per-variant: KEMs read it from the wire-ordered descriptor; signatures
     * are always 2-component. The component/scratch arrays are sized to the
     * fixed HYBRID_MAX_COMP, so n_comp <= HYBRID_MAX_COMP is a real precondition. */
    key->n_comp = is_kem ? ((const HYBRID_KEM_INFO *)key->info)->n_comp
                         : HYBRID_SIG_NCOMP;
    assert(key->n_comp <= HYBRID_MAX_COMP);
    key->state = HYBRID_HAVE_NOKEYS;
    key->propq = propq;
    return key;
}

/*
 * hybrid_key_new() for a declared KEM (define-kem). `def` is borrowed: the
 * provider context owns it and outlives the key. The first key finds the
 * component sizes (hybrid_kem_define_find_sizes); no key is made without.
 */
static void *
hybrid_key_new_defined(HYBRID_KEM_DEFINE *def,
                       OSSL_LIB_CTX *libctx, char *propq)
{
    HYBRID_KEY *key;

    if (def == NULL || !hybrid_kem_define_find_sizes(def, libctx)
            || (key = OPENSSL_zalloc(sizeof(*key))) == NULL) {
        OPENSSL_free(propq);
        return NULL;
    }
    key->libctx = libctx;
    key->is_kem = 1;
    key->info = &def->info;
    key->sizes = &def->sizes;
    key->cfrg = NULL;
    key->n_comp = def->info.n_comp;
    assert(key->n_comp <= HYBRID_MAX_COMP);
    memcpy(key->comp_propq, def->comp_propq, sizeof(key->comp_propq));
    key->state = HYBRID_HAVE_NOKEYS;
    key->propq = propq;
    return key;
}

/* --- has / match / dup --- */

static int hybrid_kem_has(const void *vkey, int selection)
{
    const HYBRID_KEY *key = vkey;

    if (key == NULL)
        return 0;
    switch (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
    case 0:
        return 1;
    case OSSL_KEYMGMT_SELECT_PUBLIC_KEY:
        return hybrid_have_pubkey(key);
    default:
        return hybrid_have_prvkey(key);
    }
}

static int hybrid_kem_match(const void *vkey1, const void *vkey2, int selection)
{
    const HYBRID_KEY *key1 = vkey1;
    const HYBRID_KEY *key2 = vkey2;
    unsigned i;

    if (!HYBRID_ARG(key1) || !HYBRID_ARG(key2))
        return 0;
    if (key1->info != key2->info)
        return 0;
    if (!(selection & OSSL_KEYMGMT_SELECT_KEYPAIR))
        return 1;
    if (hybrid_have_pubkey(key1) != hybrid_have_pubkey(key2))
        return 0;
    if (!hybrid_have_pubkey(key1))
        return 1;
    for (i = 0; i < HYBRID_KEY_NCOMP(key1); i++)
        if (!EVP_PKEY_eq(HYBRID_KEY_COMP(key1, i), HYBRID_KEY_COMP(key2, i)))
            return 0;
    return 1;
}

static void *hybrid_kem_dup(const void *vkey, int selection)
{
    const HYBRID_KEY *key = vkey;
    HYBRID_KEY *ret;
    unsigned i;
    int pub_only;

    if (!HYBRID_ARG(key) || (ret = OPENSSL_zalloc(sizeof(*ret))) == NULL)
        return NULL;
    ret->libctx = key->libctx;
    ret->is_kem = key->is_kem;
    ret->info = key->info;
    ret->sizes = key->sizes;
    ret->cfrg = key->cfrg;
    ret->n_comp = key->n_comp;
    ret->state = HYBRID_HAVE_NOKEYS;
    ret->propq = NULL;
    memcpy(ret->comp_propq, key->comp_propq, sizeof(ret->comp_propq));

    if (key->propq != NULL
        && (ret->propq = OPENSSL_strdup(key->propq)) == NULL) {
        OPENSSL_free(ret);
        return NULL;
    }

    if (!(selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
            || HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1) == NULL)
        return ret;

    /* A public-only selection must not carry the private components along:
     * copy each component's public half only (#178). */
    pub_only = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0
               && hybrid_have_prvkey(key);
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++)
        HYBRID_KEY_COMP(ret, i) = pub_only
            ? hybrid_component_dup_public(key->libctx,
                                          hybrid_key_comp_propq(key, i),
                                          HYBRID_KEY_COMP(key, i))
            : EVP_PKEY_dup(HYBRID_KEY_COMP(key, i));
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++)
        if (HYBRID_KEY_COMP(ret, i) == NULL) {
            hybrid_key_free(ret);
            return NULL;
        }
    ret->state = pub_only ? HYBRID_HAVE_PUBKEY : key->state;
    if (!pub_only)
        memcpy(ret->seed, key->seed, sizeof(ret->seed));
    return ret;
}

/* --- Import / Export --- */

static int
load_component(OSSL_LIB_CTX *libctx, const char *propq,
               const char *alg_name, const char *group_name,
               const char *param_name, int selection,
               const uint8_t *raw, size_t rawlen,
               EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM parr[3];
    int idx = 0;
    int ret = 0;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, propq);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
        goto err;

    parr[idx++] = OSSL_PARAM_construct_octet_string(param_name,
                                                     (void *)raw, rawlen);
    if (group_name != NULL)
        parr[idx++] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_GROUP_NAME, (char *)group_name, 0);
    parr[idx] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_fromdata(ctx, out, selection, parr) > 0)
        ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/*
 * The OSSL_PARAM data type in which the keymgmt behind |ctx| imports
 * OSSL_PKEY_PARAM_PRIV_KEY, 0 if it takes none: an integer for EC and
 * curveSM2 (the scalar), octets for X25519/X448 and the PQ KEMs, none for RSA
 * (its private key is several parameters). Read from the component's own
 * import types, so no algorithm is named here. Probes before
 * EVP_PKEY_fromdata_init: the settable query resets the context's operation.
 */
static unsigned int priv_param_type(EVP_PKEY_CTX *ctx, int selection)
{
    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(EVP_PKEY_fromdata_settable(ctx, selection),
                                OSSL_PKEY_PARAM_PRIV_KEY);

    return p != NULL ? p->data_type : 0;
}

/*
 * One component of a KEM's raw private key (|raw|: its PRIV_KEY slot), with
 * its public key when one is given (|pub|, else NULL). An integer private key
 * travels as a big-endian scalar of the slot's fixed width (the KEM's raw
 * private key is octets; see export_prv_cb). A public key given beside it must
 * be the private key's (pairwise check): OpenSSL derives an EC public key from
 * the private one only from 4.0, so below that the caller's is what the
 * component keeps.
 */
static int load_component_priv(OSSL_LIB_CTX *libctx, const char *propq,
                               const char *alg_name, const char *group_name,
                               const uint8_t *raw, size_t rawlen,
                               const uint8_t *pub, size_t publen,
                               EVP_PKEY **out)
{
    int sel = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
              | (pub != NULL ? OSSL_KEYMGMT_SELECT_KEYPAIR
                             : OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, propq);
    EVP_PKEY_CTX *chk = NULL;
    unsigned char *native = NULL;
    BIGNUM *bn = NULL;
    OSSL_PARAM parr[4];
    int idx = 0, integer, ret = 0;

    if (ctx == NULL)
        goto end;
    integer = priv_param_type(ctx, sel) == OSSL_PARAM_UNSIGNED_INTEGER;
    if (EVP_PKEY_fromdata_init(ctx) <= 0)
        goto end;
    if (integer) {
        if ((bn = BN_secure_new()) == NULL
                || BN_bin2bn(raw, (int)rawlen, bn) == NULL
                || (native = OPENSSL_secure_malloc(rawlen)) == NULL
                || BN_bn2nativepad(bn, native, (int)rawlen) < 0)
            goto end;
        parr[idx++] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY,
                                              native, rawlen);
    } else {
        parr[idx++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                        (void *)raw, rawlen);
    }
    if (pub != NULL)
        parr[idx++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                        (void *)pub, publen);
    if (group_name != NULL)
        parr[idx++] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_GROUP_NAME, (char *)group_name, 0);
    parr[idx] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, out, sel, parr) <= 0)
        goto end;
    if (pub != NULL
            && ((chk = EVP_PKEY_CTX_new_from_pkey(libctx, *out, propq)) == NULL
                || EVP_PKEY_pairwise_check(chk) != 1)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component %s: the public key given is not the "
                       "private key's", alg_name);
        EVP_PKEY_free(*out);
        *out = NULL;
        goto end;
    }
    ret = 1;
end:
    EVP_PKEY_CTX_free(chk);
    EVP_PKEY_CTX_free(ctx);
    BN_clear_free(bn);
    OPENSSL_secure_clear_free(native, rawlen);
    return ret;
}

/* 1 iff component |pk| yields its raw public key (hybrid_component_raw_pub). */
static int component_has_pub(EVP_PKEY *pk)
{
    size_t n = 0;

    return EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY,
                                           NULL, 0, &n) > 0 && n > 0;
}

/* A PQ component on private-key decode is rebuilt from private + public via the
 * shared hybrid_component_load_privpub (hybrid_prov.c), called directly below. */

/* --- Decoder support: build a public key from oqs blob components --- */

/* Modulus width of component i, 0 if it has none: the constraint
 * component_conforms checks beside the group (hybrid_sizes_modulus_bits). */
int hybrid_key_comp_modulus_bits(const HYBRID_KEY *key, unsigned i)
{
    return hybrid_sizes_modulus_bits(hybrid_key_comp_name(key, i), key->sizes,
                                     i);
}

/* Free a hybrid key (public wrapper over the static free, for decoders). */
void hybrid_keymgmt_free(void *vkey)
{
    hybrid_key_free(vkey);
}

/* Create an empty hybrid key of the given family/variant (used by decoders). */
void *hybrid_keymgmt_new_by_variant(void *provctx, int is_kem,
                                    unsigned int variant)
{
    HYBRID_PROV_CTX *ctx = provctx;
    OSSL_LIB_CTX *lc = ctx ? HYBRID_COMPONENT_LIBCTX(ctx) : NULL;
    HYBRID_KEY *k = hybrid_key_new(is_kem, variant, lc, NULL);

    if (k != NULL && ctx != NULL)
        memcpy(k->comp_propq, ctx->comp_propq, sizeof(k->comp_propq));
    return k;
}

/* Load the classical + PQ public components from their raw byte ranges. */
int hybrid_key_load_pub_components(HYBRID_KEY *key,
                                  const unsigned char *classic, size_t clen,
                                  const unsigned char *pq, size_t plen)
{
    int sel = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
            | OSSL_KEYMGMT_SELECT_PUBLIC_KEY;

    if (strcmp(HYBRID_KEY_ALG1_NAME(key), "RSA") == 0) {
        /* RSA public key is i2d_PublicKey (RSAPublicKey) DER, not an octet. */
        HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1) =
            hybrid_component_d2i_rsa_pub(key->libctx, HYBRID_KEY_ALG1_PROPQ(key),
                                         classic, clen,
                                         hybrid_key_comp_modulus_bits(key, HYBRID_COMP_ALG1));
        if (HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1) == NULL)
            return 0;
    } else if (!load_component(key->libctx, HYBRID_KEY_ALG1_PROPQ(key),
                        HYBRID_KEY_ALG1_NAME(key), HYBRID_KEY_ALG1_GROUP(key),
                        OSSL_PKEY_PARAM_PUB_KEY, sel, classic, clen,
                        &HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1))) {
        return 0;
    }
    if (!load_component(key->libctx, HYBRID_KEY_ALG2_PROPQ(key),
                        HYBRID_KEY_ALG2_NAME(key), HYBRID_KEY_ALG2_GROUP(key),
                        OSSL_PKEY_PARAM_PUB_KEY, sel, pq, plen, &HYBRID_KEY_COMP(key, HYBRID_COMP_ALG2)))
        return 0;
    key->state = HYBRID_HAVE_PUBKEY;
    return 1;
}

/* Load a KEM's classical (DER or raw) + PQ (raw) private components (decoder). */
int hybrid_key_load_prv_components_kem(HYBRID_KEY *key,
                                       unsigned cl_slot,
                                       const unsigned char *cder, size_t cderlen,
                                       unsigned pq_slot,
                                       const unsigned char *pqv, size_t pqvlen,
                                       const unsigned char *pqpub,
                                       size_t pqpublen)
{
    int sel = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
            | OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
    const char *cl_name, *cl_propq;
    EVP_PKEY_CTX *pctx;
    int raw, ok;

    /* The key-file blob is oqsprovider's layout, whose one length prefix
     * splits it into exactly HYBRID_BLOB_NCOMP parts (see there); in-memory
     * keys and raw parameters take up to HYBRID_MAX_COMP. A key with more
     * components than the blob's would be left half-loaded. */
    if (HYBRID_KEY_NCOMP(key) != HYBRID_BLOB_NCOMP
            || cl_slot >= HYBRID_BLOB_NCOMP || pq_slot >= HYBRID_BLOB_NCOMP
            || cl_slot == pq_slot)
        return 0;
    cl_name = hybrid_key_comp_name(key, cl_slot);
    cl_propq = hybrid_key_comp_propq(key, cl_slot);
    /* The classical part is raw where the encoder wrote it raw: where the
     * component has a raw private key (encode_component_priv probes
     * EVP_PKEY_get_raw_private_key), i.e. imports PRIV_KEY as octets, which
     * is what EVP_PKEY_new_raw_private_key_ex passes (X25519/X448). Otherwise
     * DER. Its public key comes from the private key: raw X25519/X448 always
     * derive it, and d2i_PrivateKey derives an EC point the DER omits. */
    pctx = EVP_PKEY_CTX_new_from_name(key->libctx, cl_name, cl_propq);
    raw = pctx != NULL
        && priv_param_type(pctx, sel) == OSSL_PARAM_OCTET_STRING;
    EVP_PKEY_CTX_free(pctx);
    if (raw) {
        HYBRID_KEY_COMP(key, cl_slot) =
            EVP_PKEY_new_raw_private_key_ex(key->libctx, cl_name, cl_propq,
                                            cder, cderlen);
    } else {
        HYBRID_KEY_COMP(key, cl_slot) =
            hybrid_component_d2i_priv(key->libctx, cl_propq, cder, cderlen,
                                      cl_name,
                                      hybrid_key_comp_group(key, cl_slot),
                                      hybrid_key_comp_modulus_bits(key,
                                                                   cl_slot));
    }
    if (HYBRID_KEY_COMP(key, cl_slot) == NULL)
        return 0;
    /* Load the PQ component. When the stored PQ public key is available, hand it
     * to the provider alongside the private key: research keytypes cannot
     * re-derive it from private material, and without it the decoded key could
     * not produce a certificate. Otherwise fall back to a private-only load. */
    if (pqpub != NULL && pqpublen > 0)
        ok = hybrid_component_load_privpub(key->libctx,
                                    hybrid_key_comp_propq(key, pq_slot),
                                    hybrid_key_comp_name(key, pq_slot),
                                    pqv, pqvlen, pqpub, pqpublen,
                                    &HYBRID_KEY_COMP(key, pq_slot));
    else
        ok = load_component(key->libctx, hybrid_key_comp_propq(key, pq_slot),
                            hybrid_key_comp_name(key, pq_slot),
                            hybrid_key_comp_group(key, pq_slot),
                            OSSL_PKEY_PARAM_PRIV_KEY, sel, pqv, pqvlen,
                            &HYBRID_KEY_COMP(key, pq_slot));
    if (!ok) {
        EVP_PKEY_free(HYBRID_KEY_COMP(key, cl_slot));
        HYBRID_KEY_COMP(key, cl_slot) = NULL;
        return 0;
    }
    key->state = HYBRID_HAVE_PRVKEY;
    return 1;
}

/*
 * Reconstruct one private component (which = 1 or 2) from its on-wire bytes,
 * dispatched by kind (mirror of the encoder's encode_component_priv): a classical
 * component from DER (signature tables have no X25519/X448); a PQ component
 * from raw private || raw public, split by the fixed sizes (the public handed to
 * the provider so a research keytype that cannot re-derive it still loads). This
 * is the signature counterpart of hybrid_key_load_prv_components_kem, which
 * takes the classical part's slot from the decoder (by kind) as well.
 */
static int load_prv_bykind(HYBRID_KEY *key, int which,
                           const unsigned char *data, size_t len,
                           EVP_PKEY **out)
{
    const char *alg   = which == 1 ? HYBRID_KEY_ALG1_NAME(key)
                                   : HYBRID_KEY_ALG2_NAME(key);
    const char *group = which == 1 ? HYBRID_KEY_ALG1_GROUP(key)
                                   : HYBRID_KEY_ALG2_GROUP(key);
    const char *propq = which == 1 ? HYBRID_KEY_ALG1_PROPQ(key)
                                   : HYBRID_KEY_ALG2_PROPQ(key);

    if (hybrid_component_is_classical(alg, group)) {
        *out = hybrid_component_d2i_priv(key->libctx, propq, data, len,
                                         alg, group,
                                         hybrid_key_comp_modulus_bits(key,
                                                       (unsigned)(which - 1)));
        return *out != NULL;
    } else {
        /* PQ: raw private (prv bytes) then raw public (pub bytes). */
        size_t prv = hybrid_key_comp_prv_bytes(key, (unsigned)(which - 1));
        size_t pub = hybrid_key_comp_pub_bytes(key, (unsigned)(which - 1));
        int sel = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                | OSSL_KEYMGMT_SELECT_PRIVATE_KEY;

        if (len < prv)
            return 0;
        if (pub > 0 && len >= prv + pub)
            return hybrid_component_load_privpub(key->libctx, propq, alg,
                                                 data, prv, data + prv, pub, out);
        return load_component(key->libctx, propq, alg, group,
                              OSSL_PKEY_PARAM_PRIV_KEY, sel, data, prv, out);
    }
}

/* Free every component and return the key to empty (failed load). */
static void clear_components(HYBRID_KEY *key)
{
    unsigned i;

    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
        EVP_PKEY_free(HYBRID_KEY_COMP(key, i));
        HYBRID_KEY_COMP(key, i) = NULL;
    }
    OPENSSL_cleanse(key->seed, sizeof(key->seed));
    key->state = HYBRID_HAVE_NOKEYS;
}

/*
 * The serialized blob (HYBRID_BLOB_NCOMP components), shared by the key files
 * (SPKI bit string, PKCS#8 inner OCTET STRING), raw keymgmt import/export of
 * signature keys, and oqsprovider: UINT32 big-endian length of component ALG1,
 * then the components in wire order. Splits blob into per-component ranges
 * (indexed by component).
 * The prefix is ALG1's length, not the classical one: in signature rows ALG1 may
 * itself be PQ.
 */
int hybrid_key_split_blob(const HYBRID_KEY *key, const unsigned char *blob,
                          size_t len, const unsigned char *ptr[HYBRID_MAX_COMP],
                          size_t plen[HYBRID_MAX_COMP])
{
    size_t l1, off = sizeof(uint32_t);
    unsigned w;

    if (HYBRID_KEY_NCOMP(key) != HYBRID_BLOB_NCOMP || len < sizeof(uint32_t))
        return 0;
    l1 = ((size_t)blob[0] << 24) | ((size_t)blob[1] << 16)
       | ((size_t)blob[2] << 8) | (size_t)blob[3];
    if (l1 > len - sizeof(uint32_t))       /* subtractive: no wrap */
        return 0;
    plen[HYBRID_COMP_ALG1] = l1;
    plen[HYBRID_COMP_ALG2] = len - sizeof(uint32_t) - l1;
    for (w = 0; w < HYBRID_BLOB_NCOMP; w++) {
        unsigned ci = hybrid_wire_to_comp(key, w);

        ptr[ci] = blob + off;
        off += plen[ci];
    }
    return 1;
}

int hybrid_key_load_pub_blob(HYBRID_KEY *key, const unsigned char *blob,
                             size_t len)
{
    const unsigned char *ptr[HYBRID_MAX_COMP];
    size_t plen[HYBRID_MAX_COMP];

    if (hybrid_key_split_blob(key, blob, len, ptr, plen)
            && hybrid_key_load_pub_components(key,
                   ptr[HYBRID_COMP_ALG1], plen[HYBRID_COMP_ALG1],
                   ptr[HYBRID_COMP_ALG2], plen[HYBRID_COMP_ALG2]))
        return 1;
    clear_components(key);
    return 0;
}

/*
 * A signature key from its private blob, slot-symmetric: each slot rebuilt by
 * its component's kind, so either slot may be classical or PQ (classical DER;
 * PQ raw private, optionally followed by its raw
 * public, as the key files carry it). KEMs use hybrid_key_load_prv_components_kem
 * (fixed classical slot). A PQ slot may be
 * followed by zero fill, as in oqsprovider's raw form. When the public blob is
 * given too (raw keypair import), the PQ public keys come from it: research
 * keytypes cannot re-derive them from the private key.
 */
int hybrid_key_load_prv_blob_sig(HYBRID_KEY *key, const unsigned char *prv,
                                 size_t prvlen, const unsigned char *pub,
                                 size_t publen)
{
    const unsigned char *sp[HYBRID_MAX_COMP], *pp[HYBRID_MAX_COMP];
    size_t sl[HYBRID_MAX_COMP], pl[HYBRID_MAX_COMP];
    unsigned i;

    if (key->is_kem || !hybrid_key_split_blob(key, prv, prvlen, sp, sl)
            || (publen > 0 && !hybrid_key_split_blob(key, pub, publen, pp, pl)))
        return 0;
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {    /* split_blob checked it */
        size_t pv = hybrid_key_comp_prv_bytes(key, i);
        int ok;

        if (publen > 0 && !hybrid_component_is_classical(
                              hybrid_key_comp_name(key, i),
                              hybrid_key_comp_group(key, i)))
            ok = sl[i] >= pv
                && hybrid_component_load_privpub(key->libctx,
                       hybrid_key_comp_propq(key, i),
                       hybrid_key_comp_name(key, i), sp[i], pv, pp[i], pl[i],
                       &HYBRID_KEY_COMP(key, i));
        else
            ok = load_prv_bykind(key, (int)i + 1, sp[i], sl[i],
                                 &HYBRID_KEY_COMP(key, i));
        if (!ok) {
            clear_components(key);
            return 0;
        }
    }
    key->state = HYBRID_HAVE_PRVKEY;
    return 1;
}

/*
 * Determine slot offsets for concatenated key material. Walks the wire order
 * (hybrid_wire_to_comp) and reports each logical component's offset+length into
 * the concatenated blob — KEM reverse-share rows place the PQ half first, SIG
 * keys are identity-ordered. off[]/len[] are indexed by LOGICAL component index
 * (0..n_comp-1) and must be sized HYBRID_MAX_COMP.
 */
static void
key_slot_offsets(const HYBRID_KEY *key, int is_pub,
                 size_t off[], size_t len[])
{
    size_t o = 0;
    unsigned w;

    for (w = 0; w < HYBRID_KEY_NCOMP(key); w++) {
        unsigned ci = hybrid_wire_to_comp(key, w);
        size_t l = is_pub ? hybrid_key_comp_pub_bytes(key, ci)
                          : hybrid_key_comp_prv_bytes(key, ci);

        off[ci] = o;
        len[ci] = l;
        o += l;
    }
}

/*
 * Load a concatenation KEM key from raw bytes (MLX layout, one slot per
 * component at key_slot_offsets; the caller has checked the length).
 *
 *   key     an empty KEM key (state HYBRID_HAVE_NOKEYS)
 *   enc     the private key when is_pub == 0, else the public key
 *   is_pub  which of the two enc holds
 *   pub     only with the private key: the public key, or NULL. Each
 *           component gets its public half from it and must match it
 *           (pairwise check); research keytypes cannot derive it (#240), nor
 *           can EC below OpenSSL 4.0 (load_component_priv).
 *
 * Every component must end up with a public key, or the import fails: such a
 * key could be neither exported nor matched.
 *
 * Of the private-key forms, only a concatenation KEM's comes here;
 * hybrid_import routes the rest: signature keys to their key blobs
 * (hybrid_key_load_prv_blob_sig, hybrid_key_load_pub_blob), a seeded row's
 * private key to import_seed (a PRIV_KEY is refused, raise_seed_only). A
 * seeded row's public key is a concatenation and does come here. Composite
 * KEMs have their own keymgmt (composite_keymgmt.c, key_import).
 */
static int load_concat_kem_keys(HYBRID_KEY *key, const uint8_t *enc,
                                int is_pub, const uint8_t *pub)
{
    size_t off[HYBRID_MAX_COMP], len[HYBRID_MAX_COMP];
    size_t poff[HYBRID_MAX_COMP], plen[HYBRID_MAX_COMP];
    unsigned i;
    int ok;

    key_slot_offsets(key, is_pub, off, len);
    if (pub != NULL)
        key_slot_offsets(key, 1, poff, plen);
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
        const char *name = hybrid_key_comp_name(key, i);
        const char *group = hybrid_key_comp_group(key, i);
        const char *propq = hybrid_key_comp_propq(key, i);
        EVP_PKEY **comp = &HYBRID_KEY_COMP(key, i);

        if (is_pub)
            ok = hybrid_component_point_ok(group, enc + off[i], len[i])
                && load_component(key->libctx, propq, name, group,
                                  OSSL_PKEY_PARAM_PUB_KEY,
                                  OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                  | OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                  enc + off[i], len[i], comp);
        else if (pub != NULL && !hybrid_component_is_classical(name, group))
            ok = hybrid_component_load_privpub(key->libctx, propq, name,
                                               enc + off[i], len[i],
                                               pub + poff[i], plen[i], comp);
        else
            ok = load_component_priv(key->libctx, propq, name, group,
                                     enc + off[i], len[i],
                                     pub != NULL ? pub + poff[i] : NULL,
                                     pub != NULL ? plen[i] : 0, comp);
        if (ok && !is_pub && !component_has_pub(*comp)) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "component %s%s%s has no public key: import the "
                           "public key with the private key", name,
                           group != NULL ? " " : "", group != NULL ? group : "");
            ok = 0;
        }
        if (!ok) {
            clear_components(key);
            return 0;
        }
    }
    key->state = is_pub ? HYBRID_HAVE_PUBKEY : HYBRID_HAVE_PRVKEY;
    return 1;
}

/* --- Seeded keys (CFRG framework instances, draft-irtf-cfrg-hybrid-kems-12 §5.2) --- */

static int extract_pubkey(const HYBRID_KEY *key, uint8_t *buf, size_t buflen);
static int extract_prvkey(const HYBRID_KEY *key, uint8_t *buf, size_t buflen);

/*
 * expandDecapsKeyG (hybrid-kems §5.1.1; X-Wing's expandDecapsulationKey): fill
 * the empty key's components from its seed and keep the seed. SHAKE-256(seed)
 * gives the ML-KEM seed d||z, then the group's Nseed bytes, whose RandomScalar
 * (hybrid_group_key_from_seed) gives the group's private key: the bytes as is
 * for X25519 and X448, rejection sampling for P-256 and P-384. The components
 * derive their public keys themselves. The ML-KEM seed is
 * imported into whichever provider the component's property query resolves to;
 * one without ML-KEM seed import fails here, by design, rather than yield a key
 * that is not its seed's (pin alg2-propquery). SHAKE-256 is
 * fetched with a NULL property query, as the combiner fetches SHA3-256
 * (hybrid_kem.c).
 */
static int seed_expand(HYBRID_KEY *key, const unsigned char *seed)
{
    unsigned char x[HYBRID_MLKEM_SEED_LEN + HYBRID_CFRG_MAX_NSEED];
    EVP_MD *shake = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM p[2];
    int ok = 0;

    size_t tlen;

    if (!HYBRID_KEY_SEEDED(key)
            || (tlen = key->cfrg->t_nseed) > HYBRID_CFRG_MAX_NSEED)
        return 0;
    shake = EVP_MD_fetch(key->libctx, "SHAKE256", NULL);
    md = EVP_MD_CTX_new();
    if (shake == NULL || md == NULL
            || EVP_DigestInit_ex(md, shake, NULL) <= 0
            || EVP_DigestUpdate(md, seed, HYBRID_CFRG_SEED_LEN) <= 0
            || EVP_DigestFinalXOF(md, x, HYBRID_MLKEM_SEED_LEN + tlen) <= 0)
        goto end;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, x,
                                             HYBRID_MLKEM_SEED_LEN);
    p[1] = OSSL_PARAM_construct_end();
    pc = EVP_PKEY_CTX_new_from_name(key->libctx, HYBRID_KEY_ALG2_NAME(key),
                                    HYBRID_KEY_ALG2_PROPQ(key));
    if (pc == NULL || EVP_PKEY_fromdata_init(pc) <= 0
            || EVP_PKEY_fromdata(pc, &HYBRID_KEY_COMP(key, HYBRID_COMP_ALG2),
                                 EVP_PKEY_KEYPAIR, p) <= 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                       "%s: its private key is a seed, which %s could not "
                       "import (alg2-propquery: %s). This needs a provider "
                       "that imports a seed: the default provider does from "
                       "OpenSSL 3.5; running: %s",
                       hybrid_key_name(key), HYBRID_KEY_ALG2_NAME(key),
                       HYBRID_KEY_ALG2_PROPQ(key) != NULL
                           ? HYBRID_KEY_ALG2_PROPQ(key) : "not set",
                       OpenSSL_version(OPENSSL_VERSION));
        goto end;
    }
    HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1) =
        hybrid_group_key_from_seed(key->libctx, HYBRID_KEY_ALG1_PROPQ(key),
                                   HYBRID_KEY_ALG1_NAME(key),
                                   HYBRID_KEY_ALG1_GROUP(key),
                                   x + HYBRID_MLKEM_SEED_LEN, tlen);
    if (HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1) == NULL)
        goto end;
    memcpy(key->seed, seed, HYBRID_CFRG_SEED_LEN);
    key->state = HYBRID_HAVE_PRVKEY;
    ok = 1;
end:
    if (!ok)
        clear_components(key);
    OPENSSL_cleanse(x, sizeof(x));
    EVP_PKEY_CTX_free(pc);
    EVP_MD_CTX_free(md);
    EVP_MD_free(shake);
    return ok;
}

/*
 * Import a seeded key. A public key given beside the seed must be the one the
 * seed derives (length already checked by the caller); a mismatch is refused.
 */
static int import_seed(HYBRID_KEY *key, const unsigned char *seed,
                       const unsigned char *pub, size_t publen)
{
    unsigned char *buf = NULL;
    int ok;

    if (!seed_expand(key, seed))
        return 0;
    if (publen != 0 && (buf = OPENSSL_malloc(publen)) == NULL) {
        clear_components(key);
        return 0;
    }
    ok = publen == 0 || (extract_pubkey(key, buf, publen)
                         && memcmp(buf, pub, publen) == 0);
    OPENSSL_free(buf);
    if (!ok) {
        clear_components(key);
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "seed does not derive the public key given with it");
    }
    return ok;
}

/*
 * A seeded row's private key is its seed alone. The expanded key stays inside
 * the provider: draft-connolly-cfrg-xwing-kem-11, "Keeping expanded
 * decapsulation key around": it MUST NOT be transmitted between
 * implementations (MAL-BIND-K-PK/K-CT do not hold for it).
 */
static void raise_seed_only(void)
{
    ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                   "the private key of this algorithm is its seed only");
}

/* --- Key-file support for raw-key rows (X-Wing, draft §5.8) --- */

/* A public key from its raw bytes (the KEM's import layout). */
int hybrid_key_load_raw_pub(HYBRID_KEY *key, const unsigned char *pub,
                            size_t len)
{
    return key->is_kem && key->state == HYBRID_HAVE_NOKEYS
        && len == hybrid_key_pubkey_bytes(key)
        && load_concat_kem_keys(key, pub, 1, NULL);
}

/* A private key from its seed alone (seeded rows). */
int hybrid_key_load_seed(HYBRID_KEY *key, const unsigned char *seed, size_t len)
{
    return HYBRID_KEY_SEEDED(key)
        && key->state == HYBRID_HAVE_NOKEYS && len == sizeof(key->seed)
        && import_seed(key, seed, NULL, 0);
}

/* The raw public key (the KEM's export layout), allocated. */
int hybrid_key_raw_pub(const HYBRID_KEY *key, unsigned char **out,
                       size_t *outlen)
{
    size_t len = hybrid_key_pubkey_bytes(key);
    unsigned char *buf;

    if (!key->is_kem || !hybrid_have_pubkey(key)
            || (buf = OPENSSL_malloc(len)) == NULL)
        return 0;
    if (!extract_pubkey(key, buf, len)) {
        OPENSSL_free(buf);
        return 0;
    }
    *out = buf;
    *outlen = len;
    return 1;
}

static int hybrid_import(void *vkey, int selection,
                          const OSSL_PARAM params[])
{
    HYBRID_KEY *key = vkey;
    const OSSL_PARAM *p;
    const void *pubenc = NULL, *prvenc = NULL, *seedenc = NULL;
    size_t publen = 0, prvlen = 0, seedlen = 0;
    int include_private;

    if (!HYBRID_ARG(key) || !HYBRID_ARG(params)
            || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    /* Import fills an empty key; it never replaces (and leaks) material. */
    if (key->state != HYBRID_HAVE_NOKEYS) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "hybrid import into a key that already holds material");
        return 0;
    }

    include_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) ? 1 : 0;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p == NULL)
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL
            && OSSL_PARAM_get_octet_string_ptr(p, &pubenc, &publen) != 1)
        return 0;

    if (include_private) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (p != NULL && HYBRID_KEY_SEEDED(key)) {
            raise_seed_only();
            return 0;
        }
        if (p != NULL
                && OSSL_PARAM_get_octet_string_ptr(p, &prvenc, &prvlen) != 1)
            return 0;
        /* A seed is the whole private key of a seeded row; no other row has
         * one, and a seed it cannot use is refused, not dropped. */
        p = OSSL_PARAM_locate_const(params, HYBRID_PKEY_PARAM_SEED);
        if (p != NULL) {
            if (OSSL_PARAM_get_octet_string_ptr(p, &seedenc, &seedlen) != 1)
                return 0;
            if (!HYBRID_KEY_SEEDED(key)
                    || seedlen != HYBRID_CFRG_SEED_LEN) {
                ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                               !HYBRID_KEY_SEEDED(key)
                               ? "this algorithm has no seed form"
                               : "seed must be %d bytes",
                               HYBRID_CFRG_SEED_LEN);
                return 0;
            }
        }
    }

    if (publen == 0 && prvlen == 0 && seedlen == 0)
        return 0;

    /* Signature keys: the key-file blobs, which are oqsprovider's raw form
     * too, so keys move between the two providers. No spec defines them
     * (HYBRID_BLOB_NCOMP). */
    if (!key->is_kem)
        return prvlen != 0
            ? hybrid_key_load_prv_blob_sig(key, prvenc, prvlen, pubenc, publen)
            : hybrid_key_load_pub_blob(key, pubenc, publen);

    /* KEMs: the components' raw keys concatenated, as the default provider's
     * hybrid KEMs (MLX) import them. The public key is the TLS key share of
     * RFC 10024 (ex draft-ietf-tls-ecdhe-mlkem); no spec defines the private
     * key, so this is OpenSSL's MLX layout. */
    if (publen != 0 && publen != hybrid_key_pubkey_bytes(key))
        return 0;
    if (prvlen != 0 && prvlen != hybrid_key_prvkey_bytes(key))
        return 0;

    if (seedlen != 0)
        return import_seed(key, seedenc, pubenc, publen);
    if (prvlen != 0)
        return load_concat_kem_keys(key, prvenc, 0,
                                    publen != 0 ? pubenc : NULL);
    return load_concat_kem_keys(key, pubenc, 1, NULL);
}

/*
 * Extract concatenated public key bytes from both sub-keys.
 * Caller provides buffer of hybrid_key_pubkey_bytes(key) size.
 */
/* Copy the raw public key of `pk`, a component of the hybrid algorithm `alg`,
 * into buf. `len` is its size in the size table; a key of another length fails
 * with an error that says so. */
static int extract_component_pub(const char *alg, EVP_PKEY *pk, uint8_t *buf,
                                 size_t len)
{
    unsigned char *tmp = NULL;
    size_t tlen = 0;
    int ok = hybrid_component_raw_pub(pk, &tmp, &tlen)
        && hybrid_component_len_ok(alg, pk, "public key", tlen, len);

    if (ok)
        memcpy(buf, tmp, len);
    OPENSSL_free(tmp);
    return ok;
}

static int
extract_pubkey(const HYBRID_KEY *key, uint8_t *buf, size_t buflen)
{
    size_t off[HYBRID_MAX_COMP], len[HYBRID_MAX_COMP];
    unsigned i, n = HYBRID_KEY_NCOMP(key);

    if (buflen < hybrid_key_pubkey_bytes(key))
        return 0;

    key_slot_offsets(key, 1, off, len);

    for (i = 0; i < n; i++)
        if (!extract_component_pub(hybrid_key_name(key), HYBRID_KEY_COMP(key, i),
                                   buf + off[i], len[i]))
            return 0;
    return 1;
}

/* Callback arg for EVP_PKEY_export — used for private key extraction */
typedef struct {
    uint8_t *buf;
    size_t off;
    size_t len;
    int found;
    const char *alg;    /* hybrid algorithm; named in errors */
    EVP_PKEY *comp;     /* component being exported; named in errors */
} EXPORT_PRV_ARG;

static int export_prv_cb(const OSSL_PARAM *params, void *varg)
{
    EXPORT_PRV_ARG *arg = varg;
    const OSSL_PARAM *p;
    const void *data;
    size_t len;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (p == NULL)
        return 1;

    /* An integer private key (EC, curveSM2: the scalar) goes in as a
     * big-endian number of the slot's fixed width, as the components' size
     * row records it (and the default provider's MLX tables size it: 32 bytes
     * for P-256); load_component_priv reads it back. */
    if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) {
        BIGNUM *bn = BN_secure_new();
        int ok = bn != NULL && OSSL_PARAM_get_BN(p, &bn)
                 && BN_bn2binpad(bn, arg->buf + arg->off, (int)arg->len)
                    == (int)arg->len;

        BN_clear_free(bn);
        if (!ok)
            return 0;
        arg->found = 1;
        return 1;
    }
    if (OSSL_PARAM_get_octet_string_ptr(p, &data, &len) != 1)
        return 0;
    if (!hybrid_component_len_ok(arg->alg, arg->comp, "private key", len,
                                 arg->len))
        return 0;

    memcpy(arg->buf + arg->off, data, len);
    arg->found = 1;
    return 1;
}

/* A KEM's concatenated private keys (MLX layout) into buf, which holds exactly
 * hybrid_key_prvkey_bytes(key); each component exports its own. */
static int
extract_prvkey(const HYBRID_KEY *key, uint8_t *buf, size_t buflen)
{
    EXPORT_PRV_ARG sub;
    /* The whole key pair: an EC component exports its private key only
     * beside its public key; export_prv_cb takes the private part. */
    int prv_sel = OSSL_KEYMGMT_SELECT_KEYPAIR
                | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS;
    size_t off[HYBRID_MAX_COMP], len[HYBRID_MAX_COMP];
    unsigned i;

    if (buflen != hybrid_key_prvkey_bytes(key))
        return 0;
    key_slot_offsets(key, 0, off, len);
    sub.buf = buf;
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
        sub.found = 0;
        sub.off = off[i];
        sub.len = len[i];
        sub.alg = hybrid_key_name(key);
        sub.comp = HYBRID_KEY_COMP(key, i);
        if (!EVP_PKEY_export(HYBRID_KEY_COMP(key, i), prv_sel,
                             export_prv_cb, &sub)
                || !sub.found)
            return 0;
    }
    return 1;
}

static int hybrid_export(void *vkey, int selection,
                          OSSL_CALLBACK *param_cb, void *cbarg)
{
    HYBRID_KEY *key = vkey;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    uint8_t *pubbuf = NULL, *prvbuf = NULL, *sigprv = NULL;
    size_t publen, prvlen, sigprvlen = 0;
    int ret = 0;

    if (!HYBRID_ARG(key) || !HYBRID_ARG(param_cb) || !hybrid_have_pubkey(key))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;

    publen = hybrid_key_pubkey_bytes(key);
    prvlen = hybrid_key_prvkey_bytes(key);

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL)
        return 0;

    /* Export public keys: the blob for signatures (see hybrid_import), the
     * concatenated components for KEMs */
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (!key->is_kem) {
            if (!hybrid_encode_pub_blob(key, &pubbuf, &publen))
                goto err;
        } else if ((pubbuf = OPENSSL_malloc(publen)) == NULL
                   || !extract_pubkey(key, pubbuf, publen)) {
            goto err;
        }
        if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                               pubbuf, publen))
            goto err;
    }

    /* Signature private keys: oqsprovider's raw form (hybrid_encode_priv_raw_sig) */
    if (!key->is_kem && hybrid_have_prvkey(key)
        && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) {
        if (!hybrid_encode_priv_raw_sig(key, &sigprv, &sigprvlen)
            || !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PRIV_KEY,
                                                 sigprv, sigprvlen))
            goto err;
    }

    /* KEM private keys: a seeded key's seed alone (raise_seed_only), else the
     * components' own exports, concatenated. */
    if (key->is_kem && hybrid_have_prvkey(key)
        && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) {
        if (HYBRID_KEY_SEEDED(key)) {
            if (!OSSL_PARAM_BLD_push_octet_string(bld, HYBRID_PKEY_PARAM_SEED,
                                                  key->seed,
                                                  sizeof(key->seed)))
                goto err;
        } else {
            prvbuf = OPENSSL_secure_zalloc(prvlen);
            if (prvbuf == NULL
                || !extract_prvkey(key, prvbuf, prvlen)
                || !OSSL_PARAM_BLD_push_octet_string(bld,
                                                     OSSL_PKEY_PARAM_PRIV_KEY,
                                                     prvbuf, prvlen))
                goto err;
        }
    }

    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL)
        goto err;

    ret = param_cb(params, cbarg);

err:
    /*
     * OSSL_PARAM_free() does not wipe payloads, so cleanse the private-key and
     * seed copies the param builder made before releasing it.
     */
    if (params != NULL) {
        static const char *const secret[] = {
            OSSL_PKEY_PARAM_PRIV_KEY, HYBRID_PKEY_PARAM_SEED
        };
        size_t s;

        for (s = 0; s < sizeof(secret) / sizeof(secret[0]); s++) {
            OSSL_PARAM *pp = OSSL_PARAM_locate(params, secret[s]);

            if (pp != NULL && pp->data != NULL)
                OPENSSL_cleanse(pp->data, pp->data_size);
        }
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    OPENSSL_secure_clear_free(prvbuf, prvlen);
    OPENSSL_clear_free(sigprv, sigprvlen);
    OPENSSL_free(pubbuf);
    return ret;
}

static const OSSL_PARAM hybrid_imexport_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_SEED, NULL, 0),   /* seeded rows */
    OSSL_PARAM_END
};

static const OSSL_PARAM *hybrid_kem_imexport_types(int selection)
{
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
        return hybrid_imexport_types;
    return NULL;
}

/* --- get_params / gettable_params --- */

/*
 * Indexed component-extraction param names (issue #135, 2->N), one per logical
 * component. Single-sourced on the HYBRID_PKEY_PARAM_COMP* macros so a name used
 * in the get_params loop below matches the literal advertised in hybrid_gettable[].
 */
static const char *const hybrid_comp_pub_param[HYBRID_MAX_COMP] = {
    HYBRID_PKEY_PARAM_COMP0_PUB, HYBRID_PKEY_PARAM_COMP1_PUB,
    HYBRID_PKEY_PARAM_COMP2_PUB, HYBRID_PKEY_PARAM_COMP3_PUB,
};
static const char *const hybrid_comp_priv_param[HYBRID_MAX_COMP] = {
    HYBRID_PKEY_PARAM_COMP0_PRIV, HYBRID_PKEY_PARAM_COMP1_PRIV,
    HYBRID_PKEY_PARAM_COMP2_PRIV, HYBRID_PKEY_PARAM_COMP3_PRIV,
};

static const OSSL_PARAM hybrid_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_size_t(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_SEED, NULL, 0),   /* seeded rows */
    /* Signature keys advertise an empty mandatory digest ("no prehash"), which
     * is how CMS/ASN1 detect a one-shot signer (cms_signature_nomd) and take the
     * EVP_DigestSign one-shot path instead of streaming Update/Final, which we
     * do not implement. Mirrors ML-DSA/EdDSA. */
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    /* Component extraction: each component's standalone SPKI (public)
     * and PKCS#8 (private) DER. The classic/pq spelling is the 2-component view;
     * the indexed hybrid-compN-* spelling (issue #135, 2->N) covers every
     * logical component, as a hybrid may concatenate more than two (RFC 9954
     * allows any count; the draft-preussmattsson-tls-hqckem PQ/PQ/T groups are
     * the first three-component rows). */
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_CLASSIC_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_PQ_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_CLASSIC_PRIV, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_PQ_PRIV, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP0_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP1_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP2_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP3_PUB, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP0_PRIV, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP1_PRIV, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP2_PRIV, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_COMP3_PRIV, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *hybrid_kem_gettable_params(void *provctx)
{
    return hybrid_gettable;
}

static int hybrid_get_params_fn(void *vkey, OSSL_PARAM params[])
{
    HYBRID_KEY *key = vkey;
    OSSL_PARAM *p;
    size_t max_size;

    if (!HYBRID_ARG(key))
        return 0;
    if (params == NULL)
        return 1;

    /* Report the PQ component's key size; a hybrid's "bits" is otherwise
     * ill-defined and the PQ half dominates. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL) {
        EVP_PKEY *pq = HYBRID_KEY_COMP(key, HYBRID_COMP_ALG2);
        int bits = pq != NULL ? EVP_PKEY_get_bits(pq) : 0;

        if (!OSSL_PARAM_set_int(p, bits))
            return 0;
    }

    /* Hybrid security is bounded by the weaker component — derive it, don't
     * hardcode (it differs per algorithm: e.g. ML-DSA-44/65/87 -> ~128/192/256,
     * P-256/384/521 -> 128/192/256). */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL) {
        int sec = 0;
        unsigned i;

        for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
            int s;

            if (HYBRID_KEY_COMP(key, i) == NULL)
                continue;
            s = EVP_PKEY_get_security_bits(HYBRID_KEY_COMP(key, i));
            if (sec == 0 || s < sec)
                sec = s;
        }
        if (!OSSL_PARAM_set_int(p, sec))
            return 0;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != NULL) {
        if (key->is_kem)
            max_size = hybrid_kem_ctext_bytes(key);
        else
            max_size = hybrid_sig_max_sig_bytes(key);
        if (!OSSL_PARAM_set_size_t(p, max_size))
            return 0;
    }

    /* Signature keys are one-shot: report an empty mandatory digest so CMS and
     * the ASN1 signing machinery skip streaming DigestSignUpdate (unimplemented)
     * and use EVP_DigestSign directly. See hybrid_gettable[]. */
    if (!key->is_kem) {
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
        if (p != NULL && !OSSL_PARAM_set_utf8_string(p, ""))
            return 0;
    }

    /* Return encoded public key if requested and available */
    if (hybrid_have_pubkey(key)) {
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
        if (p == NULL)
            p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
        if (p != NULL && !key->is_kem) {
            /* signatures: the blob, as export hands it out */
            unsigned char *blob = NULL;
            size_t bloblen = 0;
            int ok = hybrid_encode_pub_blob(key, &blob, &bloblen)
                && OSSL_PARAM_set_octet_string(p, blob, bloblen);

            OPENSSL_free(blob);
            if (!ok)
                return 0;
        } else if (p != NULL) {
            size_t publen = hybrid_key_pubkey_bytes(key);

            p->return_size = publen;
            if (p->data != NULL) {
                if (p->data_size < publen)
                    return 0;
                if (!extract_pubkey(key, p->data, publen))
                    return 0;
            }
        }

        /* Component extraction: each component's standalone SPKI,
         * d2i_PUBKEY-able into a usable EVP_PKEY. The classic/pq names are the
         * 2-component view (component 0 == classical, component 1 == PQ); the
         * indexed hybrid-compN-* names expose every logical component
         * 0..n_comp-1, as a concat hybrid may have more than two. */
        unsigned i;

        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_CLASSIC_PUB);
        if (p != NULL && !hybrid_component_spki_param(p, HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1)))
            return 0;
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_PQ_PUB);
        if (p != NULL && !hybrid_component_spki_param(p, HYBRID_KEY_COMP(key, HYBRID_COMP_ALG2)))
            return 0;
        for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
            p = OSSL_PARAM_locate(params, hybrid_comp_pub_param[i]);
            if (p != NULL && !hybrid_component_spki_param(p, HYBRID_KEY_COMP(key, i)))
                return 0;
        }
    } /* hybrid_have_pubkey */

    /* The private halves, as standalone PKCS#8, when this key holds them. */
    if (hybrid_have_prvkey(key)) {
        unsigned i;

        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_SEED);
        if (p != NULL && HYBRID_KEY_SEEDED(key)
                && !OSSL_PARAM_set_octet_string(p, key->seed, sizeof(key->seed)))
            return 0;

        /* A seeded key's private halves are expanded key: refused. */
        if (HYBRID_KEY_SEEDED(key)) {
            int asked = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_CLASSIC_PRIV) != NULL
                || OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_PQ_PRIV) != NULL;

            for (i = 0; !asked && i < HYBRID_KEY_NCOMP(key); i++)
                asked = OSSL_PARAM_locate(params, hybrid_comp_priv_param[i]) != NULL;
            if (asked) {
                raise_seed_only();
                return 0;
            }
            return 1;
        }

        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_CLASSIC_PRIV);
        if (p != NULL && !hybrid_component_pkcs8_param(p, HYBRID_KEY_COMP(key, HYBRID_COMP_ALG1)))
            return 0;
        p = OSSL_PARAM_locate(params, HYBRID_PKEY_PARAM_PQ_PRIV);
        if (p != NULL && !hybrid_component_pkcs8_param(p, HYBRID_KEY_COMP(key, HYBRID_COMP_ALG2)))
            return 0;
        for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
            p = OSSL_PARAM_locate(params, hybrid_comp_priv_param[i]);
            if (p != NULL && !hybrid_component_pkcs8_param(p, HYBRID_KEY_COMP(key, i)))
                return 0;
        }
    }

    return 1;
}

/* --- set_params / settable_params --- */

static const OSSL_PARAM hybrid_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *hybrid_kem_settable_params(void *provctx)
{
    return hybrid_settable;
}

static int hybrid_set_params_fn(void *vkey, const OSSL_PARAM params[])
{
    HYBRID_KEY *key = vkey;
    const OSSL_PARAM *p;
    const void *pubenc;
    size_t publen;

    if (!HYBRID_ARG(key))
        return 0;
    if (params == NULL)
        return 1;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        OPENSSL_free(key->propq);
        key->propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p, &key->propq, 0))
            return 0;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p == NULL)
        return 1;

    if (hybrid_have_pubkey(key))
        return 0; /* no mutation */

    if (!OSSL_PARAM_get_octet_string_ptr(p, &pubenc, &publen))
        return 0;
    if (!key->is_kem)
        return hybrid_key_load_pub_blob(key, pubenc, publen);
    if (publen != hybrid_key_pubkey_bytes(key))
        return 0;

    return load_concat_kem_keys(key, pubenc, 1, NULL);
}

/* --- Key Generation --- */

typedef struct {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const char *comp_propq[HYBRID_MAX_COMP];  /* per-component, borrowed from provctx */
    int selection;
    int is_kem;
    unsigned int algo_idx;
    /* Set only for a define-kem slot (hybrid_defined_kem_gen_init below);
     * NULL for every static row. Takes precedence over algo_idx in
     * hybrid_gen(). Borrowed (provider-ctx-owned), outlives this gen ctx. */
    HYBRID_KEM_DEFINE *def;
    unsigned int log_mask;      /* the provider instance's HYBRID_LOG */
    int have_seed;              /* derandomized keygen of a seeded row */
    unsigned char seed[HYBRID_CFRG_SEED_LEN];
} HYBRID_GEN_CTX;

static void *hybrid_gen(void *vgctx, OSSL_CALLBACK *cb, void *cbarg)
{
    HYBRID_GEN_CTX *gctx = vgctx;
    HYBRID_KEY *key;
    char *propq;
    unsigned i;

    if (!HYBRID_ARG(gctx))
        return NULL;

    propq = gctx->propq;
    gctx->propq = NULL;
    key = gctx->def != NULL
        ? hybrid_key_new_defined(gctx->def, gctx->libctx, propq)
        : hybrid_key_new(gctx->is_kem, gctx->algo_idx, gctx->libctx, propq);
    if (key == NULL)
        return NULL;
    memcpy(key->comp_propq, gctx->comp_propq, sizeof(key->comp_propq));

    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;

    /* A seeded row's key is its seed: generated and expanded (the draft's
     * GenerateKeyPair), or the one given expanded (GenerateKeyPairDerand). */
    if (HYBRID_KEY_SEEDED(key)) {
        unsigned char seed[HYBRID_CFRG_SEED_LEN];
        int ok = gctx->have_seed
            ? seed_expand(key, gctx->seed)
            : RAND_priv_bytes_ex(key->libctx, seed, sizeof(seed), 0) > 0
              && seed_expand(key, seed);

        OPENSSL_cleanse(seed, sizeof(seed));
        if (!ok) {
            hybrid_key_free(key);
            return NULL;
        }
    } else {
        for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
            HYBRID_KEY_COMP(key, i) =
                hybrid_component_keygen(key->libctx,
                                        hybrid_key_comp_propq(key, i),
                                        hybrid_key_comp_name(key, i),
                                        hybrid_key_comp_group(key, i),
                                        hybrid_key_comp_modulus_bits(key, i));
            /* Any component failing leaves an unusable hybrid: free the whole
             * (partially generated) key so no component leaks, and fail. */
            if (HYBRID_KEY_COMP(key, i) == NULL) {
                hybrid_key_free(key);
                return NULL;
            }
        }
        key->state = HYBRID_HAVE_PRVKEY;
    }
    if ((gctx->log_mask & HYBRID_LOG_OPS) != 0) {
        const OSSL_PROVIDER *prov[HYBRID_MAX_COMP] = { NULL };

        for (i = 0; i < HYBRID_KEY_NCOMP(key); i++)
            prov[i] = EVP_PKEY_get0_provider(HYBRID_KEY_COMP(key, i));
        hybrid_log_op(gctx->log_mask, key, "keygen", prov);
    }
    return key;
}

static void hybrid_gen_cleanup(void *vgctx)
{
    HYBRID_GEN_CTX *gctx = vgctx;

    if (gctx == NULL)
        return;
    OPENSSL_free(gctx->propq);
    OPENSSL_clear_free(gctx, sizeof(*gctx));   /* the seed, if any */
}

static const OSSL_PARAM gen_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_octet_string(HYBRID_PKEY_PARAM_SEED, NULL, 0),   /* seeded rows */
    OSSL_PARAM_END
};

static int hybrid_gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
    HYBRID_GEN_CTX *gctx = vgctx;
    const OSSL_PARAM *p;

    if (!HYBRID_ARG(gctx))
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        OPENSSL_free(gctx->propq);
        gctx->propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p, &gctx->propq, 0))
            return 0;
    }
    p = OSSL_PARAM_locate_const(params, HYBRID_PKEY_PARAM_SEED);
    if (p != NULL) {
        void *seed = gctx->seed;
        size_t len = 0;

        if (!gctx->is_kem
                || !HYBRID_KEM_ROW_SEEDED(gctx->algo_idx)) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "this algorithm has no seed form");
            return 0;
        }
        if (OSSL_PARAM_get_octet_string(p, &seed, sizeof(gctx->seed), &len) != 1
                || len != sizeof(gctx->seed)) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "seed must be %d bytes", HYBRID_CFRG_SEED_LEN);
            return 0;
        }
        gctx->have_seed = 1;
    }
    return 1;
}

static const OSSL_PARAM *hybrid_gen_settable_params(void *vgctx,
                                                      void *provctx)
{
    return gen_settable;
}

/*
 * Shared keymgmt dispatch entries. NEW and GEN_INIT stay per-row (the ABI
 * never hands those callbacks the fetched algorithm name); every other
 * entry is the same function for every hybrid keymgmt, including the
 * define-kem slots.
 */
#define HYBRID_KMGMT_DISPATCH(newfn, geninitfn)                              \
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))newfn },                        \
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))hybrid_key_load },             \
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))hybrid_key_free },             \
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))hybrid_kem_has },               \
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))hybrid_kem_match },           \
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))hybrid_kem_dup },               \
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))hybrid_import },             \
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                        \
      (void (*)(void))hybrid_kem_imexport_types },                           \
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))hybrid_export },             \
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                        \
      (void (*)(void))hybrid_kem_imexport_types },                           \
    { OSSL_FUNC_KEYMGMT_GET_PARAMS,                                          \
      (void (*)(void))hybrid_get_params_fn },                                \
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                     \
      (void (*)(void))hybrid_kem_gettable_params },                          \
    { OSSL_FUNC_KEYMGMT_SET_PARAMS,                                          \
      (void (*)(void))hybrid_set_params_fn },                                \
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                     \
      (void (*)(void))hybrid_kem_settable_params },                          \
    { OSSL_FUNC_KEYMGMT_GEN_INIT,                                            \
      (void (*)(void))geninitfn },                                           \
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                      \
      (void (*)(void))hybrid_gen_set_params },                               \
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                 \
      (void (*)(void))hybrid_gen_settable_params },                          \
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))hybrid_gen },                   \
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP,                                         \
      (void (*)(void))hybrid_gen_cleanup },                                  \
    { 0, NULL }

/*
 * Macro to declare per-algorithm keymgmt_new and keymgmt_gen_init,
 * plus the dispatch table. is_kem_val: 1=KEM, 0=SIG.
 */
#define DECLARE_HYBRID_KMGMT(name, is_kem_val, variant)                      \
    static void *hybrid_##name##_new(void *provctx)                          \
    {                                                                        \
        HYBRID_PROV_CTX *ctx = provctx;                                      \
        OSSL_LIB_CTX *libctx =                                               \
            ctx ? HYBRID_COMPONENT_LIBCTX(ctx) : NULL;                       \
        HYBRID_KEY *k = hybrid_key_new(is_kem_val, variant, libctx, NULL);   \
        if (k != NULL && ctx != NULL)                                        \
            memcpy(k->comp_propq, ctx->comp_propq, sizeof(k->comp_propq));    \
        return k;                                                            \
    }                                                                        \
    static void *hybrid_##name##_gen_init(void *provctx, int selection,      \
                                          const OSSL_PARAM params[])         \
    {                                                                        \
        HYBRID_PROV_CTX *pctx = provctx;                                     \
        HYBRID_GEN_CTX *gctx;                                               \
        /* Accept any selection asking for key material — in particular the   \
         * OSSL_KEYMGMT_SELECT_KEYPAIR libssl passes when generating a TLS     \
         * key-share (issue #45). KEYPAIR covers PUBLIC_KEY|PRIVATE_KEY;       \
         * DOMAIN_PARAMETERS is also accepted (paramgen-style init). gen()     \
         * always produces a full keypair regardless. */                      \
        if (pctx == NULL                                                     \
                || (selection & (OSSL_KEYMGMT_SELECT_KEYPAIR                  \
                        | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) == 0)      \
            return NULL;                                                     \
        gctx = OPENSSL_zalloc(sizeof(*gctx));                                \
        if (gctx == NULL) return NULL;                                       \
        gctx->is_kem = is_kem_val;                                          \
        gctx->algo_idx = variant;                                            \
        gctx->libctx = HYBRID_COMPONENT_LIBCTX(pctx);                       \
        memcpy(gctx->comp_propq, pctx->comp_propq, sizeof(gctx->comp_propq));\
        gctx->log_mask = pctx->log_mask;                                     \
        gctx->selection = selection;                                         \
        if (!hybrid_gen_set_params(gctx, params)) {                          \
            hybrid_gen_cleanup(gctx);                                        \
            return NULL;                                                     \
        }                                                                    \
        return gctx;                                                         \
    }                                                                        \
    const OSSL_DISPATCH hybrid_##name##_kmgmt_functions[] = {                \
        HYBRID_KMGMT_DISPATCH(hybrid_##name##_new, hybrid_##name##_gen_init) \
    }

/* KEM keymgmt instances — generated from the master list in hybrid_prov.h.
 * Each row binds its keymgmt thunks to the matching info-table index. */
#define HYBRID_KEM_KMGMT_ROW(cf, ...) \
    DECLARE_HYBRID_KMGMT(cf, 1, HYBRID_KEM_IDX_##cf);
HYBRID_KEM_LIST(HYBRID_KEM_KMGMT_ROW, HYBRID_KEM_KMGMT_ROW)
#undef HYBRID_KEM_KMGMT_ROW

/* Signature keymgmt instances — generated from the master list. */
#define HYBRID_SIG_KMGMT_ROW(cf, ...) \
    DECLARE_HYBRID_KMGMT(cf, 0, HYBRID_SIG_IDX_##cf);
HYBRID_SIG_LIST(HYBRID_SIG_KMGMT_ROW)
#undef HYBRID_SIG_KMGMT_ROW

/*
 * The keymgmt of declared KEM n (see hybrid_defined_kem_kmgmt_functions in
 * hybrid_prov.h). Served only by an instance with more than n of them; the
 * bound is checked again all the same.
 */
#define DECLARE_HYBRID_DEFINED_KMGMT(n)                                      \
    static void *hybrid_defined_kem_##n##_new(void *provctx)                 \
    {                                                                        \
        HYBRID_PROV_CTX *ctx = provctx;                                     \
        if (ctx == NULL || (n) >= ctx->n_defined_kems)                      \
            return NULL;                                                    \
        return hybrid_key_new_defined(ctx->defined_kems[n],                 \
                                      HYBRID_COMPONENT_LIBCTX(ctx), NULL);  \
    }                                                                        \
    static void *hybrid_defined_kem_##n##_gen_init(void *provctx,            \
                                                   int selection,            \
                                                   const OSSL_PARAM params[])\
    {                                                                        \
        HYBRID_PROV_CTX *pctx = provctx;                                    \
        HYBRID_GEN_CTX *gctx;                                               \
        if (pctx == NULL || (n) >= pctx->n_defined_kems                     \
                || (selection & (OSSL_KEYMGMT_SELECT_KEYPAIR                 \
                        | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) == 0)      \
            return NULL;                                                    \
        gctx = OPENSSL_zalloc(sizeof(*gctx));                               \
        if (gctx == NULL) return NULL;                                      \
        gctx->is_kem = 1;                                                    \
        gctx->def = pctx->defined_kems[n];                                  \
        gctx->libctx = HYBRID_COMPONENT_LIBCTX(pctx);                       \
        memcpy(gctx->comp_propq, gctx->def->comp_propq,                     \
               sizeof(gctx->comp_propq));                                   \
        gctx->log_mask = pctx->log_mask;                                    \
        gctx->selection = selection;                                        \
        if (!hybrid_gen_set_params(gctx, params)) {                         \
            hybrid_gen_cleanup(gctx);                                       \
            return NULL;                                                    \
        }                                                                   \
        return gctx;                                                        \
    }                                                                        \
    static const OSSL_DISPATCH hybrid_defined_kem_##n##_kmgmt_functions[] = { \
        HYBRID_KMGMT_DISPATCH(hybrid_defined_kem_##n##_new,                  \
                              hybrid_defined_kem_##n##_gen_init)             \
    }

DECLARE_HYBRID_DEFINED_KMGMT(0);  DECLARE_HYBRID_DEFINED_KMGMT(1);
DECLARE_HYBRID_DEFINED_KMGMT(2);  DECLARE_HYBRID_DEFINED_KMGMT(3);
DECLARE_HYBRID_DEFINED_KMGMT(4);  DECLARE_HYBRID_DEFINED_KMGMT(5);
DECLARE_HYBRID_DEFINED_KMGMT(6);  DECLARE_HYBRID_DEFINED_KMGMT(7);
DECLARE_HYBRID_DEFINED_KMGMT(8);  DECLARE_HYBRID_DEFINED_KMGMT(9);
DECLARE_HYBRID_DEFINED_KMGMT(10); DECLARE_HYBRID_DEFINED_KMGMT(11);
DECLARE_HYBRID_DEFINED_KMGMT(12); DECLARE_HYBRID_DEFINED_KMGMT(13);
DECLARE_HYBRID_DEFINED_KMGMT(14); DECLARE_HYBRID_DEFINED_KMGMT(15);
#undef DECLARE_HYBRID_DEFINED_KMGMT

/* HYBRID_MAX_DEFINE_KEM entries, slot order == ctx->defined_kems[] order.
 * hybrid_prov.c indexes this by i < ctx->n_defined_kems when advertising. */
const OSSL_DISPATCH *hybrid_defined_kem_kmgmt_functions[HYBRID_MAX_DEFINE_KEM] = {
    hybrid_defined_kem_0_kmgmt_functions,  hybrid_defined_kem_1_kmgmt_functions,
    hybrid_defined_kem_2_kmgmt_functions,  hybrid_defined_kem_3_kmgmt_functions,
    hybrid_defined_kem_4_kmgmt_functions,  hybrid_defined_kem_5_kmgmt_functions,
    hybrid_defined_kem_6_kmgmt_functions,  hybrid_defined_kem_7_kmgmt_functions,
    hybrid_defined_kem_8_kmgmt_functions,  hybrid_defined_kem_9_kmgmt_functions,
    hybrid_defined_kem_10_kmgmt_functions, hybrid_defined_kem_11_kmgmt_functions,
    hybrid_defined_kem_12_kmgmt_functions, hybrid_defined_kem_13_kmgmt_functions,
    hybrid_defined_kem_14_kmgmt_functions, hybrid_defined_kem_15_kmgmt_functions,
};
#if HYBRID_MAX_DEFINE_KEM != 16
# error "hybrid_defined_kem_kmgmt_functions slot list must match HYBRID_MAX_DEFINE_KEM"
#endif
