/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "hybrid_prov.h"
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/decoder.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <limits.h>
#include <stdlib.h>
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"       /* composite (LAMPS) signatures, folded in here */
# include "composite_kem_prov.h"   /* composite (LAMPS) ML-KEM, folded in here */
#endif

/*
 * Component extraction. Emit component |comp|'s
 * SubjectPublicKeyInfo as DER into the OSSL_PARAM, so a caller can d2i_PUBKEY it
 * into a standalone, usable EVP_PKEY. Shared by the hybrid and composite keymgmt
 * get_params. i2d_PUBKEY drives the component's own provider encoder, so this
 * stays EVP-only and provider-agnostic.
 */
int hybrid_component_spki_param(OSSL_PARAM *p, EVP_PKEY *comp)
{
    unsigned char *der = NULL;
    int dlen;
    int ret = 0;

    if (p == NULL || comp == NULL)
        return 0;
    if ((dlen = i2d_PUBKEY(comp, &der)) <= 0)
        return 0;
    ret = OSSL_PARAM_set_octet_string(p, der, (size_t)dlen);
    OPENSSL_free(der);
    return ret;
}

/*
 * As above, but the PKCS#8 PrivateKeyInfo DER of component |comp|. The component
 * carries the actual private key of a real algorithm, so this serializes it the
 * same way any single-algorithm PKCS8 export would (via EVP_PKEY2PKCS8); the
 * private material is cleansed before the buffer is freed.
 */
int hybrid_component_pkcs8_param(OSSL_PARAM *p, EVP_PKEY *comp)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    unsigned char *der = NULL;
    int dlen;
    int ret = 0;

    if (p == NULL || comp == NULL)
        return 0;
    if ((p8 = EVP_PKEY2PKCS8(comp)) == NULL)
        return 0;
    if ((dlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &der)) > 0) {
        ret = OSSL_PARAM_set_octet_string(p, der, (size_t)dlen);
        OPENSSL_clear_free(der, (size_t)dlen);
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}

/* Serialize component |comp|'s RAW public key into a freshly allocated *out of
 * *outlen bytes (caller frees with OPENSSL_free): the PUB_KEY octet for EC /
 * X25519 / PQ, or i2d_PublicKey DER for RSA (no octet param). Returns 1 on
 * success. Shared concat primitive (hybrid slots + composite); design.md
 * "Precondition". */
int hybrid_component_raw_pub(EVP_PKEY *comp, unsigned char **out, size_t *outlen)
{
    size_t n = 0;
    unsigned char *der = NULL;
    int dlen;

    if (comp == NULL || out == NULL || outlen == NULL)
        return 0;
    if (EVP_PKEY_get_octet_string_param(comp, OSSL_PKEY_PARAM_PUB_KEY,
                                        NULL, 0, &n) > 0 && n > 0) {
        if ((*out = OPENSSL_malloc(n)) == NULL
                || EVP_PKEY_get_octet_string_param(comp, OSSL_PKEY_PARAM_PUB_KEY,
                                                   *out, n, outlen) <= 0) {
            OPENSSL_free(*out);
            *out = NULL;
            return 0;
        }
        return 1;
    }
    ERR_clear_error();
    if ((dlen = i2d_PublicKey(comp, &der)) <= 0)
        return 0;
    *out = der;
    *outlen = (size_t)dlen;
    return 1;
}

/* See hybrid_prov.h. Names only: no key bytes in the error. */
int hybrid_component_priv_failed(EVP_PKEY *comp, const char *why)
{
    const OSSL_PROVIDER *prov = EVP_PKEY_get0_provider(comp);
    const char *type = EVP_PKEY_get0_type_name(comp);

    ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                   "cannot store the private key of component %s from "
                   "provider %s: %s", type != NULL ? type : "?",
                   prov != NULL ? OSSL_PROVIDER_get0_name(prov) : "?", why);
    return 0;
}

/* See hybrid_prov.h. */
int hybrid_component_priv(EVP_PKEY *comp, const char *alg, unsigned char **out,
                          size_t *outlen)
{
    unsigned char *buf = NULL;
    size_t cap = 0, n;
    int dlen;

    if (!hybrid_alg_is_raw(alg)) {
        if ((dlen = i2d_PrivateKey(comp, &buf)) <= 0)
            return hybrid_component_priv_failed(comp, "it has no DER encoding");
        *out = buf;
        *outlen = (size_t)dlen;
        return 1;
    }
    if (EVP_PKEY_get_raw_private_key(comp, NULL, &cap) <= 0 || cap == 0
            || (buf = OPENSSL_malloc(n = cap)) == NULL
            || EVP_PKEY_get_raw_private_key(comp, buf, &n) <= 0) {
        OPENSSL_clear_free(buf, cap);
        return hybrid_component_priv_failed(comp, "it gives no raw key");
    }
    *out = buf;
    *outlen = n;
    return 1;
}

/* See hybrid_prov.h. Lengths and names only: no key bytes in the error. */
int hybrid_component_len_ok(const char *alg, EVP_PKEY *comp, const char *what,
                            size_t got, size_t want)
{
    const OSSL_PROVIDER *prov;
    const char *type;

    if (got == want)
        return 1;
    prov = EVP_PKEY_get0_provider(comp);
    type = EVP_PKEY_get0_type_name(comp);
    ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                   "%s: the %s of component %s from provider %s is %zu bytes, "
                   "expected %zu: this provider's size tables are for another "
                   "version or encoding of it",
                   alg, what, type != NULL ? type : "?",
                   prov != NULL ? OSSL_PROVIDER_get0_name(prov) : "?",
                   got, want);
    return 0;
}

/* A public-only copy of component |comp| (caller frees), re-imported as its own
 * keytype in |libctx| / |propq| from a PUBLIC_KEY export: a selection-honouring
 * dup through public EVP (EVP_PKEY_dup always copies the private key too). */
EVP_PKEY *hybrid_component_dup_public(OSSL_LIB_CTX *libctx, const char *propq,
                                      EVP_PKEY *comp)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *out = NULL;

    if (EVP_PKEY_todata(comp, EVP_PKEY_PUBLIC_KEY, &params) <= 0
            || (pctx = EVP_PKEY_CTX_new_from_pkey(libctx, comp, propq)) == NULL
            || EVP_PKEY_fromdata_init(pctx) <= 0
            || EVP_PKEY_fromdata(pctx, &out, EVP_PKEY_PUBLIC_KEY,
                                 params) <= 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_OPERATION_FAIL,
                       "cannot make a public-only copy of component %s",
                       EVP_PKEY_get0_type_name(comp));
        out = NULL;
    }
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(pctx);
    return out;
}

/* Reconstruct a component keypair into *out (caller frees) from raw private
 * (|priv|,|privlen|) + raw public (|pub|,|publen|), fetched as |alg_name| in
 * |libctx| with property query |propq|. The public is supplied because research
 * keytypes cannot re-derive it from the private (design.md "Precondition").
 * Returns 1 on success. Shared by the hybrid slots and composite experimental tier. */
int hybrid_component_load_privpub(OSSL_LIB_CTX *libctx, const char *propq,
                                  const char *alg_name,
                                  const unsigned char *priv, size_t privlen,
                                  const unsigned char *pub, size_t publen,
                                  EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, propq);
    OSSL_PARAM parr[3];
    int ret = 0;

    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
        goto err;
    parr[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                (void *)priv, privlen);
    parr[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                (void *)pub, publen);
    parr[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, out,
                          OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                          | OSSL_KEYMGMT_SELECT_KEYPAIR, parr) > 0)
        ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* NID of a curve named by NIST ("P-256") or SN/LN ("prime256v1",
 * "brainpoolP256r1") spelling, so table and key names compare equal. */
static int curve_nid(const char *name)
{
    int nid = EC_curve_nist2nid(name);

    if (nid == NID_undef)
        nid = OBJ_sn2nid(name);
    if (nid == NID_undef)
        nid = OBJ_ln2nid(name);
    return nid;
}

/* Room for an EC group name ("brainpoolP512r1" and the like); a longer one
 * fails the lookup, which rejects the key. */
#define HYBRID_GROUP_NAME_MAX 64

/* Check that |pk| is the key the table row names (see hybrid_prov.h). */
static int component_conforms(const EVP_PKEY *pk, const char *alg,
                              const char *group, int bits)
{
    char got[HYBRID_GROUP_NAME_MAX];

    if (!EVP_PKEY_is_a(pk, alg)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component key is not of type %s", alg);
        return 0;
    }
    if (group != NULL
            && (!EVP_PKEY_get_group_name(pk, got, sizeof(got), NULL)
                || curve_nid(got) == NID_undef
                || curve_nid(got) != curve_nid(group))) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component key is not on curve %s", group);
        return 0;
    }
    if (bits > 0 && EVP_PKEY_get_bits(pk) != bits) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component %s key has %d bits, expected %d", alg,
                       EVP_PKEY_get_bits(pk), bits);
        return 0;
    }
    return 1;
}

EVP_PKEY *hybrid_component_d2i_priv(OSSL_LIB_CTX *libctx, const char *propq,
                                    const unsigned char *der, size_t len,
                                    const char *alg, const char *group,
                                    int bits)
{
    const unsigned char *p = der;
    EVP_KEYMGMT *km;
    EVP_PKEY *pk;

    if (len > LONG_MAX)
        return NULL;
    /* The component's routing (algN-propquery) must select a keymgmt for it.
     * d2i_AutoPrivateKey_ex applies propq only to the decoder and, when none
     * matches, falls back to libcrypto's legacy decoding, which builds the key
     * in no routed provider (#238). */
    if ((km = EVP_KEYMGMT_fetch(libctx, alg, propq)) == NULL) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                       "no provider for component %s under \"%s\"", alg,
                       propq != NULL ? propq : "");
        return NULL;
    }
    EVP_KEYMGMT_free(km);
    pk = d2i_AutoPrivateKey_ex(NULL, &p, (long)len, libctx, propq);
    if (pk == NULL)
        return NULL;
    if (p != der + len) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "trailing data after component %s private key", alg);
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (!component_conforms(pk, alg, group, bits)) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/*
 * RandomScalar for the NIST nominal groups (draft-irtf-cfrg-concrete-hybrid-
 * kems-04 §3.1.1): Nseed, and the group order, big-endian, as the draft
 * reproduces it from SP 800-186 §3.2.1. Nscalar is the order's length. Frozen
 * values, listed rather than derived: two curves, fixed by the standard.
 */
static const unsigned char p256_order[] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
};
static const unsigned char p384_order[] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73
};
static const struct {
    const char *group;
    const unsigned char *order;
    size_t nscalar, nseed;
} cfrg_ec_groups[] = {
    { "P-256", p256_order, sizeof(p256_order), HYBRID_P256_NSEED },
    { "P-384", p384_order, sizeof(p384_order), HYBRID_P384_NSEED },
};

/* An EC key pair of |group| whose private key is the big-endian scalar
 * k[0..klen), fetched as |alg| under |propq|: an RFC 5915 ECPrivateKey with
 * the curve's OID and no public key, decoded by hybrid_component_d2i_priv,
 * whose decoder derives the public point (as for an EC private half read from
 * a key file). The DER is short, so every length fits one byte. */
static EVP_PKEY *ec_key_from_scalar(OSSL_LIB_CTX *libctx, const char *propq,
                                    const char *alg, const char *group,
                                    const unsigned char *k, size_t klen)
{
    const ASN1_OBJECT *obj = OBJ_nid2obj(EC_curve_nist2nid(group));
    unsigned char der[128], *p;
    int oidlen = obj != NULL ? i2d_ASN1_OBJECT(obj, NULL) : 0;
    size_t body = 3 + 2 + klen + 2 + (size_t)oidlen, len = 2 + body;
    EVP_PKEY *pk;

    if (oidlen <= 0 || body >= 128 || len > sizeof(der))
        return NULL;
    p = der;
    *p++ = 0x30;                                /* SEQUENCE */
    *p++ = (unsigned char)body;
    *p++ = 0x02; *p++ = 0x01; *p++ = 0x01;      /* version 1 */
    *p++ = 0x04;                                /* privateKey OCTET STRING */
    *p++ = (unsigned char)klen;
    memcpy(p, k, klen);
    p += klen;
    *p++ = 0xa0;                                /* [0] parameters */
    *p++ = (unsigned char)oidlen;
    i2d_ASN1_OBJECT(obj, &p);                   /* namedCurve */
    pk = hybrid_component_d2i_priv(libctx, propq, der, len, alg, group, 0);
    OPENSSL_cleanse(der, sizeof(der));
    return pk;
}

/* 1 iff the big-endian candidate k is in [1, order), both len bytes. k is the
 * secret scalar: every byte is read the same way whatever its value
 * (CONTRIBUTING.md, "Compare secrets in constant time"); only the verdict,
 * which the rejection makes public anyway, is returned. borrow ends as 1 iff
 * k - order borrows, i.e. k < order (each byte difference is in [-256, 255],
 * so bit 8 of its unsigned wrap is the borrow). */
static int scalar_in_range(const unsigned char *k, const unsigned char *order,
                           size_t len)
{
    unsigned int borrow = 0, nonzero = 0;
    size_t i = len;

    while (i-- > 0) {
        borrow = (((unsigned int)k[i] - order[i] - borrow) >> 8) & 1;
        nonzero |= k[i];
    }
    return (int)(borrow & ((nonzero + 0xff) >> 8));
}

EVP_PKEY *hybrid_group_key_from_seed(OSSL_LIB_CTX *libctx, const char *propq,
                                     const char *alg, const char *group,
                                     const unsigned char *seed, size_t nseed)
{
    size_t i, off, n = sizeof(cfrg_ec_groups) / sizeof(cfrg_ec_groups[0]);

    if (group == NULL)          /* X25519 / X448: the identity (§3.1.2) */
        return EVP_PKEY_new_raw_private_key_ex(libctx, alg, propq, seed,
                                               nseed);
    for (i = 0; i < n && strcmp(cfrg_ec_groups[i].group, group) != 0; i++)
        continue;
    if (i == n || nseed != cfrg_ec_groups[i].nseed) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "no RandomScalar for group %s with a %zu-byte seed",
                       group, nseed);
        return NULL;
    }
    /* The first Nscalar-byte candidate in [1, order). Which candidate is
     * taken depends only on the seed, and a rejection has probability below
     * 2^-32 (P-256) or 2^-192 (P-384). */
    for (off = 0; off + cfrg_ec_groups[i].nscalar <= nseed;
         off += cfrg_ec_groups[i].nscalar) {
        const unsigned char *k = seed + off;
        size_t len = cfrg_ec_groups[i].nscalar;

        if (scalar_in_range(k, cfrg_ec_groups[i].order, len))
            return ec_key_from_scalar(libctx, propq, alg, group, k, len);
    }
    ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                   "RandomScalar: no %s candidate in [1, order)", group);
    return NULL;
}

EVP_PKEY *hybrid_component_d2i_rsa_pub(OSSL_LIB_CTX *libctx, const char *propq,
                                       const unsigned char *der, size_t len,
                                       int bits)
{
    /* RSAPublicKey DER via the component libctx's own decoders (d2i_PublicKey
     * would parse in the default libctx), any provider's: the one |propq|
     * selects need not decode DER (a PKCS#11 provider, say). The key is then
     * built from its parameters by the keymgmt |propq| selects. The decoder
     * advances data/left. */
    EVP_PKEY *dec = NULL, *pk = NULL;
    EVP_PKEY_CTX *c = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_DECODER_CTX *dctx;
    const unsigned char *data = der;
    size_t left = len;
    int ok;

    dctx = OSSL_DECODER_CTX_new_for_pkey(&dec, "DER", "type-specific", "RSA",
                                         EVP_PKEY_PUBLIC_KEY, libctx, NULL);
    if (dctx == NULL)
        return NULL;
    ok = OSSL_DECODER_from_data(dctx, &data, &left);
    OSSL_DECODER_CTX_free(dctx);
    if (ok && dec != NULL)
        ok = EVP_PKEY_todata(dec, EVP_PKEY_PUBLIC_KEY, &params) > 0
             && (c = EVP_PKEY_CTX_new_from_name(libctx, "RSA", propq)) != NULL
             && EVP_PKEY_fromdata_init(c) > 0
             && EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY, params) > 0;
    EVP_PKEY_CTX_free(c);
    OSSL_PARAM_free(params);
    EVP_PKEY_free(dec);
    if (!ok || pk == NULL) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (left != 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "trailing data after component RSA public key");
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (!component_conforms(pk, "RSA", NULL, bits)) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

static OSSL_FUNC_provider_teardown_fn hybrid_teardown;
static OSSL_FUNC_provider_gettable_params_fn hybrid_gettable_params;
static OSSL_FUNC_provider_get_params_fn hybrid_get_params;
static OSSL_FUNC_provider_query_operation_fn hybrid_query;

static void hybrid_teardown(void *provctx)
{
    HYBRID_PROV_CTX *ctx = provctx;
    int i;

    if (ctx == NULL)
        return;
    for (i = 0; i < ctx->n_comp_provs; i++)
        OSSL_PROVIDER_unload(ctx->comp_provs[i]);
    if (ctx->comp_owned)
        OSSL_LIB_CTX_free(ctx->comp_libctx);
    for (i = 0; i < HYBRID_MAX_COMP; i++)
        OPENSSL_free(ctx->comp_propq[i]);
    /* Per-instance cede state (immutable after init) — this instance owns it. */
    OPENSSL_free(ctx->ceded);
    OPENSSL_free(ctx->keymgmts_rt);
    OPENSSL_free(ctx->kems_rt);
    OPENSSL_free(ctx->signatures_rt);
    OPENSSL_free(ctx->encoders_rt);
    OPENSSL_free(ctx->decoders_rt);
    OPENSSL_free(ctx);
}

/* Parse a boolean-ish string; return `dflt` for NULL/empty/unrecognized. */
static int hybrid_parse_bool(const char *s, int dflt)
{
    if (s == NULL || *s == '\0')
        return dflt;
    if (strcmp(s, "0") == 0 || OPENSSL_strcasecmp(s, "no") == 0
            || OPENSSL_strcasecmp(s, "off") == 0
            || OPENSSL_strcasecmp(s, "false") == 0)
        return 0;
    if (strcmp(s, "1") == 0 || OPENSSL_strcasecmp(s, "yes") == 0
            || OPENSSL_strcasecmp(s, "on") == 0
            || OPENSSL_strcasecmp(s, "true") == 0)
        return 1;
    return dflt;
}

/*
 * Set up a private component context from a space/comma-separated provider
 * list. On success ctx->comp_libctx points at the new context (comp_owned = 1);
 * when `providers` is empty the component context stays the application context.
 */
static int hybrid_setup_component_ctx(HYBRID_PROV_CTX *ctx,
                                      const char *providers, const char *path)
{
    char *list = NULL, *tok, *save = NULL;
    OSSL_LIB_CTX *cc = NULL;

    if (providers == NULL || *providers == '\0')
        return 1;   /* not configured: comp_libctx remains the app context */

    if ((cc = OSSL_LIB_CTX_new()) == NULL)
        return 0;
    if (path == NULL)
        path = hybrid_getenv("OPENSSL_MODULES");
    if (path != NULL)
        OSSL_PROVIDER_set_default_search_path(cc, path);

    if ((list = OPENSSL_strdup(providers)) == NULL)
        goto err;
    for (tok = strtok_r(list, " \t,", &save); tok != NULL;
         tok = strtok_r(NULL, " \t,", &save)) {
        OSSL_PROVIDER *p;

        if (ctx->n_comp_provs >= HYBRID_MAX_COMPONENT_PROVIDERS)
            break;
        if ((p = OSSL_PROVIDER_load(cc, tok)) == NULL) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_INIT_FAIL,
                           "%s: cannot load \"%s\" (search path: %s)",
                           HYBRID_CONF_COMPONENT_PROVIDERS, tok,
                           path != NULL ? path : "built-in default");
            goto err;
        }
        ctx->comp_provs[ctx->n_comp_provs++] = p;
    }
    OPENSSL_free(list);

    ctx->comp_libctx = cc;
    ctx->comp_owned = 1;
    return 1;
err:
    /* Unload what was loaded and forget it, so hybrid_teardown (the caller's
     * error path) does not unload these handles again after cc is gone. */
    while (ctx->n_comp_provs > 0)
        OSSL_PROVIDER_unload(ctx->comp_provs[--ctx->n_comp_provs]);
    OPENSSL_free(list);
    OSSL_LIB_CTX_free(cc);
    return 0;
}

/* Set once, by project() in CMakeLists.txt. */
#if !defined(HYBRID_PROV_NAME) || !defined(HYBRID_PROV_VERSION)
# error "HYBRID_PROV_NAME / HYBRID_PROV_VERSION come from CMakeLists.txt project()"
#endif

static const OSSL_PARAM *hybrid_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static int hybrid_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if (params == NULL)
        return 1;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, HYBRID_PROV_NAME))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, HYBRID_PROV_VERSION))
        return 0;
    return 1;
}

/* --- Algorithm tables --- */

/* KEM keymgmt registration rows, generated from the master list. */
#define HYBRID_KEM_KMGMT_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid) \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },
#define HYBRID_KEM_KMGMT_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                               w0, w1, w2, cp, sb, ds, oid)                   \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },

/* SIG keymgmt registration rows, generated from the master list. */
#define HYBRID_SIG_KMGMT_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)        \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_SIG_KMGMT_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_##cf##_sig_kmgmt_functions,            \
      "composite key management" },
# define COMPOSITE_KEM_KMGMT_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_##cf##_kem_kmgmt_functions,            \
      "composite ML-KEM key management" },
#endif
static const OSSL_ALGORITHM hybrid_keymgmts[] = {
    /* KEM keymgmts */
    HYBRID_KEM_LIST(HYBRID_KEM_KMGMT_REG, HYBRID_KEM_KMGMT_REG_3)
    /* Signature keymgmts */
    HYBRID_SIG_LIST(HYBRID_SIG_KMGMT_REG)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_KMGMT_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_KMGMT_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_SIG_KMGMT_REG
#undef HYBRID_KEM_KMGMT_REG
#undef HYBRID_KEM_KMGMT_REG_3
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_SIG_KMGMT_REG
# undef COMPOSITE_KEM_KMGMT_REG
#endif

/* KEM operation registration rows, generated from the master list. */
#define HYBRID_KEM_OP_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)   \
    { nm, "provider=hybrid", hybrid_kem_functions, ds " hybrid KEM" },
#define HYBRID_KEM_OP_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,      \
                            w0, w1, w2, cp, sb, ds, oid)                     \
    { nm, "provider=hybrid", hybrid_kem_functions, ds " hybrid KEM" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_KEM_OP_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_kem_functions, "composite ML-KEM" },
#endif
static const OSSL_ALGORITHM hybrid_kems[] = {
    HYBRID_KEM_LIST(HYBRID_KEM_OP_REG, HYBRID_KEM_OP_REG_3)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_OP_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_KEM_OP_REG
#undef HYBRID_KEM_OP_REG_3
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_KEM_OP_REG
#endif

/* SIG operation registration rows, generated from the master list. */
#define HYBRID_SIG_OP_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)           \
    { nm, "provider=hybrid", hybrid_sig_functions, ds " hybrid signature" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_SIG_OP_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_sig_functions, "composite signature" },
#endif
static const OSSL_ALGORITHM hybrid_signatures[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_OP_REG)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_OP_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_SIG_OP_REG
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_SIG_OP_REG
#endif

/*
 * Encoders: SubjectPublicKeyInfo in DER and PEM, one pair per signature
 * algorithm (matched by key-type name + output/structure properties).
 */
#define HYBRID_SIG_ENC_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)          \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },         \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },

/*
 * KEM text encoder. Always registered (not gated by HYBRID_KEM_ENCODERS): the
 * "pkey -text" human-readable dump is a diagnostic, not a key file, so it needs
 * no OID and carries none of the key-file caveats the gate exists for. Keeping
 * it unconditional matches the signature hybrids (which always offer -text) and
 * ensures the hybrid provider serves its OWN text encoder for a hybrid KEM key.
 * That matters under co-load: oqsprovider registers a same-named text encoder,
 * and without a hybrid one the encoder machinery routes a hybrid key to oqs's,
 * which cannot encode a foreign key and yields no output (issue #84).
 */
#define HYBRID_KEM_TEXT_ENC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid) \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },
#define HYBRID_KEM_TEXT_ENC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3, \
                                  w0, w1, w2, cp, sb, ds, oid)                \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },

/*
 * KEM key-file encoders (SPKI/PKCS8). Gated by HYBRID_KEM_ENCODERS (off by
 * default), mirroring oqsprovider's OQS_KEM_ENCODERS build option: KEM key files
 * are rarely used and only a few hybrid KEMs have an assigned OID. The shared
 * encoder code handles both families; NULL-OID KEMs registered here simply
 * decline to encode.
 */
#ifdef HYBRID_KEM_ENCODERS
# define HYBRID_KEM_ENC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)  \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },
# define HYBRID_KEM_ENC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                              w0, w1, w2, cp, sb, ds, oid)                    \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },
#endif

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_SIG_ENC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      composite_spki_der_encoder_functions,                              \
      "composite signature SPKI DER encoder" },                              \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      composite_spki_pem_encoder_functions,                              \
      "composite signature SPKI PEM encoder" },                              \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      composite_pkcs8_der_encoder_functions,                             \
      "composite signature PKCS8 DER encoder" },                             \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      composite_pkcs8_pem_encoder_functions,                             \
      "composite signature PKCS8 PEM encoder" },                             \
    { nm, "provider=hybrid,output=text",                                     \
      composite_text_encoder_functions,                                  \
      "composite signature text encoder" },
# define COMPOSITE_KEM_ENC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      composite_spki_der_encoder_functions,                              \
      "composite ML-KEM SPKI DER encoder" },                                 \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      composite_spki_pem_encoder_functions,                              \
      "composite ML-KEM SPKI PEM encoder" },                                 \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      composite_pkcs8_der_encoder_functions,                             \
      "composite ML-KEM PKCS8 DER encoder" },                                \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      composite_pkcs8_pem_encoder_functions,                             \
      "composite ML-KEM PKCS8 PEM encoder" },                                \
    { nm, "provider=hybrid,output=text",                                     \
      composite_text_encoder_functions, "composite ML-KEM text encoder" },
#endif
static const OSSL_ALGORITHM hybrid_encoders[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_ENC_REG)
    HYBRID_KEM_LIST(HYBRID_KEM_TEXT_ENC_REG, HYBRID_KEM_TEXT_ENC_REG_3)   /* -text: always available */
#ifdef HYBRID_KEM_ENCODERS
    HYBRID_KEM_LIST(HYBRID_KEM_ENC_REG, HYBRID_KEM_ENC_REG_3)
#else
    /* X-Wing's key files are the draft's own (§5.8), not the hybrid blob the
     * gate is about, so they are offered either way; with the gate on, the
     * list above already registers them. */
    { HYBRID_XWING_NAME, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",
      hybrid_spki_der_encoder_functions, HYBRID_XWING_DESC " SPKI DER encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",
      hybrid_spki_pem_encoder_functions, HYBRID_XWING_DESC " SPKI PEM encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=der,structure=PrivateKeyInfo",
      hybrid_pkcs8_der_encoder_functions, HYBRID_XWING_DESC " PKCS8 DER encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=pem,structure=PrivateKeyInfo",
      hybrid_pkcs8_pem_encoder_functions, HYBRID_XWING_DESC " PKCS8 PEM encoder" },
#endif
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_ENC_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_ENC_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_SIG_ENC_REG
# undef COMPOSITE_KEM_ENC_REG
#endif
#undef HYBRID_SIG_ENC_REG
#undef HYBRID_KEM_TEXT_ENC_REG
#undef HYBRID_KEM_TEXT_ENC_REG_3
#ifdef HYBRID_KEM_ENCODERS
# undef HYBRID_KEM_ENC_REG
# undef HYBRID_KEM_ENC_REG_3
#endif

/* Decoders: DER SubjectPublicKeyInfo -> key, one per signature algorithm. */
#define HYBRID_SIG_DEC_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)          \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },

#ifdef HYBRID_KEM_ENCODERS
# define HYBRID_KEM_DEC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)  \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },
# define HYBRID_KEM_DEC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                              w0, w1, w2, cp, sb, ds, oid)                    \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },
#endif

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_SIG_DEC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      composite_spki_der_decoder_functions,                                  \
      "composite signature SPKI DER decoder" },                              \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      composite_pkcs8_der_decoder_functions,                                 \
      "composite signature PKCS8 DER decoder" },
# define COMPOSITE_KEM_DEC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      composite_spki_der_decoder_functions,                                  \
      "composite ML-KEM SPKI DER decoder" },                                 \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      composite_pkcs8_der_decoder_functions,                                 \
      "composite ML-KEM PKCS8 DER decoder" },
#endif
static const OSSL_ALGORITHM hybrid_decoders[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_DEC_REG)
#ifdef HYBRID_KEM_ENCODERS
    HYBRID_KEM_LIST(HYBRID_KEM_DEC_REG, HYBRID_KEM_DEC_REG_3)
#else
    /* X-Wing's own key files (see the encoders above). */
    { HYBRID_XWING_NAME, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",
      hybrid_spki_der_decoder_functions, HYBRID_XWING_DESC " SPKI DER decoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,input=der,structure=PrivateKeyInfo",
      hybrid_pkcs8_der_decoder_functions, HYBRID_XWING_DESC " PKCS8 DER decoder" },
#endif
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_DEC_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_DEC_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_SIG_DEC_REG
# undef COMPOSITE_KEM_DEC_REG
#endif
#undef HYBRID_SIG_DEC_REG
#ifdef HYBRID_KEM_ENCODERS
# undef HYBRID_KEM_DEC_REG
# undef HYBRID_KEM_DEC_REG_3
#endif

/*
 * Concurrency model
 * -----------------
 * This provider keeps NO shared mutable runtime state, so its operational paths
 * take no locks:
 *
 *   - The cede-to-default runtime tables (the withdrawn-name list and the
 *     filtered query tables) are PER-PROVCTX (in HYBRID_PROV_CTX): built once
 *     during OSSL_provider_init, before *provctx is handed back, and immutable
 *     until teardown (which the core runs only once the instance is no longer
 *     queryable). No reader/writer window ever overlaps, so hybrid_query and
 *     hybrid_is_ceded read them lock-free, and one instance's load/unload never
 *     touches another's tables. The cede decision is re-evaluated per init (per
 *     libctx + lever). The probe that computes it calls out of the provider (EVP
 *     fetches, capability callbacks) into a stack-local set, holding no lock and
 *     writing only to per-provctx memory no other thread can yet see.
 *
 *   - Component sizes are compile-time constants (hybrid_kem_sizes[] /
 *     hybrid_sig_sizes[]) copied into each key at construction, so there is no
 *     lazily-computed, shared size cache to synchronize.
 *
 * Everything else per key/context is either immutable after construction or
 * owned by a single operation. See test/hybrid_threads_test.c.
 */

/*
 * Cede-to-default (see HYBRID_CONF_CEDE_TO_DEFAULT). Mirrors oqsprovider's
 * rt_disabled_algs idiom: a small list of withdrawn algorithm names drives
 * everything. hybrid_query returns filtered copies of the static tables and the
 * capability advertisers consult hybrid_is_ceded(); both keep the provider from
 * offering what the default provider already does.
 *
 * The list and the filtered tables live in HYBRID_PROV_CTX — per instance, not
 * global — computed at init and immutable thereafter (see the locking-discipline
 * comment above). A withdrawal set (HYBRID_CEDE_SET) is first built on the stack
 * by the probing phase, which calls out into EVP and capability callbacks and so
 * must touch no shared state; the result is then copied into the provctx.
 */
#ifdef HYBRID_COMPOSITE
# define HYBRID_COMPOSITE_CEDE_EXTRA + COMPOSITE_SIG_ALG_COUNT + COMPOSITE_KEM_ALG_COUNT
#else
# define HYBRID_COMPOSITE_CEDE_EXTRA
#endif
#define HYBRID_CEDE_MAX (HYBRID_KEM_ALG_COUNT + HYBRID_SIG_ALG_COUNT             \
        HYBRID_COMPOSITE_CEDE_EXTRA)

typedef struct {
    const char *names[HYBRID_CEDE_MAX];
    size_t n;
} HYBRID_CEDE_SET;

static int cede_set_has(const HYBRID_CEDE_SET *set, const char *name)
{
    size_t i;

    if (name != NULL)
        for (i = 0; i < set->n; i++)
            if (strcmp(set->names[i], name) == 0)
                return 1;
    return 0;
}

/* Record `name` (a static-lifetime master-table pointer) as ceded, if new.
 * `names` is sized to hold every algorithm, so this never overflows. */
static void cede_set_add(HYBRID_CEDE_SET *set, const char *name)
{
    if (name != NULL && !cede_set_has(set, name))
        set->names[set->n++] = name;
}

int hybrid_is_ceded(void *provctx, const char *name)
{
    HYBRID_PROV_CTX *ctx = provctx;
    size_t i;

    if (ctx != NULL && name != NULL)
        for (i = 0; i < ctx->n_ceded; i++)
            if (strcmp(ctx->ceded[i], name) == 0)
                return 1;
    return 0;
}

/* hybrid_find_prov_cb argument: the name to look for, and what was found. */
typedef struct {
    const char *name;
    OSSL_PROVIDER *prov;
} HYBRID_PROV_FIND;

/* OSSL_PROVIDER_do_all callback: capture the provider loaded under f->name, if
 * any. Returns 0 to stop the walk once found. */
static int hybrid_find_prov_cb(OSSL_PROVIDER *prov, void *arg)
{
    HYBRID_PROV_FIND *f = arg;
    const char *nm = OSSL_PROVIDER_get0_name(prov);

    if (nm != NULL && strcmp(nm, f->name) == 0) {
        f->prov = prov;
        return 0;
    }
    return 1;
}

/* The provider loaded in `libctx` under `name`, or NULL. */
static OSSL_PROVIDER *hybrid_find_prov(OSSL_LIB_CTX *libctx, const char *name)
{
    HYBRID_PROV_FIND f = { name, NULL };

    OSSL_PROVIDER_do_all(libctx, hybrid_find_prov_cb, &f);
    return f.prov;
}

/* Capability-callback argument: the set to add to, and whether a shared TLS code
 * point alone counts as "serves the same algorithm". True for the default
 * provider (IANA-assigned points); false for any other provider, whose
 * private-use points may coincide with ours for an unrelated algorithm. */
typedef struct {
    HYBRID_CEDE_SET *set;
    int match_cp;
} HYBRID_CEDE_PROBE;

/* Cede any KEM a provider advertises as a TLS group under the same name or (when
 * match_cp) code point (OSSL_PROVIDER_get_capabilities callback). */
static int hybrid_cede_group_cb(const OSSL_PARAM params[], void *arg)
{
    const HYBRID_CEDE_PROBE *pr = arg;
    HYBRID_CEDE_SET *set = pr->set;
    const OSSL_PARAM *p;
    unsigned int id = 0;
    const char *nm = NULL;
    size_t i;

    if ((p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &id);
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        nm = p->data;

    if (!pr->match_cp)
        id = 0;
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if ((id != 0 && (unsigned int)hybrid_kem_table[i].tls_codepoint == id)
                || (nm != NULL
                    && strcmp(nm, hybrid_kem_table[i].hybrid_name) == 0))
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
    return 1;
}

/* Cede any hybrid/composite signature a provider advertises as a TLS sigalg
 * under the same name, OID or (when match_cp) code point.
 *
 * The TLS-SIGALG capability params are 3.2+ (HYBRID_HAVE_TLS_SIGALG); the whole
 * callback — and its registration below — is compiled out on 3.0/3.1, where the
 * default provider advertises no TLS sigalgs and the KEM-only build must link. */
#ifdef HYBRID_HAVE_TLS_SIGALG
static int hybrid_cede_sigalg_cb(const OSSL_PARAM params[], void *arg)
{
    const HYBRID_CEDE_PROBE *pr = arg;
    HYBRID_CEDE_SET *set = pr->set;
    const OSSL_PARAM *p;
    unsigned int cp = 0;
    const char *nm = NULL, *oid = NULL;
    size_t i;

    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &cp);
    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_NAME)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        nm = p->data;
    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_OID)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        oid = p->data;
    if (!pr->match_cp)
        cp = 0;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];

        if ((cp != 0 && (unsigned int)r->tls_codepoint == cp)
                || (nm != NULL && strcmp(nm, r->hybrid_name) == 0)
                || (oid != NULL && r->oid != NULL && strcmp(oid, r->oid) == 0))
            cede_set_add(set, r->hybrid_name);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *r = &composite_sig_table[i];

        if ((cp != 0 && (unsigned int)r->tls_codepoint == cp)
                || (nm != NULL && strcmp(nm, r->name) == 0)
                || (oid != NULL && r->oid != NULL && strcmp(oid, r->oid) == 0))
            cede_set_add(set, r->name);
    }
#endif
    return 1;
}
#endif /* HYBRID_HAVE_TLS_SIGALG */

/* Cede every algorithm the provider selected by `propq` resolves by a direct
 * fetch (KEM by name; signature by name, else by OID) -- catching those it serves
 * without a TLS capability (e.g. a KEM with no group, or a certificate-only
 * signature). */
static void hybrid_cede_by_fetch(OSSL_LIB_CTX *libctx, const char *propq,
                                 HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        EVP_KEM *k = EVP_KEM_fetch(libctx, hybrid_kem_table[i].hybrid_name,
                                   propq);

        if (k != NULL)
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
        EVP_KEM_free(k);
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(libctx, r->hybrid_name, propq);

        if (s == NULL && r->oid != NULL)
            s = EVP_SIGNATURE_fetch(libctx, r->oid, propq);
        if (s != NULL)
            cede_set_add(set, r->hybrid_name);
        EVP_SIGNATURE_free(s);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *r = &composite_sig_table[i];
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(libctx, r->name, propq);

        if (s == NULL && r->oid != NULL)
            s = EVP_SIGNATURE_fetch(libctx, r->oid, propq);
        if (s != NULL)
            cede_set_add(set, r->name);
        EVP_SIGNATURE_free(s);
    }
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        const COMPOSITE_INFO *r = &composite_kem_table[i];
        EVP_KEM *k = EVP_KEM_fetch(libctx, r->name, propq);

        if (k == NULL && r->oid != NULL)
            k = EVP_KEM_fetch(libctx, r->oid, propq);
        if (k != NULL)
            cede_set_add(set, r->name);
        EVP_KEM_free(k);
    }
#endif
}

/* Withdraw everything provider `prov` serves under one of our identifiers: by
 * direct fetch (pinned to it by name) and by its TLS capabilities. `match_cp`
 * as in HYBRID_CEDE_PROBE. Returns 0 only on allocation failure. */
static int hybrid_cede_to_provider(OSSL_LIB_CTX *libctx, OSSL_PROVIDER *prov,
                                   int match_cp, HYBRID_CEDE_SET *set)
{
    static const char pin[] = "provider=";
    HYBRID_CEDE_PROBE pr = { set, match_cp };
    const char *name = OSSL_PROVIDER_get0_name(prov);
    size_t len = sizeof(pin) + strlen(name);
    char *propq = OPENSSL_malloc(len);

    if (propq == NULL)
        return 0;
    OPENSSL_strlcpy(propq, pin, len);
    OPENSSL_strlcat(propq, name, len);
    hybrid_cede_by_fetch(libctx, propq, set);
    OPENSSL_free(propq);
    (void)OSSL_PROVIDER_get_capabilities(prov, "TLS-GROUP",
                                         hybrid_cede_group_cb, &pr);
#ifdef HYBRID_HAVE_TLS_SIGALG
    (void)OSSL_PROVIDER_get_capabilities(prov, "TLS-SIGALG",
                                         hybrid_cede_sigalg_cb, &pr);
#endif
    return 1;
}

/* Whether `prov` is an instance of this provider (whatever name it was loaded
 * under), by its self-reported name. */
static int hybrid_prov_is_self(OSSL_PROVIDER *prov)
{
    const char *nm = NULL;
    OSSL_PARAM q[2];

    q[0] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME, (char **)&nm, 0);
    q[1] = OSSL_PARAM_construct_end();
    return OSSL_PROVIDER_get_params(prov, q) && nm != NULL
        && strcmp(nm, HYBRID_PROV_NAME) == 0;
}

static void hybrid_cede_log_self(const HYBRID_PROV_CTX *ctx, const char *name)
{
    hybrid_log(ctx, "hybrid: %s: \"%s\" is this provider; ignored\n",
               HYBRID_CONF_CEDE_TO_PROVIDERS, name);
}

/* The component-context provider loaded under `name`, or NULL. */
static OSSL_PROVIDER *hybrid_comp_prov(const HYBRID_PROV_CTX *ctx,
                                       const char *name)
{
    int i;

    for (i = 0; i < ctx->n_comp_provs; i++)
        if (strcmp(OSSL_PROVIDER_get0_name(ctx->comp_provs[i]), name) == 0)
            return ctx->comp_provs[i];
    return NULL;
}

/*
 * Cede-to-providers (HYBRID_CONF_CEDE_TO_PROVIDERS): for each provider named in
 * `list`, withdraw what it serves. Probe, in this order: the instance already
 * loaded under that name in the application context (so its own configuration
 * counts), the one in the component context, else a fresh one loaded into a
 * private probe context (created on first need, search path `path`) and
 * unloaded again. Not loadable: nothing withdrawn for it (fail open, logged).
 * Instances of this provider, under any name, are skipped. Returns 0 only on
 * allocation failure.
 */
static int hybrid_cede_to_named(const HYBRID_PROV_CTX *ctx, const char *list,
                                const char *path, const char *self,
                                HYBRID_CEDE_SET *set)
{
    char *dup, *tok, *save = NULL;
    OSSL_LIB_CTX *pc = NULL;
    int ok = 0;

    if ((dup = OPENSSL_strdup(list)) == NULL)
        return 0;
    for (tok = strtok_r(dup, " \t,", &save); tok != NULL;
         tok = strtok_r(NULL, " \t,", &save)) {
        OSSL_PROVIDER *p;

        /* Never cede to ourselves, which would withdraw everything: our own
         * name is skipped before the lookup (we are not active yet, so the
         * lookup would load a second instance of us to probe), and an
         * instance of this provider under another name after it. */
        if (self != NULL && strcmp(tok, self) == 0) {
            hybrid_cede_log_self(ctx, tok);
            continue;
        }
        if ((p = hybrid_find_prov(ctx->libctx, tok)) != NULL) {
            if (hybrid_prov_is_self(p))
                hybrid_cede_log_self(ctx, tok);
            else if (!hybrid_cede_to_provider(ctx->libctx, p, 0, set))
                goto end;
            continue;
        }
        if ((p = hybrid_comp_prov(ctx, tok)) != NULL) {
            if (!hybrid_cede_to_provider(ctx->comp_libctx, p, 0, set))
                goto end;
            continue;
        }
        if (pc == NULL) {
            if ((pc = OSSL_LIB_CTX_new()) == NULL)
                goto end;
            if (path != NULL)
                OSSL_PROVIDER_set_default_search_path(pc, path);
        }
        if ((p = OSSL_PROVIDER_load(pc, tok)) == NULL) {
            hybrid_log(ctx,
                       "hybrid: %s: \"%s\" cannot be loaded; nothing ceded to it\n",
                       HYBRID_CONF_CEDE_TO_PROVIDERS, tok);
            continue;
        }
        if (hybrid_prov_is_self(p)) {
            hybrid_cede_log_self(ctx, tok);
        } else if (!hybrid_cede_to_provider(pc, p, 0, set)) {
            OSSL_PROVIDER_unload(p);
            goto end;
        }
        OSSL_PROVIDER_unload(p);
    }
    ok = 1;
end:
    OSSL_LIB_CTX_free(pc);
    OPENSSL_free(dup);
    return ok;
}

/* Heap copy of `src` minus every entry in the withdrawal set (names are single,
 * non-aliased tokens in our tables, so strcmp is exact). NULL on OOM. */
static OSSL_ALGORITHM *hybrid_filter_algs(const HYBRID_CEDE_SET *set,
                                          const OSSL_ALGORITHM *src)
{
    size_t count = 0, i, j = 0;
    OSSL_ALGORITHM *out;

    while (src[count].algorithm_names != NULL)
        count++;
    if ((out = OPENSSL_malloc((count + 1) * sizeof(*out))) == NULL)
        return NULL;
    for (i = 0; i < count; i++)
        if (!cede_set_has(set, src[i].algorithm_names))
            out[j++] = src[i];
    out[j] = src[count];   /* the {NULL,...} terminator */
    return out;
}

#ifdef HYBRID_COMPOSITE
/*
 * Withdraw the composite algorithms that require the 3.5 ML-DSA/ML-KEM seed API.
 * The standardized composite tiers serialize the PQ private key AS its seed
 * (draft mandate), which needs OpenSSL 3.5; below that the seed API is absent, so
 * on <3.5 mark every standardized composite signature and every standardized
 * composite ML-KEM (both seed-based, tier STANDARD) as ceded. That leaves the
 * experimental tiers — which serialize the raw private key (present since 3.0) —
 * advertised. A no-op on >=3.5 (every row servable). Independent of cede-to-default: these
 * are withdrawn because we cannot honor them, not because the default provider
 * serves them.
 */
static void hybrid_withdraw_seedless_composites(HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (!COMPOSITE_SIG_ROW_SERVABLE(&composite_sig_table[i]))
            cede_set_add(set, composite_sig_table[i].name);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (!COMPOSITE_KEM_ROW_SERVABLE(&composite_kem_table[i]))
            cede_set_add(set, composite_kem_table[i].name);
}
#endif /* HYBRID_COMPOSITE */

/*
 * Withdraw the seeded hybrid KEMs (the CFRG framework instances, hybrid_kem_cfrg[])
 * below 3.5: their private key is the
 * seed, and no ML-KEM there imports one (OPENSSL_SEED_API_AVAILABLE). Withdraws
 * nothing on >=3.5 (HYBRID_KEM_ROW_SERVABLE). Like the seed-less composites,
 * withdrawn because we cannot honor them, independent of cede-to-default.
 */
static void hybrid_withdraw_seedless_kems(HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (!HYBRID_KEM_ROW_SERVABLE(i))
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
}

#ifndef HYBRID_HAVE_TLS_SIGALG
/*
 * Withdraw every hybrid signature below OpenSSL 3.2 (HYBRID_HAVE_TLS_SIGALG):
 * there the provider serves the hybrid KEMs only. TLS cannot use a provider's
 * signature algorithm without the 3.2 TLS-SIGALG capability, and the signatures
 * are documented and tested from 3.2. Like the seed-less rows, withdrawn because
 * we cannot honor them, independent of cede-to-default.
 */
static void hybrid_withdraw_presigalg_sigs(HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        cede_set_add(set, hybrid_sig_table[i].hybrid_name);
}
#endif

/*
 * Compute the withdrawal set for this init into `set`, on the stack. Three
 * independent sources:
 *   1. algorithms this OpenSSL cannot serve — always withdrawn: the seed-keyed
 *      ones below 3.5 (X-Wing, the CFRG instances, the standardized
 *      composites) and every hybrid signature below 3.2;
 *   2. cede-to-default — when `to_default`, withdraw everything the default
 *      provider already serves in `libctx`, matched by any shared identifier
 *      (name, TLS code point or OID), tracking whatever it offers now (the hybrid
 *      KEM groups) or later (e.g. native composite signatures);
 *   3. cede-to-providers — the same for each provider named in `to_list`, by
 *      name or OID only, whatever the load order, with one exception (see
 *      HYBRID_CONF_CEDE_TO_PROVIDERS).
 * Touches NO shared state and holds NO lock: the fetches and capability queries
 * here are calls out of the provider (and could re-enter it), so they must run
 * lock-free. Runs at init, before this provider is active in the store, so they
 * cannot recurse into hybrid_query; `self` (and any instance of this provider)
 * is skipped.
 * Returns 0 only on allocation failure.
 */
typedef struct {
    int to_default;         /* cede-to-default */
    const char *to_list;    /* cede-to-providers, or NULL */
    const char *path;       /* module search path for its probe context, or NULL */
    const char *self;       /* this provider's own name in the app context */
} HYBRID_CEDE_OPTS;

static int hybrid_probe_cede(const HYBRID_PROV_CTX *ctx,
                             const HYBRID_CEDE_OPTS *o, HYBRID_CEDE_SET *set)
{
    OSSL_PROVIDER *def;
    int ok = 1;

    set->n = 0;

    hybrid_withdraw_seedless_kems(set);
#ifdef HYBRID_COMPOSITE
    hybrid_withdraw_seedless_composites(set);
#endif
#ifndef HYBRID_HAVE_TLS_SIGALG
    hybrid_withdraw_presigalg_sigs(set);
#endif

    if (!o->to_default && (o->to_list == NULL || *o->to_list == '\0'))
        return 1;
    /* Probing pushes "unable to fetch" (and, for an unloadable named provider,
     * "cannot load") errors; a miss is the expected case, so keep them off the
     * error stack. */
    ERR_set_mark();
    if (o->to_default
            && (def = hybrid_find_prov(ctx->libctx, "default")) != NULL)
        ok = hybrid_cede_to_provider(ctx->libctx, def, 1, set);
    if (ok && o->to_list != NULL && *o->to_list != '\0')
        ok = hybrid_cede_to_named(ctx, o->to_list, o->path, o->self, set);
    ERR_pop_to_mark();
    return ok;
}

/*
 * Compute this instance's withdrawal set and, if non-empty, build its
 * per-provctx cede tables. Probing runs lock-free (it calls out of the provider)
 * into a stack-local set; the results are then written into `ctx`, which no
 * other thread can observe until init returns. Runs once per init, so the cede
 * decision is re-evaluated per libctx + lever. Returns 0 only on allocation
 * failure; the caller's error path (hybrid_teardown) frees any partial state.
 */
static int hybrid_apply_cede(HYBRID_PROV_CTX *ctx, const HYBRID_CEDE_OPTS *o)
{
    HYBRID_CEDE_SET set;
    size_t i;

    if (!hybrid_probe_cede(ctx, o, &set))
        return 0;
    if (set.n == 0)
        return 1;               /* nothing withdrawn: serve the static tables */

    ctx->ceded = OPENSSL_malloc(set.n * sizeof(*ctx->ceded));
    if (ctx->ceded == NULL)
        return 0;
    for (i = 0; i < set.n; i++)
        ctx->ceded[i] = set.names[i];
    ctx->n_ceded = set.n;

    ctx->keymgmts_rt = hybrid_filter_algs(&set, hybrid_keymgmts);
    ctx->kems_rt = hybrid_filter_algs(&set, hybrid_kems);
    ctx->signatures_rt = hybrid_filter_algs(&set, hybrid_signatures);
    ctx->encoders_rt = hybrid_filter_algs(&set, hybrid_encoders);
    ctx->decoders_rt = hybrid_filter_algs(&set, hybrid_decoders);
    if (ctx->keymgmts_rt == NULL || ctx->kems_rt == NULL
            || ctx->signatures_rt == NULL || ctx->encoders_rt == NULL
            || ctx->decoders_rt == NULL)
        return 0;
    ctx->filter_enabled = 1;
    return 1;
}

/*
 * Return the algorithm table for an operation. The tables are fully populated
 * before this can ever run: the static tables are compile-time constants and the
 * per-provctx filtered tables are built by hybrid_apply_cede() during
 * OSSL_provider_init, BEFORE *provctx is handed back — so the core cannot consult
 * this callback until the answer is complete. We therefore never return an
 * empty/partial result that OpenSSL would cache and thereby disable us for the
 * process (issue #47), and it is safe to leave *no_cache = 0 (let the core cache
 * the fetch — the narrow, legitimate opposite of the blanket no_cache tax
 * discussed in the performance write-up).
 */
static const OSSL_ALGORITHM *
hybrid_query(void *provctx, int operation_id, int *no_cache)
{
    HYBRID_PROV_CTX *ctx = provctx;
    int filtered = (ctx != NULL && ctx->filter_enabled);

    if (no_cache != NULL)
        *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_KEYMGMT:
        return filtered ? ctx->keymgmts_rt : hybrid_keymgmts;
    case OSSL_OP_KEM:
        return filtered ? ctx->kems_rt : hybrid_kems;
    case OSSL_OP_SIGNATURE:
        return filtered ? ctx->signatures_rt : hybrid_signatures;
    case OSSL_OP_ENCODER:
        return filtered ? ctx->encoders_rt : hybrid_encoders;
    case OSSL_OP_DECODER:
        return filtered ? ctx->decoders_rt : hybrid_decoders;
    default:
        return NULL;
    }
}

/* --- Provider dispatch table --- */

static const OSSL_DISPATCH hybrid_dispatch_table[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))hybrid_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
      (void (*)(void))hybrid_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))hybrid_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))hybrid_query },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
      (void (*)(void))hybrid_get_capabilities },
    { 0, NULL }
};

/* --- Provider entry point --- */

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    HYBRID_PROV_CTX *ctx;
    OSSL_FUNC_core_get_libctx_fn *c_get_libctx = NULL;
    OSSL_FUNC_core_get_params_fn *c_get_params = NULL;
    OSSL_FUNC_core_obj_create_fn *c_obj_create = NULL;
    OSSL_FUNC_core_obj_add_sigid_fn *c_obj_add_sigid = NULL;
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex = NULL;
    OSSL_FUNC_BIO_read_ex_fn *bio_read_ex = NULL;
    int cede_to_default;
    char *log_conf = NULL;      /* "log" config key; core-owned, valid here */
    char *self_name = NULL;
    char *cede_list = NULL, *cede_path = NULL;   /* owned copies, freed below */
    HYBRID_CEDE_OPTS cede_opts;

    if (!HYBRID_ARG(in) || !HYBRID_ARG(out) || !HYBRID_ARG(provctx))
        return 0;
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_GET_LIBCTX:
            c_get_libctx = OSSL_FUNC_core_get_libctx(in);
            break;
        case OSSL_FUNC_CORE_GET_PARAMS:
            c_get_params = OSSL_FUNC_core_get_params(in);
            break;
        case OSSL_FUNC_CORE_OBJ_CREATE:
            c_obj_create = OSSL_FUNC_core_obj_create(in);
            break;
        case OSSL_FUNC_CORE_OBJ_ADD_SIGID:
            c_obj_add_sigid = OSSL_FUNC_core_obj_add_sigid(in);
            break;
        case OSSL_FUNC_BIO_WRITE_EX:
            bio_write_ex = OSSL_FUNC_BIO_write_ex(in);
            break;
        case OSSL_FUNC_BIO_READ_EX:
            bio_read_ex = OSSL_FUNC_BIO_read_ex(in);
            break;
        default:
            break;
        }
    }

    if (c_get_libctx == NULL)
        return 0;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return 0;

    ctx->handle = handle;
    ctx->libctx = (OSSL_LIB_CTX *)c_get_libctx(handle);
    ctx->bio_write_ex = bio_write_ex;
    ctx->bio_read_ex = bio_read_ex;

    /*
     * Read optional component property queries from the provider's config
     * section. The core hands the configured values back as UTF8 pointers;
     * duplicate them since the originals are not guaranteed to outlive this
     * call. Absent keys leave the pointers untouched (NULL).
     */
    /* Cede-to-default lever, resolved below: config key first, then the env var
     * (which wins when set). On by default. */
    cede_to_default = 1;

    if (c_get_params != NULL) {
        /* One property-query config key per component (alg1-/alg2-/…), indexed
         * by logical component; the N>2 groups use alg3-propquery for their
         * third component. */
        static const char *const propq_keys[HYBRID_MAX_COMP] =
            HYBRID_CONF_ALGN_PROPQUERY;
        char *propq_vals[HYBRID_MAX_COMP] = { NULL };
        char *comp = NULL, *comp_path = NULL, *cede = NULL, *cede_provs = NULL;
        OSSL_PARAM core_params[HYBRID_MAX_COMP + 7];
        unsigned ci;
        int np = 0;

        for (ci = 0; ci < HYBRID_MAX_COMP; ci++)
            core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
                propq_keys[ci], &propq_vals[ci], 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_COMPONENT_PROVIDERS, &comp, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_COMPONENT_PATH, &comp_path, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_CEDE_TO_DEFAULT, &cede, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_LOG, &log_conf, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_CEDE_TO_PROVIDERS, &cede_provs, 0);
        /* Our own provider name, so cede-to-providers skips ourselves. */
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            OSSL_PROV_PARAM_CORE_PROV_NAME, &self_name, 0);
        core_params[np] = OSSL_PARAM_construct_end();

        if (c_get_params(handle, core_params)) {
            for (ci = 0; ci < HYBRID_MAX_COMP; ci++)
                if (propq_vals[ci] != NULL
                        && (ctx->comp_propq[ci] =
                                OPENSSL_strdup(propq_vals[ci])) == NULL)
                    goto err;
            if (cede != NULL)
                cede_to_default = hybrid_parse_bool(cede, cede_to_default);
            if ((cede_provs != NULL
                    && (cede_list = OPENSSL_strdup(cede_provs)) == NULL)
                    || (comp_path != NULL
                        && (cede_path = OPENSSL_strdup(comp_path)) == NULL))
                goto err;
            if (!hybrid_setup_component_ctx(ctx, comp, comp_path))
                goto err;
        }
    }

    /* HYBRID_LOG overrides the "log" config key when set. */
    ctx->log_mask = hybrid_log_mask(log_conf);

    /* Environment variable overrides the config key when set. Then apply
     * withdrawals: the seed-less composites (always, below 3.5) and — when
     * enabled — everything the default provider (cede-to-default) or a named
     * provider (cede-to-providers) serves. */
    cede_to_default = hybrid_parse_bool(hybrid_getenv(HYBRID_ENV_CEDE_TO_DEFAULT),
                                        cede_to_default);
    /* Compute this instance's cede tables before returning *provctx. */
    cede_opts.to_default = cede_to_default;
    cede_opts.to_list = cede_list;
    cede_opts.path = cede_path != NULL ? cede_path : hybrid_getenv("OPENSSL_MODULES");
    cede_opts.self = self_name;
    if (!hybrid_apply_cede(ctx, &cede_opts))
        goto err;
    OPENSSL_free(cede_list);
    OPENSSL_free(cede_path);
    cede_list = cede_path = NULL;

    /*
     * Register the hybrid signature OIDs so the X.509 / TLS layers can map a
     * signatureAlgorithm OID back to the algorithm — required to verify
     * hybrid-signed certificates and the TLS CertificateVerify message. Uses the
     * core OBJ up-calls (libctx-scoped, provider-clean; the same mechanism
     * oqsprovider uses). If an OID is already registered (e.g. oqsprovider is
     * also loaded, sharing these OIDs and names) the calls are harmless; marks
     * keep any resulting "already exists" notices off the error stack.
     */
    if (c_obj_create != NULL && c_obj_add_sigid != NULL) {
        ERR_set_mark();
#define HYBRID_SIG_OID_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)       \
        if ((oid) != NULL) {         /* operation-only rows (§3.4) have none */ \
            (void)c_obj_create(handle, oid, nm, nm);                         \
            (void)c_obj_add_sigid(handle, nm, "", nm);                       \
        }
        HYBRID_SIG_LIST(HYBRID_SIG_OID_REG)
#undef HYBRID_SIG_OID_REG
        {   /* Hybrid KEMs: register the OID<->name mapping for the few rows that
             * carry an X.509 key OID (the experimental standalone-key hybrids; the
             * MLX/X-Wing TLS groups have none). Without this, OpenSSL's generic
             * SubjectPublicKeyInfo decoder names the keytype from the
             * AlgorithmIdentifier OID via OBJ_obj2txt() and — for an OID it does
             * not know — yields the raw dotted string instead of our keytype name,
             * so our decoder (registered under the name) is never selected and the
             * key cannot be loaded from a cert/SPKI file (blocking e.g.
             * `cms -encrypt -recip <hybrid-cert>`). Registering OID<->name lets the
             * X.509 / CLI layers map the SPKI OID back to the algorithm, exactly
             * like the composite-KEM block below. A KEM is not a signature, so no
             * add_sigid. Only meaningful when the key-file encoders/decoders are
             * built, but harmless otherwise. */
            size_t ki;

            for (ki = 0; ki < HYBRID_KEM_ALG_COUNT; ki++)
                if (hybrid_kem_table[ki].oid != NULL)
                    (void)c_obj_create(handle, hybrid_kem_table[ki].oid,
                                       hybrid_kem_table[ki].hybrid_name,
                                       hybrid_kem_table[ki].hybrid_name);
        }
#ifdef HYBRID_COMPOSITE
        {   /* composite signatures: register OID<->name for the rows we serve.
             * Skip rows with no OID, and — below 3.5, where the standardized tier
             * is not served (no seed API) — skip the standardized rows too. */
            size_t ci;

            for (ci = 0; ci < COMPOSITE_SIG_ALG_COUNT; ci++) {
                const COMPOSITE_INFO *cin = &composite_sig_table[ci];

                if (cin->oid == NULL)
                    continue;
                if (!COMPOSITE_SIG_ROW_SERVABLE(cin))
                    continue;
                (void)c_obj_create(handle, cin->oid, cin->name, cin->name);
                (void)c_obj_add_sigid(handle, cin->name, cin->prehash,
                                      cin->name);
            }
        }
        {   /* composite ML-KEM: register the OID<->name mapping only (a KEM is
             * not a signature, so no add_sigid). Lets the X.509 / CLI layers map
             * a composite-KEM SPKI OID back to the algorithm name. Skip the
             * standardized (seed-based) rows below 3.5, where they are not
             * served; the experimental raw-private rows are registered always. */
            size_t ki;

            for (ki = 0; ki < COMPOSITE_KEM_ALG_COUNT; ki++) {
                const COMPOSITE_INFO *kin = &composite_kem_table[ki];

                if (!COMPOSITE_KEM_ROW_SERVABLE(kin))
                    continue;
                (void)c_obj_create(handle, kin->oid, kin->name, kin->name);
            }
        }
#endif
        ERR_pop_to_mark();
    }

    *provctx = ctx;
    *out = hybrid_dispatch_table;
    return 1;

err:
    OPENSSL_free(cede_list);
    OPENSSL_free(cede_path);
    hybrid_teardown(ctx);
    return 0;
}
