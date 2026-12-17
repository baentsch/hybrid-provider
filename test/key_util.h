/*
 * Copyright 2026 The hybrid-provider Authors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_KEY_UTIL_H
#define HYBRID_TEST_KEY_UTIL_H

/*
 * Key and operation helpers shared by the tests. Every fetch pins the hybrid
 * provider via HYBRID_TEST_PROPQ unless a helper takes a propq. The probes
 * clear the error queue, so one that fails by design leaves nothing behind for
 * the next check. The key makers (hybrid_test_keygen*, hybrid_test_import_raw)
 * clear it only on success: a failure leaves its reason there for the caller
 * to print with the FAIL, or to clear when the failure means a skip.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/encoder.h>
#include <openssl/x509.h>       /* PKCS8_PRIV_KEY_INFO */
#include "prov_util.h"          /* HYBRID_TEST_PROPQ */

/* Fail the current check: print `what` and the error queue, clear `ok`, and
 * jump to the caller's `end:` label. */
#define HYBRID_TEST_EXPECT(cond, what)                                       \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("FAIL: %s\n", what);                                      \
            ERR_print_errors_fp(stdout);                                     \
            ok = 0;                                                          \
            goto end;                                                        \
        }                                                                    \
    } while (0)

/* A freshly generated `alg` keypair from the provider `propq` selects, on
 * curve `group` if not NULL, else of an RSA modulus of `bits` if > 0, or NULL
 * (e.g. components unavailable) with the reason on the error queue. The way
 * the provider generates a component key (hybrid_component_keygen): by name,
 * with the curve or modulus as a parameter, as EVP_PKEY_Q_keygen takes only
 * built-in key types before 3.5. */
static inline EVP_PKEY *hybrid_test_component_keygen(OSSL_LIB_CTX *ctx,
                                                     const char *alg,
                                                     const char *propq,
                                                     const char *group,
                                                     int bits)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, propq);
    EVP_PKEY *k = NULL;
    size_t nbits = bits > 0 ? (size_t)bits : 0;
    OSSL_PARAM p[2];

    p[0] = group != NULL
           ? OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                              (char *)group, 0)
           : OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &nbits);
    p[1] = OSSL_PARAM_construct_end();
    if (g != NULL && EVP_PKEY_keygen_init(g) > 0
            && (group == NULL && nbits == 0 ? 1
                                            : EVP_PKEY_CTX_set_params(g, p) > 0))
        EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    if (k != NULL)
        ERR_clear_error();
    return k;
}

/* hybrid_test_component_keygen without a curve or modulus: a key type's
 * default, and every hybrid. */
static inline EVP_PKEY *hybrid_test_keygen_from(OSSL_LIB_CTX *ctx,
                                                const char *alg,
                                                const char *propq)
{
    return hybrid_test_component_keygen(ctx, alg, propq, NULL, 0);
}

/* hybrid_test_keygen_from this provider. */
static inline EVP_PKEY *hybrid_test_keygen(OSSL_LIB_CTX *ctx, const char *alg)
{
    return hybrid_test_keygen_from(ctx, alg, HYBRID_TEST_PROPQ);
}

/* A raw key blob imported as an `alg` key: `param` is OSSL_PKEY_PARAM_PUB_KEY
 * or _PRIV_KEY, `selection` the matching EVP_PKEY_PUBLIC_KEY or _KEYPAIR. NULL
 * if refused, with the reason on the error queue. */
static inline EVP_PKEY *hybrid_test_import_raw(OSSL_LIB_CTX *ctx,
                                               const char *alg,
                                               const char *param, int selection,
                                               const unsigned char *blob,
                                               size_t len)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(param, (void *)blob, len);
    p[1] = OSSL_PARAM_construct_end();
    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0)
        EVP_PKEY_fromdata(c, &k, selection, p);
    EVP_PKEY_CTX_free(c);
    if (k != NULL)
        ERR_clear_error();
    return k;
}

/* `k`'s `selection` exported and re-imported as a fresh `alg` key, or NULL. */
static inline EVP_PKEY *hybrid_test_reimport(OSSL_LIB_CTX *ctx,
                                             const char *alg, EVP_PKEY *k,
                                             int selection)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *out = NULL;

    if (EVP_PKEY_todata(k, selection, &params) > 0
            && (c = EVP_PKEY_CTX_new_from_name(ctx, alg,
                                               HYBRID_TEST_PROPQ)) != NULL
            && EVP_PKEY_fromdata_init(c) > 0)
        EVP_PKEY_fromdata(c, &out, selection, params);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return out;
}

/*
 * An `alg` key carrying no key material (paramgen-style), or NULL when the
 * family has none to offer. A family whose generator always produces a full
 * keypair regardless of selection yields a key that exports a public half;
 * that is not material-less, so it is discarded (NULL).
 */
static inline EVP_PKEY *hybrid_test_empty_key(OSSL_LIB_CTX *ctx,
                                              const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM *params = NULL;

    if (g != NULL && EVP_PKEY_paramgen_init(g) > 0)
        EVP_PKEY_paramgen(g, &k);
    EVP_PKEY_CTX_free(g);
    if (k != NULL && EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) > 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    OSSL_PARAM_free(params);
    ERR_clear_error();
    return k;
}

/*
 * Signing and verifying for every test: a one-shot EVP_DigestSign/Verify by
 * key `k`, its operation fetched under `propq` (NULL: unpinned), with digest
 * `md` (NULL: the algorithm's own, or none) and init `params` (NULL: none; e.g.
 * a context string). The _from forms take all three; the short forms pin this
 * provider and pass no digest.
 */

/* A signature over msg[0..msglen), in a buffer the caller frees with
 * OPENSSL_free (length in *siglen), or NULL with the reason on the error
 * queue. */
static inline unsigned char *hybrid_test_sign_from(OSSL_LIB_CTX *ctx,
                                                   EVP_PKEY *k,
                                                   const char *propq,
                                                   const char *md,
                                                   const OSSL_PARAM *params,
                                                   const unsigned char *msg,
                                                   size_t msglen,
                                                   size_t *siglen)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char *sig = NULL;

    if (m == NULL
            || EVP_DigestSignInit_ex(m, NULL, md, ctx, propq, k, params) <= 0
            || EVP_DigestSign(m, NULL, siglen, msg, msglen) <= 0
            || (sig = OPENSSL_malloc(*siglen)) == NULL
            || EVP_DigestSign(m, sig, siglen, msg, msglen) <= 0) {
        OPENSSL_free(sig);
        sig = NULL;
    }
    EVP_MD_CTX_free(m);
    return sig;
}

/* 1 if `sig` is a valid signature over msg[0..msglen), 0 if the verify
 * refuses it, -1 if the verify cannot even be initialized. The reason stays on
 * the error queue. */
static inline int hybrid_test_verify_status(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                            const char *propq, const char *md,
                                            const OSSL_PARAM *params,
                                            const unsigned char *sig,
                                            size_t siglen,
                                            const unsigned char *msg,
                                            size_t msglen)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int r = -1;

    if (m != NULL
            && EVP_DigestVerifyInit_ex(m, NULL, md, ctx, propq, k, params) > 0)
        r = EVP_DigestVerify(m, sig, siglen, msg, msglen) == 1;
    EVP_MD_CTX_free(m);
    return r;
}

/* 1 iff `sig` is a valid signature over msg[0..msglen). A refusal leaves its
 * reason on the error queue. */
static inline int hybrid_test_verify_from(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                          const char *propq, const char *md,
                                          const OSSL_PARAM *params,
                                          const unsigned char *sig,
                                          size_t siglen,
                                          const unsigned char *msg,
                                          size_t msglen)
{
    return hybrid_test_verify_status(ctx, k, propq, md, params, sig, siglen,
                                     msg, msglen) == 1;
}

/* The negative check: 1 iff the verify initializes and then refuses `sig`, so
 * a verify that cannot start is not mistaken for a rejection. Clears the error
 * queue (the refusal is the expected outcome). */
static inline int hybrid_test_verify_rejects(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                             const char *propq,
                                             const OSSL_PARAM *params,
                                             const unsigned char *sig,
                                             size_t siglen,
                                             const unsigned char *msg,
                                             size_t msglen)
{
    int r = hybrid_test_verify_status(ctx, k, propq, NULL, params, sig, siglen,
                                      msg, msglen) == 0;

    ERR_clear_error();
    return r;
}

/* hybrid_test_sign_from this provider, no digest, no params. */
static inline unsigned char *hybrid_test_sign(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                              const unsigned char *msg,
                                              size_t msglen, size_t *siglen)
{
    return hybrid_test_sign_from(ctx, k, HYBRID_TEST_PROPQ, NULL, NULL, msg,
                                 msglen, siglen);
}

/* hybrid_test_verify_from this provider, no digest, with init `params`.
 * Clears the error queue: its callers check refusals as expected outcomes. */
static inline int hybrid_test_verify(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                     const unsigned char *sig, size_t siglen,
                                     const unsigned char *msg, size_t msglen,
                                     const OSSL_PARAM *params)
{
    int r = hybrid_test_verify_from(ctx, k, HYBRID_TEST_PROPQ, NULL, params,
                                    sig, siglen, msg, msglen);

    ERR_clear_error();
    return r;
}

/* The round trip: `signer` signs msg[0..msglen) under `sprop`, `verifier`
 * (the same key, or its public half re-imported or decoded) verifies it under
 * `vprop`. 1 iff it verifies. */
static inline int hybrid_test_sign_verify(OSSL_LIB_CTX *ctx, EVP_PKEY *signer,
                                          const char *sprop,
                                          EVP_PKEY *verifier,
                                          const char *vprop,
                                          const unsigned char *msg,
                                          size_t msglen)
{
    size_t siglen = 0;
    unsigned char *sig = hybrid_test_sign_from(ctx, signer, sprop, NULL, NULL,
                                               msg, msglen, &siglen);
    int r = sig != NULL
        && hybrid_test_verify_from(ctx, verifier, vprop, NULL, NULL, sig,
                                   siglen, msg, msglen);

    OPENSSL_free(sig);
    return r;
}

/* Decapsulate `ct` with `k` into ss (in: capacity, out: length), the
 * operation fetched under `propq`; 1 on success. A failure leaves its reason
 * on the error queue. */
static inline int hybrid_test_decaps_from(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                          const char *propq,
                                          const unsigned char *ct,
                                          size_t ctlen, unsigned char *ss,
                                          size_t *sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, k, propq);
    int r = c != NULL && EVP_PKEY_decapsulate_init(c, NULL) > 0
        && EVP_PKEY_decapsulate(c, ss, sslen, ct, ctlen) > 0;

    EVP_PKEY_CTX_free(c);
    return r;
}

/* hybrid_test_decaps_from this provider; clears the error queue. */
static inline int hybrid_test_decaps(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                     const unsigned char *ct, size_t ctlen,
                                     unsigned char *ss, size_t *sslen)
{
    int r = hybrid_test_decaps_from(ctx, k, HYBRID_TEST_PROPQ, ct, ctlen, ss,
                                    sslen);

    ERR_clear_error();
    return r;
}

/* Encapsulate to `pub`, the operation fetched under `propq`: the ciphertext
 * and the secret in buffers the caller frees (OPENSSL_clear_free the secret,
 * *sslen bytes). 1 on success; a failure leaves its reason on the error queue
 * and nothing to free. */
static inline int hybrid_test_encaps_from(OSSL_LIB_CTX *ctx, EVP_PKEY *pub,
                                          const char *propq,
                                          unsigned char **ct, size_t *ctlen,
                                          unsigned char **ss, size_t *sslen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, pub, propq);
    int r;

    *ct = *ss = NULL;
    *ctlen = *sslen = 0;
    r = c != NULL && EVP_PKEY_encapsulate_init(c, NULL) > 0
        && EVP_PKEY_encapsulate(c, NULL, ctlen, NULL, sslen) > 0
        && (*ct = OPENSSL_malloc(*ctlen)) != NULL
        && (*ss = OPENSSL_malloc(*sslen)) != NULL
        && EVP_PKEY_encapsulate(c, *ct, ctlen, *ss, sslen) > 0;

    if (!r) {
        OPENSSL_free(*ct);
        OPENSSL_clear_free(*ss, *sslen);
        *ct = *ss = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return r;
}

/* The KEM round trip: encapsulate to `pub` under `eprop`, decapsulate with
 * `k` (its private half, possibly in another provider) under `dprop`. 1 iff
 * both succeed and the two secrets agree byte for byte. */
static inline int hybrid_test_kem_agree(OSSL_LIB_CTX *ctx, EVP_PKEY *pub,
                                        const char *eprop, EVP_PKEY *k,
                                        const char *dprop)
{
    unsigned char *ct = NULL, *s1 = NULL, *s2 = NULL;
    size_t ctlen = 0, l1 = 0, l2;
    int r = hybrid_test_encaps_from(ctx, pub, eprop, &ct, &ctlen, &s1, &l1)
        && (s2 = OPENSSL_malloc(l1)) != NULL;

    l2 = l1;
    r = r && hybrid_test_decaps_from(ctx, k, dprop, ct, ctlen, s2, &l2)
        && l1 == l2 && CRYPTO_memcmp(s1, s2, l1) == 0;

    OPENSSL_free(ct);
    OPENSSL_clear_free(s1, l1);
    OPENSSL_clear_free(s2, l1);
    return r;
}

/* The signature self-check of `k` under `propq`: it signs a message, verifies
 * that signature and refuses it over a changed message. 1 iff all three hold;
 * a failure leaves its reason on the error queue. */
static inline int hybrid_test_sig_selfcheck(OSSL_LIB_CTX *ctx, EVP_PKEY *k,
                                            const char *propq)
{
    static const unsigned char msg[] = "hybrid signature self-check";
    unsigned char bad[sizeof(msg)];
    size_t siglen = 0;
    unsigned char *sig = hybrid_test_sign_from(ctx, k, propq, NULL, NULL, msg,
                                               sizeof(msg), &siglen);
    int r;

    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 1;
    r = sig != NULL
        && hybrid_test_verify_from(ctx, k, propq, NULL, NULL, sig, siglen, msg,
                                   sizeof(msg))
        && hybrid_test_verify_rejects(ctx, k, propq, NULL, sig, siglen, bad,
                                      sizeof(bad));
    OPENSSL_free(sig);
    return r;
}

/* EVP_PKEY_get_default_digest_name(3) returns 2 when the digest it names is
 * mandatory for the key. */
#define HYBRID_TEST_DIGEST_MANDATORY 2

/* 1 iff `k` names a real mandatory digest into buf (a composite's prehash PH).
 * An md-less key (the hybrids) reports "UNDEF" instead. */
static inline int hybrid_test_mandatory_digest(EVP_PKEY *k, char *buf,
                                               size_t buflen)
{
    return EVP_PKEY_get_default_digest_name(k, buf, buflen)
               == HYBRID_TEST_DIGEST_MANDATORY
           && buf[0] != '\0' && strcmp(buf, "UNDEF") != 0;
}

/* The realistic wrong digest for a composite prehash `ph`: SHA-256 for the
 * SHA-512 combos, else SHA-512. `ph` is a composite_sig_table prehash name. */
static inline const char *hybrid_test_other_digest(const char *ph)
{
    return strcmp(ph, "SHA512") == 0 ? "SHA256" : "SHA512";
}

/*
 * out = md_name(data): the digest's natural size, or xof_len bytes for an XOF
 * (e.g. 64 for a composite's SHAKE256 prehash). out holds EVP_MAX_MD_SIZE.
 */
static inline int hybrid_test_digest(OSSL_LIB_CTX *ctx, const char *md_name,
                                     const unsigned char *data, size_t datalen,
                                     size_t xof_len, unsigned char *out,
                                     size_t *outlen)
{
    EVP_MD *md = EVP_MD_fetch(ctx, md_name, NULL);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    unsigned int l = 0;
    int r = md != NULL && mc != NULL && EVP_DigestInit_ex2(mc, md, NULL) > 0
            && EVP_DigestUpdate(mc, data, datalen) > 0;

    if (r && (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0) {
        *outlen = xof_len;
        r = xof_len <= EVP_MAX_MD_SIZE
            && EVP_DigestFinalXOF(mc, out, xof_len) > 0;
    } else if (r) {
        r = EVP_DigestFinal_ex(mc, out, &l) > 0;
        *outlen = l;
    }
    EVP_MD_CTX_free(mc);
    EVP_MD_free(md);
    return r;
}

/*
 * Every digest a library context provides, sorted by name, each marked with
 * whether a hybrid's digest-sign takes it: a NID and a fixed output length
 * (hybrid_sig_set_md), so not an XOF. Built at run time, so a test covers
 * whatever the providers loaded there serve.
 */
#define HYBRID_TEST_MAX_DIGESTS 64
#define HYBRID_TEST_DIGEST_NAME_MAX 64

typedef struct {
    char name[HYBRID_TEST_DIGEST_NAME_MAX];
    int fixed;
    int has_oid;        /* encodable as an AlgorithmIdentifier (e.g. in CMS) */
    int size;           /* output bytes (EVP_MD_get_size) */
} HYBRID_TEST_DIGEST;

typedef struct {
    HYBRID_TEST_DIGEST d[HYBRID_TEST_MAX_DIGESTS];
    size_t n;
    int overflow;       /* more digests than fit: the caller must fail */
} HYBRID_TEST_DIGESTS;

static void hybrid_test_digest_cb(EVP_MD *md, void *arg)
{
    HYBRID_TEST_DIGESTS *ds = arg;
    const char *name = EVP_MD_get0_name(md);
    size_t i;

    if (name == NULL)
        return;
    for (i = 0; i < ds->n; i++)
        if (strcmp(ds->d[i].name, name) == 0)
            return;
    if (ds->n == HYBRID_TEST_MAX_DIGESTS
            || strlen(name) >= HYBRID_TEST_DIGEST_NAME_MAX) {
        ds->overflow = 1;
        return;
    }
    strcpy(ds->d[ds->n].name, name);
    ds->d[ds->n].fixed = EVP_MD_get_type(md) != NID_undef
                         && (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) == 0;
    ds->d[ds->n].has_oid = EVP_MD_get_type(md) != NID_undef
                           && OBJ_length(OBJ_nid2obj(EVP_MD_get_type(md))) > 0;
    ds->d[ds->n].size = EVP_MD_get_size(md);
    ds->n++;
}

static int hybrid_test_digest_cmp(const void *a, const void *b)
{
    return strcmp(((const HYBRID_TEST_DIGEST *)a)->name,
                  ((const HYBRID_TEST_DIGEST *)b)->name);
}

/* Fill `ds`. 1 on success; 0 if it overflowed (raise the limits above). */
static inline int hybrid_test_digests(OSSL_LIB_CTX *ctx, HYBRID_TEST_DIGESTS *ds)
{
    memset(ds, 0, sizeof(*ds));
    EVP_MD_do_all_provided(ctx, hybrid_test_digest_cb, ds);
    qsort(ds->d, ds->n, sizeof(ds->d[0]), hybrid_test_digest_cmp);
    return !ds->overflow;
}

/* The next fixed digest after index i (cyclic), a different function from
 * d[i]: a signature under d[i] must not verify under it. NULL if d[i] is the
 * only fixed one. */
static inline const char *hybrid_test_other_fixed(const HYBRID_TEST_DIGESTS *ds,
                                                  size_t i)
{
    size_t k, j;

    for (k = 1; k < ds->n; k++) {
        j = (i + k) % ds->n;
        if (ds->d[j].fixed)
            return ds->d[j].name;
    }
    return NULL;
}

/*
 * The shortest and longest fixed digest with an OID, by output size (ties: the
 * first by name). Index into ds->d via *lo / *hi; 0 if there is none. Every
 * such digest feeds the same code, which depends on the digest only through
 * its output length, so these two bound what an interop test needs.
 */
static inline int hybrid_test_digest_extremes(const HYBRID_TEST_DIGESTS *ds,
                                              size_t *lo, size_t *hi)
{
    size_t i;
    int found = 0;

    for (i = 0; i < ds->n; i++) {
        if (!ds->d[i].fixed || !ds->d[i].has_oid)
            continue;
        if (!found || ds->d[i].size < ds->d[*lo].size)
            *lo = i;
        if (!found || ds->d[i].size > ds->d[*hi].size)
            *hi = i;
        found = 1;
    }
    return found;
}

/* The tags of the elements of the DER SEQUENCE der[0..len), in order, into
 * tags[0..max); their count, or -1 if der is not one well-formed SEQUENCE
 * filling len (a raw key, e.g. Ed25519's 32 bytes, is not). */
static inline int hybrid_test_der_seq_tags(const unsigned char *der, size_t len,
                                           unsigned char *tags, int max)
{
    size_t i = 0, end = 0;
    int n = 0, first = 1;

    while (i < len) {
        unsigned char tag = der[i];
        size_t l, hl = 2;

        if (len - i < 2)
            return -1;
        l = der[i + 1];
        if (l & 0x80) {
            size_t k = l & 0x7f;

            if (k == 0 || k > sizeof(size_t) || len - i - 2 < k)
                return -1;
            for (l = 0; k > 0; k--, hl++)
                l = (l << 8) | der[i + hl];
        }
        if (len - i - hl < l)
            return -1;
        if (first) {                     /* the outer SEQUENCE: step inside */
            if (tag != 0x30 || hl + l != len)
                return -1;
            first = 0;
            i = hl;
            end = len;
            continue;
        }
        if (n == max)
            return -1;
        tags[n++] = tag;
        i += hl + l;
    }
    return first || i != end ? -1 : n;
}

/* 1 iff a[0..alen) and b[0..blen) are encoded alike: DER SEQUENCEs whose
 * elements carry the same tags in the same order (so the same OPTIONAL fields
 * present), or both not a SEQUENCE and of equal length. */
static inline int hybrid_test_same_der_layout(const unsigned char *a, size_t alen,
                                              const unsigned char *b, size_t blen)
{
    unsigned char ta[16], tb[16];
    int na = hybrid_test_der_seq_tags(a, alen, ta, (int)sizeof(ta));
    int nb = hybrid_test_der_seq_tags(b, blen, tb, (int)sizeof(tb));

    if (na < 0 || nb < 0)
        return na == nb && alen == blen;
    return na == nb && memcmp(ta, tb, (size_t)na) == 0;
}

/* 1 iff a freshly generated `alg` key's PKCS#8 privateKey, from byte `skip` on,
 * is encoded like ref[skip..reflen): a spec vector's private key of the same
 * algorithm. For a composite, `skip` is the PQ part, so this compares the
 * traditional component's encoding (e.g. ECPrivateKey with or without its
 * OPTIONAL publicKey). A fresh key matters: OpenSSL re-encodes a decoded EC key
 * as it was read, but writes the public key for a generated one. */
static inline int hybrid_test_fresh_priv_like(OSSL_LIB_CTX *ctx, const char *alg,
                                              const unsigned char *ref,
                                              size_t reflen, size_t skip)
{
    EVP_PKEY *k = hybrid_test_keygen(ctx, alg);
    OSSL_ENCODER_CTX *e = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    size_t derlen = 0;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    const unsigned char *pk;
    int pklen = 0, r = 0;

    if (k == NULL
            || (e = OSSL_ENCODER_CTX_new_for_pkey(k, EVP_PKEY_KEYPAIR, "DER",
                                                  "PrivateKeyInfo",
                                                  HYBRID_TEST_PROPQ)) == NULL
            || OSSL_ENCODER_to_data(e, &der, &derlen) != 1)
        goto end;
    p = der;
    if ((p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)derlen)) == NULL
            || !PKCS8_pkey_get0(NULL, &pk, &pklen, NULL, p8)
            || (size_t)pklen < skip || reflen < skip)
        goto end;
    r = hybrid_test_same_der_layout(pk + skip, (size_t)pklen - skip,
                                    ref + skip, reflen - skip);
end:
    PKCS8_PRIV_KEY_INFO_free(p8);
    OPENSSL_clear_free(der, derlen);
    OSSL_ENCODER_CTX_free(e);
    EVP_PKEY_free(k);
    return r;
}

#endif /* HYBRID_TEST_KEY_UTIL_H */
