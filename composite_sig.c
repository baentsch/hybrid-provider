/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) signature combiner — the cryptographic core of the composite
 * family (issue #6), kept independent of the provider plumbing so it can be unit-
 * tested directly with EVP-generated component keys (test/composite_sig_test.c).
 *
 * RFC 10073 (verify verbatim before interop):
 *   M'      = PREFIX || label || len(ctx) || ctx || PH(M)      (ctx empty here)
 *   pqSig   = PQ.Sign(pqSK, M', context = label)               (ML-DSA one-shot)
 *   tradSig = Trad.Sign(tradSK, M')  — with trad_md (EC/RSA-PSS) or pure (Ed)
 *   sig     = pqSig || tradSig       (raw concat)
 * Verify splits at the fixed ML-DSA signature length (EVP_PKEY_get_size(pq)).
 *
 * SCOPE / caveats:
 *  - `label` is the ASCII Label of RFC 10073 sec. 6 and is also the ML-DSA
 *    context (sec. 3.2: ML-DSA.Sign(mldsaSK, M', mldsa_ctx=Label)). Checked
 *    against the RFC's Appendix E vectors (composite_sig_kat_test) and Appendix D
 *    M' examples (composite_sig_test).
 *  - The concat split assumes a FIXED-length PQ signature (verify splits at
 *    EVP_PKEY_get_size(pq)). Every experimental-tier PQ component is chosen to be
 *    fixed-length for this reason: MAYO/CROSS/UOV/SNOVA/MQOM3 already are, and
 *    Falcon is included only via its *padded* variants (constant-size sig). A
 *    genuinely variable-length PQ sig (plain Falcon) would need a length prefix —
 *    a follow-up if such a combo is ever added.
 */
#include "composite_sig_prov.h"
#include "hybrid_msg_accum.h"
#include <openssl/evp.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <string.h>
#include <stdint.h>

/*
 * The message-signature API (sign_message_init/update/final, verify_message_*,
 * and the OSSL_SIGNATURE_PARAM_SIGNATURE ctx-param) landed in OpenSSL 3.4. Guard
 * on the presence of the dispatch define rather than a version test, so the block
 * compiles out cleanly on the composite experimental floor (3.2/3.3) where the
 * API does not exist. CMS does not need it: it signs composites by digest-sign
 * (signed attributes) or external prehash (-noattr), both 3.0 entry points.
 * Mirrors hybrid_sig.c's HYBRID_HAVE_MSG_SIG.
 */
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
# define COMPOSITE_SIG_HAVE_MSG_SIG 1
#endif

/* ph = PH(M): the composite's fixed prehash (SHAKE256 at 64 bytes). */
static int composite_sig_prehash(const COMPOSITE_INFO *info,
                                 OSSL_LIB_CTX *libctx,
                                 const unsigned char *msg, size_t msglen,
                                 unsigned char *ph, size_t *phlen)
{
    /* Provider-neutral message prehash: fetched from the provider's libctx with
     * default properties. It deliberately does NOT take a component propquery —
     * those steer the PQ/classical signature providers (e.g. oqsprovider), which
     * need not supply this digest. */
    EVP_MD *md = EVP_MD_fetch(libctx, info->prehash, NULL);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    int ret = 0;

    if (md == NULL || mc == NULL
            || EVP_DigestInit_ex2(mc, md, NULL) <= 0
            || EVP_DigestUpdate(mc, msg, msglen) <= 0)
        goto end;
    if ((EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0) {
        *phlen = COMPOSITE_SIG_XOF_PH_BYTES;
        ret = EVP_DigestFinalXOF(mc, ph, *phlen) > 0;
    } else {
        unsigned int l = 0;

        ret = EVP_DigestFinal_ex(mc, ph, &l) > 0;
        *phlen = l;
    }
end:
    EVP_MD_CTX_free(mc);
    EVP_MD_free(md);
    return ret;
}

/* Byte length of PH(M) for this combo (0 if the digest is unavailable). */
static size_t composite_sig_ph_len(const COMPOSITE_INFO *info,
                                   OSSL_LIB_CTX *libctx)
{
    EVP_MD *md = EVP_MD_fetch(libctx, info->prehash, NULL);
    size_t n = 0;

    if (md != NULL)
        n = (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0
                ? COMPOSITE_SIG_XOF_PH_BYTES : (size_t)EVP_MD_get_size(md);
    EVP_MD_free(md);
    return n;
}

/* M' = PREFIX || label || len(ctx) || ctx || ph, with ph = PH(M) already. */
static int composite_sig_mprime_from_ph(const COMPOSITE_INFO *info,
                                        const unsigned char *ph, size_t phlen,
                                        const unsigned char *ctx, size_t ctxlen,
                                        unsigned char **out, size_t *outlen)
{
    static const char prefix[] = COMPOSITE_SIG_PREFIX; /* trailing NUL unused */
    size_t plen = sizeof(prefix) - 1, llen = strlen(info->label);
    unsigned char *buf;

    if (ctxlen > COMPOSITE_SIG_CTX_MAX || (ctxlen > 0 && ctx == NULL)) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "composite context string longer than %d bytes",
                       COMPOSITE_SIG_CTX_MAX);
        return 0;
    }
    *outlen = plen + llen + 1 + ctxlen + phlen;
    if ((buf = OPENSSL_malloc(*outlen)) == NULL)
        return 0;
    memcpy(buf, prefix, plen);
    memcpy(buf + plen, info->label, llen);
    buf[plen + llen] = (unsigned char)ctxlen;     /* len(ctx), one octet */
    if (ctxlen > 0)
        memcpy(buf + plen + llen + 1, ctx, ctxlen);
    memcpy(buf + plen + llen + 1 + ctxlen, ph, phlen);
    *out = buf;
    return 1;
}

/* M' = PREFIX || label || len(ctx) || ctx || PH(M). */
int composite_sig_build_mprime(const COMPOSITE_INFO *info,
                               OSSL_LIB_CTX *libctx,
                               const unsigned char *msg, size_t msglen,
                               const unsigned char *ctx, size_t ctxlen,
                               unsigned char **out, size_t *outlen)
{
    unsigned char ph[EVP_MAX_MD_SIZE];
    size_t phlen = 0;

    if (ctxlen > COMPOSITE_SIG_CTX_MAX)     /* refuse before hashing anything */
        return composite_sig_mprime_from_ph(info, NULL, 0, ctx, ctxlen, out,
                                            outlen);
    return composite_sig_prehash(info, libctx, msg, msglen, ph, &phlen)
           && composite_sig_mprime_from_ph(info, ph, phlen, ctx, ctxlen, out,
                                           outlen);
}

/* What sign()/verify() are handed: the message M, or ph = PH(M) computed by
 * the caller (RFC 10073 "External Pre-hashing"). */
typedef enum {
    COMPOSITE_SIG_INPUT_MESSAGE,
    COMPOSITE_SIG_INPUT_PREHASH
} COMPOSITE_SIG_INPUT;

/*
 * M' from the caller's input: the message itself, or ph = PH(M)
 * computed outside -- RFC 10073 "External Pre-hashing", compliant as it yields
 * the same output. A ph must be exactly PH's length.
 */
static int composite_sig_mprime(const COMPOSITE_INFO *info,
                                OSSL_LIB_CTX *libctx, COMPOSITE_SIG_INPUT input,
                                const unsigned char *in, size_t inlen,
                                const unsigned char *ctx, size_t ctxlen,
                                unsigned char **out, size_t *outlen)
{
    size_t want;

    if (input == COMPOSITE_SIG_INPUT_MESSAGE)
        return composite_sig_build_mprime(info, libctx, in, inlen, ctx, ctxlen,
                                          out, outlen);
    want = composite_sig_ph_len(info, libctx);
    if (want == 0 || inlen != want) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST_LENGTH,
                       "%s prehash must be %zu bytes of %s, got %zu",
                       info->name, want, info->prehash, inlen);
        return 0;
    }
    return composite_sig_mprime_from_ph(info, in, inlen, ctx, ctxlen, out, outlen);
}

/*
 * PQ component: one-shot over M'. RFC 10073 passes the Label to ML-DSA as its
 * own context string (mldsa_ctx = Label), so the standardized (ML-DSA) tier
 * sets it -- after init, where a component must honour or refuse it, and a
 * refusal fails closed. The experimental tier's components (Falcon, MAYO, ...)
 * have no context-string input; the Label still reaches them inside M'.
 *
 * sign: 1 signs mp into *osig (malloc'd, caller frees; isig unused), 0
 * verifies isig over mp (osig unused). propq: the PQ half's property query.
 * *prov, if prov is not NULL, gets the provider that ran it (HYBRID_LOG=ops).
 */
static int pq_op(int sign, const COMPOSITE_INFO *info, EVP_PKEY *pq,
                 OSSL_LIB_CTX *libctx, const char *propq,
                 const unsigned char *mp, size_t mplen,
                 unsigned char **osig, size_t *olen,
                 const unsigned char *isig, size_t ilen,
                 const OSSL_PROVIDER **prov)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    OSSL_PARAM sp[2];
    unsigned char *s = NULL;
    size_t l = 0;
    int ret = 0;

    sp[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                              (void *)info->label,
                                              strlen(info->label));
    sp[1] = OSSL_PARAM_construct_end();
    if (m == NULL)
        goto end;
    if ((sign ? EVP_DigestSignInit_ex(m, NULL, NULL, libctx, propq, pq, NULL)
              : EVP_DigestVerifyInit_ex(m, NULL, NULL, libctx, propq, pq,
                                        NULL)) <= 0)
        goto end;
    if (info->tier == COMPOSITE_TIER_STANDARD
            && EVP_PKEY_CTX_set_params(EVP_MD_CTX_get_pkey_ctx(m), sp) <= 0) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "%s: PQ component %s refused the Label as its context "
                       "string", info->name, info->pq_alg);
        goto end;
    }
    if (sign) {
        if (EVP_DigestSign(m, NULL, &l, mp, mplen) <= 0
                || (s = OPENSSL_malloc(l)) == NULL
                || EVP_DigestSign(m, s, &l, mp, mplen) <= 0)
            goto end;
        *osig = s; *olen = l; s = NULL;
    } else if (EVP_DigestVerify(m, isig, ilen, mp, mplen) != 1) {
        goto end;
    }
    if (prov != NULL)
        *prov = EVP_PKEY_CTX_get0_provider(EVP_MD_CTX_get_pkey_ctx(m));
    ret = 1;
end:
    OPENSSL_free(s);
    EVP_MD_CTX_free(m);
    return ret;
}

/* Classical component: sign/verify M' with trad_md (EC/RSA-PSS) or pure (Ed).
 * Parameters as for pq_op; propq is the classical half's property query. */
static int trad_op(int sign, const COMPOSITE_INFO *info, EVP_PKEY *trad,
                   OSSL_LIB_CTX *libctx, const char *propq,
                   const unsigned char *mp, size_t mplen,
                   unsigned char **osig, size_t *olen,
                   const unsigned char *isig, size_t ilen,
                   const OSSL_PROVIDER **prov)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int is_pss = (strcmp(info->trad_alg, "RSA-PSS") == 0);
    unsigned char *s = NULL;
    size_t l = 0;
    int ret = 0;

    if (m == NULL)
        goto end;
    if (sign) {
        if (EVP_DigestSignInit_ex(m, &pctx, info->trad_md, libctx, propq,
                                  trad, NULL) <= 0)
            goto end;
    } else {
        if (EVP_DigestVerifyInit_ex(m, &pctx, info->trad_md, libctx, propq,
                                    trad, NULL) <= 0)
            goto end;
    }
    if (is_pss) {
        /* RFC 10073 Tables 2/3: MGF1 == message hash, salt == hash length. */
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0
                || EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,
                                                    RSA_PSS_SALTLEN_DIGEST) <= 0
                || EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, info->trad_md,
                                                     NULL) <= 0)
            goto end;
    }
    if (sign) {
        if (EVP_DigestSign(m, NULL, &l, mp, mplen) <= 0
                || (s = OPENSSL_malloc(l)) == NULL
                || EVP_DigestSign(m, s, &l, mp, mplen) <= 0)
            goto end;
        *osig = s; *olen = l; s = NULL;
    } else {
        if (EVP_DigestVerify(m, isig, ilen, mp, mplen) != 1)
            goto end;
    }
    if (prov != NULL)
        *prov = EVP_PKEY_CTX_get0_provider(pctx);
    ret = 1;
end:
    OPENSSL_free(s);
    EVP_MD_CTX_free(m);
    return ret;
}

/*
 * The combiner: sig = pqSig || tradSig, both over M' (RFC 10073).
 *
 *   input       MESSAGE: msg is M. PREHASH: msg is ph = PH(M), exactly PH's
 *               length (composite_sig_mprime)
 *   info        the row: label, prehash, component algorithms
 *   pq, trad    the PQ and the classical component key
 *   libctx      where the components' operations are fetched
 *   alg2_propq  property query for the PQ half (alg2-propquery); trad_propq
 *               steers the classical half (alg1-propquery)
 *   ctx         the caller's context string, bound into M'; NULL/0 for none
 *   sig         out: malloc'd, caller frees
 *   prov        out, or NULL: the provider that ran each half, at
 *               [HYBRID_COMP_ALG1] (classical) and [HYBRID_COMP_ALG2] (PQ)
 */
static int composite_sig_combiner_sign_ex(COMPOSITE_SIG_INPUT input,
                   const COMPOSITE_INFO *info, EVP_PKEY *pq, EVP_PKEY *trad,
                   OSSL_LIB_CTX *libctx, const char *alg2_propq,
                   const char *trad_propq, const unsigned char *msg,
                   size_t msglen, const unsigned char *ctx, size_t ctxlen,
                   unsigned char **sig, size_t *siglen,
                   const OSSL_PROVIDER *prov[])
{
    unsigned char *mp = NULL, *pqsig = NULL, *tradsig = NULL;
    size_t mplen = 0, pqlen = 0, tradlen = 0;
    int ret = 0;

    if (!composite_sig_mprime(info, libctx, input, msg, msglen, ctx, ctxlen,
                              &mp, &mplen)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite sign: message prehash (M') failed");
        goto end;
    }
    if (!pq_op(1 /* sign */, info, pq, libctx, alg2_propq, mp, mplen,
               &pqsig, &pqlen, NULL, 0,
               prov != NULL ? &prov[HYBRID_COMP_ALG2] : NULL)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite sign: PQ component signing failed");
        goto end;
    }
    /* Verify splits at the PQ key's size (no length prefix), so a PQ
     * signature of any other length would make a signature that never
     * verifies: refuse it here rather than assume fixed-length components. */
    if (EVP_PKEY_get_size(pq) <= 0 || pqlen != (size_t)EVP_PKEY_get_size(pq)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
                       "composite sign: %s signature is %zu bytes, not its "
                       "fixed %d", info->pq_alg, pqlen, EVP_PKEY_get_size(pq));
        goto end;
    }
    if (!trad_op(1 /* sign */, info, trad, libctx, trad_propq, mp, mplen,
                 &tradsig, &tradlen, NULL, 0,
                 prov != NULL ? &prov[HYBRID_COMP_ALG1] : NULL)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite sign: classical component signing failed");
        goto end;
    }

    *siglen = pqlen + tradlen;
    if ((*sig = OPENSSL_malloc(*siglen)) == NULL)
        goto end;
    memcpy(*sig, pqsig, pqlen);
    memcpy(*sig + pqlen, tradsig, tradlen);
    ret = 1;
end:
    OPENSSL_free(mp);
    OPENSSL_free(pqsig);
    OPENSSL_free(tradsig);
    return ret;
}

/* Parameters as for composite_sig_combiner_sign_ex; sig is the input here,
 * split at the PQ key's fixed signature size (at least one byte must remain
 * for the classical half). */
static int composite_sig_combiner_verify_ex(COMPOSITE_SIG_INPUT input,
                   const COMPOSITE_INFO *info, EVP_PKEY *pq, EVP_PKEY *trad,
                     OSSL_LIB_CTX *libctx, const char *alg2_propq,
                     const char *trad_propq, const unsigned char *msg,
                     size_t msglen, const unsigned char *ctx, size_t ctxlen,
                     const unsigned char *sig, size_t siglen,
                     const OSSL_PROVIDER *prov[])
{
    unsigned char *mp = NULL;
    size_t mplen = 0;
    int pqfixed = EVP_PKEY_get_size(pq);   /* fixed ML-DSA/MAYO signature length */
    int ret = 0;

    /*
     * Length sanity check BEFORE splitting the concatenated signature at the
     * fixed PQ-signature length (issue #46). A truncated or otherwise
     * wrong-length signature would leave no bytes (or a negative count) for the
     * classical component; reject it with a defined error rather than passing a
     * bogus pointer/length pair to the classical verify.
     */
    if (pqfixed <= 0 || (size_t)pqfixed >= siglen) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "composite verify: signature length %zu too short for "
                       "the %d-byte PQ component", siglen, pqfixed);
        return 0;                          /* need room for both components */
    }
    if (!composite_sig_mprime(info, libctx, input, msg, msglen, ctx, ctxlen,
                              &mp, &mplen)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite verify: message prehash (M') failed");
        goto end;
    }
    if (!pq_op(0 /* verify */, info, pq, libctx, alg2_propq, mp, mplen,
               NULL, NULL, sig, (size_t)pqfixed,
               prov != NULL ? &prov[HYBRID_COMP_ALG2] : NULL)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite verify: PQ component verification failed");
        goto end;
    }
    if (!trad_op(0 /* verify */, info, trad, libctx, trad_propq, mp, mplen,
                 NULL, NULL, sig + pqfixed, siglen - (size_t)pqfixed,
                 prov != NULL ? &prov[HYBRID_COMP_ALG1] : NULL)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "composite verify: classical component verification "
                       "failed");
        goto end;
    }
    ret = 1;
end:
    OPENSSL_free(mp);
    return ret;
}

int composite_sig_combiner_sign(const COMPOSITE_INFO *info, EVP_PKEY *pq,
                                EVP_PKEY *trad, OSSL_LIB_CTX *libctx,
                                const char *alg2_propq, const char *trad_propq,
                                const unsigned char *msg, size_t msglen,
                                const unsigned char *ctx, size_t ctxlen,
                                unsigned char **sig, size_t *siglen)
{
    return composite_sig_combiner_sign_ex(COMPOSITE_SIG_INPUT_MESSAGE, info, pq,
                                          trad, libctx, alg2_propq, trad_propq,
                                          msg, msglen, ctx, ctxlen, sig,
                                          siglen, NULL);
}

int composite_sig_combiner_verify(const COMPOSITE_INFO *info, EVP_PKEY *pq,
                                  EVP_PKEY *trad, OSSL_LIB_CTX *libctx,
                                  const char *alg2_propq,
                                  const char *trad_propq,
                                  const unsigned char *msg, size_t msglen,
                                  const unsigned char *ctx, size_t ctxlen,
                                  const unsigned char *sig, size_t siglen)
{
    return composite_sig_combiner_verify_ex(COMPOSITE_SIG_INPUT_MESSAGE, info,
                                            pq, trad, libctx, alg2_propq,
                                            trad_propq, msg, msglen, ctx,
                                            ctxlen, sig, siglen, NULL);
}

/* --- Provider signature dispatch (wraps the combiner over a COMPOSITE_KEY) --- */

typedef struct {
    COMPOSITE_KEY *key;
    /*
     * Streaming buffers for the message-signature API (issue #109) and for
     * streaming digest-sign (CMS signed attributes). Mechanics shared with
     * hybrid_sig.c via HYBRID_MSG_ACCUM (issue #121); the combiner builds M'
     * over the accumulated message in final(). Freed in freectx, deep-copied
     * in dupctx.
     */
    HYBRID_MSG_ACCUM stream;
    /* Caller context string, bound into M' (inline: a struct copy dups it). */
    unsigned char ctxstr[COMPOSITE_SIG_CTX_MAX];
    size_t ctxstrlen;
    /* PREHASH after sign_init/verify_init: sign()/verify() then take
     * ph = PH(M), as EVP_PKEY_sign() hands a digest (CMS -noattr signs that
     * way). Every other init sets MESSAGE. */
    COMPOSITE_SIG_INPUT input;
    int op;                     /* EVP_PKEY_OP_SIGN or EVP_PKEY_OP_VERIFY */
    unsigned int log_mask;      /* the provider instance's HYBRID_LOG */
} COMPOSITE_SIG_CTX;

static void *composite_sig_newctx(void *provctx, const char *propq)
{
    COMPOSITE_SIG_CTX *c = OPENSSL_zalloc(sizeof(*c));

    if (c != NULL)
        c->log_mask = composite_log_mask(provctx);
    return c;
}

static void composite_sig_freectx(void *vctx)
{
    COMPOSITE_SIG_CTX *c = vctx;

    if (c != NULL)
        hybrid_msg_accum_reset(&c->stream);
    OPENSSL_free(c);
}

static void *composite_sig_dupctx(void *vctx)
{
    COMPOSITE_SIG_CTX *src = vctx;
    COMPOSITE_SIG_CTX *c;

    if (!HYBRID_ARG(src) || (c = OPENSSL_zalloc(sizeof(*c))) == NULL)
        return NULL;
    *c = *src;
    /* Deep-copy the owned buffers so each ctx frees its own copy. Drop the
     * aliases first so a partial-copy error path frees only what it allocated. */
    hybrid_msg_accum_init(&c->stream);
    if (!hybrid_msg_accum_dup(&c->stream, &src->stream))
        goto err;
    return c;
err:
    composite_sig_freectx(c);
    return NULL;
}

/*
 * Apply the settable ctx params: the context string (3.2+ name), and for the
 * streaming verify-message path (3.4+) the signature to check, which
 * verify_message_final() cannot take as an argument. Shared by the inits and
 * set_ctx_params.
 */
static int composite_sig_check_digest(const COMPOSITE_KEY *k,
                                      const char *mdname);

static int composite_sig_apply_params(COMPOSITE_SIG_CTX *c,
                                      const OSSL_PARAM params[])
{
    const OSSL_PARAM *pd = params == NULL ? NULL
        : OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);

    /* EVP_SignFinal_ex names the digest it hashed with: it must be PH. */
    if (pd != NULL) {
        const char *mdname = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(pd, &mdname) || c->key == NULL
                || !composite_sig_check_digest(c->key, mdname))
            return 0;
    }
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
    const OSSL_PARAM *p;
    void *buf = c->ctxstr;
    size_t len = 0;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "composite context-string must be an octet string");
            return 0;
        }
        /* RFC 10073 Sign/Verify step 1: len(ctx) > 255 MUST be an error. */
        if (p->data_size > COMPOSITE_SIG_CTX_MAX) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "composite context-string of %zu bytes exceeds "
                           "the maximum of %d", p->data_size,
                           COMPOSITE_SIG_CTX_MAX);
            return 0;
        }
        if (!OSSL_PARAM_get_octet_string(p, &buf, sizeof(c->ctxstr), &len)) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "cannot read the composite context string");
            return 0;
        }
        c->ctxstrlen = len;
    }
#endif
#ifdef COMPOSITE_SIG_HAVE_MSG_SIG
    return hybrid_msg_accum_set_sig_param(&c->stream, params);
#else
    (void)c;
    (void)params;
    return 1;
#endif
}

/* CMS composite sigs (RFC 10082 sec. 3.4, Table 1):
 * the SignerInfo digestAlgorithm MUST be the composite's own prehash, and the
 * CMS layer hands it to us as mdname. Accept none, or exactly PH; refuse any
 * other digest instead of signing a message the verifier would mis-hash. */
static int composite_sig_check_digest(const COMPOSITE_KEY *k,
                                      const char *mdname)
{
    EVP_MD *md;
    int ok;

    if (mdname == NULL || mdname[0] == '\0')
        return 1;
    md = EVP_MD_fetch(k->libctx, mdname, NULL);
    ok = md != NULL && EVP_MD_is_a(md, k->info->prehash);
    EVP_MD_free(md);
    if (!ok)
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s requires digest %s, got %s", k->info->name,
                       k->info->prehash, mdname);
    return ok;
}

/*
 * Bind |vkey| for |op|: signing needs the private key, verification the public
 * one. A failed init leaves nothing bound and no message buffered.
 */
static int composite_sig_init(void *vctx, const char *mdname, void *vkey,
                              const OSSL_PARAM params[], int op)
{
    COMPOSITE_SIG_CTX *c = vctx;
    COMPOSITE_KEY *k = vkey;
    int sign = op == EVP_PKEY_OP_SIGN;
    unsigned int min_state = sign ? COMPOSITE_HAVE_PRVKEY
                                  : COMPOSITE_HAVE_PUBKEY;

    if (!HYBRID_ARG(c))
        return 0;
    c->key = NULL;
    hybrid_msg_accum_reset(&c->stream);
    if (k == NULL || k->state < min_state) {
        if (sign)
            ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY,
                           "composite signing requires a private key");
        else
            ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY,
                           "composite verification requires a public key");
        return 0;
    }
    if (!composite_sig_check_digest(k, mdname))
        return 0;
    c->key = k;
    c->op = op;
    c->input = COMPOSITE_SIG_INPUT_MESSAGE;
    return composite_sig_apply_params(c, params);
}

static int composite_sig_sign_init(void *vctx, const char *mdname, void *vkey,
                                   const OSSL_PARAM params[])
{
    return composite_sig_init(vctx, mdname, vkey, params, EVP_PKEY_OP_SIGN);
}

static int composite_sig_verify_init(void *vctx, const char *mdname, void *vkey,
                                     const OSSL_PARAM params[])
{
    return composite_sig_init(vctx, mdname, vkey, params, EVP_PKEY_OP_VERIFY);
}

/*
 * Every sign entry point ends here: sign tbs into the caller's sig buffer of
 * sigsize bytes. input says whether tbs is M or ph = PH(M)
 * (composite_sig_combiner_sign_ex). sig == NULL is a size query: *siglen gets
 * an upper bound.
 */
static int composite_sig_do_sign(void *vctx, COMPOSITE_SIG_INPUT input,
                                 unsigned char *sig, size_t *siglen,
                                 size_t sigsize, const unsigned char *tbs,
                                 size_t tbslen)
{
    COMPOSITE_SIG_CTX *c = vctx;
    COMPOSITE_KEY *k;
    const OSSL_PROVIDER *prov[2] = { NULL, NULL };
    unsigned char *tmp = NULL;
    size_t tlen = 0;
    int ret = 0;

    if (!HYBRID_INITED(c, EVP_PKEY_OP_SIGN) || !HYBRID_ARG(siglen)
            || !HYBRID_BUF(tbs, tbslen))
        return 0;
    k = c->key;
    if (sig == NULL) {          /* size query: upper bound (fixed PQ + max trad) */
        *siglen = (size_t)EVP_PKEY_get_size(k->pq_key)
                + (size_t)EVP_PKEY_get_size(k->trad_key);
        return 1;
    }
    if (!composite_sig_combiner_sign_ex(input, k->info, k->pq_key, k->trad_key,
                                        k->libctx, k->alg2_propq, k->trad_propq,
                                        tbs, tbslen, c->ctxstr, c->ctxstrlen,
                                        &tmp, &tlen, prov))
        return 0;                    /* composite_sig_combiner_sign_ex raised */
    if (tlen <= sigsize) {
        memcpy(sig, tmp, tlen);
        *siglen = tlen;
        composite_log_op(c->log_mask, k, "sign", prov);
        ret = 1;
    } else {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                       "composite signature buffer %zu < required %zu",
                       sigsize, tlen);
    }
    OPENSSL_free(tmp);
    return ret;
}

static int composite_sig_digest_sign(void *vctx, unsigned char *sig,
                                     size_t *siglen, size_t sigsize,
                                     const unsigned char *tbs, size_t tbslen)
{
    return composite_sig_do_sign(vctx, COMPOSITE_SIG_INPUT_MESSAGE, sig, siglen,
                                 sigsize, tbs, tbslen);
}

/* EVP_PKEY_sign(): ph after sign_init, the message after sign_message_init. */
static int composite_sig_sign(void *vctx, unsigned char *sig, size_t *siglen,
                              size_t sigsize, const unsigned char *tbs,
                              size_t tbslen)
{
    COMPOSITE_SIG_CTX *c = vctx;

    if (!HYBRID_ARG(c))
        return 0;
    return composite_sig_do_sign(vctx, c->input, sig, siglen, sigsize,
                                 tbs, tbslen);
}

/* Every verify entry point ends here: verify sig over tbs, input as for
 * composite_sig_do_sign. */
static int composite_sig_do_verify(void *vctx, COMPOSITE_SIG_INPUT input,
                                   const unsigned char *sig, size_t siglen,
                                   const unsigned char *tbs, size_t tbslen)
{
    COMPOSITE_SIG_CTX *c = vctx;
    COMPOSITE_KEY *k;
    const OSSL_PROVIDER *prov[2] = { NULL, NULL };

    if (!HYBRID_INITED(c, EVP_PKEY_OP_VERIFY) || !HYBRID_BUF(sig, siglen)
            || !HYBRID_BUF(tbs, tbslen))
        return 0;
    k = c->key;
    if (!composite_sig_combiner_verify_ex(input, k->info, k->pq_key,
                                          k->trad_key, k->libctx,
                                          k->alg2_propq, k->trad_propq, tbs,
                                          tbslen, c->ctxstr, c->ctxstrlen,
                                          sig, siglen, prov))
        return 0;
    composite_log_op(c->log_mask, k, "verify", prov);
    return 1;
}

static int composite_sig_digest_verify(void *vctx, const unsigned char *sig,
                                       size_t siglen, const unsigned char *tbs,
                                       size_t tbslen)
{
    return composite_sig_do_verify(vctx, COMPOSITE_SIG_INPUT_MESSAGE, sig, siglen,
                                   tbs, tbslen);
}

/* EVP_PKEY_verify(): ph after verify_init, the message after message init. */
static int composite_sig_verify(void *vctx, const unsigned char *sig,
                                size_t siglen, const unsigned char *tbs,
                                size_t tbslen)
{
    COMPOSITE_SIG_CTX *c = vctx;

    if (!HYBRID_ARG(c))
        return 0;
    return composite_sig_do_verify(vctx, c->input, sig, siglen, tbs, tbslen);
}

/* Raw sign/verify init (EVP_PKEY_sign_init): the input is ph = PH(M). */

static int composite_sig_raw_sign_init(void *vctx, void *vkey,
                                       const OSSL_PARAM params[])
{
    if (!composite_sig_sign_init(vctx, NULL, vkey, params))
        return 0;
    ((COMPOSITE_SIG_CTX *)vctx)->input = COMPOSITE_SIG_INPUT_PREHASH;
    return 1;
}

static int composite_sig_raw_verify_init(void *vctx, void *vkey,
                                         const OSSL_PARAM params[])
{
    if (!composite_sig_verify_init(vctx, NULL, vkey, params))
        return 0;
    ((COMPOSITE_SIG_CTX *)vctx)->input = COMPOSITE_SIG_INPUT_PREHASH;
    return 1;
}

/*
 * Streaming sign/verify, both the digest-sign path libcrypto drives once an
 * mdname is set (CMS signedAttrs, RFC 10082 sec. 3.3) and the message-signature
 * path: the combiner needs the whole message for M', so buffer it and defer to
 * the one-shot in final. The update and the sign final serve both paths; the
 * verify finals differ in where the signature comes from.
 */
static int composite_sig_stream_update(void *vctx, const unsigned char *data,
                                       size_t datalen)
{
    COMPOSITE_SIG_CTX *c = vctx;

    if (!HYBRID_ARG(c) || !HYBRID_ARG(c->key))
        return 0;
    return hybrid_msg_accum_append(&c->stream, data, datalen);
}

static int composite_sig_stream_sign_final(void *vctx, unsigned char *sig,
                                           size_t *siglen, size_t sigsize)
{
    COMPOSITE_SIG_CTX *c = vctx;
    const unsigned char *m;
    size_t mlen;

    if (!HYBRID_INITED(c, EVP_PKEY_OP_SIGN)
            || !hybrid_msg_accum_get(&c->stream, &m, &mlen))
        return 0;
    return composite_sig_digest_sign(vctx, sig, siglen, sigsize, m, mlen);
}

static int composite_sig_digest_verify_final(void *vctx,
                                             const unsigned char *sig,
                                             size_t siglen)
{
    COMPOSITE_SIG_CTX *c = vctx;
    const unsigned char *m;
    size_t mlen;

    if (!HYBRID_INITED(c, EVP_PKEY_OP_VERIFY)
            || !hybrid_msg_accum_get(&c->stream, &m, &mlen))
        return 0;
    return composite_sig_digest_verify(vctx, sig, siglen, m, mlen);
}

#ifdef COMPOSITE_SIG_HAVE_MSG_SIG
/*
 * Message-signature API (issue #109). Unlike digest-sign, these entry points
 * sign the *message* itself — which is exactly what the composite combiner does
 * (it builds M' over the whole message). sign/verify
 * are inherently one-shot; the streaming update/final variants buffer the message
 * and defer to the one-shot in final. The streaming-buffer mechanics are shared
 * with hybrid_sig.c's item-14 wiring via HYBRID_MSG_ACCUM (issue #121).
 */

static int composite_sig_sign_message_init(void *vctx, void *vkey,
                                           const OSSL_PARAM params[])
{
    return composite_sig_sign_init(vctx, NULL, vkey, params);
}

static int composite_sig_verify_message_init(void *vctx, void *vkey,
                                             const OSSL_PARAM params[])
{
    return composite_sig_verify_init(vctx, NULL, vkey, params);
}

/*
 * Finish a streaming verify: one-shot over the accumulated message against the
 * signature previously delivered via OSSL_SIGNATURE_PARAM_SIGNATURE.
 */
static int composite_sig_verify_message_final(void *vctx)
{
    COMPOSITE_SIG_CTX *c = vctx;
    const unsigned char *m;
    size_t mlen;

    if (!HYBRID_INITED(c, EVP_PKEY_OP_VERIFY)
            || !hybrid_msg_accum_get(&c->stream, &m, &mlen))
        return 0;
    if (c->stream.sigbuf == NULL) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "no signature set for the streaming verify (expected the "
                       "OSSL_SIGNATURE_PARAM_SIGNATURE ctx-param)");
        return 0;
    }
    return composite_sig_digest_verify(vctx, c->stream.sigbuf, c->stream.sigbuflen,
                                       m, mlen);
}

#endif /* COMPOSITE_SIG_HAVE_MSG_SIG */

static int composite_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    if (!HYBRID_ARG(vctx))
        return 0;
    return composite_sig_apply_params(vctx, params);
}

static const OSSL_PARAM *composite_sig_settable_ctx_params(void *vctx,
                                                           void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
#endif
#ifdef COMPOSITE_SIG_HAVE_MSG_SIG
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
#endif
        OSSL_PARAM_END
    };
    return params;
}

/* Provide the X.509 AlgorithmIdentifier (DER SEQUENCE { composite OID }, absent
 * parameters) so X509_sign()/verify and TLS CertificateVerify can label the
 * signature — mirrors the hybrid family. */
static int composite_sig_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    COMPOSITE_SIG_CTX *c = vctx;
    OSSL_PARAM *p;

    if (!HYBRID_ARG(c))
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);

    if (p != NULL) {
        const COMPOSITE_INFO *info;
        X509_ALGOR *alg = NULL;
        ASN1_OBJECT *oid = NULL;
        unsigned char *der = NULL;
        int derlen, ok = 0;

        if (c == NULL || c->key == NULL)
            return 0;
        info = c->key->info;
        if (info->oid == NULL || (oid = OBJ_txt2obj(info->oid, 1)) == NULL
                || (alg = X509_ALGOR_new()) == NULL
                || !X509_ALGOR_set0(alg, oid, V_ASN1_UNDEF, NULL))
            goto end;
        oid = NULL;             /* ownership transferred to alg */
        if ((derlen = i2d_X509_ALGOR(alg, &der)) <= 0
                || !OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
            goto end;
        ok = 1;
    end:
        OPENSSL_free(der);
        ASN1_OBJECT_free(oid);
        X509_ALGOR_free(alg);
        if (!ok)
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *composite_sig_gettable_ctx_params(void *vctx,
                                                           void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

const OSSL_DISPATCH composite_sig_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))composite_sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))composite_sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))composite_sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT,
      (void (*)(void))composite_sig_raw_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))composite_sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT,
      (void (*)(void))composite_sig_raw_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))composite_sig_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
      (void (*)(void))composite_sig_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
      (void (*)(void))composite_sig_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
      (void (*)(void))composite_sig_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
      (void (*)(void))composite_sig_digest_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
      (void (*)(void))composite_sig_stream_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
      (void (*)(void))composite_sig_stream_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
      (void (*)(void))composite_sig_stream_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
      (void (*)(void))composite_sig_digest_verify_final },
#ifdef COMPOSITE_SIG_HAVE_MSG_SIG
    /* Message-signature API (issue #109): one-shot + streaming. */
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,
      (void (*)(void))composite_sig_sign_message_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE,
      (void (*)(void))composite_sig_stream_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL,
      (void (*)(void))composite_sig_stream_sign_final },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,
      (void (*)(void))composite_sig_verify_message_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE,
      (void (*)(void))composite_sig_stream_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL,
      (void (*)(void))composite_sig_verify_message_final },
#endif
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
      (void (*)(void))composite_sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
      (void (*)(void))composite_sig_settable_ctx_params },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
      (void (*)(void))composite_sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
      (void (*)(void))composite_sig_gettable_ctx_params },
    { 0, NULL }
};
