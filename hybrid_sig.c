/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Hybrid signature dispatch — one-shot DigestSign/DigestVerify combining two
 * component signatures over the same message, matching oqsprovider's hybrid-sig
 * wire format:
 *
 *   sig = ENCODE_UINT32(comp1_len) || comp1_sig || comp2_sig
 *
 * The path is slot-SYMMETRIC: each component is handled by its own kind, resolved
 * from the alg name (hybrid_sig_is_digest_taking), so EITHER slot may hold a
 * classical or a PQ algorithm (classical×PQ, and the PQ/PQ §3.4 rows):
 *   - digest-taking (classical ECDSA/RSA): the provider pre-hashes with a digest
 *     chosen by the hybrid's NIST level (1 -> SHA-256, 2/3 -> SHA-384, 4/5 ->
 *     SHA-512) and signs it via EVP_PKEY_sign (ECDSA DER, or RSA PKCS#1 v1.5);
 *   - md-less (every PQ signature and EdDSA): signs the raw message via
 *     EVP_DigestSign with a NULL digest.
 * Verify requires BOTH components to pass.
 *
 * Digest-sign may name a digest: the hybrid then signs H(message) in place of
 * the message (hybrid_sig_set_md). The raw and message-signature paths take
 * none.
 */

#include "hybrid_prov.h"
#include "hybrid_msg_accum.h"
#include <assert.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/proverr.h>

/*
 * OSSL_SIGNATURE_PARAM_CONTEXT_STRING ("context-string") was added to
 * core_names.h in OpenSSL 3.2. On 3.0/3.1 the provider builds KEM-only and no
 * hybrid signature is operable (they need a 3.2+ component provider), so the
 * per-op context-string plumbing is compiled out where the param name is absent
 * — guarding on presence of the specific define rather than assuming the name.
 */
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
# define HYBRID_HAVE_CTX_STR 1
#endif

/*
 * The message-signature API (sign_message_init/update/final, verify_message_*,
 * and the OSSL_SIGNATURE_PARAM_SIGNATURE ctx-param) landed in OpenSSL 3.4 — the
 * dispatch numbers below are absent on 3.0–3.3. Guard on presence of the
 * specific dispatch define rather than a version test, so the block compiles out
 * cleanly where the API does not exist (KEM-only 3.0/3.1, or 3.2/3.3). Presence
 * of SIGN_MESSAGE_INIT (3.4) implies OSSL_SIGNATURE_PARAM_SIGNATURE (also 3.4),
 * and hence HYBRID_HAVE_CTX_STR, whose OSSL_SIGNATURE_PARAM_CONTEXT_STRING is
 * older still (3.2, see above) — so the nested guard below is always satisfiable.
 */
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
# define HYBRID_HAVE_MSG_SIG 1
#endif

/*
 * Whether an operation takes a caller digest, by the OpenSSL entry point that
 * started it:
 *   SUPPORTED    digest-sign/verify: OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT and
 *                _DIGEST_VERIFY_INIT (EVP_DigestSignInit*, EVP_DigestVerifyInit*)
 *   UNSUPPORTED  raw sign/verify: OSSL_FUNC_SIGNATURE_SIGN_INIT and _VERIFY_INIT
 *                (EVP_PKEY_sign_init, EVP_PKEY_verify_init), and the message
 *                API: _SIGN_MESSAGE_INIT and _VERIFY_MESSAGE_INIT (3.4+,
 *                EVP_PKEY_sign_message_init, EVP_PKEY_verify_message_init)
 */
typedef enum {
    HYBRID_SIG_DIGEST_UNSUPPORTED,
    HYBRID_SIG_DIGEST_SUPPORTED
} HYBRID_SIG_DIGEST;

/*
 * The operation context carries no libctx of its own: the component sign/verify
 * below source their library context and property queries from the key
 * (key->libctx / HYBRID_KEY_*_PROPQ), captured from the provider's component
 * context at key construction (see hybrid_keymgmt.c, HYBRID_COMPONENT_LIBCTX).
 * One unambiguous source for the component context; never the global default.
 */
typedef struct {
    HYBRID_KEY *key;
    int op;     /* EVP_PKEY_OP_SIGN or EVP_PKEY_OP_VERIFY */
    /*
     * Optional per-operation signature context string (issue #46). Applied to
     * every md-less component (ML-DSA and the other PQ signatures take a context
     * string; for a PQ/PQ pair, both halves) and never to a digest-taking
     * classical component (ECDSA/RSA over a digest have no such concept). A
     * component that does not itself honour one ignores the param — best-effort,
     * no hard failure. Owned here; freed in freectx, deep-copied in dupctx.
     */
    unsigned char *ctxstr;
    size_t ctxstrlen;
    /*
     * Streaming message-signature buffers, driven by the CMS content-
     * signing path (`cms -sign -noattr`). Mechanics shared with composite_sig.c
     * via HYBRID_MSG_ACCUM (issue #121); the hybrid combiner runs one-shot over
     * the accumulated message in final(). Freed in freectx, deep-copied in dupctx.
     */
    HYBRID_MSG_ACCUM stream;
    /* The provider's own libctx, where a caller-named digest is fetched (the
     * component context may hold no digests). */
    OSSL_LIB_CTX *libctx;
    /* Set at init from the entry point (HYBRID_SIG_DIGEST). */
    HYBRID_SIG_DIGEST digest_supported;
    unsigned int log_mask;      /* the provider instance's HYBRID_LOG */
    /* The caller's digest, from digest-sign init or the digest ctx-param:
     * digest-sign then signs H(message). Owned; NULL for none. */
    EVP_MD *md;
    /* Streaming digest-sign/verify (update/final) under md: the running
     * H(message). Owned; NULL until the first update. */
    EVP_MD_CTX *mdctx;
} HYBRID_SIG_CTX;

static void *hybrid_sig_newctx(void *provctx, const char *propq)
{
    HYBRID_PROV_CTX *pc = provctx;
    HYBRID_SIG_CTX *ctx = OPENSSL_zalloc(sizeof(HYBRID_SIG_CTX));

    if (ctx != NULL && pc != NULL) {
        ctx->libctx = pc->libctx;
        ctx->log_mask = pc->log_mask;
    }
    return ctx;
}

static void hybrid_sig_freectx(void *vctx)
{
    HYBRID_SIG_CTX *ctx = vctx;

    if (ctx != NULL) {
        OPENSSL_free(ctx->ctxstr);
        hybrid_msg_accum_reset(&ctx->stream);
        EVP_MD_free(ctx->md);
        EVP_MD_CTX_free(ctx->mdctx);
    }
    OPENSSL_free(ctx);
}

static void *hybrid_sig_dupctx(void *vctx)
{
    HYBRID_SIG_CTX *ctx = vctx;
    HYBRID_SIG_CTX *ret;

    if (!HYBRID_ARG(ctx) || (ret = OPENSSL_zalloc(sizeof(*ret))) == NULL)
        return NULL;
    *ret = *ctx;
    /* Deep-copy the owned buffers so each ctx frees its own copy. Drop the
     * aliases first so a partial-copy error path frees only what it allocated. */
    ret->ctxstr = NULL;
    ret->md = NULL;
    ret->mdctx = NULL;
    hybrid_msg_accum_init(&ret->stream);
    if (ctx->md != NULL) {
        if (!EVP_MD_up_ref(ctx->md))
            goto err;
        ret->md = ctx->md;
    }
    /* libcrypto dups the operation before a streaming final, so the running
     * hash must be copied too. */
    if (ctx->mdctx != NULL
            && ((ret->mdctx = EVP_MD_CTX_new()) == NULL
                || !EVP_MD_CTX_copy_ex(ret->mdctx, ctx->mdctx)))
        goto err;
    if (ctx->ctxstr != NULL
            && (ret->ctxstr = OPENSSL_memdup(ctx->ctxstr, ctx->ctxstrlen)) == NULL)
        goto err;
    if (!hybrid_msg_accum_dup(&ret->stream, &ctx->stream))
        goto err;
    return ret;
err:
    hybrid_sig_freectx(ret);
    return NULL;
}

/*
 * A caller-named digest (digest-sign init, or the digest ctx-param). The
 * components keep their own digests; digest-sign signs H(message) in place of
 * the message, as oqsprovider's hybrids do. OpenSSL's CMS before 3.5 always
 * names one (its SignerInfo digestAlgorithm). Any fetchable fixed-length digest
 * with a NID is taken; an XOF has no fixed output length and is refused. The
 * raw and message-signature paths take none. An empty name is none.
 */
static int hybrid_sig_set_md(HYBRID_SIG_CTX *ctx, const char *mdname)
{
    EVP_MD *md;

    if (mdname == NULL || mdname[0] == '\0')
        return 1;
    if (ctx->digest_supported != HYBRID_SIG_DIGEST_SUPPORTED)
        return hybrid_sig_no_explicit_digest(mdname, "hybrid");
    if (ctx->mdctx != NULL) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "hybrid signature digest cannot change mid-message");
        return 0;
    }
    md = EVP_MD_fetch(ctx->libctx, mdname, NULL);
    if (md == NULL || EVP_MD_get_type(md) == NID_undef
            || (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0) {
        EVP_MD_free(md);
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "digest %s cannot be used for a hybrid signature",
                       mdname);
        return 0;
    }
    EVP_MD_free(ctx->md);
    ctx->md = md;
    return 1;
}

/*
 * Apply the settable ctx-params (issue #46): the signature context string, and
 * a caller digest (digest-sign only, see hybrid_sig_set_md). Init and
 * set_ctx_params both route through here, so a caller may supply either in the
 * *_init params or via a later EVP_PKEY_CTX_set_params. An empty context string
 * clears any stored one.
 */
static int hybrid_sig_apply_params(HYBRID_SIG_CTX *ctx,
                                    const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL) {
        const char *mdname = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &mdname)) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "signature digest must be a UTF8 string");
            return 0;
        }
        if (!hybrid_sig_set_md(ctx, mdname))
            return 0;
    }
#ifdef HYBRID_HAVE_CTX_STR
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);

    if (p != NULL) {
        void *buf = NULL;
        size_t len = 0;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "signature context-string must be an octet string");
            return 0;
        }
        /* One-octet length (HYBRID_SIG_CTX_MAX): refuse before allocating. */
        if (p->data_size > HYBRID_SIG_CTX_MAX) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "signature context-string of %zu bytes exceeds "
                           "the maximum of %d", p->data_size,
                           HYBRID_SIG_CTX_MAX);
            return 0;
        }
        if (!OSSL_PARAM_get_octet_string(p, &buf, 0, &len)) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                           "cannot read the signature context-string parameter");
            return 0;
        }
        OPENSSL_free(ctx->ctxstr);
        if (len == 0) {
            /* Empty is none (FIPS 204 / RFC 10073 len(ctx) = 0): store nothing,
             * so no component that cannot take one sees it. */
            OPENSSL_free(buf);
            buf = NULL;
        }
        ctx->ctxstr = buf;
        ctx->ctxstrlen = len;
    }
# ifdef HYBRID_HAVE_MSG_SIG
    /* The signature to check for the streaming verify-message path:
     * verify_message_final() takes only the ctx, so libcrypto delivers it here as
     * an octet string before calling it (shared mechanics, issue #121). */
    if (!hybrid_msg_accum_set_sig_param(&ctx->stream, params))
        return 0;
# endif
#else
    (void)ctx;
#endif
    return 1;
}

/*
 * Every init: a key with the material `op` needs, then a fresh digest state (an
 * init never inherits the previous operation's digest), then the caller's
 * digest and params. Only digest-sign/verify take a digest (digest_supported).
 */
static int hybrid_sig_init(HYBRID_SIG_CTX *ctx, HYBRID_KEY *key, int op,
                           HYBRID_SIG_DIGEST digest_supported,
                           const char *mdname,
                           const OSSL_PARAM params[])
{
    if (!HYBRID_ARG(ctx))
        return 0;
    ctx->key = NULL;            /* a failed init leaves nothing bound */
    if (op == EVP_PKEY_OP_SIGN) {
        if (key == NULL || !hybrid_have_prvkey(key)) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY,
                           "hybrid signing requires a private key");
            return 0;
        }
    } else if (key == NULL || !hybrid_have_pubkey(key)) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY,
                       "hybrid verification requires a public key");
        return 0;
    }
    ctx->key = key;
    ctx->op = op;
    ctx->digest_supported = digest_supported;
    EVP_MD_free(ctx->md);
    ctx->md = NULL;
    EVP_MD_CTX_free(ctx->mdctx);
    ctx->mdctx = NULL;
    return hybrid_sig_set_md(ctx, mdname)
           && hybrid_sig_apply_params(ctx, params);
}

static int
hybrid_sig_digest_sign_init(void *vctx, const char *mdname,
                             void *vkey, const OSSL_PARAM params[])
{
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_SIGN,
                           HYBRID_SIG_DIGEST_SUPPORTED, mdname, params);
}

static int
hybrid_sig_digest_verify_init(void *vctx, const char *mdname,
                               void *vkey, const OSSL_PARAM params[])
{
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_VERIFY,
                           HYBRID_SIG_DIGEST_SUPPORTED, mdname, params);
}

/*
 * Raw (non-digest) signature init. EVP_PKEY_sign_init()/EVP_PKEY_verify_init()
 * dispatch here; without these entries the raw one-shot SIGN/VERIFY below are
 * unreachable via the public EVP API. Their input is the message itself, signed
 * as by digest-sign without a digest; a caller digest is refused.
 */
static int
hybrid_sig_sign_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_SIGN,
                           HYBRID_SIG_DIGEST_UNSUPPORTED, NULL, params);
}

static int
hybrid_sig_verify_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_VERIFY,
                           HYBRID_SIG_DIGEST_UNSUPPORTED, NULL, params);
}

/*
 * Name of the digest a digest-taking (classical ECDSA/RSA) component signs,
 * chosen by the hybrid's NIST level, as oqsprovider chooses it. Fetched per
 * operation in the key's libctx under the component's property query, like the
 * component itself: a static EVP_sha256() would be fetched in OpenSSL's global
 * default libctx with an empty query instead. Only ever consulted for a
 * digest-taking component; for a PQ/PQ pair (no such component) it is unused.
 */
static const char *classical_md_name(int nist_level)
{
    switch (nist_level) {
    case 1:  return "SHA2-256";
    case 2:
    case 3:  return "SHA2-384";
    default: return "SHA2-512";
    }
}

/*
 * A resolved view of one hybrid signature component, by component index
 * (HYBRID_COMP_ALG1 = wire-first, HYBRID_COMP_ALG2 = the tail). The sign/verify
 * path is slot-SYMMETRIC: each component is handled by its own kind (digest-taking
 * vs md-less), never by assuming "component 0 is classical". Either component may
 * hold a classical (ECDSA/RSA) or a PQ (ML-DSA/Falcon/…) algorithm. Resolved from
 * the key by hybrid_sig_component.
 */
typedef struct {
    EVP_PKEY   *pkey;          /* the component key, HYBRID_KEY_COMP(key, i) */
    const char *propq;         /* per-component property query */
    size_t      max_sig;       /* signing output bound: hybrid_key_comp_sig_bytes */
    int         digest_taking; /* 1 = ECDSA/RSA over an external digest; 0 = md-less */
    int         is_rsa;        /* digest-taking RSA -> PKCS#1 v1.5 padding */
} HYBRID_SIG_COMP;

/*
 * A signature component is "digest-taking" iff it is classical ECDSA or RSA: the
 * caller pre-hashes and the component signs the digest. Every other family — all
 * PQ signatures (ML-DSA, Falcon, MAYO, …) and EdDSA — is md-less: it signs the
 * message directly (md == NULL). The digest-taking set is frozen and tiny, so it
 * is listed explicitly rather than probed (a prober would be the same two names
 * behind more code). Keyed on the component's alg name, so it is correct in
 * EITHER slot.
 */
static int hybrid_sig_is_digest_taking(const char *alg_name)
{
    return strcmp(alg_name, "EC") == 0 || strcmp(alg_name, "RSA") == 0;
}

/* Resolve component `i` (HYBRID_COMP_ALG1/ALG2) of `key` into *c, through the
 * component-indexed accessors (issue #135). The per-component property query
 * (hybrid_key_comp_propq) and the type-named accessors are a provider-steering
 * concern shared with the KEM family and are orthogonal to which component kind
 * sits in the slot. */
static void hybrid_sig_component(const HYBRID_KEY *key, unsigned i,
                                 HYBRID_SIG_COMP *c)
{
    const char *alg = hybrid_key_comp_name(key, i);

    c->digest_taking = hybrid_sig_is_digest_taking(alg);
    c->is_rsa = (strcmp(alg, "RSA") == 0);
    c->pkey = HYBRID_KEY_COMP(key, i);
    c->propq = hybrid_key_comp_propq(key, i);
    c->max_sig = hybrid_key_comp_sig_bytes(key, i);
}

/*
 * A component signature must fit the bound the row's size table reserves for
 * it (c->max_sig, the space hybrid_sig_max_sig_bytes() sized the caller's buffer
 * by). The component was told that bound; this catches one that ignores it.
 */
static int comp_sig_len_ok(const HYBRID_SIG_COMP *c, size_t got)
{
    if (got <= c->max_sig)
        return 1;
    ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
                   "hybrid component signature is %zu bytes, bound %zu",
                   got, c->max_sig);
    return 0;
}

/*
 * Digest-taking sign/verify over a pre-computed digest via EVP_PKEY_sign/verify
 * (ECDSA DER, or RSA PKCS#1 v1.5). For signing, sig/siglen receive the signature
 * (bounded by c->max_sig); for verify, sig/siglen are the input. Returns 1 on
 * success.
 */
static int hybrid_sig_digest_taking_op(const HYBRID_KEY *key,
                        const HYBRID_SIG_COMP *c, int sign, const char *mdname,
                        const unsigned char *tbs, size_t tbslen,
                        unsigned char *sig, size_t *siglen,
                        const OSSL_PROVIDER **prov)
{
    EVP_PKEY_CTX *pctx = NULL;
    EVP_MD *md = EVP_MD_fetch(key->libctx, mdname, c->propq);
    unsigned char dig[EVP_MAX_MD_SIZE];
    unsigned int diglen = sizeof(dig);
    int ret = 0;

    if (md == NULL || !EVP_Digest(tbs, tbslen, dig, &diglen, md, NULL))
        goto end;

    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, c->pkey, c->propq);
    if (pctx == NULL)
        goto end;
    if ((sign ? EVP_PKEY_sign_init(pctx) : EVP_PKEY_verify_init(pctx)) <= 0)
        goto end;
    if (c->is_rsa && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
        goto end;
    if (EVP_PKEY_CTX_set_signature_md(pctx, md) <= 0)
        goto end;

    if (sign) {
        *siglen = c->max_sig;
        if (EVP_PKEY_sign(pctx, sig, siglen, dig, diglen) <= 0
                || !comp_sig_len_ok(c, *siglen))
            goto end;
    } else {
        if (EVP_PKEY_verify(pctx, sig, *siglen, dig, diglen) <= 0)
            goto end;
    }
    *prov = EVP_PKEY_CTX_get0_provider(pctx);
    ret = 1;
end:
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_free(md);
    return ret;
}

/*
 * Build the OSSL_PARAM array handed to an md-less component's DigestSign/Verify
 * init (issue #46). Returns the array (into the caller-provided storage) when a
 * context string is set, or NULL when none is — so the component runs with its
 * default (empty) context, preserving the oqsprovider-compatible wire format.
 *
 * The rule, generalized for either-slot / PQ-PQ hybrids (issue #114): the context
 * string is applied to EVERY md-less component (ML-DSA, and for a PQ/PQ pair both
 * halves) and never to a digest-taking classical component (ECDSA/RSA have no
 * such concept), so for a classical x PQ pair only the PQ half binds it. It is
 * passed at init and again through set_ctx_params (mdless_set_ctx_params); a
 * component that cannot honour it refuses, failing the hybrid closed.
 * hybrid_op_neg_test S4 checks every row (bound or refused, never ignored),
 * whichever provider serves the component.
 */
static OSSL_PARAM *pq_ctx_params(HYBRID_SIG_CTX *ctx, OSSL_PARAM store[2])
{
    if (ctx->ctxstr == NULL)
        return NULL;
#ifdef HYBRID_HAVE_CTX_STR
    store[0] = OSSL_PARAM_construct_octet_string(
                   OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                   ctx->ctxstr, ctx->ctxstrlen);
    store[1] = OSSL_PARAM_construct_end();
    return store;
#else
    (void)store;                 /* ctxstr is never set without the param name */
    return NULL;
#endif
}

/*
 * Deliver the context string (if any) to an initialized component through its
 * set_ctx_params as well: an implementation may honour or refuse it there but
 * not as an init param, and an init param it skips would silently drop it. A
 * refusal fails the hybrid operation closed (#178).
 */
static int mdless_set_ctx_params(EVP_MD_CTX *mctx, const HYBRID_SIG_COMP *c,
                                 const OSSL_PARAM *pqp)
{
    if (pqp == NULL)
        return 1;
    if (EVP_PKEY_CTX_set_params(EVP_MD_CTX_get_pkey_ctx(mctx), pqp) > 0)
        return 1;
    ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                   "hybrid component %s cannot honour a context string",
                   EVP_PKEY_get0_type_name(c->pkey));
    return 0;
}

/*
 * Md-less sign/verify over the raw message via EVP_DigestSign/Verify with a NULL
 * digest (ML-DSA and every other PQ/EdDSA family). The context string (if any) is
 * applied here, to this component. For signing, sig/siglen receive the signature
 * (bounded by c->max_sig); for verify, sig/siglen are the input. Returns 1.
 */
static int hybrid_sig_mdless_op(HYBRID_SIG_CTX *ctx, const HYBRID_KEY *key,
                        const HYBRID_SIG_COMP *c, int sign,
                        const unsigned char *tbs, size_t tbslen,
                        unsigned char *sig, size_t *siglen,
                        const OSSL_PROVIDER **prov)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    OSSL_PARAM pqp_store[2], *pqp = pq_ctx_params(ctx, pqp_store);
    int ret = 0;

    if (mctx == NULL)
        goto end;
    if (sign) {
        if (EVP_DigestSignInit_ex(mctx, NULL, NULL, key->libctx, c->propq,
                                  c->pkey, pqp) <= 0
                || !mdless_set_ctx_params(mctx, c, pqp))
            goto end;
        *siglen = c->max_sig;
        if (EVP_DigestSign(mctx, sig, siglen, tbs, tbslen) <= 0
                || !comp_sig_len_ok(c, *siglen))
            goto end;
    } else {
        if (EVP_DigestVerifyInit_ex(mctx, NULL, NULL, key->libctx, c->propq,
                                    c->pkey, pqp) <= 0
                || !mdless_set_ctx_params(mctx, c, pqp))
            goto end;
        if (EVP_DigestVerify(mctx, sig, *siglen, tbs, tbslen) <= 0)
            goto end;
    }
    *prov = EVP_PKEY_CTX_get0_provider(EVP_MD_CTX_get_pkey_ctx(mctx));
    ret = 1;
end:
    EVP_MD_CTX_free(mctx);
    return ret;
}

/*
 * Sign/verify one resolved component into/from the wire buffer, dispatching on
 * its kind. slen is in/out: for signing it receives the produced length; for
 * verify it is the input length to check. Slot-symmetric — identical for slot 0
 * and slot 1.
 */
static int hybrid_sig_component_op(HYBRID_SIG_CTX *ctx, const HYBRID_KEY *key,
                        const HYBRID_SIG_COMP *c, int sign,
                        const unsigned char *tbs, size_t tbslen,
                        unsigned char *sig, size_t *slen,
                        const OSSL_PROVIDER **prov)
{
    const HYBRID_SIG_INFO *info = (const HYBRID_SIG_INFO *)key->info;

    if (c->digest_taking)
        return hybrid_sig_digest_taking_op(key, c, sign,
                                           classical_md_name(info->nist_level),
                                           tbs, tbslen, sig, slen, prov);
    return hybrid_sig_mdless_op(ctx, key, c, sign, tbs, tbslen, sig, slen,
                                prov);
}

/*
 * One-shot sign of tbs as handed (the message, or digest-sign's H(message)):
 *   sig = ENCODE_UINT32(classical_len) || classical_sig || pq_sig
 */
static int
hybrid_sig_sign(void *vctx,
                        unsigned char *sig, size_t *siglen,
                        size_t sigsize,
                        const unsigned char *tbs, size_t tbslen)
{
    HYBRID_SIG_CTX *ctx = vctx;
    HYBRID_KEY *key;
    HYBRID_SIG_COMP c0, c1;
    size_t len0 = 0, len1 = 0, maxsig;
    const OSSL_PROVIDER *prov[HYBRID_MAX_COMP] = { NULL };   /* HYBRID_LOG ops */

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_SIGN) || !HYBRID_ARG(siglen)
            || !HYBRID_BUF(tbs, tbslen))
        return 0;
    key = ctx->key;
    maxsig = hybrid_sig_max_sig_bytes(key);

    if (sig == NULL) {          /* size query */
        *siglen = maxsig;
        return 1;
    }
    if (!hybrid_have_prvkey(key)) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PRIVATE_KEY,
                       "hybrid signing requires a private key");
        return 0;
    }
    if (sigsize < maxsig) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL,
                       "hybrid signature buffer %zu < required %zu",
                       sigsize, maxsig);
        return 0;
    }

    /* The hybrid signature wire format carries a single length prefix and exactly
     * two component signatures (comp0 || comp1); it is intrinsically 2-component
     * (no multi-component signature is specified — issue #135), so unlike the
     * concat-KEM path this does not loop over N. The components are the logical
     * slots HYBRID_COMP_ALG1/ALG2 (sig keys concatenate ALG1 first). */
    assert(HYBRID_KEY_NCOMP(key) == HYBRID_SIG_NCOMP);

    hybrid_sig_component(key, HYBRID_COMP_ALG1, &c0);
    hybrid_sig_component(key, HYBRID_COMP_ALG2, &c1);

    /* component 0 signature, written after the 4-byte length prefix */
    if (!hybrid_sig_component_op(ctx, key, &c0, 1, tbs, tbslen,
                                 sig + sizeof(uint32_t), &len0,
                                 &prov[HYBRID_COMP_ALG1])) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "hybrid component 1 signing failed");
        return 0;
    }
    sig[0] = (unsigned char)(len0 >> 24);
    sig[1] = (unsigned char)(len0 >> 16);
    sig[2] = (unsigned char)(len0 >> 8);
    sig[3] = (unsigned char)(len0);

    /* component 1 signature over the same message, appended as the tail */
    if (!hybrid_sig_component_op(ctx, key, &c1, 1, tbs, tbslen,
                                 sig + sizeof(uint32_t) + len0, &len1,
                                 &prov[HYBRID_COMP_ALG2])) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "hybrid component 2 signing failed");
        return 0;
    }

    *siglen = sizeof(uint32_t) + len0 + len1;
    hybrid_log_op(ctx->log_mask, key, "sign", prov);
    return 1;
}

/*
 * One-shot verify: split at the 4-byte classical length; both parts must pass.
 */
static int
hybrid_sig_verify(void *vctx,
                          const unsigned char *sig, size_t siglen,
                          const unsigned char *tbs, size_t tbslen)
{
    HYBRID_SIG_CTX *ctx = vctx;
    HYBRID_KEY *key;
    HYBRID_SIG_COMP c0, c1;
    size_t len0, len1;
    const OSSL_PROVIDER *prov[HYBRID_MAX_COMP] = { NULL };   /* HYBRID_LOG ops */

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_VERIFY) || !HYBRID_BUF(sig, siglen)
            || !HYBRID_BUF(tbs, tbslen))
        return 0;
    key = ctx->key;
    if (!hybrid_have_pubkey(key)) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_A_PUBLIC_KEY,
                       "hybrid verification requires a public key");
        return 0;
    }
    /* Bounds guards: the signature must hold the 4-byte component-1 length prefix
     * before we read sig[0..3], and that length must fit within siglen before we
     * split off the two component signatures (else a malformed signature would
     * cause an out-of-bounds read). */
    if (siglen < sizeof(uint32_t)) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_SIGNATURE_SIZE,
                       "hybrid signature %zu too short for the length prefix",
                       siglen);
        return 0;
    }
    len0 = ((size_t)sig[0] << 24) | ((size_t)sig[1] << 16)
         | ((size_t)sig[2] << 8) | (size_t)sig[3];
    if (len0 > siglen - sizeof(uint32_t)) {   /* subtractive: no 32-bit wrap */
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_SIGNATURE_SIZE,
                       "hybrid component 1 length %zu inconsistent with "
                       "signature length %zu", len0, siglen);
        return 0;
    }
    len1 = siglen - sizeof(uint32_t) - len0;

    assert(HYBRID_KEY_NCOMP(key) == HYBRID_SIG_NCOMP);  /* see sign */

    hybrid_sig_component(key, HYBRID_COMP_ALG1, &c0);
    hybrid_sig_component(key, HYBRID_COMP_ALG2, &c1);

    /* verify component 0 (after the length prefix) */
    if (!hybrid_sig_component_op(ctx, key, &c0, 0, tbs, tbslen,
                                 (unsigned char *)sig + sizeof(uint32_t),
                                 &len0, &prov[HYBRID_COMP_ALG1])) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "hybrid component 1 verification failed");
        return 0;
    }
    /* verify component 1 (the tail); context string, if any, applied to every
     * md-less component on both the sign and verify sides */
    if (!hybrid_sig_component_op(ctx, key, &c1, 0, tbs, tbslen,
                                 (unsigned char *)sig + sizeof(uint32_t) + len0,
                                 &len1, &prov[HYBRID_COMP_ALG2])) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "hybrid component 2 verification failed");
        return 0;
    }

    hybrid_log_op(ctx->log_mask, key, "verify", prov);
    return 1;
}

/*
 * H(tbs) with the caller digest, into buf (EVP_MAX_MD_SIZE).
 */
static int hybrid_sig_hash_input(const HYBRID_SIG_CTX *ctx,
                                 const unsigned char *tbs, size_t tbslen,
                                 unsigned char *buf, size_t *buflen)
{
    unsigned int l = 0;

    if (!EVP_Digest(tbs, tbslen, buf, &l, ctx->md, NULL)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_EVP_LIB,
                       "hashing the message with %s failed",
                       EVP_MD_get0_name(ctx->md));
        return 0;
    }
    *buflen = l;
    return 1;
}

/*
 * Digest-sign/verify (EVP_DigestSign/Verify). With a caller digest the hybrid
 * signs H(message) in place of the message; otherwise the message itself.
 */
static int
hybrid_sig_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
                       size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    HYBRID_SIG_CTX *ctx = vctx;
    unsigned char h[EVP_MAX_MD_SIZE];
    size_t hlen = 0;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_SIGN) || !HYBRID_BUF(tbs, tbslen))
        return 0;
    if (ctx->md == NULL || sig == NULL)
        return hybrid_sig_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
    return hybrid_sig_hash_input(ctx, tbs, tbslen, h, &hlen)
           && hybrid_sig_sign(vctx, sig, siglen, sigsize, h, hlen);
}

static int
hybrid_sig_digest_verify(void *vctx, const unsigned char *sig, size_t siglen,
                         const unsigned char *tbs, size_t tbslen)
{
    HYBRID_SIG_CTX *ctx = vctx;
    unsigned char h[EVP_MAX_MD_SIZE];
    size_t hlen = 0;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_VERIFY) || !HYBRID_BUF(tbs, tbslen))
        return 0;
    if (ctx->md == NULL)
        return hybrid_sig_verify(vctx, sig, siglen, tbs, tbslen);
    return hybrid_sig_hash_input(ctx, tbs, tbslen, h, &hlen)
           && hybrid_sig_verify(vctx, sig, siglen, h, hlen);
}

/*
 * Streaming digest-sign/verify (EVP_DigestSign/VerifyUpdate + Final), as
 * OpenSSL's CMS before 3.5 drives it. Only under a caller digest, which can be
 * computed incrementally; without one the hybrid signs the whole message and
 * offers only the one-shot.
 */
static int hybrid_sig_digest_update(void *vctx, const unsigned char *data,
                                    size_t datalen)
{
    HYBRID_SIG_CTX *ctx = vctx;

    if (!HYBRID_ARG(ctx) || !HYBRID_ARG(ctx->key) || !HYBRID_BUF(data, datalen))
        return 0;
    if (ctx->digest_supported != HYBRID_SIG_DIGEST_SUPPORTED
            || ctx->md == NULL) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "streaming hybrid digest-sign needs a named digest "
                       "(use the one-shot EVP_DigestSign without one)");
        return 0;
    }
    if (ctx->mdctx == NULL) {
        if ((ctx->mdctx = EVP_MD_CTX_new()) == NULL)
            return 0;
        if (!EVP_DigestInit_ex(ctx->mdctx, ctx->md, NULL)) {
            EVP_MD_CTX_free(ctx->mdctx);
            ctx->mdctx = NULL;
            return 0;
        }
    }
    return EVP_DigestUpdate(ctx->mdctx, data, datalen);
}

/* The running H(message) into buf (EVP_MAX_MD_SIZE); ends the stream. */
static int hybrid_sig_digest_finish(HYBRID_SIG_CTX *ctx, unsigned char *buf,
                                    size_t *buflen)
{
    unsigned int l = 0;
    int ok;

    if (ctx->md == NULL) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "streaming hybrid digest-sign needs a named digest");
        return 0;
    }
    /* No update at all is the empty message. */
    if (ctx->mdctx == NULL)
        return hybrid_sig_hash_input(ctx, NULL, 0, buf, buflen);
    ok = EVP_DigestFinal_ex(ctx->mdctx, buf, &l);
    EVP_MD_CTX_free(ctx->mdctx);
    ctx->mdctx = NULL;
    *buflen = l;
    return ok;
}

static int
hybrid_sig_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen,
                             size_t sigsize)
{
    HYBRID_SIG_CTX *ctx = vctx;
    unsigned char h[EVP_MAX_MD_SIZE];
    size_t hlen = 0;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_SIGN))
        return 0;
    if (sig == NULL)            /* size query: keep the stream */
        return hybrid_sig_sign(vctx, NULL, siglen, sigsize, NULL, 0);
    return hybrid_sig_digest_finish(ctx, h, &hlen)
           && hybrid_sig_sign(vctx, sig, siglen, sigsize, h, hlen);
}

static int
hybrid_sig_digest_verify_final(void *vctx, const unsigned char *sig,
                               size_t siglen)
{
    HYBRID_SIG_CTX *ctx = vctx;
    unsigned char h[EVP_MAX_MD_SIZE];
    size_t hlen = 0;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_VERIFY) || !HYBRID_BUF(sig, siglen))
        return 0;
    return hybrid_sig_digest_finish(ctx, h, &hlen)
           && hybrid_sig_verify(vctx, sig, siglen, h, hlen);
}

#ifdef HYBRID_HAVE_MSG_SIG
/*
 * Message-signature API. Unlike digest-sign, these entry points sign
 * the *message* itself — which is exactly what the hybrid does — and are what
 * OpenSSL's CMS content-signing path (`cms -sign -noattr`) and other message-mode
 * callers drive for no-digest algorithms. sign/verify are one-shot; the streaming
 * update/final variants buffer the message and defer to the one-shot in final.
 */
static int
hybrid_sig_sign_message_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    HYBRID_SIG_CTX *ctx = vctx;

    if (!HYBRID_ARG(ctx))
        return 0;
    hybrid_msg_accum_reset(&ctx->stream);
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_SIGN,
                           HYBRID_SIG_DIGEST_UNSUPPORTED, NULL, params);
}

static int
hybrid_sig_verify_message_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    HYBRID_SIG_CTX *ctx = vctx;

    if (!HYBRID_ARG(ctx))
        return 0;
    hybrid_msg_accum_reset(&ctx->stream);
    return hybrid_sig_init(vctx, vkey, EVP_PKEY_OP_VERIFY,
                           HYBRID_SIG_DIGEST_UNSUPPORTED, NULL, params);
}

/* Accumulate a message fragment for the streaming message-signature path. */
static int
hybrid_sig_signverify_message_update(void *vctx, const unsigned char *data,
                                     size_t datalen)
{
    HYBRID_SIG_CTX *ctx = vctx;

    if (!HYBRID_ARG(ctx) || !HYBRID_ARG(ctx->key))
        return 0;
    return hybrid_msg_accum_append(&ctx->stream, data, datalen);
}

/* Finish a streaming sign: one-shot over the accumulated message. */
static int
hybrid_sig_sign_message_final(void *vctx, unsigned char *sig, size_t *siglen,
                              size_t sigsize)
{
    HYBRID_SIG_CTX *ctx = vctx;
    const unsigned char *m;
    size_t mlen;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_SIGN)
            || !hybrid_msg_accum_get(&ctx->stream, &m, &mlen))
        return 0;
    return hybrid_sig_sign(vctx, sig, siglen, sigsize, m, mlen);
}

/*
 * Finish a streaming verify: one-shot over the accumulated message against the
 * signature previously delivered via OSSL_SIGNATURE_PARAM_SIGNATURE.
 */
static int
hybrid_sig_verify_message_final(void *vctx)
{
    HYBRID_SIG_CTX *ctx = vctx;
    const unsigned char *m;
    size_t mlen;

    if (!HYBRID_INITED(ctx, EVP_PKEY_OP_VERIFY)
            || !hybrid_msg_accum_get(&ctx->stream, &m, &mlen))
        return 0;
    if (ctx->stream.sigbuf == NULL) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "no signature set for the streaming verify (expected the "
                       "OSSL_SIGNATURE_PARAM_SIGNATURE ctx-param)");
        return 0;
    }
    return hybrid_sig_verify(vctx, ctx->stream.sigbuf, ctx->stream.sigbuflen, m,
                             mlen);
}
#endif /* HYBRID_HAVE_MSG_SIG */

/* The digest param is not listed: a hybrid has no digest of its own (its
 * mandatory digest is UNDEF), unlike a composite's prehash. A caller's is still
 * taken on digest-sign/verify (hybrid_sig_set_md): libcrypto delivers it
 * whether or not it is listed. */
static const OSSL_PARAM *hybrid_sig_settable_ctx_params(void *vctx,
                                                          void *provctx)
{
    static const OSSL_PARAM params[] = {
#ifdef HYBRID_HAVE_CTX_STR
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
# ifdef HYBRID_HAVE_MSG_SIG
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
# endif
#endif
        OSSL_PARAM_END
    };
    return params;
}

static int hybrid_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    if (!HYBRID_ARG(vctx))
        return 0;
    return hybrid_sig_apply_params(vctx, params);
}

static const OSSL_PARAM *hybrid_sig_gettable_ctx_params(void *vctx,
                                                          void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

/*
 * Provide the X.509 AlgorithmIdentifier (DER) for the hybrid signature so that
 * X509_sign()/X509_verify() and the TLS CertificateVerify message can label the
 * signature. It is SEQUENCE { OID } with absent parameters — the hybrid OID from
 * the info table, matching oqsprovider.
 */
static int hybrid_sig_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    HYBRID_SIG_CTX *ctx = vctx;
    OSSL_PARAM *p;

    if (!HYBRID_ARG(ctx))
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);

    if (p != NULL) {
        const HYBRID_SIG_INFO *info;
        X509_ALGOR *alg = NULL;
        ASN1_OBJECT *oid = NULL;
        unsigned char *der = NULL;
        int derlen, ok = 0;

        if (ctx == NULL || ctx->key == NULL)
            return 0;
        info = (const HYBRID_SIG_INFO *)ctx->key->info;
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

const OSSL_DISPATCH hybrid_sig_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX,
      (void (*)(void))hybrid_sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX,
      (void (*)(void))hybrid_sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX,
      (void (*)(void))hybrid_sig_dupctx },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
      (void (*)(void))hybrid_sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
      (void (*)(void))hybrid_sig_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
      (void (*)(void))hybrid_sig_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,
      (void (*)(void))hybrid_sig_digest_verify },
    /* Streaming digest-sign/verify: under a caller digest only. */
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
      (void (*)(void))hybrid_sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
      (void (*)(void))hybrid_sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
      (void (*)(void))hybrid_sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
      (void (*)(void))hybrid_sig_digest_verify_final },
    /*
     * Raw one-shot API (EVP_PKEY_sign/verify): the one-shot core over the input
     * as handed, never hashed with a caller digest.
     * Their *_INIT entries make the path reachable (issue #79).
     */
    { OSSL_FUNC_SIGNATURE_SIGN_INIT,
      (void (*)(void))hybrid_sig_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN,
      (void (*)(void))hybrid_sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT,
      (void (*)(void))hybrid_sig_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY,
      (void (*)(void))hybrid_sig_verify },
#ifdef HYBRID_HAVE_MSG_SIG
    /* Message-signature API: one-shot + streaming over the message. A caller
     * digest is refused here. */
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,
      (void (*)(void))hybrid_sig_sign_message_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE,
      (void (*)(void))hybrid_sig_signverify_message_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL,
      (void (*)(void))hybrid_sig_sign_message_final },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,
      (void (*)(void))hybrid_sig_verify_message_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE,
      (void (*)(void))hybrid_sig_signverify_message_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL,
      (void (*)(void))hybrid_sig_verify_message_final },
#endif
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
      (void (*)(void))hybrid_sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
      (void (*)(void))hybrid_sig_settable_ctx_params },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
      (void (*)(void))hybrid_sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
      (void (*)(void))hybrid_sig_gettable_ctx_params },
    { 0, NULL }
};
