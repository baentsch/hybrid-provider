/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Operation-level negative tests: the sign/verify and encaps/decaps entry
 * points must reject hostile or misused input with a clean failure (no crash,
 * no over-read under ASan, no key/secret produced). The round-trip suites only
 * drive well-formed operations, so these guards were otherwise never reached:
 *
 *   Signatures (hybrid + composite):
 *     S1. sign-init on a public-only key, verify-init on a key with no material
 *     S2. sign into a buffer one byte smaller than the size query reported
 *     S3. verify a signature that is empty / shorter than the length prefix /
 *         carries a component-1 length past its end / is truncated / is flipped
 *     S4. context string (3.2+): the wrong OSSL_PARAM type is refused; a
 *         signature made under one never verifies under another or none —
 *         every component binds it or refuses it (fail closed, whatever its
 *         provider); composite binds it into M', so there it must sign,
 *         and refuses one over 255 bytes. An empty one is the same as none
 *         and must never be refused. Delivered every way (init param,
 *         set_ctx_params after init, a copied context, the streaming
 *         message-signature API), the outcome must be the same
 *     S5. streaming verify-final without the SIGNATURE ctx-param (3.4+)
 *     S6. digest sign/verify-init with an explicit digest name
 *     S7. streaming message buffer (3.5+): after a failed update, final
 *         refuses until a re-init, both signing (no signature over a prefix)
 *         and verifying (a genuine signature over the bytes that did arrive
 *         must not verify), on the message-signature and the streaming
 *         digest-verify paths; a message streamed one byte at a time signs
 *         as the one-shot does; once per family, a message of exactly
 *         HYBRID_MSG_ACCUM_MAX bytes is taken and one byte more refused
 *
 *   KEMs (hybrid + composite):
 *     K1. encaps-init on a key with no material, decaps-init on a public-only
 *         key
 *     K2. encaps into a too-small ciphertext / secret buffer
 *     K3. decaps a ciphertext one byte short, one byte long, and empty
 *     K4. decaps into a too-small secret buffer
 *     K5. decaps a garbage ciphertext of the right length: either a clean fail
 *         or (implicit rejection) a secret different from the real one
 *     K6. composite, EC traditional component: tradCT must be the uncompressed
 *         point; the same point compressed (shorter) or in hybrid form
 *         (0x06/0x07, same length) is refused, though EC would decode either
 *     K7. hybrid, peer-input validation per component: a key share of the
 *         wrong length, an ML-KEM encapsulation key failing the FIPS 203 §7.2
 *         check, an ECDH point off the curve or not uncompressed (key or
 *         ciphertext), and a low-order X25519/X448 point (all-zero secret) are
 *         each refused
 *
 * Every family is iterated from its info table; a row whose components are not
 * available in this build self-skips. Driven through the public EVP API only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/core_dispatch.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"    /* keygen/reimport/empty-key/verify/decaps helpers */
#include "hybrid_msg_accum.h" /* HYBRID_MSG_ACCUM_MAX */
#include <openssl/ec.h>          /* POINT_CONVERSION_* (K6) */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif
#include "avail_util.h"  /* hybrid_test_skip_unavailable */

#define PROPQ HYBRID_TEST_PROPQ
#define EXPECT HYBRID_TEST_EXPECT
/* `sig` (len bytes) is a valid signature by `k` over this test's message. */
#define VERIFIES(k, sig, len) \
    hybrid_test_verify(ctx, (k), (sig), (len), msg, sizeof(msg), NULL)

static int tests, passed, failed, skipped;

static void put_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}
static const unsigned char msg[] = "hybrid-provider negative-path message";

/* --- signatures --- */

static int sign_init(OSSL_LIB_CTX *ctx, EVP_MD_CTX *m, EVP_PKEY *k,
                     const OSSL_PARAM *params)
{
    int r = EVP_DigestSignInit_ex(m, NULL, NULL, ctx, PROPQ, k, params) > 0;

    ERR_clear_error();
    return r;
}

/*
 * Digest-sign msg with `k` into sig (capacity *len in, length out), naming
 * `mdname` at init and/or setting `md` as the digest ctx-param after it (either
 * may be NULL). 1 on success.
 */
static int md_sign(OSSL_LIB_CTX *ctx, EVP_MD_CTX *m, EVP_PKEY *k,
                   const char *mdname, const EVP_MD *md, unsigned char *sig,
                   size_t *len)
{
    EVP_PKEY_CTX *pc = NULL;
    int r;

    EVP_MD_CTX_reset(m);
    r = EVP_DigestSignInit_ex(m, &pc, mdname, ctx, PROPQ, k, NULL) > 0
        && (md == NULL || EVP_PKEY_CTX_set_signature_md(pc, md) > 0)
        && EVP_DigestSign(m, sig, len, msg, sizeof(msg)) > 0;
    ERR_clear_error();
    return r;
}

/* 1 iff sig verifies over msg under digest-verify naming `mdname`. */
static int md_verifies(OSSL_LIB_CTX *ctx, EVP_MD_CTX *m, EVP_PKEY *pub,
                       const char *mdname, const unsigned char *sig,
                       size_t len)
{
    int r;

    EVP_MD_CTX_reset(m);
    r = EVP_DigestVerifyInit_ex(m, NULL, mdname, ctx, PROPQ, pub, NULL) > 0
        && EVP_DigestVerify(m, sig, len, msg, sizeof(msg)) == 1;
    ERR_clear_error();
    return r;
}

/*
 * The ways a context string reaches a signature operation besides the one-shot
 * init param (S4): set through set_ctx_params after init, carried into a
 * copied operation context, or given to the streaming message-signature API.
 */
enum { CS_SET, CS_DUP, CS_STREAM, CS_HOWS };
static const char *const cs_how[CS_HOWS] = {
    "set after init", "copied context", "streaming API"
};

/*
 * Sign (sign = 1: into sig, capacity *len in, length out) or verify (sign = 0:
 * sig of *len bytes) msg with `k`, delivering `params` (may be NULL) the `how`
 * way. Returns 1 on success, 0 on failure, -1 if `how` is unavailable here.
 */
static int cs_op(OSSL_LIB_CTX *ctx, const char *alg, EVP_PKEY *k, int sign,
                 int how, const OSSL_PARAM *params,
                 unsigned char *sig, size_t *len)
{
    EVP_MD_CTX *m = NULL, *m2 = NULL;
    EVP_PKEY_CTX *pc = NULL;
    int r = 0;

    if (how == CS_STREAM) {
#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, alg, PROPQ);
        /* Two unequal fragments (the second is the remainder), so an odd
         * split is exercised whatever msg's length. */
        size_t half = sizeof(msg) / 3;

        pc = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ);
        r = s != NULL && pc != NULL
            && (sign ? EVP_PKEY_sign_message_init(pc, s, params)
                     : EVP_PKEY_verify_message_init(pc, s, params)) > 0
            && (sign || EVP_PKEY_CTX_set_signature(pc, sig, *len) > 0)
            && (sign ? EVP_PKEY_sign_message_update(pc, msg, half)
                     : EVP_PKEY_verify_message_update(pc, msg, half)) > 0
            && (sign ? EVP_PKEY_sign_message_update(pc, msg + half,
                                                    sizeof(msg) - half)
                     : EVP_PKEY_verify_message_update(pc, msg + half,
                                                      sizeof(msg) - half)) > 0
            && (sign ? EVP_PKEY_sign_message_final(pc, sig, len) > 0
                     : EVP_PKEY_verify_message_final(pc) == 1);
        EVP_SIGNATURE_free(s);
#else
        r = -1;
#endif
        goto end;
    }
    if ((m = EVP_MD_CTX_new()) == NULL)
        goto end;
    if (sign) {
        if (EVP_DigestSignInit_ex(m, &pc, NULL, ctx, PROPQ, k,
                                  how == CS_DUP ? params : NULL) <= 0)
            goto end;
    } else if (EVP_DigestVerifyInit_ex(m, &pc, NULL, ctx, PROPQ, k,
                                       how == CS_DUP ? params : NULL) <= 0) {
        goto end;
    }
    pc = NULL;                          /* owned by m */
    if (how == CS_SET && params != NULL
            && EVP_PKEY_CTX_set_params(EVP_MD_CTX_get_pkey_ctx(m), params) <= 0)
        goto end;
    if (how == CS_DUP) {
        if ((m2 = EVP_MD_CTX_new()) == NULL || !EVP_MD_CTX_copy_ex(m2, m))
            goto end;
        EVP_MD_CTX_free(m);             /* the copy must stand on its own */
        m = m2;
        m2 = NULL;
    }
    r = sign ? EVP_DigestSign(m, sig, len, msg, sizeof(msg)) > 0
             : EVP_DigestVerify(m, sig, *len, msg, sizeof(msg)) == 1;
end:
    EVP_MD_CTX_free(m);
    EVP_MD_CTX_free(m2);
    EVP_PKEY_CTX_free(pc);
    ERR_clear_error();
    return r;
}

/* Which family a check_sig row is: the wire formats and digest rules differ. */
typedef enum {
    SIG_FAMILY_HYBRID, SIG_FAMILY_COMPOSITE, SIG_FAMILIES
} SIG_FAMILY;

static void check_sig(OSSL_LIB_CTX *ctx, const char *alg, SIG_FAMILY fam)
{
    EVP_PKEY *k = NULL, *pub = NULL, *empty = NULL;
    EVP_MD_CTX *m = NULL;
    unsigned char *sig = NULL, *bad = NULL, *big = NULL;
    EVP_SIGNATURE *ms = NULL;           /* S7 */
    EVP_PKEY_CTX *mpc = NULL;           /* S7 */
    size_t maxlen = 0, siglen = 0, small, cut;
    int ok = 1;

    printf("  %-34s sig negatives ... ", alg);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    EXPECT((pub = hybrid_test_reimport(ctx, alg, k,
                                       EVP_PKEY_PUBLIC_KEY)) != NULL,
           "public-only copy");

    /* S1: no private key -> sign-init fails; no material -> verify-init
     * fails. */
    EXPECT((m = EVP_MD_CTX_new()) != NULL, "EVP_MD_CTX_new");
    EXPECT(!sign_init(ctx, m, pub, NULL), "sign-init on a public-only key");
    if ((empty = hybrid_test_empty_key(ctx, alg)) != NULL) {
        EVP_MD_CTX_reset(m);
        EXPECT(EVP_DigestVerifyInit_ex(m, NULL, NULL, ctx, PROPQ, empty,
                                       NULL) <= 0,
               "verify-init on a key without material");
        ERR_clear_error();
    }

    /* S2: a buffer one byte short of the size query must be refused. */
    EVP_MD_CTX_reset(m);
    EXPECT(sign_init(ctx, m, k, NULL), "sign-init");
    EXPECT(EVP_DigestSign(m, NULL, &maxlen, msg, sizeof(msg)) > 0 && maxlen > 1,
           "signature size query");
    EXPECT((sig = OPENSSL_malloc(maxlen)) != NULL, "alloc");
    /* The hybrid wire format needs the full size-query bound (one byte short
     * fails); a composite signature may be shorter than its bound (variable
     * ECDSA DER), so it is offered half the bound, always below the fixed PQ
     * part plus any classical signature. */
    small = fam == SIG_FAMILY_HYBRID ? maxlen - 1 : maxlen / 2;
    EXPECT(EVP_DigestSign(m, sig, &small, msg, sizeof(msg)) <= 0,
           "sign into a too-small buffer");
    ERR_clear_error();

    /* A real signature as the base for the verify mutations. */
    EVP_MD_CTX_reset(m);
    siglen = maxlen;
    EXPECT(sign_init(ctx, m, k, NULL)
           && EVP_DigestSign(m, sig, &siglen, msg, sizeof(msg)) > 0, "sign");
    EXPECT(VERIFIES(pub, sig, siglen), "genuine signature verifies");

    /* S3: malformed signatures. */
    EXPECT((bad = OPENSSL_malloc(siglen)) != NULL, "alloc");
    EXPECT(!VERIFIES(pub, sig, 0), "empty signature");
    EXPECT(!VERIFIES(pub, sig, HYBRID_TEST_SIG_PREFIX_LEN - 1),
           "signature shorter than a prefix");
    /* Cut off the last non-zero byte too: a padded signature (Falcon-padded)
     * ends in zero bytes, and without them it can still be a complete one. */
    for (cut = siglen - 1; cut > 0 && sig[cut] == 0; cut--)
        ;
    EXPECT(!VERIFIES(pub, sig, cut), "truncated signature");
    memcpy(bad, sig, siglen);
    bad[siglen - 1] ^= 0x01;
    EXPECT(!VERIFIES(pub, bad, siglen), "bit-flipped signature (last half)");
    /* The signature is two component signatures back to back: the last byte
     * lies in the second, so flip one in the first too, or a verify that
     * ignores one component passes. (Hybrid: past the length prefix.) */
    memcpy(bad, sig, siglen);
    bad[fam == SIG_FAMILY_HYBRID ? HYBRID_TEST_SIG_PREFIX_LEN : 0] ^= 0x01;
    EXPECT(!VERIFIES(pub, bad, siglen), "bit-flipped signature (first half)");
    memcpy(bad, sig, siglen);
    if (fam == SIG_FAMILY_HYBRID) {
        /* Hybrid wire format: UINT32(len1) || sig1 || sig2. */
        memcpy(bad, sig, siglen);
        put_be32(bad, 0xFFFFFFFFu);
        EXPECT(!VERIFIES(pub, bad, siglen),
               "len1 past the end");
        put_be32(bad, (uint32_t)(siglen - HYBRID_TEST_SIG_PREFIX_LEN));
        EXPECT(!VERIFIES(pub, bad, siglen),
               "empty component 2");
        put_be32(bad, 0);
        EXPECT(!VERIFIES(pub, bad, siglen),
               "empty component 1");
    }

#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
    /* S4: context string. */
    {
        static unsigned char cs_a[] = "context A", cs_b[] = "context B";
        OSSL_PARAM pa[2], pb[2];
        size_t cslen = maxlen;
        int bound, how;
        char what[128];

        pa[0] = OSSL_PARAM_construct_utf8_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, "ctx", 0);
        pa[1] = OSSL_PARAM_construct_end();
        EVP_MD_CTX_reset(m);
        EXPECT(!sign_init(ctx, m, k, pa), "utf8 context-string accepted");

        pa[0] = OSSL_PARAM_construct_octet_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, cs_a, sizeof(cs_a));
        pb[0] = OSSL_PARAM_construct_octet_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, cs_b, sizeof(cs_b));
        pb[1] = OSSL_PARAM_construct_end();
        EVP_MD_CTX_reset(m);
        bound = sign_init(ctx, m, k, pa)
                && EVP_DigestSign(m, sig, &cslen, msg, sizeof(msg)) > 0;
        ERR_clear_error();
        /* Refusing is fail-closed for a hybrid (a component cannot honour
         * it); composite binds it into M' itself, so must sign. */
        EXPECT(bound || fam == SIG_FAMILY_HYBRID, "composite refused a context string");
        if (bound) {
            EXPECT(hybrid_test_verify(ctx, pub, sig, cslen, msg, sizeof(msg),
                                      pa),
                   "signature does not verify under its context string");
            EXPECT(!hybrid_test_verify(ctx, pub, sig, cslen, msg, sizeof(msg),
                                       pb),
                   "context string ignored: verifies under another one");
            EXPECT(!VERIFIES(pub, sig, cslen),
                   "context string ignored: verifies without one");
        }
        /* The other delivery paths must give the same outcome: bound
         * (verifies under its own context string only), or refused. */
        for (how = 0; how < CS_HOWS; how++) {
            int got;

            cslen = maxlen;
            if ((got = cs_op(ctx, alg, k, 1, how, pa, sig, &cslen)) < 0)
                continue;                       /* API absent on this build */
            snprintf(what, sizeof(what), "%s: %s", cs_how[how],
                     bound ? "refused a context string the init path binds"
                           : "signed although the init path refuses");
            EXPECT(got == bound, what);
            if (!bound)
                continue;
            snprintf(what, sizeof(what), "%s: not bound to its context string",
                     cs_how[how]);
            EXPECT(cs_op(ctx, alg, pub, 0, how, pa, sig, &cslen) == 1
                   && cs_op(ctx, alg, pub, 0, how, pb, sig, &cslen) == 0
                   && cs_op(ctx, alg, pub, 0, how, NULL, sig, &cslen) == 0
                   && hybrid_test_verify(ctx, pub, sig, cslen, msg,
                                         sizeof(msg), pa),
                   what);
        }
        /* An empty context string is no context string (FIPS 204 and
         * RFC 10073 both use len(ctx) = 0 for "none"): every row must sign
         * under it, and the two must be interchangeable, on every path. */
        {
            /* A real, non-NULL buffer passed with length 0: the empty
             * string, as distinct from no parameter (NULL below). Its
             * content is never read; static only for a stable address. */
            static unsigned char cs_e[1];
            OSSL_PARAM pe[2];

            pe[0] = OSSL_PARAM_construct_octet_string(
                        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, cs_e, 0);
            pe[1] = OSSL_PARAM_construct_end();
            EVP_MD_CTX_reset(m);
            cslen = maxlen;
            EXPECT(sign_init(ctx, m, k, pe)
                   && EVP_DigestSign(m, sig, &cslen, msg, sizeof(msg)) > 0,
                   "empty context string: sign failed");
            EXPECT(VERIFIES(pub, sig, cslen),
                   "empty context string: signature fails verify under none");
            EXPECT(hybrid_test_verify(ctx, pub, sig, cslen, msg, sizeof(msg),
                                      pe),
                   "empty context string: signature fails verify under empty");
            EVP_MD_CTX_reset(m);
            cslen = maxlen;
            EXPECT(sign_init(ctx, m, k, NULL)
                   && EVP_DigestSign(m, sig, &cslen, msg, sizeof(msg)) > 0,
                   "no context string: sign failed");
            EXPECT(hybrid_test_verify(ctx, pub, sig, cslen, msg, sizeof(msg),
                                      pe),
                   "empty context string: rejects a signature made with none");
            for (how = 0; how < CS_HOWS; how++) {
                int got;

                cslen = maxlen;
                if ((got = cs_op(ctx, alg, k, 1, how, pe, sig, &cslen)) < 0)
                    continue;                   /* API absent on this build */
                snprintf(what, sizeof(what),
                         "%s: empty context string differs from none",
                         cs_how[how]);
                EXPECT(got == 1, what);
                snprintf(what, sizeof(what),
                         "%s: empty-context signature fails verify under "
                         "empty", cs_how[how]);
                EXPECT(got != 1
                       || cs_op(ctx, alg, pub, 0, how, pe, sig, &cslen) == 1,
                       what);
                snprintf(what, sizeof(what),
                         "%s: empty-context signature fails verify under none",
                         cs_how[how]);
                EXPECT(got != 1
                       || cs_op(ctx, alg, pub, 0, how, NULL, sig, &cslen) == 1,
                       what);
            }
        }
        {
            /* len(ctx) > 255 MUST be an error: RFC 10073 for a composite, and
             * FIPS 204/205 for every component that takes one -- a hybrid
             * delegates the check to them, so it must hold on every row. */
            static unsigned char cs_long[HYBRID_SIG_CTX_MAX + 1];

            pa[0] = OSSL_PARAM_construct_octet_string(
                        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, cs_long,
                        sizeof(cs_long));
            EVP_MD_CTX_reset(m);
            cslen = maxlen;
            EXPECT(!(sign_init(ctx, m, k, pa)
                     && EVP_DigestSign(m, sig, &cslen, msg, sizeof(msg)) > 0),
                   "signed under a context string over 255 bytes");
            ERR_clear_error();
        }
    }
#endif

    /* S6: caller digests. A composite names its prehash PH as the mandatory
     * digest and accepts exactly that one (RFC 10082 sec. 3.4,
     * Table 1: CMS passes it as the SignerInfo digestAlgorithm), and refuses
     * the realistic wrong one (SHA-256 for SHA-512 combos, else SHA-512). A
     * hybrid's digest-sign takes every provided digest with a NID and a fixed
     * output length, given at init or as the digest ctx-param, and refuses the
     * rest (XOFs): checked for each. It then signs H(message) (OpenSSL's CMS
     * before 3.5 always names one), verifying only under its own digest: not
     * under another provided one, not without one (the shortest and longest
     * digest). The raw path takes none. */
    {
        const char *bad = "SHA256";
        EVP_MD *badmd = NULL;
        EVP_PKEY_CTX *rc = NULL;
        int refused;
#ifdef HYBRID_COMPOSITE
        char ph[64] = "";

        if (fam == SIG_FAMILY_COMPOSITE) {
            EXPECT(hybrid_test_mandatory_digest(k, ph, sizeof(ph)),
                   "composite names no mandatory digest");
            bad = hybrid_test_other_digest(ph);
            EVP_MD_CTX_reset(m);
            EXPECT(EVP_DigestSignInit_ex(m, NULL, ph, ctx, PROPQ, k, NULL) > 0,
                   "sign-init refused the composite's own prehash");
            EVP_MD_CTX_reset(m);
            EXPECT(EVP_DigestVerifyInit_ex(m, NULL, ph, ctx, PROPQ, pub,
                                           NULL) > 0,
                   "verify-init refused the composite's own prehash");
            EVP_MD_CTX_reset(m);
            EXPECT(EVP_DigestSignInit_ex(m, NULL, bad, ctx, PROPQ, k,
                                         NULL) <= 0,
                   "sign-init accepted an explicit digest");
            EVP_MD_CTX_reset(m);
            EXPECT(EVP_DigestVerifyInit_ex(m, NULL, bad, ctx, PROPQ, pub,
                                           NULL) <= 0,
                   "verify-init accepted an explicit digest");
        }
#endif
        if (fam == SIG_FAMILY_HYBRID) {
            HYBRID_TEST_DIGESTS ds;
            char what[160];
            size_t d, lo = 0, hi = 0;

            EXPECT(hybrid_test_digests(ctx, &ds),
                   "more digests than HYBRID_TEST_MAX_DIGESTS");
            /* The acceptance rule, for every provided digest: init alone
             * decides it, at init and as the ctx-param after it. */
            for (d = 0; d < ds.n; d++) {
                const char *md = ds.d[d].name;
                EVP_MD *mdp = EVP_MD_fetch(ctx, md, NULL);
                EVP_PKEY_CTX *pc = NULL;
                int at_init, as_param;

                EVP_MD_CTX_reset(m);
                at_init = EVP_DigestSignInit_ex(m, NULL, md, ctx, PROPQ, k,
                                                NULL) > 0;
                EVP_MD_CTX_reset(m);
                as_param = mdp != NULL
                           && EVP_DigestSignInit_ex(m, &pc, NULL, ctx, PROPQ,
                                                    k, NULL) > 0
                           && EVP_PKEY_CTX_set_signature_md(pc, mdp) > 0;
                EVP_MD_free(mdp);
                ERR_clear_error();
                snprintf(what, sizeof(what), "digest-sign %s %s at init", md,
                         ds.d[d].fixed ? "refused" : "accepted (no NID or "
                                                     "an XOF)");
                EXPECT(at_init == ds.d[d].fixed, what);
                snprintf(what, sizeof(what), "digest ctx-param %s %s", md,
                         ds.d[d].fixed ? "refused" : "accepted (no NID or "
                                                     "an XOF)");
                EXPECT(as_param == ds.d[d].fixed, what);
            }
            /* What a taken digest does: the hybrid signs H(m), so the
             * signature verifies only under that digest. The code depends on
             * the digest only through its output length, so the shortest and
             * the longest bound it. */
            EXPECT(hybrid_test_digest_extremes(&ds, &lo, &hi),
                   "no provided digest a hybrid takes");
            for (d = 0; d < 2; d++) {
                size_t x = d == 0 ? lo : hi;
                const char *md = ds.d[x].name;
                const char *alt = hybrid_test_other_fixed(&ds, x);
                EVP_MD *mdp = NULL;

                siglen = maxlen;
                snprintf(what, sizeof(what), "digest-sign refused %s", md);
                EXPECT(md_sign(ctx, m, k, md, NULL, sig, &siglen), what);
                snprintf(what, sizeof(what),
                         "%s signature fails verify under %s", md, md);
                EXPECT(md_verifies(ctx, m, pub, md, sig, siglen), what);
                snprintf(what, sizeof(what),
                         "%s signature verifies under %s", md,
                         alt != NULL ? alt : "(none)");
                EXPECT(alt == NULL
                       || !md_verifies(ctx, m, pub, alt, sig, siglen), what);
                snprintf(what, sizeof(what),
                         "%s signature verifies over the message", md);
                EXPECT(!VERIFIES(pub, sig, siglen), what);
                /* The same digest as the ctx-param after init. */
                EXPECT((mdp = EVP_MD_fetch(ctx, md, NULL)) != NULL,
                       "fetch a provided digest");
                siglen = maxlen;
                refused = !md_sign(ctx, m, k, NULL, mdp, sig, &siglen);
                EVP_MD_free(mdp);
                snprintf(what, sizeof(what),
                         "digest ctx-param %s not applied to digest-sign", md);
                EXPECT(!refused && md_verifies(ctx, m, pub, md, sig, siglen),
                       what);
            }
        }
        badmd = EVP_MD_fetch(ctx, bad, NULL);
        rc = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ);
        refused = badmd != NULL && rc != NULL && EVP_PKEY_sign_init(rc) > 0
                  && EVP_PKEY_CTX_set_signature_md(rc, badmd) <= 0;
        EVP_PKEY_CTX_free(rc);
        EVP_MD_free(badmd);
        EXPECT(refused, "raw sign accepted an explicit digest as ctx-param");
    }
    ERR_clear_error();

#ifdef OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT
    /* S5: streaming verify needs the signature delivered as a ctx-param. */
    {
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, alg, PROPQ);
        EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ);
        int r = 1;

        if (s != NULL && pc != NULL
                && EVP_PKEY_verify_message_init(pc, s, NULL) > 0
                && EVP_PKEY_verify_message_update(pc, msg, sizeof(msg)) > 0)
            r = EVP_PKEY_verify_message_final(pc);
        EVP_PKEY_CTX_free(pc);
        EVP_SIGNATURE_free(s);
        ERR_clear_error();
        EXPECT(r <= 0, "verify-message-final without a signature");
    }

    /* S7: the streaming message buffer. */
    {
        static int cap_checked[SIG_FAMILIES];
        size_t i, len = maxlen;
        int r;

        EXPECT((ms = EVP_SIGNATURE_fetch(ctx, alg, PROPQ)) != NULL
               && (mpc = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ)) != NULL,
               "message-signature fetch");

        /* A failed update poisons the stream until the next init. */
        EXPECT(EVP_PKEY_sign_message_init(mpc, ms, NULL) > 0
               && EVP_PKEY_sign_message_update(mpc, msg, sizeof(msg)) > 0
               && EVP_PKEY_sign_message_update(mpc, NULL, 5) <= 0,
               "message update with a NULL fragment");
        EXPECT(EVP_PKEY_sign_message_final(mpc, sig, &len) <= 0,
               "sign-message-final after a failed update");
        ERR_clear_error();

        /* Re-init clears it; then byte-at-a-time, so every fragment grows the
         * buffer, must sign what the one-shot verifies. */
        r = EVP_PKEY_sign_message_init(mpc, ms, NULL) > 0;
        for (i = 0; r && i < sizeof(msg); i++)
            r = EVP_PKEY_sign_message_update(mpc, msg + i, 1) > 0;
        len = maxlen;
        EXPECT(r && EVP_PKEY_sign_message_final(mpc, sig, &len) > 0
               && VERIFIES(pub, sig, len),
               "re-init, then byte-at-a-time streamed signature verifies");

        /* Verify side: sig is genuine over msg, and after the failed update
         * the buffer would still hold exactly msg, so only the poison stops
         * it verifying. The control (no failed update) shows that. */
        EXPECT(EVP_PKEY_verify_message_init(mpc, ms, NULL) > 0
               && EVP_PKEY_CTX_set_signature(mpc, sig, len) > 0
               && EVP_PKEY_verify_message_update(mpc, msg, sizeof(msg)) > 0
               && EVP_PKEY_verify_message_final(mpc) == 1,
               "streamed verify of the genuine signature (control)");
        EXPECT(EVP_PKEY_verify_message_init(mpc, ms, NULL) > 0
               && EVP_PKEY_CTX_set_signature(mpc, sig, len) > 0
               && EVP_PKEY_verify_message_update(mpc, msg, sizeof(msg)) > 0
               && EVP_PKEY_verify_message_update(mpc, NULL, 5) <= 0
               && EVP_PKEY_verify_message_final(mpc) <= 0,
               "verify-message-final after a failed update");
        ERR_clear_error();
        /* The same on streaming digest-verify, which a composite serves from
         * the buffer too (a hybrid refuses it without a caller digest). */
        EVP_MD_CTX_reset(m);
        EXPECT(EVP_DigestVerifyInit_ex(m, NULL, NULL, ctx, PROPQ, pub,
                                       NULL) > 0
               && (fam != SIG_FAMILY_COMPOSITE
                   || (EVP_DigestVerifyUpdate(m, msg, sizeof(msg)) > 0
                       && EVP_DigestVerifyFinal(m, sig, len) == 1)),
               "streamed digest-verify of the genuine signature (control)");
        EVP_MD_CTX_reset(m);
        EXPECT(EVP_DigestVerifyInit_ex(m, NULL, NULL, ctx, PROPQ, pub,
                                       NULL) > 0
               && (fam != SIG_FAMILY_COMPOSITE
                   || EVP_DigestVerifyUpdate(m, msg, sizeof(msg)) > 0)
               && EVP_DigestVerifyUpdate(m, NULL, 5) <= 0
               && EVP_DigestVerifyFinal(m, sig, len) <= 0,
               "digest-verify-final after a failed update");
        ERR_clear_error();

        /* The cap, once per family (it is shared code). calloc, not
         * OPENSSL_zalloc (which memsets): its zero pages stay unbacked, so
         * only the provider's copy costs memory. */
        if (!cap_checked[fam]) {
            cap_checked[fam] = 1;
            EXPECT((big = calloc(1, HYBRID_MSG_ACCUM_MAX)) != NULL
                   && EVP_PKEY_sign_message_init(mpc, ms, NULL) > 0
                   && EVP_PKEY_sign_message_update(mpc, big,
                                                   HYBRID_MSG_ACCUM_MAX) > 0,
                   "stream exactly HYBRID_MSG_ACCUM_MAX bytes");
            EXPECT(EVP_PKEY_sign_message_update(mpc, big, 1) <= 0,
                   "stream one byte past HYBRID_MSG_ACCUM_MAX");
            len = maxlen;
            EXPECT(EVP_PKEY_sign_message_final(mpc, sig, &len) <= 0,
                   "sign-message-final after the cap");
            ERR_clear_error();
        }
    }
#endif
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    OPENSSL_free(sig);
    OPENSSL_free(bad);
    free(big);
    EVP_PKEY_CTX_free(mpc);
    EVP_SIGNATURE_free(ms);
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(empty);
}

/* --- KEMs --- */

static void check_kem(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY *k = NULL, *pub = NULL, *empty = NULL;
    EVP_PKEY_CTX *c = NULL;
    unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL, *junk = NULL;
    size_t ctlen = 0, sslen = 0, l1, l2;
    int ok = 1;

    printf("  %-34s KEM negatives ... ", alg);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    EXPECT((pub = hybrid_test_reimport(ctx, alg, k,
                                       EVP_PKEY_PUBLIC_KEY)) != NULL,
           "public-only copy");

    /* K1 */
    EXPECT((c = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ)) != NULL, "ctx");
    EXPECT(EVP_PKEY_decapsulate_init(c, NULL) <= 0,
           "decaps-init on a public-only key");
    ERR_clear_error();
    EVP_PKEY_CTX_free(c);
    c = NULL;
    if ((empty = hybrid_test_empty_key(ctx, alg)) != NULL) {
        EXPECT((c = EVP_PKEY_CTX_new_from_pkey(ctx, empty, PROPQ)) != NULL,
               "ctx");
        EXPECT(EVP_PKEY_encapsulate_init(c, NULL) <= 0,
               "encaps-init on a key without material");
        ERR_clear_error();
        EVP_PKEY_CTX_free(c);
        c = NULL;
    }

    /* K2: size query, then too-small output buffers. */
    EXPECT((c = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ)) != NULL
           && EVP_PKEY_encapsulate_init(c, NULL) > 0
           && EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0
           && ctlen > 1 && sslen > 1, "encaps size query");
    EXPECT((ct = OPENSSL_malloc(ctlen)) != NULL
           && (ss = OPENSSL_malloc(sslen)) != NULL
           && (ss2 = OPENSSL_malloc(sslen)) != NULL
           && (junk = OPENSSL_malloc(ctlen + 1)) != NULL, "alloc");
    l1 = ctlen - 1; l2 = sslen;
    EXPECT(EVP_PKEY_encapsulate(c, ct, &l1, ss, &l2) <= 0,
           "encaps into a too-small ciphertext buffer");
    l1 = ctlen; l2 = sslen - 1;
    EXPECT(EVP_PKEY_encapsulate(c, ct, &l1, ss, &l2) <= 0,
           "encaps into a too-small secret buffer");
    ERR_clear_error();
    l1 = ctlen; l2 = sslen;
    EXPECT(EVP_PKEY_encapsulate(c, ct, &l1, ss, &l2) > 0 && l1 == ctlen,
           "encaps");
    sslen = l2;

    /* K3: wrong-length ciphertexts. */
    memcpy(junk, ct, ctlen);
    junk[ctlen] = 0;
    l2 = sslen;
    EXPECT(!hybrid_test_decaps(ctx, k, ct, ctlen - 1, ss2, &l2),
           "short ciphertext");
    l2 = sslen;
    EXPECT(!hybrid_test_decaps(ctx, k, junk, ctlen + 1, ss2, &l2),
           "long ciphertext");
    l2 = sslen;
    EXPECT(!hybrid_test_decaps(ctx, k, ct, 0, ss2, &l2),
           "empty ciphertext");

    /* K4: secret buffer one byte short. */
    l2 = sslen - 1;
    EXPECT(!hybrid_test_decaps(ctx, k, ct, ctlen, ss2, &l2),
           "too-small secret buffer");

    /* Sanity: the genuine ciphertext still decapsulates to the same secret. */
    l2 = sslen;
    EXPECT(hybrid_test_decaps(ctx, k, ct, ctlen, ss2, &l2) && l2 == sslen
           && memcmp(ss, ss2, sslen) == 0, "genuine decaps");

    /* K5: garbage of the right length. A component may reject it (invalid EC
     * point) or implicitly reject (ML-KEM), but must never yield the real
     * secret. */
    memset(junk, 0xAB, ctlen);
    l2 = sslen;
    if (hybrid_test_decaps(ctx, k, junk, ctlen, ss2, &l2))
        EXPECT(l2 != sslen || memcmp(ss, ss2, sslen) != 0,
               "garbage ciphertext yielded the real secret");
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    if (ss != NULL)
        OPENSSL_clear_free(ss, sslen);
    if (ss2 != NULL)
        OPENSSL_clear_free(ss2, sslen);
    OPENSSL_free(ct);
    OPENSSL_free(junk);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(empty);
}

/* --- K7: peer-input validation, per component kind --- */

/* An `alg` public key holding pub[0..len), or NULL if the import refuses it. */
static EVP_PKEY *import_pub(OSSL_LIB_CTX *ctx, const char *alg,
                            unsigned char *pub, size_t len)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, len);
    p[1] = OSSL_PARAM_construct_end();
    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0)
        EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return k;
}

/* 1 iff a peer's public key pub[0..len) yields no encapsulation: refused at
 * import or at encapsulate. Either satisfies "abort" in the specs. */
static int encaps_refused(OSSL_LIB_CTX *ctx, const char *alg,
                          unsigned char *pub, size_t len)
{
    EVP_PKEY *k = import_pub(ctx, alg, pub, len);
    EVP_PKEY_CTX *c = NULL;
    unsigned char *ct = NULL, *ss = NULL;
    size_t ctlen = 0, sslen = 0, sscap = 0;
    int refused = 1;

    if (k != NULL
            && (c = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ)) != NULL
            && EVP_PKEY_encapsulate_init(c, NULL) > 0
            && EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0
            && (ct = OPENSSL_malloc(ctlen)) != NULL
            && (ss = OPENSSL_malloc(sscap = sslen)) != NULL)
        refused = EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) <= 0;
    OPENSSL_clear_free(ss, sscap);
    OPENSSL_free(ct);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    ERR_clear_error();
    return refused;
}

/*
 * K7 for one hybrid KEM row. Each check targets one component's slice of the
 * concatenated public key (the client's key share) or ciphertext (the server's
 * key share), found by walking the row's wire order:
 *   - key share one byte short / long: refused (HQC-KEM draft §3.9; the
 *     ciphertext side is K3);
 *   - ML-KEM: an encapsulation key with a coefficient >= q fails the FIPS 203
 *     §7.2 modulus check (RFC 10024 §4.2, X-Wing §4, HQC-KEM draft §3.9);
 *   - ECDH: an off-curve point, or one that starts with 0x06/0x07 (same length
 *     as the uncompressed form), in the key or the ciphertext, is refused (RFC
 *     10024 §4.2: RFC 9846 §4.3.8.2's format and validity checks);
 *   - X25519/X448: a low-order point (u = 0 and u = 1) gives the all-zero
 *     secret, which aborts (RFC 10024 §4.3, HQC-KEM draft §3.9: RFC 9846
 *     §7.4.2). Concatenation rows only: X-Wing and the other C2PRI rows define
 *     no such check, and their Decapsulate has no failure path (OpenSSL's
 *     X25519/X448 refuses anyway, which X-Wing allows: STANDARDS.md §2.5).
 * Every refusal must be a failure, never a secret (no implicit rejection: none
 * of these components defines one for these inputs).
 */
static void check_kem_validation(OSSL_LIB_CTX *ctx, size_t row)
{
    const HYBRID_KEM_INFO *info = &hybrid_kem_table[row];
    const HYBRID_SIZES *sz = &hybrid_kem_sizes[row];
    const char *alg = info->hybrid_name;
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = NULL;
    unsigned char *pub = NULL, *bad = NULL, *ct = NULL, *badct = NULL;
    unsigned char *ss = NULL;
    size_t publen = 0, ctlen = 0, sslen = 0, sscap = 0, l;
    size_t poff = 0, coff = 0;
    unsigned w, lo;
    char what[128];
    int ok = 1;

    printf("  %-34s peer validation ... ", alg);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    EXPECT(EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                           NULL, 0, &publen) > 0
           && (pub = OPENSSL_malloc(publen + 1)) != NULL
           && (bad = OPENSSL_malloc(publen + 1)) != NULL
           && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                              pub, publen, &publen) > 0,
           "public key");
    EXPECT((c = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ)) != NULL
           && EVP_PKEY_encapsulate_init(c, NULL) > 0
           && EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0
           && (ct = OPENSSL_malloc(ctlen)) != NULL
           && (badct = OPENSSL_malloc(ctlen)) != NULL
           && (ss = OPENSSL_malloc(sscap = sslen)) != NULL
           && EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) > 0,
           "encaps");
    /* Control: the genuine key share is taken, so every refusal below is the
     * corruption's doing. */
    memcpy(bad, pub, publen);
    EXPECT(!encaps_refused(ctx, alg, bad, publen), "genuine key share");

    memcpy(bad, pub, publen);
    bad[publen] = 0;
    EXPECT(encaps_refused(ctx, alg, bad, publen - 1),
           "key share one byte short");
    EXPECT(encaps_refused(ctx, alg, bad, publen + 1),
           "key share one byte long");

    for (w = 0; w < info->n_comp; poff += sz->comp[info->wire[w]].pub,
                                  coff += sz->comp[info->wire[w]].ct, w++) {
        const HYBRID_KEM_COMPONENT *cp = &info->component[info->wire[w]];
        const size_t pl = sz->comp[info->wire[w]].pub;
        const size_t cl = sz->comp[info->wire[w]].ct;

        if (strncmp(cp->name, "MLKEM", 5) == 0) {
            /* ByteEncode12(t_hat) || rho: coefficient 0 := 0xFFF >= q. */
            memcpy(bad, pub, publen);
            bad[poff] = 0xFF;
            bad[poff + 1] |= 0x0F;
            snprintf(what, sizeof(what),
                     "%s encapsulation key, coefficient >= q", cp->name);
            EXPECT(encaps_refused(ctx, alg, bad, publen), what);
        } else if (cp->group != NULL) {
            /* Uncompressed 0x04 || X || Y; flipping Y's low bit leaves the
             * curve (only Y and p - Y lie on it at this X). */
            snprintf(what, sizeof(what), "%s point form", cp->group);
            EXPECT(pub[poff] == POINT_CONVERSION_UNCOMPRESSED
                   && ct[coff] == POINT_CONVERSION_UNCOMPRESSED, what);
            /* The same point as (0x06 | Y's low bit) || X || Y, SEC 1 "hybrid":
             * the right length and on the curve, yet not allowed. */
            memcpy(bad, pub, publen);
            bad[poff] = POINT_CONVERSION_HYBRID | (pub[poff + pl - 1] & 1);
            snprintf(what, sizeof(what), "%s 0x06/0x07 key share", cp->group);
            EXPECT(encaps_refused(ctx, alg, bad, publen), what);
            memcpy(badct, ct, ctlen);
            badct[coff] = POINT_CONVERSION_HYBRID | (ct[coff + cl - 1] & 1);
            l = sscap;
            snprintf(what, sizeof(what), "%s 0x06/0x07 ciphertext",
                     cp->group);
            EXPECT(!hybrid_test_decaps(ctx, k, badct, ctlen, ss, &l), what);
            memcpy(bad, pub, publen);
            bad[poff + pl - 1] ^= 1;
            snprintf(what, sizeof(what), "%s off-curve key share", cp->group);
            EXPECT(encaps_refused(ctx, alg, bad, publen), what);
            memcpy(badct, ct, ctlen);
            badct[coff + cl - 1] ^= 1;
            l = sscap;
            snprintf(what, sizeof(what), "%s off-curve ciphertext", cp->group);
            EXPECT(!hybrid_test_decaps(ctx, k, badct, ctlen, ss, &l), what);
        } else if (strcmp(cp->name, "X25519") == 0
                   || strcmp(cp->name, "X448") == 0) {
            if (HYBRID_KEM_ROW_C2PRI(row))
                continue;
            /* Little-endian u-coordinates 0 and 1, both of low order. */
            for (lo = 0; lo <= 1; lo++) {
                memcpy(bad, pub, publen);
                memset(bad + poff, 0, pl);
                bad[poff] = (unsigned char)lo;
                snprintf(what, sizeof(what), "%s key share u = %u",
                         cp->name, lo);
                EXPECT(encaps_refused(ctx, alg, bad, publen), what);
                memcpy(badct, ct, ctlen);
                memset(badct + coff, 0, cl);
                badct[coff] = (unsigned char)lo;
                l = sscap;
                snprintf(what, sizeof(what), "%s ciphertext u = %u",
                         cp->name, lo);
                EXPECT(!hybrid_test_decaps(ctx, k, badct, ctlen, ss, &l),
                       what);
            }
        } else {
            /* A key-exchange component of a kind not handled above would go
             * unchecked: fail until it gets its check. */
            snprintf(what, sizeof(what), "no validation check for %s",
                     cp->name);
            EXPECT(cp->is_kem, what);
        }
    }
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    OPENSSL_clear_free(ss, sscap);
    OPENSSL_free(pub);
    OPENSSL_free(bad);
    OPENSSL_free(ct);
    OPENSSL_free(badct);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
}

#ifdef HYBRID_COMPOSITE
/* K6 for one composite KEM row; rows without an EC component are skipped. */
static void check_kem_point_form(OSSL_LIB_CTX *ctx,
                                 const COMPOSITE_INFO *row)
{
    const size_t pq = row->sizes->pq_ct, tr = row->sizes->trad_ct;
    const size_t coord = (tr - 1) / 2;   /* uncompressed: 0x04 || X || Y */
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = NULL;
    unsigned char *ct = NULL, *bad = NULL, ss[64], ss2[64];
    size_t ctlen = 0, sslen = sizeof(ss), l;
    int ok = 1, yodd;

    if (strcmp(row->trad_alg, "EC") != 0)
        return;
    printf("  %-34s tradCT point form ... ", row->name);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, row->name)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = hybrid_test_keygen(ctx, row->name)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    EXPECT((c = EVP_PKEY_CTX_new_from_pkey(ctx, k, PROPQ)) != NULL
           && EVP_PKEY_encapsulate_init(c, NULL) > 0
           && EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0
           && sslen <= sizeof(ss) && ctlen == pq + tr
           && (ct = OPENSSL_malloc(ctlen)) != NULL
           && (bad = OPENSSL_malloc(ctlen)) != NULL
           && EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) > 0,
           "encaps");
    EXPECT(ct[pq] == POINT_CONVERSION_UNCOMPRESSED,
           "encaps writes an uncompressed tradCT");
    yodd = ct[pq + tr - 1] & 1;

    /* Compressed: (0x02 | y parity) || X. */
    memcpy(bad, ct, pq + 1 + coord);
    bad[pq] = (unsigned char)(POINT_CONVERSION_COMPRESSED | yodd);
    l = sizeof(ss2);
    EXPECT(!hybrid_test_decaps(ctx, k, bad, pq + 1 + coord, ss2, &l),
           "compressed tradCT");
    /* Hybrid form: (0x06 | y parity) || X || Y, the uncompressed length. */
    memcpy(bad, ct, ctlen);
    bad[pq] = (unsigned char)(POINT_CONVERSION_HYBRID | yodd);
    l = sizeof(ss2);
    EXPECT(!hybrid_test_decaps(ctx, k, bad, ctlen, ss2, &l),
           "hybrid-form tradCT");
    ERR_clear_error();
    l = sizeof(ss2);
    EXPECT(hybrid_test_decaps(ctx, k, ct, ctlen, ss2, &l) && l == sslen
           && memcmp(ss, ss2, sslen) == 0, "genuine decaps");
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(ss2, sizeof(ss2));
    OPENSSL_free(ct);
    OPENSSL_free(bad);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
}
#endif

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    size_t i;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);
    ERR_clear_error();

    printf("operation negatives: sign/verify + encaps/decaps misuse\n");
    printf("========================================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        check_sig(ctx, hybrid_sig_table[i].hybrid_name, SIG_FAMILY_HYBRID);
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        check_kem(ctx, hybrid_kem_table[i].hybrid_name);
        check_kem_validation(ctx, i);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        check_sig(ctx, composite_sig_table[i].name, SIG_FAMILY_COMPOSITE);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        check_kem(ctx, composite_kem_table[i].name);
        check_kem_point_form(ctx, &composite_kem_table[i]);
    }
#endif

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
